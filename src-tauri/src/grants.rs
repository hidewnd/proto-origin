use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vault::{seal_with, unseal_with, Vault};

#[derive(Serialize, Deserialize)]
struct Grant {
    scope: BTreeMap<String, Vec<String>>,
    created_at: i64,
    expires_at: Option<i64>,
    last_used: Option<i64>,
    revoked: bool,
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS access_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, grant_id TEXT, tool TEXT NOT NULL, result TEXT NOT NULL);")?;
    Ok(())
}

fn random() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn command(v: &mut Vault, action: &str, args: &Value) -> Result<Value> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    match action {
        "mcp_issue" => {
            let scope: BTreeMap<String, Vec<String>> = serde_json::from_value(
                args.get("scope")
                    .cloned()
                    .ok_or_else(|| anyhow!("INVALID_SCOPE"))?,
            )?;
            if scope.is_empty() {
                bail!("INVALID_SCOPE");
            }
            for (id, fields) in &scope {
                let item = v.item(id)?;
                let known = item.field_ids();
                let unique: BTreeSet<_> = fields.iter().collect();
                if !item.available(now)
                    || fields.is_empty()
                    || unique.len() != fields.len()
                    || fields.iter().any(|f| !known.contains(f))
                {
                    bail!("INVALID_SCOPE");
                }
            }
            let minutes = args
                .get("minutes")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("INVALID_DURATION"))?;
            if ![0, 10, 180, 1440].contains(&minutes) {
                bail!("INVALID_DURATION");
            }
            let grant = Grant {
                scope,
                created_at: now,
                expires_at: if minutes == 0 {
                    None
                } else {
                    Some(now + minutes * 60)
                },
                last_used: None,
                revoked: false,
            };
            let id = random();
            let token = random();
            let body = v.seal(&format!("grant/{id}"), &serde_json::to_vec(&grant)?)?;
            v.conn.execute(
                "INSERT INTO grants(id,token_hash,body) VALUES(?1,?2,?3)",
                params![id, hash(&token), body],
            )?;
            Ok(json!({"id":id,"token":token}))
        }
        "mcp_list" => {
            let mut statement = v
                .conn
                .prepare("SELECT id,body FROM grants ORDER BY rowid")?;
            let rows = statement
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut values = Vec::new();
            for row in rows {
                let (id, body) = row?;
                let g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
                let status = if g.revoked {
                    "revoked"
                } else if g.expires_at.is_some_and(|t| now >= t) {
                    "expired"
                } else {
                    "active"
                };
                values.push(json!({"id":id,"scope":g.scope,"created_at":g.created_at,"expires_at":g.expires_at,"last_used":g.last_used,"status":status}));
            }
            Ok(json!(values))
        }
        "mcp_revoke" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("INVALID_ID"))?;
            let body: String =
                v.conn
                    .query_row("SELECT body FROM grants WHERE id=?1", [id], |r| r.get(0))?;
            let mut g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
            g.revoked = true;
            v.conn.execute(
                "UPDATE grants SET body=?2 WHERE id=?1",
                params![
                    id,
                    v.seal(&format!("grant/{id}"), &serde_json::to_vec(&g)?)?
                ],
            )?;
            Ok(Value::Null)
        }
        "audit" => {
            let mut statement = v
                .conn
                .prepare("SELECT at,grant_id,tool,result FROM access_audit ORDER BY seq DESC")?;
            let rows = statement.query_map([], |r| Ok(json!({"at":r.get::<_,i64>(0)?,"grant_id":r.get::<_,Option<String>>(1)?,"tool":r.get::<_,String>(2)?,"result":r.get::<_,String>(3)?})))?;
            Ok(json!(rows.collect::<rusqlite::Result<Vec<_>>>()?))
        }
        "audit_clear" => {
            v.conn.execute("DELETE FROM access_audit", [])?;
            Ok(Value::Null)
        }
        _ => bail!("UNKNOWN_COMMAND"),
    }
}

pub fn access(v: &mut Vault, token: &str, tool: &str, args: &Value, now: i64) -> Result<Value> {
    let found: Option<(String, String)> = v
        .conn
        .query_row(
            "SELECT id,body FROM grants WHERE token_hash=?1",
            [hash(token)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let audit_id = found.as_ref().map(|(id, _)| id.clone());
    let known_tool = match tool {
        "list_authorized_items" | "read_fields" => tool,
        _ => "unknown",
    };
    let result: Result<Value> = (|| {
        let (id, body) = found.ok_or_else(|| anyhow!("AUTH_INVALID"))?;
        let mut g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
        if g.revoked {
            bail!("AUTH_REVOKED");
        }
        if g.expires_at.is_some_and(|t| now >= t) {
            bail!("AUTH_EXPIRED");
        }
        let response = match tool {
            "list_authorized_items" => {
                let mut items = Vec::new();
                for (item_id, fields) in &g.scope {
                    // 名称与其他业务字段权限相同，每次按当前授权和条目状态判断。
                    let item = v.item(item_id)?;
                    if item.available(now) {
                        let actual = item.field_ids();
                        let fields: Vec<_> = fields
                            .iter()
                            .filter(|field| actual.contains(field))
                            .collect();
                        if !fields.is_empty() {
                            let include_name = fields.iter().any(|field| field.as_str() == "name");
                            let mut summary = json!({"item_ref":item_id,"field_ids":fields});
                            if include_name {
                                summary["name"] = json!(item.name);
                            }
                            items.push(summary);
                        }
                    }
                }
                json!({"items":items})
            }
            "read_fields" => {
                let item_id = args
                    .get("item_ref")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                let fields: Vec<String> = serde_json::from_value(
                    args.get("field_ids")
                        .cloned()
                        .ok_or_else(|| anyhow!("INACCESSIBLE"))?,
                )
                .map_err(|_| anyhow!("INACCESSIBLE"))?;
                let allowed = g
                    .scope
                    .get(item_id)
                    .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                let item = v.item(item_id).map_err(|_| anyhow!("INACCESSIBLE"))?;
                let actual = item.field_ids();
                if !item.available(now)
                    || fields.is_empty()
                    || fields
                        .iter()
                        .any(|f| !allowed.contains(f) || !actual.contains(f))
                {
                    bail!("INACCESSIBLE");
                }
                // 先核对整批范围，再读取任何字段；混合越权请求不会返回部分明文。
                let mut values = serde_json::Map::new();
                for field in fields {
                    let value = v
                        .field(item_id, &field)
                        .map_err(|_| anyhow!("INACCESSIBLE"))?;
                    values.insert(
                        field,
                        match value {
                            Some(value) => json!({"present":true,"value":value}),
                            None => json!({"present":false}),
                        },
                    );
                }
                json!({"item_ref":item_id,"fields":values})
            }
            _ => bail!("UNKNOWN_TOOL"),
        };
        g.last_used = Some(now);
        v.conn.execute(
            "UPDATE grants SET body=?2 WHERE id=?1",
            params![
                id,
                v.seal(&format!("grant/{id}"), &serde_json::to_vec(&g)?)?
            ],
        )?;
        Ok(response)
    })();
    let outcome = match &result {
        Ok(_) => "ok",
        Err(e) => match e.to_string().as_str() {
            "AUTH_INVALID" => "invalid",
            "AUTH_REVOKED" => "revoked",
            "AUTH_EXPIRED" => "expired",
            "INACCESSIBLE" => "inaccessible",
            _ => "failed",
        },
    };
    v.conn.execute(
        "INSERT INTO access_audit(at,grant_id,tool,result) VALUES(?1,?2,?3,?4)",
        params![now, audit_id, known_tool, outcome],
    )?;
    result
}

pub fn remove_item(
    tx: &Transaction<'_>,
    key: &[u8; 32],
    vault_id: &str,
    item_id: &str,
) -> Result<()> {
    // 与回收站标记同事务提交，恢复条目也不会复活旧授权。
    let rows = {
        let mut statement = tx.prepare("SELECT id,body FROM grants")?;
        let values = statement
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        values
    };
    for (id, body) in rows {
        let context = format!("grant/{id}");
        let mut g: Grant = serde_json::from_slice(&unseal_with(key, vault_id, &context, &body)?)?;
        if g.scope.remove(item_id).is_some() {
            tx.execute(
                "UPDATE grants SET body=?2 WHERE id=?1",
                params![
                    id,
                    seal_with(key, vault_id, &context, &serde_json::to_vec(&g)?)?
                ],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_expiry_revocation_and_audit() -> Result<()> {
        let root = std::env::temp_dir().join(format!("protoorigin-grants-{}", random()));
        std::fs::create_dir_all(&root)?;
        let setup = Vault::prepare("test-only-long-password")?;
        let recovery = setup.recovery().to_owned();
        let mut v = setup.finish(&root, &recovery)?;
        init(&v.conn)?;
        let saved = v.command("save", &json!({"item":{"kind":"token","name":"PRIVATE-NAME-FIXTURE","notes":"PRIVATE-NOTES-FIXTURE","fields":[{"id":"token","label":"Token","mode":"secret","value":"TEST-SECRET-ONLY"},{"id":"service","label":"Service","mode":"text","value":""},{"id":"url","label":"URL","mode":"text","value":null}]}}))?;
        let id = saved["id"].as_str().unwrap();
        let issued = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["token","service","url"]},"minutes":10}),
        )?;
        let token = issued["token"].as_str().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let listed = access(&mut v, token, "list_authorized_items", &json!({}), now)?;
        assert!(!listed.to_string().contains("PRIVATE-"));
        assert_eq!(listed["items"][0]["item_ref"], id);
        let name_grant = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["name"]},"minutes":180}),
        )?;
        let name_summary = access(
            &mut v,
            name_grant["token"].as_str().unwrap(),
            "list_authorized_items",
            &json!({}),
            now,
        )?;
        assert_eq!(name_summary["items"][0]["name"], v.item(id)?.name);
        assert!(listed["items"][0].get("name").is_none());
        let values = access(
            &mut v,
            token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":["token","service","url"]}),
            now,
        )?;
        assert_eq!(values["fields"]["token"]["value"], "TEST-SECRET-ONLY");
        assert_eq!(
            values["fields"]["service"],
            json!({"present":true,"value":""})
        );
        assert_eq!(values["fields"]["url"], json!({"present":false}));
        for request in [
            json!({"item_ref":id,"field_ids":["token","notes"]}),
            json!({"item_ref":"unknown","field_ids":["token"]}),
            json!({"item_ref":id,"field_ids":[]}),
        ] {
            assert_eq!(
                access(&mut v, token, "read_fields", &request, now)
                    .unwrap_err()
                    .to_string(),
                "INACCESSIBLE"
            );
        }
        assert_eq!(
            access(&mut v, "WRONG-CODE-FIXTURE", "read_fields", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_INVALID"
        );
        assert_eq!(
            access(&mut v, "", "read_fields", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_INVALID"
        );
        let invalid = command(&mut v, "audit", &json!({}))?;
        let unknown: Vec<_> = invalid
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["result"] == "invalid")
            .collect();
        assert_eq!(unknown.len(), 2);
        assert!(unknown.iter().all(|row| row["grant_id"].is_null()));
        let expires = command(&mut v, "mcp_list", &json!({}))?[0]["expires_at"]
            .as_i64()
            .unwrap();
        assert!(access(
            &mut v,
            token,
            "list_authorized_items",
            &json!({}),
            expires - 1
        )
        .is_ok());
        assert_eq!(
            access(&mut v, token, "list_authorized_items", &json!({}), expires)
                .unwrap_err()
                .to_string(),
            "AUTH_EXPIRED"
        );
        for minutes in [180, 1440] {
            let timed = command(
                &mut v,
                "mcp_issue",
                &json!({"scope":{id:["token"]},"minutes":minutes}),
            )?;
            let all = command(&mut v, "mcp_list", &json!({}))?;
            let end = all
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == timed["id"])
                .unwrap()["expires_at"]
                .as_i64()
                .unwrap();
            assert!(access(
                &mut v,
                timed["token"].as_str().unwrap(),
                "list_authorized_items",
                &json!({}),
                end - 1
            )
            .is_ok());
            assert_eq!(
                access(
                    &mut v,
                    timed["token"].as_str().unwrap(),
                    "list_authorized_items",
                    &json!({}),
                    end
                )
                .unwrap_err()
                .to_string(),
                "AUTH_EXPIRED"
            );
        }
        command(&mut v, "mcp_revoke", &json!({"id":issued["id"]}))?;
        assert_eq!(
            access(&mut v, token, "list_authorized_items", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_REVOKED"
        );
        let unlimited = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["token"]},"minutes":0}),
        )?;
        assert!(access(
            &mut v,
            unlimited["token"].as_str().unwrap(),
            "list_authorized_items",
            &json!({}),
            now + 2 * 86400
        )
        .is_ok());
        let mut expiring = serde_json::to_value(v.item(id)?)?;
        expiring["expires"] = json!(now + 60);
        v.command("save", &json!({"item":expiring}))?;
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "list_authorized_items",
                &json!({}),
                now + 60
            )?["items"],
            json!([])
        );
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "read_fields",
                &json!({"item_ref":id,"field_ids":["token"]}),
                now + 60
            )
            .unwrap_err()
            .to_string(),
            "INACCESSIBLE"
        );
        expiring["expires"] = Value::Null;
        v.command("save", &json!({"item":expiring}))?;
        v.command("trash", &json!({"id":id,"trashed":true}))?;
        v.command("trash", &json!({"id":id,"trashed":false}))?;
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "read_fields",
                &json!({"item_ref":id,"field_ids":["token"]}),
                now
            )
            .unwrap_err()
            .to_string(),
            "INACCESSIBLE"
        );
        let audit = command(&mut v, "audit", &json!({}))?.to_string();
        assert!(!audit.contains(token));
        for secret in [
            "TEST-SECRET-ONLY",
            "PRIVATE-NAME-FIXTURE",
            "PRIVATE-NOTES-FIXTURE",
            "WRONG-CODE-FIXTURE",
        ] {
            assert!(!audit.contains(secret));
        }
        let old_field = "253df5a6-643f-4425-ab49-07122dfe49e0";
        let new_field = "ced5309d-d2d3-4500-bd93-5dd7b4b0e5b7";
        let custom = v.command("save",&json!({"item":{"kind":"custom","name":"custom fixture","fields":[{"id":old_field,"label":"same label","mode":"secret","value":"original field fixture"}]}}))?;
        let custom_id = custom["id"].as_str().unwrap();
        let custom_grant = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{custom_id:[old_field]},"minutes":0}),
        )?;
        let custom_token = custom_grant["token"].as_str().unwrap();
        let mut item = serde_json::to_value(v.item(custom_id)?)?;
        item["fields"][0]["label"] = json!("renamed label");
        v.command("save", &json!({"item":item}))?;
        assert_eq!(
            access(
                &mut v,
                custom_token,
                "read_fields",
                &json!({"item_ref":custom_id,"field_ids":[old_field]}),
                now
            )?["fields"][old_field]["value"],
            "original field fixture"
        );
        item["fields"][0] = json!({"id":new_field,"label":"same label","mode":"secret","value":"replacement field fixture"});
        v.command("save", &json!({"item":item}))?;
        for field in [old_field, new_field] {
            assert_eq!(
                access(
                    &mut v,
                    custom_token,
                    "read_fields",
                    &json!({"item_ref":custom_id,"field_ids":[field]}),
                    now
                )
                .unwrap_err()
                .to_string(),
                "INACCESSIBLE"
            );
        }
        assert_eq!(
            access(
                &mut v,
                custom_token,
                "list_authorized_items",
                &json!({}),
                now
            )?["items"],
            json!([])
        );
        let bodies: Vec<String> = v
            .conn
            .prepare("SELECT body FROM grants")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        assert!(bodies
            .iter()
            .all(|body| !body.contains(id) && !body.contains(token)));
        drop(v);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
