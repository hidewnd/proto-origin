//! 纯本地模板连通验收；所有库和备份均在临时目录，不访问钥匙串或中继。
use anyhow::Result;
use protoorigin::{
    grants,
    vault::{Restore, Vault},
};
use serde_json::{json, Value};
use uuid::Uuid;

const PASSWORD: &str = "QA-template-only-password";
const SECRET: &str = "  QA-only-WiFi-secret\nretain-final-newline\n";

#[test]
fn template_save_mask_grant_restore_and_remote_apply() -> Result<()> {
    let root = tempfile::tempdir()?;
    let setup = Vault::prepare(PASSWORD)?;
    let recovery = setup.recovery().to_owned();
    let mut vault = setup.finish(&root.path().join("source"), &recovery)?;
    let catalog: Value = serde_json::from_str(include_str!("../../ui/templates.json"))?;
    let wifi = catalog
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "wifi")
        .unwrap();
    let mut ssid = String::new();
    let mut password = String::new();
    let mut optional = String::new();
    let fields: Vec<Value> = wifi["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| {
            let random = Uuid::new_v4().to_string();
            let id = format!(
                "{}-{}-8{}-{}",
                &random[..8],
                wifi["tag"].as_str().unwrap(),
                field["slot"].as_str().unwrap(),
                &random[19..]
            );
            let value = match field["key"].as_str().unwrap() {
                "ssid" => {
                    ssid = id.clone();
                    "QA-only-network"
                }
                "password" => {
                    password = id.clone();
                    SECRET
                }
                _ => {
                    optional = id.clone();
                    ""
                }
            };
            json!({"id":id,"label":field["label"][0],"mode":field["mode"],"value":value})
        })
        .collect();
    let id = vault.command(
        "save",
        &json!({"item":{"kind":"custom","name":"QA Wi-Fi","fields":fields}}),
    )?["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(vault.item(&id)?.kind, "custom");
    assert!(vault.item(&id)?.fields.iter().all(|f| f.value.is_some()));
    assert_eq!(vault.field(&id, &password)?.as_deref(), Some(SECRET));
    assert_eq!(vault.field(&id, &optional)?, None);
    let masked = vault.command("detail", &json!({"id":id}))?;
    assert!(!masked.to_string().contains(SECRET));
    let hidden = masked["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == password)
        .unwrap();
    assert_eq!(hidden["present"], true);
    assert_eq!(hidden["value"], Value::Null);
    let blank = masked["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == optional)
        .unwrap();
    assert_eq!(blank["present"], false);
    let listed = vault.command("list", &json!({}))?;
    assert_eq!(listed["items"][0]["template"], "wifi");
    let grant = grants::command(
        &mut vault,
        "mcp_issue",
        &json!({"scope":{&id:[&password,&optional]},"minutes":0}),
    )?;
    let token = grant["token"].as_str().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let authorized = grants::access(&mut vault, token, "list_authorized_items", &json!({}), now)?;
    assert!(!authorized.to_string().contains("QA Wi-Fi"));
    assert!(!authorized.to_string().contains(SECRET));
    let read = grants::access(
        &mut vault,
        token,
        "read_fields",
        &json!({"item_ref":id,"field_ids":[password,optional]}),
        now,
    )?;
    assert_eq!(
        read["fields"][&password],
        json!({"present":true,"value":SECRET})
    );
    assert_eq!(read["fields"][&optional], json!({"present":false}));
    assert_eq!(
        grants::access(
            &mut vault,
            token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":[password,ssid]}),
            now
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    let backup = root.path().join("snapshot.protoorigin");
    vault.backup(&backup)?;
    let restored =
        Restore::preview(&backup, PASSWORD, false)?.finish(&root.path().join("restored"), None)?;
    assert_eq!(restored.field(&id, &password)?.as_deref(), Some(SECRET));
    assert_eq!(restored.field(&id, &optional)?, None);
    let mut peer = Vault::join(&root.path().join("peer"), vault.pair_material()?, PASSWORD)?;
    let body: String =
        vault
            .conn
            .query_row("SELECT body FROM records WHERE id=?1", [&id], |row| {
                row.get(0)
            })?;
    peer.apply_remote(
        &[protoorigin::vault::RemoteRecord {
            id: id.clone(),
            body,
            version: 1,
            source: "QA-local-only".into(),
        }],
        "1",
    )?;
    assert_eq!(peer.field(&id, &password)?.as_deref(), Some(SECRET));
    assert_eq!(
        peer.command("list", &json!({}))?["items"][0]["template"],
        "wifi"
    );
    assert_eq!(
        grants::access(
            &mut peer,
            token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":[password]}),
            now
        )
        .unwrap_err()
        .to_string(),
        "AUTH_INVALID"
    );
    assert!(!grants::command(&mut vault, "audit", &json!({}))?
        .to_string()
        .contains(SECRET));
    Ok(())
}
