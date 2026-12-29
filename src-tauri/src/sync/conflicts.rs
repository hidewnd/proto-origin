use super::*;

fn remote(v: &Vault, id: &str) -> Result<(Option<Value>, i64, String)> {
    let (body, version, source): (String, i64, String) = v
        .conn
        .query_row(
            "SELECT body,version,source FROM conflicts WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .context("冲突不存在")?;
    Ok((
        if body.is_empty() {
            None
        } else {
            Some(v.decode_record(id, &body)?)
        },
        version,
        source,
    ))
}
fn local(v: &Vault, id: &str) -> Result<Option<Value>> {
    let body: Option<String> = v
        .conn
        .query_row("SELECT body FROM records WHERE id=?1", [id], |r| r.get(0))
        .optional()?;
    body.map(|b| v.decode_record(id, &b)).transpose()
}
fn masked(record: Option<Value>) -> Value {
    let Some(mut record) = record else {
        return Value::Null;
    };
    if record["type"] == "item" {
        if let Some(fields) = record["data"]["fields"].as_array_mut() {
            for f in fields {
                f["present"] = json!(!f["value"].is_null());
                if f["mode"] == "secret" {
                    f["value"] = Value::Null;
                }
            }
        }
    }
    record["data"].take()
}
fn field(record: &Value, key: &str) -> Result<Value> {
    if [
        "name", "alias", "category", "notes", "expires", "trashed", "deleted",
    ]
    .contains(&key)
    {
        return Ok(record["data"][key].clone());
    }
    let fields = record["data"]["fields"].as_array().context("字段不存在")?;
    Ok(fields
        .iter()
        .find(|f| f["id"] == key)
        .context("字段不存在")?["value"]
        .clone())
}
fn diff_fields(local: Option<&Value>, remote: Option<&Value>) -> Vec<String> {
    let (Some(l), Some(r)) = (local, remote) else {
        return vec![];
    };
    if l["type"] != r["type"] {
        return vec![];
    }
    let mut diffs = Vec::new();
    if l["type"] == "category" {
        for key in ["name", "deleted"] {
            if l["data"][key] != r["data"][key] {
                diffs.push(key.to_owned());
            }
        }
        return diffs;
    }
    for key in ["name", "alias", "category", "notes", "expires", "trashed"] {
        if l["data"][key] != r["data"][key] {
            diffs.push(key.to_owned());
        }
    }
    let l_fields = l["data"]["fields"].as_array();
    let r_fields = r["data"]["fields"].as_array();
    let mut ids = Vec::new();
    for list in [l_fields, r_fields].into_iter().flatten() {
        for item in list {
            if let Some(id) = item["id"].as_str() {
                if !ids.iter().any(|existing: &String| existing == id) {
                    ids.push(id.to_owned());
                }
            }
        }
    }
    for id in ids {
        let left = l_fields.and_then(|list| list.iter().find(|f| f["id"] == id));
        let right = r_fields.and_then(|list| list.iter().find(|f| f["id"] == id));
        // 在服务端直接比较未脱敏的密文/字段值，仅向前端返回“哪些字段不同”，不泄露密文。
        if left != right {
            diffs.push(id);
        }
    }
    diffs
}
fn expands_grant(v: &Vault, local: Option<&Value>, next: Option<&Value>) -> Result<bool> {
    let (Some(local), Some(next)) = (local, next) else {
        return Ok(false);
    };
    if local["type"] != "item"
        || next["type"] != "item"
        || local["data"]["category"] == next["data"]["category"]
    {
        return Ok(false);
    }
    crate::grants::category_move_expands_grants(
        &v.conn,
        &v.key,
        &v.id,
        local["data"]["category"].as_str(),
        &serde_json::from_value(next["data"].clone())?,
        vault::now(),
    )
}

pub(super) fn command(v: &mut Vault, action: &str, args: &Value) -> Result<Value> {
    if action == "conflicts" {
        let ids = {
            let mut stmt = v.conn.prepare("SELECT id FROM conflicts ORDER BY id")?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        let mut result = vec![];
        for id in ids {
            let (r, _, source) = remote(v, &id)?;
            let l = local(v, &id)?;
            let kind = l.as_ref().or(r.as_ref()).context("冲突记录缺失")?["type"].clone();
            let diff = diff_fields(l.as_ref(), r.as_ref());
            let grant_conflict = expands_grant(v, l.as_ref(), r.as_ref())?;
            result.push(
                json!({"id":id,"kind":kind,"local":masked(l),"remote":masked(r),"source":source,"diff":diff,"grant_conflict":grant_conflict}),
            );
        }
        return Ok(json!(result));
    }
    let id = text(args, "id")?;
    Uuid::parse_str(id)?;
    let (r, version, _) = remote(v, id)?;
    let l = local(v, id)?;
    if action == "conflict_field" {
        let record = match text(args, "side")? {
            "local" => l.as_ref(),
            "remote" => r.as_ref(),
            _ => bail!("冲突侧无效"),
        }
        .context("所选记录不存在")?;
        return field(record, text(args, "field")?);
    }
    let choice = text(args, "choice")?;
    let mut chosen = match choice {
        "local" => l.clone(),
        "remote" => r.clone(),
        "merge" => {
            let mut merged = l.clone().context("本地记录不存在")?;
            let other = r.as_ref().context("远端不存在，不能合并")?;
            if merged["type"] != other["type"] {
                bail!("记录类型不同，不能合并");
            }
            let choices = args["fields"].as_object().context("缺少字段合并选择")?;
            let category = merged["type"] == "category";
            for (k, side) in choices {
                let from = match side.as_str() {
                    Some("local") => l.as_ref().unwrap(),
                    Some("remote") => other,
                    _ => bail!("合并选择无效"),
                };
                if (category && ["name", "deleted"].contains(&k.as_str()))
                    || (!category
                        && [
                            "kind", "name", "alias", "category", "notes", "expires", "trashed",
                        ]
                        .contains(&k.as_str()))
                {
                    merged["data"][k] = from["data"][k].clone();
                } else {
                    let source = from["data"]["fields"]
                        .as_array()
                        .context("字段不存在")?
                        .iter()
                        .find(|f| f["id"] == *k)
                        .cloned();
                    let fields = merged["data"]["fields"]
                        .as_array_mut()
                        .context("字段不存在")?;
                    if let Some(pos) = fields.iter().position(|f| f["id"] == *k) {
                        if let Some(source) = source {
                            fields[pos] = source;
                        } else {
                            fields.remove(pos);
                        }
                    } else if let Some(source) = source {
                        fields.push(source);
                    } else {
                        bail!("合并字段不存在");
                    }
                }
            }
            Some(merged)
        }
        _ => bail!("冲突解决方式无效"),
    };
    let permanently_deleted = l.as_ref().is_some_and(|r| r["type"] == "deleted")
        || r.as_ref().is_some_and(|r| r["type"] == "deleted");
    if permanently_deleted && !chosen.as_ref().is_some_and(|r| r["type"] == "deleted") {
        bail!("条目已彻底移除，请选择删除标记以完成同步");
    }
    // 审查冲突期间授权可能变化，按最终选择的字段重新核对，保留本机分类仍可合并。
    if expands_grant(v, l.as_ref(), chosen.as_ref())? {
        bail!("CATEGORY_GRANT_CONFLICT");
    }
    let body = if let Some(record) = chosen.as_mut() {
        record["data"]["id"] = json!(id);
        let body = v.seal(
            &format!("record/{id}"),
            &Zeroizing::new(serde_json::to_vec(record)?),
        )?;
        v.decode_record(id, &body)?;
        Some(body)
    } else {
        None
    };
    let tx = v.conn.transaction()?;
    let mut grants = crate::grants::RecordChanges::default();
    if chosen.as_ref().is_none_or(|next| {
        next["type"] == "deleted"
            || l.as_ref()
                .is_some_and(|old| old["data"]["notes"] != next["data"]["notes"])
    }) {
        vault::clear_notes_permission(&tx, id)?;
    }
    // 解决冲突替换该记录所有未确认编辑，新操作以远端当前版本为基础。
    tx.execute("DELETE FROM pending WHERE record_id=?1", [id])?;
    if let Some(body) = body {
        if let Some(mut record) = chosen {
            if record["type"] == "deleted" {
                grants.deleted.insert(id.into());
            } else if record["type"] == "item" {
                if record["data"]["trashed"] == true {
                    grants.trashed.insert(id.into());
                }
                if l.is_none() {
                    grants
                        .added
                        .insert(id.into(), serde_json::from_value(record["data"].take())?);
                }
            }
        }
        tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version",params![id,body,version])?;
        if choice != "remote" {
            tx.execute(
                "INSERT INTO pending(op,record_id,body) VALUES(?1,?2,?3)",
                params![uuid(), id, body],
            )?;
        }
    } else {
        grants.deleted.insert(id.into());
        tx.execute("DELETE FROM records WHERE id=?1", [id])?;
    }
    grants.apply(&tx, &v.key, &v.id)?;
    tx.execute("DELETE FROM conflicts WHERE id=?1", [id])?;
    tx.commit()?;
    Ok(Value::Null)
}
