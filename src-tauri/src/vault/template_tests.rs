use super::*;

fn tagged(tag: &str, slot: &str) -> String {
    let raw = uuid();
    format!("{}-{tag}-8{slot}-{}", &raw[..8], &raw[19..])
}
fn custom(fields: Vec<Value>) -> Value {
    json!({"kind":"custom","name":"template fixture","fields":fields})
}
fn field(id: &str, value: &str) -> Value {
    json!({"id":id,"label":"用户自定名称","mode":"text","value":value})
}
fn setup() -> Result<(tempfile::TempDir, Vault)> {
    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("template-fixture")?;
    let recovery = creation.recovery().to_owned();
    let vault = creation.finish(root.path(), &recovery)?;
    Ok((root, vault))
}
fn save(v: &mut Vault, item: Value) -> Result<String> {
    Ok(v.command("save", &json!({"item":item}))?["id"]
        .as_str()
        .unwrap()
        .to_owned())
}
#[test]
fn catalog_all_presets_save_and_keep_legacy_wire_fields() -> Result<()> {
    let (root, mut vault) = setup()?;
    let catalog = item_templates();
    assert_eq!(catalog.as_array().unwrap().len(), 16);
    let mut ids = HashSet::new();
    let mut saved = vec![];
    for template in catalog.as_array().unwrap() {
        assert!(ids.insert(template["id"].as_str().unwrap()));
        assert_eq!(template["label"].as_array().unwrap().len(), 2);
        let name = template["id"].as_str().unwrap();
        let tag = template["tag"].as_str();
        if name == "custom" {
            continue;
        }
        let mut fields = vec![];
        for f in template["fields"].as_array().unwrap() {
            let id = tag
                .map(|tag| tagged(tag, f["slot"].as_str().unwrap()))
                .unwrap_or_else(|| f["key"].as_str().unwrap().to_owned());
            let required = template["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|group| group.as_array().unwrap().contains(&f["key"]));
            fields.push(json!({"id":id,"label":f["label"][0],"mode":f["mode"],"value":if required {"exact\r\nfixture\n"} else {""}}));
        }
        let id = save(
            &mut vault,
            json!({"kind":if tag.is_some(){"custom"}else{name},"name":name,"fields":fields}),
        )?;
        let item = vault.item(&id)?;
        assert_eq!(item.template().map(|t| t.id.as_str()), Some(name));
        let wire = serde_json::to_value(&item)?;
        assert!(wire.get("template").is_none());
        assert!(wire.get("tag").is_none());
        assert!(item.fields.iter().all(|f| f.value.is_some()));
        saved.push((id, wire));
    }
    assert_eq!(
        vault.command("list", &json!({}))?["items"]
            .as_array()
            .unwrap()
            .len(),
        15
    );
    let path = root.path().join("all-templates.backup");
    vault.backup(&path)?;
    let restored = Restore::preview(&path, "template-fixture", false)?.finish(root.path(), None)?;
    for (id, wire) in saved {
        assert_eq!(serde_json::to_value(restored.item(&id)?)?, wire);
    }
    Ok(())
}
#[test]
fn tagged_identity_projection_and_legacy_custom_are_distinct() -> Result<()> {
    let (_root, mut vault) = setup()?;
    let ssid = tagged("70a5", "001");
    let password = tagged("70a5", "003");
    let id = save(
        &mut vault,
        custom(vec![field(&ssid, "Home"), field(&password, " \r\n")]),
    )?;
    let item = vault.item(&id)?;
    assert_eq!(item.fields[1].mode, "secret");
    assert_eq!(item.fields[1].label, "用户自定名称");
    assert_eq!(item.fields[1].value.as_deref(), Some(" \r\n"));
    assert_eq!(vault.field(&id, &password)?.as_deref(), Some(" \r\n"));
    assert_eq!(
        vault.command("detail", &json!({"id":id}))?["fields"][1]["present"],
        true
    );
    let old = uuid();
    let old_id = save(&mut vault, custom(vec![field(&old, "")]))?;
    assert!(vault.item(&old_id)?.template().is_none());
    assert_eq!(vault.field(&old_id, &old)?, Some(String::new()));
    let mut item = vault.item(&id)?;
    item.fields.push(Field {
        id: tagged("70a3", "001"),
        label: "engine".into(),
        mode: "text".into(),
        value: Some("Postgres".into()),
        present: None,
    });
    assert!(item.template().is_none());
    item.fields.pop();
    item.fields.push(Field {
        id: uuid(),
        label: "extra".into(),
        mode: "text".into(),
        value: Some("extra".into()),
        present: None,
    });
    assert_eq!(item.template().unwrap().id, "wifi");
    assert!(templates::role(&tagged("70a5", "fff")).is_none());
    let fake_v4 = ssid.replacen("-8001-", "-4001-", 1);
    assert!(templates::role(&fake_v4).is_none());
    assert!(save(&mut vault, custom(vec![field(&ssid, "")])).is_err());
    // 旧编辑器可保存尚未满足新模板要求的 custom；认证读取和备份必须继续接受它。
    item.fields[0].value = Some(String::new());
    let tx = vault.conn.transaction()?;
    write_record(&tx, &vault.key, &vault.id, &id, &Record::Item(item))?;
    tx.commit()?;
    assert_eq!(vault.item(&id)?.fields[0].value.as_deref(), Some(""));
    Ok(())
}
#[test]
fn tagged_mcp_grants_follow_exact_field_identity() -> Result<()> {
    let (_root, mut vault) = setup()?;
    let ssid = tagged("70a5", "001");
    let password = tagged("70a5", "003");
    let id = save(
        &mut vault,
        custom(vec![
            field(&ssid, "Home"),
            field(&password, " exact\r\nsecret\n"),
        ]),
    )?;
    let grant = crate::grants::command(
        &mut vault,
        "mcp_issue",
        &json!({"scope":{&id:[&password]},"minutes":0}),
    )?;
    let token = grant["token"].as_str().unwrap();
    let read = crate::grants::access(
        &mut vault,
        token,
        "read_fields",
        &json!({"item_ref":id,"field_ids":[password]}),
        now(),
    )?;
    assert_eq!(read["fields"][&password]["value"], " exact\r\nsecret\n");
    assert!(crate::grants::access(
        &mut vault,
        token,
        "read_fields",
        &json!({"item_ref":id,"field_ids":[ssid]}),
        now()
    )
    .is_err());
    let mut item = serde_json::to_value(vault.item(&id)?)?;
    item["fields"][1]["label"] = json!("renamed");
    save(&mut vault, item.clone())?;
    assert!(crate::grants::access(
        &mut vault,
        token,
        "read_fields",
        &json!({"item_ref":id,"field_ids":[password]}),
        now()
    )
    .is_ok());
    let replacement = tagged("70a5", "003");
    item["fields"][1]["id"] = json!(replacement);
    save(&mut vault, item)?;
    for field in [&password, &replacement] {
        assert!(crate::grants::access(
            &mut vault,
            token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":[field]}),
            now()
        )
        .is_err());
    }
    Ok(())
}
