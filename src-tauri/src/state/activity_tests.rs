use super::*;

#[test]
fn operation_history_persists_without_secrets_and_requires_current_vault_unlock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = Engine::new(root.path().to_owned())?;
    let prepared = engine.command(
        "create_prepare",
        &json!({"password":"audit-only-master", "confirm":"audit-only-master"}),
    )?;
    engine.command("create_finish", &json!({"recovery":prepared["recovery"]}))?;
    let item = engine.command(
        "save",
        &json!({"item":{"kind":"token","name":"private-item-name","fields":[
            {"id":"token","label":"Token","mode":"secret","value":"private-token-value"}
        ]}}),
    )?;
    let id = item["id"].as_str().unwrap();
    engine.command("trash", &json!({"id":id,"trashed":true}))?;
    engine.command("trash", &json!({"id":id,"trashed":false}))?;
    let log = engine.command("operation_log", &json!({}))?;
    let actions: Vec<_> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["trash_restore", "trash", "save", "create_finish"]);
    assert!(engine.command("save", &json!({"item":{}})).is_err());
    assert_eq!(engine.command("operation_log", &json!({}))?, log);
    let raw = log.to_string();
    for private in [
        "private-item-name",
        "private-token-value",
        "audit-only-master",
        id,
        prepared["recovery"].as_str().unwrap(),
    ] {
        assert!(!raw.contains(private));
    }
    engine.lock()?;
    assert!(engine.command("operation_log", &json!({})).is_err());
    let mut restarted = Engine::new(root.path().to_owned())?;
    assert!(restarted.command("operation_log", &json!({})).is_err());
    restarted.command("unlock", &json!({"password":"audit-only-master"}))?;
    let persisted = restarted.command("operation_log", &json!({}))?;
    assert_eq!(persisted[0]["action"], "unlock");
    assert_eq!(persisted[1]["action"], "lock");
    assert_eq!(&persisted.as_array().unwrap()[2..], log.as_array().unwrap());

    let other = Vault::prepare("second-audit-password")?;

    restarted.activate(other.finish(root.path())?)?;
    assert_eq!(restarted.command("operation_log", &json!({}))?, json!([]));
    Ok(())
}

#[test]
fn operation_history_initializes_on_existing_vault_and_bounds_display() -> Result<()> {
    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("audit-migration-password")?;

    let vault = creation.finish(root.path())?;
    let instance = vault.instance.clone();
    vault.conn.execute("DROP TABLE operation_audit", [])?;
    drop(vault);
    let vault = Vault::open(root.path(), &instance, "audit-migration-password")?;
    for _ in 0..205 {
        vault.record_operation("save")?;
    }
    assert_eq!(vault.operation_log()?.as_array().unwrap().len(), 200);
    Ok(())
}
