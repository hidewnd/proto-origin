use super::*;

fn setup() -> Result<(PathBuf, Vault, String)> {
    let root = std::env::temp_dir().join(format!("protoorigin-vault-test-{}", uuid()));
    let creation = Vault::prepare("fixture-password")?;
    let recovery = creation.recovery().to_owned();
    let vault = creation.finish(&root)?;
    Ok((root, vault, recovery))
}
fn token(name: &str, secret: &str) -> Value {
    json!({"kind":"token","name":name,"alias":"find-alias","notes":"find-notes","fields":[{"id":"token","label":"Token","mode":"secret","value":secret}]})
}
fn save(v: &mut Vault, item: Value) -> Result<String> {
    Ok(v.command("save", &json!({"item":item}))?["id"]
        .as_str()
        .unwrap()
        .into())
}
fn remote(v: &Vault, id: &str, version: i64) -> Result<RemoteRecord> {
    Ok(RemoteRecord {
        id: id.into(),
        body: v
            .conn
            .query_row("SELECT body FROM records WHERE id=?1", [id], |r| r.get(0))?,
        version,
        source: "other-device".into(),
    })
}

#[test]
fn local_raw_fields_masking_search_categories_and_recycle() -> Result<()> {
    let (root, mut v, _) = setup()?;
    let category = v.command("category_save", &json!({"name":"private-category-fixture"}))?["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut item = token("private-name-fixture", "  secret-only-needle\nlast\n");
    item["category"] = json!(category);
    let id = save(&mut v, item)?;
    assert_eq!(
        v.field(&id, "token")?,
        Some("  secret-only-needle\nlast\n".into())
    );
    let detail = v.command("detail", &json!({"id":id}))?;
    assert_eq!(detail["fields"][0]["value"], Value::Null);
    assert_eq!(detail["fields"][0]["present"], true);
    assert_eq!(
        v.command("detail", &json!({"id":id,"edit":true}))?["fields"][0]["value"],
        "  secret-only-needle\nlast\n"
    );
    for query in ["find-alias", "find-notes", "private-category-fixture"] {
        assert_eq!(
            v.command("list", &json!({"category":"all","query":query}))?["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    assert!(
        v.command("list", &json!({"query":"secret-only-needle"}))?["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    v.command("trash", &json!({"id":id,"trashed":true}))?;
    assert_eq!(
        v.command("list", &json!({"category":"trash"}))?["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    v.command("category_delete", &json!({"id":category}))?;
    v.command("trash", &json!({"id":id,"trashed":false}))?;
    assert_eq!(v.item(&id)?.category, None);
    let custom_id = uuid();
    let custom = save(
        &mut v,
        json!({"kind":"custom","name":"custom","fields":[{"id":custom_id,"label":"before","mode":"secret","value":""}]}),
    )?;
    let mut edit = serde_json::to_value(v.item(&custom)?)?;
    edit["fields"][0]["label"] = json!("after");
    save(&mut v, edit)?;
    assert!(v.item(&custom)?.field_ids().contains(&custom_id));
    assert_eq!(v.field(&custom, &custom_id)?, Some(String::new()));
    let db = db_path(&root, &v.instance)?;
    let backup = root.join("fixture.backup");
    v.backup(&backup)?;
    for path in [
        db.clone(),
        PathBuf::from(format!("{}-wal", db.display())),
        backup,
    ] {
        if path.exists() {
            let bytes = fs::read(path)?;
            for needle in [
                "private-name-fixture",
                "private-category-fixture",
                "secret-only-needle",
                "find-notes",
            ] {
                assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
            }
        }
    }
    drop(v);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn authenticated_backup_old_password_recovery_and_new_instance() -> Result<()> {
    let (root, mut v, recovery) = setup()?;
    let id = save(&mut v, token("backup-fixture", "exact\r\nprivate-key\n"))?;
    let backup = root.join("test.backup");
    v.backup(&backup)?;
    v.command("change_password",&json!({"old_password":"fixture-password","new_password":"new-local-password","confirm":"new-local-password"}))?;
    assert!(Vault::open(&root, &v.instance, "fixture-password").is_err());
    assert!(Vault::open(&root, &v.instance, "new-local-password").is_ok());
    assert!(Restore::preview(&backup, "new-local-password", false).is_err());
    assert!(Restore::preview(&backup, "bad-password", false).is_err());
    let preview = Restore::preview(&backup, "fixture-password", false)?;
    assert_eq!(preview.summary()["active"], 1);
    let restored = preview.finish(&root, None)?;
    assert_ne!(restored.instance, v.instance);
    assert_eq!(restored.id, v.id);
    assert_eq!(
        restored.field(&id, "token")?,
        Some("exact\r\nprivate-key\n".into())
    );
    assert!(meta(&restored.conn, "relay_url").is_err());
    assert_eq!(
        restored
            .conn
            .query_row("SELECT count(*) FROM grants", [], |r| r.get::<_, i64>(0))?,
        0
    );
    assert!(Restore::preview(&backup, &recovery, true)?
        .finish(&root, None)
        .is_err());
    let recovered =
        Restore::preview(&backup, &recovery, true)?.finish(&root, Some("recovered-password"))?;
    assert!(Vault::open(&root, &recovered.instance, "recovered-password").is_ok());
    let mut damaged: Value = serde_json::from_slice(&fs::read(&backup)?)?;
    let mut ciphertext = B64.decode(damaged["body"].as_str().unwrap())?;
    ciphertext[30] ^= 1;
    damaged["body"] = json!(B64.encode(ciphertext));
    fs::write(&backup, serde_json::to_vec(&damaged)?)?;
    assert!(Restore::preview(&backup, &recovery, true).is_err());
    assert_eq!(
        v.field(&id, "token")?,
        Some("exact\r\nprivate-key\n".into())
    );
    let sealed = v.seal("record/a", b"abc")?;
    assert!(v.unseal("record/b", &sealed).is_err());
    drop((v, restored, recovered));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn remote_page_is_atomic_preserves_pending_and_trash_removes_grants() -> Result<()> {
    let (root, mut a, _) = setup()?;
    let b_root = root.join("b");
    let mut b = Vault::join(&b_root, a.pair_material()?, "b-password")?;
    let id = save(&mut a, token("base", "base-secret"))?;
    b.apply_remote(&[remote(&a, &id, 1)?], "page-1")?;
    let scope = json!({"scope":{id.clone():["token"]},"minutes":0});
    let grant = crate::grants::command(&mut b, "mcp_issue", &scope)?;
    a.command("trash", &json!({"id":id,"trashed":true}))?;
    let trashed = remote(&a, &id, 2)?;
    a.command("trash", &json!({"id":id,"trashed":false}))?;
    let restored = remote(&a, &id, 3)?;
    b.apply_remote(&[trashed, restored], "page-3")?;
    assert!(!b.item(&id)?.trashed);
    let access = crate::grants::access(
        &mut b,
        grant["token"].as_str().unwrap(),
        "read_fields",
        &json!({"item_ref":id,"field_ids":["token"]}),
        now(),
    );
    assert!(access.is_err());
    set_meta(&b.conn, "relay_url", "https://fixture.invalid")?;
    let mut local = serde_json::to_value(b.item(&id)?)?;
    local["name"] = json!("local-edit");
    save(&mut b, local)?;
    let mut remote_item = serde_json::to_value(a.item(&id)?)?;
    remote_item["name"] = json!("remote-edit");
    save(&mut a, remote_item)?;
    b.apply_remote(&[remote(&a, &id, 4)?], "page-4")?;
    assert_eq!(b.item(&id)?.name, "local-edit");
    assert_eq!(
        b.conn
            .query_row("SELECT version FROM conflicts WHERE id=?1", [&id], |r| r
                .get::<_, i64>(0))?,
        4
    );
    let newer_grant = crate::grants::command(&mut b, "mcp_issue", &scope)?;
    a.command("trash", &json!({"id":id,"trashed":true}))?;
    let middle_trash = remote(&a, &id, 5)?;
    a.command("trash", &json!({"id":id,"trashed":false}))?;
    let middle_restore = remote(&a, &id, 6)?;
    let latest = remote(&a, &id, 7)?;
    // 模拟推送 409 已保存较新冲突，分页随后才到达中间的删除与恢复。
    b.conn.execute(
        "UPDATE conflicts SET body=?1,version=7 WHERE id=?2",
        params![latest.body, id],
    )?;
    b.apply_remote(&[middle_trash, middle_restore], "page-6")?;
    assert_eq!(
        b.conn
            .query_row("SELECT version FROM conflicts WHERE id=?1", [&id], |r| r
                .get::<_, i64>(0))?,
        7
    );
    assert!(crate::grants::access(
        &mut b,
        newer_grant["token"].as_str().unwrap(),
        "read_fields",
        &json!({"item_ref":id,"field_ids":["token"]}),
        now()
    )
    .is_err());
    let next = save(&mut a, token("next", "next-secret"))?;
    let good = remote(&a, &next, 1)?;
    let bad = RemoteRecord {
        id: uuid(),
        body: "bad-ciphertext".into(),
        version: 1,
        source: "source".into(),
    };
    assert!(b
        .apply_remote(&[good.clone(), bad], "must-not-advance")
        .is_err());
    assert!(b.item(&next).is_err());
    assert_eq!(meta(&b.conn, "cursor")?, "page-6");
    b.conn.execute_batch("CREATE TRIGGER reject_cursor BEFORE UPDATE ON meta WHEN NEW.key='cursor' BEGIN SELECT RAISE(ABORT,'fixture cursor failure'); END;")?;
    assert!(b.apply_remote(&[good], "write-failure").is_err());
    assert!(b.item(&next).is_err());
    assert_eq!(meta(&b.conn, "cursor")?, "page-6");
    b.conn.execute_batch("DROP TRIGGER reject_cursor;")?;
    assert_eq!(
        b.conn.query_row(
            "SELECT count(*) FROM pending WHERE record_id=?1",
            [id],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    drop((a, b));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn preparation_and_invalid_parameters_do_not_publish_vault() -> Result<()> {
    let root = std::env::temp_dir().join(format!("protoorigin-invalid-{}", uuid()));
    Vault::prepare("password")?;
    assert!(Vault::catalog(&root)?.is_empty());
    assert!(Vault::open(&root, "../outside", "x").is_err());
    assert!(Vault::prepare("").is_err());
    Ok(())
}

#[test]
fn backup_authenticates_both_wraps_whichever_credential_is_used() -> Result<()> {
    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("backup-original-password")?;
    let recovery = Zeroizing::new(creation.recovery().to_owned());
    let mut vault = creation.finish(root.path())?;
    let id = save(
        &mut vault,
        token("backup-wrap-fixture", "backup-wrap-test-only"),
    )?;
    let backup = root.path().join("original.backup");
    vault.backup(&backup)?;
    let original: Value = serde_json::from_slice(&fs::read(&backup)?)?;
    let original_password = meta(&vault.conn, "password_wrap")?;
    let original_recovery = meta(&vault.conn, "recovery_wrap")?;
    let original_records = vault.all_records()?;
    let original_catalog = Vault::catalog(root.path())?;

    let donor_setup = Vault::prepare("unrelated-donor-password")?;
    let donor = donor_setup.finish(&root.path().join("donor"))?;
    let donor_password: Value = serde_json::from_str(&meta(&donor.conn, "password_wrap")?)?;
    let donor_recovery: Value = serde_json::from_str(&meta(&donor.conn, "recovery_wrap")?)?;

    let mut changed_recovery = original.clone();
    changed_recovery["recovery_wrap"] = donor_recovery;
    let changed_recovery_path = root.path().join("changed-recovery.backup");
    fs::write(
        &changed_recovery_path,
        serde_json::to_vec(&changed_recovery)?,
    )?;
    let password_rejects_changed_recovery =
        Restore::preview(&changed_recovery_path, "backup-original-password", false).is_err();

    let mut changed_password = original;
    changed_password["password_wrap"] = donor_password;
    let changed_password_path = root.path().join("changed-password.backup");
    fs::write(
        &changed_password_path,
        serde_json::to_vec(&changed_password)?,
    )?;
    let recovery_rejects_changed_password =
        Restore::preview(&changed_password_path, &recovery, true).is_err();

    assert_eq!(meta(&vault.conn, "password_wrap")?, original_password);
    assert_eq!(meta(&vault.conn, "recovery_wrap")?, original_recovery);
    assert_eq!(vault.all_records()?, original_records);
    assert_eq!(Vault::catalog(root.path())?, original_catalog);
    assert_eq!(
        vault.field(&id, "token")?,
        Some("backup-wrap-test-only".into())
    );
    assert_eq!(
        (
            password_rejects_changed_recovery,
            recovery_rejects_changed_password
        ),
        (true, true),
        "无论使用哪种凭据，另一份被替换的封装也必须导致恢复预览拒绝"
    );
    // 原始导出仍须能用两种凭据恢复，且保留导出时两份封装。
    let restored =
        Restore::preview(&backup, "backup-original-password", false)?.finish(root.path(), None)?;
    assert_eq!(meta(&restored.conn, "password_wrap")?, original_password);
    assert_eq!(meta(&restored.conn, "recovery_wrap")?, original_recovery);
    assert!(Restore::preview(&backup, &recovery, true)?
        .finish(root.path(), Some("recovered-wrap-password"))
        .is_ok());
    Ok(())
}

#[test]
fn recovery_credential_export_restores_matching_backup_and_rejects_invalid_files() -> Result<()> {
    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("recovery-file-test-password")?;
    let key_file = root.path().join("recovery.pokey");
    creation.export_recovery(&key_file)?;
    creation.export_recovery(&key_file)?;
    assert!(creation
        .export_recovery(&root.path().join("missing/key.pokey"))
        .is_err());
    let mut vault = creation.finish(&root.path().join("source"))?;
    let item_id = save(&mut vault, token("Recovered item", "recovery-file-secret"))?;
    let backup = root.path().join("source.pobackup");
    vault.backup(&backup)?;
    let restored = Restore::preview_recovery_file(&backup, &key_file)?
        .finish(&root.path().join("restored"), Some("new-recovery-password"))?;
    assert_eq!(restored.id, vault.id);
    assert_eq!(
        restored.field(&item_id, "token")?,
        Some("recovery-file-secret".into())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key_file)?.permissions().mode() & 0o777, 0o600);
    }
    let bytes = Zeroizing::new(fs::read(&key_file)?);
    let mut credential: Value = serde_json::from_slice(&bytes)?;
    credential["vault_id"] = json!(uuid());
    fs::write(&key_file, serde_json::to_vec(&credential)?)?;
    assert!(Restore::preview_recovery_file(&backup, &key_file).is_err());
    credential["vault_id"] = json!(vault.id);
    credential["format"] = json!(99);
    fs::write(&key_file, serde_json::to_vec(&credential)?)?;
    assert!(Restore::preview_recovery_file(&backup, &key_file).is_err());
    credential["format"] = json!(1);
    credential["recovery"] = json!("invalid");
    fs::write(&key_file, serde_json::to_vec(&credential)?)?;
    assert!(Restore::preview_recovery_file(&backup, &key_file).is_err());
    fs::write(&key_file, b"invalid JSON")?;
    assert!(Restore::preview_recovery_file(&backup, &key_file).is_err());
    assert!(Restore::preview_recovery_file(&backup, &root.path().join("missing.pokey")).is_err());
    Ok(())
}

#[test]
fn trash_permanent_delete_and_empty_keep_active_items() -> Result<()> {
    let (root, mut v, _) = setup()?;
    let active = save(&mut v, token("active", "active-secret"))?;
    let deleted = save(&mut v, token("deleted", "deleted-secret"))?;
    assert!(v.command("trash_delete", &json!({"id":active})).is_err());
    v.command("trash", &json!({"id":deleted,"trashed":true}))?;
    assert!(v.item(&deleted)?.trashed_at.is_some());
    assert_eq!(
        v.command("trash_delete", &json!({"id":deleted}))?["removed"],
        1
    );
    assert!(v.item(&deleted).is_err());
    let (_, body, _) = v
        .all_records()?
        .into_iter()
        .find(|(id, _, _)| id == &deleted)
        .unwrap();
    assert_eq!(
        v.decode_record(&deleted, &body)?,
        json!({"type":"deleted","data":{"id":deleted}})
    );
    assert!(v
        .command("trash", &json!({"id":deleted,"trashed":false}))
        .is_err());
    let other = save(&mut v, token("other", "other-secret"))?;
    v.command("trash", &json!({"id":other,"trashed":true}))?;
    assert_eq!(v.command("trash_empty", &json!({}))?["removed"], 1);
    assert_eq!(v.command("trash_empty", &json!({}))?["removed"], 0);
    assert!(v.item(&active).is_ok());
    assert!(v.item(&other).is_err());
    let backup = root.join("with-deletions.backup");
    v.backup(&backup)?;
    let preview = Restore::preview(&backup, "fixture-password", false)?;
    assert_eq!(preview.summary()["active"], 1);
    assert_eq!(preview.summary()["trashed"], 0);
    let restored = preview.finish(&root.join("restored"), None)?;
    assert!(restored.item(&active).is_ok());
    assert!(restored.item(&deleted).is_err());
    assert!(restored.item(&other).is_err());
    drop(restored);
    drop(v);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn trash_retention_preserves_legacy_items_and_deletion_survives_remote_edits() -> Result<()> {
    let (root, mut v, _) = setup()?;
    let id = save(&mut v, token("retention", "expired-secret"))?;
    v.command("trash", &json!({"id":id,"trashed":true}))?;
    let at = v.item(&id)?.trashed_at.unwrap();
    assert_eq!(v.cleanup_trash(0, at + 100 * 86400)?, 0);
    assert_eq!(v.cleanup_trash(30, at + 30 * 86400 - 1)?, 0);
    let stale = remote(&v, &id, 4)?;
    set_meta(
        &v.conn,
        "sync_inflight",
        &json!({"id":id,"body":stale.body,"op":uuid(),"base":0}).to_string(),
    )?;
    set_meta(&v.conn, "relay_url", "https://qa.invalid")?;
    assert_eq!(v.cleanup_trash(30, at + 30 * 86400)?, 1);
    let inflight: i64 = v.conn.query_row(
        "SELECT count(*) FROM meta WHERE key='sync_inflight'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(inflight, 0);
    assert_eq!(v.cleanup_trash(30, at + 30 * 86400)?, 0);
    let expired_logs: i64 = v.conn.query_row(
        "SELECT count(*) FROM operation_audit WHERE action='trash_expire'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(expired_logs, 1);
    v.apply_remote(&[stale], "4")?;
    assert!(v.item(&id).is_err());
    let body: String = v
        .conn
        .query_row("SELECT body FROM records WHERE id=?1", [&id], |r| r.get(0))?;
    assert_eq!(v.decode_record(&id, &body)?["type"], "deleted");
    let queued: i64 = v.conn.query_row(
        "SELECT count(*) FROM pending WHERE record_id=?1",
        [&id],
        |r| r.get(0),
    )?;
    assert_eq!(queued, 1);
    let deletion = remote(&v, &id, 5)?;
    v.apply_remote(&[deletion], "5")?;
    assert!(v.item(&id).is_err());
    let queued: i64 = v.conn.query_row(
        "SELECT count(*) FROM pending WHERE record_id=?1",
        [&id],
        |r| r.get(0),
    )?;
    assert_eq!(queued, 0);

    let legacy = save(&mut v, token("legacy", "legacy-secret"))?;
    let mut item = v.item(&legacy)?;
    item.trashed = true;
    item.trashed_at = None;
    let tx = v.conn.transaction()?;
    write_record(&tx, &v.key, &v.id, &legacy, &Record::Item(item))?;
    tx.commit()?;
    assert_eq!(v.cleanup_trash(30, at + 100 * 86400)?, 0);
    assert_eq!(v.item(&legacy)?.trashed_at, Some(at + 100 * 86400));
    v.command("trash", &json!({"id":legacy,"trashed":false}))?;
    assert!(v.item(&legacy)?.trashed_at.is_none());
    drop(v);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn category_reorder_and_uncategorized_rename_persist_encrypted() -> Result<()> {
    let (root, mut v, _) = setup()?;
    let c1 = v.command("category_save", &json!({"name": "cat-alpha"}))?["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let c2 = v.command("category_save", &json!({"name": "cat-beta"}))?["id"]
        .as_str()
        .unwrap()
        .to_owned();

    v.command(
        "category_reorder",
        &json!({"order": [&c2, "uncategorized", &c1, "missing-id", &c2]}),
    )?;
    let list = v.command("list", &json!({}))?;
    assert_eq!(list["category_order"], json!([&c2, "uncategorized", &c1]));
    let cat_ids: Vec<&str> = list["categories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(cat_ids, vec![c2.as_str(), c1.as_str()]);

    let c3 = v.command("category_save", &json!({"name": "cat-gamma"}))?["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let list = v.command("list", &json!({}))?;
    assert_eq!(
        list["category_order"],
        json!([&c2, "uncategorized", &c1, &c3])
    );

    v.command("category_delete", &json!({"id": &c2}))?;
    let list = v.command("list", &json!({}))?;
    assert_eq!(list["category_order"], json!(["uncategorized", &c1, &c3]));

    v.command(
        "category_save",
        &json!({"id": "uncategorized", "name": "  待归档凭证  "}),
    )?;
    let list = v.command("list", &json!({}))?;
    assert_eq!(list["uncategorized_name"], json!("待归档凭证"));

    let instance = v.instance.clone();
    let db = db_path(&root, &instance)?;
    drop(v);
    let raw = fs::read(db)?;
    assert!(!raw.windows("待归档凭证".len()).any(|w| w == "待归档凭证".as_bytes()));

    let mut v = Vault::open(&root, &instance, "fixture-password")?;
    let list = v.command("list", &json!({}))?;
    assert_eq!(list["uncategorized_name"], json!("待归档凭证"));
    assert_eq!(list["category_order"], json!(["uncategorized", &c1, &c3]));

    v.command("category_save", &json!({"id": "uncategorized", "name": ""}))?;
    let list = v.command("list", &json!({}))?;
    assert_eq!(list["uncategorized_name"], Value::Null);

    drop(v);
    fs::remove_dir_all(root)?;
    Ok(())
}
