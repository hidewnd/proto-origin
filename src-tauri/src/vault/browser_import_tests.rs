use super::*;

const CSV: &str = "name,url,username,password,note\r\n\
    示例,https://example.test/,alice,\"  qa,\"\"quoted\"\"\r\nend  \",\"private\r\nnote\"\r\n\
    ,https://two.test/path,bob,qa-second,\r\n\
    重复,https://example.test/,alice,qa-new,\r\n\
    无账户,https://skip.test/,,qa-skip,\r\n";

#[test]
fn browser_exports_preserve_exact_values_and_skip_incomplete_rows() -> Result<()> {
    let root = tempfile::tempdir()?;
    let file = root.path().join("test.csv");
    fs::write(&file, format!("\u{feff}{CSV}"))?;
    let data = BrowserImport::read(&file)?;
    assert_eq!(data.skipped, 1);
    assert_eq!(data.logins.len(), 3);
    assert_eq!(data.logins[0].password, "  qa,\"quoted\"\r\nend  ");
    assert_eq!(data.logins[0].notes.as_deref(), Some("private\r\nnote"));
    assert_eq!(data.logins[1].name, "two.test");
    assert!(data.logins[1].notes.is_none());
    let firefox = BrowserImport::parse(
        "\"url\",\"username\",\"password\",\"httpRealm\",\"guid\"\n\
        \"https://test.invalid\",\" my name \",\"qa\"\"value\",\"\",\"id\"",
    )?;
    assert_eq!(firefox.logins[0].username, " my name ");
    assert_eq!(firefox.logins[0].password, "qa\"value");
    let edge = BrowserImport::parse("Password,URL,Username,Notes\nqa,https://site.test,人,备注")?;
    assert_eq!(edge.logins[0].notes.as_deref(), Some("备注"));
    Ok(())
}

#[test]
fn broken_csv_never_returns_partial_rows_or_quotes_the_input() {
    for input in [
        "",
        "name,url,username\nlabel,https://test.invalid,qa",
        "url,username,password,PASSWORD\nsite,user,qa,qa",
        "url,username,password\nsite,user,",
        "url,username,password\nsite,user,qa\nsite,user",
        "url,username,password\nsite,user,\"qa",
        "url,username,password\nsite,user,\"qa\"trailing",
        "url,username,password\nsite,user,q\"a",
    ] {
        let error = BrowserImport::parse(input).err().expect("invalid CSV");
        assert!(error.to_string().starts_with("IMPORT_CSV_"));
        assert!(!error.to_string().contains("qa"));
    }
}

#[test]
fn unreadable_or_oversized_exports_fail_without_truncating_records() -> Result<()> {
    let root = tempfile::tempdir()?;
    let file = root.path().join("test.csv");
    fs::write(&file, b"url,username,password\nsite,account,\xff")?;
    let error = BrowserImport::read(&file).err().expect("invalid UTF-8");
    assert_eq!(error.to_string(), "IMPORT_CSV_READ");
    fs::File::create(&file)?.set_len(MAX_CSV_BYTES + 1)?;
    let error = BrowserImport::read(&file).err().expect("oversized CSV");
    assert_eq!(error.to_string(), "IMPORT_CSV_LIMIT");
    // 大小上限落在中文字符中间时，文件本身仍是合法的 UTF-8。
    let mut text = b"url,username,password\r\nsite,user,".to_vec();
    text.resize(MAX_CSV_BYTES as usize, b'a');
    text.extend_from_slice("中".as_bytes());
    fs::write(&file, text)?;
    let error = BrowserImport::read(&file).err().expect("oversized CSV");
    assert_eq!(error.to_string(), "IMPORT_CSV_LIMIT");
    let mut csv = format!("url,username,password\n{}", "site,user,qa\n".repeat(10_000));
    assert_eq!(BrowserImport::parse(&csv)?.logins.len(), 10_000);
    csv.push_str("one,more,login");
    let error = BrowserImport::parse(&csv).err().expect("too many logins");
    assert_eq!(error.to_string(), "IMPORT_CSV_LIMIT");
    Ok(())
}

#[test]
fn preview_and_selection_do_not_expose_secrets_or_overwrite_existing_logins() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut vault = Vault::prepare("fixture-password")?.finish(root.path())?;
    let category = vault.command("category_save", &json!({"name":"示例"}))?["id"].clone();
    let preview = vault.preview_browser_import(BrowserImport::parse(CSV)?)?;
    assert!(vault.items()?.is_empty());
    assert_eq!(preview["skipped"], 1);
    assert_eq!(preview["rows"][0]["duplicate"], false);
    assert_eq!(preview["rows"][2]["duplicate"], true);
    assert!(!preview.to_string().contains("qa"));
    assert!(!preview.to_string().contains("private"));
    for indices in [
        json!([]),
        json!([0, 0]),
        json!([0, 3]),
        json!([-1]),
        json!(["0"]),
    ] {
        let args = json!({"id":preview["id"],"category":null,"selected":indices});
        assert!(vault.command("browser_import", &args).is_err());
    }
    let args = json!({"id":preview["id"],"category":category,"selected":[0]});
    let mut invalid = args.clone();
    for target in [
        json!(uuid()),
        json!({"name":" "}),
        json!({"name":"长".repeat(101)}),
    ] {
        invalid["category"] = target;
        assert!(vault.command("browser_import", &invalid).is_err());
    }
    assert!(vault.items()?.is_empty());
    let result = vault.command("browser_import", &args)?;
    assert_eq!(result, json!({"count":1,"category":category}));
    assert!(vault.command("browser_import", &args).is_err());
    let items = vault.items()?;
    assert_eq!(items.len(), 1);
    let original = &items[0];
    assert_eq!(original.kind, "login");
    assert_eq!(original.category.as_deref(), category.as_str());
    assert_eq!(original.notes.as_deref(), Some("private\r\nnote"));
    assert_eq!(
        vault.field(&original.id, "password")?.as_deref(),
        Some("  qa,\"quoted\"\r\nend  ")
    );
    let masked = vault.command("detail", &json!({"id":original.id}))?;
    assert!(!masked.to_string().contains("quoted"));
    let preview = vault.preview_browser_import(BrowserImport::parse(CSV)?)?;
    assert_eq!(preview["rows"][0]["duplicate"], true);
    assert_eq!(preview["rows"][1]["duplicate"], false);
    vault.command(
        "browser_import",
        &json!({"id":preview["id"],"category":null,"selected":[2]}),
    )?;
    assert_eq!(vault.items()?.len(), 2);
    assert_eq!(
        vault.field(&original.id, "password")?.as_deref(),
        Some("  qa,\"quoted\"\r\nend  ")
    );
    Ok(())
}

#[test]
fn batch_category_and_sync_queue_rollback_together_then_retry() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut vault = Vault::prepare("fixture-password")?.finish(root.path())?;
    vault.set_meta_value("relay_url", "https://relay.invalid")?;
    let preview = vault.preview_browser_import(BrowserImport::parse(CSV)?)?;
    let args = json!({"id":preview["id"],"category":{"name":"浏览器"},"selected":[0,1]});
    vault.conn.execute_batch(
        "CREATE TEMP TRIGGER fail_third BEFORE INSERT ON records
         WHEN (SELECT count(*) FROM records) = 2 BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )?;
    assert!(vault.command("browser_import", &args).is_err());
    assert!(vault.all_records()?.is_empty());
    assert_eq!(vault.summary()?["sync_pending"], 0);
    vault.conn.execute_batch("DROP TRIGGER fail_third")?;
    let result = vault.command("browser_import", &args)?;
    assert_eq!(result["count"], 2);
    assert_eq!(
        vault
            .category_name(result["category"].as_str().unwrap())?
            .as_deref(),
        Some("浏览器")
    );
    for item in vault.items()? {
        assert_eq!(item.category.as_deref(), result["category"].as_str());
    }
    assert_eq!(vault.summary()?["sync_pending"], 3);
    for (id, body, _) in vault.all_records()? {
        let pending: String = vault.conn.query_row(
            "SELECT body FROM pending WHERE record_id = ?1",
            [&id],
            |r| r.get(0),
        )?;
        assert_eq!(pending, body);
        for value in ["qa-second", "example.test", "https://two.test", "浏览器"] {
            assert!(!body.contains(value));
        }
    }
    Ok(())
}

#[test]
fn cancel_lock_and_success_invalidate_preview_and_only_success_is_audited() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::prepare("fixture-password")?.finish(root.path())?;
    let mut engine = crate::Engine::new(root.path().into())?;
    engine.activate(vault)?;
    let preview = |state: &mut crate::Engine| -> Result<Value> {
        let data = state
            .vault
            .as_mut()
            .unwrap()
            .preview_browser_import(BrowserImport::parse(CSV)?)?;
        Ok(json!({"id":data["id"],"selected":[0],"category":null}))
    };
    let canceled = preview(&mut engine)?;
    engine.command("browser_import_cancel", &canceled)?;
    assert!(engine.command("browser_import", &canceled).is_err());
    let locked = preview(&mut engine)?;
    engine.lock()?;
    assert!(engine.command("browser_import", &locked).is_err());
    engine.command("unlock", &json!({"password":"fixture-password"}))?;
    assert!(engine.command("browser_import", &locked).is_err());
    assert!(engine.vault.as_ref().unwrap().items()?.is_empty());
    let active = preview(&mut engine)?;
    engine.command("browser_import_cancel", &canceled)?;
    engine.command("browser_import", &active)?;
    assert!(engine.command("browser_import", &active).is_err());
    let log = engine.command("operation_log", &json!({}))?;
    assert_eq!(log.to_string().matches("browser_import").count(), 1);
    assert!(!log.to_string().contains("alice"));
    Ok(())
}
