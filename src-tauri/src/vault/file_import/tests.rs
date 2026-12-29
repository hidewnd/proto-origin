use super::*;

fn preview(v: &mut Vault, paths: &[&Path]) -> Result<Value> {
    let (entries, inspection) =
        inspect_picked(paths.iter().map(|p| p.to_path_buf()).collect(), &|| true)?;
    v.preview_files(entries, inspection)
}

fn commit(v: &mut Vault, preview: &Value, selected: &[usize]) -> Result<Value> {
    let batch = v.take_file_import(&json!({"revision":preview["revision"],"selected":selected}))?;
    let bodies = batch.read_selected(&|| true)?;
    batch.commit(v, bodies, now())
}

fn fixtures() -> Result<(tempfile::TempDir, Vault, PathBuf, PathBuf)> {
    let root = tempfile::tempdir()?;
    let v = Vault::prepare("desktop-import-fixture")?.finish(root.path())?;
    #[cfg(unix)]
    let dir = root.path().canonicalize()?;
    #[cfg(windows)]
    let dir = root.path().to_owned();
    let first = dir.join("first.txt");
    let second = dir.join("second.txt");
    fs::write(&first, "private-fixture-body\n")?;
    fs::write(&second, "other-fixture-body\n")?;
    Ok((root, v, first, second))
}

#[test]
fn desktop_review_edits_metadata_and_commits_one_shared_category() -> Result<()> {
    let (_root, mut v, first, second) = fixtures()?;
    v.set_meta_value("relay_url", "https://fixture.invalid")?;
    let initial = preview(&mut v, &[&first, &second])?;
    assert_eq!(initial["synced"], true);
    assert!(!initial.to_string().contains("fixture-body"));
    let mut files = initial["files"].clone();
    for entry in files.as_array_mut().unwrap() {
        entry["new_category"] = json!("fixture category");
    }
    files[0]["kind"] = json!("token");
    files[0]["name"] = json!("new title");
    files[0]["purpose"] = json!("deployment");
    let updated = v.command(
        "file_import_review",
        &json!({"revision":initial["revision"],"files":files}),
    )?;
    assert!(commit(&mut v, &initial, &[0]).is_err());
    assert_eq!(v.items()?.len(), 0);
    assert!(v.categories()?.is_empty());
    assert!(commit(&mut v, &updated, &[0, 0]).is_err());
    let result = commit(&mut v, &updated, &[0, 1])?;
    assert!(!result.to_string().contains("fixture-body"));
    let one = v.item(result["results"][0]["item_ref"].as_str().unwrap())?;
    let two = v.item(result["results"][1]["item_ref"].as_str().unwrap())?;
    assert_eq!(one.name, "new title");
    assert_eq!(one.category, two.category);
    assert_eq!(one.notes.as_deref(), Some("deployment"));
    assert!(!v.notes_editable(&one)?);
    assert_eq!(v.categories()?.len(), 1);
    assert_eq!(
        v.category_name(one.category.as_deref().unwrap())?
            .as_deref(),
        Some("fixture category")
    );
    assert_eq!(v.summary()?["sync_pending"], 3);
    assert_eq!(
        v.field(&one.id, "token")?.unwrap(),
        fs::read_to_string(first)?
    );
    assert_eq!(
        v.field(&two.id, "body")?.unwrap(),
        fs::read_to_string(second)?
    );
    assert!(commit(&mut v, &updated, &[0]).is_err());
    Ok(())
}

#[test]
fn desktop_batch_rolls_back_categories_items_and_queue_on_failure() -> Result<()> {
    let (_root, mut v, first, second) = fixtures()?;
    v.set_meta_value("relay_url", "https://fixture.invalid")?;
    let mut initial = preview(&mut v, &[&first, &second])?;
    initial["files"][0]["new_category"] = json!("Atomic");
    let updated = v.command("file_import_review", &initial)?;
    v.conn.execute_batch(
        "CREATE TRIGGER reject_last BEFORE INSERT ON pending
        WHEN (SELECT count(*) FROM pending)=2 BEGIN SELECT RAISE(ABORT,'fixture'); END;",
    )?;
    let batch = v.take_file_import(&json!({
        "revision":updated["revision"], "selected":[0,1], "notes_editable":[0,1]
    }))?;
    let bodies = batch.read_selected(&|| true)?;
    assert!(batch.commit(&mut v, bodies, now()).is_err());
    assert!(v.items()?.is_empty());
    assert!(v.categories()?.is_empty());
    assert_eq!(v.summary()?["sync_pending"], 0);
    let count: i64 = v.conn.query_row(
        "SELECT count(*) FROM meta WHERE key GLOB ?1",
        [format!("{NOTES_PERMISSION_PREFIX}*")],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn duplicate_content_names_and_file_identity_are_different_decisions() -> Result<()> {
    let (_root, mut v, first, second) = fixtures()?;
    fs::copy(&first, &second)?;
    let initial = preview(&mut v, &[&first, &first, &second])?;
    assert_eq!(initial["checks"][1]["problem"], "duplicate");
    assert_eq!(initial["checks"][2]["similar"], true);
    assert!(commit(&mut v, &initial, &[1]).is_err());
    let result = commit(&mut v, &initial, &[0])?;
    assert_eq!(result["results"][2], json!({"status":"skipped"}));
    fs::write(&first, "changed")?;
    let mut next = preview(&mut v, &[&first, &second])?;
    assert_eq!(next["checks"][0]["problem"], "name");
    assert_eq!(next["checks"][0]["similar"], false);
    assert_eq!(next["checks"][1]["similar"], true);
    next["files"][0]["name"] = json!("renamed");
    let ready = v.command("file_import_review", &next)?;
    commit(&mut v, &ready, &[0])?;
    assert_eq!(v.items()?.len(), 2);
    Ok(())
}

#[test]
fn desktop_stale_plans_paths_and_new_permissions_fail_closed() -> Result<()> {
    let (root, mut v, first, second) = fixtures()?;
    let mut view = preview(&mut v, &[&first])?;
    view["files"][0]["path"] = json!(second);
    assert!(v.command("file_import_review", &view).is_err());
    fs::write(&first, "replacement")?;
    assert!(commit(&mut v, &view, &[0]).is_err());
    let view = preview(&mut v, &[&first])?;
    v.command("file_import_cancel", &view)?;
    assert!(commit(&mut v, &view, &[0]).is_err());
    let view = preview(&mut v, &[&first])?;
    v.set_meta_value("relay_url", "https://fixture.invalid")?;
    assert!(commit(&mut v, &view, &[0]).is_err());
    let view = preview(&mut v, &[&first])?;
    let grant = crate::grants::command(
        &mut v,
        "mcp_issue",
        &json!({"type_scope":{"note":["name"]},"minutes":0}),
    )?;
    assert!(commit(&mut v, &view, &[0]).is_err());
    let view = preview(&mut v, &[&first])?;
    assert_eq!(view["checks"][0]["grants"][0]["grant_id"], grant["id"]);
    assert!(!view.to_string().contains(grant["token"].as_str().unwrap()));
    assert!(commit(&mut v, &view, &[0]).is_err());
    let instance = v.instance.clone();
    drop(v);
    let mut v = Vault::open(root.path(), &instance, "desktop-import-fixture")?;
    assert!(commit(&mut v, &view, &[0]).is_err());
    assert!(v.items()?.is_empty());
    Ok(())
}

#[test]
fn windows_text_exports_detect_uppercase_extensions_and_utf8_bom() -> Result<()> {
    let (_root, mut v, first, second) = fixtures()?;
    let public = first.with_file_name("办公 设备.PuB");
    let certificate = second.with_file_name("站点 证书.PEM");
    let key = ssh_key::PublicKey::new(ssh_key::public::Ed25519PublicKey([23; 32]).into(), "")
        .to_openssh()
        .unwrap();
    let cert = include_str!("../../../certs/development-ca.pem");
    fs::write(&public, format!("\u{feff}{key} fixture-comment\r\n"))?;
    let original = format!("\u{feff}{cert}");
    fs::write(&certificate, &original)?;
    fs::write(&first, "\u{feff}正文\r\n")?;
    let view = preview(&mut v, &[&public, &certificate, &first])?;
    assert_eq!(view["files"][0]["kind"], "ssh_public_key");
    assert_eq!(view["files"][1]["kind"], "certificate");
    let result = commit(&mut v, &view, &[0, 1, 2])?;
    let items = &result["results"];
    assert_eq!(
        v.field(items[0]["item_ref"].as_str().unwrap(), "public_key")?,
        Some(key)
    );
    let item = v.item(items[1]["item_ref"].as_str().unwrap())?;
    assert_eq!(
        item.find_field_by_key("certificate")
            .unwrap()
            .value
            .as_deref(),
        Some(original.as_str())
    );
    assert_eq!(
        v.field(items[2]["item_ref"].as_str().unwrap(), "body")?
            .as_deref(),
        Some("\u{feff}正文\r\n")
    );
    fs::write(
        &certificate,
        format!("\u{feff}{cert}\n-----BEGIN PRIVATE KEY-----"),
    )?;
    let unsafe_pem = preview(&mut v, &[&certificate])?;
    assert_eq!(unsafe_pem["files"][0]["kind"], "note");
    Ok(())
}

#[test]
fn public_key_requires_a_valid_single_key_and_drops_comments() -> Result<()> {
    let (_root, mut v, first, _second) = fixtures()?;
    let path = first.with_extension("pub");
    let key = ssh_key::PublicKey::new(ssh_key::public::Ed25519PublicKey([23; 32]).into(), "")
        .to_openssh()
        .unwrap();
    for invalid in [
        "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
        "ssh-ed25519 AAAABQ==".into(),
        key.replace("ssh-ed25519", "ssh-rsa"),
        format!("{key}\nsecond fixture"),
    ] {
        fs::write(&path, invalid)?;
        let view = preview(&mut v, &[&path])?;
        assert_eq!(view["checks"][0]["problem"], "public_key");
        assert!(commit(&mut v, &view, &[0]).is_err());
    }
    fs::write(&path, format!("{key} fixture-comment\r\n"))?;
    let view = preview(&mut v, &[&path])?;
    assert_eq!(view["files"][0]["kind"], "ssh_public_key");
    assert!(!view.to_string().contains("fixture-comment"));
    let receipt = commit(&mut v, &view, &[0])?;
    let id = receipt["results"][0]["item_ref"].as_str().unwrap();
    assert_eq!(v.field(id, "public_key")?.unwrap(), key);
    assert_eq!(v.field(id, "private_key")?, None);
    assert!(fs::read_to_string(path)?.contains("fixture-comment"));
    Ok(())
}

#[test]
fn desktop_tls_import_accepts_only_complete_pem_chains_in_the_public_slot() -> Result<()> {
    let (_root, mut v, first, second) = fixtures()?;
    let path = first.with_extension("crt");
    let cert = include_str!("../../../certs/development-ca.pem");
    let invalid_der = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";
    let key = "-----BEGIN PRIVATE KEY-----\nfixture-private\n-----END PRIVATE KEY-----";
    for invalid in [
        key.to_owned(),
        invalid_der.to_owned(),
        format!("{cert}\n{key}"),
        format!("{key}\n{cert}"),
        format!("{cert}\n{invalid_der}"),
        format!("fixture-private\n{cert}"),
        format!("{cert}\nfixture-private"),
        cert.replace("-----END CERTIFICATE-----", ""),
        cert.replace("-----END CERTIFICATE-----", "-----END PRIVATE KEY-----"),
    ] {
        fs::write(&path, invalid)?;
        let view = preview(&mut v, &[&path])?;
        assert_eq!(view["files"][0]["kind"], "certificate");
        assert_eq!(view["checks"][0]["problem"], "certificate");
        assert!(!view.to_string().contains("fixture-private"));
        assert!(commit(&mut v, &view, &[0]).is_err());
    }
    assert!(v.items()?.is_empty());
    let chain = format!("{cert}\n{cert}")
        .replace("\r\n", "\n")
        .replace('\n', "\r\n");
    fs::write(&path, &chain)?;
    let view = preview(&mut v, &[&path])?;
    assert_eq!(view["checks"][0]["problem"], Value::Null);
    let result = commit(&mut v, &view, &[0])?;
    let id = result["results"][0]["item_ref"].as_str().unwrap();
    let item = v.item(id)?;
    assert_eq!(item.template_id(), "certificate");
    assert_eq!(
        item.find_field_by_key("certificate")
            .unwrap()
            .value
            .as_deref(),
        Some(chain.as_str())
    );
    for key in ["private_key", "passphrase"] {
        let field = item.find_field_by_key(key).unwrap();
        assert_eq!(field.mode, "secret");
        assert!(item.projected_value(field).is_none());
    }
    assert_eq!(fs::read_to_string(&path)?, chain);
    let pem = first.with_extension("pem");
    fs::write(&pem, key)?;
    assert_eq!(preview(&mut v, &[&pem])?["files"][0]["kind"], "note");
    fs::write(&pem, cert)?;
    assert_eq!(preview(&mut v, &[&pem])?["files"][0]["kind"], "certificate");
    fs::write(&second, &chain)?;
    let mut view = preview(&mut v, &[&second])?;
    view["files"][0]["kind"] = json!("certificate");
    let revised = v.command("file_import_review", &view)?;
    assert_eq!(revised["checks"][0]["similar"], true);
    Ok(())
}

#[test]
fn identity_is_checked_before_decoding_replacements_and_locks_stop_the_batch() -> Result<()> {
    let (_root, _vault, first, second) = fixtures()?;
    let file = first.to_str().unwrap();
    let (stamp, _) = source::read(file, None, &|| true)?;
    fs::rename(&first, first.with_extension("original"))?;
    fs::write(&first, [0xff, 0xff])?;
    let error = source::read(file, Some(&stamp), &|| true).err().unwrap();
    assert_eq!(error.to_string(), "IMPORT_CHANGED");
    let checks = std::cell::Cell::new(0);
    let read = inspect_picked(vec![first, second], &|| {
        checks.set(checks.get() + 1);
        checks.get() == 1
    });
    assert!(read.is_err_and(|e| e.to_string() == "VAULT_LOCKED"));
    Ok(())
}
