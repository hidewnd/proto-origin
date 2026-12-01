use super::*;

fn new_unlocked(root: &Path) -> Result<Engine> {
    let creation = Vault::prepare("qa-only-master-password")?;
    let recovery = Zeroizing::new(creation.recovery().to_owned());
    let vault = creation.finish(root, &recovery)?;
    let mut engine = Engine::new(root.to_owned())?;
    engine.activate(vault)?;
    Ok(engine)
}

#[test]
fn vault_switcher_exposes_only_numbered_choices_before_and_after_unlock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let empty = Engine::new(root.path().to_owned())?.status()?;
    assert_eq!(empty["vault_count"], 0);
    assert!(empty["current_index"].is_null());

    let mut engine = new_unlocked(root.path())?;
    let first = engine.vault.as_ref().unwrap().instance.clone();
    let second = Vault::prepare("other-qa-only-password")?;
    let recovery = Zeroizing::new(second.recovery().to_owned());
    engine.activate(second.finish(root.path(), &recovery)?)?;
    let opened = engine.status()?;
    let second_index = opened["current_index"].as_u64().unwrap();
    let catalog = Vault::catalog(root.path())?;
    let first_index = catalog.iter().position(|v| v["instance"] == first).unwrap();
    assert_ne!(first_index as u64, second_index);

    engine.lock()?;
    let locked = engine.status()?;
    for status in [&opened, &locked] {
        assert_eq!(status["vault_count"], 2);
        assert_eq!(status["current_index"], second_index);
        for key in ["vaults", "current", "relay_default"] {
            assert!(status.get(key).is_none(), "界面状态泄露字段 {key}");
        }
        let payload = status.to_string();
        for vault in &catalog {
            for key in ["id", "instance"] {
                assert!(!payload.contains(vault[key].as_str().unwrap()));
            }
        }
    }
    assert!(locked.get("bridge_path").is_none());
    assert!(opened["bridge_path"]
        .as_str()
        .unwrap()
        .ends_with("protoorigin-mcp"));
    assert!(engine.command("select", &json!({"index": 2})).is_err());
    assert_eq!(engine.status()?["current_index"], second_index);
    engine.command("select", &json!({"index": first_index}))?;
    assert!(engine.vault.is_none());
    assert!(engine
        .command("unlock", &json!({"password": "other-qa-only-password"}))
        .is_err());
    engine.command("unlock", &json!({"password": "qa-only-master-password"}))?;
    assert_eq!(engine.vault.as_ref().unwrap().instance, first);
    assert_eq!(engine.status()?["current_index"], first_index);
    Ok(())
}

#[test]
fn default_restart_requires_password_and_idle_mcp_never_refreshes_activity() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = new_unlocked(root.path())?;
    assert_eq!(engine.status()?["preferences"]["verify_start"], true);
    let restarted = Engine::new(root.path().to_owned())?;
    assert!(restarted.vault.is_none());
    drop(restarted);
    let item = engine.command("save", &json!({"item":{"kind":"token","name":"state QA test credential","fields":[{"id":"token","label":"Token","mode":"secret","value":"QA-ONLY-NOT-A-REAL-SECRET"}]}}))?;
    let id = item["id"].as_str().unwrap();
    let grant = engine.command("mcp_issue", &json!({"scope":{id:["token"]},"minutes":0}))?;
    let token = Zeroizing::new(grant["token"].as_str().unwrap().to_owned());
    engine.command("preferences", &json!({"idle_minutes":1}))?;
    let last_activity = Instant::now() - Duration::from_secs(59);
    engine.last_activity = last_activity;
    assert!(engine
        .access(
            &token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":["token"]})
        )
        .is_ok());
    assert_eq!(
        engine.last_activity, last_activity,
        "MCP 读取不能延长用户活跃时间"
    );
    engine.last_activity = Instant::now() - Duration::from_secs(61);
    assert_eq!(
        engine
            .access(
                &token,
                "read_fields",
                &json!({"item_ref":id,"field_ids":["token"]})
            )
            .unwrap_err()
            .to_string(),
        "VAULT_LOCKED"
    );
    assert!(engine.vault.is_none());
    assert!(engine.settings.require_password);
    assert!(engine.fresh_token_hash.is_none());
    assert_eq!(
        engine
            .access(&token, "list_authorized_items", &json!({}))
            .unwrap_err()
            .to_string(),
        "VAULT_LOCKED"
    );
    assert!(Engine::new(root.path().to_owned())?.vault.is_none());
    let instance = engine.settings.current.as_deref().unwrap();
    let conn = rusqlite::Connection::open(crate::vault::db_path(root.path(), instance)?)?;
    let locked: i64 = conn.query_row(
        "SELECT count(*) FROM access_audit WHERE result='locked' AND grant_id IS NULL",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(locked, 2, "两次锁定拒绝应留下不识别授权的审计结果");
    Ok(())
}

struct IsolatedKeychainItem(String);
impl Drop for IsolatedKeychainItem {
    fn drop(&mut self) {
        if let Err(error) = native::secret_delete(&self.0) {
            eprintln!("QA 隔离钥匙串项清理失败：{error}");
        }
    }
}

/// 只在单独进程里使用临时 PROTOORIGIN_HOME 运行，不修改环境或用户默认密钥库。
#[test]
#[ignore = "真实 macOS Keychain QA；必须使用唯一 PROTOORIGIN_HOME 并 --test-threads=1"]
fn native_auto_unlock_keychain_lifecycle_qa() -> Result<()> {
    let root = PathBuf::from(
        std::env::var_os("PROTOORIGIN_HOME").context("QA 需要临时 PROTOORIGIN_HOME")?,
    );
    let name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if root.parent() != Some(Path::new("/private/tmp"))
        || !name.starts_with("protoorigin-native-qa-")
    {
        bail!("QA 仅允许 /private/tmp/protoorigin-native-qa-* 路径");
    }
    if root.join("device.json").exists() || root.join("vaults").exists() {
        bail!("QA 路径必须没有既有库和设备设置");
    }
    if native::screen_locked() {
        bail!("QA 需要当前 macOS 会话已解锁；不会解锁或锁定真实屏幕");
    }
    let engine = std::sync::Mutex::new(new_unlocked(&root)?);
    let instance = engine
        .lock()
        .unwrap()
        .vault
        .as_ref()
        .unwrap()
        .instance
        .clone();
    let account = auto_account(&instance);
    let _cleanup = IsolatedKeychainItem(account.clone());
    assert!(native::secret_get(&account)?.is_none());
    assert!(Engine::new(root.clone())?.vault.is_none());

    // 先验主密码；错误密码不能改开关，也不能向钥匙串写入自动解锁材料。
    assert!(Engine::configure_startup(
        &engine,
        &json!({"enabled":true,"password":"wrong-qa-password"})
    )
    .is_err());
    assert!(!engine
        .lock()
        .unwrap()
        .settings
        .auto_instances
        .contains(&instance));
    assert!(native::secret_get(&account)?.is_none());
    Engine::configure_startup(
        &engine,
        &json!({"enabled":true,"password":"qa-only-master-password"}),
    )?;
    let saved = Zeroizing::new(native::secret_get(&account)?.context("写成功后应能读取本机材料")?);
    assert_eq!(B64.decode(saved.as_bytes())?.len(), 32);
    let settings: DeviceSettings = serde_json::from_slice(&fs::read(root.join("device.json"))?)?;
    assert!(settings.auto_instances.contains(&instance));
    drop(engine);

    let engine = std::sync::Mutex::new(Engine::new(root.clone())?);
    assert!(
        engine.lock().unwrap().vault.is_some(),
        "启用自动解锁后，正常重启应解锁"
    );
    engine.lock().unwrap().command("lock", &json!({}))?;
    drop(engine);
    let engine = std::sync::Mutex::new(Engine::new(root.clone())?);
    assert!(
        engine.lock().unwrap().vault.is_none(),
        "显式锁定不能通过重开窗口绕过"
    );
    assert!(engine
        .lock()
        .unwrap()
        .command("unlock", &json!({"password":"wrong-qa-password"}))
        .is_err());
    engine
        .lock()
        .unwrap()
        .command("unlock", &json!({"password":"qa-only-master-password"}))?;
    assert!(!engine.lock().unwrap().settings.require_password);
    drop(engine);
    let engine = std::sync::Mutex::new(Engine::new(root.clone())?);
    assert!(
        engine.lock().unwrap().vault.is_some(),
        "主密码解锁之后应重新遵循自动解锁偏好"
    );
    drop(engine);

    native::secret_delete(&account)?;
    let engine = std::sync::Mutex::new(Engine::new(root.clone())?);
    assert!(engine.lock().unwrap().vault.is_none());
    assert!(engine.lock().unwrap().status()?["notice"]
        .as_str()
        .unwrap_or_default()
        .contains("钥匙串"));
    engine
        .lock()
        .unwrap()
        .command("unlock", &json!({"password":"qa-only-master-password"}))?;
    Engine::configure_startup(
        &engine,
        &json!({"enabled":true,"password":"qa-only-master-password"}),
    )?;
    assert!(
        native::secret_get(&account)?.is_some(),
        "开启启动验证前先确认材料确实存在"
    );
    Engine::configure_startup(&engine, &json!({"enabled":false,"password":""}))?;
    assert!(native::secret_get(&account)?.is_none());
    assert_eq!(
        engine.lock().unwrap().status()?["preferences"]["verify_start"],
        true
    );
    drop(engine);
    assert!(Engine::new(root.clone())?.vault.is_none());
    fs::remove_dir_all(&root)?;
    Ok(())
}
