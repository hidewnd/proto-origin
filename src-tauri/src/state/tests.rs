use super::*;

fn new_unlocked(root: &Path) -> Result<Engine> {
    let creation = Vault::prepare("qa-only-master-password")?;
    let vault = creation.finish(root)?;
    let mut engine = Engine::new(root.to_owned())?;
    engine.activate(vault)?;
    Ok(engine)
}

#[test]
fn desktop_unchanged_edit_keeps_approvals_and_does_not_enqueue_or_log() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut e = new_unlocked(root.path())?;
    let id = e.command(
        "save",
        &json!({"item":{"kind":"token","name":"Sample",
        "fields":[{"id":"token","label":"Token","mode":"secret","value":"fixture"}]}}),
    )?["id"]
        .clone();
    e.command("mcp_policy_save", &json!({"on_demand":{"enabled":true}}))?;
    let category = e.command("category_save", &json!({"name":"Ops"}))?;
    assert_eq!(category["changed"], true);
    let grants::AccessPlan::Ready(req) = e.prepare_client_access(
        grants::demand::Source::Client("Codex"),
        "",
        "read_fields",
        &json!({"item_ref":id,"field_ids":["name"]}),
    )?
    else {
        panic!()
    };
    e.vault
        .as_ref()
        .unwrap()
        .set_meta_value("relay_url", "https://example.invalid")?;
    let operations = e.command("operation_log", &json!({}))?;
    let item = e.command("detail", &json!({"id":id,"edit":true}))?;
    assert_eq!(e.command("save", &json!({"item":item}))?["changed"], false);
    let unchanged = e.command("category_save", &json!({"name":"Ops","id":category["id"]}))?;
    assert_eq!(unchanged["changed"], false);
    assert_eq!(e.vault.as_ref().unwrap().summary()?["sync_pending"], 0);
    assert_eq!(e.command("operation_log", &json!({}))?, operations);
    assert_eq!(
        e.command("mcp_approvals", &json!({}))?["pending"][0]["id"],
        req["approval_id"]
    );
    Ok(())
}

#[test]
fn login_clipboard_formats_only_credentials_from_an_unlocked_active_item() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = new_unlocked(root.path())?;
    let login = engine.command(
        "save",
        &json!({"item":{"kind":"login","name":"示例","notes":"private","fields":[
            {"id":"password","label":"密码","mode":"secret","value":"  fixture! "},
            {"id":"username","label":"账号","mode":"text","value":"示例@example.test"},
            {"id":"website","label":"站点","mode":"text","value":"https://example.test"}
        ]}}),
    )?;
    let id = login["id"].as_str().unwrap();
    engine.settings.preferences.language = "zh".into();
    assert_eq!(
        *engine.login_clipboard_text(id)?,
        "账号：示例@example.test\n密码：  fixture! "
    );
    engine.settings.preferences.language = "en".into();
    assert_eq!(
        *engine.login_clipboard_text(id)?,
        "Username: 示例@example.test\nPassword:   fixture! "
    );
    let token = engine.command(
        "save",
        &json!({"item":{"kind":"token","name":"other","fields":[
            {"id":"token","label":"Token","mode":"secret","value":"fixture"}
        ]}}),
    )?;
    assert!(engine
        .login_clipboard_text(token["id"].as_str().unwrap())
        .is_err());
    engine.command("trash", &json!({"id":id,"trashed":true}))?;
    assert!(engine.login_clipboard_text(id).is_err());
    engine.lock()?;
    assert!(engine.command("copy_login", &login).is_err());
    Ok(())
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
    engine.activate(second.finish(root.path())?)?;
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
        .ends_with(&format!("protoorigin-mcp{}", std::env::consts::EXE_SUFFIX)));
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

#[test]
fn hello_vault_requires_its_local_method_and_moves_with_recovery() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = Engine::new(root.path().to_owned())?;
    // 这里模拟系统已验证并解封的随机凭据；原生 Hello 的验证界面只能在 Windows 上操作。
    let credential = "synthetic-high-entropy-local-credential";
    let binding = "synthetic-local-only-Hello-ciphertext";
    let generation = engine.generation;
    assert!(engine
        .finish_hello("create_hello", generation, true, credential, binding.into())
        .is_err());
    assert!(engine.creation.is_none());
    let result = engine.finish_hello(
        "create_hello",
        generation,
        false,
        credential,
        binding.into(),
    )?;
    let recovery = result["recovery"].as_str().unwrap();
    assert!(Vault::catalog(root.path())?.is_empty());
    engine.command("create_finish", &json!({"recovery":recovery}))?;
    assert_eq!(engine.status()?["windows_hello"], true);
    let id = engine.command("save", &json!({"item":{"kind":"token","name":"Hello QA","fields":[{"id":"token","label":"Token","mode":"secret","value":"test only"}]}}))?;
    let backup = root.path().join("hello.pobackup");
    engine.vault.as_ref().unwrap().backup(&backup)?;
    let bytes = fs::read_to_string(&backup)?;
    assert_eq!(serde_json::from_str::<Value>(&bytes)?["format"], 1);
    for local in [credential, binding, recovery] {
        assert!(!bytes.contains(local));
    }
    engine.lock()?;
    let mut engine = Engine::new(root.path().to_owned())?;
    assert!(engine.vault.is_none());
    assert_eq!(engine.status()?["windows_hello"], true);
    assert!(engine
        .command("unlock", &json!({"password":credential}))
        .is_err());
    let generation = engine.generation;
    assert!(engine
        .finish_hello("unlock_hello", generation, false, "wrong", binding.into())
        .is_err());
    engine.command("cancel_setup", &json!({}))?;
    assert!(engine
        .finish_hello(
            "unlock_hello",
            generation,
            false,
            credential,
            binding.into()
        )
        .is_err());
    assert!(engine.vault.is_none());
    engine.finish_hello(
        "unlock_hello",
        engine.generation,
        false,
        credential,
        binding.into(),
    )?;
    assert_eq!(
        engine.command("detail", &json!({"id":id["id"]}))?["name"],
        "Hello QA"
    );

    let next_machine = tempfile::tempdir()?;
    let mut next = Engine::new(next_machine.path().to_owned())?;
    next.restore = Some(Restore::preview(&backup, recovery, true)?);
    next.finish_hello(
        "restore_hello",
        next.generation,
        false,
        "new-local-secret",
        "new-device-binding".into(),
    )?;
    assert_eq!(next.status()?["windows_hello"], true);
    assert_eq!(
        next.command("detail", &json!({"id":id["id"]}))?["name"],
        "Hello QA"
    );
    next.lock()?;
    assert!(next
        .finish_hello(
            "unlock_hello",
            next.generation,
            false,
            credential,
            binding.into()
        )
        .is_err());
    next.finish_hello(
        "unlock_hello",
        next.generation,
        false,
        "new-local-secret",
        "new-device-binding".into(),
    )?;
    let password_copy = Restore::preview(&backup, recovery, true)?
        .finish(next_machine.path(), Some("new-master-password"))?;
    assert!(Vault::open(
        next_machine.path(),
        &password_copy.instance,
        "new-master-password"
    )
    .is_ok());
    Ok(())
}

#[test]
fn startup_pin_rechecks_the_switch_and_session_after_hello() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut state = new_unlocked(root.path())?;
    let instance = state.vault.as_ref().unwrap().instance.clone();
    state.lock()?;
    let engine = std::sync::Mutex::new(state);
    let disabled =
        Engine::unlock_startup_hello(&engine, || panic!("开关未关闭时不应弹出 Hello"), || false);
    assert_eq!(disabled.unwrap_err().to_string(), "STARTUP_HELLO_DISABLED");
    engine
        .lock()
        .unwrap()
        .settings
        .auto_instances
        .insert(instance.clone());
    let cancelled = Engine::unlock_startup_hello(&engine, || bail!("HELLO_CANCELLED"), || false);
    assert_eq!(cancelled.unwrap_err().to_string(), "HELLO_CANCELLED");
    let locked = Engine::unlock_startup_hello(&engine, || engine.lock().unwrap().lock(), || false);
    assert_eq!(locked.unwrap_err().to_string(), "HELLO_SESSION_CHANGED");
    let switched_off = Engine::unlock_startup_hello(
        &engine,
        || {
            engine
                .lock()
                .unwrap()
                .settings
                .auto_instances
                .remove(&instance);
            Ok(())
        },
        || false,
    );
    assert_eq!(
        switched_off.unwrap_err().to_string(),
        "STARTUP_HELLO_DISABLED"
    );
    assert!(engine.lock().unwrap().vault.is_none());
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "需要独立的新 PROTOORIGIN_HOME 临时目录，使用真实 Windows DPAPI 和模拟成功的 Hello 验证"]
fn previous_version_saved_key_unlocks_the_password_vault_after_hello() -> Result<()> {
    let root = PathBuf::from(std::env::var_os("PROTOORIGIN_HOME").context("需要隔离的测试目录")?);
    anyhow::ensure!(root
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.starts_with("protoorigin-pin-qa-")));
    fs::create_dir(&root)?; // 必须是本次新建目录，避免读写任何已有库。
    let mut old = new_unlocked(&root)?;
    let vault = old.vault.as_ref().unwrap();
    let instance = vault.instance.clone();
    let account = auto_account(&instance);
    // 重建 0.2.2/0.2.3 的磁盘状态：原库、DPAPI 启动凭据和已关闭的开关。
    native::secret_set(&account, &Zeroizing::new(B64.encode(vault.key.as_ref())))?;
    old.settings.auto_instances.insert(instance.clone());
    old.lock()?;
    drop(old);

    let engine = std::sync::Mutex::new(Engine::new(root.clone())?);
    let status = engine.lock().unwrap().status()?;
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["windows_hello"], false);
    assert_eq!(status["preferences"]["verify_start"], false);
    Engine::unlock_startup_hello(&engine, || Ok(()), || false)?;
    assert_eq!(
        engine.lock().unwrap().vault.as_ref().unwrap().instance,
        instance
    );
    engine.lock().unwrap().lock()?;
    native::secret_delete(&account)?;
    let missing = Engine::unlock_startup_hello(&engine, || Ok(()), || false);
    assert_eq!(missing.unwrap_err().to_string(), "STARTUP_KEY_UNAVAILABLE");
    assert!(engine.lock().unwrap().vault.is_none());
    assert!(Vault::open(&root, &instance, "qa-only-master-password").is_ok());
    Ok(())
}

#[test]
fn creation_finishes_after_save_confirmation_without_retyping_key() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = Engine::new(root.path().to_path_buf())?;
    engine.command(
        "create_prepare",
        &json!({"password":"creation-test-password", "confirm":"creation-test-password"}),
    )?;
    engine.command("create_finish", &json!({}))?;
    assert!(engine.vault.is_some());
    engine.command("cancel_setup", &json!({}))?;
    assert!(engine.command("create_finish", &json!({})).is_err());
    Ok(())
}

#[test]
fn shortcut_hints_default_on_and_persist_without_changing_existing_preferences() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("device.json");
    fs::write(
        &path,
        br#"{"preferences":{"theme":"dark","language":"en"}}"#,
    )?;
    let mut engine = Engine::new(root.path().to_owned())?;
    assert_eq!(engine.status()?["preferences"]["show_shortcut_hints"], true);
    let previous = serde_json::to_value(&engine.settings.preferences)?;
    engine.command("preferences", &json!({"show_shortcut_hints":false}))?;
    let saved: Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert_eq!(saved["preferences"], previous);

    let mut restarted = Engine::new(root.path().to_owned())?;
    let prefs = &restarted.status()?["preferences"];
    assert_eq!(prefs["theme"], "dark");
    assert_eq!(prefs["language"], "en");
    assert_eq!(prefs["show_shortcut_hints"], false);
    assert!(restarted
        .command("preferences", &json!({"show_shortcut_hints":"false"}))
        .is_err());
    restarted.command("preferences", &json!({"show_shortcut_hints":true}))?;
    assert_eq!(
        Engine::new(root.path().to_owned())?.status()?["preferences"]["show_shortcut_hints"],
        true
    );
    Ok(())
}

#[test]
fn trash_preferences_persist_and_validate_retention_days() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = Engine::new(root.path().to_owned())?;
    assert_eq!(engine.status()?["preferences"]["trash_days"], 30);
    engine.command("preferences", &json!({"trash_days":90}))?;
    assert_eq!(
        Engine::new(root.path().to_owned())?.status()?["preferences"]["trash_days"],
        90
    );
    for days in [json!(-1), json!(3651), json!("30"), Value::Null] {
        assert!(engine
            .command("preferences", &json!({"trash_days":days}))
            .is_err());
        assert_eq!(engine.status()?["preferences"]["trash_days"], 90);
    }
    engine.command("preferences", &json!({"trash_days":0}))?;
    assert_eq!(engine.status()?["preferences"]["trash_days"], 0);
    Ok(())
}

#[test]
fn mcp_client_configs_share_the_bridge_path_and_use_secret_input_for_vscode() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = new_unlocked(root.path())?;
    let generic: Value = serde_json::from_str(
        engine
            .command("mcp_config", &json!({"client":"generic"}))?
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(
        generic["mcpServers"]["protoorigin"]["command"],
        engine.status()?["bridge_path"]
    );
    assert!(generic["mcpServers"]["protoorigin"].get("env").is_none());
    let vscode: Value = serde_json::from_str(
        engine
            .command("mcp_config", &json!({"client":"vscode"}))?
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(
        vscode["servers"]["protoorigin"]["command"],
        generic["mcpServers"]["protoorigin"]["command"]
    );
    assert_eq!(vscode["servers"]["protoorigin"]["type"], "stdio");
    assert_eq!(
        vscode["servers"]["protoorigin"]["env"]["PROTOORIGIN_MCP_TOKEN"],
        "${input:protoorigin-token}"
    );
    assert_eq!(vscode["inputs"][0]["password"], true);
    assert_eq!(vscode["inputs"][0]["id"], "protoorigin-token");
    for (client, token) in [
        ("cursor", "${env:PROTOORIGIN_MCP_TOKEN}"),
        ("claude", "${PROTOORIGIN_MCP_TOKEN}"),
    ] {
        let text = engine.command("mcp_config", &json!({"client":client}))?;
        let config: Value = serde_json::from_str(text.as_str().unwrap())?;
        assert_eq!(
            config["mcpServers"]["protoorigin"]["command"],
            engine.status()?["bridge_path"]
        );
        assert_eq!(
            config["mcpServers"]["protoorigin"]["env"]["PROTOORIGIN_MCP_TOKEN"],
            token
        );
    }
    let opencode: Value = serde_json::from_str(
        engine
            .command("mcp_config", &json!({"client":"opencode"}))?
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(opencode["mcp"]["servers"]["protoorigin"]["type"], "local");
    assert_eq!(
        opencode["mcp"]["servers"]["protoorigin"]["command"],
        json!([engine.status()?["bridge_path"]])
    );
    assert_eq!(
        opencode["mcp"]["servers"]["protoorigin"]["environment"]["PROTOORIGIN_MCP_TOKEN"],
        "{env:PROTOORIGIN_MCP_TOKEN}"
    );
    let cherry: Value = serde_json::from_str(
        engine
            .command("mcp_config", &json!({"client":"cherry"}))?
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(cherry, generic);
    let codex = engine.command("mcp_config", &json!({"client":"codex"}))?;
    assert!(codex
        .as_str()
        .unwrap()
        .starts_with("[mcp_servers.protoorigin]\n"));
    assert!(codex
        .as_str()
        .unwrap()
        .contains("env_vars = [\"PROTOORIGIN_MCP_TOKEN\"]"));
    assert!(engine
        .command("mcp_config", &json!({"client":"unsupported"}))
        .is_err());
    assert!(engine
        .command("copy_mcp_config", &json!({"client":"unsupported"}))
        .is_err());
    engine.lock()?;
    assert!(engine
        .command("mcp_config", &json!({"client":"generic"}))
        .is_err());
    Ok(())
}

#[test]
fn mcp_config_preserves_platform_paths_and_only_exports_token_references() -> Result<()> {
    for (bridge, command) in [
        (
            "/Applications/Proto Origin 密钥.app/Contents/MacOS/protoorigin-mcp",
            r#"command = "/Applications/Proto Origin 密钥.app/Contents/MacOS/protoorigin-mcp""#,
        ),
        (
            r"C:\应用\Proto Origin\protoorigin-mcp.exe",
            r#"command = "C:\\应用\\Proto Origin\\protoorigin-mcp.exe""#,
        ),
        (
            "/tmp/quoted \"program\"/line\n\t/protoorigin-mcp",
            r#"command = "/tmp/quoted \"program\"/line\n\t/protoorigin-mcp""#,
        ),
    ] {
        let codex = mcp_config("codex", bridge)?;
        assert_eq!(codex.lines().nth(1), Some(command));
        assert_eq!(
            codex.lines().nth(3),
            Some("env_vars = [\"PROTOORIGIN_MCP_TOKEN\"]")
        );
        let harness = mcp_config("deepseek_harness", bridge)?;
        assert!(harness.starts_with("- insert:\n    - id: mcp-server-protoorigin\n"));
        assert!(harness.contains("name: '@deepseek-ai/dsh-mcp-manager/server'"));
        assert!(harness.contains("serverName: protoorigin\n        transport: stdio"));
        let quoted = harness
            .lines()
            .find_map(|line| line.strip_prefix("        command: "))
            .unwrap();
        assert_eq!(serde_json::from_str::<String>(quoted)?, bridge);
        assert!(harness.contains("        args: []\n        toolCallTimeoutMs: 180000"));
        assert!(!harness.contains("PROTOORIGIN_MCP_TOKEN"));
        for client in [
            "generic",
            "cherry",
            "antigravity",
            "claude_desktop",
            "chatgpt",
            "cursor",
            "claude",
            "vscode",
        ] {
            let text = mcp_config(client, bridge)?;
            let value: Value = serde_json::from_str(&text)?;
            let servers = if client == "vscode" {
                &value["servers"]
            } else {
                &value["mcpServers"]
            };
            assert_eq!(servers["protoorigin"]["command"], bridge);
            assert_eq!(servers["protoorigin"]["args"], json!([]));
        }
    }
    let bridge = r"C:\应用\Proto Origin\protoorigin-mcp.exe";
    let opencode: Value = serde_json::from_str(&mcp_config("opencode", bridge)?)?;
    assert_eq!(
        opencode["mcp"]["servers"]["protoorigin"]["command"],
        json!([bridge])
    );
    let cursor: Value = serde_json::from_str(&mcp_config("cursor", bridge)?)?;
    assert_eq!(cursor["mcpServers"]["protoorigin"]["type"], "stdio");
    assert!(mcp_config("unsupported", "/tmp/protoorigin-mcp").is_err());
    Ok(())
}

#[test]
fn vault_summary_and_delete_cover_locked_unlocked_and_last_vault_paths() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut engine = new_unlocked(root.path())?;
    let first = engine.vault.as_ref().unwrap().instance.clone();

    // 校验已解锁摘要计数（有效条目、回收站、分类、同步绑定状态）。
    engine.command("category_save", &json!({"name":"生产环境"}))?;
    let item1 = engine.command("save", &json!({"item":{"kind":"token","name":"Item A","fields":[{"id":"token","label":"Token","mode":"secret","value":"secret-a"}]}}))?;
    let item2 = engine.command("save", &json!({"item":{"kind":"token","name":"Item B","fields":[{"id":"token","label":"Token","mode":"secret","value":"secret-b"}]}}))?;
    engine.command("trash", &json!({"id":item2["id"],"trashed":true}))?;
    let summary = engine.command("vault_summary", &json!({}))?;
    assert_eq!(summary["active"], 1);
    assert_eq!(summary["trashed"], 1);
    assert_eq!(summary["categories"], 1);
    assert_eq!(summary["sync_bound"], false);
    assert_eq!(summary["sync_pending"], 0);
    assert!(item1["id"].is_string());

    // 新建第二个协议库并激活，保留第一个库处于锁定状态。
    let second_creation = Vault::prepare("second-qa-only-password")?;
    let second_vault = second_creation.finish(root.path())?;
    let second = second_vault.instance.clone();
    engine.activate(second_vault)?;
    engine.settings.auto_instances.insert(first.clone());
    engine.settings.auto_instances.insert(second.clone());
    engine.settings.save(root.path())?;

    let catalog = Vault::catalog(root.path())?;
    assert_eq!(catalog.len(), 2);
    let first_index = catalog.iter().position(|v| v["instance"] == first).unwrap();
    let second_index = catalog.iter().position(|v| v["instance"] == second).unwrap();
    assert_eq!(engine.status()?["current_index"], second_index);

    // 越界索引必须拒绝，且不影响当前解锁会话。
    assert!(engine.command("vault_delete", &json!({"index": 9})).is_err());
    assert!(engine.vault.is_some());
    assert_eq!(Vault::catalog(root.path())?.len(), 2);

    // 在解锁第二个库的状态下删除非当前库（第一个库）：当前库保持解锁，目标库文件及自动解锁记录清除。
    let first_db = crate::vault::db_path(root.path(), &first)?;
    assert!(first_db.exists());
    let deleted_other = engine.command("vault_delete", &json!({"index": first_index}))?;
    assert_eq!(deleted_other["deleted_current"], false);
    assert_eq!(deleted_other["was_unlocked"], false);
    assert_eq!(deleted_other["vault_count"], 1);
    assert!(!first_db.exists());
    assert!(!first_db.with_extension("sqlite-wal").exists());
    assert!(!engine.settings.auto_instances.contains(&first));
    assert_eq!(engine.vault.as_ref().unwrap().instance, second);
    assert_eq!(engine.status()?["vault_count"], 1);
    assert_eq!(engine.status()?["current_index"], 0);

    // 再创建第三个库，测试删除“当前已解锁库”时安全落锁并切换到剩余库且强制验证密码。
    let third_creation = Vault::prepare("third-qa-only-password")?;
    let third_vault = third_creation.finish(root.path())?;
    let third = third_vault.instance.clone();
    engine.activate(third_vault)?;
    let catalog = Vault::catalog(root.path())?;
    let third_index = catalog.iter().position(|v| v["instance"] == third).unwrap();
    let third_db = crate::vault::db_path(root.path(), &third)?;
    let prev_gen = engine.generation;

    let deleted_current = engine.command("vault_delete", &json!({"index": third_index}))?;
    assert_eq!(deleted_current["deleted_current"], true);
    assert_eq!(deleted_current["was_unlocked"], true);
    assert_eq!(deleted_current["vault_count"], 1);
    assert!(engine.vault.is_none());
    assert!(engine.generation > prev_gen);
    assert!(engine.settings.require_password);
    assert!(!third_db.exists());
    assert_eq!(engine.settings.current.as_deref(), Some(second.as_str()));
    assert!(engine.command("vault_summary", &json!({})).is_err());

    // 剩余的第二个库仍可正常通过其主密码解锁。
    engine.command("unlock", &json!({"password": "second-qa-only-password"}))?;
    assert_eq!(engine.vault.as_ref().unwrap().instance, second);

    // 锁定后删除最后一个库：返回空状态且不泄露任何标识。
    engine.lock()?;
    let second_db = crate::vault::db_path(root.path(), &second)?;
    let deleted_last = engine.command("vault_delete", &json!({"index": 0}))?;
    assert_eq!(deleted_last["deleted_current"], true);
    assert_eq!(deleted_last["was_unlocked"], false);
    assert_eq!(deleted_last["vault_count"], 0);
    assert!(!second_db.exists());
    assert!(!engine.settings.auto_instances.contains(&second));
    let empty = engine.status()?;
    assert_eq!(empty["vault_count"], 0);
    assert!(empty["current_index"].is_null());
    assert!(engine.settings.current.is_none());
    Ok(())
}

#[test]
fn touch_id_unlock_rechecks_switch_and_session_after_verify() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut state = new_unlocked(root.path())?;
    let instance = state.vault.as_ref().unwrap().instance.clone();
    assert_eq!(state.status()?["touch_id_enabled"], false);
    state.lock()?;

    let engine = std::sync::Mutex::new(state);
    let disabled = Engine::unlock_touch_id(
        &engine,
        || panic!("未启用触控 ID 时不应弹出系统验证"),
        || false,
    );
    assert_eq!(disabled.unwrap_err().to_string(), "TOUCH_ID_DISABLED");

    {
        let mut guard = engine.lock().unwrap();
        guard.settings.touch_id_instances.insert(instance.clone());
        assert_eq!(guard.status()?["touch_id_enabled"], true);
    }

    let cancelled = Engine::unlock_touch_id(&engine, || bail!("TOUCH_ID_CANCELLED"), || false);
    assert_eq!(cancelled.unwrap_err().to_string(), "TOUCH_ID_CANCELLED");

    let screen_locked = Engine::unlock_touch_id(
        &engine,
        || panic!("屏幕已锁定时不应弹出触控 ID 验证"),
        || true,
    );
    assert_eq!(screen_locked.unwrap_err().to_string(), "SCREEN_LOCKED");

    let session_changed =
        Engine::unlock_touch_id(&engine, || engine.lock().unwrap().lock(), || false);
    assert_eq!(
        session_changed.unwrap_err().to_string(),
        "TOUCH_ID_SESSION_CHANGED"
    );

    let switched_off = Engine::unlock_touch_id(
        &engine,
        || {
            engine
                .lock()
                .unwrap()
                .settings
                .touch_id_instances
                .remove(&instance);
            Ok(())
        },
        || false,
    );
    assert_eq!(switched_off.unwrap_err().to_string(), "TOUCH_ID_DISABLED");
    assert!(engine.lock().unwrap().vault.is_none());

    // 确认删除库时会清理 touch_id_instances 记录。
    {
        let mut guard = engine.lock().unwrap();
        guard.settings.touch_id_instances.insert(instance.clone());
        guard.command("vault_delete", &json!({"index": 0}))?;
        assert!(!guard.settings.touch_id_instances.contains(&instance));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn touch_id_local_encrypted_secret_roundtrip_and_unlock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let state = new_unlocked(root.path())?;
    let instance = state.vault.as_ref().unwrap().instance.clone();
    let raw_key: [u8; 32] = state.vault.as_ref().unwrap().key.as_ref().try_into()?;
    let engine = std::sync::Mutex::new(state);

    // 启用触控 ID：校验主密码与一次模拟验证后，应在本机目录生成密文且不包含明文密钥。
    Engine::configure_touch_id(
        &engine,
        &json!({"enabled": true, "password": "qa-only-master-password"}),
        || Ok(()),
    )?;
    assert_eq!(engine.lock().unwrap().status()?["touch_id_enabled"], true);

    let creds_dir = root.path().join("credentials");
    let entries: Vec<_> = fs::read_dir(&creds_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(entries.len(), 1);
    let cipher_blob = fs::read(entries[0].path())?;
    assert!(!cipher_blob.windows(raw_key.len()).any(|w| w == raw_key));

    // 锁定后通过触控 ID 解锁应成功恢复同一协议库。
    engine.lock().unwrap().lock()?;
    assert!(engine.lock().unwrap().vault.is_none());
    Engine::unlock_touch_id(&engine, || Ok(()), || false)?;
    assert_eq!(
        engine.lock().unwrap().vault.as_ref().unwrap().instance,
        instance
    );

    // 关闭触控 ID 应清理本地加密凭据文件并拒绝再通过触控 ID 解锁。
    Engine::configure_touch_id(&engine, &json!({"enabled": false}), || Ok(()))?;
    assert_eq!(engine.lock().unwrap().status()?["touch_id_enabled"], false);
    assert!(!entries[0].path().exists());
    engine.lock().unwrap().lock()?;
    let after_disable = Engine::unlock_touch_id(&engine, || Ok(()), || false);
    assert_eq!(after_disable.unwrap_err().to_string(), "TOUCH_ID_DISABLED");
    Ok(())
}
