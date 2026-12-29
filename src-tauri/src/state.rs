use crate::{
    grants, native,
    vault::{Creation, Restore, Vault},
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Preferences {
    language: String,
    theme: String,
    density: String,
    idle_minutes: u64,
    grant_minutes: u64,
    trash_days: u64,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: "system".into(),
            theme: "system".into(),
            density: "standard".into(),
            idle_minutes: 5,
            grant_minutes: 180,
            trash_days: 30,
        }
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DeviceSettings {
    preferences: Preferences,
    // 旧版严格校验 preferences 的字段，放在外层可让回退后的客户端继续读取原设置。
    hide_shortcut_hints: bool,
    current: Option<String>,
    auto_instances: BTreeSet<String>,
    touch_id_instances: BTreeSet<String>,
    require_password: bool,
}
impl DeviceSettings {
    fn save(&self, root: &Path) -> Result<()> {
        let target = root.join("device.json");
        let tmp = root.join(format!(".settings-{}", uuid::Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options.open(&tmp)?;
            file.write_all(&serde_json::to_vec(self)?)?;
            file.sync_all()?;
            drop(file);
            crate::paths::publish(&tmp, &target)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

pub struct Engine {
    pub root: PathBuf,
    pub vault: Option<Vault>,
    pub generation: u64,
    pub(crate) approvals: grants::demand::Session,
    settings: DeviceSettings,
    last_activity: Instant,
    creation: Option<Creation>,
    pub(crate) restore: Option<Restore>,
    fresh_token_hash: Option<[u8; 32]>,
    startup_notice: Option<String>,
}
fn arg<'a>(args: &'a Value, name: &str) -> Result<&'a str> {
    args[name]
        .as_str()
        .with_context(|| format!("缺少字段 {name}"))
}
fn mcp_bridge_path() -> Result<String> {
    std::env::current_exe()?
        .with_file_name(format!("protoorigin-mcp{}", std::env::consts::EXE_SUFFIX))
        .into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("MCP 程序路径无法表示为文本"))
}

fn mcp_config(client: &str, bridge: &str) -> Result<String> {
    if client == "codex" {
        // JSON 字符串转义兼容 TOML 基本字符串，保留路径中的空格、非 ASCII 字符与反斜杠。
        let command = serde_json::to_string(bridge)?;
        return Ok(format!(
            "[mcp_servers.protoorigin]\ncommand = {command}\nargs = []\nenv_vars = [\"PROTOORIGIN_MCP_TOKEN\"]\n"
        ));
    }
    if client == "deepseek_harness" {
        // 单独插入服务，避免覆盖用户的 servers 列表。超时覆盖同步审批和最长转发时间。
        let command = serde_json::to_string(bridge)?;
        return Ok(format!(
            "- insert:
    - id: mcp-server-protoorigin
      name: '@deepseek-ai/dsh-mcp-manager/server'
      config:
        serverName: protoorigin
        transport: stdio
        command: {command}
        args: []
        toolCallTimeoutMs: 180000
"
        ));
    }
    let config = match client {
        "generic" | "cherry" | "antigravity" | "claude_desktop" | "chatgpt" => {
            json!({"mcpServers":{"protoorigin":{"command":bridge,"args":[]}}})
        }
        "cursor" => {
            json!({"mcpServers":{"protoorigin":{"type":"stdio","command":bridge,"args":[],"env":{"PROTOORIGIN_MCP_TOKEN":"${env:PROTOORIGIN_MCP_TOKEN}"}}}})
        }
        "opencode" => {
            json!({"mcp":{"servers":{"protoorigin":{"type":"local","command":[bridge],"environment":{"PROTOORIGIN_MCP_TOKEN":"{env:PROTOORIGIN_MCP_TOKEN}"}}}}})
        }
        "claude" => {
            json!({"mcpServers":{"protoorigin":{"command":bridge,"args":[],"env":{"PROTOORIGIN_MCP_TOKEN":"${PROTOORIGIN_MCP_TOKEN}"}}}})
        }
        "vscode" => json!({
            "servers":{"protoorigin":{"type":"stdio","command":bridge,"args":[],"env":{"PROTOORIGIN_MCP_TOKEN":"${input:protoorigin-token}"}}},
            "inputs":[{"id":"protoorigin-token","type":"promptString","description":"ProtoOrigin MCP token","password":true}]
        }),
        _ => bail!("不支持的 MCP 客户端"),
    };
    Ok(serde_json::to_string_pretty(&config)?)
}

fn auto_account(instance: &str) -> String {
    format!("startup/{instance}")
}

fn open_startup_vault(root: &Path, instance: &str) -> Result<Vault> {
    let saved =
        Zeroizing::new(native::secret_get(&auto_account(instance))?.context("缺少本机解锁材料")?);
    let bytes = Zeroizing::new(B64.decode(saved.as_bytes())?);
    let key = bytes.as_slice().try_into().context("本机解锁材料无效")?;
    Vault::open_key(root, instance, key)
}

impl Engine {
    pub fn prefers_english(&self) -> bool {
        match self.settings.preferences.language.as_str() {
            "en" => true,
            "zh" => false,
            _ => native::system_prefers_english(),
        }
    }

    pub(crate) fn export_recovery(&self, path: &Path) -> Result<()> {
        self.creation
            .as_ref()
            .context("请重新开始建库")?
            .export_recovery(path)
    }

    pub fn new(root: PathBuf) -> Result<Self> {
        let mut directory = fs::DirBuilder::new();
        #[cfg(unix)]
        directory.mode(0o700);
        directory.recursive(true).create(&root)?;
        let settings_path = root.join("device.json");
        let (mut settings, mut notice) = match fs::read(&settings_path) {
            Ok(raw) => match serde_json::from_slice::<DeviceSettings>(&raw) {
                Ok(s) => (s, None),
                Err(_) => (
                    DeviceSettings::default(),
                    Some("本机设置文件损坏，请使用主密码解锁".into()),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (DeviceSettings::default(), None),
            Err(e) => return Err(e.into()),
        };
        let vaults = Vault::catalog(&root)?;
        if !vaults
            .iter()
            .any(|v| v["instance"].as_str() == settings.current.as_deref())
        {
            settings.current = vaults
                .first()
                .and_then(|v| v["instance"].as_str())
                .map(str::to_owned);
        }
        let mut vault = None;
        if let Some(instance) = settings.current.as_deref() {
            if settings.auto_instances.contains(instance)
                && !settings.require_password
                && vaults
                    .iter()
                    .any(|v| v["instance"] == instance && v["windows_hello"] == false)
                && !native::screen_locked()
            {
                match open_startup_vault(&root, instance) {
                    Ok(v) => vault = Some(v),
                    Err(_) => notice = Some("钥匙串未能解锁当前库，请输入主密码".into()),
                }
            }
        }
        if let Some(vault) = vault.as_mut() {
            vault.cleanup_trash(settings.preferences.trash_days, crate::vault::now())?;
        }
        Ok(Self {
            root,
            vault,
            generation: 1,
            approvals: Default::default(),
            settings,
            last_activity: Instant::now(),
            creation: None,
            restore: None,
            fresh_token_hash: None,
            startup_notice: notice,
        })
    }
    pub fn activate(&mut self, mut vault: Vault) -> Result<()> {
        vault.cleanup_trash(self.settings.preferences.trash_days, crate::vault::now())?;
        let mut next = self.settings.clone();
        next.current = Some(vault.instance.clone());
        next.require_password = false;
        next.save(&self.root)?;
        if self.settings.current.as_deref() != Some(&vault.instance) || self.vault.is_some() {
            self.approvals = Default::default();
        }
        self.settings = next;
        self.vault = Some(vault);
        self.creation = None;
        self.restore = None;
        self.fresh_token_hash = None;
        self.startup_notice = None;
        self.last_activity = Instant::now();
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }
    pub fn lock(&mut self) -> Result<()> {
        self.record_operation("lock");
        // 策略损坏时也必须完成锁定，按默认规则清除所有短时授权。
        let restore = self
            .vault
            .as_ref()
            .and_then(|v| grants::load_policy(v).ok())
            .is_some_and(|p| p.on_demand.enabled && p.on_demand.restore_after_unlock);
        self.approvals.lock(restore);
        // 先释放解密材料，再持久化“下次需验证”。磁盘异常也不能保留已解锁会话。
        self.vault = None;
        self.creation = None;
        self.restore = None;
        self.fresh_token_hash = None;
        self.generation = self.generation.wrapping_add(1);
        self.settings.require_password = true;
        if let Err(e) = self.settings.save(&self.root) {
            if let Some(id) = &self.settings.current {
                if self.settings.auto_instances.contains(id) {
                    native::secret_delete(&auto_account(id))?;
                }
            }
            return Err(e);
        }
        Ok(())
    }
    pub(crate) fn needs_lock(&self) -> bool {
        let sensitive = self.vault.is_some() || self.creation.is_some() || self.restore.is_some();
        sensitive
            && (self.last_activity.elapsed()
                >= Duration::from_secs(60 * self.settings.preferences.idle_minutes.clamp(1, 60))
                || native::screen_locked())
    }
    pub fn prepare_access(
        &mut self,
        token: &str,
        tool: &str,
        args: &Value,
    ) -> Result<grants::AccessPlan> {
        self.prepare_client_access(grants::demand::Source::Unknown(0), token, tool, args)
    }
    pub(crate) fn prepare_client_access(
        &mut self,
        source: grants::demand::Source,
        token: &str,
        tool: &str,
        args: &Value,
    ) -> Result<grants::AccessPlan> {
        if self.needs_lock() {
            self.lock()?;
        }
        let Some(vault) = self.vault.as_mut() else {
            // 锁定拒绝只写不含业务信息的审计行，既不识别授权码也不解封库。
            if let Some(instance) = &self.settings.current {
                let result = (|| -> Result<()> {
                    let conn = rusqlite::Connection::open_with_flags(
                        crate::vault::db_path(&self.root, instance)?,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                    )?;
                    grants::record_audit(&conn, crate::vault::now(), None, tool, "locked", None);
                    Ok(())
                })();
                if result.is_err() {
                    eprintln!("ProtoOrigin: locked audit write failed");
                }
            }
            bail!("VAULT_LOCKED");
        };
        let askpass_bin = mcp_bridge_path()
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        self.approvals.prepare(
            vault,
            source,
            token,
            tool,
            args,
            crate::vault::now(),
            &self.root,
            askpass_bin,
        )
    }
    pub(crate) fn record_forward_audit(
        &self,
        instance: &str,
        grant_id: &str,
        tool: &str,
        outcome: &str,
        detail: &str,
    ) {
        // 远程操作返回前可能已经切库。结果必须只写回操作发起时的库。
        if let Some(vault) = self.vault.as_ref().filter(|v| v.instance == instance) {
            grants::record_audit(
                &vault.conn,
                crate::vault::now(),
                Some(grant_id),
                tool,
                outcome,
                Some(detail),
            );
        } else {
            if let Ok(path) = crate::vault::db_path(&self.root, instance) {
                if let Ok(conn) = rusqlite::Connection::open_with_flags(
                    path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                ) {
                    grants::record_audit(
                        &conn,
                        crate::vault::now(),
                        Some(grant_id),
                        tool,
                        outcome,
                        Some(detail),
                    );
                }
            }
        }
    }
    pub(crate) fn is_active_session(&self, generation: u64) -> bool {
        self.generation == generation && self.vault.is_some() && !self.needs_lock()
    }

    pub fn access(&mut self, token: &str, tool: &str, args: &Value) -> Result<Value> {
        match self.prepare_access(token, tool, args)? {
            grants::AccessPlan::Ready(val) | grants::AccessPlan::Changed(val) => Ok(val),
            grants::AccessPlan::Import(_) => bail!("INACCESSIBLE"),
            grants::AccessPlan::Forward {
                grant_id,
                tool,
                target_summary,
                job,
            } => {
                let res = crate::forward::execute(job);
                let outcome = grants::forward_outcome(&res);
                if let Some(v) = &self.vault {
                    self.record_forward_audit(
                        &v.instance,
                        &grant_id,
                        tool,
                        outcome,
                        &target_summary,
                    );
                }
                res
            }
        }
    }
    pub(crate) fn cleanup_trash(&mut self) -> Result<usize> {
        match self.vault.as_mut() {
            Some(vault) => {
                vault.cleanup_trash(self.settings.preferences.trash_days, crate::vault::now())
            }
            None => Ok(0),
        }
    }
    pub(crate) fn activity(&mut self) {
        self.last_activity = Instant::now();
    }
    pub(crate) fn record_operation(&self, action: &str) {
        if let Some(vault) = &self.vault {
            if vault.record_operation(action).is_err() {
                // 操作已完成，单独报告日志写入故障，避免让界面重试已生效的操作。
                eprintln!("ProtoOrigin: operation audit write failed");
            }
        }
    }
    pub(crate) fn status(&self) -> Result<Value> {
        let mut p = serde_json::to_value(&self.settings.preferences)?;
        p["show_shortcut_hints"] = json!(!self.settings.hide_shortcut_hints);
        p["verify_start"] = json!(!self
            .settings
            .current
            .as_ref()
            .is_some_and(|i| self.settings.auto_instances.contains(i)));
        let vaults = Vault::catalog(&self.root)?;
        let current_index = vaults
            .iter()
            .position(|v| v["instance"].as_str() == self.settings.current.as_deref());
        // 锁定页与侧栏都按本地序号切换，无需把真实库或副本标识发给界面。
        let mut status = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS, "unlocked": self.vault.is_some(), "preferences": p, "notice": self.startup_notice,
            "generation": self.generation, "vault_count": vaults.len(), "current_index": current_index,
            "windows_hello": current_index.is_some_and(|i| vaults[i]["windows_hello"] == true),
            "touch_id_available": native::touch_id_available(),
            "touch_id_enabled": self.settings.current.as_ref().is_some_and(|i| self.settings.touch_id_instances.contains(i)),
        });
        if self.vault.is_some() {
            status["bridge_path"] = json!(mcp_bridge_path()?);
        }
        Ok(status)
    }
    #[cfg(windows)]
    pub(crate) fn hello_binding(&self) -> Result<String> {
        let instance = self
            .settings
            .current
            .as_deref()
            .context("请选择一个本地库")?;
        let path = crate::vault::db_path(&self.root, instance)?;
        let conn = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        Ok(conn
            .query_row(
                "SELECT value FROM meta WHERE key='hello_binding'",
                [],
                |r| r.get(0),
            )
            .context("HELLO_INVALID_BINDING")?)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn finish_hello(
        &mut self,
        action: &str,
        generation: u64,
        screen_locked: bool,
        credential: &str,
        binding: String,
    ) -> Result<Value> {
        // 系统验证可等待任意时长。锁屏、换库或取消后，旧回调不得恢复会话。
        if self.generation != generation || screen_locked {
            bail!("HELLO_SESSION_CHANGED");
        }
        match action {
            "create_hello" => {
                let mut creation = Vault::prepare(credential)?;
                creation.hello_binding = Some(binding);
                let answer = json!({"recovery":creation.recovery()});
                self.creation = Some(creation);
                self.activity();
                Ok(answer)
            }
            "restore_hello" => {
                let restore = self.restore.take().context("请先选择并验证备份文件")?;
                let vault = restore.finish_local(&self.root, Some(credential), Some(&binding))?;
                self.activate(vault)?;
                self.record_operation("backup_restore");
                Ok(Value::Null)
            }
            "unlock_hello" => {
                let instance = self
                    .settings
                    .current
                    .as_deref()
                    .context("请选择一个本地库")?;
                let vault = Vault::open_local(&self.root, instance, credential, true)?;
                self.activate(vault)?;
                self.record_operation("unlock");
                Ok(Value::Null)
            }
            _ => bail!("未知验证操作"),
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn unlock_startup_hello(
        engine: &std::sync::Mutex<Engine>,
        verify: impl FnOnce() -> Result<()>,
        screen_locked: impl Fn() -> bool,
    ) -> Result<Value> {
        let (instance, generation) = {
            let state = engine
                .lock()
                .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
            let id = state
                .settings
                .current
                .as_deref()
                .context("STARTUP_HELLO_DISABLED")?;
            if state.vault.is_some() || !state.settings.auto_instances.contains(id) {
                bail!("STARTUP_HELLO_DISABLED");
            }
            if screen_locked() {
                bail!("SCREEN_LOCKED");
            }
            (id.to_owned(), state.generation)
        };
        // 先用 Windows Hello 验证本人，再读取旧版已保存的启动凭据。
        // 系统弹窗期间允许锁屏和切库；取消或过期的结果不能打开任何库。
        verify()?;
        let mut state = engine
            .lock()
            .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
        if state.generation != generation || screen_locked() {
            bail!("HELLO_SESSION_CHANGED");
        }
        if !state.settings.auto_instances.contains(&instance) {
            bail!("STARTUP_HELLO_DISABLED");
        }
        let vault =
            open_startup_vault(&state.root, &instance).context("STARTUP_KEY_UNAVAILABLE")?;
        state.activate(vault)?;
        state.record_operation("unlock");
        Ok(Value::Null)
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn configure_touch_id(
        engine: &std::sync::Mutex<Engine>,
        args: &Value,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<Value> {
        let enabled = args["enabled"].as_bool().context("缺少触控 ID 设置")?;
        let (root, id, generation, previously_enabled) = {
            let state = engine
                .lock()
                .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
            let id = state
                .vault
                .as_ref()
                .context("请先解锁密钥库")?
                .instance
                .clone();
            (
                state.root.clone(),
                id.clone(),
                state.generation,
                state.settings.touch_id_instances.contains(&id),
            )
        };
        if enabled {
            let verified = Vault::open(&root, &id, arg(args, "password")?)?;
            let key = Zeroizing::new(
                <[u8; 32]>::try_from(verified.key.as_ref()).context("无效密钥长度")?,
            );
            drop(verified);
            // 先实测一次 Touch ID，确认本机生物识别可用且本人批准后再写入本机硬件绑定密文。
            verify()?;
            native::touch_id_secret_set(&root, &id, &key)?;
        } else {
            native::touch_id_secret_delete(&root, &id)?;
        }
        let mut state = engine
            .lock()
            .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
        if enabled && (state.generation != generation || native::screen_locked()) {
            drop(state);
            if !previously_enabled {
                let _ = native::touch_id_secret_delete(&root, &id);
            }
            bail!("密钥库已锁定或切换，请重新验证");
        }
        let mut next = state.settings.clone();
        if enabled {
            next.touch_id_instances.insert(id.clone());
        } else {
            next.touch_id_instances.remove(&id);
        }
        if let Err(e) = next.save(&root) {
            drop(state);
            if enabled && !previously_enabled {
                let _ = native::touch_id_secret_delete(&root, &id);
            }
            return Err(e);
        }
        state.settings = next;
        state.record_operation("touch_id");
        Ok(Value::Null)
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn begin_touch_id_unlock(
        engine: &std::sync::Mutex<Engine>,
        screen_locked: impl Fn() -> bool,
    ) -> Result<(String, u64)> {
        let state = engine
            .lock()
            .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
        let id = state
            .settings
            .current
            .as_deref()
            .context("TOUCH_ID_DISABLED")?;
        if state.vault.is_some() || !state.settings.touch_id_instances.contains(id) {
            bail!("TOUCH_ID_DISABLED");
        }
        if screen_locked() {
            bail!("SCREEN_LOCKED");
        }
        Ok((id.to_owned(), state.generation))
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn finish_touch_id_unlock(
        engine: &std::sync::Mutex<Engine>,
        instance: &str,
        generation: u64,
        screen_locked: impl Fn() -> bool,
    ) -> Result<Value> {
        let mut state = engine
            .lock()
            .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
        if state.generation != generation || screen_locked() {
            bail!("TOUCH_ID_SESSION_CHANGED");
        }
        if !state.settings.touch_id_instances.contains(instance) {
            bail!("TOUCH_ID_DISABLED");
        }
        let key = native::touch_id_secret_get(&state.root, instance)
            .ok()
            .flatten()
            .context("TOUCH_ID_KEY_UNAVAILABLE")?;
        let vault = Vault::open_key(&state.root, instance, *key)
            .context("TOUCH_ID_KEY_UNAVAILABLE")?;
        state.activate(vault)?;
        state.record_operation("unlock");
        Ok(Value::Null)
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn unlock_touch_id(
        engine: &std::sync::Mutex<Engine>,
        verify: impl FnOnce() -> Result<()>,
        screen_locked: impl Fn() -> bool,
    ) -> Result<Value> {
        let (instance, generation) = Self::begin_touch_id_unlock(engine, &screen_locked)?;
        // 系统生物识别弹窗期间允许锁屏、切库或关闭开关；过期或已撤销的会话不得解锁。
        verify()?;
        Self::finish_touch_id_unlock(engine, &instance, generation, &screen_locked)
    }

    pub(crate) fn configure_startup(
        engine: &std::sync::Mutex<Engine>,
        args: &Value,
    ) -> Result<Value> {
        let enabled = args["enabled"].as_bool().context("缺少启动验证设置")?;
        let (root, id, generation, previously_enabled) = {
            let state = engine
                .lock()
                .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
            let id = state
                .vault
                .as_ref()
                .context("请先解锁密钥库")?
                .instance
                .clone();
            (
                state.root.clone(),
                id.clone(),
                state.generation,
                state.settings.auto_instances.contains(&id),
            )
        };
        let account = auto_account(&id);
        // 系统可能要求用户批准钥匙串访问。等待期间允许屏幕锁定并销毁会话。
        if enabled {
            let verified = Vault::open(&root, &id, arg(args, "password")?)?;
            let material = Zeroizing::new(B64.encode(verified.key.as_ref()));
            drop(verified);
            native::secret_set(&account, &material)?;
        } else {
            native::secret_delete(&account)?;
        }
        let mut state = engine
            .lock()
            .map_err(|_| anyhow::anyhow!("密钥库核心状态异常"))?;
        if enabled && (state.generation != generation || native::screen_locked()) {
            drop(state);
            if !previously_enabled {
                native::secret_delete(&account)?;
            }
            bail!("密钥库已锁定或切换，请重新验证");
        }
        let mut next = state.settings.clone();
        if enabled {
            next.auto_instances.insert(id);
        } else {
            next.auto_instances.remove(&id);
        }
        if let Err(e) = next.save(&root) {
            drop(state);
            if enabled && !previously_enabled {
                native::secret_delete(&account)?;
            }
            return Err(e);
        }
        state.settings = next;
        state.record_operation("auto_unlock");
        Ok(Value::Null)
    }
    fn delete_vault(&mut self, index: u64) -> Result<Value> {
        let vaults = Vault::catalog(&self.root)?;
        let target_index = usize::try_from(index).context("本机找不到所选库")?;
        let instance = vaults
            .get(target_index)
            .and_then(|v| v["instance"].as_str())
            .context("本机找不到所选库")?
            .to_owned();
        let deleting_open = self
            .vault
            .as_ref()
            .is_some_and(|v| v.instance == instance);
        let deleting_current = self.settings.current.as_deref() == Some(instance.as_str());
        // 删除当前已解锁库前先关闭 SQLite 句柄并释放内存密钥，避免 Windows 文件占用并使旧会话立即失效。
        if deleting_open {
            self.vault = None;
            self.creation = None;
            self.restore = None;
            self.fresh_token_hash = None;
            self.generation = self.generation.wrapping_add(1);
        }
        Vault::delete(&self.root, &instance)?;
        let remaining = Vault::catalog(&self.root)?;
        let mut next = self.settings.clone();
        next.auto_instances.remove(&instance);
        next.touch_id_instances.remove(&instance);
        if deleting_current {
            self.approvals = Default::default();
            next.current = remaining
                .get(target_index)
                .or_else(|| remaining.last())
                .and_then(|v| v["instance"].as_str())
                .map(str::to_owned);
            next.require_password = true;
            self.creation = None;
            self.restore = None;
            self.startup_notice = None;
            if !deleting_open {
                self.generation = self.generation.wrapping_add(1);
            }
        }
        next.save(&self.root)?;
        self.settings = next;
        // 清理已删实例在系统钥匙串/DPAPI 中的启动解锁凭据、本机指纹凭据与旧版同步身份。
        let _ = native::secret_delete(&auto_account(&instance));
        #[cfg(target_os = "macos")]
        let _ = native::touch_id_secret_delete(&self.root, &instance);
        let _ = native::secret_delete(&format!("sync/{instance}"));
        Ok(json!({
            "deleted_current": deleting_current,
            "was_unlocked": deleting_open,
            "vault_count": remaining.len(),
        }))
    }
    fn login_clipboard_text(&self, id: &str) -> Result<Zeroizing<String>> {
        // 从同一份记录读取两个字段，组合后的明文只交给原生剪贴板。
        let item = self.vault.as_ref().context("请先解锁密钥库")?.item(id)?;
        if item.kind != "login" || item.trashed {
            bail!("请选取未移入回收站的账号密码条目");
        }
        let username = item
            .find_field_by_key("username")
            .and_then(|field| field.value.as_deref())
            .context("账号未填写")?;
        let password = item
            .find_field_by_key("password")
            .and_then(|field| field.value.as_deref())
            .context("密码未填写")?;
        Ok(Zeroizing::new(if self.prefers_english() {
            format!("Username: {username}\nPassword: {password}")
        } else {
            format!("账号：{username}\n密码：{password}")
        }))
    }

    pub(crate) fn command(&mut self, action: &str, args: &Value) -> Result<Value> {
        let result = match action {
            "status" => self.status(),
            "vault_summary" => self
                .vault
                .as_ref()
                .context("请先解锁密钥库")?
                .summary(),
            "vault_delete" => {
                let index = args["index"].as_u64().context("请选择一个本地库")?;
                self.delete_vault(index)
            }
            "operation_log" => self
                .vault
                .as_ref()
                .context("请先解锁密钥库")?
                .operation_log(),
            "item_templates" => Ok(crate::vault::item_templates()),
            "activity" => {
                self.activity();
                Ok(Value::Null)
            }
            "lock" => {
                self.lock()?;
                Ok(Value::Null)
            }
            "cancel_setup" => {
                self.generation = self.generation.wrapping_add(1);
                self.creation = None;
                self.restore = None;
                Ok(Value::Null)
            }
            "select" => {
                let index = args["index"].as_u64().context("请选择一个本地库")?;
                let vaults = Vault::catalog(&self.root)?;
                let instance = vaults
                    .get(usize::try_from(index)?)
                    .and_then(|v| v["instance"].as_str())
                    .context("本机找不到所选库")?;
                self.lock()?;
                self.approvals = Default::default();
                self.settings.current = Some(instance.into());
                self.settings.save(&self.root)?;
                Ok(Value::Null)
            }
            "unlock" => {
                if native::screen_locked() {
                    bail!("SCREEN_LOCKED");
                }
                let instance = self
                    .settings
                    .current
                    .as_deref()
                    .context("请选择一个本地库")?;
                let v = Vault::open(&self.root, instance, arg(args, "password")?)?;
                self.activate(v)?;
                Ok(Value::Null)
            }
            "create_prepare" => {
                let password = arg(args, "password")?;
                if args["confirm"].as_str() != Some(password) {
                    bail!("两次输入的主密码不一致");
                }
                let creation = Vault::prepare(password)?;
                let answer = json!({"recovery":creation.recovery()});
                self.creation = Some(creation);
                self.activity();
                Ok(answer)
            }
            "create_finish" => {
                let creation = self.creation.take().context("请重新开始建库")?;
                let v = creation.finish(&self.root)?;
                self.activate(v)?;
                Ok(Value::Null)
            }
            "backup_restore" => {
                let new = args["new_password"].as_str().filter(|p| !p.is_empty());
                if new != args["confirm"].as_str().filter(|p| !p.is_empty()) {
                    bail!("两次输入的新密码不一致");
                }
                let restore = self.restore.take().context("请先选择并验证备份文件")?;
                let v = restore.finish(&self.root, new)?;
                self.activate(v)?;
                Ok(Value::Null)
            }
            "preferences" => {
                let mut next = self.settings.clone();
                let mut value = serde_json::to_value(&self.settings.preferences)?;
                for (name, setting) in args.as_object().context("设置格式无效")? {
                    if name == "show_shortcut_hints" {
                        next.hide_shortcut_hints =
                            !setting.as_bool().context("快捷键提示设置无效")?;
                    } else {
                        value[name] = setting.clone();
                    }
                }
                let p: Preferences = serde_json::from_value(value).context("设置包含未知选项")?;
                if !["system", "zh", "en"].contains(&p.language.as_str())
                    || !["system", "light", "dark"].contains(&p.theme.as_str())
                    || !["standard", "compact"].contains(&p.density.as_str())
                    || !(1..=60).contains(&p.idle_minutes)
                    || ![0, 5, 10, 60, 180, 1440].contains(&p.grant_minutes)
                    || p.trash_days > 3650
                {
                    bail!("显示或安全设置无效");
                }
                let trash_changed = p.trash_days != self.settings.preferences.trash_days;
                next.preferences = p;
                next.save(&self.root)?;
                self.settings = next;
                if trash_changed {
                    self.cleanup_trash()?;
                }
                Ok(Value::Null)
            }
            "mcp_config" | "copy_mcp_config" => {
                self.vault.as_ref().context("请先解锁密钥库")?;
                let text = mcp_config(arg(args, "client")?, &mcp_bridge_path()?)?;
                if action == "copy_mcp_config" {
                    native::copy(&text)?;
                    Ok(Value::Null)
                } else {
                    Ok(json!(text))
                }
            }
            "mcp_clients" | "mcp_client_remove" | "mcp_client_restore" => {
                let vault = self.vault.as_ref().context("VAULT_LOCKED")?;
                let mut trust = grants::clients::Trust::load(vault)?;
                if action != "mcp_clients" {
                    let id = arg(args, "id")?;
                    trust.change(vault, id, action == "mcp_client_restore")?;
                    self.approvals.invalidate_client(id);
                }
                Ok(trust.list(&self.approvals.observed))
            }
            "mcp_sync_review_list" => {
                let vault = self.vault.as_ref().context("VAULT_LOCKED")?;
                grants::sync_review::list(vault, self.generation, args)
            }
            "mcp_sync_review_decide" => {
                let vault = self.vault.as_ref().context("VAULT_LOCKED")?;
                grants::sync_review::decide(vault, self.generation, args)
            }
            "mcp_import_review" => {
                let vault = self.vault.as_ref().context("VAULT_LOCKED")?;
                self.approvals.revise_import(vault, args)
            }
            "mcp_approvals" | "mcp_decide" | "mcp_withdraw" => {
                let vault = self.vault.as_ref().context("VAULT_LOCKED")?;
                match action {
                    "mcp_decide" => {
                        self.approvals
                            .decide(vault, args, "desktop", crate::vault::now())?
                    }
                    "mcp_withdraw" => self.approvals.revoke(vault, arg(args, "id")?)?,
                    _ => {}
                }
                Ok(self.approvals.snapshot())
            }
            "mcp_policy_get" | "mcp_policy_save" | "mcp_list" | "mcp_issue" | "mcp_revoke"
            | "mcp_pause" | "mcp_resume" | "mcp_delete" | "mcp_prune" | "audit" | "audit_clear" => {
                let result =
                    grants::command(self.vault.as_mut().context("请先解锁密钥库")?, action, args)?;
                if action == "mcp_policy_save"
                    && (args.get("on_demand").is_some() || args.get("forward").is_some())
                {
                    // 配置切换后旧审批不能再扩大或恢复权限。
                    self.approvals.clear_access();
                }
                if action == "mcp_issue" {
                    self.fresh_token_hash =
                        Some(Sha256::digest(arg(&result, "token")?.as_bytes()).into());
                }
                if matches!(
                    action,
                    "mcp_revoke" | "mcp_pause" | "mcp_delete" | "mcp_prune"
                ) {
                    self.fresh_token_hash = None;
                    if action != "mcp_prune" {
                        self.approvals.invalidate_grant(arg(args, "id")?);
                    }
                }
                Ok(result)
            }
            "mcp_copy_token" => {
                let vault = self.vault.as_ref().context("请先解锁密钥库")?;
                let token = grants::active_token(vault, arg(args, "id")?, crate::vault::now())?;
                let text = Zeroizing::new(if args["prompt"] == true {
                    if self.prefers_english() {
                        format!(
                            "Use the ProtoOrigin MCP tools with temporary auth_code: {}",
                            token.as_str()
                        )
                    } else {
                        format!(
                            "请调用 ProtoOrigin MCP 工具完成操作，临时授权码（auth_code）：{}",
                            token.as_str()
                        )
                    }
                } else {
                    token.as_str().to_owned()
                });
                native::copy(&text)?;
                Ok(Value::Null)
            }
            "copy_token" => {
                let token = arg(args, "token")?;
                let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                if self.vault.is_none() || self.fresh_token_hash != Some(hash) {
                    bail!("请在签发授权的当前窗口复制");
                }
                let text = if args["prompt"] == true {
                    if self.prefers_english() {
                        format!(
                            "Use the ProtoOrigin MCP tools with temporary auth_code: {token}"
                        )
                    } else {
                        format!(
                            "请调用 ProtoOrigin MCP 工具完成操作，临时授权码（auth_code）：{token}"
                        )
                    }
                } else {
                    token.to_owned()
                };
                native::copy(&text)?;
                Ok(Value::Null)
            }
            "copy_login" => {
                let text = self.login_clipboard_text(arg(args, "id")?)?;
                native::copy(&text)?;
                Ok(Value::Null)
            }
            "copy" => {
                let value = Zeroizing::new(
                    self.vault
                        .as_ref()
                        .context("请先解锁密钥库")?
                        .field(arg(args, "id")?, arg(args, "field")?)?
                        .context("该字段未填写")?,
                );
                native::copy(&value)?;
                Ok(Value::Null)
            }
            _ => self
                .vault
                .as_mut()
                .context("请先解锁密钥库")?
                .command(action, args),
        };
        // 条目改动后即使又移回原分类，也不能恢复旧授权或此前的审批卡片。
        if let Ok(value) = &result {
            if matches!(action, "save" | "category_save") && value["changed"] == false {
                return result;
            }
            if matches!(action, "save" | "trash" | "trash_delete") {
                if let Some(id) = value["id"].as_str().or_else(|| args["id"].as_str()) {
                    self.approvals.invalidate_item(id);
                }
            }
        }
        if result.is_ok()
            && matches!(
                action,
                "unlock"
                    | "create_finish"
                    | "backup_restore"
                    | "save"
                    | "browser_import"
                    | "trash"
                    | "trash_delete"
                    | "trash_empty"
                    | "category_save"
                    | "category_delete"
                    | "change_password"
                    | "preferences"
                    | "mcp_policy_save"
                    | "mcp_client_remove"
                    | "mcp_client_restore"
                    | "mcp_issue"
                    | "mcp_revoke"
                    | "mcp_pause"
                    | "mcp_resume"
                    | "mcp_delete"
                    | "mcp_prune"
                    | "audit_clear"
            )
        {
            let operation = match action {
                "trash" if args["trashed"] == false => "trash_restore",
                _ => action,
            };
            self.record_operation(operation);
        }
        result
    }
}

#[cfg(test)]
#[path = "state/activity_tests.rs"]
mod activity_tests;
#[cfg(test)]
mod tests;
