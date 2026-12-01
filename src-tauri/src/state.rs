use crate::{
    grants, native,
    vault::{Creation, Restore, Vault},
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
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
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: "system".into(),
            theme: "system".into(),
            density: "standard".into(),
            idle_minutes: 5,
            grant_minutes: 180,
        }
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DeviceSettings {
    preferences: Preferences,
    current: Option<String>,
    auto_instances: BTreeSet<String>,
    require_password: bool,
}
impl DeviceSettings {
    fn save(&self, root: &Path) -> Result<()> {
        let target = root.join("device.json");
        let tmp = root.join(format!(".settings-{}", uuid::Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(&serde_json::to_vec(self)?)?;
            file.sync_all()?;
            fs::rename(&tmp, target)?;
            fs::File::open(root)?.sync_all()?;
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
fn auto_account(instance: &str) -> String {
    format!("startup/{instance}")
}

impl Engine {
    pub fn new(root: PathBuf) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)?;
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
                && !native::screen_locked()
            {
                let opened = (|| -> Result<Vault> {
                    let saved = Zeroizing::new(
                        native::secret_get(&auto_account(instance))?.context("缺少本机解锁材料")?,
                    );
                    let bytes = Zeroizing::new(B64.decode(saved.as_bytes())?);
                    let key: [u8; 32] = bytes.as_slice().try_into().context("本机解锁材料无效")?;
                    Vault::open_key(&root, instance, key)
                })();
                match opened {
                    Ok(v) => vault = Some(v),
                    Err(_) => notice = Some("钥匙串未能解锁当前库，请输入主密码".into()),
                }
            }
        }
        Ok(Self {
            root,
            vault,
            generation: 1,
            settings,
            last_activity: Instant::now(),
            creation: None,
            restore: None,
            fresh_token_hash: None,
            startup_notice: notice,
        })
    }
    pub fn activate(&mut self, vault: Vault) -> Result<()> {
        let mut next = self.settings.clone();
        next.current = Some(vault.instance.clone());
        next.require_password = false;
        next.save(&self.root)?;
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
    pub fn access(&mut self, token: &str, tool: &str, args: &Value) -> Result<Value> {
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
                    let tool = match tool {
                        "list_authorized_items" | "read_fields" => tool,
                        _ => "unknown",
                    };
                    conn.execute("INSERT INTO access_audit(at,grant_id,tool,result) VALUES(?1,NULL,?2,'locked')",rusqlite::params![crate::vault::now(),tool])?;
                    Ok(())
                })();
                if result.is_err() {
                    eprintln!("ProtoOrigin: locked audit write failed");
                }
            }
            bail!("VAULT_LOCKED");
        };
        grants::access(vault, token, tool, args, crate::vault::now())
    }
    pub(crate) fn activity(&mut self) {
        self.last_activity = Instant::now();
    }
    pub(crate) fn status(&self) -> Result<Value> {
        let mut p = serde_json::to_value(&self.settings.preferences)?;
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
            "unlocked": self.vault.is_some(), "preferences": p, "notice": self.startup_notice,
            "generation": self.generation, "vault_count": vaults.len(), "current_index": current_index,
        });
        if self.vault.is_some() {
            status["bridge_path"] =
                json!(std::env::current_exe()?.with_file_name("protoorigin-mcp"));
        }
        Ok(status)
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
        Ok(Value::Null)
    }
    pub(crate) fn command(&mut self, action: &str, args: &Value) -> Result<Value> {
        match action {
            "status" => self.status(),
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
                self.settings.current = Some(instance.into());
                self.settings.save(&self.root)?;
                Ok(Value::Null)
            }
            "unlock" => {
                if native::screen_locked() {
                    bail!("请先解锁 macOS 屏幕");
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
                let typed = arg(args, "recovery")?;
                if self.creation.as_ref().context("请重新开始建库")?.recovery() != typed.trim()
                {
                    bail!("恢复密钥与刚生成的密钥不一致，请重新核对");
                }
                let creation = self.creation.take().context("请重新开始建库")?;
                let v = creation.finish(&self.root, typed.trim())?;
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
                let mut value = serde_json::to_value(&self.settings.preferences)?;
                for (name, next) in args.as_object().context("设置格式无效")? {
                    value[name] = next.clone();
                }
                let p: Preferences = serde_json::from_value(value).context("设置包含未知选项")?;
                if !["system", "zh", "en"].contains(&p.language.as_str())
                    || !["system", "light", "dark"].contains(&p.theme.as_str())
                    || !["standard", "compact"].contains(&p.density.as_str())
                    || !(1..=60).contains(&p.idle_minutes)
                    || ![0, 10, 180, 1440].contains(&p.grant_minutes)
                {
                    bail!("显示或安全设置无效");
                }
                let mut next = self.settings.clone();
                next.preferences = p;
                next.save(&self.root)?;
                self.settings = next;
                Ok(Value::Null)
            }
            "mcp_list" | "mcp_issue" | "mcp_revoke" | "audit" | "audit_clear" => {
                let result =
                    grants::command(self.vault.as_mut().context("请先解锁密钥库")?, action, args)?;
                if action == "mcp_issue" {
                    self.fresh_token_hash =
                        Some(Sha256::digest(arg(&result, "token")?.as_bytes()).into());
                }
                if action == "mcp_revoke" {
                    self.fresh_token_hash = None;
                }
                Ok(result)
            }
            "copy_token" => {
                let token = arg(args, "token")?;
                let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                if self.vault.is_none() || self.fresh_token_hash != Some(hash) {
                    bail!("请在签发授权的当前窗口复制");
                }
                native::copy(token)?;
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
        }
    }
}

#[cfg(test)]
mod tests;
