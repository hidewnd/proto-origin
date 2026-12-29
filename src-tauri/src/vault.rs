use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "vault/activity.rs"]
mod activity;
#[path = "vault/backup.rs"]
mod backup;
#[path = "vault/browser_import.rs"]
mod browser_import;
pub(crate) mod file_import;
pub(crate) mod import_spec;
pub(crate) use browser_import::BrowserImport;
use protoorigin_core as crypto;
#[path = "vault/records.rs"]
mod records;
#[path = "vault/templates.rs"]
mod templates;
pub use backup::Restore;
pub use crypto::{seal_with, unseal_with};
use crypto::{PasswordWrap, RecoveryWrap};
pub use templates::{
    catalog as template_catalog, is_secret_type_field_key, is_valid_type_field_key, item_templates,
    template_by_id, COMMON_FIELD_KEYS, CUSTOM_SECRET_KEY, CUSTOM_TEXT_KEY,
};

pub struct Vault {
    pub conn: Connection,
    pub id: String,
    pub instance: String,
    pub key: Zeroizing<[u8; 32]>,
    // 预览随已解锁的库一起释放，不跨锁屏或切库保留。
    browser_import: Option<BrowserImport>,
    file_import: Option<file_import::Batch>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub id: String,
    pub label: String,
    pub mode: String,
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    #[serde(default)]
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub expires: Option<i64>,
    #[serde(default)]
    pub trashed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<i64>,
    pub fields: Vec<Field>,
}

impl Item {
    pub fn available(&self, now: i64) -> bool {
        !self.trashed && self.expires.is_none_or(|at| now < at)
    }
    pub(crate) fn matches_label(&self, reference: &str) -> bool {
        self.name == reference || self.alias.as_deref() == Some(reference)
    }
    pub(crate) fn ssh_key_reference(&self) -> Option<&str> {
        if self.trashed || self.template_id() != "server" {
            return None;
        }
        self.projected_value(self.find_field_by_key("key")?)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("-----BEGIN "))
    }
    fn notes_digest(&self) -> Result<[u8; 32]> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.notes)?);
        Ok(Sha256::digest(bytes.as_slice()).into())
    }
    pub fn field_ids(&self) -> Vec<String> {
        ["name", "alias", "category", "notes", "expires"]
            .into_iter()
            .map(str::to_owned)
            .chain(self.fields.iter().map(|f| f.id.clone()))
            .collect()
    }
    pub fn masked(mut self) -> Self {
        let present: Vec<_> = self
            .fields
            .iter()
            .map(|f| self.projected_value(f).is_some())
            .collect();
        for (field, present) in self.fields.iter_mut().zip(present) {
            field.present = Some(present);
            if !present {
                field.value = None;
            }
            if field.mode == "secret" {
                field.value = None;
            }
        }
        self
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Category {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    deleted: bool,
}

pub(crate) const UNCATEGORIZED_ID: &str = "uncategorized";
pub(crate) const RELAY_URL_KEY: &str = "relay_url";
const NOTES_PERMISSION_PREFIX: &str = "mcp_notes/";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotesAccess {
    /// 未显式指定许可开关：备注未变更时保留原状态，变更后自动失效。
    Preserve,
    /// 显式开启或关闭对当前备注正文的整理许可。
    Set(bool),
}

fn notes_permission_key(id: &str) -> String {
    format!("{NOTES_PERMISSION_PREFIX}{id}")
}

fn has_relay_url(conn: &Connection) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT value FROM meta WHERE key=?1",
            [RELAY_URL_KEY],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .is_some())
}

impl Category {
    fn new(id: String, name: &str) -> Result<Self> {
        if name.trim().is_empty() {
            bail!("分类名称不能为空");
        }
        if name.chars().count() > import_spec::MAX_NAME_CHARS {
            bail!("分类名称不能超过 {} 个字符", import_spec::MAX_NAME_CHARS);
        }
        Ok(Self {
            id,
            name: name.into(),
            deleted: false,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Record {
    Item(Item),
    Category(Category),
    Deleted { id: String },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RemoteRecord {
    pub id: String,
    pub body: String,
    pub version: i64,
    pub source: String,
}

pub struct Creation {
    id: String,
    key: Zeroizing<[u8; 32]>,
    recovery: Zeroizing<String>,
    password_wrap: PasswordWrap,
    recovery_wrap: RecoveryWrap,
    pub(crate) hello_binding: Option<String>,
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn uuid() -> String {
    Uuid::new_v4().to_string()
}
fn valid_id(id: &str) -> Result<()> {
    Uuid::parse_str(id).context("无效标识")?;
    Ok(())
}
pub(crate) fn db_path(root: &Path, instance: &str) -> Result<PathBuf> {
    valid_id(instance)?;
    Ok(root.join("vaults").join(format!("{instance}.sqlite")))
}
fn meta(conn: &Connection, key: &str) -> Result<String> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .with_context(|| format!("密钥库缺少 {key}"))
}
pub(crate) fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute("INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key,value])?;
    Ok(())
}
fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,body TEXT NOT NULL,version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY AUTOINCREMENT,op TEXT UNIQUE NOT NULL,record_id TEXT NOT NULL,body TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS pending_record ON pending(record_id);
        CREATE TABLE IF NOT EXISTS conflicts(id TEXT PRIMARY KEY,body TEXT NOT NULL,version INTEGER NOT NULL,source TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS operation_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER NOT NULL,action TEXT NOT NULL,result TEXT NOT NULL);")?;
    crate::grants::init(conn)?;
    Ok(())
}

impl Creation {
    pub fn recovery(&self) -> &str {
        &self.recovery
    }
    pub fn finish(self, root: &Path) -> Result<Vault> {
        Vault::install(
            root,
            &self.id,
            self.key,
            &self.password_wrap,
            &self.recovery_wrap,
            &[],
            self.hello_binding.as_deref(),
        )
    }
}

impl Vault {
    pub fn prepare(password: &str) -> Result<Creation> {
        if password.is_empty() {
            bail!("主密码不能为空");
        }
        let id = uuid();
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(key.as_mut());
        let mut recovery_key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(recovery_key.as_mut());
        let recovery = Zeroizing::new(B64.encode(recovery_key.as_ref()));
        let password_wrap = crypto::wrap_password(password, &id, &key)?;
        let recovery_wrap = crypto::wrap_recovery(&recovery_key, &id, &key)?;
        Ok(Creation {
            id,
            key,
            recovery,
            password_wrap,
            recovery_wrap,
            hello_binding: None,
        })
    }
    pub fn catalog(root: &Path) -> Result<Vec<Value>> {
        let dir = root.join("vaults");
        if !dir.exists() {
            return Ok(vec![]);
        }
        let mut result = vec![];
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("sqlite") {
                continue;
            }
            let Some(instance) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if valid_id(instance).is_err() {
                continue;
            }
            let conn =
                Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let created = fs::metadata(&path)?.created().ok();
            let (id, windows_hello): (String, bool) = conn.query_row(
                "SELECT value, EXISTS(SELECT 1 FROM meta WHERE key='hello_binding') FROM meta WHERE key='id'",
                [], |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            result.push((created, instance.to_owned(), id, windows_hello));
        }
        // 先建的本地副本排在前面，新增或恢复库不会因随机 UUID 改变已有库的序号。
        // 缺少创建时间的文件系统或时间相同的文件，仍按实例标识确定顺序。
        result.sort_unstable();
        Ok(result
            .into_iter()
            .map(|(_, instance, id, windows_hello)| json!({"instance": instance, "id": id, "windows_hello": windows_hello}))
            .collect())
    }
    pub fn delete(root: &Path, instance: &str) -> Result<()> {
        let path = db_path(root, instance)?;
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!("本机找不到所选库");
            }
            Err(e) => return Err(e).context("无法删除本地协议库文件"),
        }
        // 清理 SQLite WAL/SHM/Journal 伴随文件，文件不存在时忽略。
        for suffix in ["-wal", "-shm", "-journal"] {
            let companion = PathBuf::from(format!("{}{suffix}", path.display()));
            if let Err(e) = fs::remove_file(&companion) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("ProtoOrigin: could not remove companion file: {e}");
                }
            }
        }
        Ok(())
    }
    fn install(
        root: &Path,
        id: &str,
        key: Zeroizing<[u8; 32]>,
        password: &PasswordWrap,
        recovery: &RecoveryWrap,
        records: &[RemoteRecord],
        hello_binding: Option<&str>,
    ) -> Result<Self> {
        valid_id(id)?;
        let instance = uuid();
        let path = db_path(root, &instance)?;
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let staging = dir.join(format!(".{instance}.partial"));
        // 安装期间只落密文；关闭 SQLite 后才发布目录项，失败半成品不会列入库列表。
        let result = (|| -> Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&staging)?;
            let mut conn = Connection::open(&staging)?;
            init(&conn)?;
            let tx = conn.transaction()?;
            set_meta(&tx, "id", id)?;
            set_meta(&tx, "format", "1")?;
            // 本机 Hello 密文与库一起发布；备份和配对只带可迁移的封装。
            if let Some(binding) = hello_binding {
                set_meta(&tx, "hello_binding", binding)?;
            }
            set_meta(&tx, "password_wrap", &serde_json::to_string(password)?)?;
            set_meta(&tx, "recovery_wrap", &serde_json::to_string(recovery)?)?;
            set_meta(
                &tx,
                "key_check",
                &seal_with(&key, id, "key-check", b"ProtoOrigin vault key v1")?,
            )?;
            for record in records {
                tx.execute(
                    "INSERT INTO records(id,body,version) VALUES(?1,?2,?3)",
                    params![record.id, record.body, record.version],
                )?;
            }
            tx.commit()?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            drop(conn);
            crate::paths::publish(&staging, &path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staging);
            let _ = fs::remove_file(format!("{}-wal", staging.display()));
            let _ = fs::remove_file(format!("{}-shm", staging.display()));
        }
        result?;
        Self::open_key(root, &instance, *key)
    }
    pub fn open(root: &Path, instance: &str, password: &str) -> Result<Self> {
        Self::open_local(root, instance, password, false)
    }

    pub(crate) fn open_local(
        root: &Path,
        instance: &str,
        credential: &str,
        windows_hello: bool,
    ) -> Result<Self> {
        let path = db_path(root, instance)?;
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let id = meta(&conn, "id")?;
        let (wrapped, bound): (String, bool) = conn.query_row(
            "SELECT value, EXISTS(SELECT 1 FROM meta WHERE key='hello_binding') FROM meta WHERE key='password_wrap'",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if bound != windows_hello {
            bail!("本机解锁方式不匹配，请使用此库设置的验证方式");
        }
        let wrap: PasswordWrap = serde_json::from_str(&wrapped)?;
        let key = crypto::unwrap_password(credential, &id, &wrap)?;
        drop(conn);
        Self::open_key(root, instance, *key)
    }
    pub fn open_key(root: &Path, instance: &str, key: [u8; 32]) -> Result<Self> {
        let path = db_path(root, instance)?;
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let id = meta(&conn, "id")?;
        valid_id(&id)?;
        if meta(&conn, "format")? != "1" {
            bail!("不支持的密钥库格式");
        }
        let key = Zeroizing::new(key);
        if unseal_with(&key, &id, "key-check", &meta(&conn, "key_check")?)?.as_slice()
            != b"ProtoOrigin vault key v1"
        {
            bail!("无法解锁密钥库");
        }
        init(&conn)?;
        Ok(Self {
            conn,
            id,
            instance: instance.to_owned(),
            key,
            browser_import: None,
            file_import: None,
        })
    }
    pub fn seal(&self, context: &str, bytes: &[u8]) -> Result<String> {
        seal_with(&self.key, &self.id, context, bytes)
    }
    pub fn unseal(&self, context: &str, body: &str) -> Result<Zeroizing<Vec<u8>>> {
        unseal_with(&self.key, &self.id, context, body)
    }
    pub fn decode_record(&self, id: &str, body: &str) -> Result<Value> {
        let record = self.decode(id, body)?;
        Ok(serde_json::to_value(record)?)
    }
    fn decode(&self, id: &str, body: &str) -> Result<Record> {
        valid_id(id)?;
        let bytes = self.unseal(&format!("record/{id}"), body)?;
        let mut record: Record = serde_json::from_slice(&bytes)?;
        match &mut record {
            Record::Item(item) => {
                if item.id != id {
                    bail!("记录标识不匹配");
                }
                validate_item(item)?;
                // 旧版将预设视为自定义字段，读回时仍按已知角色保护卡号、私钥等密值。
                if item.kind == "custom" {
                    for field in &mut item.fields {
                        field.protect_template_secret();
                    }
                }
            }
            Record::Category(category) => {
                if category.id != id || category.name.trim().is_empty() {
                    bail!("分类无效");
                }
            }
            Record::Deleted { id: deleted_id } => {
                if deleted_id != id {
                    bail!("删除记录标识不匹配");
                }
            }
        }
        Ok(record)
    }
    pub fn item(&self, id: &str) -> Result<Item> {
        self.item_record(id).map(|(item, _)| item)
    }

    // 同一次读取取得条目及其加密记录，供短时授权绑定本次保存的版本。
    pub(crate) fn item_record(&self, id: &str) -> Result<(Item, String)> {
        let body: String = self
            .conn
            .query_row("SELECT body FROM records WHERE id=?1", [id], |r| r.get(0))
            .context("条目不存在")?;
        match self.decode(id, &body)? {
            Record::Item(item) => Ok((item, body)),
            _ => bail!("条目不存在"),
        }
    }
    pub fn field(&self, id: &str, field: &str) -> Result<Option<String>> {
        let item = self.item(id)?;
        if field == "item_ref" && item.template_id() == "rsa" {
            return Ok(Some(item.id));
        }
        self.item_field_value(&item, field)
    }
    pub fn item_field_value(&self, item: &Item, field: &str) -> Result<Option<String>> {
        Ok(match field {
            "name" => Some(item.name.clone()),
            "alias" => item.alias.clone(),
            "notes" => item.notes.clone(),
            "expires" => item.expires.map(|v| v.to_string()),
            "category" => match &item.category {
                None => None,
                Some(id) => self.category_name(id)?,
            },
            _ => {
                let field = item
                    .find_field_by_key(field)
                    .ok_or_else(|| anyhow!("字段不存在"))?;
                item.projected_value(field).map(str::to_owned)
            }
        })
    }
    pub fn items(&self) -> Result<Vec<Item>> {
        let mut result = vec![];
        for (id, body, _) in self.all_records()? {
            if let Record::Item(item) = self.decode(&id, &body)? {
                result.push(item);
            }
        }
        Ok(result)
    }
    pub fn summary(&self) -> Result<Value> {
        let items = self.items()?;
        let active = items.iter().filter(|item| !item.trashed).count();
        let trashed = items.len() - active;
        let categories = self.categories()?.len();
        let sync_bound = self.is_sync_bound()?;
        let sync_pending: i64 = self
            .conn
            .query_row("SELECT count(*) FROM pending", [], |r| r.get(0))?;
        Ok(json!({
            "active": active,
            "trashed": trashed,
            "categories": categories,
            "sync_bound": sync_bound,
            "sync_pending": sync_pending,
        }))
    }
    pub fn category_name(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .categories()?
            .into_iter()
            .find(|c| c.id == id)
            .map(|c| c.name))
    }
    pub fn category_exists(&self, id: &str) -> Result<bool> {
        Ok(self.categories()?.iter().any(|c| c.id == id))
    }
    pub(crate) fn is_sync_bound(&self) -> Result<bool> {
        Ok(self.meta_opt(RELAY_URL_KEY)?.is_some())
    }
    pub fn meta_opt(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }
    pub fn set_meta_value(&self, key: &str, value: &str) -> Result<()> {
        set_meta(&self.conn, key, value)
    }
    fn all_records(&self) -> Result<Vec<(String, String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,body,version FROM records ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
    pub(crate) fn categories(&self) -> Result<Vec<Category>> {
        let mut categories = vec![];
        for (id, body, _) in self.all_records()? {
            if let Record::Category(category) = self.decode(&id, &body)? {
                if !category.deleted {
                    categories.push(category);
                }
            }
        }
        Ok(categories)
    }

    // 许可只绑定本机确认过的备注正文。旧客户端和其他设备写入的条目不能自带许可。
    pub(crate) fn notes_editable(&self, item: &Item) -> Result<bool> {
        let name = notes_permission_key(&item.id);
        let Some(body) = self.meta_opt(&name)? else {
            return Ok(false);
        };
        Ok(self.unseal(&name, &body)?.as_slice() == item.notes_digest()?)
    }

    pub(crate) fn save_item_record(
        &mut self,
        item: Item,
        previous: Option<&Item>,
        notes_access: NotesAccess,
    ) -> Result<bool> {
        let notes_changed = previous.is_some_and(|old| old.notes != item.notes);
        let permission = match notes_access {
            NotesAccess::Set(enabled) if notes_changed || self.notes_editable(&item)? != enabled => {
                Some(enabled)
            }
            NotesAccess::Preserve if notes_changed => Some(false),
            _ => None,
        };
        let changed = previous != Some(&item);
        // 相同内容不能生成新版本，否则会误撤销按旧版本批准的操作并重复同步。
        if !changed && permission.is_none() {
            return Ok(false);
        }
        if let Some(old) = previous {
            if old.template_id() == "rsa" && (old.name != item.name || old.alias != item.alias) {
                // 名称和别名可能仍是服务器的引用。整理权限不能代替用户改写服务器字段。
                let records = self.items()?;
                for reference in records.iter().filter_map(Item::ssh_key_reference) {
                    // 已按 ID 指定的引用不受重名影响。旧标签不能失效，也不能被另一把密钥占用。
                    if old.matches_label(reference) == item.matches_label(reference)
                        || records.iter().any(|key| key.id == reference)
                    {
                        continue;
                    }
                    if records.iter().any(|key| {
                        !key.trashed && key.template_id() == "rsa" && key.matches_label(reference)
                    }) {
                        bail!("SSH_KEY_IN_USE");
                    }
                }
            }
        }
        let id = item.id.clone();
        let tx = self.conn.transaction()?;
        if let Some(enabled) = permission {
            if enabled {
                grant_notes_permission(&tx, &self.key, &self.id, &item)?;
            } else {
                clear_notes_permission(&tx, &id)?;
            }
        }
        if item.trashed {
            crate::grants::RecordChanges::trashed(&id).apply(&tx, &self.key, &self.id)?;
        }
        if changed {
            write_record(&tx, &self.key, &self.id, &id, &Record::Item(item))?;
        }
        tx.commit()?;
        Ok(changed)
    }

    fn category_order(&self) -> Result<Vec<String>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='category_order'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(sealed) = raw else {
            return Ok(vec![]);
        };
        let bytes = self.unseal("meta/category_order", &sealed)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn uncategorized_name(&self) -> Result<Option<String>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='uncategorized_name'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(sealed) = raw else {
            return Ok(None);
        };
        let bytes = self.unseal("meta/uncategorized_name", &sealed)?;
        let name = String::from_utf8(bytes.to_vec())?.trim().to_owned();
        Ok((!name.is_empty()).then_some(name))
    }

    fn normalize_category_order(raw_order: &[String], categories: &[Category]) -> Vec<String> {
        let valid: HashSet<&str> = categories.iter().map(|c| c.id.as_str()).collect();
        let mut seen = HashSet::new();
        let mut order = Vec::with_capacity(categories.len() + 1);
        for id in raw_order {
            if (id == "uncategorized" || valid.contains(id.as_str()))
                && seen.insert(id.clone())
            {
                order.push(id.clone());
            }
        }
        if seen.insert("uncategorized".to_owned()) {
            order.insert(0, "uncategorized".to_owned());
        }
        for c in categories {
            if seen.insert(c.id.clone()) {
                order.push(c.id.clone());
            }
        }
        order
    }

    fn ordered_categories(&self) -> Result<(Vec<Category>, Vec<String>)> {
        let mut categories = self.categories()?;
        let saved = self.category_order()?;
        let order = Self::normalize_category_order(&saved, &categories);
        let mut by_id: std::collections::HashMap<String, Category> =
            categories.drain(..).map(|c| (c.id.clone(), c)).collect();
        let mut sorted = Vec::with_capacity(by_id.len());
        for id in &order {
            if let Some(category) = by_id.remove(id) {
                sorted.push(category);
            }
        }
        Ok((sorted, order))
    }
    pub fn pair_material(&self) -> Result<Value> {
        Ok(
            json!({"id":self.id,"key":B64.encode(self.key.as_ref()),"recovery_wrap":serde_json::from_str::<Value>(&meta(&self.conn,"recovery_wrap")?)?}),
        )
    }
    pub fn join(root: &Path, material: Value, password: &str) -> Result<Self> {
        if password.is_empty() {
            bail!("主密码不能为空");
        }
        let id = material["id"].as_str().context("缺少库标识")?;
        valid_id(id)?;
        let raw = Zeroizing::new(B64.decode(material["key"].as_str().context("缺少库密钥")?)?);
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("库密钥长度无效"))?;
        let key = Zeroizing::new(key);
        let recovery: RecoveryWrap = serde_json::from_value(material["recovery_wrap"].clone())?;
        let wrap = crypto::wrap_password(password, id, &key)?;
        Self::install(root, id, key, &wrap, &recovery, &[], None)
    }
}

fn fixed_fields(kind: &str) -> Result<Vec<(&'static str, &'static str, &'static str)>> {
    templates::fixed(kind)
}
fn grant_notes_permission(
    tx: &Transaction,
    key: &[u8; 32],
    vault_id: &str,
    item: &Item,
) -> Result<()> {
    let name = notes_permission_key(&item.id);
    set_meta(
        tx,
        &name,
        &seal_with(key, vault_id, &name, &item.notes_digest()?)?,
    )
}

pub(crate) fn clear_notes_permission(tx: &Transaction, id: &str) -> Result<()> {
    tx.execute("DELETE FROM meta WHERE key=?1", [notes_permission_key(id)])?;
    Ok(())
}

fn validate_item(item: &Item) -> Result<()> {
    valid_id(&item.id)?;
    if item.name.trim().is_empty() {
        bail!("名称不能为空");
    }
    if let Some(category) = &item.category {
        valid_id(category)?;
    }
    let fixed = fixed_fields(&item.kind)?;
    if item.kind != "custom" && item.fields.len() != fixed.len() {
        bail!("固定字段列表不完整");
    }
    let mut ids = HashSet::new();
    for f in &item.fields {
        if !ids.insert(&f.id) {
            bail!("字段标识重复");
        }
        if !["text", "multiline", "secret"].contains(&f.mode.as_str()) {
            bail!("字段显示类型无效");
        }
        if item.kind == "custom" {
            valid_id(&f.id)?;
            if f.label.trim().is_empty() {
                bail!("字段名称不能为空");
            }
        } else if !fixed
            .iter()
            .any(|(id, _, mode)| *id == f.id && *mode == f.mode)
        {
            bail!("固定字段或显示类型无效");
        }
    }
    if item.kind == "custom" {
        // 0.1.0 的 custom 允许 Some("")，但不允许缺失值；读取旧记录时保留此契约。
        if item.fields.is_empty() || item.fields.iter().any(|field| field.value.is_none()) {
            bail!("请填写此类型所需字段");
        }
    } else {
        item.validate_template_required()?;
    }
    Ok(())
}

fn write_record(
    tx: &Transaction,
    key: &[u8; 32],
    vault_id: &str,
    id: &str,
    record: &Record,
) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(record)?);
    let body = seal_with(key, vault_id, &format!("record/{id}"), &bytes)?;
    tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,0) ON CONFLICT(id) DO UPDATE SET body=excluded.body",params![id,body])?;
    if has_relay_url(tx)? {
        tx.execute(
            "INSERT INTO pending(op,record_id,body) VALUES(?1,?2,?3)",
            params![uuid(), id, body],
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "vault/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "vault/template_tests.rs"]
mod template_tests;
