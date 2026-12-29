use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE},
    Method, Url,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::forward::{self, ForwardJob, ForwardSettings, HttpJob, SshJob};
use crate::vault::{
    is_secret_type_field_key, is_valid_type_field_key, seal_with, unseal_with, Item, Vault,
    COMMON_FIELD_KEYS, CUSTOM_SECRET_KEY, CUSTOM_TEXT_KEY,
};

pub(crate) mod clients;
pub(crate) mod demand;
use crate::vault::import_spec;
pub(crate) mod sync_review;
use import_spec::TOOL as IMPORT_LOCAL_FILES;
pub(crate) use sync_review::RecordChanges;
use sync_review::SyncHold;

const VALID_GRANT_MINUTES: &[i64] = &[0, 5, 10, 60, 180, 1440];
const MCP_POLICY_META_KEY: &str = "mcp_policy";
const MCP_POLICY_CONTEXT: &str = "meta/mcp_policy";

#[derive(Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum GrantMode {
    #[default]
    Direct,
    Forward,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct McpPolicy {
    /// 统一按条目类型与规范字段键授权：template_id -> [field_keys]
    pub type_scope: BTreeMap<String, Vec<String>>,
    /// 可选默认分类范围（空表示不限制分类）
    pub categories: Vec<String>,
    /// 终端级安全转发配置
    pub forward: ForwardSettings,
    pub on_demand: demand::Policy,
}

#[derive(Default, Serialize, Deserialize)]
struct Grant {
    // 按需批准只在调用时构造，不进入授权码表。
    #[serde(skip)]
    demand: Option<demand::Policy>,
    /// 只有实际批准过本次签发的设备可查询或远程吊销该授权。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_by: Option<String>,
    #[serde(default)]
    paused: bool,
    /// 兼容旧版按条目 ID 授权的既有记录；新签发统一使用 type_scope。
    #[serde(default)]
    scope: BTreeMap<String, Vec<String>>,
    /// 新版按条目类型与规范字段键统一授权。
    #[serde(default)]
    type_scope: BTreeMap<String, Vec<String>>,
    /// 可选分类过滤（空数组表示全部分类）。
    #[serde(default)]
    categories: Vec<String>,
    // 只随本机授权体加密保存。缺少限制仍须检查原有类型、分类和字段范围。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sync_holds: BTreeMap<String, SyncHold>,
    /// 授权用途备注（方便用户识别与吊销）。
    #[serde(default)]
    label: Option<String>,
    /// 授权模式：direct（明文凭据）或 forward（凭证隔离安全转发）。
    #[serde(default)]
    mode: GrantMode,
    /// 随授权体一同 AEAD 加密保存的授权码，仅用于本机便捷复制；吊销时立即抹除，绝不随列表返回给界面。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    created_at: i64,
    expires_at: Option<i64>,
    last_used: Option<i64>,
    revoked: bool,
}

impl Grant {
    fn status(&self, now: i64) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.expires_at.is_some_and(|at| now >= at) {
            "expired"
        } else if self.paused {
            "paused"
        } else {
            "active"
        }
    }

    fn is_live(&self, now: i64) -> bool {
        matches!(self.status(now), "active" | "paused")
    }

    fn access_summary(
        &self,
        id: &str,
        fields: Vec<(String, bool)>,
        now: i64,
        isolated: bool,
    ) -> Value {
        json!({
            "grant_id":id, "label":self.label, "status":self.status(now), "expires_at":self.expires_at,
            "mode":self.mode, "isolated":isolated || self.mode == GrantMode::Forward,"fields":fields
        })
    }

    fn require_active(&self, now: i64) -> Result<()> {
        match self.status(now) {
            "active" => Ok(()),
            "expired" => bail!("AUTH_EXPIRED"),
            "paused" => bail!("AUTH_PAUSED"),
            _ => bail!("AUTH_REVOKED"),
        }
    }
}

pub enum AccessPlan {
    Ready(Value),
    // 只在实际写入后触发桌面刷新。对外回执不暴露原值是否相同。
    Changed(Value),
    Import(demand::ImportJob),
    Forward {
        grant_id: String,
        tool: &'static str,
        target_summary: String,
        job: ForwardJob,
    },
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, body TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS access_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, grant_id TEXT, tool TEXT NOT NULL, result TEXT NOT NULL, detail TEXT);",
    )?;
    // 兼容已存在的旧表：安全补充 detail 列（若已存在则忽略错误）。
    let _ = conn.execute("ALTER TABLE access_audit ADD COLUMN detail TEXT", []);
    Ok(())
}

fn random_id() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// 生成高熵（128-bit）且便于在 AI 提示词中识别与粘贴的授权码。
fn random_token() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("po_{}", hex::encode(bytes))
}

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn load_policy(v: &Vault) -> Result<McpPolicy> {
    let Some(sealed) = v.meta_opt(MCP_POLICY_META_KEY)? else {
        return Ok(McpPolicy::default());
    };
    let bytes = v.unseal(MCP_POLICY_CONTEXT, &sealed)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn save_policy(v: &Vault, policy: &McpPolicy) -> Result<()> {
    validate_type_scope(&policy.type_scope, true)?;
    validate_categories(v, &policy.categories)?;
    policy.forward.validate()?;
    policy.on_demand.validate()?;
    let sealed = v.seal(MCP_POLICY_CONTEXT, &serde_json::to_vec(policy)?)?;
    v.set_meta_value(MCP_POLICY_META_KEY, &sealed)
}

fn validate_type_scope(
    type_scope: &BTreeMap<String, Vec<String>>,
    allow_empty: bool,
) -> Result<()> {
    if !allow_empty && type_scope.is_empty() {
        bail!("INVALID_SCOPE");
    }
    for (template_id, fields) in type_scope {
        let unique: BTreeSet<_> = fields.iter().collect();
        if fields.is_empty()
            || unique.len() != fields.len()
            || fields
                .iter()
                .any(|f| !is_valid_type_field_key(template_id, f))
        {
            bail!("INVALID_SCOPE");
        }
    }
    Ok(())
}

fn validate_categories(v: &Vault, categories: &[String]) -> Result<()> {
    let unique: BTreeSet<_> = categories.iter().collect();
    if unique.len() != categories.len() {
        bail!("INVALID_SCOPE");
    }
    for cat in categories {
        if cat != "uncategorized" && !v.category_exists(cat)? {
            bail!("INVALID_SCOPE");
        }
    }
    Ok(())
}

pub fn command(v: &mut Vault, action: &str, args: &Value) -> Result<Value> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    match action {
        "mcp_policy_get" => {
            let policy = load_policy(v)?;
            Ok(serde_json::to_value(policy)?)
        }
        "mcp_policy_save" => {
            let mut policy = load_policy(v)?;
            if let Some(raw_scope) = args.get("type_scope") {
                let mut parsed: BTreeMap<String, Vec<String>> =
                    serde_json::from_value(raw_scope.clone())
                        .map_err(|_| anyhow!("INVALID_SCOPE"))?;
                parsed.retain(|_, fields| !fields.is_empty());
                policy.type_scope = parsed;
            }
            if let Some(raw_cats) = args.get("categories") {
                policy.categories = serde_json::from_value(raw_cats.clone())
                    .map_err(|_| anyhow!("INVALID_SCOPE"))?;
            }
            if let Some(raw_forward) = args.get("forward") {
                policy.forward = serde_json::from_value(raw_forward.clone())
                    .map_err(|_| anyhow!("INVALID_FORWARD_SETTINGS"))?;
            }
            if let Some(value) = args.get("on_demand") {
                policy.on_demand = serde_json::from_value(value.clone())?;
            }
            save_policy(v, &policy)?;
            Ok(serde_json::to_value(policy)?)
        }
        "mcp_issue" => {
            let policy = load_policy(v)?;
            let mut type_scope: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut legacy_scope: BTreeMap<String, Vec<String>> = BTreeMap::new();

            if let Some(raw_type_scope) = args.get("type_scope") {
                type_scope = serde_json::from_value(raw_type_scope.clone())
                    .map_err(|_| anyhow!("INVALID_SCOPE"))?;
                type_scope.retain(|_, fields| !fields.is_empty());
                validate_type_scope(&type_scope, false)?;
            } else if let Some(raw_scope) = args.get("scope") {
                // 兼容旧版按条目 ID 签发的测试与既有调用方。
                legacy_scope = serde_json::from_value(raw_scope.clone())
                    .map_err(|_| anyhow!("INVALID_SCOPE"))?;
                if legacy_scope.is_empty() {
                    bail!("INVALID_SCOPE");
                }
                for (id, fields) in &legacy_scope {
                    let item = v.item(id)?;
                    let known = item.field_ids();
                    let unique: BTreeSet<_> = fields.iter().collect();
                    if !item.available(now)
                        || fields.is_empty()
                        || unique.len() != fields.len()
                        || fields.iter().any(|f| !known.contains(f))
                    {
                        bail!("INVALID_SCOPE");
                    }
                }
            } else if !policy.type_scope.is_empty() {
                type_scope = policy.type_scope.clone();
                validate_type_scope(&type_scope, false)?;
            } else {
                bail!("INVALID_SCOPE");
            }

            let categories: Vec<String> = match args.get("categories") {
                Some(raw) => {
                    serde_json::from_value(raw.clone()).map_err(|_| anyhow!("INVALID_SCOPE"))?
                }
                None if !type_scope.is_empty() && args.get("type_scope").is_none() => {
                    policy.categories.clone()
                }
                None => vec![],
            };
            validate_categories(v, &categories)?;

            let mode: GrantMode = match args.get("mode").and_then(Value::as_str) {
                Some("direct") => GrantMode::Direct,
                Some("forward") => GrantMode::Forward,
                Some(_) => bail!("INVALID_MODE"),
                None => {
                    if policy.forward.enabled && legacy_scope.is_empty() {
                        GrantMode::Forward
                    } else {
                        GrantMode::Direct
                    }
                }
            };

            let label = args
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(80).collect::<String>());

            let minutes = args
                .get("minutes")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("INVALID_DURATION"))?;
            if !VALID_GRANT_MINUTES.contains(&minutes) {
                bail!("INVALID_DURATION");
            }

            let id = random_id();
            let token = random_token();
            let grant = Grant {
                demand: None,
                approved_by: args["approved_by"].as_str().map(str::to_owned),
                scope: legacy_scope,
                type_scope,
                categories,
                sync_holds: BTreeMap::new(),
                label,
                mode,
                token: Some(token.clone()),
                created_at: now,
                expires_at: if minutes == 0 {
                    None
                } else {
                    Some(now + minutes * 60)
                },
                last_used: None,
                revoked: false,
                paused: false,
            };
            let body = v.seal(&format!("grant/{id}"), &serde_json::to_vec(&grant)?)?;
            v.conn.execute(
                "INSERT INTO grants(id,token_hash,body) VALUES(?1,?2,?3)",
                params![id, hash(&token), body],
            )?;
            Ok(json!({
                "id": id,
                "token": token,
                "mode": grant.mode,
                "expires_at": grant.expires_at,
                "label": grant.label,
            }))
        }
        "mcp_list" => {
            let mut values = Vec::new();
            for (id, g) in load_grants(&v.conn, &v.key, &v.id)? {
                let status = g.status(now);
                values.push(json!({
                    "id": id,
                    "label": g.label,
                    "approved_by": g.approved_by,
                    "mode": g.mode,
                    "type_scope": g.type_scope,
                    "scope": g.scope,
                    "categories": g.categories,
                    "created_at": g.created_at,
                    "expires_at": g.expires_at,
                    "last_used": g.last_used,
                    "status": status,
                    "has_token": status == "active" && g.token.is_some(),
                }));
            }
            Ok(json!(values))
        }
        "mcp_revoke" | "mcp_pause" | "mcp_resume" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("INVALID_ID"))?;
            let body: String =
                v.conn
                    .query_row("SELECT body FROM grants WHERE id=?1", [id], |r| r.get(0))?;
            let mut g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
            if let Some(peer) = args["peer"].as_str() {
                if g.approved_by.as_deref() != Some(peer) {
                    bail!("该设备无权管理此授权");
                }
            }
            if action == "mcp_revoke" {
                g.revoked = true;
                g.token = None;
            } else {
                g.paused = action == "mcp_pause";
            }
            store_grant(&v.conn, &v.key, &v.id, id, &g)?;
            Ok(Value::Null)
        }
        "mcp_delete" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("INVALID_ID"))?;
            let body: String =
                v.conn
                    .query_row("SELECT body FROM grants WHERE id=?1", [id], |r| r.get(0))?;
            let g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
            let active = matches!(g.status(now), "active" | "paused");
            if active {
                bail!("GRANT_STILL_ACTIVE");
            }
            v.conn.execute("DELETE FROM grants WHERE id=?1", [id])?;
            Ok(Value::Null)
        }
        "mcp_prune" => {
            let mut removed = 0usize;
            for (id, g) in load_grants(&v.conn, &v.key, &v.id)? {
                if !g.is_live(now) {
                    v.conn.execute("DELETE FROM grants WHERE id=?1", [&id])?;
                    removed += 1;
                }
            }
            Ok(json!({"removed": removed}))
        }
        "audit" => {
            let mut statement = v.conn.prepare(
                "SELECT at,grant_id,tool,result,detail FROM access_audit ORDER BY seq DESC LIMIT 200",
            )?;
            let rows = statement.query_map([], |r| {
                Ok(json!({
                    "at": r.get::<_, i64>(0)?,
                    "grant_id": r.get::<_, Option<String>>(1)?,
                    "tool": r.get::<_, String>(2)?,
                    "result": r.get::<_, String>(3)?,
                    "detail": r.get::<_, Option<String>>(4)?,
                }))
            })?;
            Ok(json!(rows.collect::<rusqlite::Result<Vec<_>>>()?))
        }
        "audit_clear" => {
            v.conn.execute("DELETE FROM access_audit", [])?;
            Ok(Value::Null)
        }
        _ => bail!("UNKNOWN_COMMAND"),
    }
}

pub fn active_token(v: &Vault, id: &str, now: i64) -> Result<Zeroizing<String>> {
    let body: String = v
        .conn
        .query_row("SELECT body FROM grants WHERE id=?1", [id], |r| r.get(0))
        .map_err(|_| anyhow!("INVALID_ID"))?;
    let g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
    g.require_active(now)?;
    let token = g.token.ok_or_else(|| anyhow!("TOKEN_UNAVAILABLE"))?;
    Ok(Zeroizing::new(token))
}

pub fn record_audit(
    conn: &Connection,
    now: i64,
    grant_id: Option<&str>,
    tool: &str,
    outcome: &str,
    detail: Option<&str>,
) {
    let known_tool = normalize_tool_name(tool);
    let _ = conn.execute(
        "INSERT INTO access_audit(at,grant_id,tool,result,detail) VALUES(?1,?2,?3,?4,?5)",
        params![now, grant_id, known_tool, outcome, detail],
    );
}

pub fn normalize_tool_name(tool: &str) -> &'static str {
    match tool {
        "get_approval_status" => "get_approval_status",
        "list_authorized_items" => "list_authorized_items",
        "read_fields" => "read_fields",
        "run_task" => "run_task",
        "forward_ssh" => "forward_ssh",
        "forward_http" => "forward_http",
        IMPORT_LOCAL_FILES => IMPORT_LOCAL_FILES,
        "save_category" => "save_category",
        "update_item_metadata" => "update_item_metadata",
        _ => "unknown",
    }
}

pub fn audit_outcome(err_code: &str) -> &'static str {
    match err_code {
        "AUTH_INVALID" => "invalid",
        "AUTH_REVOKED" => "revoked",
        "AUTH_PAUSED" => "paused",
        "AUTH_EXPIRED" => "expired",
        "INACCESSIBLE" => "inaccessible",
        "SECRET_ISOLATED" => "secret_isolated",
        "FORWARD_DISABLED" | "PROTOCOL_DISABLED" => "forward_disabled",
        "HOST_NOT_ALLOWED" | "HOST_NOT_PINNED" => "host_blocked",
        "FORWARD_TIMEOUT" => "timeout",
        "INVALID_REQUEST" | "UNSUPPORTED_PROTOCOL" => "invalid_request",
        _ => "failed",
    }
}

pub(crate) fn forward_outcome(result: &Result<Value>) -> &'static str {
    match result {
        // 任务中途失败仍会返回已完成步骤，不能将部分结果记为成功。
        Ok(value) => value["error"].as_str().map(audit_outcome).unwrap_or("ok"),
        Err(e) => audit_outcome(&e.to_string()),
    }
}

// 旧服务器的“关联密钥说明”可能实际存放内嵌私钥，敏感性须和 SSH 解析规则一致。
pub(crate) fn secret_field(item: &Item, field: &crate::vault::Field) -> bool {
    let key = item.canonical_field_key(field).unwrap_or(&field.id);
    field.mode == "secret"
        || is_secret_type_field_key(item.template_id(), key)
        || (item.template_id() == "server"
            && key == "key"
            && field
                .value
                .as_deref()
                .is_some_and(|v| v.trim_start().starts_with("-----BEGIN ")))
}

/// 解析某条目在当前授权下允许的字段列表：返回 Vec<(对外字段名, 是否密文)>。
fn authorized_fields_for_item(g: &Grant, item: &Item) -> Option<Vec<(String, bool)>> {
    if g.sync_holds.contains_key(&item.id) {
        return None;
    }
    matching_fields_for_item(g, item)
}

// 导入、移类和首次同步的影响检查必须使用原始签发范围，不受现有排除决定影响。
fn matching_fields_for_item(g: &Grant, item: &Item) -> Option<Vec<(String, bool)>> {
    if let Some(policy) = &g.demand {
        return policy.fields(item);
    }
    if !g.type_scope.is_empty() {
        if !category_matches(&g.categories, item.category.as_deref()) {
            return None;
        }
        let template_id = item.template_id();
        let allowed_keys = g.type_scope.get(template_id)?;
        let mut out = Vec::new();
        for key in allowed_keys {
            if COMMON_FIELD_KEYS.contains(&key.as_str()) {
                out.push((key.clone(), false));
            } else if key == CUSTOM_TEXT_KEY {
                for field in &item.fields {
                    if item.canonical_field_key(field).is_none() && field.mode != "secret" {
                        out.push((field.id.clone(), false));
                    }
                }
            } else if key == CUSTOM_SECRET_KEY {
                for field in &item.fields {
                    if item.canonical_field_key(field).is_none() && field.mode == "secret" {
                        out.push((field.id.clone(), true));
                    }
                }
            } else if let Some(field) = item.find_field_by_key(key) {
                out.push((key.clone(), secret_field(item, field)));
            }
        }
        if out.is_empty() {
            return None;
        }
        return Some(out);
    }

    // 兼容旧版按条目 ID 授权。
    let allowed = g.scope.get(&item.id)?;
    let actual = item.field_ids();
    let mut out = Vec::new();
    for field_id in allowed {
        if actual.contains(field_id) {
            let is_secret = item
                .fields
                .iter()
                .find(|f| &f.id == field_id)
                .is_some_and(|f| secret_field(item, f));
            out.push((field_id.clone(), is_secret));
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

// 授权码只保存在签发设备。接收同步时必须在本机写入事务内再次判断。
pub(crate) fn category_move_expands_grants(
    conn: &Connection,
    key: &[u8; 32],
    vault_id: &str,
    from: Option<&str>,
    moved: &Item,
    now: i64,
) -> Result<bool> {
    if moved.trashed || moved.category.as_deref() == from {
        return Ok(false);
    }
    Ok(load_grants(conn, key, vault_id)?.iter().any(|(_, grant)| {
        grant.is_live(now)
            && !grant.type_scope.is_empty()
            && !category_matches(&grant.categories, from)
            && matching_fields_for_item(grant, moved).is_some()
    }))
}

fn store_grant(
    conn: &Connection,
    key: &[u8; 32],
    vault_id: &str,
    id: &str,
    grant: &Grant,
) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(grant)?);
    let body = seal_with(key, vault_id, &format!("grant/{id}"), &bytes)?;
    anyhow::ensure!(
        conn.execute("UPDATE grants SET body=?2 WHERE id=?1", params![id, body])? == 1,
        "INACCESSIBLE"
    );
    Ok(())
}

fn load_grants(conn: &Connection, key: &[u8; 32], vault_id: &str) -> Result<Vec<(String, Grant)>> {
    let mut stmt = conn.prepare("SELECT id,body FROM grants ORDER BY rowid")?;
    let mut rows = stmt.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let body: String = row.get(1)?;
        let bytes = unseal_with(key, vault_id, &format!("grant/{id}"), &body)?;
        result.push((id, serde_json::from_slice(&bytes)?));
    }
    Ok(result)
}

// 每批只解密一次授权表。仅将命中项的用途和字段摘要交给桌面，不能返回授权码。
pub(crate) fn import_impacts(v: &Vault, items: &[Item], now: i64) -> Result<Vec<Vec<Value>>> {
    let mut impacts = vec![Vec::new(); items.len()];
    let isolated = load_policy(v)?.forward.enabled;
    for (id, grant) in load_grants(&v.conn, &v.key, &v.id)? {
        if grant.is_live(now) {
            for (item, list) in items.iter().zip(&mut impacts) {
                if let Some(fields) = matching_fields_for_item(&grant, item) {
                    list.push(grant.access_summary(&id, fields, now, isolated));
                }
            }
        }
    }
    Ok(impacts)
}

fn category_matches(allowed: &[String], item_category: Option<&str>) -> bool {
    if allowed.is_empty() {
        return true;
    }
    match item_category {
        Some(cat) => allowed.iter().any(|c| c == cat),
        None => allowed.iter().any(|c| c == crate::vault::UNCATEGORIZED_ID),
    }
}

// 字段集合在入口按条目计算一次。旧授权码可能直接授权底层 UUID，先匹配原键。
fn item_field_authorized<'a>(
    allowed: &'a [(String, bool)],
    item: &Item,
    requested: &str,
) -> Option<(&'a str, bool)> {
    let find = |key: &str| {
        allowed
            .iter()
            .find(|(k, _)| k == key)
            .map(|(k, secret)| (k.as_str(), *secret))
    };
    find(requested).or_else(|| {
        let field = item.fields.iter().find(|f| f.id == requested)?;
        find(item.canonical_field_key(field)?)
    })
}

// 按需搜索和任务定位使用相同的公开地址，路径、查询串和内嵌凭据不参与匹配。
fn locator_value(key: &str, value: String, on_demand: bool) -> Option<String> {
    if on_demand
        && (matches!(key, "url" | "website")
            || (key == "host" && value.contains(['/', '?', '#', '@', '\\'])))
    {
        let (url, _) = forward::resolve_http_target(None, Some(&value), true).ok()?;
        return Some(url.origin().ascii_serialization());
    }
    (!value.is_empty()).then_some(value)
}

fn supports_http(item: &Item) -> bool {
    matches!(
        item.template_id(),
        "token" | "login" | "app" | "server" | "custom"
    )
}

fn forward_capabilities_for_item(item: &Item, settings: &ForwardSettings) -> Vec<&'static str> {
    let mut caps = Vec::new();
    if settings.allow_ssh && item.template_id() == "server" {
        caps.push("ssh");
    }
    if settings.allow_http && supports_http(item) {
        caps.push("http");
    }
    caps
}

/// 同步执行本地只读访问（测试与无转发路径的便捷入口）。
pub fn access(v: &mut Vault, token: &str, tool: &str, args: &Value, now: i64) -> Result<Value> {
    let plan = prepare_access(v, token, tool, args, now, &PathBuf::new(), None)?;
    match plan {
        AccessPlan::Ready(val) | AccessPlan::Changed(val) => Ok(val),
        AccessPlan::Import(_) => bail!("INACCESSIBLE"),
        AccessPlan::Forward {
            grant_id,
            tool,
            target_summary,
            job,
        } => {
            let res = forward::execute(job);
            let outcome = forward_outcome(&res);
            record_audit(&v.conn, now, Some(&grant_id), tool, outcome, Some(&target_summary));
            res
        }
    }
}

/// 两阶段访问入口：本地查询直接返回 Ready，远程转发校验并解密后返回 ForwardJob，避免长时间持有 Engine 锁。
pub fn prepare_access(
    v: &mut Vault,
    token: &str,
    tool: &str,
    args: &Value,
    now: i64,
    _root: &Path,
    _askpass_bin: Option<PathBuf>,
) -> Result<AccessPlan> {
    let grant = active_grant(v, token, tool, now)?;
    let policy = load_policy(v)?;
    // 此入口没有审批会话，不能构造 SSH 任务。由 execute_granted 统一拒绝并记录。
    execute_granted(v, grant, tool, args, now, &policy, None)
}

fn active_grant(v: &Vault, token: &str, tool: &str, now: i64) -> Result<(String, Grant)> {
    let token = token.trim();
    let found: Option<(String, String)> = if token.is_empty() {
        None
    } else {
        v.conn
            .query_row(
                "SELECT id,body FROM grants WHERE token_hash=?1",
                [hash(token)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
    };
    let Some((id, body)) = found else {
        record_audit(&v.conn, now, None, tool, "invalid", None);
        bail!("AUTH_INVALID");
    };
    let grant: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
    grant.require_active(now).inspect_err(|e| {
        record_audit(
            &v.conn,
            now,
            Some(&id),
            tool,
            audit_outcome(&e.to_string()),
            None,
        );
    })?;
    Ok((id, grant))
}

fn resolve_fields<'a>(
    item: &Item,
    allowed: &'a [(String, bool)],
    fields: &'a Value,
    isolate: bool,
    invalid: &'static str,
) -> Result<Vec<(&'a str, &'a str)>> {
    let fields = fields
        .as_array()
        .filter(|fields| !fields.is_empty())
        .ok_or_else(|| anyhow!(invalid))?;
    fields
        .iter()
        .map(|field| {
            let requested = field.as_str().ok_or_else(|| anyhow!(invalid))?;
            let (key, secret) = item_field_authorized(allowed, item, requested)
                .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
            if isolate && secret {
                bail!("SECRET_ISOLATED");
            }
            Ok((requested, key))
        })
        .collect()
}

// 整批权限核对完再读取，返回键保留客户端使用的字段名或 UUID。
fn read_fields(v: &Vault, item: &Item, fields: &[(&str, &str)]) -> Result<Value> {
    let mut values = serde_json::Map::new();
    for &(requested, key) in fields {
        let value = v
            .item_field_value(item, key)
            .map_err(|_| anyhow!("INACCESSIBLE"))?;
        values.insert(
            requested.to_owned(),
            match value {
                Some(value) => json!({"present":true,"value":value}),
                None => json!({"present":false}),
            },
        );
    }
    Ok(Value::Object(values))
}

fn execute_granted(
    v: &mut Vault,
    (id, mut g): (String, Grant),
    tool: &str,
    args: &Value,
    now: i64,
    policy: &McpPolicy,
    prepared: Option<ForwardJob>,
) -> Result<AccessPlan> {
    let known_tool = normalize_tool_name(tool);
    let audit_id = (!id.is_empty()).then(|| id.clone());
    let result: Result<(AccessPlan, Option<String>)> = (|| {
        let forward_active = policy.forward.enabled || g.mode == GrantMode::Forward;
        let effective_mode = if forward_active { "forward" } else { "direct" };

        let (plan, detail) = match tool {
            "list_authorized_items" => {
                let query = args
                    .get("query")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty());
                let item_type_filter = args
                    .get("item_type")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let category_filter = args
                    .get("category")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty());

                let candidate_items: Vec<Item> = if g.demand.is_some() || !g.type_scope.is_empty() {
                    v.items()?
                } else {
                    let mut out = Vec::new();
                    for item_id in g.scope.keys() {
                        if let Ok(item) = v.item(item_id) {
                            out.push(item);
                        }
                    }
                    out
                };

                let mut items = Vec::new();
                for item in candidate_items {
                    if !item.available(now) {
                        continue;
                    }
                    let Some(allowed) = authorized_fields_for_item(&g, &item) else {
                        continue;
                    };
                    let template_id = item.template_id();
                    if let Some(wanted) = item_type_filter {
                        if template_id != wanted {
                            continue;
                        }
                    }

                    let mut readable_fields = Vec::new();
                    let mut isolated_secrets = Vec::new();
                    for (field_key, is_secret) in &allowed {
                        if forward_active && *is_secret {
                            isolated_secrets.push(field_key.clone());
                        } else {
                            readable_fields.push(field_key.clone());
                        }
                    }

                    let has_field = |k: &str| allowed.iter().any(|(f, _)| f == k);
                    let current_category = item.category.as_deref().unwrap_or("uncategorized");
                    let category_id = has_field("category").then_some(current_category);
                    let category_name = if category_id.is_some() {
                        match &item.category {
                            Some(cid) => v.category_name(cid)?,
                            None => None,
                        }
                    } else {
                        None
                    };
                    if let Some(cat_filter) = &category_filter {
                        // 手动码已明确限定的分类 ID 可用作筛选条件，不因此披露分类字段。
                        let can_filter_id = category_id.is_some()
                            || (g.demand.is_none()
                                && g.categories.iter().any(|id| id == current_category));
                        let matched_cat = category_name
                            .as_deref()
                            .is_some_and(|n| n.to_lowercase().contains(cat_filter))
                            || (can_filter_id && current_category.eq_ignore_ascii_case(cat_filter));
                        if !matched_cat {
                            continue;
                        }
                    }

                    // 仅用当前已授权且非敏感的定位字段构建摘要和搜索语料，杜绝越权检索预言机。
                    let mut summary_map = serde_json::Map::new();
                    let mut searchable_parts: Vec<String> = vec![template_id.to_owned()];
                    let locator_keys = [
                        "host", "port", "protocol", "username", "service", "url", "website",
                        "engine", "database", "account", "issuer", "ssid", "product",
                    ];
                    for key in locator_keys {
                        if !allowed.iter().any(|(f, secret)| f == key && !secret) {
                            continue;
                        }
                        if let Some(val) = v
                            .item_field_value(&item, key)?
                            .and_then(|value| locator_value(key, value, g.demand.is_some()))
                        {
                            searchable_parts.push(val.to_lowercase());
                            summary_map.insert(key.into(), json!(val));
                        }
                    }
                    if has_field("notes") && g.demand.is_some() {
                        if let Some(notes) = &item.notes {
                            searchable_parts.push(notes.to_lowercase());
                            summary_map.insert("notes".into(), json!(notes));
                        }
                    }
                    if has_field("name") {
                        searchable_parts.push(item.name.to_lowercase());
                    }
                    if has_field("alias") {
                        if let Some(alias) = &item.alias {
                            searchable_parts.push(alias.to_lowercase());
                        }
                    }
                    if let Some(cat) = &category_name {
                        searchable_parts.push(cat.to_lowercase());
                    }

                    if let Some(q) = &query {
                        if !searchable_parts.iter().any(|part| part.contains(q)) {
                            continue;
                        }
                    }

                    let all_field_keys: Vec<String> =
                        allowed.iter().map(|(k, _)| k.clone()).collect();
                    let mut entry = json!({
                        "item_ref": item.id,
                        "type": template_id,
                        "field_ids": if forward_active { &readable_fields } else { &all_field_keys },
                        "allowed_fields": all_field_keys,
                    });
                    if has_field("name") {
                        entry["name"] = json!(item.name);
                    }
                    if has_field("alias") {
                        if let Some(alias) = &item.alias {
                            entry["alias"] = json!(alias);
                        }
                    }
                    if let Some(id) = category_id {
                        entry["category_id"] = json!(id);
                    }
                    if let Some(cat) = category_name {
                        entry["category"] = json!(cat);
                    }
                    if !summary_map.is_empty() {
                        entry["summary"] = Value::Object(summary_map);
                    }
                    if g.demand.is_some() {
                        // 可申请的字段不代表已获得读取权限。
                        entry["requestable_fields"] = entry["field_ids"].take();
                        entry["allowed_fields"] = json!([]);
                        entry["field_ids"] = json!([]);
                    }
                    if forward_active {
                        entry["isolated_secret_fields"] = json!(isolated_secrets);
                    }
                    if g.demand.is_some() || forward_active {
                        entry["forward_capabilities"] =
                            json!(forward_capabilities_for_item(&item, &policy.forward));
                    }
                    items.push(entry);
                }

                let mut payload = json!({
                    "mode": effective_mode,
                    "forwarding": {
                        "enabled": forward_active,
                        "allow_ssh": forward_active && policy.forward.allow_ssh,
                        "allow_http": forward_active && policy.forward.allow_http,
                    },
                    "items": items,
                });
                if g.demand.is_some() {
                    payload["mode"] = json!("on_demand");
                    payload["forwarding"] = json!({
                        "enabled":true, "allow_ssh":policy.forward.allow_ssh,
                        "allow_http":policy.forward.allow_http, "requires_approval":true,
                        "secret_isolation":policy.forward.enabled
                    });
                }
                if !g.type_scope.is_empty() {
                    payload["authorized_types"] = json!(g.type_scope);
                }
                let detail = item_type_filter.map(|t| format!("type={t}"));
                (AccessPlan::Ready(payload), detail)
            }
            "read_fields" => {
                let item_id = args
                    .get("item_ref")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                let item = v.item(item_id).map_err(|_| anyhow!("INACCESSIBLE"))?;
                if !item.available(now) {
                    bail!("INACCESSIBLE");
                }
                let allowed =
                    authorized_fields_for_item(&g, &item).ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                // 手动码沿用统一的不可访问错误，不区分缺失、空清单和越权。
                let fields = resolve_fields(
                    &item,
                    &allowed,
                    &args["field_ids"],
                    forward_active,
                    "INACCESSIBLE",
                )?;
                let values = read_fields(v, &item, &fields)?;
                let detail = format!("type={} fields={}", item.template_id(), fields.len());
                (
                    AccessPlan::Ready(json!({
                        "item_ref": item_id,
                        "type": item.template_id(),
                        "mode": effective_mode,
                        "fields": values,
                    })),
                    Some(detail),
                )
            }
            "forward_ssh" | "forward_http" | "run_task" => {
                // 直接使用手动码的 HTTP 调用没有按需预览。其他路径只执行本次核对过的任务。
                let job = match prepared {
                    Some(job) => job,
                    None if tool == "forward_http" => {
                        let id = args["item_ref"]
                            .as_str()
                            .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                        let item = v.item(id).map_err(|_| anyhow!("INACCESSIBLE"))?;
                        if !item.available(now) {
                            bail!("INACCESSIBLE");
                        }
                        let allowed = authorized_fields_for_item(&g, &item)
                            .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                        let http = prepare_http(v, &g, &item, &allowed, args, &policy.forward)?;
                        ForwardJob::Http(http.job)
                    }
                    None => bail!("INACCESSIBLE"),
                };
                (
                    AccessPlan::Forward {
                        grant_id: id.clone(),
                        tool: known_tool,
                        target_summary: job.target_summary().to_owned(),
                        job,
                    },
                    None,
                )
            }
            _ => bail!("UNKNOWN_TOOL"),
        };

        if g.demand.is_some() {
            return Ok((plan, detail));
        }
        g.last_used = Some(now);
        store_grant(&v.conn, &v.key, &v.id, &id, &g)?;
        Ok((plan, detail))
    })();

    match result {
        Ok((plan @ (AccessPlan::Ready(_) | AccessPlan::Changed(_)), detail)) => {
            record_audit(
                &v.conn,
                now,
                audit_id.as_deref(),
                known_tool,
                "ok",
                detail.as_deref(),
            );
            Ok(plan)
        }
        Ok((AccessPlan::Import(_), _)) => bail!("INACCESSIBLE"),
        Ok((forward_plan @ AccessPlan::Forward { .. }, _)) => {
            // 转发任务的审计在远程执行完成后写入最终结果（ok / timeout / failed）。
            Ok(forward_plan)
        }
        Err(error) => {
            let outcome = audit_outcome(&error.to_string());
            record_audit(&v.conn, now, audit_id.as_deref(), known_tool, outcome, None);
            Err(error)
        }
    }
}

// 审批预览和手动码转发必须选中同一把密钥。ID 优先，旧名称或别名必须唯一。
fn resolve_ssh_key(v: &Vault, reference: &str, now: i64) -> Result<Option<Item>> {
    let mut items = v.items()?;
    if let Some(index) = items.iter().position(|item| item.id == reference) {
        return Ok(Some(items.swap_remove(index)));
    }
    let mut matches = items.into_iter().filter(|item| {
        item.template_id() == "rsa" && item.available(now) && item.matches_label(reference)
    });
    let first = matches.next();
    if matches.next().is_some() {
        bail!("INACCESSIBLE");
    }
    Ok(first)
}

// 一次 MCP 调用的原始参数与执行环境固定，手动码和补充审批共用同一份输入。
struct AccessCall<'a> {
    source: &'a demand::Source,
    task_start: Option<usize>,
    tool: &'static str,
    args: &'a Value,
    now: i64,
    root: &'a Path,
    askpass: Option<PathBuf>,
}

struct PreparedSsh {
    login: std::sync::Arc<forward::SshLogin>,
    expires: Option<i64>,
    summary: String,
    item_name: String,
    key_name: Option<String>,
    binding: String,
    key_item: Option<String>,
}

fn prepare_ssh_login(
    v: &Vault,
    g: &Grant,
    item: &Item,
    allowed: &[(String, bool)],
    record: &str,
    settings: &ForwardSettings,
    call: &AccessCall<'_>,
) -> Result<PreparedSsh> {
    let now = call.now;
    if !settings.enabled && g.mode != GrantMode::Forward {
        bail!("FORWARD_DISABLED");
    }
    if !settings.allow_ssh {
        bail!("PROTOCOL_DISABLED");
    }
    if item.template_id() != "server" {
        bail!("UNSUPPORTED_PROTOCOL");
    }

    // 仅允许读取在授权范围内的字段。
    let read_authorized = |key: &str| -> Result<Option<String>> {
        if item_field_authorized(allowed, item, key).is_none() {
            return Ok(None);
        }
        v.item_field_value(item, key)
    };

    if let Some(protocol) = read_authorized("protocol")? {
        let proto = protocol.trim();
        if !proto.is_empty() && !proto.eq_ignore_ascii_case("ssh") {
            bail!("UNSUPPORTED_PROTOCOL");
        }
    }

    let host = read_authorized("host")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
    forward::validate_ssh_token(&host, false)?;

    let port: u16 = match read_authorized("port")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw.parse::<u16>().map_err(|_| anyhow!("INVALID_REQUEST"))?,
        None => 22,
    };
    if port == 0 {
        bail!("INVALID_REQUEST");
    }

    let username = read_authorized("username")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(u) = &username {
        forward::validate_ssh_token(u, false)?;
    }

    let mut secrets: Vec<Zeroizing<String>> = Vec::new();
    let password = read_authorized("password")?
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);
    if let Some(p) = &password {
        secrets.push(p.clone());
    }

    let mut private_key: Option<Zeroizing<String>> = None;
    let mut passphrase: Option<Zeroizing<String>> = None;

    let key_item = if let Some(key_ref) = call.args.get("key_item_ref") {
        let key_ref = key_ref.as_str().ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
        Some(v.item(key_ref).map_err(|_| anyhow!("INACCESSIBLE"))?)
    } else if let Some(value) = read_authorized("key")?.filter(|s| !s.trim().is_empty()) {
        if value.trim_start().starts_with("-----BEGIN ") {
            private_key = Some(Zeroizing::new(value));
            None
        } else {
            // 选定密钥后，引用失效、没有权限或缺少私钥都不能改用服务器密码。
            Some(resolve_ssh_key(v, value.trim(), now)?.ok_or_else(|| anyhow!("INACCESSIBLE"))?)
        }
    } else {
        None
    };
    // 预览和执行共用同一次解析，等待期间只保留版本摘要与非敏感展示信息。
    let mut binding = Sha256::new();
    binding.update(record.as_bytes());
    binding.update([u8::from(g.demand.is_some())]);
    let mut key_label = String::new();
    let mut key_name = None;
    let mut key_id = None;
    let mut expires = item.expires;
    if let Some(key_item) = key_item {
        if !key_item.available(now) || key_item.template_id() != "rsa" {
            bail!("INACCESSIBLE");
        }
        let key_fields =
            authorized_fields_for_item(g, &key_item).ok_or_else(|| anyhow!("INACCESSIBLE"))?;
        if item_field_authorized(&key_fields, &key_item, "private_key").is_none() {
            bail!("INACCESSIBLE");
        }
        private_key = v
            .item_field_value(&key_item, "private_key")?
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new);
        if private_key.is_none() {
            bail!("INVALID_REQUEST");
        }
        binding.update(Zeroizing::new(serde_json::to_vec(&key_item)?).as_slice());
        expires = expires.into_iter().chain(key_item.expires).min();
        key_label = format!(" · {}", key_item.name);
        key_name = Some(key_item.name.clone());
        key_id = Some(key_item.id.clone());
        if item_field_authorized(&key_fields, &key_item, "passphrase").is_some() {
            passphrase = v
                .item_field_value(&key_item, "passphrase")?
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new);
        }
    }

    if let Some(k) = &private_key {
        secrets.push(k.clone());
    }
    if let Some(pp) = &passphrase {
        if pp.contains(['\n', '\r', '\0']) {
            bail!("INVALID_REQUEST");
        }
        secrets.push(pp.clone());
    }
    if private_key.is_none() && password.is_none() {
        bail!("INVALID_REQUEST");
    }

    let target_summary = format!("ssh:{host}:{port}");
    let summary = format!(
        "{} · {}@{host}:{port}{key_label}",
        item.name,
        username.as_deref().unwrap_or("(local user)")
    );
    Ok(PreparedSsh {
        summary,
        item_name: item.name.clone(),
        key_name,
        binding: hex::encode(binding.finalize()),
        key_item: key_id,
        expires,
        login: std::sync::Arc::new(forward::SshLogin {
            host,
            port,
            username,
            password,
            private_key,
            passphrase,
            root: call.root.to_path_buf(),
            askpass_bin: call.askpass.clone(),
            target_summary,
            secrets,
        }),
    })
}

// 路由和请求方法由已批准的 URL 和 method 决定，不能再由头字段覆盖。
fn request_header(name: &str, value: Zeroizing<String>) -> Result<(HeaderName, HeaderValue)> {
    let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| anyhow!("INVALID_REQUEST"))?;
    if matches!(
        name.as_str(),
        "host" | "x-http-method-override" | "x-method-override" | "x-http-method"
    ) {
        bail!("INVALID_REQUEST");
    }
    // 模板替换后的头值可能含凭据，预检时即按 HTTP 规则解析并禁止在调试输出中展示。
    let mut value = HeaderValue::from_str(&value).map_err(|_| anyhow!("INVALID_REQUEST"))?;
    value.set_sensitive(true);
    Ok((name, value))
}

// 审批仅展示注入前的 URL 和字段位置。可执行请求独立保管，等待期间不会存入会话。
struct PreparedHttp<'a> {
    job: Box<HttpJob>,
    original_url: Url,
    header_names: Vec<&'a str>,
    original_body: Option<&'a Value>,
    auth_mode: &'a str,
    refs: BTreeSet<(String, String)>,
}

fn prepare_http<'a>(
    v: &Vault,
    g: &Grant,
    item: &Item,
    allowed: &[(String, bool)],
    args: &'a Value,
    settings: &ForwardSettings,
) -> Result<PreparedHttp<'a>> {
    if !settings.enabled && g.mode != GrantMode::Forward {
        bail!("FORWARD_DISABLED");
    }
    if !settings.allow_http {
        bail!("PROTOCOL_DISABLED");
    }
    if !supports_http(item) {
        bail!("UNSUPPORTED_PROTOCOL");
    }
    let method = args["method"]
        .as_str()
        .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
    let method = match method.trim().to_ascii_uppercase().as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        "HEAD" => Method::HEAD,
        "OPTIONS" => Method::OPTIONS,
        _ => bail!("INVALID_REQUEST"),
    };
    let template_id = item.template_id();
    let raw_headers = args
        .get("headers")
        .map(|h| h.as_object().ok_or_else(|| anyhow!("INVALID_REQUEST")))
        .transpose()?;
    let requested_url = args
        .get("url")
        .map(|u| u.as_str().ok_or_else(|| anyhow!("INVALID_REQUEST")))
        .transpose()?;
    let base = ["url", "website", "host"].into_iter().find_map(|key| {
        let (field, _) = item_field_authorized(allowed, item, key)?;
        let field = item.find_field_by_key(field)?;
        item.projected_value(field).filter(|s| !s.trim().is_empty())
    });
    let (original_url, url_summary) =
        forward::resolve_http_target(requested_url, base, settings.allow_unpinned_hosts)?;
    let mut url = original_url.clone();
    let injection = match args.get("auth_injection") {
        None => BTreeMap::new(),
        Some(raw) => {
            BTreeMap::<&str, &str>::deserialize(raw).map_err(|_| anyhow!("INVALID_REQUEST"))?
        }
    };
    if !injection.keys().all(|key| {
        matches!(
            *key,
            "mode"
                | "field"
                | "username_field"
                | "password_field"
                | "header_name"
                | "prefix"
                | "param_name"
        )
    }) {
        bail!("INVALID_REQUEST");
    }
    let mut secrets = Vec::new();
    let mut refs = BTreeSet::new();
    let mut read_field =
        |location: &str, key: &str, sensitive: bool| -> Result<Zeroizing<String>> {
            let (canonical, secret) =
                item_field_authorized(allowed, item, key).ok_or_else(|| anyhow!("INACCESSIBLE"))?;
            refs.insert((location.to_owned(), canonical.to_owned()));
            let value = Zeroizing::new(
                v.item_field_value(item, canonical)?
                    .ok_or_else(|| anyhow!("INVALID_REQUEST"))?,
            );
            if sensitive || secret {
                secrets.push(value.clone());
            }
            Ok(value)
        };
    // 允许在 query 参数中使用模板占位符（绝不替换 host/scheme）。
    if let Some(raw_query) = original_url.query() {
        if raw_query.contains("{{") {
            let rendered_q = forward::render_template_string(raw_query, &mut |key, is_sec| {
                read_field("query", key, is_sec)
            })?;
            url.set_query(Some(&rendered_q));
        }
    }

    let mut headers = HeaderMap::new();
    let mut header_names = Vec::new();
    if let Some(raw_headers) = raw_headers {
        for (k, val) in raw_headers {
            header_names.push(k.as_str());
            let raw = val.as_str().ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            let rendered = forward::render_template_string(raw, &mut |key, is_sec| {
                read_field(&format!("header:{}", k.to_ascii_lowercase()), key, is_sec)
            })?;
            let (name, value) = request_header(k, rendered)?;
            headers.append(name, value);
        }
    }

    let original_body = args.get("body");
    let body = match original_body {
        None | Some(Value::Null) => None,
        Some(value) => {
            let serialized;
            let raw = if let Some(text) = value.as_str() {
                text
            } else {
                headers
                    .entry(CONTENT_TYPE)
                    .or_insert(HeaderValue::from_static("application/json"));
                serialized = value.to_string();
                &serialized
            };
            Some(forward::render_template_string(raw, &mut |key, secret| {
                read_field("body", key, secret)
            })?)
        }
    };

    let auth_mode = match injection.get("mode").copied().unwrap_or("auto") {
        "auto" => match template_id {
            "token" => "bearer",
            "login" | "app" => "basic",
            _ => "template_only",
        },
        mode => mode,
    };
    let field = injection.get("field").copied();
    let prefix = injection.get("prefix").copied();
    let auth_header = match auth_mode {
        "bearer" => {
            let key = field.unwrap_or(match template_id {
                "token" => "token",
                "app" => "client_secret",
                _ => "password",
            });
            let secret = read_field("auth", key, true)?;
            Some((
                "Authorization",
                format!("{}{}", prefix.unwrap_or("Bearer "), secret.as_str()),
            ))
        }
        "basic" => {
            let (user_key, pass_key) = if template_id == "app" {
                ("client_id", "client_secret")
            } else {
                ("username", "password")
            };
            let user = read_field(
                "auth",
                injection.get("username_field").copied().unwrap_or(user_key),
                false,
            )?;
            let pass = read_field(
                "auth",
                injection.get("password_field").copied().unwrap_or(pass_key),
                true,
            )?;
            let combined = Zeroizing::new(format!("{}:{}", user.as_str(), pass.as_str()));
            let encoded = Zeroizing::new(B64.encode(combined.as_bytes()));
            let header = format!("Basic {}", encoded.as_str());
            secrets.push(encoded);
            Some(("Authorization", header))
        }
        "header" => {
            let name = injection
                .get("header_name")
                .copied()
                .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            let secret = read_field(
                &format!("header:{}", name.to_ascii_lowercase()),
                field.unwrap_or("token"),
                true,
            )?;
            Some((
                name,
                format!("{}{}", prefix.unwrap_or_default(), secret.as_str()),
            ))
        }
        "query" => {
            let param = injection
                .get("param_name")
                .copied()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            let secret = read_field(&format!("query:{param}"), field.unwrap_or("token"), true)?;
            url.query_pairs_mut().append_pair(param, &secret);
            None
        }
        "template_only" | "none" => None,
        _ => bail!("INVALID_REQUEST"),
    };
    if let Some((name, value)) = auth_header {
        let (name, value) = request_header(name, Zeroizing::new(value))?;
        headers.insert(name, value);
    }
    let timeout_secs = forward::timeout_secs(args, settings.http_timeout_secs)?;
    let target_summary = format!("http:{method} {url_summary}");
    Ok(PreparedHttp {
        original_url,
        header_names,
        original_body,
        auth_mode,
        refs,
        job: Box::new(HttpJob {
            method,
            url,
            headers,
            body,
            timeout_secs,
            target_summary,
            secrets,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    pub(super) fn make_server_item(
        name: &str,
        host: &str,
        username: &str,
        password: &str,
    ) -> Value {
        json!({
            "kind": "custom",
            "name": name,
            "alias": "prod-alias",
            "fields": [
                {"id": "11111111-70a4-8001-8000-000000000001", "label": "主机地址", "mode": "text", "value": host},
                {"id": "11111111-70a4-8002-8000-000000000002", "label": "协议", "mode": "text", "value": "SSH"},
                {"id": "11111111-70a4-8003-8000-000000000003", "label": "端口", "mode": "text", "value": "22"},
                {"id": "11111111-70a4-8004-8000-000000000004", "label": "用户名", "mode": "text", "value": username},
                {"id": "11111111-70a4-8005-8000-000000000005", "label": "密码", "mode": "secret", "value": password},
                {"id": "11111111-70a4-8006-8000-000000000006", "label": "关联密钥说明", "mode": "text", "value": ""}
            ]
        })
    }

    #[test]
    fn type_scope_authorizes_all_matching_items_and_isolates_secrets_in_forward_mode() -> Result<()>
    {
        let root = std::env::temp_dir().join(format!("protoorigin-type-grants-{}", random_id()));
        std::fs::create_dir_all(&root)?;
        let setup = Vault::prepare("test-only-long-password")?;
        let mut v = setup.finish(&root)?;
        init(&v.conn)?;

        let s1 = v.command(
            "save",
            &json!({"item": make_server_item("生产网关", "10.0.1.10", "deploy", "SRV-PASS-1111")}),
        )?;
        let s1_id = s1["id"].as_str().unwrap().to_owned();
        let _login = v.command("save", &json!({"item":{"kind":"login","name":"私人邮箱","fields":[{"id":"username","label":"登录名","mode":"text","value":"me@example.com"},{"id":"password","label":"密码","mode":"secret","value":"EMAIL-SECRET"},{"id":"website","label":"站点地址","mode":"text","value":"https://mail.example.com"}]}}))?;

        // 保存统一的类型/字段策略
        command(
            &mut v,
            "mcp_policy_save",
            &json!({
                "type_scope": {
                    "server": ["name", "host", "port", "username", "password"]
                },
                "forward": {
                    "enabled": false,
                    "allow_ssh": true,
                    "allow_http": true,
                    "allow_unpinned_hosts": false,
                    "ssh_timeout_secs": 30,
                    "http_timeout_secs": 30
                }
            }),
        )?;

        // 签发基于策略的临时授权码（直连模式）
        let issued = command(&mut v, "mcp_issue", &json!({"minutes": 10, "label": "运维排查"}))?;
        let token = issued["token"].as_str().unwrap().to_owned();
        assert!(token.starts_with("po_"));
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

        // 后续新增的同类型服务器条目应自动受该类型策略覆盖
        let s2 = v.command(
            "save",
            &json!({"item": make_server_item("测试节点", "10.0.2.20", "ops", "SRV-PASS-2222")}),
        )?;
        let s2_id = s2["id"].as_str().unwrap().to_owned();

        let listed = access(
            &mut v,
            &token,
            "list_authorized_items",
            &json!({"query": "生产", "item_type": "server"}),
            now,
        )?;
        assert_eq!(listed["mode"], "direct");
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        assert_eq!(listed["items"][0]["item_ref"], s1_id);
        assert_eq!(listed["items"][0]["name"], "生产网关");
        assert_eq!(listed["items"][0]["summary"]["host"], "10.0.1.10");

        // 直连模式可读取新老服务器条目的规范字段（含 password）
        let fields = access(
            &mut v,
            &token,
            "read_fields",
            &json!({"item_ref": s2_id, "field_ids": ["host", "username", "password"]}),
            now,
        )?;
        assert_eq!(fields["fields"]["host"]["value"], "10.0.2.20");
        assert_eq!(fields["fields"]["password"]["value"], "SRV-PASS-2222");

        // 终端实时开启「安全转发模式」后，敏感字段立即隔离，非敏感字段仍可读
        command(
            &mut v,
            "mcp_policy_save",
            &json!({"forward": {"enabled": true, "allow_ssh": true, "allow_http": true, "allow_unpinned_hosts": false, "ssh_timeout_secs": 30, "http_timeout_secs": 30}}),
        )?;
        let err = access(
            &mut v,
            &token,
            "read_fields",
            &json!({"item_ref": s1_id, "field_ids": ["host", "password"]}),
            now,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "SECRET_ISOLATED");

        let safe_fields = access(
            &mut v,
            &token,
            "read_fields",
            &json!({"item_ref": s1_id, "field_ids": ["host", "username"]}),
            now,
        )?;
        assert_eq!(safe_fields["mode"], "forward");
        assert_eq!(safe_fields["fields"]["host"]["value"], "10.0.1.10");

        drop(v);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn forward_http_executes_with_injected_token_and_blocks_secret_read() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        auth = line.trim().to_owned();
                    }
                }
                let body = format!("{{\"seen\":\"{auth}\",\"ok\":true}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let root = std::env::temp_dir().join(format!("protoorigin-http-fwd-{}", random_id()));
        std::fs::create_dir_all(&root)?;
        let setup = Vault::prepare("test-only-long-password")?;
        let mut v = setup.finish(&root)?;
        init(&v.conn)?;

        let saved = v.command("save", &json!({"item":{"kind":"token","name":"本地测试 API","fields":[
            {"id":"token","label":"Token","mode":"secret","value":"TOP-SECRET-API-TOKEN-8888"},
            {"id":"service","label":"服务名称","mode":"text","value":"LocalMock"},
            {"id":"url","label":"服务地址","mode":"text","value":format!("http://{addr}")}
        ]}}))?;
        let id = saved["id"].as_str().unwrap();

        let issued = command(
            &mut v,
            "mcp_issue",
            &json!({
                "type_scope": {"token": ["name", "service", "url", "token"]},
                "mode": "forward",
                "minutes": 10
            }),
        )?;
        let token = issued["token"].as_str().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

        // 禁止直接读取 token 明文
        assert_eq!(
            access(
                &mut v,
                token,
                "read_fields",
                &json!({"item_ref": id, "field_ids": ["token"]}),
                now
            )
            .unwrap_err()
            .to_string(),
            "SECRET_ISOLATED"
        );

        // 禁止跨域发送到非绑定域名
        assert_eq!(
            access(
                &mut v,
                token,
                "forward_http",
                &json!({"item_ref": id, "method": "GET", "url": "https://evil.example/leak"}),
                now
            )
            .unwrap_err()
            .to_string(),
            "HOST_NOT_ALLOWED"
        );

        // 允许向条目基准地址的相对路径转发，自动注入 Bearer 并脱敏响应中的回显密文
        let resp = access(
            &mut v,
            token,
            "forward_http",
            &json!({"item_ref": id, "method": "GET", "url": "/v1/ping"}),
            now,
        )?;
        let _ = server.join();
        assert_eq!(resp["status"], 200);
        let body = resp["body"].as_str().unwrap();
        assert!(body.contains("[REDACTED_SECRET]"));
        assert!(!body.contains("TOP-SECRET-API-TOKEN-8888"));

        drop(v);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn scope_expiry_revocation_and_audit() -> Result<()> {
        let root = std::env::temp_dir().join(format!("protoorigin-grants-{}", random_id()));
        std::fs::create_dir_all(&root)?;
        let setup = Vault::prepare("test-only-long-password")?;

        let mut v = setup.finish(&root)?;
        init(&v.conn)?;
        let saved = v.command("save", &json!({"item":{"kind":"token","name":"PRIVATE-NAME-FIXTURE","notes":"PRIVATE-NOTES-FIXTURE","fields":[{"id":"token","label":"Token","mode":"secret","value":"TEST-SECRET-ONLY"},{"id":"service","label":"Service","mode":"text","value":""},{"id":"url","label":"URL","mode":"text","value":null}]}}))?;
        let id = saved["id"].as_str().unwrap();
        let issued = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["token","service","url"]},"minutes":10}),
        )?;
        let token = issued["token"].as_str().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let listed = access(&mut v, token, "list_authorized_items", &json!({}), now)?;
        assert!(!listed.to_string().contains("PRIVATE-"));
        assert_eq!(listed["items"][0]["item_ref"], id);
        let name_grant = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["name"]},"minutes":180}),
        )?;
        let name_summary = access(
            &mut v,
            name_grant["token"].as_str().unwrap(),
            "list_authorized_items",
            &json!({}),
            now,
        )?;
        assert_eq!(name_summary["items"][0]["name"], v.item(id)?.name);
        assert!(listed["items"][0].get("name").is_none());
        let values = access(
            &mut v,
            token,
            "read_fields",
            &json!({"item_ref":id,"field_ids":["token","service","url"]}),
            now,
        )?;
        assert_eq!(values["fields"]["token"]["value"], "TEST-SECRET-ONLY");
        assert_eq!(
            values["fields"]["service"],
            json!({"present":true,"value":""})
        );
        assert_eq!(values["fields"]["url"], json!({"present":false}));
        for request in [
            json!({"item_ref":id,"field_ids":["token","notes"]}),
            json!({"item_ref":"unknown","field_ids":["token"]}),
            json!({"item_ref":id,"field_ids":[]}),
        ] {
            assert_eq!(
                access(&mut v, token, "read_fields", &request, now)
                    .unwrap_err()
                    .to_string(),
                "INACCESSIBLE"
            );
        }
        assert_eq!(
            access(&mut v, "WRONG-CODE-FIXTURE", "read_fields", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_INVALID"
        );
        assert_eq!(
            access(&mut v, "", "read_fields", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_INVALID"
        );
        let invalid = command(&mut v, "audit", &json!({}))?;
        let unknown: Vec<_> = invalid
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["result"] == "invalid")
            .collect();
        assert_eq!(unknown.len(), 2);
        assert!(unknown.iter().all(|row| row["grant_id"].is_null()));
        let expires = command(&mut v, "mcp_list", &json!({}))?[0]["expires_at"]
            .as_i64()
            .unwrap();
        assert!(access(
            &mut v,
            token,
            "list_authorized_items",
            &json!({}),
            expires - 1
        )
        .is_ok());
        assert_eq!(
            access(&mut v, token, "list_authorized_items", &json!({}), expires)
                .unwrap_err()
                .to_string(),
            "AUTH_EXPIRED"
        );
        for minutes in [180, 1440] {
            let timed = command(
                &mut v,
                "mcp_issue",
                &json!({"scope":{id:["token"]},"minutes":minutes}),
            )?;
            let all = command(&mut v, "mcp_list", &json!({}))?;
            let end = all
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == timed["id"])
                .unwrap()["expires_at"]
                .as_i64()
                .unwrap();
            assert!(access(
                &mut v,
                timed["token"].as_str().unwrap(),
                "list_authorized_items",
                &json!({}),
                end - 1
            )
            .is_ok());
            assert_eq!(
                access(
                    &mut v,
                    timed["token"].as_str().unwrap(),
                    "list_authorized_items",
                    &json!({}),
                    end
                )
                .unwrap_err()
                .to_string(),
                "AUTH_EXPIRED"
            );
        }
        command(&mut v, "mcp_revoke", &json!({"id":issued["id"]}))?;
        assert_eq!(
            access(&mut v, token, "list_authorized_items", &json!({}), now)
                .unwrap_err()
                .to_string(),
            "AUTH_REVOKED"
        );
        let unlimited = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{id:["token"]},"minutes":0}),
        )?;
        assert!(access(
            &mut v,
            unlimited["token"].as_str().unwrap(),
            "list_authorized_items",
            &json!({}),
            now + 2 * 86400
        )
        .is_ok());
        let mut expiring = serde_json::to_value(v.item(id)?)?;
        expiring["expires"] = json!(now + 60);
        v.command("save", &json!({"item":expiring}))?;
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "list_authorized_items",
                &json!({}),
                now + 60
            )?["items"],
            json!([])
        );
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "read_fields",
                &json!({"item_ref":id,"field_ids":["token"]}),
                now + 60
            )
            .unwrap_err()
            .to_string(),
            "INACCESSIBLE"
        );
        expiring["expires"] = Value::Null;
        v.command("save", &json!({"item":expiring}))?;
        v.command("trash", &json!({"id":id,"trashed":true}))?;
        v.command("trash", &json!({"id":id,"trashed":false}))?;
        assert_eq!(
            access(
                &mut v,
                unlimited["token"].as_str().unwrap(),
                "read_fields",
                &json!({"item_ref":id,"field_ids":["token"]}),
                now
            )
            .unwrap_err()
            .to_string(),
            "INACCESSIBLE"
        );
        let audit = command(&mut v, "audit", &json!({}))?.to_string();
        assert!(!audit.contains(token));
        for secret in [
            "TEST-SECRET-ONLY",
            "PRIVATE-NAME-FIXTURE",
            "PRIVATE-NOTES-FIXTURE",
            "WRONG-CODE-FIXTURE",
        ] {
            assert!(!audit.contains(secret));
        }
        let old_field = "253df5a6-643f-4425-ab49-07122dfe49e0";
        let new_field = "ced5309d-d2d3-4500-bd93-5dd7b4b0e5b7";
        let custom = v.command("save",&json!({"item":{"kind":"custom","name":"custom fixture","fields":[{"id":old_field,"label":"same label","mode":"secret","value":"original field fixture"}]}}))?;
        let custom_id = custom["id"].as_str().unwrap();
        let custom_grant = command(
            &mut v,
            "mcp_issue",
            &json!({"scope":{custom_id:[old_field]},"minutes":0}),
        )?;
        let custom_token = custom_grant["token"].as_str().unwrap();
        let mut item = serde_json::to_value(v.item(custom_id)?)?;
        item["fields"][0]["label"] = json!("renamed label");
        v.command("save", &json!({"item":item}))?;
        assert_eq!(
            access(
                &mut v,
                custom_token,
                "read_fields",
                &json!({"item_ref":custom_id,"field_ids":[old_field]}),
                now
            )?["fields"][old_field]["value"],
            "original field fixture"
        );
        item["fields"][0] = json!({"id":new_field,"label":"same label","mode":"secret","value":"replacement field fixture"});
        v.command("save", &json!({"item":item}))?;
        for field in [old_field, new_field] {
            assert_eq!(
                access(
                    &mut v,
                    custom_token,
                    "read_fields",
                    &json!({"item_ref":custom_id,"field_ids":[field]}),
                    now
                )
                .unwrap_err()
                .to_string(),
                "INACCESSIBLE"
            );
        }
        assert_eq!(
            access(
                &mut v,
                custom_token,
                "list_authorized_items",
                &json!({}),
                now
            )?["items"],
            json!([])
        );
        let bodies: Vec<String> = v
            .conn
            .prepare("SELECT body FROM grants")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        assert!(bodies
            .iter()
            .all(|body| !body.contains(id) && !body.contains(token)));
        drop(v);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn remote_grants_only_allow_the_approving_device_to_manage_access() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut v = Vault::prepare("grant-fixture")?.finish(root.path())?;
        let grant = command(&mut v, "mcp_issue", &json!({
            "type_scope":{"token":["token"]}, "minutes":10, "approved_by":"phone"
        }))?;
        let id = grant["id"].as_str().unwrap();
        let token = grant["token"].as_str().unwrap();
        let now = crate::vault::now();
        let args = json!({"id":id,"peer":"phone"});
        assert!(command(&mut v, "mcp_revoke", &json!({"id":id,"peer":"different"})).is_err());
        command(&mut v, "mcp_pause", &args)?;
        assert_eq!(active_token(&v, id, now).unwrap_err().to_string(), "AUTH_PAUSED");
        assert!(access(&mut v, token, "list_authorized_items", &json!({}), now).is_err());
        assert_eq!(command(&mut v, "mcp_prune", &json!({}))?["removed"], 0);
        command(&mut v, "mcp_resume", &args)?;
        assert_eq!(active_token(&v, id, now)?.as_str(), token);
        command(&mut v, "mcp_revoke", &args)?;
        assert_eq!(active_token(&v, id, now).unwrap_err().to_string(), "AUTH_REVOKED");
        Ok(())
    }

    #[test]
    fn active_token_copy_and_inactive_grant_deletion() -> Result<()> {
        let root = std::env::temp_dir().join(format!("protoorigin-grant-del-{}", random_id()));
        std::fs::create_dir_all(&root)?;
        let setup = Vault::prepare("test-only-long-password")?;
        let mut v = setup.finish(&root)?;
        init(&v.conn)?;

        let issued = command(
            &mut v,
            "mcp_issue",
            &json!({"type_scope": {"server": ["name", "host"]}, "minutes": 10, "label": "复制测试"}),
        )?;
        let grant_id = issued["id"].as_str().unwrap();
        let token = issued["token"].as_str().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;

        // 列表接口不泄露明文授权码，仅返回 has_token=true
        let listed = command(&mut v, "mcp_list", &json!({}))?;
        assert!(!listed.to_string().contains(token));
        assert_eq!(listed[0]["has_token"], true);
        assert_eq!(active_token(&v, grant_id, now)?.as_str(), token);

        // 活跃授权不可直接删除
        assert_eq!(
            command(&mut v, "mcp_delete", &json!({"id": grant_id}))
                .unwrap_err()
                .to_string(),
            "GRANT_STILL_ACTIVE"
        );

        // 吊销后抹除授权码并允许删除
        command(&mut v, "mcp_revoke", &json!({"id": grant_id}))?;
        assert_eq!(
            active_token(&v, grant_id, now).unwrap_err().to_string(),
            "AUTH_REVOKED"
        );
        let listed_after_revoke = command(&mut v, "mcp_list", &json!({}))?;
        assert_eq!(listed_after_revoke[0]["has_token"], false);
        command(&mut v, "mcp_delete", &json!({"id": grant_id}))?;
        assert_eq!(command(&mut v, "mcp_list", &json!({}))?, json!([]));

        // 批量清理只移除非活跃记录，保留活跃记录
        let g1 = command(
            &mut v,
            "mcp_issue",
            &json!({"type_scope": {"server": ["name"]}, "minutes": 10}),
        )?;
        let g2 = command(
            &mut v,
            "mcp_issue",
            &json!({"type_scope": {"server": ["name"]}, "minutes": 10}),
        )?;
        command(&mut v, "mcp_revoke", &json!({"id": g1["id"]}))?;
        let pruned = command(&mut v, "mcp_prune", &json!({}))?;
        assert_eq!(pruned["removed"], 1);
        let remaining = command(&mut v, "mcp_list", &json!({}))?;
        assert_eq!(remaining.as_array().unwrap().len(), 1);
        assert_eq!(remaining[0]["id"], g2["id"]);

        drop(v);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "grants/sync_review_tests.rs"]
mod sync_review_tests;
