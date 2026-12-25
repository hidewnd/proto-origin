use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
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

#[derive(Serialize, Deserialize)]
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
            let mut statement = v
                .conn
                .prepare("SELECT id,body FROM grants ORDER BY rowid")?;
            let rows = statement
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut values = Vec::new();
            for row in rows {
                let (id, body) = row?;
                let g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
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
            v.conn.execute(
                "UPDATE grants SET body=?2 WHERE id=?1",
                params![
                    id,
                    v.seal(&format!("grant/{id}"), &serde_json::to_vec(&g)?)?
                ],
            )?;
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
            let rows = {
                let mut stmt = v.conn.prepare("SELECT id,body FROM grants")?;
                let list = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                list
            };
            let mut removed = 0usize;
            for (id, body) in rows {
                let g: Grant = serde_json::from_slice(&v.unseal(&format!("grant/{id}"), &body)?)?;
                let active = matches!(g.status(now), "active" | "paused");
                if !active {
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
        "forward_ssh" => "forward_ssh",
        "forward_http" => "forward_http",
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

// 旧服务器的“关联密钥说明”可能实际存放内嵌私钥，敏感性须和 SSH 解析规则一致。
fn secret_field(item: &Item, field: &crate::vault::Field) -> bool {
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
    let mut statement = conn.prepare("SELECT id,body FROM grants")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let body: String = row.get(1)?;
        let grant: Grant =
            serde_json::from_slice(&unseal_with(key, vault_id, &format!("grant/{id}"), &body)?)?;
        if matches!(grant.status(now), "active" | "paused")
            && !grant.type_scope.is_empty()
            && !category_matches(&grant.categories, from)
            && authorized_fields_for_item(&grant, moved).is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn category_matches(allowed: &[String], item_category: Option<&str>) -> bool {
    if allowed.is_empty() {
        return true;
    }
    match item_category {
        Some(cat) => allowed.iter().any(|c| c == cat),
        None => allowed.iter().any(|c| c == "uncategorized"),
    }
}

fn item_field_authorized(g: &Grant, item: &Item, requested_key: &str) -> Option<(String, bool)> {
    let allowed = authorized_fields_for_item(g, item)?;
    // 1. 直接匹配规范字段键或自定义字段 ID
    if let Some((key, secret)) = allowed.iter().find(|(k, _)| k == requested_key) {
        return Some((key.clone(), *secret));
    }
    // 2. 若调用方传入的是模板底层 UUID 字段 ID，映射回规范键检查授权
    if let Some(field) = item.fields.iter().find(|f| f.id == requested_key) {
        if let Some(canonical) = item.canonical_field_key(field) {
            if let Some((key, secret)) = allowed.iter().find(|(k, _)| k == canonical) {
                return Some((key.clone(), *secret));
            }
        }
    }
    None
}

fn forward_capabilities_for_item(item: &Item, settings: &ForwardSettings) -> Vec<&'static str> {
    let mut caps = Vec::new();
    let template_id = item.template_id();
    if settings.allow_ssh && template_id == "server" {
        caps.push("ssh");
    }
    if settings.allow_http
        && matches!(
            template_id,
            "token" | "login" | "app" | "server" | "custom"
        )
    {
        caps.push("http");
    }
    caps
}

/// 同步执行本地只读访问（测试与无转发路径的便捷入口）。
pub fn access(v: &mut Vault, token: &str, tool: &str, args: &Value, now: i64) -> Result<Value> {
    let plan = prepare_access(v, token, tool, args, now, &PathBuf::new(), None)?;
    match plan {
        AccessPlan::Ready(val) | AccessPlan::Changed(val) => Ok(val),
        AccessPlan::Forward {
            grant_id,
            tool,
            target_summary,
            job,
        } => {
            let res = forward::execute(job);
            let outcome = match &res {
                Ok(_) => "ok",
                Err(e) => audit_outcome(&e.to_string()),
            };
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

fn execute_granted(
    v: &mut Vault,
    (id, mut g): (String, Grant),
    tool: &str,
    args: &Value,
    now: i64,
    policy: &McpPolicy,
    ssh: Option<SshJob>,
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
                        if allowed.iter().any(|(f, secret)| f == key && !secret) {
                            if let Some(mut val) = v.item_field_value(&item, key)? {
                                // 按需定位只需站点，路径、查询串和 URL 内嵌凭据不能进入摘要或搜索。
                                if g.demand.is_some()
                                    && (matches!(key, "url" | "website")
                                        || (key == "host"
                                            && val.contains(['/', '?', '#', '@', '\\'])))
                                {
                                    let Ok((url, _)) =
                                        forward::resolve_http_target(None, Some(&val), true)
                                    else {
                                        continue;
                                    };
                                    val = url.origin().ascii_serialization();
                                }
                                if !val.is_empty() {
                                    searchable_parts.push(val.to_lowercase());
                                    summary_map.insert(key.into(), json!(val));
                                }
                            }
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
                let fields: Vec<String> = serde_json::from_value(
                    args.get("field_ids")
                        .cloned()
                        .ok_or_else(|| anyhow!("INACCESSIBLE"))?,
                )
                .map_err(|_| anyhow!("INACCESSIBLE"))?;
                let item = v.item(item_id).map_err(|_| anyhow!("INACCESSIBLE"))?;
                if !item.available(now) || fields.is_empty() {
                    bail!("INACCESSIBLE");
                }
                // 先核对整批范围和隔离状态，再读取任何字段；混合越权或触碰隔离密文整体拒绝。
                let mut resolved_keys: Vec<(String, String)> = Vec::with_capacity(fields.len());
                for requested in &fields {
                    let Some((canonical, is_secret)) = item_field_authorized(&g, &item, requested)
                    else {
                        bail!("INACCESSIBLE");
                    };
                    if forward_active && is_secret {
                        bail!("SECRET_ISOLATED");
                    }
                    resolved_keys.push((requested.clone(), canonical));
                }
                let mut values = serde_json::Map::new();
                for (requested, canonical) in resolved_keys {
                    let value = v
                        .item_field_value(&item, &canonical)
                        .map_err(|_| anyhow!("INACCESSIBLE"))?;
                    values.insert(
                        requested,
                        match value {
                            Some(value) => json!({"present": true, "value": value}),
                            None => json!({"present": false}),
                        },
                    );
                }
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
            "forward_ssh" => {
                // 只接收本次会话已核实过的目标和命令，不能重新解析请求切换凭据。
                let job = ssh.ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                let target_summary = job.target_summary.clone();
                (
                    AccessPlan::Forward {
                        grant_id: id.clone(),
                        tool: "forward_ssh",
                        target_summary: target_summary.clone(),
                        job: ForwardJob::Ssh(job),
                    },
                    Some(target_summary),
                )
            }
            "forward_http" => {
                if !forward_active {
                    bail!("FORWARD_DISABLED");
                }
                if !policy.forward.allow_http {
                    bail!("PROTOCOL_DISABLED");
                }
                let job = build_http_job(v, &g, args, now, &policy.forward)?;
                let target_summary = job.target_summary.clone();
                (
                    AccessPlan::Forward {
                        grant_id: id.clone(),
                        tool: "forward_http",
                        target_summary: target_summary.clone(),
                        job: ForwardJob::Http(job),
                    },
                    Some(target_summary),
                )
            }
            _ => bail!("UNKNOWN_TOOL"),
        };

        if g.demand.is_some() {
            return Ok((plan, detail));
        }
        g.last_used = Some(now);
        v.conn.execute(
            "UPDATE grants SET body=?2 WHERE id=?1",
            params![
                id,
                v.seal(&format!("grant/{id}"), &serde_json::to_vec(&g)?)?
            ],
        )?;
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

struct PreparedSsh {
    job: SshJob,
    summary: String,
    item_name: String,
    key_name: Option<String>,
    binding: String,
    key_item: Option<String>,
}

fn build_ssh_job(
    v: &Vault,
    g: &Grant,
    args: &Value,
    now: i64,
    settings: &ForwardSettings,
    root: &Path,
    askpass_bin: Option<PathBuf>,
) -> Result<PreparedSsh> {
    if !settings.enabled && g.mode != GrantMode::Forward {
        bail!("FORWARD_DISABLED");
    }
    if !settings.allow_ssh {
        bail!("PROTOCOL_DISABLED");
    }
    let item_id = args
        .get("item_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
    let command = args
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
    forward::validate_ssh_command(command)?;

    let (item, record) = v
        .item_record(item_id)
        .map_err(|_| anyhow!("INACCESSIBLE"))?;
    if !item.available(now) || authorized_fields_for_item(g, &item).is_none() {
        bail!("INACCESSIBLE");
    }

    if item.template_id() != "server" {
        bail!("UNSUPPORTED_PROTOCOL");
    }

    // 仅允许读取在授权范围内的字段。
    let read_authorized = |key: &str| -> Result<Option<String>> {
        if item_field_authorized(g, &item, key).is_none() {
            return Ok(None);
        }
        v.item_field_value(&item, key)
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

    let key_item = if let Some(key_ref) = args.get("key_item_ref") {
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
        if !key_item.available(now)
            || key_item.template_id() != "rsa"
            || item_field_authorized(g, &key_item, "private_key").is_none()
        {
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
        if item_field_authorized(g, &key_item, "passphrase").is_some() {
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
        secrets.push(pp.clone());
    }
    if private_key.is_none() && password.is_none() {
        bail!("INVALID_REQUEST");
    }

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(settings.ssh_timeout_secs)
        .clamp(forward::MIN_TIMEOUT_SECS, settings.ssh_timeout_secs);

    let target_summary = format!("ssh:{host}:{port}");
    let review = forward::ssh_review(command, username.as_deref(), password.is_some());
    // 基础查询通过标准搜索路径执行，避免同名别名和自定义函数改变已批准的含义。
    // 其余命令展示完整原文。直接 sudo 的执行参数在分类时已经固定。
    let command = if review.is_none() {
        format!("command -p {command}")
    } else {
        command.to_owned()
    };
    let summary = format!(
        "{} · {}@{host}:{port}{key_label}\n{command}",
        item.name,
        username.as_deref().unwrap_or("(local user)")
    );
    Ok(PreparedSsh {
        summary,
        item_name: item.name.clone(),
        key_name,
        binding: hex::encode(binding.finalize()),
        key_item: key_id,
        job: SshJob {
            review,
            access: forward::SshAccess {
                expires,
                ..Default::default()
            },
            host,
            port,
            username,
            password,
            private_key,
            passphrase,
            command,
            timeout_secs,
            root: root.to_path_buf(),
            askpass_bin,
            target_summary,
            secrets,
        },
    })
}

// 路由和请求方法由已批准的 URL 和 method 决定，不能再由头字段覆盖。
fn check_http_header(name: &str) -> Result<()> {
    let parsed = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| anyhow!("INVALID_REQUEST"))?;
    if matches!(
        parsed.as_str(),
        "host" | "x-http-method-override" | "x-method-override" | "x-http-method"
    ) {
        bail!("INVALID_REQUEST");
    }
    Ok(())
}

struct HttpInputs<'a> {
    auth_mode: &'a str,
    headers: Vec<(String, Zeroizing<String>)>,
    body: Option<Zeroizing<String>>,
    secrets: Vec<Zeroizing<String>>,
}

// 预览只记录实际解析到的字段和位置并填入空值。执行时才注入凭据。
fn render_http_inputs<'a>(
    args: &'a Value,
    template_id: &str,
    url: &mut reqwest::Url,
    mut resolve: impl FnMut(&str, &str) -> Result<(Zeroizing<String>, bool)>,
) -> Result<HttpInputs<'a>> {
    if args.get("headers").is_some_and(|v| !v.is_object())
        || args.get("url").is_some_and(|v| !v.is_string())
        || args.get("auth_injection").is_some_and(|v| {
            v.as_object().is_none_or(|fields| {
                fields.iter().any(|(k, v)| {
                    !v.is_string()
                        || !matches!(
                            k.as_str(),
                            "mode"
                                | "field"
                                | "username_field"
                                | "password_field"
                                | "header_name"
                                | "prefix"
                                | "param_name"
                        )
                })
            })
        })
    {
        bail!("INVALID_REQUEST");
    }
    let mut secrets = Vec::new();
    let mut read_field =
        |location: &str, key: &str, sensitive: bool| -> Result<Zeroizing<String>> {
            let (value, secret) = resolve(location, key)?;
            if sensitive || secret {
                secrets.push(value.clone());
            }
            Ok(value)
        };
    // 允许在 query 参数中使用模板占位符（绝不替换 host/scheme）。
    if let Some(raw_query) = url.query().map(str::to_owned) {
        if raw_query.contains("{{") {
            let rendered_q = forward::render_template_string(&raw_query, &mut |key, is_sec| {
                read_field("query", key, is_sec)
            })?;
            url.set_query(Some(&rendered_q));
        }
    }

    let mut headers: Vec<(String, Zeroizing<String>)> = Vec::new();
    if let Some(raw_headers) = args.get("headers").and_then(Value::as_object) {
        for (k, val) in raw_headers {
            check_http_header(k)?;
            let raw = val.as_str().ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            let rendered = forward::render_template_string(raw, &mut |key, is_sec| {
                read_field(&format!("header:{}", k.to_ascii_lowercase()), key, is_sec)
            })?;
            headers.push((k.clone(), rendered));
        }
    }

    let body = match args.get("body") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let rendered = forward::render_template_string(s, &mut |key, is_sec| {
                read_field("body", key, is_sec)
            })?;
            Some(rendered)
        }
        Some(other) => {
            let serialized = serde_json::to_string(other)?;
            let rendered = forward::render_template_string(&serialized, &mut |key, is_sec| {
                read_field("body", key, is_sec)
            })?;
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push((
                    "Content-Type".into(),
                    Zeroizing::new("application/json".into()),
                ));
            }
            Some(rendered)
        }
    };

    // 根据 auth_injection 配置自动注入认证凭据
    let injection = args.get("auth_injection").unwrap_or(&Value::Null);
    let auth_mode = injection
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("auto");

    let effective_auth_mode = if auth_mode == "auto" {
        match template_id {
            "token" => "bearer",
            "login" | "app" => "basic",
            _ => "template_only",
        }
    } else {
        auth_mode
    };

    match effective_auth_mode {
        "bearer" => {
            let field_key =
                injection
                    .get("field")
                    .and_then(Value::as_str)
                    .unwrap_or(match template_id {
                        "token" => "token",
                        "app" => "client_secret",
                        _ => "password",
                    });
            let secret = read_field("auth", field_key, true)?;
            let prefix = injection
                .get("prefix")
                .and_then(Value::as_str)
                .unwrap_or("Bearer ");
            let header_val = Zeroizing::new(format!("{prefix}{}", secret.as_str()));
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            headers.push(("Authorization".into(), header_val));
        }
        "basic" => {
            let user_key = injection
                .get("username_field")
                .and_then(Value::as_str)
                .unwrap_or(if template_id == "app" {
                    "client_id"
                } else {
                    "username"
                });
            let pass_key = injection
                .get("password_field")
                .and_then(Value::as_str)
                .unwrap_or(if template_id == "app" {
                    "client_secret"
                } else {
                    "password"
                });
            let user = read_field("auth", user_key, false)?;
            let pass = read_field("auth", pass_key, true)?;
            let combined = Zeroizing::new(format!("{}:{}", user.as_str(), pass.as_str()));
            let encoded = Zeroizing::new(B64.encode(combined.as_bytes()));
            secrets.push(encoded.clone());
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            headers.push((
                "Authorization".into(),
                Zeroizing::new(format!("Basic {}", encoded.as_str())),
            ));
        }
        "header" => {
            let header_name = injection
                .get("header_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            check_http_header(header_name)?;
            let field_key = injection
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("token");
            let prefix = injection
                .get("prefix")
                .and_then(Value::as_str)
                .unwrap_or("");
            let secret = read_field(
                &format!("header:{}", header_name.to_ascii_lowercase()),
                field_key,
                true,
            )?;
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(header_name));
            headers.push((
                header_name.to_owned(),
                Zeroizing::new(format!("{prefix}{}", secret.as_str())),
            ));
        }
        "query" => {
            let param_name = injection
                .get("param_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
            let field_key = injection
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("token");
            let secret = read_field(&format!("query:{param_name}"), field_key, true)?;
            url.query_pairs_mut().append_pair(param_name, &secret);
        }
        "template_only" | "none" => {}
        _ => bail!("INVALID_REQUEST"),
    }

    Ok(HttpInputs {
        auth_mode: effective_auth_mode,
        headers,
        body,
        secrets,
    })
}

fn build_http_job(
    v: &Vault,
    g: &Grant,
    args: &Value,
    now: i64,
    settings: &ForwardSettings,
) -> Result<HttpJob> {
    let item_id = args
        .get("item_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("INACCESSIBLE"))?;
    let method = args
        .get("method")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|m| {
            matches!(
                m.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            )
        })
        .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;

    let item = v.item(item_id).map_err(|_| anyhow!("INACCESSIBLE"))?;
    if !item.available(now) || authorized_fields_for_item(g, &item).is_none() {
        bail!("INACCESSIBLE");
    }

    // 定位条目基准 URL（用于域名绑定校验与相对路径拼接）
    let item_base = ["url", "website", "host"].into_iter().find_map(|k| {
        if item_field_authorized(g, &item, k).is_some() {
            v.item_field_value(&item, k)
                .ok()
                .flatten()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        } else {
            None
        }
    });

    let requested_url = args.get("url").and_then(Value::as_str);
    let (mut url, url_summary) = forward::resolve_http_target(
        requested_url,
        item_base.as_deref(),
        settings.allow_unpinned_hosts,
    )?;

    let input = render_http_inputs(args, item.template_id(), &mut url, |_, key| {
        let (canonical, secret) =
            item_field_authorized(g, &item, key).ok_or_else(|| anyhow!("INACCESSIBLE"))?;
        let value = v
            .item_field_value(&item, &canonical)?
            .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
        Ok((Zeroizing::new(value), secret))
    })?;

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(settings.http_timeout_secs)
        .clamp(forward::MIN_TIMEOUT_SECS, settings.http_timeout_secs);

    let target_summary = format!("http:{method} {url_summary}");
    Ok(HttpJob {
        method,
        url: url.into(),
        headers: input.headers,
        body: input.body,
        timeout_secs,
        target_summary,
        secrets: input.secrets,
    })
}

pub fn remove_item(
    tx: &Transaction<'_>,
    key: &[u8; 32],
    vault_id: &str,
    item_id: &str,
) -> Result<()> {
    // 兼容清理旧版按条目 ID 签发的授权；新版按类型授权会在每次请求时动态检查条目状态。
    let rows = {
        let mut statement = tx.prepare("SELECT id,body FROM grants")?;
        let values = statement
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        values
    };
    for (id, body) in rows {
        let context = format!("grant/{id}");
        let mut g: Grant = serde_json::from_slice(&unseal_with(key, vault_id, &context, &body)?)?;
        if g.scope.remove(item_id).is_some() {
            tx.execute(
                "UPDATE grants SET body=?2 WHERE id=?1",
                params![
                    id,
                    seal_with(key, vault_id, &context, &serde_json::to_vec(&g)?)?
                ],
            )?;
        }
    }
    Ok(())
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
