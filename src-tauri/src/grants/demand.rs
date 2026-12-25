//! 按需策略随库加密保存，审批与短时权限只属于当前桌面进程。
use super::*;
use anyhow::{ensure, Context};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub ask_metadata: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_organize: bool,
    pub supplement: bool,
    pub restore_after_unlock: bool,
    pub exclude_types: BTreeSet<String>,
    pub exclude_categories: BTreeSet<String>,
    pub exclude_items: BTreeSet<String>,
    pub hidden: BTreeSet<String>,
    pub metadata_minutes: u32,
    pub read_minutes: u32,
    pub ssh_minutes: u32,
    pub http_minutes: u32,
    pub ssh_all: bool,
    pub http_scope: String,
    pub wait_seconds: u32,
    pub expires_seconds: u32,
    pub cooldown_seconds: u32,
    pub phone: Option<Value>,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            ask_metadata: false,
            allow_organize: false,
            supplement: false,
            restore_after_unlock: false,
            exclude_types: BTreeSet::new(),
            exclude_categories: BTreeSet::new(),
            exclude_items: BTreeSet::new(),
            hidden: BTreeSet::from(["notes".to_string()]),
            metadata_minutes: 15,
            read_minutes: 0,
            ssh_minutes: 15,
            http_minutes: 15,
            ssh_all: true,
            http_scope: "method".into(),
            wait_seconds: 15,
            expires_seconds: 90,
            cooldown_seconds: 60,
            phone: None,
        }
    }
}

impl Policy {
    // 关闭按需审批后仍可在桌面确认手动码提权，不能向旧的手机配置发送命令。
    pub(crate) fn approval_phone(&self) -> Option<&Value> {
        self.phone.as_ref().filter(|_| self.enabled)
    }

    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=30).contains(&self.wait_seconds)
                && (10..=120).contains(&self.expires_seconds)
                && self.wait_seconds < self.expires_seconds
                && (1..=3600).contains(&self.cooldown_seconds),
            "同步等待须为 1–30 秒且短于总有效期（10–120 秒），冷却须为 1–3600 秒"
        );
        ensure!(
            self.metadata_minutes <= 60
                && self.read_minutes <= 15
                && self.ssh_minutes <= 60
                && self.http_minutes <= 60
                && matches!(self.http_scope.as_str(), "exact" | "method" | "site"),
            "授权范围或时间上限无效"
        );
        if let Some(peer) = &self.phone {
            ensure!(
                ["id", "box_pk", "sign_pk"]
                    .iter()
                    .all(|key| peer[key].as_str().is_some_and(|s| !s.is_empty())),
                "请选择已绑定的审批设备"
            );
        }
        Ok(())
    }

    fn available(&self, item: &Item, now: i64) -> bool {
        item.available(now)
            && !self.exclude_types.contains(item.template_id())
            && !self.exclude_items.contains(&item.id)
            && !self
                .exclude_categories
                .contains(item.category.as_deref().unwrap_or("uncategorized"))
    }

    pub(super) fn fields(&self, item: &Item) -> Option<Vec<(String, bool)>> {
        if !self.available(item, crate::vault::now()) {
            return None;
        }
        let mut keys = COMMON_FIELD_KEYS
            .iter()
            .filter(|k| !self.hidden.contains(**k))
            .map(|k| (k.to_string(), false))
            .collect::<Vec<_>>();
        for f in &item.fields {
            let key = item.canonical_field_key(f).unwrap_or(&f.id);
            if !self.hidden.contains(key) && !self.hidden.contains(&f.id) {
                keys.push((key.to_owned(), secret_field(item, f)));
            }
        }
        Some(keys)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Client(&'static str),
    Custom { id: String, label: String },
    Unknown(u32),
}

impl Source {
    pub fn label(&self) -> &str {
        match self {
            Self::Client(name) => name,
            Self::Custom { label, .. } => label,
            Self::Unknown(_) => "来源未确认 / Unverified",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Target {
    source: Source,
    tool: &'static str,
    item: String,
    elevation: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct Operation {
    target: Target,
    include_categories: bool,
    // 保存请求和条目版本的摘要，等待期间不保留解密后的执行任务。
    manual_id: String,
    binding: String,
    exact: String,
    fields: BTreeSet<String>,
    method: String,
    key_item: Option<String>,
}

#[derive(Clone)]
struct Permit {
    id: String,
    operation: Operation,
    scope: String,
    expires: i64,
    device: String,
}

impl Permit {
    fn covers(&self, op: &Operation) -> bool {
        let old = &self.operation;
        old.target == op.target
            && old.manual_id == op.manual_id
            && old.binding == op.binding
            && match self.scope.as_str() {
                "metadata" => !op.include_categories || old.include_categories,
                "server" | "site" => true,
                "method" => old.method == op.method,
                "fields" => op.fields.is_subset(&old.fields),
                _ => old.exact == op.exact,
            }
    }
}

struct Request {
    operation: Operation,
    // 由限时授权发起的二次确认不得在原授权撤销或到期后继续生效。
    parent_permit: Option<String>,
    phone: Option<String>,
    view: Value,
    // 桌面端结构化预览独立存放，避免增大手机中继载荷并保持旧版消息协议兼容。
    details: Value,
    expires: i64,
    state: State,
}

#[derive(PartialEq, Eq)]
enum State {
    Waiting,
    Approved,
    Denied,
    Used,
    Cancelled,
}

struct Cooldown {
    target: Target,
    expires: i64,
}

// SSH 进程在 Engine 锁外运行。会话持有唯一的强引用，撤销时登录助手和执行线程同时失效。
struct RunningSsh {
    operation: Operation,
    permit: Option<String>,
    phone: Option<String>,
    access: Arc<()>,
}

#[derive(Default)]
pub(crate) struct Session {
    pub observed: BTreeMap<String, clients::Identity>,
    pub mobile_peers: BTreeSet<String>,
    requests: BTreeMap<String, Request>,
    permits: Vec<Permit>,
    cooldowns: Vec<Cooldown>,
    running_ssh: Vec<RunningSsh>,
}

fn audit(v: &Vault, id: &str, op: &Operation, state: &str, scope: &str) {
    let action = if op.target.elevation {
        "SSH 二次确认 · "
    } else {
        ""
    };
    record_audit(
        &v.conn,
        crate::vault::now(),
        Some(id),
        op.target.tool,
        state,
        Some(&format!("{} · {action}{scope}", op.target.source.label())),
    );
}

impl Session {
    pub fn clear_access(&mut self) {
        self.running_ssh.clear();
        self.requests.clear();
        self.permits.clear();
        self.cooldowns.clear();
    }

    pub fn invalidate_client(&mut self, id: &str) {
        let keep = |source: &Source| match source {
            Source::Client(name) => *name != id,
            Source::Custom { id: current, .. } => current != id,
            Source::Unknown(_) => true,
        };
        self.requests
            .retain(|_, r| keep(&r.operation.target.source));
        self.permits.retain(|p| keep(&p.operation.target.source));
        self.cooldowns.retain(|c| keep(&c.target.source));
        self.running_ssh
            .retain(|r| keep(&r.operation.target.source));
    }

    pub fn invalidate_item(&mut self, id: &str) {
        let changed = |op: &Operation| op.target.item == id || op.key_item.as_deref() == Some(id);
        self.requests.retain(|_, r| !changed(&r.operation));
        self.permits.retain(|p| !changed(&p.operation));
        self.running_ssh.retain(|r| !changed(&r.operation));
    }

    pub fn invalidate_grant(&mut self, id: &str) {
        self.requests.retain(|_, r| r.operation.manual_id != id);
        self.permits.retain(|p| p.operation.manual_id != id);
        self.running_ssh.retain(|r| r.operation.manual_id != id);
    }

    // 解绑时只清除该手机尚可决定或已经批准的请求。桌面独立作出的决定仍有效。
    pub fn disconnect_mobile(&mut self, device: Option<&str>) {
        let removed = |id: &str| device.is_none_or(|peer| peer == id);
        self.mobile_peers.retain(|id| !removed(id));
        self.requests
            .retain(|_, r| !r.phone.as_deref().is_some_and(removed));
        self.permits
            .retain(|p| p.device == "desktop" || !removed(&p.device));
        self.running_ssh
            .retain(|r| !r.phone.as_deref().is_some_and(removed));
        self.prune(crate::vault::now());
    }

    pub fn lock(&mut self, restore: bool) {
        self.running_ssh.clear();
        self.requests.clear();
        self.cooldowns.clear();
        self.mobile_peers.clear();
        self.observed.clear();
        if !restore {
            self.permits.clear();
        }
    }

    fn prune(&mut self, now: i64) {
        self.permits.retain(|p| p.expires > now);
        let active = |id: &String| self.permits.iter().any(|permit| &permit.id == id);
        self.requests
            .retain(|_, r| r.expires > now && r.parent_permit.as_ref().is_none_or(active));
        self.running_ssh
            .retain(|r| Arc::weak_count(&r.access) > 0 && r.permit.as_ref().is_none_or(active));
        self.cooldowns.retain(|c| c.expires > now);
    }

    pub fn view(&self, id: &str) -> Option<Value> {
        self.requests.get(id).map(|r| r.view.clone())
    }

    pub fn waiting(&self, id: &str) -> bool {
        self.requests
            .get(id)
            .is_some_and(|r| r.state == State::Waiting && r.expires > crate::vault::now())
    }

    pub fn snapshot(&mut self) -> Value {
        self.prune(crate::vault::now());
        let pending: Vec<_> = self
            .requests
            .values()
            .filter(|r| r.state == State::Waiting)
            .map(|r| {
                let mut view = r.view.clone();
                if let Some(obj) = view.as_object_mut() {
                    obj.insert("details".into(), r.details.clone());
                }
                view
            })
            .collect();
        let active: Vec<_> = self
            .permits
            .iter()
            .map(|p| {
                let target = &p.operation.target;
                json!({
                    "id": p.id, "tool": target.tool, "client": target.source.label(),
                    "item": target.item, "scope": p.scope, "expires": p.expires, "device": p.device
                })
            })
            .collect();
        let cooldowns: Vec<_> = self
            .cooldowns
            .iter()
            .map(|c| {
                json!({"client":c.target.source.label(),"item":c.target.item,
            "tool":c.target.tool,"elevation":c.target.elevation,"expires":c.expires})
            })
            .collect();
        json!({"pending":pending,"active":active,"cooldowns":cooldowns})
    }

    pub fn revoke(&mut self, v: &Vault, id: &str) -> Result<()> {
        let index = self
            .permits
            .iter()
            .position(|p| p.id == id)
            .context("APPROVAL_EXPIRED")?;
        let permit = self.permits.remove(index);
        self.requests.remove(id);
        self.prune(crate::vault::now());
        audit(v, id, &permit.operation, "revoked", &permit.scope);
        Ok(())
    }

    // 桌面和手机均在持有 Engine 锁时进入这里。只有 Waiting 可以产生一次决定。
    pub fn decide(&mut self, v: &Vault, args: &Value, device: &str, now: i64) -> Result<()> {
        self.prune(now);
        let id = args["id"].as_str().context("INVALID_REQUEST")?;
        let r = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        ensure!(r.state == State::Waiting, "APPROVAL_EXPIRED");
        let policy = load_policy(v)?.on_demand;
        // 手动码也必须二次确认，无需为此开启按需访问或放宽授权码范围。
        ensure!(
            policy.enabled || (r.operation.target.elevation && !r.operation.manual_id.is_empty()),
            "APPROVAL_CANCELLED"
        );
        if device != "desktop" {
            ensure!(
                r.phone.as_deref() == Some(device) && self.mobile_peers.contains(device),
                "INACCESSIBLE"
            );
        }
        let op = &r.operation;
        if !args["approved"].as_bool().context("INVALID_REQUEST")? {
            let seconds = args["cooldown"]
                .as_u64()
                .unwrap_or(policy.cooldown_seconds.into());
            ensure!(
                (policy.cooldown_seconds as u64..=3600).contains(&seconds),
                "INVALID_DURATION"
            );
            r.view = Value::Null;
            r.state = State::Denied;
            r.expires = now + seconds as i64;
            self.cooldowns.push(Cooldown {
                target: op.target.clone(),
                expires: r.expires,
            });
            audit(v, id, op, "denied", device);
            let target = op.target.clone();
            for other in self
                .requests
                .values_mut()
                .filter(|x| x.state == State::Waiting && x.operation.target == target)
            {
                other.view = Value::Null;
                other.state = State::Denied;
            }
            return Ok(());
        }
        let minutes = args["minutes"].as_u64().context("INVALID_DURATION")?;
        ensure!(
            minutes <= r.view["max_minutes"].as_u64().unwrap_or(0),
            "INVALID_DURATION"
        );
        let scope = if minutes == 0 {
            "once"
        } else {
            args["scope"].as_str().context("INVALID_SCOPE")?
        };
        if minutes > 0 {
            ensure!(
                r.view["scopes"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|s| s == scope)),
                "INVALID_SCOPE"
            );
            self.permits.push(Permit {
                id: id.into(),
                operation: op.clone(),
                scope: scope.into(),
                expires: now + minutes as i64 * 60,
                device: device.into(),
            });
        }
        r.view = Value::Null;
        if device == "desktop" {
            r.phone = None;
        }
        r.state = State::Approved;
        // 接近申请期限才批准时，为异步重提预留一次领取时间。
        r.expires = now + 60;
        audit(
            v,
            id,
            op,
            "approved",
            &format!("{device} · {scope} · {minutes}m"),
        );
        Ok(())
    }

    fn status(&mut self, source: &Source, id: &str, cancel: bool, now: i64) -> Result<AccessPlan> {
        let req = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        ensure!(req.operation.target.source == *source, "INACCESSIBLE");
        if cancel && matches!(req.state, State::Waiting | State::Approved) {
            req.view = Value::Null;
            req.state = State::Cancelled;
            self.permits.retain(|p| p.id != id);
            self.running_ssh.retain(|r| r.permit.as_deref() != Some(id));
        }
        let status = match req.state {
            State::Waiting => "pending",
            State::Approved => "approved",
            State::Denied => bail!("APPROVAL_DENIED"),
            State::Used => bail!("APPROVAL_USED"),
            State::Cancelled => bail!("APPROVAL_CANCELLED"),
        };
        Ok(AccessPlan::Ready(
            json!({"status":status,"approval_id":id,"expires_in":req.expires-now,"retry_after":3}),
        ))
    }
}

// 仅展示明确的业务字段，其他字符串一律遮盖，避免把凭据发给审批设备。
fn preview_value(key: &str, value: &Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(k, v)| (k.clone(), preview_value(k, v)))
                .collect(),
        ),
        Value::Array(values) => {
            Value::Array(values.iter().map(|v| preview_value(key, v)).collect())
        }
        _ if matches!(
            key.to_ascii_lowercase().as_str(),
            "action"
                | "operation"
                | "method"
                | "limit"
                | "page"
                | "offset"
                | "count"
                | "enabled"
                | "amount"
                | "quantity"
                | "status"
                | "type"
                | "dry_run"
        ) =>
        {
            value.clone()
        }
        _ => json!("•••"),
    }
}

// 操作级别的匹配先于凭据注入。较宽的授权仍绑定同一条目版本、认证配置和实际目标。
struct Preview {
    op: Operation,
    summary: String,
    details: Value,
    max: u32,
    scopes: Vec<&'static str>,
}

#[allow(clippy::too_many_arguments)]
fn preview(
    v: &Vault,
    policy: &McpPolicy,
    source: Source,
    manual: &str,
    tool: &'static str,
    args: &Value,
    now: i64,
    ssh: Option<&PreparedSsh>,
) -> Result<Preview> {
    let p = &policy.on_demand;
    let mut op = Operation {
        include_categories: false,
        target: Target {
            source,
            tool,
            item: String::new(),
            elevation: false,
        },
        manual_id: manual.to_owned(),
        binding: String::new(),
        exact: hash(&args.to_string()),
        fields: BTreeSet::new(),
        method: String::new(),
        key_item: None,
    };
    if tool == "list_authorized_items" {
        let mut filtered = false;
        for key in ["query", "category", "item_type"] {
            if let Some(value) = args.get(key) {
                filtered |= !value.as_str().context("INVALID_REQUEST")?.trim().is_empty();
            }
        }
        // 审批摘要、限时复用和实际返回必须使用同一个目录范围。
        op.include_categories = !filtered
            && manual.is_empty()
            && !matches!(op.target.source, Source::Unknown(_))
            && p.allow_organize
            && !p.hidden.contains("category");
        let (mode, label) = if !manual.is_empty() {
            (
                "expand",
                "扩大授权码查询范围 · 仅本次 / Expand search once",
            )
        } else if op.include_categories {
            (
                "with_categories",
                "查询元数据及全部可见分类目录（含空分类） / Metadata and all visible categories, including empty ones",
            )
        } else {
            ("standard", "查询元数据 / Metadata")
        };
        let details = json!({
            "kind": "metadata",
            "mode": mode,
            "query": args.get("query").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
            "category": args.get("category").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
            "item_type": args.get("item_type").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()),
        });
        return Ok(Preview {
            op,
            summary: format!(
                "{label}\n{}",
                json!({"query":args["query"],"category":args["category"],"type":args["item_type"]})
            ),
            details,
            max: if manual.is_empty() {
                p.metadata_minutes
            } else {
                0
            },
            scopes: vec!["metadata"],
        });
    }
    let id = args["item_ref"].as_str().context("INVALID_REQUEST")?;
    op.target.item = id.into();
    if let Some(ssh) = ssh {
        op.binding = ssh.binding.clone();
        op.key_item = ssh.key_item.clone();
        let mut scopes = vec!["exact"];
        if p.ssh_all {
            scopes.push("server");
        }
        let details = json!({
            "kind": "ssh",
            "review": "none",
            "item_name": ssh.item_name,
            "username": ssh.job.username.as_deref().unwrap_or("(local user)"),
            "host": ssh.job.host,
            "port": ssh.job.port,
            "key_name": ssh.key_name,
            "command": ssh.job.command,
        });
        return Ok(Preview {
            op,
            summary: ssh.summary.clone(),
            details,
            max: p.ssh_minutes,
            scopes,
        });
    }
    let (item, record) = v.item_record(id).map_err(|_| anyhow!("INACCESSIBLE"))?;
    ensure!(p.available(&item, now), "INACCESSIBLE");
    let mut binding = Sha256::new();
    binding.update(record.as_bytes());
    let (summary, details, max, scopes) = match tool {
        "read_fields" => {
            let ids: Vec<String> = serde_json::from_value(args["field_ids"].clone())
                .map_err(|_| anyhow!("INVALID_REQUEST"))?;
            ensure!(!ids.is_empty(), "INVALID_REQUEST");
            let available = p.fields(&item).context("INACCESSIBLE")?;
            for field in ids {
                let key = item
                    .find_field_by_key(&field)
                    .and_then(|f| item.canonical_field_key(f))
                    .unwrap_or(&field);
                let (_, secret) = available
                    .iter()
                    .find(|(k, _)| k == key)
                    .context("INACCESSIBLE")?;
                ensure!(!(*secret && policy.forward.enabled), "SECRET_ISOLATED");
                op.fields.insert(key.to_owned());
            }
            let fields: Vec<String> = op.fields.iter().cloned().collect();
            (
                format!("{}\n{}", item.name, fields.join(", ")),
                json!({
                    "kind": "read_fields",
                    "item_name": item.name,
                    "fields": fields,
                }),
                p.read_minutes,
                vec!["fields"],
            )
        }
        "forward_http" => {
            ensure!(policy.forward.allow_http, "PROTOCOL_DISABLED");
            ensure!(
                forward_capabilities_for_item(&item, &policy.forward).contains(&"http"),
                "UNSUPPORTED_PROTOCOL"
            );
            let method = args["method"]
                .as_str()
                .context("INVALID_REQUEST")?
                .trim()
                .to_ascii_uppercase();
            ensure!(
                matches!(
                    &*method,
                    "GET" | "POST" | "PATCH" | "PUT" | "HEAD" | "OPTIONS" | "DELETE"
                ),
                "INVALID_REQUEST"
            );
            let base = ["url", "website", "host"].iter().find_map(|key| {
                item.find_field_by_key(key)
                    .and_then(|f| item.projected_value(f))
                    .filter(|s| !s.trim().is_empty())
            });
            let (url, _) = forward::resolve_http_target(
                args["url"].as_str(),
                base,
                policy.forward.allow_unpinned_hosts,
            )?;
            let origin = url.origin().ascii_serialization();
            // 摘要、限时范围、执行使用同一套模板解析和默认认证字段，绑定注入位置。
            let mut refs = BTreeSet::new();
            let input = render_http_inputs(
                args,
                item.template_id(),
                &mut url.clone(),
                |location, key| {
                    let field = item.find_field_by_key(key);
                    ensure!(
                        field.is_some() || COMMON_FIELD_KEYS.contains(&key),
                        "INACCESSIBLE"
                    );
                    let canonical = field
                        .and_then(|f| item.canonical_field_key(f))
                        .unwrap_or(key);
                    refs.insert((location.to_owned(), canonical.to_owned()));
                    Ok((Zeroizing::new(String::new()), false))
                },
            )?;
            binding.update(serde_json::to_vec(&(
                &origin,
                &args["auth_injection"],
                &refs,
            ))?);
            op.method = method.clone();
            let mut scopes = vec!["exact"];
            if p.http_scope != "exact" {
                scopes.push("method");
            }
            if p.http_scope == "site" {
                scopes.push("site");
            }
            let mut summary = format!(
                "{}\n{method} {origin}{}\nAuth: {} · Fields: {}",
                item.name,
                url.path(),
                input.auth_mode,
                refs.iter()
                    .map(|(location, field)| format!("{location} → {field}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let field_refs: Vec<Value> = refs
                .iter()
                .map(|(location, field)| json!({"location": location, "field": field}))
                .collect();
            let mut query_items: Vec<Value> = Vec::new();
            // 只投影注入前的业务参数。认证头及自由文本不进入跨端审批消息。
            for (key, value) in url.query_pairs() {
                let display = preview_value(&key, &json!(value));
                summary.push_str(&format!("\n?{key} = {display}"));
                query_items.push(json!({"key": key, "value": display}));
            }
            let header_names: Vec<String> = args["headers"]
                .as_object()
                .map(|headers| headers.keys().cloned().collect())
                .unwrap_or_default();
            if args["headers"].as_object().is_some() {
                summary.push_str(&format!("\nHeaders: {}", header_names.join(", ")));
            }
            let body_preview = args.get("body").map(|body| {
                let details = if let Some(raw) = body.as_str() {
                    serde_json::from_str::<Value>(raw)
                        .map(|v| preview_value("", &v))
                        .unwrap_or_else(|_| json!("•••"))
                } else {
                    preview_value("", body)
                };
                summary.push_str(&format!("\nBody: {details}"));
                details
            });
            let details = json!({
                "kind": "http",
                "item_name": item.name,
                "method": method,
                "origin": origin,
                "path": url.path(),
                "auth_mode": input.auth_mode,
                "fields": field_refs,
                "query": query_items,
                "headers": header_names,
                "body": body_preview,
            });
            (summary, details, p.http_minutes, scopes)
        }
        _ => bail!("UNKNOWN_TOOL"),
    };
    op.binding = hex::encode(binding.finalize());
    Ok(Preview {
        op,
        summary,
        details,
        max,
        scopes,
    })
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        v: &mut Vault,
        source: Source,
        token: &str,
        tool: &str,
        args: &Value,
        now: i64,
        root: &Path,
        askpass: Option<PathBuf>,
    ) -> Result<AccessPlan> {
        self.prune(now);
        let tool = normalize_tool_name(tool);
        let mut args = args.as_object().context("INVALID_REQUEST")?.clone();
        let approval = args
            .remove("approval_id")
            .map(|id| id.as_str().map(str::to_owned).context("INVALID_REQUEST"))
            .transpose()?;
        if tool == "get_approval_status" {
            return self.status(
                &source,
                approval.as_deref().context("INVALID_REQUEST")?,
                args.get("cancel") == Some(&Value::Bool(true)),
                now,
            );
        }
        let mut policy = load_policy(v)?;
        let p = &policy.on_demand;
        let expand = match args.get("scope") {
            None => false,
            Some(x) if x == "on_demand" && tool == "list_authorized_items" => true,
            _ => bail!("INVALID_REQUEST"),
        };
        let args = Value::Object(args);
        if matches!(tool, "save_category" | "update_item_metadata") && !token.trim().is_empty() {
            record_audit(
                &v.conn,
                now,
                None,
                tool,
                "inaccessible",
                Some(source.label()),
            );
            bail!("INACCESSIBLE");
        }
        let mut manual = String::new();
        let mut manual_expires = None;
        let mut manual_ssh = None;
        if !token.trim().is_empty() {
            let grant = active_grant(v, token, tool, now)?;
            manual = grant.0.clone();
            manual_expires = grant.1.expires_at;
            let isolated = grant.1.mode == GrantMode::Forward;
            if tool == "forward_ssh" {
                // 手动码先核实实际可用的字段。只有原授权不足时才考虑按策略补充。
                match build_ssh_job(
                    v,
                    &grant.1,
                    &args,
                    now,
                    &policy.forward,
                    root,
                    askpass.clone(),
                ) {
                    Ok(ssh) => manual_ssh = Some((grant.1, ssh)),
                    Err(e) => {
                        let code = e.to_string();
                        record_audit(
                            &v.conn,
                            now,
                            Some(&manual),
                            tool,
                            audit_outcome(&code),
                            None,
                        );
                        if !(p.enabled
                            && p.supplement
                            && matches!(code.as_str(), "INACCESSIBLE" | "FORWARD_DISABLED"))
                        {
                            return Err(e);
                        }
                    }
                }
            } else if !expand && approval.is_none() {
                match execute_granted(v, grant, tool, &args, now, &policy, None) {
                    Err(e)
                        if p.enabled
                            && p.supplement
                            && matches!(
                                e.to_string().as_str(),
                                "INACCESSIBLE" | "FORWARD_DISABLED"
                            ) => {}
                    result => return result,
                }
            }
            if manual_ssh.is_none() {
                ensure!(p.enabled && p.supplement, "INACCESSIBLE");
                // 转发码的隔离只针对秘密值。补充申请可以读取获批的非敏感字段。
                policy.forward.enabled |= isolated;
            }
        }
        if !p.enabled && manual_ssh.is_none() {
            record_audit(&v.conn, now, None, tool, "invalid", None);
            bail!("AUTH_INVALID");
        }
        ensure!(source != Source::Unknown(0), "INACCESSIBLE");
        let known = !matches!(source, Source::Unknown(_));
        if matches!(tool, "save_category" | "update_item_metadata") {
            if !known || !p.allow_organize {
                record_audit(
                    &v.conn,
                    now,
                    None,
                    tool,
                    "inaccessible",
                    Some(source.label()),
                );
                bail!("INACCESSIBLE");
            }
            // 关联服务器可能在客户端可见范围之外，具体修改指引仅在桌面端显示。
            let result = match self.organize(v, p, tool, &args, now) {
                Err(e) if e.to_string() == "SSH_KEY_IN_USE" => Err(anyhow!("INACCESSIBLE")),
                result => result,
            };
            let outcome = match &result {
                Ok(_) => "ok",
                Err(e) => audit_outcome(&e.to_string()),
            };
            record_audit(&v.conn, now, None, tool, outcome, Some(source.label()));
            return result;
        }
        let manual_only = manual_ssh.is_some();
        let (grant, ssh) = if let Some((grant, ssh)) = manual_ssh {
            (grant, Some(ssh))
        } else {
            let mut rules = p.clone();
            if matches!(tool, "forward_ssh" | "forward_http") {
                // 隐藏定位字段只限制对外展示；已批准转发仍可在本地使用主机和认证字段。
                rules.hidden.clear();
            }
            let grant = Grant {
                demand: Some(rules),
                approved_by: None,
                paused: false,
                scope: BTreeMap::new(),
                type_scope: BTreeMap::new(),
                categories: Vec::new(),
                label: None,
                mode: if tool.starts_with("forward_") {
                    GrantMode::Forward
                } else {
                    GrantMode::Direct
                },
                token: None,
                created_at: now,
                expires_at: None,
                last_used: None,
                revoked: false,
            };
            let ssh = if tool == "forward_ssh" {
                Some(
                    build_ssh_job(v, &grant, &args, now, &policy.forward, root, askpass)
                        .inspect_err(|e| {
                            record_audit(
                                &v.conn,
                                now,
                                None,
                                tool,
                                audit_outcome(&e.to_string()),
                                None,
                            )
                        })?,
                )
            } else {
                None
            };
            (grant, ssh)
        };
        let mut preview = preview(v, &policy, source, &manual, tool, &args, now, ssh.as_ref())
            .inspect_err(|e| {
                record_audit(
                    &v.conn,
                    now,
                    None,
                    tool,
                    audit_outcome(&e.to_string()),
                    None,
                )
            })?;
        let op = &mut preview.op;
        let review = ssh.as_ref().and_then(|s| s.job.review.as_ref());
        let lookup = tool == "list_authorized_items";
        let expanded = lookup && !manual.is_empty();
        let mut grant_id = String::new();
        let mut parent_permit = None;
        let mut phone = None;
        if let Some(id) = approval {
            let request = self.requests.get_mut(&id).context("APPROVAL_EXPIRED")?;
            op.target.elevation = request.operation.target.elevation;
            ensure!(request.operation == *op, "INACCESSIBLE");
            match request.state {
                State::Approved => request.state = State::Used,
                State::Used => bail!("APPROVAL_USED"),
                State::Denied => bail!("APPROVAL_DENIED"),
                State::Waiting => bail!("INVALID_REQUEST"),
                State::Cancelled => bail!("APPROVAL_CANCELLED"),
            }
            parent_permit = request.parent_permit.clone();
            phone = request.phone.clone();
            grant_id = id;
        } else if !manual_only && (expanded || !known || !lookup || p.ask_metadata) {
            if let Some(permit) = self
                .permits
                .iter()
                .find(|a| !expanded && known && a.covers(op))
            {
                audit(v, &permit.id, op, "reused", &permit.scope);
                grant_id = permit.id.clone();
            } else {
                return self.request(v, p, preview, review, None, now);
            }
        }
        let permit = ssh.as_ref().and_then(|_| {
            let id = parent_permit.as_deref().unwrap_or(&grant_id);
            self.permits.iter().find(|permit| permit.id == id)
        });
        if review.is_some() && !op.target.elevation {
            // 服务器授权只通过第一关。第二份申请必须有独立编号，且永远只允许本次原命令。
            op.target.elevation = true;
            return self.request(v, p, preview, review, permit.map(|p| p.id.clone()), now);
        }
        if manual_only {
            grant_id = manual;
        }
        let mut plan = execute_granted(
            v,
            (grant_id, grant),
            tool,
            &args,
            now,
            &policy,
            ssh.map(|ssh| ssh.job),
        )?;
        if let AccessPlan::Ready(payload) = &mut plan {
            if op.include_categories {
                payload["categories"] = json!(v
                    .categories()?
                    .into_iter()
                    .filter(|category| !p.exclude_categories.contains(&category.id))
                    .map(|category| json!({"id":category.id,"name":category.name}))
                    .collect::<Vec<_>>());
            }
        }
        if let AccessPlan::Forward {
            target_summary,
            job,
            ..
        } = &mut plan
        {
            // 不把完整 URL 路径、命令或参数写入持久化审计。
            *target_summary = op.target.source.label().to_owned();
            if let ForwardJob::Ssh(ssh) = job {
                let access = Arc::new(());
                ssh.access.session = Arc::downgrade(&access);
                ssh.access.expires = ssh
                    .access
                    .expires
                    .into_iter()
                    .chain(manual_expires)
                    .chain(permit.map(|p| p.expires))
                    .min();
                self.running_ssh.push(RunningSsh {
                    operation: preview.op,
                    permit: permit.map(|p| p.id.clone()),
                    phone,
                    access,
                });
            }
        }
        Ok(plan)
    }

    fn request(
        &mut self,
        v: &Vault,
        p: &Policy,
        preview: Preview,
        review: Option<&forward::SshReview>,
        parent_permit: Option<String>,
        now: i64,
    ) -> Result<AccessPlan> {
        let Preview {
            op,
            mut summary,
            mut details,
            mut max,
            mut scopes,
        } = preview;
        let target = &op.target;
        // 拒绝提权不影响普通 SSH。无可复用授权时，也应在第一层弹窗前检查提权冷却。
        let elevation_target = review.map(|_| Target {
            elevation: true,
            ..target.clone()
        });
        if let Some(c) = self
            .cooldowns
            .iter()
            .find(|c| c.target == *target || elevation_target.as_ref() == Some(&c.target))
        {
            audit(v, "", &op, "cooldown", "");
            return Ok(AccessPlan::Ready(
                json!({"error":"APPROVAL_COOLDOWN","retry_after":c.expires-now,"message":"User declined. Do not retry automatically."}),
            ));
        }
        if let Some(review) = review {
            if target.elevation {
                max = 0;
                scopes = vec!["once"];
                let (title, review_key) = match review {
                    forward::SshReview::SudoPassword(_) => (
                        "sudo · 按需代填服务器密码一次 / sudo · Allow password once",
                        "sudo_password",
                    ),
                    forward::SshReview::Elevated => (
                        "SSH 提权 · 仅本次，不代填密码 / Elevation · No autofill",
                        "elevated",
                    ),
                    forward::SshReview::Unverified => (
                        "权限未知 · 仅本次，不代填密码 / Unverified · No autofill",
                        "unverified",
                    ),
                };
                details["review"] = json!(review_key);
                summary = format!("{title}\n{summary}");
            } else {
                details["review"] = json!("access_first");
                summary = format!("SSH 访问 · 命令将另行确认 / SSH access · Command confirmed separately\n{summary}");
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let expires = now + p.expires_seconds as i64;
        let view = json!({
            "id":id, "summary":summary, "tool":target.tool, "item":target.item,
            "client":target.source.label(), "elevation":target.elevation,
            "unverified_command":target.elevation && matches!(review, Some(forward::SshReview::Unverified)),
            "sudo_password":target.elevation && matches!(review, Some(forward::SshReview::SudoPassword(_))),
            "max_minutes":if matches!(target.source, Source::Unknown(_)) {0} else {max},
            "scopes":scopes, "expires":expires, "cooldown":p.cooldown_seconds,
            "expanded":target.tool == "list_authorized_items" && !op.manual_id.is_empty()
        });
        audit(v, &id, &op, "pending", "");
        self.requests.insert(
            id.clone(),
            Request {
                operation: op,
                parent_permit,
                phone: p
                    .approval_phone()
                    .and_then(|peer| peer["id"].as_str())
                    .map(str::to_owned),
                view,
                details,
                expires,
                state: State::Waiting,
            },
        );
        Ok(AccessPlan::Ready(json!({
            "status":"pending","approval_id":id,"expires_in":p.expires_seconds,
            "retry_after":3,"sync_seconds":p.wait_seconds
        })))
    }

    fn organize(
        &mut self,
        v: &mut Vault,
        p: &Policy,
        tool: &'static str,
        args: &Value,
        now: i64,
    ) -> Result<AccessPlan> {
        let map = args.as_object().context("INVALID_REQUEST")?;
        match tool {
            "save_category" => {
                ensure!(!p.hidden.contains("category"), "INACCESSIBLE");
                let raw_name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .context("INVALID_REQUEST")?;
                let name = raw_name.trim();
                ensure!(
                    !name.is_empty() && name.chars().count() <= 100,
                    "INVALID_REQUEST"
                );
                let id = match map.get("id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            None
                        } else {
                            ensure!(trimmed != "uncategorized", "INVALID_REQUEST");
                            Some(trimmed)
                        }
                    }
                    Some(_) => bail!("INVALID_REQUEST"),
                };
                let mut cmd_args = json!({"name": name});
                if let Some(cat_id) = id {
                    ensure!(!p.exclude_categories.contains(cat_id), "INACCESSIBLE");
                    cmd_args["id"] = json!(cat_id);
                }
                let result = v.command("category_save", &cmd_args)?;
                let saved_id = result["id"].as_str().context("INVALID_REQUEST")?;
                let receipt = json!({"ok":true,"id":saved_id});
                if result["changed"] == false {
                    return Ok(AccessPlan::Ready(receipt));
                }
                Ok(AccessPlan::Changed(receipt))
            }
            "update_item_metadata" => {
                let item_ref = map
                    .get("item_ref")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("INVALID_REQUEST")?;
                let has_name = map.contains_key("name");
                let has_alias = map.contains_key("alias");
                let has_category = map.contains_key("category");
                ensure!(has_name || has_alias || has_category, "INVALID_REQUEST");
                for field in ["name", "alias", "category"] {
                    ensure!(
                        !map.contains_key(field) || !p.hidden.contains(field),
                        "INACCESSIBLE"
                    );
                }
                let previous = v.item(item_ref).map_err(|_| anyhow!("INACCESSIBLE"))?;
                ensure!(p.available(&previous, now), "INACCESSIBLE");
                let mut item = previous.clone();
                if has_name {
                    let name = map
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .context("INVALID_REQUEST")?;
                    item.name = name.to_owned();
                }
                if has_alias {
                    item.alias = match map.get("alias") {
                        Some(Value::Null) => None,
                        Some(Value::String(s)) => {
                            let trimmed = s.trim();
                            (!trimmed.is_empty()).then(|| trimmed.to_owned())
                        }
                        _ => bail!("INVALID_REQUEST"),
                    };
                }
                if has_category {
                    let category = match map.get("category") {
                        Some(Value::Null) => None,
                        Some(Value::String(s)) => {
                            let id = s.trim();
                            (!id.is_empty() && id != "uncategorized").then_some(id)
                        }
                        _ => bail!("INVALID_REQUEST"),
                    };
                    ensure!(
                        !p.exclude_categories
                            .contains(category.unwrap_or("uncategorized")),
                        "INACCESSIBLE"
                    );
                    if let Some(id) = category {
                        ensure!(v.category_exists(id)?, "INVALID_REQUEST");
                    }
                    item.category = category.map(str::to_owned);
                    ensure!(
                        !category_move_expands_grants(
                            &v.conn,
                            &v.key,
                            &v.id,
                            previous.category.as_deref(),
                            &item,
                            now
                        )?,
                        "INACCESSIBLE"
                    );
                }
                let receipt = json!({"ok":true,"item_ref":item.id});
                if !v.save_item_record(item, Some(&previous))? {
                    return Ok(AccessPlan::Ready(receipt));
                }
                self.invalidate_item(item_ref);
                Ok(AccessPlan::Changed(receipt))
            }
            _ => bail!("UNKNOWN_TOOL"),
        }
    }
}

#[cfg(test)]
#[path = "demand_tests.rs"]
mod tests;
