//! 按需策略随库加密保存，审批与短时权限只属于当前桌面进程。
use super::*;
use anyhow::{ensure, Context};
use std::sync::Arc;

mod import;
use crate::vault::{file_import, NotesAccess, UNCATEGORIZED_ID};
pub use import::ImportJob;
mod task;

const CLAIM_GRACE_SECONDS: i64 = 60;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub ask_metadata: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_organize: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_notes: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_import: bool,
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
            allow_notes: false,
            allow_import: false,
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

    fn excludes(&self, item: &Item) -> bool {
        self.exclude_types.contains(item.template_id())
            || self.exclude_items.contains(&item.id)
            || self
                .exclude_categories
                .contains(item.category.as_deref().unwrap_or("uncategorized"))
    }

    pub(super) fn fields(&self, item: &Item) -> Option<Vec<(String, bool)>> {
        if self.excludes(item) {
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

// 普通命令与安全复核分别冷却。拒绝提权不能拦截后续常规部署，也不能改用任务清单跳过冷却。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ApprovalStage {
    Access,
    Command,
    Security,
}

#[derive(Clone, PartialEq, Eq)]
struct Target {
    source: Source,
    tool: &'static str,
    item: String,
    stage: ApprovalStage,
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
    // 合并申请仍受所含各单项的拒绝冷却约束。
    components: BTreeSet<(&'static str, ApprovalStage)>,
}

impl Operation {
    fn new(call: &AccessCall<'_>, manual: &str) -> Self {
        Self {
            target: Target {
                source: call.source.clone(),
                tool: call.tool,
                item: String::new(),
                stage: ApprovalStage::Access,
            },
            include_categories: false,
            manual_id: manual.to_owned(),
            binding: String::new(),
            exact: hash(&call.args.to_string()),
            fields: BTreeSet::new(),
            method: String::new(),
            key_item: None,
            components: BTreeSet::new(),
        }
    }

    fn blocked_by(&self, denied: &Target) -> bool {
        self.target == *denied
            || (self.target.source == denied.source
                && self.target.item == denied.item
                && self.components.contains(&(denied.tool, denied.stage)))
    }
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

// 后续复核和执行依赖前次确认的文件身份、手机或限时权限。
#[derive(Default)]
struct Approval {
    import: Option<Box<file_import::Batch>>,
    permit: Option<String>,
    phone: Option<String>,
}

struct Request {
    operation: Operation,
    approved: Approval,
    review_step: Option<usize>,
    pending_phone: Option<String>,
    view: Value,
    // 桌面端结构化预览独立存放，避免增大手机中继载荷并保持旧版消息协议兼容。
    details: Value,
    expires: i64,
    state: State,
}

impl Request {
    // 离开待审批状态后只保留领取凭据和操作摘要，立即释放路径、命令等预览信息。
    fn finish_review(&mut self, state: State) {
        if state != State::Approved {
            self.approved.import = None;
        }
        self.state = state;
        self.view = Value::Null;
        self.details = Value::Null;
    }

    fn approve(&mut self, v: &Vault, id: &str, device: &str, scope: &str, minutes: u64, now: i64) {
        if device != "desktop" {
            self.approved.phone = Some(device.into());
        }
        self.pending_phone = None;
        self.finish_review(State::Approved);
        // 接近申请期限才批准时，为异步重提预留一次领取时间。
        self.expires = now + CLAIM_GRACE_SECONDS;
        audit(
            v,
            id,
            &self.operation,
            "approved",
            &format!("{device} · {scope} · {minutes}m"),
        );
    }

    // 先核对客户端、完整参数和目标版本，再一次性消费审批。执行失败也不能重放。
    fn claim(&mut self, op: &mut Operation) -> Result<Approval> {
        op.target.stage = self.operation.target.stage;
        ensure!(self.operation == *op, "INACCESSIBLE");
        match self.state {
            State::Approved => self.state = State::Used,
            State::Used => bail!("APPROVAL_USED"),
            State::Denied => bail!("APPROVAL_DENIED"),
            State::Waiting => bail!("INVALID_REQUEST"),
            State::Cancelled => bail!("APPROVAL_CANCELLED"),
        }
        Ok(std::mem::take(&mut self.approved))
    }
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

// SSH 和整份任务均在 Engine 锁外运行。撤销时登录助手、当前 SSH 及后续步骤同时失效。
struct RunningAccess {
    operation: Operation,
    approved: Approval,
    access: Arc<()>,
}

#[derive(Default)]
pub(crate) struct Session {
    pub observed: BTreeMap<String, clients::Identity>,
    pub mobile_peers: BTreeSet<String>,
    requests: BTreeMap<String, Request>,
    permits: Vec<Permit>,
    cooldowns: Vec<Cooldown>,
    running: Vec<RunningAccess>,
}

fn audit(v: &Vault, id: &str, op: &Operation, state: &str, scope: &str) {
    let action = match op.target.stage {
        ApprovalStage::Access => "",
        ApprovalStage::Command => "SSH 命令确认 · ",
        ApprovalStage::Security => "SSH 安全复核 · ",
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
        self.running.clear();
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
        self.running.retain(|r| keep(&r.operation.target.source));
    }

    pub fn invalidate_item(&mut self, id: &str) {
        let changed = |op: &Operation| op.target.item == id || op.key_item.as_deref() == Some(id);
        self.requests.retain(|_, r| !changed(&r.operation));
        self.permits.retain(|p| !changed(&p.operation));
        self.running.retain(|r| !changed(&r.operation));
    }

    pub fn invalidate_grant(&mut self, id: &str) {
        self.requests.retain(|_, r| r.operation.manual_id != id);
        self.permits.retain(|p| p.operation.manual_id != id);
        self.running.retain(|r| r.operation.manual_id != id);
    }

    // 解绑时只清除该手机尚可决定或已经批准的请求。桌面独立作出的决定仍有效。
    pub fn disconnect_mobile(&mut self, device: Option<&str>) {
        let removed = |id: &str| device.is_none_or(|peer| peer == id);
        self.mobile_peers.retain(|id| !removed(id));
        self.requests.retain(|_, r| {
            !r.pending_phone.as_deref().is_some_and(removed)
                && !r.approved.phone.as_deref().is_some_and(removed)
        });
        self.permits
            .retain(|p| p.device == "desktop" || !removed(&p.device));
        self.running
            .retain(|r| !r.approved.phone.as_deref().is_some_and(removed));
        self.prune(crate::vault::now());
    }

    pub fn lock(&mut self, restore: bool) {
        self.running.clear();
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
            .retain(|_, r| r.expires > now && r.approved.permit.as_ref().is_none_or(active));
        self.running.retain(|r| {
            Arc::weak_count(&r.access) > 0 && r.approved.permit.as_ref().is_none_or(active)
        });
        self.cooldowns.retain(|c| c.expires > now);
    }

    pub fn view(&self, id: &str) -> Option<Value> {
        self.requests
            .get(id)
            .filter(|r| r.operation.target.tool != IMPORT_LOCAL_FILES)
            .map(|r| r.view.clone())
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
            "tool":c.target.tool,"command_review":c.target.stage != ApprovalStage::Access,"expires":c.expires})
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
        if let Some(scan) = self.begin_decision(v, args, device, now)? {
            self.finish_scan(v, scan.read(&|| !crate::native::screen_locked())?, now)?;
        }
        Ok(())
    }

    pub(crate) fn begin_decision(
        &mut self,
        v: &Vault,
        args: &Value,
        device: &str,
        now: i64,
    ) -> Result<Option<import::Scan>> {
        self.prune(now);
        let id = args["id"].as_str().context("INVALID_REQUEST")?;
        let r = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        ensure!(r.state == State::Waiting, "APPROVAL_EXPIRED");
        let policy = load_policy(v)?.on_demand;
        // 手动码的单次命令与任务清单审批不依赖按需访问开关。
        ensure!(
            policy.enabled
                || (!r.operation.manual_id.is_empty()
                    && (r.operation.target.stage != ApprovalStage::Access
                        || r.operation.target.tool == "run_task")),
            "APPROVAL_CANCELLED"
        );
        if device != "desktop" {
            ensure!(
                r.pending_phone.as_deref() == Some(device) && self.mobile_peers.contains(device),
                "INACCESSIBLE"
            );
        }
        if !args["approved"].as_bool().context("INVALID_REQUEST")? {
            let seconds = args["cooldown"]
                .as_u64()
                .unwrap_or(policy.cooldown_seconds.into());
            ensure!(
                (policy.cooldown_seconds as u64..=3600).contains(&seconds),
                "INVALID_DURATION"
            );
            r.finish_review(State::Denied);
            r.expires = now + seconds as i64;
            let mut target = r.operation.target.clone();
            if target.stage != ApprovalStage::Access {
                target.tool = "forward_ssh";
            }
            self.cooldowns.push(Cooldown {
                target: target.clone(),
                expires: r.expires,
            });
            audit(v, id, &r.operation, "denied", device);
            for other in self
                .requests
                .values_mut()
                .filter(|x| x.state == State::Waiting && x.operation.blocked_by(&target))
            {
                other.finish_review(State::Denied);
            }
            return Ok(None);
        }
        let minutes = args["minutes"].as_u64().context("INVALID_DURATION")?;
        ensure!(
            minutes <= r.view["max_minutes"].as_u64().unwrap_or(0),
            "INVALID_DURATION"
        );
        if r.operation.target.tool == IMPORT_LOCAL_FILES {
            ensure!(
                device == "desktop" && policy.allow_import && minutes == 0,
                "INACCESSIBLE"
            );
            let batch = r.approved.import.as_mut().context("INACCESSIBLE")?;
            if batch.inspection.is_none() {
                return Ok(Some(import::Scan::new(id, batch, args)?));
            }
            batch.select(args)?;
        }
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
                operation: r.operation.clone(),
                scope: scope.into(),
                expires: now + minutes as i64 * 60,
                device: device.into(),
            });
        }
        r.approve(v, id, device, scope, minutes, now);
        Ok(None)
    }

    fn status(&mut self, source: &Source, id: &str, cancel: bool, now: i64) -> Result<AccessPlan> {
        let req = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        ensure!(req.operation.target.source == *source, "INACCESSIBLE");
        if cancel && matches!(req.state, State::Waiting | State::Approved) {
            req.finish_review(State::Cancelled);
            self.permits.retain(|p| p.id != id);
            self.running
                .retain(|r| r.approved.permit.as_deref() != Some(id));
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

// 只有审批会话推进复核位置，客户端不能指定哪些步骤已确认。
struct Preview {
    op: Operation,
    task_review: Option<(usize, forward::SshReview)>,
    summary: String,
    details: Value,
    max: u32,
    scopes: Vec<&'static str>,
}

impl forward::SshReview {
    fn stage(&self) -> ApprovalStage {
        if self.separate() {
            ApprovalStage::Security
        } else {
            ApprovalStage::Command
        }
    }

    // 分类用于展示。是否单独确认只由安全原因决定，不依赖任何文案或展示顺序。
    fn labels(&self) -> (&'static str, &'static str) {
        use forward::{CommandScope::*, SecurityReason::*};
        if self.sudo_args.is_some() {
            return (
                "sudo · 按需代填服务器密码一次 / sudo · Allow password once",
                "sudo_password",
            );
        }
        if let Some(reason) = self.reasons.first() {
            return match reason {
                Administrator => ("管理员账号登录 / Administrator login", "elevated"),
                SwitchUser => ("提权或切换身份 / Privilege or identity change", "elevated"),
                MissingAccount => ("未指定 SSH 账号 / No explicit SSH user", "missing_account"),
                Accounts => ("系统账号管理 / Account management", "security"),
                Permissions => ("修改访问权限 / Permission change", "security"),
                SystemControl => (
                    "系统服务、网络或设备管理 / System administration",
                    "security",
                ),
                SystemPath => ("受保护的系统路径 / Protected system path", "security"),
                Credentials => (
                    "凭据或认证配置 / Credentials or authentication settings",
                    "security",
                ),
                HostAccess => ("容器访问宿主机 / Container access to host", "security"),
                MiddlewareAccess => (
                    "中间件授权或管理操作 / Middleware administration",
                    "security",
                ),
                Remote => ("连接其他主机 / Connection to another host", "security"),
                InlineScript => ("内联脚本 / Inline script", "script"),
                DynamicCommand => ("动态执行 / Dynamic execution", "dynamic"),
                DynamicPath => ("动态目标路径 / Dynamic target path", "dynamic"),
                ShellSyntax => ("命令语法未完整解析 / Incomplete shell parse", "unverified"),
            };
        }
        match self.scopes.first() {
            Some(Container) => ("容器操作 / Container operation", "container"),
            Some(Middleware) => ("中间件操作 / Middleware operation", "middleware"),
            Some(Deployment) => ("部署目录 / Deployment directory", "deployment"),
            Some(Home) => ("用户目录 / User directory", "home"),
            None => ("常规命令 / Standard command", "standard"),
        }
    }
}

impl PreparedSsh {
    fn target_details(&self) -> Value {
        json!({
            "item_name": self.item_name,
            "username": self.login.username.as_deref().unwrap_or("(local user)"),
            "host": self.login.host,
            "port": self.login.port,
            "key_name": self.key_name,
            "login": if self.login.private_key.is_some() { "key" } else { "password" },
        })
    }
}

fn prepare_operation(
    v: &Vault,
    policy: &McpPolicy,
    grant: &Grant,
    manual: &str,
    call: &AccessCall<'_>,
) -> Result<(Preview, Option<ForwardJob>)> {
    let (tool, args, now) = (call.tool, call.args, call.now);
    let p = &policy.on_demand;
    let mut op = Operation::new(call, manual);
    if tool == "run_task" {
        return task::prepare(v, policy, grant, op, call);
    }
    let manual = !op.manual_id.is_empty();
    if tool == "list_authorized_items" {
        let mut filtered = false;
        for key in ["query", "category", "item_type"] {
            if let Some(value) = args.get(key) {
                filtered |= !value.as_str().context("INVALID_REQUEST")?.trim().is_empty();
            }
        }
        // 审批摘要、限时复用和实际返回必须使用同一个目录范围。
        op.include_categories = !filtered
            && !manual
            && !matches!(op.target.source, Source::Unknown(_))
            && p.allow_organize
            && !p.hidden.contains("category");
        let (mode, label) = if manual {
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
        return Ok((
            Preview {
                op,
                task_review: None,
                summary: format!(
                    "{label}\n{}",
                    json!({"query":args["query"],"category":args["category"],"type":args["item_type"]})
                ),
                details,
                max: if manual { 0 } else { p.metadata_minutes },
                scopes: vec!["metadata"],
            },
            None,
        ));
    }
    let id = args["item_ref"].as_str().context("INVALID_REQUEST")?;
    op.target.item = id.into();
    let (item, record) = v.item_record(id).map_err(|_| anyhow!("INACCESSIBLE"))?;
    ensure!(item.available(now), "INACCESSIBLE");
    let allowed = authorized_fields_for_item(grant, &item).context("INACCESSIBLE")?;
    if tool == "forward_ssh" {
        let ssh = prepare_ssh_login(v, grant, &item, &allowed, &record, &policy.forward, call)?;
        let job = SshJob::new(
            ssh.login.clone(),
            ssh.expires,
            args,
            policy.forward.ssh_timeout_secs,
        )?;
        if let Some(review) = &job.review {
            op.components.insert(("forward_ssh", review.stage()));
        }
        let mut details = ssh.target_details();
        details["kind"] = json!("ssh");
        details["review"] = json!("none");
        details["command"] = json!(job.command);
        op.binding = ssh.binding;
        op.key_item = ssh.key_item;
        let mut scopes = vec!["exact"];
        if p.ssh_all {
            scopes.push("server");
        }
        let preview = Preview {
            op,
            task_review: None,
            summary: format!("{}\n{}", ssh.summary, job.command),
            details,
            max: p.ssh_minutes,
            scopes,
        };
        return Ok((preview, Some(ForwardJob::Ssh(job))));
    }
    let mut binding = Sha256::new();
    binding.update(record.as_bytes());
    let mut prepared = None;
    let (summary, details, max, scopes) = match op.target.tool {
        "read_fields" => {
            let fields = resolve_fields(
                &item,
                &allowed,
                &args["field_ids"],
                policy.forward.enabled,
                "INVALID_REQUEST",
            )?;
            op.fields
                .extend(fields.into_iter().map(|(_, key)| key.to_owned()));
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
            let http = prepare_http(v, grant, &item, &allowed, args, &policy.forward)?;
            binding.update(serde_json::to_vec(&(
                http.original_url.origin().ascii_serialization(),
                &args["auth_injection"],
                &http.refs,
            ))?);
            op.method = http.job.method.to_string();
            let mut scopes = vec!["exact"];
            if p.http_scope != "exact" {
                scopes.push("method");
            }
            if p.http_scope == "site" {
                scopes.push("site");
            }
            let (summary, mut details) = http.preview();
            details["item_name"] = json!(item.name);
            prepared = Some(ForwardJob::Http(http.job));
            (
                format!("{}\n{summary}", item.name),
                details,
                p.http_minutes,
                scopes,
            )
        }
        _ => bail!("UNKNOWN_TOOL"),
    };
    op.binding = hex::encode(binding.finalize());
    Ok((
        Preview {
            op,
            task_review: None,
            summary,
            details,
            max,
            scopes,
        },
        prepared,
    ))
}

impl PreparedHttp<'_> {
    fn preview(&self) -> (String, Value) {
        let method = self.job.method.as_str();
        let url = &self.original_url;
        let origin = url.origin().ascii_serialization();
        let mut summary = format!(
            "{method} {origin}{}\nAuth: {} · Fields: {}",
            url.path(),
            self.auth_mode,
            self.refs
                .iter()
                .map(|(location, field)| format!("{location} → {field}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let field_refs: Vec<Value> = self
            .refs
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
        if !self.header_names.is_empty() {
            summary.push_str(&format!("\nHeaders: {}", self.header_names.join(", ")));
        }
        let body_preview = self.original_body.map(|body| {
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
            "method": method,
            "origin": origin,
            "path": url.path(),
            "auth_mode": self.auth_mode,
            "fields": field_refs,
            "query": query_items,
            "headers": self.header_names,
            "body": body_preview,
        });
        (summary, details)
    }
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
        let expand = match args.get("scope") {
            None => false,
            Some(x) if x == "on_demand" && tool == "list_authorized_items" => true,
            _ => bail!("INVALID_REQUEST"),
        };
        let args = Value::Object(args);
        if matches!(
            tool,
            "save_category" | "update_item_metadata" | IMPORT_LOCAL_FILES
        ) && !token.trim().is_empty()
        {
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
        let previous = approval.as_ref().and_then(|id| self.requests.get_mut(id));
        let call = AccessCall {
            task_start: previous
                .as_ref()
                .map(|r| r.review_step.map_or(0, |index| index + 1)),
            source: &source,
            tool,
            args: &args,
            now,
            root,
            askpass,
        };
        let mut manual = String::new();
        let mut manual_expires = None;
        let mut manual_forward = None;
        let grant = if token.trim().is_empty() {
            None
        } else {
            let grant = active_grant(v, token, tool, now)?;
            // 本次调用的补充申请、扩大检索与任务定位均须继承该码的限制，不能污染全局策略。
            policy
                .on_demand
                .exclude_items
                .extend(grant.1.sync_holds.keys().cloned());
            Some(grant)
        };
        let p = &policy.on_demand;
        if let Some(grant) = grant {
            manual = grant.0.clone();
            manual_expires = grant.1.expires_at;
            let isolated = grant.1.mode == GrantMode::Forward;
            if matches!(tool, "forward_ssh" | "run_task") {
                // 手动码先核实实际可用的字段。只有原授权不足时才考虑按策略补充。
                match prepare_operation(v, &policy, &grant.1, &manual, &call) {
                    Ok((preview, job)) => manual_forward = Some((grant.1, preview, job)),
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
            if manual_forward.is_none() {
                ensure!(p.enabled && p.supplement, "INACCESSIBLE");
                // 转发码的隔离只针对秘密值。补充申请可以读取获批的非敏感字段。
                policy.forward.enabled |= isolated;
            }
        }
        if !p.enabled && manual_forward.is_none() {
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
        // 文件导入只接受本批的桌面决定，不构造通用授权，也不查找可复用的限时许可。
        if tool == IMPORT_LOCAL_FILES {
            let (mut preview, original) = import::preview(v, p, &call).inspect_err(|e| {
                record_audit(
                    &v.conn,
                    now,
                    None,
                    tool,
                    audit_outcome(&e.to_string()),
                    None,
                )
            })?;
            let Some(id) = approval else {
                let approved = Approval {
                    import: Some(Box::new(original)),
                    ..Default::default()
                };
                return self.request(v, p, preview, None, approved, now);
            };
            let approved = previous
                .context("APPROVAL_EXPIRED")?
                .claim(&mut preview.op)?;
            let batch = approved.import.context("INACCESSIBLE")?;
            return Ok(AccessPlan::Import(ImportJob { id, batch }));
        }
        let manual_only = manual_forward.is_some();
        let (grant, mut preview, prepared) = if let Some(manual_plan) = manual_forward {
            manual_plan
        } else {
            let mut rules = p.clone();
            let mode = if matches!(tool, "forward_ssh" | "forward_http" | "run_task") {
                // 隐藏字段只限制对外展示，已批准的转发仍可在本地使用登录信息。
                rules.hidden.clear();
                GrantMode::Forward
            } else {
                GrantMode::Direct
            };
            let grant = Grant {
                demand: Some(rules),
                mode,
                created_at: now,
                ..Grant::default()
            };
            let (preview, job) = prepare_operation(v, &policy, &grant, &manual, &call)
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
            (grant, preview, job)
        };
        let op = &mut preview.op;
        let review = match &prepared {
            Some(ForwardJob::Ssh(job)) => job.review.as_ref(),
            _ => None,
        };
        let lookup = tool == "list_authorized_items";
        let expanded = lookup && !manual.is_empty();
        let mut grant_id = String::new();
        let mut approved = Approval::default();
        if let Some(id) = approval {
            approved = previous.context("APPROVAL_EXPIRED")?.claim(op)?;
            grant_id = id;
        } else if manual_only
            && tool == "run_task"
            && prepared.is_none()
            && preview.task_review.is_none()
        {
            // 手动码不含对普通操作原文的确认，整份任务只展示一次清单。
            return self.request(v, p, preview, review, approved, now);
        } else if !manual_only && (expanded || !known || !lookup || p.ask_metadata) {
            if let Some(permit) = self
                .permits
                .iter()
                .find(|a| !expanded && known && a.covers(op))
            {
                audit(v, &permit.id, op, "reused", &permit.scope);
                grant_id = permit.id.clone();
            } else if review.is_none_or(forward::SshReview::separate) {
                // 普通命令直接确认原文一次。安全操作先申请访问，再逐条复核。
                return self.request(v, p, preview, review, approved, now);
            }
        }
        let permit = prepared.as_ref().and_then(|_| {
            let id = approved.permit.as_deref().unwrap_or(&grant_id);
            self.permits.iter().find(|permit| permit.id == id)
        });
        approved.permit = permit.map(|p| p.id.clone());
        // 命令复核只允许执行本次原文，手动码和短时授权不能替代这一步。
        if preview.task_review.is_some()
            || (review.is_some() && op.target.stage == ApprovalStage::Access)
        {
            op.target.stage = review.map_or(ApprovalStage::Security, forward::SshReview::stage);
            return self.request(v, p, preview, review, approved, now);
        }
        if manual_only {
            grant_id = manual;
        }
        let mut plan = execute_granted(v, (grant_id, grant), tool, &args, now, &policy, prepared)?;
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
            let tracked = match job {
                ForwardJob::Ssh(ssh) => Some(&mut ssh.access),
                ForwardJob::Task(task) => Some(&mut task.access),
                ForwardJob::Http(_) => None,
            };
            if let Some(tracked) = tracked {
                let access = Arc::new(());
                tracked.session = Arc::downgrade(&access);
                tracked.expires = tracked
                    .expires
                    .into_iter()
                    .chain(manual_expires)
                    .chain(permit.map(|p| p.expires))
                    .min();
                self.running.push(RunningAccess {
                    operation: preview.op,
                    approved,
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
        approved: Approval,
        now: i64,
    ) -> Result<AccessPlan> {
        let Preview {
            op,
            task_review,
            mut summary,
            mut details,
            mut max,
            mut scopes,
        } = preview;
        let target = &op.target;
        if let Some(c) = self.cooldowns.iter().find(|c| op.blocked_by(&c.target)) {
            audit(v, "", &op, "cooldown", "");
            return Ok(AccessPlan::Ready(
                json!({"error":"APPROVAL_COOLDOWN","retry_after":c.expires-now,"message":"User declined. Do not retry automatically."}),
            ));
        }
        let review = task_review.as_ref().map(|(_, review)| review).or(review);
        if let Some(review) = review {
            details["reasons"] = json!(review.reasons);
            details["scopes"] = json!(review.scopes);
            details["separate"] = json!(review.separate());
            if target.stage != ApprovalStage::Access {
                max = 0;
                scopes = vec!["once"];
                let (title, review_key) = review.labels();
                details["review"] = json!(review_key);
                let limit = if review.sudo_args.is_some() {
                    "仅本次 / Once only"
                } else {
                    "仅本次，不代填密码 / Once only, no autofill"
                };
                summary = format!("{title} · {limit}\n{summary}");
            } else {
                details["review"] = json!("access_first");
                summary = format!("SSH 访问 · 命令将另行确认 / SSH access · Command confirmed separately\n{summary}");
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let expires = now + p.expires_seconds as i64;
        let command_review = review.filter(|_| target.stage != ApprovalStage::Access);
        let view = json!({
            "id":id, "summary":summary, "tool":target.tool, "item":target.item,
            "client":target.source.label(), "command_review":command_review.is_some(),
            "elevation":command_review.is_some_and(forward::SshReview::elevated),
            "unverified_command":command_review.is_some_and(|r| r.reasons.contains(&forward::SecurityReason::ShellSyntax)
                || r.reasons.contains(&forward::SecurityReason::MissingAccount)),
            "sudo_password":command_review.is_some_and(|r| r.sudo_args.is_some()),
            "max_minutes":if matches!(target.source, Source::Unknown(_)) {0} else {max},
            "scopes":scopes, "expires":expires, "cooldown":p.cooldown_seconds,
            "expanded":target.tool == "list_authorized_items" && !op.manual_id.is_empty()
        });
        audit(v, &id, &op, "pending", "");
        let desktop_only = target.tool == IMPORT_LOCAL_FILES;
        self.requests.insert(
            id.clone(),
            Request {
                operation: op,
                approved,
                review_step: task_review.map(|(index, _)| index),
                pending_phone: p
                    .approval_phone()
                    .filter(|_| !desktop_only)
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
                    !name.is_empty() && name.chars().count() <= import_spec::MAX_NAME_CHARS,
                    "INVALID_REQUEST"
                );
                let id = match map.get("id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            None
                        } else {
                            ensure!(trimmed != UNCATEGORIZED_ID, "INVALID_REQUEST");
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
                ensure!(
                    map.keys().all(|key| matches!(
                        key.as_str(),
                        "item_ref" | "name" | "alias" | "category" | "notes"
                    )),
                    "INVALID_REQUEST"
                );
                let item_ref = map
                    .get("item_ref")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("INVALID_REQUEST")?;
                let has_name = map.contains_key("name");
                let has_alias = map.contains_key("alias");
                let has_category = map.contains_key("category");
                let notes = map
                    .get("notes")
                    .map(|value| {
                        value
                            .as_str()
                            .filter(|s| file_import::visible(s, import_spec::MAX_PURPOSE_CHARS))
                            .context("INVALID_REQUEST")
                    })
                    .transpose()?;
                ensure!(
                    has_name || has_alias || has_category || notes.is_some(),
                    "INVALID_REQUEST"
                );
                for field in ["name", "alias", "category"] {
                    ensure!(
                        !map.contains_key(field) || !p.hidden.contains(field),
                        "INACCESSIBLE"
                    );
                }
                let previous = v.item(item_ref).map_err(|_| anyhow!("INACCESSIBLE"))?;
                ensure!(
                    previous.available(now) && !p.excludes(&previous),
                    "INACCESSIBLE"
                );
                let mut item = previous.clone();
                if let Some(notes) = notes {
                    // 允许维护非敏感用途不授予读取权限，隐藏字段仍由查询策略独立控制。
                    ensure!(
                        p.allow_notes && v.notes_editable(&previous)?,
                        "INACCESSIBLE"
                    );
                    item.notes = Some(notes.to_owned());
                }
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
                            (!id.is_empty() && id != UNCATEGORIZED_ID).then_some(id)
                        }
                        _ => bail!("INVALID_REQUEST"),
                    };
                    ensure!(
                        !p.exclude_categories
                            .contains(category.unwrap_or(UNCATEGORIZED_ID)),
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
                let notes_access = if notes.is_some() {
                    NotesAccess::Set(true)
                } else {
                    NotesAccess::Preserve
                };
                if !v.save_item_record(item, Some(&previous), notes_access)? {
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
