use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use reqwest::{header::HeaderMap, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod command;
pub(crate) use command::{ssh_review, CommandScope, SecurityReason, SshReview};

pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const MIN_TIMEOUT_SECS: u64 = 5;
pub const MAX_TIMEOUT_SECS: u64 = 120;
const MAX_SSH_COMMAND_BYTES: usize = 16 * 1024;
const MAX_SSH_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct ForwardSettings {
    /// 终端级安全转发总开关：启用后隔离所有敏感字段，AI 仅能通过终端代理执行 SSH / HTTP(S)
    pub enabled: bool,
    pub allow_ssh: bool,
    pub allow_http: bool,
    /// 默认严格绑定条目自身配置的域名，防止提示词注入将凭据发往未知域
    pub allow_unpinned_hosts: bool,
    pub ssh_timeout_secs: u64,
    pub http_timeout_secs: u64,
}

impl Default for ForwardSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_ssh: true,
            allow_http: true,
            allow_unpinned_hosts: false,
            ssh_timeout_secs: DEFAULT_TIMEOUT_SECS,
            http_timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

impl ForwardSettings {
    pub fn validate(&self) -> Result<()> {
        if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&self.ssh_timeout_secs)
            || !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&self.http_timeout_secs)
        {
            bail!("INVALID_FORWARD_SETTINGS");
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub(crate) struct ForwardAccess {
    pub(crate) session: Weak<()>,
    pub(crate) expires: Option<i64>,
}

impl ForwardAccess {
    // 尚未交给审批会话的任务也视为失效。认证和运行期间均不依赖下一次界面刷新。
    pub(crate) fn active(&self) -> bool {
        self.session.strong_count() != 0 && self.expires.is_none_or(|at| crate::vault::now() < at)
    }
}

pub struct SshJob {
    pub(crate) review: Option<SshReview>,
    pub(crate) access: ForwardAccess,
    pub(crate) command: String,
    pub(crate) timeout_secs: u64,
    pub(crate) login: Arc<SshLogin>,
}

// 同一任务只解析一次登录信息。每条命令仍独立启动 SSH，不能共享 sudo 认证通道。
pub(crate) struct SshLogin {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<Zeroizing<String>>,
    pub(crate) private_key: Option<Zeroizing<String>>,
    pub(crate) passphrase: Option<Zeroizing<String>>,
    pub(crate) root: PathBuf,
    pub(crate) askpass_bin: Option<PathBuf>,
    pub(crate) target_summary: String,
    pub(crate) secrets: Vec<Zeroizing<String>>,
}

pub(crate) fn timeout_secs(args: &Value, limit: u64) -> Result<u64> {
    match args.get("timeout_secs") {
        None => Ok(limit),
        Some(value) => value
            .as_u64()
            .filter(|seconds| (MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(seconds))
            .map(|seconds| seconds.min(limit))
            .ok_or_else(|| anyhow!("INVALID_REQUEST")),
    }
}

impl SshJob {
    pub(crate) fn new(
        login: Arc<SshLogin>,
        expires: Option<i64>,
        args: &Value,
        max_timeout: u64,
    ) -> Result<Self> {
        let command = args["command"]
            .as_str()
            .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
        validate_ssh_command(command)?;
        let review = ssh_review(command, login.username.as_deref(), login.password.is_some())?;
        // 密码登录和 sudo 都只接受单行输入。提权的长度限制在整份清单获批前检查。
        let sudo = review
            .as_ref()
            .is_some_and(|review| review.sudo_args.is_some());
        if (sudo || login.private_key.is_none())
            && login.password.as_ref().is_some_and(|password| {
                (sudo && password.len() > 1023) || password.contains(['\n', '\r', '\0'])
            })
        {
            bail!("INVALID_REQUEST");
        }
        // 基础查询走标准路径，其他命令保留原文供审批和执行。
        Ok(Self {
            command: if review.is_none() {
                format!("command -p {command}")
            } else {
                command.into()
            },
            review,
            login,
            access: ForwardAccess {
                expires,
                ..Default::default()
            },
            timeout_secs: timeout_secs(args, max_timeout)?,
        })
    }
}

pub struct HttpJob {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Zeroizing<String>>,
    pub timeout_secs: u64,
    pub target_summary: String,
    pub secrets: Vec<Zeroizing<String>>,
}

pub(crate) enum TaskStep {
    Read(Value),
    Ssh(SshJob),
    Http(Box<HttpJob>),
}

pub struct TaskJob {
    pub(crate) item_ref: String,
    pub(crate) access: ForwardAccess,
    pub(crate) steps: Vec<TaskStep>,
}

impl TaskJob {
    fn execute(self) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(MAX_TIMEOUT_SECS);
        // 单个 IPC 帧还要容纳条目 ID、步骤编号、错误信息及外层 JSON。
        let mut remaining_bytes = crate::ipc::MAX_FRAME - 4096;
        let mut results = Vec::with_capacity(self.steps.len());
        let mut response = json!({"item_ref":self.item_ref});
        for (index, step) in self.steps.into_iter().enumerate() {
            if !self.access.active() {
                bail!("APPROVAL_CANCELLED");
            }
            let result = match step {
                _ if Instant::now() >= deadline => Err(anyhow!("FORWARD_TIMEOUT")),
                TaskStep::Read(fields) => Ok((json!({"fields":fields}), true)),
                TaskStep::Ssh(mut job) => {
                    job.access = self.access.clone();
                    system_ssh().and_then(|cmd| execute_ssh(job, cmd, deadline))
                }
                TaskStep::Http(job) => execute_http(*job, deadline),
            };
            let error = match result {
                Ok((value, success)) => {
                    let size = serde_json::to_vec(&value)?.len() + 1;
                    if size > remaining_bytes {
                        "RESULT_TOO_LARGE"
                    } else {
                        remaining_bytes -= size;
                        results.push(value);
                        if success {
                            continue;
                        }
                        "TASK_STEP_FAILED"
                    }
                }
                Err(e) => match e.to_string().as_str() {
                    "FORWARD_TIMEOUT" => "FORWARD_TIMEOUT",
                    "INVALID_REQUEST" => "INVALID_REQUEST",
                    "APPROVAL_CANCELLED" => bail!("APPROVAL_CANCELLED"),
                    _ => "FORWARD_FAILED",
                },
            };
            response["failed_step"] = json!(index + 1);
            response["error"] = json!(error);
            response["message"] = json!(
                "Task stopped. Earlier steps may have taken effect. Do not retry automatically."
            );
            break;
        }
        // 锁库或撤销后，不把已暂存的结果交给客户端。
        if !self.access.active() {
            bail!("APPROVAL_CANCELLED");
        }
        response["results"] = Value::Array(results);
        Ok(response)
    }
}

pub enum ForwardJob {
    Ssh(SshJob),
    Http(Box<HttpJob>),
    Task(TaskJob),
}

impl ForwardJob {
    pub fn target_summary(&self) -> &str {
        match self {
            Self::Ssh(job) => &job.login.target_summary,
            Self::Http(job) => &job.target_summary,
            Self::Task(job) => &job.item_ref,
        }
    }
}

/// OpenSSH 的临时私钥文件。密码和私钥口令只通过一次性本机 IPC 提供。
struct TempSecretFile {
    path: PathBuf,
}

impl TempSecretFile {
    fn create(root: &Path, content: &[u8]) -> Result<Self> {
        let dir = root.join("tmp");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.recursive(true).create(&dir)?;
        let path = dir.join(format!("po-ssh-key-{}", uuid::Uuid::new_v4()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&path)?;
        let temp = Self { path };
        file.write_all(content)?;
        file.sync_all()?;
        Ok(temp)
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.path) {
            if let Ok(mut file) = fs::OpenOptions::new().write(true).open(&self.path) {
                let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub fn validate_ssh_token(value: &str, allow_empty: bool) -> Result<()> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        bail!("INVALID_REQUEST");
    }
    if value.starts_with('-')
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '\\'))
    {
        bail!("INVALID_REQUEST");
    }
    Ok(())
}

pub fn validate_ssh_command(command: &str) -> Result<()> {
    if command.trim().is_empty() || command.len() > MAX_SSH_COMMAND_BYTES {
        bail!("INVALID_REQUEST");
    }
    // 审批人必须能核对实际命令。拒绝会改变显示方向或覆盖前文的控制字符。
    if command.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        bail!("INVALID_REQUEST");
    }
    Ok(())
}

/// 校验并解析 HTTP 目标地址；若条目配置了基准地址且未放开域名限制，则强制同域绑定。
pub fn resolve_http_target(
    requested: Option<&str>,
    item_base: Option<&str>,
    allow_unpinned_hosts: bool,
) -> Result<(Url, String)> {
    let base_url = match item_base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(parse_base_url(raw)?),
        None => None,
    };
    let final_url = match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) if raw.starts_with("http://") || raw.starts_with("https://") => {
            Url::parse(raw).map_err(|_| anyhow!("INVALID_REQUEST"))?
        }
        Some(relative) => {
            let base = base_url.as_ref().ok_or_else(|| anyhow!("HOST_NOT_PINNED"))?;
            base.join(relative).map_err(|_| anyhow!("INVALID_REQUEST"))?
        }
        None => base_url.clone().ok_or_else(|| anyhow!("HOST_NOT_PINNED"))?,
    };
    if !matches!(final_url.scheme(), "http" | "https") || final_url.host_str().is_none() {
        bail!("INVALID_REQUEST");
    }
    if !final_url.username().is_empty() || final_url.password().is_some() {
        // 禁止通过 URL userinfo 绕过安全凭据注入或覆盖主机解析。
        bail!("INVALID_REQUEST");
    }
    if !allow_unpinned_hosts {
        let pinned = base_url.as_ref().ok_or_else(|| anyhow!("HOST_NOT_PINNED"))?;
        let pinned_host = pinned.host_str().ok_or_else(|| anyhow!("HOST_NOT_PINNED"))?;
        let target_host = final_url
            .host_str()
            .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
        if final_url.scheme() != pinned.scheme() || !target_host.eq_ignore_ascii_case(pinned_host) {
            bail!("HOST_NOT_ALLOWED");
        }
        if let Some(pinned_port) = pinned.port_or_known_default() {
            if final_url.port_or_known_default() != Some(pinned_port) {
                bail!("HOST_NOT_ALLOWED");
            }
        }
    }
    let summary = format!(
        "{}://{}{}",
        final_url.scheme(),
        final_url.host_str().unwrap_or(""),
        final_url.path()
    );
    Ok((final_url, summary))
}

fn parse_base_url(raw: &str) -> Result<Url> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        Url::parse(raw).map_err(|_| anyhow!("INVALID_REQUEST"))
    } else {
        // 兼容服务器条目仅填写 host（无协议前缀）的场景，默认按 https 解析基准域。
        Url::parse(&format!("https://{raw}")).map_err(|_| anyhow!("INVALID_REQUEST"))
    }
}

/// 将字符串中的 `{{field:key}}` 与 `{{secret:key}}` 替换为已授权字段值。
pub fn render_template_string(
    input: &str,
    resolver: &mut impl FnMut(&str, bool) -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let expr = after[..end].trim();
        if let Some(key) = expr.strip_prefix("secret:") {
            let val = resolver(key.trim(), true)?;
            out.push_str(&val);
        } else if let Some(key) = expr.strip_prefix("field:") {
            let val = resolver(key.trim(), false)?;
            out.push_str(&val);
        } else {
            // 非占位符语法原样保留，避免误伤正常 JSON/模板文本。
            out.push_str("{{");
            out.push_str(&after[..end]);
            out.push_str("}}");
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(Zeroizing::new(out))
}

/// 从输出中擦除所有敏感明文及其常见编码形式（Base64、URL 编码），避免回显泄露。
pub fn redact_secrets(text: &str, secrets: &[Zeroizing<String>]) -> String {
    redact_output(text, secrets, text.len()).0
}

fn redact_output(text: &str, secrets: &[Zeroizing<String>], limit: usize) -> (String, bool) {
    let mut end = text.floor_char_boundary(limit.min(text.len()));
    let mut variants = Vec::new();
    for secret in secrets {
        let raw = secret.as_str();
        if !raw.is_empty() {
            variants.push(Zeroizing::new(raw.to_owned()));
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed != raw {
                variants.push(Zeroizing::new(trimmed.to_owned()));
            }
            let b64 = B64.encode(raw.as_bytes());
            variants.push(Zeroizing::new(b64));
            let url_enc = Zeroizing::new(percent_encode_simple(raw));
            if url_enc.as_str() != raw {
                variants.push(url_enc);
            }
        }
    }
    // 优先替换较长密文，防止短子串破坏长密文匹配。
    variants.sort_by_key(|s| std::cmp::Reverse(s.len()));
    variants.dedup();
    // 边界处若截断了完整密值，就将边界前移到该密值之前。调用方保留足够的后续字节。
    if end < text.len() {
        for needle in &variants {
            let start = text.floor_char_boundary(end.saturating_sub(needle.len() - 1));
            if let Some(index) = text[start..].find(needle.as_str()) {
                end = end.min(start + index);
            }
        }
    }
    let mut output = text[..end].to_owned();
    for needle in variants {
        if output.contains(needle.as_str()) {
            output = output.replace(needle.as_str(), "[REDACTED_SECRET]");
        }
    }
    (output, end < text.len())
}

fn percent_encode_simple(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn system_ssh() -> Result<Command> {
    #[cfg(target_os = "macos")]
    return Ok(Command::new("/usr/bin/ssh"));
    #[cfg(windows)]
    crate::native::system_command(r"OpenSSH\ssh.exe").map_err(|_| anyhow!("FORWARD_FAILED"))
}

pub fn execute(job: ForwardJob) -> Result<Value> {
    // 单次转发保留原目标摘要。任务只返回 item_ref，避免带出被隐藏的地址或 URL。
    let target = job.target_summary().to_owned();
    let deadline = Instant::now() + Duration::from_secs(MAX_TIMEOUT_SECS);
    let (mut value, _) = match job {
        ForwardJob::Ssh(ssh) => execute_ssh(ssh, system_ssh()?, deadline)?,
        ForwardJob::Http(http) => execute_http(*http, deadline)?,
        ForwardJob::Task(task) => return task.execute(),
    };
    value["target"] = Value::String(target);
    Ok(value)
}

fn execute_ssh(job: SshJob, mut cmd: Command, deadline: Instant) -> Result<(Value, bool)> {
    if !job.access.active() {
        bail!("APPROVAL_CANCELLED");
    }
    // 只有已经过本次提权审批的直接 sudo 请求才有认证通道。私钥口令不参与 sudo。
    let login_info = &job.login;
    let sudo = if let Some(argv) = job.review.and_then(|review| review.sudo_args) {
        let password = login_info
            .password
            .as_ref()
            .ok_or_else(|| anyhow!("INVALID_REQUEST"))?;
        Some((argv, password.clone()))
    } else {
        None
    };
    // OpenSSH 会在配置路径里展开 %h、环境变量等。数据目录只交给系统，不拼进 SSH 选项。
    cmd.current_dir(&login_info.root);
    // 私钥和密码均只用于校验过主机密钥的连接。不读本机别名、代理和复用配置。
    cmd.stdin(if sudo.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .env_remove("SSH_ASKPASS")
    .env_remove("SSH_ASKPASS_REQUIRE")
    .env_remove("PROTOORIGIN_ASKPASS_SOCKET")
    .env_remove("PROTOORIGIN_ASKPASS_TOKEN")
    .args([
        "-F",
        "none",
        "-T",
        "-p",
        &login_info.port.to_string(),
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=ssh_known_hosts ~/.ssh/known_hosts",
    ]);
    let mut key_file = None;
    let login_secret = if let Some(private_key) = &login_info.private_key {
        let mut key_bytes = Zeroizing::new(private_key.as_bytes().to_vec());
        if !key_bytes.ends_with(b"\n") {
            key_bytes.push(b'\n');
        }
        let temp_key = TempSecretFile::create(&login_info.root, &key_bytes)?;
        let identity_file = temp_key.path.strip_prefix(&login_info.root)?;
        cmd.arg("-i").arg(identity_file).args([
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PreferredAuthentications=publickey",
        ]);
        key_file = Some(temp_key);
        login_info.passphrase.clone()
    } else {
        cmd.args([
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
        ]);
        login_info.password.clone()
    };

    // 先占有锁再启动 ssh，确保子进程发起的第一次 askpass 只能在 PID 已登记后领取。
    let login = Arc::new(Mutex::new((0u32, login_secret)));
    let mut owner = login.lock().map_err(|_| anyhow!("FORWARD_FAILED"))?;
    let _askpass = if owner.1.is_some() {
        let helper = login_info
            .askpass_bin
            .as_ref()
            .ok_or_else(|| anyhow!("FORWARD_FAILED"))?
            .canonicalize()
            .map_err(|_| anyhow!("FORWARD_FAILED"))?;
        let mut socket = crate::ipc::socket_path(&login_info.root)?;
        // 复用当前用户专属 IPC 目录。macOS 域套接字路径长度有限。
        socket.set_file_name(&uuid::Uuid::new_v4().simple().to_string()[..10]);
        let token = uuid::Uuid::new_v4().to_string();
        cmd.args(["-o", "BatchMode=no"])
            .env("SSH_ASKPASS", &helper)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "protoorigin:0")
            .env("PROTOORIGIN_ASKPASS_SOCKET", &socket)
            .env("PROTOORIGIN_ASKPASS_TOKEN", &token);
        let current = Arc::downgrade(&login);
        let access = job.access.clone();
        Some(crate::ipc::serve_with_peer(
            socket,
            move |peer, code, tool, _| {
                if tool != "ssh_login" || token != code {
                    bail!("INACCESSIBLE");
                }
                let login = current.upgrade().ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                let mut owner = login.lock().map_err(|_| anyhow!("INACCESSIBLE"))?;
                if !crate::native::askpass_child(peer.pid, owner.0, &helper) || !access.active() {
                    bail!("INACCESSIBLE");
                }
                let secret = owner.1.take().ok_or_else(|| anyhow!("INACCESSIBLE"))?;
                Ok(Value::String(secret.to_string()))
            },
        )?)
    } else {
        cmd.args(["-o", "BatchMode=yes"]);
        None
    };

    let destination = match &login_info.username {
        Some(user) => format!("{user}@{}", login_info.host),
        None => login_info.host.clone(),
    };
    cmd.arg("--").arg(destination);
    if sudo.is_some() {
        // shell 只接收随客户端构建的固定程序。命令参数和随机数通过 SSH 管道发送。
        let script = include_str!("forward/sudo.py").replace('\'', "'\\''");
        cmd.arg(format!("exec /usr/bin/python3 -IS -c '{script}'"));
    } else {
        cmd.arg(&job.command);
    }
    if !job.access.active() {
        bail!("APPROVAL_CANCELLED");
    }
    let mut child = cmd.spawn().map_err(|_| anyhow!("FORWARD_FAILED"))?;
    owner.0 = child.id();
    drop(owner);
    let mut stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    // 为跨过输出上限的密值预留最长编码长度，在截断前识别并移除整个密值。
    let lookahead = login_info
        .secrets
        .iter()
        .map(|s| s.len() * 3)
        .max()
        .unwrap_or(0);
    let deadline = deadline.min(Instant::now() + Duration::from_secs(job.timeout_secs));
    let stderr_handle = thread::spawn(move || read_capped(stderr, lookahead));
    let stdout_handle = if let Some((argv, password)) = sudo {
        let input = child.stdin.take().unwrap();
        let access = job.access.clone();
        thread::spawn(move || {
            let prefix = sudo_handshake(input, &mut stdout, argv, password, &access, deadline)?;
            read_capped(prefix.as_slice().chain(stdout), lookahead)
        })
    } else {
        thread::spawn(move || read_capped(stdout, lookahead))
    };
    let status = loop {
        let error = match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if !job.access.active() => "APPROVAL_CANCELLED",
            Ok(None) if Instant::now() >= deadline => "FORWARD_TIMEOUT",
            Ok(None) => {
                thread::sleep(Duration::from_millis(40));
                continue;
            }
            Err(_) => "FORWARD_FAILED",
        };
        let _ = child.kill();
        let _ = child.wait();
        bail!(error);
    };
    drop(login);
    drop(key_file);
    let stdout_raw = stdout_handle
        .join()
        .map_err(|_| anyhow!("FORWARD_FAILED"))??;
    let stderr_raw = stderr_handle
        .join()
        .map_err(|_| anyhow!("FORWARD_FAILED"))??;
    if !job.access.active() {
        bail!("APPROVAL_CANCELLED");
    }
    let (stdout, out_trunc) = ssh_output(&stdout_raw, &login_info.secrets);
    let (stderr, err_trunc) = ssh_output(&stderr_raw, &login_info.secrets);
    Ok((
        json!({
            "forwarded": true,
            "protocol": "ssh",
            "exit_code": status.code().unwrap_or(-1),
            "stdout": stdout,
            "stderr": stderr,
            "truncated": out_trunc || err_trunc,
        }),
        status.success(),
    ))
}

/// 认证通道以移交写端所有权开始，返回时关闭，后续的命令输出无法再次触发代填。
fn sudo_handshake(
    mut input: impl Write,
    stdout: &mut impl Read,
    argv: Vec<String>,
    password: Zeroizing<String>,
    access: &ForwardAccess,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let marker = format!("PO_SUDO_1:{nonce}\n");
    let mut header = serde_json::to_vec(&(nonce, argv))?;
    header.push(b'\n');
    if !access.active() {
        bail!("APPROVAL_CANCELLED");
    }
    input
        .write_all(&header)
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;
    // 只认会话开头的一次性响应，不在命令输出或错误提示里搜索口令提示符。
    // 免密时读到的是普通输出，必须保留原始内容，且不发送任何密码。
    let mut prefix = Zeroizing::new(Vec::new());
    stdout
        .take(marker.len() as u64)
        .read_to_end(&mut prefix)
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;
    if prefix.as_slice() != marker.as_bytes() {
        return Ok(prefix);
    }
    if !access.active() {
        bail!("APPROVAL_CANCELLED");
    }
    if Instant::now() >= deadline {
        bail!("FORWARD_TIMEOUT");
    }
    input
        .write_all(password.as_bytes())
        .and_then(|_| input.write_all(b"\n"))
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;
    Ok(Zeroizing::new(Vec::new()))
}

fn read_capped(mut pipe: impl Read, lookahead: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    pipe.by_ref()
        .take((MAX_SSH_OUTPUT_BYTES + lookahead.max(1)) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;
    // 即使输出超出上限也要排干，避免远端阻塞。
    std::io::copy(&mut pipe, &mut std::io::sink()).map_err(|_| anyhow!("FORWARD_FAILED"))?;
    Ok(buf)
}

fn ssh_output(raw: &[u8], secrets: &[Zeroizing<String>]) -> (String, bool) {
    let text = String::from_utf8_lossy(raw);
    let (mut output, cut) = redact_output(&text, secrets, MAX_SSH_OUTPUT_BYTES);
    let truncated = cut || output.len() > MAX_SSH_OUTPUT_BYTES;
    output.truncate(output.floor_char_boundary(MAX_SSH_OUTPUT_BYTES.min(output.len())));
    (output, truncated)
}

fn execute_http(job: HttpJob, deadline: Instant) -> Result<(Value, bool)> {
    let client = reqwest::blocking::Client::builder()
        .timeout(
            Duration::from_secs(job.timeout_secs)
                .min(deadline.saturating_duration_since(Instant::now())),
        )
        // 禁止自动跟随重定向，防止携带 Authorization 等敏感头跳转到第三方域名。
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;

    let mut req = client.request(job.method, job.url).headers(job.headers);
    if let Some(body) = &job.body {
        req = req.body(body.as_str().to_owned());
    }

    let mut resp = req.send().map_err(|err| {
        if err.is_timeout() {
            anyhow!("FORWARD_TIMEOUT")
        } else {
            anyhow!("FORWARD_FAILED")
        }
    })?;

    let status = resp.status();
    let mut resp_headers = serde_json::Map::new();
    for (name, value) in resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        // 响应中的 Set-Cookie 或回显凭据头一律脱敏处理。
        let safe_val = match lower.as_str() {
            "set-cookie" | "authorization" | "proxy-authorization" => "[REDACTED_SECRET]".into(),
            _ => redact_secrets(value.to_str().unwrap_or(""), &job.secrets),
        };
        resp_headers.insert(lower, json!(safe_val));
    }

    let mut buf = Vec::new();
    resp.by_ref()
        .take((MAX_HTTP_BODY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;
    let truncated = buf.len() > MAX_HTTP_BODY_BYTES;
    if truncated {
        buf.truncate(MAX_HTTP_BODY_BYTES);
    }
    let body_raw = String::from_utf8_lossy(&buf);
    let body = redact_secrets(&body_raw, &job.secrets);

    Ok((
        json!({
            "forwarded": true,
            "protocol": "http",
            "status": status.as_u16(),
            "headers": resp_headers,
            "body": body,
            "truncated": truncated,
        }),
        status.is_success(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn ssh_review_reuses_only_basic_queries_after_checking_their_targets() -> Result<()> {
        for command in [
            "id",
            "whoami",
            "pwd",
            "date",
            "uname -a",
            "ls -l /var",
            "cat /etc/os-release",
        ] {
            assert_eq!(ssh_review(command, Some("ops"), true)?, None, "{command}");
        }
        for command in [
            "",
            "  ",
            "sudo id\0foo",
            "abc\rdef",
            "abc\u{202e}def",
            &"x".repeat(MAX_SSH_COMMAND_BYTES + 1),
        ] {
            assert!(validate_ssh_command(command).is_err());
        }
        for command in [
            "cat /etc/shadow",
            "head /etc/sudoers",
            "ls /root",
            "cat /home/ops/.ssh/id_rsa",
            "cat /opt/../etc/passwd",
        ] {
            let review = ssh_review(command, Some("ops"), true)?.unwrap();
            assert!(review.separate(), "{command}");
            assert!(review.sudo_args.is_none());
        }
        Ok(())
    }

    #[test]
    fn ssh_review_analyzes_ordinary_calls_independently_of_program_names() -> Result<()> {
        use CommandScope::*;
        for (command, scope) in [
            ("unlisted-tool status --yaml", None),
            ("./report --version", None),
            ("custom-tool print 'sudo cat /etc/shadow' | head", None),
            ("command -v sudo docker; /bin/ls /srv || true", None),
            (
                "grep -E 'sudo|doas|a;b|foo && bar' /var/log/app | tail -n 30",
                None,
            ),
            ("echo 'sudo id; rm file' # sudo is data", None),
            ("ls -l '/srv/有 空格的目录'", None),
            ("cat <file", None),
            (
                "cd /opt/app && APP_ENV=prod ./release --stage update",
                Some(Deployment),
            ),
            (
                "bash -lc 'cd /opt/app && ./deploy.sh restart'",
                Some(Deployment),
            ),
            (
                "mkdir -p /opt/project && chmod +x /opt/project/start",
                Some(Deployment),
            ),
            ("rm -f /opt/service/old.tar.gz", Some(Deployment)),
            ("git -C /opt/app pull --ff-only", Some(Deployment)),
            ("python3 /opt/app/maintenance.py", Some(Deployment)),
            ("stat /optical/tmp", None),
            ("mkdir -p ~/releases && cp ./app ~/releases/app", Some(Home)),
            ("echo ok > \"$HOME/build.log\"", Some(Home)),
            ("cd ${HOME}/src && pnpm build", Some(Home)),
            ("cd /Users/qa/app && ./restart", Some(Home)),
            ("mv /home/ops/current /home/ops/previous", Some(Home)),
            ("docker exec app sha256sum /app/main", Some(Container)),
            ("docker exec app echo --privileged", Some(Container)),
            (
                "docker compose -f /opt/demo/compose.yml up -d",
                Some(Container),
            ),
            (
                "docker compose exec web sh -lc 'id && whoami'",
                Some(Container),
            ),
            ("podman run --rm -v /opt/demo:/app example", Some(Container)),
            ("docker run --rm -v \"$PWD\":/app example", Some(Container)),
            ("mkdir -p /opt", Some(Deployment)),
            ("kubectl -n prod logs app", Some(Container)),
            ("systemctl restart nginx", Some(Middleware)),
            ("service redis-server restart", Some(Middleware)),
            ("redis-cli -n 3 SET example 1", Some(Middleware)),
            ("mysql -u app -e 'SELECT 1'", Some(Middleware)),
            ("psql -d qa -c 'select version()'", Some(Middleware)),
            ("mongosh --eval 'db.stats()'", Some(Middleware)),
            ("rabbitmqctl list_queues", Some(Middleware)),
            ("nginx -t && nginx -s reload", Some(Middleware)),
            (
                "find /opt -name '*.log' -mtime +1 -delete",
                Some(Deployment),
            ),
            (
                "find /opt/app -name '*.toml' -exec grep -n 'enabled' {} \\;",
                Some(Deployment),
            ),
            ("docker ps -q | xargs -n 1 docker inspect", Some(Container)),
            ("redis-cli SET key 'GRANT'", Some(Middleware)),
            ("redis-cli CONFIG GET maxmemory", Some(Middleware)),
            ("systemctl restart nginx redis-server", Some(Middleware)),
            ("docker exec app echo secret", Some(Container)),
            ("cat <<'TEXT'\nsudo id\nTEXT", None),
            (
                "cd /opt/app && sh <<'EOF'\n./deploy.sh\nEOF",
                Some(Deployment),
            ),
            (
                "docker exec -i db mysql <<'SQL'\nSELECT 1;\nSQL",
                Some(Container),
            ),
        ] {
            let result = ssh_review(command, Some("ops"), true)?
                .unwrap_or_else(|| panic!("unexpected reusable command: {command}"));
            assert!(!result.separate(), "{command}: {:?}", result.reasons);
            assert!(result.sudo_args.is_none());
            assert_eq!(result.scopes.first().copied(), scope, "{command}");
        }
        Ok(())
    }

    #[test]
    fn ssh_review_checks_every_branch_and_security_boundary() -> Result<()> {
        use SecurityReason::*;
        for (command, reason) in [
            ("id && sudo id", SwitchUser),
            ("echo ok;doas id", SwitchUser),
            ("pwd\n/usr/bin/pkexec id", SwitchUser),
            ("unknown || su -c id", SwitchUser),
            ("env -i LANG=C /usr/bin/sudo id", SwitchUser),
            ("command -p /usr/bin/sudo id", SwitchUser),
            ("'sudo' id", SwitchUser),
            ("s'u'do id", SwitchUser),
            ("\\sudo id", SwitchUser),
            ("nohup timeout 10 sudo id", SwitchUser),
            ("echo \"$(sudo id)\"", SwitchUser),
            ("cat <(sudo id)", SwitchUser),
            ("echo `sudo id`", SwitchUser),
            ("if test -f /opt/app; then sudo id; fi", SwitchUser),
            ("cd /opt/app && bash -lc 'pwd; sudo id'", SwitchUser),
            ("docker exec app sh -c 'sudo id'", SwitchUser),
            ("docker exec -u root app id", SwitchUser),
            ("docker run --privileged image", HostAccess),
            ("docker run -v /:/host image", SystemPath),
            (
                "podman run --mount type=bind,src=/etc,dst=/host image",
                SystemPath,
            ),
            (
                "docker run -v /var/run/docker.sock:/var/run/docker.sock app",
                Credentials,
            ),
            ("redis-cli ACL SETUSER qa on", MiddlewareAccess),
            (
                "psql -c 'GRANT USAGE ON SCHEMA app TO other'",
                MiddlewareAccess,
            ),
            ("mysql -e 'SELECT 1; CREATE USER qa'", MiddlewareAccess),
            ("cd /opt/app && ./normal && useradd qa", Accounts),
            ("cd /opt/app; chmod 4777 ./tool", Permissions),
            ("cd /opt && echo data > ../etc/cron.d/app", SystemPath),
            ("printf test >> /etc/hosts", SystemPath),
            ("tee /etc/systemd/system/unit.service", SystemPath),
            ("cat /opt/../etc/shadow", SystemPath),
            ("cat ~/.ssh/authorized_keys", Credentials),
            ("cat \"$HOME/.ssh/id_ed25519\"", Credentials),
            ("echo bad > /home/ops/.ssh/config", Credentials),
            ("systemctl stop sshd", SystemControl),
            ("ufw disable", SystemControl),
            ("mount /dev/test /opt/app", SystemControl),
            ("cat /dev/sda", SystemPath),
            ("rm -rf /*", SystemPath),
            ("rm -rf /srv/../opt/.", SystemPath),
            ("cd /usr/bin && rm -f test", SystemPath),
            ("echo on > \"$OUTPUT\"", DynamicPath),
            ("docker run --cap-add SYS_ADMIN app", HostAccess),
            ("kubectl exec -n stage app -- sudo id", SwitchUser),
            ("find /opt/app -exec sudo id \\;", SwitchUser),
            ("ls /opt/app | xargs -n 1 sudo id", SwitchUser),
            ("systemctl restart nginx sshd", SystemControl),
            ("bash <<'EOF'\nsudo id\nEOF", SwitchUser),
            ("sh <<< 'sudo id'", SwitchUser),
            (
                "docker exec -i db mysql <<'SQL'\nGRANT USAGE ON qa.* TO user;\nSQL",
                MiddlewareAccess,
            ),
            ("$TOOL status", DynamicCommand),
            ("sh -c \"$task\"", DynamicCommand),
            ("cat file | sh", InlineScript),
            ("python3 - <<'PY'\nprint('test')\nPY", InlineScript),
            ("ssh other-host id", Remote),
            ("echo 'unterminated", ShellSyntax),
            ("pwd &&", ShellSyntax),
        ] {
            let result = ssh_review(command, Some("ops"), true)?.unwrap();
            assert!(
                result.reasons.contains(&reason),
                "{command}: {:?}",
                result.reasons
            );
            assert!(result.separate() && result.sudo_args.is_none(), "{command}");
        }
        for (user, reason) in [
            (Some("root"), Administrator),
            (Some("Administrator"), Administrator),
            (None, MissingAccount),
        ] {
            for command in [
                "pwd",
                "cd /opt/app && ./deploy",
                "docker ps",
                "redis-cli ping",
            ] {
                let review = ssh_review(command, user, true)?.unwrap();
                assert!(review.reasons.contains(&reason), "{command}");
            }
        }
        let mixed = ssh_review(
            "docker exec app id; echo x > /etc/hosts; sudo id",
            Some("ops"),
            true,
        )?
        .unwrap();
        assert!(mixed.reasons.contains(&SystemPath) && mixed.reasons.contains(&SwitchUser));
        assert!(mixed.scopes.contains(&CommandScope::Container));
        Ok(())
    }

    #[test]
    fn ssh_sudo_password_only_for_direct_commands_with_an_account_and_password() -> Result<()> {
        for (command, args) in [
            ("sudo id", vec!["--", "id"]),
            (
                " /usr/bin/sudo -u backup -g ops -H -- ls -la /var",
                vec!["-u", "backup", "-g", "ops", "-H", "--", "ls", "-la", "/var"],
            ),
            (
                "sudo systemctl status example.service --lines=10",
                vec!["--", "systemctl", "status", "example.service", "--lines=10"],
            ),
        ] {
            let review = ssh_review(command, Some("ops"), true)?.unwrap();
            assert!(review.separate() && review.elevated());
            assert_eq!(review.sudo_args.unwrap(), args);
        }
        for command in [
            "sudo",
            "sudo -n id",
            "sudo -S id",
            "sudo -A id",
            "sudo -p prompt id",
            "sudo -u",
            "sudo -u -n id",
            "sudo -E id",
            "sudo -i",
            "sudo -- -S id",
            "sudo VAR=value id",
            "sudo id | cat",
            "sudo id\npwd",
            "sudo cat <file",
            "sudo id && pwd",
            "sudo id; pwd",
            "sudo sh -c 'date'",
            "sudo cat $HOME",
            "sudoedit file",
            "/tmp/sudo id",
            "doas id",
            "su -c id",
            "./report",
        ] {
            let review = ssh_review(command, Some("ops"), true)?.unwrap();
            assert!(review.sudo_args.is_none(), "{command}");
            if command != "./report" {
                assert!(review.elevated() && review.separate(), "{command}");
            }
        }
        for (account, available) in [
            (Some("ops"), false),
            (None, true),
            (Some("root"), true),
            (Some("Administrator"), true),
        ] {
            let review = ssh_review("sudo id", account, available)?.unwrap();
            assert!(review.elevated() && review.sudo_args.is_none());
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn ssh_sudo_handshake_only_writes_once_for_a_live_matching_request() -> Result<()> {
        use std::os::unix::net::UnixStream;
        for case in [
            "approved",
            "nopasswd",
            "prompt",
            "mismatch",
            "cancelled",
            "expired",
        ] {
            let (client_in, server_in) = UnixStream::pair()?;
            let (mut client_out, mut server_out) = UnixStream::pair()?;
            let session = Arc::new(());
            let access = ForwardAccess {
                session: Arc::downgrade(&session),
                expires: None,
            };
            let secret = uuid::Uuid::new_v4().to_string();
            let expected = secret.clone();
            let remote = thread::spawn(move || -> Result<()> {
                let mut input = BufReader::new(server_in);
                let mut header = String::new();
                input.read_line(&mut header)?;
                assert!(!header.contains(&expected));
                let (nonce, args): (String, Vec<String>) = serde_json::from_str(&header)?;
                assert_eq!(args, ["--", "id"]);
                if case == "cancelled" {
                    drop(session);
                }
                let marker = format!("PO_SUDO_1:{nonce}\n");
                match case {
                    "nopasswd" => server_out.write_all(b"ok\n")?,
                    "prompt" => server_out.write_all(b"Password: ")?,
                    "mismatch" => {
                        writeln!(server_out, "PO_SUDO_1:{}", uuid::Uuid::new_v4().simple())?
                    }
                    "approved" => {
                        server_out.write_all(marker.as_bytes())?;
                        server_out.write_all(marker.as_bytes())?;
                    }
                    _ => server_out.write_all(marker.as_bytes())?,
                }
                drop(server_out);
                let mut response = String::new();
                input.read_to_string(&mut response)?;
                if case == "approved" {
                    assert!(response == format!("{expected}\n"));
                } else {
                    assert!(response.is_empty());
                }
                Ok(())
            });
            let deadline =
                Instant::now() + Duration::from_secs(if case == "expired" { 0 } else { 3 });
            let result = sudo_handshake(
                client_in,
                &mut client_out,
                vec!["--".into(), "id".into()],
                Zeroizing::new(secret),
                &access,
                deadline,
            );
            remote.join().unwrap()?;
            match case {
                "cancelled" => assert_eq!(result.unwrap_err().to_string(), "APPROVAL_CANCELLED"),
                "expired" => assert_eq!(result.unwrap_err().to_string(), "FORWARD_TIMEOUT"),
                "approved" => assert!(result?.is_empty()),
                "nopasswd" => assert_eq!(result?.as_slice(), b"ok\n"),
                "prompt" => assert_eq!(result?.as_slice(), b"Password: "),
                _ => assert!(result?.starts_with(b"PO_SUDO_1:")),
            }
        }
        Ok(())
    }

    #[test]
    fn ssh_output_redacts_before_truncation_and_drains_the_pipe() -> Result<()> {
        let secret = Zeroizing::new("test-only+/非真实".to_owned());
        let secrets = [secret];
        for text in [
            secrets[0].to_string(),
            B64.encode(secrets[0].as_bytes()),
            percent_encode_simple(&secrets[0]),
        ] {
            let prefix = "a".repeat(MAX_SSH_OUTPUT_BYTES - 4);
            let mut full = std::io::Cursor::new(format!("{prefix}{text}{}", "z".repeat(8192)));
            let buf = read_capped(&mut full, secrets[0].len() * 3)?;
            assert_eq!(full.position(), full.get_ref().len() as u64);
            let (redacted, truncated) = ssh_output(&buf, &secrets);
            assert!(truncated);
            assert_eq!(redacted.len(), prefix.len());
            assert_eq!(redacted, prefix);
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the optional Windows OpenSSH client; uses offline config output only"]
    fn openssh_keeps_portable_paths_literal() -> Result<()> {
        let root = tempfile::Builder::new()
            .prefix("本机 100% [QA] ")
            .tempdir()?;
        let session = Arc::new(());
        let login = Arc::new(SshLogin {
            host: "qa.invalid".into(),
            port: 22,
            username: None,
            password: None,
            private_key: Some(Zeroizing::new("configuration-only fixture".into())),
            passphrase: None,
            root: root.path().to_owned(),
            askpass_bin: None,
            target_summary: "qa.invalid".into(),
            secrets: vec![],
        });
        let mut job = SshJob::new(login, None, &json!({"command":"pwd"}), 5)?;
        job.access.session = Arc::downgrade(&session);
        // -G 只解析客户端选项，不发起连接。文件只用于确认临时路径能被找到并清理。
        let mut ssh = system_ssh()?;
        ssh.arg("-G");
        let (result, success) = execute_ssh(job, ssh, Instant::now() + Duration::from_secs(5))?;
        assert!(success, "{}", result["stderr"]);
        let config = result["stdout"].as_str().unwrap();
        assert!(config.contains("userknownhostsfile ssh_known_hosts "));
        assert!(config.contains(r"identityfile tmp\po-ssh-key-"));
        assert_eq!(result["stderr"], "");
        assert!(fs::read_dir(root.path().join("tmp"))?.next().is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ssh_keeps_normal_command_stdin_closed_even_for_password_prompts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let session = Arc::new(());
        for command in [
            "sudo -n id",
            "sudo id | cat",
            "doas id",
            "sh -c 'date'",
            "pwd",
        ] {
            let secret = Zeroizing::new("qa-only-login".to_owned());
            let job = SshJob {
                review: ssh_review(command, Some("ops"), true)?,
                access: ForwardAccess {
                    session: Arc::downgrade(&session),
                    expires: None,
                },
                command: command.into(),
                timeout_secs: 5,
                login: Arc::new(SshLogin {
                    host: "qa.invalid".into(),
                    port: 22,
                    username: Some("ops".into()),
                    secrets: vec![secret.clone()],
                    password: Some(secret),
                    private_key: None,
                    passphrase: None,
                    root: root.path().to_owned(),
                    askpass_bin: Some(std::env::current_exe()?),
                    target_summary: "ssh:qa.invalid:22".into(),
                }),
            };
            // 只核对生成的 SSH 调用和管道状态，不运行远端命令。
            let mut mock = Command::new("/bin/sh");
            mock.args([
                "-c",
                r#"
                case "$*" in *qa-only-login*) exit 10 ;; esac
                case "$*" in *StrictHostKeyChecking=yes*) ;; *) exit 11 ;; esac
                test -n "$PROTOORIGIN_ASKPASS_SOCKET" || exit 12
                test -z "$PROTOORIGIN_ASKPASS_FILE" || exit 13
                printf 'Password: ' >&2
                if IFS= read -r data; then exit 14; fi
                printf 'ok'
            "#,
                "ssh",
            ]);
            let (result, success) =
                execute_ssh(job, mock, Instant::now() + Duration::from_secs(5))?;
            assert!(success);
            assert_eq!(result["exit_code"], 0);
            assert_eq!(result["stdout"], "ok");
            assert_eq!(result["stderr"], "Password: ");
            assert!(!root.path().join("tmp").exists());
        }
        Ok(())
    }

    #[test]
    fn host_pinning_blocks_cross_domain_and_allows_relative_paths() -> Result<()> {
        let (url, summary) = resolve_http_target(
            Some("/v1/projects?limit=10"),
            Some("https://api.example.com"),
            false,
        )?;
        assert_eq!(url.as_str(), "https://api.example.com/v1/projects?limit=10");
        assert_eq!(summary, "https://api.example.com/v1/projects");

        let err = resolve_http_target(
            Some("https://evil.example.org/steal"),
            Some("https://api.example.com"),
            false,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "HOST_NOT_ALLOWED");

        let unpinned = resolve_http_target(Some("https://any.example.org/ok"), None, false)
            .unwrap_err();
        assert_eq!(unpinned.to_string(), "HOST_NOT_PINNED");

        let allowed = resolve_http_target(Some("https://any.example.org/ok"), None, true)?;
        assert_eq!(allowed.0.as_str(), "https://any.example.org/ok");
        Ok(())
    }

    #[test]
    fn redact_secrets_scrubs_raw_base64_and_urlencoded_variants() {
        let secret = Zeroizing::new("S3cr3t/Pass+Word!".to_owned());
        let b64 = B64.encode(secret.as_bytes());
        let text = format!(
            "echoed raw={} b64={} enc=S3cr3t%2FPass%2BWord%21 ok",
            secret.as_str(),
            b64
        );
        let scrubbed = redact_secrets(&text, &[secret]);
        assert!(!scrubbed.contains("S3cr3t"));
        assert!(!scrubbed.contains(&b64));
        assert_eq!(
            scrubbed,
            "echoed raw=[REDACTED_SECRET] b64=[REDACTED_SECRET] enc=[REDACTED_SECRET] ok"
        );
    }

    #[test]
    fn http_forward_injects_headers_and_redacts_echoed_secret() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut auth_header = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        auth_header = line.trim().to_owned();
                    }
                }
                let body = format!("{{\"echo\":\"{auth_header}\",\"ok\":true}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: fixture-session=synthetic\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let secret = Zeroizing::new("TEST-ISOLATED-BEARER-9999".to_owned());
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {}", secret.as_str()).parse()?,
        );
        let result = execute(ForwardJob::Http(Box::new(HttpJob {
            method: Method::GET,
            url: Url::parse(&format!("http://{addr}/check"))?,
            headers,
            body: None,
            timeout_secs: 5,
            target_summary: format!("GET http://{addr}/check"),
            secrets: vec![secret],
        })))?;
        let _ = server.join();
        assert_eq!(result["status"], 200);
        assert!(!result.to_string().contains("fixture-session"));
        let body = result["body"].as_str().unwrap();
        assert!(body.contains("[REDACTED_SECRET]"));
        assert!(!body.contains("TEST-ISOLATED-BEARER-9999"));
        Ok(())
    }
}
