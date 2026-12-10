use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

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

pub struct SshJob {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub private_key: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
    pub command: String,
    pub timeout_secs: u64,
    pub root: PathBuf,
    pub askpass_bin: Option<PathBuf>,
    pub target_summary: String,
    pub secrets: Vec<Zeroizing<String>>,
}

pub struct HttpJob {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub body: Option<Zeroizing<String>>,
    pub timeout_secs: u64,
    pub target_summary: String,
    pub secrets: Vec<Zeroizing<String>>,
}

pub enum ForwardJob {
    Ssh(SshJob),
    Http(HttpJob),
}

impl ForwardJob {
    pub fn target_summary(&self) -> &str {
        match self {
            Self::Ssh(job) => &job.target_summary,
            Self::Http(job) => &job.target_summary,
        }
    }
}

/// 临时密文文件：独立 0700 目录与 0600 文件，Drop 时覆写清零并删除。
struct TempSecretFile {
    path: PathBuf,
}

impl TempSecretFile {
    fn create(root: &Path, prefix: &str, content: &[u8]) -> Result<Self> {
        let dir = root.join("tmp");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.recursive(true).create(&dir)?;
        let path = dir.join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(Self { path })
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
    if command.contains('\0') {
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
        if !target_host.eq_ignore_ascii_case(pinned_host) {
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
    if secrets.is_empty() || text.is_empty() {
        return text.to_owned();
    }
    let mut variants: Vec<String> = Vec::new();
    for secret in secrets {
        let raw = secret.as_str();
        if raw.len() >= 4 {
            variants.push(raw.to_owned());
            let trimmed = raw.trim();
            if trimmed.len() >= 4 && trimmed != raw {
                variants.push(trimmed.to_owned());
            }
            let b64 = B64.encode(raw.as_bytes());
            if b64.len() >= 6 {
                variants.push(b64);
            }
            let url_enc = percent_encode_simple(raw);
            if url_enc.len() >= 4 && url_enc != raw {
                variants.push(url_enc);
            }
        }
    }
    // 优先替换较长密文，防止短子串破坏长密文匹配。
    variants.sort_by(|a, b| b.len().cmp(&a.len()));
    variants.dedup();
    let mut output = text.to_owned();
    for needle in variants {
        if !needle.is_empty() && output.contains(&needle) {
            output = output.replace(&needle, "[REDACTED_SECRET]");
        }
    }
    output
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

pub fn execute(job: ForwardJob) -> Result<Value> {
    match job {
        ForwardJob::Ssh(ssh) => execute_ssh(ssh),
        ForwardJob::Http(http) => execute_http(http),
    }
}

fn execute_ssh(job: SshJob) -> Result<Value> {
    validate_ssh_token(&job.host, false)?;
    if let Some(user) = &job.username {
        validate_ssh_token(user, false)?;
    }
    validate_ssh_command(&job.command)?;

    let known_hosts = job.root.join("ssh_known_hosts");
    if let Some(parent) = known_hosts.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let mut key_file: Option<TempSecretFile> = None;
    let mut askpass_file: Option<TempSecretFile> = None;

    let mut cmd = Command::new("ssh");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    cmd.args([
        "-T",
        "-p",
        &job.port.to_string(),
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        &format!("UserKnownHostsFile={}", known_hosts.display()),
    ]);

    if let Some(private_key) = &job.private_key {
        let mut key_bytes = private_key.as_bytes().to_vec();
        if !key_bytes.ends_with(b"\n") {
            key_bytes.push(b'\n');
        }
        let temp_key = TempSecretFile::create(&job.root, "po-ssh-key", &key_bytes)?;
        cmd.args([
            "-i",
            temp_key
                .path
                .to_str()
                .ok_or_else(|| anyhow!("FORWARD_FAILED"))?,
            "-o",
            "IdentitiesOnly=yes",
        ]);
        key_file = Some(temp_key);
        if let Some(passphrase) = &job.passphrase {
            let askpass_bin = job
                .askpass_bin
                .as_ref()
                .ok_or_else(|| anyhow!("FORWARD_FAILED"))?;
            let temp_pass =
                TempSecretFile::create(&job.root, "po-askpass", passphrase.as_bytes())?;
            cmd.args(["-o", "BatchMode=no"]);
            cmd.env("SSH_ASKPASS", askpass_bin);
            cmd.env("SSH_ASKPASS_REQUIRE", "force");
            cmd.env("DISPLAY", "protoorigin:0");
            cmd.env("PROTOORIGIN_ASKPASS_FILE", &temp_pass.path);
            askpass_file = Some(temp_pass);
        } else {
            cmd.args(["-o", "BatchMode=yes"]);
        }
    } else if let Some(password) = &job.password {
        let askpass_bin = job
            .askpass_bin
            .as_ref()
            .ok_or_else(|| anyhow!("FORWARD_FAILED"))?;
        let temp_pass = TempSecretFile::create(&job.root, "po-askpass", password.as_bytes())?;
        cmd.args([
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PreferredAuthentications=password,keyboard-interactive",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "BatchMode=no",
        ]);
        cmd.env("SSH_ASKPASS", askpass_bin);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("DISPLAY", "protoorigin:0");
        cmd.env("PROTOORIGIN_ASKPASS_FILE", &temp_pass.path);
        askpass_file = Some(temp_pass);
    } else {
        bail!("INVALID_REQUEST");
    }

    let destination = match &job.username {
        Some(user) => format!("{user}@{}", job.host),
        None => job.host.clone(),
    };
    cmd.arg("--").arg(&destination).arg(&job.command);

    let mut child = cmd.spawn().map_err(|_| anyhow!("FORWARD_FAILED"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // 独立线程读取 stdout/stderr，避免大输出撑满管道缓冲区导致子进程死锁。
    let stdout_handle = thread::spawn(move || read_capped(stdout_pipe.take(), MAX_SSH_OUTPUT_BYTES));
    let stderr_handle = thread::spawn(move || read_capped(stderr_pipe.take(), MAX_SSH_OUTPUT_BYTES));

    let deadline = Instant::now() + Duration::from_secs(job.timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(askpass_file);
                    drop(key_file);
                    bail!("FORWARD_TIMEOUT");
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(askpass_file);
                drop(key_file);
                bail!("FORWARD_FAILED");
            }
        }
    };

    drop(askpass_file);
    drop(key_file);

    let (stdout_raw, out_trunc) = stdout_handle.join().unwrap_or_else(|_| (String::new(), false));
    let (stderr_raw, err_trunc) = stderr_handle.join().unwrap_or_else(|_| (String::new(), false));

    let stdout = redact_secrets(&stdout_raw, &job.secrets);
    let stderr = redact_secrets(&stderr_raw, &job.secrets);

    Ok(json!({
        "forwarded": true,
        "protocol": "ssh",
        "target": job.target_summary,
        "exit_code": status.code().unwrap_or(-1),
        "stdout": stdout,
        "stderr": stderr,
        "truncated": out_trunc || err_trunc,
    }))
}

fn read_capped(pipe: Option<impl Read>, max_bytes: usize) -> (String, bool) {
    let Some(mut pipe) = pipe else {
        return (String::new(), false);
    };
    let mut buf = Vec::new();
    let _ = pipe.by_ref().take((max_bytes + 1) as u64).read_to_end(&mut buf);
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    // 排干剩余输出，防止子进程在退出前因 SIGPIPE 异常。
    if truncated {
        let mut sink = [0u8; 4096];
        while pipe.read(&mut sink).unwrap_or(0) > 0 {}
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}

fn execute_http(job: HttpJob) -> Result<Value> {
    let method = reqwest::Method::from_bytes(job.method.as_bytes())
        .map_err(|_| anyhow!("INVALID_REQUEST"))?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(job.timeout_secs))
        // 禁止自动跟随重定向，防止携带 Authorization 等敏感头跳转到第三方域名。
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| anyhow!("FORWARD_FAILED"))?;

    let mut headers = HeaderMap::new();
    for (name, value) in &job.headers {
        let header_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        let header_val =
            HeaderValue::from_str(value).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        headers.append(header_name, header_val);
    }

    let mut req = client.request(method, &job.url).headers(headers);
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

    let status = resp.status().as_u16();
    let mut resp_headers = serde_json::Map::new();
    for (name, value) in resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        // 响应中的 Set-Cookie 或回显凭据头一律脱敏处理。
        let raw_val = value.to_str().unwrap_or("");
        let safe_val = redact_secrets(raw_val, &job.secrets);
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

    Ok(json!({
        "forwarded": true,
        "protocol": "http",
        "target": job.target_summary,
        "status": status,
        "headers": resp_headers,
        "body": body,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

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
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let secret = Zeroizing::new("TEST-ISOLATED-BEARER-9999".to_owned());
        let result = execute(ForwardJob::Http(HttpJob {
            method: "GET".into(),
            url: format!("http://{addr}/check"),
            headers: vec![(
                "Authorization".into(),
                Zeroizing::new(format!("Bearer {}", secret.as_str())),
            )],
            body: None,
            timeout_secs: 5,
            target_summary: format!("GET http://{addr}/check"),
            secrets: vec![secret],
        }))?;
        let _ = server.join();
        assert_eq!(result["status"], 200);
        let body = result["body"].as_str().unwrap();
        assert!(body.contains("[REDACTED_SECRET]"));
        assert!(!body.contains("TEST-ISOLATED-BEARER-9999"));
        Ok(())
    }
}
