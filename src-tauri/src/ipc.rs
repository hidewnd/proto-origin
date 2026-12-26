use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::io::BufRead;

#[cfg(unix)]
#[path = "ipc/unix.rs"]
mod transport;
#[cfg(windows)]
#[path = "ipc/windows.rs"]
mod transport;
pub use transport::{request, serve_with_peer, socket_path, IpcServer};

#[derive(Clone, Copy)]
pub struct LocalPeer {
    pub pid: u32,
    #[cfg(windows)]
    pub stdio_owner: u32,
}

pub fn serve(
    path: std::path::PathBuf,
    callback: impl Fn(&str, &str, &Value) -> Result<Value> + Send + Sync + 'static,
) -> Result<IpcServer> {
    serve_with_peer(path, move |_, token, tool, args| {
        callback(token, tool, args)
    })
}

pub(crate) const MAX_FRAME: usize = 8 * 1024 * 1024;

fn encode_request(token: &str, tool: &str, args: &Value) -> Result<Vec<u8>> {
    let request = json!({"token":token,"tool":tool,"args":args});
    #[cfg(windows)]
    let request = {
        let mut request = request;
        // 此字段由桥接程序从自己的标准流取得，工具参数不能覆盖。
        request["stdio_owner"] = json!(transport::stdio_owner());
        request
    };
    let mut bytes = serde_json::to_vec(&request)?;
    if bytes.len() >= MAX_FRAME {
        bail!("REQUEST_TOO_LARGE");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn response(
    request: Result<Value>,
    callback: &impl Fn(&str, &str, &Value) -> Result<Value>,
) -> Value {
    let result = request.and_then(|request| {
        let token = request["token"].as_str().context("AUTH_INVALID")?;
        let tool = request["tool"].as_str().context("UNKNOWN_TOOL")?;
        callback(token, tool, &request["args"])
    });
    match result {
        Ok(value) => json!({"ok":value}),
        Err(error) => {
            // 两端传输使用同一错误白名单，避免将数据库错误或路径交给宿主。
            let message = error.to_string();
            let code = match message.as_str() {
                "LOCKED" | "VAULT_LOCKED" => "VAULT_LOCKED",
                "AUTH_INVALID"
                | "AUTH_REVOKED"
                | "AUTH_PAUSED"
                | "AUTH_EXPIRED"
                | "INACCESSIBLE"
                | "UNKNOWN_TOOL"
                | "APPROVAL_DENIED"
                | "APPROVAL_EXPIRED"
                | "APPROVAL_USED"
                | "APPROVAL_CANCELLED"
                | "APPROVAL_COOLDOWN"
                | "SECRET_ISOLATED"
                | "FORWARD_DISABLED"
                | "PROTOCOL_DISABLED"
                | "UNSUPPORTED_PROTOCOL"
                | "HOST_NOT_ALLOWED"
                | "HOST_NOT_PINNED"
                | "INVALID_REQUEST"
                | "FORWARD_TIMEOUT"
                | "FORWARD_FAILED" => &message,
                _ => "REQUEST_FAILED",
            };
            json!({"error":code})
        }
    }
}

fn decode_response(value: Value) -> Result<Value> {
    if let Some(error) = value["error"].as_str() {
        bail!("{error}");
    }
    Ok(value.get("ok").context("INVALID_RESPONSE")?.clone())
}
