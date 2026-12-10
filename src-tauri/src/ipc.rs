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
pub use transport::{request, serve, socket_path, IpcServer};

const MAX_FRAME: usize = 8 * 1024 * 1024;

fn encode_request(token: &str, tool: &str, args: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&json!({"token":token,"tool":tool,"args":args}))?;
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
                | "AUTH_EXPIRED"
                | "INACCESSIBLE"
                | "UNKNOWN_TOOL"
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
