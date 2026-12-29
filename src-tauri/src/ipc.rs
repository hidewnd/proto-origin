use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::io::BufRead;
use std::path::Path;

#[cfg(unix)]
#[path = "ipc/unix.rs"]
mod transport;
#[cfg(windows)]
#[path = "ipc/windows.rs"]
mod transport;
#[cfg(windows)]
pub(crate) use transport::pipe_name;
pub use transport::{serve_with_peer, socket_path, IpcServer};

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

pub(crate) struct Client<'a> {
    path: &'a Path,
    #[cfg(windows)]
    stdio_owner: u32,
}

impl<'a> Client<'a> {
    pub(crate) fn new(path: &'a Path) -> Self {
        Self {
            path,
            #[cfg(windows)]
            stdio_owner: transport::stdio_owner(),
        }
    }

    pub(crate) fn request(&self, token: &str, tool: &str, args: &Value) -> Result<Value> {
        let request = json!({"token":token,"tool":tool,"args":args});
        #[cfg(windows)]
        let request = {
            let mut request = request;
            // 宿主身份来自桥接进程自己的标准流，工具参数不能覆盖。
            request["stdio_owner"] = json!(self.stdio_owner);
            request
        };
        transport::exchange(self.path, request)
    }
}

pub fn request(path: &Path, token: &str, tool: &str, args: &Value) -> Result<Value> {
    Client::new(path).request(token, tool, args)
}

fn encode_request(request: Value) -> Result<Vec<u8>> {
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
