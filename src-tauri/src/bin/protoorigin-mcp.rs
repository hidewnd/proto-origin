#[allow(dead_code)]
#[path = "../ipc.rs"]
mod ipc;

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn main() {
    if run().is_err() {
        eprintln!("ProtoOrigin MCP bridge stopped: transport failure");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let root = match std::env::var_os("PROTOORIGIN_HOME") {
        Some(path) => PathBuf::from(path),
        None => {
            PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("HOME_MISSING"))?)
                .join("Library/Application Support/com.protoorigin.desktop")
        }
    };
    let path = ipc::socket_path(&root)?;
    let token = std::env::var("PROTOORIGIN_MCP_TOKEN").unwrap_or_default();
    let input = io::stdin();
    let mut reader = input.lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = String::new();
        use std::io::Read;
        let count = reader
            .by_ref()
            .take(8 * 1024 * 1024 + 1)
            .read_line(&mut line)?;
        if count == 0 {
            break;
        }
        if count > 8 * 1024 * 1024 || !line.ends_with('\n') {
            anyhow::bail!("FRAME_TOO_LARGE");
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => {
                writeln!(
                    output,
                    "{}",
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
                )?;
                output.flush()?;
                continue;
            }
        };
        let id = message.get("id").cloned();
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();
        let result = match message.get("method").and_then(Value::as_str).unwrap_or("") {
            "initialize" => {
                // 本桥接只提供各版本共有的只读 tools；旧宿主请求已支持版本时原样协商。
                let requested = message
                    .pointer("/params/protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let version = match requested {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => requested,
                    _ => "2025-11-25",
                };
                Ok(
                    json!({"protocolVersion":version,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"protoorigin","version":env!("CARGO_PKG_VERSION")}}),
                )
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools":[
                {"name":"list_authorized_items","description":"列出当前授权可读条目及字段，不自动公开名称。","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
                {"name":"read_fields","description":"读取一个条目的已授权字段，混合越权请求整体拒绝。","inputSchema":{"type":"object","properties":{"item_ref":{"type":"string"},"field_ids":{"type":"array","items":{"type":"string"},"minItems":1}},"required":["item_ref","field_ids"],"additionalProperties":false}}
            ]})),
            "tools/call" => {
                let params = message.get("params").unwrap_or(&Value::Null);
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                if !["list_authorized_items", "read_fields"].contains(&name) {
                    Err((-32602, "Unknown tool"))
                } else {
                    // 缺码也交给核心，确保与未知码一样记录失败类别，不在桥接提前绕过审计。
                    let result = ipc::request(
                        &path,
                        &token,
                        name,
                        params.get("arguments").unwrap_or(&json!({})),
                    );
                    let (body, failed) = match result {
                        Ok(value) => (value, false),
                        Err(error) => {
                            let message = error.to_string();
                            let code = match message.as_str() {
                                "AUTH_INVALID"
                                | "AUTH_EXPIRED"
                                | "AUTH_REVOKED"
                                | "VAULT_LOCKED"
                                | "INACCESSIBLE"
                                | "DESKTOP_NOT_RUNNING" => message.as_str(),
                                _ => "REQUEST_FAILED",
                            };
                            let action = match code {
                                "DESKTOP_NOT_RUNNING" => "Open ProtoOrigin on this Mac.",
                                "VAULT_LOCKED" => "Unlock the issuing vault in the desktop app.",
                                "AUTH_INVALID" => "Check the host credential for this vault and device.",
                                "AUTH_REVOKED" | "AUTH_EXPIRED" => "Create a new field grant in the desktop app and update the host credential.",
                                "INACCESSIBLE" => "Request only an item and fields returned by list_authorized_items.",
                                _ => "Retry the request or check the desktop app."
                            };
                            (json!({"error":code,"message":action}), true)
                        }
                    };
                    Ok(
                        json!({"content":[{"type":"text","text":body.to_string()}],"isError":failed}),
                    )
                }
            }
            _ => Err((-32601, "Method not found")),
        };
        let response = match result {
            Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
            Err((code, message)) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
            }
        };
        writeln!(output, "{response}")?;
        output.flush()?;
    }
    Ok(())
}
