#[allow(dead_code, unused_imports)]
#[path = "../ipc.rs"]
mod ipc;
#[path = "../paths.rs"]
mod paths;

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn main() {
    // 作为 OpenSSH SSH_ASKPASS 内部助手调用时，从 0600 临时文件读出密码/口令并立即退出，不落命令行参数。
    if let Some(path) = std::env::var_os("PROTOORIGIN_ASKPASS_FILE") {
        if let Ok(secret) = std::fs::read_to_string(&path) {
            let mut out = io::stdout().lock();
            let _ = out.write_all(secret.as_bytes());
            if !secret.ends_with('\n') {
                let _ = out.write_all(b"\n");
            }
            let _ = out.flush();
            std::process::exit(0);
        }
        std::process::exit(1);
    }
    if run().is_err() {
        eprintln!("ProtoOrigin MCP bridge stopped: transport failure");
        std::process::exit(1);
    }
}

fn tools_schema() -> Value {
    let auth_code_prop = json!({
        "type": "string",
        "description": "ProtoOrigin 终端签发的临时授权码或授权令牌（例如 po_...）。用户在提示词中提供授权码时直接传入；省略时自动回退读取环境变量 PROTOORIGIN_MCP_TOKEN。"
    });
    json!({"tools": [
        {
            "name": "list_authorized_items",
            "description": "按关键词、条目类型（如 server/token/login/database/rsa）或分类检索当前授权码可访问的条目元数据、允许字段及当前运行模式（direct 直连模式或 forward 安全转发模式）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "query": {"type": "string", "description": "可选检索关键词，仅在已授权的非敏感字段中匹配。"},
                    "item_type": {"type": "string", "description": "可选条目类型筛选，如 server、token、login、database、rsa、app、custom。"},
                    "category": {"type": "string", "description": "可选分类名称或分类 ID 筛选。"}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "read_fields",
            "description": "读取指定条目的已授权字段（支持规范字段名如 host/port/username/password/token）。直连模式下返回已授权凭证；安全转发模式下仅返回非敏感字段，密文字段将被隔离，需改用 forward_ssh 或 forward_http。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "item_ref": {"type": "string", "description": "list_authorized_items 返回的 item_ref。"},
                    "field_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "需要读取的字段名列表（来自 allowed_fields / field_ids）。"}
                },
                "required": ["item_ref", "field_ids"],
                "additionalProperties": false
            }
        },
        {
            "name": "forward_ssh",
            "description": "【安全转发模式】由 ProtoOrigin 终端内部解密已授权服务器凭据（密码或关联 SSH 私钥）并执行 SSH 远程命令，将脱敏后的 stdout/stderr/exit_code 返回给 AI，敏感凭据全程不离开终端。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "item_ref": {"type": "string", "description": "已授权的 server 条目 item_ref。"},
                    "command": {"type": "string", "description": "要在远端服务器执行的非交互式命令。"},
                    "key_item_ref": {"type": "string", "description": "可选：显式指定已授权的 rsa 密钥条目 item_ref。"},
                    "timeout_secs": {"type": "integer", "minimum": 5, "maximum": 120, "description": "可选：命令超时时间（秒）。"}
                },
                "required": ["item_ref", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "forward_http",
            "description": "【安全转发模式】由 ProtoOrigin 终端内部使用已授权条目的凭据（Token/账号密码/Client Secret）注入认证并代发 HTTP/HTTPS 请求，返回脱敏后的状态码、响应头和响应体，敏感凭据全程隔离。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "item_ref": {"type": "string", "description": "已授权的条目 item_ref（如 token/login/app/server）。"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], "description": "HTTP 请求方法。"},
                    "url": {"type": "string", "description": "完整 http(s):// URL 或相对路径（如 /v1/status，将自动拼接条目配置的基准地址并校验同域绑定）。"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "可选请求头；值支持 {{field:key}} 或 {{secret:key}} 占位符由终端内部替换。"},
                    "body": {"description": "可选请求体（字符串或 JSON 对象）；字符串中支持 {{field:key}} / {{secret:key}} 占位符。"},
                    "auth_injection": {
                        "type": "object",
                        "description": "可选认证注入方式：auto（默认按类型自动注入）、bearer、basic、header、query、template_only、none。",
                        "properties": {
                            "mode": {"type": "string", "enum": ["auto", "bearer", "basic", "header", "query", "template_only", "none"]},
                            "field": {"type": "string"},
                            "username_field": {"type": "string"},
                            "password_field": {"type": "string"},
                            "header_name": {"type": "string"},
                            "prefix": {"type": "string"},
                            "param_name": {"type": "string"}
                        },
                        "additionalProperties": false
                    },
                    "timeout_secs": {"type": "integer", "minimum": 5, "maximum": 120, "description": "可选：请求超时时间（秒）。"}
                },
                "required": ["item_ref", "method"],
                "additionalProperties": false
            }
        }
    ]})
}

fn run() -> anyhow::Result<()> {
    let root = paths::app_root()?;
    let path = ipc::socket_path(&root)?;
    let env_token = std::env::var("PROTOORIGIN_MCP_TOKEN").unwrap_or_default();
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
                let requested = message
                    .pointer("/params/protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let version = match requested {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => requested,
                    _ => "2025-11-25",
                };
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "protoorigin", "version": env!("CARGO_PKG_VERSION")}
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(tools_schema()),
            "tools/call" => {
                let params = message.get("params").unwrap_or(&Value::Null);
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                if !["list_authorized_items", "read_fields", "forward_ssh", "forward_http"]
                    .contains(&name)
                {
                    Err((-32602, "Unknown tool"))
                } else {
                    // 优先使用每次工具调用传入的临时授权码 auth_code，缺省回退环境变量 PROTOORIGIN_MCP_TOKEN。
                    let mut clean_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let call_token = clean_args
                        .as_object_mut()
                        .and_then(|map| map.remove("auth_code"))
                        .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
                        .filter(|s| !s.is_empty());
                    let token = call_token.as_deref().unwrap_or(env_token.trim());
                    // 缺码也交给核心，确保与未知码一样记录失败类别，不在桥接提前绕过审计。
                    let result = ipc::request(&path, token, name, &clean_args);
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
                                | "DESKTOP_NOT_RUNNING"
                                | "SECRET_ISOLATED"
                                | "FORWARD_DISABLED"
                                | "PROTOCOL_DISABLED"
                                | "UNSUPPORTED_PROTOCOL"
                                | "HOST_NOT_ALLOWED"
                                | "HOST_NOT_PINNED"
                                | "INVALID_REQUEST"
                                | "FORWARD_TIMEOUT"
                                | "FORWARD_FAILED" => message.as_str(),
                                _ => "REQUEST_FAILED",
                            };
                            let action = match code {
                                "DESKTOP_NOT_RUNNING" if cfg!(windows) => {
                                    "Open ProtoOrigin on this PC."
                                }
                                "DESKTOP_NOT_RUNNING" => "Open ProtoOrigin on this Mac.",
                                "VAULT_LOCKED" => "Unlock the issuing vault in the desktop app.",
                                "AUTH_INVALID" => {
                                    "Provide a valid temporary auth_code from ProtoOrigin (or set PROTOORIGIN_MCP_TOKEN)."
                                }
                                "AUTH_REVOKED" | "AUTH_EXPIRED" => {
                                    "Issue a new temporary auth_code in ProtoOrigin and pass it via auth_code."
                                }
                                "INACCESSIBLE" => {
                                    "Request only an item and fields returned by list_authorized_items."
                                }
                                "SECRET_ISOLATED" => {
                                    "Secure forwarding mode is active and isolates secret fields. Do not read secret fields directly; use forward_ssh or forward_http instead."
                                }
                                "FORWARD_DISABLED" => {
                                    "Enable Secure Forwarding mode in ProtoOrigin (or issue a forward-mode auth_code) to use forward_ssh / forward_http."
                                }
                                "PROTOCOL_DISABLED" => {
                                    "This forwarding protocol (SSH or HTTP) is disabled in ProtoOrigin terminal settings."
                                }
                                "UNSUPPORTED_PROTOCOL" => {
                                    "The selected server item is not configured for SSH."
                                }
                                "HOST_NOT_ALLOWED" => {
                                    "The target URL host does not match the item's pinned host/URL."
                                }
                                "HOST_NOT_PINNED" => {
                                    "The item has no pinned URL/host and unpinned forwarding is disabled in ProtoOrigin."
                                }
                                "INVALID_REQUEST" => {
                                    "Check the tool parameters and required fields on the authorized item."
                                }
                                "FORWARD_TIMEOUT" => {
                                    "The forwarded SSH or HTTP operation timed out."
                                }
                                "FORWARD_FAILED" => {
                                    "The forwarded SSH or HTTP operation failed to execute."
                                }
                                _ => "Retry the request or check the desktop app.",
                            };
                            (json!({"error": code, "message": action}), true)
                        }
                    };
                    Ok(json!({
                        "content": [{"type": "text", "text": body.to_string()}],
                        "isError": failed
                    }))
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
