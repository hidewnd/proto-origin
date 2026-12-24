#[allow(dead_code, unused_imports)]
#[path = "../ipc.rs"]
mod ipc;
#[path = "../paths.rs"]
mod paths;

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::time::{Duration, Instant};

fn main() {
    // 登录助手走独立的一次性 IPC，不读取密码文件，也不能回答主机信任询问。
    if let Some(path) = std::env::var_os("PROTOORIGIN_ASKPASS_SOCKET") {
        if std::env::var_os("SSH_ASKPASS_PROMPT").is_some() {
            std::process::exit(1);
        }
        if let Ok(token) = std::env::var("PROTOORIGIN_ASKPASS_TOKEN") {
            if let Ok(Value::String(secret)) =
                ipc::request(std::path::Path::new(&path), &token, "ssh_login", &json!({}))
            {
                let secret = zeroize::Zeroizing::new(secret);
                let mut out = io::stdout().lock();
                if writeln!(out, "{}", secret.as_str())
                    .and_then(|_| out.flush())
                    .is_ok()
                {
                    return;
                }
            }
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
    let approval = json!({"type":"string","description":"异步申请获批后，原工具携带申请编号和原参数重新提交。不要重复提交已执行的申请。"});
    json!({"tools": [
        {
            "name":"get_approval_status",
            "description":"查询 pending 的申请，不执行操作。pending 时按 retry_after 秒后查询，approved 后用原工具、原参数和 approval_id 重提一次。拒绝、失效或结果未知时不要自动重试。",
            "inputSchema":{"type":"object","properties":{"approval_id":approval},"required":["approval_id"],"additionalProperties":false}
        },
        {
            "name": "list_authorized_items",
            "description": "按关键词、条目类型或分类检索授权范围内的元数据。未提供授权码时可按桌面策略申请访问，requestable_fields 表示可申请字段。返回 pending 时用 get_approval_status 查询。获准读取分类时返回 category_id。已启用整理的受信任客户端仅在不带任何筛选条件的按需查询获准后，才会看到可见分类目录 categories（含空分类）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "approval_id": approval,
                    "scope": {"type":"string","enum":["on_demand"],"description":"仅在用户需要扩大有效授权码的查询范围时指定 on_demand，每次均需弹窗批准。"},
                    "query": {"type": "string", "description": "可选检索关键词，仅在已授权的非敏感字段中匹配。"},
                    "item_type": {"type": "string", "description": "可选条目类型筛选，如 server、token、login、database、rsa、app、custom。"},
                    "category": {"type": "string", "description": "按可见分类名称或 ID 筛选。手动授权码未授权分类字段时，只能按授权范围中明确列出的分类 ID 筛选。"}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "read_fields",
            "description": "未授权时可向桌面申请，pending 时查询 get_approval_status。读取指定条目的已授权字段（支持规范字段名如 host/port/username/password/token）。直连模式下返回已授权凭证；安全转发模式下仅返回非敏感字段，密文字段将被隔离，需改用 forward_ssh 或 forward_http。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "approval_id": approval,
                    "item_ref": {"type": "string", "description": "list_authorized_items 返回的 item_ref。"},
                    "field_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "需要读取的字段名列表（来自 allowed_fields / field_ids）。"}
                },
                "required": ["item_ref", "field_ids"],
                "additionalProperties": false
            }
        },
        {
            "name": "forward_ssh",
            "description": "用已授权服务器的密码或 SSH 私钥执行非交互命令，返回脱敏的 stdout、stderr 和 exit_code。仅允许已核对主机密钥的服务器。提权命令、脚本及非基础查询每次都需单独确认。返回 pending 时用最新的 approval_id 查询 get_approval_status，批准后携带该编号和原参数重提。SSH 获批后可能再次 pending 等待命令确认。拒绝或失效后不要自动重试。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "approval_id": approval,
                    "item_ref": {"type": "string", "description": "已授权的 server 条目 item_ref。"},
                    "command": {"type": "string", "description": "非交互式远端命令。需要 sudo 密码时使用单条直接命令，如 sudo id 或 sudo -u backup id。支持的 Linux 服务器上由客户端经二次确认后按需代填一次。sudo -n、管道、脚本、带 shell 展开的命令和其他提权工具不代填。不要在命令中携带密码、读取密码或在认证失败后自动重试。"},
                    "key_item_ref": {"type": "string", "description": "可选：显式指定已授权的 rsa 密钥条目 item_ref。"},
                    "timeout_secs": {"type": "integer", "minimum": 5, "maximum": 120, "description": "可选：命令超时时间（秒）。"}
                },
                "required": ["item_ref", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "forward_http",
            "description": "支持按需申请，pending 时查询 get_approval_status。由 ProtoOrigin 终端内部使用已授权条目的凭据（Token/账号密码/Client Secret）注入认证并代发 HTTP/HTTPS 请求，返回脱敏后的状态码、响应头和响应体，敏感凭据全程隔离。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auth_code": auth_code_prop,
                    "approval_id": approval,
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
        },
        {
            "name": "save_category",
            "description": "新建或重命名分类。仅在桌面端启用按需授权及「允许受信任客户端整理元数据」后可用，且仅限受信任客户端调用；不支持手动授权码或修改未分类。已存在的分类 ID 可从 list_authorized_items 获取。成功后仅返回 ok 和分类 id。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "可选：已有分类 ID（传入表示重命名，省略或留空表示新建）。不可为 uncategorized。"},
                    "name": {"type": "string", "minLength": 1, "maxLength": 100, "description": "分类名称（去除首尾空白后非空，不超过 100 个字符）。"}
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "update_item_metadata",
            "description": "修改未排除且未移入回收站条目的标题、别名或所属分类，不涉及删除或修改密文字段与备注。仅在桌面端启用按需授权及「允许受信任客户端整理元数据」后可用，且仅限受信任客户端调用；不支持手动授权码。成功后仅返回 ok 和条目 item_ref。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_ref": {"type": "string", "description": "目标条目的 item_ref。"},
                    "name": {"type": "string", "minLength": 1, "description": "可选：新的条目标题（去除首尾空白后非空）。"},
                    "alias": {"type": ["string", "null"], "description": "可选：新的别名；传 null 或空字符串表示清空。"},
                    "category": {"type": ["string", "null"], "description": "可选：目标分类 ID；传 null 或空字符串表示移至未分类。"}
                },
                "required": ["item_ref"],
                "additionalProperties": false
            }
        }
    ]})
}

fn run() -> anyhow::Result<()> {
    let root = paths::app_root()?;
    let path = ipc::socket_path(&root)?;
    let env_token = std::env::var("PROTOORIGIN_MCP_TOKEN").unwrap_or_default();
    // 同步等待期间也要读取取消通知。其余调用保序，所有协议输出只由主线程写入。
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut reader = io::stdin().lock();
        loop {
            let mut line = String::new();
            use std::io::Read;
            match reader
                .by_ref()
                .take(8 * 1024 * 1024 + 1)
                .read_line(&mut line)
            {
                Ok(0) => return,
                Ok(n) if n <= 8 * 1024 * 1024 && line.ends_with('\n') => {
                    if tx.send(Ok(line)).is_err() {
                        return;
                    }
                }
                _ => {
                    let _ = tx.send(Err(anyhow::anyhow!("INVALID_FRAME")));
                    return;
                }
            }
        }
    });
    let mut output = io::stdout().lock();
    let mut deferred = std::collections::VecDeque::new();
    'messages: while let Some(line) = deferred.pop_front().or_else(|| rx.recv().ok()) {
        let line = line?;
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
                if ![
                    "list_authorized_items",
                    "read_fields",
                    "forward_ssh",
                    "forward_http",
                    "get_approval_status",
                    "save_category",
                    "update_item_metadata",
                ]
                .contains(&name)
                {
                    Err((-32602, "Unknown tool"))
                } else {
                    if params.get("arguments").is_some_and(|a| {
                        !a.is_object()
                            || a.get("auth_code")
                                .is_some_and(|c| c.as_str().is_none_or(|s| s.trim().is_empty()))
                    }) {
                        writeln!(
                            output,
                            "{}",
                            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid tool arguments"}})
                        )?;
                        output.flush()?;
                        continue;
                    }
                    // 优先使用每次工具调用传入的临时授权码 auth_code，缺省回退环境变量 PROTOORIGIN_MCP_TOKEN。
                    let mut clean_args = params
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let call_token = clean_args
                        .as_object_mut()
                        .and_then(|map| map.remove("auth_code"))
                        .and_then(|v| v.as_str().map(str::trim).map(str::to_owned));
                    let token = call_token.as_deref().unwrap_or(env_token.trim());
                    // 桌面核心统一判断是否走手动码或按需申请。等待期间不占用 IPC 管道。
                    let started = Instant::now();
                    let mut result = ipc::request(&path, token, name, &clean_args);
                    // 首次 SSH 授权后可能接着要求提权确认。两次等待共用原截止时间。
                    'approval: while let Ok(pending) = &result {
                        if let (Some(seconds), Some(request)) = (
                            pending["sync_seconds"].as_u64(),
                            pending["approval_id"].as_str(),
                        ) {
                            let request = request.to_string();
                            let deadline = started + Duration::from_secs(seconds);
                            loop {
                                // 用固定轮询时刻处理通知，避免后续消息不断重置等待时间。
                                let poll_at =
                                    deadline.min(Instant::now() + Duration::from_millis(350));
                                let cancelled = loop {
                                    let left = poll_at.saturating_duration_since(Instant::now());
                                    if left.is_zero() {
                                        break false;
                                    }
                                    match rx.recv_timeout(left) {
                                        Ok(Ok(line)) => {
                                            let next = serde_json::from_str::<Value>(&line);
                                            if let Ok(next) = &next {
                                                if next["method"] == "notifications/cancelled" {
                                                    let target = &next["params"]["requestId"];
                                                    if target == &id {
                                                        break true;
                                                    }
                                                    deferred.retain(|entry| {
                                                        !entry.as_ref().is_ok_and(|queued| {
                                                            serde_json::from_str::<Value>(queued)
                                                                .is_ok_and(|v| {
                                                                    v.get("id") == Some(target)
                                                                })
                                                        })
                                                    });
                                                    continue;
                                                }
                                                if next.get("id").is_none() {
                                                    continue;
                                                }
                                            }
                                            deferred.push_back(Ok(line));
                                        }
                                        Ok(Err(e)) => return Err(e),
                                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                            break true
                                        }
                                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                            break false
                                        }
                                    }
                                };
                                let check = ipc::request(
                                    &path,
                                    "",
                                    "get_approval_status",
                                    &json!({"approval_id":request,"cancel":cancelled}),
                                );
                                if cancelled {
                                    continue 'messages;
                                }
                                if check.is_err() {
                                    result = check;
                                    break;
                                }
                                // 同步窗口一旦结束，即使最后一次查询恰好收到批准，也留给宿主显式重提。
                                if Instant::now() >= deadline {
                                    result = check.map(|mut value| {
                                        value["status"] = json!("pending");
                                        value["retry_after"] = json!(3);
                                        value
                                    });
                                    break;
                                }
                                if check.as_ref().is_ok_and(|v| v["status"] == "approved") {
                                    clean_args["approval_id"] = json!(request);
                                    result = ipc::request(&path, token, name, &clean_args);
                                    continue 'approval;
                                }
                            }
                        }
                        break;
                    }
                    let (body, failed) = match result {
                        Ok(value) => {
                            let failed = value.get("error").is_some();
                            (value, failed)
                        }
                        Err(error) => {
                            let message = error.to_string();
                            let code = match message.as_str() {
                                "APPROVAL_DENIED"
                                | "APPROVAL_USED"
                                | "APPROVAL_EXPIRED"
                                | "APPROVAL_CANCELLED"
                                | "APPROVAL_COOLDOWN"
                                | "AUTH_INVALID"
                                | "AUTH_EXPIRED"
                                | "AUTH_REVOKED"
                                | "AUTH_PAUSED"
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
                                "APPROVAL_DENIED" | "APPROVAL_COOLDOWN" => "User declined. Do not retry automatically.",
                                "APPROVAL_USED" | "APPROVAL_EXPIRED" | "APPROVAL_CANCELLED" => "Approval ended. Do not replay the operation.",
                                "AUTH_INVALID" => {
                                    "Provide a valid temporary auth_code from ProtoOrigin (or set PROTOORIGIN_MCP_TOKEN)."
                                }
                                "AUTH_PAUSED" => "Resume the paused grant in ProtoOrigin.",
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
                                    "Remote outcome unknown. Do not replay automatically."
                                }
                                "FORWARD_FAILED" => {
                                    "The forwarded SSH or HTTP operation failed to execute."
                                }
                                _ => "Check the desktop app. Do not automatically replay the operation.",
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
