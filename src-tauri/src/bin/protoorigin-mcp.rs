#[path = "../vault/import_spec.rs"]
mod import_spec;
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

fn tools_schema() -> Vec<Value> {
    let auth_code_prop = json!({
        "type": "string",
        "description": "ProtoOrigin 终端签发的临时授权码或授权令牌（例如 po_...）。用户在提示词中提供授权码时直接传入；省略时自动回退读取环境变量 PROTOORIGIN_MCP_TOKEN。"
    });
    let approval = json!({"type":"string","description":"异步申请获批后，原工具携带申请编号和原参数重新提交。不要重复提交已执行的申请。"});
    // 单项调用和任务步骤共用业务参数。身份、审批编号和目标仅出现在最外层。
    let mut steps = Vec::new();
    let mut action_schema = |tool: &str, required: &str, mut properties: Value| {
        let mut step = properties.clone();
        step["tool"] = json!({"type":"string","enum":[tool]});
        steps.push(json!({
            "type":"object", "properties":step,
            "required":[required,"tool"], "additionalProperties":false
        }));
        properties["auth_code"] = auth_code_prop.clone();
        properties["approval_id"] = approval.clone();
        properties["item_ref"] =
            json!({"type":"string","description":"已授权的目标条目 item_ref。"});
        if tool == "forward_ssh" {
            properties["key_item_ref"] = json!({"type":"string","description":"可选，显式指定已授权的 RSA 密钥条目 item_ref。"});
        }
        json!({
            "type":"object", "properties":properties,
            "required":["item_ref",required], "additionalProperties":false
        })
    };
    let read = action_schema(
        "read_fields",
        "field_ids",
        json!({
            "field_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "需要读取的字段名列表（来自 allowed_fields / field_ids）。"}
        }),
    );
    let ssh = action_schema(
        "forward_ssh",
        "command",
        json!({
            "command": {"type": "string", "description": "非交互式远端命令。需要 sudo 密码时使用单条直接命令，如 sudo id 或 sudo -u backup id。支持的 Linux 服务器上由客户端经二次确认后按需代填一次。sudo -n、管道、脚本、带 shell 展开的命令和其他提权工具不代填。不要在命令中携带密码、读取密码或在认证失败后自动重试。"},
            "timeout_secs": {"type": "integer", "minimum": 5, "maximum": 120, "description": "可选：命令超时时间（秒）。"}
        }),
    );
    let http = action_schema(
        "forward_http",
        "method",
        json!({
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
        }),
    );
    vec![
        json!({
            "name":"get_approval_status",
            "description":"查询 pending 的申请，不执行操作。pending 时按 retry_after 秒后查询，approved 后用原工具、原参数和 approval_id 重提一次。拒绝、失效或结果未知时不要自动重试。",
            "inputSchema":{"type":"object","properties":{"approval_id":approval},"required":["approval_id"],"additionalProperties":false}
        }),
        json!({
            "name":"run_task",
            "description":"同一明确目标的连续操作优先用此工具。一次提交目标和完整有序步骤，由桌面定位条目和登录密钥，一并确认非敏感字段读取、常规 SSH 操作和 HTTP 请求。常见容器、中间件、用户目录及 /opt 部署操作随清单确认。涉及提权、系统安全或无法判断执行内容的命令逐条复核，全部获准后才依次执行。检查测试机时可传 target=测试机，steps 依次为 {\"tool\":\"read_fields\",\"field_ids\":[\"host\"]}、{\"tool\":\"forward_ssh\",\"command\":\"uptime\"}、{\"tool\":\"forward_ssh\",\"command\":\"df -h\"}。返回 pending 时用最新 approval_id 查询 get_approval_status，获批后用该编号和原参数重提一次，可能再次 pending。results 与步骤同序，失败即停，failed_step 从 1 开始。拒绝、失效、失败或结果未知时切勿自动重试。",
            "inputSchema":{
                "type":"object",
                "properties":{
                    "auth_code":auth_code_prop,
                    "approval_id":approval,
                    "goal":{"type":"string","minLength":1,"maxLength":200,"description":"向审批人简要说明本次任务的具体目的，单行，不含凭证。"},
                    "item_ref":{"type":"string","minLength":1,"description":"已知的目标条目 ID，与 target 二选一。"},
                    "target":{"type":"string","minLength":1,"description":"可见条目名称、别名或服务器地址，须精确且唯一。与 item_ref 二选一。"},
                    "key_item_ref":{"type":"string","description":"可选，所有 SSH 步骤使用同一把 RSA 密钥。省略时使用服务器配置的登录凭据。"},
                    "steps":{"type":"array","minItems":1,"maxItems":16,"items":{"oneOf":steps},
                        "description":"按执行顺序列出步骤。仅可读取非敏感字段。每条 SSH 命令单列一步，使用独立会话。整份任务执行上限 120 秒。"}
                },
                "required":["goal","steps"],
                "additionalProperties":false
            }
        }),
        json!({
            "name": "list_authorized_items",
            "description": "目标名称、别名或服务器地址明确且需要连续操作时，优先直接调用 run_task，无需先列出条目或读取登录密钥。目标不明确时，按关键词、条目类型或分类检索可见元数据，requestable_fields 表示可申请字段。返回 pending 时用 get_approval_status 查询。获准读取分类时返回 category_id。已启用整理的受信任客户端仅在不带任何筛选条件的按需查询获准后，才会看到可见分类目录 categories（含空分类）。",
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
        }),
        json!({
            "name": "read_fields",
            "description": "读取指定条目的已授权字段（如 host、port、username、password、token）。配合 SSH 或 HTTP 操作时优先用 run_task，登录凭据由桌面端使用。直连模式下返回已授权凭证，安全转发模式下仅返回非敏感字段。未授权时可向桌面申请，pending 时查询 get_approval_status。",
            "inputSchema": read
        }),
        json!({
            "name": "forward_ssh",
            "description": "单条 SSH 命令。多条命令请优先用 run_task 分步骤提交，勿拼接成脚本。用服务器密码或 SSH 私钥执行非交互命令，返回脱敏的 stdout、stderr 和 exit_code。仅允许已核对主机密钥的服务器。只有基础查询可复用授权。常规操作确认一次，涉及提权、系统安全或无法判断执行内容的命令另行复核。返回 pending 时用最新的 approval_id 查询 get_approval_status，批准后携带该编号和原参数重提。SSH 获批后可能再次 pending 等待命令确认。拒绝或失效后不要自动重试。",
            "inputSchema": ssh
        }),
        json!({
            "name": "forward_http",
            "description": "同一目标的连续请求请优先用 run_task。单次请求可按需申请，pending 时查询 get_approval_status。由 ProtoOrigin 终端内部使用已授权条目的凭据注入认证并代发 HTTP/HTTPS 请求，返回脱敏后的状态码、响应头和响应体，敏感凭据全程隔离。",
            "inputSchema": http
        }),
        json!({
            "name": import_spec::TOOL,
            "description": format!("仅限受信任客户端在开启按需授权与文件导入且协议库已解锁时调用。只传桌面已授权目录下的本机绝对路径与非敏感元数据，严禁读取或传入文件内容、密码或授权码。未配置目录或任一路径越界时整批拒绝。每批须经桌面确认，仅新增不超过 {} KiB 的 UTF-8 文本并保留原件。按顺序返回 imported/item_ref、duplicate 或 skipped。pending 时查询 get_approval_status，获批后携原参数与 approval_id 重提一次。", import_spec::MAX_FILE_KIB),
            "inputSchema": {
                "type":"object", "required":["files"], "additionalProperties":false,
                "properties":{
                    "approval_id": approval,
                    "files":{"type":"array","minItems":1,"maxItems":import_spec::MAX_FILES,"items":{
                        "type":"object","required":["path","kind","name"],"additionalProperties":false,
                        "properties":{
                            "path":{"type":"string","minLength":1,"maxLength":import_spec::MAX_PATH_CHARS,"description":"已授权目录或其子目录内的文件绝对路径，不支持链接。Windows 支持本地盘符及 wsl$/wsl.localhost 发行版路径。"},
                            "kind":{"type":"string","enum":import_spec::KINDS,"description":"rsa 私钥、token、note、recovery、ssh_public_key 单个 OpenSSH 公钥（自动去除注释）或 certificate 纯 PEM 格式的 TLS 证书或证书链。公钥和证书写入非密文字段，禁止包含私钥。"},
                            "name":{"type":"string","minLength":1,"maxLength":import_spec::MAX_NAME_CHARS},
                            "category":{"type":["string","null"],"description":"已有分类 ID；省略或 null 表示未分类。"},
                            "purpose":{"type":"string","minLength":1,"maxLength":import_spec::MAX_PURPOSE_CHARS,"description":"非敏感用途说明，支持多行。后续编辑权限只能由用户在桌面逐条勾选。"}
                        }
                    }}
                }
            }
        }),
        json!({
            "name": "save_category",
            "description": "新建或重命名分类。仅在桌面端启用按需授权及「允许受信任客户端整理元数据」后可用，且仅限受信任客户端调用；不支持手动授权码或修改未分类。已存在的分类 ID 可从 list_authorized_items 获取。成功后仅返回 ok 和分类 id。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "可选：已有分类 ID（传入表示重命名，省略或留空表示新建）。不可为 uncategorized。"},
                    "name": {"type": "string", "minLength": 1, "maxLength": import_spec::MAX_NAME_CHARS, "description": format!("分类名称（去除首尾空白后非空，不超过 {} 个字符）。", import_spec::MAX_NAME_CHARS)}
                },
                "required": ["name"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "update_item_metadata",
            "description": "受信任客户端在开启按需授权与元数据整理后，可修改可用且未排除条目的标题、别名或分类；更新备注另需开启「备注整理」并经用户逐条标记。不可修改密文或使用手动授权码，成功仅返回 ok 和 item_ref。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_ref": {"type": "string", "description": "目标条目的 item_ref。"},
                    "name": {"type": "string", "minLength": 1, "description": "可选：新的条目标题（去除首尾空白后非空）。"},
                    "alias": {"type": ["string", "null"], "description": "可选：新的别名；传 null 或空字符串表示清空。"},
                    "category": {"type": ["string", "null"], "description": "可选：目标分类 ID；传 null 或空字符串表示移至未分类。"},
                    "notes": {"type": ["string", "null"], "minLength": 1, "maxLength": import_spec::MAX_PURPOSE_CHARS, "description": "仅限已明确标记的非敏感备注。传多行文本可整体替换，传 null 清空，省略则不修改。空白文本无效，严禁写入凭据正文。"}
                },
                "required": ["item_ref"],
                "additionalProperties": false
            }
        }),
    ]
}

fn run() -> anyhow::Result<()> {
    let root = paths::app_root()?;
    let path = ipc::socket_path(&root)?;
    // Windows 同步管道会串行处理句柄操作。先取得宿主身份，避免查询被下一行的阻塞读取卡住。
    let client = ipc::Client::new(&path);
    let tools = tools_schema();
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
                .take(ipc::MAX_FRAME as u64 + 1)
                .read_line(&mut line)
            {
                Ok(0) => return,
                Ok(n) if n <= ipc::MAX_FRAME && line.ends_with('\n') => {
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
    'messages: loop {
        let next = match deferred.pop_front() {
            Some(next) => next,
            None => {
                let Ok(line) = rx.recv() else { break };
                serde_json::from_str::<Value>(&line?)
            }
        };
        let message = match next {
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
        let Some(id) = message.get("id") else {
            continue;
        };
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
                    "instructions":"同一目标的多步操作请优先调用 run_task。已知条目名、别名或服务器地址时可直接传 target，由本机查找并使用凭据。每条 SSH 命令单列一步。常规操作随清单确认，sudo 等提权及系统安全操作另行复核。请勿把密码或私钥放进目标说明、命令或参数。",
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "protoorigin", "version": env!("CARGO_PKG_VERSION")}
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools":tools})),
            "tools/call" => {
                let params = message.get("params").unwrap_or(&Value::Null);
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                // 未提供授权码才使用环境变量。显式传入的空值或非字符串不能回退。
                let mut clean_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let token =
                    clean_args
                        .as_object_mut()
                        .and_then(|args| match args.remove("auth_code") {
                            None => Some(env_token.clone()),
                            Some(Value::String(code)) if !code.trim().is_empty() => Some(code),
                            _ => None,
                        });
                if !tools.iter().any(|tool| tool["name"] == name) {
                    Err((-32602, "Unknown tool"))
                } else if let Some(token) = token.as_deref().map(str::trim) {
                    let started = Instant::now();
                    let mut result = client.request(token, name, &clean_args);
                    // 每次只轮询当前编号。后续提权申请沿用首次调用的同步等待起点。
                    while let Ok(pending) = &result {
                        let (Some(seconds), Some(request)) = (
                            pending["sync_seconds"].as_u64(),
                            pending["approval_id"].as_str(),
                        ) else {
                            break;
                        };
                        let deadline = started + Duration::from_secs(seconds);
                        let poll_at = deadline.min(Instant::now() + Duration::from_millis(350));
                        // 排队消息只解析一次。通知和其他请求不能推迟当前轮询。
                        let cancelled = loop {
                            let left = poll_at.saturating_duration_since(Instant::now());
                            if left.is_zero() {
                                break false;
                            }
                            let line = match rx.recv_timeout(left) {
                                Ok(line) => line?,
                                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break true,
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break false,
                            };
                            let next = serde_json::from_str::<Value>(&line);
                            if let Ok(message) = &next {
                                if message["method"] == "notifications/cancelled" {
                                    let target = &message["params"]["requestId"];
                                    if target == id {
                                        break true;
                                    }
                                    deferred.retain(|entry| {
                                        !entry
                                            .as_ref()
                                            .is_ok_and(|queued| queued.get("id") == Some(target))
                                    });
                                    continue;
                                }
                                if message.get("id").is_none() {
                                    continue;
                                }
                            }
                            deferred.push_back(next);
                        };
                        let check = client.request(
                            "",
                            "get_approval_status",
                            &json!({"approval_id":request,"cancel":cancelled}),
                        );
                        if cancelled {
                            continue 'messages;
                        }
                        match check {
                            Err(error) => result = Err(error),
                            // 等待结束时即使刚刚批准，也交给宿主用最新编号显式领取。
                            Ok(mut status) if Instant::now() >= deadline => {
                                status["status"] = json!("pending");
                                result = Ok(status);
                                break;
                            }
                            Ok(status) if status["status"] == "approved" => {
                                clean_args["approval_id"] = json!(request);
                                result = client.request(token, name, &clean_args);
                            }
                            Ok(_) => continue,
                        }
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
                                "AUTH_INVALID" | "INACCESSIBLE" if name == import_spec::TOOL => {
                                    "Local file import requires a trusted client without a grant code. Check allowed import folders on the desktop, file access and existing grants. Do not retry automatically."
                                }
                                "INVALID_REQUEST" if name == import_spec::TOOL => {
                                    "Check the file list, absolute paths and metadata. Never send file contents."
                                }
                                "AUTH_INVALID" | "INACCESSIBLE" if name == "update_item_metadata" || name == "save_category" => {
                                    "Use a trusted client without a grant code. Check metadata organization, exclusions and per-item notes permission on the desktop."
                                }
                                "AUTH_INVALID" => {
                                    "Provide a valid temporary auth_code from ProtoOrigin (or set PROTOORIGIN_MCP_TOKEN)."
                                }
                                "AUTH_PAUSED" => "Resume the paused grant in ProtoOrigin.",
                                "AUTH_REVOKED" | "AUTH_EXPIRED" => {
                                    "Issue a new temporary auth_code in ProtoOrigin and pass it via auth_code."
                                }
                                "INACCESSIBLE" if name == "run_task" => {
                                    "Check the approved steps and visible fields. If the target is ambiguous, use list_authorized_items to identify a unique item_ref."
                                }
                                "INACCESSIBLE" => {
                                    "Request only an item and fields returned by list_authorized_items."
                                }
                                "SECRET_ISOLATED" if name == "run_task" => {
                                    "Tasks only return non-secret fields. Omit secret fields from read_fields. The desktop handles SSH login and HTTP authentication."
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
                                    "The selected item does not support the requested SSH or HTTP operation."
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
                } else {
                    Err((-32602, "Invalid tool arguments"))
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
