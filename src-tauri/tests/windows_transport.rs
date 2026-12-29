//! 使用独立数据目录和合成授权，验证 Windows stdio 子进程与命名管道。
#![cfg(windows)]
use anyhow::{bail, Result};
use protoorigin::ipc;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

#[test]
fn bridge_observes_revocation_and_releases_pipe_on_exit() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = ipc::socket_path(root.path())?;
    let bridge = std::env::var_os("PROTOORIGIN_PACKAGED_BRIDGE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_protoorigin-mcp").into());
    let mut child = Command::new(bridge)
        .env("PROTOORIGIN_HOME", root.path())
        .env("PROTOORIGIN_MCP_TOKEN", "isolated-transport-fixture")
        .env_remove("PROTOORIGIN_ASKPASS_SOCKET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let bridge_pid = child.id();
    let mut input = child.stdin.take().unwrap();
    let output = BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in output.lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    // 宿主在收到响应前不会关闭 stdin 或发送下一行。超时后回收进程，避免测试一直挂起。
    let mut read_fields = |id: u32| -> Result<Value> {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"read_fields","arguments":{"item_ref":"test-item","field_ids":["token"]}
            }})
        )?;
        input.flush()?;
        let line = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(line) => line?,
            Err(error) => {
                let _ = child.kill();
                child.wait()?;
                bail!("read_fields #{id} 在 stdin 保持打开时未收到响应（{error}）");
            }
        };
        let reply: Value = serde_json::from_str(&line)?;
        assert_eq!(reply["id"], id);
        let result = &reply["result"];
        let body: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())?;
        assert_eq!(result["isError"], body.get("error").is_some(), "{reply}");
        Ok(body)
    };
    assert_eq!(read_fields(1)?["error"], "DESKTOP_NOT_RUNNING");

    let revoked = Arc::new(AtomicBool::new(false));
    let grant = revoked.clone();
    let server = ipc::serve_with_peer(path.clone(), move |peer, token, tool, args| {
        assert_eq!(peer.pid, bridge_pid);
        assert_eq!(peer.stdio_owner, std::process::id());
        // 同一条 stdio 请求中的审批轮询和获批重提也必须带上相同的宿主身份。
        if tool == "get_approval_status" {
            assert_eq!(token, "");
            assert_eq!(args, &json!({"approval_id":"test-approval","cancel":false}));
            return Ok(json!({"status":"approved"}));
        }
        if token != "isolated-transport-fixture" {
            bail!("AUTH_INVALID");
        }
        if grant.load(Ordering::Acquire) {
            bail!("AUTH_REVOKED");
        }
        assert_eq!(tool, "read_fields");
        assert_eq!(args["item_ref"], "test-item");
        if args.get("approval_id").is_none() {
            return Ok(json!({"status":"pending","approval_id":"test-approval","sync_seconds":3}));
        }
        assert_eq!(args["approval_id"], "test-approval");
        Ok(json!({"value":"合成多行\r\nQA"}))
    })?;
    assert!(ipc::serve(path.clone(), |_, _, _| Ok(Value::Null)).is_err());
    assert_eq!(read_fields(2)?["value"], "合成多行\r\nQA");
    revoked.store(true, Ordering::Release);
    assert_eq!(read_fields(3)?["error"], "AUTH_REVOKED");
    drop(input);
    assert!(child.wait()?.success());
    reader.join().unwrap();
    drop(server);
    assert_eq!(
        ipc::request(&path, "", "read_fields", &Value::Null)
            .unwrap_err()
            .to_string(),
        "DESKTOP_NOT_RUNNING"
    );
    let _restarted = ipc::serve(path, |_, _, _| Ok(Value::Null))?;
    Ok(())
}
