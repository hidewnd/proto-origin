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
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};

#[test]
fn portable_aliases_reach_the_same_pipe_without_merging_distinct_folders() -> Result<()> {
    let root = tempfile::tempdir()?;
    let data = root.path().join("客户端 QA");
    let other = root.path().join("客户端 QA 副本");
    std::fs::create_dir(&data)?;
    std::fs::create_dir(&other)?;
    let path = ipc::socket_path(&data)?;
    assert_ne!(path, ipc::socket_path(&other)?);
    let _server = ipc::serve(path.clone(), |_, _, _| Ok(json!("ok")))?;
    for alias in [data.canonicalize()?, root.path().join("客户端 qa")] {
        let client_path = ipc::socket_path(&alias)?;
        assert_eq!(client_path, path);
        assert_eq!(
            ipc::request(&client_path, "", "status", &Value::Null)?,
            "ok"
        );
        assert!(ipc::serve(client_path, |_, _, _| Ok(Value::Null)).is_err());
    }
    Ok(())
}

#[test]
fn pending_forward_does_not_block_another_client() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = ipc::socket_path(root.path())?;
    let (started, entered) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let paused = Mutex::new(paused);
    let _server = ipc::serve(path.clone(), move |_, tool, _| {
        if tool == "forward_http" {
            started.send(())?;
            paused
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))?;
        }
        Ok(json!(tool))
    })?;
    let other = path.clone();
    let forward = thread::spawn(move || ipc::request(&other, "", "forward_http", &Value::Null));
    entered.recv_timeout(Duration::from_secs(2))?;
    let (send, receive) = mpsc::channel();
    let query = thread::spawn(move || {
        let _ = send.send(ipc::request(&path, "", "get_approval_status", &Value::Null));
    });
    // 先记录是否及时收到响应，再释放阻塞的请求，失败时也要回收这两个客户端。
    let answer = receive.recv_timeout(Duration::from_secs(2));
    resume.send(())?;
    assert_eq!(forward.join().unwrap()?, "forward_http");
    query.join().unwrap();
    assert_eq!(answer??, "get_approval_status");
    Ok(())
}

#[test]
fn concurrent_clients_receive_complete_responses_after_early_disconnects() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = ipc::socket_path(root.path())?;
    let _server = ipc::serve(path.clone(), |_, _, args| Ok(args.clone()))?;
    // 宿主可能在连接后、发送第一帧前就退出。后续响应跨越管道缓冲区，不能截断或串给其他请求。
    for _ in 0..3 {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
    }
    thread::scope(|scope| {
        let clients: Vec<_> = (0..12)
            .map(|id| {
                let path = &path;
                scope.spawn(move || -> Result<()> {
                    let data = json!({"id":id, "text":"并发传输".repeat(8192)});
                    assert_eq!(ipc::request(path, "", "echo", &data)?, data);
                    Ok(())
                })
            })
            .collect();
        for client in clients {
            client.join().unwrap()?;
        }
        Ok(())
    })
}

#[test]
fn stopping_server_does_not_wait_for_client_to_close() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = ipc::socket_path(root.path())?;
    let server = ipc::serve(path.clone(), |_, _, _| Ok(json!("ready")))?;
    let mut client = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    writeln!(client, "{}", json!({"token":"","tool":"status","args":{}}))?;
    let mut line = String::new();
    BufReader::new(&client).read_line(&mut line)?;
    assert_eq!(serde_json::from_str::<Value>(&line)?["ok"], "ready");
    let (done, stopped) = mpsc::channel();
    let shutdown = thread::spawn(move || {
        drop(server);
        done.send(()).unwrap();
    });
    let result = stopped.recv_timeout(Duration::from_secs(2));
    drop(client);
    shutdown.join().unwrap();
    result?;
    let _restarted = ipc::serve(path, |_, _, _| Ok(Value::Null))?;
    Ok(())
}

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
