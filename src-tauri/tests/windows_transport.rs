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
        Arc,
    },
};

#[test]
fn bridge_observes_revocation_and_releases_pipe_on_exit() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = ipc::socket_path(root.path())?;
    let revoked = Arc::new(AtomicBool::new(false));
    let grant = revoked.clone();
    let server = ipc::serve(path.clone(), move |token, tool, args| {
        if token != "isolated-transport-fixture" {
            bail!("AUTH_INVALID");
        }
        if grant.load(Ordering::Acquire) {
            bail!("AUTH_REVOKED");
        }
        assert_eq!(tool, "read_fields");
        assert_eq!(args["item_ref"], "test-item");
        Ok(json!({"value":"合成多行\r\nQA"}))
    })?;
    assert!(ipc::serve(path.clone(), |_, _, _| Ok(Value::Null)).is_err());
    let bridge = std::env::var_os("PROTOORIGIN_PACKAGED_BRIDGE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_protoorigin-mcp").into());
    let mut child = Command::new(bridge)
        .env("PROTOORIGIN_HOME", root.path())
        .env("PROTOORIGIN_MCP_TOKEN", "isolated-transport-fixture")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for id in 1..=2 {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
                "name":"read_fields","arguments":{"item_ref":"test-item","field_ids":["token"]}
            }})
        )?;
        input.flush()?;
        let mut line = String::new();
        output.read_line(&mut line)?;
        let reply: Value = serde_json::from_str(&line)?;
        assert_eq!(reply["id"], id);
        let result = &reply["result"];
        assert_eq!(result["isError"], id == 2, "{reply}");
        let body: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())?;
        if id == 1 {
            assert_eq!(body["value"], "合成多行\r\nQA");
            revoked.store(true, Ordering::Release);
        } else {
            assert_eq!(body["error"], "AUTH_REVOKED");
        }
    }
    drop(input);
    assert!(child.wait()?.success());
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
