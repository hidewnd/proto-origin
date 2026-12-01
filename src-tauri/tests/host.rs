//! Real installed Codex MCP host, no model call or user configuration.
use anyhow::{Context, Result};
use protoorigin::{grants, ipc, vault::Vault, Engine};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

#[test]
#[ignore = "explicit installed Codex app-server acceptance; requires packaged bridge"]
fn installed_codex_reads_only_authorized_test_field() -> Result<()> {
    let root = tempfile::tempdir()?;
    std::env::set_var("PROTOORIGIN_HOME", root.path());
    let setup = Vault::prepare("local-only-host-test-password")?;
    let recovery = setup.recovery().to_owned();
    let mut vault = setup.finish(root.path(), &recovery)?;
    let instance = vault.instance.clone();
    let saved=vault.command("save",&json!({"item":{"kind":"token","name":"never expose this name","notes":"never expose these notes","fields":[{"id":"token","label":"Token","mode":"secret","value":"PROTOORIGIN-QA-NO-EXTERNAL-AUTHORITY"}]}}))?;
    let issued = grants::command(
        &mut vault,
        "mcp_issue",
        &json!({"scope":{saved["id"].as_str().unwrap():["token"]},"minutes":10}),
    )?;
    let core = Arc::new(Mutex::new(Engine::new(root.path().to_path_buf())?));
    core.lock().unwrap().activate(vault)?;
    let callback = core.clone();
    let _server = ipc::serve(ipc::socket_path(root.path())?, move |token, tool, args| {
        callback.lock().unwrap().access(token, tool, args)
    })?;
    let bridge = std::env::var("PROTOORIGIN_PACKAGED_BRIDGE")?;
    assert!(Path::new(&bridge).is_file(), "packaged bridge missing");
    let mut host = Command::new(std::env::var("PROTOORIGIN_MCP_PYTHON")?)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/codex_host.py"))
        .env("PROTOORIGIN_HOME", root.path())
        .env("PROTOORIGIN_MCP_TOKEN", issued["token"].as_str().unwrap())
        .env("PROTOORIGIN_MCP_BIN", &bridge)
        .env(
            "PROTOORIGIN_CODEX_BIN",
            std::env::var("PROTOORIGIN_CODEX_BIN")
                .unwrap_or_else(|_| "/opt/homebrew/bin/codex".into()),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut input = host.stdin.take().unwrap();
    let mut output = BufReader::new(host.stdout.take().unwrap());
    let phases = (|| -> Result<()> {
        let mut line = String::new();
        output.read_line(&mut line)?;
        let ready: Value =
            serde_json::from_str(&line).context("real Codex host failed before reading fixture")?;
        assert_eq!(ready["phase"], "read");
        eprintln!("Real Codex host: {ready}; packaged bridge={bridge}");
        core.lock().unwrap().lock()?;
        writeln!(input, "locked")?;
        input.flush()?;
        line.clear();
        output.read_line(&mut line)?;
        assert_eq!(
            serde_json::from_str::<Value>(&line)?["error"],
            "VAULT_LOCKED"
        );
        core.lock().unwrap().activate(Vault::open(
            root.path(),
            &instance,
            "local-only-host-test-password",
        )?)?;
        grants::command(
            core.lock().unwrap().vault.as_mut().unwrap(),
            "mcp_revoke",
            &json!({"id":issued["id"]}),
        )?;
        writeln!(input, "revoked")?;
        input.flush()?;
        line.clear();
        output.read_line(&mut line)?;
        assert_eq!(
            serde_json::from_str::<Value>(&line)?["error"],
            "AUTH_REVOKED"
        );
        Ok(())
    })();
    if phases.is_err() {
        let _ = host.kill();
    }
    let status = host.wait()?;
    phases?;
    assert!(status.success());
    let audit = grants::command(
        core.lock().unwrap().vault.as_mut().unwrap(),
        "audit",
        &json!({}),
    )?
    .to_string();
    for forbidden in [
        issued["token"].as_str().unwrap(),
        "PROTOORIGIN-QA-NO-EXTERNAL-AUTHORITY",
        "never expose",
    ] {
        assert!(!audit.contains(forbidden));
    }
    Ok(())
}
