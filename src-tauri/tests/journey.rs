//! Explicit opt-in acceptance against a disposable HTTPS relay, never the final relay.
use anyhow::{Context, Result};
use protoorigin::{
    grants, ipc, native,
    sync::SyncService,
    vault::{Restore, Vault},
    Engine,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};

const PASSWORD: &str = "QA-only-primary-password-1201";
const SECOND: &str = "QA-only-second-password-1201";
const SECRET: &str = "  QA-only-token\nkeep-final-newline\n";
type Core = Arc<Mutex<Engine>>;
fn command(e: &Core, action: &str, args: Value) -> Result<Value> {
    e.lock()
        .unwrap()
        .vault
        .as_mut()
        .context("locked")?
        .command(action, &args)
}
fn grant(e: &Core, action: &str, args: Value) -> Result<Value> {
    grants::command(
        e.lock().unwrap().vault.as_mut().context("locked")?,
        action,
        &args,
    )
}
fn field(e: &Core, id: &str) -> Result<String> {
    e.lock()
        .unwrap()
        .vault
        .as_ref()
        .unwrap()
        .field(id, "token")?
        .context("missing token")
}
fn edit(e: &Core, id: &str, value: &str) -> Result<()> {
    let mut item = command(e, "detail", json!({"id":id,"edit":true}))?;
    item["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|f| f["id"] == "token")
        .unwrap()["value"] = json!(value);
    command(e, "save", json!({"item":item}))?;
    Ok(())
}
struct Host {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Host {
    fn new(root: &Path, token: &str) -> Result<Self> {
        let mut child = Command::new(std::env::var("PROTOORIGIN_MCP_PYTHON")?)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/mcp_sdk_host.py"))
            .env("PROTOORIGIN_HOME", root)
            .env("PROTOORIGIN_MCP_TOKEN", token)
            .env("PROTOORIGIN_MCP_BIN", env!("CARGO_BIN_EXE_protoorigin-mcp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut host = Self {
            child,
            input,
            output,
        };
        let ready = host.read()?;
        assert_eq!(ready["ready"], true);
        eprintln!("Official MCP stdio host: {ready}");
        Ok(host)
    }
    fn read(&mut self) -> Result<Value> {
        let mut line = String::new();
        assert!(self.output.read_line(&mut line)? > 0, "MCP host exited");
        Ok(serde_json::from_str(&line)?)
    }
    fn call(&mut self, tool: &str, args: Value) -> Result<Value> {
        writeln!(self.input, "{}", json!({"tool":tool,"args":args}))?;
        self.input.flush()?;
        self.read()
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = writeln!(self.input, "{{\"stop\":true}}");
        let _ = self.input.flush();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires a disposable HTTPS QA relay, isolated Keychain namespace, and official MCP SDK"]
fn two_clients_https_mcp_backup_journey() -> Result<()> {
    let url = std::env::var("PROTOORIGIN_QA_URL")?;
    assert!(
        url.ends_with(":8744"),
        "acceptance must target the disposable QA relay"
    );
    let bootstrap = fs::read_to_string(std::env::var("PROTOORIGIN_QA_BOOTSTRAP_FILE")?)?;
    let root = tempfile::tempdir()?;
    // 独立进程的 HOME 覆盖只用于测试钥匙串命名，不访问桌面正式服务的凭据。
    std::env::set_var("PROTOORIGIN_HOME", root.path());
    let a_root = root.path().join("client-a");
    let b_root = root.path().join("client-b");
    let setup = Vault::prepare(PASSWORD)?;
    let recovery = setup.recovery().to_owned();
    let vault = setup.finish(&a_root)?;
    let a = Arc::new(Mutex::new(Engine::new(a_root.clone())?));
    a.lock().unwrap().activate(vault)?;
    let b = Arc::new(Mutex::new(Engine::new(b_root.clone())?));
    let sa = SyncService::new();
    let sb = SyncService::new();
    let id=command(&a,"save",json!({"item":{"kind":"token","name":"QA private name","notes":"QA private notes","fields":[{"id":"token","label":"Token","mode":"secret","value":SECRET}]}}))?["id"].as_str().unwrap().to_owned();
    assert_eq!(field(&a, &id)?, SECRET);
    let bound = sa.command(
        &a,
        "sync_bind",
        &json!({"url":url,"bootstrap":bootstrap.trim(),"label":"QA client A"}),
    )?;
    // 与真实设备页相同，同时刷新已授权设备和待配对请求。
    let simultaneous = std::sync::Barrier::new(2);
    std::thread::scope(|worker| -> Result<()> {
        let devices = worker.spawn(|| {
            simultaneous.wait();
            sa.command(&a, "devices", &json!({}))
        });
        simultaneous.wait();
        let awaiting = sa.command(&a, "pair_requests", &json!({}))?;
        assert!(awaiting.is_array());
        assert_eq!(devices.join().unwrap()?.as_array().unwrap().len(), 1);
        Ok(())
    })?;
    let fp = bound["device_fp"]
        .as_str()
        .context("missing A fingerprint")?
        .to_owned();
    let pair = sb.command(&b, "pair_start", &json!({"url":url,"label":"QA client B"}))?;
    assert!(sa
        .command(
            &a,
            "pair_decide",
            &json!({"id":pair["id"],"approve":true,"fingerprint":"0".repeat(64)})
        )
        .is_err());
    sa.command(
        &a,
        "pair_decide",
        &json!({"id":pair["id"],"approve":true,"fingerprint":pair["fingerprint"]}),
    )?;
    assert!(sb
        .command(
            &b,
            "pair_claim",
            &json!({"fingerprint":"0".repeat(64),"password":SECOND,"confirm":SECOND})
        )
        .is_err());
    assert!(
        Vault::catalog(&b_root)?.is_empty(),
        "wrong approver fingerprint must not install a vault"
    );
    assert_eq!(
        sb.command(
            &b,
            "pair_claim",
            &json!({"fingerprint":fp,"password":SECOND,"confirm":SECOND})
        )?["status"],
        "joined"
    );
    assert_eq!(field(&b, &id)?, SECRET);
    edit(&b, &id, "QA edited on B")?;
    sb.command(&b, "sync_now", &json!({}))?;
    sa.command(&a, "sync_now", &json!({}))?;
    assert_eq!(field(&a, &id)?, "QA edited on B");
    let backup = root.path().join("snapshot.protoorigin");
    a.lock().unwrap().vault.as_ref().unwrap().backup(&backup)?;
    let issued = grant(
        &a,
        "mcp_issue",
        json!({"scope":{&id:["token"]},"minutes":180}),
    )?;
    let token = issued["token"].as_str().unwrap();
    assert_eq!(
        grants::access(
            b.lock().unwrap().vault.as_mut().unwrap(),
            token,
            "list_authorized_items",
            &json!({}),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64
        )
        .unwrap_err()
        .to_string(),
        "AUTH_INVALID"
    );
    let socket = ipc::socket_path(&a_root)?;
    let access = a.clone();
    let server = ipc::serve(socket, move |token, tool, args| {
        access.lock().unwrap().access(token, tool, args)
    })?;
    let mut host = Host::new(&a_root, token)?;
    let listed = host.call("list_authorized_items", json!({}))?;
    assert_eq!(listed["failed"], false);
    assert!(!listed.to_string().contains("QA private"));
    let args = json!({"item_ref":id,"field_ids":["token"]});
    let read = host.call("read_fields", args.clone())?;
    assert_eq!(
        read["body"]["fields"],
        json!({"token":{"present":true,"value":"QA edited on B"}})
    );
    assert_eq!(
        host.call(
            "read_fields",
            json!({"item_ref":id,"field_ids":["token","notes"]})
        )?["body"]["error"],
        "INACCESSIBLE"
    );
    a.lock().unwrap().lock()?;
    assert_eq!(
        host.call("read_fields", args.clone())?["body"]["error"],
        "VAULT_LOCKED"
    );
    let instance = Vault::catalog(&a_root)?[0]["instance"]
        .as_str()
        .unwrap()
        .to_owned();
    a.lock()
        .unwrap()
        .activate(Vault::open(&a_root, &instance, PASSWORD)?)?;
    grant(&a, "mcp_revoke", json!({"id":issued["id"]}))?;
    a.lock().unwrap().lock()?;
    a.lock()
        .unwrap()
        .activate(Vault::open(&a_root, &instance, PASSWORD)?)?;
    assert_eq!(
        host.call("read_fields", args.clone())?["body"]["error"],
        "AUTH_REVOKED"
    );
    drop(host);
    drop(server);
    let audit = grant(&a, "audit", json!({}))?.to_string();
    for excluded in [token, SECRET, "QA edited on B", "QA private"] {
        assert!(!audit.contains(excluded), "audit leaked content");
    }
    // 导出后继续编辑，恢复仍必须精确回到快照时刻，旧授权不随备份迁移。
    edit(&a, &id, "QA after snapshot")?;
    let restored = Restore::preview(&backup, PASSWORD, false)?
        .finish(&root.path().join("password-restore"), None)?;
    assert_eq!(restored.field(&id, "token")?.unwrap(), "QA edited on B");
    let mut recovered = Restore::preview(&backup, &recovery, true)?.finish(
        &root.path().join("recovery-restore"),
        Some("QA recovery new password"),
    )?;
    assert_eq!(recovered.field(&id, "token")?.unwrap(), "QA edited on B");
    assert_eq!(
        grants::access(
            &mut recovered,
            token,
            "read_fields",
            &args,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64
        )
        .unwrap_err()
        .to_string(),
        "AUTH_INVALID"
    );
    assert_eq!(
        grants::command(&mut recovered, "mcp_list", &json!({}))?,
        json!([])
    );
    assert!(Restore::preview(&backup, "wrong QA password", false).is_err());
    let corrupt = root.path().join("corrupt.protoorigin");
    let mut bytes = fs::read(&backup)?;
    bytes.truncate(bytes.len() / 2);
    fs::write(&corrupt, bytes)?;
    assert!(Restore::preview(&corrupt, PASSWORD, false).is_err());
    assert_eq!(field(&a, &id)?, "QA after snapshot");
    // 同基线并发编辑保留两侧，其他记录仍可继续推拉。
    sa.command(&a, "sync_now", &json!({}))?;
    sb.command(&b, "sync_now", &json!({}))?;
    edit(&a, &id, "QA conflict A")?;
    edit(&b, &id, "QA conflict B")?;
    sa.command(&a, "sync_now", &json!({}))?;
    sb.command(&b, "sync_now", &json!({}))?;
    let extra=command(&b,"save",json!({"item":{"kind":"token","name":"QA independent record","fields":[{"id":"token","label":"Token","mode":"secret","value":"QA independent"}]}}))?["id"].as_str().unwrap().to_owned();
    sb.command(&b, "sync_now", &json!({}))?;
    sa.command(&a, "sync_now", &json!({}))?;
    assert_eq!(field(&a, &extra)?, "QA independent");
    let conflicts = sb.command(&b, "conflicts", &json!({}))?;
    assert_eq!(conflicts.as_array().unwrap().len(), 1);
    assert!(!conflicts.to_string().contains("QA conflict"));
    assert_eq!(
        sb.command(
            &b,
            "conflict_field",
            &json!({"id":id,"side":"local","field":"token"})
        )?,
        "QA conflict B"
    );
    assert_eq!(
        sb.command(
            &b,
            "conflict_field",
            &json!({"id":id,"side":"remote","field":"token"})
        )?,
        "QA conflict A"
    );
    sb.command(&b, "resolve", &json!({"id":id,"choice":"local"}))?;
    sb.command(&b, "sync_now", &json!({}))?;
    sa.command(&a, "sync_now", &json!({}))?;
    assert_eq!(field(&a, &id)?, field(&b, &id)?);
    // 回执已在中继成功，但客户端未应用：保留原 inflight 后重启再重发同一 op。
    edit(&b, &id, "QA lost acknowledgement")?;
    let (payload, identity, b_instance) = {
        let e = b.lock().unwrap();
        let v = e.vault.as_ref().unwrap();
        let (op,record,body,base):(String,String,String,i64)=v.conn.query_row("SELECT p.op,p.record_id,p.body,r.version FROM pending p JOIN records r ON r.id=p.record_id ORDER BY p.seq LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        let epoch: String =
            v.conn
                .query_row("SELECT value FROM meta WHERE key='epoch'", [], |r| r.get(0))?;
        let payload =
            json!({"op":op,"vault":v.id,"epoch":epoch,"id":record,"base":base,"body":body});
        v.conn.execute("INSERT INTO meta(key,value) VALUES('sync_inflight',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[payload.to_string()])?;
        let sealed_identity: String = v.conn.query_row(
            "SELECT value FROM meta WHERE key='sync_identity'",
            [],
            |r| r.get(0),
        )?;
        let identity: Value = serde_json::from_slice(&protoorigin::vault::unseal_with(
            &v.key,
            &v.id,
            &format!("sync_identity/{}", v.instance),
            &sealed_identity,
        )?)?;
        (payload, identity, v.instance.clone())
    };
    let response = native::relay_client(&url)?
        .post(format!("{url}/v1/changes"))
        .bearer_auth(identity["token"].as_str().unwrap())
        .header("X-Device-ID", identity["id"].as_str().unwrap())
        .json(&payload)
        .send()?;
    assert!(response.status().is_success());
    drop(response);
    b.lock().unwrap().lock()?;
    *b.lock().unwrap() = Engine::new(b_root.clone())?;
    b.lock()
        .unwrap()
        .activate(Vault::open(&b_root, &b_instance, SECOND)?)?;
    sb.command(&b, "sync_now", &json!({}))?;
    assert_eq!(sb.command(&b, "sync_status", &json!({}))?["pending"], 0);
    sa.command(&a, "sync_now", &json!({}))?;
    assert_eq!(field(&a, &id)?, "QA lost acknowledgement");
    // 解绑后再次绑定必须做并集对账，本地独有条目未经确认不得自动上传。
    sa.command(&a, "sync_unbind", &json!({"confirm":true}))?;
    let local_only=command(&a,"save",json!({"item":{"kind":"token","name":"QA local only","fields":[{"id":"token","label":"Token","mode":"secret","value":"QA requires consent"}]}}))?["id"].as_str().unwrap().to_owned();
    sa.command(
        &a,
        "sync_bind",
        &json!({"url":url,"bootstrap":bootstrap.trim(),"label":"QA client A"}),
    )?;
    let reconciled = sa.command(&a, "conflicts", &json!({}))?;
    assert!(reconciled
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == local_only && entry["remote"].is_null()));
    sb.command(&b, "sync_now", &json!({}))?;
    assert!(b
        .lock()
        .unwrap()
        .vault
        .as_ref()
        .unwrap()
        .item(&local_only)
        .is_err());
    // B 先签发授权。A 随后接纳本地独有的条目并上传，不能让 B 的旧码自动获得访问权。
    let receiver_grant = grant(
        &b,
        "mcp_issue",
        json!({"type_scope":{"token":["name","token"]},"minutes":10}),
    )?;
    let receiver_code = receiver_grant["token"].as_str().unwrap();
    sa.command(&a, "resolve", &json!({"id":local_only,"choice":"local"}))?;
    sa.command(&a, "sync_now", &json!({}))?;
    sb.command(&b, "sync_now", &json!({}))?;
    assert_eq!(field(&b, &local_only)?, "QA requires consent");
    let inventory = b
        .lock()
        .unwrap()
        .access(receiver_code, "list_authorized_items", &json!({}))?;
    let visible = inventory["items"].as_array().unwrap();
    assert!(visible.iter().any(|item| item["item_ref"] == id));
    assert!(!visible.iter().any(|item| item["item_ref"] == local_only));
    assert_eq!(
        b.lock()
            .unwrap()
            .access(
                receiver_code,
                "read_fields",
                &json!({"item_ref":local_only,"field_ids":["token"]})
            )
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    // 旧备份副本加入已绑定中继，必须显式对账；错误指纹和错误库密钥均不能落绑定。
    let restored_root = root.path().join("password-restore");
    let restored_instance = restored.instance.clone();
    let c = Arc::new(Mutex::new(Engine::new(restored_root.clone())?));
    c.lock().unwrap().activate(restored)?;
    let sc = SyncService::new();
    assert_eq!(
        sc.command(
            &c,
            "sync_bind",
            &json!({"url":url,"bootstrap":bootstrap.trim(),"label":"QA restored client"})
        )
        .unwrap_err()
        .to_string(),
        "RELAY_ALREADY_BOUND_JOIN"
    );
    assert_eq!(field(&c, &id)?, "QA edited on B");
    assert_eq!(sc.command(&c, "sync_status", &json!({}))?["bound"], false);
    let restore_pair = sc.command(
        &c,
        "pair_start",
        &json!({"url":url,"label":"QA restored client"}),
    )?;
    assert!(sa
        .command(
            &a,
            "pair_decide",
            &json!({"id":restore_pair["id"],"approve":true,"fingerprint":"0".repeat(64)})
        )
        .is_err());
    sa.command(
        &a,
        "pair_decide",
        &json!({"id":restore_pair["id"],"approve":true,"fingerprint":restore_pair["fingerprint"]}),
    )?;
    assert_eq!(
        sc.command(
            &c,
            "pair_claim",
            &json!({"fingerprint":"0".repeat(64),"reconcile_existing":true})
        )
        .unwrap_err()
        .to_string(),
        "FINGERPRINT_MISMATCH"
    );
    assert_eq!(field(&c, &id)?, "QA edited on B");
    assert_eq!(sc.command(&c, "sync_status", &json!({}))?["bound"], false);
    c.lock().unwrap().lock()?;
    assert!(sc
        .command(
            &c,
            "pair_claim",
            &json!({"fingerprint":fp,"reconcile_existing":true})
        )
        .is_err());
    c.lock()
        .unwrap()
        .activate(Vault::open(&restored_root, &restored_instance, PASSWORD)?)?;
    // 仅在内存注入错误库密钥，交付校验必须在写入本机身份或绑定前拒绝。
    c.lock().unwrap().vault.as_mut().unwrap().key[0] ^= 1;
    let wrong_key = sc.command(
        &c,
        "pair_claim",
        &json!({"fingerprint":fp,"reconcile_existing":true}),
    );
    c.lock().unwrap().vault.as_mut().unwrap().key[0] ^= 1;
    assert_eq!(wrong_key.unwrap_err().to_string(), "EXISTING_KEY_MISMATCH");
    let sealed_restored: Option<String> = c
        .lock()
        .unwrap()
        .vault
        .as_ref()
        .unwrap()
        .conn
        .query_row(
            "SELECT value FROM meta WHERE key='sync_identity'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert!(sealed_restored.is_none());
    assert!(native::secret_get(&format!("sync/{restored_instance}"))?.is_none());
    assert_eq!(sc.command(&c, "sync_status", &json!({}))?["bound"], false);
    assert_eq!(field(&c, &id)?, "QA edited on B");
    assert_eq!(
        sc.command(
            &c,
            "pair_claim",
            &json!({"fingerprint":fp,"reconcile_existing":true})
        )?["status"],
        "joined"
    );
    assert_eq!(
        c.lock().unwrap().vault.as_ref().unwrap().instance,
        restored_instance
    );
    assert_eq!(Vault::catalog(&restored_root)?.len(), 1);
    assert_eq!(field(&c, &id)?, "QA edited on B");
    assert_eq!(field(&a, &id)?, "QA lost acknowledgement");
    assert_eq!(field(&b, &id)?, "QA lost acknowledgement");
    let restore_conflicts = sc.command(&c, "conflicts", &json!({}))?;
    assert!(restore_conflicts
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == id));
    assert!(!restore_conflicts
        .to_string()
        .contains("QA lost acknowledgement"));
    assert_eq!(
        sc.command(
            &c,
            "conflict_field",
            &json!({"id":id,"side":"local","field":"token"})
        )?,
        "QA edited on B"
    );
    assert_eq!(
        sc.command(
            &c,
            "conflict_field",
            &json!({"id":id,"side":"remote","field":"token"})
        )?,
        "QA lost acknowledgement"
    );
    sc.command(&c, "resolve", &json!({"id":id,"choice":"remote"}))?;
    sc.command(&c, "sync_now", &json!({}))?;
    assert_eq!(sc.command(&c, "conflicts", &json!({}))?, json!([]));
    assert_eq!(field(&c, &id)?, field(&a, &id)?);
    assert_eq!(field(&c, &local_only)?, "QA requires consent");
    c.lock().unwrap().lock()?;
    assert!(Vault::open(&restored_root, &restored_instance, SECOND).is_err());
    c.lock()
        .unwrap()
        .activate(Vault::open(&restored_root, &restored_instance, PASSWORD)?)?;
    assert_eq!(field(&c, &id)?, "QA lost acknowledgement");
    let b_status = sb.command(&b, "sync_status", &json!({}))?;
    sa.command(&a, "device_revoke", &json!({"id":b_status["device_id"]}))?;
    assert!(sb
        .command(&b, "sync_now", &json!({}))
        .unwrap_err()
        .to_string()
        .contains("DEVICE_REVOKED"));
    assert_eq!(field(&b, &id)?, "QA lost acknowledgement");
    for instance in [&instance, &b_instance, &restored_instance] {
        native::secret_delete(&format!("sync/{instance}"))?;
    }
    eprintln!("PASS: isolated two Engine roots, HTTPS pair/sync/conflict/restart+lost-ack, official stdio MCP, lock/revoke/audit, password+recovery backup restoration, restored-copy explicit pairing reconciliation");
    Ok(())
}
