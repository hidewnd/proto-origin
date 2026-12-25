use super::*;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

#[derive(Deserialize)]
struct Peer {
    id: String,
    sign_pk: String,
    box_pk: String,
}

#[derive(Deserialize)]
struct Signal {
    id: String,
    sender: String,
    recipient: String,
    thread: String,
    expires: i64,
    body: String,
    signature: String,
    sign_pk: String,
    box_pk: String,
}

impl Signal {
    fn open(&self, b: &Bound, expected: &str, thread: &str) -> Result<(Value, PublicKey)> {
        let sign = bytes32(&self.sign_pk)?;
        let recipient = bytes32(&self.box_pk)?;
        if self.recipient != b.identity.id
            || self.thread != thread
            || self.expires <= vault::now()
            || device_fingerprint(&sign, &recipient) != expected
        {
            bail!("联动设备指纹、请求或有效期不匹配");
        }
        let signed = format!(
            "protoorigin-signal-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            b.epoch, self.sender, self.recipient, self.id, self.thread, self.expires, self.body
        );
        VerifyingKey::from_bytes(&sign)?.verify_strict(
            signed.as_bytes(),
            &Signature::from_slice(&B64.decode(&self.signature)?)?,
        )?;
        let clear = Zeroizing::new(
            b.identity
                .secret()?
                .unseal(&B64.decode(&self.body)?)
                .map_err(|_| anyhow!("联动消息解密失败"))?,
        );
        Ok((serde_json::from_slice(&clear)?, PublicKey::from(recipient)))
    }
}

fn send(
    client: &Client,
    b: &Bound,
    recipient: &str,
    key: PublicKey,
    message: &Value,
    expires: i64,
) -> Result<String> {
    let id = uuid();
    let clear = Zeroizing::new(serde_json::to_vec(message)?);
    let body = B64.encode(
        key.seal(&mut OsRng, &clear)
            .map_err(|_| anyhow!("联动消息加密失败"))?,
    );
    let signed = format!(
        "protoorigin-signal-v1\n{}\n{}\n{recipient}\n{id}\n\n{expires}\n{body}",
        b.epoch, b.identity.id
    );
    let signature = B64.encode(b.identity.signing()?.sign(signed.as_bytes()).to_bytes());
    let receipt = request(
        client,
        &b.url,
        Method::POST,
        "/signals",
        Some(&b.identity),
        Some(
            &json!({"id":id,"recipient":recipient,"expires":expires,"body":body,"signature":signature}),
        ),
        None,
    )?;
    if receipt["id"] != id {
        bail!("中继未确认接收联动消息");
    }
    Ok(id)
}

// 只接受由本机实际核对并批准的设备。中继返回的公钥本身不是信任依据。
fn trusted_peer(state: &mut Engine, b: &Bound, id: &str) -> Result<String> {
    let vault = current(state, b)?;
    if meta(vault, "device_id")?.as_deref() != Some(&b.identity.id)
        || meta(vault, "epoch")?.as_deref() != Some(&b.epoch)
        || meta(vault, "relay_url")?.as_deref() != Some(&b.url)
        || meta(vault, "sync_message")?.as_deref() == Some("DEVICE_REVOKED")
    {
        bail!("中继绑定已变化");
    }
    let raw = meta(vault, &format!("pair-decision/{id}"))?.context("该设备未由此终端批准")?;
    let decision: Value = serde_json::from_str(&raw)?;
    if decision["approve"] != true {
        bail!("设备未获批准");
    }
    Ok(text(&decision, "fingerprint")?.to_owned())
}

impl SyncService {
    // 新版手机通过原有的授权列表刷新声明支持范围选择。旧版仍只处理手动签发。
    pub(crate) fn mobile_approval(
        &self,
        engine: &Arc<Mutex<Engine>>,
        app: &AppHandle,
        peer: Value,
        view: Value,
    ) -> Result<()> {
        let b = self.bound(engine)?;
        let client = crate::native::relay_client(&b.url)?;
        let peer: Peer = serde_json::from_value(peer)?;
        let expected = trusted_peer(&mut *lock(engine)?, &b, &peer.id)?;
        if fingerprint(&peer.sign_pk, &peer.box_pk)? != expected {
            bail!("FINGERPRINT_MISMATCH");
        }
        let key = PublicKey::from(bytes32(&peer.box_pk)?);
        let id = text(&view, "id")?;
        let expires = view["expires"].as_i64().context("INVALID_REQUEST")?;
        loop {
            {
                let mut state = lock(engine)?;
                current(&mut state, &b)?;
                if !state.approvals.waiting(id) {
                    return Ok(());
                }
                if state.approvals.mobile_peers.contains(&peer.id) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        // 单条中继信号的密文上限是 64 KiB。超长命令只在桌面核对，不能截断后让手机批准。
        if serde_json::to_vec(&view)?.len() > 63 * 1024 {
            bail!("APPROVAL_TOO_LARGE");
        }
        let challenge = send(
            &client,
            &b,
            &peer.id,
            key.clone(),
            &json!({"kind":"approval_request","request":view}),
            expires,
        )?;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if !lock(engine)?.approvals.waiting(id) {
                break;
            }
            let raw = match request(
                &client,
                &b.url,
                Method::POST,
                "/signals/receive",
                Some(&b.identity),
                Some(&json!({"thread":challenge})),
                None,
            ) {
                Ok(raw) => raw,
                Err(e) if e.to_string() == "DEVICE_REVOKED" || e.to_string() == "AUTH_INVALID" => {
                    return Err(e)
                }
                Err(_) => {
                    eprintln!("ProtoOrigin: phone approval poll failed, retrying before expiry");
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            let replies: Vec<Signal> = serde_json::from_value(raw)?;
            let Some(reply) = replies.into_iter().find(|r| r.sender == peer.id) else {
                continue;
            };
            let (mut answer, _) = reply.open(&b, &expected, &challenge)?;
            if answer["kind"] != "approval_decision" {
                bail!("INVALID_REQUEST");
            }
            let mut state = lock(engine)?;
            if !state.approvals.waiting(id) || state.needs_lock() {
                break;
            }
            // 验签在锁外完成，提交决定前必须在同一把锁内复核绑定和信任，防止在途回复跨越撤销。
            if trusted_peer(&mut state, &b, &peer.id)? != expected {
                bail!("FINGERPRINT_MISMATCH");
            }
            answer["id"] = json!(id);
            let Engine {
                vault, approvals, ..
            } = &mut *state;
            approvals.decide(
                vault.as_ref().context("VAULT_LOCKED")?,
                &answer,
                &peer.id,
                vault::now(),
            )?;
            drop(state);
            app.emit("mcp-approval-updated", ())?;
            break;
        }
        send(
            &client,
            &b,
            &peer.id,
            key,
            &json!({"kind":"approval_closed","id":challenge}),
            vault::now() + 30,
        )?;
        Ok(())
    }

    // 审批等待不持有同步锁或保险库锁，锁库、切库和中继解绑均使旧挑战失效。
    pub(crate) fn remote_issue(&self, engine: &Arc<Mutex<Engine>>, args: &Value) -> Result<Value> {
        let b = self.bound(engine)?;
        let client = crate::native::relay_client(&b.url)?;
        let peer: Peer = serde_json::from_value(args["peer"].clone())?;
        let expected = trusted_peer(&mut *lock(engine)?, &b, &peer.id)?;
        let recipient = bytes32(&peer.box_pk)?;
        if device_fingerprint(&bytes32(&peer.sign_pk)?, &recipient) != expected {
            bail!("FINGERPRINT_MISMATCH");
        }
        let mut grant = args["grant"].clone();
        let scope = grant["type_scope"].as_object().context("INVALID_SCOPE")?;
        let categories = grant["categories"].as_array().context("INVALID_SCOPE")?;
        let summary = format!(
            "MCP · {}\n模式 {} · {} 分钟（0 表示无限期）\n分类 {}\n字段 {}",
            text(&grant, "label")?,
            text(&grant, "mode")?,
            grant["minutes"],
            if categories.is_empty() {
                "全部".to_owned()
            } else {
                grant["categories"].to_string()
            },
            serde_json::to_string(scope)?
        );
        let expires = vault::now() + 90;
        let challenge = send(
            &client,
            &b,
            &peer.id,
            PublicKey::from(recipient),
            &json!({"kind":"approval","summary":summary}),
            expires,
        )?;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if vault::now() >= expires {
                bail!("手机审批已超时");
            }
            {
                let mut state = lock(engine)?;
                current(&mut state, &b)?;
            }
            let response = request(
                &client,
                &b.url,
                Method::POST,
                "/signals/receive",
                Some(&b.identity),
                Some(&json!({"thread":challenge})),
                None,
            )?;
            let replies: Vec<Signal> = serde_json::from_value(response)?;
            let Some(reply) = replies.into_iter().find(|r| r.sender == peer.id) else {
                continue;
            };
            let (answer, _) = reply.open(&b, &expected, &challenge)?;
            if answer["kind"] != "decision" || answer["approved"] != true {
                bail!("手机未批准授权");
            }
            let mut state = lock(engine)?;
            if trusted_peer(&mut state, &b, &peer.id)? != expected
                || state.needs_lock()
                || vault::now() >= expires
            {
                bail!("授权会话已失效");
            }
            grant["approved_by"] = json!(peer.id);
            return state.command("mcp_issue", &grant);
        }
    }

    pub(crate) fn receive_signals(
        &self,
        app: &AppHandle,
        engine: &Arc<Mutex<Engine>>,
    ) -> Result<()> {
        let b = self.bound(engine)?;
        let client = crate::native::relay_client(&b.url)?;
        let packets = request(
            &client,
            &b.url,
            Method::POST,
            "/signals/receive",
            Some(&b.identity),
            Some(&json!({})),
            None,
        )?;
        for packet in serde_json::from_value::<Vec<Signal>>(packets)? {
            let expected = trusted_peer(&mut *lock(engine)?, &b, &packet.sender)?;
            let (mut message, reply_key) = packet.open(&b, &expected, "")?;
            let kind = text(&message, "kind")?;
            let response = match kind {
                "clipboard" => {
                    // macOS 粘贴板需在主线程操作。回调内重新确认会话，不跨线程持有核心锁。
                    let Value::String(value) = message["value"].take() else {
                        bail!("缺少剪贴板内容")
                    };
                    let value = Zeroizing::new(value);
                    let state = engine.clone();
                    let generation = b.generation;
                    let device = b.identity.id.clone();
                    let deadline = packet.expires;
                    let handle = app.clone();
                    let (tx, rx) = std::sync::mpsc::sync_channel(1);
                    app.run_on_main_thread(move || {
                        let copied = (|| -> Result<()> {
                            let state = lock(&state)?;
                            if state.generation != generation
                                || state.needs_lock()
                                || vault::now() >= deadline
                                || meta(state.vault.as_ref().context("密钥库已锁定")?, "device_id")?
                                    != Some(device)
                            {
                                bail!("设备会话已失效");
                            }
                            crate::native::copy(&value)?;
                            handle.emit("continuity-copied", ())?;
                            Ok(())
                        })();
                        let _ = tx.send(copied);
                    })?;
                    rx.recv()??;
                    json!({"kind":"copied"})
                }
                "list" | "revoke" | "pause" | "resume" => {
                    let mut state = lock(engine)?;
                    if state.needs_lock() {
                        bail!("保险库已锁定");
                    }
                    if trusted_peer(&mut state, &b, &packet.sender)? != expected {
                        bail!("中继绑定已变化");
                    }
                    if kind == "list" && message["on_demand"] == 1 {
                        state.approvals.mobile_peers.insert(packet.sender.clone());
                    }
                    if kind != "list" {
                        let action = format!("mcp_{kind}");
                        state
                            .command(&action, &json!({"id":message["id"],"peer":packet.sender}))?;
                        app.emit("changed", ())?;
                    }
                    let listed = state.command("mcp_list", &json!({}))?;
                    let active: Vec<_> = listed.as_array().context("授权列表无效")?.iter()
                        .filter(|g| g["approved_by"] == packet.sender && (g["status"] == "active" || g["status"] == "paused"))
                        .map(|g| json!({"id":g["id"],"label":g["label"],"expires_at":g["expires_at"],"status":g["status"]})).collect();
                    json!({"kind":"grants","grants":active})
                }
                _ => bail!("未知联动操作"),
            };
            send(
                &client,
                &b,
                &packet.sender,
                reply_key,
                &response,
                vault::now() + 30,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_require_the_original_binding_and_current_pairing() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut engine = Engine::new(root.path().to_owned())?;
        let vault = Vault::prepare("isolated-binding-fixture")?.finish(root.path())?;
        let mut binding = Bound {
            generation: 0,
            instance: vault.instance.clone(),
            url: "https://relay.invalid".into(),
            epoch: uuid(),
            vault: vault.id.clone(),
            identity: Identity::generate(uuid()),
        };
        let phone = Identity::generate(uuid());
        let fingerprint = phone.fingerprint()?;
        let key = format!("pair-decision/{}", phone.id);
        vault::set_meta(&vault.conn, "device_id", &binding.identity.id)?;
        vault::set_meta(&vault.conn, "relay_url", &binding.url)?;
        vault::set_meta(&vault.conn, "epoch", &binding.epoch)?;
        vault::set_meta(
            &vault.conn,
            &key,
            &json!({"approve":true,"fingerprint":fingerprint}).to_string(),
        )?;
        engine.activate(vault)?;
        binding.generation = engine.generation;
        assert_eq!(trusted_peer(&mut engine, &binding, &phone.id)?, fingerprint);
        let epoch = std::mem::replace(&mut binding.epoch, uuid());
        assert!(trusted_peer(&mut engine, &binding, &phone.id).is_err());
        binding.epoch = epoch;
        let engine = Arc::new(Mutex::new(engine));
        SyncService::new().command(&engine, "sync_unbind", &json!({"confirm":true}))?;
        let mut state = lock(&engine)?;
        assert!(meta(state.vault.as_ref().unwrap(), &key)?.is_none());
        assert!(trusted_peer(&mut state, &binding, &phone.id).is_err());
        Ok(())
    }

    #[test]
    fn decisions_require_the_verified_peer_and_exact_challenge() -> Result<()> {
        let phone = Identity::generate(uuid());
        let desktop = Bound {
            instance: uuid(),
            generation: 1,
            url: String::new(),
            epoch: uuid(),
            vault: uuid(),
            identity: Identity::generate(uuid()),
        };
        let (sign_pk, box_pk) = phone.public()?;
        let expected = phone.fingerprint()?;
        let thread = uuid();
        let mut packet = Signal {
            id: uuid(),
            sender: phone.id.clone(),
            recipient: desktop.identity.id.clone(),
            thread: thread.clone(),
            expires: vault::now() + 30,
            body: B64.encode(
                desktop
                    .identity
                    .secret()?
                    .public_key()
                    .seal(&mut OsRng, br#"{"kind":"decision","approved":true}"#)?,
            ),
            signature: String::new(),
            sign_pk,
            box_pk,
        };
        let signed = format!(
            "protoorigin-signal-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            desktop.epoch,
            packet.sender,
            packet.recipient,
            packet.id,
            thread,
            packet.expires,
            packet.body
        );
        packet.signature = B64.encode(phone.signing()?.sign(signed.as_bytes()).to_bytes());
        assert_eq!(
            packet.open(&desktop, &expected, &thread)?.0["approved"],
            true
        );
        assert!(packet.open(&desktop, &expected, &uuid()).is_err());
        assert!(packet
            .open(&desktop, &desktop.identity.fingerprint()?, &thread)
            .is_err());
        packet.body.push('x');
        assert!(packet.open(&desktop, &expected, &thread).is_err());
        Ok(())
    }
}
