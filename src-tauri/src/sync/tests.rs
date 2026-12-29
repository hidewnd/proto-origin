use super::*;

#[test]
fn device_keys_signatures_and_sealed_delivery() {
    let recipient = Identity::generate(uuid());
    let approver = Identity::generate(uuid());
    let (s, b) = recipient.public().unwrap();
    assert_eq!(
        fingerprint(&s, &b).unwrap(),
        recipient.fingerprint().unwrap()
    );
    assert_eq!(recipient.fingerprint().unwrap().len(), 64);
    assert_ne!(
        recipient.fingerprint().unwrap(),
        approver.fingerprint().unwrap()
    );
    let proof = recipient.proof("claim", "operation", None).unwrap();
    recipient
        .signing()
        .unwrap()
        .verifying_key()
        .verify(
            format!("protoorigin-pair-v1\nclaim\n{}\noperation", recipient.id).as_bytes(),
            &Signature::from_slice(&B64.decode(proof).unwrap()).unwrap(),
        )
        .unwrap();
    let sealed = recipient
        .secret()
        .unwrap()
        .public_key()
        .seal(&mut OsRng, b"test vault material")
        .unwrap();
    assert_eq!(
        recipient.secret().unwrap().unseal(&sealed).unwrap(),
        b"test vault material"
    );
    assert!(approver.secret().unwrap().unseal(&sealed).is_err());
    assert!(url("http://localhost").is_err());
    assert!(url("https://user:password@example.com").is_err());
    assert_eq!(url("https://example.com/").unwrap(), "https://example.com");
}

#[test]
fn incoming_move_cannot_silently_expand_a_local_category_grant() -> Result<()> {
    use crate::grants::{
        self,
        demand::{Session, Source},
    };
    let temp = tempfile::tempdir()?;
    let mut peer = Vault::prepare("sync-grant-fixture")?.finish(temp.path())?;
    let mut v = Vault::join(
        &temp.path().join("receiver"),
        peer.pair_material()?,
        "receiver-password",
    )?;
    peer.set_meta_value("relay_url", "https://example.invalid")?;
    let category = peer.command("category_save", &json!({"name":"Scoped"}))?["id"].clone();
    let saved = peer.command(
        "save",
        &json!({"item":{"kind":"token","name":"Before",
        "fields":[{"id":"token","label":"Token","mode":"secret","value":"fixture"}]}}),
    )?;
    let id = saved["id"].as_str().unwrap();
    // 使用发送端真正入队的记录，只模拟中继分配版本和分页。
    let page = |peer: &Vault, version: i64| -> Result<Vec<RemoteRecord>> {
        let mut stmt = peer
            .conn
            .prepare("SELECT record_id,body FROM pending ORDER BY seq")?;
        let rows = stmt.query_map([], |row| {
            Ok(RemoteRecord {
                id: row.get(0)?,
                body: row.get(1)?,
                version,
                source: "peer".into(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    };
    v.apply_remote(&page(&peer, 1)?, "page-1")?;
    peer.conn.execute("DELETE FROM pending", [])?;
    let mut draft = v.command("detail", &json!({"id":id,"edit":true}))?;
    draft["notes"] = json!("local edit");
    let grant = grants::command(
        &mut v,
        "mcp_issue",
        &json!({
            "type_scope":{"token":["name"]},"categories":[category],"minutes":10
        }),
    )?;
    grants::command(
        &mut peer,
        "mcp_policy_save",
        &json!({"on_demand":{"enabled":true,"allow_organize":true}}),
    )?;
    Session::default().prepare(
        &mut peer,
        Source::Client("Codex"),
        "",
        "update_item_metadata",
        &json!({"item_ref":id,"category":category,"name":"After"}),
        vault::now(),
        temp.path(),
        None,
    )?;
    peer.command("category_save", &json!({"id":category,"name":"Renamed"}))?;
    v.apply_remote(&page(&peer, 2)?, "page-2")?;
    assert_eq!(v.item(id)?.category, None);
    assert_eq!(
        v.category_name(category.as_str().unwrap())?.as_deref(),
        Some("Renamed")
    );
    assert_eq!(v.meta_opt("cursor")?.as_deref(), Some("page-2"));
    let visible = grants::access(
        &mut v,
        grant["token"].as_str().unwrap(),
        "list_authorized_items",
        &json!({}),
        vault::now(),
    )?;
    assert_eq!(visible["items"], json!([]));
    let conflicts = conflicts::command(&mut v, "conflicts", &json!({}))?;
    assert_eq!(conflicts.as_array().unwrap().len(), 1);
    assert_eq!(conflicts[0]["remote"]["category"], category);
    assert_eq!(conflicts[0]["grant_conflict"], true);
    let accept = json!({"id":id,"choice":"remote"});
    assert_eq!(
        conflicts::command(&mut v, "resolve", &accept)
            .unwrap_err()
            .to_string(),
        "CATEGORY_GRANT_CONFLICT"
    );
    grants::command(&mut v, "mcp_pause", &json!({"id":grant["id"]}))?;
    assert_eq!(
        conflicts::command(
            &mut v,
            "resolve",
            &json!({"id":id,"choice":"merge","fields":{"category":"remote"}})
        )
        .unwrap_err()
        .to_string(),
        "CATEGORY_GRANT_CONFLICT"
    );
    grants::command(&mut v, "mcp_revoke", &json!({"id":grant["id"]}))?;
    conflicts::command(&mut v, "resolve", &accept)?;
    assert_eq!(v.item(id)?.category.as_deref(), category.as_str());
    v.command("save", &json!({"item":draft}))?;
    let saved = v.item(id)?;
    assert_eq!(saved.category.as_deref(), category.as_str());
    assert_eq!(saved.name, "After");
    assert_eq!(saved.notes.as_deref(), Some("local edit"));
    assert_eq!(
        conflicts::command(&mut v, "conflicts", &json!({}))?,
        json!([])
    );
    Ok(())
}

#[test]
fn reconciliation_conflicts_mask_merge_and_explicit_discard() {
    let temp = tempfile::tempdir().unwrap();
    let creation = Vault::prepare("test password").unwrap();

    let mut v = creation.finish(temp.path()).unwrap();
    let saved=v.command("save",&json!({"item":{"kind":"token","name":"local","fields":[{"id":"token","label":"Token","mode":"secret","value":"secret local"}]}})).unwrap();
    let id = saved["id"].as_str().unwrap();
    let mut other = json!({"type":"item","data":v.item(id).unwrap()});
    other["data"]["name"] = json!("remote");
    other["data"]["fields"][0]["value"] = json!("secret remote");
    let body = v
        .seal(
            &format!("record/{id}"),
            &serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
    v.conn
        .execute(
            "INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,2,'remote-device')",
            params![id, body],
        )
        .unwrap();
    let shown = conflicts::command(&mut v, "conflicts", &json!({})).unwrap();
    assert!(shown[0]["local"]["fields"][0]["value"].is_null());
    assert!(shown[0]["remote"]["fields"][0]["value"].is_null());
    let diffs: Vec<&str> = shown[0]["diff"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(diffs.contains(&"name"));
    assert!(diffs.contains(&"token"));
    assert!(!diffs.contains(&"notes"));
    assert_eq!(
        conflicts::command(
            &mut v,
            "conflict_field",
            &json!({"id":id,"side":"remote","field":"token"})
        )
        .unwrap(),
        "secret remote"
    );
    conflicts::command(
        &mut v,
        "resolve",
        &json!({"id":id,"choice":"merge","fields":{"name":"local","token":"remote"}}),
    )
    .unwrap();
    assert_eq!(v.item(id).unwrap().name, "local");
    assert_eq!(v.field(id, "token").unwrap().unwrap(), "secret remote");
    assert_eq!(
        v.conn
            .query_row("SELECT version FROM records WHERE id=?1", [id], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        v.conn
            .query_row("SELECT count(*) FROM pending", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    v.conn
        .execute(
            "INSERT INTO conflicts(id,body,version,source) VALUES(?1,'',0,'local-only')",
            [id],
        )
        .unwrap();
    conflicts::command(&mut v, "resolve", &json!({"id":id,"choice":"remote"})).unwrap();
    assert!(v.item(id).is_err());
    assert_eq!(
        v.conn
            .query_row("SELECT count(*) FROM pending", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn missing_remote_conflict_is_explicit_local_only() {
    let id = uuid();
    let record = conflict_remote(&json!({"id":id,"version":0,"body":null,"source":null})).unwrap();
    assert_eq!(record.id, id);
    assert!(record.body.is_empty());
    assert_eq!(record.version, 0);
    assert!(conflict_remote(&json!({"id":id,"version":1,"body":null,"source":null})).is_err());
}

#[test]
fn binding_identity_is_scoped_to_origin_and_epoch() {
    let first = Identity::for_binding(None, "https://relay.example", "epoch-a", false).unwrap();
    let old_token = first.token.clone();
    let old_id = first.id.clone();
    let old_op = first.bind_op.clone();
    let replay =
        Identity::for_binding(Some(first), "https://relay.example", "epoch-a", true).unwrap();
    assert_eq!(replay.id, old_id);
    assert_eq!(replay.token, old_token);
    assert_eq!(replay.bind_op, old_op);
    let reset =
        Identity::for_binding(Some(replay), "https://relay.example", "epoch-b", false).unwrap();
    assert_ne!(reset.id, old_id);
    assert_ne!(reset.token, old_token);
    assert_ne!(reset.bind_op, old_op);
    let token = reset.token.clone();
    let moved =
        Identity::for_binding(Some(reset), "https://other.example", "epoch-b", false).unwrap();
    assert_ne!(moved.token, token);
    assert_eq!(
        Identity::for_binding(None, "https://relay.example", "epoch-b", true)
            .err()
            .unwrap()
            .to_string(),
        "RELAY_ALREADY_BOUND_JOIN"
    );
    assert!(Identity::for_binding(Some(moved), "https://relay.example", "epoch-b", true).is_err());
}

#[test]
fn permanent_deletion_cannot_be_reversed_by_conflict_resolution() -> Result<()> {
    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("conflict-test-password")?;

    let mut v = creation.finish(root.path())?;
    let saved = v.command("save", &json!({"item":{"kind":"token","name":"deleted conflict","fields":[{"id":"token","label":"Token","mode":"secret","value":"conflict-fixture-secret"}]}}))?;
    let id = saved["id"].as_str().unwrap();
    let live: String = v
        .conn
        .query_row("SELECT body FROM records WHERE id=?1", [id], |r| r.get(0))?;
    v.command("trash", &json!({"id":id,"trashed":true}))?;
    v.command("trash_delete", &json!({"id":id}))?;
    let deleted: String = v
        .conn
        .query_row("SELECT body FROM records WHERE id=?1", [id], |r| r.get(0))?;
    v.conn.execute(
        "INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,2,'remote')",
        params![id, live],
    )?;
    assert!(conflicts::command(&mut v, "resolve", &json!({"id":id,"choice":"remote"})).is_err());
    conflicts::command(&mut v, "resolve", &json!({"id":id,"choice":"local"}))?;
    assert!(v.item(id).is_err());

    v.conn
        .execute("UPDATE records SET body=?1 WHERE id=?2", params![live, id])?;
    v.conn.execute(
        "INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,3,'remote')",
        params![id, deleted],
    )?;
    assert!(conflicts::command(&mut v, "resolve", &json!({"id":id,"choice":"local"})).is_err());
    conflicts::command(&mut v, "resolve", &json!({"id":id,"choice":"remote"}))?;
    assert!(v.item(id).is_err());
    Ok(())
}

#[test]
fn permanent_deletion_replaces_lost_receipt_payload_and_rebases_past_cursor() -> Result<()> {
    use std::io::{BufRead, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    let root = tempfile::tempdir()?;
    let creation = Vault::prepare("inflight-test-password")?;

    let vault = creation.finish(root.path())?;
    let mut engine = Engine::new(root.path().to_owned())?;
    engine.activate(vault)?;
    let v = engine.vault.as_mut().unwrap();
    let id = v.command("save", &json!({"item":{"kind":"token","name":"inflight fixture","fields":[{"id":"token","label":"Token","mode":"secret","value":"inflight-fixture-secret"}]}}))?["id"].as_str().unwrap().to_owned();
    let old_body: String =
        v.conn
            .query_row("SELECT body FROM records WHERE id=?1", [&id], |r| r.get(0))?;
    let old_op = uuid();
    vault::set_meta(&v.conn, "relay_url", "https://fixture.invalid")?;
    vault::set_meta(&v.conn, "cursor", "cursor-already-past-edit")?;
    vault::set_meta(
        &v.conn,
        "sync_inflight",
        &json!({"op":old_op,"id":id,"base":0,"body":old_body}).to_string(),
    )?;
    v.command("trash", &json!({"id":id,"trashed":true}))?;
    v.command("trash_delete", &json!({"id":id}))?;
    assert!(meta(v, "sync_inflight")?.is_none());
    let remote = json!({"id":id,"body":old_body,"version":4,"source":"offline-device"});
    let responses = vec![
        (
            "409 Conflict",
            json!({"error":"STALE_BASE","remote":remote}),
        ),
        ("200 OK", json!({"version":5})),
        (
            "200 OK",
            json!({"changes":[],"cursor":"cursor-already-past-edit","more":false}),
        ),
    ];
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let relay = format!("http://{}", listener.local_addr()?);
    let received = Arc::new(Mutex::new(Vec::new()));
    let requests = received.clone();
    let server = std::thread::spawn(move || -> Result<()> {
        for (status, response) in responses {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = std::io::BufReader::new(stream.try_clone()?);
            let mut request_line = String::new();
            reader.read_line(&mut request_line)?;
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header)?;
                if header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse::<usize>()?;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body)?;
            requests.lock().unwrap().push((
                request_line,
                if body.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&body)?
                },
            ));
            let response = response.to_string();
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len())?;
        }
        Ok(())
    });
    let bound = Bound {
        generation: engine.generation,
        instance: engine.vault.as_ref().unwrap().instance.clone(),
        url: relay,
        epoch: "fixture-epoch".into(),
        vault: engine.vault.as_ref().unwrap().id.clone(),
        identity: Identity::generate(uuid()),
    };
    let engine = Arc::new(Mutex::new(engine));
    let client = Client::builder().timeout(Duration::from_secs(5)).build()?;
    SyncService::new().synchronize(&engine, &client, &bound)?;
    server.join().unwrap()?;
    let e = engine.lock().unwrap();
    let v = e.vault.as_ref().unwrap();
    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].1["base"], 0);
    assert_eq!(requests[1].1["base"], 4);
    for (_, payload) in requests.iter().take(2) {
        assert_ne!(payload["op"], old_op);
        assert_eq!(
            v.decode_record(&id, payload["body"].as_str().unwrap())?["type"],
            "deleted"
        );
    }
    assert!(requests[2].0.contains("cursor=cursor-already-past-edit"));
    assert!(v.item(&id).is_err());
    assert!(meta(v, "sync_inflight")?.is_none());
    assert_eq!(
        v.conn
            .query_row("SELECT count(*) FROM conflicts", [], |r| r.get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        v.conn
            .query_row("SELECT count(*) FROM pending", [], |r| r.get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        v.conn
            .query_row("SELECT version FROM records WHERE id=?1", [&id], |r| r
                .get::<_, i64>(0))?,
        5
    );
    Ok(())
}

#[test]
fn fingerprint_normalization_and_invite_roundtrip() {
    let device = Identity::generate(uuid());
    let fp = device.fingerprint().unwrap();
    let grouped: String = fp
        .to_uppercase()
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" - ");
    assert_eq!(normalize_fingerprint(&grouped).unwrap(), fp);
    assert!(normalize_fingerprint("deadbeef").is_err());
    assert!(normalize_fingerprint(&"g".repeat(64)).is_err());

    let invite = make_invite("https://relay.example.com:8743/", &fp).unwrap();
    assert!(invite.starts_with("po1:"));
    let (relay, parsed_fp) = parse_invite(&format!("  {invite}\n")).unwrap();
    assert_eq!(relay, "https://relay.example.com:8743");
    assert_eq!(parsed_fp, fp);

    // 非 HTTPS、错误前缀或损坏内容必须被拒绝。
    assert!(make_invite("http://relay.example.com", &fp).is_err());
    assert!(parse_invite("https://relay.example.com").is_err());
    assert!(parse_invite("po1:not-valid-base64!!!").is_err());
    let bad_ver = format!(
        "po1:{}",
        B64.encode(serde_json::to_vec(&json!({"v": 2, "u": "https://relay.example.com", "f": fp})).unwrap())
    );
    assert!(parse_invite(&bad_ver).is_err());
}

#[test]
fn verify_delivery_packet_enforces_signature_and_bindings() {
    let approver = Identity::generate(uuid());
    let applicant = Identity::generate(uuid());
    let (app_s, app_b) = applicant.public().unwrap();
    let (apv_s, apv_b) = approver.public().unwrap();
    let pairing = Pairing {
        identity: applicant,
        url: "https://relay.example.com".into(),
        start_op: uuid(),
        claim_op: uuid(),
        cancel_op: uuid(),
        label: "MacBook".into(),
        epoch: "epoch-1".into(),
        vault: "vault-1".into(),
        expires_at: 2_000_000_000,
        expected_approver_fp: Some(approver.fingerprint().unwrap()),
    };
    let packet = serde_json::to_vec(&json!({
        "id": pairing.identity.id,
        "vault": pairing.vault,
        "epoch": pairing.epoch,
        "origin": pairing.url,
        "recipient_sign_pk": app_s,
        "recipient_box_pk": app_b,
        "approver_sign_pk": apv_s,
        "approver_box_pk": apv_b,
        "sealed": B64.encode(b"ciphertext"),
    }))
    .unwrap();
    let mut signed = b"protoorigin-delivery-v1\0".to_vec();
    signed.extend_from_slice(&packet);
    let sig = B64.encode(approver.signing().unwrap().sign(&signed).to_bytes());
    let response = json!({
        "status": "approved",
        "approver_sign_pk": apv_s,
        "approver_box_pk": apv_b,
        "packet": B64.encode(&packet),
        "signature": sig,
    });
    let (actual_fp, _) = verify_delivery_packet(&pairing, &response).unwrap();
    assert_eq!(actual_fp, approver.fingerprint().unwrap());

    // 篡改签名必须失败。
    let mut tampered = response.clone();
    tampered["signature"] = json!(B64.encode([0u8; 64]));
    assert!(verify_delivery_packet(&pairing, &tampered).is_err());
}

#[test]
fn vault_sealed_sync_identity_roundtrip_and_aad_isolation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let v = Vault::prepare("identity-seal-password")?.finish(root.path())?;
    assert!(read_identity_from_vault(&v)?.is_none());

    let id = Identity::generate(uuid());
    let expected_fp = id.fingerprint()?;
    let expected_token = id.token.clone();
    save_identity_in_vault(&v, &id)?;

    // 落盘密文不能明文包含设备 token。
    let raw_meta = meta(&v, "sync_identity")?.context("应写入加密后的 sync_identity")?;
    assert!(!raw_meta.contains(&expected_token));

    let loaded = read_identity_from_vault(&v)?.context("应能解密同步身份")?;
    assert_eq!(loaded.id, id.id);
    assert_eq!(loaded.token, expected_token);
    assert_eq!(loaded.fingerprint()?, expected_fp);

    // 另一独立库无法解密此同步身份密文。
    let other_root = tempfile::tempdir()?;
    let other = Vault::prepare("other-password")?.finish(other_root.path())?;
    vault::set_meta(&other.conn, "sync_identity", &raw_meta)?;
    assert!(read_identity_from_vault(&other).is_err());
    Ok(())
}

#[test]
fn first_snapshot_and_adopted_conflicts_protect_only_new_items() -> Result<()> {
    use crate::grants::{self, sync_review};
    let root = tempfile::tempdir()?;
    let mut a = Vault::prepare("source-fixture-password")?.finish(root.path())?;
    let mut b = Vault::join(
        &root.path().join("receiver"),
        a.pair_material()?,
        "receiver-fixture-password",
    )?;
    let mut record = |name: &str| -> Result<RemoteRecord> {
        let saved = a.command(
            "save",
            &json!({"item":{"kind":"token","name":name,
            "fields":[{"id":"token","label":"Token","mode":"secret","value":"fixture"}]}}),
        )?;
        let id = saved["id"].as_str().unwrap();
        Ok(RemoteRecord {
            id: id.into(),
            body: a.item_record(id)?.1,
            version: 1,
            source: "peer".into(),
        })
    };
    let existing = record("before")?;
    b.apply_remote(std::slice::from_ref(&existing), "before")?;
    grants::command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":0}),
    )?;
    let added = record("new")?;
    let snapshot = BTreeMap::from([(existing.id.clone(), existing), (added.id.clone(), added)]);
    let list = |v: &Vault| sync_review::list(v, 1, &json!({}));
    SyncService::apply_snapshot(&mut b, snapshot.clone(), Default::default(), "scan")?;
    let first = list(&b)?;
    assert_eq!(first["pending"], 1);
    assert_eq!(first["rows"][0]["name"], "new");
    sync_review::decide(
        &b,
        1,
        &json!({"decision":"allow","reviews":[first["rows"][0]["review_id"]]}),
    )?;
    SyncService::apply_snapshot(&mut b, snapshot, Default::default(), "replay")?;
    let conflict = record("adopted")?;
    b.conn.execute(
        "INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,1,'peer')",
        params![conflict.id, conflict.body],
    )?;
    assert_eq!(list(&b)?["pending"], 0);
    conflicts::command(
        &mut b,
        "conflict_resolve",
        &json!({"id":conflict.id,"choice":"remote"}),
    )?;
    let adopted = list(&b)?;
    assert_eq!(adopted["pending"], 1);
    assert_eq!(adopted["rows"][0]["name"], "adopted");
    Ok(())
}
