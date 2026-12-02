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
