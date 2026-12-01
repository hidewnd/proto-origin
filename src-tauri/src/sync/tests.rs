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
    let recovery = creation.recovery().to_owned();
    let mut v = creation.finish(temp.path(), &recovery).unwrap();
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
