// 只在临时协议库之间传递真实密文，不连接中继，不使用真实凭据。
use super::*;
use crate::vault::RemoteRecord;

fn pair() -> Result<(tempfile::TempDir, Vault, Vault)> {
    let root = tempfile::tempdir()?;
    let source = Vault::prepare("source-fixture-password")?.finish(root.path())?;
    let receiver = Vault::join(
        &root.path().join("receiver"),
        source.pair_material()?,
        "receiver-fixture-password",
    )?;
    Ok((root, source, receiver))
}

fn new_token(source: &mut Vault, name: &str) -> Result<RemoteRecord> {
    let saved = source.command(
        "save",
        &json!({"item":{
            "kind":"token","name":name,
            "fields":[{"id":"token","label":"Token","mode":"secret","value":"private-fixture"}]
        }}),
    )?;
    let id = saved["id"].as_str().unwrap();
    Ok(RemoteRecord {
        id: id.into(),
        body: source.item_record(id)?.1,
        version: 1,
        source: "other-device".into(),
    })
}

#[test]
fn synced_item_is_local_but_hidden_from_existing_codes() -> Result<()> {
    let (_root, mut a, mut b) = pair()?;
    let now = crate::vault::now();
    let grant = command(
        &mut b,
        "mcp_issue",
        &json!({
            "type_scope":{"token":["name","token"]},"minutes":10
        }),
    )?;
    let code = grant["token"].as_str().unwrap();
    let local = new_token(&mut b, "local")?;
    let remote = new_token(&mut a, "synced")?;
    b.apply_remote(std::slice::from_ref(&remote), "page")?;
    assert_eq!(
        b.field(&remote.id, "token")?.as_deref(),
        Some("private-fixture")
    );
    let inventory = access(&mut b, code, "list_authorized_items", &json!({}), now)?;
    assert_eq!(inventory["items"].as_array().unwrap().len(), 1);
    assert_eq!(inventory["items"][0]["item_ref"], local.id);
    let args = json!({"item_ref":remote.id,"field_ids":["token"]});
    assert_eq!(
        access(&mut b, code, "read_fields", &args, now)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(b.meta_opt("cursor")?.as_deref(), Some("page"));
    let new_grant = command(
        &mut b,
        "mcp_issue",
        &json!({
            "type_scope":{"token":["token"]},"minutes":10
        }),
    )?;
    let new_code = new_grant["token"].as_str().unwrap();
    b.apply_remote(&[remote], "page-2")?;
    assert!(access(&mut b, new_code, "read_fields", &args, now).is_ok());
    Ok(())
}

#[test]
fn review_is_per_grant_persistent_and_bound_to_the_displayed_version() -> Result<()> {
    let (root, mut a, mut b) = pair()?;
    let now = crate::vault::now();
    let first = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["token"]},"minutes":0}),
    )?;
    let second = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10,"mode":"forward"}),
    )?;
    command(&mut b, "mcp_pause", &json!({"id":second["id"]}))?;
    let mut record = new_token(&mut a, "received")?;
    b.apply_remote(std::slice::from_ref(&record), "1")?;
    let list = |v: &Vault| sync_review::list(v, 5, &json!({}));
    let before = list(&b)?;
    assert_eq!(before["pending"], 2);
    assert_eq!(before["items"], 1);
    assert_eq!(before["refresh_at"], second["expires_at"]);
    assert_eq!(before["rows"][1]["status"], "paused");
    assert!(!before.to_string().contains("private-fixture"));
    assert!(!before
        .to_string()
        .contains(first["token"].as_str().unwrap()));
    let decide = |v: &Vault, generation, ids: Value, decision: &str| {
        sync_review::decide(
            v,
            generation,
            &json!({"reviews":ids,"decision":decision}),
        )
    };
    let id1 = before["rows"][0]["review_id"].clone();
    let id2 = before["rows"][1]["review_id"].clone();
    assert!(decide(&b, 6, json!([id1]), "allow").is_err());
    assert!(decide(&b, 5, json!([id1, "stale"]), "allow").is_err());
    assert_eq!(list(&b)?["pending"], 2);
    let mut edit = a.command("detail", &json!({"id":record.id,"edit":true}))?;
    edit["name"] = json!("updated");
    a.command("save", &json!({"item":edit}))?;
    record.body = a.item_record(&record.id)?.1;
    record.version += 1;
    b.apply_remote(std::slice::from_ref(&record), "2")?;
    assert!(decide(&b, 5, json!([id1, id2]), "allow").is_err());
    let updated = list(&b)?;
    decide(&b, 5, json!([updated["rows"][0]["review_id"]]), "allow")?;
    decide(&b, 5, json!([updated["rows"][1]["review_id"]]), "exclude")?;
    assert_eq!(list(&b)?["pending"], 0);
    command(&mut b, "mcp_resume", &json!({"id":second["id"]}))?;
    let instance = b.instance.clone();
    drop(b);
    let mut b = Vault::open(
        &root.path().join("receiver"),
        &instance,
        "receiver-fixture-password",
    )?;
    b.apply_remote(std::slice::from_ref(&record), "3")?;
    let inventory = |v: &mut Vault, g: &Value| {
        access(
            v,
            g["token"].as_str().unwrap(),
            "list_authorized_items",
            &json!({}),
            now,
        )
    };
    assert_eq!(
        inventory(&mut b, &first)?["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(inventory(&mut b, &second)?["items"], json!([]));
    let excluded = list(&b)?;
    assert_eq!(excluded["rows"][0]["state"], "excluded");
    b.command("trash", &json!({"id":record.id,"trashed":true}))?;
    assert_eq!(list(&b)?["rows"], json!([]));
    b.command("trash", &json!({"id":record.id,"trashed":false}))?;
    assert_eq!(list(&b)?["rows"][0]["state"], "excluded");
    let restored = list(&b)?;
    decide(&b, 5, json!([restored["rows"][0]["review_id"]]), "allow")?;
    assert_eq!(inventory(&mut b, &second)?["items"][0]["name"], "updated");
    assert_eq!(b.summary()?["sync_pending"], 0);
    Ok(())
}

#[test]
fn automatic_supplements_and_tasks_cannot_restore_held_access() -> Result<()> {
    use demand::{Session, Source};
    let (root, mut a, mut b) = pair()?;
    let grant = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name","token"]},"minutes":10}),
    )?;
    command(
        &mut b,
        "mcp_policy_save",
        &json!({"on_demand":{"enabled":true,"supplement":true}}),
    )?;
    let record = new_token(&mut a, "restricted")?;
    b.apply_remote(std::slice::from_ref(&record), "1")?;
    let mut session = Session::default();
    let now = crate::vault::now();
    let code = grant["token"].as_str().unwrap();
    for (tool, args) in [
        (
            "read_fields",
            json!({"item_ref":record.id,"field_ids":["token"]}),
        ),
        (
            "run_task",
            json!({"target":"restricted","goal":"qa","steps":[{"tool":"read_fields","field_ids":["name"]}]}),
        ),
        (
            "forward_http",
            json!({"item_ref":record.id,"url":"/","method":"GET"}),
        ),
    ] {
        assert!(session
            .prepare(
                &mut b,
                Source::Client("Codex"),
                code,
                tool,
                &args,
                now,
                root.path(),
                None
            )
            .is_err());
    }
    assert_eq!(session.snapshot()["pending"], json!([]));
    let AccessPlan::Ready(pending) = session.prepare(
        &mut b,
        Source::Client("Codex"),
        code,
        "list_authorized_items",
        &json!({"scope":"on_demand"}),
        now,
        root.path(),
        None,
    )?
    else {
        panic!()
    };
    session.decide(
        &b,
        &json!({"id":pending["approval_id"],"approved":true,"minutes":0}),
        "desktop",
        now,
    )?;
    let AccessPlan::Ready(scoped) = session.prepare(
        &mut b,
        Source::Client("Codex"),
        code,
        "list_authorized_items",
        &json!({"scope":"on_demand","approval_id":pending["approval_id"]}),
        now,
        root.path(),
        None,
    )?
    else {
        panic!()
    };
    assert_eq!(scoped["items"], json!([]));
    let AccessPlan::Ready(independent) = session.prepare(
        &mut b,
        Source::Client("Codex"),
        "",
        "list_authorized_items",
        &json!({}),
        now,
        root.path(),
        None,
    )?
    else {
        panic!()
    };
    assert_eq!(independent["items"][0]["name"], "restricted");
    Ok(())
}

#[test]
fn sync_holds_and_cursor_commit_together_and_deleted_items_leave_no_hold() -> Result<()> {
    let (_root, mut a, mut b) = pair()?;
    command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":0}),
    )?;
    let record = new_token(&mut a, "transaction")?;
    b.conn.execute_batch("CREATE TRIGGER reject_grant BEFORE UPDATE ON grants BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    assert!(b.apply_remote(std::slice::from_ref(&record), "x").is_err());
    assert!(b.item(&record.id).is_err());
    assert_ne!(b.meta_opt("cursor")?.as_deref(), Some("x"));
    b.conn.execute_batch("DROP TRIGGER reject_grant;")?;
    b.apply_remote(std::slice::from_ref(&record), "x")?;
    b.command("trash", &json!({"id":record.id,"trashed":true}))?;
    b.command("trash_delete", &json!({"id":record.id}))?;
    assert_eq!(
        sync_review::list(&b, 1, &json!({}))?["rows"],
        json!([])
    );
    Ok(())
}

#[test]
fn held_ssh_key_cannot_be_selected_implicitly_or_explicitly() -> Result<()> {
    use demand::{Session, Source};
    let (root, mut a, mut b) = pair()?;
    let key = a.command(
        "save",
        &json!({"item":{
            "kind":"rsa","name":"linked","fields":[
                {"id":"private_key","label":"Key","mode":"secret","value":"fixture"}
            ]
        }}),
    )?["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut server = tests::make_server_item("host", "fixture.invalid", "qa", "fixture-password");
    server["fields"][5]["value"] = json!("linked");
    let id = b.command("save", &json!({"item":server}))?["id"].clone();
    let grant = command(
        &mut b,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{
                "server":["host","username","password","key"],"rsa":["private_key"]
            }
        }),
    )?;
    command(
        &mut b,
        "mcp_policy_save",
        &json!({"on_demand":{"enabled":true,"supplement":true}}),
    )?;
    b.apply_remote(
        &[RemoteRecord {
            id: key.clone(),
            body: a.item_record(&key)?.1,
            version: 1,
            source: "peer".into(),
        }],
        "1",
    )?;
    let mut session = Session::default();
    let token = grant["token"].as_str().unwrap();
    for (tool, args) in [
        ("forward_ssh", json!({"item_ref":id,"command":"id"})),
        (
            "forward_ssh",
            json!({"item_ref":id,"key_item_ref":key,"command":"id"}),
        ),
        (
            "run_task",
            json!({"target":"host","goal":"qa","steps":[{"tool":"forward_ssh","command":"id"}]}),
        ),
    ] {
        let result = session.prepare(
            &mut b,
            Source::Client("Codex"),
            token,
            tool,
            &args,
            crate::vault::now(),
            root.path(),
            None,
        );
        assert!(
            result.is_err_and(|err| err.to_string() == "INACCESSIBLE"),
            "{tool}"
        );
    }
    assert_eq!(session.snapshot()["pending"], json!([]));
    Ok(())
}

#[test]
fn sync_batch_updates_each_matching_grant_once_and_keeps_final_state() -> Result<()> {
    let (_root, mut a, mut b) = pair()?;
    let mut codes = Vec::new();
    for _ in 0..3 {
        codes.push(command(
            &mut b,
            "mcp_issue",
            &json!({"type_scope":{"token":["name"]},"minutes":0}),
        )?);
    }
    command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"rsa":["name"]},"minutes":0}),
    )?;
    let revoked = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":0}),
    )?;
    command(&mut b, "mcp_revoke", &json!({"id":revoked["id"]}))?;
    let mut page = (0..100)
        .map(|i| new_token(&mut a, &format!("fixture-{i}")))
        .collect::<Result<Vec<_>>>()?;
    let deleted = page[0].id.clone();
    let body = a.seal(
        &format!("record/{deleted}"),
        &serde_json::to_vec(&json!({"type":"deleted","data":{"id":deleted}}))?,
    )?;
    page.push(RemoteRecord {
        id: deleted,
        body,
        version: 2,
        source: "peer".into(),
    });
    b.conn.execute_batch("CREATE TEMP TABLE writes(id TEXT);
        CREATE TEMP TRIGGER observe AFTER UPDATE ON grants BEGIN INSERT INTO writes(id) VALUES(NEW.id); END;")?;
    let start = std::time::Instant::now();
    b.apply_remote(&page, "scan")?;
    let elapsed = start.elapsed();
    let writes: i64 = b
        .conn
        .query_row("SELECT count(*) FROM writes", [], |row| row.get(0))?;
    assert_eq!(writes, 3);
    let start = std::time::Instant::now();
    let result = sync_review::list(&b, 1, &json!({"summary_only":true}))?;
    let summary_elapsed = start.elapsed();
    assert_eq!(result["pending"], 297);
    assert_eq!(result["items"], 99);
    b.apply_remote(&page, "replay")?;
    assert_eq!(
        b.conn
            .query_row("SELECT count(*) FROM writes", [], |row| row
                .get::<_, i64>(0))?,
        3
    );
    let start = std::time::Instant::now();
    let list = access(
        &mut b,
        codes[0]["token"].as_str().unwrap(),
        "list_authorized_items",
        &json!({}),
        crate::vault::now(),
    )?;
    eprintln!(
        "100 items, 5 codes, {writes} grant writes, receive {elapsed:?}, summary {summary_elapsed:?}, list and update last_used {:?}",
        start.elapsed()
    );
    assert_eq!(list["items"], json!([]));
    assert_eq!(
        b.conn
            .query_row("SELECT count(*) FROM writes", [], |row| row
                .get::<_, i64>(0))?,
        4
    );
    assert_eq!(
        sync_review::list(&b, 1, &json!({"summary_only":true}))?["pending"],
        297
    );
    Ok(())
}

#[test]
fn hidden_lifecycle_and_empty_fields_still_require_the_original_decision() -> Result<()> {
    let (_root, mut a, mut b) = pair()?;
    let grant = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["url"]},"minutes":0}),
    )?;
    let mut record = new_token(&mut a, "temporarily hidden")?;
    let mut item = a.command("detail", &json!({"id":record.id,"edit":true}))?;
    item["expires"] = json!(1);
    item["trashed"] = json!(true);
    a.command("save", &json!({"item":item}))?;
    record.body = a.item_record(&record.id)?.1;
    b.apply_remote(std::slice::from_ref(&record), "1")?;
    let list = |v: &Vault| sync_review::list(v, 1, &json!({}));
    assert_eq!(list(&b)?["pending"], 0);
    b.command("trash", &json!({"id":record.id,"trashed":false}))?;
    assert_eq!(list(&b)?["pending"], 0);
    let mut edit = b.command("detail", &json!({"id":record.id,"edit":true}))?;
    edit["expires"] = Value::Null;
    b.command("save", &json!({"item":edit}))?;
    let review = list(&b)?;
    assert_eq!(review["pending"], 1);
    assert_eq!(review["rows"][0]["fields"], json!([["url", false]]));
    assert_eq!(b.field(&record.id, "url")?, None);
    let token = grant["token"].as_str().unwrap();
    let entries = access(
        &mut b,
        token,
        "list_authorized_items",
        &json!({}),
        crate::vault::now(),
    )?;
    assert_eq!(entries["items"], json!([]));
    assert_eq!(
        list(&b)?["rows"][0]["review_id"],
        review["rows"][0]["review_id"]
    );
    command(
        &mut b,
        "mcp_policy_save",
        &json!({"forward":{"enabled":true}}),
    )?;
    let accept = json!({"decision":"allow","reviews":[review["rows"][0]["review_id"]]});
    assert_eq!(
        sync_review::decide(&b, 1, &accept)
            .unwrap_err()
            .to_string(),
        "SYNC_REVIEW_CHANGED"
    );
    let updated = list(&b)?;
    assert_eq!(updated["rows"][0]["isolated"], true);
    command(&mut b, "mcp_revoke", &json!({"id":grant["id"]}))?;
    assert_eq!(list(&b)?["pending"], 0);
    assert!(sync_review::decide(
        &b,
        1,
        &json!({"decision":"allow","reviews":[updated["rows"][0]["review_id"]]})
    )
    .is_err());
    Ok(())
}

#[test]
fn expired_and_legacy_grants_restore_without_implicit_permissions() -> Result<()> {
    let (_root, mut a, mut b) = pair()?;
    let record = new_token(&mut a, "remote")?;
    let old = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10}),
    )?;
    let legacy = command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":0}),
    )?;
    let tx = b.conn.unchecked_transaction()?;
    for (id, mut grant) in load_grants(&tx, &b.key, &b.id)? {
        if old["id"] == id {
            grant.expires_at = Some(1);
        }
        if legacy["id"] == id {
            grant.type_scope.clear();
            grant.scope.insert(record.id.clone(), vec!["name".into()]);
        }
        let value = serde_json::to_value(&grant)?;
        assert!(value.get("sync_holds").is_none());
        let sealed = b.seal(&format!("grant/{id}"), &serde_json::to_vec(&value)?)?;
        tx.execute("UPDATE grants SET body=?2 WHERE id=?1", params![id, sealed])?;
    }
    tx.commit()?;
    b.apply_remote(std::slice::from_ref(&record), "initial")?;
    let rows = sync_review::list(&b, 1, &json!({}))?;
    assert_eq!(rows["pending"], 1);
    assert_eq!(rows["rows"][0]["grant_id"], legacy["id"]);
    let stored = load_grants(&b.conn, &b.key, &b.id)?;
    assert!(stored
        .iter()
        .find(|(id, _)| old["id"] == *id)
        .unwrap()
        .1
        .sync_holds
        .is_empty());
    b.command("trash", &json!({"id":record.id,"trashed":true}))?;
    b.command("trash", &json!({"id":record.id,"trashed":false}))?;
    assert_eq!(
        sync_review::list(&b, 1, &json!({}))?["pending"],
        0
    );
    let rows = access(
        &mut b,
        legacy["token"].as_str().unwrap(),
        "list_authorized_items",
        &json!({}),
        crate::vault::now(),
    )?;
    assert_eq!(rows["items"], json!([]));
    Ok(())
}

#[test]
fn restore_copies_the_item_without_nearby_grants_or_note_consent() -> Result<()> {
    let (root, mut a, mut b) = pair()?;
    let record = new_token(&mut a, "for backup")?;
    command(
        &mut b,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10}),
    )?;
    b.apply_remote(std::slice::from_ref(&record), "1")?;
    let mut draft = b.command("detail", &json!({"id":record.id,"edit":true}))?;
    draft["notes_editable"] = json!(true);
    b.command("save", &json!({"item":draft}))?;
    assert!(b.notes_editable(&b.item(&record.id)?)?);
    assert_eq!(
        sync_review::list(&b, 1, &json!({}))?["pending"],
        1
    );
    let path = root.path().join("fixture.pobackup");
    b.backup(&path)?;
    let restored = crate::vault::Restore::preview(&path, "receiver-fixture-password", false)?
        .finish(&root.path().join("restored"), None)?;
    let copy = restored.item(&record.id)?;
    assert!(!restored.notes_editable(&copy)?);
    assert_eq!(copy.name, "for backup");
    assert!(load_grants(&restored.conn, &restored.key, &restored.id)?.is_empty());
    Ok(())
}
