use super::*;

const CODEX: Source = Source::Client("Codex");
const OTHER: Source = Source::Client("Antigravity");

struct Setup {
    root: tempfile::TempDir,
    vault: Vault,
    session: Session,
    now: i64,
    id: String,
}

impl Setup {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let mut vault = Vault::prepare("isolated-approval-tests")?.finish(root.path())?;
        init(&vault.conn)?;
        let id = vault.command(
            "save",
            &json!({"item":{"name":"integration","kind":"token","notes":"private-note","fields":[
                {"id":"token","label":"Token","mode":"secret","value":"private-qa-value"},
                {"id":"service","label":"Service","mode":"text","value":"synthetic-api"},
                {"id":"url","label":"URL","mode":"text","value":"https://qa.invalid"}
            ]}}),
        )?["id"]
            .as_str()
            .unwrap()
            .to_string();
        Ok(Self {
            root,
            vault,
            id,
            session: Session::default(),
            now: crate::vault::now(),
        })
    }
    fn enable(&mut self, options: Value) -> Result<()> {
        let mut p = options;
        p["enabled"] = json!(true);
        command(&mut self.vault, "mcp_policy_save", &json!({"on_demand":p}))?;
        Ok(())
    }
    fn import_root(&self) -> Result<PathBuf> {
        #[cfg(unix)]
        let root = self.root.path().canonicalize()?;
        #[cfg(windows)]
        let root = self.root.path().to_owned();
        Ok(root)
    }
    fn enable_import(&mut self, mut options: Value) -> Result<()> {
        options["allow_import"] = json!(true);
        options["import_roots"] = json!([self.import_root()?]);
        self.enable(options)
    }
    // 用模拟的两类来源验证核心边界，只核对转发计划，绝不发出远程请求。
    fn call(&mut self, source: Source, token: &str, tool: &str, args: Value) -> Result<Value> {
        match self.session.prepare(
            &mut self.vault,
            source,
            token,
            tool,
            &args,
            self.now,
            self.root.path(),
            None,
        )? {
            AccessPlan::Ready(v) | AccessPlan::Changed(v) => Ok(v),
            AccessPlan::Import(job) => {
                let values = job.read(&|id| self.session.import_active(id));
                job.finish(&self.session, &mut self.vault, values, self.now)
            }
            AccessPlan::Forward { tool, .. } => Ok(json!({"plan":tool})),
        }
    }
    fn approved_task(&mut self, args: &Value) -> Result<forward::TaskJob> {
        let AccessPlan::Forward {
            job: ForwardJob::Task(task),
            ..
        } = self.session.prepare(
            &mut self.vault,
            CODEX,
            "",
            "run_task",
            args,
            self.now,
            self.root.path(),
            None,
        )?
        else {
            panic!("expected approved task")
        };
        Ok(task)
    }
    fn decide(&mut self, id: &Value, minutes: u32, scope: &str) -> Result<()> {
        self.session.decide(
            &self.vault,
            &json!({"id":id,"approved":true,"minutes":minutes,"scope":scope}),
            "desktop",
            self.now,
        )
    }
    fn decide_import(
        &mut self,
        request: &Value,
        selected: &[usize],
        notes_editable: &[usize],
    ) -> Result<()> {
        let id = &request["approval_id"];
        let pending = self.session.snapshot();
        let row = pending["pending"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == *id)
            .expect("missing pending import");
        let mut answer = json!({
            "id":id, "approved":true, "minutes":0,
            "selected":selected, "notes_editable":notes_editable
        });
        if let Some(revision) = row["details"].get("revision") {
            answer["revision"] = revision.clone();
        }
        self.session
            .decide(&self.vault, &answer, "desktop", self.now)
    }
}

#[test]
fn discovery_is_filtered_and_expansion_never_uses_automatic_or_timed_access() -> Result<()> {
    let mut s = Setup::new()?;
    let list = "list_authorized_items";
    assert_eq!(
        s.call(CODEX, "", list, json!({})).unwrap_err().to_string(),
        "AUTH_INVALID"
    );
    s.enable(json!({"supplement":true,"hidden":["notes","url"]}))?;
    let items = s.call(CODEX, "", list, json!({}))?;
    assert_eq!(items["items"][0]["summary"]["service"], "synthetic-api");
    assert!(items["items"][0]["allowed_fields"]
        .as_array()
        .unwrap()
        .is_empty());
    for word in ["private-note", "qa.invalid", "private-qa-value"] {
        assert!(!items.to_string().contains(word));
        assert_eq!(
            s.call(CODEX, "", list, json!({"query":word}))?["items"],
            json!([])
        );
    }
    let manual = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"login":["name"]},"minutes":10}),
    )?;
    let token = manual["token"].as_str().unwrap();
    assert_eq!(s.call(CODEX, token, list, json!({}))?["items"], json!([]));
    let args = json!({"scope":"on_demand","query":"synthetic"});
    let id = s.call(CODEX, token, list, args.clone())?["approval_id"].clone();
    assert!(s.decide(&id, 1, "metadata").is_err());
    s.decide(&id, 0, "once")?;
    let mut retry = args.clone();
    retry["approval_id"] = id;
    assert_eq!(
        s.call(CODEX, token, list, retry.clone())?["items"][0]["item_ref"],
        s.id
    );
    assert_eq!(
        s.call(CODEX, token, list, retry).unwrap_err().to_string(),
        "APPROVAL_USED"
    );
    assert_eq!(
        s.call(CODEX, token, list, args.clone())?["status"],
        "pending"
    );
    command(&mut s.vault, "mcp_revoke", &json!({"id":manual["id"]}))?;
    assert_eq!(
        s.call(CODEX, token, list, args).unwrap_err().to_string(),
        "AUTH_REVOKED"
    );
    Ok(())
}

#[test]
fn plaintext_is_limited_to_approved_fields_client_and_fixed_deadline() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"read_minutes":5}))?;
    let read = "read_fields";
    let args = json!({"item_ref":s.id,"field_ids":["token"]});
    let id = s.call(CODEX, "", read, args.clone())?["approval_id"].clone();
    assert!(s.decide(&id, 6, "fields").is_err());
    s.decide(&id, 5, "fields")?;
    assert!(s
        .session
        .decide(&s.vault, &json!({"id":id,"approved":false}), "phone", s.now)
        .is_err());
    assert_eq!(
        s.call(CODEX, "", "get_approval_status", json!({"approval_id":id}))?["status"],
        "approved"
    );
    assert!(s
        .call(OTHER, "", "get_approval_status", json!({"approval_id":id}))
        .is_err());
    let mut retry = args.clone();
    retry["approval_id"] = id;
    assert_eq!(
        s.call(CODEX, "", read, retry)?["fields"]["token"]["value"],
        "private-qa-value"
    );
    assert_eq!(s.call(OTHER, "", read, args.clone())?["status"], "pending");
    assert_eq!(
        s.call(
            CODEX,
            "",
            read,
            json!({"item_ref":s.id,"field_ids":["token","service"]})
        )?["status"],
        "pending"
    );
    s.session.lock(true);
    s.now += 299;
    assert_eq!(
        s.call(CODEX, "", read, args.clone())?["fields"]["token"]["value"],
        "private-qa-value"
    );
    s.now += 1;
    assert_eq!(s.call(CODEX, "", read, args.clone())?["status"], "pending");
    s.enable(json!({"exclude_items":[s.id]}))?;
    assert!(s.call(CODEX, "", read, args).is_err());
    let audit = command(&mut s.vault, "audit", &json!({}))?.to_string();
    assert!(!audit.contains("private-qa-value"));
    Ok(())
}

#[test]
fn http_origin_method_revoke_and_forced_isolation() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"http_scope":"site"}))?;
    let tool = "forward_http";
    let args = json!({"item_ref":s.id,"url":"/a","method":"GET"});
    let id = s.call(CODEX, "", tool, args.clone())?["approval_id"].clone();
    s.decide(&id, 5, "method")?;
    let mut other = args.clone();
    other["url"] = json!("/b");
    assert_eq!(s.call(CODEX, "", tool, other.clone())?["plan"], tool);
    other["method"] = json!("POST");
    assert_eq!(s.call(CODEX, "", tool, other.clone())?["status"], "pending");
    other["url"] = json!("https://other.invalid/path");
    assert_eq!(
        s.call(CODEX, "", tool, other).unwrap_err().to_string(),
        "HOST_NOT_ALLOWED"
    );
    s.session.revoke(&s.vault, id.as_str().unwrap())?;
    assert_eq!(s.call(CODEX, "", tool, args)?["status"], "pending");
    let mut policy = load_policy(&s.vault)?;
    policy.forward.enabled = true;
    save_policy(&s.vault, &policy)?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "read_fields",
            json!({"item_ref":s.id,"field_ids":["token"]})
        )
        .unwrap_err()
        .to_string(),
        "SECRET_ISOLATED"
    );
    Ok(())
}

#[test]
fn unverified_source_cancellation_expiry_and_denial_do_not_grant_access() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"cooldown_seconds":10,"wait_seconds":2,"expires_seconds":20}))?;
    let list = "list_authorized_items";
    let src = Source::Unknown(3);
    let pending = s.call(src.clone(), "", list, json!({}))?;
    assert_eq!(pending["sync_seconds"], 2);
    let id = &pending["approval_id"];
    assert!(s.decide(id, 1, "metadata").is_err());
    assert!(s
        .call(
            src.clone(),
            "",
            "get_approval_status",
            json!({"approval_id":id,"cancel":true})
        )
        .is_err());
    assert!(s.decide(id, 0, "once").is_err());
    let pending = s.call(src.clone(), "", list, json!({}))?;
    let id = &pending["approval_id"];
    s.session.decide(
        &s.vault,
        &json!({"id":id,"approved":false,"cooldown":20}),
        "desktop",
        s.now,
    )?;
    s.now += 15;
    assert_eq!(s.call(src.clone(), "", list, json!({}))?["retry_after"], 5);
    s.now += 5;
    let next = s.call(src.clone(), "", list, json!({}))?;
    s.now += 21;
    assert!(s.decide(&next["approval_id"], 0, "once").is_err());
    assert!(s.session.permits.is_empty());
    Ok(())
}

#[test]
fn task_groups_target_lookup_fields_and_ssh_but_reviews_each_elevation() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"ask_metadata":true,"ssh_all":false,"ssh_minutes":0}))?;
    let key = s.vault.command("save", &json!({"item":{
        "name":"qa-key","kind":"rsa","fields":[
            {"id":"private_key","label":"Private Key","mode":"secret","value":"TEST-PRIVATE-KEY"}
        ]
    }}))?;
    let mut server =
        crate::grants::tests::make_server_item("staging", "192.0.2.8", "ops", "TEST-PASSWORD");
    server["fields"][5]["value"] = key["id"].clone();
    let id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let mut args = json!({
        "goal":"检查测试服务", "target":"staging",
        "steps":[
            {"tool":"read_fields","field_ids":["host","username"]},
            {"tool":"forward_ssh","command":"id"},
            {"tool":"forward_ssh","command":"sudo id"},
            {"tool":"forward_ssh","command":"pwd"},
            {"tool":"forward_ssh","command":"sudo id"}
        ]
    });
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    assert_eq!(first["status"], "pending");
    assert!(!first.to_string().contains("192.0.2.8"));
    let snapshot = s.session.snapshot();
    assert_eq!(snapshot["pending"].as_array().unwrap().len(), 1);
    let view = &snapshot["pending"][0];
    assert_eq!(view["item"], id);
    assert_eq!(view["max_minutes"], 0);
    assert_eq!(view["details"]["goal"], "检查测试服务");
    assert_eq!(
        view["details"]["steps"][0]["fields"],
        json!(["host", "username"])
    );
    assert_eq!(view["details"]["ssh"]["key_name"], "qa-key");
    assert_eq!(view["details"]["ssh"]["host"], "192.0.2.8");
    assert_eq!(view["details"]["steps"][1]["command"], "command -p id");
    assert!(view["details"]["steps"][1]["review"].is_null());
    assert_eq!(view["details"]["steps"][2]["review"], "sudo_password");
    assert_eq!(view["details"]["steps"][3]["command"], "command -p pwd");
    for expected in [
        "检查测试服务",
        "ops@192.0.2.8:22",
        "qa-key",
        "sudo id",
        "另行确认",
    ] {
        assert!(
            view["summary"].as_str().unwrap().contains(expected),
            "{expected}"
        );
    }
    for secret in ["TEST-PRIVATE-KEY", "TEST-PASSWORD"] {
        assert!(!view.to_string().contains(secret));
    }
    assert!(s.decide(&first["approval_id"], 5, "server").is_err());
    s.decide(&first["approval_id"], 0, "once")?;
    args["approval_id"] = first["approval_id"].clone();
    assert!(s.call(OTHER, "", "run_task", args.clone()).is_err());
    let mut reordered = args.clone();
    reordered["steps"].as_array_mut().unwrap().swap(1, 3);
    assert_eq!(
        s.call(CODEX, "", "run_task", reordered)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    for step in [3, 5] {
        let mut changed = args.clone();
        changed["steps"][3]["command"] = json!("date");
        assert!(s.call(CODEX, "", "run_task", changed).is_err());
        let pending = s.call(CODEX, "", "run_task", args.clone())?;
        assert_eq!(pending["status"], "pending");
        assert_ne!(pending["approval_id"], args["approval_id"]);
        assert_eq!(
            s.call(CODEX, "", "run_task", args.clone())
                .unwrap_err()
                .to_string(),
            "APPROVAL_USED"
        );
        let snapshot = s.session.snapshot();
        assert_eq!(snapshot["pending"].as_array().unwrap().len(), 1);
        let review = &snapshot["pending"][0];
        assert_eq!(review["elevation"], true);
        assert_eq!(review["sudo_password"], true);
        assert_eq!(review["details"]["command"], "sudo id");
        assert_eq!(review["details"]["step"], step);
        assert_eq!(review["max_minutes"], 0);
        s.decide(&pending["approval_id"], 0, "once")?;
        args["approval_id"] = pending["approval_id"].clone();
    }
    let task = s.approved_task(&args)?;
    let [forward::TaskStep::Read(fields), commands @ ..] = task.steps.as_slice() else {
        panic!("expected field read first")
    };
    assert_eq!(fields["host"]["value"], "192.0.2.8");
    assert_eq!(commands.len(), 4);
    for (command, expected) in
        commands
            .iter()
            .zip(["command -p id", "sudo id", "command -p pwd", "sudo id"])
    {
        let forward::TaskStep::Ssh(job) = command else {
            panic!("expected SSH command")
        };
        assert_eq!(job.command, expected);
        assert_eq!(
            job.review.as_ref().is_some_and(|r| r.sudo_args.is_some()),
            expected == "sudo id"
        );
    }
    assert_eq!(
        s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
        "APPROVAL_USED"
    );
    assert!(s.session.permits.is_empty());
    assert_eq!(
        s.call(
            CODEX,
            "",
            "forward_ssh",
            json!({"item_ref":id,"command":"pwd"})
        )?["status"],
        "pending"
    );
    let audit = command(&mut s.vault, "audit", &json!({}))?.to_string();
    assert!(audit.contains("run_task"));
    for text in [
        "TEST-PRIVATE-KEY",
        "TEST-PASSWORD",
        "sudo id",
        "检查测试服务",
    ] {
        assert!(!audit.contains(text));
    }
    Ok(())
}

#[test]
fn task_groups_container_commands_and_regular_operations_in_one_approval() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    s.vault.command("save", &json!({"item":item}))?;
    let commands = [
        "docker exec app sha256sum /app/main.py /app/lib.py",
        r#"docker inspect app --format '{{index .Config.Labels "com.example.config"}} {{.Config.WorkingDir}}'"#,
        "cd /srv/app && grep -iHE '^(PREFIX|ENABLED)=' app/.env app/.env.prod",
        "cd /srv/app && git rev-parse HEAD && git status --short && ls scripts/deploy",
        "command -v go python3 docker git gzip base64; df -h /srv; ls -d /srv/app /opt/app || true",
    ];
    let steps: Vec<_> = commands
        .iter()
        .map(|command| json!({"tool":"forward_ssh", "command":command}))
        .collect();
    let mut args = json!({"goal":"核对版本及工具", "target":"qa", "steps":steps});
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    let view = &s.session.snapshot()["pending"][0];
    let steps = view["details"]["steps"].as_array().unwrap();
    assert_eq!(
        steps.iter().map(|step| &step["review"]).collect::<Vec<_>>(),
        [
            "container",
            "container",
            "standard",
            "standard",
            "deployment"
        ]
    );
    assert!(steps.iter().all(|step| step["separate"] == false));
    assert!(!view["summary"].as_str().unwrap().contains("另行确认"));
    assert!(!view.to_string().contains("TEST-PASSWORD"));
    s.decide(&first["approval_id"], 0, "once")?;
    args["approval_id"] = first["approval_id"].clone();
    let mut changed = args.clone();
    changed["steps"][2]["command"] = json!("rm /srv/app/main.py");
    assert_eq!(
        s.call(CODEX, "", "run_task", changed)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    let task = s.approved_task(&args)?;
    assert_eq!(task.steps.len(), commands.len());
    for (step, expected) in task.steps.iter().zip(commands) {
        let forward::TaskStep::Ssh(job) = step else {
            panic!("expected an SSH step")
        };
        assert_eq!(job.command, expected);
    }
    assert!(s.session.permits.is_empty());
    Ok(())
}

#[test]
fn task_only_reviews_security_boundaries_even_in_routine_contexts() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    s.vault.command("save", &json!({"item":item}))?;
    let commands = [
        "docker compose up -d",
        "redis-cli ping",
        "cd /opt/app && ./deploy.sh",
        "cp ~/app.conf ~/.ssh/config",
        "cd /home/ops/app && ./custom-tool check",
        "docker exec app sh -c 'sudo id'",
        "mysql -e 'CREATE USER qa'",
        "docker run --privileged example",
        "cd /opt/app && echo on > /etc/app.conf",
        "arbitrary-tool --flag",
    ];
    let steps: Vec<_> = commands
        .iter()
        .map(|command| json!({"tool":"forward_ssh","command":command}))
        .collect();
    let mut args = json!({"goal":"只读检查，无需复核", "target":"qa", "steps":steps});
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    let view = &s.session.snapshot()["pending"][0];
    let entries = view["details"]["steps"].as_array().unwrap();
    let separate: Vec<_> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, step)| (step["separate"] == true).then_some(i + 1))
        .collect();
    assert_eq!(separate, [4, 6, 7, 8, 9]);
    assert_eq!(entries[0]["review"], "container");
    assert_eq!(entries[1]["review"], "middleware");
    assert_eq!(entries[2]["review"], "deployment");
    assert_eq!(entries[4]["review"], "home");
    assert_eq!(entries[9]["review"], "standard");
    assert!(!view.to_string().contains("TEST-PASSWORD"));
    s.decide(&first["approval_id"], 0, "once")?;
    args["approval_id"] = first["approval_id"].clone();
    for (step, reason) in [
        (4, "credentials"),
        (6, "switch_user"),
        (7, "middleware_access"),
        (8, "host_access"),
        (9, "system_path"),
    ] {
        let pending = s.call(CODEX, "", "run_task", args.clone())?;
        assert_eq!(pending["status"], "pending");
        let review = &s.session.snapshot()["pending"][0];
        assert_eq!(review["details"]["step"], step);
        assert_eq!(review["details"]["reasons"], json!([reason]));
        assert_eq!(review["details"]["command"], commands[step - 1]);
        assert_eq!(review["scopes"], json!(["once"]));
        assert_eq!(review["sudo_password"], false);
        assert_eq!(review["elevation"], step == 6);
        s.decide(&pending["approval_id"], 0, "once")?;
        args["approval_id"] = pending["approval_id"].clone();
    }
    assert_eq!(s.approved_task(&args)?.steps.len(), commands.len());
    assert!(s.session.permits.is_empty());
    Ok(())
}

#[test]
fn task_keeps_the_approving_phone_through_desktop_elevation() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"phone":{"id":"phone","box_pk":"fixture","sign_pk":"fixture"}}))?;
    s.session.mobile_peers.insert("phone".into());
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let mut args = json!({"goal":"核对账号","item_ref":id,"steps":[
        {"tool":"forward_ssh","command":"id"},
        {"tool":"forward_ssh","command":"sudo id"}
    ]});
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    s.session.decide(
        &s.vault,
        &json!({"id":first["approval_id"],"approved":true,"minutes":0}),
        "phone",
        s.now,
    )?;
    args["approval_id"] = first["approval_id"].clone();
    let sudo = s.call(CODEX, "", "run_task", args.clone())?;
    s.decide(&sudo["approval_id"], 0, "once")?;
    args["approval_id"] = sudo["approval_id"].clone();
    s.session.disconnect_mobile(Some("phone"));
    assert_eq!(
        s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
        "APPROVAL_EXPIRED"
    );
    Ok(())
}

#[test]
fn task_and_single_http_respect_the_same_item_capabilities_with_manual_access() -> Result<()> {
    let mut s = Setup::new()?;
    command(
        &mut s.vault,
        "mcp_policy_save",
        &json!({"forward":{"allow_unpinned_hosts":true}}),
    )?;
    let key = s.vault.command(
        "save",
        &json!({"item":{"kind":"rsa","name":"qa-key","fields":[
            {"id":"private_key","label":"Private Key","mode":"secret","value":"QA-KEY"}
        ]}}),
    )?;
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{"rsa":["private_key"]}
        }),
    )?;
    let code = grant["token"].as_str().unwrap();
    let task = json!({"goal":"检查服务","item_ref":key["id"],"steps":[
        {"tool":"forward_http","method":"GET","url":"https://qa.invalid/"}
    ]});
    let single = json!({"item_ref":key["id"],"method":"GET","url":"https://qa.invalid/"});
    for (tool, args) in [("run_task", task), ("forward_http", single)] {
        assert_eq!(
            s.call(CODEX, code, tool, args).unwrap_err().to_string(),
            "UNSUPPORTED_PROTOCOL"
        );
    }
    Ok(())
}

#[test]
fn task_denial_cools_down_the_same_elevation_without_blocking_normal_ssh() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"cooldown_seconds":10}))?;
    let server = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    let id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let mut args = json!({"goal":"核对账号","target":"qa.invalid","steps":[
        {"tool":"forward_ssh","command":"id"},
        {"tool":"forward_ssh","command":"sudo id"}
    ]});
    let original = args.clone();
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    s.decide(&first["approval_id"], 0, "once")?;
    args["approval_id"] = first["approval_id"].clone();
    let second = s.call(CODEX, "", "run_task", args.clone())?;
    args["approval_id"] = second["approval_id"].clone();
    s.session.decide(
        &s.vault,
        &json!({"id":second["approval_id"],"approved":false}),
        "desktop",
        s.now,
    )?;
    assert_eq!(
        s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
        "APPROVAL_DENIED"
    );
    assert_eq!(
        s.call(CODEX, "", "run_task", original.clone())?["error"],
        "APPROVAL_COOLDOWN"
    );
    let sudo = json!({"item_ref":id,"command":"sudo id"});
    assert_eq!(
        s.call(CODEX, "", "forward_ssh", sudo.clone())?["error"],
        "APPROVAL_COOLDOWN"
    );
    assert!(s.session.snapshot()["pending"]
        .as_array()
        .unwrap()
        .is_empty());
    let plain =
        json!({"goal":"核对账号","item_ref":id,"steps":[{"tool":"forward_ssh","command":"id"}]});
    assert_eq!(s.call(CODEX, "", "run_task", plain)?["status"], "pending");
    let regular = json!({"goal":"检查应用", "item_ref":id, "steps":[
        {"tool":"forward_ssh", "command":"docker ps"},
        {"tool":"forward_ssh", "command":"cd /opt/web && ./check"},
    ]});
    assert_eq!(s.call(CODEX, "", "run_task", regular)?["status"], "pending");
    assert_eq!(
        s.call(
            CODEX,
            "",
            "forward_ssh",
            json!({"item_ref":id,"command":"redis-cli ping"})
        )?["status"],
        "pending"
    );
    s.now += 10;
    let single = s.call(CODEX, "", "forward_ssh", sudo.clone())?;
    s.decide(&single["approval_id"], 0, "once")?;
    let review = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":id,"command":"sudo id","approval_id":single["approval_id"]}),
    )?;
    s.session.decide(
        &s.vault,
        &json!({"id":review["approval_id"],"approved":false}),
        "desktop",
        s.now,
    )?;
    assert_eq!(
        s.call(CODEX, "", "run_task", original)?["error"],
        "APPROVAL_COOLDOWN"
    );
    Ok(())
}

#[test]
fn task_rejects_ambiguous_targets_hidden_data_and_out_of_scope_steps_before_prompting() -> Result<()>
{
    let mut s = Setup::new()?;
    s.enable(json!({"hidden":["host","notes"]}))?;
    let item = crate::grants::tests::make_server_item("qa", "192.0.2.9", "ops", "TEST-PASSWORD");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let other =
        crate::grants::tests::make_server_item("other", "192.0.2.10", "ops", "TEST-PASSWORD");
    s.vault.command("save", &json!({"item":other}))?;
    let step = json!({"tool":"forward_ssh","command":"pwd"});
    for args in [
        json!({"goal":" ","target":"qa","steps":[step]}),
        json!({"goal":"x","target":"qa","steps":[]}),
        json!({"goal":"x","target":"qa","steps":vec![step.clone();17]}),
        json!({"goal":"x","target":"qa","item_ref":id,"steps":[step]}),
        json!({"goal":"x","target":"qa","steps":[step,{"tool":"save_category","name":"x"}]}),
        json!({"goal":"x","item_ref":id,"steps":[{"tool":"forward_ssh","item_ref":id,"command":"id"}]}),
        json!({"goal":"x","item_ref":id,"steps":[{"tool":"forward_ssh","command":"id","approval_id":"other"}]}),
        json!({"goal":"x","item_ref":id,"steps":[{"tool":"forward_ssh","command":"id","timeout_secs":-1}]}),
        json!({"goal":"x","item_ref":id,"steps":[{"tool":"read_fields","field_ids":[]}]}),
    ] {
        assert_eq!(
            s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
            "INVALID_REQUEST"
        );
    }
    // 两个服务器的别名相同，隐藏地址也不能用来定位。
    for target in ["prod-alias", "192.0.2.9", "absent"] {
        let args = json!({"goal":"查看目录","target":target,"steps":[step]});
        assert_eq!(
            s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
            "INACCESSIBLE"
        );
    }
    for (key, error) in [("host", "INACCESSIBLE"), ("password", "SECRET_ISOLATED")] {
        let args = json!({"goal":"查看目录","item_ref":id,"steps":[step,{"tool":"read_fields","field_ids":[key]}]});
        assert_eq!(
            s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
            error
        );
    }
    let server = crate::grants::tests::make_server_item(
        "long-password",
        "qa.invalid",
        "ops",
        &"x".repeat(1024),
    );
    let invalid = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let args = json!({"goal":"核对账号","item_ref":invalid,"steps":[step,{"tool":"forward_ssh","command":"sudo id"}]});
    assert_eq!(
        s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
        "INVALID_REQUEST"
    );
    let args = json!({"goal":"查看目录","item_ref":id,"steps":[step]});
    assert!(s.session.requests.is_empty());
    assert_eq!(
        s.call(CODEX, "", "run_task", args.clone())?["status"],
        "pending"
    );
    s.enable(json!({"exclude_items":[id]}))?;
    assert_eq!(
        s.call(CODEX, "", "run_task", args).unwrap_err().to_string(),
        "INACCESSIBLE"
    );
    Ok(())
}

#[test]
fn task_binds_the_key_revision_and_stops_on_cancellation_lock_or_expiry() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let key = s.vault.command(
        "save",
        &json!({"item":{"name":"test-key","kind":"rsa","fields":[
            {"id":"private_key","label":"Private Key","mode":"secret","value":"QA-KEY-ORIGINAL"}
        ]}}),
    )?["id"]
        .clone();
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let args = json!({"goal":"查看账号","item_ref":id,"key_item_ref":key,
        "steps":[{"tool":"forward_ssh","command":"id"},{"tool":"forward_ssh","command":"pwd"}]});
    let approve = |s: &mut Setup| -> Result<Value> {
        let mut retry = args.clone();
        retry["approval_id"] = s.call(CODEX, "", "run_task", args.clone())?["approval_id"].clone();
        s.decide(&retry["approval_id"], 0, "once")?;
        Ok(retry)
    };
    let retry = approve(&mut s)?;
    let mut edited = s.vault.command("detail", &json!({"id":key,"edit":true}))?;
    edited["fields"][0]["value"] = json!("QA-KEY-CHANGED");
    s.vault.command("save", &json!({"item":edited}))?;
    assert_eq!(
        s.call(CODEX, "", "run_task", retry.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );

    let retry = approve(&mut s)?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "get_approval_status",
            json!({"approval_id":retry["approval_id"],"cancel":true})
        )
        .unwrap_err()
        .to_string(),
        "APPROVAL_CANCELLED"
    );
    assert_eq!(
        s.call(CODEX, "", "run_task", retry)
            .unwrap_err()
            .to_string(),
        "APPROVAL_CANCELLED"
    );

    let retry = approve(&mut s)?;
    s.now += 61;
    assert_eq!(
        s.call(CODEX, "", "run_task", retry)
            .unwrap_err()
            .to_string(),
        "APPROVAL_EXPIRED"
    );

    let retry = approve(&mut s)?;
    let task = s.approved_task(&retry)?;
    assert!(task.access.active());
    s.session.lock(true);
    assert!(!task.access.active());

    let retry = approve(&mut s)?;
    let task = s.approved_task(&retry)?;
    assert!(task.access.active());
    s.session.invalidate_item(key.as_str().unwrap());
    assert!(!task.access.active());
    Ok(())
}

#[test]
fn task_manual_code_never_expands_scope_or_skips_ssh_review() -> Result<()> {
    let mut s = Setup::new()?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let issued = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{"server":["host","username","password"]}
        }),
    )?;
    let token = issued["token"].as_str().unwrap();
    let mut args = json!({"goal":"查看主机","item_ref":id,"steps":[
        {"tool":"read_fields","field_ids":["host"]},{"tool":"forward_ssh","command":"id"}
    ]});
    assert_eq!(
        s.call(CODEX, token, "run_task", args.clone())?["plan"],
        "run_task"
    );
    let mut routine = json!({"goal":"部署应用", "item_ref":id, "steps":[
        {"tool":"forward_ssh","command":"cd /opt/app && ./deploy"},
        {"tool":"forward_ssh","command":"docker compose restart"},
        {"tool":"forward_ssh","command":"redis-cli ping"},
    ]});
    let approval = s.call(CODEX, token, "run_task", routine.clone())?;
    let view = &s.session.snapshot()["pending"][0];
    assert_eq!(view["details"]["kind"], "task");
    assert!(view["details"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["separate"] == false));
    s.decide(&approval["approval_id"], 0, "once")?;
    routine["approval_id"] = approval["approval_id"].clone();
    assert_eq!(
        s.call(CODEX, token, "run_task", routine)?["plan"],
        "run_task"
    );
    args["steps"][0]["field_ids"] = json!(["port"]);
    assert_eq!(
        s.call(CODEX, token, "run_task", args.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    args["steps"][0]["field_ids"] = json!(["host"]);
    args["steps"][1]["command"] = json!("id && sudo id");
    let request = s.call(CODEX, token, "run_task", args.clone())?;
    let view = s
        .session
        .view(request["approval_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(view["unverified_command"], false);
    assert_eq!(view["elevation"], true);
    assert_eq!(view["sudo_password"], false);
    s.decide(&request["approval_id"], 0, "once")?;
    args["approval_id"] = request["approval_id"].clone();
    command(&mut s.vault, "mcp_pause", &json!({"id":issued["id"]}))?;
    assert_eq!(
        s.call(CODEX, token, "run_task", args)
            .unwrap_err()
            .to_string(),
        "AUTH_PAUSED"
    );
    Ok(())
}

#[test]
fn task_http_uses_one_filtered_preview_and_stops_at_the_failed_step() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
    };

    let mut s = Setup::new()?;
    s.enable(json!({"ask_metadata":true,"hidden":["url"]}))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let mut item = s.vault.command("detail", &json!({"id":s.id,"edit":true}))?;
    item["fields"][2]["value"] = json!(url);
    s.vault.command("save", &json!({"item":item}))?;
    let mut args = json!({"goal":"检查应用状态","target":"integration","steps":[
        {"tool":"read_fields","field_ids":["service"]},
        {"tool":"forward_http","method":"GET","url":"/health?token=QUERY-QA"},
        {"tool":"forward_http","method":"GET","url":"/version"},
        {"tool":"forward_http","method":"GET","url":"/never"}
    ]});
    let mut other = args.clone();
    other["steps"][1]["url"] = json!("https://other.invalid/");
    assert_eq!(
        s.call(CODEX, "", "run_task", other)
            .unwrap_err()
            .to_string(),
        "HOST_NOT_ALLOWED"
    );
    let mut malformed = args.clone();
    malformed["steps"][3]["headers"] = json!({"X-Check":"bad\r\nvalue"});
    assert_eq!(
        s.call(CODEX, "", "run_task", malformed)
            .unwrap_err()
            .to_string(),
        "INVALID_REQUEST"
    );
    assert!(s.session.snapshot()["pending"]
        .as_array()
        .unwrap()
        .is_empty());
    let first = s.call(CODEX, "", "run_task", args.clone())?;
    let snapshot = s.session.snapshot();
    assert_eq!(snapshot["pending"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["pending"][0]["details"]["steps"][1]["origin"], url);
    for secret in ["private-qa-value", "QUERY-QA"] {
        assert!(!snapshot.to_string().contains(secret));
    }
    s.decide(&first["approval_id"], 0, "once")?;
    args["approval_id"] = first["approval_id"].clone();
    let mut changed = args.clone();
    changed["steps"][2]["method"] = json!("DELETE");
    assert_eq!(
        s.call(CODEX, "", "run_task", changed)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    let job = ForwardJob::Task(s.approved_task(&args)?);
    let server = std::thread::spawn(move || -> Result<()> {
        for (path, status) in [
            ("/health?token=QUERY-QA", "200 OK"),
            ("/version", "503 Unavailable"),
        ] {
            let (mut socket, _) = listener.accept()?;
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
            let mut auth = false;
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                    break;
                }
                auth |= line.eq_ignore_ascii_case("Authorization: Bearer private-qa-value\r\n");
            }
            assert!(auth);
            let body = "private-qa-value";
            write!(
                socket,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
        }
        Ok(())
    });
    let result = forward::execute(job);
    assert_eq!(forward_outcome(&result), "failed");
    let result = result?;
    assert_eq!(result["error"], "TASK_STEP_FAILED");
    assert_eq!(result["failed_step"], 3);
    assert_eq!(result["results"].as_array().unwrap().len(), 3);
    assert_eq!(
        result["results"][0]["fields"]["service"]["value"],
        "synthetic-api"
    );
    assert_eq!(result["results"][1]["status"], 200);
    assert_eq!(result["results"][2]["status"], 503);
    assert!(!result.to_string().contains("private-qa-value"));
    assert!(!result.to_string().contains("127.0.0.1"));
    server.join().unwrap()?;
    Ok(())
}

#[test]
fn ssh_exact_command_and_server_limits() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item =
        crate::grants::tests::make_server_item("server", "qa.invalid", "qa", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let mut args = json!({"item_ref":id,"command":"whoami"});
    for timeout in [json!(null), json!("15"), json!(4), json!(121)] {
        let mut invalid = args.clone();
        invalid["timeout_secs"] = timeout;
        assert_eq!(
            s.call(CODEX, "", tool, invalid).unwrap_err().to_string(),
            "INVALID_REQUEST"
        );
    }
    let first = s.call(CODEX, "", tool, args.clone())?;
    s.decide(&first["approval_id"], 5, "exact")?;
    assert_eq!(s.call(CODEX, "", tool, args.clone())?["plan"], tool);
    args["command"] = json!("pwd");
    let second = s.call(CODEX, "", tool, args.clone())?;
    assert_eq!(second["status"], "pending");
    s.decide(&second["approval_id"], 5, "server")?;
    args["command"] = json!("date");
    assert_eq!(s.call(CODEX, "", tool, args.clone())?["plan"], tool);
    s.session.lock(false);
    assert_eq!(s.call(CODEX, "", tool, args)?["status"], "pending");
    Ok(())
}

#[test]
fn ssh_queries_need_one_exact_decision_without_extending_server_or_manual_grants() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "TEST-PASSWORD");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let query = "cd /srv/app && grep -n 'enabled' config | head";
    let mut single = json!({"item_ref":id, "command":query});
    let request = s.call(CODEX, "", "forward_ssh", single.clone())?;
    let view = &s.session.snapshot()["pending"][0];
    assert_eq!(view["details"]["review"], "standard");
    assert_eq!(view["details"]["command"], query);
    assert_eq!(view["elevation"], false);
    assert_eq!(view["unverified_command"], false);
    assert_eq!(view["sudo_password"], false);
    assert!(s.decide(&request["approval_id"], 5, "server").is_err());
    s.decide(&request["approval_id"], 0, "once")?;
    single["approval_id"] = request["approval_id"].clone();
    let mut changed = single.clone();
    changed["command"] = json!("cd /srv/app && grep -n 'other' config | head");
    assert_eq!(
        s.call(CODEX, "", "forward_ssh", changed)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(
        s.call(CODEX, "", "forward_ssh", single.clone())?["plan"],
        "forward_ssh"
    );
    assert_eq!(
        s.call(CODEX, "", "forward_ssh", single)
            .unwrap_err()
            .to_string(),
        "APPROVAL_USED"
    );
    let task = json!({"goal":"检查配置", "item_ref":id, "steps":[
        {"tool":"forward_ssh", "command":query},
        {"tool":"forward_ssh", "command":"stat /srv/app"}
    ]});
    let first = s.call(CODEX, "", "run_task", task.clone())?;
    s.decide(&first["approval_id"], 0, "once")?;
    let mut retry = task.clone();
    retry["approval_id"] = first["approval_id"].clone();
    assert_eq!(s.approved_task(&retry)?.steps.len(), 2);
    assert!(s.session.permits.is_empty());

    // 手动码没有批准原文。多条普通操作合并为一份仅本次有效的清单。
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"mode":"forward","minutes":10,"type_scope":{"server":["host","username","password"]}}),
    )?;
    let token = grant["token"].as_str().unwrap();
    let mut retry = task.clone();
    let request = s.call(CODEX, token, "run_task", retry.clone())?;
    assert_eq!(request["status"], "pending");
    let view = &s.session.snapshot()["pending"][0];
    assert_eq!(view["details"]["kind"], "task");
    assert_eq!(view["details"]["steps"].as_array().unwrap().len(), 2);
    assert_eq!(view["max_minutes"], 0);
    s.decide(&request["approval_id"], 0, "once")?;
    retry["approval_id"] = request["approval_id"].clone();
    assert_eq!(s.call(CODEX, token, "run_task", retry)?["plan"], "run_task");

    let denied = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":id, "command":query}),
    )?;
    s.session.decide(
        &s.vault,
        &json!({"id":denied["approval_id"], "approved":false}),
        "desktop",
        s.now,
    )?;
    assert_eq!(
        s.call(CODEX, "", "run_task", task)?["error"],
        "APPROVAL_COOLDOWN"
    );
    Ok(())
}

#[test]
fn ssh_elevation_needs_a_separate_once_only_decision_even_with_server_access() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let args = json!({"item_ref":id,"command":"sudo -u backup id"});
    let first = s.call(CODEX, "", tool, args.clone())?;
    assert_eq!(
        s.session
            .view(first["approval_id"].as_str().unwrap())
            .unwrap()["sudo_password"],
        false
    );
    s.decide(&first["approval_id"], 5, "server")?;
    let mut retry = args.clone();
    retry["approval_id"] = first["approval_id"].clone();
    let second = s.call(CODEX, "", tool, retry.clone())?;
    assert_eq!(second["status"], "pending");
    assert_ne!(first["approval_id"], second["approval_id"]);
    assert_eq!(
        s.call(CODEX, "", tool, retry.clone())
            .unwrap_err()
            .to_string(),
        "APPROVAL_USED"
    );
    let approval = &second["approval_id"];
    let view = s.session.view(approval.as_str().unwrap()).unwrap();
    assert_eq!(view["elevation"], true);
    assert_eq!(view["sudo_password"], true);
    assert!(!second.to_string().contains("sudo_password"));
    assert_eq!(view["max_minutes"], 0);
    assert_eq!(view["scopes"], json!(["once"]));
    let summary = view["summary"].as_str().unwrap();
    assert!(summary.contains("代填服务器密码"));
    assert!(summary.contains("ops@qa.invalid:22") && summary.contains("sudo -u backup id"));
    assert!(!summary.contains("qa-only-fixture"));
    assert!(s.decide(approval, 1, "server").is_err());
    retry["approval_id"] = approval.clone();
    assert!(s.call(CODEX, "", tool, retry.clone()).is_err());
    s.decide(approval, 0, "once")?;
    assert!(s.call(OTHER, "", tool, retry.clone()).is_err());
    let mut changed = retry.clone();
    changed["command"] = json!("sudo id");
    assert!(s.call(CODEX, "", tool, changed).is_err());
    assert_eq!(s.call(CODEX, "", tool, retry.clone())?["plan"], tool);
    assert_eq!(
        s.call(CODEX, "", tool, retry).unwrap_err().to_string(),
        "APPROVAL_USED"
    );
    for (command, elevated) in [
        ("sudo -u backup id", true),
        ("id;doas id", true),
        ("./report", false),
        ("ls | head", false),
        ("su -c id", true),
        ("/usr/bin/pkexec id", true),
    ] {
        let pending = s.call(CODEX, "", tool, json!({"item_ref":id,"command":command}))?;
        assert_eq!(pending["status"], "pending");
        let view = s
            .session
            .view(pending["approval_id"].as_str().unwrap())
            .unwrap();
        assert_eq!(view["command_review"], true, "{command}");
        assert_eq!(view["elevation"], elevated, "{command}");
        assert_eq!(view["max_minutes"], 0);
        assert_eq!(view["scopes"], json!(["once"]));
    }
    assert_eq!(
        s.call(CODEX, "", tool, json!({"item_ref":id,"command":"pwd"}))?["plan"],
        tool
    );
    let audit = command(&mut s.vault, "audit", &json!({}))?.to_string();
    assert!(!audit.contains("sudo -u backup") && !audit.contains("qa-only-fixture"));
    Ok(())
}

#[test]
fn ssh_elevation_is_bound_to_the_live_grant_and_server_revision() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let args = json!({"item_ref":id,"command":"sudo id"});
    let mut retry = args.clone();
    let first = s.call(CODEX, "", tool, args.clone())?;
    s.decide(&first["approval_id"], 1, "server")?;
    let pending = s.call(CODEX, "", tool, args.clone())?;
    s.session
        .revoke(&s.vault, first["approval_id"].as_str().unwrap())?;
    assert_eq!(
        s.decide(&pending["approval_id"], 0, "once")
            .unwrap_err()
            .to_string(),
        "APPROVAL_EXPIRED"
    );

    let first = s.call(CODEX, "", tool, args.clone())?;
    s.decide(&first["approval_id"], 1, "exact")?;
    s.now += 55;
    let pending = s.call(CODEX, "", tool, args.clone())?;
    s.decide(&pending["approval_id"], 0, "once")?;
    retry["approval_id"] = pending["approval_id"].clone();
    s.now += 5;
    assert_eq!(
        s.call(CODEX, "", tool, retry.clone())
            .unwrap_err()
            .to_string(),
        "APPROVAL_EXPIRED"
    );

    let first = s.call(CODEX, "", tool, args)?;
    s.decide(&first["approval_id"], 0, "once")?;
    retry["approval_id"] = first["approval_id"].clone();
    let pending = s.call(CODEX, "", tool, retry.clone())?;
    s.decide(&pending["approval_id"], 0, "once")?;
    retry["approval_id"] = pending["approval_id"].clone();
    let mut item = s.vault.command("detail", &json!({"id":id,"edit":true}))?;
    item["fields"][0]["value"] = json!("other.invalid");
    s.vault.command("save", &json!({"item":item}))?;
    assert_eq!(
        s.call(CODEX, "", tool, retry).unwrap_err().to_string(),
        "INACCESSIBLE"
    );
    Ok(())
}

#[test]
fn ssh_elevation_cooldown_and_cancellation_do_not_authorize_or_block_plain_ssh() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"cooldown_seconds":10}))?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let args = json!({"item_ref":id,"command":"sudo id"});
    let src = Source::Unknown(17);
    for cancel in [true, false] {
        let base = s.call(src.clone(), "", tool, args.clone())?;
        s.decide(&base["approval_id"], 0, "once")?;
        let mut retry = args.clone();
        retry["approval_id"] = base["approval_id"].clone();
        let pending = s.call(src.clone(), "", tool, retry.clone())?;
        let confirm = &pending["approval_id"];
        retry["approval_id"] = confirm.clone();
        if cancel {
            s.decide(confirm, 0, "once")?;
            assert_eq!(
                s.call(
                    src.clone(),
                    "",
                    "get_approval_status",
                    json!({"approval_id":confirm,"cancel":true})
                )
                .unwrap_err()
                .to_string(),
                "APPROVAL_CANCELLED"
            );
        } else {
            s.session.decide(
                &s.vault,
                &json!({"id":confirm,"approved":false}),
                "desktop",
                s.now,
            )?;
        }
        assert!(s.call(src.clone(), "", tool, retry).is_err());
    }
    assert_eq!(
        s.call(src.clone(), "", tool, args)?["error"],
        "APPROVAL_COOLDOWN"
    );
    assert_eq!(s.session.snapshot()["pending"], json!([]));
    assert_eq!(
        s.call(src, "", tool, json!({"item_ref":id,"command":"id"}))?["status"],
        "pending"
    );
    Ok(())
}

#[test]
fn manual_ssh_cannot_skip_elevation_or_expand_its_scope_when_demand_is_off() -> Result<()> {
    let mut s = Setup::new()?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{"server":["host","username","password"]}
        }),
    )?;
    let token = grant["token"].as_str().unwrap();
    let mut args = json!({"item_ref":id,"command":"sudo id"});
    assert!(prepare_access(&mut s.vault, token, tool, &args, s.now, s.root.path(), None).is_err());
    assert_eq!(
        s.call(CODEX, token, tool, json!({"item_ref":id,"command":"id"}))?["plan"],
        tool
    );
    assert!(s
        .call(
            CODEX,
            token,
            tool,
            json!({"item_ref":s.id,"command":"sudo id"})
        )
        .is_err());
    let pending = s.call(CODEX, token, tool, args.clone())?;
    assert_eq!(pending["status"], "pending");
    let approval = &pending["approval_id"];
    s.decide(approval, 0, "once")?;
    args["approval_id"] = approval.clone();
    assert!(s.call(CODEX, "", tool, args.clone()).is_err());
    assert_eq!(s.call(CODEX, token, tool, args.clone())?["plan"], tool);
    assert_eq!(
        s.call(CODEX, token, tool, args.clone())
            .unwrap_err()
            .to_string(),
        "APPROVAL_USED"
    );
    let plain = json!({"item_ref":id,"command":"sudo id"});
    let denied = s.call(CODEX, token, tool, plain.clone())?;
    s.session.decide(
        &s.vault,
        &json!({"id":denied["approval_id"],"approved":false}),
        "desktop",
        s.now,
    )?;
    args["approval_id"] = denied["approval_id"].clone();
    assert_eq!(
        s.call(CODEX, token, tool, args).unwrap_err().to_string(),
        "APPROVAL_DENIED"
    );
    assert_eq!(
        s.call(CODEX, token, tool, plain)?["error"],
        "APPROVAL_COOLDOWN"
    );
    assert_eq!(
        s.call(CODEX, token, tool, json!({"item_ref":id,"command":"id"}))?["plan"],
        tool
    );
    Ok(())
}

#[test]
fn ssh_pending_and_running_commands_stop_with_the_controlling_grant() -> Result<()> {
    let mut s = Setup::new()?;
    let item = crate::grants::tests::make_server_item("qa", "qa.invalid", "ops", "qa-only-fixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let tool = "forward_ssh";
    let issued = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{"server":["host","username","password"]}
        }),
    )?;
    let token = issued["token"].as_str().unwrap();
    let mut args = json!({"item_ref":id, "command":"./report"});
    let pending = s.call(CODEX, token, tool, args.clone())?;
    let approval = &pending["approval_id"];
    let view = s.session.view(approval.as_str().unwrap()).unwrap();
    assert_eq!(view["unverified_command"], false);
    assert!(view["summary"].as_str().unwrap().contains("常规命令"));
    assert_eq!(view["max_minutes"], 0);
    assert!(!view.to_string().contains("qa-only-fixture"));
    s.decide(approval, 0, "once")?;
    args["approval_id"] = approval.clone();
    let plan = s.session.prepare(
        &mut s.vault,
        CODEX,
        token,
        tool,
        &args,
        s.now,
        s.root.path(),
        None,
    )?;
    let AccessPlan::Forward {
        job: ForwardJob::Ssh(job),
        ..
    } = plan
    else {
        panic!("no SSH plan")
    };
    let guard = job.access;
    assert!(guard.active());
    assert!(guard.expires.is_some());
    let mut expired = guard.clone();
    expired.expires = Some(crate::vault::now());
    assert!(!expired.active());
    s.session.invalidate_grant(issued["id"].as_str().unwrap());
    assert!(!guard.active());

    s.enable(json!({}))?;
    let simple = json!({"item_ref":id,"command":"id"});
    assert!(s
        .call(Source::Unknown(0), token, tool, simple.clone())
        .is_err());
    assert!(prepare_access(
        &mut s.vault,
        token,
        tool,
        &simple,
        s.now,
        s.root.path(),
        None
    )
    .is_err());
    for lock in [false, true] {
        let access = s.call(CODEX, "", tool, simple.clone())?;
        s.decide(&access["approval_id"], 5, "server")?;
        let mut elevated = json!({"item_ref":id,"command":"sudo id"});
        let pending = s.call(CODEX, "", tool, elevated.clone())?;
        s.decide(&pending["approval_id"], 0, "once")?;
        elevated["approval_id"] = pending["approval_id"].clone();
        let plan = s.session.prepare(
            &mut s.vault,
            CODEX,
            "",
            tool,
            &elevated,
            s.now,
            s.root.path(),
            None,
        )?;
        let AccessPlan::Forward {
            job: ForwardJob::Ssh(job),
            ..
        } = plan
        else {
            panic!("no SSH plan")
        };
        let guard = job.access;
        assert!(guard.active());
        assert_eq!(guard.expires, Some(s.now + 300));
        if lock {
            s.session.lock(true);
        } else {
            s.session
                .revoke(&s.vault, access["approval_id"].as_str().unwrap())?;
        }
        assert!(!guard.active());
    }
    Ok(())
}

#[test]
fn encrypted_revision_prevents_reusing_a_grant_after_exclusion_and_restore() -> Result<()> {
    let mut s = Setup::new()?;
    let category = s
        .vault
        .command("category_save", &json!({"name":"Excluded"}))?["id"]
        .clone();
    s.enable(json!({"exclude_categories":[category],"read_minutes":5}))?;
    let args = json!({"item_ref":s.id,"field_ids":["service"]});
    let req = s.call(CODEX, "", "read_fields", args.clone())?;
    s.decide(&req["approval_id"], 5, "fields")?;
    let mut item = s.vault.item(&s.id)?;
    item.category = Some(category.as_str().unwrap().into());
    s.vault.command("save", &json!({"item":item}))?;
    assert_eq!(
        s.call(CODEX, "", "read_fields", args.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    item.category = None;
    s.vault.command("save", &json!({"item":item}))?;
    assert_eq!(s.call(CODEX, "", "read_fields", args)?["status"], "pending");
    Ok(())
}

#[test]
fn request_preview_does_not_reveal_secrets_and_http_is_independent() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let list = s.call(CODEX, "", "list_authorized_items", json!({}))?;
    assert_eq!(list["mode"], "on_demand");
    assert_eq!(list["forwarding"]["allow_http"], true);
    let args = json!({"item_ref":s.id,"method":"POST","url":"/action?token=hidden-query","body":{"action":"publish","password":"hidden-password"},"headers":{"Authorization":"hidden-header"}});
    let req = s.call(CODEX, "", "forward_http", args.clone())?;
    let summary = s
        .session
        .view(req["approval_id"].as_str().unwrap())
        .unwrap()
        .to_string();
    assert!(summary.contains("publish"));
    for value in [
        "hidden-header",
        "hidden-query",
        "hidden-password",
        "private-qa-value",
    ] {
        assert!(!summary.contains(value));
    }
    s.decide(&req["approval_id"], 5, "exact")?;
    let mut changed = args;
    changed["body"]["action"] = json!("delete");
    assert_eq!(
        s.call(CODEX, "", "forward_http", changed)?["status"],
        "pending"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
#[test]
#[ignore = "requires a local signed Codex CLI and built bridge; no model calls"]
fn codex_approval_across_tasks() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        sync::{Arc, Mutex},
    };
    let mut setup = Setup::new()?;
    setup.enable_import(json!({
        "read_minutes":5,"wait_seconds":1,"allow_organize":true,"allow_notes":true
    }))?;
    let file = import_file(&setup, "qa-local-note", "note")?;
    let certificate = import_file(&setup, "QA 站点.crt", "certificate")?;
    let root = setup.root.path().to_owned();
    let bridge = PathBuf::from(std::env::var("PROTOORIGIN_PACKAGED_BRIDGE")?).canonicalize()?;
    let fixture = Arc::new(Mutex::new(setup));
    let server = fixture.clone();
    let peers = Arc::new(Mutex::new(BTreeSet::new()));
    let observed = peers.clone();
    let binary = bridge.clone();
    let _server = crate::ipc::serve_with_peer(
        crate::ipc::socket_path(&root)?,
        move |peer, token, tool, args| {
            let identity =
                crate::native::mcp_identity(Some(peer), &binary).context("Unverified client")?;
            let source = clients::Trust::default().resolve(&identity, peer.pid);
            ensure!(
                source == CODEX && token.is_empty(),
                "Expected a tokenless Codex call"
            );
            if tool == "read_fields" {
                observed.lock().unwrap().insert(peer.pid);
            }
            server
                .lock()
                .unwrap()
                .call(source, token, tool, args.clone())
        },
    )?;
    let mut child = Command::new(std::env::var("PROTOORIGIN_MCP_PYTHON")?)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/codex_host.py"))
        .env("PROTOORIGIN_HOME", root)
        .env("PROTOORIGIN_QA_DEMAND", "1")
        .env_remove("PROTOORIGIN_MCP_TOKEN")
        .env("PROTOORIGIN_MCP_BIN", bridge)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let first: Value = serde_json::from_str(&output.next().context("No pending request")??)?;
    fixture
        .lock()
        .unwrap()
        .decide(&first["approval_id"], 5, "fields")?;
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "approved")?;
    assert_eq!(
        output.next().context("Missing second task")??,
        r#"{"phase":"reused"}"#
    );
    writeln!(input, "{}", json!([file, certificate]))?;
    let pending: Value = serde_json::from_str(&output.next().context("No import request")??)?;
    fixture
        .lock()
        .unwrap()
        .decide_import(&pending, &[0, 1], &[0])?;
    writeln!(input, "approved")?;
    let receipt: Value = serde_json::from_str(&output.next().context("No import receipt")??)?;
    assert!(child.wait()?.success());
    let setup = fixture.lock().unwrap();
    let note = setup.vault.item(receipt[0]["item_ref"].as_str().unwrap())?;
    let cert = setup.vault.item(receipt[1]["item_ref"].as_str().unwrap())?;
    assert_eq!(
        setup.vault.field(&note.id, "body")?.as_deref(),
        Some("synthetic-body-qa-local-note\n")
    );
    assert!(note.notes.is_none());
    assert_eq!(cert.template_id(), "certificate");
    assert_eq!(cert.notes.as_deref(), Some("fixture-use"));
    assert!(
        peers.lock().unwrap().len() >= 2,
        "expected distinct MCP processes"
    );
    Ok(())
}

#[test]
fn desktop_settings_lock_recovery_and_revoke() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut e = crate::Engine::new(root.path().to_owned())?;
    let fixture_password = "isolated-lock-fixture";
    e.activate(Vault::prepare(fixture_password)?.finish(root.path())?)?;
    let p = json!({"on_demand":{"enabled":true,"restore_after_unlock":true,"ask_metadata":true}});
    e.command("mcp_policy_save", &p)?;
    let list = "list_authorized_items";
    let AccessPlan::Ready(req) = e.prepare_client_access(CODEX, "", list, &json!({}))? else {
        panic!()
    };
    let id = &req["approval_id"];
    assert_eq!(
        e.command("mcp_approvals", &json!({}))?["pending"][0]["id"],
        *id
    );
    e.command(
        "mcp_decide",
        &json!({"id":id,"approved":true,"minutes":5,"scope":"metadata"}),
    )?;
    let AccessPlan::Ready(other) = e.prepare_client_access(OTHER, "", list, &json!({}))? else {
        panic!()
    };
    e.lock()?;
    assert!(e.command("mcp_approvals", &json!({})).is_err());
    e.command("unlock", &json!({"password":fixture_password}))?;
    assert!(e
        .command(
            "mcp_decide",
            &json!({"id":other["approval_id"],"approved":true,"minutes":0})
        )
        .is_err());
    let AccessPlan::Ready(allowed) = e.prepare_client_access(CODEX, "", list, &json!({}))? else {
        panic!()
    };
    assert!(allowed["items"].is_array());
    e.command("mcp_withdraw", &json!({"id":id}))?;
    let AccessPlan::Ready(again) = e.prepare_client_access(CODEX, "", list, &json!({}))? else {
        panic!()
    };
    assert_eq!(again["status"], "pending");
    e.command("mcp_policy_save", &json!({"on_demand":{"enabled":false}}))?;
    assert_eq!(
        e.command("mcp_approvals", &json!({}))?["pending"],
        json!([])
    );
    assert!(e
        .prepare_client_access(CODEX, "", list, &json!({}))
        .is_err());
    assert!(e
        .command(
            "mcp_policy_save",
            &json!({"on_demand":{"enabled":true,"wait_seconds":30,"expires_seconds":20}})
        )
        .is_err());
    Ok(())
}

#[test]
fn automatic_search_never_indexes_private_url_parameters() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let mut item = s.vault.item(&s.id)?;
    item.fields
        .iter_mut()
        .find(|f| f.id == "url")
        .unwrap()
        .value = Some("https://qa.invalid/private-path?token=fixture-only".into());
    s.vault.command("save", &json!({"item":item}))?;
    let server = crate::grants::tests::make_server_item(
        "fixture",
        "https://server.invalid/private-path?token=fixture-only",
        "qa",
        "fixture",
    );
    s.vault.command("save", &json!({"item":server}))?;
    let list = "list_authorized_items";
    let result = s.call(CODEX, "", list, json!({"query":"qa.invalid"}))?;
    assert_eq!(result["items"][0]["summary"]["url"], "https://qa.invalid");
    let task = json!({"goal":"查找服务器","target":"https://server.invalid/private-path?token=fixture-only",
        "steps":[{"tool":"read_fields","field_ids":["name"]}]});
    assert_eq!(
        s.call(CODEX, "", "run_task", task).unwrap_err().to_string(),
        "INACCESSIBLE"
    );
    for word in ["private-path", "fixture-only"] {
        assert_eq!(
            s.call(CODEX, "", list, json!({"query":word}))?["items"],
            json!([])
        );
    }
    Ok(())
}

#[test]
fn forward_code_can_supplement_public_fields_without_exposing_secrets() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"supplement":true}))?;
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10,"mode":"forward"}),
    )?;
    let code = grant["token"].as_str().unwrap();
    let mut public = json!({"item_ref":s.id,"field_ids":["service"]});
    let req = s.call(CODEX, code, "read_fields", public.clone())?;
    s.decide(&req["approval_id"], 0, "once")?;
    public["approval_id"] = req["approval_id"].clone();
    assert_eq!(
        s.call(CODEX, code, "read_fields", public)?["fields"]["service"]["value"],
        "synthetic-api"
    );
    for names in [json!(["token"]), json!(["service", "token"])] {
        let result = s.call(
            CODEX,
            code,
            "read_fields",
            json!({"item_ref":s.id,"field_ids":names}),
        );
        assert_eq!(result.unwrap_err().to_string(), "SECRET_ISOLATED");
    }
    let query = s.call(CODEX, code, "list_authorized_items", json!({}))?;
    assert_eq!(query["items"][0]["allowed_fields"], json!(["name"]));
    Ok(())
}

#[test]
fn http_approval_discloses_effective_fields_and_rejects_routing_overrides() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    for (auth, mode, fields) in [
        (json!({"mode":"auto"}), "bearer", vec!["token"]),
        (
            json!({"mode":"basic","username_field":"service","password_field":"token"}),
            "basic",
            vec!["service", "token"],
        ),
        (
            json!({"mode":"header","header_name":"X-Auth","field":"token"}),
            "header",
            vec!["token"],
        ),
        (
            json!({"mode":"query","param_name":"auth"}),
            "query",
            vec!["token"],
        ),
    ] {
        let r = s.call(
            CODEX,
            "",
            "forward_http",
            json!({"item_ref":s.id,"method":"GET","auth_injection":auth}),
        )?;
        let view = s.session.view(r["approval_id"].as_str().unwrap()).unwrap();
        let detail = view["summary"].as_str().unwrap();
        assert!(detail.contains(&format!("Auth: {mode}")));
        for name in fields {
            assert!(detail.contains(name));
        }
        assert!(!detail.contains("private-qa-value"));
    }
    for extra in [
        json!({"auth_injection":{"mode":null}}),
        json!({"auth_injection":{"mode":"bearer","field":42}}),
        json!({"timeout_secs":null}),
        json!({"timeout_secs":121}),
        json!({"auth_injection":{"mode":"header","header_name":"X-Key","prefix":"bad\n"}}),
        json!({"url":false}),
        json!({"headers":{"Host":"other.invalid"}}),
        json!({"auth_injection":{"mode":"header","header_name":"Host"}}),
        json!({"url":"http://qa.invalid:443/status"}),
    ] {
        let mut args = extra;
        args["item_ref"] = json!(s.id);
        args["method"] = json!("GET");
        assert!(s.call(CODEX, "", "forward_http", args).is_err());
    }
    Ok(())
}

#[test]
fn changing_template_credential_placement_requires_new_approval() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({}))?;
    let mut args = json!({"item_ref":s.id,"method":"POST","headers":{"X-Test":"{{secret:token}}"}});
    let r = s.call(CODEX, "", "forward_http", args.clone())?;
    s.decide(&r["approval_id"], 5, "method")?;
    args["headers"] = json!({});
    args["body"] = json!("{{secret:token}}");
    assert_eq!(
        s.call(CODEX, "", "forward_http", args)?["status"],
        "pending"
    );
    Ok(())
}

#[test]
fn short_values_are_redacted_from_forwarding_results() {
    assert_eq!(
        forward::redact_secrets("ok=123", &[Zeroizing::new("123".into())]),
        "ok=[REDACTED_SECRET]"
    );
}

#[test]
fn competing_decisions_and_claims_have_only_one_winner() -> Result<()> {
    use std::sync::{Arc, Barrier, Mutex};
    let mut s = Setup::new()?;
    s.enable(
        json!({"ask_metadata":true,"phone":{"id":"phone","sign_pk":"fixture","box_pk":"fixture"}}),
    )?;
    s.session.mobile_peers.insert("phone".into());
    let id = s.call(CODEX, "", "list_authorized_items", json!({}))?["approval_id"].clone();
    let state = Arc::new(Mutex::new(s));
    let race = |deciding: bool| {
        let ready = Arc::new(Barrier::new(2));
        let handles = ["desktop", "phone"].map(|device| {
            let ready = ready.clone();
            let state = state.clone();
            let id = id.clone();
            std::thread::spawn(move || {
                ready.wait();
                let mut guard = state.lock().unwrap();
                if deciding {
                    let Setup {
                        session,
                        vault,
                        now,
                        ..
                    } = &mut *guard;
                    session
                        .decide(
                            vault,
                            &json!({"id":id,"approved":true,"minutes":0}),
                            device,
                            *now,
                        )
                        .is_ok()
                } else {
                    guard
                        .call(
                            CODEX,
                            "",
                            "list_authorized_items",
                            json!({"approval_id":id}),
                        )
                        .is_ok_and(|v| v["items"].is_array())
                }
            })
        });
        handles
            .into_iter()
            .map(|h| h.join().unwrap() as usize)
            .sum::<usize>()
    };
    assert_eq!(race(true), 1);
    assert_eq!(race(false), 1);
    Ok(())
}

#[test]
fn paused_manual_code_loses_pending_and_timed_supplements() -> Result<()> {
    let s = Setup::new()?;
    let mut e = crate::Engine::new(s.root.path().to_owned())?;
    e.activate(s.vault)?;
    e.command(
        "mcp_policy_save",
        &json!({"on_demand":{"enabled":true,"supplement":true,"read_minutes":5}}),
    )?;
    let code = e.command(
        "mcp_issue",
        &json!({"type_scope":{"login":["name"]},"minutes":10}),
    )?;
    let token = code["token"].as_str().unwrap();
    let args = json!({"item_ref":s.id,"field_ids":["service"]});
    let AccessPlan::Ready(req) = e.prepare_client_access(CODEX, token, "read_fields", &args)?
    else {
        panic!()
    };
    e.command(
        "mcp_decide",
        &json!({"id":req["approval_id"],"approved":true,"scope":"fields","minutes":5}),
    )?;
    let AccessPlan::Ready(pending) = e.prepare_client_access(OTHER, token, "read_fields", &args)?
    else {
        panic!()
    };
    let AccessPlan::Ready(unrelated) = e.prepare_client_access(OTHER, "", "read_fields", &args)?
    else {
        panic!()
    };
    e.command("mcp_pause", &json!({"id":code["id"]}))?;
    assert!(e
        .prepare_client_access(CODEX, token, "read_fields", &args)
        .is_err());
    e.command("mcp_resume", &json!({"id":code["id"]}))?;
    let AccessPlan::Ready(next) = e.prepare_client_access(CODEX, token, "read_fields", &args)?
    else {
        panic!()
    };
    assert_eq!(next["status"], "pending");
    assert!(!e
        .approvals
        .waiting(pending["approval_id"].as_str().unwrap()));
    assert!(e
        .approvals
        .waiting(unrelated["approval_id"].as_str().unwrap()));
    Ok(())
}

#[test]
fn unbinding_only_invalidates_mobile_approvals() -> Result<()> {
    let s = Setup::new()?;
    let mut e = crate::Engine::new(s.root.path().to_owned())?;
    e.activate(s.vault)?;
    e.command(
        "mcp_policy_save",
        &json!({"on_demand":{"enabled":true,"ask_metadata":true,
        "phone":{"id":"phone","box_pk":"fixture","sign_pk":"fixture"}}}),
    )?;
    e.approvals.mobile_peers.insert("phone".into());
    let list = "list_authorized_items";
    let AccessPlan::Ready(req) = e.prepare_client_access(CODEX, "", list, &json!({}))? else {
        panic!()
    };
    let answer = json!({"id":req["approval_id"],"approved":true,"minutes":5,"scope":"metadata"});
    let v = e.vault.as_ref().unwrap();
    assert!(e.approvals.decide(v, &answer, "another", s.now).is_err());
    e.approvals.decide(v, &answer, "phone", s.now)?;
    let AccessPlan::Ready(local) = e.prepare_client_access(OTHER, "", list, &json!({}))? else {
        panic!()
    };
    e.command(
        "mcp_decide",
        &json!({"id":local["approval_id"],"approved":true,"minutes":5,"scope":"metadata"}),
    )?;
    let engine = std::sync::Arc::new(std::sync::Mutex::new(e));
    crate::sync::SyncService::new().command(&engine, "sync_unbind", &json!({"confirm":true}))?;
    let mut e = engine.lock().unwrap();
    assert!(e.approvals.mobile_peers.is_empty());
    assert_eq!(
        e.approvals.snapshot()["active"].as_array().unwrap().len(),
        1
    );
    assert!(e
        .prepare_client_access(CODEX, "", list, &json!({"approval_id":req["approval_id"]}))
        .is_err());
    let AccessPlan::Ready(allowed) = e.prepare_client_access(OTHER, "", list, &json!({}))? else {
        panic!()
    };
    assert!(allowed["items"].is_array());
    Ok(())
}

#[test]
fn inline_server_private_key_is_isolated_for_both_modes() -> Result<()> {
    let mut s = Setup::new()?;
    let mut item = crate::grants::tests::make_server_item("fixture", "qa.invalid", "qa", "fixture");
    item["fields"][5]["value"] = json!("-----BEGIN OPENSSH PRIVATE KEY-----\nfixture");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    let mut policy = load_policy(&s.vault)?;
    policy.forward.enabled = true;
    policy.on_demand.enabled = true;
    save_policy(&s.vault, &policy)?;
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"server":["key"]},"minutes":10}),
    )?;
    for token in ["", grant["token"].as_str().unwrap()] {
        let result = s.call(
            CODEX,
            token,
            "read_fields",
            json!({"item_ref":id,"field_ids":["key"]}),
        );
        assert!(result.is_err_and(|e| e.to_string() == "SECRET_ISOLATED"));
    }
    Ok(())
}

#[test]
fn linked_key_rename_requires_stable_reference_and_never_retargets_by_name() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true}))?;
    let key = s.vault.command(
        "save",
        &json!({"item":{
            "kind":"rsa","name":"qa-key","alias":"qa-alias",
            "fields":[{"id":"private_key","label":"Private","mode":"secret","value":"fixture"}]
        }}),
    )?["id"]
        .clone();
    let mut server = crate::grants::tests::make_server_item("ssh", "qa.invalid", "qa", "fixture");
    server["fields"][5]["value"] = json!("qa-key");
    let id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let change = json!({"item_ref":key,"name":"renamed","alias":null});
    let other = s.vault.command(
        "save",
        &json!({"item":{
            "kind":"rsa","name":"another-key","fields":[
            {"id":"private_key","label":"Private","mode":"secret","value":"fixture"}]
        }}),
    )?["id"]
        .clone();
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":other,"alias":"qa-key"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    for reference in [json!("qa-key"), json!("qa-alias")] {
        let mut item = s.vault.command("detail", &json!({"id":id,"edit":true}))?;
        item["fields"][5]["value"] = reference;
        s.vault.command("save", &json!({"item":item}))?;
        assert_eq!(
            s.call(CODEX, "", "update_item_metadata", change.clone())
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
        let mut local = s.vault.command("detail", &json!({"id":key,"edit":true}))?;
        local["name"] = json!("renamed");
        local["alias"] = Value::Null;
        assert_eq!(
            s.vault
                .command("save", &json!({"item":local}))
                .unwrap_err()
                .to_string(),
            "SSH_KEY_IN_USE"
        );
        let preview = s.call(
            CODEX,
            "",
            "forward_ssh",
            json!({"item_ref":id,"command":"pwd"}),
        )?;
        assert_eq!(preview["status"], "pending");
    }
    assert_eq!(
        s.vault.field(key.as_str().unwrap(), "item_ref")?.as_deref(),
        key.as_str()
    );
    let mut item = s.vault.command("detail", &json!({"id":id,"edit":true}))?;
    item["fields"][5]["value"] = key.clone();
    s.vault.command("save", &json!({"item":item}))?;
    s.call(CODEX, "", "update_item_metadata", change)?;
    let req = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":id,"command":"pwd"}),
    )?;
    assert_eq!(req["status"], "pending");
    Ok(())
}

#[test]
fn ambiguous_ssh_labels_are_rejected_and_exact_key_ids_take_priority() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true}))?;
    let mut key = json!({"kind":"rsa","name":"primary","fields":[
        {"id":"private_key","label":"Private","mode":"secret","value":"fixture"}]});
    let primary = s.vault.command("save", &json!({"item":key}))?["id"].clone();
    key["name"] = primary.clone();
    key["alias"] = json!("primary");
    let other = s.vault.command("save", &json!({"item":key}))?["id"].clone();
    let mut server = crate::grants::tests::make_server_item("ssh", "qa.invalid", "qa", "");
    server["fields"][5]["value"] = json!("primary");
    let id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "mode":"forward","minutes":10,"type_scope":{"server":["host","key"],"rsa":["private_key"]}
        }),
    )?;
    let token = grant["token"].as_str().unwrap();
    let args = json!({"item_ref":id,"command":"pwd"});
    for auth in ["", token] {
        assert_eq!(
            s.call(CODEX, auth, "forward_ssh", args.clone())
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
    }
    let mut server = s.vault.command("detail", &json!({"id":id,"edit":true}))?;
    server["fields"][5]["value"] = primary.clone();
    s.vault.command("save", &json!({"item":server}))?;
    let req = s.call(CODEX, "", "forward_ssh", args.clone())?;
    let id = req["approval_id"].as_str().unwrap();
    assert_eq!(
        s.session.requests[id].operation.key_item.as_deref(),
        primary.as_str()
    );
    // 手动码未授权用户名时仍须逐次确认，并固定与预览相同的密钥。
    let request = s.call(CODEX, token, "forward_ssh", args.clone())?;
    assert_eq!(request["status"], "pending");
    let approval = &request["approval_id"];
    let view = s.session.view(approval.as_str().unwrap()).unwrap();
    assert_eq!(view["unverified_command"], true);
    assert!(view["summary"]
        .as_str()
        .unwrap()
        .contains("未指定 SSH 账号"));
    assert!(!view.to_string().contains("private_key"));
    s.decide(approval, 0, "once")?;
    let mut retry = args;
    retry["approval_id"] = approval.clone();
    assert_eq!(
        s.call(CODEX, token, "forward_ssh", retry)?["plan"],
        "forward_ssh"
    );
    s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":other,"name":"secondary"}),
    )?;
    Ok(())
}

#[test]
fn manual_ssh_rejects_an_unavailable_key_instead_of_using_the_password() -> Result<()> {
    let mut s = Setup::new()?;
    let mut server =
        crate::grants::tests::make_server_item("ssh", "qa.invalid", "ops", "qa-only-fixture");
    server["fields"][5]["value"] = json!("missing-key");
    let id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let public_only = s.vault.command(
        "save",
        &json!({"item":{"kind":"rsa","name":"public-only","fields":[
            {"id":"public_key","label":"Public","mode":"multiline","value":"fixture"},
            {"id":"private_key","label":"Private","mode":"secret","value":""}
        ]}}),
    )?["id"]
        .clone();
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"mode":"forward","minutes":10,"type_scope":{
            "server":["host","username","password","key"],"rsa":["private_key"]
        }}),
    )?;
    let token = grant["token"].as_str().unwrap();
    let mut args = json!({"item_ref":id,"command":"id"});
    assert_eq!(
        s.call(CODEX, token, "forward_ssh", args.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    args["key_item_ref"] = public_only;
    assert_eq!(
        s.call(CODEX, token, "forward_ssh", args)
            .unwrap_err()
            .to_string(),
        "INVALID_REQUEST"
    );
    Ok(())
}

#[test]
fn ssh_reference_checks_exclusions_and_http_capabilities() -> Result<()> {
    let mut s = Setup::new()?;
    let key = s.vault.command(
        "save",
        &json!({"item":{"kind":"rsa","name":"qa-key","fields":[
            {"id":"public_key","label":"Public","mode":"multiline","value":""},
            {"id":"private_key","label":"Private","mode":"secret","value":"fixture"},
            {"id":"passphrase","label":"Phrase","mode":"secret","value":""}
        ]}}),
    )?["id"]
        .clone();
    let mut item = crate::grants::tests::make_server_item("fixture", "qa.invalid", "qa", "fixture");
    item["fields"][5]["value"] = json!("qa-key");
    let id = s.vault.command("save", &json!({"item":item}))?["id"].clone();
    s.enable(json!({"exclude_items":[key]}))?;
    let args = json!({"item_ref":id,"command":"pwd"});
    for request in [
        args.clone(),
        json!({"item_ref":id,"key_item_ref":key,"command":"pwd"}),
    ] {
        assert_eq!(
            s.call(CODEX, "", "forward_ssh", request)
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
    }
    s.enable(json!({}))?;
    let pending = s.call(CODEX, "", "forward_ssh", args.clone())?;
    s.decide(&pending["approval_id"], 1, "server")?;
    assert_eq!(
        s.call(CODEX, "", "forward_ssh", args)?["plan"],
        "forward_ssh"
    );
    assert_eq!(
        s.call(
            CODEX,
            "",
            "forward_http",
            json!({"item_ref":key,"method":"GET"})
        )
        .unwrap_err()
        .to_string(),
        "UNSUPPORTED_PROTOCOL"
    );
    Ok(())
}

#[test]
fn organize_metadata_requires_switch_trusted_client_and_no_manual_code() -> Result<()> {
    let mut s = Setup::new()?;
    // Default policy has allow_organize == false.
    assert!(!load_policy(&s.vault)?.on_demand.allow_organize);
    s.enable(json!({}))?;
    assert_eq!(
        s.call(CODEX, "", "save_category", json!({"name":"Ops"}))
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"name":"Renamed"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    s.enable(json!({"allow_organize":true,"read_minutes":5}))?;
    // Unknown callers are rejected.
    assert_eq!(
        s.call(
            Source::Unknown(7),
            "",
            "save_category",
            json!({"name":"Ops"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(
        s.call(
            Source::Unknown(7),
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"name":"Renamed"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    // Manual grant tokens are rejected for organize tools.
    let manual = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10}),
    )?;
    let token = manual["token"].as_str().unwrap();
    assert_eq!(
        s.call(CODEX, token, "save_category", json!({"name":"Ops"}))
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(
        s.call(
            CODEX,
            token,
            "update_item_metadata",
            json!({"item_ref":s.id,"name":"Renamed"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    // Create and rename category; uncategorized is rejected.
    let created = s.call(CODEX, "", "save_category", json!({"name":"  Ops  "}))?;
    let cat_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created, json!({"ok":true,"id":cat_id}));

    let renamed = s.call(
        CODEX,
        "",
        "save_category",
        json!({"id":cat_id,"name":"  Production Ops  "}),
    )?;
    assert_eq!(renamed, created);
    assert_eq!(
        s.vault.category_name(&cat_id)?.as_deref(),
        Some("Production Ops")
    );
    assert_eq!(
        s.call(
            CODEX,
            "",
            "save_category",
            json!({"id":"uncategorized","name":"Nope"})
        )
        .unwrap_err()
        .to_string(),
        "INVALID_REQUEST"
    );

    // Update item metadata and preserve fields/notes verbatim.
    let before = s.vault.item(&s.id)?;
    let read_args = json!({"item_ref":s.id,"field_ids":["service"]});
    let pending = s.call(CODEX, "", "read_fields", read_args.clone())?;
    s.decide(&pending["approval_id"], 5, "fields")?;
    assert_eq!(
        s.call(CODEX, "", "read_fields", read_args.clone())?["fields"]["service"]["value"],
        "synthetic-api"
    );

    let updated = s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":"  Integration API  ","alias":"  int-api  ","category":cat_id}),
    )?;
    assert_eq!(updated, json!({"ok":true,"item_ref":s.id}));
    let after = s.vault.item(&s.id)?;
    assert_eq!(after.name, "Integration API");
    assert_eq!(after.alias.as_deref(), Some("int-api"));
    assert_eq!(after.category.as_deref(), Some(cat_id.as_str()));
    assert_eq!(after.fields.len(), before.fields.len());
    for (b, a) in before.fields.iter().zip(after.fields.iter()) {
        assert_eq!(b.id, a.id);
        assert_eq!(b.label, a.label);
        assert_eq!(b.mode, a.mode);
        assert_eq!(b.value, a.value);
    }
    assert_eq!(after.notes, before.notes);
    assert_eq!(after.expires, before.expires);
    assert_eq!(after.trashed, before.trashed);
    assert_eq!(after.trashed_at, before.trashed_at);

    // Old permit bound to previous item hash must be invalidated.
    assert_eq!(
        s.call(CODEX, "", "read_fields", read_args)?["status"],
        "pending"
    );

    // Clear alias and category; reject unknown category id.
    let cleared = s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"alias":"","category":null}),
    )?;
    assert_eq!(cleared, json!({"ok":true,"item_ref":s.id}));
    let item = s.vault.item(&s.id)?;
    assert_eq!((item.alias, item.category), (None, None));
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"category":"nonexistent-cat"})
        )
        .unwrap_err()
        .to_string(),
        "INVALID_REQUEST"
    );

    // Excluded categories cannot be renamed or assigned as a target category.
    s.enable(json!({"allow_organize":true,"exclude_categories":[cat_id]}))?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "save_category",
            json!({"id":cat_id,"name":"Blocked Rename"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"category":cat_id})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    // Hidden alias blocks alias updates while name updates still succeed.
    s.enable(json!({"allow_organize":true,"hidden":["notes","alias"]}))?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"alias":"hidden-alias"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    let renamed_item = s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":"Renamed While Alias Hidden"}),
    )?;
    assert_eq!(renamed_item, json!({"ok":true,"item_ref":s.id}));
    assert_eq!(s.vault.item(&s.id)?.name, "Renamed While Alias Hidden");

    // Excluded or trashed items return INACCESSIBLE.
    s.enable(json!({"allow_organize":true,"exclude_items":[s.id]}))?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"name":"Blocked"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );
    s.enable(json!({"allow_organize":true}))?;
    s.vault
        .command("trash", &json!({"id":s.id,"trashed":true}))?;
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":s.id,"name":"Trashed"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    // 无效引用不应当进入持久化审计。
    let canary = "synthetic-untrusted-item-reference";
    assert_eq!(
        s.call(
            CODEX,
            "",
            "update_item_metadata",
            json!({"item_ref":canary,"name":"Ignored"})
        )
        .unwrap_err()
        .to_string(),
        "INACCESSIBLE"
    );

    let audit = command(&mut s.vault, "audit", &json!({}))?.to_string();
    assert!(audit.contains("save_category"));
    assert!(audit.contains("update_item_metadata"));
    assert!(!audit.contains("private-qa-value"));
    assert!(!audit.contains(canary));
    let misattributed: u32 = s.vault.conn.query_row(
        "SELECT count(*) FROM access_audit WHERE tool IN ('save_category','update_item_metadata') AND grant_id IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(misattributed, 0);
    Ok(())
}

#[test]
fn organize_does_not_expand_live_grants_or_move_into_excluded_uncategorized() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true}))?;
    let make = |s: &mut Setup, name: &str| -> Result<Value> {
        Ok(s.call(CODEX, "", "save_category", json!({"name":name}))?["id"].clone())
    };
    let from = make(&mut s, "Source")?;
    let to = make(&mut s, "Destination")?;
    let move_args = |target: &Value| json!({"item_ref":s.id,"category":target});
    let to_from = move_args(&from);
    let to_dest = move_args(&to);
    let clears = [Value::Null, json!("  "), json!("uncategorized")].map(|id| move_args(&id));
    let change = "update_item_metadata";
    s.call(CODEX, "", change, to_from)?;

    // 纯类型授权已涵盖该条目，移动不扩大它的范围。
    command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10}),
    )?;
    let limited = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"categories":[to],"minutes":10}),
    )?;
    for active in [true, false] {
        if !active {
            command(&mut s.vault, "mcp_pause", &json!({"id":limited["id"]}))?;
        }
        assert_eq!(
            s.call(CODEX, "", change, to_dest.clone())
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
        assert_eq!(s.vault.item(&s.id)?.category.as_deref(), from.as_str());
    }

    command(&mut s.vault, "mcp_revoke", &json!({"id":limited["id"]}))?;
    s.call(CODEX, "", change, to_dest)?;
    s.enable(json!({"allow_organize":true,"exclude_categories":["uncategorized"]}))?;
    for args in clears {
        assert_eq!(
            s.call(CODEX, "", change, args).unwrap_err().to_string(),
            "INACCESSIBLE"
        );
    }
    assert_eq!(s.vault.item(&s.id)?.category.as_deref(), to.as_str());
    Ok(())
}

#[test]
fn category_id_filter_respects_manual_scope_without_revealing_category() -> Result<()> {
    let mut s = Setup::new()?;
    let cat = s.vault.command("category_save", &json!({"name":"Ops"}))?["id"].clone();
    let mut item = s.vault.item(&s.id)?;
    item.category = Some(cat.as_str().unwrap().to_owned());
    s.vault.command("save", &json!({"item":item}))?;
    let issued = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"categories":[cat],"minutes":10}),
    )?;
    let token = issued["token"].as_str().unwrap();
    let list = "list_authorized_items";
    let result = s.call(CODEX, token, list, json!({"category":cat}))?;
    assert_eq!(result["items"][0]["item_ref"], s.id);
    assert!(result.get("categories").is_none());
    for key in ["category", "category_id"] {
        assert!(result["items"][0].get(key).is_none());
    }
    for filter in ["Ops", "uncategorized", "unknown"] {
        assert_eq!(
            s.call(CODEX, token, list, json!({"category":filter}))?["items"],
            json!([])
        );
    }
    s.enable(json!({"hidden":["category"],"allow_organize":true}))?;
    assert_eq!(
        s.call(CODEX, "", list, json!({"category":cat}))?["items"],
        json!([])
    );
    Ok(())
}

#[test]
fn filtered_metadata_approval_does_not_include_the_directory() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true,"ask_metadata":true}))?;
    let cat = s.call(CODEX, "", "save_category", json!({"name":"Other"}))?["id"].clone();
    let list = "list_authorized_items";
    for mut args in [
        json!({"category":cat}),
        json!({"query":"no-match"}),
        json!({"item_type":"token"}),
    ] {
        let request = s.call(CODEX, "", list, args.clone())?;
        s.decide(&request["approval_id"], 0, "once")?;
        args["approval_id"] = request["approval_id"].clone();
        let result = s.call(CODEX, "", list, args)?;
        assert!(result.get("categories").is_none());
        assert!(!result.to_string().contains("Other"));
    }
    let request = s.call(CODEX, "", list, json!({"query":"integration"}))?;
    s.decide(&request["approval_id"], 5, "metadata")?;
    assert_eq!(
        s.call(CODEX, "", list, json!({"query":"integration"}))?["items"][0]["item_ref"],
        s.id
    );
    let all = s.call(CODEX, "", list, json!({}))?;
    assert_eq!(all["status"], "pending");
    let view = s
        .session
        .view(all["approval_id"].as_str().unwrap())
        .unwrap();
    assert!(view["summary"].as_str().unwrap().contains("分类目录"));
    s.decide(&all["approval_id"], 0, "once")?;
    let result = s.call(CODEX, "", list, json!({"approval_id":all["approval_id"]}))?;
    assert_eq!(result["categories"][0]["id"], cat);
    Ok(())
}

#[test]
fn unchanged_organization_preserves_record_approvals_and_sync_queue() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true,"read_minutes":5}))?;
    let cat = s.call(CODEX, "", "save_category", json!({"name":"Ops"}))?;
    let args = json!({"item_ref":s.id,"field_ids":["service"]});
    let request = s.call(OTHER, "", "read_fields", args.clone())?;
    s.decide(&request["approval_id"], 5, "fields")?;
    let pending = s.call(CODEX, "", "read_fields", args.clone())?;
    s.vault
        .set_meta_value("relay_url", "https://example.invalid")?;
    let before = s.vault.item_record(&s.id)?.1;
    let receipt = s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":" integration ","alias":"","category":null}),
    )?;
    assert_eq!(receipt, json!({"ok":true,"item_ref":s.id}));
    assert!(s.vault.item_record(&s.id)?.1 == before);
    assert_eq!(
        s.call(
            CODEX,
            "",
            "save_category",
            json!({"id":cat["id"],"name":" Ops "})
        )?,
        cat
    );
    assert_eq!(s.vault.summary()?["sync_pending"], 0);
    assert!(s.session.waiting(pending["approval_id"].as_str().unwrap()));
    assert!(s.call(OTHER, "", "read_fields", args.clone())?["fields"].is_object());
    s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":"Changed"}),
    )?;
    assert_eq!(s.vault.summary()?["sync_pending"], 1);
    assert!(!s.session.waiting(pending["approval_id"].as_str().unwrap()));
    assert_eq!(s.call(OTHER, "", "read_fields", args)?["status"], "pending");
    Ok(())
}

#[test]
fn editing_notes_preserves_concurrent_metadata_but_conflicting_edits_are_rejected() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true}))?;
    let cat = s.call(CODEX, "", "save_category", json!({"name":"Ops"}))?["id"].clone();
    let edit = json!({"id":s.id,"edit":true});
    let mut draft = s.vault.command("detail", &edit)?;
    draft["notes"] = json!("local notes");
    s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":"Updated","category":cat}),
    )?;
    s.vault.command("save", &json!({"item":draft}))?;
    let saved = s.vault.item(&s.id)?;
    assert_eq!(saved.name, "Updated");
    assert_eq!(saved.category.as_deref(), cat.as_str());
    assert_eq!(saved.notes.as_deref(), Some("local notes"));
    let mut other = s.vault.command("detail", &edit)?;
    other["name"] = json!("User edit");
    s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"name":"Newer"}),
    )?;
    assert_eq!(
        s.vault
            .command("save", &json!({"item":other}))
            .unwrap_err()
            .to_string(),
        "EDIT_CONFLICT"
    );
    assert_eq!(s.vault.item(&s.id)?.name, "Newer");
    assert!(s
        .vault
        .command("detail", &json!({"id":s.id}))?
        .get("edit_base")
        .is_none());
    Ok(())
}

#[test]
fn category_directory_follows_discovery_approval_and_field_visibility() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable(json!({"allow_organize":true,"ask_metadata":true}))?;
    let save = "save_category";
    let list = "list_authorized_items";
    let allowed = s.call(CODEX, "", save, json!({"name":"Allowed"}))?["id"].clone();
    let empty = s.call(CODEX, "", save, json!({"name":"Empty"}))?["id"].clone();
    let excluded = s.call(CODEX, "", save, json!({"name":"Excluded"}))?["id"].clone();
    let update = s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"category":allowed}),
    )?;
    assert_eq!(update, json!({"ok":true,"item_ref":s.id}));
    s.enable(json!({"allow_organize":true,"ask_metadata":true,"exclude_categories":[excluded]}))?;
    let pending = s.call(CODEX, "", list, json!({}))?;
    assert_eq!(pending["status"], "pending");
    assert!(pending.get("categories").is_none());
    s.decide(&pending["approval_id"], 0, "")?;
    let visible = s.call(
        CODEX,
        "",
        list,
        json!({"approval_id":pending["approval_id"]}),
    )?;
    assert_eq!(visible["items"][0]["category_id"], allowed);
    let directory = visible["categories"].as_array().unwrap();
    assert_eq!(directory.len(), 2);
    assert!(directory.contains(&json!({"id":empty,"name":"Empty"})));

    let manual = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["name"]},"minutes":10}),
    )?;
    let scoped = s.call(CODEX, manual["token"].as_str().unwrap(), list, json!({}))?;
    assert!(scoped.get("categories").is_none());
    assert!(scoped["items"][0].get("category_id").is_none());

    s.enable(json!({"allow_organize":true,"hidden":["category"]}))?;
    let hidden = s.call(CODEX, "", list, json!({}))?;
    assert!(hidden.get("categories").is_none());
    assert!(hidden["items"][0].get("category_id").is_none());
    assert_eq!(
        s.call(CODEX, "", save, json!({"name":"Hidden"}))
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    Ok(())
}

#[test]
fn disabled_organize_policy_omits_new_key_from_old_format() -> Result<()> {
    let mut s = Setup::new()?;
    let stored = |s: &Setup| -> Result<Value> {
        let sealed = s.vault.meta_opt(MCP_POLICY_META_KEY)?.unwrap();
        Ok(serde_json::from_slice(
            &s.vault.unseal(MCP_POLICY_CONTEXT, &sealed)?,
        )?)
    };
    s.enable(json!({"allow_organize":true}))?;
    assert_eq!(stored(&s)?["on_demand"]["allow_organize"], true);
    s.enable(json!({"allow_organize":false,"ask_metadata":true}))?;
    let old = stored(&s)?;
    assert!(old["on_demand"].get("allow_organize").is_none());
    let mut legacy = serde_json::to_value(Policy::default())?;
    legacy["enabled"] = json!(true);
    legacy["ask_metadata"] = json!(true);
    assert_eq!(old["on_demand"], legacy);
    assert!(!load_policy(&s.vault)?.on_demand.allow_organize);
    Ok(())
}

#[test]
fn desktop_snapshot_includes_structured_details_without_changing_relay_view() -> Result<()> {
    let mut s = Setup::new()?;
    command(
        &mut s.vault,
        "mcp_policy_save",
        &json!({
            "on_demand": {
                "enabled": true,
                "ask_metadata": true,
                "ssh_minutes": 15,
                "http_minutes": 15,
                "read_minutes": 5
            },
            "forward": {
                "enabled": true,
                "allow_ssh": true,
                "allow_http": true,
                "allow_unpinned_hosts": true
            }
        }),
    )?;
    let key_id = s.vault.command(
        "save",
        &json!({"item":{"name":"ops-key","kind":"rsa","fields":[
            {"id":"private_key","label":"Private Key","mode":"secret","value":"PRIVATE-KEY-SENTINEL"}
        ]}}),
    )?["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut server =
        crate::grants::tests::make_server_item("prod-web", "192.0.2.10", "ops", "SSH-PASS-SENTINEL");
    server["fields"][5]["value"] = json!(key_id);
    let server_id = s.vault.command("save", &json!({"item":server}))?["id"]
        .as_str()
        .unwrap()
        .to_string();

    let find_pending = |session: &mut Session, id: &str| -> Value {
        session.snapshot()["pending"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .cloned()
            .unwrap()
    };

    // 1. metadata
    let meta_req = s.call(
        CODEX,
        "",
        "list_authorized_items",
        json!({"query":"prod","category":"","item_type":"server"}),
    )?;
    let meta_id = meta_req["approval_id"].as_str().unwrap();
    assert!(s.session.view(meta_id).unwrap().get("details").is_none());
    let meta_details = find_pending(&mut s.session, meta_id)["details"].clone();
    assert_eq!(meta_details["kind"], "metadata");
    assert_eq!(meta_details["mode"], "standard");
    assert_eq!(meta_details["query"], "prod");
    assert!(meta_details["category"].is_null());
    assert_eq!(meta_details["item_type"], "server");

    // 2. read_fields
    let read_req = s.call(CODEX, "", "read_fields", json!({"item_ref":s.id,"field_ids":["service","url"]}))?;
    let read_id = read_req["approval_id"].as_str().unwrap();
    assert!(s.session.view(read_id).unwrap().get("details").is_none());
    let read_details = find_pending(&mut s.session, read_id)["details"].clone();
    assert_eq!(read_details["kind"], "read_fields");
    assert_eq!(read_details["item_name"], "integration");
    assert_eq!(read_details["fields"], json!(["service", "url"]));

    // 3. HTTP
    let http_req = s.call(
        CODEX,
        "",
        "forward_http",
        json!({
            "item_ref": s.id,
            "method": "POST",
            "url": "https://qa.invalid/v1/deploy?env=staging&token=QUERY-SECRET",
            "headers": {"X-Trace": "trace-1"},
            "body": {"action": "publish", "secret": "BODY-SECRET"}
        }),
    )?;
    let http_id = http_req["approval_id"].as_str().unwrap();
    assert!(s.session.view(http_id).unwrap().get("details").is_none());
    let http_details = find_pending(&mut s.session, http_id)["details"].clone();
    assert_eq!(http_details["kind"], "http");
    assert_eq!(http_details["method"], "POST");
    assert_eq!(http_details["origin"], "https://qa.invalid");
    assert_eq!(http_details["path"], "/v1/deploy");
    assert_eq!(http_details["headers"], json!(["X-Trace"]));
    assert_eq!(http_details["body"]["action"], "publish");
    assert_eq!(http_details["body"]["secret"], "•••");
    let http_text = http_details.to_string();
    for secret in ["private-qa-value", "QUERY-SECRET", "BODY-SECRET", "trace-1"] {
        assert!(!http_text.contains(secret));
    }

    // 4. SSH 基础查询
    let ssh_basic = s.call(CODEX, "", "forward_ssh", json!({"item_ref":server_id,"command":"pwd"}))?;
    let basic_id = ssh_basic["approval_id"].as_str().unwrap();
    assert!(s.session.view(basic_id).unwrap().get("details").is_none());
    let basic_details = find_pending(&mut s.session, basic_id)["details"].clone();
    assert_eq!(basic_details["kind"], "ssh");
    assert_eq!(basic_details["review"], "none");
    assert_eq!(basic_details["item_name"], "prod-web");
    assert_eq!(basic_details["username"], "ops");
    assert_eq!(basic_details["host"], "192.0.2.10");
    assert_eq!(basic_details["port"], 22);
    assert_eq!(basic_details["key_name"], "ops-key");
    assert_eq!(basic_details["command"], "command -p pwd");

    // 5. SSH 脚本（两段式：access_first -> script）
    let script = "python3 - <<'PY'\nprint('hello')\nPY";
    let ssh_first = s.call(CODEX, "", "forward_ssh", json!({"item_ref":server_id,"command":script}))?;
    let first_id = ssh_first["approval_id"].as_str().unwrap();
    let first_details = find_pending(&mut s.session, first_id)["details"].clone();
    assert_eq!(first_details["review"], "access_first");
    assert_eq!(first_details["command"], script);
    s.decide(&ssh_first["approval_id"], 0, "once")?;
    let ssh_second = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":server_id,"command":script,"approval_id":first_id}),
    )?;
    let second_id = ssh_second["approval_id"].as_str().unwrap();
    assert!(s.session.view(second_id).unwrap().get("details").is_none());
    let second_details = find_pending(&mut s.session, second_id)["details"].clone();
    assert_eq!(second_details["review"], "script");
    assert_eq!(second_details["command"], script);

    // 6. SSH sudo_password
    let sudo_first = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":server_id,"command":"sudo -u backup id"}),
    )?;
    s.decide(&sudo_first["approval_id"], 0, "once")?;
    let sudo_second = s.call(
        CODEX,
        "",
        "forward_ssh",
        json!({"item_ref":server_id,"command":"sudo -u backup id","approval_id":sudo_first["approval_id"]}),
    )?;
    let sudo_id = sudo_second["approval_id"].as_str().unwrap();
    let sudo_details = find_pending(&mut s.session, sudo_id)["details"].clone();
    assert_eq!(sudo_details["review"], "sudo_password");
    for secret in ["SSH-PASS-SENTINEL", "PRIVATE-KEY-SENTINEL"] {
        assert!(!sudo_details.to_string().contains(secret));
        assert!(!second_details.to_string().contains(secret));
        assert!(!basic_details.to_string().contains(secret));
    }
    Ok(())
}

fn approve_import(s: &mut Setup, mut args: Value) -> Result<Value> {
    let request = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
    assert_eq!(request["status"], "pending");
    let selected: Vec<_> = (0..args["files"].as_array().unwrap().len()).collect();
    s.decide_import(&request, &selected, &[])?;
    args["approval_id"] = request["approval_id"].clone();
    Ok(args)
}

const TEST_CERTIFICATE: &str = include_str!("../../certs/development-ca.pem");

fn import_file(s: &Setup, name: &str, kind: &str) -> Result<Value> {
    let path = s.import_root()?.join(name);
    if kind == "certificate" {
        std::fs::write(&path, TEST_CERTIFICATE)?;
    } else {
        std::fs::write(&path, format!("synthetic-body-{name}\n"))?;
    }
    Ok(json!({"path":path,"kind":kind,"name":name,"purpose":"fixture-use"}))
}

#[test]
#[cfg(windows)]
fn windows_import_uses_the_approved_directory_spelling() -> Result<()> {
    let mut s = Setup::new()?;
    let root = s.import_root()?;
    let allowed = root.join("Keys ÉTÉ 资料");
    std::fs::create_dir(&allowed)?;
    let path = allowed.join("QA.txt");
    std::fs::write(&path, "fixture\r\n")?;
    s.enable(json!({"allow_import":true, "import_roots":[allowed]}))?;
    let request = |directory: &str| {
        let path = root.join(directory).join("QA.txt");
        json!({"files":[{"path":path,"kind":"note","name":"QA"}]})
    };
    let outside = s.call(CODEX, "", IMPORT_LOCAL_FILES, request("keys été 资料-副本"));
    assert_eq!(outside.unwrap_err().to_string(), "INACCESSIBLE");
    let mut args = request("keys été 资料");
    let pending = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
    let details = &s.session.snapshot()["pending"][0]["details"];
    assert_eq!(details["files"][0]["path"], json!(path));
    s.decide_import(&pending, &[0], &[])?;
    args["approval_id"] = pending["approval_id"].clone();
    let receipt = s.call(CODEX, "", IMPORT_LOCAL_FILES, args)?;
    assert_eq!(receipt["results"][0]["status"], "imported");
    Ok(())
}

#[test]
fn import_roots_gate_the_whole_request_before_preview_and_on_replay() -> Result<()> {
    let mut s = Setup::new()?;
    let root = s.import_root()?;
    let allowed = root.join("allowed");
    let other = root.join("allowed-copy");
    std::fs::create_dir_all(allowed.join("nested"))?;
    std::fs::create_dir(&other)?;
    let first = allowed.join("nested").join("first");
    let last = other.join("last");
    std::fs::write(&first, "fixture-first")?;
    std::fs::write(&last, "fixture-last")?;
    let inside = json!({"path":first,"name":"first","kind":"note"});
    let outside = json!({"path":last,"name":"last","kind":"note"});
    let request = json!({"files":[inside]});
    // 旧库仅有导入开关，不能隐式获得全盘权限。
    s.enable(json!({"allow_import":true}))?;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, request.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    for invalid in [
        json!(""),
        json!("relative"),
        json!(allowed.join("..")),
        json!(root.ancestors().last().unwrap()),
        json!(format!("{}\u{202e}", allowed.display())),
    ] {
        assert!(s
            .enable(json!({"allow_import":true,"import_roots":[invalid]}))
            .is_err());
    }
    let policy = json!({"allow_import":true,"import_roots":[allowed]});
    s.enable(policy.clone())?;
    assert_eq!(
        command(&mut s.vault, "mcp_policy_get", &json!({}))?["on_demand"]["import_roots"],
        json!([allowed])
    );
    assert!(!s
        .vault
        .meta_opt(MCP_POLICY_META_KEY)?
        .unwrap()
        .contains(allowed.to_str().unwrap()));
    for bad in [
        outside["path"].clone(),
        json!(allowed),
        json!(root.join("elsewhere").join("absent")),
    ] {
        let mut mixed = json!({"files":[inside, outside]});
        mixed["files"][1]["path"] = bad;
        assert_eq!(
            s.call(CODEX, "", IMPORT_LOCAL_FILES, mixed)
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
    }
    assert_eq!(s.session.snapshot()["pending"], json!([]));
    #[cfg(unix)]
    {
        let link = allowed.join("link");
        std::os::unix::fs::symlink(&other, &link)?;
        let mut redirect = request.clone();
        redirect["files"][0]["path"] = json!(link.join("last"));
        let pending = s.call(CODEX, "", IMPORT_LOCAL_FILES, redirect)?;
        assert_eq!(
            s.decide_import(&pending, &[0], &[])
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
    }
    let pending = s.call(CODEX, "", IMPORT_LOCAL_FILES, request.clone())?;
    s.enable(json!({"allow_import":true,"import_roots":[other]}))?;
    assert_eq!(
        s.decide_import(&pending, &[0], &[])
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    s.enable(policy)?;
    let approved = approve_import(&mut s, request.clone())?;
    s.enable(json!({"allow_import":true,"import_roots":[]}))?;
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, approved).is_err());
    assert_eq!(s.vault.items()?.len(), 1);
    s.enable(json!({"allow_import":true,"import_roots":[other,allowed]}))?;
    let approved = approve_import(&mut s, json!({"files":[inside,outside]}))?;
    let receipt = s.call(CODEX, "", IMPORT_LOCAL_FILES, approved)?;
    assert_eq!(receipt["results"][0]["status"], "imported");
    assert_eq!(receipt["results"][1]["status"], "imported");
    for output in [receipt, command(&mut s.vault, "audit", &json!({}))?] {
        assert!(!output.to_string().contains("fixture-first"));
        assert!(!output.to_string().contains("allowed"));
    }
    Ok(())
}

#[test]
fn removing_import_roots_cancels_both_scan_and_claimed_read() -> Result<()> {
    let mut s = Setup::new()?;
    let files = json!({"files":[import_file(&s, "fixture-revoked", "note")?]});
    s.enable_import(json!({}))?;
    let mut engine = crate::Engine::new(s.root.path().to_owned())?;
    engine.activate(s.vault)?;
    let allowed = engine.command("mcp_policy_get", &json!({}))?;
    let revoked = json!({"on_demand":{"enabled":true,"allow_import":true,"import_roots":[]}});
    let AccessPlan::Ready(request) =
        engine.prepare_client_access(CODEX, "", IMPORT_LOCAL_FILES, &files)?
    else {
        panic!("expected pending import")
    };
    let id = request["approval_id"].as_str().unwrap();
    let mut decision = json!({"id":id,"approved":true,"minutes":0,"selected":[0]});
    let scan = engine
        .approvals
        .begin_decision(engine.vault.as_ref().unwrap(), &decision, "desktop", s.now)?
        .unwrap();
    assert!(engine.approvals.import_active(id));
    engine.command("mcp_policy_save", &revoked)?;
    assert!(scan.read(&|id| engine.approvals.import_active(id)).is_err());
    engine.command("mcp_policy_save", &allowed)?;
    assert!(!engine.approvals.import_active(id));

    let AccessPlan::Ready(request) =
        engine.prepare_client_access(CODEX, "", IMPORT_LOCAL_FILES, &files)?
    else {
        panic!("expected pending import")
    };
    let mut retry = files;
    retry["approval_id"] = request["approval_id"].clone();
    decision["id"] = request["approval_id"].clone();
    engine.command("mcp_decide", &decision)?;
    let AccessPlan::Import(job) =
        engine.prepare_client_access(CODEX, "", IMPORT_LOCAL_FILES, &retry)?
    else {
        panic!("expected claimed import")
    };
    engine.command("mcp_policy_save", &revoked)?;
    let bodies = job.read(&|id| engine.approvals.import_active(id));
    assert!(bodies.is_err());
    let vault = engine.vault.as_mut().unwrap();
    assert!(job.finish(&engine.approvals, vault, bodies, s.now).is_err());
    assert_eq!(vault.items()?.len(), 1);
    Ok(())
}

#[test]
fn import_requires_desktop_once_and_binds_the_whole_batch() -> Result<()> {
    let mut s = Setup::new()?;
    let mut args = json!({"files":[import_file(&s, "fixture-one", "note")?]});
    s.enable(json!({"allow_organize":true}))?;
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone()).is_err());
    assert!(serde_json::to_value(load_policy(&s.vault)?.on_demand)?
        .get("allow_import")
        .is_none());
    s.enable_import(json!({"phone":{"id":"phone","box_pk":"x","sign_pk":"y"}}))?;
    s.session.mobile_peers.insert("phone".into());
    assert!(s
        .call(Source::Unknown(11), "", IMPORT_LOCAL_FILES, args.clone())
        .is_err());
    assert!(s
        .call(CODEX, "po_fixture", IMPORT_LOCAL_FILES, args.clone())
        .is_err());
    for key in [
        "value",
        "notes",
        "notes_editable",
        "import_roots",
        "item_ref",
        "body",
        "category_name",
    ] {
        let mut bad = args.clone();
        bad["files"][0][key] = json!("not-allowed");
        assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, bad).is_err());
    }
    let mut bad = args.clone();
    bad["files"][0]["purpose"] = Value::Null;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, bad)
            .unwrap_err()
            .to_string(),
        "INVALID_REQUEST"
    );
    for kind in [json!("server"), json!({"note": null})] {
        let mut invalid = args.clone();
        invalid["files"][0]["kind"] = kind;
        assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, invalid).is_err());
    }
    for count in [0, 17] {
        let files = vec![args["files"][0].clone(); count];
        assert!(s
            .call(CODEX, "", IMPORT_LOCAL_FILES, json!({"files": files}))
            .is_err());
    }
    let denied = s.call(OTHER, "", IMPORT_LOCAL_FILES, args.clone())?["approval_id"].clone();
    s.session.decide(
        &s.vault,
        &json!({"id":denied,"approved":false}),
        "desktop",
        s.now,
    )?;
    assert_eq!(
        s.call(OTHER, "", IMPORT_LOCAL_FILES, args.clone())?["error"],
        "APPROVAL_COOLDOWN"
    );
    let response = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
    assert_eq!(response["status"], "pending");
    assert!(!response.to_string().contains("fixture"));
    let id = &response["approval_id"];
    assert!(s.session.view(id.as_str().unwrap()).is_none());
    let snapshot = s.session.snapshot();
    assert_eq!(
        snapshot["pending"][0]["details"]["files"][0]["path"],
        args["files"][0]["path"]
    );
    assert!(!snapshot.to_string().contains("synthetic-body"));
    assert!(s
        .session
        .decide(
            &s.vault,
            &json!({"id":id,"approved":true,"minutes":0}),
            "phone",
            s.now
        )
        .is_err());
    assert!(s.decide(id, 1, "once").is_err());
    assert!(s.decide(id, 0, "once").is_err());
    s.decide_import(&response, &[0], &[])?;
    args["approval_id"] = id.clone();
    assert!(s.call(OTHER, "", IMPORT_LOCAL_FILES, args.clone()).is_err());
    for key in ["path", "name", "purpose"] {
        let mut changed = args.clone();
        changed["files"][0][key] = json!(format!(
            "{}-changed",
            args["files"][0][key].as_str().unwrap()
        ));
        assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, changed).is_err());
    }
    s.session.lock(true);
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args).is_err());
    assert_eq!(s.vault.items()?.len(), 1);
    Ok(())
}

#[test]
fn import_encrypts_only_new_items_and_never_echoes_paths_or_secrets() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    let category = s
        .vault
        .command("category_save", &json!({"name":"Fixture category"}))?["id"]
        .clone();
    let mut files = vec![];
    for kind in ["rsa", "note", "recovery", "token"] {
        let mut entry = import_file(&s, &format!("fixture-{kind}"), kind)?;
        entry["category"] = category.clone();
        files.push(entry);
    }
    files.push(files[0].clone());
    files.push(import_file(&s, "integration", "token")?);
    let args = json!({"files":files});
    let approved = approve_import(&mut s, args.clone())?;
    let review = s.session.snapshot();
    let checks = &review["pending"][0]["details"]["checks"];
    assert_eq!(checks[4]["problem"], "duplicate");
    assert_eq!(checks[5]["problem"], "name");
    assert!(!review.to_string().contains("synthetic-body"));
    assert!(s.decide_import(&approved, &[4], &[]).is_err());
    s.decide_import(&approved, &[0, 1, 2, 3], &[])?;
    let reply = s.call(CODEX, "", IMPORT_LOCAL_FILES, approved.clone())?;
    for (i, key) in ["private_key", "body", "codes", "token"].iter().enumerate() {
        let row = &reply["results"][i];
        assert_eq!(
            *row,
            json!({"status":"imported","item_ref":row["item_ref"]})
        );
        let (item, sealed) = s.vault.item_record(row["item_ref"].as_str().unwrap())?;
        let original = std::fs::read_to_string(files[i]["path"].as_str().unwrap())?;
        assert_eq!(item.template_id(), files[i]["kind"].as_str().unwrap());
        assert_eq!(item.notes.as_deref(), Some("fixture-use"));
        assert_eq!(item.category.as_deref(), category.as_str());
        let field = item.find_field_by_key(key).unwrap();
        assert_eq!(field.mode, "secret");
        assert_eq!(field.value.as_deref(), Some(original.as_str()));
        assert!(!sealed.contains("synthetic-body"));
    }
    for i in [4, 5] {
        assert_eq!(reply["results"][i], json!({"status":"duplicate"}));
    }
    assert_eq!(s.vault.item(&s.id)?.notes.as_deref(), Some("private-note"));
    assert_eq!(s.vault.items()?.len(), 5);
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, approved).is_err());
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, args)?["status"],
        "pending"
    );
    let audit = command(&mut s.vault, "audit", &json!({}))?.to_string();
    for text in [audit, reply.to_string()] {
        assert!(!text.contains("fixture-") && !text.contains("synthetic-body"));
    }
    Ok(())
}

#[test]
fn import_rechecks_file_identity_and_live_grants_before_writing() -> Result<()> {
    let mut s = Setup::new()?;
    let a = import_file(&s, "fixture-first", "note")?;
    let b = import_file(&s, "fixture-last", "token")?;
    let args = json!({"files":[a,b]});
    for policy in [
        json!({"exclude_types":["token"]}),
        json!({"exclude_categories":["uncategorized"]}),
    ] {
        s.enable_import(policy)?;
        assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone()).is_err());
    }
    s.enable_import(json!({}))?;
    let retry = approve_import(&mut s, args.clone())?;
    let last = Path::new(b["path"].as_str().unwrap());
    std::fs::rename(last, last.with_extension("old"))?;
    std::fs::write(last, "synthetic-body-fixture-last\n")?;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, retry)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    std::fs::write(last, [0xff, 0])?;
    let retry = approve_import(&mut s, args.clone())?;
    assert_eq!(
        s.session.snapshot()["pending"][0]["details"]["checks"][1]["problem"],
        "text"
    );
    assert!(s.decide_import(&retry, &[0, 1], &[]).is_err());
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, retry).is_err());
    s.session.clear_access();
    std::fs::write(last, "synthetic-body")?;
    let retry = approve_import(&mut s, args.clone())?;
    let issued = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"token":["token"]},"minutes":10}),
    )?;
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, retry).is_err());
    command(&mut s.vault, "mcp_pause", &json!({"id":issued["id"]}))?;
    let retry = approve_import(&mut s, args.clone())?;
    let snapshot = s.session.snapshot();
    let row = &snapshot["pending"][0]["details"]["checks"][1];
    assert_eq!(row["problem"], "grants");
    assert_eq!(row["grants"][0]["status"], "paused");
    assert!(s.decide_import(&retry, &[0, 1], &[]).is_err());
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, retry).is_err());
    s.session.clear_access();
    command(&mut s.vault, "mcp_revoke", &json!({"id":issued["id"]}))?;
    s.vault
        .set_meta_value("relay_url", "https://fixture.invalid")?;
    s.vault.conn.execute_batch(
        "CREATE TRIGGER stop_import BEFORE INSERT ON pending
         WHEN (SELECT count(*) FROM pending) > 0
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )?;
    let retry = approve_import(&mut s, args.clone())?;
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, retry).is_err());
    assert_eq!(s.vault.items()?.len(), 1);
    assert_eq!(s.vault.summary()?["sync_pending"], 0);
    Ok(())
}

#[test]
fn import_refuses_unsafe_paths_and_does_not_probe_before_approval() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    let mut file = import_file(&s, "fixture-path", "note")?;
    let path = PathBuf::from(file["path"].as_str().unwrap());
    for bad in [
        json!("relative"),
        json!(path.join("..").join("other")),
        json!(format!("{}\u{202e}txt", path.display())),
    ] {
        file["path"] = bad;
        assert!(s
            .call(CODEX, "", IMPORT_LOCAL_FILES, json!({"files":[file]}))
            .is_err());
    }
    let dir = path.with_extension("folder");
    std::fs::create_dir(&dir)?;
    let mut unsafe_paths = vec![path.with_extension("missing"), dir];
    #[cfg(unix)]
    {
        let link = path.with_extension("link");
        std::os::unix::fs::symlink(&path, &link)?;
        unsafe_paths.push(link);
        let parent = path.with_extension("dir");
        std::os::unix::fs::symlink(path.parent().unwrap(), &parent)?;
        unsafe_paths.push(parent.join(path.file_name().unwrap()));
    }
    let hard = path.with_extension("hard");
    let original = path.with_extension("original");
    std::fs::write(&original, "synthetic-hardlink")?;
    std::fs::hard_link(&original, &hard)?;
    unsafe_paths.push(hard);
    let large = path.with_extension("large");
    std::fs::File::create(&large)?.set_len(256 * 1024 + 1)?;
    unsafe_paths.push(large);
    for bad in unsafe_paths {
        file["path"] = json!(bad);
        let pending = s.call(CODEX, "", IMPORT_LOCAL_FILES, json!({"files":[file]}))?;
        let id = &pending["approval_id"];
        assert_eq!(
            s.decide_import(&pending, &[0], &[])
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
        assert!(!s.session.waiting(id.as_str().unwrap()));
        assert_eq!(
            s.call(CODEX, "", "get_approval_status", json!({"approval_id":id}))
                .unwrap_err()
                .to_string(),
            "APPROVAL_CANCELLED"
        );
    }
    assert_eq!(s.vault.items()?.len(), 1);
    Ok(())
}

#[test]
fn import_rejects_non_text_without_blocking_the_sync_queue() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    s.vault
        .set_meta_value("relay_url", "https://fixture.invalid")?;
    let first = import_file(&s, "fixture-text", "note")?;
    let last = import_file(&s, "fixture-control", "note")?;
    let path = last["path"].as_str().unwrap();
    let args = json!({"files":[first,last]});
    // 转义控制字符后，原始大小合规的二进制输入仍可能超过中继的密文上限。
    std::fs::write(path, vec![1; 256 * 1024])?;
    let args = approve_import(&mut s, args)?;
    assert_eq!(
        s.session.snapshot()["pending"][0]["details"]["checks"][1]["problem"],
        "text"
    );
    assert!(s.decide_import(&args, &[0, 1], &[]).is_err());
    let result = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone());
    assert_eq!(s.vault.summary()?["sync_pending"], 0);
    assert_eq!(result.unwrap_err().to_string(), "INVALID_REQUEST");
    assert_eq!(s.vault.items()?.len(), 1);
    s.call(
        CODEX,
        "",
        "get_approval_status",
        json!({"approval_id":args["approval_id"],"cancel":true}),
    )
    .unwrap_err();
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, args)
            .unwrap_err()
            .to_string(),
        "APPROVAL_CANCELLED"
    );
    // 恰好达到上限的普通文本仍可导入，制表符与换行须原样保留。
    let text = "x\t\r\n".repeat(64 * 1024);
    std::fs::write(path, &text)?;
    let approved = approve_import(&mut s, json!({"files":[last]}))?;
    let reply = s.call(CODEX, "", IMPORT_LOCAL_FILES, approved)?;
    let id = reply["results"][0]["item_ref"].as_str().unwrap();
    assert_eq!(s.vault.field(id, "body")?.as_deref(), Some(text.as_str()));
    assert_eq!(s.vault.summary()?["sync_pending"], 1);
    Ok(())
}

#[test]
fn import_requires_the_reviewed_category_and_order() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    let category = s
        .vault
        .command("category_save", &json!({"name":"Original"}))?["id"]
        .clone();
    let mut first = import_file(&s, "first", "recovery")?;
    first["category"] = category.clone();
    let last = import_file(&s, "last", "note")?;
    let args = approve_import(&mut s, json!({"files":[first,last]}))?;
    let mut reordered = args.clone();
    reordered["files"].as_array_mut().unwrap().reverse();
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, reordered).is_err());
    s.vault
        .command("category_save", &json!({"id":category,"name":"Renamed"}))?;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, args)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    assert_eq!(s.vault.items()?.len(), 1);
    Ok(())
}

#[test]
fn import_respects_ssh_key_labels_and_stable_ids() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    let key = s.vault.command(
        "save",
        &json!({"item":{
            "kind":"rsa","name":"primary","alias":"alias-key",
            "fields":[{"id":"private_key","label":"Private","mode":"secret","value":"fixture"}]
        }}),
    )?["id"]
        .clone();
    let mut server = crate::grants::tests::make_server_item("ssh", "qa.invalid", "qa", "");
    server["fields"][5]["value"] = json!(" alias-key ");
    let server_id = s.vault.command("save", &json!({"item":server}))?["id"].clone();
    let args = json!({"files":[import_file(&s,"alias-key","rsa")?]});
    let args = approve_import(&mut s, args)?;
    assert_eq!(
        s.session.snapshot()["pending"][0]["details"]["checks"][0]["problem"],
        "ssh_reference"
    );
    assert_eq!(
        s.decide_import(&args, &[0], &[]).unwrap_err().to_string(),
        "INACCESSIBLE"
    );
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args).is_err());

    let mut server = s
        .vault
        .command("detail", &json!({"id":server_id,"edit":true}))?;
    server["fields"][5]["value"] = key.clone();
    s.vault.command("save", &json!({"item":server}))?;
    let args = json!({"files":[import_file(&s,key.as_str().unwrap(),"rsa")?]});
    let args = approve_import(&mut s, args)?;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, args)?["results"][0]["status"],
        "imported"
    );
    let selected = resolve_ssh_key(&s.vault, key.as_str().unwrap(), s.now)?.unwrap();
    assert_eq!(selected.id, key);
    Ok(())
}

#[test]
fn notes_require_local_opt_in_and_never_change_hidden_fields_or_secrets() -> Result<()> {
    let mut s = Setup::new()?;
    let tool = "update_item_metadata";
    let change = json!({"item_ref":s.id,"notes":"fixture purpose","name":"marked"});
    let policy = json!({"allow_organize":true,"allow_notes":true});
    s.enable(policy.clone())?;
    assert_eq!(
        s.call(CODEX, "", tool, change.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    let before = s.vault.item_record(&s.id)?;
    assert_eq!(before.0.name, "integration");
    s.vault
        .set_meta_value("relay_url", "https://example.invalid")?;
    let mut draft = s.vault.command("detail", &json!({"id":s.id,"edit":true}))?;
    draft["notes_editable"] = json!(true);
    s.vault.command("save", &json!({"item":draft}))?;
    assert_eq!(s.vault.item_record(&s.id)?.1, before.1);
    assert_eq!(s.vault.summary()?["sync_pending"], 0);
    for disabled in [
        json!({"allow_organize":true}),
        json!({"allow_notes":true}),
        json!({"allow_organize":true,"allow_notes":true,"exclude_items":[s.id]}),
    ] {
        s.enable(disabled)?;
        assert_eq!(
            s.call(CODEX, "", tool, change.clone())
                .unwrap_err()
                .to_string(),
            "INACCESSIBLE"
        );
    }
    s.enable(policy)?;
    for mut invalid in [
        json!({}),
        json!({"name":null}),
        json!({"alias":false}),
        json!({"category":0}),
        json!({"notes":""}),
        json!({"notes":"  "}),
        json!({"notes":true}),
        json!({"notes":"a\rb"}),
        json!({"notes":"a\tb"}),
        json!({"notes":"a\n\u{202e}b"}),
        json!({"notes":"x".repeat(import_spec::MAX_PURPOSE_CHARS + 1)}),
        json!({"notes":"qa","notes_editable":true}),
    ] {
        invalid["item_ref"] = json!(s.id);
        assert_eq!(
            s.call(CODEX, "", tool, invalid).unwrap_err().to_string(),
            "INVALID_REQUEST"
        );
    }
    assert_eq!(
        s.call(CODEX, "", tool, change.clone())?,
        json!({"ok":true,"item_ref":s.id})
    );
    let updated = s.vault.item(&s.id)?;
    assert_eq!(updated.notes.as_deref(), Some("fixture purpose"));
    assert_eq!(updated.fields, before.0.fields);
    assert!(s.vault.notes_editable(&updated)?);
    s.call(CODEX, "", tool, change)?;
    assert_eq!(s.vault.summary()?["sync_pending"], 1);
    assert_eq!(
        s.call(
            CODEX,
            "",
            "list_authorized_items",
            json!({"query":"fixture purpose"})
        )?["items"],
        json!([])
    );
    assert!(s
        .call(
            CODEX,
            "",
            "read_fields",
            json!({"item_ref":s.id,"field_ids":["notes"]})
        )
        .is_err());
    assert!(!command(&mut s.vault, "audit", &json!({}))?
        .to_string()
        .contains("fixture purpose"));
    let prefix = "设备\n";
    let text = format!(
        "{prefix}{}",
        "用".repeat(import_spec::MAX_PURPOSE_CHARS - prefix.chars().count())
    );
    s.call(CODEX, "", tool, json!({"item_ref":s.id,"notes":text}))?;
    s.call(CODEX, "", tool, json!({"item_ref":s.id,"alias":"updated"}))?;
    assert_eq!(s.vault.item(&s.id)?.notes.as_deref(), Some(text.as_str()));
    let clear = json!({"item_ref":s.id,"notes":null});
    assert_eq!(
        s.call(CODEX, "", tool, clear.clone())?,
        json!({"ok":true,"item_ref":s.id})
    );
    s.call(CODEX, "", tool, clear.clone())?;
    let cleared = s.vault.item(&s.id)?;
    assert!(cleared.notes.is_none());
    assert!(s.vault.notes_editable(&cleared)?);
    assert_eq!(cleared.fields, before.0.fields);
    assert_eq!(s.vault.summary()?["sync_pending"], 4);
    let mut draft = s.vault.command("detail", &json!({"id":s.id,"edit":true}))?;
    assert_eq!(draft["notes_editable"], true);
    draft["notes_editable"] = json!(false);
    s.vault.command("save", &json!({"item":draft}))?;
    assert_eq!(s.vault.summary()?["sync_pending"], 4);
    assert!(s.call(CODEX, "", tool, clear).is_err());
    assert!(s
        .call(
            CODEX,
            "",
            tool,
            json!({"item_ref":s.id,"notes":"no longer allowed"})
        )
        .is_err());
    Ok(())
}

#[test]
fn import_notes_permission_requires_a_separate_desktop_choice_per_selected_file() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({"allow_organize":true,"allow_notes":true}))?;
    let mut first = import_file(&s, "marked", "note")?;
    first["purpose"] = json!("设备 A\r\n用途说明\n\n保留原件");
    let second = import_file(&s, "unmarked", "token")?;
    let skipped = json!({"path":s.import_root()?.join("absent"),"name":"skipped","kind":"note"});
    let mut args = json!({"files":[first, skipped, second]});
    let mut bad = args.clone();
    bad["notes_editable"] = json!([0]);
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, bad).is_err());
    let req = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
    let id = &req["approval_id"];
    for invalid in [json!([1]), json!([3]), json!(true), json!(null)] {
        let bad =
            json!({"id":id,"approved":true,"minutes":0,"selected":[0],"notes_editable":invalid});
        assert!(s.session.decide(&s.vault, &bad, "desktop", s.now).is_err());
    }
    // 桌面选择顺序不影响回执顺序和备注许可对应的原始文件。
    s.decide_import(&req, &[2, 0], &[0])?;
    args["approval_id"] = id.clone();
    let result = s.call(CODEX, "", IMPORT_LOCAL_FILES, args)?;
    assert!(!result.to_string().contains("notes"));
    assert!(!result.to_string().contains("设备"));
    let refs = &result["results"];
    let a = s.vault.item(refs[0]["item_ref"].as_str().unwrap())?;
    assert_eq!(refs[1], json!({"status":"skipped"}));
    let b = s.vault.item(refs[2]["item_ref"].as_str().unwrap())?;
    assert_eq!(a.notes.as_deref(), first["purpose"].as_str());
    assert!(s.vault.notes_editable(&a)?);
    assert!(!s.vault.notes_editable(&b)?);
    let tool = "update_item_metadata";
    s.call(
        CODEX,
        "",
        tool,
        json!({"item_ref":a.id, "notes":"设备 B\n更新用途"}),
    )?;
    assert_eq!(s.vault.item(&a.id)?.fields, a.fields);
    assert!(s
        .call(CODEX, "", tool, json!({"item_ref":b.id,"notes":null}))
        .is_err());
    assert_eq!(s.vault.item(&b.id)?, b);
    let audit = command(&mut s.vault, "audit", &json!({}))?;
    assert!(!audit.to_string().contains("设备"));
    Ok(())
}

#[test]
fn note_permission_is_local_and_remote_edits_invalidate_stale_consent() -> Result<()> {
    use crate::vault::RemoteRecord;
    let mut s = Setup::new()?;
    let mut peer = Vault::join(
        &s.root.path().join("peer"),
        s.vault.pair_material()?,
        "peer-password",
    )?;
    let draft = s.vault.command("detail", &json!({"id":s.id,"edit":true}))?;
    let mut empty = draft.clone();
    empty["notes"] = Value::Null;
    empty["notes_editable"] = json!(true);
    s.vault.command("save", &json!({"item":empty}))?;
    s.enable(json!({"allow_organize":true,"allow_notes":true}))?;
    s.call(
        CODEX,
        "",
        "update_item_metadata",
        json!({"item_ref":s.id,"notes":"safe description"}),
    )?;
    let copy = |v: &Vault, version| -> Result<RemoteRecord> {
        Ok(RemoteRecord {
            id: s.id.clone(),
            body: v.item_record(&s.id)?.1,
            version,
            source: "fixture".into(),
        })
    };
    let stale = s.vault.command("detail", &json!({"id":s.id,"edit":true}))?;
    peer.apply_remote(&[copy(&s.vault, 1)?], "1")?;
    assert!(!peer.notes_editable(&peer.item(&s.id)?)?);
    for (version, notes) in [(2, "private replacement"), (3, "safe description")] {
        let mut edit = peer.command("detail", &json!({"id":s.id,"edit":true}))?;
        edit["notes"] = json!(notes);
        peer.command("save", &json!({"item":edit}))?;
        s.vault.apply_remote(&[copy(&peer, version)?], "next")?;
        assert!(!s.vault.notes_editable(&s.vault.item(&s.id)?)?);
        if version == 2 {
            assert_eq!(
                s.vault
                    .command("save", &json!({"item":stale}))
                    .unwrap_err()
                    .to_string(),
                "EDIT_CONFLICT"
            );
        }
    }
    Ok(())
}

#[test]
fn import_review_can_fix_a_conflict_and_skip_granted_and_duplicate_content() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    s.vault
        .set_meta_value("relay_url", "https://fixture.invalid")?;
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({
            "label":"Inventory","type_scope":{"token":["name"]},"minutes":0
        }),
    )?;
    let mut first = import_file(&s, "valid", "note")?;
    let mut second = import_file(&s, "conflict", "note")?;
    let third = import_file(&s, "grant-conflict", "token")?;
    let duplicate = import_file(&s, "duplicate-body", "note")?;
    first["name"] = json!("same");
    second["name"] = json!("same");
    std::fs::copy(
        first["path"].as_str().unwrap(),
        duplicate["path"].as_str().unwrap(),
    )?;
    let mut request = json!({"files":[first,second,third,duplicate]});
    let pending = s.call(CODEX, "", IMPORT_LOCAL_FILES, request.clone())?;
    s.decide_import(&pending, &[0, 1, 2, 3], &[0])?;
    request["approval_id"] = pending["approval_id"].clone();
    let id = &request["approval_id"];
    let pending = s.call(CODEX, "", "get_approval_status", json!({"approval_id":id}))?;
    assert_eq!(pending["status"], "pending");
    assert!(!pending.to_string().contains("duplicate"));
    let snapshot = s.session.snapshot();
    let review = &snapshot["pending"][0]["details"];
    assert_eq!(review["synced"], true);
    assert_eq!(review["notes_editable"], json!([0]));
    assert_eq!(review["checks"][1]["problem"], "name");
    assert_eq!(review["checks"][2]["grants"][0]["label"], "Inventory");
    assert_eq!(
        review["checks"][2]["grants"][0]["fields"],
        json!([["name", false]])
    );
    assert_eq!(review["checks"][3]["similar"], true);
    assert!(!review.to_string().contains("synthetic-body"));
    assert!(!review
        .to_string()
        .contains(grant["token"].as_str().unwrap()));
    assert!(s.session.view(id.as_str().unwrap()).is_none());
    let mut edit = json!({"id":id,"revision":review["revision"],"files":review["files"]});
    for (key, altered) in [
        ("path", json!("/new/path")),
        ("kind", json!("ssh_public_key")),
        ("purpose", json!("different")),
        ("new_category", json!("injected")),
    ] {
        let mut bad = edit.clone();
        bad["files"][1][key] = altered;
        assert!(s.session.revise_import(&s.vault, &bad).is_err());
    }
    edit["files"][1]["name"] = json!("resolved");
    let result = s.session.revise_import(&s.vault, &edit)?;
    assert_eq!(result["checks"][1]["problem"], Value::Null);
    let stale =
        json!({"id":id,"approved":true,"minutes":0,"selected":[0,1],"revision":review["revision"]});
    assert!(s
        .session
        .decide(&s.vault, &stale, "desktop", s.now)
        .is_err());
    assert!(s.decide_import(&request, &[0, 1, 2], &[]).is_err());
    s.decide_import(&request, &[0, 1], &[1])?;
    let receipt = s.call(CODEX, "", IMPORT_LOCAL_FILES, request)?;
    assert_eq!(receipt["results"][2], json!({"status":"skipped"}));
    assert_eq!(receipt["results"][3], json!({"status":"skipped"}));
    assert!(!receipt.to_string().contains("same"));
    let result = s
        .vault
        .item(receipt["results"][1]["item_ref"].as_str().unwrap())?;
    assert_eq!(result.name, "resolved");
    assert!(s.vault.notes_editable(&result)?);
    let first = s
        .vault
        .item(receipt["results"][0]["item_ref"].as_str().unwrap())?;
    assert!(!s.vault.notes_editable(&first)?);
    assert_eq!(s.vault.summary()?["sync_pending"], 2);
    Ok(())
}

#[test]
fn import_consent_limits_reading_and_lock_invalidates_inflight_work() -> Result<()> {
    let mut s = Setup::new()?;
    s.enable_import(json!({}))?;
    let a = import_file(&s, "include", "note")?;
    let mut b = import_file(&s, "skip", "token")?;
    b["path"] = json!(Path::new(b["path"].as_str().unwrap()).with_extension("absent"));
    let mut args = json!({"files":[a,b]});
    let request = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
    let decision = json!({"id":request["approval_id"],"approved":true,"minutes":0,"selected":[0]});
    let scan = s
        .session
        .begin_decision(&s.vault, &decision, "desktop", s.now)?
        .unwrap();
    let checked = scan.read(&|id| s.session.import_active(id))?;
    s.session.lock(false);
    assert!(s.session.finish_scan(&s.vault, checked, s.now).is_err());
    for lock in [true, false] {
        let request = s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())?;
        let approval = &request["approval_id"];
        s.session.decide(
            &s.vault,
            &json!({"id":approval,"approved":true,"minutes":0,"selected":[0]}),
            "desktop",
            s.now,
        )?;
        assert_eq!(s.session.snapshot()["pending"], json!([]));
        let mut retry = args.clone();
        retry["approval_id"] = approval.clone();
        let AccessPlan::Import(job) = s.session.prepare(
            &mut s.vault,
            CODEX,
            "",
            IMPORT_LOCAL_FILES,
            &retry,
            s.now,
            s.root.path(),
            None,
        )?
        else {
            panic!()
        };
        let values = job.read(&|id| s.session.import_active(id));
        if lock {
            s.session.lock(false);
            assert!(job.finish(&s.session, &mut s.vault, values, s.now).is_err());
            assert_eq!(s.vault.items()?.len(), 1);
        } else {
            let receipt = job.finish(&s.session, &mut s.vault, values, s.now)?;
            assert_eq!(receipt["results"][1], json!({"status":"skipped"}));
            assert_eq!(s.vault.items()?.len(), 2);
            args["approval_id"] = approval.clone();
            assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone()).is_err());
        }
    }
    Ok(())
}

#[test]
fn import_ssh_public_key_uses_rsa_policy_and_rejects_private_contents() -> Result<()> {
    let mut s = Setup::new()?;
    let public = import_file(&s, "public-key", "ssh_public_key")?;
    let args = json!({"files":[public]});
    s.enable_import(json!({"exclude_types":["rsa"]}))?;
    assert!(s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone()).is_err());
    s.enable_import(json!({}))?;
    let retry = approve_import(&mut s, args.clone())?;
    assert_eq!(
        s.session.snapshot()["pending"][0]["details"]["checks"][0]["problem"],
        "public_key"
    );
    assert!(s.decide_import(&retry, &[0], &[]).is_err());
    s.session.clear_access();
    let key = ssh_key::PublicKey::new(ssh_key::public::Ed25519PublicKey([42; 32]).into(), "")
        .to_openssh()
        .unwrap();
    std::fs::write(
        public["path"].as_str().unwrap(),
        format!("{key} private-fixture-comment\n"),
    )?;
    let approved = approve_import(&mut s, args)?;
    let reply = s.call(CODEX, "", IMPORT_LOCAL_FILES, approved)?;
    assert!(!reply.to_string().contains("ssh-ed25519"));
    let item = s
        .vault
        .item(reply["results"][0]["item_ref"].as_str().unwrap())?;
    assert_eq!(item.template_id(), "rsa");
    assert_eq!(
        item.find_field_by_key("public_key")
            .unwrap()
            .value
            .as_deref(),
        Some(key.as_str())
    );
    assert_eq!(item.find_field_by_key("private_key").unwrap().value, None);
    Ok(())
}

#[test]
fn import_certificate_respects_exclusions_grants_and_receipt_privacy() -> Result<()> {
    let mut s = Setup::new()?;
    let entry = import_file(&s, "certificate.pem", "certificate")?;
    let args = json!({"files":[entry]});
    s.enable_import(json!({"exclude_types":["certificate"]}))?;
    assert_eq!(
        s.call(CODEX, "", IMPORT_LOCAL_FILES, args.clone())
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    s.enable_import(json!({}))?;
    let grant = command(
        &mut s.vault,
        "mcp_issue",
        &json!({"type_scope":{"certificate":["certificate"]},"minutes":0}),
    )?;
    let blocked = approve_import(&mut s, args.clone())?;
    assert_eq!(
        s.session.snapshot()["pending"][0]["details"]["checks"][0]["problem"],
        "grants"
    );
    assert!(s.decide_import(&blocked, &[0], &[]).is_err());
    s.session.clear_access();
    command(&mut s.vault, "mcp_revoke", &json!({"id":grant["id"]}))?;
    let approved = approve_import(&mut s, args)?;
    let receipt = s.call(CODEX, "", IMPORT_LOCAL_FILES, approved)?;
    let item = s
        .vault
        .item(receipt["results"][0]["item_ref"].as_str().unwrap())?;
    assert_eq!(item.template_id(), "certificate");
    assert_eq!(
        item.find_field_by_key("certificate")
            .unwrap()
            .value
            .as_deref(),
        Some(TEST_CERTIFICATE)
    );
    for output in [receipt, command(&mut s.vault, "audit", &json!({}))?] {
        assert!(!output.to_string().contains("BEGIN CERTIFICATE"));
        assert!(!output.to_string().contains("certificate.pem"));
    }
    Ok(())
}

#[test]
fn imported_item_enters_a_paired_vault_without_extending_its_existing_code() -> Result<()> {
    use crate::vault::RemoteRecord;
    let mut sender = Setup::new()?;
    sender.enable_import(json!({}))?;
    let mut receiver = Vault::join(
        &sender.root.path().join("receiver-import"),
        sender.vault.pair_material()?,
        "receiver-password",
    )?;
    sender
        .vault
        .set_meta_value("relay_url", "https://fixture.invalid")?;
    let grant = command(
        &mut receiver,
        "mcp_issue",
        &json!({"type_scope":{"token":["token"]},"minutes":0}),
    )?;
    let file = import_file(&sender, "paired-token", "token")?;
    let args = approve_import(&mut sender, json!({"files":[file]}))?;
    let receipt = sender.call(CODEX, "", IMPORT_LOCAL_FILES, args)?;
    let record = sender
        .vault
        .conn
        .query_row("SELECT record_id,body FROM pending", [], |row| {
            Ok(RemoteRecord {
                id: row.get(0)?,
                body: row.get(1)?,
                version: 1,
                source: "sender".into(),
            })
        })?;
    assert_eq!(record.id, receipt["results"][0]["item_ref"]);
    receiver.apply_remote(std::slice::from_ref(&record), "first")?;
    let token = grant["token"].as_str().unwrap();
    let read = json!({"item_ref":record.id,"field_ids":["token"]});
    let content = std::fs::read_to_string(file["path"].as_str().unwrap())?;
    assert_eq!(receiver.field(&record.id, "token")?.unwrap(), content);
    assert_eq!(
        access(&mut receiver, token, "read_fields", &read, sender.now)
            .unwrap_err()
            .to_string(),
        "INACCESSIBLE"
    );
    let pending = sync_review::list(&receiver, 1, &json!({}))?;
    assert_eq!(pending["pending"], 1);
    assert!(!pending.to_string().contains("synthetic-body"));
    sync_review::decide(
        &receiver,
        1,
        &json!({"decision":"allow","reviews":[pending["rows"][0]["review_id"]]}),
    )?;
    assert_eq!(
        access(&mut receiver, token, "read_fields", &read, sender.now)?["fields"]["token"]["value"],
        content
    );
    Ok(())
}
