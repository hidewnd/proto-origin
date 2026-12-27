//! 一次性任务只覆盖同一条目的有序清单。等待审批时仅保留摘要和版本绑定。
use super::*;
use forward::{TaskJob, TaskStep};

fn check_keys(value: &Value, allowed: &[&str]) -> Result<()> {
    let object = value.as_object().context("INVALID_REQUEST")?;
    ensure!(
        object.keys().all(|key| allowed.contains(&key.as_str())),
        "INVALID_REQUEST"
    );
    Ok(())
}

pub(super) fn prepare(
    v: &Vault,
    policy: &McpPolicy,
    grant: &Grant,
    mut op: Operation,
    call: &AccessCall<'_>,
) -> Result<(Preview, Option<ForwardJob>)> {
    let (args, now) = (call.args, call.now);
    check_keys(
        args,
        &["goal", "item_ref", "target", "key_item_ref", "steps"],
    )?;
    let goal = args["goal"].as_str().context("INVALID_REQUEST")?.trim();
    let steps = args["steps"].as_array().context("INVALID_REQUEST")?;
    ensure!(
        !goal.is_empty()
            && goal.chars().count() <= 200
            && !goal.chars().any(char::is_control)
            && (1..=16).contains(&steps.len()),
        "INVALID_REQUEST"
    );
    let uses_ssh = steps.iter().any(|s| s["tool"] == "forward_ssh");
    ensure!(
        uses_ssh || args.get("key_item_ref").is_none(),
        "INVALID_REQUEST"
    );
    let id = match (args.get("item_ref"), args.get("target")) {
        (Some(Value::String(id)), None) if !id.is_empty() => id.clone(),
        (None, Some(Value::String(target))) if !target.trim().is_empty() => {
            let target = target.trim();
            let mut matched = None;
            for item in v.items()? {
                if !item.available(now) || (uses_ssh && item.template_id() != "server") {
                    continue;
                }
                // 名称查找与公开搜索使用相同的可见范围，不能拿内部登录权限探测隐藏字段。
                let fields = match &grant.demand {
                    Some(_) => policy.on_demand.fields(&item),
                    None => authorized_fields_for_item(grant, &item),
                };
                let Some(fields) = fields else {
                    continue;
                };
                let can_see = |key: &str| fields.iter().any(|(k, secret)| k == key && !secret);
                if (can_see("name") && item.name == target)
                    || (can_see("alias") && item.alias.as_deref() == Some(target))
                    || (item.template_id() == "server"
                        && can_see("host")
                        && v.item_field_value(&item, "host")?
                            .and_then(|value| locator_value("host", value, grant.demand.is_some()))
                            .as_deref()
                            == Some(target))
                {
                    ensure!(matched.is_none(), "INACCESSIBLE");
                    matched = Some(item.id.clone());
                }
            }
            matched.context("INACCESSIBLE")?
        }
        _ => bail!("INVALID_REQUEST"),
    };
    let (item, record) = v.item_record(&id).map_err(|_| anyhow!("INACCESSIBLE"))?;
    ensure!(item.available(now), "INACCESSIBLE");
    op.target.item = id.clone();
    // 同一条目的所有步骤共用一次授权范围计算，按需读取仍需应用隐藏字段规则。
    let allowed = authorized_fields_for_item(grant, &item).context("INACCESSIBLE")?;
    let public;
    let visible =
        if grant.demand.is_some() && steps.iter().any(|step| step["tool"] == "read_fields") {
            public = policy.on_demand.fields(&item).context("INACCESSIBLE")?;
            &public
        } else {
            &allowed
        };
    let ssh = if uses_ssh {
        Some(prepare_ssh_login(
            v,
            grant,
            &item,
            &allowed,
            &record,
            &policy.forward,
            call,
        )?)
    } else {
        None
    };
    // 整份参数已由 op.exact 绑定，只补充目标和登录密钥的版本。
    let expires = if let Some(ssh) = &ssh {
        op.binding = ssh.binding.clone();
        op.key_item = ssh.key_item.clone();
        ssh.expires
    } else {
        op.binding = hash(&record);
        item.expires
    };
    let target = ssh
        .as_ref()
        .map_or(item.name.as_str(), |ssh| ssh.summary.as_str());
    // 先统一分析 SSH 步骤，清单、单独复核和实际任务都沿用本次分析，不重复解析。
    let mut commands = Vec::new();
    if let Some(ssh) = &ssh {
        for step in steps.iter().filter(|step| step["tool"] == "forward_ssh") {
            check_keys(step, &["tool", "command", "timeout_secs"])?;
            commands.push(SshJob::new(
                ssh.login.clone(),
                ssh.expires,
                step,
                policy.forward.ssh_timeout_secs,
            )?);
        }
    }
    // 手动码已覆盖基础查询。其余常规操作只确认整份清单，不逐条弹窗。
    let overview = call.task_start.is_none()
        && (grant.demand.is_some()
            || commands
                .iter()
                .any(|job| job.review.as_ref().is_some_and(|r| !r.separate())));
    let mut commands = commands.into_iter();
    let mut summary = String::new();
    if overview {
        summary = format!("任务 / Task · {goal}\n{target}\n仅本次，按顺序执行 / Once, in order");
        if uses_ssh {
            summary.push_str("\n登录凭据仅在本机使用 / Login credentials stay local");
        }
    }
    let review_from = call.task_start.unwrap_or(0);
    let mut task_review = None;
    let mut review_details = Value::Null;
    let mut details = Vec::with_capacity(steps.len());
    let mut jobs = Vec::with_capacity(steps.len());
    for (index, step) in steps.iter().enumerate() {
        let tool = normalize_tool_name(step["tool"].as_str().context("INVALID_REQUEST")?);
        op.components.insert((tool, ApprovalStage::Access));
        if overview {
            summary.push_str(&format!("\n{}. ", index + 1));
        }
        match tool {
            "read_fields" => {
                check_keys(step, &["tool", "field_ids"])?;
                // 任务内始终隔离密值，不能用字段步骤取出原本只供转发的密码或私钥。
                let fields =
                    resolve_fields(&item, visible, &step["field_ids"], true, "INVALID_REQUEST")?;
                if overview {
                    let names: Vec<_> = fields.iter().map(|(_, key)| *key).collect();
                    summary.push_str(&format!(
                        "向 AI 返回明文 / Return to AI · {}",
                        names.join(", ")
                    ));
                    details.push(json!({"kind":"read_fields","fields":names}));
                } else {
                    let values = read_fields(v, &item, &fields)?;
                    jobs.push(TaskStep::Read(values));
                }
            }
            "forward_ssh" => {
                let ssh = ssh.as_ref().context("INVALID_REQUEST")?;
                let job = commands.next().context("INVALID_REQUEST")?;
                let separate = job
                    .review
                    .as_ref()
                    .is_some_and(forward::SshReview::separate);
                // 改用清单提交同一条命令，仍受之前的单条命令拒绝冷却约束。
                if let Some(review) = &job.review {
                    op.components.insert(("forward_ssh", review.stage()));
                }
                match job.review {
                    review if overview => {
                        let labels = review.as_ref().map(forward::SshReview::labels);
                        if let Some((label, _)) = labels {
                            summary.push_str(&format!("[{label}] "));
                            if separate {
                                summary.push_str("[另行确认 / Separate approval] ");
                            }
                        }
                        summary.push_str(&job.command);
                        details.push(json!({
                            "kind":"ssh", "command":job.command,
                            "review":labels.map(|(_, key)| key), "separate":separate,
                            "reasons":review.as_ref().map(|r| &r.reasons),
                            "scopes":review.as_ref().map(|r| &r.scopes)
                        }));
                    }
                    Some(review) if separate && task_review.is_none() && index >= review_from => {
                        let step = index + 1;
                        let total = steps.len();
                        summary = format!("{goal} · {step}/{total}\n{target}\n{}", job.command);
                        review_details = ssh.target_details();
                        review_details["kind"] = json!("ssh");
                        review_details["command"] = json!(job.command);
                        review_details["goal"] = json!(goal);
                        review_details["step"] = json!(step);
                        review_details["total"] = json!(total);
                        task_review = Some((index, review));
                    }
                    _ => jobs.push(TaskStep::Ssh(job)),
                }
            }
            "forward_http" => {
                check_keys(
                    step,
                    &[
                        "tool",
                        "method",
                        "url",
                        "headers",
                        "body",
                        "auth_injection",
                        "timeout_secs",
                    ],
                )?;
                let http = prepare_http(v, grant, &item, &allowed, step, &policy.forward)?;
                if overview {
                    let (text, detail) = http.preview();
                    summary.push_str(&text);
                    details.push(detail);
                } else {
                    jobs.push(TaskStep::Http(http.job));
                }
            }
            _ => bail!("INVALID_REQUEST"),
        }
    }
    // 待批阶段仅交付展示信息。整份清单及每次独立复核通过后才交付可执行任务。
    let prepared = if overview || task_review.is_some() {
        None
    } else {
        Some(ForwardJob::Task(TaskJob {
            item_ref: id,
            access: forward::ForwardAccess {
                expires,
                ..Default::default()
            },
            steps: jobs,
        }))
    };
    let details = if overview {
        json!({
            "kind": "task",
            "goal": goal,
            "item_name": item.name,
            "ssh": ssh.as_ref().map(PreparedSsh::target_details),
            "steps": details
        })
    } else {
        review_details
    };
    Ok((
        Preview {
            op,
            summary,
            task_review,
            details,
            max: 0,
            scopes: vec!["once"],
        },
        prepared,
    ))
}
