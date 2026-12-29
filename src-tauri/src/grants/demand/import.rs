//! 请求只绑定用户看过的路径和元数据。目录与文件的读取必须等待桌面确认。
use super::*;
use crate::vault::file_import::{self, Batch, Bodies, Entry, Inspection};
use std::collections::BTreeMap;

pub(super) fn preview(v: &Vault, p: &Policy, call: &AccessCall<'_>) -> Result<(Preview, Batch)> {
    ensure!(
        p.allow_import && !matches!(call.source, Source::Unknown(_)),
        "INACCESSIBLE"
    );
    let args = call.args;
    let files = args["files"].as_array().context("INVALID_REQUEST")?;
    ensure!(
        args.as_object().is_some_and(|o| o.len() == 1)
            && (1..=import_spec::MAX_FILES).contains(&files.len()),
        "INVALID_REQUEST"
    );
    let entries = files
        .iter()
        .map(Entry::from_request)
        .collect::<Result<Vec<_>>>()?;
    let synced = v.is_sync_bound()?;
    let categories = if entries.iter().any(|entry| entry.category.is_some()) {
        v.categories()?
            .into_iter()
            .map(|c| (c.id, c.name))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };
    let mut details = json!({"kind":"import","files":files,"synced":synced});
    for (index, entry) in entries.iter().enumerate() {
        ensure!(
            !p.exclude_types.contains(entry.kind.destination().0)
                && !p
                    .exclude_categories
                    .contains(entry.category.as_deref().unwrap_or(UNCATEGORIZED_ID)),
            "INACCESSIBLE"
        );
        if let Some(id) = &entry.category {
            let name = categories.get(id).context("INACCESSIBLE")?;
            details["files"][index]["category_name"] = json!(name);
        }
    }
    let mut op = Operation::new(call, "");
    op.binding = hash(&details.to_string());
    Ok((
        Preview {
            op,
            task_review: None,
            summary: format!("本地文件导入 / Import local files · {}", entries.len()),
            details,
            max: 0,
            scopes: vec!["once"],
        },
        Batch::new(entries, synced),
    ))
}

pub(crate) struct Scan {
    id: String,
    files: Vec<Entry>,
    selected: Vec<usize>,
    inspection: Option<Inspection>,
}

impl Scan {
    pub(super) fn new(id: &str, batch: &Batch, args: &Value) -> Result<Self> {
        let selected = if args.get("selected").is_some() {
            file_import::selection(args, batch.files.len())?
        } else {
            (0..batch.files.len()).collect()
        };
        Ok(Self {
            id: id.into(),
            files: batch.files.clone(),
            selected,
            inspection: None,
        })
    }

    pub(crate) fn read(mut self, active: &dyn Fn() -> bool) -> Result<Self> {
        self.inspection = Some(Inspection::read(&self.files, &self.selected, active)?);
        Ok(self)
    }
}

impl Session {
    // 扫描期间可锁库、换库、拒绝或撤销客户端。回到当前会话重新领取同一条待处理申请。
    pub(crate) fn finish_scan(&mut self, v: &Vault, checked: Scan, now: i64) -> Result<()> {
        self.prune(now);
        let inspection = checked.inspection.context("INACCESSIBLE")?;
        let r = self
            .requests
            .get_mut(&checked.id)
            .filter(|r| r.state == State::Waiting)
            .context("APPROVAL_EXPIRED")?;
        let batch = r.approved.import.as_mut().context("INACCESSIBLE")?;
        ensure!(batch.inspection.is_none(), "APPROVAL_EXPIRED");
        let policy = load_policy(v)?.on_demand;
        let result = inspection
            .require_readable()
            .and_then(|()| batch.inspect(v, inspection, now, Some(&policy)));
        let details = match result {
            Ok(details) => details,
            Err(err) => {
                r.finish_review(State::Cancelled);
                audit(v, &checked.id, &r.operation, "inaccessible", "desktop");
                return Err(err);
            }
        };
        if batch.needs_review() {
            r.details = details;
            r.expires = now + i64::from(policy.expires_seconds);
            r.view["expires"] = json!(r.expires);
            return Ok(());
        }
        batch.selected = checked.selected;
        r.approve(v, &checked.id, "desktop", "once", 0, now);
        Ok(())
    }

    pub(crate) fn revise_import(&mut self, v: &Vault, args: &Value) -> Result<Value> {
        let id = args["id"].as_str().context("INVALID_REQUEST")?;
        ensure!(self.waiting(id), "APPROVAL_EXPIRED");
        let r = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        let batch = r.approved.import.as_mut().context("INACCESSIBLE")?;
        let p = load_policy(v)?.on_demand;
        ensure!(p.enabled && p.allow_import, "INACCESSIBLE");
        let next = batch.revise(v, args, Some(&p))?;
        r.details = next.clone();
        Ok(next)
    }
}

pub struct ImportJob {
    pub(super) id: String,
    pub(super) batch: Box<Batch>,
}

impl ImportJob {
    pub(crate) fn read(&self, active: &dyn Fn() -> bool) -> Result<Bodies> {
        self.batch.read_selected(active)
    }

    pub(crate) fn finish(
        self,
        session: &Session,
        v: &mut Vault,
        bodies: Result<Bodies>,
        now: i64,
    ) -> Result<Value> {
        let r = session
            .requests
            .get(&self.id)
            .filter(|r| r.state == State::Used && r.expires > now)
            .context("APPROVAL_EXPIRED")?;
        // 任何本地错误都不能向 MCP 返回路径、查重依据、已有条目或权限信息。
        let result = bodies.and_then(|values| self.batch.commit(v, values, now));
        let (outcome, result) = match result {
            Ok(receipt) => ("ok", Ok(receipt)),
            Err(e) if e.to_string() == "VAULT_LOCKED" => ("locked", Err(e)),
            Err(_) => ("inaccessible", Err(anyhow!("INACCESSIBLE"))),
        };
        audit(v, &self.id, &r.operation, outcome, "desktop");
        result
    }
}
