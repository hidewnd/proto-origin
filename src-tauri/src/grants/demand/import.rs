//! 请求只绑定用户看过的路径和元数据。目录与文件的读取必须等待桌面确认。
use super::*;
use crate::vault::file_import::{self, Batch, Bodies, Entry, Inspection, Selection};
use std::collections::BTreeMap;

impl Policy {
    pub(crate) fn check_import(&self, files: &[Entry]) -> Result<()> {
        // 旧库未配置目录也须拒绝。整批先做范围判断，不能通过部分审批探测范围外文件。
        ensure!(self.enabled && self.allow_import, "INACCESSIBLE");
        for entry in files {
            let (kind, _) = entry.kind.destination();
            ensure!(
                file_import::within_roots(&entry.path, &self.import_roots)
                    && !self.excludes_type_or_category(kind, entry.category.as_deref()),
                "INACCESSIBLE"
            );
        }
        Ok(())
    }
}

pub(super) fn preview(v: &Vault, p: &Policy, call: &AccessCall<'_>) -> Result<(Preview, Batch)> {
    ensure!(!matches!(call.source, Source::Unknown(_)), "INACCESSIBLE");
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
    #[cfg(windows)]
    let mut entries = entries;
    #[cfg(windows)]
    for entry in &mut entries {
        entry.bind_local_root(&p.import_roots)?;
    }
    p.check_import(&entries)?;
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
        #[cfg(windows)]
        if entry.path != files[index]["path"] {
            details["files"][index]["path"] = json!(entry.path);
        }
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
    paths: Vec<String>,
    selection: Selection,
}

pub(crate) struct ScanResult {
    id: String,
    selection: Selection,
    inspection: Inspection,
}

impl Scan {
    pub(super) fn new(id: &str, batch: &Batch, args: &Value) -> Result<Self> {
        Ok(Self {
            id: id.into(),
            selection: Selection::from_args(args, batch.files.len())?,
            paths: batch.files.iter().map(|file| file.path.clone()).collect(),
        })
    }

    pub(crate) fn read(self, active: &dyn Fn(&str) -> bool) -> Result<ScanResult> {
        Ok(ScanResult {
            inspection: Inspection::read(
                &self.paths,
                self.selection.indices.iter().copied(),
                &|| active(&self.id),
            )?,
            id: self.id,
            selection: self.selection,
        })
    }
}

impl Session {
    // 修改策略、撤销信任和锁库都会移除申请。锁外扫描及重读在下一个文件前检查同一申请。
    pub(crate) fn import_active(&self, id: &str) -> bool {
        self.requests.get(id).is_some_and(|r| {
            r.operation.target.tool == IMPORT_LOCAL_FILES
                && matches!(r.state, State::Waiting | State::Used)
                && r.expires > crate::vault::now()
        })
    }

    // 扫描期间可锁库、换库、拒绝或撤销客户端。回到当前会话重新领取同一条待处理申请。
    pub(crate) fn finish_scan(&mut self, v: &Vault, checked: ScanResult, now: i64) -> Result<()> {
        self.prune(now);
        let r = self
            .requests
            .get_mut(&checked.id)
            .filter(|r| r.state == State::Waiting)
            .context("APPROVAL_EXPIRED")?;
        let batch = r.approved.import.as_mut().context("INACCESSIBLE")?;
        ensure!(batch.inspection.is_none(), "APPROVAL_EXPIRED");
        let policy = load_policy(v)?.on_demand;
        batch.selection = checked.selection;
        let details = match batch.inspect(v, checked.inspection, now, Some(&policy)) {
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
        r.approve(v, &checked.id, "desktop", "once", 0, now);
        Ok(())
    }

    pub(crate) fn revise_import(&mut self, v: &Vault, args: &Value) -> Result<Value> {
        let id = args["id"].as_str().context("INVALID_REQUEST")?;
        ensure!(self.waiting(id), "APPROVAL_EXPIRED");
        let r = self.requests.get_mut(id).context("APPROVAL_EXPIRED")?;
        let batch = r.approved.import.as_mut().context("INACCESSIBLE")?;
        let p = load_policy(v)?.on_demand;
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
    pub(crate) fn read(&self, active: &dyn Fn(&str) -> bool) -> Result<Bodies> {
        self.batch.read_selected(&|| active(&self.id))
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
