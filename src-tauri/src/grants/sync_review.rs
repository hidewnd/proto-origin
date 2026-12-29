//! 同步接收端的旧授权例外。条目和决定分别归协议库与本机授权码所有。
use super::*;
use anyhow::ensure;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum SyncHold {
    Pending,
    Excluded,
}

// 同页多次变更只按最终接纳的条目判断。中途移入回收站仍要清理旧版按 ID 签发的权限。
#[derive(Default)]
pub(crate) struct RecordChanges {
    pub added: BTreeMap<String, Item>,
    pub trashed: BTreeSet<String>,
    pub deleted: BTreeSet<String>,
}

impl RecordChanges {
    pub(crate) fn trashed(item_id: impl Into<String>) -> Self {
        let mut changes = Self::default();
        changes.trashed.insert(item_id.into());
        changes
    }

    pub(crate) fn apply(self, tx: &Transaction, key: &[u8; 32], vault_id: &str) -> Result<()> {
        if self.added.is_empty() && self.trashed.is_empty() && self.deleted.is_empty() {
            return Ok(());
        }
        let now = crate::vault::now();
        for (id, mut grant) in load_grants(tx, key, vault_id)? {
            let mut changed = false;
            for removed in self.trashed.iter().chain(&self.deleted) {
                changed |= grant.scope.remove(removed).is_some();
            }
            for deleted in &self.deleted {
                changed |= grant.sync_holds.remove(deleted).is_some();
            }
            if grant.is_live(now) {
                for (item_id, item) in &self.added {
                    if !self.deleted.contains(item_id)
                        && !grant.sync_holds.contains_key(item_id)
                        && matching_fields_for_item(&grant, item).is_some()
                    {
                        grant.sync_holds.insert(item_id.clone(), SyncHold::Pending);
                        changed = true;
                    }
                }
            }
            if changed {
                store_grant(tx, key, vault_id, &id, &grant)?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Allow,
    Exclude,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    decision: Decision,
    reviews: Vec<String>,
}

struct ReviewContext<'a> {
    vault: &'a Vault,
    generation: u64,
    now: i64,
    isolated: bool,
    categories: BTreeMap<String, String>,
}

impl<'a> ReviewContext<'a> {
    fn load(vault: &'a Vault, generation: u64) -> Result<Self> {
        let categories = vault
            .categories()?
            .into_iter()
            .map(|category| (category.id, category.name))
            .collect();
        Ok(Self {
            vault,
            generation,
            now: crate::vault::now(),
            isolated: load_policy(vault)?.forward.enabled,
            categories,
        })
    }

    fn build_row(
        &self,
        id: &str,
        grant: &Grant,
        record: (&str, &Item, &str),
        fields: Vec<(String, bool)>,
        hold: SyncHold,
    ) -> Result<(Value, String)> {
        let (item_id, item, body) = record;
        let category = item
            .category
            .as_deref()
            .and_then(|cid| self.categories.get(cid))
            .map(String::as_str);
        let mut row = grant.access_summary(id, fields, self.now, self.isolated);
        row["item_id"] = json!(item_id);
        row["name"] = json!(item.name);
        row["kind"] = json!(item.template_id());
        row["category"] = json!(category);
        row["state"] = json!(hold);
        // 标识只对本机当前解锁会话和展示版本有效。使用次数变化不应使用户的选择失效。
        let review = hash(&serde_json::to_string(&(
            self.generation,
            &self.vault.instance,
            hash(body),
            &row,
            &grant.type_scope,
            &grant.categories,
        ))?);
        Ok((row, review))
    }
}

pub(crate) fn list(v: &Vault, generation: u64, args: &Value) -> Result<Value> {
    let summary_only = args["summary_only"] == true;
    let filter = args
        .get("state")
        .map(|value| SyncHold::deserialize(value).map_err(|_| anyhow!("INVALID_REQUEST")))
        .transpose()?;
    let now = crate::vault::now();
    let ctx = if summary_only {
        None
    } else {
        Some(ReviewContext::load(v, generation)?)
    };
    let mut rows = Vec::new();
    let mut records = BTreeMap::new();
    let mut pending_items = BTreeSet::new();
    let mut pending = 0;
    let mut refresh_at = None;
    for (id, grant) in load_grants(&v.conn, &v.key, &v.id)? {
        if grant.sync_holds.is_empty() || !grant.is_live(now) {
            continue;
        }
        for (item_id, &hold) in &grant.sync_holds {
            if !records.contains_key(item_id) {
                records.insert(item_id.clone(), v.item_record(item_id)?);
            }
            let (item, body) = &records[item_id];
            if !item.available(now) {
                continue;
            }
            let Some(fields) = matching_fields_for_item(&grant, item) else {
                continue;
            };
            // 授权和条目过期不产生同步事件。告知当前页面下一个需要重新汇总的时刻。
            refresh_at = [refresh_at, item.expires, grant.expires_at]
                .into_iter()
                .flatten()
                .min();
            if hold == SyncHold::Pending {
                pending += 1;
                pending_items.insert(item_id.clone());
            }
            let Some(ctx) = ctx.as_ref() else {
                continue;
            };
            if filter.is_some_and(|state| state != hold) {
                continue;
            }
            let (mut row, review) =
                ctx.build_row(&id, &grant, (item_id, item, body), fields, hold)?;
            row["review_id"] = json!(review);
            rows.push(row);
        }
    }
    Ok(json!({
        "rows": rows,
        "pending": pending,
        "items": pending_items.len(),
        "refresh_at": refresh_at
    }))
}

pub(crate) fn decide(v: &Vault, generation: u64, args: &Value) -> Result<Value> {
    let input = Selection::deserialize(args).map_err(|_| anyhow!("INVALID_REQUEST"))?;
    let count = input.reviews.len();
    let mut selected: BTreeSet<_> = input.reviews.into_iter().collect();
    ensure!(count > 0 && count == selected.len(), "INVALID_REQUEST");

    let tx = v.conn.unchecked_transaction()?;
    let ctx = ReviewContext::load(v, generation)?;
    let mut records = BTreeMap::new();
    let mut pending_items = BTreeSet::new();
    let mut pending = 0;
    let mut processed = 0;
    for (id, mut grant) in load_grants(&tx, &v.key, &v.id)? {
        if grant.sync_holds.is_empty() || !grant.is_live(ctx.now) {
            continue;
        }
        let mut changes = Vec::new();
        for (item_id, &hold) in &grant.sync_holds {
            if !records.contains_key(item_id) {
                records.insert(item_id.clone(), v.item_record(item_id)?);
            }
            let (item, body) = &records[item_id];
            if !item.available(ctx.now) {
                continue;
            }
            let Some(fields) = matching_fields_for_item(&grant, item) else {
                continue;
            };
            let (_, review) = ctx.build_row(&id, &grant, (item_id, item, body), fields, hold)?;
            if selected.remove(&review) {
                ensure!(
                    hold == SyncHold::Pending || matches!(input.decision, Decision::Allow),
                    "SYNC_REVIEW_CHANGED"
                );
                changes.push(item_id.clone());
                processed += 1;
                continue;
            }
            if hold == SyncHold::Pending {
                pending += 1;
                pending_items.insert(item_id.clone());
            }
        }
        if !changes.is_empty() {
            for item in changes {
                if matches!(input.decision, Decision::Allow) {
                    grant.sync_holds.remove(&item);
                } else {
                    grant.sync_holds.insert(item, SyncHold::Excluded);
                }
            }
            store_grant(&tx, &v.key, &v.id, &id, &grant)?;
        }
    }
    // 任何一项因改名、切库、改策略或撤销而过期时，回滚前面所有决定。
    ensure!(selected.is_empty(), "SYNC_REVIEW_CHANGED");
    ensure!(!crate::native::screen_locked(), "VAULT_LOCKED");
    v.record_operation(match input.decision {
        Decision::Allow => "mcp_sync_allow",
        Decision::Exclude => "mcp_sync_exclude",
    })?;
    tx.commit()?;
    Ok(json!({
        "processed": processed,
        "pending": pending,
        "items": pending_items.len()
    }))
}
