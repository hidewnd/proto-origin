use super::*;

// 用户未修改的字段沿用最新值。双方改为相同值也无需冲突；密钥字段组整体比较。
fn merge_edit<T: Eq + Clone>(draft: &mut T, base: &T, latest: &T) -> Result<()> {
    if draft == base {
        draft.clone_from(latest);
    } else if latest != base && draft != latest {
        bail!("EDIT_CONFLICT");
    }
    Ok(())
}

impl Vault {
    pub fn command(&mut self, action: &str, args: &Value) -> Result<Value> {
        match action {
            "list" => {
                let (categories, category_order) = self.ordered_categories()?;
                let uncategorized_name = self.uncategorized_name()?;
                let selected = args["category"].as_str().unwrap_or("all");
                let query = args["query"].as_str().unwrap_or("").to_lowercase();
                let mut items = vec![];
                let bound = has_relay_url(&self.conn)?;
                for (id, body, _) in self.all_records()? {
                    let Record::Item(item) = self.decode(&id, &body)? else {
                        continue;
                    };
                    let category = item
                        .category
                        .as_ref()
                        .and_then(|id| categories.iter().find(|c| &c.id == id));
                    if (selected == "trash") != item.trashed {
                        continue;
                    }
                    if selected == UNCATEGORIZED_ID && category.is_some() {
                        continue;
                    }
                    if !["all", "trash", UNCATEGORIZED_ID].contains(&selected)
                        && category.map(|c| c.id.as_str()) != Some(selected)
                    {
                        continue;
                    }
                    let haystack = format!(
                        "{}\n{}\n{}\n{}",
                        item.name,
                        item.alias.as_deref().unwrap_or(""),
                        item.notes.as_deref().unwrap_or(""),
                        category.map(|c| c.name.as_str()).unwrap_or("")
                    );
                    if !haystack.to_lowercase().contains(&query) {
                        continue;
                    }
                    let conflict = self
                        .conn
                        .query_row("SELECT 1 FROM conflicts WHERE id=?1", [&id], |r| {
                            r.get::<_, i64>(0)
                        })
                        .optional()?
                        .is_some();
                    let pending = self
                        .conn
                        .query_row(
                            "SELECT 1 FROM pending WHERE record_id=?1 LIMIT 1",
                            [&id],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()?
                        .is_some();
                    let sync = if conflict {
                        "conflict"
                    } else if pending {
                        "pending"
                    } else if bound {
                        "synced"
                    } else {
                        "local"
                    };
                    items.push(json!({"id":id,"name":item.name,"kind":item.kind,"template":item.template().map(|t| t.id.as_str()),"expired":item.expires.is_some_and(|at|now()>=at),"trashed":item.trashed,"category":category.map(|c|&c.id),"expires":item.expires,"sync":sync}));
                }
                items.sort_by_key(|item| item["name"].as_str().unwrap_or_default().to_lowercase());
                Ok(
                    json!({
                        "items": items,
                        "categories": categories.into_iter().map(|c| json!({"id": c.id, "name": c.name})).collect::<Vec<_>>(),
                        "category_order": category_order,
                        "uncategorized_name": uncategorized_name,
                    }),
                )
            }
            "detail" => {
                let (mut item, body) = self.item_record(required(args, "id")?)?;
                if let Some(id) = &item.category {
                    if !self.categories()?.iter().any(|c| &c.id == id) {
                        item.category = None;
                    }
                }
                if args["edit"] == true {
                    // 已有密文同时标识版本、绑定条目并提供合并基准，不额外缓存明文草稿。
                    let mut draft = serde_json::to_value(&item)?;
                    if self.notes_editable(&item)? {
                        draft["notes_editable"] = Value::Bool(true);
                    }
                    draft["edit_base"] = Value::String(body);
                    return Ok(draft);
                }
                Ok(serde_json::to_value(item.masked())?)
            }
            "reveal" => Ok(serde_json::to_value(
                self.field(required(args, "id")?, required(args, "field")?)?,
            )?),
            "file_import_review" => self.revise_file_import(args),
            "file_import_cancel" => self.cancel_file_import(args),
            "browser_import" => self.import_browser_logins(args),
            "browser_import_cancel" => {
                let id = required(args, "id")?;
                if self.browser_import.as_ref().is_some_and(|p| p.id == id) {
                    self.browser_import = None;
                }
                Ok(Value::Null)
            }
            "save" => {
                let mut data = args["item"].clone();
                let object = data.as_object_mut().context("条目格式无效")?;
                let base = object.remove("edit_base");
                let notes_editable = object
                    .remove("notes_editable")
                    .map(|value| value.as_bool().context("INVALID_REQUEST"))
                    .transpose()?;
                let mut item: Item = serde_json::from_value(data).context("条目格式无效")?;
                let previous = if item.id.is_empty() {
                    if base.is_some() {
                        bail!("EDIT_CONFLICT");
                    }
                    item.id = uuid();
                    None
                } else {
                    valid_id(&item.id)?;
                    let (previous, body) = self.item_record(&item.id)?;
                    if notes_editable == Some(true) && base.is_none() {
                        bail!("EDIT_CONFLICT");
                    }
                    if let Some(base) = base {
                        let base = base.as_str().context("EDIT_CONFLICT")?;
                        if base != body {
                            let Record::Item(old) = self.decode(&item.id, base)? else {
                                bail!("EDIT_CONFLICT");
                            };
                            if old.trashed != previous.trashed
                                || old.kind != previous.kind
                                || (notes_editable == Some(true) && old.notes != previous.notes)
                            {
                                bail!("EDIT_CONFLICT");
                            }
                            merge_edit(&mut item.name, &old.name, &previous.name)?;
                            merge_edit(&mut item.alias, &old.alias, &previous.alias)?;
                            merge_edit(&mut item.category, &old.category, &previous.category)?;
                            merge_edit(&mut item.notes, &old.notes, &previous.notes)?;
                            merge_edit(&mut item.expires, &old.expires, &previous.expires)?;
                            merge_edit(&mut item.fields, &old.fields, &previous.fields)?;
                        }
                    }
                    item.trashed_at = previous.trashed_at;
                    Some(previous)
                };
                if let Some(id) = &item.category {
                    if !self.categories()?.iter().any(|c| &c.id == id) {
                        bail!("分类不存在");
                    }
                }
                for field in &mut item.fields {
                    field.present = None;
                    if item.kind == "custom" {
                        field.protect_template_secret();
                    }
                }
                for (id, label, mode) in fixed_fields(&item.kind)? {
                    if let Some(field) = item.fields.iter_mut().find(|f| f.id == id) {
                        field.mode = mode.into();
                        field.label = label.into();
                    } else {
                        item.fields.push(Field {
                            id: id.into(),
                            label: label.into(),
                            mode: mode.into(),
                            value: None,
                            present: None,
                        });
                    }
                }
                validate_item(&item)?;
                if item.kind == "custom" {
                    item.validate_template_required()?;
                }
                item.trashed_at = if item.trashed {
                    Some(item.trashed_at.unwrap_or_else(now))
                } else {
                    None
                };
                let id = item.id.clone();
                let notes_access = notes_editable.map_or(NotesAccess::Preserve, NotesAccess::Set);
                let changed = self.save_item_record(item, previous.as_ref(), notes_access)?;
                Ok(json!({"id":id,"changed":changed}))
            }
            "trash" => {
                let mut item = self.item(required(args, "id")?)?;
                item.trashed = args["trashed"].as_bool().context("缺少回收站状态")?;
                if !item.trashed {
                    if let Some(id) = &item.category {
                        if !self.categories()?.iter().any(|c| &c.id == id) {
                            item.category = None;
                        }
                    }
                }
                item.trashed_at = if item.trashed {
                    Some(item.trashed_at.unwrap_or_else(now))
                } else {
                    None
                };
                let tx = self.conn.transaction()?;
                if item.trashed {
                    crate::grants::RecordChanges::trashed(&item.id).apply(
                        &tx,
                        &self.key,
                        &self.id,
                    )?;
                }
                write_record(
                    &tx,
                    &self.key,
                    &self.id,
                    &item.id,
                    &Record::Item(item.clone()),
                )?;
                tx.commit()?;
                Ok(Value::Null)
            }
            "trash_delete" | "trash_empty" => {
                let ids = if action == "trash_delete" {
                    let id = required(args, "id")?;
                    if !self.item(id)?.trashed {
                        bail!("只能彻底移除回收站中的条目");
                    }
                    vec![id.to_owned()]
                } else {
                    let mut ids = vec![];
                    for (id, body, _) in self.all_records()? {
                        if matches!(self.decode(&id, &body)?, Record::Item(item) if item.trashed) {
                            ids.push(id);
                        }
                    }
                    ids
                };
                let removed = self.permanently_delete(&ids)?;
                Ok(json!({"removed": removed}))
            }
            "category_save" => {
                if args["id"].as_str() == Some(UNCATEGORIZED_ID) {
                    let name = args["name"].as_str().unwrap_or("").trim();
                    if name.chars().count() > import_spec::MAX_NAME_CHARS {
                        bail!("分类名称不能超过 {} 个字符", import_spec::MAX_NAME_CHARS);
                    }
                    if self.uncategorized_name()?.as_deref().unwrap_or("") == name {
                        return Ok(json!({"id":UNCATEGORIZED_ID,"changed":false}));
                    }
                    let sealed = if name.is_empty() {
                        None
                    } else {
                        Some(self.seal("meta/uncategorized_name", name.as_bytes())?)
                    };
                    let tx = self.conn.transaction()?;
                    match sealed {
                        None => {
                            tx.execute("DELETE FROM meta WHERE key='uncategorized_name'", [])?;
                        }
                        Some(sealed) => {
                            set_meta(&tx, "uncategorized_name", &sealed)?;
                        }
                    }
                    tx.commit()?;
                    return Ok(json!({"id":UNCATEGORIZED_ID,"changed":true}));
                }
                let name = required(args, "name")?;
                let id = match args["id"].as_str() {
                    Some(id) => {
                        valid_id(id)?;
                        let previous = self.category_name(id)?.context("分类不存在")?;
                        if previous == name {
                            return Ok(json!({"id":id,"changed":false}));
                        }
                        id.to_owned()
                    }
                    None => uuid(),
                };
                let category = Category::new(id.clone(), name)?;
                let tx = self.conn.transaction()?;
                write_record(&tx, &self.key, &self.id, &id, &Record::Category(category))?;
                tx.commit()?;
                Ok(json!({"id":id,"changed":true}))
            }
            "category_reorder" => {
                let raw_order = args["order"]
                    .as_array()
                    .context("缺少分类排序列表")?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>();
                let categories = self.categories()?;
                let normalized = Self::normalize_category_order(&raw_order, &categories);
                let sealed =
                    self.seal("meta/category_order", &serde_json::to_vec(&normalized)?)?;
                let tx = self.conn.transaction()?;
                set_meta(&tx, "category_order", &sealed)?;
                tx.commit()?;
                Ok(Value::Null)
            }
            "category_delete" => {
                let id = required(args, "id")?;
                let mut category = self
                    .categories()?
                    .into_iter()
                    .find(|c| c.id == id)
                    .context("分类不存在")?;
                category.deleted = true;
                let mut affected = vec![];
                for (record_id, body, _) in self.all_records()? {
                    if let Record::Item(mut item) = self.decode(&record_id, &body)? {
                        if item.category.as_deref() == Some(id) {
                            item.category = None;
                            affected.push(item);
                        }
                    }
                }
                let saved_order = self.category_order()?;
                let sealed_order = if saved_order.is_empty() {
                    None
                } else {
                    let filtered: Vec<String> =
                        saved_order.into_iter().filter(|entry| entry != id).collect();
                    Some(self.seal("meta/category_order", &serde_json::to_vec(&filtered)?)?)
                };
                let tx = self.conn.transaction()?;
                write_record(&tx, &self.key, &self.id, id, &Record::Category(category))?;
                for item in affected {
                    write_record(
                        &tx,
                        &self.key,
                        &self.id,
                        &item.id,
                        &Record::Item(item.clone()),
                    )?;
                }
                if let Some(sealed) = sealed_order {
                    set_meta(&tx, "category_order", &sealed)?;
                }
                tx.commit()?;
                Ok(Value::Null)
            }
            "change_password" => {
                let hello: bool = self.conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM meta WHERE key='hello_binding')",
                    [],
                    |r| r.get(0),
                )?;
                if hello {
                    bail!("此库使用 Windows Hello，请在 Windows 登录选项中管理 PIN");
                }
                let old = required(args, "old_password")?;
                let new = required(args, "new_password")?;
                if new.is_empty() || args["confirm"].as_str() != Some(new) {
                    bail!("新密码为空或两次输入不一致");
                }
                let wrap: PasswordWrap = serde_json::from_str(&meta(&self.conn, "password_wrap")?)?;
                let key = crypto::unwrap_password(old, &self.id, &wrap)?;
                if key.as_ref() != self.key.as_ref() {
                    bail!("旧密码无效");
                }
                let new_wrap = crypto::wrap_password(new, &self.id, &key)?;
                let tx = self.conn.transaction()?;
                set_meta(&tx, "password_wrap", &serde_json::to_string(&new_wrap)?)?;
                tx.commit()?;
                Ok(Value::Null)
            }
            _ => bail!("未知密钥库操作"),
        }
    }
    fn permanently_delete(&mut self, ids: &[String]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut grants = crate::grants::RecordChanges::default();
        for id in ids {
            grants.deleted.insert(id.clone());
            clear_notes_permission(&tx, id)?;
            // 删除正文及旧编辑队列，只保留无业务数据的同步删除标记。
            tx.execute("DELETE FROM pending WHERE record_id=?1", [id])?;
            tx.execute("DELETE FROM conflicts WHERE id=?1", [id])?;
            tx.execute(
                "DELETE FROM meta WHERE key='sync_inflight' AND json_extract(value,'$.id')=?1",
                [id],
            )?;
            write_record(
                &tx,
                &self.key,
                &self.id,
                id,
                &Record::Deleted { id: id.clone() },
            )?;
        }
        grants.apply(&tx, &self.key, &self.id)?;
        tx.commit()?;
        Ok(ids.len())
    }

    pub(crate) fn cleanup_trash(&mut self, days: u64, at: i64) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        let cutoff = at - (days as i64 * 86400);
        let mut expired = vec![];
        let mut legacy = vec![];
        for (id, body, _) in self.all_records()? {
            if let Record::Item(mut item) = self.decode(&id, &body)? {
                if item.trashed {
                    match item.trashed_at {
                        Some(trashed_at) if trashed_at <= cutoff => expired.push(id),
                        // 旧库未记录移入时间，从首次启用清理开始计时，防止升级后立即丢失条目。
                        None => {
                            item.trashed_at = Some(at);
                            legacy.push(item);
                        }
                        _ => {}
                    }
                }
            }
        }
        if !legacy.is_empty() {
            let tx = self.conn.transaction()?;
            for item in legacy {
                write_record(
                    &tx,
                    &self.key,
                    &self.id,
                    &item.id,
                    &Record::Item(item.clone()),
                )?;
            }
            tx.commit()?;
        }
        let removed = self.permanently_delete(&expired)?;
        if removed > 0 && self.record_operation("trash_expire").is_err() {
            eprintln!("ProtoOrigin: operation audit write failed");
        }
        Ok(removed)
    }

    pub fn apply_remote(&mut self, changes: &[RemoteRecord], cursor: &str) -> Result<()> {
        // 整页先认证解析，任何一条损坏都不能推进游标；中途的回收站事件也必须撤销授权。
        let decoded = changes
            .iter()
            .map(|record| {
                if record.version < 1 {
                    bail!("远端版本无效");
                }
                Ok((record, self.decode(&record.id, &record.body)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let tx = self.conn.transaction()?;
        let mut grants = crate::grants::RecordChanges::default();
        for (record, decoded) in decoded {
            let current = tx
                .query_row(
                    "SELECT version,body FROM records WHERE id=?1",
                    [&record.id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            let conflict = tx
                .query_row(
                    "SELECT version FROM conflicts WHERE id=?1",
                    [&record.id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?;
            if current
                .as_ref()
                .is_some_and(|(version, _)| *version > record.version)
                && !matches!(&decoded, Record::Deleted { .. })
            {
                continue;
            }
            if matches!(&decoded, Record::Deleted { .. }) {
                grants.deleted.insert(record.id.clone());
                clear_notes_permission(&tx, &record.id)?;
                tx.execute("DELETE FROM pending WHERE record_id=?1", [&record.id])?;
                tx.execute("DELETE FROM conflicts WHERE id=?1", [&record.id])?;
                tx.execute(
                    "DELETE FROM meta WHERE key='sync_inflight' AND json_extract(value,'$.id')=?1",
                    [&record.id],
                )?;
                let version = current
                    .as_ref()
                    .map_or(record.version, |(v, _)| (*v).max(record.version));
                tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version", params![record.id,record.body,version])?;
                if version > record.version {
                    write_record(&tx, &self.key, &self.id, &record.id, &decoded)?;
                }
                continue;
            }
            let mut grant_conflict = false;
            let mut notes_changed = false;
            if let Some((_, body)) = &current {
                let local = serde_json::from_slice::<Record>(&unseal_with(
                    &self.key,
                    &self.id,
                    &format!("record/{}", record.id),
                    body,
                )?)?;
                if matches!(local, Record::Deleted { .. }) {
                    tx.execute("DELETE FROM pending WHERE record_id=?1", [&record.id])?;
                    tx.execute("DELETE FROM conflicts WHERE id=?1", [&record.id])?;
                    tx.execute(
                        "UPDATE records SET version=?1 WHERE id=?2",
                        params![record.version, record.id],
                    )?;
                    write_record(
                        &tx,
                        &self.key,
                        &self.id,
                        &record.id,
                        &Record::Deleted {
                            id: record.id.clone(),
                        },
                    )?;
                    continue;
                }
                // 只隔离会扩大本机授权的移类记录，其他记录和整页游标仍正常提交。
                if let (Record::Item(previous), Record::Item(moved)) = (&local, &decoded) {
                    notes_changed = previous.notes != moved.notes;
                    grant_conflict = crate::grants::category_move_expands_grants(
                        &tx,
                        &self.key,
                        &self.id,
                        previous.category.as_deref(),
                        moved,
                        now(),
                    )?;
                }
            }
            if let Record::Item(item) = &decoded {
                if item.trashed {
                    grants.trashed.insert(item.id.clone());
                }
            }
            // 冲突快照可能先于拉取到达；不能因此跳过尚未应用的中间删除事件。
            if conflict.is_some_and(|version| version > record.version) {
                continue;
            }
            let pending = tx
                .query_row(
                    "SELECT 1 FROM pending WHERE record_id=?1 LIMIT 1",
                    [&record.id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .is_some();
            if pending || conflict.is_some() || grant_conflict {
                if current.as_ref().is_some_and(|(version, body)| {
                    *version == record.version && *body == record.body
                }) {
                    continue;
                }
                tx.execute("INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version,source=excluded.source",params![record.id,record.body,record.version,record.source])?;
            } else {
                if current.as_ref().is_some_and(|(version, body)| {
                    *version == record.version && *body != record.body
                }) {
                    bail!("远端同版本内容不一致，需要重新对账");
                }
                if notes_changed {
                    clear_notes_permission(&tx, &record.id)?;
                }
                tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version",params![record.id,record.body,record.version])?;
                if let Record::Item(item) = decoded {
                    if current.is_none() || grants.added.contains_key(&item.id) {
                        grants.added.insert(item.id.clone(), item);
                    }
                }
            }
        }
        grants.apply(&tx, &self.key, &self.id)?;
        set_meta(&tx, "cursor", cursor)?;
        tx.commit()?;
        Ok(())
    }
}
fn required<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key].as_str().with_context(|| format!("缺少 {key}"))
}
