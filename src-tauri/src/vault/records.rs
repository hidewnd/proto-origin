use super::*;

impl Vault {
    pub fn command(&mut self, action: &str, args: &Value) -> Result<Value> {
        match action {
            "list" => {
                let categories = self.categories()?;
                let selected = args["category"].as_str().unwrap_or("all");
                let query = args["query"].as_str().unwrap_or("").to_lowercase();
                let mut items = vec![];
                let bound = self
                    .conn
                    .query_row("SELECT value FROM meta WHERE key='relay_url'", [], |r| {
                        r.get::<_, String>(0)
                    })
                    .optional()?
                    .is_some();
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
                    if selected == "uncategorized" && category.is_some() {
                        continue;
                    }
                    if !["all", "trash", "uncategorized"].contains(&selected)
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
                    json!({"items":items,"categories":categories.into_iter().map(|c|json!({"id":c.id,"name":c.name})).collect::<Vec<_>>()}),
                )
            }
            "detail" => {
                let mut item = self.item(required(args, "id")?)?;
                if let Some(id) = &item.category {
                    if !self.categories()?.iter().any(|c| &c.id == id) {
                        item.category = None;
                    }
                }
                if !args["edit"].as_bool().unwrap_or(false) {
                    item = item.masked();
                }
                Ok(serde_json::to_value(item)?)
            }
            "reveal" => Ok(serde_json::to_value(
                self.field(required(args, "id")?, required(args, "field")?)?,
            )?),
            "save" => {
                let mut item: Item =
                    serde_json::from_value(args["item"].clone()).context("条目格式无效")?;
                if item.id.is_empty() {
                    item.id = uuid();
                } else {
                    valid_id(&item.id)?;
                    self.item(&item.id)?;
                }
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
                let tx = self.conn.transaction()?;
                if item.trashed {
                    crate::grants::remove_item(&tx, &self.key, &self.id, &item.id)?;
                }
                write_record(
                    &tx,
                    &self.key,
                    &self.id,
                    &item.id,
                    &Record::Item(item.clone()),
                )?;
                tx.commit()?;
                Ok(json!({"id":item.id}))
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
                let tx = self.conn.transaction()?;
                if item.trashed {
                    crate::grants::remove_item(&tx, &self.key, &self.id, &item.id)?;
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
            "category_save" => {
                let name = required(args, "name")?;
                if name.trim().is_empty() {
                    bail!("分类名称不能为空");
                }
                let id = match args["id"].as_str() {
                    Some(id) => {
                        valid_id(id)?;
                        if !self.categories()?.iter().any(|c| c.id == id) {
                            bail!("分类不存在");
                        }
                        id.to_owned()
                    }
                    None => uuid(),
                };
                let category = Category {
                    id: id.clone(),
                    name: name.into(),
                    deleted: false,
                };
                let tx = self.conn.transaction()?;
                write_record(&tx, &self.key, &self.id, &id, &Record::Category(category))?;
                tx.commit()?;
                Ok(json!({"id":id}))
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
                tx.commit()?;
                Ok(Value::Null)
            }
            "change_password" => {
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
            {
                continue;
            }
            if let Record::Item(item) = &decoded {
                if item.trashed {
                    crate::grants::remove_item(&tx, &self.key, &self.id, &item.id)?;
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
            if pending || conflict.is_some() {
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
                tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version",params![record.id,record.body,record.version])?;
            }
        }
        set_meta(&tx, "cursor", cursor)?;
        tx.commit()?;
        Ok(())
    }
}
fn required<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key].as_str().with_context(|| format!("缺少 {key}"))
}
