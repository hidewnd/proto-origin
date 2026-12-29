use super::*;
use std::io::Read;

const MAX_CSV_BYTES: u64 = 16 * 1024 * 1024;

#[derive(zeroize::ZeroizeOnDrop)]
struct BrowserLogin {
    name: String,
    website: String,
    username: String,
    password: String,
    notes: Option<String>,
}

pub(crate) struct BrowserImport {
    pub(super) id: String,
    logins: Vec<BrowserLogin>,
    skipped: usize,
}

// 导出文件允许引号内换行、逗号和成对的双引号。遇到未闭合或错位的引号必须
// 拒绝整份文件，不能把后续记录吞进密码，或将错列的密码展示为账号。
fn csv_record(input: &mut &str) -> Result<Zeroizing<Vec<String>>> {
    let mut fields = Zeroizing::new(Vec::new());
    loop {
        if fields.len() >= 64 {
            bail!("IMPORT_CSV_FORMAT");
        }
        let field = if let Some(mut tail) = input.strip_prefix('"') {
            let mut value = String::new();
            loop {
                let (part, rest) = tail.split_once('"').context("IMPORT_CSV_FORMAT")?;
                value.push_str(part);
                if let Some(next) = rest.strip_prefix('"') {
                    value.push('"');
                    tail = next;
                } else {
                    *input = rest;
                    break value;
                }
            }
        } else {
            let end = input.find([',', '"', '\r', '\n']).unwrap_or(input.len());
            let (value, rest) = input.split_at(end);
            *input = rest;
            value.to_owned()
        };
        fields.push(field);
        if let Some(rest) = input.strip_prefix(',') {
            *input = rest;
        } else if input.is_empty() || input.starts_with(['\r', '\n']) {
            *input = input.trim_start_matches(['\r', '\n']);
            return Ok(fields);
        } else {
            bail!("IMPORT_CSV_FORMAT");
        }
    }
}

impl BrowserImport {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::new());
        fs::File::open(path)
            .context("IMPORT_CSV_READ")?
            .take(MAX_CSV_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("IMPORT_CSV_READ")?;
        // 先判断字节上限，避免截断的多字节字符让合法导出文件被误报为编码错误。
        if bytes.len() as u64 > MAX_CSV_BYTES {
            bail!("IMPORT_CSV_LIMIT");
        }
        Self::parse(std::str::from_utf8(&bytes).context("IMPORT_CSV_READ")?)
    }

    fn parse(text: &str) -> Result<Self> {
        let mut input = text
            .trim_start_matches('\u{feff}')
            .trim_start_matches(['\r', '\n']);
        let mut header = csv_record(&mut input)?;
        for key in header.iter_mut() {
            *key = key.trim().to_ascii_lowercase();
        }
        if header.iter().collect::<HashSet<_>>().len() != header.len() {
            bail!("IMPORT_CSV_FORMAT");
        }
        let column = |name: &str| header.iter().position(|key| key == name);
        let website = column("url").context("IMPORT_CSV_HEADER")?;
        let username = column("username").context("IMPORT_CSV_HEADER")?;
        let password = column("password").context("IMPORT_CSV_HEADER")?;
        let name = column("name");
        let notes = column("note").or_else(|| column("notes"));
        let mut logins = vec![];
        let mut skipped = 0;
        while !input.is_empty() {
            if logins.len() + skipped >= 10_000 {
                bail!("IMPORT_CSV_LIMIT");
            }
            let mut fields = csv_record(&mut input)?;
            if fields.len() != header.len() {
                bail!("IMPORT_CSV_FORMAT");
            }
            // 与登录模板的必填规则一致。账号、密码及备注保留原有空格和换行。
            let url = fields[website].trim();
            if url.is_empty() || fields[username].is_empty() || fields[password].is_empty() {
                skipped += 1;
                continue;
            }
            let title = name.map(|i| fields[i].trim()).filter(|v| !v.is_empty());
            let title = match title {
                Some(value) => value.to_owned(),
                None => tauri::Url::parse(url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .unwrap_or_else(|| url.to_owned()),
            };
            logins.push(BrowserLogin {
                name: title,
                website: url.to_owned(),
                username: std::mem::take(&mut fields[username]),
                password: std::mem::take(&mut fields[password]),
                notes: notes
                    .map(|i| std::mem::take(&mut fields[i]))
                    .filter(|v| !v.is_empty()),
            });
        }
        if logins.is_empty() {
            bail!("IMPORT_CSV_EMPTY");
        }
        Ok(Self {
            id: uuid(),
            logins,
            skipped,
        })
    }
}

impl Vault {
    pub(crate) fn preview_browser_import(&mut self, import: BrowserImport) -> Result<Value> {
        let mut seen = HashSet::new();
        for (id, body, _) in self.all_records()? {
            let Record::Item(item) = self.decode(&id, &body)? else {
                continue;
            };
            if item.kind != "login" || item.trashed {
                continue;
            }
            let value = |key| item.find_field_by_key(key).and_then(|f| f.value.as_deref());
            if let (Some(url), Some(username)) = (value("website"), value("username")) {
                seen.insert((url.to_owned(), username.to_owned()));
            }
        }
        // 只交给界面可见的列。相同站点和账号可能有不同密码，只提示，不覆盖或丢弃。
        let rows = import
            .logins
            .iter()
            .map(|login| {
                let duplicate = !seen.insert((login.website.clone(), login.username.clone()));
                json!({
                    "name": login.name, "website": login.website,
                    "username": login.username, "duplicate": duplicate,
                })
            })
            .collect();
        let mut preview = json!({"id":import.id, "skipped":import.skipped});
        preview["rows"] = Value::Array(rows);
        self.browser_import = Some(import);
        Ok(preview)
    }

    pub(super) fn import_browser_logins(&mut self, args: &Value) -> Result<Value> {
        let import = self
            .browser_import
            .as_ref()
            .filter(|p| args["id"] == p.id)
            .context("IMPORT_EXPIRED")?;
        let selected =
            Vec::<usize>::deserialize(&args["selected"]).context("请选择要导入的条目")?;
        let mut seen = HashSet::new();
        if selected.is_empty()
            || selected
                .iter()
                .any(|&i| i >= import.logins.len() || !seen.insert(i))
        {
            bail!("请选择有效的导入条目");
        }
        let mut new_category = None;
        let category = match args.get("category") {
            Some(Value::Null) => None,
            Some(Value::String(id)) if self.category_exists(id)? => Some(id.clone()),
            Some(Value::Object(obj)) => {
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .context("分类名称不能为空")?;
                let id = uuid();
                new_category = Some(Category::new(id.clone(), name)?);
                Some(id)
            }
            _ => bail!("分类不存在"),
        };
        // 新分类、已选条目及其同步队列必须同时提交。失败保留预览以供重试。
        let fixed = fixed_fields("login")?;
        let tx = self.conn.transaction()?;
        if let Some(created) = new_category {
            let id = created.id.clone();
            write_record(&tx, &self.key, &self.id, &id, &Record::Category(created))?;
        }
        for &index in &selected {
            let row = &import.logins[index];
            let fields = fixed
                .iter()
                .map(|&(id, label, mode)| Field {
                    id: id.into(),
                    label: label.into(),
                    mode: mode.into(),
                    value: match id {
                        "username" => Some(row.username.clone()),
                        "password" => Some(row.password.clone()),
                        "website" => Some(row.website.clone()),
                        _ => None,
                    },
                    present: None,
                })
                .collect();
            let id = uuid();
            let item = Item {
                id: id.clone(),
                kind: "login".into(),
                name: row.name.clone(),
                alias: None,
                notes: row.notes.clone(),
                category: category.clone(),
                expires: None,
                trashed: false,
                trashed_at: None,
                fields,
            };
            validate_item(&item)?;
            write_record(&tx, &self.key, &self.id, &id, &Record::Item(item))?;
        }
        tx.commit()?;
        self.browser_import = None;
        Ok(json!({"count":selected.len(), "category":category}))
    }
}

#[cfg(test)]
#[path = "browser_import_tests.rs"]
mod tests;
