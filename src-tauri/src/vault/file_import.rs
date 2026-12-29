//! 桌面选取与 MCP 盲写共用的文件导入。预览只持有文件身份和本机比对用的摘要。
use super::import_spec::*;
use super::*;
use anyhow::ensure;
use std::collections::{BTreeMap, HashMap};

mod source;
use source::{ReadError, Stamp};

const PENDING_NEW_CATEGORY: &str = "__new_category__";

fn non_null_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn kind_from_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Kind, D::Error> {
    // 拒绝 serde 默认接受的 {"note": null} 外部标签对象形式，只允许字符串枚举值。
    let raw = String::deserialize(deserializer)?;
    Kind::deserialize(serde::de::value::StringDeserializer::new(raw))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub path: String,
    #[serde(deserialize_with = "kind_from_string")]
    pub kind: Kind,
    pub name: String,
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_category: Option<String>,
    #[serde(
        default,
        deserialize_with = "non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub purpose: Option<String>,
}

impl Entry {
    fn valid_metadata(&self) -> bool {
        visible(&self.name, MAX_NAME_CHARS)
            && self
                .purpose
                .as_deref()
                .is_none_or(|s| visible(s, MAX_PURPOSE_CHARS))
            && self
                .new_category
                .as_deref()
                .is_none_or(|name| self.category.is_none() && visible(name, MAX_NAME_CHARS))
    }

    pub(crate) fn from_request(value: &Value) -> Result<Self> {
        let entry = Self::deserialize(value).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        ensure!(
            entry.new_category.is_none()
                && entry.valid_metadata()
                && source::valid_path(&entry.path),
            "INVALID_REQUEST"
        );
        Ok(entry)
    }

    fn draft(&self, category: Option<String>) -> Result<Item> {
        let (kind, _) = self.kind.destination();
        template_by_id(kind).context("INVALID_REQUEST")?.draft(
            self.name.clone(),
            category,
            self.purpose.clone(),
        )
    }
}

pub(crate) fn visible(s: &str, limit: usize) -> bool {
    // 拒绝不可见分隔符和双向控制符，避免审批时看到的路径与实际打开的路径不一致。
    !s.is_empty()
        && s.trim() == s
        && s.chars().count() <= limit
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
}

// 公钥字段是非密文字段。只接受单个受支持的 OpenSSH 公钥，丢弃可能含私人信息的注释。
fn public_key(text: &str) -> Option<String> {
    use ssh_key::public::KeyData;
    let line = text.trim_end_matches(['\n', '\r']);
    if (!line.starts_with("ssh-") && !line.starts_with("ecdsa-")) || line.contains(['\n', '\r']) {
        return None;
    }
    let mut key = ssh_key::PublicKey::from_openssh(line).ok()?;
    if !matches!(
        key.key_data(),
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) | KeyData::Rsa(_)
    ) {
        return None;
    }
    key.set_comment("");
    key.to_openssh().ok()
}

type DigestBytes = [u8; 32];

struct Sample {
    stamp: Stamp,
    digest: DigestBytes,
    public_digest: Option<DigestBytes>,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Problem {
    Skipped,
    Unreadable,
    Size,
    Text,
    Wsl,
    PublicKey,
    Metadata,
    Category,
    CategoryExists,
    Duplicate,
    Name,
    SshReference,
    Grants,
}

// 未选中的路径不读取。文件错误只使用固定结果码，不把系统错误、路径或正文写入审计。
pub(crate) struct Inspection(Vec<Result<Sample, Problem>>);

impl Inspection {
    pub(crate) fn read(
        files: &[Entry],
        selected: &[usize],
        active: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let mut samples = Vec::with_capacity(files.len());
        for (index, file) in files.iter().enumerate() {
            if !selected.contains(&index) {
                samples.push(Err(Problem::Skipped));
                continue;
            }
            let sample = match source::read(&file.path, None, active) {
                Ok((stamp, text)) => Ok(Sample {
                    stamp,
                    digest: Sha256::digest(text.as_bytes()).into(),
                    public_digest: public_key(&text).map(|s| Sha256::digest(s.as_bytes()).into()),
                }),
                Err(ReadError::Locked) => return Err(ReadError::Locked.into()),
                Err(ReadError::Size) => Err(Problem::Size),
                Err(ReadError::Text) => Err(Problem::Text),
                Err(ReadError::Wsl) => Err(Problem::Wsl),
                Err(ReadError::Changed | ReadError::Unreadable) => Err(Problem::Unreadable),
            };
            samples.push(sample);
        }
        Ok(Self(samples))
    }

    pub(crate) fn require_readable(&self) -> Result<()> {
        if self.0.iter().any(Result::is_ok) {
            return Ok(());
        }
        if self.0.iter().any(|s| matches!(s, Err(Problem::Wsl))) {
            bail!("IMPORT_WSL");
        }
        bail!("INACCESSIBLE")
    }
}

#[derive(Serialize, PartialEq)]
struct Check {
    problem: Option<Problem>,
    similar: bool,
    category_name: Option<String>,
    grants: Vec<Value>,
}

struct Review {
    checks: Vec<Check>,
    categories: BTreeMap<String, String>,
}

#[derive(Default)]
pub(crate) struct Batch {
    pub files: Vec<Entry>,
    pub(crate) inspection: Option<Inspection>,
    checks: Vec<Check>,
    revision: String,
    pub selected: Vec<usize>,
    synced: bool,
}

impl Batch {
    pub(crate) fn new(files: Vec<Entry>, synced: bool) -> Self {
        Self {
            files,
            synced,
            ..Self::default()
        }
    }

    pub(crate) fn inspect(
        &mut self,
        v: &Vault,
        inspection: Inspection,
        now: i64,
        policy: Option<&crate::grants::demand::Policy>,
    ) -> Result<Value> {
        ensure!(inspection.0.len() == self.files.len(), "INVALID_REQUEST");
        self.inspection = Some(inspection);
        let review = self.check(v, &self.files, now)?;
        Ok(self.set_review(review, policy))
    }

    pub(crate) fn needs_review(&self) -> bool {
        self.checks
            .iter()
            .any(|row| row.similar || row.problem.is_some_and(|p| p != Problem::Skipped))
    }

    fn set_review(
        &mut self,
        review: Review,
        policy: Option<&crate::grants::demand::Policy>,
    ) -> Value {
        self.checks = review.checks;
        self.revision = uuid();
        let allowed = |id: &str| policy.is_none_or(|p| !p.exclude_categories.contains(id));
        let categories = review
            .categories
            .into_iter()
            .filter(|(id, _)| allowed(id))
            .map(|(id, name)| json!({"id":id,"name":name}))
            .collect::<Vec<_>>();
        json!({"kind":"import","files":self.files,"checks":self.checks,"synced":self.synced,
               "revision":self.revision,"kinds":KINDS,"limit":MAX_FILE_KIB,
               "categories":categories,"uncategorized":allowed(UNCATEGORIZED_ID)})
    }

    fn check(&self, v: &Vault, files: &[Entry], now: i64) -> Result<Review> {
        let samples = &self.inspection.as_ref().context("IMPORT_EXPIRED")?.0;
        let mut categories = BTreeMap::new();
        let mut existing = HashSet::new();
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut references = HashSet::new();
        // 对库内凭据只保留本批比对需要的信息，逐条解密后立即释放原文。
        for (id, body, _) in v.all_records()? {
            let item = match v.decode(&id, &body)? {
                Record::Item(item) => item,
                Record::Category(c) if !c.deleted => {
                    categories.insert(c.id, c.name);
                    continue;
                }
                _ => continue,
            };
            let kind = item.template_id();
            for field in &item.fields {
                let Some(value) = field.value.as_deref().filter(|s| !s.is_empty()) else {
                    continue;
                };
                if crate::grants::secret_field(&item, field) {
                    existing.insert(DigestBytes::from(Sha256::digest(value.as_bytes())));
                } else if kind == "rsa" && item.canonical_field_key(field) == Some("public_key") {
                    if let Some(key) = public_key(value) {
                        existing.insert(Sha256::digest(key.as_bytes()).into());
                    }
                }
            }
            if let Some(reference) = item.ssh_key_reference() {
                references.insert(reference.to_owned());
            }
            names.insert((kind, item.name));
            ids.insert(id);
        }
        // 新分类的 ID 由本机生成，尚未命中任何限定分类的码。全部分类的授权仍会生效。
        let drafts = files
            .iter()
            .map(|entry| {
                entry.draft(if entry.new_category.is_some() {
                    Some(PENDING_NEW_CATEGORY.into())
                } else {
                    entry.category.clone()
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let impacts = crate::grants::import_impacts(v, &drafts, now)?;
        let mut seen = HashSet::new();
        let mut checks = Vec::with_capacity(files.len());
        for ((entry, sample), grants) in files.iter().zip(samples).zip(impacts) {
            let kind = entry.kind.destination().0;
            let category_name = entry
                .category
                .as_ref()
                .and_then(|id| categories.get(id))
                .cloned()
                .or_else(|| entry.new_category.clone());
            let mut check = Check {
                problem: None,
                similar: false,
                category_name,
                grants,
            };
            let sample = match sample {
                Ok(sample) => sample,
                Err(reason) => {
                    check.problem = Some(*reason);
                    checks.push(check);
                    continue;
                }
            };
            let digest = if entry.kind == Kind::SshPublicKey {
                sample.public_digest
            } else {
                Some(sample.digest)
            };
            let Some(digest) = digest else {
                check.problem = Some(Problem::PublicKey);
                checks.push(check);
                continue;
            };
            check.similar = existing.contains(&digest);
            check.problem = if !entry.valid_metadata() {
                Some(Problem::Metadata)
            } else if entry.category.is_some() && check.category_name.is_none() {
                Some(Problem::Category)
            } else if entry
                .new_category
                .as_ref()
                .is_some_and(|s| categories.values().any(|name| name == s))
            {
                Some(Problem::CategoryExists)
            } else if seen.contains(&sample.stamp) {
                Some(Problem::Duplicate)
            } else if names.contains(&(kind, entry.name.clone())) {
                Some(Problem::Name)
            } else if kind == "rsa" && !ids.contains(&entry.name) && references.contains(&entry.name)
            {
                Some(Problem::SshReference)
            } else if !check.grants.is_empty() {
                Some(Problem::Grants)
            } else {
                None
            };
            if check.problem.is_none() {
                seen.insert(&sample.stamp);
                names.insert((kind, entry.name.clone()));
                existing.insert(digest);
            }
            checks.push(check);
        }
        Ok(Review { checks, categories })
    }

    pub(crate) fn revise(
        &mut self,
        v: &Vault,
        args: &Value,
        policy: Option<&crate::grants::demand::Policy>,
    ) -> Result<Value> {
        ensure!(
            self.inspection.is_some() && args["revision"] == self.revision,
            "IMPORT_EXPIRED"
        );
        let files =
            Vec::<Entry>::deserialize(&args["files"]).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        ensure!(files.len() == self.files.len(), "INVALID_REQUEST");
        for (old, entry) in self.files.iter().zip(&files) {
            // 用户只能修改已选定路径的元数据。MCP 路径和目标字段绑定原申请，不能升级为公开字段。
            ensure!(entry.path == old.path, "INACCESSIBLE");
            if let Some(p) = policy {
                ensure!(
                    entry.kind == old.kind
                        && entry.new_category.is_none()
                        && entry.purpose == old.purpose
                        && !p
                            .exclude_categories
                            .contains(entry.category.as_deref().unwrap_or(UNCATEGORIZED_ID)),
                    "INACCESSIBLE"
                );
            }
        }
        let review = self.check(v, &files, now())?;
        self.synced = v.is_sync_bound()?;
        self.files = files;
        Ok(self.set_review(review, policy))
    }

    pub(crate) fn select(&mut self, args: &Value) -> Result<()> {
        ensure!(
            self.inspection.is_some() && args["revision"] == self.revision,
            "IMPORT_EXPIRED"
        );
        let selected = selection(args, self.files.len())?;
        ensure!(
            selected.iter().all(|&i| self.checks[i].problem.is_none()),
            "INACCESSIBLE"
        );
        self.selected = selected;
        Ok(())
    }

    pub(crate) fn read_selected(&self, active: &dyn Fn() -> bool) -> Result<Bodies> {
        let samples = &self.inspection.as_ref().context("IMPORT_EXPIRED")?.0;
        let mut values = Vec::with_capacity(self.selected.len());
        for &index in &self.selected {
            let entry = &self.files[index];
            let sample = samples[index]
                .as_ref()
                .map_err(|_| anyhow!("INACCESSIBLE"))?;
            let (stamp, text) = source::read(&entry.path, Some(&sample.stamp), active).map_err(
                |err| match err {
                    ReadError::Locked => ReadError::Locked.into(),
                    _ => anyhow!("IMPORT_CHANGED"),
                },
            )?;
            ensure!(
                stamp == sample.stamp
                    && DigestBytes::from(Sha256::digest(text.as_bytes())) == sample.digest,
                "IMPORT_CHANGED"
            );
            values.push(if entry.kind == Kind::SshPublicKey {
                Zeroizing::new(public_key(&text).context("IMPORT_CHANGED")?)
            } else {
                text
            });
        }
        Ok(Bodies(values))
    }

    pub(crate) fn commit(self, v: &mut Vault, bodies: Bodies, now: i64) -> Result<Value> {
        ensure!(
            !self.selected.is_empty() && self.selected.len() == bodies.0.len(),
            "INVALID_REQUEST"
        );
        // 文件读取在库锁外进行。重新核对条目、分类、绑定状态与现有授权，避免预览后扩大权限。
        let tx = v.conn.unchecked_transaction()?;
        ensure!(self.synced == v.is_sync_bound()?, "IMPORT_CHANGED");
        let current = self.check(v, &self.files, now)?.checks;
        ensure!(
            self.selected
                .iter()
                .all(|&i| current[i] == self.checks[i] && current[i].problem.is_none()),
            "IMPORT_CHANGED"
        );
        let mut results = self
            .checks
            .iter()
            .map(|row| {
                // 客户端只知道文件身份或同类标题冲突。内容比较和本机授权不出现在回执中。
                let status = if matches!(row.problem, Some(Problem::Duplicate | Problem::Name)) {
                    "duplicate"
                } else {
                    "skipped"
                };
                json!({"status":status})
            })
            .collect::<Vec<_>>();
        let mut categories: HashMap<&str, String> = HashMap::new();
        for (&index, mut value) in self.selected.iter().zip(bodies.0) {
            let entry = &self.files[index];
            let category = if let Some(name) = &entry.new_category {
                let id = match categories.get(name.as_str()) {
                    Some(existing_id) => existing_id.clone(),
                    None => {
                        let id = uuid();
                        let category = Category::new(id.clone(), name)?;
                        write_record(&tx, &v.key, &v.id, &id, &Record::Category(category))?;
                        categories.insert(name.as_str(), id.clone());
                        id
                    }
                };
                Some(id)
            } else {
                entry.category.clone()
            };
            let (kind, key) = entry.kind.destination();
            let mut item = entry.draft(category)?;
            let slot = template_by_id(kind)
                .and_then(|template| template.fields.iter().position(|field| field.key == key))
                .context("INVALID_REQUEST")?;
            item.fields[slot].value = Some(std::mem::take(&mut *value));
            validate_item(&item)?;
            let id = item.id.clone();
            write_record(&tx, &v.key, &v.id, &id, &Record::Item(item))?;
            results[index] = json!({"status":"imported","item_ref":id});
        }
        ensure!(!crate::native::screen_locked(), "VAULT_LOCKED");
        tx.commit()?;
        Ok(json!({"results":results}))
    }
}

pub(crate) struct Bodies(Vec<Zeroizing<String>>);

pub(crate) fn selection(args: &Value, count: usize) -> Result<Vec<usize>> {
    let mut selected =
        Vec::<usize>::deserialize(&args["selected"]).map_err(|_| anyhow!("INVALID_REQUEST"))?;
    selected.sort_unstable();
    ensure!(
        !selected.is_empty()
            && selected.last().is_some_and(|&i| i < count)
            && !selected.windows(2).any(|pair| pair[0] == pair[1]),
        "INVALID_REQUEST"
    );
    Ok(selected)
}

pub(crate) fn picked(paths: Vec<PathBuf>) -> Result<Vec<Entry>> {
    ensure!((1..=MAX_FILES).contains(&paths.len()), "IMPORT_LIMIT");
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .context("IMPORT_PATH")?;
            let kind = match name {
                "id_rsa" | "id_ed25519" | "id_ecdsa" => Kind::Rsa,
                _ if name.ends_with(".pub") => Kind::SshPublicKey,
                _ => Kind::Note,
            };
            let path = path
                .to_str()
                .filter(|s| source::valid_path(s))
                .context("IMPORT_PATH")?;
            Ok(Entry {
                path: path.into(),
                kind,
                name: name.to_owned(),
                category: None,
                new_category: None,
                purpose: None,
            })
        })
        .collect()
}

impl Vault {
    pub(crate) fn preview_files(
        &mut self,
        files: Vec<Entry>,
        inspection: Inspection,
    ) -> Result<Value> {
        let mut batch = Batch::new(files, self.is_sync_bound()?);
        let view = batch.inspect(self, inspection, now(), None)?;
        self.file_import = Some(batch);
        Ok(view)
    }

    pub(crate) fn take_file_import(&mut self, args: &Value) -> Result<Batch> {
        self.file_import
            .as_mut()
            .context("IMPORT_EXPIRED")?
            .select(args)?;
        self.file_import.take().context("IMPORT_EXPIRED")
    }

    pub(super) fn revise_file_import(&mut self, args: &Value) -> Result<Value> {
        let mut batch = self.file_import.take().context("IMPORT_EXPIRED")?;
        let result = batch.revise(self, args, None);
        self.file_import = Some(batch);
        result
    }

    pub(super) fn cancel_file_import(&mut self, args: &Value) -> Result<Value> {
        if self
            .file_import
            .as_ref()
            .is_some_and(|p| args["revision"] == p.revision)
        {
            self.file_import = None;
        }
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests;
