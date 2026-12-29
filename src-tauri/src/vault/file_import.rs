//! 桌面选取与 MCP 盲写共用的文件导入。预览只持有文件身份和本机比对用的摘要。
use super::import_spec::*;
use super::*;
use anyhow::ensure;
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod source;
pub(crate) use source::{valid_path, within_roots};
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
            && self.purpose.as_deref().is_none_or(valid_purpose)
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

    #[cfg(windows)]
    pub(crate) fn bind_local_root(&mut self, roots: &BTreeSet<String>) -> Result<()> {
        use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
        // 仅修正本地盘已授权目录的拼写。展示和打开都使用授权时的路径，
        // 防止在区分大小写的 NTFS 目录中把同名的另一目录纳入授权。
        if self.path.starts_with(r"\\") || within_roots(&self.path, roots) {
            return Ok(());
        }
        let mut path: Vec<_> = self.path.encode_utf16().collect();
        for root in roots {
            let approved: Vec<_> = root.encode_utf16().collect();
            let len = approved.len();
            if path.get(len) != Some(&u16::from(b'\\')) {
                continue;
            }
            // 分隔符保证前缀完整。两段均按 UTF-16 码元计数，避免按 UTF-8 字节截断目录名。
            let equal = unsafe {
                CompareStringOrdinal(path.as_ptr(), len as i32, approved.as_ptr(), len as i32, 1)
            };
            ensure!(equal != 0, "INACCESSIBLE");
            if equal == CSTR_EQUAL {
                path[..len].copy_from_slice(&approved);
                self.path = String::from_utf16(&path)?;
                break;
            }
        }
        Ok(())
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

fn visible_char(c: char) -> bool {
    // 拒绝不可见分隔符和双向控制符，避免审批时看到的路径与实际打开的路径不一致。
    !c.is_control()
        && !matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}'
        )
}

fn visible(s: &str, limit: usize) -> bool {
    !s.is_empty() && s.trim() == s && s.chars().count() <= limit && s.chars().all(visible_char)
}

pub(crate) fn valid_purpose(s: &str) -> bool {
    // lines 只拆分 LF 和 CRLF，单独的回车和其他控制字符仍会被拒绝。
    !s.is_empty()
        && s.trim() == s
        && s.chars().count() <= MAX_PURPOSE_CHARS
        && s.lines().all(|line| line.chars().all(visible_char))
}

// 公钥字段是非密文字段。只接受单个受支持的 OpenSSH 公钥，丢弃可能含私人信息的注释。
fn public_key(text: &str) -> Option<String> {
    use ssh_key::public::KeyData;
    // Windows 文本编辑器可能写入 UTF-8 BOM。只在解析结构化内容时跳过一个文件头。
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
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

// 证书字段不遮盖。必须检查整个输入，拒绝证书间夹带的私钥、注释和伪装成证书的任意数据。
// 这里只解析 X.509 结构，导入不会建立信任，也不要求证书仍在有效期内。
fn valid_certificate_chain(text: &str) -> bool {
    use rustls::{pki_types::CertificateDer, server::ParsedCertificate};
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let mut found = false;
    while let Some(header) = lines.next() {
        if header != "-----BEGIN CERTIFICATE-----" {
            return false;
        }
        let mut encoded = Zeroizing::new(String::new());
        loop {
            match lines.next() {
                Some("-----END CERTIFICATE-----") => break,
                Some(line) => encoded.push_str(line),
                None => return false,
            }
        }
        let Ok(bytes) = B64.decode(encoded.as_bytes()) else {
            return false;
        };
        let der = Zeroizing::new(bytes);
        if ParsedCertificate::try_from(&CertificateDer::from(der.as_slice())).is_err() {
            return false;
        }
        found = true;
    }
    found
}

type DigestBytes = [u8; 32];

struct Sample {
    stamp: Stamp,
    digest: DigestBytes,
    ssh_public_digest: Option<DigestBytes>,
    is_certificate: bool,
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
    Certificate,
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
        paths: &[String],
        selected: impl IntoIterator<Item = usize>,
        active: &dyn Fn() -> bool,
    ) -> Result<Self> {
        // 桌面直接传全部下标，MCP 只传已校验并排序的选择。未选项保留原位置。
        let mut samples = Vec::with_capacity(paths.len());
        samples.resize_with(paths.len(), || Err(Problem::Skipped));
        for index in selected {
            samples[index] = match source::read(&paths[index], None, active) {
                Ok((stamp, text)) => Ok(Sample {
                    stamp,
                    digest: Sha256::digest(text.as_bytes()).into(),
                    ssh_public_digest: public_key(&text)
                        .map(|s| Sha256::digest(s.as_bytes()).into()),
                    is_certificate: valid_certificate_chain(&text),
                }),
                Err(ReadError::Locked) => return Err(ReadError::Locked.into()),
                Err(ReadError::Size) => Err(Problem::Size),
                Err(ReadError::Text) => Err(Problem::Text),
                Err(ReadError::Wsl) => Err(Problem::Wsl),
                Err(ReadError::Changed | ReadError::Unreadable) => Err(Problem::Unreadable),
            };
        }
        Ok(Self(samples))
    }

    // 复核时可能改选模板。只对符合公开字段格式的文件返回查重依据，公钥按去注释后的内容比对。
    fn identity(&self, index: usize, kind: Kind) -> Result<(&Stamp, DigestBytes), Problem> {
        let sample = self.0[index].as_ref().map_err(|&problem| problem)?;
        let digest = match kind {
            Kind::SshPublicKey => sample.ssh_public_digest.ok_or(Problem::PublicKey)?,
            Kind::Certificate if !sample.is_certificate => return Err(Problem::Certificate),
            _ => sample.digest,
        };
        Ok((&sample.stamp, digest))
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
    pub selection: Selection,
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
        // 锁外扫描后复核当前策略。MCP 没有可读文件时结束申请，手动导入仍展示逐项错误。
        if let Some(p) = policy {
            p.check_import(&self.files)?;
            if inspection.0.iter().all(Result::is_err) {
                if inspection.0.iter().any(|s| matches!(s, Err(Problem::Wsl))) {
                    bail!("IMPORT_WSL");
                }
                bail!("INACCESSIBLE");
            }
        }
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
               "purpose_limit":MAX_PURPOSE_CHARS,"notes_editable":self.selection.notes_editable,
               "categories":categories,"uncategorized":allowed(UNCATEGORIZED_ID)})
    }

    fn check(&self, v: &Vault, files: &[Entry], now: i64) -> Result<Review> {
        let inspection = self.inspection.as_ref().context("IMPORT_EXPIRED")?;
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
                if crate::grants::secret_field(&item, field)
                    || (kind == "certificate"
                        && item.canonical_field_key(field) == Some("certificate"))
                {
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
        for (index, (entry, grants)) in files.iter().zip(impacts).enumerate() {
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
            let (stamp, digest) = match inspection.identity(index, entry.kind) {
                Ok(identity) => identity,
                Err(reason) => {
                    check.problem = Some(reason);
                    checks.push(check);
                    continue;
                }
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
            } else if seen.contains(stamp) {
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
                seen.insert(stamp);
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
            if policy.is_some() {
                ensure!(
                    entry.kind == old.kind
                        && entry.new_category.is_none()
                        && entry.purpose == old.purpose,
                    "INACCESSIBLE"
                );
            }
        }
        if let Some(p) = policy {
            p.check_import(&files)?;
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
        let selection = Selection::from_args(args, self.files.len())?;
        ensure!(
            selection
                .indices
                .iter()
                .all(|&i| self.checks[i].problem.is_none()),
            "INACCESSIBLE"
        );
        self.selection = selection;
        Ok(())
    }

    pub(crate) fn read_selected(&self, active: &dyn Fn() -> bool) -> Result<Bodies> {
        let samples = &self.inspection.as_ref().context("IMPORT_EXPIRED")?.0;
        let mut values = Vec::with_capacity(self.selection.indices.len());
        for &index in &self.selection.indices {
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
        let selected = &self.selection.indices;
        ensure!(
            !selected.is_empty() && selected.len() == bodies.0.len(),
            "INVALID_REQUEST"
        );
        // 文件读取在库锁外进行。重新核对条目、分类、绑定状态与现有授权，避免预览后扩大权限。
        let tx = v.conn.unchecked_transaction()?;
        ensure!(self.synced == v.is_sync_bound()?, "IMPORT_CHANGED");
        let current = self.check(v, &self.files, now)?.checks;
        ensure!(
            selected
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
        for (&index, mut value) in selected.iter().zip(bodies.0) {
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
            if self.selection.notes_editable.contains(&index) {
                grant_notes_permission(&tx, &v.key, &v.id, &item)?;
            }
            write_record(&tx, &v.key, &v.id, &id, &Record::Item(item))?;
            results[index] = json!({"status":"imported","item_ref":id});
        }
        ensure!(!crate::native::screen_locked(), "VAULT_LOCKED");
        tx.commit()?;
        Ok(json!({"results":results}))
    }
}

pub(crate) struct Bodies(Vec<Zeroizing<String>>);

// 备注许可只从桌面最终勾选结果中获取，不属于客户端可提交的文件元数据。
#[derive(Default, Deserialize)]
pub(crate) struct Selection {
    #[serde(rename = "selected")]
    pub indices: Vec<usize>,
    #[serde(default)]
    notes_editable: BTreeSet<usize>,
}

impl Selection {
    pub(crate) fn from_args(args: &Value, count: usize) -> Result<Self> {
        let mut selection = Self::deserialize(args).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        let Self {
            indices,
            notes_editable,
        } = &mut selection;
        indices.sort_unstable();
        ensure!(
            indices.last().is_some_and(|&i| i < count)
                && !indices.windows(2).any(|pair| pair[0] == pair[1])
                && notes_editable.iter().all(|i| indices.contains(i)),
            "INVALID_REQUEST"
        );
        Ok(selection)
    }
}

// 系统选择框返回的文件已由用户逐一选定。整批路径校验通过后，才在库锁外读取。
pub(crate) fn inspect_picked(
    picked: Vec<PathBuf>,
    active: &dyn Fn() -> bool,
) -> Result<(Vec<Entry>, Inspection)> {
    ensure!((1..=MAX_FILES).contains(&picked.len()), "IMPORT_LIMIT");
    let mut paths = Vec::with_capacity(picked.len());
    for path in picked {
        let path = path
            .into_os_string()
            .into_string()
            .map_err(|_| anyhow!("IMPORT_PATH"))?;
        ensure!(valid_path(&path), "IMPORT_PATH");
        paths.push(path);
    }
    let inspection = Inspection::read(&paths, 0..paths.len(), active)?;
    let mut files = Vec::with_capacity(paths.len());
    for (path, sample) in paths.into_iter().zip(&inspection.0) {
        let name = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .context("IMPORT_PATH")?;
        let kind = match name.to_ascii_lowercase().as_str() {
            "id_rsa" | "id_ed25519" | "id_ecdsa" => Kind::Rsa,
            lower if lower.ends_with(".pub") => Kind::SshPublicKey,
            lower if lower.ends_with(".crt") || lower.ends_with(".cer") => Kind::Certificate,
            // .pem 也可能是私钥，只有确认为纯证书才默认选中公开字段。
            lower if lower.ends_with(".pem") && sample.as_ref().is_ok_and(|s| s.is_certificate) => {
                Kind::Certificate
            }
            _ => Kind::Note,
        };
        files.push(Entry {
            name: name.to_owned(),
            path,
            kind,
            category: None,
            new_category: None,
            purpose: None,
        });
    }
    Ok((files, inspection))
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
