//! 桌面确认的文件清单就是本次授权范围。审批前不探测路径或读取文件。
use super::*;
use std::fs::File;
use std::io::Read;

const MAX_BYTES: u64 = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    kind: String,
    name: String,
    category: Option<String>,
    purpose: Option<String>,
}

fn visible(s: &str, limit: usize) -> bool {
    !s.is_empty() && s.trim() == s && s.chars().count() <= limit
        && !s.chars().any(|c| c.is_control() || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
}

fn valid_path(path: &str) -> bool {
    if !visible(path, 1024) || !Path::new(path).is_absolute() {
        return false;
    }
    #[cfg(unix)]
    let mut parts = path[1..].split('/');
    #[cfg(windows)]
    let mut parts = {
        // 只接受本地盘符，不允许 UNC、设备前缀或备用数据流。
        if !path.as_bytes()[0].is_ascii_alphabetic()
            || !path[1..].starts_with(":\\")
            || path[3..].contains(['/', ':'])
        {
            return false;
        }
        path[3..].split('\\')
    };
    parts.all(|p| !matches!(p, "" | "." | "..") && !p.ends_with([' ', '.']))
}

pub(super) fn preview(v: &Vault, p: &Policy, mut op: Operation, args: &Value) -> Result<Preview> {
    ensure!(
        p.allow_import && !matches!(op.target.source, Source::Unknown(_)),
        "INACCESSIBLE"
    );
    let files = args["files"].as_array().context("INVALID_REQUEST")?;
    ensure!(
        args.as_object().is_some_and(|o| o.len() == 1) && (1..=16).contains(&files.len()),
        "INVALID_REQUEST"
    );
    let categories = v.categories()?;
    let mut rows = Vec::new();
    for file in files {
        ensure!(file.is_object(), "INVALID_REQUEST");
        let entry = Entry::deserialize(file).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        ensure!(
            valid_path(&entry.path)
                && visible(&entry.name, 100)
                && matches!(entry.kind.as_str(), "rsa" | "token" | "note" | "recovery")
                && entry.purpose.as_ref().is_none_or(|s| visible(s, 300)),
            "INVALID_REQUEST"
        );
        ensure!(
            !p.exclude_types.contains(&entry.kind)
                && !p
                    .exclude_categories
                    .contains(entry.category.as_deref().unwrap_or("uncategorized")),
            "INACCESSIBLE"
        );
        let mut row = json!(entry);
        if let Some(id) = &entry.category {
            let category = categories
                .iter()
                .find(|c| c.id == *id)
                .context("INACCESSIBLE")?;
            row["category_name"] = json!(category.name);
        }
        rows.push(row);
    }
    let details = json!({"kind":"import","files":rows});
    op.binding = hash(&details.to_string());
    Ok(Preview {
        op,
        task_review: None,
        summary: format!("本地文件导入 / Import local files · {}", rows.len()),
        details,
        max: 0,
        scopes: vec!["once"],
    })
}

#[derive(PartialEq, Eq)]
pub(super) struct Stamp {
    device: u64,
    index: u64,
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

// 逐层打开并拒绝符号链接。非阻塞避免 FIFO 挂住桌面。
#[cfg(unix)]
fn open(path: &str) -> Result<(File, Stamp)> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;
    let mut file = File::open("/")?;
    let mut parts = path[1..].split('/').peekable();
    while let Some(part) = parts.next() {
        let name = std::ffi::CString::new(part)?;
        let mut flags =
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        if parts.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // 父目录和 name 在调用期间有效。仅接管成功返回的新描述符。
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        ensure!(fd >= 0, "INACCESSIBLE");
        file = unsafe { File::from_raw_fd(fd) };
        #[cfg(target_os = "macos")]
        {
            let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
            ensure!(
                unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } == 0,
                "INACCESSIBLE"
            );
            ensure!(
                unsafe { fs.assume_init() }.f_flags & libc::MNT_LOCAL as u32 != 0,
                "INACCESSIBLE"
            );
        }
    }
    let m = file.metadata()?;
    ensure!(m.is_file() && m.nlink() == 1, "INACCESSIBLE");
    Ok((
        file,
        Stamp {
            device: m.dev() as u64,
            index: m.ino(),
            size: m.len(),
            modified: m.modified()?,
            changed: (m.ctime(), m.ctime_nsec()),
        },
    ))
}

#[cfg(windows)]
fn open(path: &str) -> Result<(File, Stamp)> {
    use std::os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use windows_sys::{
        Wdk::{
            Foundation::OBJECT_ATTRIBUTES,
            Storage::FileSystem::{
                NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
            },
        },
        Win32::{
            Foundation::{OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, UNICODE_STRING},
            Storage::FileSystem::*,
            System::{WindowsProgramming::DRIVE_FIXED, IO::IO_STATUS_BLOCK},
        },
    };
    let drive = &path[..3];
    let wide = crate::paths::wide(Path::new(drive))?;
    ensure!(
        unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED,
        "INACCESSIBLE"
    );
    let root = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(drive)?;
    let mut relative: Vec<_> = path[3..].encode_utf16().collect();
    let length = u16::try_from(relative.len() * 2)?;
    let mut name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: relative.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.as_raw_handle(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let mut handle = std::ptr::null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    // 根句柄和 UTF-16 缓冲区在同步调用期间有效。内核拒绝中间及末端重解析点。
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_GENERIC_READ,
            &attributes,
            &mut io,
            std::ptr::null(),
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    ensure!(status == 0, "INACCESSIBLE");
    let file = unsafe { File::from_raw_handle(handle) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    ensure!(
        unsafe { GetFileInformationByHandle(handle, &mut info) } != 0
            && info.nNumberOfLinks == 1
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "INACCESSIBLE"
    );
    let m = file.metadata()?;
    ensure!(m.is_file(), "INACCESSIBLE");
    Ok((
        file,
        Stamp {
            device: info.dwVolumeSerialNumber.into(),
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            size: m.len(),
            modified: m.modified()?,
        },
    ))
}

pub(super) fn confirm(details: &Value) -> Result<Vec<Stamp>> {
    details["files"]
        .as_array()
        .context("INVALID_REQUEST")?
        .iter()
        .map(|row| {
            let (_, stamp) = open(row["path"].as_str().context("INVALID_REQUEST")?)?;
            ensure!((1..=MAX_BYTES).contains(&stamp.size), "INACCESSIBLE");
            Ok(stamp)
        })
        .collect()
}

fn read(path: &str, approved: &Stamp) -> Result<Zeroizing<String>> {
    let (file, stamp) = open(path)?;
    ensure!(&stamp == approved, "INACCESSIBLE");
    let mut text = Zeroizing::new(String::with_capacity(stamp.size as usize + 1));
    (&file).take(stamp.size + 1).read_to_string(&mut text)?;
    ensure!(
        text.len() as u64 == stamp.size
            && !text.contains('\0')
            && !text.trim().is_empty()
            && file.metadata()?.modified()? == stamp.modified
            && open(path)?.1 == stamp,
        "INACCESSIBLE"
    );
    Ok(text)
}

pub(super) fn execute(
    v: &mut Vault,
    details: &Value,
    approved: &[Stamp],
    now: i64,
) -> Result<AccessPlan> {
    let rows = details["files"].as_array().context("INVALID_REQUEST")?;
    ensure!(rows.len() == approved.len(), "INACCESSIBLE");
    let existing = v.items()?;
    let mut items: Vec<Item> = Vec::new();
    let mut results = Vec::new();
    let mut paths = BTreeSet::new();
    for (row, stamp) in rows.iter().zip(approved) {
        ensure!(!crate::native::screen_locked(), "VAULT_LOCKED");
        let path = row["path"].as_str().context("INVALID_REQUEST")?;
        let kind = row["kind"].as_str().context("INVALID_REQUEST")?;
        let name = row["name"].as_str().context("INVALID_REQUEST")?;
        // 不以秘密值作为外部可查询的去重条件，也不返回旧条目的 ID。
        if !paths.insert((stamp.device, stamp.index))
            || existing
                .iter()
                .chain(&items)
                .any(|item| item.template_id() == kind && item.name == name)
        {
            results.push(json!({"status":"duplicate"}));
            continue;
        }
        if kind == "rsa" {
            ensure!(
                !existing.iter().any(|item| item.template_id() == "server"
                    && item
                        .find_field_by_key("key")
                        .and_then(|f| item.projected_value(f))
                        .map(str::trim)
                        == Some(name)),
                "INACCESSIBLE"
            );
        }
        let template = crate::vault::template_by_id(kind).context("INVALID_REQUEST")?;
        let key = match kind {
            "rsa" => "private_key",
            "token" => "token",
            "note" => "body",
            "recovery" => "codes",
            _ => bail!("INVALID_REQUEST"),
        };
        let fields = template
            .fields
            .iter()
            .map(|f| f.new_field(template))
            .collect::<Result<Vec<_>>>()?;
        let mut item = Item {
            id: uuid::Uuid::new_v4().to_string(),
            kind: if matches!(kind, "note" | "recovery") {
                "custom"
            } else {
                kind
            }
            .into(),
            name: name.into(),
            alias: None,
            category: row["category"].as_str().map(str::to_owned),
            notes: row["purpose"].as_str().map(str::to_owned),
            expires: None,
            trashed: false,
            trashed_at: None,
            fields,
        };
        ensure!(
            item.template_id() == kind
                && !matching_grant(&v.conn, &v.key, &v.id, &item, now, |_| true)?,
            "INACCESSIBLE"
        );
        let slot = template
            .fields
            .iter()
            .position(|f| f.key == key && f.mode == "secret")
            .context("INVALID_REQUEST")?;
        let mut text = read(path, stamp)?;
        item.fields[slot].value = Some(std::mem::take(&mut *text));
        results.push(json!({"status":"imported","item_ref":item.id}));
        items.push(item);
    }
    let receipt = json!({"results":results});
    if items.is_empty() {
        return Ok(AccessPlan::Ready(receipt));
    }
    v.insert_imported(items)?;
    Ok(AccessPlan::Changed(receipt))
}
