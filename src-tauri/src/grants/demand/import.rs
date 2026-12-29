//! 桌面确认的文件清单就是本次授权范围。审批前不探测路径或读取文件。
use super::*;
use crate::grants::import_spec::{
    DESTINATIONS, MAX_FILES, MAX_FILE_KIB, MAX_NAME_CHARS, MAX_PATH_CHARS, MAX_PURPOSE_CHARS,
};
use std::fs::File;
use std::io::Read;

fn destination<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<(&'static str, &'static str), D::Error> {
    let kind = <&str>::deserialize(input)?;
    DESTINATIONS
        .into_iter()
        .find(|(id, _)| *id == kind)
        .ok_or_else(|| serde::de::Error::custom("INVALID_REQUEST"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    path: String,
    #[serde(rename = "kind", deserialize_with = "destination")]
    destination: (&'static str, &'static str),
    name: String,
    category: Option<String>,
    purpose: Option<String>,
}

fn visible(s: &str, limit: usize) -> bool {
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

fn valid_path(path: &str) -> bool {
    if !visible(path, MAX_PATH_CHARS) || !Path::new(path).is_absolute() {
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

pub(super) fn preview(
    v: &Vault,
    p: &Policy,
    call: &AccessCall<'_>,
) -> Result<(Preview, Vec<Entry>)> {
    ensure!(
        p.allow_import && !matches!(call.source, Source::Unknown(_)),
        "INACCESSIBLE"
    );
    let args = call.args;
    let files = args["files"].as_array().context("INVALID_REQUEST")?;
    ensure!(
        args.as_object().is_some_and(|o| o.len() == 1) && (1..=MAX_FILES).contains(&files.len()),
        "INVALID_REQUEST"
    );
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        ensure!(
            file.is_object() && file.get("purpose").is_none_or(Value::is_string),
            "INVALID_REQUEST"
        );
        let entry = Entry::deserialize(file).map_err(|_| anyhow!("INVALID_REQUEST"))?;
        ensure!(
            valid_path(&entry.path)
                && visible(&entry.name, MAX_NAME_CHARS)
                && entry
                    .purpose
                    .as_ref()
                    .is_none_or(|s| visible(s, MAX_PURPOSE_CHARS)),
            "INVALID_REQUEST"
        );
        let (kind, _) = entry.destination;
        ensure!(
            !p.exclude_types.contains(kind)
                && !p
                    .exclude_categories
                    .contains(entry.category.as_deref().unwrap_or("uncategorized")),
            "INACCESSIBLE"
        );
        entries.push(entry);
    }

    // 参数摘要已绑定全部输入，额外绑定桌面显示的分类名。未指定分类时无需遍历解密整个库。
    let mut op = Operation::new(call, "");
    let mut details = json!({"kind":"import","files":files});
    if entries.iter().any(|e| e.category.is_some()) {
        let categories = v.categories()?;
        for (index, entry) in entries.iter().enumerate() {
            if let Some(id) = &entry.category {
                let category = categories
                    .iter()
                    .find(|c| c.id == *id)
                    .context("INACCESSIBLE")?;
                details["files"][index]["category_name"] = json!(category.name);
            }
        }
        op.binding = hash(&details.to_string());
    }
    let preview = Preview {
        op,
        task_review: None,
        summary: format!("本地文件导入 / Import local files · {}", entries.len()),
        details,
        max: 0,
        scopes: vec!["once"],
    };
    Ok((preview, entries))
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
            device: m.dev(),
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
            ensure!(
                (1..=MAX_FILE_KIB * 1024).contains(&stamp.size),
                "INACCESSIBLE"
            );
            Ok(stamp)
        })
        .collect()
}

fn read(path: &str, approved: &Stamp) -> Result<Zeroizing<String>> {
    let (file, stamp) = open(path)?;
    ensure!(&stamp == approved, "INACCESSIBLE");
    let mut text = Zeroizing::new(String::with_capacity(stamp.size as usize + 1));
    (&file).take(stamp.size + 1).read_to_string(&mut text)?;
    // 只接受文本和常规换行、制表符。其他控制字节经 JSON 转义后可能使密文超过中继上限。
    ensure!(
        text.len() as u64 == stamp.size
            && !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
            && !text.trim().is_empty()
            && file.metadata()?.modified()? == stamp.modified
            && open(path)?.1 == stamp,
        "INACCESSIBLE"
    );
    Ok(text)
}

pub(super) fn execute(
    v: &mut Vault,
    files: Vec<Entry>,
    approved: &[Stamp],
    now: i64,
) -> Result<AccessPlan> {
    ensure!(files.len() == approved.len(), "INACCESSIBLE");
    let existing = v.items()?;
    let mut items = Vec::<Item>::new();
    let mut sources = Vec::new();
    let mut results = Vec::with_capacity(files.len());
    let mut identities = BTreeSet::new();
    for (file, stamp) in files.into_iter().zip(approved) {
        let (kind, key) = file.destination;
        // 不以秘密值作为外部可查询的去重条件，也不返回旧条目的 ID。
        if !identities.insert((stamp.device, stamp.index))
            || existing
                .iter()
                .chain(&items)
                .any(|item| item.template_id() == kind && item.name == file.name)
        {
            results.push(json!({"status":"duplicate"}));
            continue;
        }
        // 服务器按 ID 优先解析，只有名称或别名引用可能被新增密钥改变。
        if kind == "rsa" && !existing.iter().any(|item| item.id == file.name) {
            ensure!(
                !existing
                    .iter()
                    .any(|item| item.ssh_key_reference() == Some(file.name.as_str())),
                "INACCESSIBLE"
            );
        }
        let template = crate::vault::template_by_id(kind).context("INVALID_REQUEST")?;
        let slot = template
            .fields
            .iter()
            .position(|f| f.key == key && f.mode == "secret")
            .context("INVALID_REQUEST")?;
        let item = template.draft(file.name, file.category, file.purpose)?;
        results.push(json!({"status":"imported","item_ref":item.id}));
        items.push(item);
        sources.push((file.path, stamp, slot));
    }
    let receipt = json!({"results":results});
    if items.is_empty() {
        return Ok(AccessPlan::Ready(receipt));
    }
    // 先核对整批新增条目与现有授权，再读取正文。任一失败都不写入条目或同步队列。
    ensure!(
        !any_live_grant(&v.conn, &v.key, &v.id, now, |grant| {
            items
                .iter()
                .any(|item| authorized_fields_for_item(grant, item).is_some())
        })?,
        "INACCESSIBLE"
    );
    for (item, (path, stamp, slot)) in items.iter_mut().zip(sources) {
        ensure!(!crate::native::screen_locked(), "VAULT_LOCKED");
        let mut text = read(&path, stamp)?;
        item.fields[slot].value = Some(std::mem::take(&mut *text));
    }
    v.insert_imported(items)?;
    Ok(AccessPlan::Changed(receipt))
}
