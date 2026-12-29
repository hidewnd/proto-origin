//! 只有在系统选取或桌面同意后才能调用 read。路径判断不访问文件系统。
use super::*;
use std::{fs::File, io::Read};

#[cfg(any(windows, test))]
#[path = "wsl.rs"]
mod wsl;

pub(crate) fn valid_path(path: &str) -> bool {
    if !visible(path, MAX_PATH_CHARS) || !Path::new(path).is_absolute() {
        return false;
    }
    #[cfg(unix)]
    let mut parts = path[1..].split('/');
    #[cfg(windows)]
    let mut parts = {
        if path.starts_with(r"\\") {
            return wsl::parse(path).is_some();
        }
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

// 路径与授权目录都已按平台校验。审批前仅按完整目录分量比较，不探测文件是否存在。
pub(crate) fn within_roots(path: &str, roots: &BTreeSet<String>) -> bool {
    #[cfg(any(windows, test))]
    if path.starts_with(r"\\") {
        let Some((distro, relative)) = wsl::parse(path) else {
            return false;
        };
        // 两种 WSL 主机名指向相同发行版，Linux 目录名仍区分大小写。
        return roots
            .iter()
            .filter_map(|root| wsl::parse(root))
            .any(|(name, root)| {
                name.eq_ignore_ascii_case(distro)
                    && relative
                        .strip_prefix(root)
                        .is_some_and(|rest| rest.starts_with('\\'))
            });
    }
    Path::new(path)
        .parent()
        .is_some_and(|parent| roots.iter().any(|root| parent.starts_with(root)))
}

pub(super) const MAX_BYTES: u64 = MAX_FILE_KIB * 1024;

#[derive(Clone, Hash, PartialEq, Eq)]
pub(super) enum Stamp {
    Local(LocalStamp),
    #[cfg(any(windows, test))]
    Wsl {
        distribution: String,
        identity: [u8; wsl::IDENTITY_BYTES],
    },
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub(super) struct LocalStamp {
    device: u64,
    index: u64,
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadError {
    Locked,
    Changed,
    Size,
    Text,
    #[cfg_attr(not(windows), allow(dead_code))]
    Wsl,
    Unreadable,
}

impl ReadError {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Locked => "VAULT_LOCKED",
            Self::Changed => "IMPORT_CHANGED",
            Self::Size => "IMPORT_SIZE",
            Self::Text => "IMPORT_TEXT",
            Self::Wsl => "IMPORT_WSL",
            Self::Unreadable => "INACCESSIBLE",
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ReadError {}

#[cfg(unix)]
fn stamp_of(file: &File) -> Result<LocalStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    ensure!(m.is_file() && m.nlink() == 1, "INACCESSIBLE");
    Ok(LocalStamp {
        device: m.dev(),
        index: m.ino(),
        size: m.len(),
        modified: m.modified()?,
        changed: (m.ctime(), m.ctime_nsec()),
    })
}

// 逐层打开并拒绝符号链接。非阻塞避免 FIFO 挂住桌面。
#[cfg(unix)]
fn open(path: &str) -> Result<(File, LocalStamp)> {
    use std::os::fd::{AsRawFd, FromRawFd};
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
    let stamp = stamp_of(&file)?;
    Ok((file, stamp))
}

#[cfg(windows)]
fn stamp_of(file: &File) -> Result<LocalStamp> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    ensure!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0
            && info.nNumberOfLinks == 1
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "INACCESSIBLE"
    );
    let m = file.metadata()?;
    ensure!(m.is_file(), "INACCESSIBLE");
    Ok(LocalStamp {
        device: info.dwVolumeSerialNumber.into(),
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        size: m.len(),
        modified: m.modified()?,
    })
}

#[cfg(windows)]
fn open(path: &str) -> Result<(File, LocalStamp)> {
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
    let stamp = stamp_of(&file)?;
    Ok((file, stamp))
}

pub(super) fn read(
    path: &str,
    expected: Option<&Stamp>,
    active: &dyn Fn() -> bool,
) -> std::result::Result<(Stamp, Zeroizing<String>), ReadError> {
    if !active() {
        return Err(ReadError::Locked);
    }
    #[cfg(windows)]
    let result = if let Some((distribution, relative)) = wsl::parse(path) {
        wsl::read(distribution, relative, expected, active)
    } else {
        read_local(path, expected)
    };
    #[cfg(unix)]
    let result = read_local(path, expected);
    let (stamp, text) = result?;
    // 其他控制字节经 JSON 转义后可能使密文超过中继上限。
    if text.trim().is_empty()
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err(ReadError::Text);
    }
    Ok((stamp, text))
}

fn read_local(
    path: &str,
    expected: Option<&Stamp>,
) -> std::result::Result<(Stamp, Zeroizing<String>), ReadError> {
    let (file, stamp) = open(path).map_err(|_| ReadError::Unreadable)?;
    // 再次打开时先核实文件身份，不能在读完后才发现路径已指向其他文件。
    if let Some(approved) = expected {
        if !matches!(approved, Stamp::Local(previous) if previous == &stamp) {
            return Err(ReadError::Changed);
        }
    }
    if !(1..=MAX_BYTES).contains(&stamp.size) {
        return Err(ReadError::Size);
    }
    let mut text = Zeroizing::new(String::with_capacity(stamp.size as usize + 1));
    (&file)
        .take(stamp.size + 1)
        .read_to_string(&mut text)
        .map_err(|_| ReadError::Text)?;
    let after = stamp_of(&file).map_err(|_| ReadError::Unreadable)?;
    if text.len() as u64 != stamp.size || after != stamp {
        return Err(ReadError::Unreadable);
    }
    Ok((Stamp::Local(stamp), text))
}
