#[cfg(not(windows))]
use anyhow::Context;
use anyhow::Result;
use std::path::PathBuf;

#[cfg(any(windows, test))]
#[allow(dead_code)] // stdio 桥接仅使用安装目录规则，迁移由桌面启动完成。
#[path = "paths/portable.rs"]
pub(crate) mod portable;

pub fn app_root() -> Result<PathBuf> {
    if let Some(root) = std::env::var_os("PROTOORIGIN_HOME") {
        return Ok(PathBuf::from(root));
    }
    #[cfg(windows)]
    return portable::installed_root(&std::env::current_exe()?);
    #[cfg(not(windows))]
    Ok(
        PathBuf::from(std::env::var_os("HOME").context("无法确定当前用户目录")?)
            .join("Library/Application Support/com.protoorigin.desktop"),
    )
}

// 临时文件与目标位于同一目录。Windows 使用带写穿透的替换，Unix 刷新父目录。
#[allow(dead_code)] // stdio 桥接只需要本模块的目录规则。
pub(crate) fn publish(source: &std::path::Path, target: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::fs::rename(source, target)?;
        std::fs::File::open(target.parent().context("目标目录无效")?)?.sync_all()?;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let from = wide(source)?;
        let to = wide(target)?;
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn win32_path(path: &std::path::Path) -> std::borrow::Cow<'_, std::path::Path> {
    use std::{borrow::Cow, path::Path};
    // canonicalize 的盘符和 UNC 前缀不同，卷 GUID 等设备路径不能直接去掉前缀。
    let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) else {
        return Cow::Borrowed(path);
    };
    if let Some(unc) = rest.strip_prefix(r"UNC\") {
        return Cow::Owned(PathBuf::from(format!(r"\\{unc}")));
    }
    if matches!(rest.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        return Cow::Borrowed(Path::new(rest));
    }
    Cow::Borrowed(path)
}

#[cfg(windows)]
pub(crate) fn wide(path: &std::path::Path) -> Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    anyhow::ensure!(!name.contains(&0), "路径包含无效字符");
    name.push(0);
    Ok(name)
}
