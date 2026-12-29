use crate::paths;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Error, ErrorKind, Write},
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use zeroize::{Zeroize, Zeroizing};

// 只向 Rust 返回本机随机凭据。Windows 登录 PIN 由系统输入框收取。
pub(crate) fn hello_credential(
    app: &tauri::AppHandle,
    existing: Option<&str>,
) -> Result<(Zeroizing<String>, String)> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rand::{rngs::OsRng, RngCore};
    extern "C" {
        fn po_hello_credential(
            hwnd: *mut std::ffi::c_void,
            enroll: bool,
            secret: *mut u8,
            wrapped: *mut u8,
        ) -> i32;
    }
    use tauri::Manager;
    let hwnd = app
        .get_webview_window("main")
        .context("主窗口未创建")?
        .hwnd()?
        .0;
    let mut secret = Zeroizing::new([0u8; 32]);
    let mut wrapped = [0u8; 256];
    if let Some(saved) = existing {
        let size = STANDARD
            .decode_slice(saved, &mut wrapped)
            .map_err(|_| anyhow::anyhow!("HELLO_INVALID_BINDING"))?;
        anyhow::ensure!(size == wrapped.len(), "HELLO_INVALID_BINDING");
    } else {
        OsRng.try_fill_bytes(secret.as_mut())?;
    }
    let result = unsafe {
        po_hello_credential(
            hwnd,
            existing.is_none(),
            secret.as_mut_ptr(),
            wrapped.as_mut_ptr(),
        )
    } as u32;
    match result {
        0 => Ok((
            Zeroizing::new(STANDARD.encode(secret.as_slice())),
            STANDARD.encode(wrapped),
        )),
        0x80090036 | 0x800704c7 | 0x8010006e => anyhow::bail!("HELLO_CANCELLED"),
        _ => anyhow::bail!("HELLO_UNAVAILABLE 0x{result:08X}"),
    }
}

fn secret_location(root: &Path, account: &str) -> Result<(PathBuf, [u8; 32])> {
    let scope = paths::portable::credential_scope(root)?;
    // DPAPI 同时绑定 Windows 用户、应用目录和账户用途，防止不同凭据文件互换。
    let mut hash = Sha256::new();
    hash.update(scope.as_os_str().as_encoded_bytes());
    hash.update([0]);
    hash.update(account.as_bytes());
    let entropy: [u8; 32] = hash.finalize().into();
    Ok((root.join("credentials").join(hex::encode(entropy)), entropy))
}

fn protect(input: &[u8], entropy: &[u8; 32], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: 32,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(Error::last_os_error().into());
        }
        let mut result = Zeroizing::new(Vec::new());
        if out.cbData > 0 {
            let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            result.extend_from_slice(bytes);
            bytes.zeroize();
        }
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}

pub fn secret_get(account: &str) -> Result<Option<String>> {
    let (path, entropy) = secret_location(&paths::app_root()?, account)?;
    match fs::read(path) {
        Ok(blob) => Ok(Some(
            std::str::from_utf8(&protect(&blob, &entropy, false)?)?.to_owned(),
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn secret_set(account: &str, value: &str) -> Result<()> {
    let (path, entropy) = secret_location(&paths::app_root()?, account)?;
    let blob = protect(value.as_bytes(), &entropy, true)?;
    fs::create_dir_all(path.parent().unwrap())?;
    let temporary = path.with_extension(uuid::Uuid::new_v4().to_string());
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&blob)?;
        file.sync_all()?;
        drop(file);
        paths::publish(&temporary, &path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub fn secret_delete(account: &str) -> Result<()> {
    let (path, _) = secret_location(&paths::app_root()?, account)?;
    match fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => Ok(result?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_desktop_reserves_real_frame_size_before_clamping_the_minimum() {
        use tauri::PhysicalSize;
        // 1366×768、125% 缩放，扣除任务栏后只有 720 个物理像素高。
        let inner = PhysicalSize::new(1050, 738);
        let outer = PhysicalSize::new(1068, 785);
        let small = PhysicalSize::new(1366, 720);
        assert_eq!(
            crate::native::fit_inner_size(inner, outer, small),
            PhysicalSize::new(1050, 673)
        );
        assert_eq!(
            crate::native::fit_inner_size(inner, outer, PhysicalSize::new(1920, 1040)),
            inner
        );
    }

    #[test]
    fn approval_uses_target_monitor_pixels_and_excludes_taskbar() {
        use tauri::{LogicalSize, PhysicalPosition, PhysicalRect, PhysicalSize};
        let request = LogicalSize::new(660.0, 520.0);
        for (left, expected) in [(1920, 2705), (-2560, -1775)] {
            let work = PhysicalRect {
                position: PhysicalPosition::new(left, -100),
                size: PhysicalSize::new(2560, 1380),
            };
            let rect = crate::native::popup_bounds(request, &work, 1.5);
            assert_eq!(rect.size, PhysicalSize::new(990, 780));
            assert_eq!(rect.position, PhysicalPosition::new(expected, 164));
        }
        let work = PhysicalRect {
            position: PhysicalPosition::new(50, 30),
            size: PhysicalSize::new(1024, 700),
        };
        let rect = crate::native::popup_bounds(LogicalSize::new(860.0, 760.0), &work, 1.25);
        assert!(rect.position.x >= 50 && rect.position.y >= 30);
        assert!(rect.position.x + rect.size.width as i32 <= 1074);
        assert!(rect.position.y + rect.size.height as i32 + 40 <= 730);
        // 从收起状态展开时保留用户移动过的位置，仅把越过任务栏或屏幕边缘的部分移回。
        let expanded = PhysicalSize::new(980, 660);
        let inside = PhysicalPosition::new(60, 40);
        assert_eq!(
            crate::native::fit_window_position(&work, inside, expanded),
            inside
        );
        let edge = PhysicalPosition::new(290, 180);
        assert_eq!(
            crate::native::fit_window_position(&work, edge, expanded),
            PhysicalPosition::new(94, 70)
        );
    }

    #[test]
    fn canonical_client_paths_keep_their_windows_root() {
        for (extended, expected) in [
            (r"\\?\D:\程序 目录\host.exe", r"D:\程序 目录\host.exe"),
            (r"\\?\UNC\server\共享\host.exe", r"\\server\共享\host.exe"),
            (r"\\server\共享\host.exe", r"\\server\共享\host.exe"),
            (r"\\?\Volume{test}\host.exe", r"\\?\Volume{test}\host.exe"),
        ] {
            assert_eq!(
                paths::win32_path(Path::new(extended)).as_ref(),
                Path::new(expected)
            );
        }
    }

    #[test]
    fn dpapi_round_trip_preserves_long_pairing_data_and_binds_account() -> Result<()> {
        let fixture = "隔离测试".repeat(500);
        let blob = protect(fixture.as_bytes(), &[1; 32], true)?;
        assert!(!blob.windows(12).any(|w| w == "隔离测试".as_bytes()));
        assert!(protect(&blob, &[2; 32], false).is_err());
        assert_eq!(*protect(&blob, &[1; 32], false)?, fixture.as_bytes());
        Ok(())
    }

    #[test]
    fn relocated_data_retains_dpapi_credentials() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let original = directory.path().join("original-data");
        paths::portable::initialize(&original)?;
        for account in ["startup/fixture", "sync/fixture", "pairing"] {
            let (path, entropy) = secret_location(&original, account)?;
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, &*protect(b"isolated-dpapi-fixture", &entropy, true)?)?;
        }
        let relocated = directory.path().join("relocated-data");
        fs::rename(&original, &relocated)?;
        paths::portable::initialize(&relocated)?;
        for account in ["startup/fixture", "sync/fixture", "pairing"] {
            let (path, entropy) = secret_location(&relocated, account)?;
            assert_eq!(
                *protect(&fs::read(path)?, &entropy, false)?,
                b"isolated-dpapi-fixture"
            );
        }
        Ok(())
    }
}
