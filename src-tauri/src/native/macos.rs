use anyhow::{bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    ffi::{c_void, CString},
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

extern "C" {
    fn po_key_get(
        service: *const i8,
        account: *const i8,
        bytes: *mut *mut c_void,
        length: *mut usize,
    ) -> i32;
    fn po_key_set(service: *const i8, account: *const i8, bytes: *const u8, length: usize) -> i32;
    fn po_key_delete(service: *const i8, account: *const i8) -> i32;
    fn po_touch_id_available() -> bool;
    fn po_hardware_uuid(buffer: *mut i8, capacity: usize) -> bool;
    fn po_touch_id_verify(reason: *const i8) -> i32;
    fn po_touch_id_embed_start(
        window: *mut c_void,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        viewport_height: f64,
        dark: bool,
        reason: *const i8,
        owner: *mut c_void,
        callback: extern "C" fn(*mut c_void, i32),
    ) -> bool;
    fn po_touch_id_embed_frame(
        window: *mut c_void,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        viewport_height: f64,
        dark: bool,
    );
    fn po_touch_id_embed_stop();
    fn po_main_window_is_foreground(main_window: *mut c_void) -> bool;
    fn po_clear_popup_return_app();
    fn po_present_popup_window(
        popup_window: *mut c_void,
        main_window: *mut c_void,
        width: f64,
        height: f64,
        reposition: bool,
    );
    fn po_resize_popup_window(popup_window: *mut c_void, width: f64, height: f64);
    fn po_hide_popup_window(popup_window: *mut c_void, main_window: *mut c_void);
}

fn key_query(account: &str) -> Result<(CString, CString)> {
    let service = match std::env::var_os("PROTOORIGIN_HOME") {
        Some(root) => format!(
            "com.protoorigin.desktop.{}",
            hex::encode(Sha256::digest(root.as_encoded_bytes()))
        ),
        None => "com.protoorigin.desktop".to_string(),
    };
    Ok((CString::new(service)?, CString::new(account)?))
}
fn check(status: i32) -> Result<()> {
    if status != 0 {
        bail!("系统钥匙串不可用（OSStatus {status}），请检查钥匙串是否已解锁及访问权限");
    }
    Ok(())
}
pub fn secret_get(account: &str) -> Result<Option<String>> {
    let (service, account) = key_query(account)?;
    let mut data = std::ptr::null_mut();
    let mut len = 0;
    let status = unsafe { po_key_get(service.as_ptr(), account.as_ptr(), &mut data, &mut len) };
    if status == -25300 {
        return Ok(None);
    }
    check(status)?;
    let bytes = unsafe { std::slice::from_raw_parts_mut(data.cast::<u8>(), len) };
    let result = String::from_utf8(bytes.to_vec());
    bytes.zeroize();
    unsafe { libc::free(data) };
    Ok(Some(result?))
}
pub fn secret_set(account: &str, value: &str) -> Result<()> {
    let (service, account) = key_query(account)?;
    check(unsafe {
        po_key_set(
            service.as_ptr(),
            account.as_ptr(),
            value.as_ptr(),
            value.len(),
        )
    })
}
pub fn secret_delete(account: &str) -> Result<()> {
    let (service, account) = key_query(account)?;
    let status = unsafe { po_key_delete(service.as_ptr(), account.as_ptr()) };
    if status == -25300 {
        return Ok(());
    }
    check(status)
}

pub(crate) fn touch_id_available() -> bool {
    unsafe { po_touch_id_available() }
}

pub(crate) fn touch_id_error_code(code: i32) -> &'static str {
    match code {
        // LAErrorUserCancel (-2), LAErrorUserFallback (-3), LAErrorSystemCancel (-4), LAErrorAppCancel (-9)
        -2 | -3 | -4 | -9 => "TOUCH_ID_CANCELLED",
        // LAErrorAuthenticationFailed (-1)
        -1 => "TOUCH_ID_FAILED",
        // LAErrorBiometryLockout (-8)
        -8 => "TOUCH_ID_LOCKOUT",
        // LAErrorPasscodeNotSet (-5), LAErrorBiometryNotAvailable (-6), LAErrorBiometryNotEnrolled (-7)
        -5 | -6 | -7 => "TOUCH_ID_UNAVAILABLE",
        _ => "TOUCH_ID_UNAVAILABLE",
    }
}

pub(crate) fn touch_id_verify(reason: &str) -> Result<()> {
    let prompt = CString::new(reason)?;
    let code = unsafe { po_touch_id_verify(prompt.as_ptr()) };
    if code == 0 {
        return Ok(());
    }
    let label = touch_id_error_code(code);
    if matches!(code, -9..=-1) {
        bail!("{label}");
    }
    bail!("{label} ({code})")
}

pub(crate) fn touch_id_embed_start<F: FnOnce(i32) + Send + 'static>(
    window: &tauri::WebviewWindow,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    viewport_height: f64,
    dark: bool,
    reason: &str,
    on_result: F,
) -> Result<bool> {
    extern "C" fn trampoline<F: FnOnce(i32)>(owner: *mut c_void, code: i32) {
        let cb = unsafe { Box::from_raw(owner.cast::<F>()) };
        cb(code);
    }
    let ns_window = window.ns_window()?;
    let prompt = CString::new(reason)?;
    let owner = Box::into_raw(Box::new(on_result));
    let started = unsafe {
        po_touch_id_embed_start(
            ns_window,
            x,
            y,
            width,
            height,
            viewport_height,
            dark,
            prompt.as_ptr(),
            owner.cast(),
            trampoline::<F>,
        )
    };
    if !started {
        drop(unsafe { Box::from_raw(owner) });
    }
    Ok(started)
}

pub(crate) fn touch_id_embed_frame(
    window: &tauri::WebviewWindow,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    viewport_height: f64,
    dark: bool,
) -> Result<()> {
    let ns_window = window.ns_window()?;
    unsafe { po_touch_id_embed_frame(ns_window, x, y, width, height, viewport_height, dark) };
    Ok(())
}

pub(crate) fn touch_id_embed_stop() {
    unsafe { po_touch_id_embed_stop() };
}

pub(crate) fn main_window_is_foreground(main: &tauri::WebviewWindow) -> bool {
    main.ns_window()
        .is_ok_and(|ns| unsafe { po_main_window_is_foreground(ns) })
}

pub(crate) fn clear_popup_return_app() {
    unsafe { po_clear_popup_return_app() };
}

pub(crate) fn present_popup_window(
    popup: &tauri::WebviewWindow,
    main: Option<&tauri::WebviewWindow>,
    width: f64,
    height: f64,
    reposition: bool,
) -> Result<()> {
    let popup_ns = popup.ns_window()?;
    let main_ns = main
        .and_then(|w| w.ns_window().ok())
        .unwrap_or(std::ptr::null_mut());
    unsafe { po_present_popup_window(popup_ns, main_ns, width, height, reposition) };
    Ok(())
}

pub(crate) fn resize_popup_window(
    popup: &tauri::WebviewWindow,
    width: f64,
    height: f64,
) -> Result<()> {
    let popup_ns = popup.ns_window()?;
    unsafe { po_resize_popup_window(popup_ns, width, height) };
    Ok(())
}

pub(crate) fn hide_popup_window(
    popup: &tauri::WebviewWindow,
    main: Option<&tauri::WebviewWindow>,
) -> Result<()> {
    let popup_ns = popup.ns_window()?;
    let main_ns = main
        .and_then(|w| w.ns_window().ok())
        .unwrap_or(std::ptr::null_mut());
    unsafe { po_hide_popup_window(popup_ns, main_ns) };
    Ok(())
}

fn hardware_uuid() -> Result<String> {
    let mut buf = [0i8; 128];
    if !unsafe { po_hardware_uuid(buf.as_mut_ptr(), buf.len()) } {
        bail!("无法读取本机硬件标识");
    }
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as u8)
        .collect();
    let uuid = String::from_utf8(bytes)?;
    anyhow::ensure!(!uuid.is_empty(), "本机硬件标识为空");
    Ok(uuid)
}

fn touch_id_secret_path(root: &Path, instance: &str) -> PathBuf {
    root.join("credentials").join(format!(
        "touchid-{}.bin",
        hex::encode(Sha256::digest(instance.as_bytes()))
    ))
}

fn touch_id_wrap_key(instance: &str) -> Result<Zeroizing<[u8; 32]>> {
    let uuid = hardware_uuid()?;
    let uid = unsafe { libc::geteuid() };
    let mut hasher = Sha256::new();
    hasher.update(b"protoorigin.macos.touchid.v1\0");
    hasher.update(uuid.as_bytes());
    hasher.update([0]);
    hasher.update(uid.to_le_bytes());
    hasher.update([0]);
    hasher.update(instance.as_bytes());
    Ok(Zeroizing::new(hasher.finalize().into()))
}

pub(crate) fn touch_id_secret_set(root: &Path, instance: &str, key: &[u8; 32]) -> Result<()> {
    let wrap_key = touch_id_wrap_key(instance)?;
    let mut nonce = [0u8; 12];
    OsRng.try_fill_bytes(&mut nonce)?;
    let aad = format!("touchid:{instance}");
    let ciphertext = ChaCha20Poly1305::new(wrap_key.as_ref().into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: key,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("本机指纹凭据加密失败"))?;
    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);

    let target = touch_id_secret_path(root, instance);
    let dir = target.parent().context("凭据目录无效")?;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).recursive(true);
    builder.create(dir)?;

    let temp = dir.join(format!(".touchid-{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let mut file = opts.open(&temp)?;
        file.write_all(&blob)?;
        file.sync_all()?;
        drop(file);
        crate::paths::publish(&temp, &target)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_res
}

pub(crate) fn touch_id_secret_get(root: &Path, instance: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let path = touch_id_secret_path(root, instance);
    let blob = match fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if blob.len() < 12 + 16 {
        bail!("本机指纹凭据已损坏");
    }
    let wrap_key = touch_id_wrap_key(instance)?;
    let aad = format!("touchid:{instance}");
    let clear = Zeroizing::new(
        ChaCha20Poly1305::new(wrap_key.as_ref().into())
            .decrypt(
                Nonce::from_slice(&blob[..12]),
                Payload {
                    msg: &blob[12..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("本机指纹凭据无法解密"))?,
    );
    let key: [u8; 32] = clear
        .as_slice()
        .try_into()
        .context("本机指纹凭据长度无效")?;
    Ok(Some(Zeroizing::new(key)))
}

pub(crate) fn touch_id_secret_delete(root: &Path, instance: &str) -> Result<()> {
    let path = touch_id_secret_path(root, instance);
    match fs::remove_file(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        result => result?,
    }
    // 顺手清理旧版本曾写入的钥匙串条目（SecItemDelete 不会弹出密码授权窗）。
    let _ = secret_delete(&format!("touchid/{instance}"));
    Ok(())
}
