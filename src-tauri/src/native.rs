use anyhow::{bail, Context, Result};
use reqwest::{blocking::Client, redirect::Policy, Certificate};
use sha2::{Digest, Sha256};
use std::{
    ffi::{c_void, CString},
    path::PathBuf,
    time::Duration,
};
use zeroize::Zeroize;

extern "C" {
    fn po_key_get(
        service: *const i8,
        account: *const i8,
        bytes: *mut *mut c_void,
        length: *mut usize,
    ) -> i32;
    fn po_key_set(service: *const i8, account: *const i8, bytes: *const u8, length: usize) -> i32;
    fn po_key_delete(service: *const i8, account: *const i8) -> i32;
    fn po_copy(bytes: *const u8, length: usize) -> bool;
    fn po_screen_locked() -> bool;
    fn po_watch_session(owner: *mut c_void, callback: extern "C" fn(*mut c_void));
    fn po_clear_clipboard();
    fn po_show_locked_view();
}

pub fn app_root() -> Result<PathBuf> {
    if let Some(root) = std::env::var_os("PROTOORIGIN_HOME") {
        return Ok(PathBuf::from(root));
    }
    Ok(
        PathBuf::from(std::env::var_os("HOME").context("无法确定当前用户目录")?)
            .join("Library/Application Support/com.protoorigin.desktop"),
    )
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
pub fn copy(value: &str) -> Result<()> {
    if !unsafe { po_copy(value.as_ptr(), value.len()) } {
        bail!("写入系统剪贴板失败");
    }
    Ok(())
}
pub fn screen_locked() -> bool {
    unsafe { po_screen_locked() }
}
pub fn clear_clipboard() {
    unsafe { po_clear_clipboard() }
}
pub fn watch_lock<F: Fn() + Send + Sync + 'static>(on_lock: F) {
    extern "C" fn callback<F: Fn()>(owner: *mut c_void) {
        let function = unsafe { &*owner.cast::<F>() };
        function();
    }
    // 通知订阅和单个应用句柄同寿命，系统终止进程时一并释放。
    let owner = Box::into_raw(Box::new(on_lock));
    unsafe {
        po_watch_session(owner.cast(), callback::<F>);
    }
}
pub fn relay_client(origin: &str) -> Result<Client> {
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(18));
    if reqwest::Url::parse(origin)?.host_str() == Some("192.168.3.61") {
        let ca = Certificate::from_pem(include_bytes!("../certs/development-ca.pem"))?;
        builder = builder.add_root_certificate(ca);
    }
    if let Some(path) = std::env::var_os("PROTOORIGIN_CA_FILE") {
        builder = builder.add_root_certificate(Certificate::from_pem(&std::fs::read(path)?)?);
    }
    Ok(builder.build()?)
}

pub fn show_locked_view() {
    unsafe { po_show_locked_view() }
}
