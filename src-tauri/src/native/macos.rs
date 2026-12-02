use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::ffi::{c_void, CString};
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
