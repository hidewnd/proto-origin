use anyhow::{bail, Result};
use reqwest::{blocking::Client, redirect::Policy, Certificate};
use std::{ffi::c_void, time::Duration};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{secret_delete, secret_get, secret_set};
#[cfg(target_os = "macos")]
pub(crate) use macos::{
    touch_id_available, touch_id_embed_frame, touch_id_embed_start, touch_id_embed_stop,
    touch_id_error_code, touch_id_secret_delete, touch_id_secret_get, touch_id_secret_set,
    touch_id_verify,
};
#[cfg(not(target_os = "macos"))]
pub(crate) fn touch_id_available() -> bool {
    false
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn touch_id_embed_stop() {}
#[cfg(all(not(target_os = "macos"), test))]
pub(crate) fn touch_id_secret_set(
    _root: &std::path::Path,
    _instance: &str,
    _key: &[u8; 32],
) -> Result<()> {
    Ok(())
}
#[cfg(all(not(target_os = "macos"), test))]
pub(crate) fn touch_id_secret_get(
    _root: &std::path::Path,
    _instance: &str,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    Ok(None)
}
#[cfg(all(not(target_os = "macos"), test))]
pub(crate) fn touch_id_secret_delete(_root: &std::path::Path, _instance: &str) -> Result<()> {
    Ok(())
}
#[cfg(windows)]
mod windows;
pub use crate::paths::app_root;
#[cfg(windows)]
pub(crate) use windows::hello_credential;
#[cfg(windows)]
pub use windows::{secret_delete, secret_get, secret_set};

extern "C" {
    fn po_battery_percent(charging: *mut bool) -> i32;
    fn po_copy(bytes: *const u8, length: usize) -> bool;
    fn po_screen_locked() -> bool;
    #[cfg(target_os = "macos")]
    fn po_watch_session(
        window: *mut c_void,
        owner: *mut c_void,
        callback: extern "C" fn(*mut c_void),
    );
    fn po_clear_clipboard();
    #[cfg(target_os = "macos")]
    fn po_show_locked_view(window: *mut c_void);
    #[cfg(windows)]
    fn po_show_locked_view();
    #[cfg(windows)]
    fn po_watch_session(
        hwnd: *mut c_void,
        owner: *mut c_void,
        callback: extern "C" fn(*mut c_void),
    ) -> bool;
    fn po_system_prefers_english() -> bool;
}

pub(crate) fn system_prefers_english() -> bool {
    unsafe { po_system_prefers_english() }
}

/// 读取当前系统的易读主机名作为默认终端代号，去掉局域网 `.local` 后缀并截断长度。
pub(crate) fn default_device_label() -> String {
    #[cfg(unix)]
    let raw = {
        let mut buf = [0u8; 256];
        let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) == 0 };
        if ok {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).trim().to_owned()
        } else {
            String::new()
        }
    };
    #[cfg(windows)]
    let raw = std::env::var("COMPUTERNAME")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let cleaned = raw
        .strip_suffix(".local")
        .or_else(|| raw.strip_suffix(".lan"))
        .unwrap_or(&raw)
        .trim();
    if cleaned.is_empty() {
        #[cfg(target_os = "macos")]
        return "Mac".to_owned();
        #[cfg(windows)]
        return "Windows PC".to_owned();
        #[cfg(not(any(target_os = "macos", windows)))]
        return "Desktop".to_owned();
    }
    cleaned.chars().take(64).collect()
}

pub(crate) fn battery_status() -> Result<serde_json::Value> {
    let mut charging = false;
    // 两端原生接口均用 -1 表示没有电池，读取失败单独上报。
    match unsafe { po_battery_percent(&mut charging) } {
        -1 => Ok(serde_json::Value::Null),
        percent @ 0..=100 => Ok(serde_json::json!({ "percent": percent, "charging": charging })),
        _ => bail!("无法读取系统电量"),
    }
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
pub fn watch_lock<F: Fn() + Send + Sync + 'static>(
    window: &tauri::WebviewWindow,
    on_lock: F,
) -> Result<()> {
    extern "C" fn callback<F: Fn()>(owner: *mut c_void) {
        let function = unsafe { &*owner.cast::<F>() };
        function();
    }
    // 通知订阅和单个应用句柄同寿命，系统终止进程时一并释放。
    #[cfg(target_os = "macos")]
    let ns_window = window.ns_window()?;
    #[cfg(windows)]
    let hwnd = window.hwnd()?.0;
    let owner = Box::into_raw(Box::new(on_lock));
    unsafe {
        #[cfg(target_os = "macos")]
        po_watch_session(ns_window, owner.cast(), callback::<F>);
        #[cfg(windows)]
        if !po_watch_session(hwnd, owner.cast(), callback::<F>) {
            drop(Box::from_raw(owner));
            bail!("无法注册 Windows 锁屏通知");
        }
    }
    Ok(())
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

pub fn show_locked_view(_window: &tauri::WebviewWindow) -> Result<()> {
    #[cfg(target_os = "macos")]
    unsafe {
        po_show_locked_view(_window.ns_window()?)
    };
    #[cfg(windows)]
    unsafe {
        po_show_locked_view()
    };
    Ok(())
}
