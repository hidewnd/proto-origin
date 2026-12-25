use anyhow::{bail, Result};
use reqwest::{blocking::Client, redirect::Policy, Certificate};
use std::{ffi::c_void, time::Duration};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{secret_delete, secret_get, secret_set};
#[cfg(target_os = "macos")]
pub(crate) use macos::{
    clear_popup_return_app, hide_popup_window, main_window_is_foreground, present_popup_window,
    resize_popup_window, touch_id_available, touch_id_embed_frame, touch_id_embed_start,
    touch_id_embed_stop, touch_id_error_code, touch_id_secret_delete, touch_id_secret_get,
    touch_id_secret_set, touch_id_verify,
};
#[cfg(not(target_os = "macos"))]
pub(crate) fn main_window_is_foreground(main: &tauri::WebviewWindow) -> bool {
    main.is_visible().unwrap_or(false)
        && !main.is_minimized().unwrap_or(false)
        && main.is_focused().unwrap_or(false)
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn clear_popup_return_app() {}
#[cfg(not(target_os = "macos"))]
fn clamp_popup_logical_size(
    popup: &tauri::WebviewWindow,
    width: f64,
    height: f64,
) -> (f64, f64, Option<tauri::Monitor>) {
    let monitor = popup
        .cursor_position()
        .ok()
        .and_then(|pos| popup.monitor_from_point(pos.x, pos.y).ok().flatten())
        .or_else(|| popup.current_monitor().ok().flatten());
    if let Some(m) = monitor.as_ref() {
        let scale = m.scale_factor();
        let size = m.size().to_logical::<f64>(scale);
        let max_w = (size.width - 48.0).max(460.0);
        let max_h = (size.height - 80.0).max(320.0);
        (width.clamp(460.0, max_w), height.clamp(260.0, max_h), monitor)
    } else {
        (width.max(460.0), height.max(260.0), None)
    }
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn present_popup_window(
    popup: &tauri::WebviewWindow,
    _main: Option<&tauri::WebviewWindow>,
    width: f64,
    height: f64,
    reposition: bool,
) -> Result<()> {
    let (w, h, monitor) = clamp_popup_logical_size(popup, width, height);
    let was_visible = popup.is_visible().unwrap_or(false);
    popup.set_size(tauri::LogicalSize::new(w, h))?;
    if reposition || !was_visible {
        if let Some(m) = monitor {
            let scale = m.scale_factor();
            let origin = m.position().to_logical::<f64>(scale);
            let size = m.size().to_logical::<f64>(scale);
            let x = origin.x + (size.width - w) * 0.5;
            let y = origin.y + (size.height - h) * 0.44;
            let _ = popup.set_position(tauri::LogicalPosition::new(x, y));
        } else {
            let _ = popup.center();
        }
    }
    popup.set_always_on_top(true)?;
    popup.unminimize()?;
    popup.show()?;
    popup.set_focus()?;
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn resize_popup_window(
    popup: &tauri::WebviewWindow,
    width: f64,
    height: f64,
) -> Result<()> {
    if !popup.is_visible().unwrap_or(false) {
        return Ok(());
    }
    let (w, h, _) = clamp_popup_logical_size(popup, width, height);
    popup.set_size(tauri::LogicalSize::new(w, h))?;
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn hide_popup_window(
    popup: &tauri::WebviewWindow,
    _main: Option<&tauri::WebviewWindow>,
) -> Result<()> {
    popup.hide()?;
    Ok(())
}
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
    #[cfg(target_os = "macos")]
    fn po_watch_session_active(owner: *mut c_void, callback: extern "C" fn(*mut c_void));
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
#[cfg(target_os = "macos")]
pub fn watch_session_active<F: Fn() + Send + Sync + 'static>(on_active: F) {
    extern "C" fn callback<F: Fn()>(owner: *mut c_void) {
        let function = unsafe { &*owner.cast::<F>() };
        function();
    }
    // 通知订阅与整个应用进程同寿命，进程退出时随系统回收。
    let owner = Box::into_raw(Box::new(on_active));
    unsafe {
        po_watch_session_active(owner.cast(), callback::<F>);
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

#[cfg(windows)]
pub(crate) fn system_ssh_path() -> Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n == 0 || n >= buffer.len() {
        bail!("FORWARD_FAILED");
    }
    Ok(
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n]))
            .join("OpenSSH")
            .join("ssh.exe"),
    )
}

// 只信任系统报告的 IPC 对端、实际可执行文件与这次启动的 SSH 父进程。
pub(crate) fn askpass_child(peer: u32, ssh: u32, helper: &std::path::Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        extern "C" {
            fn po_askpass_child(peer: u32, ssh: u32, path: *const libc::c_char) -> bool;
        }
        std::ffi::CString::new(helper.as_os_str().as_bytes())
            .is_ok_and(|path| unsafe { po_askpass_child(peer, ssh, path.as_ptr()) })
    }
    #[cfg(windows)]
    {
        extern "C" {
            fn po_askpass_child(peer: u32, ssh: u32, path: *const u16) -> bool;
        }
        crate::paths::wide(helper)
            .is_ok_and(|path| unsafe { po_askpass_child(peer, ssh, path.as_ptr()) })
    }
}

// peer 为 None 仅用于设置页静态检查。IPC 不能通过缺少 PID 来退回文件检查。
pub(crate) fn mcp_identity(
    peer: Option<crate::ipc::LocalPeer>,
    path: &std::path::Path,
) -> Option<crate::grants::clients::Identity> {
    use crate::grants::clients::Identity;
    if peer.is_some_and(|p| p.pid == 0) {
        return None;
    }
    let pid = peer.map_or(0, |p| p.pid);
    #[cfg(target_os = "macos")]
    let (exe, identifier, signer) = {
        use std::ffi::{CStr, CString};
        extern "C" {
            fn po_mcp_identity(
                pid: u32,
                path: *const libc::c_char,
                exe: *mut libc::c_char,
                identifier: *mut libc::c_char,
                team: *mut libc::c_char,
            ) -> bool;
        }
        let path = CString::new(path.to_str()?).ok()?;
        let (mut exe, mut identifier, mut team) = ([0; 4096], [0; 1024], [0; 256]);
        unsafe {
            if !po_mcp_identity(
                pid,
                path.as_ptr(),
                exe.as_mut_ptr(),
                identifier.as_mut_ptr(),
                team.as_mut_ptr(),
            ) {
                return None;
            }
            (
                CStr::from_ptr(exe.as_ptr()).to_str().ok()?.to_owned(),
                CStr::from_ptr(identifier.as_ptr())
                    .to_str()
                    .ok()?
                    .to_owned(),
                CStr::from_ptr(team.as_ptr()).to_str().ok()?.to_owned(),
            )
        }
    };
    #[cfg(windows)]
    let (exe, identifier, signer) = {
        extern "C" {
            fn po_mcp_identity(
                pid: u32,
                owner: u32,
                path: *const u16,
                exe: *mut u16,
                publisher: *mut u16,
                fingerprint: *mut u8,
            ) -> bool;
        }
        let path = crate::paths::wide(path).ok()?;
        let (mut exe, mut publisher, mut fingerprint) = (vec![0; 32768], [0; 256], [0; 32]);
        if !unsafe {
            po_mcp_identity(
                pid,
                peer.map_or(0, |p| p.stdio_owner),
                path.as_ptr(),
                exe.as_mut_ptr(),
                publisher.as_mut_ptr(),
                fingerprint.as_mut_ptr(),
            )
        } {
            return None;
        }
        let string =
            |buf: &[u16]| String::from_utf16(&buf[..buf.iter().position(|c| *c == 0)?]).ok();
        (string(&exe)?, hex::encode(fingerprint), string(&publisher)?)
    };
    let exe = std::path::Path::new(&exe).canonicalize().ok()?;
    if !exe.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if exe.metadata().ok()?.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    let path = exe.to_str()?;
    #[cfg(windows)]
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    Some(Identity {
        path: path.to_owned(),
        identifier,
        signer,
    })
}
