use crate::{
    ipc, native,
    sync::SyncService,
    vault::{file_import, Restore},
    Engine,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    sync::{
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex, MutexGuard,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, RunEvent, WindowEvent,
};

fn show_main_window(app: &AppHandle) {
    native::clear_popup_return_app();
    if let Some(window) = app.get_webview_window("main") {
        if let Err(error) = window
            .unminimize()
            .and_then(|_| window.show())
            .and_then(|_| window.set_focus())
        {
            eprintln!("ProtoOrigin: could not show main window: {error}");
        }
    }
}

const APPROVAL_SIZE: tauri::LogicalSize<f64> = tauri::LogicalSize::new(660.0, 520.0);

fn approval_size(args: &Value) -> (f64, f64) {
    (
        args["width"].as_f64().unwrap_or(APPROVAL_SIZE.width),
        args["height"].as_f64().unwrap_or(APPROVAL_SIZE.height),
    )
}

fn approval_window_title(english: bool) -> &'static str {
    if english {
        "ProtoOrigin · Approval"
    } else {
        "协议源石 · 授权确认"
    }
}

fn hide_approval_window(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(popup) = handle.get_webview_window("approval") {
            let main = handle.get_webview_window("main");
            if let Err(error) = native::hide_popup_window(&popup, main.as_ref()) {
                eprintln!("ProtoOrigin: could not hide approval window: {error}");
            }
        }
    });
}

fn present_approval_request(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let main = handle.get_webview_window("main");
        if main.as_ref().is_some_and(native::main_window_is_foreground) {
            if let Some(popup) = handle.get_webview_window("approval") {
                if popup.is_visible().unwrap_or(false) {
                    let _ = native::hide_popup_window(&popup, main.as_ref());
                }
            }
            let _ = handle.emit_to("main", "mcp-approval", ());
            return;
        }
        if handle.get_webview_window("approval").is_some() {
            let _ = handle.emit_to("approval", "mcp-approval", ());
            return;
        }
        let runtime = handle.state::<Runtime>();
        let english = guard(&runtime.engine)
            .map(|e| e.prefers_english())
            .unwrap_or(false);
        let builder = tauri::WebviewWindowBuilder::new(
            &handle,
            "approval",
            tauri::WebviewUrl::App("approval.html".into()),
        )
        .title(approval_window_title(english))
        .inner_size(APPROVAL_SIZE.width, APPROVAL_SIZE.height)
        .min_inner_size(
            native::APPROVAL_MIN_SIZE.width,
            native::APPROVAL_MIN_SIZE.height,
        )
        .resizable(true)
        .minimizable(false)
        .maximizable(false)
        .always_on_top(true)
        .visible(false)
        .focused(false)
        .incognito(true);
        #[cfg(windows)]
        let builder = builder
            .skip_taskbar(true)
            .data_directory(runtime.root.join("webview"));
        if let Err(error) = builder.build() {
            eprintln!("ProtoOrigin: could not create approval window: {error}");
            show_main_window(&handle);
            let _ = handle.emit_to("main", "mcp-approval", ());
        }
    });
}

fn tray_menu(app: &AppHandle, english: bool) -> Result<Menu<tauri::Wry>> {
    let open = MenuItem::with_id(
        app,
        "tray-open",
        if english { "Open" } else { "打开主窗口" },
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(
        app,
        "tray-quit",
        if english { "Quit" } else { "退出" },
        true,
        None::<&str>,
    )?;
    let available = app.state::<crate::updates::Updates>().status()?;
    if let Some(version) = available["version"].as_str() {
        let title = if english {
            format!("Version {version} available")
        } else {
            format!("可更新至 {version}")
        };
        let update = MenuItem::with_id(app, "tray-update", title, true, None::<&str>)?;
        return Ok(Menu::with_items(app, &[&open, &update, &quit])?);
    }
    Ok(Menu::with_items(app, &[&open, &quit])?)
}

fn update_tray_language(app: &AppHandle, english: bool) {
    let handle = app.clone();
    // 托盘菜单与提示更新涉及原生 UI 对象，需派发到主线程执行。
    let _ = app.run_on_main_thread(move || {
        if let Some(tray) = handle.tray_by_id("main") {
            if let Ok(menu) = tray_menu(&handle, english) {
                let _ = tray.set_menu(Some(menu));
            }
            let _ = tray.set_tooltip(Some(if english {
                "ProtoOrigin"
            } else {
                "协议源石 · ProtoOrigin"
            }));
        }
    });
}

pub(crate) fn refresh_update_tray(app: &AppHandle) {
    let runtime = app.state::<Runtime>();
    if let Ok(engine) = guard(&runtime.engine) {
        update_tray_language(app, engine.prefers_english());
    };
}

struct Runtime {
    #[cfg(windows)]
    root: std::path::PathBuf,
    engine: Arc<Mutex<Engine>>,
    sync: Arc<SyncService>,
    wake: SyncSender<()>,
    _ipc: ipc::IpcServer,
}
fn guard(engine: &Mutex<Engine>) -> Result<MutexGuard<'_, Engine>> {
    engine
        .lock()
        .map_err(|_| anyhow!("密钥库核心状态异常，请重新启动"))
}

fn lock_session(app: &AppHandle, engine: &Mutex<Engine>) {
    hide_approval_window(app);
    let result = guard(engine).and_then(|mut e| e.lock());
    let _ = app.emit("locked", ());
    if result.is_err() {
        eprintln!("ProtoOrigin: lock persistence failed");
    }
}

fn background_sync(
    app: AppHandle,
    engine: Arc<Mutex<Engine>>,
    sync: Arc<SyncService>,
    signals: Receiver<()>,
) {
    thread::spawn(move || {
        let mut delay = Duration::from_secs(1);
        let mut failures = 0_u32;
        let mut last_trash_cleanup = Instant::now();
        loop {
            if matches!(
                signals.recv_timeout(delay),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ) {
                break;
            }
            // 全库解密扫描按小时执行，解锁和调整保留期会单独立即清理。
            if last_trash_cleanup.elapsed() >= Duration::from_secs(3600) {
                match guard(&engine).and_then(|mut state| state.cleanup_trash()) {
                    Ok(removed) if removed > 0 => {
                        let _ = app.emit("changed", ());
                    }
                    Ok(_) => {}
                    Err(_) => eprintln!("ProtoOrigin: trash cleanup failed"),
                }
                last_trash_cleanup = Instant::now();
            }
            let Ok(status) = sync.command(&engine, "sync_status", &json!({})) else {
                delay = Duration::from_secs(30);
                continue;
            };
            if status["bound"] != true {
                delay = Duration::from_secs(30);
                failures = 0;
                continue;
            }
            if [
                "AUTH_INVALID",
                "DEVICE_REVOKED",
                "CURSOR_INVALID",
                "PROTOCOL_INCOMPATIBLE",
            ]
            .contains(&status["message"].as_str().unwrap_or(""))
            {
                delay = Duration::from_secs(60);
                continue;
            }
            match sync.command(&engine, "sync_now", &json!({})) {
                Ok(result) => {
                    if result["changed"] == true
                        || status["pending"].as_i64().unwrap_or(0) > 0
                        || !status["message"].as_str().unwrap_or("").is_empty()
                    {
                        let _ = app.emit("changed", ());
                    }
                    if let Err(err) = sync.receive_signals(&app, &engine) {
                        // 旧中继没有临时联动接口，既有记录同步仍然可用。
                        if err.to_string() != "NOT_FOUND" {
                            eprintln!("ProtoOrigin: device message failed");
                        }
                    }
                    delay = Duration::from_secs(10);
                    failures = 0;
                }
                Err(_) => {
                    if failures == 0 {
                        let _ = app.emit("sync-error", ());
                    }
                    failures = failures.saturating_add(1);
                    delay = Duration::from_secs((2_u64.pow(failures.min(8))).min(180));
                }
            }
        }
    });
}
fn lock_active(
    engine: &Mutex<Engine>,
    generation: u64,
) -> Result<std::sync::MutexGuard<'_, Engine>> {
    let state = guard(engine)?;
    if !state.is_active_session(generation) {
        bail!("VAULT_LOCKED");
    }
    Ok(state)
}

fn import_active(engine: &Mutex<Engine>, generation: u64, id: &str) -> bool {
    lock_active(engine, generation).is_ok_and(|state| state.approvals.import_active(id))
}

fn dispatch_blocking(app: &AppHandle, action: &str, args: &Value) -> Result<Value> {
    if action == "battery_status" {
        return native::battery_status();
    }
    let runtime = app.state::<Runtime>();
    let generation = {
        let mut state = guard(&runtime.engine)?;
        if state.needs_lock() {
            state.lock()?;
            drop(state);
            hide_approval_window(app);
            let _ = app.emit("locked", ());
            let state = guard(&runtime.engine)?;
            state.generation
        } else {
            state.generation
        }
    };
    // 每个待读取文件和等待中的 WSL 子进程都服从同一解锁会话。
    let active = || lock_active(&runtime.engine, generation).is_ok();
    let result = match action {
        "locked_view_ready" => {
            let locked = guard(&runtime.engine)?.vault.is_none();
            if locked {
                native::show_locked_view(&app.get_webview_window("main").context("主窗口未创建")?)?;
            }
            Value::Null
        }
        "approval_window_show" => {
            let (unlocked, english) = {
                let state = guard(&runtime.engine)?;
                (state.vault.is_some(), state.prefers_english())
            };
            let main = app.get_webview_window("main");
            if let Some(popup) = app.get_webview_window("approval") {
                if !unlocked {
                    native::hide_popup_window(&popup, main.as_ref())?;
                } else {
                    let _ = popup.set_title(approval_window_title(english));
                    let (width, height) = approval_size(args);
                    let reposition = args["reposition"].as_bool().unwrap_or(false);
                    native::present_popup_window(&popup, main.as_ref(), width, height, reposition)?;
                }
            }
            Value::Null
        }
        "approval_window_resize" => {
            if let Some(popup) = app.get_webview_window("approval") {
                let (width, height) = approval_size(args);
                native::resize_popup_window(&popup, width, height)?;
            }
            Value::Null
        }
        "approval_window_hide" => {
            if let Some(popup) = app.get_webview_window("approval") {
                let main = app.get_webview_window("main");
                native::hide_popup_window(&popup, main.as_ref())?;
            }
            Value::Null
        }
        #[cfg(windows)]
        "create_hello" | "restore_hello" | "unlock_hello" => {
            if native::screen_locked() {
                bail!("SCREEN_LOCKED");
            }
            let existing = match action {
                "unlock_hello" => Some(guard(&runtime.engine)?.hello_binding()?),
                "restore_hello" if guard(&runtime.engine)?.restore.is_none() => {
                    bail!("请先选择并验证备份文件")
                }
                _ => None,
            };
            let (credential, binding) = native::hello_credential(app, existing.as_deref())?;
            guard(&runtime.engine)?.finish_hello(
                action,
                generation,
                native::screen_locked(),
                &credential,
                binding,
            )?
        }
        #[cfg(windows)]
        "unlock_startup_hello" => Engine::unlock_startup_hello(
            &runtime.engine,
            // 对一次性随机值执行 Hello 私钥解封，成功才使用本机已有的自动解锁设置。
            || native::hello_credential(app, None).map(drop),
            native::screen_locked,
        )?,
        "auto_unlock" => Engine::configure_startup(&runtime.engine, args)?,
        #[cfg(target_os = "macos")]
        "touch_id_config" => {
            let english = guard(&runtime.engine)?.prefers_english();
            let reason = if english {
                "Verify Touch ID to enable fingerprint unlock for ProtoOrigin"
            } else {
                "验证触控 ID 以启用协议源石指纹解锁"
            };
            Engine::configure_touch_id(&runtime.engine, args, || native::touch_id_verify(reason))?
        }
        #[cfg(target_os = "macos")]
        "unlock_touch_id" => {
            let english = guard(&runtime.engine)?.prefers_english();
            let reason = if english {
                "Unlock your ProtoOrigin vault with Touch ID"
            } else {
                "使用触控 ID 解锁协议库"
            };
            Engine::unlock_touch_id(
                &runtime.engine,
                || native::touch_id_verify(reason),
                native::screen_locked,
            )?
        }
        #[cfg(target_os = "macos")]
        "touch_id_embed_start" => {
            let x = args["x"].as_f64().context("缺少坐标 x")?;
            let y = args["y"].as_f64().context("缺少坐标 y")?;
            let width = args["width"].as_f64().context("缺少宽度")?;
            let height = args["height"].as_f64().context("缺少高度")?;
            let viewport_height = args["viewportHeight"].as_f64().unwrap_or(0.0);
            let dark = args["dark"].as_bool().unwrap_or(false);
            let (instance, generation) =
                Engine::begin_touch_id_unlock(&runtime.engine, native::screen_locked)?;
            let english = guard(&runtime.engine)?.prefers_english();
            let reason = if english {
                "Unlock your ProtoOrigin vault with Touch ID"
            } else {
                "使用触控 ID 解锁协议库"
            };
            let window = app.get_webview_window("main").context("主窗口未创建")?;
            let handle = app.clone();
            let started = native::touch_id_embed_start(
                &window,
                x,
                y,
                width,
                height,
                viewport_height,
                dark,
                reason,
                move |code| {
                    if code == 0 {
                        let finish_handle = handle.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let rt = finish_handle.state::<Runtime>();
                            match Engine::finish_touch_id_unlock(
                                &rt.engine,
                                &instance,
                                generation,
                                native::screen_locked,
                            ) {
                                Ok(_) => {
                                    let _ = rt.wake.try_send(());
                                    let _ = finish_handle.emit("touch-id-unlocked", ());
                                }
                                Err(err) => {
                                    let msg = err.to_string();
                                    if !matches!(
                                        msg.as_str(),
                                        "TOUCH_ID_SESSION_CHANGED" | "TOUCH_ID_DISABLED"
                                    ) {
                                        let _ = finish_handle.emit("touch-id-error", msg);
                                    }
                                }
                            }
                        });
                    } else if !matches!(code, -2 | -3 | -4 | -9) {
                        let _ = handle.emit("touch-id-error", native::touch_id_error_code(code));
                    }
                },
            )?;
            json!({ "active": started })
        }
        #[cfg(target_os = "macos")]
        "touch_id_embed_frame" => {
            let x = args["x"].as_f64().context("缺少坐标 x")?;
            let y = args["y"].as_f64().context("缺少坐标 y")?;
            let width = args["width"].as_f64().context("缺少宽度")?;
            let height = args["height"].as_f64().context("缺少高度")?;
            let viewport_height = args["viewportHeight"].as_f64().unwrap_or(0.0);
            let dark = args["dark"].as_bool().unwrap_or(false);
            let window = app.get_webview_window("main").context("主窗口未创建")?;
            native::touch_id_embed_frame(&window, x, y, width, height, viewport_height, dark)?;
            Value::Null
        }
        #[cfg(target_os = "macos")]
        "touch_id_embed_stop" => {
            native::touch_id_embed_stop();
            Value::Null
        }
        "network_online" => {
            let _ = runtime.wake.try_send(());
            Value::Null
        }
        "mcp_client_pick" | "mcp_client_add" => {
            use crate::grants::clients::{Identity, Trust};
            guard(&runtime.engine)?
                .vault
                .as_ref()
                .context("VAULT_LOCKED")?;
            let expected = if action == "mcp_client_add" {
                Some(serde_json::from_value::<Identity>(
                    args["identity"].clone(),
                )?)
            } else {
                None
            };
            let path = if let Some(entry) = &expected {
                std::path::PathBuf::from(&entry.path)
            } else {
                let dialog =
                    rfd::FileDialog::new().set_title("选择启动 MCP 的程序 / Select the MCP host");
                #[cfg(windows)]
                let dialog = dialog.add_filter("Application", &["exe"]);
                let Some(path) = dialog.pick_file() else {
                    return Ok(Value::Null);
                };
                path
            };
            // 原生选择器和签名验证不占用核心锁。确认时重新验签，前端只能提交预览值供比对。
            let identity = native::mcp_identity(None, &path).context("UNVERIFIED_CLIENT")?;
            let mut state = guard(&runtime.engine)?;
            if state.generation != generation || state.needs_lock() {
                bail!("VAULT_LOCKED");
            }
            let v = state.vault.as_ref().context("VAULT_LOCKED")?;
            if let Some(expected) = expected {
                if identity != expected {
                    bail!("CLIENT_CHANGED");
                }
                Trust::load(v)?.add(v, identity)?;
                state.record_operation("mcp_client_add");
                state.activity();
                Value::Null
            } else {
                identity.check_candidate()?;
                json!(identity)
            }
        }
        "mcp_remote_issue" => runtime.sync.remote_issue(&runtime.engine, args)?,
        "sync_status" | "sync_bind" | "sync_now" | "sync_unbind" | "relay_probe" | "devices"
        | "device_revoke" | "pair_start" | "pair_status" | "pair_poll" | "pair_requests"
        | "pair_decide" | "pair_claim" | "pair_cancel" | "conflicts" | "conflict_field"
        | "resolve" => runtime.sync.command(&runtime.engine, action, args)?,
        "recovery_export" => {
            let path = rfd::FileDialog::new()
                .set_title("保存恢复密钥凭证 / Save recovery key credential")
                .add_filter("ProtoOrigin recovery key", &["pokey"])
                .set_file_name("ProtoOrigin-recovery.pokey")
                .save_file();
            let Some(path) = path else {
                return Ok(Value::Null);
            };
            let state = guard(&runtime.engine)?;
            if state.generation != generation || native::screen_locked() {
                bail!("会话已更改，请重新导出恢复密钥凭证");
            }
            state.export_recovery(&path)?;
            json!({"path":path})
        }
        "backup_export" => {
            {
                guard(&runtime.engine)?
                    .vault
                    .as_ref()
                    .context("请先解锁密钥库")?;
            }
            let path = rfd::FileDialog::new()
                .set_title("导出加密备份 / Export encrypted backup")
                .add_filter("ProtoOrigin", &["pobackup"])
                .set_file_name("ProtoOrigin.pobackup")
                .save_file();
            let Some(path) = path else {
                return Ok(Value::Null);
            };
            let state = guard(&runtime.engine)?;
            if state.generation != generation {
                bail!("当前库已锁定或切换，请重新导出");
            }
            let at = state
                .vault
                .as_ref()
                .context("请先解锁密钥库")?
                .backup(&path)?;
            state.record_operation("backup_export");
            json!({"path":path,"exported_at":at})
        }
        "mcp_decide" => {
            let scan = {
                let mut state = guard(&runtime.engine)?;
                let Engine {
                    vault, approvals, ..
                } = &mut *state;
                approvals.begin_decision(
                    vault.as_ref().context("VAULT_LOCKED")?,
                    args,
                    "desktop",
                    crate::vault::now(),
                )?
            };
            // WSL 启动和文件读取不能阻塞用户锁库。只在原会话仍有效时接纳本地核对结果。
            let checked = scan
                .map(|scan| scan.read(&|id| import_active(&runtime.engine, generation, id)))
                .transpose()?;
            let mut state = lock_active(&runtime.engine, generation)?;
            let Engine {
                vault, approvals, ..
            } = &mut *state;
            if let Some(checked) = checked {
                approvals.finish_scan(
                    vault.as_ref().context("VAULT_LOCKED")?,
                    checked,
                    crate::vault::now(),
                )?;
            }
            approvals.snapshot()
        }
        "file_import_pick_root" => {
            let title = if lock_active(&runtime.engine, generation)?.prefers_english() {
                "Choose an allowed MCP import folder"
            } else {
                "选择允许 MCP 申请导入的目录"
            };
            let Some(path) = rfd::FileDialog::new().set_title(title).pick_folder() else {
                return Ok(Value::Null);
            };
            lock_active(&runtime.engine, generation)?.activity();
            let root = path
                .to_str()
                .filter(|s| file_import::valid_path(s))
                .context("IMPORT_ROOT")?;
            json!(root)
        }
        "file_import_preview" => {
            let title = {
                let state = guard(&runtime.engine)?;
                state.vault.as_ref().context("VAULT_LOCKED")?;
                if state.prefers_english() {
                    "Choose local credential files"
                } else {
                    "选择本地凭据文件"
                }
            };
            let Some(paths) = rfd::FileDialog::new().set_title(title).pick_files() else {
                return Ok(Value::Null);
            };
            let (files, inspection) = file_import::inspect_picked(paths, &active)?;
            let mut state = lock_active(&runtime.engine, generation)?;
            state.activity();
            state
                .vault
                .as_mut()
                .context("VAULT_LOCKED")?
                .preview_files(files, inspection)?
        }
        "file_import" => {
            let batch = guard(&runtime.engine)?
                .vault
                .as_mut()
                .context("VAULT_LOCKED")?
                .take_file_import(args)?;
            let count = batch.selection.indices.len();
            let bodies = batch.read_selected(&active)?;
            let mut state = lock_active(&runtime.engine, generation)?;
            batch.commit(
                state.vault.as_mut().context("VAULT_LOCKED")?,
                bodies,
                crate::vault::now(),
            )?;
            state.record_operation("file_import");
            json!({"count": count})
        }
        "browser_import_preview" => {
            let browser = match args["browser"].as_str() {
                Some(name @ ("Edge" | "Chrome" | "Firefox")) => name,
                _ => bail!("不支持的浏览器"),
            };
            let title = {
                let state = guard(&runtime.engine)?;
                state.vault.as_ref().context("请先解锁密钥库")?;
                if state.prefers_english() {
                    format!("Choose a password CSV exported from {browser}")
                } else {
                    format!("选择从 {browser} 导出的密码 CSV 文件")
                }
            };
            // 只接受用户在系统对话框选中的文件，等待选取、读取和解析时不持有库锁。
            let Some(path) = rfd::FileDialog::new()
                .set_title(title)
                .add_filter("CSV", &["csv"])
                .pick_file()
            else {
                return Ok(Value::Null);
            };
            let import = crate::vault::BrowserImport::read(&path)?;
            let mut state = guard(&runtime.engine)?;
            if state.generation != generation || state.needs_lock() {
                bail!("当前库已锁定或切换，请重新选择文件");
            }
            state.activity();
            state
                .vault
                .as_mut()
                .context("请先解锁密钥库")?
                .preview_browser_import(import)?
        }
        "backup_preview" => {
            let recovery_file = if args["recovery_file"] == true {
                let Some(path) = rfd::FileDialog::new()
                    .set_title("选择恢复密钥凭证 / Choose recovery key credential")
                    .add_filter("ProtoOrigin recovery key", &["pokey"])
                    .pick_file()
                else {
                    return Ok(Value::Null);
                };
                Some(path)
            } else {
                None
            };
            let path = rfd::FileDialog::new()
                .set_title("选择加密备份 / Choose backup")
                .add_filter("ProtoOrigin", &["pobackup", "json"])
                .pick_file();
            let Some(path) = path else {
                return Ok(Value::Null);
            };
            let restore = match recovery_file {
                Some(credential) => Restore::preview_recovery_file(&path, &credential)?,
                None => Restore::preview(
                    &path,
                    args["credential"].as_str().context("缺少备份凭据")?,
                    args["recovery"].as_bool().context("缺少恢复方式")?,
                )?,
            };
            let summary = restore.summary();
            let mut state = guard(&runtime.engine)?;
            if state.generation != generation || native::screen_locked() {
                bail!("会话已锁定，请重新选择备份");
            }
            state.restore = Some(restore);
            state.activity();
            summary
        }
        _ => guard(&runtime.engine)?.command(action, args)?,
    };
    if action == "lock" {
        native::touch_id_embed_stop();
        hide_approval_window(app);
        let _ = app.emit("locked", ());
    }
    if action == "unlock" {
        native::touch_id_embed_stop();
    }
    if action == "sync_unbind" {
        let _ = app.emit("changed", ());
    }
    if matches!(action, "mcp_decide" | "mcp_withdraw")
        || (action == "mcp_policy_save"
            && (args.get("on_demand").is_some() || args.get("forward").is_some()))
    {
        let _ = app.emit("mcp-approval-updated", ());
    }
    if action == "preferences" {
        let _ = app.emit("preferences-changed", ());
    }
    let wake_sync = match action {
        "save" | "category_save" => result["changed"] == true,
        "file_import"
        | "browser_import"
        | "trash"
        | "trash_delete"
        | "trash_empty"
        | "category_delete"
        | "resolve"
        | "unlock"
        | "unlock_startup_hello"
        | "unlock_hello"
        | "unlock_touch_id"
        | "restore_hello"
        | "sync_bind"
        | "pair_claim" => true,
        _ => false,
    };
    if wake_sync {
        let _ = runtime.wake.try_send(());
    }
    if action == "preferences" && args.get("language").is_some() {
        let english = guard(&runtime.engine)?.prefers_english();
        update_tray_language(app, english);
    }
    Ok(result)
}

#[tauri::command]
async fn dispatch(
    app: AppHandle,
    window: tauri::WebviewWindow,
    action: String,
    args: Value,
) -> std::result::Result<Value, String> {
    if (action.starts_with("file_import")
        || matches!(
            action.as_str(),
            "save"
                | "mcp_policy_get"
                | "mcp_policy_save"
                | "mcp_sync_review_list"
                | "mcp_sync_review_decide"
        ))
        && window.label() != "main"
    {
        return Err("INACCESSIBLE".into());
    }
    if action.starts_with("update_") {
        return crate::updates::dispatch(&app, &action, &args)
            .await
            .map_err(|e| format!("{e:#}"));
    }
    if matches!(
        action.as_str(),
        "copy"
            | "copy_login"
            | "copy_token"
            | "mcp_copy_token"
            | "copy_mcp_config"
            | "locked_view_ready"
            | "approval_window_show"
            | "approval_window_resize"
            | "approval_window_hide"
            | "touch_id_embed_start"
            | "touch_id_embed_frame"
            | "touch_id_embed_stop"
    ) {
        // 剪贴板访问在主线程内完成，锁屏不必等待持锁线程同步切回主线程。
        let (send, recv) = tauri::async_runtime::channel(1);
        let handle = app.clone();
        app.run_on_main_thread(move || {
            let _ = send
                .try_send(dispatch_blocking(&handle, &action, &args).map_err(|e| e.to_string()));
        })
        .map_err(|e| e.to_string())?;
        let mut recv = recv;
        return recv
            .recv()
            .await
            .ok_or_else(|| "系统剪贴板不可用".to_string())?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        dispatch_blocking(&app, &action, &args).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "桌面操作未能完成".to_string())?
}

pub fn run() {
    let context = tauri::generate_context!();
    #[cfg(windows)]
    let context = {
        let mut context = context;
        match native::app_root().and_then(|root| crate::paths::portable::prepare(&root)) {
            Ok(()) => {}
            Err(error) => {
                rfd::MessageDialog::new()
                    .set_title("ProtoOrigin 无法打开数据目录")
                    .set_description(format!("{error:#}"))
                    .set_level(rfd::MessageLevel::Error)
                    .show();
                return;
            }
        }
        for window in &mut context.config_mut().app.windows {
            // 配置中的 data_directory 只接受相对 AppLocalData 的路径，改由 builder 传绝对路径。
            window.create = false;
        }
        context
    };
    let app = tauri::Builder::default()
        .plugin(
            tauri_plugin_updater::Builder::new()
                .pubkey(crate::updates::PUBLIC_KEY)
                .build(),
        )
        .manage(crate::updates::Updates::default())
        .setup(|app| {
            let root = native::app_root()?;
            #[cfg(windows)]
            for config in &app.config().app.windows {
                let window = tauri::WebviewWindowBuilder::from_config(app, config)?
                    .prevent_overflow()
                    .data_directory(root.join("webview"))
                    .build()?;
                if let (Some(width), Some(height), Some(monitor)) = (
                    config.min_width,
                    config.min_height,
                    window.current_monitor()?,
                ) {
                    native::fit_window(&window, &monitor, tauri::LogicalSize::new(width, height))?;
                }
            }
            let engine = Engine::new(root.clone())?;
            let english = engine.prefers_english();
            let menu = tray_menu(app.handle(), english)?;
            let tray = TrayIconBuilder::with_id("main")
                .tooltip(if english {
                    "ProtoOrigin"
                } else {
                    "协议源石 · ProtoOrigin"
                })
                .menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "tray-update" => {
                        show_main_window(app);
                        let _ = app.emit("show-update", ());
                    }
                    "tray-open" => show_main_window(app),
                    "tray-quit" => app.exit(0),
                    _ => {}
                });
            #[cfg(target_os = "macos")]
            let tray = tray.icon_templated(tauri::include_image!("../ui/icons/crystal.png"));
            #[cfg(windows)]
            let tray = {
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
                tray.icon(app.default_window_icon().context("缺少应用图标")?.clone())
                    .show_menu_on_left_click(false)
                    .on_tray_icon_event(|tray, event| {
                        if matches!(
                            event,
                            TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            }
                        ) {
                            show_main_window(tray.app_handle());
                        }
                    })
            };
            tray.build(app)?;
            let engine = Arc::new(Mutex::new(engine));
            let core = engine.clone();
            let events = app.handle().clone();
            let sync = Arc::new(SyncService::new());
            let approvals_sync = sync.clone();
            let bridge = std::env::current_exe()?
                .with_file_name(format!("protoorigin-mcp{}", std::env::consts::EXE_SUFFIX))
                .canonicalize()
                .ok();
            let (wake, signals) = mpsc::sync_channel(1);
            let ipc_wake = wake.clone();
            let ipc =
                ipc::serve_with_peer(ipc::socket_path(&root)?, move |peer, token, tool, args| {
                    use crate::grants::demand::Source;
                    let identity = bridge
                        .as_deref()
                        .and_then(|path| native::mcp_identity(Some(peer), path));
                    // 两阶段调度：短时持锁完成鉴权与解密，远程 SSH/HTTP 转发在锁外执行避免阻塞桌面界面。
                    let (plan, instance, generation, phone) = {
                        let mut state = guard(&core)?;
                        let was_open = state.vault.is_some();
                        // 信任匹配与权限消费在同一把锁下完成，避免移除后旧身份继续申请。
                        let source = if let (Some(v), Some(identity)) = (&state.vault, identity) {
                            let source = crate::grants::clients::Trust::load(v)?
                                .resolve(&identity, peer.pid);
                            state
                                .approvals
                                .observed
                                .insert(identity.path.clone(), identity);
                            source
                        } else {
                            Source::Unknown(peer.pid)
                        };
                        let prepared = state.prepare_client_access(source, token, tool, args);
                        if was_open && state.vault.is_none() {
                            hide_approval_window(&events);
                            let _ = events.emit("locked", ());
                        }
                        let plan = prepared?;
                        if matches!(plan, crate::grants::AccessPlan::Changed(_)) {
                            state.record_operation(tool);
                        }
                        let vault = state.vault.as_ref().context("VAULT_LOCKED")?;
                        let mut phone = None;
                        if let crate::grants::AccessPlan::Ready(value) = &plan {
                            if value.get("sync_seconds").is_some() {
                                let policy = crate::grants::load_policy(vault)?.on_demand;
                                if let Some(peer) = policy.approval_phone() {
                                    let id =
                                        value["approval_id"].as_str().context("INVALID_REQUEST")?;
                                    if let Some(view) = state.approvals.view(id) {
                                        phone = Some((peer.clone(), view));
                                    }
                                }
                            }
                        }
                        (plan, vault.instance.clone(), state.generation, phone)
                    };
                    if let Some((peer, view)) = phone {
                        let (sync, engine, app) =
                            (approvals_sync.clone(), core.clone(), events.clone());
                        thread::spawn(move || {
                            if sync.mobile_approval(&engine, &app, peer, view).is_err() {
                                let _ = app.emit("mcp-phone-unavailable", ());
                            }
                        });
                    }
                    match plan {
                        crate::grants::AccessPlan::Ready(val) => {
                            if val.get("sync_seconds").is_some() {
                                present_approval_request(&events);
                            }
                            Ok(val)
                        }
                        crate::grants::AccessPlan::Changed(val) => {
                            let _ = events.emit("changed", json!({"local": true}));
                            let _ = ipc_wake.try_send(());
                            Ok(val)
                        }
                        crate::grants::AccessPlan::Import(job) => {
                            let bodies = job.read(&|id| import_active(&core, generation, id));
                            let mut state = guard(&core)?;
                            if state.needs_lock() {
                                state.lock()?;
                            }
                            let Engine {
                                approvals, vault, ..
                            } = &mut *state;
                            let vault = vault
                                .as_mut()
                                .filter(|v| v.instance == instance)
                                .context("VAULT_LOCKED")?;
                            let receipt =
                                job.finish(approvals, vault, bodies, crate::vault::now())?;
                            state.record_operation(tool);
                            drop(state);
                            let _ = events.emit("changed", json!({"local":true}));
                            let _ = ipc_wake.try_send(());
                            Ok(receipt)
                        }
                        crate::grants::AccessPlan::Forward {
                            grant_id,
                            tool,
                            target_summary,
                            job,
                        } => {
                            let res = crate::forward::execute(job);
                            let outcome = crate::grants::forward_outcome(&res);
                            if let Ok(state) = guard(&core) {
                                state.record_forward_audit(
                                    &instance,
                                    &grant_id,
                                    tool,
                                    outcome,
                                    &target_summary,
                                );
                            }
                            res
                        }
                    }
                })?;
            background_sync(app.handle().clone(), engine.clone(), sync.clone(), signals);
            let screen = engine.clone();
            let handle = app.handle().clone();
            native::watch_lock(
                &app.get_webview_window("main").context("主窗口未创建")?,
                move || lock_session(&handle, &screen),
            )?;
            #[cfg(target_os = "macos")]
            {
                let handle = app.handle().clone();
                native::watch_session_active(move || {
                    let _ = handle.emit("session-active", ());
                });
            }
            let idle = engine.clone();
            let handle = app.handle().clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_millis(700));
                let Ok(mut state) = guard(&idle) else { break };
                if state.needs_lock() {
                    let result = state.lock();
                    drop(state);
                    hide_approval_window(&handle);
                    let _ = handle.emit("locked", ());
                    if result.is_err() {
                        eprintln!("ProtoOrigin: idle lock persistence failed");
                    }
                }
            });
            app.manage(Runtime {
                #[cfg(windows)]
                root,
                engine,
                sync,
                wake,
                _ipc: ipc,
            });
            crate::updates::start(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    // 保留绑定在主窗口上的锁屏监听和 WebView，恢复时继续使用同一个会话。
                    api.prevent_close();
                    if let Err(error) = window.hide() {
                        eprintln!("ProtoOrigin: could not hide main window: {error}");
                    }
                }
            } else if window.label() == "approval" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window
                        .app_handle()
                        .emit_to("approval", "approval-window-dismiss", ());
                    hide_approval_window(window.app_handle());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![dispatch])
        .build(context);
    match app {
        Ok(app) => app.run(|_app, event| match event {
            #[cfg(target_os = "macos")]
            RunEvent::Reopen {
                has_visible_windows: false,
                ..
            } => show_main_window(_app),
            RunEvent::Exit => native::clear_clipboard(),
            _ => {}
        }),
        Err(error) => {
            eprintln!("ProtoOrigin: desktop initialization failed: {error}");
        }
    }
}
