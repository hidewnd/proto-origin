use crate::{ipc, native, sync::SyncService, vault::Restore, Engine};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    sync::{
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex, MutexGuard,
    },
    thread,
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

struct Runtime {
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
        loop {
            if matches!(
                signals.recv_timeout(delay),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ) {
                break;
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
fn dispatch_blocking(app: &AppHandle, action: &str, args: &Value) -> Result<Value> {
    let runtime = app.state::<Runtime>();
    let generation = {
        let mut state = guard(&runtime.engine)?;
        if state.needs_lock() {
            state.lock()?;
            let _ = app.emit("locked", ());
        }
        state.generation
    };
    let result = match action {
        "locked_view_ready" => {
            let locked = guard(&runtime.engine)?.vault.is_none();
            if locked {
                native::show_locked_view();
            }
            Value::Null
        }
        "auto_unlock" => Engine::configure_startup(&runtime.engine, args)?,
        "network_online" => {
            let _ = runtime.wake.try_send(());
            Value::Null
        }
        "sync_status" | "sync_bind" | "sync_now" | "sync_unbind" | "devices" | "device_revoke"
        | "pair_start" | "pair_status" | "pair_requests" | "pair_decide" | "pair_claim"
        | "pair_cancel" | "conflicts" | "conflict_field" | "resolve" => {
            runtime.sync.command(&runtime.engine, action, args)?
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
            json!({"path":path,"exported_at":at})
        }
        "backup_preview" => {
            let path = rfd::FileDialog::new()
                .set_title("选择加密备份 / Choose backup")
                .add_filter("ProtoOrigin", &["pobackup", "json"])
                .pick_file();
            let Some(path) = path else {
                return Ok(Value::Null);
            };
            let restore = Restore::preview(
                &path,
                args["credential"].as_str().context("缺少备份凭据")?,
                args["recovery"].as_bool().context("缺少恢复方式")?,
            )?;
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
        let _ = app.emit("locked", ());
    }
    if matches!(
        action,
        "save"
            | "trash"
            | "category_save"
            | "category_delete"
            | "resolve"
            | "unlock"
            | "sync_bind"
            | "pair_claim"
    ) {
        let _ = runtime.wake.try_send(());
    }
    Ok(result)
}

#[tauri::command]
async fn dispatch(
    app: AppHandle,
    action: String,
    args: Value,
) -> std::result::Result<Value, String> {
    if matches!(action.as_str(), "copy" | "copy_token") {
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
    let app = tauri::Builder::default()
        .setup(|app| {
            let root = native::app_root()?;
            let engine = Arc::new(Mutex::new(Engine::new(root.clone())?));
            let core = engine.clone();
            let events = app.handle().clone();
            let ipc = ipc::serve(ipc::socket_path(&root)?, move |token, tool, args| {
                let mut state = guard(&core)?;
                let was_open = state.vault.is_some();
                let result = state.access(token, tool, args);
                if was_open && state.vault.is_none() {
                    let _ = events.emit("locked", ());
                }
                result
            })?;
            let sync = Arc::new(SyncService::new());
            let (wake, signals) = mpsc::sync_channel(1);
            background_sync(app.handle().clone(), engine.clone(), sync.clone(), signals);
            let screen = engine.clone();
            let handle = app.handle().clone();
            native::watch_lock(move || lock_session(&handle, &screen));
            let idle = engine.clone();
            let handle = app.handle().clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_millis(700));
                let Ok(mut state) = guard(&idle) else { break };
                if state.needs_lock() {
                    let result = state.lock();
                    drop(state);
                    let _ = handle.emit("locked", ());
                    if result.is_err() {
                        eprintln!("ProtoOrigin: idle lock persistence failed");
                    }
                }
            });
            app.manage(Runtime {
                engine,
                sync,
                wake,
                _ipc: ipc,
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, WindowEvent::Destroyed) && window.label() == "main" {
                native::clear_clipboard();
                window.app_handle().exit(0);
            }
        })
        .invoke_handler(tauri::generate_handler![dispatch])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|_, _| {}),
        Err(_) => {
            eprintln!("ProtoOrigin: desktop initialization failed");
        }
    }
}
