use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{sync::Mutex, time::Duration};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

// 公钥随发布构建固定。普通源码构建仍可离线打开密钥库。
pub(crate) const PUBLIC_KEY: &str = match option_env!("PROTOORIGIN_UPDATER_PUBKEY") {
    Some(key) => key.trim_ascii(),
    None => "",
};

#[derive(Default)]
pub(crate) struct Updates {
    pending: Mutex<Option<Update>>,
    // 手动检查、托盘轮询和安装共用一个入口，安装过程中不会换掉已确认的版本。
    operation: tokio::sync::Mutex<()>,
}

impl Updates {
    fn pending(&self) -> Result<std::sync::MutexGuard<'_, Option<Update>>> {
        self.pending
            .lock()
            .map_err(|_| anyhow::anyhow!("更新状态不可用"))
    }

    pub(crate) fn status(&self) -> Result<Value> {
        Ok(self.pending()?.as_ref().map_or(
            Value::Null,
            |u| json!({"version": u.version, "notes": u.body.as_deref().unwrap_or_default()}),
        ))
    }

    async fn check(&self, app: &AppHandle) -> Result<Value> {
        let _operation = self.operation.lock().await;
        ensure!(
            !PUBLIC_KEY.is_empty(),
            "当前构建未配置发布公钥，请使用 GitHub Releases 发布的版本"
        );
        let mut next = app
            .updater_builder()
            .timeout(Duration::from_secs(20))
            .build()?
            .check()
            .await
            .context("无法获取 GitHub Releases 更新清单")?;
        if let Some(update) = &mut next {
            ensure!(
                update.download_url.scheme() == "https",
                "更新包地址必须使用 HTTPS"
            );
            update.timeout = Some(Duration::from_secs(300));
        }
        *self.pending()? = next;
        let info = self.status()?;
        crate::app::refresh_update_tray(app);
        app.emit("update-available", &info)?;
        Ok(info)
    }

    async fn install(&self, app: &AppHandle, version: &str) -> Result<()> {
        let _operation = self.operation.lock().await;
        let update = self
            .pending()?
            .as_ref()
            .filter(|u| u.version == version)
            .cloned()
            .context("可用版本已变化，请重新检查更新")?;
        #[cfg(target_os = "macos")]
        {
            let exe = std::env::current_exe()?;
            let bundle = exe.ancestors().nth(3).context("无法定位应用包")?;
            ensure!(
                bundle.extension().is_some_and(|ext| ext == "app")
                    && exe.ends_with("Contents/MacOS/ProtoOrigin"),
                "请从安装后的 ProtoOrigin.app 更新"
            );
        }
        // download 会在返回前验证完整包的 minisign 签名以及签名中的版本。
        let bytes = update
            .download(|_, _| {}, || {})
            .await
            .context("更新包下载或签名验证失败")?;
        #[cfg(windows)]
        {
            tauri::async_runtime::spawn_blocking(move || crate::update_portable::install(&bytes))
                .await??;
            app.exit(0);
        }
        #[cfg(target_os = "macos")]
        {
            tauri::async_runtime::spawn_blocking(move || update.install(bytes)).await??;
            app.request_restart();
        }
        Ok(())
    }
}

pub(crate) async fn dispatch(app: &AppHandle, action: &str, args: &Value) -> Result<Value> {
    let updates = app.state::<Updates>();
    match action {
        "update_status" => updates.status(),
        "update_check" => updates.check(app).await,
        "update_install" => {
            updates
                .install(app, args["version"].as_str().context("缺少要安装的版本")?)
                .await?;
            Ok(Value::Null)
        }
        _ => anyhow::bail!("未知更新操作"),
    }
}

pub(crate) fn start(app: AppHandle) {
    if PUBLIC_KEY.is_empty() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        loop {
            if let Err(error) = app.state::<Updates>().check(&app).await {
                eprintln!("ProtoOrigin: update check failed: {error:#}");
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}
