use anyhow::{ensure, Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};

const CREDENTIAL_SCOPE: &str = "credential-scope.json";

pub(crate) fn installed_root(executable: &Path) -> Result<PathBuf> {
    Ok(executable
        .parent()
        .context("无法确定程序所在目录")?
        .join("data"))
}

pub(crate) fn credential_scope(root: &Path) -> Result<PathBuf> {
    match fs::read(root.join(CREDENTIAL_SCOPE)) {
        Ok(raw) => Ok(serde_json::from_slice(&raw)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(root.to_path_buf()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn initialize(root: &Path) -> Result<()> {
    fs::create_dir_all(root).with_context(|| format!("程序数据目录不可写 {}", root.display()))?;
    let marker = root.join(CREDENTIAL_SCOPE);
    if !marker.exists() {
        // 保存首次目录标识，整体移动程序和 data 后仍能找到并解密本机凭据。
        fs::write(marker, serde_json::to_vec(root)?)?;
    }
    credential_scope(root)?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn prepare(root: &Path) -> Result<()> {
    if std::env::var_os("PROTOORIGIN_HOME").is_some() {
        return initialize(root);
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let legacy = PathBuf::from(local).join("com.protoorigin.desktop");
        if legacy.exists() && !root.exists() {
            // 旧版用原始 LOCALAPPDATA 路径命名，仍按旧规则检测运行中的实例。
            let socket = crate::ipc::pipe_name(&legacy);
            // 旧版仍运行时可能继续写入原目录，必须先退出，避免产生两份分叉的数据。
            match fs::OpenOptions::new().read(true).write(true).open(socket) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    anyhow::bail!("检测到旧版 ProtoOrigin 仍在运行，请退出旧版后重新打开以迁移数据")
                }
            }
        }
        migrate(&legacy, root)?;
    }
    initialize(root)
}

pub(crate) fn migrate(legacy: &Path, root: &Path) -> Result<()> {
    if (!legacy.join("vaults").is_dir()
        && !legacy.join("device.json").is_file()
        && !legacy.join("credentials").is_dir())
        || root.join("vaults").exists()
        || root.join("device.json").exists()
        || root.join("credentials").exists()
    {
        return Ok(());
    }
    ensure!(
        !root.exists(),
        "程序数据目录已存在但缺少密钥库，无法自动迁移。请保留旧数据并检查 {}",
        root.display()
    );
    let stage = root.with_file_name(format!(".protoorigin-migrate-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&stage)
        .with_context(|| format!("程序目录不可写，无法创建数据目录 {}", root.display()))?;
    let result = (|| -> Result<()> {
        fs::create_dir(stage.join("vaults"))?;
        if legacy.join("vaults").is_dir() {
            for entry in fs::read_dir(legacy.join("vaults"))? {
                let source = entry?.path();
                if source.extension().and_then(|ext| ext.to_str()) != Some("sqlite") {
                    continue;
                }
                let target = stage
                    .join("vaults")
                    .join(source.file_name().context("密钥库文件名无效")?);
                // SQLite 自身生成一致快照，包含 WAL 中已提交的数据，避免逐文件复制丢失记录。
                let connection = rusqlite::Connection::open_with_flags(
                    &source,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                connection.execute(
                    "VACUUM main INTO ?1",
                    [target.to_str().context("密钥库路径无效")?],
                )?;
            }
        }
        let settings = legacy.join("device.json");
        if settings.exists() {
            fs::copy(settings, stage.join("device.json"))?;
        }
        let credentials = legacy.join("credentials");
        if credentials.exists() {
            fs::create_dir(stage.join("credentials"))?;
            for entry in fs::read_dir(credentials)? {
                let entry = entry?;
                ensure!(
                    entry.file_type()?.is_file(),
                    "旧凭据目录包含不支持的文件类型"
                );
                fs::copy(
                    entry.path(),
                    stage.join("credentials").join(entry.file_name()),
                )?;
            }
        }
        // DPAPI 的名称和熵保留旧目录标识，凭据文件实际存放在新版程序目录。
        fs::write(
            stage.join(CREDENTIAL_SCOPE),
            serde_json::to_vec(&credential_scope(legacy)?)?,
        )?;
        fs::rename(&stage, root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result.with_context(|| format!("旧数据迁移失败，原文件仍位于 {}", legacy.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_and_bridge_share_install_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let desktop = installed_root(&directory.path().join("protoorigin.exe"))?;
        let bridge = installed_root(&directory.path().join("protoorigin-mcp.exe"))?;
        assert_eq!(desktop, directory.path().join("data"));
        assert_eq!(desktop, bridge);
        Ok(())
    }

    #[test]
    fn migration_preserves_wal_credentials_and_source_and_is_repeatable() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let legacy = directory.path().join("legacy");
        let root = directory.path().join("data");
        fs::create_dir_all(legacy.join("vaults"))?;
        fs::create_dir(legacy.join("credentials"))?;
        fs::write(legacy.join("credentials/test"), b"encrypted-fixture")?;
        fs::write(legacy.join("device.json"), b"{\"current\":\"fixture\"}")?;
        let connection = rusqlite::Connection::open(legacy.join("vaults/fixture.sqlite"))?;
        connection.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES ('committed');")?;
        migrate(&legacy, &root)?;
        let copied = rusqlite::Connection::open(root.join("vaults/fixture.sqlite"))?;
        let value: String = copied.query_row("SELECT value FROM fixture", [], |row| row.get(0))?;
        assert_eq!(value, "committed");
        assert_eq!(credential_scope(&root)?, legacy);
        assert_eq!(
            fs::read(root.join("credentials/test"))?,
            b"encrypted-fixture"
        );
        assert_eq!(
            fs::read(root.join("device.json"))?,
            fs::read(legacy.join("device.json"))?
        );
        connection.execute("INSERT INTO fixture VALUES ('source-still-present')", [])?;
        migrate(&legacy, &root)?;
        assert_eq!(
            copied.query_row("SELECT count(*) FROM fixture", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn migration_conflict_preserves_both_directories() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let legacy = directory.path().join("legacy");
        let root = directory.path().join("data");
        fs::create_dir_all(legacy.join("vaults"))?;
        fs::create_dir(&root)?;
        fs::write(root.join("keep"), b"keep")?;
        assert!(migrate(&legacy, &root).is_err());
        assert_eq!(fs::read(root.join("keep"))?, b"keep");
        assert!(legacy.join("vaults").exists());
        Ok(())
    }

    #[test]
    fn failed_snapshot_leaves_source_and_removes_partial_copy() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let legacy = directory.path().join("legacy");
        let root = directory.path().join("data");
        fs::create_dir_all(legacy.join("vaults"))?;
        let source = legacy.join("vaults/broken.sqlite");
        fs::write(&source, b"broken-database-fixture")?;
        assert!(migrate(&legacy, &root).is_err());
        assert_eq!(fs::read(source)?, b"broken-database-fixture");
        assert!(!root.exists());
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn new_data_namespace_survives_repeated_moves() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let original = directory.path().join("first-data");
        initialize(&original)?;
        for name in ["second-data", "third-data"] {
            let current = if name == "second-data" {
                original.clone()
            } else {
                directory.path().join("second-data")
            };
            let moved = directory.path().join(name);
            fs::rename(current, &moved)?;
            initialize(&moved)?;
            assert_eq!(credential_scope(&moved)?, original);
        }
        Ok(())
    }

    #[test]
    fn settings_and_credentials_migrate_before_first_vault() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let legacy = directory.path().join("legacy");
        let root = directory.path().join("data");
        fs::create_dir_all(legacy.join("credentials"))?;
        fs::write(
            legacy.join("device.json"),
            b"{\"preferences\":{\"theme\":\"dark\"}}",
        )?;
        fs::write(legacy.join("credentials/pairing"), b"encrypted-fixture")?;
        migrate(&legacy, &root)?;
        initialize(&root)?;
        assert_eq!(
            fs::read(root.join("device.json"))?,
            fs::read(legacy.join("device.json"))?
        );
        assert_eq!(
            fs::read(root.join("credentials/pairing"))?,
            b"encrypted-fixture"
        );
        assert_eq!(credential_scope(&root)?, legacy);
        Ok(())
    }
}
