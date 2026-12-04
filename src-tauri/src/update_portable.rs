use anyhow::{ensure, Context, Result};
use std::{fs, io::Cursor, path::Path};

const EXECUTABLES: [&str; 2] = ["protoorigin.exe", "protoorigin-mcp.exe"];

fn unpack(bytes: &[u8], destination: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).context("更新包不是有效的 ZIP")?;
    ensure!(
        archive.len() == EXECUTABLES.len(),
        "更新包必须只包含两个程序文件"
    );
    for name in EXECUTABLES {
        let mut entry = archive
            .by_name(name)
            .with_context(|| format!("更新包缺少 {name}"))?;
        ensure!(
            entry.is_file() && entry.size() > 0,
            "更新包包含无效程序文件"
        );
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination.join(name))?;
        // 仅按固定文件名写入新建目录，归档中的路径无法触及 data 或现有程序。
        let copied = std::io::copy(&mut entry, &mut output)?;
        ensure!(copied == entry.size(), "更新包文件长度不符");
        output.sync_all()?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn install(bytes: &[u8]) -> Result<()> {
    use std::{os::windows::process::CommandExt, process::Command};

    let executable = std::env::current_exe()?;
    ensure!(
        executable.file_name().and_then(|name| name.to_str()) == Some(EXECUTABLES[0]),
        "请从正式的 protoorigin.exe 安装更新"
    );
    let directory = executable.parent().context("无法确定程序目录")?;
    for name in EXECUTABLES {
        ensure!(directory.join(name).is_file(), "程序目录缺少 {name}");
    }
    // 暂存和备份位于同一磁盘，替换使用重命名，完整保留原程序用于失败恢复。
    let staging = tempfile::Builder::new()
        .prefix(".protoorigin-update-")
        .tempdir_in(directory)?;
    unpack(bytes, staging.path())?;
    fs::write(
        staging.path().join("install.ps1"),
        format!("\u{feff}{}", include_str!("update_portable.ps1")),
    )?;
    let powershell = Path::new(&std::env::var_os("SystemRoot").context("缺少 Windows 系统目录")?)
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let mut helper = Command::new(powershell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(staging.path().join("install.ps1"))
        .arg("-Directory")
        .arg(directory)
        .arg("-ParentProcessId")
        .arg(std::process::id().to_string())
        .current_dir(directory)
        .creation_flags(0x08000000)
        .spawn()
        .context("无法启动便携版更新程序")?;
    let started = std::time::Instant::now();
    while !staging.path().join("ready").exists() {
        ensure!(helper.try_wait()?.is_none(), "便携版更新程序启动失败");
        if started.elapsed() > std::time::Duration::from_secs(15) {
            helper.kill()?;
            helper.wait()?;
            anyhow::bail!("便携版更新程序启动超时，请重试");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // 外部更新进程在主程序退出后接管目录，并在成功后清理暂存文件。
    let _ = staging.keep();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn package(names: &[&str]) -> Vec<u8> {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in names {
            archive
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            archive.write_all(b"MZ-test").unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    #[test]
    fn extracts_exact_program_pair() {
        let directory = tempfile::tempdir().unwrap();
        unpack(&package(&EXECUTABLES), directory.path()).unwrap();
        for name in EXECUTABLES {
            assert_eq!(fs::read(directory.path().join(name)).unwrap(), b"MZ-test");
        }
    }

    #[test]
    fn rejects_missing_program_and_data_paths() {
        for names in [
            vec!["protoorigin.exe"],
            vec!["protoorigin.exe", "data/vault.sqlite"],
            vec!["../protoorigin.exe", "protoorigin-mcp.exe"],
            vec![
                "protoorigin.exe",
                "protoorigin-mcp.exe",
                "data/vault.sqlite",
            ],
        ] {
            let directory = tempfile::tempdir().unwrap();
            assert!(unpack(&package(&names), directory.path()).is_err());
            assert!(!directory.path().join("data").exists());
        }
    }
}
