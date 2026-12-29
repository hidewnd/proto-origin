//! WSL 的共享目录不能靠 Windows 重解析点属性判断 Linux 链接。指定发行版内逐段打开。
use super::*;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// 与 wsl.py 中的设备号、inode、长度、修改和状态变化时间对应。
pub(super) const IDENTITY_BYTES: usize = 5 * std::mem::size_of::<u64>();
const SIZE_OFFSET: usize = 2 * std::mem::size_of::<u64>();
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_CHECK_INTERVAL: Duration = Duration::from_millis(20);

// 路径和目录匹配只借用 UNC 路径，真正读取时再转换成 Linux 绝对路径。
pub(super) fn parse(path: &str) -> Option<(&str, &str)> {
    let (server, relative) = path.strip_prefix(r"\\")?.split_once('\\')?;
    if !server.eq_ignore_ascii_case("wsl$") && !server.eq_ignore_ascii_case("wsl.localhost") {
        return None;
    }
    let (distribution, files) = relative.split_once('\\')?;
    if !distribution.as_bytes().first()?.is_ascii_alphanumeric()
        || !distribution
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || distribution.ends_with('.')
        || files.contains(['/', ':', '"', '<', '>', '|', '?', '*'])
        || files
            .split('\\')
            .any(|p| p.is_empty() || p.ends_with([' ', '.']))
    {
        return None;
    }
    Some((distribution, files))
}

#[cfg(windows)]
pub(super) fn read(
    distribution: &str,
    relative: &str,
    expected: Option<&Stamp>,
    active: &dyn Fn() -> bool,
) -> std::result::Result<(Stamp, Zeroizing<String>), ReadError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let system_dir = crate::native::system_directory().map_err(|_| ReadError::Wsl)?;
    let mut command = Command::new(system_dir.join("wsl.exe"));
    command
        .creation_flags(CREATE_NO_WINDOW)
        .env_remove("WSLENV")
        .args([
            "--distribution",
            distribution,
            "--cd",
            "/",
            "--exec",
            "/usr/bin/python3",
        ]);
    let path = format!("/{}", relative.replace('\\', "/"));
    run(command, distribution, &path, expected, active).map_err(|_| {
        if active() {
            ReadError::Wsl
        } else {
            ReadError::Locked
        }
    })
}

fn run(
    mut command: Command,
    distribution: &str,
    path: &str,
    expected: Option<&Stamp>,
    active: &dyn Fn() -> bool,
) -> Result<(Stamp, Zeroizing<String>)> {
    let expected = match expected {
        None => "-".to_owned(),
        Some(Stamp::Wsl {
            distribution: old,
            identity,
        }) if old.eq_ignore_ascii_case(distribution) => B64.encode(identity),
        _ => bail!("IMPORT_CHANGED"),
    };
    let mut child = command
        .args([
            "-I",
            "-S",
            "-",
            &MAX_BYTES.to_string(),
            &B64.encode(path),
            &expected,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("IMPORT_WSL")?;
    let output = child.stdout.take().context("IMPORT_WSL")?;
    // 只收五个 64 位身份字段和文件原文。持续排空管道，同时限制启动和读取耗时。
    let reader = std::thread::spawn(move || -> std::io::Result<_> {
        input.write_all(include_bytes!("wsl.py"))?;
        drop(input);
        let mut data = Zeroizing::new(Vec::new());
        output
            .take(IDENTITY_BYTES as u64 + MAX_BYTES + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    });
    let started = Instant::now();
    while !reader.is_finished() || child.try_wait()?.is_none() {
        if started.elapsed() >= READ_TIMEOUT || !active() {
            let _ = child.kill();
            let _ = child.wait();
            bail!("IMPORT_WSL");
        }
        std::thread::sleep(LOCK_CHECK_INTERVAL);
    }
    ensure!(child.wait()?.success(), "IMPORT_WSL");
    let data = reader.join().map_err(|_| anyhow!("IMPORT_WSL"))??;
    ensure!(
        data.len() > IDENTITY_BYTES && data.len() <= IDENTITY_BYTES + MAX_BYTES as usize,
        "IMPORT_WSL"
    );
    let identity = data[..IDENTITY_BYTES].try_into()?;
    let size = u64::from_be_bytes(data[SIZE_OFFSET..SIZE_OFFSET + 8].try_into()?);
    ensure!(size == (data.len() - IDENTITY_BYTES) as u64, "IMPORT_WSL");
    let body = std::str::from_utf8(&data[IDENTITY_BYTES..]).context("IMPORT_TEXT")?;
    Ok((
        Stamp::Wsl {
            distribution: distribution.to_ascii_lowercase(),
            identity,
        },
        Zeroizing::new(body.to_owned()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_match_only_descendants_in_the_same_distribution() {
        let roots = std::collections::BTreeSet::from([r"\\wsl$\Ubuntu\home\qa".to_owned()]);
        assert!(within_roots(
            r"\\wsl.localhost\ubuntu\home\qa\keys\one",
            &roots
        ));
        for path in [
            r"\\wsl$\Debian\home\qa\one",
            r"\\wsl$\Ubuntu\home\qa",
            r"\\wsl$\Ubuntu\home\QA\one",
            r"\\wsl$\Ubuntu\home\qa2\one",
            r"\\wsl$\Ubuntu\home\qa\..\one",
        ] {
            assert!(!within_roots(path, &roots));
        }
    }

    #[test]
    fn only_explicit_distro_paths_are_accepted() {
        for host in ["wsl$", "WSL.localhost"] {
            assert_eq!(
                parse(&format!(r"\\{host}\Ubuntu-24.04\home\qa\my key.pub")),
                Some(("Ubuntu-24.04", r"home\qa\my key.pub"))
            );
        }
        for path in [
            r"\\host\Ubuntu\qa",
            r"\\?\UNC\wsl$\Ubuntu\qa",
            r"\\wsl$\--user\x",
            r"\\wsl$\Ubuntu\..\x",
            r"\\wsl$\Ubuntu\\x",
            r"\\wsl$\Ubuntu\dir.\x",
            r"\\wsl$\Ubuntu\.",
            r"\\wsl$\Ubuntu\x:y",
            r"\\wsl$\Ubuntu\x/y",
        ] {
            assert!(parse(path).is_none(), "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn isolated_reader_checks_identity_links_and_bounds() -> Result<()> {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let file = root.join("fixture $() 中文");
        let read = |path: &Path| {
            run(
                Command::new("python3"),
                "qa",
                path.to_str().unwrap(),
                None,
                &|| true,
            )
        };
        fs::write(&file, "fixture\n")?;
        let (stamp, body) = read(&file)?;
        assert_eq!(&**body, "fixture\n");
        let reread = || {
            run(
                Command::new("python3"),
                "qa",
                file.to_str().unwrap(),
                Some(&stamp),
                &|| true,
            )
        };
        assert!(reread().is_ok());
        fs::rename(&file, root.join("old"))?;
        fs::write(&file, "fixture\n")?;
        assert!(stamp != read(&file)?.0);
        assert!(reread().is_err());
        symlink(&file, root.join("link"))?;
        symlink(&root, root.join("parent"))?;
        assert!(read(&root.join("link")).is_err());
        assert!(read(&root.join("parent").join(file.file_name().unwrap())).is_err());
        fs::hard_link(&file, root.join("hard"))?;
        assert!(read(&file).is_err());
        let big = root.join("large");
        fs::write(&big, vec![b'x'; MAX_BYTES as usize + 1])?;
        assert!(read(&big).is_err());
        assert!(read(&root).is_err());
        Ok(())
    }
}
