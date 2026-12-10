use super::*;
use std::fs;
use std::io::{BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub fn socket_path(root: &Path) -> Result<PathBuf> {
    let root = root.to_path_buf();
    let digest = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
    let uid = unsafe { libc::geteuid() };
    let directory = std::env::temp_dir().join(format!("protoorigin-{uid}-{}", &digest[..20]));
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
        bail!("UNSAFE_IPC_DIRECTORY");
    }
    Ok(directory.join("mcp.sock"))
}

pub struct IpcServer {
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub fn serve(
    path: PathBuf,
    callback: impl Fn(&str, &str, &Value) -> Result<Value> + Send + Sync + 'static,
) -> Result<IpcServer> {
    if path.exists() {
        if UnixStream::connect(&path).is_ok() {
            bail!("IPC_ALREADY_RUNNING");
        }
        fs::remove_file(&path).context("remove stale IPC socket")?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    let callback = Arc::new(callback);
    let thread = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let callback = callback.clone();
                    // 每次连接独立线程处理，避免安全转发等待远端 SSH/HTTP 时阻塞其他本地查询。
                    thread::spawn(move || {
                        // BSD 上 accept 可继承监听器的非阻塞标记；等到客户端整行写完再解析。
                        if stream.set_nonblocking(false).is_err() {
                            return;
                        }
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let request = read_frame(&mut BufReader::new(&stream));
                        let response = response(request, callback.as_ref());
                        if let Ok(mut bytes) = serde_json::to_vec(&response) {
                            bytes.push(b'\n');
                            let _ = stream.write_all(&bytes);
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(30))
                }
                Err(_) => break,
            }
        }
    });
    Ok(IpcServer {
        stopped,
        thread: Some(thread),
        path,
    })
}

pub fn request(path: &Path, token: &str, tool: &str, args: &Value) -> Result<Value> {
    let mut stream = UnixStream::connect(path).context("DESKTOP_NOT_RUNNING")?;
    // 安全转发工具最长允许 120 秒远端执行，客户端读超时留足余量。
    stream.set_read_timeout(Some(Duration::from_secs(130)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(&encode_request(token, tool, args)?)?;
    decode_response(read_frame(&mut BufReader::new(stream))?)
}

fn read_frame(reader: &mut impl BufRead) -> Result<Value> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader
        .take((MAX_FRAME + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.len() > MAX_FRAME || !bytes.ends_with(b"\n") {
        bail!("INVALID_FRAME");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn current_lock_and_revocation_apply_to_existing_bridge() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "protoorigin-ipc-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let path = socket_path(&root)?;
        let state = Arc::new(Mutex::new((false, false)));
        let callback_state = state.clone();
        let server = serve(path.clone(), move |token, _, _| {
            let state = callback_state.lock().unwrap();
            if state.0 {
                bail!("VAULT_LOCKED");
            }
            if token != "isolated-test-token" {
                bail!("AUTH_INVALID");
            }
            if state.1 {
                bail!("AUTH_REVOKED");
            }
            Ok(json!({"allowed":true}))
        })?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        request(&path, "isolated-test-token", "read_fields", &json!({}))?;
        let mut delayed = UnixStream::connect(&path)?;
        thread::sleep(Duration::from_millis(100));
        delayed.write_all(
            b"{\"token\":\"isolated-test-token\",\"tool\":\"read_fields\",\"args\":{}}\n",
        )?;
        assert_eq!(
            read_frame(&mut BufReader::new(delayed))?["ok"]["allowed"],
            true
        );
        state.lock().unwrap().0 = true;
        assert_eq!(
            request(&path, "isolated-test-token", "read_fields", &json!({}))
                .unwrap_err()
                .to_string(),
            "VAULT_LOCKED"
        );
        *state.lock().unwrap() = (false, true);
        assert_eq!(
            request(&path, "isolated-test-token", "read_fields", &json!({}))
                .unwrap_err()
                .to_string(),
            "AUTH_REVOKED"
        );
        assert_eq!(
            request(&path, "invalid", "read_fields", &json!({}))
                .unwrap_err()
                .to_string(),
            "AUTH_INVALID"
        );
        drop(server);
        assert!(!path.exists());
        fs::remove_dir(path.parent().unwrap())?;
        Ok(())
    }
}
