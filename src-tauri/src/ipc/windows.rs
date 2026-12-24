use super::*;
use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, RawHandle},
    path::{Path, PathBuf},
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer},
    runtime::Builder,
    time::{sleep, timeout},
};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY};

// 本地函数必须单独声明，和系统 DLL 混在同一块会让链接器把静态函数当成导入项。
#[link(name = "protoorigin_ipc", kind = "static")]
extern "C" {
    fn po_stdio_owner() -> u32;
    fn po_create_pipe(path: *const u16, pipe: *mut RawHandle) -> u32;
    fn po_check_pipe_owner(pipe: *mut c_void) -> u32;
}

#[link(name = "kernel32")]
#[link(name = "advapi32")]
#[link(name = "wintrust")]
#[link(name = "crypt32")]
extern "system" {
    fn GetNamedPipeClientProcessId(pipe: RawHandle, pid: *mut u32) -> i32;
}

pub(super) fn stdio_owner() -> u32 {
    unsafe { po_stdio_owner() }
}

pub fn socket_path(root: &Path) -> Result<PathBuf> {
    let digest = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
    Ok(PathBuf::from(format!(
        r"\\.\pipe\ProtoOrigin-{}",
        &digest[..32]
    )))
}

pub struct IpcServer {
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn read_frame(stream: impl AsyncRead + Unpin) -> Result<Value> {
    let mut bytes = Vec::new();
    BufReader::new(stream.take(MAX_FRAME as u64 + 1))
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() > MAX_FRAME || !bytes.ends_with(b"\n") {
        bail!("INVALID_FRAME");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn serve_with_peer(
    path: PathBuf,
    callback: impl Fn(LocalPeer, &str, &str, &Value) -> Result<Value> + Send + Sync + 'static,
) -> Result<IpcServer> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let pipe = {
        let _entered = runtime.enter();
        let mut handle = ptr::null_mut();
        let error = unsafe { po_create_pipe(crate::paths::wide(&path)?.as_ptr(), &mut handle) };
        if matches!(error, ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY) {
            bail!("IPC_ALREADY_RUNNING");
        }
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32).into());
        }
        unsafe { NamedPipeServer::from_raw_handle(handle)? }
    };
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    let thread = thread::spawn(move || {
        runtime.block_on(async move {
            let mut pipe = pipe;
            while !stop.load(Ordering::Acquire) {
                match timeout(Duration::from_millis(100), pipe.connect()).await {
                    Err(_) => continue,
                    Ok(Err(_)) => break,
                    Ok(Ok(())) => {}
                }
                let _ = timeout(Duration::from_secs(130), async {
                    let mut pid = 0;
                    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
                        pid = 0;
                    }
                    let frame = read_frame(&mut pipe).await;
                    let stdio_owner = frame
                        .as_ref()
                        .ok()
                        .and_then(|v| v["stdio_owner"].as_u64())
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or_default();
                    let peer = LocalPeer { pid, stdio_owner };
                    let reply = response(frame, &|t, name, args| callback(peer, t, name, args));
                    let mut bytes = serde_json::to_vec(&reply)?;
                    bytes.push(b'\n');
                    pipe.write_all(&bytes).await?;
                    // DisconnectNamedPipe 会丢弃未读响应；等待桥接读完整行并关闭，再接下一位。
                    let _ = pipe.read_u8().await;
                    Ok::<_, anyhow::Error>(())
                })
                .await;
                if pipe.disconnect().is_err() {
                    break;
                }
            }
        })
    });
    Ok(IpcServer {
        stopped,
        thread: Some(thread),
    })
}

pub fn request(path: &Path, token: &str, tool: &str, args: &Value) -> Result<Value> {
    let bytes = encode_request(token, tool, args)?;
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(130), async {
                let mut pipe = loop {
                    match ClientOptions::new().open(path) {
                        Ok(pipe) => break pipe,
                        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                            sleep(Duration::from_millis(20)).await;
                        }
                        Err(e) => return Err(e).context("DESKTOP_NOT_RUNNING"),
                    }
                };
                // 先确认命名管道属于当前用户，再向桌面发送字段授权码。
                if unsafe { po_check_pipe_owner(pipe.as_raw_handle()) } != 0 {
                    bail!("UNSAFE_IPC_OWNER");
                }
                pipe.write_all(&bytes).await?;
                decode_response(read_frame(pipe).await?)
            })
            .await?
        })
}
