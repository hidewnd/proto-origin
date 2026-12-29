use super::*;
use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle},
    path::{Path, PathBuf},
    ptr,
    sync::Arc,
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer},
    runtime::Builder,
    sync::oneshot,
    time::{sleep, timeout},
};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_PIPE_BUSY};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(130);

// 本地函数必须单独声明，和系统 DLL 混在同一块会让链接器把静态函数当成导入项。
#[link(name = "protoorigin_ipc", kind = "static")]
extern "C" {
    fn po_stdio_owner() -> u32;
    fn po_create_pipes(path: *const u16, pipes: *mut RawHandle, count: u32) -> u32;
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
    // 从快捷方式和其他宿主启动时，目录大小写、短路径和扩展前缀可能不同。
    // 首次启动前目录可能尚未创建，此时仍需让桥接返回 DESKTOP_NOT_RUNNING。
    match root.canonicalize() {
        Ok(path) => Ok(pipe_name(&crate::paths::win32_path(&path))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(pipe_name(root)),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn pipe_name(root: &Path) -> PathBuf {
    let digest = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
    PathBuf::from(format!(r"\\.\pipe\ProtoOrigin-{}", &digest[..32]))
}

pub struct IpcServer {
    worker: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
}
impl Drop for IpcServer {
    fn drop(&mut self) {
        if let Some((stop, thread)) = self.worker.take() {
            let _ = stop.send(());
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

async fn handle_client(
    pipe: &mut NamedPipeServer,
    callback: Arc<impl Fn(LocalPeer, &str, &str, &Value) -> Result<Value> + Send + Sync + 'static>,
) -> Result<()> {
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        pid = 0;
    }
    let frame = read_frame(&mut *pipe).await;
    let stdio_owner = frame
        .as_ref()
        .ok()
        .and_then(|v| v["stdio_owner"].as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or_default();
    let peer = LocalPeer { pid, stdio_owner };
    // 同步的授权、文件读取及网络转发不能阻塞其他管道的异步读写。
    let mut bytes = tokio::task::spawn_blocking(move || {
        let reply = response(frame, &|t, name, args| callback(peer, t, name, args));
        serde_json::to_vec(&reply)
    })
    .await??;
    bytes.push(b'\n');
    pipe.write_all(&bytes).await?;
    // DisconnectNamedPipe 会丢弃未读响应；等待桥接读完整行并关闭，再接下一位。
    let _ = pipe.read_u8().await;
    Ok(())
}

pub fn serve_with_peer(
    path: PathBuf,
    callback: impl Fn(LocalPeer, &str, &str, &Value) -> Result<Value> + Send + Sync + 'static,
) -> Result<IpcServer> {
    // 固定数量的独立管道既允许审批查询与长转发并行，也限制同时占用的句柄和缓冲区。
    let mut handles = [ptr::null_mut(); 4];
    let path = crate::paths::wide(&path)?;
    let error =
        unsafe { po_create_pipes(path.as_ptr(), handles.as_mut_ptr(), handles.len() as u32) };
    if matches!(error, ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY) {
        bail!("IPC_ALREADY_RUNNING");
    }
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32).into());
    }
    // C 层只在全部创建成功后交出所有权。注册失败时尚未交给 Tokio 的句柄也会自动关闭。
    let handles = handles.map(|handle| unsafe { OwnedHandle::from_raw_handle(handle) });
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let callback = Arc::new(callback);
    for handle in handles {
        let _entered = runtime.enter();
        let mut pipe = unsafe { NamedPipeServer::from_raw_handle(handle.into_raw_handle())? };
        let callback = callback.clone();
        runtime.spawn(async move {
            loop {
                if let Err(error) = pipe.connect().await {
                    // 在 connect 前已经连接又退出的客户端需要先断开，才能复用这个实例。
                    if error.raw_os_error() == Some(ERROR_NO_DATA as i32)
                        && pipe.disconnect().is_ok()
                    {
                        continue;
                    }
                    eprintln!("ProtoOrigin: pipe connect failed: {error}");
                    break;
                }
                match timeout(EXCHANGE_TIMEOUT, handle_client(&mut pipe, callback.clone())).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!("ProtoOrigin: pipe exchange failed: {error}"),
                    Err(_) => eprintln!("ProtoOrigin: pipe exchange timed out"),
                }
                if let Err(error) = pipe.disconnect() {
                    eprintln!("ProtoOrigin: pipe disconnect failed: {error}");
                    break;
                }
            }
        });
    }
    let (stop, stopped) = oneshot::channel();
    let thread = thread::spawn(move || {
        // 停止时销毁运行时，取消所有等待连接、读写或客户端关闭的任务，回收已经开始的同步工作。
        let _ = runtime.block_on(stopped);
    });
    Ok(IpcServer {
        worker: Some((stop, thread)),
    })
}

pub(super) fn exchange(path: &Path, request: Value) -> Result<Value> {
    let bytes = encode_request(request)?;
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(EXCHANGE_TIMEOUT, async {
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
