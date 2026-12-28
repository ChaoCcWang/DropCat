use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::lock::HostKind;
use crate::protocol::{IpcChangeReceiver, IpcRpcError, IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES};

const SUB_POLL_TIMEOUT: Duration = Duration::from_millis(50);

/// Transport-agnostic backend served over the local user-only IPC endpoint.
pub trait IpcBackend: Send + Sync + 'static {
    fn instance_id(&self) -> &str;
    fn current_revision(&self) -> u64;
    fn host_kind(&self) -> HostKind;
    fn version(&self) -> &str;
    fn capabilities(&self) -> Value;
    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, IpcRpcError>;
    fn subscribe_changes(&self) -> Box<dyn IpcChangeReceiver>;
}

#[derive(Deserialize)]
struct IpcEnvelope {
    #[serde(default)]
    v: Option<u32>,
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

type DisconnectCallback = Box<dyn Fn() + Send + Sync>;

struct ActiveClients {
    next_id: AtomicU64,
    disconnectors: Mutex<HashMap<u64, DisconnectCallback>>,
}

impl ActiveClients {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            disconnectors: Mutex::new(HashMap::new()),
        })
    }

    fn register(&self, cb: DisconnectCallback) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.disconnectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, cb);
        id
    }

    fn unregister(&self, id: u64) {
        self.disconnectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }

    fn disconnect_all(&self) {
        let callbacks: Vec<DisconnectCallback> = {
            let mut guard = self
                .disconnectors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.drain().map(|(_, cb)| cb).collect()
        };
        for cb in callbacks {
            cb();
        }
    }
}

/// Local single-user IPC server (Unix Domain Socket `0600` + peer UID verification on Unix;
/// local-only Named Pipe on Windows).
pub struct IpcServer {
    socket_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    clients: Arc<ActiveClients>,
    accept_thread: Option<JoinHandle<()>>,
}

impl IpcServer {
    pub fn start(socket_path: PathBuf, backend: Arc<dyn IpcBackend>) -> Result<Self, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let clients = ActiveClients::new();
        let handle = start_platform_listener(
            &socket_path,
            backend,
            Arc::clone(&stop_flag),
            Arc::clone(&clients),
        )?;
        Ok(Self {
            socket_path,
            stop_flag,
            clients,
            accept_thread: Some(handle),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        self.clients.disconnect_all();
        wake_platform_listener(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        cleanup_platform_socket(&self.socket_path);
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_ipc_connection<R, W>(
    reader: R,
    writer: W,
    backend: Arc<dyn IpcBackend>,
    server_stop: Arc<AtomicBool>,
) where
    R: Read,
    W: Write + Send + 'static,
{
    let writer = Arc::new(Mutex::new(writer));

    let hello = json!({
        "v": IPC_PROTOCOL_VERSION,
        "type": "hello",
        "instance_id": backend.instance_id(),
        "revision": backend.current_revision(),
        "host_kind": backend.host_kind().as_str(),
        "pid": std::process::id(),
        "version": backend.version(),
        "capabilities": backend.capabilities(),
    })
    .to_string();
    if write_line(&writer, &hello).is_err() {
        return;
    }

    let mut sub_stop: Option<Arc<AtomicBool>> = None;
    let mut sub_thread: Option<JoinHandle<()>> = None;

    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    loop {
        if server_stop.load(Ordering::Acquire) {
            break;
        }
        line.clear();
        match read_bounded_line(&mut buf_reader, &mut line, MAX_IPC_FRAME_BYTES) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: IpcEnvelope = match serde_json::from_str(trimmed) {
            Ok(env) => env,
            Err(_) => {
                let err_line = json!({
                    "v": IPC_PROTOCOL_VERSION,
                    "type": "res",
                    "id": Value::Null,
                    "ok": false,
                    "error": { "code": "invalid_json", "message": "无效的 IPC 请求格式。" },
                    "revision": backend.current_revision(),
                })
                .to_string();
                if write_line(&writer, &err_line).is_err() {
                    break;
                }
                continue;
            }
        };

        if let Some(v) = parsed.v {
            if v != IPC_PROTOCOL_VERSION {
                let err_line = json!({
                    "v": IPC_PROTOCOL_VERSION,
                    "type": "res",
                    "id": parsed.id,
                    "ok": false,
                    "error": { "code": "unsupported_version", "message": "IPC 协议版本不兼容。" },
                    "revision": backend.current_revision(),
                })
                .to_string();
                if write_line(&writer, &err_line).is_err() {
                    break;
                }
                continue;
            }
        }

        match parsed.msg_type.as_str() {
            "ping" => {
                let pong = json!({
                    "v": IPC_PROTOCOL_VERSION,
                    "type": "pong",
                    "revision": backend.current_revision(),
                })
                .to_string();
                if write_line(&writer, &pong).is_err() {
                    break;
                }
            }
            "subscribe" => {
                if sub_stop.is_none() {
                    let flag = Arc::new(AtomicBool::new(false));
                    let flag_clone = Arc::clone(&flag);
                    let stop_clone = Arc::clone(&server_stop);
                    let writer_clone = Arc::clone(&writer);
                    let backend_clone = Arc::clone(&backend);
                    let receiver = backend.subscribe_changes();
                    let handle = thread::Builder::new()
                        .name("dropcat-ipc-sub".into())
                        .spawn(move || {
                            let mut rx = receiver;
                            while !flag_clone.load(Ordering::Acquire)
                                && !stop_clone.load(Ordering::Acquire)
                            {
                                let Some(event) = rx.recv_timeout(SUB_POLL_TIMEOUT) else {
                                    continue;
                                };
                                if flag_clone.load(Ordering::Acquire)
                                    || stop_clone.load(Ordering::Acquire)
                                {
                                    break;
                                }
                                let payload = json!({
                                    "v": IPC_PROTOCOL_VERSION,
                                    "type": "event",
                                    "event": "state_changed",
                                    "instance_id": backend_clone.instance_id(),
                                    "revision": event.revision,
                                    "topics": event.topics,
                                })
                                .to_string();
                                if write_line(&writer_clone, &payload).is_err() {
                                    break;
                                }
                            }
                        })
                        .ok();
                    sub_stop = Some(flag);
                    sub_thread = handle;
                }
                let ack = json!({
                    "v": IPC_PROTOCOL_VERSION,
                    "type": "res",
                    "id": parsed.id,
                    "ok": true,
                    "result": { "subscribed": true },
                    "revision": backend.current_revision(),
                })
                .to_string();
                if write_line(&writer, &ack).is_err() {
                    break;
                }
            }
            "unsubscribe" => {
                stop_subscription(&mut sub_stop, &mut sub_thread);
                let ack = json!({
                    "v": IPC_PROTOCOL_VERSION,
                    "type": "res",
                    "id": parsed.id,
                    "ok": true,
                    "result": { "subscribed": false },
                    "revision": backend.current_revision(),
                })
                .to_string();
                if write_line(&writer, &ack).is_err() {
                    break;
                }
            }
            "req" => {
                let params = if parsed.params.is_null() {
                    Value::Object(serde_json::Map::new())
                } else {
                    parsed.params
                };
                let reply = match backend.handle_rpc(&parsed.method, params) {
                    Ok(result) => json!({
                        "v": IPC_PROTOCOL_VERSION,
                        "type": "res",
                        "id": parsed.id,
                        "ok": true,
                        "result": result,
                        "revision": backend.current_revision(),
                    }),
                    Err(error) => json!({
                        "v": IPC_PROTOCOL_VERSION,
                        "type": "res",
                        "id": parsed.id,
                        "ok": false,
                        "error": error,
                        "revision": backend.current_revision(),
                    }),
                };
                if write_line(&writer, &reply.to_string()).is_err() {
                    break;
                }
            }
            _ => {}
        }
    }

    stop_subscription(&mut sub_stop, &mut sub_thread);
}

fn stop_subscription(
    sub_stop: &mut Option<Arc<AtomicBool>>,
    sub_thread: &mut Option<JoinHandle<()>>,
) {
    if let Some(flag) = sub_stop.take() {
        flag.store(true, Ordering::Release);
    }
    if let Some(handle) = sub_thread.take() {
        let _ = handle.join();
    }
}

fn write_line<W: Write>(writer: &Arc<Mutex<W>>, line: &str) -> io::Result<()> {
    let mut guard = writer.lock().unwrap_or_else(|p| p.into_inner());
    guard.write_all(line.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    let mut raw = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC frame exceeds max size",
                ));
            }
            raw.extend_from_slice(&available[..take]);
            reader.consume(take);
            total += take;
            break;
        }
        let len = available.len();
        if total + len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame exceeds max size",
            ));
        }
        raw.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
    if total == 0 {
        return Ok(0);
    }
    let text = String::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPC frame is not valid UTF-8"))?;
    out.push_str(&text);
    Ok(total)
}

#[cfg(unix)]
fn start_platform_listener(
    socket_path: &Path,
    backend: Arc<dyn IpcBackend>,
    stop_flag: Arc<AtomicBool>,
    clients: Arc<ActiveClients>,
) -> Result<JoinHandle<()>, String> {
    use std::fs;
    use std::net::Shutdown;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if socket_path.as_os_str().as_bytes().len() > 100 {
        return Err(format!(
            "Unix Socket 路径过长（超过 100 字节上限）：{}。可通过 --socket 指定更短路径。",
            socket_path.display()
        ));
    }
    if let Some(parent) = socket_path.parent() {
        crate::lock::create_private_dir(parent)?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("无法绑定本地 IPC Socket {}：{e}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("无法设置 IPC Socket 0600 权限：{e}"))?;

    let handle = thread::Builder::new()
        .name("dropcat-ipc-accept".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                if !verify_peer_same_uid(&stream) {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let Ok(writer) = stream.try_clone() else {
                    continue;
                };
                let Ok(shutdown_handle) = stream.try_clone() else {
                    continue;
                };
                let client_id = clients.register(Box::new(move || {
                    let _ = shutdown_handle.shutdown(Shutdown::Both);
                }));
                let conn_backend = Arc::clone(&backend);
                let conn_stop = Arc::clone(&stop_flag);
                let conn_clients = Arc::clone(&clients);
                let _ = thread::Builder::new()
                    .name("dropcat-ipc-conn".into())
                    .spawn(move || {
                        handle_ipc_connection(stream, writer, conn_backend, conn_stop);
                        conn_clients.unregister(client_id);
                    });
            }
        })
        .map_err(|e| format!("无法启动 IPC 监听线程：{e}"))?;

    Ok(handle)
}

#[cfg(unix)]
fn verify_peer_same_uid(stream: &std::os::unix::net::UnixStream) -> bool {
    use std::os::unix::io::AsRawFd;
    let my_euid = unsafe { libc::geteuid() };
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        rc == 0 && euid == my_euid
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && cred.uid == my_euid
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        let _ = (stream, my_euid);
        true
    }
}

#[cfg(unix)]
fn wake_platform_listener(socket_path: &Path) {
    let _ = std::os::unix::net::UnixStream::connect(socket_path);
}

#[cfg(unix)]
fn cleanup_platform_socket(socket_path: &Path) {
    let _ = std::fs::remove_file(socket_path);
}

#[cfg(windows)]
fn start_platform_listener(
    socket_path: &Path,
    backend: Arc<dyn IpcBackend>,
    stop_flag: Arc<AtomicBool>,
    clients: Arc<ActiveClients>,
) -> Result<JoinHandle<()>, String> {
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let wide: Vec<u16> = socket_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // Verify we can create the first pipe instance synchronously before returning Ok.
    let first_pipe = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::null(),
        )
    };
    if first_pipe == INVALID_HANDLE_VALUE {
        return Err(format!(
            "无法创建本地 Named Pipe {}：{}",
            socket_path.display(),
            io::Error::last_os_error()
        ));
    }
    let first_raw = first_pipe as usize;

    let handle = thread::Builder::new()
        .name("dropcat-ipc-accept".into())
        .spawn(move || {
            let mut next_pipe = Some(first_raw as HANDLE);
            while !stop_flag.load(Ordering::Acquire) {
                let pipe = match next_pipe.take() {
                    Some(h) => h,
                    None => unsafe {
                        CreateNamedPipeW(
                            wide.as_ptr(),
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE
                                | PIPE_READMODE_BYTE
                                | PIPE_WAIT
                                | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES,
                            64 * 1024,
                            64 * 1024,
                            0,
                            std::ptr::null(),
                        )
                    },
                };
                if pipe == INVALID_HANDLE_VALUE {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let connected = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
                let ok = connected != 0
                    || io::Error::last_os_error().raw_os_error()
                        == Some(ERROR_PIPE_CONNECTED as i32);
                if !ok || stop_flag.load(Ordering::Acquire) {
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }

                let file = unsafe { File::from_raw_handle(pipe as RawHandle) };
                let Ok(writer) = file.try_clone() else {
                    continue;
                };
                let conn_backend = Arc::clone(&backend);
                let conn_stop = Arc::clone(&stop_flag);
                let conn_clients = Arc::clone(&clients);
                let client_id = conn_clients.register(Box::new(|| {}));
                let _ = thread::Builder::new()
                    .name("dropcat-ipc-conn".into())
                    .spawn(move || {
                        handle_ipc_connection(file, writer, conn_backend, conn_stop);
                        conn_clients.unregister(client_id);
                    });
            }
        })
        .map_err(|e| format!("无法启动 IPC 监听线程：{e}"))?;

    Ok(handle)
}

#[cfg(windows)]
fn wake_platform_listener(socket_path: &Path) {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(socket_path);
}

#[cfg(windows)]
fn cleanup_platform_socket(_socket_path: &Path) {}
