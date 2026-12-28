use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::client::IpcClient;
use crate::paths::{lock_file_path, run_dir, socket_path};
use crate::protocol::IpcHello;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    Daemon,
    Desktop,
}

impl HostKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::Desktop => "desktop",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeLockMetadata {
    pub pid: u32,
    pub host_kind: HostKind,
    pub socket_path: String,
    pub version: String,
    pub started_at_ms: i64,
}

#[derive(Debug)]
pub enum LockAcquireError {
    AlreadyRunning(Option<RuntimeLockMetadata>),
    Io(String),
}

impl std::fmt::Display for LockAcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning(Some(meta)) => write!(
                f,
                "已有运行中的抛猫核心实例（形态：{}，PID：{}，IPC：{}）。",
                meta.host_kind.as_str(),
                meta.pid,
                meta.socket_path
            ),
            Self::AlreadyRunning(None) => {
                write!(f, "已有运行中的抛猫核心实例正在占用单实例锁。")
            }
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LockAcquireError {}

/// Holds an OS-level exclusive advisory lock on `<data_dir>/run/runtime.lock`.
/// Released automatically when dropped or if the process terminates unexpectedly.
pub struct RuntimeLockGuard {
    file: File,
    path: PathBuf,
    metadata: RuntimeLockMetadata,
}

impl RuntimeLockGuard {
    pub fn acquire(
        data_dir: &Path,
        host_kind: HostKind,
        ipc_socket_path: &Path,
        version: &str,
    ) -> Result<Self, LockAcquireError> {
        let dir = run_dir(data_dir);
        create_private_dir(&dir).map_err(LockAcquireError::Io)?;
        let path = lock_file_path(data_dir);

        let mut file = open_lock_file(&path).map_err(LockAcquireError::Io)?;
        if !try_lock_exclusive(&file).map_err(LockAcquireError::Io)? {
            let existing = read_lock_metadata(&path);
            return Err(LockAcquireError::AlreadyRunning(existing));
        }

        let started_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let metadata = RuntimeLockMetadata {
            pid: std::process::id(),
            host_kind,
            socket_path: ipc_socket_path.to_string_lossy().into_owned(),
            version: version.to_owned(),
            started_at_ms,
        };
        let encoded = serde_json::to_vec_pretty(&metadata)
            .map_err(|e| LockAcquireError::Io(format!("无法序列化运行锁元数据：{e}")))?;
        file.set_len(0)
            .map_err(|e| LockAcquireError::Io(format!("无法清空运行锁文件：{e}")))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| LockAcquireError::Io(format!("无法定位运行锁文件：{e}")))?;
        file.write_all(&encoded)
            .and_then(|_| file.sync_all())
            .map_err(|e| LockAcquireError::Io(format!("无法写入运行锁元数据：{e}")))?;

        Ok(Self {
            file,
            path,
            metadata,
        })
    }

    pub fn metadata(&self) -> &RuntimeLockMetadata {
        &self.metadata
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RuntimeLockGuard {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

pub fn read_lock_metadata(path: &Path) -> Option<RuntimeLockMetadata> {
    let mut file = File::open(path).ok()?;
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    serde_json::from_str(buf.trim()).ok()
}

#[derive(Debug)]
pub enum RuntimeProbe {
    Running {
        hello: IpcHello,
        metadata: Option<RuntimeLockMetadata>,
        socket_path: PathBuf,
    },
    Stopped {
        stale_metadata: Option<RuntimeLockMetadata>,
        socket_path: PathBuf,
    },
}

/// Probes whether a healthy DropCat Runtime Core is currently reachable for `data_dir`.
pub fn probe_runtime(data_dir: &Path, explicit_socket: Option<&Path>) -> RuntimeProbe {
    let lock_path = lock_file_path(data_dir);
    let metadata = read_lock_metadata(&lock_path);
    let sock = explicit_socket
        .map(Path::to_path_buf)
        .or_else(|| {
            metadata
                .as_ref()
                .map(|m| PathBuf::from(&m.socket_path))
        })
        .unwrap_or_else(|| socket_path(data_dir));

    if let Ok(client) = IpcClient::connect_with_timeout(&sock, Duration::from_millis(600)) {
        return RuntimeProbe::Running {
            hello: client.hello().clone(),
            metadata,
            socket_path: sock,
        };
    }

    RuntimeProbe::Stopped {
        stale_metadata: metadata,
        socket_path: sock,
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("无法创建运行时目录 {}：{e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_lock_file(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| format!("无法打开单实例锁文件 {}：{e}", path.display()))
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> Result<bool, String> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock
        || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        || err.raw_os_error() == Some(libc::EAGAIN)
    {
        return Ok(false);
    }
    Err(format!("申请单实例文件锁失败：{err}"))
}

#[cfg(unix)]
fn unlock_file(file: &File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    Ok(())
}

/// Byte offset far past the JSON metadata so Windows mandatory byte-range
/// locking still allows concurrent `read_lock_metadata` readers on bytes 0..EOF
/// while remaining strictly mutually exclusive across processes/handles.
#[cfg(windows)]
const WINDOWS_LOCK_OFFSET: u32 = 0x7FFF_0000;

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> Result<bool, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = WINDOWS_LOCK_OFFSET;
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        return Ok(false);
    }
    Err(format!("申请单实例文件锁失败：{err}"))
}

#[cfg(windows)]
fn unlock_file(file: &File) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = WINDOWS_LOCK_OFFSET;
    let _ = unsafe { UnlockFileEx(file.as_raw_handle() as HANDLE, 0, 1, 0, &mut overlapped) };
    Ok(())
}
