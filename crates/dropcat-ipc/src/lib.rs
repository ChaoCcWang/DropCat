pub mod client;
pub mod lock;
pub mod paths;
pub mod protocol;
pub mod server;
#[cfg(windows)]
mod win_pipe;

pub use client::{IpcClient, IpcError};
pub use lock::{probe_runtime, HostKind, RuntimeLockGuard, RuntimeLockMetadata, RuntimeProbe};
pub use paths::{default_data_dir, default_downloads_dir, default_log_path, lock_file_path, socket_path};
pub use protocol::{
    IpcChangeEvent, IpcChangeReceiver, IpcHello, IpcResponse, IpcRpcError, IPC_PROTOCOL_VERSION,
};
pub use server::{IpcBackend, IpcServer};
