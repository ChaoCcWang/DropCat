use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcRpcError {
    pub code: String,
    pub message: String,
}

impl IpcRpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new("invalid_params", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcHello {
    pub v: u32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub instance_id: String,
    pub revision: u64,
    pub host_kind: String,
    pub pid: u32,
    pub version: String,
    pub capabilities: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub v: u32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub id: Value,
    pub ok: bool,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub error: Option<IpcRpcError>,
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcChangeEvent {
    pub revision: u64,
    pub topics: Vec<String>,
}

/// Lazy upstream change subscription handle — created ONLY when an IPC client
/// sends `{"type":"subscribe"}` and dropped as soon as it unsubscribes or disconnects.
pub trait IpcChangeReceiver: Send {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<IpcChangeEvent>;
}
