pub mod change_hub;
pub mod crypto_session;
pub mod diag_log;
pub mod file_transfer;
pub mod group_crypto;
pub mod lan_runtime;
pub mod markdown;
pub mod network_info;
pub mod pairing;
pub mod pairing_mode;
pub mod relay_runtime;
pub mod runtime_controller;
pub mod sas_pairing;
pub mod service;
pub mod sticker;
pub mod tls_identity;
pub mod transport;
pub mod wire;

use std::ffi::c_char;
use std::fmt;
use std::net::SocketAddr;

/// Fixed key for unit tests. Production keys come from the platform secure store.
#[cfg(test)]
pub(crate) fn test_database_key() -> dropcat_storage::DatabaseKey {
    dropcat_storage::DatabaseKey::from_bytes(&[0x37; dropcat_storage::DATABASE_KEY_LEN])
        .expect("test database key length")
}

/// 公钥规范编码的完整 SHA-256 指纹；不能用短指纹进行身份判断。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    pub fn from_fingerprint(fingerprint: [u8; 32]) -> Self {
        Self(fingerprint)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// 地址只是连接线索，并非可信设备身份。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressCandidate {
    pub address: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: DeviceId,
    pub name: String,
    pub remark: Option<String>,
    pub last_known_address: Option<SocketAddr>,
    pub online: bool,
}

/// 每个会话中的消息 ID 用于幂等接收；具体生成方式由协议实现决定。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct MessageId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageStatus {
    Sending,
    Confirmed,
    Failed,
    Unknown,
    Received,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    pub id: MessageId,
    pub peer: DeviceId,
    pub text: String,
    pub status: MessageStatus,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransferId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStatus {
    AwaitingConfirmation,
    Transferring,
    Completed,
    Rejected,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub id: TransferId,
    pub peer: DeviceId,
    pub file_name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub status: TransferStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

/// Wire version advertised in every frame header. Old clients ignore the minor
/// field, while new clients use it for feature gating.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 2, minor: 14 };

/// Frozen version used by message key derivation, AEAD AAD, SAS transcripts and
/// TLS exporter contexts. It must not follow [`PROTOCOL_VERSION`], otherwise a
/// minor bump would make old and new clients derive different keys.
pub const CRYPTO_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 2, minor: 0 };

/// 状态通过值类型跨越 C ABI。
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreStatus {
    pub protocol_major: u16,
    pub protocol_minor: u16,
    /// 业务服务是否可用；当前实现始终为 0。
    pub available: u8,
}

#[no_mangle]
pub extern "C" fn dropcat_core_status() -> CoreStatus {
    CoreStatus {
        protocol_major: PROTOCOL_VERSION.major,
        protocol_minor: PROTOCOL_VERSION.minor,
        available: 0,
    }
}

/// 在调用线程产生一次状态事件；调用方可以在工作线程执行并管理其生命周期。
/// 不缓存回调或上下文。空回调会返回错误且不会执行任何操作。
///
/// # Safety
/// 非空回调必须在本次调用期间有效，并能够安全接收 `context`。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_status_event(
    callback: Option<extern "C" fn(*mut std::ffi::c_void, CoreStatus)>,
    context: *mut std::ffi::c_void,
) -> i32 {
    match callback {
        Some(callback) => {
            callback(context, dropcat_core_status());
            0
        }
        None => -1,
    }
}

/// 读取数据库文件头状态：0 缺失，1 明文，2 加密；-1 参数无效，-2 I/O 失败。
///
/// # Safety
/// `path` 必须指向调用期间有效的 NUL 结尾 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn dropcat_database_status(path: *const c_char) -> i32 {
    if path.is_null() {
        return -1;
    }
    let Ok(path) = std::ffi::CStr::from_ptr(path).to_str() else {
        return -1;
    };
    if path.is_empty() {
        return -1;
    }
    match dropcat_storage::database_status(path) {
        Ok(dropcat_storage::DatabaseStatus::Missing) => 0,
        Ok(dropcat_storage::DatabaseStatus::Plaintext) => 1,
        Ok(dropcat_storage::DatabaseStatus::Encrypted) => 2,
        Err(_) => -2,
    }
}

/// 将明文历史库迁移为加密库：0 成功，-1 参数无效，-2 密钥无效，
/// -3 不是明文库，-4 I/O 或存储错误。
///
/// # Safety
/// `path` 必须指向有效的 NUL 结尾 UTF-8 字符串；`key` 必须指向 `key_len` 个有效字节。
#[no_mangle]
pub unsafe extern "C" fn dropcat_database_migrate(
    path: *const c_char,
    key: *const u8,
    key_len: usize,
) -> i32 {
    if path.is_null() {
        return -1;
    }
    let Ok(path) = std::ffi::CStr::from_ptr(path).to_str() else {
        return -1;
    };
    if path.is_empty() {
        return -1;
    }
    if key.is_null() || key_len != dropcat_storage::DATABASE_KEY_LEN {
        return -2;
    }
    let key_bytes = std::slice::from_raw_parts(key, key_len);
    let Ok(key) = dropcat_storage::DatabaseKey::from_bytes(key_bytes) else {
        return -2;
    };
    match dropcat_storage::migrate_plaintext_to_encrypted(path, &key) {
        Ok(()) => 0,
        Err(dropcat_storage::Error::UnexpectedFileFormat) => -3,
        Err(dropcat_storage::Error::InvalidKeyLength { .. }) => -2,
        Err(dropcat_storage::Error::UnsupportedVersion { .. }) => -5,
        Err(_) => -4,
    }
}

/// 序号只在同一核心实例存续期间有效；重启或发现缺口后必须读取完整快照。
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EventSequence(pub u64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreEventKind {
    DeviceChanged(Device),
    DeviceRemoved(DeviceId),
    MessageChanged(Message),
    TransferChanged(Transfer),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreEvent {
    pub sequence: EventSequence,
    pub kind: CoreEventKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceSnapshot {
    pub sequence: EventSequence,
    pub devices: Vec<Device>,
}

/// 事件订阅方发现序号缺失或核心重启时，重新获取快照以恢复状态。
pub trait StateReader {
    fn device_snapshot(&self) -> Result<DeviceSnapshot, CoreError>;
    fn messages(&self, peer: DeviceId) -> Result<Vec<Message>, CoreError>;
    fn transfers(&self, peer: DeviceId) -> Result<Vec<Transfer>, CoreError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreError {
    NotImplemented,
    Unavailable,
    InvalidInput,
    IdentityVerificationFailed,
    RelayFileTooLarge,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NotImplemented => "功能尚未实现",
            Self::Unavailable => "服务当前不可用",
            Self::InvalidInput => "输入无效",
            Self::IdentityVerificationFailed => "设备身份验证失败",
            Self::RelayFileTooLarge => {
                "文件达到或超过中继小文件上限（200 MB），请改用直连、AWDL 或有线"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for CoreError {}

/// 连接候选尚未被认证，业务层不得据此将设备标记为在线。
/// 安全握手成功后，由具体实现提供已认证连接。
pub trait AuthenticatedConnection {
    fn peer_id(&self) -> DeviceId;
}

pub trait ConnectionProvider {
    type Connection: AuthenticatedConnection;

    fn connect(
        &self,
        candidate: &AddressCandidate,
        expected_peer: DeviceId,
    ) -> Result<Self::Connection, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_event_is_delivered_without_retaining_callback() {
        extern "C" fn capture(context: *mut std::ffi::c_void, status: CoreStatus) {
            // 上下文在同步调用期间指向有效的测试变量。
            unsafe { *(context as *mut Option<CoreStatus>) = Some(status) };
        }
        let mut received = None;
        let result = unsafe {
            dropcat_core_status_event(
                Some(capture),
                (&mut received as *mut Option<CoreStatus>).cast(),
            )
        };
        assert_eq!(result, 0);
        assert_eq!(received, Some(dropcat_core_status()));
        assert_eq!(
            unsafe { dropcat_core_status_event(None, std::ptr::null_mut()) },
            -1
        );
    }

    #[test]
    fn device_id_displays_the_full_fingerprint() {
        let id = DeviceId::from_fingerprint([0xab; 32]);
        assert_eq!(id.to_string(), "ab".repeat(32));
        assert_eq!(id.as_bytes().len(), 32);
    }
}
