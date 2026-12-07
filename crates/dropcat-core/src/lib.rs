pub mod crypto_session;
pub mod diag_log;
pub mod file_transfer;
pub mod lan_runtime;
pub mod network_info;
pub mod pairing;
pub mod pairing_mode;
pub mod relay_runtime;
pub mod sas_pairing;
pub mod service;
pub mod tls_identity;
pub mod transport;
pub mod wire;

use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt;
use std::net::SocketAddr;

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

pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 2, minor: 0 };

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

/// 读取本地记录供离线展示；调用不会建立连接或授予信任。
/// 全部字段成功转换后才调用回调；空字符串表示备注或地址未保存。
/// 返回 0 成功，-1 参数无效，-2 数据库读取失败，-3 字段包含 NUL。
///
/// # Safety
/// `path` 必须指向调用期间有效的 NUL 结尾 UTF-8 字符串；回调和上下文
/// 必须在同步调用期间有效。回调不得保留字段指针或跨 FFI 边界展开异常。
#[no_mangle]
pub unsafe extern "C" fn dropcat_history_devices(
    path: *const c_char,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, *const c_char),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else { return -1 };
    if path.is_null() {
        return -1;
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return -1;
    };
    if path.is_empty() {
        return -1;
    }
    let Ok(store) = dropcat_storage::Storage::open(path) else {
        return -2;
    };
    let Ok(devices) = store.devices() else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = devices
        .into_iter()
        .map(|device| {
            Ok((
                CString::new(device.id)?,
                CString::new(device.name)?,
                CString::new(device.note.unwrap_or_default())?,
                CString::new(device.last_known_address.unwrap_or_default())?,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else { return -3 };
    for (id, name, note, address) in rows {
        callback(
            context,
            id.as_ptr(),
            name.as_ptr(),
            note.as_ptr(),
            address.as_ptr(),
        );
    }
    0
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
    fn history_callback_reads_persisted_records_without_granting_trust() {
        extern "C" fn collect(
            context: *mut c_void,
            id: *const c_char,
            name: *const c_char,
            note: *const c_char,
            address: *const c_char,
        ) {
            let rows = unsafe { &mut *(context as *mut Vec<(String, String, String, String)>) };
            let copy = |ptr| unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
            rows.push((copy(id), copy(name), copy(note), copy(address)));
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.sqlite");
        let store = dropcat_storage::Storage::open(&path).unwrap();
        for id in ["paired", "unpaired"] {
            store
                .save_device(&dropcat_storage::Device {
                    id: id.into(),
                    public_key: vec![1],
                    name: "设备".into(),
                    note: None,
                    last_known_address: Some("192.0.2.5:1234".into()),
                    pairing_state: dropcat_storage::PairingState::None,
                })
                .unwrap();
        }
        drop(store);
        let path = CString::new(path.to_str().unwrap()).unwrap();
        let mut rows: Vec<(String, String, String, String)> = Vec::new();
        assert_eq!(
            unsafe {
                dropcat_history_devices(
                    path.as_ptr(),
                    Some(collect),
                    (&mut rows as *mut Vec<(String, String, String, String)>).cast(),
                )
            },
            0
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, "设备");
        assert_eq!(rows[0].2, "");
        assert_eq!(rows[0].3, "192.0.2.5:1234");
        assert_eq!(
            unsafe {
                dropcat_history_devices(std::ptr::null(), Some(collect), std::ptr::null_mut())
            },
            -1
        );
        assert_eq!(
            unsafe { dropcat_history_devices(path.as_ptr(), None, std::ptr::null_mut()) },
            -1
        );
    }

    #[test]
    fn history_callback_rejects_invalid_fields_without_partial_delivery() {
        extern "C" fn count(
            context: *mut c_void,
            _: *const c_char,
            _: *const c_char,
            _: *const c_char,
            _: *const c_char,
        ) {
            // 同步调用期间，上下文指向测试计数器。
            unsafe { *(context as *mut usize) += 1 };
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.sqlite");
        let store = dropcat_storage::Storage::open(&path).unwrap();
        for (id, name) in [("first", "valid"), ("second", "invalid\0name")] {
            store
                .save_device(&dropcat_storage::Device {
                    id: id.into(),
                    public_key: vec![1],
                    name: name.into(),
                    note: None,
                    last_known_address: None,
                    pairing_state: dropcat_storage::PairingState::None,
                })
                .unwrap();
        }
        drop(store);
        let path = CString::new(path.to_str().unwrap()).unwrap();
        let mut delivered = 0usize;
        let result = unsafe {
            dropcat_history_devices(
                path.as_ptr(),
                Some(count),
                (&mut delivered as *mut usize).cast(),
            )
        };
        assert_eq!(result, -3);
        assert_eq!(delivered, 0);
    }

    #[test]
    fn device_id_displays_the_full_fingerprint() {
        let id = DeviceId::from_fingerprint([0xab; 32]);
        assert_eq!(id.to_string(), "ab".repeat(32));
        assert_eq!(id.as_bytes().len(), 32);
    }
}
