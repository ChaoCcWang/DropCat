use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dropcat_storage::{
    Direction as StoredDirection, EndpointTransport, FileKind as StoredFileKind,
    MessageFormat, MessageStatus as StoredMessageStatus, PairingState, ReadState as StoredReadState,
    TimelineKind as StoredTimelineKind, TransferStatus as StoredTransferStatus,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ConnectionCommon, ServerConnection};
use sha2::{Digest, Sha256};

use crate::crypto_session::{EncryptedMessageFrame, MessageAad, MessageCryptoSession, SessionRole};
use crate::diag_log::{log_info, log_warn, short_id};
use crate::file_transfer::{
    available_disk_space, canonicalize_save_dir, is_supported_image_name, sanitize_file_name,
    sniff_image_file, validate_outgoing_regular_file, StagedFileReceiver, MAX_IMAGE_BATCH_BYTES,
    MAX_IMAGE_BYTES,
};
use crate::network_info::{collect_local_exchangeable_endpoints, is_safe_probe_peer_ip};
use crate::pairing::{PairingAbortReason, PairingCandidate, PairingPhase};
use crate::relay_runtime::RelayCandidateSource;
use crate::sas_pairing::{
    EstablishedPairingSas, InitiatorSas, PairingChannelBinding, ResponderSas,
};
use crate::service::{
    CoreService, RECALL_OUTCOME_ALREADY_COMPLETED, RECALL_OUTCOME_APPLIED,
    RECALL_OUTCOME_NOT_FOUND, RECALL_OUTCOME_REJECTED,
};
use crate::tls_identity::{
    build_client_config, build_dynamic_server_config, derive_message_session_from_tls_auto_salt,
    export_tls_secret, extract_authenticated_peer, validate_p256_spki, ExternalP256Signer,
    PeerCertPolicy, TLS_PAIRING_EXPORTER_LABEL,
};
use crate::transport::{ConnectIntent, TransportKind, TransportRegistry, MAX_RELAY_FILE_BYTES};
use crate::wire::{
    decode_formatted_plaintext, encode_formatted_plaintext, encode_frame, file_chunk_prefix, try_decode_buffered_with_limit, EndpointAddr, FileOfferEntry,
    WireFrame, LARGE_FILE_CHUNK_BYTES, LARGE_FILE_CHUNK_MINOR, MAX_FILES_PER_OFFER,
    normalize_markdown_source, FORMATTED_MESSAGE_MINOR, MAX_FILE_CHUNK_BYTES, MAX_MESSAGE_TEXT_BYTES,
};
use crate::{CoreError, DeviceId, MessageId, CRYPTO_PROTOCOL_VERSION};

pub const DEFAULT_LISTEN_PORT: u16 = 47890;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const IO_POLL_SLICE: Duration = Duration::from_millis(40);
const FILE_OFFER_TIMEOUT: Duration = Duration::from_secs(60);
/// 出站文本消息在活跃连接上等待 ACK 的超时阈值；超时后转为 Unknown 以便用户重试（晚到的 ACK 仍可将其推进为 Acknowledged）。
const MESSAGE_ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// 旧连接被新连接替换且仍有未确认文本消息时的最长排空等待时间。
const REPLACED_CONN_PENDING_DRAIN: Duration = Duration::from_millis(1500);
const PROGRESS_PERSIST_INTERVAL_BYTES: u64 = 128 * 1024;
/// 单会话共享：读文件、排队、写入套接字的块合计最多 8 个。
const MAX_QUEUED_FILE_CHUNKS: usize = 8;
const SESSION_WRITE_STALL: Duration = Duration::from_secs(20);
const SESSION_IO_STEPS: usize = 8;
const SESSION_WRITE_SLICE: usize = 64 * 1024;
const AUTO_RECONNECT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// 连续重连失败的退避上限；对端长期离线或已解除配对时避免每 5 秒无限重试。
const AUTO_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(60);
/// 单个设备并发重连尝试上限（避免多网口风暴）。
const MAX_CONCURRENT_RECONNECT_ATTEMPTS: usize = 4;
/// 轻量 mTLS 路径探活单次超时。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// 单个设备同时在途的路径探活并发上限。
const MAX_CONCURRENT_PROBES_PER_PEER: usize = 2;
/// 同一地址的最小探活间隔，防止反复探活。
const MIN_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// 已在中继会话在线时，对尚未验证的局域网候选地址重新探活的间隔。
#[cfg(not(test))]
const RELAY_LAN_REPROBE_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(test)]
const RELAY_LAN_REPROBE_INTERVAL: Duration = Duration::from_millis(150);
/// 在线会话期间检测本机局域网网口列表变化并重发 PeerEndpoints 的周期。
#[cfg(not(test))]
const ENDPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(3);
#[cfg(test)]
const ENDPOINT_REFRESH_INTERVAL: Duration = Duration::from_millis(150);
/// 高优先级通道回退后的防抖冷却窗口，避免弱网震荡。
const DOWNGRADE_UPGRADE_COOLDOWN: Duration = Duration::from_secs(20);
/// 手动切换联通方式的整体等待上限（含 Relay 数据会话建立、TCP 连接与 TLS 1.3 握手）。
const SWITCH_TIMEOUT: Duration = Duration::from_secs(20);
/// 切换成功后的稳定性观察窗：确认新通道没有在握手后立即断开。
const SWITCH_STABILITY_WINDOW: Duration = Duration::from_millis(700);
/// 中继数据会话的确定性发起方等待窗口：仅由设备 ID 较小的一端主动发起，
/// 另一端先等待对端建链，避免双方同时发起造成交叉会话互相拆除。
#[cfg(not(test))]
const RELAY_INITIATOR_GRACE: Duration = Duration::from_millis(2500);
#[cfg(test)]
const RELAY_INITIATOR_GRACE: Duration = Duration::from_millis(300);

pub const ACTIVE_PAIRING_PHASE_IDLE: u8 = 0;
pub const ACTIVE_PAIRING_PHASE_HANDSHAKING: u8 = 1;
pub const ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION: u8 = 2;
pub const ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN: u8 = 3;
pub const ACTIVE_PAIRING_PHASE_COMPLETED: u8 = 4;
pub const ACTIVE_PAIRING_PHASE_FAILED: u8 = 5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivePairingSnapshot {
    pub phase: u8,
    pub attempt_id: u64,
    pub peer_id: String,
    pub peer_name: String,
    pub peer_address: String,
    pub sas_code: String,
    pub local_confirmed: bool,
    pub peer_confirmed: bool,
    pub detail: String,
}

impl Default for ActivePairingSnapshot {
    fn default() -> Self {
        Self {
            phase: ACTIVE_PAIRING_PHASE_IDLE,
            attempt_id: 0,
            peer_id: String::new(),
            peer_name: String::new(),
            peer_address: String::new(),
            sas_code: String::new(),
            local_confirmed: false,
            peer_confirmed: false,
            detail: String::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlinePeerSnapshot {
    pub device_id: String,
    pub display_name: String,
    pub address: String,
    pub transport_kind: TransportKind,
    pub manual_override: bool,
    pub has_active_file_transfer: bool,
    pub markdown_supported: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerPathSnapshot {
    pub transport_kind: TransportKind,
    pub address: String,
    pub verified: bool,
    pub rtt_ms: Option<u32>,
    pub is_active: bool,
}

#[derive(Clone, Debug)]
struct VerifiedLanPath {
    #[allow(dead_code)]
    verified_at_ms: i64,
    rtt_ms: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingUpgradeTarget {
    target_addr: SocketAddr,
    transport_kind: TransportKind,
}

#[derive(Default)]
struct PeerMultipathState {
    verified_lan_paths: HashMap<SocketAddr, VerifiedLanPath>,
    exchanged_lan_paths: HashSet<SocketAddr>,
    last_probe_at: HashMap<SocketAddr, Instant>,
    probing_inflight: HashSet<SocketAddr>,
    last_disconnected_transport: Option<(TransportKind, Instant)>,
    last_downgrade_at: Option<Instant>,
    pending_upgrade: Option<PendingUpgradeTarget>,
}

enum PairingControlCmd {
    ConfirmLocal,
    RejectLocal(u8),
}

struct ActivePairingControl {
    conn_id: u64,
    attempt_id: u64,
    #[allow(dead_code)]
    peer_id: DeviceId,
    #[allow(dead_code)]
    sas: Arc<EstablishedPairingSas>,
    cmd_tx: mpsc::Sender<PairingControlCmd>,
}

#[derive(Default)]
struct ActivePairingStore {
    snapshot: ActivePairingSnapshot,
    control: Option<ActivePairingControl>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingFileOfferItem {
    pub file_id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingFileOfferSnapshot {
    pub request_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub files: Vec<PendingFileOfferItem>,
}

#[derive(Default)]
struct FileChunkBudget {
    state: Mutex<FileChunkBudgetState>,
    available: Condvar,
}

#[derive(Default)]
struct FileChunkBudgetState {
    used: usize,
    closed: bool,
}

impl FileChunkBudget {
    fn acquire(self: &Arc<Self>, item: &OutgoingFileItem) -> Option<FileChunkPermit> {
        let mut state = self.state.lock().ok()?;
        while !state.closed && !item.is_cancelled() {
            if state.used < MAX_QUEUED_FILE_CHUNKS {
                state.used += 1;
                return Some(FileChunkPermit(Arc::clone(self)));
            }
            // 取消标志不受这个锁保护；有界等待也覆盖取消与入睡交叉的情况。
            state = self.available.wait_timeout(state, IO_POLL_SLICE).ok()?.0;
        }
        None
    }

    fn is_closed(&self) -> bool {
        self.state.lock().map_or(true, |state| state.closed)
    }

    fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            self.available.notify_all();
        }
    }
}

struct FileChunkPermit(Arc<FileChunkBudget>);

impl Drop for FileChunkPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.used -= 1;
            self.0.available.notify_one();
        }
    }
}

struct QueuedFrame {
    frame: WireFrame,
    file: Option<QueuedFile>,
}

struct QueuedFile {
    request_cancel: Arc<AtomicBool>,
    file_cancel: Arc<AtomicBool>,
    permit: FileChunkPermit,
}

impl QueuedFile {
    fn cancelled(&self) -> bool {
        self.request_cancel.load(Ordering::Acquire)
            || self.file_cancel.load(Ordering::Acquire)
            || self.permit.0.is_closed()
    }
}

#[derive(Clone)]
struct SessionSender {
    tx: mpsc::Sender<QueuedFrame>,
    wake: Option<Arc<mio::Waker>>,
}

impl SessionSender {
    fn channel(wake: Option<Arc<mio::Waker>>) -> (Self, mpsc::Receiver<QueuedFrame>) {
        let (tx, rx) = mpsc::channel();
        (Self { tx, wake }, rx)
    }

    fn send(&self, frame: WireFrame) -> Result<(), mpsc::SendError<QueuedFrame>> {
        self.enqueue(QueuedFrame { frame, file: None })
    }

    fn enqueue(&self, frame: QueuedFrame) -> Result<(), mpsc::SendError<QueuedFrame>> {
        self.tx.send(frame)?;
        if let Some(wake) = &self.wake {
            let _ = wake.wake();
        }
        Ok(())
    }
}

struct PendingIncomingOffer {
    conn_id: u64,
    request_id_bytes: [u8; 16],
    peer_id: String,
    peer_name: String,
    files: Vec<FileOfferEntry>,
    expires_at: Instant,
}

struct ActiveIncomingFile {
    conn_id: u64,
    peer_id: String,
    save_dir: PathBuf,
    safe_name: String,
    expected_size: u64,
    receiver: Option<StagedFileReceiver>,
    last_persisted_bytes: u64,
}

#[derive(Clone)]
struct OutgoingFileItem {
    file_id: [u8; 16],
    file_id_hex: String,
    path: PathBuf,
    size: u64,
    request_cancel: Arc<AtomicBool>,
    file_cancel: Arc<AtomicBool>,
    confirmed_bytes: u64,
}

impl OutgoingFileItem {
    fn is_cancelled(&self) -> bool {
        self.request_cancel.load(Ordering::Acquire) || self.file_cancel.load(Ordering::Acquire)
    }
}

struct OutgoingFileRequest {
    conn_id: u64,
    peer_id: String,
    files: Vec<OutgoingFileItem>,
    started: bool,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct FileTransferStore {
    pending_offers: HashMap<String, PendingIncomingOffer>,
    /// key: (request_id_hex, file_id_hex)
    active_incoming: HashMap<(String, String), ActiveIncomingFile>,
    outgoing_requests: HashMap<String, OutgoingFileRequest>,
}

struct OnlinePeerEntry {
    conn_id: u64,
    display_name: String,
    remote_addr: String,
    transport_kind: TransportKind,
    manual_override: bool,
    /// Wire minor advertised by the peer; new frames are gated on this value.
    peer_minor: u16,
    outgoing: SessionSender,
    crypto: Arc<Mutex<MessageCryptoSession>>,
    /// Outgoing text messages sent on this connection awaiting MessageAck.
    pending_acks: Arc<Mutex<Vec<(String, Instant)>>>,
}

/// 局域网安全传输运行时：管理统一 TCP/TLS 1.3 监听端口、首次配对通道、已配对重连与在线状态。
pub struct LanRuntime {
    service: Arc<CoreService>,
    local_signer: Arc<dyn ExternalP256Signer>,
    local_id: DeviceId,
    local_spki: Vec<u8>,
    local_name: Mutex<String>,
    listen_port: u16,
    shutdown: Arc<AtomicBool>,
    next_conn_id: AtomicU64,
    listener_thread: Mutex<Option<JoinHandle<()>>>,
    reconnect_thread: Mutex<Option<JoinHandle<()>>>,
    reconnect_inflight: Arc<Mutex<HashSet<String>>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    pairing: Arc<Mutex<ActivePairingStore>>,
    online_peers: Arc<Mutex<HashMap<String, OnlinePeerEntry>>>,
    file_transfers: Arc<Mutex<FileTransferStore>>,
    transport_registry: TransportRegistry,
    peer_paths: Arc<Mutex<HashMap<String, PeerMultipathState>>>,
    relay_candidate_source: Mutex<Option<Arc<dyn RelayCandidateSource>>>,
    /// 本次配对尝试中由 Relay 打开的回环桥接地址（配对终态后主动关闭）。
    relay_pairing_bridges: Mutex<HashSet<SocketAddr>>,
    #[cfg(test)]
    allow_loopback_probe_for_test: Arc<AtomicBool>,
    #[cfg(test)]
    local_endpoints_override_for_test: Arc<Mutex<Option<Vec<EndpointAddr>>>>,
    #[cfg(test)]
    cooldown_override_for_test: Arc<Mutex<Option<Duration>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SwitchOutcome {
    Connected,
    Unreachable,
    TlsFailed,
    PeerRejected,
}

/// 手动切换联通方式失败的原因；FFI 层映射为负整数错误码供各端展示。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportSwitchError {
    /// 参数无效、目标地址非法或该设备尚未配对。
    InvalidTarget,
    /// 局域网安全运行时未启动或正在停止。
    RuntimeUnavailable,
    /// 目标网口 TCP 不可达（对端离线、防火墙拦截或地址已过期）。
    TargetUnreachable,
    /// 双向 TLS 1.3 / 固定 SPKI 身份认证未通过（对端拒绝、已解除配对或证书不匹配）。
    TlsHandshakeFailed,
    /// 当前未连上 Relay，或对端未在 Relay 信令服务器上线。
    RelayUnavailable,
}

impl TransportSwitchError {
    pub fn code(self) -> i32 {
        match self {
            Self::InvalidTarget => -1,
            Self::RuntimeUnavailable => -2,
            Self::TargetUnreachable => -3,
            Self::TlsHandshakeFailed => -4,
            Self::RelayUnavailable => -5,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidTarget => "目标联通方式或地址无效",
            Self::RuntimeUnavailable => "局域网安全运行时尚未启动",
            Self::TargetUnreachable => "目标网口无法连接（对端可能离线或该地址已失效）",
            Self::TlsHandshakeFailed => "安全握手未通过（对端可能已解除配对或拒绝连接）",
            Self::RelayUnavailable => "公网中继未连接，或对端当前未在中继上线",
        }
    }
}

impl From<SwitchOutcome> for TransportSwitchError {
    fn from(outcome: SwitchOutcome) -> Self {
        match outcome {
            SwitchOutcome::Connected => Self::RuntimeUnavailable,
            SwitchOutcome::Unreachable => Self::TargetUnreachable,
            SwitchOutcome::PeerRejected | SwitchOutcome::TlsFailed => Self::TlsHandshakeFailed,
        }
    }
}

struct SwitchOutcomeSender(Option<mpsc::Sender<SwitchOutcome>>);

impl SwitchOutcomeSender {
    fn new(tx: Option<mpsc::Sender<SwitchOutcome>>) -> Self {
        Self(tx)
    }

    fn send(&mut self, outcome: SwitchOutcome) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(outcome);
        }
    }
}

impl Drop for SwitchOutcomeSender {
    fn drop(&mut self) {
        // 任何未显式报告结果的提前返回都视为目标不可达，避免 UI 无限等待。
        if let Some(tx) = self.0.take() {
            let _ = tx.send(SwitchOutcome::Unreachable);
        }
    }
}

impl LanRuntime {
    pub fn start(
        service: Arc<CoreService>,
        local_signer: Arc<dyn ExternalP256Signer>,
        display_name: String,
        preferred_port: u16,
    ) -> Result<Arc<Self>, CoreError> {
        let local_spki = local_signer.spki_der().to_vec();
        validate_p256_spki(&local_spki)?;
        let local_id = crate::tls_identity::device_id_from_p256_spki(&local_spki)?;
        let clean_name = if display_name.trim().is_empty() {
            "抛猫设备".to_owned()
        } else {
            display_name.trim().to_owned()
        };

        let listener = bind_listener(preferred_port).map_err(|_| CoreError::Unavailable)?;
        let listen_port = listener
            .local_addr()
            .map_err(|_| CoreError::Unavailable)?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|_| CoreError::Unavailable)?;

        let runtime = Arc::new(Self {
            service,
            local_signer,
            local_id,
            local_spki,
            local_name: Mutex::new(clean_name),
            listen_port,
            shutdown: Arc::new(AtomicBool::new(false)),
            next_conn_id: AtomicU64::new(1),
            listener_thread: Mutex::new(None),
            reconnect_thread: Mutex::new(None),
            reconnect_inflight: Arc::new(Mutex::new(HashSet::new())),
            workers: Arc::new(Mutex::new(Vec::new())),
            pairing: Arc::new(Mutex::new(ActivePairingStore::default())),
            online_peers: Arc::new(Mutex::new(HashMap::new())),
            file_transfers: Arc::new(Mutex::new(FileTransferStore::default())),
            transport_registry: TransportRegistry::new(),
            peer_paths: Arc::new(Mutex::new(HashMap::new())),
            relay_candidate_source: Mutex::new(None),
            relay_pairing_bridges: Mutex::new(HashSet::new()),
            #[cfg(test)]
            allow_loopback_probe_for_test: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            local_endpoints_override_for_test: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            cooldown_override_for_test: Arc::new(Mutex::new(None)),
        });

        let _ = runtime.service.mark_all_pending_messages_unknown();

        let accept_rt = Arc::clone(&runtime);
        let handle = thread::Builder::new()
            .name("dropcat-lan-accept".into())
            .spawn(move || accept_loop(&accept_rt, listener))
            .map_err(|_| CoreError::Unavailable)?;

        *runtime
            .listener_thread
            .lock()
            .expect("listener_thread mutex") = Some(handle);

        // 启动上线周知与自动重连线程：启动后立即向所有已配对历史设备发起固定 SPKI 重连。
        let reconnect_rt = Arc::clone(&runtime);
        let reconnect_handle = thread::Builder::new()
            .name("dropcat-lan-reconnect".into())
            .spawn(move || auto_reconnect_loop(&reconnect_rt))
            .map_err(|_| CoreError::Unavailable)?;
        *runtime
            .reconnect_thread
            .lock()
            .expect("reconnect_thread mutex") = Some(reconnect_handle);

        log_info(
            "lan",
            format!(
                "局域网 TLS 1.3 运行时已启动：port={}, local_id={}",
                listen_port,
                short_id(&local_id.to_string())
            ),
        );
        Ok(runtime)
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port
    }

    pub fn transport_registry(&self) -> TransportRegistry {
        self.transport_registry.clone()
    }

    /// 绑定或解绑 Relay 候选来源；Relay 候选仅在局域网直连候选全部失败后参与兜底重连。
    pub fn set_relay_candidate_source(&self, source: Option<Arc<dyn RelayCandidateSource>>) {
        if let Ok(mut guard) = self.relay_candidate_source.lock() {
            *guard = source;
        }
    }

    pub fn local_device_id(&self) -> DeviceId {
        self.local_id
    }

    pub fn set_display_name(&self, name: String) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut changed = false;
        if let Ok(mut guard) = self.local_name.lock() {
            if guard.as_str() != trimmed {
                *guard = trimmed.to_owned();
                changed = true;
            }
        }
        if !changed {
            return;
        }
        // 立即向所有已在线对端推送最新展示名称（复用 SessionHello 帧，旧版本客户端会安全忽略）。
        let new_name = self.display_name();
        if let Ok(peers) = self.online_peers.lock() {
            for entry in peers.values() {
                let _ = entry.outgoing.send(WireFrame::SessionHello {
                    display_name: new_name.clone(),
                    listen_port: self.listen_port,
                    connect_intent: ConnectIntent::Normal,
                });
            }
        }
        log_info(
            "lan",
            format!("本机展示名称已更新并推送在线对端：name={new_name}"),
        );
        let _ = self.service.notify_change();
    }

    fn display_name(&self) -> String {
        self.local_name
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "抛猫设备".to_owned())
    }

    /// 停止监听与全部工作线程，并同步 join；返回后保证不再触发任何外部签名回调。
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.pairing.lock() {
            guard.control = None;
        }
        if let Ok(mut peers) = self.online_peers.lock() {
            peers.clear();
        }
        if let Ok(mut guard) = self.listener_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self.reconnect_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        log_info(
            "lan",
            format!("局域网运行时已停止：port={}", self.listen_port),
        );
        loop {
            let batch = {
                let Ok(mut workers) = self.workers.lock() else {
                    break;
                };
                std::mem::take(&mut *workers)
            };
            if batch.is_empty() {
                break;
            }
            for handle in batch {
                let _ = handle.join();
            }
        }
    }

    pub fn active_pairing_snapshot(&self) -> ActivePairingSnapshot {
        self.pairing
            .lock()
            .map(|g| g.snapshot.clone())
            .unwrap_or_default()
    }

    pub fn clear_finished_pairing_snapshot(&self) {
        if let Ok(mut guard) = self.pairing.lock() {
            if matches!(
                guard.snapshot.phase,
                ACTIVE_PAIRING_PHASE_COMPLETED | ACTIVE_PAIRING_PHASE_FAILED
            ) {
                guard.snapshot = ActivePairingSnapshot::default();
                let _ = self.service.notify_change();
            }
        }
    }

    pub fn abort_active_pairing_due_to_mode_exit(&self) {
        if let Ok(guard) = self.pairing.lock() {
            if let Some(ctrl) = guard.control.as_ref() {
                let _ = ctrl.cmd_tx.send(PairingControlCmd::RejectLocal(2));
            }
        }
    }

    /// 发起首次配对（要求本地处于有效配对模式）。
    pub fn connect_pairing(self: &Arc<Self>, addr: SocketAddr) -> Result<(), CoreError> {
        self.connect_pairing_candidates(vec![addr])
    }

    /// 依次尝试多个候选地址的首次配对：某个地址 TCP 连接失败时自动改用下一个，
    /// 避免 Bonjour 解析出的首选地址（例如链路本地地址）不可达时直接配对失败。
    pub fn connect_pairing_candidates(
        self: &Arc<Self>,
        addrs: Vec<SocketAddr>,
    ) -> Result<(), CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        if !self.service.is_pairing_mode_active_now() {
            return Err(CoreError::InvalidInput);
        }
        let mut candidates: Vec<SocketAddr> = Vec::new();
        for addr in addrs {
            if addr.ip().is_unspecified() {
                continue;
            }
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
        if candidates.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        {
            let mut guard = self.pairing.lock().map_err(|_| CoreError::Unavailable)?;
            if matches!(
                guard.snapshot.phase,
                ACTIVE_PAIRING_PHASE_HANDSHAKING
                    | ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                    | ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN
            ) || guard.control.is_some()
            {
                return Err(CoreError::InvalidInput);
            }
            let detail = if candidates.len() > 1 {
                format!(
                    "正在建立安全配对通道（共 {} 个候选地址）…",
                    candidates.len()
                )
            } else {
                "正在建立安全配对通道…".to_owned()
            };
            guard.snapshot = ActivePairingSnapshot {
                phase: ACTIVE_PAIRING_PHASE_HANDSHAKING,
                attempt_id: 0,
                peer_id: String::new(),
                peer_name: String::new(),
                peer_address: candidates[0].to_string(),
                sas_code: String::new(),
                local_confirmed: false,
                peer_confirmed: false,
                detail,
            };
        }
        let _ = self.service.notify_change();

        let rt = Arc::clone(self);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.spawn_worker("dropcat-pair-out", move || {
            run_outbound_pairing(&rt, conn_id, candidates);
            // 配对流程无论成功、失败还是被取消都已终结，主动关闭经 Relay 建立的配对桥接。
            rt.finish_relay_pairing_bridges();
        })
    }

    /// 通过 Relay 回环桥接向配对模式候选（16 位前缀）发起首次配对。
    ///
    /// 复用既有双向 TLS 1.3 + SAS 配对状态机；配对终态后主动关闭中继数据会话。
    pub fn connect_pairing_via_relay(
        self: &Arc<Self>,
        target_prefix: &str,
    ) -> Result<(), CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        if !self.service.is_pairing_mode_active_now() {
            return Err(CoreError::InvalidInput);
        }
        let source = self
            .relay_candidate_source
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or(CoreError::Unavailable)?;
        let bridge_addr = source.open_pairing_bridge(target_prefix)?;
        if let Ok(mut guard) = self.relay_pairing_bridges.lock() {
            guard.insert(bridge_addr);
        }
        match self.connect_pairing_candidates(vec![bridge_addr]) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.close_relay_pairing_bridge(bridge_addr);
                Err(err)
            }
        }
    }

    fn is_relay_pairing_bridge(&self, addr: SocketAddr) -> bool {
        self.relay_pairing_bridges
            .lock()
            .map(|g| g.contains(&addr))
            .unwrap_or(false)
    }

    fn close_relay_pairing_bridge(&self, addr: SocketAddr) {
        let known = self
            .relay_pairing_bridges
            .lock()
            .map(|mut g| g.remove(&addr))
            .unwrap_or(false);
        if !known {
            return;
        }
        if let Some(source) = self
            .relay_candidate_source
            .lock()
            .ok()
            .and_then(|g| g.clone())
        {
            source.close_pairing_bridge(addr);
        }
    }

    fn finish_relay_pairing_bridges(&self) {
        let addrs: Vec<SocketAddr> = self
            .relay_pairing_bridges
            .lock()
            .map(|mut g| g.drain().collect())
            .unwrap_or_default();
        if addrs.is_empty() {
            return;
        }
        if let Some(source) = self
            .relay_candidate_source
            .lock()
            .ok()
            .and_then(|g| g.clone())
        {
            for addr in addrs {
                source.close_pairing_bridge(addr);
            }
        }
    }

    /// 本地用户确认短码一致。
    pub fn confirm_active_pairing(&self, attempt_id: u64) -> Result<(), CoreError> {
        let guard = self.pairing.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(ctrl) = guard.control.as_ref() else {
            return Err(CoreError::InvalidInput);
        };
        if ctrl.attempt_id != attempt_id {
            return Err(CoreError::InvalidInput);
        }
        ctrl.cmd_tx
            .send(PairingControlCmd::ConfirmLocal)
            .map_err(|_| CoreError::Unavailable)
    }

    /// 本地用户拒绝或取消本次配对。
    pub fn reject_active_pairing(&self, attempt_id: u64) -> Result<(), CoreError> {
        let guard = self.pairing.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(ctrl) = guard.control.as_ref() else {
            return Err(CoreError::InvalidInput);
        };
        if ctrl.attempt_id != attempt_id {
            return Err(CoreError::InvalidInput);
        }
        ctrl.cmd_tx
            .send(PairingControlCmd::RejectLocal(1))
            .map_err(|_| CoreError::Unavailable)
    }

    /// 向已配对（`Available`）设备发起严格固定 SPKI 的双向 TLS 1.3 重连（使用缓存的多条网口端点并发尝试）。
    pub fn connect_paired_auto(self: &Arc<Self>, peer_id: DeviceId) -> Result<(), CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        let peer_id_str = peer_id.to_string();
        let Some(stored) = self.service.stored_device(&peer_id_str)? else {
            return Err(CoreError::InvalidInput);
        };
        if stored.pairing_state != PairingState::Available {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let expected_spki = stored.public_key;
        validate_p256_spki(&expected_spki)?;
        let plan =
            plan_reconnect_candidates(self, &peer_id_str, stored.last_known_address.as_deref());
        if plan.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        spawn_reconnect_plan(self, peer_id, expected_spki, plan, ConnectIntent::Normal)
    }

    /// 向已配对（`Available`）设备发起严格固定 SPKI 的双向 TLS 1.3 重连。
    pub fn connect_paired(
        self: &Arc<Self>,
        peer_id: DeviceId,
        addr: SocketAddr,
    ) -> Result<(), CoreError> {
        self.connect_paired_with_intent(peer_id, addr, ConnectIntent::Normal)
    }

    /// 手动切换已配对设备的联通方式：同步执行建链与双向 TLS 1.3 认证，成功后才返回。
    /// 该切换仅当前会话生效，并锁定通道阻止自动回切，直到该会话断开。
    pub fn switch_peer_transport(
        self: &Arc<Self>,
        peer_id: DeviceId,
        transport_kind: TransportKind,
        target: &str,
    ) -> Result<(), TransportSwitchError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(TransportSwitchError::RuntimeUnavailable);
        }
        let peer_key = peer_id.to_string();
        let Some(stored) = self
            .service
            .stored_device(&peer_key)
            .map_err(|_| TransportSwitchError::RuntimeUnavailable)?
        else {
            return Err(TransportSwitchError::InvalidTarget);
        };
        if stored.pairing_state != PairingState::Available {
            return Err(TransportSwitchError::InvalidTarget);
        }
        let expected_spki = stored.public_key;
        validate_p256_spki(&expected_spki).map_err(|_| TransportSwitchError::InvalidTarget)?;

        let addr = match transport_kind {
            TransportKind::Relay => {
                let label = target.trim();
                if !label.is_empty() && !label.eq_ignore_ascii_case("relay") {
                    return Err(TransportSwitchError::InvalidTarget);
                }
                let source = self
                    .relay_candidate_source
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .ok_or(TransportSwitchError::RelayUnavailable)?;
                if !source.is_peer_online(&peer_key) {
                    return Err(TransportSwitchError::RelayUnavailable);
                }
                source
                    .open_data_bridge(&peer_key)
                    .map_err(|_| TransportSwitchError::RelayUnavailable)?
            }
            TransportKind::Awdl | TransportKind::Lan => {
                let parsed = target
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| TransportSwitchError::InvalidTarget)?;
                if parsed.port() == 0
                    || (parsed.ip().is_loopback() && parsed.port() == self.listen_port)
                {
                    return Err(TransportSwitchError::InvalidTarget);
                }
                if transport_kind == TransportKind::Awdl && parsed.ip().is_loopback() {
                    self.transport_registry.register(
                        parsed.port(),
                        TransportKind::Awdl,
                        Some(peer_key.clone()),
                    );
                }
                parsed
            }
        };

        let (outcome_tx, outcome_rx) = mpsc::channel::<SwitchOutcome>();
        let rt = Arc::clone(self);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let switch_kind = transport_kind;
        self.spawn_worker("dropcat-switch-out", move || {
            run_outbound_paired(
                &rt,
                conn_id,
                peer_id,
                expected_spki,
                addr,
                ConnectIntent::ManualSwitch,
                None,
                None,
                Some(outcome_tx),
            );
        })
        .map_err(|_| TransportSwitchError::RuntimeUnavailable)?;

        let result = match outcome_rx.recv_timeout(SWITCH_TIMEOUT) {
            Ok(SwitchOutcome::Connected) => {
                // 短暂稳定性观察窗：防止“握手成功但随即断开”被当成切换成功。
                thread::sleep(SWITCH_STABILITY_WINDOW);
                let still_active = self
                    .online_peers
                    .lock()
                    .ok()
                    .and_then(|g| {
                        g.get(&peer_key)
                            .map(|e| e.conn_id == conn_id && e.transport_kind == switch_kind)
                    })
                    .unwrap_or(false);
                if still_active {
                    Ok(())
                } else {
                    Err(TransportSwitchError::TargetUnreachable)
                }
            }
            Ok(other) => Err(other.into()),
            Err(_) => Err(TransportSwitchError::TargetUnreachable),
        };
        if result.is_err() && switch_kind == TransportKind::Lan {
            // 失败的目标网口立即从“已验证可达”列表中移除，避免 UI 继续展示过期状态。
            if let Ok(mut map) = self.peer_paths.lock() {
                if let Some(state) = map.get_mut(&peer_key) {
                    state.verified_lan_paths.remove(&addr);
                    state.last_probe_at.remove(&addr);
                }
            }
        }
        let _ = self.service.notify_change();
        result
    }

    /// 向已配对设备按指定连接意图发起双向 TLS 1.3 连接（常规重连或手动切换通道）。
    pub fn connect_paired_with_intent(
        self: &Arc<Self>,
        peer_id: DeviceId,
        addr: SocketAddr,
        intent: ConnectIntent,
    ) -> Result<(), CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        // 指向本机自身监听端口的回环地址只可能来自桥接持久化，绝不能作为对端地址发起连接。
        if addr.ip().is_loopback() && addr.port() == self.listen_port {
            log_warn("lan", format!("拒绝指向本机监听端口的回环重连地址：{addr}"));
            return Err(CoreError::InvalidInput);
        }
        let peer_id_str = peer_id.to_string();
        let Some(stored) = self.service.stored_device(&peer_id_str)? else {
            return Err(CoreError::InvalidInput);
        };
        if stored.pairing_state != PairingState::Available {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let expected_spki = stored.public_key;
        validate_p256_spki(&expected_spki)?;

        // 手动切换通道不与离线自动重连互斥；常规重连则保持单设备去重。
        if intent == ConnectIntent::ManualSwitch {
            let rt = Arc::clone(self);
            let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
            return self.spawn_worker("dropcat-switch-out", move || {
                run_outbound_paired(
                    &rt,
                    conn_id,
                    peer_id,
                    expected_spki,
                    addr,
                    intent,
                    None,
                    None,
                    None,
                );
            });
        }

        spawn_concurrent_reconnect(self, peer_id, expected_spki, vec![addr], intent)
    }

    /// 尝试按严格优先级（AWDL > LAN > Relay）自动升级已在线设备的通道。
    /// 若当前会话已被用户手动锁定、目标优先级不高于现状，直接返回 `Ok(false)`；
    /// 若处于回退冷却期或有进行中的文件传输，则挂起为 `pending_upgrade`，待条件满足后自动执行并返回 `Ok(false)`；
    /// 若立即发起升级连接，返回 `Ok(true)`。
    pub fn request_auto_upgrade(
        self: &Arc<Self>,
        peer_id: DeviceId,
        target_addr: SocketAddr,
    ) -> Result<bool, CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        if target_addr.ip().is_loopback() && target_addr.port() == self.listen_port {
            return Err(CoreError::InvalidInput);
        }
        let peer_key = peer_id.to_string();
        let target_kind = self.transport_registry.classify_peer_addr(target_addr);
        let Some((current_kind, manual_override)) = self.online_peers.lock().ok().and_then(|g| {
            g.get(&peer_key)
                .map(|e| (e.transport_kind, e.manual_override))
        }) else {
            return Ok(false);
        };
        if manual_override || !target_kind.is_higher_priority_than(current_kind) {
            return Ok(false);
        }

        let cooldown = effective_upgrade_cooldown(self);
        let in_cooldown = self
            .peer_paths
            .lock()
            .ok()
            .and_then(|m| m.get(&peer_key).and_then(|s| s.last_downgrade_at))
            .is_some_and(|t| t.elapsed() < cooldown);
        let transferring = self.has_active_file_transfer(&peer_key);

        if in_cooldown || transferring {
            if let Ok(mut map) = self.peer_paths.lock() {
                let state = map.entry(peer_key.clone()).or_default();
                let should_replace_pending = state
                    .pending_upgrade
                    .as_ref()
                    .map(|p| target_kind.priority() >= p.transport_kind.priority())
                    .unwrap_or(true);
                if should_replace_pending {
                    state.pending_upgrade = Some(PendingUpgradeTarget {
                        target_addr,
                        transport_kind: target_kind,
                    });
                }
            }
            log_info(
                "lan",
                format!(
                    "延后自动升级通道：peer={}, target={:?}, transferring={transferring}, in_cooldown={in_cooldown}",
                    short_id(&peer_key),
                    target_kind
                ),
            );
            return Ok(false);
        }

        let Some(stored) = self.service.stored_device(&peer_key)? else {
            return Err(CoreError::InvalidInput);
        };
        if stored.pairing_state != PairingState::Available {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let expected_spki = stored.public_key;
        validate_p256_spki(&expected_spki)?;

        if let Ok(mut map) = self.peer_paths.lock() {
            if let Some(state) = map.get_mut(&peer_key) {
                state.pending_upgrade = None;
            }
        }
        let rt = Arc::clone(self);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.spawn_worker("dropcat-auto-upgrade", move || {
            run_outbound_paired(
                &rt,
                conn_id,
                peer_id,
                expected_spki,
                target_addr,
                ConnectIntent::Normal,
                None,
                None,
                None,
            );
        })?;
        Ok(true)
    }

    /// Feature level introduced with wire minor 1: read receipts, recall and image messages.
    pub const CHAT_EXTENSION_MINOR: u16 = 1;

    fn peer_supports_chat_extensions(&self, peer_id: &str) -> bool {
        self.online_peers
            .lock()
            .ok()
            .and_then(|guard| guard.get(peer_id).map(|entry| entry.peer_minor))
            .is_some_and(|minor| minor >= Self::CHAT_EXTENSION_MINOR)
    }

    /// 是否已确认对端支持本版本的聊天扩展帧。
    pub fn peer_chat_extensions_supported(&self, peer_id: &str) -> bool {
        self.peer_supports_chat_extensions(peer_id)
    }

    pub fn has_active_file_transfer(&self, peer_id: &str) -> bool {
        let Ok(ft) = self.file_transfers.lock() else {
            return false;
        };
        ft.pending_offers.values().any(|o| o.peer_id == peer_id)
            || ft.active_incoming.values().any(|a| a.peer_id == peer_id)
            || ft.outgoing_requests.values().any(|r| r.peer_id == peer_id)
    }

    pub fn online_peers(&self) -> Vec<OnlinePeerSnapshot> {
        let Ok(guard) = self.online_peers.lock() else {
            return Vec::new();
        };
        let entries: Vec<_> = guard
            .iter()
            .map(|(id, entry)| {
                (
                    id.clone(),
                    entry.display_name.clone(),
                    entry.remote_addr.clone(),
                    entry.transport_kind,
                    entry.manual_override,
                    entry.peer_minor >= FORMATTED_MESSAGE_MINOR,
                )
            })
            .collect();
        drop(guard);
        let mut items: Vec<_> = entries
            .into_iter()
            .map(
                |(device_id, display_name, address, transport_kind, manual_override, markdown_supported)| {
                    let has_active_file_transfer = self.has_active_file_transfer(&device_id);
                    OnlinePeerSnapshot {
                        device_id,
                        display_name,
                        address,
                        transport_kind,
                        manual_override,
                        has_active_file_transfer,
                        markdown_supported,
                    }
                },
            )
            .collect();
        items.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        items
    }

    /// 返回指定设备的当前活跃通道与所有已验证/缓存备选路径（严格按 AWDL > LAN > Relay 与 RTT 排序）。
    pub fn peer_paths(&self, peer_id: &str) -> Vec<PeerPathSnapshot> {
        let active_info = self.online_peers.lock().ok().and_then(|g| {
            g.get(peer_id)
                .map(|e| (e.transport_kind, e.remote_addr.clone()))
        });
        let mut by_key: HashMap<(TransportKind, String), PeerPathSnapshot> = HashMap::new();

        if let Some((kind, ref addr)) = active_info {
            let key_addr = match kind {
                TransportKind::Awdl => "awdl".to_owned(),
                TransportKind::Relay => "relay".to_owned(),
                TransportKind::Lan => addr.clone(),
            };
            by_key.insert(
                (kind, key_addr.clone()),
                PeerPathSnapshot {
                    transport_kind: kind,
                    address: key_addr,
                    verified: true,
                    rtt_ms: None,
                    is_active: true,
                },
            );
        }

        if let Ok(paths_guard) = self.peer_paths.lock() {
            if let Some(state) = paths_guard.get(peer_id) {
                for (sock, info) in &state.verified_lan_paths {
                    let addr = sock.to_string();
                    let is_active = active_info
                        .as_ref()
                        .is_some_and(|(k, a)| *k == TransportKind::Lan && a == &addr);
                    by_key
                        .entry((TransportKind::Lan, addr.clone()))
                        .and_modify(|existing| {
                            existing.verified = true;
                            existing.rtt_ms = Some(info.rtt_ms);
                            if is_active {
                                existing.is_active = true;
                            }
                        })
                        .or_insert(PeerPathSnapshot {
                            transport_kind: TransportKind::Lan,
                            address: addr,
                            verified: true,
                            rtt_ms: Some(info.rtt_ms),
                            is_active,
                        });
                }
            }
        }

        // Relay 路径的可用性取决于对端当前是否仍在 Relay 信令服务器上线，而不是历史探测时间。
        let relay_peer_online = self
            .relay_candidate_source
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(|source| source.is_peer_online(peer_id))
            .unwrap_or(false);

        if let Ok(stored) = self.service.list_device_endpoints(peer_id) {
            for ep in stored {
                let kind = match ep.transport_kind {
                    EndpointTransport::Awdl => TransportKind::Awdl,
                    EndpointTransport::Lan => TransportKind::Lan,
                    EndpointTransport::Relay => TransportKind::Relay,
                };
                let key_addr = match kind {
                    TransportKind::Awdl => "awdl".to_owned(),
                    TransportKind::Relay => "relay".to_owned(),
                    TransportKind::Lan => ep.address.clone(),
                };
                let is_active = active_info.as_ref().is_some_and(|(k, a)| match *k {
                    TransportKind::Awdl => kind == TransportKind::Awdl,
                    TransportKind::Relay => kind == TransportKind::Relay,
                    TransportKind::Lan => kind == TransportKind::Lan && a == &key_addr,
                });
                // 只有本次会话内真正探活/建链成功的路径才算“已验证可达”，
                // 绝不能用 SQLite 中上次会话的 last_verified_ms 冒充当前可达性。
                let verified = match kind {
                    TransportKind::Lan => {
                        is_active || by_key.contains_key(&(TransportKind::Lan, key_addr.clone()))
                    }
                    TransportKind::Relay => relay_peer_online || is_active,
                    TransportKind::Awdl => is_active,
                };
                // 历史 AWDL / Relay 端点若当前既不活跃、也不在线，不应出现在可切换列表中；
                // 历史 LAN 网口若未在本会话探活成功，保留为“缓存网口”（verified = false）。
                // 历史缓存端点（含局域网缓存 IP）若当前既未探活成功也不活跃，不再展示。
                if !verified && !is_active {
                    continue;
                }
                let rtt_ms = if matches!(kind, TransportKind::Lan) {
                    ep.last_rtt_ms.and_then(|v| u32::try_from(v).ok())
                } else {
                    None
                };
                by_key
                    .entry((kind, key_addr.clone()))
                    .and_modify(|existing| {
                        existing.verified |= verified;
                        if existing.rtt_ms.is_none() {
                            existing.rtt_ms = rtt_ms;
                        }
                        existing.is_active |= is_active;
                    })
                    .or_insert(PeerPathSnapshot {
                        transport_kind: kind,
                        address: key_addr,
                        verified,
                        rtt_ms,
                        is_active,
                    });
            }
        }

        // 对端仍在 Relay 上线时，即使本地尚无历史记录，也应提供可切换的中继通道。
        if relay_peer_online && !by_key.contains_key(&(TransportKind::Relay, "relay".to_owned())) {
            let already_active_on_relay = active_info
                .as_ref()
                .is_some_and(|(kind, _)| *kind == TransportKind::Relay);
            if !already_active_on_relay {
                by_key.insert(
                    (TransportKind::Relay, "relay".to_owned()),
                    PeerPathSnapshot {
                        transport_kind: TransportKind::Relay,
                        address: "relay".to_owned(),
                        verified: true,
                        rtt_ms: None,
                        is_active: false,
                    },
                );
            }
        }

        let mut list: Vec<PeerPathSnapshot> = by_key.into_values().collect();
        list.sort_by(|a, b| {
            b.transport_kind
                .priority()
                .cmp(&a.transport_kind.priority())
                .then_with(|| b.is_active.cmp(&a.is_active))
                .then_with(|| b.verified.cmp(&a.verified))
                .then_with(|| {
                    a.rtt_ms
                        .unwrap_or(u32::MAX)
                        .cmp(&b.rtt_ms.unwrap_or(u32::MAX))
                })
                .then_with(|| a.address.cmp(&b.address))
        });
        list
    }

    pub fn disconnect_and_unpair(&self, peer_id: &str) -> Result<crate::EventSequence, CoreError> {
        // 对端在线时先送出“已解除配对”通知，让对方立即同步解除（保留历史），再断开连接。
        let notified = if let Ok(peers) = self.online_peers.lock() {
            peers
                .get(peer_id)
                .map(|entry| {
                    entry
                        .outgoing
                        .send(WireFrame::PairingRevoked { reason_code: 1 })
                        .is_ok()
                })
                .unwrap_or(false)
        } else {
            false
        };
        if notified {
            // 给会话线程一个轮询周期把通知写出，再移除在线记录。
            thread::sleep(Duration::from_millis(150));
        }
        if let Ok(mut guard) = self.online_peers.lock() {
            guard.remove(peer_id);
        }
        let _ = self
            .service
            .mark_pending_messages_unknown(&self.local_id.to_string(), peer_id);
        self.service.unpair_device(peer_id)
    }

    /// 向已认证在线设备发送经每连接 AEAD 二次加密的文字消息；离线设备直接拒绝（不提供离线队列）。
    /// 返回生成的 32 位十六进制 `message_id`。
    pub fn send_text_message(&self, peer_id: &str, text: &str) -> Result<String, CoreError> {
        self.send_message_with_format(peer_id, text, MessageFormat::Plain)
    }

    pub fn send_message_with_format(
        &self,
        peer_id: &str,
        text: &str,
        format: MessageFormat,
    ) -> Result<String, CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        let normalized;
        let text = if format == MessageFormat::Markdown {
            normalized = normalize_markdown_source(text);
            normalized.as_ref()
        } else {
            text
        };
        if text.is_empty() || text.len() > MAX_MESSAGE_TEXT_BYTES
            || (format == MessageFormat::Markdown && text.trim().is_empty())
        {
            return Err(CoreError::InvalidInput);
        }
        let (outgoing, crypto, pending_acks, peer_minor) = {
            let guard = self
                .online_peers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            let Some(entry) = guard.get(peer_id) else {
                return Err(CoreError::Unavailable);
            };
            (
                entry.outgoing.clone(),
                Arc::clone(&entry.crypto),
                Arc::clone(&entry.pending_acks),
                entry.peer_minor,
            )
        };

        let msg_id_bytes = generate_message_id_bytes()?;
        let msg_id_hex = hex_encode_16(&msg_id_bytes);
        let created_at_ms = current_unix_millis();
        let sender_hex = self.local_id.to_string();

        self.service.prepare_outgoing_message_with_format(
            &sender_hex,
            peer_id,
            &msg_id_hex,
            text,
            created_at_ms,
            format,
        )?;

        if let Ok(mut pending) = pending_acks.lock() {
            pending.push((msg_id_hex.clone(), Instant::now()));
        }

        let send_result = (|| {
            let mut session = crypto.lock().map_err(|_| CoreError::Unavailable)?;
            let frame = encrypt_chat_message(&mut session, msg_id_bytes, created_at_ms, text, format, peer_minor)?;
            outgoing.send(frame).map_err(|_| CoreError::Unavailable)
        })();

        if let Err(err) = send_result {
            if let Ok(mut pending) = pending_acks.lock() {
                pending.retain(|(id, _)| id != &msg_id_hex);
            }
            let _ = self.service.mark_outgoing_message_status(
                &sender_hex,
                &msg_id_hex,
                StoredMessageStatus::Failed,
            );
            return Err(err);
        }
        Ok(msg_id_hex)
    }

    /// 对处于 Failed/Unknown 状态的历史出站消息沿用原 `message_id` 发起幂等重试；
    /// 始终在当前连接加密上下文中分配全新单调序号与 nonce，绝不复用旧 nonce。
    pub fn retry_text_message(&self, peer_id: &str, message_id_hex: &str) -> Result<(), CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        let msg_id_bytes = parse_message_id_hex(message_id_hex)?;
        let (outgoing, crypto, pending_acks, peer_minor) = {
            let guard = self
                .online_peers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            let Some(entry) = guard.get(peer_id) else {
                return Err(CoreError::Unavailable);
            };
            (
                entry.outgoing.clone(),
                Arc::clone(&entry.crypto),
                Arc::clone(&entry.pending_acks),
                entry.peer_minor,
            )
        };

        let sender_hex = self.local_id.to_string();
        let (msg, _) = self
            .service
            .prepare_retry_message(&sender_hex, peer_id, message_id_hex)?;

        if let Ok(mut pending) = pending_acks.lock() {
            pending.retain(|(id, _)| id != message_id_hex);
            pending.push((message_id_hex.to_owned(), Instant::now()));
        }

        let send_result = (|| {
            let mut session = crypto.lock().map_err(|_| CoreError::Unavailable)?;
            let frame = encrypt_chat_message(&mut session, msg_id_bytes, msg.created_at, &msg.text, msg.format, peer_minor)?;
            outgoing.send(frame).map_err(|_| CoreError::Unavailable)
        })();

        if let Err(err) = send_result {
            if let Ok(mut pending) = pending_acks.lock() {
                pending.retain(|(id, _)| id != message_id_hex);
            }
            let _ = self.service.mark_outgoing_message_status(
                &sender_hex,
                message_id_hex,
                StoredMessageStatus::Failed,
            );
            return Err(err);
        }
        Ok(())
    }

    /// Persists the receiver's read watermark and, when the peer supports the
    /// extension, sends a read receipt immediately.
    pub fn mark_conversation_read(
        &self,
        peer_id: &str,
    ) -> Result<Option<StoredReadState>, CoreError> {
        let now_ms = current_unix_millis();
        let state = self.service.mark_conversation_read(peer_id, now_ms)?;
        if let Some(state) = &state {
            self.send_read_receipt_if_supported(peer_id, state);
        }
        Ok(state)
    }

    fn send_read_receipt_if_supported(&self, peer_id: &str, state: &StoredReadState) {
        if !self.peer_supports_chat_extensions(peer_id) {
            return;
        }
        let Ok(target_id) = parse_message_id_hex(&state.last_read_id) else {
            return;
        };
        let kind = match state.last_read_kind {
            StoredTimelineKind::Message => 1,
            StoredTimelineKind::File => 2,
        };
        let outgoing = self
            .online_peers
            .lock()
            .ok()
            .and_then(|guard| guard.get(peer_id).map(|entry| entry.outgoing.clone()));
        if let Some(outgoing) = outgoing {
            let _ = outgoing.send(WireFrame::ReadReceipt {
                created_at_ms: state.last_read_created_at,
                kind,
                target_id,
                read_at_ms: state.updated_at,
            });
        }
    }

    /// Re-sends the persisted read watermark after a connection is established.
    fn send_stored_read_receipt_on_connect(&self, peer_id: &str) {
        if !self.peer_supports_chat_extensions(peer_id) {
            return;
        }
        if let Ok(Some(state)) = self.service.read_state_for_peer(peer_id) {
            self.send_read_receipt_if_supported(peer_id, &state);
        }
    }

    fn send_recall_frame(
        &self,
        peer_id: &str,
        target_kind: u8,
        target_id_hex: &str,
    ) -> Result<(), CoreError> {
        let target_id = parse_message_id_hex(target_id_hex)?;
        let outgoing = self
            .online_peers
            .lock()
            .map_err(|_| CoreError::Unavailable)?
            .get(peer_id)
            .map(|entry| entry.outgoing.clone())
            .ok_or(CoreError::Unavailable)?;
        outgoing
            .send(WireFrame::Recall {
                target_kind,
                target_id,
            })
            .map_err(|_| CoreError::Unavailable)
    }

    /// 撤回自己的文本消息。仅已确认消息可撤回，且对端必须支持扩展帧。
    pub fn recall_message(&self, peer_id: &str, message_id_hex: &str) -> Result<(), CoreError> {
        if !self.peer_supports_chat_extensions(peer_id) {
            return Err(CoreError::InvalidInput);
        }
        let now_ms = current_unix_millis();
        self.service
            .recall_message(peer_id, message_id_hex, now_ms)?;
        self.send_recall_frame(peer_id, 1, message_id_hex)
    }

    /// 撤回/取消图片或文件。传输中的文件按整批未完成文件取消；已完成图片只隐藏。
    pub fn recall_file(&self, peer_id: &str, file_id_hex: &str) -> Result<(), CoreError> {
        if !self.peer_supports_chat_extensions(peer_id) {
            return Err(CoreError::InvalidInput);
        }
        let file = self.service.file_for_peer(peer_id, file_id_hex)?;
        let now_ms = current_unix_millis();
        if file.status == StoredTransferStatus::Completed {
            if file.kind == StoredFileKind::File {
                return Err(CoreError::InvalidInput);
            }
            self.service.recall_file(peer_id, file_id_hex, now_ms)?;
            return self.send_recall_frame(peer_id, 2, file_id_hex);
        }

        // Capture the original connection and do not send cancellation on a replacement.
        let (conn_id, outgoing) = self
            .online_peers
            .lock()
            .map_err(|_| CoreError::Unavailable)?
            .get(peer_id)
            .map(|entry| (entry.conn_id, entry.outgoing.clone()))
            .ok_or(CoreError::Unavailable)?;
        let targets = {
            let mut ft = self
                .file_transfers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            let Some(request) = ft.outgoing_requests.get_mut(&file.request_id) else {
                return Err(CoreError::InvalidInput);
            };
            if request.peer_id != peer_id || request.conn_id != conn_id
                || !request.files.iter().any(|item| item.file_id_hex == file_id_hex)
            {
                return Err(CoreError::InvalidInput);
            }
            request.cancel.store(true, Ordering::Release);
            // Serialize with FileResult so cancellation cannot overwrite completed siblings.
            for item in &request.files {
                let _ = self.service.recall_file(peer_id, &item.file_id_hex, now_ms);
                let _ = self.service.update_file_transfer(
                    &item.file_id_hex,
                    StoredTransferStatus::Failed,
                    item.confirmed_bytes,
                    Some("已取消发送".into()),
                    now_ms,
                );
            }
            request.files.iter().map(|item| item.file_id).collect::<Vec<_>>()
        };
        for target_id in targets {
            outgoing
                .send(WireFrame::Recall { target_kind: 2, target_id })
                .map_err(|_| CoreError::Unavailable)?;
        }
        Ok(())
    }

    /// 发起多文件接收请求：校验全部路径为合法普通文件（拒绝目录和符号链接），
    /// 仅发送包含文件名和大小的 FileOffer；在接收端显式确认前绝不读取或发送任何文件内容。
    /// 发送普通文件；接收端仍需逐次确认。
    pub fn send_files(
        self: &Arc<Self>,
        peer_id: &str,
        paths: Vec<PathBuf>,
    ) -> Result<String, CoreError> {
        self.send_files_with_kind(peer_id, paths, StoredFileKind::File, false)
    }

    /// 发送图片消息。对端支持扩展且图片通过预检时自动接收；否则退回普通文件确认流程。
    pub fn send_images(
        self: &Arc<Self>,
        peer_id: &str,
        paths: Vec<PathBuf>,
    ) -> Result<String, CoreError> {
        if paths.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let mut total = 0u64;
        for path in &paths {
            let (name, size) =
                validate_outgoing_regular_file(path).map_err(|_| CoreError::InvalidInput)?;
            if !is_supported_image_name(&name) {
                return self.send_files(peer_id, paths.clone());
            }
            if size > MAX_IMAGE_BYTES {
                return self.send_files(peer_id, paths.clone());
            }
            total = total.saturating_add(size);
        }
        if total > MAX_IMAGE_BATCH_BYTES || !self.peer_supports_chat_extensions(peer_id) {
            return self.send_files(peer_id, paths);
        }
        self.send_files_with_kind(peer_id, paths, StoredFileKind::Image, true)
    }

    fn send_files_with_kind(
        self: &Arc<Self>,
        peer_id: &str,
        paths: Vec<PathBuf>,
        kind: StoredFileKind,
        image_offer: bool,
    ) -> Result<String, CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        if paths.is_empty() || paths.len() > MAX_FILES_PER_OFFER {
            return Err(CoreError::InvalidInput);
        }
        let (outgoing, transport_kind, conn_id) = {
            let guard = self
                .online_peers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            let Some(entry) = guard.get(peer_id) else {
                return Err(CoreError::Unavailable);
            };
            (entry.outgoing.clone(), entry.transport_kind, entry.conn_id)
        };

        let request_id_bytes = generate_message_id_bytes()?;
        let request_id_hex = hex_encode_16(&request_id_bytes);
        let now_ms = current_unix_millis();

        let mut offer_entries = Vec::with_capacity(paths.len());
        let mut req_items = Vec::with_capacity(paths.len());
        let cancel = Arc::new(AtomicBool::new(false));
        for path in paths {
            let (safe_name, size) =
                validate_outgoing_regular_file(&path).map_err(|_| CoreError::InvalidInput)?;
            // 经 Relay 会话发送文件前执行单文件 < 200 MiB 硬准入校验：
            // 任一文件达到或超过上限时拒绝整个请求，不写数据库记录也不产生任何中继字节。
            if transport_kind == TransportKind::Relay && size >= MAX_RELAY_FILE_BYTES {
                log_warn(
                    "file",
                    format!(
                        "拒绝经 Relay 发送超限文件：peer={}, size={}B, limit={}B",
                        short_id(peer_id),
                        size,
                        MAX_RELAY_FILE_BYTES
                    ),
                );
                return Err(CoreError::RelayFileTooLarge);
            }
            let file_id = generate_message_id_bytes()?;
            let file_id_hex = hex_encode_16(&file_id);
            offer_entries.push(FileOfferEntry {
                file_id,
                name: safe_name,
                size,
            });
            req_items.push(OutgoingFileItem {
                file_id,
                file_id_hex,
                path,
                size,
                request_cancel: Arc::clone(&cancel),
                file_cancel: Arc::new(AtomicBool::new(false)),
                confirmed_bytes: 0,
            });
        }

        for (entry, item) in offer_entries.iter().zip(req_items.iter()) {
            self.service.create_file_record(
                peer_id,
                &item.file_id_hex,
                &request_id_hex,
                StoredDirection::Outgoing,
                kind,
                &entry.name,
                entry.size,
                Some(item.path.to_string_lossy().into_owned()),
                StoredTransferStatus::Pending,
                now_ms,
            )?;
        }

        {
            let mut ft = self
                .file_transfers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            ft.outgoing_requests.insert(
                request_id_hex.clone(),
                OutgoingFileRequest {
                    conn_id,
                    peer_id: peer_id.to_owned(),
                    files: req_items,
                    started: false,
                    cancel,
                },
            );
        }

        let offer = if image_offer {
            WireFrame::ImageOffer {
                request_id: request_id_bytes,
                files: offer_entries,
            }
        } else {
            WireFrame::FileOffer {
                request_id: request_id_bytes,
                files: offer_entries,
            }
        };
        if outgoing.send(offer).is_err() {
            if let Ok(mut ft) = self.file_transfers.lock() {
                if let Some(req) = ft.outgoing_requests.remove(&request_id_hex) {
                    let ts = current_unix_millis();
                    for item in req.files {
                        let _ = self.service.update_file_transfer(
                            &item.file_id_hex,
                            StoredTransferStatus::Failed,
                            0,
                            Some("连接已断开".into()),
                            ts,
                        );
                    }
                }
            }
            return Err(CoreError::Unavailable);
        }

        Ok(request_id_hex)
    }

    /// 获取当前所有尚未确认的入站文件接收请求快照。
    pub fn pending_file_offers(&self) -> Vec<PendingFileOfferSnapshot> {
        let Ok(ft) = self.file_transfers.lock() else {
            return Vec::new();
        };
        let mut list: Vec<_> = ft
            .pending_offers
            .iter()
            .map(|(req_id, offer)| PendingFileOfferSnapshot {
                request_id: req_id.clone(),
                peer_id: offer.peer_id.clone(),
                peer_name: offer.peer_name.clone(),
                files: offer
                    .files
                    .iter()
                    .map(|f| PendingFileOfferItem {
                        file_id: hex_encode_16(&f.file_id),
                        name: f.name.clone(),
                        size: f.size,
                    })
                    .collect(),
            })
            .collect();
        list.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        list
    }

    /// 接收端用户确认接收整批文件请求，指定保存目录并开放该批次文件的流式接收权限。
    pub fn accept_file_offer(
        &self,
        request_id_hex: &str,
        save_dir: &Path,
    ) -> Result<(), CoreError> {
        let canonical_dir = canonicalize_save_dir(save_dir).map_err(|_| CoreError::InvalidInput)?;
        let offer = {
            let mut ft = self
                .file_transfers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            ft.pending_offers
                .remove(request_id_hex)
                .ok_or(CoreError::InvalidInput)?
        };

        let outgoing = {
            let peers = self
                .online_peers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            peers.get(&offer.peer_id).filter(|e| e.conn_id == offer.conn_id).map(|e| e.outgoing.clone())
        };
        let Some(outgoing) = outgoing else {
            let now = current_unix_millis();
            for f in &offer.files {
                let _ = self.service.update_file_transfer(
                    &hex_encode_16(&f.file_id),
                    StoredTransferStatus::Failed,
                    0,
                    Some("发送端已离线".into()),
                    now,
                );
            }
            return Err(CoreError::Unavailable);
        };

        let total_required: u64 = offer
            .files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size))
            .saturating_add(1024 * 1024);
        let avail = available_disk_space(&canonical_dir).map_err(|_| CoreError::Unavailable)?;
        if avail < total_required {
            let now = current_unix_millis();
            for f in &offer.files {
                let _ = self.service.update_file_transfer(
                    &hex_encode_16(&f.file_id),
                    StoredTransferStatus::Failed,
                    0,
                    Some("磁盘剩余空间不足".into()),
                    now,
                );
            }
            let _ = outgoing.send(WireFrame::FileOfferResponse {
                request_id: offer.request_id_bytes,
                accepted: false,
                reason_code: 3,
            });
            return Err(CoreError::Unavailable);
        }

        let now = current_unix_millis();
        {
            let mut ft = self
                .file_transfers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            for f in &offer.files {
                let fid_hex = hex_encode_16(&f.file_id);
                let _ = self.service.update_file_transfer(
                    &fid_hex,
                    StoredTransferStatus::Accepted,
                    0,
                    None,
                    now,
                );
                ft.active_incoming.insert(
                    (request_id_hex.to_owned(), fid_hex),
                    ActiveIncomingFile {
                        conn_id: offer.conn_id,
                        peer_id: offer.peer_id.clone(),
                        save_dir: canonical_dir.clone(),
                        safe_name: f.name.clone(),
                        expected_size: f.size,
                        receiver: None,
                        last_persisted_bytes: 0,
                    },
                );
            }
        }

        if outgoing.send(WireFrame::FileOfferResponse {
            request_id: offer.request_id_bytes,
            accepted: true,
            reason_code: 0,
        }).is_err() {
            cleanup_session_file_transfers(self, &offer.peer_id, offer.conn_id);
            return Err(CoreError::Unavailable);
        }
        let _ = self.service.notify_change();
        Ok(())
    }

    /// 接收端用户拒绝整批文件请求。
    pub fn reject_file_offer(&self, request_id_hex: &str) -> Result<(), CoreError> {
        let offer = {
            let mut ft = self
                .file_transfers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            ft.pending_offers
                .remove(request_id_hex)
                .ok_or(CoreError::InvalidInput)?
        };
        let now = current_unix_millis();
        for f in &offer.files {
            let _ = self.service.update_file_transfer(
                &hex_encode_16(&f.file_id),
                StoredTransferStatus::Rejected,
                0,
                Some("接收方已拒绝".into()),
                now,
            );
        }
        if let Ok(peers) = self.online_peers.lock() {
            if let Some(entry) = peers.get(&offer.peer_id).filter(|e| e.conn_id == offer.conn_id) {
                let _ = entry.outgoing.send(WireFrame::FileOfferResponse {
                    request_id: offer.request_id_bytes,
                    accepted: false,
                    reason_code: 1,
                });
            }
        }
        let _ = self.service.notify_change();
        Ok(())
    }

    fn spawn_worker<F>(&self, name: &str, f: F) -> Result<(), CoreError>
    where
        F: FnOnce() + Send + 'static,
    {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::Unavailable);
        }
        let handle = thread::Builder::new()
            .name(name.into())
            .spawn(f)
            .map_err(|_| CoreError::Unavailable)?;
        let Ok(mut workers) = self.workers.lock() else {
            return Err(CoreError::Unavailable);
        };
        workers.retain(|h| !h.is_finished());
        workers.push(handle);
        Ok(())
    }
}

impl Drop for LanRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

fn bind_listener(preferred_port: u16) -> io::Result<TcpListener> {
    if preferred_port != 0 {
        match TcpListener::bind(("0.0.0.0", preferred_port)) {
            Ok(listener) => return Ok(listener),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => {}
            Err(err) => return Err(err),
        }
    }
    TcpListener::bind(("0.0.0.0", 0))
}

fn accept_loop(rt: &Arc<LanRuntime>, listener: TcpListener) {
    while !rt.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                let conn_id = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
                let worker_rt = Arc::clone(rt);
                let _ = rt.spawn_worker("dropcat-lan-in", move || {
                    run_inbound_connection(&worker_rt, conn_id, stream, peer_addr);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(_) => {
                if rt.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// 终端上线后立即并周期性周知原已配对设备，自动发起固定 SPKI 双向 TLS 1.3 重连刷新在线状态。
fn auto_reconnect_loop(rt: &Arc<LanRuntime>) {
    let mut last_attempt: HashMap<String, Instant> = HashMap::new();
    // 连续失败次数用于指数退避：5s → 10s → 20s → 40s → 60s 封顶，避免对端长期离线/被解除配对时无休止重试。
    let mut failure_counts: HashMap<String, u32> = HashMap::new();
    // 刚启动时仅等待极短时间让监听线程进入就绪态，随即立刻周知全部历史已配对设备。
    let mut first_pass = true;
    while !rt.shutdown.load(Ordering::SeqCst) {
        if !first_pass {
            for _ in 0..10 {
                if rt.shutdown.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        } else {
            first_pass = false;
            thread::sleep(Duration::from_millis(80));
            if rt.shutdown.load(Ordering::SeqCst) {
                return;
            }
        }

        let Ok(snapshot) = rt.service.device_snapshot() else {
            continue;
        };
        let now = Instant::now();
        for dev in snapshot.devices {
            if rt.shutdown.load(Ordering::SeqCst) {
                return;
            }
            if dev.pairing_state != PairingState::Available {
                failure_counts.remove(&dev.id);
                last_attempt.remove(&dev.id);
                continue;
            }
            let Ok(peer_id) = parse_device_id_hex_local(&dev.id) else {
                continue;
            };
            let online_transport = rt
                .online_peers
                .lock()
                .ok()
                .and_then(|g| g.get(&dev.id).map(|e| e.transport_kind));
            if let Some(active_kind) = online_transport {
                last_attempt.remove(&dev.id);
                failure_counts.remove(&dev.id);
                if active_kind == TransportKind::Relay {
                    probe_lan_candidates_while_on_relay(rt, peer_id, &dev.id, &dev.public_key);
                }
                continue;
            }
            let plan = plan_reconnect_candidates(rt, &dev.id, dev.last_known_address.as_deref());
            if plan.is_empty() {
                continue;
            }
            let retry_delay = reconnect_backoff(failure_counts.get(&dev.id).copied().unwrap_or(0));
            if let Some(prev) = last_attempt.get(&dev.id) {
                if now.duration_since(*prev) < retry_delay {
                    continue;
                }
            }
            if rt
                .reconnect_inflight
                .lock()
                .map(|set| set.contains(&dev.id))
                .unwrap_or(true)
            {
                continue;
            }
            last_attempt.insert(dev.id.clone(), now);
            *failure_counts.entry(dev.id.clone()).or_insert(0) += 1;
            log_info(
                "lan",
                format!(
                    "自动周知并多路径重连已配对设备：peer={}, lan_candidates={}, relay_candidates={}",
                    short_id(&dev.id),
                    plan.lan_addrs.len(),
                    plan.relay_addrs.len()
                ),
            );
            let _ = spawn_reconnect_plan(
                rt,
                peer_id,
                dev.public_key.clone(),
                plan,
                ConnectIntent::Normal,
            );
        }
    }
}

/// 严格分层的重连候选计划：优先尝试局域网直连候选，全部失败后再回退到 Relay 发现候选，最后按需启用 Relay 数据会话兜底。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReconnectCandidatePlan {
    pub lan_addrs: Vec<SocketAddr>,
    pub relay_addrs: Vec<SocketAddr>,
    pub data_bridge_available: bool,
}

impl ReconnectCandidatePlan {
    pub fn is_empty(&self) -> bool {
        self.lan_addrs.is_empty() && self.relay_addrs.is_empty() && !self.data_bridge_available
    }
}

/// 按 `AWDL > LAN > Relay` 严格优先级对候选通道进行排序（稳定排序保留同级 RTT/先后顺序）。
pub fn sort_transport_candidates<T>(items: &mut [(TransportKind, T)]) {
    items.sort_by(|a, b| b.0.priority().cmp(&a.0.priority()));
}

fn plan_reconnect_candidates(
    rt: &LanRuntime,
    peer_id: &str,
    fallback_last_known: Option<&str>,
) -> ReconnectCandidatePlan {
    let lan_addrs = collect_reconnect_endpoints(rt, peer_id, fallback_last_known);
    let mut seen: HashSet<SocketAddr> = lan_addrs.iter().copied().collect();
    let mut relay_addrs = Vec::new();
    let mut data_bridge_available = false;
    let source = rt
        .relay_candidate_source
        .lock()
        .ok()
        .and_then(|g| g.clone());
    if let Some(source) = source {
        for addr in source.candidate_addrs(peer_id) {
            if is_usable_auto_reconnect_addr(addr, rt.listen_port) && seen.insert(addr) {
                relay_addrs.push(addr);
                if relay_addrs.len() >= MAX_CONCURRENT_RECONNECT_ATTEMPTS {
                    break;
                }
            }
        }
        data_bridge_available = source.can_open_data_bridge(peer_id);
    }
    ReconnectCandidatePlan {
        lan_addrs,
        relay_addrs,
        data_bridge_available,
    }
}

fn spawn_reconnect_plan(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    plan: ReconnectCandidatePlan,
    intent: ConnectIntent,
) -> Result<(), CoreError> {
    if !plan.lan_addrs.is_empty() {
        spawn_concurrent_reconnect_inner(
            rt,
            peer_id,
            expected_spki,
            plan.lan_addrs,
            plan.relay_addrs,
            plan.data_bridge_available,
            intent,
        )
    } else if !plan.relay_addrs.is_empty() {
        spawn_concurrent_reconnect_inner(
            rt,
            peer_id,
            expected_spki,
            plan.relay_addrs,
            Vec::new(),
            plan.data_bridge_available,
            intent,
        )
    } else if plan.data_bridge_available {
        spawn_relay_data_bridge_reconnect(rt, peer_id, expected_spki, intent)
    } else {
        Err(CoreError::InvalidInput)
    }
}

fn spawn_relay_data_bridge_reconnect(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    intent: ConnectIntent,
) -> Result<(), CoreError> {
    let peer_id_str = peer_id.to_string();
    let acquired = rt
        .reconnect_inflight
        .lock()
        .map(|mut set| set.insert(peer_id_str.clone()))
        .unwrap_or(false);
    if !acquired {
        return Ok(());
    }
    let worker_rt = Arc::clone(rt);
    let conn_id = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let remaining = Arc::new(AtomicUsize::new(1));
    let won = Arc::new(AtomicBool::new(false));
    let local_id_str = rt.local_id.to_string();
    let res = rt.spawn_worker("dropcat-relay-paired-out", move || {
        let guard = RaceInflightGuard {
            set: Arc::clone(&worker_rt.reconnect_inflight),
            key: peer_id_str.clone(),
            remaining,
            won: Arc::clone(&won),
            fallback: None,
            released: false,
        };
        let already_online = || {
            worker_rt
                .online_peers
                .lock()
                .map(|peers| peers.contains_key(&peer_id_str))
                .unwrap_or(false)
        };
        // 自动重连优先由设备 ID 较小的一端发起；较大一端等待后仍可兜底。
        if intent == ConnectIntent::Normal && local_id_str > peer_id_str {
            let deadline = Instant::now() + RELAY_INITIATOR_GRACE;
            while Instant::now() < deadline {
                if worker_rt.shutdown.load(Ordering::SeqCst) || already_online() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        if worker_rt.shutdown.load(Ordering::SeqCst)
            || (intent == ConnectIntent::Normal && already_online())
        {
            return;
        }
        let source = worker_rt
            .relay_candidate_source
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let Some(source) = source else {
            return;
        };
        let Ok(bridge_addr) = source.open_data_bridge(&peer_id_str) else {
            return;
        };
        // 信令往返期间若双方同时建链，只让较大 ID 的一端关闭自己的桥接，避免双方都放弃。
        if worker_rt.shutdown.load(Ordering::SeqCst)
            || (intent == ConnectIntent::Normal && local_id_str > peer_id_str && already_online())
        {
            source.close_data_bridge(bridge_addr);
            return;
        }
        run_outbound_paired(
            &worker_rt,
            conn_id,
            peer_id,
            expected_spki,
            bridge_addr,
            intent,
            Some(won),
            Some(guard),
            None,
        );
    });
    if res.is_err() {
        if let Ok(mut set) = rt.reconnect_inflight.lock() {
            set.remove(&peer_id.to_string());
        }
        return Err(CoreError::Unavailable);
    }
    Ok(())
}

fn collect_reconnect_endpoints(
    rt: &LanRuntime,
    peer_id: &str,
    fallback_last_known: Option<&str>,
) -> Vec<SocketAddr> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(endpoints) = rt.service.list_device_endpoints(peer_id) {
        for ep in endpoints {
            if ep.transport_kind != EndpointTransport::Lan {
                continue;
            }
            if let Ok(addr) = ep.address.parse::<SocketAddr>() {
                if is_usable_auto_reconnect_addr(addr, rt.listen_port) && seen.insert(addr) {
                    result.push(addr);
                }
            }
        }
    }
    if let Some(raw) = fallback_last_known {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if is_usable_auto_reconnect_addr(addr, rt.listen_port) && seen.insert(addr) {
                result.push(addr);
            }
        }
    }
    result.truncate(MAX_CONCURRENT_RECONNECT_ATTEMPTS);
    result
}

#[cfg_attr(not(test), allow(dead_code))]
fn spawn_concurrent_reconnect(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    addrs: Vec<SocketAddr>,
    intent: ConnectIntent,
) -> Result<(), CoreError> {
    spawn_concurrent_reconnect_inner(rt, peer_id, expected_spki, addrs, Vec::new(), false, intent)
}

fn spawn_concurrent_reconnect_inner(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    mut addrs: Vec<SocketAddr>,
    relay_fallback_addrs: Vec<SocketAddr>,
    data_bridge_fallback: bool,
    intent: ConnectIntent,
) -> Result<(), CoreError> {
    addrs.truncate(MAX_CONCURRENT_RECONNECT_ATTEMPTS);
    if addrs.is_empty() {
        return Err(CoreError::InvalidInput);
    }
    let peer_id_str = peer_id.to_string();
    let acquired = rt
        .reconnect_inflight
        .lock()
        .map(|mut set| set.insert(peer_id_str.clone()))
        .unwrap_or(false);
    if !acquired {
        log_info(
            "lan",
            format!(
                "已存在进行中的重连尝试，忽略重复请求：peer={}",
                short_id(&peer_id_str)
            ),
        );
        return Ok(());
    }

    let won = Arc::new(AtomicBool::new(false));
    let remaining = Arc::new(AtomicUsize::new(addrs.len()));
    let fallback_payload = if relay_fallback_addrs.is_empty() && !data_bridge_fallback {
        None
    } else {
        Some(Arc::new(Mutex::new(Some(RelayFallbackTask {
            rt: Arc::clone(rt),
            peer_id,
            expected_spki: expected_spki.clone(),
            addrs: relay_fallback_addrs,
            data_bridge_fallback,
            intent,
        }))))
    };
    let mut spawned = 0usize;

    for addr in addrs {
        let worker_rt = Arc::clone(rt);
        let spki = expected_spki.clone();
        let peer_key = peer_id_str.clone();
        let won_flag = Arc::clone(&won);
        let rem = Arc::clone(&remaining);
        let fallback_ref = fallback_payload.clone();
        let conn_id = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let res = rt.spawn_worker("dropcat-paired-out", move || {
            let guard = RaceInflightGuard {
                set: Arc::clone(&worker_rt.reconnect_inflight),
                key: peer_key,
                remaining: rem,
                won: Arc::clone(&won_flag),
                fallback: fallback_ref,
                released: false,
            };
            run_outbound_paired(
                &worker_rt,
                conn_id,
                peer_id,
                spki,
                addr,
                intent,
                Some(won_flag),
                Some(guard),
                None,
            );
        });
        if res.is_ok() {
            spawned += 1;
        } else if remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            if let Ok(mut set) = rt.reconnect_inflight.lock() {
                set.remove(&peer_id_str);
            }
        }
    }

    if spawned == 0 {
        return Err(CoreError::Unavailable);
    }
    Ok(())
}

struct RelayFallbackTask {
    rt: Arc<LanRuntime>,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    addrs: Vec<SocketAddr>,
    data_bridge_fallback: bool,
    intent: ConnectIntent,
}

struct RaceInflightGuard {
    set: Arc<Mutex<HashSet<String>>>,
    key: String,
    remaining: Arc<AtomicUsize>,
    won: Arc<AtomicBool>,
    fallback: Option<Arc<Mutex<Option<RelayFallbackTask>>>>,
    released: bool,
}

impl RaceInflightGuard {
    /// 握手完成并进入已在线会话循环前释放重连在途占位，避免长期占用 `reconnect_inflight` 阻塞后续重连或切换。
    fn release_now(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if self.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            if let Ok(mut guard) = self.set.lock() {
                guard.remove(&self.key);
            }
            // 仅当本轮直连候选全部失败时，才触发 Relay 候选回退或 Relay 数据会话兜底。
            if !self.won.load(Ordering::SeqCst) {
                if let Some(fb) = self.fallback.as_ref() {
                    if let Ok(mut slot) = fb.lock() {
                        if let Some(task) = slot.take() {
                            if !task.rt.shutdown.load(Ordering::SeqCst) {
                                let already_online = task
                                    .rt
                                    .online_peers
                                    .lock()
                                    .map(|g| g.contains_key(&self.key))
                                    .unwrap_or(false);
                                if !already_online {
                                    if !task.addrs.is_empty() {
                                        log_info(
                                            "lan",
                                            format!(
                                                "局域网直连候选全部失败，回退尝试 Relay 发现候选：peer={}, count={}",
                                                short_id(&self.key),
                                                task.addrs.len()
                                            ),
                                        );
                                        let _ = spawn_concurrent_reconnect_inner(
                                            &task.rt,
                                            task.peer_id,
                                            task.expected_spki,
                                            task.addrs,
                                            Vec::new(),
                                            task.data_bridge_fallback,
                                            task.intent,
                                        );
                                    } else if task.data_bridge_fallback {
                                        log_info(
                                            "lan",
                                            format!(
                                                "直连与 Relay 局域网候选均失败，按需启用 Relay 数据会话兜底：peer={}",
                                                short_id(&self.key)
                                            ),
                                        );
                                        let _ = spawn_relay_data_bridge_reconnect(
                                            &task.rt,
                                            task.peer_id,
                                            task.expected_spki,
                                            task.intent,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Drop for RaceInflightGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

fn reconnect_backoff(consecutive_failures: u32) -> Duration {
    let factor = 1u32 << consecutive_failures.min(4);
    (AUTO_RECONNECT_RETRY_INTERVAL * factor).min(AUTO_RECONNECT_MAX_BACKOFF)
}

/// 判断持久化的最后已知地址是否可用于自动重连。
/// AWDL 桥接会把本机回环地址持久化为最后已知地址；当该回环端口就是自身监听端口时，
/// 自动重连会变成无意义的自连噪声，必须跳过。未指定地址同样不可用。
fn is_usable_auto_reconnect_addr(addr: SocketAddr, local_listen_port: u16) -> bool {
    if addr.ip().is_loopback() {
        return addr.port() != local_listen_port;
    }
    !addr.ip().is_unspecified()
}

fn parse_device_id_hex_local(hex: &str) -> Result<DeviceId, CoreError> {
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(CoreError::InvalidInput);
    }
    let mut bytes = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| CoreError::InvalidInput)?;
        bytes[idx] = u8::from_str_radix(s, 16).map_err(|_| CoreError::InvalidInput)?;
    }
    Ok(DeviceId::from_fingerprint(bytes))
}

fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(IO_POLL_SLICE))?;
    stream.set_write_timeout(Some(Duration::from_secs(20)))?;
    Ok(())
}

fn complete_tls_handshake<C>(
    stream: &mut TcpStream,
    conn: &mut ConnectionCommon<C>,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    while conn.is_handshaking() {
        if shutdown.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "运行时正在停止"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS 1.3 握手超时"));
        }
        while conn.wants_write() {
            conn.write_tls(stream)?;
        }
        match conn.read_tls(stream) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "握手期间对端断开",
                ));
            }
            Ok(_) => {
                conn.process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => return Err(e),
        }
    }
    while conn.wants_write() {
        conn.write_tls(stream)?;
    }
    Ok(())
}

fn session_file_chunk_limit(kind: TransportKind, peer_minor: u16) -> usize {
    if kind != TransportKind::Relay && peer_minor >= LARGE_FILE_CHUNK_MINOR {
        LARGE_FILE_CHUNK_BYTES
    } else {
        MAX_FILE_CHUNK_BYTES
    }
}

struct DirectSessionIo {
    stream: mio::net::TcpStream,
    poll: mio::Poll,
    events: mio::Events,
    pending: Option<PendingWrite>,
    write_progress_at: Option<Instant>,
}

impl DirectSessionIo {
    fn new(stream: &TcpStream) -> io::Result<(Self, Arc<mio::Waker>)> {
        let poll = mio::Poll::new()?;
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(1))?);
        let socket = stream.try_clone()?;
        socket.set_nonblocking(true)?;
        let mut stream = mio::net::TcpStream::from_std(socket);
        poll.registry().register(
            &mut stream,
            mio::Token(0),
            mio::Interest::READABLE | mio::Interest::WRITABLE,
        )?;
        Ok((Self {
            stream,
            poll,
            events: mio::Events::with_capacity(4),
            pending: None,
            write_progress_at: None,
        }, waker))
    }
}

struct PendingWrite {
    queued: QueuedFrame,
    header: Vec<u8>,
    offset: usize,
}

impl PendingWrite {
    fn new(queued: QueuedFrame, chunk_limit: usize) -> io::Result<Self> {
        let header = match &queued.frame {
            WireFrame::FileChunk { request_id, file_id, data } => {
                file_chunk_prefix(request_id, file_id, data.len(), chunk_limit)?.to_vec()
            }
            frame => encode_frame(frame)?,
        };
        Ok(Self { queued, header, offset: 0 })
    }

    fn remaining(&self) -> &[u8] {
        if self.offset < self.header.len() {
            &self.header[self.offset..]
        } else if let WireFrame::FileChunk { data, .. } = &self.queued.frame {
            &data[self.offset - self.header.len()..]
        } else {
            &[]
        }
    }
}

struct FramedTlsTransport {
    stream: TcpStream,
    conn: Connection,
    plain_buf: Vec<u8>,
    peer_minor: Option<u16>,
    chunk_limit: usize,
    direct: Option<DirectSessionIo>,
}

impl FramedTlsTransport {
    fn new(stream: TcpStream, conn: Connection) -> Self {
        Self {
            stream,
            conn,
            plain_buf: Vec::new(),
            peer_minor: None,
            chunk_limit: MAX_FILE_CHUNK_BYTES,
            direct: None,
        }
    }

    fn peer_minor(&self) -> u16 {
        self.peer_minor.unwrap_or(0)
    }

    fn write_encoded_flushing(&mut self, mut data: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !data.is_empty() {
            let written = self.conn.writer().write(data)?;
            data = &data[written..];
            while self.conn.wants_write() {
                match self.conn.write_tls(&mut self.stream) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS 写入返回 0 字节",
                        ));
                    }
                    Ok(_) => {}
                    Err(e)
                        if (e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut)
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            if written == 0 && !self.conn.wants_write() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS 写入缓冲无法继续推进",
                ));
            }
        }
        Ok(())
    }

    fn send_now(&mut self, frame: &WireFrame) -> io::Result<()> {
        let encoded = encode_frame(frame)?;
        self.write_encoded_flushing(&encoded)
    }

    fn recv_until(&mut self, timeout: Duration, shutdown: &AtomicBool) -> io::Result<WireFrame> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some((version, frame)) = try_decode_buffered_with_limit(&mut self.plain_buf, self.chunk_limit)? {
                self.peer_minor = Some(version.minor);
                return Ok(frame);
            }
            if shutdown.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "运行时正在停止"));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "等待控制帧超时"));
            }
            if !self.step_read()? {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "对端已关闭"));
            }
        }
    }

    fn poll_once(
        &mut self,
        incoming: &mut Vec<WireFrame>,
        outgoing_rx: Option<&mpsc::Receiver<QueuedFrame>>,
    ) -> io::Result<bool> {
        if let (Some(direct), Some(rx)) = (&mut self.direct, outgoing_rx) {
            return Self::poll_direct(
                direct, &mut self.conn, &mut self.plain_buf, self.chunk_limit, incoming, rx,
            );
        }
        if let Some(rx) = outgoing_rx {
            for _ in 0..SESSION_IO_STEPS {
                let Ok(queued) = rx.try_recv() else { break };
                if queued.file.as_ref().is_some_and(QueuedFile::cancelled) {
                    continue;
                }
                // Keep legacy/Relay TLS record grouping unchanged. Only the large-block
                // path writes the prefix and data separately to avoid a 1 MiB copy.
                let encoded = encode_frame(&queued.frame)?;
                self.write_encoded_flushing(&encoded)?;
            }
        }
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.stream)?;
        }
        let open = self.step_read()?;
        while let Some((_, frame)) = try_decode_buffered_with_limit(&mut self.plain_buf, self.chunk_limit)? {
            incoming.push(frame);
        }
        Ok(open || !incoming.is_empty())
    }

    fn poll_direct(
        direct: &mut DirectSessionIo,
        conn: &mut Connection,
        plain_buf: &mut Vec<u8>,
        chunk_limit: usize,
        incoming: &mut Vec<WireFrame>,
        rx: &mpsc::Receiver<QueuedFrame>,
    ) -> io::Result<bool> {
        let mut advanced = false;
        for _ in 0..SESSION_IO_STEPS {
            if direct.pending.is_none() {
                if let Ok(queued) = rx.try_recv() {
                    advanced = true;
                    if !queued.file.as_ref().is_some_and(QueuedFile::cancelled) {
                        direct.pending = Some(PendingWrite::new(queued, chunk_limit)?);
                    }
                }
            }
            if !conn.wants_write() {
                let Some(pending) = &mut direct.pending else {
                    direct.write_progress_at = None;
                    break;
                };
                if (pending.offset == 0 && pending.queued.file.as_ref().is_some_and(QueuedFile::cancelled))
                    || pending.remaining().is_empty()
                {
                    // The permit remains live until all ciphertext for the frame is written.
                    direct.pending = None;
                    direct.write_progress_at = None;
                    advanced = true;
                    continue;
                }
                let remaining = pending.remaining();
                let n = conn.writer().write(&remaining[..remaining.len().min(SESSION_WRITE_SLICE)])?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                pending.offset += n;
                advanced = true;
            }
            if conn.wants_write() {
                let last_progress = direct.write_progress_at.get_or_insert_with(Instant::now);
                match conn.write_tls(&mut direct.stream) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(_) => {
                        *last_progress = Instant::now();
                        advanced = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if last_progress.elapsed() >= SESSION_WRITE_STALL {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS 写入停滞"));
                        }
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }

        // Hand off at most one decoded frame before reading more ciphertext. The buffer
        // holds at most one incomplete application frame plus a bounded TLS read's tail.
        for _ in 0..SESSION_IO_STEPS {
            if let Some((_, frame)) = try_decode_buffered_with_limit(plain_buf, chunk_limit)? {
                incoming.push(frame);
                return Ok(true);
            }
            match conn.read_tls(&mut direct.stream) {
                Ok(0) => return Ok(false),
                Ok(_) => {
                    Self::process_tls_packets(conn)?;
                    Self::drain_tls_plaintext(conn, plain_buf)?;
                    advanced = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some((_, frame)) = try_decode_buffered_with_limit(plain_buf, chunk_limit)? {
            incoming.push(frame);
        } else if !advanced {
            match direct.poll.poll(&mut direct.events, Some(IO_POLL_SLICE)) {
                Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                _ => {}
            }
        }
        Ok(true)
    }

    fn step_read(&mut self) -> io::Result<bool> {
        match self.conn.read_tls(&mut self.stream) {
            Ok(0) => return Ok(false),
            Ok(_) => Self::process_tls_packets(&mut self.conn)?,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
        // The final handshake read can already contain application data.
        Self::drain_tls_plaintext(&mut self.conn, &mut self.plain_buf)?;
        Ok(true)
    }

    fn process_tls_packets(conn: &mut Connection) -> io::Result<()> {
        conn.process_new_packets()
            .map(|_| ())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    fn drain_tls_plaintext(conn: &mut Connection, plain_buf: &mut Vec<u8>) -> io::Result<()> {
        let mut tmp = [0u8; 4096];
        let mut reader = conn.reader();
        loop {
            match reader.read(&mut tmp) {
                Ok(0) => return Ok(()),
                Ok(n) => plain_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }

}

fn set_pairing_failed(rt: &LanRuntime, conn_id: u64, detail: impl Into<String>) {
    let detail_str = detail.into();
    log_warn("pairing", format!("配对失败(conn={conn_id})：{detail_str}"));
    if let Ok(mut guard) = rt.pairing.lock() {
        let should_clear_ctrl = guard.control.as_ref().is_some_and(|c| c.conn_id == conn_id);
        if should_clear_ctrl {
            guard.control = None;
        }
        if guard.snapshot.phase != ACTIVE_PAIRING_PHASE_COMPLETED
            && guard.snapshot.phase != ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN
        {
            guard.snapshot.phase = ACTIVE_PAIRING_PHASE_FAILED;
            guard.snapshot.detail = detail_str;
        }
    }
    let _ = rt.service.notify_change();
}

fn run_outbound_pairing(rt: &Arc<LanRuntime>, conn_id: u64, addrs: Vec<SocketAddr>) {
    let total = addrs.len();
    let mut failures: Vec<String> = Vec::new();
    for (index, addr) in addrs.iter().enumerate() {
        if rt.shutdown.load(Ordering::SeqCst) {
            set_pairing_failed(rt, conn_id, "应用正在退出，已取消配对");
            return;
        }
        if !rt.service.is_pairing_mode_active_now() {
            set_pairing_failed(rt, conn_id, "配对模式已关闭，已取消配对");
            return;
        }
        update_pairing_attempt_address(rt, *addr);
        log_info(
            "pairing",
            format!(
                "尝试配对连接：{addr}（第 {}/{} 个候选地址）",
                index + 1,
                total
            ),
        );
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                log_info("pairing", format!("配对 TCP 已连接：{addr}"));
                run_outbound_pairing_on(rt, conn_id, *addr, stream);
                return;
            }
            Err(err) => {
                log_warn("pairing", format!("配对连接候选地址失败：{addr}（{err}）"));
                failures.push(format!("{addr}（{err}）"));
            }
        }
    }
    set_pairing_failed(
        rt,
        conn_id,
        pairing_connect_failure_detail(&addrs, &failures),
    );
}

/// 更新配对快照中的当前目标地址，便于界面在多个候选地址之间切换时展示进度。
fn update_pairing_attempt_address(rt: &LanRuntime, addr: SocketAddr) {
    let changed = if let Ok(mut guard) = rt.pairing.lock() {
        if guard.snapshot.phase == ACTIVE_PAIRING_PHASE_HANDSHAKING {
            let next = addr.to_string();
            if guard.snapshot.peer_address != next {
                guard.snapshot.peer_address = next;
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    if changed {
        let _ = rt.service.notify_change();
    }
}

fn pairing_connect_failure_detail(addrs: &[SocketAddr], failures: &[String]) -> String {
    let mut detail = if addrs.len() == 1 {
        format!(
            "无法连接到 {}",
            failures.first().map(String::as_str).unwrap_or("目标地址")
        )
    } else {
        format!(
            "无法连接到 {} 个候选地址：{}",
            addrs.len(),
            failures.join("、")
        )
    };
    if !addrs.is_empty() && addrs.iter().all(is_link_local_socket_addr) {
        detail.push_str(
            "（对端仅通告了链路本地地址，通常表示其未获取局域网 IP 或被网络隔离；请检查对端网络连接，或手动输入对端 IP 与端口）",
        );
    }
    detail
}

fn is_link_local_socket_addr(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets()[0] == 169 && ip.octets()[1] == 254,
        IpAddr::V6(ip) => (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn run_outbound_pairing_on(
    rt: &Arc<LanRuntime>,
    conn_id: u64,
    addr: SocketAddr,
    mut stream: TcpStream,
) {
    if configure_stream(&stream).is_err() {
        set_pairing_failed(rt, conn_id, "配置网络连接失败");
        return;
    }
    let Ok(client_cfg) = build_client_config(
        Arc::clone(&rt.local_signer),
        PeerCertPolicy::PairingModeUnverifiedPeer,
    ) else {
        set_pairing_failed(rt, conn_id, "无法初始化 TLS 客户端身份配置");
        return;
    };
    let Ok(server_name) = ServerName::try_from("dropcat.local") else {
        set_pairing_failed(rt, conn_id, "TLS 主机标识配置无效");
        return;
    };
    let Ok(mut conn) = ClientConnection::new(client_cfg, server_name) else {
        set_pairing_failed(rt, conn_id, "无法创建 TLS 连接");
        return;
    };
    if complete_tls_handshake(&mut stream, &mut conn, &rt.shutdown).is_err() {
        set_pairing_failed(rt, conn_id, "双向 TLS 1.3 握手失败或被对端拒绝");
        return;
    }

    let Ok((peer_id, peer_spki)) = extract_authenticated_peer(conn.peer_certificates()) else {
        set_pairing_failed(rt, conn_id, "对端设备身份公钥无效");
        return;
    };
    if peer_id == rt.local_id || peer_spki == rt.local_spki {
        set_pairing_failed(rt, conn_id, "不能与本机相同设备身份配对");
        return;
    }
    let Ok(exporter) = export_tls_secret(&conn, TLS_PAIRING_EXPORTER_LABEL, b"pairing") else {
        set_pairing_failed(rt, conn_id, "无法导出配对通道绑定密钥");
        return;
    };

    let mut transport = FramedTlsTransport::new(stream, conn.into());
    if transport
        .send_now(&WireFrame::PairingHello {
            display_name: rt.display_name(),
            listen_port: rt.listen_port,
        })
        .is_err()
    {
        set_pairing_failed(rt, conn_id, "发送配对握手信息失败");
        return;
    }

    let (peer_name, peer_listen_port) = match transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown)
    {
        Ok(WireFrame::PairingHello {
            display_name,
            listen_port,
        }) => (display_name, listen_port),
        Ok(WireFrame::PairingAbort { .. }) => {
            set_pairing_failed(rt, conn_id, "对端未处于配对模式或拒绝了配对请求");
            return;
        }
        _ => {
            set_pairing_failed(rt, conn_id, "对端未返回有效的配对握手响应");
            return;
        }
    };

    let commitment = match transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown) {
        Ok(WireFrame::PairingCommitment { commitment }) => commitment,
        Ok(WireFrame::PairingAbort { .. }) => {
            set_pairing_failed(rt, conn_id, "对端拒绝了配对请求");
            return;
        }
        _ => {
            set_pairing_failed(rt, conn_id, "未收到对端 SAS 承诺");
            return;
        }
    };

    let binding = PairingChannelBinding {
        protocol_version: CRYPTO_PROTOCOL_VERSION,
        initiator_id: rt.local_id,
        responder_id: peer_id,
        tls_exporter_secret: exporter,
    };
    let Ok(initiator_sas) = InitiatorSas::new(binding, commitment) else {
        set_pairing_failed(rt, conn_id, "配对通道身份绑定失败");
        return;
    };
    if transport
        .send_now(&WireFrame::PairingInitiatorPub {
            ephemeral_pub: initiator_sas.public_key_bytes(),
        })
        .is_err()
    {
        set_pairing_failed(rt, conn_id, "发送临时 SAS 公钥失败");
        return;
    }

    let responder_pub = match transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown) {
        Ok(WireFrame::PairingResponderPub { ephemeral_pub }) => ephemeral_pub,
        _ => {
            set_pairing_failed(rt, conn_id, "未收到对端临时 SAS 公钥");
            return;
        }
    };
    let Ok(est_sas) = initiator_sas.finish(responder_pub) else {
        set_pairing_failed(rt, conn_id, "SAS 承诺校验失败，可能存在中间人篡改");
        return;
    };

    // Relay 配对桥接的回环地址只用于本次握手，不能作为对端直连地址持久化或重连。
    let is_relay_bridge = rt.is_relay_pairing_bridge(addr);
    let reconnect_port = if peer_listen_port != 0 {
        peer_listen_port
    } else {
        addr.port()
    };
    let peer_addr = (!is_relay_bridge).then(|| SocketAddr::new(addr.ip(), reconnect_port));
    let peer_address_for_record = peer_addr.map(|a| a.to_string()).unwrap_or_default();
    let sas = Arc::new(est_sas);

    let (succeeded, _) = drive_pairing_confirmation_loop(
        rt,
        conn_id,
        &mut transport,
        peer_id,
        peer_spki,
        peer_name,
        peer_address_for_record,
        sas,
    );
    if succeeded {
        let already_online = rt
            .online_peers
            .lock()
            .map(|g| g.contains_key(&peer_id.to_string()))
            .unwrap_or(false);
        if !already_online {
            if let Some(peer_addr) = peer_addr {
                let _ = rt.connect_paired(peer_id, peer_addr);
            }
        }
    }
}

fn run_inbound_connection(
    rt: &Arc<LanRuntime>,
    conn_id: u64,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
) {
    if configure_stream(&stream).is_err() {
        return;
    }
    let service_for_verifier = Arc::clone(&rt.service);
    let Ok(server_cfg) = build_dynamic_server_config(Arc::clone(&rt.local_signer), move |spki| {
        service_for_verifier.is_available_peer_spki(spki)
                || service_for_verifier.is_pairing_mode_active_now()
                // 曾经配对后被本机主动解除的设备：允许完成握手，仅用于送达“已解除配对”通知。
                || service_for_verifier.is_revoked_peer_spki(spki)
    }) else {
        return;
    };
    let Ok(mut conn) = ServerConnection::new(server_cfg) else {
        return;
    };
    if complete_tls_handshake(&mut stream, &mut conn, &rt.shutdown).is_err() {
        log_warn(
            "lan",
            format!(
                "入站连接双向 TLS 1.3 握手失败或被拒绝：来自 {peer_addr}（对端可能未与本机配对或已解除配对）"
            ),
        );
        return;
    }
    let Ok((peer_id, peer_spki)) = extract_authenticated_peer(conn.peer_certificates()) else {
        return;
    };
    if peer_id == rt.local_id || peer_spki == rt.local_spki {
        return;
    }

    let pairing_exporter = export_tls_secret(&conn, TLS_PAIRING_EXPORTER_LABEL, b"pairing");
    let message_crypto = derive_message_session_from_tls_auto_salt(
        &conn,
        SessionRole::Server,
        CRYPTO_PROTOCOL_VERSION,
        &peer_id,
        &rt.local_id,
    );
    let mut transport = FramedTlsTransport::new(stream, conn.into());

    let Ok(first_frame) = transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown) else {
        return;
    };
    match first_frame {
        WireFrame::PairingHello {
            display_name,
            listen_port,
        } => {
            if !rt.service.is_pairing_mode_active_now()
                || rt.service.is_available_peer_spki(&peer_spki)
            {
                let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 2 });
                return;
            }
            let Ok(exporter) = pairing_exporter else {
                let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 3 });
                return;
            };
            {
                let Ok(mut guard) = rt.pairing.lock() else {
                    return;
                };
                if matches!(
                    guard.snapshot.phase,
                    ACTIVE_PAIRING_PHASE_HANDSHAKING
                        | ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                        | ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN
                ) || guard.control.is_some()
                {
                    let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 4 });
                    return;
                }
                guard.snapshot = ActivePairingSnapshot {
                    phase: ACTIVE_PAIRING_PHASE_HANDSHAKING,
                    attempt_id: 0,
                    peer_id: peer_id.to_string(),
                    peer_name: display_name.clone(),
                    peer_address: peer_addr.to_string(),
                    sas_code: String::new(),
                    local_confirmed: false,
                    peer_confirmed: false,
                    detail: "收到配对请求，正在建立安全核对码…".into(),
                };
            }
            let _ = rt.service.notify_change();

            let binding = PairingChannelBinding {
                protocol_version: CRYPTO_PROTOCOL_VERSION,
                initiator_id: peer_id,
                responder_id: rt.local_id,
                tls_exporter_secret: exporter,
            };
            let Ok(responder_sas) = ResponderSas::new(binding) else {
                set_pairing_failed(rt, conn_id, "配对身份绑定失败");
                return;
            };
            if transport
                .send_now(&WireFrame::PairingHello {
                    display_name: rt.display_name(),
                    listen_port: rt.listen_port,
                })
                .is_err()
                || transport
                    .send_now(&WireFrame::PairingCommitment {
                        commitment: responder_sas.commitment(),
                    })
                    .is_err()
            {
                set_pairing_failed(rt, conn_id, "发送配对承诺失败");
                return;
            }

            let init_pub = match transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown) {
                Ok(WireFrame::PairingInitiatorPub { ephemeral_pub }) => ephemeral_pub,
                _ => {
                    set_pairing_failed(rt, conn_id, "未收到发起方临时 SAS 公钥");
                    return;
                }
            };
            let Ok((est_sas, responder_pub)) = responder_sas.finish(init_pub) else {
                set_pairing_failed(rt, conn_id, "对端 SAS 临时公钥无效");
                return;
            };
            if transport
                .send_now(&WireFrame::PairingResponderPub {
                    ephemeral_pub: responder_pub,
                })
                .is_err()
            {
                set_pairing_failed(rt, conn_id, "发送响应方临时 SAS 公钥失败");
                return;
            }

            let reconnect_port = if listen_port != 0 {
                listen_port
            } else {
                peer_addr.port()
            };
            let canonical_addr = SocketAddr::new(peer_addr.ip(), reconnect_port).to_string();
            let _ = drive_pairing_confirmation_loop(
                rt,
                conn_id,
                &mut transport,
                peer_id,
                peer_spki,
                display_name,
                canonical_addr,
                Arc::new(est_sas),
            );
        }
        WireFrame::SessionHello {
            display_name,
            listen_port,
            connect_intent,
        } => {
            // 已被本机主动解除配对的历史设备发起自动重连时，只回送“配对已中断”通知后关闭，
            // 不建立会话、不接受任何消息或文件。
            if !rt.service.is_available_peer_spki(&peer_spki)
                && rt.service.is_revoked_peer_spki(&peer_spki)
            {
                let _ = transport.send_now(&WireFrame::PairingRevoked { reason_code: 1 });
                log_info(
                    "lan",
                    format!(
                        "已向已解除配对的历史设备发送配对中断通知：peer={}",
                        short_id(&peer_id.to_string())
                    ),
                );
                return;
            }
            // 严格验证该连接使用的确为本地持久化的 Available SPKI，绝不允许配对模式临时连接冒充。
            if !rt.service.is_available_peer_spki(&peer_spki) {
                return;
            }
            let Ok(crypto) = message_crypto else {
                return;
            };
            if transport
                .send_now(&WireFrame::SessionHello {
                    display_name: rt.display_name(),
                    listen_port: rt.listen_port,
                    connect_intent,
                })
                .is_err()
            {
                return;
            }
            // ProbeOnly 轻量认证探活：验证完固定 SPKI 后响应 PathProbeAck 即优雅关闭，
            // 不进入 online_peers，不覆盖主会话，也不触发离线事件。
            if connect_intent == ConnectIntent::ProbeOnly {
                if let Ok(WireFrame::PathProbe { nonce }) =
                    transport.recv_until(PROBE_TIMEOUT, &rt.shutdown)
                {
                    let _ = transport.send_now(&WireFrame::PathProbeAck { nonce });
                }
                return;
            }
            let transport_kind = rt.transport_registry.classify_peer_addr(peer_addr);
            let port = if listen_port != 0 {
                listen_port
            } else {
                peer_addr.port()
            };
            let session_addr = SocketAddr::new(peer_addr.ip(), port);
            run_authenticated_session_loop(
                rt,
                conn_id,
                peer_id,
                display_name,
                session_addr,
                transport_kind,
                connect_intent,
                crypto,
                &mut transport,
                false,
                None,
                None,
            );
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_pairing_confirmation_loop(
    rt: &Arc<LanRuntime>,
    conn_id: u64,
    transport: &mut FramedTlsTransport,
    peer_id: DeviceId,
    peer_spki: Vec<u8>,
    peer_name: String,
    peer_address: String,
    sas: Arc<EstablishedPairingSas>,
) -> (bool, String) {
    let sas_code = sas.formatted_code();
    let candidate = PairingCandidate {
        peer_id,
        peer_public_key: peer_spki,
        display_name: peer_name.clone(),
        address: Some(peer_address.clone()),
        sas_display: sas_code.clone(),
    };
    let attempt_id = match rt.service.begin_pairing_attempt(candidate) {
        Ok((id, _)) => id,
        Err(reason) => {
            let msg = describe_abort_reason(reason);
            let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 5 });
            set_pairing_failed(rt, conn_id, &msg);
            return (false, msg);
        }
    };

    let (cmd_tx, cmd_rx) = mpsc::channel::<PairingControlCmd>();
    {
        let Ok(mut guard) = rt.pairing.lock() else {
            return (false, "内部状态不可用".into());
        };
        guard.snapshot = ActivePairingSnapshot {
            phase: ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION,
            attempt_id,
            peer_id: peer_id.to_string(),
            peer_name: peer_name.clone(),
            peer_address: peer_address.clone(),
            sas_code: sas_code.clone(),
            local_confirmed: false,
            peer_confirmed: false,
            detail: "请核对双端配对短码是否完全一致".into(),
        };
        guard.control = Some(ActivePairingControl {
            conn_id,
            attempt_id,
            peer_id,
            sas: Arc::clone(&sas),
            cmd_tx,
        });
    }
    let _ = rt.service.notify_change();

    let verifier = sas.verifier_for_attempt(attempt_id);
    let mut incoming = Vec::new();
    let mut completed = false;
    let mut commit_uncertain = false;
    let mut ack_sent = false;
    let mut finish_grace_deadline: Option<Instant> = None;
    let attempt_deadline = Instant::now() + Duration::from_secs(30);

    loop {
        if rt.shutdown.load(Ordering::SeqCst) {
            let _ = rt
                .service
                .fail_pairing_attempt(attempt_id, PairingAbortReason::UserCancelled);
            set_pairing_failed(rt, conn_id, "应用正在退出，已取消配对");
            break;
        }
        if let Some(grace) = finish_grace_deadline {
            if Instant::now() >= grace {
                break;
            }
        } else if Instant::now() >= attempt_deadline {
            let _ = rt
                .service
                .fail_pairing_attempt(attempt_id, PairingAbortReason::Timeout);
            let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 6 });
            if commit_uncertain {
                mark_pairing_uncertain(rt, conn_id, "配对提交超时，状态不确定，请重新配对或恢复");
            } else {
                set_pairing_failed(rt, conn_id, "配对确认已超时");
            }
            break;
        }

        // 处理本地 UI 指令。
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                PairingControlCmd::ConfirmLocal => {
                    if let Ok((phase, _)) = rt.service.confirm_pairing_local(attempt_id) {
                        let proof: [u8; 32] = match sas.local_confirmation_proof().try_into() {
                            Ok(arr) => arr,
                            Err(_) => break,
                        };
                        let _ = transport.send_now(&WireFrame::PairingConfirm { proof });
                        update_pairing_phase_snapshot(rt, conn_id, &phase, &mut commit_uncertain);
                        if matches!(phase, PairingPhase::CommitUncertain { .. }) && !ack_sent {
                            if let Ok(ack) = sas.local_commit_ack().try_into() {
                                let _ = transport.send_now(&WireFrame::PairingCommitAck { ack });
                                ack_sent = true;
                            }
                        }
                    }
                }
                PairingControlCmd::RejectLocal(code) => {
                    let _ = rt
                        .service
                        .fail_pairing_attempt(attempt_id, PairingAbortReason::UserRejected);
                    let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: code });
                    set_pairing_failed(rt, conn_id, "已取消本次配对");
                    return (false, "已取消本次配对".into());
                }
            }
        }

        incoming.clear();
        match transport.poll_once(&mut incoming, None) {
            Ok(false) => {
                if completed {
                    break;
                }
                let _ = rt
                    .service
                    .fail_pairing_attempt(attempt_id, PairingAbortReason::Disconnected);
                if commit_uncertain {
                    mark_pairing_uncertain(rt, conn_id, "连接断开，配对提交结果不确定");
                } else {
                    set_pairing_failed(rt, conn_id, "对端已断开配对连接");
                }
                break;
            }
            Ok(true) => {}
            Err(_) => {
                if completed {
                    break;
                }
                let _ = rt
                    .service
                    .fail_pairing_attempt(attempt_id, PairingAbortReason::Disconnected);
                if commit_uncertain {
                    mark_pairing_uncertain(rt, conn_id, "连接异常中断，配对提交结果不确定");
                } else {
                    set_pairing_failed(rt, conn_id, "配对连接通信异常");
                }
                break;
            }
        }

        for frame in incoming.drain(..) {
            match frame {
                WireFrame::PairingConfirm { proof } => {
                    match rt
                        .service
                        .receive_pairing_peer_confirmation(attempt_id, &proof, &verifier)
                    {
                        Ok((phase, _)) => {
                            update_pairing_phase_snapshot(
                                rt,
                                conn_id,
                                &phase,
                                &mut commit_uncertain,
                            );
                            if matches!(phase, PairingPhase::CommitUncertain { .. }) && !ack_sent {
                                if let Ok(ack) = sas.local_commit_ack().try_into() {
                                    let _ =
                                        transport.send_now(&WireFrame::PairingCommitAck { ack });
                                    ack_sent = true;
                                }
                            }
                        }
                        Err(reason) => {
                            let _ = transport.send_now(&WireFrame::PairingAbort { reason_code: 7 });
                            set_pairing_failed(rt, conn_id, describe_abort_reason(reason));
                            return (false, describe_abort_reason(reason));
                        }
                    }
                }
                WireFrame::PairingCommitAck { ack } => {
                    match rt
                        .service
                        .receive_pairing_peer_commit_ack(attempt_id, &ack, &verifier)
                    {
                        Ok((PairingPhase::Available { .. }, _)) => {
                            completed = true;
                            if let Ok(mut guard) = rt.pairing.lock() {
                                if guard.control.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                                    guard.control = None;
                                }
                                guard.snapshot.phase = ACTIVE_PAIRING_PHASE_COMPLETED;
                                guard.snapshot.local_confirmed = true;
                                guard.snapshot.peer_confirmed = true;
                                guard.snapshot.detail = "双方已完成确认并建立可信配对".into();
                            }
                            let _ = rt.service.notify_change();
                            // 短暂留窗确保对端收到己方 CommitAck 后再结束临时通道。
                            finish_grace_deadline =
                                Some(Instant::now() + Duration::from_millis(250));
                        }
                        Ok(_) => {}
                        Err(reason) => {
                            mark_pairing_uncertain(rt, conn_id, describe_abort_reason(reason));
                            return (false, describe_abort_reason(reason));
                        }
                    }
                }
                WireFrame::PairingAbort { .. } => {
                    if !completed {
                        let _ = rt
                            .service
                            .fail_pairing_attempt(attempt_id, PairingAbortReason::PeerRejected);
                        if commit_uncertain {
                            mark_pairing_uncertain(rt, conn_id, "对端中止，提交状态不确定");
                        } else {
                            set_pairing_failed(rt, conn_id, "对端已拒绝或取消配对");
                        }
                    }
                    return (completed, "对端中止".into());
                }
                _ => {
                    if !completed {
                        let _ = rt
                            .service
                            .fail_pairing_attempt(attempt_id, PairingAbortReason::InvalidAttempt);
                        set_pairing_failed(rt, conn_id, "收到非法的配对控制帧");
                        return (false, "收到非法的配对控制帧".into());
                    }
                }
            }
        }
    }

    (completed, String::new())
}

fn update_pairing_phase_snapshot(
    rt: &LanRuntime,
    conn_id: u64,
    phase: &PairingPhase,
    commit_uncertain: &mut bool,
) {
    if let Ok(mut guard) = rt.pairing.lock() {
        if guard.control.as_ref().is_some_and(|c| c.conn_id != conn_id) {
            return;
        }
        match phase {
            PairingPhase::AwaitingConfirmation {
                local_confirmed,
                peer_confirmed,
                ..
            } => {
                guard.snapshot.phase = ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION;
                guard.snapshot.local_confirmed = *local_confirmed;
                guard.snapshot.peer_confirmed = *peer_confirmed;
                guard.snapshot.detail = if *local_confirmed && !*peer_confirmed {
                    "本机已确认，等待对方点击确认…".into()
                } else if !*local_confirmed && *peer_confirmed {
                    "对方已确认，请核对短码后点击确认".into()
                } else {
                    "请核对双端配对短码是否完全一致".into()
                };
            }
            PairingPhase::CommitUncertain { .. } => {
                *commit_uncertain = true;
                guard.snapshot.phase = ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN;
                guard.snapshot.local_confirmed = true;
                guard.snapshot.peer_confirmed = true;
                guard.snapshot.detail = "双方均已确认，正在交换持久化完成确认…".into();
            }
            _ => {}
        }
    }
    let _ = rt.service.notify_change();
}

fn mark_pairing_uncertain(rt: &LanRuntime, conn_id: u64, detail: impl Into<String>) {
    if let Ok(mut guard) = rt.pairing.lock() {
        if guard.control.as_ref().is_some_and(|c| c.conn_id == conn_id) {
            guard.control = None;
        }
        guard.snapshot.phase = ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN;
        guard.snapshot.detail = detail.into();
    }
    let _ = rt.service.notify_change();
}

#[allow(clippy::too_many_arguments)]
fn run_outbound_paired(
    rt: &Arc<LanRuntime>,
    conn_id: u64,
    peer_id: DeviceId,
    expected_spki: Vec<u8>,
    addr: SocketAddr,
    connect_intent: ConnectIntent,
    race_won: Option<Arc<AtomicBool>>,
    mut inflight_guard: Option<RaceInflightGuard>,
    switch_outcome: Option<mpsc::Sender<SwitchOutcome>>,
) {
    let mut switch_outcome = SwitchOutcomeSender::new(switch_outcome);
    let peer_key = peer_id.to_string();
    let transport_kind = rt.transport_registry.classify_peer_addr(addr);
    if connect_intent == ConnectIntent::Normal {
        if race_won
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return;
        }
        let skip_because_existing_better_or_same = rt
            .online_peers
            .lock()
            .map(|g| {
                g.get(&peer_key).is_some_and(|entry| {
                    entry.manual_override
                        || !transport_kind.is_higher_priority_than(entry.transport_kind)
                })
            })
            .unwrap_or(false);
        if skip_because_existing_better_or_same {
            return;
        }
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
        log_warn(
            "lan",
            format!(
                "重连已配对设备失败：TCP 不可达 peer={}, addr={addr}（对端可能离线或已解除配对）",
                short_id(&peer_key)
            ),
        );
        switch_outcome.send(SwitchOutcome::Unreachable);
        return;
    };
    if connect_intent == ConnectIntent::Normal
        && race_won
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    {
        return;
    }
    if configure_stream(&stream).is_err() {
        log_warn("lan", "重连失败：无法配置 TCP 连接");
        switch_outcome.send(SwitchOutcome::Unreachable);
        return;
    }
    let Ok(client_cfg) = build_client_config(
        Arc::clone(&rt.local_signer),
        PeerCertPolicy::ExactSpki(expected_spki),
    ) else {
        log_warn("lan", "重连失败：无法构建固定 SPKI 的 TLS 客户端配置");
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    };
    let Ok(server_name) = ServerName::try_from("dropcat.local") else {
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    };
    let Ok(mut conn) = ClientConnection::new(client_cfg, server_name) else {
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    };
    if let Err(err) = complete_tls_handshake(&mut stream, &mut conn, &rt.shutdown) {
        log_warn(
            "lan",
            format!(
                "重连已配对设备失败：双向 TLS 1.3 握手未通过 peer={}, addr={addr}，原因：{err}（对端可能已解除本机配对或网络被拦截）",
                short_id(&peer_key)
            ),
        );
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    }
    let Ok((seen_id, _)) = extract_authenticated_peer(conn.peer_certificates()) else {
        log_warn("lan", "重连失败：无法读取对端证书身份");
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    };
    if seen_id != peer_id {
        log_warn(
            "lan",
            format!(
                "重连失败：对端证书身份不匹配（期望 {}）",
                short_id(&peer_key)
            ),
        );
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    }
    let Ok(crypto) = derive_message_session_from_tls_auto_salt(
        &conn,
        SessionRole::Client,
        CRYPTO_PROTOCOL_VERSION,
        &rt.local_id,
        &peer_id,
    ) else {
        log_warn("lan", "重连失败：无法从 TLS 导出消息会话密钥");
        switch_outcome.send(SwitchOutcome::TlsFailed);
        return;
    };

    let mut transport = FramedTlsTransport::new(stream, conn.into());
    if transport
        .send_now(&WireFrame::SessionHello {
            display_name: rt.display_name(),
            listen_port: rt.listen_port,
            connect_intent,
        })
        .is_err()
    {
        log_warn("lan", "重连失败：发送会话握手信息失败");
        switch_outcome.send(SwitchOutcome::Unreachable);
        return;
    }
    let Ok(first_frame) = transport.recv_until(HANDSHAKE_TIMEOUT, &rt.shutdown) else {
        log_warn("lan", "重连失败：未收到对端会话握手响应");
        switch_outcome.send(SwitchOutcome::Unreachable);
        return;
    };
    let (peer_name, listen_port) = match first_frame {
        WireFrame::SessionHello {
            display_name,
            listen_port,
            ..
        } => (display_name, listen_port),
        WireFrame::PairingRevoked { .. } => {
            // 对端已主动解除配对：本机同步解除信任并保留历史消息与文件。
            let _ = rt.service.unpair_device(&peer_key);
            log_info(
                "lan",
                format!(
                    "对端已解除配对，本机同步解除并保留历史：peer={}",
                    short_id(&peer_key)
                ),
            );
            switch_outcome.send(SwitchOutcome::PeerRejected);
            return;
        }
        _ => {
            log_warn("lan", "重连失败：对端未返回有效会话握手响应");
            switch_outcome.send(SwitchOutcome::TlsFailed);
            return;
        }
    };

    let port = if listen_port != 0 {
        listen_port
    } else {
        addr.port()
    };
    let session_addr = SocketAddr::new(addr.ip(), port);
    // 握手与认证已完成，立即释放 reconnect_inflight 占位，避免会话存续期间阻塞后续切换或断线重连。
    if let Some(ref mut g) = inflight_guard {
        g.release_now();
    }
    run_authenticated_session_loop(
        rt,
        conn_id,
        peer_id,
        peer_name,
        session_addr,
        transport_kind,
        connect_intent,
        crypto,
        &mut transport,
        true,
        race_won,
        Some(switch_outcome),
    );
}

#[allow(clippy::too_many_arguments)]
fn run_authenticated_session_loop(
    rt: &Arc<LanRuntime>,
    conn_id: u64,
    peer_id: DeviceId,
    mut peer_name: String,
    session_addr: SocketAddr,
    transport_kind: TransportKind,
    connect_intent: ConnectIntent,
    crypto: MessageCryptoSession,
    transport: &mut FramedTlsTransport,
    is_outbound: bool,
    race_won: Option<Arc<AtomicBool>>,
    mut switch_outcome: Option<SwitchOutcomeSender>,
) {
    let peer_key = peer_id.to_string();
    let local_key = rt.local_id.to_string();
    let session_addr_str = session_addr.to_string();
    let now_ms = current_unix_millis();
    // Relay 会话没有可直连地址（其地址是临时回环桥接端口），不得写入最后已知地址。
    let last_known_address = match transport_kind {
        TransportKind::Relay => None,
        _ => Some(session_addr_str.clone()),
    };
    let _ =
        rt.service
            .update_authenticated_peer_endpoint(&peer_key, &peer_name, last_known_address);
    // 按真实链路类型持久化端点缓存，严禁将本地回环桥接端口写入 device_endpoints。
    match transport_kind {
        TransportKind::Awdl => {
            let _ = rt.service.upsert_device_endpoint(
                &peer_key,
                EndpointTransport::Awdl,
                "awdl",
                Some(now_ms),
                None,
                now_ms,
            );
        }
        TransportKind::Lan => {
            if !session_addr.ip().is_loopback() && !session_addr.ip().is_unspecified() {
                let _ = rt.service.upsert_device_endpoint(
                    &peer_key,
                    EndpointTransport::Lan,
                    &session_addr_str,
                    Some(now_ms),
                    None,
                    now_ms,
                );
            }
        }
        TransportKind::Relay => {
            let _ = rt.service.upsert_device_endpoint(
                &peer_key,
                EndpointTransport::Relay,
                "relay",
                Some(now_ms),
                None,
                now_ms,
            );
            // 清理旧版本把 Relay 回环桥接端口写入 last_known_address 的记录。
            let _ = rt.service.clear_loopback_last_known_address(&peer_key);
        }
    }
    let chunk_limit = session_file_chunk_limit(transport_kind, transport.peer_minor());
    let wake = if chunk_limit == LARGE_FILE_CHUNK_BYTES {
        match DirectSessionIo::new(&transport.stream) {
            Ok((io, wake)) => {
                transport.direct = Some(io);
                Some(wake)
            }
            Err(err) => {
                log_warn("lan", format!("无法初始化直连会话 I/O：{err}"));
                return;
            }
        }
    } else {
        None
    };
    transport.chunk_limit = chunk_limit;
    let (tx, rx) = SessionSender::channel(wake);
    let chunk_budget = Arc::new(FileChunkBudget::default());
    let shared_crypto = Arc::new(Mutex::new(crypto));
    let pending_acks: Arc<Mutex<Vec<(String, Instant)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let Ok(mut peers) = rt.online_peers.lock() else {
            return;
        };
        if let Some(existing) = peers.get(&peer_key) {
            if connect_intent == ConnectIntent::ManualSwitch {
                // 手动切换无条件替换当前活跃连接（仅当前会话生效）。
            } else if existing.manual_override {
                log_info(
                    "lan",
                    format!(
                        "当前会话已由用户手动锁定通道，保留现有通道：peer={}, existing={:?}",
                        short_id(&peer_key),
                        existing.transport_kind
                    ),
                );
                return;
            } else if transport_kind.is_higher_priority_than(existing.transport_kind) {
                // 自动升级必须等待当前文件传输完成，绝不中途打断进行中的传输。
                if rt.has_active_file_transfer(&peer_key) {
                    log_info(
                        "lan",
                        format!(
                            "当前存在活跃文件传输，暂缓替换连接：peer={}, existing={:?}, incoming={:?}",
                            short_id(&peer_key),
                            existing.transport_kind,
                            transport_kind
                        ),
                    );
                    return;
                }
                // 跨层级高优先级升级：绕过同级破局规则直接覆盖。
            } else if existing
                .transport_kind
                .is_higher_priority_than(transport_kind)
            {
                log_info(
                    "lan",
                    format!(
                        "保留更高优先级通道并释放低优先级连接：peer={}, existing={:?}, incoming={:?}",
                        short_id(&peer_key),
                        existing.transport_kind,
                        transport_kind
                    ),
                );
                return;
            } else {
                // 同层级防双端同时互连震荡：沿用对称破局规则。
                let is_secondary_duplicate =
                    (is_outbound && local_key > peer_key) || (!is_outbound && local_key < peer_key);
                if is_secondary_duplicate {
                    log_info(
                        "lan",
                        format!(
                            "检测到同级同时互连，保留已有稳定通道并释放重复连接：peer={}, outbound={is_outbound}",
                            short_id(&peer_key)
                        ),
                    );
                    return;
                }
            }
        }
        if let Some(flag) = race_won.as_ref() {
            flag.store(true, Ordering::SeqCst);
        }
        let manual_override = connect_intent == ConnectIntent::ManualSwitch;
        let is_new_online = !peers.contains_key(&peer_key);
        peers.insert(
            peer_key.clone(),
            OnlinePeerEntry {
                conn_id,
                display_name: peer_name.clone(),
                remote_addr: session_addr_str.clone(),
                transport_kind,
                manual_override,
                peer_minor: transport.peer_minor(),
                outgoing: tx.clone(),
                crypto: Arc::clone(&shared_crypto),
                pending_acks: Arc::clone(&pending_acks),
            },
        );
        // 若刚从更高优先级通道断线并在短期内通过低优先级重连上线，启动回退防抖冷却窗口。
        if is_new_online && !manual_override {
            if let Ok(mut map) = rt.peer_paths.lock() {
                let state = map.entry(peer_key.clone()).or_default();
                if let Some((prev_kind, disconnected_at)) = state.last_disconnected_transport.take()
                {
                    if disconnected_at.elapsed() < Duration::from_secs(60)
                        && prev_kind.is_higher_priority_than(transport_kind)
                    {
                        state.last_downgrade_at = Some(Instant::now());
                        log_info(
                            "lan",
                            format!(
                                "检测到从 {:?} 回退至 {:?}，进入自动回切冷却期：peer={}",
                                prev_kind,
                                transport_kind,
                                short_id(&peer_key)
                            ),
                        );
                    }
                }
            }
        }
    }
    rt.send_stored_read_receipt_on_connect(&peer_key);
    log_info(
        "lan",
        format!(
            "已认证设备上线：peer={}, name={}, addr={}, transport={:?}, outbound={is_outbound}",
            short_id(&peer_key),
            peer_name,
            session_addr_str,
            transport_kind
        ),
    );
    // 已认证会话建立后，在加密隧道内立即向对端交换本机有效局域网网口列表。
    let local_endpoints = collect_endpoints_for_exchange(rt);
    let _ = tx.send(WireFrame::PeerEndpoints {
        listen_port: rt.listen_port,
        addresses: local_endpoints.clone(),
    });
    let _ = rt.service.notify_change();
    // 已更新 online_peers 并通知上层，此时才报告手动切换成功。
    if let Some(ref mut outcome) = switch_outcome {
        outcome.send(SwitchOutcome::Connected);
    }

    let mut incoming = Vec::new();
    let mut last_ping = Instant::now();
    let mut last_sent_endpoints = local_endpoints;
    let mut last_endpoint_refresh = Instant::now();
    let mut ping_seq = 1u64;
    let mut peer_revoked = false;
    let mut replaced_drain_deadline: Option<Instant> = None;

    loop {
        if rt.shutdown.load(Ordering::SeqCst) {
            break;
        }
        // 检查该会话是否已被解除配对（立即断开）或被同一已认证设备的新连接替换（短暂排空在途消息与 ACK 后断开）。
        let session_state = rt
            .online_peers
            .lock()
            .ok()
            .map(|g| g.get(&peer_key).map(|e| e.conn_id == conn_id));
        match session_state {
            Some(Some(true)) => {}
            Some(Some(false)) => {
                chunk_budget.close();
                let has_pending = pending_acks
                    .lock()
                    .map(|p| !p.is_empty())
                    .unwrap_or(false);
                let drain_window = if has_pending {
                    REPLACED_CONN_PENDING_DRAIN
                } else {
                    Duration::from_millis(400)
                };
                let deadline = *replaced_drain_deadline
                    .get_or_insert_with(|| Instant::now() + drain_window);
                if Instant::now() >= deadline {
                    break;
                }
            }
            Some(None) | None => {
                // 已被主动解除配对或下线：立即切断连接，不做排空延迟。
                break;
            }
        }

        // 活跃连接上超过超时阈值仍未收到 ACK 的出站消息转为 Unknown，避免 UI 永久卡在“发送中…”。
        if let Ok(mut pending) = pending_acks.lock() {
            let now = Instant::now();
            let mut timed_out = Vec::new();
            pending.retain(|(id, sent_at)| {
                if now.duration_since(*sent_at) >= MESSAGE_ACK_TIMEOUT {
                    timed_out.push(id.clone());
                    false
                } else {
                    true
                }
            });
            drop(pending);
            for msg_id in timed_out {
                let _ = rt
                    .service
                    .mark_message_unknown_if_pending(&local_key, &msg_id);
            }
        }

        if replaced_drain_deadline.is_none() && last_ping.elapsed() >= KEEPALIVE_INTERVAL {
            let _ = tx.send(WireFrame::Ping { nonce: ping_seq });
            ping_seq = ping_seq.saturating_add(1);
            last_ping = Instant::now();
        }
        if replaced_drain_deadline.is_none()
            && last_endpoint_refresh.elapsed() >= ENDPOINT_REFRESH_INTERVAL
        {
            let latest_endpoints = collect_endpoints_for_exchange(rt);
            if latest_endpoints != last_sent_endpoints {
                last_sent_endpoints = latest_endpoints.clone();
                let _ = tx.send(WireFrame::PeerEndpoints {
                    listen_port: rt.listen_port,
                    addresses: latest_endpoints,
                });
                log_info(
                    "lan",
                    format!(
                        "检测到本机局域网网口变化，已通过在线会话重新通告对端：peer={}",
                        short_id(&peer_key)
                    ),
                );
            }
            last_endpoint_refresh = Instant::now();
        }
        if replaced_drain_deadline.is_none() {
            maybe_execute_pending_upgrade(rt, peer_id, &peer_key);
        }
        expire_stale_file_offers(rt, &peer_key, conn_id, &tx);

        incoming.clear();
        match transport.poll_once(&mut incoming, Some(&rx)) {
            Ok(true) => {}
            Ok(false) => break,
            Err(err) => {
                log_warn("lan", format!("会话 I/O 中断：conn={conn_id}, transport={transport_kind:?}, {err}"));
                break;
            }
        }

        let mut protocol_error = false;
        for frame in incoming.drain(..) {
            if replaced_drain_deadline.is_some() && matches!(frame,
                WireFrame::FileOffer { .. } | WireFrame::ImageOffer { .. }
                | WireFrame::FileOfferResponse { .. } | WireFrame::FileChunk { .. }
                | WireFrame::FileComplete { .. } | WireFrame::FileProgress { .. }
                | WireFrame::FileResult { .. } | WireFrame::FileCancel { .. }
            ) {
                continue;
            }
            let formatted = matches!(&frame, WireFrame::FormattedMessageEncrypted { .. });
            match frame {
                WireFrame::Ping { nonce } => {
                    let _ = tx.send(WireFrame::Pong { nonce });
                }
                WireFrame::Pong { .. } => {}
                WireFrame::PeerEndpoints {
                    listen_port,
                    addresses,
                } => {
                    handle_incoming_peer_endpoints(
                        rt,
                        peer_id,
                        &peer_key,
                        session_addr,
                        transport_kind,
                        is_outbound,
                        listen_port,
                        addresses,
                    );
                }
                WireFrame::PathProbe { nonce } => {
                    let _ = tx.send(WireFrame::PathProbeAck { nonce });
                }
                WireFrame::PathProbeAck { .. } => {}
                WireFrame::SessionHello { display_name, .. } => {
                    // 会话存续期间对端可能更新展示名称：复用 SessionHello 帧即时同步。
                    let updated = display_name.trim().to_owned();
                    if !updated.is_empty() && updated != peer_name {
                        peer_name = updated.clone();
                        if let Ok(mut peers) = rt.online_peers.lock() {
                            if let Some(entry) = peers.get_mut(&peer_key) {
                                if entry.conn_id == conn_id {
                                    entry.display_name = updated.clone();
                                }
                            }
                        }
                        let _ = rt
                            .service
                            .update_authenticated_peer_endpoint(&peer_key, &updated, None);
                        log_info(
                            "lan",
                            format!(
                                "对端更新展示名称：peer={}, name={updated}",
                                short_id(&peer_key)
                            ),
                        );
                        let _ = rt.service.notify_change();
                    }
                }
                WireFrame::MessageEncrypted { seq, message_id, ciphertext }
                | WireFrame::FormattedMessageEncrypted { seq, message_id, ciphertext } => {
                    let aad = if formatted { MessageAad::Formatted } else { MessageAad::Legacy };
                    let decrypted = {
                        let Ok(mut session) = shared_crypto.lock() else {
                            protocol_error = true;
                            break;
                        };
                        session.decrypt_with_aad(&EncryptedMessageFrame {
                            seq,
                            message_id: MessageId(message_id),
                            ciphertext,
                        }, aad)
                    };
                    let Ok(plain) = decrypted else {
                        // AEAD 验签失败或重放包：立即拒绝并断开该连接。
                        protocol_error = true;
                        break;
                    };
                    let decoded = if formatted {
                        decode_formatted_plaintext(&plain)
                            .map(|(timestamp, text)| (timestamp, text, MessageFormat::Markdown))
                    } else {
                        decode_message_plaintext(&plain)
                            .map(|(timestamp, text)| (timestamp, text, MessageFormat::Plain))
                    };
                    let Ok((created_at_ms, text, format)) = decoded else {
                        protocol_error = true;
                        break;
                    };
                    let normalized;
                    let text = if formatted {
                        normalized = normalize_markdown_source(text);
                        if normalized.len() > MAX_MESSAGE_TEXT_BYTES {
                            protocol_error = true;
                            break;
                        }
                        normalized.as_ref()
                    } else {
                        text
                    };
                    let msg_id_hex = hex_encode_16(&message_id);
                    // 先持久化到 SQLite，成功（新增或幂等重复）后才回传 MessageAck。
                    if rt
                        .service
                        .record_incoming_message_with_format(&peer_key, &msg_id_hex, text, created_at_ms, format)
                        .is_ok()
                    {
                        let _ = tx.send(WireFrame::MessageAck { message_id });
                    }
                }
                WireFrame::MessageAck { message_id } => {
                    let msg_id_hex = hex_encode_16(&message_id);
                    if let Ok(mut pending) = pending_acks.lock() {
                        pending.retain(|(id, _)| id != &msg_id_hex);
                    }
                    let _ = rt.service.mark_outgoing_message_status(
                        &local_key,
                        &msg_id_hex,
                        StoredMessageStatus::Acknowledged,
                    );
                }
                WireFrame::ReadReceipt {
                    created_at_ms,
                    kind,
                    target_id,
                    read_at_ms,
                } => {
                    let kind = match kind {
                        1 => Some(StoredTimelineKind::Message),
                        2 => Some(StoredTimelineKind::File),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        let target_hex = hex_encode_16(&target_id);
                        let _ = rt.service.mark_outgoing_read_receipt(
                            &peer_key,
                            kind,
                            &target_hex,
                            created_at_ms,
                            read_at_ms,
                        );
                    }
                }
                WireFrame::Recall {
                    target_kind,
                    target_id,
                } => {
                    let target_hex = hex_encode_16(&target_id);
                    let now_ms = current_unix_millis();
                    let outcome = match target_kind {
                        1 => rt
                            .service
                            .apply_incoming_message_recall(&peer_key, &target_hex, now_ms)
                            .unwrap_or(RECALL_OUTCOME_REJECTED),
                        2 => {
                            let outcome = rt
                                .service
                                .apply_incoming_file_recall(&peer_key, &target_hex, now_ms)
                                .unwrap_or(RECALL_OUTCOME_REJECTED);
                            if outcome == RECALL_OUTCOME_APPLIED {
                                remove_incoming_file_for_recall(rt, &peer_key, conn_id, &target_hex);
                            }
                            outcome
                        }
                        _ => RECALL_OUTCOME_NOT_FOUND,
                    };
                    let _ = tx.send(WireFrame::RecallResult {
                        target_kind,
                        target_id,
                        outcome,
                    });
                }
                WireFrame::RecallResult {
                    target_kind,
                    target_id,
                    outcome,
                } => {
                    if target_kind == 2 {
                        let target_hex = hex_encode_16(&target_id);
                        if outcome == RECALL_OUTCOME_ALREADY_COMPLETED
                            || outcome == RECALL_OUTCOME_REJECTED
                        {
                            let _ = rt.service.revert_file_recall(&peer_key, &target_hex);
                        }
                        if let Ok(mut ft) = rt.file_transfers.lock() {
                            ft.outgoing_requests.retain(|_, request| {
                                if request.peer_id != peer_key || request.conn_id != conn_id
                                    || !request.cancel.load(Ordering::Acquire)
                                {
                                    return true;
                                }
                                request.files.retain(|item| item.file_id != target_id);
                                !request.files.is_empty()
                            });
                        }
                    }
                }
                WireFrame::ImageOffer { request_id, files } => {
                    handle_incoming_image_offer(
                        rt,
                        &peer_key,
                        conn_id,
                        &peer_name,
                        request_id,
                        files,
                        &tx,
                    );
                }
                WireFrame::FileOffer { request_id, files } => {
                    handle_incoming_file_offer(
                        rt,
                        &peer_key,
                        conn_id,
                        &peer_name,
                        transport_kind,
                        request_id,
                        files,
                        &tx,
                    );
                }
                WireFrame::FileOfferResponse {
                    request_id,
                    accepted,
                    reason_code,
                } => {
                    handle_file_offer_response(
                        rt,
                        &peer_key,
                        conn_id,
                        request_id,
                        accepted,
                        reason_code,
                        &tx,
                        &chunk_budget,
                        chunk_limit,
                    );
                }
                WireFrame::FileChunk {
                    request_id,
                    file_id,
                    data,
                } => {
                    handle_incoming_file_chunk(rt, &peer_key, conn_id, request_id, file_id, &data, &tx);
                }
                WireFrame::FileComplete {
                    request_id,
                    file_id,
                    sha256,
                } => {
                    handle_incoming_file_complete(rt, &peer_key, conn_id, request_id, file_id, sha256, &tx);
                }
                WireFrame::FileResult {
                    request_id,
                    file_id,
                    ok,
                    error,
                } => {
                    handle_outgoing_file_result(rt, &peer_key, conn_id, request_id, file_id, ok, error);
                }
                WireFrame::FileProgress {
                    request_id,
                    file_id,
                    transferred,
                } => {
                    handle_outgoing_file_progress(rt, &peer_key, conn_id, request_id, file_id, transferred);
                }
                WireFrame::FileCancel { request_id, reason } => {
                    handle_file_cancel(rt, &peer_key, conn_id, request_id, reason);
                }
                WireFrame::PairingRevoked { .. } => {
                    // 对端主动解除配对：立即在本地同步解除（保留历史），随后断开当前会话。
                    let _ = rt.service.unpair_device(&peer_key);
                    log_info(
                        "lan",
                        format!(
                            "对端已解除配对，本机同步解除并保留历史：peer={}",
                            short_id(&peer_key)
                        ),
                    );
                    peer_revoked = true;
                }
                _ => {}
            }
        }
        if protocol_error {
            break;
        }
        if peer_revoked {
            break;
        }
    }

    chunk_budget.close();
    drop(rx);
    transport.direct.take();
    let end_reason = if peer_revoked {
        "对端已解除配对"
    } else if replaced_drain_deadline.is_some() {
        "已被新通道替换"
    } else if rt.shutdown.load(Ordering::SeqCst) {
        "运行时停止"
    } else {
        "连接中断或对端关闭"
    };
    log_info(
        "lan",
        format!(
            "已认证会话结束：peer={}, conn={conn_id}, transport={transport_kind:?}, outbound={is_outbound}, reason={end_reason}",
            short_id(&peer_key)
        ),
    );
    let was_current = if let Ok(mut peers) = rt.online_peers.lock() {
        if peers.get(&peer_key).is_some_and(|e| e.conn_id == conn_id) {
            peers.remove(&peer_key);
            true
        } else {
            false
        }
    } else {
        false
    };
    // 无论本连接是正常断线还是被新连接替换，在该连接上发送但仍未收到 ACK 的消息都转为 Unknown，
    // 防止因连接替换（was_current == false）而永久卡在 Pending（“发送中…”）。
    let leftover_pending: Vec<String> = pending_acks
        .lock()
        .map(|mut pending| pending.drain(..).map(|(id, _)| id).collect())
        .unwrap_or_default();
    for msg_id in leftover_pending {
        let _ = rt
            .service
            .mark_message_unknown_if_pending(&local_key, &msg_id);
    }
    if was_current {
        log_info(
            "lan",
            format!("已认证设备下线：peer={}", short_id(&peer_key)),
        );
        if let Ok(mut map) = rt.peer_paths.lock() {
            let state = map.entry(peer_key.clone()).or_default();
            state.last_disconnected_transport = Some((transport_kind, Instant::now()));
            state.pending_upgrade = None;
            // 会话断开后，上次会话的 LAN 出站探活结果一律作废；重连后需重新探活确认。
            state.verified_lan_paths.clear();
            state.last_probe_at.clear();
            state.probing_inflight.clear();
        }
        // 连接断开后，该会话所有未收到 ACK 的 Pending 出站消息标记为 Unknown（结果未知）。
        let _ = rt
            .service
            .mark_pending_messages_unknown(&local_key, &peer_key);
    }
    cleanup_session_file_transfers(rt, &peer_key, conn_id);
    let _ = rt.service.notify_change();
}

fn collect_endpoints_for_exchange(rt: &LanRuntime) -> Vec<EndpointAddr> {
    #[cfg(test)]
    {
        if let Ok(guard) = rt.local_endpoints_override_for_test.lock() {
            if let Some(ref overridden) = *guard {
                return overridden.clone();
            }
        }
    }
    let _ = rt;
    collect_local_exchangeable_endpoints()
}

fn is_allowed_probe_addr(rt: &LanRuntime, addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    if addr.ip().is_loopback() && addr.port() == rt.listen_port {
        return false;
    }
    if is_safe_probe_peer_ip(addr.ip()) {
        return true;
    }
    #[cfg(test)]
    {
        if rt.allow_loopback_probe_for_test.load(Ordering::SeqCst) && addr.ip().is_loopback() {
            return true;
        }
    }
    false
}

fn handle_incoming_peer_endpoints(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    peer_key: &str,
    active_session_addr: SocketAddr,
    active_transport: TransportKind,
    is_outbound: bool,
    peer_listen_port: u16,
    addresses: Vec<EndpointAddr>,
) {
    if peer_listen_port == 0 {
        return;
    }
    let Some(stored) = rt.service.stored_device(peer_key).ok().flatten() else {
        return;
    };
    if stored.pairing_state != PairingState::Available {
        return;
    }
    let expected_spki = stored.public_key;
    let now_ms = current_unix_millis();
    let now_instant = Instant::now();
    let mut to_probe: Vec<SocketAddr> = Vec::new();
    let mut advertised: HashSet<SocketAddr> = HashSet::new();

    for entry in addresses
        .into_iter()
        .take(crate::wire::MAX_EXCHANGED_ENDPOINTS)
    {
        let sock = SocketAddr::new(entry.ip, peer_listen_port);
        if !is_allowed_probe_addr(rt, sock) {
            continue;
        }
        advertised.insert(sock);
        if !sock.ip().is_loopback() && !sock.ip().is_unspecified() {
            let _ = rt.service.upsert_device_endpoint(
                peer_key,
                EndpointTransport::Lan,
                &sock.to_string(),
                None,
                None,
                now_ms,
            );
        }
        let mut should_probe = false;
        if let Ok(mut paths_map) = rt.peer_paths.lock() {
            let state = paths_map.entry(peer_key.to_owned()).or_default();
            state.exchanged_lan_paths.insert(sock);
            // 只有本机主动连入成功（出站）的活跃 LAN 会话才能证明该地址出站可达；
            // 入站会话可能受对端防火墙限制，仍需通过 ProbeOnly 出站探活确认。
            if is_outbound && active_transport == TransportKind::Lan && sock == active_session_addr
            {
                state
                    .verified_lan_paths
                    .entry(sock)
                    .or_insert(VerifiedLanPath {
                        verified_at_ms: now_ms,
                        rtt_ms: 0,
                    });
            } else {
                let recently_probed = state
                    .last_probe_at
                    .get(&sock)
                    .is_some_and(|prev| now_instant.duration_since(*prev) < MIN_PROBE_INTERVAL);
                let already_inflight = state.probing_inflight.contains(&sock);
                if !recently_probed
                    && !already_inflight
                    && state.probing_inflight.len() < MAX_CONCURRENT_PROBES_PER_PEER
                {
                    state.last_probe_at.insert(sock, now_instant);
                    state.probing_inflight.insert(sock);
                    should_probe = true;
                }
            }
        }
        if should_probe {
            to_probe.push(sock);
        }
    }

    // 对端网口列表可能随换网变化：清除不再通告、也非当前活跃会话的过期 LAN 可达记录。
    if let Ok(mut paths_map) = rt.peer_paths.lock() {
        let state = paths_map.entry(peer_key.to_owned()).or_default();
        state.exchanged_lan_paths = advertised.clone();
        state
            .verified_lan_paths
            .retain(|addr, _| *addr == active_session_addr || advertised.contains(addr));
        state
            .last_probe_at
            .retain(|addr, _| advertised.contains(addr));
    }

    for sock in to_probe {
        let worker_rt = Arc::clone(rt);
        let spki = expected_spki.clone();
        let peer_key_owned = peer_key.to_owned();
        if rt
            .spawn_worker("dropcat-path-probe", move || {
                struct ProbeGuard {
                    paths: Arc<Mutex<HashMap<String, PeerMultipathState>>>,
                    peer_key: String,
                    addr: SocketAddr,
                }
                impl Drop for ProbeGuard {
                    fn drop(&mut self) {
                        if let Ok(mut map) = self.paths.lock() {
                            if let Some(state) = map.get_mut(&self.peer_key) {
                                state.probing_inflight.remove(&self.addr);
                            }
                        }
                    }
                }
                let _guard = ProbeGuard {
                    paths: Arc::clone(&worker_rt.peer_paths),
                    peer_key: peer_key_owned.clone(),
                    addr: sock,
                };
                probe_lan_endpoint_worker(&worker_rt, peer_id, &peer_key_owned, spki, sock);
            })
            .is_err()
        {
            if let Ok(mut map) = rt.peer_paths.lock() {
                if let Some(state) = map.get_mut(peer_key) {
                    state.probing_inflight.remove(&sock);
                }
            }
        }
    }
    let _ = rt.service.notify_change();
}

/// 已通过 Relay 在线时，周期性重新探活所有已知/新上报的局域网候选；
/// 一旦某条 LAN 路径出站可达，`probe_lan_endpoint_worker` 会记录为已验证并触发自动优选升级。
fn probe_lan_candidates_while_on_relay(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    peer_key: &str,
    expected_spki: &[u8],
) {
    if rt.shutdown.load(Ordering::SeqCst) {
        return;
    }
    let mut candidates: Vec<SocketAddr> = Vec::new();
    if let Ok(map) = rt.peer_paths.lock() {
        if let Some(state) = map.get(peer_key) {
            candidates.extend(state.exchanged_lan_paths.iter().copied());
            candidates.extend(state.verified_lan_paths.keys().copied());
        }
    }
    if let Some(source) = rt
        .relay_candidate_source
        .lock()
        .ok()
        .and_then(|g| g.clone())
    {
        for addr in source.candidate_addrs(peer_key) {
            if rt.transport_registry.classify_peer_addr(addr) == TransportKind::Lan {
                candidates.push(addr);
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();

    let now = Instant::now();
    let mut to_probe: Vec<SocketAddr> = Vec::new();
    if let Ok(mut map) = rt.peer_paths.lock() {
        let state = map.entry(peer_key.to_owned()).or_default();
        for addr in candidates {
            if state.verified_lan_paths.contains_key(&addr) || !is_allowed_probe_addr(rt, addr) {
                continue;
            }
            let recently_probed = state
                .last_probe_at
                .get(&addr)
                .is_some_and(|prev| now.duration_since(*prev) < RELAY_LAN_REPROBE_INTERVAL);
            if recently_probed || state.probing_inflight.contains(&addr) {
                continue;
            }
            if state.probing_inflight.len() >= MAX_CONCURRENT_PROBES_PER_PEER {
                break;
            }
            state.last_probe_at.insert(addr, now);
            state.probing_inflight.insert(addr);
            to_probe.push(addr);
        }
    }

    for addr in to_probe {
        let worker_rt = Arc::clone(rt);
        let spki = expected_spki.to_vec();
        let peer_key_owned = peer_key.to_owned();
        if rt
            .spawn_worker("dropcat-relay-lan-probe", move || {
                struct ProbeGuard {
                    paths: Arc<Mutex<HashMap<String, PeerMultipathState>>>,
                    peer_key: String,
                    addr: SocketAddr,
                }
                impl Drop for ProbeGuard {
                    fn drop(&mut self) {
                        if let Ok(mut map) = self.paths.lock() {
                            if let Some(state) = map.get_mut(&self.peer_key) {
                                state.probing_inflight.remove(&self.addr);
                            }
                        }
                    }
                }
                let _guard = ProbeGuard {
                    paths: Arc::clone(&worker_rt.peer_paths),
                    peer_key: peer_key_owned.clone(),
                    addr,
                };
                probe_lan_endpoint_worker(&worker_rt, peer_id, &peer_key_owned, spki, addr);
            })
            .is_err()
        {
            if let Ok(mut map) = rt.peer_paths.lock() {
                if let Some(state) = map.get_mut(peer_key) {
                    state.probing_inflight.remove(&addr);
                }
            }
        }
    }
    // 这里不能无条件 notify_change：本函数由 1 秒重连心跳对每个 Relay 在线设备调用一次，
    // 无条件递增事件序号会让客户端每秒重载一次设备列表（macOS refreshHistory / Windows state-changed）。
    // 探活真正改变用户可见状态时（成功写入 verified_lan_paths）由 probe_lan_endpoint_worker 自行通知。
}

fn probe_lan_endpoint_worker(
    rt: &Arc<LanRuntime>,
    peer_id: DeviceId,
    peer_key: &str,
    expected_spki: Vec<u8>,
    addr: SocketAddr,
) {
    if rt.shutdown.load(Ordering::SeqCst) || !is_allowed_probe_addr(rt, addr) {
        return;
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) else {
        return;
    };
    if configure_stream(&stream).is_err() {
        return;
    }
    let Ok(client_cfg) = build_client_config(
        Arc::clone(&rt.local_signer),
        PeerCertPolicy::ExactSpki(expected_spki),
    ) else {
        return;
    };
    let Ok(server_name) = ServerName::try_from("dropcat.local") else {
        return;
    };
    let Ok(mut conn) = ClientConnection::new(client_cfg, server_name) else {
        return;
    };
    if complete_tls_handshake_with_timeout(&mut stream, &mut conn, &rt.shutdown, PROBE_TIMEOUT)
        .is_err()
    {
        return;
    }
    let Ok((seen_id, _)) = extract_authenticated_peer(conn.peer_certificates()) else {
        return;
    };
    if seen_id != peer_id {
        return;
    }
    let mut transport = FramedTlsTransport::new(stream, conn.into());
    if transport
        .send_now(&WireFrame::SessionHello {
            display_name: rt.display_name(),
            listen_port: rt.listen_port,
            connect_intent: ConnectIntent::ProbeOnly,
        })
        .is_err()
    {
        return;
    }
    let Ok(WireFrame::SessionHello { .. }) = transport.recv_until(PROBE_TIMEOUT, &rt.shutdown)
    else {
        return;
    };
    let nonce = current_unix_millis() as u64;
    let started = Instant::now();
    if transport.send_now(&WireFrame::PathProbe { nonce }).is_err() {
        return;
    }
    let Ok(WireFrame::PathProbeAck { nonce: ack }) =
        transport.recv_until(PROBE_TIMEOUT, &rt.shutdown)
    else {
        return;
    };
    if ack != nonce {
        return;
    }
    let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let now_ms = current_unix_millis();
    if let Ok(mut map) = rt.peer_paths.lock() {
        let state = map.entry(peer_key.to_owned()).or_default();
        state.verified_lan_paths.insert(
            addr,
            VerifiedLanPath {
                verified_at_ms: now_ms,
                rtt_ms,
            },
        );
    }
    if !addr.ip().is_loopback() && !addr.ip().is_unspecified() {
        let _ = rt.service.upsert_device_endpoint(
            peer_key,
            EndpointTransport::Lan,
            &addr.to_string(),
            Some(now_ms),
            Some(i64::from(rtt_ms)),
            now_ms,
        );
    }
    log_info(
        "lan",
        format!(
            "路径探活成功：peer={}, addr={addr}, rtt={}ms",
            short_id(peer_key),
            rtt_ms
        ),
    );
    let _ = rt.service.notify_change();
    // 若当前活跃连接为更低优先级通道（例如 Relay），探活确认 LAN 可达后立即按优先级尝试自动升级。
    let _ = rt.request_auto_upgrade(peer_id, addr);
}

fn effective_upgrade_cooldown(rt: &LanRuntime) -> Duration {
    #[cfg(test)]
    {
        if let Ok(guard) = rt.cooldown_override_for_test.lock() {
            if let Some(d) = *guard {
                return d;
            }
        }
    }
    let _ = rt;
    DOWNGRADE_UPGRADE_COOLDOWN
}

fn maybe_execute_pending_upgrade(rt: &Arc<LanRuntime>, peer_id: DeviceId, peer_key: &str) {
    let cooldown = effective_upgrade_cooldown(rt);
    let target = {
        let Ok(mut map) = rt.peer_paths.lock() else {
            return;
        };
        let Some(state) = map.get_mut(peer_key) else {
            return;
        };
        let Some(ref pending) = state.pending_upgrade else {
            return;
        };
        if state
            .last_downgrade_at
            .is_some_and(|t| t.elapsed() < cooldown)
        {
            return;
        }
        if rt.has_active_file_transfer(peer_key) {
            return;
        }
        let target_addr = pending.target_addr;
        state.pending_upgrade = None;
        target_addr
    };
    let _ = rt.request_auto_upgrade(peer_id, target);
}

fn complete_tls_handshake_with_timeout<C>(
    stream: &mut TcpStream,
    conn: &mut ConnectionCommon<C>,
    shutdown: &AtomicBool,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while conn.is_handshaking() {
        if shutdown.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "运行时正在停止"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS 1.3 握手超时"));
        }
        while conn.wants_write() {
            conn.write_tls(stream)?;
        }
        match conn.read_tls(stream) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "握手期间对端断开",
                ));
            }
            Ok(_) => {
                conn.process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => return Err(e),
        }
    }
    while conn.wants_write() {
        conn.write_tls(stream)?;
    }
    Ok(())
}

fn expire_stale_file_offers(rt: &LanRuntime, peer_key: &str, conn_id: u64, tx: &SessionSender) {
    let now_instant = Instant::now();
    let expired: Vec<PendingIncomingOffer> = {
        let Ok(mut ft) = rt.file_transfers.lock() else {
            return;
        };
        let keys: Vec<String> = ft
            .pending_offers
            .iter()
            .filter(|(_, o)| o.peer_id == peer_key && o.conn_id == conn_id && now_instant >= o.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| ft.pending_offers.remove(&k))
            .collect()
    };
    if expired.is_empty() {
        return;
    }
    let now_ms = current_unix_millis();
    for offer in expired {
        for f in &offer.files {
            let _ = rt.service.update_file_transfer(
                &hex_encode_16(&f.file_id),
                StoredTransferStatus::Rejected,
                0,
                Some("等待确认已超时".into()),
                now_ms,
            );
        }
        let _ = tx.send(WireFrame::FileOfferResponse {
            request_id: offer.request_id_bytes,
            accepted: false,
            reason_code: 2,
        });
    }
    let _ = rt.service.notify_change();
}

fn handle_incoming_image_offer(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    peer_name: &str,
    request_id: [u8; 16],
    files: Vec<FileOfferEntry>,
    tx: &SessionSender,
) {
    let reject = |reason_code: u8| {
        let _ = tx.send(WireFrame::FileOfferResponse {
            request_id,
            accepted: false,
            reason_code,
        });
    };
    if files.is_empty() || files.len() > MAX_FILES_PER_OFFER {
        reject(4);
        return;
    }
    let mut sanitized = Vec::with_capacity(files.len());
    let mut total = 0u64;
    for entry in files {
        let Ok(safe_name) = sanitize_file_name(&entry.name) else {
            reject(4);
            return;
        };
        if !is_supported_image_name(&safe_name)
            || entry.size == 0
            || entry.size > MAX_IMAGE_BYTES
        {
            reject(6);
            return;
        }
        total = total.saturating_add(entry.size);
        if total > MAX_IMAGE_BATCH_BYTES {
            reject(6);
            return;
        }
        sanitized.push(FileOfferEntry {
            file_id: entry.file_id,
            name: safe_name,
            size: entry.size,
        });
    }
    let Some(media_root) = rt.service.media_cache_dir() else {
        reject(3);
        return;
    };
    let save_dir = media_root.join(peer_key);
    if fs::create_dir_all(&save_dir).is_err() {
        reject(3);
        return;
    }

    let req_hex = hex_encode_16(&request_id);
    let now_ms = current_unix_millis();
    for f in &sanitized {
        let _ = rt.service.create_file_record(
            peer_key,
            &hex_encode_16(&f.file_id),
            &req_hex,
            StoredDirection::Incoming,
            StoredFileKind::Image,
            &f.name,
            f.size,
            None,
            StoredTransferStatus::Pending,
            now_ms,
        );
    }
    if let Ok(mut ft) = rt.file_transfers.lock() {
        ft.pending_offers.insert(
            req_hex.clone(),
            PendingIncomingOffer {
                conn_id,
                request_id_bytes: request_id,
                peer_id: peer_key.to_owned(),
                peer_name: peer_name.to_owned(),
                files: sanitized,
                expires_at: Instant::now() + FILE_OFFER_TIMEOUT,
            },
        );
    }
    if rt.accept_file_offer(&req_hex, &save_dir).is_err() {
        let still_pending = rt
            .file_transfers
            .lock()
            .ok()
            .and_then(|mut ft| ft.pending_offers.remove(&req_hex))
            .is_some();
        if still_pending {
            reject(3);
        }
    }
    let _ = rt.service.notify_change();
}

fn handle_incoming_file_offer(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    peer_name: &str,
    transport_kind: TransportKind,
    request_id: [u8; 16],
    files: Vec<FileOfferEntry>,
    tx: &SessionSender,
) {
    if files.is_empty() || files.len() > MAX_FILES_PER_OFFER {
        let _ = tx.send(WireFrame::FileOfferResponse {
            request_id,
            accepted: false,
            reason_code: 4,
        });
        return;
    }
    // 接收端双重校验：经 Relay 会话收到任一 >= 200 MiB 文件时立即以专用 reason_code=5 拒绝，
    // 不写 SQLite 记录也不落盘。
    if transport_kind == TransportKind::Relay
        && files.iter().any(|entry| entry.size >= MAX_RELAY_FILE_BYTES)
    {
        log_warn(
            "file",
            format!(
                "接收端拒绝经 Relay 发来的超限 FileOffer：peer={}",
                short_id(peer_key)
            ),
        );
        let _ = tx.send(WireFrame::FileOfferResponse {
            request_id,
            accepted: false,
            reason_code: 5,
        });
        return;
    }
    // 严格校验全部文件名（拒绝路径穿越、分隔符、控制字符、保留名），任一项不合法整批拒收。
    let mut sanitized = Vec::with_capacity(files.len());
    for entry in files {
        let Ok(safe_name) = sanitize_file_name(&entry.name) else {
            let _ = tx.send(WireFrame::FileOfferResponse {
                request_id,
                accepted: false,
                reason_code: 4,
            });
            return;
        };
        sanitized.push(FileOfferEntry {
            file_id: entry.file_id,
            name: safe_name,
            size: entry.size,
        });
    }

    let req_hex = hex_encode_16(&request_id);
    let now_ms = current_unix_millis();
    for f in &sanitized {
        let _ = rt.service.create_file_record(
            peer_key,
            &hex_encode_16(&f.file_id),
            &req_hex,
            StoredDirection::Incoming,
            StoredFileKind::File,
            &f.name,
            f.size,
            None,
            StoredTransferStatus::Pending,
            now_ms,
        );
    }

    if let Ok(mut ft) = rt.file_transfers.lock() {
        ft.pending_offers.insert(
            req_hex,
            PendingIncomingOffer {
                conn_id,
                request_id_bytes: request_id,
                peer_id: peer_key.to_owned(),
                peer_name: peer_name.to_owned(),
                files: sanitized,
                expires_at: Instant::now() + FILE_OFFER_TIMEOUT,
            },
        );
    }
    let _ = rt.service.notify_change();
}

fn handle_file_offer_response(
    rt: &Arc<LanRuntime>,
    peer_key: &str,
    conn_id: u64,
    request_id: [u8; 16],
    accepted: bool,
    reason_code: u8,
    tx: &SessionSender,
    budget: &Arc<FileChunkBudget>,
    chunk_limit: usize,
) {
    let req_hex = hex_encode_16(&request_id);
    if !accepted {
        let removed = rt.file_transfers.lock().ok().and_then(|mut ft| {
            if ft
                .outgoing_requests
                .get(&req_hex)
                .is_some_and(|r| r.peer_id == peer_key && r.conn_id == conn_id && !r.started)
            {
                ft.outgoing_requests.remove(&req_hex)
            } else {
                None
            }
        });
        if let Some(req) = removed {
            let now_ms = current_unix_millis();
            let reason = match reason_code {
                1 => "对方已拒绝接收文件",
                2 => "对方确认超时",
                3 => "对方磁盘剩余空间不足",
                4 => "文件请求校验未通过",
                5 => "超过中继小文件上限（200 MB），请改用直连、AWDL 或有线",
                _ => "对方未接受文件请求",
            };
            let status = if reason_code == 3 || reason_code == 4 || reason_code == 5 {
                StoredTransferStatus::Failed
            } else {
                StoredTransferStatus::Rejected
            };
            for item in req.files {
                let _ = rt.service.update_file_transfer(
                    &item.file_id_hex,
                    status,
                    0,
                    Some(reason.into()),
                    now_ms,
                );
            }
            let _ = rt.service.notify_change();
        }
        return;
    }

    // 接收方已显式同意：提取文件列表并启动后台流式发送线程。
    let items_to_send: Option<Vec<OutgoingFileItem>> = {
        let Ok(mut ft) = rt.file_transfers.lock() else {
            return;
        };
        let Some(req) = ft.outgoing_requests.get_mut(&req_hex) else {
            return;
        };
        if req.peer_id != peer_key || req.conn_id != conn_id || req.started || req.cancel.load(Ordering::Acquire) {
            return;
        }
        req.started = true;
        let now = current_unix_millis();
        for item in &req.files {
            let _ = rt.service.update_file_transfer(&item.file_id_hex, StoredTransferStatus::Accepted, 0, None, now);
        }
        Some(req.files.clone())
    };
    let Some(items) = items_to_send else {
        return;
    };
    let rt_send = Arc::clone(rt);
    let tx_send = tx.clone();
    let budget = Arc::clone(budget);
    if rt.spawn_worker("dropcat-file-send", move || {
        stream_outgoing_files(&rt_send, request_id, items, &tx_send, &budget, chunk_limit);
    }).is_err() {
        fail_outgoing_request(rt, &req_hex, "无法启动文件发送");
        let _ = tx.send(WireFrame::FileCancel { request_id, reason: "无法启动文件发送".into() });
    }
}

fn fail_outgoing_request(rt: &LanRuntime, request_id: &str, reason: &str) {
    if let Ok(mut ft) = rt.file_transfers.lock() {
        if let Some(req) = ft.outgoing_requests.remove(request_id) {
            req.cancel.store(true, Ordering::Release);
            for item in req.files {
                let _ = rt.service.update_file_transfer(
                    &item.file_id_hex, StoredTransferStatus::Failed, item.confirmed_bytes,
                    Some(reason.into()), current_unix_millis(),
                );
            }
        }
    }
}

fn stream_outgoing_files(
    rt: &LanRuntime,
    request_id: [u8; 16],
    items: Vec<OutgoingFileItem>,
    tx: &SessionSender,
    budget: &Arc<FileChunkBudget>,
    chunk_limit: usize,
) {
    for item in items {
        if item.is_cancelled() {
            continue;
        }
        if rt.shutdown.load(Ordering::Acquire) || budget.is_closed() {
            return;
        }
        if let Err(err) = stream_file(request_id, &item, tx, budget, chunk_limit) {
            if !budget.is_closed() && !item.request_cancel.load(Ordering::Acquire) {
                fail_outgoing_request(rt, &hex_encode_16(&request_id), &err.to_string());
                let _ = tx.send(WireFrame::FileCancel {
                    request_id, reason: "发送方读取文件中断".into(),
                });
            }
            return;
        }
    }
}

fn stream_file(
    request_id: [u8; 16],
    item: &OutgoingFileItem,
    tx: &SessionSender,
    budget: &Arc<FileChunkBudget>,
    chunk_limit: usize,
) -> io::Result<()> {
    let mut file = File::open(&item.path)
        .map_err(|e| io::Error::new(e.kind(), "无法读取源文件"))?;
    let mut hasher = Sha256::new();
    let mut remaining = item.size;
    while let Some(permit) = budget.acquire(item) {
        let frame = if remaining == 0 {
            let mut extra = [0];
            let n = loop {
                match file.read(&mut extra) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => break result,
                }
            }.map_err(|e| io::Error::new(e.kind(), "读取源文件失败"))?;
            if n != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "发送过程中源文件大小发生变化"));
            }
            WireFrame::FileComplete { request_id, file_id: item.file_id, sha256: hasher.clone().finalize().into() }
        } else {
            let len = remaining.min(chunk_limit as u64) as usize;
            let mut data = vec![0; len];
            file.read_exact(&mut data)
                .map_err(|e| io::Error::new(e.kind(), "读取源文件失败或文件大小发生变化"))?;
            hasher.update(&data);
            remaining -= len as u64;
            WireFrame::FileChunk { request_id, file_id: item.file_id, data }
        };
        let done = matches!(frame, WireFrame::FileComplete { .. });
        if item.is_cancelled() || budget.is_closed() {
            return Ok(());
        }
        tx.enqueue(QueuedFrame {
            frame,
            file: Some(QueuedFile {
                request_cancel: Arc::clone(&item.request_cancel),
                file_cancel: Arc::clone(&item.file_cancel),
                permit,
            }),
        }).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "传输连接已断开"))?;
        if done {
            return Ok(());
        }
    }
    Ok(())
}

fn handle_incoming_file_chunk(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    request_id: [u8; 16],
    file_id: [u8; 16],
    data: &[u8],
    tx: &SessionSender,
) {
    let key = (hex_encode_16(&request_id), hex_encode_16(&file_id));
    let mut failed_error: Option<String> = None;
    let mut progress_update: Option<u64> = None;

    if let Ok(mut ft) = rt.file_transfers.lock() {
        let Some(active) = ft.active_incoming.get_mut(&key) else {
            // 未经接收确认的文件数据块：直接忽略并回报拒绝，绝不写盘！
            let _ = tx.send(WireFrame::FileResult {
                request_id,
                file_id,
                ok: false,
                error: "未授权的文件数据块".into(),
            });
            return;
        };
        if active.peer_id != peer_key || active.conn_id != conn_id {
            return;
        }
        if active.receiver.is_none() {
            match StagedFileReceiver::create(
                &active.save_dir,
                &active.safe_name,
                active.expected_size,
                &key.1,
            ) {
                Ok(r) => active.receiver = Some(r),
                Err(err) => {
                    failed_error = Some(err.to_string());
                }
            }
        }
        if failed_error.is_none() {
            if let Some(receiver) = active.receiver.as_mut() {
                match receiver.write_chunk(data) {
                    Ok(written) => {
                        if written.saturating_sub(active.last_persisted_bytes)
                            >= PROGRESS_PERSIST_INTERVAL_BYTES
                            || written == active.expected_size
                        {
                            active.last_persisted_bytes = written;
                            progress_update = Some(written);
                        }
                    }
                    Err(err) => {
                        failed_error = Some(err.to_string());
                    }
                }
            }
        }
        if failed_error.is_some() {
            // 移除即触发 StagedFileReceiver::drop 自动删除临时文件。
            ft.active_incoming.remove(&key);
        }
    }

    if let Some(err_msg) = failed_error {
        let _ = rt.service.update_file_transfer(
            &key.1,
            StoredTransferStatus::Failed,
            0,
            Some(err_msg.clone()),
            current_unix_millis(),
        );
        let _ = tx.send(WireFrame::FileResult {
            request_id,
            file_id,
            ok: false,
            error: err_msg,
        });
    } else if let Some(written) = progress_update {
        let _ = rt.service.update_file_transfer(
            &key.1,
            StoredTransferStatus::Transferring,
            written,
            None,
            current_unix_millis(),
        );
        // 回报真实已落盘字节数，让发送端展示与实际接收一致的进度。
        let _ = tx.send(WireFrame::FileProgress {
            request_id,
            file_id,
            transferred: written,
        });
    }
}

fn handle_incoming_file_complete(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    request_id: [u8; 16],
    file_id: [u8; 16],
    sha256: [u8; 32],
    tx: &SessionSender,
) {
    let key = (hex_encode_16(&request_id), hex_encode_16(&file_id));
    let active = rt.file_transfers.lock().ok().and_then(|mut ft| {
        if ft
            .active_incoming
            .get(&key)
            .is_some_and(|a| a.peer_id == peer_key && a.conn_id == conn_id)
        {
            ft.active_incoming.remove(&key)
        } else {
            None
        }
    });
    let Some(mut active) = active else {
        let _ = tx.send(WireFrame::FileResult {
            request_id,
            file_id,
            ok: false,
            error: "未授权的文件完成帧".into(),
        });
        return;
    };

    // 支持 0 字节文件（直接收到 FileComplete 时懒创建空临时文件）。
    let receiver = match active.receiver.take() {
        Some(r) => r,
        None => match StagedFileReceiver::create(
            &active.save_dir,
            &active.safe_name,
            active.expected_size,
            &key.1,
        ) {
            Ok(r) => r,
            Err(err) => {
                let msg = err.to_string();
                let _ = rt.service.update_file_transfer(
                    &key.1,
                    StoredTransferStatus::Failed,
                    0,
                    Some(msg.clone()),
                    current_unix_millis(),
                );
                let _ = tx.send(WireFrame::FileResult {
                    request_id,
                    file_id,
                    ok: false,
                    error: msg,
                });
                return;
            }
        },
    };

    let expected_hex = hex_encode_32_bytes(&sha256);
    if let Ok(file) = rt.service.file_for_peer(peer_key, &key.1) {
        if file.kind == StoredFileKind::Image
            && !sniff_image_file(receiver.temp_path()).unwrap_or(false)
        {
            let msg = "图片内容校验失败".to_owned();
            let _ = rt.service.update_file_transfer(
                &key.1,
                StoredTransferStatus::Failed,
                0,
                Some(msg.clone()),
                current_unix_millis(),
            );
            let _ = tx.send(WireFrame::FileResult {
                request_id,
                file_id,
                ok: false,
                error: msg,
            });
            return;
        }
    }
    match receiver.finalize_and_commit(&expected_hex) {
        Ok((final_path, actual_hex)) => {
            let final_str = final_path.to_string_lossy().into_owned();
            let _ = rt.service.complete_file_transfer(
                &key.1,
                Some(&final_str),
                Some(&actual_hex),
                active.expected_size,
                current_unix_millis(),
            );
            let _ = tx.send(WireFrame::FileResult {
                request_id,
                file_id,
                ok: true,
                error: String::new(),
            });
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = rt.service.update_file_transfer(
                &key.1,
                StoredTransferStatus::Failed,
                0,
                Some(msg.clone()),
                current_unix_millis(),
            );
            let _ = tx.send(WireFrame::FileResult {
                request_id,
                file_id,
                ok: false,
                error: msg,
            });
        }
    }
}

fn handle_outgoing_file_progress(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    request_id: [u8; 16],
    file_id: [u8; 16],
    transferred: u64,
) {
    let req_hex = hex_encode_16(&request_id);
    let fid_hex = hex_encode_16(&file_id);
    let Ok(mut ft) = rt.file_transfers.lock() else { return };
    let Some(req) = ft.outgoing_requests.get_mut(&req_hex) else { return };
    if req.peer_id != peer_key || req.conn_id != conn_id || !req.started {
        return;
    }
    let Some(item) = req.files.iter_mut().find(|f| f.file_id_hex == fid_hex) else { return };
    if item.is_cancelled() || transferred <= item.confirmed_bytes || transferred > item.size {
        return;
    }
    if rt.service.update_file_transfer(
        &fid_hex, StoredTransferStatus::Transferring, transferred, None, current_unix_millis(),
    ).is_ok() {
        item.confirmed_bytes = transferred;
    }
}

fn handle_outgoing_file_result(
    rt: &LanRuntime,
    peer_key: &str,
    conn_id: u64,
    request_id: [u8; 16],
    file_id: [u8; 16],
    ok: bool,
    error: String,
) {
    let req_hex = hex_encode_16(&request_id);
    let fid_hex = hex_encode_16(&file_id);
    let Ok(mut ft) = rt.file_transfers.lock() else { return };
    let Some(req) = ft.outgoing_requests.get_mut(&req_hex) else { return };
    if req.peer_id != peer_key || req.conn_id != conn_id || !req.started {
        return;
    }
    let Some(pos) = req.files.iter().position(|f| f.file_id_hex == fid_hex) else { return };
    let item = req.files.remove(pos);
    item.file_cancel.store(true, Ordering::Release);
    if req.files.is_empty() {
        ft.outgoing_requests.remove(&req_hex);
    }
    let now_ms = current_unix_millis();
    if ok {
        let _ = rt.service.complete_file_transfer(&fid_hex, None, None, item.size, now_ms);
    } else {
        let _ = rt.service.update_file_transfer(
            &fid_hex, StoredTransferStatus::Failed, item.confirmed_bytes,
            Some(if error.is_empty() { "对方校验或写入失败".into() } else { error }), now_ms,
        );
    }
}

/// Removes a recalled file from pending offers and active incoming transfers.
/// Returns true when an unfinished transfer was actually removed.
fn remove_incoming_file_for_recall(rt: &LanRuntime, peer_key: &str, conn_id: u64, file_id_hex: &str) -> bool {
    let mut removed = false;
    if let Ok(mut ft) = rt.file_transfers.lock() {
        let request_ids: Vec<String> = ft
            .pending_offers
            .iter()
            .filter(|(_, offer)| offer.peer_id == peer_key && offer.conn_id == conn_id)
            .map(|(id, _)| id.clone())
            .collect();
        for request_id in request_ids {
            if let Some(offer) = ft.pending_offers.get_mut(&request_id) {
                let before = offer.files.len();
                offer.files.retain(|f| hex_encode_16(&f.file_id) != file_id_hex);
                if offer.files.len() != before {
                    removed = true;
                }
                if offer.files.is_empty() {
                    ft.pending_offers.remove(&request_id);
                }
            }
        }
        let active_keys: Vec<(String, String)> = ft
            .active_incoming
            .iter()
            .filter(|((_, file_id), active)| {
                file_id == file_id_hex && active.peer_id == peer_key && active.conn_id == conn_id
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in active_keys {
            ft.active_incoming.remove(&key);
            removed = true;
        }
    }
    if removed {
        let _ = rt.service.update_file_transfer(
            file_id_hex,
            StoredTransferStatus::Failed,
            0,
            Some("对方已撤回".into()),
            current_unix_millis(),
        );
    }
    removed
}

fn handle_file_cancel(rt: &LanRuntime, peer_key: &str, conn_id: u64, request_id: [u8; 16], reason: String) {    let req_hex = hex_encode_16(&request_id);
    let now_ms = current_unix_millis();
    let err_text = if reason.is_empty() {
        "对方取消了文件传输".into()
    } else {
        reason
    };
    if let Ok(mut ft) = rt.file_transfers.lock() {
        if ft
            .pending_offers
            .get(&req_hex)
            .is_some_and(|o| o.peer_id == peer_key && o.conn_id == conn_id)
        {
            if let Some(offer) = ft.pending_offers.remove(&req_hex) {
                for f in offer.files {
                    let _ = rt.service.update_file_transfer(
                        &hex_encode_16(&f.file_id),
                        StoredTransferStatus::Failed,
                        0,
                        Some(err_text.clone()),
                        now_ms,
                    );
                }
            }
        }
        let keys: Vec<(String, String)> = ft
            .active_incoming
            .iter()
            .filter(|((r, _), a)| r == &req_hex && a.peer_id == peer_key && a.conn_id == conn_id)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            // Drop 自动删除未完成的临时文件。
            ft.active_incoming.remove(&k);
            let _ = rt.service.update_file_transfer(
                &k.1,
                StoredTransferStatus::Failed,
                0,
                Some(err_text.clone()),
                now_ms,
            );
        }
    }
}

fn cleanup_session_file_transfers(rt: &LanRuntime, peer_key: &str, conn_id: u64) {
    let now_ms = current_unix_millis();
    let Ok(mut ft) = rt.file_transfers.lock() else {
        return;
    };
    let offer_keys: Vec<String> = ft
        .pending_offers
        .iter()
        .filter(|(_, o)| o.peer_id == peer_key && o.conn_id == conn_id)
        .map(|(k, _)| k.clone())
        .collect();
    for k in offer_keys {
        if let Some(offer) = ft.pending_offers.remove(&k) {
            for f in offer.files {
                let _ = rt.service.update_file_transfer(
                    &hex_encode_16(&f.file_id),
                    StoredTransferStatus::Failed,
                    0,
                    Some("连接已断开".into()),
                    now_ms,
                );
            }
        }
    }

    let in_keys: Vec<(String, String)> = ft
        .active_incoming
        .iter()
        .filter(|(_, a)| a.peer_id == peer_key && a.conn_id == conn_id)
        .map(|(k, _)| k.clone())
        .collect();
    for k in in_keys {
        ft.active_incoming.remove(&k);
        let _ = rt.service.update_file_transfer(
            &k.1,
            StoredTransferStatus::Failed,
            0,
            Some("连接已断开，已清理未完成临时文件".into()),
            now_ms,
        );
    }

    let out_keys: Vec<String> = ft
        .outgoing_requests
        .iter()
        .filter(|(_, r)| r.peer_id == peer_key && r.conn_id == conn_id)
        .map(|(k, _)| k.clone())
        .collect();
    for k in out_keys {
        if let Some(req) = ft.outgoing_requests.remove(&k) {
            req.cancel.store(true, Ordering::Release);
            for item in req.files {
                let _ = rt.service.update_file_transfer(
                    &item.file_id_hex,
                    StoredTransferStatus::Failed,
                    item.confirmed_bytes,
                    Some("连接已断开".into()),
                    now_ms,
                );
            }
        }
    }
}

fn hex_encode_32_bytes(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn current_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn generate_message_id_bytes() -> Result<[u8; 16], CoreError> {
    let mut bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| CoreError::Unavailable)?;
    Ok(bytes)
}

fn hex_encode_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_message_id_hex(hex: &str) -> Result<[u8; 16], CoreError> {
    if hex.len() != 32 || !hex.is_ascii() {
        return Err(CoreError::InvalidInput);
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| CoreError::InvalidInput)?;
        bytes[idx] = u8::from_str_radix(s, 16).map_err(|_| CoreError::InvalidInput)?;
    }
    Ok(bytes)
}

fn encrypt_chat_message(
    session: &mut MessageCryptoSession,
    message_id: [u8; 16],
    timestamp: i64,
    text: &str,
    format: MessageFormat,
    peer_minor: u16,
) -> Result<WireFrame, CoreError> {
    if format == MessageFormat::Markdown && peer_minor >= FORMATTED_MESSAGE_MINOR {
        let payload = encode_formatted_plaintext(timestamp, text)?;
        let encrypted = session.encrypt_with_aad(MessageId(message_id), &payload, MessageAad::Formatted)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(WireFrame::FormattedMessageEncrypted {
            seq: encrypted.seq, message_id, ciphertext: encrypted.ciphertext,
        })
    } else {
        let payload = encode_message_plaintext(timestamp, text)?;
        let encrypted = session.encrypt(MessageId(message_id), &payload)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(WireFrame::MessageEncrypted {
            seq: encrypted.seq, message_id, ciphertext: encrypted.ciphertext,
        })
    }
}

fn encode_message_plaintext(created_at_ms: i64, text: &str) -> Result<Vec<u8>, CoreError> {
    let text_bytes = text.as_bytes();
    if text_bytes.is_empty() || text_bytes.len() > MAX_MESSAGE_TEXT_BYTES {
        return Err(CoreError::InvalidInput);
    }
    let mut out = Vec::with_capacity(8 + text_bytes.len());
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    out.extend_from_slice(text_bytes);
    Ok(out)
}

fn decode_message_plaintext(plain: &[u8]) -> Result<(i64, &str), CoreError> {
    if plain.len() < 9 || plain.len() - 8 > MAX_MESSAGE_TEXT_BYTES {
        return Err(CoreError::InvalidInput);
    }
    let created_at_ms = i64::from_be_bytes(
        plain[0..8]
            .try_into()
            .map_err(|_| CoreError::InvalidInput)?,
    );
    let text = std::str::from_utf8(&plain[8..]).map_err(|_| CoreError::InvalidInput)?;
    if text.is_empty() {
        return Err(CoreError::InvalidInput);
    }
    Ok((created_at_ms, text))
}

fn describe_abort_reason(reason: PairingAbortReason) -> String {
    match reason {
        PairingAbortReason::PairingModeInactive => "配对模式未开启或已过期".into(),
        PairingAbortReason::RateLimited => "配对请求过于频繁，请稍后再试".into(),
        PairingAbortReason::AttemptInProgress => "当前已有配对正在进行".into(),
        PairingAbortReason::InvalidAttempt => "配对尝试状态无效".into(),
        PairingAbortReason::UserRejected => "已拒绝本次配对".into(),
        PairingAbortReason::UserCancelled => "已取消本次配对".into(),
        PairingAbortReason::PeerRejected => "对端拒绝了配对".into(),
        PairingAbortReason::PeerCancelled => "对端取消了配对".into(),
        PairingAbortReason::SasMismatch => "配对短码不一致".into(),
        PairingAbortReason::InvalidProof => "对端安全确认校验失败".into(),
        PairingAbortReason::Timeout => "配对确认已超时".into(),
        PairingAbortReason::Disconnected => "配对连接已断开".into(),
        PairingAbortReason::StorageFailed => "本地保存配对状态失败".into(),
        PairingAbortReason::IdentityConflict => "设备身份公钥与历史记录冲突，已拦截".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_identity::tests::TestExternalP256Signer;
    use dropcat_storage::Device as StoredDevice;

    fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        // CI 运行器（尤其 Windows）通常比本地慢数倍。网络/TLS 用例的固定等待窗口
        // 需要留出余量，否则会在 CI 负载抖动时偶发超时并阻塞发布流水线；
        // 条件一旦满足仍会立即返回，不影响正常用例耗时。
        let timeout = if std::env::var_os("CI").is_some() {
            timeout.saturating_mul(4)
        } else {
            timeout
        };
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        cond()
    }

    #[test]
    fn real_tcp_two_mac_pairing_then_pinned_reconnect_and_unpair() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let signer_mallory = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        // 1. 未开启配对模式时，B 的动态服务端直接拒绝未知设备 A。
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_FAILED
        }));
        assert!(svc_a.device_snapshot().unwrap().devices.is_empty());
        assert!(svc_b.device_snapshot().unwrap().devices.is_empty());
        rt_a.clear_finished_pairing_snapshot();

        // 2. 双方开启配对模式，经真实 TCP + TLS 1.3 + Matrix SAS 核对短码并双方确认。
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();

        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));

        let snap_a = rt_a.active_pairing_snapshot();
        let snap_b = rt_b.active_pairing_snapshot();
        assert!(!snap_a.sas_code.is_empty());
        assert_eq!(snap_a.sas_code, snap_b.sas_code);
        assert_eq!(snap_a.peer_id, rt_b.local_device_id().to_string());
        assert_eq!(snap_b.peer_id, rt_a.local_device_id().to_string());

        // 单侧确认绝不推进到 Available。
        rt_a.confirm_active_pairing(snap_a.attempt_id).unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            rt_b.active_pairing_snapshot().peer_confirmed
        }));
        assert_eq!(
            svc_a.device_snapshot().unwrap().devices[0].pairing_state,
            PairingState::PendingConfirmation
        );
        assert_eq!(
            svc_b.device_snapshot().unwrap().devices[0].pairing_state,
            PairingState::PendingConfirmation
        );

        // 对方也确认 -> 双方通过 CommitUncertain + CommitAck 进入 Available 并自动建立固定 mTLS 在线连接。
        rt_b.confirm_active_pairing(snap_b.attempt_id).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && rt_b.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
        }));
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b.online_peers().len() == 1
        }));

        let id_a = rt_a.local_device_id();
        let id_b = rt_b.local_device_id();
        rt_a.stop();
        rt_b.stop();

        // 3. 重启后不开启配对模式：仅凭持久化数据库和原身份私钥完成固定 SPKI mTLS 重连。
        let svc_a2 = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b2 = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let rt_a2 = LanRuntime::start(Arc::clone(&svc_a2), signer_a, "Mac A".into(), 0).unwrap();
        let rt_b2 = LanRuntime::start(Arc::clone(&svc_b2), signer_b, "Mac B".into(), 0).unwrap();
        let addr_b2: SocketAddr = format!("127.0.0.1:{}", rt_b2.listen_port())
            .parse()
            .unwrap();

        rt_a2.connect_paired(id_b, addr_b2).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a2.online_peers().len() == 1 && rt_b2.online_peers().len() == 1
        }));

        // 4. 攻击者 Mallory（不在双方已配对列表中，且 B 未处于配对模式）无法连接 B。
        let dir_m = tempfile::tempdir().unwrap();
        let svc_m = Arc::new(CoreService::open(dir_m.path().join("m.sqlite"), &crate::test_database_key()).unwrap());
        let rt_m = LanRuntime::start(svc_m, signer_mallory, "Mallory".into(), 0).unwrap();
        assert!(rt_m.connect_paired(id_b, addr_b2).is_err());
        rt_m.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        rt_m.connect_pairing(addr_b2).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_m.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_FAILED
        }));
        assert_eq!(rt_b2.online_peers().len(), 1);

        // 5. B 解除配对 A 后，在线会话立即断开，且 A 收到解除通知后同步解除（保留历史）。
        rt_b2.disconnect_and_unpair(&id_a.to_string()).unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            rt_b2.online_peers().is_empty()
        }));
        assert!(wait_until(Duration::from_secs(3), || {
            svc_a2
                .stored_device(&id_b.to_string())
                .ok()
                .flatten()
                .is_some_and(|d| d.pairing_state == PairingState::None)
        }));
        assert!(rt_a2.online_peers().is_empty());
        assert_eq!(
            svc_b2
                .stored_device(&id_a.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::None
        );

        // 6. 双方信任已解除后，A 再次发起固定 SPKI 重连必须直接失败（不再视为已配对设备），且不卡死。
        let start = Instant::now();
        assert!(rt_a2.connect_paired(id_b, addr_b2).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(500));
        assert!(rt_a2.online_peers().is_empty());
        assert!(rt_b2.online_peers().is_empty());

        rt_a2.stop();
        rt_b2.stop();
        rt_m.stop();
    }

    #[test]
    fn real_tcp_reject_pairing_leaves_both_devices_unpaired() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(Arc::clone(&svc_a), signer_a, "Mac A".into(), 0).unwrap();
        let rt_b = LanRuntime::start(Arc::clone(&svc_b), signer_b, "Mac B".into(), 0).unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();

        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));

        // B 拒绝配对：双方必须中止且不得将设备标记为 Available。
        rt_b.reject_active_pairing(rt_b.active_pairing_snapshot().attempt_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_FAILED
                && rt_b.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_FAILED
        }));
        assert!(rt_a.online_peers().is_empty());
        assert!(rt_b.online_peers().is_empty());
        assert_ne!(
            svc_a.device_snapshot().unwrap().devices[0].pairing_state,
            PairingState::Available
        );
        assert_ne!(
            svc_b.device_snapshot().unwrap().devices[0].pairing_state,
            PairingState::Available
        );

        rt_a.stop();
        rt_b.stop();
    }

    #[test]
    fn wire_2_2_chat_fixture_reads_downgrade_and_writes_original_legacy_frame() {
        // The 2.2 peer knows only tag 0x20 and an eight-byte timestamp
        // preceding the UTF-8 text. Keep its codec independent of the new one.
        let key = [0x42; 32];
        let salt = [0x17; 16];
        let client = DeviceId::from_fingerprint([1; 32]);
        let server = DeviceId::from_fingerprint([2; 32]);
        let session = |role| MessageCryptoSession::from_exporter_secret(
            &key, &salt, role, CRYPTO_PROTOCOL_VERSION, &client, &server,
        ).unwrap();
        let (mut modern, mut legacy) = (session(SessionRole::Client), session(SessionRole::Server));
        let text = "    code\n\n**literal**  \n";
        let downgraded = encrypt_chat_message(&mut modern, [3; 16], 99, text, MessageFormat::Markdown, 2).unwrap();
        let bytes = encode_frame(&downgraded).unwrap();
        assert_eq!(&bytes[..4], b"DC\0\x02");
        assert_eq!(bytes[6], 0x20);
        assert_eq!(u32::from_be_bytes(bytes[7..11].try_into().unwrap()) as usize, bytes.len() - 11);
        let decrypted = legacy.decrypt(&EncryptedMessageFrame {
            seq: u64::from_be_bytes(bytes[11..19].try_into().unwrap()),
            message_id: MessageId(bytes[19..35].try_into().unwrap()),
            ciphertext: bytes[35..].to_vec(),
        }).unwrap();
        assert_eq!(&decrypted[..8], &99i64.to_be_bytes());
        assert_eq!(std::str::from_utf8(&decrypted[8..]).unwrap(), text);

        let mut payload = 100i64.to_be_bytes().to_vec();
        payload.extend_from_slice(text.as_bytes());
        let reply = legacy.encrypt(MessageId([4; 16]), &payload).unwrap();
        let mut bytes = b"DC\0\x02\0\x02\x20".to_vec();
        bytes.extend_from_slice(&((24 + reply.ciphertext.len()) as u32).to_be_bytes());
        bytes.extend_from_slice(&reply.seq.to_be_bytes());
        bytes.extend_from_slice(&reply.message_id.0);
        bytes.extend_from_slice(&reply.ciphertext);
        let (version, frame) = crate::wire::read_frame(&mut bytes.as_slice()).unwrap();
        assert_eq!((version.major, version.minor), (2, 2));
        let WireFrame::MessageEncrypted { seq, message_id, ciphertext } = frame else { panic!("expected a legacy frame") };
        let payload = modern.decrypt(&EncryptedMessageFrame { seq, message_id: MessageId(message_id), ciphertext }).unwrap();
        assert_eq!(decode_message_plaintext(&payload).unwrap(), (100, text));
    }

    #[test]
    fn real_tcp_encrypted_messages_ack_offline_reject_unknown_and_idempotent_retry() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        // 配对并建立在线双向 TLS 1.3 会话。
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        rt_a.confirm_active_pairing(rt_a.active_pairing_snapshot().attempt_id)
            .unwrap();
        rt_b.confirm_active_pairing(rt_b.active_pairing_snapshot().attempt_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b.online_peers().len() == 1
        }));

        let id_a = rt_a.local_device_id().to_string();
        let id_b = rt_b.local_device_id().to_string();

        // 1. 双向发送 AEAD 二次加密文字消息：接收端持久化后回传 ACK，发件端变为 Acknowledged。
        let msg_ab = rt_a.send_text_message(&id_b, "你好，抛猫 Mac B！").unwrap();
        let msg_ba = rt_b.send_text_message(&id_a, "收到，抛猫 Mac A！").unwrap();

        assert!(wait_until(Duration::from_secs(4), || {
            let msgs_a = svc_a.messages_for_peer(&id_b).unwrap().0;
            let msgs_b = svc_b.messages_for_peer(&id_a).unwrap().0;
            msgs_a
                .iter()
                .any(|m| m.id == msg_ab && m.status == StoredMessageStatus::Acknowledged)
                && msgs_a
                    .iter()
                    .any(|m| m.id == msg_ba && m.status == StoredMessageStatus::Received)
                && msgs_b
                    .iter()
                    .any(|m| m.id == msg_ba && m.status == StoredMessageStatus::Acknowledged)
                && msgs_b
                    .iter()
                    .any(|m| m.id == msg_ab && m.status == StoredMessageStatus::Received)
        }));

        let markdown = "    中文 code\n\n**bold**  \n";
        let current = rt_a.send_message_with_format(&id_b, markdown, MessageFormat::Markdown).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            svc_b.messages_for_peer(&id_a).unwrap().0.iter().any(|m|
                m.id == current && m.text == markdown && m.format == MessageFormat::Markdown)
            && svc_a.messages_for_peer(&id_b).unwrap().0.iter().any(|m|
                m.id == current && m.status == StoredMessageStatus::Acknowledged)
        }));

        // Exercise both legacy directions over the same authenticated connection.
        rt_a.online_peers.lock().unwrap().get_mut(&id_b).unwrap().peer_minor = 2;
        assert!(!rt_a.online_peers()[0].markdown_supported);
        let downgraded = rt_a.send_message_with_format(&id_b, markdown, MessageFormat::Markdown).unwrap();
        let legacy_reply = rt_b.send_text_message(&id_a, markdown).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            let messages_a = svc_a.messages_for_peer(&id_b).unwrap().0;
            let messages_b = svc_b.messages_for_peer(&id_a).unwrap().0;
            messages_a.iter().any(|m| m.id == downgraded && m.status == StoredMessageStatus::Acknowledged
                && m.text == markdown && m.format == MessageFormat::Markdown)
                && messages_b.iter().any(|m| m.id == downgraded && m.text == markdown && m.format == MessageFormat::Plain)
                && messages_b.iter().any(|m| m.id == legacy_reply && m.status == StoredMessageStatus::Acknowledged)
                && messages_a.iter().any(|m| m.id == legacy_reply && m.text == markdown
                    && m.format == MessageFormat::Plain && svc_a.message_markdown(m).is_none())
        }));
        // Arrange another message as if its legacy delivery succeeded but its ACK was lost.
        let pending_id = hex_encode_16(&[0x42; 16]);
        svc_a.prepare_outgoing_message_with_format(
            &id_a, &id_b, &pending_id, markdown, 1_700_000_000_000, MessageFormat::Markdown,
        ).unwrap();
        svc_b.record_incoming_message(&id_a, &pending_id, markdown, 1_700_000_000_000).unwrap();

        rt_b.stop();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.online_peers().is_empty()
        }));
        // 离线期间不允许发送（无离线队列）。
        assert!(rt_a.send_text_message(&id_b, "离线消息应被拒绝").is_err());
        // 原 Pending 消息已自动标为 Unknown（断线清理在会话线程中异步完成）。
        assert!(wait_until(Duration::from_secs(2), || {
            svc_a
                .messages_for_peer(&id_b)
                .unwrap()
                .0
                .iter()
                .any(|m| m.id == pending_id && m.status == StoredMessageStatus::Unknown)
        }));

        // 3. B 重启并重连后，A 用原 message_id 幂等重试：新连接用新密钥/新 nonce 发送，
        //    B 按 (sender_id, message_id) 幂等去重并回传 ACK，A 变为 Acknowledged，B 仅保留 1 条记录。
        let rt_b2 = LanRuntime::start(Arc::clone(&svc_b), signer_b, "Mac B".into(), 0).unwrap();
        let addr_b2: SocketAddr = format!("127.0.0.1:{}", rt_b2.listen_port())
            .parse()
            .unwrap();
        rt_a.connect_paired(rt_b2.local_device_id(), addr_b2)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b2.online_peers().len() == 1
        }));

        rt_a.retry_text_message(&id_b, &pending_id).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            svc_a
                .messages_for_peer(&id_b)
                .unwrap()
                .0
                .iter()
                .any(|m| m.id == pending_id && m.status == StoredMessageStatus::Acknowledged)
        }));
        let count_on_b = svc_b
            .messages_for_peer(&id_a)
            .unwrap()
            .0
            .iter()
            .filter(|m| m.id == pending_id)
            .count();
        assert_eq!(count_on_b, 1);
        assert!(svc_b.messages_for_peer(&id_a).unwrap().0.iter().any(|m|
            m.id == pending_id && m.text == markdown && m.format == MessageFormat::Plain));
        assert!(svc_a.messages_for_peer(&id_b).unwrap().0.iter().any(|m|
            m.id == pending_id && m.text == markdown && m.format == MessageFormat::Markdown));

        // 4. 篡改密文注入会触发 AEAD 验签失败并立即断开恶意连接。
        let original_conn_b = rt_b2.online_peers.lock().unwrap()[&id_a].conn_id;
        {
            let guard = rt_a.online_peers.lock().unwrap();
            let entry = guard.get(&id_b).unwrap();
            let _ = entry.outgoing.send(WireFrame::MessageEncrypted {
                seq: 999,
                message_id: [0x99; 16],
                ciphertext: vec![0xde; 48],
            });
        }
        assert!(wait_until(Duration::from_secs(4), || {
            // 快速自动重连可能在下一次采样前已经替换断开的旧连接。
            !rt_b2.online_peers.lock().unwrap().get(&id_a)
                .is_some_and(|entry| entry.conn_id == original_conn_b)
        }));

        // 5. 清除历史后本地消息为空。
        svc_a.clear_peer_history(&id_b).unwrap();
        assert!(svc_a.messages_for_peer(&id_b).unwrap().0.is_empty());

        rt_a.stop();
        rt_b2.stop();
    }

    #[test]
    fn file_chunk_limits_follow_authenticated_minor_and_transport() {
        for kind in [TransportKind::Lan, TransportKind::Awdl, TransportKind::Relay] {
            for minor in [0, 1, LARGE_FILE_CHUNK_MINOR] {
                let expected = if kind == TransportKind::Relay || minor < LARGE_FILE_CHUNK_MINOR {
                    MAX_FILE_CHUNK_BYTES
                } else {
                    LARGE_FILE_CHUNK_BYTES
                };
                assert_eq!(session_file_chunk_limit(kind, minor), expected);
            }
        }
    }

    #[test]
    fn shared_file_budget_holds_eight_chunks_until_writer_releases_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.bin");
        let file = File::create(&path).unwrap();
        file.set_len((9 * LARGE_FILE_CHUNK_BYTES + 17) as u64).unwrap();
        let item = OutgoingFileItem {
            file_id: [2; 16],
            file_id_hex: hex_encode_16(&[2; 16]),
            path,
            size: (9 * LARGE_FILE_CHUNK_BYTES + 17) as u64,
            request_cancel: Arc::new(AtomicBool::new(false)),
            file_cancel: Arc::new(AtomicBool::new(false)),
            confirmed_bytes: 0,
        };
        let budget = Arc::new(FileChunkBudget::default());
        let (tx, rx) = SessionSender::channel(None);
        thread::scope(|scope| {
            let producer = scope.spawn(|| stream_file([1; 16], &item, &tx, &budget, LARGE_FILE_CHUNK_BYTES));
            let mut held = Vec::new();
            for _ in 0..MAX_QUEUED_FILE_CHUNKS {
                let queued = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(matches!(&queued.frame, WireFrame::FileChunk { data, .. } if data.len() == LARGE_FILE_CHUNK_BYTES));
                held.push(queued);
            }
            let competing = scope.spawn(|| budget.acquire(&item).is_none());
            assert_eq!(budget.state.lock().unwrap().used, 8);
            assert!(matches!(rx.recv_timeout(Duration::from_millis(50)), Err(mpsc::RecvTimeoutError::Timeout)));
            budget.close();
            assert!(competing.join().unwrap());
            producer.join().unwrap().unwrap();
            drop(held);
            assert_eq!(budget.state.lock().unwrap().used, 0);
            assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        });
    }

    #[test]
    fn real_tcp_multi_file_transfer_confirm_auto_rename_reject_and_path_traversal_block() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let save_dir_b = dir_b.path().join("downloads");
        std::fs::create_dir(&save_dir_b).unwrap();

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(Arc::clone(&svc_a), signer_a, "Mac A".into(), 0).unwrap();
        let rt_b = LanRuntime::start(Arc::clone(&svc_b), signer_b, "Mac B".into(), 0).unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        // 配对并上线。
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        rt_a.confirm_active_pairing(rt_a.active_pairing_snapshot().attempt_id)
            .unwrap();
        rt_b.confirm_active_pairing(rt_b.active_pairing_snapshot().attempt_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b.online_peers().len() == 1
        }));

        let id_a = rt_a.local_device_id().to_string();
        let id_b = rt_b.local_device_id().to_string();

        // 1. 发送目录必须直接被拒绝。
        assert!(rt_a
            .send_files(&id_b, vec![dir_a.path().to_path_buf()])
            .is_err());

        // 2. 准备 2 个普通文件（包含一个超过八块且带尾块的文件 + 一个 0 字节空文件），且目标目录已存在同名文件。
        let file1 = dir_a.path().join("report.pdf");
        let payload1: Vec<u8> = (0..(9 * LARGE_FILE_CHUNK_BYTES + 17))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&file1, &payload1).unwrap();
        let file2 = dir_a.path().join("empty.txt");
        std::fs::write(&file2, b"").unwrap();

        // 预先在接收目录放入同名 report.pdf，验证绝不覆盖，自动保存为 report (1).pdf。
        std::fs::write(save_dir_b.join("report.pdf"), b"existing-original-file").unwrap();

        let req_id = rt_a
            .send_files(&id_b, vec![file1.clone(), file2.clone()])
            .unwrap();

        assert!(wait_until(Duration::from_secs(4), || {
            rt_b.pending_file_offers().len() == 1
        }));
        let offers = rt_b.pending_file_offers();
        assert_eq!(offers[0].request_id, req_id);
        assert_eq!(offers[0].files.len(), 2);
        // 确认前绝不向接收目录写入任何新文件或临时文件。
        assert!(!save_dir_b.join("report (1).pdf").exists());
        assert!(!save_dir_b.join("empty.txt").exists());

        // 同一连接上反向发送大文件，验证双向数据不会互相卡住。
        let reverse_file = dir_b.path().join("reverse.bin");
        fs::write(&reverse_file, &payload1).unwrap();
        let reverse_req = rt_b.send_files(&id_a, vec![reverse_file]).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.pending_file_offers().iter().any(|offer| offer.request_id == reverse_req)
        }));
        let save_dir_a = dir_a.path().join("downloads");
        fs::create_dir(&save_dir_a).unwrap();
        rt_a.accept_file_offer(&reverse_req, &save_dir_a).unwrap();
        rt_b.accept_file_offer(&req_id, &save_dir_b).unwrap();

        assert!(
            wait_until(Duration::from_secs(10), || {
                let a_files = svc_a.files_for_peer(&id_b).unwrap().0;
                let b_files = svc_b.files_for_peer(&id_a).unwrap().0;
                a_files.len() == 3
                    && b_files.len() == 3
                    && a_files
                        .iter()
                        .all(|f| f.status == StoredTransferStatus::Completed)
                    && b_files
                        .iter()
                        .all(|f| f.status == StoredTransferStatus::Completed)
            }),
            "a_files={:?}, b_files={:?}",
            svc_a.files_for_peer(&id_b).unwrap().0,
            svc_b.files_for_peer(&id_a).unwrap().0
        );

        // 验证原文件未被覆盖，新文件自动重命名为 report (1).pdf 且字节完全一致，空文件落盘成功。
        assert_eq!(
            std::fs::read(save_dir_b.join("report.pdf")).unwrap(),
            b"existing-original-file"
        );
        assert_eq!(
            std::fs::read(save_dir_b.join("report (1).pdf")).unwrap(),
            payload1
        );
        assert_eq!(std::fs::read(save_dir_b.join("empty.txt")).unwrap(), b"");
        assert_eq!(fs::read(save_dir_a.join("reverse.bin")).unwrap(), payload1);

        // 3. 接收方拒绝请求：双方均变为 Rejected 且不写入任何文件。
        let file3 = dir_a.path().join("reject-me.txt");
        std::fs::write(&file3, b"do not save").unwrap();
        let req2 = rt_a.send_files(&id_b, vec![file3]).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_b.pending_file_offers()
                .iter()
                .any(|o| o.request_id == req2)
        }));
        rt_b.reject_file_offer(&req2).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            svc_a
                .files_for_peer(&id_b)
                .unwrap()
                .0
                .iter()
                .any(|f| f.request_id == req2 && f.status == StoredTransferStatus::Rejected)
        }));
        assert!(!save_dir_b.join("reject-me.txt").exists());

        // 4. 恶意对端发送路径穿越文件名 `../escape.txt`：接收端立即自动拒收，绝不进入待确认列表。
        {
            let guard = rt_a.online_peers.lock().unwrap();
            let entry = guard.get(&id_b).unwrap();
            let _ = entry.outgoing.send(WireFrame::FileOffer {
                request_id: [0xee; 16],
                files: vec![FileOfferEntry {
                    file_id: [0xef; 16],
                    name: "../escape.txt".into(),
                    size: 10,
                }],
            });
        }
        thread::sleep(Duration::from_millis(200));
        assert!(rt_b.pending_file_offers().is_empty());

        // 5. 清除历史记录绝不删除磁盘上已经保存的接收文件！
        svc_b.clear_peer_history(&id_a).unwrap();
        assert!(svc_b.files_for_peer(&id_a).unwrap().0.is_empty());
        assert!(save_dir_b.join("report (1).pdf").exists());

        rt_a.stop();
        rt_b.stop();
    }

    #[test]
    fn real_tcp_restart_auto_notifies_and_reconnects_paired_peer() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        rt_a.confirm_active_pairing(rt_a.active_pairing_snapshot().attempt_id)
            .unwrap();
        rt_b.confirm_active_pairing(rt_b.active_pairing_snapshot().attempt_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b.online_peers().len() == 1
        }));

        // B 退出后 A 立刻感知离线。
        rt_b.stop();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.online_peers().is_empty()
        }));

        // B 重新启动（使用全新动态端口、无配对模式、不调用任何人工重连）：
        // B 启动后自动周知原已配对的 A，双方自动刷新为已认证在线！
        let svc_b2 = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let rt_b2 = LanRuntime::start(
            svc_b2,
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();

        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().len() == 1 && rt_b2.online_peers().len() == 1
        }));
        let id_a = rt_a.local_device_id();
        let id_b = rt_b.local_device_id();

        // 离线场景：B 离线时 A 主动解除配对；B 重启后自动重连，A 在握手内回送“配对已中断”，
        // B 同步解除（保留历史）并停止重试。
        rt_b2.stop();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.online_peers().is_empty()
        }));
        rt_a.disconnect_and_unpair(&id_b.to_string()).unwrap();

        let svc_b3 = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let rt_b3 = LanRuntime::start(
            svc_b3,
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(8), || {
            rt_b3
                .service
                .stored_device(&id_a.to_string())
                .ok()
                .flatten()
                .is_some_and(|d| d.pairing_state == PairingState::None)
        }));
        assert!(rt_b3.online_peers().is_empty());
        assert!(rt_a.online_peers().is_empty());

        rt_a.stop();
        rt_b3.stop();
    }

    #[test]
    fn auto_reconnect_skips_loopback_pointing_at_own_listener() {
        // AWDL 桥接配对后，双方通常都把最后已知地址持久化为 127.0.0.1:<对端监听端口>；
        // 当对端监听端口与本机相同时，自动重连必须跳过，避免反复拨向自己。
        let own_port: u16 = 47890;
        assert!(!is_usable_auto_reconnect_addr(
            format!("127.0.0.1:{own_port}").parse().unwrap(),
            own_port
        ));
        assert!(!is_usable_auto_reconnect_addr(
            format!("[::1]:{own_port}").parse().unwrap(),
            own_port
        ));
        assert!(!is_usable_auto_reconnect_addr(
            "0.0.0.0:47890".parse().unwrap(),
            own_port
        ));
        // 同机不同端口的回环地址保持原行为（测试与本地桥接场景），普通局域网地址正常参与重连。
        assert!(is_usable_auto_reconnect_addr(
            "127.0.0.1:50000".parse().unwrap(),
            own_port
        ));
        assert!(is_usable_auto_reconnect_addr(
            "192.168.1.25:47890".parse().unwrap(),
            own_port
        ));
    }

    /// 回归：Relay 在线时的 1 秒探活心跳在没有新候选、无探活结果时不得递增事件序号，
    /// 否则客户端会每秒重载一次设备列表（macOS refreshHistory / Windows state-changed）。
    #[test]
    fn relay_lan_probe_tick_without_changes_does_not_bump_event_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let svc = Arc::new(CoreService::open(dir.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let signer = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(Arc::clone(&svc), signer, "Mac A".into(), 0).unwrap();
        let peer_id = rt.local_id;
        let before = svc.device_snapshot().unwrap().sequence;
        for _ in 0..5 {
            probe_lan_candidates_while_on_relay(&rt, peer_id, "0000000000000000", &[]);
        }
        assert_eq!(before, svc.device_snapshot().unwrap().sequence);
        rt.stop();
    }

    /// 辅助函数：将两台测试运行时完成首次配对并等待双方持久化为 Available。
    fn pair_two_runtimes(
        svc_a: &Arc<CoreService>,
        rt_a: &Arc<LanRuntime>,
        svc_b: &Arc<CoreService>,
        rt_b: &Arc<LanRuntime>,
    ) -> (DeviceId, DeviceId) {
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_a.connect_pairing(addr_b).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        rt_a.confirm_active_pairing(rt_a.active_pairing_snapshot().attempt_id)
            .unwrap();
        rt_b.confirm_active_pairing(rt_b.active_pairing_snapshot().attempt_id)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && rt_b.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
        }));
        let id_a = rt_a.local_id;
        let id_b = rt_b.local_id;
        let _ = svc_a.exit_pairing_mode();
        let _ = svc_b.exit_pairing_mode();
        (id_a, id_b)
    }

    #[test]
    fn concurrent_reconnect_races_multiple_endpoints_and_awdl_does_not_pollute_cache() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let (id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_b_str = id_b.to_string();

        // 1. 先预置真实局域网地址到 last_known_address（验证后续 AWDL 桥接不会将其覆盖为 127.0.0.1）。
        svc_a
            .update_authenticated_peer_endpoint(
                &id_b_str,
                "Mac B",
                Some("192.168.1.55:47890".into()),
            )
            .unwrap();

        // 2. 模拟一个失效死端口 + 一个经双向登记的 AWDL 回环桥接端口并发竞速重连：必须经有效端口立刻上线。
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let raw_b_addr: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();
        let stop_bridge = Arc::new(AtomicBool::new(false));
        let live_addr = spawn_registered_loopback_bridge(
            raw_b_addr,
            rt_b.transport_registry(),
            TransportKind::Awdl,
            Arc::clone(&stop_bridge),
        );

        // 将 live_addr 端口在 A 侧登记为 AWDL（桥接对端已在 B 侧登记为 AWDL），验证通过 AWDL 桥接上线后：
        // - 在线通道类型为 Awdl
        // - 不把 127.0.0.1 写入 device_endpoints
        // - 不把 127.0.0.1 覆盖写掉已有的真实 LAN last_known_address
        assert!(rt_a.transport_registry().register(
            live_addr.port(),
            TransportKind::Awdl,
            Some(id_b_str.clone())
        ));
        let expected_spki = svc_a.stored_device(&id_b_str).unwrap().unwrap().public_key;
        assert!(wait_until(Duration::from_secs(3), || {
            !rt_a.reconnect_inflight.lock().unwrap().contains(&id_b_str)
        }));
        spawn_concurrent_reconnect(
            &rt_a,
            id_b,
            expected_spki,
            vec![dead_addr, live_addr],
            ConnectIntent::Normal,
        )
        .unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || {
                rt_a.online_peers()
                    .iter()
                    .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Awdl)
                    && rt_b.online_peers().iter().any(|p| {
                        p.device_id == id_a.to_string() && p.transport_kind == TransportKind::Awdl
                    })
            }),
            "rt_a={:?}, rt_b={:?}",
            rt_a.online_peers(),
            rt_b.online_peers()
        );

        let stored_b = svc_a.stored_device(&id_b_str).unwrap().unwrap();
        assert_eq!(
            stored_b.last_known_address.as_deref(),
            Some("192.168.1.55:47890")
        );
        let cached = svc_a.list_device_endpoints(&id_b_str).unwrap();
        assert!(cached
            .iter()
            .any(|e| e.transport_kind == EndpointTransport::Awdl && e.address == "awdl"));
        assert!(cached.iter().all(|e| !e.address.starts_with("127.0.0.1")));

        // 3. 验证多网口收集排序（按验证时间与 RTT 优先，并合入 last_known_address 兜底）。
        svc_a
            .upsert_device_endpoint(
                &id_b_str,
                EndpointTransport::Lan,
                "10.0.0.8:47890",
                Some(200),
                Some(2),
                200,
            )
            .unwrap();
        svc_a
            .upsert_device_endpoint(
                &id_b_str,
                EndpointTransport::Lan,
                "192.168.1.55:47890",
                Some(100),
                Some(10),
                100,
            )
            .unwrap();
        let collected = collect_reconnect_endpoints(&rt_a, &id_b_str, Some("172.16.0.9:47890"));
        assert_eq!(
            collected,
            vec![
                "10.0.0.8:47890".parse::<SocketAddr>().unwrap(),
                "192.168.1.55:47890".parse::<SocketAddr>().unwrap(),
                "172.16.0.9:47890".parse::<SocketAddr>().unwrap(),
            ]
        );

        stop_bridge.store(true, Ordering::SeqCst);
        rt_a.stop();
        rt_b.stop();
    }

    #[test]
    fn peer_endpoints_exchange_probes_with_spki_and_rejects_public_and_imposter() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dir_m = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let svc_m = Arc::new(CoreService::open(dir_m.path().join("m.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let signer_m = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        let rt_m = LanRuntime::start(
            Arc::clone(&svc_m),
            Arc::clone(&signer_m) as Arc<dyn ExternalP256Signer>,
            "Imposter".into(),
            0,
        )
        .unwrap();

        // 允许测试在本地回环执行 ProbeOnly，并让 B 上报一个公网 IP（必须被拒绝）和一个回环地址（用于模拟真实可达 LAN 网口）。
        rt_a.allow_loopback_probe_for_test
            .store(true, Ordering::SeqCst);
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(vec![
            EndpointAddr {
                ip: "8.8.8.8".parse().unwrap(),
                hint: crate::wire::EndpointHint::Lan,
            },
            EndpointAddr {
                ip: "127.0.0.1".parse().unwrap(),
                hint: crate::wire::EndpointHint::Lan,
            },
        ]);

        let (_id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_b_str = id_b.to_string();

        // 在 A 侧将 B 的端口登记为 AWDL，并以 ManualSwitch（模拟明确经 AWDL 建链）确保双端一致切换到该连接。
        let addr_b: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();
        assert!(rt_a.transport_registry().register(
            addr_b.port(),
            TransportKind::Awdl,
            Some(id_b_str.clone())
        ));
        rt_a.connect_paired_with_intent(id_b, addr_b, ConnectIntent::ManualSwitch)
            .unwrap();

        // A 应经 AWDL 上线，并收到 B 的 PeerEndpoints 后通过 ProbeOnly 探活成功记录 RTT；公网 8.8.8.8 不得出现。
        assert!(wait_until(Duration::from_secs(5), || {
            let paths = rt_a.peer_paths(&id_b_str);
            paths
                .iter()
                .any(|p| p.transport_kind == TransportKind::Awdl && p.is_active)
                && paths.iter().any(|p| {
                    p.transport_kind == TransportKind::Lan
                        && p.address == addr_b.to_string()
                        && p.verified
                        && p.rtt_ms.is_some()
                })
        }));
        let paths = rt_a.peer_paths(&id_b_str);
        assert!(paths.iter().all(|p| !p.address.starts_with("8.8.8.8")));

        // 对冒充设备 M（不同 SPKI）发起探活必须失败，不得记录为可达，且不得影响 A 与 B 的主会话。
        let imposter_addr: SocketAddr =
            format!("127.0.0.1:{}", rt_m.listen_port()).parse().unwrap();
        let expected_spki_b = svc_a.stored_device(&id_b_str).unwrap().unwrap().public_key;
        probe_lan_endpoint_worker(&rt_a, id_b, &id_b_str, expected_spki_b, imposter_addr);
        let paths_after = rt_a.peer_paths(&id_b_str);
        assert!(paths_after
            .iter()
            .all(|p| p.address != imposter_addr.to_string()));
        assert!(rt_a
            .online_peers()
            .iter()
            .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Awdl));

        rt_a.stop();
        rt_b.stop();
        rt_m.stop();
    }

    /// 测试用透明回环桥接：监听 `127.0.0.1:0` 并在连接目标前预绑定源端口向目标侧 TransportRegistry 登记真实链路类型，
    /// 模拟 AWDL / Relay 双向回环桥接的真实行为。
    fn spawn_registered_loopback_bridge(
        target_addr: SocketAddr,
        target_registry: TransportRegistry,
        kind: TransportKind,
        stop: Arc<AtomicBool>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let reg = target_registry.clone();
                        thread::spawn(move || {
                            // 通过 socket2 / std TcpListener 不可绑定 connect 源端口，改用 libc 预绑定 127.0.0.1:0 源端口。
                            let Ok(upstream) =
                                connect_with_registered_source(target_addr, &reg, kind)
                            else {
                                return;
                            };
                            let Ok(mut c_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut u_write) = upstream.try_clone() else {
                                return;
                            };
                            let Ok(mut u_read) = upstream.try_clone() else {
                                return;
                            };
                            let t1 = thread::spawn(move || {
                                let _ = io::copy(&mut c_read, &mut u_write);
                                let _ = u_write.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = io::copy(&mut u_read, &mut client);
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = t1.join();
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        listen_addr
    }

    #[cfg(target_os = "macos")]
    fn connect_with_registered_source(
        target: SocketAddr,
        target_registry: &TransportRegistry,
        kind: TransportKind,
    ) -> io::Result<TcpStream> {
        use std::os::fd::FromRawFd;
        let SocketAddr::V4(v4_target) = target else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "ipv4 only"));
        };
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut local: libc::sockaddr_in = std::mem::zeroed();
            local.sin_family = libc::AF_INET as libc::sa_family_t;
            local.sin_port = 0;
            local.sin_addr = libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            };
            if libc::bind(
                fd,
                (&local as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockname(fd, (&mut bound as *mut libc::sockaddr_in).cast(), &mut len) != 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            let src_port = u16::from_be(bound.sin_port);
            target_registry.register(src_port, kind, None);

            let mut remote: libc::sockaddr_in = std::mem::zeroed();
            remote.sin_family = libc::AF_INET as libc::sa_family_t;
            remote.sin_port = v4_target.port().to_be();
            remote.sin_addr = libc::in_addr {
                s_addr: u32::from_be_bytes(v4_target.ip().octets()).to_be(),
            };
            if libc::connect(
                fd,
                (&remote as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                let err = io::Error::last_os_error();
                target_registry.unregister(src_port);
                libc::close(fd);
                return Err(err);
            }
            Ok(TcpStream::from_raw_fd(fd))
        }
    }

    #[cfg(windows)]
    fn connect_with_registered_source(
        target: SocketAddr,
        target_registry: &TransportRegistry,
        kind: TransportKind,
    ) -> io::Result<TcpStream> {
        use std::os::windows::io::FromRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            bind, closesocket, connect, getsockname, socket, AF_INET, INVALID_SOCKET, IN_ADDR,
            IN_ADDR_0, SOCKADDR, SOCKADDR_IN, SOCK_STREAM,
        };
        let SocketAddr::V4(v4_target) = target else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "ipv4 only"));
        };
        unsafe {
            let sock = socket(AF_INET as i32, SOCK_STREAM, 0);
            if sock == INVALID_SOCKET {
                return Err(io::Error::last_os_error());
            }
            let local = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
                    },
                },
                sin_zero: [0; 8],
            };
            if bind(
                sock,
                (&local as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            ) != 0
            {
                let err = io::Error::last_os_error();
                closesocket(sock);
                return Err(err);
            }
            let mut bound: SOCKADDR_IN = std::mem::zeroed();
            let mut len = std::mem::size_of::<SOCKADDR_IN>() as i32;
            if getsockname(
                sock,
                (&mut bound as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
                &mut len,
            ) != 0
            {
                let err = io::Error::last_os_error();
                closesocket(sock);
                return Err(err);
            }
            let src_port = u16::from_be(bound.sin_port);
            target_registry.register(src_port, kind, None);

            let remote = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4_target.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_be_bytes(v4_target.ip().octets()).to_be(),
                    },
                },
                sin_zero: [0; 8],
            };
            if connect(
                sock,
                (&remote as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            ) != 0
            {
                let err = io::Error::last_os_error();
                target_registry.unregister(src_port);
                closesocket(sock);
                return Err(err);
            }
            Ok(TcpStream::from_raw_socket(sock as u64))
        }
    }

    #[test]
    fn multipath_priority_upgrade_manual_override_cooldown_and_file_transfer_guard() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "Mac A".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "Mac B".into(),
            0,
        )
        .unwrap();
        // 测试中禁用本地网口自动交换，避免随机物理网卡干扰状态断言。
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_a.cooldown_override_for_test.lock().unwrap() = Some(Duration::from_millis(350));

        let (_id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_b_str = id_b.to_string();
        let addr_b_lan: SocketAddr = format!("127.0.0.1:{}", rt_b.listen_port()).parse().unwrap();

        let stop_bridges = Arc::new(AtomicBool::new(false));
        let relay_bridge = spawn_registered_loopback_bridge(
            addr_b_lan,
            rt_b.transport_registry(),
            TransportKind::Relay,
            Arc::clone(&stop_bridges),
        );
        let awdl_bridge = spawn_registered_loopback_bridge(
            addr_b_lan,
            rt_b.transport_registry(),
            TransportKind::Awdl,
            Arc::clone(&stop_bridges),
        );
        rt_a.transport_registry().register(
            relay_bridge.port(),
            TransportKind::Relay,
            Some(id_b_str.clone()),
        );
        rt_a.transport_registry().register(
            awdl_bridge.port(),
            TransportKind::Awdl,
            Some(id_b_str.clone()),
        );

        // 1. 先经 Relay 上线（用 ManualSwitch 压过可能已由自动重连建立的 LAN，再立刻清除手动锁以模拟初始 Relay 上线）。
        rt_a.connect_paired_with_intent(id_b, relay_bridge, ConnectIntent::ManualSwitch)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Relay)
        }));
        // 解除模拟的 manual_override 标记，模拟重连直接从 Relay 上线。
        if let Ok(mut peers) = rt_a.online_peers.lock() {
            if let Some(e) = peers.get_mut(&id_b_str) {
                e.manual_override = false;
            }
        }
        if let Ok(mut peers) = rt_b.online_peers.lock() {
            if let Some(e) = peers.get_mut(&rt_a.local_id.to_string()) {
                e.manual_override = false;
            }
        }

        // 2. Relay -> LAN 自动升级。
        assert!(rt_a.request_auto_upgrade(id_b, addr_b_lan).unwrap());
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan)
        }));

        // 3. 文件传输保护：在 LAN 上发起一个待确认文件传输，此时触发自动升级至 AWDL 必须延后，直到传输结束空闲后自动切至 AWDL。
        let tmp_file = dir_a.path().join("sample.txt");
        std::fs::write(&tmp_file, b"hello multipath guard").unwrap();
        let req_id = rt_a.send_files(&id_b_str, vec![tmp_file]).unwrap();
        assert!(wait_until(Duration::from_secs(3), || {
            !rt_b.pending_file_offers().is_empty() && rt_a.has_active_file_transfer(&id_b_str)
        }));
        assert!(!rt_a.request_auto_upgrade(id_b, awdl_bridge).unwrap());
        // 传输未结束前仍停留在 LAN。
        thread::sleep(Duration::from_millis(150));
        assert!(rt_a
            .online_peers()
            .iter()
            .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan));

        // 接收方拒绝该文件请求使传输结束 -> 空闲后自动执行挂起的 AWDL 升级！
        rt_b.reject_file_offer(&req_id).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Awdl)
        }));

        // 4. 已在 AWDL 时，请求自动切换至 LAN 必须被忽略（绝不自动降级）。
        assert!(!rt_a.request_auto_upgrade(id_b, addr_b_lan).unwrap());

        // 5. 当前会话级手动切换：用户从 AWDL 手动切至 LAN，立即生效且锁定本次会话，阻止自动回切 AWDL。
        rt_a.connect_paired_with_intent(id_b, addr_b_lan, ConnectIntent::ManualSwitch)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().iter().any(|p| {
                p.device_id == id_b_str
                    && p.transport_kind == TransportKind::Lan
                    && p.manual_override
            })
        }));
        assert!(!rt_a.request_auto_upgrade(id_b, awdl_bridge).unwrap());

        // 6. 断开后重连：manual_override 清空，自动优选恢复；先通过 AWDL 上线，再模拟对端断连并经 LAN 重连，验证真实冷却期生效并在期满后自动回切 AWDL。
        *rt_a.cooldown_override_for_test.lock().unwrap() = Some(Duration::from_millis(600));
        // 先彻底断开当前手动锁定的 LAN 会话（双端均移除，避免对端立即重连）。
        if let Ok(mut peers) = rt_a.online_peers.lock() {
            peers.remove(&id_b_str);
        }
        if let Ok(mut peers) = rt_b.online_peers.lock() {
            peers.remove(&rt_a.local_id.to_string());
        }
        assert!(wait_until(Duration::from_secs(3), || {
            rt_a.online_peers().is_empty() && rt_b.online_peers().is_empty()
        }));
        // 重新以普通重连上线（验证 manual_override 已清空）。
        rt_a.connect_paired(id_b, addr_b_lan).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().iter().any(|p| {
                p.device_id == id_b_str
                    && p.transport_kind == TransportKind::Lan
                    && !p.manual_override
            })
        }));
        // 触发冷却状态（模拟刚从 AWDL 回退至 LAN），冷却期内自动升级被挂起（返回 false），冷却期结束后自动回切 AWDL。
        if let Ok(mut map) = rt_a.peer_paths.lock() {
            map.entry(id_b_str.clone()).or_default().last_downgrade_at = Some(Instant::now());
        }
        assert!(!rt_a.request_auto_upgrade(id_b, awdl_bridge).unwrap());
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Awdl)
        }));

        stop_bridges.store(true, Ordering::SeqCst);
        rt_a.stop();
        rt_b.stop();
    }

    struct StubRelaySource {
        addrs: Mutex<HashMap<String, Vec<SocketAddr>>>,
    }

    impl RelayCandidateSource for StubRelaySource {
        fn candidate_addrs(&self, device_id_hex: &str) -> Vec<SocketAddr> {
            self.addrs
                .lock()
                .ok()
                .and_then(|g| g.get(device_id_hex).cloned())
                .unwrap_or_default()
        }

        fn status_snapshot(&self) -> crate::relay_runtime::RelayStatus {
            crate::relay_runtime::RelayStatus::default()
        }
    }

    #[test]
    fn relay_candidate_priority_ordering_and_fallback_after_lan_failure() {
        // 1. 严格优先级排序：AWDL > LAN > Relay，同级保持稳定顺序。
        let mut candidates = vec![
            (TransportKind::Relay, "relay-1"),
            (TransportKind::Lan, "lan-1"),
            (TransportKind::Awdl, "awdl-1"),
            (TransportKind::Lan, "lan-2"),
            (TransportKind::Relay, "relay-2"),
        ];
        sort_transport_candidates(&mut candidates);
        assert_eq!(
            candidates,
            vec![
                (TransportKind::Awdl, "awdl-1"),
                (TransportKind::Lan, "lan-1"),
                (TransportKind::Lan, "lan-2"),
                (TransportKind::Relay, "relay-1"),
                (TransportKind::Relay, "relay-2"),
            ]
        );

        // 2. 分层候选规划 + 局域网直连失败后回退到 Relay 发现的候选地址完成固定 SPKI 重连。
        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let (_id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_b_str = id_b.to_string();
        let real_b_addr = SocketAddr::from(([127, 0, 0, 1], rt_b.listen_port()));

        // 构造一个已关闭的死端口模拟局域网缓存端点全部不可达。
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        // 停止 rt_a 并清空 LAN 缓存，仅留死端口在 last_known_address，把真实地址放入 Relay 候选来源。
        rt_a.stop();
        svc_a
            .with_storage(
                |s| {
                    s.clear_device_endpoints(&id_b_str)?;
                    let mut dev = s.device(&id_b_str)?.unwrap();
                    dev.last_known_address = Some(dead_addr.to_string());
                    s.save_device(&dev)?;
                    Ok(())
                },
                true,
            )
            .unwrap();

        let rt_a2 = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        *rt_a2.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let mut relay_map = HashMap::new();
        relay_map.insert(id_b_str.clone(), vec![dead_addr, real_b_addr]);
        let relay_source = Arc::new(StubRelaySource {
            addrs: Mutex::new(relay_map),
        });
        rt_a2.set_relay_candidate_source(Some(relay_source));

        // 验证 plan_reconnect_candidates 分层且自动去重（dead_addr 仅在 lan_addrs 中，relay_addrs 仅留 real_b_addr）。
        let plan = plan_reconnect_candidates(&rt_a2, &id_b_str, Some(&dead_addr.to_string()));
        assert_eq!(plan.lan_addrs, vec![dead_addr]);
        assert_eq!(plan.relay_addrs, vec![real_b_addr]);

        // 触发 connect_paired_auto：dead_addr 失败后自动回退到 relay_addrs 中的 real_b_addr 完成 mTLS 重连。
        rt_a2.connect_paired_auto(id_b).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a2.online_peers().iter().any(|p| p.device_id == id_b_str)
        }));

        rt_a2.stop();
        rt_b.stop();
    }

    #[test]
    fn relay_pairing_mode_discovers_pairs_and_closes_session_without_lan() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (relay_addr, relay_state, _tokio_rt, shutdown_tx) = spawn_test_relay_server();
        let ws_url = format!("ws://{relay_addr}/ws");

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        // 禁止局域网地址交换：首次配对只能经 Relay。
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());

        let id_a_str = rt_a.local_device_id().to_string();
        let id_b_str = rt_b.local_device_id().to_string();
        let prefix_b = id_b_str[..16].to_string();

        let relay_a = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a.listen_port(),
            rt_a.transport_registry(),
        );
        let relay_b = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b_str.clone(),
            rt_b.listen_port(),
            rt_b.transport_registry(),
        );
        relay_a.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_b.set_local_candidates_override_for_test(Some(Vec::new()));
        rt_a.set_relay_candidate_source(Some(relay_a.clone()));
        rt_b.set_relay_candidate_source(Some(relay_b.clone()));

        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url.clone()));

        // 两台未配对设备进入配对模式：即使没有任何已配对设备也会连接 Relay。
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        relay_a.notify_refresh();
        relay_b.notify_refresh();

        assert!(wait_until(Duration::from_secs(6), || {
            relay_a.status_snapshot().pairing_available
                && relay_b.status_snapshot().pairing_available
                && relay_a
                    .pairing_peers_snapshot()
                    .iter()
                    .any(|(prefix, _)| prefix == &prefix_b)
        }));

        // 经 Relay 发起配对，复用既有 TLS 1.3 + SAS 状态机。
        rt_a.connect_pairing_via_relay(&prefix_b).unwrap();
        assert!(wait_until(Duration::from_secs(8), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        let snap_a = rt_a.active_pairing_snapshot();
        let snap_b = rt_b.active_pairing_snapshot();
        assert_eq!(snap_a.sas_code, snap_b.sas_code);
        rt_a.confirm_active_pairing(snap_a.attempt_id).unwrap();
        rt_b.confirm_active_pairing(snap_b.attempt_id).unwrap();
        assert!(wait_until(Duration::from_secs(8), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && rt_b.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
        }));

        // 配对终态主动关闭中继配对会话；此后自动重连可能另外建立普通数据会话，
        // 因此这里只断言“配对握手会话”已清空。
        assert!(wait_until(Duration::from_secs(5), || {
            relay_state.active_pairing_session_count() == 0
        }));

        // 退出配对模式后信任仍保留。
        svc_a.exit_pairing_mode().unwrap();
        svc_b.exit_pairing_mode().unwrap();
        relay_a.notify_refresh();
        relay_b.notify_refresh();
        let a_dev = svc_a.stored_device(&id_b_str).unwrap().unwrap();
        let b_dev = svc_b.stored_device(&id_a_str).unwrap().unwrap();
        assert_eq!(a_dev.pairing_state, PairingState::Available);
        assert_eq!(b_dev.pairing_state, PairingState::Available);

        rt_a.stop();
        rt_b.stop();
        relay_a.stop();
        relay_b.stop();
        let _ = shutdown_tx.send(());
    }

    fn spawn_test_relay_server() -> (
        SocketAddr,
        Arc<dropcat_relay::RelayState>,
        tokio::runtime::Runtime,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cfg = dropcat_relay::RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            heartbeat_interval_secs: 5,
            ttl_secs: 15,
            ..dropcat_relay::RelayConfig::default()
        };
        let state = Arc::new(dropcat_relay::RelayState::new(cfg).unwrap());
        let state_srv = Arc::clone(&state);
        let (addr, shutdown_tx) = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = dropcat_relay::serve(listener, state_srv, async move {
                    let _ = rx.await;
                })
                .await;
            });
            (addr, tx)
        });
        (addr, state, rt, shutdown_tx)
    }

    #[test]
    fn relay_end_to_end_pairing_reconnect_1mib_transfer_and_auto_upgrade_leaves_relay() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let save_dir_b = dir_b.path().join("downloads");
        std::fs::create_dir(&save_dir_b).unwrap();

        let (relay_addr, relay_state, _tokio_rt, shutdown_tx) = spawn_test_relay_server();
        let ws_url = format!("ws://{relay_addr}/ws");

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        // 禁止本地局域网地址交换，保证初次会话纯走 Relay 通道
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());

        let id_a = rt_a.local_device_id();
        let id_b = rt_b.local_device_id();
        let id_a_str = id_a.to_string();
        let id_b_str = id_b.to_string();

        let relay_a = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a.listen_port(),
            rt_a.transport_registry(),
        );
        let relay_b = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b_str.clone(),
            rt_b.listen_port(),
            rt_b.transport_registry(),
        );
        relay_a.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_b.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_a.set_test_extra_subscriptions(vec![id_b_str.clone()]);
        relay_b.set_test_extra_subscriptions(vec![id_a_str.clone()]);

        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url.clone()));

        assert!(wait_until(Duration::from_secs(5), || {
            relay_a.status_snapshot().online
                && relay_b.status_snapshot().online
                && (relay_a.status_snapshot().matched_peers == 1
                    || relay_b.status_snapshot().matched_peers == 1)
        }));

        // 1. 两个真实 LanRuntime 经 Relay 数据会话完成首次 TLS 1.3 + Matrix SAS 配对
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        let pairing_bridge = relay_a.open_data_bridge(&id_b_str).unwrap();
        assert_eq!(
            rt_a.transport_registry().classify_peer_addr(pairing_bridge),
            TransportKind::Relay
        );
        rt_a.connect_pairing(pairing_bridge).unwrap();

        assert!(wait_until(Duration::from_secs(6), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && rt_b.active_pairing_snapshot().phase
                    == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
        }));
        let snap_a = rt_a.active_pairing_snapshot();
        let snap_b = rt_b.active_pairing_snapshot();
        assert_eq!(snap_a.sas_code, snap_b.sas_code);
        rt_a.confirm_active_pairing(snap_a.attempt_id).unwrap();
        rt_b.confirm_active_pairing(snap_b.attempt_id).unwrap();
        assert!(wait_until(Duration::from_secs(6), || {
            rt_a.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && rt_b.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED
        }));

        // 关闭测试白名单并清除未持久化的回环地址后重启 A，验证已配对设备自动经 Relay 重连
        relay_a.set_test_extra_subscriptions(Vec::new());
        relay_b.set_test_extra_subscriptions(Vec::new());
        relay_a.stop();
        rt_a.stop();
        svc_a
            .with_storage(
                |s| {
                    s.clear_device_endpoints(&id_b_str)?;
                    let mut dev = s.device(&id_b_str)?.unwrap();
                    dev.last_known_address = None;
                    s.save_device(&dev)?;
                    Ok(())
                },
                true,
            )
            .unwrap();

        let rt_a2 = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        *rt_a2.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let relay_a2 = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a2.listen_port(),
            rt_a2.transport_registry(),
        );
        relay_a2.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_a2.configure(true, Some(ws_url));
        rt_a2.set_relay_candidate_source(Some(relay_a2.clone()));

        assert!(wait_until(Duration::from_secs(5), || {
            relay_a2.status_snapshot().online
                && relay_b.status_snapshot().online
                && relay_a2.can_open_data_bridge(&id_b_str)
        }));

        // 2. 通过 connect_paired_auto 经 Relay 数据会话兜底完成固定 SPKI mTLS 重连
        rt_a2.connect_paired_auto(id_b).unwrap();
        assert!(wait_until(Duration::from_secs(8), || {
            rt_a2
                .online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Relay)
                && rt_b
                    .online_peers()
                    .iter()
                    .any(|p| p.device_id == id_a_str && p.transport_kind == TransportKind::Relay)
        }));
        assert!(relay_state.active_session_count() >= 1);

        // 3. 经 Relay 数据通道完成 6 MiB 小文件端到端加密传输（超过旧 4 MiB 队列阈值以验证端到端背压与进度流转）
        let small_file = dir_a.path().join("sample-6mib.bin");
        let payload: Vec<u8> = (0..(6 * 1024 * 1024))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        std::fs::write(&small_file, &payload).unwrap();
        let req_id = rt_a2.send_files(&id_b_str, vec![small_file]).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_b.pending_file_offers()
                .iter()
                .any(|o| o.request_id == req_id)
        }));
        rt_b.accept_file_offer(&req_id, &save_dir_b).unwrap();

        assert!(wait_until(Duration::from_secs(20), || {
            svc_a
                .files_for_peer(&id_b_str)
                .map(|(files, _)| {
                    files.iter().any(|f| {
                        f.request_id == req_id && f.status == StoredTransferStatus::Completed
                    })
                })
                .unwrap_or(false)
                && svc_b
                    .files_for_peer(&id_a_str)
                    .map(|(files, _)| {
                        files.iter().any(|f| {
                            f.request_id == req_id && f.status == StoredTransferStatus::Completed
                        })
                    })
                    .unwrap_or(false)
        }));
        let received = std::fs::read(save_dir_b.join("sample-6mib.bin")).unwrap();
        assert_eq!(received, payload);

        // 4. 随后本机与对端同时具备局域网直连能力（本机发现新网口）：
        //    在线会话会周期重发 PeerEndpoints，中继在线期间也会周期性重新探活 LAN 候选，
        //    探活成功后自动升级脱离 Relay，无需人工触发。
        rt_a2
            .allow_loopback_probe_for_test
            .store(true, Ordering::SeqCst);
        *rt_a2.local_endpoints_override_for_test.lock().unwrap() = Some(vec![EndpointAddr {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            hint: crate::wire::EndpointHint::Lan,
        }]);
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(vec![EndpointAddr {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            hint: crate::wire::EndpointHint::Lan,
        }]);
        assert!(wait_until(Duration::from_secs(6), || {
            rt_a2
                .online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan)
                && rt_b
                    .online_peers()
                    .iter()
                    .any(|p| p.device_id == id_a_str && p.transport_kind == TransportKind::Lan)
        }));
        assert!(wait_until(Duration::from_secs(5), || {
            relay_state.active_session_count() == 0 && rt_a2.transport_registry().is_empty()
        }));

        relay_a2.stop();
        relay_b.stop();
        rt_a2.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn relay_200mib_admission_rejects_oversized_on_sender_and_receiver_without_disk_or_relay_bytes()
    {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let save_dir_b = dir_b.path().join("downloads");
        std::fs::create_dir(&save_dir_b).unwrap();

        let (relay_addr, _relay_state, _tokio_rt, shutdown_tx) = spawn_test_relay_server();
        let ws_url = format!("ws://{relay_addr}/ws");

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(Arc::clone(&svc_a), signer_a, "MacA".into(), 0).unwrap();
        let rt_b = LanRuntime::start(Arc::clone(&svc_b), signer_b, "WinB".into(), 0).unwrap();
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let (id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_a_str = id_a.to_string();
        let id_b_str = id_b.to_string();

        // 准备稀疏文件：199 MiB（允许）与 200 MiB（必须拒绝）及 1 KiB 普通文件
        let f_199 = dir_a.path().join("ok-199m.bin");
        let file_199 = File::create(&f_199).unwrap();
        file_199.set_len(199 * 1024 * 1024).unwrap();
        let f_200 = dir_a.path().join("blocked-200m.bin");
        let file_200 = File::create(&f_200).unwrap();
        file_200.set_len(MAX_RELAY_FILE_BYTES).unwrap();
        let f_tiny = dir_a.path().join("tiny.txt");
        std::fs::write(&f_tiny, b"hello").unwrap();

        // 1. 直连 LAN 会话不受 200 MiB 限制：200 MiB FileOffer 允许发起
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan)
        }));
        let lan_req = rt_a.send_files(&id_b_str, vec![f_200.clone()]).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_b.pending_file_offers()
                .iter()
                .any(|o| o.request_id == lan_req)
        }));
        rt_b.reject_file_offer(&lan_req).unwrap();

        // 2. 切换至经真实 Relay 数据会话的 Relay 通道
        let relay_a = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a.listen_port(),
            rt_a.transport_registry(),
        );
        let relay_b = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b_str.clone(),
            rt_b.listen_port(),
            rt_b.transport_registry(),
        );
        relay_a.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_b.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url));

        assert!(wait_until(Duration::from_secs(5), || {
            relay_a.status_snapshot().online
                && relay_b.status_snapshot().online
                && relay_a.can_open_data_bridge(&id_b_str)
        }));
        let bridge_addr = relay_a.open_data_bridge(&id_b_str).unwrap();
        rt_a.connect_paired_with_intent(id_b, bridge_addr, ConnectIntent::ManualSwitch)
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Relay)
        }));

        // 3. 发送端在 Relay 会话下：199 MiB 通过 FileOffer 准入（仅验准入后由 B 拒绝以免写入 199 MiB）
        let req_199 = rt_a.send_files(&id_b_str, vec![f_199]).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_b.pending_file_offers()
                .iter()
                .any(|o| o.request_id == req_199)
        }));
        rt_b.reject_file_offer(&req_199).unwrap();

        let count_before = svc_a.files_for_peer(&id_b_str).unwrap().0.len();
        let bytes_before = relay_a.status_snapshot().used_bytes_today;

        // 4. 发送端在 Relay 会话下：单文件 == 200 MiB 被立即拒绝，无数据库记录、无 Relay 字节
        let err_200 = rt_a.send_files(&id_b_str, vec![f_200.clone()]).unwrap_err();
        assert_eq!(err_200, CoreError::RelayFileTooLarge);
        assert_eq!(
            svc_a.files_for_peer(&id_b_str).unwrap().0.len(),
            count_before
        );
        assert_eq!(relay_a.status_snapshot().used_bytes_today, bytes_before);

        // 5. 多文件请求包含 >= 200 MiB 文件时必须整体拒绝，连小文件 tiny.txt 也不能发送
        let err_multi = rt_a.send_files(&id_b_str, vec![f_tiny, f_200]).unwrap_err();
        assert_eq!(err_multi, CoreError::RelayFileTooLarge);
        assert_eq!(
            svc_a.files_for_peer(&id_b_str).unwrap().0.len(),
            count_before
        );

        // 6. 模拟旧版/恶意发送端绕过本地检查直接发原始 FileOffer(200 MiB) 到接收端：
        // 接收端必须以专用 reason_code=5 拒绝且不写入任何 DB 记录或临时文件
        let b_count_before = svc_b.files_for_peer(&id_a_str).unwrap().0.len();
        let raw_tx = rt_a
            .online_peers
            .lock()
            .unwrap()
            .get(&id_b_str)
            .unwrap()
            .outgoing
            .clone();
        let malicious_req_id = [0x9Au8; 16];
        let malicious_req_hex = hex_encode_16(&malicious_req_id);
        raw_tx
            .send(WireFrame::FileOffer {
                request_id: malicious_req_id,
                files: vec![FileOfferEntry {
                    file_id: [0x9Bu8; 16],
                    name: "malicious-200m.bin".to_string(),
                    size: MAX_RELAY_FILE_BYTES,
                }],
            })
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            svc_b.files_for_peer(&id_a_str).unwrap().0.len(),
            b_count_before
        );
        assert!(!rt_b
            .pending_file_offers()
            .iter()
            .any(|o| o.request_id == malicious_req_hex));
        assert_eq!(std::fs::read_dir(&save_dir_b).unwrap().count(), 0);

        relay_a.stop();
        relay_b.stop();
        rt_a.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn peer_paths_never_trusts_stale_db_verified_and_switch_reports_relay_and_unreachable_outcomes()
    {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (relay_addr, _relay_state, _tokio_rt, shutdown_tx) = spawn_test_relay_server();
        let ws_url = format!("ws://{relay_addr}/ws");

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        let rt_a = LanRuntime::start(Arc::clone(&svc_a), signer_a, "MacA".into(), 0).unwrap();
        let rt_b = LanRuntime::start(Arc::clone(&svc_b), signer_b, "WinB".into(), 0).unwrap();
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let (id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_a_str = id_a.to_string();
        let id_b_str = id_b.to_string();

        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan)
        }));

        // 1. 在数据库中写入过期历史记录（旧 LAN、旧 AWDL、旧 Relay，均带 last_verified_ms），
        //    当前会话内未探活成功 / 未连接中继 / 未启用 AWDL，一律不能显示为 verified=true。
        let stale_lan = "10.254.254.254:47890";
        svc_a
            .upsert_device_endpoint(
                &id_b_str,
                EndpointTransport::Lan,
                stale_lan,
                Some(1000),
                Some(3),
                1000,
            )
            .unwrap();
        svc_a
            .upsert_device_endpoint(
                &id_b_str,
                EndpointTransport::Awdl,
                "awdl",
                Some(1000),
                None,
                1000,
            )
            .unwrap();
        svc_a
            .upsert_device_endpoint(
                &id_b_str,
                EndpointTransport::Relay,
                "relay",
                Some(1000),
                None,
                1000,
            )
            .unwrap();

        let paths_before_relay = rt_a.peer_paths(&id_b_str);
        // 历史缓存 LAN 端点当前不可达：不再作为备选路径展示。
        assert!(!paths_before_relay.iter().any(|p| p.address == stale_lan));
        assert!(!paths_before_relay
            .iter()
            .any(|p| p.transport_kind == TransportKind::Awdl));
        assert!(!paths_before_relay
            .iter()
            .any(|p| p.transport_kind == TransportKind::Relay));

        // 2. 向不可达地址发起手动切换：必须同步返回失败，且保留当前 LAN 会话不掉线。
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap().to_string();
        drop(dead_listener);
        let err = rt_a
            .switch_peer_transport(id_b, TransportKind::Lan, &dead_addr)
            .unwrap_err();
        assert_eq!(err, TransportSwitchError::TargetUnreachable);
        assert!(rt_a
            .online_peers()
            .iter()
            .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Lan));

        // 3. 启用 Relay 且双方都上线后，peer_paths 自动提供 verified=true 的 Relay 选项，
        //    通过 switch_peer_transport(Relay, "relay") 可同步完成切换。
        let relay_a = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a.listen_port(),
            rt_a.transport_registry(),
        );
        let relay_b = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b_str.clone(),
            rt_b.listen_port(),
            rt_b.transport_registry(),
        );
        rt_a.set_relay_candidate_source(Some(relay_a.clone()));
        rt_b.set_relay_candidate_source(Some(relay_b.clone()));
        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url));

        assert!(wait_until(Duration::from_secs(8), || {
            rt_a.peer_paths(&id_b_str)
                .iter()
                .any(|p| p.transport_kind == TransportKind::Relay && p.verified && !p.is_active)
                && relay_b.status_snapshot().online
        }));

        rt_a.switch_peer_transport(id_b, TransportKind::Relay, "relay")
            .unwrap();
        assert!(rt_a.online_peers().iter().any(|p| {
            p.device_id == id_b_str && p.transport_kind == TransportKind::Relay && p.manual_override
        }));
        assert!(wait_until(Duration::from_secs(5), || {
            rt_b.online_peers().iter().any(|p| {
                p.device_id == id_a_str
                    && p.transport_kind == TransportKind::Relay
                    && p.manual_override
            })
        }));

        relay_a.stop();
        relay_b.stop();
        rt_a.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn display_name_change_propagates_to_online_peers() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        let (id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a, &svc_b, &rt_b);
        let id_a_str = id_a.to_string();
        let id_b_str = id_b.to_string();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.online_peers().iter().any(|p| p.device_id == id_b_str)
                && rt_b.online_peers().iter().any(|p| p.device_id == id_a_str)
        }));

        rt_a.set_display_name("新的展示名称".into());
        assert!(wait_until(Duration::from_secs(5), || {
            rt_b.online_peers()
                .iter()
                .any(|p| p.device_id == id_a_str && p.display_name == "新的展示名称")
        }));
        let stored = svc_b.stored_device(&id_a_str).unwrap().unwrap();
        assert_eq!(stored.name, "新的展示名称");

        rt_a.stop();
        rt_b.stop();
    }

    #[test]
    fn simultaneous_relay_data_bridge_fallback_converges_to_one_stable_session() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (relay_addr, relay_state, _tokio_rt, shutdown_tx) = spawn_test_relay_server();
        let ws_url = format!("ws://{relay_addr}/ws");

        let svc_a = Arc::new(CoreService::open(dir_a.path().join("a.sqlite"), &crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open(dir_b.path().join("b.sqlite"), &crate::test_database_key()).unwrap());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();

        // 先通过回环直连完成配对，再停止两端运行时。
        let rt_a0 = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b0 = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        *rt_a0.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b0.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        let (id_a, id_b) = pair_two_runtimes(&svc_a, &rt_a0, &svc_b, &rt_b0);
        let id_a_str = id_a.to_string();
        let id_b_str = id_b.to_string();
        rt_a0.stop();
        rt_b0.stop();

        // 回环配对会持久化直连地址，即使端点交换已关闭。重启前清掉这些地址，
        // 否则监听端口被复用时，自动重连仍可能走 LAN。
        for (service, peer_id) in [(&svc_a, &id_b_str), (&svc_b, &id_a_str)] {
            service
                .with_storage(
                    |storage| {
                        storage.clear_device_endpoints(peer_id)?;
                        let mut peer = storage.device(peer_id)?.unwrap();
                        peer.last_known_address = None;
                        storage.save_device(&peer)?;
                        Ok(())
                    },
                    true,
                )
                .unwrap();
        }

        // 两端重启后局域网均不可用，同时回退到 Relay 数据会话；确定性发起方应避免交叉会话互相拆除。
        let rt_a = LanRuntime::start(
            Arc::clone(&svc_a),
            Arc::clone(&signer_a) as Arc<dyn ExternalP256Signer>,
            "MacA".into(),
            0,
        )
        .unwrap();
        let rt_b = LanRuntime::start(
            Arc::clone(&svc_b),
            Arc::clone(&signer_b) as Arc<dyn ExternalP256Signer>,
            "WinB".into(),
            0,
        )
        .unwrap();
        *rt_a.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        *rt_b.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());

        let relay_a = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a_str.clone(),
            rt_a.listen_port(),
            rt_a.transport_registry(),
        );
        let relay_b = crate::relay_runtime::RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b_str.clone(),
            rt_b.listen_port(),
            rt_b.transport_registry(),
        );
        // 禁止中继注册发布直连候选，确保测试的是纯 Relay 回退而非自动升级到 LAN。
        relay_a.set_local_candidates_override_for_test(Some(Vec::new()));
        relay_b.set_local_candidates_override_for_test(Some(Vec::new()));
        rt_a.set_relay_candidate_source(Some(relay_a.clone()));
        rt_b.set_relay_candidate_source(Some(relay_b.clone()));
        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url));

        assert!(wait_until(Duration::from_secs(10), || {
            relay_a.is_peer_online(&id_b_str) && relay_b.is_peer_online(&id_a_str)
        }));

        let spki_a_of_b = svc_a.stored_device(&id_b_str).unwrap().unwrap().public_key;
        let spki_b_of_a = svc_b.stored_device(&id_a_str).unwrap().unwrap().public_key;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = spawn_relay_data_bridge_reconnect(
                    &rt_a,
                    id_b,
                    spki_a_of_b,
                    ConnectIntent::Normal,
                );
            });
            scope.spawn(|| {
                let _ = spawn_relay_data_bridge_reconnect(
                    &rt_b,
                    id_a,
                    spki_b_of_a,
                    ConnectIntent::Normal,
                );
            });
        });

        let both_on_relay = || {
            rt_a.online_peers()
                .iter()
                .any(|p| p.device_id == id_b_str && p.transport_kind == TransportKind::Relay)
                && rt_b
                    .online_peers()
                    .iter()
                    .any(|p| p.device_id == id_a_str && p.transport_kind == TransportKind::Relay)
        };
        assert!(
            wait_until(Duration::from_secs(10), || {
                both_on_relay() && relay_state.active_session_count() == 1
            }),
            "未收敛到一条 Relay 会话：A={:?}, B={:?}, sessions={}",
            rt_a.online_peers(),
            rt_b.online_peers(),
            relay_state.active_session_count(),
        );

        // 观察窗之后仍应有且仅有一条 Relay 数据会话，且双方均继续使用它。
        thread::sleep(Duration::from_secs(3));
        assert!(both_on_relay());
        assert_eq!(relay_state.active_session_count(), 1);

        relay_a.stop();
        relay_b.stop();
        rt_a.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn chat_extension_frames_are_gated_on_peer_minor() {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(
            CoreService::open(dir.path().join("gate.sqlite"), &crate::test_database_key())
                .unwrap(),
        );
        let signer = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(
            service,
            Arc::clone(&signer) as Arc<dyn ExternalP256Signer>,
            "Gate".into(),
            0,
        )
        .unwrap();
        let local = DeviceId::from_fingerprint([0x11; 32]);
        let peer = DeviceId::from_fingerprint([0x22; 32]);
        let crypto = MessageCryptoSession::from_exporter_secret(
            &[0x33; 32],
            &[0x44; 16],
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &local,
            &peer,
        )
        .unwrap();
        let (tx, _rx) = SessionSender::channel(None);
        {
            let mut peers = rt.online_peers.lock().unwrap();
            peers.insert(
                "peer".into(),
                OnlinePeerEntry {
                    conn_id: 1,
                    display_name: "Peer".into(),
                    remote_addr: "127.0.0.1:1".into(),
                    transport_kind: TransportKind::Lan,
                    manual_override: false,
                    peer_minor: 0,
                    outgoing: tx.clone(),
                    crypto: Arc::new(Mutex::new(crypto)),
                    pending_acks: Arc::new(Mutex::new(Vec::new())),
                },
            );
        }
        assert!(!rt.peer_chat_extensions_supported("peer"));
        if let Ok(mut peers) = rt.online_peers.lock() {
            peers.get_mut("peer").unwrap().peer_minor = 1;
        }
        assert!(rt.peer_chat_extensions_supported("peer"));
        rt.stop();
    }

    #[test]
    fn mark_conversation_read_sends_receipt_only_for_supported_peers() {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(
            CoreService::open(dir.path().join("receipt.sqlite"), &crate::test_database_key())
                .unwrap(),
        );
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer".into(),
                        public_key: vec![1, 2, 3],
                        name: "Peer".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                    })
                },
                true,
            )
            .unwrap();
        service
            .record_incoming_message(
                "peer",
                "00112233445566778899aabbccddeeff",
                "hello",
                1000,
            )
            .unwrap();
        let signer = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(
            Arc::clone(&service),
            Arc::clone(&signer) as Arc<dyn ExternalP256Signer>,
            "Receipt".into(),
            0,
        )
        .unwrap();
        let local = DeviceId::from_fingerprint([0x11; 32]);
        let peer = DeviceId::from_fingerprint([0x22; 32]);
        let crypto = MessageCryptoSession::from_exporter_secret(
            &[0x33; 32],
            &[0x44; 16],
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &local,
            &peer,
        )
        .unwrap();
        let (tx, rx) = SessionSender::channel(None);
        {
            let mut peers = rt.online_peers.lock().unwrap();
            peers.insert(
                "peer".into(),
                OnlinePeerEntry {
                    conn_id: 1,
                    display_name: "Peer".into(),
                    remote_addr: "127.0.0.1:1".into(),
                    transport_kind: TransportKind::Lan,
                    manual_override: false,
                    peer_minor: 1,
                    outgoing: tx,
                    crypto: Arc::new(Mutex::new(crypto)),
                    pending_acks: Arc::new(Mutex::new(Vec::new())),
                },
            );
        }
        let state = rt.mark_conversation_read("peer").unwrap().unwrap();
        assert_eq!(state.last_read_id, "00112233445566778899aabbccddeeff");
        match rx.try_recv().map(|entry| entry.frame) {
            Ok(WireFrame::ReadReceipt {
                created_at_ms,
                kind,
                read_at_ms,
                ..
            }) => {
                assert_eq!(created_at_ms, 1000);
                assert_eq!(kind, 1);
                assert!(read_at_ms >= 1000);
            }
            other => panic!("expected read receipt, got {other:?}"),
        }

        if let Ok(mut peers) = rt.online_peers.lock() {
            peers.get_mut("peer").unwrap().peer_minor = 0;
        }
        rt.mark_conversation_read("peer").unwrap();
        assert!(matches!(rx.try_recv().map(|entry| entry.frame), Err(mpsc::TryRecvError::Empty)));
        rt.stop();
    }

    #[test]
    fn send_images_uses_image_offer_only_for_supported_peers() {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(
            CoreService::open(dir.path().join("images.sqlite"), &crate::test_database_key())
                .unwrap(),
        );
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer".into(),
                        public_key: vec![1, 2, 3],
                        name: "Peer".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                    })
                },
                true,
            )
            .unwrap();
        let signer = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(
            Arc::clone(&service),
            Arc::clone(&signer) as Arc<dyn ExternalP256Signer>,
            "Images".into(),
            0,
        )
        .unwrap();
        let local = DeviceId::from_fingerprint([0x11; 32]);
        let peer = DeviceId::from_fingerprint([0x22; 32]);
        let crypto = MessageCryptoSession::from_exporter_secret(
            &[0x33; 32],
            &[0x44; 16],
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &local,
            &peer,
        )
        .unwrap();
        let (tx, rx) = SessionSender::channel(None);
        {
            let mut peers = rt.online_peers.lock().unwrap();
            peers.insert(
                "peer".into(),
                OnlinePeerEntry {
                    conn_id: 1,
                    display_name: "Peer".into(),
                    remote_addr: "127.0.0.1:1".into(),
                    transport_kind: TransportKind::Lan,
                    manual_override: false,
                    peer_minor: 0,
                    outgoing: tx,
                    crypto: Arc::new(Mutex::new(crypto)),
                    pending_acks: Arc::new(Mutex::new(Vec::new())),
                },
            );
        }
        let image = dir.path().join("photo.png");
        fs::write(&image, [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]).unwrap();
        rt.send_images("peer", vec![image.clone()]).unwrap();
        assert!(matches!(rx.try_recv().map(|entry| entry.frame), Ok(WireFrame::FileOffer { .. })));

        if let Ok(mut peers) = rt.online_peers.lock() {
            peers.get_mut("peer").unwrap().peer_minor = 1;
        }
        rt.send_images("peer", vec![image]).unwrap();
        assert!(matches!(rx.try_recv().map(|entry| entry.frame), Ok(WireFrame::ImageOffer { .. })));
        rt.stop();
    }

    #[test]
    fn image_offer_is_auto_accepted_into_media_cache() {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(
            CoreService::open(dir.path().join("auto.sqlite"), &crate::test_database_key())
                .unwrap(),
        );
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer".into(),
                        public_key: vec![1, 2, 3],
                        name: "Peer".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                    })
                },
                true,
            )
            .unwrap();
        let signer = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(
            Arc::clone(&service),
            Arc::clone(&signer) as Arc<dyn ExternalP256Signer>,
            "Auto".into(),
            0,
        )
        .unwrap();
        let local = DeviceId::from_fingerprint([0x11; 32]);
        let peer = DeviceId::from_fingerprint([0x22; 32]);
        let crypto = MessageCryptoSession::from_exporter_secret(
            &[0x33; 32],
            &[0x44; 16],
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &local,
            &peer,
        )
        .unwrap();
        let (tx, rx) = SessionSender::channel(None);
        {
            let mut peers = rt.online_peers.lock().unwrap();
            peers.insert(
                "peer".into(),
                OnlinePeerEntry {
                    conn_id: 1,
                    display_name: "Peer".into(),
                    remote_addr: "127.0.0.1:1".into(),
                    transport_kind: TransportKind::Lan,
                    manual_override: false,
                    peer_minor: 1,
                    outgoing: tx,
                    crypto: Arc::new(Mutex::new(crypto)),
                    pending_acks: Arc::new(Mutex::new(Vec::new())),
                },
            );
        }
        let request_id = [0x55; 16];
        let (reject_tx, _reject_rx) = SessionSender::channel(None);
        handle_incoming_image_offer(
            &rt,
            "peer",
            1,
            "Peer",
            request_id,
            vec![FileOfferEntry {
                file_id: [0x66; 16],
                name: "photo.png".into(),
                size: 8,
            }],
            &reject_tx,
        );
        // The handler uses its own tx for responses only when rejecting; the
        // accepted response is sent through the fake peer's outgoing channel.
        match rx.try_recv().map(|entry| entry.frame) {
            Ok(WireFrame::FileOfferResponse { accepted, .. }) => assert!(accepted),
            other => panic!("expected accepted image offer, got {other:?}"),
        }
        let files = service.files_for_peer("peer").unwrap().0;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].kind, StoredFileKind::Image);
        assert_eq!(files[0].status, StoredTransferStatus::Accepted);
        rt.stop();
    }
}
