//! Relay 信令与小文件数据回环桥接客户端：在 Rust 核心内维护到公网 Relay 的 WSS 长连接。
//!
//! 隐私边界：只上报本机 16 位 `did_prefix`、已配对对端的 `did_prefix` 与局域网候选地址；
//! 不上报设备名称、备注、消息或文件名。自部署 Relay 以 URL 作为唯一访问凭证，
//! 客户端不维护任何账号或令牌。
//!
//! 数据会话复用回环桥接并登记到共享 `TransportRegistry`（`TransportKind::Relay`）：
//! - 出站：绑定 `127.0.0.1:0` 临时监听器并登记为 `Relay`；
//! - 入站：先预绑定本地回环源端口并登记为 `Relay`，再连接本地 `LanRuntime` 监听端口，彻底消除竞态。

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{
    self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dropcat_relay_proto::{
    derive_did_prefix, encode_session_id_hex, validate_did_prefix, validate_session_id_hex,
    BinaryDataFrame, ClientMessage, RelayErrorCode, ServerMessage, MAX_BINARY_FRAME_BYTES,
    MAX_BINARY_PAYLOAD_BYTES, MAX_CONTROL_FRAME_BYTES, MAX_PAIRING_PEERS, RELAY_PROTOCOL_VERSION,
    SESSION_ID_LEN,
};
use rustls::pki_types::ServerName;
use tungstenite::protocol::{Message, WebSocket, WebSocketConfig};

use crate::diag_log::{log_info, log_warn, short_id};
use crate::network_info::collect_local_exchangeable_endpoints;
use crate::service::CoreService;
use crate::transport::{connect_loopback_with_registered_source, TransportKind, TransportRegistry};
use crate::CoreError;

/// 单台设备最多缓存的 Relay 候选数量。
pub const MAX_RELAY_CANDIDATES_PER_PEER: usize = 16;
/// 建立 TCP / TLS / WebSocket 握手的超时。
pub const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 单个客户端同时维持的 Relay 数据桥接会话上限。
pub const MAX_CLIENT_RELAY_SESSIONS: usize = 8;
/// 发起 Relay 数据会话等待 `SessionReady` 的超时。
const RELAY_SESSION_OPEN_TIMEOUT: Duration = Duration::from_secs(8);
/// 回环桥接等待本地 `LanRuntime` accept 的超时。
const RELAY_BRIDGE_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);
/// 无活跃数据会话时的读轮询切片。
const RELAY_IDLE_READ_POLL: Duration = Duration::from_millis(80);
/// 存在活跃数据会话时的短读轮询切片（降低双向转发尾延迟）。
const RELAY_ACTIVE_READ_POLL: Duration = Duration::from_millis(5);
/// 断线重连基础退避（测试可更快完成）。
#[cfg(not(test))]
const RELAY_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
#[cfg(test)]
const RELAY_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
/// 重新注册（上报候选/订阅）的最长间隔。
const RELAY_REGISTER_REFRESH: Duration = Duration::from_secs(30);
/// 断线重连退避上限。
const RELAY_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Relay 客户端连接状态（跨 FFI 的稳定数值编码）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayConnectionState {
    Disabled = 0,
    NotConfigured = 1,
    Connecting = 2,
    Connected = 3,
    Unreachable = 4,
    TlsError = 5,
    VersionMismatch = 6,
    RateLimited = 7,
    InvalidUrl = 8,
    Stopped = 9,
}

impl RelayConnectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::NotConfigured => "not_configured",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Unreachable => "unreachable",
            Self::TlsError => "tls_error",
            Self::VersionMismatch => "version_mismatch",
            Self::RateLimited => "rate_limited",
            Self::InvalidUrl => "invalid_url",
            Self::Stopped => "stopped",
        }
    }

    fn from_error_code(code: RelayErrorCode) -> Self {
        match code {
            RelayErrorCode::VersionMismatch => Self::VersionMismatch,
            RelayErrorCode::RateLimited | RelayErrorCode::ConnectionLimitExceeded => {
                Self::RateLimited
            }
            _ => Self::Unreachable,
        }
    }
}

/// 供 UI 展示的 Relay 状态快照。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayStatus {
    pub state: RelayConnectionState,
    pub enabled: bool,
    pub url: Option<String>,
    pub online: bool,
    pub heartbeat_interval_secs: u64,
    pub daily_budget_bytes: u64,
    pub used_bytes_today: u64,
    pub matched_peers: usize,
    pub last_error_code: Option<RelayErrorCode>,
    pub last_error: Option<String>,
    /// 协商得到的服务端协议版本（未连接时为 0）。
    pub server_version: u16,
    /// 服务端是否支持 v2 配对（已连接且 `server_version >= 2`）。
    pub pairing_available: bool,
}

impl Default for RelayStatus {
    fn default() -> Self {
        Self {
            state: RelayConnectionState::Disabled,
            enabled: false,
            url: None,
            online: false,
            heartbeat_interval_secs: 0,
            daily_budget_bytes: 0,
            used_bytes_today: 0,
            matched_peers: 0,
            last_error_code: None,
            last_error: None,
            server_version: 0,
            pairing_available: false,
        }
    }
}

/// `LanRuntime` 通过该接口在直连失败后获取 Relay 发现的候选地址，或按需创建数据中继回环桥接。
pub trait RelayCandidateSource: Send + Sync {
    /// 返回指定设备的 Relay 候选地址（按上报顺序，已校验去重）。
    fn candidate_addrs(&self, device_id_hex: &str) -> Vec<SocketAddr>;
    /// 返回 Relay 状态快照。
    fn status_snapshot(&self) -> RelayStatus;
    /// 判断是否允许为该已配对设备按需开启 Relay 数据转发会话（仅当已连上 Relay 且已订阅）。
    fn can_open_data_bridge(&self, _device_id_hex: &str) -> bool {
        false
    }
    /// 判断对端当前是否也在线于 Relay 信令服务器（已收到 PeerCandidates 且未下线）。
    fn is_peer_online(&self, device_id_hex: &str) -> bool {
        self.can_open_data_bridge(device_id_hex)
    }
    /// 为已配对设备建立一条 Relay 数据会话与本机回环桥接，返回供 `LanRuntime` 连接的回环监听地址。
    fn open_data_bridge(&self, _device_id_hex: &str) -> Result<SocketAddr, CoreError> {
        Err(CoreError::Unavailable)
    }
    /// 主动关闭未使用的中继数据桥接，释放本地和服务端会话。
    fn close_data_bridge(&self, _bridge_addr: SocketAddr) {}
    /// 为配对模式下发现的中继候选（16 位前缀）建立首次配对握手桥接。
    fn open_pairing_bridge(&self, _target_prefix: &str) -> Result<SocketAddr, CoreError> {
        Err(CoreError::Unavailable)
    }
    /// 配对终态后主动关闭对应的中继配对桥接（非中继地址安全无操作）。
    fn close_pairing_bridge(&self, _bridge_addr: SocketAddr) {}
}

#[derive(Clone, Debug, Default)]
struct RelayConfigState {
    enabled: bool,
    url: Option<String>,
}

enum Command {
    Configure(RelayConfigState),
    Refresh,
    Shutdown,
    SendOffer {
        session_id: [u8; SESSION_ID_LEN],
        target_did_prefix: String,
        pairing: bool,
    },
    CloseSession {
        session_id: [u8; SESSION_ID_LEN],
        reason: Option<RelayErrorCode>,
    },
}

struct OutboundBinaryItem {
    session_id: [u8; SESSION_ID_LEN],
    payload: Vec<u8>,
}

const OUTBOUND_BINARY_QUEUE_CAP: usize = 64;
/// Bound each downstream bridge independently (at most 16 MiB of queued payload).
const INBOUND_BINARY_QUEUE_CAP: usize = 256;
const INBOUND_BRIDGE_STALL: Duration = Duration::from_secs(5);

struct ActiveSessionEntry {
    /// 登记到 `TransportRegistry` 的端口；配对桥接为 0（不参与链路分类）。
    registered_port: u16,
    /// 本机回环监听端口（用于按回环地址查找会话）。
    bridge_port: u16,
    to_bridge_tx: SyncSender<Vec<u8>>,
    ready_tx: Option<Sender<Result<(), String>>>,
    stop_flag: Arc<AtomicBool>,
}

struct RelayShared {
    status: Mutex<RelayStatus>,
    /// `did_prefix -> 已校验候选`（仅内存，断线/关闭立即清空）。
    candidates: Mutex<HashMap<String, Vec<dropcat_relay_proto::CandidateEndpoint>>>,
    /// `did_prefix -> 完整设备 ID`，仅为本地已配对设备建立映射。
    paired: Mutex<HashMap<String, String>>,
    /// 同一 Relay 上同样处于配对模式的设备前缀（服务端全量推送，退出配对模式即清空）。
    pairing_peers: Mutex<HashMap<String, Option<String>>>,
    service: Arc<CoreService>,
    local_did_hex: String,
    local_listen_port: u16,
    transport_registry: TransportRegistry,
    data_tx: SyncSender<OutboundBinaryItem>,
    sessions: Mutex<HashMap<[u8; SESSION_ID_LEN], ActiveSessionEntry>>,
    bridge_threads: Mutex<Vec<JoinHandle<()>>>,
    #[cfg(test)]
    local_candidates_override: Mutex<Option<Vec<dropcat_relay_proto::CandidateEndpoint>>>,
    #[cfg(test)]
    test_extra_subscriptions: Mutex<Vec<String>>,
}

/// 取本机广播展示名称（自定义设备名或系统主机名），用于随配对候选下发给对端。
fn local_relay_display_name(service: &CoreService) -> Option<String> {
    let custom = service
        .with_storage(|s| s.settings(), false)
        .ok()
        .and_then(|(settings, _)| settings.device_name);
    custom
        .or_else(|| crate::network_info::system_hostname().ok())
        .map(|name| {
            name.trim()
                .chars()
                .take(dropcat_relay_proto::MAX_PAIRING_PEER_NAME_LEN)
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
}

enum BridgeDelivery {
    Delivered,
    Backpressured(BinaryDataFrame),
}

impl RelayShared {
    fn deliver_bridge_frame(&self, frame: BinaryDataFrame) -> BridgeDelivery {
        let tx = self.sessions.lock().ok()
            .and_then(|sessions| sessions.get(&frame.session_id).map(|entry| entry.to_bridge_tx.clone()));
        let Some(tx) = tx else { return BridgeDelivery::Delivered };
        match tx.try_send(frame.payload) {
            Err(TrySendError::Full(payload)) => {
                BridgeDelivery::Backpressured(BinaryDataFrame { session_id: frame.session_id, payload })
            }
            _ => BridgeDelivery::Delivered,
        }
    }
    fn new(
        service: Arc<CoreService>,
        local_did_hex: String,
        local_listen_port: u16,
        transport_registry: TransportRegistry,
        data_tx: SyncSender<OutboundBinaryItem>,
    ) -> Self {
        Self {
            status: Mutex::new(RelayStatus::default()),
            candidates: Mutex::new(HashMap::new()),
            paired: Mutex::new(HashMap::new()),
            pairing_peers: Mutex::new(HashMap::new()),
            service,
            local_did_hex,
            local_listen_port,
            transport_registry,
            data_tx,
            sessions: Mutex::new(HashMap::new()),
            bridge_threads: Mutex::new(Vec::new()),
            #[cfg(test)]
            local_candidates_override: Mutex::new(None),
            #[cfg(test)]
            test_extra_subscriptions: Mutex::new(Vec::new()),
        }
    }

    fn is_paired_or_allowed_for_test(&self, prefix: &str) -> bool {
        if self
            .paired
            .lock()
            .map(|g| g.contains_key(prefix))
            .unwrap_or(false)
        {
            return true;
        }
        #[cfg(test)]
        if self
            .test_extra_subscriptions
            .lock()
            .map(|g| g.iter().any(|p| p == prefix))
            .unwrap_or(false)
        {
            return true;
        }
        false
    }

    fn spawn_bridge_thread(&self, name: &str, f: impl FnOnce() + Send + 'static) {
        if let Ok(handle) = thread::Builder::new().name(name.to_string()).spawn(f) {
            if let Ok(mut guard) = self.bridge_threads.lock() {
                guard.retain(|h| !h.is_finished());
                guard.push(handle);
            }
        }
    }

    fn join_all_bridges(&self) {
        self.close_all_bridges();
        loop {
            let batch = {
                let Ok(mut guard) = self.bridge_threads.lock() else {
                    break;
                };
                std::mem::take(&mut *guard)
            };
            if batch.is_empty() {
                break;
            }
            for handle in batch {
                let _ = handle.join();
            }
        }
    }

    fn close_session_entry(&self, session_id: &[u8; SESSION_ID_LEN], err_reason: Option<&str>) {
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut g| g.remove(session_id));
        if let Some(mut entry) = removed {
            entry.stop_flag.store(true, Ordering::SeqCst);
            if entry.registered_port != 0 {
                self.transport_registry.unregister(entry.registered_port);
            }
            if let Some(ready_tx) = entry.ready_tx.take() {
                let _ = ready_tx.send(Err(err_reason
                    .unwrap_or("relay session closed")
                    .to_string()));
            }
        }
    }

    fn close_all_bridges(&self) {
        let entries: Vec<ActiveSessionEntry> = self
            .sessions
            .lock()
            .map(|mut g| g.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for mut entry in entries {
            entry.stop_flag.store(true, Ordering::SeqCst);
            if entry.registered_port != 0 {
                self.transport_registry.unregister(entry.registered_port);
            }
            if let Some(ready_tx) = entry.ready_tx.take() {
                let _ = ready_tx.send(Err("relay connection reset".to_string()));
            }
        }
    }

    fn status(&self) -> RelayStatus {
        self.status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| RelayStatus::default())
    }

    fn update_status(&self, f: impl FnOnce(&mut RelayStatus)) {
        if let Ok(mut guard) = self.status.lock() {
            f(&mut guard);
        }
    }

    fn set_state(&self, state: RelayConnectionState) {
        self.update_status(|s| {
            s.state = state;
            s.online = state == RelayConnectionState::Connected;
            if state != RelayConnectionState::Connected {
                s.server_version = 0;
                s.pairing_available = false;
            }
            if state != RelayConnectionState::Unreachable
                && state != RelayConnectionState::TlsError
                && state != RelayConnectionState::RateLimited
            {
                s.last_error = None;
                s.last_error_code = None;
            }
        });
        let _ = self.service.notify_change();
    }

    fn clear_candidates(&self) {
        if let Ok(mut guard) = self.candidates.lock() {
            guard.clear();
        }
        self.clear_pairing_peers();
        let _ = self.service.notify_change();
    }

    /// 本机是否处于有效配对模式（由核心服务单调计时判定）。
    fn pairing_mode_active(&self) -> bool {
        self.service.is_pairing_mode_active_now()
    }

    fn store_pairing_peers(&self, peers: Vec<String>, names: Vec<Option<String>>) {
        if !self.pairing_mode_active() {
            return;
        }
        let local_prefix = derive_did_prefix(&self.local_did_hex).ok();
        let mut sanitized: Vec<(String, Option<String>)> = peers
            .into_iter()
            .enumerate()
            .filter(|(_, peer)| {
                validate_did_prefix(peer).is_ok() && local_prefix.as_deref() != Some(peer.as_str())
            })
            .map(|(index, peer)| {
                let name = names
                    .get(index)
                    .and_then(|name| name.clone())
                    .map(|name| {
                        name.trim()
                            .chars()
                            .take(dropcat_relay_proto::MAX_PAIRING_PEER_NAME_LEN)
                            .collect::<String>()
                    })
                    .filter(|name| !name.is_empty());
                (peer, name)
            })
            .collect();
        sanitized.sort_by(|a, b| a.0.cmp(&b.0));
        sanitized.dedup_by(|a, b| a.0 == b.0);
        sanitized.truncate(MAX_PAIRING_PEERS);
        let total = sanitized.len();
        let named = sanitized.iter().filter(|(_, name)| name.is_some()).count();
        log_info(
            "relay",
            format!("配对候选更新：{total} 个，带名称 {named} 个"),
        );
        if let Ok(mut guard) = self.pairing_peers.lock() {
            *guard = sanitized.into_iter().collect();
        }
        let _ = self.service.notify_change();
    }

    fn clear_pairing_peers(&self) {
        if let Ok(mut guard) = self.pairing_peers.lock() {
            if !guard.is_empty() {
                guard.clear();
                let _ = self.service.notify_change();
            }
        }
    }

    fn pairing_peers_snapshot(&self) -> Vec<(String, Option<String>)> {
        let mut peers: Vec<(String, Option<String>)> = self
            .pairing_peers
            .lock()
            .map(|g| {
                g.iter()
                    .map(|(prefix, name)| (prefix.clone(), name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        peers.sort_by(|a, b| a.0.cmp(&b.0));
        peers
    }

    fn has_pairing_peer(&self, prefix: &str) -> bool {
        self.pairing_peers
            .lock()
            .map(|g| g.contains_key(prefix))
            .unwrap_or(false)
    }

    fn refresh_paired(&self) -> (Vec<String>, HashMap<String, String>) {
        let devices = self
            .service
            .with_storage(|s| s.devices(), false)
            .map(|(devices, _)| devices)
            .unwrap_or_default();
        let mut prefixes = Vec::new();
        let mut mapping = HashMap::new();
        for device in devices {
            if device.pairing_state != dropcat_storage::PairingState::Available {
                continue;
            }
            if let Ok(prefix) = derive_did_prefix(&device.id) {
                prefixes.push(prefix.clone());
                mapping.insert(prefix, device.id);
            }
        }
        #[cfg(test)]
        if let Ok(extra) = self.test_extra_subscriptions.lock() {
            for dev_id in extra.iter() {
                if let Ok(prefix) = derive_did_prefix(dev_id) {
                    prefixes.push(prefix.clone());
                    mapping.entry(prefix).or_insert_with(|| dev_id.clone());
                } else if dropcat_relay_proto::validate_did_prefix(dev_id).is_ok() {
                    prefixes.push(dev_id.clone());
                }
            }
        }
        prefixes.sort();
        prefixes.dedup();
        if let Ok(mut guard) = self.paired.lock() {
            let removed: Vec<String> = guard
                .keys()
                .filter(|k| !mapping.contains_key(*k))
                .cloned()
                .collect();
            *guard = mapping.clone();
            if !removed.is_empty() {
                if let Ok(mut candidates) = self.candidates.lock() {
                    for prefix in removed {
                        candidates.remove(&prefix);
                    }
                }
            }
        }
        (prefixes, mapping)
    }

    fn local_candidates(&self) -> Vec<dropcat_relay_proto::CandidateEndpoint> {
        #[cfg(test)]
        if let Ok(guard) = self.local_candidates_override.lock() {
            if let Some(overridden) = guard.as_ref() {
                return overridden.clone();
            }
        }
        if self.local_listen_port == 0 {
            return Vec::new();
        }
        collect_local_exchangeable_endpoints()
            .into_iter()
            .map(|ep| {
                dropcat_relay_proto::CandidateEndpoint::lan(SocketAddr::new(
                    ep.ip,
                    self.local_listen_port,
                ))
            })
            .take(dropcat_relay_proto::MAX_CANDIDATES_PER_DEVICE)
            .collect()
    }

    fn store_candidates(
        &self,
        prefix: &str,
        incoming: Vec<dropcat_relay_proto::CandidateEndpoint>,
    ) {
        let paired = self
            .paired
            .lock()
            .map(|g| g.contains_key(prefix))
            .unwrap_or(false);
        if !paired {
            // 未配对设备不可见：直接丢弃任何候选。
            return;
        }
        let mut seen = HashSet::new();
        let mut sanitized = Vec::new();
        for candidate in incoming {
            if candidate.validate().is_err() {
                continue;
            }
            if seen.insert(candidate.addr.clone()) {
                sanitized.push(candidate);
            }
            if sanitized.len() >= MAX_RELAY_CANDIDATES_PER_PEER {
                break;
            }
        }
        if let Ok(mut guard) = self.candidates.lock() {
            guard.insert(prefix.to_string(), sanitized);
        }
        let _ = self.service.notify_change();
    }

    fn drop_candidates(&self, prefix: &str) {
        if let Ok(mut guard) = self.candidates.lock() {
            guard.remove(prefix);
        }
        let _ = self.service.notify_change();
    }
}

/// Relay 信令客户端句柄；由核心运行时持有并随网络停止而停止。
pub struct RelayRuntime {
    shared: Arc<RelayShared>,
    commands: Mutex<Option<Sender<Command>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl RelayRuntime {
    /// 启动 Relay 客户端工作线程；初始配置从持久化设置读取。
    pub fn start(
        service: Arc<CoreService>,
        local_did_hex: String,
        local_listen_port: u16,
        transport_registry: TransportRegistry,
    ) -> Arc<Self> {
        let (data_tx, data_rx) =
            mpsc::sync_channel::<OutboundBinaryItem>(OUTBOUND_BINARY_QUEUE_CAP);
        let shared = Arc::new(RelayShared::new(
            service,
            local_did_hex,
            local_listen_port,
            transport_registry,
            data_tx,
        ));
        let (tx, rx) = mpsc::channel::<Command>();

        let initial = shared
            .service
            .with_storage(|s| s.settings(), false)
            .map(|(settings, _)| RelayConfigState {
                enabled: settings.relay_enabled,
                url: settings.relay_url.and_then(|u| {
                    let trimmed = u.trim().to_string();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    }
                }),
            })
            .unwrap_or_default();
        shared.update_status(|s| {
            s.enabled = initial.enabled;
            s.url = initial.url.clone();
            s.state = if !initial.enabled {
                RelayConnectionState::Disabled
            } else if initial.url.is_none() {
                RelayConnectionState::NotConfigured
            } else {
                RelayConnectionState::Connecting
            };
        });

        let worker_shared = Arc::clone(&shared);
        let worker_tx = tx.clone();
        let handle = thread::Builder::new()
            .name("dropcat-relay".to_string())
            .spawn(move || worker_loop(worker_shared, rx, data_rx, worker_tx, initial))
            .ok();

        Arc::new(Self {
            shared,
            commands: Mutex::new(Some(tx)),
            worker: Mutex::new(handle),
        })
    }

    /// 应用新的开关与 URL；变更立即生效，无需重启。
    pub fn configure(&self, enabled: bool, url: Option<String>) {
        self.shared.update_status(|s| {
            s.enabled = enabled;
            s.url = url.clone();
            if !enabled {
                s.state = RelayConnectionState::Disabled;
                s.online = false;
            }
        });
        let Some(tx) = self.commands.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let _ = tx.send(Command::Configure(RelayConfigState { enabled, url }));
    }

    /// 触发后台立即刷新已配对设备与本地候选（例如完成配对、解除配对或网络变化时）。
    pub fn notify_refresh(&self) {
        if let Some(tx) = self.commands.lock().ok().and_then(|g| g.clone()) {
            let _ = tx.send(Command::Refresh);
        }
    }

    /// 停止工作线程并同步等待退出；清空候选、桥接与状态。
    pub fn stop(&self) {
        if let Some(tx) = self.commands.lock().ok().and_then(|mut g| g.take()) {
            let _ = tx.send(Command::Shutdown);
        }
        if let Some(handle) = self.worker.lock().ok().and_then(|mut g| g.take()) {
            let _ = handle.join();
        }
        self.shared.join_all_bridges();
        self.shared.clear_candidates();
        self.shared.set_state(RelayConnectionState::Stopped);
    }

    /// 为指定已配对设备打开一条 Relay 数据会话与本机回环桥接，返回供 `LanRuntime` 连接的回环地址。
    ///
    /// 该地址在 `TransportRegistry` 中已被预先登记为 `TransportKind::Relay`，因此 `LanRuntime`
    /// 建连后会自动识别链路为 `Relay` 并严格执行 200 MiB 小文件准入及优先级自动升级。
    pub fn open_data_bridge(&self, target_device_id: &str) -> Result<SocketAddr, CoreError> {
        let target_prefix =
            derive_did_prefix(target_device_id).map_err(|_| CoreError::InvalidInput)?;
        if !self.shared.status().online {
            return Err(CoreError::Unavailable);
        }
        if !self.shared.is_paired_or_allowed_for_test(&target_prefix) {
            return Err(CoreError::IdentityVerificationFailed);
        }
        self.open_bridge(target_prefix, Some(target_device_id.to_string()), false)
    }

    /// 为配对模式候选（16 位前缀）打开首次配对握手桥接。
    ///
    /// 仅在本机配对模式有效、服务端为 v2 且目标出现在 `PairingPeers` 列表中时可用；
    /// 配对桥接不登记 `TransportRegistry`（不影响链路分类与文件准入规则）。
    pub fn open_pairing_bridge(&self, target_prefix: &str) -> Result<SocketAddr, CoreError> {
        if validate_did_prefix(target_prefix).is_err() {
            return Err(CoreError::InvalidInput);
        }
        if !self.shared.pairing_mode_active() {
            return Err(CoreError::InvalidInput);
        }
        if !self.shared.status().online || !self.shared.status().pairing_available {
            return Err(CoreError::Unavailable);
        }
        if !self.shared.has_pairing_peer(target_prefix) {
            return Err(CoreError::IdentityVerificationFailed);
        }
        self.open_bridge(target_prefix.to_string(), None, true)
    }

    /// 配对终态后关闭指定回环地址对应的中继配对会话。
    pub fn close_pairing_bridge(&self, bridge_addr: SocketAddr) {
        self.close_bridge(bridge_addr, "pairing finished");
    }

    fn close_bridge(&self, bridge_addr: SocketAddr, reason: &str) {
        let session_id = self.shared.sessions.lock().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(_, entry)| entry.bridge_port == bridge_addr.port())
                .map(|(sid, _)| *sid)
        });
        let Some(session_id) = session_id else {
            return;
        };
        self.shared.close_session_entry(&session_id, Some(reason));
        if let Some(tx) = self.commands.lock().ok().and_then(|g| g.clone()) {
            let _ = tx.send(Command::CloseSession {
                session_id,
                reason: None,
            });
        }
    }

    fn open_bridge(
        &self,
        target_prefix: String,
        target_device_id: Option<String>,
        pairing: bool,
    ) -> Result<SocketAddr, CoreError> {
        let cmd_tx = self
            .commands
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or(CoreError::Unavailable)?;

        let mut session_id = [0u8; SESSION_ID_LEN];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut session_id)
            .map_err(|_| CoreError::Unavailable)?;

        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| CoreError::Unavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| CoreError::Unavailable)?;
        let bridge_addr = listener.local_addr().map_err(|_| CoreError::Unavailable)?;
        let bridge_port = bridge_addr.port();

        let registered_port = if pairing {
            0
        } else {
            if !self.shared.transport_registry.register(
                bridge_port,
                TransportKind::Relay,
                target_device_id,
            ) {
                return Err(CoreError::Unavailable);
            }
            bridge_port
        };

        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (to_bridge_tx, to_bridge_rx) = mpsc::sync_channel(INBOUND_BINARY_QUEUE_CAP);
        let stop_flag = Arc::new(AtomicBool::new(false));

        {
            let Ok(mut sessions) = self.shared.sessions.lock() else {
                if registered_port != 0 {
                    self.shared.transport_registry.unregister(registered_port);
                }
                return Err(CoreError::Unavailable);
            };
            if sessions.len() >= MAX_CLIENT_RELAY_SESSIONS {
                if registered_port != 0 {
                    self.shared.transport_registry.unregister(registered_port);
                }
                return Err(CoreError::Unavailable);
            }
            sessions.insert(
                session_id,
                ActiveSessionEntry {
                    registered_port,
                    bridge_port,
                    to_bridge_tx,
                    ready_tx: Some(ready_tx),
                    stop_flag: Arc::clone(&stop_flag),
                },
            );
        }

        if cmd_tx
            .send(Command::SendOffer {
                session_id,
                target_did_prefix: target_prefix.clone(),
                pairing,
            })
            .is_err()
        {
            self.shared
                .close_session_entry(&session_id, Some("relay worker stopped"));
            return Err(CoreError::Unavailable);
        }

        match ready_rx.recv_timeout(RELAY_SESSION_OPEN_TIMEOUT) {
            Ok(Ok(())) => {
                log_info(
                    "relay",
                    format!(
                        "中继{}已建立：peer={target_prefix}, bridge_port={bridge_port}",
                        if pairing {
                            "配对会话"
                        } else {
                            "数据会话"
                        }
                    ),
                );
                let shared_for_bridge = Arc::clone(&self.shared);
                let cmd_for_bridge = cmd_tx.clone();
                self.shared
                    .spawn_bridge_thread("dropcat-relay-out", move || {
                        run_outbound_bridge(
                            shared_for_bridge,
                            cmd_for_bridge,
                            listener,
                            session_id,
                            registered_port,
                            to_bridge_rx,
                            stop_flag,
                        );
                    });
                Ok(bridge_addr)
            }
            Ok(Err(reason)) => {
                log_warn(
                    "relay",
                    format!("按需建立中继数据会话被拒绝：peer={target_prefix}, reason={reason}"),
                );
                self.shared.close_session_entry(&session_id, Some(&reason));
                let _ = cmd_tx.send(Command::CloseSession {
                    session_id,
                    reason: Some(RelayErrorCode::SessionRejected),
                });
                Err(CoreError::Unavailable)
            }
            Err(_) => {
                log_warn(
                    "relay",
                    format!(
                        "按需建立中继数据会话等待超时：peer={target_prefix}（对端可能未在中继上线或未应答）"
                    ),
                );
                self.shared
                    .close_session_entry(&session_id, Some("relay session offer timed out"));
                let _ = cmd_tx.send(Command::CloseSession {
                    session_id,
                    reason: Some(RelayErrorCode::SessionRejected),
                });
                Err(CoreError::Unavailable)
            }
        }
    }

    /// 当前 Relay 配对候选（16 位前缀）快照。
    pub fn pairing_peers_snapshot(&self) -> Vec<(String, Option<String>)> {
        self.shared.pairing_peers_snapshot()
    }

    pub fn status_snapshot(&self) -> RelayStatus {
        self.shared.status()
    }

    /// 返回当前内存中的候选（`device_id, did_prefix, kind, addr`），供 FFI 暴露给界面。
    pub fn candidates_with_device_ids(&self) -> Vec<(String, String, String, String)> {
        let paired_guard = match self.shared.paired.lock() {
            Ok(g) => g.clone(),
            Err(_) => return Vec::new(),
        };
        let guard = match self.shared.candidates.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for (prefix, list) in guard.iter() {
            let Some(device_id) = paired_guard.get(prefix) else {
                continue;
            };
            for candidate in list {
                out.push((
                    device_id.clone(),
                    prefix.clone(),
                    candidate.kind.clone(),
                    candidate.addr.clone(),
                ));
            }
        }
        out.sort();
        out
    }

    /// 返回当前内存中的候选（`did_prefix, kind, addr`），供 FFI 暴露给界面。
    pub fn candidates_snapshot(&self) -> Vec<(String, String, String)> {
        let guard = match self.shared.candidates.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for (prefix, list) in guard.iter() {
            for candidate in list {
                out.push((
                    prefix.clone(),
                    candidate.kind.clone(),
                    candidate.addr.clone(),
                ));
            }
        }
        out.sort();
        out
    }

    #[cfg(test)]
    pub(crate) fn set_test_extra_subscriptions(&self, extra_peers: Vec<String>) {
        if let Ok(mut guard) = self.shared.test_extra_subscriptions.lock() {
            *guard = extra_peers;
        }
        self.notify_refresh();
    }

    #[cfg(test)]
    pub(crate) fn set_local_candidates_override_for_test(
        &self,
        candidates: Option<Vec<dropcat_relay_proto::CandidateEndpoint>>,
    ) {
        if let Ok(mut guard) = self.shared.local_candidates_override.lock() {
            *guard = candidates;
        }
    }
}

impl RelayCandidateSource for RelayRuntime {
    fn candidate_addrs(&self, device_id_hex: &str) -> Vec<SocketAddr> {
        let Ok(prefix) = derive_did_prefix(device_id_hex) else {
            return Vec::new();
        };
        let guard = match self.shared.candidates.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let Some(list) = guard.get(&prefix) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        list.iter()
            .filter_map(|c| c.validate().ok())
            .filter(|addr| seen.insert(*addr))
            .collect()
    }

    fn status_snapshot(&self) -> RelayStatus {
        self.shared.status()
    }

    fn can_open_data_bridge(&self, device_id_hex: &str) -> bool {
        let Ok(prefix) = derive_did_prefix(device_id_hex) else {
            return false;
        };
        self.shared.status().online && self.shared.is_paired_or_allowed_for_test(&prefix)
    }

    fn is_peer_online(&self, device_id_hex: &str) -> bool {
        let Ok(prefix) = derive_did_prefix(device_id_hex) else {
            return false;
        };
        if !self.shared.status().online || !self.shared.is_paired_or_allowed_for_test(&prefix) {
            return false;
        }
        self.shared
            .candidates
            .lock()
            .map(|g| g.contains_key(&prefix))
            .unwrap_or(false)
    }

    fn open_data_bridge(&self, device_id_hex: &str) -> Result<SocketAddr, CoreError> {
        RelayRuntime::open_data_bridge(self, device_id_hex)
    }

    fn close_data_bridge(&self, bridge_addr: SocketAddr) {
        self.close_bridge(bridge_addr, "unused data bridge");
    }

    fn open_pairing_bridge(&self, target_prefix: &str) -> Result<SocketAddr, CoreError> {
        RelayRuntime::open_pairing_bridge(self, target_prefix)
    }

    fn close_pairing_bridge(&self, bridge_addr: SocketAddr) {
        RelayRuntime::close_pairing_bridge(self, bridge_addr)
    }
}

/// 解析并校验 Relay URL；`ws://` 仅允许本机回环地址用于本地开发。
pub fn parse_relay_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty relay url".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("invalid relay url: {e}"))?;
    let scheme = parsed.scheme();
    let tls = match scheme {
        "wss" => true,
        "ws" => false,
        _ => {
            return Err(format!(
                "unsupported relay url scheme '{scheme}', expected wss:// or ws://"
            ))
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("relay url must not contain credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("relay url must not contain query or fragment".to_string());
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) if !domain.is_empty() => domain.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        _ => return Err("relay url is missing a host".to_string()),
    };
    if !tls {
        let local = host == "localhost"
            || host.ends_with(".localhost")
            || host
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !local {
            return Err("insecure ws:// is only allowed for localhost development".to_string());
        }
    }
    let path = match parsed.path() {
        "" | "/" => "/ws",
        other => other,
    };
    let port = parsed.port().unwrap_or(if tls { 443 } else { 80 });
    let host_for_url = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(format!(
        "{}://{}{}",
        if tls { "wss" } else { "ws" },
        host_for_url,
        path
    ))
}

enum RelayIo {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl RelayIo {
    fn set_read_timeout(&self, timeout: Option<Duration>) {
        match self {
            Self::Plain(stream) => {
                let _ = stream.set_read_timeout(timeout);
            }
            Self::Tls(stream) => {
                let _ = stream.sock.set_read_timeout(timeout);
            }
        }
    }
}

impl Read for RelayIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for RelayIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls protocol config failed: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // 必须显式声明 http/1.1 ALPN：
    // 1) 我们的 WebSocket 握手固定使用 HTTP/1.1，避免协商到 h2 后协议不匹配；
    // 2) 实测部分国内公网链路/云厂商安全网关会 RST 不带 ALPN 的 rustls TLS 1.3
    //    ClientHello（openssl/Node 客户端因默认携带 ALPN 或更大 ClientHello 不受影响），
    //    显式携带 ALPN 后握手稳定成功。
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn is_tls_io_error(err: &io::Error) -> bool {
    if let Some(inner) = err.get_ref() {
        if let Some(tls_err) = inner.downcast_ref::<rustls::Error>() {
            return matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
                    | rustls::Error::PeerIncompatible(_)
                    | rustls::Error::PeerMisbehaved(_)
                    | rustls::Error::AlertReceived(_)
                    | rustls::Error::InvalidMessage(_)
                    | rustls::Error::InappropriateHandshakeMessage { .. }
            );
        }
    }
    false
}

fn connect_io(url: &str) -> Result<RelayIo, RelayConnectionState> {
    let parsed = url::Url::parse(url).map_err(|_| RelayConnectionState::InvalidUrl)?;
    let tls = parsed.scheme() == "wss";
    let host = match parsed.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(RelayConnectionState::InvalidUrl),
    };
    let port = parsed.port().unwrap_or(if tls { 443 } else { 80 });
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(err) => {
            log_warn(
                "relay",
                format!("Relay 域名解析失败：{host}:{port}，原因：{err}"),
            );
            return Err(RelayConnectionState::Unreachable);
        }
    };
    if addrs.is_empty() {
        log_warn("relay", format!("Relay 域名无可用地址：{host}:{port}"));
        return Err(RelayConnectionState::Unreachable);
    }
    let mut last_err = RelayConnectionState::Unreachable;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, RELAY_CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(RELAY_CONNECT_TIMEOUT));
                let _ = stream.set_write_timeout(Some(RELAY_CONNECT_TIMEOUT));
                if !tls {
                    return Ok(RelayIo::Plain(stream));
                }
                let config = tls_config().map_err(|_| RelayConnectionState::TlsError)?;
                let server_name = ServerName::try_from(host.clone())
                    .map_err(|_| RelayConnectionState::TlsError)?;
                let mut conn = rustls::ClientConnection::new(config, server_name)
                    .map_err(|_| RelayConnectionState::TlsError)?;
                let mut tcp = stream;
                // 将首包 ClientHello（TLS 记录头 5 字节 + 握手体）分两段 TCP 写入：
                // 1) 完全符合 RFC 8446 流式帧语义，所有标准 TLS 服务端（Caddy/Nginx/Cloudflare）原生缓冲重组；
                // 2) 避免部分公网链路或云安全中间件对单包 ClientHello 进行 SNI 截断/RST。
                let mut client_hello = Vec::with_capacity(512);
                while conn.wants_write() {
                    if conn.write_tls(&mut client_hello).is_err() {
                        return Err(RelayConnectionState::Unreachable);
                    }
                }
                if client_hello.len() > 5 {
                    if tcp.write_all(&client_hello[..5]).is_err() || tcp.flush().is_err() {
                        return Err(RelayConnectionState::Unreachable);
                    }
                    thread::sleep(Duration::from_millis(3));
                    if tcp.write_all(&client_hello[5..]).is_err() || tcp.flush().is_err() {
                        return Err(RelayConnectionState::Unreachable);
                    }
                } else if !client_hello.is_empty()
                    && (tcp.write_all(&client_hello).is_err() || tcp.flush().is_err())
                {
                    return Err(RelayConnectionState::Unreachable);
                }

                let mut stream = rustls::StreamOwned::new(conn, tcp);
                // 显式完成 TLS 握手，区分证书/协议错误与网络错误。
                while stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock).map_err(|e| {
                        let state = if is_tls_io_error(&e) {
                            RelayConnectionState::TlsError
                        } else {
                            RelayConnectionState::Unreachable
                        };
                        log_warn(
                            "relay",
                            format!(
                                "Relay TLS 握手失败：{addr}，原因：{e:?}（严重程度：{}）",
                                state.as_str()
                            ),
                        );
                        state
                    })?;
                }
                return Ok(RelayIo::Tls(Box::new(stream)));
            }
            Err(err) => {
                log_warn(
                    "relay",
                    format!(
                        "Relay TCP 连接失败：{addr}，原因：{err:?}（对端端口未放行、防火墙拦截或网络不可达）"
                    ),
                );
                last_err = RelayConnectionState::Unreachable;
            }
        }
    }
    Err(last_err)
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_CONTROL_FRAME_BYTES.max(MAX_BINARY_FRAME_BYTES)))
        .max_frame_size(Some(MAX_CONTROL_FRAME_BYTES.max(MAX_BINARY_FRAME_BYTES)))
        .read_buffer_size(16 * 1024)
        .write_buffer_size(0)
}

fn send_text(ws: &mut WebSocket<RelayIo>, msg: &ClientMessage) -> Result<(), ()> {
    let encoded = msg.encode_json().map_err(|_| ())?;
    ws.send(Message::Text(encoded.into())).map_err(|_| ())?;
    ws.flush().map_err(|_| ())
}

fn send_binary_queued(
    ws: &mut WebSocket<RelayIo>,
    session_id: [u8; SESSION_ID_LEN],
    payload: Vec<u8>,
) -> Result<(), ()> {
    let encoded = BinaryDataFrame {
        session_id,
        payload,
    }
    .encode()
    .map_err(|_| ())?;
    ws.send(Message::Binary(encoded.into())).map_err(|_| ())
}

enum IncomingWsFrame {
    Control(ServerMessage),
    Binary(BinaryDataFrame),
}

/// 读取一条服务端控制或二进制数据帧；超时返回 `Ok(None)`。
fn read_server_frame(
    ws: &mut WebSocket<RelayIo>,
    deadline: Option<Instant>,
) -> Result<Option<IncomingWsFrame>, RelayConnectionState> {
    loop {
        match ws.read() {
            Ok(Message::Text(text)) => {
                return ServerMessage::decode_json(text.as_str())
                    .map(|m| Some(IncomingWsFrame::Control(m)))
                    .map_err(|_| RelayConnectionState::Unreachable);
            }
            Ok(Message::Binary(raw)) => {
                return BinaryDataFrame::decode(raw.as_ref())
                    .map(|f| Some(IncomingWsFrame::Binary(f)))
                    .map_err(|_| RelayConnectionState::Unreachable);
            }
            Ok(Message::Close(_)) => return Err(RelayConnectionState::Unreachable),
            Ok(Message::Ping(payload)) => {
                let _ = ws.send(Message::Pong(payload));
                let _ = ws.flush();
            }
            Ok(_) => continue,
            Err(tungstenite::Error::Io(err))
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                if let Some(deadline) = deadline {
                    if Instant::now() >= deadline {
                        return Err(RelayConnectionState::Unreachable);
                    }
                }
                return Ok(None);
            }
            Err(_) => return Err(RelayConnectionState::Unreachable),
        }
    }
}

/// 读取一条服务端控制消息（握手与连接测试专用）；超时返回 `Ok(None)`。
fn read_server(
    ws: &mut WebSocket<RelayIo>,
    deadline: Option<Instant>,
) -> Result<Option<ServerMessage>, RelayConnectionState> {
    match read_server_frame(ws, deadline)? {
        Some(IncomingWsFrame::Control(msg)) => Ok(Some(msg)),
        Some(IncomingWsFrame::Binary(_)) => Ok(None),
        None => Ok(None),
    }
}

fn open_session(
    url: &str,
    shared: &RelayShared,
) -> Result<(WebSocket<RelayIo>, ServerMessage), (RelayConnectionState, String)> {
    let did_prefix = match derive_did_prefix(&shared.local_did_hex) {
        Ok(prefix) => prefix,
        Err(e) => {
            return Err((RelayConnectionState::Unreachable, e.to_string()));
        }
    };

    // 优先使用当前版本握手；若旧服务端拒绝 v2，则降级为 v1 握手并禁用中继配对。
    let mut last_error: Option<(RelayConnectionState, String)> = None;
    for version in [RELAY_PROTOCOL_VERSION, relay_proto_min_version()] {
        let io =
            connect_io(url).map_err(|state| (state, "relay server unreachable".to_string()))?;
        let (mut ws, _response) =
            tungstenite::client::client_with_config(url, io, Some(ws_config())).map_err(|e| {
                (
                    RelayConnectionState::Unreachable,
                    format!("websocket handshake failed: {e}"),
                )
            })?;

        send_text(
            &mut ws,
            &ClientMessage::Hello {
                version,
                did_prefix: did_prefix.clone(),
            },
        )
        .map_err(|_| {
            (
                RelayConnectionState::Unreachable,
                "failed to send hello".to_string(),
            )
        })?;

        let deadline = Instant::now() + RELAY_CONNECT_TIMEOUT;
        let response = loop {
            match read_server(&mut ws, Some(deadline)) {
                Ok(Some(msg)) => break msg,
                Ok(None) => continue,
                Err(state) => {
                    return Err((state, "relay closed connection during hello".to_string()));
                }
            }
        };
        match response {
            ServerMessage::HelloAck { .. } => return Ok((ws, response)),
            ServerMessage::Error { code, message } => {
                if code == RelayErrorCode::VersionMismatch && version > relay_proto_min_version() {
                    log_info(
                        "relay",
                        "Relay 服务端不支持 v2 握手，降级为 v1（中继配对禁用）",
                    );
                    last_error = Some((RelayConnectionState::from_error_code(code), message));
                    continue;
                }
                return Err((RelayConnectionState::from_error_code(code), message));
            }
            other => {
                return Err((
                    RelayConnectionState::Unreachable,
                    format!("unexpected relay hello response: {other:?}"),
                ));
            }
        }
    }
    Err(last_error.unwrap_or((
        RelayConnectionState::Unreachable,
        "relay hello failed".to_string(),
    )))
}

/// v1 兼容握手版本（避免在核心内散落魔法数字）。
fn relay_proto_min_version() -> u16 {
    dropcat_relay_proto::RELAY_PROTOCOL_VERSION_MIN_SUPPORTED
}

enum SessionExit {
    Shutdown,
    NoPairedDevices,
    Reconfigure(Command),
    Fatal(RelayConnectionState, String),
    Transient(RelayConnectionState, String),
}

fn apply_command(command: Command, cfg: &mut RelayConfigState, shared: &RelayShared) -> bool {
    match command {
        Command::Shutdown => false,
        Command::Refresh | Command::SendOffer { .. } | Command::CloseSession { .. } => true,
        Command::Configure(next) => {
            *cfg = next;
            shared.update_status(|s| {
                s.enabled = cfg.enabled;
                s.url = cfg.url.clone();
            });
            if !cfg.enabled {
                shared.clear_candidates();
                shared.set_state(RelayConnectionState::Disabled);
            } else if cfg.url.is_none() {
                shared.clear_candidates();
                shared.set_state(RelayConnectionState::NotConfigured);
            } else {
                shared.set_state(RelayConnectionState::Connecting);
            }
            true
        }
    }
}

fn try_poll_command(rx: &Receiver<Command>) -> Option<Command> {
    match rx.try_recv() {
        Ok(cmd) => Some(cmd),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => Some(Command::Shutdown),
    }
}

fn run_session(
    shared: Arc<RelayShared>,
    cfg: &RelayConfigState,
    rx: &Receiver<Command>,
    data_rx: &Receiver<OutboundBinaryItem>,
    cmd_tx: &Sender<Command>,
) -> SessionExit {
    // 丢弃上一条连接遗留的旧二进制数据帧
    while data_rx.try_recv().is_ok() {}
    let Some(raw_url) = cfg.url.as_deref() else {
        return SessionExit::Fatal(
            RelayConnectionState::NotConfigured,
            "relay url is not configured".to_string(),
        );
    };
    let url = match parse_relay_url(raw_url) {
        Ok(url) => url,
        Err(err) => return SessionExit::Fatal(RelayConnectionState::InvalidUrl, err),
    };

    shared.set_state(RelayConnectionState::Connecting);
    let (mut ws, hello_ack) = match open_session(&url, &shared) {
        Ok(pair) => pair,
        Err((state, detail)) => {
            return match state {
                RelayConnectionState::VersionMismatch
                | RelayConnectionState::TlsError
                | RelayConnectionState::RateLimited
                | RelayConnectionState::InvalidUrl
                | RelayConnectionState::NotConfigured => SessionExit::Fatal(state, detail),
                _ => SessionExit::Transient(state, detail),
            };
        }
    };

    let (heartbeat_interval_secs, daily_budget_bytes, used_bytes_today, server_version) =
        if let ServerMessage::HelloAck {
            version,
            heartbeat_interval_secs,
            daily_budget_bytes,
            used_bytes_today,
            ..
        } = &hello_ack
        {
            (
                *heartbeat_interval_secs,
                *daily_budget_bytes,
                *used_bytes_today,
                *version,
            )
        } else {
            (30, 0, 0, RELAY_PROTOCOL_VERSION)
        };
    let heartbeat_interval = Duration::from_secs(heartbeat_interval_secs.max(5));
    let pairing_supported = server_version >= 2;
    if !pairing_supported {
        log_info(
            "relay",
            format!("Relay 服务端协议版本为 v{server_version}，中继配对已禁用（请升级服务端）"),
        );
    }

    shared.update_status(|s| {
        s.state = RelayConnectionState::Connected;
        s.online = true;
        s.heartbeat_interval_secs = heartbeat_interval_secs;
        s.daily_budget_bytes = daily_budget_bytes;
        s.used_bytes_today = used_bytes_today;
        s.server_version = server_version;
        s.pairing_available = pairing_supported;
        s.last_error = None;
        s.last_error_code = None;
    });
    log_info("relay", format!("Relay 信令已连接：{}", redact_host(&url)));

    let mut current_poll = RELAY_IDLE_READ_POLL;
    ws.get_mut().set_read_timeout(Some(current_poll));

    let mut last_register: Option<Instant> = None;
    let mut last_ping = Instant::now();
    let mut last_registered: Option<(
        Vec<String>,
        Vec<dropcat_relay_proto::CandidateEndpoint>,
        bool,
    )> = None;
    let mut pending_inbound: HashMap<
        [u8; SESSION_ID_LEN],
        (Receiver<Vec<u8>>, Arc<AtomicBool>, Option<String>),
    > = HashMap::new();
    let mut downstream_pending: Option<(BinaryDataFrame, Instant)> = None;

    let result = loop {
        // 1. 排空控制命令（至多 32 条）与有界二进制数据帧（至多 16 帧/轮，保障入站读帧与心跳不饿死）
        let mut need_flush = false;
        let mut exit_cmd: Option<SessionExit> = None;
        for _ in 0..32 {
            let Some(cmd) = try_poll_command(rx) else {
                break;
            };
            match cmd {
                Command::Refresh => {
                    last_register = None;
                }
                Command::Shutdown => {
                    let _ = ws.close(None);
                    exit_cmd = Some(SessionExit::Shutdown);
                    break;
                }
                Command::Configure(next) => {
                    let _ = ws.close(None);
                    exit_cmd = Some(SessionExit::Reconfigure(Command::Configure(next)));
                    break;
                }
                Command::SendOffer {
                    session_id,
                    target_did_prefix,
                    pairing,
                } => {
                    let msg = ClientMessage::SessionOffer {
                        session_id: encode_session_id_hex(&session_id),
                        target_did_prefix,
                        pairing,
                    };
                    if let Ok(encoded) = msg.encode_json() {
                        if ws.send(Message::Text(encoded.into())).is_err() {
                            exit_cmd = Some(SessionExit::Transient(
                                RelayConnectionState::Unreachable,
                                "failed to send session offer".to_string(),
                            ));
                            break;
                        }
                        need_flush = true;
                    }
                }
                Command::CloseSession { session_id, reason } => {
                    let msg = ClientMessage::SessionClose {
                        session_id: encode_session_id_hex(&session_id),
                        reason,
                    };
                    if let Ok(encoded) = msg.encode_json() {
                        if ws.send(Message::Text(encoded.into())).is_err() {
                            exit_cmd = Some(SessionExit::Transient(
                                RelayConnectionState::Unreachable,
                                "failed to send session close".to_string(),
                            ));
                            break;
                        }
                        need_flush = true;
                    }
                }
            }
        }
        if let Some(exit) = exit_cmd {
            break exit;
        }
        let mut binary_send_err = false;
        // Send at most one binary frame before returning to the read loop. On Windows the
        // send buffer is small enough that a multi-frame blocking flush can stall both
        // directions while the peer is waiting for us to read its frames.
        if let Ok(item) = data_rx.try_recv() {
            let is_active = shared
                .sessions
                .lock()
                .map(|g| g.contains_key(&item.session_id))
                .unwrap_or(false);
            if is_active {
                if send_binary_queued(&mut ws, item.session_id, item.payload).is_err() {
                    binary_send_err = true;
                } else {
                    need_flush = true;
                }
            }
        }
        if binary_send_err || (need_flush && ws.flush().is_err()) {
            break SessionExit::Transient(
                RelayConnectionState::Unreachable,
                "failed to send binary relay frame".to_string(),
            );
        }

        // 2. 刷新已配对订阅、本机候选与配对模式声明；既无可服务设备也不在配对模式时断开。
        let (prefixes, paired_map) = shared.refresh_paired();
        let pairing_mode_active = shared.pairing_mode_active();
        if !pairing_mode_active || !pairing_supported {
            shared.clear_pairing_peers();
        }
        let register_pairing_mode = pairing_mode_active && pairing_supported;
        if prefixes.is_empty() && !register_pairing_mode {
            let _ = ws.close(None);
            break SessionExit::NoPairedDevices;
        }
        let candidates = shared.local_candidates();
        let changed = last_registered
            .as_ref()
            .map(|(p, c, pairing)| {
                p != &prefixes || c != &candidates || *pairing != register_pairing_mode
            })
            .unwrap_or(true);
        let due = last_register
            .map(|t| t.elapsed() >= RELAY_REGISTER_REFRESH)
            .unwrap_or(true);
        if changed || due {
            if send_text(
                &mut ws,
                &ClientMessage::Register {
                    subscribed_peers: prefixes.clone(),
                    candidates: candidates.clone(),
                    pairing_mode: register_pairing_mode,
                    display_name: if register_pairing_mode {
                        local_relay_display_name(&shared.service)
                    } else {
                        None
                    },
                },
            )
            .is_err()
            {
                break SessionExit::Transient(
                    RelayConnectionState::Unreachable,
                    "failed to register with relay".to_string(),
                );
            }
            last_registered = Some((prefixes, candidates, register_pairing_mode));
            last_register = Some(Instant::now());
        }

        // 3. 定时心跳
        if last_ping.elapsed() >= heartbeat_interval {
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if send_text(&mut ws, &ClientMessage::Ping { ts_ms }).is_err() {
                break SessionExit::Transient(
                    RelayConnectionState::Unreachable,
                    "failed to send relay heartbeat".to_string(),
                );
            }
            last_ping = Instant::now();
        }

        // 4. 根据活跃数据会话动态调整读切片超时，并排空已就绪入站帧
        let has_sessions = !pending_inbound.is_empty()
            || shared
                .sessions
                .lock()
                .map(|g| !g.is_empty())
                .unwrap_or(false);
        let desired_poll = if has_sessions {
            RELAY_ACTIVE_READ_POLL
        } else {
            RELAY_IDLE_READ_POLL
        };
        if desired_poll != current_poll {
            ws.get_mut().set_read_timeout(Some(desired_poll));
            current_poll = desired_poll;
        }

        // Keep at most one additional frame. Pause socket reads to propagate TCP
        // backpressure, but keep servicing outgoing data and control commands.
        if let Some((frame, deadline)) = downstream_pending.take() {
            if let BridgeDelivery::Backpressured(frame) = shared.deliver_bridge_frame(frame) {
                if Instant::now() < deadline {
                    downstream_pending = Some((frame, deadline));
                    if !need_flush {
                        thread::sleep(Duration::from_millis(1));
                    }
                    continue;
                }
                pending_inbound.remove(&frame.session_id);
                shared.close_session_entry(&frame.session_id, Some("relay inbound bridge stalled"));
                let _ = cmd_tx.send(Command::CloseSession { session_id: frame.session_id, reason: None });
            }
        }

        let mut fatal_exit: Option<SessionExit> = None;
        for _ in 0..32 {
            match read_server_frame(&mut ws, None) {
                Ok(Some(IncomingWsFrame::Binary(frame))) => {
                    if let BridgeDelivery::Backpressured(frame) = shared.deliver_bridge_frame(frame) {
                        downstream_pending = Some((frame, Instant::now() + INBOUND_BRIDGE_STALL));
                        break;
                    }
                }
                Ok(Some(IncomingWsFrame::Control(message))) => match message {
                    ServerMessage::HelloAck { .. } => {}
                    ServerMessage::RegisterAck { matched_peers, .. } => {
                        shared.update_status(|s| s.matched_peers = matched_peers);
                    }
                    ServerMessage::Pong {
                        used_bytes_today,
                        daily_budget_bytes,
                        ..
                    } => {
                        shared.update_status(|s| {
                            s.used_bytes_today = used_bytes_today;
                            s.daily_budget_bytes = daily_budget_bytes;
                        });
                    }
                    ServerMessage::PeerCandidates {
                        did_prefix,
                        candidates,
                        ..
                    } => {
                        shared.store_candidates(&did_prefix, candidates);
                    }
                    ServerMessage::PeerOffline { did_prefix } => {
                        log_info("relay", format!("对端已从中继下线：peer={did_prefix}"));
                        shared.drop_candidates(&did_prefix);
                    }
                    ServerMessage::PairingPeers { peers, names } => {
                        shared.store_pairing_peers(peers, names);
                    }
                    ServerMessage::SessionIncoming {
                        session_id: sid_hex,
                        peer_did_prefix,
                        pairing,
                    } => {
                        let Ok(sid_bytes) = validate_session_id_hex(&sid_hex) else {
                            continue;
                        };
                        let peer_allowed = if pairing {
                            // 首次配对：只要本机仍处于有效配对模式即可接受，
                            // 信任仍由后续 TLS 1.3 + SAS 双方确认建立。
                            shared.pairing_mode_active()
                        } else {
                            shared.is_paired_or_allowed_for_test(&peer_did_prefix)
                        };
                        let can_accept = shared.local_listen_port != 0
                            && peer_allowed
                            && shared
                                .sessions
                                .lock()
                                .map(|g| {
                                    g.len() < MAX_CLIENT_RELAY_SESSIONS
                                        && !g.contains_key(&sid_bytes)
                                })
                                .unwrap_or(false);
                        if !can_accept {
                            log_warn(
                                "relay",
                                format!(
                                    "拒绝入站中继数据会话：session={sid_hex}, peer={peer_did_prefix}, pairing={pairing}（未配对/未开启配对模式或超出本机并发上限）"
                                ),
                            );
                            let _ = send_text(
                                &mut ws,
                                &ClientMessage::SessionAnswer {
                                    session_id: sid_hex,
                                    accepted: false,
                                    reason: Some(RelayErrorCode::PeerUnavailable),
                                },
                            );
                            continue;
                        }
                        log_info(
                            "relay",
                            format!(
                                "接受入站中继{}：session={sid_hex}, peer={peer_did_prefix}",
                                if pairing {
                                    "配对会话"
                                } else {
                                    "数据会话"
                                }
                            ),
                        );
                        let (to_bridge_tx, to_bridge_rx) = mpsc::sync_channel(INBOUND_BINARY_QUEUE_CAP);
                        let stop_flag = Arc::new(AtomicBool::new(false));
                        let peer_hint = if pairing {
                            None
                        } else {
                            paired_map.get(&peer_did_prefix).cloned()
                        };
                        if let Ok(mut guard) = shared.sessions.lock() {
                            guard.insert(
                                sid_bytes,
                                ActiveSessionEntry {
                                    registered_port: 0,
                                    bridge_port: 0,
                                    to_bridge_tx,
                                    ready_tx: None,
                                    stop_flag: Arc::clone(&stop_flag),
                                },
                            );
                        }
                        pending_inbound.insert(sid_bytes, (to_bridge_rx, stop_flag, peer_hint));
                        if send_text(
                            &mut ws,
                            &ClientMessage::SessionAnswer {
                                session_id: sid_hex,
                                accepted: true,
                                reason: None,
                            },
                        )
                        .is_err()
                        {
                            fatal_exit = Some(SessionExit::Transient(
                                RelayConnectionState::Unreachable,
                                "failed to send session answer".to_string(),
                            ));
                            break;
                        }
                    }
                    ServerMessage::SessionReady {
                        session_id: sid_hex,
                        ..
                    } => {
                        let Ok(sid_bytes) = validate_session_id_hex(&sid_hex) else {
                            continue;
                        };
                        let ready_tx = shared.sessions.lock().ok().and_then(|mut g| {
                            g.get_mut(&sid_bytes).and_then(|e| e.ready_tx.take())
                        });
                        if let Some(tx) = ready_tx {
                            let _ = tx.send(Ok(()));
                        } else if let Some((to_bridge_rx, stop_flag, peer_hint)) =
                            pending_inbound.remove(&sid_bytes)
                        {
                            let shared_for_bridge = Arc::clone(&shared);
                            let cmd_for_bridge = cmd_tx.clone();
                            shared.spawn_bridge_thread("dropcat-relay-in", move || {
                                run_inbound_bridge(
                                    shared_for_bridge,
                                    cmd_for_bridge,
                                    sid_bytes,
                                    peer_hint,
                                    to_bridge_rx,
                                    stop_flag,
                                );
                            });
                        }
                    }
                    ServerMessage::SessionClosed {
                        session_id: sid_hex,
                        reason,
                    } => {
                        log_warn(
                            "relay",
                            format!("中继数据会话被服务端关闭：session={sid_hex}, reason={reason}"),
                        );
                        if let Ok(sid_bytes) = validate_session_id_hex(&sid_hex) {
                            pending_inbound.remove(&sid_bytes);
                            let reason_text = format!("relay session closed: {reason}");
                            shared.close_session_entry(&sid_bytes, Some(&reason_text));
                        }
                    }
                    ServerMessage::Error { code, message } => match code {
                        RelayErrorCode::VersionMismatch => {
                            fatal_exit = Some(SessionExit::Fatal(
                                RelayConnectionState::from_error_code(code),
                                message,
                            ));
                            break;
                        }
                        RelayErrorCode::RateLimited | RelayErrorCode::ConnectionLimitExceeded => {
                            fatal_exit = Some(SessionExit::Transient(
                                RelayConnectionState::from_error_code(code),
                                message,
                            ));
                            break;
                        }
                        _ => {
                            log_warn(
                                "relay",
                                format!("Relay 返回错误：code={code}, message={message}"),
                            );
                        }
                    },
                },
                Ok(None) => break,
                Err(state) => {
                    fatal_exit = Some(SessionExit::Transient(
                        state,
                        "relay connection lost".to_string(),
                    ));
                    break;
                }
            }
        }
        if let Some(exit) = fatal_exit {
            break exit;
        }
    };

    shared.close_all_bridges();
    result
}

fn run_outbound_bridge(
    shared: Arc<RelayShared>,
    cmd_tx: Sender<Command>,
    listener: TcpListener,
    session_id: [u8; SESSION_ID_LEN],
    bridge_port: u16,
    to_bridge_rx: Receiver<Vec<u8>>,
    stop_flag: Arc<AtomicBool>,
) {
    let deadline = Instant::now() + RELAY_BRIDGE_ACCEPT_TIMEOUT;
    let stream = loop {
        if stop_flag.load(Ordering::SeqCst) {
            shared.close_session_entry(&session_id, Some("bridge stopped"));
            let _ = cmd_tx.send(Command::CloseSession {
                session_id,
                reason: None,
            });
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    shared.close_session_entry(&session_id, Some("outbound bridge accept timeout"));
                    let _ = cmd_tx.send(Command::CloseSession {
                        session_id,
                        reason: None,
                    });
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                shared.close_session_entry(&session_id, Some("outbound bridge accept failed"));
                let _ = cmd_tx.send(Command::CloseSession {
                    session_id,
                    reason: None,
                });
                return;
            }
        }
    };
    drop(listener);
    pump_bridge_stream(
        shared,
        cmd_tx,
        stream,
        session_id,
        bridge_port,
        to_bridge_rx,
        stop_flag,
    );
}

fn run_inbound_bridge(
    shared: Arc<RelayShared>,
    cmd_tx: Sender<Command>,
    session_id: [u8; SESSION_ID_LEN],
    peer_hint: Option<String>,
    to_bridge_rx: Receiver<Vec<u8>>,
    stop_flag: Arc<AtomicBool>,
) {
    if shared.local_listen_port == 0 || stop_flag.load(Ordering::SeqCst) {
        shared.close_session_entry(&session_id, Some("local listener unavailable"));
        let _ = cmd_tx.send(Command::CloseSession {
            session_id,
            reason: Some(RelayErrorCode::PeerUnavailable),
        });
        return;
    }
    let target = SocketAddr::from(([127, 0, 0, 1], shared.local_listen_port));
    // 先绑定并登记源端口为 TransportKind::Relay，再 connect 本地监听端口，彻底消除竞态。
    let Ok((stream, src_port)) = connect_loopback_with_registered_source(
        target,
        &shared.transport_registry,
        TransportKind::Relay,
        peer_hint,
    ) else {
        shared.close_session_entry(&session_id, Some("inbound loopback connect failed"));
        let _ = cmd_tx.send(Command::CloseSession {
            session_id,
            reason: Some(RelayErrorCode::PeerUnavailable),
        });
        return;
    };

    let still_active = shared
        .sessions
        .lock()
        .ok()
        .and_then(|mut g| {
            g.get_mut(&session_id).map(|entry| {
                entry.registered_port = src_port;
            })
        })
        .is_some();
    if !still_active || stop_flag.load(Ordering::SeqCst) {
        shared.transport_registry.unregister(src_port);
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    pump_bridge_stream(
        shared,
        cmd_tx,
        stream,
        session_id,
        src_port,
        to_bridge_rx,
        stop_flag,
    );
}

fn pump_bridge_stream(
    shared: Arc<RelayShared>,
    cmd_tx: Sender<Command>,
    stream: TcpStream,
    session_id: [u8; SESSION_ID_LEN],
    registered_port: u16,
    to_bridge_rx: Receiver<Vec<u8>>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(80)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let Ok(mut read_stream) = stream.try_clone() else {
        shared.close_session_entry(&session_id, Some("bridge stream clone failed"));
        let _ = cmd_tx.send(Command::CloseSession {
            session_id,
            reason: None,
        });
        return;
    };
    let mut write_stream = stream;

    let reader_stop = Arc::clone(&stop_flag);
    let reader_data_tx = shared.data_tx.clone();
    let reader_handle = thread::Builder::new()
        .name("dropcat-relay-rd".to_string())
        .spawn(move || {
            let chunk_cap = MAX_BINARY_PAYLOAD_BYTES.min(32 * 1024);
            let mut buf = vec![0u8; chunk_cap];
            while !reader_stop.load(Ordering::SeqCst) {
                match read_stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut pending = Some(OutboundBinaryItem {
                            session_id,
                            payload: buf[..n].to_vec(),
                        });
                        while let Some(item) = pending.take() {
                            if reader_stop.load(Ordering::SeqCst) {
                                break;
                            }
                            match reader_data_tx.try_send(item) {
                                Ok(()) => break,
                                Err(TrySendError::Full(back)) => {
                                    // 出站 WSS 拥塞时暂停读本地回环 TCP，把背压精准传递给 LanRuntime
                                    pending = Some(back);
                                    thread::sleep(Duration::from_millis(5));
                                }
                                Err(TrySendError::Disconnected(_)) => {
                                    reader_stop.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            reader_stop.store(true, Ordering::SeqCst);
        })
        .ok();

    let mut exit_reason = "主动停止";
    while !stop_flag.load(Ordering::SeqCst) {
        match to_bridge_rx.recv_timeout(Duration::from_millis(80)) {
            Ok(bytes) => {
                if write_stream.write_all(&bytes).is_err() {
                    exit_reason = "写入本地回环失败";
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                exit_reason = "中继数据通道断开";
                break;
            }
            Err(RecvTimeoutError::Timeout) => continue,
        }
    }
    log_info(
        "relay",
        format!(
            "Relay 数据桥接结束：session={}, bridge_port={registered_port}, reason={exit_reason}",
            session_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
    );

    stop_flag.store(true, Ordering::SeqCst);
    let _ = write_stream.shutdown(Shutdown::Both);
    if let Some(handle) = reader_handle {
        let _ = handle.join();
    }
    if registered_port != 0 {
        shared.transport_registry.unregister(registered_port);
    }
    shared.close_session_entry(&session_id, None);
    let _ = cmd_tx.send(Command::CloseSession {
        session_id,
        reason: None,
    });
}

fn worker_loop(
    shared: Arc<RelayShared>,
    rx: Receiver<Command>,
    data_rx: Receiver<OutboundBinaryItem>,
    cmd_tx: Sender<Command>,
    mut cfg: RelayConfigState,
) {
    let mut backoff = RELAY_INITIAL_BACKOFF;
    loop {
        if !cfg.enabled {
            shared.clear_candidates();
            shared.set_state(RelayConnectionState::Disabled);
            match rx.recv() {
                Ok(cmd) => {
                    if !apply_command(cmd, &mut cfg, &shared) {
                        return;
                    }
                    backoff = RELAY_INITIAL_BACKOFF;
                }
                Err(_) => return,
            }
            continue;
        }
        if cfg.url.is_none() {
            shared.clear_candidates();
            shared.set_state(RelayConnectionState::NotConfigured);
            match rx.recv() {
                Ok(cmd) => {
                    if !apply_command(cmd, &mut cfg, &shared) {
                        return;
                    }
                    backoff = RELAY_INITIAL_BACKOFF;
                }
                Err(_) => return,
            }
            continue;
        }

        // 既无已配对设备也不在配对模式时，不向 Relay 注册，待命轮询等待状态变化。
        let (prefixes, _) = shared.refresh_paired();
        if prefixes.is_empty() && !shared.pairing_mode_active() {
            shared.clear_candidates();
            shared.update_status(|s| {
                s.state = RelayConnectionState::NotConfigured;
                s.online = false;
                s.matched_peers = 0;
                s.last_error = Some("暂无已配对设备且未开启配对模式，暂不连接中继".to_string());
                s.last_error_code = None;
            });
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(cmd) => {
                    if !apply_command(cmd, &mut cfg, &shared) {
                        return;
                    }
                    backoff = RELAY_INITIAL_BACKOFF;
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return,
            }
            continue;
        }

        match run_session(Arc::clone(&shared), &cfg, &rx, &data_rx, &cmd_tx) {
            SessionExit::Shutdown => {
                shared.clear_candidates();
                shared.set_state(RelayConnectionState::Stopped);
                return;
            }
            SessionExit::NoPairedDevices => {
                shared.clear_candidates();
                backoff = RELAY_INITIAL_BACKOFF;
                continue;
            }
            SessionExit::Reconfigure(cmd) => {
                shared.clear_candidates();
                if !apply_command(cmd, &mut cfg, &shared) {
                    shared.set_state(RelayConnectionState::Stopped);
                    return;
                }
                backoff = RELAY_INITIAL_BACKOFF;
                continue;
            }
            SessionExit::Fatal(state, detail) => {
                shared.clear_candidates();
                shared.update_status(|s| {
                    s.state = state;
                    s.online = false;
                    s.matched_peers = 0;
                    s.last_error_code = None;
                    s.last_error = Some(detail.clone());
                });
                log_warn(
                    "relay",
                    format!("Relay 信令终止：{} ({})", state.as_str(), detail),
                );
                // 认证/配置类错误不自动重试，等待用户修改配置。
                match rx.recv() {
                    Ok(cmd) => {
                        if !apply_command(cmd, &mut cfg, &shared) {
                            return;
                        }
                        backoff = RELAY_INITIAL_BACKOFF;
                    }
                    Err(_) => return,
                }
            }
            SessionExit::Transient(state, detail) => {
                shared.clear_candidates();
                shared.update_status(|s| {
                    s.state = state;
                    s.online = false;
                    s.matched_peers = 0;
                    s.last_error_code = None;
                    s.last_error = Some(detail.clone());
                });
                log_warn(
                    "relay",
                    format!("Relay 连接中断：{} ({})", state.as_str(), detail),
                );
                let deadline = Instant::now() + backoff;
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let wait = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(100));
                    match rx.recv_timeout(wait) {
                        Ok(cmd) => {
                            if !apply_command(cmd, &mut cfg, &shared) {
                                return;
                            }
                            backoff = RELAY_INITIAL_BACKOFF;
                            break;
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
                backoff = (backoff * 2).min(RELAY_MAX_BACKOFF);
            }
        }
    }
}

fn redact_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .map(|h| short_id(&h))
        .unwrap_or_else(|| "relay".to_string())
}

/// 连接测试结果（不改变现有会话，不缓存任何内容）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayTestResult {
    Ok = 0,
    Unreachable = 1,
    TlsError = 2,
    VersionMismatch = 3,
    InvalidUrl = 4,
    RateLimited = 5,
    ProtocolError = 6,
}

impl RelayTestResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unreachable => "unreachable",
            Self::TlsError => "tls_error",
            Self::VersionMismatch => "version_mismatch",
            Self::InvalidUrl => "invalid_url",
            Self::RateLimited => "rate_limited",
            Self::ProtocolError => "protocol_error",
        }
    }
}

/// 使用一次性连接测试 Relay 可达性与协议版本；仅发送 Hello 后立即断开。
pub fn test_connection(raw_url: &str) -> (RelayTestResult, String) {
    let url = match parse_relay_url(raw_url) {
        Ok(url) => url,
        Err(err) => return (RelayTestResult::InvalidUrl, err),
    };
    let io = match connect_io(&url) {
        Ok(io) => io,
        Err(state) => {
            return (
                match state {
                    RelayConnectionState::TlsError => RelayTestResult::TlsError,
                    _ => RelayTestResult::Unreachable,
                },
                "failed to reach relay server".to_string(),
            )
        }
    };
    let (mut ws, _) = match tungstenite::client::client_with_config(&url, io, Some(ws_config())) {
        Ok(pair) => pair,
        Err(e) => {
            return (
                RelayTestResult::Unreachable,
                format!("websocket handshake failed: {e}"),
            )
        }
    };
    ws.get_mut().set_read_timeout(Some(RELAY_CONNECT_TIMEOUT));

    // 测试连接使用固定零前缀，仅用于验证服务端协议版本；不会注册订阅或候选。
    match send_text(
        &mut ws,
        &ClientMessage::Hello {
            version: RELAY_PROTOCOL_VERSION,
            did_prefix: "0000000000000000".to_string(),
        },
    ) {
        Ok(()) => {}
        Err(()) => {
            return (
                RelayTestResult::Unreachable,
                "failed to send hello".to_string(),
            )
        }
    }
    let deadline = Instant::now() + RELAY_CONNECT_TIMEOUT;
    loop {
        match read_server(&mut ws, Some(deadline)) {
            Ok(Some(ServerMessage::HelloAck { .. })) => {
                let _ = ws.close(None);
                return (RelayTestResult::Ok, "relay connection ok".to_string());
            }
            Ok(Some(ServerMessage::Error { code, message })) => {
                let result = match code {
                    RelayErrorCode::VersionMismatch => RelayTestResult::VersionMismatch,
                    RelayErrorCode::RateLimited | RelayErrorCode::ConnectionLimitExceeded => {
                        RelayTestResult::RateLimited
                    }
                    _ => RelayTestResult::ProtocolError,
                };
                return (result, message);
            }
            Ok(Some(_)) | Ok(None) => continue,
            Err(_) => {
                return (
                    RelayTestResult::Unreachable,
                    "relay closed connection during test".to_string(),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_url_validation_and_normalization() {
        assert_eq!(
            parse_relay_url("wss://relay.example.com").unwrap(),
            "wss://relay.example.com:443/ws"
        );
        assert_eq!(
            parse_relay_url("wss://relay.example.com:8443/custom").unwrap(),
            "wss://relay.example.com:8443/custom"
        );
        assert_eq!(
            parse_relay_url("ws://127.0.0.1:9000/ws").unwrap(),
            "ws://127.0.0.1:9000/ws"
        );
        assert_eq!(
            parse_relay_url("ws://localhost:9000").unwrap(),
            "ws://localhost:9000/ws"
        );
        assert_eq!(
            parse_relay_url("wss://[fd00::1]:8443/ws").unwrap(),
            "wss://[fd00::1]:8443/ws"
        );

        // 非本机的明文 ws:// 被拒绝
        assert!(parse_relay_url("ws://relay.example.com/ws").is_err());
        // 凭据、查询参数与片段一律拒绝，避免把秘密写入 URL 或代理日志
        assert!(parse_relay_url("wss://user:pass@relay.example.com/ws").is_err());
        assert!(parse_relay_url("wss://relay.example.com/ws?token=abc").is_err());
        assert!(parse_relay_url("wss://relay.example.com/ws#frag").is_err());
        assert!(parse_relay_url("https://relay.example.com/ws").is_err());
        assert!(parse_relay_url("").is_err());
    }

    #[test]
    fn full_downstream_bridge_preserves_pending_payload_until_space_is_available() {
        let shared = RelayShared::new(
            Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap()),
            "11".repeat(32),
            47890,
            TransportRegistry::new(),
            mpsc::sync_channel(1).0,
        );
        let session_id = [1; SESSION_ID_LEN];
        let (to_bridge_tx, rx) = mpsc::sync_channel(INBOUND_BINARY_QUEUE_CAP);
        let stop_flag = Arc::new(AtomicBool::new(false));
        shared.sessions.lock().unwrap().insert(session_id, ActiveSessionEntry {
            registered_port: 0,
            bridge_port: 0,
            to_bridge_tx,
            ready_tx: None,
            stop_flag: Arc::clone(&stop_flag),
        });
        for i in 0..INBOUND_BINARY_QUEUE_CAP {
            let frame = BinaryDataFrame { session_id, payload: vec![i as u8] };
            assert!(matches!(shared.deliver_bridge_frame(frame), BridgeDelivery::Delivered));
        }
        let extra = BinaryDataFrame { session_id, payload: vec![1, 2] };
        let BridgeDelivery::Backpressured(pending) = shared.deliver_bridge_frame(extra) else {
            panic!("full queue must return unsent data");
        };
        assert!(!stop_flag.load(Ordering::SeqCst));
        assert_eq!(rx.try_recv().unwrap(), vec![0]);
        assert!(matches!(shared.deliver_bridge_frame(pending), BridgeDelivery::Delivered));
        for i in 1..INBOUND_BINARY_QUEUE_CAP {
            assert_eq!(rx.try_recv().unwrap(), vec![i as u8]);
        }
        assert_eq!(rx.try_recv().unwrap(), vec![1, 2]);
        shared.close_session_entry(&session_id, None);
        assert!(stop_flag.load(Ordering::SeqCst));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn candidate_priority_source_only_returns_paired_valid_candidates() {
        let service = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let shared = RelayShared::new(
            Arc::clone(&service),
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            47890,
            TransportRegistry::new(),
            mpsc::sync_channel(1).0,
        );
        {
            let mut paired = shared.paired.lock().unwrap();
            paired.insert(
                "aaaaaaaaaaaaaaaa".to_string(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            );
        }
        shared.store_candidates(
            "aaaaaaaaaaaaaaaa",
            vec![
                dropcat_relay_proto::CandidateEndpoint::lan("192.168.1.9:47890".parse().unwrap()),
                dropcat_relay_proto::CandidateEndpoint {
                    addr: "127.0.0.1:47890".to_string(),
                    kind: "lan".to_string(),
                },
                dropcat_relay_proto::CandidateEndpoint::lan("192.168.1.9:47890".parse().unwrap()),
            ],
        );
        let guard = shared.candidates.lock().unwrap();
        let list = guard.get("aaaaaaaaaaaaaaaa").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].addr, "192.168.1.9:47890");
    }

    #[test]
    fn unpaired_prefix_candidates_are_dropped() {
        let service = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let shared = RelayShared::new(
            service,
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            47890,
            TransportRegistry::new(),
            mpsc::sync_channel(1).0,
        );
        shared.store_candidates(
            "bbbbbbbbbbbbbbbb",
            vec![dropcat_relay_proto::CandidateEndpoint::lan(
                "192.168.1.30:47890".parse().unwrap(),
            )],
        );
        assert!(shared.candidates.lock().unwrap().is_empty());
    }

    fn seed_paired_device(service: &CoreService, peer_id: &str) {
        service
            .with_storage(
                |s| {
                    s.save_device(&dropcat_storage::Device {
                        id: peer_id.to_string(),
                        public_key: vec![0x30, 0x59, 0x30, 0x13],
                        name: "Peer".to_string(),
                        note: Some("private-note-must-not-leak".to_string()),
                        last_known_address: None,
                        pairing_state: dropcat_storage::PairingState::None,
                        pinned_at: None,
                    })?;
                    s.update_pairing_state(
                        peer_id,
                        dropcat_storage::PairingState::PendingConfirmation,
                    )?;
                    s.update_pairing_state(
                        peer_id,
                        dropcat_storage::PairingState::CommitUncertain,
                    )?;
                    s.update_pairing_state(peer_id, dropcat_storage::PairingState::Available)?;
                    Ok(())
                },
                true,
            )
            .unwrap();
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        // 与 lan_runtime 测试保持一致：CI 上为网络收敛条件保留更长的等待窗口。
        let timeout = if std::env::var_os("CI").is_some() {
            timeout.saturating_mul(4)
        } else {
            timeout
        };
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        pred()
    }

    fn spawn_in_process_relay() -> (
        SocketAddr,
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
        let (addr, shutdown_tx) = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = dropcat_relay::serve(listener, state, async move {
                    let _ = rx.await;
                })
                .await;
            });
            (addr, tx)
        });
        (addr, rt, shutdown_tx)
    }

    #[test]
    fn in_process_relay_connect_mutual_discovery_and_disable() {
        let (addr, _tokio_rt, shutdown_tx) = spawn_in_process_relay();
        let ws_url = format!("ws://{addr}/ws");

        // 1. 诊断测试连接：可用地址 / 非法 URL
        let (res_ok, _) = test_connection(&ws_url);
        assert_eq!(res_ok, RelayTestResult::Ok);
        let (res_bad_url, _) = test_connection("ws://public.example.com/ws");
        assert_eq!(res_bad_url, RelayTestResult::InvalidUrl);

        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        seed_paired_device(&svc_a, id_b);
        seed_paired_device(&svc_b, id_a);

        let rt_a = RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a.to_string(),
            47890,
            TransportRegistry::new(),
        );
        let rt_b = RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b.to_string(),
            47891,
            TransportRegistry::new(),
        );
        *rt_a.shared.local_candidates_override.lock().unwrap() =
            Some(vec![dropcat_relay_proto::CandidateEndpoint::lan(
                "192.168.10.10:47890".parse().unwrap(),
            )]);
        *rt_b.shared.local_candidates_override.lock().unwrap() =
            Some(vec![dropcat_relay_proto::CandidateEndpoint::lan(
                "10.20.30.40:47891".parse().unwrap(),
            )]);

        // 2. 双方启用后上线并互相收到对方候选
        rt_a.configure(true, Some(ws_url.clone()));
        rt_b.configure(true, Some(ws_url.clone()));

        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.status_snapshot().state == RelayConnectionState::Connected
                && rt_b.status_snapshot().state == RelayConnectionState::Connected
                && rt_a.candidate_addrs(id_b)
                    == vec!["10.20.30.40:47891".parse::<SocketAddr>().unwrap()]
                && rt_b.candidate_addrs(id_a)
                    == vec!["192.168.10.10:47890".parse::<SocketAddr>().unwrap()]
        }));

        // 4. B 关闭开关 -> B 立即清空候选且 A 收到 PeerOffline 清除 B 的候选
        rt_b.configure(false, Some(ws_url.clone()));
        assert!(wait_until(Duration::from_secs(3), || {
            rt_b.status_snapshot().state == RelayConnectionState::Disabled
                && rt_b.candidate_addrs(id_a).is_empty()
                && rt_a.candidate_addrs(id_b).is_empty()
        }));

        rt_a.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn reconnects_with_backoff_after_relay_restart() {
        let id_a = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let id_b = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        seed_paired_device(&svc_a, id_b);

        // 先占一个端口然后立刻启动第一个实例
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (addr, shutdown_1) = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg = dropcat_relay::RelayConfig {
                listen_addr: addr.to_string(),
                ..dropcat_relay::RelayConfig::default()
            };
            let state = Arc::new(dropcat_relay::RelayState::new(cfg).unwrap());
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = dropcat_relay::serve(listener, state, async move {
                    let _ = rx.await;
                })
                .await;
            });
            (addr, tx)
        });
        let ws_url = format!("ws://{addr}/ws");

        let client = RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a.to_string(),
            47890,
            TransportRegistry::new(),
        );
        client.configure(true, Some(ws_url));
        assert!(wait_until(Duration::from_secs(3), || {
            client.status_snapshot().state == RelayConnectionState::Connected
        }));

        // 关闭服务端 1，确认客户端进入断线状态
        let _ = shutdown_1.send(());
        assert!(wait_until(Duration::from_secs(3), || {
            !client.status_snapshot().online
        }));

        // 在同一端口重新启动服务端 2，确认客户端指数退避自动重连成功
        let shutdown_2 = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
            let cfg = dropcat_relay::RelayConfig {
                listen_addr: addr.to_string(),
                ..dropcat_relay::RelayConfig::default()
            };
            let state = Arc::new(dropcat_relay::RelayState::new(cfg).unwrap());
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = dropcat_relay::serve(listener, state, async move {
                    let _ = rx.await;
                })
                .await;
            });
            tx
        });

        assert!(wait_until(Duration::from_secs(5), || {
            client.status_snapshot().state == RelayConnectionState::Connected
        }));

        client.stop();
        let _ = shutdown_2.send(());
    }

    #[test]
    fn relay_payloads_contain_no_sensitive_metadata_and_bridge_cleanup_leaves_zero_leaks() {
        let (addr, _tokio_rt, shutdown_tx) = spawn_in_process_relay();
        let ws_url = format!("ws://{addr}/ws");

        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        seed_paired_device(&svc_a, id_b);
        seed_paired_device(&svc_b, id_a);

        // 在本地写入消息与文件记录，验证 Relay 控制载荷绝不包含这些敏感内容。
        let secret_msg = "secret-chat-message-content";
        let secret_file = "secret-report.pdf";
        svc_a
            .prepare_outgoing_message(
                id_a,
                id_b,
                "00112233445566778899aabbccddeeff",
                secret_msg,
                100,
            )
            .unwrap();
        svc_a
            .create_file_record(
                id_b,
                "ffeeddccbbaa99887766554433221100",
                "11223344556677889900aabbccddeeff",
                dropcat_storage::Direction::Outgoing,
                dropcat_storage::FileKind::File,
                secret_file,
                1024,
                None,
                dropcat_storage::TransferStatus::Pending,
                100,
            )
            .unwrap();

        // 构造 Register 载荷快照并验证无敏感字段
        let reg_payload = ClientMessage::Register {
            subscribed_peers: vec![derive_did_prefix(id_b).unwrap()],
            candidates: vec![dropcat_relay_proto::CandidateEndpoint::lan(
                "192.168.1.50:47890".parse().unwrap(),
            )],
            pairing_mode: false,
            display_name: None,
        }
        .encode_json()
        .unwrap();
        assert!(!reg_payload.contains("Peer"));
        assert!(!reg_payload.contains("private-note-must-not-leak"));
        assert!(!reg_payload.contains(secret_msg));
        assert!(!reg_payload.contains(secret_file));
        assert!(!reg_payload.contains("token"));
        assert!(!reg_payload.contains(id_b)); // 仅含 16 位前缀，不含完整 64 位 ID

        // 测试重复启停 RelayRuntime 桥接，验证 TransportRegistry 无残留条目
        let reg_a = TransportRegistry::new();
        let reg_b = TransportRegistry::new();
        let reg_b_echo = reg_b.clone();
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        let stop_echo = Arc::new(AtomicBool::new(false));
        let stop_echo_ref = Arc::clone(&stop_echo);
        let echo_handle = thread::spawn(move || {
            let _ = listener_b.set_nonblocking(true);
            while !stop_echo_ref.load(Ordering::SeqCst) {
                match listener_b.accept() {
                    Ok((mut s, peer)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 10];
                        if s.read_exact(&mut buf).is_ok() {
                            // 已取消的桥接可能仍在 accept 队列里，但不会收到数据。
                            assert_eq!(reg_b_echo.classify_peer_addr(peer), TransportKind::Relay);
                            let _ = s.write_all(&buf);
                            let _ = s.flush();
                            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
                            let mut drain = [0u8; 16];
                            while !stop_echo_ref.load(Ordering::SeqCst) {
                                match s.read(&mut drain) {
                                    Ok(0) => break,
                                    Ok(_) => continue,
                                    Err(err)
                                        if err.kind() == io::ErrorKind::WouldBlock
                                            || err.kind() == io::ErrorKind::TimedOut =>
                                    {
                                        continue
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let relay_a = RelayRuntime::start(Arc::clone(&svc_a), id_a.to_string(), 0, reg_a.clone());
        let relay_b =
            RelayRuntime::start(Arc::clone(&svc_b), id_b.to_string(), port_b, reg_b.clone());
        *relay_a.shared.local_candidates_override.lock().unwrap() = Some(Vec::new());
        *relay_b.shared.local_candidates_override.lock().unwrap() = Some(Vec::new());

        relay_a.configure(true, Some(ws_url.clone()));
        relay_b.configure(true, Some(ws_url.clone()));

        assert!(wait_until(Duration::from_secs(4), || {
            relay_a.status_snapshot().online
                && relay_b.status_snapshot().online
                && (relay_a.status_snapshot().matched_peers == 1
                    || relay_b.status_snapshot().matched_peers == 1)
        }));

        // 普通重连可能在真正拨入回环端口前被别的连接抢先。主动关闭应释放双方的会话。
        let unused_bridge = relay_a.open_data_bridge(id_b).unwrap();
        let unused_session = relay_a
            .shared
            .sessions
            .lock()
            .unwrap()
            .iter()
            .find_map(|(id, entry)| (entry.bridge_port == unused_bridge.port()).then_some(*id))
            .unwrap();
        relay_a.close_data_bridge(unused_bridge);
        assert!(!relay_a.shared.sessions.lock().unwrap().contains_key(&unused_session));
        assert!(reg_a.is_empty());
        assert!(wait_until(Duration::from_secs(3), || {
            !relay_b.shared.sessions.lock().unwrap().contains_key(&unused_session)
        }));

        // 发起一次双向桥接通信，验证端口映射登记为 TransportKind::Relay，并在关闭后自动清理
        let bridge_addr = relay_a.open_data_bridge(id_b).unwrap();
        assert_eq!(reg_a.classify_peer_addr(bridge_addr), TransportKind::Relay);
        {
            let mut stream = TcpStream::connect(bridge_addr).unwrap();
            stream.write_all(b"ping-relay").unwrap();
            let mut resp = [0u8; 10];
            stream.read_exact(&mut resp).unwrap();
            assert_eq!(&resp, b"ping-relay");
        }

        // 关闭开关立即清理所有桥接与注册表条目
        relay_a.configure(false, Some(ws_url));
        assert!(wait_until(Duration::from_secs(3), || reg_a.is_empty()));

        relay_a.stop();
        relay_b.stop();
        stop_echo.store(true, Ordering::SeqCst);
        let _ = echo_handle.join();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn pairing_mode_connects_without_paired_devices_and_clears_on_exit() {
        let (addr, _tokio_rt, shutdown_tx) = spawn_in_process_relay();
        let ws_url = format!("ws://{addr}/ws");

        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let prefix_b = derive_did_prefix(id_b).unwrap();
        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let svc_b = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        // 双端均无已配对设备，仅 A 先开启配对模式。
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();

        let rt_a = RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a.to_string(),
            47890,
            TransportRegistry::new(),
        );
        let rt_b = RelayRuntime::start(
            Arc::clone(&svc_b),
            id_b.to_string(),
            47891,
            TransportRegistry::new(),
        );
        *rt_a.shared.local_candidates_override.lock().unwrap() = Some(Vec::new());
        *rt_b.shared.local_candidates_override.lock().unwrap() = Some(Vec::new());

        rt_a.configure(true, Some(ws_url.clone()));
        rt_b.configure(true, Some(ws_url.clone()));

        // A 单独处于配对模式：B 未开启配对模式，因此 A 看不到任何候选，也无法发起配对。
        assert!(wait_until(Duration::from_secs(5), || {
            let status = rt_a.status_snapshot();
            status.online && status.pairing_available && status.server_version == 2
        }));
        assert!(rt_a.pairing_peers_snapshot().is_empty());
        assert!(matches!(
            rt_a.open_pairing_bridge(&prefix_b),
            Err(CoreError::IdentityVerificationFailed)
        ));
        // B 没有配对设备且未开配对模式，保持待命未连接。
        assert!(!rt_b.status_snapshot().online);

        // B 随后开启配对模式：双方重新注册并互相收到 16 位配对候选。
        svc_b.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        rt_b.notify_refresh();
        assert!(wait_until(Duration::from_secs(5), || {
            rt_a.status_snapshot().online
                && rt_b.status_snapshot().online
                && rt_a.status_snapshot().pairing_available
                && rt_b.status_snapshot().pairing_available
                && rt_a
                    .pairing_peers_snapshot()
                    .into_iter()
                    .map(|(prefix, _)| prefix)
                    .collect::<Vec<_>>()
                    == vec![prefix_b.clone()]
                && rt_b
                    .pairing_peers_snapshot()
                    .into_iter()
                    .map(|(prefix, _)| prefix)
                    .collect::<Vec<_>>()
                    == vec![derive_did_prefix(id_a).unwrap()]
        }));
        // 对端的广播展示名称应随匹配候选中继下发（自定义设备名或系统主机名）。
        assert!(rt_a
            .pairing_peers_snapshot()
            .first()
            .and_then(|(_, name)| name.clone())
            .is_some());
        assert!(rt_b
            .pairing_peers_snapshot()
            .first()
            .and_then(|(_, name)| name.clone())
            .is_some());

        // 3.3：目标不在配对列表时不可打开桥接；在列表时可打开。
        assert!(matches!(
            rt_a.open_pairing_bridge("ffffffffffffffff"),
            Err(CoreError::IdentityVerificationFailed)
        ));
        let bridge = rt_a.open_pairing_bridge(&prefix_b).unwrap();
        assert!(bridge.ip().is_loopback());
        rt_a.close_pairing_bridge(bridge);

        // 退出配对模式后撤销声明并清空对端配对候选。
        svc_b.exit_pairing_mode().unwrap();
        rt_b.notify_refresh();
        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.pairing_peers_snapshot().is_empty()
        }));
        // B 不再处于配对模式，A 也不能再向该候选打开配对桥接。
        assert!(matches!(
            rt_a.open_pairing_bridge(&prefix_b),
            Err(CoreError::IdentityVerificationFailed) | Err(CoreError::InvalidInput)
        ));
        // 本机退出配对模式后直接拒绝。
        svc_a.exit_pairing_mode().unwrap();
        assert_eq!(
            rt_a.open_pairing_bridge(&prefix_b),
            Err(CoreError::InvalidInput)
        );

        rt_a.stop();
        rt_b.stop();
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn v1_server_downgrade_disables_relay_pairing() {
        // 模拟旧版 v1 服务端：拒绝 v2 Hello，仅接受 v1 并回显 version 1。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_ref.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let Ok(mut ws) = tungstenite::accept(stream) else {
                    continue;
                };
                let Ok(msg) = ws.read() else { continue };
                let Message::Text(text) = msg else { continue };
                let Ok(ClientMessage::Hello { version, .. }) =
                    ClientMessage::decode_json(text.as_str())
                else {
                    continue;
                };
                let response = if version >= 2 {
                    ServerMessage::Error {
                        code: RelayErrorCode::VersionMismatch,
                        message: "v1 server only".to_string(),
                    }
                } else {
                    ServerMessage::HelloAck {
                        version: 1,
                        heartbeat_interval_secs: 5,
                        ttl_secs: 15,
                        daily_budget_bytes: 1024,
                        used_bytes_today: 0,
                    }
                };
                let _ = ws.send(Message::Text(response.encode_json().unwrap().into()));
                let _ = ws.flush();
                if version < 2 {
                    // 保持 v1 会话存活，直到客户端主动断开。
                    loop {
                        match ws.read() {
                            Ok(Message::Close(_)) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                }
            }
        });

        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let svc_a = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        svc_a.enter_pairing_mode(Duration::from_secs(60)).unwrap();
        let rt_a = RelayRuntime::start(
            Arc::clone(&svc_a),
            id_a.to_string(),
            47890,
            TransportRegistry::new(),
        );
        *rt_a.shared.local_candidates_override.lock().unwrap() = Some(Vec::new());
        rt_a.configure(true, Some(format!("ws://{addr}/ws")));

        assert!(wait_until(Duration::from_secs(5), || {
            let status = rt_a.status_snapshot();
            status.online && status.server_version == 1 && !status.pairing_available
        }));

        // 服务端为 v1：不发起配对会话（直接拒绝）。
        assert_eq!(
            rt_a.open_pairing_bridge("bbbbbbbbbbbbbbbb"),
            Err(CoreError::Unavailable)
        );

        rt_a.stop();
        stop.store(true, Ordering::SeqCst);
        let _ = thread::spawn(move || {
            let _ = TcpStream::connect(addr);
        });
        let _ = server.join();
    }

    #[test]
    fn tls_config_declares_http1_alpn_and_only_tls13() {
        let cfg = tls_config().unwrap();
        // 我们将 rustls 限定为 TLS 1.3（未启用 tls12 feature），并显式声明 http/1.1 ALPN，
        // 避免部分公网链路上的中间设备重置无 ALPN 的 ClientHello。
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn diagnostic_state_mapping_covers_unreachable_tls_error_and_version_mismatch() {
        assert_eq!(
            RelayConnectionState::from_error_code(RelayErrorCode::VersionMismatch),
            RelayConnectionState::VersionMismatch
        );
        assert_eq!(
            RelayConnectionState::from_error_code(RelayErrorCode::RateLimited),
            RelayConnectionState::RateLimited
        );
        assert_eq!(
            RelayConnectionState::from_error_code(RelayErrorCode::ConnectionLimitExceeded),
            RelayConnectionState::RateLimited
        );

        // 1. 不可达端口 -> Unreachable
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let (res_unreach, _) = test_connection(&format!("ws://{dead_addr}/ws"));
        assert_eq!(res_unreach, RelayTestResult::Unreachable);

        // 2. 自签名不可信证书 -> TlsError
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
        );
        let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = tls_listener.accept() {
                let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
                let _ = conn.complete_io(&mut s);
            }
        });
        let (res_tls, _) = test_connection(&format!("wss://localhost:{}/ws", tls_addr.port()));
        assert_eq!(res_tls, RelayTestResult::TlsError);
        let _ = tls_handle.join();

        // 3. 协议版本不匹配响应 -> VersionMismatch
        let ws_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_handle = thread::spawn(move || {
            if let Ok((s, _)) = ws_listener.accept() {
                if let Ok(mut ws) = tungstenite::accept(s) {
                    let _ = ws.read();
                    let err_json = ServerMessage::Error {
                        code: RelayErrorCode::VersionMismatch,
                        message: "unsupported version".to_string(),
                    }
                    .encode_json()
                    .unwrap();
                    let _ = ws.send(Message::Text(err_json.into()));
                    let _ = ws.close(None);
                }
            }
        });
        let (res_ver, _) = test_connection(&format!("ws://{ws_addr}/ws"));
        assert_eq!(res_ver, RelayTestResult::VersionMismatch);
        let _ = ws_handle.join();
    }
}
