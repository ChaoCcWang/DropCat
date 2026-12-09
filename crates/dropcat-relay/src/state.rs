use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use dropcat_relay_proto::{
    is_supported_protocol_version, validate_did_prefix, validate_session_id_hex, BinaryDataFrame,
    CandidateEndpoint, RelayErrorCode, ServerMessage, MAX_BINARY_PAYLOAD_BYTES,
    MAX_CANDIDATES_PER_DEVICE, MAX_PAIRING_PEERS, MAX_PAIRING_PEER_NAME_LEN, MAX_SUBSCRIBED_PEERS, RELAY_PROTOCOL_VERSION,
    RELAY_PROTOCOL_VERSION_MIN_SUPPORTED, SESSION_ID_LEN,
};
use tokio::sync::mpsc;

use crate::config::RelayConfig;

/// 每个连接的有界出站控制队列长度，防止慢客户端耗尽服务端内存。
pub const OUTBOUND_CHANNEL_CAPACITY: usize = 64;
/// 每个连接的有界二进制数据转发队列长度（每帧上限 64 KiB），配合异步背压平滑限流而不误断传输。
pub const OUTBOUND_DATA_CHANNEL_CAPACITY: usize = 512;

pub struct PreparedBinaryForward {
    pub target_tx: mpsc::Sender<Vec<u8>>,
    pub frame_bytes: Vec<u8>,
    pub session_id: [u8; SESSION_ID_LEN],
    pub session_id_hex: String,
    pub init_conn: u64,
    pub resp_conn: u64,
}

#[derive(Debug, Clone)]
pub enum OutboundFrame {
    Control(ServerMessage),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSuccess {
    pub conn_id: u64,
    pub did_prefix: String,
    pub hello_ack: ServerMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterOutcome {
    pub ack: ServerMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateError {
    pub code: RelayErrorCode,
    pub message: String,
}

impl StateError {
    fn new(code: RelayErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn into_server_message(self) -> ServerMessage {
        ServerMessage::Error {
            code: self.code,
            message: self.message,
        }
    }
}

#[derive(Debug, Clone)]
struct DeviceRateBucket {
    window_start: Instant,
    bytes_in_window: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    Pending,
    Ready,
}

struct RelayDataSession {
    session_id_hex: String,
    initiator_conn_id: u64,
    initiator_did_prefix: String,
    responder_conn_id: u64,
    responder_did_prefix: String,
    phase: SessionPhase,
    /// 是否为首次配对的握手数据会话（独立并发与字节上限）。
    pairing: bool,
    created_at: Instant,
    bytes_forwarded: u64,
}

struct DeviceConnection {
    conn_id: u64,
    peer_ip: String,
    did_prefix: String,
    protocol_version: u16,
    subscribed_peers: HashSet<String>,
    candidates: Vec<CandidateEndpoint>,
    observed_ip: Option<String>,
    /// 本连接是否声明处于有效配对模式（仅 v2 生效）。
    pairing_mode: bool,
    /// 配对模式下广播的展示名称（仅随配对候选下发，不落盘）。
    display_name: Option<String>,
    /// 上一次下发给该连接的配对在线前缀全量列表，用于变化检测。
    last_pairing_peers: Vec<String>,
    last_pairing_names: Vec<Option<String>>,
    /// 上一次配对会话发起时间，用于按设备限速。
    last_pairing_offer_at: Option<Instant>,
    last_seen: Instant,
    outbound: mpsc::Sender<ServerMessage>,
    data_outbound: mpsc::Sender<Vec<u8>>,
}

struct InnerState {
    /// 已预留但尚未完成 Hello 的连接：`conn_id -> 来源 IP`。
    pending_ips: HashMap<u64, String>,
    /// 在线连接：`conn_id -> DeviceConnection`。
    connections: HashMap<u64, DeviceConnection>,
    /// `did_prefix -> conn_id` 的唯一在线索引。
    did_to_conn: HashMap<String, u64>,
    /// 每个来源 IP 当前的连接数（含未完成 Hello 的挂起连接）。
    ip_connections: HashMap<String, usize>,
    /// 每个设备 `did_prefix` 当日已使用字节数（内存态，重启清零）。
    used_bytes_today: HashMap<String, u64>,
    /// 每个设备 `did_prefix` 的 1 秒滑动速率窗口桶。
    device_rate_buckets: HashMap<String, DeviceRateBucket>,
    /// 活跃数据会话：`[u8; 16] session_id -> RelayDataSession`。
    sessions: HashMap<[u8; SESSION_ID_LEN], RelayDataSession>,
    /// 每台设备当前参与的活跃会话集合（用于 O(1) 计数和断线清理）。
    conn_sessions: HashMap<u64, HashSet<[u8; SESSION_ID_LEN]>>,
}

/// 纯内存态 Relay 信令状态机；无数据库、无落盘，进程重启即清空。
///
/// 准入模型：自部署中继以 URL（公网域名/端口/私有路径）作为唯一访问凭证，
/// 服务端只执行来源 IP 并发上限、设备并发会话上限、设备日预算与速率限制等物理防御，
/// 不维护任何账号或令牌体系。
pub struct RelayState {
    config: RelayConfig,
    next_conn_id: AtomicU64,
    inner: Mutex<InnerState>,
}

impl RelayState {
    pub fn new(config: RelayConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            next_conn_id: AtomicU64::new(1),
            inner: Mutex::new(InnerState {
                pending_ips: HashMap::new(),
                connections: HashMap::new(),
                did_to_conn: HashMap::new(),
                ip_connections: HashMap::new(),
                used_bytes_today: HashMap::new(),
                device_rate_buckets: HashMap::new(),
                sessions: HashMap::new(),
                conn_sessions: HashMap::new(),
            }),
        })
    }

    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// 新建 TCP/WS 连接时先申请连接槽位，超过全局上限时立即拒绝。
    ///
    /// 单 IP 并发上限在 `Hello` 鉴权时检查，使同一设备的“新连接接管旧连接”不被误判为超限。
    pub fn try_reserve_connection(&self, peer_ip: &str) -> Result<u64, StateError> {
        let mut guard = self.inner.lock().expect("relay state mutex poisoned");
        let total = guard.pending_ips.len() + guard.connections.len();
        if total >= self.config.max_connections_total {
            return Err(StateError::new(
                RelayErrorCode::ConnectionLimitExceeded,
                "relay server connection limit reached",
            ));
        }
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        guard.pending_ips.insert(conn_id, peer_ip.to_string());
        Ok(conn_id)
    }

    /// 挂起连接（未通过 Hello）关闭时释放槽位。
    pub fn release_pending_connection(&self, conn_id: u64) {
        let mut guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.pending_ips.remove(&conn_id);
    }

    /// 处理首帧 `Hello`：版本协商、`did_prefix` 校验、同设备重连接管与每 IP 并发上限。
    pub fn authenticate_hello(
        &self,
        conn_id: u64,
        version: u16,
        did_prefix: &str,
        observed_ip: Option<String>,
        outbound: mpsc::Sender<ServerMessage>,
        data_outbound: mpsc::Sender<Vec<u8>>,
        now: Instant,
    ) -> Result<AuthSuccess, StateError> {
        if !is_supported_protocol_version(version) {
            return Err(StateError::new(
                RelayErrorCode::VersionMismatch,
                format!(
                    "unsupported relay protocol version {version}, supported {RELAY_PROTOCOL_VERSION_MIN_SUPPORTED}..={RELAY_PROTOCOL_VERSION}",
                ),
            ));
        }
        if let Err(err) = validate_did_prefix(did_prefix) {
            return Err(StateError::new(RelayErrorCode::InvalidFrame, err.to_string()));
        }

        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        let used_bytes_today;

        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(peer_ip) = guard.pending_ips.remove(&conn_id) else {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "connection was not reserved",
                ));
            };

            // 检查同 did_prefix 是否有旧连接正在线（重连接管）
            let existing_same_did = guard.did_to_conn.get(did_prefix).copied();

            // 如果旧连接存在，先将其摘除并清理其关联的数据会话
            if let Some(old_id) = existing_same_did {
                if let Some(old_entry) = guard.connections.remove(&old_id) {
                    decrement_ip_count(&mut guard, &old_entry.peer_ip);
                    close_sessions_for_conn(
                        &mut guard,
                        old_id,
                        RelayErrorCode::PeerUnavailable,
                        &mut notifications,
                    );
                    // 通知旧的互相匹配对端先视为旧会话下线（新会话随后 Register 会再推送）
                    for peer_did in &old_entry.subscribed_peers {
                        if let Some(&peer_conn_id) = guard.did_to_conn.get(peer_did) {
                            if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                                if peer_entry.subscribed_peers.contains(&old_entry.did_prefix) {
                                    notifications.push((
                                        peer_entry.outbound.clone(),
                                        ServerMessage::PeerOffline {
                                            did_prefix: old_entry.did_prefix.clone(),
                                        },
                                    ));
                                }
                            }
                        }
                    }
                    notifications.push((
                        old_entry.outbound,
                        ServerMessage::Error {
                            code: RelayErrorCode::ProtocolViolation,
                            message: "superseded by newer connection for same device".to_string(),
                        },
                    ));
                }
            }

            let stored_observed_ip = if self.config.expose_observed_ip {
                observed_ip
            } else {
                None
            };

            // 单 IP 并发上限在此检查（旧连接已在上面摘除并释放其 IP 槽位）
            let active_for_ip = guard.ip_connections.get(&peer_ip).copied().unwrap_or(0);
            if active_for_ip >= self.config.max_connections_per_ip {
                return Err(StateError::new(
                    RelayErrorCode::ConnectionLimitExceeded,
                    "per-ip concurrent connection limit exceeded",
                ));
            }
            *guard.ip_connections.entry(peer_ip.clone()).or_insert(0) += 1;

            guard.did_to_conn.insert(did_prefix.to_string(), conn_id);
            guard.connections.insert(
                conn_id,
                DeviceConnection {
                    conn_id,
                    peer_ip,
                    did_prefix: did_prefix.to_string(),
                    protocol_version: version,
                    subscribed_peers: HashSet::new(),
                    candidates: Vec::new(),
                    observed_ip: stored_observed_ip,
                    pairing_mode: false,
                    display_name: None,
                    last_pairing_peers: Vec::new(),
                    last_pairing_names: Vec::new(),
                    last_pairing_offer_at: None,
                    last_seen: now,
                    outbound,
                    data_outbound,
                },
            );

            // 旧连接（若处于配对模式）被接管后，配对在线列表需要立即刷新。
            refresh_pairing_peers_locked(&mut guard, &mut notifications);

            used_bytes_today = guard
                .used_bytes_today
                .get(did_prefix)
                .copied()
                .unwrap_or(0);
        }

        dispatch_notifications(notifications);

        Ok(AuthSuccess {
            conn_id,
            did_prefix: did_prefix.to_string(),
            hello_ack: ServerMessage::HelloAck {
                // 回显协商后的版本：v1 客户端只会接受 version = 1。
                version,
                heartbeat_interval_secs: self.config.heartbeat_interval_secs,
                ttl_secs: self.config.ttl_secs,
                daily_budget_bytes: self.config.daily_budget_bytes_per_device,
                used_bytes_today,
            },
        })
    }

    /// 处理 `Register`：更新本设备的订阅集合、候选地址与配对模式声明，
    /// 并按「双向互相订阅」规则撮合推送；配对模式连接会额外收到最新配对在线列表。
    pub fn register(
        &self,
        conn_id: u64,
        subscribed_peers: Vec<String>,
        candidates: Vec<CandidateEndpoint>,
        pairing_mode: bool,
        now: Instant,
    ) -> Result<RegisterOutcome, StateError> {
        self.register_with_name(
            conn_id,
            subscribed_peers,
            candidates,
            pairing_mode,
            None,
            now,
        )
    }

    pub fn register_with_name(
        &self,
        conn_id: u64,
        subscribed_peers: Vec<String>,
        candidates: Vec<CandidateEndpoint>,
        pairing_mode: bool,
        display_name: Option<String>,
        now: Instant,
    ) -> Result<RegisterOutcome, StateError> {
        if subscribed_peers.len() > MAX_SUBSCRIBED_PEERS {
            return Err(StateError::new(
                RelayErrorCode::InvalidFrame,
                "too many subscribed peers",
            ));
        }
        if candidates.len() > MAX_CANDIDATES_PER_DEVICE {
            return Err(StateError::new(
                RelayErrorCode::InvalidFrame,
                "too many candidates",
            ));
        }
        for peer in &subscribed_peers {
            if let Err(err) = validate_did_prefix(peer) {
                return Err(StateError::new(RelayErrorCode::InvalidFrame, err.to_string()));
            }
        }
        for cand in &candidates {
            if let Err(err) = cand.validate() {
                return Err(StateError::new(RelayErrorCode::InvalidFrame, err.to_string()));
            }
        }

        let display_name = display_name
            .map(|name| {
                name.trim()
                    .chars()
                    .take(MAX_PAIRING_PEER_NAME_LEN)
                    .collect::<String>()
            })
            .filter(|name| !name.is_empty());

        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        let active_subscriptions;
        let matched_peers;

        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(me_snapshot) = guard.connections.get(&conn_id) else {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "connection is not authenticated",
                ));
            };
            let my_did = me_snapshot.did_prefix.clone();
            let my_outbound = me_snapshot.outbound.clone();
            let my_observed_ip = me_snapshot.observed_ip.clone();
            let old_subscribed = me_snapshot.subscribed_peers.clone();
            let old_candidates = me_snapshot.candidates.clone();
            let old_pairing_mode = me_snapshot.pairing_mode;
            // v1 连接不得声明配对模式；字段缺省或显式 true 均按 false 处理。
            let new_pairing_mode = pairing_mode && me_snapshot.protocol_version >= 2;

            // 找出更新前与本机互相匹配的对端集合
            let mut old_matched = HashSet::new();
            for peer_did in &old_subscribed {
                if let Some(&peer_conn_id) = guard.did_to_conn.get(peer_did) {
                    if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                        if peer_entry.subscribed_peers.contains(&my_did) {
                            old_matched.insert(peer_did.clone());
                        }
                    }
                }
            }

            // 过滤掉自己订阅自己并去重
            let new_subscribed: HashSet<String> = subscribed_peers
                .into_iter()
                .filter(|p| p != &my_did)
                .collect();
            let candidates_changed = old_candidates != candidates;

            // 更新本机条目
            if let Some(me) = guard.connections.get_mut(&conn_id) {
                me.subscribed_peers = new_subscribed.clone();
                me.candidates = candidates.clone();
                me.pairing_mode = new_pairing_mode;
                me.display_name = display_name.clone();
                // 配对模式切换后强制重发全量列表，避免重新进入时命中旧缓存导致对端漏收。
                if old_pairing_mode != new_pairing_mode {
                    me.last_pairing_peers.clear();
                    me.last_pairing_names.clear();
                }
                me.last_seen = now;
            }

            // 退出配对模式：清理尚未完成的配对数据会话，并通知对端。
            if old_pairing_mode && !new_pairing_mode {
                close_pairing_sessions_for_conn_locked(&mut guard, conn_id, &mut notifications);
            }

            // 找出更新后与本机互相匹配的对端集合
            let mut new_matched = HashSet::new();
            for peer_did in &new_subscribed {
                if let Some(&peer_conn_id) = guard.did_to_conn.get(peer_did) {
                    if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                        if peer_entry.subscribed_peers.contains(&my_did) {
                            new_matched.insert(peer_did.clone());
                        }
                    }
                }
            }

            // 1) 不再互相匹配的对端：双向通知 PeerOffline
            for removed_did in old_matched.difference(&new_matched) {
                notifications.push((
                    my_outbound.clone(),
                    ServerMessage::PeerOffline {
                        did_prefix: removed_did.clone(),
                    },
                ));
                if let Some(&peer_conn_id) = guard.did_to_conn.get(removed_did) {
                    if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                        notifications.push((
                            peer_entry.outbound.clone(),
                            ServerMessage::PeerOffline {
                                did_prefix: my_did.clone(),
                            },
                        ));
                    }
                }
            }

            // 2) 当前互相匹配的对端：
            //    - 向本机下发对端候选（每次新匹配或刷新 Register 时均下发，保证客户端能拿到最新全集）
            //    - 向对端下发本机候选（新匹配或本机候选变化时下发）
            for peer_did in &new_matched {
                if let Some(&peer_conn_id) = guard.did_to_conn.get(peer_did) {
                    if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                        let newly_matched = !old_matched.contains(peer_did);
                        notifications.push((
                            my_outbound.clone(),
                            ServerMessage::PeerCandidates {
                                did_prefix: peer_entry.did_prefix.clone(),
                                candidates: peer_entry.candidates.clone(),
                                observed_ip: peer_entry.observed_ip.clone(),
                            },
                        ));
                        if newly_matched || candidates_changed {
                            notifications.push((
                                peer_entry.outbound.clone(),
                                ServerMessage::PeerCandidates {
                                    did_prefix: my_did.clone(),
                                    candidates: candidates.clone(),
                                    observed_ip: my_observed_ip.clone(),
                                },
                            ));
                        }
                    }
                }
            }

            // 3) 配对模式在线列表变化时向所有配对模式连接推送全量快照。
            refresh_pairing_peers_locked(&mut guard, &mut notifications);

            active_subscriptions = new_subscribed.len();
            matched_peers = new_matched.len();
        }

        dispatch_notifications(notifications);

        Ok(RegisterOutcome {
            ack: ServerMessage::RegisterAck {
                active_subscriptions,
                matched_peers,
            },
        })
    }

    /// 处理心跳 `Ping`，刷新 `last_seen` 并返回 `Pong`。
    pub fn handle_ping(
        &self,
        conn_id: u64,
        ts_ms: u64,
        now: Instant,
    ) -> Result<ServerMessage, StateError> {
        let mut guard = self.inner.lock().expect("relay state mutex poisoned");
        let Some(entry) = guard.connections.get_mut(&conn_id) else {
            return Err(StateError::new(
                RelayErrorCode::ProtocolViolation,
                "connection is not authenticated",
            ));
        };
        entry.last_seen = now;
        let did_prefix = entry.did_prefix.clone();
        let used_bytes_today = guard
            .used_bytes_today
            .get(&did_prefix)
            .copied()
            .unwrap_or(0);
        Ok(ServerMessage::Pong {
            ts_ms,
            used_bytes_today,
            daily_budget_bytes: self.config.daily_budget_bytes_per_device,
        })
    }

    /// 发起方申请创建数据会话（`SessionOffer`）。
    ///
    /// - `pairing = false`：要求双方在线且互相订阅（v1 语义）。
    /// - `pairing = true`：双方必须均为 v2 且都处于配对模式；使用独立的每设备并发、
    ///   单会话字节上限与发起间隔。
    pub fn offer_session(
        &self,
        conn_id: u64,
        session_id_hex: &str,
        target_did_prefix: &str,
        pairing: bool,
        now: Instant,
    ) -> Result<(), StateError> {
        let session_id = validate_session_id_hex(session_id_hex)
            .map_err(|e| StateError::new(RelayErrorCode::InvalidFrame, e.to_string()))?;
        if let Err(e) = validate_did_prefix(target_did_prefix) {
            return Err(StateError::new(RelayErrorCode::InvalidFrame, e.to_string()));
        }

        let notify: (mpsc::Sender<ServerMessage>, ServerMessage);
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(me) = guard.connections.get(&conn_id) else {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "connection is not authenticated",
                ));
            };
            let my_did = me.did_prefix.clone();
            let my_protocol_version = me.protocol_version;
            let my_pairing_mode = me.pairing_mode;
            let my_last_pairing_offer_at = me.last_pairing_offer_at;
            let my_subs_target = me.subscribed_peers.contains(target_did_prefix);

            if target_did_prefix == my_did {
                return Err(StateError::new(
                    RelayErrorCode::SessionRejected,
                    "cannot open relay session to self",
                ));
            }
            if pairing {
                // 配对会话只对 v2 且处于配对模式的设备开放。
                if my_protocol_version < 2 || !my_pairing_mode {
                    return Err(StateError::new(
                        RelayErrorCode::PeerUnavailable,
                        "initiator is not in v2 pairing mode",
                    ));
                }
            } else if !my_subs_target {
                return Err(StateError::new(
                    RelayErrorCode::PeerUnavailable,
                    "target peer is not subscribed",
                ));
            }
            if guard.sessions.contains_key(&session_id) {
                return Err(StateError::new(
                    RelayErrorCode::SessionRejected,
                    "session_id already exists",
                ));
            }
            let Some(&peer_conn_id) = guard.did_to_conn.get(target_did_prefix) else {
                return Err(StateError::new(
                    RelayErrorCode::PeerUnavailable,
                    "target peer is offline",
                ));
            };
            let Some(peer) = guard.connections.get(&peer_conn_id) else {
                return Err(StateError::new(
                    RelayErrorCode::PeerUnavailable,
                    "target peer is offline",
                ));
            };
            if pairing {
                if peer.protocol_version < 2 || !peer.pairing_mode {
                    return Err(StateError::new(
                        RelayErrorCode::PeerUnavailable,
                        "target peer is not in v2 pairing mode",
                    ));
                }
                // 按发起设备限速：两次配对会话发起之间的最小间隔。
                if let Some(last) = my_last_pairing_offer_at {
                    if now.saturating_duration_since(last)
                        < self.config.pairing_offer_min_interval()
                    {
                        return Err(StateError::new(
                            RelayErrorCode::RateLimited,
                            "pairing session offer rate limited",
                        ));
                    }
                }
            } else if !peer.subscribed_peers.contains(&my_did) {
                return Err(StateError::new(
                    RelayErrorCode::PeerUnavailable,
                    "mutual subscription is required for relay sessions",
                ));
            }
            let peer_outbound = peer.outbound.clone();

            // 预算检查（双方设备日预算）
            if self.is_budget_exhausted_locked(&guard, &my_did, target_did_prefix) {
                return Err(StateError::new(
                    RelayErrorCode::BudgetExceeded,
                    "relay daily byte budget exhausted",
                ));
            }

            // 并发上限：配对会话与普通数据会话分别计数，互不挤占。
            let (limit, my_active, peer_active) = if pairing {
                (
                    self.config.max_pairing_sessions_per_device,
                    count_sessions_for_conn_locked(&guard, conn_id, true),
                    count_sessions_for_conn_locked(&guard, peer_conn_id, true),
                )
            } else {
                (
                    self.config.max_sessions_per_device,
                    count_sessions_for_conn_locked(&guard, conn_id, false),
                    count_sessions_for_conn_locked(&guard, peer_conn_id, false),
                )
            };
            if my_active >= limit {
                return Err(StateError::new(
                    RelayErrorCode::RateLimited,
                    "per-device concurrent relay session limit exceeded",
                ));
            }
            if peer_active >= limit {
                return Err(StateError::new(
                    RelayErrorCode::RateLimited,
                    "peer concurrent relay session limit exceeded",
                ));
            }

            if pairing {
                if let Some(me_mut) = guard.connections.get_mut(&conn_id) {
                    me_mut.last_pairing_offer_at = Some(now);
                }
            }

            guard.sessions.insert(
                session_id,
                RelayDataSession {
                    session_id_hex: session_id_hex.to_string(),
                    initiator_conn_id: conn_id,
                    initiator_did_prefix: my_did.clone(),
                    responder_conn_id: peer_conn_id,
                    responder_did_prefix: target_did_prefix.to_string(),
                    phase: SessionPhase::Pending,
                    pairing,
                    created_at: now,
                    bytes_forwarded: 0,
                },
            );
            guard
                .conn_sessions
                .entry(conn_id)
                .or_default()
                .insert(session_id);
            guard
                .conn_sessions
                .entry(peer_conn_id)
                .or_default()
                .insert(session_id);

            notify = (
                peer_outbound,
                ServerMessage::SessionIncoming {
                    session_id: session_id_hex.to_string(),
                    peer_did_prefix: my_did,
                    pairing,
                },
            );
        }

        let _ = notify.0.try_send(notify.1);
        Ok(())
    }

    /// 接收方应答数据会话（`SessionAnswer`）：仅允许该会话真正的被呼叫方应答，防止劫持。
    pub fn answer_session(
        &self,
        conn_id: u64,
        session_id_hex: &str,
        accepted: bool,
        reason: Option<RelayErrorCode>,
    ) -> Result<(), StateError> {
        let session_id = validate_session_id_hex(session_id_hex)
            .map_err(|e| StateError::new(RelayErrorCode::InvalidFrame, e.to_string()))?;

        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(session_snapshot) = guard.sessions.get(&session_id).map(|s| {
                (
                    s.phase,
                    s.initiator_conn_id,
                    s.initiator_did_prefix.clone(),
                    s.responder_conn_id,
                    s.responder_did_prefix.clone(),
                    s.pairing,
                )
            }) else {
                return Err(StateError::new(
                    RelayErrorCode::SessionNotFound,
                    "relay session not found",
                ));
            };

            let (phase, init_conn, init_did, resp_conn, resp_did, pairing) = session_snapshot;
            if conn_id != resp_conn {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "only the intended responder may answer this session",
                ));
            }
            if phase != SessionPhase::Pending {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "session already answered",
                ));
            }

            if !accepted {
                remove_session_locked(&mut guard, &session_id);
                let close_reason = reason.unwrap_or(RelayErrorCode::SessionRejected);
                if let Some(init_entry) = guard.connections.get(&init_conn) {
                    notifications.push((
                        init_entry.outbound.clone(),
                        ServerMessage::SessionClosed {
                            session_id: session_id_hex.to_string(),
                            reason: close_reason,
                        },
                    ));
                }
            } else {
                if let Some(sess) = guard.sessions.get_mut(&session_id) {
                    sess.phase = SessionPhase::Ready;
                }
                let budget = if pairing {
                    self.config.pairing_session_max_bytes
                } else {
                    self.config.session_budget_bytes
                };
                if let Some(init_entry) = guard.connections.get(&init_conn) {
                    notifications.push((
                        init_entry.outbound.clone(),
                        ServerMessage::SessionReady {
                            session_id: session_id_hex.to_string(),
                            peer_did_prefix: resp_did,
                            session_budget_bytes: budget,
                        },
                    ));
                }
                if let Some(resp_entry) = guard.connections.get(&resp_conn) {
                    notifications.push((
                        resp_entry.outbound.clone(),
                        ServerMessage::SessionReady {
                            session_id: session_id_hex.to_string(),
                            peer_did_prefix: init_did,
                            session_budget_bytes: budget,
                        },
                    ));
                }
            }
        }

        dispatch_notifications(notifications);
        Ok(())
    }

    /// 任一方主动关闭数据会话（`SessionClose`）：校验归属权后通知对端关闭。
    pub fn close_session(
        &self,
        conn_id: u64,
        session_id_hex: &str,
        reason: Option<RelayErrorCode>,
    ) -> Result<(), StateError> {
        let session_id = validate_session_id_hex(session_id_hex)
            .map_err(|e| StateError::new(RelayErrorCode::InvalidFrame, e.to_string()))?;

        let mut notifications = Vec::new();
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(sess) = guard.sessions.get(&session_id) else {
                return Ok(());
            };
            if conn_id != sess.initiator_conn_id && conn_id != sess.responder_conn_id {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "connection is not a participant of this session",
                ));
            }
            let other_conn_id = if conn_id == sess.initiator_conn_id {
                sess.responder_conn_id
            } else {
                sess.initiator_conn_id
            };
            remove_session_locked(&mut guard, &session_id);
            if let Some(other) = guard.connections.get(&other_conn_id) {
                notifications.push((
                    other.outbound.clone(),
                    ServerMessage::SessionClosed {
                        session_id: session_id_hex.to_string(),
                        reason: reason.unwrap_or(RelayErrorCode::PeerUnavailable),
                    },
                ));
            }
        }
        dispatch_notifications(notifications);
        Ok(())
    }

    /// 同步测试辅助：校验、记账并通过 `try_send` 投递；生产路径使用 `prepare_binary_forward` 配合异步背压。
    pub fn forward_binary_frame(
        &self,
        sender_conn_id: u64,
        raw_frame: &[u8],
        now: Instant,
    ) -> Result<(), StateError> {
        let prepared = self.prepare_binary_forward(sender_conn_id, raw_frame, now)?;
        if let Err(err) = prepared.target_tx.try_send(prepared.frame_bytes) {
            let reason = match err {
                mpsc::error::TrySendError::Full(_) => RelayErrorCode::RateLimited,
                mpsc::error::TrySendError::Closed(_) => RelayErrorCode::PeerUnavailable,
            };
            self.close_session_from_backpressure(
                &prepared.session_id,
                prepared.init_conn,
                prepared.resp_conn,
                &prepared.session_id_hex,
                reason,
            );
            return Err(StateError::new(
                reason,
                "target outbound queue full or closed; session closed",
            ));
        }
        Ok(())
    }

    /// 校验发送方身份（防会话劫持）、状态就绪、单帧上限、会话/设备字节预算与速率限制，
    /// 并返回待异步投递的目标有界队列。超限时立即关闭该数据会话并通知双方，不撕毁信令通道。
    pub fn prepare_binary_forward(
        &self,
        sender_conn_id: u64,
        raw_frame: &[u8],
        now: Instant,
    ) -> Result<PreparedBinaryForward, StateError> {
        let decoded = BinaryDataFrame::decode(raw_frame)
            .map_err(|e| StateError::new(e.to_error_code(), e.to_string()))?;
        let payload_len = decoded.payload.len();
        if payload_len > MAX_BINARY_PAYLOAD_BYTES {
            return Err(StateError::new(
                RelayErrorCode::FrameTooLarge,
                "binary frame payload exceeds limit",
            ));
        }

        let mut close_notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        let forward_target: Option<(mpsc::Sender<Vec<u8>>, Vec<u8>, String, u64, u64)>;

        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(sess) = guard.sessions.get(&decoded.session_id) else {
                return Err(StateError::new(
                    RelayErrorCode::SessionNotFound,
                    "unknown relay session",
                ));
            };
            if sender_conn_id != sess.initiator_conn_id && sender_conn_id != sess.responder_conn_id
            {
                // 防会话劫持：第三方连接伪造 session_id 注入帧直接拒绝
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "sender does not own relay session",
                ));
            }
            if sess.phase != SessionPhase::Ready {
                return Err(StateError::new(
                    RelayErrorCode::ProtocolViolation,
                    "relay session is not ready yet",
                ));
            }

            let session_id_hex = sess.session_id_hex.clone();
            let init_conn = sess.initiator_conn_id;
            let resp_conn = sess.responder_conn_id;
            let init_did = sess.initiator_did_prefix.clone();
            let resp_did = sess.responder_did_prefix.clone();
            let session_budget = if sess.pairing {
                self.config.pairing_session_max_bytes
            } else {
                self.config.session_budget_bytes
            };
            let (sender_did, target_conn_id) = if sender_conn_id == init_conn {
                (init_did.clone(), resp_conn)
            } else {
                (resp_did.clone(), init_conn)
            };

            let charge_bytes = payload_len as u64;
            let next_session_bytes = sess.bytes_forwarded.saturating_add(charge_bytes);
            if next_session_bytes > session_budget
                || self.would_exceed_daily_budget_locked(
                    &guard,
                    &init_did,
                    &resp_did,
                    charge_bytes,
                )
            {
                remove_session_locked(&mut guard, &decoded.session_id);
                for cid in [init_conn, resp_conn] {
                    if let Some(c) = guard.connections.get(&cid) {
                        close_notifications.push((
                            c.outbound.clone(),
                            ServerMessage::SessionClosed {
                                session_id: session_id_hex.clone(),
                                reason: RelayErrorCode::BudgetExceeded,
                            },
                        ));
                    }
                }
                forward_target = None;
            } else if !self.consume_rate_limit_locked(&mut guard, &sender_did, charge_bytes, now) {
                remove_session_locked(&mut guard, &decoded.session_id);
                for cid in [init_conn, resp_conn] {
                    if let Some(c) = guard.connections.get(&cid) {
                        close_notifications.push((
                            c.outbound.clone(),
                            ServerMessage::SessionClosed {
                                session_id: session_id_hex.clone(),
                                reason: RelayErrorCode::RateLimited,
                            },
                        ));
                    }
                }
                forward_target = None;
            } else {
                // 记账并投递至对端有界二进制队列
                if let Some(sess_mut) = guard.sessions.get_mut(&decoded.session_id) {
                    sess_mut.bytes_forwarded = next_session_bytes;
                }
                *guard.used_bytes_today.entry(sender_did).or_insert(0) += charge_bytes;

                let target_tx = guard
                    .connections
                    .get(&target_conn_id)
                    .map(|c| c.data_outbound.clone());
                forward_target = target_tx.map(|tx| {
                    (
                        tx,
                        raw_frame.to_vec(),
                        session_id_hex.clone(),
                        init_conn,
                        resp_conn,
                    )
                });
            }
        }

        if !close_notifications.is_empty() {
            let terminated_reason = if close_notifications.iter().any(|(_, m)| {
                matches!(
                    m,
                    ServerMessage::SessionClosed {
                        reason: RelayErrorCode::RateLimited,
                        ..
                    }
                )
            }) {
                RelayErrorCode::RateLimited
            } else {
                RelayErrorCode::BudgetExceeded
            };
            dispatch_notifications(close_notifications);
            return Err(StateError::new(
                terminated_reason,
                "relay session terminated due to budget or rate limit",
            ));
        }

        let Some((target_tx, frame_bytes, session_id_hex, init_conn, resp_conn)) = forward_target
        else {
            return Err(StateError::new(
                RelayErrorCode::PeerUnavailable,
                "target peer connection gone",
            ));
        };

        Ok(PreparedBinaryForward {
            target_tx,
            frame_bytes,
            session_id: decoded.session_id,
            session_id_hex,
            init_conn,
            resp_conn,
        })
    }

    /// 当目标客户端在背压超时窗口内仍完全无法消费数据时，仅关闭该数据会话并通知双方。
    pub fn close_session_from_backpressure(
        &self,
        session_id: &[u8; SESSION_ID_LEN],
        init_conn: u64,
        resp_conn: u64,
        session_id_hex: &str,
        reason: RelayErrorCode,
    ) {
        let mut notifications = Vec::new();
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            remove_session_locked(&mut guard, session_id);
            for cid in [init_conn, resp_conn] {
                if let Some(c) = guard.connections.get(&cid) {
                    notifications.push((
                        c.outbound.clone(),
                        ServerMessage::SessionClosed {
                            session_id: session_id_hex.to_string(),
                            reason,
                        },
                    ));
                }
            }
        }
        dispatch_notifications(notifications);
    }

    fn is_budget_exhausted_locked(
        &self,
        guard: &InnerState,
        init_did: &str,
        resp_did: &str,
    ) -> bool {
        self.would_exceed_daily_budget_locked(guard, init_did, resp_did, 1)
    }

    fn would_exceed_daily_budget_locked(
        &self,
        guard: &InnerState,
        init_did: &str,
        resp_did: &str,
        add_bytes: u64,
    ) -> bool {
        let dev_cap = self.config.daily_budget_bytes_per_device;
        let init_dev_used = guard.used_bytes_today.get(init_did).copied().unwrap_or(0);
        if init_dev_used.saturating_add(add_bytes) > dev_cap {
            return true;
        }
        let resp_dev_used = guard.used_bytes_today.get(resp_did).copied().unwrap_or(0);
        if resp_dev_used.saturating_add(add_bytes) > dev_cap {
            return true;
        }
        false
    }

    fn consume_rate_limit_locked(
        &self,
        guard: &mut InnerState,
        did_prefix: &str,
        bytes: u64,
        now: Instant,
    ) -> bool {
        let limit = self.config.max_bytes_per_sec_per_device;
        let bucket = guard
            .device_rate_buckets
            .entry(did_prefix.to_string())
            .or_insert_with(|| DeviceRateBucket {
                window_start: now,
                bytes_in_window: 0,
            });
        if now.saturating_duration_since(bucket.window_start) >= std::time::Duration::from_secs(1) {
            bucket.window_start = now;
            bucket.bytes_in_window = 0;
        }
        if bucket.bytes_in_window.saturating_add(bytes) > limit {
            return false;
        }
        bucket.bytes_in_window += bytes;
        true
    }

    /// 连接断开时清理内存态并向互相匹配的对端广播 `PeerOffline`，同时关闭该连接参与的所有数据会话。
    pub fn disconnect(&self, conn_id: u64) {
        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(removed) = guard.connections.remove(&conn_id) else {
                return;
            };
            decrement_ip_count(&mut guard, &removed.peer_ip);
            if guard.did_to_conn.get(&removed.did_prefix).copied() == Some(conn_id) {
                guard.did_to_conn.remove(&removed.did_prefix);
            }
            close_sessions_for_conn(
                &mut guard,
                conn_id,
                RelayErrorCode::PeerUnavailable,
                &mut notifications,
            );
            for peer_did in &removed.subscribed_peers {
                if let Some(&peer_conn_id) = guard.did_to_conn.get(peer_did) {
                    if let Some(peer_entry) = guard.connections.get(&peer_conn_id) {
                        if peer_entry.subscribed_peers.contains(&removed.did_prefix) {
                            notifications.push((
                                peer_entry.outbound.clone(),
                                ServerMessage::PeerOffline {
                                    did_prefix: removed.did_prefix.clone(),
                                },
                            ));
                        }
                    }
                }
            }
            // 配对模式连接断开后，其余配对模式连接的在线列表需要刷新。
            refresh_pairing_peers_locked(&mut guard, &mut notifications);
        }
        dispatch_notifications(notifications);
    }

    /// 清理超过 TTL 未收到心跳的僵尸连接，返回清理条数。
    pub fn prune_expired(&self, now: Instant) -> usize {
        let ttl = self.config.ttl_duration();
        let expired_ids: Vec<u64> = {
            let guard = self.inner.lock().expect("relay state mutex poisoned");
            guard
                .connections
                .values()
                .filter(|entry| now.saturating_duration_since(entry.last_seen) > ttl)
                .map(|entry| entry.conn_id)
                .collect()
        };
        let count = expired_ids.len();
        for conn_id in expired_ids {
            self.disconnect(conn_id);
        }
        self.prune_expired_pending_sessions(now);
        count
    }

    /// 清理超时未应答的挂起数据会话，防止只发 Offer 不 Answer 占用并发槽位。
    pub fn prune_expired_pending_sessions(&self, now: Instant) -> usize {
        let timeout = self.config.session_handshake_timeout();
        let mut notifications = Vec::new();
        let expired: Vec<[u8; SESSION_ID_LEN]>;
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            expired = guard
                .sessions
                .iter()
                .filter(|(_, s)| {
                    s.phase == SessionPhase::Pending
                        && now.saturating_duration_since(s.created_at) > timeout
                })
                .map(|(id, _)| *id)
                .collect();
            for sid in &expired {
                if let Some(sess) = remove_session_locked(&mut guard, sid) {
                    for cid in [sess.initiator_conn_id, sess.responder_conn_id] {
                        if let Some(c) = guard.connections.get(&cid) {
                            notifications.push((
                                c.outbound.clone(),
                                ServerMessage::SessionClosed {
                                    session_id: sess.session_id_hex.clone(),
                                    reason: RelayErrorCode::SessionRejected,
                                },
                            ));
                        }
                    }
                }
            }
        }
        dispatch_notifications(notifications);
        expired.len()
    }

    /// 当前活跃数据会话数（用于运维监控和测试）。
    pub fn active_session_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.sessions.len()
    }

    /// 当前活跃的首次配对握手会话数（不含已经转为数据通道的会话）。
    pub fn active_pairing_session_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.sessions.values().filter(|session| session.pairing).count()
    }

    /// 当前在线已鉴权设备数（用于 `/healthz` 和运维指标，不含隐私数据）。
    pub fn online_device_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.connections.len()
    }

    /// 当前挂起未鉴权连接数（测试与监控使用）。
    pub fn pending_connection_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.pending_ips.len()
    }
}

fn decrement_ip_count(guard: &mut InnerState, peer_ip: &str) {
    if let Some(count) = guard.ip_connections.get_mut(peer_ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            guard.ip_connections.remove(peer_ip);
        }
    }
}

fn remove_session_locked(
    guard: &mut InnerState,
    session_id: &[u8; SESSION_ID_LEN],
) -> Option<RelayDataSession> {
    let sess = guard.sessions.remove(session_id)?;
    for cid in [sess.initiator_conn_id, sess.responder_conn_id] {
        if let Some(set) = guard.conn_sessions.get_mut(&cid) {
            set.remove(session_id);
            if set.is_empty() {
                guard.conn_sessions.remove(&cid);
            }
        }
    }
    Some(sess)
}

fn close_sessions_for_conn(
    guard: &mut InnerState,
    conn_id: u64,
    reason: RelayErrorCode,
    notifications: &mut Vec<(mpsc::Sender<ServerMessage>, ServerMessage)>,
) {
    let Some(session_ids) = guard.conn_sessions.remove(&conn_id) else {
        return;
    };
    for sid in session_ids {
        if let Some(sess) = guard.sessions.remove(&sid) {
            let other_conn = if sess.initiator_conn_id == conn_id {
                sess.responder_conn_id
            } else {
                sess.initiator_conn_id
            };
            if let Some(set) = guard.conn_sessions.get_mut(&other_conn) {
                set.remove(&sid);
                if set.is_empty() {
                    guard.conn_sessions.remove(&other_conn);
                }
            }
            if let Some(other) = guard.connections.get(&other_conn) {
                notifications.push((
                    other.outbound.clone(),
                    ServerMessage::SessionClosed {
                        session_id: sess.session_id_hex,
                        reason,
                    },
                ));
            }
        }
    }
}

/// 计算除 `exclude` 外所有处于配对模式的前缀（排序去重并截断到上限）。
fn pairing_peer_entries(
    guard: &InnerState,
    exclude: &str,
) -> Vec<(String, Option<String>)> {
    let mut peers: Vec<(String, Option<String>)> = guard
        .connections
        .values()
        .filter(|conn| conn.pairing_mode && conn.did_prefix != exclude)
        .map(|conn| (conn.did_prefix.clone(), conn.display_name.clone()))
        .collect();
    peers.sort_by(|a, b| a.0.cmp(&b.0));
    peers.dedup_by(|a, b| a.0 == b.0);
    peers.truncate(MAX_PAIRING_PEERS);
    peers
}

/// 向所有配对模式连接推送最新的配对在线前缀快照（仅在内容变化时推送）。
fn refresh_pairing_peers_locked(
    guard: &mut InnerState,
    notifications: &mut Vec<(mpsc::Sender<ServerMessage>, ServerMessage)>,
) {
    let targets: Vec<(
        u64,
        String,
        mpsc::Sender<ServerMessage>,
        Vec<String>,
        Vec<Option<String>>,
    )> = guard
        .connections
        .values()
        .filter(|conn| conn.pairing_mode)
        .map(|conn| {
            (
                conn.conn_id,
                conn.did_prefix.clone(),
                conn.outbound.clone(),
                conn.last_pairing_peers.clone(),
                conn.last_pairing_names.clone(),
            )
        })
        .collect();
    for (conn_id, did_prefix, outbound, last_sent, last_names) in targets {
        let entries = pairing_peer_entries(guard, &did_prefix);
        let peers: Vec<String> = entries.iter().map(|(prefix, _)| prefix.clone()).collect();
        let aligned: Vec<Option<String>> =
            entries.iter().map(|(_, name)| name.clone()).collect();
        // 全部无名称时省略 names，保持与旧服务器/旧客户端的紧凑格式一致。
        let names = if aligned.iter().any(|name| name.is_some()) {
            aligned
        } else {
            Vec::new()
        };
        if peers == last_sent && names == last_names {
            continue;
        }
        if let Some(conn) = guard.connections.get_mut(&conn_id) {
            conn.last_pairing_peers = peers.clone();
            conn.last_pairing_names = names.clone();
        }
        notifications.push((
            outbound,
            ServerMessage::PairingPeers { peers, names },
        ));
    }
}

/// 设备退出配对模式（或断线）时关闭其参与的所有配对数据会话，并通知对端。
fn close_pairing_sessions_for_conn_locked(
    guard: &mut InnerState,
    conn_id: u64,
    notifications: &mut Vec<(mpsc::Sender<ServerMessage>, ServerMessage)>,
) {
    let Some(session_ids) = guard.conn_sessions.get(&conn_id).cloned() else {
        return;
    };
    for sid in session_ids {
        let is_pairing = guard
            .sessions
            .get(&sid)
            .map(|sess| sess.pairing)
            .unwrap_or(false);
        if !is_pairing {
            continue;
        }
        let Some(sess) = remove_session_locked(guard, &sid) else {
            continue;
        };
        let other_conn = if sess.initiator_conn_id == conn_id {
            sess.responder_conn_id
        } else {
            sess.initiator_conn_id
        };
        if let Some(other) = guard.connections.get(&other_conn) {
            notifications.push((
                other.outbound.clone(),
                ServerMessage::SessionClosed {
                    session_id: sess.session_id_hex,
                    reason: RelayErrorCode::PeerUnavailable,
                },
            ));
        }
    }
}

/// 统计某连接参与的指定类型（配对/普通）活跃会话数。
fn count_sessions_for_conn_locked(guard: &InnerState, conn_id: u64, pairing: bool) -> usize {
    guard
        .conn_sessions
        .get(&conn_id)
        .map(|ids| {
            ids.iter()
                .filter(|sid| {
                    guard
                        .sessions
                        .get(*sid)
                        .map(|sess| sess.pairing == pairing)
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0)
}

fn dispatch_notifications(notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)>) {
    for (tx, msg) in notifications {
        // 非阻塞投递；若某慢客户端队列已满则跳过该条通知，避免阻塞整个服务端状态机。
        let _ = tx.try_send(msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dropcat_relay_proto::encode_session_id_hex;
    use std::time::Duration;

    fn test_config() -> RelayConfig {
        RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            heartbeat_interval_secs: 10,
            ttl_secs: 30,
            hello_timeout_secs: 5,
            max_connections_total: 6,
            max_connections_per_ip: 2,
            ..RelayConfig::default()
        }
    }

    fn hello(
        state: &RelayState,
        ip: &str,
        did: &str,
    ) -> (
        u64,
        mpsc::Receiver<ServerMessage>,
        mpsc::Receiver<Vec<u8>>,
    ) {
        hello_with_version(state, ip, did, RELAY_PROTOCOL_VERSION)
    }

    fn hello_with_version(
        state: &RelayState,
        ip: &str,
        did: &str,
        version: u16,
    ) -> (
        u64,
        mpsc::Receiver<ServerMessage>,
        mpsc::Receiver<Vec<u8>>,
    ) {
        let conn_id = state.try_reserve_connection(ip).unwrap();
        let (tx, rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (dtx, drx) = mpsc::channel(OUTBOUND_DATA_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                conn_id,
                version,
                did,
                None,
                tx,
                dtx,
                Instant::now(),
            )
            .unwrap();
        (conn_id, rx, drx)
    }

    fn drain(rx: &mut mpsc::Receiver<ServerMessage>) {
        while rx.try_recv().is_ok() {}
    }

    #[test]
    fn version_mismatch_and_per_ip_connection_limits() {
        let state = RelayState::new(test_config()).unwrap();
        let now = Instant::now();
        let conn_id = state.try_reserve_connection("10.0.0.9").unwrap();
        let (tx, _rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (dtx, _drx) = mpsc::channel(OUTBOUND_DATA_CHANNEL_CAPACITY);

        let bad_ver = state
            .authenticate_hello(
                conn_id,
                RELAY_PROTOCOL_VERSION + 1,
                "aaaaaaaaaaaaaaaa",
                None,
                tx,
                dtx,
                now,
            )
            .unwrap_err();
        assert_eq!(bad_ver.code, RelayErrorCode::VersionMismatch);

        state.release_pending_connection(conn_id);
        assert_eq!(state.online_device_count(), 0);
        assert_eq!(state.pending_connection_count(), 0);

        // 同一来源 IP 最多 2 个并发连接；第 3 个在 Hello 时被拒绝
        let (ip1, _, _) = hello(&state, "10.0.0.1", "1111111111111111");
        let (ip2, _, _) = hello(&state, "10.0.0.1", "2222222222222222");
        let third = state.try_reserve_connection("10.0.0.1").unwrap();
        let (tx3, _rx3) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (dtx3, _drx3) = mpsc::channel(OUTBOUND_DATA_CHANNEL_CAPACITY);
        let over_ip = state
            .authenticate_hello(
                third,
                RELAY_PROTOCOL_VERSION,
                "3333333333333333",
                None,
                tx3,
                dtx3,
                now,
            )
            .unwrap_err();
        assert_eq!(over_ip.code, RelayErrorCode::ConnectionLimitExceeded);
        state.release_pending_connection(third);

        // 其它 IP 不受影响；断开后释放该 IP 的槽位
        let _other_ip = hello(&state, "10.0.0.2", "4444444444444444");
        state.disconnect(ip1);
        let _reused = hello(&state, "10.0.0.1", "1111111111111111");
        state.disconnect(ip2);
    }

    #[test]
    fn mutual_subscription_required_and_unpaired_invisible() {
        let state = RelayState::new(test_config()).unwrap();
        let now = Instant::now();

        let (id_a, mut rx_a, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
        let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
        let (_id_stranger, mut rx_s, _) = hello(&state, "10.0.0.3", "cccccccccccccccc");

        // A 单向订阅 B 和 stranger；B 尚未订阅 A → 无人收到 PeerCandidates
        let reg_a = state
            .register(
                id_a,
                vec![
                    "bbbbbbbbbbbbbbbb".to_string(),
                    "cccccccccccccccc".to_string(),
                ],
                vec![CandidateEndpoint::lan("192.168.1.10:47890".parse().unwrap())],
                false,
                now,
            )
            .unwrap();
        assert_eq!(
            reg_a.ack,
            ServerMessage::RegisterAck {
                active_subscriptions: 2,
                matched_peers: 0
            }
        );
        assert!(rx_a.try_recv().is_err());
        assert!(rx_b.try_recv().is_err());
        assert!(rx_s.try_recv().is_err());

        // B 订阅 A → A 和 B 互相收到候选；stranger 始终不可见
        let reg_b = state
            .register(
                id_b,
                vec!["aaaaaaaaaaaaaaaa".to_string()],
                vec![CandidateEndpoint::lan("192.168.2.20:47890".parse().unwrap())],
                false,
                now,
            )
            .unwrap();
        assert_eq!(
            reg_b.ack,
            ServerMessage::RegisterAck {
                active_subscriptions: 1,
                matched_peers: 1
            }
        );

        let push_to_b = rx_b.try_recv().unwrap();
        assert_eq!(
            push_to_b,
            ServerMessage::PeerCandidates {
                did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
                candidates: vec![CandidateEndpoint::lan("192.168.1.10:47890".parse().unwrap())],
                observed_ip: None,
            }
        );
        let push_to_a = rx_a.try_recv().unwrap();
        assert_eq!(
            push_to_a,
            ServerMessage::PeerCandidates {
                did_prefix: "bbbbbbbbbbbbbbbb".to_string(),
                candidates: vec![CandidateEndpoint::lan("192.168.2.20:47890".parse().unwrap())],
                observed_ip: None,
            }
        );
        assert!(rx_s.try_recv().is_err());

        // B 断开后，A 收到 PeerOffline
        state.disconnect(id_b);
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::PeerOffline {
                did_prefix: "bbbbbbbbbbbbbbbb".to_string()
            }
        );
    }

    #[test]
    fn ttl_expiry_and_global_connection_limits() {
        let state = RelayState::new(test_config()).unwrap();
        let t0 = Instant::now();

        let (id1, mut rx1, _) = hello(&state, "10.0.0.1", "1111111111111111");
        let (id2, _rx2, _) = hello(&state, "10.0.0.2", "2222222222222222");

        // 1 和 2 互相订阅
        state
            .register(id1, vec!["2222222222222222".to_string()], vec![], false, t0)
            .unwrap();
        state
            .register(id2, vec!["1111111111111111".to_string()], vec![], false, t0)
            .unwrap();
        let _ = rx1.try_recv(); // 消费 PeerCandidates

        // 在 t0 + 25s 仅刷新 id1 心跳，id2 保持沉默
        let t1 = t0 + Duration::from_secs(25);
        state.handle_ping(id1, 1000, t1).unwrap();

        // 在 t0 + 31s 清理：id2 超时（31s > 30s），id1 存活（6s <= 30s）
        let t2 = t0 + Duration::from_secs(31);
        assert_eq!(state.prune_expired(t2), 1);
        assert_eq!(state.online_device_count(), 1);
        assert_eq!(
            rx1.try_recv().unwrap(),
            ServerMessage::PeerOffline {
                did_prefix: "2222222222222222".to_string()
            }
        );

        // 全局上限 max_connections_total = 6：已在线 1 个，最多还能预占 5 个
        let mut reserved = 0;
        while state.try_reserve_connection("10.9.0.1").is_ok() {
            reserved += 1;
        }
        assert_eq!(reserved, 5);
    }

    fn setup_pair(
        cfg: RelayConfig,
    ) -> (
        RelayState,
        u64,
        mpsc::Receiver<ServerMessage>,
        mpsc::Receiver<Vec<u8>>,
        u64,
        mpsc::Receiver<ServerMessage>,
        mpsc::Receiver<Vec<u8>>,
        u64,
        mpsc::Receiver<ServerMessage>,
        mpsc::Receiver<Vec<u8>>,
    ) {
        let state = RelayState::new(cfg).unwrap();
        let now = Instant::now();

        let (id_a, rx_a, drx_a) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
        let (id_b, rx_b, drx_b) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
        let (id_c, rx_c, drx_c) = hello(&state, "10.0.0.3", "cccccccccccccccc");

        state
            .register(id_a, vec!["bbbbbbbbbbbbbbbb".to_string()], vec![], false, now)
            .unwrap();
        state
            .register(id_b, vec!["aaaaaaaaaaaaaaaa".to_string()], vec![], false, now)
            .unwrap();

        (
            state, id_a, rx_a, drx_a, id_b, rx_b, drx_b, id_c, rx_c, drx_c,
        )
    }

    #[test]
    fn session_hijack_and_disconnect_cleanup() {
        let mut cfg = test_config();
        cfg.max_connections_total = 8;
        cfg.max_connections_per_ip = 4;
        let (state, id_a, mut rx_a, mut drx_a, id_b, mut rx_b, mut drx_b, id_c, _rx_c, _drx_c) =
            setup_pair(cfg);
        let now = Instant::now();
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}

        let sid_bytes = [0x42u8; SESSION_ID_LEN];
        let sid_hex = encode_session_id_hex(&sid_bytes);

        // C 未与 A 互相订阅，不能向 A 发起会话；B 未与 C 互订也不行
        let err_unpaired = state
            .offer_session(id_c, &sid_hex, "aaaaaaaaaaaaaaaa", false, now)
            .unwrap_err();
        assert_eq!(err_unpaired.code, RelayErrorCode::PeerUnavailable);

        // A -> B 发起会话
        state
            .offer_session(id_a, &sid_hex, "bbbbbbbbbbbbbbbb", false, now)
            .unwrap();
        assert_eq!(
            rx_b.try_recv().unwrap(),
            ServerMessage::SessionIncoming {
                session_id: sid_hex.clone(),
                peer_did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
                pairing: false,
            }
        );

        // 第三方 C 企图劫持应答 -> 拒绝
        let err_hijack_ans = state
            .answer_session(id_c, &sid_hex, true, None)
            .unwrap_err();
        assert_eq!(err_hijack_ans.code, RelayErrorCode::ProtocolViolation);

        // 发起方 A 企图自答 -> 拒绝
        let err_self_ans = state
            .answer_session(id_a, &sid_hex, true, None)
            .unwrap_err();
        assert_eq!(err_self_ans.code, RelayErrorCode::ProtocolViolation);

        // 会话尚未 Ready 前发二进制帧 -> 拒绝
        let frame_ab = BinaryDataFrame {
            session_id: sid_bytes,
            payload: b"hello".to_vec(),
        }
        .encode()
        .unwrap();
        assert_eq!(
            state
                .forward_binary_frame(id_a, &frame_ab, now)
                .unwrap_err()
                .code,
            RelayErrorCode::ProtocolViolation
        );

        // B 同意建立会话 -> 双方收到 SessionReady
        state.answer_session(id_b, &sid_hex, true, None).unwrap();
        assert!(matches!(
            rx_a.try_recv().unwrap(),
            ServerMessage::SessionReady { .. }
        ));
        assert!(matches!(
            rx_b.try_recv().unwrap(),
            ServerMessage::SessionReady { .. }
        ));

        // 第三方 C 伪造 session_id 注入数据帧 -> 拒绝（防会话劫持）
        let err_hijack_data = state.forward_binary_frame(id_c, &frame_ab, now).unwrap_err();
        assert_eq!(err_hijack_data.code, RelayErrorCode::ProtocolViolation);

        // A <-> B 透明转发双向数据成功
        state.forward_binary_frame(id_a, &frame_ab, now).unwrap();
        assert_eq!(drx_b.try_recv().unwrap(), frame_ab);

        let frame_ba = BinaryDataFrame {
            session_id: sid_bytes,
            payload: b"world".to_vec(),
        }
        .encode()
        .unwrap();
        state.forward_binary_frame(id_b, &frame_ba, now).unwrap();
        assert_eq!(drx_a.try_recv().unwrap(), frame_ba);

        // B 断线后会话被清理，A 收到 SessionClosed
        state.disconnect(id_b);
        assert_eq!(state.active_session_count(), 0);
        let mut closed_seen = false;
        while let Ok(msg) = rx_a.try_recv() {
            if matches!(msg, ServerMessage::SessionClosed { .. }) {
                closed_seen = true;
            }
        }
        assert!(closed_seen);
    }

    #[test]
    fn budget_rate_limit_and_concurrent_session_limits() {
        let cfg = RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            max_connections_total: 8,
            max_connections_per_ip: 4,
            max_sessions_per_device: 1,
            session_budget_bytes: 10,
            daily_budget_bytes_per_device: 15,
            max_bytes_per_sec_per_device: 8,
            ..RelayConfig::default()
        };
        let (state, id_a, mut rx_a, _drx_a, id_b, mut rx_b, _drx_b, _id_c, _rx_c, _drx_c) =
            setup_pair(cfg);
        let now = Instant::now();
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}

        let sid1 = [0x01u8; SESSION_ID_LEN];
        let sid1_hex = encode_session_id_hex(&sid1);
        state
            .offer_session(id_a, &sid1_hex, "bbbbbbbbbbbbbbbb", false, now)
            .unwrap();
        state.answer_session(id_b, &sid1_hex, true, None).unwrap();
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}

        // 并发会话上限 max_sessions_per_device = 1 -> 第二条会话被 RateLimited 拒绝
        let sid2 = [0x02u8; SESSION_ID_LEN];
        let err_conc = state
            .offer_session(id_a, &encode_session_id_hex(&sid2), "bbbbbbbbbbbbbbbb", false, now)
            .unwrap_err();
        assert_eq!(err_conc.code, RelayErrorCode::RateLimited);

        // 发送 6 字节 OK（速率限制 8 B/s），再发送 4 字节在同一秒触发速率超限（6+4 > 8）并关闭会话
        let f6 = BinaryDataFrame {
            session_id: sid1,
            payload: vec![1u8; 6],
        }
        .encode()
        .unwrap();
        state.forward_binary_frame(id_a, &f6, now).unwrap();

        let f4 = BinaryDataFrame {
            session_id: sid1,
            payload: vec![2u8; 4],
        }
        .encode()
        .unwrap();
        let err_rate = state.forward_binary_frame(id_a, &f4, now).unwrap_err();
        assert_eq!(err_rate.code, RelayErrorCode::RateLimited);
        assert_eq!(state.active_session_count(), 0);
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::SessionClosed {
                session_id: sid1_hex,
                reason: RelayErrorCode::RateLimited,
            }
        );

        // 1 秒之后另开会话测试会话/日预算耗尽（还剩 15 - 6 = 9 字节日预算，会话上限 10）
        let t_next = now + Duration::from_secs(2);
        let sid3 = [0x03u8; SESSION_ID_LEN];
        let sid3_hex = encode_session_id_hex(&sid3);
        state
            .offer_session(id_a, &sid3_hex, "bbbbbbbbbbbbbbbb", false, t_next)
            .unwrap();
        state.answer_session(id_b, &sid3_hex, true, None).unwrap();
        while rx_a.try_recv().is_ok() {}

        // 一次发 8 字节 OK，再在 2 秒后发 2 字节使累计 6 + 8 + 2 = 16 > 15（日预算耗尽）
        let f8 = BinaryDataFrame {
            session_id: sid3,
            payload: vec![3u8; 8],
        }
        .encode()
        .unwrap();
        state.forward_binary_frame(id_a, &f8, t_next).unwrap();

        let t_next2 = t_next + Duration::from_secs(2);
        let f2 = BinaryDataFrame {
            session_id: sid3,
            payload: vec![4u8; 2],
        }
        .encode()
        .unwrap();
        let err_budget = state.forward_binary_frame(id_a, &f2, t_next2).unwrap_err();
        assert_eq!(err_budget.code, RelayErrorCode::BudgetExceeded);
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::SessionClosed {
                session_id: sid3_hex,
                reason: RelayErrorCode::BudgetExceeded,
            }
        );
    }

    #[test]
    fn same_device_reconnect_supersedes_old_connection_and_releases_ip_slot() {
        let mut cfg = test_config();
        cfg.max_connections_per_ip = 1;
        let state = RelayState::new(cfg).unwrap();

        let (old_id, mut old_rx, _) = hello(&state, "10.0.0.5", "dddddddddddddddd");
        assert_eq!(state.online_device_count(), 1);

        // 同设备新连接允许接管旧连接（即使该 IP 槽位已满）
        let (new_id, _new_rx, _) = hello(&state, "10.0.0.5", "dddddddddddddddd");
        assert_ne!(old_id, new_id);
        assert_eq!(state.online_device_count(), 1);

        // 旧连接收到被取代的错误通知（队列中可能先有其它通知，仅检查包含 Error）
        let notifications: Vec<_> = std::iter::from_fn(|| old_rx.try_recv().ok()).collect();
        assert!(notifications.iter().any(|m| matches!(
            m,
            ServerMessage::Error {
                code: RelayErrorCode::ProtocolViolation,
                ..
            }
        )));

        // 新连接占用该 IP 的唯一槽位：再建同 IP 连接在 Hello 时仍应被拒绝，其它 IP 不受影响
        let blocked = state.try_reserve_connection("10.0.0.5").unwrap();
        let (tx, _rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (dtx, _drx) = mpsc::channel(OUTBOUND_DATA_CHANNEL_CAPACITY);
        assert_eq!(
            state
                .authenticate_hello(
                    blocked,
                    RELAY_PROTOCOL_VERSION,
                    "eeeeeeeeeeeeeeee",
                    None,
                    tx,
                    dtx,
                    Instant::now(),
                )
                .unwrap_err()
                .code,
            RelayErrorCode::ConnectionLimitExceeded
        );
        state.release_pending_connection(blocked);
        let _other = state.try_reserve_connection("10.0.0.6").unwrap();
    }

    #[test]
    fn pairing_mode_visibility_updates_only_pairing_connections() {
        let mut cfg = test_config();
        cfg.max_connections_total = 8;
        cfg.max_connections_per_ip = 4;
        let state = RelayState::new(cfg).unwrap();
        let now = Instant::now();

        let (id_a, mut rx_a, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
        let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
        let (_id_c, mut rx_c, _) = hello(&state, "10.0.0.3", "cccccccccccccccc");

        // A 单独进入配对模式：列表为空，不推送。
        state
            .register_with_name(id_a, vec![], vec![], true, Some("A 的名字".into()), now)
            .unwrap();
        assert!(rx_a.try_recv().is_err());

        // B 也进入配对模式：A/B 各自收到对方前缀的全量列表；C 不在配对模式，收不到任何内容。
        state
            .register_with_name(id_b, vec![], vec![], true, Some("B 的名字".into()), now)
            .unwrap();
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::PairingPeers {
                peers: vec!["bbbbbbbbbbbbbbbb".to_string()],
                names: vec![Some("B 的名字".to_string())],
            }
        );
        assert_eq!(
            rx_b.try_recv().unwrap(),
            ServerMessage::PairingPeers {
                peers: vec!["aaaaaaaaaaaaaaaa".to_string()],
                names: vec![Some("A 的名字".to_string())],
            }
        );
        assert!(rx_c.try_recv().is_err());
        drain(&mut rx_a);
        drain(&mut rx_b);

        // B 退出配对模式：A 的列表清空；B 不再收到配对推送。
        state
            .register(id_b, vec![], vec![], false, now)
            .unwrap();
        let mut a_msgs = Vec::new();
        while let Ok(msg) = rx_a.try_recv() {
            a_msgs.push(msg);
        }
        assert!(a_msgs.contains(&ServerMessage::PairingPeers { peers: vec![], names: vec![] }));
        assert!(rx_b.try_recv().is_err());

        // 重新进入配对模式：A 应再次收到 [B]（即使上次退出前缓存过相同列表）。
        state
            .register_with_name(id_b, vec![], vec![], true, Some("B 的名字".into()), now)
            .unwrap();
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::PairingPeers {
                peers: vec!["bbbbbbbbbbbbbbbb".to_string()],
                names: vec![Some("B 的名字".to_string())],
            }
        );
        drain(&mut rx_a);
        state.disconnect(id_b);
        assert_eq!(
            rx_a.try_recv().unwrap(),
            ServerMessage::PairingPeers { peers: vec![], names: vec![] }
        );
        assert!(rx_c.try_recv().is_err());
    }

    #[test]
    fn pairing_offer_requires_both_sides_in_v2_pairing_mode() {
        let now = Instant::now();

        // 1) 双方 v2 + 配对模式：允许，且目标收到 pairing = true。
        {
            let state = RelayState::new(test_config()).unwrap();
            let (id_a, mut rx_a, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
            let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
            state.register(id_a, vec![], vec![], true, now).unwrap();
            state.register(id_b, vec![], vec![], true, now).unwrap();
            drain(&mut rx_a);
            drain(&mut rx_b);
            let sid_hex = encode_session_id_hex(&[0x51; SESSION_ID_LEN]);
            state
                .offer_session(id_a, &sid_hex, "bbbbbbbbbbbbbbbb", true, now)
                .unwrap();
            assert_eq!(
                rx_b.try_recv().unwrap(),
                ServerMessage::SessionIncoming {
                    session_id: sid_hex,
                    peer_did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
                    pairing: true,
                }
            );
        }

        // 2) 发起方未处于配对模式：拒绝。
        {
            let state = RelayState::new(test_config()).unwrap();
            let (id_a, _, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
            let (id_b, _, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
            state.register(id_a, vec![], vec![], false, now).unwrap();
            state.register(id_b, vec![], vec![], true, now).unwrap();
            let err = state
                .offer_session(
                    id_a,
                    &encode_session_id_hex(&[0x52; SESSION_ID_LEN]),
                    "bbbbbbbbbbbbbbbb",
                    true,
                    now,
                )
                .unwrap_err();
            assert_eq!(err.code, RelayErrorCode::PeerUnavailable);
        }

        // 3) 目标未处于配对模式：拒绝。
        {
            let state = RelayState::new(test_config()).unwrap();
            let (id_a, _, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
            let (id_b, _, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
            state.register(id_a, vec![], vec![], true, now).unwrap();
            state.register(id_b, vec![], vec![], false, now).unwrap();
            let err = state
                .offer_session(
                    id_a,
                    &encode_session_id_hex(&[0x53; SESSION_ID_LEN]),
                    "bbbbbbbbbbbbbbbb",
                    true,
                    now,
                )
                .unwrap_err();
            assert_eq!(err.code, RelayErrorCode::PeerUnavailable);
        }

        // 4) v1 连接即使显式声明 pairing_mode 也不具备配对能力，且收不到 PairingPeers。
        {
            let state = RelayState::new(test_config()).unwrap();
            let (id_v1, mut rx_v1, _) =
                hello_with_version(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa", 1);
            let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
            state
                .register(id_v1, vec![], vec![], true, now)
                .unwrap();
            state.register(id_b, vec![], vec![], true, now).unwrap();
            assert!(rx_v1.try_recv().is_err());
            // v2 连接也不会看到 v1 设备（列表未变化，不推送）。
            assert!(rx_b.try_recv().is_err());
            drain(&mut rx_b);
            let err = state
                .offer_session(
                    id_v1,
                    &encode_session_id_hex(&[0x54; SESSION_ID_LEN]),
                    "bbbbbbbbbbbbbbbb",
                    true,
                    now,
                )
                .unwrap_err();
            assert_eq!(err.code, RelayErrorCode::PeerUnavailable);
            // 反向：v2 配对模式设备也不能向 v1 发起配对会话。
            let err = state
                .offer_session(
                    id_b,
                    &encode_session_id_hex(&[0x55; SESSION_ID_LEN]),
                    "aaaaaaaaaaaaaaaa",
                    true,
                    now,
                )
                .unwrap_err();
            assert_eq!(err.code, RelayErrorCode::PeerUnavailable);
        }
    }

    #[test]
    fn pairing_session_rate_concurrency_and_byte_budget_limits() {
        let cfg = RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            max_connections_total: 8,
            max_connections_per_ip: 4,
            max_pairing_sessions_per_device: 1,
            pairing_session_max_bytes: 10,
            pairing_offer_min_interval_ms: 5_000,
            daily_budget_bytes_per_device: 1024,
            max_bytes_per_sec_per_device: 1024,
            ..RelayConfig::default()
        };
        let state = RelayState::new(cfg).unwrap();
        let now = Instant::now();

        let (id_a, mut rx_a, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
        let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
        state.register(id_a, vec![], vec![], true, now).unwrap();
        state.register(id_b, vec![], vec![], true, now).unwrap();
        drain(&mut rx_a);
        drain(&mut rx_b);

        // 第一次发起成功。
        let sid1 = [0x61u8; SESSION_ID_LEN];
        let sid1_hex = encode_session_id_hex(&sid1);
        state
            .offer_session(id_a, &sid1_hex, "bbbbbbbbbbbbbbbb", true, now)
            .unwrap();
        // 间隔内再次发起 -> RateLimited。
        let err = state
            .offer_session(
                id_a,
                &encode_session_id_hex(&[0x62; SESSION_ID_LEN]),
                "bbbbbbbbbbbbbbbb",
                true,
                now,
            )
            .unwrap_err();
        assert_eq!(err.code, RelayErrorCode::RateLimited);

        // 间隔过后，第一条仍在进行 -> 每设备配对并发上限 RateLimited。
        let later = now + Duration::from_secs(6);
        let err = state
            .offer_session(
                id_a,
                &encode_session_id_hex(&[0x63; SESSION_ID_LEN]),
                "bbbbbbbbbbbbbbbb",
                true,
                later,
            )
            .unwrap_err();
        assert_eq!(err.code, RelayErrorCode::RateLimited);

        // answer 后发送超过配对字节上限（10 字节）的数据 -> BudgetExceeded 并关闭会话。
        state.answer_session(id_b, &sid1_hex, true, None).unwrap();
        drain(&mut rx_a);
        drain(&mut rx_b);
        let frame = BinaryDataFrame {
            session_id: sid1,
            payload: vec![7u8; 11],
        }
        .encode()
        .unwrap();
        let err = state
            .forward_binary_frame(id_a, &frame, later)
            .unwrap_err();
        assert_eq!(err.code, RelayErrorCode::BudgetExceeded);
        assert_eq!(state.active_session_count(), 0);
        assert!(std::iter::from_fn(|| rx_a.try_recv().ok()).any(|m| matches!(
            m,
            ServerMessage::SessionClosed {
                reason: RelayErrorCode::BudgetExceeded,
                ..
            }
        )));
    }

    #[test]
    fn target_leaving_pairing_mode_closes_pairing_session() {
        let mut cfg = test_config();
        cfg.max_connections_total = 8;
        cfg.max_connections_per_ip = 4;
        let state = RelayState::new(cfg).unwrap();
        let now = Instant::now();

        let (id_a, mut rx_a, _) = hello(&state, "10.0.0.1", "aaaaaaaaaaaaaaaa");
        let (id_b, mut rx_b, _) = hello(&state, "10.0.0.2", "bbbbbbbbbbbbbbbb");
        state.register(id_a, vec![], vec![], true, now).unwrap();
        state.register(id_b, vec![], vec![], true, now).unwrap();
        drain(&mut rx_a);
        drain(&mut rx_b);

        let sid_hex = encode_session_id_hex(&[0x71; SESSION_ID_LEN]);
        state
            .offer_session(id_a, &sid_hex, "bbbbbbbbbbbbbbbb", true, now)
            .unwrap();
        state.answer_session(id_b, &sid_hex, true, None).unwrap();
        assert_eq!(state.active_session_count(), 1);

        drain(&mut rx_a);
        // 目标退出配对模式 -> 发起方收到 SessionClosed(PeerUnavailable)，会话清理。
        state
            .register(id_b, vec![], vec![], false, now)
            .unwrap();
        assert_eq!(state.active_session_count(), 0);
        assert!(std::iter::from_fn(|| rx_a.try_recv().ok()).any(|m| matches!(
            m,
            ServerMessage::SessionClosed {
                reason: RelayErrorCode::PeerUnavailable,
                ..
            }
        )));
    }
}
