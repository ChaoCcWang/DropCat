use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use dropcat_relay_proto::{
    validate_did_prefix, CandidateEndpoint, RelayErrorCode, ServerMessage,
    MAX_CANDIDATES_PER_DEVICE, MAX_SUBSCRIBED_PEERS, RELAY_PROTOCOL_VERSION,
};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;

use crate::config::RelayConfig;

/// 每个连接的有界出站队列长度，防止慢客户端耗尽服务端内存。
pub const OUTBOUND_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSuccess {
    pub conn_id: u64,
    pub did_prefix: String,
    pub token_index: usize,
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

struct DeviceConnection {
    conn_id: u64,
    token_index: usize,
    did_prefix: String,
    subscribed_peers: HashSet<String>,
    candidates: Vec<CandidateEndpoint>,
    observed_ip: Option<String>,
    last_seen: Instant,
    outbound: mpsc::Sender<ServerMessage>,
}

struct InnerState {
    /// 尚未完成 Hello 的挂起连接数，计入全局连接上限。
    pending_connections: usize,
    /// 在线已鉴权连接：`conn_id -> DeviceConnection`。
    connections: HashMap<u64, DeviceConnection>,
    /// `did_prefix -> conn_id` 的唯一在线索引。
    did_to_conn: HashMap<String, u64>,
    /// 每个访问令牌当前的活跃连接数。
    token_connections: HashMap<usize, usize>,
    /// 每个 `(token_index, did_prefix)` 当日已使用字节数（内存态，重启清零）。
    used_bytes_today: HashMap<(usize, String), u64>,
}

/// 纯内存态 Relay 信令状态机；无数据库、无落盘，进程重启即清空。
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
                pending_connections: 0,
                connections: HashMap::new(),
                did_to_conn: HashMap::new(),
                token_connections: HashMap::new(),
                used_bytes_today: HashMap::new(),
            }),
        })
    }

    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// 新建 TCP/WS 连接时先申请连接槽位，超限时立即拒绝。
    pub fn try_reserve_connection(&self) -> Result<u64, StateError> {
        let mut guard = self.inner.lock().expect("relay state mutex poisoned");
        let total = guard.pending_connections + guard.connections.len();
        if total >= self.config.max_connections_total {
            return Err(StateError::new(
                RelayErrorCode::ConnectionLimitExceeded,
                "relay server connection limit reached",
            ));
        }
        guard.pending_connections += 1;
        Ok(self.next_conn_id.fetch_add(1, Ordering::Relaxed))
    }

    /// 挂起连接（未通过 Hello）关闭时释放槽位。
    pub fn release_pending_connection(&self) {
        let mut guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.pending_connections = guard.pending_connections.saturating_sub(1);
    }

    /// 常量时间校验访问令牌；不记录明文令牌。
    fn verify_token(&self, candidate: &str) -> Option<usize> {
        let cand_bytes = candidate.as_bytes();
        let mut matched: Option<usize> = None;
        for (idx, configured) in self.config.tokens.iter().enumerate() {
            let conf_bytes = configured.as_bytes();
            if cand_bytes.len() == conf_bytes.len() && bool::from(cand_bytes.ct_eq(conf_bytes)) {
                matched = Some(idx);
            }
        }
        matched
    }

    /// 处理首帧 `Hello`：版本协商、常量时间令牌鉴权、每令牌并发上限检查及 `did_prefix` 绑定。
    pub fn authenticate_hello(
        &self,
        conn_id: u64,
        version: u16,
        token: &str,
        did_prefix: &str,
        observed_ip: Option<String>,
        outbound: mpsc::Sender<ServerMessage>,
        now: Instant,
    ) -> Result<AuthSuccess, StateError> {
        if version != RELAY_PROTOCOL_VERSION {
            return Err(StateError::new(
                RelayErrorCode::VersionMismatch,
                format!("unsupported relay protocol version {version}, expected {RELAY_PROTOCOL_VERSION}"),
            ));
        }
        if let Err(err) = validate_did_prefix(did_prefix) {
            return Err(StateError::new(RelayErrorCode::InvalidFrame, err.to_string()));
        }
        let Some(token_index) = self.verify_token(token) else {
            return Err(StateError::new(
                RelayErrorCode::Unauthorized,
                "invalid relay access token",
            ));
        };

        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        let used_bytes_today;

        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");

            // 检查同 did_prefix 是否有旧连接正在线（重连接管）
            let existing_same_did = guard.did_to_conn.get(did_prefix).copied();
            let replaces_same_token = existing_same_did
                .and_then(|old_id| guard.connections.get(&old_id))
                .map(|old| old.token_index == token_index)
                .unwrap_or(false);

            let active_for_token = guard
                .token_connections
                .get(&token_index)
                .copied()
                .unwrap_or(0);
            if !replaces_same_token && active_for_token >= self.config.max_connections_per_token {
                return Err(StateError::new(
                    RelayErrorCode::ConnectionLimitExceeded,
                    "per-token concurrent connection limit exceeded",
                ));
            }

            // 如果旧连接存在，先将其摘除并通知旧连接被接管
            if let Some(old_id) = existing_same_did {
                if let Some(old_entry) = guard.connections.remove(&old_id) {
                    if let Some(cnt) = guard.token_connections.get_mut(&old_entry.token_index) {
                        *cnt = cnt.saturating_sub(1);
                    }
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

            // pending -> active 转换
            guard.pending_connections = guard.pending_connections.saturating_sub(1);
            *guard.token_connections.entry(token_index).or_insert(0) += 1;

            let stored_observed_ip = if self.config.expose_observed_ip {
                observed_ip
            } else {
                None
            };
            guard.did_to_conn.insert(did_prefix.to_string(), conn_id);
            guard.connections.insert(
                conn_id,
                DeviceConnection {
                    conn_id,
                    token_index,
                    did_prefix: did_prefix.to_string(),
                    subscribed_peers: HashSet::new(),
                    candidates: Vec::new(),
                    observed_ip: stored_observed_ip,
                    last_seen: now,
                    outbound,
                },
            );

            used_bytes_today = guard
                .used_bytes_today
                .get(&(token_index, did_prefix.to_string()))
                .copied()
                .unwrap_or(0);
        }

        dispatch_notifications(notifications);

        Ok(AuthSuccess {
            conn_id,
            did_prefix: did_prefix.to_string(),
            token_index,
            hello_ack: ServerMessage::HelloAck {
                version: RELAY_PROTOCOL_VERSION,
                heartbeat_interval_secs: self.config.heartbeat_interval_secs,
                ttl_secs: self.config.ttl_secs,
                daily_budget_bytes: self.config.daily_budget_bytes_per_device,
                used_bytes_today,
            },
        })
    }

    /// 处理 `Register`：更新本设备的订阅集合和候选地址，并按「双向互相订阅」规则撮合推送。
    pub fn register(
        &self,
        conn_id: u64,
        subscribed_peers: Vec<String>,
        candidates: Vec<CandidateEndpoint>,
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
                me.last_seen = now;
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
        let key = (entry.token_index, entry.did_prefix.clone());
        let used_bytes_today = guard.used_bytes_today.get(&key).copied().unwrap_or(0);
        Ok(ServerMessage::Pong {
            ts_ms,
            used_bytes_today,
            daily_budget_bytes: self.config.daily_budget_bytes_per_device,
        })
    }

    /// 连接断开时清理内存态并向互相匹配的对端广播 `PeerOffline`。
    pub fn disconnect(&self, conn_id: u64) {
        let mut notifications: Vec<(mpsc::Sender<ServerMessage>, ServerMessage)> = Vec::new();
        {
            let mut guard = self.inner.lock().expect("relay state mutex poisoned");
            let Some(removed) = guard.connections.remove(&conn_id) else {
                return;
            };
            if guard.did_to_conn.get(&removed.did_prefix).copied() == Some(conn_id) {
                guard.did_to_conn.remove(&removed.did_prefix);
            }
            if let Some(cnt) = guard.token_connections.get_mut(&removed.token_index) {
                *cnt = cnt.saturating_sub(1);
            }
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
        count
    }

    /// 当前在线已鉴权设备数（用于 `/healthz` 和运维指标，不含隐私数据）。
    pub fn online_device_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.connections.len()
    }

    /// 当前挂起未鉴权连接数（测试与监控使用）。
    pub fn pending_connection_count(&self) -> usize {
        let guard = self.inner.lock().expect("relay state mutex poisoned");
        guard.pending_connections
    }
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
    use std::time::Duration;

    fn test_config() -> RelayConfig {
        RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            tokens: vec!["tok-alpha".to_string(), "tok-beta".to_string()],
            heartbeat_interval_secs: 10,
            ttl_secs: 30,
            hello_timeout_secs: 5,
            max_connections_total: 4,
            max_connections_per_token: 2,
            ..RelayConfig::default()
        }
    }

    #[test]
    fn auth_failure_and_version_mismatch() {
        let state = RelayState::new(test_config()).unwrap();
        let now = Instant::now();
        let conn_id = state.try_reserve_connection().unwrap();
        let (tx, _rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);

        let bad_token = state
            .authenticate_hello(
                conn_id,
                RELAY_PROTOCOL_VERSION,
                "wrong-token",
                "aaaaaaaaaaaaaaaa",
                None,
                tx.clone(),
                now,
            )
            .unwrap_err();
        assert_eq!(bad_token.code, RelayErrorCode::Unauthorized);

        let bad_ver = state
            .authenticate_hello(
                conn_id,
                RELAY_PROTOCOL_VERSION + 1,
                "tok-alpha",
                "aaaaaaaaaaaaaaaa",
                None,
                tx,
                now,
            )
            .unwrap_err();
        assert_eq!(bad_ver.code, RelayErrorCode::VersionMismatch);

        state.release_pending_connection();
        assert_eq!(state.online_device_count(), 0);
        assert_eq!(state.pending_connection_count(), 0);
    }

    #[test]
    fn mutual_subscription_required_and_unpaired_invisible() {
        let state = RelayState::new(test_config()).unwrap();
        let now = Instant::now();

        let id_a = state.try_reserve_connection().unwrap();
        let (tx_a, mut rx_a) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                id_a,
                RELAY_PROTOCOL_VERSION,
                "tok-alpha",
                "aaaaaaaaaaaaaaaa",
                None,
                tx_a,
                now,
            )
            .unwrap();

        let id_b = state.try_reserve_connection().unwrap();
        let (tx_b, mut rx_b) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                id_b,
                RELAY_PROTOCOL_VERSION,
                "tok-beta", // 令牌轮换场景：不同有效 token 也可互配
                "bbbbbbbbbbbbbbbb",
                None,
                tx_b,
                now,
            )
            .unwrap();

        let id_stranger = state.try_reserve_connection().unwrap();
        let (tx_s, mut rx_s) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                id_stranger,
                RELAY_PROTOCOL_VERSION,
                "tok-alpha",
                "cccccccccccccccc",
                None,
                tx_s,
                now,
            )
            .unwrap();

        // A 单向订阅 B 和 stranger；B 尚未订阅 A → 无人收到 PeerCandidates
        let reg_a = state
            .register(
                id_a,
                vec![
                    "bbbbbbbbbbbbbbbb".to_string(),
                    "cccccccccccccccc".to_string(),
                ],
                vec![CandidateEndpoint::lan("192.168.1.10:47890".parse().unwrap())],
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
    fn ttl_expiry_and_connection_limits() {
        let state = RelayState::new(test_config()).unwrap();
        let t0 = Instant::now();

        // tok-alpha 最多 2 个并发连接
        let id1 = state.try_reserve_connection().unwrap();
        let (tx1, mut rx1) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                id1,
                RELAY_PROTOCOL_VERSION,
                "tok-alpha",
                "1111111111111111",
                None,
                tx1,
                t0,
            )
            .unwrap();

        let id2 = state.try_reserve_connection().unwrap();
        let (tx2, _rx2) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        state
            .authenticate_hello(
                id2,
                RELAY_PROTOCOL_VERSION,
                "tok-alpha",
                "2222222222222222",
                None,
                tx2,
                t0,
            )
            .unwrap();

        // 第 3 个使用 tok-alpha 的不同设备应被 per-token 限制拒绝
        let id3 = state.try_reserve_connection().unwrap();
        let (tx3, _rx3) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let err = state
            .authenticate_hello(
                id3,
                RELAY_PROTOCOL_VERSION,
                "tok-alpha",
                "3333333333333333",
                None,
                tx3,
                t0,
            )
            .unwrap_err();
        assert_eq!(err.code, RelayErrorCode::ConnectionLimitExceeded);
        state.release_pending_connection();

        // 1 和 2 互相订阅
        state
            .register(id1, vec!["2222222222222222".to_string()], vec![], t0)
            .unwrap();
        state
            .register(id2, vec!["1111111111111111".to_string()], vec![], t0)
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

        // 全局上限 max_connections_total = 4 测试
        let mut reserved = 0;
        while state.try_reserve_connection().is_ok() {
            reserved += 1;
        }
        // 已在线 1 个，所以最多还能预占 3 个
        assert_eq!(reserved, 3);
    }
}
