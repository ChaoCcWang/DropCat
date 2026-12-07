//! Relay 信令客户端：在 Rust 核心内维护到公网 Relay 的 WSS 长连接。
//!
//! 隐私边界：只上报本机 16 位 `did_prefix`、已配对对端的 `did_prefix` 与局域网候选地址；
//! 不上报设备名称、备注、消息、文件名或访问令牌。访问令牌仅保存在内存，禁止写入
//! SQLite、日志或界面。
//!
//! 一期仅实现信令（发现撮合与候选缓存）；数据中继与回环桥接由后续任务接入。

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dropcat_relay_proto::{
    derive_did_prefix, ClientMessage, RelayErrorCode, ServerMessage, MAX_BINARY_FRAME_BYTES,
    MAX_CONTROL_FRAME_BYTES, RELAY_PROTOCOL_VERSION,
};
use rustls::pki_types::ServerName;
use tungstenite::protocol::{Message, WebSocket, WebSocketConfig};

use crate::diag_log::{log_info, log_warn, short_id};
use crate::network_info::collect_local_exchangeable_endpoints;
use crate::service::CoreService;

/// 单台设备最多缓存的 Relay 候选数量。
pub const MAX_RELAY_CANDIDATES_PER_PEER: usize = 16;
/// 建立 TCP / TLS / WebSocket 握手的超时。
pub const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 会话内单次读取阻塞的超时（用于定期检查命令与心跳）。
const RELAY_READ_POLL: Duration = Duration::from_millis(200);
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
    Unauthorized = 6,
    VersionMismatch = 7,
    RateLimited = 8,
    InvalidUrl = 9,
    Stopped = 10,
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
            Self::Unauthorized => "unauthorized",
            Self::VersionMismatch => "version_mismatch",
            Self::RateLimited => "rate_limited",
            Self::InvalidUrl => "invalid_url",
            Self::Stopped => "stopped",
        }
    }

    fn from_error_code(code: RelayErrorCode) -> Self {
        match code {
            RelayErrorCode::VersionMismatch => Self::VersionMismatch,
            RelayErrorCode::Unauthorized => Self::Unauthorized,
            RelayErrorCode::RateLimited | RelayErrorCode::ConnectionLimitExceeded => {
                Self::RateLimited
            }
            _ => Self::Unreachable,
        }
    }
}

/// 供 UI 展示的 Relay 状态快照（不含令牌）。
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
        }
    }
}

/// `LanRuntime` 通过该接口在直连失败后获取 Relay 发现的候选地址。
pub trait RelayCandidateSource: Send + Sync {
    /// 返回指定设备的 Relay 候选地址（按上报顺序，已校验去重）。
    fn candidate_addrs(&self, device_id_hex: &str) -> Vec<SocketAddr>;
    /// 返回 Relay 状态快照。
    fn status_snapshot(&self) -> RelayStatus;
}

#[derive(Clone, Debug)]
struct RelayConfigState {
    enabled: bool,
    url: Option<String>,
    token: Option<zeroize::Zeroizing<String>>,
}

impl Default for RelayConfigState {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            token: None,
        }
    }
}

enum Command {
    Configure(RelayConfigState),
    Refresh,
    Shutdown,
}

struct RelayShared {
    status: Mutex<RelayStatus>,
    /// `did_prefix -> 已校验候选`（仅内存，断线/关闭立即清空）。
    candidates: Mutex<HashMap<String, Vec<dropcat_relay_proto::CandidateEndpoint>>>,
    /// `did_prefix -> 完整设备 ID`，仅为本地已配对设备建立映射。
    paired: Mutex<HashMap<String, String>>,
    service: Arc<CoreService>,
    local_did_hex: String,
    local_listen_port: u16,
    #[cfg(test)]
    local_candidates_override: Mutex<Option<Vec<dropcat_relay_proto::CandidateEndpoint>>>,
}

impl RelayShared {
    fn new(service: Arc<CoreService>, local_did_hex: String, local_listen_port: u16) -> Self {
        Self {
            status: Mutex::new(RelayStatus::default()),
            candidates: Mutex::new(HashMap::new()),
            paired: Mutex::new(HashMap::new()),
            service,
            local_did_hex,
            local_listen_port,
            #[cfg(test)]
            local_candidates_override: Mutex::new(None),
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
            if state != RelayConnectionState::Unreachable
                && state != RelayConnectionState::TlsError
                && state != RelayConnectionState::RateLimited
            {
                s.last_error = None;
                s.last_error_code = None;
            }
        });
    }

    fn clear_candidates(&self) {
        if let Ok(mut guard) = self.candidates.lock() {
            guard.clear();
        }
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

    fn store_candidates(&self, prefix: &str, incoming: Vec<dropcat_relay_proto::CandidateEndpoint>) {
        let paired = self.paired.lock().map(|g| g.contains_key(prefix)).unwrap_or(false);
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
    }

    fn drop_candidates(&self, prefix: &str) {
        if let Ok(mut guard) = self.candidates.lock() {
            guard.remove(prefix);
        }
    }
}

/// Relay 信令客户端句柄；由核心运行时持有并随网络停止而停止。
pub struct RelayRuntime {
    shared: Arc<RelayShared>,
    commands: Mutex<Option<Sender<Command>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    token: Mutex<Option<zeroize::Zeroizing<String>>>,
}

impl RelayRuntime {
    /// 启动 Relay 客户端工作线程；初始配置从持久化设置读取，令牌稍后由平台安全存储注入。
    pub fn start(
        service: Arc<CoreService>,
        local_did_hex: String,
        local_listen_port: u16,
    ) -> Arc<Self> {
        let shared = Arc::new(RelayShared::new(service, local_did_hex, local_listen_port));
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
                token: None,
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
        let handle = thread::Builder::new()
            .name("dropcat-relay".to_string())
            .spawn(move || worker_loop(worker_shared, rx, initial))
            .ok();

        Arc::new(Self {
            shared,
            commands: Mutex::new(Some(tx)),
            worker: Mutex::new(handle),
            token: Mutex::new(None),
        })
    }

    /// 应用新的开关与 URL；变更立即生效，无需重启。
    pub fn configure(&self, enabled: bool, url: Option<String>) {
        let token = self.current_token();
        self.apply_config(enabled, url, token);
    }

    /// 注入或清除访问令牌（仅保存在内存，不写日志、不改数据库）。
    pub fn set_token(&self, token: Option<String>) {
        let (enabled, url) = {
            let status = self.shared.status();
            (status.enabled, status.url.clone())
        };
        self.apply_config(enabled, url, token.map(zeroize::Zeroizing::new));
    }

    fn current_token(&self) -> Option<zeroize::Zeroizing<String>> {
        self.token.lock().ok().and_then(|g| g.as_ref().cloned())
    }

    fn apply_config(
        &self,
        enabled: bool,
        url: Option<String>,
        token: Option<zeroize::Zeroizing<String>>,
    ) {
        if let Ok(mut guard) = self.token.lock() {
            *guard = token.clone();
        }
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
        let _ = tx.send(Command::Configure(RelayConfigState {
            enabled,
            url,
            token,
        }));
    }

    /// 触发后台立即刷新已配对设备与本地候选（例如完成配对、解除配对或网络变化时）。
    pub fn notify_refresh(&self) {
        if let Some(tx) = self.commands.lock().ok().and_then(|g| g.clone()) {
            let _ = tx.send(Command::Refresh);
        }
    }

    /// 停止工作线程并同步等待退出；清空候选与状态。
    pub fn stop(&self) {
        if let Some(tx) = self.commands.lock().ok().and_then(|mut g| g.take()) {
            let _ = tx.send(Command::Shutdown);
        }
        if let Some(handle) = self.worker.lock().ok().and_then(|mut g| g.take()) {
            let _ = handle.join();
        }
        self.shared.clear_candidates();
        self.shared.set_state(RelayConnectionState::Stopped);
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
                out.push((prefix.clone(), candidate.kind.clone(), candidate.addr.clone()));
            }
        }
        out.sort();
        out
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
            || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
        if !local {
            return Err("insecure ws:// is only allowed for localhost development".to_string());
        }
    }
    let path = match parsed.path() {
        "" | "/" => "/ws",
        other => other,
    };
    let port = parsed
        .port()
        .unwrap_or(if tls { 443 } else { 80 });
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
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls protocol config failed: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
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
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| RelayConnectionState::Unreachable)?
        .collect();
    if addrs.is_empty() {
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
                let conn = rustls::ClientConnection::new(config, server_name)
                    .map_err(|_| RelayConnectionState::TlsError)?;
                let mut stream = rustls::StreamOwned::new(conn, stream);
                // 显式完成 TLS 握手，区分证书/协议错误与网络错误。
                while stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock).map_err(|e| {
                        if is_tls_io_error(&e) {
                            RelayConnectionState::TlsError
                        } else {
                            RelayConnectionState::Unreachable
                        }
                    })?;
                }
                return Ok(RelayIo::Tls(Box::new(stream)));
            }
            Err(_) => {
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

/// 读取一条服务端控制消息；超时返回 `Ok(None)`。
fn read_server(
    ws: &mut WebSocket<RelayIo>,
    deadline: Option<Instant>,
) -> Result<Option<ServerMessage>, RelayConnectionState> {
    loop {
        match ws.read() {
            Ok(Message::Text(text)) => {
                return ServerMessage::decode_json(text.as_str())
                    .map(Some)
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

fn open_session(
    url: &str,
    token: &str,
    shared: &RelayShared,
) -> Result<(WebSocket<RelayIo>, ServerMessage), (RelayConnectionState, String)> {
    let io = connect_io(url).map_err(|state| (state, "relay server unreachable".to_string()))?;
    let (mut ws, _response) = tungstenite::client::client_with_config(url, io, Some(ws_config()))
        .map_err(|e| {
            (
                RelayConnectionState::Unreachable,
                format!("websocket handshake failed: {e}"),
            )
        })?;

    let did_prefix = match derive_did_prefix(&shared.local_did_hex) {
        Ok(prefix) => prefix,
        Err(e) => {
            return Err((RelayConnectionState::Unauthorized, e.to_string()));
        }
    };
    send_text(
        &mut ws,
        &ClientMessage::Hello {
            version: RELAY_PROTOCOL_VERSION,
            token: token.to_string(),
            did_prefix,
        },
    )
    .map_err(|_| (RelayConnectionState::Unreachable, "failed to send hello".to_string()))?;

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
        ServerMessage::HelloAck { .. } => Ok((ws, response)),
        ServerMessage::Error { code, message } => {
            Err((RelayConnectionState::from_error_code(code), message))
        }
        other => Err((
            RelayConnectionState::Unreachable,
            format!("unexpected relay hello response: {other:?}"),
        )),
    }
}

enum SessionExit {
    Shutdown,
    NoPairedDevices,
    Reconfigure(Command),
    Fatal(RelayConnectionState, String),
    Transient(RelayConnectionState, String),
}

fn apply_command(
    command: Command,
    cfg: &mut RelayConfigState,
    shared: &RelayShared,
) -> bool {
    match command {
        Command::Shutdown => false,
        Command::Refresh => true,
        Command::Configure(next) => {
            *cfg = next;
            shared.update_status(|s| {
                s.enabled = cfg.enabled;
                s.url = cfg.url.clone();
            });
            if !cfg.enabled {
                shared.clear_candidates();
                shared.set_state(RelayConnectionState::Disabled);
            } else if cfg.url.is_none() || cfg.token.is_none() {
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

fn run_session(shared: Arc<RelayShared>, cfg: &RelayConfigState, rx: &Receiver<Command>) -> SessionExit {
    let Some(raw_url) = cfg.url.as_deref() else {
        return SessionExit::Fatal(RelayConnectionState::NotConfigured, "relay url is not configured".to_string());
    };
    let Some(token) = cfg.token.as_ref() else {
        return SessionExit::Fatal(
            RelayConnectionState::NotConfigured,
            "relay access token is not configured".to_string(),
        );
    };
    let url = match parse_relay_url(raw_url) {
        Ok(url) => url,
        Err(err) => return SessionExit::Fatal(RelayConnectionState::InvalidUrl, err),
    };

    shared.set_state(RelayConnectionState::Connecting);
    let (mut ws, hello_ack) = match open_session(&url, token.as_str(), &shared) {
        Ok(pair) => pair,
        Err((state, detail)) => {
            return match state {
                RelayConnectionState::Unauthorized
                | RelayConnectionState::VersionMismatch
                | RelayConnectionState::TlsError
                | RelayConnectionState::RateLimited
                | RelayConnectionState::InvalidUrl
                | RelayConnectionState::NotConfigured => SessionExit::Fatal(state, detail),
                _ => SessionExit::Transient(state, detail),
            };
        }
    };

    let (heartbeat_interval_secs, daily_budget_bytes, used_bytes_today) =
        if let ServerMessage::HelloAck {
            heartbeat_interval_secs,
            daily_budget_bytes,
            used_bytes_today,
            ..
        } = &hello_ack
        {
            (*heartbeat_interval_secs, *daily_budget_bytes, *used_bytes_today)
        } else {
            (30, 0, 0)
        };
    let heartbeat_interval = Duration::from_secs(heartbeat_interval_secs.max(5));

    shared.update_status(|s| {
        s.state = RelayConnectionState::Connected;
        s.online = true;
        s.heartbeat_interval_secs = heartbeat_interval_secs;
        s.daily_budget_bytes = daily_budget_bytes;
        s.used_bytes_today = used_bytes_today;
        s.last_error = None;
        s.last_error_code = None;
    });
    log_info("relay", format!("Relay 信令已连接：{}", redact_host(&url)));

    // 握手完成后切换为短读超时轮询，用于心跳、命令与注册刷新。
    ws.get_mut().set_read_timeout(Some(RELAY_READ_POLL));

    let mut last_register: Option<Instant> = None;
    let mut last_ping = Instant::now();
    let mut last_registered: Option<(Vec<String>, Vec<dropcat_relay_proto::CandidateEndpoint>)> =
        None;

    loop {
        if let Some(cmd) = try_poll_command(rx) {
            match cmd {
                Command::Refresh => {
                    last_register = None;
                }
                Command::Shutdown => {
                    let _ = ws.close(None);
                    return SessionExit::Shutdown;
                }
                other => {
                    let _ = ws.close(None);
                    return SessionExit::Reconfigure(other);
                }
            }
        }

        let (prefixes, _paired) = shared.refresh_paired();
        if prefixes.is_empty() {
            // 规格要求：不存在已配对设备时立即撤销 Relay 注册并断开连接。
            let _ = ws.close(None);
            return SessionExit::NoPairedDevices;
        }
        let candidates = shared.local_candidates();
        let changed = last_registered
            .as_ref()
            .map(|(p, c)| p != &prefixes || c != &candidates)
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
                },
            )
            .is_err()
            {
                return SessionExit::Transient(
                    RelayConnectionState::Unreachable,
                    "failed to register with relay".to_string(),
                );
            }
            last_registered = Some((prefixes, candidates));
            last_register = Some(Instant::now());
        }

        if last_ping.elapsed() >= heartbeat_interval {
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if send_text(&mut ws, &ClientMessage::Ping { ts_ms }).is_err() {
                return SessionExit::Transient(
                    RelayConnectionState::Unreachable,
                    "failed to send relay heartbeat".to_string(),
                );
            }
            last_ping = Instant::now();
        }

        match read_server(&mut ws, None) {
            Ok(Some(message)) => match message {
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
                    shared.drop_candidates(&did_prefix);
                }
                ServerMessage::Error { code, message } => {
                    match code {
                        RelayErrorCode::VersionMismatch
                        | RelayErrorCode::Unauthorized
                        | RelayErrorCode::RateLimited
                        | RelayErrorCode::ConnectionLimitExceeded => {
                            return SessionExit::Fatal(
                                RelayConnectionState::from_error_code(code),
                                message,
                            );
                        }
                        _ => {
                            log_warn(
                                "relay",
                                format!("Relay 返回错误：code={code}, message={message}"),
                            );
                        }
                    }
                }
                ServerMessage::SessionIncoming { .. }
                | ServerMessage::SessionReady { .. }
                | ServerMessage::SessionClosed { .. } => {
                    // 一期仅信令；数据中继在后续任务接入。
                }
            },
            Ok(None) => {}
            Err(state) => {
                return SessionExit::Transient(state, "relay connection lost".to_string());
            }
        }
    }
}

fn worker_loop(shared: Arc<RelayShared>, rx: Receiver<Command>, mut cfg: RelayConfigState) {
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
        if cfg.url.is_none() || cfg.token.is_none() {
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

        // 不存在已配对设备时不向 Relay 注册，待命轮询等待配对或配置变更。
        let (prefixes, _) = shared.refresh_paired();
        if prefixes.is_empty() {
            shared.clear_candidates();
            shared.update_status(|s| {
                s.state = RelayConnectionState::NotConfigured;
                s.online = false;
                s.matched_peers = 0;
                s.last_error = Some("暂无已配对设备，暂不连接中继".to_string());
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

        match run_session(Arc::clone(&shared), &cfg, &rx) {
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
                log_warn("relay", format!("Relay 信令终止：{} ({})", state.as_str(), detail));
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
                log_warn("relay", format!("Relay 连接中断：{} ({})", state.as_str(), detail));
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
    Unauthorized = 3,
    VersionMismatch = 4,
    InvalidUrl = 5,
    RateLimited = 6,
    ProtocolError = 7,
}

impl RelayTestResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unreachable => "unreachable",
            Self::TlsError => "tls_error",
            Self::Unauthorized => "unauthorized",
            Self::VersionMismatch => "version_mismatch",
            Self::InvalidUrl => "invalid_url",
            Self::RateLimited => "rate_limited",
            Self::ProtocolError => "protocol_error",
        }
    }
}

/// 使用一次性连接测试 Relay 可达性与令牌有效性；仅发送 Hello 与空注册后立即断开。
pub fn test_connection(raw_url: &str, token: &str) -> (RelayTestResult, String) {
    let url = match parse_relay_url(raw_url) {
        Ok(url) => url,
        Err(err) => return (RelayTestResult::InvalidUrl, err),
    };
    if token.trim().is_empty() {
        return (
            RelayTestResult::Unauthorized,
            "relay access token is empty".to_string(),
        );
    }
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

    // 测试连接使用固定零前缀，仅用于验证服务端鉴权与协议版本；不会注册订阅或候选。
    match send_text(
        &mut ws,
        &ClientMessage::Hello {
            version: RELAY_PROTOCOL_VERSION,
            token: token.to_string(),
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
                    RelayErrorCode::Unauthorized => RelayTestResult::Unauthorized,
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
        // 凭据、查询参数与片段一律拒绝，避免令牌进入 URL/代理日志
        assert!(parse_relay_url("wss://user:pass@relay.example.com/ws").is_err());
        assert!(parse_relay_url("wss://relay.example.com/ws?token=abc").is_err());
        assert!(parse_relay_url("wss://relay.example.com/ws#frag").is_err());
        assert!(parse_relay_url("https://relay.example.com/ws").is_err());
        assert!(parse_relay_url("").is_err());
    }

    #[test]
    fn candidate_priority_source_only_returns_paired_valid_candidates() {
        let service = Arc::new(CoreService::open_in_memory().unwrap());
        let shared = RelayShared::new(
            Arc::clone(&service),
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            47890,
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
        let service = Arc::new(CoreService::open_in_memory().unwrap());
        let shared = RelayShared::new(
            service,
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            47890,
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
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        pred()
    }

    fn spawn_in_process_relay(
        token: &str,
    ) -> (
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
            tokens: vec![token.to_string()],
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
    fn in_process_relay_connect_mutual_discovery_auth_failure_and_disable() {
        let token = "relay-signaling-test-token";
        let (addr, _tokio_rt, shutdown_tx) = spawn_in_process_relay(token);
        let ws_url = format!("ws://{addr}/ws");

        // 1. 诊断测试连接：有效令牌 / 无效令牌 / 非法 URL
        let (res_ok, _) = test_connection(&ws_url, token);
        assert_eq!(res_ok, RelayTestResult::Ok);
        let (res_unauth, _) = test_connection(&ws_url, "wrong-token");
        assert_eq!(res_unauth, RelayTestResult::Unauthorized);
        let (res_bad_url, _) = test_connection("ws://public.example.com/ws", token);
        assert_eq!(res_bad_url, RelayTestResult::InvalidUrl);

        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let svc_a = Arc::new(CoreService::open_in_memory().unwrap());
        let svc_b = Arc::new(CoreService::open_in_memory().unwrap());
        seed_paired_device(&svc_a, id_b);
        seed_paired_device(&svc_b, id_a);

        let rt_a = RelayRuntime::start(Arc::clone(&svc_a), id_a.to_string(), 47890);
        let rt_b = RelayRuntime::start(Arc::clone(&svc_b), id_b.to_string(), 47891);
        *rt_a.shared.local_candidates_override.lock().unwrap() = Some(vec![
            dropcat_relay_proto::CandidateEndpoint::lan("192.168.10.10:47890".parse().unwrap()),
        ]);
        *rt_b.shared.local_candidates_override.lock().unwrap() = Some(vec![
            dropcat_relay_proto::CandidateEndpoint::lan("10.20.30.40:47891".parse().unwrap()),
        ]);

        // 2. 先给 A 配置错误令牌，验证进入 Unauthorized 且不进入 Connected
        rt_a.configure(true, Some(ws_url.clone()));
        rt_a.set_token(Some("invalid-token".to_string()));
        assert!(wait_until(Duration::from_secs(3), || {
            rt_a.status_snapshot().state == RelayConnectionState::Unauthorized
        }));

        // 3. 更正 A 令牌并开启 B -> 双方上线并互相收到对方候选
        rt_a.set_token(Some(token.to_string()));
        rt_b.configure(true, Some(ws_url.clone()));
        rt_b.set_token(Some(token.to_string()));

        assert!(wait_until(Duration::from_secs(4), || {
            rt_a.status_snapshot().state == RelayConnectionState::Connected
                && rt_b.status_snapshot().state == RelayConnectionState::Connected
                && rt_a.candidate_addrs(id_b) == vec!["10.20.30.40:47891".parse::<SocketAddr>().unwrap()]
                && rt_b.candidate_addrs(id_a) == vec!["192.168.10.10:47890".parse::<SocketAddr>().unwrap()]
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
        let token = "reconnect-test-token";
        let id_a = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let id_b = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        let svc_a = Arc::new(CoreService::open_in_memory().unwrap());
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
                tokens: vec![token.to_string()],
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

        let client = RelayRuntime::start(Arc::clone(&svc_a), id_a.to_string(), 47890);
        client.configure(true, Some(ws_url));
        client.set_token(Some(token.to_string()));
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
                tokens: vec![token.to_string()],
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
}
