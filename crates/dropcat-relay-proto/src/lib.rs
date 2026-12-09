//! DropCat Relay 线协议定义与编解码。
//!
//! 协议隐私边界：
//! - 仅传输 16 位小写十六进制 `did_prefix`、在线状态、局域网候选地址、随机会话 ID 与流量统计。
//! - 严禁传输设备名称、备注、消息内容、文件名、历史数据或完整私钥。
//! - v2 配对模式只额外暴露「同一 Relay 上同样处于配对模式」的设备 ID 前缀列表
//!   （最多 [`MAX_PAIRING_PEERS`] 条，不含名称、地址或任何业务数据）。非配对模式连接
//!   既不会收到 `PairingPeers`，也不会出现在其他设备的配对列表中。

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// 当前 Relay 协议版本（v2 引入配对模式）。
pub const RELAY_PROTOCOL_VERSION: u16 = 2;

/// 服务端兼容接受的最旧协议版本；v1 连接保留原有已配对发现/数据中继行为。
pub const RELAY_PROTOCOL_VERSION_MIN_SUPPORTED: u16 = 1;

/// 判断版本是否在当前客户端/服务端兼容范围内。
pub const fn is_supported_protocol_version(version: u16) -> bool {
    version >= RELAY_PROTOCOL_VERSION_MIN_SUPPORTED && version <= RELAY_PROTOCOL_VERSION
}

/// `did_prefix` 固定长度：完整 SHA-256 hex 指纹的前 16 位（64 bit）。
pub const DID_PREFIX_LEN: usize = 16;

/// 控制帧（JSON 文本帧）最大字节数：16 KiB。
pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024;

/// 二进制数据帧会话 ID 字节长度（128 bit）。
pub const SESSION_ID_LEN: usize = 16;

/// 二进制数据帧负载最大字节数：64 KiB。
pub const MAX_BINARY_PAYLOAD_BYTES: usize = 64 * 1024;

/// 二进制数据帧总长度上限。
pub const MAX_BINARY_FRAME_BYTES: usize = SESSION_ID_LEN + MAX_BINARY_PAYLOAD_BYTES;

/// 单次注册最多订阅的已配对设备前缀数量。
pub const MAX_SUBSCRIBED_PEERS: usize = 256;

/// 单台设备最多上报的候选地址数量。
pub const MAX_CANDIDATES_PER_DEVICE: usize = 16;

/// 服务端下发的配对模式在线前缀列表上限。
pub const MAX_PAIRING_PEERS: usize = 64;

/// 配对候选展示名称的最大字符数（服务端会截断，避免广播超长内容）。
pub const MAX_PAIRING_PEER_NAME_LEN: usize = 64;

/// 配对数据会话的单会话字节上限默认值（仅用于 TLS/SAS 握手流量）。
pub const DEFAULT_PAIRING_SESSION_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// 同一设备两次配对会话发起之间的最小间隔默认值（毫秒）。
pub const DEFAULT_PAIRING_OFFER_MIN_INTERVAL_MS: u64 = 5_000;

/// 协议错误码（同时用于线协议 `Error` 帧和会话关闭原因）。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayErrorCode {
    VersionMismatch,
    InvalidFrame,
    FrameTooLarge,
    UnknownMessage,
    ProtocolViolation,
    RateLimited,
    ConnectionLimitExceeded,
    BudgetExceeded,
    SessionNotFound,
    PeerUnavailable,
    SessionRejected,
    InternalError,
}

impl RelayErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VersionMismatch => "version_mismatch",
            Self::InvalidFrame => "invalid_frame",
            Self::FrameTooLarge => "frame_too_large",
            Self::UnknownMessage => "unknown_message",
            Self::ProtocolViolation => "protocol_violation",
            Self::RateLimited => "rate_limited",
            Self::ConnectionLimitExceeded => "connection_limit_exceeded",
            Self::BudgetExceeded => "budget_exceeded",
            Self::SessionNotFound => "session_not_found",
            Self::PeerUnavailable => "peer_unavailable",
            Self::SessionRejected => "session_rejected",
            Self::InternalError => "internal_error",
        }
    }
}

impl fmt::Display for RelayErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 编解码与字段校验错误。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtoError {
    FrameTooLarge { actual: usize, max: usize },
    UnknownMessageType(String),
    InvalidFrame(String),
    VersionMismatch { expected: u16, actual: u16 },
    InvalidDidPrefix(String),
    InvalidCandidate(String),
    InvalidSessionId(String),
    LimitExceeded(String),
}

impl ProtoError {
    pub fn to_error_code(&self) -> RelayErrorCode {
        match self {
            Self::FrameTooLarge { .. } => RelayErrorCode::FrameTooLarge,
            Self::UnknownMessageType(_) => RelayErrorCode::UnknownMessage,
            Self::VersionMismatch { .. } => RelayErrorCode::VersionMismatch,
            Self::InvalidFrame(_)
            | Self::InvalidDidPrefix(_)
            | Self::InvalidCandidate(_)
            | Self::InvalidSessionId(_)
            | Self::LimitExceeded(_) => RelayErrorCode::InvalidFrame,
        }
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { actual, max } => {
                write!(f, "frame size {actual} exceeds limit {max}")
            }
            Self::UnknownMessageType(ty) => write!(f, "unknown message type: {ty}"),
            Self::InvalidFrame(msg) => write!(f, "invalid frame: {msg}"),
            Self::VersionMismatch { expected, actual } => {
                write!(
                    f,
                    "protocol version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidDidPrefix(v) => write!(f, "invalid did_prefix: {v}"),
            Self::InvalidCandidate(msg) => write!(f, "invalid candidate: {msg}"),
            Self::InvalidSessionId(v) => write!(f, "invalid session_id: {v}"),
            Self::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// 从完整设备 ID（64 位小写十六进制指纹）提取 16 位 `did_prefix`。
pub fn derive_did_prefix(device_id: &str) -> Result<String, ProtoError> {
    let trimmed = device_id.trim();
    if trimmed.len() < DID_PREFIX_LEN {
        return Err(ProtoError::InvalidDidPrefix(format!(
            "device_id shorter than {DID_PREFIX_LEN} chars"
        )));
    }
    let prefix = trimmed[..DID_PREFIX_LEN].to_ascii_lowercase();
    validate_did_prefix(&prefix)?;
    Ok(prefix)
}

/// 校验 16 位小写十六进制 `did_prefix`。
pub fn validate_did_prefix(prefix: &str) -> Result<(), ProtoError> {
    if prefix.len() != DID_PREFIX_LEN {
        return Err(ProtoError::InvalidDidPrefix(format!(
            "expected length {DID_PREFIX_LEN}, got {}",
            prefix.len()
        )));
    }
    if !prefix
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ProtoError::InvalidDidPrefix(
            "must be lowercase hex".to_string(),
        ));
    }
    Ok(())
}

/// 校验 32 位小写十六进制 `session_id`（16 字节随机 ID 的 hex 表达）。
pub fn validate_session_id_hex(session_id: &str) -> Result<[u8; SESSION_ID_LEN], ProtoError> {
    if session_id.len() != SESSION_ID_LEN * 2 {
        return Err(ProtoError::InvalidSessionId(format!(
            "expected length {}, got {}",
            SESSION_ID_LEN * 2,
            session_id.len()
        )));
    }
    let bytes = session_id.as_bytes();
    let mut out = [0u8; SESSION_ID_LEN];
    for i in 0..SESSION_ID_LEN {
        let hi = hex_nibble(bytes[i * 2])
            .ok_or_else(|| ProtoError::InvalidSessionId("must be lowercase hex".to_string()))?;
        let lo = hex_nibble(bytes[i * 2 + 1])
            .ok_or_else(|| ProtoError::InvalidSessionId("must be lowercase hex".to_string()))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// 将 16 字节会话 ID 编码为 32 位小写十六进制字符串。
pub fn encode_session_id_hex(session_id: &[u8; SESSION_ID_LEN]) -> String {
    let mut out = String::with_capacity(SESSION_ID_LEN * 2);
    for b in session_id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// 通过 Relay 交换的候选地址（仅包含 SocketAddr 与类型标签，不含任何隐私元数据）。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct CandidateEndpoint {
    /// 规范 `SocketAddr` 字符串（如 `192.168.1.20:47890` 或 `[fd00::1]:47890`）。
    pub addr: String,
    /// 候选类型标签，当前仅支持 `"lan"`。
    #[serde(default = "default_candidate_kind")]
    pub kind: String,
}

fn default_candidate_kind() -> String {
    "lan".to_string()
}

impl CandidateEndpoint {
    pub fn lan(addr: SocketAddr) -> Self {
        Self {
            addr: addr.to_string(),
            kind: "lan".to_string(),
        }
    }

    /// 校验候选地址格式及安全边界：拒绝环回、未指定、组播与端口 0。
    pub fn validate(&self) -> Result<SocketAddr, ProtoError> {
        if self.kind != "lan" {
            return Err(ProtoError::InvalidCandidate(format!(
                "unsupported candidate kind: {}",
                self.kind
            )));
        }
        let sock: SocketAddr = self
            .addr
            .trim()
            .parse()
            .map_err(|_| ProtoError::InvalidCandidate(format!("malformed addr: {}", self.addr)))?;
        if sock.port() == 0 {
            return Err(ProtoError::InvalidCandidate("port must be > 0".to_string()));
        }
        let ip = sock.ip();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(ProtoError::InvalidCandidate(format!(
                "disallowed ip address: {ip}"
            )));
        }
        Ok(sock)
    }
}

/// 客户端发送给 Relay 服务端的控制消息（JSON 文本帧）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// 首帧：版本协商 + 本机 `did_prefix` 声明。
    Hello {
        version: u16,
        did_prefix: String,
    },
    /// 上报本机已配对（Available）对端前缀列表及本机局域网候选地址。
    /// v2 起额外声明本机是否处于有效配对模式；v1 帧缺省为 false。
    Register {
        subscribed_peers: Vec<String>,
        candidates: Vec<CandidateEndpoint>,
        #[serde(default)]
        pairing_mode: bool,
        /// 本机广播展示名称；仅在配对模式下随配对候选一起下发给对端。旧客户端缺省为 None。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display_name: Option<String>,
    },
    /// 心跳保活。
    Ping {
        ts_ms: u64,
    },
    /// 数据会话协商（二期数据中继使用）。
    /// `pairing = true` 表示首次配对的握手流量，双方必须均为 v2 且处于配对模式。
    SessionOffer {
        session_id: String,
        target_did_prefix: String,
        #[serde(default)]
        pairing: bool,
    },
    /// 数据会话应答（二期数据中继使用）。
    SessionAnswer {
        session_id: String,
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<RelayErrorCode>,
    },
    /// 主动关闭数据会话（二期数据中继使用）。
    SessionClose {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<RelayErrorCode>,
    },
}

const KNOWN_CLIENT_TYPES: &[&str] = &[
    "hello",
    "register",
    "ping",
    "session_offer",
    "session_answer",
    "session_close",
];

impl ClientMessage {
    /// 校验消息语义与边界限制。
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::Hello {
                version,
                did_prefix,
            } => {
                if !is_supported_protocol_version(*version) {
                    return Err(ProtoError::VersionMismatch {
                        expected: RELAY_PROTOCOL_VERSION,
                        actual: *version,
                    });
                }
                validate_did_prefix(did_prefix)?;
                Ok(())
            }
            Self::Register {
                subscribed_peers,
                candidates,
                ..
            } => {
                if subscribed_peers.len() > MAX_SUBSCRIBED_PEERS {
                    return Err(ProtoError::LimitExceeded(format!(
                        "subscribed_peers {} exceeds max {MAX_SUBSCRIBED_PEERS}",
                        subscribed_peers.len()
                    )));
                }
                for peer in subscribed_peers {
                    validate_did_prefix(peer)?;
                }
                if candidates.len() > MAX_CANDIDATES_PER_DEVICE {
                    return Err(ProtoError::LimitExceeded(format!(
                        "candidates {} exceeds max {MAX_CANDIDATES_PER_DEVICE}",
                        candidates.len()
                    )));
                }
                for candidate in candidates {
                    candidate.validate()?;
                }
                Ok(())
            }
            Self::Ping { .. } => Ok(()),
            Self::SessionOffer {
                session_id,
                target_did_prefix,
                ..
            } => {
                validate_session_id_hex(session_id)?;
                validate_did_prefix(target_did_prefix)?;
                Ok(())
            }
            Self::SessionAnswer { session_id, .. } | Self::SessionClose { session_id, .. } => {
                validate_session_id_hex(session_id)?;
                Ok(())
            }
        }
    }

    pub fn encode_json(&self) -> Result<String, ProtoError> {
        let json = serde_json::to_string(self)
            .map_err(|e| ProtoError::InvalidFrame(format!("serialize failed: {e}")))?;
        if json.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: json.len(),
                max: MAX_CONTROL_FRAME_BYTES,
            });
        }
        Ok(json)
    }

    pub fn decode_json(raw: &str) -> Result<Self, ProtoError> {
        if raw.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: raw.len(),
                max: MAX_CONTROL_FRAME_BYTES,
            });
        }
        check_json_message_type(raw, KNOWN_CLIENT_TYPES)?;
        let msg: Self = serde_json::from_str(raw)
            .map_err(|e| ProtoError::InvalidFrame(format!("decode failed: {e}")))?;
        msg.validate()?;
        Ok(msg)
    }
}

/// Relay 服务端发送给客户端的控制消息（JSON 文本帧）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// 握手确认。
    HelloAck {
        version: u16,
        heartbeat_interval_secs: u64,
        ttl_secs: u64,
        daily_budget_bytes: u64,
        used_bytes_today: u64,
    },
    /// 注册确认。
    RegisterAck {
        active_subscriptions: usize,
        matched_peers: usize,
    },
    /// 心跳回应。
    Pong {
        ts_ms: u64,
        used_bytes_today: u64,
        daily_budget_bytes: u64,
    },
    /// 仅当双方互相订阅时下发对端候选地址（未授信连接线索）。
    PeerCandidates {
        did_prefix: String,
        candidates: Vec<CandidateEndpoint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_ip: Option<String>,
    },
    /// 已互相订阅的对端离线或取消订阅。
    PeerOffline {
        did_prefix: String,
    },
    /// v2：当前同样处于配对模式的设备前缀列表（全量推送，已排除本机）。
    /// 仅下发给 `pairing_mode = true` 的 v2 连接；未配对设备不会出现在列表中。
    PairingPeers {
        peers: Vec<String>,
        /// 与 `peers` 对齐的展示名称；旧服务端缺省为空，界面回退到前缀。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        names: Vec<Option<String>>,
    },
    /// 入站数据会话通知（二期数据中继使用）。
    /// `pairing = true` 表示来自未配对设备的首次配对握手，仅在本机配对模式有效时接受。
    SessionIncoming {
        session_id: String,
        peer_did_prefix: String,
        #[serde(default)]
        pairing: bool,
    },
    /// 数据会话就绪（二期数据中继使用）。
    SessionReady {
        session_id: String,
        peer_did_prefix: String,
        session_budget_bytes: u64,
    },
    /// 数据会话关闭（二期数据中继使用）。
    SessionClosed {
        session_id: String,
        reason: RelayErrorCode,
    },
    /// 协议或鉴权错误。
    Error {
        code: RelayErrorCode,
        message: String,
    },
}

const KNOWN_SERVER_TYPES: &[&str] = &[
    "hello_ack",
    "register_ack",
    "pong",
    "peer_candidates",
    "peer_offline",
    "pairing_peers",
    "session_incoming",
    "session_ready",
    "session_closed",
    "error",
];

impl ServerMessage {
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::HelloAck { version, .. } => {
                if !is_supported_protocol_version(*version) {
                    return Err(ProtoError::VersionMismatch {
                        expected: RELAY_PROTOCOL_VERSION,
                        actual: *version,
                    });
                }
                Ok(())
            }
            Self::RegisterAck { .. } | Self::Pong { .. } | Self::Error { .. } => Ok(()),
            Self::PairingPeers { peers, names } => {
                if peers.len() > MAX_PAIRING_PEERS {
                    return Err(ProtoError::LimitExceeded(format!(
                        "pairing peers {} exceeds max {MAX_PAIRING_PEERS}",
                        peers.len()
                    )));
                }
                if names.len() > peers.len() {
                    return Err(ProtoError::LimitExceeded(format!(
                        "pairing peer names {} exceeds peers {}",
                        names.len(),
                        peers.len()
                    )));
                }
                for peer in peers {
                    validate_did_prefix(peer)?;
                }
                for name in names.iter().flatten() {
                    if name.chars().count() > MAX_PAIRING_PEER_NAME_LEN {
                        return Err(ProtoError::LimitExceeded(format!(
                            "pairing peer name exceeds max {MAX_PAIRING_PEER_NAME_LEN}"
                        )));
                    }
                }
                Ok(())
            }
            Self::PeerCandidates {
                did_prefix,
                candidates,
                ..
            } => {
                validate_did_prefix(did_prefix)?;
                if candidates.len() > MAX_CANDIDATES_PER_DEVICE {
                    return Err(ProtoError::LimitExceeded(format!(
                        "candidates {} exceeds max {MAX_CANDIDATES_PER_DEVICE}",
                        candidates.len()
                    )));
                }
                for candidate in candidates {
                    candidate.validate()?;
                }
                Ok(())
            }
            Self::PeerOffline { did_prefix } => validate_did_prefix(did_prefix),
            Self::SessionIncoming {
                session_id,
                peer_did_prefix,
                ..
            }
            | Self::SessionReady {
                session_id,
                peer_did_prefix,
                ..
            } => {
                validate_session_id_hex(session_id)?;
                validate_did_prefix(peer_did_prefix)?;
                Ok(())
            }
            Self::SessionClosed { session_id, .. } => {
                validate_session_id_hex(session_id)?;
                Ok(())
            }
        }
    }

    pub fn encode_json(&self) -> Result<String, ProtoError> {
        let json = serde_json::to_string(self)
            .map_err(|e| ProtoError::InvalidFrame(format!("serialize failed: {e}")))?;
        if json.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: json.len(),
                max: MAX_CONTROL_FRAME_BYTES,
            });
        }
        Ok(json)
    }

    pub fn decode_json(raw: &str) -> Result<Self, ProtoError> {
        if raw.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: raw.len(),
                max: MAX_CONTROL_FRAME_BYTES,
            });
        }
        check_json_message_type(raw, KNOWN_SERVER_TYPES)?;
        let msg: Self = serde_json::from_str(raw)
            .map_err(|e| ProtoError::InvalidFrame(format!("decode failed: {e}")))?;
        msg.validate()?;
        Ok(msg)
    }
}

fn check_json_message_type(raw: &str, known_types: &[&str]) -> Result<(), ProtoError> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| ProtoError::InvalidFrame(format!("invalid json: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(ProtoError::InvalidFrame(
            "control frame must be a JSON object".to_string(),
        ));
    };
    let Some(ty) = obj.get("type").and_then(|v| v.as_str()) else {
        return Err(ProtoError::InvalidFrame(
            "missing string field 'type'".to_string(),
        ));
    };
    if !known_types.contains(&ty) {
        return Err(ProtoError::UnknownMessageType(ty.to_string()));
    }
    Ok(())
}

/// 二进制数据帧：`[16-byte session_id][payload]`（二期数据中继复用）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryDataFrame {
    pub session_id: [u8; SESSION_ID_LEN],
    pub payload: Vec<u8>,
}

impl BinaryDataFrame {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.payload.len() > MAX_BINARY_PAYLOAD_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: SESSION_ID_LEN + self.payload.len(),
                max: MAX_BINARY_FRAME_BYTES,
            });
        }
        let mut buf = Vec::with_capacity(SESSION_ID_LEN + self.payload.len());
        buf.extend_from_slice(&self.session_id);
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ProtoError> {
        if raw.len() < SESSION_ID_LEN {
            return Err(ProtoError::InvalidFrame(format!(
                "binary frame shorter than session_id header ({} < {SESSION_ID_LEN})",
                raw.len()
            )));
        }
        if raw.len() > MAX_BINARY_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                actual: raw.len(),
                max: MAX_BINARY_FRAME_BYTES,
            });
        }
        let mut session_id = [0u8; SESSION_ID_LEN];
        session_id.copy_from_slice(&raw[..SESSION_ID_LEN]);
        Ok(Self {
            session_id,
            payload: raw[SESSION_ID_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_accepts_v1_and_v2_and_rejects_unsupported() {
        for version in [1u16, 2u16] {
            let hello = ClientMessage::Hello {
                version,
                did_prefix: "0123456789abcdef".to_string(),
            };
            let encoded = hello.encode_json().unwrap();
            assert_eq!(
                ClientMessage::decode_json(&encoded).unwrap(),
                hello,
                "version {version} should roundtrip"
            );
        }

        for version in [0u16, 3u16, 99u16] {
            let raw = format!(
                r#"{{"type":"hello","version":{version},"did_prefix":"0123456789abcdef"}}"#
            );
            let err = ClientMessage::decode_json(&raw).unwrap_err();
            assert_eq!(
                err,
                ProtoError::VersionMismatch {
                    expected: RELAY_PROTOCOL_VERSION,
                    actual: version
                }
            );
            assert_eq!(err.to_error_code(), RelayErrorCode::VersionMismatch);
        }
    }

    #[test]
    fn v1_frames_default_new_fields_to_false() {
        let register = ClientMessage::decode_json(
            r#"{"type":"register","subscribed_peers":[],"candidates":[]}"#,
        )
        .unwrap();
        assert_eq!(
            register,
            ClientMessage::Register {
                subscribed_peers: Vec::new(),
                candidates: Vec::new(),
                pairing_mode: false,
                display_name: None,
            }
        );

        let sid = encode_session_id_hex(&[0x22; SESSION_ID_LEN]);
        let offer_json = format!(
            r#"{{"type":"session_offer","session_id":"{sid}","target_did_prefix":"1111222233334444"}}"#
        );
        assert_eq!(
            ClientMessage::decode_json(&offer_json).unwrap(),
            ClientMessage::SessionOffer {
                session_id: sid.clone(),
                target_did_prefix: "1111222233334444".to_string(),
                pairing: false,
            }
        );

        let incoming_json = format!(
            r#"{{"type":"session_incoming","session_id":"{sid}","peer_did_prefix":"1111222233334444"}}"#
        );
        assert_eq!(
            ServerMessage::decode_json(&incoming_json).unwrap(),
            ServerMessage::SessionIncoming {
                session_id: sid,
                peer_did_prefix: "1111222233334444".to_string(),
                pairing: false,
            }
        );

        // v1 客户端也能解析 v1 服务端的 HelloAck。
        assert_eq!(
            ServerMessage::decode_json(
                r#"{"type":"hello_ack","version":1,"heartbeat_interval_secs":30,"ttl_secs":90,"daily_budget_bytes":1,"used_bytes_today":0}"#
            )
            .unwrap(),
            ServerMessage::HelloAck {
                version: 1,
                heartbeat_interval_secs: 30,
                ttl_secs: 90,
                daily_budget_bytes: 1,
                used_bytes_today: 0,
            }
        );
    }

    #[test]
    fn pairing_peers_roundtrip_and_validation() {
        let msg = ServerMessage::PairingPeers {
            peers: vec![
                "0123456789abcdef".to_string(),
                "fedcba9876543210".to_string(),
            ],
            names: vec![Some("win szh".into()), None],
        };
        assert_eq!(
            ServerMessage::decode_json(&msg.encode_json().unwrap()).unwrap(),
            msg
        );

        // 非法前缀
        let raw = r#"{"type":"pairing_peers","peers":["not-a-prefix"]}"#;
        assert!(matches!(
            ServerMessage::decode_json(raw),
            Err(ProtoError::InvalidDidPrefix(_))
        ));

        // 超限列表
        let too_many: Vec<String> = (0..=MAX_PAIRING_PEERS)
            .map(|i| format!("{i:016x}"))
            .collect();
        let err = ServerMessage::PairingPeers { peers: too_many, names: Vec::new() }
            .validate()
            .unwrap_err();
        assert!(matches!(err, ProtoError::LimitExceeded(_)));

        // 恰好达到上限可通过
        let at_limit: Vec<String> = (0..MAX_PAIRING_PEERS)
            .map(|i| format!("{i:016x}"))
            .collect();
        assert!(ServerMessage::PairingPeers { peers: at_limit, names: Vec::new() }
            .validate()
            .is_ok());
    }

    #[test]
    fn hello_roundtrip_and_version_mismatch() {
        let hello = ClientMessage::Hello {
            version: RELAY_PROTOCOL_VERSION,
            did_prefix: "0123456789abcdef".to_string(),
        };
        let encoded = hello.encode_json().unwrap();
        let decoded = ClientMessage::decode_json(&encoded).unwrap();
        assert_eq!(decoded, hello);

        let mismatch_json =
            r#"{"type":"hello","version":99,"did_prefix":"0123456789abcdef"}"#;
        let err = ClientMessage::decode_json(mismatch_json).unwrap_err();
        assert_eq!(
            err,
            ProtoError::VersionMismatch {
                expected: RELAY_PROTOCOL_VERSION,
                actual: 99
            }
        );
        assert_eq!(err.to_error_code(), RelayErrorCode::VersionMismatch);
    }

    #[test]
    fn register_and_peer_candidates_roundtrip() {
        let reg = ClientMessage::Register {
            subscribed_peers: vec!["fedcba9876543210".to_string()],
            candidates: vec![
                CandidateEndpoint::lan("192.168.1.20:47890".parse().unwrap()),
                CandidateEndpoint::lan("[fd00::10]:47890".parse().unwrap()),
            ],
            pairing_mode: false,
            display_name: Some("win szh".into()),
        };
        let encoded = reg.encode_json().unwrap();
        assert_eq!(ClientMessage::decode_json(&encoded).unwrap(), reg);

        let push = ServerMessage::PeerCandidates {
            did_prefix: "fedcba9876543210".to_string(),
            candidates: vec![CandidateEndpoint::lan("10.0.0.5:47890".parse().unwrap())],
            observed_ip: None,
        };
        let encoded_push = push.encode_json().unwrap();
        assert_eq!(ServerMessage::decode_json(&encoded_push).unwrap(), push);
    }

    #[test]
    fn rejects_unknown_message_type_and_malformed_frames() {
        let err = ClientMessage::decode_json(r#"{"type":"list_all_devices"}"#).unwrap_err();
        assert_eq!(
            err,
            ProtoError::UnknownMessageType("list_all_devices".to_string())
        );
        assert_eq!(err.to_error_code(), RelayErrorCode::UnknownMessage);

        let err2 = ServerMessage::decode_json(r#"{"type":"surprise"}"#).unwrap_err();
        assert_eq!(err2, ProtoError::UnknownMessageType("surprise".to_string()));

        assert!(matches!(
            ClientMessage::decode_json("not-json"),
            Err(ProtoError::InvalidFrame(_))
        ));
        assert!(matches!(
            ClientMessage::decode_json("[]"),
            Err(ProtoError::InvalidFrame(_))
        ));
        assert!(matches!(
            ClientMessage::decode_json(r#"{"foo":"bar"}"#),
            Err(ProtoError::InvalidFrame(_))
        ));
    }

    #[test]
    fn rejects_oversized_control_and_binary_frames() {
        let huge = format!(
            r#"{{"type":"ping","ts_ms":1,"pad":"{}"}}"#,
            "a".repeat(MAX_CONTROL_FRAME_BYTES + 10)
        );
        let err = ClientMessage::decode_json(&huge).unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
        assert_eq!(err.to_error_code(), RelayErrorCode::FrameTooLarge);

        let too_short_bin = vec![0u8; SESSION_ID_LEN - 1];
        assert!(matches!(
            BinaryDataFrame::decode(&too_short_bin),
            Err(ProtoError::InvalidFrame(_))
        ));

        let too_large_bin = vec![0u8; MAX_BINARY_FRAME_BYTES + 1];
        assert!(matches!(
            BinaryDataFrame::decode(&too_large_bin),
            Err(ProtoError::FrameTooLarge { .. })
        ));

        let valid_bin = BinaryDataFrame {
            session_id: [0xAB; SESSION_ID_LEN],
            payload: vec![1, 2, 3, 4],
        };
        let wire = valid_bin.encode().unwrap();
        assert_eq!(BinaryDataFrame::decode(&wire).unwrap(), valid_bin);
    }

    #[test]
    fn rejects_invalid_did_prefix_and_disallowed_candidates() {
        assert!(validate_did_prefix("0123456789abcdef").is_ok());
        assert!(validate_did_prefix("0123456789ABCDEF").is_err());
        assert!(validate_did_prefix("short").is_err());
        assert!(validate_did_prefix("0123456789abcdeg").is_err());

        assert_eq!(
            derive_did_prefix("ABCDEF0123456789999999999999999999999999999999999999999999999999")
                .unwrap(),
            "abcdef0123456789"
        );

        let loopback = CandidateEndpoint {
            addr: "127.0.0.1:47890".to_string(),
            kind: "lan".to_string(),
        };
        assert!(loopback.validate().is_err());

        let unspec = CandidateEndpoint {
            addr: "0.0.0.0:47890".to_string(),
            kind: "lan".to_string(),
        };
        assert!(unspec.validate().is_err());

        let port0 = CandidateEndpoint {
            addr: "192.168.1.5:0".to_string(),
            kind: "lan".to_string(),
        };
        assert!(port0.validate().is_err());

        let bad_kind = CandidateEndpoint {
            addr: "192.168.1.5:47890".to_string(),
            kind: "awdl".to_string(),
        };
        assert!(bad_kind.validate().is_err());
    }

    #[test]
    fn session_negotiation_frames_roundtrip() {
        let sid = encode_session_id_hex(&[0x11; SESSION_ID_LEN]);
        let offer = ClientMessage::SessionOffer {
            session_id: sid.clone(),
            target_did_prefix: "1111222233334444".to_string(),
            pairing: false,
        };
        assert_eq!(
            ClientMessage::decode_json(&offer.encode_json().unwrap()).unwrap(),
            offer
        );

        let ready = ServerMessage::SessionReady {
            session_id: sid,
            peer_did_prefix: "1111222233334444".to_string(),
            session_budget_bytes: 256 * 1024 * 1024,
        };
        assert_eq!(
            ServerMessage::decode_json(&ready.encode_json().unwrap()).unwrap(),
            ready
        );
    }
}
