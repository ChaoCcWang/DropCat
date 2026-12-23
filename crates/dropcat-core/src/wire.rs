use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::sticker::MAX_STICKER_PLAINTEXT_BYTES;
use crate::transport::ConnectIntent;
use crate::{ProtocolVersion, PROTOCOL_VERSION};

const FRAME_MAGIC: [u8; 2] = *b"DC";
const HEADER_LEN: usize = 11;
const FILE_CHUNK_IDS_LEN: usize = 32;
/// 除 FileChunk 外的帧载荷硬上限（64 KiB）。
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
/// 单条文本消息明文 UTF-8 上限（32 KiB）。
pub const MAX_MESSAGE_TEXT_BYTES: usize = 32 * 1024;
pub const FORMATTED_MESSAGE_MINOR: u16 = 3;
pub const STICKER_MINOR: u16 = 10;
pub const GROUP_CHAT_MINOR: u16 = 11;
pub(crate) const GROUP_MEMBER_ADD_MINOR: u16 = 12;
pub(crate) const GROUP_READ_RECEIPT_MINOR: u16 = 13;
pub(crate) const DEVICE_AVATAR_MINOR: u16 = 14;
const DEVICE_AVATAR_HEADER: usize = 8;
pub const MAX_GROUP_ASSET_CHUNK_BYTES: usize = 48 * 1024;
const GROUP_ASSET_CHUNK_HEADER: usize = 16 + 16 + 8 + 1;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WireSyncVectorEntry {
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub contiguous_seq: u64,
    pub ahead_mask: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WireTruncatedRange {
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub up_to_seq: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WireAckEntry {
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub upto_seq: u64,
    pub watermark: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WireAckSummaryEntry {
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub sender_seq: u64,
    pub acked_mask: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WireGroupReadProof {
    pub epoch: u32,
    pub reader_id: String,
    /// Exact (sender device ID, message ID) pairs; timestamps are not receipt watermarks.
    pub messages: Vec<(String, String)>,
    pub signature_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireAssetPullStatus {
    Ok,
    FileMissing,
    FileModified,
    Unavailable,
    Forbidden,
    BlockedByRelayLimit,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupWireMessage {
    ManifestSync {
        group_id: String,
        manifests: Vec<crate::group_crypto::SignedGroupManifest>,
        subkeys: Vec<crate::group_crypto::GroupSubkeyCert>,
        key_wraps: Vec<crate::group_crypto::SenderKeyWrap>,
    },
    /// Real-time group event. `hop == 0` is Leaf->Hub/origin; `hop == 1` is Hub->Hub
    /// (enforcing strict 1-hop Split Horizon).
    Event {
        group_id: String,
        hop: u8,
        envelope: crate::group_crypto::SignedGroupEnvelope,
    },
    SyncHello {
        group_id: String,
        local_epoch: u32,
        sync_vector: Vec<WireSyncVectorEntry>,
        held_sha256s: Vec<String>,
    },
    SyncBatch {
        group_id: String,
        events: Vec<crate::group_crypto::SignedGroupEnvelope>,
        has_more: bool,
        truncated_ranges: Vec<WireTruncatedRange>,
    },
    SyncRequest {
        group_id: String,
        sync_vector: Vec<WireSyncVectorEntry>,
    },
    SeqConflict {
        group_id: String,
        sender_gen: u64,
        conflict_seq: u64,
        min_next_seq: u64,
    },
    Ack {
        group_id: String,
        entries: Vec<WireAckEntry>,
    },
    AckSummary {
        group_id: String,
        entries: Vec<WireAckSummaryEntry>,
    },
    ReadProofs {
        group_id: String,
        proofs: Vec<WireGroupReadProof>,
    },
    AssetAnnounce {
        group_id: String,
        file_id: String,
        sha256: String,
    },
    AssetPullRequest {
        group_id: String,
        file_id: String,
        sha256: String,
        offset: u64,
        prefix_sha256_hex: Option<String>,
    },
    AssetPullResponse {
        group_id: String,
        file_id: String,
        status: WireAssetPullStatus,
        total_size: u64,
        resume_offset: u64,
    },
}

impl GroupWireMessage {
    pub fn group_id(&self) -> &str {
        match self {
            Self::ManifestSync { group_id, .. }
            | Self::Event { group_id, .. }
            | Self::SyncHello { group_id, .. }
            | Self::SyncBatch { group_id, .. }
            | Self::SyncRequest { group_id, .. }
            | Self::SeqConflict { group_id, .. }
            | Self::Ack { group_id, .. }
            | Self::AckSummary { group_id, .. }
            | Self::ReadProofs { group_id, .. }
            | Self::AssetAnnounce { group_id, .. }
            | Self::AssetPullRequest { group_id, .. }
            | Self::AssetPullResponse { group_id, .. } => group_id,
        }
    }
}
/// Sticker original file chunk plaintext upper bound (48 KiB).
pub const MAX_STICKER_CHUNK_BYTES: usize = 48 * 1024;
const STICKER_MESSAGE_MIN_PAYLOAD: usize = 24 + 16 + 16;
const STICKER_MESSAGE_MAX_PAYLOAD: usize = 24 + 16 + MAX_STICKER_PLAINTEXT_BYTES;
const STICKER_BLOB_CHUNK_MIN_PAYLOAD: usize = 8 + 16 + 32 + 8 + 16;
const STICKER_BLOB_CHUNK_MAX_PAYLOAD: usize = 8 + 16 + 32 + 8 + MAX_STICKER_CHUNK_BYTES + 16;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StickerAckState {
    Have = 0,
    Need = 1,
}

impl StickerAckState {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Have),
            1 => Some(Self::Need),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StickerBlobStatus {
    Ok = 0,
    HashMismatch = 1,
    SizeMismatch = 2,
    IoError = 3,
    Cancelled = 4,
}

impl StickerBlobStatus {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::HashMismatch),
            2 => Some(Self::SizeMismatch),
            3 => Some(Self::IoError),
            4 => Some(Self::Cancelled),
            _ => None,
        }
    }
}
pub(crate) const PATH_SWITCH_MINOR: u16 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PathSwitchStep {
    Candidate = 0,
    Prepare = 1,
    Ready = 2,
    Commit = 3,
    Applied = 4,
    Finish = 5,
    Abort = 6,
    Finished = 7,
    Cancel = 8,
    Release = 9,
    Released = 10,
}

const PATH_SWITCH_BYTES: usize = 1 + 32 + 32;
pub const DEVICE_RELAY_MINOR: u16 = 4;
pub(crate) const DEVICE_RELAY_FLOW_MINOR: u16 = 6;
pub(crate) const DEVICE_RELAY_NAME_MINOR: u16 = 7;
pub(crate) const FILE_RESUME_MINOR: u16 = 8;
pub(crate) const LAN_LINK_MEDIUM_MINOR: u16 = 9;
const NAMED_CANDIDATE_HEADER: usize = 1 + 32 + 8 + 4;
pub(crate) const DEVICE_RELAY_WINDOW: u8 = 8;
pub const MAX_DEVICE_RELAY_FRAGMENT: usize = 16 * 1024;
const DEVICE_RELAY_ID_BYTES: usize = 16;
const DEVICE_RELAY_OPEN_BODY: usize = DEVICE_RELAY_ID_BYTES + 1 + 32 + 8;
const MAX_DEVICE_RELAY_CONTROL: usize = NAMED_CANDIDATE_HEADER + MAX_DISPLAY_NAME_BYTES;

pub type DeviceRelayId = [u8; DEVICE_RELAY_ID_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DeviceRelayPurpose {
    Pairing = 0,
    Paired = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DeviceRelayCloseReason {
    Closed = 0,
    Unavailable = 1,
    Budget = 2,
    Revoked = 3,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceRelayControl {
    Capability { can_forward: bool },
    Open { id: DeviceRelayId, purpose: DeviceRelayPurpose, target: [u8; 32], window: u64 },
    Offer { id: DeviceRelayId, purpose: DeviceRelayPurpose, source: [u8; 32], window: u64 },
    Ready { id: DeviceRelayId },
    Close { id: DeviceRelayId, reason: DeviceRelayCloseReason },
    PairingWindow { window: u64, remaining_ms: u32 },
    PairingCandidate { peer: [u8; 32], window: u64, remaining_ms: u32 },
    NamedPairingCandidate { peer: [u8; 32], window: u64, remaining_ms: u32, display_name: String },
    Credit { id: DeviceRelayId, fragments: u8 },
    ReadyFlow { id: DeviceRelayId },
}

impl DeviceRelayControl {
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Capability { can_forward } => buf.extend([0, u8::from(*can_forward)]),
            Self::Open { id, purpose, target, window }
            | Self::Offer { id, purpose, source: target, window } => {
                buf.push(if matches!(self, Self::Open { .. }) { 1 } else { 2 });
                buf.extend(id);
                buf.push(*purpose as u8);
                buf.extend(target);
                buf.extend(window.to_be_bytes());
            }
            Self::PairingWindow { window, remaining_ms }
            | Self::PairingCandidate { window, remaining_ms, .. } => {
                buf.push(if matches!(self, Self::PairingWindow { .. }) { 5 } else { 6 });
                if let Self::PairingCandidate { peer, .. } = self {
                    buf.extend(peer);
                }
                buf.extend(window.to_be_bytes());
                buf.extend(remaining_ms.to_be_bytes());
            }
            Self::NamedPairingCandidate { peer, window, remaining_ms, display_name } => {
                buf.push(9);
                buf.extend(peer);
                buf.extend(window.to_be_bytes());
                buf.extend(remaining_ms.to_be_bytes());
                buf.extend(display_name.as_bytes());
            }
            Self::ReadyFlow { id } => {
                buf.push(8);
                buf.extend(id);
            }
            Self::Credit { id, fragments } => {
                buf.push(7);
                buf.extend(id);
                buf.push(*fragments);
            }
            Self::Ready { id } | Self::Close { id, .. } => {
                buf.push(if matches!(self, Self::Ready { .. }) { 3 } else { 4 });
                buf.extend(id);
                if let Self::Close { reason, .. } = self {
                    buf.push(*reason as u8);
                }
            }
        }
        buf
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "设备中继控制帧无效");
        match bytes {
            [0, mode @ 0..=1] => Ok(Self::Capability { can_forward: *mode == 1 }),
            [kind @ (1 | 2), rest @ ..] if rest.len() == DEVICE_RELAY_OPEN_BODY => {
                let id = rest[..DEVICE_RELAY_ID_BYTES].try_into().map_err(|_| invalid())?;
                let purpose = match rest[DEVICE_RELAY_ID_BYTES] {
                    0 => DeviceRelayPurpose::Pairing,
                    1 => DeviceRelayPurpose::Paired,
                    _ => return Err(invalid()),
                };
                let identity_end = DEVICE_RELAY_ID_BYTES + 1 + 32;
                let peer = rest[DEVICE_RELAY_ID_BYTES + 1..identity_end].try_into().map_err(|_| invalid())?;
                let window = u64::from_be_bytes(rest[identity_end..].try_into().map_err(|_| invalid())?);
                if (purpose == DeviceRelayPurpose::Pairing) != (window != 0) {
                    return Err(invalid());
                }
                if *kind == 1 {
                    Ok(Self::Open { id, purpose, target: peer, window })
                } else {
                    Ok(Self::Offer { id, purpose, source: peer, window })
                }
            }
            [kind @ (5 | 6), rest @ ..] if rest.len() == if *kind == 5 { 12 } else { 44 } => {
                let (peer, timing) = rest.split_at(rest.len() - 12);
                let window = u64::from_be_bytes(timing[..8].try_into().map_err(|_| invalid())?);
                let remaining_ms = u32::from_be_bytes(timing[8..].try_into().map_err(|_| invalid())?);
                if window == 0 || remaining_ms > crate::pairing_mode::MAX_PAIRING_DURATION.as_millis() as u32 {
                    return Err(invalid());
                }
                if *kind == 5 {
                    Ok(Self::PairingWindow { window, remaining_ms })
                } else {
                    Ok(Self::PairingCandidate { peer: peer.try_into().map_err(|_| invalid())?, window, remaining_ms })
                }
            }
            [9, rest @ ..] if (NAMED_CANDIDATE_HEADER..MAX_DEVICE_RELAY_CONTROL).contains(&rest.len()) => {
                let peer = rest[..32].try_into().map_err(|_| invalid())?;
                let window = u64::from_be_bytes(rest[32..40].try_into().map_err(|_| invalid())?);
                let remaining_ms = u32::from_be_bytes(rest[40..44].try_into().map_err(|_| invalid())?);
                let display_name = std::str::from_utf8(&rest[44..]).map_err(|_| invalid())?;
                if window == 0 || remaining_ms == 0
                    || remaining_ms > crate::pairing_mode::MAX_PAIRING_DURATION.as_millis() as u32
                    || display_name.trim().is_empty() || display_name.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                Ok(Self::NamedPairingCandidate { peer, window, remaining_ms, display_name: display_name.to_owned() })
            }
            [kind @ (3 | 8), id @ ..] if id.len() == DEVICE_RELAY_ID_BYTES => {
                let id = id.try_into().map_err(|_| invalid())?;
                Ok(if *kind == 3 { Self::Ready { id } } else { Self::ReadyFlow { id } })
            }
            [7, id @ .., fragments @ 1..=DEVICE_RELAY_WINDOW] if id.len() == DEVICE_RELAY_ID_BYTES => {
                Ok(Self::Credit { id: id.try_into().map_err(|_| invalid())?, fragments: *fragments })
            }
            [4, id @ .., reason] if id.len() == DEVICE_RELAY_ID_BYTES => {
                let reason = match reason {
                    0 => DeviceRelayCloseReason::Closed,
                    1 => DeviceRelayCloseReason::Unavailable,
                    2 => DeviceRelayCloseReason::Budget,
                    3 => DeviceRelayCloseReason::Revoked,
                    _ => return Err(invalid()),
                };
                Ok(Self::Close { id: id.try_into().map_err(|_| invalid())?, reason })
            }
            _ => Err(invalid()),
        }
    }
}
const FORMATTED_HEADER_BYTES: usize = 9; // Timestamp and authenticated format code.
const FORMATTED_MARKDOWN: u8 = 1;
const MIN_FORMATTED_PAYLOAD: usize = 24 + 16 + FORMATTED_HEADER_BYTES + 1;
const MAX_FORMATTED_PAYLOAD: usize = MIN_FORMATTED_PAYLOAD - 1 + MAX_MESSAGE_TEXT_BYTES;

/// Preserve Markdown whitespace but keep the source compatible with legacy C-string clients.
pub fn normalize_markdown_source(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\0') {
        std::borrow::Cow::Owned(text.replace('\0', "�"))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

pub(crate) fn encode_formatted_plaintext(timestamp: i64, text: &str) -> Result<Vec<u8>, crate::CoreError> {
    if text.trim().is_empty() || text.len() > MAX_MESSAGE_TEXT_BYTES {
        return Err(crate::CoreError::InvalidInput);
    }
    let mut payload = Vec::with_capacity(FORMATTED_HEADER_BYTES + text.len());
    payload.extend_from_slice(&timestamp.to_be_bytes());
    payload.push(FORMATTED_MARKDOWN);
    payload.extend_from_slice(text.as_bytes());
    Ok(payload)
}

pub(crate) fn decode_formatted_plaintext(payload: &[u8]) -> Result<(i64, &str), crate::CoreError> {
    use crate::CoreError::InvalidInput;
    if !(FORMATTED_HEADER_BYTES + 1..=FORMATTED_HEADER_BYTES + MAX_MESSAGE_TEXT_BYTES).contains(&payload.len())
        || payload[8] != FORMATTED_MARKDOWN
    {
        return Err(InvalidInput);
    }
    let timestamp = i64::from_be_bytes(payload[..8].try_into().map_err(|_| InvalidInput)?);
    let text = std::str::from_utf8(&payload[FORMATTED_HEADER_BYTES..]).map_err(|_| InvalidInput)?;
    if text.trim().is_empty() {
        return Err(InvalidInput);
    }
    Ok((timestamp, text))
}
/// 旧版或尚未协商时的文件分块数据上限（48 KiB，不含两个 ID）。
pub const MAX_FILE_CHUNK_BYTES: usize = 48 * 1024;
/// 大分块协商后的文件分块数据硬上限（1 MiB，不含两个 ID）。
pub const LARGE_FILE_CHUNK_BYTES: usize = 1024 * 1024;
/// 支持大分块的最低协议次版本。
pub const LARGE_FILE_CHUNK_MINOR: u16 = 2;
/// 单次文件请求允许包含的最大普通文件数量。
pub const MAX_FILES_PER_OFFER: usize = 64;
/// 单条 PeerEndpoints 帧允许交换的最大网口地址数量。
pub const MAX_EXCHANGED_ENDPOINTS: usize = 16;
pub(crate) const MAX_DISPLAY_NAME_BYTES: usize = 256;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EndpointHint {
    Lan = 0,
    LinkLocal = 1,
}

impl EndpointHint {
    const fn to_u8(self) -> u8 {
        self as u8
    }

    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Lan),
            1 => Some(Self::LinkLocal),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EndpointAddr {
    pub ip: IpAddr,
    pub hint: EndpointHint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileOfferEntry {
    pub file_id: [u8; 16],
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileResumeState {
    Unavailable,
    Completed,
    Partial { offset: u64, prefix_sha256: [u8; 32] },
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrameTag {
    PairingHello = 0x01,
    PairingCommitment = 0x02,
    PairingInitiatorPub = 0x03,
    PairingResponderPub = 0x04,
    PairingConfirm = 0x05,
    PairingCommitAck = 0x06,
    PairingAbort = 0x07,
    /// 通知对端：本机已主动解除双方配对（对端应立即同步解除并保留历史）。
    PairingRevoked = 0x08,
    SessionHello = 0x10,
    Ping = 0x11,
    Pong = 0x12,
    /// 已认证会话内交换本机有效局域网网口列表。
    PeerEndpoints = 0x13,
    /// ProbeOnly 连接的轻量保活/延迟探针请求。
    PathProbe = 0x14,
    /// ProbeOnly 连接的探针响应。
    PathProbeAck = 0x15,
    LanLinkMedium = 0x16,
    DeviceAvatar = 0x17,
    MessageEncrypted = 0x20,
    MessageAck = 0x21,
    ReadReceipt = 0x22,
    Recall = 0x23,
    RecallResult = 0x24,
    FormattedMessageEncrypted = 0x25,
    StickerMessageEncrypted = 0x26,
    StickerMessageAck = 0x27,
    StickerBlobChunk = 0x28,
    StickerBlobAck = 0x29,
    StickerBlobCancel = 0x2A,
    StickerBlobCredit = 0x2B,
    FileOffer = 0x30,
    FileOfferResponse = 0x31,
    FileChunk = 0x32,
    FileComplete = 0x33,
    FileResult = 0x34,
    /// 接收端已落盘字节数回报，用于让发送端展示真实接收进度。
    FileProgress = 0x36,
    FileCancel = 0x35,
    /// 图片消息请求；接收端按策略自动接收，不进入人工确认流程。
    ImageOffer = 0x37,
    FileResume = 0x38,
    FileResumeResponse = 0x39,
    DeviceRelayControl = 0x40,
    DeviceRelayData = 0x41,
    PathSwitch = 0x42,
    GroupControl = 0x50,
    GroupAssetChunk = 0x51,
    GroupHello = 0x52,
}

impl TryFrom<u8> for FrameTag {
    type Error = io::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::PairingHello),
            0x02 => Ok(Self::PairingCommitment),
            0x03 => Ok(Self::PairingInitiatorPub),
            0x04 => Ok(Self::PairingResponderPub),
            0x05 => Ok(Self::PairingConfirm),
            0x06 => Ok(Self::PairingCommitAck),
            0x07 => Ok(Self::PairingAbort),
            0x08 => Ok(Self::PairingRevoked),
            0x10 => Ok(Self::SessionHello),
            0x11 => Ok(Self::Ping),
            0x12 => Ok(Self::Pong),
            0x13 => Ok(Self::PeerEndpoints),
            0x14 => Ok(Self::PathProbe),
            0x15 => Ok(Self::PathProbeAck),
            0x16 => Ok(Self::LanLinkMedium),
            0x17 => Ok(Self::DeviceAvatar),
            0x20 => Ok(Self::MessageEncrypted),
            0x21 => Ok(Self::MessageAck),
            0x22 => Ok(Self::ReadReceipt),
            0x23 => Ok(Self::Recall),
            0x24 => Ok(Self::RecallResult),
            0x25 => Ok(Self::FormattedMessageEncrypted),
            0x26 => Ok(Self::StickerMessageEncrypted),
            0x27 => Ok(Self::StickerMessageAck),
            0x28 => Ok(Self::StickerBlobChunk),
            0x29 => Ok(Self::StickerBlobAck),
            0x2A => Ok(Self::StickerBlobCancel),
            0x2B => Ok(Self::StickerBlobCredit),
            0x30 => Ok(Self::FileOffer),
            0x31 => Ok(Self::FileOfferResponse),
            0x32 => Ok(Self::FileChunk),
            0x33 => Ok(Self::FileComplete),
            0x34 => Ok(Self::FileResult),
            0x35 => Ok(Self::FileCancel),
            0x36 => Ok(Self::FileProgress),
            0x37 => Ok(Self::ImageOffer),
            0x38 => Ok(Self::FileResume),
            0x39 => Ok(Self::FileResumeResponse),
            0x40 => Ok(Self::DeviceRelayControl),
            0x41 => Ok(Self::DeviceRelayData),
            0x42 => Ok(Self::PathSwitch),
            0x50 => Ok(Self::GroupControl),
            0x51 => Ok(Self::GroupAssetChunk),
            0x52 => Ok(Self::GroupHello),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "未知的控制协议帧类型",
            )),
        }
    }
}

/// 双向认证 TLS 1.3 隧道内的版本化控制帧。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireFrame {
    PairingHello {
        display_name: String,
        listen_port: u16,
    },
    PairingCommitment {
        commitment: [u8; 32],
    },
    PairingInitiatorPub {
        ephemeral_pub: [u8; 32],
    },
    PairingResponderPub {
        ephemeral_pub: [u8; 32],
    },
    PairingConfirm {
        proof: [u8; 32],
    },
    PairingCommitAck {
        ack: [u8; 32],
    },
    PairingAbort {
        reason_code: u8,
    },
    /// 已主动解除配对的通知帧（仅在已认证连接上或为送达该通知的握手中下发）。
    PairingRevoked {
        reason_code: u8,
    },
    SessionHello {
        display_name: String,
        listen_port: u16,
        connect_intent: ConnectIntent,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    PeerEndpoints {
        listen_port: u16,
        addresses: Vec<EndpointAddr>,
    },
    PathProbe {
        nonce: u64,
    },
    PathProbeAck {
        nonce: u64,
    },
    /// Whether this socket uses a confirmed physical Ethernet interface on the sender.
    LanLinkMedium { wired: bool },
    /// 经每连接 MessageCryptoSession 二次加密（ChaCha20-Poly1305 AEAD）的文字消息帧。
    MessageEncrypted {
        seq: u64,
        message_id: [u8; 16],
        ciphertext: Vec<u8>,
    },
    /// Formatted text uses a distinct authenticated encryption domain.
    FormattedMessageEncrypted {
        seq: u64,
        message_id: [u8; 16],
        ciphertext: Vec<u8>,
    },
    /// 经每连接加密会话二次加密的贴纸消息（元数据与内联缩略图）。
    StickerMessageEncrypted {
        seq: u64,
        message_id: [u8; 16],
        ciphertext: Vec<u8>,
    },
    /// 接收方确认贴纸消息并告知本地是否已有该资源。
    StickerMessageAck {
        message_id: [u8; 16],
        state: StickerAckState,
    },
    /// 贴纸原始文件加密分片。
    StickerBlobChunk {
        seq: u64,
        message_id: [u8; 16],
        hash: [u8; 32],
        offset: u64,
        ciphertext: Vec<u8>,
    },
    /// 贴纸原始文件接收结果。
    StickerBlobAck {
        message_id: [u8; 16],
        hash: [u8; 32],
        status: StickerBlobStatus,
    },
    /// 中止某次贴纸原始文件传输。
    StickerBlobCancel {
        message_id: [u8; 16],
        hash: [u8; 32],
        reason_code: u8,
    },
    /// 接收方授予发送方额外分片窗口额度。
    StickerBlobCredit {
        message_id: [u8; 16],
        hash: [u8; 32],
        credits: u32,
    },
    /// 接收端完成 SQLite 持久化后回传的幂等确认帧。
    MessageAck {
        message_id: [u8; 16],
    },
    /// 接收端已读水位：覆盖到 `created_at`、`kind` 与 `target_id` 对应的入站项。
    ReadReceipt {
        created_at_ms: i64,
        kind: u8,
        target_id: [u8; 16],
        read_at_ms: i64,
    },
    /// 发送方撤回文本或文件/图片。
    Recall {
        target_kind: u8,
        target_id: [u8; 16],
    },
    /// 接收方对撤回请求的处理结果（主要用于文件完成竞态）。
    RecallResult {
        target_kind: u8,
        target_id: [u8; 16],
        outcome: u8,
    },
    /// 发起多文件接收请求（确认前绝不发送文件内容）。
    FileOffer {
        request_id: [u8; 16],
        files: Vec<FileOfferEntry>,
    },
    /// 发起图片消息请求；接收端按类型/大小/内容校验后自动接收。
    ImageOffer {
        request_id: [u8; 16],
        files: Vec<FileOfferEntry>,
    },
    /// 接收端对整批文件请求的同意或拒绝响应。
    FileOfferResponse {
        request_id: [u8; 16],
        accepted: bool,
        reason_code: u8,
    },
    /// 双向认证 TLS 隧道内的顺序文件流分块（不做应用层二次加密）。
    FileChunk {
        request_id: [u8; 16],
        file_id: [u8; 16],
        data: Vec<u8>,
    },
    /// 单个文件全部分块发送完成，附带流式 SHA-256 摘要。
    FileComplete {
        request_id: [u8; 16],
        file_id: [u8; 16],
        sha256: [u8; 32],
    },
    /// 接收端落盘校验结果回报（成功或失败原因）。
    FileResult {
        request_id: [u8; 16],
        file_id: [u8; 16],
        ok: bool,
        error: String,
    },
    /// 接收端已确认落盘的累计字节数（发送端据此显示真实进度）。
    FileProgress {
        request_id: [u8; 16],
        file_id: [u8; 16],
        transferred: u64,
    },
    /// 在新会话上查询本次请求中已获接收许可的文件断点。
    FileResume { request_id: [u8; 16], files: Vec<[u8; 16]> },
    FileResumeResponse { request_id: [u8; 16], files: Vec<([u8; 16], FileResumeState)> },
    /// 中止整个文件传输请求。
    FileCancel {
        request_id: [u8; 16],
        reason: String,
    },
    /// The sender identity is the authenticated TLS peer; empty data clears the avatar.
    DeviceAvatar { version: i64, data: Vec<u8> },
    DeviceRelayControl(DeviceRelayControl),
    DeviceRelayData { id: DeviceRelayId, bytes: Vec<u8> },
    PathSwitch { step: PathSwitchStep, previous: [u8; 32], candidate: [u8; 32] },
    GroupControl(Box<GroupWireMessage>),
    GroupHello { group_id: [u8; 16] },
    GroupAssetChunk {
        group_id: [u8; 16],
        file_id: [u8; 16],
        offset: u64,
        eof: bool,
        data: Vec<u8>,
    },
}

impl WireFrame {
    pub(crate) fn is_device_relay(&self) -> bool {
        matches!(self, Self::DeviceRelayControl(_) | Self::DeviceRelayData { .. })
    }

    fn tag(&self) -> FrameTag {
        match self {
            Self::PairingHello { .. } => FrameTag::PairingHello,
            Self::PairingCommitment { .. } => FrameTag::PairingCommitment,
            Self::PairingInitiatorPub { .. } => FrameTag::PairingInitiatorPub,
            Self::PairingResponderPub { .. } => FrameTag::PairingResponderPub,
            Self::PairingConfirm { .. } => FrameTag::PairingConfirm,
            Self::PairingCommitAck { .. } => FrameTag::PairingCommitAck,
            Self::PairingAbort { .. } => FrameTag::PairingAbort,
            Self::PairingRevoked { .. } => FrameTag::PairingRevoked,
            Self::SessionHello { .. } => FrameTag::SessionHello,
            Self::Ping { .. } => FrameTag::Ping,
            Self::Pong { .. } => FrameTag::Pong,
            Self::PeerEndpoints { .. } => FrameTag::PeerEndpoints,
            Self::PathProbe { .. } => FrameTag::PathProbe,
            Self::PathProbeAck { .. } => FrameTag::PathProbeAck,
            Self::LanLinkMedium { .. } => FrameTag::LanLinkMedium,
            Self::DeviceAvatar { .. } => FrameTag::DeviceAvatar,
            Self::MessageEncrypted { .. } => FrameTag::MessageEncrypted,
            Self::FormattedMessageEncrypted { .. } => FrameTag::FormattedMessageEncrypted,
            Self::StickerMessageEncrypted { .. } => FrameTag::StickerMessageEncrypted,
            Self::StickerMessageAck { .. } => FrameTag::StickerMessageAck,
            Self::StickerBlobChunk { .. } => FrameTag::StickerBlobChunk,
            Self::StickerBlobAck { .. } => FrameTag::StickerBlobAck,
            Self::StickerBlobCancel { .. } => FrameTag::StickerBlobCancel,
            Self::StickerBlobCredit { .. } => FrameTag::StickerBlobCredit,
            Self::MessageAck { .. } => FrameTag::MessageAck,
            Self::ReadReceipt { .. } => FrameTag::ReadReceipt,
            Self::Recall { .. } => FrameTag::Recall,
            Self::RecallResult { .. } => FrameTag::RecallResult,
            Self::FileOffer { .. } => FrameTag::FileOffer,
            Self::ImageOffer { .. } => FrameTag::ImageOffer,
            Self::FileOfferResponse { .. } => FrameTag::FileOfferResponse,
            Self::FileChunk { .. } => FrameTag::FileChunk,
            Self::FileComplete { .. } => FrameTag::FileComplete,
            Self::FileResult { .. } => FrameTag::FileResult,
            Self::FileProgress { .. } => FrameTag::FileProgress,
            Self::FileResume { .. } => FrameTag::FileResume,
            Self::FileResumeResponse { .. } => FrameTag::FileResumeResponse,
            Self::FileCancel { .. } => FrameTag::FileCancel,
            Self::DeviceRelayControl(_) => FrameTag::DeviceRelayControl,
            Self::PathSwitch { .. } => FrameTag::PathSwitch,
            Self::DeviceRelayData { .. } => FrameTag::DeviceRelayData,
            Self::GroupControl(_) => FrameTag::GroupControl,
            Self::GroupHello { .. } => FrameTag::GroupHello,
            Self::GroupAssetChunk { .. } => FrameTag::GroupAssetChunk,
        }
    }

    fn encode_payload(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::PairingHello {
                display_name,
                listen_port,
            } => {
                let bytes = display_name.as_bytes();
                if bytes.len() > MAX_DISPLAY_NAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "展示名称长度超限",
                    ));
                }
                let mut buf = Vec::with_capacity(4 + bytes.len());
                buf.extend_from_slice(&listen_port.to_be_bytes());
                buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                buf.extend_from_slice(bytes);
                Ok(buf)
            }
            Self::SessionHello {
                display_name,
                listen_port,
                connect_intent,
            } => {
                let bytes = display_name.as_bytes();
                if bytes.len() > MAX_DISPLAY_NAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "展示名称长度超限",
                    ));
                }
                let mut buf = Vec::with_capacity(5 + bytes.len());
                buf.extend_from_slice(&listen_port.to_be_bytes());
                buf.push(connect_intent.to_u8());
                buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                buf.extend_from_slice(bytes);
                Ok(buf)
            }
            Self::PeerEndpoints {
                listen_port,
                addresses,
            } => {
                if addresses.len() > MAX_EXCHANGED_ENDPOINTS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "网口地址数量超限",
                    ));
                }
                let mut buf = Vec::with_capacity(3 + addresses.len() * 18);
                buf.extend_from_slice(&listen_port.to_be_bytes());
                buf.push(addresses.len() as u8);
                for entry in addresses {
                    match entry.ip {
                        IpAddr::V4(v4) => {
                            buf.push(4);
                            buf.push(entry.hint.to_u8());
                            buf.extend_from_slice(&v4.octets());
                        }
                        IpAddr::V6(v6) => {
                            buf.push(6);
                            buf.push(entry.hint.to_u8());
                            buf.extend_from_slice(&v6.octets());
                        }
                    }
                }
                Ok(buf)
            }
            Self::LanLinkMedium { wired } => Ok(vec![u8::from(*wired)]),
            Self::PathProbe { nonce } | Self::PathProbeAck { nonce } => {
                Ok(nonce.to_be_bytes().to_vec())
            }
            Self::PairingCommitment { commitment } => Ok(commitment.to_vec()),
            Self::PairingInitiatorPub { ephemeral_pub }
            | Self::PairingResponderPub { ephemeral_pub } => Ok(ephemeral_pub.to_vec()),
            Self::PairingConfirm { proof } => Ok(proof.to_vec()),
            Self::PairingCommitAck { ack } => Ok(ack.to_vec()),
            Self::PairingAbort { reason_code } => Ok(vec![*reason_code]),
            Self::PairingRevoked { reason_code } => Ok(vec![*reason_code]),
            Self::Ping { nonce } | Self::Pong { nonce } => Ok(nonce.to_be_bytes().to_vec()),
            Self::MessageEncrypted {
                seq,
                message_id,
                ciphertext,
            }
            | Self::FormattedMessageEncrypted { seq, message_id, ciphertext } => {
                if ciphertext.len() < 16 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "加密消息载荷长度不足"));
                }
                let len = 24usize.saturating_add(ciphertext.len());
                validate_payload_len(self.tag(), len, MAX_FILE_CHUNK_BYTES, io::ErrorKind::InvalidInput)?;
                let mut buf = Vec::with_capacity(len);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(ciphertext);
                Ok(buf)
            }
            Self::StickerMessageEncrypted {
                seq,
                message_id,
                ciphertext,
            } => {
                if ciphertext.len() < 16 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "贴纸消息载荷长度不足"));
                }
                let len = 24usize.saturating_add(ciphertext.len());
                validate_payload_len(
                    FrameTag::StickerMessageEncrypted,
                    len,
                    MAX_FILE_CHUNK_BYTES,
                    io::ErrorKind::InvalidInput,
                )?;
                let mut buf = Vec::with_capacity(len);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(ciphertext);
                Ok(buf)
            }
            Self::StickerMessageAck { message_id, state } => {
                let mut buf = Vec::with_capacity(17);
                buf.extend_from_slice(message_id);
                buf.push(*state as u8);
                Ok(buf)
            }
            Self::StickerBlobChunk {
                seq,
                message_id,
                hash,
                offset,
                ciphertext,
            } => {
                if ciphertext.len() < 16 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "贴纸分片载荷长度不足"));
                }
                let len = 64usize.saturating_add(ciphertext.len());
                validate_payload_len(
                    FrameTag::StickerBlobChunk,
                    len,
                    MAX_FILE_CHUNK_BYTES,
                    io::ErrorKind::InvalidInput,
                )?;
                let mut buf = Vec::with_capacity(len);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(hash);
                buf.extend_from_slice(&offset.to_be_bytes());
                buf.extend_from_slice(ciphertext);
                Ok(buf)
            }
            Self::StickerBlobAck { message_id, hash, status } => {
                let mut buf = Vec::with_capacity(49);
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(hash);
                buf.push(*status as u8);
                Ok(buf)
            }
            Self::StickerBlobCancel { message_id, hash, reason_code } => {
                let mut buf = Vec::with_capacity(49);
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(hash);
                buf.push(*reason_code);
                Ok(buf)
            }
            Self::StickerBlobCredit { message_id, hash, credits } => {
                let mut buf = Vec::with_capacity(52);
                buf.extend_from_slice(message_id);
                buf.extend_from_slice(hash);
                buf.extend_from_slice(&credits.to_be_bytes());
                Ok(buf)
            }
            Self::MessageAck { message_id } => Ok(message_id.to_vec()),
            Self::ReadReceipt {
                created_at_ms,
                kind,
                target_id,
                read_at_ms,
            } => {
                let mut buf = Vec::with_capacity(33);
                buf.extend_from_slice(&created_at_ms.to_be_bytes());
                buf.push(*kind);
                buf.extend_from_slice(target_id);
                buf.extend_from_slice(&read_at_ms.to_be_bytes());
                Ok(buf)
            }
            Self::Recall {
                target_kind,
                target_id,
            } => {
                let mut buf = Vec::with_capacity(17);
                buf.push(*target_kind);
                buf.extend_from_slice(target_id);
                Ok(buf)
            }
            Self::RecallResult {
                target_kind,
                target_id,
                outcome,
            } => {
                let mut buf = Vec::with_capacity(18);
                buf.push(*target_kind);
                buf.extend_from_slice(target_id);
                buf.push(*outcome);
                Ok(buf)
            }
            Self::FileOffer { request_id, files } | Self::ImageOffer { request_id, files } => {
                encode_file_entries(request_id, files)
            }
            Self::FileOfferResponse {
                request_id,
                accepted,
                reason_code,
            } => {
                let mut buf = Vec::with_capacity(18);
                buf.extend_from_slice(request_id);
                buf.push(u8::from(*accepted));
                buf.push(*reason_code);
                Ok(buf)
            }
            Self::FileChunk {
                request_id,
                file_id,
                data,
            } => {
                let payload_len = FILE_CHUNK_IDS_LEN.saturating_add(data.len());
                validate_payload_len(
                    FrameTag::FileChunk,
                    payload_len,
                    LARGE_FILE_CHUNK_BYTES,
                    io::ErrorKind::InvalidInput,
                )?;
                let mut buf = Vec::with_capacity(payload_len);
                buf.extend_from_slice(request_id);
                buf.extend_from_slice(file_id);
                buf.extend_from_slice(data);
                Ok(buf)
            }
            Self::FileComplete {
                request_id,
                file_id,
                sha256,
            } => {
                let mut buf = Vec::with_capacity(64);
                buf.extend_from_slice(request_id);
                buf.extend_from_slice(file_id);
                buf.extend_from_slice(sha256);
                Ok(buf)
            }
            Self::FileResult {
                request_id,
                file_id,
                ok,
                error,
            } => {
                let err_bytes = error.as_bytes();
                if err_bytes.len() > 512 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "结果描述过长",
                    ));
                }
                let mut buf = Vec::with_capacity(35 + err_bytes.len());
                buf.extend_from_slice(request_id);
                buf.extend_from_slice(file_id);
                buf.push(u8::from(*ok));
                buf.extend_from_slice(&(err_bytes.len() as u16).to_be_bytes());
                buf.extend_from_slice(err_bytes);
                Ok(buf)
            }
            Self::FileProgress {
                request_id,
                file_id,
                transferred,
            } => {
                let mut buf = Vec::with_capacity(40);
                buf.extend_from_slice(request_id);
                buf.extend_from_slice(file_id);
                buf.extend_from_slice(&transferred.to_be_bytes());
                Ok(buf)
            }
            Self::PathSwitch { step, previous, candidate } => {
                let mut payload = Vec::with_capacity(PATH_SWITCH_BYTES);
                payload.push(*step as u8);
                payload.extend(previous);
                payload.extend(candidate);
                Ok(payload)
            }
            Self::DeviceRelayControl(control) => Ok(control.encode()),
            Self::DeviceRelayData { id, bytes } => {
                let len = DEVICE_RELAY_ID_BYTES.saturating_add(bytes.len());
                validate_payload_len(FrameTag::DeviceRelayData, len, 0, io::ErrorKind::InvalidInput)?;
                let mut payload = Vec::with_capacity(len);
                payload.extend(id);
                payload.extend(bytes);
                Ok(payload)
            }
            Self::FileResume { request_id, files } => {
                let mut buf = encode_resume_header(request_id, files.len())?;
                for id in files { buf.extend_from_slice(id); }
                Ok(buf)
            }
            Self::FileResumeResponse { request_id, files } => {
                let mut buf = encode_resume_header(request_id, files.len())?;
                for (id, state) in files {
                    buf.extend_from_slice(id);
                    match state {
                        FileResumeState::Unavailable => buf.push(0),
                        FileResumeState::Completed => buf.push(1),
                        FileResumeState::Partial { offset, prefix_sha256 } => {
                            buf.push(2);
                            buf.extend_from_slice(&offset.to_be_bytes());
                            buf.extend_from_slice(prefix_sha256);
                        }
                    }
                }
                Ok(buf)
            }
            Self::FileCancel { request_id, reason } => {
                let bytes = reason.as_bytes();
                if bytes.len() > 512 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "取消原因过长",
                    ));
                }
                let mut buf = Vec::with_capacity(18 + bytes.len());
                buf.extend_from_slice(request_id);
                buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                buf.extend_from_slice(bytes);
                Ok(buf)
            }
            Self::DeviceAvatar { version, data } => {
                if *version <= 0 || data.len() > dropcat_storage::MAX_DEVICE_AVATAR_BYTES {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "设备头像帧无效"));
                }
                let mut buf = Vec::with_capacity(DEVICE_AVATAR_HEADER + data.len());
                buf.extend_from_slice(&version.to_be_bytes());
                buf.extend_from_slice(data);
                Ok(buf)
            }
            Self::GroupHello { group_id } => Ok(group_id.to_vec()),
            Self::GroupControl(msg) => {
                let buf = serde_json::to_vec(msg)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "群控制帧编码失败"))?;
                if buf.is_empty() || buf.len() > MAX_CONTROL_FRAME_BYTES {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "群控制帧超过 64 KiB 上限"));
                }
                Ok(buf)
            }
            Self::GroupAssetChunk {
                group_id,
                file_id,
                offset,
                eof,
                data,
            } => {
                if data.len() > MAX_GROUP_ASSET_CHUNK_BYTES || (!eof && data.is_empty()) {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "群资产分片超限"));
                }
                let mut buf = Vec::with_capacity(GROUP_ASSET_CHUNK_HEADER + data.len());
                buf.extend_from_slice(group_id);
                buf.extend_from_slice(file_id);
                buf.extend_from_slice(&offset.to_be_bytes());
                buf.push(u8::from(*eof));
                buf.extend_from_slice(data);
                Ok(buf)
            }
        }
    }

    fn decode_payload(tag: FrameTag, payload: &[u8]) -> io::Result<Self> {
        let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg);
        match tag {
            FrameTag::PairingHello => {
                if payload.len() < 4 {
                    return Err(invalid("Hello 帧长度不足"));
                }
                let listen_port = u16::from_be_bytes([payload[0], payload[1]]);
                let name_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
                if name_len > MAX_DISPLAY_NAME_BYTES || payload.len() != 4 + name_len {
                    return Err(invalid("Hello 名称长度无效"));
                }
                let display_name = std::str::from_utf8(&payload[4..])
                    .map_err(|_| invalid("Hello 名称不是有效 UTF-8"))?
                    .to_owned();
                Ok(Self::PairingHello {
                    display_name,
                    listen_port,
                })
            }
            FrameTag::SessionHello => {
                if payload.len() < 5 {
                    return Err(invalid("SessionHello 帧长度不足"));
                }
                let listen_port = u16::from_be_bytes([payload[0], payload[1]]);
                let connect_intent = ConnectIntent::from_u8(payload[2])
                    .ok_or_else(|| invalid("SessionHello 连接意图无效"))?;
                let name_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
                if name_len > MAX_DISPLAY_NAME_BYTES || payload.len() != 5 + name_len {
                    return Err(invalid("SessionHello 名称长度无效"));
                }
                let display_name = std::str::from_utf8(&payload[5..])
                    .map_err(|_| invalid("SessionHello 名称不是有效 UTF-8"))?
                    .to_owned();
                Ok(Self::SessionHello {
                    display_name,
                    listen_port,
                    connect_intent,
                })
            }
            FrameTag::PeerEndpoints => {
                if payload.len() < 3 {
                    return Err(invalid("PeerEndpoints 帧长度不足"));
                }
                let listen_port = u16::from_be_bytes([payload[0], payload[1]]);
                let count = usize::from(payload[2]);
                if count > MAX_EXCHANGED_ENDPOINTS {
                    return Err(invalid("PeerEndpoints 地址数量超限"));
                }
                let mut offset = 3usize;
                let mut addresses = Vec::with_capacity(count);
                for _ in 0..count {
                    if offset + 2 > payload.len() {
                        return Err(invalid("PeerEndpoints 条目头截断"));
                    }
                    let family = payload[offset];
                    let hint = EndpointHint::from_u8(payload[offset + 1])
                        .ok_or_else(|| invalid("PeerEndpoints 提示类型无效"))?;
                    offset += 2;
                    let ip = match family {
                        4 => {
                            let bytes: [u8; 4] = payload
                                .get(offset..offset + 4)
                                .ok_or_else(|| invalid("PeerEndpoints IPv4 截断"))?
                                .try_into()
                                .map_err(|_| invalid("PeerEndpoints IPv4 无效"))?;
                            offset += 4;
                            IpAddr::V4(Ipv4Addr::from(bytes))
                        }
                        6 => {
                            let bytes: [u8; 16] = payload
                                .get(offset..offset + 16)
                                .ok_or_else(|| invalid("PeerEndpoints IPv6 截断"))?
                                .try_into()
                                .map_err(|_| invalid("PeerEndpoints IPv6 无效"))?;
                            offset += 16;
                            IpAddr::V6(Ipv6Addr::from(bytes))
                        }
                        _ => return Err(invalid("PeerEndpoints 地址族无效")),
                    };
                    addresses.push(EndpointAddr { ip, hint });
                }
                if offset != payload.len() {
                    return Err(invalid("PeerEndpoints 含多余尾随字节"));
                }
                Ok(Self::PeerEndpoints {
                    listen_port,
                    addresses,
                })
            }
            FrameTag::PathProbe => {
                let nonce = u64::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| invalid("PathProbe 载荷长度必须为 8 字节"))?,
                );
                Ok(Self::PathProbe { nonce })
            }
            FrameTag::LanLinkMedium => match payload {
                [0] => Ok(Self::LanLinkMedium { wired: false }),
                [1] => Ok(Self::LanLinkMedium { wired: true }),
                _ => Err(invalid("局域网连接介质标记无效")),
            },
            FrameTag::PathProbeAck => {
                let nonce = u64::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| invalid("PathProbeAck 载荷长度必须为 8 字节"))?,
                );
                Ok(Self::PathProbeAck { nonce })
            }
            FrameTag::PairingCommitment => {
                let commitment: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| invalid("Commitment 长度必须为 32 字节"))?;
                Ok(Self::PairingCommitment { commitment })
            }
            FrameTag::PairingInitiatorPub => {
                let ephemeral_pub: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| invalid("发起方临时公钥长度必须为 32 字节"))?;
                Ok(Self::PairingInitiatorPub { ephemeral_pub })
            }
            FrameTag::PairingResponderPub => {
                let ephemeral_pub: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| invalid("响应方临时公钥长度必须为 32 字节"))?;
                Ok(Self::PairingResponderPub { ephemeral_pub })
            }
            FrameTag::PairingConfirm => {
                let proof: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| invalid("确认 MAC 长度必须为 32 字节"))?;
                Ok(Self::PairingConfirm { proof })
            }
            FrameTag::PairingCommitAck => {
                let ack: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| invalid("提交确认 MAC 长度必须为 32 字节"))?;
                Ok(Self::PairingCommitAck { ack })
            }
            FrameTag::PairingAbort => {
                if payload.len() != 1 {
                    return Err(invalid("中止帧长度无效"));
                }
                Ok(Self::PairingAbort {
                    reason_code: payload[0],
                })
            }
            FrameTag::PairingRevoked => {
                if payload.len() != 1 {
                    return Err(invalid("解除配对通知帧长度无效"));
                }
                Ok(Self::PairingRevoked {
                    reason_code: payload[0],
                })
            }
            FrameTag::Ping => {
                let nonce = u64::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| invalid("Ping 载荷长度必须为 8 字节"))?,
                );
                Ok(Self::Ping { nonce })
            }
            FrameTag::Pong => {
                let nonce = u64::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| invalid("Pong 载荷长度必须为 8 字节"))?,
                );
                Ok(Self::Pong { nonce })
            }
            FrameTag::MessageEncrypted | FrameTag::FormattedMessageEncrypted => {
                if payload.len() < 24 + 16 {
                    return Err(invalid("加密消息帧长度不足"));
                }
                let seq = u64::from_be_bytes(
                    payload[0..8]
                        .try_into()
                        .map_err(|_| invalid("消息序号无效"))?,
                );
                let message_id: [u8; 16] = payload[8..24]
                    .try_into()
                    .map_err(|_| invalid("消息 ID 无效"))?;
                let ciphertext = payload[24..].to_vec();
                if tag == FrameTag::FormattedMessageEncrypted {
                    Ok(Self::FormattedMessageEncrypted { seq, message_id, ciphertext })
                } else {
                    Ok(Self::MessageEncrypted { seq, message_id, ciphertext })
                }
            }
            FrameTag::MessageAck => {
                let message_id: [u8; 16] = payload
                    .try_into()
                    .map_err(|_| invalid("消息确认 ID 长度必须为 16 字节"))?;
                Ok(Self::MessageAck { message_id })
            }
            FrameTag::StickerMessageEncrypted => {
                if payload.len() < STICKER_MESSAGE_MIN_PAYLOAD {
                    return Err(invalid("贴纸消息帧长度不足"));
                }
                let seq = u64::from_be_bytes(
                    payload[0..8].try_into().map_err(|_| invalid("贴纸消息序号无效"))?,
                );
                let message_id: [u8; 16] = payload[8..24]
                    .try_into()
                    .map_err(|_| invalid("贴纸消息 ID 无效"))?;
                let ciphertext = payload[24..].to_vec();
                Ok(Self::StickerMessageEncrypted { seq, message_id, ciphertext })
            }
            FrameTag::StickerMessageAck => {
                if payload.len() != 17 {
                    return Err(invalid("贴纸消息确认帧长度无效"));
                }
                let message_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("贴纸消息 ID 无效"))?;
                let state = StickerAckState::from_u8(payload[16])
                    .ok_or_else(|| invalid("贴纸资源状态无效"))?;
                Ok(Self::StickerMessageAck { message_id, state })
            }
            FrameTag::StickerBlobChunk => {
                if !(STICKER_BLOB_CHUNK_MIN_PAYLOAD..=STICKER_BLOB_CHUNK_MAX_PAYLOAD)
                    .contains(&payload.len())
                {
                    return Err(invalid("贴纸分片帧长度无效"));
                }
                let seq = u64::from_be_bytes(
                    payload[0..8].try_into().map_err(|_| invalid("贴纸分片序号无效"))?,
                );
                let message_id: [u8; 16] = payload[8..24]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片消息 ID 无效"))?;
                let hash: [u8; 32] = payload[24..56]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片 hash 无效"))?;
                let offset = u64::from_be_bytes(
                    payload[56..64].try_into().map_err(|_| invalid("贴纸分片偏移无效"))?,
                );
                let ciphertext = payload[64..].to_vec();
                Ok(Self::StickerBlobChunk { seq, message_id, hash, offset, ciphertext })
            }
            FrameTag::StickerBlobAck => {
                if payload.len() != 49 {
                    return Err(invalid("贴纸分片确认帧长度无效"));
                }
                let message_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片消息 ID 无效"))?;
                let hash: [u8; 32] = payload[16..48]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片 hash 无效"))?;
                let status = StickerBlobStatus::from_u8(payload[48])
                    .ok_or_else(|| invalid("贴纸分片确认状态无效"))?;
                Ok(Self::StickerBlobAck { message_id, hash, status })
            }
            FrameTag::StickerBlobCancel => {
                if payload.len() != 49 {
                    return Err(invalid("贴纸分片取消帧长度无效"));
                }
                let message_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片消息 ID 无效"))?;
                let hash: [u8; 32] = payload[16..48]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片 hash 无效"))?;
                Ok(Self::StickerBlobCancel { message_id, hash, reason_code: payload[48] })
            }
            FrameTag::StickerBlobCredit => {
                if payload.len() != 52 {
                    return Err(invalid("贴纸分片额度帧长度无效"));
                }
                let message_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片消息 ID 无效"))?;
                let hash: [u8; 32] = payload[16..48]
                    .try_into()
                    .map_err(|_| invalid("贴纸分片 hash 无效"))?;
                let credits = u32::from_be_bytes(
                    payload[48..52].try_into().map_err(|_| invalid("贴纸分片额度无效"))?,
                );
                if credits == 0 || credits > 64 {
                    return Err(invalid("贴纸分片额度无效"));
                }
                Ok(Self::StickerBlobCredit { message_id, hash, credits })
            }
            FrameTag::ReadReceipt => {
                if payload.len() != 33 {
                    return Err(invalid("已读回执帧长度无效"));
                }
                let created_at_ms = i64::from_be_bytes(
                    payload[0..8]
                        .try_into()
                        .map_err(|_| invalid("已读回执时间无效"))?,
                );
                let kind = payload[8];
                let target_id: [u8; 16] = payload[9..25]
                    .try_into()
                    .map_err(|_| invalid("已读回执 ID 无效"))?;
                let read_at_ms = i64::from_be_bytes(
                    payload[25..33]
                        .try_into()
                        .map_err(|_| invalid("已读回执时间无效"))?,
                );
                Ok(Self::ReadReceipt {
                    created_at_ms,
                    kind,
                    target_id,
                    read_at_ms,
                })
            }
            FrameTag::Recall => {
                if payload.len() != 17 {
                    return Err(invalid("撤回帧长度无效"));
                }
                let target_kind = payload[0];
                let target_id: [u8; 16] = payload[1..17]
                    .try_into()
                    .map_err(|_| invalid("撤回目标 ID 无效"))?;
                Ok(Self::Recall {
                    target_kind,
                    target_id,
                })
            }
            FrameTag::RecallResult => {
                if payload.len() != 18 {
                    return Err(invalid("撤回结果帧长度无效"));
                }
                let target_kind = payload[0];
                let target_id: [u8; 16] = payload[1..17]
                    .try_into()
                    .map_err(|_| invalid("撤回目标 ID 无效"))?;
                Ok(Self::RecallResult {
                    target_kind,
                    target_id,
                    outcome: payload[17],
                })
            }
            FrameTag::FileOffer => {
                let (request_id, files) = decode_file_entries(payload)?;
                Ok(Self::FileOffer { request_id, files })
            }
            FrameTag::ImageOffer => {
                let (request_id, files) = decode_file_entries(payload)?;
                Ok(Self::ImageOffer { request_id, files })
            }
            FrameTag::FileOfferResponse => {
                if payload.len() != 18 {
                    return Err(invalid("文件响应帧长度无效"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("文件请求 ID 无效"))?;
                Ok(Self::FileOfferResponse {
                    request_id,
                    accepted: payload[16] != 0,
                    reason_code: payload[17],
                })
            }
            FrameTag::FileChunk => {
                if payload.len() <= FILE_CHUNK_IDS_LEN {
                    return Err(invalid("文件分块长度无效"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("请求 ID 无效"))?;
                let file_id: [u8; 16] = payload[16..FILE_CHUNK_IDS_LEN]
                    .try_into()
                    .map_err(|_| invalid("文件 ID 无效"))?;
                Ok(Self::FileChunk {
                    request_id,
                    file_id,
                    data: payload[FILE_CHUNK_IDS_LEN..].to_vec(),
                })
            }
            FrameTag::FileComplete => {
                if payload.len() != 64 {
                    return Err(invalid("文件完成摘要帧长度无效"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("请求 ID 无效"))?;
                let file_id: [u8; 16] = payload[16..32]
                    .try_into()
                    .map_err(|_| invalid("文件 ID 无效"))?;
                let sha256: [u8; 32] = payload[32..64]
                    .try_into()
                    .map_err(|_| invalid("SHA-256 摘要长度无效"))?;
                Ok(Self::FileComplete {
                    request_id,
                    file_id,
                    sha256,
                })
            }
            FrameTag::FileResult => {
                if payload.len() < 35 {
                    return Err(invalid("文件结果帧长度不足"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("请求 ID 无效"))?;
                let file_id: [u8; 16] = payload[16..32]
                    .try_into()
                    .map_err(|_| invalid("文件 ID 无效"))?;
                let ok = payload[32] != 0;
                let err_len = usize::from(u16::from_be_bytes([payload[33], payload[34]]));
                if err_len > 512 || payload.len() != 35 + err_len {
                    return Err(invalid("结果错误描述长度无效"));
                }
                let error = std::str::from_utf8(&payload[35..])
                    .map_err(|_| invalid("错误描述不是有效 UTF-8"))?
                    .to_owned();
                Ok(Self::FileResult {
                    request_id,
                    file_id,
                    ok,
                    error,
                })
            }
            FrameTag::FileProgress => {
                if payload.len() != 40 {
                    return Err(invalid("文件进度帧长度无效"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("请求 ID 无效"))?;
                let file_id: [u8; 16] = payload[16..32]
                    .try_into()
                    .map_err(|_| invalid("文件 ID 无效"))?;
                let transferred = u64::from_be_bytes(
                    payload[32..40]
                        .try_into()
                        .map_err(|_| invalid("文件进度长度无效"))?,
                );
                Ok(Self::FileProgress {
                    request_id,
                    file_id,
                    transferred,
                })
            }
            FrameTag::FileResume | FrameTag::FileResumeResponse => {
                let error = || invalid("文件续传帧无效");
                let (request_id, mut rest) = payload.split_at_checked(16).ok_or_else(error)?;
                let request_id = request_id.try_into().map_err(|_| error())?;
                if tag == FrameTag::FileResume {
                    let chunks = rest.chunks_exact(16);
                    if !chunks.remainder().is_empty() || !(1..=MAX_FILES_PER_OFFER).contains(&chunks.len()) {
                        return Err(error());
                    }
                    let files = chunks.map(|id| id.try_into().expect("exact ID length")).collect();
                    return Ok(Self::FileResume { request_id, files });
                }
                let mut files = Vec::new();
                while !rest.is_empty() {
                    if files.len() == MAX_FILES_PER_OFFER { return Err(error()); }
                    let (id, tail) = rest.split_at_checked(16).ok_or_else(error)?;
                    let (code, tail) = tail.split_first().ok_or_else(error)?;
                    rest = tail;
                    let state = match code {
                        0 => FileResumeState::Unavailable,
                        1 => FileResumeState::Completed,
                        2 => {
                            let (offset, tail) = rest.split_at_checked(8).ok_or_else(error)?;
                            let (prefix_sha256, tail) = tail.split_at_checked(32).ok_or_else(error)?;
                            rest = tail;
                            FileResumeState::Partial {
                                offset: u64::from_be_bytes(offset.try_into().map_err(|_| error())?),
                                prefix_sha256: prefix_sha256.try_into().map_err(|_| error())?,
                            }
                        }
                        _ => return Err(error()),
                    };
                    files.push((id.try_into().map_err(|_| error())?, state));
                }
                if files.is_empty() { return Err(error()); }
                Ok(Self::FileResumeResponse { request_id, files })
            }
            FrameTag::PathSwitch => {
                let step = match payload.first() {
                    Some(0) => PathSwitchStep::Candidate,
                    Some(1) => PathSwitchStep::Prepare,
                    Some(2) => PathSwitchStep::Ready,
                    Some(3) => PathSwitchStep::Commit,
                    Some(4) => PathSwitchStep::Applied,
                    Some(5) => PathSwitchStep::Finish,
                    Some(6) => PathSwitchStep::Abort,
                    Some(7) => PathSwitchStep::Finished,
                    Some(8) => PathSwitchStep::Cancel,
                    Some(9) => PathSwitchStep::Release,
                    Some(10) => PathSwitchStep::Released,
                    _ => return Err(invalid("无效的路径切换步骤")),
                };
                let previous = payload.get(1..33).and_then(|s| s.try_into().ok())
                    .ok_or_else(|| invalid("缺少旧会话标识"))?;
                let candidate = payload.get(33..).and_then(|s| s.try_into().ok())
                    .ok_or_else(|| invalid("缺少候选会话标识"))?;
                Ok(Self::PathSwitch { step, previous, candidate })
            }
            FrameTag::DeviceRelayControl => DeviceRelayControl::decode(payload).map(Self::DeviceRelayControl),
            FrameTag::DeviceRelayData => {
                let (id, bytes) = payload.split_at(DEVICE_RELAY_ID_BYTES);
                Ok(Self::DeviceRelayData {
                    id: id.try_into().map_err(|_| invalid("设备中继标识无效"))?,
                    bytes: bytes.to_vec(),
                })
            }
            FrameTag::FileCancel => {
                if payload.len() < 18 {
                    return Err(invalid("取消帧长度不足"));
                }
                let request_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("请求 ID 无效"))?;
                let len = usize::from(u16::from_be_bytes([payload[16], payload[17]]));
                if len > 512 || payload.len() != 18 + len {
                    return Err(invalid("取消原因长度无效"));
                }
                let reason = std::str::from_utf8(&payload[18..])
                    .map_err(|_| invalid("取消原因不是有效 UTF-8"))?
                    .to_owned();
                Ok(Self::FileCancel { request_id, reason })
            }
            FrameTag::DeviceAvatar => {
                let (header, data) = payload.split_at(DEVICE_AVATAR_HEADER);
                let version = i64::from_be_bytes(header.try_into().map_err(|_| invalid("设备头像版本缺失"))?);
                if version <= 0 {
                    return Err(invalid("设备头像版本无效"));
                }
                Ok(Self::DeviceAvatar { version, data: data.to_vec() })
            }
            FrameTag::GroupHello => Ok(Self::GroupHello {
                group_id: payload.try_into().map_err(|_| invalid("群握手 ID 无效"))?,
            }),
            FrameTag::GroupControl => {
                let msg: GroupWireMessage = serde_json::from_slice(payload)
                    .map_err(|_| invalid("群控制帧 JSON 无效"))?;
                Ok(Self::GroupControl(Box::new(msg)))
            }
            FrameTag::GroupAssetChunk => {
                if payload.len() < GROUP_ASSET_CHUNK_HEADER
                    || payload.len() > GROUP_ASSET_CHUNK_HEADER + MAX_GROUP_ASSET_CHUNK_BYTES
                {
                    return Err(invalid("群资产分片长度无效"));
                }
                let group_id: [u8; 16] = payload[0..16]
                    .try_into()
                    .map_err(|_| invalid("群 ID 无效"))?;
                let file_id: [u8; 16] = payload[16..32]
                    .try_into()
                    .map_err(|_| invalid("文件 ID 无效"))?;
                let offset = u64::from_be_bytes(
                    payload[32..40]
                        .try_into()
                        .map_err(|_| invalid("分片偏移无效"))?,
                );
                let eof = match payload[40] {
                    0 if payload.len() > GROUP_ASSET_CHUNK_HEADER => false,
                    1 => true,
                    _ => return Err(invalid("群资产结束标记无效")),
                };
                Ok(Self::GroupAssetChunk {
                    group_id,
                    file_id,
                    offset,
                    eof,
                    data: payload[GROUP_ASSET_CHUNK_HEADER..].to_vec(),
                })
            }
        }
    }
}

fn encode_file_entries(
    request_id: &[u8; 16],
    files: &[FileOfferEntry],
) -> io::Result<Vec<u8>> {
    if files.is_empty() || files.len() > MAX_FILES_PER_OFFER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "文件列表数量无效",
        ));
    }
    let mut buf = Vec::with_capacity(18 + files.len() * 48);
    buf.extend_from_slice(request_id);
    buf.extend_from_slice(&(files.len() as u16).to_be_bytes());
    for item in files {
        let name_bytes = item.name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > crate::file_transfer::MAX_FILE_NAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "文件名长度无效",
            ));
        }
        buf.extend_from_slice(&item.file_id);
        buf.extend_from_slice(&item.size.to_be_bytes());
        buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(name_bytes);
    }
    if buf.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "文件请求元数据超限",
        ));
    }
    Ok(buf)
}

fn decode_file_entries(payload: &[u8]) -> io::Result<([u8; 16], Vec<FileOfferEntry>)> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg);
    if payload.len() < 18 {
        return Err(invalid("文件请求帧长度不足"));
    }
    let request_id: [u8; 16] = payload[0..16]
        .try_into()
        .map_err(|_| invalid("文件请求 ID 无效"))?;
    let count = usize::from(u16::from_be_bytes([payload[16], payload[17]]));
    if count == 0 || count > MAX_FILES_PER_OFFER {
        return Err(invalid("文件请求条目数无效"));
    }
    let mut cursor = 18usize;
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 26 > payload.len() {
            return Err(invalid("文件条目截断"));
        }
        let file_id: [u8; 16] = payload[cursor..cursor + 16]
            .try_into()
            .map_err(|_| invalid("文件 ID 无效"))?;
        cursor += 16;
        let size = u64::from_be_bytes(
            payload[cursor..cursor + 8]
                .try_into()
                .map_err(|_| invalid("文件大小无效"))?,
        );
        cursor += 8;
        let name_len = usize::from(u16::from_be_bytes([payload[cursor], payload[cursor + 1]]));
        cursor += 2;
        if name_len == 0
            || name_len > crate::file_transfer::MAX_FILE_NAME_BYTES
            || cursor + name_len > payload.len()
        {
            return Err(invalid("文件名长度无效"));
        }
        let name = std::str::from_utf8(&payload[cursor..cursor + name_len])
            .map_err(|_| invalid("文件名不是有效 UTF-8"))?
            .to_owned();
        cursor += name_len;
        files.push(FileOfferEntry {
            file_id,
            name,
            size,
        });
    }
    if cursor != payload.len() {
        return Err(invalid("文件请求帧包含多余字节"));
    }
    Ok((request_id, files))
}

fn encode_resume_header(request_id: &[u8; 16], count: usize) -> io::Result<Vec<u8>> {
    if !(1..=MAX_FILES_PER_OFFER).contains(&count) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "续传文件数量无效"));
    }
    Ok(request_id.to_vec())
}

fn validate_payload_len(
    tag: FrameTag,
    payload_len: usize,
    max_file_chunk: usize,
    error_kind: io::ErrorKind,
) -> io::Result<()> {
    let resume_entry_max = match tag {
        FrameTag::FileResume => 16,
        FrameTag::FileResumeResponse => 57,
        _ => 0,
    };
    if resume_entry_max != 0 && !(32..=16 + MAX_FILES_PER_OFFER * resume_entry_max).contains(&payload_len) {
        return Err(io::Error::new(error_kind, "文件续传帧长度无效"));
    }
    if tag == FrameTag::LanLinkMedium && payload_len != 1 {
        return Err(io::Error::new(error_kind, "局域网连接介质帧长度无效"));
    }
    if tag == FrameTag::PathSwitch && payload_len != PATH_SWITCH_BYTES {
        return Err(io::Error::new(error_kind, "路径切换帧长度无效"));
    }
    if tag == FrameTag::DeviceRelayControl {
        if !(2..=MAX_DEVICE_RELAY_CONTROL).contains(&payload_len) {
            return Err(io::Error::new(error_kind, "设备中继控制帧长度无效"));
        }
    } else if tag == FrameTag::DeviceRelayData {
        if !(DEVICE_RELAY_ID_BYTES + 1..=DEVICE_RELAY_ID_BYTES + MAX_DEVICE_RELAY_FRAGMENT)
            .contains(&payload_len)
        {
            return Err(io::Error::new(error_kind, "设备中继分片长度无效"));
        }
    } else if tag == FrameTag::FileChunk {
        let max_payload_len = FILE_CHUNK_IDS_LEN + max_file_chunk.min(LARGE_FILE_CHUNK_BYTES);
        if payload_len <= FILE_CHUNK_IDS_LEN || payload_len > max_payload_len {
            return Err(io::Error::new(error_kind, "文件分块长度无效"));
        }
    } else if tag == FrameTag::FormattedMessageEncrypted {
        if !(MIN_FORMATTED_PAYLOAD..=MAX_FORMATTED_PAYLOAD).contains(&payload_len) {
            return Err(io::Error::new(error_kind, "格式化消息帧长度无效"));
        }
    } else if tag == FrameTag::StickerMessageEncrypted {
        if !(STICKER_MESSAGE_MIN_PAYLOAD..=STICKER_MESSAGE_MAX_PAYLOAD).contains(&payload_len) {
            return Err(io::Error::new(error_kind, "贴纸消息帧长度无效"));
        }
    } else if tag == FrameTag::StickerBlobChunk {
        if !(STICKER_BLOB_CHUNK_MIN_PAYLOAD..=STICKER_BLOB_CHUNK_MAX_PAYLOAD)
            .contains(&payload_len)
        {
            return Err(io::Error::new(error_kind, "贴纸分片帧长度无效"));
        }
    } else if tag == FrameTag::DeviceAvatar {
        if !(DEVICE_AVATAR_HEADER..=DEVICE_AVATAR_HEADER + dropcat_storage::MAX_DEVICE_AVATAR_BYTES).contains(&payload_len) {
            return Err(io::Error::new(error_kind, "设备头像帧长度无效"));
        }
    } else if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(error_kind, "控制帧长度超过安全上限"));
    }
    Ok(())
}

fn frame_header(tag: FrameTag, payload_len: usize) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[0..2].copy_from_slice(&FRAME_MAGIC);
    header[2..4].copy_from_slice(&PROTOCOL_VERSION.major.to_be_bytes());
    header[4..6].copy_from_slice(&PROTOCOL_VERSION.minor.to_be_bytes());
    header[6] = tag as u8;
    header[7..11].copy_from_slice(&(payload_len as u32).to_be_bytes());
    header
}

fn parse_header(
    header: &[u8; HEADER_LEN],
    max_file_chunk: usize,
) -> io::Result<(ProtocolVersion, FrameTag, usize)> {
    if header[0..2] != FRAME_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "控制帧魔数无效"));
    }
    let version = ProtocolVersion {
        major: u16::from_be_bytes([header[2], header[3]]),
        minor: u16::from_be_bytes([header[4], header[5]]),
    };
    if version.major != PROTOCOL_VERSION.major {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "不兼容的协议主版本",
        ));
    }
    let tag = FrameTag::try_from(header[6])?;
    if matches!(tag, FrameTag::GroupControl | FrameTag::GroupAssetChunk | FrameTag::GroupHello)
        && version.minor < GROUP_CHAT_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "群聊帧版本无效"));
    }
    if tag == FrameTag::DeviceAvatar && version.minor < DEVICE_AVATAR_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "设备头像帧版本无效"));
    }
    if tag == FrameTag::LanLinkMedium && version.minor < LAN_LINK_MEDIUM_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "局域网连接介质帧版本无效"));
    }
    if tag == FrameTag::PathSwitch && version.minor < PATH_SWITCH_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "路径切换帧版本无效"));
    }
    if tag == FrameTag::FormattedMessageEncrypted && version.minor < FORMATTED_MESSAGE_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "格式化消息帧版本无效"));
    }
    if matches!(
        tag,
        FrameTag::StickerMessageEncrypted
            | FrameTag::StickerMessageAck
            | FrameTag::StickerBlobChunk
            | FrameTag::StickerBlobAck
            | FrameTag::StickerBlobCancel
            | FrameTag::StickerBlobCredit
    ) && version.minor < STICKER_MINOR
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "贴纸帧版本无效"));
    }
    if matches!(tag, FrameTag::DeviceRelayControl | FrameTag::DeviceRelayData)
        && version.minor < DEVICE_RELAY_MINOR
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "设备中继帧版本无效"));
    }
    let payload_len = u32::from_be_bytes([header[7], header[8], header[9], header[10]]) as usize;
    validate_payload_len(tag, payload_len, max_file_chunk, io::ErrorKind::InvalidData)?;
    Ok((version, tag, payload_len))
}

/// 生成 FileChunk 的帧头和两个 ID；调用方在同一帧内紧接着写入 `data_len` 字节。
pub(crate) fn file_chunk_prefix(
    request_id: &[u8; 16],
    file_id: &[u8; 16],
    data_len: usize,
    max_file_chunk: usize,
) -> io::Result<[u8; 43]> {
    let payload_len = FILE_CHUNK_IDS_LEN.saturating_add(data_len);
    validate_payload_len(
        FrameTag::FileChunk,
        payload_len,
        max_file_chunk,
        io::ErrorKind::InvalidInput,
    )?;
    let mut prefix = [0; HEADER_LEN + FILE_CHUNK_IDS_LEN];
    prefix[..HEADER_LEN].copy_from_slice(&frame_header(FrameTag::FileChunk, payload_len));
    prefix[HEADER_LEN..HEADER_LEN + 16].copy_from_slice(request_id);
    prefix[HEADER_LEN + 16..].copy_from_slice(file_id);
    Ok(prefix)
}

/// 按帧类型的绝对硬上限编码；发送方需另行遵守协商的文件分块上限。
pub fn encode_frame(frame: &WireFrame) -> io::Result<Vec<u8>> {
    let tag = frame.tag();
    let payload = frame.encode_payload()?;
    validate_payload_len(
        tag,
        payload.len(),
        LARGE_FILE_CHUNK_BYTES,
        io::ErrorKind::InvalidInput,
    )?;
    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
    buf.extend_from_slice(&frame_header(tag, payload.len()));
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// 按帧类型的绝对硬上限尝试从增量缓冲区解析一帧。
pub fn try_decode_buffered(
    buffer: &mut Vec<u8>,
) -> io::Result<Option<(ProtocolVersion, WireFrame)>> {
    try_decode_buffered_with_limit(buffer, LARGE_FILE_CHUNK_BYTES)
}

/// 按调用方提供的协商分块数据上限解析一帧，不从帧头次版本推断协商结果。
/// 数据不足时返回 `Ok(None)`，无效帧返回错误，两种情况都不消耗缓冲区字节。
pub fn try_decode_buffered_with_limit(
    buffer: &mut Vec<u8>,
    max_file_chunk: usize,
) -> io::Result<Option<(ProtocolVersion, WireFrame)>> {
    let Some(header) = buffer.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let (version, tag, payload_len) = parse_header(header, max_file_chunk)?;
    let total_len = HEADER_LEN + payload_len;
    if buffer.len() < total_len {
        return Ok(None);
    }
    let frame = decode_versioned_payload(version, tag, &buffer[HEADER_LEN..total_len])?;
    buffer.drain(..total_len);
    Ok(Some((version, frame)))
}

fn decode_versioned_payload(version: ProtocolVersion, tag: FrameTag, payload: &[u8]) -> io::Result<WireFrame> {
    if matches!(tag, FrameTag::FileResume | FrameTag::FileResumeResponse) && version.minor < FILE_RESUME_MINOR {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "文件续传帧版本无效"));
    }
    if tag == FrameTag::DeviceRelayControl && matches!(payload.first(), Some(7 | 8))
        && version.minor < DEVICE_RELAY_FLOW_MINOR
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "设备中继流控帧版本无效"));
    }
    if tag == FrameTag::DeviceRelayControl && matches!(payload.first(), Some(9))
        && version.minor < DEVICE_RELAY_NAME_MINOR
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "设备中继名称帧版本无效"));
    }
    WireFrame::decode_payload(tag, payload)
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &WireFrame) -> io::Result<()> {
    let encoded = encode_frame(frame)?;
    writer.write_all(&encoded)?;
    writer.flush()
}

/// 按帧类型的绝对硬上限读取一帧。
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<(ProtocolVersion, WireFrame)> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    let (version, tag, payload_len) = parse_header(&header, LARGE_FILE_CHUNK_BYTES)?;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload)?;
    let frame = decode_versioned_payload(version, tag, &payload)?;
    Ok((version, frame))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_control_frames() {
        let frames = vec![
            WireFrame::PairingHello {
                display_name: "抛猫 MacBook Pro".into(),
                listen_port: 47890,
            },
            WireFrame::PairingCommitment {
                commitment: [0x11; 32],
            },
            WireFrame::PairingInitiatorPub {
                ephemeral_pub: [0x22; 32],
            },
            WireFrame::PairingResponderPub {
                ephemeral_pub: [0x33; 32],
            },
            WireFrame::PairingConfirm { proof: [0x44; 32] },
            WireFrame::PairingCommitAck { ack: [0x55; 32] },
            WireFrame::PairingAbort { reason_code: 3 },
            WireFrame::PairingRevoked { reason_code: 1 },
            WireFrame::SessionHello {
                display_name: "抛猫 Mac Studio".into(),
                listen_port: 47891,
                connect_intent: ConnectIntent::ManualSwitch,
            },
            WireFrame::Ping { nonce: 42 },
            WireFrame::Pong { nonce: 42 },
            WireFrame::PeerEndpoints {
                listen_port: 47890,
                addresses: vec![
                    EndpointAddr {
                        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)),
                        hint: EndpointHint::Lan,
                    },
                    EndpointAddr {
                        ip: IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)),
                        hint: EndpointHint::LinkLocal,
                    },
                    EndpointAddr {
                        ip: IpAddr::V6("fd12:3456:789a::1".parse().unwrap()),
                        hint: EndpointHint::Lan,
                    },
                ],
            },
            WireFrame::PathProbe { nonce: 0x01020304 },
            WireFrame::PathProbeAck { nonce: 0x01020304 },
            WireFrame::LanLinkMedium { wired: false },
            WireFrame::LanLinkMedium { wired: true },
            WireFrame::DeviceAvatar { version: 1, data: vec![0x2a; dropcat_storage::MAX_DEVICE_AVATAR_BYTES] },
            WireFrame::DeviceAvatar { version: 2, data: vec![] },
            WireFrame::MessageEncrypted {
                seq: 7,
                message_id: [0x66; 16],
                ciphertext: vec![0xaa; 32],
            },
            WireFrame::MessageAck {
                message_id: [0x66; 16],
            },
            WireFrame::ReadReceipt {
                created_at_ms: 1_700_000_000_000,
                kind: 1,
                target_id: [0x67; 16],
                read_at_ms: 1_700_000_001_000,
            },
            WireFrame::Recall {
                target_kind: 1,
                target_id: [0x68; 16],
            },
            WireFrame::RecallResult {
                target_kind: 2,
                target_id: [0x69; 16],
                outcome: 2,
            },
            WireFrame::FileOffer {
                request_id: [0x71; 16],
                files: vec![FileOfferEntry {
                    file_id: [0x72; 16],
                    name: "抛猫设计.pdf".into(),
                    size: 123456,
                }],
            },
            WireFrame::ImageOffer {
                request_id: [0x73; 16],
                files: vec![FileOfferEntry {
                    file_id: [0x74; 16],
                    name: "screenshot.png".into(),
                    size: 2048,
                }],
            },
            WireFrame::FileOfferResponse {
                request_id: [0x71; 16],
                accepted: true,
                reason_code: 0,
            },
            WireFrame::FileChunk {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                data: vec![0x5a; 1024],
            },
            WireFrame::FileComplete {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                sha256: [0x88; 32],
            },
            WireFrame::FileResult {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                ok: true,
                error: String::new(),
            },
            WireFrame::FileProgress {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                transferred: 98_765,
            },
            WireFrame::FileCancel {
                request_id: [0x71; 16],
                reason: "用户取消".into(),
            },
        ];
        let mut buf = Vec::new();
        for f in &frames {
            write_frame(&mut buf, f).unwrap();
        }
        let mut cursor = io::Cursor::new(buf);
        for expected in frames {
            let (ver, actual) = read_frame(&mut cursor).unwrap();
            assert_eq!(ver, PROTOCOL_VERSION);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn rejects_oversized_or_bad_magic_or_incompatible_version_frames() {
        let mut bad_magic = vec![0u8; HEADER_LEN];
        bad_magic[0..2].copy_from_slice(b"XX");
        assert!(read_frame(&mut io::Cursor::new(bad_magic)).is_err());

        let mut bad_ver = [0u8; HEADER_LEN];
        bad_ver[0..2].copy_from_slice(&FRAME_MAGIC);
        bad_ver[2..4].copy_from_slice(&99u16.to_be_bytes());
        bad_ver[6] = FrameTag::Ping as u8;
        assert!(read_frame(&mut io::Cursor::new(bad_ver)).is_err());

        let mut oversized = [0u8; HEADER_LEN];
        oversized[0..2].copy_from_slice(&FRAME_MAGIC);
        oversized[2..4].copy_from_slice(&PROTOCOL_VERSION.major.to_be_bytes());
        oversized[6] = FrameTag::PairingHello as u8;
        oversized[7..11].copy_from_slice(&((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(read_frame(&mut io::Cursor::new(oversized)).is_err());
    }

    #[test]
    fn lan_medium_is_versioned_and_rejects_invalid_values() {
        let frame = WireFrame::LanLinkMedium { wired: true };
        let mut encoded = encode_frame(&frame).unwrap();
        assert_eq!(read_frame(&mut encoded.as_slice()).unwrap().1, frame);
        encoded[HEADER_LEN] = 2;
        assert!(read_frame(&mut encoded.as_slice()).is_err());
        encoded[HEADER_LEN] = 1;
        encoded[4..6].copy_from_slice(&(LAN_LINK_MEDIUM_MINOR - 1).to_be_bytes());
        assert!(read_frame(&mut encoded.as_slice()).is_err());
    }

    #[test]
    fn resume_frames_require_the_new_minor_and_bounded_entries() {
        let request_id = [1; 16];
        for frame in [
            WireFrame::FileResume { request_id, files: vec![[2; 16], [3; 16]] },
            WireFrame::FileResumeResponse { request_id, files: vec![
                ([2; 16], FileResumeState::Partial { offset: 123, prefix_sha256: [4; 32] }),
                ([3; 16], FileResumeState::Completed),
                ([5; 16], FileResumeState::Unavailable),
            ] },
        ] {
            let mut bytes = encode_frame(&frame).unwrap();
            assert_eq!(read_frame(&mut bytes.as_slice()).unwrap().1, frame);
            assert!(read_frame(&mut &bytes[..bytes.len() - 1]).is_err());
            bytes[4..6].copy_from_slice(&(FILE_RESUME_MINOR - 1).to_be_bytes());
            assert!(read_frame(&mut bytes.as_slice()).is_err());
        }
        assert!(encode_frame(&WireFrame::FileResume { request_id, files: vec![] }).is_err());
        assert!(encode_frame(&WireFrame::FileResume { request_id, files: vec![[2; 16]; MAX_FILES_PER_OFFER + 1] }).is_err());
    }

    #[test]
    fn negotiated_file_chunk_limit_is_checked_from_the_header() {
        for data_len in [MAX_FILE_CHUNK_BYTES, MAX_FILE_CHUNK_BYTES + 1] {
            let frame = WireFrame::FileChunk {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                data: vec![0x5a; data_len],
            };
            let encoded = encode_frame(&frame).unwrap();
            let mut buffer = encoded[..HEADER_LEN - 1].to_vec();
            assert!(
                try_decode_buffered_with_limit(&mut buffer, MAX_FILE_CHUNK_BYTES)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(buffer, encoded[..HEADER_LEN - 1]);
            buffer.push(encoded[HEADER_LEN - 1]);
            if data_len == MAX_FILE_CHUNK_BYTES {
                assert!(
                    try_decode_buffered_with_limit(&mut buffer, MAX_FILE_CHUNK_BYTES)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(buffer, encoded[..HEADER_LEN]);
                buffer.extend_from_slice(&encoded[HEADER_LEN..]);
                assert_eq!(
                    try_decode_buffered_with_limit(&mut buffer, MAX_FILE_CHUNK_BYTES).unwrap(),
                    Some((PROTOCOL_VERSION, frame))
                );
                assert!(buffer.is_empty());
            } else {
                assert_eq!(
                    try_decode_buffered_with_limit(&mut buffer, MAX_FILE_CHUNK_BYTES)
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(buffer, encoded[..HEADER_LEN]);
            }
        }
    }

    #[test]
    fn large_file_chunk_prefix_and_absolute_wrappers_agree() {
        let request_id = [0x71; 16];
        let file_id = [0x72; 16];
        let data = vec![0x5a; LARGE_FILE_CHUNK_BYTES];
        let prefix =
            file_chunk_prefix(&request_id, &file_id, data.len(), LARGE_FILE_CHUNK_BYTES).unwrap();
        assert_eq!(&prefix[..4], b"DC\x00\x02");
        assert_eq!(&prefix[4..6], &PROTOCOL_VERSION.minor.to_be_bytes());
        assert_eq!(prefix[6], 0x32);
        assert_eq!(&prefix[7..11], &0x0010_0020u32.to_be_bytes());
        assert_eq!(&prefix[11..27], &request_id);
        assert_eq!(&prefix[27..], &file_id);
        let frame = WireFrame::FileChunk {
            request_id,
            file_id,
            data,
        };
        let encoded = encode_frame(&frame).unwrap();
        assert_eq!(&encoded[..43], &prefix);
        assert_eq!(
            read_frame(&mut encoded.as_slice()).unwrap(),
            (PROTOCOL_VERSION, frame.clone())
        );

        let ping = WireFrame::Ping { nonce: 42 };
        let trailing = encode_frame(&ping).unwrap();
        let mut buffer = encoded;
        buffer.extend_from_slice(&trailing);
        assert_eq!(
            try_decode_buffered(&mut buffer).unwrap(),
            Some((PROTOCOL_VERSION, frame))
        );
        assert_eq!(buffer, trailing);
        assert_eq!(
            try_decode_buffered_with_limit(&mut buffer, MAX_FILE_CHUNK_BYTES).unwrap(),
            Some((PROTOCOL_VERSION, ping))
        );
        assert!(buffer.is_empty());
    }

    #[test]
    fn rejects_empty_and_oversized_file_chunks() {
        for data_len in [0, LARGE_FILE_CHUNK_BYTES + 1] {
            let frame = WireFrame::FileChunk {
                request_id: [0x71; 16],
                file_id: [0x72; 16],
                data: vec![0x5a; data_len],
            };
            assert_eq!(
                encode_frame(&frame).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            let header = frame_header(FrameTag::FileChunk, FILE_CHUNK_IDS_LEN + data_len);
            assert_eq!(
                read_frame(&mut header.as_slice()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            let mut buffer = header.to_vec();
            assert_eq!(
                try_decode_buffered_with_limit(&mut buffer, usize::MAX)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(buffer, header);
        }
        for (data_len, limit) in [
            (0, LARGE_FILE_CHUNK_BYTES),
            (MAX_FILE_CHUNK_BYTES + 1, MAX_FILE_CHUNK_BYTES),
            (LARGE_FILE_CHUNK_BYTES + 1, usize::MAX),
            (usize::MAX, usize::MAX),
        ] {
            assert_eq!(
                file_chunk_prefix(&[0; 16], &[0; 16], data_len, limit)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn formatted_frames_bound_wire_and_original_text() {
        let source = format!("    {}\n", "a".repeat(MAX_MESSAGE_TEXT_BYTES - 5));
        let mut plaintext = encode_formatted_plaintext(42, &source).unwrap();
        assert_eq!(decode_formatted_plaintext(&plaintext).unwrap(), (42, source.as_str()));
        assert!(encode_formatted_plaintext(42, &(source + "a")).is_err());
        assert!(encode_formatted_plaintext(42, " \n ").is_err());
        plaintext[8] = 0;
        assert!(decode_formatted_plaintext(&plaintext).is_err());
        plaintext[8] = FORMATTED_MARKDOWN;
        plaintext[9] = 0xff;
        assert!(decode_formatted_plaintext(&plaintext).is_err());

        let frame = WireFrame::FormattedMessageEncrypted {
            seq: 1,
            message_id: [7; 16],
            ciphertext: vec![0; MAX_FORMATTED_PAYLOAD - 24],
        };
        let mut bytes = encode_frame(&frame).unwrap();
        assert_eq!(read_frame(&mut bytes.as_slice()).unwrap().1, frame);
        bytes[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(read_frame(&mut bytes.as_slice()).is_err());
        for len in [MIN_FORMATTED_PAYLOAD - 1, MAX_FORMATTED_PAYLOAD + 1] {
            let header = frame_header(FrameTag::FormattedMessageEncrypted, len);
            assert_eq!(read_frame(&mut header.as_slice()).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn non_chunk_payload_limit_remains_64_kib() {
        let ciphertext_len = MAX_CONTROL_FRAME_BYTES - 24;
        let mut frame = WireFrame::MessageEncrypted {
            seq: 7,
            message_id: [0x66; 16],
            ciphertext: vec![0xaa; ciphertext_len],
        };
        let mut encoded = encode_frame(&frame).unwrap();
        assert_eq!(encoded.len(), HEADER_LEN + MAX_CONTROL_FRAME_BYTES);
        assert_eq!(
            try_decode_buffered_with_limit(&mut encoded, MAX_FILE_CHUNK_BYTES).unwrap(),
            Some((PROTOCOL_VERSION, frame.clone()))
        );
        if let WireFrame::MessageEncrypted { ciphertext, .. } = &mut frame {
            ciphertext.push(0xaa);
        }
        assert_eq!(
            encode_frame(&frame).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let header = frame_header(FrameTag::MessageEncrypted, MAX_CONTROL_FRAME_BYTES + 1);
        assert_eq!(
            read_frame(&mut header.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut buffer = header.to_vec();
        assert_eq!(
            try_decode_buffered_with_limit(&mut buffer, LARGE_FILE_CHUNK_BYTES)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(buffer, header);
    }

    #[test]
    fn rejects_invalid_multipath_frames_and_excess_endpoints() {
        // Exceeding MAX_EXCHANGED_ENDPOINTS on encode fails.
        let too_many = WireFrame::PeerEndpoints {
            listen_port: 47890,
            addresses: (0..=MAX_EXCHANGED_ENDPOINTS)
                .map(|idx| EndpointAddr {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, (idx + 1) as u8)),
                    hint: EndpointHint::Lan,
                })
                .collect(),
        };
        assert!(encode_frame(&too_many).is_err());

        // Helper to craft a raw frame with valid header.
        let raw_frame = |tag: FrameTag, payload: &[u8]| -> Vec<u8> {
            let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
            buf.extend_from_slice(&FRAME_MAGIC);
            buf.extend_from_slice(&PROTOCOL_VERSION.major.to_be_bytes());
            buf.extend_from_slice(&PROTOCOL_VERSION.minor.to_be_bytes());
            buf.push(tag as u8);
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(payload);
            buf
        };

        // Invalid SessionHello connect_intent.
        let bad_intent = raw_frame(FrameTag::SessionHello, &[0xbb, 0x12, 99, 0, 1, b'a']);
        assert!(read_frame(&mut io::Cursor::new(bad_intent)).is_err());

        // PeerEndpoints claiming 17 entries.
        let bad_count = raw_frame(FrameTag::PeerEndpoints, &[0xbb, 0x12, 17]);
        assert!(read_frame(&mut io::Cursor::new(bad_count)).is_err());

        // PeerEndpoints with unknown address family.
        let bad_family = raw_frame(FrameTag::PeerEndpoints, &[0xbb, 0x12, 1, 9, 0, 1, 2, 3, 4]);
        assert!(read_frame(&mut io::Cursor::new(bad_family)).is_err());

        // PeerEndpoints with trailing garbage bytes.
        let trailing = raw_frame(
            FrameTag::PeerEndpoints,
            &[0xbb, 0x12, 1, 4, 0, 192, 168, 1, 1, 0xff],
        );
        assert!(read_frame(&mut io::Cursor::new(trailing)).is_err());

        // PathProbe with wrong length.
        let bad_probe = raw_frame(FrameTag::PathProbe, &[1, 2, 3]);
        assert!(read_frame(&mut io::Cursor::new(bad_probe)).is_err());
        let bad_probe_ack = raw_frame(FrameTag::PathProbeAck, &[1, 2, 3, 4]);
        assert!(read_frame(&mut io::Cursor::new(bad_probe_ack)).is_err());
    }

    #[test]
    fn device_relay_frames_are_versioned_and_bounded() {
        use DeviceRelayControl::*;
        let id = [0x11; DEVICE_RELAY_ID_BYTES];
        let peer = [0x22; 32];
        let frames = [
            WireFrame::DeviceRelayControl(Capability { can_forward: true }),
            WireFrame::DeviceRelayControl(Open { id, purpose: DeviceRelayPurpose::Pairing, target: peer, window: 7 }),
            WireFrame::DeviceRelayControl(Offer { id, purpose: DeviceRelayPurpose::Paired, source: peer, window: 0 }),
            WireFrame::DeviceRelayControl(PairingWindow { window: 7, remaining_ms: 5 }),
            WireFrame::DeviceRelayControl(PairingCandidate { peer, window: 7, remaining_ms: 0 }),
            WireFrame::DeviceRelayControl(Ready { id }),
            WireFrame::DeviceRelayControl(Close { id, reason: DeviceRelayCloseReason::Budget }),
            WireFrame::DeviceRelayData { id, bytes: vec![0x33; MAX_DEVICE_RELAY_FRAGMENT] },
        ];
        for frame in frames {
            let mut buf = encode_frame(&frame).unwrap();
            let original = buf.clone();
            assert_eq!(try_decode_buffered(&mut buf).unwrap(), Some((PROTOCOL_VERSION, frame)));
            assert!(buf.is_empty());
            buf = original;
            buf[4..6].copy_from_slice(&(DEVICE_RELAY_MINOR - 1).to_be_bytes());
            assert!(try_decode_buffered(&mut buf).is_err());
        }

        for size in [0, MAX_DEVICE_RELAY_FRAGMENT + 1] {
            assert!(encode_frame(&WireFrame::DeviceRelayData { id, bytes: vec![0; size] }).is_err());
        }
        let mut oversized = frame_header(FrameTag::DeviceRelayData,
            DEVICE_RELAY_ID_BYTES + MAX_DEVICE_RELAY_FRAGMENT + 1).to_vec();
        assert!(try_decode_buffered(&mut oversized).is_err());
        let mut malformed = frame_header(FrameTag::DeviceRelayControl, 2).to_vec();
        malformed.extend([0, 2]);
        assert!(try_decode_buffered(&mut malformed).is_err());
        assert_eq!(malformed.len(), HEADER_LEN + 2);
    }

    #[test]
    fn device_relay_candidate_name_is_versioned_utf8_and_bounded() {
        let candidate = |display_name| WireFrame::DeviceRelayControl(DeviceRelayControl::NamedPairingCandidate {
            peer: [0x22; 32], window: 42, remaining_ms: 1000, display_name,
        });
        let frame = candidate("目标 Mac".into());
        let mut bytes = encode_frame(&frame).unwrap();
        assert_eq!(read_frame(&mut io::Cursor::new(&bytes)).unwrap(), (PROTOCOL_VERSION, frame));
        let mut invalid_utf8 = bytes.clone();
        *invalid_utf8.last_mut().unwrap() = 0xff;
        assert!(try_decode_buffered(&mut invalid_utf8).is_err());
        bytes[4..6].copy_from_slice(&(DEVICE_RELAY_NAME_MINOR - 1).to_be_bytes());
        assert!(try_decode_buffered(&mut bytes).is_err());
        for invalid in ["".into(), "a\0b".into(), "x".repeat(MAX_DISPLAY_NAME_BYTES + 1)] {
            if let Ok(mut bytes) = encode_frame(&candidate(invalid)) {
                assert!(try_decode_buffered(&mut bytes).is_err());
            }
        }
    }

    #[test]
    fn device_relay_flow_requires_minor_six_and_bounded_credit() {
        let id = [0x11; DEVICE_RELAY_ID_BYTES];
        for control in [DeviceRelayControl::ReadyFlow { id }, DeviceRelayControl::Credit { id, fragments: DEVICE_RELAY_WINDOW }] {
            let frame = WireFrame::DeviceRelayControl(control);
            let mut encoded = encode_frame(&frame).unwrap();
            assert_eq!(read_frame(&mut io::Cursor::new(&encoded)).unwrap(), (PROTOCOL_VERSION, frame));
            encoded[4..6].copy_from_slice(&(DEVICE_RELAY_FLOW_MINOR - 1).to_be_bytes());
            assert!(read_frame(&mut io::Cursor::new(&encoded)).is_err());
            assert!(try_decode_buffered(&mut encoded).is_err());
        }
        for fragments in [0, DEVICE_RELAY_WINDOW + 1] {
            let frame = WireFrame::DeviceRelayControl(DeviceRelayControl::Credit { id, fragments });
            assert!(try_decode_buffered(&mut encode_frame(&frame).unwrap()).is_err());
        }
    }

    #[test]
    fn rejects_malformed_chat_extension_frames() {
        assert!(WireFrame::decode_payload(FrameTag::ReadReceipt, &[0u8; 32]).is_err());
        assert!(WireFrame::decode_payload(FrameTag::Recall, &[1u8; 16]).is_err());
        assert!(WireFrame::decode_payload(FrameTag::RecallResult, &[1u8; 19]).is_err());

        let valid_offer = WireFrame::ImageOffer {
            request_id: [0x11; 16],
            files: vec![FileOfferEntry {
                file_id: [0x22; 16],
                name: "a.png".into(),
                size: 1,
            }],
        };
        let encoded = valid_offer.encode_payload().unwrap();
        assert!(WireFrame::decode_payload(FrameTag::ImageOffer, &encoded).is_ok());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(WireFrame::decode_payload(FrameTag::ImageOffer, &trailing).is_err());
    }

    #[test]
    fn group_frames_require_minor_eleven_and_valid_chunk_flags() {
        let control = WireFrame::GroupControl(Box::new(GroupWireMessage::SyncHello {
            group_id: "00".repeat(16), local_epoch: 1, sync_vector: vec![], held_sha256s: vec![],
        }));
        let chunk = WireFrame::GroupAssetChunk {
            group_id: [0; 16], file_id: [1; 16], offset: 0, eof: true, data: vec![],
        };
        for frame in [control, chunk.clone()] {
            let mut encoded = encode_frame(&frame).unwrap();
            assert_eq!(read_frame(&mut encoded.as_slice()).unwrap().1, frame);
            encoded[4..6].copy_from_slice(&(GROUP_CHAT_MINOR - 1).to_be_bytes());
            assert!(read_frame(&mut encoded.as_slice()).is_err());
        }
        for flag in [0, 2] {
            let mut encoded = encode_frame(&chunk).unwrap();
            encoded[HEADER_LEN + 40] = flag;
            assert!(try_decode_buffered(&mut encoded).is_err());
        }
    }

    #[test]
    fn sticker_frames_round_trip_and_enforce_limits_and_minor() {
        let message_id = [0x44; 16];
        let hash = [0x55; 32];
        let frames = vec![
            WireFrame::StickerMessageEncrypted {
                seq: 3,
                message_id,
                ciphertext: vec![0xAB; 32],
            },
            WireFrame::StickerMessageAck {
                message_id,
                state: StickerAckState::Need,
            },
            WireFrame::StickerBlobChunk {
                seq: 4,
                message_id,
                hash,
                offset: 48 * 1024,
                ciphertext: vec![0xCD; 64],
            },
            WireFrame::StickerBlobAck {
                message_id,
                hash,
                status: StickerBlobStatus::Ok,
            },
            WireFrame::StickerBlobCancel {
                message_id,
                hash,
                reason_code: 1,
            },
        ];
        for frame in frames {
            let encoded = encode_frame(&frame).unwrap();
            assert_eq!(read_frame(&mut io::Cursor::new(&encoded)).unwrap(), (PROTOCOL_VERSION, frame));
            let mut old_minor = encoded.clone();
            old_minor[4..6].copy_from_slice(&(STICKER_MINOR - 1).to_be_bytes());
            assert!(read_frame(&mut io::Cursor::new(&old_minor)).is_err());
        }
        let too_big = WireFrame::StickerBlobChunk {
            seq: 1,
            message_id,
            hash,
            offset: 0,
            ciphertext: vec![0; MAX_STICKER_CHUNK_BYTES + 17],
        };
        assert!(encode_frame(&too_big).is_err());
        assert!(WireFrame::decode_payload(FrameTag::StickerMessageAck, &[0u8; 16]).is_err());
        let mut bad_state = [0u8; 17];
        bad_state[16] = 9;
        assert!(WireFrame::decode_payload(FrameTag::StickerMessageAck, &bad_state).is_err());
    }
}
