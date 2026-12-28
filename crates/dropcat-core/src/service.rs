use std::borrow::Cow;
use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dropcat_storage::{
    stickers::{
        StickerCacheEntry as DbStickerCacheEntry, StickerEntry as DbStickerEntry,
        StickerPack as DbStickerPack, StickerStore,
    },
    Conversation as StoredConversation, DatabaseKey, Device as StoredDevice, DeviceEndpoint,
    DeviceRelaySettings,
    Direction as StoredDirection, EndpointTransport, Error as StorageError, FileKind as StoredFileKind,
    FileRecord as StoredFileRecord, InsertMessage, Message as StoredMessage,
    MessageFormat as StoredMessageFormat, MessageStatus as StoredMessageStatus, PairingState,
    ReadState as StoredReadState, StickerAssetState as StoredStickerAssetState,
    StickerMessage as StoredStickerMessage, StickerPackKind as StoredStickerPackKind, Storage,
    TimelineCursor as StoredTimelineCursor, TimelineEntry as StoredTimelineEntry,
    TimelineKind as StoredTimelineKind, Transfer as StoredTransfer,
    TransferStatus as StoredTransferStatus,
};

use crate::sticker::{
    builtin_pack, ensure_builtin_assets, generate_sticker_thumbnail, inspect_sticker_bytes,
    stage_dir_pack, stage_zip_pack, StickerFs, StickerHash, StickerMime,
    MAX_STICKER_BYTES, MAX_STICKER_PACK_BYTES, MAX_STICKER_TEXT_BYTES,
    MAX_STICKER_THUMB_BYTES,
};

use crate::change_hub::{ChangeHub, ChangeTopic};
use crate::lan_runtime::{ActivePairingSnapshot, LanRuntime, ACTIVE_PAIRING_PHASE_IDLE};
use crate::runtime_controller::{
    storage_tls_to_web, ControllerBackend, HostDiscoveredCandidate, HostIdentitySnapshot,
    PlatformHostHooks, RuntimeAccess, RuntimeController,
};
use dropcat_storage::WebTlsMode as StoredWebTlsMode;
use dropcat_web::{
    generate_self_signed_cert, UploadStore, WebServerConfig, WebServerModule,
};
use crate::pairing::{
    PairingAbortReason, PairingCandidate, PairingPhase, PairingSession, PairingVerifier,
    RateLimitConfig,
};
use crate::pairing_mode::MAX_PAIRING_DURATION;
use crate::relay_runtime::{
    test_connection as test_relay_connection_impl, RelayCandidateSource, RelayRuntime,
};
use crate::tls_identity::{CallbackExternalSigner, DropCatExternalSignFn, ExternalP256Signer};
use crate::transport::TransportKind;
use crate::{CoreError, DeviceId, EventSequence};

const EVENT_BUFFER_LIMIT: usize = 64;

pub(crate) fn group_candidate_unavailable_reason(
    pairing_state: PairingState,
    protocol_minor: Option<u16>,
    required_minor: u16,
) -> Option<&'static str> {
    if pairing_state != PairingState::Available {
        return Some("尚未配对");
    }
    match protocol_minor {
        None => Some("协议版本未知，请让对方上线验证"),
        Some(minor) if minor < crate::wire::GROUP_CHAT_MINOR => Some("对方版本不支持群聊，请升级"),
        Some(minor) if minor < required_minor => Some("对方需升级后才能加入已有群聊"),
        Some(_) => None,
    }
}

/// 跨 FFI 传递的配对持久化状态码；不代表当前连接已通过身份认证。
pub const PAIRING_STATE_NONE: u8 = 0;
pub const PAIRING_STATE_PENDING_CONFIRMATION: u8 = 1;
pub const PAIRING_STATE_COMMIT_UNCERTAIN: u8 = 2;
pub const PAIRING_STATE_AVAILABLE: u8 = 3;

/// 跨 FFI 传递的消息方向与状态码。
pub const MSG_DIRECTION_INCOMING: u8 = 0;
pub const MSG_DIRECTION_OUTGOING: u8 = 1;

pub const MSG_STATUS_PENDING: u8 = 0;
pub const MSG_STATUS_ACKNOWLEDGED: u8 = 1;
pub const MSG_STATUS_FAILED: u8 = 2;
pub const MSG_STATUS_UNKNOWN: u8 = 3;
pub const MSG_STATUS_RECEIVED: u8 = 4;

/// 跨 FFI 传递的文件传输状态码。
pub const TRANSFER_STATUS_PENDING: u8 = 0;
pub const TRANSFER_STATUS_ACCEPTED: u8 = 1;
pub const TRANSFER_STATUS_TRANSFERRING: u8 = 2;
pub const TRANSFER_STATUS_COMPLETED: u8 = 3;
pub const TRANSFER_STATUS_FAILED: u8 = 4;
pub const TRANSFER_STATUS_REJECTED: u8 = 5;
pub const TRANSFER_STATUS_WAITING_FOR_RESUME: u8 = 6;
pub(crate) const FILE_RESUME_WAITING: &str = "dropcat:file-waiting-for-resume";

pub const FILE_KIND_FILE: u8 = 0;
pub const FILE_KIND_IMAGE: u8 = 1;
pub const TIMELINE_KIND_MESSAGE: u8 = 1;
pub const TIMELINE_KIND_FILE: u8 = 2;

pub const TIMELINE_PAGE_LATEST: u8 = 0;
pub const TIMELINE_PAGE_BEFORE: u8 = 1;
pub const TIMELINE_PAGE_AFTER: u8 = 2;
pub const TIMELINE_PAGE_FROM: u8 = 3;

pub const RECALL_OUTCOME_APPLIED: u8 = 1;
pub const RECALL_OUTCOME_ALREADY_COMPLETED: u8 = 2;
pub const RECALL_OUTCOME_NOT_FOUND: u8 = 3;
pub const RECALL_OUTCOME_REJECTED: u8 = 4;

pub fn file_kind_code(kind: StoredFileKind) -> u8 {
    match kind {
        StoredFileKind::File => FILE_KIND_FILE,
        StoredFileKind::Image => FILE_KIND_IMAGE,
    }
}

pub fn transfer_status_code(status: StoredTransferStatus) -> u8 {
    match status {
        StoredTransferStatus::Pending => TRANSFER_STATUS_PENDING,
        StoredTransferStatus::Accepted => TRANSFER_STATUS_ACCEPTED,
        StoredTransferStatus::Transferring => TRANSFER_STATUS_TRANSFERRING,
        StoredTransferStatus::Completed => TRANSFER_STATUS_COMPLETED,
        StoredTransferStatus::Failed => TRANSFER_STATUS_FAILED,
        StoredTransferStatus::Rejected => TRANSFER_STATUS_REJECTED,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileTransferRecord {
    pub file_id: String,
    pub request_id: String,
    pub direction: StoredDirection,
    pub kind: StoredFileKind,
    pub name: String,
    pub size: u64,
    pub bytes_transferred: u64,
    pub status: StoredTransferStatus,
    pub local_path: Option<String>,
    pub digest: Option<String>,
    pub error: Option<String>,
    pub created_at: i64,
    pub recalled_at: Option<i64>,
    pub read_at: Option<i64>,
}

impl FileTransferRecord {
    pub fn is_waiting_for_resume(&self) -> bool {
        self.status == StoredTransferStatus::Transferring && self.error.as_deref() == Some(FILE_RESUME_WAITING)
    }

    fn status_code(&self) -> u8 {
        if self.is_waiting_for_resume() { TRANSFER_STATUS_WAITING_FOR_RESUME }
        else { transfer_status_code(self.status) }
    }

    pub fn display_error(&self) -> Option<&str> {
        if self.is_waiting_for_resume() { None } else { self.error.as_deref() }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimelineItem {
    Message(StoredMessage),
    File(FileTransferRecord),
}

impl TimelineItem {
    pub fn created_at(&self) -> i64 {
        match self {
            Self::Message(message) => message.created_at,
            Self::File(file) => file.created_at,
        }
    }

    pub fn kind(&self) -> StoredTimelineKind {
        match self {
            Self::Message(_) => StoredTimelineKind::Message,
            Self::File(_) => StoredTimelineKind::File,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Message(message) => &message.id,
            Self::File(file) => &file.file_id,
        }
    }

    pub fn direction(&self) -> StoredDirection {
        match self {
            Self::Message(message) => message.direction,
            Self::File(file) => file.direction,
        }
    }

    pub fn cursor(&self) -> StoredTimelineCursor {
        StoredTimelineCursor {
            created_at: self.created_at(),
            kind: self.kind(),
            id: self.id().to_owned(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimelineQuery {
    Latest,
    Before(StoredTimelineCursor),
    From(StoredTimelineCursor),
    After(StoredTimelineCursor),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelinePageResult {
    pub items: Vec<TimelineItem>,
    pub has_more: bool,
    pub sequence: EventSequence,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationSummary {
    pub device_id: String,
    pub latest_preview: String,
    pub latest_timestamp_ms: i64,
    pub latest_is_incoming: bool,
    pub incoming_count: u64,
    pub unread_count: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct UnreadSummary {
    pub direct: std::collections::HashMap<String, u64>,
    pub groups: std::collections::HashMap<String, u64>,
    pub total_unread: u64,
    pub revision: u64,
}

pub fn message_direction_code(direction: StoredDirection) -> u8 {
    match direction {
        StoredDirection::Incoming => MSG_DIRECTION_INCOMING,
        StoredDirection::Outgoing => MSG_DIRECTION_OUTGOING,
    }
}

pub fn message_status_code(status: StoredMessageStatus) -> u8 {
    match status {
        StoredMessageStatus::Pending => MSG_STATUS_PENDING,
        StoredMessageStatus::Acknowledged => MSG_STATUS_ACKNOWLEDGED,
        StoredMessageStatus::Failed => MSG_STATUS_FAILED,
        StoredMessageStatus::Unknown => MSG_STATUS_UNKNOWN,
        StoredMessageStatus::Received => MSG_STATUS_RECEIVED,
    }
}

pub fn pairing_state_code(state: PairingState) -> u8 {
    match state {
        PairingState::None => PAIRING_STATE_NONE,
        PairingState::PendingConfirmation => PAIRING_STATE_PENDING_CONFIRMATION,
        PairingState::CommitUncertain => PAIRING_STATE_COMMIT_UNCERTAIN,
        PairingState::Available => PAIRING_STATE_AVAILABLE,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PollResult {
    UpToDate {
        current: EventSequence,
    },
    Changed {
        current: EventSequence,
    },
    /// 订阅方落后于事件缓冲窗口或核心已重启，必须重新读取完整快照。
    ResyncRequired {
        current: EventSequence,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredDeviceSnapshot {
    pub sequence: EventSequence,
    pub devices: Vec<StoredDevice>,
}

struct ServiceState {
    storage: Storage,
    change_hub: Arc<ChangeHub>,
    device_relay_can_forward: bool,
    device_avatar_revision: u64,
    pairing_window: u64,
    sequence: u64,
    event_sequences: VecDeque<u64>,
    pairing_session: PairingSession,
}

impl ServiceState {
    fn record_change(&mut self) -> EventSequence {
        self.record_change_with_topic(ChangeTopic::STATE)
    }

    fn record_change_with_topic(&mut self, topic: ChangeTopic) -> EventSequence {
        self.sequence = self.sequence.saturating_add(1);
        if self.event_sequences.len() >= EVENT_BUFFER_LIMIT {
            self.event_sequences.pop_front();
        }
        self.event_sequences.push_back(self.sequence);
        self.change_hub.notify(topic);
        EventSequence(self.sequence)
    }

    fn poll(&self, last_seen: EventSequence) -> PollResult {
        let current = EventSequence(self.sequence);
        if last_seen.0 == self.sequence {
            return PollResult::UpToDate { current };
        }
        if last_seen.0 > self.sequence {
            // 核心重启导致序号回退，必须拉取完整快照。
            return PollResult::ResyncRequired { current };
        }
        match self.event_sequences.front().copied() {
            Some(oldest) if last_seen.0 + 1 >= oldest => PollResult::Changed { current },
            _ => PollResult::ResyncRequired { current },
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum GroupRequest {
    List,
    Timeline { group_id: String, limit: Option<usize> },
    Create { name: String, members: Vec<String> },
    AddMembers { group_id: String, members: Vec<String> },
    Rename { group_id: String, name: String },
    SetPinned { group_id: String, pinned: bool },
    Send { group_id: String, text: String, markdown: bool },
    Share { group_id: String, path: PathBuf, image: bool },
    Sticker { group_id: String, hash: String },
    Download { group_id: String, file_id: String, destination: PathBuf },
    Read { group_id: String, through: i64, #[serde(default)] seen: Vec<String> },
    Leave { group_id: String },
    Transfer { group_id: String, successor_id: String },
    Dissolve { group_id: String },
}

/// 应用级核心服务：串行管理唯一的 SQLite 存储连接并维护单调事件序号。
pub struct CoreService {
    state: Mutex<ServiceState>,
    change_hub: Arc<ChangeHub>,
    markdown: Mutex<crate::markdown::Cache>,
    stickers: Mutex<StickerStore>,
    sticker_fs: Option<StickerFs>,
}

impl CoreService {
    pub fn open(
        path: impl AsRef<Path>,
        key: &DatabaseKey,
    ) -> Result<Self, StorageError> {
        let storage = Storage::open(path, key)?;
        let data_dir = storage.data_dir();
        let sticker_fs = data_dir.as_ref().map(|dir| StickerFs::new(dir.join("stickers")));
        let sticker_store = match &sticker_fs {
            Some(fs) => StickerStore::open(fs.root().join("stickers.sqlite"))?,
            None => StickerStore::open_in_memory()?,
        };
        Ok(Self::from_storage_with_stickers(
            storage,
            sticker_store,
            sticker_fs,
        ))
    }

    pub fn open_in_memory(key: &DatabaseKey) -> Result<Self, StorageError> {
        let storage = Storage::open_in_memory(key)?;
        Ok(Self::from_storage_with_stickers(
            storage,
            StickerStore::open_in_memory()?,
            None,
        ))
    }

    /// Application-managed media cache used for auto-accepted image messages.
    pub fn media_cache_dir(&self) -> Option<PathBuf> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.storage.media_cache_dir())
    }

    /// Degraded service for the recovery UI: real pairing data with an empty
    /// in-memory history. Never touches the undecryptable history file.
    pub fn open_placeholder(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let storage = Storage::open_placeholder(path)?;
        let sticker_fs = storage
            .data_dir()
            .map(|dir| StickerFs::new(dir.join("stickers")));
        let sticker_store = match &sticker_fs {
            Some(fs) => StickerStore::open(fs.root().join("stickers.sqlite"))?,
            None => StickerStore::open_in_memory()?,
        };
        Ok(Self::from_storage_with_stickers(
            storage,
            sticker_store,
            sticker_fs,
        ))
    }

    pub fn message_markdown(&self, message: &StoredMessage) -> Option<Arc<[crate::markdown::Node]>> {
        self.markdown.lock().ok()?.get(message)
    }

    fn from_storage_with_stickers(
        storage: Storage,
        stickers: StickerStore,
        sticker_fs: Option<StickerFs>,
    ) -> Self {
        let device_relay_can_forward = storage
            .device_relay_settings()
            .is_ok_and(|settings| settings.enabled && settings.intro_seen);
        let change_hub = ChangeHub::new();
        Self {
            change_hub: Arc::clone(&change_hub),
            markdown: Mutex::default(),
            stickers: Mutex::new(stickers),
            sticker_fs,
            state: Mutex::new(ServiceState {
                storage,
                change_hub,
                device_relay_can_forward,
                device_avatar_revision: 0,
                pairing_window: 0,
                sequence: 0,
                event_sequences: VecDeque::with_capacity(EVENT_BUFFER_LIMIT),
                pairing_session: PairingSession::new(
                    RateLimitConfig::default(),
                    Duration::from_secs(30),
                ),
            }),
        }
    }

    /// Process-local lazy change hub. Zero allocations or forwarding when nobody is subscribed.
    pub fn change_hub(&self) -> Arc<ChangeHub> {
        Arc::clone(&self.change_hub)
    }

    pub fn notify_topic(&self, topic: ChangeTopic) -> u64 {
        self.change_hub.notify(topic)
    }

    /// 进入配对模式（使用单调时钟计时，不受系统时间调整影响）。
    pub fn enter_pairing_mode(
        &self,
        duration: Duration,
    ) -> Result<(EventSequence, Duration), CoreError> {
        if duration.is_zero() || duration > MAX_PAIRING_DURATION {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let now = Instant::now();
        guard
            .pairing_session
            .enter_pairing_mode(now, duration)
            .map_err(|_| CoreError::InvalidInput)?;
        guard.pairing_window = guard.pairing_window.wrapping_add(1).max(1);
        let remaining = guard.pairing_session.pairing_mode_remaining(now);
        let seq = guard.record_change();
        Ok((seq, remaining))
    }

    /// 立即退出配对模式，停止接受未知设备配对入口。
    pub fn exit_pairing_mode(&self) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let state = &mut *guard;
        state.pairing_session.exit_pairing_mode(&state.storage);
        Ok(state.record_change())
    }

    /// 查询当前配对模式是否仍在单调有效期内及剩余时长；到期自动清理。
    pub fn pairing_mode_status(&self) -> Result<(bool, Duration), CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let now = Instant::now();
        let state = &mut *guard;
        if state.pairing_session.is_pairing_mode_active(now) {
            Ok((true, state.pairing_session.pairing_mode_remaining(now)))
        } else {
            state.pairing_session.exit_pairing_mode(&state.storage);
            Ok((false, Duration::ZERO))
        }
    }

    pub(crate) fn active_pairing_window(&self) -> Option<(u64, Duration)> {
        let state = self.state.lock().ok()?;
        let now = Instant::now();
        state.pairing_session.is_pairing_mode_active(now)
            .then(|| (state.pairing_window, state.pairing_session.pairing_mode_remaining(now)))
    }

    pub fn is_pairing_mode_active_now(&self) -> bool {
        self.pairing_mode_status()
            .map(|(active, _)| active)
            .unwrap_or(false)
    }

    pub fn begin_pairing_attempt(
        &self,
        candidate: PairingCandidate,
    ) -> Result<(u64, EventSequence), PairingAbortReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PairingAbortReason::StorageFailed)?;
        let now = Instant::now();
        let state = &mut *guard;
        let attempt_id = state
            .pairing_session
            .begin_attempt(now, candidate, &state.storage)?;
        let seq = state.record_change();
        Ok((attempt_id, seq))
    }

    pub fn confirm_pairing_local(
        &self,
        attempt_id: u64,
    ) -> Result<(PairingPhase, EventSequence), PairingAbortReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PairingAbortReason::StorageFailed)?;
        let now = Instant::now();
        let state = &mut *guard;
        let phase = state
            .pairing_session
            .confirm_local(now, attempt_id, &state.storage)?
            .clone();
        let seq = state.record_change();
        Ok((phase, seq))
    }

    pub fn receive_pairing_peer_confirmation(
        &self,
        attempt_id: u64,
        proof: &[u8],
        verifier: &dyn PairingVerifier,
    ) -> Result<(PairingPhase, EventSequence), PairingAbortReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PairingAbortReason::StorageFailed)?;
        let now = Instant::now();
        let state = &mut *guard;
        let phase = state
            .pairing_session
            .receive_peer_confirmation(now, attempt_id, proof, verifier, &state.storage)?
            .clone();
        let seq = state.record_change();
        Ok((phase, seq))
    }

    pub fn receive_pairing_peer_commit_ack(
        &self,
        attempt_id: u64,
        ack: &[u8],
        verifier: &dyn PairingVerifier,
    ) -> Result<(PairingPhase, EventSequence), PairingAbortReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PairingAbortReason::StorageFailed)?;
        let now = Instant::now();
        let state = &mut *guard;
        let phase = state
            .pairing_session
            .receive_peer_commit_ack(now, attempt_id, ack, verifier, &state.storage)?
            .clone();
        let seq = state.record_change();
        Ok((phase, seq))
    }

    pub fn fail_pairing_attempt(
        &self,
        attempt_id: u64,
        reason: PairingAbortReason,
    ) -> Result<(PairingPhase, EventSequence), PairingAbortReason> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PairingAbortReason::StorageFailed)?;
        let state = &mut *guard;
        let phase = state
            .pairing_session
            .fail_attempt(attempt_id, reason, &state.storage)?
            .clone();
        let seq = state.record_change();
        Ok((phase, seq))
    }

    pub fn discard_incomplete_pairing(
        &self,
        peer_id: &DeviceId,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        PairingSession::discard_incomplete(&guard.storage, peer_id)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    pub fn device_snapshot(&self) -> Result<StoredDeviceSnapshot, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let devices = guard
            .storage
            .devices()
            .map_err(|_| CoreError::Unavailable)?;
        Ok(StoredDeviceSnapshot {
            sequence: EventSequence(guard.sequence),
            devices,
        })
    }

    pub fn update_device_note(
        &self,
        device_id: &str,
        note: Option<String>,
    ) -> Result<EventSequence, CoreError> {
        if device_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(mut device) = guard
            .storage
            .device(device_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        device.note = note.filter(|value| !value.is_empty());
        guard
            .storage
            .save_device(&device)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    pub fn set_device_pinned(
        &self,
        device_id: &str,
        pinned: bool,
    ) -> Result<EventSequence, CoreError> {
        if device_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let pinned_at = if pinned {
            Some(sticker_now_ms().max(1))
        } else {
            None
        };
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        match guard.storage.set_device_pinned(device_id, pinned_at) {
            Ok(()) => Ok(guard.record_change()),
            Err(dropcat_storage::Error::NotFound) => Err(CoreError::InvalidInput),
            Err(_) => Err(CoreError::Unavailable),
        }
    }

    pub fn poll_changes(&self, last_seen: EventSequence) -> Result<PollResult, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        Ok(guard.poll(last_seen))
    }

    /// 判断指定规范化 SPKI 是否属于本地已持久化的 `Available` 设备。
    pub fn is_available_peer_spki(&self, spki: &[u8]) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let Ok(devices) = guard.storage.devices() else {
            return false;
        };
        devices.iter().any(|dev| {
            dev.pairing_state == PairingState::Available && dev.public_key.as_slice() == spki
        })
    }

    pub(crate) fn is_group_peer_spki(&self, spki: &[u8]) -> bool {
        let Ok(id) = crate::tls_identity::device_id_from_p256_spki(spki) else { return false };
        self.with_group_storage(|s| {
            let peer = s.has_group_transport_peer(&id.to_string(), spki).map_err(|_| CoreError::Unavailable)?;
            Ok((peer, false))
        }).unwrap_or(false)
    }

    pub(crate) fn with_group_storage<T>(
        &self,
        f: impl FnOnce(&mut Storage) -> Result<(T, bool), CoreError>,
    ) -> Result<T, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let (result, changed) = f(&mut guard.storage)?;
        if changed {
            guard.record_change();
        }
        Ok(result)
    }

    fn group_membership_notice(record: &dropcat_storage::groups::StoredGroupManifest) -> Result<Option<serde_json::Value>, StorageError> {
        let manifest: crate::group_crypto::GroupManifest = serde_json::from_str(&record.manifest_json)
            .map_err(|_| StorageError::MessageConflict)?;
        let owner = manifest.member_by_id(&record.signer_device_id).ok_or(StorageError::NotFound)?;
        let added = manifest.members.iter().filter(|m| m.device_id != owner.device_id && m.joined_epoch == record.epoch)
            .map(|m| m.display_name.as_str()).collect::<Vec<_>>();
        let (kind, text) = match (record.epoch, added.is_empty()) {
            (1, true) => ("group_created", format!("{}创建了群聊", owner.display_name)),
            (_, false) => (if record.epoch == 1 { "group_created" } else { "group_members_added" },
                format!("{}邀请{}加入群聊", owner.display_name, added.join("，"))),
            _ => return Ok(None),
        };
        let id = if record.epoch == 1 { format!("{}:created", record.group_id) }
            else { format!("{}:added:{}", record.group_id, record.epoch) };
        Ok(Some(serde_json::json!({"id": id, "sender_id": "", "kind": kind, "payload": {"text": text},
            "created_at": record.created_at})))
    }

    pub fn group_request(
        &self,
        runtime: Option<&LanRuntime>,
        request: GroupRequest,
    ) -> Result<serde_json::Value, CoreError> {
        use dropcat_storage::groups::{GroupEventKind, GroupStatus};
        use serde_json::json;
        let read = |error: StorageError| {
            if matches!(error, StorageError::NotFound) { CoreError::InvalidInput } else { CoreError::Unavailable }
        };
        match request {
            GroupRequest::List => {
                let local = runtime.map(|r| r.local_device_id().to_string());
                let online = runtime.map(LanRuntime::online_group_protocol_minors).transpose()?.unwrap_or_default();
                self.with_storage(|s| {
                    let groups = s.list_groups()?.into_iter().filter(|g| g.status != GroupStatus::Dissolved).map(|g| {
                        let unread = local.as_deref().map_or(Ok(0), |id| {
                            s.group_unread_and_backfill_counts(&g.id, id).map(|(unread, _)| unread)
                        })?;
                        let message = s.latest_group_message(&g.id)?;
                        let mut notice = None;
                        if message.as_ref().is_none_or(|m| g.updated_at > m.timestamp_ms) {
                            for record in s.list_group_manifests_from(&g.id, 1)?.iter().rev() {
                                if message.as_ref().is_some_and(|m| record.created_at <= m.timestamp_ms) { break; }
                                if let Some(event) = Self::group_membership_notice(record)? {
                                    notice = Some((record.created_at, event));
                                    break;
                                }
                            }
                        }
                        let (latest_timestamp_ms, latest_preview, latest_sender) = match (notice, message) {
                            (Some((ts, event)), _) => (ts, format_preview_text(event["payload"]["text"].as_str().unwrap_or_default()), None),
                            (None, Some(m)) => {
                                let text = m.text.as_deref().unwrap_or_default();
                                let preview = match m.kind {
                                    GroupEventKind::Image => format_preview_text(&format!("[图片] {text}")),
                                    GroupEventKind::File => format_preview_text(&format!("[文件] {text}")),
                                    GroupEventKind::Sticker => format_preview_text(&format!("[贴纸] {text}")),
                                    _ => format_preview_text(m.text.as_deref().unwrap_or("等待同步消息密钥")),
                                };
                                let sender = if local.as_deref() == Some(m.sender_id.as_str()) {
                                    "我".to_owned()
                                } else {
                                    let device = s.device(&m.sender_id)?;
                                    format_preview_text(&group_member_display_name(device.as_ref(), None, m.sender_name.as_deref(), &m.sender_id))
                                };
                                (m.timestamp_ms, preview, Some(sender))
                            }
                            (None, None) => (g.created_at, String::new(), None),
                        };
                        Ok(json!({"id": g.id, "name": g.name, "owner_id": g.owner_device_id,
                            "status": g.status.as_str(), "unread": unread, "latest_timestamp_ms": latest_timestamp_ms,
                            "latest_preview": latest_preview, "latest_sender": latest_sender, "pinned_at_ms": g.pinned_at}))
                    }).collect::<Result<Vec<_>, StorageError>>()?;
                    let candidates = s.devices_with_protocol_minor()?.into_iter().map(|(d, last_minor)| {
                        let minor = online.get(&d.id).copied().or(last_minor);
                        let unavailable = group_candidate_unavailable_reason(d.pairing_state, minor, crate::wire::GROUP_CHAT_MINOR);
                        let add_unavailable = if unavailable.is_none() {
                            group_candidate_unavailable_reason(d.pairing_state, minor, crate::wire::GROUP_MEMBER_ADD_MINOR)
                        } else { None };
                        let name = device_display_name(&d.name, d.note.as_deref());
                        json!({"id": d.id, "name": name, "unavailable_reason": unavailable,
                            "add_unavailable_reason": add_unavailable})
                    }).collect::<Vec<_>>();
                    Ok(json!({"local_id": local, "groups": groups, "candidates": candidates}))
                }, false).map(|(v, _)| v).map_err(read)
            }
            GroupRequest::Timeline { group_id, limit } => {
                let local = runtime.map(|r| r.local_device_id().to_string());
                let local_name = runtime.map(LanRuntime::display_name);
                let online = runtime.map(|r| r.group_online_ids(&group_id)).transpose()?.unwrap_or_default();
                self.with_storage(|s| {
                    let g = s.get_group(&group_id)?.ok_or(StorageError::NotFound)?;
                    let roster = s.list_group_members(&group_id)?;
                    let devices = roster.iter().map(|m| s.device(&m.device_id)).collect::<Result<Vec<_>, _>>()?;
                    let mut display_names = Vec::with_capacity(roster.len());
                    let mut members = Vec::with_capacity(roster.len());
                    for (m, device) in roster.iter().zip(&devices) {
                        let is_local = local.as_deref() == Some(m.device_id.as_str());
                        let name = group_member_display_name(device.as_ref(), local_name.as_deref().filter(|_| is_local),
                            Some(&m.display_name), &m.device_id);
                        members.push(json!({"id": m.device_id, "name": name, "state": m.state.as_str(),
                            "online": online.contains(&m.device_id),
                            "joined": is_local || s.has_group_subkey_cert(&group_id, &m.device_id)?,
                            "paired": device.as_ref().is_some_and(|d| d.pairing_state == PairingState::Available)}));
                        display_names.push(name);
                    }
                    let events = s.list_group_timeline(&group_id, limit.unwrap_or(100).clamp(1, 500))?;
                    let backfilled = local.as_deref().map_or(Ok(0), |id| s.group_unread_and_backfill_counts(&group_id, id).map(|(_, count)| count))?;
                    let read_state = s.get_group_read_state(&group_id)?;
                    let local_slot = g.local_slot.filter(|_| g.status == GroupStatus::Active && local.is_some());
                    let mut read_pending_ids = Vec::new();
                    let mut backfill_target = None;
                    let manifests = s.list_group_manifests_from(&group_id, 1)?;
                    let mut notices = Vec::new();
                    for record in &manifests {
                        if let Some(notice) = Self::group_membership_notice(record)? {
                            notices.push((record.created_at, notice));
                        }
                    }
                    notices.sort_by_key(|(at, _)| *at);
                    let latest = events.last().map(|e| e.hlc_ms).max(notices.last().map(|(at, _)| *at));
                    let mut visible = Vec::with_capacity(events.len() + notices.len());
                    let mut notices = notices.into_iter().peekable();
                    for e in events {
                        while notices.peek().is_some_and(|(at, _)| *at <= e.hlc_ms) {
                            visible.push(notices.next().unwrap().1);
                        }
                        let payload = e.plaintext_json.as_deref().and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
                        let asset = match payload.as_ref().and_then(|p| p["file_id"].as_str()) {
                            Some(file) => s.get_group_asset(&group_id, file)?.filter(|a| a.owner_device_id == e.sender_id)
                                .map(|a| {
                                    let existing_local = a.local_path.as_deref().filter(|p| Path::new(p).is_file());
                                    let state = if a.state == dropcat_storage::groups::GroupAssetState::Available
                                        && existing_local.is_none() { "file_missing" } else { a.state.as_str() };
                                    json!({"id": a.file_id, "size": a.size, "sha256": a.sha256, "mime": a.mime,
                                        "state": state, "local_path": existing_local})
                                }),
                            None => None,
                        };
                        let sticker = if e.event_kind == GroupEventKind::Sticker {
                            payload.as_ref().and_then(|p| p["hash"].as_str()).and_then(|hex| {
                                let (original_path, thumb_path) = crate::sticker::StickerHash::parse_hex(hex)
                                    .map(|hash| self.sticker_paths_for(hash))
                                    .unwrap_or((None, None));
                                (original_path.is_some() || thumb_path.is_some())
                                    .then(|| json!({"original_path": original_path, "thumb_path": thumb_path}))
                            })
                        } else { None };
                        let markdown = if e.event_kind == GroupEventKind::Markdown {
                            payload.as_ref().and_then(|p| p["text"].as_str()).and_then(crate::markdown::parse)
                        } else { None };
                        let id = format!("{}:{}", e.sender_id, e.msg_id);
                        let own = local.as_deref() == Some(e.sender_id.as_str());
                        let mut read_members = None;
                        if e.event_kind.is_message() {
                            if own {
                                let mask = s.group_message_read_mask(&e)?;
                                read_members = Some(roster.iter().zip(&display_names)
                                    .filter(|(m, _)| m.member_slot != e.sender_slot
                                        && m.joined_epoch <= e.epoch && m.removed_at_epoch.is_none_or(|removed| e.epoch < removed))
                                    .map(|(m, name)| json!({"id": m.device_id, "name": name, "read": mask & (1u64 << m.member_slot) != 0}))
                                    .collect::<Vec<_>>());
                            } else {
                                if payload.is_some() {
                                    if let Some(slot) = local_slot {
                                        if s.group_message_read_mask(&e)? & (1u64 << slot) == 0 {
                                            read_pending_ids.push(id.clone());
                                        }
                                    }
                                }
                                if backfilled > 0 && backfill_target.is_none()
                                    && read_state.is_some_and(|state| e.received_at > state.last_read_received_at && e.hlc_ms <= state.last_read_hlc_ms)
                                {
                                    backfill_target = Some(id.clone());
                                }
                            }
                        }
                        visible.push(json!({"id": id, "sender_id": e.sender_id,
                            "kind": e.event_kind.as_str(), "payload": payload, "asset": asset, "sticker": sticker,
                            "markdown": markdown, "created_at": e.hlc_ms, "read_members": read_members}));
                    }
                    visible.extend(notices.map(|(_, notice)| notice));
                    let active_members = roster.iter().filter(|m| m.removed_at_epoch.is_none()).count();
                    let member_slots_available = (g.status == GroupStatus::Active && local.as_deref() == Some(g.owner_device_id.as_str()))
                        .then(|| crate::group_crypto::MAX_ACTIVE_GROUP_MEMBERS.saturating_sub(active_members)
                            .min(crate::group_crypto::MAX_GROUP_MEMBERS.saturating_sub(members.len())));
                    Ok(json!({"id": g.id, "name": g.name, "owner_id": g.owner_device_id, "status": g.status.as_str(),
                        "member_slots_available": member_slots_available,
                        "local_id": local, "members": members, "events": visible, "latest": latest,
                        "read_pending": !read_pending_ids.is_empty(), "read_pending_ids": read_pending_ids,
                        "backfilled": backfilled, "backfill_target": backfill_target, "control_pending": g.pending_control_epoch.is_some()}))
                }, false).map(|(v, _)| v).map_err(read)
            }
            GroupRequest::SetPinned { group_id, pinned } => {
                self.set_group_pinned(&group_id, pinned)?;
                Ok(json!({}))
            }
            GroupRequest::Read { group_id, through, seen } => {
                if !seen.is_empty() {
                    runtime.ok_or(CoreError::Unavailable)?.record_group_reads(&group_id, through, &seen)?;
                }
                self.mark_group_read(&group_id, through)?;
                Ok(json!({}))
            }
            action => {
                let rt = runtime.ok_or(CoreError::Unavailable)?;
                let id = match action {
                    GroupRequest::Create { name, members } => Some(rt.create_group(&name, &members)?),
                    GroupRequest::AddMembers { group_id, members } => { rt.add_group_members(&group_id, &members)?; None }
                    GroupRequest::Rename { group_id, name } => { rt.rename_group(&group_id, &name)?; None }
                    GroupRequest::Send { group_id, text, markdown } => Some(rt.send_group_text(&group_id, &text, markdown)?),
                    GroupRequest::Share { group_id, path, image } => Some(rt.send_group_attachment(&group_id, &path, image)?),
                    GroupRequest::Sticker { group_id, hash } => Some(rt.send_group_sticker(&group_id, &hash)?),
                    GroupRequest::Download { group_id, file_id, destination } => {
                        rt.fetch_group_attachment(&group_id, &file_id, &destination)?;
                        None
                    }
                    GroupRequest::Leave { group_id } => { rt.leave_group(&group_id)?; None }
                    GroupRequest::Transfer { group_id, successor_id } => { rt.transfer_group_and_leave(&group_id, &successor_id)?; None }
                    GroupRequest::Dissolve { group_id } => { rt.dissolve_group(&group_id)?; None }
                    GroupRequest::List | GroupRequest::Timeline { .. } | GroupRequest::Read { .. }
                    | GroupRequest::SetPinned { .. } => unreachable!(),
                };
                Ok(json!({"id": id}))
            }
        }
    }

    pub fn set_group_pinned(&self, group_id: &str, pinned: bool) -> Result<EventSequence, CoreError> {
        if group_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let pinned_at = pinned.then(crate::lan_runtime::current_unix_millis);
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        if !guard.storage.set_group_pinned(group_id, pinned_at).map_err(|_| CoreError::Unavailable)? {
            return Err(CoreError::InvalidInput);
        }
        Ok(guard.record_change())
    }

    pub fn mark_group_read(
        &self,
        group_id: &str,
        last_read_hlc_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        if group_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let now = crate::lan_runtime::current_unix_millis();
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        guard
            .storage
            .mark_group_read(group_id, last_read_hlc_ms.max(0), now)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 判断该公钥是否为本机曾经配对、随后被主动解除的设备（用于只在握手内送达“已解除配对”通知）。
    pub fn is_revoked_peer_spki(&self, spki: &[u8]) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let Ok(devices) = guard.storage.devices() else {
            return false;
        };
        devices
            .iter()
            .any(|dev| dev.pairing_state == PairingState::None && dev.public_key.as_slice() == spki)
    }

    /// 读取指定设备的持久化记录。
    pub fn stored_device(&self, device_id: &str) -> Result<Option<StoredDevice>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        guard
            .storage
            .device(device_id)
            .map_err(|_| CoreError::Unavailable)
    }

    /// 解除指定设备的配对关系（保留聊天与文件历史记录）。
    pub fn unpair_device(&self, device_id: &str) -> Result<EventSequence, CoreError> {
        if device_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        guard
            .storage
            .unpair_device(device_id)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 在双向 TLS 认证后更新展示名、地址和握手协议次版本（不改变配对信任状态）。
    pub(crate) fn update_authenticated_peer_endpoint(
        &self,
        device_id: &str,
        display_name: &str,
        address: Option<String>,
        protocol_minor: Option<u16>,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(mut device) = guard
            .storage
            .device(device_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        if device.pairing_state != PairingState::Available {
            return Err(CoreError::IdentityVerificationFailed);
        }
        if !display_name.is_empty() {
            device.name = display_name.to_owned();
        }
        if let Some(addr_str) = address {
            let is_loopback_or_unspec = addr_str
                .parse::<std::net::SocketAddr>()
                .map(|s| s.ip().is_loopback() || s.ip().is_unspecified())
                .unwrap_or(false);
            // 回环桥接地址不得覆盖已存在的真实局域网地址，避免重启后丢失直连地址。
            let existing_is_real = device
                .last_known_address
                .as_deref()
                .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
                .map(|s| !s.ip().is_loopback() && !s.ip().is_unspecified())
                .unwrap_or(false);
            if !is_loopback_or_unspec || !existing_is_real {
                device.last_known_address = Some(addr_str);
            }
        }
        guard
            .storage
            .update_authenticated_device(&device, protocol_minor)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 持久化记录已配对设备的可用网口或通道提示（存储层自动拒绝回环与无效地址）。
    pub fn upsert_device_endpoint(
        &self,
        device_id: &str,
        transport_kind: EndpointTransport,
        address: &str,
        last_verified_ms: Option<i64>,
        last_rtt_ms: Option<i64>,
        updated_ms: i64,
    ) -> Result<(), CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(dev) = guard
            .storage
            .device(device_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        if dev.pairing_state != PairingState::Available {
            return Err(CoreError::IdentityVerificationFailed);
        }
        match guard.storage.upsert_device_endpoint(&DeviceEndpoint {
            device_id: device_id.to_owned(),
            transport_kind,
            address: address.to_owned(),
            last_verified_ms,
            last_rtt_ms,
            updated_ms,
        }) {
            Ok(()) => Ok(()),
            Err(StorageError::InvalidEndpoint) => Err(CoreError::InvalidInput),
            Err(_) => Err(CoreError::Unavailable),
        }
    }

    /// 清除历史遗留的回环最后已知地址（Relay/AWDL 临时桥接端口不可复用）。
    pub fn clear_loopback_last_known_address(&self, device_id: &str) -> Result<(), CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(mut device) = guard
            .storage
            .device(device_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(());
        };
        let Some(address) = device.last_known_address.as_deref() else {
            return Ok(());
        };
        let is_loopback = address
            .parse::<std::net::SocketAddr>()
            .map(|addr| addr.ip().is_loopback() || addr.ip().is_unspecified())
            .unwrap_or(false);
        if !is_loopback {
            return Ok(());
        }
        device.last_known_address = None;
        guard
            .storage
            .save_device(&device)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(())
    }

    /// 读取指定设备缓存的全部多路径端点（按通道优先级、验证时间与 RTT 排序）。
    pub fn list_device_endpoints(&self, device_id: &str) -> Result<Vec<DeviceEndpoint>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        guard
            .storage
            .list_device_endpoints(device_id)
            .map_err(|_| CoreError::Unavailable)
    }

    /// 递增事件序号，通知订阅方拉取最新状态（如在线状态或活跃配对弹窗变化）。
    pub fn notify_change(&self) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    fn ensure_conversation_locked(
        storage: &mut Storage,
        peer_id: &str,
        now_ms: i64,
    ) -> Result<String, CoreError> {
        if let Some(existing) = storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        {
            return Ok(existing.id);
        }
        let conv_id = format!("conv:{peer_id}");
        storage
            .create_conversation(&StoredConversation {
                id: conv_id.clone(),
                device_id: peer_id.to_owned(),
                created_at: now_ms,
            })
            .map_err(|_| CoreError::Unavailable)?;
        Ok(conv_id)
    }

    /// 持久化一条待发送的出站文本消息（状态为 Pending），不假装已送达。
    pub fn prepare_outgoing_message(
        &self,
        sender_id: &str,
        peer_id: &str,
        message_id: &str,
        text: &str,
        created_at_ms: i64,
    ) -> Result<(StoredMessage, EventSequence), CoreError> {
        self.prepare_outgoing_message_with_format(sender_id, peer_id, message_id, text, created_at_ms, StoredMessageFormat::Plain)
    }

    pub(crate) fn prepare_outgoing_message_with_format(
        &self,
        sender_id: &str,
        peer_id: &str,
        message_id: &str,
        text: &str,
        created_at_ms: i64,
        format: StoredMessageFormat,
    ) -> Result<(StoredMessage, EventSequence), CoreError> {
        if text.is_empty() || text.len() > crate::wire::MAX_MESSAGE_TEXT_BYTES
            || (format == StoredMessageFormat::Markdown && text.trim().is_empty())
        {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let conv_id = Self::ensure_conversation_locked(&mut guard.storage, peer_id, created_at_ms)?;
        let msg = StoredMessage {
            sender_id: sender_id.to_owned(),
            id: message_id.to_owned(),
            conversation_id: conv_id,
            direction: StoredDirection::Outgoing,
            text: text.to_owned(),
            format,
            status: StoredMessageStatus::Pending,
            created_at: created_at_ms,
            recalled_at: None,
            read_at: None,
            sticker: None,
        };
        guard
            .storage
            .insert_message(&msg)
            .map_err(|_| CoreError::Unavailable)?;
        let seq = guard.record_change();
        Ok((msg, seq))
    }

    /// 取出一条处于 Failed/Unknown 状态的原出站消息并切回 Pending，保持原 message_id 与内容以便幂等重试。
    pub fn prepare_retry_message(
        &self,
        sender_id: &str,
        peer_id: &str,
        message_id: &str,
    ) -> Result<(StoredMessage, EventSequence), CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        let Some(mut msg) = guard
            .storage
            .message(sender_id, message_id)
            .map_err(|_| CoreError::Unavailable)?
            .filter(|m| m.conversation_id == conv.id && m.direction == StoredDirection::Outgoing)
        else {
            return Err(CoreError::InvalidInput);
        };
        if !matches!(
            msg.status,
            StoredMessageStatus::Failed | StoredMessageStatus::Unknown
        ) {
            return Err(CoreError::InvalidInput);
        }
        guard
            .storage
            .set_message_status(sender_id, message_id, StoredMessageStatus::Pending)
            .map_err(|_| CoreError::Unavailable)?;
        msg.status = StoredMessageStatus::Pending;
        let seq = guard.record_change();
        Ok((msg, seq))
    }

    /// 先将收到的已认证消息持久化到 SQLite（按 sender_id + message_id 幂等去重）；
    /// 只有返回 `Ok` 后调用方才可向对端回传确认帧。
    pub fn record_incoming_message(
        &self,
        peer_id: &str,
        message_id: &str,
        text: &str,
        created_at_ms: i64,
    ) -> Result<(InsertMessage, EventSequence), CoreError> {
        self.record_incoming_message_with_format(peer_id, message_id, text, created_at_ms, StoredMessageFormat::Plain)
    }

    pub(crate) fn record_incoming_message_with_format(
        &self,
        peer_id: &str,
        message_id: &str,
        text: &str,
        created_at_ms: i64,
        format: StoredMessageFormat,
    ) -> Result<(InsertMessage, EventSequence), CoreError> {
        if text.is_empty() || text.len() > crate::wire::MAX_MESSAGE_TEXT_BYTES
            || (format == StoredMessageFormat::Markdown && text.trim().is_empty())
        {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let conv_id = Self::ensure_conversation_locked(&mut guard.storage, peer_id, created_at_ms)?;
        let msg = StoredMessage {
            sender_id: peer_id.to_owned(),
            id: message_id.to_owned(),
            conversation_id: conv_id,
            direction: StoredDirection::Incoming,
            text: text.to_owned(),
            format,
            status: StoredMessageStatus::Received,
            created_at: created_at_ms,
            recalled_at: None,
            read_at: None,
            sticker: None,
        };
        match guard.storage.insert_message(&msg) {
            Ok(outcome) => {
                let seq = if outcome == InsertMessage::Inserted {
                    guard.record_change()
                } else {
                    EventSequence(guard.sequence)
                };
                Ok((outcome, seq))
            }
            Err(StorageError::MessageConflict) => Err(CoreError::InvalidInput),
            Err(_) => Err(CoreError::Unavailable),
        }
    }

    /// 更新出站消息状态（如收到对端 ACK 后转为 Acknowledged，或发送失败转为 Failed）。
    pub fn mark_outgoing_message_status(
        &self,
        sender_id: &str,
        message_id: &str,
        status: StoredMessageStatus,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        match guard
            .storage
            .set_message_status(sender_id, message_id, status)
        {
            Ok(()) => Ok(guard.record_change()),
            Err(StorageError::MessageAlreadyAcknowledged) => Ok(EventSequence(guard.sequence)),
            Err(StorageError::NotFound) => Err(CoreError::InvalidInput),
            Err(_) => Err(CoreError::Unavailable),
        }
    }

    /// 仅当指定出站消息仍处于 Pending 时转为 Unknown（超时或被替换连接关闭后兜底，避免卡在发送中）。
    pub fn mark_message_unknown_if_pending(
        &self,
        sender_id: &str,
        message_id: &str,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let changed = guard
            .storage
            .mark_message_unknown_if_pending(sender_id, message_id)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(if changed {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    /// 运行时启动时将上次进程遗留的 Pending 出站消息标记为 Unknown（结果未知，可安全重试）。
    pub fn mark_all_pending_messages_unknown(&self) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let changed = guard
            .storage
            .mark_all_pending_messages_unknown()
            .map_err(|_| CoreError::Unavailable)?;
        Ok(if changed > 0 {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    /// 连接断开时，将该会话中所有尚未收到对端确认的 Pending 出站消息标记为 Unknown（结果未知，可安全重试）。
    pub fn mark_pending_messages_unknown(
        &self,
        sender_id: &str,
        peer_id: &str,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(EventSequence(guard.sequence));
        };
        let messages = guard
            .storage
            .messages(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        let mut changed = false;
        for msg in messages {
            if msg.sender_id == sender_id
                && msg.direction == StoredDirection::Outgoing
                && msg.status == StoredMessageStatus::Pending
                && guard
                    .storage
                    .set_message_status(sender_id, &msg.id, StoredMessageStatus::Unknown)
                    .is_ok()
            {
                changed = true;
            }
        }
        Ok(if changed {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    /// 读取指定设备的历史文字消息列表（离线只读时也可完整展示）。
    pub fn messages_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<(Vec<StoredMessage>, EventSequence), CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let seq = EventSequence(guard.sequence);
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok((Vec::new(), seq));
        };
        let messages = guard
            .storage
            .messages(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        Ok((messages, seq))
    }

    /// 记录接收方已读到的最新入站时间线项，返回可供运行时补发的水位。
    pub fn mark_conversation_read(
        &self,
        peer_id: &str,
        now_ms: i64,
    ) -> Result<Option<StoredReadState>, CoreError> {
        self.mark_conversation_read_through(peer_id, None, now_ms)
    }

    /// Monotonically advances the read watermark for `peer_id` through an explicit
    /// rendered cursor (or the latest visible incoming item if `cursor` is `None`).
    /// Emits a `ChangeTopic::UNREAD` notification when the watermark actually advances.
    pub fn mark_conversation_read_through(
        &self,
        peer_id: &str,
        cursor: Option<&StoredTimelineCursor>,
        now_ms: i64,
    ) -> Result<Option<StoredReadState>, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(None);
        };
        let state = match cursor {
            Some(c) => StoredReadState {
                conversation_id: conv.id,
                last_read_created_at: c.created_at,
                last_read_kind: c.kind,
                last_read_id: c.id.clone(),
                updated_at: now_ms,
            },
            None => {
                let Some(entry) = guard
                    .storage
                    .latest_incoming_timeline_entry(&conv.id)
                    .map_err(|_| CoreError::Unavailable)?
                else {
                    return Ok(None);
                };
                StoredReadState {
                    conversation_id: conv.id,
                    last_read_created_at: entry.created_at(),
                    last_read_kind: entry.kind(),
                    last_read_id: entry.id().to_owned(),
                    updated_at: now_ms,
                }
            }
        };
        let changed = if cursor.is_some() {
            guard
                .storage
                .advance_read_state(&state)
                .map_err(|_| CoreError::Unavailable)?
        } else {
            let prev = guard
                .storage
                .read_state(&state.conversation_id)
                .map_err(|_| CoreError::Unavailable)?;
            guard
                .storage
                .set_read_state(&state)
                .map_err(|_| CoreError::Unavailable)?;
            prev.as_ref().is_none_or(|p| {
                p.last_read_created_at != state.last_read_created_at
                    || p.last_read_kind != state.last_read_kind
                    || p.last_read_id != state.last_read_id
            })
        };
        if changed {
            guard.record_change_with_topic(ChangeTopic::UNREAD.union(ChangeTopic::DEVICES));
            Ok(Some(state))
        } else if cursor.is_some() {
            let persisted = guard
                .storage
                .read_state(&state.conversation_id)
                .map_err(|_| CoreError::Unavailable)?;
            Ok(persisted)
        } else {
            Ok(Some(state))
        }
    }

    pub fn file_by_id(&self, file_id: &str) -> Result<Option<StoredFileRecord>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        guard
            .storage
            .file(file_id)
            .map_err(|_| CoreError::Unavailable)
    }

    /// Authoritative unread counts across all direct conversations and active groups.
    pub fn unread_summary(&self, local_device_id: Option<&str>) -> Result<UnreadSummary, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let devices = guard
            .storage
            .devices()
            .map_err(|_| CoreError::Unavailable)?;
        let mut direct = std::collections::HashMap::new();
        let mut total_unread: u64 = 0;
        for dev in devices {
            let Some(conv) = guard
                .storage
                .conversation_for_device(&dev.id)
                .map_err(|_| CoreError::Unavailable)?
            else {
                continue;
            };
            let count = guard
                .storage
                .unread_count(&conv.id)
                .map_err(|_| CoreError::Unavailable)?;
            if count > 0 {
                direct.insert(dev.id, count);
                total_unread = total_unread.saturating_add(count);
            }
        }
        let mut groups = std::collections::HashMap::new();
        if let Some(local_id) = local_device_id {
            if let Ok(group_list) = guard.storage.list_groups() {
                for group in group_list {
                    if let Ok((unread, _)) =
                        guard.storage.group_unread_and_backfill_counts(&group.id, local_id)
                    {
                        if unread > 0 {
                            groups.insert(group.id, unread);
                            total_unread = total_unread.saturating_add(unread);
                        }
                    }
                }
            }
        }
        Ok(UnreadSummary {
            direct,
            groups,
            total_unread,
            revision: self.change_hub.current_revision(),
        })
    }

    pub fn read_state_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<StoredReadState>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(None);
        };
        guard
            .storage
            .read_state(&conv.id)
            .map_err(|_| CoreError::Unavailable)
    }

    /// 收到对端已读回执后，将水位之前的出站消息/文件标记为已读。
    pub fn mark_outgoing_read_through(
        &self,
        peer_id: &str,
        cursor: &StoredTimelineCursor,
        read_at_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(EventSequence(guard.sequence));
        };
        let changed = guard
            .storage
            .set_outgoing_read_through(&conv.id, cursor, read_at_ms)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(if changed > 0 {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    /// 收到对端已读回执后，用发送方本地时间解析目标项，避免两端时钟偏差。
    pub fn mark_outgoing_read_receipt(
        &self,
        peer_id: &str,
        kind: StoredTimelineKind,
        target_id: &str,
        fallback_created_at: i64,
        read_at_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(EventSequence(guard.sequence));
        };
        let created_at = match kind {
            StoredTimelineKind::Message => guard
                .storage
                .messages(&conv.id)
                .map_err(|_| CoreError::Unavailable)?
                .into_iter()
                .find(|m| m.id == target_id && m.direction == StoredDirection::Outgoing)
                .map(|m| m.created_at),
            StoredTimelineKind::File => guard
                .storage
                .file(target_id)
                .map_err(|_| CoreError::Unavailable)?
                .filter(|f| {
                    f.conversation_id == conv.id && f.direction == StoredDirection::Outgoing
                })
                .map(|f| f.created_at),
        };
        let cursor = StoredTimelineCursor {
            created_at: created_at.unwrap_or(fallback_created_at),
            kind,
            id: target_id.to_owned(),
        };
        let changed = guard
            .storage
            .set_outgoing_read_through(&conv.id, &cursor, read_at_ms)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(if changed > 0 {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    pub fn file_for_peer(
        &self,
        peer_id: &str,
        file_id: &str,
    ) -> Result<FileTransferRecord, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        let Some(file) = guard
            .storage
            .file(file_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        if file.conversation_id != conv.id {
            return Err(CoreError::InvalidInput);
        }
        Self::file_transfer_record(&guard.storage, file)
    }

    /// 发送方撤回自己的文本消息；只允许已确认的消息，保留正文用于重新编辑。
    pub fn recall_message(
        &self,
        peer_id: &str,
        message_id: &str,
        now_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        let messages = guard
            .storage
            .messages(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        let Some(message) = messages.into_iter().find(|m| {
            m.id == message_id && m.direction == StoredDirection::Outgoing
        }) else {
            return Err(CoreError::InvalidInput);
        };
        if message.status != StoredMessageStatus::Acknowledged {
            return Err(CoreError::InvalidInput);
        }
        guard
            .storage
            .set_message_recalled(
                &message.sender_id,
                &message.id,
                StoredDirection::Outgoing,
                now_ms,
                false,
            )
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 发送方撤回/取消图片或文件；已完成普通文件不可撤回。
    pub fn recall_file(
        &self,
        peer_id: &str,
        file_id: &str,
        now_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        let Some(file) = guard
            .storage
            .file(file_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        if file.conversation_id != conv.id || file.direction != StoredDirection::Outgoing {
            return Err(CoreError::InvalidInput);
        }
        let latest = guard
            .storage
            .latest_transfer(file_id)
            .map_err(|_| CoreError::Unavailable)?;
        if file.kind == StoredFileKind::File
            && latest
                .as_ref()
                .is_some_and(|tx| tx.status == StoredTransferStatus::Completed)
        {
            return Err(CoreError::InvalidInput);
        }
        guard
            .storage
            .set_file_recalled(file_id, now_ms)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 接收方应用文本撤回：清空正文并写墓碑。重复撤回幂等。
    pub fn apply_incoming_message_recall(
        &self,
        peer_id: &str,
        message_id: &str,
        now_ms: i64,
    ) -> Result<u8, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(RECALL_OUTCOME_NOT_FOUND);
        };
        let messages = guard
            .storage
            .messages(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        let Some(message) = messages.into_iter().find(|m| {
            m.id == message_id && m.direction == StoredDirection::Incoming
        }) else {
            return Ok(RECALL_OUTCOME_NOT_FOUND);
        };
        if message.recalled_at.is_none() {
            guard
                .storage
                .set_message_recalled(
                    &message.sender_id,
                    &message.id,
                    StoredDirection::Incoming,
                    now_ms,
                    true,
                )
                .map_err(|_| CoreError::Unavailable)?;
            guard.record_change();
        }
        Ok(RECALL_OUTCOME_APPLIED)
    }

    /// 接收方应用文件/图片撤回。已完成普通文件拒绝撤回，已完成图片只隐藏。
    pub fn apply_incoming_file_recall(
        &self,
        peer_id: &str,
        file_id: &str,
        now_ms: i64,
    ) -> Result<u8, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(RECALL_OUTCOME_NOT_FOUND);
        };
        let Some(file) = guard
            .storage
            .file(file_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(RECALL_OUTCOME_NOT_FOUND);
        };
        if file.conversation_id != conv.id || file.direction != StoredDirection::Incoming {
            return Ok(RECALL_OUTCOME_NOT_FOUND);
        }
        let latest = guard
            .storage
            .latest_transfer(file_id)
            .map_err(|_| CoreError::Unavailable)?;
        if file.kind == StoredFileKind::File
            && latest
                .as_ref()
                .is_some_and(|tx| tx.status == StoredTransferStatus::Completed)
        {
            return Ok(RECALL_OUTCOME_ALREADY_COMPLETED);
        }
        if file.recalled_at.is_none() {
            guard
                .storage
                .set_file_recalled(file_id, now_ms)
                .map_err(|_| CoreError::Unavailable)?;
            guard.record_change();
        }
        Ok(RECALL_OUTCOME_APPLIED)
    }

    /// 对端拒绝已完成文件撤回时，撤销本地墓碑，保留文件气泡。
    pub fn revert_file_recall(
        &self,
        peer_id: &str,
        file_id: &str,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        if guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
            .is_none()
        {
            return Ok(EventSequence(guard.sequence));
        }
        let _ = guard.storage.clear_file_recalled(file_id);
        Ok(guard.record_change())
    }

    /// 清除指定设备的聊天和文件记录（仅删 SQLite 记录，绝不删除磁盘中已接收文件）。
    pub fn clear_peer_history(&self, peer_id: &str) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(EventSequence(guard.sequence));
        };
        guard
            .storage
            .clear_history(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        let seq = guard.record_change();
        drop(guard);
        let _ = self.gc_sticker_storage(sticker_now_ms());
        Ok(seq)
    }

    /// 清除未配对设备的会话：删除设备记录及全部聊天、文件与传输历史，
    /// 设备将从设备列表消失；磁盘上已接收的文件不会被删除。
    /// 仍处于已配对状态时拒绝（需先解除配对）。
    pub fn clear_peer_session(&self, peer_id: &str) -> Result<EventSequence, CoreError> {
        if peer_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let Some(device) = guard
            .storage
            .device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Err(CoreError::InvalidInput);
        };
        if device.pairing_state == PairingState::Available {
            return Err(CoreError::InvalidInput);
        }
        guard
            .storage
            .delete_device_session(peer_id)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 原子创建一条文件记录及其初始传输记录。
    #[allow(clippy::too_many_arguments)]
    pub fn create_file_record(
        &self,
        peer_id: &str,
        file_id: &str,
        request_id: &str,
        direction: StoredDirection,
        kind: StoredFileKind,
        name: &str,
        size: u64,
        local_path: Option<String>,
        status: StoredTransferStatus,
        now_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let size_i64 = i64::try_from(size).map_err(|_| CoreError::InvalidInput)?;
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let conv_id = Self::ensure_conversation_locked(&mut guard.storage, peer_id, now_ms)?;
        let file = StoredFileRecord {
            id: file_id.to_owned(),
            conversation_id: conv_id,
            request_id: request_id.to_owned(),
            direction,
            name: name.to_owned(),
            size: size_i64,
            digest: None,
            local_path,
            created_at: now_ms,
            kind,
            recalled_at: None,
            read_at: None,
        };
        let transfer = StoredTransfer {
            id: format!("tx:{file_id}"),
            file_id: file_id.to_owned(),
            status,
            bytes_transferred: 0,
            updated_at: now_ms,
            error: None,
        };
        guard
            .storage
            .create_file_transfer(&file, &transfer)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    pub(crate) fn fail_interrupted_file_transfers(&self) -> Result<(), CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let changed = guard.storage.fail_unfinished_transfers("应用已重启，传输中断")
            .map_err(|_| CoreError::Unavailable)?;
        if changed != 0 { guard.record_change(); }
        Ok(())
    }

    /// 更新指定文件的传输状态与已传字节进度。
    pub fn update_file_transfer(
        &self,
        file_id: &str,
        status: StoredTransferStatus,
        bytes_transferred: u64,
        error: Option<String>,
        now_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let bytes_i64 = i64::try_from(bytes_transferred).map_err(|_| CoreError::InvalidInput)?;
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let transfer = StoredTransfer {
            id: format!("tx:{file_id}"),
            file_id: file_id.to_owned(),
            status,
            bytes_transferred: bytes_i64,
            updated_at: now_ms,
            error,
        };
        guard
            .storage
            .update_transfer(&transfer)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    /// 标记文件传输完成并持久化最终落盘路径（不覆盖重命名后的实际路径）及 SHA-256 摘要。
    pub fn complete_file_transfer(
        &self,
        file_id: &str,
        local_path: Option<&str>,
        digest: Option<&str>,
        total_bytes: u64,
        now_ms: i64,
    ) -> Result<EventSequence, CoreError> {
        let bytes_i64 = i64::try_from(total_bytes).map_err(|_| CoreError::InvalidInput)?;
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        if local_path.is_some() || digest.is_some() {
            guard
                .storage
                .update_file_location(file_id, local_path, digest)
                .map_err(|_| CoreError::Unavailable)?;
        }
        guard
            .storage
            .update_transfer(&StoredTransfer {
                id: format!("tx:{file_id}"),
                file_id: file_id.to_owned(),
                status: StoredTransferStatus::Completed,
                bytes_transferred: bytes_i64,
                updated_at: now_ms,
                error: None,
            })
            .map_err(|_| CoreError::Unavailable)?;
        Ok(guard.record_change())
    }

    fn file_transfer_record(
        storage: &Storage,
        file: StoredFileRecord,
    ) -> Result<FileTransferRecord, CoreError> {
        let latest = storage
            .latest_transfer(&file.id)
            .map_err(|_| CoreError::Unavailable)?;
        let (status, bytes_transferred, error) = match latest {
            Some(tx) => (
                tx.status,
                u64::try_from(tx.bytes_transferred).unwrap_or(0),
                tx.error,
            ),
            None => (StoredTransferStatus::Pending, 0, None),
        };
        Ok(FileTransferRecord {
            file_id: file.id,
            request_id: file.request_id,
            direction: file.direction,
            kind: file.kind,
            name: file.name,
            size: u64::try_from(file.size).unwrap_or(0),
            bytes_transferred,
            status,
            local_path: file.local_path,
            digest: file.digest,
            error,
            created_at: file.created_at,
            recalled_at: file.recalled_at,
            read_at: file.read_at,
        })
    }

    /// 读取指定设备的文件传输记录及最新进度。
    pub fn files_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<(Vec<FileTransferRecord>, EventSequence), CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let seq = EventSequence(guard.sequence);
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok((Vec::new(), seq));
        };
        let files = guard
            .storage
            .files(&conv.id)
            .map_err(|_| CoreError::Unavailable)?;
        let mut out = Vec::with_capacity(files.len());
        for f in files {
            out.push(Self::file_transfer_record(&guard.storage, f)?);
        }
        Ok((out, seq))
    }

    /// 读取指定设备的合并时间线页，文本、图片与文件共用统一游标。
    pub fn timeline_page_for_peer(
        &self,
        peer_id: &str,
        query: &TimelineQuery,
        limit: usize,
    ) -> Result<TimelinePageResult, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let seq = EventSequence(guard.sequence);
        let Some(conv) = guard
            .storage
            .conversation_for_device(peer_id)
            .map_err(|_| CoreError::Unavailable)?
        else {
            return Ok(TimelinePageResult {
                items: Vec::new(),
                has_more: false,
                sequence: seq,
            });
        };
        let page = match query {
            TimelineQuery::Latest => guard.storage.timeline_latest(&conv.id, limit),
            TimelineQuery::Before(cursor) => guard.storage.timeline_before(&conv.id, cursor, limit),
            TimelineQuery::From(cursor) => guard.storage.timeline_from(&conv.id, cursor, limit),
            TimelineQuery::After(cursor) => guard.storage.timeline_after(&conv.id, cursor, limit),
        }
        .map_err(|_| CoreError::Unavailable)?;
        let mut items = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            items.push(match entry {
                StoredTimelineEntry::Message(message) => TimelineItem::Message(message),
                StoredTimelineEntry::File(file) => {
                    TimelineItem::File(Self::file_transfer_record(&guard.storage, file)?)
                }
            });
        }
        Ok(TimelinePageResult {
            items,
            has_more: page.has_more,
            sequence: seq,
        })
    }

    /// 汇总每个历史设备的最近一条消息/文件预览、时间及入站消息总数（用于设备列表展示预览与未读红点）。
    pub fn conversation_summaries(&self) -> Result<Vec<ConversationSummary>, CoreError> {
        let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let devices = guard
            .storage
            .devices()
            .map_err(|_| CoreError::Unavailable)?;
        let mut summaries = Vec::with_capacity(devices.len());
        for dev in devices {
            let Some(conv) = guard
                .storage
                .conversation_for_device(&dev.id)
                .map_err(|_| CoreError::Unavailable)?
            else {
                continue;
            };
            let latest = guard
                .storage
                .timeline_latest(&conv.id, 1)
                .map_err(|_| CoreError::Unavailable)?
                .entries
                .into_iter()
                .next();
            let incoming_count = guard
                .storage
                .incoming_count(&conv.id)
                .map_err(|_| CoreError::Unavailable)?;
            let unread_count = guard
                .storage
                .unread_count(&conv.id)
                .map_err(|_| CoreError::Unavailable)?;
            let (latest_ts, latest_preview, latest_is_incoming) = match latest {
                Some(StoredTimelineEntry::Message(message)) => {
                    let preview = if message.recalled_at.is_some() {
                        "撤回了一条消息".to_owned()
                    } else {
                        format_preview_text(&message.text)
                    };
                    (
                        message.created_at,
                        preview,
                        message.direction == StoredDirection::Incoming,
                    )
                }
                Some(StoredTimelineEntry::File(file)) => {
                    let preview = if file.recalled_at.is_some() {
                        "撤回了一条文件消息".to_owned()
                    } else if file.kind == StoredFileKind::Image {
                        format_preview_text(&format!("[图片] {}", file.name))
                    } else {
                        format_preview_text(&format!("[文件] {}", file.name))
                    };
                    (
                        file.created_at,
                        preview,
                        file.direction == StoredDirection::Incoming,
                    )
                }
                None => (0, String::new(), false),
            };
            if latest_ts > 0 || incoming_count > 0 || unread_count > 0 {
                summaries.push(ConversationSummary {
                    device_id: dev.id,
                    latest_preview,
                    latest_timestamp_ms: latest_ts,
                    latest_is_incoming,
                    incoming_count,
                    unread_count,
                });
            }
        }
        Ok(summaries)
    }

    pub fn device_avatar_revision(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.device_avatar_revision)
    }

    pub fn device_avatars(&self) -> Result<Vec<dropcat_storage::DeviceAvatar>, StorageError> {
        self.state.lock().expect("CoreService mutex should not be poisoned").storage.device_avatars()
    }

    pub(crate) fn local_avatar_after(&self, version: i64) -> Result<Option<(i64, Option<Vec<u8>>)>, StorageError> {
        self.state.lock().expect("CoreService mutex should not be poisoned")
            .storage.local_device_avatar_after(version)
    }

    /// Update the local device avatar. `None` restores the default icon.
    pub fn set_local_avatar(&self, data: Option<&[u8]>, custom: bool) -> Result<(), CoreError> {
        if (custom && data.is_none()) || data.is_some_and(|bytes| !valid_device_avatar(bytes)) {
            return Err(CoreError::InvalidInput);
        }
        let mut state = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        if state.storage.set_local_device_avatar(data, custom, crate::lan_runtime::current_unix_millis().max(1))
            .map_err(|_| CoreError::Unavailable)?
        {
            state.device_avatar_revision += 1;
            state.record_change();
        }
        Ok(())
    }

    pub(crate) fn receive_device_avatar(&self, peer: &str, scope: Option<(&str, &str)>, version: i64, data: &[u8]) {
        use dropcat_storage::groups::{GroupMemberState, GroupStatus};
        let authorized = |s: &Storage| -> Result<bool, StorageError> {
            if let Some((group, local)) = scope {
                Ok(s.get_group(group)?.is_some_and(|g| g.status == GroupStatus::Active)
                    && s.get_group_member(group, local)?.is_some_and(|m| m.state == GroupMemberState::Active)
                    && s.get_group_member(group, peer)?.is_some_and(|m| m.state == GroupMemberState::Active))
            } else {
                Ok(s.device(peer)?.is_some_and(|d| d.pairing_state == PairingState::Available))
            }
        };
        let should_validate = self.state.lock().is_ok_and(|state| {
            authorized(&state.storage).unwrap_or(false) && state.storage.peer_avatar_version(peer)
                .is_ok_and(|previous| previous.is_none_or(|previous| version > previous))
        });
        if !should_validate || (!data.is_empty() && !valid_device_avatar(data)) {
            return;
        }
        // Decoding runs off the storage lock. Recheck trust and revision before persisting.
        if let Ok(mut state) = self.state.lock() {
            if authorized(&state.storage).unwrap_or(false) && state.storage
                .set_peer_device_avatar(peer, (!data.is_empty()).then_some(data), version).unwrap_or(false)
            {
                state.device_avatar_revision += 1;
                state.record_change();
            }
        }
    }

    /// Authorization to forward for other devices, not authorization to use a relay.
    pub fn can_forward_device_relay(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.device_relay_can_forward)
    }

    pub fn device_relay_settings(&self) -> Result<DeviceRelaySettings, StorageError> {
        let mut state = self
            .state
            .lock()
            .expect("CoreService mutex should not be poisoned");
        let result = state.storage.device_relay_settings();
        if result.is_err() {
            state.device_relay_can_forward = false;
        }
        result
    }

    pub fn update_device_relay_settings(
        &self,
        enabled: Option<bool>,
        mark_intro_seen: bool,
    ) -> Result<(DeviceRelaySettings, EventSequence), StorageError> {
        let mut state = self
            .state
            .lock()
            .expect("CoreService mutex should not be poisoned");
        state.device_relay_can_forward = false;
        let settings = state.storage.update_device_relay_settings(enabled, mark_intro_seen)?;
        state.device_relay_can_forward = settings.enabled && settings.intro_seen;
        Ok((settings, state.record_change()))
    }

    /// 供测试或受控模块在持锁上下文中直接访问底层存储。
    pub fn with_storage<T>(
        &self,
        f: impl FnOnce(&mut Storage) -> Result<T, StorageError>,
        mutates_state: bool,
    ) -> Result<(T, EventSequence), StorageError> {
        let mut guard = self
            .state
            .lock()
            .expect("CoreService mutex should not be poisoned");
        let value = f(&mut guard.storage)?;
        let seq = if mutates_state {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        };
        Ok((value, seq))
    }
}

fn valid_device_avatar(bytes: &[u8]) -> bool {
    use image::{AnimationDecoder, ImageDecoder, ImageFormat};
    use std::io::Cursor;

    if bytes.len() > dropcat_storage::MAX_DEVICE_AVATAR_BYTES {
        return false;
    }
    let Ok(info) = inspect_sticker_bytes(bytes) else { return false };
    if info.width > 512 || info.height > 512 || info.frames > 120 {
        return false;
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(512);
    limits.max_image_height = Some(512);
    limits.max_alloc = Some(8 * 1024 * 1024);
    match info.mime {
        StickerMime::Png => {
            let mut reader = image::ImageReader::with_format(Cursor::new(bytes), ImageFormat::Png);
            reader.limits(limits);
            reader.decode().is_ok()
        }
        StickerMime::Gif => {
            let Ok(mut decoder) = image::codecs::gif::GifDecoder::new(Cursor::new(bytes)) else { return false };
            decoder.set_limits(limits).is_ok() && decoder.into_frames().try_fold(0, |count, frame| {
                frame.map(|_| count + 1)
            }).is_ok_and(|count| count == info.frames)
        }
        _ => false,
    }
}

fn device_display_name<'a>(name: &'a str, note: Option<&'a str>) -> Cow<'a, str> {
    match note.map(str::trim).filter(|note| !note.is_empty()) {
        Some(note) if !name.is_empty() => Cow::Owned(format!("{note} ({name})")),
        Some(note) => Cow::Borrowed(note),
        None => Cow::Borrowed(name),
    }
}

// Resolve names only for local display. Never put device notes in signed group manifests.
fn group_member_display_name<'a>(
    device: Option<&'a StoredDevice>,
    local_name: Option<&'a str>,
    manifest_name: Option<&'a str>,
    device_id: &str,
) -> Cow<'a, str> {
    // A device's advertised name already falls back to its system name if no custom name is set.
    let name = [local_name, device.map(|d| d.name.as_str()), manifest_name]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|name| !name.is_empty())
        .unwrap_or_default();
    let display_name = device_display_name(name, device.and_then(|d| d.note.as_deref()));
    if display_name.is_empty() {
        Cow::Owned(device_id.chars().take(12).collect())
    } else {
        display_name
    }
}

fn format_preview_text(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = single_line.trim();
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= 48 {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

struct FfiWebHostState {
    data_dir: Mutex<PathBuf>,
    static_dir: Mutex<PathBuf>,
    default_download_dir: Mutex<PathBuf>,
    log_file_path: Mutex<PathBuf>,
    identity: Mutex<HostIdentitySnapshot>,
    discovered_candidates: Mutex<Vec<HostDiscoveredCandidate>>,
}

impl FfiWebHostState {
    fn new(db_path: &str) -> Arc<Self> {
        let data_dir = Path::new(db_path)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let downloads = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Downloads"))
            .unwrap_or_else(|| data_dir.join("Downloads"));
        Arc::new(Self {
            log_file_path: Mutex::new(data_dir.join("logs").join("dropcat.log")),
            static_dir: Mutex::new(data_dir.join("web-ui")),
            data_dir: Mutex::new(data_dir),
            default_download_dir: Mutex::new(downloads),
            identity: Mutex::new(HostIdentitySnapshot {
                status: "loading".into(),
                device_id: None,
                protection_level: "macOS Keychain".into(),
                detail: String::new(),
            }),
            discovered_candidates: Mutex::new(Vec::new()),
        })
    }
}

struct FfiRuntimeAccess {
    service: Arc<CoreService>,
    runtime: Arc<Mutex<Option<Arc<LanRuntime>>>>,
    relay: Arc<Mutex<Option<Arc<RelayRuntime>>>>,
}

impl RuntimeAccess for FfiRuntimeAccess {
    fn service(&self) -> Arc<CoreService> {
        Arc::clone(&self.service)
    }

    fn runtime(&self) -> Option<Arc<LanRuntime>> {
        self.runtime.lock().ok().and_then(|g| g.clone())
    }

    fn relay(&self) -> Option<Arc<RelayRuntime>> {
        self.relay.lock().ok().and_then(|g| g.clone())
    }
}

struct FfiHostHooks {
    service: Arc<CoreService>,
    state: Arc<FfiWebHostState>,
}

impl PlatformHostHooks for FfiHostHooks {
    fn identity_snapshot(&self) -> HostIdentitySnapshot {
        self.state
            .identity
            .lock()
            .map(|g| g.clone())
            .unwrap_or(HostIdentitySnapshot {
                status: "failed".into(),
                device_id: None,
                protection_level: "macOS Keychain".into(),
                detail: "身份状态不可用".into(),
            })
    }

    fn data_dir(&self) -> PathBuf {
        self.state
            .data_dir
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PathBuf::from("."))
    }

    fn default_download_dir(&self) -> PathBuf {
        self.state
            .default_download_dir
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.data_dir())
    }

    fn effective_download_dir(&self) -> PathBuf {
        let custom = self
            .service
            .with_storage(|s| s.settings(), false)
            .ok()
            .and_then(|(s, _)| s.download_directory);
        if let Some(dir) = custom {
            let pb = PathBuf::from(&dir);
            if pb.is_dir() {
                return pb;
            }
        }
        self.default_download_dir()
    }

    fn log_file_path(&self) -> PathBuf {
        self.state
            .log_file_path
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.data_dir().join("dropcat.log"))
    }

    fn discovered_candidates(&self) -> Vec<HostDiscoveredCandidate> {
        self.state
            .discovered_candidates
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

/// 跨 FFI 暴露的不透明核心句柄；必须由 `dropcat_core_destroy` 释放。
pub struct DropCatCoreHandle {
    service: Arc<CoreService>,
    runtime: Arc<Mutex<Option<Arc<LanRuntime>>>>,
    relay: Arc<Mutex<Option<Arc<RelayRuntime>>>>,
    web_host: Arc<FfiWebHostState>,
    web: Mutex<Option<Arc<WebServerModule>>>,
}

/// 创建核心句柄的结果码；与 `DropCatCore.h` 中的 `DROPCAT_CREATE_*` 保持一致。
pub const CORE_CREATE_OK: i32 = 0;
pub const CORE_CREATE_INVALID_ARGUMENT: i32 = 1;
pub const CORE_CREATE_KEY_INVALID: i32 = 2;
pub const CORE_CREATE_KEY_MISMATCH: i32 = 3;
pub const CORE_CREATE_VERSION_UNSUPPORTED: i32 = 4;
pub const CORE_CREATE_IO_ERROR: i32 = 5;
pub const CORE_CREATE_STORAGE_ERROR: i32 = 6;

fn create_status_for(error: &StorageError) -> i32 {
    match error {
        StorageError::DecryptionFailed => CORE_CREATE_KEY_MISMATCH,
        StorageError::UnsupportedVersion { .. } => CORE_CREATE_VERSION_UNSUPPORTED,
        StorageError::InvalidKeyLength { .. } => CORE_CREATE_KEY_INVALID,
        StorageError::Io(_) => CORE_CREATE_IO_ERROR,
        // `Sqlite` covers cannot-open/read-only/corrupt cases at the file layer.
        StorageError::Sqlite(_) => CORE_CREATE_IO_ERROR,
        _ => CORE_CREATE_STORAGE_ERROR,
    }
}

unsafe fn create_core(
    path: *const c_char,
    key: *const u8,
    key_len: usize,
) -> (i32, *mut DropCatCoreHandle) {
    if path.is_null() {
        return (CORE_CREATE_INVALID_ARGUMENT, std::ptr::null_mut());
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return (CORE_CREATE_INVALID_ARGUMENT, std::ptr::null_mut());
    };
    if path.is_empty() {
        return (CORE_CREATE_INVALID_ARGUMENT, std::ptr::null_mut());
    }
    if key.is_null() || key_len != dropcat_storage::DATABASE_KEY_LEN {
        return (CORE_CREATE_KEY_INVALID, std::ptr::null_mut());
    }
    let key_bytes = std::slice::from_raw_parts(key, key_len);
    let Ok(key) = DatabaseKey::from_bytes(key_bytes) else {
        return (CORE_CREATE_KEY_INVALID, std::ptr::null_mut());
    };
    let service = match CoreService::open(path, &key) {
        Ok(service) => service,
        Err(error) => return (create_status_for(&error), std::ptr::null_mut()),
    };
    (
        CORE_CREATE_OK,
        Box::into_raw(Box::new(DropCatCoreHandle {
            service: Arc::new(service),
            runtime: Arc::new(Mutex::new(None)),
            relay: Arc::new(Mutex::new(None)),
            web_host: FfiWebHostState::new(path),
            web: Mutex::new(None),
        })),
    )
}

/// 打开数据库并创建应用级核心实例；打开失败或遇到较新数据库版本时返回 NULL。
/// `key` 必须指向恰好 32 字节的数据库密钥；密钥由平台安全存储提供。
///
/// # Safety
/// `path` 必须指向调用期间有效的 NUL 结尾 UTF-8 字符串；`key` 必须在调用期间
/// 指向 `key_len` 个有效字节。返回非空指针的所有权移交给调用方，调用方必须在
/// 不再有并发调用后调用 `dropcat_core_destroy` 释放。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_create(
    path: *const c_char,
    key: *const u8,
    key_len: usize,
) -> *mut DropCatCoreHandle {
    create_core(path, key, key_len).1
}

/// 与 `dropcat_core_create` 相同，但额外写入可区分的创建状态码。
/// `out_status` 可为 NULL；非 NULL 时总是写入结果码。
///
/// # Safety
/// 同 `dropcat_core_create`；`out_status` 必须为 NULL 或指向可写 `i32`。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_create_ex(
    path: *const c_char,
    key: *const u8,
    key_len: usize,
    out_status: *mut i32,
) -> *mut DropCatCoreHandle {
    let (status, handle) = create_core(path, key, key_len);
    if !out_status.is_null() {
        *out_status = status;
    }
    handle
}

/// 释放由 `dropcat_core_create` 创建的核心句柄；传入 NULL 时安全无操作。
///
/// # Safety
/// `handle` 必须为 NULL 或由 `dropcat_core_create` 返回且尚未释放的有效指针，
/// 且释放期间不得有任何其他线程正在使用该句柄。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_destroy(handle: *mut DropCatCoreHandle) {
    if !handle.is_null() {
        let boxed = Box::from_raw(handle);
        if let Ok(mut web_guard) = boxed.web.lock() {
            if let Some(web) = web_guard.take() {
                web.stop();
            }
        }
        if let Ok(mut relay_guard) = boxed.relay.lock() {
            if let Some(relay) = relay_guard.take() {
                relay.stop();
            }
        }
        if let Ok(mut guard) = boxed.runtime.lock() {
            if let Some(rt) = guard.take() {
                rt.stop();
            }
        }
        drop(boxed);
    }
}

/// 读取当前设备快照及对应事件序号；字符串指针仅在同步回调期间有效。
/// 不会在持有内部锁时调用回调；任一字段转换失败时不会触发部分回调。
/// 返回 0 成功，-1 参数无效，-2 存储或内部错误，-3 字段包含 NUL。
///
/// # Safety
/// `handle`、`callback` 和可选的 `out_sequence` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_snapshot_devices(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            u8,
            i64,
        ),
    >,
    context: *mut c_void,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let Ok(snapshot) = handle.service.device_snapshot() else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = snapshot
        .devices
        .into_iter()
        .map(|device| {
            Ok((
                CString::new(device.id)?,
                CString::new(device.name)?,
                CString::new(device.note.unwrap_or_default())?,
                CString::new(device.last_known_address.unwrap_or_default())?,
                pairing_state_code(device.pairing_state),
                device.pinned_at.unwrap_or(0),
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    if !out_sequence.is_null() {
        *out_sequence = snapshot.sequence.0;
    }
    for (id, name, note, address, state, pinned_at_ms) in rows {
        callback(
            context,
            id.as_ptr(),
            name.as_ptr(),
            note.as_ptr(),
            address.as_ptr(),
            state,
            pinned_at_ms,
        );
    }
    0
}

/// 设置或取消已存在设备的置顶状态并递增事件序号；`pinned` 非 0 表示置顶，0 表示取消置顶。
/// 返回 0 成功，-1 参数无效或设备不存在，-2 数据库失败。
///
/// # Safety
/// `handle` 与 `device_id` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_set_device_pinned(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    pinned: u8,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() {
        return -1;
    }
    let Ok(device_id) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    match handle.service.set_device_pinned(device_id, pinned != 0) {
        Ok(seq) => {
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 更新已存在设备的备注并递增事件序号；`note` 为 NULL 或空串表示清除备注。
/// 返回 0 成功，-1 参数无效或设备不存在，-2 数据库失败。
///
/// # Safety
/// `handle` 与 `device_id` 必须有效；`note` 可为 NULL，非空时须指向 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_update_device_note(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    note: *const c_char,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() {
        return -1;
    }
    let Ok(device_id) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    let note_value = if note.is_null() {
        None
    } else {
        let Ok(text) = CStr::from_ptr(note).to_str() else {
            return -1;
        };
        Some(text.to_owned())
    };
    match handle.service.update_device_note(device_id, note_value) {
        Ok(seq) => {
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 查询自 `last_seen_sequence` 以来是否发生状态变更或事件断档。
/// 返回 0 无变化，1 有增量变更，2 需重拉全量快照（断档或重启），-1 参数无效，-2 内部错误。
///
/// # Safety
/// `handle` 必须有效，`out_current_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_poll_changes(
    handle: *const DropCatCoreHandle,
    last_seen_sequence: u64,
    out_current_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    match handle
        .service
        .poll_changes(EventSequence(last_seen_sequence))
    {
        Ok(PollResult::UpToDate { current }) => {
            if !out_current_sequence.is_null() {
                *out_current_sequence = current.0;
            }
            0
        }
        Ok(PollResult::Changed { current }) => {
            if !out_current_sequence.is_null() {
                *out_current_sequence = current.0;
            }
            1
        }
        Ok(PollResult::ResyncRequired { current }) => {
            if !out_current_sequence.is_null() {
                *out_current_sequence = current.0;
            }
            2
        }
        Err(_) => -2,
    }
}

/// 进入配对模式，使用单调时钟计时；超过最大时长或为 0 时拒绝并返回 -1。
///
/// # Safety
/// `handle` 必须有效；输出指针可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_enter_pairing_mode(
    handle: *const DropCatCoreHandle,
    duration_secs: u64,
    out_remaining_ms: *mut u64,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    match handle
        .service
        .enter_pairing_mode(Duration::from_secs(duration_secs))
    {
        Ok((seq, remaining)) => {
            if let Ok(relay_guard) = handle.relay.lock() {
                if let Some(relay) = relay_guard.as_ref() {
                    // 进入配对模式立即向 Relay 声明并开始接收配对在线列表。
                    relay.notify_refresh();
                }
            }
            if !out_remaining_ms.is_null() {
                *out_remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
            }
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 立即退出配对模式并递增事件序号。
///
/// # Safety
/// `handle` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_exit_pairing_mode(
    handle: *const DropCatCoreHandle,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if let Ok(guard) = handle.runtime.lock() {
        if let Some(rt) = guard.as_ref() {
            rt.abort_active_pairing_due_to_mode_exit();
        }
    }
    match handle.service.exit_pairing_mode() {
        Ok(seq) => {
            if let Some(rt) = current_runtime(handle) {
                rt.refresh_device_relay_pairing();
            }
            if let Ok(relay_guard) = handle.relay.lock() {
                if let Some(relay) = relay_guard.as_ref() {
                    // 退出配对模式立即撤销声明、关闭配对会话并清空配对候选。
                    relay.notify_refresh();
                }
            }
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(_) => -2,
    }
}

fn current_runtime(handle: &DropCatCoreHandle) -> Option<Arc<LanRuntime>> {
    handle.runtime.lock().ok().and_then(|g| g.clone())
}

fn parse_device_id_hex(hex: &str) -> Result<DeviceId, CoreError> {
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

/// 启动局域网双向 TLS 1.3 传输运行时；`local_spki` 与 `sign_fn` 对应当前设备长期密钥，
/// 在调用 `dropcat_core_stop_network` 或 `dropcat_core_destroy` 前 `sign_ctx` 必须保持有效。
/// 返回 0 成功，-1 参数或密钥无效，-2 端口绑定或运行时启动失败。
///
/// # Safety
/// `handle`、`local_spki`、`display_name` 与 `sign_fn` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_start_network(
    handle: *const DropCatCoreHandle,
    local_spki: *const u8,
    local_spki_len: usize,
    sign_fn: Option<DropCatExternalSignFn>,
    sign_ctx: *mut c_void,
    display_name: *const c_char,
    preferred_port: u16,
    out_bound_port: *mut u16,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(sign_fn) = sign_fn else {
        return -1;
    };
    if local_spki.is_null() || local_spki_len == 0 || display_name.is_null() {
        return -1;
    }
    let Ok(name) = CStr::from_ptr(display_name).to_str() else {
        return -1;
    };
    let spki = std::slice::from_raw_parts(local_spki, local_spki_len).to_vec();
    let signer: Arc<dyn ExternalP256Signer> =
        Arc::new(CallbackExternalSigner::new(spki, sign_fn, sign_ctx));

    let Ok(mut guard) = handle.runtime.lock() else {
        return -2;
    };
    if let Ok(mut relay_guard) = handle.relay.lock() {
        if let Some(prev_relay) = relay_guard.take() {
            prev_relay.stop();
        }
    }
    if let Some(prev) = guard.take() {
        prev.stop();
    }
    let rt = match LanRuntime::start(
        Arc::clone(&handle.service),
        signer,
        name.to_owned(),
        preferred_port,
    ) {
        Ok(rt) => rt,
        Err(CoreError::InvalidInput) | Err(CoreError::IdentityVerificationFailed) => return -1,
        Err(_) => return -2,
    };
    let relay = RelayRuntime::start(
        Arc::clone(&handle.service),
        rt.local_device_id().to_string(),
        rt.listen_port(),
        rt.transport_registry(),
    );
    let candidate_source: Arc<dyn RelayCandidateSource> = relay.clone();
    rt.set_relay_candidate_source(Some(candidate_source));
    if let Ok(mut relay_guard) = handle.relay.lock() {
        *relay_guard = Some(relay);
    }
    if !out_bound_port.is_null() {
        *out_bound_port = rt.listen_port();
    }
    *guard = Some(rt);
    0
}

/// 停止局域网传输运行时并同步等待所有后台线程退出（保证外部签名回调不再被调用）。
///
/// # Safety
/// `handle` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_stop_network(handle: *const DropCatCoreHandle) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if let Ok(mut relay_guard) = handle.relay.lock() {
        if let Some(relay) = relay_guard.take() {
            relay.stop();
        }
    }
    let Ok(mut guard) = handle.runtime.lock() else {
        return -2;
    };
    if let Some(rt) = guard.take() {
        rt.set_relay_candidate_source(None);
        rt.stop();
    }
    0
}

/// 查询当前实际绑定的监听端口；未启动运行时返回 `*out_port = 0`。
///
/// # Safety
/// `handle` 与 `out_port` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_network_port(
    handle: *const DropCatCoreHandle,
    out_port: *mut u16,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if out_port.is_null() {
        return -1;
    }
    *out_port = current_runtime(handle)
        .map(|rt| rt.listen_port())
        .unwrap_or(0);
    0
}

/// 更新本机广播展示名称（仅用于显示，不代表可信身份）。
///
/// # Safety
/// `handle` 与 `display_name` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_set_display_name(
    handle: *const DropCatCoreHandle,
    display_name: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if display_name.is_null() {
        return -1;
    }
    let Ok(name) = CStr::from_ptr(display_name).to_str() else {
        return -1;
    };
    if let Some(rt) = current_runtime(handle) {
        rt.set_display_name(name.to_owned());
    }
    0
}

/// 在有效配对模式下，对目标 `ip_port` 发起真实双向 TLS 1.3 + SAS 首次配对。
/// 返回 0 表示已发起后台连接，-1 参数无效或未处于配对模式，-2 网络未启动或当前已有配对在进行。
///
/// # Safety
/// `handle` 与 `ip_port` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_connect_pairing(
    handle: *const DropCatCoreHandle,
    ip_port: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if ip_port.is_null() {
        return -1;
    }
    let Ok(addr_str) = CStr::from_ptr(ip_port).to_str() else {
        return -1;
    };
    let Ok(addr) = addr_str.trim().parse::<std::net::SocketAddr>() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.connect_pairing(addr) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 对多个候选 `ip_port`（逗号分隔）依次发起首次配对：TCP 连接失败时自动尝试下一个地址。
/// 返回 0 表示已发起后台连接，-1 参数无效或无有效候选地址，-2 网络未启动或当前已有配对在进行。
///
/// # Safety
/// `handle` 与 `ip_ports` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_connect_pairing_candidates(
    handle: *const DropCatCoreHandle,
    ip_ports: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if ip_ports.is_null() {
        return -1;
    }
    let Ok(raw) = CStr::from_ptr(ip_ports).to_str() else {
        return -1;
    };
    let addrs = parse_socket_addr_list(raw);
    if addrs.is_empty() {
        return -1;
    }
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.connect_pairing_candidates(addrs) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 解析逗号分隔的 `host:port` 候选列表，忽略空白与无法解析的条目。
fn parse_socket_addr_list(raw: &str) -> Vec<std::net::SocketAddr> {
    raw.split(',')
        .filter_map(|item| item.trim().parse::<std::net::SocketAddr>().ok())
        .collect()
}

/// 对已配对设备发起固定 SPKI 双向 TLS 1.3 重连；`ip_port` 为 NULL 或空串时回退到最近记录地址。
///
/// # Safety
/// `handle` 与 `device_id` 必须有效；`ip_port` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_connect_paired(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    ip_port: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() {
        return -1;
    }
    let Ok(id_str) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    let Ok(peer_id) = parse_device_id_hex(id_str) else {
        return -1;
    };
    let explicit_addr = if ip_port.is_null() {
        None
    } else {
        let Ok(s) = CStr::from_ptr(ip_port).to_str() else {
            return -1;
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            let Ok(parsed) = trimmed.parse::<std::net::SocketAddr>() else {
                return -1;
            };
            Some(parsed)
        }
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    let result = match explicit_addr {
        Some(addr) => rt.connect_paired(peer_id, addr),
        None => rt.connect_paired_auto(peer_id),
    };
    match result {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) | Err(CoreError::IdentityVerificationFailed) => -1,
        Err(_) => -2,
    }
}

/// 同步读取当前活跃配对交互快照；字符串指针仅在同步回调期间有效。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_active_pairing(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(
            *mut c_void,
            u8,
            u64,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            u8,
            u8,
            *const c_char,
        ),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let snap = current_runtime(handle)
        .map(|rt| rt.active_pairing_snapshot())
        .unwrap_or(ActivePairingSnapshot {
            phase: ACTIVE_PAIRING_PHASE_IDLE,
            ..ActivePairingSnapshot::default()
        });
    let Ok(peer_id) = CString::new(snap.peer_id) else {
        return -3;
    };
    let Ok(peer_name) = CString::new(snap.peer_name) else {
        return -3;
    };
    let Ok(peer_address) = CString::new(snap.peer_address) else {
        return -3;
    };
    let Ok(sas_code) = CString::new(snap.sas_code) else {
        return -3;
    };
    let Ok(detail) = CString::new(snap.detail) else {
        return -3;
    };
    callback(
        context,
        snap.phase,
        snap.attempt_id,
        peer_id.as_ptr(),
        peer_name.as_ptr(),
        peer_address.as_ptr(),
        sas_code.as_ptr(),
        u8::from(snap.local_confirmed),
        u8::from(snap.peer_confirmed),
        detail.as_ptr(),
    );
    0
}

/// 用户确认当前活跃配对短码一致。
///
/// # Safety
/// `handle` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_confirm_pairing(
    handle: *const DropCatCoreHandle,
    attempt_id: u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.confirm_active_pairing(attempt_id) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 用户拒绝或取消当前活跃配对。
///
/// # Safety
/// `handle` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_reject_pairing(
    handle: *const DropCatCoreHandle,
    attempt_id: u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.reject_active_pairing(attempt_id) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 清理已结束（完成或失败）的活跃配对提示快照，使界面回到空闲态。
///
/// # Safety
/// `handle` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_clear_pairing(handle: *const DropCatCoreHandle) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if let Some(rt) = current_runtime(handle) {
        rt.clear_finished_pairing_snapshot();
    }
    0
}

/// 同步读取当前已通过双向 TLS 1.3 身份认证的在线设备列表。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_online_devices(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let peers = current_runtime(handle)
        .map(|rt| rt.online_peers())
        .unwrap_or_default();
    let rows: Result<Vec<_>, _> = peers
        .into_iter()
        .map(|p| {
            Ok((
                CString::new(p.device_id)?,
                CString::new(p.display_name)?,
                CString::new(p.address)?,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    for (id, name, addr) in rows {
        callback(context, id.as_ptr(), name.as_ptr(), addr.as_ptr());
    }
    0
}

/// 同步读取在线设备的通道元数据（含传输类型、手动锁定状态与是否存在活跃文件传输）。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_online_devices_ex(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, u8, u8, u8, u8),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let peers = current_runtime(handle)
        .map(|rt| rt.online_peers())
        .unwrap_or_default();
    let rows: Result<Vec<_>, _> = peers
        .into_iter()
        .map(|p| {
            Ok((
                CString::new(p.device_id)?,
                CString::new(p.display_name)?,
                CString::new(p.address)?,
                p.transport_kind.to_code(),
                u8::from(p.manual_override),
                u8::from(p.has_active_file_transfer),
                u8::from(p.markdown_supported),
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    for (id, name, addr, kind, manual, active_transfer, markdown_supported) in rows {
        callback(
            context,
            id.as_ptr(),
            name.as_ptr(),
            addr.as_ptr(),
            kind,
            manual,
            active_transfer,
            markdown_supported,
        );
    }
    0
}

/// 登记本地回环桥接端口对应的真实传输类型（1=AWDL, 2=LAN, 3=Relay）。
/// 返回 0 成功，-1 参数无效，-2 运行时未启动。
///
/// # Safety
/// `handle` 必须有效；`peer_hint` 可为 NULL。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_register_loopback_transport(
    handle: *const DropCatCoreHandle,
    port: u16,
    transport_kind: u8,
    peer_hint: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if port == 0 {
        return -1;
    }
    let Some(kind) = TransportKind::from_code(transport_kind) else {
        return -1;
    };
    let hint = if peer_hint.is_null() {
        None
    } else {
        let Ok(s) = CStr::from_ptr(peer_hint).to_str() else {
            return -1;
        };
        if s.trim().is_empty() {
            None
        } else {
            Some(s.trim().to_owned())
        }
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    if rt.transport_registry().register(port, kind, hint) {
        0
    } else {
        -1
    }
}

/// 注销本地回环桥接端口的传输类型登记。
///
/// # Safety
/// `handle` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_unregister_loopback_transport(
    handle: *const DropCatCoreHandle,
    port: u16,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if port == 0 {
        return -1;
    }
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    rt.transport_registry().unregister(port);
    0
}

/// 同步读取指定设备的当前通道与所有已验证/缓存备选路径；`rtt_ms < 0` 表示暂无延迟样本。
///
/// # Safety
/// `handle`、`device_id` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_peer_paths(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    callback: Option<extern "C" fn(*mut c_void, u8, *const c_char, u8, i32, u8)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() {
        return -1;
    }
    let Some(callback) = callback else {
        return -1;
    };
    let Ok(id_str) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    if id_str.trim().is_empty() {
        return -1;
    }
    let paths = if let Some(rt) = current_runtime(handle) {
        rt.peer_paths(id_str)
    } else {
        handle
            .service
            .list_device_endpoints(id_str)
            .unwrap_or_default()
            .into_iter()
            .map(|ep| crate::lan_runtime::PeerPathSnapshot {
                transport_kind: match ep.transport_kind {
                    EndpointTransport::Awdl => TransportKind::Awdl,
                    EndpointTransport::Lan => TransportKind::Lan,
                    EndpointTransport::Ipv6Direct => TransportKind::Ipv6Direct,
                    EndpointTransport::Relay => TransportKind::Relay,
                },
                address: ep.address,
                verified: false,
                rtt_ms: ep.last_rtt_ms.and_then(|v| u32::try_from(v).ok()),
                is_active: false,
            })
            .collect()
    };
    let rows: Result<Vec<_>, _> = paths
        .into_iter()
        .map(|p| {
            let rtt = p.rtt_ms.and_then(|v| i32::try_from(v).ok()).unwrap_or(-1);
            Ok((
                p.transport_kind.to_code(),
                CString::new(p.address)?,
                u8::from(p.verified),
                rtt,
                u8::from(p.is_active),
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    for (kind, addr, verified, rtt, active) in rows {
        callback(context, kind, addr.as_ptr(), verified, rtt, active);
    }
    0
}

/// 手动切换已配对设备的联通方式（仅当前会话生效）。
/// 成功返回 0；失败返回负错误码：-1 参数无效/未配对，-2 运行时未启动，
/// -3 目标网口不可达，-4 TLS/身份认证未通过，-5 中继未连接或对端未在中继上线。
///
/// # Safety
/// `handle`、`device_id` 与 `ip_port` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_switch_peer_transport(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    transport_kind: u8,
    ip_port: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() || ip_port.is_null() {
        return -1;
    }
    let Some(kind) = TransportKind::from_code(transport_kind) else {
        return -1;
    };
    let Ok(id_str) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    let Ok(peer_id) = parse_device_id_hex(id_str) else {
        return -1;
    };
    let Ok(addr_str) = CStr::from_ptr(ip_port).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.switch_peer_transport(peer_id, kind, addr_str) {
        Ok(()) => 0,
        Err(err) => err.code(),
    }
}

/// 按严格优先级（AWDL > LAN > Relay）向在线设备触发自动优选升级；
/// 返回 1 已立即发起升级，0 被冷却/传输中/手动锁定/优先级跳过或延后，-1 参数无效，-2 运行时未启动。
///
/// # Safety
/// `handle`、`device_id` 与 `ip_port` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_request_auto_upgrade(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    ip_port: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() || ip_port.is_null() {
        return -1;
    }
    let Ok(id_str) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    let Ok(peer_id) = parse_device_id_hex(id_str) else {
        return -1;
    };
    let Ok(addr_str) = CStr::from_ptr(ip_port).to_str() else {
        return -1;
    };
    let Ok(addr) = addr_str.trim().parse::<std::net::SocketAddr>() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.request_auto_upgrade(peer_id, addr) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(CoreError::InvalidInput) | Err(CoreError::IdentityVerificationFailed) => -1,
        Err(_) => -2,
    }
}

/// 解除对指定设备的配对授权：若当前在线则立即断开并拒绝后续重连，同时保留本地记录为未配对状态。
///
/// # Safety
/// `handle`、`device_id` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_unpair_device(
    handle: *const DropCatCoreHandle,
    device_id: *const c_char,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if device_id.is_null() {
        return -1;
    }
    let Ok(id_str) = CStr::from_ptr(device_id).to_str() else {
        return -1;
    };
    let result = if let Some(rt) = current_runtime(handle) {
        rt.disconnect_and_unpair(id_str)
    } else {
        handle.service.unpair_device(id_str)
    };
    match result {
        Ok(seq) => {
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 向已认证在线设备发送经每连接 AEAD 二次加密的文字消息；离线设备拒绝发送（返回 -2）。
/// `out_message_id_buf` 可选，非空时写入以 NUL 结尾的 32 位十六进制消息 ID（缓冲区至少 33 字节）。
///
/// # Safety
/// `handle`、`peer_id`、`text` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_send_message(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    text: *const c_char,
    out_message_id_buf: *mut c_char,
    out_message_id_cap: usize,
) -> i32 {
    dropcat_core_send_message_with_format(handle, peer_id, text, 0, out_message_id_buf, out_message_id_cap)
}

/// Sends text with an explicit format (0 = plain, 1 = Markdown).
///
/// # Safety
/// The handle and C strings must be valid; the optional output buffer must be writable.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_send_message_with_format(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    text: *const c_char,
    format: u8,
    out_message_id_buf: *mut c_char,
    out_message_id_cap: usize,
) -> i32 {
    let format = match format {
        0 => StoredMessageFormat::Plain,
        1 => StoredMessageFormat::Markdown,
        _ => return -1,
    };
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || text.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(text_str) = CStr::from_ptr(text).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.send_message_with_format(peer_str, text_str, format) {
        Ok(msg_id) => {
            if !out_message_id_buf.is_null() && out_message_id_cap > msg_id.len() {
                let bytes = msg_id.as_bytes();
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    out_message_id_buf.cast::<u8>(),
                    bytes.len(),
                );
                *out_message_id_buf.add(bytes.len()) = 0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 对处于 Failed 或 Unknown 状态的出站消息沿用原 `message_id` 发起幂等重试。
///
/// # Safety
/// `handle`、`peer_id`、`message_id` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_retry_message(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    message_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || message_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(msg_id_str) = CStr::from_ptr(message_id).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.retry_text_message(peer_str, msg_id_str) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 撤回发送方自己的文本消息；对端不支持扩展帧或消息未确认时返回 -1。
///
/// # Safety
/// `handle`、`peer_id`、`message_id` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_recall_message(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    message_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || message_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(msg_id_str) = CStr::from_ptr(message_id).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.recall_message(peer_str, msg_id_str) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 撤回/取消图片或文件；已完成普通文件或对端不支持扩展帧时返回 -1。
///
/// # Safety
/// `handle`、`peer_id`、`file_id` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_recall_file(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    file_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || file_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(file_id_str) = CStr::from_ptr(file_id).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.recall_file(peer_str, file_id_str) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

fn message_format_code(message: &StoredMessage) -> u8 {
    if message.sticker.is_some() {
        2
    } else {
        u8::from(message.format == StoredMessageFormat::Markdown)
    }
}

fn markdown_json(service: &CoreService, message: &StoredMessage) -> Option<CString> {
    let nodes = service.message_markdown(message)?;
    CString::new(serde_json::to_vec(nodes.as_ref()).ok()?).ok()
}

/// 同步读取指定设备的历史文字消息列表（离线状态下同样可只读展示）。
/// 字符串指针仅在同步回调期间有效。
///
/// # Safety
/// `handle`、`peer_id`、`callback` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_messages(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, u8, *const c_char, u8, i64, i64, i64, u8, *const c_char),
    >,
    context: *mut c_void,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok((messages, seq)) = handle.service.messages_for_peer(peer_str) else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = messages
        .into_iter()
        .map(|m| {
            let markdown = markdown_json(&handle.service, &m);
            let format_code = message_format_code(&m);
            Ok((
                CString::new(m.sender_id)?,
                CString::new(m.id)?,
                message_direction_code(m.direction),
                CString::new(m.text)?,
                message_status_code(m.status),
                m.created_at,
                m.recalled_at.unwrap_or(0),
                m.read_at.unwrap_or(0),
                format_code,
                markdown,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    if !out_sequence.is_null() {
        *out_sequence = seq.0;
    }
    for (sender_id, id, direction, text, status, created_at, recalled_at, read_at, format, markdown) in rows {
        callback(
            context,
            sender_id.as_ptr(),
            id.as_ptr(),
            direction,
            text.as_ptr(),
            status,
            created_at,
            recalled_at,
            read_at,
            format,
            markdown.as_ref().map_or(std::ptr::null(), |json| json.as_ptr()),
        );
    }
    0
}

/// 读取合并时间线分页；消息与文件回调按页内顺序调用，字符串仅在回调期间有效。
///
/// `mode`: 0=最新一页，1=游标之前，2=游标之后。`before_id` 为游标项 ID（32 位十六进制）。
///
/// # Safety
/// 句柄、peer_id、回调与 out 参数必须有效；游标字符串在调用期间有效。
#[no_mangle]
#[allow(clippy::type_complexity)]
pub unsafe extern "C" fn dropcat_core_timeline_page(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    mode: u8,
    before_created_at: i64,
    before_kind: u8,
    before_id: *const c_char,
    limit: usize,
    message_callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, u8, *const c_char, u8, i64, i64, i64, u8, *const c_char),
    >,
    file_callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            u8,
            u8,
            *const c_char,
            u64,
            u64,
            u8,
            *const c_char,
            *const c_char,
            *const c_char,
            i64,
            i64,
            i64,
        ),
    >,
    context: *mut c_void,
    out_has_more: *mut u8,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(message_callback) = message_callback else {
        return -1;
    };
    let Some(file_callback) = file_callback else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let query = match mode {
        TIMELINE_PAGE_LATEST => TimelineQuery::Latest,
        TIMELINE_PAGE_BEFORE | TIMELINE_PAGE_AFTER | TIMELINE_PAGE_FROM => {
            if before_id.is_null() {
                return -1;
            }
            let Ok(before_id_str) = CStr::from_ptr(before_id).to_str() else {
                return -1;
            };
            let kind = match before_kind {
                TIMELINE_KIND_MESSAGE => StoredTimelineKind::Message,
                TIMELINE_KIND_FILE => StoredTimelineKind::File,
                _ => return -1,
            };
            if before_id_str.is_empty() {
                return -1;
            }
            let cursor = StoredTimelineCursor {
                created_at: before_created_at,
                kind,
                id: before_id_str.to_owned(),
            };
            if mode == TIMELINE_PAGE_BEFORE {
                TimelineQuery::Before(cursor)
            } else if mode == TIMELINE_PAGE_FROM {
                TimelineQuery::From(cursor)
            } else {
                TimelineQuery::After(cursor)
            }
        }
        _ => return -1,
    };
    let Ok(page) = handle.service.timeline_page_for_peer(peer_str, &query, limit) else {
        return -2;
    };
    if !out_has_more.is_null() {
        *out_has_more = u8::from(page.has_more);
    }
    if !out_sequence.is_null() {
        *out_sequence = page.sequence.0;
    }
    for item in page.items {
        match item {
            TimelineItem::Message(message) => {
                let markdown = markdown_json(&handle.service, &message);
                let format_code = message_format_code(&message);
                let Ok(sender_id) = CString::new(message.sender_id) else {
                    return -3;
                };
                let Ok(id) = CString::new(message.id) else {
                    return -3;
                };
                let Ok(text) = CString::new(message.text) else {
                    return -3;
                };
                message_callback(
                    context,
                    sender_id.as_ptr(),
                    id.as_ptr(),
                    message_direction_code(message.direction),
                    text.as_ptr(),
                    message_status_code(message.status),
                    message.created_at,
                    message.recalled_at.unwrap_or(0),
                    message.read_at.unwrap_or(0),
                    format_code,
                    markdown.as_ref().map_or(std::ptr::null(), |json| json.as_ptr()),
                );
            }
            TimelineItem::File(file) => {
                let status = file.status_code();
                let error = file.display_error().unwrap_or_default().to_owned();
                let Ok(file_id) = CString::new(file.file_id) else {
                    return -3;
                };
                let Ok(request_id) = CString::new(file.request_id) else {
                    return -3;
                };
                let Ok(name) = CString::new(file.name) else {
                    return -3;
                };
                let Ok(local_path) = CString::new(file.local_path.unwrap_or_default()) else {
                    return -3;
                };
                let Ok(digest) = CString::new(file.digest.unwrap_or_default()) else {
                    return -3;
                };
                let Ok(error) = CString::new(error) else {
                    return -3;
                };
                file_callback(
                    context,
                    file_id.as_ptr(),
                    request_id.as_ptr(),
                    message_direction_code(file.direction),
                    file_kind_code(file.kind),
                    name.as_ptr(),
                    file.size,
                    file.bytes_transferred,
                    status,
                    local_path.as_ptr(),
                    digest.as_ptr(),
                    error.as_ptr(),
                    file.created_at,
                    file.recalled_at.unwrap_or(0),
                    file.read_at.unwrap_or(0),
                );
            }
        }
    }
    0
}

/// 记录接收方已读到的最新入站时间线项；运行时在线且对端支持扩展帧时立即发送已读回执。
///
/// # Safety
/// `handle`、`peer_id` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_mark_conversation_read(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    if let Some(rt) = current_runtime(handle) {
        return match rt.mark_conversation_read(peer_str) {
            Ok(_) => 0,
            Err(_) => -2,
        };
    }
    let now_ms = crate::lan_runtime::current_unix_millis();
    match handle.service.mark_conversation_read(peer_str, now_ms) {
        Ok(_) => 0,
        Err(_) => -2,
    }
}

/// 清除指定设备的本地消息与文件记录（仅删除 SQLite 记录，不删除磁盘上已保存的文件）。
///
/// # Safety
/// `handle`、`peer_id` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_clear_history(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    match handle.service.clear_peer_history(peer_str) {
        Ok(seq) => {
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 清除未配对设备的会话：删除设备记录与全部聊天/文件历史（不删除磁盘文件），
/// 清除后该设备不再出现在设备列表中。仍处于已配对状态时返回 -1。
///
/// # Safety
/// `handle`、`peer_id` 必须有效；`out_sequence` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_clear_session(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    match handle.service.clear_peer_session(peer_str) {
        Ok(seq) => {
            if !out_sequence.is_null() {
                *out_sequence = seq.0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// FFI 文件发送错误码：经 Relay 发送的文件达到或超过 200 MiB 上限。
pub const SEND_FILES_ERR_RELAY_FILE_TOO_LARGE: i32 = -3;

/// 向已认证在线设备发送多文件接收请求；`paths` 为 NUL 结尾的本地文件 UTF-8 路径数组。
/// 任一路径为目录、符号链接或不存在时整批拒绝并返回 -1；经 Relay 会话发送达到或超过 200 MiB 返回 -3。确认前绝不发送文件内容。
///
/// # Safety
/// `handle`、`peer_id` 与 `paths[0..path_count]` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_send_files(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    paths: *const *const c_char,
    path_count: usize,
    out_request_id_buf: *mut c_char,
    out_request_id_cap: usize,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || paths.is_null() || path_count == 0 {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let path_ptrs = std::slice::from_raw_parts(paths, path_count);
    let mut path_bufs = Vec::with_capacity(path_count);
    for &p in path_ptrs {
        if p.is_null() {
            return -1;
        }
        let Ok(s) = CStr::from_ptr(p).to_str() else {
            return -1;
        };
        if s.is_empty() {
            return -1;
        }
        path_bufs.push(std::path::PathBuf::from(s));
    }
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.send_files(peer_str, path_bufs) {
        Ok(req_id) => {
            if !out_request_id_buf.is_null() && out_request_id_cap > req_id.len() {
                let bytes = req_id.as_bytes();
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    out_request_id_buf.cast::<u8>(),
                    bytes.len(),
                );
                *out_request_id_buf.add(bytes.len()) = 0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(CoreError::RelayFileTooLarge) => SEND_FILES_ERR_RELAY_FILE_TOO_LARGE,
        Err(_) => -2,
    }
}

/// 向已认证在线设备发送图片消息；对端不支持扩展或图片超限时退回普通文件确认流程。
///
/// # Safety
/// `handle`、`peer_id` 与 `paths[0..path_count]` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_send_images(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    paths: *const *const c_char,
    path_count: usize,
    out_request_id_buf: *mut c_char,
    out_request_id_cap: usize,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || paths.is_null() || path_count == 0 {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let path_ptrs = std::slice::from_raw_parts(paths, path_count);
    let mut path_bufs = Vec::with_capacity(path_count);
    for &p in path_ptrs {
        if p.is_null() {
            return -1;
        }
        let Ok(s) = CStr::from_ptr(p).to_str() else {
            return -1;
        };
        if s.is_empty() {
            return -1;
        }
        path_bufs.push(std::path::PathBuf::from(s));
    }
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.send_images(peer_str, path_bufs) {
        Ok(req_id) => {
            if !out_request_id_buf.is_null() && out_request_id_cap > req_id.len() {
                let bytes = req_id.as_bytes();
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    out_request_id_buf.cast::<u8>(),
                    bytes.len(),
                );
                *out_request_id_buf.add(bytes.len()) = 0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(CoreError::RelayFileTooLarge) => SEND_FILES_ERR_RELAY_FILE_TOO_LARGE,
        Err(_) => -2,
    }
}

/// 同步读取当前所有待确认的入站文件请求列表（逐文件通过回调返回，`request_id` 相同者属于同一次批量请求）。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_pending_file_offers(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            u64,
        ),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let offers = current_runtime(handle)
        .map(|rt| rt.pending_file_offers())
        .unwrap_or_default();
    let mut rows = Vec::new();
    for offer in offers {
        let Ok(req_c) = CString::new(offer.request_id) else {
            return -3;
        };
        let Ok(peer_id_c) = CString::new(offer.peer_id) else {
            return -3;
        };
        let Ok(peer_name_c) = CString::new(offer.peer_name) else {
            return -3;
        };
        for f in offer.files {
            let Ok(fid_c) = CString::new(f.file_id) else {
                return -3;
            };
            let Ok(name_c) = CString::new(f.name) else {
                return -3;
            };
            rows.push((
                req_c.clone(),
                peer_id_c.clone(),
                peer_name_c.clone(),
                fid_c,
                name_c,
                f.size,
            ));
        }
    }
    for (req_c, peer_id_c, peer_name_c, fid_c, name_c, size) in rows {
        callback(
            context,
            req_c.as_ptr(),
            peer_id_c.as_ptr(),
            peer_name_c.as_ptr(),
            fid_c.as_ptr(),
            name_c.as_ptr(),
            size,
        );
    }
    0
}

/// 同意接收整批文件请求，并将落盘目录绑定为 `save_dir`。
///
/// # Safety
/// `handle`、`request_id`、`save_dir` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_accept_file_offer(
    handle: *const DropCatCoreHandle,
    request_id: *const c_char,
    save_dir: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if request_id.is_null() || save_dir.is_null() {
        return -1;
    }
    let Ok(req_str) = CStr::from_ptr(request_id).to_str() else {
        return -1;
    };
    let Ok(dir_str) = CStr::from_ptr(save_dir).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.accept_file_offer(req_str, std::path::Path::new(dir_str)) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 拒绝整批文件接收请求。
///
/// # Safety
/// `handle` 与 `request_id` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_reject_file_offer(
    handle: *const DropCatCoreHandle,
    request_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if request_id.is_null() {
        return -1;
    }
    let Ok(req_str) = CStr::from_ptr(request_id).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.reject_file_offer(req_str) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 同步读取指定设备的文件传输记录与实时进度；字符串指针仅在同步回调期间有效。
///
/// # Safety
/// `handle`、`peer_id`、`callback` 必须有效；`out_sequence` 可选。
#[allow(clippy::type_complexity)]
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_files(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            u8,
            *const c_char,
            u64,
            u64,
            u8,
            *const c_char,
            *const c_char,
            *const c_char,
            i64,
            u8,
            i64,
            i64,
        ),
    >,
    context: *mut c_void,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok((files, seq)) = handle.service.files_for_peer(peer_str) else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = files
        .into_iter()
        .map(|f| {
            let status = f.status_code();
            let error = CString::new(f.display_error().unwrap_or_default())?;
            Ok((
                CString::new(f.file_id)?,
                CString::new(f.request_id)?,
                message_direction_code(f.direction),
                CString::new(f.name)?,
                f.size,
                f.bytes_transferred,
                status,
                CString::new(f.local_path.unwrap_or_default())?,
                CString::new(f.digest.unwrap_or_default())?,
                error,
                f.created_at,
                file_kind_code(f.kind),
                f.recalled_at.unwrap_or(0),
                f.read_at.unwrap_or(0),
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    if !out_sequence.is_null() {
        *out_sequence = seq.0;
    }
    for (
        fid,
        rid,
        dir,
        name,
        size,
        bytes_tx,
        status,
        local_path,
        digest,
        error,
        created_at,
        kind,
        recalled_at,
        read_at,
    ) in rows
    {
        callback(
            context,
            fid.as_ptr(),
            rid.as_ptr(),
            dir,
            name.as_ptr(),
            size,
            bytes_tx,
            status,
            local_path.as_ptr(),
            digest.as_ptr(),
            error.as_ptr(),
            created_at,
            kind,
            recalled_at,
            read_at,
        );
    }
    0
}

/// 同步读取每个设备的最近一条消息/文件预览、时间及入站消息数（用于设备列表预览与未读红点）。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_conversation_summaries(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char, i64, u8, u64)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let Ok(summaries) = handle.service.conversation_summaries() else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = summaries
        .into_iter()
        .map(|s| {
            Ok((
                CString::new(s.device_id)?,
                CString::new(s.latest_preview)?,
                s.latest_timestamp_ms,
                u8::from(s.latest_is_incoming),
                s.incoming_count,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    for (dev_id, preview, ts, is_inc, count) in rows {
        callback(
            context,
            dev_id.as_ptr(),
            preview.as_ptr(),
            ts,
            is_inc,
            count,
        );
    }
    0
}

/// # Safety
/// `handle` must be valid, or null to query an unavailable handle.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_device_avatar_revision(handle: *const DropCatCoreHandle) -> u64 {
    handle.as_ref().map_or(0, |handle| handle.service.device_avatar_revision())
}

/// # Safety
/// `handle` and `callback` must be valid. Avatar bytes and IDs are borrowed only during the callback.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_device_avatars(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const u8, usize, u8)>,
    context: *mut c_void,
) -> i32 {
    let (Some(handle), Some(callback)) = (handle.as_ref(), callback) else { return -1 };
    let Ok(avatars) = handle.service.device_avatars() else { return -2 };
    for avatar in avatars {
        let id = match avatar.device_id.map(CString::new).transpose() {
            Ok(id) => id,
            Err(_) => return -2,
        };
        callback(context, id.as_ref().map_or(std::ptr::null(), |id| id.as_ptr()),
            avatar.data.as_ptr(), avatar.data.len(), u8::from(avatar.custom));
    }
    0
}

/// # Safety
/// `handle` must be valid. Non-null `data` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_set_device_avatar(
    handle: *const DropCatCoreHandle, data: *const u8, len: usize, custom: u8,
) -> i32 {
    let Some(handle) = handle.as_ref() else { return -1 };
    let bytes = match (data.is_null(), len, custom) {
        (true, 0, 0) => None,
        (false, 1..=dropcat_storage::MAX_DEVICE_AVATAR_BYTES, 0..=1) => Some(std::slice::from_raw_parts(data, len)),
        _ => return -1,
    };
    match handle.service.set_local_avatar(bytes, custom != 0) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// 读取当前持久化的应用设置（默认保存目录、通知开关、开机启动、关闭窗口后台驻留）。
///
/// # Safety
/// `handle` 与 `callback` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_settings(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, u8, u8, u8, u8, u8, u8),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let Ok((settings, _)) = handle.service.with_storage(|s| s.settings(), false) else {
        return -2;
    };
    let Ok(device_name_c) = CString::new(settings.device_name.unwrap_or_default()) else {
        return -3;
    };
    let Ok(dir_c) = CString::new(settings.download_directory.unwrap_or_default()) else {
        return -3;
    };
    callback(
        context,
        device_name_c.as_ptr(),
        dir_c.as_ptr(),
        u8::from(settings.pairing_notifications),
        u8::from(settings.file_notifications),
        u8::from(settings.message_notifications),
        u8::from(settings.launch_at_login),
        u8::from(settings.background_on_close),
        u8::from(settings.file_transfer_prompt),
    );
    0
}

/// 持久化更新应用设置并递增事件序号。
///
/// # Safety
/// `handle` 必须有效；`device_name` 与 `download_directory` 可为 NULL 或空串（表示使用系统默认）。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_save_settings(
    handle: *const DropCatCoreHandle,
    device_name: *const c_char,
    download_directory: *const c_char,
    pairing_notifications: u8,
    file_notifications: u8,
    message_notifications: u8,
    launch_at_login: u8,
    background_on_close: u8,
    file_transfer_prompt: u8,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let opt_str = |ptr: *const c_char| -> Result<Option<String>, ()> {
        if ptr.is_null() {
            return Ok(None);
        }
        let s = CStr::from_ptr(ptr).to_str().map_err(|_| ())?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_owned()))
        }
    };
    let Ok(device_name) = opt_str(device_name) else {
        return -1;
    };
    let Ok(download_directory) = opt_str(download_directory) else {
        return -1;
    };
    let existing = handle
        .service
        .with_storage(|s| s.settings(), false)
        .map(|(s, _)| s)
        .unwrap_or_default();
    let new_settings = dropcat_storage::Settings {
        device_name: device_name.clone(),
        download_directory,
        pairing_notifications: pairing_notifications != 0,
        file_notifications: file_notifications != 0,
        message_notifications: message_notifications != 0,
        launch_at_login: launch_at_login != 0,
        background_on_close: background_on_close != 0,
        file_transfer_prompt: file_transfer_prompt != 0,
        ..existing
    };
    let Ok((_, seq)) = handle
        .service
        .with_storage(|s| s.save_settings(&new_settings), true)
    else {
        return -2;
    };
    if let Some(name) = device_name {
        if let Some(rt) = current_runtime(handle) {
            rt.set_display_name(name);
        }
    }
    if !out_sequence.is_null() {
        *out_sequence = seq.0;
    }
    0
}

/// 读取 Relay 持久化设置（开关与 URL）。
///
/// # Safety
/// `handle` 与 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_get_relay_settings(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, u8, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let Ok((settings, _)) = handle.service.with_storage(|s| s.settings(), false) else {
        return -2;
    };
    let Ok(url_c) = CString::new(settings.relay_url.unwrap_or_default()) else {
        return -3;
    };
    callback(context, u8::from(settings.relay_enabled), url_c.as_ptr());
    0
}

/// 持久化更新 Relay 开关与 URL，并立即作用于运行中的 Relay 客户端（无需重启）。
///
/// # Safety
/// `handle` 必须有效；`relay_url` 可为 NULL 或空字符串（表示清空 URL）。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_save_relay_settings(
    handle: *const DropCatCoreHandle,
    relay_enabled: u8,
    relay_url: *const c_char,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let parsed_url = if relay_url.is_null() {
        None
    } else {
        let Ok(raw) = CStr::from_ptr(relay_url).to_str() else {
            return -1;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    let enabled = relay_enabled != 0;
    let Ok((_, seq)) = handle.service.with_storage(
        |s| {
            let mut settings = s.settings()?;
            settings.relay_enabled = enabled;
            settings.relay_url = parsed_url.clone();
            s.save_settings(&settings)
        },
        true,
    ) else {
        return -2;
    };
    if let Ok(relay_guard) = handle.relay.lock() {
        if let Some(relay) = relay_guard.as_ref() {
            relay.configure(enabled, parsed_url);
        }
    }
    if !out_sequence.is_null() {
        *out_sequence = seq.0;
    }
    0
}

/// 读取本机设备中继设置，两项输出成功时同时写入。
///
/// # Safety
/// `handle` 必须有效，两个输出指针必须可写。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_get_device_relay_settings(
    handle: *const DropCatCoreHandle,
    out_enabled: *mut u8,
    out_intro_seen: *mut u8,
) -> i32 {
    let Some(handle) = handle.as_ref() else { return -1 };
    if out_enabled.is_null() || out_intro_seen.is_null() {
        return -1;
    }
    let Ok(settings) = handle.service.device_relay_settings() else { return -2 };
    *out_enabled = u8::from(settings.enabled);
    *out_intro_seen = u8::from(settings.intro_seen);
    0
}

/// 独立保存设备中继设置。`enabled` 为 -1 时保留原选择。
///
/// # Safety
/// `handle` 必须有效；非空 `out_sequence` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_update_device_relay_settings(
    handle: *const DropCatCoreHandle,
    enabled: i8,
    mark_intro_seen: u8,
    out_sequence: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else { return -1 };
    let enabled = match enabled {
        -1 => None,
        0 => Some(false),
        1 => Some(true),
        _ => return -1,
    };
    if mark_intro_seen > 1 {
        return -1;
    }
    let result = handle.service.update_device_relay_settings(enabled, mark_intro_seen != 0);
    if let Some(runtime) = current_runtime(handle) {
        runtime.refresh_device_relay_authorization();
    }
    let Ok((_, seq)) = result else {
        return -2;
    };
    if !out_sequence.is_null() {
        *out_sequence = seq.0;
    }
    0
}

/// 查询当前 Relay 信令连接状态与当日流量。
///
/// 回调参数：`(ctx, state_code, enabled, online, used_bytes_today, daily_budget_bytes, matched_peers, last_error)`。
///
/// # Safety
/// `handle` 与 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_relay_status(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, u8, u8, u8, u64, u64, u32, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let status = handle
        .relay
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.status_snapshot()))
        .unwrap_or_else(|| {
            let mut s = crate::relay_runtime::RelayStatus::default();
            if let Ok((settings, _)) = handle.service.with_storage(|st| st.settings(), false) {
                s.enabled = settings.relay_enabled;
                s.url = settings.relay_url;
                s.state = if settings.relay_enabled {
                    crate::relay_runtime::RelayConnectionState::Stopped
                } else {
                    crate::relay_runtime::RelayConnectionState::Disabled
                };
            }
            s
        });
    let Ok(err_c) = CString::new(status.last_error.unwrap_or_default()) else {
        return -3;
    };
    callback(
        context,
        status.state as u8,
        u8::from(status.enabled),
        u8::from(status.online),
        status.used_bytes_today,
        status.daily_budget_bytes,
        u32::try_from(status.matched_peers).unwrap_or(u32::MAX),
        err_c.as_ptr(),
    );
    0
}

/// 枚举当前经 Relay 发现的已配对设备候选地址（标注来源为 Relay，视为未授信连接线索）。
///
/// 回调参数：`(ctx, device_id, did_prefix, kind, addr)`。
///
/// # Safety
/// `handle` 与 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_relay_candidates(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, *const c_char),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let rows = handle
        .relay
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.candidates_with_device_ids()))
        .unwrap_or_default();
    let encoded: Result<Vec<_>, _> = rows
        .into_iter()
        .map(|(device_id, prefix, kind, addr)| {
            Ok((
                CString::new(device_id)?,
                CString::new(prefix)?,
                CString::new(kind)?,
                CString::new(addr)?,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(encoded) = encoded else {
        return -3;
    };
    for (device_id, prefix, kind, addr) in encoded {
        callback(
            context,
            device_id.as_ptr(),
            prefix.as_ptr(),
            kind.as_ptr(),
            addr.as_ptr(),
        );
    }
    0
}

/// 枚举当前经 Relay 发现的配对模式候选（仅 16 位设备 ID 前缀，未授信输入）。
///
/// 回调参数：`(ctx, did_prefix)`。
///
/// # Safety
/// `handle` 与 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_relay_pairing_peers(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let peers = handle
        .relay
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.pairing_peers_snapshot()))
        .unwrap_or_default();
    let encoded: Result<Vec<_>, _> = peers
        .into_iter()
        .map(|(prefix, _)| prefix)
        .map(CString::new)
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(encoded) = encoded else {
        return -3;
    };
    for prefix in encoded {
        callback(context, prefix.as_ptr());
    }
    0
}

/// 与 `dropcat_core_relay_pairing_peers` 相同，但额外下发配对设备的广播展示名称（可为 NULL）。
///
/// # Safety
/// `handle` 与 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_relay_pairing_peers_named(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let peers = handle
        .relay
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.pairing_peers_snapshot()))
        .unwrap_or_default();
    for (prefix, display_name) in peers {
        let Ok(prefix) = CString::new(prefix) else {
            return -3;
        };
        let display_name = display_name.and_then(|name| CString::new(name).ok());
        let name_ptr = display_name
            .as_ref()
            .map_or(std::ptr::null(), |name| name.as_ptr());
        callback(context, prefix.as_ptr(), name_ptr);
    }
    0
}

/// 经 Relay 向配对模式候选（16 位前缀）发起首次配对。
/// 返回 0 已发起，-1 参数无效/未处于配对模式/目标不在配对候选，-2 中继未连接或运行未启动。
///
/// # Safety
/// `handle` 与 `did_prefix` 必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_connect_pairing_via_relay(
    handle: *const DropCatCoreHandle,
    did_prefix: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if did_prefix.is_null() {
        return -1;
    }
    let Ok(prefix) = CStr::from_ptr(did_prefix).to_str() else {
        return -1;
    };
    if dropcat_relay_proto::validate_did_prefix(prefix).is_err() {
        return -1;
    }
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.connect_pairing_via_relay(prefix) {
        Ok(()) => 0,
        Err(CoreError::InvalidInput) | Err(CoreError::IdentityVerificationFailed) => -1,
        Err(_) => -2,
    }
}

/// List untrusted, currently valid pairing candidates over a local device relay.
///
/// # Safety
/// The handle and callback must be valid for this call; string pointers expire
/// when the callback returns.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_device_relay_pairing_candidates(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char, u64, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let (Some(handle), Some(callback)) = (handle.as_ref(), callback) else { return -1 };
    let Some(rt) = current_runtime(handle) else { return -2 };
    for candidate in rt.device_relay_pairing_candidates() {
        let via = CString::new(candidate.via.to_string()).expect("hexadecimal device ID");
        let peer = CString::new(candidate.peer.to_string()).expect("hexadecimal device ID");
        let display_name = candidate.display_name.and_then(|name| CString::new(name).ok());
        callback(context, via.as_ptr(), peer.as_ptr(), candidate.window,
            display_name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()));
    }
    0
}

/// # Safety
/// The handle and both NUL-terminated device IDs must be valid for this call.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_connect_pairing_via_device_relay(
    handle: *const DropCatCoreHandle,
    via: *const c_char,
    peer: *const c_char,
    window: u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else { return -1 };
    if via.is_null() || peer.is_null() || window == 0 { return -1; }
    let parse = |ptr| CStr::from_ptr(ptr).to_str().ok().and_then(|id| parse_device_id_hex(id).ok());
    let (Some(via), Some(peer)) = (parse(via), parse(peer)) else { return -1 };
    let Some(rt) = current_runtime(handle) else { return -2 };
    match rt.connect_pairing_via_device_relay(crate::lan_runtime::DeviceRelayPairingCandidate { via, peer, window, display_name: None }) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// 查询服务端是否支持中继配对（已连接 v2 Relay）；未启动网络或旧服务端写 0。
///
/// # Safety
/// `handle` 必须有效；`out_available` 可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_relay_pairing_support(
    handle: *const DropCatCoreHandle,
    out_available: *mut u8,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let available = handle
        .relay
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.status_snapshot().pairing_available))
        .unwrap_or(false);
    if !out_available.is_null() {
        *out_available = u8::from(available);
    }
    0
}

/// 一次性测试 Relay URL 的连接可达性、TLS 证书与协议版本；不改变现有长连接。
///
/// 回调参数：`(ctx, result_code, detail)`；函数返回 0 表示完成测试（诊断结果由 `result_code` 给出）。
///
/// # Safety
/// `relay_url` 与可选的 `callback` 在本次调用期间必须有效。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_test_relay_connection(
    relay_url: *const c_char,
    callback: Option<extern "C" fn(*mut c_void, u8, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    if relay_url.is_null() {
        return -1;
    }
    let Ok(url_str) = CStr::from_ptr(relay_url).to_str() else {
        return -1;
    };
    let (result, detail) = test_relay_connection_impl(url_str);
    if let Some(cb) = callback {
        let Ok(detail_c) = CString::new(detail) else {
            return -3;
        };
        cb(context, result as u8, detail_c.as_ptr());
    }
    0
}

/// 初始化全局诊断日志文件（按安全边界绝不记录私钥、会话密钥或消息/文件明文）。
/// 返回 0 成功，-1 参数无效，-2 创建或打开日志文件失败。
///
/// # Safety
/// `path` 必须指向有效的 NUL 结尾 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_init_log(path: *const c_char) -> i32 {
    if path.is_null() {
        return -1;
    }
    let Ok(path_str) = CStr::from_ptr(path).to_str() else {
        return -1;
    };
    if path_str.trim().is_empty() {
        return -1;
    }
    match crate::diag_log::init_log_file(path_str) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// 写入一条结构化诊断日志（供平台层 Swift/Tauri 与 Rust 核心共享同一份日志文件）。
/// `level`: 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR。
///
/// # Safety
/// `tag` 与 `message` 必须指向有效的 NUL 结尾 UTF-8 字符串。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_write_log(
    level: u8,
    tag: *const c_char,
    message: *const c_char,
) -> i32 {
    if tag.is_null() || message.is_null() {
        return -1;
    }
    let Ok(tag_str) = CStr::from_ptr(tag).to_str() else {
        return -1;
    };
    let Ok(msg_str) = CStr::from_ptr(message).to_str() else {
        return -1;
    };
    crate::diag_log::log_message(
        crate::diag_log::LogLevel::from_code(level),
        tag_str,
        msg_str,
    );
    0
}

/// v2 conversation summaries including authoritative persisted `unread_count`.
///
/// # Safety
/// `handle` and `callback` must be valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_conversation_summaries_v2(
    handle: *const DropCatCoreHandle,
    callback: Option<
        extern "C" fn(*mut c_void, *const c_char, *const c_char, i64, u8, u64, u64),
    >,
    context: *mut c_void,
) -> i32 {
    let (Some(handle), Some(callback)) = (handle.as_ref(), callback) else {
        return -1;
    };
    let Ok(summaries) = handle.service.conversation_summaries() else {
        return -2;
    };
    let rows: Result<Vec<_>, _> = summaries
        .into_iter()
        .map(|s| {
            Ok((
                CString::new(s.device_id)?,
                CString::new(s.latest_preview)?,
                s.latest_timestamp_ms,
                u8::from(s.latest_is_incoming),
                s.incoming_count,
                s.unread_count,
            ))
        })
        .collect::<Result<_, std::ffi::NulError>>();
    let Ok(rows) = rows else {
        return -3;
    };
    for (dev_id, preview, ts, is_inc, incoming_count, unread_count) in rows {
        callback(
            context,
            dev_id.as_ptr(),
            preview.as_ptr(),
            ts,
            is_inc,
            incoming_count,
            unread_count,
        );
    }
    0
}

/// Monotonically advances the read watermark for `peer_id` through an optional explicit cursor.
/// If `item_id` is NULL/empty, advances to the latest visible incoming timeline entry.
/// `kind`: 1 = message, 2 = file.
///
/// # Safety
/// `handle` and `peer_id` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_mark_conversation_read_cursor(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    created_at_ms: i64,
    kind: u8,
    item_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let cursor = if !item_id.is_null() {
        let Ok(id_str) = CStr::from_ptr(item_id).to_str() else {
            return -1;
        };
        if id_str.is_empty() {
            None
        } else {
            let tk = match kind {
                1 => StoredTimelineKind::Message,
                2 => StoredTimelineKind::File,
                _ => return -1,
            };
            Some(StoredTimelineCursor {
                created_at: created_at_ms,
                kind: tk,
                id: id_str.to_owned(),
            })
        }
    } else {
        None
    };
    if let Some(rt) = current_runtime(handle) {
        return match rt.mark_conversation_read_through(peer_str, cursor.as_ref()) {
            Ok(_) => 0,
            Err(_) => -2,
        };
    }
    let now_ms = crate::lan_runtime::current_unix_millis();
    match handle
        .service
        .mark_conversation_read_through(peer_str, cursor.as_ref(), now_ms)
    {
        Ok(_) => 0,
        Err(_) => -2,
    }
}

fn ensure_web_module(handle: &DropCatCoreHandle) -> Result<Arc<WebServerModule>, String> {
    let mut guard = handle
        .web
        .lock()
        .map_err(|_| "Web 模块状态锁不可用。".to_owned())?;
    if let Some(existing) = guard.as_ref() {
        return Ok(Arc::clone(existing));
    }
    let data_dir = handle
        .web_host
        .data_dir
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| PathBuf::from("."));
    let static_dir = handle
        .web_host
        .static_dir
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| data_dir.join("web-ui"));
    let uploads = UploadStore::new(data_dir.join("web-uploads"));
    let access: Arc<dyn RuntimeAccess> = Arc::new(FfiRuntimeAccess {
        service: Arc::clone(&handle.service),
        runtime: Arc::clone(&handle.runtime),
        relay: Arc::clone(&handle.relay),
    });
    let hooks: Arc<dyn PlatformHostHooks> = Arc::new(FfiHostHooks {
        service: Arc::clone(&handle.service),
        state: Arc::clone(&handle.web_host),
    });
    let controller = RuntimeController::new(access, hooks, uploads.clone());
    let backend = ControllerBackend::new(controller);
    let module = Arc::new(WebServerModule::new(
        backend,
        uploads,
        WebServerConfig::disabled(static_dir, data_dir),
    ));
    *guard = Some(Arc::clone(&module));
    Ok(module)
}

fn invoke_str_callback(
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
    value: &str,
) {
    if let Some(cb) = callback {
        if let Ok(c) = CString::new(value) {
            cb(context, c.as_ptr());
        }
    }
}

/// Configures host paths & identity metadata used by the dynamic Web module on macOS.
///
/// # Safety
/// `handle` must be valid; optional string pointers may be NULL.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_set_host_state(
    handle: *const DropCatCoreHandle,
    static_dir: *const c_char,
    data_dir: *const c_char,
    download_dir: *const c_char,
    log_path: *const c_char,
    identity_json: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let set_path = |ptr: *const c_char, target: &Mutex<PathBuf>| {
        if !ptr.is_null() {
            if let Ok(s) = CStr::from_ptr(ptr).to_str() {
                if !s.is_empty() {
                    if let Ok(mut guard) = target.lock() {
                        *guard = PathBuf::from(s);
                    }
                }
            }
        }
    };
    set_path(static_dir, &handle.web_host.static_dir);
    set_path(data_dir, &handle.web_host.data_dir);
    set_path(download_dir, &handle.web_host.default_download_dir);
    set_path(log_path, &handle.web_host.log_file_path);
    if !identity_json.is_null() {
        if let Ok(raw) = CStr::from_ptr(identity_json).to_str() {
            if let Ok(snap) = serde_json::from_str::<HostIdentitySnapshot>(raw) {
                if let Ok(mut guard) = handle.web_host.identity.lock() {
                    *guard = snap;
                }
            }
        }
    }
    0
}

/// Updates the host's discovered Bonjour/AWDL candidate list for Web pairing UI and notifies
/// lazy subscribers (zero work if Web is disabled or has 0 connected tabs).
///
/// # Safety
/// `handle` and `candidates_json` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_set_discovered_candidates(
    handle: *const DropCatCoreHandle,
    candidates_json: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if candidates_json.is_null() {
        return -1;
    }
    let Ok(raw) = CStr::from_ptr(candidates_json).to_str() else {
        return -1;
    };
    let Ok(list) = serde_json::from_str::<Vec<HostDiscoveredCandidate>>(raw) else {
        return -1;
    };
    if let Ok(mut guard) = handle.web_host.discovered_candidates.lock() {
        *guard = list;
    }
    handle.service.notify_topic(ChangeTopic::DISCOVERY);
    0
}

/// Reads persisted Web mode settings as JSON via callback.
///
/// # Safety
/// `handle` and `callback` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_get_web_settings(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Ok((s, _)) = handle.service.with_storage(|st| st.settings(), false) else {
        return -2;
    };
    let payload = serde_json::json!({
        "web_enabled": s.web_enabled,
        "web_port": s.web_port,
        "web_tls_mode": s.web_tls_mode.as_str(),
        "web_tls_cert_path": s.web_tls_cert_path,
        "web_tls_key_path": s.web_tls_key_path,
    })
    .to_string();
    invoke_str_callback(callback, context, &payload);
    0
}

/// Persists Web mode settings and dynamically starts, reconfigures, or stops the Web server.
/// When `enabled == 0`, the dynamic Web module is stopped and unloaded (`None`).
///
/// # Safety
/// `handle` must be valid; `tls_mode`, `cert_path`, `key_path` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_apply_config(
    handle: *const DropCatCoreHandle,
    enabled: u8,
    port: u16,
    tls_mode: *const c_char,
    cert_path: *const c_char,
    key_path: *const c_char,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let opt_str = |ptr: *const c_char| -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        CStr::from_ptr(ptr)
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let mode_str = opt_str(tls_mode).unwrap_or_else(|| "off".into());
    let Some(parsed_mode) = StoredWebTlsMode::parse(&mode_str) else {
        invoke_str_callback(callback, context, "无效的 Web TLS 模式。");
        return -1;
    };
    let cert_str = opt_str(cert_path);
    let key_str = opt_str(key_path);
    let enabled_bool = enabled != 0;

    let data_dir = handle
        .web_host
        .data_dir
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| PathBuf::from("."));
    let static_dir = handle
        .web_host
        .static_dir
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| data_dir.join("web-ui"));

    let config = WebServerConfig {
        enabled: enabled_bool,
        port,
        tls_mode: storage_tls_to_web(parsed_mode),
        cert_path: cert_str.as_ref().map(PathBuf::from),
        key_path: key_str.as_ref().map(PathBuf::from),
        static_dir,
        data_dir,
    };

    let status = if !enabled_bool {
        if let Ok(mut guard) = handle.web.lock() {
            if let Some(prev) = guard.take() {
                prev.revoke_all_sessions();
                prev.stop();
            }
        }
        dropcat_web::auth::clear_persisted_sessions(&config.data_dir);
        dropcat_web::WebServerStatus {
            enabled: false,
            running: false,
            scheme: if parsed_mode == StoredWebTlsMode::Off {
                "http".into()
            } else {
                "https".into()
            },
            port,
            url: None,
            tls_mode: storage_tls_to_web(parsed_mode),
            cert_fingerprint: None,
            active_connections: 0,
            last_error: None,
        }
    } else {
        let module = match ensure_web_module(handle) {
            Ok(m) => m,
            Err(err) => {
                invoke_str_callback(callback, context, &err);
                return -2;
            }
        };
        match module.apply_config(config) {
            Ok(status) => status,
            Err(err) => {
                invoke_str_callback(callback, context, &err);
                return -2;
            }
        }
    };

    let existing = handle
        .service
        .with_storage(|s| s.settings(), false)
        .map(|(s, _)| s)
        .unwrap_or_default();
    let updated = dropcat_storage::Settings {
        web_enabled: enabled_bool,
        web_port: port,
        web_tls_mode: parsed_mode,
        web_tls_cert_path: cert_str,
        web_tls_key_path: key_str,
        ..existing
    };
    let _ = handle.service.with_storage(|s| s.save_settings(&updated), true);

    if let Ok(json_str) = serde_json::to_string(&status) {
        invoke_str_callback(callback, context, &json_str);
    }
    0
}

/// Queries live WebServerStatus as JSON without loading the Web module if disabled.
///
/// # Safety
/// `handle` and `callback` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_status(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let status = if let Ok(guard) = handle.web.lock() {
        if let Some(module) = guard.as_ref() {
            module.status()
        } else {
            let s = handle
                .service
                .with_storage(|st| st.settings(), false)
                .map(|(s, _)| s)
                .unwrap_or_default();
            dropcat_web::WebServerStatus {
                enabled: s.web_enabled,
                running: false,
                scheme: if s.web_tls_mode == StoredWebTlsMode::Off {
                    "http".into()
                } else {
                    "https".into()
                },
                port: s.web_port,
                url: None,
                tls_mode: storage_tls_to_web(s.web_tls_mode),
                cert_fingerprint: None,
                active_connections: 0,
                last_error: None,
            }
        }
    } else {
        return -2;
    };
    if let Ok(json_str) = serde_json::to_string(&status) {
        invoke_str_callback(callback, context, &json_str);
    }
    0
}

/// Issues a one-time short-lived browser launch URL (`{scheme}://127.0.0.1:{port}/#bootstrap={token}`).
///
/// # Safety
/// `handle` and `callback` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_create_bootstrap_url(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Ok(guard) = handle.web.lock() else {
        return -2;
    };
    let Some(module) = guard.as_ref() else {
        invoke_str_callback(callback, context, "本地 Web 服务尚未启动。");
        return -2;
    };
    match module.create_bootstrap_url() {
        Ok(url) => {
            invoke_str_callback(callback, context, &url);
            0
        }
        Err(err) => {
            invoke_str_callback(callback, context, &err);
            -2
        }
    }
}

/// Revokes all active Web session cookies and disconnects open WebSocket tabs.
///
/// # Safety
/// `handle` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_revoke_sessions(handle: *const DropCatCoreHandle) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if let Ok(guard) = handle.web.lock() {
        if let Some(module) = guard.as_ref() {
            module.revoke_all_sessions();
        }
    }
    if let Ok(data_dir) = handle.web_host.data_dir.lock() {
        dropcat_web::auth::clear_persisted_sessions(&data_dir);
    }
    0
}

/// Generates an independent local self-signed TLS certificate for WSS under `data_dir/web-tls/`.
///
/// # Safety
/// `handle` and `callback` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_web_generate_self_signed_cert(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let data_dir = handle
        .web_host
        .data_dir
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| PathBuf::from("."));
    match generate_self_signed_cert(&data_dir) {
        Ok(info) => {
            if let Ok(json_str) = serde_json::to_string(&info) {
                invoke_str_callback(callback, context, &json_str);
            }
            0
        }
        Err(err) => {
            invoke_str_callback(callback, context, &err);
            -2
        }
    }
}

/// 查询当前配对模式状态（`*out_active = 1` 表示有效，`*out_remaining_ms` 为剩余毫秒）。
///
/// # Safety
/// `handle` 必须有效；输出指针可选。
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_pairing_mode_status(
    handle: *const DropCatCoreHandle,
    out_active: *mut u8,
    out_remaining_ms: *mut u64,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    match handle.service.pairing_mode_status() {
        Ok((active, remaining)) => {
            if !out_active.is_null() {
                *out_active = u8::from(active);
            }
            if !out_remaining_ms.is_null() {
                *out_remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
            }
            0
        }
        Err(_) => -2,
    }
}


// ---------------------------------------------------------------------------
// Sticker library integration
// ---------------------------------------------------------------------------

fn sticker_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn sticker_random_hex16() -> Result<String, CoreError> {
    let mut bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| CoreError::Unavailable)?;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Maximum disk budget for received-but-not-library sticker original cache.
pub const MAX_STICKER_CACHE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StickerMessageInfo {
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub pack_kind: StoredStickerPackKind,
    pub pack_name: String,
    pub title: String,
    pub asset_state: StoredStickerAssetState,
    pub original_path: Option<String>,
    pub thumb_path: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StickerEntryView {
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub title: String,
    pub thumb_path: Option<String>,
    pub original_path: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StickerPackView {
    pub id: String,
    pub name: String,
    pub author: Option<String>,
    pub builtin: bool,
    pub version: Option<u32>,
    pub cover_hash: Option<String>,
    pub entries: Vec<StickerEntryView>,
}

fn valid_sticker_meta(meta: &StoredStickerMessage) -> bool {
    StickerHash::parse_hex(&meta.hash).is_some()
        && StickerMime::from_str(&meta.mime).is_some()
        && meta.byte_size > 0
        && meta.byte_size as u64 <= MAX_STICKER_BYTES
        && !meta.pack_name.trim().is_empty()
        && !meta.title.trim().is_empty()
        && meta.pack_name.len() <= MAX_STICKER_TEXT_BYTES
        && meta.title.len() <= MAX_STICKER_TEXT_BYTES
        && !meta.pack_name.contains('\0')
        && !meta.title.contains('\0')
}

impl CoreService {
    pub fn sticker_root_dir(&self) -> Option<PathBuf> {
        self.sticker_fs.as_ref().map(|fs| fs.root().to_path_buf())
    }

    fn require_sticker_fs(&self) -> Result<&StickerFs, CoreError> {
        self.sticker_fs.as_ref().ok_or(CoreError::Unavailable)
    }

    /// Writes a received sticker thumbnail into the shared thumb cache. Only
    /// PNG thumbnails generated by the bounded encoder are accepted.
    pub fn store_sticker_thumb(&self, hash_hex: &str, thumb: &[u8]) -> Result<(), CoreError> {
        const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        if thumb.is_empty()
            || thumb.len() > MAX_STICKER_THUMB_BYTES
            || !thumb.starts_with(PNG_SIGNATURE)
        {
            return Err(CoreError::InvalidInput);
        }
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        if let Some(fs) = &self.sticker_fs {
            fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
            fs.write_thumb(hash, thumb).map_err(|_| CoreError::Unavailable)?;
        }
        Ok(())
    }

    /// Builds outgoing sticker metadata (with a PNG thumbnail) for a local
    /// built-in or library asset.
    pub fn sticker_send_info(
        &self,
        hash_hex: &str,
    ) -> Result<(StoredStickerMessage, Vec<u8>), CoreError> {
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let fs = self.require_sticker_fs()?;
        let (_path, mime) = self.ensure_sticker_on_disk(hash)?;
        self.sticker_send_info_with_thumb(hash, mime)
    }

    fn sticker_send_info_with_thumb(
        &self,
        hash: StickerHash,
        mime: StickerMime,
    ) -> Result<(StoredStickerMessage, Vec<u8>), CoreError> {
        let fs = self.require_sticker_fs()?;
        let thumb = fs.read_thumb(hash).or_else(|_| {
            let bytes = self.sticker_asset_bytes(hash)?;
            let thumb = generate_sticker_thumbnail(&bytes)
                .map_err(|_| CoreError::InvalidInput)?;
            fs.write_thumb(hash, &thumb)
                .map_err(|_| CoreError::Unavailable)?;
            Ok::<Vec<u8>, CoreError>(thumb)
        })?;
        if let Some(builtin) = crate::sticker::builtin_sticker_asset(hash) {
            return Ok((
                StoredStickerMessage {
                    hash: hash.to_hex(),
                    mime: builtin.mime.as_str().to_owned(),
                    byte_size: builtin.bytes.len() as i64,
                    pack_kind: StoredStickerPackKind::Builtin,
                    pack_name: builtin_pack().name.to_owned(),
                    title: builtin.title.to_owned(),
                    asset_state: StoredStickerAssetState::Available,
                },
                thumb,
            ));
        }
        {
            let store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
            let packs = store.packs().map_err(|_| CoreError::Unavailable)?;
            for pack in packs {
                if let Some(entry) = pack.entries.into_iter().find(|e| e.hash == hash.to_hex()) {
                    return Ok((
                        StoredStickerMessage {
                            hash: hash.to_hex(),
                            mime: entry.mime,
                            byte_size: entry.byte_size,
                            pack_kind: StoredStickerPackKind::Custom,
                            pack_name: pack.pack.name,
                            title: entry.title,
                            asset_state: StoredStickerAssetState::Available,
                        },
                        thumb,
                    ));
                }
            }
        }
        let bytes = fs.read_blob(hash).map_err(|_| CoreError::InvalidInput)?;
        let info = inspect_sticker_bytes(&bytes).map_err(|_| CoreError::InvalidInput)?;
        Ok((
            StoredStickerMessage {
                hash: hash.to_hex(),
                mime: mime.as_str().to_owned(),
                byte_size: info.byte_size as i64,
                pack_kind: StoredStickerPackKind::Custom,
                pack_name: "我的表情".to_owned(),
                title: "表情".to_owned(),
                asset_state: StoredStickerAssetState::Available,
            },
            thumb,
        ))
    }

    /// Rebuilds the inline thumbnail for a stored outgoing sticker message
    /// (used when retrying without re-reading the original file into memory).
    pub fn sticker_thumb_for_message(
        &self,
        meta: &StoredStickerMessage,
    ) -> Result<Vec<u8>, CoreError> {
        let hash = StickerHash::parse_hex(&meta.hash).ok_or(CoreError::InvalidInput)?;
        let mime = StickerMime::from_str(&meta.mime).ok_or(CoreError::InvalidInput)?;
        let _ = self.ensure_sticker_on_disk(hash)?;
        let (_, thumb) = self.sticker_send_info_with_thumb(hash, mime)?;
        Ok(thumb)
    }

    /// Streams a verified temporary sticker file into the content-addressed blob
    /// store and records it in the LRU cache.
    pub fn finalize_received_sticker_blob(
        &self,
        hash_hex: &str,
        expected_size: u64,
        temp_path: &Path,
    ) -> Result<(), CoreError> {
        let fs = self.require_sticker_fs()?;
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let result = (|| -> Result<(), CoreError> {
            let actual = crate::sticker::verify_sticker_file(temp_path, hash)
                .map_err(|_| CoreError::InvalidInput)?;
            if actual != expected_size || actual == 0 || actual > MAX_STICKER_BYTES {
                return Err(CoreError::InvalidInput);
            }
            fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
            let target = fs.blob_path(hash);
            if target.is_file() {
                let _ = std::fs::remove_file(temp_path);
            } else {
                std::fs::rename(temp_path, &target).map_err(|_| CoreError::Unavailable)?;
            }
            let store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
            store
                .touch_cache(&hash_hex.to_owned(), actual as i64, sticker_now_ms())
                .map_err(|_| CoreError::Unavailable)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temp_path);
        }
        result
    }

    fn sticker_paths_for(&self, hash: StickerHash) -> (Option<String>, Option<String>) {
        let Some(fs) = &self.sticker_fs else {
            return (None, None);
        };
        let is_builtin = crate::sticker::builtin_sticker_asset(hash).is_some();
        if is_builtin {
            let _ = ensure_builtin_assets(fs);
        }
        let original = fs.has_blob(hash).then(|| fs.blob_path(hash).to_string_lossy().into_owned());
        let thumb = fs.thumb_path(hash).is_file().then(|| {
            fs.thumb_path(hash).to_string_lossy().into_owned()
        });
        if thumb.is_none() && original.is_some() {
            if let Ok(bytes) = fs.read_blob(hash) {
                if let Ok(generated) = generate_sticker_thumbnail(&bytes) {
                    if fs.write_thumb(hash, &generated).is_ok() {
                        return (
                            original,
                            Some(fs.thumb_path(hash).to_string_lossy().into_owned()),
                        );
                    }
                }
            }
        }
        (original, thumb)
    }

    /// Lists the built-in emoji pack followed by user custom sticker packs.
    pub fn sticker_packs(&self) -> Result<Vec<StickerPackView>, CoreError> {
        if let Some(fs) = &self.sticker_fs {
            let _ = fs.ensure_dirs();
            let _ = ensure_builtin_assets(fs);
        }
        let builtin = builtin_pack();
        let mut views = vec![StickerPackView {
            id: "builtin".to_owned(),
            name: builtin.name.to_owned(),
            author: None,
            builtin: true,
            version: Some(builtin.version),
            cover_hash: builtin.stickers.first().map(|s| s.hash.to_hex()),
            entries: builtin
                .stickers
                .iter()
                .map(|sticker| {
                    let (original_path, thumb_path) = self.sticker_paths_for(sticker.hash);
                    StickerEntryView {
                        hash: sticker.hash.to_hex(),
                        mime: sticker.mime.as_str().to_owned(),
                        byte_size: sticker.bytes.len() as i64,
                        title: sticker.title.to_owned(),
                        thumb_path,
                        original_path,
                    }
                })
                .collect(),
        }];
        let packs = {
            let store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
            store.packs().map_err(|_| CoreError::Unavailable)?
        };
        for pack in packs {
            let entries = pack
                .entries
                .into_iter()
                .map(|entry| {
                    let (original_path, thumb_path) = StickerHash::parse_hex(&entry.hash)
                        .map(|hash| self.sticker_paths_for(hash))
                        .unwrap_or((None, None));
                    StickerEntryView {
                        hash: entry.hash,
                        mime: entry.mime,
                        byte_size: entry.byte_size,
                        title: entry.title,
                        thumb_path,
                        original_path,
                    }
                })
                .collect();
            views.push(StickerPackView {
                id: pack.pack.id,
                name: pack.pack.name,
                author: pack.pack.author,
                builtin: false,
                version: None,
                cover_hash: pack.pack.cover_hash,
                entries,
            });
        }
        Ok(views)
    }

    pub fn import_sticker_pack_zip(&self, zip_path: &Path) -> Result<StickerPackView, CoreError> {
        let fs = self.require_sticker_fs()?.clone();
        let metadata = std::fs::metadata(zip_path).map_err(|_| CoreError::InvalidInput)?;
        if !metadata.is_file() || metadata.len() > MAX_STICKER_PACK_BYTES {
            return Err(CoreError::InvalidInput);
        }
        let bytes = std::fs::read(zip_path).map_err(|_| CoreError::InvalidInput)?;
        let fallback_name = zip_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("表情包");
        fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
        let stage_dir = fs.tmp_dir().join(format!(
            "import-{}",
            sticker_random_hex16()?
        ));
        let staged = stage_zip_pack(&bytes, fallback_name, &stage_dir)
            .map_err(|_| CoreError::InvalidInput)?;
        self.commit_staged_sticker_pack(&fs, staged, &stage_dir)
    }

    pub fn import_sticker_pack_dir(&self, source_dir: &Path) -> Result<StickerPackView, CoreError> {
        let fs = self.require_sticker_fs()?.clone();
        let fallback_name = source_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("表情包");
        fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
        let stage_dir = fs.tmp_dir().join(format!(
            "import-{}",
            sticker_random_hex16()?
        ));
        let staged = stage_dir_pack(source_dir, fallback_name, &stage_dir)
            .map_err(|_| CoreError::InvalidInput)?;
        self.commit_staged_sticker_pack(&fs, staged, &stage_dir)
    }

    fn commit_staged_sticker_pack(
        &self,
        fs: &StickerFs,
        staged: crate::sticker::StagedPack,
        stage_dir: &Path,
    ) -> Result<StickerPackView, CoreError> {
        let now_ms = sticker_now_ms();
        let mut newly_created_hashes = Vec::new();
        let commit_result = (|| -> Result<StickerPackView, CoreError> {
            for sticker in &staged.stickers {
                if !fs.has_blob(sticker.hash) {
                    newly_created_hashes.push(sticker.hash);
                }
                fs.commit_staged_blob(sticker.hash, &sticker.staged_path)
                    .map_err(|_| CoreError::Unavailable)?;
                fs.write_thumb(sticker.hash, &sticker.thumbnail)
                    .map_err(|_| CoreError::Unavailable)?;
            }
            let pack_id = format!(
                "pack-{}",
                sticker_random_hex16()?
            );
            let db_entries: Vec<DbStickerEntry> = staged
                .stickers
                .iter()
                .enumerate()
                .map(|(index, sticker)| DbStickerEntry {
                    pack_id: pack_id.clone(),
                    position: index as i64,
                    hash: sticker.hash.to_hex(),
                    mime: sticker.mime.as_str().to_owned(),
                    byte_size: sticker.byte_size as i64,
                    title: sticker.title.clone(),
                    added_at: now_ms,
                })
                .collect();
            let pack = DbStickerPack {
                id: pack_id,
                name: staged.name.clone(),
                author: staged.author.clone(),
                cover_hash: Some(staged.cover_hash.to_hex()),
                created_at: now_ms,
            };
            {
                let mut store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
                store
                    .insert_pack(&pack, &db_entries)
                    .map_err(|_| CoreError::Unavailable)?;
            }
            let entries = staged
                .stickers
                .iter()
                .map(|sticker| {
                    let (original_path, thumb_path) = self.sticker_paths_for(sticker.hash);
                    StickerEntryView {
                        hash: sticker.hash.to_hex(),
                        mime: sticker.mime.as_str().to_owned(),
                        byte_size: sticker.byte_size as i64,
                        title: sticker.title.clone(),
                        thumb_path,
                        original_path,
                    }
                })
                .collect();
            Ok(StickerPackView {
                id: pack.id,
                name: pack.name,
                author: pack.author,
                builtin: false,
                version: None,
                cover_hash: pack.cover_hash,
                entries,
            })
        })();
        let _ = std::fs::remove_dir_all(stage_dir);
        match commit_result {
            Ok(view) => {
                self.notify_change()?;
                Ok(view)
            }
            Err(err) => {
                // Only remove blobs that did not exist before this failed import.
                for hash in newly_created_hashes {
                    let _ = std::fs::remove_file(fs.blob_path(hash));
                    let _ = std::fs::remove_file(fs.thumb_path(hash));
                }
                Err(err)
            }
        }
    }

    pub fn delete_sticker_pack(&self, pack_id: &str) -> Result<EventSequence, CoreError> {
        if pack_id == "builtin" || pack_id.is_empty() {
            return Err(CoreError::InvalidInput);
        }
        {
            let mut store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
            store
                .delete_pack(pack_id)
                .map_err(|_| CoreError::InvalidInput)?;
        }
        let _ = self.gc_sticker_storage(sticker_now_ms());
        self.notify_change()
    }

    pub fn gc_sticker_storage(&self, _now_ms: i64) -> Result<(), CoreError> {
        let Some(fs) = &self.sticker_fs else {
            return Ok(());
        };
        fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
        let history_refs = {
            let state = self.state.lock().map_err(|_| CoreError::Unavailable)?;
            state
                .storage
                .referenced_sticker_hashes()
                .map_err(|_| CoreError::Unavailable)?
        };
        let builtin_hashes: std::collections::HashSet<String> = builtin_pack()
            .stickers
            .iter()
            .map(|sticker| sticker.hash.to_hex())
            .collect();
        let mut store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
        let library_hashes = store.library_hashes().map_err(|_| CoreError::Unavailable)?;
        let cache_entries = store.cache_entries().map_err(|_| CoreError::Unavailable)?;

        let mut unreferenced: Vec<DbStickerCacheEntry> = Vec::new();
        let mut unreferenced_total = 0u64;
        for entry in cache_entries {
            if library_hashes.contains(&entry.hash) || builtin_hashes.contains(&entry.hash) {
                let _ = store.remove_cache_entry(&entry.hash);
                continue;
            }
            if history_refs.contains(&entry.hash) {
                continue;
            }
            unreferenced_total = unreferenced_total.saturating_add(entry.byte_size.max(0) as u64);
            unreferenced.push(entry);
        }
        for entry in unreferenced {
            let Some(hash) = StickerHash::parse_hex(&entry.hash) else {
                let _ = store.remove_cache_entry(&entry.hash);
                continue;
            };
            let missing = !fs.has_blob(hash);
            if missing || unreferenced_total > MAX_STICKER_CACHE_BYTES {
                if !missing {
                    unreferenced_total = unreferenced_total.saturating_sub(entry.byte_size.max(0) as u64);
                    let _ = std::fs::remove_file(fs.blob_path(hash));
                    let _ = std::fs::remove_file(fs.thumb_path(hash));
                }
                let _ = store.remove_cache_entry(&entry.hash);
            }
        }
        drop(store);

        // Remove orphan blobs/thumbnails left behind by deleted packs or clears.
        let store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
        let library_hashes = store.library_hashes().map_err(|_| CoreError::Unavailable)?;
        let cache_now: std::collections::HashSet<String> = store
            .cache_entries()
            .map_err(|_| CoreError::Unavailable)?
            .into_iter()
            .map(|entry| entry.hash)
            .collect();
        drop(store);
        if let Ok(read_dir) = std::fs::read_dir(fs.blobs_dir()) {
            for entry in read_dir.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(hash) = StickerHash::parse_hex(&name) else {
                    continue;
                };
                if builtin_hashes.contains(&name)
                    || library_hashes.contains(&name)
                    || history_refs.contains(&name)
                    || cache_now.contains(&name)
                {
                    continue;
                }
                let _ = std::fs::remove_file(entry.path());
                let _ = std::fs::remove_file(fs.thumb_path(hash));
            }
        }
        Ok(())
    }

    /// Adds a cached or built-in sticker to an existing custom pack or creates
    /// a new pack. Returns the destination pack id.
    pub fn add_received_sticker_to_pack(
        &self,
        pack_id: Option<&str>,
        pack_name: Option<&str>,
        hash_hex: &str,
        title: Option<&str>,
    ) -> Result<String, CoreError> {
        let fs = self.require_sticker_fs()?.clone();
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let bytes = self.sticker_asset_bytes(hash)?;
        let info = inspect_sticker_bytes(&bytes).map_err(|_| CoreError::InvalidInput)?;
        fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
        if !fs.has_blob(hash) {
            crate::sticker::write_atomic(&fs.blob_path(hash), &bytes)
                .map_err(|_| CoreError::Unavailable)?;
        }
        if !fs.thumb_path(hash).is_file() {
            let thumb = generate_sticker_thumbnail(&bytes).map_err(|_| CoreError::InvalidInput)?;
            fs.write_thumb(hash, &thumb)
                .map_err(|_| CoreError::Unavailable)?;
        }
        let now_ms = sticker_now_ms();
        let title_clean = title
            .map(|t| t.trim().chars().take(64).collect::<String>())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "表情".to_owned());
        let entry = |pack_id: &str| DbStickerEntry {
            pack_id: pack_id.to_owned(),
            position: 0,
            hash: hash.to_hex(),
            mime: info.mime.as_str().to_owned(),
            byte_size: info.byte_size as i64,
            title: title_clean.clone(),
            added_at: now_ms,
        };
        let mut store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
        if pack_id == Some("builtin") {
            return Err(CoreError::InvalidInput);
        }
        let hash_hex = hash.to_hex();
        let existing_pack_for_name = |store: &StickerStore, wanted: &str| -> Option<String> {
            store.packs().ok()?.into_iter().find(|pack| {
                !pack.pack.id.is_empty() && pack.pack.name == wanted && pack.pack.id != "builtin"
            }).map(|pack| pack.pack.id)
        };
        let destination = match pack_id.filter(|id| !id.is_empty()) {
            Some(pid) => {
                let already = store
                    .entries_for_pack(pid)
                    .map(|entries| entries.iter().any(|e| e.hash == hash_hex))
                    .unwrap_or(false);
                if !already {
                    let entry = entry(pid);
                    store.add_entry(&entry).map_err(|_| CoreError::InvalidInput)?;
                }
                pid.to_owned()
            }
            _ => {
                let name = pack_name
                    .map(|n| n.trim().chars().take(64).collect::<String>())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "收到的表情".to_owned());
                if let Some(existing) = existing_pack_for_name(&store, &name) {
                    let already = store
                        .entries_for_pack(&existing)
                        .map(|entries| entries.iter().any(|e| e.hash == hash_hex))
                        .unwrap_or(false);
                    if !already {
                        let entry = entry(&existing);
                        store.add_entry(&entry).map_err(|_| CoreError::InvalidInput)?;
                    }
                    existing
                } else {
                    let new_id = format!("pack-{}", sticker_random_hex16()?);
                    let pack = DbStickerPack {
                        id: new_id.clone(),
                        name,
                        author: None,
                        cover_hash: Some(hash_hex.clone()),
                        created_at: now_ms,
                    };
                    let db_entry = entry(&new_id);
                    store
                        .insert_pack(&pack, &[db_entry])
                        .map_err(|_| CoreError::Unavailable)?;
                    new_id
                }
            }
        };
        let _ = store.remove_cache_entry(&hash.to_hex());
        drop(store);
        self.notify_change()?;
        Ok(destination)
    }

    pub fn sticker_asset_bytes(&self, hash: StickerHash) -> Result<Vec<u8>, CoreError> {
        if let Some(builtin) = crate::sticker::builtin_sticker_asset(hash) {
            return Ok(builtin.bytes.to_vec());
        }
        let fs = self.require_sticker_fs()?;
        fs.read_blob(hash).map_err(|_| CoreError::InvalidInput)
    }

    pub fn sticker_has_asset(&self, hash: StickerHash) -> bool {
        if crate::sticker::builtin_sticker_asset(hash).is_some() {
            return true;
        }
        self.sticker_fs
            .as_ref()
            .is_some_and(|fs| fs.has_blob(hash))
    }

    /// Ensures a local sticker asset exists on disk and returns its path + mime.
    pub fn ensure_sticker_on_disk(&self, hash: StickerHash) -> Result<(PathBuf, StickerMime), CoreError> {
        let fs = self.require_sticker_fs()?.clone();
        fs.ensure_dirs().map_err(|_| CoreError::Unavailable)?;
        let mime = if let Some(builtin) = crate::sticker::builtin_sticker_asset(hash) {
            if !fs.has_blob(hash) {
                crate::sticker::write_atomic(&fs.blob_path(hash), builtin.bytes)
                    .map_err(|_| CoreError::Unavailable)?;
            }
            if !fs.thumb_path(hash).is_file() {
                if let Ok(thumb) = generate_sticker_thumbnail(builtin.bytes) {
                    let _ = fs.write_thumb(hash, &thumb);
                }
            }
            builtin.mime
        } else {
            let bytes = fs.read_blob(hash).map_err(|_| CoreError::InvalidInput)?;
            let info = inspect_sticker_bytes(&bytes).map_err(|_| CoreError::InvalidInput)?;
            if !fs.thumb_path(hash).is_file() {
                if let Ok(thumb) = generate_sticker_thumbnail(&bytes) {
                    let _ = fs.write_thumb(hash, &thumb);
                }
            }
            info.mime
        };
        Ok((fs.blob_path(hash), mime))
    }

    /// Returns the bounded PNG thumbnail bytes for any local builtin, library
    /// or cached sticker asset (generating and caching it if needed).
    pub fn sticker_thumb_bytes(&self, hash_hex: &str) -> Result<Vec<u8>, CoreError> {
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let _ = self.ensure_sticker_on_disk(hash)?;
        let fs = self.require_sticker_fs()?;
        fs.read_thumb(hash).map_err(|_| CoreError::Unavailable)
    }

    /// Returns the original sticker bytes and MIME type without re-encoding (preserving GIF animation).
    pub fn sticker_original_bytes(&self, hash_hex: &str) -> Result<(Vec<u8>, StickerMime), CoreError> {
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let (blob_path, mime) = self.ensure_sticker_on_disk(hash)?;
        let bytes = std::fs::read(&blob_path).map_err(|_| CoreError::Unavailable)?;
        Ok((bytes, mime))
    }

    /// Creates a temporary file path with a supported image extension for
    /// downgrading sticker sends to the legacy image/file offer flow.
    pub fn sticker_export_path(&self, hash_hex: &str) -> Result<(PathBuf, StickerMime), CoreError> {
        let hash = StickerHash::parse_hex(hash_hex).ok_or(CoreError::InvalidInput)?;
        let fs = self.require_sticker_fs()?.clone();
        let (blob_path, mime) = self.ensure_sticker_on_disk(hash)?;
        let export_dir = fs.tmp_dir().join("export");
        std::fs::create_dir_all(&export_dir).map_err(|_| CoreError::Unavailable)?;
        let target = export_dir.join(format!("{}.{}", hash.to_hex(), mime.extension()));
        if !target.is_file() {
            if std::fs::hard_link(&blob_path, &target).is_err() {
                std::fs::copy(&blob_path, &target).map_err(|_| CoreError::Unavailable)?;
            }
        }
        Ok((target, mime))
    }

    pub fn touch_sticker_cache(
        &self,
        hash_hex: &str,
        byte_size: i64,
        now_ms: i64,
    ) -> Result<(), CoreError> {
        if StickerHash::parse_hex(hash_hex).is_none() || byte_size <= 0 {
            return Err(CoreError::InvalidInput);
        }
        let store = self.stickers.lock().map_err(|_| CoreError::Unavailable)?;
        store
            .touch_cache(hash_hex, byte_size, now_ms)
            .map_err(|_| CoreError::Unavailable)
    }

    /// Looks up a message row by sender + message id.
    pub fn message_by_id(
        &self,
        sender_id: &str,
        message_id: &str,
    ) -> Result<Option<StoredMessage>, CoreError> {
        let state = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        state
            .storage
            .message(sender_id, message_id)
            .map_err(|_| CoreError::Unavailable)
    }

    pub(crate) fn prepare_outgoing_sticker_message(
        &self,
        sender_id: &str,
        peer_id: &str,
        message_id: &str,
        sticker: StoredStickerMessage,
        created_at_ms: i64,
    ) -> Result<(StoredMessage, EventSequence), CoreError> {
        if message_id.len() != 32 || !message_id.is_ascii() || !valid_sticker_meta(&sticker) {
            return Err(CoreError::InvalidInput);
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let conv_id = Self::ensure_conversation_locked(&mut guard.storage, peer_id, created_at_ms)?;
        let msg = StoredMessage {
            sender_id: sender_id.to_owned(),
            id: message_id.to_owned(),
            conversation_id: conv_id,
            direction: StoredDirection::Outgoing,
            text: "[表情]".to_owned(),
            format: StoredMessageFormat::Plain,
            status: StoredMessageStatus::Pending,
            created_at: created_at_ms,
            recalled_at: None,
            read_at: None,
            sticker: Some(sticker),
        };
        guard
            .storage
            .insert_message(&msg)
            .map_err(|_| CoreError::Unavailable)?;
        let seq = guard.record_change();
        Ok((msg, seq))
    }

    pub(crate) fn record_incoming_sticker_message(
        &self,
        peer_id: &str,
        message_id: &str,
        mut sticker: StoredStickerMessage,
        created_at_ms: i64,
    ) -> Result<(InsertMessage, EventSequence), CoreError> {
        if message_id.len() != 32 || !message_id.is_ascii() || !valid_sticker_meta(&sticker) {
            return Err(CoreError::InvalidInput);
        }
        if sticker.asset_state == StoredStickerAssetState::Available {
            // Ensure asset availability was verified by the caller; not trusted blindly.
        }
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let conv_id = Self::ensure_conversation_locked(&mut guard.storage, peer_id, created_at_ms)?;
        let msg = StoredMessage {
            sender_id: peer_id.to_owned(),
            id: message_id.to_owned(),
            conversation_id: conv_id,
            direction: StoredDirection::Incoming,
            text: "[表情]".to_owned(),
            format: StoredMessageFormat::Plain,
            status: StoredMessageStatus::Received,
            created_at: created_at_ms,
            recalled_at: None,
            read_at: None,
            sticker: Some(sticker),
        };
        match guard.storage.insert_message(&msg) {
            Ok(outcome) => {
                let seq = if outcome == InsertMessage::Inserted {
                    guard.record_change()
                } else {
                    EventSequence(guard.sequence)
                };
                Ok((outcome, seq))
            }
            Err(StorageError::MessageConflict) => Err(CoreError::InvalidInput),
            Err(_) => Err(CoreError::Unavailable),
        }
    }

    pub fn set_sticker_asset_state(
        &self,
        sender_id: &str,
        message_id: &str,
        state: StoredStickerAssetState,
    ) -> Result<EventSequence, CoreError> {
        let mut guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
        let changed = guard
            .storage
            .set_sticker_asset_state(sender_id, message_id, state)
            .map_err(|_| CoreError::Unavailable)?;
        Ok(if changed {
            guard.record_change()
        } else {
            EventSequence(guard.sequence)
        })
    }

    /// Resolves sticker message metadata and local asset paths for UI rendering.
    pub fn sticker_message_info_for_peer(
        &self,
        peer_id: &str,
        message_id: &str,
    ) -> Result<Option<StickerMessageInfo>, CoreError> {
        let sticker = {
            let guard = self.state.lock().map_err(|_| CoreError::Unavailable)?;
            let Some(conv) = guard
                .storage
                .conversation_for_device(peer_id)
                .map_err(|_| CoreError::Unavailable)?
            else {
                return Ok(None);
            };
            let messages = guard
                .storage
                .messages(&conv.id)
                .map_err(|_| CoreError::Unavailable)?;
            messages
                .into_iter()
                .find(|m| m.id == message_id && m.recalled_at.is_none())
                .and_then(|m| m.sticker)
        };
        let Some(sticker) = sticker else {
            return Ok(None);
        };
        let (original_path, thumb_path) = StickerHash::parse_hex(&sticker.hash)
            .map(|hash| self.sticker_paths_for(hash))
            .unwrap_or((None, None));
        Ok(Some(StickerMessageInfo {
            hash: sticker.hash,
            mime: sticker.mime,
            byte_size: sticker.byte_size,
            pack_kind: sticker.pack_kind,
            pack_name: sticker.pack_name,
            title: sticker.title,
            asset_state: sticker.asset_state,
            original_path,
            thumb_path,
        }))
    }
}


/// Sends a sticker from the local library/built-in pack to an online peer.
/// Returns 0 on success and writes the 32-hex message id when a buffer is given.
///
/// # Safety
/// `handle`, `peer_id`, `hash_hex` must be valid; the optional output buffer writable.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_send_sticker(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    hash_hex: *const c_char,
    out_message_id_buf: *mut c_char,
    out_message_id_cap: usize,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if peer_id.is_null() || hash_hex.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(hash_str) = CStr::from_ptr(hash_hex).to_str() else {
        return -1;
    };
    let Some(rt) = current_runtime(handle) else {
        return -2;
    };
    match rt.send_sticker_message(peer_str, hash_str) {
        Ok(msg_id) => {
            if !out_message_id_buf.is_null() && out_message_id_cap > msg_id.len() {
                let bytes = msg_id.as_bytes();
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    out_message_id_buf.cast::<u8>(),
                    bytes.len(),
                );
                *out_message_id_buf.add(bytes.len()) = 0;
            }
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// Executes a group request and returns JSON through a synchronous callback.
///
/// # Safety
/// The handle, NUL-terminated request, and callback must remain valid for the call.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_group_request_json(
    handle: *const DropCatCoreHandle,
    request: *const c_char,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let (Some(handle), Some(callback)) = (handle.as_ref(), callback) else { return -1 };
    if request.is_null() { return -1; }
    let Ok(request) = serde_json::from_slice(CStr::from_ptr(request).to_bytes()) else { return -1 };
    let runtime = current_runtime(handle);
    match handle.service.group_request(runtime.as_deref(), request) {
        Ok(result) => {
            let Ok(response) = CString::new(result.to_string()) else { return -2 };
            callback(context, response.as_ptr());
            0
        }
        Err(CoreError::InvalidInput) => -1,
        Err(CoreError::IdentityVerificationFailed) => -3,
        Err(_) => -2,
    }
}

/// Lists sticker packs (built-in first, then custom packs) as a JSON array.
/// `callback` is invoked synchronously once with the JSON string valid only
/// for the duration of the call.
///
/// # Safety
/// `handle` and `callback` must be valid; `context` is passed through unchanged.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_sticker_packs_json(
    handle: *const DropCatCoreHandle,
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    let Ok(packs) = handle.service.sticker_packs() else {
        return -2;
    };
    let Ok(json) = serde_json::to_string(&packs) else {
        return -2;
    };
    let Ok(c_json) = CString::new(json) else {
        return -2;
    };
    callback(context, c_json.as_ptr());
    0
}

/// Imports a custom sticker pack from a zip archive (`is_zip = 1`) or folder.
///
/// # Safety
/// `handle` and `path` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_import_sticker_pack(
    handle: *const DropCatCoreHandle,
    path: *const c_char,
    is_zip: u8,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if path.is_null() {
        return -1;
    }
    let Ok(path_str) = CStr::from_ptr(path).to_str() else {
        return -1;
    };
    let result = if is_zip != 0 {
        handle
            .service
            .import_sticker_pack_zip(Path::new(path_str))
    } else {
        handle
            .service
            .import_sticker_pack_dir(Path::new(path_str))
    };
    match result {
        Ok(_) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// Deletes a custom sticker pack (built-in pack cannot be deleted).
///
/// # Safety
/// `handle` and `pack_id` must be valid.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_delete_sticker_pack(
    handle: *const DropCatCoreHandle,
    pack_id: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if pack_id.is_null() {
        return -1;
    }
    let Ok(pack_id_str) = CStr::from_ptr(pack_id).to_str() else {
        return -1;
    };
    match handle.service.delete_sticker_pack(pack_id_str) {
        Ok(_) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// Adds a cached/built-in sticker to an existing custom pack or creates a new
/// pack when `pack_id` is null/empty. Returns 0 on success.
///
/// # Safety
/// `handle` and `hash_hex` must be valid; optional string pointers may be null.
#[no_mangle]
pub unsafe extern "C" fn dropcat_core_add_sticker_to_pack(
    handle: *const DropCatCoreHandle,
    hash_hex: *const c_char,
    pack_id: *const c_char,
    pack_name: *const c_char,
    title: *const c_char,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    if hash_hex.is_null() {
        return -1;
    }
    let Ok(hash_str) = CStr::from_ptr(hash_hex).to_str() else {
        return -1;
    };
    let optional = |ptr: *const c_char| -> Result<Option<String>, ()> {
        if ptr.is_null() {
            return Ok(None);
        }
        CStr::from_ptr(ptr)
            .to_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| ())
    };
    let Ok(pack_id) = optional(pack_id) else {
        return -1;
    };
    let Ok(pack_name) = optional(pack_name) else {
        return -1;
    };
    let Ok(title) = optional(title) else {
        return -1;
    };
    match handle.service.add_received_sticker_to_pack(
        pack_id.as_deref(),
        pack_name.as_deref(),
        hash_str,
        title.as_deref(),
    ) {
        Ok(_) => 0,
        Err(CoreError::InvalidInput) => -1,
        Err(_) => -2,
    }
}

/// Retrieves sticker metadata and local file paths for a message in the
/// conversation with `peer_id`.
///
/// `pack_kind`: 0=built-in, 1=custom. `asset_state`: 0=missing, 1=pending, 2=available.
///
/// # Safety
/// `handle`, `peer_id`, `message_id` and `callback` must be valid.
#[no_mangle]
#[allow(clippy::type_complexity)]
pub unsafe extern "C" fn dropcat_core_sticker_message_info(
    handle: *const DropCatCoreHandle,
    peer_id: *const c_char,
    message_id: *const c_char,
    callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            i64,
            u8,
            *const c_char,
            *const c_char,
            u8,
            *const c_char,
            *const c_char,
        ),
    >,
    context: *mut c_void,
) -> i32 {
    let Some(handle) = handle.as_ref() else {
        return -1;
    };
    let Some(callback) = callback else {
        return -1;
    };
    if peer_id.is_null() || message_id.is_null() {
        return -1;
    }
    let Ok(peer_str) = CStr::from_ptr(peer_id).to_str() else {
        return -1;
    };
    let Ok(msg_id_str) = CStr::from_ptr(message_id).to_str() else {
        return -1;
    };
    let Ok(Some(info)) = handle.service.sticker_message_info_for_peer(peer_str, msg_id_str) else {
        return -2;
    };
    let Ok(hash) = CString::new(info.hash) else {
        return -3;
    };
    let Ok(mime) = CString::new(info.mime) else {
        return -3;
    };
    let Ok(pack_name) = CString::new(info.pack_name) else {
        return -3;
    };
    let Ok(title) = CString::new(info.title) else {
        return -3;
    };
    let thumb = info.thumb_path.and_then(|p| CString::new(p).ok());
    let original = info.original_path.and_then(|p| CString::new(p).ok());
    let pack_kind = match info.pack_kind {
        StoredStickerPackKind::Builtin => 0,
        StoredStickerPackKind::Custom => 1,
    };
    let asset_state = match info.asset_state {
        StoredStickerAssetState::Missing => 0,
        StoredStickerAssetState::Pending => 1,
        StoredStickerAssetState::Available => 2,
    };
    callback(
        context,
        hash.as_ptr(),
        mime.as_ptr(),
        info.byte_size,
        pack_kind,
        pack_name.as_ptr(),
        title.as_ptr(),
        asset_state,
        thumb.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
        original.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_handle(path: *const c_char) -> *mut DropCatCoreHandle {
        let key = crate::test_database_key();
        unsafe { dropcat_core_create(path, key.as_bytes().as_ptr(), key.as_bytes().len()) }
    }

    #[test]
    fn group_pin_request_persists_across_reopen_without_network() {
        use dropcat_storage::groups::{GroupStatus, StoredGroup};
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let open = || CoreService::open(&path, &key).unwrap();
        let service = open();
        service.with_storage(|storage| storage.upsert_group(&StoredGroup {
            id: "group".into(), name: "Project".into(), owner_device_id: "owner".into(),
            epoch: 1, status: GroupStatus::Active, hub_ids_json: "[]".into(), local_slot: Some(0),
            pinned_at: None, pending_control_epoch: None, created_at: 1, updated_at: 1,
        }), false).unwrap();
        let pin = |service: &CoreService, group_id: &str, pinned: bool| service.group_request(None,
            serde_json::from_value(json!({"action":"set_pinned", "group_id":group_id, "pinned":pinned})).unwrap());
        let listed = |service: &CoreService| service.group_request(None, GroupRequest::List).unwrap()["groups"][0]["pinned_at_ms"].clone();
        assert_eq!(listed(&service), json!(null));
        assert_eq!(pin(&service, "missing", true), Err(CoreError::InvalidInput));
        pin(&service, "group", true).unwrap();
        let time = listed(&service).as_i64().unwrap();
        assert!(time > 0);
        drop(service);
        let service = open();
        assert_eq!(listed(&service), json!(time));
        pin(&service, "group", false).unwrap();
        drop(service);
        assert_eq!(listed(&open()), json!(null));
    }

    #[test]
    fn device_relay_authorization_requires_durable_intro_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let history = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let service = CoreService::open(&history, &key).unwrap();
        assert!(!service.can_forward_device_relay());
        service.update_device_relay_settings(Some(true), false).unwrap();
        assert!(!service.can_forward_device_relay());

        let db = rusqlite::Connection::open(dir.path().join("devices.sqlite")).unwrap();
        db.execute_batch("CREATE TRIGGER deny_relay_write BEFORE UPDATE ON device_relay_settings \
                          BEGIN SELECT RAISE(ABORT, 'blocked'); END;").unwrap();
        assert!(service.update_device_relay_settings(None, true).is_err());
        assert!(!service.can_forward_device_relay());
        assert!(!service.device_relay_settings().unwrap().intro_seen);
        db.execute_batch("DROP TRIGGER deny_relay_write").unwrap();

        service.update_device_relay_settings(None, true).unwrap();
        assert!(service.can_forward_device_relay());
        assert!(CoreService::open(&history, &key).unwrap().can_forward_device_relay());
        service.update_device_relay_settings(Some(false), false).unwrap();
        assert!(!service.can_forward_device_relay());
        assert!(!CoreService::open(&history, &key).unwrap().can_forward_device_relay());

        service.update_device_relay_settings(Some(true), false).unwrap();
        assert!(service.can_forward_device_relay());
        db.execute_batch("DROP TABLE device_relay_settings").unwrap();
        assert!(service.device_relay_settings().is_err());
        assert!(!service.can_forward_device_relay());
        assert!(!CoreService::open(&history, &key).unwrap().can_forward_device_relay());
    }

    #[test]
    fn ffi_create_accepts_only_32_byte_keys_and_reports_status() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ffi.sqlite");
        let path = CString::new(db.to_str().unwrap()).unwrap();
        let key = crate::test_database_key();
        let mut status = -1;

        let handle = unsafe {
            dropcat_core_create_ex(
                path.as_ptr(),
                key.as_bytes().as_ptr(),
                key.as_bytes().len(),
                &mut status,
            )
        };
        assert!(!handle.is_null());
        assert_eq!(status, CORE_CREATE_OK);
        unsafe { dropcat_core_destroy(handle) };

        let short = [0u8; 31];
        let handle = unsafe {
            dropcat_core_create_ex(path.as_ptr(), short.as_ptr(), short.len(), &mut status)
        };
        assert!(handle.is_null());
        assert_eq!(status, CORE_CREATE_KEY_INVALID);

        let handle = unsafe {
            dropcat_core_create_ex(
                path.as_ptr(),
                std::ptr::null(),
                0,
                &mut status,
            )
        };
        assert!(handle.is_null());
        assert_eq!(status, CORE_CREATE_KEY_INVALID);

        // A key that does not match the existing encrypted database is rejected
        // without opening a handle.
        let wrong = [0x11u8; dropcat_storage::DATABASE_KEY_LEN];
        let handle = unsafe {
            dropcat_core_create_ex(path.as_ptr(), wrong.as_ptr(), wrong.len(), &mut status)
        };
        assert!(handle.is_null());
        assert_eq!(status, CORE_CREATE_KEY_MISMATCH);

        let handle = unsafe {
            dropcat_core_create_ex(std::ptr::null(), key.as_bytes().as_ptr(), 32, &mut status)
        };
        assert!(handle.is_null());
        assert_eq!(status, CORE_CREATE_INVALID_ARGUMENT);
    }

    #[test]
    fn parses_pairing_candidate_address_lists_and_skips_invalid_entries() {
        let addrs = parse_socket_addr_list(" 192.168.1.9:47890, [fe80::1]:54080 ,bad,127.0.0.1:1,");
        assert_eq!(
            addrs,
            vec![
                "192.168.1.9:47890".parse().unwrap(),
                "[fe80::1]:54080".parse().unwrap(),
                "127.0.0.1:1".parse().unwrap(),
            ]
        );
        assert!(parse_socket_addr_list("").is_empty());
        assert!(parse_socket_addr_list("not-an-address").is_empty());
    }

    #[test]
    fn service_tracks_sequence_and_signals_resync_on_gap_or_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("service.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: Some("192.168.1.9:7777".into()),
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();

        let snap = service.device_snapshot().unwrap();
        assert_eq!(snap.sequence, EventSequence(1));
        assert_eq!(snap.devices.len(), 1);
        assert_eq!(
            service.poll_changes(snap.sequence).unwrap(),
            PollResult::UpToDate {
                current: EventSequence(1)
            }
        );

        let seq2 = service
            .update_device_note("peer-1", Some("办公机".into()))
            .unwrap();
        assert_eq!(seq2, EventSequence(2));
        assert_eq!(
            service.poll_changes(EventSequence(1)).unwrap(),
            PollResult::Changed {
                current: EventSequence(2)
            }
        );

        // 超过缓冲窗口后，旧序号触发 ResyncRequired。
        for i in 0..(EVENT_BUFFER_LIMIT + 5) {
            service
                .update_device_note("peer-1", Some(format!("备注-{i}")))
                .unwrap();
        }
        assert!(matches!(
            service.poll_changes(EventSequence(1)).unwrap(),
            PollResult::ResyncRequired { .. }
        ));

        // 模拟重启：新实例序号归零，调用方持旧序号会收到 ResyncRequired。
        drop(service);
        let restarted = CoreService::open(&db, &crate::test_database_key()).unwrap();
        assert_eq!(
            restarted.poll_changes(EventSequence(10)).unwrap(),
            PollResult::ResyncRequired {
                current: EventSequence(0)
            }
        );
        let restored = restarted.device_snapshot().unwrap();
        assert_eq!(restored.devices.len(), 1);
        assert_eq!(
            restored.devices[0].note.as_deref(),
            Some(format!("备注-{}", EVENT_BUFFER_LIMIT + 4).as_str())
        );
    }

    #[test]
    fn clear_peer_session_removes_device_and_history_only_when_unpaired() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("session.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: Some("192.168.1.9:7777".into()),
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })?;
                    store.create_conversation(&StoredConversation {
                        id: "chat-1".into(),
                        device_id: "peer-1".into(),
                        created_at: 1,
                    })?;
                    store.insert_message(&StoredMessage {
                        sender_id: "peer-1".into(),
                        id: "m1".into(),
                        conversation_id: "chat-1".into(),
                        direction: StoredDirection::Incoming,
                        text: "hello".into(),
                        format: StoredMessageFormat::Plain,
                        status: StoredMessageStatus::Received,
                        created_at: 2,
                        recalled_at: None,
                        read_at: None,
                        sticker: None,
                    })
                },
                true,
            )
            .unwrap();

        let seq = service.clear_peer_session("peer-1").unwrap();
        assert!(seq.0 >= 1);
        assert!(service.device_snapshot().unwrap().devices.is_empty());
        assert!(service.messages_for_peer("peer-1").unwrap().0.is_empty());
        assert!(matches!(
            service.clear_peer_session("peer-1"),
            Err(CoreError::InvalidInput)
        ));

        // 已配对设备必须先解除配对，不能直接清除会话。
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-2".into(),
                        public_key: vec![4, 5, 6],
                        name: "Windows PC".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })?;
                    store.update_pairing_state("peer-2", PairingState::PendingConfirmation)?;
                    store.update_pairing_state("peer-2", PairingState::CommitUncertain)?;
                    store.update_pairing_state("peer-2", PairingState::Available)
                },
                true,
            )
            .unwrap();
        assert!(matches!(
            service.clear_peer_session("peer-2"),
            Err(CoreError::InvalidInput)
        ));
        assert_eq!(service.device_snapshot().unwrap().devices.len(), 1);
    }

    #[test]
    fn ffi_handle_lifecycle_snapshot_and_note_update() {
        extern "C" fn collect(
            context: *mut c_void,
            id: *const c_char,
            name: *const c_char,
            note: *const c_char,
            address: *const c_char,
            state: u8,
            pinned_at_ms: i64,
        ) {
            let rows =
                unsafe { &mut *(context as *mut Vec<(String, String, String, String, u8, i64)>) };
            let copy = |ptr| unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
            rows.push((
                copy(id),
                copy(name),
                copy(note),
                copy(address),
                state,
                pinned_at_ms,
            ));
        }

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ffi.sqlite");
        let store = Storage::open(&db, &crate::test_database_key()).unwrap();
        store
            .save_device(&StoredDevice {
                id: "peer-a".into(),
                public_key: vec![9; 32],
                name: "MacBook".into(),
                note: None,
                last_known_address: Some("10.0.0.5:8080".into()),
                pairing_state: PairingState::None,
                pinned_at: None,
            })
            .unwrap();
        store
            .update_pairing_state("peer-a", PairingState::PendingConfirmation)
            .unwrap();
        store
            .update_pairing_state("peer-a", PairingState::CommitUncertain)
            .unwrap();
        drop(store);

        let db_c = CString::new(db.to_str().unwrap()).unwrap();
        let handle = create_handle(db_c.as_ptr());
        assert!(!handle.is_null());

        let mut seq = 99u64;
        let mut rows: Vec<(String, String, String, String, u8, i64)> = Vec::new();
        let code = unsafe {
            dropcat_core_snapshot_devices(
                handle,
                Some(collect),
                (&mut rows as *mut Vec<_>).cast(),
                &mut seq,
            )
        };
        assert_eq!(code, 0);
        assert_eq!(seq, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "peer-a");
        assert_eq!(rows[0].4, PAIRING_STATE_COMMIT_UNCERTAIN);
        assert_eq!(rows[0].5, 0);

        let peer_c = CString::new("peer-a").unwrap();
        let note_c = CString::new("主力机").unwrap();
        let mut updated_seq = 0u64;
        assert_eq!(
            unsafe {
                dropcat_core_update_device_note(
                    handle,
                    peer_c.as_ptr(),
                    note_c.as_ptr(),
                    &mut updated_seq,
                )
            },
            0
        );
        assert_eq!(updated_seq, 1);

        let mut current = 0u64;
        assert_eq!(
            unsafe { dropcat_core_poll_changes(handle, 0, &mut current) },
            1
        );
        assert_eq!(current, 1);
        assert_eq!(
            unsafe { dropcat_core_poll_changes(handle, 1, &mut current) },
            0
        );

        let mut pin_seq = 0u64;
        assert_eq!(
            unsafe { dropcat_core_set_device_pinned(handle, peer_c.as_ptr(), 1, &mut pin_seq) },
            0
        );
        assert_eq!(pin_seq, 2);
        rows.clear();
        assert_eq!(
            unsafe {
                dropcat_core_snapshot_devices(
                    handle,
                    Some(collect),
                    (&mut rows as *mut Vec<_>).cast(),
                    &mut seq,
                )
            },
            0
        );
        assert!(rows[0].5 > 0);
        assert_eq!(
            unsafe { dropcat_core_set_device_pinned(handle, peer_c.as_ptr(), 0, &mut pin_seq) },
            0
        );
        assert_eq!(pin_seq, 3);
        rows.clear();
        assert_eq!(
            unsafe {
                dropcat_core_snapshot_devices(
                    handle,
                    Some(collect),
                    (&mut rows as *mut Vec<_>).cast(),
                    &mut seq,
                )
            },
            0
        );
        assert_eq!(rows[0].5, 0);
        assert_eq!(
            unsafe { dropcat_core_poll_changes(handle, 99, &mut current) },
            2
        );

        // 验证配对模式 FFI 控制：拒绝非法时长、正常开启并读取剩余时间、立即退出后失效。
        let mut active = 1u8;
        let mut remaining_ms = 99u64;
        assert_eq!(
            unsafe { dropcat_core_pairing_mode_status(handle, &mut active, &mut remaining_ms) },
            0
        );
        assert_eq!(active, 0);
        assert_eq!(remaining_ms, 0);

        assert_eq!(
            unsafe {
                dropcat_core_enter_pairing_mode(handle, 0, &mut remaining_ms, &mut updated_seq)
            },
            -1
        );
        assert_eq!(
            unsafe {
                dropcat_core_enter_pairing_mode(handle, 9999, &mut remaining_ms, &mut updated_seq)
            },
            -1
        );
        assert_eq!(
            unsafe {
                dropcat_core_enter_pairing_mode(handle, 120, &mut remaining_ms, &mut updated_seq)
            },
            0
        );
        assert!(remaining_ms > 100_000 && remaining_ms <= 120_000);
        assert_eq!(updated_seq, 4);

        assert_eq!(
            unsafe { dropcat_core_pairing_mode_status(handle, &mut active, &mut remaining_ms) },
            0
        );
        assert_eq!(active, 1);
        assert!(remaining_ms > 0);

        assert_eq!(
            unsafe { dropcat_core_exit_pairing_mode(handle, &mut updated_seq) },
            0
        );
        assert_eq!(updated_seq, 5);
        assert_eq!(
            unsafe { dropcat_core_pairing_mode_status(handle, &mut active, &mut remaining_ms) },
            0
        );
        assert_eq!(active, 0);
        assert_eq!(remaining_ms, 0);

        unsafe { dropcat_core_destroy(handle) };
        unsafe { dropcat_core_destroy(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_two_handles_start_network_pair_reconnect_and_unpair() {
        use crate::lan_runtime::{
            ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION, ACTIVE_PAIRING_PHASE_COMPLETED,
        };
        use crate::tls_identity::tests::TestExternalP256Signer;

        extern "C" fn sign_with_test_signer(
            ctx: *mut c_void,
            msg: *const u8,
            msg_len: usize,
            out_sig: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            let signer = unsafe { &*(ctx as *const TestExternalP256Signer) };
            let data = unsafe { std::slice::from_raw_parts(msg, msg_len) };
            let Ok(sig) = signer.sign_sha256_der(data) else {
                return -2;
            };
            if sig.len() > out_cap {
                return -2;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, sig.len());
                *out_len = sig.len();
            }
            0
        }

        #[derive(Default)]
        struct FfiPairingSnap {
            phase: u8,
            attempt_id: u64,
            peer_id: String,
            sas_code: String,
        }

        extern "C" fn collect_pairing(
            ctx: *mut c_void,
            phase: u8,
            attempt_id: u64,
            peer_id: *const c_char,
            _: *const c_char,
            _: *const c_char,
            sas_code: *const c_char,
            _: u8,
            _: u8,
            _: *const c_char,
        ) {
            let out = unsafe { &mut *(ctx as *mut FfiPairingSnap) };
            out.phase = phase;
            out.attempt_id = attempt_id;
            out.peer_id = unsafe { CStr::from_ptr(peer_id) }.to_str().unwrap().into();
            out.sas_code = unsafe { CStr::from_ptr(sas_code) }.to_str().unwrap().into();
        }

        extern "C" fn collect_online(
            ctx: *mut c_void,
            id: *const c_char,
            _: *const c_char,
            _: *const c_char,
        ) {
            let list = unsafe { &mut *(ctx as *mut Vec<String>) };
            list.push(unsafe { CStr::from_ptr(id) }.to_str().unwrap().into());
        }

        let read_pairing = |h: *const DropCatCoreHandle| {
            let mut snap = FfiPairingSnap::default();
            assert_eq!(
                unsafe {
                    dropcat_core_active_pairing(
                        h,
                        Some(collect_pairing),
                        (&mut snap as *mut FfiPairingSnap).cast(),
                    )
                },
                0
            );
            snap
        };

        let read_online = |h: *const DropCatCoreHandle| {
            let mut list: Vec<String> = Vec::new();
            assert_eq!(
                unsafe {
                    dropcat_core_online_devices(
                        h,
                        Some(collect_online),
                        (&mut list as *mut Vec<String>).cast(),
                    )
                },
                0
            );
            list
        };

        let dir = tempfile::tempdir().unwrap();
        let db_a = CString::new(dir.path().join("a.sqlite").to_str().unwrap()).unwrap();
        let db_b = CString::new(dir.path().join("b.sqlite").to_str().unwrap()).unwrap();

        let h_a = create_handle(db_a.as_ptr());
        let h_b = create_handle(db_b.as_ptr());
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let name_a = CString::new("Mac A").unwrap();
        let name_b = CString::new("Mac B").unwrap();

        let mut port_a = 0u16;
        let mut port_b = 0u16;
        assert_eq!(
            unsafe {
                dropcat_core_start_network(
                    h_a,
                    signer_a.spki_der().as_ptr(),
                    signer_a.spki_der().len(),
                    Some(sign_with_test_signer),
                    Arc::as_ptr(&signer_a).cast_mut().cast(),
                    name_a.as_ptr(),
                    0,
                    &mut port_a,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                dropcat_core_start_network(
                    h_b,
                    signer_b.spki_der().as_ptr(),
                    signer_b.spki_der().len(),
                    Some(sign_with_test_signer),
                    Arc::as_ptr(&signer_b).cast_mut().cast(),
                    name_b.as_ptr(),
                    0,
                    &mut port_b,
                )
            },
            0
        );
        assert!(port_a > 0 && port_b > 0);

        assert_eq!(
            unsafe {
                dropcat_core_enter_pairing_mode(h_a, 60, std::ptr::null_mut(), std::ptr::null_mut())
            },
            0
        );
        assert_eq!(
            unsafe {
                dropcat_core_enter_pairing_mode(h_b, 60, std::ptr::null_mut(), std::ptr::null_mut())
            },
            0
        );
        let addr_b = CString::new(format!("127.0.0.1:{port_b}")).unwrap();
        assert_eq!(
            unsafe { dropcat_core_connect_pairing(h_a, addr_b.as_ptr()) },
            0
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if read_pairing(h_a).phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && read_pairing(h_b).phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let snap_a = read_pairing(h_a);
        let snap_b = read_pairing(h_b);
        assert_eq!(snap_a.phase, ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION);
        assert_eq!(snap_b.phase, ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION);
        assert_eq!(snap_a.sas_code, snap_b.sas_code);

        assert_eq!(
            unsafe { dropcat_core_confirm_pairing(h_a, snap_a.attempt_id) },
            0
        );
        assert_eq!(
            unsafe { dropcat_core_confirm_pairing(h_b, snap_b.attempt_id) },
            0
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if read_pairing(h_a).phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && read_pairing(h_b).phase == ACTIVE_PAIRING_PHASE_COMPLETED
                && read_online(h_a).len() == 1
                && read_online(h_b).len() == 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(read_online(h_a), vec![snap_a.peer_id.clone()]);
        assert_eq!(read_online(h_b), vec![snap_b.peer_id.clone()]);

        let peer_a_c = CString::new(snap_b.peer_id).unwrap();
        assert_eq!(
            unsafe { dropcat_core_unpair_device(h_b, peer_a_c.as_ptr(), std::ptr::null_mut()) },
            0
        );
        assert!(read_online(h_b).is_empty());

        assert_eq!(unsafe { dropcat_core_stop_network(h_a) }, 0);
        assert_eq!(unsafe { dropcat_core_stop_network(h_b) }, 0);
        unsafe { dropcat_core_destroy(h_a) };
        unsafe { dropcat_core_destroy(h_b) };
    }

    #[test]
    fn conversation_summaries_track_latest_message_and_incoming_count() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("summary.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();

        service
            .record_incoming_message("peer-1", "m1", "第一条入站消息\n换行", 1000)
            .unwrap();
        service
            .prepare_outgoing_message("self", "peer-1", "m2", "第二条出站回复", 2000)
            .unwrap();
        service
            .create_file_record(
                "peer-1",
                "f1",
                "req1",
                StoredDirection::Incoming,
                StoredFileKind::File,
                "photo.png",
                512,
                None,
                StoredTransferStatus::Completed,
                3000,
            )
            .unwrap();

        let summaries = service.conversation_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].device_id, "peer-1");
        assert_eq!(summaries[0].latest_preview, "[文件] photo.png");
        assert_eq!(summaries[0].latest_timestamp_ms, 3000);
        assert!(summaries[0].latest_is_incoming);
        // 1 incoming message + 1 incoming file
        assert_eq!(summaries[0].incoming_count, 2);
    }

    #[test]
    fn timeline_page_returns_mixed_items_with_cursor_and_has_more() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("timeline.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();
        service
            .record_incoming_message("peer-1", "m1", "first", 1000)
            .unwrap();
        service
            .prepare_outgoing_message("self", "peer-1", "m2", "second", 2000)
            .unwrap();
        service
            .create_file_record(
                "peer-1",
                "f1",
                "req1",
                StoredDirection::Incoming,
                StoredFileKind::File,
                "doc.pdf",
                512,
                None,
                StoredTransferStatus::Completed,
                3000,
            )
            .unwrap();
        service
            .create_file_record(
                "peer-1",
                "f2",
                "req2",
                StoredDirection::Outgoing,
                StoredFileKind::Image,
                "photo.png",
                1024,
                Some("/cache/photo.png".into()),
                StoredTransferStatus::Completed,
                4000,
            )
            .unwrap();

        let latest = service
            .timeline_page_for_peer("peer-1", &TimelineQuery::Latest, 2)
            .unwrap();
        assert!(latest.has_more);
        assert_eq!(
            latest.items.iter().map(TimelineItem::id).collect::<Vec<_>>(),
            vec!["f2", "f1"]
        );
        assert!(matches!(
            latest.items.first(),
            Some(TimelineItem::File(file)) if file.kind == StoredFileKind::Image
        ));

        let before = service
            .timeline_page_for_peer(
                "peer-1",
                &TimelineQuery::Before(StoredTimelineCursor {
                    created_at: 3000,
                    kind: StoredTimelineKind::File,
                    id: "f1".into(),
                }),
                10,
            )
            .unwrap();
        assert_eq!(
            before.items.iter().map(TimelineItem::id).collect::<Vec<_>>(),
            vec!["m2", "m1"]
        );

        let empty = service
            .timeline_page_for_peer(
                "missing-peer",
                &TimelineQuery::Latest,
                20,
            )
            .unwrap();
        assert!(empty.items.is_empty());
        assert!(!empty.has_more);
    }

    #[test]
    fn read_receipt_watermark_marks_outgoing_items_monotonically() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("read.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();
        service
            .record_incoming_message("peer-1", "m1", "incoming", 1000)
            .unwrap();
        service
            .prepare_outgoing_message("self", "peer-1", "m2", "outgoing", 1500)
            .unwrap();
        service
            .mark_outgoing_message_status("self", "m2", StoredMessageStatus::Acknowledged)
            .unwrap();
        service
            .create_file_record(
                "peer-1",
                "f1",
                "req1",
                StoredDirection::Incoming,
                StoredFileKind::File,
                "incoming.pdf",
                10,
                None,
                StoredTransferStatus::Completed,
                2000,
            )
            .unwrap();
        service
            .create_file_record(
                "peer-1",
                "f2",
                "req2",
                StoredDirection::Outgoing,
                StoredFileKind::Image,
                "outgoing.png",
                20,
                None,
                StoredTransferStatus::Completed,
                2500,
            )
            .unwrap();

        let state = service.mark_conversation_read("peer-1", 3000).unwrap().unwrap();
        assert_eq!(state.last_read_id, "f1");
        assert_eq!(state.last_read_kind, StoredTimelineKind::File);
        assert_eq!(
            service.read_state_for_peer("peer-1").unwrap(),
            Some(state.clone())
        );

        let cursor = StoredTimelineCursor {
            created_at: state.last_read_created_at,
            kind: state.last_read_kind,
            id: state.last_read_id.clone(),
        };
        service
            .mark_outgoing_read_through("peer-1", &cursor, 4000)
            .unwrap();
        let files = service.files_for_peer("peer-1").unwrap().0;
        let f2 = files.iter().find(|f| f.file_id == "f2").unwrap();
        assert_eq!(f2.read_at, None);
        let messages = service.messages_for_peer("peer-1").unwrap().0;
        let m2 = messages.iter().find(|m| m.id == "m2").unwrap();
        assert_eq!(m2.read_at, Some(4000));

        // Older receipts never overwrite an existing read timestamp.
        let older = StoredTimelineCursor {
            created_at: 0,
            kind: StoredTimelineKind::Message,
            id: "m1".into(),
        };
        service
            .mark_outgoing_read_through("peer-1", &older, 5000)
            .unwrap();
        let messages = service.messages_for_peer("peer-1").unwrap().0;
        let m2 = messages.iter().find(|m| m.id == "m2").unwrap();
        assert_eq!(m2.read_at, Some(4000));

        // Recalled incoming items are skipped when advancing the watermark.
        service
            .with_storage(
                |store| {
                    store.set_file_recalled("f1", 6000)?;
                    Ok(())
                },
                true,
            )
            .unwrap();
        let state = service.mark_conversation_read("peer-1", 7000).unwrap().unwrap();
        assert_eq!(state.last_read_id, "m1");
        assert!(service.mark_conversation_read("missing", 1).unwrap().is_none());
    }

    #[test]
    fn recall_rules_cover_text_image_and_completed_files() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("recall.sqlite");
        let service = CoreService::open(&db, &crate::test_database_key()).unwrap();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-1".into(),
                        public_key: vec![1, 2, 3],
                        name: "Mac Studio".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();
        service
            .record_incoming_message("peer-1", "m1", "from peer", 1000)
            .unwrap();
        service
            .prepare_outgoing_message("self", "peer-1", "m2", "from me", 2000)
            .unwrap();
        assert!(service.recall_message("peer-1", "m2", 3000).is_err());
        service
            .mark_outgoing_message_status("self", "m2", StoredMessageStatus::Acknowledged)
            .unwrap();
        service.recall_message("peer-1", "m2", 3000).unwrap();
        let messages = service.messages_for_peer("peer-1").unwrap().0;
        let m2 = messages.iter().find(|m| m.id == "m2").unwrap();
        assert!(m2.recalled_at.is_some());
        assert_eq!(m2.text, "from me");
        assert!(service.recall_message("peer-1", "m1", 3000).is_err());

        let outcome = service
            .apply_incoming_message_recall("peer-1", "m1", 4000)
            .unwrap();
        assert_eq!(outcome, RECALL_OUTCOME_APPLIED);
        let messages = service.messages_for_peer("peer-1").unwrap().0;
        let m1 = messages.iter().find(|m| m.id == "m1").unwrap();
        assert!(m1.recalled_at.is_some());
        assert_eq!(m1.text, "");
        assert_eq!(
            service
                .apply_incoming_message_recall("peer-1", "m1", 5000)
                .unwrap(),
            RECALL_OUTCOME_APPLIED
        );
        assert_eq!(
            service
                .apply_incoming_message_recall("peer-1", "missing", 5000)
                .unwrap(),
            RECALL_OUTCOME_NOT_FOUND
        );

        service
            .create_file_record(
                "peer-1",
                "f-file",
                "req-file",
                StoredDirection::Outgoing,
                StoredFileKind::File,
                "doc.pdf",
                10,
                None,
                StoredTransferStatus::Completed,
                6000,
            )
            .unwrap();
        assert!(service.recall_file("peer-1", "f-file", 7000).is_err());

        service
            .create_file_record(
                "peer-1",
                "f-image",
                "req-image",
                StoredDirection::Outgoing,
                StoredFileKind::Image,
                "photo.png",
                10,
                None,
                StoredTransferStatus::Completed,
                7000,
            )
            .unwrap();
        service.recall_file("peer-1", "f-image", 8000).unwrap();

        service
            .create_file_record(
                "peer-1",
                "f-incoming-image",
                "req-in",
                StoredDirection::Incoming,
                StoredFileKind::Image,
                "in.png",
                10,
                None,
                StoredTransferStatus::Completed,
                8000,
            )
            .unwrap();
        assert_eq!(
            service
                .apply_incoming_file_recall("peer-1", "f-incoming-image", 9000)
                .unwrap(),
            RECALL_OUTCOME_APPLIED
        );
        service.revert_file_recall("peer-1", "f-incoming-image").unwrap();
        let files = service.files_for_peer("peer-1").unwrap().0;
        assert!(files
            .iter()
            .find(|f| f.file_id == "f-incoming-image")
            .unwrap()
            .recalled_at
            .is_none());

        service
            .create_file_record(
                "peer-1",
                "f-incoming-file",
                "req-in-file",
                StoredDirection::Incoming,
                StoredFileKind::File,
                "in.pdf",
                10,
                None,
                StoredTransferStatus::Completed,
                9000,
            )
            .unwrap();
        assert_eq!(
            service
                .apply_incoming_file_recall("peer-1", "f-incoming-file", 10000)
                .unwrap(),
            RECALL_OUTCOME_ALREADY_COMPLETED
        );
    }

    #[test]
    fn ffi_multipath_register_snapshot_and_manual_switch() {
        use crate::lan_runtime::{
            ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION, ACTIVE_PAIRING_PHASE_COMPLETED,
        };
        use crate::tls_identity::tests::TestExternalP256Signer;

        extern "C" fn sign_cb(
            ctx: *mut c_void,
            msg: *const u8,
            msg_len: usize,
            out_sig: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            let signer = unsafe { &*(ctx as *const TestExternalP256Signer) };
            let data = unsafe { std::slice::from_raw_parts(msg, msg_len) };
            let Ok(sig) = signer.sign_sha256_der(data) else {
                return -2;
            };
            if sig.len() > out_cap {
                return -2;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, sig.len());
                *out_len = sig.len();
            }
            0
        }

        extern "C" fn collect_online_ex(
            ctx: *mut c_void,
            id: *const c_char,
            _name: *const c_char,
            addr: *const c_char,
            kind: u8,
            manual: u8,
            active_ft: u8,
            markdown_supported: u8,
        ) {
            let out = unsafe { &mut *(ctx as *mut Vec<(String, String, u8, u8, u8, u8)>) };
            let id = unsafe { CStr::from_ptr(id) }.to_string_lossy().into_owned();
            let addr = unsafe { CStr::from_ptr(addr) }
                .to_string_lossy()
                .into_owned();
            out.push((id, addr, kind, manual, active_ft, markdown_supported));
        }

        extern "C" fn collect_paths(
            ctx: *mut c_void,
            kind: u8,
            addr: *const c_char,
            verified: u8,
            rtt_ms: i32,
            is_active: u8,
        ) {
            let out = unsafe { &mut *(ctx as *mut Vec<(u8, String, u8, i32, u8)>) };
            let addr = unsafe { CStr::from_ptr(addr) }
                .to_string_lossy()
                .into_owned();
            out.push((kind, addr, verified, rtt_ms, is_active));
        }

        extern "C" fn collect_pairing(
            ctx: *mut c_void,
            phase: u8,
            attempt_id: u64,
            peer_id: *const c_char,
            _peer_name: *const c_char,
            _peer_addr: *const c_char,
            _sas: *const c_char,
            _local_ok: u8,
            _peer_ok: u8,
            _detail: *const c_char,
        ) {
            let out = unsafe { &mut *(ctx as *mut (u8, u64, String)) };
            *out = (
                phase,
                attempt_id,
                unsafe { CStr::from_ptr(peer_id) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let path_a = CString::new(dir.path().join("a.sqlite").to_string_lossy().as_ref()).unwrap();
        let path_b = CString::new(dir.path().join("b.sqlite").to_string_lossy().as_ref()).unwrap();
        let ha = create_handle(path_a.as_ptr());
        let hb = create_handle(path_b.as_ptr());
        assert!(!ha.is_null() && !hb.is_null());

        // 运行时未启动前，登记回环与手动切换必须返回错误。
        unsafe {
            assert_eq!(
                dropcat_core_register_loopback_transport(ha, 0, 1, std::ptr::null()),
                -1
            );
            assert_eq!(
                dropcat_core_register_loopback_transport(ha, 55000, 99, std::ptr::null()),
                -1
            );
            assert_eq!(
                dropcat_core_register_loopback_transport(ha, 55000, 1, std::ptr::null()),
                -2
            );
        }

        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let name_a = CString::new("FFI A").unwrap();
        let name_b = CString::new("FFI B").unwrap();
        let mut port_a = 0u16;
        let mut port_b = 0u16;
        unsafe {
            assert_eq!(
                dropcat_core_start_network(
                    ha,
                    signer_a.spki_der().as_ptr(),
                    signer_a.spki_der().len(),
                    Some(sign_cb),
                    Arc::as_ptr(&signer_a) as *mut c_void,
                    name_a.as_ptr(),
                    0,
                    &mut port_a,
                ),
                0
            );
            assert_eq!(
                dropcat_core_start_network(
                    hb,
                    signer_b.spki_der().as_ptr(),
                    signer_b.spki_der().len(),
                    Some(sign_cb),
                    Arc::as_ptr(&signer_b) as *mut c_void,
                    name_b.as_ptr(),
                    0,
                    &mut port_b,
                ),
                0
            );
            // 登记与注销回环端口成功。
            assert_eq!(
                dropcat_core_register_loopback_transport(ha, port_b, 1, std::ptr::null()),
                0
            );
            assert_eq!(dropcat_core_unregister_loopback_transport(ha, port_b), 0);
        }

        // 配对并等待完成。
        let addr_b_c = CString::new(format!("127.0.0.1:{port_b}")).unwrap();
        unsafe {
            assert_eq!(
                dropcat_core_enter_pairing_mode(ha, 60, std::ptr::null_mut(), std::ptr::null_mut()),
                0
            );
            assert_eq!(
                dropcat_core_enter_pairing_mode(hb, 60, std::ptr::null_mut(), std::ptr::null_mut()),
                0
            );
            assert_eq!(dropcat_core_connect_pairing(ha, addr_b_c.as_ptr()), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut pa = (0u8, 0u64, String::new());
        let mut pb = (0u8, 0u64, String::new());
        while Instant::now() < deadline {
            unsafe {
                dropcat_core_active_pairing(
                    ha,
                    Some(collect_pairing),
                    (&mut pa as *mut (u8, u64, String)).cast(),
                );
                dropcat_core_active_pairing(
                    hb,
                    Some(collect_pairing),
                    (&mut pb as *mut (u8, u64, String)).cast(),
                );
            }
            if pa.0 == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                && pb.0 == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pa.0, ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION);
        let peer_b_id = pa.2.clone();
        let peer_b_c = CString::new(peer_b_id.as_str()).unwrap();
        unsafe {
            assert_eq!(dropcat_core_confirm_pairing(ha, pa.1), 0);
            assert_eq!(dropcat_core_confirm_pairing(hb, pb.1), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            unsafe {
                dropcat_core_active_pairing(
                    ha,
                    Some(collect_pairing),
                    (&mut pa as *mut (u8, u64, String)).cast(),
                );
                dropcat_core_active_pairing(
                    hb,
                    Some(collect_pairing),
                    (&mut pb as *mut (u8, u64, String)).cast(),
                );
            }
            if pa.0 == ACTIVE_PAIRING_PHASE_COMPLETED && pb.0 == ACTIVE_PAIRING_PHASE_COMPLETED {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pa.0, ACTIVE_PAIRING_PHASE_COMPLETED);

        // 通过 FFI 手动切换到 AWDL（登记 port_b 为 AWDL 并 ManualSwitch）。
        unsafe {
            assert_eq!(
                dropcat_core_switch_peer_transport(ha, peer_b_c.as_ptr(), 99, addr_b_c.as_ptr()),
                -1
            );
            assert_eq!(
                dropcat_core_switch_peer_transport(
                    ha,
                    peer_b_c.as_ptr(),
                    TransportKind::Awdl.to_code(),
                    addr_b_c.as_ptr(),
                ),
                0
            );
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut online_rows: Vec<(String, String, u8, u8, u8, u8)> = Vec::new();
        while Instant::now() < deadline {
            online_rows.clear();
            unsafe {
                assert_eq!(
                    dropcat_core_online_devices_ex(
                        ha,
                        Some(collect_online_ex),
                        (&mut online_rows as *mut Vec<(String, String, u8, u8, u8, u8)>).cast(),
                    ),
                    0
                );
            }
            if online_rows
                .iter()
                .any(|r| r.0 == peer_b_id && r.2 == TransportKind::Awdl.to_code() && r.3 == 1)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(online_rows
            .iter()
            .any(|r| r.0 == peer_b_id && r.2 == TransportKind::Awdl.to_code() && r.3 == 1 && r.5 == 1));

        // 导出路径快照：应包含活跃的 AWDL 路径。
        let mut paths: Vec<(u8, String, u8, i32, u8)> = Vec::new();
        unsafe {
            assert_eq!(
                dropcat_core_peer_paths(
                    ha,
                    peer_b_c.as_ptr(),
                    Some(collect_paths),
                    (&mut paths as *mut Vec<(u8, String, u8, i32, u8)>).cast(),
                ),
                0
            );
            // 手动锁定后调用 auto_upgrade 必须返回 0（跳过）。
            assert_eq!(
                dropcat_core_request_auto_upgrade(ha, peer_b_c.as_ptr(), addr_b_c.as_ptr()),
                0
            );
        }
        assert!(paths
            .iter()
            .any(|p| p.0 == TransportKind::Awdl.to_code() && p.2 == 1 && p.4 == 1));

        unsafe {
            dropcat_core_destroy(ha);
            dropcat_core_destroy(hb);
        }
    }

    #[test]
    fn ffi_relay_settings_status_candidates_and_test_connection() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("relay-ffi.db");
        let db_c = CString::new(db_path.to_str().unwrap()).unwrap();
        let handle = create_handle(db_c.as_ptr());
        assert!(!handle.is_null());

        // 1. 默认设置：relay_enabled=0, relay_url=""
        extern "C" fn collect_relay_cfg(ctx: *mut c_void, enabled: u8, url: *const c_char) {
            let out = unsafe { &mut *(ctx as *mut (u8, String)) };
            out.0 = enabled;
            out.1 = unsafe { CStr::from_ptr(url) }.to_str().unwrap().to_string();
        }
        let mut cfg_out = (99u8, String::new());
        unsafe {
            assert_eq!(
                dropcat_core_get_relay_settings(
                    handle,
                    Some(collect_relay_cfg),
                    (&mut cfg_out as *mut (u8, String)).cast(),
                ),
                0
            );
        }
        assert_eq!(cfg_out, (0, String::new()));

        // 2. 启动进程内测试 Relay 服务端，验证 FFI 测试连接接口
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (addr, shutdown_tx) = tokio_rt.block_on(async {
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
        let url_c = CString::new(ws_url.as_str()).unwrap();

        extern "C" fn collect_test_res(ctx: *mut c_void, code: u8, detail: *const c_char) {
            let out = unsafe { &mut *(ctx as *mut (u8, String)) };
            out.0 = code;
            out.1 = unsafe { CStr::from_ptr(detail) }
                .to_str()
                .unwrap()
                .to_string();
        }
        let mut test_ok = (99u8, String::new());
        unsafe {
            assert_eq!(
                dropcat_core_test_relay_connection(
                    url_c.as_ptr(),
                    Some(collect_test_res),
                    (&mut test_ok as *mut (u8, String)).cast(),
                ),
                0
            );
        }
        assert_eq!(test_ok.0, crate::relay_runtime::RelayTestResult::Ok as u8);

        // 3. 保存 Relay 设置并确认持久化值
        let mut seq = 0u64;
        unsafe {
            assert_eq!(
                dropcat_core_save_relay_settings(handle, 1, url_c.as_ptr(), &mut seq),
                0
            );
            assert_eq!(
                dropcat_core_get_relay_settings(
                    handle,
                    Some(collect_relay_cfg),
                    (&mut cfg_out as *mut (u8, String)).cast(),
                ),
                0
            );
        }
        assert_eq!(cfg_out, (1, ws_url));
        assert!(seq >= 1);

        // 4. 查询 Relay 状态快照与候选快照（未启动网络运行时返回安全默认值）
        extern "C" fn collect_status(
            ctx: *mut c_void,
            state: u8,
            enabled: u8,
            online: u8,
            _used: u64,
            _budget: u64,
            _matched: u32,
            _err: *const c_char,
        ) {
            let out = unsafe { &mut *(ctx as *mut (u8, u8, u8)) };
            *out = (state, enabled, online);
        }
        let mut status_out = (99u8, 99u8, 99u8);
        unsafe {
            assert_eq!(
                dropcat_core_relay_status(
                    handle,
                    Some(collect_status),
                    (&mut status_out as *mut (u8, u8, u8)).cast(),
                ),
                0
            );
        }
        assert_eq!(status_out.1, 1);
        assert_eq!(status_out.2, 0);

        let _ = shutdown_tx.send(());
        unsafe {
            dropcat_core_destroy(handle);
        }
    }

    #[test]
    fn ffi_relay_pairing_peers_support_and_connect_return_codes() {
        use crate::tls_identity::tests::TestExternalP256Signer;

        extern "C" fn sign_with_test_signer(
            ctx: *mut c_void,
            msg: *const u8,
            msg_len: usize,
            out_sig: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            let signer = unsafe { &*(ctx as *const TestExternalP256Signer) };
            let data = unsafe { std::slice::from_raw_parts(msg, msg_len) };
            let Ok(sig) = signer.sign_sha256_der(data) else {
                return -2;
            };
            if sig.len() > out_cap {
                return -2;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, sig.len());
                *out_len = sig.len();
            }
            0
        }

        extern "C" fn collect_prefix(ctx: *mut c_void, prefix: *const c_char) {
            let out = unsafe { &mut *(ctx as *mut Vec<String>) };
            out.push(
                unsafe { CStr::from_ptr(prefix) }
                    .to_str()
                    .unwrap()
                    .to_string(),
            );
        }

        extern "C" fn collect_status(
            ctx: *mut c_void,
            _state: u8,
            _enabled: u8,
            online: u8,
            _used: u64,
            _budget: u64,
            _matched: u32,
            _err: *const c_char,
        ) {
            unsafe { *(ctx as *mut u8) = online };
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("relay-pairing-ffi.db");
        let db_c = CString::new(db_path.to_str().unwrap()).unwrap();

        // 进程内 Relay 服务端。
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (addr, shutdown_tx) = tokio_rt.block_on(async {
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

        // 重新创建句柄并启动网络（无已配对设备）。
        let handle = create_handle(db_c.as_ptr());
        assert!(!handle.is_null());
        let signer = TestExternalP256Signer::generate();
        let spki = signer.spki_der().to_vec();
        let name = CString::new("FfiRelayPairing").unwrap();
        let mut out_port = 0u16;
        assert_eq!(
            unsafe {
                dropcat_core_start_network(
                    handle,
                    spki.as_ptr(),
                    spki.len(),
                    Some(sign_with_test_signer),
                    Arc::as_ptr(&signer) as *mut c_void,
                    name.as_ptr(),
                    0,
                    &mut out_port,
                )
            },
            0
        );

        let ws_url = format!("ws://{addr}/ws");
        let url_c = CString::new(ws_url.as_str()).unwrap();
        let mut seq = 0u64;
        assert_eq!(
            unsafe { dropcat_core_save_relay_settings(handle, 1, url_c.as_ptr(), &mut seq) },
            0
        );
        assert_eq!(
            unsafe { dropcat_core_enter_pairing_mode(handle, 60, std::ptr::null_mut(), &mut seq) },
            0
        );

        // 等待 Relay 上线并确认服务端支持 v2 配对。
        let mut support = 0u8;
        let connected = (0..100).any(|_| {
            let mut online = 0u8;
            let _ = unsafe {
                dropcat_core_relay_status(
                    handle,
                    Some(collect_status),
                    (&mut online as *mut u8).cast(),
                )
            };
            let code = unsafe { dropcat_core_relay_pairing_support(handle, &mut support) };
            if code != 0 || online == 0 || support == 0 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                false
            } else {
                true
            }
        });
        assert!(connected, "relay pairing support should become available");

        // 无双配对候选时快照为空；非法前缀与不在列表中的前缀均返回 -1。
        let mut peers: Vec<String> = Vec::new();
        assert_eq!(
            unsafe {
                dropcat_core_relay_pairing_peers(
                    handle,
                    Some(collect_prefix),
                    (&mut peers as *mut Vec<String>).cast(),
                )
            },
            0
        );
        assert!(peers.is_empty());

        let invalid = CString::new("not-hex").unwrap();
        assert_eq!(
            unsafe { dropcat_core_connect_pairing_via_relay(handle, invalid.as_ptr()) },
            -1
        );
        let absent = CString::new("ffffffffffffffff").unwrap();
        assert_eq!(
            unsafe { dropcat_core_connect_pairing_via_relay(handle, absent.as_ptr()) },
            -1
        );

        assert_eq!(
            unsafe { dropcat_core_exit_pairing_mode(handle, &mut seq) },
            0
        );
        assert_eq!(unsafe { dropcat_core_stop_network(handle) }, 0);
        unsafe { dropcat_core_destroy(handle) };
        let _ = shutdown_tx.send(());
    }
}

#[cfg(test)]
mod sticker_service_tests {
    use super::*;
    use crate::sticker::{builtin_pack, StickerHash};
    use std::io::{Cursor, Write};

    const SAMPLE_GIF: &[u8] = include_bytes!("../tests/fixtures/sample.gif");

    fn custom_gif(seed: u8) -> Vec<u8> {
        let mut bytes = SAMPLE_GIF.to_vec();
        bytes.pop(); // strip GIF trailer to append a harmless comment extension
        bytes.extend_from_slice(&[0x21, 0xFE, 4, seed, seed.wrapping_mul(3), seed.wrapping_add(11), 0, 0, 0x3B]);
        bytes
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn touch_sticker_blob(service: &CoreService, bytes: &[u8]) -> (StickerHash, PathBuf) {
        let root = service.sticker_root_dir().unwrap();
        let hash = StickerHash::of(bytes);
        let path = root.join("blobs").join(hash.to_hex());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let thumb = crate::sticker::generate_sticker_thumbnail(bytes).unwrap();
        service.store_sticker_thumb(&hash.to_hex(), &thumb).unwrap();
        (hash, path)
    }

    #[test]
    fn sticker_library_imports_persists_and_rolls_back_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let service = CoreService::open(&db, &key).unwrap();
        let packs = service.sticker_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert!(packs[0].builtin);
        assert_eq!(packs[0].entries.len(), 48);
        assert!(packs[0].entries.iter().all(|entry| entry.thumb_path.is_some()));

        let a = custom_gif(1);
        let b = custom_gif(2);
        let zip = make_zip(&[("first.gif", &a), ("second.gif", &b)]);
        let zip_path = dir.path().join("我的包.zip");
        std::fs::write(&zip_path, &zip).unwrap();
        let view = service.import_sticker_pack_zip(&zip_path).unwrap();
        assert_eq!(view.name, "我的包");
        assert_eq!(view.entries.len(), 2);
        assert_eq!(view.entries[0].title, "first");
        assert!(Path::new(view.entries[0].original_path.as_deref().unwrap()).is_file());
        assert!(Path::new(view.entries[0].thumb_path.as_deref().unwrap()).is_file());

        let bad_zip_path = dir.path().join("bad.zip");
        std::fs::write(&bad_zip_path, make_zip(&[("bad.svg", b"<svg/>")])).unwrap();
        assert_eq!(
            service.import_sticker_pack_zip(&bad_zip_path),
            Err(CoreError::InvalidInput)
        );
        assert_eq!(service.sticker_packs().unwrap().len(), 2);

        drop(service);
        let service = CoreService::open(&db, &key).unwrap();
        let packs = service.sticker_packs().unwrap();
        assert_eq!(packs.len(), 2);
        let custom_id = packs[1].id.clone();
        assert_eq!(packs[1].entries.len(), 2);
        service.delete_sticker_pack(&custom_id).unwrap();
        assert_eq!(service.sticker_packs().unwrap().len(), 1);
        let root = service.sticker_root_dir().unwrap();
        assert!(!root.join("blobs").join(StickerHash::of(&a).to_hex()).exists());
    }

    #[test]
    fn folder_import_and_received_sticker_can_be_added_to_packs() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let source = dir.path().join("文件夹包");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("a.gif"), custom_gif(3)).unwrap();
        std::fs::write(source.join("b.gif"), custom_gif(4)).unwrap();

        let service = CoreService::open(&db, &key).unwrap();
        let imported = service.import_sticker_pack_dir(&source).unwrap();
        assert_eq!(imported.name, "文件夹包");
        assert_eq!(imported.entries.len(), 2);

        let received = custom_gif(5);
        let (hash, _) = touch_sticker_blob(&service, &received);
        let hash_hex = hash.to_hex();
        service.touch_sticker_cache(&hash_hex, received.len() as i64, sticker_now_ms()).unwrap();
        let new_pack = service
            .add_received_sticker_to_pack(None, Some("收到的表情"), &hash_hex, Some("开心"))
            .unwrap();
        assert!(new_pack.starts_with("pack-"));
        service
            .add_received_sticker_to_pack(
                Some(&imported.id),
                None,
                &hash_hex,
                Some("追加"),
            )
            .unwrap();
        let packs = service.sticker_packs().unwrap();
        assert_eq!(packs.len(), 3);
        let folder_pack = packs.iter().find(|p| p.id == imported.id).unwrap();
        assert_eq!(folder_pack.entries.len(), 3);
        assert_eq!(folder_pack.entries[2].title, "追加");
        assert!(service
            .add_received_sticker_to_pack(Some("builtin"), None, &hash_hex, None)
            .is_err());

        drop(service);
        let service = CoreService::open(&db, &key).unwrap();
        assert_eq!(service.sticker_packs().unwrap().len(), 3);
        let root = service.sticker_root_dir().unwrap();
        // Deleting a pack removes the shared blob only after no pack references it.
        let packs = service.sticker_packs().unwrap();
        let folder_id = packs[1].id.clone();
        let received_pack_id = packs
            .iter()
            .find(|p| p.id != folder_id && p.entries.iter().any(|e| e.hash == hash_hex))
            .unwrap()
            .id
            .clone();
        service.delete_sticker_pack(&folder_id).unwrap();
        assert!(root.join("blobs").join(&hash_hex).is_file());
        service.delete_sticker_pack(&received_pack_id).unwrap();
        assert!(!root.join("blobs").join(&hash_hex).is_file());
    }

    #[test]
    fn sticker_cache_gc_keeps_library_and_history_references_and_respects_cap() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let service = CoreService::open(&db, &key).unwrap();

        let library_bytes = custom_gif(6);
        let (library_hash, library_path) = touch_sticker_blob(&service, &library_bytes);
        service
            .touch_sticker_cache(&library_hash.to_hex(), library_bytes.len() as i64, 10)
            .unwrap();
        let library_pack_id = service
            .add_received_sticker_to_pack(None, Some("库"), &library_hash.to_hex(), None)
            .unwrap();
        assert!(!library_pack_id.is_empty());

        let history_bytes = custom_gif(7);
        let (history_hash, history_path) = touch_sticker_blob(&service, &history_bytes);
        let history_hex = history_hash.to_hex();
        service.touch_sticker_cache(&history_hex, 400 * 1024 * 1024, 20).unwrap();
        let now = sticker_now_ms();
        service
            .with_storage(
                |store| {
                    store.save_device(&StoredDevice {
                        id: "peer-hist".into(),
                        public_key: vec![1, 2, 3],
                        name: "Peer".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();
        let meta = StoredStickerMessage {
            hash: history_hex.clone(),
            mime: "image/gif".into(),
            byte_size: history_bytes.len() as i64,
            pack_kind: StoredStickerPackKind::Custom,
            pack_name: "别人包".into(),
            title: "历史表情".into(),
            asset_state: StoredStickerAssetState::Available,
        };
        service
            .record_incoming_sticker_message("peer-hist", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", meta, now)
            .unwrap();

        let orphan_bytes = custom_gif(8);
        let (orphan_hash, orphan_path) = touch_sticker_blob(&service, &orphan_bytes);
        service.touch_sticker_cache(&orphan_hash.to_hex(), 600 * 1024 * 1024, 1).unwrap();

        service.gc_sticker_storage(now).unwrap();
        assert!(library_path.is_file(), "library blob must be preserved");
        assert!(history_path.is_file(), "history-referenced blob must be preserved");
        // Unreferenced cache total exceeded the budget, so the oldest orphan was evicted.
        assert!(!orphan_path.exists());

        service.clear_peer_history("peer-hist").unwrap();
        assert!(history_path.is_file(), "cache stays until LRU eviction");
        let filler_bytes = custom_gif(9);
        let (filler_hash, filler_path) = touch_sticker_blob(&service, &filler_bytes);
        service.touch_sticker_cache(&filler_hash.to_hex(), 300 * 1024 * 1024, 1000).unwrap();
        service.gc_sticker_storage(now).unwrap();
        assert!(!history_path.exists(), "now-unreferenced history cache should be reclaimed oldest-first");
        assert!(filler_path.is_file());
        assert!(library_path.is_file());
    }

    #[test]
    fn sticker_ffi_packs_import_delete_and_message_info_errors() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let service = Arc::new(CoreService::open(&db, &key).unwrap());
        let handle = Box::into_raw(Box::new(DropCatCoreHandle {
            service: Arc::clone(&service),
            runtime: Arc::new(Mutex::new(None)),
            relay: Arc::new(Mutex::new(None)),
            web_host: FfiWebHostState::new(&db.to_string_lossy()),
            web: Mutex::new(None),
        }));

        extern "C" fn collect_packs(context: *mut c_void, json: *const c_char) {
            unsafe {
                let out = &mut *(context as *mut String);
                *out = CStr::from_ptr(json).to_str().unwrap().to_owned();
            }
        }
        let mut json = String::new();
        let code = unsafe {
            dropcat_core_sticker_packs_json(
                handle,
                Some(collect_packs),
                (&mut json as *mut String) as *mut c_void,
            )
        };
        assert_eq!(code, 0);
        let packs: Vec<StickerPackView> = serde_json::from_str(&json).unwrap();
        assert_eq!(packs.len(), 1);
        assert!(packs[0].builtin);
        assert_eq!(packs[0].entries.len(), 48);
        assert!(packs[0].entries[0].thumb_path.is_some());

        let bad_zip = dir.path().join("bad.zip");
        std::fs::write(&bad_zip, b"not a zip").unwrap();
        let bad_c = CString::new(bad_zip.to_string_lossy().into_owned()).unwrap();
        assert_eq!(unsafe { dropcat_core_import_sticker_pack(handle, bad_c.as_ptr(), 1) }, -1);
        let builtin_id = CString::new("builtin").unwrap();
        assert_eq!(unsafe { dropcat_core_delete_sticker_pack(handle, builtin_id.as_ptr()) }, -1);
        let hash = CString::new("a".repeat(64)).unwrap();
        assert_eq!(
            unsafe {
                dropcat_core_add_sticker_to_pack(
                    handle,
                    hash.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            -1
        );
        // No runtime attached -> send returns unavailable.
        let peer = CString::new("peer").unwrap();
        let mut msg_buf = [0 as c_char; 64];
        assert_eq!(
            unsafe {
                dropcat_core_send_sticker(
                    handle,
                    peer.as_ptr(),
                    hash.as_ptr(),
                    msg_buf.as_mut_ptr(),
                    msg_buf.len(),
                )
            },
            -2
        );
        extern "C" fn collect_info(
            _context: *mut c_void,
            _hash: *const c_char,
            _mime: *const c_char,
            _size: i64,
            _pack_kind: u8,
            _pack_name: *const c_char,
            _title: *const c_char,
            _state: u8,
            _thumb: *const c_char,
            _original: *const c_char,
        ) {
        }
        let missing = CString::new("00000000000000000000000000000000").unwrap();
        assert_eq!(
            unsafe {
                dropcat_core_sticker_message_info(
                    handle,
                    peer.as_ptr(),
                    missing.as_ptr(),
                    Some(collect_info),
                    std::ptr::null_mut(),
                )
            },
            -2
        );
        unsafe { dropcat_core_destroy(handle) };
    }

    #[test]
    fn resetting_history_database_keeps_user_sticker_library() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history.sqlite");
        let key = crate::test_database_key();
        let service = CoreService::open(&db, &key).unwrap();
        let bytes = custom_gif(10);
        let (hash, blob_path) = touch_sticker_blob(&service, &bytes);
        let pack_id = service
            .add_received_sticker_to_pack(None, Some("保留包"), &hash.to_hex(), Some("保留"))
            .unwrap();
        drop(service);

        // Simulates the user's reset-history flow deleting history.sqlite.
        std::fs::remove_file(&db).unwrap();
        let service = CoreService::open(&db, &key).unwrap();
        let packs = service.sticker_packs().unwrap();
        assert!(packs.iter().any(|p| p.id == pack_id && p.name == "保留包"));
        assert!(blob_path.is_file());
    }
}
