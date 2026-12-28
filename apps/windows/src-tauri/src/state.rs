use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dropcat_core::diag_log::{init_log_file, log_info, log_warn};
use dropcat_core::lan_runtime::{
    ActivePairingSnapshot, DeviceRelayPairingCandidate, LanRuntime, OnlinePeerSnapshot,
    PeerPathSnapshot, DEFAULT_LISTEN_PORT,
};
use dropcat_core::network_info::{build_discovery_scan_schedule, DiscoveryScanBudget};
use dropcat_core::relay_runtime::{
    test_connection as test_relay_connection_core, RelayCandidateSource, RelayConnectionState,
    RelayRuntime, RelayStatus, RelayTestResult,
};
use dropcat_core::change_hub::ChangeTopic;
use dropcat_core::runtime_controller::{
    storage_tls_to_web, ControllerBackend, HostDiscoveredCandidate, HostIdentitySnapshot,
    HostLoginItemStatus, PlatformHostHooks, RuntimeAccess, RuntimeController,
};
use dropcat_core::service::{CoreService, FileTransferRecord, TimelineItem, TimelineQuery};
use dropcat_core::transport::TransportKind;
use dropcat_core::{DeviceId, PROTOCOL_VERSION};
use dropcat_storage::{
    DatabaseKey, DatabaseStatus, Direction as StoredDirection, FileKind as StoredFileKind,
    Message as StoredMessage, MessageFormat as StoredMessageFormat, MessageStatus as StoredMessageStatus, PairingState,
    Settings as StoredSettings, TimelineCursor as StoredTimelineCursor,
    TimelineKind as StoredTimelineKind, TransferStatus as StoredTransferStatus,
    WebTlsMode as StoredWebTlsMode, DEFAULT_WEB_PORT,
};
use dropcat_web::{
    generate_self_signed_cert, SelfSignedCertInfo, UploadStore, WebServerConfig, WebServerModule,
    WebServerStatus,
};
use serde::{Deserialize, Serialize};

use crate::database_key::{DatabaseKeyLoad, WindowsDatabaseKeyStore};
use crate::discovery::{
    collect_local_ips, normalize_ip, DiscoveredCandidateDto, LanDiscoveryManager,
};
use crate::identity::{
    default_protection_backend, IdentitySnapshot, KeyProtectionBackend, WindowsIdentityStore,
};
use crate::platform::{
    default_download_dir, default_log_file_path, firewall_hint_text, query_login_item_status,
    set_login_item_enabled, LoginItemStatusDto,
};

#[derive(Clone, Debug, Serialize)]
pub struct ActivePairingDto {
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

impl From<ActivePairingSnapshot> for ActivePairingDto {
    fn from(s: ActivePairingSnapshot) -> Self {
        Self {
            phase: s.phase,
            attempt_id: s.attempt_id,
            peer_id: s.peer_id,
            peer_name: s.peer_name,
            peer_address: s.peer_address,
            sas_code: s.sas_code,
            local_confirmed: s.local_confirmed,
            peer_confirmed: s.peer_confirmed,
            detail: s.detail,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PeerPathDto {
    pub transport_kind: String,
    pub address: String,
    pub verified: bool,
    pub rtt_ms: Option<u32>,
    pub is_active: bool,
}

impl From<PeerPathSnapshot> for PeerPathDto {
    fn from(p: PeerPathSnapshot) -> Self {
        Self {
            transport_kind: p.transport_kind.as_str().to_owned(),
            address: p.address,
            verified: p.verified,
            rtt_ms: p.rtt_ms,
            is_active: p.is_active,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OnlinePeerDto {
    pub device_id: String,
    pub display_name: String,
    pub address: String,
    pub transport_kind: String,
    pub manual_override: bool,
    pub has_active_file_transfer: bool,
    pub markdown_supported: bool,
    pub paths: Vec<PeerPathDto>,
}

impl OnlinePeerDto {
    fn from_snapshot(p: OnlinePeerSnapshot, paths: Vec<PeerPathSnapshot>) -> Self {
        Self {
            device_id: p.device_id,
            display_name: p.display_name,
            address: p.address,
            transport_kind: p.transport_kind.as_str().to_owned(),
            manual_override: p.manual_override,
            has_active_file_transfer: p.has_active_file_transfer,
            markdown_supported: p.markdown_supported,
            paths: paths.into_iter().map(PeerPathDto::from).collect(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingOfferFileDto {
    pub file_id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingFileOfferDto {
    pub request_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub total_bytes: u64,
    pub files: Vec<PendingOfferFileDto>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RelayStatusDto {
    pub state: String,
    pub state_label: String,
    pub enabled: bool,
    pub online: bool,
    pub used_bytes_today: u64,
    pub daily_budget_bytes: u64,
    pub matched_peers: usize,
    pub last_error: Option<String>,
    pub server_version: u16,
    pub pairing_available: bool,
}

impl From<RelayStatus> for RelayStatusDto {
    fn from(s: RelayStatus) -> Self {
        let state_label = match s.state {
            RelayConnectionState::Disabled => "已关闭",
            RelayConnectionState::NotConfigured => "未完成配置或暂无已配对设备",
            RelayConnectionState::Connecting => "连接中…",
            RelayConnectionState::Connected => "已连接",
            RelayConnectionState::Unreachable => "无法连接服务器（自动重连中）",
            RelayConnectionState::TlsError => "TLS 证书校验失败",
            RelayConnectionState::VersionMismatch => "协议版本不匹配",
            RelayConnectionState::RateLimited => "超出服务端并发或速率限制",
            RelayConnectionState::InvalidUrl => "中继地址格式无效（公网须使用 wss://）",
            RelayConnectionState::Stopped => "已停止",
        };
        Self {
            state: s.state.as_str().to_owned(),
            state_label: state_label.to_owned(),
            enabled: s.enabled,
            online: s.online,
            used_bytes_today: s.used_bytes_today,
            daily_budget_bytes: s.daily_budget_bytes,
            matched_peers: s.matched_peers,
            last_error: s.last_error,
            server_version: s.server_version,
            pairing_available: s.pairing_available,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RelayPairingPeerDto {
    pub did_prefix: String,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceRelayPairingCandidateDto {
    pub via: String,
    pub peer: String,
    // The opaque u64 window handle must round-trip through JavaScript without rounding.
    pub window: String,
    pub display_name: Option<String>,
}

impl From<DeviceRelayPairingCandidate> for DeviceRelayPairingCandidateDto {
    fn from(candidate: DeviceRelayPairingCandidate) -> Self {
        Self {
            via: candidate.via.to_string(),
            peer: candidate.peer.to_string(),
            window: candidate.window.to_string(),
            display_name: candidate.display_name,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RelayCandidateDto {
    pub device_id: String,
    pub did_prefix: String,
    pub kind: String,
    pub address: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RelayTestResultDto {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

#[derive(Serialize)]
pub(crate) struct DeviceAvatarsDto {
    revision: String,
    local: Option<String>,
    peers: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppSnapshotDto {
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub listen_port: u16,
    pub identity: IdentitySnapshot,
    pub pairing_mode_active: bool,
    pub pairing_remaining_seconds: u64,
    pub active_pairing: ActivePairingDto,
    pub online_devices: Vec<OnlinePeerDto>,
    pub pending_file_offers: Vec<PendingFileOfferDto>,
    pub relay_status: RelayStatusDto,
    pub relay_candidates: Vec<RelayCandidateDto>,
    pub relay_pairing_peers: Vec<RelayPairingPeerDto>,
    pub relay_pairing_available: bool,
    pub device_relay_pairing_candidates: Vec<DeviceRelayPairingCandidateDto>,
    pub log_file_path: String,
    pub default_download_dir: String,
    pub effective_download_dir: String,
    pub login_item_status: LoginItemStatusDto,
    pub firewall_hint: String,
    /// 非空表示加密历史库无法打开；此时服务运行在仅配对数据的降级模式。
    pub history_error: Option<String>,
    pub total_unread: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceDto {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub last_known_address: Option<String>,
    pub pairing_state: String,
    pub pinned_at_ms: Option<i64>,
    pub latest_preview: Option<String>,
    pub latest_timestamp_ms: i64,
    pub latest_is_incoming: bool,
    pub incoming_count: u64,
    pub unread_count: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChatMessageDto {
    pub sender_id: String,
    pub message_id: String,
    pub direction: String,
    pub text: String,
    pub format: ChatFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<Arc<[dropcat_core::markdown::Node]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sticker: Option<StickerMessageDto>,
    pub status: String,
    pub created_at_ms: i64,
    pub recalled_at_ms: Option<i64>,
    pub read_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StickerMessageDto {
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub pack_kind: String,
    pub pack_name: String,
    pub title: String,
    pub asset_state: String,
    pub thumb_path: Option<String>,
    pub original_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StickerEntryDto {
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub title: String,
    pub thumb_path: Option<String>,
    pub original_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StickerPackDto {
    pub id: String,
    pub name: String,
    pub author: Option<String>,
    pub builtin: bool,
    pub version: Option<u32>,
    pub cover_hash: Option<String>,
    pub entries: Vec<StickerEntryDto>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatFormat {
    #[default]
    Plain,
    Markdown,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileTransferDto {
    pub file_id: String,
    pub request_id: String,
    pub direction: String,
    pub kind: String,
    pub name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub status: String,
    pub local_path: Option<String>,
    pub digest: Option<String>,
    pub error: Option<String>,
    pub created_at_ms: i64,
    pub recalled_at_ms: Option<i64>,
    pub read_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum TimelineItemDto {
    Message(ChatMessageDto),
    File(FileTransferDto),
}

#[derive(Clone, Debug, Serialize)]
pub struct TimelinePageDto {
    pub items: Vec<TimelineItemDto>,
    pub has_more: bool,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TimelineCursorDto {
    pub created_at_ms: i64,
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsDto {
    pub device_name: Option<String>,
    pub download_directory: Option<String>,
    pub pairing_notifications: bool,
    pub file_notifications: bool,
    pub message_notifications: bool,
    pub launch_at_login: bool,
    pub background_on_close: bool,
    pub file_transfer_prompt: bool,
    #[serde(default)]
    pub relay_enabled: bool,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub web_enabled: bool,
    #[serde(default = "default_web_port")]
    pub web_port: u16,
    #[serde(default = "default_web_tls_mode")]
    pub web_tls_mode: String,
    #[serde(default)]
    pub web_tls_cert_path: Option<String>,
    #[serde(default)]
    pub web_tls_key_path: Option<String>,
}

fn default_web_port() -> u16 {
    DEFAULT_WEB_PORT
}

fn default_web_tls_mode() -> String {
    StoredWebTlsMode::Off.as_str().to_owned()
}

impl From<StoredSettings> for SettingsDto {
    fn from(s: StoredSettings) -> Self {
        Self {
            device_name: s.device_name,
            download_directory: s.download_directory,
            pairing_notifications: s.pairing_notifications,
            file_notifications: s.file_notifications,
            message_notifications: s.message_notifications,
            launch_at_login: s.launch_at_login,
            background_on_close: s.background_on_close,
            file_transfer_prompt: s.file_transfer_prompt,
            relay_enabled: s.relay_enabled,
            relay_url: s.relay_url,
            web_enabled: s.web_enabled,
            web_port: s.web_port,
            web_tls_mode: s.web_tls_mode.as_str().to_owned(),
            web_tls_cert_path: s.web_tls_cert_path,
            web_tls_key_path: s.web_tls_key_path,
        }
    }
}

impl From<SettingsDto> for StoredSettings {
    fn from(s: SettingsDto) -> Self {
        let trim_opt = |v: Option<String>| {
            v.and_then(|raw| {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_owned())
                }
            })
        };
        Self {
            device_name: trim_opt(s.device_name),
            download_directory: trim_opt(s.download_directory),
            pairing_notifications: s.pairing_notifications,
            file_notifications: s.file_notifications,
            message_notifications: s.message_notifications,
            launch_at_login: s.launch_at_login,
            background_on_close: s.background_on_close,
            file_transfer_prompt: s.file_transfer_prompt,
            relay_enabled: s.relay_enabled,
            relay_url: trim_opt(s.relay_url),
            web_enabled: s.web_enabled,
            web_port: if s.web_port >= 1024 {
                s.web_port
            } else {
                DEFAULT_WEB_PORT
            },
            web_tls_mode: StoredWebTlsMode::parse(&s.web_tls_mode).unwrap_or(StoredWebTlsMode::Off),
            web_tls_cert_path: trim_opt(s.web_tls_cert_path),
            web_tls_key_path: trim_opt(s.web_tls_key_path),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct DeviceRelaySettingsDto {
    pub enabled: bool,
    pub intro_seen: bool,
}

impl From<dropcat_storage::DeviceRelaySettings> for DeviceRelaySettingsDto {
    fn from(settings: dropcat_storage::DeviceRelaySettings) -> Self {
        Self {
            enabled: settings.enabled,
            intro_seen: settings.intro_seen,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PairingModeDto {
    pub active: bool,
    pub remaining_seconds: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveryInterfaceDto {
    pub interface_name: String,
    pub local_ip: String,
    pub original_prefix: u8,
    pub effective_prefix: u8,
    pub subnet_restricted: bool,
    pub planned_count: u32,
    pub dropped_by_budget: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveryScanPlanDto {
    pub interfaces: Vec<DiscoveryInterfaceDto>,
    pub total_targets: u32,
    pub skipped_interfaces: u32,
    pub max_concurrency: u32,
    pub max_probes_per_second: u32,
}

/// 应用级核心状态（独立于前端窗口生命周期，窗口关闭后台驻留托盘时保持运行）。
pub struct AppState {
    data_dir: PathBuf,
    log_file_path: PathBuf,
    service: Arc<CoreService>,
    history_error: Option<String>,
    identity_store: WindowsIdentityStore,
    identity_snapshot: Mutex<IdentitySnapshot>,
    runtime: Mutex<Option<Arc<LanRuntime>>>,
    relay: Mutex<Option<Arc<RelayRuntime>>>,
    discovery: LanDiscoveryManager,
    preferred_port: u16,
    enable_mdns: bool,
    web_static_dir: Mutex<PathBuf>,
    web_module: Mutex<Option<Arc<WebServerModule>>>,
}

impl AppState {
    pub fn initialize_default() -> Result<Arc<Self>, String> {
        let data_dir = crate::platform::default_data_dir();
        let log_path = default_log_file_path(&data_dir);
        let _ = init_log_file(&log_path);
        log_info(
            "win",
            format!("抛猫 Windows 应用初始化：data_dir={}", data_dir.display()),
        );
        Self::initialize_with(
            data_dir,
            default_protection_backend(),
            DEFAULT_LISTEN_PORT,
            true,
        )
    }

    pub fn initialize_with(
        data_dir: PathBuf,
        protection_backend: Arc<dyn KeyProtectionBackend>,
        preferred_port: u16,
        enable_mdns: bool,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(&data_dir).map_err(|e| format!("无法创建应用数据目录：{e}"))?;
        let log_file_path = default_log_file_path(&data_dir);
        let database_key_store =
            WindowsDatabaseKeyStore::new(&data_dir, Arc::clone(&protection_backend));
        // A reset requested by the UI is applied before any database is opened,
        // so the old encrypted history file has no live handles.
        apply_pending_history_reset(&data_dir, &database_key_store)?;
        let db_path = data_dir.join("history.sqlite");
        let (service, history_error) = match open_history_service(&db_path, &database_key_store) {
            Ok(service) => (Arc::new(service), None),
            Err(message) => {
                log_warn(
                    "win",
                    format!("加密历史库不可用，进入仅配对数据模式：{message}"),
                );
                // Pairing data lives in devices.sqlite; never generate a new key
                // or overwrite the undecryptable history database.
                let placeholder = CoreService::open_placeholder(&db_path)
                    .map_err(|err| format!("无法打开本机设备记录：{err}"))?;
                (Arc::new(placeholder), Some(message))
            }
        };
        let identity_store = WindowsIdentityStore::new(&data_dir, protection_backend);
        let loaded = identity_store.load_or_initialize();
        let display_name = resolve_display_name(&service);

        // A placeholder history is in-memory only. Starting the network would let
        // peers deliver messages that we ACK but cannot persist, so stay offline
        // until the user resets local history (which restarts the app).
        let history_degraded = history_error.is_some();
        let (runtime, relay) = if history_degraded {
            log_warn(
                "win",
                "加密历史库不可用：暂不启动局域网/中继运行时，避免确认无法持久化的消息",
            );
            (None, None)
        } else if let Some(signer) = loaded.signer {
            match LanRuntime::start(Arc::clone(&service), signer, display_name, preferred_port) {
                Ok(rt) => {
                    let relay = RelayRuntime::start(
                        Arc::clone(&service),
                        rt.local_device_id().to_string(),
                        rt.listen_port(),
                        rt.transport_registry(),
                    );
                    let source: Arc<dyn RelayCandidateSource> = relay.clone();
                    rt.set_relay_candidate_source(Some(source));
                    (Some(rt), Some(relay))
                }
                Err(_) => {
                    log_warn("win", "无法启动局域网 TLS 1.3 监听运行时");
                    (None, None)
                }
            }
        } else {
            log_warn(
                "win",
                format!("设备长期身份不可用：{}", loaded.snapshot.detail),
            );
            (None, None)
        };

        Ok(Arc::new(Self {
            data_dir,
            log_file_path,
            service,
            history_error,
            identity_store,
            identity_snapshot: Mutex::new(loaded.snapshot),
            runtime: Mutex::new(runtime),
            relay: Mutex::new(relay),
            discovery: LanDiscoveryManager::new(),
            preferred_port,
            enable_mdns,
            web_static_dir: Mutex::new(default_web_static_dir()),
            web_module: Mutex::new(None),
        }))
    }

    pub fn set_web_static_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.web_static_dir.lock() {
            *guard = dir;
        }
    }

    pub fn current_revision(&self) -> u64 {
        self.service.change_hub().current_revision()
    }

    pub fn notify_discovery_changed(&self) {
        self.service.notify_topic(ChangeTopic::DISCOVERY);
    }

    pub fn start_web_if_enabled(self: &Arc<Self>) {
        if self.history_error.is_some() {
            return;
        }
        let s = self.get_settings();
        if !s.web_enabled {
            return;
        }
        if let Err(err) = self.update_web_config(
            true,
            s.web_port,
            &s.web_tls_mode,
            s.web_tls_cert_path,
            s.web_tls_key_path,
        ) {
            log_warn("win", format!("启动本地 Web 模式失败：{err}"));
        }
    }

    pub fn web_status(&self) -> WebServerStatus {
        if let Ok(guard) = self.web_module.lock() {
            if let Some(module) = guard.as_ref() {
                return module.status();
            }
        }
        let s = self.get_settings();
        let tls_mode = storage_tls_to_web(
            StoredWebTlsMode::parse(&s.web_tls_mode).unwrap_or(StoredWebTlsMode::Off),
        );
        WebServerStatus {
            enabled: s.web_enabled,
            running: false,
            scheme: if tls_mode == dropcat_web::WebTlsMode::Off {
                "http".into()
            } else {
                "https".into()
            },
            port: s.web_port,
            url: None,
            tls_mode,
            cert_fingerprint: None,
            active_connections: 0,
            last_error: None,
        }
    }

    pub fn update_web_config(
        self: &Arc<Self>,
        enabled: bool,
        port: u16,
        tls_mode: &str,
        cert_path: Option<String>,
        key_path: Option<String>,
    ) -> Result<WebServerStatus, String> {
        let parsed_mode =
            StoredWebTlsMode::parse(tls_mode).ok_or_else(|| "无效的 Web TLS 模式。".to_owned())?;
        let clean_opt = |v: Option<String>| {
            v.and_then(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_owned())
                }
            })
        };
        let cert_clean = clean_opt(cert_path);
        let key_clean = clean_opt(key_path);
        let static_dir = self
            .web_static_dir
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| default_web_static_dir());
        let config = WebServerConfig {
            enabled,
            port,
            tls_mode: storage_tls_to_web(parsed_mode),
            cert_path: cert_clean.as_ref().map(PathBuf::from),
            key_path: key_clean.as_ref().map(PathBuf::from),
            static_dir: static_dir.clone(),
            data_dir: self.data_dir.clone(),
        };

        let status = if !enabled {
            if let Ok(mut guard) = self.web_module.lock() {
                if let Some(prev) = guard.take() {
                    prev.revoke_all_sessions();
                    prev.stop();
                }
            }
            dropcat_web::auth::clear_persisted_sessions(&self.data_dir);
            WebServerStatus {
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
            let module = {
                let mut guard = self
                    .web_module
                    .lock()
                    .map_err(|_| "Web 模块状态锁不可用。".to_owned())?;
                if let Some(existing) = guard.as_ref() {
                    Arc::clone(existing)
                } else {
                    let uploads = UploadStore::new(self.data_dir.join("web-uploads"));
                    let bridge = Arc::new(WindowsWebBridge(Arc::clone(self)));
                    let controller = RuntimeController::new(
                        Arc::clone(&bridge) as Arc<dyn RuntimeAccess>,
                        bridge as Arc<dyn PlatformHostHooks>,
                        uploads.clone(),
                    );
                    let backend = ControllerBackend::new(controller);
                    let created = Arc::new(WebServerModule::new(
                        backend,
                        uploads,
                        WebServerConfig::disabled(static_dir, self.data_dir.clone()),
                    ));
                    *guard = Some(Arc::clone(&created));
                    created
                }
            };
            module.apply_config(config)?
        };

        let existing = self
            .service
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let updated = StoredSettings {
            web_enabled: enabled,
            web_port: port,
            web_tls_mode: parsed_mode,
            web_tls_cert_path: cert_clean,
            web_tls_key_path: key_clean,
            ..existing
        };
        self.service
            .with_storage(|s| s.save_settings(&updated), true)
            .map_err(|e| format!("保存 Web 模式配置失败：{e}"))?;
        Ok(status)
    }

    pub fn generate_web_self_signed_cert(&self) -> Result<SelfSignedCertInfo, String> {
        generate_self_signed_cert(&self.data_dir)
    }

    pub fn create_web_bootstrap_url(&self) -> Result<String, String> {
        let guard = self
            .web_module
            .lock()
            .map_err(|_| "Web 模块状态锁不可用。".to_owned())?;
        let module = guard
            .as_ref()
            .ok_or_else(|| "本地 Web 服务尚未启动，请先开启 Web 模式。".to_owned())?;
        module.create_bootstrap_url()
    }

    pub fn revoke_web_sessions(&self) {
        if let Ok(guard) = self.web_module.lock() {
            if let Some(module) = guard.as_ref() {
                module.revoke_all_sessions();
            }
        }
        dropcat_web::auth::clear_persisted_sessions(&self.data_dir);
    }

    /// 请求在下次启动、任何数据库连接打开前重置加密历史。
    /// `devices.sqlite`、设备身份与配对记录不受影响。
    pub fn request_local_history_reset(&self) -> Result<(), String> {
        let marker = self.data_dir.join("reset-history.requested");
        fs::write(&marker, b"1").map_err(|e| format!("无法写入重置标记：{e}"))
    }

    pub fn history_error(&self) -> Option<&str> {
        self.history_error.as_deref()
    }

    pub fn current_sequence(&self) -> u64 {
        self.service
            .device_snapshot()
            .map(|s| s.sequence.0)
            .unwrap_or(0)
    }

    pub(crate) fn device_avatars(
        &self,
        known_revision: Option<&str>,
    ) -> Result<Option<DeviceAvatarsDto>, String> {
        // Read the revision first: a concurrent write can cause one extra reload,
        // but cannot label stale data with a newer revision.
        let revision = self.service.device_avatar_revision().to_string();
        if known_revision == Some(revision.as_str()) {
            return Ok(None);
        }
        let mut local = None;
        let mut peers = Vec::new();
        for avatar in self.service.device_avatars().map_err(|err| err.to_string())? {
            let mime = if avatar.data.starts_with(b"\x89PNG\r\n\x1a\n") {
                "image/png"
            } else if avatar.data.starts_with(b"GIF87a") || avatar.data.starts_with(b"GIF89a") {
                "image/gif"
            } else {
                continue;
            };
            let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, avatar.data);
            let src = format!("data:{mime};base64,{encoded}");
            match avatar.device_id {
                Some(id) => peers.push((id, src)),
                None => local = Some(src),
            }
        }
        Ok(Some(DeviceAvatarsDto { revision, local, peers }))
    }

    pub(crate) fn set_device_avatar(&self, path: Option<&Path>) -> Result<(), String> {
        let data = path.map(crate::platform::load_device_avatar).transpose()?;
        self.service.set_local_avatar(data.as_deref(), data.is_some()).map_err(|error| {
            if error == dropcat_core::CoreError::InvalidInput {
                "头像无效。GIF 须为 512 × 512 像素以内且不超过 120 帧。".into()
            } else {
                format!("无法保存本机头像：{error}")
            }
        })
    }

    pub fn listen_port(&self) -> u16 {
        self.current_runtime().map(|r| r.listen_port()).unwrap_or(0)
    }

    pub fn background_on_close(&self) -> bool {
        self.get_settings().background_on_close
    }

    pub fn shutdown(&self) {
        if let Ok(mut web_guard) = self.web_module.lock() {
            if let Some(web) = web_guard.take() {
                web.stop();
            }
        }
        self.discovery.stop();
        if let Ok(mut relay_guard) = self.relay.lock() {
            if let Some(relay) = relay_guard.take() {
                relay.stop();
            }
        }
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(rt) = guard.take() {
                rt.set_relay_candidate_source(None);
                rt.stop();
            }
        }
        let _ = self.service.exit_pairing_mode();
        log_info("win", "抛猫 Windows 应用已完成核心资源释放");
    }

    fn current_relay(&self) -> Option<Arc<RelayRuntime>> {
        self.relay.lock().ok().and_then(|g| g.clone())
    }

    fn current_runtime(&self) -> Option<Arc<LanRuntime>> {
        self.runtime.lock().ok().and_then(|g| g.clone())
    }

    pub fn app_snapshot(&self) -> AppSnapshotDto {
        let (pairing_active, remaining_dur) = self
            .service
            .pairing_mode_status()
            .unwrap_or((false, Duration::ZERO));
        if !pairing_active {
            self.discovery.stop();
        }
        let remaining_seconds = remaining_dur.as_millis().div_ceil(1000) as u64;
        let rt = self.current_runtime();
        let listen_port = rt.as_ref().map(|r| r.listen_port()).unwrap_or(0);
        let active_pairing = rt
            .as_ref()
            .map(|r| r.active_pairing_snapshot())
            .unwrap_or_default()
            .into();
        let online_devices = rt
            .as_ref()
            .map(|r| {
                r.online_peers()
                    .into_iter()
                    .map(|peer| {
                        let paths = r.peer_paths(&peer.device_id);
                        OnlinePeerDto::from_snapshot(peer, paths)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pending_file_offers = rt
            .as_ref()
            .map(|r| {
                r.pending_file_offers()
                    .into_iter()
                    .map(|offer| {
                        let total_bytes = offer
                            .files
                            .iter()
                            .fold(0u64, |acc, f| acc.saturating_add(f.size));
                        PendingFileOfferDto {
                            request_id: offer.request_id,
                            peer_id: offer.peer_id,
                            peer_name: offer.peer_name,
                            total_bytes,
                            files: offer
                                .files
                                .into_iter()
                                .map(|f| PendingOfferFileDto {
                                    file_id: f.file_id,
                                    name: f.name,
                                    size: f.size,
                                })
                                .collect(),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let identity =
            self.identity_snapshot
                .lock()
                .map(|g| g.clone())
                .unwrap_or(IdentitySnapshot {
                    status: "failed".into(),
                    device_id: None,
                    protection_level: "unknown".into(),
                    detail: "身份状态锁不可用".into(),
                });
        let default_dl = default_download_dir();
        let effective_dl = self.effective_download_dir();

        let current_relay = self.current_relay();
        let relay_status: RelayStatusDto = current_relay
            .as_ref()
            .map(|r| RelayStatusDto::from(r.status_snapshot()))
            .unwrap_or_else(|| RelayStatusDto::from(RelayStatus::default()));
        let relay_candidates: Vec<RelayCandidateDto> = current_relay
            .as_ref()
            .map(|r| {
                r.candidates_with_device_ids()
                    .into_iter()
                    .map(|(device_id, did_prefix, kind, address)| RelayCandidateDto {
                        device_id,
                        did_prefix,
                        kind,
                        address,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let relay_pairing_peers: Vec<RelayPairingPeerDto> = current_relay
            .as_ref()
            .map(|r| {
                r.pairing_peers_snapshot()
                    .into_iter()
                    .map(|(did_prefix, display_name)| RelayPairingPeerDto {
                        did_prefix,
                        display_name,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let relay_pairing_available = relay_status.pairing_available;

        AppSnapshotDto {
            protocol_major: PROTOCOL_VERSION.major,
            protocol_minor: PROTOCOL_VERSION.minor,
            listen_port,
            identity,
            pairing_mode_active: pairing_active,
            pairing_remaining_seconds: remaining_seconds,
            active_pairing,
            online_devices,
            pending_file_offers,
            relay_status,
            relay_candidates,
            relay_pairing_peers,
            relay_pairing_available,
            device_relay_pairing_candidates: rt
                .filter(|_| pairing_active)
                .map(|r| {
                    r.device_relay_pairing_candidates()
                        .into_iter()
                        .map(Into::into)
                        .collect()
                })
                .unwrap_or_default(),
            log_file_path: self.log_file_path.display().to_string(),
            default_download_dir: default_dl.display().to_string(),
            effective_download_dir: effective_dl.display().to_string(),
            login_item_status: query_login_item_status(),
            firewall_hint: firewall_hint_text(),
            history_error: self.history_error.clone(),
            total_unread: self
                .service
                .unread_summary(
                    self.current_runtime()
                        .map(|r| r.local_device_id().to_string())
                        .as_deref(),
                )
                .map(|u| u.total_unread)
                .unwrap_or(0),
        }
    }

    pub fn effective_download_dir(&self) -> PathBuf {
        let settings = self.get_settings();
        if let Some(custom) = settings.download_directory {
            let path = PathBuf::from(&custom);
            if path.is_dir() {
                return path;
            }
        }
        default_download_dir()
    }

    pub fn reset_identity(&self) -> IdentitySnapshot {
        self.discovery.stop();
        if let Ok(mut relay_guard) = self.relay.lock() {
            if let Some(prev) = relay_guard.take() {
                prev.stop();
            }
        }
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(prev) = guard.take() {
                prev.set_relay_candidate_source(None);
                prev.stop();
            }
        }
        let loaded = self.identity_store.reset_identity();
        if let Ok(mut snap) = self.identity_snapshot.lock() {
            *snap = loaded.snapshot.clone();
        }
        if let Some(signer) = loaded.signer {
            let name = resolve_display_name(&self.service);
            if let Ok(rt) =
                LanRuntime::start(Arc::clone(&self.service), signer, name, self.preferred_port)
            {
                let relay = RelayRuntime::start(
                    Arc::clone(&self.service),
                    rt.local_device_id().to_string(),
                    rt.listen_port(),
                    rt.transport_registry(),
                );
                let source: Arc<dyn RelayCandidateSource> = relay.clone();
                rt.set_relay_candidate_source(Some(source));
                if let Ok(mut relay_guard) = self.relay.lock() {
                    *relay_guard = Some(relay);
                }
                if let Ok(mut guard) = self.runtime.lock() {
                    *guard = Some(rt);
                }
            }
        }
        let _ = self.service.notify_change();
        loaded.snapshot
    }

    pub fn devices_snapshot(&self) -> Result<Vec<DeviceDto>, String> {
        let snap = self.service.device_snapshot().map_err(|e| e.to_string())?;
        let summary_map: std::collections::HashMap<_, _> = self
            .service
            .conversation_summaries()
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.device_id.clone(), s))
            .collect();
        let mut devices: Vec<DeviceDto> = snap
            .devices
            .into_iter()
            .map(|d| {
                let summary = summary_map.get(&d.id);
                DeviceDto {
                    id: d.id,
                    name: d.name,
                    note: d.note,
                    last_known_address: d.last_known_address.filter(|address| {
                        address
                            .parse::<SocketAddr>()
                            .map(|addr| !addr.ip().is_loopback() && !addr.ip().is_unspecified())
                            .unwrap_or(true)
                    }),
                    pairing_state: pairing_state_str(d.pairing_state).to_owned(),
                    pinned_at_ms: d.pinned_at.filter(|ts| *ts > 0),
                    latest_preview: summary
                        .map(|s| s.latest_preview.clone())
                        .filter(|p| !p.is_empty()),
                    latest_timestamp_ms: summary.map(|s| s.latest_timestamp_ms).unwrap_or(0),
                    latest_is_incoming: summary.map(|s| s.latest_is_incoming).unwrap_or(false),
                    incoming_count: summary.map(|s| s.incoming_count).unwrap_or(0),
                    unread_count: summary.map(|s| s.unread_count).unwrap_or(0),
                }
            })
            .collect();
        let title = |d: &DeviceDto| {
            d.note
                .as_deref()
                .map(str::trim)
                .filter(|note| !note.is_empty())
                .unwrap_or(&d.name)
                .to_owned()
        };
        devices.sort_by(|left, right| {
            let left_pinned = left.pinned_at_ms.unwrap_or(0) > 0;
            let right_pinned = right.pinned_at_ms.unwrap_or(0) > 0;
            right_pinned
                .cmp(&left_pinned)
                .then_with(|| right.latest_timestamp_ms.cmp(&left.latest_timestamp_ms))
                .then_with(|| {
                    if left_pinned && right_pinned {
                        right
                            .pinned_at_ms
                            .unwrap_or(0)
                            .cmp(&left.pinned_at_ms.unwrap_or(0))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| title(left).cmp(&title(right)))
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(devices)
    }

    pub fn set_device_pinned(&self, device_id: &str, pinned: bool) -> Result<bool, String> {
        self.service
            .set_device_pinned(device_id, pinned)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn update_device_note(
        &self,
        device_id: &str,
        note: Option<String>,
    ) -> Result<bool, String> {
        self.service
            .update_device_note(device_id, note)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn unpair_device(&self, device_id: &str) -> Result<bool, String> {
        if let Some(rt) = self.current_runtime() {
            rt.disconnect_and_unpair(device_id)
                .map_err(|e| e.to_string())?;
        } else {
            self.service
                .unpair_device(device_id)
                .map_err(|e| e.to_string())?;
        }
        Ok(true)
    }

    pub fn connect_paired(&self, device_id: &str, ip_port: Option<&str>) -> Result<bool, String> {
        let peer_id =
            parse_device_id_hex(device_id).ok_or_else(|| "设备 ID 格式无效".to_owned())?;
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网安全运行时尚未启动".to_owned())?;
        match ip_port.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                let addr: SocketAddr = explicit
                    .parse()
                    .map_err(|_| "目标地址格式无效".to_owned())?;
                rt.connect_paired(peer_id, addr)
                    .map_err(|e| e.to_string())?;
            }
            None => {
                rt.connect_paired_auto(peer_id)
                    .map_err(|_| "该设备缺少可用的已知网口地址".to_owned())?;
            }
        }
        Ok(true)
    }

    pub fn peer_paths(&self, device_id: &str) -> Result<Vec<PeerPathDto>, String> {
        if device_id.trim().is_empty() {
            return Err("设备 ID 不能为空".to_owned());
        }
        if let Some(rt) = self.current_runtime() {
            return Ok(rt
                .peer_paths(device_id)
                .into_iter()
                .map(PeerPathDto::from)
                .collect());
        }
        let endpoints = self
            .service
            .list_device_endpoints(device_id)
            .map_err(|e| e.to_string())?;
        Ok(endpoints
            .into_iter()
            .map(|ep| PeerPathDto {
                transport_kind: match ep.transport_kind {
                    dropcat_storage::EndpointTransport::Awdl => "awdl".to_owned(),
                    dropcat_storage::EndpointTransport::Lan => "lan".to_owned(),
                    dropcat_storage::EndpointTransport::Ipv6Direct => "ipv6_direct".to_owned(),
                    dropcat_storage::EndpointTransport::Relay => "relay".to_owned(),
                },
                address: ep.address,
                verified: false,
                rtt_ms: ep.last_rtt_ms.and_then(|v| u32::try_from(v).ok()),
                is_active: false,
            })
            .collect())
    }

    pub fn switch_peer_transport(
        &self,
        device_id: &str,
        transport_kind: &str,
        ip_port: &str,
    ) -> Result<bool, String> {
        let peer_id =
            parse_device_id_hex(device_id).ok_or_else(|| "设备 ID 格式无效".to_owned())?;
        let kind = TransportKind::from_str_name(transport_kind)
            .ok_or_else(|| "不支持的联通方式类型".to_owned())?;
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网安全运行时尚未启动".to_owned())?;
        rt.switch_peer_transport(peer_id, kind, ip_port)
            .map_err(|e| e.message().to_owned())?;
        Ok(true)
    }

    pub fn enter_pairing_mode(&self, duration_secs: u64) -> Result<PairingModeDto, String> {
        let (_, remaining) = self
            .service
            .enter_pairing_mode(Duration::from_secs(duration_secs))
            .map_err(|_| "配对模式时长须在 1 至 600 秒之间".to_owned())?;
        let secs = remaining.as_millis().div_ceil(1000) as u64;
        if self.enable_mdns {
            let port = self.listen_port();
            let name = resolve_display_name(&self.service);
            let did_prefix = self
                .identity_snapshot
                .lock()
                .ok()
                .and_then(|g| g.device_id.as_ref().map(|id| id.chars().take(16).collect()));
            let token = generate_session_token();
            self.discovery.start(&name, port, token, did_prefix);
        }
        self.notify_relay_refresh();
        Ok(PairingModeDto {
            active: true,
            remaining_seconds: secs,
        })
    }

    pub fn exit_pairing_mode(&self) -> Result<bool, String> {
        self.discovery.stop();
        if let Some(rt) = self.current_runtime() {
            rt.abort_active_pairing_due_to_mode_exit();
        }
        self.service
            .exit_pairing_mode()
            .map_err(|e| e.to_string())?;
        if let Some(rt) = self.current_runtime() {
            rt.refresh_device_relay_pairing();
        }
        self.notify_relay_refresh();
        Ok(true)
    }

    /// 配对模式状态变化后立即让 Relay 客户端刷新注册与配对候选。
    fn notify_relay_refresh(&self) {
        if let Some(relay) = self.current_relay() {
            relay.notify_refresh();
        }
    }

    pub fn discovered_candidates(&self) -> Vec<DiscoveredCandidateDto> {
        let active = self
            .service
            .pairing_mode_status()
            .map(|(a, _)| a)
            .unwrap_or(false);
        if !active {
            self.discovery.stop();
            return Vec::new();
        }
        self.discovery.candidates()
    }

    pub fn discovery_scan_plan(&self) -> Result<DiscoveryScanPlanDto, String> {
        let addrs = dropcat_core::network_info::network_addresses().map_err(|e| e.to_string())?;
        let schedule = build_discovery_scan_schedule(&addrs, &DiscoveryScanBudget::default())
            .map_err(|e| e.to_string())?;
        Ok(DiscoveryScanPlanDto {
            interfaces: schedule
                .interfaces
                .into_iter()
                .map(|i| DiscoveryInterfaceDto {
                    interface_name: i.interface_name,
                    local_ip: i.local_address.to_string(),
                    original_prefix: i.original_prefix,
                    effective_prefix: i.effective_prefix,
                    subnet_restricted: i.subnet_restricted,
                    planned_count: i.planned_count as u32,
                    dropped_by_budget: i.dropped_by_budget as u32,
                })
                .collect(),
            total_targets: schedule.targets.len() as u32,
            skipped_interfaces: schedule.skipped_interfaces as u32,
            max_concurrency: schedule.budget.max_concurrency as u32,
            max_probes_per_second: schedule.budget.max_probes_per_second as u32,
        })
    }

    pub fn connect_pairing(&self, host: &str, port: u16) -> Result<bool, String> {
        let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
        if clean_host.is_empty() || port == 0 {
            return Err("请输入有效的 IP 地址和端口（1–65535）。".into());
        }
        let ip: IpAddr = clean_host
            .parse()
            .map_err(|_| "请输入有效的 IPv4 或 IPv6 地址（不支持未经验证的域名）。".to_owned())?;
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网安全运行时尚未启动，请检查设备身份状态。".to_owned())?;
        if !self.service.is_pairing_mode_active_now() {
            return Err("请先开启配对模式后再发起首次配对。".into());
        }
        // 多网口本机自配对拦截：任何指向本机网口 IP + 本机监听端口的地址直接拒绝。
        let listen_port = rt.listen_port();
        if listen_port > 0 && port == listen_port {
            let local_ips = collect_local_ips();
            let norm = normalize_ip(&ip.to_string());
            if ip.is_loopback() || ip.is_unspecified() || local_ips.contains(&norm) {
                log_warn(
                    "pairing",
                    format!("已拦截指向本机监听端口的自配对请求：{ip}:{port}"),
                );
                return Err(format!(
                    "该地址指向本机设备（{ip}:{port}），不能与自己配对。"
                ));
            }
        }
        rt.connect_pairing(SocketAddr::new(ip, port))
            .map_err(|_| "无法发起配对连接（当前可能已有配对正在进行）。".to_owned())?;
        Ok(true)
    }

    pub fn connect_pairing_via_relay(&self, did_prefix: &str) -> Result<bool, String> {
        if dropcat_relay_proto::validate_did_prefix(did_prefix).is_err() {
            return Err("配对候选前缀无效。".into());
        }
        let relay = self
            .current_relay()
            .ok_or_else(|| "中继尚未连接，无法发起中继配对。".to_owned())?;
        if !relay.status_snapshot().pairing_available {
            return Err("当前 Relay 服务端不支持配对或尚未连接。".into());
        }
        if !relay
            .pairing_peers_snapshot()
            .iter()
            .any(|(prefix, _)| prefix == did_prefix)
        {
            return Err("该设备已不在中继配对候选列表中，请刷新后重试。".into());
        }
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网安全运行时尚未启动。".to_owned())?;
        rt.connect_pairing_via_relay(did_prefix)
            .map_err(|_| "无法经中继发起配对（未处于配对模式或已有配对在进行）。".to_owned())?;
        Ok(true)
    }

    pub fn connect_pairing_via_device_relay(
        &self,
        via: &str,
        peer: &str,
        window: &str,
    ) -> Result<bool, String> {
        let candidate = DeviceRelayPairingCandidate {
            via: parse_device_id_hex(via).ok_or("中继设备 ID 无效。")?,
            peer: parse_device_id_hex(peer).ok_or("配对候选设备 ID 无效。")?,
            window: window.parse().map_err(|_| "配对窗口标识无效。")?,
            display_name: None,
        };
        let rt = self
            .current_runtime()
            .ok_or("局域网安全运行时尚未启动。")?;
        rt.connect_pairing_via_device_relay(candidate)
            .map_err(|_| "无法经设备中继发起配对，请确认双方仍处于配对模式且候选可用。")?;
        Ok(true)
    }

    pub fn confirm_pairing(&self, attempt_id: u64) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动".to_owned())?;
        rt.confirm_active_pairing(attempt_id)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn reject_pairing(&self, attempt_id: u64) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动".to_owned())?;
        rt.reject_active_pairing(attempt_id)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn clear_pairing(&self) -> bool {
        if let Some(rt) = self.current_runtime() {
            rt.clear_finished_pairing_snapshot();
        }
        true
    }

    pub fn messages_list(&self, peer_id: &str) -> Result<Vec<ChatMessageDto>, String> {
        let (msgs, _) = self
            .service
            .messages_for_peer(peer_id)
            .map_err(|e| e.to_string())?;
        Ok(msgs
            .into_iter()
            .map(|message| chat_message_dto(&self.service, peer_id, message))
            .collect())
    }

    pub fn timeline_page(
        &self,
        peer_id: &str,
        mode: &str,
        before: Option<TimelineCursorDto>,
        limit: usize,
    ) -> Result<TimelinePageDto, String> {
        let query = match mode {
            "latest" => TimelineQuery::Latest,
            "before" | "after" | "from" => {
                let before = before.ok_or_else(|| "缺少时间线游标。".to_owned())?;
                let kind = match before.kind.as_str() {
                    "message" => dropcat_storage::TimelineKind::Message,
                    "file" => dropcat_storage::TimelineKind::File,
                    _ => return Err("时间线游标类型无效。".into()),
                };
                let cursor = dropcat_storage::TimelineCursor {
                    created_at: before.created_at_ms,
                    kind,
                    id: before.id,
                };
                if mode == "before" {
                    TimelineQuery::Before(cursor)
                } else if mode == "from" {
                    TimelineQuery::From(cursor)
                } else {
                    TimelineQuery::After(cursor)
                }
            }
            _ => return Err("时间线分页模式无效。".into()),
        };
        let page = self
            .service
            .timeline_page_for_peer(peer_id, &query, limit)
            .map_err(|e| e.to_string())?;
        let items = page
            .items
            .into_iter()
            .map(|item| match item {
                TimelineItem::Message(message) => {
                    TimelineItemDto::Message(chat_message_dto(&self.service, peer_id, message))
                }
                TimelineItem::File(file) => TimelineItemDto::File(file_transfer_dto(file)),
            })
            .collect();
        Ok(TimelinePageDto {
            items,
            has_more: page.has_more,
            sequence: page.sequence.0,
        })
    }

    pub fn mark_conversation_read(
        &self,
        peer_id: &str,
        cursor: Option<TimelineCursorDto>,
    ) -> Result<bool, String> {
        let stored_cursor = match cursor {
            Some(c) => {
                let kind = match c.kind.as_str() {
                    "message" => StoredTimelineKind::Message,
                    "file" => StoredTimelineKind::File,
                    _ => return Err("已读游标类型无效。".into()),
                };
                Some(StoredTimelineCursor {
                    created_at: c.created_at_ms,
                    kind,
                    id: c.id,
                })
            }
            None => None,
        };
        if let Some(rt) = self.current_runtime() {
            rt.mark_conversation_read_through(peer_id, stored_cursor.as_ref())
                .map_err(|e| e.to_string())?;
        } else {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            self.service
                .mark_conversation_read_through(peer_id, stored_cursor.as_ref(), now_ms)
                .map_err(|e| e.to_string())?;
        }
        Ok(true)
    }

    pub fn group_request(&self, request: dropcat_core::service::GroupRequest) -> Result<serde_json::Value, String> {
        let runtime = self.current_runtime();
        self.service.group_request(runtime.as_deref(), request).map_err(|e| e.to_string())
    }

    pub fn send_message(&self, peer_id: &str, text: &str, format: ChatFormat) -> Result<String, String> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("消息内容不能为空。".into());
        }
        let (body, format) = match format {
            ChatFormat::Plain => (std::borrow::Cow::Borrowed(trimmed), StoredMessageFormat::Plain),
            ChatFormat::Markdown => (dropcat_core::wire::normalize_markdown_source(text), StoredMessageFormat::Markdown),
        };
        if body.len() > dropcat_core::wire::MAX_MESSAGE_TEXT_BYTES {
            return Err("消息不能超过 32 KiB。".into());
        }
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.send_message_with_format(peer_id, &body, format)
            .map_err(|_| "对方当前离线或未完成认证，无法发送消息（不提供离线队列）。".to_owned())
    }

    pub fn send_sticker(&self, peer_id: &str, hash_hex: &str) -> Result<String, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.send_sticker_message(peer_id, hash_hex).map_err(|_| {
            "无法发送表情，请确认对方在线且该表情属于本地表情库。".to_owned()
        })
    }

    pub fn sticker_thumb_data_url(&self, hash_hex: &str) -> Result<String, String> {
        let bytes = self
            .service
            .sticker_thumb_bytes(hash_hex)
            .map_err(|_| "无法生成表情缩略图。".to_owned())?;
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
        Ok(format!("data:image/png;base64,{encoded}"))
    }

    pub fn sticker_packs(&self) -> Result<Vec<StickerPackDto>, String> {
        let packs = self.service.sticker_packs().map_err(|e| e.to_string())?;
        Ok(packs.into_iter().map(sticker_pack_dto).collect())
    }

    pub fn import_sticker_pack(&self, path: &str, is_zip: bool) -> Result<Vec<StickerPackDto>, String> {
        let source = std::path::Path::new(path);
        let result = if is_zip {
            self.service.import_sticker_pack_zip(source)
        } else {
            self.service.import_sticker_pack_dir(source)
        };
        result.map_err(|_| "表情包导入失败：请确认文件为 GIF/APNG/WebP、单张不超过 30 MiB 且路径安全。".to_owned())?;
        self.sticker_packs()
    }

    pub fn delete_sticker_pack(&self, pack_id: &str) -> Result<Vec<StickerPackDto>, String> {
        self.service
            .delete_sticker_pack(pack_id)
            .map_err(|_| "无法删除该表情包。".to_owned())?;
        self.sticker_packs()
    }

    pub fn add_sticker_to_pack(
        &self,
        hash_hex: &str,
        pack_id: Option<&str>,
        pack_name: Option<&str>,
        title: Option<&str>,
    ) -> Result<Vec<StickerPackDto>, String> {
        self.service
            .add_received_sticker_to_pack(pack_id, pack_name, hash_hex, title)
            .map_err(|_| "无法将表情添加到表情库。".to_owned())?;
        self.sticker_packs()
    }

    pub fn retry_message(&self, peer_id: &str, message_id: &str) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.retry_text_message(peer_id, message_id).map_err(|_| {
            "消息重试失败，请确认对方在线且该消息处于失败或结果未知状态。".to_owned()
        })?;
        Ok(true)
    }

    pub fn recall_message(&self, peer_id: &str, message_id: &str) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.recall_message(peer_id, message_id).map_err(|_| {
            "无法撤回该消息；仅已送达的文本消息可撤回，且对端版本需支持撤回。".to_owned()
        })?;
        Ok(true)
    }

    pub fn recall_file(&self, peer_id: &str, file_id: &str) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.recall_file(peer_id, file_id).map_err(|_| {
            "无法撤回：普通文件已被对方接收并保存，或对端版本不支持撤回。".to_owned()
        })?;
        Ok(true)
    }

    pub fn clear_history(&self, peer_id: &str) -> Result<bool, String> {
        self.service
            .clear_peer_history(peer_id)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// 清除未配对设备的会话（全部历史）并从设备列表移除该设备。
    pub fn clear_session(&self, peer_id: &str) -> Result<bool, String> {
        self.service
            .clear_peer_session(peer_id)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn files_list(&self, peer_id: &str) -> Result<Vec<FileTransferDto>, String> {
        let (files, _) = self
            .service
            .files_for_peer(peer_id)
            .map_err(|e| e.to_string())?;
        Ok(files
            .into_iter()
            .map(file_transfer_dto)
            .collect())
    }

    pub fn send_files(&self, peer_id: &str, paths: Vec<String>) -> Result<String, String> {
        if paths.is_empty() {
            return Err("请选择至少一个普通文件。".into());
        }
        let mut path_bufs = Vec::with_capacity(paths.len());
        for raw in paths {
            let pb = PathBuf::from(&raw);
            if pb.is_dir() {
                let name = pb.file_name().and_then(|n| n.to_str()).unwrap_or(&raw);
                return Err(format!("不支持传输文件夹（“{name}”），请选择普通文件。"));
            }
            path_bufs.push(pb);
        }
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.send_files(peer_id, path_bufs).map_err(|err| match err {
            dropcat_core::CoreError::RelayFileTooLarge => {
                "文件超过中继小文件上限（200 MB），请改用直连、AWDL 或有线后再试。".to_owned()
            }
            _ => "无法发起文件传输请求，请确认所选均为普通文件且对方在线。".to_owned(),
        })
    }

    pub fn send_images(&self, peer_id: &str, paths: Vec<String>) -> Result<String, String> {
        if paths.is_empty() {
            return Err("请选择至少一张图片。".into());
        }
        let mut path_bufs = Vec::with_capacity(paths.len());
        for raw in paths {
            let pb = PathBuf::from(&raw);
            if pb.is_dir() {
                return Err("图片消息不支持文件夹。".into());
            }
            path_bufs.push(pb);
        }
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.send_images(peer_id, path_bufs).map_err(|err| match err {
            dropcat_core::CoreError::RelayFileTooLarge => {
                "图片超过中继小文件上限（200 MB），请改用直连或有线后再试。".to_owned()
            }
            _ => "无法发送图片，请确认文件为支持的图片格式且对方在线。".to_owned(),
        })
    }

    pub fn accept_file_offer(
        &self,
        request_id: &str,
        save_dir: Option<&str>,
    ) -> Result<bool, String> {
        let dir = match save_dir.map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom) => PathBuf::from(custom),
            None => self.effective_download_dir(),
        };
        std::fs::create_dir_all(&dir).map_err(|e| format!("无法准备保存目录：{e}"))?;
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.accept_file_offer(request_id, &dir).map_err(|_| {
            "接受文件请求失败（可能磁盘空间不足、目录不可写或发送端已离线）。".to_owned()
        })?;
        Ok(true)
    }

    pub fn reject_file_offer(&self, request_id: &str) -> Result<bool, String> {
        let rt = self
            .current_runtime()
            .ok_or_else(|| "局域网运行时未启动。".to_owned())?;
        rt.reject_file_offer(request_id)
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn get_settings(&self) -> SettingsDto {
        self.service
            .with_storage(|s| s.settings(), false)
            .map(|(settings, _)| SettingsDto::from(settings))
            .unwrap_or_else(|_| SettingsDto::from(StoredSettings::default()))
    }

    pub fn save_settings(&self, settings: SettingsDto) -> Result<bool, String> {
        let existing = self
            .service
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let mut stored = StoredSettings::from(settings);
        // Web transport config is managed through `update_web_config` so general
        // settings saves never accidentally reset active Web server settings.
        stored.web_enabled = existing.web_enabled;
        stored.web_port = existing.web_port;
        stored.web_tls_mode = existing.web_tls_mode;
        stored.web_tls_cert_path = existing.web_tls_cert_path;
        stored.web_tls_key_path = existing.web_tls_key_path;
        let custom_name = stored.device_name.clone();
        let relay_enabled = stored.relay_enabled;
        let relay_url = stored.relay_url.clone();
        self.service
            .with_storage(|s| s.save_settings(&stored), true)
            .map_err(|e| format!("保存设置失败：{e}"))?;
        if let Some(rt) = self.current_runtime() {
            let effective = custom_name.unwrap_or_else(|| resolve_display_name(&self.service));
            rt.set_display_name(effective);
        }
        if let Some(relay) = self.current_relay() {
            relay.configure(relay_enabled, relay_url);
        }
        Ok(true)
    }

    pub fn get_device_relay_settings(&self) -> Result<DeviceRelaySettingsDto, String> {
        let result = self.service.device_relay_settings();
        if result.is_err() {
            if let Some(runtime) = self.current_runtime() {
                runtime.refresh_device_relay_authorization();
            }
        }
        result
            .map(Into::into)
            .map_err(|e| format!("读取设备中继设置失败：{e}"))
    }

    pub fn update_device_relay_settings(
        &self,
        enabled: Option<bool>,
        mark_intro_seen: bool,
    ) -> Result<DeviceRelaySettingsDto, String> {
        let result = self.service.update_device_relay_settings(enabled, mark_intro_seen);
        if let Some(runtime) = self.current_runtime() {
            runtime.refresh_device_relay_authorization();
        }
        result
            .map(|(settings, _)| settings.into())
            .map_err(|e| format!("保存设备中继设置失败：{e}"))
    }

    pub fn test_relay_connection(&self, relay_url: String) -> RelayTestResultDto {
        let (result, detail) = test_relay_connection_core(&relay_url);
        let message = match result {
            RelayTestResult::Ok => "连接成功，TLS 证书有效".to_owned(),
            RelayTestResult::Unreachable => "无法连接中继服务器，请检查域名、端口与网络".to_owned(),
            RelayTestResult::TlsError => {
                "TLS 证书校验失败，请确认服务端证书受系统信任且与域名匹配".to_owned()
            }
            RelayTestResult::VersionMismatch => {
                "Relay 协议版本不匹配，请升级客户端或服务端".to_owned()
            }
            RelayTestResult::InvalidUrl => {
                "中继地址格式无效（公网地址须使用 wss://，不能含查询参数）".to_owned()
            }
            RelayTestResult::RateLimited => "服务端连接数或速率达到上限，请稍后再试".to_owned(),
            RelayTestResult::ProtocolError => {
                if detail.is_empty() {
                    "中继握手失败".to_owned()
                } else {
                    format!("中继握手失败：{detail}")
                }
            }
        };
        RelayTestResultDto {
            ok: result == RelayTestResult::Ok,
            code: result.as_str().to_owned(),
            message,
        }
    }

    pub fn set_launch_at_login(&self, enabled: bool) -> Result<LoginItemStatusDto, String> {
        let status = set_login_item_enabled(enabled);
        let mut settings = self.get_settings();
        settings.launch_at_login = status.state == "enabled";
        self.save_settings(settings)?;
        Ok(status)
    }

    #[allow(dead_code)]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

fn resolve_display_name(service: &CoreService) -> String {
    if let Ok((settings, _)) = service.with_storage(|s| s.settings(), false) {
        if let Some(custom) = settings.device_name {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    dropcat_core::network_info::system_hostname()
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "抛猫 Windows".into())
}

/// 历史库启动决策：缺失/明文库在无密钥时先生成并保存密钥；加密库缺少密钥
/// 时返回错误而不是生成新密钥覆盖。明文库的拆分迁移由 `CoreService::open` 完成。
fn open_history_service(
    db_path: &Path,
    key_store: &WindowsDatabaseKeyStore,
) -> Result<CoreService, String> {
    let status = dropcat_storage::database_status(db_path)
        .map_err(|err| format!("无法检查本地历史数据库：{err}"))?;
    let key = match status {
        DatabaseStatus::Missing | DatabaseStatus::Plaintext => match key_store.load() {
            DatabaseKeyLoad::Loaded(key) => key,
            DatabaseKeyLoad::Missing => {
                let key =
                    DatabaseKey::generate().map_err(|err| format!("无法生成历史数据库密钥：{err}"))?;
                key_store.save(&key)?;
                key
            }
            DatabaseKeyLoad::Unavailable(message) => return Err(message),
        },
        DatabaseStatus::Encrypted => match key_store.load() {
            DatabaseKeyLoad::Loaded(key) => key,
            DatabaseKeyLoad::Missing => {
                return Err(
                    "本地历史记录已加密，但数据库密钥不可用。已阻止自动重建，请重置本地历史或恢复密钥。"
                        .into(),
                )
            }
            DatabaseKeyLoad::Unavailable(message) => return Err(message),
        },
    };
    CoreService::open(db_path, &key).map_err(history_open_error)
}

fn history_open_error(error: dropcat_storage::Error) -> String {
    use dropcat_storage::Error as StorageError;
    match error {
        StorageError::DecryptionFailed => {
            "本地历史记录无法解密：数据库密钥不匹配或数据已损坏。".into()
        }
        StorageError::UnsupportedVersion { .. } => {
            "本地历史记录由更新版本的应用创建，当前版本无法读取。".into()
        }
        StorageError::Io(err) => format!("无法读取本地历史数据库：{err}"),
        StorageError::IoContext {
            operation,
            path,
            source,
        } => format!(
            "本地历史数据库{operation}失败（{}）：{source}",
            path.display()
        ),
        StorageError::Sqlite(err) => format!("无法打开本地历史数据库：{err}"),
        other => format!("无法打开本地历史数据库：{other}"),
    }
}

fn apply_pending_history_reset(
    data_dir: &Path,
    key_store: &WindowsDatabaseKeyStore,
) -> Result<(), String> {
    let marker = data_dir.join("reset-history.requested");
    if !marker.exists() {
        return Ok(());
    }
    let db_path = data_dir.join("history.sqlite");
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let path = PathBuf::from(format!("{}{}", db_path.display(), suffix));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("无法删除本地历史数据库：{err}")),
        }
    }
    key_store.delete()?;
    fs::remove_file(&marker).map_err(|err| format!("无法清理重置标记：{err}"))?;
    log_info("win", "已按用户请求重置加密历史库（设备与配对记录保留）");
    Ok(())
}

fn parse_device_id_hex(hex: &str) -> Option<DeviceId> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        bytes[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(DeviceId::from_fingerprint(bytes))
}

fn generate_session_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{:016x}",
        (nanos as u64) ^ (std::process::id() as u64).rotate_left(17)
    )
}

fn pairing_state_str(state: PairingState) -> &'static str {
    match state {
        PairingState::None => "none",
        PairingState::PendingConfirmation => "pending_confirmation",
        PairingState::CommitUncertain => "commit_uncertain",
        PairingState::Available => "available",
    }
}

fn direction_str(direction: StoredDirection) -> &'static str {
    match direction {
        StoredDirection::Incoming => "incoming",
        StoredDirection::Outgoing => "outgoing",
    }
}

fn chat_message_dto(service: &CoreService, peer_id: &str, m: StoredMessage) -> ChatMessageDto {
    let sticker = service
        .sticker_message_info_for_peer(peer_id, &m.id)
        .ok()
        .flatten()
        .map(|info| StickerMessageDto {
            hash: info.hash,
            mime: info.mime,
            byte_size: info.byte_size,
            pack_kind: match info.pack_kind {
                dropcat_storage::StickerPackKind::Builtin => "builtin".to_owned(),
                dropcat_storage::StickerPackKind::Custom => "custom".to_owned(),
            },
            pack_name: info.pack_name,
            title: info.title,
            asset_state: match info.asset_state {
                dropcat_storage::StickerAssetState::Missing => "missing".to_owned(),
                dropcat_storage::StickerAssetState::Pending => "pending".to_owned(),
                dropcat_storage::StickerAssetState::Available => "available".to_owned(),
            },
            thumb_path: info.thumb_path,
            original_path: info.original_path,
        });
    ChatMessageDto {
        markdown: service.message_markdown(&m),
        sender_id: m.sender_id,
        message_id: m.id,
        direction: direction_str(m.direction).to_owned(),
        text: m.text,
        format: match m.format {
            StoredMessageFormat::Plain => ChatFormat::Plain,
            StoredMessageFormat::Markdown => ChatFormat::Markdown,
        },
        sticker,
        status: message_status_str(m.status).to_owned(),
        created_at_ms: m.created_at,
        recalled_at_ms: m.recalled_at,
        read_at_ms: m.read_at,
    }
}

fn sticker_pack_dto(pack: dropcat_core::service::StickerPackView) -> StickerPackDto {
    StickerPackDto {
        id: pack.id,
        name: pack.name,
        author: pack.author,
        builtin: pack.builtin,
        version: pack.version,
        cover_hash: pack.cover_hash,
        entries: pack
            .entries
            .into_iter()
            .map(|entry| StickerEntryDto {
                hash: entry.hash,
                mime: entry.mime,
                byte_size: entry.byte_size,
                title: entry.title,
                thumb_path: entry.thumb_path,
                original_path: entry.original_path,
            })
            .collect(),
    }
}

fn file_transfer_dto(f: FileTransferRecord) -> FileTransferDto {
    let status = if f.is_waiting_for_resume() { "waiting_for_resume" } else { transfer_status_str(f.status) };
    let error = f.display_error().map(str::to_owned);
    FileTransferDto {
        file_id: f.file_id,
        request_id: f.request_id,
        direction: direction_str(f.direction).to_owned(),
        kind: file_kind_str(f.kind).to_owned(),
        name: f.name,
        total_bytes: f.size,
        transferred_bytes: f.bytes_transferred,
        status: status.to_owned(),
        local_path: f.local_path,
        digest: f.digest,
        error,
        created_at_ms: f.created_at,
        recalled_at_ms: f.recalled_at,
        read_at_ms: f.read_at,
    }
}

fn message_status_str(status: StoredMessageStatus) -> &'static str {
    match status {
        StoredMessageStatus::Pending => "pending",
        StoredMessageStatus::Acknowledged => "acknowledged",
        StoredMessageStatus::Failed => "failed",
        StoredMessageStatus::Unknown => "unknown",
        StoredMessageStatus::Received => "received",
    }
}

fn transfer_status_str(status: StoredTransferStatus) -> &'static str {
    match status {
        StoredTransferStatus::Pending => "pending",
        StoredTransferStatus::Accepted => "accepted",
        StoredTransferStatus::Transferring => "transferring",
        StoredTransferStatus::Completed => "completed",
        StoredTransferStatus::Failed => "failed",
        StoredTransferStatus::Rejected => "rejected",
    }
}

fn file_kind_str(kind: StoredFileKind) -> &'static str {
    match kind {
        StoredFileKind::File => "file",
        StoredFileKind::Image => "image",
    }
}

struct WindowsWebBridge(Arc<AppState>);

impl RuntimeAccess for WindowsWebBridge {
    fn service(&self) -> Arc<CoreService> {
        Arc::clone(&self.0.service)
    }

    fn runtime(&self) -> Option<Arc<LanRuntime>> {
        self.0.current_runtime()
    }

    fn relay(&self) -> Option<Arc<RelayRuntime>> {
        self.0.current_relay()
    }
}

impl PlatformHostHooks for WindowsWebBridge {
    fn identity_snapshot(&self) -> HostIdentitySnapshot {
        let snap = self
            .0
            .identity_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or(IdentitySnapshot {
                status: "failed".into(),
                device_id: None,
                protection_level: "unknown".into(),
                detail: "身份状态锁不可用".into(),
            });
        HostIdentitySnapshot {
            status: snap.status,
            device_id: snap.device_id,
            protection_level: snap.protection_level,
            detail: snap.detail,
        }
    }

    fn data_dir(&self) -> PathBuf {
        self.0.data_dir.clone()
    }

    fn default_download_dir(&self) -> PathBuf {
        default_download_dir()
    }

    fn effective_download_dir(&self) -> PathBuf {
        self.0.effective_download_dir()
    }

    fn log_file_path(&self) -> PathBuf {
        self.0.log_file_path.clone()
    }

    fn history_error(&self) -> Option<String> {
        self.0.history_error.clone()
    }

    fn login_item_status(&self) -> HostLoginItemStatus {
        let s = query_login_item_status();
        HostLoginItemStatus {
            state: s.state,
            label: s.label,
        }
    }

    fn firewall_hint(&self) -> String {
        firewall_hint_text()
    }

    fn discovered_candidates(&self) -> Vec<HostDiscoveredCandidate> {
        self.0
            .discovered_candidates()
            .into_iter()
            .map(|c| HostDiscoveredCandidate {
                id: c.id,
                display_name: c.display_name,
                interface_description: c.interface_description,
                address: c.address,
                port: c.port,
                source: c.source,
                device_id_prefix: c.device_id_prefix,
            })
            .collect()
    }

    fn discovery_scan_plan(&self) -> Result<serde_json::Value, String> {
        let plan = self.0.discovery_scan_plan()?;
        serde_json::to_value(plan).map_err(|e| e.to_string())
    }

    fn on_pairing_mode_changed(&self, active: bool, listen_port: u16) {
        if active {
            if self.0.enable_mdns {
                let name = resolve_display_name(&self.0.service);
                let did_prefix = self
                    .0
                    .identity_snapshot
                    .lock()
                    .ok()
                    .and_then(|g| g.device_id.as_ref().map(|id| id.chars().take(16).collect()));
                let token = generate_session_token();
                self.0.discovery.start(&name, listen_port, token, did_prefix);
            }
        } else {
            self.0.discovery.stop();
        }
        self.0.notify_discovery_changed();
    }

    fn connect_pairing_override(&self, host: &str, port: u16) -> Option<Result<bool, String>> {
        Some(self.0.connect_pairing(host, port))
    }

    fn reset_identity(&self) -> Result<HostIdentitySnapshot, String> {
        let snap = self.0.reset_identity();
        Ok(HostIdentitySnapshot {
            status: snap.status,
            device_id: snap.device_id,
            protection_level: snap.protection_level,
            detail: snap.detail,
        })
    }
}

fn default_web_static_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [dir.join("web-ui"), dir.join("resources").join("web-ui")] {
                if candidate.join("index.html").is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("dist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::HostDevProtectionBackend;
    use std::time::Instant;

    fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        cond()
    }

    #[test]
    fn windows_device_avatar_import_survives_restart_and_reset() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().unwrap();
        let start = || AppState::initialize_with(
            dir.path().to_path_buf(), Arc::new(HostDevProtectionBackend), 0, false,
        ).unwrap();
        let avatar = include_bytes!("../../../../crates/dropcat-core/tests/fixtures/sample.gif");
        let gif = dir.path().join("avatar.gif");
        fs::write(&gif, avatar).unwrap();
        let jpeg = dir.path().join("avatar.jpg");
        image::RgbImage::from_pixel(600, 400, image::Rgb([200, 100, 50])).save(&jpeg).unwrap();

        let app = start();
        assert!(app.device_avatars(None).unwrap().unwrap().local.is_none());
        app.set_device_avatar(Some(&jpeg)).unwrap();
        let png = app.device_avatars(None).unwrap().unwrap().local.unwrap();
        let data = base64::engine::general_purpose::STANDARD.decode(png.strip_prefix("data:image/png;base64,").unwrap()).unwrap();
        let decoded = image::load_from_memory(&data).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (256, 171));
        app.set_device_avatar(Some(&gif)).unwrap();
        let expected = format!("data:image/gif;base64,{}", base64::engine::general_purpose::STANDARD.encode(avatar));
        let snapshot = app.device_avatars(None).unwrap().unwrap();
        assert_eq!(snapshot.local.as_deref(), Some(expected.as_str()));

        fs::write(&gif, b"GIF89a truncated").unwrap();
        assert!(app.set_device_avatar(Some(&gif)).unwrap_err().contains("头像无效"));
        fs::write(&gif, vec![0; dropcat_storage::MAX_DEVICE_AVATAR_BYTES + 1]).unwrap();
        assert!(app.set_device_avatar(Some(&gif)).unwrap_err().contains("256 KiB"));
        assert!(app.device_avatars(Some(&snapshot.revision)).unwrap().is_none());
        app.shutdown();
        drop(app);

        let app = start();
        assert_eq!(app.device_avatars(None).unwrap().unwrap().local.as_deref(), Some(expected.as_str()));
        app.set_device_avatar(None).unwrap();
        app.shutdown();
        drop(app);
        let reset = start();
        assert!(reset.device_avatars(None).unwrap().unwrap().local.is_none());
        reset.shutdown();
    }

    #[test]
    fn device_relay_intro_and_disable_are_persisted_independently_of_public_relay() {
        let dir = tempfile::tempdir().unwrap();
        let start = || {
            AppState::initialize_with(
                dir.path().to_path_buf(),
                Arc::new(HostDevProtectionBackend),
                0,
                false,
            )
            .unwrap()
        };
        let app = start();
        let initial = app.get_device_relay_settings().unwrap();
        assert!(initial.enabled);
        assert!(!initial.intro_seen);
        assert!(!app.service.can_forward_device_relay());

        let public = app.get_settings();
        let db = rusqlite::Connection::open(dir.path().join("devices.sqlite")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER deny_intro BEFORE UPDATE ON device_relay_settings
             BEGIN SELECT RAISE(ABORT, 'write blocked'); END;",
        )
        .unwrap();
        assert!(app.update_device_relay_settings(None, true).is_err());
        assert!(!app.service.can_forward_device_relay());
        assert!(!app.get_device_relay_settings().unwrap().intro_seen);
        db.execute_batch("DROP TRIGGER deny_intro").unwrap();
        drop(db);

        assert!(app.update_device_relay_settings(None, true).unwrap().intro_seen);
        assert!(app.service.can_forward_device_relay());
        assert!(!app.update_device_relay_settings(Some(false), false).unwrap().enabled);
        assert!(!app.service.can_forward_device_relay());
        app.shutdown();
        drop(app);

        let restarted = start();
        let persisted = restarted.get_device_relay_settings().unwrap();
        assert!(persisted.intro_seen);
        assert!(!persisted.enabled);
        assert!(!restarted.service.can_forward_device_relay());
        assert_eq!(restarted.get_settings().relay_enabled, public.relay_enabled);
        assert_eq!(restarted.get_settings().relay_url, public.relay_url);
        restarted.shutdown();
    }

    #[test]
    fn device_relay_pairing_window_round_trips_as_a_string() {
        let via = DeviceId::from_fingerprint([1; 32]);
        let peer = DeviceId::from_fingerprint([2; 32]);
        let dto = DeviceRelayPairingCandidateDto::from(DeviceRelayPairingCandidate {
            via,
            peer,
            window: u64::MAX,
            display_name: Some("目标 Mac".into()),
        });
        assert_eq!(dto.display_name.as_deref(), Some("目标 Mac"));
        assert_eq!(dto.window, "18446744073709551615");
        assert_eq!(dto.window.parse::<u64>().unwrap(), u64::MAX);
        assert_eq!(parse_device_id_hex(&dto.via), Some(via));
        assert_eq!(parse_device_id_hex(&dto.peer), Some(peer));
    }

    #[test]
    fn windows_two_instances_pair_message_transfer_files_block_self_and_auto_reconnect() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dl_b = dir_b.path().join("downloads");
        std::fs::create_dir(&dl_b).unwrap();

        let state_a = AppState::initialize_with(
            dir_a.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        let state_b = AppState::initialize_with(
            dir_b.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();

        let snap_a0 = state_a.app_snapshot();
        let snap_b0 = state_b.app_snapshot();
        assert_eq!(snap_a0.identity.status, "ready");
        assert_eq!(snap_b0.identity.status, "ready");
        let id_a = snap_a0.identity.device_id.clone().unwrap();
        let id_b = snap_b0.identity.device_id.clone().unwrap();
        assert_ne!(id_a, id_b);

        // 1. 开启配对模式并拦截自连（127.0.0.1 及本机非回环网口）
        state_a.enter_pairing_mode(60).unwrap();
        state_b.enter_pairing_mode(60).unwrap();
        assert!(state_a
            .connect_pairing("127.0.0.1", state_a.listen_port())
            .is_err());

        // 2. 真实双向 TLS 1.3 + SAS 配对
        state_a
            .connect_pairing("127.0.0.1", state_b.listen_port())
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_a.app_snapshot().active_pairing.phase == 2
                && state_b.app_snapshot().active_pairing.phase == 2
        }));
        let p_a = state_a.app_snapshot().active_pairing;
        let p_b = state_b.app_snapshot().active_pairing;
        assert_eq!(p_a.sas_code, p_b.sas_code);
        state_a.confirm_pairing(p_a.attempt_id).unwrap();
        state_b.confirm_pairing(p_b.attempt_id).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_a.app_snapshot().online_devices.len() == 1
                && state_b.app_snapshot().online_devices.len() == 1
        }));

        let avatar_path = dir_a.path().join("avatar.gif");
        let gif = include_bytes!("../../../../crates/dropcat-core/tests/fixtures/sample.gif");
        fs::write(&avatar_path, gif).unwrap();
        state_a.set_device_avatar(Some(&avatar_path)).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_b.service.device_avatars().unwrap().iter().any(|a| {
                a.device_id.as_deref() == Some(id_a.as_str()) && a.data == gif
            })
        }));
        state_a.set_device_avatar(None).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_b.device_avatars(None).unwrap().unwrap().peers.is_empty()
        }));

        // 3. 加密消息收发与确认
        let msg_id = state_a.send_message(&id_b, "你好，抛猫 Windows！", ChatFormat::Plain).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            state_a
                .messages_list(&id_b)
                .unwrap()
                .iter()
                .any(|m| m.message_id == msg_id && m.status == "acknowledged")
                && state_b
                    .messages_list(&id_a)
                    .unwrap()
                    .iter()
                    .any(|m| m.message_id == msg_id && m.status == "received")
        }));

        let markdown = state_a.send_message(&id_b, "    中文 code\n\n**bold**\0  \n", ChatFormat::Markdown).unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            state_b.timeline_page(&id_a, "latest", None, 20).unwrap().items.iter().any(|item| {
                matches!(item, TimelineItemDto::Message(m) if m.message_id == markdown
                    && m.format == ChatFormat::Markdown && m.text == "    中文 code\n\n**bold**�  \n"
                    && matches!(m.markdown.as_deref(), Some([dropcat_core::markdown::Node::CodeBlock { .. }, dropcat_core::markdown::Node::Paragraph { children }])
                        if matches!(children.first(), Some(dropcat_core::markdown::Node::Strong { .. }))))
            })
        }));
        assert_eq!(state_a.send_message(&id_b, &"字".repeat(11_000), ChatFormat::Markdown).unwrap_err(), "消息不能超过 32 KiB。");

        // Assert the serialized contract that WebView2 receives, not just the Rust DTO.
        use tauri::ipc::{InvokeResponseBody, IpcResponse};
        let page = state_b.timeline_page(&id_a, "latest", None, 20).unwrap();
        let InvokeResponseBody::Json(json) = page.body().unwrap() else { panic!("expected JSON timeline") };
        assert!(json.contains("\"format\":\"markdown\",\"markdown\":[{\"kind\":\"code_block\""));
        assert!(json.contains("\"direction\":\"incoming\""));

        // 4. 多文件传输（拒绝目录、统一确认、同名不覆盖自动重命名）
        assert!(state_a
            .send_files(&id_b, vec![dir_a.path().display().to_string()])
            .is_err());

        let src_file = dir_a.path().join("doc.txt");
        std::fs::write(&src_file, b"hello windows dropcat").unwrap();
        std::fs::write(dl_b.join("doc.txt"), b"existing").unwrap();
        let req_id = state_a
            .send_files(&id_b, vec![src_file.display().to_string()])
            .unwrap();
        assert!(wait_until(Duration::from_secs(4), || {
            state_b
                .app_snapshot()
                .pending_file_offers
                .iter()
                .any(|o| o.request_id == req_id)
        }));
        state_b
            .accept_file_offer(&req_id, Some(&dl_b.display().to_string()))
            .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_a
                .files_list(&id_b)
                .unwrap()
                .iter()
                .all(|f| f.status == "completed")
                && state_b
                    .files_list(&id_a)
                    .unwrap()
                    .iter()
                    .all(|f| f.status == "completed")
        }));
        assert_eq!(std::fs::read(dl_b.join("doc.txt")).unwrap(), b"existing");
        assert_eq!(
            std::fs::read(dl_b.join("doc (1).txt")).unwrap(),
            b"hello windows dropcat"
        );

        // 5. B 重启上线自动周知 A 刷新在线状态
        state_b.shutdown();
        assert!(wait_until(Duration::from_secs(4), || {
            state_a.app_snapshot().online_devices.is_empty()
        }));
        let state_b2 = AppState::initialize_with(
            dir_b.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            state_a.app_snapshot().online_devices.len() == 1
                && state_b2.app_snapshot().online_devices.len() == 1
        }));

        // 6. 验证 Windows 端在线通道元数据、路径快照与手动切换命令参数校验与生效。
        let snap_a = state_a.app_snapshot();
        let peer_dto = &snap_a.online_devices[0];
        assert_eq!(peer_dto.transport_kind, "lan");
        assert!(!peer_dto.manual_override);
        assert!(!peer_dto.has_active_file_transfer);
        assert!(!peer_dto.paths.is_empty());
        assert!(state_a
            .switch_peer_transport(&id_b, "invalid", "127.0.0.1:1")
            .is_err());
        assert!(state_a
            .switch_peer_transport(&id_b, "lan", "not-an-addr")
            .is_err());
        let addr_b2 = format!("127.0.0.1:{}", state_b2.listen_port());
        assert!(state_a
            .switch_peer_transport(&id_b, "lan", &addr_b2)
            .unwrap());
        assert!(wait_until(Duration::from_secs(5), || {
            state_a
                .app_snapshot()
                .online_devices
                .iter()
                .any(|p| p.device_id == id_b && p.manual_override)
        }));
        assert!(!state_a.peer_paths(&id_b).unwrap().is_empty());

        state_a.shutdown();
        state_b2.shutdown();
    }

    const LEGACY_SCHEMA: &str = r#"
    CREATE TABLE devices (
        id TEXT PRIMARY KEY NOT NULL,
        public_key BLOB NOT NULL,
        name TEXT NOT NULL,
        note TEXT,
        last_known_address TEXT,
        paired INTEGER NOT NULL,
        pairing_state TEXT NOT NULL DEFAULT 'none'
    );
    CREATE TABLE conversations (
        id TEXT PRIMARY KEY NOT NULL,
        device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE RESTRICT,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE device_endpoints (
        device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        transport_kind TEXT NOT NULL,
        address TEXT NOT NULL,
        last_verified_ms INTEGER,
        last_rtt_ms INTEGER,
        updated_ms INTEGER NOT NULL,
        PRIMARY KEY(device_id, transport_kind, address)
    );
    CREATE TABLE messages (
        sender_id TEXT NOT NULL,
        id TEXT NOT NULL,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        direction TEXT NOT NULL,
        text TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY(sender_id, id)
    );
    CREATE TABLE files (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        request_id TEXT NOT NULL,
        direction TEXT NOT NULL,
        name TEXT NOT NULL,
        size INTEGER NOT NULL,
        digest TEXT,
        local_path TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE transfers (
        id TEXT PRIMARY KEY NOT NULL,
        file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
        status TEXT NOT NULL,
        bytes_transferred INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        error TEXT
    );
    CREATE TABLE settings (
        id INTEGER PRIMARY KEY CHECK(id=1),
        device_name TEXT,
        download_directory TEXT,
        notifications_enabled INTEGER NOT NULL,
        pairing_notifications INTEGER NOT NULL DEFAULT 1,
        file_notifications INTEGER NOT NULL DEFAULT 1,
        message_notifications INTEGER NOT NULL DEFAULT 1,
        launch_at_login INTEGER NOT NULL,
        background_on_close INTEGER NOT NULL,
        file_transfer_prompt INTEGER NOT NULL DEFAULT 1,
        relay_enabled INTEGER NOT NULL DEFAULT 0,
        relay_url TEXT
    );
    "#;

    #[test]
    fn plaintext_legacy_single_database_is_split_on_initialize() {
        let dir = tempfile::tempdir().unwrap();
        {
            let conn = rusqlite::Connection::open(dir.path().join("history.sqlite")).unwrap();
            conn.execute_batch(LEGACY_SCHEMA).unwrap();
            conn.pragma_update(None, "user_version", 6).unwrap();
            conn.execute(
                "INSERT INTO devices (id, public_key, name, paired, pairing_state)
                 VALUES ('peer', X'01', 'Peer', 1, 'available')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO conversations (id, device_id, created_at) VALUES ('chat', 'peer', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (sender_id, id, conversation_id, direction, text, status, created_at)
                 VALUES ('peer', 'm1', 'chat', 'incoming', 'hello', 'received', 2)",
                [],
            )
            .unwrap();
        }

        let state = AppState::initialize_with(
            dir.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(state.history_error().is_none());
        assert_eq!(
            dropcat_storage::database_status(dir.path().join("history.sqlite")).unwrap(),
            DatabaseStatus::Encrypted
        );
        assert_eq!(
            dropcat_storage::database_status(dir.path().join("devices.sqlite")).unwrap(),
            DatabaseStatus::Plaintext
        );
        let devices = state.devices_snapshot().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "Peer");
        assert_eq!(devices[0].pairing_state, "available");
        let (messages, _) = state
            .service
            .with_storage(|storage| storage.messages("chat"), false)
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].text, "hello");
        state.shutdown();
    }

    #[test]
    fn real_legacy_fixture_rehearsal() {
        let fixture = std::env::var("DROPCAT_LEGACY_FIXTURE").unwrap_or_else(|_| {
            "/tmp/dropcat-legacy-fixture/history.sqlite".to_owned()
        });
        if !Path::new(&fixture).exists() {
            eprintln!("跳过真实旧库演练：未找到 {fixture}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("history.sqlite");
        std::fs::copy(&fixture, &db_path).unwrap();

        let state = AppState::initialize_with(
            dir.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(state.history_error().is_none());
        assert_eq!(
            dropcat_storage::database_status(&db_path).unwrap(),
            DatabaseStatus::Encrypted
        );
        assert_eq!(
            dropcat_storage::database_status(dir.path().join("devices.sqlite")).unwrap(),
            DatabaseStatus::Plaintext
        );
        let devices = state.devices_snapshot().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "旧版 MacBook");
        assert_eq!(devices[0].note.as_deref(), Some("真实旧库备注"));
        assert_eq!(devices[0].pairing_state, "available");
        state
            .service
            .with_storage(
                |storage| {
                    let messages = storage.messages("legacy-chat")?;
                    assert_eq!(messages.len(), 1);
                    assert_eq!(messages[0].text, "这是旧版明文库里的消息");
                    let files = storage.files("legacy-chat")?;
                    assert_eq!(files.len(), 1);
                    assert_eq!(files[0].name, "旧版报告.pdf");
                    let settings = storage.settings()?;
                    assert_eq!(settings.device_name.as_deref(), Some("旧版本机名"));
                    assert_eq!(
                        settings.relay_url.as_deref(),
                        Some("wss://relay.legacy.example/ws")
                    );
                    let endpoints = storage.list_device_endpoints("legacy-peer")?;
                    assert_eq!(endpoints.len(), 1);
                    assert_eq!(endpoints[0].address, "192.0.2.9:47890");
                    Ok(())
                },
                false,
            )
            .unwrap();
        state.shutdown();
    }

    #[test]
    fn missing_history_key_degrades_and_reset_preserves_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::initialize_with(
            dir.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(state.history_error().is_none());
        state
            .service
            .with_storage(
                |storage| {
                    storage.save_device(&dropcat_storage::Device {
                        id: "peer".into(),
                        public_key: vec![1, 2, 3],
                        name: "Peer".into(),
                        note: Some("note".into()),
                        last_known_address: None,
                        pairing_state: PairingState::None,
                        pinned_at: None,
                    })
                },
                true,
            )
            .unwrap();
        state.shutdown();
        drop(state);

        fs::remove_file(dir.path().join("history.key.dpapi")).unwrap();
        let degraded = AppState::initialize_with(
            dir.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(degraded.history_error().is_some());
        assert_eq!(degraded.devices_snapshot().unwrap().len(), 1);
        // 不自动生成新密钥覆盖无法解密的加密历史库。
        assert_eq!(
            dropcat_storage::database_status(dir.path().join("history.sqlite")).unwrap(),
            DatabaseStatus::Encrypted
        );

        degraded.request_local_history_reset().unwrap();
        degraded.shutdown();
        drop(degraded);

        let reset = AppState::initialize_with(
            dir.path().to_path_buf(),
            Arc::new(HostDevProtectionBackend),
            0,
            false,
        )
        .unwrap();
        assert!(reset.history_error().is_none());
        assert_eq!(reset.devices_snapshot().unwrap().len(), 1);
        assert_eq!(
            dropcat_storage::database_status(dir.path().join("history.sqlite")).unwrap(),
            DatabaseStatus::Encrypted
        );
        reset.shutdown();
    }
}
