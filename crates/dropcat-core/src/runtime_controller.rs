use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dropcat_storage::{
    Direction as StoredDirection, FileKind as StoredFileKind, MessageFormat as StoredMessageFormat,
    MessageStatus as StoredMessageStatus, PairingState, Settings as StoredSettings,
    StickerAssetState as StoredStickerAssetState, StickerPackKind as StoredStickerPackKind,
    TimelineCursor as StoredTimelineCursor, TimelineKind as StoredTimelineKind,
    TransferStatus as StoredTransferStatus, WebTlsMode as StoredWebTlsMode,
};
use dropcat_web::backend::MediaBody;
use dropcat_web::{
    ChangeReceiver, MediaKind, MediaRequest, MediaResponse, RpcError, UploadStore,
    WebRuntimeBackend,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::change_hub::ChangeTopic;
use crate::lan_runtime::{
    ActivePairingSnapshot, DeviceRelayPairingCandidate, LanRuntime, OnlinePeerSnapshot,
    PeerPathSnapshot, PendingFileOfferSnapshot,
};
use crate::relay_runtime::{
    test_connection as test_relay_connection_impl, RelayConnectionState, RelayRuntime, RelayStatus,
    RelayTestResult,
};
use crate::service::{
    CoreService, FileTransferRecord, GroupRequest, TimelineItem, TimelineQuery,
};
use crate::transport::TransportKind;
use crate::{CoreError, DeviceId, PROTOCOL_VERSION};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostIdentitySnapshot {
    pub status: String,
    pub device_id: Option<String>,
    pub protection_level: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostLoginItemStatus {
    pub state: String,
    pub label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostDiscoveredCandidate {
    pub id: String,
    pub display_name: String,
    pub interface_description: String,
    pub address: String,
    pub port: u16,
    pub source: String,
    pub device_id_prefix: Option<String>,
}

/// Narrow platform-specific hooks injected by each host (Windows Tauri, macOS Swift/FFI,
/// or future headless `dropcat-daemon`). Keeping this trait minimal ensures the shared
/// `RuntimeController` can be lifted cleanly into a standalone background Runtime Core.
pub trait PlatformHostHooks: Send + Sync + 'static {
    fn identity_snapshot(&self) -> HostIdentitySnapshot;
    fn data_dir(&self) -> PathBuf;
    fn default_download_dir(&self) -> PathBuf;
    fn effective_download_dir(&self) -> PathBuf;
    fn log_file_path(&self) -> PathBuf;

    fn history_error(&self) -> Option<String> {
        None
    }

    fn login_item_status(&self) -> HostLoginItemStatus {
        HostLoginItemStatus {
            state: "unavailable".into(),
            label: "仅桌面客户端支持".into(),
        }
    }

    fn firewall_hint(&self) -> String {
        String::new()
    }

    fn system_hostname(&self) -> String {
        crate::network_info::system_hostname().unwrap_or_else(|_| "本机".into())
    }

    fn discovered_candidates(&self) -> Vec<HostDiscoveredCandidate> {
        Vec::new()
    }

    fn discovery_scan_plan(&self) -> Result<Value, String> {
        Ok(json!({
            "interfaces": [],
            "total_targets": 0,
            "skipped_interfaces": 0,
            "max_concurrency": 0,
            "max_probes_per_second": 0,
        }))
    }

    fn on_pairing_mode_changed(&self, _active: bool, _listen_port: u16) {}

    fn on_settings_saved(&self, _settings: &StoredSettings) {}

    fn rewrite_peer_address(&self, address: String) -> String {
        address
    }

    fn connect_pairing_override(&self, _host: &str, _port: u16) -> Option<Result<bool, String>> {
        None
    }

    fn reset_identity(&self) -> Result<HostIdentitySnapshot, String> {
        Err("请在桌面客户端或本机 CLI 中执行身份重置。".into())
    }
}

/// Access to the live core storage/network instances owned by the host or daemon.
pub trait RuntimeAccess: Send + Sync + 'static {
    fn service(&self) -> Arc<CoreService>;
    fn runtime(&self) -> Option<Arc<LanRuntime>>;
    fn relay(&self) -> Option<Arc<RelayRuntime>>;
}

/// Transport-agnostic controller backing Web mode (WS/HTTP) today and headless
/// `dropcat-daemon` IPC (CLI + desktop thin client) tomorrow.
pub struct RuntimeController {
    access: Arc<dyn RuntimeAccess>,
    hooks: Arc<dyn PlatformHostHooks>,
    uploads: UploadStore,
}

impl RuntimeController {
    pub fn new(
        access: Arc<dyn RuntimeAccess>,
        hooks: Arc<dyn PlatformHostHooks>,
        uploads: UploadStore,
    ) -> Arc<Self> {
        Arc::new(Self {
            access,
            hooks,
            uploads,
        })
    }

    pub fn uploads(&self) -> &UploadStore {
        &self.uploads
    }

    fn service(&self) -> Arc<CoreService> {
        self.access.service()
    }

    fn runtime(&self) -> Option<Arc<LanRuntime>> {
        self.access.runtime()
    }

    fn relay(&self) -> Option<Arc<RelayRuntime>> {
        self.access.relay()
    }

    fn local_device_id(&self) -> Option<String> {
        self.runtime()
            .map(|rt| rt.local_device_id().to_string())
            .or_else(|| self.hooks.identity_snapshot().device_id)
    }

    fn resolve_display_name(&self) -> String {
        let custom = self
            .service()
            .with_storage(|s| s.settings(), false)
            .ok()
            .and_then(|(s, _)| s.device_name)
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());
        custom.unwrap_or_else(|| self.hooks.system_hostname())
    }

    fn rpc_core_status(&self) -> Result<Value, RpcError> {
        Ok(json!({
            "protocol_major": PROTOCOL_VERSION.major,
            "protocol_minor": PROTOCOL_VERSION.minor,
            "available": self.runtime().is_some(),
        }))
    }

    fn rpc_app_snapshot(&self) -> Result<Value, RpcError> {
        let service = self.service();
        let (pairing_active, remaining_dur) = service
            .pairing_mode_status()
            .unwrap_or((false, Duration::ZERO));
        let rt = self.runtime();
        let listen_port = rt.as_ref().map(|r| r.listen_port()).unwrap_or(0);
        if !pairing_active {
            self.hooks.on_pairing_mode_changed(false, listen_port);
        }
        let remaining_seconds = remaining_dur.as_millis().div_ceil(1000) as u64;
        let active_pairing = rt
            .as_ref()
            .map(|r| r.active_pairing_snapshot())
            .unwrap_or_default();
        let online_devices: Vec<Value> = rt
            .as_ref()
            .map(|r| {
                r.online_peers()
                    .into_iter()
                    .map(|peer| {
                        let paths = r.peer_paths(&peer.device_id);
                        online_peer_json(peer, paths, &*self.hooks)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pending_file_offers: Vec<Value> = rt
            .as_ref()
            .map(|r| {
                r.pending_file_offers()
                    .into_iter()
                    .map(pending_offer_json)
                    .collect()
            })
            .unwrap_or_default();

        let relay = self.relay();
        let relay_status = relay
            .as_ref()
            .map(|r| r.status_snapshot())
            .unwrap_or_default();
        let relay_candidates: Vec<Value> = relay
            .as_ref()
            .map(|r| {
                r.candidates_with_device_ids()
                    .into_iter()
                    .map(|(device_id, did_prefix, kind, address)| {
                        json!({
                            "device_id": device_id,
                            "did_prefix": did_prefix,
                            "kind": kind,
                            "address": address,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let relay_pairing_peers: Vec<Value> = relay
            .as_ref()
            .map(|r| {
                r.pairing_peers_snapshot()
                    .into_iter()
                    .map(|(did_prefix, display_name)| {
                        json!({ "did_prefix": did_prefix, "display_name": display_name })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let relay_pairing_available = relay_status.pairing_available;
        let device_relay_pairing_candidates: Vec<Value> = if pairing_active {
            rt.as_ref()
                .map(|r| {
                    r.device_relay_pairing_candidates()
                        .into_iter()
                        .map(device_relay_candidate_json)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let local_id = self.local_device_id();
        let unread = service
            .unread_summary(local_id.as_deref())
            .unwrap_or_default();

        Ok(json!({
            "protocol_major": PROTOCOL_VERSION.major,
            "protocol_minor": PROTOCOL_VERSION.minor,
            "listen_port": listen_port,
            "identity": self.hooks.identity_snapshot(),
            "pairing_mode_active": pairing_active,
            "pairing_remaining_seconds": remaining_seconds,
            "active_pairing": active_pairing_json(active_pairing, &*self.hooks),
            "online_devices": online_devices,
            "pending_file_offers": pending_file_offers,
            "relay_status": relay_status_json(relay_status),
            "relay_candidates": relay_candidates,
            "relay_pairing_peers": relay_pairing_peers,
            "relay_pairing_available": relay_pairing_available,
            "device_relay_pairing_candidates": device_relay_pairing_candidates,
            "log_file_path": self.hooks.log_file_path().to_string_lossy(),
            "default_download_dir": self.hooks.default_download_dir().to_string_lossy(),
            "effective_download_dir": self.hooks.effective_download_dir().to_string_lossy(),
            "login_item_status": self.hooks.login_item_status(),
            "firewall_hint": self.hooks.firewall_hint(),
            "history_error": self.hooks.history_error(),
            "total_unread": unread.total_unread,
            "revision": service.change_hub().current_revision(),
        }))
    }

    fn rpc_devices_snapshot(&self) -> Result<Value, RpcError> {
        let service = self.service();
        let snap = service
            .device_snapshot()
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let summary_map: HashMap<_, _> = service
            .conversation_summaries()
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.device_id.clone(), s))
            .collect();
        let mut devices: Vec<Value> = snap
            .devices
            .into_iter()
            .map(|d| {
                let summary = summary_map.get(&d.id);
                let addr = d.last_known_address.filter(|address| {
                    address
                        .parse::<SocketAddr>()
                        .map(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
                        .unwrap_or(true)
                });
                json!({
                    "id": d.id,
                    "name": d.name,
                    "note": d.note,
                    "last_known_address": addr,
                    "pairing_state": pairing_state_str(d.pairing_state),
                    "pinned_at_ms": d.pinned_at.filter(|ts| *ts > 0),
                    "latest_preview": summary.map(|s| s.latest_preview.clone()).filter(|p| !p.is_empty()),
                    "latest_timestamp_ms": summary.map(|s| s.latest_timestamp_ms).unwrap_or(0),
                    "latest_is_incoming": summary.map(|s| s.latest_is_incoming).unwrap_or(false),
                    "incoming_count": summary.map(|s| s.incoming_count).unwrap_or(0),
                    "unread_count": summary.map(|s| s.unread_count).unwrap_or(0),
                })
            })
            .collect();
        devices.sort_by(|left, right| {
            let lp = left["pinned_at_ms"].as_i64().unwrap_or(0);
            let rp = right["pinned_at_ms"].as_i64().unwrap_or(0);
            (rp > 0)
                .cmp(&(lp > 0))
                .then_with(|| {
                    right["latest_timestamp_ms"]
                        .as_i64()
                        .unwrap_or(0)
                        .cmp(&left["latest_timestamp_ms"].as_i64().unwrap_or(0))
                })
                .then_with(|| {
                    if lp > 0 && rp > 0 {
                        rp.cmp(&lp)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| {
                    device_sort_title(left).cmp(&device_sort_title(right))
                })
                .then_with(|| {
                    left["id"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(right["id"].as_str().unwrap_or(""))
                })
        });
        Ok(Value::Array(devices))
    }

    fn rpc_unread_summary(&self) -> Result<Value, RpcError> {
        let local_id = self.local_device_id();
        let summary = self
            .service()
            .unread_summary(local_id.as_deref())
            .map_err(|e| RpcError::internal(e.to_string()))?;
        serde_json::to_value(summary).map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_device_avatars(&self, params: &Value) -> Result<Value, RpcError> {
        let known = param_str(params, &["knownRevision", "known_revision"]);
        let service = self.service();
        let revision = service.device_avatar_revision().to_string();
        if known.as_deref() == Some(revision.as_str()) {
            return Ok(Value::Null);
        }
        let rows = service
            .device_avatars()
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let mut local = None;
        let mut peers = Vec::new();
        for row in rows {
            let Some(url) = avatar_data_url(&row.data) else {
                continue;
            };
            match row.device_id {
                None => local = Some(url),
                Some(id) => peers.push((id, url)),
            }
        }
        Ok(json!({
            "revision": revision,
            "local": local,
            "peers": peers,
        }))
    }

    fn rpc_upload_device_avatar(&self, params: &Value) -> Result<Value, RpcError> {
        let upload_id = require_str(params, &["uploadId", "upload_id"])?;
        let entry = self
            .uploads
            .take(&upload_id)
            .ok_or_else(|| RpcError::not_found("上传的头像文件已过期，请重新选择。"))?;
        let bytes = fs::read(&entry.path);
        self.uploads.remove_files(&entry);
        let bytes = bytes.map_err(|e| RpcError::internal(format!("无法读取头像文件：{e}")))?;
        let normalized = normalize_avatar_bytes(&bytes)?;
        self.service()
            .set_local_avatar(Some(&normalized), true)
            .map_err(|_| RpcError::invalid_params("头像格式无效或超过 256 KiB 限制。"))?;
        Ok(Value::Bool(true))
    }

    fn rpc_timeline_page(&self, params: &Value) -> Result<Value, RpcError> {
        let peer_id = require_str(params, &["peerId", "peer_id"])?;
        let mode = require_str(params, &["mode"])?;
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| (v as usize).clamp(1, 200))
            .unwrap_or(20);
        let before = params.get("before").filter(|v| !v.is_null());
        let query = match mode.as_str() {
            "latest" => TimelineQuery::Latest,
            "before" | "from" | "after" => {
                let cursor = parse_timeline_cursor(
                    before.ok_or_else(|| RpcError::invalid_params("缺少时间线游标。"))?,
                )?;
                match mode.as_str() {
                    "before" => TimelineQuery::Before(cursor),
                    "from" => TimelineQuery::From(cursor),
                    _ => TimelineQuery::After(cursor),
                }
            }
            _ => return Err(RpcError::invalid_params("时间线分页模式无效。")),
        };
        let service = self.service();
        let page = service
            .timeline_page_for_peer(&peer_id, &query, limit)
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let items: Vec<Value> = page
            .items
            .into_iter()
            .map(|item| match item {
                TimelineItem::Message(msg) => {
                    json!({ "type": "message", "data": chat_message_json(&service, &peer_id, msg) })
                }
                TimelineItem::File(file) => {
                    json!({ "type": "file", "data": file_transfer_json(file) })
                }
            })
            .collect();
        Ok(json!({
            "items": items,
            "has_more": page.has_more,
            "sequence": page.sequence.0,
        }))
    }

    fn rpc_mark_conversation_read(&self, params: &Value) -> Result<Value, RpcError> {
        let peer_id = require_str(params, &["peerId", "peer_id"])?;
        let cursor = match params.get("cursor").filter(|v| !v.is_null()) {
            Some(raw) => Some(parse_timeline_cursor(raw)?),
            None => None,
        };
        if let Some(rt) = self.runtime() {
            rt.mark_conversation_read_through(&peer_id, cursor.as_ref())
                .map_err(|e| RpcError::internal(e.to_string()))?;
        } else {
            self.service()
                .mark_conversation_read_through(&peer_id, cursor.as_ref(), now_unix_millis())
                .map_err(|e| RpcError::internal(e.to_string()))?;
        }
        Ok(Value::Bool(true))
    }

    fn rpc_send_message(&self, params: &Value) -> Result<Value, RpcError> {
        let peer_id = require_str(params, &["peerId", "peer_id"])?;
        let text = require_str(params, &["text"])?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(RpcError::invalid_params("消息内容不能为空。"));
        }
        let format_raw = param_str(params, &["format"]).unwrap_or_else(|| "plain".into());
        let (body, format) = if format_raw == "markdown" {
            (
                crate::wire::normalize_markdown_source(&text),
                StoredMessageFormat::Markdown,
            )
        } else {
            (std::borrow::Cow::Borrowed(trimmed), StoredMessageFormat::Plain)
        };
        if body.len() > crate::wire::MAX_MESSAGE_TEXT_BYTES {
            return Err(RpcError::invalid_params("消息不能超过 32 KiB。"));
        }
        let rt = self
            .runtime()
            .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
        let msg_id = rt
            .send_message_with_format(&peer_id, &body, format)
            .map_err(|_| {
                RpcError::new(
                    "peer_offline",
                    "对方当前离线或未完成认证，无法发送消息（不提供离线队列）。",
                )
            })?;
        Ok(Value::String(msg_id))
    }

    fn rpc_send_uploaded(&self, params: &Value, images: bool) -> Result<Value, RpcError> {
        let peer_id = require_str(params, &["peerId", "peer_id"])?;
        let ids: Vec<String> = params
            .get("uploadIds")
            .or_else(|| params.get("upload_ids"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            return Err(RpcError::invalid_params("请先选择至少一个文件。"));
        }
        let mut paths = Vec::with_capacity(ids.len());
        for id in &ids {
            let entry = self
                .uploads
                .get(id)
                .ok_or_else(|| RpcError::not_found("暂存上传文件不存在或已过期，请重新选择。"))?;
            paths.push(entry.path);
        }
        let rt = self
            .runtime()
            .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
        let res = if images {
            rt.send_images(&peer_id, paths)
        } else {
            rt.send_files(&peer_id, paths)
        };
        let req_id = res.map_err(|err| match err {
            CoreError::RelayFileTooLarge => RpcError::new(
                "relay_file_too_large",
                "文件超过中继小文件上限（200 MB），请改用直连、AWDL 或有线后再试。",
            ),
            _ => RpcError::internal("无法发起文件传输，请确认文件有效且对方在线。"),
        })?;
        Ok(Value::String(req_id))
    }

    fn rpc_group_request(&self, params: &Value) -> Result<Value, RpcError> {
        let raw_req = params.get("request").unwrap_or(params);
        let mut req_val = raw_req.clone();
        if let Some(obj) = req_val.as_object_mut() {
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if action == "share" {
                if let Some(upload_id) = obj
                    .remove("upload_id")
                    .or_else(|| obj.remove("uploadId"))
                    .and_then(|v| v.as_str().map(str::to_owned))
                {
                    let entry = self
                        .uploads
                        .get(&upload_id)
                        .ok_or_else(|| RpcError::not_found("暂存上传文件已过期，请重新选择。"))?;
                    obj.insert(
                        "path".into(),
                        Value::String(entry.path.to_string_lossy().into_owned()),
                    );
                } else {
                    return Err(RpcError::forbidden(
                        "Web 模式不允许传入任意本机路径，请先上传文件。",
                    ));
                }
            } else if action == "download" {
                let dir = self.hooks.effective_download_dir();
                fs::create_dir_all(&dir)
                    .map_err(|e| RpcError::internal(format!("无法准备下载目录：{e}")))?;
                obj.insert(
                    "destination".into(),
                    Value::String(dir.to_string_lossy().into_owned()),
                );
            }
        }
        let parsed: GroupRequest = serde_json::from_value(req_val)
            .map_err(|e| RpcError::invalid_params(format!("群聊请求参数无效：{e}")))?;
        let is_timeline = matches!(parsed, GroupRequest::Timeline { .. });
        let rt = self.runtime();
        let mut resp = self
            .service()
            .group_request(rt.as_deref(), parsed)
            .map_err(|e| RpcError::internal(e.to_string()))?;
        if is_timeline {
            sanitize_group_timeline_for_web(&mut resp);
        }
        Ok(resp)
    }

    fn rpc_get_settings(&self) -> Result<Value, RpcError> {
        let settings = self
            .service()
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s)
            .unwrap_or_default();
        Ok(settings_to_json(&settings))
    }

    fn rpc_save_settings(&self, params: &Value) -> Result<Value, RpcError> {
        let incoming = params.get("settings").unwrap_or(params);
        let existing = self
            .service()
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let updated = StoredSettings {
            device_name: incoming
                .get("device_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            // Web mode never modifies local download directory path or OS launch_at_login.
            download_directory: existing.download_directory.clone(),
            pairing_notifications: incoming
                .get("pairing_notifications")
                .and_then(Value::as_bool)
                .unwrap_or(existing.pairing_notifications),
            file_notifications: incoming
                .get("file_notifications")
                .and_then(Value::as_bool)
                .unwrap_or(existing.file_notifications),
            message_notifications: incoming
                .get("message_notifications")
                .and_then(Value::as_bool)
                .unwrap_or(existing.message_notifications),
            launch_at_login: existing.launch_at_login,
            background_on_close: incoming
                .get("background_on_close")
                .and_then(Value::as_bool)
                .unwrap_or(existing.background_on_close),
            file_transfer_prompt: incoming
                .get("file_transfer_prompt")
                .and_then(Value::as_bool)
                .unwrap_or(existing.file_transfer_prompt),
            relay_enabled: incoming
                .get("relay_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(existing.relay_enabled),
            relay_url: incoming
                .get("relay_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            // Keep Web server transport config controlled by local host UI/CLI.
            web_enabled: existing.web_enabled,
            web_port: existing.web_port,
            web_tls_mode: existing.web_tls_mode,
            web_tls_cert_path: existing.web_tls_cert_path,
            web_tls_key_path: existing.web_tls_key_path,
        };
        let custom_name = updated.device_name.clone();
        let relay_enabled = updated.relay_enabled;
        let relay_url = updated.relay_url.clone();
        self.service()
            .with_storage(|s| s.save_settings(&updated), true)
            .map_err(|e| RpcError::internal(format!("保存设置失败：{e}")))?;
        if let Some(rt) = self.runtime() {
            let effective = custom_name.unwrap_or_else(|| self.resolve_display_name());
            rt.set_display_name(effective);
        }
        if let Some(relay) = self.relay() {
            relay.configure(relay_enabled, relay_url);
        }
        self.hooks.on_settings_saved(&updated);
        Ok(Value::Bool(true))
    }
}

impl WebRuntimeBackend for RuntimeController {
    fn instance_id(&self) -> &str {
        // Return a static-lifetime-backed reference through ChangeHub via CoreService?
        // CoreService owns Arc<ChangeHub>; keep instance_id stable via a cached field if needed.
        // Wait: `self.access.service()` returns an owned Arc, so let's store `instance_id` on RuntimeController!
        ""
    }

    fn current_revision(&self) -> u64 {
        self.service().change_hub().current_revision()
    }

    fn capabilities(&self) -> Value {
        json!({
            "mode": "web",
            "native_file_picker": false,
            "open_in_explorer": false,
            "pick_directory": false,
            "launch_at_login": false,
            "window_layout": false,
            "native_updater": false,
            "browser_upload": true,
            "browser_notifications": true,
        })
    }

    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "core_status" => self.rpc_core_status(),
            "app_snapshot" => self.rpc_app_snapshot(),
            "devices_snapshot" => self.rpc_devices_snapshot(),
            "unread_summary" => self.rpc_unread_summary(),
            "device_avatars" => self.rpc_device_avatars(&params),
            "upload_device_avatar" => self.rpc_upload_device_avatar(&params),
            "reset_device_avatar" => {
                self.service()
                    .set_local_avatar(None, false)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "set_device_pinned" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                let pinned = params
                    .get("pinned")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| RpcError::invalid_params("缺少 pinned 参数。"))?;
                self.service()
                    .set_device_pinned(&device_id, pinned)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "update_device_note" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                let note = param_str(&params, &["note"]);
                self.service()
                    .update_device_note(&device_id, note)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "unpair_device" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                if let Some(rt) = self.runtime() {
                    rt.disconnect_and_unpair(&device_id)
                        .map_err(|e| RpcError::internal(e.to_string()))?;
                } else {
                    self.service()
                        .unpair_device(&device_id)
                        .map_err(|e| RpcError::internal(e.to_string()))?;
                }
                Ok(Value::Bool(true))
            }
            "connect_paired" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                let peer_id = parse_device_id_hex(&device_id)
                    .ok_or_else(|| RpcError::invalid_params("设备 ID 格式无效。"))?;
                let ip_port = param_str(&params, &["ipPort", "ip_port"]);
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网安全运行时尚未启动。"))?;
                match ip_port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw) => {
                        let addr = raw
                            .parse::<SocketAddr>()
                            .map_err(|_| RpcError::invalid_params("地址格式无效。"))?;
                        rt.connect_paired(peer_id, addr)
                            .map_err(|e| RpcError::internal(e.to_string()))?;
                    }
                    None => {
                        rt.connect_paired_auto(peer_id)
                            .map_err(|e| RpcError::internal(e.to_string()))?;
                    }
                }
                Ok(Value::Bool(true))
            }
            "peer_paths" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                let paths: Vec<Value> = self
                    .runtime()
                    .map(|rt| {
                        rt.peer_paths(&device_id)
                            .into_iter()
                            .map(|p| peer_path_json(p, &*self.hooks))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Value::Array(paths))
            }
            "switch_peer_transport" => {
                let device_id = require_str(&params, &["deviceId", "device_id"])?;
                let peer_id = parse_device_id_hex(&device_id)
                    .ok_or_else(|| RpcError::invalid_params("设备 ID 格式无效。"))?;
                let kind_raw = require_str(&params, &["transportKind", "transport_kind"])?;
                let ip_port = require_str(&params, &["ipPort", "ip_port"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网安全运行时尚未启动。"))?;
                let kind = TransportKind::from_str_name(&kind_raw)
                    .ok_or_else(|| RpcError::invalid_params("未知的传输通道类型。"))?;
                rt.switch_peer_transport(peer_id, kind, ip_port.trim())
                    .map_err(|e| RpcError::internal(e.message()))?;
                Ok(Value::Bool(true))
            }
            "enter_pairing_mode" => {
                let duration_seconds = params
                    .get("durationSeconds")
                    .or_else(|| params.get("duration_seconds"))
                    .and_then(Value::as_u64)
                    .unwrap_or(180)
                    .clamp(30, 300);
                let (_, remaining) = self
                    .service()
                    .enter_pairing_mode(Duration::from_secs(duration_seconds))
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                let listen_port = self.runtime().map(|r| r.listen_port()).unwrap_or(0);
                self.hooks.on_pairing_mode_changed(true, listen_port);
                if let Some(relay) = self.relay() {
                    relay.notify_refresh();
                }
                Ok(json!({
                    "active": true,
                    "remaining_seconds": remaining.as_millis().div_ceil(1000) as u64,
                }))
            }
            "exit_pairing_mode" => {
                if let Some(rt) = self.runtime() {
                    rt.abort_active_pairing_due_to_mode_exit();
                }
                self.service()
                    .exit_pairing_mode()
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                let listen_port = self.runtime().map(|r| r.listen_port()).unwrap_or(0);
                self.hooks.on_pairing_mode_changed(false, listen_port);
                if let Some(rt) = self.runtime() {
                    rt.refresh_device_relay_pairing();
                }
                if let Some(relay) = self.relay() {
                    relay.notify_refresh();
                }
                Ok(Value::Bool(true))
            }
            "discovery_scan_plan" => self
                .hooks
                .discovery_scan_plan()
                .map_err(RpcError::internal),
            "discovered_candidates" => {
                let active = self
                    .service()
                    .pairing_mode_status()
                    .map(|(a, _)| a)
                    .unwrap_or(false);
                if !active {
                    return Ok(Value::Array(Vec::new()));
                }
                serde_json::to_value(self.hooks.discovered_candidates())
                    .map_err(|e| RpcError::internal(e.to_string()))
            }
            "connect_pairing" => {
                let host = require_str(&params, &["host"])?;
                let port = params
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| RpcError::invalid_params("请输入有效的端口（1–65535）。"))?;
                if let Some(result) = self.hooks.connect_pairing_override(&host, port) {
                    return result.map(Value::Bool).map_err(RpcError::internal);
                }
                let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
                let ip: IpAddr = clean
                    .parse()
                    .map_err(|_| RpcError::invalid_params("请输入有效的 IPv4 或 IPv6 地址。"))?;
                if !self.service().is_pairing_mode_active_now() {
                    return Err(RpcError::invalid_params("请先开启配对模式后再发起首次配对。"));
                }
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网安全运行时尚未启动。"))?;
                if ip.is_loopback() || ip.is_unspecified() {
                    return Err(RpcError::invalid_params("不能与本机回环地址配对。"));
                }
                rt.connect_pairing(SocketAddr::new(ip, port))
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "connect_pairing_via_relay" => {
                let did_prefix = require_str(&params, &["didPrefix", "did_prefix"])?;
                if dropcat_relay_proto::validate_did_prefix(&did_prefix).is_err() {
                    return Err(RpcError::invalid_params("配对候选前缀无效。"));
                }
                if !self.service().is_pairing_mode_active_now() {
                    return Err(RpcError::invalid_params("请先开启配对模式后再发起首次配对。"));
                }
                let relay = self
                    .relay()
                    .ok_or_else(|| RpcError::internal("中继尚未连接，无法发起中继配对。"))?;
                if !relay.status_snapshot().pairing_available {
                    return Err(RpcError::internal("当前 Relay 服务端不支持配对或尚未连接。"));
                }
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网安全运行时尚未启动。"))?;
                rt.connect_pairing_via_relay(&did_prefix)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "connect_pairing_via_device_relay" => {
                let via = require_str(&params, &["via"])?;
                let peer = require_str(&params, &["peer"])?;
                let window_handle = require_str(&params, &["windowHandle", "window_handle", "window"])?;
                let candidate = DeviceRelayPairingCandidate {
                    via: parse_device_id_hex(&via)
                        .ok_or_else(|| RpcError::invalid_params("中继设备 ID 无效。"))?,
                    peer: parse_device_id_hex(&peer)
                        .ok_or_else(|| RpcError::invalid_params("配对候选设备 ID 无效。"))?,
                    window: window_handle
                        .parse()
                        .map_err(|_| RpcError::invalid_params("配对窗口标识无效。"))?,
                    display_name: None,
                };
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网安全运行时尚未启动。"))?;
                rt.connect_pairing_via_device_relay(candidate)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "confirm_pairing" => {
                let attempt_id = require_u64(&params, &["attemptId", "attempt_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.confirm_active_pairing(attempt_id)
                    .map_err(|_| RpcError::invalid_params("配对会话已过期或状态已变化，无法确认。"))?;
                Ok(Value::Bool(true))
            }
            "reject_pairing" => {
                let attempt_id = require_u64(&params, &["attemptId", "attempt_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.reject_active_pairing(attempt_id)
                    .map_err(|_| RpcError::invalid_params("配对会话已过期或状态已变化。"))?;
                Ok(Value::Bool(true))
            }
            "clear_pairing" => {
                if let Some(rt) = self.runtime() {
                    rt.clear_finished_pairing_snapshot();
                }
                Ok(Value::Bool(true))
            }
            "reset_identity" => {
                let snap = self.hooks.reset_identity().map_err(RpcError::forbidden)?;
                serde_json::to_value(snap).map_err(|e| RpcError::internal(e.to_string()))
            }
            "messages_list" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let service = self.service();
                let (messages, _) = service
                    .messages_for_peer(&peer_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Array(
                    messages
                        .into_iter()
                        .map(|m| chat_message_json(&service, &peer_id, m))
                        .collect(),
                ))
            }
            "files_list" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let (files, _) = self
                    .service()
                    .files_for_peer(&peer_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Array(files.into_iter().map(file_transfer_json).collect()))
            }
            "timeline_page" => self.rpc_timeline_page(&params),
            "mark_conversation_read" => self.rpc_mark_conversation_read(&params),
            "send_message" => self.rpc_send_message(&params),
            "retry_message" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let message_id = require_str(&params, &["messageId", "message_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.retry_text_message(&peer_id, &message_id)
                    .map_err(|_| RpcError::internal("重发失败，请确认对方在线。"))?;
                Ok(Value::Bool(true))
            }
            "recall_message" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let message_id = require_str(&params, &["messageId", "message_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.recall_message(&peer_id, &message_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "recall_file" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let file_id = require_str(&params, &["fileId", "file_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.recall_file(&peer_id, &file_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "clear_history" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                self.service()
                    .clear_peer_history(&peer_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "clear_session" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                self.service()
                    .clear_peer_session(&peer_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "send_uploaded_files" => self.rpc_send_uploaded(&params, false),
            "send_uploaded_images" => self.rpc_send_uploaded(&params, true),
            "accept_file_offer" => {
                let request_id = require_str(&params, &["requestId", "request_id"])?;
                // Web mode always saves into the host's configured effective download directory.
                let dir = self.hooks.effective_download_dir();
                fs::create_dir_all(&dir)
                    .map_err(|e| RpcError::internal(format!("无法准备保存目录：{e}")))?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.accept_file_offer(&request_id, &dir)
                    .map_err(|_| RpcError::internal("接受文件请求失败，请确认磁盘可写且发送端在线。"))?;
                Ok(Value::Bool(true))
            }
            "reject_file_offer" => {
                let request_id = require_str(&params, &["requestId", "request_id"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                rt.reject_file_offer(&request_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Bool(true))
            }
            "sticker_packs" => {
                let packs = self
                    .service()
                    .sticker_packs()
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Array(
                    packs
                        .into_iter()
                        .map(|p| {
                            json!({
                                "id": p.id,
                                "name": p.name,
                                "author": p.author,
                                "builtin": p.builtin,
                                "version": p.version,
                                "cover_hash": p.cover_hash,
                                "entries": p.entries.into_iter().map(|e| json!({
                                    "hash": e.hash,
                                    "mime": e.mime,
                                    "byte_size": e.byte_size,
                                    "title": e.title,
                                    "thumb_path": format!("web-sticker-thumb:{}", e.hash),
                                    "original_path": format!("web-sticker-orig:{}", e.hash),
                                })).collect::<Vec<_>>(),
                            })
                        })
                        .collect(),
                ))
            }
            "send_sticker" => {
                let peer_id = require_str(&params, &["peerId", "peer_id"])?;
                let hash_hex = require_str(&params, &["hashHex", "hash_hex", "hash"])?;
                let rt = self
                    .runtime()
                    .ok_or_else(|| RpcError::internal("局域网运行时未启动。"))?;
                let msg_id = rt
                    .send_sticker_message(&peer_id, &hash_hex)
                    .map_err(|_| RpcError::internal("无法发送表情，请确认对方在线且该表情存在于本地表情库。"))?;
                Ok(Value::String(msg_id))
            }
            "delete_sticker_pack" => {
                let pack_id = require_str(&params, &["packId", "pack_id"])?;
                self.service()
                    .delete_sticker_pack(&pack_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                self.handle_rpc("sticker_packs", Value::Null)
            }
            "add_sticker_to_pack" => {
                let hash_hex = require_str(&params, &["hashHex", "hash_hex", "hash"])?;
                let pack_id = param_str(&params, &["packId", "pack_id"]);
                let pack_name = param_str(&params, &["packName", "pack_name"]);
                let title = param_str(&params, &["title"]);
                self.service()
                    .add_received_sticker_to_pack(
                        pack_id.as_deref(),
                        pack_name.as_deref(),
                        &hash_hex,
                        title.as_deref(),
                    )
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?;
                self.handle_rpc("sticker_packs", Value::Null)
            }
            "import_uploaded_sticker_pack" => {
                let upload_id = require_str(&params, &["uploadId", "upload_id"])?;
                let entry = self
                    .uploads
                    .take(&upload_id)
                    .ok_or_else(|| RpcError::not_found("上传的表情包压缩文件已过期。"))?;
                let result = self.service().import_sticker_pack_zip(&entry.path);
                self.uploads.remove_files(&entry);
                result.map_err(|e| RpcError::invalid_params(e.to_string()))?;
                self.handle_rpc("sticker_packs", Value::Null)
            }
            "group_request" => self.rpc_group_request(&params),
            "get_settings" => self.rpc_get_settings(),
            "save_settings" => self.rpc_save_settings(&params),
            "get_device_relay_settings" => {
                let s = self
                    .service()
                    .device_relay_settings()
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(json!({ "enabled": s.enabled, "intro_seen": s.intro_seen }))
            }
            "update_device_relay_settings" => {
                let enabled = params.get("enabled").and_then(Value::as_bool);
                let mark_intro_seen = params
                    .get("markIntroSeen")
                    .or_else(|| params.get("mark_intro_seen"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let (s, _) = self
                    .service()
                    .update_device_relay_settings(enabled, mark_intro_seen)
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                if let Some(rt) = self.runtime() {
                    rt.refresh_device_relay_pairing();
                }
                Ok(json!({ "enabled": s.enabled, "intro_seen": s.intro_seen }))
            }
            "test_relay_connection" => {
                let url = require_str(&params, &["relayUrl", "relay_url", "url"])?;
                let (result, detail) = test_relay_connection_impl(&url);
                let ok = result == RelayTestResult::Ok;
                let code = match result {
                    RelayTestResult::Ok => "ok",
                    RelayTestResult::Unreachable => "unreachable",
                    RelayTestResult::TlsError => "tls_error",
                    RelayTestResult::VersionMismatch => "version_mismatch",
                    RelayTestResult::InvalidUrl => "invalid_url",
                    RelayTestResult::RateLimited => "rate_limited",
                    RelayTestResult::ProtocolError => "protocol_error",
                };
                let message = match result {
                    RelayTestResult::Ok => "连接成功，TLS 证书有效".to_owned(),
                    RelayTestResult::Unreachable => "无法连接中继服务器，请检查域名、端口与网络".to_owned(),
                    RelayTestResult::TlsError => "TLS 证书校验失败，请确认服务端证书受系统信任且与域名匹配".to_owned(),
                    RelayTestResult::VersionMismatch => "Relay 协议版本不匹配，请升级客户端或服务端".to_owned(),
                    RelayTestResult::InvalidUrl => "中继地址格式无效（公网地址须使用 wss://，不能含查询参数）".to_owned(),
                    RelayTestResult::RateLimited => "服务端连接数或速率达到上限，请稍后再试".to_owned(),
                    RelayTestResult::ProtocolError => if detail.is_empty() { "中继握手失败".to_owned() } else { format!("中继握手失败：{detail}") },
                };
                Ok(json!({ "ok": ok, "code": code, "message": message }))
            }
            "network_addresses" => {
                let addrs = crate::network_info::network_addresses()
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                Ok(Value::Array(
                    addrs
                        .into_iter()
                        .map(|a| {
                            json!({
                                "interface_name": a.interface_name,
                                "address": a.address.to_string(),
                                "prefix_length": a.prefix_length,
                                "is_loopback": a.is_loopback,
                                "is_ipv6": a.address.is_ipv6(),
                            })
                        })
                        .collect(),
                ))
            }
            "network_macs" => {
                let macs = crate::network_info::network_macs().unwrap_or_default();
                Ok(Value::Array(
                    macs.into_iter()
                        .map(|m| {
                            let mac_str = m.mac.map(|b| {
                                format!(
                                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    b[0], b[1], b[2], b[3], b[4], b[5]
                                )
                            });
                            json!({ "interface_name": m.interface_name, "mac": mac_str })
                        })
                        .collect(),
                ))
            }
            "system_hostname" => Ok(Value::String(self.hooks.system_hostname())),
            // Explicitly block desktop-only / arbitrary-path commands over Web.
            "pick_files"
            | "pick_directory"
            | "open_in_explorer"
            | "set_launch_at_login"
            | "set_window_layout_mode"
            | "download_and_open_update"
            | "send_files"
            | "send_images"
            | "image_thumbnail"
            | "load_viewer_image"
            | "sticker_preview" => Err(RpcError::forbidden("Web 模式不支持该本地桌面操作。")),
            _ => Err(RpcError::not_found(format!("未知命令：{method}"))),
        }
    }

    fn subscribe_changes(&self) -> Box<dyn ChangeReceiver> {
        Box::new(self.service().change_hub().subscribe())
    }

    fn resolve_media(&self, request: MediaRequest) -> Result<MediaResponse, RpcError> {
        let service = self.service();
        match request.kind {
            MediaKind::FileDownload { file_id } => {
                let record = service
                    .file_by_id(&file_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?
                    .ok_or_else(|| RpcError::not_found("找不到对应的文件记录。"))?;
                let path = record
                    .local_path
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .ok_or_else(|| RpcError::not_found("本地文件不存在或尚未完成下载。"))?;
                Ok(MediaResponse {
                    content_type: mime_from_name(&record.name).to_owned(),
                    file_name: Some(record.name),
                    download: true,
                    body: MediaBody::FilePath(path),
                })
            }
            MediaKind::FileMedia { file_id, thumb } => {
                let record = service
                    .file_by_id(&file_id)
                    .map_err(|e| RpcError::internal(e.to_string()))?
                    .ok_or_else(|| RpcError::not_found("找不到对应的媒体记录。"))?;
                let path = record
                    .local_path
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .ok_or_else(|| RpcError::not_found("媒体文件不存在。"))?;
                let mime = mime_from_name(&record.name);
                if thumb && mime != "image/gif" {
                    let bytes = make_image_thumbnail(&path)?;
                    Ok(MediaResponse {
                        content_type: "image/png".into(),
                        file_name: None,
                        download: false,
                        body: MediaBody::Bytes(bytes),
                    })
                } else {
                    Ok(MediaResponse {
                        content_type: mime.to_owned(),
                        file_name: Some(record.name),
                        download: false,
                        body: MediaBody::FilePath(path),
                    })
                }
            }
            MediaKind::Sticker { hash, original } => {
                if original {
                    let (bytes, mime) = service
                        .sticker_original_bytes(&hash)
                        .map_err(|_| RpcError::not_found("找不到对应的表情原图。"))?;
                    Ok(MediaResponse {
                        content_type: mime.as_str().to_owned(),
                        file_name: None,
                        download: false,
                        body: MediaBody::Bytes(bytes),
                    })
                } else {
                    let bytes = service
                        .sticker_thumb_bytes(&hash)
                        .map_err(|_| RpcError::not_found("无法生成表情缩略图。"))?;
                    Ok(MediaResponse {
                        content_type: "image/png".into(),
                        file_name: None,
                        download: false,
                        body: MediaBody::Bytes(bytes),
                    })
                }
            }
            MediaKind::Avatar { device_id } => {
                let rows = service
                    .device_avatars()
                    .map_err(|e| RpcError::internal(e.to_string()))?;
                let found = rows.into_iter().find(|r| r.device_id == device_id);
                let row = found.ok_or_else(|| RpcError::not_found("头像不存在。"))?;
                let mime = if row.data.starts_with(b"GIF8") {
                    "image/gif"
                } else {
                    "image/png"
                };
                Ok(MediaResponse {
                    content_type: mime.to_owned(),
                    file_name: None,
                    download: false,
                    body: MediaBody::Bytes(row.data),
                })
            }
        }
    }
}

/// Wrapper storing `instance_id` directly so `WebRuntimeBackend::instance_id(&self) -> &str`
/// returns a clean borrowed slice without needing interior caching.
pub struct ControllerBackend {
    instance_id: String,
    inner: Arc<RuntimeController>,
}

impl ControllerBackend {
    pub fn new(inner: Arc<RuntimeController>) -> Arc<Self> {
        let instance_id = inner.service().change_hub().instance_id().to_owned();
        Arc::new(Self { instance_id, inner })
    }

    pub fn notify_topic(&self, topic: ChangeTopic) {
        self.inner.service().notify_topic(topic);
    }
}

impl WebRuntimeBackend for ControllerBackend {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn current_revision(&self) -> u64 {
        self.inner.current_revision()
    }

    fn capabilities(&self) -> Value {
        self.inner.capabilities()
    }

    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.inner.handle_rpc(method, params)
    }

    fn subscribe_changes(&self) -> Box<dyn ChangeReceiver> {
        self.inner.subscribe_changes()
    }

    fn resolve_media(&self, request: MediaRequest) -> Result<MediaResponse, RpcError> {
        self.inner.resolve_media(request)
    }
}

fn param_str(params: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = params.get(*key).and_then(Value::as_str) {
            return Some(val.to_owned());
        }
    }
    None
}

fn require_str(params: &Value, keys: &[&str]) -> Result<String, RpcError> {
    param_str(params, keys)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params(format!("缺少必要参数：{}", keys[0])))
}

fn require_u64(params: &Value, keys: &[&str]) -> Result<u64, RpcError> {
    for key in keys {
        if let Some(v) = params.get(*key).and_then(Value::as_u64) {
            return Ok(v);
        }
    }
    Err(RpcError::invalid_params(format!("缺少有效整数参数：{}", keys[0])))
}

fn parse_timeline_cursor(raw: &Value) -> Result<StoredTimelineCursor, RpcError> {
    let created_at = raw
        .get("created_at_ms")
        .or_else(|| raw.get("createdAtMs"))
        .and_then(Value::as_i64)
        .ok_or_else(|| RpcError::invalid_params("游标缺少 created_at_ms。"))?;
    let kind_str = raw
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("游标缺少 kind。"))?;
    let kind = match kind_str {
        "message" => StoredTimelineKind::Message,
        "file" => StoredTimelineKind::File,
        _ => return Err(RpcError::invalid_params("游标类型无效。")),
    };
    let id = raw
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params("游标缺少 id。"))?
        .to_owned();
    Ok(StoredTimelineCursor {
        created_at,
        kind,
        id,
    })
}

fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn device_sort_title(d: &Value) -> String {
    d["note"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| d["name"].as_str())
        .unwrap_or("")
        .to_owned()
}

fn pairing_state_str(state: PairingState) -> &'static str {
    match state {
        PairingState::None => "none",
        PairingState::PendingConfirmation => "pending_confirmation",
        PairingState::CommitUncertain => "commit_uncertain",
        PairingState::Available => "available",
    }
}

fn active_pairing_json(snap: ActivePairingSnapshot, hooks: &dyn PlatformHostHooks) -> Value {
    json!({
        "phase": snap.phase,
        "attempt_id": snap.attempt_id,
        "peer_id": snap.peer_id,
        "peer_name": snap.peer_name,
        "peer_address": hooks.rewrite_peer_address(snap.peer_address),
        "sas_code": snap.sas_code,
        "local_confirmed": snap.local_confirmed,
        "peer_confirmed": snap.peer_confirmed,
        "detail": snap.detail,
    })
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

fn peer_path_json(path: PeerPathSnapshot, hooks: &dyn PlatformHostHooks) -> Value {
    let addr = if path.transport_kind == TransportKind::Awdl {
        "AWDL 点对点".to_owned()
    } else {
        hooks.rewrite_peer_address(path.address)
    };
    json!({
        "transport_kind": path.transport_kind.as_str(),
        "address": addr,
        "verified": path.verified,
        "rtt_ms": path.rtt_ms,
        "is_active": path.is_active,
    })
}

fn online_peer_json(
    peer: OnlinePeerSnapshot,
    paths: Vec<PeerPathSnapshot>,
    hooks: &dyn PlatformHostHooks,
) -> Value {
    let addr = if peer.transport_kind == TransportKind::Awdl {
        "AWDL 点对点".to_owned()
    } else {
        hooks.rewrite_peer_address(peer.address)
    };
    json!({
        "device_id": peer.device_id,
        "display_name": peer.display_name,
        "address": addr,
        "transport_kind": peer.transport_kind.as_str(),
        "manual_override": peer.manual_override,
        "has_active_file_transfer": peer.has_active_file_transfer,
        "markdown_supported": peer.markdown_supported,
        "paths": paths.into_iter().map(|p| peer_path_json(p, hooks)).collect::<Vec<_>>(),
    })
}

fn pending_offer_json(offer: PendingFileOfferSnapshot) -> Value {
    let total_bytes = offer
        .files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.size));
    json!({
        "request_id": offer.request_id,
        "peer_id": offer.peer_id,
        "peer_name": offer.peer_name,
        "total_bytes": total_bytes,
        "files": offer.files.into_iter().map(|f| json!({
            "file_id": f.file_id,
            "name": f.name,
            "size": f.size,
        })).collect::<Vec<_>>(),
    })
}

fn device_relay_candidate_json(c: DeviceRelayPairingCandidate) -> Value {
    json!({
        "via": c.via.to_string(),
        "peer": c.peer.to_string(),
        "window": c.window.to_string(),
        "display_name": c.display_name,
    })
}

fn relay_status_json(status: RelayStatus) -> Value {
    let (state, label) = match status.state {
        RelayConnectionState::Disabled => ("disabled", "已关闭"),
        RelayConnectionState::NotConfigured => ("not_configured", "未配置中继地址"),
        RelayConnectionState::Connecting => ("connecting", "连接中…"),
        RelayConnectionState::Connected => ("connected", "已连接"),
        RelayConnectionState::Unreachable => ("unreachable", "无法连接中继"),
        RelayConnectionState::TlsError => ("tls_error", "TLS 校验失败"),
        RelayConnectionState::VersionMismatch => ("version_mismatch", "协议版本不兼容"),
        RelayConnectionState::RateLimited => ("rate_limited", "请求受限"),
        RelayConnectionState::InvalidUrl => ("invalid_url", "中继地址无效"),
        RelayConnectionState::Stopped => ("stopped", "已停止"),
    };
    json!({
        "state": state,
        "state_label": label,
        "enabled": status.enabled,
        "online": status.online,
        "used_bytes_today": status.used_bytes_today,
        "daily_budget_bytes": status.daily_budget_bytes,
        "matched_peers": status.matched_peers,
        "last_error": status.last_error,
        "server_version": status.server_version,
        "pairing_available": status.pairing_available,
    })
}

fn sanitize_group_timeline_for_web(resp: &mut Value) {
    let Some(events) = resp.get_mut("events").and_then(Value::as_array_mut) else {
        return;
    };
    for event in events {
        if let Some(asset) = event.get_mut("asset").and_then(Value::as_object_mut) {
            asset.remove("local_path");
        }
        let hash = event
            .get("payload")
            .and_then(|p| p.get("hash"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(sticker) = event.get_mut("sticker").and_then(Value::as_object_mut) {
            if let Some(hash) = hash {
                if sticker.get("original_path").and_then(Value::as_str).is_some() {
                    sticker.insert(
                        "original_path".into(),
                        Value::String(format!("web-sticker-orig:{hash}")),
                    );
                }
                if sticker.get("thumb_path").and_then(Value::as_str).is_some() {
                    sticker.insert(
                        "thumb_path".into(),
                        Value::String(format!("web-sticker-thumb:{hash}")),
                    );
                }
            } else {
                sticker.remove("original_path");
                sticker.remove("thumb_path");
            }
        }
    }
}

fn chat_message_json(
    service: &CoreService,
    peer_id: &str,
    msg: dropcat_storage::Message,
) -> Value {
    let markdown = service.message_markdown(&msg);
    let direction = match msg.direction {
        StoredDirection::Incoming => "incoming",
        StoredDirection::Outgoing => "outgoing",
    };
    let status = match msg.status {
        StoredMessageStatus::Pending => "pending",
        StoredMessageStatus::Acknowledged => "acknowledged",
        StoredMessageStatus::Failed => "failed",
        StoredMessageStatus::Unknown => "unknown",
        StoredMessageStatus::Received => "received",
    };
    let format = match msg.format {
        StoredMessageFormat::Plain => "plain",
        StoredMessageFormat::Markdown => "markdown",
    };
    let sticker = service
        .sticker_message_info_for_peer(peer_id, &msg.id)
        .ok()
        .flatten()
        .map(|s| {
            let pack_kind = match s.pack_kind {
                StoredStickerPackKind::Builtin => "builtin",
                StoredStickerPackKind::Custom => "custom",
            };
            let asset_state = match s.asset_state {
                StoredStickerAssetState::Missing => "missing",
                StoredStickerAssetState::Pending => "pending",
                StoredStickerAssetState::Available => "available",
            };
            let available = s.asset_state == StoredStickerAssetState::Available;
            json!({
                "hash": s.hash,
                "mime": s.mime,
                "byte_size": s.byte_size,
                "pack_kind": pack_kind,
                "pack_name": s.pack_name,
                "title": s.title,
                "asset_state": asset_state,
                "thumb_path": available.then(|| format!("web-sticker-thumb:{}", s.hash)),
                "original_path": available.then(|| format!("web-sticker-orig:{}", s.hash)),
            })
        });
    let mut obj = json!({
        "sender_id": msg.sender_id,
        "message_id": msg.id,
        "direction": direction,
        "text": msg.text,
        "format": format,
        "status": status,
        "created_at_ms": msg.created_at,
        "recalled_at_ms": msg.recalled_at,
        "read_at_ms": msg.read_at,
    });
    if let Some(nodes) = markdown {
        obj["markdown"] = serde_json::to_value(nodes).unwrap_or(Value::Null);
    }
    if let Some(st) = sticker {
        obj["sticker"] = st;
    }
    obj
}

fn file_transfer_json(rec: FileTransferRecord) -> Value {
    let direction = match rec.direction {
        StoredDirection::Incoming => "incoming",
        StoredDirection::Outgoing => "outgoing",
    };
    let kind = match rec.kind {
        StoredFileKind::File => "file",
        StoredFileKind::Image => "image",
    };
    let status = if rec.is_waiting_for_resume() {
        "waiting_for_resume"
    } else {
        match rec.status {
            StoredTransferStatus::Pending => "pending",
            StoredTransferStatus::Accepted => "accepted",
            StoredTransferStatus::Transferring => "transferring",
            StoredTransferStatus::Completed => "completed",
            StoredTransferStatus::Failed => "failed",
            StoredTransferStatus::Rejected => "rejected",
        }
    };
    let error = rec.display_error().map(str::to_owned);
    let has_local = rec
        .local_path
        .as_deref()
        .is_some_and(|p| Path::new(p).is_file());
    json!({
        "file_id": rec.file_id,
        "request_id": rec.request_id,
        "direction": direction,
        "kind": kind,
        "name": rec.name,
        "total_bytes": rec.size,
        "transferred_bytes": rec.bytes_transferred,
        "status": status,
        "local_path": has_local.then(|| format!("web-file:{}", rec.file_id)),
        "digest": rec.digest,
        "error": error,
        "created_at_ms": rec.created_at,
        "recalled_at_ms": rec.recalled_at,
        "read_at_ms": rec.read_at,
    })
}

fn settings_to_json(s: &StoredSettings) -> Value {
    json!({
        "device_name": s.device_name,
        "download_directory": s.download_directory,
        "pairing_notifications": s.pairing_notifications,
        "file_notifications": s.file_notifications,
        "message_notifications": s.message_notifications,
        "launch_at_login": s.launch_at_login,
        "background_on_close": s.background_on_close,
        "file_transfer_prompt": s.file_transfer_prompt,
        "relay_enabled": s.relay_enabled,
        "relay_url": s.relay_url,
        "web_enabled": s.web_enabled,
        "web_port": s.web_port,
        "web_tls_mode": s.web_tls_mode.as_str(),
        "web_tls_cert_path": s.web_tls_cert_path,
        "web_tls_key_path": s.web_tls_key_path,
    })
}

pub fn storage_tls_to_web(mode: StoredWebTlsMode) -> dropcat_web::WebTlsMode {
    match mode {
        StoredWebTlsMode::Off => dropcat_web::WebTlsMode::Off,
        StoredWebTlsMode::CustomPem => dropcat_web::WebTlsMode::CustomPem,
        StoredWebTlsMode::SelfSigned => dropcat_web::WebTlsMode::SelfSigned,
    }
}

pub fn web_tls_to_storage(mode: dropcat_web::WebTlsMode) -> StoredWebTlsMode {
    match mode {
        dropcat_web::WebTlsMode::Off => StoredWebTlsMode::Off,
        dropcat_web::WebTlsMode::CustomPem => StoredWebTlsMode::CustomPem,
        dropcat_web::WebTlsMode::SelfSigned => StoredWebTlsMode::SelfSigned,
    }
}

fn avatar_data_url(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mime = if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else {
        "image/png"
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    Some(format!("data:{mime};base64,{encoded}"))
}

fn normalize_avatar_bytes(bytes: &[u8]) -> Result<Vec<u8>, RpcError> {
    if bytes.len() <= dropcat_storage::MAX_DEVICE_AVATAR_BYTES && bytes.starts_with(b"GIF8") {
        return Ok(bytes.to_vec());
    }
    let img = image::load_from_memory(bytes)
        .map_err(|_| RpcError::invalid_params("不支持的头像图片格式。"))?;
    let resized = img.thumbnail(256, 256);
    let mut out = Cursor::new(Vec::new());
    resized
        .write_to(&mut out, image::ImageFormat::Png)
        .map_err(|_| RpcError::internal("无法编码头像图片。"))?;
    Ok(out.into_inner())
}

fn make_image_thumbnail(path: &Path) -> Result<Vec<u8>, RpcError> {
    let reader = image::ImageReader::open(path)
        .map_err(|_| RpcError::not_found("无法打开图片文件。"))?
        .with_guessed_format()
        .map_err(|_| RpcError::invalid_params("无法识别图片格式。"))?;
    let img = reader
        .decode()
        .map_err(|_| RpcError::invalid_params("无法解码图片。"))?;
    let thumb = img.thumbnail(480, 480);
    let mut out = Cursor::new(Vec::new());
    thumb
        .write_to(&mut out, image::ImageFormat::Png)
        .map_err(|_| RpcError::internal("无法生成图片缩略图。"))?;
    Ok(out.into_inner())
}

fn mime_from_name(name: &str) -> &'static str {
    match Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("txt") | Some("md") => "text/plain; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}
