#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod database_key;
mod discovery;
mod identity;
mod platform;
mod state;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{DragDropEvent, Emitter, LogicalSize, Manager, PhysicalPosition, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;

use crate::discovery::DiscoveredCandidateDto;
use crate::identity::IdentitySnapshot;
use crate::platform::{
    copy_image_to_clipboard as copy_image_file_to_clipboard,
    load_viewer_image as load_viewer_image_file, open_in_file_manager,
    open_release_url as open_release_link, pick_regular_files, pick_save_directory,
    save_image_as as save_image_file_as, LoginItemStatusDto, ViewerImagePayload,
};
use crate::state::{
    AppSnapshotDto, AppState, ChatFormat, ChatMessageDto, DeviceDto, DiscoveryScanPlanDto, FileTransferDto,
    PairingModeDto, RelayTestResultDto, SettingsDto, StickerPackDto, TimelineCursorDto, TimelinePageDto,
};

#[derive(Clone, serde::Serialize)]
struct CoreStatus {
    protocol_major: u16,
    protocol_minor: u16,
    available: bool,
    app_version: String,
}

#[derive(Clone, serde::Serialize)]
struct StateChangedPayload {
    sequence: u64,
}

#[derive(Clone, serde::Serialize)]
struct FileDropPayload {
    paths: Vec<String>,
}

#[derive(Clone, serde::Serialize)]
struct OpenChatPayload {
    peer_id: String,
}

const IMAGE_VIEWER_WINDOW_LABEL: &str = "image-viewer";

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ImageViewerItemDto {
    file_id: String,
    file_name: String,
    local_path: String,
    total_bytes: u64,
    created_at_ms: i64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ImageViewerSessionDto {
    items: Vec<ImageViewerItemDto>,
    current_index: usize,
}

#[derive(Default)]
struct ImageViewerState {
    session: Mutex<Option<ImageViewerSessionDto>>,
}

#[derive(serde::Serialize)]
struct NetworkMac {
    interface_name: String,
    mac: Option<String>,
}

#[derive(serde::Serialize)]
struct NetworkAddress {
    interface_name: String,
    address: String,
    prefix_length: u8,
    is_loopback: bool,
}

/// 更新检查所需的 GitHub 资源响应。由 Rust 侧发起请求，避免 WebView 的 CORS/CSP
/// 限制，并让 latest.json / 网页重定向等免 API 配额路径可用。
#[derive(serde::Serialize)]
struct UpdateResource {
    status: u16,
    url: String,
    body: String,
    rate_limit_reset: Option<u64>,
}

#[tauri::command]
async fn core_status(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<CoreStatus, String> {
    let version = dropcat_core::PROTOCOL_VERSION;
    let status = CoreStatus {
        protocol_major: version.major,
        protocol_minor: version.minor,
        available: state.listen_port() > 0,
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    app.emit("core-status", &status)
        .map_err(|error| error.to_string())?;
    Ok(status)
}

#[tauri::command]
async fn app_snapshot(state: State<'_, Arc<AppState>>) -> Result<AppSnapshotDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.app_snapshot())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn devices_snapshot(state: State<'_, Arc<AppState>>) -> Result<Vec<DeviceDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.devices_snapshot())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn device_avatars(
    state: State<'_, Arc<AppState>>,
    known_revision: Option<String>,
) -> Result<Option<state::DeviceAvatarsDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.device_avatars(known_revision.as_deref()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn choose_device_avatar(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = rfd::FileDialog::new()
            .set_title("选择本机头像")
            .add_filter("图片", &["png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff"])
            .pick_file()
        else {
            return Ok(false);
        };
        st.set_device_avatar(Some(&path))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reset_device_avatar(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.set_device_avatar(None))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_device_pinned(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    pinned: bool,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.set_device_pinned(&device_id, pinned))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_window_layout_mode(
    window: tauri::WebviewWindow,
    startup: State<'_, MainWindowStartup>,
    mode: String,
    width: Option<f64>,
    height: Option<f64>,
    initialize: bool,
) -> Result<bool, String> {
    let compact = mode == "compact";
    let (min_w, min_h, max_w, default_w, default_h) = if compact {
        (340.0, 420.0, Some(720.0), COMPACT_DEFAULT_WIDTH, COMPACT_DEFAULT_HEIGHT)
    } else {
        (760.0, 480.0, None, DESKTOP_DEFAULT_WIDTH, DESKTOP_DEFAULT_HEIGHT)
    };
    if compact && window.is_maximized().unwrap_or(false) {
        let _ = window.unmaximize();
    }
    let _ = window.set_min_size(Some(tauri::Size::Logical(LogicalSize::new(min_w, min_h))));
    if let Some(max_w) = max_w {
        let _ = window.set_max_size(Some(tauri::Size::Logical(LogicalSize::new(max_w, 10000.0))));
    } else {
        let _ = window.set_max_size(None::<tauri::Size>);
    }
    let _ = window.set_maximizable(!compact);

    let monitor = match window.current_monitor().ok().flatten() {
        Some(m) => Some(m),
        None => window.primary_monitor().ok().flatten(),
    };
    let mut target_w = width.filter(|v| v.is_finite() && *v > 0.0).unwrap_or(default_w);
    let mut target_h = height.filter(|v| v.is_finite() && *v > 0.0).unwrap_or(default_h);
    target_w = target_w.max(min_w);
    if let Some(max_w) = max_w {
        target_w = target_w.min(max_w);
    }
    target_h = target_h.max(min_h);

    if let Some(monitor) = monitor {
        let work_area = monitor.work_area();
        let scale = monitor.scale_factor();
        let max_work_w = (work_area.size.width as f64 / scale - 32.0).max(1.0);
        let max_work_h = (work_area.size.height as f64 / scale - 64.0).max(1.0);
        target_w = target_w.min(max_work_w);
        target_h = target_h.min(max_work_h);
        if !window.is_maximized().unwrap_or(false) {
            let _ = window.set_size(LogicalSize::new(target_w, target_h));
            if initialize && !window.is_visible().unwrap_or(false) {
                let x = work_area.position.x
                    + ((work_area.size.width as f64 - target_w * scale) / 2.0).max(0.0) as i32;
                let y = work_area.position.y
                    + ((work_area.size.height as f64 - (target_h + 64.0) * scale) / 2.0).max(0.0) as i32;
                let _ = window.set_position(PhysicalPosition::new(x, y));
            } else if let Ok(pos) = window.outer_position() {
                let win_w_px = (target_w * scale) as i32;
                let win_h_px = (target_h * scale) as i32;
                let min_x = work_area.position.x;
                let min_y = work_area.position.y;
                let max_x = (work_area.position.x + work_area.size.width as i32 - win_w_px).max(min_x);
                let max_y = (work_area.position.y + work_area.size.height as i32 - win_h_px).max(min_y);
                let clamped_x = pos.x.clamp(min_x, max_x);
                let clamped_y = pos.y.clamp(min_y, max_y);
                if clamped_x != pos.x || clamped_y != pos.y {
                    let _ = window.set_position(PhysicalPosition::new(clamped_x, clamped_y));
                }
            }
        }
    } else if !window.is_maximized().unwrap_or(false) {
        let _ = window.set_size(LogicalSize::new(target_w, target_h));
        if initialize && !window.is_visible().unwrap_or(false) {
            let _ = window.center();
        }
    }
    if initialize && window.label() == "main" {
        startup.reveal_once(&window)?;
    }
    Ok(true)
}

#[tauri::command]
async fn update_device_note(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    note: Option<String>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.update_device_note(&device_id, note))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn unpair_device(state: State<'_, Arc<AppState>>, device_id: String) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.unpair_device(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn connect_paired(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    ip_port: Option<String>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.connect_paired(&device_id, ip_port.as_deref()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn peer_paths(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<Vec<state::PeerPathDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.peer_paths(&device_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn switch_peer_transport(
    state: State<'_, Arc<AppState>>,
    device_id: String,
    transport_kind: String,
    ip_port: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.switch_peer_transport(&device_id, &transport_kind, &ip_port)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn enter_pairing_mode(
    state: State<'_, Arc<AppState>>,
    duration_seconds: u64,
) -> Result<PairingModeDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.enter_pairing_mode(duration_seconds))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn exit_pairing_mode(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.exit_pairing_mode())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn discovery_scan_plan(
    state: State<'_, Arc<AppState>>,
) -> Result<DiscoveryScanPlanDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.discovery_scan_plan())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn discovered_candidates(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<DiscoveredCandidateDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.discovered_candidates())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn connect_pairing(
    state: State<'_, Arc<AppState>>,
    host: String,
    port: u16,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.connect_pairing(&host, port))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn connect_pairing_via_relay(
    state: State<'_, Arc<AppState>>,
    did_prefix: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.connect_pairing_via_relay(&did_prefix))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn connect_pairing_via_device_relay(
    state: State<'_, Arc<AppState>>,
    via: String,
    peer: String,
    window_handle: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.connect_pairing_via_device_relay(&via, &peer, &window_handle)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn confirm_pairing(state: State<'_, Arc<AppState>>, attempt_id: u64) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.confirm_pairing(attempt_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reject_pairing(state: State<'_, Arc<AppState>>, attempt_id: u64) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.reject_pairing(attempt_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_pairing(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.clear_pairing())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn reset_identity(state: State<'_, Arc<AppState>>) -> Result<IdentitySnapshot, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.reset_identity())
        .await
        .map_err(|e| e.to_string())
}

/// 显式重置无法解密的加密历史库：写入标记并重启应用，下次启动在任何数据库
/// 连接打开前删除 history.sqlite 与密钥；devices.sqlite 与设备身份保留。
#[tauri::command]
async fn reset_local_history(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.request_local_history_reset())
        .await
        .map_err(|e| e.to_string())??;
    app.restart();
    #[allow(unreachable_code)]
    Ok(())
}

#[tauri::command]
async fn messages_list(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
) -> Result<Vec<ChatMessageDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.messages_list(&peer_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn timeline_page(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    mode: String,
    before: Option<TimelineCursorDto>,
    limit: Option<usize>,
) -> Result<TimelinePageDto, String> {
    let st = Arc::clone(state.inner());
    let limit = limit.unwrap_or(20).clamp(1, 200);
    tauri::async_runtime::spawn_blocking(move || st.timeline_page(&peer_id, &mode, before, limit))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn mark_conversation_read(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    cursor: Option<TimelineCursorDto>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.mark_conversation_read(&peer_id, cursor))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_web_status(
    state: State<'_, Arc<AppState>>,
) -> Result<dropcat_web::WebServerStatus, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || Ok(st.web_status()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_web_config(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
    port: u16,
    tls_mode: String,
    cert_path: Option<String>,
    key_path: Option<String>,
) -> Result<dropcat_web::WebServerStatus, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.update_web_config(enabled, port, &tls_mode, cert_path, key_path)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn generate_web_self_signed_cert(
    state: State<'_, Arc<AppState>>,
) -> Result<dropcat_web::SelfSignedCertInfo, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.generate_web_self_signed_cert())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn create_web_bootstrap_url(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.create_web_bootstrap_url())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_web_in_browser(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    let url = tauri::async_runtime::spawn_blocking(move || st.create_web_bootstrap_url())
        .await
        .map_err(|e| e.to_string())??;
    crate::platform::open_chat_url(&url)?;
    Ok(url)
}

#[tauri::command]
async fn revoke_web_sessions(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.revoke_web_sessions();
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn send_message(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    text: String,
    format: Option<ChatFormat>,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.send_message(&peer_id, &text, format.unwrap_or_default()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn group_request(
    state: State<'_, Arc<AppState>>,
    request: dropcat_core::service::GroupRequest,
) -> Result<serde_json::Value, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.group_request(request))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn retry_message(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    message_id: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.retry_message(&peer_id, &message_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn recall_message(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    message_id: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.recall_message(&peer_id, &message_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn recall_file(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    file_id: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.recall_file(&peer_id, &file_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_history(state: State<'_, Arc<AppState>>, peer_id: String) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.clear_history(&peer_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_session(state: State<'_, Arc<AppState>>, peer_id: String) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.clear_session(&peer_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn download_and_open_update(url: String, version: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::platform::download_and_open_installer(&url, &version)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clipboard_file_paths() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(crate::platform::clipboard_file_paths)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clipboard_image_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        crate::platform::clipboard_image_path().map(|opt| opt.map(|p| p.display().to_string()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn files_list(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
) -> Result<Vec<FileTransferDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.files_list(&peer_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn send_files(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    paths: Vec<String>,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.send_files(&peer_id, paths))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_pasted_image(data: Vec<u8>, extension: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::platform::save_pasted_image(&data, &extension)
            .map(|path| path.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn image_thumbnail(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::platform::image_thumbnail_data_url(std::path::Path::new(&path))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_files() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(pick_regular_files)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_directory(initial_dir: Option<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pick_save_directory(initial_dir.as_deref().map(Path::new))
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_sticker(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    hash_hex: String,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.send_sticker(&peer_id, &hash_hex))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sticker_thumb(
    state: State<'_, Arc<AppState>>,
    hash_hex: String,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.sticker_thumb_data_url(&hash_hex))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sticker_packs(state: State<'_, Arc<AppState>>) -> Result<Vec<StickerPackDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.sticker_packs())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn import_sticker_pack(
    state: State<'_, Arc<AppState>>,
    path: String,
    is_zip: bool,
) -> Result<Vec<StickerPackDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.import_sticker_pack(&path, is_zip))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_sticker_pack(
    state: State<'_, Arc<AppState>>,
    pack_id: String,
) -> Result<Vec<StickerPackDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.delete_sticker_pack(&pack_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn add_sticker_to_pack(
    state: State<'_, Arc<AppState>>,
    hash_hex: String,
    pack_id: Option<String>,
    pack_name: Option<String>,
    title: Option<String>,
) -> Result<Vec<StickerPackDto>, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.add_sticker_to_pack(&hash_hex, pack_id.as_deref(), pack_name.as_deref(), title.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_sticker_zip() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("导入表情包压缩包")
            .add_filter("表情包压缩包", &["zip"])
            .pick_file()
            .map(|path| path.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_sticker_folder() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("导入表情包文件夹")
            .pick_folder()
            .map(|path| path.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sticker_preview(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::platform::sticker_preview_data_url(std::path::Path::new(&path))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn send_images(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    paths: Vec<String>,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.send_images(&peer_id, paths))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn accept_file_offer(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    save_dir: Option<String>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.accept_file_offer(&request_id, save_dir.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reject_file_offer(
    state: State<'_, Arc<AppState>>,
    request_id: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.reject_file_offer(&request_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_in_explorer(path: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        open_in_file_manager(Path::new(&path))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_image_viewer(
    app: tauri::AppHandle,
    viewer_state: State<'_, Arc<ImageViewerState>>,
    items: Vec<ImageViewerItemDto>,
    initial_file_id: String,
) -> Result<bool, String> {
    if items.is_empty() {
        return Err("没有可预览的图片。".into());
    }
    let current_index = items
        .iter()
        .position(|item| item.file_id == initial_file_id)
        .unwrap_or(0);
    let initial_title = items[current_index].file_name.clone();
    let session = ImageViewerSessionDto {
        items,
        current_index,
    };
    {
        let mut guard = viewer_state
            .session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *guard = Some(session.clone());
    }

    if let Some(window) = app.get_webview_window(IMAGE_VIEWER_WINDOW_LABEL) {
        let title = if initial_title.trim().is_empty() {
            "图片浏览器".to_owned()
        } else {
            format!("{initial_title} - 图片浏览器")
        };
        let _ = window.set_title(&title);
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.emit("dropcat-image-viewer-updated", &session);
        return Ok(true);
    }

    let (init_w, init_h) = app
        .get_webview_window("main")
        .and_then(|main_win| main_win.current_monitor().ok().flatten())
        .or_else(|| app.primary_monitor().ok().flatten())
        .map(|monitor| {
            let work = monitor.work_area();
            let scale = monitor.scale_factor().max(1.0);
            let avail_w = (work.size.width as f64 / scale).max(560.0);
            let avail_h = (work.size.height as f64 / scale).max(440.0);
            (
                (avail_w * 0.82).clamp(560.0, 1060.0),
                (avail_h * 0.82).clamp(440.0, 740.0),
            )
        })
        .unwrap_or((920.0, 680.0));

    let title = if initial_title.trim().is_empty() {
        "图片浏览器".to_owned()
    } else {
        format!("{initial_title} - 图片浏览器")
    };
    let builder = tauri::WebviewWindowBuilder::new(
        &app,
        IMAGE_VIEWER_WINDOW_LABEL,
        tauri::WebviewUrl::App("index.html?viewer=1".into()),
    )
    .title(&title)
    .inner_size(init_w, init_h)
    .min_inner_size(520.0, 400.0)
    .resizable(true)
    .maximizable(true)
    .center();

    let window = builder
        .build()
        .map_err(|e| format!("无法打开图片浏览器窗口：{e}"))?;
    #[cfg(windows)]
    configure_windows_webview(&window);
    let _ = window.show();
    let _ = window.set_focus();
    Ok(true)
}

#[tauri::command]
async fn get_image_viewer_session(
    viewer_state: State<'_, Arc<ImageViewerState>>,
) -> Result<Option<ImageViewerSessionDto>, String> {
    let guard = viewer_state
        .session
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    Ok(guard.clone())
}

#[tauri::command]
async fn load_viewer_image(path: String) -> Result<ViewerImagePayload, String> {
    tauri::async_runtime::spawn_blocking(move || load_viewer_image_file(Path::new(&path)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn copy_image_to_clipboard(path: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        copy_image_file_to_clipboard(Path::new(&path))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_image_as(path: String, file_name: Option<String>) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        save_image_file_as(Path::new(&path), file_name.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn close_image_viewer(app: tauri::AppHandle) -> Result<bool, String> {
    if let Some(window) = app.get_webview_window(IMAGE_VIEWER_WINDOW_LABEL) {
        let _ = window.close();
    }
    Ok(true)
}

#[tauri::command]
async fn open_release_url(url: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        open_release_link(&url)?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_chat_url(url: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::platform::open_chat_url(&url)?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 更新检查允许访问的 GitHub 地址：仅本仓库 Release、API 与 Release 资产 CDN，HTTPS。
fn is_allowed_update_fetch_url(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();
    match host.as_str() {
        "github.com" => path.starts_with("/chaoccwang/dropcat/"),
        "api.github.com" => path.starts_with("/repos/chaoccwang/dropcat/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    }
}

/// 抓取更新检查所需的 GitHub 页面/清单。
///
/// 前端运行在 WebView 中，`fetch` 访问 github.com 会被 CORS 拒绝、访问其他域名还会被
/// CSP 拦截，因此统一由 Rust 侧发起请求；`latest.json` 与 `/releases/latest` 跳转都
/// 不消耗 api.github.com 的 60 次/小时/IP 配额。
#[tauri::command]
async fn fetch_update_resource(
    url: String,
    accept: Option<String>,
    timeout_ms: Option<u64>,
    api_version: Option<String>,
) -> Result<UpdateResource, String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| "更新地址无效".to_string())?;
    if !is_allowed_update_fetch_url(&parsed) {
        return Err("拒绝访问未受信任的更新地址".into());
    }
    let accept = accept.filter(|value| {
        matches!(
            value.as_str(),
            "application/json" | "text/html" | "application/vnd.github+json"
        )
    });
    let api_version = api_version.filter(|value| {
        !value.is_empty()
            && value.len() <= 32
            && value.chars().all(|ch| ch.is_ascii_digit() || ch == '-')
    });
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(10_000).clamp(1_000, 15_000));
    let connect_timeout = Duration::from_secs(5).min(timeout);
    let client = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("更新请求重定向次数过多")
            } else if !is_allowed_update_fetch_url(attempt.url()) {
                attempt.error("更新请求重定向到未受信任的地址")
            } else {
                attempt.follow()
            }
        }))
        .user_agent(concat!("DropCat/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "无法初始化更新检查网络客户端".to_string())?;
    let mut request = client.get(parsed);
    if let Some(accept) = accept {
        request = request.header(reqwest::header::ACCEPT, accept);
    }
    if let Some(api_version) = api_version {
        request = request.header("x-github-api-version", api_version);
    }
    let response = request
        .send()
        .await
        .map_err(|error| format!("无法连接 GitHub：{error}"))?;
    let status = response.status().as_u16();
    let final_url = response.url().clone();
    if !is_allowed_update_fetch_url(&final_url) {
        return Err("更新请求被重定向到未受信任的地址".into());
    }
    let rate_limit_reset = response
        .headers()
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let body = response
        .text()
        .await
        .map_err(|error| format!("读取更新响应失败：{error}"))?;
    Ok(UpdateResource {
        status,
        url: final_url.to_string(),
        body,
        rate_limit_reset,
    })
}

#[tauri::command]
async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<SettingsDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.get_settings())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_settings(
    state: State<'_, Arc<AppState>>,
    settings: SettingsDto,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.save_settings(settings))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_device_relay_settings(
    state: State<'_, Arc<AppState>>,
) -> Result<state::DeviceRelaySettingsDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.get_device_relay_settings())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn update_device_relay_settings(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<AppState>>,
    enabled: Option<bool>,
    mark_intro_seen: bool,
) -> Result<state::DeviceRelaySettingsDto, String> {
    if mark_intro_seen
        && (window.label() != "main"
            || !window.is_visible().unwrap_or(false)
            || window.is_minimized().unwrap_or(true)
            || !window.is_focused().unwrap_or(false))
    {
        return Err("请在主窗口处于前台时重试保存设备中继提示。".into());
    }
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        st.update_device_relay_settings(enabled, mark_intro_seen)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn test_relay_connection(
    state: State<'_, Arc<AppState>>,
    relay_url: String,
) -> Result<RelayTestResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.test_relay_connection(relay_url))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_launch_at_login(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<LoginItemStatusDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.set_launch_at_login(enabled))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn system_hostname() -> Result<String, String> {
    dropcat_core::network_info::system_hostname().map_err(|error| error.to_string())
}

#[tauri::command]
async fn network_macs() -> Result<Vec<NetworkMac>, String> {
    dropcat_core::network_info::network_macs()
        .map(|interfaces| {
            interfaces
                .into_iter()
                .map(|interface| NetworkMac {
                    interface_name: interface.interface_name,
                    mac: interface.mac.map(|bytes| {
                        bytes
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<Vec<_>>()
                            .join(":")
                    }),
                })
                .collect()
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn network_addresses() -> Result<Vec<NetworkAddress>, String> {
    dropcat_core::network_info::network_addresses()
        .map(|addresses| {
            addresses
                .into_iter()
                .map(|address| NetworkAddress {
                    interface_name: address.interface_name,
                    address: address.address.to_string(),
                    prefix_length: address.prefix_length,
                    is_loopback: address.is_loopback,
                })
                .collect()
        })
        .map_err(|error| error.to_string())
}

const DESKTOP_DEFAULT_WIDTH: f64 = 960.0;
const DESKTOP_DEFAULT_HEIGHT: f64 = 680.0;
const COMPACT_DEFAULT_WIDTH: f64 = 440.0;
const COMPACT_DEFAULT_HEIGHT: f64 = 680.0;

struct MainWindowStartup {
    background: bool,
    revealed: AtomicBool,
}

impl MainWindowStartup {
    fn reveal_once(&self, window: &tauri::WebviewWindow) -> Result<(), String> {
        if !self.background && !self.revealed.swap(true, Ordering::AcqRel) {
            if let Err(error) = window.show() {
                self.revealed.store(false, Ordering::Release);
                return Err(error.to_string());
            }
        }
        Ok(())
    }
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        app.state::<MainWindowStartup>().revealed.store(true, Ordering::Release);
        let _ = window.unminimize();
        let _ = window.show();
        // Windows 后台/托盘窗口从通知或托盘点击唤起时，短暂置顶可稳定切到前景。
        let _ = window.set_always_on_top(true);
        let _ = window.set_focus();
        let _ = window.set_always_on_top(false);
    }
}

/// 只允许运行一个抛猫实例：重复启动时激活已有窗口并退出本进程，
/// 避免两个进程争抢监听端口（第二个实例会退回随机端口）与设备身份/存储状态。
#[cfg(windows)]
fn ensure_single_instance(background: bool) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    let mutex_name: Vec<u16> = "Local\\DropCat.SingleInstance\0".encode_utf16().collect();
    unsafe { SetLastError(0) };
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr()) };
    // 句柄不主动关闭：保持到进程退出，由系统回收。
    if handle.is_null() || unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        // 无法创建互斥量时放行，避免误拦启动。
        return true;
    }

    if background {
        return false;
    }

    // 已有实例在运行（可能最小化到托盘），把它带回前台后退出。
    let title: Vec<u16> = "抛猫\0".encode_utf16().collect();
    let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
    false
}

#[cfg(not(windows))]
fn ensure_single_instance(_background: bool) -> bool {
    true
}

fn crash_log_path() -> std::path::PathBuf {
    crate::platform::default_log_file_path(&crate::platform::default_data_dir())
        .with_file_name("dropcat-crash.log")
}

/// 在 GUI 子系统下 panic/启动失败不会显示任何控制台输出；这里写崩溃日志并弹窗。
fn report_startup_failure(message: &str) {
    let path = crash_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, message);
    let _ = rfd::MessageDialog::new()
        .set_title("抛猫启动失败")
        .set_description(message)
        .set_level(rfd::MessageLevel::Error)
        .show();
}

fn install_startup_diagnostics() {
    std::panic::set_hook(Box::new(|info| {
        report_startup_failure(&format!(
            "抛猫遇到未处理的错误：\n{info}\n\n崩溃日志：{}",
            crash_log_path().display()
        ));
    }));
}

fn main() {
    install_startup_diagnostics();
    let background = std::env::args_os().any(|arg| arg == "--background");
    if !ensure_single_instance(background) {
        if background {
            return;
        }
        report_startup_failure(
            "抛猫已在运行（可能在托盘或已隐藏）。\n请从任务栏/托盘打开，或在任务管理器中结束 DropCat.exe 后重试。",
        );
        return;
    }
    let app_state = match AppState::initialize_default() {
        Ok(state) => state,
        Err(err) => {
            report_startup_failure(&format!(
                "初始化抛猫核心服务失败：{err}\n\n数据目录：{}",
                crate::platform::default_data_dir().display()
            ));
            return;
        }
    };
    crate::platform::ensure_notification_shortcut();
    let stop_poller = Arc::new(AtomicBool::new(false));
    let stop_poller_setup = Arc::clone(&stop_poller);
    let state_for_setup = Arc::clone(&app_state);
    let state_for_window = Arc::clone(&app_state);
    let stop_for_exit = Arc::clone(&stop_poller);
    let state_for_exit = Arc::clone(&app_state);
    let viewer_state = Arc::new(ImageViewerState::default());
    let viewer_state_for_window = Arc::clone(&viewer_state);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(app_state)
        .manage(viewer_state)
        .manage(MainWindowStartup { background, revealed: AtomicBool::new(false) })
        .invoke_handler(tauri::generate_handler![
            core_status,
            app_snapshot,
            devices_snapshot,
            device_avatars,
            choose_device_avatar,
            reset_device_avatar,
            set_device_pinned,
            set_window_layout_mode,
            update_device_note,
            unpair_device,
            connect_paired,
            peer_paths,
            switch_peer_transport,
            enter_pairing_mode,
            exit_pairing_mode,
            discovery_scan_plan,
            discovered_candidates,
            connect_pairing,
            connect_pairing_via_relay,
            connect_pairing_via_device_relay,
            confirm_pairing,
            reject_pairing,
            clear_pairing,
            reset_identity,
            reset_local_history,
            messages_list,
            timeline_page,
            mark_conversation_read,
            send_message,
            group_request,
            retry_message,
            recall_message,
            recall_file,
            clear_history,
            clear_session,
            clipboard_file_paths,
            clipboard_image_path,
            download_and_open_update,
            files_list,
            send_files,
            send_images,
            send_sticker,
            sticker_thumb,
            sticker_packs,
            import_sticker_pack,
            delete_sticker_pack,
            add_sticker_to_pack,
            pick_sticker_zip,
            pick_sticker_folder,
            sticker_preview,
            save_pasted_image,
            image_thumbnail,
            pick_files,
            pick_directory,
            accept_file_offer,
            reject_file_offer,
            open_in_explorer,
            open_image_viewer,
            get_image_viewer_session,
            load_viewer_image,
            copy_image_to_clipboard,
            save_image_as,
            close_image_viewer,
            open_release_url,
            open_chat_url,
            fetch_update_resource,
            get_settings,
            save_settings,
            get_web_status,
            update_web_config,
            generate_web_self_signed_cert,
            create_web_bootstrap_url,
            open_web_in_browser,
            revoke_web_sessions,
            get_device_relay_settings,
            update_device_relay_settings,
            test_relay_connection,
            set_launch_at_login,
            network_addresses,
            network_macs,
            system_hostname
        ])
        .setup(move |app| {
            // Keep the main window hidden until the frontend applies its saved mode and size.
            if let Some(window) = app.get_webview_window("main") {
                #[cfg(windows)]
                configure_windows_webview(&window);
                if !background {
                    // The boot error screen must remain accessible if the frontend never mounts.
                    let handle = app.handle().clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(9));
                        let show = handle.clone();
                        let _ = handle.run_on_main_thread(move || {
                            if let Some(window) = show.get_webview_window("main") {
                                let _ = show.state::<MainWindowStartup>().reveal_once(&window);
                            }
                        });
                    });
                }
            }

            // 1.5 按需恢复本地 Web 模式（仅在配置已启用时动态加载服务）
            if let Ok(res_dir) = app.path().resource_dir() {
                let candidate = res_dir.join("web-ui");
                if candidate.join("index.html").is_file() {
                    state_for_setup.set_web_static_dir(candidate);
                }
            }
            state_for_setup.start_web_if_enabled();

            // 2. 构建系统托盘（显示主窗口、在浏览器打开、开关配对模式、明确退出抛猫）
            let show_item = MenuItem::with_id(app, "show", "显示抛猫主窗口", true, None::<&str>)?;
            let open_web_item =
                MenuItem::with_id(app, "open_web", "在浏览器中打开抛猫", true, None::<&str>)?;
            let pair_on =
                MenuItem::with_id(app, "pair_on", "开启配对模式（3 分钟）", true, None::<&str>)?;
            let pair_off = MenuItem::with_id(app, "pair_off", "退出配对模式", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出抛猫", true, None::<&str>)?;
            let tray_menu = Menu::with_items(
                app,
                &[&show_item, &open_web_item, &pair_on, &pair_off, &quit_item],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("抛猫（DropCat）· 局域网安全文件与消息");
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let st_tray = Arc::clone(&state_for_setup);
            let stop_tray = Arc::clone(&stop_poller_setup);
            tray_builder
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "open_web" => {
                        if let Ok(url) = st_tray.create_web_bootstrap_url() {
                            let _ = crate::platform::open_chat_url(&url);
                        } else {
                            show_main_window(app);
                        }
                    }
                    "pair_on" => {
                        let _ = st_tray.enter_pairing_mode(180);
                        let _ = app.emit(
                            "dropcat-state-changed",
                            StateChangedPayload {
                                sequence: st_tray.current_sequence(),
                            },
                        );
                    }
                    "pair_off" => {
                        let _ = st_tray.exit_pairing_mode();
                        let _ = app.emit(
                            "dropcat-state-changed",
                            StateChangedPayload {
                                sequence: st_tray.current_sequence(),
                            },
                        );
                    }
                    "quit" => {
                        stop_tray.store(true, Ordering::SeqCst);
                        st_tray.shutdown();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            // 2.5 注册系统通知点击回调：点击 Windows Toast 后唤起主窗口并跳转到对应会话
            let app_for_notif = app.handle().clone();
            let _ = app.notification().on_action(move |performed| {
                let peer_id = performed
                    .notification()
                    .and_then(|n| n.extra().get("peerId"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let handle = app_for_notif.clone();
                let _ = app_for_notif.run_on_main_thread(move || {
                    show_main_window(&handle);
                    if let Some(peer_id) = peer_id {
                        let _ = handle.emit("dropcat-open-chat", OpenChatPayload { peer_id });
                    }
                });
            });

            // 3. 启动后台事件推送线程：核心序号、在线状态、配对或文件请求变化时通知前端刷新
            let handle_for_poll = app.handle().clone();
            let st_poll = Arc::clone(&state_for_setup);
            let stop_poll = Arc::clone(&stop_poller_setup);
            std::thread::Builder::new()
                .name("dropcat-win-events".into())
                .spawn(move || {
                    let mut last_rev = u64::MAX;
                    let mut last_cand_key = String::new();
                    while !stop_poll.load(Ordering::SeqCst) {
                        let rev = st_poll.current_revision();
                        let cand_key: String = st_poll
                            .discovered_candidates()
                            .into_iter()
                            .map(|c| format!("{}|{}:{}", c.id, c.address, c.port))
                            .collect::<Vec<_>>()
                            .join(";");
                        let cand_changed = cand_key != last_cand_key;
                        if cand_changed {
                            last_cand_key = cand_key;
                            st_poll.notify_discovery_changed();
                        }
                        if rev != last_rev || cand_changed {
                            last_rev = st_poll.current_revision();
                            let _ = handle_for_poll.emit(
                                "dropcat-state-changed",
                                StateChangedPayload { sequence: last_rev },
                            );
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                })?;

            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == IMAGE_VIEWER_WINDOW_LABEL {
                if matches!(event, WindowEvent::Destroyed) {
                    let mut guard = viewer_state_for_window
                        .session
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    *guard = None;
                }
                return;
            }
            if window.label() != "main" {
                return;
            }
            match event {
                WindowEvent::CloseRequested { api, .. } => {
                    if state_for_window.background_on_close() {
                        api.prevent_close();
                        let _ = window.hide();
                    } else {
                        if let Some(viewer) = window.app_handle().get_webview_window(IMAGE_VIEWER_WINDOW_LABEL) {
                            let _ = viewer.close();
                        }
                        stop_for_exit.store(true, Ordering::SeqCst);
                        state_for_exit.shutdown();
                    }
                }
                WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
                    let path_strings: Vec<String> = paths
                        .iter()
                        .filter_map(|p| p.to_str().map(str::to_owned))
                        .collect();
                    if !path_strings.is_empty() {
                        let _ = window.emit(
                            "dropcat-file-drop",
                            FileDropPayload {
                                paths: path_strings,
                            },
                        );
                    }
                }
                _ => {}
            }
        })
        .run(tauri::generate_context!())
        .unwrap_or_else(|err| report_startup_failure(&format!("启动窗口失败：{err}")));
}

#[cfg(windows)]
fn configure_windows_webview(window: &tauri::WebviewWindow) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2, ICoreWebView2NavigationCompletedEventArgs, ICoreWebView2Settings3,
        COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED,
    };
    use webview2_com::NavigationCompletedEventHandler;
    use windows_core::{Interface, HSTRING, PWSTR};

    let _ = window.with_webview(|wv| unsafe {
        let Ok(core) = wv.controller().CoreWebView2() else {
            return;
        };
        if let Ok(settings) = core.Settings() {
            let _ = settings.SetAreDefaultContextMenusEnabled(false);
            let _ = settings.SetIsBuiltInErrorPageEnabled(false);
            let _ = settings.SetIsStatusBarEnabled(false);
            if let Ok(settings3) = settings.cast::<ICoreWebView2Settings3>() {
                let _ = settings3.SetAreBrowserAcceleratorKeysEnabled(false);
            }
        }

        let showing_fallback = Arc::new(AtomicBool::new(false));
        let showing_fallback_cb = Arc::clone(&showing_fallback);
        let handler = NavigationCompletedEventHandler::create(Box::new(
            move |sender: Option<ICoreWebView2>,
                  args: Option<ICoreWebView2NavigationCompletedEventArgs>| {
                let Some(core) = sender else {
                    return Ok(());
                };
                let Some(args) = args else {
                    return Ok(());
                };
                let mut ok = windows_core::BOOL::from(false);
                if args.IsSuccess(&mut ok).is_err() || ok.as_bool() {
                    showing_fallback_cb.store(false, Ordering::SeqCst);
                    return Ok(());
                }
                let mut status = Default::default();
                if args.WebErrorStatus(&mut status).is_ok()
                    && status == COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED
                {
                    return Ok(());
                }
                if showing_fallback_cb.swap(true, Ordering::SeqCst) {
                    return Ok(());
                }
                let mut source_ptr = PWSTR::null();
                let target_url = if core.Source(&mut source_ptr).is_ok() && !source_ptr.is_null() {
                    let s = source_ptr.to_string().unwrap_or_default();
                    if s.starts_with("http://tauri.localhost")
                        || s.starts_with("https://tauri.localhost")
                        || s.starts_with("tauri://")
                    {
                        s
                    } else {
                        "http://tauri.localhost/".to_string()
                    }
                } else {
                    "http://tauri.localhost/".to_string()
                };
                let html = build_desktop_error_html(&target_url, status.0);
                let _ = core.NavigateToString(&HSTRING::from(html));
                Ok(())
            },
        ));
        let mut token = 0i64;
        let _ = core.add_NavigationCompleted(&handler, &mut token);
    });
}

#[cfg(windows)]
fn build_desktop_error_html(retry_url: &str, status_code: i32) -> String {
    let escaped_url = retry_url
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>抛猫</title>
<style>
  * {{ box-sizing: border-box; user-select: none; -webkit-user-select: none; }}
  html, body {{
    margin: 0; padding: 0; width: 100%; height: 100%;
    background: #f3f5f9; color: #182437;
    font-family: "Segoe UI", "Microsoft YaHei UI", system-ui, sans-serif;
    display: flex; align-items: center; justify-content: center;
  }}
  .panel {{
    width: min(360px, calc(100vw - 32px));
    background: #ffffff;
    border: 1px solid #d9e1ec;
    border-radius: 14px;
    padding: 22px 20px;
    box-shadow: 0 12px 30px rgba(24, 36, 55, 0.10);
  }}
  .badge {{
    width: 40px; height: 40px; border-radius: 10px;
    background: #fdecec; color: #cf3638;
    display: grid; place-items: center; margin-bottom: 14px;
    font-size: 18px; font-weight: 700;
  }}
  h1 {{ margin: 0 0 8px; font-size: 16px; font-weight: 700; color: #182437; }}
  p {{ margin: 0 0 14px; font-size: 12.5px; line-height: 1.6; color: #5b6b82; }}
  .code {{
    font-family: Consolas, monospace; font-size: 11px; color: #6c7c93;
    background: #f6f8fb; border: 1px solid #e4eaf2; border-radius: 8px;
    padding: 7px 10px; margin-bottom: 16px;
  }}
  .actions {{ display: flex; gap: 8px; justify-content: flex-end; }}
  button {{
    border: 1px solid #2d6cdf; background: #2d6cdf; color: #fff;
    border-radius: 8px; padding: 7px 14px; font-size: 12.5px; font-weight: 600;
    cursor: pointer; font-family: inherit;
  }}
  button:hover {{ background: #2359bd; }}
</style>
</head>
<body oncontextmenu="return false;">
  <main class="panel" role="alert">
    <div class="badge" aria-hidden="true">!</div>
    <h1>抛猫界面加载受阻</h1>
    <p>桌面前端资源暂时未能正常加载，本地核心服务未受影响。请点击下方按钮重新载入界面；若反复出现，请重新安装抛猫安装包。</p>
    <div class="code">错误状态码：WV2-{status_code}</div>
    <div class="actions">
      <button type="button" onclick="window.location.replace('{escaped_url}')">重新载入</button>
    </div>
  </main>
</body>
</html>"#
    )
}

#[cfg(test)]
mod update_fetch_tests {
    use super::is_allowed_update_fetch_url;

    fn allowed(raw: &str) -> bool {
        is_allowed_update_fetch_url(&reqwest::Url::parse(raw).unwrap())
    }

    #[test]
    fn allows_only_dropcat_https_endpoints() {
        assert!(allowed(
            "https://github.com/ChaoCcWang/DropCat/releases/latest"
        ));
        assert!(allowed(
            "https://github.com/ChaoCcWang/DropCat/releases/latest/download/latest.json"
        ));
        assert!(allowed(
            "https://github.com/ChaoCcWang/DropCat/releases/expanded_assets/v0.1.12"
        ));
        assert!(allowed(
            "https://api.github.com/repos/ChaoCcWang/DropCat/releases/latest"
        ));
        assert!(allowed(
            "https://release-assets.githubusercontent.com/github-production-release-asset/x"
        ));
        assert!(!allowed(
            "https://github.com/other/repo/releases/latest"
        ));
        assert!(!allowed(
            "http://github.com/ChaoCcWang/DropCat/releases/latest"
        ));
        assert!(!allowed(
            "https://evil.example.com/ChaoCcWang/DropCat/"
        ));
        assert!(!allowed(
            "https://api.github.com/repos/other/repo/releases/latest"
        ));
        assert!(!allowed(
            "https://raw.githubusercontent.com/ChaoCcWang/DropCat/main/README.md"
        ));
        assert!(!allowed("file:///etc/passwd"));
    }
}
