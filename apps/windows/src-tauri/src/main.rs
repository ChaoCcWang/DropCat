#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod discovery;
mod identity;
mod platform;
mod state;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{DragDropEvent, Emitter, LogicalSize, Manager, PhysicalPosition, State, WindowEvent};

use crate::discovery::DiscoveredCandidateDto;
use crate::identity::IdentitySnapshot;
use crate::platform::{
    open_in_file_manager, open_release_url as open_release_link, pick_regular_files,
    pick_save_directory, LoginItemStatusDto,
};
use crate::state::{
    AppSnapshotDto, AppState, ChatMessageDto, DeviceDto, DiscoveryScanPlanDto, FileTransferDto,
    PairingModeDto, RelayTestResultDto, SettingsDto,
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
async fn unpair_device(
    state: State<'_, Arc<AppState>>,
    device_id: String,
) -> Result<bool, String> {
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
async fn confirm_pairing(
    state: State<'_, Arc<AppState>>,
    attempt_id: u64,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.confirm_pairing(attempt_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reject_pairing(
    state: State<'_, Arc<AppState>>,
    attempt_id: u64,
) -> Result<bool, String> {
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
async fn send_message(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
    text: String,
) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.send_message(&peer_id, &text))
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
async fn clear_history(
    state: State<'_, Arc<AppState>>,
    peer_id: String,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.clear_history(&peer_id))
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
async fn accept_file_offer(
    state: State<'_, Arc<AppState>>,
    request_id: String,
    save_dir: Option<String>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.accept_file_offer(&request_id, save_dir.as_deref()))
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
async fn open_release_url(url: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        open_release_link(&url)?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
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
async fn set_relay_token(
    state: State<'_, Arc<AppState>>,
    token: Option<String>,
) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.set_relay_token(token))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn test_relay_connection(
    state: State<'_, Arc<AppState>>,
    relay_url: String,
    token_input: Option<String>,
) -> Result<RelayTestResultDto, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || st.test_relay_connection(relay_url, token_input))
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

const DEFAULT_WIDTH: f64 = 440.0;
const DEFAULT_HEIGHT: f64 = 680.0;

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn main() {
    let app_state = AppState::initialize_default().expect("初始化抛猫核心服务失败");
    let stop_poller = Arc::new(AtomicBool::new(false));
    let stop_poller_setup = Arc::clone(&stop_poller);
    let state_for_setup = Arc::clone(&app_state);
    let state_for_window = Arc::clone(&app_state);
    let stop_for_exit = Arc::clone(&stop_poller);
    let state_for_exit = Arc::clone(&app_state);

    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            core_status,
            app_snapshot,
            devices_snapshot,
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
            confirm_pairing,
            reject_pairing,
            clear_pairing,
            reset_identity,
            messages_list,
            send_message,
            retry_message,
            clear_history,
            files_list,
            send_files,
            pick_files,
            pick_directory,
            accept_file_offer,
            reject_file_offer,
            open_in_explorer,
            open_release_url,
            get_settings,
            save_settings,
            set_relay_token,
            test_relay_connection,
            set_launch_at_login,
            network_addresses,
            network_macs,
            system_hostname
        ])
        .setup(move |app| {
            // 1. 适配桌面可用工作区并居中展示 440×680 单栏窗口
            if let Some(window) = app.get_webview_window("main") {
                let monitor = match window.current_monitor()? {
                    Some(monitor) => Some(monitor),
                    None => window.primary_monitor()?,
                };
                if let Some(monitor) = monitor {
                    let work_area = monitor.work_area();
                    let scale = monitor.scale_factor();
                    let width =
                        DEFAULT_WIDTH.min((work_area.size.width as f64 / scale - 32.0).max(1.0));
                    let height =
                        DEFAULT_HEIGHT.min((work_area.size.height as f64 / scale - 64.0).max(1.0));
                    window.set_size(LogicalSize::new(width, height))?;
                    let x = work_area.position.x
                        + ((work_area.size.width as f64 - width * scale) / 2.0).max(0.0) as i32;
                    let y = work_area.position.y
                        + ((work_area.size.height as f64 - (height + 64.0) * scale) / 2.0).max(0.0)
                            as i32;
                    window.set_position(PhysicalPosition::new(x, y))?;
                } else {
                    window.center()?;
                }
                window.show()?;
            }

            // 2. 构建系统托盘（显示主窗口、开关配对模式、明确退出抛猫）
            let show_item = MenuItem::with_id(app, "show", "显示抛猫主窗口", true, None::<&str>)?;
            let pair_on =
                MenuItem::with_id(app, "pair_on", "开启配对模式（3 分钟）", true, None::<&str>)?;
            let pair_off =
                MenuItem::with_id(app, "pair_off", "退出配对模式", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出抛猫", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&show_item, &pair_on, &pair_off, &quit_item])?;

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

            // 3. 启动后台事件推送线程：核心序号、在线状态、配对或文件请求变化时通知前端刷新
            let handle_for_poll = app.handle().clone();
            let st_poll = Arc::clone(&state_for_setup);
            let stop_poll = Arc::clone(&stop_poller_setup);
            std::thread::Builder::new()
                .name("dropcat-win-events".into())
                .spawn(move || {
                    let mut last_seq = u64::MAX;
                    let mut last_cand_count = usize::MAX;
                    while !stop_poll.load(Ordering::SeqCst) {
                        let seq = st_poll.current_sequence();
                        let cand_count = st_poll.discovered_candidates().len();
                        if seq != last_seq || cand_count != last_cand_count {
                            last_seq = seq;
                            last_cand_count = cand_count;
                            let _ = handle_for_poll.emit(
                                "dropcat-state-changed",
                                StateChangedPayload { sequence: seq },
                            );
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                })?;

            Ok(())
        })
        .on_window_event(move |window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                if state_for_window.background_on_close() {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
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
        })
        .run(tauri::generate_context!())
        .expect("failed to run DropCat");
}
