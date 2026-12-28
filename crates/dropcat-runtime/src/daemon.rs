use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dropcat_core::change_hub::{ChangeTopic, HubSubscription};
use dropcat_core::diag_log::{init_log_file, log_info, log_warn};
use dropcat_core::lan_runtime::{AutoAcceptDirResolver, LanRuntime, DEFAULT_LISTEN_PORT};
use dropcat_core::relay_runtime::{RelayCandidateSource, RelayRuntime};
use dropcat_core::runtime_controller::{
    storage_tls_to_web, web_tls_to_storage, ControllerBackend, HostDiscoveredCandidate,
    HostIdentitySnapshot, HostLoginItemStatus, PlatformHostHooks, RuntimeAccess, RuntimeController,
};
use dropcat_core::service::{CoreService, GroupRequest};
use dropcat_ipc::{
    default_data_dir, default_downloads_dir, default_log_path, socket_path, HostKind, IpcBackend,
    IpcChangeEvent, IpcChangeReceiver, IpcRpcError, IpcServer, RuntimeLockGuard,
};
use dropcat_storage::{
    database_status, DatabaseKey, DatabaseStatus, Settings as StoredSettings,
};
use dropcat_web::{
    generate_self_signed_cert, ChangeReceiver as _, UploadStore, WebRuntimeBackend as _,
    WebServerConfig, WebServerModule, WebServerStatus, WebTlsMode,
};
use serde_json::{json, Value};

use crate::discovery::RuntimeDiscoveryManager;
use crate::secrets::{DatabaseKeyLoad, RuntimeSecretStore, SecretStoreMode};

const RESET_HISTORY_MARKER: &str = "reset-history.requested";

#[derive(Clone, Debug)]
pub struct RuntimeDaemonConfig {
    pub data_dir: PathBuf,
    pub socket_path: Option<PathBuf>,
    pub web_ui_dir: Option<PathBuf>,
    pub p2p_port: u16,
    pub secret_store: SecretStoreMode,
    pub enable_mdns: bool,
    pub force_web_enabled: bool,
    pub override_web_port: Option<u16>,
    pub allow_root: bool,
}

impl Default for RuntimeDaemonConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            socket_path: None,
            web_ui_dir: None,
            p2p_port: DEFAULT_LISTEN_PORT,
            secret_store: SecretStoreMode::Auto,
            enable_mdns: true,
            force_web_enabled: false,
            override_web_port: None,
            allow_root: false,
        }
    }
}

/// Resolves the shared `web-ui/` static assets directory across CLI override,
/// Homebrew Formula (`../share/dropcat/web-ui`), sibling directory, data dir, and dev checkout.
pub fn resolve_web_ui_dir(explicit: Option<&Path>, data_dir: &Path) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Some(env_dir) = std::env::var_os("DROPCAT_WEB_UI_DIR") {
        let p = PathBuf::from(env_dir);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            let candidates = [
                bin_dir.join("..").join("share").join("dropcat").join("web-ui"),
                bin_dir.join("web-ui"),
                bin_dir.join("..").join("Resources").join("web-ui"),
            ];
            for candidate in candidates {
                if candidate.join("index.html").is_file() {
                    return fs::canonicalize(&candidate).unwrap_or(candidate);
                }
            }
        }
    }
    let data_candidate = data_dir.join("web-ui");
    if data_candidate.join("index.html").is_file() {
        return data_candidate;
    }
    let dev_candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("apps")
        .join("windows")
        .join("dist");
    if dev_candidate.join("index.html").is_file() {
        return fs::canonicalize(&dev_candidate).unwrap_or(dev_candidate);
    }
    data_candidate
}

struct DaemonShared {
    instance_id: String,
    data_dir: PathBuf,
    log_file_path: PathBuf,
    socket_path: PathBuf,
    web_ui_dir: PathBuf,
    p2p_port: u16,
    enable_mdns: bool,
    started_at: Instant,
    started_at_ms: i64,
    service: Arc<CoreService>,
    history_error: Option<String>,
    secret_store: RuntimeSecretStore,
    identity_snapshot: Mutex<HostIdentitySnapshot>,
    runtime: Mutex<Option<Arc<LanRuntime>>>,
    relay: Mutex<Option<Arc<RelayRuntime>>>,
    discovery: RuntimeDiscoveryManager,
    uploads: UploadStore,
    web_module: Mutex<Option<Arc<WebServerModule>>>,
    controller_backend: Mutex<Option<Arc<ControllerBackend>>>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_cvar: Arc<(Mutex<bool>, Condvar)>,
}

impl DaemonShared {
    fn resolve_display_name(&self) -> String {
        let custom = self
            .service
            .with_storage(|s| s.settings(), false)
            .ok()
            .and_then(|(s, _)| s.device_name)
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());
        custom.unwrap_or_else(|| {
            dropcat_core::network_info::system_hostname().unwrap_or_else(|_| "本机".into())
        })
    }

    fn settings(&self) -> StoredSettings {
        self.service
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }

    fn effective_download_dir(&self) -> PathBuf {
        resolve_effective_download_dir(&self.service, &self.data_dir)
    }

    fn auto_accept_pending_offers_if_configured(&self) {
        if self.settings().file_transfer_prompt {
            return;
        }
        let Some(rt) = self.runtime.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        let pending = rt.pending_file_offers();
        if pending.is_empty() {
            return;
        }
        let dir = self.effective_download_dir();
        if let Err(err) = fs::create_dir_all(&dir) {
            log_warn(
                "file",
                format!("无法创建自动接收目录 {}：{err}", dir.display()),
            );
            return;
        }
        for offer in pending {
            if let Err(err) = rt.accept_file_offer(&offer.request_id, &dir) {
                log_warn(
                    "file",
                    format!(
                        "切换免确认后自动接收待处理文件失败（request={}）：{err}",
                        &offer.request_id[..offer.request_id.len().min(12)]
                    ),
                );
            }
        }
    }

    fn controller_backend(&self) -> Option<Arc<ControllerBackend>> {
        self.controller_backend
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    fn web_status(&self) -> WebServerStatus {
        if let Ok(guard) = self.web_module.lock() {
            if let Some(module) = guard.as_ref() {
                return module.status();
            }
        }
        let s = self.settings();
        let tls_mode = storage_tls_to_web(s.web_tls_mode);
        WebServerStatus {
            enabled: s.web_enabled,
            running: false,
            scheme: if tls_mode == WebTlsMode::Off {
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

    fn apply_web_config(
        &self,
        enabled: bool,
        port: u16,
        tls_mode: WebTlsMode,
        cert_path: Option<String>,
        key_path: Option<String>,
        persist: bool,
    ) -> Result<WebServerStatus, String> {
        if self.history_error.is_some() && enabled {
            return Err("历史数据库当前不可用，无法启动 Web 模式。".into());
        }
        if port < 1024 {
            return Err("Web 服务端口需在 1024–65535 之间。".into());
        }
        let cert_clean = cert_path
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let key_clean = key_path
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let config = WebServerConfig {
            enabled,
            port,
            tls_mode,
            cert_path: cert_clean.as_deref().map(PathBuf::from),
            key_path: key_clean.as_deref().map(PathBuf::from),
            static_dir: self.web_ui_dir.clone(),
            data_dir: self.data_dir.clone(),
        };

        let status = if !enabled {
            let existing = self.web_module.lock().ok().and_then(|mut g| g.take());
            if let Some(module) = existing {
                module.revoke_all_sessions();
                module.stop();
            }
            dropcat_web::auth::clear_persisted_sessions(&self.data_dir);
            WebServerStatus {
                enabled: false,
                running: false,
                scheme: if tls_mode == WebTlsMode::Off {
                    "http".into()
                } else {
                    "https".into()
                },
                port,
                url: None,
                tls_mode,
                cert_fingerprint: None,
                active_connections: 0,
                last_error: None,
            }
        } else {
            let backend = self
                .controller_backend()
                .ok_or_else(|| "运行时控制器尚未就绪。".to_owned())?;
            let existing = self.web_module.lock().ok().and_then(|g| g.clone());
            let module = existing.unwrap_or_else(|| {
                Arc::new(WebServerModule::new(
                    backend,
                    self.uploads.clone(),
                    WebServerConfig::disabled(self.web_ui_dir.clone(), self.data_dir.clone()),
                ))
            });
            let applied = module.apply_config(config)?;
            if let Ok(mut guard) = self.web_module.lock() {
                *guard = Some(module);
            }
            applied
        };

        if persist {
            let mut settings = self.settings();
            settings.web_enabled = enabled;
            settings.web_port = port;
            settings.web_tls_mode = web_tls_to_storage(tls_mode);
            settings.web_tls_cert_path = cert_clean;
            settings.web_tls_key_path = key_clean;
            let _ = self
                .service
                .with_storage(|s| s.save_settings(&settings), true);
        }
        self.service.notify_topic(ChangeTopic::WEB);
        Ok(status)
    }

    fn create_web_bootstrap_url(&self, auto_start: bool) -> Result<String, String> {
        let existing = self.web_module.lock().ok().and_then(|g| g.clone());
        if let Some(module) = existing {
            if module.status().running {
                return module.create_bootstrap_url();
            }
        }
        if !auto_start {
            return Err("本地 Web 服务尚未启动，请先执行 `dropcat web start` 或传 `--start`。".into());
        }
        let s = self.settings();
        self.apply_web_config(
            true,
            s.web_port,
            storage_tls_to_web(s.web_tls_mode),
            s.web_tls_cert_path,
            s.web_tls_key_path,
            true,
        )?;
        let module = self
            .web_module
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "无法启动本地 Web 服务。".to_owned())?;
        module.create_bootstrap_url()
    }

    fn revoke_web_sessions(&self) {
        if let Ok(guard) = self.web_module.lock() {
            if let Some(module) = guard.as_ref() {
                module.revoke_all_sessions();
            }
        }
        dropcat_web::auth::clear_persisted_sessions(&self.data_dir);
        self.service.notify_topic(ChangeTopic::WEB);
    }

    fn reset_identity(&self) -> Result<HostIdentitySnapshot, String> {
        self.discovery.stop();
        if let Some(relay) = self.relay.lock().ok().and_then(|mut g| g.take()) {
            relay.stop();
        }
        if let Some(rt) = self.runtime.lock().ok().and_then(|mut g| g.take()) {
            rt.stop();
        }

        let loaded = self.secret_store.reset_identity()?;
        if let Ok(mut guard) = self.identity_snapshot.lock() {
            *guard = loaded.snapshot.clone();
        }

        if self.history_error.is_none() {
            if let Some(signer) = loaded.signer {
                let display_name = self.resolve_display_name();
                let rt = LanRuntime::start(
                    Arc::clone(&self.service),
                    signer,
                    display_name,
                    self.p2p_port,
                )
                .map_err(|_| "重置身份后无法启动局域网运行时。".to_owned())?;
                let relay = RelayRuntime::start(
                    Arc::clone(&self.service),
                    rt.local_device_id().to_string(),
                    rt.listen_port(),
                    rt.transport_registry(),
                );
                let source: Arc<dyn RelayCandidateSource> = relay.clone();
                rt.set_relay_candidate_source(Some(source));
                rt.set_auto_accept_dir_resolver(Some(build_auto_accept_resolver(
                    Arc::clone(&self.service),
                    self.data_dir.clone(),
                )));
                if let Ok(mut g) = self.runtime.lock() {
                    *g = Some(rt);
                }
                if let Ok(mut g) = self.relay.lock() {
                    *g = Some(relay);
                }
            }
        }
        self.service.notify_topic(ChangeTopic::STATE);
        Ok(loaded.snapshot)
    }

    fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*self.shutdown_cvar;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        *guard = true;
        cvar.notify_all();
    }

    fn daemon_info_json(&self) -> Value {
        let listen_port = self
            .runtime
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|rt| rt.listen_port()))
            .unwrap_or(0);
        let identity = self
            .identity_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| HostIdentitySnapshot {
                status: "failed".into(),
                device_id: None,
                protection_level: self.secret_store.protection_level_id().into(),
                detail: String::new(),
            });
        let web = self.web_status();
        json!({
            "pid": std::process::id(),
            "version": env!("CARGO_PKG_VERSION"),
            "host_kind": "daemon",
            "instance_id": self.service.change_hub().instance_id(),
            "revision": self.service.change_hub().current_revision(),
            "subscribers": self.service.change_hub().subscriber_count(),
            "data_dir": self.data_dir.to_string_lossy(),
            "socket_path": self.socket_path.to_string_lossy(),
            "log_file_path": self.log_file_path.to_string_lossy(),
            "web_ui_dir": self.web_ui_dir.to_string_lossy(),
            "web_ui_ready": self.web_ui_dir.join("index.html").is_file(),
            "listen_port": listen_port,
            "uptime_ms": self.started_at.elapsed().as_millis() as u64,
            "started_at_ms": self.started_at_ms,
            "history_error": self.history_error,
            "identity": identity,
            "web": web,
        })
    }
}

struct DaemonAccess {
    shared: Arc<DaemonShared>,
}

impl RuntimeAccess for DaemonAccess {
    fn service(&self) -> Arc<CoreService> {
        Arc::clone(&self.shared.service)
    }

    fn runtime(&self) -> Option<Arc<LanRuntime>> {
        self.shared.runtime.lock().ok().and_then(|g| g.clone())
    }

    fn relay(&self) -> Option<Arc<RelayRuntime>> {
        self.shared.relay.lock().ok().and_then(|g| g.clone())
    }
}

struct DaemonHooks {
    shared: Arc<DaemonShared>,
}

impl PlatformHostHooks for DaemonHooks {
    fn identity_snapshot(&self) -> HostIdentitySnapshot {
        self.shared
            .identity_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| HostIdentitySnapshot {
                status: "failed".into(),
                device_id: None,
                protection_level: self.shared.secret_store.protection_level_id().into(),
                detail: String::new(),
            })
    }

    fn data_dir(&self) -> PathBuf {
        self.shared.data_dir.clone()
    }

    fn default_download_dir(&self) -> PathBuf {
        default_downloads_dir(&self.shared.data_dir)
    }

    fn effective_download_dir(&self) -> PathBuf {
        self.shared.effective_download_dir()
    }

    fn log_file_path(&self) -> PathBuf {
        self.shared.log_file_path.clone()
    }

    fn history_error(&self) -> Option<String> {
        self.shared.history_error.clone()
    }

    fn login_item_status(&self) -> HostLoginItemStatus {
        HostLoginItemStatus {
            state: "unavailable".into(),
            label: "后台服务由系统服务管理器（如 brew services）管理".into(),
        }
    }

    fn discovered_candidates(&self) -> Vec<HostDiscoveredCandidate> {
        self.shared.discovery.candidates()
    }

    fn on_pairing_mode_changed(&self, active: bool, listen_port: u16) {
        if !self.shared.enable_mdns {
            return;
        }
        if active {
            let name = self.shared.resolve_display_name();
            let local_id = self
                .shared
                .runtime
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|rt| rt.local_device_id().to_string()));
            let service = Arc::clone(&self.shared.service);
            self.shared.discovery.start_pairing_window(
                &name,
                listen_port,
                local_id.as_deref(),
                Arc::new(move || {
                    service.notify_topic(ChangeTopic::DISCOVERY);
                }),
            );
        } else {
            self.shared.discovery.stop();
        }
    }

    fn on_settings_saved(&self, settings: &StoredSettings) {
        // Keep Web module synchronized if web_* settings were modified via generic save_settings.
        let desired_tls = storage_tls_to_web(settings.web_tls_mode);
        let cur = self.shared.web_status();
        let needs_web_sync = cur.enabled != settings.web_enabled
            || (settings.web_enabled && !cur.running)
            || cur.port != settings.web_port
            || cur.tls_mode != desired_tls;
        if needs_web_sync {
            if let Err(err) = self.shared.apply_web_config(
                settings.web_enabled,
                settings.web_port,
                desired_tls,
                settings.web_tls_cert_path.clone(),
                settings.web_tls_key_path.clone(),
                false,
            ) {
                log_warn("runtime", format!("保存设置后同步 Web 模块失败：{err}"));
            }
        }
        if !settings.file_transfer_prompt {
            self.shared.auto_accept_pending_offers_if_configured();
        }
    }

    fn reset_identity(&self) -> Result<HostIdentitySnapshot, String> {
        self.shared.reset_identity()
    }
}

struct HubIpcSubscription {
    inner: HubSubscription,
}

impl IpcChangeReceiver for HubIpcSubscription {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<IpcChangeEvent> {
        self.inner.recv_timeout(timeout).map(|ev| IpcChangeEvent {
            revision: ev.revision,
            topics: ev.topics,
        })
    }
}

struct DaemonIpcBackend {
    instance_id: String,
    shared: Arc<DaemonShared>,
    controller: Arc<ControllerBackend>,
}

impl IpcBackend for DaemonIpcBackend {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn current_revision(&self) -> u64 {
        self.shared.service.change_hub().current_revision()
    }

    fn host_kind(&self) -> HostKind {
        HostKind::Daemon
    }

    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn capabilities(&self) -> Value {
        json!({
            "host_kind": "daemon",
            "local_files": true,
            "web_control": true,
            "cli_control": true,
            "browser_upload": true,
            "browser_notifications": true,
        })
    }

    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, IpcRpcError> {
        match method {
            "daemon_info" => Ok(self.shared.daemon_info_json()),
            "daemon_shutdown" => {
                let shared = Arc::clone(&self.shared);
                let _ = std::thread::Builder::new()
                    .name("dropcat-shutdown-delay".into())
                    .spawn(move || {
                        // Allow the IPC response frame to flush to the caller before tearing down sockets.
                        std::thread::sleep(Duration::from_millis(25));
                        shared.request_shutdown();
                    });
                Ok(json!({ "ok": true }))
            }
            "web_status" => serde_json::to_value(self.shared.web_status())
                .map_err(|e| IpcRpcError::internal(e.to_string())),
            "web_set_config" => {
                let cur = self.shared.settings();
                let enabled = params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(cur.web_enabled);
                let port = params
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(cur.web_port);
                let tls_mode = params
                    .get("tls_mode")
                    .and_then(Value::as_str)
                    .map(|raw| {
                        WebTlsMode::parse(raw)
                            .ok_or_else(|| IpcRpcError::invalid_params("无效的 TLS 模式。"))
                    })
                    .transpose()?
                    .unwrap_or_else(|| storage_tls_to_web(cur.web_tls_mode));
                let cert_path = match params.get("cert_path") {
                    Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    _ => cur.web_tls_cert_path,
                };
                let key_path = match params.get("key_path") {
                    Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    _ => cur.web_tls_key_path,
                };
                let status = self
                    .shared
                    .apply_web_config(enabled, port, tls_mode, cert_path, key_path, true)
                    .map_err(IpcRpcError::internal)?;
                serde_json::to_value(status).map_err(|e| IpcRpcError::internal(e.to_string()))
            }
            "web_create_bootstrap_url" => {
                let auto_start = params
                    .get("auto_start")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let url = self
                    .shared
                    .create_web_bootstrap_url(auto_start)
                    .map_err(IpcRpcError::internal)?;
                Ok(json!({ "url": url, "status": self.shared.web_status() }))
            }
            "web_revoke_sessions" => {
                self.shared.revoke_web_sessions();
                Ok(json!({ "ok": true }))
            }
            "web_generate_self_signed_cert" => {
                let info = generate_self_signed_cert(&self.shared.data_dir)
                    .map_err(IpcRpcError::internal)?;
                serde_json::to_value(info).map_err(|e| IpcRpcError::internal(e.to_string()))
            }
            // Local-IPC-only: send files/images directly from local filesystem paths.
            "send_local_files" | "send_local_images" => {
                let peer_id = params
                    .get("peer_id")
                    .or_else(|| params.get("peerId"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| IpcRpcError::invalid_params("缺少 peer_id 参数。"))?;
                let paths: Vec<PathBuf> = params
                    .get("paths")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(PathBuf::from))
                            .collect()
                    })
                    .unwrap_or_default();
                if paths.is_empty() {
                    return Err(IpcRpcError::invalid_params("请至少提供一个本地文件路径。"));
                }
                for p in &paths {
                    if !p.is_file() {
                        return Err(IpcRpcError::invalid_params(format!(
                            "本地文件不存在或不是普通文件：{}",
                            p.display()
                        )));
                    }
                }
                let rt = self
                    .shared
                    .runtime
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .ok_or_else(|| IpcRpcError::internal("局域网运行时尚未就绪。"))?;
                let request_id = if method == "send_local_images" {
                    rt.send_images(peer_id, paths)
                } else {
                    rt.send_files(peer_id, paths)
                }
                .map_err(|e| IpcRpcError::internal(e.to_string()))?;
                Ok(json!({ "request_id": request_id }))
            }
            // Local-IPC-only: accept file offer with optional per-transfer save_dir override.
            "accept_file_offer" => {
                let request_id = params
                    .get("request_id")
                    .or_else(|| params.get("requestId"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| IpcRpcError::invalid_params("缺少 request_id 参数。"))?;
                let dir = params
                    .get("save_dir")
                    .or_else(|| params.get("saveDir"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.shared.effective_download_dir());
                fs::create_dir_all(&dir)
                    .map_err(|e| IpcRpcError::internal(format!("无法准备保存目录 {}：{e}", dir.display())))?;
                let rt = self
                    .shared
                    .runtime
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .ok_or_else(|| IpcRpcError::internal("局域网运行时未启动。"))?;
                rt.accept_file_offer(request_id, &dir)
                    .map_err(|_| IpcRpcError::internal("接受文件请求失败，请确认磁盘可写且发送端在线。"))?;
                Ok(Value::Bool(true))
            }
            // Local-IPC-only enhancements for group_request:
            // - share: allow direct local filesystem path (Web mode still forces upload_id)
            // - download: allow optional custom destination directory and return live asset state
            // - timeline: preserve asset.local_path for local CLI / thin UI callers
            "group_request" => {
                let raw_req = params.get("request").unwrap_or(&params);
                let action = raw_req
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match action {
                    "share" if raw_req.get("path").and_then(Value::as_str).is_some()
                        && raw_req.get("upload_id").is_none()
                        && raw_req.get("uploadId").is_none() =>
                    {
                        let group_id = raw_req
                            .get("group_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| IpcRpcError::invalid_params("缺少 group_id 参数。"))?
                            .to_owned();
                        let path = PathBuf::from(
                            raw_req
                                .get("path")
                                .and_then(Value::as_str)
                                .unwrap_or_default(),
                        );
                        if !path.is_file() {
                            return Err(IpcRpcError::invalid_params(format!(
                                "本地文件不存在或不是普通文件：{}",
                                path.display()
                            )));
                        }
                        let image = raw_req
                            .get("image")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let rt = self.shared.runtime.lock().ok().and_then(|g| g.clone());
                        self.shared
                            .service
                            .group_request(
                                rt.as_deref(),
                                GroupRequest::Share {
                                    group_id,
                                    path,
                                    image,
                                },
                            )
                            .map_err(|e| IpcRpcError::internal(e.to_string()))
                    }
                    "download" => {
                        let group_id = raw_req
                            .get("group_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| IpcRpcError::invalid_params("缺少 group_id 参数。"))?
                            .to_owned();
                        let file_id = raw_req
                            .get("file_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| IpcRpcError::invalid_params("缺少 file_id 参数。"))?
                            .to_owned();
                        let destination = raw_req
                            .get("destination")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| self.shared.effective_download_dir());
                        fs::create_dir_all(&destination).map_err(|e| {
                            IpcRpcError::internal(format!(
                                "无法准备下载目录 {}：{e}",
                                destination.display()
                            ))
                        })?;
                        let rt = self.shared.runtime.lock().ok().and_then(|g| g.clone());
                        self.shared
                            .service
                            .group_request(
                                rt.as_deref(),
                                GroupRequest::Download {
                                    group_id: group_id.clone(),
                                    file_id: file_id.clone(),
                                    destination: destination.clone(),
                                },
                            )
                            .map_err(|e| IpcRpcError::internal(e.to_string()))?;
                        let asset = self
                            .shared
                            .service
                            .with_storage(|s| s.get_group_asset(&group_id, &file_id), false)
                            .ok()
                            .and_then(|(a, _)| a);
                        let state = asset
                            .as_ref()
                            .map(|a| a.state.as_str())
                            .unwrap_or("unknown");
                        let local_path = asset
                            .as_ref()
                            .and_then(|a| a.local_path.as_deref())
                            .filter(|p| Path::new(p).is_file())
                            .map(str::to_owned);
                        Ok(json!({
                            "id": Value::Null,
                            "group_id": group_id,
                            "file_id": file_id,
                            "name": asset.as_ref().map(|a| a.name.clone()),
                            "size": asset.as_ref().map(|a| a.size),
                            "state": state,
                            "local_path": local_path,
                            "destination": destination.to_string_lossy(),
                        }))
                    }
                    "timeline" => {
                        let group_id = raw_req
                            .get("group_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| IpcRpcError::invalid_params("缺少 group_id 参数。"))?
                            .to_owned();
                        let limit = raw_req
                            .get("limit")
                            .and_then(Value::as_u64)
                            .and_then(|v| usize::try_from(v).ok());
                        let rt = self.shared.runtime.lock().ok().and_then(|g| g.clone());
                        self.shared
                            .service
                            .group_request(rt.as_deref(), GroupRequest::Timeline { group_id, limit })
                            .map_err(|e| IpcRpcError::internal(e.to_string()))
                    }
                    _ => self.controller.handle_rpc(method, params).map_err(|err| IpcRpcError {
                        code: err.code,
                        message: err.message,
                    }),
                }
            }
            "reset_identity" => {
                let snap = self
                    .shared
                    .reset_identity()
                    .map_err(IpcRpcError::internal)?;
                serde_json::to_value(snap).map_err(|e| IpcRpcError::internal(e.to_string()))
            }
            "reset_history" => {
                let marker = self.shared.data_dir.join(RESET_HISTORY_MARKER);
                fs::write(&marker, b"1\n")
                    .map_err(|e| IpcRpcError::internal(format!("无法写入历史重置标记：{e}")))?;
                Ok(json!({
                    "ok": true,
                    "restart_required": true,
                    "message": "已标记本地历史库重置（将保留设备身份与配对记录），重启 dropcatd 后生效。"
                }))
            }
            // Local IPC may also update `download_directory` (Web RPC intentionally keeps it read-only).
            "save_settings" => {
                let incoming = params.get("settings").unwrap_or(&params);
                if let Some(dir_val) = incoming.get("download_directory") {
                    let new_dir = dir_val
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let mut existing = self.shared.settings();
                    if existing.download_directory != new_dir {
                        existing.download_directory = new_dir;
                        self.shared
                            .service
                            .with_storage(|s| s.save_settings(&existing), true)
                            .map_err(|e| IpcRpcError::internal(e.to_string()))?;
                    }
                }
                self.controller.handle_rpc(method, params).map_err(|err| IpcRpcError {
                    code: err.code,
                    message: err.message,
                })
            }
            _ => self.controller.handle_rpc(method, params).map_err(|err| IpcRpcError {
                code: err.code,
                message: err.message,
            }),
        }
    }

    fn subscribe_changes(&self) -> Box<dyn IpcChangeReceiver> {
        Box::new(HubIpcSubscription {
            inner: self.shared.service.change_hub().subscribe(),
        })
    }
}

/// Headless DropCat Runtime Core owning the exclusive single-instance lock,
/// encrypted storage, P-256 identity, P2P/Relay runtimes, dynamic Web module, and local IPC.
pub struct RuntimeDaemon {
    shared: Arc<DaemonShared>,
    ipc_server: Option<IpcServer>,
    _lock: RuntimeLockGuard,
}

impl RuntimeDaemon {
    pub fn start(config: RuntimeDaemonConfig) -> Result<Self, String> {
        #[cfg(unix)]
        if !config.allow_root && unsafe { libc::geteuid() } == 0 {
            return Err(
                "禁止以 root 身份运行 dropcatd（会导致密钥链不可访问与用户数据目录权限错乱）；请以当前普通用户运行。"
                    .into(),
            );
        }

        fs::create_dir_all(&config.data_dir)
            .map_err(|e| format!("无法创建应用数据目录 {}：{e}", config.data_dir.display()))?;

        let ipc_sock = config
            .socket_path
            .clone()
            .unwrap_or_else(|| socket_path(&config.data_dir));
        let lock = RuntimeLockGuard::acquire(
            &config.data_dir,
            HostKind::Daemon,
            &ipc_sock,
            env!("CARGO_PKG_VERSION"),
        )
        .map_err(|e| e.to_string())?;

        let log_file_path = default_log_path(&config.data_dir);
        if let Some(parent) = log_file_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = init_log_file(&log_file_path);
        log_info(
            "runtime",
            format!(
                "dropcatd 启动：data_dir={}, ipc={}",
                config.data_dir.display(),
                ipc_sock.display()
            ),
        );

        let secret_store = RuntimeSecretStore::new(config.data_dir.clone(), config.secret_store);
        apply_pending_history_reset(&config.data_dir, &secret_store)?;

        let db_path = config.data_dir.join("history.sqlite");
        let (service, history_error) = match open_history_service(&db_path, &secret_store) {
            Ok(service) => (Arc::new(service), None),
            Err(message) => {
                log_warn("runtime", format!("加密历史库不可用，进入仅配对数据降级模式：{message}"));
                let placeholder = CoreService::open_placeholder(&db_path)
                    .map_err(|err| format!("无法打开本机设备记录：{err}"))?;
                (Arc::new(placeholder), Some(message))
            }
        };

        let loaded = secret_store.load_or_initialize_identity();
        let display_name = service
            .with_storage(|s| s.settings(), false)
            .ok()
            .and_then(|(s, _)| s.device_name)
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                dropcat_core::network_info::system_hostname().unwrap_or_else(|_| "本机".into())
            });

        let (runtime, relay) = if history_error.is_some() {
            log_warn("runtime", "加密历史库不可用：暂不启动 P2P/Relay 网络运行时");
            (None, None)
        } else if let Some(signer) = loaded.signer {
            match LanRuntime::start(Arc::clone(&service), signer, display_name, config.p2p_port) {
                Ok(rt) => {
                    let relay = RelayRuntime::start(
                        Arc::clone(&service),
                        rt.local_device_id().to_string(),
                        rt.listen_port(),
                        rt.transport_registry(),
                    );
                    let source: Arc<dyn RelayCandidateSource> = relay.clone();
                    rt.set_relay_candidate_source(Some(source));
                    rt.set_auto_accept_dir_resolver(Some(build_auto_accept_resolver(
                        Arc::clone(&service),
                        config.data_dir.clone(),
                    )));
                    (Some(rt), Some(relay))
                }
                Err(_) => {
                    log_warn("runtime", "无法启动局域网 TLS 1.3 监听运行时");
                    (None, None)
                }
            }
        } else {
            log_warn(
                "runtime",
                format!("设备长期身份不可用：{}", loaded.snapshot.detail),
            );
            (None, None)
        };

        let web_ui_dir = resolve_web_ui_dir(config.web_ui_dir.as_deref(), &config.data_dir);
        let uploads = UploadStore::new(config.data_dir.join("web-uploads"));
        let started_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);

        let instance_id = service.change_hub().instance_id().to_owned();
        let shared = Arc::new(DaemonShared {
            instance_id,
            data_dir: config.data_dir.clone(),
            log_file_path,
            socket_path: ipc_sock.clone(),
            web_ui_dir,
            p2p_port: config.p2p_port,
            enable_mdns: config.enable_mdns,
            started_at: Instant::now(),
            started_at_ms,
            service,
            history_error,
            secret_store,
            identity_snapshot: Mutex::new(loaded.snapshot),
            runtime: Mutex::new(runtime),
            relay: Mutex::new(relay),
            discovery: RuntimeDiscoveryManager::new(),
            uploads: uploads.clone(),
            web_module: Mutex::new(None),
            controller_backend: Mutex::new(None),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_cvar: Arc::new((Mutex::new(false), Condvar::new())),
        });

        let access = Arc::new(DaemonAccess {
            shared: Arc::clone(&shared),
        });
        let hooks = Arc::new(DaemonHooks {
            shared: Arc::clone(&shared),
        });
        let controller = RuntimeController::new(access, hooks, uploads);
        let controller_backend = ControllerBackend::new(controller);
        if let Ok(mut guard) = shared.controller_backend.lock() {
            *guard = Some(Arc::clone(&controller_backend));
        }

        // Dynamic Web module: only instantiate when enabled in persisted settings or CLI flag.
        let s = shared.settings();
        let should_start_web = config.force_web_enabled || s.web_enabled;
        if should_start_web && shared.history_error.is_none() {
            let port = config.override_web_port.unwrap_or(s.web_port);
            let persist = config.force_web_enabled || config.override_web_port.is_some();
            if let Err(err) = shared.apply_web_config(
                true,
                port,
                storage_tls_to_web(s.web_tls_mode),
                s.web_tls_cert_path,
                s.web_tls_key_path,
                persist,
            ) {
                log_warn("runtime", format!("启动内置 Web 模块失败：{err}"));
            }
        }

        let ipc_backend = Arc::new(DaemonIpcBackend {
            instance_id: shared.service.change_hub().instance_id().to_owned(),
            shared: Arc::clone(&shared),
            controller: controller_backend,
        });
        let ipc_server = IpcServer::start(ipc_sock, ipc_backend)?;

        Ok(Self {
            shared,
            ipc_server: Some(ipc_server),
            _lock: lock,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.shared.socket_path
    }

    pub fn instance_id(&self) -> &str {
        &self.shared.instance_id
    }

    pub fn subscriber_count(&self) -> usize {
        self.shared.service.change_hub().subscriber_count()
    }

    pub fn listen_port(&self) -> u16 {
        self.shared
            .runtime
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|rt| rt.listen_port()))
            .unwrap_or(0)
    }

    pub fn connect_pairing_socket(&self, addr: std::net::SocketAddr) -> Result<(), String> {
        let rt = self
            .shared
            .runtime
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| "局域网运行时尚未就绪。".to_owned())?;
        rt.connect_pairing(addr).map_err(|e| e.to_string())
    }

    pub fn web_status(&self) -> WebServerStatus {
        self.shared.web_status()
    }

    pub fn daemon_info(&self) -> Value {
        self.shared.daemon_info_json()
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shared.shutdown_flag)
    }

    pub fn request_shutdown(&self) {
        self.shared.request_shutdown();
    }

    /// Blocks until `daemon_shutdown` RPC or an external stop signal triggers shutdown.
    pub fn wait_for_shutdown(&self, external_stop: Option<&AtomicBool>) {
        let (lock, cvar) = &*self.shared.shutdown_cvar;
        loop {
            if self.shared.shutdown_flag.load(Ordering::Acquire) {
                break;
            }
            if let Some(ext) = external_stop {
                if ext.load(Ordering::Acquire) {
                    self.shared.request_shutdown();
                    break;
                }
            }
            let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            if *guard || self.shared.shutdown_flag.load(Ordering::Acquire) {
                break;
            }
            let _ = cvar.wait_timeout(guard, Duration::from_millis(150));
        }
    }

    pub fn shutdown(&mut self) {
        self.shared.request_shutdown();
        if let Some(mut server) = self.ipc_server.take() {
            server.stop();
        }
        if let Some(web) = self.shared.web_module.lock().ok().and_then(|mut g| g.take()) {
            web.stop();
        }
        self.shared.discovery.stop();
        if let Some(relay) = self.shared.relay.lock().ok().and_then(|mut g| g.take()) {
            relay.stop();
        }
        if let Some(rt) = self.shared.runtime.lock().ok().and_then(|mut g| g.take()) {
            rt.stop();
        }
        log_info("runtime", "dropcatd 已安全停止");
    }
}

impl Drop for RuntimeDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn resolve_effective_download_dir(service: &CoreService, data_dir: &Path) -> PathBuf {
    let custom = service
        .with_storage(|s| s.settings(), false)
        .ok()
        .and_then(|(s, _)| s.download_directory)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    custom
        .map(PathBuf::from)
        .unwrap_or_else(|| default_downloads_dir(data_dir))
}

fn build_auto_accept_resolver(service: Arc<CoreService>, data_dir: PathBuf) -> AutoAcceptDirResolver {
    Arc::new(move || {
        let prompt = service
            .with_storage(|s| s.settings(), false)
            .map(|(s, _)| s.file_transfer_prompt)
            .unwrap_or(true);
        if prompt {
            return None;
        }
        let dir = resolve_effective_download_dir(&service, &data_dir);
        if let Err(err) = fs::create_dir_all(&dir) {
            log_warn(
                "file",
                format!("无法创建自动接收目录 {}：{err}", dir.display()),
            );
            return None;
        }
        Some(dir)
    })
}

fn open_history_service(
    db_path: &Path,
    secret_store: &RuntimeSecretStore,
) -> Result<CoreService, String> {
    let status = database_status(db_path).map_err(|err| format!("无法检查本地历史数据库：{err}"))?;
    let key = match status {
        DatabaseStatus::Missing | DatabaseStatus::Plaintext => {
            match secret_store.load_database_key() {
                DatabaseKeyLoad::Loaded(key) => key,
                DatabaseKeyLoad::Missing => {
                    let key = DatabaseKey::generate()
                        .map_err(|err| format!("无法生成历史数据库密钥：{err}"))?;
                    secret_store.save_database_key(&key)?;
                    key
                }
                DatabaseKeyLoad::Unavailable(msg) => return Err(msg),
            }
        }
        DatabaseStatus::Encrypted => match secret_store.load_database_key() {
            DatabaseKeyLoad::Loaded(key) => key,
            DatabaseKeyLoad::Missing => {
                return Err(
                    "本地历史记录已加密，但数据库密钥不可用。已阻止自动重建，请通过 `dropcat` 恢复密钥或显式重置历史。"
                        .into(),
                )
            }
            DatabaseKeyLoad::Unavailable(msg) => return Err(msg),
        },
    };
    CoreService::open(db_path, &key).map_err(|err| format!("无法打开本地历史数据库：{err}"))
}

fn apply_pending_history_reset(
    data_dir: &Path,
    secret_store: &RuntimeSecretStore,
) -> Result<(), String> {
    let marker = data_dir.join(RESET_HISTORY_MARKER);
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
    secret_store.delete_database_key()?;
    fs::remove_file(&marker).map_err(|err| format!("无法清理历史重置标记：{err}"))?;
    log_info("runtime", "已按用户请求重置加密历史库（保留设备身份与配对记录）");
    Ok(())
}
