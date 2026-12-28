use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::auth::{clear_persisted_sessions, sessions_store_path, AuthState};
use crate::backend::{UploadStore, WebRuntimeBackend};
use crate::http::{handle_connection, HttpContext, WebStream};
use crate::tls::{
    generate_self_signed_cert, self_signed_paths, validate_custom_pem, WebTlsMode,
};
use crate::ws::LazySubscriptionHub;
use crate::DEFAULT_WEB_PORT;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebServerConfig {
    pub enabled: bool,
    pub port: u16,
    pub tls_mode: WebTlsMode,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub static_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl WebServerConfig {
    pub fn disabled(static_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            enabled: false,
            port: DEFAULT_WEB_PORT,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir,
            data_dir,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct WebServerStatus {
    pub enabled: bool,
    pub running: bool,
    pub scheme: String,
    pub port: u16,
    pub url: Option<String>,
    pub tls_mode: WebTlsMode,
    pub cert_fingerprint: Option<String>,
    pub active_connections: usize,
    pub last_error: Option<String>,
}

struct RunningServer {
    port: u16,
    tls_mode: WebTlsMode,
    cert_fingerprint: Option<String>,
    stop_flag: Arc<AtomicBool>,
    auth: Arc<AuthState>,
    hub: Arc<LazySubscriptionHub>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RunningServer {
    fn shutdown(mut self, revoke_sessions: bool) {
        if revoke_sessions {
            self.auth.revoke_all_sessions();
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        self.hub.disconnect_all();
        // Wake blocking accept() on loopback.
        let _ = TcpStream::connect_timeout(
            &SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port)),
            Duration::from_millis(200),
        );
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Dynamically loaded/unloaded local Web server module.
/// When stopped (`running == None`), no port is bound, no thread exists, and no
/// upstream change subscription is registered.
pub struct WebServerModule {
    backend: Arc<dyn WebRuntimeBackend>,
    uploads: UploadStore,
    state: Mutex<ModuleState>,
}

struct ModuleState {
    config: WebServerConfig,
    running: Option<RunningServer>,
    last_error: Option<String>,
}

impl WebServerModule {
    pub fn new(
        backend: Arc<dyn WebRuntimeBackend>,
        uploads: UploadStore,
        initial_config: WebServerConfig,
    ) -> Self {
        Self {
            backend,
            uploads,
            state: Mutex::new(ModuleState {
                config: initial_config,
                running: None,
                last_error: None,
            }),
        }
    }

    pub fn uploads(&self) -> &UploadStore {
        &self.uploads
    }

    pub fn status(&self) -> WebServerStatus {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (running, port, tls_mode, cert_fingerprint, active_connections) =
            if let Some(srv) = &guard.running {
                (
                    true,
                    srv.port,
                    srv.tls_mode,
                    srv.cert_fingerprint.clone(),
                    srv.hub.active_connections(),
                )
            } else {
                (false, guard.config.port, guard.config.tls_mode, None, 0)
            };
        let scheme = if tls_mode == WebTlsMode::Off {
            "http"
        } else {
            "https"
        };
        WebServerStatus {
            enabled: guard.config.enabled,
            running,
            scheme: scheme.to_owned(),
            port,
            url: running.then(|| format!("{scheme}://127.0.0.1:{port}/")),
            tls_mode,
            cert_fingerprint,
            active_connections,
            last_error: guard.last_error.clone(),
        }
    }

    /// Applies a new configuration dynamically:
    /// - `enabled == false`: stops running server cleanly and releases port + subscriptions.
    /// - `enabled == true`: validates TLS & binds new port BEFORE tearing down an active server
    ///   when changing port, so a port conflict never leaves the user with neither port working.
    pub fn apply_config(&self, config: WebServerConfig) -> Result<WebServerStatus, String> {
        if config.port < 1024 {
            return Err("Web 服务端口需在 1024–65535 之间。".into());
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        if !config.enabled {
            if let Some(prev) = guard.running.take() {
                prev.shutdown(true);
            }
            clear_persisted_sessions(&config.data_dir);
            self.uploads.cleanup_all();
            guard.config = config;
            guard.last_error = None;
            drop(guard);
            return Ok(self.status());
        }

        // Validate TLS material first so invalid PEM never tears down an existing live server.
        let (tls_config, cert_fingerprint) = match prepare_tls(&config) {
            Ok(pair) => pair,
            Err(err) => {
                guard.last_error = Some(err.clone());
                return Err(err);
            }
        };

        let same_port = guard
            .running
            .as_ref()
            .is_some_and(|prev| prev.port == config.port);

        // If keeping the same port (e.g. toggling HTTP <-> HTTPS), stop previous listener first.
        let previous = if same_port {
            guard.running.take()
        } else {
            None
        };
        if let Some(prev) = previous {
            prev.shutdown(false);
        }

        let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, config.port);
        let listener = match TcpListener::bind(bind_addr) {
            Ok(listener) => listener,
            Err(err) => {
                let message = format!(
                    "无法绑定本地 Web 端口 127.0.0.1:{}（端口可能已被其他程序占用）：{err}",
                    config.port
                );
                guard.last_error = Some(message.clone());
                return Err(message);
            }
        };

        // New port bound successfully; now safely shut down old server on old port if any.
        if let Some(prev) = guard.running.take() {
            prev.shutdown(false);
        }

        let running = self.spawn_listener(listener, &config, tls_config, cert_fingerprint)?;
        guard.config = config;
        guard.running = Some(running);
        guard.last_error = None;
        drop(guard);
        Ok(self.status())
    }

    /// Stops the listener cleanly while preserving persisted sessions so browser tabs
    /// can reconnect seamlessly after a process restart.
    pub fn stop(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(prev) = guard.running.take() {
            prev.shutdown(false);
        }
        self.uploads.cleanup_all();
    }

    /// Generates a one-time short-lived browser launch URL embedding the active scheme,
    /// port, and `#bootstrap=<token>` fragment.
    pub fn create_bootstrap_url(&self) -> Result<String, String> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(running) = &guard.running else {
            return Err("本地 Web 服务尚未启动，请先开启 Web 模式。".into());
        };
        let token = running.auth.issue_bootstrap_token()?;
        let scheme = if running.tls_mode == WebTlsMode::Off {
            "http"
        } else {
            "https"
        };
        Ok(format!(
            "{scheme}://127.0.0.1:{}/#bootstrap={token}",
            running.port
        ))
    }

    pub fn revoke_all_sessions(&self) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(running) = &guard.running {
            running.auth.revoke_all_sessions();
            running.hub.disconnect_all();
        }
        clear_persisted_sessions(&guard.config.data_dir);
    }

    fn spawn_listener(
        &self,
        listener: TcpListener,
        config: &WebServerConfig,
        tls_config: Option<Arc<ServerConfig>>,
        cert_fingerprint: Option<String>,
    ) -> Result<RunningServer, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let auth = Arc::new(AuthState::with_persistence(sessions_store_path(
            &config.data_dir,
        )));
        let hub = LazySubscriptionHub::new(Arc::clone(&self.backend));

        let ctx = Arc::new(HttpContext {
            active_port: config.port,
            tls: tls_config.is_some(),
            static_dir: config.static_dir.clone(),
            auth: Arc::clone(&auth),
            uploads: self.uploads.clone(),
            backend: Arc::clone(&self.backend),
            hub: Arc::clone(&hub),
            server_stop: Arc::clone(&stop_flag),
        });

        let stop_for_accept = Arc::clone(&stop_flag);
        let handle = thread::Builder::new()
            .name(format!("dropcat-web-{}", config.port))
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_for_accept.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_ctx = Arc::clone(&ctx);
                    let conn_tls = tls_config.clone();
                    let _ = thread::Builder::new()
                        .name("dropcat-web-conn".into())
                        .spawn(move || {
                            let web_stream = if let Some(tls_cfg) = conn_tls {
                                let Ok(server_conn) = ServerConnection::new(tls_cfg) else {
                                    return;
                                };
                                WebStream::Tls(Box::new(StreamOwned::new(server_conn, stream)))
                            } else {
                                WebStream::Plain(stream)
                            };
                            handle_connection(web_stream, conn_ctx);
                        });
                }
            })
            .map_err(|e| format!("无法启动本地 Web 监听线程：{e}"))?;

        Ok(RunningServer {
            port: config.port,
            tls_mode: config.tls_mode,
            cert_fingerprint,
            stop_flag,
            auth,
            hub,
            accept_thread: Some(handle),
        })
    }
}

impl Drop for WebServerModule {
    fn drop(&mut self) {
        self.stop();
    }
}

fn prepare_tls(config: &WebServerConfig) -> Result<(Option<Arc<ServerConfig>>, Option<String>), String> {
    match config.tls_mode {
        WebTlsMode::Off => Ok((None, None)),
        WebTlsMode::CustomPem => {
            let cert = config
                .cert_path
                .as_deref()
                .ok_or_else(|| "请提供自定义 PEM 证书文件路径。".to_owned())?;
            let key = config
                .key_path
                .as_deref()
                .ok_or_else(|| "请提供自定义 PEM 私钥文件路径。".to_owned())?;
            let (cfg, fp) = validate_custom_pem(cert, key)?;
            Ok((Some(cfg), Some(fp)))
        }
        WebTlsMode::SelfSigned => {
            let (cert, key) = self_signed_paths(&config.data_dir);
            if !cert.is_file() || !key.is_file() {
                generate_self_signed_cert(&config.data_dir)?;
            }
            let (cfg, fp) = validate_custom_pem(&cert, &key)?;
            Ok((Some(cfg), Some(fp)))
        }
    }
}
