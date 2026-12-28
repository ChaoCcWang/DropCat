use std::collections::HashMap;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tungstenite::{Message, WebSocket};

use crate::auth::AuthState;
use crate::backend::WebRuntimeBackend;
use crate::http::{PrefixedStream, WebStream};
use crate::WS_PROTOCOL_VERSION;

const WS_READ_TIMEOUT: Duration = Duration::from_millis(25);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const PONG_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_POLL_TIMEOUT: Duration = Duration::from_millis(50);

/// Shares a single upstream subscription across all authenticated WebSocket clients.
/// - 0 connected clients => 0 upstream subscriptions, zero forwarding work.
/// - First client connects => calls `backend.subscribe_changes()` and spawns 1 forwarder thread.
/// - Last client disconnects => stops forwarder thread and drops the upstream subscription.
pub struct LazySubscriptionHub {
    backend: Arc<dyn WebRuntimeBackend>,
    next_id: AtomicU64,
    active_count: AtomicUsize,
    clients: Mutex<HashMap<u64, (mpsc::Sender<String>, TcpStream)>>,
    forwarder_stop: Mutex<Option<Arc<AtomicBool>>>,
    forwarder_thread: Mutex<Option<JoinHandle<()>>>,
}

impl LazySubscriptionHub {
    pub fn new(backend: Arc<dyn WebRuntimeBackend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
            clients: Mutex::new(HashMap::new()),
            forwarder_stop: Mutex::new(None),
            forwarder_thread: Mutex::new(None),
        })
    }

    pub fn active_connections(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    pub fn register(self: &Arc<Self>, shutdown_handle: TcpStream) -> (u64, mpsc::Receiver<String>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let became_non_empty = {
            let mut guard = self
                .clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let was_empty = guard.is_empty();
            guard.insert(id, (tx, shutdown_handle));
            self.active_count.store(guard.len(), Ordering::Release);
            was_empty
        };
        if became_non_empty {
            self.start_upstream_forwarder();
        }
        (id, rx)
    }

    pub fn unregister(&self, id: u64) {
        let became_empty = {
            let mut guard = self
                .clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.remove(&id);
            self.active_count.store(guard.len(), Ordering::Release);
            guard.is_empty()
        };
        if became_empty {
            self.stop_upstream_forwarder();
        }
    }

    pub fn disconnect_all(&self) {
        let handles: Vec<TcpStream> = {
            let mut guard = self
                .clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let streams = guard.values().map(|(_, s)| s.try_clone()).flatten().collect();
            guard.clear();
            self.active_count.store(0, Ordering::Release);
            streams
        };
        for stream in handles {
            let _ = stream.shutdown(Shutdown::Both);
        }
        self.stop_upstream_forwarder();
    }

    fn start_upstream_forwarder(self: &Arc<Self>) {
        let mut stop_guard = self
            .forwarder_stop
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if stop_guard.is_some() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        *stop_guard = Some(Arc::clone(&stop));
        drop(stop_guard);

        let hub = Arc::clone(self);
        let receiver = self.backend.subscribe_changes();
        let handle = thread::Builder::new()
            .name("dropcat-web-sub".into())
            .spawn(move || {
                let mut rx = receiver;
                while !stop.load(Ordering::Acquire) {
                    let Some(change) = rx.recv_timeout(UPSTREAM_POLL_TIMEOUT) else {
                        continue;
                    };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let payload = json!({
                        "v": WS_PROTOCOL_VERSION,
                        "type": "event",
                        "event": "state_changed",
                        "instance_id": hub.backend.instance_id(),
                        "revision": change.revision,
                        "topics": change.topics,
                    })
                    .to_string();
                    let guard = hub
                        .clients
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    for (tx, _) in guard.values() {
                        let _ = tx.send(payload.clone());
                    }
                }
                // Dropping `rx` unsubscribes immediately from upstream ChangeHub.
            })
            .ok();

        let mut thread_guard = self
            .forwarder_thread
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *thread_guard = handle;
    }

    fn stop_upstream_forwarder(&self) {
        let stop = self
            .forwarder_stop
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(flag) = stop {
            flag.store(true, Ordering::Release);
        }
        let handle = self
            .forwarder_thread
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(handle) = handle {
            if thread::current().id() != handle.thread().id() {
                let _ = handle.join();
            }
        }
    }
}

#[derive(Deserialize)]
struct WsRequestEnvelope {
    #[serde(default)]
    v: Option<u32>,
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

pub fn run_websocket_connection(
    stream: PrefixedStream<WebStream>,
    backend: Arc<dyn WebRuntimeBackend>,
    auth: Arc<AuthState>,
    session_id: String,
    asset_version: Option<String>,
    hub: Arc<LazySubscriptionHub>,
    server_stop: Arc<AtomicBool>,
) {
    let tcp = stream.inner().tcp_stream();
    let _ = tcp.set_read_timeout(Some(WS_READ_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(shutdown_clone) = tcp.try_clone() else {
        return;
    };

    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(4 * 1024 * 1024);
    config.max_frame_size = Some(4 * 1024 * 1024);

    let mut ws = WebSocket::from_raw_socket(stream, Role::Server, Some(config));
    let initial_epoch = auth.revocation_epoch();
    let (client_id, outbound_rx) = hub.register(shutdown_clone);

    let hello = json!({
        "v": WS_PROTOCOL_VERSION,
        "type": "hello",
        "instance_id": backend.instance_id(),
        "asset_version": asset_version,
        "revision": backend.current_revision(),
        "capabilities": backend.capabilities(),
    })
    .to_string();
    if ws.send(Message::Text(hello.into())).is_err() {
        hub.unregister(client_id);
        return;
    }

    let mut last_activity = Instant::now();
    let mut last_ping = Instant::now();

    loop {
        if auth.revocation_epoch() != initial_epoch || !auth.validate_session(&session_id) {
            let _ = ws.close(Some(CloseFrame {
                code: tungstenite::protocol::frame::coding::CloseCode::Library(4401),
                reason: "session_revoked".into(),
            }));
            break;
        }
        if server_stop.load(Ordering::Acquire) {
            let _ = ws.close(Some(CloseFrame {
                code: tungstenite::protocol::frame::coding::CloseCode::Away,
                reason: "server_stopping".into(),
            }));
            break;
        }

        // Flush any pending server-pushed state_changed notifications first.
        let mut send_failed = false;
        while let Ok(payload) = outbound_rx.try_recv() {
            if ws.send(Message::Text(payload.into())).is_err() {
                send_failed = true;
                break;
            }
        }
        if send_failed {
            break;
        }

        let now = Instant::now();
        if now.duration_since(last_activity) >= PONG_TIMEOUT {
            let _ = ws.close(None);
            break;
        }
        if now.duration_since(last_ping) >= PING_INTERVAL {
            if ws.send(Message::Ping(Vec::new().into())).is_err() {
                break;
            }
            last_ping = now;
        }

        match ws.read() {
            Ok(Message::Text(text)) => {
                last_activity = Instant::now();
                let response = handle_ws_text(&backend, text.as_str());
                if let Some(reply) = response {
                    if ws.send(Message::Text(reply.into())).is_err() {
                        break;
                    }
                }
            }
            Ok(Message::Ping(payload)) => {
                last_activity = Instant::now();
                if ws.send(Message::Pong(payload)).is_err() {
                    break;
                }
            }
            Ok(Message::Pong(_)) => {
                last_activity = Instant::now();
            }
            Ok(Message::Close(_)) => break,
            Ok(Message::Binary(_)) | Ok(Message::Frame(_)) => {
                last_activity = Instant::now();
            }
            Err(tungstenite::Error::Io(err))
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    hub.unregister(client_id);
}

fn handle_ws_text(backend: &Arc<dyn WebRuntimeBackend>, text: &str) -> Option<String> {
    let parsed: WsRequestEnvelope = match serde_json::from_str(text) {
        Ok(env) => env,
        Err(_) => {
            return Some(
                json!({
                    "v": WS_PROTOCOL_VERSION,
                    "type": "res",
                    "id": Value::Null,
                    "ok": false,
                    "error": { "code": "invalid_json", "message": "无效的 WebSocket 请求格式。" },
                    "revision": backend.current_revision(),
                })
                .to_string(),
            );
        }
    };
    if parsed.msg_type == "ping" {
        return Some(
            json!({
                "v": WS_PROTOCOL_VERSION,
                "type": "pong",
                "revision": backend.current_revision(),
            })
            .to_string(),
        );
    }
    if parsed.msg_type != "req" {
        return None;
    }
    if let Some(v) = parsed.v {
        if v != WS_PROTOCOL_VERSION {
            return Some(
                json!({
                    "v": WS_PROTOCOL_VERSION,
                    "type": "res",
                    "id": parsed.id,
                    "ok": false,
                    "error": { "code": "unsupported_version", "message": "协议版本不匹配，请刷新页面。" },
                    "revision": backend.current_revision(),
                })
                .to_string(),
            );
        }
    }
    let params = if parsed.params.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        parsed.params
    };
    let reply = match backend.handle_rpc(&parsed.method, params) {
        Ok(result) => json!({
            "v": WS_PROTOCOL_VERSION,
            "type": "res",
            "id": parsed.id,
            "ok": true,
            "result": result,
            "revision": backend.current_revision(),
        }),
        Err(error) => json!({
            "v": WS_PROTOCOL_VERSION,
            "type": "res",
            "id": parsed.id,
            "ok": false,
            "error": error,
            "revision": backend.current_revision(),
        }),
    };
    Some(reply.to_string())
}
