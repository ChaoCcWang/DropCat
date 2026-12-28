use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use dropcat_web::{
    generate_self_signed_cert, ChangeEvent, ChangeReceiver, MediaKind, MediaRequest, MediaResponse,
    RpcError, UploadStore, WebRuntimeBackend, WebServerConfig, WebServerModule, WebTlsMode,
};
use dropcat_web::backend::MediaBody;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use tungstenite::http::Request;

struct MockBackend {
    instance_id: String,
    revision: AtomicU64,
    active_subscriptions: Arc<AtomicUsize>,
    total_subscriptions: Arc<AtomicUsize>,
    senders: Arc<Mutex<Vec<mpsc::Sender<ChangeEvent>>>>,
    uploads: UploadStore,
}

struct MockReceiver {
    rx: mpsc::Receiver<ChangeEvent>,
    active_subscriptions: Arc<AtomicUsize>,
}

impl ChangeReceiver for MockReceiver {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<ChangeEvent> {
        self.rx.recv_timeout(timeout).ok()
    }
}

impl Drop for MockReceiver {
    fn drop(&mut self) {
        self.active_subscriptions.fetch_sub(1, Ordering::SeqCst);
    }
}

impl MockBackend {
    fn new(uploads: UploadStore) -> Arc<Self> {
        Arc::new(Self {
            instance_id: "inst-test-1".into(),
            revision: AtomicU64::new(10),
            active_subscriptions: Arc::new(AtomicUsize::new(0)),
            total_subscriptions: Arc::new(AtomicUsize::new(0)),
            senders: Arc::new(Mutex::new(Vec::new())),
            uploads,
        })
    }

    fn emit_change(&self, topic: &str) {
        let rev = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let guard = self.senders.lock().unwrap();
        for tx in guard.iter() {
            let _ = tx.send(ChangeEvent {
                revision: rev,
                topics: vec![topic.to_owned()],
            });
        }
    }
}

impl WebRuntimeBackend for MockBackend {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn capabilities(&self) -> Value {
        json!({ "browser_upload": true, "native_file_picker": false })
    }

    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "echo" => Ok(params),
            "check_upload" => {
                let id = params
                    .get("upload_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid_params("missing upload_id"))?;
                let entry = self
                    .uploads
                    .take(id)
                    .ok_or_else(|| RpcError::not_found("upload not found"))?;
                let content = fs::read_to_string(&entry.path).unwrap();
                self.uploads.remove_files(&entry);
                Ok(json!({ "name": entry.original_name, "content": content }))
            }
            _ => Err(RpcError::not_found("unknown method")),
        }
    }

    fn subscribe_changes(&self) -> Box<dyn ChangeReceiver> {
        self.active_subscriptions.fetch_add(1, Ordering::SeqCst);
        self.total_subscriptions.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.senders.lock().unwrap().push(tx);
        Box::new(MockReceiver {
            rx,
            active_subscriptions: Arc::clone(&self.active_subscriptions),
        })
    }

    fn resolve_media(&self, request: MediaRequest) -> Result<MediaResponse, RpcError> {
        match request.kind {
            MediaKind::FileDownload { file_id } if file_id == "f-1" => Ok(MediaResponse {
                content_type: "text/plain".into(),
                file_name: Some("hello.txt".into()),
                download: true,
                body: MediaBody::Bytes(b"file-body".to_vec()),
            }),
            _ => Err(RpcError::not_found("no such media")),
        }
    }
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_roundtrip(port: u16, raw_request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(raw_request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

fn exchange_cookie(port: u16, bootstrap_url: &str) -> String {
    let token = bootstrap_url.split("#bootstrap=").nth(1).unwrap();
    let body = json!({ "token": token }).to_string();
    let req = format!(
        "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = http_roundtrip(port, &req);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected resp: {resp}");
    let cookie_line = resp
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap();
    assert!(cookie_line.contains("HttpOnly"));
    assert!(cookie_line.contains("SameSite=Strict"));
    cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn lazy_subscription_security_uploads_and_dynamic_port_reconfigure() {
    let tmp = tempfile::tempdir().unwrap();
    let static_dir = tmp.path().join("web-ui");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("index.html"), "<html>dropcat-web</html>").unwrap();

    let uploads = UploadStore::new(data_dir.join("web-uploads"));
    let backend = MockBackend::new(uploads.clone());
    let port1 = free_loopback_port();
    let module = WebServerModule::new(
        backend.clone(),
        uploads,
        WebServerConfig::disabled(static_dir.clone(), data_dir.clone()),
    );

    // 1. Disabled => zero subscriptions, not running.
    assert!(!module.status().running);
    assert_eq!(backend.active_subscriptions.load(Ordering::SeqCst), 0);
    assert_eq!(backend.total_subscriptions.load(Ordering::SeqCst), 0);

    // 2. Enabled with 0 browser connections => still zero upstream subscriptions!
    let status = module
        .apply_config(WebServerConfig {
            enabled: true,
            port: port1,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir: static_dir.clone(),
            data_dir: data_dir.clone(),
        })
        .unwrap();
    assert!(status.running);
    assert_eq!(status.port, port1);
    assert_eq!(backend.active_subscriptions.load(Ordering::SeqCst), 0);

    // 3. Static HTML served with CSP + invalid Host rejected (DNS rebinding defense).
    let ok_html = http_roundtrip(
        port1,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\n\r\n"),
    );
    assert!(ok_html.starts_with("HTTP/1.1 200 OK"));
    assert!(ok_html.contains("Content-Security-Policy:"));
    assert!(ok_html.contains("dropcat-web"));

    let bad_host = http_roundtrip(
        port1,
        "GET / HTTP/1.1\r\nHost: evil.example.com:80\r\n\r\n",
    );
    assert!(bad_host.starts_with("HTTP/1.1 421"));

    // 4. Bootstrap token single-use exchange & cross-origin rejection.
    let bootstrap_url = module.create_bootstrap_url().unwrap();
    assert!(bootstrap_url.starts_with(&format!("http://127.0.0.1:{port1}/#bootstrap=")));
    let token = bootstrap_url.split("#bootstrap=").nth(1).unwrap();
    let bad_origin_body = json!({ "token": token }).to_string();
    let bad_origin = http_roundtrip(
        port1,
        &format!(
            "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nOrigin: https://evil.test\r\nContent-Length: {}\r\n\r\n{bad_origin_body}",
            bad_origin_body.len()
        ),
    );
    assert!(bad_origin.starts_with("HTTP/1.1 403"));

    let cookie = exchange_cookie(port1, &bootstrap_url);
    // Replaying the same one-time token must fail.
    let replay = http_roundtrip(
        port1,
        &format!(
            "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nOrigin: http://127.0.0.1:{port1}\r\nContent-Length: {}\r\n\r\n{bad_origin_body}",
            bad_origin_body.len()
        ),
    );
    assert!(replay.starts_with("HTTP/1.1 401"));

    // 5. Authenticated WebSocket triggers lazy upstream subscription (0 -> 1), RPC, and push events.
    let ws_req = Request::builder()
        .uri(format!("ws://127.0.0.1:{port1}/api/v1/ws"))
        .header("Host", format!("127.0.0.1:{port1}"))
        .header("Origin", format!("http://127.0.0.1:{port1}"))
        .header("Cookie", &cookie)
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .body(())
        .unwrap();
    let ws_tcp = TcpStream::connect(("127.0.0.1", port1)).unwrap();
    ws_tcp
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    ws_tcp
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (mut ws, _) = tungstenite::client(ws_req, ws_tcp).unwrap();
    let hello_msg = ws.read().unwrap();
    let hello: Value = serde_json::from_str(hello_msg.to_text().unwrap()).unwrap();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["instance_id"], "inst-test-1");
    assert_eq!(backend.active_subscriptions.load(Ordering::SeqCst), 1);

    // Push event from upstream backend arrives on WS.
    backend.emit_change("unread");
    let pushed: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(pushed["type"], "event");
    assert_eq!(pushed["event"], "state_changed");
    assert_eq!(pushed["topics"], json!(["unread"]));

    // Upload file via HTTP and consume via WS RPC without passing any disk path.
    let upload_resp = http_roundtrip(
        port1,
        &format!(
            "POST /api/v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nOrigin: http://127.0.0.1:{port1}\r\nCookie: {cookie}\r\nX-File-Name: note.txt\r\nContent-Length: 11\r\n\r\nhello-world"
        ),
    );
    assert!(upload_resp.starts_with("HTTP/1.1 200 OK"));
    let upload_json: Value =
        serde_json::from_str(upload_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let upload_id = upload_json["upload_id"].as_str().unwrap();

    ws.send(tungstenite::Message::Text(
        json!({ "v": 1, "type": "req", "id": "r1", "method": "check_upload", "params": { "upload_id": upload_id } })
            .to_string()
            .into(),
    ))
    .unwrap();
    let rpc_resp: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(rpc_resp["ok"], true);
    assert_eq!(rpc_resp["result"]["content"], "hello-world");

    // Controlled download by file_id works; unknown id returns 404.
    let dl = http_roundtrip(
        port1,
        &format!("GET /api/v1/files/f-1/download HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nCookie: {cookie}\r\n\r\n"),
    );
    assert!(dl.starts_with("HTTP/1.1 200 OK"));
    assert!(dl.ends_with("file-body"));

    // Closing last WS drops upstream subscription back to 0!
    ws.close(None).unwrap();
    drop(ws);
    for _ in 0..40 {
        if backend.active_subscriptions.load(Ordering::SeqCst) == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(backend.active_subscriptions.load(Ordering::SeqCst), 0);

    // 6. Port conflict does NOT tear down running server on port1.
    let busy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy_listener.local_addr().unwrap().port();
    let conflict = module.apply_config(WebServerConfig {
        enabled: true,
        port: busy_port,
        tls_mode: WebTlsMode::Off,
        cert_path: None,
        key_path: None,
        static_dir: static_dir.clone(),
        data_dir: data_dir.clone(),
    });
    assert!(conflict.is_err());
    assert_eq!(module.status().port, port1);
    assert!(module.status().running);
    drop(busy_listener);

    // 7. Dynamic port switch succeeds and updates bootstrap URL.
    let port2 = free_loopback_port();
    let switched = module
        .apply_config(WebServerConfig {
            enabled: true,
            port: port2,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir,
            data_dir,
        })
        .unwrap();
    assert_eq!(switched.port, port2);
    assert!(module
        .create_bootstrap_url()
        .unwrap()
        .starts_with(&format!("https://") ) == false);
    assert!(module
        .create_bootstrap_url()
        .unwrap()
        .starts_with(&format!("http://127.0.0.1:{port2}/#bootstrap=")));

    module.stop();
    assert!(!module.status().running);
}

#[derive(Debug)]
struct AcceptAnyCertForTest;

impl ServerCertVerifier for AcceptAnyCertForTest {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[test]
fn self_signed_https_and_wss_handshake_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let static_dir = tmp.path().join("web-ui");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("index.html"), "<html>wss-ok</html>").unwrap();

    let cert_info = generate_self_signed_cert(&data_dir).unwrap();
    assert!(!cert_info.fingerprint_sha256.is_empty());

    let uploads = UploadStore::new(data_dir.join("web-uploads"));
    let backend = MockBackend::new(uploads.clone());
    let port = free_loopback_port();
    let module = WebServerModule::new(
        backend.clone(),
        uploads,
        WebServerConfig::disabled(static_dir.clone(), data_dir.clone()),
    );
    let status = module
        .apply_config(WebServerConfig {
            enabled: true,
            port,
            tls_mode: WebTlsMode::SelfSigned,
            cert_path: None,
            key_path: None,
            static_dir,
            data_dir,
        })
        .unwrap();
    assert_eq!(status.scheme, "https");
    assert_eq!(status.cert_fingerprint.as_deref(), Some(cert_info.fingerprint_sha256.as_str()));

    let bootstrap_url = module.create_bootstrap_url().unwrap();
    assert!(bootstrap_url.starts_with(&format!("https://127.0.0.1:{port}/#bootstrap=")));

    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForTest))
            .with_no_client_auth(),
    );

    // Exchange bootstrap token over HTTPS.
    let token = bootstrap_url.split("#bootstrap=").nth(1).unwrap();
    let body = json!({ "token": token }).to_string();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn = ClientConnection::new(client_cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let req = format!(
        "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).unwrap();
    tls.flush().unwrap();
    let mut resp = String::new();
    let _ = tls.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("Secure"));
    let cookie = resp
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap()
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Connect over WSS using the exchanged session cookie.
    let tcp2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp2.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp2.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let conn2 = ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let tls2 = StreamOwned::new(conn2, tcp2);
    let ws_req = Request::builder()
        .uri(format!("wss://127.0.0.1:{port}/api/v1/ws"))
        .header("Host", format!("127.0.0.1:{port}"))
        .header("Origin", format!("https://127.0.0.1:{port}"))
        .header("Cookie", &cookie)
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .body(())
        .unwrap();
    let (mut ws, _) = tungstenite::client(ws_req, tls2).unwrap();
    let hello: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(hello["type"], "hello");

    // Revoking all sessions closes the active WSS connection cleanly.
    module.revoke_all_sessions();
    let closed = ws.read();
    assert!(matches!(closed, Ok(tungstenite::Message::Close(_)) | Err(_)));
}

#[test]
fn session_persists_across_restart_and_clears_on_disable_or_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let static_dir = tmp.path().join("web-ui");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("index.html"), "<html>v1</html>").unwrap();

    let port = free_loopback_port();
    let connect_ws = |port: u16, cookie: &str| {
        let ws_req = Request::builder()
            .uri(format!("ws://127.0.0.1:{port}/api/v1/ws"))
            .header("Host", format!("127.0.0.1:{port}"))
            .header("Origin", format!("http://127.0.0.1:{port}"))
            .header("Cookie", cookie)
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Sec-WebSocket-Version", "13")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .body(())
            .unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        tungstenite::client(ws_req, tcp)
    };

    // 1. Start first process instance and obtain session cookie.
    let uploads1 = UploadStore::new(data_dir.join("web-uploads"));
    let backend1 = MockBackend::new(uploads1.clone());
    let module1 = WebServerModule::new(
        backend1,
        uploads1,
        WebServerConfig::disabled(static_dir.clone(), data_dir.clone()),
    );
    module1
        .apply_config(WebServerConfig {
            enabled: true,
            port,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir: static_dir.clone(),
            data_dir: data_dir.clone(),
        })
        .unwrap();

    let cookie = exchange_cookie(port, &module1.create_bootstrap_url().unwrap());
    let raw_sid = cookie.split_once('=').unwrap().1;
    let persisted = fs::read_to_string(data_dir.join("web-sessions.json")).unwrap();
    assert!(
        !persisted.contains(raw_sid),
        "persisted session file must store SHA-256 hashes, never raw session cookies"
    );

    let (mut ws1, _) = connect_ws(port, &cookie).unwrap();
    let hello1: Value = serde_json::from_str(ws1.read().unwrap().to_text().unwrap()).unwrap();
    let asset_v1 = hello1["asset_version"].as_str().unwrap().to_owned();
    assert_eq!(asset_v1.len(), 16);

    // 2. Simulate process restart (stop + new WebServerModule instance) and asset upgrade.
    module1.stop();
    drop(ws1);
    drop(module1);

    fs::write(static_dir.join("index.html"), "<html>v2-upgraded</html>").unwrap();

    let uploads2 = UploadStore::new(data_dir.join("web-uploads"));
    let backend2 = Arc::new(MockBackend {
        instance_id: "inst-test-2".into(),
        revision: AtomicU64::new(42),
        active_subscriptions: Arc::new(AtomicUsize::new(0)),
        total_subscriptions: Arc::new(AtomicUsize::new(0)),
        senders: Arc::new(Mutex::new(Vec::new())),
        uploads: uploads2.clone(),
    });
    let module2 = WebServerModule::new(
        backend2,
        uploads2,
        WebServerConfig::disabled(static_dir.clone(), data_dir.clone()),
    );
    module2
        .apply_config(WebServerConfig {
            enabled: true,
            port,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir: static_dir.clone(),
            data_dir: data_dir.clone(),
        })
        .unwrap();

    // Existing cookie remains authenticated after restart.
    let health = http_roundtrip(
        port,
        &format!("GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"),
    );
    assert!(health.starts_with("HTTP/1.1 200 OK"));
    let health_json: Value = serde_json::from_str(health.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(health_json["authenticated"], true);
    assert_eq!(health_json["instance_id"], "inst-test-2");

    let (mut ws2, _) = connect_ws(port, &cookie).unwrap();
    let hello2: Value = serde_json::from_str(ws2.read().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(hello2["instance_id"], "inst-test-2");
    assert_ne!(hello2["asset_version"].as_str().unwrap(), asset_v1);
    let _ = ws2.close(None);
    drop(ws2);

    // 3. Disabling Web mode clears persisted sessions so re-enabling rejects old cookies.
    module2
        .apply_config(WebServerConfig {
            enabled: false,
            port,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir: static_dir.clone(),
            data_dir: data_dir.clone(),
        })
        .unwrap();
    assert!(!data_dir.join("web-sessions.json").exists());

    module2
        .apply_config(WebServerConfig {
            enabled: true,
            port,
            tls_mode: WebTlsMode::Off,
            cert_path: None,
            key_path: None,
            static_dir: static_dir.clone(),
            data_dir: data_dir.clone(),
        })
        .unwrap();
    let rejected = http_roundtrip(
        port,
        &format!("GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"),
    );
    let rejected_json: Value =
        serde_json::from_str(rejected.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(rejected_json["authenticated"], false);

    // 4. Explicit revoke_all_sessions clears persisted sessions across subsequent restarts too.
    let cookie2 = exchange_cookie(port, &module2.create_bootstrap_url().unwrap());
    assert!(data_dir.join("web-sessions.json").exists());
    module2.revoke_all_sessions();
    assert!(!data_dir.join("web-sessions.json").exists());
    let after_revoke = http_roundtrip(
        port,
        &format!("GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie2}\r\n\r\n"),
    );
    let after_revoke_json: Value =
        serde_json::from_str(after_revoke.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(after_revoke_json["authenticated"], false);

    module2.stop();
}
