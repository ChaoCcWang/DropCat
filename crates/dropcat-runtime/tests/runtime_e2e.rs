use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use dropcat_ipc::IpcClient;
use dropcat_runtime::{RuntimeDaemon, RuntimeDaemonConfig, SecretStoreMode};
use serde_json::{json, Value};
use tungstenite::http::Request;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !pred() {
        assert!(Instant::now() < deadline, "condition timed out after {timeout:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn http_exchange_cookie(port: u16, bootstrap_url: &str) -> String {
    let token = bootstrap_url.split("#bootstrap=").nth(1).unwrap();
    let body = json!({ "token": token }).to_string();
    let req = format!(
        "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected resp: {resp}");
    resp.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap()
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
fn headless_runtime_pair_message_unread_and_dynamic_web_lifecycle() {
    let tmp_a = tempfile::Builder::new().prefix("dc-rt-a-").tempdir().unwrap();
    let tmp_b = tempfile::Builder::new().prefix("dc-rt-b-").tempdir().unwrap();
    let web_ui = tmp_a.path().join("web-ui");
    fs::create_dir_all(&web_ui).unwrap();
    fs::write(web_ui.join("index.html"), "<html>dropcat-runtime-web</html>").unwrap();

    let mut alice = RuntimeDaemon::start(RuntimeDaemonConfig {
        data_dir: tmp_a.path().to_path_buf(),
        socket_path: None,
        web_ui_dir: Some(web_ui.clone()),
        p2p_port: 0,
        secret_store: SecretStoreMode::File,
        enable_mdns: false,
        force_web_enabled: false,
        override_web_port: None,
        allow_root: true,
    })
    .unwrap();

    // Single-instance lock must block a second daemon on Alice's data dir.
    let dup = RuntimeDaemon::start(RuntimeDaemonConfig {
        data_dir: tmp_a.path().to_path_buf(),
        socket_path: None,
        web_ui_dir: Some(web_ui),
        p2p_port: 0,
        secret_store: SecretStoreMode::File,
        enable_mdns: false,
        force_web_enabled: false,
        override_web_port: None,
        allow_root: true,
    });
    assert!(dup.is_err());

    let mut bob = RuntimeDaemon::start(RuntimeDaemonConfig {
        data_dir: tmp_b.path().to_path_buf(),
        socket_path: None,
        web_ui_dir: None,
        p2p_port: 0,
        secret_store: SecretStoreMode::File,
        enable_mdns: false,
        force_web_enabled: false,
        override_web_port: None,
        allow_root: true,
    })
    .unwrap();

    let mut cli_a = IpcClient::connect(alice.socket_path()).unwrap();
    let mut cli_b = IpcClient::connect(bob.socket_path()).unwrap();

    // Zero-overhead invariant: Web disabled + one-shot IPC RPCs => 0 ChangeHub subscribers!
    let info_a = cli_a.call("daemon_info", json!({})).unwrap();
    let info_b = cli_b.call("daemon_info", json!({})).unwrap();
    assert_eq!(info_a["host_kind"], "daemon");
    assert_eq!(info_a["web"]["running"], false);
    assert_eq!(alice.subscriber_count(), 0);

    let alice_id = info_a["identity"]["device_id"].as_str().unwrap().to_owned();
    let bob_id = info_b["identity"]["device_id"].as_str().unwrap().to_owned();
    let bob_port = info_b["listen_port"].as_u64().unwrap() as u16;
    assert_ne!(alice_id, bob_id);
    assert!(bob_port > 0);

    // Dynamic Web load via IPC: 0 browser tabs => still 0 ChangeHub subscribers.
    let web_port = free_port();
    let web_started = cli_a
        .call(
            "web_set_config",
            json!({ "enabled": true, "port": web_port, "tls_mode": "off" }),
        )
        .unwrap();
    assert_eq!(web_started["running"], true);
    assert_eq!(web_started["port"], web_port);
    assert_eq!(alice.subscriber_count(), 0);

    // Authenticate a browser WebSocket tab -> subscriber_count transitions 0 -> 1.
    let boot = cli_a
        .call("web_create_bootstrap_url", json!({ "auto_start": false }))
        .unwrap();
    let url = boot["url"].as_str().unwrap();
    let cookie = http_exchange_cookie(web_port, url);
    let ws_tcp = TcpStream::connect(("127.0.0.1", web_port)).unwrap();
    ws_tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let ws_req = Request::builder()
        .uri(format!("ws://127.0.0.1:{web_port}/api/v1/ws"))
        .header("Host", format!("127.0.0.1:{web_port}"))
        .header("Origin", format!("http://127.0.0.1:{web_port}"))
        .header("Cookie", &cookie)
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .body(())
        .unwrap();
    let (mut ws, _) = tungstenite::client(ws_req, ws_tcp).unwrap();
    let hello: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(hello["type"], "hello");
    assert_eq!(alice.subscriber_count(), 1);

    // Verify Web cannot invoke arbitrary-path send_files, while local IPC send_local_files works later.
    ws.send(tungstenite::Message::Text(
        json!({ "v": 1, "type": "req", "id": "bad", "method": "send_files", "params": { "peer_id": bob_id, "paths": ["/etc/hosts"] } })
            .to_string()
            .into(),
    ))
    .unwrap();
    let forbidden_resp: Value = loop {
        let msg: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
        if msg["type"] == "res" && msg["id"] == "bad" {
            break msg;
        }
    };
    assert_eq!(forbidden_resp["ok"], false);
    assert_eq!(forbidden_resp["error"]["code"], "forbidden");

    // End-to-end pairing between headless Alice & headless Bob over local IPC!
    cli_a
        .call("enter_pairing_mode", json!({ "duration_seconds": 60 }))
        .unwrap();
    cli_b
        .call("enter_pairing_mode", json!({ "duration_seconds": 60 }))
        .unwrap();
    // Loopback pairing over RPC must be rejected by the self-pairing guard.
    assert!(cli_a
        .call(
            "connect_pairing",
            json!({ "host": "127.0.0.1", "port": bob_port }),
        )
        .is_err());
    // Initiate direct loopback pairing between the two isolated test daemons.
    alice
        .connect_pairing_socket(std::net::SocketAddr::from(([127, 0, 0, 1], bob_port)))
        .unwrap();

    let mut attempt_a = 0u64;
    let mut attempt_b = 0u64;
    let mut sas_a = String::new();
    let mut sas_b = String::new();
    wait_until(Duration::from_secs(10), || {
        let snap_a = cli_a.call("app_snapshot", json!({})).unwrap();
        let snap_b = cli_b.call("app_snapshot", json!({})).unwrap();
        let pa = &snap_a["active_pairing"];
        let pb = &snap_b["active_pairing"];
        if pa["phase"] == 2 && pb["phase"] == 2 {
            attempt_a = pa["attempt_id"].as_u64().unwrap();
            attempt_b = pb["attempt_id"].as_u64().unwrap();
            sas_a = pa["sas_code"].as_str().unwrap_or_default().to_owned();
            sas_b = pb["sas_code"].as_str().unwrap_or_default().to_owned();
            return true;
        }
        false
    });
    assert!(!sas_a.is_empty());
    assert_eq!(sas_a, sas_b);

    cli_a
        .call("confirm_pairing", json!({ "attempt_id": attempt_a }))
        .unwrap();
    cli_b
        .call("confirm_pairing", json!({ "attempt_id": attempt_b }))
        .unwrap();

    wait_until(Duration::from_secs(10), || {
        let snap_a = cli_a.call("app_snapshot", json!({})).unwrap();
        let snap_b = cli_b.call("app_snapshot", json!({})).unwrap();
        let a_sees_b = snap_a["online_devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == bob_id);
        let b_sees_a = snap_b["online_devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == alice_id);
        a_sees_b && b_sees_a
    });

    // Alice sends a message to Bob via IPC; Bob's authoritative unread becomes 1.
    cli_a
        .call(
            "send_message",
            json!({ "peer_id": bob_id, "text": "hello from dropcatd!", "format": "plain" }),
        )
        .unwrap();

    wait_until(Duration::from_secs(10), || {
        let unread = cli_b.call("unread_summary", json!({})).unwrap();
        unread["total_unread"].as_u64() == Some(1)
    });

    let timeline = cli_b
        .call(
            "timeline_page",
            json!({ "peer_id": alice_id, "mode": "latest", "limit": 20 }),
        )
        .unwrap();
    let items = timeline["items"].as_array().unwrap();
    let msg = items
        .iter()
        .find(|it| it["type"] == "message" && it["data"]["text"] == "hello from dropcatd!")
        .unwrap();

    // Mark read through explicit cursor -> authoritative unread drops back to 0.
    cli_b
        .call(
            "mark_conversation_read",
            json!({
                "peer_id": alice_id,
                "cursor": {
                    "created_at_ms": msg["data"]["created_at_ms"],
                    "kind": "message",
                    "id": msg["data"]["message_id"],
                }
            }),
        )
        .unwrap();
    let unread_after = cli_b.call("unread_summary", json!({})).unwrap();
    assert_eq!(unread_after["total_unread"].as_u64(), Some(0));

    // Unload Web module -> drops WS connection and brings ChangeHub subscribers back to 0.
    let stopped = cli_a
        .call("web_set_config", json!({ "enabled": false }))
        .unwrap();
    assert_eq!(stopped["running"], false);
    drop(ws);
    wait_until(Duration::from_secs(5), || alice.subscriber_count() == 0);

    // Graceful shutdown via IPC RPC.
    let sd = cli_a.call("daemon_shutdown", json!({})).unwrap();
    assert_eq!(sd["ok"], true);
    wait_until(Duration::from_secs(2), || {
        alice
            .shutdown_handle()
            .load(std::sync::atomic::Ordering::Acquire)
    });

    alice.shutdown();
    bob.shutdown();
}

#[test]
fn headless_file_auto_accept_custom_dir_and_group_files() {
    let tmp_a = tempfile::Builder::new().prefix("dc-file-a-").tempdir().unwrap();
    let tmp_b = tempfile::Builder::new().prefix("dc-file-b-").tempdir().unwrap();

    let mut alice = RuntimeDaemon::start(RuntimeDaemonConfig {
        data_dir: tmp_a.path().to_path_buf(),
        socket_path: None,
        web_ui_dir: None,
        p2p_port: 0,
        secret_store: SecretStoreMode::File,
        enable_mdns: false,
        force_web_enabled: false,
        override_web_port: None,
        allow_root: true,
    })
    .unwrap();
    let mut bob = RuntimeDaemon::start(RuntimeDaemonConfig {
        data_dir: tmp_b.path().to_path_buf(),
        socket_path: None,
        web_ui_dir: None,
        p2p_port: 0,
        secret_store: SecretStoreMode::File,
        enable_mdns: false,
        force_web_enabled: false,
        override_web_port: None,
        allow_root: true,
    })
    .unwrap();

    let mut cli_a = IpcClient::connect(alice.socket_path()).unwrap();
    let mut cli_b = IpcClient::connect(bob.socket_path()).unwrap();

    let info_a = cli_a.call("daemon_info", json!({})).unwrap();
    let info_b = cli_b.call("daemon_info", json!({})).unwrap();
    let alice_id = info_a["identity"]["device_id"].as_str().unwrap().to_owned();
    let bob_id = info_b["identity"]["device_id"].as_str().unwrap().to_owned();
    let bob_port = info_b["listen_port"].as_u64().unwrap() as u16;

    // Pair Alice & Bob headlessly (0 ChangeHub subscribers throughout).
    cli_a
        .call("enter_pairing_mode", json!({ "duration_seconds": 60 }))
        .unwrap();
    cli_b
        .call("enter_pairing_mode", json!({ "duration_seconds": 60 }))
        .unwrap();
    alice
        .connect_pairing_socket(std::net::SocketAddr::from(([127, 0, 0, 1], bob_port)))
        .unwrap();
    let mut attempt_a = 0u64;
    let mut attempt_b = 0u64;
    wait_until(Duration::from_secs(10), || {
        let snap_a = cli_a.call("app_snapshot", json!({})).unwrap();
        let snap_b = cli_b.call("app_snapshot", json!({})).unwrap();
        if snap_a["active_pairing"]["phase"] == 2 && snap_b["active_pairing"]["phase"] == 2 {
            attempt_a = snap_a["active_pairing"]["attempt_id"].as_u64().unwrap();
            attempt_b = snap_b["active_pairing"]["attempt_id"].as_u64().unwrap();
            return true;
        }
        false
    });
    cli_a
        .call("confirm_pairing", json!({ "attempt_id": attempt_a }))
        .unwrap();
    cli_b
        .call("confirm_pairing", json!({ "attempt_id": attempt_b }))
        .unwrap();
    wait_until(Duration::from_secs(10), || {
        let snap_a = cli_a.call("app_snapshot", json!({})).unwrap();
        let snap_b = cli_b.call("app_snapshot", json!({})).unwrap();
        snap_a["online_devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == bob_id)
            && snap_b["online_devices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["device_id"] == alice_id)
    });

    // 1) Default file_transfer_prompt=true: incoming file waits in pending_file_offers,
    //    and local IPC accept_file_offer supports a custom save_dir override.
    let src_manual = tmp_a.path().join("manual.txt");
    fs::write(&src_manual, b"manual accept payload").unwrap();
    let custom_dir = tmp_b.path().join("custom-recv");
    cli_a
        .call(
            "send_local_files",
            json!({ "peer_id": bob_id, "paths": [src_manual.to_string_lossy()] }),
        )
        .unwrap();
    let mut manual_req_id = String::new();
    wait_until(Duration::from_secs(10), || {
        let snap = cli_b.call("app_snapshot", json!({})).unwrap();
        if let Some(offer) = snap["pending_file_offers"]
            .as_array()
            .and_then(|arr| arr.first())
        {
            manual_req_id = offer["request_id"].as_str().unwrap_or_default().to_owned();
            return !manual_req_id.is_empty();
        }
        false
    });
    assert_eq!(bob.subscriber_count(), 0);
    cli_b
        .call(
            "accept_file_offer",
            json!({ "request_id": manual_req_id, "save_dir": custom_dir.to_string_lossy() }),
        )
        .unwrap();
    let manual_dest = custom_dir.join("manual.txt");
    wait_until(Duration::from_secs(10), || {
        fs::read(&manual_dest).ok().as_deref() == Some(b"manual accept payload")
    });

    // 2) Disable file_transfer_prompt on Bob -> pure background auto-accept with 0 subscribers.
    let auto_dir = tmp_b.path().join("auto-downloads");
    let mut bob_settings = cli_b.call("get_settings", json!({})).unwrap();
    bob_settings["file_transfer_prompt"] = json!(false);
    bob_settings["download_directory"] = json!(auto_dir.to_string_lossy());
    cli_b
        .call("save_settings", json!({ "settings": bob_settings }))
        .unwrap();
    assert_eq!(bob.subscriber_count(), 0);

    let src_auto = tmp_a.path().join("auto.txt");
    fs::write(&src_auto, b"headless auto accept works!").unwrap();
    cli_a
        .call(
            "send_local_files",
            json!({ "peer_id": bob_id, "paths": [src_auto.to_string_lossy()] }),
        )
        .unwrap();
    let auto_dest = auto_dir.join("auto.txt");
    wait_until(Duration::from_secs(10), || {
        fs::read(&auto_dest).ok().as_deref() == Some(b"headless auto accept works!")
    });
    assert_eq!(bob.subscriber_count(), 0);

    // 3) Group file share (local path over IPC) + download (custom destination over IPC).
    let created = cli_a
        .call(
            "group_request",
            json!({
                "request": {
                    "action": "create",
                    "name": "CLI File Group",
                    "members": [bob_id],
                }
            }),
        )
        .unwrap();
    let group_id = created["id"].as_str().unwrap().to_owned();
    wait_until(Duration::from_secs(10), || {
        let list = cli_b
            .call("group_request", json!({ "request": { "action": "list" } }))
            .unwrap();
        list["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == group_id)
    });

    let grp_src = tmp_a.path().join("group-report.txt");
    fs::write(&grp_src, b"group attachment bytes").unwrap();
    cli_a
        .call(
            "group_request",
            json!({
                "request": {
                    "action": "share",
                    "group_id": group_id,
                    "path": grp_src.to_string_lossy(),
                    "image": false,
                }
            }),
        )
        .unwrap();

    let mut group_file_id = String::new();
    wait_until(Duration::from_secs(10), || {
        let tl = cli_b
            .call(
                "group_request",
                json!({ "request": { "action": "timeline", "group_id": group_id, "limit": 20 } }),
            )
            .unwrap();
        if let Some(ev) = tl["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "file" && e["payload"]["name"] == "group-report.txt")
        {
            group_file_id = ev["payload"]["file_id"].as_str().unwrap_or_default().to_owned();
            return !group_file_id.is_empty();
        }
        false
    });

    let grp_dest_dir = tmp_b.path().join("group-dl");
    let dl_resp = cli_b
        .call(
            "group_request",
            json!({
                "request": {
                    "action": "download",
                    "group_id": group_id,
                    "file_id": group_file_id,
                    "destination": grp_dest_dir.to_string_lossy(),
                }
            }),
        )
        .unwrap();
    assert_eq!(dl_resp["state"], "fetching");
    let grp_dest_file = grp_dest_dir.join("group-report.txt");
    wait_until(Duration::from_secs(10), || {
        fs::read(&grp_dest_file).ok().as_deref() == Some(b"group attachment bytes")
    });

    // Local IPC timeline must expose real local_path once downloaded.
    wait_until(Duration::from_secs(5), || {
        let tl = cli_b
            .call(
                "group_request",
                json!({ "request": { "action": "timeline", "group_id": group_id, "limit": 20 } }),
            )
            .unwrap();
        tl["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["payload"]["file_id"] == group_file_id)
            .and_then(|e| e["asset"]["local_path"].as_str())
            .is_some_and(|p| p.ends_with("group-report.txt"))
    });

    alice.shutdown();
    bob.shutdown();
}
