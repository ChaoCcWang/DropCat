use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::routing::get;
use axum::Router;
use dropcat_relay_proto::{
    ClientMessage, RelayErrorCode, ServerMessage, MAX_CONTROL_FRAME_BYTES, RELAY_PROTOCOL_VERSION,
};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::state::{RelayState, OUTBOUND_CHANNEL_CAPACITY, OUTBOUND_DATA_CHANNEL_CAPACITY};

#[derive(Clone)]
struct ServerAppState {
    relay: Arc<RelayState>,
    shutdown_rx: watch::Receiver<bool>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    protocol_version: u16,
    online_devices: usize,
}

pub fn build_router(state: Arc<RelayState>) -> Router {
    let (_tx, rx) = watch::channel(false);
    build_router_with_shutdown(state, rx)
}

fn build_router_with_shutdown(
    state: Arc<RelayState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let app_state = ServerAppState {
        relay: state,
        shutdown_rx,
    };
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/ws", get(ws_handler))
        .with_state(app_state)
}

async fn healthz_handler(State(app): State<ServerAppState>) -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok",
        protocol_version: RELAY_PROTOCOL_VERSION,
        online_devices: app.relay.online_device_count(),
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(app): State<ServerAppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let peer_ip = effective_peer_ip(addr, &headers);
    let conn_id = match app.relay.try_reserve_connection(&peer_ip) {
        Ok(id) => id,
        Err(err) => {
            warn!(code = %err.code, "rejecting incoming relay websocket connection");
            return (StatusCode::SERVICE_UNAVAILABLE, err.message).into_response();
        }
    };
    let observed_ip = Some(peer_ip);
    let state = app.relay;
    let shutdown_rx = app.shutdown_rx;
    ws.max_message_size(MAX_CONTROL_FRAME_BYTES.max(dropcat_relay_proto::MAX_BINARY_FRAME_BYTES))
        .max_frame_size(MAX_CONTROL_FRAME_BYTES.max(dropcat_relay_proto::MAX_BINARY_FRAME_BYTES))
        .on_upgrade(move |socket| handle_socket(socket, state, conn_id, observed_ip, shutdown_rx))
        .into_response()
}

/// 当 TCP 对端是本机反向代理（Caddy/Nginx）时，改用其转发的真实客户端 IP 做并发归属；
/// 否则直接使用 TCP 对端地址。头值仅在能解析为 IP 时采用，避免伪造任意字符串。
fn effective_peer_ip(addr: SocketAddr, headers: &HeaderMap) -> String {
    if addr.ip().is_loopback() {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
        {
            return ip.to_string();
        }
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
        {
            return ip.to_string();
        }
    }
    addr.ip().to_string()
}

async fn send_server_msg<S>(sink: &mut S, msg: &ServerMessage) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let text = msg.encode_json().map_err(|_| ())?;
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}

async fn handle_socket(
    socket: WebSocket,
    state: Arc<RelayState>,
    conn_id: u64,
    observed_ip: Option<String>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    // 1. 阶段一：在 hello_timeout 内完成 Hello 版本协商与设备前缀声明
    let hello_timeout = state.config().hello_timeout();
    let first_frame = tokio::time::timeout(hello_timeout, ws_rx.next()).await;
    let first_text = match first_frame {
        Ok(Some(Ok(Message::Text(txt)))) => txt,
        Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
            state.release_pending_connection(conn_id);
            return;
        }
        Ok(Some(Ok(_))) => {
            let _ = send_server_msg(
                &mut ws_tx,
                &ServerMessage::Error {
                    code: RelayErrorCode::ProtocolViolation,
                    message: "first frame must be a text Hello message".to_string(),
                },
            )
            .await;
            let _ = ws_tx.send(Message::Close(None)).await;
            state.release_pending_connection(conn_id);
            return;
        }
        Ok(Some(Err(_))) | Err(_) => {
            let _ = send_server_msg(
                &mut ws_tx,
                &ServerMessage::Error {
                    code: RelayErrorCode::ProtocolViolation,
                    message: "hello handshake timed out or failed".to_string(),
                },
            )
            .await;
            let _ = ws_tx.send(Message::Close(None)).await;
            state.release_pending_connection(conn_id);
            return;
        }
    };

    let hello_msg = match ClientMessage::decode_json(first_text.as_str()) {
        Ok(ClientMessage::Hello {
            version,
            did_prefix,
        }) => (version, did_prefix),
        Ok(_) => {
            let _ = send_server_msg(
                &mut ws_tx,
                &ServerMessage::Error {
                    code: RelayErrorCode::ProtocolViolation,
                    message: "first control frame must be Hello".to_string(),
                },
            )
            .await;
            let _ = ws_tx.send(Message::Close(None)).await;
            state.release_pending_connection(conn_id);
            return;
        }
        Err(proto_err) => {
            let _ = send_server_msg(
                &mut ws_tx,
                &ServerMessage::Error {
                    code: proto_err.to_error_code(),
                    message: proto_err.to_string(),
                },
            )
            .await;
            let _ = ws_tx.send(Message::Close(None)).await;
            state.release_pending_connection(conn_id);
            return;
        }
    };

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<ServerMessage>(OUTBOUND_CHANNEL_CAPACITY);
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_DATA_CHANNEL_CAPACITY);
    let auth = match state.authenticate_hello(
        conn_id,
        hello_msg.0,
        &hello_msg.1,
        observed_ip,
        outbound_tx,
        data_tx,
        Instant::now(),
    ) {
        Ok(auth) => auth,
        Err(state_err) => {
            warn!(conn_id, code = %state_err.code, "relay hello rejected");
            let _ = send_server_msg(&mut ws_tx, &state_err.into_server_message()).await;
            let _ = ws_tx.send(Message::Close(None)).await;
            state.release_pending_connection(conn_id);
            return;
        }
    };

    if send_server_msg(&mut ws_tx, &auth.hello_ack).await.is_err() {
        state.disconnect(conn_id);
        return;
    }
    info!(conn_id, did_prefix = %auth.did_prefix, "relay client authenticated");

    // 2. 阶段二：主信令事件循环
    loop {
        if *shutdown_rx.borrow() {
            let _ = ws_tx.send(Message::Close(None)).await;
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    break;
                }
            }
            outbound = outbound_rx.recv() => {
                match outbound {
                    Some(msg) => {
                        let close_after = matches!(
                            msg,
                            ServerMessage::Error {
                                code: RelayErrorCode::ProtocolViolation,
                                ..
                            }
                        );
                        if send_server_msg(&mut ws_tx, &msg).await.is_err() {
                            break;
                        }
                        if close_after {
                            let _ = ws_tx.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    None => break,
                }
            }
            data_frame = data_rx.recv() => {
                match data_frame {
                    Some(bytes) => {
                        if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        match ClientMessage::decode_json(txt.as_str()) {
                            Ok(ClientMessage::Register { subscribed_peers, candidates, pairing_mode, display_name }) => {
                                match state.register_with_name(conn_id, subscribed_peers, candidates, pairing_mode, display_name, Instant::now()) {
                                    Ok(outcome) => {
                                        if send_server_msg(&mut ws_tx, &outcome.ack).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        if send_server_msg(&mut ws_tx, &err.into_server_message()).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(ClientMessage::Ping { ts_ms }) => {
                                match state.handle_ping(conn_id, ts_ms, Instant::now()) {
                                    Ok(pong) => {
                                        if send_server_msg(&mut ws_tx, &pong).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        let _ = send_server_msg(&mut ws_tx, &err.into_server_message()).await;
                                        break;
                                    }
                                }
                            }
                            Ok(ClientMessage::Hello { .. }) => {
                                let err = ServerMessage::Error {
                                    code: RelayErrorCode::ProtocolViolation,
                                    message: "duplicate Hello frame".to_string(),
                                };
                                let _ = send_server_msg(&mut ws_tx, &err).await;
                                break;
                            }
                            Ok(ClientMessage::SessionOffer {
                                session_id,
                                target_did_prefix,
                                pairing,
                            }) => {
                                if let Err(err) = state.offer_session(
                                    conn_id,
                                    &session_id,
                                    &target_did_prefix,
                                    pairing,
                                    Instant::now(),
                                ) {
                                    let closed = ServerMessage::SessionClosed {
                                        session_id,
                                        reason: err.code,
                                    };
                                    if send_server_msg(&mut ws_tx, &closed).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(ClientMessage::SessionAnswer {
                                session_id,
                                accepted,
                                reason,
                            }) => {
                                if let Err(err) = state.answer_session(
                                    conn_id,
                                    &session_id,
                                    accepted,
                                    reason,
                                ) {
                                    if send_server_msg(&mut ws_tx, &err.into_server_message())
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Ok(ClientMessage::SessionClose { session_id, reason }) => {
                                if let Err(err) =
                                    state.close_session(conn_id, &session_id, reason)
                                {
                                    if send_server_msg(&mut ws_tx, &err.into_server_message())
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Err(proto_err) => {
                                let err = ServerMessage::Error {
                                    code: proto_err.to_error_code(),
                                    message: proto_err.to_string(),
                                };
                                if send_server_msg(&mut ws_tx, &err).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Binary(raw))) => {
                        match state.prepare_binary_forward(conn_id, raw.as_ref(), Instant::now()) {
                            Ok(prepared) => {
                                match prepared.target_tx.try_send(prepared.frame_bytes) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        state.close_session_from_backpressure(
                                            &prepared.session_id,
                                            prepared.init_conn,
                                            prepared.resp_conn,
                                            &prepared.session_id_hex,
                                            RelayErrorCode::PeerUnavailable,
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Full(frame_bytes)) => {
                                        // 背压等待：暂停从发送方读入 ws_rx，让 TCP 流控自然降速；
                                        // 同时继续服务本连接自己的出站消息与关机信号，避免死锁。
                                        let backpressure_deadline =
                                            tokio::time::sleep(Duration::from_secs(30));
                                        tokio::pin!(backpressure_deadline);
                                        let mut pending_frame = Some(frame_bytes);
                                        let mut abort_conn = false;

                                        while let Some(bytes_to_send) = pending_frame.take() {
                                            tokio::select! {
                                                _ = shutdown_rx.changed() => {
                                                    if *shutdown_rx.borrow() {
                                                        let _ = ws_tx.send(Message::Close(None)).await;
                                                        abort_conn = true;
                                                        break;
                                                    }
                                                    pending_frame = Some(bytes_to_send);
                                                }
                                                outbound = outbound_rx.recv() => {
                                                    match outbound {
                                                        Some(msg) => {
                                                            if send_server_msg(&mut ws_tx, &msg).await.is_err() {
                                                                abort_conn = true;
                                                                break;
                                                            }
                                                            pending_frame = Some(bytes_to_send);
                                                        }
                                                        None => {
                                                            abort_conn = true;
                                                            break;
                                                        }
                                                    }
                                                }
                                                data_frame = data_rx.recv() => {
                                                    match data_frame {
                                                        Some(b) => {
                                                            if ws_tx.send(Message::Binary(b.into())).await.is_err() {
                                                                abort_conn = true;
                                                                break;
                                                            }
                                                            pending_frame = Some(bytes_to_send);
                                                        }
                                                        None => {
                                                            abort_conn = true;
                                                            break;
                                                        }
                                                    }
                                                }
                                                permit = prepared.target_tx.reserve() => {
                                                    match permit {
                                                        Ok(permit) => {
                                                            permit.send(bytes_to_send);
                                                        }
                                                        Err(_) => {
                                                            state.close_session_from_backpressure(
                                                                &prepared.session_id,
                                                                prepared.init_conn,
                                                                prepared.resp_conn,
                                                                &prepared.session_id_hex,
                                                                RelayErrorCode::PeerUnavailable,
                                                            );
                                                        }
                                                    }
                                                }
                                                _ = &mut backpressure_deadline => {
                                                    state.close_session_from_backpressure(
                                                        &prepared.session_id,
                                                        prepared.init_conn,
                                                        prepared.resp_conn,
                                                        &prepared.session_id_hex,
                                                        RelayErrorCode::RateLimited,
                                                    );
                                                }
                                            }
                                        }
                                        if abort_conn {
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                match err.code {
                                    // BudgetExceeded / RateLimited 已由 prepare_binary_forward 下发 SessionClosed 结束对应数据会话；
                                    // SessionNotFound 可能是双方几乎同时关闭会话导致的在途尾帧，均不得撕毁整条信令 WS 连接。
                                    RelayErrorCode::BudgetExceeded
                                    | RelayErrorCode::RateLimited
                                    | RelayErrorCode::SessionNotFound
                                    | RelayErrorCode::PeerUnavailable => {}
                                    _ => {
                                        if send_server_msg(&mut ws_tx, &err.into_server_message())
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(e)) => {
                        debug!(conn_id, error = %e, "relay websocket read error");
                        break;
                    }
                }
            }
        }
    }

    state.disconnect(conn_id);
    info!(conn_id, did_prefix = %auth.did_prefix, "relay client disconnected");
}

/// 启动 Relay 服务与后台 TTL 清理任务，返回后支持优雅关闭。
pub async fn serve<F>(
    listener: TcpListener,
    state: Arc<RelayState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sweep_state = Arc::clone(&state);
    let sweep_interval_secs = (state.config().ttl_secs / 3).clamp(1, 15);
    let sweep_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(sweep_interval_secs));
        loop {
            ticker.tick().await;
            let pruned = sweep_state.prune_expired(Instant::now());
            if pruned > 0 {
                info!(pruned, "pruned expired relay connections");
            }
        }
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let app = build_router_with_shutdown(state, shutdown_rx);
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    })
    .await;

    sweep_handle.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayConfig;
    use dropcat_relay_proto::CandidateEndpoint;
    use tokio::sync::oneshot;
    use tokio_tungstenite::tungstenite::Message as TMsg;

    async fn spawn_test_server(cfg: RelayConfig) -> (SocketAddr, oneshot::Sender<()>) {
        let state = Arc::new(RelayState::new(cfg).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = serve(listener, state, async move {
                let _ = rx.await;
            })
            .await;
        });
        (addr, tx)
    }

    async fn read_server_msg(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> ServerMessage {
        while let Some(frame) = ws.next().await {
            match frame.unwrap() {
                TMsg::Text(txt) => return ServerMessage::decode_json(txt.as_str()).unwrap(),
                TMsg::Ping(_) | TMsg::Pong(_) => continue,
                other => panic!("unexpected ws frame: {other:?}"),
            }
        }
        panic!("websocket closed unexpectedly");
    }

    #[tokio::test]
    async fn end_to_end_signaling_version_check_mutual_discovery_and_disconnect() {
        let cfg = RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            heartbeat_interval_secs: 5,
            ttl_secs: 15,
            ..RelayConfig::default()
        };
        let (addr, shutdown) = spawn_test_server(cfg).await;
        let url = format!("ws://{addr}/ws");

        // 1. 版本不匹配返回 VersionMismatch 错误
        let (mut bad_ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let bad_hello = ClientMessage::Hello {
            version: RELAY_PROTOCOL_VERSION + 1,
            did_prefix: "1111111111111111".to_string(),
        };
        bad_ws
            .send(TMsg::Text(bad_hello.encode_json().unwrap().into()))
            .await
            .unwrap();
        let err_msg = read_server_msg(&mut bad_ws).await;
        assert!(matches!(
            err_msg,
            ServerMessage::Error {
                code: RelayErrorCode::VersionMismatch,
                ..
            }
        ));

        // 2. 设备 A 与 B 正常握手 + 注册互相订阅
        let (mut ws_a, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_a.send(TMsg::Text(
            ClientMessage::Hello {
                version: RELAY_PROTOCOL_VERSION,
                did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::HelloAck { .. }
        ));

        let (mut ws_b, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_b.send(TMsg::Text(
            ClientMessage::Hello {
                version: RELAY_PROTOCOL_VERSION,
                did_prefix: "bbbbbbbbbbbbbbbb".to_string(),
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_b).await,
            ServerMessage::HelloAck { .. }
        ));

        ws_a.send(TMsg::Text(
            ClientMessage::Register {
                subscribed_peers: vec!["bbbbbbbbbbbbbbbb".to_string()],
                candidates: vec![CandidateEndpoint::lan("192.168.10.1:47890".parse().unwrap())],
                pairing_mode: false,
                    display_name: None,
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert_eq!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::RegisterAck {
                active_subscriptions: 1,
                matched_peers: 0
            }
        );

        ws_b.send(TMsg::Text(
            ClientMessage::Register {
                subscribed_peers: vec!["aaaaaaaaaaaaaaaa".to_string()],
                candidates: vec![CandidateEndpoint::lan("192.168.20.2:47890".parse().unwrap())],
                pairing_mode: false,
                    display_name: None,
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

        // B 收到 RegisterAck 和 PeerCandidates(A)（顺序可能为 Push 先或 Ack 先，二者都会收到）
        let mut b_msgs = vec![
            read_server_msg(&mut ws_b).await,
            read_server_msg(&mut ws_b).await,
        ];
        assert!(b_msgs.contains(&ServerMessage::RegisterAck {
            active_subscriptions: 1,
            matched_peers: 1
        }));
        assert!(b_msgs.contains(&ServerMessage::PeerCandidates {
            did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
            candidates: vec![CandidateEndpoint::lan("192.168.10.1:47890".parse().unwrap())],
            observed_ip: None,
        }));
        b_msgs.clear();

        // A 收到 PeerCandidates(B)
        assert_eq!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::PeerCandidates {
                did_prefix: "bbbbbbbbbbbbbbbb".to_string(),
                candidates: vec![CandidateEndpoint::lan("192.168.20.2:47890".parse().unwrap())],
                observed_ip: None,
            }
        );

        // A 发送心跳 Ping -> 收到 Pong
        ws_a.send(TMsg::Text(
            ClientMessage::Ping { ts_ms: 4242 }
                .encode_json()
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::Pong { ts_ms: 4242, .. }
        ));

        // B 主动关闭 -> A 收到 PeerOffline(B)
        ws_b.close(None).await.unwrap();
        assert_eq!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::PeerOffline {
                did_prefix: "bbbbbbbbbbbbbbbb".to_string()
            }
        );

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn v1_clients_never_receive_pairing_peers_or_open_pairing_sessions() {
        let cfg = RelayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            heartbeat_interval_secs: 5,
            ttl_secs: 15,
            ..RelayConfig::default()
        };
        let (addr, shutdown) = spawn_test_server(cfg).await;
        let url = format!("ws://{addr}/ws");

        // v1 客户端握手收到 version = 1（而非当前协议版本 2）。
        let (mut ws_v1, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_v1
            .send(TMsg::Text(
                ClientMessage::Hello {
                    version: 1,
                    did_prefix: "1111111111111111".to_string(),
                }
                .encode_json()
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_server_msg(&mut ws_v1).await,
            ServerMessage::HelloAck {
                version: 1,
                heartbeat_interval_secs: 5,
                ttl_secs: 15,
                daily_budget_bytes: RelayConfig::default().daily_budget_bytes_per_device,
                used_bytes_today: 0,
            }
        );

        let (mut ws_a, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_a.send(TMsg::Text(
            ClientMessage::Hello {
                version: RELAY_PROTOCOL_VERSION,
                did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::HelloAck { version: 2, .. }
        ));

        let (mut ws_b, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_b.send(TMsg::Text(
            ClientMessage::Hello {
                version: RELAY_PROTOCOL_VERSION,
                did_prefix: "bbbbbbbbbbbbbbbb".to_string(),
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_b).await,
            ServerMessage::HelloAck { version: 2, .. }
        ));

        // v1 显式声明配对模式也不生效；不应收到 PairingPeers。
        ws_v1
            .send(TMsg::Text(
                ClientMessage::Register {
                    subscribed_peers: vec![],
                    candidates: vec![],
                    pairing_mode: true,
                    display_name: None,
                }
                .encode_json()
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_v1).await,
            ServerMessage::RegisterAck { .. }
        ));

        // A、B 进入配对模式后互相可见；v1 仍收不到 PairingPeers。
        ws_a.send(TMsg::Text(
            ClientMessage::Register {
                subscribed_peers: vec![],
                candidates: vec![],
                pairing_mode: true,
                    display_name: None,
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert!(matches!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::RegisterAck { .. }
        ));
        ws_b.send(TMsg::Text(
            ClientMessage::Register {
                subscribed_peers: vec![],
                candidates: vec![],
                pairing_mode: true,
                    display_name: None,
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        // B 收到 RegisterAck 与 PairingPeers(A)，顺序不固定。
        let mut b_msgs = vec![
            read_server_msg(&mut ws_b).await,
            read_server_msg(&mut ws_b).await,
        ];
        assert!(b_msgs.contains(&ServerMessage::PairingPeers {
            peers: vec!["aaaaaaaaaaaaaaaa".to_string()],
            names: vec![],
        }));
        b_msgs.clear();
        // A 收到 PairingPeers(B)。
        assert_eq!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::PairingPeers { peers: vec!["bbbbbbbbbbbbbbbb".to_string()], names: vec![] }
        );
        // v1 在 300ms 内没有任何新帧。
        assert!(
            tokio::time::timeout(Duration::from_millis(300), ws_v1.next())
                .await
                .is_err(),
            "v1 client must not receive pairing peer pushes"
        );

        // v1 向 A 发起配对会话 -> SessionClosed(PeerUnavailable)。
        let sid_v1 = dropcat_relay_proto::encode_session_id_hex(&[0x81; 16]);
        ws_v1
            .send(TMsg::Text(
                ClientMessage::SessionOffer {
                    session_id: sid_v1.clone(),
                    target_did_prefix: "aaaaaaaaaaaaaaaa".to_string(),
                    pairing: true,
                }
                .encode_json()
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_server_msg(&mut ws_v1).await,
            ServerMessage::SessionClosed {
                session_id: sid_v1,
                reason: RelayErrorCode::PeerUnavailable,
            }
        );

        // A 向 v1 发起配对会话 -> SessionClosed(PeerUnavailable)。
        let sid_a = dropcat_relay_proto::encode_session_id_hex(&[0x82; 16]);
        ws_a.send(TMsg::Text(
            ClientMessage::SessionOffer {
                session_id: sid_a.clone(),
                target_did_prefix: "1111111111111111".to_string(),
                pairing: true,
            }
            .encode_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        assert_eq!(
            read_server_msg(&mut ws_a).await,
            ServerMessage::SessionClosed {
                session_id: sid_a,
                reason: RelayErrorCode::PeerUnavailable,
            }
        );

        let _ = shutdown.send(());
    }
}
