//! Admission and byte forwarding for a single hop over two authenticated sessions.
use super::{
    generate_message_id_bytes, run_inbound_connection, run_outbound_paired_via,
    run_outbound_pairing_on, set_pairing_failed, supports_device_relay, ActivePairingSnapshot,
    DeviceRelayHandshake, LanRuntime, SessionSender, SwitchOutcome,
    ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION, ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN,
    ACTIVE_PAIRING_PHASE_HANDSHAKING,
};
use crate::diag_log::{log_info, log_warn};
use crate::transport::ConnectIntent;
use crate::wire::{
    DeviceRelayCloseReason as Reason, DeviceRelayControl as Control, DeviceRelayId,
    DeviceRelayPurpose, WireFrame, DEVICE_RELAY_FLOW_MINOR, DEVICE_RELAY_NAME_MINOR, DEVICE_RELAY_WINDOW,
    MAX_DISPLAY_NAME_BYTES,
};
use crate::DeviceId;
use dropcat_storage::PairingState;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const MAX_TUNNELS: usize = 8;
const MAX_PER_NEIGHBOR: usize = 2;
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const PAIRING_BYTES: usize = 128 * 1024;
const PAIRED_BYTES: usize = 256 * 1024 * 1024;
const BYTES_PER_SECOND: usize = 8 * 1024 * 1024;
const OPEN_REFILL: Duration = Duration::from_millis(500);
const OPEN_BURST: usize = 4;
const ENDPOINT_QUEUE_SIZE: usize = 32;
const MAX_PAIRING_WINDOWS: usize = 16;

#[derive(Clone, Copy)]
struct Window {
    token: u64,
    expires: Instant,
}

impl Window {
    fn remaining_ms(self, now: Instant) -> u32 {
        self.expires.saturating_duration_since(now).as_millis() as u32
    }
}

/// An untrusted discovery hint, scoped to a particular provider and window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceRelayPairingCandidate {
    pub via: DeviceId,
    pub peer: DeviceId,
    pub window: u64,
    pub display_name: Option<String>,
}

struct DiscoveredWindow {
    conn: u64,
    window: Window,
    display_name: Option<String>,
}

fn pairing_display_name(name: &str) -> Option<String> {
    let mut display_name = String::new();
    for ch in name.trim().chars().filter(|ch| !ch.is_control()) {
        if display_name.len() + ch.len_utf8() > MAX_DISPLAY_NAME_BYTES { break; }
        display_name.push(ch);
    }
    let display_name = display_name.trim();
    (!display_name.is_empty()).then(|| display_name.to_owned())
}

struct Endpoint {
    leg: Leg,
    target: DeviceId,
    purpose: DeviceRelayPurpose,
    outgoing: bool,
    window: u64,
    ready: bool,
    flow: bool,
    receive_window: u8,
    credit_to_return: Arc<AtomicU8>,
    deadline: Instant,
    live: Arc<AtomicBool>,
    commands: mpsc::SyncSender<BridgeCommand>,
    shutdown: TcpStream,
}

enum BridgeCommand {
    Ready { flow: bool },
    Bytes(Vec<u8>),
    Credit(u8),
}

impl Endpoint {
    fn close(self, reason: Reason, notify: bool) {
        log_info("device-relay", format!("端点隧道关闭：承载会话={}，原因={reason:?}", self.leg.conn));
        // An orderly close follows any bytes already queued on the same leg.
        // Dropping the command sender lets the bridge drain those bytes first.
        if reason != Reason::Closed || !self.ready {
            self.live.store(false, Ordering::Release);
            let _ = self.shutdown.shutdown(Shutdown::Both);
        }
        if notify {
            let _ = self.leg.send(
                Control::Close {
                    id: self.leg.id,
                    reason,
                },
                None,
            );
        }
    }
}

fn bridge_streams() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let bridge = TcpStream::connect(listener.local_addr()?)?;
    let (inner, addr) = listener.accept()?;
    if addr != bridge.local_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected loopback peer",
        ));
    }
    Ok((bridge, inner))
}

fn run_bridge(
    rt: Arc<LanRuntime>,
    leg: Leg,
    live: Arc<AtomicBool>,
    commands: mpsc::Receiver<BridgeCommand>,
    credit_to_return: Arc<AtomicU8>,
    mut stream: TcpStream,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(super::IO_POLL_SLICE));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut data = [0u8; crate::wire::MAX_DEVICE_RELAY_FRAGMENT];
    let mut ready = false;
    let mut flow = false;
    // One credit covers one fragment, including any partial read from loopback.
    // Stop reading at zero to push pressure back to the inner TLS writer.
    let mut credit = DEVICE_RELAY_WINDOW;
    let mut pending = Vec::new();
    let mut eof_deadline = None;
    let mut reason = Reason::Closed;
    'bridge: while live.load(Ordering::Acquire) && !rt.shutdown.load(Ordering::Acquire) {
        for step in 0..ENDPOINT_QUEUE_SIZE {
            let cmd = if step == 0 && (!ready || (flow && (credit == 0 || !pending.is_empty() || eof_deadline.is_some()))) {
                match commands.recv_timeout(super::IO_POLL_SLICE) {
                    Ok(cmd) => cmd,
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break 'bridge,
                }
            } else {
                match commands.try_recv() {
                    Ok(cmd) => cmd,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break 'bridge,
                }
            };
            match cmd {
                BridgeCommand::Ready { flow: enabled } if !ready => {
                    ready = true;
                    flow = enabled;
                }
                BridgeCommand::Bytes(bytes) if ready => {
                    if stream.write_all(&bytes).is_err() {
                        log_warn("device-relay", format!("回环写入失败：承载会话={}", leg.conn));
                        reason = Reason::Unavailable;
                        break 'bridge;
                    }
                    if flow {
                        credit_to_return.fetch_add(1, Ordering::AcqRel);
                    }
                }
                BridgeCommand::Credit(count) if flow && count <= DEVICE_RELAY_WINDOW - credit => {
                    credit += count;
                }
                _ => {
                    reason = Reason::Budget;
                    break 'bridge;
                }
            }
        }
        if !ready { continue; }
        if !pending.is_empty() {
            if leg.sender.send_relay_bytes(leg.id, &mut pending, &live) {
                if flow { credit -= 1; }
            } else if !flow {
                log_warn("device-relay", format!("旧协议端点转发队列已满：承载会话={}", leg.conn));
                reason = Reason::Budget;
                break;
            } else {
                continue;
            }
        }
        let credits_flushed = credit_to_return.load(Ordering::Acquire) == 0;
        if let Some(deadline) = eof_deadline {
            if credit == DEVICE_RELAY_WINDOW && credits_flushed { break; }
            if Instant::now() >= deadline {
                log_warn("device-relay", format!("等待尾部分片确认超时：承载会话={}", leg.conn));
                reason = Reason::Unavailable;
                break;
            }
            continue;
        }
        if flow && credit == 0 { continue; }
        match stream.read(&mut data) {
            Ok(0) if flow && (credit != DEVICE_RELAY_WINDOW || !credits_flushed) => {
                eof_deadline = Some(Instant::now() + OPEN_TIMEOUT);
            }
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&data[..n]);
                if leg.sender.send_relay_bytes(leg.id, &mut pending, &live) {
                    if flow { credit -= 1; }
                } else if !flow {
                    log_warn("device-relay", format!("旧协议端点转发队列已满：承载会话={}", leg.conn));
                    reason = Reason::Budget;
                    break;
                }
            }
            Err(err) if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(err) => {
                log_warn("device-relay", format!("回环读取失败：承载会话={}，错误类型={:?}", leg.conn, err.kind()));
                reason = Reason::Unavailable;
                break;
            }
        }
    }
    if let Ok(mut relay) = rt.device_relay.lock() {
        if let Some(idx) = relay
            .endpoints
            .iter()
            .position(|e| Arc::ptr_eq(&e.live, &live))
        {
            relay.endpoints.swap_remove(idx).close(reason, true);
        }
    }
}

#[derive(Clone)]
struct Leg {
    peer: DeviceId,
    conn: u64,
    id: DeviceRelayId,
    sender: SessionSender,
    flow_supported: bool,
    names_supported: bool,
}

impl Leg {
    fn send(&self, control: Control, live: Option<Arc<AtomicBool>>) -> bool {
        self.sender
            .send_relay(WireFrame::DeviceRelayControl(control), live)
    }
}

struct Tunnel {
    legs: [Leg; 2],
    purpose: DeviceRelayPurpose,
    ready: bool,
    deadline: Instant,
    bytes_left: usize,
    windows: Option<[u64; 2]>,
    flow: Option<[Direction; 2]>,
    live: Arc<AtomicBool>,
}

#[derive(Default)]
struct Direction {
    pending: VecDeque<Vec<u8>>,
    awaiting_credit: u8,
    credit_to_send: u8,
}

impl Direction {
    fn inflight(&self) -> usize {
        self.pending.len() + usize::from(self.awaiting_credit) + usize::from(self.credit_to_send)
    }

    fn flush_credit(&mut self, leg: &Leg, live: &Arc<AtomicBool>) {
        if self.credit_to_send != 0 && leg.send(Control::Credit {
            id: leg.id, fragments: self.credit_to_send,
        }, Some(live.clone())) {
            self.credit_to_send = 0;
        }
    }
}

impl Tunnel {
    fn side(&self, conn: u64, id: DeviceRelayId) -> Option<usize> {
        self.legs
            .iter()
            .position(|leg| leg.conn == conn && leg.id == id)
    }

    fn close(self, reason: Reason) {
        log_info("device-relay", format!("转发隧道关闭：承载会话={}/{}，原因={reason:?}", self.legs[0].conn, self.legs[1].conn));
        if reason != Reason::Closed || !self.ready {
            self.live.store(false, Ordering::Release);
        }
        for leg in self.legs {
            let _ = leg.send(Control::Close { id: leg.id, reason }, None);
        }
    }
}

struct Rate {
    available: usize,
    updated: Instant,
}

fn rate_available(rate: &mut Option<Rate>, now: Instant) -> &mut usize {
    let rate = rate.get_or_insert(Rate { available: BYTES_PER_SECOND, updated: now });
    let refill = now.saturating_duration_since(rate.updated).as_millis()
        .saturating_mul(BYTES_PER_SECOND as u128) / 1000;
    if refill != 0 {
        rate.available = rate.available.saturating_add(refill as usize).min(BYTES_PER_SECOND);
        rate.updated = now;
    }
    &mut rate.available
}

#[derive(Default)]
pub(super) struct Forwarder {
    tunnels: Vec<Tunnel>,
    rate: Option<Rate>,
    endpoints: Vec<Endpoint>,
    providers: HashMap<DeviceId, u64>,
    published: HashMap<u64, u64>,
    windows: HashMap<u64, (DeviceId, Window)>,
    candidates: HashMap<(DeviceId, DeviceId), DiscoveredWindow>,
    advertised: HashMap<(u64, DeviceId), u64>,
}

impl Forwarder {
    pub(super) fn providers_for(&self, rt: &LanRuntime, target: DeviceId) -> Vec<DeviceId> {
        let mut providers: Vec<_> = self
            .providers
            .iter()
            .filter_map(|(&via, &conn)| {
                (via != target && eligible_leg(rt, via, [0; 16], Some(conn)).is_some())
                    .then_some(via)
            })
            .collect();
        providers.sort_by_key(|via| *via.as_bytes());
        providers.truncate(MAX_TUNNELS);
        providers
    }

    pub(super) fn open_endpoint(
        &mut self,
        rt: &Arc<LanRuntime>,
        via: DeviceId,
        target: DeviceId,
        intent: ConnectIntent,
        outcome: mpsc::Sender<SwitchOutcome>,
    ) -> Result<(u64, DeviceRelayId), crate::CoreError> {
        use crate::CoreError;
        let id = generate_message_id_bytes()?;
        let leg = eligible_leg(rt, via, id, None).ok_or(CoreError::Unavailable)?;
        if self.providers.get(&via) != Some(&leg.conn) || target == via || target == rt.local_id {
            return Err(CoreError::Unavailable);
        }
        let device = rt
            .service
            .stored_device(&target.to_string())?
            .filter(|device| device.pairing_state == PairingState::Available)
            .ok_or(CoreError::Unavailable)?;
        let binding = DeviceRelayHandshake {
            peer: target,
            purpose: DeviceRelayPurpose::Paired,
            via,
        };
        let inner = self.prepare_endpoint(rt, leg.clone(), binding, true, 0)?;
        let rt_worker = Arc::clone(rt);
        let conn = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let addr = inner.peer_addr().map_err(|_| CoreError::Unavailable)?;
        if rt
            .spawn_worker("dropcat-device-relay-tls-out", move || {
                run_outbound_paired_via(
                    &rt_worker,
                    conn,
                    target,
                    device.public_key,
                    addr,
                    intent,
                    None,
                    None,
                    Some(outcome),
                    Some((inner, via)),
                );
            })
            .is_err()
            || !leg.send(
                Control::Open {
                    id,
                    purpose: binding.purpose,
                    target: *target.as_bytes(),
                    window: 0,
                },
                None,
            )
        {
            self.remove_endpoint(leg.conn, id, Reason::Unavailable, false);
            return Err(CoreError::Unavailable);
        }
        Ok((leg.conn, id))
    }

    pub(super) fn cancel_endpoint(&mut self, conn: u64, id: DeviceRelayId) {
        self.remove_endpoint(conn, id, Reason::Unavailable, true);
    }

    pub(super) fn open_pairing_endpoint(
        &mut self,
        rt: &Arc<LanRuntime>,
        selected: DeviceRelayPairingCandidate,
    ) -> Result<(), crate::CoreError> {
        use crate::CoreError;
        let (window, _) = rt
            .service
            .active_pairing_window()
            .ok_or(CoreError::Unavailable)?;
        if !self.pairing_candidates(rt).iter().any(|candidate| {
            (candidate.via, candidate.peer, candidate.window) == (selected.via, selected.peer, selected.window)
        }) {
            return Err(CoreError::Unavailable);
        }
        let id = generate_message_id_bytes()?;
        let leg = eligible_leg(rt, selected.via, id, None).ok_or(CoreError::Unavailable)?;
        let conn = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let binding = DeviceRelayHandshake {
            peer: selected.peer,
            purpose: DeviceRelayPurpose::Pairing,
            via: selected.via,
        };
        {
            let mut pairing = rt.pairing.lock().map_err(|_| CoreError::Unavailable)?;
            if pairing.control.is_some()
                || matches!(
                    pairing.snapshot.phase,
                    ACTIVE_PAIRING_PHASE_HANDSHAKING
                        | ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
                        | ACTIVE_PAIRING_PHASE_COMMIT_UNCERTAIN
                )
            {
                return Err(CoreError::Unavailable);
            }
            pairing.snapshot = ActivePairingSnapshot {
                phase: ACTIVE_PAIRING_PHASE_HANDSHAKING,
                peer_id: selected.peer.to_string(),
                detail: "正在经设备中继建立配对通道…".into(),
                ..Default::default()
            };
        }
        let inner = match self.prepare_endpoint(rt, leg.clone(), binding, true, window) {
            Ok(inner) => inner,
            Err(err) => {
                set_pairing_failed(rt, conn, "无法建立设备中继配对通道");
                return Err(err);
            }
        };
        let addr = inner.peer_addr().map_err(|_| CoreError::Unavailable)?;
        let rt_worker = Arc::clone(rt);
        if rt
            .spawn_worker("dropcat-device-relay-pairing-out", move || {
                run_outbound_pairing_on(&rt_worker, conn, addr, inner, Some(binding));
            })
            .is_err()
            || !leg.send(
                Control::Open {
                    id,
                    purpose: binding.purpose,
                    target: *selected.peer.as_bytes(),
                    window: selected.window,
                },
                None,
            )
        {
            self.remove_endpoint(leg.conn, id, Reason::Unavailable, false);
            set_pairing_failed(rt, conn, "无法建立设备中继配对通道");
            return Err(CoreError::Unavailable);
        }
        let _ = rt.service.notify_change();
        Ok(())
    }

    fn prepare_endpoint(
        &mut self,
        rt: &Arc<LanRuntime>,
        leg: Leg,
        binding: DeviceRelayHandshake,
        outgoing: bool,
        window: u64,
    ) -> Result<TcpStream, crate::CoreError> {
        use crate::CoreError;
        if self.endpoints.len() >= MAX_TUNNELS
            || self.endpoints.iter().any(|end| {
                (end.leg.conn == leg.conn && end.leg.id == leg.id)
                    || (end.outgoing == outgoing
                        && end.target == binding.peer
                        && end.purpose == binding.purpose)
            })
        {
            return Err(CoreError::Unavailable);
        }
        let (bridge, inner) = bridge_streams().map_err(|_| CoreError::Unavailable)?;
        let shutdown = bridge.try_clone().map_err(|_| CoreError::Unavailable)?;
        let (tx, rx) = mpsc::sync_channel(ENDPOINT_QUEUE_SIZE);
        let live = Arc::new(AtomicBool::new(true));
        let bridge_rt = Arc::clone(rt);
        let bridge_leg = leg.clone();
        let bridge_live = live.clone();
        let credit_to_return = Arc::new(AtomicU8::new(0));
        let bridge_credit = credit_to_return.clone();
        rt.spawn_worker("dropcat-device-relay-bridge", move || {
            run_bridge(bridge_rt, bridge_leg, bridge_live, rx, bridge_credit, bridge);
        })?;
        self.endpoints.push(Endpoint {
            leg,
            target: binding.peer,
            purpose: binding.purpose,
            outgoing,
            window,
            ready: false,
            flow: false,
            receive_window: DEVICE_RELAY_WINDOW,
            credit_to_return,
            deadline: Instant::now() + OPEN_TIMEOUT,
            live,
            commands: tx,
            shutdown,
        });
        Ok(inner)
    }

    fn remove_endpoint(
        &mut self,
        conn: u64,
        id: DeviceRelayId,
        reason: Reason,
        notify: bool,
    ) -> bool {
        if let Some(idx) = self
            .endpoints
            .iter()
            .position(|end| end.leg.conn == conn && end.leg.id == id)
        {
            self.endpoints.swap_remove(idx).close(reason, notify);
            true
        } else {
            false
        }
    }

    fn accept_offer(
        &mut self,
        rt: &Arc<LanRuntime>,
        peer: DeviceId,
        conn: u64,
        id: DeviceRelayId,
        purpose: DeviceRelayPurpose,
        source: DeviceId,
        window: u64,
    ) {
        let Some(leg) = eligible_leg(rt, peer, id, Some(conn)) else {
            return;
        };
        // Repeated offers cannot replace an active endpoint or be mistaken for a
        // response to a tunnel where we are the provider.
        if self.endpoints.iter().any(|end| end.leg.conn == conn && end.leg.id == id)
            || self.tunnels.iter().any(|tunnel| tunnel.side(conn, id).is_some())
        {
            return;
        }
        let eligible = source != peer
            && source != rt.local_id
            && self.providers.get(&peer) == Some(&conn)
            && match purpose {
                DeviceRelayPurpose::Pairing => {
                    rt.service
                        .active_pairing_window()
                        .is_some_and(|(token, _)| token == window)
                        && self.candidates.get(&(peer, source)).is_some_and(
                            |candidate| candidate.conn == conn && candidate.window.expires > Instant::now(),
                        )
                }
                DeviceRelayPurpose::Paired => rt
                    .service
                    .stored_device(&source.to_string())
                    .is_ok_and(|stored| {
                        stored.is_some_and(|device| device.pairing_state == PairingState::Available)
                    }),
            };
        let binding = DeviceRelayHandshake {
            peer: source,
            purpose,
            via: peer,
        };
        let accepted = eligible
            && self
                .prepare_endpoint(rt, leg.clone(), binding, false, window)
                .is_ok_and(|inner| {
                    let Ok(addr) = inner.peer_addr() else {
                        return false;
                    };
                    let rt_worker = Arc::clone(rt);
                    let inner_conn = rt.next_conn_id.fetch_add(1, Ordering::Relaxed);
                    rt.spawn_worker("dropcat-device-relay-tls-in", move || {
                        run_inbound_connection(&rt_worker, inner_conn, inner, addr, Some(binding));
                    })
                    .is_ok()
                        && leg.send(Control::Ready { id }, None)
                });
        if !accepted {
            self.remove_endpoint(conn, id, Reason::Unavailable, false);
            let _ = leg.send(
                Control::Close {
                    id,
                    reason: Reason::Unavailable,
                },
                None,
            );
        }
    }
    fn spend(&mut self, now: Instant, bytes: usize) -> bool {
        let available = rate_available(&mut self.rate, now);
        if bytes > *available { return false; }
        *available -= bytes;
        true
    }

    // Called from direct session ticks as well as from incoming frames. Never wait
    // for a queue, a socket or rate tokens while holding the relay mutex.
    pub(super) fn flush_flow(&mut self, rt: &LanRuntime, conn: u64, now: Instant) {
        if rt.shutdown.load(Ordering::Acquire) { return; }
        for end in &mut self.endpoints {
            if end.leg.conn != conn || !end.flow || end.credit_to_return.load(Ordering::Acquire) == 0
                || !leg_current(rt, &end.leg)
            {
                continue;
            }
            let count = end.credit_to_return.swap(0, Ordering::AcqRel);
            if count == 0 { continue; }
            if end.leg.send(Control::Credit { id: end.leg.id, fragments: count }, Some(end.live.clone())) {
                end.receive_window += count;
            } else {
                end.credit_to_return.fetch_add(count, Ordering::AcqRel);
            }
        }
        if !rt.service.can_forward_device_relay() { return; }
        for tunnel in &mut self.tunnels {
            let Some(flow) = &mut tunnel.flow else { continue };
            if !tunnel.legs.iter().any(|leg| leg.conn == conn)
                || !flow.iter().any(|d| !d.pending.is_empty() || d.credit_to_send != 0)
                || !tunnel.legs.iter().all(|leg| leg_current(rt, leg))
            {
                continue;
            }
            for side in 0..2 {
                let source = &tunnel.legs[side];
                let target = &tunnel.legs[1 - side];
                let direction = &mut flow[side];
                if source.conn == conn {
                    direction.flush_credit(source, &tunnel.live);
                }
                if target.conn != conn { continue; }
                while let Some(bytes) = direction.pending.front_mut() {
                    let len = bytes.len();
                    let available = rate_available(&mut self.rate, now);
                    if *available < len || !target.sender.send_relay_bytes(target.id, bytes, &tunnel.live) {
                        break;
                    }
                    *available -= len;
                    direction.pending.pop_front();
                    direction.awaiting_credit += 1;
                }
            }
        }
    }

    pub(super) fn revoke_provider(&mut self) {
        for tunnel in self.tunnels.drain(..) {
            tunnel.close(Reason::Revoked);
        }
    }

    pub(super) fn close_leg(&mut self, conn: u64) {
        self.providers.retain(|_, active| *active != conn);
        self.published.remove(&conn);
        self.windows.remove(&conn);
        self.candidates.retain(|_, candidate| candidate.conn != conn);
        self.advertised.retain(|(target, _), _| *target != conn);
        self.close_matching(
            |end| end.leg.conn == conn,
            |tunnel| tunnel.legs.iter().any(|leg| leg.conn == conn),
        );
    }

    pub(super) fn revoke_peer(&mut self, peer: DeviceId) {
        self.providers.remove(&peer);
        self.close_matching(
            |end| end.leg.peer == peer || end.target == peer,
            |tunnel| tunnel.legs.iter().any(|leg| leg.peer == peer),
        );
    }

    pub(super) fn shutdown(&mut self) {
        self.providers.clear();
        self.published.clear();
        self.windows.clear();
        self.candidates.clear();
        self.advertised.clear();
        self.close_matching(|_| true, |_| true);
    }

    fn close_matching(
        &mut self,
        endpoint: impl Fn(&Endpoint) -> bool,
        tunnel: impl Fn(&Tunnel) -> bool,
    ) {
        let mut index = 0;
        while index < self.endpoints.len() {
            if endpoint(&self.endpoints[index]) {
                self.endpoints
                    .swap_remove(index)
                    .close(Reason::Revoked, true);
            } else {
                index += 1;
            }
        }
        let mut index = 0;
        while index < self.tunnels.len() {
            if tunnel(&self.tunnels[index]) {
                self.tunnels.swap_remove(index).close(Reason::Revoked);
            } else {
                index += 1;
            }
        }
    }

    fn sync_pairing_windows(&mut self, rt: &LanRuntime, now: Instant) {
        let local = rt.service.active_pairing_window();
        let candidate_count = self.candidates.len();
        self.candidates.retain(|(via, _), candidate| {
            local.is_some_and(|(token, _)| self.published.get(&candidate.conn) == Some(&token))
                && candidate.window.expires > now
                && self.providers.get(via) == Some(&candidate.conn)
        });
        if self.candidates.len() != candidate_count {
            let _ = rt.service.notify_change();
        }
        self.windows.retain(|conn, (peer, window)| {
            window.expires > now && eligible_leg(rt, *peer, [0; 16], Some(*conn)).is_some()
        });
        let withdrawals: Vec<_> = self
            .published
            .iter()
            .filter(|(conn, token)| {
                !self.providers.values().any(|active| active == *conn)
                    || local.is_none_or(|(current, _)| current != **token)
            })
            .map(|(&conn, &token)| (conn, token))
            .collect();
        for (conn, token) in withdrawals {
            if let Some((peer, _)) = self.providers.iter().find(|(_, active)| **active == conn) {
                if let Some(leg) = eligible_leg(rt, *peer, [0; 16], Some(conn)) {
                    if !leg.send(
                        Control::PairingWindow {
                            window: token,
                            remaining_ms: 0,
                        },
                        None,
                    ) {
                        continue;
                    }
                }
            }
            self.published.remove(&conn);
        }
        if let Some((token, remaining)) = local {
            for (&peer, &conn) in &self.providers {
                if self.published.contains_key(&conn) {
                    continue;
                }
                if let Some(leg) = eligible_leg(rt, peer, [0; 16], Some(conn)) {
                    if leg.send(
                        Control::PairingWindow {
                            window: token,
                            remaining_ms: remaining.as_millis().max(1) as u32,
                        },
                        None,
                    ) {
                        self.published.insert(conn, token);
                    }
                }
            }
        }
        let mut desired = HashMap::new();
        if rt.service.can_forward_device_relay() && !rt.shutdown.load(Ordering::Acquire) {
            for (&conn, (own, local)) in &self.windows {
                for (peer, remote) in self.windows.values() {
                    if own != peer {
                        desired.insert(
                            (conn, *peer),
                            Window {
                                token: remote.token,
                                expires: local.expires.min(remote.expires),
                            },
                        );
                    }
                }
            }
        }
        let mut changed = Vec::new();
        for (&(conn, peer), &token) in &self.advertised {
            if desired
                .get(&(conn, peer))
                .is_none_or(|current| current.token != token)
            {
                changed.push(((conn, peer), token, 0));
            }
        }
        for (&(conn, peer), &window) in &desired {
            if !self.advertised.contains_key(&(conn, peer)) {
                changed.push(((conn, peer), window.token, window.remaining_ms(now).max(1)));
            }
        }
        for ((conn, peer), token, remaining_ms) in changed {
            let recipient = self.windows.get(&conn).map(|(id, _)| *id);
            let Some(leg) = recipient.and_then(|id| eligible_leg(rt, id, [0; 16], Some(conn)))
            else {
                self.advertised.remove(&(conn, peer));
                continue;
            };
            // Use the target's current SessionHello name, not B's saved note.
            // Never attach a name to a withdrawal or an old client's frame.
            let display_name = if remaining_ms != 0 && leg.names_supported {
                rt.online_peers.lock().ok().and_then(|peers| {
                    let entry = peers.get(&peer.to_string())?;
                    self.windows.get(&entry.conn_id).filter(|(id, window)| *id == peer && window.token == token)?;
                    pairing_display_name(&entry.display_name)
                })
            } else {
                None
            };
            let control = if let Some(display_name) = display_name {
                Control::NamedPairingCandidate { peer: *peer.as_bytes(), window: token, remaining_ms, display_name }
            } else {
                Control::PairingCandidate { peer: *peer.as_bytes(), window: token, remaining_ms }
            };
            if leg.send(control, None) {
                if remaining_ms == 0 {
                    self.advertised.remove(&(conn, peer));
                } else {
                    self.advertised.insert((conn, peer), token);
                }
            }
        }
    }

    pub(super) fn pairing_candidates(&self, rt: &LanRuntime) -> Vec<DeviceRelayPairingCandidate> {
        let Some((local, _)) = rt.service.active_pairing_window() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut candidates: Vec<_> = self
            .candidates
            .iter()
            .filter_map(|(&(via, peer), candidate)| {
                let conn = candidate.conn;
                let window = candidate.window;
                (self.published.get(&conn) == Some(&local)
                    && window.expires > now
                    && self.providers.get(&via) == Some(&conn)
                    && eligible_leg(rt, via, [0; 16], Some(conn)).is_some()
                    && !rt
                        .service
                        .stored_device(&peer.to_string())
                        .ok()
                        .flatten()
                        .is_some_and(|entry| entry.pairing_state == PairingState::Available))
                .then(|| DeviceRelayPairingCandidate {
                    via,
                    peer,
                    window: window.token,
                    display_name: candidate.display_name.clone(),
                })
            })
            .collect();
        candidates.sort_by_key(|candidate| (*candidate.peer.as_bytes(), *candidate.via.as_bytes()));
        candidates
    }

    pub(super) fn maintain(&mut self, rt: &LanRuntime, now: Instant) {
        self.sync_pairing_windows(rt, now);
        let local_window = rt.service.active_pairing_window().map(|(window, _)| window);
        let allowed = rt.service.can_forward_device_relay() && !rt.shutdown.load(Ordering::Acquire);
        let mut idx = 0;
        while idx < self.endpoints.len() {
            let end = &self.endpoints[idx];
            let revoked = rt.shutdown.load(Ordering::Acquire)
                || !leg_current(rt, &end.leg)
                || self.providers.get(&end.leg.peer) != Some(&end.leg.conn)
                || (end.purpose == DeviceRelayPurpose::Pairing && local_window != Some(end.window));
            if revoked || (!end.ready && now >= end.deadline) {
                self.endpoints
                    .swap_remove(idx)
                    .close(Reason::Unavailable, true);
            } else {
                idx += 1;
            }
        }
        let mut idx = 0;
        while idx < self.tunnels.len() {
            let tunnel = &self.tunnels[idx];
            let reason = if !allowed || tunnel.legs.iter().any(|leg| !leg_current(rt, leg)) {
                Some(Reason::Revoked)
            } else if now >= tunnel.deadline
                || tunnel.windows.is_some_and(|windows| {
                    tunnel.legs.iter().zip(windows).any(|(leg, token)| {
                        self.windows.get(&leg.conn).is_none_or(|(_, window)| {
                            window.token != token || window.expires <= now
                        })
                    })
                })
            {
                Some(Reason::Unavailable)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.tunnels.swap_remove(idx).close(reason);
            } else {
                idx += 1;
            }
        }
    }

    pub(super) fn handle(
        &mut self,
        rt: &Arc<LanRuntime>,
        peer: DeviceId,
        conn: u64,
        frame: WireFrame,
    ) {
        let now = Instant::now();
        self.maintain(rt, now);
        if let Some(id) = match &frame {
            WireFrame::DeviceRelayControl(Control::Ready { id } | Control::ReadyFlow { id }
                | Control::Credit { id, .. } | Control::Close { id, .. })
            | WireFrame::DeviceRelayData { id, .. } => Some(*id),
            _ => None,
        } {
            if !self
                .endpoints
                .iter()
                .any(|e| e.leg.conn == conn && e.leg.id == id)
                && self.tunnels.iter().any(|t| t.side(conn, id).is_some())
                && eligible_leg(rt, peer, id, Some(conn)).is_none()
            {
                return;
            }
        }
        match frame {
            WireFrame::DeviceRelayControl(Control::Capability { can_forward }) => {
                if eligible_leg(rt, peer, [0; 16], Some(conn)).is_none() {
                    return;
                }
                if can_forward {
                    self.providers.insert(peer, conn);
                } else if self.providers.get(&peer) == Some(&conn) {
                    self.providers.remove(&peer);
                    self.published.remove(&conn);
                    self.maintain(rt, now);
                }
            }
            WireFrame::DeviceRelayControl(Control::PairingWindow {
                window,
                remaining_ms,
            }) => {
                let Some(leg) = eligible_leg(rt, peer, [0; 16], Some(conn)) else {
                    return;
                };
                if !rt.service.can_forward_device_relay() {
                    return;
                }
                if remaining_ms != 0 && !leg.sender.allow_relay_open(now) {
                    return;
                }
                if remaining_ms == 0 {
                    if self
                        .windows
                        .get(&conn)
                        .is_some_and(|(_, active)| active.token == window)
                    {
                        self.windows.remove(&conn);
                    }
                } else if self.windows.contains_key(&conn)
                    || self.windows.len() < MAX_PAIRING_WINDOWS
                {
                    let expires = now + Duration::from_millis(u64::from(remaining_ms));
                    match self.windows.entry(conn) {
                        std::collections::hash_map::Entry::Occupied(mut slot)
                            if slot.get().1.token != window =>
                        {
                            slot.insert((
                                peer,
                                Window {
                                    token: window,
                                    expires,
                                },
                            ));
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert((
                                peer,
                                Window {
                                    token: window,
                                    expires,
                                },
                            ));
                        }
                        _ => {}
                    }
                }
                self.maintain(rt, now);
            }
            WireFrame::DeviceRelayControl(control @ (Control::PairingCandidate {
                peer: target, window, remaining_ms,
            } | Control::NamedPairingCandidate {
                peer: target, window, remaining_ms, ..
            })) => {
                let display_name = match control {
                    Control::NamedPairingCandidate { display_name, .. } => {
                        if !eligible_leg(rt, peer, [0; 16], Some(conn)).is_some_and(|leg| leg.names_supported) {
                            return;
                        }
                        Some(display_name)
                    }
                    _ => None,
                };
                if !self.published.contains_key(&conn) || self.providers.get(&peer) != Some(&conn) {
                    return;
                }
                let target = DeviceId::from_fingerprint(target);
                if target == rt.local_id || target == peer {
                    return;
                }
                let key = (peer, target);
                let changed = if remaining_ms == 0 {
                    self.candidates
                        .get(&key)
                        .is_some_and(|old| old.conn == conn && old.window.token == window)
                        && self.candidates.remove(&key).is_some()
                } else if self.candidates.contains_key(&key)
                    || self.candidates.len() < MAX_PAIRING_WINDOWS * MAX_TUNNELS
                {
                    self.candidates.insert(
                        key,
                        DiscoveredWindow {
                            conn,
                            window: Window {
                                token: window,
                                expires: now + Duration::from_millis(u64::from(remaining_ms)),
                            },
                            display_name,
                        },
                    );
                    true
                } else {
                    false
                };
                if changed {
                    let _ = rt.service.notify_change();
                }
            }
            WireFrame::DeviceRelayControl(Control::Offer {
                id,
                purpose,
                source,
                window,
            }) => {
                self.accept_offer(
                    rt,
                    peer,
                    conn,
                    id,
                    purpose,
                    DeviceId::from_fingerprint(source),
                    window,
                );
            }
            WireFrame::DeviceRelayControl(Control::Open {
                id,
                purpose,
                target,
                window,
            }) => {
                if let Some(source) = eligible_leg(rt, peer, id, Some(conn)) {
                    if !source.sender.allow_relay_open(now) {
                        return;
                    }
                    let target = DeviceId::from_fingerprint(target);
                    let reason = self.open(rt, now, source.clone(), purpose, target, window);
                    if let Err(reason) = reason {
                        let _ = source.send(Control::Close { id, reason }, None);
                    }
                }
            }
            WireFrame::DeviceRelayControl(control @ (Control::Ready { id } | Control::ReadyFlow { id })) => {
                let negotiated = matches!(control, Control::ReadyFlow { .. });
                if let Some(end) = self
                    .endpoints
                    .iter_mut()
                    .find(|e| e.leg.conn == conn && e.leg.id == id)
                {
                    if !end.ready && (!negotiated || end.leg.flow_supported)
                        && end.commands.try_send(BridgeCommand::Ready { flow: negotiated }).is_ok()
                    {
                        end.ready = true;
                        end.flow = negotiated;
                    }
                    return;
                }
                if negotiated { return; }
                if let Some(idx) = self
                    .tunnels
                    .iter()
                    .position(|t| t.side(conn, id) == Some(1) && !t.ready)
                {
                    let tunnel = &mut self.tunnels[idx];
                    let first = &tunnel.legs[0];
                    let second = &tunnel.legs[1];
                    let flow = tunnel.flow.is_some();
                    let ready = |id| if flow { Control::ReadyFlow { id } } else { Control::Ready { id } };
                    let live = Some(tunnel.live.clone());
                    if first.send(ready(first.id), live.clone())
                        && second.send(ready(second.id), live)
                    {
                        tunnel.ready = true;
                        tunnel.deadline = now
                            + if tunnel.purpose == DeviceRelayPurpose::Pairing {
                                crate::pairing_mode::MAX_PAIRING_DURATION
                            } else {
                                IDLE_TIMEOUT
                            };
                    } else {
                        self.tunnels.swap_remove(idx).close(Reason::Budget);
                    }
                }
            }
            WireFrame::DeviceRelayControl(Control::Credit { id, fragments }) => {
                if let Some(end) = self.endpoints.iter().find(|e| e.leg.conn == conn && e.leg.id == id) {
                    if end.flow && end.commands.try_send(BridgeCommand::Credit(fragments)).is_err() {
                        log_warn("device-relay", format!("端点信用队列异常：承载会话={conn}"));
                        self.remove_endpoint(conn, id, Reason::Budget, true);
                    }
                } else if let Some((idx, side)) = self.tunnels.iter().enumerate()
                    .find_map(|(idx, t)| t.side(conn, id).map(|side| (idx, side)))
                {
                    let tunnel = &mut self.tunnels[idx];
                    if let Some(flow) = &mut tunnel.flow {
                        let direction = &mut flow[1 - side];
                        if !tunnel.ready || fragments == 0 || fragments > direction.awaiting_credit {
                            log_warn("device-relay", format!("中继信用额度无效：承载会话={conn}"));
                            self.tunnels.swap_remove(idx).close(Reason::Budget);
                        } else {
                            direction.awaiting_credit -= fragments;
                            direction.credit_to_send += fragments;
                            direction.flush_credit(&tunnel.legs[1 - side], &tunnel.live);
                        }
                    }
                }
            }
            WireFrame::DeviceRelayControl(Control::Close { id, reason }) => {
                if self.remove_endpoint(conn, id, reason, false) {
                    return;
                }
                if let Some(idx) = self.tunnels.iter().position(|t| t.side(conn, id).is_some()) {
                    self.tunnels.swap_remove(idx).close(reason);
                }
            }
            WireFrame::DeviceRelayData { id, bytes } => {
                if let Some(end) = self
                    .endpoints
                    .iter_mut()
                    .find(|e| e.leg.conn == conn && e.leg.id == id)
                {
                    if !end.ready || (end.flow && end.receive_window == 0)
                        || end.commands.try_send(BridgeCommand::Bytes(bytes)).is_err()
                    {
                        log_warn("device-relay", format!("端点接收队列或额度无效：承载会话={conn}"));
                        self.remove_endpoint(conn, id, Reason::Budget, true);
                    } else if end.flow {
                        end.receive_window -= 1;
                    }
                    return;
                }
                let Some((idx, side)) = self
                    .tunnels
                    .iter()
                    .enumerate()
                    .find_map(|(idx, t)| t.side(conn, id).map(|side| (idx, side)))
                else {
                    return;
                };
                let len = bytes.len();
                if !self.tunnels[idx].ready {
                    self.tunnels.swap_remove(idx).close(Reason::Unavailable);
                    return;
                }
                if len > self.tunnels[idx].bytes_left {
                    log_warn("device-relay", format!("隧道字节额度耗尽：承载会话={conn}"));
                    self.tunnels.swap_remove(idx).close(Reason::Budget);
                    return;
                }
                let tunnel = &mut self.tunnels[idx];
                if let Some(flow) = &mut tunnel.flow {
                    let direction = &mut flow[side];
                    if direction.inflight() >= usize::from(DEVICE_RELAY_WINDOW) {
                        log_warn("device-relay", format!("对端超过发送窗口：承载会话={conn}"));
                        self.tunnels.swap_remove(idx).close(Reason::Budget);
                        return;
                    }
                    direction.pending.push_back(bytes);
                    tunnel.bytes_left -= len;
                    tunnel.deadline = now + IDLE_TIMEOUT;
                    let target_conn = tunnel.legs[1 - side].conn;
                    self.flush_flow(rt, target_conn, now);
                    return;
                }
                if !self.spend(now, len) {
                    log_warn("device-relay", format!("旧协议隧道超过速率额度：承载会话={conn}"));
                    self.tunnels.swap_remove(idx).close(Reason::Budget);
                    return;
                }
                let tunnel = &mut self.tunnels[idx];
                let other = &tunnel.legs[1 - side];
                if other.sender.send_relay(
                    WireFrame::DeviceRelayData {
                        id: other.id,
                        bytes,
                    },
                    Some(tunnel.live.clone()),
                ) {
                    tunnel.bytes_left -= len;
                    if tunnel.purpose == DeviceRelayPurpose::Paired {
                        tunnel.deadline = now + IDLE_TIMEOUT;
                    }
                } else {
                    log_warn("device-relay", format!("旧协议转发队列已满：承载会话={conn}"));
                    self.tunnels.swap_remove(idx).close(Reason::Budget);
                }
            }
            _ => {}
        }
    }

    fn open(
        &mut self,
        rt: &LanRuntime,
        now: Instant,
        source: Leg,
        purpose: DeviceRelayPurpose,
        target: DeviceId,
        window: u64,
    ) -> Result<(), Reason> {
        if !rt.service.can_forward_device_relay() || target == rt.local_id || target == source.peer
        {
            return Err(Reason::Unavailable);
        }
        if self
            .tunnels
            .iter()
            .any(|t| t.side(source.conn, source.id).is_some())
        {
            return Ok(());
        }
        if self.endpoints.iter().any(|end| end.leg.conn == source.conn && end.leg.id == source.id) {
            return Ok(());
        }
        let id = generate_message_id_bytes().map_err(|_| Reason::Unavailable)?;
        let target = eligible_leg(rt, target, id, None).ok_or(Reason::Unavailable)?;
        if self.tunnels.len() >= MAX_TUNNELS
            || [source.conn, target.conn].iter().any(|conn| {
                self.tunnels
                    .iter()
                    .filter(|t| t.legs.iter().any(|leg| leg.conn == *conn))
                    .count()
                    >= MAX_PER_NEIGHBOR
            })
        {
            return Err(Reason::Budget);
        }
        if self.tunnels.iter().any(|t| t.side(target.conn, target.id).is_some())
            || self.endpoints.iter().any(|end| end.leg.conn == target.conn && end.leg.id == target.id)
        {
            return Err(Reason::Unavailable);
        }
        let windows = if purpose == DeviceRelayPurpose::Pairing {
            let (_, first) = self.windows.get(&source.conn).ok_or(Reason::Unavailable)?;
            let (_, second) = self.windows.get(&target.conn).ok_or(Reason::Unavailable)?;
            if second.token != window || first.expires <= now || second.expires <= now {
                return Err(Reason::Unavailable);
            }
            Some([first.token, second.token])
        } else {
            None
        };
        let live = Arc::new(AtomicBool::new(true));
        if !target.send(
            Control::Offer {
                id,
                purpose,
                source: *source.peer.as_bytes(),
                window,
            },
            Some(live.clone()),
        ) {
            return Err(Reason::Budget);
        }
        let flow = (purpose == DeviceRelayPurpose::Paired && source.flow_supported && target.flow_supported)
            .then(|| [Direction::default(), Direction::default()]);
        self.tunnels.push(Tunnel {
            legs: [source, target],
            flow,
            purpose,
            ready: false,
            deadline: now + OPEN_TIMEOUT,
            live,
            windows,
            bytes_left: if purpose == DeviceRelayPurpose::Pairing {
                PAIRING_BYTES
            } else {
                PAIRED_BYTES
            },
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{OnlinePeerEntry, SessionReceiver, RELAY_SESSION_QUEUE_SIZE};
    use super::*;
    use crate::crypto_session::{MessageCryptoSession, SessionRole};
    use crate::service::CoreService;
    use crate::tls_identity::{tests::TestExternalP256Signer, ExternalP256Signer};
    use crate::transport::TransportKind;
    use crate::CRYPTO_PROTOCOL_VERSION;
    use std::sync::Mutex;

    fn runtime() -> Arc<LanRuntime> {
        let service = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        LanRuntime::start(service, TestExternalP256Signer::generate(), "B".into(), 0).unwrap()
    }

    fn neighbor(
        rt: &LanRuntime,
        conn: u64,
        kind: TransportKind,
        paired: bool,
    ) -> (DeviceId, SessionReceiver) {
        let peer = DeviceId::from_fingerprint([conn as u8; 32]);
        let key = peer.to_string();
        if paired {
            rt.service
                .with_storage(
                    |store| {
                        store.save_device(&dropcat_storage::Device {
                            id: key.clone(),
                            public_key: vec![conn as u8],
                            name: "peer".into(),
                            note: None,
                            last_known_address: None,
                            pairing_state: PairingState::PendingConfirmation,
                            pinned_at: None,
                        })?;
                        store.update_pairing_state(&key, PairingState::CommitUncertain)?;
                        store.update_pairing_state(&key, PairingState::Available)
                    },
                    true,
                )
                .unwrap();
        }
        let (outgoing, rx) = SessionSender::channel(None);
        rt.online_peers.lock().unwrap().insert(
            key,
            OnlinePeerEntry {
                wired: false,
                conn_id: conn,
                display_name: "peer".into(),
                remote_addr: String::new(),
                transport_kind: kind,
                manual_override: false,
                peer_minor: crate::wire::DEVICE_RELAY_MINOR,
                switch_binding: None,
                outgoing,
                liveness: Arc::new(crate::lan_runtime::SessionLiveness::new(Instant::now())),
                crypto: Arc::new(Mutex::new(
                    MessageCryptoSession::from_exporter_secret(
                        &[1; 32],
                        &[2; 16],
                        SessionRole::Server,
                        CRYPTO_PROTOCOL_VERSION,
                        &rt.local_id,
                        &peer,
                    )
                    .unwrap(),
                )),
                pending_acks: Arc::default(),
            },
        );
        (peer, rx)
    }

    fn ctl(
        relay: &mut Forwarder,
        rt: &Arc<LanRuntime>,
        peer: DeviceId,
        conn: u64,
        control: Control,
    ) {
        relay.handle(rt, peer, conn, WireFrame::DeviceRelayControl(control));
    }

    fn open(
        relay: &mut Forwarder,
        rt: &Arc<LanRuntime>,
        peer: DeviceId,
        conn: u64,
        target: DeviceId,
        id: DeviceRelayId,
    ) {
        ctl(
            relay,
            rt,
            peer,
            conn,
            Control::Open {
                id,
                purpose: DeviceRelayPurpose::Paired,
                target: *target.as_bytes(),
                window: 0,
            },
        );
    }

    fn offer(rx: &SessionReceiver, from: DeviceId) -> DeviceRelayId {
        match rx.try_recv().unwrap().frame {
            WireFrame::DeviceRelayControl(Control::Offer {
                id,
                purpose: DeviceRelayPurpose::Paired,
                source,
                window: 0,
            }) => {
                assert_eq!(&source, from.as_bytes());
                id
            }
            frame => panic!("expected offer, got {frame:?}"),
        }
    }

    fn trust(left: &LanRuntime, right: &LanRuntime) {
        let id = right.local_id.to_string();
        left.service
            .with_storage(
                |store| {
                    store.save_device(&dropcat_storage::Device {
                        id: id.clone(),
                        public_key: right.local_signer.spki_der().to_vec(),
                        name: "peer".into(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::PendingConfirmation,
                        pinned_at: None,
                    })?;
                    store.update_pairing_state(&id, PairingState::CommitUncertain)?;
                    store.update_pairing_state(&id, PairingState::Available)
                },
                true,
            )
            .unwrap();
    }

    fn wait(condition: &dyn Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(8);
        while !condition() {
            assert!(Instant::now() < end, "device relay timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn device_relay_first_pairing_requires_both_windows_and_confirmations() {
        use super::super::{ACTIVE_PAIRING_PHASE_COMPLETED, ACTIVE_PAIRING_PHASE_FAILED};
        let a = runtime();
        let b = runtime();
        let c = runtime();
        c.set_display_name("目标 Mac".into());
        for (left, right) in [(&a, &b), (&b, &a), (&b, &c), (&c, &b)] {
            trust(left, right);
        }
        // These instances share a host; don't advertise its real NICs as possible A–C paths.
        for edge in [&a, &c] {
            *edge.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        }
        b.service.update_device_relay_settings(None, true).unwrap();
        for edge in [&a, &c] {
            edge.connect_paired(b.local_id, ([127, 0, 0, 1], b.listen_port()).into())
                .unwrap();
        }
        a.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        a.refresh_device_relay_pairing();
        wait(&|| b.device_relay.lock().unwrap().windows.len() == 1);
        assert!(a.device_relay_pairing_candidates().is_empty());
        assert!(c.device_relay_pairing_candidates().is_empty());
        c.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        c.refresh_device_relay_pairing();
        wait(&|| {
            !a.device_relay_pairing_candidates().is_empty()
                && !c.device_relay_pairing_candidates().is_empty()
        });
        let stale = a.device_relay_pairing_candidates().remove(0);
        assert_eq!(stale.display_name.as_deref(), Some("目标 Mac"));
        let stale_window = stale.window;
        c.service.exit_pairing_mode().unwrap();
        c.refresh_device_relay_pairing();
        wait(&|| a.device_relay_pairing_candidates().is_empty());
        assert!(a.connect_pairing_via_device_relay(stale).is_err());
        c.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        c.refresh_device_relay_pairing();
        wait(&|| {
            !a.device_relay_pairing_candidates().is_empty()
                && !c.device_relay_pairing_candidates().is_empty()
        });
        let candidate = a.device_relay_pairing_candidates().remove(0);
        assert_ne!(stale_window, candidate.window);
        assert_eq!((candidate.via, candidate.peer), (b.local_id, c.local_id));
        {
            let mut relay = b.device_relay.lock().unwrap();
            let (_, window) = relay
                .windows
                .values_mut()
                .find(|(peer, _)| *peer == c.local_id)
                .unwrap();
            window.expires = Instant::now();
            relay.maintain(&b, Instant::now());
        }
        wait(&|| a.device_relay_pairing_candidates().is_empty());
        assert!(a.connect_pairing_via_device_relay(candidate).is_err());
        c.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        c.refresh_device_relay_pairing();
        wait(&|| {
            !a.device_relay_pairing_candidates().is_empty()
                && !c.device_relay_pairing_candidates().is_empty()
        });
        let candidate = a.device_relay_pairing_candidates().remove(0);
        a.connect_pairing_via_device_relay(candidate.clone()).unwrap();
        wait(&|| {
            [&a, &c].iter().all(|edge| {
                edge.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
            })
        });
        let a_state = a.active_pairing_snapshot();
        let c_state = c.active_pairing_snapshot();
        assert_eq!(a_state.sas_code, c_state.sas_code);
        c.reject_active_pairing(c_state.attempt_id).unwrap();
        wait(&|| {
            [&a, &c]
                .iter()
                .all(|edge| edge.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_FAILED)
        });
        wait(&|| b.device_relay.lock().unwrap().tunnels.is_empty());
        for (edge, peer) in [(&a, &c), (&c, &a)] {
            assert!(!edge
                .service
                .is_available_peer_spki(peer.local_signer.spki_der()));
            edge.clear_finished_pairing_snapshot();
        }
        a.connect_pairing_via_device_relay(candidate).unwrap();
        wait(&|| {
            [&a, &c].iter().all(|edge| {
                edge.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_AWAITING_CONFIRMATION
            })
        });
        a.confirm_active_pairing(a.active_pairing_snapshot().attempt_id)
            .unwrap();
        wait(&|| c.active_pairing_snapshot().peer_confirmed);
        assert!(!c.service.is_available_peer_spki(a.local_signer.spki_der()));
        c.confirm_active_pairing(c.active_pairing_snapshot().attempt_id)
            .unwrap();
        wait(&|| {
            [&a, &c]
                .iter()
                .all(|edge| edge.active_pairing_snapshot().phase == ACTIVE_PAIRING_PHASE_COMPLETED)
        });
        wait(&|| {
            b.device_relay
                .lock()
                .unwrap()
                .tunnels
                .iter()
                .all(|tunnel| tunnel.purpose != DeviceRelayPurpose::Pairing)
        });
        for (edge, peer) in [(&a, &c), (&c, &a)] {
            let stored = edge
                .service
                .stored_device(&peer.local_id.to_string())
                .unwrap()
                .unwrap();
            assert_eq!(stored.pairing_state, PairingState::Available);
            assert!(stored
                .last_known_address
                .as_deref()
                .is_none_or(str::is_empty));
        }
        let relayed = |edge: &LanRuntime, peer: DeviceId| {
            edge.online_peers().iter().any(|entry| {
                entry.device_id == peer.to_string()
                    && entry.transport_kind == TransportKind::DeviceRelay
            })
        };
        wait(&|| relayed(&a, c.local_id) && relayed(&c, a.local_id));
        let old_conn = a.online_peers.lock().unwrap()[&c.local_id.to_string()].conn_id;
        {
            let mut relay = a.device_relay.lock().unwrap();
            let end = relay
                .endpoints
                .iter()
                .find(|end| end.target == c.local_id)
                .unwrap();
            let ticket = (end.leg.conn, end.leg.id);
            relay.cancel_endpoint(ticket.0, ticket.1);
        }
        wait(&|| {
            relayed(&a, c.local_id)
                && relayed(&c, a.local_id)
                && a.online_peers
                    .lock()
                    .unwrap()
                    .get(&c.local_id.to_string())
                    .is_some_and(|entry| entry.conn_id != old_conn)
        });
        b.stop();
        a.stop();
        c.stop();
    }

    #[test]
    fn device_relay_bridges_preserve_tls_identity_and_do_not_cache_loopback() {
        let a = runtime();
        let b = runtime();
        let c = runtime();
        for (left, right) in [(&a, &b), (&b, &a), (&b, &c), (&c, &b), (&a, &c), (&c, &a)] {
            trust(left, right);
        }
        for edge in [&a, &c] {
            *edge.local_endpoints_override_for_test.lock().unwrap() = Some(Vec::new());
        }
        a.reconnect_inflight
            .lock()
            .unwrap()
            .insert(c.local_id.to_string());
        c.reconnect_inflight
            .lock()
            .unwrap()
            .insert(a.local_id.to_string());
        b.service.update_device_relay_settings(None, true).unwrap();
        for edge in [&a, &c] {
            edge.connect_paired(b.local_id, ([127, 0, 0, 1], b.listen_port()).into())
                .unwrap();
        }
        let wait = |condition: &dyn Fn() -> bool| {
            let end = Instant::now() + Duration::from_secs(5);
            while !condition() {
                assert!(Instant::now() < end, "device relay timed out");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        wait(&|| {
            [&a, &c].iter().all(|edge| {
                edge.device_relay
                    .lock()
                    .unwrap()
                    .providers
                    .contains_key(&b.local_id)
            })
        });
        assert_eq!(a.online_peers().len(), 1);
        assert_eq!(c.online_peers().len(), 1);
        let (tx, rx) = mpsc::channel();
        a.device_relay
            .lock()
            .unwrap()
            .open_endpoint(&a, b.local_id, c.local_id, ConnectIntent::Normal, tx)
            .unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            SwitchOutcome::Connected
        );
        for (left, target) in [(&a, &c), (&c, &a)] {
            let key = target.local_id.to_string();
            wait(&|| left
                .online_peers()
                .iter()
                .any(|peer| peer.device_id == key
                    && peer.transport_kind == TransportKind::DeviceRelay));
            assert!(left
                .service
                .stored_device(&key)
                .unwrap()
                .unwrap()
                .last_known_address
                .is_none());
            assert!(left
                .service
                .with_storage(|store| store.list_device_endpoints(&key), false)
                .unwrap()
                .0
                .is_empty());
        }
        let message = a
            .send_text_message(&c.local_id.to_string(), "relayed")
            .unwrap();
        wait(&|| {
            c.service
                .messages_for_peer(&a.local_id.to_string())
                .unwrap()
                .0
                .iter()
                .any(|item| item.id == message && item.text == "relayed")
        });
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("multi-fragment.bin");
        let payload = vec![0x5a; 4 * 1024 * 1024];
        std::fs::write(&small, &payload).unwrap();
        let large = dir.path().join("at-limit.bin");
        std::fs::File::create(&large).unwrap().set_len(super::super::MAX_RELAY_FILE_BYTES).unwrap();
        let c_key = c.local_id.to_string();
        let a_key = a.local_id.to_string();
        assert_eq!(a.send_files(&c_key, vec![small.clone(), large]).unwrap_err(), crate::CoreError::RelayFileTooLarge);
        assert!(a.service.files_for_peer(&c_key).unwrap().0.is_empty());
        let (reject_tx, reject_rx) = SessionSender::channel(None);
        let bad_id = [0xAB; 16];
        super::super::handle_incoming_file_offer(&c, &a_key, 999, "A", TransportKind::DeviceRelay,
            bad_id, vec![crate::wire::FileOfferEntry {
                file_id: [0xAC; 16], name: "too-large.bin".into(), size: super::super::MAX_RELAY_FILE_BYTES,
            }], &reject_tx);
        assert_eq!(reject_rx.try_recv().unwrap().frame, WireFrame::FileOfferResponse {
            request_id: bad_id, accepted: false, reason_code: 5,
        });
        assert!(c.service.files_for_peer(&a_key).unwrap().0.is_empty());
        let request = a.send_files(&c_key, vec![small]).unwrap();
        wait(&|| c.pending_file_offers().iter().any(|offer| offer.request_id == request));
        let reverse = dir.path().join("reverse.bin");
        std::fs::write(&reverse, &payload).unwrap();
        let reverse_request = c.send_files(&a_key, vec![reverse]).unwrap();
        wait(&|| a.pending_file_offers().iter().any(|offer| offer.request_id == reverse_request));
        let receive = dir.path().join("received");
        std::fs::create_dir(&receive).unwrap();
        let conn = a.online_peers.lock().unwrap()[&c_key].conn_id;
        c.accept_file_offer(&request, &receive).unwrap();
        a.accept_file_offer(&reverse_request, &receive).unwrap();
        let provider_chat = b.send_text_message(&a_key, "chat during relayed files").unwrap();
        wait(&|| a.service.messages_for_peer(&b.local_id.to_string()).unwrap().0.iter().any(|item| item.id == provider_chat));
        wait(&|| ["multi-fragment.bin", "reverse.bin"].iter().all(|name| {
            std::fs::read(receive.join(name)).is_ok_and(|bytes| bytes == payload)
        }));
        assert_eq!(a.online_peers.lock().unwrap()[&c_key].conn_id, conn);
        b.service
            .update_device_relay_settings(Some(false), false)
            .unwrap();
        b.refresh_device_relay_authorization();
        assert!(b.device_relay.lock().unwrap().tunnels.is_empty());
        wait(&|| {
            [&a, &c].iter().all(|edge| {
                let relay = edge.device_relay.lock().unwrap();
                relay.endpoints.is_empty() && !relay.providers.contains_key(&b.local_id)
            })
        });
        assert_eq!(b.online_peers().len(), 2);
        assert_eq!(b.device_relay.lock().unwrap().endpoints.len(), 0);
        b.service
            .update_device_relay_settings(Some(true), false)
            .unwrap();
        b.refresh_device_relay_authorization();
        wait(&|| {
            [&a, &c].iter().all(|edge| {
                edge.device_relay
                    .lock()
                    .unwrap()
                    .providers
                    .contains_key(&b.local_id)
            })
        });
        wait(&|| a.online_peers().len() == 1 && c.online_peers().len() == 1);
        let (tx, rx) = mpsc::channel();
        a.device_relay
            .lock()
            .unwrap()
            .open_endpoint(&a, b.local_id, c.local_id, ConnectIntent::Normal, tx)
            .unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            SwitchOutcome::Connected
        );
        let old_conn = b
            .online_peers
            .lock()
            .unwrap()
            .get(&c.local_id.to_string())
            .unwrap()
            .conn_id;
        c.connect_paired_with_intent(
            b.local_id,
            ([127, 0, 0, 1], b.listen_port()).into(),
            ConnectIntent::ManualSwitch,
        )
        .unwrap();
        wait(&|| {
            b.online_peers
                .lock()
                .unwrap()
                .get(&c.local_id.to_string())
                .is_some_and(|entry| entry.conn_id != old_conn)
        });
        wait(&|| {
            b.device_relay.lock().unwrap().tunnels.is_empty()
                && a.device_relay.lock().unwrap().endpoints.is_empty()
        });
        assert_eq!(b.online_peers().len(), 2);
        b.disconnect_and_unpair(&c.local_id.to_string()).unwrap();
        wait(&|| {
            !b.online_peers
                .lock()
                .unwrap()
                .contains_key(&c.local_id.to_string())
        });
        assert!(b
            .online_peers
            .lock()
            .unwrap()
            .contains_key(&a.local_id.to_string()));
        b.stop();
        assert!(b.device_relay.lock().unwrap().providers.is_empty());
        assert!(b.device_relay.lock().unwrap().tunnels.is_empty());
        wait(&|| {
            [&a, &c]
                .iter()
                .all(|edge| edge.device_relay.lock().unwrap().endpoints.is_empty())
        });
        a.stop();
        c.stop();
    }

    #[test]
    fn device_relay_inbound_handshake_rejects_wrong_identity_and_purpose() {
        use super::super::{complete_tls_handshake, configure_stream, FramedTlsTransport};
        use crate::tls_identity::{build_client_config, PeerCertPolicy};
        use rustls::{pki_types::ServerName, ClientConnection};

        let rt = runtime();
        rt.service
            .enter_pairing_mode(Duration::from_secs(60))
            .unwrap();
        let client = TestExternalP256Signer::generate();
        let client_id = crate::tls_identity::device_id_from_p256_spki(client.spki_der()).unwrap();
        for expected_id in [DeviceId::from_fingerprint([0xFF; 32]), client_id] {
            let (mut stream, inner) = bridge_streams().unwrap();
            configure_stream(&stream).unwrap();
            let addr = inner.peer_addr().unwrap();
            let worker = rt.clone();
            let inbound = std::thread::spawn(move || {
                run_inbound_connection(
                    &worker,
                    1,
                    inner,
                    addr,
                    Some(DeviceRelayHandshake {
                        peer: expected_id,
                        purpose: DeviceRelayPurpose::Pairing,
                        via: expected_id,
                    }),
                );
            });
            let config = build_client_config(
                client.clone(),
                PeerCertPolicy::ExactSpki(rt.local_signer.spki_der().to_vec()),
            )
            .unwrap();
            let mut conn =
                ClientConnection::new(config, ServerName::try_from("dropcat.local").unwrap())
                    .unwrap();
            let result = complete_tls_handshake(&mut stream, &mut conn, &rt.shutdown);
            if expected_id == client_id {
                result.unwrap();
                let mut tls = FramedTlsTransport::new(stream, conn.into());
                tls.send_now(&WireFrame::SessionHello {
                    display_name: "client".into(),
                    listen_port: 0,
                    connect_intent: ConnectIntent::Normal,
                })
                .unwrap();
                let err = tls
                    .recv_until(Duration::from_secs(2), &rt.shutdown)
                    .unwrap_err();
                assert_ne!(err.kind(), io::ErrorKind::TimedOut);
            } else if result.is_ok() {
                // The client can finish sending its certificate before it receives the server alert.
                let mut tls = FramedTlsTransport::new(stream, conn.into());
                let attempt = tls.send_now(&WireFrame::PairingHello {
                    display_name: "client".into(),
                    listen_port: 0,
                });
                if attempt.is_ok() {
                    let err = tls
                        .recv_until(Duration::from_secs(2), &rt.shutdown)
                        .unwrap_err();
                    assert_ne!(err.kind(), io::ErrorKind::TimedOut);
                }
            }
            inbound.join().unwrap();
            assert!(rt.online_peers().is_empty());
            assert!(rt.service.device_snapshot().unwrap().devices.is_empty());
        }
        rt.stop();
    }

    #[test]
    fn device_relay_admission_requires_eligible_distinct_neighbors_and_target_confirmation() {
        let rt = runtime();
        let (a, rx_a) = neighbor(&rt, 10, TransportKind::Lan, true);
        let (c, rx_c) = neighbor(&rt, 11, TransportKind::Awdl, true);
        let (non_direct, rx_non_direct) = neighbor(&rt, 12, TransportKind::Relay, true);
        let (unpaired, rx_unpaired) = neighbor(&rt, 13, TransportKind::Lan, false);
        let mut relay = Forwarder::default();
        let id = [3; 16];
        let denied = WireFrame::DeviceRelayControl(Control::Close {
            id,
            reason: Reason::Unavailable,
        });
        open(&mut relay, &rt, a, 10, c, id);
        assert_eq!(rx_a.try_recv().unwrap().frame, denied);
        rt.service.update_device_relay_settings(None, true).unwrap();
        for target in [non_direct, unpaired, rt.local_id] {
            open(&mut relay, &rt, a, 10, target, id);
            assert_eq!(rx_a.try_recv().unwrap().frame, denied);
        }
        open(&mut relay, &rt, non_direct, 12, c, id);
        open(&mut relay, &rt, unpaired, 13, c, id);
        assert!(rx_non_direct.try_recv().is_err());
        assert!(rx_unpaired.try_recv().is_err());
        assert!(rx_c.try_recv().is_err());
        assert!(relay.tunnels.is_empty());

        // Replenish the request bucket deterministically rather than sleep.
        let tx_a = rt
            .online_peers
            .lock()
            .unwrap()
            .get(&a.to_string())
            .unwrap()
            .outgoing
            .clone();
        tx_a.relay_open_rate.lock().unwrap().updated -= OPEN_REFILL;
        open(&mut relay, &rt, a, 10, c, id);
        let c_id = offer(&rx_c, a);
        ctl(&mut relay, &rt, unpaired, 13, Control::Ready { id: c_id });
        ctl(&mut relay, &rt, a, 10, Control::Ready { id });
        assert!(!relay.tunnels[0].ready);
        ctl(&mut relay, &rt, c, 11, Control::Ready { id: c_id });
        assert!(relay.tunnels[0].ready);
        assert_eq!(
            rx_a.try_recv().unwrap().frame,
            WireFrame::DeviceRelayControl(Control::Ready { id })
        );
        assert_eq!(
            rx_c.try_recv().unwrap().frame,
            WireFrame::DeviceRelayControl(Control::Ready { id: c_id })
        );
        relay.handle(
            &rt,
            a,
            999,
            WireFrame::DeviceRelayData { id, bytes: vec![1] },
        );
        assert!(rx_c.try_recv().is_err());
        relay.handle(
            &rt,
            a,
            10,
            WireFrame::DeviceRelayData {
                id,
                bytes: vec![42],
            },
        );
        assert_eq!(
            rx_c.try_recv().unwrap().frame,
            WireFrame::DeviceRelayData {
                id: c_id,
                bytes: vec![42]
            }
        );
        rt.stop();
    }

    #[test]
    fn flow_negotiation_keeps_legacy_ready_when_one_endpoint_is_old() {
        let rt = runtime();
        rt.service.update_device_relay_settings(None, true).unwrap();
        let (a, rx_a) = neighbor(&rt, 20, TransportKind::Lan, true);
        let (c, rx_c) = neighbor(&rt, 21, TransportKind::Lan, true);
        rt.online_peers.lock().unwrap().get_mut(&a.to_string()).unwrap().peer_minor = DEVICE_RELAY_FLOW_MINOR;
        let mut relay = Forwarder::default();
        let id = [3; 16];
        open(&mut relay, &rt, a, 20, c, id);
        let c_id = offer(&rx_c, a);
        ctl(&mut relay, &rt, c, 21, Control::Ready { id: c_id });
        assert!(relay.tunnels[0].flow.is_none());
        for (rx, id) in [(&rx_a, id), (&rx_c, c_id)] {
            assert_eq!(rx.try_recv().unwrap().frame, WireFrame::DeviceRelayControl(Control::Ready { id }));
        }
        rt.stop();
    }

    #[test]
    fn flow_waits_for_rate_tokens_and_a_full_carrier_queue() {
        let rt = runtime();
        rt.service.update_device_relay_settings(None, true).unwrap();
        let (a, rx_a) = neighbor(&rt, 20, TransportKind::Lan, true);
        let (c, rx_c) = neighbor(&rt, 21, TransportKind::Lan, true);
        for peer in [a, c] {
            rt.online_peers.lock().unwrap().get_mut(&peer.to_string()).unwrap().peer_minor = DEVICE_RELAY_FLOW_MINOR;
        }
        let mut relay = Forwarder::default();
        let id = [3; 16];
        open(&mut relay, &rt, a, 20, c, id);
        let c_id = offer(&rx_c, a);
        ctl(&mut relay, &rt, c, 21, Control::Ready { id: c_id });
        for (rx, id) in [(&rx_a, id), (&rx_c, c_id)] {
            assert_eq!(rx.try_recv().unwrap().frame, WireFrame::DeviceRelayControl(Control::ReadyFlow { id }));
        }

        let now = Instant::now();
        relay.rate = Some(Rate { available: 0, updated: now + Duration::from_secs(1) });
        let bytes = vec![7; crate::wire::MAX_DEVICE_RELAY_FRAGMENT];
        for _ in 0..DEVICE_RELAY_WINDOW {
            relay.handle(&rt, a, 20, WireFrame::DeviceRelayData { id, bytes: bytes.clone() });
        }
        assert_eq!(relay.tunnels[0].flow.as_ref().unwrap()[0].pending.len(), usize::from(DEVICE_RELAY_WINDOW));
        assert!(rx_c.try_recv().is_err());

        let sender = relay.tunnels[0].legs[1].sender.clone();
        for _ in 0..RELAY_SESSION_QUEUE_SIZE {
            assert!(sender.send_relay(WireFrame::DeviceRelayData { id: [0; 16], bytes: vec![1] }, None));
        }
        assert!(sender.send(WireFrame::Ping { nonce: 8 }).is_ok());
        let later = now + Duration::from_secs(2);
        relay.flush_flow(&rt, 21, later);
        assert_eq!(relay.tunnels[0].flow.as_ref().unwrap()[0].pending.len(), usize::from(DEVICE_RELAY_WINDOW));
        assert!(matches!(rx_c.try_recv().unwrap().frame, WireFrame::Ping { nonce: 8 }));
        for _ in 0..RELAY_SESSION_QUEUE_SIZE { let _ = rx_c.try_recv().unwrap(); }

        relay.flush_flow(&rt, 21, later);
        for _ in 0..DEVICE_RELAY_WINDOW {
            assert_eq!(rx_c.try_recv().unwrap().frame, WireFrame::DeviceRelayData { id: c_id, bytes: bytes.clone() });
        }
        ctl(&mut relay, &rt, c, 21, Control::Credit { id: c_id, fragments: DEVICE_RELAY_WINDOW });
        assert_eq!(rx_a.try_recv().unwrap().frame, WireFrame::DeviceRelayControl(Control::Credit { id, fragments: DEVICE_RELAY_WINDOW }));
        assert_eq!(relay.tunnels[0].flow.as_ref().unwrap()[0].inflight(), 0);

        ctl(&mut relay, &rt, c, 21, Control::Credit { id: c_id, fragments: 1 });
        assert!(relay.tunnels.is_empty(), "unearned credit must not expand the window");
        rt.stop();
    }

    #[test]
    fn device_relay_bounds_concurrency_rate_bytes_and_queue_without_blocking_chat() {
        let rt = runtime();
        rt.service.update_device_relay_settings(None, true).unwrap();
        let (a, rx_a) = neighbor(&rt, 20, TransportKind::Lan, true);
        let (c, rx_c) = neighbor(&rt, 21, TransportKind::Lan, true);
        let mut relay = Forwarder::default();
        let mut rate = OpenRate::default();
        let now = rate.updated;
        for _ in 0..OPEN_BURST {
            assert!(rate.allow(now));
        }
        assert!(!rate.allow(now));
        assert!(rate.allow(now + OPEN_REFILL));
        assert!(relay.spend(now, BYTES_PER_SECOND));
        assert!(!relay.spend(now, 1));
        assert!(relay.spend(now + Duration::from_secs(1), 1));
        relay.rate = None;
        for i in 0..MAX_PER_NEIGHBOR {
            open(&mut relay, &rt, a, 20, c, [i as u8; 16]);
            let _ = offer(&rx_c, a);
        }
        let id = [99; 16];
        open(&mut relay, &rt, a, 20, c, id);
        assert_eq!(
            rx_a.try_recv().unwrap().frame,
            WireFrame::DeviceRelayControl(Control::Close {
                id,
                reason: Reason::Budget
            })
        );
        let expired_id = relay.tunnels[0].legs[1].id;
        let expire_at = relay.tunnels.iter().map(|t| t.deadline).max().unwrap();
        relay.maintain(&rt, expire_at);
        assert!(relay.tunnels.is_empty());
        ctl(&mut relay, &rt, c, 21, Control::Ready { id: expired_id });
        assert!(relay.tunnels.is_empty());
        while rx_a.try_recv().is_ok() {}
        while rx_c.try_recv().is_ok() {}

        open(&mut relay, &rt, a, 20, c, id);
        let c_id = offer(&rx_c, a);
        ctl(&mut relay, &rt, c, 21, Control::Ready { id: c_id });
        let _ = rx_a.try_recv().unwrap();
        let _ = rx_c.try_recv().unwrap();
        relay.tunnels[0].bytes_left = 1;
        relay.handle(
            &rt,
            a,
            20,
            WireFrame::DeviceRelayData {
                id,
                bytes: vec![7, 8],
            },
        );
        assert!(relay.tunnels.is_empty());
        assert_eq!(
            rx_a.try_recv().unwrap().frame,
            WireFrame::DeviceRelayControl(Control::Close {
                id,
                reason: Reason::Budget
            })
        );
        let _ = rx_c.try_recv().unwrap();

        let (tx, rx) = SessionSender::channel(None);
        let data = WireFrame::DeviceRelayData { id, bytes: vec![1] };
        let live = Arc::new(AtomicBool::new(true));
        for _ in 0..RELAY_SESSION_QUEUE_SIZE {
            assert!(tx.send_relay(data.clone(), Some(live.clone())));
        }
        assert!(!tx.send_relay(data, None));
        live.store(false, Ordering::Release);
        let closed = WireFrame::DeviceRelayControl(Control::Close {
            id,
            reason: Reason::Budget,
        });
        assert!(tx.send_relay(closed.clone(), None));
        assert!(tx.send(WireFrame::Ping { nonce: 1 }).is_ok());
        assert_eq!(rx.try_recv().unwrap().frame, WireFrame::Ping { nonce: 1 });
        assert_eq!(rx.try_recv().unwrap().frame, closed);
        assert!(rx.try_recv().is_err());
        rt.stop();
    }
}

fn eligible_leg(
    rt: &LanRuntime,
    peer: DeviceId,
    id: DeviceRelayId,
    conn: Option<u64>,
) -> Option<Leg> {
    let key = peer.to_string();
    if rt.service.stored_device(&key).ok().flatten()?.pairing_state != PairingState::Available {
        return None;
    }
    let peers = rt.online_peers.lock().ok()?;
    let entry = peers.get(&key)?;
    if conn.is_some_and(|conn| conn != entry.conn_id)
        || !supports_device_relay(entry.transport_kind, entry.peer_minor)
    {
        return None;
    }
    Some(Leg {
        peer,
        conn: entry.conn_id,
        id,
        sender: entry.outgoing.clone(),
        flow_supported: entry.peer_minor >= DEVICE_RELAY_FLOW_MINOR,
        names_supported: entry.peer_minor >= DEVICE_RELAY_NAME_MINOR,
    })
}

fn leg_current(rt: &LanRuntime, leg: &Leg) -> bool {
    eligible_leg(rt, leg.peer, leg.id, Some(leg.conn)).is_some()
}

pub(super) struct OpenRate {
    available: usize,
    updated: Instant,
}

impl Default for OpenRate {
    fn default() -> Self {
        Self {
            available: OPEN_BURST,
            updated: Instant::now(),
        }
    }
}

impl OpenRate {
    pub(super) fn allow(&mut self, now: Instant) -> bool {
        let refill =
            now.saturating_duration_since(self.updated).as_millis() / OPEN_REFILL.as_millis();
        if refill != 0 {
            self.available = self
                .available
                .saturating_add(refill as usize)
                .min(OPEN_BURST);
            self.updated = now;
        }
        if self.available == 0 {
            return false;
        }
        self.available -= 1;
        true
    }
}
