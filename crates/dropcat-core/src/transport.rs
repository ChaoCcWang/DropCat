use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 默认回环传输登记条目过期时间；用于兜底清理未显式注销的孤立桥接端口。
pub const DEFAULT_REGISTRATION_TTL: Duration = Duration::from_secs(120);

/// Relay 数据中继单文件硬上限（200 MiB = 209,715,200 字节；达到或超过即拒绝，严禁部分传输）。
pub const MAX_RELAY_FILE_BYTES: u64 = 200 * 1024 * 1024;

/// 传输通道类型：AWDL > 局域网 > IPv6 直连 > 设备中继 > 独立 Relay。
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportKind {
    Awdl = 1,
    Lan = 2,
    Relay = 3,
    DeviceRelay = 4,
    Ipv6Direct = 5,
}

impl TransportKind {
    /// 数值越大优先级越高。
    pub const fn priority(self) -> u8 {
        match self {
            Self::Awdl => 5,
            Self::Lan => 4,
            Self::Ipv6Direct => 3,
            Self::DeviceRelay => 2,
            Self::Relay => 1,
        }
    }

    pub const fn is_relay(self) -> bool {
        matches!(self, Self::Relay | Self::DeviceRelay)
    }

    /// 是否为基于对端真实 IP:Port 的直连通道（局域网或公网 IPv6 直连）。
    pub const fn is_direct_ip(self) -> bool {
        matches!(self, Self::Lan | Self::Ipv6Direct)
    }

    pub const fn is_higher_priority_than(self, other: Self) -> bool {
        self.priority() > other.priority()
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Awdl => "awdl",
            Self::Lan => "lan",
            Self::Relay => "relay",
            Self::DeviceRelay => "device_relay",
            Self::Ipv6Direct => "ipv6_direct",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "awdl" => Some(Self::Awdl),
            "lan" => Some(Self::Lan),
            "relay" => Some(Self::Relay),
            "device_relay" => Some(Self::DeviceRelay),
            "ipv6_direct" | "ipv6" => Some(Self::Ipv6Direct),
            _ => None,
        }
    }

    pub const fn to_code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Awdl),
            2 => Some(Self::Lan),
            3 => Some(Self::Relay),
            4 => Some(Self::DeviceRelay),
            5 => Some(Self::Ipv6Direct),
            _ => None,
        }
    }
}

/// 已配对会话握手意图：区分常规连接、轻量探活与用户手动切换通道。
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConnectIntent {
    #[default]
    Normal = 0,
    ProbeOnly = 1,
    ManualSwitch = 2,
}

impl ConnectIntent {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Normal),
            1 => Some(Self::ProbeOnly),
            2 => Some(Self::ManualSwitch),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportRegistration {
    pub kind: TransportKind,
    pub peer_hint: Option<String>,
    pub registered_at: Instant,
    pub expires_at: Instant,
}

/// 线程安全的回环桥接端口登记表。
///
/// 入站桥接在 `connect` 本机 Rust 监听端口前预绑定 `127.0.0.1:0` 源端口并登记；
/// 出站桥接在绑定临时回环监听端口后登记。`LanRuntime` 收到或发起回环连接时
/// 根据对端端口即可准确识别真实链路类型（AWDL / Relay），其余直连默认为 LAN。
#[derive(Clone, Debug)]
pub struct TransportRegistry {
    entries: Arc<Mutex<HashMap<u16, TransportRegistration>>>,
    default_ttl: Duration,
}

impl Default for TransportRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportRegistry {
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_REGISTRATION_TTL)
    }

    pub fn with_ttl(default_ttl: Duration) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            default_ttl,
        }
    }

    /// 登记一个本地回环桥接端口对应的真实链路类型。端口为 0 时拒绝。
    pub fn register(&self, port: u16, kind: TransportKind, peer_hint: Option<String>) -> bool {
        self.register_with_ttl(port, kind, peer_hint, self.default_ttl)
    }

    pub fn register_with_ttl(
        &self,
        port: u16,
        kind: TransportKind,
        peer_hint: Option<String>,
        ttl: Duration,
    ) -> bool {
        if port == 0 {
            return false;
        }
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        map.retain(|_, entry| entry.expires_at > now);
        map.insert(
            port,
            TransportRegistration {
                kind,
                peer_hint,
                registered_at: now,
                expires_at: now + ttl,
            },
        );
        true
    }

    /// 显式注销一个回环桥接端口。
    pub fn unregister(&self, port: u16) -> bool {
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        map.remove(&port).is_some()
    }

    /// 查询回环端口对应的真实链路类型（自动忽略并清理过期项）。
    pub fn lookup(&self, port: u16) -> Option<TransportKind> {
        self.lookup_entry(port).map(|entry| entry.kind)
    }

    pub fn lookup_entry(&self, port: u16) -> Option<TransportRegistration> {
        if port == 0 {
            return None;
        }
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return None;
        };
        if let Some(entry) = map.get(&port) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
            map.remove(&port);
        }
        None
    }

    /// 根据连接对端地址判定真实链路类型：
    /// 若对端位于回环地址且其端口已登记，则返回登记的真实类型（如 AWDL / Relay）；
    /// 若对端为公网单播 IPv6（2000::/3），则返回 `Ipv6Direct`；
    /// 否则视为常规局域网直连（LAN）。
    pub fn classify_peer_addr(&self, peer_addr: SocketAddr) -> TransportKind {
        if peer_addr.ip().is_loopback() {
            if let Some(kind) = self.lookup(peer_addr.port()) {
                return kind;
            }
        }
        if crate::network_info::is_global_unicast_ipv6(peer_addr.ip()) {
            return TransportKind::Ipv6Direct;
        }
        TransportKind::Lan
    }

    pub fn prune_expired(&self) -> usize {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, entry| entry.expires_at > now);
        before.saturating_sub(map.len())
    }

    pub fn len(&self) -> usize {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return 0;
        };
        map.retain(|_, entry| entry.expires_at > now);
        map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }
}

/// 预绑定回环源端口并登记到 `TransportRegistry` 后再连接目标回环端口，
/// 返回 `(已连接的 TcpStream, 已登记的本地源端口)`；连接失败时自动清理登记。
///
/// 通过“先绑定并登记源端口，再 connect”彻底消除“会话先到达 accept_loop、登记后到”的竞态。
#[cfg(target_os = "macos")]
pub fn connect_loopback_with_registered_source(
    target: SocketAddr,
    target_registry: &TransportRegistry,
    kind: TransportKind,
    peer_hint: Option<String>,
) -> io::Result<(TcpStream, u16)> {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(v4_target) = target else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "ipv4 only"));
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut local: libc::sockaddr_in = std::mem::zeroed();
        local.sin_family = libc::AF_INET as libc::sa_family_t;
        local.sin_port = 0;
        local.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        };
        if libc::bind(
            fd,
            (&local as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let mut bound: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::getsockname(
            fd,
            (&mut bound as *mut libc::sockaddr_in).cast(),
            &mut len,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let src_port = u16::from_be(bound.sin_port);
        target_registry.register(src_port, kind, peer_hint);

        let mut remote: libc::sockaddr_in = std::mem::zeroed();
        remote.sin_family = libc::AF_INET as libc::sa_family_t;
        remote.sin_port = v4_target.port().to_be();
        remote.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes(v4_target.ip().octets()).to_be(),
        };
        if libc::connect(
            fd,
            (&remote as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            target_registry.unregister(src_port);
            libc::close(fd);
            return Err(err);
        }
        Ok((TcpStream::from_raw_fd(fd), src_port))
    }
}

#[cfg(windows)]
pub fn connect_loopback_with_registered_source(
    target: SocketAddr,
    target_registry: &TransportRegistry,
    kind: TransportKind,
    peer_hint: Option<String>,
) -> io::Result<(TcpStream, u16)> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, connect, getsockname, socket, AF_INET, IN_ADDR, IN_ADDR_0,
        INVALID_SOCKET, SOCKADDR, SOCKADDR_IN, SOCK_STREAM,
    };
    let SocketAddr::V4(v4_target) = target else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "ipv4 only"));
    };
    unsafe {
        let sock = socket(AF_INET as i32, SOCK_STREAM, 0);
        if sock == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        let local = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
                },
            },
            sin_zero: [0; 8],
        };
        if bind(
            sock,
            (&local as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            let err = io::Error::last_os_error();
            closesocket(sock);
            return Err(err);
        }
        let mut bound: SOCKADDR_IN = std::mem::zeroed();
        let mut len = std::mem::size_of::<SOCKADDR_IN>() as i32;
        if getsockname(
            sock,
            (&mut bound as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            &mut len,
        ) != 0
        {
            let err = io::Error::last_os_error();
            closesocket(sock);
            return Err(err);
        }
        let src_port = u16::from_be(bound.sin_port);
        target_registry.register(src_port, kind, peer_hint);

        let remote = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: v4_target.port().to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_be_bytes(v4_target.ip().octets()).to_be(),
                },
            },
            sin_zero: [0; 8],
        };
        if connect(
            sock,
            (&remote as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            let err = io::Error::last_os_error();
            target_registry.unregister(src_port);
            closesocket(sock);
            return Err(err);
        }
        Ok((TcpStream::from_raw_socket(sock as _), src_port))
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn connect_loopback_with_registered_source(
    target: SocketAddr,
    target_registry: &TransportRegistry,
    kind: TransportKind,
    peer_hint: Option<String>,
) -> io::Result<(TcpStream, u16)> {
    let stream = TcpStream::connect(target)?;
    let src_port = stream.local_addr()?.port();
    target_registry.register(src_port, kind, peer_hint);
    Ok((stream, src_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::thread;

    #[test]
    fn transport_priority_is_strictly_awdl_gt_lan_gt_relay() {
        assert!(TransportKind::Awdl.is_higher_priority_than(TransportKind::Lan));
        assert!(TransportKind::Lan.is_higher_priority_than(TransportKind::Ipv6Direct));
        assert!(TransportKind::Ipv6Direct.is_higher_priority_than(TransportKind::DeviceRelay));
        assert!(TransportKind::DeviceRelay.is_higher_priority_than(TransportKind::Relay));
        assert!(TransportKind::Lan.is_higher_priority_than(TransportKind::Relay));
        assert!(TransportKind::Awdl.is_higher_priority_than(TransportKind::Relay));
        assert!(!TransportKind::Lan.is_higher_priority_than(TransportKind::Awdl));
        assert!(!TransportKind::Ipv6Direct.is_higher_priority_than(TransportKind::Lan));
        assert!(!TransportKind::Relay.is_higher_priority_than(TransportKind::Lan));
        assert!(!TransportKind::Lan.is_higher_priority_than(TransportKind::Lan));
        assert!(!TransportKind::Ipv6Direct.is_relay());
        assert!(TransportKind::Ipv6Direct.is_direct_ip());
        assert!(TransportKind::Lan.is_direct_ip());
        assert!(!TransportKind::Relay.is_direct_ip());

        for kind in [
            TransportKind::Awdl,
            TransportKind::Lan,
            TransportKind::Ipv6Direct,
            TransportKind::DeviceRelay,
            TransportKind::Relay,
        ] {
            assert_eq!(TransportKind::from_code(kind.to_code()), Some(kind));
            assert_eq!(TransportKind::from_str_name(kind.as_str()), Some(kind));
        }
        assert_eq!(TransportKind::from_str_name("ipv6"), Some(TransportKind::Ipv6Direct));
        assert_eq!(TransportKind::from_code(0), None);
        assert_eq!(TransportKind::from_str_name("unknown"), None);
    }

    #[test]
    fn connect_intent_roundtrip() {
        for intent in [
            ConnectIntent::Normal,
            ConnectIntent::ProbeOnly,
            ConnectIntent::ManualSwitch,
        ] {
            assert_eq!(ConnectIntent::from_u8(intent.to_u8()), Some(intent));
        }
        assert_eq!(ConnectIntent::from_u8(99), None);
    }

    #[test]
    fn registry_register_lookup_unregister_and_classify() {
        let registry = TransportRegistry::new();
        assert!(!registry.register(0, TransportKind::Awdl, None));
        assert!(registry.register(55001, TransportKind::Awdl, Some("peer-a".into())));
        assert!(registry.register(55002, TransportKind::Relay, None));

        assert_eq!(registry.lookup(55001), Some(TransportKind::Awdl));
        assert_eq!(
            registry.lookup_entry(55001).and_then(|e| e.peer_hint),
            Some("peer-a".into())
        );
        assert_eq!(
            registry.classify_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55001)),
            TransportKind::Awdl
        );
        assert_eq!(
            registry.classify_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55002)),
            TransportKind::Relay
        );
        assert_eq!(
            registry.classify_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)), 55001)),
            TransportKind::Lan
        );
        assert_eq!(
            registry.classify_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 59999)),
            TransportKind::Lan
        );
        assert_eq!(
            registry.classify_peer_addr("[fd00::1]:47890".parse().unwrap()),
            TransportKind::Lan
        );
        assert_eq!(
            registry.classify_peer_addr("[240e:390::42]:47890".parse().unwrap()),
            TransportKind::Ipv6Direct
        );

        assert!(registry.unregister(55001));
        assert!(!registry.unregister(55001));
        assert_eq!(registry.lookup(55001), None);
        assert_eq!(registry.len(), 1);
        registry.clear();
        assert!(registry.is_empty());
    }

    #[test]
    fn registry_expires_stale_entries_and_handles_concurrency() {
        let registry = TransportRegistry::with_ttl(Duration::from_millis(20));
        assert!(registry.register(56001, TransportKind::Awdl, None));
        assert_eq!(registry.lookup(56001), Some(TransportKind::Awdl));
        thread::sleep(Duration::from_millis(35));
        assert_eq!(registry.lookup(56001), None);
        assert!(registry.is_empty());

        let shared = TransportRegistry::new();
        let mut handles = Vec::new();
        for idx in 0..8u16 {
            let reg = shared.clone();
            handles.push(thread::spawn(move || {
                for offset in 0..32u16 {
                    let port = 40000 + idx * 100 + offset;
                    let kind = if offset % 2 == 0 {
                        TransportKind::Awdl
                    } else {
                        TransportKind::Relay
                    };
                    assert!(reg.register(port, kind, None));
                    assert_eq!(reg.lookup(port), Some(kind));
                    assert!(reg.unregister(port));
                }
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }
        assert!(shared.is_empty());
    }
}
