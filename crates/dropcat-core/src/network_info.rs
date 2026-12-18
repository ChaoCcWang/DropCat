use std::ffi::{c_char, c_void, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr};

use crate::wire::{EndpointAddr, EndpointHint, MAX_EXCHANGED_ENDPOINTS};

/// 地址仅反映读取时的网络状态，不能作为可信设备身份。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkAddress {
    pub interface_name: String,
    pub interface_index: Option<u32>,
    pub address: IpAddr,
    pub prefix_length: u8,
    pub is_loopback: bool,
}

/// 系统网络主机名仅用于展示，不是可信身份，也不一定是系统设置中的电脑名称。
#[cfg(target_os = "macos")]
pub fn system_hostname() -> io::Result<String> {
    let mut bytes = [0u8; 1024];
    // macOS 成功时写入以 NUL 结尾的主机名；未终止或非 UTF-8 时不猜测。
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "系统主机名未终止"))?;
    std::str::from_utf8(&bytes[..end])
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "系统主机名不是 UTF-8"))
}

#[cfg(windows)]
pub fn system_hostname() -> io::Result<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };
    let mut buffer = [0u16; 256];
    let mut length = buffer.len() as u32;
    // DNS 主机名的缓冲区上限足以容纳其规定的最大长度及终止符。
    if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buffer.as_mut_ptr(), &mut length) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes = buffer
        .get(..length as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "系统主机名长度无效"))?;
    String::from_utf16(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "系统主机名不是有效 UTF-16"))
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn system_hostname() -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "当前平台尚未支持主机名读取",
    ))
}

/// 在调用期间同步回传 UTF-8 主机名，函数返回后不保留回调或指针。
///
/// # Safety
/// 非空回调和上下文在调用期间必须有效，回调不得保留字符串指针或跨 FFI 边界展开异常。
#[no_mangle]
pub unsafe extern "C" fn dropcat_system_hostname(
    callback: Option<extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else { return -1 };
    let Ok(name) = system_hostname().and_then(|name| {
        CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "系统主机名包含 NUL"))
    }) else {
        return -2;
    };
    callback(context, name.as_ptr());
    0
}

/// 系统返回的链路信息仅用于展示，不可用作身份或安全凭据。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkMac {
    pub interface_name: String,
    pub mac: Option<[u8; 6]>,
}

/// 从 Darwin 的 sockaddr_dl 数据解析 Ethernet 地址，拒绝错误长度及全零地址。
#[cfg(target_os = "macos")]
fn parse_link_mac(bytes: &[u8]) -> Option<[u8; 6]> {
    const DATA_OFFSET: usize = 8;
    const IFT_ETHER: u8 = 6;
    if bytes.len() < DATA_OFFSET || bytes[4] != IFT_ETHER || bytes[6] != 6 {
        return None;
    }
    let start = DATA_OFFSET.checked_add(usize::from(bytes[5]))?;
    let address: [u8; 6] = bytes.get(start..start.checked_add(6)?)?.try_into().ok()?;
    (address != [0; 6]).then_some(address)
}

/// 返回 macOS 链路接口，即便没有可用 MAC 也保留接口记录。
#[cfg(target_os = "macos")]
pub fn network_macs() -> io::Result<Vec<NetworkMac>> {
    use std::ffi::CStr;

    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let interfaces = Interfaces(head);
    let mut current = interfaces.0;
    let mut result = Vec::new();
    while !current.is_null() {
        // getifaddrs 返回的节点与地址在 freeifaddrs 之前保持有效。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
            let addr = unsafe { &*entry.ifa_addr };
            if i32::from(addr.sa_family) == libc::AF_LINK {
                let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                let length = usize::from(addr.sa_len);
                let mac = if length >= 8 {
                    let bytes =
                        unsafe { std::slice::from_raw_parts(entry.ifa_addr.cast::<u8>(), length) };
                    parse_link_mac(bytes)
                } else {
                    None
                };
                if !name.is_empty() {
                    result.push(NetworkMac {
                        interface_name: name,
                        mac,
                    });
                }
            }
        }
        current = entry.ifa_next;
    }
    result.sort_by(|a, b| (&a.interface_name, a.mac).cmp(&(&b.interface_name, b.mac)));
    result.dedup();
    Ok(result)
}

#[cfg(windows)]
pub fn network_macs() -> io::Result<Vec<NetworkMac>> {
    use std::ffi::CStr;
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    const MAX_BYTES: usize = 16 * 1024 * 1024;
    let mut required = 15_000u32;
    for _ in 0..3 {
        let bytes = required as usize;
        if bytes == 0 || bytes > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "网卡缓冲区大小无效",
            ));
        }
        // u64 提供 Win32 结构所需的对齐；调用结束前不移动或释放缓冲区。
        let mut buffer = vec![0u64; (bytes + size_of::<u64>() - 1) / size_of::<u64>()];
        let mut size = (buffer.len() * size_of::<u64>()) as u32;
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_UNICAST
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                first,
                &mut size,
            )
        };
        if status == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if status == ERROR_BUFFER_OVERFLOW {
            required = size;
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut result = Vec::new();
        let mut current = first;
        while !current.is_null() {
            // 成功时节点及其字符串属于同一缓冲区，遍历期间始终保持存活。
            let adapter = unsafe { &*current };
            if !adapter.AdapterName.is_null() {
                // 优先使用与 IP 列表一致的友好名称；缺失或未终止时回退到 GUID。
                let fallback_name = unsafe { CStr::from_ptr(adapter.AdapterName.cast()) }
                    .to_string_lossy()
                    .into_owned();
                let start = buffer.as_ptr() as usize;
                let end = start + buffer.len() * size_of::<u64>();
                let name_ptr = adapter.FriendlyName as usize;
                let name = if name_ptr >= start
                    && name_ptr < end
                    && name_ptr % std::mem::align_of::<u16>() == 0
                {
                    // 字符串属于 GetAdaptersAddresses 的缓冲区，限定在该缓冲区内读取。
                    let units = unsafe {
                        std::slice::from_raw_parts(adapter.FriendlyName, (end - name_ptr) / 2)
                    };
                    units.iter().position(|unit| *unit == 0).and_then(|length| {
                        let name = String::from_utf16_lossy(&units[..length]);
                        (!name.is_empty()).then_some(name)
                    })
                } else {
                    None
                }
                .unwrap_or(fallback_name);
                let mac = if matches!(adapter.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                    && adapter.PhysicalAddressLength == 6
                {
                    let address: [u8; 6] =
                        adapter.PhysicalAddress[..6].try_into().expect("固定长度");
                    (address != [0; 6]).then_some(address)
                } else {
                    None
                };
                if !name.is_empty() {
                    result.push(NetworkMac {
                        interface_name: name,
                        mac,
                    });
                }
            }
            current = adapter.Next;
        }
        result.sort_by(|a, b| (&a.interface_name, a.mac).cmp(&(&b.interface_name, b.mac)));
        result.dedup();
        return Ok(result);
    }
    Err(io::Error::new(
        io::ErrorKind::Other,
        "网络接口变化过快，无法读取",
    ))
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn network_macs() -> io::Result<Vec<NetworkMac>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "当前平台尚未支持 MAC 地址读取",
    ))
}

/// 同步回传接口名称与 MAC；空字符串表示不可用。字符串仅在回调期间有效。
///
/// # Safety
/// 回调和上下文必须在调用期间有效，回调不得保留指针或跨 FFI 边界展开异常。
#[no_mangle]
pub unsafe extern "C" fn dropcat_network_macs(
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char)>,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else { return -1 };
    let Ok(interfaces) = network_macs() else {
        return -2;
    };
    let Ok(rows) = interfaces
        .into_iter()
        .map(|item| {
            let mac = item.mac.map(|bytes| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            });
            Ok((
                CString::new(item.interface_name)?,
                CString::new(mac.unwrap_or_default())?,
            ))
        })
        .collect::<Result<Vec<_>, std::ffi::NulError>>()
    else {
        return -3;
    };
    for (name, mac) in rows {
        callback(context, name.as_ptr(), mac.as_ptr());
    }
    0
}

/// 返回系统报告的 IPv4 / IPv6 地址，不推断网卡名称或扫描范围。
pub fn network_addresses() -> io::Result<Vec<NetworkAddress>> {
    let mut addresses: Vec<_> = if_addrs::get_if_addrs()?
        .into_iter()
        .map(|interface| {
            let prefix_length = match &interface.addr {
                if_addrs::IfAddr::V4(address) => address.prefixlen,
                if_addrs::IfAddr::V6(address) => address.prefixlen,
            };
            NetworkAddress {
                interface_name: interface.name.clone(),
                interface_index: interface.index,
                address: interface.ip(),
                prefix_length,
                is_loopback: interface.is_loopback(),
            }
        })
        .collect();
    addresses.sort_by(|a, b| {
        (&a.interface_name, a.interface_index, a.address).cmp(&(
            &b.interface_name,
            b.interface_index,
            b.address,
        ))
    });
    addresses.dedup();
    Ok(addresses)
}

/// Prefer Ethernet only when the socket's local address uniquely identifies a wired interface.
pub(crate) fn is_wired_lan_address(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    let Ok(addresses) = network_addresses() else { return false };
    let mut matches = addresses.iter().filter(|address| address.address == ip);
    let Some(address) = matches.next() else { return false };
    matches.next().is_none()
        && !is_excluded_exchange_interface(&address.interface_name)
        && is_wired_interface(address)
}

#[cfg(target_os = "macos")]
fn is_wired_interface(address: &NetworkAddress) -> bool {
    type CfRef = *const c_void;
    #[link(name = "SystemConfiguration", kind = "framework")]
    extern "C" {
        fn SCNetworkInterfaceCopyAll() -> CfRef;
        fn SCNetworkInterfaceGetBSDName(interface: CfRef) -> CfRef;
        fn SCNetworkInterfaceGetInterfaceType(interface: CfRef) -> CfRef;
        static kSCNetworkInterfaceTypeEthernet: CfRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFArrayGetCount(array: CfRef) -> isize;
        fn CFArrayGetValueAtIndex(array: CfRef, index: isize) -> CfRef;
        fn CFStringGetCString(string: CfRef, buffer: *mut c_char, capacity: isize, encoding: u32) -> u8;
        fn CFEqual(a: CfRef, b: CfRef) -> u8;
        fn CFRelease(object: CfRef);
    }
    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    let Ok(name) = CString::new(address.interface_name.as_str()) else { return false };
    // All borrowed interface values remain valid for the lifetime of the retained array.
    unsafe {
        let all = SCNetworkInterfaceCopyAll();
        if all.is_null() { return false; }
        let wired = (0..CFArrayGetCount(all)).any(|index| {
            let interface = CFArrayGetValueAtIndex(all, index);
            if interface.is_null() { return false; }
            let bsd = SCNetworkInterfaceGetBSDName(interface);
            let kind = SCNetworkInterfaceGetInterfaceType(interface);
            let mut bytes = [0; libc::IFNAMSIZ];
            !bsd.is_null() && !kind.is_null()
                && CFStringGetCString(bsd, bytes.as_mut_ptr(), bytes.len() as isize, CF_STRING_ENCODING_UTF8) != 0
                && std::ffi::CStr::from_ptr(bytes.as_ptr()) == name.as_c_str()
                && CFEqual(kind, kSCNetworkInterfaceTypeEthernet) != 0
        });
        CFRelease(all);
        wired
    }
}

#[cfg(windows)]
fn is_wired_interface(address: &NetworkAddress) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2, IF_TYPE_ETHERNET_CSMACD};
    use windows_sys::Win32::NetworkManagement::Ndis::{NdisPhysicalMediumWirelessLan, NdisPhysicalMediumNative802_11};
    let Some(index) = address.interface_index.filter(|index| *index != 0) else { return false };
    // GetIfEntry2 takes a zero-initialized row with just the interface index populated.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = index;
    const HARDWARE_INTERFACE: u8 = 1;
    (unsafe { GetIfEntry2(&mut row) }) == 0
        && row.Type == IF_TYPE_ETHERNET_CSMACD
        && row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0
        && !matches!(row.PhysicalMediumType, NdisPhysicalMediumWirelessLan | NdisPhysicalMediumNative802_11)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn is_wired_interface(_address: &NetworkAddress) -> bool {
    false
}

/// 将系统报告的 IPv4 地址转换为有限的本地发现候选，不发送网络请求。
///
/// 仅接受 RFC 1918 私网及 IPv4 链路本地地址。每个较大的网段收窄到
/// 本机所在的 /24，并保留限制标志供界面提示；/31 按点对点处理，/32 不产生候选。
/// 未来执行探测时仍须另行限制总体数量、并发和速率，并绑定正确的出口接口。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ipv4ScanPlan {
    pub interface_name: String,
    pub interface_index: Option<u32>,
    pub local_address: Ipv4Addr,
    pub original_prefix: u8,
    pub effective_prefix: u8,
    pub restricted: bool,
    pub candidates: Vec<Ipv4Addr>,
}

pub fn plan_ipv4_scan(interface: &NetworkAddress) -> io::Result<Option<Ipv4ScanPlan>> {
    let IpAddr::V4(address) = interface.address else {
        return Ok(None);
    };
    let prefix = interface.prefix_length;
    if prefix > 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv4 前缀无效"));
    }
    if interface.is_loopback || !(address.is_private() || address.is_link_local()) {
        return Ok(None);
    }
    let effective_prefix = prefix.max(24);
    let mask = u32::MAX << (32 - effective_prefix);
    let local = u32::from(address);
    let network = local & mask;
    let broadcast = network | !mask;
    let candidates = (network..=broadcast)
        .filter(|candidate| {
            let ip = Ipv4Addr::from(*candidate);
            *candidate != local
                && (effective_prefix >= 31 || (*candidate != network && *candidate != broadcast))
                && (ip.is_private() || ip.is_link_local())
        })
        .map(Ipv4Addr::from)
        .collect();
    Ok(Some(Ipv4ScanPlan {
        interface_name: interface.interface_name.clone(),
        interface_index: interface.interface_index,
        local_address: address,
        original_prefix: prefix,
        effective_prefix,
        restricted: effective_prefix != prefix,
        candidates,
    }))
}

/// 多网卡 IPv4 局域网扫描的全局预算与限速参数。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryScanBudget {
    /// 所有网卡合并后的最大探测目标数，防止多网卡或大子网造成局域网洪泛。
    pub max_total_candidates: usize,
    /// 单个网卡最多纳入的探测目标数。
    pub max_per_interface: usize,
    /// 最大并发连接探测数。
    pub max_concurrency: usize,
    /// 每秒最大探测发起速率。
    pub max_probes_per_second: u32,
}

impl Default for DiscoveryScanBudget {
    fn default() -> Self {
        Self {
            max_total_candidates: 512,
            max_per_interface: 253,
            max_concurrency: 16,
            max_probes_per_second: 64,
        }
    }
}

/// 带出口网卡绑定的单个探测目标，避免多网卡环境下路由混淆。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduledProbeTarget {
    pub interface_name: String,
    pub interface_index: Option<u32>,
    pub local_address: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

/// 每张参与扫描的 IPv4 网卡的规划摘要，供界面展示已扫描范围与受限原因。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceScanSummary {
    pub interface_name: String,
    pub interface_index: Option<u32>,
    pub local_address: Ipv4Addr,
    pub original_prefix: u8,
    pub effective_prefix: u8,
    pub subnet_restricted: bool,
    pub planned_count: usize,
    pub dropped_by_budget: usize,
}

/// 多网卡受限扫描调度结果；仅生成待探测计划，不发送网络请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryScanSchedule {
    pub budget: DiscoveryScanBudget,
    pub interfaces: Vec<InterfaceScanSummary>,
    pub targets: Vec<ScheduledProbeTarget>,
    pub skipped_interfaces: usize,
    pub truncated_by_global_budget: bool,
}

/// 将多张网卡的本地地址规划为受全局上限、单网卡上限和出口接口约束的公平轮询扫描计划。
pub fn build_discovery_scan_schedule(
    addresses: &[NetworkAddress],
    budget: &DiscoveryScanBudget,
) -> io::Result<DiscoveryScanSchedule> {
    if budget.max_concurrency == 0 || budget.max_probes_per_second == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "扫描并发与速率上限必须大于零",
        ));
    }

    let mut per_interface_plans = Vec::new();
    let mut skipped_interfaces = 0usize;

    for addr in addresses {
        match plan_ipv4_scan(addr)? {
            Some(plan) => per_interface_plans.push(plan),
            None => skipped_interfaces += 1,
        }
    }

    // 多网卡按轮询方式公平分配全局预算，避免首张大子网网卡独占所有额度。
    let mut cursors = vec![0usize; per_interface_plans.len()];
    let mut allocated = vec![0usize; per_interface_plans.len()];
    let mut targets = Vec::new();

    while targets.len() < budget.max_total_candidates {
        let mut progressed = false;
        for (idx, plan) in per_interface_plans.iter().enumerate() {
            if targets.len() >= budget.max_total_candidates {
                break;
            }
            if allocated[idx] >= budget.max_per_interface || cursors[idx] >= plan.candidates.len() {
                continue;
            }
            let target_ip = plan.candidates[cursors[idx]];
            cursors[idx] += 1;
            allocated[idx] += 1;
            progressed = true;
            targets.push(ScheduledProbeTarget {
                interface_name: plan.interface_name.clone(),
                interface_index: plan.interface_index,
                local_address: plan.local_address,
                target_ip,
            });
        }
        if !progressed {
            break;
        }
    }

    let mut truncated_by_global_budget = false;
    let interfaces = per_interface_plans
        .into_iter()
        .enumerate()
        .map(|(idx, plan)| {
            let planned_count = allocated[idx];
            let dropped_by_budget = plan.candidates.len().saturating_sub(planned_count);
            if dropped_by_budget > 0 {
                truncated_by_global_budget = true;
            }
            InterfaceScanSummary {
                interface_name: plan.interface_name,
                interface_index: plan.interface_index,
                local_address: plan.local_address,
                original_prefix: plan.original_prefix,
                effective_prefix: plan.effective_prefix,
                subnet_restricted: plan.restricted,
                planned_count,
                dropped_by_budget,
            }
        })
        .collect();

    Ok(DiscoveryScanSchedule {
        budget: *budget,
        interfaces,
        targets,
        skipped_interfaces,
        truncated_by_global_budget,
    })
}

/// 同步回传受限 IPv4 局域网扫描计划摘要（按网卡），不发起任何网络探测。
/// 返回 0 成功，-1 参数无效，-2 读取网络接口失败，-3 字段包含 NUL。
///
/// # Safety
/// 非空回调及可选输出指针在调用期间必须有效；回调不得保存字符串指针。
#[no_mangle]
pub unsafe extern "C" fn dropcat_discovery_scan_plan(
    callback: Option<
        extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            u8,
            u8,
            u8,
            u32,
            u32,
        ),
    >,
    context: *mut c_void,
    out_total_targets: *mut u32,
    out_skipped_interfaces: *mut u32,
    out_max_concurrency: *mut u32,
    out_max_probes_per_second: *mut u32,
) -> i32 {
    let Some(callback) = callback else {
        return -1;
    };
    let Ok(addresses) = network_addresses() else {
        return -2;
    };
    let budget = DiscoveryScanBudget::default();
    let Ok(schedule) = build_discovery_scan_schedule(&addresses, &budget) else {
        return -2;
    };
    let Ok(rows) = schedule
        .interfaces
        .iter()
        .map(|item| {
            Ok((
                CString::new(item.interface_name.as_str())?,
                CString::new(item.local_address.to_string())?,
                item.original_prefix,
                item.effective_prefix,
                u8::from(item.subnet_restricted),
                u32::try_from(item.planned_count).unwrap_or(u32::MAX),
                u32::try_from(item.dropped_by_budget).unwrap_or(u32::MAX),
            ))
        })
        .collect::<Result<Vec<_>, std::ffi::NulError>>()
    else {
        return -3;
    };
    if !out_total_targets.is_null() {
        *out_total_targets = u32::try_from(schedule.targets.len()).unwrap_or(u32::MAX);
    }
    if !out_skipped_interfaces.is_null() {
        *out_skipped_interfaces = u32::try_from(schedule.skipped_interfaces).unwrap_or(u32::MAX);
    }
    if !out_max_concurrency.is_null() {
        *out_max_concurrency = u32::try_from(schedule.budget.max_concurrency).unwrap_or(u32::MAX);
    }
    if !out_max_probes_per_second.is_null() {
        *out_max_probes_per_second = schedule.budget.max_probes_per_second;
    }
    for (name, local_ip, orig, eff, restricted, planned, dropped) in rows {
        callback(
            context,
            name.as_ptr(),
            local_ip.as_ptr(),
            orig,
            eff,
            restricted,
            planned,
            dropped,
        );
    }
    0
}

/// 同步逐条回传网络地址。字符串只在对应回调期间有效，不保留上下文。
/// 回调为空、接口读取失败或名称包含 NUL 时返回非零；失败前不产生回调。
///
/// # Safety
/// 非空回调与上下文必须在调用期间有效，回调不得保存字符串指针或跨 FFI 边界展开异常。
#[no_mangle]
pub unsafe extern "C" fn dropcat_network_addresses(
    callback: Option<extern "C" fn(*mut c_void, *const c_char, *const c_char, u8, u8)>,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else { return -1 };
    let Ok(addresses) = network_addresses() else {
        return -2;
    };
    let Ok(rows) = addresses
        .into_iter()
        .map(|item| {
            Ok((
                CString::new(item.interface_name)?,
                CString::new(item.address.to_string())?,
                item.prefix_length,
                u8::from(item.is_loopback),
            ))
        })
        .collect::<Result<Vec<_>, std::ffi::NulError>>()
    else {
        return -3;
    };
    for (name, address, prefix, loopback) in rows {
        callback(context, name.as_ptr(), address.as_ptr(), prefix, loopback);
    }
    0
}

/// 过滤明显不适合用于局域网直连交换的内部/虚拟接口名称。
pub fn is_excluded_exchange_interface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const EXCLUDED_PREFIXES: &[&str] = &[
        "lo",
        "awdl",
        "llw",
        "utun",
        "bridge",
        "gif",
        "stf",
        "ap",
        "anpi",
        "docker",
        "veth",
        "vmnet",
        "vboxnet",
    ];
    if EXCLUDED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    lower.contains("loopback")
        || lower.contains("vethernet (wsl)")
        || lower.contains("vethernet (default switch)")
}

/// 判断一个 IP 是否属于可跨网直连的公网单播 IPv6（GUA，2000::/3）。
/// 显式排除回环、未指定、多播、链路本地、ULA、IPv4 映射地址与文档保留网段（2001:db8::/32、3fff::/20）。
pub fn is_global_unicast_ipv6(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let seg = v6.segments();
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // RFC 3849 (2001:db8::/32) 与 RFC 9637 (3fff::/20) 文档保留网段
    if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000)
    {
        return false;
    }
    true
}

/// 校验一个 IP 是否属于可安全交换/探活的直连地址：
/// RFC 1918 IPv4、IPv4 链路本地、IPv6 ULA (fc00::/7) 或公网单播 IPv6 (2000::/3)。
/// 显式拒绝回环、未指定、多播、公网 IPv4、文档保留网段以及依赖远端 scope_id 的 IPv6 fe80:: 链路本地地址。
pub fn classify_exchangeable_ip(ip: IpAddr) -> Option<EndpointHint> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
            {
                return None;
            }
            if v4.is_private() {
                Some(EndpointHint::Lan)
            } else if v4.is_link_local() {
                Some(EndpointHint::LinkLocal)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return None;
            }
            // 允许 IPv6 ULA (fc00::/7) 与公网单播 IPv6 (2000::/3)，拒绝 fe80:: 链路本地地址。
            // 线上仍沿用 EndpointHint::Lan 以兼容旧版对端解码。
            if (v6.segments()[0] & 0xfe00) == 0xfc00 || is_global_unicast_ipv6(ip) {
                Some(EndpointHint::Lan)
            } else {
                None
            }
        }
    }
}

/// 收到对端交换的网口地址时，校验是否允许对其发起探活或重连（防 SSRF/回环注入）。
pub fn is_safe_probe_peer_ip(ip: IpAddr) -> bool {
    classify_exchangeable_ip(ip).is_some()
}

/// 从枚举的本机网口中筛选可交换给已配对设备的直连端点（局域网优先、IPv6 公网次之），去重并限制最多 16 条。
pub fn filter_exchangeable_endpoints(interfaces: &[NetworkAddress]) -> Vec<EndpointAddr> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::new();
    for iface in interfaces {
        if iface.is_loopback || is_excluded_exchange_interface(&iface.interface_name) {
            continue;
        }
        let Some(hint) = classify_exchangeable_ip(iface.address) else {
            continue;
        };
        if seen.insert(iface.address) {
            result.push(EndpointAddr {
                ip: iface.address,
                hint,
            });
        }
    }
    result.sort_by(|a, b| {
        let rank = |entry: &EndpointAddr| -> u8 {
            match (entry.ip.is_ipv4(), is_global_unicast_ipv6(entry.ip), entry.hint) {
                (true, _, EndpointHint::Lan) => 0,
                (false, false, EndpointHint::Lan) => 1,
                (false, true, EndpointHint::Lan) => 2,
                (true, _, EndpointHint::LinkLocal) => 3,
                _ => 4,
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.ip.cmp(&b.ip))
    });
    result.truncate(MAX_EXCHANGED_ENDPOINTS);
    result
}

/// 采集本机当前可用于交换的局域网网口地址列表。
pub fn collect_local_exchangeable_endpoints() -> Vec<EndpointAddr> {
    match network_addresses() {
        Ok(interfaces) => filter_exchangeable_endpoints(&interfaces),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(address: &str, prefix_length: u8) -> NetworkAddress {
        NetworkAddress {
            interface_name: "test0".into(),
            interface_index: Some(2),
            address: address.parse().unwrap(),
            prefix_length,
            is_loopback: false,
        }
    }

    #[test]
    fn scan_plan_restricts_large_subnet_and_omits_local_and_broadcast() {
        let plan = plan_ipv4_scan(&interface("10.4.7.23", 8)).unwrap().unwrap();
        assert_eq!(plan.original_prefix, 8);
        assert_eq!(plan.effective_prefix, 24);
        assert!(plan.restricted);
        assert_eq!(plan.candidates.len(), 253);
        assert_eq!(plan.candidates.first(), Some(&Ipv4Addr::new(10, 4, 7, 1)));
        assert_eq!(plan.candidates.last(), Some(&Ipv4Addr::new(10, 4, 7, 254)));
        assert!(!plan.candidates.contains(&Ipv4Addr::new(10, 4, 7, 23)));
        assert_eq!(plan.interface_index, Some(2));
    }

    #[test]
    fn scan_plan_handles_small_subnets_and_point_to_point() {
        let plan = plan_ipv4_scan(&interface("192.168.1.5", 30))
            .unwrap()
            .unwrap();
        assert!(!plan.restricted);
        assert_eq!(plan.candidates, vec![Ipv4Addr::new(192, 168, 1, 6)]);
        let point = plan_ipv4_scan(&interface("10.1.2.0", 31)).unwrap().unwrap();
        assert_eq!(point.candidates, vec![Ipv4Addr::new(10, 1, 2, 1)]);
        let host = plan_ipv4_scan(&interface("10.1.2.3", 32)).unwrap().unwrap();
        assert!(host.candidates.is_empty());
    }

    #[test]
    fn scan_plan_rejects_nonlocal_and_invalid_interfaces() {
        for address in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "8.8.8.8", "::1"] {
            assert!(plan_ipv4_scan(&interface(address, 24)).unwrap().is_none());
        }
        let mut loopback = interface("10.1.2.3", 24);
        loopback.is_loopback = true;
        assert!(plan_ipv4_scan(&loopback).unwrap().is_none());
        assert_eq!(
            plan_ipv4_scan(&interface("10.1.2.3", 33))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let link_local = plan_ipv4_scan(&interface("169.254.2.3", 16))
            .unwrap()
            .unwrap();
        assert!(link_local.restricted);
        assert_eq!(link_local.candidates.len(), 253);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn link_mac_parser_rejects_invalid_and_truncated_addresses() {
        let mut bytes = vec![0, 0, 0, 0, 6, 3, 6, 0, b'e', b'n', b'0', 1, 2, 3, 4, 5, 6];
        assert_eq!(parse_link_mac(&bytes), Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(parse_link_mac(&bytes[..16]), None);
        bytes[6] = 5;
        assert_eq!(parse_link_mac(&bytes), None);
        bytes[6] = 6;
        bytes[4] = 24;
        assert_eq!(parse_link_mac(&bytes), None);
        bytes[4] = 6;
        bytes[11..].fill(0);
        assert_eq!(parse_link_mac(&bytes), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_interfaces_keep_missing_addresses() {
        let interfaces = network_macs().expect("无法读取接口");
        assert!(interfaces
            .iter()
            .all(|item| !item.interface_name.is_empty()));
        assert!(interfaces.iter().all(|item| item.mac != Some([0; 6])));
        assert_eq!(
            unsafe { dropcat_network_macs(None, std::ptr::null_mut()) },
            -1
        );
    }

    #[test]
    fn hostname_callback_copies_a_nonempty_value() {
        extern "C" fn capture(context: *mut c_void, name: *const c_char) {
            let output = unsafe { &mut *(context as *mut Option<String>) };
            *output = Some(
                unsafe { std::ffi::CStr::from_ptr(name) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        let mut name: Option<String> = None;
        let result = unsafe {
            dropcat_system_hostname(Some(capture), (&mut name as *mut Option<String>).cast())
        };
        #[cfg(any(target_os = "macos", windows))]
        {
            assert_eq!(result, 0);
            assert!(!name.unwrap().is_empty());
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            assert_eq!(result, -2);
            assert!(name.is_none());
        }
        assert_eq!(
            unsafe { dropcat_system_hostname(None, std::ptr::null_mut()) },
            -1
        );
    }

    #[test]
    fn ffi_reports_addresses_and_rejects_missing_callback() {
        extern "C" fn collect(
            context: *mut c_void,
            name: *const c_char,
            address: *const c_char,
            prefix: u8,
            loopback: u8,
        ) {
            // 指针只在本次同步回调中有效，立即复制字符串。
            let rows = unsafe { &mut *(context as *mut Vec<(String, String, u8, u8)>) };
            let name = unsafe { std::ffi::CStr::from_ptr(name) }
                .to_string_lossy()
                .into_owned();
            let address = unsafe { std::ffi::CStr::from_ptr(address) }
                .to_string_lossy()
                .into_owned();
            rows.push((name, address, prefix, loopback));
        }
        let mut rows: Vec<(String, String, u8, u8)> = Vec::new();
        assert_eq!(
            unsafe {
                dropcat_network_addresses(
                    Some(collect),
                    (&mut rows as *mut Vec<(String, String, u8, u8)>).cast(),
                )
            },
            0
        );
        for (name, address, prefix, loopback) in rows {
            assert!(!name.is_empty());
            let ip: IpAddr = address.parse().unwrap();
            assert!(prefix <= if ip.is_ipv4() { 32 } else { 128 });
            assert!(loopback <= 1);
        }
        assert_eq!(
            unsafe { dropcat_network_addresses(None, std::ptr::null_mut()) },
            -1
        );
    }

    #[test]
    fn enumerated_addresses_have_valid_prefix_lengths() {
        for interface in network_addresses().expect("无法读取本机网络接口") {
            assert!(!interface.interface_name.is_empty());
            assert!(interface.prefix_length <= if interface.address.is_ipv4() { 32 } else { 128 });
        }
    }

    #[test]
    fn discovery_scan_schedule_fairly_shares_global_budget_across_interfaces() {
        let mut nic_a = interface("192.168.10.2", 24);
        nic_a.interface_name = "en0".into();
        nic_a.interface_index = Some(4);

        let mut nic_b = interface("10.20.30.4", 8);
        nic_b.interface_name = "en1".into();
        nic_b.interface_index = Some(5);

        let public = interface("8.8.8.8", 24);
        let ipv6 = interface("fe80::1", 64);

        let budget = DiscoveryScanBudget {
            max_total_candidates: 20,
            max_per_interface: 253,
            max_concurrency: 8,
            max_probes_per_second: 32,
        };

        let schedule =
            build_discovery_scan_schedule(&[nic_a, nic_b, public, ipv6], &budget).unwrap();
        assert_eq!(schedule.skipped_interfaces, 2);
        assert_eq!(schedule.targets.len(), 20);
        assert!(schedule.truncated_by_global_budget);
        assert_eq!(schedule.interfaces.len(), 2);
        // 轮询公平分配：两张网卡各分得 10 个候选，各自保留正确的出口接口信息。
        assert_eq!(schedule.interfaces[0].planned_count, 10);
        assert_eq!(schedule.interfaces[0].dropped_by_budget, 243);
        assert!(!schedule.interfaces[0].subnet_restricted);
        assert_eq!(schedule.interfaces[1].planned_count, 10);
        assert_eq!(schedule.interfaces[1].dropped_by_budget, 243);
        assert!(schedule.interfaces[1].subnet_restricted);
        assert_eq!(schedule.targets[0].interface_name, "en0");
        assert_eq!(schedule.targets[0].interface_index, Some(4));
        assert_eq!(schedule.targets[1].interface_name, "en1");
        assert_eq!(schedule.targets[1].interface_index, Some(5));
    }

    #[test]
    fn discovery_scan_schedule_rejects_zero_rate_or_concurrency() {
        let bad = DiscoveryScanBudget {
            max_concurrency: 0,
            ..DiscoveryScanBudget::default()
        };
        assert!(build_discovery_scan_schedule(&[], &bad).is_err());

        let bad_rate = DiscoveryScanBudget {
            max_probes_per_second: 0,
            ..DiscoveryScanBudget::default()
        };
        assert!(build_discovery_scan_schedule(&[], &bad_rate).is_err());
    }

    #[test]
    fn exchangeable_endpoints_filter_excludes_loopback_public_and_virtual_interfaces() {
        let make = |name: &str, ip: &str, loopback: bool| NetworkAddress {
            interface_name: name.into(),
            interface_index: Some(1),
            address: ip.parse().unwrap(),
            prefix_length: 24,
            is_loopback: loopback,
        };
        let inputs = vec![
            make("lo0", "127.0.0.1", true),
            make("en0", "127.0.0.1", false),
            make("en0", "0.0.0.0", false),
            make("en0", "8.8.8.8", false),
            make("en0", "192.168.1.25", false),
            make("en0", "192.168.1.25", false), // duplicate
            make("en1", "10.0.0.12", false),
            make("en2", "169.254.12.34", false),
            make("en0", "fd12:3456:789a::5", false),
            make("en0", "fe80::1", false),
            make("en0", "2001:db8::1", false),
            make("en0", "240e:390::42", false),
            make("awdl0", "192.168.99.2", false),
            make("llw0", "192.168.99.3", false),
            make("utun3", "10.8.0.2", false),
            make("bridge100", "192.168.64.1", false),
            make("docker0", "172.17.0.1", false),
            make("vEthernet (WSL)", "172.22.0.1", false),
        ];
        let filtered = filter_exchangeable_endpoints(&inputs);
        assert_eq!(
            filtered,
            vec![
                EndpointAddr {
                    ip: "10.0.0.12".parse().unwrap(),
                    hint: EndpointHint::Lan,
                },
                EndpointAddr {
                    ip: "192.168.1.25".parse().unwrap(),
                    hint: EndpointHint::Lan,
                },
                EndpointAddr {
                    ip: "fd12:3456:789a::5".parse().unwrap(),
                    hint: EndpointHint::Lan,
                },
                EndpointAddr {
                    ip: "240e:390::42".parse().unwrap(),
                    hint: EndpointHint::Lan,
                },
                EndpointAddr {
                    ip: "169.254.12.34".parse().unwrap(),
                    hint: EndpointHint::LinkLocal,
                },
            ]
        );

        assert!(is_safe_probe_peer_ip("192.168.1.1".parse().unwrap()));
        assert!(is_safe_probe_peer_ip("172.16.5.4".parse().unwrap()));
        assert!(is_safe_probe_peer_ip("169.254.1.2".parse().unwrap()));
        assert!(is_safe_probe_peer_ip("fd00::1".parse().unwrap()));
        assert!(is_safe_probe_peer_ip("240e:390::42".parse().unwrap()));
        assert!(is_safe_probe_peer_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(is_global_unicast_ipv6("240e:390::42".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fd00::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("2001:db8::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("3fff::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::ffff:192.168.1.1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("::1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("fe80::1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_safe_probe_peer_ip("3fff::1".parse().unwrap()));
    }

    #[test]
    fn exchangeable_endpoints_truncates_at_max_limit() {
        let inputs: Vec<NetworkAddress> = (1..=25u8)
            .map(|idx| NetworkAddress {
                interface_name: format!("en{idx}"),
                interface_index: Some(u32::from(idx)),
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 10, idx)),
                prefix_length: 24,
                is_loopback: false,
            })
            .collect();
        let filtered = filter_exchangeable_endpoints(&inputs);
        assert_eq!(filtered.len(), MAX_EXCHANGED_ENDPOINTS);
    }

    #[test]
    fn ffi_discovery_scan_plan_reports_summary_and_rejects_null_callback() {
        extern "C" fn capture(
            context: *mut c_void,
            name: *const c_char,
            local_ip: *const c_char,
            orig: u8,
            eff: u8,
            restricted: u8,
            planned: u32,
            dropped: u32,
        ) {
            let rows =
                unsafe { &mut *(context as *mut Vec<(String, String, u8, u8, u8, u32, u32)>) };
            let name = unsafe { std::ffi::CStr::from_ptr(name) }
                .to_string_lossy()
                .into_owned();
            let ip = unsafe { std::ffi::CStr::from_ptr(local_ip) }
                .to_string_lossy()
                .into_owned();
            rows.push((name, ip, orig, eff, restricted, planned, dropped));
        }

        let mut rows: Vec<(String, String, u8, u8, u8, u32, u32)> = Vec::new();
        let mut total = 0u32;
        let mut skipped = 0u32;
        let mut concurrency = 0u32;
        let mut rate = 0u32;
        let code = unsafe {
            dropcat_discovery_scan_plan(
                Some(capture),
                (&mut rows as *mut Vec<_>).cast(),
                &mut total,
                &mut skipped,
                &mut concurrency,
                &mut rate,
            )
        };
        assert_eq!(code, 0);
        assert_eq!(concurrency, 16);
        assert_eq!(rate, 64);
        assert_eq!(
            rows.iter().map(|r| r.5).sum::<u32>(),
            total
        );
        assert_eq!(
            unsafe {
                dropcat_discovery_scan_plan(
                    None,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            -1
        );
    }
}
