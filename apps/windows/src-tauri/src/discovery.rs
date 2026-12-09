use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use dropcat_core::diag_log::{log_info, log_warn};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Serialize;

const SERVICE_TYPE: &str = "_dropcat._tcp.local.";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DiscoveredCandidateDto {
    pub id: String,
    pub display_name: String,
    pub interface_description: String,
    pub address: String,
    pub port: u16,
    pub source: String,
    /// mDNS TXT 中的 16 位设备 ID 前缀，用于与 Relay 配对候选去重。
    pub device_id_prefix: Option<String>,
}

/// 枚举本机全部网口 IP（含回环与非回环 IPv4/IPv6），用于彻底过滤本机在多网口上的 mDNS 自发现与手动自连。
pub fn collect_local_ips() -> HashSet<String> {
    let mut ips = HashSet::new();
    ips.insert("127.0.0.1".to_owned());
    ips.insert("::1".to_owned());
    ips.insert("0.0.0.0".to_owned());
    ips.insert("::".to_owned());
    if let Ok(addrs) = dropcat_core::network_info::network_addresses() {
        for addr in addrs {
            ips.insert(normalize_ip(&addr.address.to_string()));
        }
    }
    ips
}

pub fn normalize_ip(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed.split('%').next().unwrap_or(&trimmed).to_owned()
}

pub fn is_loopback_or_unspecified(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

/// 多网口本机自发现判定：只要 TXT 标识匹配本机，或解析出的任一网口地址与本机任意网口 IP + 监听端口重合，即判定为本机。
#[allow(clippy::too_many_arguments)]
pub fn is_self_service(
    resolved_ips: &[IpAddr],
    resolved_port: u16,
    txt_inst: Option<&str>,
    txt_did: Option<&str>,
    local_ips: &HashSet<String>,
    local_port: u16,
    local_inst: &str,
    local_did_prefix: Option<&str>,
) -> bool {
    if let Some(inst) = txt_inst {
        if !local_inst.is_empty() && inst.trim() == local_inst {
            return true;
        }
    }
    if let (Some(did), Some(local_did)) = (txt_did, local_did_prefix) {
        if !local_did.is_empty() && did.trim() == local_did {
            return true;
        }
    }
    if local_port > 0 && resolved_port == local_port {
        for ip in resolved_ips {
            let norm = normalize_ip(&ip.to_string());
            if ip.is_loopback() || ip.is_unspecified() || local_ips.contains(&norm) {
                return true;
            }
        }
    }
    false
}

/// 按与 macOS 相同的优先级挑选最佳连接地址：非回环非链路本地 IPv4 > 链路本地 IPv4 > 非链路本地 IPv6 > 链路本地 IPv6。
pub fn select_best_ip(ips: &[IpAddr]) -> Option<IpAddr> {
    let mut pref_v4 = None;
    let mut ll_v4 = None;
    let mut pref_v6 = None;
    let mut ll_v6 = None;

    for &ip in ips {
        if is_loopback_or_unspecified(&ip) {
            continue;
        }
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_link_local() {
                    ll_v4.get_or_insert(ip);
                } else {
                    pref_v4.get_or_insert(ip);
                }
            }
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    ll_v6.get_or_insert(ip);
                } else {
                    pref_v6.get_or_insert(ip);
                }
            }
        }
    }
    pref_v4.or(ll_v4).or(pref_v6).or(ll_v6)
}

struct ActiveDiscoverySession {
    daemon: ServiceDaemon,
    fullname: Option<String>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

/// 仅在配对模式有效期内运行的 mDNS/DNS-SD 广播与发现管理器（与 macOS Bonjour `_dropcat._tcp.local.` 互通）。
pub struct LanDiscoveryManager {
    session: Mutex<Option<ActiveDiscoverySession>>,
    candidates: Arc<Mutex<HashMap<String, DiscoveredCandidateDto>>>,
}

impl Default for LanDiscoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LanDiscoveryManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            candidates: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn start(
        &self,
        display_name: &str,
        listen_port: u16,
        instance_token: String,
        device_id_prefix: Option<String>,
    ) {
        self.stop();
        log_local_addresses_for_diagnosis();
        let Ok(daemon) = ServiceDaemon::new() else {
            log_warn(
                "mdns",
                "无法创建 mDNS/DNS-SD 守护实例，可改用手动 IP/端口连接",
            );
            return;
        };

        let clean_name = sanitize_service_name(display_name);
        let host_label = dropcat_core::network_info::system_hostname()
            .unwrap_or_else(|_| "dropcat-win".into())
            .trim()
            .trim_end_matches('.')
            .to_owned();
        let host_name = if host_label.ends_with(".local") {
            format!("{host_label}.")
        } else {
            format!("{host_label}.local.")
        };

        let mut props: Vec<(&str, String)> = vec![("inst", instance_token.clone())];
        if let Some(ref did) = device_id_prefix {
            props.push(("did", did.clone()));
        }
        if let Some(addrs) = routable_addresses_txt() {
            props.push(("addrs", addrs));
        }
        let prop_refs: Vec<(&str, &str)> = props.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let mut registered_fullname = None;
        if listen_port > 0 {
            if let Ok(info) = ServiceInfo::new(
                SERVICE_TYPE,
                &clean_name,
                &host_name,
                "",
                listen_port,
                prop_refs.as_slice(),
            ) {
                let info = info.enable_addr_auto();
                let fullname = info.get_fullname().to_owned();
                if daemon.register(info).is_ok() {
                    registered_fullname = Some(fullname);
                    log_info(
                        "mdns",
                        format!("配对模式已开启 mDNS 广播：name={clean_name}, port={listen_port}"),
                    );
                }
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker = match daemon.browse(SERVICE_TYPE) {
            Ok(receiver) => {
                let candidates_map = Arc::clone(&self.candidates);
                let stop_clone = Arc::clone(&stop_flag);
                let local_did = device_id_prefix;
                let local_inst = instance_token;
                thread::Builder::new()
                    .name("dropcat-win-mdns".into())
                    .spawn(move || {
                        while !stop_clone.load(Ordering::SeqCst) {
                            match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                                Ok(ServiceEvent::ServiceResolved(info)) => {
                                    let mut ips: Vec<IpAddr> = info
                                        .get_addresses()
                                        .iter()
                                        .map(|a| a.to_ip_addr())
                                        .collect();
                                    // mDNS 的 A/AAAA 记录按网口过滤，跨网段时本机只能看到对端该网口的地址；
                                    // TXT 中的 addrs 列出对端所有可路由地址，用于补齐跨网段配对。
                                    if let Some(extra) = info.get_property_val_str("addrs") {
                                        for item in extra.split(',') {
                                            if let Ok(ip) = item.trim().parse::<IpAddr>() {
                                                if !ips.contains(&ip) {
                                                    ips.push(ip);
                                                }
                                            }
                                        }
                                    }
                                    let port = info.get_port();
                                    let txt_inst = info.get_property_val_str("inst");
                                    let txt_did = info.get_property_val_str("did");
                                    let local_ips = collect_local_ips();
                                    if is_self_service(
                                        &ips,
                                        port,
                                        txt_inst,
                                        txt_did,
                                        &local_ips,
                                        listen_port,
                                        &local_inst,
                                        local_did.as_deref(),
                                    ) {
                                        continue;
                                    }
                                    let Some(best_ip) = select_best_ip(&ips) else {
                                        continue;
                                    };
                                    let fullname = info.get_fullname().to_owned();
                                    let short_name = fullname
                                        .strip_suffix(&format!(".{SERVICE_TYPE}"))
                                        .unwrap_or(&fullname)
                                        .to_owned();
                                    if let Ok(mut map) = candidates_map.lock() {
                                        map.insert(
                                            fullname.clone(),
                                            DiscoveredCandidateDto {
                                                id: fullname,
                                                display_name: short_name,
                                                interface_description: "局域网 mDNS".into(),
                                                address: best_ip.to_string(),
                                                port,
                                                source: "mDNS/DNS-SD".into(),
                                                device_id_prefix: txt_did
                                                    .map(|did| did.trim().to_ascii_lowercase())
                                                    .filter(|did| !did.is_empty()),
                                            },
                                        );
                                    }
                                }
                                Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                                    if let Ok(mut map) = candidates_map.lock() {
                                        map.remove(&fullname);
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    if receiver.is_disconnected() {
                                        break;
                                    }
                                }
                            }
                        }
                    })
                    .ok()
            }
            Err(_) => {
                log_warn("mdns", "启动 mDNS 局域网发现失败，可改用手动 IP/端口连接");
                None
            }
        };

        if let Ok(mut guard) = self.session.lock() {
            *guard = Some(ActiveDiscoverySession {
                daemon,
                fullname: registered_fullname,
                stop_flag,
                worker,
            });
        }
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.session.lock() {
            if let Some(mut active) = guard.take() {
                active.stop_flag.store(true, Ordering::SeqCst);
                if let Some(fullname) = active.fullname.take() {
                    let _ = active.daemon.unregister(&fullname);
                }
                let _ = active.daemon.stop_browse(SERVICE_TYPE);
                let _ = active.daemon.shutdown();
                if let Some(worker) = active.worker.take() {
                    let _ = worker.join();
                }
            }
        }
        if let Ok(mut map) = self.candidates.lock() {
            map.clear();
        }
    }

    pub fn candidates(&self) -> Vec<DiscoveredCandidateDto> {
        let Ok(map) = self.candidates.lock() else {
            return Vec::new();
        };
        let mut items: Vec<_> = map.values().cloned().collect();
        items.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        items
    }
}

impl Drop for LanDiscoveryManager {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 记录配对模式开启时本机网口地址：仅存在链路本地地址时，局域网侧通常无法连接本机，便于定位配对失败原因。
fn log_local_addresses_for_diagnosis() {
    let Ok(addrs) = dropcat_core::network_info::network_addresses() else {
        return;
    };
    let summary = addrs
        .iter()
        .filter(|addr| !addr.is_loopback)
        .map(|addr| {
            format!(
                "{}({}/{})",
                addr.interface_name, addr.address, addr.prefix_length
            )
        })
        .collect::<Vec<_>>();
    log_info(
        "mdns",
        format!(
            "配对模式开启时本机网口地址：{}",
            if summary.is_empty() {
                "无".to_owned()
            } else {
                summary.join(", ")
            }
        ),
    );
    let has_routable_ipv4 = addrs.iter().any(|addr| match addr.address {
        IpAddr::V4(v4) => !addr.is_loopback && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(_) => false,
    });
    if !has_routable_ipv4 {
        log_warn(
            "mdns",
            "本机没有可路由的局域网 IPv4 地址（仅有链路本地地址或 IPv6），其他设备可能无法通过局域网连接本机；请检查网卡是否已获取 IP",
        );
    }
}

/// 汇总本机可路由（非回环、非链路本地）地址，写入 mDNS TXT 的 `addrs`，
/// 让其他网段的设备也能发现本机可连接的地址；TXT 单项上限 255 字节，超出时截断。
fn routable_addresses_txt() -> Option<String> {
    let addrs = dropcat_core::network_info::network_addresses().ok()?;
    let mut out = String::new();
    for addr in addrs {
        if addr.is_loopback {
            continue;
        }
        let usable = match addr.address {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_unspecified() && !v4.is_multicast(),
            IpAddr::V6(v6) => {
                (v6.segments()[0] & 0xffc0) != 0xfe80 && !v6.is_unspecified() && !v6.is_multicast()
            }
        };
        if !usable {
            continue;
        }
        let text = addr.address.to_string();
        if out.len() + text.len() + 1 > 250 {
            break;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&text);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn sanitize_service_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "抛猫".into();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() + ch.len_utf8() > 63 {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "抛猫".into()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn filters_self_across_all_local_interfaces_and_tokens() {
        let mut local_ips = HashSet::new();
        local_ips.insert("127.0.0.1".into());
        local_ips.insert("192.168.10.22".into());
        local_ips.insert("10.0.8.5".into());
        local_ips.insert("fe80::42".into());

        // 即使 TXT 缺失，匹配任意非回环网口 IP + 监听端口必须判为本机过滤
        assert!(is_self_service(
            &[IpAddr::V4(Ipv4Addr::new(10, 0, 8, 5))],
            47890,
            None,
            None,
            &local_ips,
            47890,
            "tokA",
            Some("didA"),
        ));
        assert!(is_self_service(
            &[IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42))],
            47890,
            None,
            None,
            &local_ips,
            47890,
            "tokA",
            Some("didA"),
        ));
        // TXT did 匹配本机同样过滤
        assert!(is_self_service(
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 10, 99))],
            47891,
            None,
            Some("didA"),
            &local_ips,
            47890,
            "tokA",
            Some("didA"),
        ));
        // 远端设备不误过滤
        assert!(!is_self_service(
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 10, 88))],
            47890,
            Some("tokB"),
            Some("didB"),
            &local_ips,
            47890,
            "tokA",
            Some("didA"),
        ));
    }

    #[test]
    fn select_best_ip_prefers_non_loopback_ipv4() {
        let ips = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        ];
        assert_eq!(
            select_best_ip(&ips),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
        );
    }
}
