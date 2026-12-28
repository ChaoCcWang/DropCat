use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use dropcat_core::diag_log::{log_info, log_warn};
use dropcat_core::runtime_controller::HostDiscoveredCandidate;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

const SERVICE_TYPE: &str = "_dropcat._tcp.local.";

fn collect_local_ips() -> HashSet<String> {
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

fn normalize_ip(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed.split('%').next().unwrap_or(&trimmed).to_owned()
}

fn is_loopback_or_unspecified(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

#[allow(clippy::too_many_arguments)]
fn is_self_service(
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

fn select_best_ip(ips: &[IpAddr]) -> Option<IpAddr> {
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

/// Pairing-window-only mDNS/DNS-SD advertiser & browser interoperable with
/// macOS Bonjour and Windows DropCat (`_dropcat._tcp.local.`).
pub struct RuntimeDiscoveryManager {
    session: Mutex<Option<ActiveDiscoverySession>>,
    candidates: Arc<Mutex<HashMap<String, HostDiscoveredCandidate>>>,
}

impl RuntimeDiscoveryManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            candidates: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn candidates(&self) -> Vec<HostDiscoveredCandidate> {
        let mut list: Vec<HostDiscoveredCandidate> = self
            .candidates
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| a.display_name.cmp(&b.display_name).then(a.id.cmp(&b.id)));
        list
    }

    pub fn start_pairing_window(
        &self,
        display_name: &str,
        listen_port: u16,
        local_device_id: Option<&str>,
        on_change: Arc<dyn Fn() + Send + Sync>,
    ) {
        self.stop();

        let Ok(daemon) = ServiceDaemon::new() else {
            log_warn("runtime-mdns", "无法初始化 mDNS 守护服务");
            return;
        };

        let local_ips = collect_local_ips();
        let local_did_prefix = local_device_id.map(|id| id.chars().take(16).collect::<String>());
        let instance_token = format!("dc-{}", std::process::id());
        let hostname = dropcat_core::network_info::system_hostname()
            .unwrap_or_else(|_| "dropcat".to_owned());
        let safe_host = format!(
            "{}.local.",
            hostname
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
        );
        let safe_host = if safe_host == ".local." {
            "dropcat.local.".to_owned()
        } else {
            safe_host
        };

        let mut props = HashMap::new();
        props.insert(
            "ver".to_owned(),
            format!(
                "{}.{}",
                dropcat_core::PROTOCOL_VERSION.major,
                dropcat_core::PROTOCOL_VERSION.minor
            ),
        );
        props.insert("inst".to_owned(), instance_token.clone());
        if let Some(prefix) = &local_did_prefix {
            props.insert("did".to_owned(), prefix.clone());
        }

        let service_name = display_name.trim();
        let service_name = if service_name.is_empty() {
            "DropCat"
        } else {
            service_name
        };

        let fullname = if listen_port > 0 {
            match ServiceInfo::new(
                SERVICE_TYPE,
                service_name,
                &safe_host,
                "",
                listen_port,
                Some(props),
            ) {
                Ok(info) => {
                    let info = info.enable_addr_auto();
                    let name = info.get_fullname().to_owned();
                    if let Err(err) = daemon.register(info) {
                        log_warn("runtime-mdns", format!("注册 mDNS 广播失败：{err}"));
                        None
                    } else {
                        log_info("runtime-mdns", format!("已开启配对模式 mDNS 广播：{name}"));
                        Some(name)
                    }
                }
                Err(err) => {
                    log_warn("runtime-mdns", format!("构造 mDNS ServiceInfo 失败：{err}"));
                    None
                }
            }
        } else {
            None
        };

        let receiver = match daemon.browse(SERVICE_TYPE) {
            Ok(rx) => rx,
            Err(err) => {
                log_warn("runtime-mdns", format!("开启 mDNS 浏览失败：{err}"));
                let _ = daemon.shutdown();
                return;
            }
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let candidates = Arc::clone(&self.candidates);
        let worker = thread::Builder::new()
            .name("dropcat-runtime-mdns".into())
            .spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    let Ok(event) = receiver.recv_timeout(std::time::Duration::from_millis(200))
                    else {
                        continue;
                    };
                    let mut changed = false;
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let resolved_ips: Vec<IpAddr> = info
                                .get_addresses()
                                .iter()
                                .map(|scoped| scoped.to_ip_addr())
                                .collect();
                            let port = info.get_port();
                            let txt_inst = info.get_property_val_str("inst");
                            let txt_did = info.get_property_val_str("did");
                            if is_self_service(
                                &resolved_ips,
                                port,
                                txt_inst,
                                txt_did,
                                &local_ips,
                                listen_port,
                                &instance_token,
                                local_did_prefix.as_deref(),
                            ) {
                                continue;
                            }
                            let Some(best_ip) = select_best_ip(&resolved_ips) else {
                                continue;
                            };
                            let fullname_key = info.get_fullname().to_owned();
                            let short_name = fullname_key
                                .strip_suffix(&format!(".{SERVICE_TYPE}"))
                                .unwrap_or(&fullname_key)
                                .to_owned();
                            let candidate = HostDiscoveredCandidate {
                                id: fullname_key.clone(),
                                display_name: short_name,
                                interface_description: "局域网 mDNS".to_owned(),
                                address: best_ip.to_string(),
                                port,
                                source: "mdns".to_owned(),
                                device_id_prefix: txt_did.map(str::to_owned),
                            };
                            if let Ok(mut guard) = candidates.lock() {
                                guard.insert(fullname_key, candidate);
                                changed = true;
                            }
                        }
                        ServiceEvent::ServiceRemoved(_, fullname_key) => {
                            if let Ok(mut guard) = candidates.lock() {
                                if guard.remove(&fullname_key).is_some() {
                                    changed = true;
                                }
                            }
                        }
                        _ => {}
                    }
                    if changed {
                        on_change();
                    }
                }
            })
            .ok();

        if let Ok(mut guard) = self.session.lock() {
            *guard = Some(ActiveDiscoverySession {
                daemon,
                fullname,
                stop_flag,
                worker,
            });
        }
    }

    pub fn stop(&self) {
        let active = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(mut session) = active {
            session.stop_flag.store(true, Ordering::SeqCst);
            if let Some(fullname) = session.fullname.take() {
                let _ = session.daemon.unregister(&fullname);
            }
            let _ = session.daemon.stop_browse(SERVICE_TYPE);
            let _ = session.daemon.shutdown();
            if let Some(worker) = session.worker.take() {
                let _ = worker.join();
            }
        }
        if let Ok(mut guard) = self.candidates.lock() {
            guard.clear();
        }
    }
}

impl Default for RuntimeDiscoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RuntimeDiscoveryManager {
    fn drop(&mut self) {
        self.stop();
    }
}
