use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use dropcat_relay_proto::{
    DEFAULT_PAIRING_OFFER_MIN_INTERVAL_MS, DEFAULT_PAIRING_SESSION_MAX_BYTES,
};

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8443";
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_TTL_SECS: u64 = 90;
pub const DEFAULT_HELLO_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_CONNECTIONS_TOTAL: usize = 1000;
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 64;
pub const DEFAULT_MAX_SESSIONS_PER_DEVICE: usize = 4;
pub const DEFAULT_SESSION_BUDGET_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_DAILY_BUDGET_BYTES_PER_DEVICE: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_BYTES_PER_SEC_PER_DEVICE: u64 = 50 * 1024 * 1024;
pub const DEFAULT_SESSION_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_PAIRING_SESSIONS_PER_DEVICE: usize = 2;

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    pub listen_addr: String,
    pub heartbeat_interval_secs: u64,
    pub ttl_secs: u64,
    pub hello_timeout_secs: u64,
    pub max_connections_total: usize,
    pub max_connections_per_ip: usize,
    pub max_sessions_per_device: usize,
    pub session_budget_bytes: u64,
    pub daily_budget_bytes_per_device: u64,
    pub max_bytes_per_sec_per_device: u64,
    pub session_handshake_timeout_secs: u64,
    pub expose_observed_ip: bool,
    /// 每台设备同时进行的配对数据会话上限。
    pub max_pairing_sessions_per_device: usize,
    /// 单个配对数据会话允许转发的字节上限（仅 TLS/SAS 握手流量）。
    pub pairing_session_max_bytes: u64,
    /// 同一设备两次配对会话发起之间的最小间隔（毫秒）。
    pub pairing_offer_min_interval_ms: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR.to_string(),
            heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
            ttl_secs: DEFAULT_TTL_SECS,
            hello_timeout_secs: DEFAULT_HELLO_TIMEOUT_SECS,
            max_connections_total: DEFAULT_MAX_CONNECTIONS_TOTAL,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            max_sessions_per_device: DEFAULT_MAX_SESSIONS_PER_DEVICE,
            session_budget_bytes: DEFAULT_SESSION_BUDGET_BYTES,
            daily_budget_bytes_per_device: DEFAULT_DAILY_BUDGET_BYTES_PER_DEVICE,
            max_bytes_per_sec_per_device: DEFAULT_MAX_BYTES_PER_SEC_PER_DEVICE,
            session_handshake_timeout_secs: DEFAULT_SESSION_HANDSHAKE_TIMEOUT_SECS,
            expose_observed_ip: false,
            max_pairing_sessions_per_device: DEFAULT_MAX_PAIRING_SESSIONS_PER_DEVICE,
            pairing_session_max_bytes: DEFAULT_PAIRING_SESSION_MAX_BYTES,
            pairing_offer_min_interval_ms: DEFAULT_PAIRING_OFFER_MIN_INTERVAL_MS,
        }
    }
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("listen_addr", &self.listen_addr)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("ttl_secs", &self.ttl_secs)
            .field("hello_timeout_secs", &self.hello_timeout_secs)
            .field("max_connections_total", &self.max_connections_total)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("max_sessions_per_device", &self.max_sessions_per_device)
            .field("session_budget_bytes", &self.session_budget_bytes)
            .field(
                "daily_budget_bytes_per_device",
                &self.daily_budget_bytes_per_device,
            )
            .field(
                "max_bytes_per_sec_per_device",
                &self.max_bytes_per_sec_per_device,
            )
            .field("expose_observed_ip", &self.expose_observed_ip)
            .field(
                "max_pairing_sessions_per_device",
                &self.max_pairing_sessions_per_device,
            )
            .field("pairing_session_max_bytes", &self.pairing_session_max_bytes)
            .field(
                "pairing_offer_min_interval_ms",
                &self.pairing_offer_min_interval_ms,
            )
            .finish()
    }
}

impl RelayConfig {
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(raw).map_err(|e| format!("invalid relay config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.listen_addr.trim().is_empty() {
            return Err("listen_addr must not be empty".to_string());
        }
        if self.heartbeat_interval_secs == 0 {
            return Err("heartbeat_interval_secs must be > 0".to_string());
        }
        if self.ttl_secs < self.heartbeat_interval_secs {
            return Err("ttl_secs must be >= heartbeat_interval_secs".to_string());
        }
        if self.hello_timeout_secs == 0 {
            return Err("hello_timeout_secs must be > 0".to_string());
        }
        if self.max_connections_total == 0 {
            return Err("max_connections_total must be > 0".to_string());
        }
        if self.max_connections_per_ip == 0 {
            return Err("max_connections_per_ip must be > 0".to_string());
        }
        if self.max_sessions_per_device == 0 {
            return Err("max_sessions_per_device must be > 0".to_string());
        }
        if self.max_bytes_per_sec_per_device == 0 {
            return Err("max_bytes_per_sec_per_device must be > 0".to_string());
        }
        if self.max_pairing_sessions_per_device == 0 {
            return Err("max_pairing_sessions_per_device must be > 0".to_string());
        }
        if self.pairing_session_max_bytes == 0 {
            return Err("pairing_session_max_bytes must be > 0".to_string());
        }
        Ok(())
    }

    pub fn pairing_offer_min_interval(&self) -> Duration {
        Duration::from_millis(self.pairing_offer_min_interval_ms)
    }

    pub fn ttl_duration(&self) -> Duration {
        Duration::from_secs(self.ttl_secs)
    }

    pub fn hello_timeout(&self) -> Duration {
        Duration::from_secs(self.hello_timeout_secs)
    }

    pub fn session_handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.session_handshake_timeout_secs.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_and_rejects_invalid_configs() {
        let parsed = RelayConfig::from_toml_str(
            r#"
listen_addr = "127.0.0.1:9443"
heartbeat_interval_secs = 20
ttl_secs = 60
max_connections_total = 500
max_connections_per_ip = 32
"#,
        )
        .unwrap();
        assert_eq!(parsed.listen_addr, "127.0.0.1:9443");
        assert_eq!(parsed.max_connections_per_ip, 32);

        assert!(
            RelayConfig::from_toml_str("heartbeat_interval_secs = 60\nttl_secs = 30").is_err()
        );
        assert!(RelayConfig::from_toml_str("max_connections_per_ip = 0").is_err());
    }

    #[test]
    fn defaults_match_documented_limits() {
        let cfg = RelayConfig::default();
        assert_eq!(cfg.max_connections_per_ip, 64);
        assert_eq!(cfg.daily_budget_bytes_per_device, 512 * 1024 * 1024);
        assert_eq!(cfg.session_budget_bytes, 256 * 1024 * 1024);
        assert_eq!(cfg.max_pairing_sessions_per_device, 2);
        assert_eq!(cfg.pairing_session_max_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.pairing_offer_min_interval_ms, 5_000);
        assert_eq!(
            cfg.pairing_offer_min_interval(),
            Duration::from_millis(5_000)
        );
    }

    #[test]
    fn pairing_limits_are_configurable_and_validated() {
        let parsed = RelayConfig::from_toml_str(
            r#"
max_pairing_sessions_per_device = 3
pairing_session_max_bytes = 1048576
pairing_offer_min_interval_ms = 2500
"#,
        )
        .unwrap();
        assert_eq!(parsed.max_pairing_sessions_per_device, 3);
        assert_eq!(parsed.pairing_session_max_bytes, 1_048_576);
        assert_eq!(parsed.pairing_offer_min_interval_ms, 2_500);

        assert!(RelayConfig::from_toml_str("max_pairing_sessions_per_device = 0").is_err());
        assert!(RelayConfig::from_toml_str("pairing_session_max_bytes = 0").is_err());
    }
}
