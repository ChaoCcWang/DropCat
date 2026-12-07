use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8443";
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_TTL_SECS: u64 = 90;
pub const DEFAULT_HELLO_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_CONNECTIONS_TOTAL: usize = 1000;
pub const DEFAULT_MAX_CONNECTIONS_PER_TOKEN: usize = 64;
pub const DEFAULT_MAX_SESSIONS_PER_DEVICE: usize = 4;
pub const DEFAULT_SESSION_BUDGET_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_DAILY_BUDGET_BYTES_PER_DEVICE: u64 = 512 * 1024 * 1024;
pub const DEFAULT_DAILY_BUDGET_BYTES_PER_TOKEN: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_BYTES_PER_SEC_PER_TOKEN: u64 = 10 * 1024 * 1024;
pub const DEFAULT_SESSION_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    pub listen_addr: String,
    pub tokens: Vec<String>,
    pub heartbeat_interval_secs: u64,
    pub ttl_secs: u64,
    pub hello_timeout_secs: u64,
    pub max_connections_total: usize,
    pub max_connections_per_token: usize,
    pub max_sessions_per_device: usize,
    pub session_budget_bytes: u64,
    pub daily_budget_bytes_per_device: u64,
    pub daily_budget_bytes_per_token: u64,
    pub max_bytes_per_sec_per_token: u64,
    pub session_handshake_timeout_secs: u64,
    pub expose_observed_ip: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR.to_string(),
            tokens: Vec::new(),
            heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
            ttl_secs: DEFAULT_TTL_SECS,
            hello_timeout_secs: DEFAULT_HELLO_TIMEOUT_SECS,
            max_connections_total: DEFAULT_MAX_CONNECTIONS_TOTAL,
            max_connections_per_token: DEFAULT_MAX_CONNECTIONS_PER_TOKEN,
            max_sessions_per_device: DEFAULT_MAX_SESSIONS_PER_DEVICE,
            session_budget_bytes: DEFAULT_SESSION_BUDGET_BYTES,
            daily_budget_bytes_per_device: DEFAULT_DAILY_BUDGET_BYTES_PER_DEVICE,
            daily_budget_bytes_per_token: DEFAULT_DAILY_BUDGET_BYTES_PER_TOKEN,
            max_bytes_per_sec_per_token: DEFAULT_MAX_BYTES_PER_SEC_PER_TOKEN,
            session_handshake_timeout_secs: DEFAULT_SESSION_HANDSHAKE_TIMEOUT_SECS,
            expose_observed_ip: false,
        }
    }
}

/// 严禁在 Debug 日志中输出明文令牌。
impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("listen_addr", &self.listen_addr)
            .field("token_count", &self.tokens.len())
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("ttl_secs", &self.ttl_secs)
            .field("hello_timeout_secs", &self.hello_timeout_secs)
            .field("max_connections_total", &self.max_connections_total)
            .field("max_connections_per_token", &self.max_connections_per_token)
            .field("max_sessions_per_device", &self.max_sessions_per_device)
            .field("session_budget_bytes", &self.session_budget_bytes)
            .field(
                "daily_budget_bytes_per_device",
                &self.daily_budget_bytes_per_device,
            )
            .field(
                "daily_budget_bytes_per_token",
                &self.daily_budget_bytes_per_token,
            )
            .field(
                "max_bytes_per_sec_per_token",
                &self.max_bytes_per_sec_per_token,
            )
            .field("expose_observed_ip", &self.expose_observed_ip)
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
        if self.tokens.is_empty() {
            return Err("at least one access token must be configured".to_string());
        }
        if self.tokens.iter().any(|t| t.trim().is_empty()) {
            return Err("access token must not be empty".to_string());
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
        if self.max_connections_per_token == 0 {
            return Err("max_connections_per_token must be > 0".to_string());
        }
        if self.max_sessions_per_device == 0 {
            return Err("max_sessions_per_device must be > 0".to_string());
        }
        if self.max_bytes_per_sec_per_token == 0 {
            return Err("max_bytes_per_sec_per_token must be > 0".to_string());
        }
        Ok(())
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
    fn debug_output_never_leaks_plaintext_tokens() {
        let cfg = RelayConfig {
            tokens: vec!["super-secret-relay-token-999".to_string()],
            ..RelayConfig::default()
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-relay-token-999"));
        assert!(rendered.contains("token_count: 1"));
    }

    #[test]
    fn parses_toml_and_rejects_invalid_configs() {
        let parsed = RelayConfig::from_toml_str(
            r#"
listen_addr = "127.0.0.1:9443"
tokens = ["tok-1", "tok-2"]
heartbeat_interval_secs = 20
ttl_secs = 60
max_connections_total = 500
max_connections_per_token = 32
"#,
        )
        .unwrap();
        assert_eq!(parsed.listen_addr, "127.0.0.1:9443");
        assert_eq!(parsed.tokens.len(), 2);

        assert!(RelayConfig::from_toml_str("tokens = []").is_err());
        assert!(
            RelayConfig::from_toml_str("tokens = [\"ok\"]\nheartbeat_interval_secs = 60\nttl_secs = 30").is_err()
        );
    }
}
