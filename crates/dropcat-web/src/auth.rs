use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::backend::random_hex;

pub const SESSION_COOKIE_NAME: &str = "dropcat_web_sid";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(30);

struct BootstrapEntry {
    expires_at: Instant,
}

/// In-memory single-process authentication store:
/// - Short-lived one-time bootstrap tokens for browser launch
/// - Per-run HttpOnly session cookies, invalidated on server stop/restart or manual revoke
pub struct AuthState {
    bootstrap_tokens: Mutex<HashMap<String, BootstrapEntry>>,
    sessions: Mutex<HashSet<String>>,
    revocation_epoch: AtomicU64,
}

impl AuthState {
    pub fn new() -> Self {
        Self {
            bootstrap_tokens: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashSet::new()),
            revocation_epoch: AtomicU64::new(1),
        }
    }

    pub fn issue_bootstrap_token(&self) -> Result<String, String> {
        let token = random_hex(32).map_err(|e| e.message)?;
        let now = Instant::now();
        let mut guard = self
            .bootstrap_tokens
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        guard.retain(|_, entry| entry.expires_at > now);
        guard.insert(
            token.clone(),
            BootstrapEntry {
                expires_at: now + BOOTSTRAP_TTL,
            },
        );
        Ok(token)
    }

    /// Consumes a valid one-time bootstrap token and returns a new session ID.
    pub fn exchange_bootstrap_token(&self, token: &str) -> Result<String, String> {
        let trimmed = token.trim();
        if trimmed.len() < 32 {
            return Err("启动凭据无效或已过期，请从抛猫客户端或 CLI 重新打开。".into());
        }
        let now = Instant::now();
        let valid = {
            let mut guard = self
                .bootstrap_tokens
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.retain(|_, entry| entry.expires_at > now);
            guard
                .remove(trimmed)
                .is_some_and(|entry| entry.expires_at > now)
        };
        if !valid {
            return Err("启动凭据无效或已过期，请从抛猫客户端或 CLI 重新打开。".into());
        }
        let session_id = random_hex(32).map_err(|e| e.message)?;
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        sessions.insert(session_id.clone());
        Ok(session_id)
    }

    pub fn validate_session(&self, session_id: &str) -> bool {
        if session_id.is_empty() {
            return false;
        }
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .contains(session_id)
    }

    pub fn remove_session(&self, session_id: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(session_id);
    }

    pub fn revoke_all_sessions(&self) {
        self.bootstrap_tokens
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        self.sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
    }

    pub fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch.load(Ordering::Acquire)
    }
}

impl Default for AuthState {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates HTTP `Host` header strictly against loopback and the active port
/// to defeat DNS rebinding.
pub fn validate_host(host: Option<&str>, active_port: u16) -> bool {
    let Some(raw) = host.map(str::trim) else {
        return false;
    };
    let expected_ip = format!("127.0.0.1:{active_port}");
    let expected_localhost = format!("localhost:{active_port}");
    let expected_v6 = format!("[::1]:{active_port}");
    raw.eq_ignore_ascii_case(&expected_ip)
        || raw.eq_ignore_ascii_case(&expected_localhost)
        || raw.eq_ignore_ascii_case(&expected_v6)
}

/// Validates `Origin` header strictly against the exact same scheme and loopback host:port
/// to defeat Cross-Site WebSocket Hijacking (CSWSH) and CSRF.
pub fn validate_origin(origin: Option<&str>, host: Option<&str>, active_port: u16, tls: bool) -> bool {
    let Some(raw_origin) = origin.map(str::trim) else {
        return false;
    };
    let Some(raw_host) = host.map(str::trim) else {
        return false;
    };
    if !validate_host(Some(raw_host), active_port) {
        return false;
    }
    let scheme = if tls { "https" } else { "http" };
    let expected = format!("{scheme}://{raw_host}");
    raw_origin.eq_ignore_ascii_case(&expected)
}

pub fn extract_session_cookie(cookie_header: Option<&str>) -> Option<String> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((name, value)) = trimmed.split_once('=') {
            if name.trim() == SESSION_COOKIE_NAME {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(session_id: &str, tls: bool) -> String {
    if tls {
        format!(
            "{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Secure; Path=/"
        )
    } else {
        format!("{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/")
    }
}

pub fn build_clear_session_cookie(tls: bool) -> String {
    if tls {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}
