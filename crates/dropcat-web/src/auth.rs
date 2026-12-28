use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::random_hex;

pub const SESSION_COOKIE_NAME: &str = "dropcat_web_sid";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(30);
const SESSIONS_FILE_NAME: &str = "web-sessions.json";
const SESSIONS_FILE_VERSION: u32 = 1;
const SESSION_SLIDING_TTL_SECS: u64 = 7 * 24 * 60 * 60;
const SESSION_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
const SESSION_RENEW_THRESHOLD_SECS: u64 = 60 * 60;
const MAX_PERSISTED_SESSIONS: usize = 64;

static PERSIST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct BootstrapEntry {
    expires_at: Instant,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionRecord {
    token_hash: String,
    created_at_secs: u64,
    expires_at_secs: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedSessionsFile {
    version: u32,
    sessions: Vec<SessionRecord>,
}

pub fn sessions_store_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SESSIONS_FILE_NAME)
}

/// Removes any persisted Web sessions on disk for `data_dir`.
/// Used when the user disables Web mode or explicitly revokes all sessions.
pub fn clear_persisted_sessions(data_dir: &Path) {
    let path = sessions_store_path(data_dir);
    let _ = fs::remove_file(path);
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hash_session_id(session_id: &str) -> String {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn load_sessions_from_disk(path: &Path, now_secs: u64) -> (HashMap<String, SessionRecord>, bool) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (HashMap::new(), false);
    };
    let Ok(parsed) = serde_json::from_str::<PersistedSessionsFile>(&raw) else {
        return (HashMap::new(), false);
    };
    if parsed.version != SESSIONS_FILE_VERSION {
        return (HashMap::new(), false);
    }
    let mut pruned = false;
    let mut map = HashMap::new();
    for entry in parsed.sessions {
        if entry.token_hash.len() == 64 && entry.expires_at_secs > now_secs {
            map.insert(entry.token_hash.clone(), entry);
        } else {
            pruned = true;
        }
    }
    (map, pruned)
}

fn write_restricted_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)
    }
}

fn save_sessions_to_disk(path: &Path, sessions: &HashMap<String, SessionRecord>) {
    if sessions.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let mut records: Vec<SessionRecord> = sessions.values().cloned().collect();
    records.sort_by_key(|r| std::cmp::Reverse(r.expires_at_secs));
    records.truncate(MAX_PERSISTED_SESSIONS);
    let payload = PersistedSessionsFile {
        version: SESSIONS_FILE_VERSION,
        sessions: records,
    };
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return;
    };
    let seq = PERSIST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{SESSIONS_FILE_NAME}.tmp.{}.{seq}",
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    if write_restricted_file(&tmp_path, &bytes).is_ok() {
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            let _ = write_restricted_file(path, &bytes);
        }
    } else {
        let _ = fs::remove_file(&tmp_path);
    }
}

/// Authentication store for the local Web server:
/// - Short-lived one-time bootstrap tokens for browser launch (in-memory only)
/// - HttpOnly session cookies backed by SHA-256 hashes (optionally persisted across
///   service restarts under `data_dir/web-sessions.json` with `0600` permissions, and
///   immediately cleared on explicit revocation or disabling Web mode)
pub struct AuthState {
    bootstrap_tokens: Mutex<HashMap<String, BootstrapEntry>>,
    sessions: Mutex<HashMap<String, SessionRecord>>,
    store_path: Option<PathBuf>,
    revocation_epoch: AtomicU64,
}

impl AuthState {
    pub fn new() -> Self {
        Self {
            bootstrap_tokens: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            store_path: None,
            revocation_epoch: AtomicU64::new(1),
        }
    }

    pub fn with_persistence(store_path: PathBuf) -> Self {
        let now = unix_now_secs();
        let (sessions, pruned) = load_sessions_from_disk(&store_path, now);
        if pruned {
            save_sessions_to_disk(&store_path, &sessions);
        }
        Self {
            bootstrap_tokens: Mutex::new(HashMap::new()),
            sessions: Mutex::new(sessions),
            store_path: Some(store_path),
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
        let now_secs = unix_now_secs();
        let token_hash = hash_session_id(&session_id);
        let record = SessionRecord {
            token_hash: token_hash.clone(),
            created_at_secs: now_secs,
            expires_at_secs: now_secs.saturating_add(SESSION_SLIDING_TTL_SECS),
        };
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        sessions.retain(|_, entry| entry.expires_at_secs > now_secs);
        if sessions.len() >= MAX_PERSISTED_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_secs)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            }
        }
        sessions.insert(token_hash, record);
        if let Some(path) = &self.store_path {
            save_sessions_to_disk(path, &sessions);
        }
        Ok(session_id)
    }

    pub fn validate_session(&self, session_id: &str) -> bool {
        if session_id.is_empty() {
            return false;
        }
        let token_hash = hash_session_id(session_id);
        let now_secs = unix_now_secs();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mut dirty = false;
        let valid = match sessions.get_mut(&token_hash) {
            Some(entry) if entry.expires_at_secs > now_secs => {
                let max_expiry = entry.created_at_secs.saturating_add(SESSION_MAX_AGE_SECS);
                let target_expiry = now_secs
                    .saturating_add(SESSION_SLIDING_TTL_SECS)
                    .min(max_expiry);
                if target_expiry > entry.expires_at_secs.saturating_add(SESSION_RENEW_THRESHOLD_SECS) {
                    entry.expires_at_secs = target_expiry;
                    dirty = true;
                }
                true
            }
            Some(_) => {
                sessions.remove(&token_hash);
                dirty = true;
                false
            }
            None => false,
        };
        if dirty {
            if let Some(path) = &self.store_path {
                save_sessions_to_disk(path, &sessions);
            }
        }
        valid
    }

    pub fn remove_session(&self, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        let token_hash = hash_session_id(session_id);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if sessions.remove(&token_hash).is_some() {
            if let Some(path) = &self.store_path {
                save_sessions_to_disk(path, &sessions);
            }
        }
    }

    pub fn revoke_all_sessions(&self) {
        self.bootstrap_tokens
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        sessions.clear();
        if let Some(path) = &self.store_path {
            let _ = fs::remove_file(path);
        }
        drop(sessions);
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
