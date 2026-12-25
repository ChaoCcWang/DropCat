use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

/// Maximum upload size accepted into the controlled staging directory (2 GiB).
/// Individual transfer paths (e.g., Relay 200 MiB cap) still enforce their own limits.
pub const MAX_STAGED_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const UPLOAD_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, Serialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new("invalid_params", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new("forbidden", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
}

#[derive(Clone, Debug)]
pub struct ChangeEvent {
    pub revision: u64,
    pub topics: Vec<String>,
}

/// Upstream subscription handle created ONLY when at least one authenticated
/// WebSocket client is connected, and dropped as soon as the last client leaves.
pub trait ChangeReceiver: Send {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<ChangeEvent>;
}

#[derive(Clone, Debug)]
pub enum MediaKind {
    FileDownload { file_id: String },
    FileMedia { file_id: String, thumb: bool },
    Sticker { hash: String, original: bool },
    Avatar { device_id: Option<String> },
}

#[derive(Clone, Debug)]
pub struct MediaRequest {
    pub kind: MediaKind,
}

#[derive(Debug)]
pub enum MediaBody {
    Bytes(Vec<u8>),
    FilePath(PathBuf),
}

#[derive(Debug)]
pub struct MediaResponse {
    pub content_type: String,
    pub file_name: Option<String>,
    pub download: bool,
    pub body: MediaBody,
}

/// Transport-agnostic runtime backend shared by desktop hosts and future headless Runtime Core.
pub trait WebRuntimeBackend: Send + Sync + 'static {
    fn instance_id(&self) -> &str;
    fn current_revision(&self) -> u64;
    fn capabilities(&self) -> Value;
    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError>;
    fn subscribe_changes(&self) -> Box<dyn ChangeReceiver>;
    fn resolve_media(&self, request: MediaRequest) -> Result<MediaResponse, RpcError>;
}

#[derive(Clone, Debug)]
pub struct UploadEntry {
    pub upload_id: String,
    pub original_name: String,
    pub content_type: Option<String>,
    pub path: PathBuf,
    pub size: u64,
    pub created_at: Instant,
}

/// Controlled staging area for browser-uploaded files/images/avatars/stickers.
/// Browser clients only ever receive opaque `upload_id` values and can never pass arbitrary disk paths.
#[derive(Clone)]
pub struct UploadStore {
    root: PathBuf,
    entries: Arc<Mutex<HashMap<String, UploadEntry>>>,
}

impl UploadStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn stage_reader<R: Read>(
        &self,
        original_name: &str,
        content_type: Option<String>,
        mut reader: R,
        expected_len: u64,
    ) -> Result<UploadEntry, RpcError> {
        if expected_len > MAX_STAGED_UPLOAD_BYTES {
            return Err(RpcError::invalid_params("上传文件超过大小上限。"));
        }
        self.cleanup_expired();
        fs::create_dir_all(&self.root)
            .map_err(|e| RpcError::internal(format!("无法创建上传暂存目录：{e}")))?;

        let upload_id = random_hex(16)?;
        let sanitized_name = sanitize_file_name(original_name);
        let entry_dir = self.root.join(&upload_id);
        fs::create_dir_all(&entry_dir)
            .map_err(|e| RpcError::internal(format!("无法创建暂存子目录：{e}")))?;
        let file_path = entry_dir.join(&sanitized_name);

        let mut file = File::create(&file_path)
            .map_err(|e| RpcError::internal(format!("无法创建暂存文件：{e}")))?;
        let mut remaining = expected_len;
        let mut buf = [0u8; 64 * 1024];
        let mut written: u64 = 0;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let read = match reader.read(&mut buf[..chunk]) {
                Ok(0) => {
                    let _ = fs::remove_dir_all(&entry_dir);
                    return Err(RpcError::invalid_params("上传数据不完整。"));
                }
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = fs::remove_dir_all(&entry_dir);
                    return Err(RpcError::internal(format!("读取上传流失败：{err}")));
                }
            };
            if let Err(err) = file.write_all(&buf[..read]) {
                let _ = fs::remove_dir_all(&entry_dir);
                return Err(RpcError::internal(format!("写入暂存文件失败：{err}")));
            }
            written = written.saturating_add(read as u64);
            remaining = remaining.saturating_sub(read as u64);
        }
        let _ = file.flush();

        let entry = UploadEntry {
            upload_id: upload_id.clone(),
            original_name: sanitized_name,
            content_type,
            path: file_path,
            size: written,
            created_at: Instant::now(),
        };
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(upload_id, entry.clone());
        }
        Ok(entry)
    }

    pub fn take(&self, upload_id: &str) -> Option<UploadEntry> {
        self.cleanup_expired();
        self.entries
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(upload_id))
    }

    pub fn get(&self, upload_id: &str) -> Option<UploadEntry> {
        self.cleanup_expired();
        self.entries
            .lock()
            .ok()
            .and_then(|guard| guard.get(upload_id).cloned())
    }

    pub fn remove_files(&self, entry: &UploadEntry) {
        if let Some(parent) = entry.path.parent() {
            if parent.starts_with(&self.root) && parent != self.root {
                let _ = fs::remove_dir_all(parent);
                return;
            }
        }
        let _ = fs::remove_file(&entry.path);
    }

    pub fn cleanup_all(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
        let _ = fs::remove_dir_all(&self.root);
    }

    pub fn cleanup_expired(&self) {
        let now = Instant::now();
        let expired: Vec<UploadEntry> = match self.entries.lock() {
            Ok(mut guard) => {
                let keys: Vec<String> = guard
                    .iter()
                    .filter(|(_, entry)| now.duration_since(entry.created_at) >= UPLOAD_TTL)
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
            }
            Err(_) => Vec::new(),
        };
        for entry in expired {
            self.remove_files(&entry);
        }
    }
}

pub fn sanitize_file_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("upload.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            _ => c,
        })
        .collect();
    let cleaned = cleaned.trim_matches('.').trim();
    if cleaned.is_empty() {
        "upload.bin".to_owned()
    } else {
        cleaned.chars().take(180).collect()
    }
}

pub(crate) fn random_hex(num_bytes: usize) -> Result<String, RpcError> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| RpcError::internal("系统安全随机源不可用。"))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}
