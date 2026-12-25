pub mod groups;
pub mod stickers;

// SQLite stores application history, not private identity keys or session keys.
// Chat history lives in an SQLCipher database (`history.sqlite`). Pairing and
// device metadata live in a separate plaintext database (`devices.sqlite`) so a
// lost or reset history key never discards pairing state. The history key MUST
// come from the platform secure store (macOS Keychain / Windows DPAPI-protected
// file) and MUST NOT be written to SQLite, logs, or network requests.
// Timestamps are Unix milliseconds supplied by the caller. Online status is ephemeral.
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Schema version of the device store.
pub const SCHEMA_VERSION: i64 = 12;
pub const MAX_DEVICE_AVATAR_BYTES: usize = 256 * 1024;
const LEGACY_SCHEMA_VERSION: i64 = 7;
pub const HISTORY_SCHEMA_VERSION: i64 = 13;
pub const DEFAULT_WEB_PORT: u16 = 47891;
pub const MAX_ENDPOINTS_PER_DEVICE: usize = 16;
/// SQLCipher raw-key length. Keys are stored as `PRAGMA key = "x'<hex>'"`.
pub const DATABASE_KEY_LEN: usize = 32;

/// Fixed compatibility level so a SQLCipher upgrade cannot change the KDF or
/// page parameters underneath an existing database.
const CIPHER_COMPATIBILITY: i64 = 4;
const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// A 32-byte database key. Zeroized on drop; `Debug` never exposes the bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DatabaseKey([u8; DATABASE_KEY_LEN]);

impl DatabaseKey {
    /// Generates a key from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; DATABASE_KEY_LEN];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::RandomSourceUnavailable)?;
        Ok(Self(bytes))
    }

    /// Builds a key from exactly [`DATABASE_KEY_LEN`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DATABASE_KEY_LEN {
            return Err(Error::InvalidKeyLength {
                expected: DATABASE_KEY_LEN,
                found: bytes.len(),
            });
        }
        let mut value = [0u8; DATABASE_KEY_LEN];
        value.copy_from_slice(bytes);
        Ok(Self(value))
    }

    pub fn as_bytes(&self) -> &[u8; DATABASE_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for DatabaseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseKey([REDACTED])")
    }
}

/// On-disk state of the history database, independent of `user_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseStatus {
    /// File does not exist or is empty.
    Missing,
    /// Standard SQLite header: the database is not encrypted.
    Plaintext,
    /// Anything else is treated as an SQLCipher database.
    Encrypted,
}

#[derive(Debug)]
pub enum Error {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    IoContext {
        operation: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    UnsupportedVersion { found: i64, supported: i64 },
    InvalidKeyLength { expected: usize, found: usize },
    RandomSourceUnavailable,
    DecryptionFailed,
    UnexpectedFileFormat,
    IdentityMismatch,
    InvalidPairingTransition,
    MessageConflict,
    MessageAlreadyAcknowledged,
    InvalidEndpoint,
    NotFound,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::IoContext {
                operation,
                path,
                source,
            } => write!(f, "{operation} failed for {}: {source}", path.display()),
            Self::UnsupportedVersion { found, supported } => write!(
                f,
                "unsupported database version {found}; this release supports versions 0 through {supported}"
            ),
            Self::InvalidKeyLength { expected, found } => write!(
                f,
                "database key must be {expected} bytes, received {found}"
            ),
            Self::RandomSourceUnavailable => {
                write!(f, "operating system random source is unavailable")
            }
            Self::DecryptionFailed => write!(
                f,
                "database cannot be decrypted: the key does not match or the data is damaged"
            ),
            Self::UnexpectedFileFormat => {
                write!(f, "database file format is not supported")
            }
            Self::IdentityMismatch => {
                write!(f, "device ID is already bound to a different public key")
            }
            Self::InvalidPairingTransition => {
                write!(f, "pairing state transition is not allowed")
            }
            Self::MessageConflict => write!(f, "message ID is already bound to different content"),
            Self::MessageAlreadyAcknowledged => write!(f, "an acknowledged message cannot return to an unconfirmed state"),
            Self::InvalidEndpoint => write!(f, "endpoint address is empty or points to loopback/unspecified"),
            Self::NotFound => write!(f, "record not found"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::IoContext { source, .. } => Some(source),
            _ => None,
        }
    }
}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}
impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

macro_rules! db_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $(Self::$variant => $value),+ } }
            fn from_db(value: String, index: usize) -> rusqlite::Result<Self> {
                match value.as_str() {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, format!("invalid {} value: {value}", stringify!($name)).into())),
                }
            }
        }
    }
}

db_enum!(Direction { Incoming => "incoming", Outgoing => "outgoing" });
db_enum!(MessageFormat { Plain => "plain", Markdown => "markdown" });
db_enum!(StickerPackKind { Builtin => "builtin", Custom => "custom" });
db_enum!(StickerAssetState { Missing => "missing", Pending => "pending", Available => "available" });

impl StickerPackKind {
    pub fn parse(value: &str) -> Option<Self> { match value { "builtin" => Some(Self::Builtin), "custom" => Some(Self::Custom), _ => None } }
}
impl StickerAssetState {
    pub fn parse(value: &str) -> Option<Self> { match value { "missing" => Some(Self::Missing), "pending" => Some(Self::Pending), "available" => Some(Self::Available), _ => None } }
}
db_enum!(MessageStatus { Pending => "pending", Acknowledged => "acknowledged", Failed => "failed", Unknown => "unknown", Received => "received" });
db_enum!(TransferStatus { Pending => "pending", Accepted => "accepted", Transferring => "transferring", Completed => "completed", Failed => "failed", Rejected => "rejected" });
// Persistence for pairing progress. `available` records what the caller stored;
// the stored state alone never proves the peer completed its side.
db_enum!(PairingState { None => "none", PendingConfirmation => "pending_confirmation", CommitUncertain => "commit_uncertain", Available => "available" });
db_enum!(EndpointTransport { Awdl => "awdl", Lan => "lan", Ipv6Direct => "ipv6_direct", Relay => "relay" });
db_enum!(FileKind { File => "file", Image => "image" });
db_enum!(TimelineKind { Message => "message", File => "file" });

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEndpoint {
    pub device_id: String,
    pub transport_kind: EndpointTransport,
    pub address: String,
    pub last_verified_ms: Option<i64>,
    pub last_rtt_ms: Option<i64>,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    // This is public identity material, never a private or session key.
    pub public_key: Vec<u8>,
    pub name: String,
    pub note: Option<String>,
    pub last_known_address: Option<String>,
    pub pairing_state: PairingState,
    /// Unix 毫秒置顶时间戳，`None` 表示未置顶。
    pub pinned_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    pub id: String,
    pub device_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub sender_id: String,
    pub id: String,
    pub conversation_id: String,
    pub direction: Direction,
    pub text: String,
    pub format: MessageFormat,
    pub status: MessageStatus,
    pub created_at: i64,
    pub recalled_at: Option<i64>,
    pub read_at: Option<i64>,
    pub sticker: Option<StickerMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickerMessage {
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub pack_kind: StickerPackKind,
    pub pack_name: String,
    pub title: String,
    pub asset_state: StickerAssetState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertMessage {
    Inserted,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub id: String,
    pub conversation_id: String,
    // Groups the independently tracked files in a single user approval request.
    pub request_id: String,
    pub direction: Direction,
    pub name: String,
    pub size: i64,
    pub digest: Option<String>,
    pub local_path: Option<String>,
    pub created_at: i64,
    pub kind: FileKind,
    pub recalled_at: Option<i64>,
    pub read_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadState {
    pub conversation_id: String,
    pub last_read_created_at: i64,
    pub last_read_kind: TimelineKind,
    pub last_read_id: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineCursor {
    pub created_at: i64,
    pub kind: TimelineKind,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimelineEntry {
    Message(Message),
    File(FileRecord),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelinePage {
    pub entries: Vec<TimelineEntry>,
    pub has_more: bool,
}

impl TimelineEntry {
    pub fn created_at(&self) -> i64 {
        match self {
            Self::Message(message) => message.created_at,
            Self::File(file) => file.created_at,
        }
    }

    pub fn kind(&self) -> TimelineKind {
        match self {
            Self::Message(_) => TimelineKind::Message,
            Self::File(_) => TimelineKind::File,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Message(message) => &message.id,
            Self::File(file) => &file.id,
        }
    }

    pub fn direction(&self) -> Direction {
        match self {
            Self::Message(message) => message.direction,
            Self::File(file) => file.direction,
        }
    }

    pub fn cursor(&self) -> TimelineCursor {
        TimelineCursor {
            created_at: self.created_at(),
            kind: self.kind(),
            id: self.id().to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub id: String,
    pub file_id: String,
    pub status: TransferStatus,
    pub bytes_transferred: i64,
    pub updated_at: i64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WebTlsMode {
    #[default]
    Off,
    CustomPem,
    SelfSigned,
}

impl WebTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::CustomPem => "custom_pem",
            Self::SelfSigned => "self_signed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "off" => Some(Self::Off),
            "custom_pem" => Some(Self::CustomPem),
            "self_signed" => Some(Self::SelfSigned),
            _ => None,
        }
    }

    fn from_db(value: String, column: usize) -> rusqlite::Result<Self> {
        Self::parse(&value).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid web_tls_mode: {value}"),
                )),
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// 空值表示使用系统设备名。
    pub device_name: Option<String>,
    pub download_directory: Option<String>,
    pub pairing_notifications: bool,
    pub file_notifications: bool,
    pub message_notifications: bool,
    pub launch_at_login: bool,
    pub background_on_close: bool,
    /// 接收文件前是否弹确认；关闭后自动保存到默认下载目录（同名自动重命名）。
    pub file_transfer_prompt: bool,
    /// 是否启用公网 Relay 中继发现（默认关闭）。
    pub relay_enabled: bool,
    /// 可选公网 Relay 服务地址（如 `wss://relay.example.com/ws`），URL 本身即访问凭证。
    pub relay_url: Option<String>,
    /// 是否启用本地 Web 模式（默认关闭；未启用时不监听端口、不转发事件）。
    pub web_enabled: bool,
    /// 本地 Web 服务回环端口（默认 47891，可动态修改）。
    pub web_port: u16,
    /// 本地 Web HTTPS/WSS 模式（默认关闭）。
    pub web_tls_mode: WebTlsMode,
    /// 自定义 PEM 证书路径（`web_tls_mode == CustomPem` 时有效）。
    pub web_tls_cert_path: Option<String>,
    /// 自定义 PEM 私钥路径（`web_tls_mode == CustomPem` 时有效）。
    pub web_tls_key_path: Option<String>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            device_name: None,
            download_directory: None,
            pairing_notifications: true,
            file_notifications: true,
            message_notifications: true,
            launch_at_login: false,
            background_on_close: true,
            file_transfer_prompt: true,
            relay_enabled: false,
            relay_url: None,
            web_enabled: false,
            web_port: DEFAULT_WEB_PORT,
            web_tls_mode: WebTlsMode::Off,
            web_tls_cert_path: None,
            web_tls_key_path: None,
        }
    }
}

/// Local forwarding preferences survive a chat-history reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRelaySettings {
    pub enabled: bool,
    pub intro_seen: bool,
}

impl Default for DeviceRelaySettings {
    fn default() -> Self {
        Self { enabled: true, intro_seen: false }
    }
}

/// Facade over two SQLite connections: plaintext pairing data (`devices`) and
/// encrypted chat history (`history`).
pub struct Storage {
    devices: Connection,
    history: Connection,
    history_path: Option<PathBuf>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DeviceAvatar {
    /// `None` identifies this installation; other IDs are authenticated peers.
    pub device_id: Option<String>,
    pub data: Vec<u8>,
    pub custom: bool,
}

impl Storage {
    /// Opens both stores. A plaintext legacy single database at `path` is split
    /// into `devices.sqlite` and an encrypted `history.sqlite` before opening.
    pub fn open(path: impl AsRef<Path>, key: &DatabaseKey) -> Result<Self> {
        let history_path = path.as_ref();
        let devices_path = devices_path_for(history_path);
        if database_status(history_path)? == DatabaseStatus::Plaintext {
            migrate_plaintext_to_encrypted(history_path, key)?;
        }
        let devices = open_devices_store(&devices_path)?;
        let history = open_history_store(history_path, key)?;
        Ok(Self {
            devices,
            history,
            history_path: Some(history_path.to_path_buf()),
        })
    }

    pub fn open_in_memory(key: &DatabaseKey) -> Result<Self> {
        let mut devices = Connection::open_in_memory()?;
        initialize_devices(&mut devices)?;
        let mut history = Connection::open_in_memory()?;
        initialize_history(&mut history, key)?;
        Ok(Self {
            devices,
            history,
            history_path: None,
        })
    }

    /// Opens the real plaintext device store with a throwaway in-memory history
    /// store. Used when the encrypted history cannot be opened so the UI can
    /// still show pairing data and offer an explicit reset without overwriting
    /// the undecryptable history file.
    pub fn open_placeholder(history_path: impl AsRef<Path>) -> Result<Self> {
        let history_path = history_path.as_ref();
        let devices = open_devices_store(&devices_path_for(history_path))?;
        let mut history = Connection::open_in_memory()?;
        let ephemeral_key = DatabaseKey::generate()?;
        initialize_history(&mut history, &ephemeral_key)?;
        Ok(Self {
            devices,
            history,
            history_path: Some(history_path.to_path_buf()),
        })
    }

    /// Application-managed media cache next to the encrypted history database.
    /// `None` for in-memory stores, which never auto-accept images.
    pub fn media_cache_dir(&self) -> Option<PathBuf> {
        let path = self.history_path.as_ref()?;
        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        Some(parent.join("media"))
    }

    /// Application data directory containing the history database.
    pub fn data_dir(&self) -> Option<PathBuf> {
        let path = self.history_path.as_ref()?;
        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        Some(parent.to_path_buf())
    }

    // Inserts must not claim a completed pairing; only update_pairing_state moves
    // trust forward. Conflicts refresh display data and keep the existing state.
    pub fn save_device(&self, device: &Device) -> Result<()> {
        if device.pairing_state == PairingState::Available && self.device(&device.id)?.is_none() {
            return Err(Error::InvalidPairingTransition);
        }
        let changed = self.devices.execute(
            "INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state, pinned_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, note=excluded.note, last_known_address=excluded.last_known_address
             WHERE devices.public_key = excluded.public_key",
            params![device.id, device.public_key, device.name, device.note, device.last_known_address, device.pairing_state == PairingState::Available, device.pairing_state.as_str(), device.pinned_at],
        )?;
        if changed == 0 {
            return Err(Error::IdentityMismatch);
        }
        Ok(())
    }

    pub fn local_device_avatar_after(&self, version: i64) -> Result<Option<(i64, Option<Vec<u8>>)>> {
        Ok(self.devices.prepare_cached("SELECT version, data FROM device_avatars WHERE device_id='' AND version>?1")?
            .query_row([version], |row| Ok((row.get(0)?, row.get(1)?))).optional()?)
    }

    pub fn peer_avatar_version(&self, device_id: &str) -> Result<Option<i64>> {
        Ok(self.devices.prepare_cached("SELECT version FROM device_avatars WHERE device_id=?1")?
            .query_row([device_id], |row| row.get(0)).optional()?)
    }

    pub fn device_avatars(&self) -> Result<Vec<DeviceAvatar>> {
        let mut stmt = self.devices.prepare_cached("SELECT device_id, data, custom FROM device_avatars WHERE data IS NOT NULL")?;
        let avatars = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            Ok(DeviceAvatar { device_id: (!id.is_empty()).then_some(id), data: row.get(1)?, custom: row.get(2)? })
        })?.collect::<rusqlite::Result<_>>()?;
        Ok(avatars)
    }

    pub fn set_local_device_avatar(&self, data: Option<&[u8]>, custom: bool, now_ms: i64) -> Result<bool> {
        Ok(self.devices.execute(
            "INSERT INTO device_avatars (device_id, data, custom, version) VALUES ('', ?1, ?2, ?3)
             ON CONFLICT(device_id) DO UPDATE SET data=excluded.data, custom=excluded.custom,
                 version=max(device_avatars.version + 1, excluded.version)
             WHERE device_avatars.data IS NOT excluded.data OR device_avatars.custom != excluded.custom",
            params![data, custom, now_ms],
        )? != 0)
    }

    pub fn set_peer_device_avatar(&self, device_id: &str, data: Option<&[u8]>, version: i64) -> Result<bool> {
        if device_id.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(self.devices.execute(
            "INSERT INTO device_avatars (device_id, data, custom, version) VALUES (?1, ?2, 0, ?3)
             ON CONFLICT(device_id) DO UPDATE SET data=excluded.data, version=excluded.version
             WHERE device_avatars.version < excluded.version",
            params![device_id, data, version],
        )? != 0)
    }

    pub fn device(&self, id: &str) -> Result<Option<Device>> {
        Ok(self.devices.query_row("SELECT id, public_key, name, note, last_known_address, pairing_state, pinned_at FROM devices WHERE id=?1", [id], device_row).optional()?)
    }
    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self.devices.prepare_cached("SELECT id, public_key, name, note, last_known_address, pairing_state, pinned_at FROM devices ORDER BY name, id")?;
        let devices = stmt
            .query_map([], device_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(devices)
    }

    pub fn devices_with_protocol_minor(&self) -> Result<Vec<(Device, Option<u16>)>> {
        let mut stmt = self.devices.prepare_cached(
            "SELECT id, public_key, name, note, last_known_address, pairing_state, pinned_at, last_protocol_minor
             FROM devices ORDER BY name, id",
        )?;
        let rows = stmt.query_map([], |row| Ok((device_row(row)?, row.get(7)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Last protocol minor from an authenticated session. The wire parser admits only the current major.
    pub fn device_protocol_minor(&self, id: &str) -> Result<Option<u16>> {
        Ok(self.devices.prepare_cached("SELECT last_protocol_minor FROM devices WHERE id=?1")?
            .query_row([id], |row| row.get(0)).optional()?.flatten())
    }

    pub fn update_authenticated_device(&self, device: &Device, protocol_minor: Option<u16>) -> Result<()> {
        let changed = self.devices.execute(
            "UPDATE devices SET name=?2, last_known_address=?3,
             last_protocol_minor=COALESCE(?4, last_protocol_minor)
             WHERE id=?1 AND pairing_state='available'",
            params![device.id, device.name, device.last_known_address, protocol_minor],
        )?;
        if changed == 0 {
            return Err(Error::InvalidPairingTransition);
        }
        Ok(())
    }

    pub fn set_device_pinned(&self, id: &str, pinned_at: Option<i64>) -> Result<()> {
        let changed = self.devices.execute(
            "UPDATE devices SET pinned_at = ?2 WHERE id = ?1",
            params![id, pinned_at],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    /// 删除设备及其全部本地会话数据（会话、消息、文件、传输记录与端点），
    /// 只会删除 SQLite 记录，绝不删除磁盘上已保存的文件。
    pub fn delete_device_session(&mut self, id: &str) -> Result<()> {
        let tx = self
            .devices
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",
            [id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(Error::NotFound);
        }
        let conversation_id: Option<String> = tx
            .query_row(
                "SELECT id FROM conversations WHERE device_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        // The chat history was already written when the device existed. Delete
        // it first so a failure leaves the device record available for retry.
        if let Some(conversation_id) = conversation_id.as_deref() {
            let history_tx = self
                .history
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            history_tx.execute(
                "DELETE FROM messages WHERE conversation_id=?1",
                [conversation_id],
            )?;
            history_tx.execute(
                "DELETE FROM files WHERE conversation_id=?1",
                [conversation_id],
            )?;
            history_tx.execute(
                "DELETE FROM conversation_read_state WHERE conversation_id=?1",
                [conversation_id],
            )?;
            history_tx.commit()?;
        }
        // conversations 对 devices 是 ON DELETE RESTRICT，必须先删会话；
        // device_endpoints 随设备级联删除。
        tx.execute("DELETE FROM conversations WHERE device_id=?1", [id])?;
        tx.execute("DELETE FROM devices WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    // Retain the device and all history; caller handles best-effort remote notification.
    // Unpairing also clears any pinned flag so revoked devices do not stay pinned at the top.
    pub fn unpair_device(&self, id: &str) -> Result<()> {
        let changed = self.devices.execute(
            "UPDATE devices SET pairing_state='none', paired=0, pinned_at=NULL, last_protocol_minor=NULL WHERE id=?1",
            [id],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// 允许的推进：none→pending_confirmation→commit_uncertain→available；
    /// commit_uncertain 可显式重新配对；任何状态都可放弃或解除（none）。
    /// 中断后的不确定状态必须保留到调用方显式处理，不会自动变为可用。
    pub fn update_pairing_state(&self, id: &str, state: PairingState) -> Result<()> {
        let mut allowed: Vec<&str> = match state {
            PairingState::None => vec![
                PairingState::None,
                PairingState::PendingConfirmation,
                PairingState::CommitUncertain,
                PairingState::Available,
            ],
            PairingState::PendingConfirmation => {
                vec![PairingState::None, PairingState::CommitUncertain]
            }
            PairingState::CommitUncertain => vec![PairingState::PendingConfirmation],
            PairingState::Available => vec![PairingState::CommitUncertain],
        }
        .iter()
        .map(|state| state.as_str())
        .collect();
        // 恒定四个占位符；不足的槽位重复已有条目，不影响匹配结果。
        while allowed.len() < 4 {
            allowed.push(allowed[0]);
        }
        let changed = self.devices.execute(
            "UPDATE devices SET pairing_state=?2, paired=(?2='available'),
             last_protocol_minor=CASE WHEN ?2='none' THEN NULL ELSE last_protocol_minor END
             WHERE id=?1 AND pairing_state IN (?3, ?4, ?5, ?6)",
            params![
                id,
                state.as_str(),
                allowed[0],
                allowed[1],
                allowed[2],
                allowed[3],
            ],
        )?;
        if changed == 0 {
            let exists: bool = self.devices.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",
                [id],
                |r| r.get(0),
            )?;
            return Err(if exists {
                Error::InvalidPairingTransition
            } else {
                Error::NotFound
            });
        }
        Ok(())
    }

    pub fn create_conversation(&self, conversation: &Conversation) -> Result<()> {
        self.devices.execute(
            "INSERT INTO conversations (id, device_id, created_at) VALUES (?1, ?2, ?3)",
            params![
                conversation.id,
                conversation.device_id,
                conversation.created_at
            ],
        )?;
        Ok(())
    }
    pub fn conversation_for_device(&self, device_id: &str) -> Result<Option<Conversation>> {
        Ok(self
            .devices
            .query_row(
                "SELECT id, device_id, created_at FROM conversations WHERE device_id=?1",
                [device_id],
                |r| {
                    Ok(Conversation {
                        id: r.get(0)?,
                        device_id: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    // A replay is idempotent only when its immutable content matches. A duplicate
    // never overwrites status or the first format: a retry may switch between
    // formatted and legacy frames when the peer changes versions.
    pub fn insert_message(&mut self, message: &Message) -> Result<InsertMessage> {
        // Conversation metadata lives in the plaintext device store; keep chat
        // history free of orphaned conversation ids.
        let conversation_exists: bool = self.devices.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1)",
            [&message.conversation_id],
            |r| r.get(0),
        )?;
        if !conversation_exists {
            return Err(Error::NotFound);
        }
        let tx = self
            .history
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx.query_row("SELECT sender_id, id, conversation_id, direction, text, status, created_at, recalled_at, read_at, format, sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state FROM messages WHERE sender_id=?1 AND id=?2", params![message.sender_id, message.id], message_row).optional()?;
        if let Some(old) = existing {
            if old.conversation_id != message.conversation_id
                || old.direction != message.direction
                || old.created_at != message.created_at
                || (old.recalled_at.is_none() && old.text != message.text)
                || old.sticker.as_ref().map(|s| s.hash.as_str())
                    != message.sticker.as_ref().map(|s| s.hash.as_str())
            {
                return Err(Error::MessageConflict);
            }
            tx.commit()?;
            return Ok(InsertMessage::Duplicate);
        }
        let sticker = message.sticker.as_ref();
        tx.execute(
            "INSERT INTO messages (sender_id, id, conversation_id, direction, text, status, created_at, recalled_at, read_at, format, sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                message.sender_id,
                message.id,
                message.conversation_id,
                message.direction.as_str(),
                message.text,
                message.status.as_str(),
                message.created_at,
                message.recalled_at,
                message.read_at,
                message.format.as_str(),
                sticker.map(|s| s.hash.as_str()),
                sticker.map(|s| s.mime.as_str()),
                sticker.map(|s| s.byte_size),
                sticker.map(|s| s.pack_kind.as_str()),
                sticker.map(|s| s.pack_name.as_str()),
                sticker.map(|s| s.title.as_str()),
                sticker.map(|s| s.asset_state.as_str()),
            ],
        )?;
        tx.commit()?;
        Ok(InsertMessage::Inserted)
    }
    pub fn messages(&self, conversation_id: &str) -> Result<Vec<Message>> {
        let mut stmt = self.history.prepare_cached("SELECT sender_id, id, conversation_id, direction, text, status, created_at, recalled_at, read_at, format, sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state FROM messages WHERE conversation_id=?1 ORDER BY created_at, sender_id, id")?;
        let messages = stmt
            .query_map([conversation_id], message_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(messages)
    }
    pub fn message(&self, sender_id: &str, id: &str) -> Result<Option<Message>> {
        self.history
            .query_row(
                "SELECT sender_id, id, conversation_id, direction, text, status, created_at,
                        recalled_at, read_at, format, sticker_hash, sticker_mime, sticker_byte_size,
                        sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state
                 FROM messages WHERE sender_id=?1 AND id=?2",
                params![sender_id, id],
                message_row,
            )
            .optional()
            .map_err(Error::from)
    }

    /// Updates the locally-known asset availability for a sticker message.
    pub fn set_sticker_asset_state(
        &self,
        sender_id: &str,
        id: &str,
        state: StickerAssetState,
    ) -> Result<bool> {
        let changed = self.history.execute(
            "UPDATE messages SET sticker_asset_state=?3 WHERE sender_id=?1 AND id=?2 AND sticker_hash IS NOT NULL",
            params![sender_id, id, state.as_str()],
        )?;
        Ok(changed > 0)
    }

    /// Returns distinct sticker hashes still referenced by any chat message.
    pub fn referenced_sticker_hashes(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self.history.prepare(
            "SELECT DISTINCT sticker_hash FROM messages WHERE sticker_hash IS NOT NULL",
        )?;
        let hashes = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
        Ok(hashes)
    }

    /// Returns true when any chat history row still references the sticker hash.
    pub fn sticker_hash_referenced(&self, hash: &str) -> Result<bool> {
        Ok(self.history.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE sticker_hash=?1)",
            [hash],
            |r| r.get(0),
        )?)
    }

    // This only updates outgoing messages. The caller must update to Acknowledged
    // only after receiving a valid peer acknowledgement.
    pub fn set_message_status(
        &self,
        sender_id: &str,
        id: &str,
        status: MessageStatus,
    ) -> Result<()> {
        let changed = self.history.execute(
            "UPDATE messages SET status=?3 WHERE sender_id=?1 AND id=?2 AND direction='outgoing' AND (status<>'acknowledged' OR ?3='acknowledged')",
            params![sender_id, id, status.as_str()],
        )?;
        if changed == 0 {
            let acknowledged: bool = self.history.query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE sender_id=?1 AND id=?2 AND direction='outgoing' AND status='acknowledged')",
                params![sender_id, id], |r| r.get(0),
            )?;
            return Err(if acknowledged {
                Error::MessageAlreadyAcknowledged
            } else {
                Error::NotFound
            });
        }
        Ok(())
    }

    /// Transitions one outgoing message from Pending to Unknown without touching
    /// already acknowledged or failed messages. Returns whether a row changed.
    pub fn mark_message_unknown_if_pending(&self, sender_id: &str, id: &str) -> Result<bool> {
        let changed = self.history.execute(
            "UPDATE messages SET status='unknown' WHERE sender_id=?1 AND id=?2 AND direction='outgoing' AND status='pending'",
            params![sender_id, id],
        )?;
        Ok(changed > 0)
    }

    /// Transitions any leftover Pending outgoing messages (e.g. from a prior crash
    /// or restart) to Unknown so they can be retried instead of staying stuck.
    pub fn mark_all_pending_messages_unknown(&self) -> Result<usize> {
        let changed = self.history.execute(
            "UPDATE messages SET status='unknown' WHERE direction='outgoing' AND status='pending'",
            [],
        )?;
        Ok(changed)
    }

    /// Marks one message as recalled. Incoming recall clears the body so the
    /// receiver no longer keeps the content; outgoing recall keeps it for re-editing.
    pub fn set_message_recalled(
        &self,
        sender_id: &str,
        id: &str,
        direction: Direction,
        recalled_at: i64,
        clear_text: bool,
    ) -> Result<()> {
        let changed = if clear_text {
            self.history.execute(
                "UPDATE messages SET recalled_at=?4, text='' WHERE sender_id=?1 AND id=?2 AND direction=?3",
                params![sender_id, id, direction.as_str(), recalled_at],
            )?
        } else {
            self.history.execute(
                "UPDATE messages SET recalled_at=?4 WHERE sender_id=?1 AND id=?2 AND direction=?3",
                params![sender_id, id, direction.as_str(), recalled_at],
            )?
        };
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub fn set_file_recalled(&self, id: &str, recalled_at: i64) -> Result<()> {
        let changed = self.history.execute(
            "UPDATE files SET recalled_at=?2 WHERE id=?1",
            params![id, recalled_at],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Marks previously unread outgoing messages/files at or before the cursor as
    /// read. Existing read timestamps are never overwritten by an older receipt.
    pub fn set_outgoing_read_through(
        &self,
        conversation_id: &str,
        cursor: &TimelineCursor,
        read_at: i64,
    ) -> Result<usize> {
        let before = cursor.created_at;
        let same_kind_is_message = cursor.kind == TimelineKind::Message;
        let message_changed = if same_kind_is_message {
            self.history.execute(
                "UPDATE messages SET read_at=?3
                 WHERE conversation_id=?1 AND direction='outgoing' AND status='acknowledged' AND read_at IS NULL
                   AND (created_at < ?2 OR (created_at = ?2 AND id <= ?4))",
                params![conversation_id, before, read_at, cursor.id],
            )?
        } else {
            self.history.execute(
                "UPDATE messages SET read_at=?3
                 WHERE conversation_id=?1 AND direction='outgoing' AND status='acknowledged' AND read_at IS NULL
                   AND created_at < ?2",
                params![conversation_id, before, read_at],
            )?
        };
        let file_changed = if same_kind_is_message {
            self.history.execute(
                "UPDATE files SET read_at=?3
                 WHERE conversation_id=?1 AND direction='outgoing' AND read_at IS NULL
                   AND created_at <= ?2
                   AND (SELECT status FROM transfers t
                        WHERE t.file_id=files.id ORDER BY t.updated_at DESC, t.id DESC LIMIT 1) = 'completed'",
                params![conversation_id, before, read_at],
            )?
        } else {
            self.history.execute(
                "UPDATE files SET read_at=?3
                 WHERE conversation_id=?1 AND direction='outgoing' AND read_at IS NULL
                   AND (created_at < ?2 OR (created_at = ?2 AND id <= ?4))
                   AND (SELECT status FROM transfers t
                        WHERE t.file_id=files.id ORDER BY t.updated_at DESC, t.id DESC LIMIT 1) = 'completed'",
                params![conversation_id, before, read_at, cursor.id],
            )?
        };
        Ok(message_changed + file_changed)
    }

    pub fn read_state(&self, conversation_id: &str) -> Result<Option<ReadState>> {
        self.history
            .query_row(
                "SELECT conversation_id, last_read_created_at, last_read_kind, last_read_id, updated_at
                 FROM conversation_read_state WHERE conversation_id=?1",
                [conversation_id],
                |r| {
                    Ok(ReadState {
                        conversation_id: r.get(0)?,
                        last_read_created_at: r.get(1)?,
                        last_read_kind: TimelineKind::from_db(r.get(2)?, 2)?,
                        last_read_id: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(Error::from)
    }

    pub fn set_read_state(&self, state: &ReadState) -> Result<()> {
        self.history.execute(
            "INSERT INTO conversation_read_state
             (conversation_id, last_read_created_at, last_read_kind, last_read_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(conversation_id) DO UPDATE SET
               last_read_created_at=excluded.last_read_created_at,
               last_read_kind=excluded.last_read_kind,
               last_read_id=excluded.last_read_id,
               updated_at=excluded.updated_at",
            params![
                state.conversation_id,
                state.last_read_created_at,
                state.last_read_kind.as_str(),
                state.last_read_id,
                state.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Monotonically advances the read watermark for a conversation.
    /// Returns `true` when the persisted watermark moved forward.
    pub fn advance_read_state(&self, state: &ReadState) -> Result<bool> {
        let changed = self.history.execute(
            "INSERT INTO conversation_read_state
             (conversation_id, last_read_created_at, last_read_kind, last_read_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(conversation_id) DO UPDATE SET
               last_read_created_at=excluded.last_read_created_at,
               last_read_kind=excluded.last_read_kind,
               last_read_id=excluded.last_read_id,
               updated_at=excluded.updated_at
             WHERE (excluded.last_read_created_at, excluded.last_read_kind, excluded.last_read_id)
                 > (conversation_read_state.last_read_created_at, conversation_read_state.last_read_kind, conversation_read_state.last_read_id)",
            params![
                state.conversation_id,
                state.last_read_created_at,
                state.last_read_kind.as_str(),
                state.last_read_id,
                state.updated_at,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Latest timeline items, newest first.
    pub fn timeline_latest(&self, conversation_id: &str, limit: usize) -> Result<TimelinePage> {
        self.query_timeline(conversation_id, None, "DESC", limit)
    }

    /// Items strictly older than the cursor, newest first.
    pub fn timeline_before(
        &self,
        conversation_id: &str,
        cursor: &TimelineCursor,
        limit: usize,
    ) -> Result<TimelinePage> {
        self.query_timeline(conversation_id, Some(("<", cursor)), "DESC", limit)
    }

    /// Items at or newer than the cursor, oldest first.
    pub fn timeline_from(
        &self,
        conversation_id: &str,
        cursor: &TimelineCursor,
        limit: usize,
    ) -> Result<TimelinePage> {
        self.query_timeline(conversation_id, Some((">=", cursor)), "ASC", limit)
    }

    /// Items strictly newer than the cursor, oldest first.
    pub fn timeline_after(
        &self,
        conversation_id: &str,
        cursor: &TimelineCursor,
        limit: usize,
    ) -> Result<TimelinePage> {
        self.query_timeline(conversation_id, Some((">", cursor)), "ASC", limit)
    }

    fn query_timeline(
        &self,
        conversation_id: &str,
        cursor: Option<(&str, &TimelineCursor)>,
        order: &str,
        limit: usize,
    ) -> Result<TimelinePage> {
        if limit == 0 {
            return Ok(TimelinePage {
                entries: Vec::new(),
                has_more: false,
            });
        }
        const BASE: &str = "
            SELECT item_kind, id, conversation_id, direction, created_at, recalled_at, read_at,
                   text, message_status, file_kind, name, size, digest, local_path, sender_id, request_id, format,
                   sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state
            FROM (
                SELECT 'message' AS item_kind, id, conversation_id, direction, created_at,
                       recalled_at, read_at, text, status AS message_status,
                       NULL AS file_kind, NULL AS name, NULL AS size, NULL AS digest, NULL AS local_path,
                       sender_id, NULL AS request_id, format,
                       sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state
                FROM messages WHERE conversation_id=?1
                UNION ALL
                SELECT 'file' AS item_kind, id, conversation_id, direction, created_at,
                       recalled_at, read_at, NULL AS text, NULL AS message_status,
                       kind AS file_kind, name, size, digest, local_path,
                       NULL AS sender_id, request_id, NULL,
                       NULL, NULL, NULL, NULL, NULL, NULL, NULL
                FROM files WHERE conversation_id=?1
            )";
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let sql = if let Some((operator, _)) = cursor {
            format!(
                "{BASE} WHERE (created_at, item_kind, id) {operator} (?2, ?3, ?4)
                 ORDER BY created_at {order}, item_kind {order}, id {order} LIMIT ?5"
            )
        } else {
            format!(
                "{BASE} ORDER BY created_at {order}, item_kind {order}, id {order} LIMIT ?2"
            )
        };
        let mut stmt = self.history.prepare_cached(&sql)?;
        let mut rows = match cursor {
            Some((_, cursor)) => stmt.query(params![
                conversation_id,
                cursor.created_at,
                cursor.kind.as_str(),
                cursor.id,
                fetch
            ])?,
            None => stmt.query(params![conversation_id, fetch])?,
        };
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(timeline_entry_from_row(row)?);
        }
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        Ok(TimelinePage { entries, has_more })
    }

    /// Latest incoming timeline item that is still visible, used as the read watermark.
    pub fn latest_incoming_timeline_entry(
        &self,
        conversation_id: &str,
    ) -> Result<Option<TimelineEntry>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT item_kind, id, conversation_id, direction, created_at, recalled_at, read_at,
                    text, message_status, file_kind, name, size, digest, local_path, sender_id, request_id, format,
                    sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state
             FROM (
                 SELECT 'message' AS item_kind, id, conversation_id, direction, created_at,
                        recalled_at, read_at, text, status AS message_status,
                        NULL AS file_kind, NULL AS name, NULL AS size, NULL AS digest, NULL AS local_path,
                        sender_id, NULL AS request_id, format,
                        sticker_hash, sticker_mime, sticker_byte_size, sticker_pack_kind, sticker_pack_name, sticker_title, sticker_asset_state
                 FROM messages WHERE conversation_id=?1
                 UNION ALL
                 SELECT 'file' AS item_kind, id, conversation_id, direction, created_at,
                        recalled_at, read_at, NULL AS text, NULL AS message_status,
                        kind AS file_kind, name, size, digest, local_path,
                        NULL AS sender_id, request_id, NULL,
                        NULL, NULL, NULL, NULL, NULL, NULL, NULL
                 FROM files WHERE conversation_id=?1
                   AND (SELECT status FROM transfers t
                        WHERE t.file_id=files.id ORDER BY t.updated_at DESC, t.id DESC LIMIT 1) = 'completed'
             )
             WHERE direction='incoming' AND recalled_at IS NULL
             ORDER BY created_at DESC, item_kind DESC, id DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([conversation_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(timeline_entry_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Total incoming items that are still visible.
    pub fn incoming_count(&self, conversation_id: &str) -> Result<u64> {
        let mut stmt = self.history.prepare_cached(
            "SELECT COUNT(*) FROM (
                 SELECT direction, recalled_at FROM messages WHERE conversation_id=?1
                 UNION ALL
                 SELECT direction, recalled_at FROM files WHERE conversation_id=?1
             ) WHERE direction='incoming' AND recalled_at IS NULL",
        )?;
        let count: i64 = stmt.query_row([conversation_id], |r| r.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Authoritative unread incoming items strictly after the persisted read watermark.
    pub fn unread_count(&self, conversation_id: &str) -> Result<u64> {
        let Some(read_state) = self.read_state(conversation_id)? else {
            return self.incoming_count(conversation_id);
        };
        let mut stmt = self.history.prepare_cached(
            "SELECT COUNT(*) FROM (
                 SELECT 'message' AS item_kind, id, created_at, direction, recalled_at
                 FROM messages WHERE conversation_id=?1
                 UNION ALL
                 SELECT 'file' AS item_kind, id, created_at, direction, recalled_at
                 FROM files WHERE conversation_id=?1
             ) WHERE direction='incoming' AND recalled_at IS NULL
               AND (created_at, item_kind, id) > (?2, ?3, ?4)",
        )?;
        let count: i64 = stmt.query_row(
            params![
                conversation_id,
                read_state.last_read_created_at,
                read_state.last_read_kind.as_str(),
                read_state.last_read_id,
            ],
            |r| r.get(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Latest transfer attempt for one file.
    pub fn latest_transfer(&self, file_id: &str) -> Result<Option<Transfer>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT id, file_id, status, bytes_transferred, updated_at, error
             FROM transfers WHERE file_id=?1 ORDER BY updated_at DESC, id DESC LIMIT 1",
        )?;
        stmt.query_row([file_id], |r| {
            Ok(Transfer {
                id: r.get(0)?,
                file_id: r.get(1)?,
                status: TransferStatus::from_db(r.get(2)?, 2)?,
                bytes_transferred: r.get(3)?,
                updated_at: r.get(4)?,
                error: r.get(5)?,
            })
        })
        .optional()
        .map_err(Error::from)
    }

    /// Files whose latest transfer is still pending, accepted, or transferring.
    pub fn active_file_records(&self, conversation_id: &str) -> Result<Vec<FileRecord>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT f.id, f.conversation_id, f.request_id, f.direction, f.name, f.size,
                    f.digest, f.local_path, f.created_at, f.kind, f.recalled_at, f.read_at
             FROM files f
             WHERE f.conversation_id=?1 AND (
                 SELECT status FROM transfers t
                 WHERE t.file_id=f.id ORDER BY t.updated_at DESC, t.id DESC LIMIT 1
             ) IN ('pending', 'accepted', 'transferring')",
        )?;
        let files = stmt
            .query_map([conversation_id], file_record_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(files)
    }

    // The file record and its initial transfer are persisted atomically.
    pub fn create_file_transfer(&mut self, file: &FileRecord, transfer: &Transfer) -> Result<()> {
        let conversation_exists: bool = self.devices.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1)",
            [&file.conversation_id],
            |r| r.get(0),
        )?;
        if !conversation_exists {
            return Err(Error::NotFound);
        }
        let tx = self
            .history
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO files (id, conversation_id, request_id, direction, name, size, digest, local_path, created_at, kind, recalled_at, read_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)", params![file.id, file.conversation_id, file.request_id, file.direction.as_str(), file.name, file.size, file.digest, file.local_path, file.created_at, file.kind.as_str(), file.recalled_at, file.read_at])?;
        tx.execute("INSERT INTO transfers (id, file_id, status, bytes_transferred, updated_at, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![transfer.id, transfer.file_id, transfer.status.as_str(), transfer.bytes_transferred, transfer.updated_at, transfer.error])?;
        // A caller must not create a file with an unrelated initial transfer.
        if transfer.file_id != file.id {
            return Err(Error::NotFound);
        }
        tx.commit()?;
        Ok(())
    }
    // Further attempts are separate transfers; no resume semantics are implied.
    pub fn create_transfer(&self, transfer: &Transfer) -> Result<()> {
        self.history.execute("INSERT INTO transfers (id, file_id, status, bytes_transferred, updated_at, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![transfer.id, transfer.file_id, transfer.status.as_str(), transfer.bytes_transferred, transfer.updated_at, transfer.error])?;
        Ok(())
    }
    pub fn update_transfer(&self, transfer: &Transfer) -> Result<()> {
        let changed = self.history.execute("UPDATE transfers SET status=?3, bytes_transferred=?4, updated_at=?5, error=?6 WHERE id=?1 AND file_id=?2", params![transfer.id, transfer.file_id, transfer.status.as_str(), transfer.bytes_transferred, transfer.updated_at, transfer.error])?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    pub fn fail_unfinished_transfers(&self, error: &str) -> Result<usize> {
        self.history.execute(
            "UPDATE transfers SET status='failed', error=?1
             WHERE status IN ('pending', 'accepted', 'transferring')",
            [error],
        ).map_err(Error::from)
    }
    pub fn update_file_location(
        &self,
        id: &str,
        local_path: Option<&str>,
        digest: Option<&str>,
    ) -> Result<()> {
        let changed = self.history.execute(
            "UPDATE files SET local_path=?2, digest=?3 WHERE id=?1",
            params![id, local_path, digest],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    pub fn files(&self, conversation_id: &str) -> Result<Vec<FileRecord>> {
        let mut stmt = self.history.prepare_cached("SELECT id, conversation_id, request_id, direction, name, size, digest, local_path, created_at, kind, recalled_at, read_at FROM files WHERE conversation_id=?1 ORDER BY created_at, id")?;
        let files = stmt
            .query_map([conversation_id], file_record_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(files)
    }
    pub fn file(&self, id: &str) -> Result<Option<FileRecord>> {
        self.history
            .query_row(
                "SELECT id, conversation_id, request_id, direction, name, size, digest,
                        local_path, created_at, kind, recalled_at, read_at
                 FROM files WHERE id=?1",
                [id],
                file_record_row,
            )
            .optional()
            .map_err(Error::from)
    }

    pub fn clear_file_recalled(&self, id: &str) -> Result<()> {
        let changed = self.history.execute(
            "UPDATE files SET recalled_at=NULL WHERE id=?1",
            [id],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub fn transfers(&self, file_id: &str) -> Result<Vec<Transfer>> {
        let mut stmt = self.history.prepare_cached("SELECT id, file_id, status, bytes_transferred, updated_at, error FROM transfers WHERE file_id=?1 ORDER BY updated_at, id")?;
        let transfers = stmt
            .query_map([file_id], |r| {
                Ok(Transfer {
                    id: r.get(0)?,
                    file_id: r.get(1)?,
                    status: TransferStatus::from_db(r.get(2)?, 2)?,
                    bytes_transferred: r.get(3)?,
                    updated_at: r.get(4)?,
                    error: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(transfers)
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(self
            .history
            .query_row(
                "SELECT device_name, download_directory, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url, web_enabled, web_port, web_tls_mode, web_tls_cert_path, web_tls_key_path FROM settings WHERE id=1",
                [],
                |r| {
                    let raw_port: i64 = r.get(11)?;
                    let web_port = u16::try_from(raw_port)
                        .ok()
                        .filter(|p| *p >= 1024)
                        .unwrap_or(DEFAULT_WEB_PORT);
                    Ok(Settings {
                        device_name: r.get(0)?,
                        download_directory: r.get(1)?,
                        pairing_notifications: r.get(2)?,
                        file_notifications: r.get(3)?,
                        message_notifications: r.get(4)?,
                        launch_at_login: r.get(5)?,
                        background_on_close: r.get(6)?,
                        file_transfer_prompt: r.get(7)?,
                        relay_enabled: r.get(8)?,
                        relay_url: r.get(9)?,
                        web_enabled: r.get(10)?,
                        web_port,
                        web_tls_mode: WebTlsMode::from_db(r.get(12)?, 12)?,
                        web_tls_cert_path: r.get(13)?,
                        web_tls_key_path: r.get(14)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        let web_port = if settings.web_port >= 1024 {
            i64::from(settings.web_port)
        } else {
            i64::from(DEFAULT_WEB_PORT)
        };
        self.history.execute(
            "INSERT INTO settings (id, device_name, download_directory, notifications_enabled, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url, web_enabled, web_port, web_tls_mode, web_tls_cert_path, web_tls_key_path) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) ON CONFLICT(id) DO UPDATE SET device_name=excluded.device_name, download_directory=excluded.download_directory, notifications_enabled=excluded.notifications_enabled, pairing_notifications=excluded.pairing_notifications, file_notifications=excluded.file_notifications, message_notifications=excluded.message_notifications, launch_at_login=excluded.launch_at_login, background_on_close=excluded.background_on_close, file_transfer_prompt=excluded.file_transfer_prompt, relay_enabled=excluded.relay_enabled, relay_url=excluded.relay_url, web_enabled=excluded.web_enabled, web_port=excluded.web_port, web_tls_mode=excluded.web_tls_mode, web_tls_cert_path=excluded.web_tls_cert_path, web_tls_key_path=excluded.web_tls_key_path",
            params![
                settings.device_name,
                settings.download_directory,
                settings.pairing_notifications || settings.file_notifications || settings.message_notifications,
                settings.pairing_notifications,
                settings.file_notifications,
                settings.message_notifications,
                settings.launch_at_login,
                settings.background_on_close,
                settings.file_transfer_prompt,
                settings.relay_enabled,
                settings.relay_url,
                settings.web_enabled,
                web_port,
                settings.web_tls_mode.as_str(),
                settings.web_tls_cert_path,
                settings.web_tls_key_path,
            ],
        )?;
        Ok(())
    }
    pub fn device_relay_settings(&self) -> Result<DeviceRelaySettings> {
        Ok(self.devices.query_row(
            "SELECT enabled, intro_seen FROM device_relay_settings WHERE id=1",
            [],
            |row| Ok(DeviceRelaySettings { enabled: row.get(0)?, intro_seen: row.get(1)? }),
        )?)
    }

    pub fn update_device_relay_settings(
        &self,
        enabled: Option<bool>,
        mark_intro_seen: bool,
    ) -> Result<DeviceRelaySettings> {
        Ok(self.devices.query_row(
            "UPDATE device_relay_settings SET enabled=coalesce(?1, enabled), \
             intro_seen=(intro_seen OR ?2) WHERE id=1 RETURNING enabled, intro_seen",
            params![enabled, mark_intro_seen],
            |row| Ok(DeviceRelaySettings { enabled: row.get(0)?, intro_seen: row.get(1)? }),
        )?)
    }

    // Only SQLite rows are deleted, never files referenced by local_path.
    pub fn clear_history(&mut self, conversation_id: &str) -> Result<()> {
        // Conversation metadata lives in the pairing store; chat rows live in
        // the encrypted history store.
        let exists: bool = self.devices.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1)",
            [conversation_id],
            |r| r.get::<_, bool>(0),
        )?;
        if !exists {
            return Err(Error::NotFound);
        }
        let tx = self
            .history
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM messages WHERE conversation_id=?1",
            [conversation_id],
        )?;
        tx.execute(
            "DELETE FROM files WHERE conversation_id=?1",
            [conversation_id],
        )?;
        tx.execute(
            "DELETE FROM conversation_read_state WHERE conversation_id=?1",
            [conversation_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_device_endpoint(&self, endpoint: &DeviceEndpoint) -> Result<()> {
        let trimmed = endpoint.address.trim();
        if trimmed.is_empty() || is_forbidden_endpoint_address(trimmed) {
            return Err(Error::InvalidEndpoint);
        }
        if endpoint.last_rtt_ms.is_some_and(|rtt| rtt < 0) {
            return Err(Error::InvalidEndpoint);
        }
        self.devices.execute(
            "INSERT INTO device_endpoints (device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id, transport_kind, address) DO UPDATE SET
               last_verified_ms = COALESCE(excluded.last_verified_ms, device_endpoints.last_verified_ms),
               last_rtt_ms = CASE
                   WHEN excluded.last_rtt_ms IS NOT NULL THEN excluded.last_rtt_ms
                   ELSE device_endpoints.last_rtt_ms
               END,
               updated_ms = MAX(device_endpoints.updated_ms, excluded.updated_ms)",
            params![
                endpoint.device_id,
                endpoint.transport_kind.as_str(),
                trimmed,
                endpoint.last_verified_ms,
                endpoint.last_rtt_ms,
                endpoint.updated_ms,
            ],
        )?;
        // 每个设备最多保留最近 MAX_ENDPOINTS_PER_DEVICE 条端点记录（按验证时间与更新时间 LRU 淘汰）。
        self.devices.execute(
            "DELETE FROM device_endpoints
             WHERE device_id = ?1
               AND (transport_kind, address) NOT IN (
                   SELECT transport_kind, address
                   FROM device_endpoints
                   WHERE device_id = ?1
                   ORDER BY COALESCE(last_verified_ms, -1) DESC, updated_ms DESC, transport_kind ASC, address ASC
                   LIMIT ?2
               )",
            params![endpoint.device_id, MAX_ENDPOINTS_PER_DEVICE as i64],
        )?;
        Ok(())
    }

    pub fn list_device_endpoints(&self, device_id: &str) -> Result<Vec<DeviceEndpoint>> {
        let mut stmt = self.devices.prepare_cached(
            "SELECT device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms
             FROM device_endpoints
             WHERE device_id = ?1
             ORDER BY
               CASE transport_kind WHEN 'awdl' THEN 0 WHEN 'lan' THEN 1 WHEN 'ipv6_direct' THEN 2 ELSE 3 END,
               COALESCE(last_verified_ms, -1) DESC,
               COALESCE(last_rtt_ms, 2147483647) ASC,
               updated_ms DESC,
               address ASC",
        )?;
        let rows = stmt
            .query_map([device_id], device_endpoint_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn remove_device_endpoint(
        &self,
        device_id: &str,
        transport_kind: EndpointTransport,
        address: &str,
    ) -> Result<bool> {
        let deleted = self.devices.execute(
            "DELETE FROM device_endpoints WHERE device_id = ?1 AND transport_kind = ?2 AND address = ?3",
            params![device_id, transport_kind.as_str(), address.trim()],
        )?;
        Ok(deleted > 0)
    }

    pub fn clear_device_endpoints(&self, device_id: &str) -> Result<usize> {
        let deleted = self.devices.execute(
            "DELETE FROM device_endpoints WHERE device_id = ?1",
            [device_id],
        )?;
        Ok(deleted)
    }
}

fn open_devices_store(path: &Path) -> Result<Connection> {
    let mut conn = Connection::open(path)?;
    initialize_devices(&mut conn)?;
    Ok(conn)
}

fn initialize_devices(conn: &mut Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=SCHEMA_VERSION).contains(&version) {
        return Err(Error::UnsupportedVersion {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    if version == 0 {
        tx.execute_batch(DEVICES_SCHEMA)?;
    }
    if version < 8 {
        tx.execute_batch(MIGRATION_DEVICES_V8)?;
    }
    if version > 0 && version < 9 {
        tx.execute_batch(MIGRATION_DEVICES_V9)?;
    }
    if version > 0 && version < 10 && !table_has_column(&tx, "devices", "pinned_at")? {
        tx.execute_batch(MIGRATION_DEVICES_V10)?;
    }
    if version > 0 && version < 11 && !table_has_column(&tx, "devices", "last_protocol_minor")? {
        tx.execute_batch(MIGRATION_DEVICES_V11)?;
    }
    if version < 12 {
        tx.execute_batch(MIGRATION_DEVICES_V12)?;
    }
    if version < SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn open_history_store(path: &Path, key: &DatabaseKey) -> Result<Connection> {
    let mut conn = Connection::open(path)?;
    initialize_history(&mut conn, key)?;
    Ok(conn)
}

fn initialize_history(conn: &mut Connection, key: &DatabaseKey) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    // The cipher settings must be applied before the first keyed read.
    apply_cipher_key(conn, key)?;
    // Verify the key before touching schema state so a mismatched key is
    // reported as a decryption failure rather than a migration error.
    conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
        .map_err(map_open_error)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    // Check inside the write transaction: concurrent openers must not migrate twice.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=HISTORY_SCHEMA_VERSION).contains(&version) {
        return Err(Error::UnsupportedVersion {
            found: version,
            supported: HISTORY_SCHEMA_VERSION,
        });
    }
    if version == 0 {
        tx.execute_batch(HISTORY_SCHEMA)?;
        tx.execute_batch(groups::MIGRATION_HISTORY_V10)?;
    } else {
        if version < 7 {
            tx.execute_batch(MIGRATION_V7)?;
        }
        if version < 8 {
            tx.execute_batch(MIGRATION_HISTORY_V8)?;
        }
        if version < 9 {
            tx.execute_batch(MIGRATION_HISTORY_V9)?;
        }
        if version < 10 {
            tx.execute_batch(groups::MIGRATION_HISTORY_V10)?;
        }
        if version < 13 {
            migrate_history_v13(&tx)?;
        }
    }
    if version < 11 {
        tx.execute_batch(groups::MIGRATION_HISTORY_V11)?;
    }
    if version < 12 {
        tx.execute_batch(groups::MIGRATION_HISTORY_V12)?;
    }
    if version < HISTORY_SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", HISTORY_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

/// Brings an old single plaintext database up to the last legacy schema before
/// splitting it. Runs in one transaction.
fn migrate_legacy_schema(conn: &mut Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=LEGACY_SCHEMA_VERSION).contains(&version) {
        return Err(Error::UnsupportedVersion {
            found: version,
            supported: LEGACY_SCHEMA_VERSION,
        });
    }
    if version == 0 {
        tx.execute_batch(SCHEMA_V1)?;
    }
    if version < 2 {
        tx.execute_batch(MIGRATION_V2)?;
    }
    if version < 3 {
        tx.execute_batch(MIGRATION_V3)?;
    }
    if version < 4 {
        tx.execute_batch(MIGRATION_V4)?;
    }
    if version < 5 {
        tx.execute_batch(MIGRATION_V5)?;
        let mut seed_stmt = tx.prepare(
            "SELECT id, last_known_address FROM devices
             WHERE last_known_address IS NOT NULL AND length(trim(last_known_address)) > 0",
        )?;
        let seeds: Vec<(String, String)> = seed_stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(seed_stmt);
        for (device_id, raw_addr) in seeds {
            if let Ok(sock) = raw_addr.trim().parse::<SocketAddr>() {
                if !sock.ip().is_loopback() && !sock.ip().is_unspecified() {
                    tx.execute(
                        "INSERT OR IGNORE INTO device_endpoints
                         (device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms)
                         VALUES (?1, 'lan', ?2, NULL, NULL, 0)",
                        params![device_id, sock.to_string()],
                    )?;
                }
            }
        }
    }
    if version < 6 {
        tx.execute_batch(MIGRATION_V6)?;
    }
    if version < 7 {
        tx.execute_batch(MIGRATION_V7)?;
    }
    if version < LEGACY_SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", LEGACY_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

/// Reads only the SQLite header; this never decrypts the database and is safe
/// to call before a key is available.
pub fn database_status(path: impl AsRef<Path>) -> Result<DatabaseStatus> {
    let path = path.as_ref();
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DatabaseStatus::Missing)
        }
        Err(err) => {
            return Err(Error::IoContext {
                operation: "stat",
                path: path.to_path_buf(),
                source: err,
            })
        }
    };
    if metadata.len() == 0 {
        return Ok(DatabaseStatus::Missing);
    }
    let mut header = [0u8; 16];
    let mut file = open_file(path)?;
    let mut filled = 0usize;
    while filled < header.len() {
        let read = with_io_context("read header", path, file.read(&mut header[filled..]))?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    if filled == header.len() && &header == SQLITE_HEADER {
        Ok(DatabaseStatus::Plaintext)
    } else {
        Ok(DatabaseStatus::Encrypted)
    }
}

/// Splits an existing plaintext single database into a plaintext
/// `devices.sqlite` and an encrypted `history.sqlite`.
///
/// Both targets are written to temporary files, fsynced, then atomically
/// replaced. The source file is only replaced by the final rename; any earlier
/// failure leaves it intact so the migration can be retried on the next launch.
pub fn migrate_plaintext_to_encrypted(
    path: impl AsRef<Path>,
    key: &DatabaseKey,
) -> Result<()> {
    let path = path.as_ref();
    let devices_path = devices_path_for(path);
    if database_status(path)? != DatabaseStatus::Plaintext {
        return Err(Error::UnexpectedFileFormat);
    }
    let devices_temp = devices_temp_path(&devices_path);
    let history_temp = encrypted_temp_path(path);
    // Stale artifacts from an interrupted run are safe to overwrite.
    for temp in [&devices_temp, &history_temp] {
        remove_file_if_exists(temp)?;
        remove_sidecars(temp)?;
    }

    let result = (|| -> Result<()> {
        // Bring the legacy single database to v6 (transactional) before copying.
        {
            let mut legacy = Connection::open(path)?;
            migrate_legacy_schema(&mut legacy)?;
        }
        create_devices_from_legacy(&devices_temp, path)?;
        create_history_from_legacy(&history_temp, path, key)?;

        // Publish devices first so a crash before the second rename leaves the
        // legacy history intact and the split can be retried idempotently.
        replace_file(&devices_temp, &devices_path)?;
        sync_parent(&devices_path)?;
        replace_file(&history_temp, path)?;
        sync_parent(path)?;
        Ok(())
    })();

    if result.is_err() {
        for temp in [&devices_temp, &history_temp] {
            let _ = remove_file_if_exists(temp);
            let _ = remove_sidecars(temp);
        }
    }
    result?;
    // Remove plaintext journal/WAL remnants after both targets are in place.
    remove_sidecars(&devices_path)?;
    remove_sidecars(path)?;
    Ok(())
}

fn create_devices_from_legacy(devices_temp: &Path, legacy_path: &Path) -> Result<()> {
    let mut conn = Connection::open(devices_temp)?;
    initialize_devices(&mut conn)?;
    conn.pragma_update(None, "foreign_keys", false)?;
    conn.execute_batch(&format!(
        "ATTACH DATABASE '{}' AS legacy;",
        escape_sql_literal(&legacy_path.to_string_lossy())
    ))?;
    for (table, columns) in [
        (
            "devices",
            "id, public_key, name, note, last_known_address, paired, pairing_state",
        ),
        ("conversations", "id, device_id, created_at"),
        (
            "device_endpoints",
            "device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms",
        ),
    ] {
        conn.execute(
            &format!("INSERT INTO {table} ({columns}) SELECT {columns} FROM legacy.{table}"),
            [],
        )?;
    }
    conn.execute_batch("DETACH DATABASE legacy;")?;
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    sync_file(devices_temp)?;
    Ok(())
}

fn create_history_from_legacy(
    history_temp: &Path,
    legacy_path: &Path,
    key: &DatabaseKey,
) -> Result<()> {
    let conn = open_encrypted_connection(history_temp, key)?;
    conn.pragma_update(None, "foreign_keys", false)?;
    conn.execute_batch(HISTORY_SCHEMA)?;
    conn.execute_batch(groups::MIGRATION_HISTORY_V10)?;
    conn.execute_batch(groups::MIGRATION_HISTORY_V11)?;
    conn.execute_batch(groups::MIGRATION_HISTORY_V12)?;
    conn.pragma_update(None, "user_version", HISTORY_SCHEMA_VERSION)?;
    // `KEY ''` tells SQLCipher the attached legacy database is plaintext.
    conn.execute_batch(&format!(
        "ATTACH DATABASE '{}' AS legacy KEY '';",
        escape_sql_literal(&legacy_path.to_string_lossy())
    ))?;
    for (table, columns) in [
        (
            "messages",
            "sender_id, id, conversation_id, direction, text, status, created_at, recalled_at, read_at",
        ),
        (
            "files",
            "id, conversation_id, request_id, direction, name, size, digest, local_path, created_at, kind, recalled_at, read_at",
        ),
        (
            "transfers",
            "id, file_id, status, bytes_transferred, updated_at, error",
        ),
        (
            "settings",
            "id, device_name, download_directory, notifications_enabled, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url",
        ),
    ] {
        conn.execute(
            &format!("INSERT INTO {table} ({columns}) SELECT {columns} FROM legacy.{table}"),
            [],
        )?;
    }
    conn.execute_batch(BACKFILL_READ_STATE_V13)?;
    conn.execute_batch("DETACH DATABASE legacy;")?;
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    sync_file(history_temp)?;
    Ok(())
}

fn apply_cipher_key(conn: &Connection, key: &DatabaseKey) -> Result<()> {
    // GUI processes have no usable stderr on Windows; SQLCipher's default
    // stderr logging can recurse during its own error path. Turn logging off
    // before the first cipher pragma (the production build also compiles
    // SQLCipher with SQLCIPHER_OMIT_LOG).
    conn.execute_batch("PRAGMA cipher_log = off; PRAGMA cipher_log_level = NONE;")?;
    conn.pragma_update(None, "cipher_compatibility", CIPHER_COMPATIBILITY)?;
    conn.pragma_update(None, "cipher_memory_security", true)?;
    conn.execute_batch(&format!("PRAGMA key = \"{}\";", raw_key_pragma(key)))?;
    Ok(())
}

fn open_encrypted_connection(path: &Path, key: &DatabaseKey) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    apply_cipher_key(&conn, key)?;
    conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
        .map_err(map_open_error)?;
    Ok(conn)
}

fn raw_key_pragma(key: &DatabaseKey) -> String {
    format!("x'{}'", hex_encode(key.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn escape_sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

fn encrypted_temp_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(format!(".encrypting-{}", std::process::id()));
    PathBuf::from(value)
}

/// Maps `history.sqlite` to `devices.sqlite` in the same directory. Other
/// history file names (mostly tests) get a unique sibling.
fn devices_path_for(history_path: &Path) -> PathBuf {
    if history_path.file_name().and_then(|name| name.to_str()) == Some("history.sqlite") {
        return history_path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join("devices.sqlite");
    }
    let mut value = history_path.as_os_str().to_os_string();
    value.push(".devices.sqlite");
    PathBuf::from(value)
}

fn devices_temp_path(devices_path: &Path) -> PathBuf {
    let mut value = devices_path.as_os_str().to_os_string();
    value.push(format!(".splitting-{}", std::process::id()));
    PathBuf::from(value)
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn with_io_context<T>(
    operation: &'static str,
    path: &Path,
    result: std::io::Result<T>,
) -> Result<T> {
    result.map_err(|source| Error::IoContext {
        operation,
        path: path.to_path_buf(),
        source,
    })
}

fn open_file(path: &Path) -> Result<File> {
    #[cfg(windows)]
    {
        with_io_context("open", path, retry_transient_windows_io(|| File::open(path)))
    }
    #[cfg(not(windows))]
    {
        with_io_context("open", path, File::open(path))
    }
}

fn sync_file(path: &Path) -> Result<()> {
    // Windows `FlushFileBuffers` requires a handle with write access; a
    // read-only `File::open` handle makes `sync_all` fail with ERROR_ACCESS_DENIED.
    let file = with_io_context(
        "open for fsync",
        path,
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path),
    )?;
    with_io_context("fsync", path, file.sync_all())
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match remove_file_retrying(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::IoContext {
            operation: "remove",
            path: path.to_path_buf(),
            source: err,
        }),
    }
}

#[cfg(windows)]
fn remove_file_retrying(path: &Path) -> std::io::Result<()> {
    retry_transient_windows_io(|| fs::remove_file(path))
}

#[cfg(not(windows))]
fn remove_file_retrying(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)
}

#[cfg(windows)]
fn retry_transient_windows_io<T>(
    mut operation: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut delay = Duration::from_millis(100);
    for attempt in 0..5 {
        match operation() {
            Ok(value) => return Ok(value),
            Err(err) if attempt < 4 && is_transient_windows_io(&err) => {
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

#[cfg(windows)]
fn is_transient_windows_io(err: &std::io::Error) -> bool {
    // ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
    matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
}

fn remove_sidecars(path: &Path) -> Result<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        remove_file_if_exists(&sidecar_path(path, suffix))?;
    }
    Ok(())
}

fn map_open_error(err: rusqlite::Error) -> Error {
    if matches!(
        &err,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::NotADatabase
    ) {
        Error::DecryptionFailed
    } else {
        Error::Sqlite(err)
    }
}

#[cfg(not(windows))]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    with_io_context("replace", destination, fs::rename(source, destination))
}

#[cfg(windows)]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let destination_path = destination.to_path_buf();
    let source_wide: Vec<u16> = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let destination_wide: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = retry_transient_windows_io(|| {
        let ok = unsafe {
            MoveFileExW(
                source_wide.as_ptr(),
                destination_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    ok.map_err(|source| Error::IoContext {
        operation: "replace",
        path: destination_path,
        source,
    })
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let directory = with_io_context("open directory", parent, File::open(parent))?;
            with_io_context("fsync directory", parent, directory.sync_all())?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<()> {
    Ok(())
}

fn is_forbidden_endpoint_address(address: &str) -> bool {
    if let Ok(sock) = address.parse::<SocketAddr>() {
        return sock.ip().is_loopback() || sock.ip().is_unspecified();
    }
    if let Ok(ip) = address.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

fn device_endpoint_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceEndpoint> {
    Ok(DeviceEndpoint {
        device_id: r.get(0)?,
        transport_kind: EndpointTransport::from_db(r.get(1)?, 1)?,
        address: r.get(2)?,
        last_verified_ms: r.get(3)?,
        last_rtt_ms: r.get(4)?,
        updated_ms: r.get(5)?,
    })
}

fn device_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Device> {
    Ok(Device {
        id: r.get(0)?,
        public_key: r.get(1)?,
        name: r.get(2)?,
        note: r.get(3)?,
        last_known_address: r.get(4)?,
        pairing_state: PairingState::from_db(r.get(5)?, 5)?,
        pinned_at: r.get(6)?,
    })
}
fn sticker_from_row_offset(r: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<Option<StickerMessage>> {
    let hash: Option<String> = r.get(offset)?;
    let Some(hash) = hash else { return Ok(None); };
    let mime: String = r.get(offset + 1)?;
    let byte_size: i64 = r.get(offset + 2)?;
    let pack_kind: String = r.get(offset + 3)?;
    let pack_kind = StickerPackKind::parse(&pack_kind).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(offset + 3, rusqlite::types::Type::Text, format!("invalid StickerPackKind: {pack_kind}").into())
    })?;
    let pack_name: String = r.get(offset + 4)?;
    let title: String = r.get(offset + 5)?;
    let asset_state: String = r.get(offset + 6)?;
    let asset_state = StickerAssetState::parse(&asset_state).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(offset + 6, rusqlite::types::Type::Text, format!("invalid StickerAssetState: {asset_state}").into())
    })?;
    Ok(Some(StickerMessage { hash, mime, byte_size, pack_kind, pack_name, title, asset_state }))
}

fn message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        sender_id: r.get(0)?,
        id: r.get(1)?,
        conversation_id: r.get(2)?,
        direction: Direction::from_db(r.get(3)?, 3)?,
        text: r.get(4)?,
        format: MessageFormat::from_db(r.get(9)?, 9)?,
        status: MessageStatus::from_db(r.get(5)?, 5)?,
        created_at: r.get(6)?,
        recalled_at: r.get(7)?,
        read_at: r.get(8)?,
        sticker: sticker_from_row_offset(r, 10)?,
    })
}

fn file_record_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileRecord> {
    Ok(FileRecord {
        id: r.get(0)?,
        conversation_id: r.get(1)?,
        request_id: r.get(2)?,
        direction: Direction::from_db(r.get(3)?, 3)?,
        name: r.get(4)?,
        size: r.get(5)?,
        digest: r.get(6)?,
        local_path: r.get(7)?,
        created_at: r.get(8)?,
        kind: FileKind::from_db(r.get(9)?, 9)?,
        recalled_at: r.get(10)?,
        read_at: r.get(11)?,
    })
}

fn timeline_entry_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineEntry> {
    let item_kind: String = r.get(0)?;
    match item_kind.as_str() {
        "message" => Ok(TimelineEntry::Message(Message {
            sender_id: r.get(14)?,
            id: r.get(1)?,
            conversation_id: r.get(2)?,
            direction: Direction::from_db(r.get(3)?, 3)?,
            text: r.get(7)?,
            format: MessageFormat::from_db(r.get(16)?, 16)?,
            status: MessageStatus::from_db(r.get(8)?, 8)?,
            created_at: r.get(4)?,
            recalled_at: r.get(5)?,
            read_at: r.get(6)?,
            sticker: sticker_from_row_offset(r, 17)?,
        })),
        "file" => Ok(TimelineEntry::File(FileRecord {
            id: r.get(1)?,
            conversation_id: r.get(2)?,
            request_id: r.get(15)?,
            direction: Direction::from_db(r.get(3)?, 3)?,
            name: r.get(10)?,
            size: r.get(11)?,
            digest: r.get(12)?,
            local_path: r.get(13)?,
            created_at: r.get(4)?,
            kind: FileKind::from_db(r.get(9)?, 9)?,
            recalled_at: r.get(5)?,
            read_at: r.get(6)?,
        })),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("invalid timeline item kind: {other}").into(),
        )),
    }
}

// Plaintext pairing/device store. It deliberately does not depend on the
// history database key so a lost or reset key cannot discard pairing state.
const DEVICES_SCHEMA: &str = r#"
CREATE TABLE devices (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    public_key BLOB NOT NULL CHECK(length(public_key)>0),
    name TEXT NOT NULL,
    note TEXT,
    last_known_address TEXT,
    paired INTEGER NOT NULL CHECK(paired IN (0, 1)),
    pairing_state TEXT NOT NULL DEFAULT 'none' CHECK(pairing_state IN ('none', 'pending_confirmation', 'commit_uncertain', 'available')),
    pinned_at INTEGER,
    last_protocol_minor INTEGER CHECK(last_protocol_minor BETWEEN 0 AND 65535)
);
CREATE TABLE conversations (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL
);
CREATE TABLE device_endpoints (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    transport_kind TEXT NOT NULL CHECK(transport_kind IN ('awdl', 'lan', 'ipv6_direct', 'relay')),
    address TEXT NOT NULL CHECK(length(address)>0),
    last_verified_ms INTEGER,
    last_rtt_ms INTEGER CHECK(last_rtt_ms IS NULL OR last_rtt_ms >= 0),
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY(device_id, transport_kind, address)
);
CREATE INDEX device_endpoints_device_order ON device_endpoints(device_id, last_verified_ms DESC, updated_ms DESC);
"#;

const MIGRATION_DEVICES_V8: &str = r#"
CREATE TABLE device_relay_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    intro_seen INTEGER NOT NULL DEFAULT 0 CHECK(intro_seen IN (0, 1))
);
INSERT INTO device_relay_settings (id) VALUES (1);
"#;

const MIGRATION_DEVICES_V9: &str = r#"
CREATE TABLE device_endpoints_v9 (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    transport_kind TEXT NOT NULL CHECK(transport_kind IN ('awdl', 'lan', 'ipv6_direct', 'relay')),
    address TEXT NOT NULL CHECK(length(address)>0),
    last_verified_ms INTEGER,
    last_rtt_ms INTEGER CHECK(last_rtt_ms IS NULL OR last_rtt_ms >= 0),
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY(device_id, transport_kind, address)
);
INSERT INTO device_endpoints_v9 (device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms)
SELECT device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms FROM device_endpoints;
DROP TABLE device_endpoints;
ALTER TABLE device_endpoints_v9 RENAME TO device_endpoints;
CREATE INDEX device_endpoints_device_order ON device_endpoints(device_id, last_verified_ms DESC, updated_ms DESC);
"#;

const MIGRATION_DEVICES_V10: &str = "ALTER TABLE devices ADD COLUMN pinned_at INTEGER;";
const MIGRATION_DEVICES_V11: &str = "ALTER TABLE devices ADD COLUMN last_protocol_minor INTEGER CHECK(last_protocol_minor BETWEEN 0 AND 65535);";
const MIGRATION_DEVICES_V12: &str = r#"
CREATE TABLE IF NOT EXISTS device_avatars (
    device_id TEXT PRIMARY KEY NOT NULL,
    data BLOB CHECK(length(data) BETWEEN 1 AND 262144),
    custom INTEGER NOT NULL CHECK(custom = 0 OR (custom = 1 AND device_id = '' AND data IS NOT NULL)),
    version INTEGER NOT NULL CHECK(version > 0)
);
"#;

const MIGRATION_HISTORY_V8: &str = "ALTER TABLE messages ADD COLUMN format TEXT NOT NULL DEFAULT 'plain' CHECK(format IN ('plain', 'markdown'));";

const MIGRATION_HISTORY_V9: &str = r#"
ALTER TABLE messages ADD COLUMN sticker_hash TEXT;
ALTER TABLE messages ADD COLUMN sticker_mime TEXT;
ALTER TABLE messages ADD COLUMN sticker_byte_size INTEGER;
ALTER TABLE messages ADD COLUMN sticker_pack_kind TEXT;
ALTER TABLE messages ADD COLUMN sticker_pack_name TEXT;
ALTER TABLE messages ADD COLUMN sticker_title TEXT;
ALTER TABLE messages ADD COLUMN sticker_asset_state TEXT;
"#;

// Encrypted chat history. Conversation metadata lives in the plaintext device
// store, so messages/files intentionally carry only a conversation id.
const HISTORY_SCHEMA: &str = r#"
CREATE TABLE messages (
    sender_id TEXT NOT NULL CHECK(length(sender_id)>0),
    id TEXT NOT NULL CHECK(length(id)>0),
    conversation_id TEXT NOT NULL CHECK(length(conversation_id)>0),
    direction TEXT NOT NULL CHECK(direction IN ('incoming', 'outgoing')),
    text TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    recalled_at INTEGER,
    read_at INTEGER,
    format TEXT NOT NULL DEFAULT 'plain' CHECK(format IN ('plain', 'markdown')),
    sticker_hash TEXT,
    sticker_mime TEXT,
    sticker_byte_size INTEGER,
    sticker_pack_kind TEXT,
    sticker_pack_name TEXT,
    sticker_title TEXT,
    sticker_asset_state TEXT,
    PRIMARY KEY(sender_id, id),
    CHECK((direction='incoming' AND status='received') OR
          (direction='outgoing' AND status IN ('pending', 'acknowledged', 'failed', 'unknown')))
);
CREATE INDEX messages_conversation ON messages(conversation_id, created_at);
CREATE INDEX messages_conversation_order ON messages(conversation_id, created_at, id);
CREATE TABLE files (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    conversation_id TEXT NOT NULL CHECK(length(conversation_id)>0),
    request_id TEXT NOT NULL CHECK(length(request_id)>0),
    direction TEXT NOT NULL CHECK(direction IN ('incoming', 'outgoing')),
    name TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size>=0),
    digest TEXT,
    local_path TEXT,
    created_at INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'file' CHECK(kind IN ('file', 'image')),
    recalled_at INTEGER,
    read_at INTEGER
);
CREATE INDEX files_conversation ON files(conversation_id, created_at);
CREATE INDEX files_conversation_order ON files(conversation_id, created_at, id);
CREATE TABLE transfers (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending', 'accepted', 'transferring', 'completed', 'failed', 'rejected')),
    bytes_transferred INTEGER NOT NULL CHECK(bytes_transferred>=0),
    updated_at INTEGER NOT NULL,
    error TEXT
);
CREATE INDEX transfers_file ON transfers(file_id, updated_at);
CREATE TABLE conversation_read_state (
    conversation_id TEXT PRIMARY KEY NOT NULL CHECK(length(conversation_id)>0),
    last_read_created_at INTEGER NOT NULL,
    last_read_kind TEXT NOT NULL CHECK(last_read_kind IN ('message', 'file')),
    last_read_id TEXT NOT NULL CHECK(length(last_read_id)>0),
    updated_at INTEGER NOT NULL
);
CREATE TABLE settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    device_name TEXT,
    download_directory TEXT,
    notifications_enabled INTEGER NOT NULL CHECK(notifications_enabled IN (0, 1)),
    pairing_notifications INTEGER NOT NULL DEFAULT 1 CHECK(pairing_notifications IN (0, 1)),
    file_notifications INTEGER NOT NULL DEFAULT 1 CHECK(file_notifications IN (0, 1)),
    message_notifications INTEGER NOT NULL DEFAULT 1 CHECK(message_notifications IN (0, 1)),
    launch_at_login INTEGER NOT NULL CHECK(launch_at_login IN (0, 1)),
    background_on_close INTEGER NOT NULL CHECK(background_on_close IN (0, 1)),
    file_transfer_prompt INTEGER NOT NULL DEFAULT 1 CHECK(file_transfer_prompt IN (0, 1)),
    relay_enabled INTEGER NOT NULL DEFAULT 0 CHECK(relay_enabled IN (0, 1)),
    relay_url TEXT,
    web_enabled INTEGER NOT NULL DEFAULT 0 CHECK(web_enabled IN (0, 1)),
    web_port INTEGER NOT NULL DEFAULT 47891 CHECK(web_port BETWEEN 1024 AND 65535),
    web_tls_mode TEXT NOT NULL DEFAULT 'off' CHECK(web_tls_mode IN ('off', 'custom_pem', 'self_signed')),
    web_tls_cert_path TEXT,
    web_tls_key_path TEXT
);
"#;

const BACKFILL_READ_STATE_V13: &str = r#"
INSERT OR IGNORE INTO conversation_read_state
    (conversation_id, last_read_created_at, last_read_kind, last_read_id, updated_at)
SELECT conversation_id, created_at, item_kind, id, created_at
FROM (
    SELECT conversation_id, created_at, item_kind, id,
           ROW_NUMBER() OVER (
               PARTITION BY conversation_id
               ORDER BY created_at DESC, item_kind DESC, id DESC
           ) AS rn
    FROM (
        SELECT conversation_id, created_at, 'message' AS item_kind, id
        FROM messages
        WHERE direction='incoming' AND recalled_at IS NULL
        UNION ALL
        SELECT conversation_id, created_at, 'file' AS item_kind, id
        FROM files
        WHERE direction='incoming' AND recalled_at IS NULL
    )
) WHERE rn = 1;
"#;

fn migrate_history_v13(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = tx.prepare("PRAGMA table_info(settings)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            existing.insert(name);
        }
    }
    for (col, ddl) in [
        (
            "web_enabled",
            "ALTER TABLE settings ADD COLUMN web_enabled INTEGER NOT NULL DEFAULT 0 CHECK(web_enabled IN (0, 1))",
        ),
        (
            "web_port",
            "ALTER TABLE settings ADD COLUMN web_port INTEGER NOT NULL DEFAULT 47891 CHECK(web_port BETWEEN 1024 AND 65535)",
        ),
        (
            "web_tls_mode",
            "ALTER TABLE settings ADD COLUMN web_tls_mode TEXT NOT NULL DEFAULT 'off' CHECK(web_tls_mode IN ('off', 'custom_pem', 'self_signed'))",
        ),
        (
            "web_tls_cert_path",
            "ALTER TABLE settings ADD COLUMN web_tls_cert_path TEXT",
        ),
        (
            "web_tls_key_path",
            "ALTER TABLE settings ADD COLUMN web_tls_key_path TEXT",
        ),
    ] {
        if !existing.contains(col) {
            tx.execute_batch(ddl)?;
        }
    }
    tx.execute_batch(BACKFILL_READ_STATE_V13)?;
    Ok(())
}

const SCHEMA_V1: &str = r#"
CREATE TABLE devices (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    public_key BLOB NOT NULL CHECK(length(public_key)>0),
    name TEXT NOT NULL,
    note TEXT,
    last_known_address TEXT,
    paired INTEGER NOT NULL CHECK(paired IN (0, 1))
);
CREATE TABLE conversations (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL
);
CREATE TABLE messages (
    sender_id TEXT NOT NULL CHECK(length(sender_id)>0),
    id TEXT NOT NULL CHECK(length(id)>0),
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK(direction IN ('incoming', 'outgoing')),
    text TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(sender_id, id),
    CHECK((direction='incoming' AND status='received') OR
          (direction='outgoing' AND status IN ('pending', 'acknowledged', 'failed', 'unknown')))
);
CREATE INDEX messages_conversation ON messages(conversation_id, created_at);
CREATE TABLE files (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL CHECK(length(request_id)>0),
    direction TEXT NOT NULL CHECK(direction IN ('incoming', 'outgoing')),
    name TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size>=0),
    digest TEXT,
    local_path TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX files_conversation ON files(conversation_id, created_at);
CREATE TABLE transfers (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending', 'accepted', 'transferring', 'completed', 'failed', 'rejected')),
    bytes_transferred INTEGER NOT NULL CHECK(bytes_transferred>=0),
    updated_at INTEGER NOT NULL,
    error TEXT
);
CREATE INDEX transfers_file ON transfers(file_id, updated_at);
CREATE TABLE settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    download_directory TEXT,
    notifications_enabled INTEGER NOT NULL CHECK(notifications_enabled IN (0, 1)),
    launch_at_login INTEGER NOT NULL CHECK(launch_at_login IN (0, 1)),
    background_on_close INTEGER NOT NULL CHECK(background_on_close IN (0, 1))
);
"#;

const MIGRATION_V2: &str = r#"
ALTER TABLE settings ADD COLUMN device_name TEXT;
ALTER TABLE settings ADD COLUMN pairing_notifications INTEGER NOT NULL DEFAULT 1 CHECK(pairing_notifications IN (0, 1));
ALTER TABLE settings ADD COLUMN file_notifications INTEGER NOT NULL DEFAULT 1 CHECK(file_notifications IN (0, 1));
ALTER TABLE settings ADD COLUMN message_notifications INTEGER NOT NULL DEFAULT 1 CHECK(message_notifications IN (0, 1));
UPDATE settings SET pairing_notifications=notifications_enabled, file_notifications=notifications_enabled, message_notifications=notifications_enabled;
"#;

// Legacy `paired` rows become `available` to preserve what the caller stored at
// the time; the flag itself was never proof of a completed pairing protocol, and
// callers must re-verify identity on every connection regardless of this state.
const MIGRATION_V3: &str = r#"
ALTER TABLE devices ADD COLUMN pairing_state TEXT NOT NULL DEFAULT 'none' CHECK(pairing_state IN ('none', 'pending_confirmation', 'commit_uncertain', 'available'));
UPDATE devices SET pairing_state='available' WHERE paired=1;
"#;

const MIGRATION_V4: &str = r#"
ALTER TABLE settings ADD COLUMN file_transfer_prompt INTEGER NOT NULL DEFAULT 1 CHECK(file_transfer_prompt IN (0, 1));
"#;

const MIGRATION_V5: &str = r#"
CREATE TABLE device_endpoints (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    transport_kind TEXT NOT NULL CHECK(transport_kind IN ('awdl', 'lan', 'relay')),
    address TEXT NOT NULL CHECK(length(address)>0),
    last_verified_ms INTEGER,
    last_rtt_ms INTEGER CHECK(last_rtt_ms IS NULL OR last_rtt_ms >= 0),
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY(device_id, transport_kind, address)
);
CREATE INDEX device_endpoints_device_order ON device_endpoints(device_id, last_verified_ms DESC, updated_ms DESC);
"#;

const MIGRATION_V6: &str = r#"
ALTER TABLE settings ADD COLUMN relay_enabled INTEGER NOT NULL DEFAULT 0 CHECK(relay_enabled IN (0, 1));
ALTER TABLE settings ADD COLUMN relay_url TEXT;
"#;

const MIGRATION_V7: &str = r#"
ALTER TABLE messages ADD COLUMN recalled_at INTEGER;
ALTER TABLE messages ADD COLUMN read_at INTEGER;
ALTER TABLE files ADD COLUMN kind TEXT NOT NULL DEFAULT 'file' CHECK(kind IN ('file', 'image'));
ALTER TABLE files ADD COLUMN recalled_at INTEGER;
ALTER TABLE files ADD COLUMN read_at INTEGER;
CREATE INDEX messages_conversation_order ON messages(conversation_id, created_at, id);
CREATE INDEX files_conversation_order ON files(conversation_id, created_at, id);
CREATE TABLE conversation_read_state (
    conversation_id TEXT PRIMARY KEY NOT NULL CHECK(length(conversation_id)>0),
    last_read_created_at INTEGER NOT NULL,
    last_read_kind TEXT NOT NULL CHECK(last_read_kind IN ('message', 'file')),
    last_read_id TEXT NOT NULL CHECK(length(last_read_id)>0),
    updated_at INTEGER NOT NULL
);
"#;

#[cfg(test)]
mod tests;
