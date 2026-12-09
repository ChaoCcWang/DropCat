// SQLite stores application history, not private identity keys or session keys.
// Timestamps are Unix milliseconds supplied by the caller. Online status is ephemeral.
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub const SCHEMA_VERSION: i64 = 6;
pub const MAX_ENDPOINTS_PER_DEVICE: usize = 16;

#[derive(Debug)]
pub enum Error {
    Sqlite(rusqlite::Error),
    UnsupportedVersion { found: i64, supported: i64 },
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
            Self::UnsupportedVersion { found, supported } => write!(
                f,
                "unsupported database version {found}; this release supports versions 0 through {supported}"
            ),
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
            _ => None,
        }
    }
}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

macro_rules! db_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            fn as_str(self) -> &'static str { match self { $(Self::$variant => $value),+ } }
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
db_enum!(MessageStatus { Pending => "pending", Acknowledged => "acknowledged", Failed => "failed", Unknown => "unknown", Received => "received" });
db_enum!(TransferStatus { Pending => "pending", Accepted => "accepted", Transferring => "transferring", Completed => "completed", Failed => "failed", Rejected => "rejected" });
// Persistence for pairing progress. `available` records what the caller stored;
// the stored state alone never proves the peer completed its side.
db_enum!(PairingState { None => "none", PendingConfirmation => "pending_confirmation", CommitUncertain => "commit_uncertain", Available => "available" });
db_enum!(EndpointTransport { Awdl => "awdl", Lan => "lan", Relay => "relay" });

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
    pub status: MessageStatus,
    pub created_at: i64,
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
        }
    }
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::initialize(Connection::open(path)?)
    }
    pub fn open_in_memory() -> Result<Self> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        // Check inside the write transaction: concurrent openers must not migrate twice.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !(0..=SCHEMA_VERSION).contains(&version) {
            return Err(Error::UnsupportedVersion {
                found: version,
                supported: SCHEMA_VERSION,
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
        if version < SCHEMA_VERSION {
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(Self { conn })
    }

    // Inserts must not claim a completed pairing; only update_pairing_state moves
    // trust forward. Conflicts refresh display data and keep the existing state.
    pub fn save_device(&self, device: &Device) -> Result<()> {
        if device.pairing_state == PairingState::Available && self.device(&device.id)?.is_none() {
            return Err(Error::InvalidPairingTransition);
        }
        let changed = self.conn.execute(
            "INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, note=excluded.note, last_known_address=excluded.last_known_address
             WHERE devices.public_key = excluded.public_key",
            params![device.id, device.public_key, device.name, device.note, device.last_known_address, device.pairing_state == PairingState::Available, device.pairing_state.as_str()],
        )?;
        if changed == 0 {
            return Err(Error::IdentityMismatch);
        }
        Ok(())
    }

    pub fn device(&self, id: &str) -> Result<Option<Device>> {
        Ok(self.conn.query_row("SELECT id, public_key, name, note, last_known_address, pairing_state FROM devices WHERE id=?1", [id], device_row).optional()?)
    }
    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self.conn.prepare("SELECT id, public_key, name, note, last_known_address, pairing_state FROM devices ORDER BY name, id")?;
        let devices = stmt
            .query_map([], device_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(devices)
    }
    /// 删除设备及其全部本地会话数据（会话、消息、文件、传输记录与端点），
    /// 只会删除 SQLite 记录，绝不删除磁盘上已保存的文件。
    pub fn delete_device_session(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",
            [id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(Error::NotFound);
        }
        // conversations 对 devices 是 ON DELETE RESTRICT，必须先删会话；
        // messages/files/transfers 随会话级联删除，device_endpoints 随设备级联删除。
        tx.execute("DELETE FROM conversations WHERE device_id=?1", [id])?;
        tx.execute("DELETE FROM devices WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    // Retain the device and all history; caller handles best-effort remote notification.
    pub fn unpair_device(&self, id: &str) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE devices SET pairing_state='none', paired=0 WHERE id=?1",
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
        let changed = self.conn.execute(
            "UPDATE devices SET pairing_state=?2, paired=(?2='available') WHERE id=?1 AND pairing_state IN (?3, ?4, ?5, ?6)",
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
            let exists: bool = self.conn.query_row(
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
        self.conn.execute(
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
            .conn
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
    // never overwrites status, including an already acknowledged outgoing message.
    pub fn insert_message(&mut self, message: &Message) -> Result<InsertMessage> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx.query_row("SELECT sender_id, id, conversation_id, direction, text, status, created_at FROM messages WHERE sender_id=?1 AND id=?2", params![message.sender_id, message.id], message_row).optional()?;
        if let Some(old) = existing {
            if old.conversation_id != message.conversation_id
                || old.direction != message.direction
                || old.text != message.text
                || old.created_at != message.created_at
            {
                return Err(Error::MessageConflict);
            }
            tx.commit()?;
            return Ok(InsertMessage::Duplicate);
        }
        tx.execute("INSERT INTO messages (sender_id, id, conversation_id, direction, text, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", params![message.sender_id, message.id, message.conversation_id, message.direction.as_str(), message.text, message.status.as_str(), message.created_at])?;
        tx.commit()?;
        Ok(InsertMessage::Inserted)
    }
    pub fn messages(&self, conversation_id: &str) -> Result<Vec<Message>> {
        let mut stmt = self.conn.prepare("SELECT sender_id, id, conversation_id, direction, text, status, created_at FROM messages WHERE conversation_id=?1 ORDER BY created_at, sender_id, id")?;
        let messages = stmt
            .query_map([conversation_id], message_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(messages)
    }
    // This only updates outgoing messages. The caller must update to Acknowledged
    // only after receiving a valid peer acknowledgement.
    pub fn set_message_status(
        &self,
        sender_id: &str,
        id: &str,
        status: MessageStatus,
    ) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE messages SET status=?3 WHERE sender_id=?1 AND id=?2 AND direction='outgoing' AND (status<>'acknowledged' OR ?3='acknowledged')",
            params![sender_id, id, status.as_str()],
        )?;
        if changed == 0 {
            let acknowledged: bool = self.conn.query_row(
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

    // The file record and its initial transfer are persisted atomically.
    pub fn create_file_transfer(&mut self, file: &FileRecord, transfer: &Transfer) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO files (id, conversation_id, request_id, direction, name, size, digest, local_path, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params![file.id, file.conversation_id, file.request_id, file.direction.as_str(), file.name, file.size, file.digest, file.local_path, file.created_at])?;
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
        self.conn.execute("INSERT INTO transfers (id, file_id, status, bytes_transferred, updated_at, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![transfer.id, transfer.file_id, transfer.status.as_str(), transfer.bytes_transferred, transfer.updated_at, transfer.error])?;
        Ok(())
    }
    pub fn update_transfer(&self, transfer: &Transfer) -> Result<()> {
        let changed = self.conn.execute("UPDATE transfers SET status=?3, bytes_transferred=?4, updated_at=?5, error=?6 WHERE id=?1 AND file_id=?2", params![transfer.id, transfer.file_id, transfer.status.as_str(), transfer.bytes_transferred, transfer.updated_at, transfer.error])?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    pub fn update_file_location(
        &self,
        id: &str,
        local_path: Option<&str>,
        digest: Option<&str>,
    ) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE files SET local_path=?2, digest=?3 WHERE id=?1",
            params![id, local_path, digest],
        )?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    pub fn files(&self, conversation_id: &str) -> Result<Vec<FileRecord>> {
        let mut stmt = self.conn.prepare("SELECT id, conversation_id, request_id, direction, name, size, digest, local_path, created_at FROM files WHERE conversation_id=?1 ORDER BY created_at, id")?;
        let files = stmt
            .query_map([conversation_id], |r| {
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
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(files)
    }
    pub fn transfers(&self, file_id: &str) -> Result<Vec<Transfer>> {
        let mut stmt = self.conn.prepare("SELECT id, file_id, status, bytes_transferred, updated_at, error FROM transfers WHERE file_id=?1 ORDER BY updated_at, id")?;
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
            .conn
            .query_row(
                "SELECT device_name, download_directory, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url FROM settings WHERE id=1",
                [],
                |r| {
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
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (id, device_name, download_directory, notifications_enabled, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) ON CONFLICT(id) DO UPDATE SET device_name=excluded.device_name, download_directory=excluded.download_directory, notifications_enabled=excluded.notifications_enabled, pairing_notifications=excluded.pairing_notifications, file_notifications=excluded.file_notifications, message_notifications=excluded.message_notifications, launch_at_login=excluded.launch_at_login, background_on_close=excluded.background_on_close, file_transfer_prompt=excluded.file_transfer_prompt, relay_enabled=excluded.relay_enabled, relay_url=excluded.relay_url",
            params![settings.device_name, settings.download_directory, settings.pairing_notifications || settings.file_notifications || settings.message_notifications, settings.pairing_notifications, settings.file_notifications, settings.message_notifications, settings.launch_at_login, settings.background_on_close, settings.file_transfer_prompt, settings.relay_enabled, settings.relay_url],
        )?;
        Ok(())
    }
    // Only SQLite rows are deleted, never files referenced by local_path.
    pub fn clear_history(&mut self, conversation_id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1)",
            [conversation_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::NotFound);
        }
        tx.execute(
            "DELETE FROM messages WHERE conversation_id=?1",
            [conversation_id],
        )?;
        tx.execute(
            "DELETE FROM files WHERE conversation_id=?1",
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
        self.conn.execute(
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
        self.conn.execute(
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
        let mut stmt = self.conn.prepare(
            "SELECT device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms
             FROM device_endpoints
             WHERE device_id = ?1
             ORDER BY
               CASE transport_kind WHEN 'awdl' THEN 0 WHEN 'lan' THEN 1 ELSE 2 END,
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
        let deleted = self.conn.execute(
            "DELETE FROM device_endpoints WHERE device_id = ?1 AND transport_kind = ?2 AND address = ?3",
            params![device_id, transport_kind.as_str(), address.trim()],
        )?;
        Ok(deleted > 0)
    }

    pub fn clear_device_endpoints(&self, device_id: &str) -> Result<usize> {
        let deleted = self.conn.execute(
            "DELETE FROM device_endpoints WHERE device_id = ?1",
            [device_id],
        )?;
        Ok(deleted)
    }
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
    })
}
fn message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        sender_id: r.get(0)?,
        id: r.get(1)?,
        conversation_id: r.get(2)?,
        direction: Direction::from_db(r.get(3)?, 3)?,
        text: r.get(4)?,
        status: MessageStatus::from_db(r.get(5)?, 5)?,
        created_at: r.get(6)?,
    })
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

#[cfg(test)]
mod tests;
