//! Encrypted group-chat persistence stored inside `history.sqlite` (schema v10+).
//!
//! Group metadata, membership, sender cursors, subkeys, Sender Keys, signed
//! envelopes, delivery bitmasks, and asset states live exclusively in the
//! SQLCipher-encrypted history database so plaintext `devices.sqlite` never
//! leaks group names, social graphs, or message counts.

use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};

use crate::{Result, Storage};

pub(crate) const MIGRATION_HISTORY_V10: &str = r#"
CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    name TEXT NOT NULL CHECK(length(name)>0),
    owner_device_id TEXT NOT NULL CHECK(length(owner_device_id)>0),
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    status TEXT NOT NULL CHECK(status IN ('active', 'left', 'removed', 'dissolved')),
    hub_ids_json TEXT NOT NULL,
    local_slot INTEGER,
    pinned_at INTEGER,
    pending_control_epoch INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS group_manifests (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    manifest_json TEXT NOT NULL,
    signature BLOB NOT NULL,
    signer_device_id TEXT NOT NULL CHECK(length(signer_device_id)>0),
    created_at INTEGER NOT NULL,
    PRIMARY KEY(group_id, epoch)
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL CHECK(length(device_id)>0),
    member_slot INTEGER NOT NULL CHECK(member_slot>=0),
    spki BLOB NOT NULL CHECK(length(spki)>0),
    display_name TEXT NOT NULL,
    joined_epoch INTEGER NOT NULL CHECK(joined_epoch>=1),
    removed_at_epoch INTEGER,
    state TEXT NOT NULL CHECK(state IN ('active', 'left_pending_epoch', 'left', 'removed')),
    subkey_epoch INTEGER,
    ed25519_pub BLOB,
    x25519_pub BLOB,
    subkey_cert BLOB,
    leave_seq INTEGER,
    PRIMARY KEY(group_id, device_id),
    UNIQUE(group_id, member_slot)
);
CREATE INDEX IF NOT EXISTS group_members_device ON group_members(device_id, state);

CREATE TABLE IF NOT EXISTS group_sender_cursors (
    group_id TEXT PRIMARY KEY NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sender_gen INTEGER NOT NULL CHECK(sender_gen>0),
    last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq>=0)
);

CREATE TABLE IF NOT EXISTS group_local_subkeys (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    ed25519_secret BLOB NOT NULL,
    x25519_secret BLOB NOT NULL,
    subkey_cert BLOB NOT NULL,
    PRIMARY KEY(group_id, epoch)
);

CREATE TABLE IF NOT EXISTS group_sender_keys (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    sender_device_id TEXT NOT NULL CHECK(length(sender_device_id)>0),
    sender_key BLOB NOT NULL,
    PRIMARY KEY(group_id, epoch, sender_device_id)
);

CREATE TABLE IF NOT EXISTS group_key_wraps (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    sender_device_id TEXT NOT NULL CHECK(length(sender_device_id)>0),
    recipient_device_id TEXT NOT NULL CHECK(length(recipient_device_id)>0),
    wrap_blob BLOB NOT NULL,
    PRIMARY KEY(group_id, epoch, sender_device_id, recipient_device_id)
);

CREATE TABLE IF NOT EXISTS group_events (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sender_id TEXT NOT NULL CHECK(length(sender_id)>0),
    sender_slot INTEGER NOT NULL CHECK(sender_slot>=0),
    sender_gen INTEGER NOT NULL CHECK(sender_gen>0),
    sender_seq INTEGER NOT NULL CHECK(sender_seq>0),
    msg_id TEXT NOT NULL CHECK(length(msg_id)>0),
    epoch INTEGER NOT NULL CHECK(epoch>=1),
    hlc_ms INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL CHECK(hlc_counter>=0),
    received_at INTEGER NOT NULL,
    event_kind TEXT NOT NULL CHECK(event_kind IN ('text', 'markdown', 'sticker', 'image', 'file', 'recall', 'member_leave', 'tombstone')),
    plaintext_json TEXT,
    raw_envelope BLOB,
    ciphertext_hash BLOB NOT NULL,
    acked_mask INTEGER NOT NULL DEFAULT 0,
    recalled_by_seq INTEGER,
    local_outbox INTEGER NOT NULL DEFAULT 0 CHECK(local_outbox IN (0, 1)),
    PRIMARY KEY(group_id, sender_id, sender_gen, sender_seq),
    UNIQUE(group_id, sender_id, msg_id)
);
CREATE INDEX IF NOT EXISTS group_events_hlc ON group_events(group_id, hlc_ms, hlc_counter, sender_slot, sender_seq);
CREATE INDEX IF NOT EXISTS group_events_outbox ON group_events(group_id, local_outbox, sender_seq);

CREATE TABLE IF NOT EXISTS group_assets (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL CHECK(length(file_id)>0),
    sha256 TEXT NOT NULL CHECK(length(sha256)>0),
    kind TEXT NOT NULL CHECK(kind IN ('image', 'file')),
    name TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size>=0),
    mime TEXT NOT NULL,
    owner_device_id TEXT NOT NULL CHECK(length(owner_device_id)>0),
    state TEXT NOT NULL CHECK(state IN (
        'available', 'fetching', 'unavailable', 'lost',
        'source_offline', 'file_missing', 'file_modified', 'blocked_by_relay_limit'
    )),
    local_path TEXT,
    thumb_path TEXT,
    shared_until_ms INTEGER,
    holders_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY(group_id, file_id)
);
CREATE INDEX IF NOT EXISTS group_assets_sha256 ON group_assets(group_id, sha256);

CREATE TABLE IF NOT EXISTS group_read_state (
    group_id TEXT PRIMARY KEY NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    last_read_hlc_ms INTEGER NOT NULL,
    last_read_received_at INTEGER NOT NULL
);
"#;

pub(crate) const MIGRATION_HISTORY_V11: &str = r#"
CREATE TABLE group_subkey_certs (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    cert BLOB NOT NULL,
    PRIMARY KEY(group_id, epoch, device_id)
);
CREATE TABLE group_invites (
    group_id TEXT PRIMARY KEY NOT NULL,
    manifest_json TEXT
);
"#;

pub(crate) const MIGRATION_HISTORY_V12: &str = r#"
CREATE TABLE group_read_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    proof BLOB NOT NULL
);
CREATE INDEX group_read_proofs_sync ON group_read_proofs(group_id, id);
CREATE TABLE group_message_reads (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sender_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    reader_id TEXT NOT NULL,
    PRIMARY KEY(group_id, sender_id, msg_id, epoch, reader_id)
) WITHOUT ROWID;
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStatus {
    Active,
    Left,
    Removed,
    Dissolved,
}

impl GroupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Left => "left",
            Self::Removed => "removed",
            Self::Dissolved => "dissolved",
        }
    }

    pub fn from_db(s: &str, col: usize) -> rusqlite::Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "left" => Ok(Self::Left),
            "removed" => Ok(Self::Removed),
            "dissolved" => Ok(Self::Dissolved),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid group status: {other}").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMemberState {
    Active,
    LeftPendingEpoch,
    Left,
    Removed,
}

impl GroupMemberState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::LeftPendingEpoch => "left_pending_epoch",
            Self::Left => "left",
            Self::Removed => "removed",
        }
    }

    pub fn from_db(s: &str, col: usize) -> rusqlite::Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "left_pending_epoch" => Ok(Self::LeftPendingEpoch),
            "left" => Ok(Self::Left),
            "removed" => Ok(Self::Removed),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid group member state: {other}").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEventKind {
    Text,
    Markdown,
    Sticker,
    Image,
    File,
    Recall,
    MemberLeave,
    Tombstone,
}

impl GroupEventKind {
    pub fn is_message(self) -> bool {
        matches!(
            self,
            Self::Text | Self::Markdown | Self::Sticker | Self::Image | Self::File
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Sticker => "sticker",
            Self::Image => "image",
            Self::File => "file",
            Self::Recall => "recall",
            Self::MemberLeave => "member_leave",
            Self::Tombstone => "tombstone",
        }
    }

    pub fn from_db(s: &str, col: usize) -> rusqlite::Result<Self> {
        match s {
            "text" => Ok(Self::Text),
            "markdown" => Ok(Self::Markdown),
            "sticker" => Ok(Self::Sticker),
            "image" => Ok(Self::Image),
            "file" => Ok(Self::File),
            "recall" => Ok(Self::Recall),
            "member_leave" => Ok(Self::MemberLeave),
            "tombstone" => Ok(Self::Tombstone),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid group event kind: {other}").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupAssetKind {
    Image,
    File,
}

impl GroupAssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::File => "file",
        }
    }

    pub fn from_db(s: &str, col: usize) -> rusqlite::Result<Self> {
        match s {
            "image" => Ok(Self::Image),
            "file" => Ok(Self::File),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid group asset kind: {other}").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupAssetState {
    Available,
    Fetching,
    Unavailable,
    Lost,
    SourceOffline,
    FileMissing,
    FileModified,
    BlockedByRelayLimit,
}

impl GroupAssetState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Fetching => "fetching",
            Self::Unavailable => "unavailable",
            Self::Lost => "lost",
            Self::SourceOffline => "source_offline",
            Self::FileMissing => "file_missing",
            Self::FileModified => "file_modified",
            Self::BlockedByRelayLimit => "blocked_by_relay_limit",
        }
    }

    pub fn from_db(s: &str, col: usize) -> rusqlite::Result<Self> {
        match s {
            "available" => Ok(Self::Available),
            "fetching" => Ok(Self::Fetching),
            "unavailable" => Ok(Self::Unavailable),
            "lost" => Ok(Self::Lost),
            "source_offline" => Ok(Self::SourceOffline),
            "file_missing" => Ok(Self::FileMissing),
            "file_modified" => Ok(Self::FileModified),
            "blocked_by_relay_limit" => Ok(Self::BlockedByRelayLimit),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid group asset state: {other}").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroup {
    pub id: String,
    pub name: String,
    pub owner_device_id: String,
    pub epoch: u32,
    pub status: GroupStatus,
    pub hub_ids_json: String,
    pub local_slot: Option<u16>,
    pub pinned_at: Option<i64>,
    pub pending_control_epoch: Option<u32>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroupManifest {
    pub group_id: String,
    pub epoch: u32,
    pub manifest_json: String,
    pub signature: Vec<u8>,
    pub signer_device_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroupMember {
    pub group_id: String,
    pub device_id: String,
    pub member_slot: u16,
    pub spki: Vec<u8>,
    pub display_name: String,
    pub joined_epoch: u32,
    pub removed_at_epoch: Option<u32>,
    pub state: GroupMemberState,
    pub subkey_epoch: Option<u32>,
    pub ed25519_pub: Option<Vec<u8>>,
    pub x25519_pub: Option<Vec<u8>>,
    pub subkey_cert: Option<Vec<u8>>,
    pub leave_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSenderCursor {
    pub sender_gen: u64,
    pub last_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLocalSubkey {
    pub group_id: String,
    pub epoch: u32,
    pub ed25519_secret: Vec<u8>,
    pub x25519_secret: Vec<u8>,
    pub subkey_cert: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKeyWrap {
    pub group_id: String,
    pub epoch: u32,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub wrap_blob: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroupEvent {
    pub group_id: String,
    pub sender_id: String,
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub sender_seq: u64,
    pub msg_id: String,
    pub epoch: u32,
    pub hlc_ms: i64,
    pub hlc_counter: u32,
    pub received_at: i64,
    pub event_kind: GroupEventKind,
    pub plaintext_json: Option<String>,
    pub raw_envelope: Option<Vec<u8>>,
    pub ciphertext_hash: Vec<u8>,
    pub acked_mask: u64,
    pub recalled_by_seq: Option<u64>,
    pub local_outbox: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessagePreview {
    pub timestamp_ms: i64,
    pub kind: GroupEventKind,
    pub text: Option<String>,
    pub sender_id: String,
    pub sender_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEventInsertOutcome {
    Inserted,
    Duplicate,
    ForkConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroupAsset {
    pub group_id: String,
    pub file_id: String,
    pub sha256: String,
    pub kind: GroupAssetKind,
    pub name: String,
    pub size: u64,
    pub mime: String,
    pub owner_device_id: String,
    pub state: GroupAssetState,
    pub local_path: Option<String>,
    pub thumb_path: Option<String>,
    pub shared_until_ms: Option<i64>,
    pub holders_json: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupReadState {
    pub last_read_hlc_ms: i64,
    pub last_read_received_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncVectorEntry {
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub contiguous_seq: u64,
    pub ahead_mask: u64,
}

fn random_sender_gen() -> Result<u64> {
    let mut buf = [0u8; 8];
    getrandom::getrandom(&mut buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "getrandom failed"))?;
    // Keep within positive signed i64 range for SQLite INTEGER compatibility.
    let val = u64::from_be_bytes(buf) & ((1u64 << 62) - 1);
    Ok(if val == 0 { 1 } else { val })
}

fn group_row(r: &Row<'_>) -> rusqlite::Result<StoredGroup> {
    Ok(StoredGroup {
        id: r.get(0)?,
        name: r.get(1)?,
        owner_device_id: r.get(2)?,
        epoch: r.get::<_, i64>(3)? as u32,
        status: GroupStatus::from_db(&r.get::<_, String>(4)?, 4)?,
        hub_ids_json: r.get(5)?,
        local_slot: r.get::<_, Option<i64>>(6)?.map(|v| v as u16),
        pinned_at: r.get(7)?,
        pending_control_epoch: r.get::<_, Option<i64>>(8)?.map(|v| v as u32),
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn member_row(r: &Row<'_>) -> rusqlite::Result<StoredGroupMember> {
    Ok(StoredGroupMember {
        group_id: r.get(0)?,
        device_id: r.get(1)?,
        member_slot: r.get::<_, i64>(2)? as u16,
        spki: r.get(3)?,
        display_name: r.get(4)?,
        joined_epoch: r.get::<_, i64>(5)? as u32,
        removed_at_epoch: r.get::<_, Option<i64>>(6)?.map(|v| v as u32),
        state: GroupMemberState::from_db(&r.get::<_, String>(7)?, 7)?,
        subkey_epoch: r.get::<_, Option<i64>>(8)?.map(|v| v as u32),
        ed25519_pub: r.get(9)?,
        x25519_pub: r.get(10)?,
        subkey_cert: r.get(11)?,
        leave_seq: r.get::<_, Option<i64>>(12)?.map(|v| v as u64),
    })
}

fn event_row(r: &Row<'_>) -> rusqlite::Result<StoredGroupEvent> {
    Ok(StoredGroupEvent {
        group_id: r.get(0)?,
        sender_id: r.get(1)?,
        sender_slot: r.get::<_, i64>(2)? as u16,
        sender_gen: r.get::<_, i64>(3)? as u64,
        sender_seq: r.get::<_, i64>(4)? as u64,
        msg_id: r.get(5)?,
        epoch: r.get::<_, i64>(6)? as u32,
        hlc_ms: r.get(7)?,
        hlc_counter: r.get::<_, i64>(8)? as u32,
        received_at: r.get(9)?,
        event_kind: GroupEventKind::from_db(&r.get::<_, String>(10)?, 10)?,
        plaintext_json: r.get(11)?,
        raw_envelope: r.get(12)?,
        ciphertext_hash: r.get(13)?,
        acked_mask: r.get::<_, i64>(14)? as u64,
        recalled_by_seq: r.get::<_, Option<i64>>(15)?.map(|v| v as u64),
        local_outbox: r.get::<_, i64>(16)? != 0,
    })
}

fn asset_row(r: &Row<'_>) -> rusqlite::Result<StoredGroupAsset> {
    Ok(StoredGroupAsset {
        group_id: r.get(0)?,
        file_id: r.get(1)?,
        sha256: r.get(2)?,
        kind: GroupAssetKind::from_db(&r.get::<_, String>(3)?, 3)?,
        name: r.get(4)?,
        size: r.get::<_, i64>(5)? as u64,
        mime: r.get(6)?,
        owner_device_id: r.get(7)?,
        state: GroupAssetState::from_db(&r.get::<_, String>(8)?, 8)?,
        local_path: r.get(9)?,
        thumb_path: r.get(10)?,
        shared_until_ms: r.get(11)?,
        holders_json: r.get(12)?,
    })
}

fn insert_group_asset(conn: &rusqlite::Connection, asset: &StoredGroupAsset) -> Result<()> {
    conn.execute(
        "INSERT INTO group_assets (group_id, file_id, sha256, kind, name, size, mime, owner_device_id,
         state, local_path, thumb_path, shared_until_ms, holders_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(group_id, file_id) DO NOTHING",
        params![asset.group_id, asset.file_id, asset.sha256, asset.kind.as_str(), asset.name, asset.size as i64,
            asset.mime, asset.owner_device_id, asset.state.as_str(), asset.local_path, asset.thumb_path,
            asset.shared_until_ms, asset.holders_json],
    )?;
    Ok(())
}

impl Storage {
    /// Commit the signed control record and its materialized membership together.
    pub fn apply_group_manifest(
        &self,
        group: &StoredGroup,
        manifest: &StoredGroupManifest,
        members: &[StoredGroupMember],
        local_device_id: &str,
        keys: Option<(&StoredLocalSubkey, &[u8])>,
    ) -> Result<()> {
        let tx = self.history.unchecked_transaction()?;
        let previous = self.get_group(&group.id)?;
        if previous
            .as_ref()
            .is_some_and(|g| g.epoch.checked_add(1) != Some(group.epoch))
            || (previous.is_none()
                && !members
                    .iter()
                    .any(|m| m.device_id == local_device_id && m.joined_epoch == group.epoch))
        {
            return Err(crate::Error::MessageConflict);
        }
        self.upsert_group(group)?;
        self.save_group_manifest(manifest)?;
        for member in members {
            self.upsert_group_member(member)?;
        }
        if let Some((subkey, sender_key)) = keys {
            if previous.is_some() && members.iter().any(|m| m.joined_epoch == group.epoch) {
                // New members cannot acknowledge messages before this epoch. Start a new
                // generation with sequence 1 so their sync vectors need no hidden prefix.
                self.history.execute(
                    "DELETE FROM group_sender_cursors WHERE group_id = ?1",
                    [&group.id],
                )?;
            }
            self.save_group_local_subkey(subkey)?;
            self.save_group_sender_key(&group.id, group.epoch, local_device_id, sender_key)?;
            self.save_group_subkey_cert(
                &group.id,
                group.epoch,
                local_device_id,
                &subkey.subkey_cert,
            )?;
        } else {
            self.delete_group_sending_keys(&group.id, local_device_id)?;
            if group.status == GroupStatus::Dissolved
                || members.iter().any(|member| {
                    member.device_id == local_device_id && member.removed_at_epoch.is_some()
                })
            {
                self.history.execute(
                    "UPDATE group_events SET local_outbox = 0 WHERE group_id = ?1
                     AND sender_id = ?2 AND event_kind = 'member_leave' AND local_outbox = 1",
                    params![group.id, local_device_id],
                )?;
            }
        }
        self.history
            .execute("DELETE FROM group_invites WHERE group_id = ?1", [&group.id])?;
        tx.commit()?;
        Ok(())
    }

    /// Keep explicit declines from older clients even though new groups no longer require confirmation.
    pub fn has_declined_group_invite(&self, group_id: &str) -> Result<bool> {
        Ok(self.history.query_row(
            "SELECT EXISTS(SELECT 1 FROM group_invites WHERE group_id = ?1 AND manifest_json IS NULL)",
            [group_id], |row| row.get(0),
        )?)
    }

    pub fn save_group_subkey_cert(
        &self,
        group_id: &str,
        epoch: u32,
        device_id: &str,
        cert: &[u8],
    ) -> Result<bool> {
        Ok(self.history.execute(
            "INSERT INTO group_subkey_certs (group_id, epoch, device_id, cert) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_id, epoch, device_id) DO NOTHING",
            params![group_id, epoch, device_id, cert],
        )? != 0)
    }

    pub fn get_group_subkey_cert(
        &self,
        group_id: &str,
        epoch: u32,
        device_id: &str,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self.history.query_row(
            "SELECT cert FROM group_subkey_certs WHERE group_id = ?1 AND epoch = ?2 AND device_id = ?3",
            params![group_id, epoch, device_id], |row| row.get(0),
        ).optional()?)
    }

    pub fn has_group_subkey_cert(&self, group_id: &str, device_id: &str) -> Result<bool> {
        Ok(self
            .history
            .query_row(
                "SELECT 1 FROM group_subkey_certs WHERE group_id = ?1 AND device_id = ?2 LIMIT 1",
                params![group_id, device_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn group_subkey_certs(&self, group_id: &str, epoch: u32) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT cert FROM group_subkey_certs WHERE group_id = ?1 AND epoch = ?2 ORDER BY device_id",
        )?;
        let rows = stmt
            .query_map(params![group_id, epoch], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn group_clock(&self, group_id: &str) -> Result<Option<(i64, u32)>> {
        Ok(self
            .history
            .query_row(
                "SELECT hlc_ms, hlc_counter FROM group_events WHERE group_id = ?1
             ORDER BY hlc_ms DESC, hlc_counter DESC LIMIT 1",
                [group_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    pub fn upsert_group(&self, group: &StoredGroup) -> Result<()> {
        self.history.execute(
            "INSERT INTO groups (
                id, name, owner_device_id, epoch, status, hub_ids_json,
                local_slot, pinned_at, pending_control_epoch, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                owner_device_id = excluded.owner_device_id,
                epoch = excluded.epoch,
                status = excluded.status,
                hub_ids_json = excluded.hub_ids_json,
                local_slot = excluded.local_slot,
                pinned_at = COALESCE(excluded.pinned_at, groups.pinned_at),
                pending_control_epoch = excluded.pending_control_epoch,
                updated_at = excluded.updated_at",
            params![
                group.id,
                group.name,
                group.owner_device_id,
                group.epoch as i64,
                group.status.as_str(),
                group.hub_ids_json,
                group.local_slot.map(|v| v as i64),
                group.pinned_at,
                group.pending_control_epoch.map(|v| v as i64),
                group.created_at,
                group.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn set_group_pinned(&self, group_id: &str, pinned_at: Option<i64>) -> Result<bool> {
        let updated = self.history.execute(
            "UPDATE groups SET pinned_at = ?2 WHERE id = ?1",
            params![group_id, pinned_at],
        )?;
        Ok(updated > 0)
    }

    pub fn set_group_status(
        &self,
        group_id: &str,
        status: GroupStatus,
        pending_control_epoch: Option<u32>,
        updated_at: i64,
    ) -> Result<bool> {
        let updated = self.history.execute(
            "UPDATE groups SET status = ?2, pending_control_epoch = ?3, updated_at = ?4 WHERE id = ?1",
            params![
                group_id,
                status.as_str(),
                pending_control_epoch.map(|v| v as i64),
                updated_at
            ],
        )?;
        Ok(updated > 0)
    }

    pub fn get_group(&self, group_id: &str) -> Result<Option<StoredGroup>> {
        let row = self
            .history
            .query_row(
                "SELECT id, name, owner_device_id, epoch, status, hub_ids_json,
                        local_slot, pinned_at, pending_control_epoch, created_at, updated_at
                 FROM groups WHERE id = ?1",
                [group_id],
                group_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_groups(&self) -> Result<Vec<StoredGroup>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT id, name, owner_device_id, epoch, status, hub_ids_json,
                    local_slot, pinned_at, pending_control_epoch, created_at, updated_at
             FROM groups
             ORDER BY COALESCE(pinned_at, 0) DESC, updated_at DESC, id ASC",
        )?;
        let rows = stmt
            .query_map([], group_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn save_group_manifest(&self, manifest: &StoredGroupManifest) -> Result<()> {
        self.history.execute(
            "INSERT OR IGNORE INTO group_manifests
             (group_id, epoch, manifest_json, signature, signer_device_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                manifest.group_id,
                manifest.epoch as i64,
                manifest.manifest_json,
                manifest.signature,
                manifest.signer_device_id,
                manifest.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_group_manifests_from(
        &self,
        group_id: &str,
        from_epoch: u32,
    ) -> Result<Vec<StoredGroupManifest>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, epoch, manifest_json, signature, signer_device_id, created_at
             FROM group_manifests
             WHERE group_id = ?1 AND epoch >= ?2
             ORDER BY epoch ASC",
        )?;
        let rows = stmt
            .query_map(params![group_id, from_epoch as i64], |r| {
                Ok(StoredGroupManifest {
                    group_id: r.get(0)?,
                    epoch: r.get::<_, i64>(1)? as u32,
                    manifest_json: r.get(2)?,
                    signature: r.get(3)?,
                    signer_device_id: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_group_manifest(
        &self,
        group_id: &str,
        epoch: u32,
    ) -> Result<Option<StoredGroupManifest>> {
        Ok(self
            .history
            .query_row(
                "SELECT manifest_json, signature, signer_device_id, created_at FROM group_manifests
             WHERE group_id = ?1 AND epoch = ?2",
                params![group_id, epoch],
                |row| {
                    Ok(StoredGroupManifest {
                        group_id: group_id.to_owned(),
                        epoch,
                        manifest_json: row.get(0)?,
                        signature: row.get(1)?,
                        signer_device_id: row.get(2)?,
                        created_at: row.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn upsert_group_member(&self, member: &StoredGroupMember) -> Result<()> {
        self.history.execute(
            "INSERT INTO group_members (
                group_id, device_id, member_slot, spki, display_name,
                joined_epoch, removed_at_epoch, state,
                subkey_epoch, ed25519_pub, x25519_pub, subkey_cert, leave_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(group_id, device_id) DO UPDATE SET
                display_name = excluded.display_name,
                removed_at_epoch = COALESCE(excluded.removed_at_epoch, group_members.removed_at_epoch),
                state = excluded.state,
                subkey_epoch = COALESCE(excluded.subkey_epoch, group_members.subkey_epoch),
                ed25519_pub = COALESCE(excluded.ed25519_pub, group_members.ed25519_pub),
                x25519_pub = COALESCE(excluded.x25519_pub, group_members.x25519_pub),
                subkey_cert = COALESCE(excluded.subkey_cert, group_members.subkey_cert),
                leave_seq = COALESCE(excluded.leave_seq, group_members.leave_seq)",
            params![
                member.group_id,
                member.device_id,
                member.member_slot as i64,
                member.spki,
                member.display_name,
                member.joined_epoch as i64,
                member.removed_at_epoch.map(|v| v as i64),
                member.state.as_str(),
                member.subkey_epoch.map(|v| v as i64),
                member.ed25519_pub,
                member.x25519_pub,
                member.subkey_cert,
                member.leave_seq.map(|v| v as i64),
            ],
        )?;
        Ok(())
    }

    pub fn update_group_member_subkey(
        &self,
        group_id: &str,
        device_id: &str,
        epoch: u32,
        ed25519_pub: &[u8],
        x25519_pub: &[u8],
        subkey_cert: &[u8],
    ) -> Result<bool> {
        let updated = self.history.execute(
            "UPDATE group_members
             SET subkey_epoch = ?3, ed25519_pub = ?4, x25519_pub = ?5, subkey_cert = ?6
             WHERE group_id = ?1 AND device_id = ?2
               AND (subkey_epoch IS NULL OR subkey_epoch <= ?3)",
            params![
                group_id,
                device_id,
                epoch as i64,
                ed25519_pub,
                x25519_pub,
                subkey_cert
            ],
        )?;
        Ok(updated > 0)
    }

    pub fn mark_group_member_left_pending(
        &self,
        group_id: &str,
        device_id: &str,
        leave_seq: u64,
    ) -> Result<bool> {
        let updated = self.history.execute(
            "UPDATE group_members
             SET state = 'left_pending_epoch', leave_seq = ?3
             WHERE group_id = ?1 AND device_id = ?2 AND state = 'active'",
            params![group_id, device_id, leave_seq as i64],
        )?;
        Ok(updated > 0)
    }

    pub fn get_group_member(
        &self,
        group_id: &str,
        device_id: &str,
    ) -> Result<Option<StoredGroupMember>> {
        let row = self
            .history
            .query_row(
                "SELECT group_id, device_id, member_slot, spki, display_name,
                        joined_epoch, removed_at_epoch, state,
                        subkey_epoch, ed25519_pub, x25519_pub, subkey_cert, leave_seq
                 FROM group_members
                 WHERE group_id = ?1 AND device_id = ?2",
                params![group_id, device_id],
                member_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_undecrypted_group_events(
        &self,
        group_id: &str,
        epoch: u32,
        sender_id: &str,
    ) -> Result<Vec<StoredGroupEvent>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                    epoch, hlc_ms, hlc_counter, received_at, event_kind,
                    plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                    recalled_by_seq, local_outbox
             FROM group_events
             WHERE group_id = ?1 AND epoch = ?2 AND sender_id = ?3
               AND plaintext_json IS NULL
             ORDER BY sender_seq ASC",
        )?;
        let rows = stmt
            .query_map(params![group_id, epoch as i64, sender_id], event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn update_group_event_plaintext(
        &self,
        group_id: &str,
        sender_slot: u16,
        sender_gen: u64,
        sender_seq: u64,
        plaintext_json: &str,
        asset: Option<&StoredGroupAsset>,
    ) -> Result<bool> {
        let tx = self.history.unchecked_transaction()?;
        let rows = self.history.execute(
            "UPDATE group_events
             SET plaintext_json = ?5
             WHERE group_id = ?1 AND sender_slot = ?2 AND sender_gen = ?3 AND sender_seq = ?4",
            params![
                group_id,
                sender_slot as i64,
                sender_gen as i64,
                sender_seq as i64,
                plaintext_json,
            ],
        )?;
        if let Some(asset) = asset {
            self.insert_group_asset(asset)?;
        }
        tx.commit()?;
        Ok(rows > 0)
    }

    pub fn list_group_members(&self, group_id: &str) -> Result<Vec<StoredGroupMember>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, device_id, member_slot, spki, display_name,
                    joined_epoch, removed_at_epoch, state,
                    subkey_epoch, ed25519_pub, x25519_pub, subkey_cert, leave_seq
             FROM group_members
             WHERE group_id = ?1
             ORDER BY member_slot ASC",
        )?;
        let rows = stmt
            .query_map([group_id], member_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn list_active_group_peer_spkis(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT DISTINCT gm.device_id, gm.spki
             FROM group_members gm
             INNER JOIN groups g ON g.id = gm.group_id
             WHERE g.status = 'active' AND gm.state = 'active'",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// TLS admission only; group and frame authorization is checked after the handshake.
    pub fn has_group_transport_peer(&self, device_id: &str, spki: &[u8]) -> Result<bool> {
        Ok(self
            .history
            .query_row(
                "SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
             WHERE m.device_id = ?1 AND m.spki = ?2
               AND (m.state = 'active' OR (m.removed_at_epoch IS NOT NULL AND g.status = 'active'))
               AND g.status IN ('active', 'left', 'dissolved') LIMIT 1",
                params![device_id, spki],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn active_group_peer_spki(
        &self,
        device_id: &str,
    ) -> Result<Option<(Vec<String>, Vec<u8>)>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT m.group_id, m.spki
             FROM group_members m
             JOIN groups g ON g.id = m.group_id
             WHERE m.device_id = ?1 AND m.state = 'active' AND g.status = 'active'",
        )?;
        let mut group_ids = Vec::new();
        let mut spki: Option<Vec<u8>> = None;
        let rows = stmt.query_map([device_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (gid, key) = row?;
            if let Some(existing) = &spki {
                if existing != &key {
                    continue;
                }
            } else {
                spki = Some(key);
            }
            group_ids.push(gid);
        }
        Ok(spki.map(|k| (group_ids, k)))
    }

    pub fn ensure_sender_cursor(&self, group_id: &str) -> Result<StoredSenderCursor> {
        if let Some(existing) = self.get_sender_cursor(group_id)? {
            return Ok(existing);
        }
        let sender_gen = random_sender_gen()?;
        self.history.execute(
            "INSERT OR IGNORE INTO group_sender_cursors (group_id, sender_gen, last_seq)
             VALUES (?1, ?2, 0)",
            params![group_id, sender_gen as i64],
        )?;
        Ok(self
            .get_sender_cursor(group_id)?
            .unwrap_or(StoredSenderCursor {
                sender_gen,
                last_seq: 0,
            }))
    }

    pub fn get_sender_cursor(&self, group_id: &str) -> Result<Option<StoredSenderCursor>> {
        let row = self
            .history
            .query_row(
                "SELECT sender_gen, last_seq FROM group_sender_cursors WHERE group_id = ?1",
                [group_id],
                |r| {
                    Ok(StoredSenderCursor {
                        sender_gen: r.get::<_, i64>(0)? as u64,
                        last_seq: r.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Fast-forwards local cursor (e.g. after snapshot rollback alignment with Hub).
    pub fn advance_sender_cursor_to(
        &self,
        group_id: &str,
        sender_gen: u64,
        min_last_seq: u64,
    ) -> Result<()> {
        self.history.execute(
            "INSERT INTO group_sender_cursors (group_id, sender_gen, last_seq)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id) DO UPDATE SET
               last_seq = CASE
                 WHEN group_sender_cursors.sender_gen = excluded.sender_gen
                 THEN MAX(group_sender_cursors.last_seq, excluded.last_seq)
                 ELSE group_sender_cursors.last_seq
               END",
            params![group_id, sender_gen as i64, min_last_seq as i64],
        )?;
        Ok(())
    }

    /// Atomically allocates `(sender_gen, next_seq)` inside an IMMEDIATE
    /// transaction and persists the caller-built event in the same transaction.
    pub fn allocate_and_insert_local_group_event<F>(
        &mut self,
        group_id: &str,
        build_event: F,
    ) -> Result<StoredGroupEvent>
    where
        F: FnOnce(u64, u64) -> Result<StoredGroupEvent>,
    {
        self.allocate_group_event_with_asset(group_id, None, build_event)
    }

    pub fn allocate_group_event_with_asset<F>(
        &mut self,
        group_id: &str,
        asset: Option<&StoredGroupAsset>,
        build_event: F,
    ) -> Result<StoredGroupEvent>
    where
        F: FnOnce(u64, u64) -> Result<StoredGroupEvent>,
    {
        let tx = self
            .history
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<(u64, u64)> = tx
            .query_row(
                "SELECT sender_gen, last_seq FROM group_sender_cursors WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .optional()?;
        let (sender_gen, next_seq) = match current {
            Some((gen, last)) => {
                let next = last.saturating_add(1);
                tx.execute(
                    "UPDATE group_sender_cursors SET last_seq = ?2 WHERE group_id = ?1",
                    params![group_id, next as i64],
                )?;
                (gen, next)
            }
            None => {
                let gen = random_sender_gen()?;
                tx.execute(
                    "INSERT INTO group_sender_cursors (group_id, sender_gen, last_seq)
                     VALUES (?1, ?2, 1)",
                    params![group_id, gen as i64],
                )?;
                (gen, 1)
            }
        };
        let event = build_event(sender_gen, next_seq)?;
        tx.execute(
            "INSERT INTO group_events (
                group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                epoch, hlc_ms, hlc_counter, received_at, event_kind,
                plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                recalled_by_seq, local_outbox
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                event.group_id,
                event.sender_id,
                event.sender_slot as i64,
                event.sender_gen as i64,
                event.sender_seq as i64,
                event.msg_id,
                event.epoch as i64,
                event.hlc_ms,
                event.hlc_counter as i64,
                event.received_at,
                event.event_kind.as_str(),
                event.plaintext_json,
                event.raw_envelope,
                event.ciphertext_hash,
                event.acked_mask as i64,
                event.recalled_by_seq.map(|v| v as i64),
                if event.local_outbox { 1i64 } else { 0i64 },
            ],
        )?;
        tx.execute(
            "UPDATE groups SET updated_at = MAX(updated_at, ?2) WHERE id = ?1",
            params![group_id, event.hlc_ms],
        )?;
        if event.event_kind == GroupEventKind::MemberLeave {
            tx.execute(
                "UPDATE group_members SET state = 'left_pending_epoch', leave_seq = ?3
                 WHERE group_id = ?1 AND device_id = ?2 AND state = 'active'",
                params![group_id, event.sender_id, event.sender_seq as i64],
            )?;
            tx.execute(
                "UPDATE groups SET status = 'left' WHERE id = ?1",
                [group_id],
            )?;
            tx.execute(
                "DELETE FROM group_local_subkeys WHERE group_id = ?1",
                [group_id],
            )?;
            tx.execute(
                "DELETE FROM group_sender_keys WHERE group_id = ?1 AND sender_device_id = ?2",
                params![group_id, event.sender_id],
            )?;
        }
        if let Some(asset) = asset {
            insert_group_asset(&tx, asset)?;
        }
        tx.commit()?;
        Ok(event)
    }

    /// Inserts a remote/synced group event enforcing First-Seen-Wins fork detection.
    pub fn insert_group_event(&self, event: &StoredGroupEvent) -> Result<GroupEventInsertOutcome> {
        self.insert_group_event_with_asset(event, None)
    }

    pub fn insert_group_event_with_asset(
        &self,
        event: &StoredGroupEvent,
        asset: Option<&StoredGroupAsset>,
    ) -> Result<GroupEventInsertOutcome> {
        let existing_hash: Option<Vec<u8>> = self
            .history
            .query_row(
                "SELECT ciphertext_hash FROM group_events
                 WHERE group_id = ?1 AND sender_id = ?2 AND sender_gen = ?3 AND sender_seq = ?4",
                params![
                    event.group_id,
                    event.sender_id,
                    event.sender_gen as i64,
                    event.sender_seq as i64,
                ],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(hash) = existing_hash {
            return if hash == event.ciphertext_hash {
                Ok(GroupEventInsertOutcome::Duplicate)
            } else {
                Ok(GroupEventInsertOutcome::ForkConflict)
            };
        }
        // Also guard duplicate msg_id by same sender.
        let existing_msg: Option<i64> = self
            .history
            .query_row(
                "SELECT 1 FROM group_events WHERE group_id = ?1 AND sender_id = ?2 AND msg_id = ?3",
                params![event.group_id, event.sender_id, event.msg_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing_msg.is_some() {
            return Ok(GroupEventInsertOutcome::ForkConflict);
        }

        let tx = self.history.unchecked_transaction()?;
        self.history.execute(
            "INSERT INTO group_events (
                group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                epoch, hlc_ms, hlc_counter, received_at, event_kind,
                plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                recalled_by_seq, local_outbox
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                event.group_id,
                event.sender_id,
                event.sender_slot as i64,
                event.sender_gen as i64,
                event.sender_seq as i64,
                event.msg_id,
                event.epoch as i64,
                event.hlc_ms,
                event.hlc_counter as i64,
                event.received_at,
                event.event_kind.as_str(),
                event.plaintext_json,
                event.raw_envelope,
                event.ciphertext_hash,
                event.acked_mask as i64,
                event.recalled_by_seq.map(|v| v as i64),
                if event.local_outbox { 1i64 } else { 0i64 },
            ],
        )?;
        self.history.execute(
            "UPDATE groups SET updated_at = MAX(updated_at, ?2) WHERE id = ?1",
            params![event.group_id, event.hlc_ms],
        )?;
        if event.event_kind == GroupEventKind::MemberLeave {
            self.mark_group_member_left_pending(
                &event.group_id,
                &event.sender_id,
                event.sender_seq,
            )?;
        }
        if let Some(asset) = asset {
            self.insert_group_asset(asset)?;
        }
        tx.commit()?;
        Ok(GroupEventInsertOutcome::Inserted)
    }

    /// Replaces the original event ciphertext/plaintext with a tombstone while
    /// keeping `(sender_gen, sender_seq)` intact so SyncVector never stalls.
    pub fn apply_group_event_tombstone(
        &self,
        group_id: &str,
        sender_id: &str,
        target_msg_id: &str,
        recalled_by_seq: u64,
    ) -> Result<bool> {
        let updated = self.history.execute(
            "UPDATE group_events
             SET event_kind = 'tombstone',
                 plaintext_json = NULL,
                 raw_envelope = NULL,
                 recalled_by_seq = ?4
             WHERE group_id = ?1 AND sender_id = ?2 AND msg_id = ?3",
            params![group_id, sender_id, target_msg_id, recalled_by_seq as i64],
        )?;
        Ok(updated > 0)
    }

    /// Monotonically ORs delivery bits into `acked_mask`. Returns `(changed, new_mask)`.
    pub fn merge_group_event_ack_mask(
        &self,
        group_id: &str,
        sender_slot: u16,
        sender_gen: u64,
        sender_seq: u64,
        mask: u64,
    ) -> Result<Option<(bool, u64)>> {
        let current: Option<u64> = self
            .history
            .query_row(
                "SELECT acked_mask FROM group_events
                 WHERE group_id = ?1 AND sender_slot = ?2 AND sender_gen = ?3 AND sender_seq = ?4",
                params![
                    group_id,
                    sender_slot as i64,
                    sender_gen as i64,
                    sender_seq as i64
                ],
                |r| Ok(r.get::<_, i64>(0)? as u64),
            )
            .optional()?;
        let Some(old) = current else {
            return Ok(None);
        };
        let merged = old | mask;
        if merged == old {
            return Ok(Some((false, old)));
        }
        self.history.execute(
            "UPDATE group_events SET acked_mask = ?5
             WHERE group_id = ?1 AND sender_slot = ?2 AND sender_gen = ?3 AND sender_seq = ?4",
            params![
                group_id,
                sender_slot as i64,
                sender_gen as i64,
                sender_seq as i64,
                merged as i64,
            ],
        )?;
        Ok(Some((true, merged)))
    }

    /// Bulk-applies a watermark ACK bit for all events `sender_seq <= upto_seq`.
    pub fn merge_group_watermark_ack(
        &self,
        group_id: &str,
        sender_slot: u16,
        sender_gen: u64,
        upto_seq: u64,
        acker_bit: u64,
    ) -> Result<Vec<(u64, u64)>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT sender_seq, acked_mask FROM group_events
             WHERE group_id = ?1 AND sender_slot = ?2 AND sender_gen = ?3 AND sender_seq <= ?4
               AND (acked_mask & ?5) != ?5",
        )?;
        let to_update: Vec<(u64, u64)> = stmt
            .query_map(
                params![
                    group_id,
                    sender_slot as i64,
                    sender_gen as i64,
                    upto_seq as i64,
                    acker_bit as i64,
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        (r.get::<_, i64>(1)? as u64) | acker_bit,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for &(seq, merged) in &to_update {
            self.history.execute(
                "UPDATE group_events SET acked_mask = ?5
                 WHERE group_id = ?1 AND sender_slot = ?2 AND sender_gen = ?3 AND sender_seq = ?4",
                params![
                    group_id,
                    sender_slot as i64,
                    sender_gen as i64,
                    seq as i64,
                    merged as i64,
                ],
            )?;
        }
        Ok(to_update)
    }

    pub fn clear_group_outbox_flag(
        &self,
        group_id: &str,
        sender_id: &str,
        sender_gen: u64,
        sender_seq: u64,
    ) -> Result<()> {
        self.history.execute(
            "UPDATE group_events SET local_outbox = 0
             WHERE group_id = ?1 AND sender_id = ?2 AND sender_gen = ?3 AND sender_seq = ?4
               AND event_kind != 'member_leave'",
            params![group_id, sender_id, sender_gen as i64, sender_seq as i64],
        )?;
        Ok(())
    }

    pub fn pending_group_leave(&self, group_id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .history
            .query_row(
                "SELECT raw_envelope FROM group_events WHERE group_id = ?1 AND local_outbox = 1
             AND event_kind = 'member_leave' AND raw_envelope IS NOT NULL LIMIT 1",
                [group_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn list_group_outbox(&self, group_id: &str) -> Result<Vec<StoredGroupEvent>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                    epoch, hlc_ms, hlc_counter, received_at, event_kind,
                    plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                    recalled_by_seq, local_outbox
             FROM group_events
             WHERE group_id = ?1 AND local_outbox = 1
             ORDER BY sender_seq ASC",
        )?;
        let rows = stmt
            .query_map([group_id], event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn latest_group_message(
        &self,
        group_id: &str,
    ) -> Result<Option<GroupMessagePreview>> {
        Ok(self.history.prepare_cached(
            "SELECT e.hlc_ms, e.event_kind, SUBSTR(COALESCE(json_extract(e.plaintext_json, '$.text'),
                json_extract(e.plaintext_json, '$.name'), json_extract(e.plaintext_json, '$.title')), 1, 120),
                e.sender_id, m.display_name
             FROM group_events e
             LEFT JOIN group_members m ON m.group_id = e.group_id AND m.device_id = e.sender_id
             WHERE e.group_id = ?1 AND e.event_kind IN ('text', 'markdown', 'sticker', 'image', 'file')
             ORDER BY e.hlc_ms DESC, e.hlc_counter DESC, e.sender_slot DESC, e.sender_gen DESC, e.sender_seq DESC LIMIT 1",
        )?.query_row([group_id], |row| {
            Ok(GroupMessagePreview {
                timestamp_ms: row.get(0)?,
                kind: GroupEventKind::from_db(&row.get::<_, String>(1)?, 1)?,
                text: row.get(2)?,
                sender_id: row.get(3)?,
                sender_name: row.get(4)?,
            })
        }).optional()?)
    }

    pub fn list_group_timeline(
        &self,
        group_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredGroupEvent>> {
        let limit = limit.clamp(1, 500) as i64;
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                    epoch, hlc_ms, hlc_counter, received_at, event_kind,
                    plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                    recalled_by_seq, local_outbox
             FROM (
                 SELECT * FROM group_events
                 WHERE group_id = ?1
                 ORDER BY hlc_ms DESC, hlc_counter DESC, sender_slot DESC, sender_gen DESC, sender_seq DESC
                 LIMIT ?2
             )
             ORDER BY hlc_ms ASC, hlc_counter ASC, sender_slot ASC, sender_gen ASC, sender_seq ASC",
        )?;
        let rows = stmt
            .query_map(params![group_id, limit], event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn group_event_for_receipt(
        &self,
        group_id: &str,
        sender_id: &str,
        msg_id: &str,
    ) -> Result<Option<StoredGroupEvent>> {
        Ok(self.history.prepare_cached(
            "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id, epoch, hlc_ms, hlc_counter,
                    received_at, event_kind, plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                    recalled_by_seq, local_outbox
             FROM group_events WHERE group_id=?1 AND sender_id=?2 AND msg_id=?3",
        )?.query_row(params![group_id, sender_id, msg_id], event_row).optional()?)
    }

    pub fn find_group_event_by_msg_id(
        &self,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<StoredGroupEvent>> {
        let row = self
            .history
            .query_row(
                "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                        epoch, hlc_ms, hlc_counter, received_at, event_kind,
                        plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                        recalled_by_seq, local_outbox
                 FROM group_events
                 WHERE group_id = ?1 AND msg_id = ?2",
                params![group_id, msg_id],
                event_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn group_leave_epoch(&self, group_id: &str, sender_id: &str) -> Result<Option<(u32, u64)>> {
        Ok(self.history.prepare_cached(
            "SELECT epoch, sender_gen FROM group_events WHERE group_id = ?1 AND sender_id = ?2 AND event_kind = 'member_leave'
             ORDER BY epoch ASC, sender_seq ASC LIMIT 1",
        )?.query_row(params![group_id, sender_id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))).optional()?)
    }

    /// Computes compact `SyncVector` (`contiguous_seq` + 64-bit `ahead_mask`) per `(sender_slot, sender_gen)`.
    pub fn compute_group_sync_vector(&self, group_id: &str) -> Result<Vec<SyncVectorEntry>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT sender_slot, sender_gen, sender_seq
             FROM group_events
             WHERE group_id = ?1
             ORDER BY sender_slot ASC, sender_gen ASC, sender_seq ASC",
        )?;
        let mut rows = stmt.query([group_id])?;
        let mut out: Vec<SyncVectorEntry> = Vec::new();
        while let Some(row) = rows.next()? {
            let slot = row.get::<_, u16>(0)?;
            let gen = row.get::<_, i64>(1)? as u64;
            let seq = row.get::<_, i64>(2)? as u64;
            if !out
                .last()
                .is_some_and(|entry| (entry.sender_slot, entry.sender_gen) == (slot, gen))
            {
                out.push(SyncVectorEntry {
                    sender_slot: slot,
                    sender_gen: gen,
                    contiguous_seq: 0,
                    ahead_mask: 0,
                });
            }
            let entry = out.last_mut().expect("sender entry was just selected");
            let distance = seq.saturating_sub(entry.contiguous_seq);
            // Scanning in sequence order means a gap cannot be filled by a later row.
            match distance {
                1 => entry.contiguous_seq = seq,
                2..=64 => entry.ahead_mask |= 1u64 << (distance - 1),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Lists stored events missing from `remote_vector`, bounded by `max_epoch`
    /// (for removed members) and `limit`.
    pub fn list_group_events_missing_from(
        &self,
        group_id: &str,
        remote_vector: &[SyncVectorEntry],
        max_epoch: Option<u32>,
        limit: usize,
    ) -> Result<Vec<StoredGroupEvent>> {
        self.list_group_events_missing_between(group_id, remote_vector, 1, max_epoch, limit)
    }

    pub fn list_group_events_missing_between(
        &self,
        group_id: &str,
        remote_vector: &[SyncVectorEntry],
        min_epoch: u32,
        max_epoch: Option<u32>,
        limit: usize,
    ) -> Result<Vec<StoredGroupEvent>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, sender_id, sender_slot, sender_gen, sender_seq, msg_id,
                    epoch, hlc_ms, hlc_counter, received_at, event_kind,
                    plaintext_json, raw_envelope, ciphertext_hash, acked_mask,
                    recalled_by_seq, local_outbox
             FROM group_events
             WHERE group_id = ?1
               AND (?2 IS NULL OR epoch < ?2) AND epoch >= ?3 AND raw_envelope IS NOT NULL
             ORDER BY sender_slot, sender_gen, sender_seq",
        )?;
        let mut rows = stmt.query(params![group_id, max_epoch, min_epoch])?;
        let mut missing = Vec::new();
        while missing.len() < limit {
            let Some(row) = rows.next()? else { break };
            let slot = row.get::<_, u16>(2)?;
            let gen = row.get::<_, i64>(3)? as u64;
            let seq = row.get::<_, i64>(4)? as u64;
            let has_it = remote_vector
                .iter()
                .find(|v| v.sender_slot == slot && v.sender_gen == gen)
                .map(|v| {
                    if seq <= v.contiguous_seq {
                        true
                    } else {
                        let delta = seq - (v.contiguous_seq + 1);
                        delta < 64 && ((v.ahead_mask >> delta) & 1) != 0
                    }
                })
                .unwrap_or(false);
            if !has_it {
                missing.push(event_row(row)?);
            }
        }
        Ok(missing)
    }

    pub fn save_group_local_subkey(&self, subkey: &StoredLocalSubkey) -> Result<()> {
        self.history.execute(
            "INSERT OR REPLACE INTO group_local_subkeys
             (group_id, epoch, ed25519_secret, x25519_secret, subkey_cert)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                subkey.group_id,
                subkey.epoch as i64,
                subkey.ed25519_secret,
                subkey.x25519_secret,
                subkey.subkey_cert,
            ],
        )?;
        Ok(())
    }

    pub fn get_group_local_subkey(
        &self,
        group_id: &str,
        epoch: u32,
    ) -> Result<Option<StoredLocalSubkey>> {
        let row = self
            .history
            .query_row(
                "SELECT group_id, epoch, ed25519_secret, x25519_secret, subkey_cert
                 FROM group_local_subkeys WHERE group_id = ?1 AND epoch = ?2",
                params![group_id, epoch as i64],
                |r| {
                    Ok(StoredLocalSubkey {
                        group_id: r.get(0)?,
                        epoch: r.get::<_, i64>(1)? as u32,
                        ed25519_secret: r.get(2)?,
                        x25519_secret: r.get(3)?,
                        subkey_cert: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_group_sender_key(
        &self,
        group_id: &str,
        epoch: u32,
        sender_device_id: &str,
        sender_key: &[u8],
    ) -> Result<()> {
        self.history.execute(
            "INSERT OR REPLACE INTO group_sender_keys
             (group_id, epoch, sender_device_id, sender_key)
             VALUES (?1, ?2, ?3, ?4)",
            params![group_id, epoch as i64, sender_device_id, sender_key],
        )?;
        Ok(())
    }

    pub fn get_group_sender_key(
        &self,
        group_id: &str,
        epoch: u32,
        sender_device_id: &str,
    ) -> Result<Option<Vec<u8>>> {
        let row = self
            .history
            .query_row(
                "SELECT sender_key FROM group_sender_keys
                 WHERE group_id = ?1 AND epoch = ?2 AND sender_device_id = ?3",
                params![group_id, epoch as i64, sender_device_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    fn delete_group_sending_keys(&self, group_id: &str, sender_id: &str) -> Result<()> {
        self.history.execute(
            "DELETE FROM group_local_subkeys WHERE group_id = ?1",
            [group_id],
        )?;
        self.history.execute(
            "DELETE FROM group_sender_keys WHERE group_id = ?1 AND sender_device_id = ?2",
            params![group_id, sender_id],
        )?;
        Ok(())
    }

    pub fn clear_local_group_keys(&self, group_id: &str) -> Result<()> {
        self.history.execute(
            "DELETE FROM group_local_subkeys WHERE group_id = ?1",
            [group_id],
        )?;
        self.history.execute(
            "DELETE FROM group_sender_keys WHERE group_id = ?1",
            [group_id],
        )?;
        Ok(())
    }

    pub fn store_group_wrap_and_key(&self, wrap: &StoredKeyWrap, key: Option<&[u8]>) -> Result<()> {
        let tx = self.history.unchecked_transaction()?;
        self.save_group_key_wrap(wrap)?;
        if let Some(key) = key {
            self.save_group_sender_key(&wrap.group_id, wrap.epoch, &wrap.sender_device_id, key)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_group_key_wrap(&self, wrap: &StoredKeyWrap) -> Result<()> {
        self.history.execute(
            "INSERT OR REPLACE INTO group_key_wraps
             (group_id, epoch, sender_device_id, recipient_device_id, wrap_blob)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                wrap.group_id,
                wrap.epoch as i64,
                wrap.sender_device_id,
                wrap.recipient_device_id,
                wrap.wrap_blob,
            ],
        )?;
        Ok(())
    }

    pub fn has_group_key_wrap(
        &self,
        group_id: &str,
        epoch: u32,
        sender: &str,
        recipient: &str,
    ) -> Result<bool> {
        Ok(self
            .history
            .query_row(
                "SELECT 1 FROM group_key_wraps WHERE group_id = ?1 AND epoch = ?2
             AND sender_device_id = ?3 AND recipient_device_id = ?4",
                params![group_id, epoch, sender, recipient],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn list_group_key_wraps(&self, group_id: &str, epoch: u32) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT wrap_blob FROM group_key_wraps WHERE group_id = ?1 AND epoch = ?2
             ORDER BY sender_device_id, recipient_device_id",
        )?;
        let rows = stmt
            .query_map(params![group_id, epoch], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn list_group_key_wraps_for_recipient(
        &self,
        group_id: &str,
        recipient_device_id: &str,
        from_epoch: u32,
        max_epoch: Option<u32>,
    ) -> Result<Vec<StoredKeyWrap>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, epoch, sender_device_id, recipient_device_id, wrap_blob
             FROM group_key_wraps
             WHERE group_id = ?1 AND recipient_device_id = ?2 AND epoch >= ?3
               AND (?4 IS NULL OR epoch < ?4)
             ORDER BY epoch ASC",
        )?;
        let rows = stmt
            .query_map(
                params![
                    group_id,
                    recipient_device_id,
                    from_epoch as i64,
                    max_epoch.map(|v| v as i64),
                ],
                |r| {
                    Ok(StoredKeyWrap {
                        group_id: r.get(0)?,
                        epoch: r.get::<_, i64>(1)? as u32,
                        sender_device_id: r.get(2)?,
                        recipient_device_id: r.get(3)?,
                        wrap_blob: r.get(4)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    fn insert_group_asset(&self, asset: &StoredGroupAsset) -> Result<()> {
        insert_group_asset(&self.history, asset)
    }

    pub fn upsert_group_asset(&self, asset: &StoredGroupAsset) -> Result<()> {
        self.history.execute(
            "INSERT INTO group_assets (
                group_id, file_id, sha256, kind, name, size, mime,
                owner_device_id, state, local_path, thumb_path, shared_until_ms, holders_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(group_id, file_id) DO UPDATE SET
                state = excluded.state,
                local_path = COALESCE(excluded.local_path, group_assets.local_path),
                thumb_path = COALESCE(excluded.thumb_path, group_assets.thumb_path),
                shared_until_ms = COALESCE(excluded.shared_until_ms, group_assets.shared_until_ms),
                holders_json = excluded.holders_json",
            params![
                asset.group_id,
                asset.file_id,
                asset.sha256,
                asset.kind.as_str(),
                asset.name,
                asset.size as i64,
                asset.mime,
                asset.owner_device_id,
                asset.state.as_str(),
                asset.local_path,
                asset.thumb_path,
                asset.shared_until_ms,
                asset.holders_json,
            ],
        )?;
        Ok(())
    }

    pub fn get_group_asset(
        &self,
        group_id: &str,
        file_id: &str,
    ) -> Result<Option<StoredGroupAsset>> {
        let row = self
            .history
            .query_row(
                "SELECT group_id, file_id, sha256, kind, name, size, mime,
                        owner_device_id, state, local_path, thumb_path, shared_until_ms, holders_json
                 FROM group_assets WHERE group_id = ?1 AND file_id = ?2",
                params![group_id, file_id],
                asset_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn group_asset_epoch(&self, asset: &StoredGroupAsset) -> Result<Option<u32>> {
        Ok(self
            .history
            .prepare_cached(
                "SELECT epoch FROM group_events
             WHERE group_id = ?1 AND sender_id = ?2 AND event_kind IN ('image', 'file')
             AND json_extract(plaintext_json, '$.file_id') = ?3 ORDER BY epoch LIMIT 1",
            )?
            .query_row(
                params![asset.group_id, asset.owner_device_id, asset.file_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn list_group_assets(&self, group_id: &str) -> Result<Vec<StoredGroupAsset>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT group_id, file_id, sha256, kind, name, size, mime,
                    owner_device_id, state, local_path, thumb_path, shared_until_ms, holders_json
             FROM group_assets WHERE group_id = ?1",
        )?;
        let rows = stmt
            .query_map([group_id], asset_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn find_group_asset_by_sha256(
        &self,
        group_id: &str,
        sha256: &str,
    ) -> Result<Option<StoredGroupAsset>> {
        let row = self
            .history
            .query_row(
                "SELECT group_id, file_id, sha256, kind, name, size, mime,
                        owner_device_id, state, local_path, thumb_path, shared_until_ms, holders_json
                 FROM group_assets
                 WHERE group_id = ?1 AND sha256 = ?2
                 ORDER BY CASE WHEN local_path IS NOT NULL THEN 0 ELSE 1 END
                 LIMIT 1",
                params![group_id, sha256],
                asset_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn group_message_read_mask(&self, event: &StoredGroupEvent) -> Result<u64> {
        let mut stmt = self.history.prepare_cached(
            "SELECT m.member_slot FROM group_message_reads r JOIN group_members m
             ON m.group_id = r.group_id AND m.device_id = r.reader_id
             WHERE r.group_id = ?1 AND r.sender_id = ?2 AND r.msg_id = ?3 AND r.epoch = ?4",
        )?;
        let mut rows = stmt.query(params![
            event.group_id,
            event.sender_id,
            event.msg_id,
            event.epoch
        ])?;
        let mut mask = 0;
        while let Some(row) = rows.next()? {
            mask |= 1u64 << row.get::<_, u16>(0)?;
        }
        Ok(mask)
    }

    pub fn save_group_read_proof(
        &self,
        group_id: &str,
        epoch: u32,
        reader: &str,
        messages: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
        proof: &[u8],
    ) -> Result<bool> {
        let tx = self.history.unchecked_transaction()?;
        let mut changed = false;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO group_message_reads (group_id, sender_id, msg_id, epoch, reader_id)
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
            )?;
            for (sender, msg) in messages {
                changed |= stmt.execute(params![
                    group_id,
                    sender.as_ref(),
                    msg.as_ref(),
                    epoch,
                    reader
                ])? != 0;
            }
        }
        if changed {
            tx.execute(
                "INSERT INTO group_read_proofs (group_id, epoch, proof) VALUES (?1, ?2, ?3)",
                params![group_id, epoch, proof],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn list_group_read_proofs(
        &self,
        group_id: &str,
        after: i64,
        joined_epoch: u32,
        limit: usize,
    ) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self.history.prepare_cached(
            "SELECT id, proof FROM group_read_proofs WHERE group_id=?1 AND id>?2 AND epoch>=?3
             ORDER BY id LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(params![group_id, after, joined_epoch, limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn mark_group_read(
        &self,
        group_id: &str,
        last_read_hlc_ms: i64,
        last_read_received_at: i64,
    ) -> Result<()> {
        self.history.execute(
            "INSERT INTO group_read_state (group_id, last_read_hlc_ms, last_read_received_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id) DO UPDATE SET
               last_read_hlc_ms = MAX(group_read_state.last_read_hlc_ms, excluded.last_read_hlc_ms),
               last_read_received_at = MAX(group_read_state.last_read_received_at, excluded.last_read_received_at)",
            params![group_id, last_read_hlc_ms, last_read_received_at],
        )?;
        Ok(())
    }

    pub fn get_group_read_state(&self, group_id: &str) -> Result<Option<GroupReadState>> {
        let row = self
            .history
            .query_row(
                "SELECT last_read_hlc_ms, last_read_received_at
                 FROM group_read_state WHERE group_id = ?1",
                [group_id],
                |r| {
                    Ok(GroupReadState {
                        last_read_hlc_ms: r.get(0)?,
                        last_read_received_at: r.get(1)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Counts unread non-control events arriving after `last_read_received_at`
    /// and separately counts partition-interleaved backfilled events whose
    /// `hlc_ms <= last_read_hlc_ms` yet `received_at > last_read_received_at`.
    pub fn group_unread_and_backfill_counts(
        &self,
        group_id: &str,
        local_device_id: &str,
    ) -> Result<(u64, u64)> {
        let state = self.get_group_read_state(group_id)?;
        let (read_hlc, read_recv) = state
            .map(|s| (s.last_read_hlc_ms, s.last_read_received_at))
            .unwrap_or((0, 0));
        let unread: i64 = self.history.query_row(
            "SELECT COUNT(*) FROM group_events
             WHERE group_id = ?1
               AND sender_id != ?2
               AND event_kind IN ('text', 'markdown', 'sticker', 'image', 'file')
               AND received_at > ?3",
            params![group_id, local_device_id, read_recv],
            |r| r.get(0),
        )?;
        let backfill: i64 = if read_hlc > 0 {
            self.history.query_row(
                "SELECT COUNT(*) FROM group_events
                 WHERE group_id = ?1
                   AND sender_id != ?2
                   AND event_kind IN ('text', 'markdown', 'sticker', 'image', 'file')
                   AND received_at > ?3
                   AND hlc_ms <= ?4",
                params![group_id, local_device_id, read_recv, read_hlc],
                |r| r.get(0),
            )?
        } else {
            0
        };
        Ok((unread.max(0) as u64, backfill.max(0) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DatabaseKey;
    use tempfile::tempdir;

    fn test_key() -> DatabaseKey {
        DatabaseKey::from_bytes(&[0x42; 32]).unwrap()
    }

    fn sample_group() -> StoredGroup {
        StoredGroup {
            id: "g1".into(),
            name: "Core Team".into(),
            owner_device_id: "dev_a".into(),
            epoch: 1,
            status: GroupStatus::Active,
            hub_ids_json: r#"["dev_a","dev_c"]"#.into(),
            local_slot: Some(0),
            pinned_at: None,
            pending_control_epoch: None,
            created_at: 1000,
            updated_at: 1000,
        }
    }

    #[test]
    fn monotonic_cursor_never_reuses_seq_and_fork_conflicts_are_rejected() {
        let dir = tempdir().unwrap();
        let mut store = Storage::open(dir.path().join("history.sqlite"), &test_key()).unwrap();
        store.upsert_group(&sample_group()).unwrap();

        let e1 = store
            .allocate_and_insert_local_group_event("g1", |gen, seq| {
                Ok(StoredGroupEvent {
                    group_id: "g1".into(),
                    sender_id: "dev_a".into(),
                    sender_slot: 0,
                    sender_gen: gen,
                    sender_seq: seq,
                    msg_id: "m1".into(),
                    epoch: 1,
                    hlc_ms: 1001,
                    hlc_counter: 0,
                    received_at: 1001,
                    event_kind: GroupEventKind::Text,
                    plaintext_json: Some(r#"{"text":"hi"}"#.into()),
                    raw_envelope: Some(vec![1, 2, 3]),
                    ciphertext_hash: vec![0xaa; 32],
                    acked_mask: 1,
                    recalled_by_seq: None,
                    local_outbox: true,
                })
            })
            .unwrap();
        assert_eq!(e1.sender_seq, 1);

        // Tombstone msg 1; cursor must still allocate seq=2.
        assert!(store
            .apply_group_event_tombstone("g1", "dev_a", "m1", 2)
            .unwrap());
        let e2 = store
            .allocate_and_insert_local_group_event("g1", |gen, seq| {
                Ok(StoredGroupEvent {
                    group_id: "g1".into(),
                    sender_id: "dev_a".into(),
                    sender_slot: 0,
                    sender_gen: gen,
                    sender_seq: seq,
                    msg_id: "m2".into(),
                    epoch: 1,
                    hlc_ms: 1002,
                    hlc_counter: 0,
                    received_at: 1002,
                    event_kind: GroupEventKind::Recall,
                    plaintext_json: Some(r#"{"target":"m1"}"#.into()),
                    raw_envelope: Some(vec![4, 5, 6]),
                    ciphertext_hash: vec![0xbb; 32],
                    acked_mask: 1,
                    recalled_by_seq: None,
                    local_outbox: false,
                })
            })
            .unwrap();
        assert_eq!(e2.sender_seq, 2);
        assert_eq!(e2.sender_gen, e1.sender_gen);

        // Duplicate same hash -> Duplicate; same seq with different hash -> ForkConflict.
        assert_eq!(
            store.insert_group_event(&e2).unwrap(),
            GroupEventInsertOutcome::Duplicate
        );
        let mut forged = e2.clone();
        forged.msg_id = "m2_forged".into();
        forged.ciphertext_hash = vec![0xff; 32];
        assert_eq!(
            store.insert_group_event(&forged).unwrap(),
            GroupEventInsertOutcome::ForkConflict
        );
    }

    #[test]
    fn sync_vector_handles_out_of_order_ahead_mask_and_diff_query() {
        let dir = tempdir().unwrap();
        let store = Storage::open(dir.path().join("history.sqlite"), &test_key()).unwrap();
        store.upsert_group(&sample_group()).unwrap();

        for seq in [1u64, 2, 4, 5] {
            let ev = StoredGroupEvent {
                group_id: "g1".into(),
                sender_id: "dev_b".into(),
                sender_slot: 1,
                sender_gen: 77,
                sender_seq: seq,
                msg_id: format!("m{seq}"),
                epoch: 1,
                hlc_ms: 1000 + seq as i64,
                hlc_counter: 0,
                received_at: 1000 + seq as i64,
                event_kind: GroupEventKind::Text,
                plaintext_json: Some(r#"{"text":"x"}"#.into()),
                raw_envelope: Some(vec![seq as u8]),
                ciphertext_hash: vec![seq as u8; 32],
                acked_mask: 0b10,
                recalled_by_seq: None,
                local_outbox: false,
            };
            assert_eq!(
                store.insert_group_event(&ev).unwrap(),
                GroupEventInsertOutcome::Inserted
            );
        }

        let sv = store.compute_group_sync_vector("g1").unwrap();
        assert_eq!(sv.len(), 1);
        assert_eq!(sv[0].contiguous_seq, 2);
        // seq 3 is missing (bit 0 = 0), seq 4 is bit 1, seq 5 is bit 2.
        assert_eq!(sv[0].ahead_mask, (1 << 1) | (1 << 2));

        // Remote has only seq 1 -> missing should be 2, 4, 5.
        let remote = vec![SyncVectorEntry {
            sender_slot: 1,
            sender_gen: 77,
            contiguous_seq: 1,
            ahead_mask: 0,
        }];
        let missing = store
            .list_group_events_missing_from("g1", &remote, None, 32)
            .unwrap();
        let seqs: Vec<u64> = missing.into_iter().map(|e| e.sender_seq).collect();
        assert_eq!(seqs, vec![2, 4, 5]);

        // Watermark ACK merges bits monotonically.
        let updated = store
            .merge_group_watermark_ack("g1", 1, 77, 4, 1 << 3)
            .unwrap();
        assert_eq!(updated.len(), 3);
        let again = store
            .merge_group_watermark_ack("g1", 1, 77, 4, 1 << 3)
            .unwrap();
        assert!(again.is_empty());
    }
}
