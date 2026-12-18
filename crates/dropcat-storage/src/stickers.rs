//! Plaintext local sticker library store (`stickers.sqlite`). This database is
//! independent of the encrypted chat history and its key so resetting or
//! losing history never discards the user's sticker packs.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::{Error, Result};

const STICKERS_SCHEMA_VERSION: i64 = 1;

const STICKERS_SCHEMA: &str = r#"
CREATE TABLE sticker_packs (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)>0),
    name TEXT NOT NULL CHECK(length(name)>0),
    author TEXT,
    cover_hash TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE sticker_entries (
    pack_id TEXT NOT NULL REFERENCES sticker_packs(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK(position>=0),
    hash TEXT NOT NULL CHECK(length(hash)=64),
    mime TEXT NOT NULL CHECK(length(mime)>0),
    byte_size INTEGER NOT NULL CHECK(byte_size>0),
    title TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY(pack_id, position)
);
CREATE INDEX sticker_entries_hash ON sticker_entries(hash);
CREATE TABLE sticker_cache (
    hash TEXT PRIMARY KEY NOT NULL CHECK(length(hash)=64),
    byte_size INTEGER NOT NULL CHECK(byte_size>0),
    last_access INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickerPack {
    pub id: String,
    pub name: String,
    pub author: Option<String>,
    pub cover_hash: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickerEntry {
    pub pack_id: String,
    pub position: i64,
    pub hash: String,
    pub mime: String,
    pub byte_size: i64,
    pub title: String,
    pub added_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickerPackView {
    pub pack: StickerPack,
    pub entries: Vec<StickerEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickerCacheEntry {
    pub hash: String,
    pub byte_size: i64,
    pub last_access: i64,
}

pub struct StickerStore {
    conn: Connection,
    path: Option<std::path::PathBuf>,
}

impl StickerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| Error::IoContext {
                    operation: "create stickers dir",
                    path: parent.to_path_buf(),
                    source: err,
                })?;
            }
        }
        let conn = Connection::open(path)?;
        let mut store = Self {
            conn,
            path: Some(path.to_path_buf()),
        };
        store.initialize()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn, path: None };
        store.initialize()?;
        Ok(store)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn initialize(&mut self) -> Result<()> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.pragma_update(None, "foreign_keys", true)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version == 0 {
            tx.execute_batch(STICKERS_SCHEMA)?;
            tx.pragma_update(None, "user_version", STICKERS_SCHEMA_VERSION)?;
        } else if version > STICKERS_SCHEMA_VERSION {
            return Err(Error::UnsupportedVersion {
                found: version,
                supported: STICKERS_SCHEMA_VERSION,
            });
        }
        tx.commit()?;
        Ok(())
    }

    pub fn packs(&self) -> Result<Vec<StickerPackView>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, author, cover_hash, created_at FROM sticker_packs ORDER BY created_at, name, id",
        )?;
        let packs = stmt
            .query_map([], |r| {
                Ok(StickerPack {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    author: r.get(2)?,
                    cover_hash: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::with_capacity(packs.len());
        for pack in packs {
            let entries = self.entries_for_pack(&pack.id)?;
            out.push(StickerPackView { pack, entries });
        }
        Ok(out)
    }

    pub fn pack(&self, pack_id: &str) -> Result<Option<StickerPack>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, name, author, cover_hash, created_at FROM sticker_packs WHERE id=?1",
                [pack_id],
                |r| {
                    Ok(StickerPack {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        author: r.get(2)?,
                        cover_hash: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn entries_for_pack(&self, pack_id: &str) -> Result<Vec<StickerEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT pack_id, position, hash, mime, byte_size, title, added_at
             FROM sticker_entries WHERE pack_id=?1 ORDER BY position",
        )?;
        let entries = stmt
            .query_map([pack_id], |r| {
                Ok(StickerEntry {
                    pack_id: r.get(0)?,
                    position: r.get(1)?,
                    hash: r.get(2)?,
                    mime: r.get(3)?,
                    byte_size: r.get(4)?,
                    title: r.get(5)?,
                    added_at: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(entries)
    }

    pub fn insert_pack(&mut self, pack: &StickerPack, entries: &[StickerEntry]) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id=?1)",
            [&pack.id],
            |r| r.get(0),
        )?;
        if exists {
            return Err(Error::MessageConflict);
        }
        tx.execute(
            "INSERT INTO sticker_packs (id, name, author, cover_hash, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![pack.id, pack.name, pack.author, pack.cover_hash, pack.created_at],
        )?;
        for (index, entry) in entries.iter().enumerate() {
            tx.execute(
                "INSERT INTO sticker_entries (pack_id, position, hash, mime, byte_size, title, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    pack.id,
                    i64::try_from(index).unwrap_or(i64::MAX),
                    entry.hash,
                    entry.mime,
                    entry.byte_size,
                    entry.title,
                    entry.added_at,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn add_entry(&mut self, entry: &StickerEntry) -> Result<i64> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id=?1)",
            [&entry.pack_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(Error::NotFound);
        }
        let next: i64 = tx.query_row(
            "SELECT COALESCE(MAX(position), -1) + 1 FROM sticker_entries WHERE pack_id=?1",
            [&entry.pack_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO sticker_entries (pack_id, position, hash, mime, byte_size, title, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.pack_id,
                next,
                entry.hash,
                entry.mime,
                entry.byte_size,
                entry.title,
                entry.added_at,
            ],
        )?;
        tx.commit()?;
        Ok(next)
    }

    /// Deletes a pack and returns every blob hash its entries referenced, so
    /// callers can clean up blobs not referenced by other packs or history.
    pub fn delete_pack(&mut self, pack_id: &str) -> Result<Vec<String>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sticker_packs WHERE id=?1)",
            [pack_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(Error::NotFound);
        }
        let hashes = {
            let mut stmt = tx.prepare("SELECT hash FROM sticker_entries WHERE pack_id=?1")?;
            let rows = stmt
                .query_map([pack_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        tx.execute("DELETE FROM sticker_packs WHERE id=?1", [pack_id])?;
        tx.commit()?;
        Ok(hashes)
    }

    pub fn library_hashes(&self) -> Result<HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT DISTINCT hash FROM sticker_entries")?;
        let hashes = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        Ok(hashes)
    }

    pub fn is_in_library(&self, hash: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sticker_entries WHERE hash=?1)",
            [hash],
            |r| r.get(0),
        )?)
    }

    pub fn touch_cache(&self, hash: &str, byte_size: i64, now_ms: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sticker_cache (hash, byte_size, last_access) VALUES (?1, ?2, ?3)
             ON CONFLICT(hash) DO UPDATE SET byte_size=excluded.byte_size, last_access=excluded.last_access",
            params![hash, byte_size, now_ms],
        )?;
        Ok(())
    }

    pub fn remove_cache_entry(&self, hash: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM sticker_cache WHERE hash=?1", [hash])?;
        Ok(())
    }

    pub fn cache_entries(&self) -> Result<Vec<StickerCacheEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, byte_size, last_access FROM sticker_cache ORDER BY last_access ASC, hash ASC",
        )?;
        let entries = stmt
            .query_map([], |r| {
                Ok(StickerCacheEntry {
                    hash: r.get(0)?,
                    byte_size: r.get(1)?,
                    last_access: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(pack_id: &str, hash: char, title: &str) -> StickerEntry {
        StickerEntry {
            pack_id: pack_id.to_owned(),
            position: 0,
            hash: hash.to_string().repeat(64),
            mime: "image/gif".to_owned(),
            byte_size: 100,
            title: title.to_owned(),
            added_at: 1,
        }
    }

    #[test]
    fn pack_entries_persist_across_restart_and_delete_returns_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stickers/stickers.sqlite");
        let mut store = StickerStore::open(&path).unwrap();
        let pack = StickerPack {
            id: "pack-1".into(),
            name: "测试".into(),
            author: Some("作者".into()),
            cover_hash: Some("a".repeat(64)),
            created_at: 10,
        };
        let first = entry("pack-1", 'a', "一");
        let second = entry("pack-1", 'b', "二");
        store.insert_pack(&pack, &[first, second]).unwrap();
        let added = entry("pack-1", 'c', "三");
        assert_eq!(store.add_entry(&added).unwrap(), 2);
        assert!(store.is_in_library(&"c".repeat(64)).unwrap());
        drop(store);

        let mut store = StickerStore::open(&path).unwrap();
        let packs = store.packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].pack.name, "测试");
        let titles: Vec<_> = packs[0].entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, vec!["一", "二", "三"]);
        let mut removed: Vec<_> = store.delete_pack("pack-1").unwrap();
        removed.sort();
        let mut expected = vec!["a".repeat(64), "b".repeat(64), "c".repeat(64)];
        expected.sort();
        assert_eq!(removed, expected);
        assert!(store.packs().unwrap().is_empty());
        assert!(store.delete_pack("pack-1").is_err());
    }

    #[test]
    fn cache_entries_are_lru_ordered_and_updatable() {
        let store = StickerStore::open_in_memory().unwrap();
        store.touch_cache(&"a".repeat(64), 10, 100).unwrap();
        store.touch_cache(&"b".repeat(64), 20, 50).unwrap();
        store.touch_cache(&"a".repeat(64), 10, 200).unwrap();
        let entries = store.cache_entries().unwrap();
        assert_eq!(entries[0].hash, "b".repeat(64));
        assert_eq!(entries[1].last_access, 200);
        store.remove_cache_entry(&"b".repeat(64)).unwrap();
        assert_eq!(store.cache_entries().unwrap().len(), 1);
    }
}
