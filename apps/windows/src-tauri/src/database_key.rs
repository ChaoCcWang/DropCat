use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dropcat_storage::{DatabaseKey, DATABASE_KEY_LEN};

use crate::identity::KeyProtectionBackend;

const KEY_FILE_NAME: &str = "history.key.dpapi";

pub enum DatabaseKeyLoad {
    Missing,
    Loaded(DatabaseKey),
    Unavailable(String),
}

/// 历史数据库密钥的持久化边界：32 字节原始密钥先经 DPAPI 保护，再原子写入
/// 应用数据目录下的 `history.key.dpapi`。密钥永不写入 SQLite、日志或网络请求。
pub struct WindowsDatabaseKeyStore {
    key_path: PathBuf,
    backend: Arc<dyn KeyProtectionBackend>,
}

impl WindowsDatabaseKeyStore {
    pub fn new(data_dir: &Path, backend: Arc<dyn KeyProtectionBackend>) -> Self {
        Self {
            key_path: data_dir.join(KEY_FILE_NAME),
            backend,
        }
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn load(&self) -> DatabaseKeyLoad {
        if !self.key_path.exists() {
            return DatabaseKeyLoad::Missing;
        }
        let encrypted = match fs::read(&self.key_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return DatabaseKeyLoad::Unavailable(format!(
                    "无法读取受保护的历史数据库密钥文件：{err}"
                ))
            }
        };
        let plain = match self.backend.unprotect(&encrypted) {
            Ok(plain) => plain,
            Err(err) => {
                return DatabaseKeyLoad::Unavailable(format!(
                    "无法解密历史数据库密钥（{err}）。已阻止静默重建。"
                ))
            }
        };
        if plain.len() != DATABASE_KEY_LEN {
            return DatabaseKeyLoad::Unavailable(format!(
                "历史数据库密钥长度无效（期望 {DATABASE_KEY_LEN} 字节，实际 {} 字节）。",
                plain.len()
            ));
        }
        match DatabaseKey::from_bytes(&plain) {
            Ok(key) => DatabaseKeyLoad::Loaded(key),
            Err(err) => DatabaseKeyLoad::Unavailable(err.to_string()),
        }
    }

    /// 首次保存密钥。目标文件已存在时拒绝覆盖，避免静默替换密钥。
    pub fn save(&self, key: &DatabaseKey) -> Result<(), String> {
        if self.key_path.exists() {
            return Err("历史数据库密钥文件已存在，拒绝覆盖。".into());
        }
        let protected = self
            .backend
            .protect(key.as_bytes())
            .map_err(|err| format!("无法通过系统受保护存储加密历史数据库密钥：{err}"))?;
        if let Some(parent) = self.key_path.parent() {
            fs::create_dir_all(parent).map_err(|err| format!("无法创建应用数据目录：{err}"))?;
        }
        let temp_path = self
            .key_path
            .with_extension(format!("dpapi.tmp-{}", std::process::id()));
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp_path)
                .map_err(|err| format!("无法创建临时密钥文件：{err}"))?;
            file.write_all(&protected)
                .map_err(|err| format!("无法写入临时密钥文件：{err}"))?;
            file.sync_all()
                .map_err(|err| format!("无法同步临时密钥文件：{err}"))?;
        }
        if let Err(err) = fs::rename(&temp_path, &self.key_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(format!("无法原子保存历史数据库密钥：{err}"));
        }
        Ok(())
    }

    pub fn delete(&self) -> Result<(), String> {
        match fs::remove_file(&self.key_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("无法删除历史数据库密钥：{err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::HostDevProtectionBackend;

    fn key(value: u8) -> DatabaseKey {
        DatabaseKey::from_bytes(&[value; DATABASE_KEY_LEN]).unwrap()
    }

    #[test]
    fn saves_loads_and_deletes_without_plaintext_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let store = WindowsDatabaseKeyStore::new(dir.path(), Arc::new(HostDevProtectionBackend));
        assert!(matches!(store.load(), DatabaseKeyLoad::Missing));

        let first = key(0x11);
        store.save(&first).unwrap();
        // Tests use the host development backend; production always uses DPAPI
        // and never stores the raw key. Verify the key is not written as SQLite.
        let on_disk = fs::read(store.key_path()).unwrap();
        assert!(!on_disk.starts_with(b"SQLite format 3\0"));

        match store.load() {
            DatabaseKeyLoad::Loaded(loaded) => assert_eq!(loaded.as_bytes(), first.as_bytes()),
            _ => panic!("expected loaded key"),
        }

        // 已有密钥时拒绝覆盖。
        assert!(store.save(&key(0x22)).is_err());
        store.delete().unwrap();
        assert!(matches!(store.load(), DatabaseKeyLoad::Missing));
    }

    #[test]
    fn corrupted_or_malformed_key_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let store = WindowsDatabaseKeyStore::new(dir.path(), Arc::new(HostDevProtectionBackend));
        fs::write(store.key_path(), b"corrupted").unwrap();
        assert!(matches!(store.load(), DatabaseKeyLoad::Unavailable(_)));

        fs::write(store.key_path(), b"DFDEVKEYshort").unwrap();
        assert!(matches!(store.load(), DatabaseKeyLoad::Unavailable(_)));
    }
}
