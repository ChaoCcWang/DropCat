use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dropcat_core::tls_identity::{ExternalP256Signer, SoftwareP256Signer};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IdentitySnapshot {
    /// "ready" | "key_unavailable" | "failed"
    pub status: String,
    pub device_id: Option<String>,
    pub protection_level: String,
    pub detail: String,
}

/// 平台用户范围密钥保护边界：Windows 生产使用 Win32 DPAPI (`CryptProtectData`/`CryptUnprotectData`)，
/// 私钥永不以明文形式写入磁盘、SQLite 或日志。
pub trait KeyProtectionBackend: Send + Sync {
    fn protection_level_id(&self) -> &'static str;
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String>;
    fn unprotect(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>;
}

#[cfg(target_os = "windows")]
pub struct WindowsDpapiBackend;

#[cfg(target_os = "windows")]
impl KeyProtectionBackend for WindowsDpapiBackend {
    fn protection_level_id(&self) -> &'static str {
        "dpapi_user_scope"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let entropy = b"DropCat-Windows-Device-Identity-v1";
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len()).map_err(|_| "私钥长度超限".to_owned())?,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI 保护设备私钥失败".into());
        }
        let encrypted =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pbData.cast());
        }
        Ok(encrypted)
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let entropy = b"DropCat-Windows-Device-Identity-v1";
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ciphertext.len()).map_err(|_| "密文长度超限".to_owned())?,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI 解密设备私钥失败（可能由其他用户创建或数据已损坏）".into());
        }
        let plain = Zeroizing::new(
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec(),
        );
        unsafe {
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            LocalFree(out_blob.pbData.cast());
        }
        Ok(plain)
    }
}

/// 仅用于非 Windows 开发宿主机或单元测试的封装后端（生产 Windows 构建始终使用 `WindowsDpapiBackend`）。
#[cfg(any(test, not(target_os = "windows")))]
pub struct HostDevProtectionBackend;

#[cfg(any(test, not(target_os = "windows")))]
impl KeyProtectionBackend for HostDevProtectionBackend {
    fn protection_level_id(&self) -> &'static str {
        "host_dev_only"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(8 + plaintext.len());
        out.extend_from_slice(b"DFDEVKEY");
        out.extend_from_slice(plaintext);
        Ok(out)
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if ciphertext.len() <= 8 || &ciphertext[..8] != b"DFDEVKEY" {
            return Err("受保护密钥封装头无效或已损坏".into());
        }
        Ok(Zeroizing::new(ciphertext[8..].to_vec()))
    }
}

pub fn default_protection_backend() -> Arc<dyn KeyProtectionBackend> {
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsDpapiBackend)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(HostDevProtectionBackend)
    }
}

pub struct WindowsIdentityStore {
    key_blob_path: PathBuf,
    metadata_path: PathBuf,
    backend: Arc<dyn KeyProtectionBackend>,
}

pub struct LoadedIdentity {
    pub snapshot: IdentitySnapshot,
    pub signer: Option<Arc<dyn ExternalP256Signer>>,
}

impl WindowsIdentityStore {
    pub fn new(data_dir: &Path, backend: Arc<dyn KeyProtectionBackend>) -> Self {
        Self {
            key_blob_path: data_dir.join("identity.dpapi"),
            metadata_path: data_dir.join("identity-fingerprint.txt"),
            backend,
        }
    }

    /// 首次运行时初始化长期 P-256 身份并经 DPAPI 加密持久化；
    /// 后续启动时校验解密后的公钥指纹与本地记录完全一致；若私钥丢失、损坏或指纹变化，
    /// 绝不静默生成新密钥替换原身份。
    pub fn load_or_initialize(&self) -> LoadedIdentity {
        let recorded = self.read_recorded_fingerprint();
        let protection = self.backend.protection_level_id().to_owned();

        if self.key_blob_path.exists() {
            let encrypted = match fs::read(&self.key_blob_path) {
                Ok(data) => data,
                Err(err) => {
                    return LoadedIdentity {
                        snapshot: IdentitySnapshot {
                            status: "key_unavailable".into(),
                            device_id: recorded,
                            protection_level: protection,
                            detail: format!("无法读取受保护的设备密钥文件：{err}"),
                        },
                        signer: None,
                    };
                }
            };
            let plain = match self.backend.unprotect(&encrypted) {
                Ok(plain) => plain,
                Err(err) => {
                    return LoadedIdentity {
                        snapshot: IdentitySnapshot {
                            status: "key_unavailable".into(),
                            device_id: recorded,
                            protection_level: protection,
                            detail: format!("无法解密设备长期私钥（{err}）。已阻止静默重建身份。"),
                        },
                        signer: None,
                    };
                }
            };
            let signer = match SoftwareP256Signer::from_pkcs8_der(&plain) {
                Ok(s) => s,
                Err(_) => {
                    return LoadedIdentity {
                        snapshot: IdentitySnapshot {
                            status: "key_unavailable".into(),
                            device_id: recorded,
                            protection_level: protection,
                            detail: "解密后的长期私钥格式无效，已阻止静默重建身份。".into(),
                        },
                        signer: None,
                    };
                }
            };
            let Ok(device_id) = signer.device_id() else {
                return LoadedIdentity {
                    snapshot: IdentitySnapshot {
                        status: "failed".into(),
                        device_id: recorded,
                        protection_level: protection,
                        detail: "无法计算本机设备公钥 SHA-256 指纹。".into(),
                    },
                    signer: None,
                };
            };
            let id_hex = device_id.to_string();
            if let Some(expected) = recorded.as_deref() {
                if expected != id_hex {
                    return LoadedIdentity {
                        snapshot: IdentitySnapshot {
                            status: "key_unavailable".into(),
                            device_id: Some(expected.to_owned()),
                            protection_level: protection,
                            detail: "受保护密钥对应的公钥指纹与本地记录不一致，已阻止静默替换身份。"
                                .into(),
                        },
                        signer: None,
                    };
                }
            } else if let Err(err) = self.write_recorded_fingerprint(&id_hex, &protection) {
                return LoadedIdentity {
                    snapshot: IdentitySnapshot {
                        status: "failed".into(),
                        device_id: Some(id_hex),
                        protection_level: protection,
                        detail: format!("无法写入设备指纹记录：{err}"),
                    },
                    signer: None,
                };
            }

            return LoadedIdentity {
                snapshot: IdentitySnapshot {
                    status: "ready".into(),
                    device_id: Some(id_hex),
                    protection_level: protection,
                    detail: String::new(),
                },
                signer: Some(signer),
            };
        }

        // 密钥文件不存在，但之前已记录过设备指纹：属于私钥丢失，严禁静默重新生成！
        if let Some(expected) = recorded {
            return LoadedIdentity {
                snapshot: IdentitySnapshot {
                    status: "key_unavailable".into(),
                    device_id: Some(expected),
                    protection_level: protection,
                    detail: "找不到此设备的受保护长期私钥文件。为避免静默更换身份导致已配对设备失信，已暂停自动重建。".into(),
                },
                signer: None,
            };
        }

        // 全新首次初始化。
        let (pkcs8, signer) = match SoftwareP256Signer::generate() {
            Ok(pair) => pair,
            Err(_) => {
                return LoadedIdentity {
                    snapshot: IdentitySnapshot {
                        status: "failed".into(),
                        device_id: None,
                        protection_level: protection,
                        detail: "生成本机 P-256 长期身份密钥失败。".into(),
                    },
                    signer: None,
                };
            }
        };
        let Ok(device_id) = signer.device_id() else {
            return LoadedIdentity {
                snapshot: IdentitySnapshot {
                    status: "failed".into(),
                    device_id: None,
                    protection_level: protection,
                    detail: "计算本机设备指纹失败。".into(),
                },
                signer: None,
            };
        };
        let id_hex = device_id.to_string();

        if let Some(parent) = self.key_blob_path.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return LoadedIdentity {
                    snapshot: IdentitySnapshot {
                        status: "failed".into(),
                        device_id: None,
                        protection_level: protection,
                        detail: format!("无法创建设备身份目录：{err}"),
                    },
                    signer: None,
                };
            }
        }
        let protected_blob = match self.backend.protect(&pkcs8) {
            Ok(blob) => blob,
            Err(err) => {
                return LoadedIdentity {
                    snapshot: IdentitySnapshot {
                        status: "key_unavailable".into(),
                        device_id: None,
                        protection_level: protection,
                        detail: format!("无法通过系统受保护存储加密私钥：{err}"),
                    },
                    signer: None,
                };
            }
        };
        if let Err(err) = fs::write(&self.key_blob_path, protected_blob) {
            return LoadedIdentity {
                snapshot: IdentitySnapshot {
                    status: "failed".into(),
                    device_id: None,
                    protection_level: protection,
                    detail: format!("无法保存受保护的设备密钥文件：{err}"),
                },
                signer: None,
            };
        }
        if let Err(err) = self.write_recorded_fingerprint(&id_hex, &protection) {
            return LoadedIdentity {
                snapshot: IdentitySnapshot {
                    status: "failed".into(),
                    device_id: Some(id_hex),
                    protection_level: protection,
                    detail: format!("无法保存设备指纹记录：{err}"),
                },
                signer: None,
            };
        }

        LoadedIdentity {
            snapshot: IdentitySnapshot {
                status: "ready".into(),
                device_id: Some(id_hex),
                protection_level: protection,
                detail: String::new(),
            },
            signer: Some(signer),
        }
    }

    /// 仅在用户显式确认后重建全新身份；原有配对关系将不再认可新身份。
    pub fn reset_identity(&self) -> LoadedIdentity {
        let _ = fs::remove_file(&self.key_blob_path);
        let _ = fs::remove_file(&self.metadata_path);
        self.load_or_initialize()
    }

    fn read_recorded_fingerprint(&self) -> Option<String> {
        let content = fs::read_to_string(&self.metadata_path).ok()?;
        let first = content.lines().next()?.trim();
        if first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(first.to_ascii_lowercase())
        } else {
            None
        }
    }

    fn write_recorded_fingerprint(&self, device_id: &str, protection: &str) -> Result<(), String> {
        if let Some(parent) = self.metadata_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&self.metadata_path, format!("{device_id}\n{protection}\n"))
            .map_err(|e| e.to_string())
    }
}

/// 通过 Windows DPAPI（用户范围受保护存储）安全保存 Relay 访问令牌。
/// 令牌永不以明文形式写入 SQLite、日志或前端界面。
pub struct RelayTokenStore {
    token_blob_path: PathBuf,
    backend: Arc<dyn KeyProtectionBackend>,
}

impl RelayTokenStore {
    pub fn new(data_dir: &Path, backend: Arc<dyn KeyProtectionBackend>) -> Self {
        Self {
            token_blob_path: data_dir.join("relay-token.dpapi"),
            backend,
        }
    }

    pub fn load_token(&self) -> Option<Zeroizing<String>> {
        let encrypted = fs::read(&self.token_blob_path).ok()?;
        let decrypted = self.backend.unprotect(&encrypted).ok()?;
        let text = String::from_utf8(decrypted.to_vec()).ok()?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Zeroizing::new(trimmed.to_owned()))
        }
    }

    pub fn has_token(&self) -> bool {
        self.load_token().is_some()
    }

    pub fn save_token(&self, token: &str) -> Result<bool, String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            self.delete_token()?;
            return Ok(false);
        }
        if let Some(parent) = self.token_blob_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("无法创建凭据目录：{e}"))?;
        }
        let protected = self.backend.protect(trimmed.as_bytes())?;
        fs::write(&self.token_blob_path, protected)
            .map_err(|e| format!("保存受保护的中继令牌失败：{e}"))?;
        Ok(true)
    }

    pub fn delete_token(&self) -> Result<(), String> {
        match fs::remove_file(&self.token_blob_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("清除中继令牌失败：{err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_persists_and_blocks_silent_replacement_when_key_missing_or_corrupted() {
        let dir = tempfile::tempdir().unwrap();
        let store = WindowsIdentityStore::new(dir.path(), Arc::new(HostDevProtectionBackend));

        let first = store.load_or_initialize();
        assert_eq!(first.snapshot.status, "ready");
        let original_id = first.snapshot.device_id.clone().unwrap();
        assert_eq!(original_id.len(), 64);
        assert!(first.signer.is_some());

        // 正常重启复用同一身份。
        let second = store.load_or_initialize();
        assert_eq!(second.snapshot.status, "ready");
        assert_eq!(second.snapshot.device_id.as_deref(), Some(original_id.as_str()));

        // 删除受保护密钥文件：必须报告 key_unavailable 且保留原指纹，绝不静默重建。
        fs::remove_file(dir.path().join("identity.dpapi")).unwrap();
        let missing = store.load_or_initialize();
        assert_eq!(missing.snapshot.status, "key_unavailable");
        assert_eq!(
            missing.snapshot.device_id.as_deref(),
            Some(original_id.as_str())
        );
        assert!(missing.signer.is_none());

        // 写入损坏的密文：必须拒绝静默重建。
        fs::write(dir.path().join("identity.dpapi"), b"corrupted").unwrap();
        let corrupted = store.load_or_initialize();
        assert_eq!(corrupted.snapshot.status, "key_unavailable");
        assert!(corrupted.signer.is_none());

        // 用户显式重置后生成全新身份。
        let reset = store.reset_identity();
        assert_eq!(reset.snapshot.status, "ready");
        let new_id = reset.snapshot.device_id.unwrap();
        assert_ne!(new_id, original_id);
        assert!(reset.signer.is_some());
    }

    #[test]
    fn relay_token_store_protects_and_deletes_without_plaintext_on_disk() {
        struct XorTestBackend;
        impl KeyProtectionBackend for XorTestBackend {
            fn protection_level_id(&self) -> &'static str {
                "test_xor_dpapi"
            }
            fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
                Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
            }
            fn unprotect(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
                Ok(Zeroizing::new(ciphertext.iter().map(|b| b ^ 0x5A).collect()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = RelayTokenStore::new(dir.path(), Arc::new(XorTestBackend));
        assert!(!store.has_token());
        assert!(store.load_token().is_none());

        let secret = "win-relay-token-012345";
        assert!(store.save_token(secret).unwrap());
        assert!(store.has_token());
        assert_eq!(store.load_token().unwrap().as_str(), secret);

        // 磁盘文件必须经受保护后端加密存储，不得出现明文令牌字节
        let raw = fs::read(dir.path().join("relay-token.dpapi")).unwrap();
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));

        store.delete_token().unwrap();
        assert!(!store.has_token());
        assert!(store.load_token().is_none());
    }
}
