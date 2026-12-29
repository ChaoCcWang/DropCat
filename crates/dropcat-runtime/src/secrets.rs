use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dropcat_core::runtime_controller::HostIdentitySnapshot;
use dropcat_core::tls_identity::{
    device_id_from_p256_spki, ExternalP256Signer, SoftwareP256Signer,
};
use dropcat_storage::{DatabaseKey, DATABASE_KEY_LEN};
use zeroize::Zeroizing;

const FINGERPRINT_FILE: &str = "identity-fingerprint.txt";
const FILE_IDENTITY_KEY: &str = ".identity.p256.pkcs8";
const FILE_HISTORY_KEY: &str = ".history.key";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretStoreMode {
    /// Use platform keychain/DPAPI for the standard OS user data directory,
    /// and 0600 files inside `data_dir` for isolated/custom directories or Linux.
    Auto,
    /// Force platform system secret storage (macOS Keychain / Windows DPAPI).
    System,
    /// Store 0600 key files inside `data_dir` (isolated dev/test/headless Linux).
    File,
}

impl SecretStoreMode {
    pub fn resolve(self, data_dir: &Path) -> ResolvedSecretBackend {
        match self {
            Self::File => ResolvedSecretBackend::File,
            Self::System => platform_system_backend().unwrap_or(ResolvedSecretBackend::File),
            Self::Auto => {
                if dropcat_ipc::paths::is_default_data_dir(data_dir) {
                    platform_system_backend().unwrap_or(ResolvedSecretBackend::File)
                } else {
                    ResolvedSecretBackend::File
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedSecretBackend {
    #[cfg(target_os = "macos")]
    MacOsKeychain,
    #[cfg(target_os = "windows")]
    WindowsDpapi,
    File,
}

fn platform_system_backend() -> Option<ResolvedSecretBackend> {
    #[cfg(target_os = "macos")]
    {
        return Some(ResolvedSecretBackend::MacOsKeychain);
    }
    #[cfg(target_os = "windows")]
    {
        return Some(ResolvedSecretBackend::WindowsDpapi);
    }
    #[allow(unreachable_code)]
    None
}

pub enum DatabaseKeyLoad {
    Missing,
    Loaded(DatabaseKey),
    Unavailable(String),
}

pub struct LoadedIdentity {
    pub snapshot: HostIdentitySnapshot,
    pub signer: Option<Arc<dyn ExternalP256Signer>>,
}

/// Manages both the SQLCipher history DB key and the long-term P-256 device identity key
/// while enforcing DropCat's fail-closed invariants (never silently replace an existing key).
pub struct RuntimeSecretStore {
    data_dir: PathBuf,
    backend: ResolvedSecretBackend,
}

impl RuntimeSecretStore {
    pub fn new(data_dir: PathBuf, mode: SecretStoreMode) -> Self {
        let backend = mode.resolve(&data_dir);
        Self { data_dir, backend }
    }

    pub fn backend(&self) -> ResolvedSecretBackend {
        self.backend
    }

    pub fn protection_level_id(&self) -> &'static str {
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => "macos_keychain",
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => "dpapi_user_scope",
            ResolvedSecretBackend::File => "local_file_0600",
        }
    }

    pub fn load_database_key(&self) -> DatabaseKeyLoad {
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::load_database_key(),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => windows_dpapi::load_database_key(&self.data_dir),
            ResolvedSecretBackend::File => file_store::load_database_key(&self.data_dir),
        }
    }

    pub fn save_database_key(&self, key: &DatabaseKey) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("无法创建应用数据目录：{e}"))?;
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::save_database_key(key),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => {
                windows_dpapi::save_database_key(&self.data_dir, key)
            }
            ResolvedSecretBackend::File => file_store::save_database_key(&self.data_dir, key),
        }
    }

    pub fn delete_database_key(&self) -> Result<(), String> {
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::delete_database_key(),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => {
                windows_dpapi::delete_database_key(&self.data_dir)
            }
            ResolvedSecretBackend::File => file_store::delete_database_key(&self.data_dir),
        }
    }

    pub fn load_or_initialize_identity(&self) -> LoadedIdentity {
        let level = self.protection_level_id().to_owned();
        let expected_fp = self.read_expected_fingerprint();

        match self.load_identity_signer() {
            Ok(Some(signer)) => match device_id_from_p256_spki(signer.spki_der()) {
                Ok(device_id) => {
                    let id_str = device_id.to_string();
                    if let Some(expected) = &expected_fp {
                        if expected != &id_str {
                            return LoadedIdentity {
                                snapshot: HostIdentitySnapshot {
                                    status: "key_unavailable".into(),
                                    device_id: Some(expected.clone()),
                                    protection_level: level,
                                    detail: format!(
                                        "设备身份指纹不匹配（预期 {}…，实际 {}…），已阻止自动覆盖。",
                                        &expected[..expected.len().min(12)],
                                        &id_str[..id_str.len().min(12)]
                                    ),
                                },
                                signer: None,
                            };
                        }
                    } else {
                        let _ = self.write_expected_fingerprint(&id_str);
                    }
                    LoadedIdentity {
                        snapshot: HostIdentitySnapshot {
                            status: "ready".into(),
                            device_id: Some(id_str),
                            protection_level: level,
                            detail: "长期 P-256 设备身份已就绪。".into(),
                        },
                        signer: Some(signer),
                    }
                }
                Err(err) => LoadedIdentity {
                    snapshot: HostIdentitySnapshot {
                        status: "failed".into(),
                        device_id: expected_fp,
                        protection_level: level,
                        detail: format!("设备身份公钥格式无效：{err}"),
                    },
                    signer: None,
                },
            },
            Ok(None) => {
                if let Some(expected) = expected_fp {
                    return LoadedIdentity {
                        snapshot: HostIdentitySnapshot {
                            status: "key_unavailable".into(),
                            device_id: Some(expected),
                            protection_level: level,
                            detail: "检测到历史设备身份记录，但私钥不可访问或已丢失；已拒绝静默重建，请检查密钥存储或显式重置身份。".into(),
                        },
                        signer: None,
                    };
                }
                match self.create_identity_signer() {
                    Ok(signer) => match device_id_from_p256_spki(signer.spki_der()) {
                        Ok(device_id) => {
                            let id_str = device_id.to_string();
                            let _ = self.write_expected_fingerprint(&id_str);
                            LoadedIdentity {
                                snapshot: HostIdentitySnapshot {
                                    status: "ready".into(),
                                    device_id: Some(id_str),
                                    protection_level: level,
                                    detail: "已生成长期 P-256 设备身份。".into(),
                                },
                                signer: Some(signer),
                            }
                        }
                        Err(err) => LoadedIdentity {
                            snapshot: HostIdentitySnapshot {
                                status: "failed".into(),
                                device_id: None,
                                protection_level: level,
                                detail: format!("计算新设备身份指纹失败：{err}"),
                            },
                            signer: None,
                        },
                    },
                    Err(err) => LoadedIdentity {
                        snapshot: HostIdentitySnapshot {
                            status: "failed".into(),
                            device_id: None,
                            protection_level: level,
                            detail: err,
                        },
                        signer: None,
                    },
                }
            }
            Err(err) => LoadedIdentity {
                snapshot: HostIdentitySnapshot {
                    status: "key_unavailable".into(),
                    device_id: expected_fp,
                    protection_level: level,
                    detail: err,
                },
                signer: None,
            },
        }
    }

    pub fn reset_identity(&self) -> Result<LoadedIdentity, String> {
        self.delete_identity_key()?;
        let fp_path = self.data_dir.join(FINGERPRINT_FILE);
        let _ = fs::remove_file(fp_path);
        let loaded = self.load_or_initialize_identity();
        if loaded.signer.is_none() {
            return Err(loaded.snapshot.detail);
        }
        Ok(loaded)
    }

    fn load_identity_signer(&self) -> Result<Option<Arc<dyn ExternalP256Signer>>, String> {
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::load_identity_signer(),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => {
                windows_dpapi::load_identity_signer(&self.data_dir)
            }
            ResolvedSecretBackend::File => file_store::load_identity_signer(&self.data_dir),
        }
    }

    fn create_identity_signer(&self) -> Result<Arc<dyn ExternalP256Signer>, String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("无法创建应用数据目录：{e}"))?;
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::create_identity_signer(),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => {
                windows_dpapi::create_identity_signer(&self.data_dir)
            }
            ResolvedSecretBackend::File => file_store::create_identity_signer(&self.data_dir),
        }
    }

    fn delete_identity_key(&self) -> Result<(), String> {
        match self.backend {
            #[cfg(target_os = "macos")]
            ResolvedSecretBackend::MacOsKeychain => macos_keychain::delete_identity_key(),
            #[cfg(target_os = "windows")]
            ResolvedSecretBackend::WindowsDpapi => {
                windows_dpapi::delete_identity_key(&self.data_dir)
            }
            ResolvedSecretBackend::File => file_store::delete_identity_key(&self.data_dir),
        }
    }

    fn read_expected_fingerprint(&self) -> Option<String> {
        let raw = fs::read_to_string(self.data_dir.join(FINGERPRINT_FILE)).ok()?;
        let first_line = raw.lines().next()?.trim().to_ascii_lowercase();
        (first_line.len() == 64 && first_line.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some(first_line)
    }

    fn write_expected_fingerprint(&self, device_id: &str) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("无法创建应用数据目录：{e}"))?;
        fs::write(self.data_dir.join(FINGERPRINT_FILE), format!("{device_id}\n"))
            .map_err(|e| format!("无法写入设备指纹元数据：{e}"))
    }
}

fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建密钥目录：{e}"))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("无法创建临时密钥文件：{e}"))?;
        file.write_all(data)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("无法写入临时密钥文件：{e}"))?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("无法原子保存密钥文件：{err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

mod file_store {
    use super::*;

    pub fn load_database_key(data_dir: &Path) -> DatabaseKeyLoad {
        let path = data_dir.join(FILE_HISTORY_KEY);
        if !path.exists() {
            return DatabaseKeyLoad::Missing;
        }
        let raw = match fs::read(&path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) => {
                return DatabaseKeyLoad::Unavailable(format!("无法读取历史数据库密钥文件：{err}"))
            }
        };
        if raw.len() != DATABASE_KEY_LEN {
            return DatabaseKeyLoad::Unavailable(format!(
                "历史数据库密钥长度无效（期望 {DATABASE_KEY_LEN} 字节，实际 {} 字节）。",
                raw.len()
            ));
        }
        match DatabaseKey::from_bytes(&raw) {
            Ok(key) => DatabaseKeyLoad::Loaded(key),
            Err(err) => DatabaseKeyLoad::Unavailable(err.to_string()),
        }
    }

    pub fn save_database_key(data_dir: &Path, key: &DatabaseKey) -> Result<(), String> {
        let path = data_dir.join(FILE_HISTORY_KEY);
        if path.exists() {
            return Err("历史数据库密钥文件已存在，拒绝覆盖。".into());
        }
        write_private_file_atomic(&path, key.as_bytes())
    }

    pub fn delete_database_key(data_dir: &Path) -> Result<(), String> {
        let path = data_dir.join(FILE_HISTORY_KEY);
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("无法删除历史数据库密钥：{e}")),
        }
    }

    pub fn load_identity_signer(data_dir: &Path) -> Result<Option<Arc<dyn ExternalP256Signer>>, String> {
        let path = data_dir.join(FILE_IDENTITY_KEY);
        if !path.exists() {
            return Ok(None);
        }
        let pkcs8 = Zeroizing::new(
            fs::read(&path).map_err(|e| format!("无法读取设备私钥文件：{e}"))?,
        );
        let signer = SoftwareP256Signer::from_pkcs8_der(&pkcs8)
            .map_err(|e| format!("设备私钥文件损坏或格式无效：{e}"))?;
        Ok(Some(signer))
    }

    pub fn create_identity_signer(data_dir: &Path) -> Result<Arc<dyn ExternalP256Signer>, String> {
        let (pkcs8, signer) = SoftwareP256Signer::generate()
            .map_err(|e| format!("生成 P-256 设备身份私钥失败：{e}"))?;
        write_private_file_atomic(&data_dir.join(FILE_IDENTITY_KEY), &pkcs8)?;
        Ok(signer)
    }

    pub fn delete_identity_key(data_dir: &Path) -> Result<(), String> {
        let path = data_dir.join(FILE_IDENTITY_KEY);
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("无法删除设备私钥文件：{e}")),
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_dpapi {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"DropCat-Windows-Device-Identity-v1";
    const IDENTITY_FILE: &str = "identity.dpapi";
    const HISTORY_KEY_FILE: &str = "history.key.dpapi";

    fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len()).map_err(|_| "密钥长度超限".to_owned())?,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY.len() as u32,
            pbData: ENTROPY.as_ptr().cast_mut(),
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
            return Err("Windows DPAPI 加密失败".into());
        }
        let out =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pbData.cast());
        }
        Ok(out)
    }

    fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ciphertext.len()).map_err(|_| "密文长度超限".to_owned())?,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY.len() as u32,
            pbData: ENTROPY.as_ptr().cast_mut(),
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
            return Err("Windows DPAPI 解密失败（可能由其他用户创建或文件已损坏）".into());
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

    pub fn load_database_key(data_dir: &Path) -> DatabaseKeyLoad {
        let path = data_dir.join(HISTORY_KEY_FILE);
        if !path.exists() {
            return DatabaseKeyLoad::Missing;
        }
        let encrypted = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => return DatabaseKeyLoad::Unavailable(format!("读取历史库密钥失败：{e}")),
        };
        let plain = match dpapi_unprotect(&encrypted) {
            Ok(p) => p,
            Err(e) => return DatabaseKeyLoad::Unavailable(e),
        };
        if plain.len() != DATABASE_KEY_LEN {
            return DatabaseKeyLoad::Unavailable("历史数据库密钥长度无效。".into());
        }
        match DatabaseKey::from_bytes(&plain) {
            Ok(key) => DatabaseKeyLoad::Loaded(key),
            Err(e) => DatabaseKeyLoad::Unavailable(e.to_string()),
        }
    }

    pub fn save_database_key(data_dir: &Path, key: &DatabaseKey) -> Result<(), String> {
        let path = data_dir.join(HISTORY_KEY_FILE);
        if path.exists() {
            return Err("历史数据库密钥文件已存在，拒绝覆盖。".into());
        }
        let protected = dpapi_protect(key.as_bytes())?;
        write_private_file_atomic(&path, &protected)
    }

    pub fn delete_database_key(data_dir: &Path) -> Result<(), String> {
        match fs::remove_file(data_dir.join(HISTORY_KEY_FILE)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("无法删除历史数据库密钥：{e}")),
        }
    }

    pub fn load_identity_signer(
        data_dir: &Path,
    ) -> Result<Option<Arc<dyn ExternalP256Signer>>, String> {
        let path = data_dir.join(IDENTITY_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let encrypted = fs::read(&path).map_err(|e| format!("读取设备身份文件失败：{e}"))?;
        let pkcs8 = dpapi_unprotect(&encrypted)?;
        let signer = SoftwareP256Signer::from_pkcs8_der(&pkcs8)
            .map_err(|e| format!("解密后的设备私钥无效：{e}"))?;
        Ok(Some(signer))
    }

    pub fn create_identity_signer(data_dir: &Path) -> Result<Arc<dyn ExternalP256Signer>, String> {
        let (pkcs8, signer) = SoftwareP256Signer::generate()
            .map_err(|e| format!("生成设备身份私钥失败：{e}"))?;
        let encrypted = dpapi_protect(&pkcs8)?;
        write_private_file_atomic(&data_dir.join(IDENTITY_FILE), &encrypted)?;
        Ok(signer)
    }

    pub fn delete_identity_key(data_dir: &Path) -> Result<(), String> {
        match fs::remove_file(data_dir.join(IDENTITY_FILE)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("无法删除设备身份文件：{e}")),
        }
    }
}

/// Native macOS Security.framework Keychain bindings using the exact same service/account/tag
/// identifiers as `apps/macos/DropCat/{DatabaseKeyStore,DeviceIdentityStore}.swift`.
#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    use dropcat_core::tls_identity::{P256_SPKI_HEADER, P256_SPKI_LEN};
    use dropcat_core::CoreError;

    const DB_KEY_SERVICE: &str = "com.dropcat.desktop.history";
    const DB_KEY_ACCOUNT: &str = "database-key.v1";
    const IDENTITY_KEY_TAG: &[u8] = b"com.dropcat.desktop.identity.p256";
    const IDENTITY_KEY_LABEL: &str = "DropCat Device Identity";

    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFErrorRef = *const c_void;
    type SecKeyRef = *const c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanTrue: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external: u8,
        ) -> CFStringRef;
        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFNumberCreate(
            alloc: CFAllocatorRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFDictionaryCreate(
            alloc: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecClassKey: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrAccessible: CFStringRef;
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecReturnRef: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
        static kSecAttrApplicationTag: CFStringRef;
        static kSecAttrKeyType: CFStringRef;
        static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
        static kSecAttrKeyClass: CFStringRef;
        static kSecAttrKeyClassPrivate: CFStringRef;
        static kSecAttrKeySizeInBits: CFStringRef;
        static kSecPrivateKeyAttrs: CFStringRef;
        static kSecAttrIsPermanent: CFStringRef;
        static kSecAttrLabel: CFStringRef;
        static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
        fn SecItemUpdate(query: CFDictionaryRef, attributes: CFDictionaryRef) -> i32;
        fn SecItemDelete(query: CFDictionaryRef) -> i32;
        fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
        fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
        fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
        fn SecKeyCreateSignature(
            key: SecKeyRef,
            algorithm: CFStringRef,
            data_to_sign: CFDataRef,
            error: *mut CFErrorRef,
        ) -> CFDataRef;
    }

    struct CfOwned(CFTypeRef);

    impl CfOwned {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            (!ptr.is_null()).then_some(Self(ptr))
        }
        fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_str(s: &str) -> Result<CfOwned, String> {
        let p = unsafe {
            CFStringCreateWithBytes(
                kCFAllocatorDefault,
                s.as_ptr(),
                s.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfOwned::new(p).ok_or_else(|| "无法创建 CFString".to_owned())
    }

    fn cf_data(bytes: &[u8]) -> Result<CfOwned, String> {
        let p = unsafe { CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as isize) };
        CfOwned::new(p).ok_or_else(|| "无法创建 CFData".to_owned())
    }

    fn cf_i32(val: i32) -> Result<CfOwned, String> {
        let p = unsafe {
            CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32_TYPE,
                (&val as *const i32).cast(),
            )
        };
        CfOwned::new(p).ok_or_else(|| "无法创建 CFNumber".to_owned())
    }

    fn cf_dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Result<CfOwned, String> {
        let keys: Vec<CFTypeRef> = pairs.iter().map(|(k, _)| *k).collect();
        let vals: Vec<CFTypeRef> = pairs.iter().map(|(_, v)| *v).collect();
        let p = unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                vals.as_ptr(),
                pairs.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        CfOwned::new(p).ok_or_else(|| "无法创建 CFDictionary".to_owned())
    }

    fn cf_data_to_vec(data: CFDataRef) -> Vec<u8> {
        let len = unsafe { CFDataGetLength(data) };
        if len <= 0 {
            return Vec::new();
        }
        let ptr = unsafe { CFDataGetBytePtr(data) };
        if ptr.is_null() {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec()
    }

    pub fn load_database_key() -> DatabaseKeyLoad {
        let (Ok(service), Ok(account)) = (cf_str(DB_KEY_SERVICE), cf_str(DB_KEY_ACCOUNT)) else {
            return DatabaseKeyLoad::Unavailable("无法构造钥匙串查询参数。".into());
        };
        let query = unsafe {
            cf_dict(&[
                (kSecClass, kSecClassGenericPassword),
                (kSecAttrService, service.as_ptr()),
                (kSecAttrAccount, account.as_ptr()),
                (kSecReturnData, kCFBooleanTrue),
                (kSecMatchLimit, kSecMatchLimitOne),
            ])
        };
        let Ok(query) = query else {
            return DatabaseKeyLoad::Unavailable("无法创建钥匙串查询字典。".into());
        };
        let mut out: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut out) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return DatabaseKeyLoad::Missing;
        }
        let Some(owned) = CfOwned::new(out) else {
            return DatabaseKeyLoad::Unavailable(format!(
                "无法从 macOS 钥匙串读取历史库密钥（OSStatus {status}）。"
            ));
        };
        if status != ERR_SEC_SUCCESS {
            return DatabaseKeyLoad::Unavailable(format!(
                "无法从 macOS 钥匙串读取历史库密钥（OSStatus {status}）。"
            ));
        }
        let bytes = Zeroizing::new(cf_data_to_vec(owned.as_ptr()));
        if bytes.len() != DATABASE_KEY_LEN {
            return DatabaseKeyLoad::Unavailable(format!(
                "钥匙串中的历史库密钥长度无效（期望 {DATABASE_KEY_LEN}，实际 {}）。",
                bytes.len()
            ));
        }
        match DatabaseKey::from_bytes(&bytes) {
            Ok(key) => DatabaseKeyLoad::Loaded(key),
            Err(e) => DatabaseKeyLoad::Unavailable(e.to_string()),
        }
    }

    pub fn save_database_key(key: &DatabaseKey) -> Result<(), String> {
        let service = cf_str(DB_KEY_SERVICE)?;
        let account = cf_str(DB_KEY_ACCOUNT)?;
        let value = cf_data(key.as_bytes())?;
        let add_query = unsafe {
            cf_dict(&[
                (kSecClass, kSecClassGenericPassword),
                (kSecAttrService, service.as_ptr()),
                (kSecAttrAccount, account.as_ptr()),
                (kSecValueData, value.as_ptr()),
                (
                    kSecAttrAccessible,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                ),
            ])
        }?;
        let status = unsafe { SecItemAdd(add_query.as_ptr(), ptr::null_mut()) };
        if status == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if status == ERR_SEC_DUPLICATE_ITEM {
            let match_query = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, service.as_ptr()),
                    (kSecAttrAccount, account.as_ptr()),
                ])
            }?;
            let update_attrs = unsafe {
                cf_dict(&[
                    (kSecValueData, value.as_ptr()),
                    (
                        kSecAttrAccessible,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    ),
                ])
            }?;
            let upd = unsafe { SecItemUpdate(match_query.as_ptr(), update_attrs.as_ptr()) };
            if upd == ERR_SEC_SUCCESS {
                return Ok(());
            }
            return Err(format!("无法更新钥匙串中的历史库密钥（OSStatus {upd}）。"));
        }
        Err(format!("无法将历史库密钥写入钥匙串（OSStatus {status}）。"))
    }

    pub fn delete_database_key() -> Result<(), String> {
        let service = cf_str(DB_KEY_SERVICE)?;
        let account = cf_str(DB_KEY_ACCOUNT)?;
        let query = unsafe {
            cf_dict(&[
                (kSecClass, kSecClassGenericPassword),
                (kSecAttrService, service.as_ptr()),
                (kSecAttrAccount, account.as_ptr()),
            ])
        }?;
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("无法从钥匙串删除历史库密钥（OSStatus {status}）。"))
        }
    }

    struct KeychainP256Signer {
        key: CfOwned,
        spki: [u8; P256_SPKI_LEN],
    }

    // SecKeyRef in Security.framework is thread-safe for concurrent SecKeyCreateSignature calls.
    unsafe impl Send for KeychainP256Signer {}
    unsafe impl Sync for KeychainP256Signer {}

    impl KeychainP256Signer {
        fn from_sec_key(key: CfOwned) -> Result<Arc<dyn ExternalP256Signer>, String> {
            let pub_key_raw = unsafe { SecKeyCopyPublicKey(key.as_ptr()) };
            let pub_key =
                CfOwned::new(pub_key_raw).ok_or_else(|| "无法从钥匙串私钥导出公钥。".to_owned())?;
            let mut err: CFErrorRef = ptr::null();
            let raw_pub = unsafe { SecKeyCopyExternalRepresentation(pub_key.as_ptr(), &mut err) };
            let _err_guard = CfOwned::new(err);
            let raw_pub =
                CfOwned::new(raw_pub).ok_or_else(|| "无法读取钥匙串公钥外部表示。".to_owned())?;
            let point = cf_data_to_vec(raw_pub.as_ptr());
            if point.len() != 65 || point[0] != 0x04 {
                return Err("钥匙串公钥格式不是规范的 65 字节未压缩 P-256 点。".into());
            }
            let mut spki = [0u8; P256_SPKI_LEN];
            spki[..P256_SPKI_HEADER.len()].copy_from_slice(&P256_SPKI_HEADER);
            spki[P256_SPKI_HEADER.len()..].copy_from_slice(&point);
            Ok(Arc::new(Self { key, spki }))
        }
    }

    impl ExternalP256Signer for KeychainP256Signer {
        fn spki_der(&self) -> &[u8] {
            &self.spki
        }

        fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
            let msg_data = cf_data(message).map_err(|_| CoreError::Unavailable)?;
            let mut err: CFErrorRef = ptr::null();
            let sig_raw = unsafe {
                SecKeyCreateSignature(
                    self.key.as_ptr(),
                    kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                    msg_data.as_ptr(),
                    &mut err,
                )
            };
            let _err_guard = CfOwned::new(err);
            let sig = CfOwned::new(sig_raw).ok_or(CoreError::Unavailable)?;
            Ok(cf_data_to_vec(sig.as_ptr()))
        }
    }

    pub fn load_identity_signer() -> Result<Option<Arc<dyn ExternalP256Signer>>, String> {
        let tag = cf_data(IDENTITY_KEY_TAG)?;
        let query = unsafe {
            cf_dict(&[
                (kSecClass, kSecClassKey),
                (kSecAttrApplicationTag, tag.as_ptr()),
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeyClass, kSecAttrKeyClassPrivate),
                (kSecReturnRef, kCFBooleanTrue),
            ])
        }?;
        let mut out: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut out) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        let Some(owned) = CfOwned::new(out) else {
            return Err(format!(
                "无法从 macOS 钥匙串读取设备身份私钥（OSStatus {status}）。"
            ));
        };
        if status != ERR_SEC_SUCCESS {
            return Err(format!(
                "无法从 macOS 钥匙串读取设备身份私钥（OSStatus {status}）。"
            ));
        }
        KeychainP256Signer::from_sec_key(owned).map(Some)
    }

    pub fn create_identity_signer() -> Result<Arc<dyn ExternalP256Signer>, String> {
        let tag = cf_data(IDENTITY_KEY_TAG)?;
        let label = cf_str(IDENTITY_KEY_LABEL)?;
        let bits = cf_i32(256)?;
        let priv_attrs = unsafe {
            cf_dict(&[
                (kSecAttrIsPermanent, kCFBooleanTrue),
                (kSecAttrApplicationTag, tag.as_ptr()),
                (kSecAttrLabel, label.as_ptr()),
            ])
        }?;
        let params = unsafe {
            cf_dict(&[
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeySizeInBits, bits.as_ptr()),
                (kSecPrivateKeyAttrs, priv_attrs.as_ptr()),
            ])
        }?;
        let mut err: CFErrorRef = ptr::null();
        let key_raw = unsafe { SecKeyCreateRandomKey(params.as_ptr(), &mut err) };
        let _err_guard = CfOwned::new(err);
        let key = CfOwned::new(key_raw)
            .ok_or_else(|| "无法在 macOS 钥匙串中创建 P-256 设备身份私钥。".to_owned())?;
        KeychainP256Signer::from_sec_key(key)
    }

    pub fn delete_identity_key() -> Result<(), String> {
        let tag = cf_data(IDENTITY_KEY_TAG)?;
        let query = unsafe {
            cf_dict(&[
                (kSecClass, kSecClassKey),
                (kSecAttrApplicationTag, tag.as_ptr()),
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeyClass, kSecAttrKeyClassPrivate),
            ])
        }?;
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("无法从钥匙串删除设备身份私钥（OSStatus {status}）。"))
        }
    }
}
