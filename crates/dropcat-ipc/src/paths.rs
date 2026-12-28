use std::path::{Path, PathBuf};

/// Returns the platform-standard per-user DropCat data directory, matching the
/// existing macOS (`~/Library/Application Support/DropCat`) and Windows
/// (`%APPDATA%\DropCat`) desktop apps so Runtime Core and Desktop share data.
pub fn default_data_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("DROPCAT_DATA_DIR") {
        let p = PathBuf::from(custom);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("DropCat");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("DropCat");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("DropCat");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg);
            if !p.as_os_str().is_empty() {
                return p.join("dropcat");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("dropcat");
        }
    }
    std::env::temp_dir().join("dropcat")
}

pub fn is_default_data_dir(dir: &Path) -> bool {
    // Compare against the OS default without DROPCAT_DATA_DIR override.
    let os_default = os_standard_data_dir();
    normalize_path(dir) == normalize_path(&os_default)
}

fn os_standard_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("DropCat");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("DropCat");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("DropCat");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg);
            if !p.as_os_str().is_empty() {
                return p.join("dropcat");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("dropcat");
        }
    }
    std::env::temp_dir().join("dropcat")
}

fn normalize_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn default_downloads_dir(data_dir: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile).join("Downloads");
        }
    }
    #[cfg(unix)]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Downloads");
        }
    }
    data_dir.join("Downloads")
}

pub fn default_log_path(data_dir: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if is_default_data_dir(data_dir) {
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Logs")
                    .join("DropCat")
                    .join("dropcatd.log");
            }
        }
    }
    data_dir.join("logs").join("dropcatd.log")
}

pub fn run_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("run")
}

pub fn lock_file_path(data_dir: &Path) -> PathBuf {
    run_dir(data_dir).join("runtime.lock")
}

/// Returns the local IPC endpoint path:
/// - Unix: `<data_dir>/run/runtime.sock` (overridable via `DROPCAT_SOCKET`)
/// - Windows: `\\.\pipe\dropcat-runtime-<fnv1a64(canonical_data_dir)>`
pub fn socket_path(data_dir: &Path) -> PathBuf {
    if let Some(custom) = std::env::var_os("DROPCAT_SOCKET") {
        let p = PathBuf::from(custom);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    #[cfg(unix)]
    {
        run_dir(data_dir).join("runtime.sock")
    }
    #[cfg(windows)]
    {
        let canonical = normalize_path(data_dir);
        let hash = fnv1a_64(canonical.to_string_lossy().as_bytes());
        PathBuf::from(format!(r"\\.\pipe\dropcat-runtime-{hash:016x}"))
    }
}

#[cfg(windows)]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
