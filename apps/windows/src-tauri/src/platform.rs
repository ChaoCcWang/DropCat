use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LoginItemStatusDto {
    /// "enabled" | "disabled" | "unavailable"
    pub state: String,
    pub label: String,
}

/// 解析应用数据目录（Windows: `%LOCALAPPDATA%\DropCat`）。
pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let trimmed = local_app_data.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("DropCat");
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("DropCat");
        }
        PathBuf::from("DropCatData")
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("DropCat-WindowsDev");
        }
        std::env::temp_dir().join("dropcat-win-dev")
    }
}

/// 默认日志文件路径（Windows: `%LOCALAPPDATA%\DropCat\Logs\dropcat.log`）。
pub fn default_log_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("Logs").join("dropcat.log")
}

/// 默认下载保存目录（Windows: `%USERPROFILE%\Downloads`）。
pub fn default_download_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("Downloads");
            }
        }
        default_data_dir().join("Downloads")
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join("Downloads");
        }
        std::env::temp_dir()
    }
}

/// Windows 局域网与防火墙排查提示。
pub fn firewall_hint_text() -> String {
    "若无法发现或连接局域网设备，请在“Windows 安全中心 → 防火墙和网络保护 → 允许应用通过防火墙”中放行抛猫（DropCat）的专有网络访问，并确认当前 Wi-Fi/以太网配置文件为“专有网络”。"
        .to_owned()
}

/// 读取系统剪贴板中复制的文件路径（资源管理器 Ctrl+C / 复制后为 CF_HDROP）。
/// 非 Windows 平台返回空列表；目录会被忽略，仅返回普通文件。
#[cfg(target_os = "windows")]
pub fn clipboard_file_paths() -> Vec<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows_sys::Win32::System::Ole::CF_HDROP;
    use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};

    if unsafe { IsClipboardFormatAvailable(u32::from(CF_HDROP)) } == 0 {
        return Vec::new();
    }
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return Vec::new();
    }

    let mut paths = Vec::new();
    let handle = unsafe { GetClipboardData(u32::from(CF_HDROP)) };
    if !handle.is_null() {
        let drop = handle as HDROP;
        let count = unsafe { DragQueryFileW(drop, u32::MAX, std::ptr::null_mut(), 0) };
        for index in 0..count {
            let len = unsafe { DragQueryFileW(drop, index, std::ptr::null_mut(), 0) };
            if len == 0 {
                continue;
            }
            let mut buffer = vec![0u16; len as usize + 1];
            let written = unsafe {
                DragQueryFileW(drop, index, buffer.as_mut_ptr(), buffer.len() as u32)
            };
            if written == 0 {
                continue;
            }
            let path = PathBuf::from(OsString::from_wide(&buffer[..written as usize]));
            if path.is_file() {
                paths.push(path.to_string_lossy().into_owned());
            }
        }
    }
    unsafe { CloseClipboard() };
    paths
}

#[cfg(not(target_os = "windows"))]
pub fn clipboard_file_paths() -> Vec<String> {
    Vec::new()
}

/// 打开指定文件或目录所在位置（Windows 使用 `explorer.exe /select,<path>`）。
pub fn open_in_file_manager(path: &Path) -> Result<(), String> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            if parent.exists() {
                return open_directory(parent);
            }
        }
        return Err("目标路径不存在".into());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        if path.is_file() {
            // explorer.exe 的 /select 开关要求路径自带双引号；标准库参数转义会把整段包成一个带引号的
            // 参数，导致 explorer 忽略它并退回打开“文档”目录，因此这里用 raw_arg 原样传递。
            Command::new("explorer.exe")
                .raw_arg(format!("/select,\"{}\"", path.display()))
                .spawn()
                .map_err(|e| format!("无法打开资源管理器：{e}"))?;
        } else {
            Command::new("explorer.exe")
                .arg(path)
                .spawn()
                .map_err(|e| format!("无法打开资源管理器：{e}"))?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("open");
        if path.is_file() {
            cmd.arg("-R");
        }
        cmd.arg(path)
            .spawn()
            .map_err(|e| format!("无法打开访达：{e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let target = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("无法打开文件管理器：{e}"))?;
        Ok(())
    }
}

fn open_directory(dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer.exe")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("无法打开目录：{e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("无法打开目录：{e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("无法打开目录：{e}"))?;
        Ok(())
    }
}

/// 查询 Windows 当前用户登录启动注册表项真实状态（`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`）。
#[cfg(target_os = "windows")]
pub fn query_login_item_status() -> LoginItemStatusDto {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    let value_name = to_wide("DropCat");
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return LoginItemStatusDto {
            state: "unavailable".into(),
            label: "无法读取注册表启动项状态".into(),
        };
    }
    let mut data_len: u32 = 0;
    let query_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if query_rc == ERROR_SUCCESS && data_len > 2 {
        LoginItemStatusDto {
            state: "enabled".into(),
            label: "系统已启用（当前用户 Run 注册表项）".into(),
        }
    } else {
        LoginItemStatusDto {
            state: "disabled".into(),
            label: "未开启".into(),
        }
    }
}

/// 开启或关闭 Windows 当前用户登录时启动，修改后回读注册表返回真实生效状态。
#[cfg(target_os = "windows")]
pub fn set_login_item_enabled(enabled: bool) -> LoginItemStatusDto {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    let value_name = to_wide("DropCat");
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return LoginItemStatusDto {
            state: "unavailable".into(),
            label: "无法写入当前用户启动项注册表（可能被策略限制）".into(),
        };
    }

    let op_rc = if enabled {
        let Ok(exe) = std::env::current_exe() else {
            unsafe {
                RegCloseKey(hkey);
            }
            return LoginItemStatusDto {
                state: "unavailable".into(),
                label: "无法定位当前可执行文件路径".into(),
            };
        };
        let quoted = format!("\"{}\"", exe.display());
        let wide_val = to_wide(&quoted);
        unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast(),
                (wide_val.len() * std::mem::size_of::<u16>()) as u32,
            )
        }
    } else {
        unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) }
    };
    unsafe {
        RegCloseKey(hkey);
    }

    if enabled && op_rc != ERROR_SUCCESS {
        return LoginItemStatusDto {
            state: "unavailable".into(),
            label: format!("注册开机启动失败（错误码 {op_rc}）"),
        };
    }
    query_login_item_status()
}

#[cfg(target_os = "windows")]
fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(not(target_os = "windows"))]
pub fn query_login_item_status() -> LoginItemStatusDto {
    LoginItemStatusDto {
        state: "unavailable".into(),
        label: "仅在 Windows 实机环境支持注册表登录启动".into(),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn set_login_item_enabled(_enabled: bool) -> LoginItemStatusDto {
    query_login_item_status()
}

/// 仅允许打开本仓库 GitHub Release 相关 HTTPS 链接，拒绝任意第三方 URL 或控制字符。
pub fn is_allowed_release_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return false;
    }
    if trimmed.chars().any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '`')) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://github.com/chaoccwang/dropcat/")
        || lower.starts_with("https://objects.githubusercontent.com/")
        || lower.starts_with("https://release-assets.githubusercontent.com/")
}

/// 下载 GitHub Release 中的 Windows 安装包并交给系统启动（会触发 UAC），
/// 返回下载后的本地路径。仅 Windows 支持。
#[cfg(target_os = "windows")]
pub fn download_and_open_installer(url: &str, version: &str) -> Result<String, String> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::System::Com::Urlmon::URLDownloadToFileW;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let trimmed = url.trim();
    if !is_allowed_release_url(trimmed) {
        return Err("拒绝下载未受信任的更新链接".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let extension = if lower.contains(".msi") { "msi" } else { "exe" };
    let safe_version: String = version
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        .collect();
    let version_suffix = if safe_version.is_empty() {
        "latest".to_owned()
    } else {
        safe_version
    };
    let path = std::env::temp_dir().join(format!("DropCat-update-{version_suffix}.{extension}"));
    // 复用同名临时文件时先清理，避免下载器因文件已存在而失败。
    let _ = std::fs::remove_file(&path);

    let url_wide: Vec<u16> = std::ffi::OsStr::new(trimmed)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let hr = unsafe {
        URLDownloadToFileW(
            std::ptr::null_mut(),
            url_wide.as_ptr(),
            path_wide.as_ptr(),
            0,
            std::ptr::null_mut(),
        )
    };
    if hr < 0 {
        return Err(format!("下载更新安装包失败（HRESULT 0x{hr:08X}）。"));
    }

    let operation: Vec<u16> = std::ffi::OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            path_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) <= 32 {
        return Err(format!(
            "安装包已下载但无法启动（错误码 {}）。",
            result as isize
        ));
    }
    Ok(path.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "windows"))]
pub fn download_and_open_installer(_url: &str, _version: &str) -> Result<String, String> {
    Err("仅 Windows 支持自动安装更新。".into())
}

/// 使用系统默认浏览器打开经过白名单校验的 GitHub Release 链接。
pub fn open_release_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !is_allowed_release_url(trimmed) {
        return Err("拒绝打开未受信任的更新链接".into());
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", trimmed])
            .spawn()
            .map_err(|e| format!("无法打开浏览器：{e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("无法打开浏览器：{e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("无法打开浏览器：{e}"))?;
        Ok(())
    }
}

/// 弹出原生多文件选择器（只允许普通文件，不支持文件夹）。
pub fn pick_regular_files() -> Vec<String> {
    rfd::FileDialog::new()
        .set_title("选择要发送的普通文件（不支持文件夹）")
        .pick_files()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.to_str().map(str::to_owned))
        .collect()
}

/// 弹出原生目录选择器。
pub fn pick_save_directory(initial_dir: Option<&Path>) -> Option<String> {
    let mut dialog = rfd::FileDialog::new().set_title("选择文件保存目录");
    if let Some(dir) = initial_dir {
        if dir.is_dir() {
            dialog = dialog.set_directory(dir);
        }
    }
    dialog
        .pick_folder()
        .and_then(|p| p.to_str().map(str::to_owned))
}
