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

/// Open a validated chat URL without interpreting it as command-line syntax.
pub fn open_chat_url(raw: &str) -> Result<(), String> {
    let url = dropcat_core::markdown::chat_link(raw).ok_or("仅支持打开有效的 HTTP(S) 聊天链接。")?;
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let operation: Vec<u16> = "open".encode_utf16().chain([0]).collect();
        let target: Vec<u16> = url.as_str().encode_utf16().chain([0]).collect();
        let result = unsafe {
            ShellExecuteW(std::ptr::null_mut(), operation.as_ptr(), target.as_ptr(),
                std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL)
        };
        if result as isize <= 32 { return Err("无法打开浏览器。".into()); }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let launcher = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        Command::new(launcher).arg(url.as_str()).spawn().map_err(|e| format!("无法打开浏览器：{e}"))?;
    }
    Ok(())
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

const MAX_PASTED_IMAGE_BYTES: usize = 20 * 1024 * 1024;

/// Saves clipboard image bytes into the app-managed pasted-image cache.
pub fn save_pasted_image(bytes: &[u8], extension: &str) -> Result<PathBuf, String> {
    if bytes.is_empty() {
        return Err("剪贴板图片为空。".into());
    }
    if bytes.len() > MAX_PASTED_IMAGE_BYTES {
        return Err("图片超过 20 MiB，无法通过粘贴发送。".into());
    }
    let ext = match extension.trim().to_ascii_lowercase().as_str() {
        "png" => "png",
        "jpg" | "jpeg" => "jpg",
        "gif" => "gif",
        "webp" => "webp",
        "bmp" => "bmp",
        _ => return Err("不支持的剪贴板图片格式。".into()),
    };
    let dir = default_data_dir().join("pasted");
    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建图片缓存目录：{e}"))?;
    let path = dir.join(format!(
        "clipboard-{}.{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
        ext
    ));
    std::fs::write(&path, bytes).map_err(|e| format!("无法写入图片缓存：{e}"))?;
    Ok(path)
}

/// Converts a Win32 CF_DIB / CF_DIBV5 payload (BITMAPINFOHEADER + pixels) to PNG bytes.
fn dib_to_png_bytes(dib: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Cursor;

    if dib.len() < 40 {
        return Err("剪贴板位图数据不完整。".into());
    }
    let bi_size = u32::from_le_bytes(dib[0..4].try_into().map_err(|_| "无效位图头")?);
    if bi_size < 40 || (bi_size as usize) > dib.len() {
        return Err("剪贴板位图头长度无效。".into());
    }
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().map_err(|_| "无效位深")?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().map_err(|_| "无效压缩方式")?);
    let clr_used = u32::from_le_bytes(dib[32..36].try_into().map_err(|_| "无效调色板数")?);

    let extra_bytes: u32 = if bit_count <= 8 {
        let colors = if clr_used > 0 {
            clr_used
        } else {
            1u32.checked_shl(u32::from(bit_count)).unwrap_or(0)
        };
        colors.saturating_mul(4)
    } else if bi_size == 40 && compression == 3 {
        // BI_BITFIELDS on BITMAPINFOHEADER carries 3 DWORD masks after the header.
        12
    } else if bi_size == 40 && compression == 6 {
        // BI_ALPHABITFIELDS carries 4 DWORD masks.
        16
    } else {
        clr_used.saturating_mul(4)
    };

    let pixel_offset = 14u32
        .checked_add(bi_size)
        .and_then(|v| v.checked_add(extra_bytes))
        .ok_or_else(|| "位图偏移溢出。".to_owned())?;
    let file_size = u32::try_from(14usize.saturating_add(dib.len()))
        .map_err(|_| "剪贴板位图过大。".to_owned())?;

    let mut bmp = Vec::with_capacity(14 + dib.len());
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&[0u8; 4]);
    bmp.extend_from_slice(&pixel_offset.to_le_bytes());
    bmp.extend_from_slice(dib);

    let decoded = image::load_from_memory_with_format(&bmp, image::ImageFormat::Bmp)
        .map_err(|e| format!("无法解码剪贴板位图：{e}"))?;
    let mut png = Vec::new();
    decoded
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|e| format!("无法编码剪贴板图片：{e}"))?;
    Ok(png)
}

/// Reads an image directly from the Windows clipboard (`PNG`, `CF_DIBV5`, or `CF_DIB`),
/// writes it into the app's pasted-image cache as a PNG file, and returns its path.
/// Returns `Ok(None)` if no image data is present on the clipboard.
#[cfg(target_os = "windows")]
pub fn clipboard_image_path() -> Result<Option<PathBuf>, String> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::{CF_DIB, CF_DIBV5};

    unsafe fn copy_clipboard_bytes(format: u32) -> Option<Vec<u8>> {
        if IsClipboardFormatAvailable(format) == 0 {
            return None;
        }
        let handle = GetClipboardData(format);
        if handle.is_null() {
            return None;
        }
        let size = GlobalSize(handle);
        if size == 0 || size > MAX_PASTED_IMAGE_BYTES.saturating_mul(4) {
            return None;
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return None;
        }
        let bytes = std::slice::from_raw_parts(ptr as *const u8, size).to_vec();
        GlobalUnlock(handle);
        Some(bytes)
    }

    let png_name: Vec<u16> = "PNG\0".encode_utf16().collect();
    let png_format = unsafe { RegisterClipboardFormatW(png_name.as_ptr()) };

    let has_png = png_format != 0 && unsafe { IsClipboardFormatAvailable(png_format) } != 0;
    let has_dibv5 = unsafe { IsClipboardFormatAvailable(u32::from(CF_DIBV5)) } != 0;
    let has_dib = unsafe { IsClipboardFormatAvailable(u32::from(CF_DIB)) } != 0;
    if !has_png && !has_dibv5 && !has_dib {
        return Ok(None);
    }
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return Ok(None);
    }

    let raw_png = if has_png {
        unsafe { copy_clipboard_bytes(png_format) }
    } else {
        None
    };
    let raw_dib = if raw_png.is_none() {
        if has_dibv5 {
            unsafe { copy_clipboard_bytes(u32::from(CF_DIBV5)) }
                .or_else(|| unsafe { copy_clipboard_bytes(u32::from(CF_DIB)) })
        } else {
            unsafe { copy_clipboard_bytes(u32::from(CF_DIB)) }
        }
    } else {
        None
    };
    unsafe { CloseClipboard() };

    if let Some(png) = raw_png {
        if png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
            return save_pasted_image(&png, "png").map(Some);
        }
    }
    if let Some(dib) = raw_dib {
        let png = dib_to_png_bytes(&dib)?;
        return save_pasted_image(&png, "png").map(Some);
    }
    Ok(None)
}

#[cfg(not(target_os = "windows"))]
pub fn clipboard_image_path() -> Result<Option<PathBuf>, String> {
    Ok(None)
}

/// Full-resolution image payload returned to the built-in image viewer.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ViewerImagePayload {
    pub data_url: String,
    pub width: u32,
    pub height: u32,
    pub byte_size: u64,
    pub format: String,
    pub file_name: String,
}

const MAX_VIEWER_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_VIEWER_DIMENSION: u32 = 16_384;
const MAX_VIEWER_PIXELS: u64 = 64_000_000;

/// Loads a full-resolution image for the built-in image viewer.
/// Web-native formats (PNG, JPEG, GIF, WebP, BMP) are passed through without
/// re-encoding so original quality and GIF/WebP/APNG animations are preserved.
pub fn load_viewer_image(path: &Path) -> Result<ViewerImagePayload, String> {
    use base64::Engine as _;
    use std::io::Cursor;

    let metadata = std::fs::metadata(path).map_err(|_| "图片文件不存在或已被移动。".to_owned())?;
    if !metadata.is_file() {
        return Err("图片路径不是有效文件。".into());
    }
    let byte_size = metadata.len();
    if byte_size == 0 {
        return Err("图片文件为空。".into());
    }
    if byte_size > MAX_VIEWER_IMAGE_BYTES {
        return Err("图片体积超过 64 MiB，无法在内置浏览器中打开。".into());
    }

    let bytes = std::fs::read(path).map_err(|e| format!("无法读取图片：{e}"))?;
    let reader = image::ImageReader::new(Cursor::new(&bytes))
        .with_guessed_format()
        .map_err(|e| format!("无法识别图片格式：{e}"))?;
    let format = reader
        .format()
        .ok_or_else(|| "无法识别的图片格式。".to_owned())?;
    let (width, height) = reader
        .into_dimensions()
        .map_err(|e| format!("无法读取图片尺寸：{e}"))?;
    if width == 0
        || height == 0
        || width > MAX_VIEWER_DIMENSION
        || height > MAX_VIEWER_DIMENSION
        || u64::from(width).saturating_mul(u64::from(height)) > MAX_VIEWER_PIXELS
    {
        return Err("图片尺寸超出安全显示范围。".into());
    }

    let format_label = match format {
        image::ImageFormat::Png => "PNG",
        image::ImageFormat::Jpeg => "JPEG",
        image::ImageFormat::Gif => "GIF",
        image::ImageFormat::WebP => "WEBP",
        image::ImageFormat::Bmp => "BMP",
        image::ImageFormat::Tiff => "TIFF",
        _ => "IMAGE",
    }
    .to_owned();

    let (mime, payload_bytes) = match format {
        image::ImageFormat::Png => ("image/png", std::borrow::Cow::Borrowed(bytes.as_slice())),
        image::ImageFormat::Jpeg => ("image/jpeg", std::borrow::Cow::Borrowed(bytes.as_slice())),
        image::ImageFormat::Gif => ("image/gif", std::borrow::Cow::Borrowed(bytes.as_slice())),
        image::ImageFormat::WebP => ("image/webp", std::borrow::Cow::Borrowed(bytes.as_slice())),
        image::ImageFormat::Bmp => ("image/bmp", std::borrow::Cow::Borrowed(bytes.as_slice())),
        _ => {
            let decoded = image::load_from_memory_with_format(&bytes, format)
                .map_err(|e| format!("无法解码图片：{e}"))?;
            let mut png = Vec::new();
            decoded
                .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
                .map_err(|e| format!("无法转换图片预览：{e}"))?;
            ("image/png", std::borrow::Cow::Owned(png))
        }
    };

    let encoded = base64::engine::general_purpose::STANDARD.encode(payload_bytes.as_ref());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("图片")
        .to_owned();

    Ok(ViewerImagePayload {
        data_url: format!("data:{mime};base64,{encoded}"),
        width,
        height,
        byte_size,
        format: format_label,
        file_name,
    })
}

/// Encodes an RGBA8 image buffer into a 32-bit bottom-up Win32 CF_DIB (BITMAPINFOHEADER + BGRA pixels).
fn rgba_to_dib_bytes(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let pixel_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "图片尺寸溢出。".to_owned())?;
    if width == 0 || height == 0 || rgba.len() < pixel_bytes {
        return Err("无效的图片像素缓冲。".into());
    }
    let image_size = u32::try_from(pixel_bytes).map_err(|_| "图片过大，无法写入剪贴板。".to_owned())?;
    let mut dib = Vec::with_capacity(40 + pixel_bytes);
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&(height as i32).to_le_bytes()); // biHeight (positive = bottom-up)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&image_size.to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let row_stride = (width as usize) * 4;
    for y in (0..height as usize).rev() {
        let row = &rgba[y * row_stride..(y + 1) * row_stride];
        for px in row.chunks_exact(4) {
            // Convert RGBA to BGRA
            dib.push(px[2]);
            dib.push(px[1]);
            dib.push(px[0]);
            dib.push(px[3]);
        }
    }
    Ok(dib)
}

/// Copies an image file to the system clipboard as both PNG and CF_DIB on Windows.
#[cfg(target_os = "windows")]
pub fn copy_image_to_clipboard(path: &Path) -> Result<(), String> {
    use std::io::Cursor;
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows_sys::Win32::System::Ole::CF_DIB;

    let decoded = image::open(path).map_err(|e| format!("无法读取图片：{e}"))?;
    let rgba = decoded.to_rgba8();
    let dib = rgba_to_dib_bytes(rgba.width(), rgba.height(), rgba.as_raw())?;
    let mut png = Vec::new();
    decoded
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|e| format!("无法编码剪贴板图片：{e}"))?;

    unsafe fn set_global_clipboard_data(format: u32, data: &[u8]) -> Result<(), String> {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, data.len());
        if hmem.is_null() {
            return Err("无法分配剪贴板内存。".into());
        }
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            GlobalFree(hmem);
            return Err("无法锁定剪贴板内存。".into());
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len());
        GlobalUnlock(hmem);
        if SetClipboardData(format, hmem).is_null() {
            GlobalFree(hmem);
            return Err("无法写入系统剪贴板。".into());
        }
        Ok(())
    }

    let png_name: Vec<u16> = "PNG\0".encode_utf16().collect();
    let png_format = unsafe { RegisterClipboardFormatW(png_name.as_ptr()) };

    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return Err("系统剪贴板正被其他程序占用，请稍后重试。".into());
    }
    let result = (|| {
        if unsafe { EmptyClipboard() } == 0 {
            return Err("无法清空系统剪贴板。".into());
        }
        if png_format != 0 {
            unsafe { set_global_clipboard_data(png_format, &png)? };
        }
        unsafe { set_global_clipboard_data(u32::from(CF_DIB), &dib)? };
        Ok(())
    })();
    unsafe { CloseClipboard() };
    result
}

#[cfg(not(target_os = "windows"))]
pub fn copy_image_to_clipboard(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err("图片文件不存在。".into());
    }
    Err("当前平台不支持 Windows 剪贴板图片写入。".into())
}

/// Prompts the user for a destination path and copies the original image bytes verbatim.
pub fn save_image_as(source: &Path, suggested_name: Option<&str>) -> Result<bool, String> {
    if !source.is_file() {
        return Err("原始图片文件不存在或已被移动。".into());
    }
    let default_name = suggested_name
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            source
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "image.png".to_owned());

    let mut dialog = rfd::FileDialog::new()
        .set_title("图片另存为")
        .set_file_name(&default_name);
    if let Some(ext) = source.extension().and_then(|e| e.to_str()) {
        let clean = ext.trim().to_ascii_lowercase();
        if !clean.is_empty() {
            dialog = dialog.add_filter("图片文件", &[clean.as_str()]);
        }
    }
    let Some(dest) = dialog.save_file() else {
        return Ok(false);
    };
    if dest == source {
        return Ok(true);
    }
    std::fs::copy(source, &dest).map_err(|e| format!("保存图片失败：{e}"))?;
    Ok(true)
}

/// Normalizes static images for sharing, but preserves GIF frames and timing.
pub(crate) fn load_device_avatar(path: &Path) -> Result<Vec<u8>, String> {
    use dropcat_storage::MAX_DEVICE_AVATAR_BYTES;
    use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader};
    use std::io::{Cursor, Read};

    let file = std::fs::File::open(path).map_err(|e| format!("无法读取头像图片：{e}"))?;
    let metadata = file.metadata().map_err(|e| format!("无法读取头像图片：{e}"))?;
    if !metadata.is_file() {
        return Err("请选择普通图片文件。".into());
    }
    let max_bytes = MAX_DEVICE_AVATAR_BYTES as u64;
    if metadata.len() > max_bytes {
        return Err("头像文件不能超过 256 KiB。".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("无法读取头像图片：{e}"))?;
    if bytes.len() > MAX_DEVICE_AVATAR_BYTES {
        return Err("头像文件不能超过 256 KiB。".into());
    }
    let unreadable = || "无法读取头像图片，请选择有效的 PNG、JPEG、GIF、WebP、BMP 或 TIFF。".to_owned();
    let mut reader = ImageReader::new(Cursor::new(&bytes)).with_guessed_format().map_err(|_| unreadable())?;
    match reader.format() {
        Some(ImageFormat::Gif) => return Ok(bytes), // The shared core validates all GIF frames before storing.
        Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP | ImageFormat::Bmp | ImageFormat::Tiff) => {}
        _ => return Err(unreadable()),
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(|_| unreadable())?;
    let (width, height) = decoder.dimensions();
    if width > 8192 || height > 8192 || u64::from(width) * u64::from(height) > 16_000_000 {
        return Err("头像图片尺寸过大。".into());
    }
    let orientation = decoder.orientation().map_err(|_| unreadable())?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(|_| unreadable())?;
    image.apply_orientation(orientation);
    if image.width().max(image.height()) > 256 {
        image = image.thumbnail(256, 256);
    }
    // A fresh PNG strips source metadata. A 128px RGBA8 fallback fits the wire limit.
    let mut png = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(image.to_rgba8())
        .write_to(&mut png, ImageFormat::Png)
        .map_err(|_| unreadable())?;
    if png.get_ref().len() > MAX_DEVICE_AVATAR_BYTES {
        png = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(image.thumbnail(128, 128).into_rgba8())
            .write_to(&mut png, ImageFormat::Png)
            .map_err(|_| unreadable())?;
    }
    Ok(png.into_inner())
}

/// Renders a small PNG thumbnail as a data URL for the chat timeline.
pub fn image_thumbnail_data_url(path: &Path) -> Result<String, String> {
    use base64::Engine as _;
    use std::io::Cursor;

    const MAX_DIMENSION: u32 = 8192;
    const MAX_PIXELS: u64 = 24_000_000;
    static DECODE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let reader = image::ImageReader::open(path)
        .map_err(|e| format!("无法读取图片：{e}"))?
        .with_guessed_format()
        .map_err(|e| format!("无法识别图片格式：{e}"))?;
    let (width, height) = reader
        .into_dimensions()
        .map_err(|e| format!("无法读取图片尺寸：{e}"))?;
    if width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || u64::from(width).saturating_mul(u64::from(height)) > MAX_PIXELS
    {
        return Err("图片尺寸过大，无法生成缩略图。".into());
    }

    // Serialize decodes so opening a chat cannot spawn several large decodes.
    let _guard = DECODE_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let image = image::open(path).map_err(|e| format!("无法读取图片：{e}"))?;
    let thumb = image.thumbnail(512, 512);
    let mut png = Vec::new();
    thumb
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|e| format!("无法生成缩略图：{e}"))?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(png);
    Ok(format!("data:image/png;base64,{encoded}"))
}

/// Produces a display-compressed preview for sticker bubbles: animated GIFs
/// are downscaled and frame-rate limited; other supported formats fall back to
/// a static PNG preview. The original file on disk is never modified.
pub fn sticker_preview_data_url(path: &Path) -> Result<String, String> {
    use base64::Engine as _;
    use std::io::Cursor;

    const MAX_DISPLAY_EDGE: u32 = 160;
    const MAX_FRAMES: usize = 120;
    const MIN_DELAY_MS: u64 = 50;

    static STICKER_DECODE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let metadata = std::fs::metadata(path).map_err(|e| format!("无法读取表情：{e}"))?;
    if metadata.len() == 0 || metadata.len() > 30 * 1024 * 1024 {
        return Err("表情文件大小无效。".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("无法读取表情：{e}"))?;
    let _guard = STICKER_DECODE_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let animated_other_mime = if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        // APNG: presence of an acTL chunk before IEND.
        let mut offset = 8usize;
        let mut apng = false;
        while offset + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4])) as usize;
            let kind = &bytes[offset + 4..offset + 8];
            if kind == b"acTL" { apng = true; break; }
            if kind == b"IEND" { break; }
            offset = match offset.checked_add(12).and_then(|o| o.checked_add(len)) { Some(next) => next, None => break };
        }
        apng.then_some("image/png")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        // Animated WebP: ANMF frame chunks or VP8X animation flag.
        let mut offset = 12usize;
        let mut animated = false;
        while offset + 8 <= bytes.len() {
            let kind = &bytes[offset..offset + 4];
            let len = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap_or([0; 4])) as usize;
            if kind == b"ANMF" { animated = true; break; }
            if kind == b"VP8X" && bytes.get(offset + 8).is_some_and(|flag| flag & 0x02 != 0) { animated = true; break; }
            offset = match offset.checked_add(8).and_then(|o| o.checked_add(len + (len & 1))) { Some(next) => next, None => break };
        }
        animated.then_some("image/webp")
    } else {
        None
    };
    if let Some(mime) = animated_other_mime {
        // Let WebView2 animate small APNG/WebP natively; larger files fall back to a static compressed PNG.
        if bytes.len() <= 8 * 1024 * 1024 {
            let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
            return Ok(format!("data:{mime};base64,{encoded}"));
        }
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
        use image::{AnimationDecoder, Delay, Frame};
        let decoder = GifDecoder::new(Cursor::new(&bytes))
            .map_err(|e| format!("无法解码表情：{e}"))?;
        let frames = decoder
            .into_frames()
            .collect_frames()
            .map_err(|e| format!("无法解码表情帧：{e}"))?;
        if frames.is_empty() || frames.len() > 500 {
            return Err("表情帧数无效。".into());
        }
        let mut out = Vec::new();
        {
            let mut encoder = GifEncoder::new(&mut out);
            encoder
                .set_repeat(Repeat::Infinite)
                .map_err(|e| format!("无法生成预览：{e}"))?;
            for frame in frames.into_iter().take(MAX_FRAMES) {
                // numer_denom_ms already expresses the delay in milliseconds.
                let (num, den) = frame.delay().numer_denom_ms();
                let delay_ms = if den == 0 {
                    MIN_DELAY_MS
                } else {
                    ((u64::from(num) + u64::from(den) - 1) / u64::from(den)).max(MIN_DELAY_MS)
                };
                let buffer = frame.into_buffer();
                let resized = image::DynamicImage::ImageRgba8(buffer).thumbnail(MAX_DISPLAY_EDGE, MAX_DISPLAY_EDGE);
                let rgba = resized.to_rgba8();
                let preview = Frame::from_parts(
                    rgba,
                    0,
                    0,
                    Delay::from_saturating_duration(std::time::Duration::from_millis(delay_ms)),
                );
                encoder
                    .encode_frame(preview)
                    .map_err(|e| format!("无法生成预览：{e}"))?;
            }
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(out);
        return Ok(format!("data:image/gif;base64,{encoded}"));
    }
    let image = image::load_from_memory(&bytes).map_err(|_| "无法解码表情。".to_owned())?;
    let resized = image.thumbnail(MAX_DISPLAY_EDGE, MAX_DISPLAY_EDGE);
    let mut png = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|e| format!("无法生成预览：{e}"))?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(png);
    Ok(format!("data:image/png;base64,{encoded}"))
}

/// Registers a Start Menu shortcut carrying the app's AppUserModelID so Windows
/// toast notifications work for both installed and portable builds.
#[cfg(target_os = "windows")]
pub fn ensure_notification_shortcut() {
    if let Err(err) = unsafe { create_notification_shortcut() } {
        dropcat_core::diag_log::log_warn("win", format!("无法注册通知快捷方式：{err}"));
    }
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_notification_shortcut() {}

#[cfg(target_os = "windows")]
unsafe fn create_notification_shortcut() -> Result<(), String> {
    use windows::core::{Interface, HSTRING, PWSTR};
    use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
    use windows::Win32::System::Com::StructuredStorage::{
        PropVariantClear, PROPVARIANT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemAlloc, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    const APP_ID: &str = "com.dropcat.desktop";
    let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "无法确定程序目录".to_owned())?;
    let appdata = std::env::var_os("APPDATA").ok_or_else(|| "APPDATA 不可用".to_owned())?;
    let start_menu = PathBuf::from(appdata)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs");
    std::fs::create_dir_all(&start_menu).map_err(|e| e.to_string())?;
    let link_path = start_menu.join("DropCat.lnk");

    let link: IShellLinkW =
        CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(|e| e.to_string())?;
    let exe_h = HSTRING::from(exe.to_string_lossy().as_ref());
    let dir_h = HSTRING::from(exe_dir.to_string_lossy().as_ref());
    link.SetPath(&exe_h).map_err(|e| e.to_string())?;
    link.SetWorkingDirectory(&dir_h).map_err(|e| e.to_string())?;
    link.SetIconLocation(&exe_h, 0).map_err(|e| e.to_string())?;

    let store: IPropertyStore = link.cast().map_err(|e| e.to_string())?;
    let wide: Vec<u16> = APP_ID.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();
    let memory = CoTaskMemAlloc(bytes) as *mut u16;
    if memory.is_null() {
        return Err("无法分配通知标识内存".to_owned());
    }
    std::ptr::copy_nonoverlapping(wide.as_ptr(), memory, wide.len());
    let mut variant = PROPVARIANT::default();
    {
        let inner = &mut *variant.Anonymous.Anonymous;
        inner.vt = VT_LPWSTR;
        inner.Anonymous.pwszVal = PWSTR(memory);
    }
    let set_result = store
        .SetValue(&PKEY_AppUserModel_ID, &variant)
        .map_err(|e| e.to_string())
        .and_then(|_| store.Commit().map_err(|e| e.to_string()));
    let _ = PropVariantClear(&mut variant);
    set_result?;

    let persist: IPersistFile = link.cast().map_err(|e| e.to_string())?;
    let link_h = HSTRING::from(link_path.to_string_lossy().as_ref());
    persist.Save(&link_h, true).map_err(|e| e.to_string())?;
    dropcat_core::diag_log::log_info(
        "win",
        format!("已注册通知快捷方式：{}", link_path.display()),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_url_rejects_non_web_schemes_before_launch() {
        for url in ["file:///tmp/a", "mailto:a@example.org", "https:example.org", "//example.org"] {
            assert_eq!(open_chat_url(url).unwrap_err(), "仅支持打开有效的 HTTP(S) 聊天链接。");
        }
    }

    #[test]
    fn sticker_preview_keeps_gif_animation_frames() {
        use base64::Engine as _;
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../crates/dropcat-core/tests/fixtures/animated.gif");
        let data_url = sticker_preview_data_url(&fixture).expect("gif preview");
        let encoded = data_url
            .strip_prefix("data:image/gif;base64,")
            .expect("gif data url");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64");
        let decoder = image::codecs::gif::GifDecoder::new(std::io::Cursor::new(&bytes)).unwrap();
        let frames = image::AnimationDecoder::into_frames(decoder)
            .collect_frames()
            .expect("decode preview");
        assert!(frames.len() >= 2, "expected animated gif, got {} frames", frames.len());
        let first = frames[0].buffer().as_raw().to_vec();
        let second = frames[1].buffer().as_raw().to_vec();
        assert_ne!(first, second, "preview frames should differ");
        for (idx, frame) in frames.iter().enumerate() {
            let (num, den) = frame.delay().numer_denom_ms();
            assert!(den > 0 && num > 0, "frame {idx} has no delay");
            let delay_ms = u64::from(num).div_ceil(u64::from(den));
            assert!((50..=5_000).contains(&delay_ms), "frame {idx} delay {delay_ms}ms out of range");
        }
    }

    #[test]
    fn dib_to_png_bytes_converts_valid_24bit_dib() {
        // Minimal 1x1 24-bit BI_RGB BITMAPINFOHEADER + 1 padded pixel row (4 bytes).
        let mut dib = vec![0u8; 44];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
        dib[4..8].copy_from_slice(&1i32.to_le_bytes()); // biWidth
        dib[8..12].copy_from_slice(&1i32.to_le_bytes()); // biHeight
        dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib[14..16].copy_from_slice(&24u16.to_le_bytes()); // biBitCount
        dib[40..44].copy_from_slice(&[0x10, 0x20, 0x30, 0x00]); // BGR + padding

        let png = dib_to_png_bytes(&dib).expect("valid DIB should convert to PNG");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
    }

    #[test]
    fn rgba_to_dib_bytes_roundtrips_through_dib_to_png() {
        // 2x2 RGBA pixels with distinct colors.
        let rgba: Vec<u8> = vec![
            255, 0, 0, 255, 0, 255, 0, 255,
            0, 0, 255, 255, 10, 20, 30, 255,
        ];
        let dib = rgba_to_dib_bytes(2, 2, &rgba).expect("encode 32-bit DIB");
        assert_eq!(dib.len(), 40 + 16);
        let png = dib_to_png_bytes(&dib).expect("decode generated DIB back to PNG");
        let decoded = image::load_from_memory(&png).expect("decode PNG").to_rgba8();
        assert_eq!(decoded.dimensions(), (2, 2));
        assert_eq!(decoded.get_pixel(0, 0).0, [255, 0, 0, 255]);
        assert_eq!(decoded.get_pixel(1, 0).0, [0, 255, 0, 255]);
        assert_eq!(decoded.get_pixel(0, 1).0, [0, 0, 255, 255]);
        assert_eq!(decoded.get_pixel(1, 1).0, [10, 20, 30, 255]);
    }

    #[test]
    fn load_viewer_image_preserves_original_gif_and_rejects_missing_or_invalid() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../crates/dropcat-core/tests/fixtures/animated.gif");
        let payload = load_viewer_image(&fixture).expect("load animated gif");
        assert!(payload.data_url.starts_with("data:image/gif;base64,"));
        assert!(payload.width > 0 && payload.height > 0);
        assert!(payload.byte_size > 0);
        assert_eq!(payload.format, "GIF");
        assert_eq!(payload.file_name, "animated.gif");

        let missing = load_viewer_image(Path::new("/nonexistent/dropcat-missing.png"));
        assert!(missing.is_err());

        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(tmp.path(), b"not an image").expect("write junk");
        let invalid = load_viewer_image(tmp.path());
        assert!(invalid.is_err());
    }
}
