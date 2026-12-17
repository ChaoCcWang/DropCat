use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// 单次文件传输元数据硬上限，防止异常超长文件名或目录列表攻击。
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// 流式分块读写大小（64 KiB），兼顾吞吐与内存占用。
pub const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// 单张图片自动接收上限。
pub const MAX_IMAGE_BYTES: u64 = 20 * 1024 * 1024;
/// 单批图片自动接收总大小上限。
pub const MAX_IMAGE_BATCH_BYTES: u64 = 50 * 1024 * 1024;
/// 同名文件防覆盖自动递增最大尝试次数。
const MAX_COLLISION_INDEX: u32 = 10_000;

const IMAGE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff"];

/// Checks a file name extension before an image offer is auto-accepted.
pub fn is_supported_image_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    IMAGE_EXTENSIONS.contains(&ext.as_str())
}

/// Validates common image magic bytes without decoding the full file.
pub fn sniff_image_bytes(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return true;
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return true;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return true;
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return true;
    }
    if bytes.starts_with(b"BM") {
        return true;
    }
    if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        return true;
    }
    false
}

pub fn sniff_image_file(path: &Path) -> Result<bool, FileSecurityError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 32];
    let mut filled = 0usize;
    while filled < header.len() {
        let read = file.read(&mut header[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(sniff_image_bytes(&header[..filled]))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileSecurityError {
    EmptyFileName,
    InvalidFileName(&'static str),
    DirectoryNotSupported,
    SymlinkNotSupported,
    PathEscape,
    InsufficientDiskSpace { available: u64, required: u64 },
    SizeMismatch { expected: u64, actual: u64 },
    DigestMismatch,
    CollisionLimitExceeded,
    Io(String),
}

impl std::fmt::Display for FileSecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyFileName => f.write_str("文件名为空"),
            Self::InvalidFileName(reason) => write!(f, "文件名不安全：{reason}"),
            Self::DirectoryNotSupported => f.write_str("不支持传输文件夹，请选择普通文件"),
            Self::SymlinkNotSupported => f.write_str("不支持传输符号链接文件"),
            Self::PathEscape => f.write_str("目标路径越出允许的保存目录"),
            Self::InsufficientDiskSpace {
                available,
                required,
            } => write!(
                f,
                "目标磁盘剩余空间不足（可用 {available} 字节，需要 {required} 字节）"
            ),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "接收文件长度不匹配（预期 {expected} 字节，实际 {actual} 字节）")
            }
            Self::DigestMismatch => f.write_str("接收文件 SHA-256 摘要校验失败"),
            Self::CollisionLimitExceeded => f.write_str("同名文件数量超过上限，无法自动重命名"),
            Self::Io(msg) => write!(f, "文件读写失败：{msg}"),
        }
    }
}

impl std::error::Error for FileSecurityError {}

impl From<io::Error> for FileSecurityError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// 校验发送端选中的本地路径是否为合法普通文件（拒绝目录、符号链接与特殊文件），并返回安全文件名与精确字节大小。
pub fn validate_outgoing_regular_file(path: &Path) -> Result<(String, u64), FileSecurityError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(FileSecurityError::SymlinkNotSupported);
    }
    if meta.is_dir() {
        return Err(FileSecurityError::DirectoryNotSupported);
    }
    if !meta.is_file() {
        return Err(FileSecurityError::InvalidFileName("仅支持普通文件"));
    }
    let raw_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(FileSecurityError::EmptyFileName)?;
    let safe_name = sanitize_file_name(raw_name)?;
    Ok((safe_name, meta.len()))
}

/// 严格校验来自对端的文件名：拒绝路径分隔符、相对路径段、控制字符、NUL、空名以及 Windows 保留设备名。
pub fn sanitize_file_name(raw: &str) -> Result<String, FileSecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FileSecurityError::EmptyFileName);
    }
    if trimmed.len() > MAX_FILE_NAME_BYTES {
        return Err(FileSecurityError::InvalidFileName("文件名长度超过 255 字节"));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(FileSecurityError::InvalidFileName("禁止相对路径段"));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(FileSecurityError::InvalidFileName("禁止包含路径分隔符或空字符"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(FileSecurityError::InvalidFileName("禁止包含控制字符"));
    }
    // 禁止 Windows 保留字符或尾部点号，确保双平台文件落盘语义一致。
    if trimmed.ends_with('.') {
        return Err(FileSecurityError::InvalidFileName("文件名不得以点号结尾"));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(FileSecurityError::InvalidFileName("包含平台不安全字符"));
    }
    let stem_upper = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(FileSecurityError::InvalidFileName("禁止使用系统保留文件名"));
    }

    // 再用 std::path::Path 组件校验确保只有单一 Normal 组件。
    let mut components = Path::new(trimmed).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(trimmed.to_owned()),
        _ => Err(FileSecurityError::PathEscape),
    }
}

/// 拆分文件名主干与扩展名，用于生成不覆盖的序号副本（如 `report.pdf` -> `report (1).pdf`）。
pub fn split_stem_and_extension(file_name: &str) -> (&str, Option<&str>) {
    if let Some(dot) = file_name.rfind('.') {
        if dot > 0 && dot + 1 < file_name.len() {
            return (&file_name[..dot], Some(&file_name[dot..]));
        }
    }
    (file_name, None)
}

/// 校验并规范化目标保存目录（必须存在且为目录）。
pub fn canonicalize_save_dir(dir: &Path) -> Result<PathBuf, FileSecurityError> {
    let canonical = fs::canonicalize(dir)?;
    let meta = fs::metadata(&canonical)?;
    if !meta.is_dir() {
        return Err(FileSecurityError::PathEscape);
    }
    Ok(canonical)
}

/// 查询目录所在挂载卷的可用磁盘空间（字节）。
#[cfg(unix)]
pub fn available_disk_space(dir: &Path) -> Result<u64, FileSecurityError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| FileSecurityError::InvalidFileName("目录路径包含空字符"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(FileSecurityError::Io(
            io::Error::last_os_error().to_string(),
        ));
    }
    let frsize = if stat.f_frsize > 0 {
        u64::from(stat.f_frsize as u32).max(stat.f_frsize as u64)
    } else {
        stat.f_bsize as u64
    };
    Ok((stat.f_bavail as u64).saturating_mul(frsize))
}

#[cfg(windows)]
pub fn available_disk_space(dir: &Path) -> Result<u64, FileSecurityError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free_bytes_available: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(FileSecurityError::Io(
            io::Error::last_os_error().to_string(),
        ));
    }
    Ok(free_bytes_available)
}

/// 流式计算本地文件的 SHA-256 十六进制摘要与字节大小。
pub fn compute_file_sha256(path: &Path) -> Result<(String, u64), FileSecurityError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let digest = hasher.finalize();
    Ok((hex_encode_32(&digest), total))
}

/// 受控同卷临时文件接收器：
/// - 在目标目录内创建 `.dropcat-part-<transfer_id>.tmp` 独占临时文件；
/// - 实时累加字节数与 SHA-256；
/// - 落盘时校验精确长度与 SHA-256 摘要，并采用永不覆盖的自动序号重命名（`name (1).ext`）原子链接/重命名；
/// - 若中途取消、校验失败或 Drop 未提交，自动清理临时文件，绝不残留半成品或覆盖已有文件。
pub struct StagedFileReceiver {
    save_dir: PathBuf,
    safe_name: String,
    expected_size: u64,
    temp_path: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    written: u64,
    committed: bool,
}

impl StagedFileReceiver {
    pub fn create(
        save_dir: &Path,
        raw_file_name: &str,
        expected_size: u64,
        transfer_id: &str,
    ) -> Result<Self, FileSecurityError> {
        let canonical_dir = canonicalize_save_dir(save_dir)?;
        let safe_name = sanitize_file_name(raw_file_name)?;

        // 预留 1 MiB 安全余量校验可用磁盘空间。
        let required = expected_size.saturating_add(1024 * 1024);
        let available = available_disk_space(&canonical_dir)?;
        if available < required {
            return Err(FileSecurityError::InsufficientDiskSpace {
                available,
                required,
            });
        }

        let clean_tid: String = transfer_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect();
        let tid = if clean_tid.is_empty() {
            "tmp".to_owned()
        } else {
            clean_tid
        };
        let temp_path = canonical_dir.join(format!(".dropcat-part-{tid}.tmp"));
        if temp_path.parent() != Some(canonical_dir.as_path()) {
            return Err(FileSecurityError::PathEscape);
        }

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;

        Ok(Self {
            save_dir: canonical_dir,
            safe_name,
            expected_size,
            temp_path,
            file: Some(file),
            hasher: Sha256::new(),
            written: 0,
            committed: false,
        })
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> Result<u64, FileSecurityError> {
        let next_total = self
            .written
            .checked_add(data.len() as u64)
            .ok_or(FileSecurityError::SizeMismatch {
                expected: self.expected_size,
                actual: u64::MAX,
            })?;
        if next_total > self.expected_size {
            return Err(FileSecurityError::SizeMismatch {
                expected: self.expected_size,
                actual: next_total,
            });
        }
        let Some(file) = self.file.as_mut() else {
            return Err(FileSecurityError::Io("接收文件句柄已关闭".into()));
        };
        file.write_all(data)?;
        self.hasher.update(data);
        self.written = next_total;
        Ok(self.written)
    }

    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    pub(crate) fn prefix_sha256(&self) -> [u8; 32] {
        self.hasher.clone().finalize().into()
    }

    /// 校验总长度和 SHA-256 摘要，并采用非覆盖策略（同名自动追加 ` (1)`、` (2)`…）原子落盘。
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    pub fn finalize_and_commit(
        mut self,
        expected_sha256_hex: &str,
    ) -> Result<(PathBuf, String), FileSecurityError> {
        if self.written != self.expected_size {
            return Err(FileSecurityError::SizeMismatch {
                expected: self.expected_size,
                actual: self.written,
            });
        }
        if let Some(mut file) = self.file.take() {
            file.flush()?;
            file.sync_all()?;
        }
        let digest_bytes = self.hasher.clone().finalize();
        let actual_hex = hex_encode_32(&digest_bytes);
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            return Err(FileSecurityError::DigestMismatch);
        }

        let final_path = commit_non_overwriting(&self.temp_path, &self.save_dir, &self.safe_name)?;
        self.committed = true;
        Ok((final_path, actual_hex))
    }

    /// 主动放弃并清理临时文件。
    pub fn abort(mut self) {
        self.file = None;
        let _ = fs::remove_file(&self.temp_path);
        self.committed = true;
    }
}

impl Drop for StagedFileReceiver {
    fn drop(&mut self) {
        self.file = None;
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// 在同一目录内使用硬链接 (`hard_link`) 原子占位并移除临时文件，保证即使并发写入也绝不覆盖既有目标文件；
/// 若文件系统不支持硬链接（如某些 FAT/exFAT 卷），回退到先检查不存在后再 rename 的安全检查。
fn commit_non_overwriting(
    temp_path: &Path,
    save_dir: &Path,
    safe_name: &str,
) -> Result<PathBuf, FileSecurityError> {
    let (stem, ext) = split_stem_and_extension(safe_name);
    for idx in 0..=MAX_COLLISION_INDEX {
        let candidate_name = if idx == 0 {
            safe_name.to_owned()
        } else {
            match ext {
                Some(ext) => format!("{stem} ({idx}){ext}"),
                None => format!("{stem} ({idx})"),
            }
        };
        let target_path = save_dir.join(&candidate_name);
        if target_path.parent() != Some(save_dir) {
            return Err(FileSecurityError::PathEscape);
        }
        match fs::hard_link(temp_path, &target_path) {
            Ok(()) => {
                let _ = fs::remove_file(temp_path);
                return Ok(target_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e)
                if e.kind() == io::ErrorKind::Unsupported
                    || e.kind() == io::ErrorKind::PermissionDenied =>
            {
                if target_path.exists() {
                    continue;
                }
                fs::rename(temp_path, &target_path)?;
                return Ok(target_path);
            }
            Err(e) => return Err(FileSecurityError::Io(e.to_string())),
        }
    }
    Err(FileSecurityError::CollisionLimitExceeded)
}

fn hex_encode_32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_valid_names_and_rejects_traversal_and_reserved_names() {
        assert_eq!(sanitize_file_name("report.pdf").unwrap(), "report.pdf");
        assert_eq!(sanitize_file_name("抛猫照片 01.png").unwrap(), "抛猫照片 01.png");

        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../evil.txt",
            "a/b.txt",
            "a\\b.txt",
            "bad\0name.txt",
            "line\nbreak.txt",
            "trailing.",
            "CON",
            "nul.txt",
            "a:b.txt",
        ] {
            assert!(sanitize_file_name(bad).is_err(), "应拒绝非法文件名: {bad:?}");
        }
    }

    #[test]
    fn rejects_directories_and_symlinks_on_outgoing_validation() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            validate_outgoing_regular_file(dir.path()),
            Err(FileSecurityError::DirectoryNotSupported)
        );

        let file_path = dir.path().join("hello.txt");
        fs::write(&file_path, b"hello dropcat").unwrap();
        let (name, size) = validate_outgoing_regular_file(&file_path).unwrap();
        assert_eq!(name, "hello.txt");
        assert_eq!(size, 13);

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&file_path, &link_path).unwrap();
            assert_eq!(
                validate_outgoing_regular_file(&link_path),
                Err(FileSecurityError::SymlinkNotSupported)
            );
        }
    }

    #[test]
    fn staged_receiver_verifies_size_digest_auto_renames_without_overwrite_and_cleans_temp() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source.bin");
        let payload = b"dropcat-streaming-file-content-1234567890";
        fs::write(&src, payload).unwrap();
        let (digest, size) = compute_file_sha256(&src).unwrap();

        let save_dir = dir.path().join("downloads");
        fs::create_dir(&save_dir).unwrap();

        // 1. 首次接收成功落盘为 report.pdf。
        let mut recv1 = StagedFileReceiver::create(&save_dir, "report.pdf", size, "t1").unwrap();
        recv1.write_chunk(&payload[..10]).unwrap();
        recv1.write_chunk(&payload[10..]).unwrap();
        let (path1, hex1) = recv1.finalize_and_commit(&digest).unwrap();
        assert_eq!(path1.file_name().unwrap(), "report.pdf");
        assert_eq!(hex1, digest);
        assert_eq!(fs::read(&path1).unwrap(), payload);

        // 2. 同名文件再次到达：绝不覆盖原文件，自动重命名为 report (1).pdf。
        let mut recv2 = StagedFileReceiver::create(&save_dir, "report.pdf", size, "t2").unwrap();
        recv2.write_chunk(payload).unwrap();
        let (path2, _) = recv2.finalize_and_commit(&digest).unwrap();
        assert_eq!(path2.file_name().unwrap(), "report (1).pdf");
        assert_eq!(fs::read(&path1).unwrap(), payload);
        assert_eq!(fs::read(&path2).unwrap(), payload);

        // 3. 摘要校验失败：拒绝落盘并自动清理临时文件。
        let mut recv3 = StagedFileReceiver::create(&save_dir, "bad.pdf", size, "t3").unwrap();
        recv3.write_chunk(payload).unwrap();
        let err = recv3.finalize_and_commit(&"00".repeat(32)).unwrap_err();
        assert_eq!(err, FileSecurityError::DigestMismatch);
        assert!(!save_dir.join("bad.pdf").exists());
        assert!(!save_dir.join(".dropcat-part-t3.tmp").exists());

        // 4. 超过预期长度立即拒收并在 Drop 时清理临时文件。
        let mut recv4 = StagedFileReceiver::create(&save_dir, "over.pdf", 5, "t4").unwrap();
        assert!(matches!(
            recv4.write_chunk(b"123456"),
            Err(FileSecurityError::SizeMismatch {
                expected: 5,
                actual: 6
            })
        ));
        drop(recv4);
        assert!(!save_dir.join(".dropcat-part-t4.tmp").exists());
    }

    #[test]
    fn image_extension_and_magic_validation() {
        assert!(is_supported_image_name("photo.PNG"));
        assert!(is_supported_image_name("a.b.webp"));
        assert!(!is_supported_image_name("photo.exe"));
        assert!(!is_supported_image_name("no-extension"));

        assert!(sniff_image_bytes(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
        assert!(sniff_image_bytes(&[0xff, 0xd8, 0xff, 0xe0]));
        assert!(sniff_image_bytes(b"GIF89a...."));
        assert!(sniff_image_bytes(b"RIFF\0\0\0\0WEBPVP8 "));
        assert!(sniff_image_bytes(b"BM\0\0"));
        assert!(sniff_image_bytes(b"II*\0rest"));
        assert!(!sniff_image_bytes(b"\0\0\0\x20ftypheic"));
        assert!(!sniff_image_bytes(b"MZ\x90\0"));
        assert!(!sniff_image_bytes(b"not an image"));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fake.png");
        fs::write(&path, b"plain text").unwrap();
        assert!(!sniff_image_file(&path).unwrap());
        let png = dir.path().join("real.png");
        fs::write(&png, [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]).unwrap();
        assert!(sniff_image_file(&png).unwrap());
    }
}
