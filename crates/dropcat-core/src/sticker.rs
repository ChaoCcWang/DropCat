//! Content-addressed sticker assets: validation, thumbnail generation, built-in
//! animated emoji pack, and pack import staging.

use std::fmt;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

pub const MAX_STICKER_BYTES: u64 = 30 * 1024 * 1024;
pub const MAX_STICKER_THUMB_BYTES: usize = 24 * 1024;
pub const MAX_STICKER_PACK_ENTRIES: usize = 200;
pub const MAX_STICKER_PACK_BYTES: u64 = 500 * 1024 * 1024;
pub const MAX_STICKER_DIMENSION: u32 = 4096;
pub const MAX_STICKER_PIXELS: u64 = 16 * 1024 * 1024;
pub const MAX_STICKER_FRAMES: u32 = 500;
pub const MAX_STICKER_DURATION_MS: u64 = 30_000;
pub const STICKER_THUMB_MAX_EDGE: u32 = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct StickerHash(pub [u8; 32]);

impl StickerHash {
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    pub fn parse_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
            let text = std::str::from_utf8(chunk).ok()?;
            bytes[idx] = u8::from_str_radix(text, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum StickerMime {
    Gif,
    Apng,
    Png,
    Webp,
}

impl StickerMime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gif => "image/gif",
            Self::Apng => "image/apng",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "image/gif" => Some(Self::Gif),
            "image/apng" => Some(Self::Apng),
            "image/png" => Some(Self::Png),
            "image/webp" => Some(Self::Webp),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Gif => "gif",
            Self::Apng | Self::Png => "png",
            Self::Webp => "webp",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StickerInspection {
    pub mime: StickerMime,
    pub width: u32,
    pub height: u32,
    pub frames: u32,
    pub duration_ms: u64,
    pub byte_size: u64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum StickerError {
    Empty,
    TooLarge,
    UnsupportedFormat,
    InvalidData(&'static str),
    DimensionsTooLarge,
    TooManyPixels,
    TooManyFrames,
    TooLong,
    ThumbnailFailed,
    Io(String),
    Zip(String),
    Manifest(String),
}

impl fmt::Display for StickerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "贴纸文件为空"),
            Self::TooLarge => write!(f, "贴纸文件超过 30 MiB 上限"),
            Self::UnsupportedFormat => write!(f, "仅支持 GIF、APNG/PNG 和 WebP 贴纸"),
            Self::InvalidData(reason) => write!(f, "贴纸数据无效：{reason}"),
            Self::DimensionsTooLarge => write!(f, "贴纸尺寸超过上限"),
            Self::TooManyPixels => write!(f, "贴纸总像素超过上限"),
            Self::TooManyFrames => write!(f, "贴纸帧数超过上限"),
            Self::TooLong => write!(f, "贴纸动画时长超过上限"),
            Self::ThumbnailFailed => write!(f, "无法生成贴纸缩略图"),
            Self::Io(err) => write!(f, "贴纸文件读写失败：{err}"),
            Self::Zip(err) => write!(f, "贴纸压缩包无效：{err}"),
            Self::Manifest(err) => write!(f, "贴纸包清单无效：{err}"),
        }
    }
}

impl std::error::Error for StickerError {}

impl From<std::io::Error> for StickerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?))
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn read_u24_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 3)?;
    Some(u32::from(slice[0]) | (u32::from(slice[1]) << 8) | (u32::from(slice[2]) << 16))
}

fn check_dimensions(width: u32, height: u32) -> Result<(), StickerError> {
    if width == 0 || height == 0 {
        return Err(StickerError::InvalidData("尺寸为零"));
    }
    if width > MAX_STICKER_DIMENSION || height > MAX_STICKER_DIMENSION {
        return Err(StickerError::DimensionsTooLarge);
    }
    if u64::from(width) * u64::from(height) > MAX_STICKER_PIXELS {
        return Err(StickerError::TooManyPixels);
    }
    Ok(())
}

fn check_animation(frames: u32, duration_ms: u64) -> Result<(), StickerError> {
    if frames == 0 || frames > MAX_STICKER_FRAMES {
        return Err(StickerError::TooManyFrames);
    }
    if duration_ms > MAX_STICKER_DURATION_MS {
        return Err(StickerError::TooLong);
    }
    Ok(())
}

fn inspect_gif(bytes: &[u8]) -> Result<StickerInspection, StickerError> {
    if bytes.len() < 13 || !(bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Err(StickerError::InvalidData("GIF 头无效"));
    }
    let width = u32::from(read_u16_le(bytes, 6).ok_or(StickerError::InvalidData("GIF 宽度截断"))?);
    let height = u32::from(read_u16_le(bytes, 8).ok_or(StickerError::InvalidData("GIF 高度截断"))?);
    check_dimensions(width, height)?;
    let packed = bytes[10];
    let mut offset = 13usize;
    if packed & 0x80 != 0 {
        let table_len = 3usize * (1usize << usize::from((packed & 0x07) + 1));
        offset = offset.checked_add(table_len).ok_or(StickerError::InvalidData("GIF 调色板溢出"))?;
        if offset > bytes.len() {
            return Err(StickerError::InvalidData("GIF 调色板截断"));
        }
    }
    let mut frames = 0u32;
    let mut duration_ms = 0u64;
    let mut pending_delay_ms = 0u64;
    let skip_sub_blocks = |start: usize| -> Result<usize, StickerError> {
        let mut pos = start;
        loop {
            let len = usize::from(*bytes.get(pos).ok_or(StickerError::InvalidData("GIF 数据块截断"))?);
            pos += 1;
            if len == 0 {
                return Ok(pos);
            }
            pos = pos.checked_add(len).ok_or(StickerError::InvalidData("GIF 数据块溢出"))?;
            if pos > bytes.len() {
                return Err(StickerError::InvalidData("GIF 数据块截断"));
            }
        }
    };
    loop {
        let block = *bytes.get(offset).ok_or(StickerError::InvalidData("GIF 缺少结束块"))?;
        offset += 1;
        match block {
            0x3B => break,
            0x21 => {
                let label = *bytes.get(offset).ok_or(StickerError::InvalidData("GIF 扩展块截断"))?;
                offset += 1;
                if label == 0xF9 {
                    let size = usize::from(*bytes.get(offset).ok_or(StickerError::InvalidData("GIF GCE 截断"))?);
                    if size != 4 {
                        return Err(StickerError::InvalidData("GIF GCE 长度无效"));
                    }
                    let delay = u32::from(read_u16_le(bytes, offset + 2).ok_or(StickerError::InvalidData("GIF 延迟截断"))?);
                    pending_delay_ms = u64::from(delay) * 10;
                    offset = skip_sub_blocks(offset)?;
                } else {
                    offset = skip_sub_blocks(offset)?;
                }
            }
            0x2C => {
                let descriptor = bytes
                    .get(offset..offset + 9)
                    .ok_or(StickerError::InvalidData("GIF 图像描述符截断"))?;
                let local_packed = descriptor[8];
                offset += 9;
                if local_packed & 0x80 != 0 {
                    let table_len = 3usize * (1usize << usize::from((local_packed & 0x07) + 1));
                    offset = offset.checked_add(table_len).ok_or(StickerError::InvalidData("GIF 局部调色板溢出"))?;
                    if offset > bytes.len() {
                        return Err(StickerError::InvalidData("GIF 局部调色板截断"));
                    }
                }
                let _lzw_min = *bytes.get(offset).ok_or(StickerError::InvalidData("GIF LZW 头截断"))?;
                offset = skip_sub_blocks(offset + 1)?;
                frames = frames.saturating_add(1);
                if frames > MAX_STICKER_FRAMES {
                    return Err(StickerError::TooManyFrames);
                }
                duration_ms = duration_ms.saturating_add(pending_delay_ms);
                pending_delay_ms = 0;
                if duration_ms > MAX_STICKER_DURATION_MS {
                    return Err(StickerError::TooLong);
                }
            }
            _ => return Err(StickerError::InvalidData("GIF 未知块类型")),
        }
    }
    check_animation(frames, duration_ms)?;
    Ok(StickerInspection {
        mime: StickerMime::Gif,
        width,
        height,
        frames,
        duration_ms,
        byte_size: bytes.len() as u64,
    })
}

fn inspect_png(bytes: &[u8]) -> Result<StickerInspection, StickerError> {
    const SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    if !bytes.starts_with(SIGNATURE) {
        return Err(StickerError::InvalidData("PNG 签名无效"));
    }
    let mut offset = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut apng_frames = 0u32;
    let mut fc_tl_count = 0u32;
    let mut duration_ms = 0u64;
    while offset + 12 <= bytes.len() {
        let length = read_u32_be(bytes, offset).ok_or(StickerError::InvalidData("PNG 块长度截断"))? as usize;
        let chunk_type = bytes
            .get(offset + 4..offset + 8)
            .ok_or(StickerError::InvalidData("PNG 块类型截断"))?;
        let data_start = offset + 8;
        let data_end = data_start.checked_add(length).ok_or(StickerError::InvalidData("PNG 块溢出"))?;
        let crc_end = data_end.checked_add(4).ok_or(StickerError::InvalidData("PNG 块溢出"))?;
        if crc_end > bytes.len() {
            return Err(StickerError::InvalidData("PNG 块截断"));
        }
        match chunk_type {
            b"IHDR" => {
                if saw_ihdr || length < 8 {
                    return Err(StickerError::InvalidData("PNG IHDR 无效"));
                }
                width = read_u32_be(bytes, data_start).ok_or(StickerError::InvalidData("PNG 宽度截断"))?;
                height = read_u32_be(bytes, data_start + 4).ok_or(StickerError::InvalidData("PNG 高度截断"))?;
                check_dimensions(width, height)?;
                saw_ihdr = true;
            }
            b"acTL" => {
                if length < 8 {
                    return Err(StickerError::InvalidData("APNG acTL 无效"));
                }
                apng_frames = read_u32_be(bytes, data_start).ok_or(StickerError::InvalidData("APNG 帧数截断"))?;
                if apng_frames == 0 || apng_frames > MAX_STICKER_FRAMES {
                    return Err(StickerError::TooManyFrames);
                }
            }
            b"fcTL" => {
                if length < 24 {
                    return Err(StickerError::InvalidData("APNG fcTL 无效"));
                }
                let delay_num = u32::from(read_u16_be(bytes, data_start + 20).ok_or(StickerError::InvalidData("APNG 延迟截断"))?);
                let delay_den = u32::from(read_u16_be(bytes, data_start + 22).ok_or(StickerError::InvalidData("APNG 延迟截断"))?);
                let den = if delay_den == 0 { 100 } else { delay_den };
                duration_ms = duration_ms.saturating_add((u64::from(delay_num) * 1000) / u64::from(den));
                fc_tl_count = fc_tl_count.saturating_add(1);
                if duration_ms > MAX_STICKER_DURATION_MS {
                    return Err(StickerError::TooLong);
                }
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }
        offset = crc_end;
    }
    if !saw_ihdr || !saw_iend {
        return Err(StickerError::InvalidData("PNG 结构不完整"));
    }
    if apng_frames > 0 {
        if fc_tl_count == 0 {
            return Err(StickerError::InvalidData("APNG 缺少帧控制块"));
        }
        check_animation(apng_frames, duration_ms)?;
        Ok(StickerInspection {
            mime: StickerMime::Apng,
            width,
            height,
            frames: apng_frames,
            duration_ms,
            byte_size: bytes.len() as u64,
        })
    } else {
        check_animation(1, 0)?;
        Ok(StickerInspection {
            mime: StickerMime::Png,
            width,
            height,
            frames: 1,
            duration_ms: 0,
            byte_size: bytes.len() as u64,
        })
    }
}

fn inspect_webp(bytes: &[u8]) -> Result<StickerInspection, StickerError> {
    if bytes.len() < 20 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(StickerError::InvalidData("WebP 头无效"));
    }
    let riff_size = read_u32_le(bytes, 4).ok_or(StickerError::InvalidData("WebP 长度截断"))? as usize;
    if riff_size.saturating_add(8) > bytes.len() {
        return Err(StickerError::InvalidData("WebP 数据截断"));
    }
    let mut offset = 12usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut animated = false;
    let mut frames = 0u32;
    let mut duration_ms = 0u64;
    let mut saw_frame_chunk = false;
    while offset + 8 <= bytes.len() {
        let fourcc = &bytes[offset..offset + 4];
        let size = read_u32_le(bytes, offset + 4).ok_or(StickerError::InvalidData("WebP 块长度截断"))? as usize;
        let data_start = offset + 8;
        let data_end = data_start.checked_add(size).ok_or(StickerError::InvalidData("WebP 块溢出"))?;
        if data_end > bytes.len() {
            return Err(StickerError::InvalidData("WebP 块截断"));
        }
        match fourcc {
            b"VP8X" => {
                if size < 10 {
                    return Err(StickerError::InvalidData("WebP VP8X 无效"));
                }
                animated = bytes[data_start] & 0x02 != 0;
                width = read_u24_le(bytes, data_start + 4)
                    .ok_or(StickerError::InvalidData("WebP 宽度截断"))?
                    .saturating_add(1);
                height = read_u24_le(bytes, data_start + 7)
                    .ok_or(StickerError::InvalidData("WebP 高度截断"))?
                    .saturating_add(1);
            }
            b"ANMF" => {
                if size < 16 {
                    return Err(StickerError::InvalidData("WebP ANMF 无效"));
                }
                let duration = read_u24_le(bytes, data_start + 12)
                    .ok_or(StickerError::InvalidData("WebP 帧时长截断"))?;
                duration_ms = duration_ms.saturating_add(u64::from(duration));
                if duration_ms > MAX_STICKER_DURATION_MS {
                    return Err(StickerError::TooLong);
                }
                frames = frames.saturating_add(1);
                if frames > MAX_STICKER_FRAMES {
                    return Err(StickerError::TooManyFrames);
                }
                saw_frame_chunk = true;
            }
            b"VP8 " => {
                if size >= 10 && bytes[data_start] & 0x01 == 0 {
                    if width == 0 {
                        width = u32::from(read_u16_le(bytes, data_start + 6).ok_or(StickerError::InvalidData("WebP VP8 宽度截断"))? & 0x3fff);
                        height = u32::from(read_u16_le(bytes, data_start + 8).ok_or(StickerError::InvalidData("WebP VP8 高度截断"))? & 0x3fff);
                    }
                    saw_frame_chunk = true;
                }
            }
            b"VP8L" => {
                if size >= 5 && bytes[data_start] == 0x2f {
                    let bits = read_u32_le(bytes, data_start + 1).ok_or(StickerError::InvalidData("WebP VP8L 头截断"))?;
                    if width == 0 {
                        width = (bits & 0x3fff) + 1;
                        height = ((bits >> 14) & 0x3fff) + 1;
                    }
                    saw_frame_chunk = true;
                }
            }
            _ => {}
        }
        offset = data_end + (size & 1);
    }
    if !saw_frame_chunk && !animated {
        return Err(StickerError::InvalidData("WebP 缺少图像数据"));
    }
    if width == 0 || height == 0 {
        return Err(StickerError::InvalidData("WebP 尺寸缺失"));
    }
    check_dimensions(width, height)?;
    if animated {
        check_animation(frames, duration_ms)?;
        Ok(StickerInspection {
            mime: StickerMime::Webp,
            width,
            height,
            frames,
            duration_ms,
            byte_size: bytes.len() as u64,
        })
    } else {
        check_animation(1, 0)?;
        Ok(StickerInspection {
            mime: StickerMime::Webp,
            width,
            height,
            frames: 1,
            duration_ms: 0,
            byte_size: bytes.len() as u64,
        })
    }
}

/// Magic-number sniffing plus bounded metadata validation. Never trusts file
/// extensions and rejects SVG, video and oversized animations before decoding.
pub fn inspect_sticker_bytes(bytes: &[u8]) -> Result<StickerInspection, StickerError> {
    if bytes.is_empty() {
        return Err(StickerError::Empty);
    }
    if bytes.len() as u64 > MAX_STICKER_BYTES {
        return Err(StickerError::TooLarge);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        inspect_gif(bytes)
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        inspect_png(bytes)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        inspect_webp(bytes)
    } else {
        Err(StickerError::UnsupportedFormat)
    }
}

/// Generates a bounded first-frame PNG thumbnail for picker/placeholder display.
pub fn generate_sticker_thumbnail(bytes: &[u8]) -> Result<Vec<u8>, StickerError> {
    let image = image::load_from_memory(bytes).map_err(|_| StickerError::ThumbnailFailed)?;
    for edge in [STICKER_THUMB_MAX_EDGE, 48] {
        let resized = if image.width() <= edge && image.height() <= edge {
            image.clone()
        } else {
            image.thumbnail(edge, edge)
        };
        let mut encoded = Vec::new();
        resized
            .write_to(&mut Cursor::new(&mut encoded), image::ImageFormat::Png)
            .map_err(|_| StickerError::ThumbnailFailed)?;
        if encoded.len() <= MAX_STICKER_THUMB_BYTES {
            return Ok(encoded);
        }
    }
    Err(StickerError::ThumbnailFailed)
}

/// Filesystem root for sticker blobs, thumbnails and temporary staging files.
#[derive(Clone, Debug)]
pub struct StickerFs {
    root: PathBuf,
}

impl StickerFs {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_dirs(&self) -> Result<(), StickerError> {
        for dir in [
            self.root.clone(),
            self.blobs_dir(),
            self.thumbs_dir(),
            self.tmp_dir(),
        ] {
            fs::create_dir_all(&dir)?;
        }
        Ok(())
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    pub fn thumbs_dir(&self) -> PathBuf {
        self.root.join("thumbs")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    pub fn blob_path(&self, hash: StickerHash) -> PathBuf {
        self.blobs_dir().join(hash.to_hex())
    }

    pub fn thumb_path(&self, hash: StickerHash) -> PathBuf {
        self.thumbs_dir().join(hash.to_hex())
    }

    pub fn has_blob(&self, hash: StickerHash) -> bool {
        self.blob_path(hash).is_file()
    }

    pub fn read_blob(&self, hash: StickerHash) -> Result<Vec<u8>, StickerError> {
        let bytes = fs::read(self.blob_path(hash))?;
        if bytes.len() as u64 > MAX_STICKER_BYTES || StickerHash::of(&bytes) != hash {
            return Err(StickerError::InvalidData("本地贴纸资源校验失败"));
        }
        Ok(bytes)
    }

    pub fn read_thumb(&self, hash: StickerHash) -> Result<Vec<u8>, StickerError> {
        let bytes = fs::read(self.thumb_path(hash))?;
        if bytes.len() > MAX_STICKER_THUMB_BYTES {
            return Err(StickerError::ThumbnailFailed);
        }
        Ok(bytes)
    }

    pub fn write_thumb(&self, hash: StickerHash, bytes: &[u8]) -> Result<(), StickerError> {
        if bytes.len() > MAX_STICKER_THUMB_BYTES {
            return Err(StickerError::ThumbnailFailed);
        }
        fs::create_dir_all(self.thumbs_dir())?;
        write_atomic(&self.thumb_path(hash), bytes)
    }

    /// Moves a validated staged blob into `blobs/<hash>`, replacing an existing
    /// identical file if necessary.
    pub fn commit_staged_blob(
        &self,
        hash: StickerHash,
        staged_path: &Path,
    ) -> Result<(), StickerError> {
        fs::create_dir_all(self.blobs_dir())?;
        let target = self.blob_path(hash);
        if target.is_file() {
            let _ = fs::remove_file(staged_path);
            return Ok(());
        }
        match fs::rename(staged_path, &target) {
            Ok(()) => Ok(()),
            Err(_) => {
                let bytes = fs::read(staged_path)?;
                if StickerHash::of(&bytes) != hash {
                    return Err(StickerError::InvalidData("暂存贴纸资源校验失败"));
                }
                fs::copy(staged_path, &target)?;
                let _ = fs::remove_file(staged_path);
                Ok(())
            }
        }
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StickerError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".tmp-{}-{}.part",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Built-in animated emoji pack (bundled into both platforms through core).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct BuiltinSticker {
    pub id: &'static str,
    pub title: &'static str,
    pub hash: StickerHash,
    pub mime: StickerMime,
    pub bytes: &'static [u8],
}

#[derive(Clone, Debug)]
pub struct BuiltinPack {
    pub version: u32,
    pub name: &'static str,
    pub stickers: Vec<BuiltinSticker>,
}

impl BuiltinPack {
    pub fn by_hash(&self, hash: StickerHash) -> Option<&BuiltinSticker> {
        self.stickers.iter().find(|sticker| sticker.hash == hash)
    }

    pub fn by_id(&self, id: &str) -> Option<&BuiltinSticker> {
        self.stickers.iter().find(|sticker| sticker.id == id)
    }
}

#[derive(serde::Deserialize)]
struct BuiltinManifest {
    version: u32,
    name: String,
    stickers: Vec<BuiltinManifestEntry>,
}

#[derive(serde::Deserialize)]
struct BuiltinManifestEntry {
    id: String,
    title: String,
    file: String,
    mime: String,
    sha256: String,
}

const BUILTIN_MANIFEST_JSON: &str =
    include_str!("../../../assets/builtin-stickers/manifest.json");
static BUILTIN_PACK_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/builtin_pack.bin"));

/// Build script packs `assets/builtin-stickers/png/*.png` into a single binary
/// table so the built-in pack is embedded without one symbol per image.
fn builtin_file_bytes(file: &str) -> Option<&'static [u8]> {
    let bytes = BUILTIN_PACK_BIN;
    if bytes.len() < 12 || &bytes[0..4] != b"DCPK" {
        return None;
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if version != 1 {
        return None;
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let mut offset = 12usize;
    for _ in 0..count {
        let name_len = u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize;
        offset += 4;
        let name = std::str::from_utf8(bytes.get(offset..offset + name_len)?).ok()?;
        offset += name_len;
        let data_len = u64::from_le_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?) as usize;
        offset += 8;
        let data = bytes.get(offset..offset + data_len)?;
        offset += data_len;
        if name == file {
            return Some(data);
        }
    }
    None
}

static BUILTIN_PACK: OnceLock<BuiltinPack> = OnceLock::new();

/// Loads and verifies the bundled built-in emoji pack once per process.
pub fn builtin_pack() -> &'static BuiltinPack {
    BUILTIN_PACK.get_or_init(|| {
        let manifest: BuiltinManifest = serde_json::from_str(BUILTIN_MANIFEST_JSON)
            .expect("内置贴纸清单必须是有效 JSON");
        let mut stickers = Vec::with_capacity(manifest.stickers.len());
        for entry in &manifest.stickers {
            let bytes = builtin_file_bytes(&entry.file)
                .unwrap_or_else(|| panic!("内置贴纸资源缺失：{}", entry.file));
            let hash = StickerHash::of(bytes);
            let expected = StickerHash::parse_hex(&entry.sha256)
                .expect("内置贴纸清单 hash 必须为 64 位十六进制");
            assert_eq!(hash, expected, "内置贴纸资源与清单 hash 不一致：{}", entry.id);
            let mime = StickerMime::from_str(&entry.mime)
                .unwrap_or_else(|| panic!("内置贴纸 MIME 无效：{}", entry.mime));
            stickers.push(BuiltinSticker {
                id: Box::leak(entry.id.clone().into_boxed_str()),
                title: Box::leak(entry.title.clone().into_boxed_str()),
                hash,
                mime,
                bytes,
            });
        }
        BuiltinPack {
            version: manifest.version,
            name: Box::leak(manifest.name.into_boxed_str()),
            stickers,
        }
    })
}

pub fn builtin_sticker_asset(hash: StickerHash) -> Option<&'static BuiltinSticker> {
    builtin_pack().by_hash(hash)
}

/// Ensures thumbnail files exist for every built-in sticker and returns their
/// filesystem paths.
pub fn ensure_builtin_thumbs(fs: &StickerFs) -> Result<Vec<(StickerHash, PathBuf)>, StickerError> {
    fs.ensure_dirs()?;
    let mut out = Vec::new();
    for sticker in &builtin_pack().stickers {
        let thumb_path = fs.thumb_path(sticker.hash);
        if !thumb_path.is_file() {
            let thumb = generate_sticker_thumbnail(sticker.bytes)?;
            fs.write_thumb(sticker.hash, &thumb)?;
        }
        out.push((sticker.hash, thumb_path));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Custom sticker pack import staging (zip or folder).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct StagedSticker {
    pub title: String,
    pub hash: StickerHash,
    pub mime: StickerMime,
    pub byte_size: u64,
    pub staged_path: PathBuf,
    pub thumbnail: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct StagedPack {
    pub name: String,
    pub author: Option<String>,
    pub cover_hash: StickerHash,
    pub stickers: Vec<StagedSticker>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PackManifest {
    name: Option<String>,
    author: Option<String>,
    cover: Option<String>,
    order: Option<Vec<String>>,
}

fn clean_pack_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let cleaned: String = trimmed.chars().filter(|c| !c.is_control()).take(64).collect();
    if cleaned.trim().is_empty() {
        "未命名表情包".to_owned()
    } else {
        cleaned
    }
}

fn title_from_file_name(name: &str) -> String {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let trimmed = stem.trim();
    let title: String = if trimmed.is_empty() { "表情".to_owned() } else { trimmed.chars().take(64).collect() };
    title
}

fn validate_pack_manifest(raw: &[u8]) -> Result<PackManifest, StickerError> {
    if raw.len() > 64 * 1024 {
        return Err(StickerError::Manifest("清单过大".into()));
    }
    serde_json::from_slice(raw).map_err(|err| StickerError::Manifest(err.to_string()))
}

fn build_staged_pack(
    pack_name: String,
    manifest: PackManifest,
    items: Vec<(String, Vec<u8>)>,
    stage_dir: &Path,
) -> Result<StagedPack, StickerError> {
    if items.is_empty() {
        return Err(StickerError::Manifest("表情包中没有任何图片".into()));
    }
    if items.len() > MAX_STICKER_PACK_ENTRIES {
        return Err(StickerError::Manifest("表情包内贴纸数量超过上限".into()));
    }
    let mut ordered = Vec::with_capacity(items.len());
    let mut remaining: Vec<(String, Vec<u8>)> = items;
    if let Some(order) = &manifest.order {
        for wanted in order {
            if let Some(pos) = remaining.iter().position(|(name, _)| name == wanted) {
                ordered.push(remaining.remove(pos));
            }
        }
        ordered.extend(remaining);
    } else {
        remaining.sort_by(|a, b| a.0.cmp(&b.0));
        ordered = remaining;
    }
    fs::create_dir_all(stage_dir)?;
    let mut total = 0u64;
    let mut stickers = Vec::with_capacity(ordered.len());
    for (file_name, bytes) in ordered {
        let info = inspect_sticker_bytes(&bytes)?;
        total = total.saturating_add(info.byte_size);
        if total > MAX_STICKER_PACK_BYTES {
            return Err(StickerError::TooLarge);
        }
        let thumbnail = generate_sticker_thumbnail(&bytes)?;
        let hash = StickerHash::of(&bytes);
        let staged_path = stage_dir.join(hash.to_hex());
        if !staged_path.is_file() {
            fs::write(&staged_path, &bytes)?;
        }
        stickers.push(StagedSticker {
            title: title_from_file_name(&file_name),
            hash,
            mime: info.mime,
            byte_size: info.byte_size,
            staged_path,
            thumbnail,
        });
    }
    let cover_hash = manifest
        .cover
        .as_deref()
        .and_then(|cover| {
            stickers.iter().find(|sticker| {
                // Cover is matched by original filename without extension.
                sticker.title == title_from_file_name(cover)
            })
        })
        .map(|sticker| sticker.hash)
        .unwrap_or_else(|| stickers[0].hash);
    let name = manifest
        .name
        .as_deref()
        .map(clean_pack_name)
        .unwrap_or_else(|| clean_pack_name(&pack_name));
    Ok(StagedPack {
        name,
        author: manifest.author.map(|a| a.trim().chars().take(64).collect()),
        cover_hash,
        stickers,
    })
}

fn check_manifest_safe_name(name: &str) -> Result<(), StickerError> {
    if name.is_empty() || name.contains('\0') {
        return Err(StickerError::Manifest("文件名无效".into()));
    }
    let path = Path::new(name);
    if path.is_absolute() {
        return Err(StickerError::Manifest("包含绝对路径".into()));
    }
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(StickerError::Manifest("包含嵌套或非法路径".into())),
    }
}

/// Stages a custom sticker pack from a zip archive into `stage_dir`.
pub fn stage_zip_pack(
    zip_bytes: &[u8],
    fallback_name: &str,
    stage_dir: &Path,
) -> Result<StagedPack, StickerError> {
    if zip_bytes.len() as u64 > MAX_STICKER_PACK_BYTES {
        return Err(StickerError::TooLarge);
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| StickerError::Zip(err.to_string()))?;
    if archive.len() > MAX_STICKER_PACK_ENTRIES + 16 {
        return Err(StickerError::Manifest("压缩包条目过多".into()));
    }
    let mut manifest = PackManifest::default();
    let mut items = Vec::new();
    let mut total_read = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|err| StickerError::Zip(err.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() {
            return Err(StickerError::Zip("压缩包包含符号链接".into()));
        }
        let raw_name = entry.name().to_owned();
        if raw_name.contains('\\') || raw_name.starts_with('/') || raw_name.split('/').any(|part| part == "..") {
            return Err(StickerError::Zip("压缩包包含非法路径".into()));
        }
        let Some(enclosed) = entry.enclosed_name() else {
            return Err(StickerError::Zip("压缩包路径不安全".into()));
        };
        check_manifest_safe_name(&raw_name)?;
        let file_name = enclosed
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| StickerError::Zip("文件名无效".into()))?
            .to_owned();
        if file_name.starts_with('.') {
            continue;
        }
        if entry.size() > MAX_STICKER_BYTES {
            return Err(StickerError::TooLarge);
        }
        let mut bytes = Vec::new();
        let limit = MAX_STICKER_BYTES.saturating_add(1);
        entry
            .by_ref()
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|err| StickerError::Zip(err.to_string()))?;
        if bytes.len() as u64 > MAX_STICKER_BYTES {
            return Err(StickerError::TooLarge);
        }
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_STICKER_PACK_BYTES {
            return Err(StickerError::TooLarge);
        }
        if file_name == "manifest.json" || file_name == "pack.json" {
            manifest = validate_pack_manifest(&bytes)?;
            continue;
        }
        items.push((file_name, bytes));
    }
    build_staged_pack(fallback_name.to_owned(), manifest, items, stage_dir)
}

/// Stages a custom sticker pack from a local folder into `stage_dir`.
pub fn stage_dir_pack(
    source_dir: &Path,
    fallback_name: &str,
    stage_dir: &Path,
) -> Result<StagedPack, StickerError> {
    let metadata = fs::symlink_metadata(source_dir)?;
    if !metadata.is_dir() {
        return Err(StickerError::Manifest("导入来源不是文件夹".into()));
    }
    let mut manifest = PackManifest::default();
    let mut items = Vec::new();
    let mut total_read = 0u64;
    for entry in fs::read_dir(source_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(StickerError::Manifest("文件夹包含符号链接".into()));
        }
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry
            .file_name()
            .into_string()
            .map_err(|_| StickerError::Manifest("文件名不是有效 UTF-8".into()))?;
        if file_name.starts_with('.') {
            continue;
        }
        check_manifest_safe_name(&file_name)?;
        let bytes = fs::read(entry.path())?;
        if bytes.len() as u64 > MAX_STICKER_BYTES {
            return Err(StickerError::TooLarge);
        }
        total_read = total_read.saturating_add(bytes.len() as u64);
        if total_read > MAX_STICKER_PACK_BYTES {
            return Err(StickerError::TooLarge);
        }
        if file_name == "manifest.json" || file_name == "pack.json" {
            manifest = validate_pack_manifest(&bytes)?;
            continue;
        }
        items.push((file_name, bytes));
    }
    build_staged_pack(fallback_name.to_owned(), manifest, items, stage_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_GIF: &[u8] = include_bytes!("../tests/fixtures/sample.gif");

    #[test]
    fn detects_gif_apng_webp_and_rejects_svg_video() {
        let info = inspect_sticker_bytes(SAMPLE_GIF).unwrap();
        assert_eq!(info.mime, StickerMime::Gif);
        assert_eq!((info.width, info.height), (48, 48));
        assert_eq!(info.frames, 2);
        assert!(info.duration_ms > 0);

        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#;
        assert_eq!(inspect_sticker_bytes(svg), Err(StickerError::UnsupportedFormat));
        assert_eq!(
            inspect_sticker_bytes(b"\x00\x00\x00\x18ftypmp42"),
            Err(StickerError::UnsupportedFormat)
        );
    }

    #[test]
    fn detects_apng_animation_and_dimension_limits() {
        // Minimal synthetic PNG/APNG chunk stream enough for the metadata parser.
        let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let push_chunk = |bytes: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]| {
            bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
            bytes.extend_from_slice(kind);
            bytes.extend_from_slice(data);
            bytes.extend_from_slice(&[0; 4]);
        };
        let mut ihdr = vec![0u8; 13];
        ihdr[0..4].copy_from_slice(&16u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&16u32.to_be_bytes());
        push_chunk(&mut bytes, b"IHDR", &ihdr);
        let mut actl = vec![0u8; 8];
        actl[0..4].copy_from_slice(&2u32.to_be_bytes());
        push_chunk(&mut bytes, b"acTL", &actl);
        let mut fctl = vec![0u8; 26];
        fctl[20..22].copy_from_slice(&1u16.to_be_bytes());
        fctl[22..24].copy_from_slice(&10u16.to_be_bytes());
        push_chunk(&mut bytes, b"fcTL", &fctl);
        push_chunk(&mut bytes, b"IEND", &[]);
        let info = inspect_sticker_bytes(&bytes).unwrap();
        assert_eq!(info.mime, StickerMime::Apng);
        assert_eq!(info.frames, 2);
        assert_eq!(info.duration_ms, 100);

        let mut huge = bytes.clone();
        huge[16..20].copy_from_slice(&9999u32.to_be_bytes());
        assert_eq!(inspect_sticker_bytes(&huge), Err(StickerError::DimensionsTooLarge));
    }

    #[test]
    fn rejects_oversized_file() {
        let bytes = vec![0u8; (MAX_STICKER_BYTES + 1) as usize];
        assert_eq!(inspect_sticker_bytes(&bytes), Err(StickerError::TooLarge));
    }

    #[test]
    fn builtin_manifest_hashes_match_bundled_assets() {
        let pack = builtin_pack();
        assert_eq!(pack.stickers.len(), 48);
        for sticker in &pack.stickers {
            assert_eq!(StickerHash::of(sticker.bytes), sticker.hash);
            let info = inspect_sticker_bytes(sticker.bytes).unwrap();
            assert_eq!(info.mime, StickerMime::Png);
            assert_eq!(info.frames, 1);
            assert_eq!((info.width, info.height), (256, 256));
            assert!(!generate_sticker_thumbnail(sticker.bytes).unwrap().is_empty());
        }
        assert!(pack.by_id("u263a-fe0f").is_some());
    }
}

// ---------------------------------------------------------------------------
// Encrypted sticker message plaintext codec.
// ---------------------------------------------------------------------------

pub const STICKER_PACK_KIND_BUILTIN: u8 = 0;
pub const STICKER_PACK_KIND_CUSTOM: u8 = 1;
pub const MAX_STICKER_TEXT_BYTES: usize = 256;
pub const STICKER_FRAME_HEADER_BYTES: usize = 8 + 32 + 8 + 1 + 1 + 2 + 2 + 2;
pub const MAX_STICKER_PLAINTEXT_BYTES: usize =
    STICKER_FRAME_HEADER_BYTES + MAX_STICKER_TEXT_BYTES * 2 + MAX_STICKER_THUMB_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StickerPlaintext {
    pub timestamp: i64,
    pub hash: StickerHash,
    pub byte_size: u64,
    pub mime: StickerMime,
    pub pack_kind: u8,
    pub pack_name: String,
    pub title: String,
    pub thumb: Vec<u8>,
}

impl StickerMime {
    fn code(self) -> u8 {
        match self {
            Self::Gif => 1,
            Self::Apng => 2,
            Self::Png => 3,
            Self::Webp => 4,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Gif),
            2 => Some(Self::Apng),
            3 => Some(Self::Png),
            4 => Some(Self::Webp),
            _ => None,
        }
    }
}

pub fn encode_sticker_plaintext(payload: &StickerPlaintext) -> Result<Vec<u8>, crate::CoreError> {
    use crate::CoreError::InvalidInput;
    if payload.byte_size == 0 || payload.byte_size > MAX_STICKER_BYTES {
        return Err(InvalidInput);
    }
    if payload.thumb.is_empty() || payload.thumb.len() > MAX_STICKER_THUMB_BYTES {
        return Err(InvalidInput);
    }
    if payload.pack_kind != STICKER_PACK_KIND_BUILTIN && payload.pack_kind != STICKER_PACK_KIND_CUSTOM {
        return Err(InvalidInput);
    }
    let pack_name = payload.pack_name.as_bytes();
    let title = payload.title.as_bytes();
    if pack_name.is_empty() || pack_name.len() > MAX_STICKER_TEXT_BYTES {
        return Err(InvalidInput);
    }
    if title.is_empty() || title.len() > MAX_STICKER_TEXT_BYTES {
        return Err(InvalidInput);
    }
    let mut out = Vec::with_capacity(
        STICKER_FRAME_HEADER_BYTES + pack_name.len() + title.len() + payload.thumb.len(),
    );
    out.extend_from_slice(&payload.timestamp.to_be_bytes());
    out.extend_from_slice(&payload.hash.0);
    out.extend_from_slice(&payload.byte_size.to_be_bytes());
    out.push(payload.mime.code());
    out.push(payload.pack_kind);
    out.extend_from_slice(&(pack_name.len() as u16).to_be_bytes());
    out.extend_from_slice(&(title.len() as u16).to_be_bytes());
    out.extend_from_slice(&(payload.thumb.len() as u16).to_be_bytes());
    out.extend_from_slice(pack_name);
    out.extend_from_slice(title);
    out.extend_from_slice(&payload.thumb);
    Ok(out)
}

pub fn decode_sticker_plaintext(bytes: &[u8]) -> Result<StickerPlaintext, crate::CoreError> {
    use crate::CoreError::InvalidInput;
    if bytes.len() < STICKER_FRAME_HEADER_BYTES || bytes.len() > MAX_STICKER_PLAINTEXT_BYTES {
        return Err(InvalidInput);
    }
    let timestamp = i64::from_be_bytes(bytes[0..8].try_into().map_err(|_| InvalidInput)?);
    let hash: [u8; 32] = bytes[8..40].try_into().map_err(|_| InvalidInput)?;
    let byte_size = u64::from_be_bytes(bytes[40..48].try_into().map_err(|_| InvalidInput)?);
    if byte_size == 0 || byte_size > MAX_STICKER_BYTES {
        return Err(InvalidInput);
    }
    let mime = StickerMime::from_code(bytes[48]).ok_or(InvalidInput)?;
    let pack_kind = bytes[49];
    if pack_kind != STICKER_PACK_KIND_BUILTIN && pack_kind != STICKER_PACK_KIND_CUSTOM {
        return Err(InvalidInput);
    }
    let pack_len = usize::from(u16::from_be_bytes([bytes[50], bytes[51]]));
    let title_len = usize::from(u16::from_be_bytes([bytes[52], bytes[53]]));
    let thumb_len = usize::from(u16::from_be_bytes([bytes[54], bytes[55]]));
    if pack_len == 0 || pack_len > MAX_STICKER_TEXT_BYTES
        || title_len == 0 || title_len > MAX_STICKER_TEXT_BYTES
        || thumb_len == 0 || thumb_len > MAX_STICKER_THUMB_BYTES
    {
        return Err(InvalidInput);
    }
    let expected = STICKER_FRAME_HEADER_BYTES + pack_len + title_len + thumb_len;
    if bytes.len() != expected {
        return Err(InvalidInput);
    }
    let mut offset = STICKER_FRAME_HEADER_BYTES;
    let pack_name = std::str::from_utf8(&bytes[offset..offset + pack_len])
        .map_err(|_| InvalidInput)?
        .to_owned();
    offset += pack_len;
    let title = std::str::from_utf8(&bytes[offset..offset + title_len])
        .map_err(|_| InvalidInput)?
        .to_owned();
    offset += title_len;
    let thumb = bytes[offset..offset + thumb_len].to_vec();
    Ok(StickerPlaintext {
        timestamp,
        hash: StickerHash(hash),
        byte_size,
        mime,
        pack_kind,
        pack_name,
        title,
        thumb,
    })
}

#[cfg(test)]
mod plaintext_tests {
    use super::*;

    #[test]
    fn sticker_plaintext_round_trip_and_rejects_corruption() {
        let payload = StickerPlaintext {
            timestamp: 12345,
            hash: StickerHash([0x11; 32]),
            byte_size: 4096,
            mime: StickerMime::Gif,
            pack_kind: STICKER_PACK_KIND_CUSTOM,
            pack_name: "测试包".into(),
            title: "开心".into(),
            thumb: vec![1, 2, 3, 4],
        };
        let encoded = encode_sticker_plaintext(&payload).unwrap();
        assert_eq!(decode_sticker_plaintext(&encoded).unwrap(), payload);
        let mut truncated = encoded.clone();
        truncated.pop();
        assert!(decode_sticker_plaintext(&truncated).is_err());
        let mut bad_mime = encoded.clone();
        bad_mime[48] = 9;
        assert!(decode_sticker_plaintext(&bad_mime).is_err());
    }
}

/// Materializes bundled built-in emoji blobs and thumbnails into the writable
/// sticker directory so pickers and old-client fallback can use real file paths.
pub fn ensure_builtin_assets(fs: &StickerFs) -> Result<(), StickerError> {
    fs.ensure_dirs()?;
    for sticker in &builtin_pack().stickers {
        if !fs.has_blob(sticker.hash) {
            write_atomic(&fs.blob_path(sticker.hash), sticker.bytes)?;
        }
        let thumb_path = fs.thumb_path(sticker.hash);
        if !thumb_path.is_file() {
            let thumb = generate_sticker_thumbnail(sticker.bytes)?;
            fs.write_thumb(sticker.hash, &thumb)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use std::io::Write;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn zip_import_honors_manifest_order_and_dedupes_identical_content() {
        let pack = builtin_pack();
        let a = &pack.stickers[0];
        let b = &pack.stickers[1];
        let manifest = r#"{"name":"我的包","cover":"a.gif","order":["b.gif","a.gif"]}"#;
        let zip = make_zip(&[
            ("manifest.json", manifest.as_bytes()),
            ("a.gif", a.bytes),
            ("b.gif", b.bytes),
            ("dup.gif", a.bytes),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        let staged = stage_zip_pack(&zip, "fallback", &stage).unwrap();
        assert_eq!(staged.name, "我的包");
        assert_eq!(staged.cover_hash, a.hash);
        assert_eq!(staged.stickers.len(), 3);
        assert_eq!(staged.stickers[0].hash, b.hash);
        assert_eq!(staged.stickers[1].hash, a.hash);
        assert_eq!(staged.stickers[2].hash, a.hash);
        assert!(staged.stickers[0].thumbnail.len() <= MAX_STICKER_THUMB_BYTES);
        assert_eq!(fs::read(stage.join(a.hash.to_hex())).unwrap(), a.bytes);
        assert_eq!(fs::read(stage.join(b.hash.to_hex())).unwrap(), b.bytes);
    }

    #[test]
    fn zip_import_rejects_invalid_formats_traversal_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        let svg_zip = make_zip(&[("bad.svg", b"<svg></svg>")]);
        assert_eq!(
            stage_zip_pack(&svg_zip, "bad", &stage).err(),
            Some(StickerError::UnsupportedFormat)
        );
        let traversal_zip = make_zip(&[("../evil.gif", builtin_pack().stickers[0].bytes)]);
        assert!(zips_err(&traversal_zip, &stage));
        // Decompression-bomb-like dimensions are rejected by metadata validation.
        let mut bomb = builtin_pack().stickers[0].bytes.to_vec();
        bomb[16..20].copy_from_slice(&9999u32.to_be_bytes());
        let bomb_zip = make_zip(&[("bomb.png", &bomb)]);
        assert_eq!(
            stage_zip_pack(&bomb_zip, "bomb", &stage).err(),
            Some(StickerError::DimensionsTooLarge)
        );
    }

    fn zips_err(zip: &[u8], stage: &Path) -> bool {
        stage_zip_pack(zip, "bad", stage).is_err()
    }

    #[test]
    fn folder_import_sorts_by_file_name_without_manifest() {
        let pack = builtin_pack();
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("folder");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("z_logo.gif"), pack.stickers[1].bytes).unwrap();
        fs::write(src.join("a_logo.gif"), pack.stickers[0].bytes).unwrap();
        fs::write(src.join(".DS_Store"), b"junk").unwrap();
        let stage = dir.path().join("stage");
        let staged = stage_dir_pack(&src, "folder", &stage).unwrap();
        assert_eq!(staged.name, "folder");
        assert_eq!(staged.stickers.len(), 2);
        assert_eq!(staged.stickers[0].title, "a_logo");
        assert_eq!(staged.stickers[0].hash, pack.stickers[0].hash);
        assert_eq!(staged.stickers[1].title, "z_logo");
    }
}

/// Streams a staged/finished sticker file to verify its size bound and sha256.
pub fn verify_sticker_file(path: &Path, expected: StickerHash) -> Result<u64, StickerError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() == 0 || metadata.len() > MAX_STICKER_BYTES {
        return Err(StickerError::TooLarge);
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    if StickerHash(out) != expected {
        return Err(StickerError::InvalidData("贴纸资源 hash 不匹配"));
    }
    Ok(metadata.len())
}
