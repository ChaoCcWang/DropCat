use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 单个日志文件最大体积（5 MiB），超过后自动轮转备份为 `.1`，避免无限增长。
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl LogLevel {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Debug,
            1 => Self::Info,
            2 => Self::Warn,
            _ => Self::Error,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

struct LogSink {
    path: PathBuf,
    file: File,
    written_bytes: u64,
}

static GLOBAL_LOGGER: OnceLock<Mutex<Option<LogSink>>> = OnceLock::new();

fn logger_cell() -> &'static Mutex<Option<LogSink>> {
    GLOBAL_LOGGER.get_or_init(|| Mutex::new(None))
}

/// 初始化全局诊断日志文件（安全边界：严禁写入私钥、会话密钥、SAS 秘密或消息/文件明文）。
pub fn init_log_file(path: impl AsRef<Path>) -> Result<(), String> {
    let path = path.as_ref().to_path_buf();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建日志目录失败: {e}"))?;
    }
    rotate_if_needed(&path);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("打开日志文件失败: {e}"))?;
    let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);

    let mut guard = logger_cell()
        .lock()
        .map_err(|_| "日志锁不可用".to_owned())?;
    *guard = Some(LogSink {
        path,
        file,
        written_bytes: current_len,
    });
    drop(guard);

    log_info("core", "抛猫诊断日志模块已初始化");
    Ok(())
}

/// 返回当前生效的日志文件路径（若尚未初始化则返回 None）。
pub fn current_log_path() -> Option<PathBuf> {
    logger_cell()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.path.clone()))
}

pub fn log_message(level: LogLevel, tag: &str, message: &str) {
    let clean_tag: String = tag
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    let clean_msg: String = message
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(1024)
        .collect();
    let line = format!(
        "[{}] [{}] [{}] {}\n",
        format_utc_timestamp(),
        level.as_str(),
        if clean_tag.is_empty() { "app" } else { &clean_tag },
        clean_msg
    );

    if let Ok(mut guard) = logger_cell().lock() {
        if let Some(sink) = guard.as_mut() {
            if sink.written_bytes >= MAX_LOG_BYTES {
                let path = sink.path.clone();
                let _ = sink.file.flush();
                rotate_if_needed(&path);
                if let Ok(reopened) = OpenOptions::new().create(true).append(true).open(&path) {
                    sink.file = reopened;
                    sink.written_bytes = 0;
                }
            }
            if sink.file.write_all(line.as_bytes()).is_ok() {
                let _ = sink.file.flush();
                sink.written_bytes = sink.written_bytes.saturating_add(line.len() as u64);
            }
        }
    }
}

pub fn log_info(tag: &str, message: impl AsRef<str>) {
    log_message(LogLevel::Info, tag, message.as_ref());
}

pub fn log_warn(tag: &str, message: impl AsRef<str>) {
    log_message(LogLevel::Warn, tag, message.as_ref());
}

pub fn log_error(tag: &str, message: impl AsRef<str>) {
    log_message(LogLevel::Error, tag, message.as_ref());
}

/// 脱敏截断设备指纹或消息 ID，仅用于日志定位。
pub fn short_id(id: &str) -> String {
    let prefix: String = id.chars().take(12).collect();
    if id.len() > 12 {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn rotate_if_needed(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() < MAX_LOG_BYTES {
        return;
    }
    let backup = PathBuf::from(format!("{}.1", path.display()));
    let _ = fs::remove_file(&backup);
    let _ = fs::rename(path, backup);
}

/// 无外部日期库依赖的 UTC ISO-8601 毫秒时间戳格式化。
fn format_utc_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant 算法：将自 1970-01-01 起的 UTC 天数转换为公历 (年, 月, 日)。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_and_sanitized_log_file_work() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_000), (2024, 10, 4));
        assert_eq!(short_id("0123456789abcdef0123456789abcdef"), "0123456789ab…");

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("dropcat.log");
        init_log_file(&log_path).unwrap();
        log_info("test", "line1\nline2\tchecked");
        let content = fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("抛猫诊断日志模块已初始化"));
        assert!(content.contains("[INFO] [test] line1 line2checked"));
    }
}
