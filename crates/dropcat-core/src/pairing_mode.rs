use std::time::{Duration, Instant};

use crate::CoreError;

/// 默认配对模式有效期（3 分钟）与允许设置的最大单次有效期（10 分钟）。
pub const DEFAULT_PAIRING_DURATION: Duration = Duration::from_secs(180);
pub const MAX_PAIRING_DURATION: Duration = Duration::from_secs(600);

/// 配对模式只控制新配对的有效期，不授予信任或替代加密握手。
#[derive(Debug, Default)]
pub struct PairingMode {
    expires_at: Option<Instant>,
}

impl PairingMode {
    /// 由调用方注入单调时钟，避免系统时间调整延长有效期。
    pub fn enter(&mut self, now: Instant, duration: Duration) -> Result<(), CoreError> {
        if duration.is_zero() || duration > MAX_PAIRING_DURATION {
            return Err(CoreError::InvalidInput);
        }
        let expires_at = now.checked_add(duration).ok_or(CoreError::InvalidInput)?;
        self.expires_at = Some(expires_at);
        Ok(())
    }

    pub fn exit(&mut self) {
        self.expires_at = None;
    }

    pub fn is_active(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|deadline| now < deadline)
    }

    /// 返回剩余有效时间；未开启或已过期时返回零。
    pub fn remaining(&self, now: Instant) -> Duration {
        self.expires_at
            .and_then(|deadline| deadline.checked_duration_since(now))
            .unwrap_or(Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_inactive() {
        let now = Instant::now();
        let mode = PairingMode::default();
        assert!(!mode.is_active(now));
        assert_eq!(mode.remaining(now), Duration::ZERO);
    }

    #[test]
    fn expires_at_deadline_and_can_be_cancelled() {
        let start = Instant::now();
        let mut mode = PairingMode::default();
        mode.enter(start, Duration::from_secs(5)).unwrap();
        assert!(mode.is_active(start + Duration::from_secs(4)));
        assert_eq!(
            mode.remaining(start + Duration::from_secs(4)),
            Duration::from_secs(1)
        );
        assert!(!mode.is_active(start + Duration::from_secs(5)));
        assert_eq!(
            mode.remaining(start + Duration::from_secs(5)),
            Duration::ZERO
        );
        mode.exit();
        assert!(!mode.is_active(start));
        assert_eq!(mode.remaining(start), Duration::ZERO);
    }

    #[test]
    fn invalid_duration_does_not_enable_pairing() {
        let start = Instant::now();
        let mut mode = PairingMode::default();
        assert_eq!(
            mode.enter(start, Duration::ZERO),
            Err(CoreError::InvalidInput)
        );
        assert_eq!(
            mode.enter(start, MAX_PAIRING_DURATION + Duration::from_secs(1)),
            Err(CoreError::InvalidInput)
        );
        assert!(!mode.is_active(start));
    }
}
