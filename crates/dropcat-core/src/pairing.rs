use std::collections::VecDeque;
use std::time::{Duration, Instant};

use dropcat_storage::{Device as StoredDevice, PairingState, Storage};

use crate::pairing_mode::PairingMode;
use crate::DeviceId;

/// 配对过程中的密码学证明验证边界。
/// 在安全协议选型评审完成前，核心不内置默认可信实现。
pub trait PairingVerifier {
    /// 验证对端针对本次握手（`attempt_id`）及双方身份发出的确认证明。
    fn verify_peer_confirmation(
        &self,
        attempt_id: u64,
        peer_id: &DeviceId,
        peer_public_key: &[u8],
        proof: &[u8],
    ) -> bool;

    /// 验证对端针对本次握手（`attempt_id`）发出的持久化完成确认。
    fn verify_peer_commit_ack(
        &self,
        attempt_id: u64,
        peer_id: &DeviceId,
        peer_public_key: &[u8],
        ack: &[u8],
    ) -> bool;
}

/// 发起一次配对尝试时的候选输入；均未经过信任验证。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingCandidate {
    pub peer_id: DeviceId,
    pub peer_public_key: Vec<u8>,
    pub display_name: String,
    pub address: Option<String>,
    /// 供用户人工核对的短认证字符串，仅用于展示，不可作为身份比较依据。
    pub sas_display: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingAbortReason {
    PairingModeInactive,
    RateLimited,
    AttemptInProgress,
    InvalidAttempt,
    UserRejected,
    UserCancelled,
    PeerRejected,
    PeerCancelled,
    SasMismatch,
    InvalidProof,
    Timeout,
    Disconnected,
    StorageFailed,
    IdentityConflict,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingPhase {
    Idle,
    AwaitingConfirmation {
        attempt_id: u64,
        peer_id: DeviceId,
        peer_name: String,
        sas_display: String,
        local_confirmed: bool,
        peer_confirmed: bool,
    },
    /// 本地已写入提交不确定状态，正在等待对端持久化确认或发生中断。
    CommitUncertain {
        attempt_id: u64,
        peer_id: DeviceId,
    },
    /// 双方已确认且本地已收到经验证的对端完成确认，本机记录为可用；
    /// 后续每次连接仍须验证完整公钥和私钥持有证明。
    Available {
        attempt_id: u64,
        peer_id: DeviceId,
    },
    Aborted {
        attempt_id: Option<u64>,
        reason: PairingAbortReason,
    },
}

/// 滑动窗口限速与失败退避参数，用于降低未配对骚扰与短码在线猜测风险。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitConfig {
    pub window: Duration,
    pub max_attempts: usize,
    pub failure_backoff: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(300),
            max_attempts: 5,
            failure_backoff: Duration::from_secs(3),
        }
    }
}

#[derive(Debug)]
struct ActiveAttempt {
    attempt_id: u64,
    peer_id: DeviceId,
    peer_public_key: Vec<u8>,
    peer_name: String,
    sas_display: String,
    local_confirmed: bool,
    peer_confirmed: bool,
    commit_uncertain: bool,
    deadline: Instant,
}

/// 配对状态机：负责配对模式有效性、限速、单调尝试编号、双方确认同步与中断恢复语义。
/// 不生成密码学短码或建立网络连接，所有认证判断委托给 `PairingVerifier`。
#[derive(Debug)]
pub struct PairingSession {
    mode: PairingMode,
    rate_limit: RateLimitConfig,
    attempt_timeout: Duration,
    recent_attempts: VecDeque<Instant>,
    backoff_until: Option<Instant>,
    next_attempt_id: u64,
    active: Option<ActiveAttempt>,
    phase: PairingPhase,
}

impl PairingSession {
    pub fn new(rate_limit: RateLimitConfig, attempt_timeout: Duration) -> Self {
        Self {
            mode: PairingMode::default(),
            rate_limit,
            attempt_timeout,
            recent_attempts: VecDeque::new(),
            backoff_until: None,
            next_attempt_id: 1,
            active: None,
            phase: PairingPhase::Idle,
        }
    }

    pub fn phase(&self) -> &PairingPhase {
        &self.phase
    }

    pub fn is_pairing_mode_active(&self, now: Instant) -> bool {
        self.mode.is_active(now)
    }

    pub fn pairing_mode_remaining(&self, now: Instant) -> Duration {
        self.mode.remaining(now)
    }

    pub fn enter_pairing_mode(
        &mut self,
        now: Instant,
        duration: Duration,
    ) -> Result<(), PairingAbortReason> {
        self.mode
            .enter(now, duration)
            .map_err(|_| PairingAbortReason::PairingModeInactive)
    }

    /// 退出配对模式；若已有待核对尝试，立刻中止且不建立信任。
    /// 已进入提交不确定状态的记录不会被清除，保留待显式恢复。
    pub fn exit_pairing_mode(&mut self, storage: &Storage) {
        self.mode.exit();
        if let Some(active) = self.active.take() {
            if active.commit_uncertain {
                self.phase = PairingPhase::CommitUncertain {
                    attempt_id: active.attempt_id,
                    peer_id: active.peer_id,
                };
            } else {
                let _ =
                    storage.update_pairing_state(&active.peer_id.to_string(), PairingState::None);
                self.phase = PairingPhase::Aborted {
                    attempt_id: Some(active.attempt_id),
                    reason: PairingAbortReason::PairingModeInactive,
                };
            }
        }
    }

    /// 在有效配对模式及限速范围内启动一次新的配对尝试。
    /// 候选信息仅作为待核对输入，此时不会将设备标记为可用。
    pub fn begin_attempt(
        &mut self,
        now: Instant,
        candidate: PairingCandidate,
        storage: &Storage,
    ) -> Result<u64, PairingAbortReason> {
        if !self.mode.is_active(now) {
            self.phase = PairingPhase::Aborted {
                attempt_id: None,
                reason: PairingAbortReason::PairingModeInactive,
            };
            return Err(PairingAbortReason::PairingModeInactive);
        }

        if self.active.is_some() {
            return Err(PairingAbortReason::AttemptInProgress);
        }

        if candidate.peer_public_key.is_empty() || candidate.sas_display.is_empty() {
            return Err(PairingAbortReason::InvalidAttempt);
        }

        self.prune_attempts(now);
        if self.backoff_until.is_some_and(|until| now < until) {
            self.phase = PairingPhase::Aborted {
                attempt_id: None,
                reason: PairingAbortReason::RateLimited,
            };
            return Err(PairingAbortReason::RateLimited);
        }
        if self.rate_limit.max_attempts == 0
            || self.recent_attempts.len() >= self.rate_limit.max_attempts
        {
            self.phase = PairingPhase::Aborted {
                attempt_id: None,
                reason: PairingAbortReason::RateLimited,
            };
            return Err(PairingAbortReason::RateLimited);
        }

        let Some(deadline) = now.checked_add(self.attempt_timeout) else {
            return Err(PairingAbortReason::Timeout);
        };

        let peer_id_str = candidate.peer_id.to_string();
        // Relay/AWDL 首次配对经临时回环桥接完成：桥接端口不可复用，不能作为最后已知地址落盘，
        // 否则界面会展示 127.0.0.1 且后续重连必然失败。
        let last_known_address = match candidate.address.as_deref() {
            Some(raw) => match raw.parse::<std::net::SocketAddr>() {
                Ok(addr) if addr.ip().is_loopback() || addr.ip().is_unspecified() => None,
                _ => Some(raw.to_owned()),
            },
            None => None,
        };
        let stored = StoredDevice {
            id: peer_id_str.clone(),
            public_key: candidate.peer_public_key.clone(),
            name: candidate.display_name.clone(),
            note: None,
            last_known_address,
            pairing_state: PairingState::None,
            pinned_at: None,
        };
        if let Err(err) = storage.save_device(&stored) {
            let reason = map_storage_error(err);
            self.phase = PairingPhase::Aborted {
                attempt_id: None,
                reason,
            };
            return Err(reason);
        }
        // 已是 Available 的设备需先显式解除配对才重新配对；None 或 CommitUncertain 可推进到待确认。
        if let Err(err) =
            storage.update_pairing_state(&peer_id_str, PairingState::PendingConfirmation)
        {
            let reason = map_storage_error(err);
            self.phase = PairingPhase::Aborted {
                attempt_id: None,
                reason,
            };
            return Err(reason);
        }

        self.recent_attempts.push_back(now);
        let attempt_id = self.next_attempt_id;
        self.next_attempt_id = self.next_attempt_id.saturating_add(1);

        self.phase = PairingPhase::AwaitingConfirmation {
            attempt_id,
            peer_id: candidate.peer_id,
            peer_name: candidate.display_name.clone(),
            sas_display: candidate.sas_display.clone(),
            local_confirmed: false,
            peer_confirmed: false,
        };
        self.active = Some(ActiveAttempt {
            attempt_id,
            peer_id: candidate.peer_id,
            peer_public_key: candidate.peer_public_key,
            peer_name: candidate.display_name,
            sas_display: candidate.sas_display,
            local_confirmed: false,
            peer_confirmed: false,
            commit_uncertain: false,
            deadline,
        });
        Ok(attempt_id)
    }

    /// 记录本地用户确认。单侧确认绝不推进到可用状态；
    /// 若双方均已确认，则先将本地持久化推进到 `CommitUncertain` 等待对端完成确认。
    pub fn confirm_local(
        &mut self,
        now: Instant,
        attempt_id: u64,
        storage: &Storage,
    ) -> Result<&PairingPhase, PairingAbortReason> {
        self.check_active_attempt(now, attempt_id, storage)?;
        {
            let active = self.active.as_mut().expect("已校验存在活跃尝试");
            if active.commit_uncertain {
                return Err(PairingAbortReason::InvalidAttempt);
            }
            active.local_confirmed = true;
        }
        self.advance_after_confirmation(storage)
    }

    /// 接收对端确认证明。必须绑定当前 `attempt_id` 并通过 `PairingVerifier` 校验；
    /// 单独收到对端确认绝不建立信任。
    pub fn receive_peer_confirmation(
        &mut self,
        now: Instant,
        attempt_id: u64,
        proof: &[u8],
        verifier: &dyn PairingVerifier,
        storage: &Storage,
    ) -> Result<&PairingPhase, PairingAbortReason> {
        self.check_active_attempt(now, attempt_id, storage)?;
        let valid = {
            let active = self.active.as_ref().expect("已校验存在活跃尝试");
            if active.commit_uncertain {
                return Err(PairingAbortReason::InvalidAttempt);
            }
            verifier.verify_peer_confirmation(
                attempt_id,
                &active.peer_id,
                &active.peer_public_key,
                proof,
            )
        };
        if !valid {
            self.abort_active(PairingAbortReason::InvalidProof, storage);
            if !self.rate_limit.failure_backoff.is_zero() {
                self.backoff_until = now.checked_add(self.rate_limit.failure_backoff);
            }
            return Err(PairingAbortReason::InvalidProof);
        }
        if let Some(active) = self.active.as_mut() {
            active.peer_confirmed = true;
        }
        self.advance_after_confirmation(storage)
    }

    /// 在双方确认且本地已写入 `CommitUncertain` 后，验证对端持久化完成确认，
    /// 只有验证通过后才将本机记录推进为 `Available`。
    pub fn receive_peer_commit_ack(
        &mut self,
        now: Instant,
        attempt_id: u64,
        ack: &[u8],
        verifier: &dyn PairingVerifier,
        storage: &Storage,
    ) -> Result<&PairingPhase, PairingAbortReason> {
        let Some(active) = self.active.as_ref() else {
            return Err(PairingAbortReason::InvalidAttempt);
        };
        if active.attempt_id != attempt_id || !active.commit_uncertain {
            return Err(PairingAbortReason::InvalidAttempt);
        }
        if now >= active.deadline {
            // 提交不确定阶段超时：保留存储中的 CommitUncertain，等待显式恢复。
            let peer_id = active.peer_id;
            self.active = None;
            self.phase = PairingPhase::CommitUncertain {
                attempt_id,
                peer_id,
            };
            return Err(PairingAbortReason::Timeout);
        }
        if !verifier.verify_peer_commit_ack(
            attempt_id,
            &active.peer_id,
            &active.peer_public_key,
            ack,
        ) {
            // 校验失败时不得推进到 Available，保持不确定状态待显式处理。
            return Err(PairingAbortReason::InvalidProof);
        }

        let peer_id = active.peer_id;
        if let Err(err) =
            storage.update_pairing_state(&peer_id.to_string(), PairingState::Available)
        {
            let reason = map_storage_error(err);
            self.active = None;
            self.phase = PairingPhase::CommitUncertain {
                attempt_id,
                peer_id,
            };
            return Err(reason);
        }

        self.active = None;
        self.phase = PairingPhase::Available {
            attempt_id,
            peer_id,
        };
        Ok(&self.phase)
    }

    /// 处理拒绝、取消、短码不匹配或断线事件。
    /// 若尚未进入提交阶段则回退为未配对；若已写入 `CommitUncertain` 则保留不确定状态。
    pub fn fail_attempt(
        &mut self,
        attempt_id: u64,
        reason: PairingAbortReason,
        storage: &Storage,
    ) -> Result<&PairingPhase, PairingAbortReason> {
        let Some(active) = self.active.as_ref() else {
            return Err(PairingAbortReason::InvalidAttempt);
        };
        if active.attempt_id != attempt_id {
            return Err(PairingAbortReason::InvalidAttempt);
        }
        if active.commit_uncertain {
            let peer_id = active.peer_id;
            self.active = None;
            self.phase = PairingPhase::CommitUncertain {
                attempt_id,
                peer_id,
            };
            return Ok(&self.phase);
        }
        self.abort_active(reason, storage);
        Ok(&self.phase)
    }

    /// 列出数据库中所有未完成或提交不确定的配对记录；重启后必须显式处理。
    pub fn incomplete_devices(storage: &Storage) -> dropcat_storage::Result<Vec<StoredDevice>> {
        let devices = storage.devices()?;
        Ok(devices
            .into_iter()
            .filter(|device| {
                matches!(
                    device.pairing_state,
                    PairingState::PendingConfirmation | PairingState::CommitUncertain
                )
            })
            .collect())
    }

    /// 显式放弃某条未完成或提交不确定的配对记录，使其回到 `None`。
    pub fn discard_incomplete(
        storage: &Storage,
        peer_id: &DeviceId,
    ) -> dropcat_storage::Result<()> {
        storage.update_pairing_state(&peer_id.to_string(), PairingState::None)
    }

    fn advance_after_confirmation(
        &mut self,
        storage: &Storage,
    ) -> Result<&PairingPhase, PairingAbortReason> {
        let active = self.active.as_mut().expect("已校验存在活跃尝试");
        if active.local_confirmed && active.peer_confirmed {
            let peer_id_str = active.peer_id.to_string();
            if let Err(err) =
                storage.update_pairing_state(&peer_id_str, PairingState::CommitUncertain)
            {
                let reason = map_storage_error(err);
                self.abort_active(reason, storage);
                return Err(reason);
            }
            active.commit_uncertain = true;
            self.phase = PairingPhase::CommitUncertain {
                attempt_id: active.attempt_id,
                peer_id: active.peer_id,
            };
        } else {
            self.phase = PairingPhase::AwaitingConfirmation {
                attempt_id: active.attempt_id,
                peer_id: active.peer_id,
                peer_name: active.peer_name.clone(),
                sas_display: active.sas_display.clone(),
                local_confirmed: active.local_confirmed,
                peer_confirmed: active.peer_confirmed,
            };
        }
        Ok(&self.phase)
    }

    fn check_active_attempt(
        &mut self,
        now: Instant,
        attempt_id: u64,
        storage: &Storage,
    ) -> Result<(), PairingAbortReason> {
        let Some(active) = self.active.as_ref() else {
            return Err(PairingAbortReason::InvalidAttempt);
        };
        if active.attempt_id != attempt_id {
            return Err(PairingAbortReason::InvalidAttempt);
        }
        if !self.mode.is_active(now) {
            self.abort_active(PairingAbortReason::PairingModeInactive, storage);
            return Err(PairingAbortReason::PairingModeInactive);
        }
        if now >= active.deadline {
            self.abort_active(PairingAbortReason::Timeout, storage);
            return Err(PairingAbortReason::Timeout);
        }
        Ok(())
    }

    fn abort_active(&mut self, reason: PairingAbortReason, storage: &Storage) {
        if let Some(active) = self.active.take() {
            if !active.commit_uncertain {
                let _ =
                    storage.update_pairing_state(&active.peer_id.to_string(), PairingState::None);
            }
            self.phase = PairingPhase::Aborted {
                attempt_id: Some(active.attempt_id),
                reason,
            };
        }
    }

    fn prune_attempts(&mut self, now: Instant) {
        while let Some(front) = self.recent_attempts.front() {
            if now.saturating_duration_since(*front) >= self.rate_limit.window {
                self.recent_attempts.pop_front();
            } else {
                break;
            }
        }
    }
}

fn map_storage_error(err: dropcat_storage::Error) -> PairingAbortReason {
    match err {
        dropcat_storage::Error::IdentityMismatch => PairingAbortReason::IdentityConflict,
        _ => PairingAbortReason::StorageFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockVerifier {
        expected_proof: Vec<u8>,
        expected_ack: Vec<u8>,
        expected_attempt: u64,
    }

    impl PairingVerifier for MockVerifier {
        fn verify_peer_confirmation(
            &self,
            attempt_id: u64,
            _peer_id: &DeviceId,
            _peer_public_key: &[u8],
            proof: &[u8],
        ) -> bool {
            attempt_id == self.expected_attempt && proof == self.expected_proof.as_slice()
        }

        fn verify_peer_commit_ack(
            &self,
            attempt_id: u64,
            _peer_id: &DeviceId,
            _peer_public_key: &[u8],
            ack: &[u8],
        ) -> bool {
            attempt_id == self.expected_attempt && ack == self.expected_ack.as_slice()
        }
    }

    fn sample_candidate(byte: u8) -> PairingCandidate {
        PairingCandidate {
            peer_id: DeviceId::from_fingerprint([byte; 32]),
            peer_public_key: vec![byte; 65],
            display_name: format!("Mac-{byte}"),
            address: Some("192.168.1.20:7777".into()),
            sas_display: "123 456".into(),
        }
    }

    #[test]
    fn loopback_pairing_address_is_not_persisted() {
        let store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        session
            .enter_pairing_mode(now, Duration::from_secs(10))
            .unwrap();
        let mut candidate = sample_candidate(2);
        candidate.address = Some("127.0.0.1:59713".into());
        session.begin_attempt(now, candidate, &store).unwrap();
        let devices = store.devices().unwrap();
        let device = devices.iter().find(|d| d.name == "Mac-2").unwrap();
        assert!(device.last_known_address.is_none());
    }

    #[test]
    fn refuses_attempt_outside_pairing_mode_and_after_expiry() {
        let store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));

        assert_eq!(
            session.begin_attempt(now, sample_candidate(1), &store),
            Err(PairingAbortReason::PairingModeInactive)
        );
        assert!(store.devices().unwrap().is_empty());

        session
            .enter_pairing_mode(now, Duration::from_secs(10))
            .unwrap();
        let attempt = session
            .begin_attempt(now + Duration::from_secs(5), sample_candidate(1), &store)
            .unwrap();
        // 超过配对模式有效期后本地确认必须被拒绝，且回退存储状态。
        assert_eq!(
            session.confirm_local(now + Duration::from_secs(10), attempt, &store),
            Err(PairingAbortReason::PairingModeInactive)
        );
        assert_eq!(
            store
                .device(&sample_candidate(1).peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::None
        );
    }

    #[test]
    fn single_side_confirmation_never_grants_trust() {
        let store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();
        let candidate = sample_candidate(2);
        let attempt = session
            .begin_attempt(now, candidate.clone(), &store)
            .unwrap();

        let phase = session.confirm_local(now, attempt, &store).unwrap();
        assert!(matches!(
            phase,
            PairingPhase::AwaitingConfirmation {
                local_confirmed: true,
                peer_confirmed: false,
                ..
            }
        ));
        // 仅本地确认后存储仍处于待确认，不是可用。
        assert_eq!(
            store
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::PendingConfirmation
        );

        // 此时对端拒绝，必须回退为未配对。
        session
            .fail_attempt(attempt, PairingAbortReason::PeerRejected, &store)
            .unwrap();
        assert_eq!(
            store
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::None
        );
    }

    #[test]
    fn mutual_confirmation_requires_verified_commit_ack_and_preserves_uncertain_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("pairing.sqlite");
        let store = Storage::open(&db, &crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();
        let candidate = sample_candidate(3);
        let attempt = session
            .begin_attempt(now, candidate.clone(), &store)
            .unwrap();
        let verifier = MockVerifier {
            expected_proof: b"valid-proof".to_vec(),
            expected_ack: b"valid-ack".to_vec(),
            expected_attempt: attempt,
        };

        // 伪造的确认证明必须拒绝并中止。
        let mut bad_session =
            PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        bad_session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();
        let bad_store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let bad_attempt = bad_session
            .begin_attempt(now, candidate.clone(), &bad_store)
            .unwrap();
        assert_eq!(
            bad_session.receive_peer_confirmation(
                now,
                bad_attempt,
                b"forged",
                &verifier,
                &bad_store
            ),
            Err(PairingAbortReason::InvalidProof)
        );
        assert_eq!(
            bad_store
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::None
        );

        // 正常推进：对端确认 + 本地确认 -> CommitUncertain（仍未 Available）。
        session
            .receive_peer_confirmation(now, attempt, b"valid-proof", &verifier, &store)
            .unwrap();
        assert_eq!(
            store
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::PendingConfirmation
        );
        let phase = session.confirm_local(now, attempt, &store).unwrap();
        assert_eq!(
            *phase,
            PairingPhase::CommitUncertain {
                attempt_id: attempt,
                peer_id: candidate.peer_id
            }
        );
        assert_eq!(
            store
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::CommitUncertain
        );

        // 在等待对端 ack 时断线并模拟重启：状态保持 CommitUncertain，不静默变 Available。
        session
            .fail_attempt(attempt, PairingAbortReason::Disconnected, &store)
            .unwrap();
        drop(store);

        let reopened = Storage::open(&db, &crate::test_database_key()).unwrap();
        let incomplete = PairingSession::incomplete_devices(&reopened).unwrap();
        assert_eq!(incomplete.len(), 1);
        assert_eq!(incomplete[0].pairing_state, PairingState::CommitUncertain);

        // 重启后重新进入配对模式；先验证跨重启重放旧握手的证明会被当前验证器拒绝。
        let mut recovered =
            PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        recovered
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();
        let attempt_replayed = recovered
            .begin_attempt(now, candidate.clone(), &reopened)
            .unwrap();
        let verifier_replayed = MockVerifier {
            expected_proof: b"fresh-proof-after-restart".to_vec(),
            expected_ack: b"fresh-ack-after-restart".to_vec(),
            expected_attempt: attempt_replayed,
        };
        assert_eq!(
            recovered.receive_peer_confirmation(
                now,
                attempt_replayed,
                b"valid-proof",
                &verifier_replayed,
                &reopened
            ),
            Err(PairingAbortReason::InvalidProof)
        );
        assert_ne!(
            reopened
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::Available
        );

        // 发起同会话下一次尝试（在退避期之后，编号递增），验证旧 attempt_id 重放被状态机直接拒绝。
        let after_backoff = now + Duration::from_secs(5);
        let attempt2 = recovered
            .begin_attempt(after_backoff, candidate.clone(), &reopened)
            .unwrap();
        assert_ne!(attempt2, attempt_replayed);
        let verifier2 = MockVerifier {
            expected_proof: b"proof-2".to_vec(),
            expected_ack: b"ack-2".to_vec(),
            expected_attempt: attempt2,
        };
        assert_eq!(
            recovered.receive_peer_confirmation(
                after_backoff,
                attempt_replayed,
                b"proof-2",
                &verifier2,
                &reopened
            ),
            Err(PairingAbortReason::InvalidAttempt)
        );
        recovered
            .confirm_local(after_backoff, attempt2, &reopened)
            .unwrap();
        recovered
            .receive_peer_confirmation(after_backoff, attempt2, b"proof-2", &verifier2, &reopened)
            .unwrap();
        // 错误的 ack 不能推进为 Available。
        assert_eq!(
            recovered.receive_peer_commit_ack(
                after_backoff,
                attempt2,
                b"wrong-ack",
                &verifier2,
                &reopened
            ),
            Err(PairingAbortReason::InvalidProof)
        );
        assert_eq!(
            reopened
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::CommitUncertain
        );
        // 正确 ack 后推进为 Available。
        let final_phase = recovered
            .receive_peer_commit_ack(after_backoff, attempt2, b"ack-2", &verifier2, &reopened)
            .unwrap();
        assert_eq!(
            *final_phase,
            PairingPhase::Available {
                attempt_id: attempt2,
                peer_id: candidate.peer_id
            }
        );
        assert_eq!(
            reopened
                .device(&candidate.peer_id.to_string())
                .unwrap()
                .unwrap()
                .pairing_state,
            PairingState::Available
        );
        assert!(PairingSession::incomplete_devices(&reopened)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn rate_limit_blocks_excessive_attempts_until_window_passes() {
        let store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(
            RateLimitConfig {
                window: Duration::from_secs(10),
                max_attempts: 2,
                failure_backoff: Duration::from_secs(3),
            },
            Duration::from_secs(30),
        );
        session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();

        let a1 = session
            .begin_attempt(now, sample_candidate(10), &store)
            .unwrap();
        session
            .fail_attempt(a1, PairingAbortReason::UserCancelled, &store)
            .unwrap();

        let a2 = session
            .begin_attempt(now + Duration::from_secs(1), sample_candidate(11), &store)
            .unwrap();
        session
            .fail_attempt(a2, PairingAbortReason::UserCancelled, &store)
            .unwrap();

        // 窗口内第三次尝试触发限速。
        assert_eq!(
            session.begin_attempt(now + Duration::from_secs(2), sample_candidate(12), &store),
            Err(PairingAbortReason::RateLimited)
        );
        // 窗口过期后恢复允许。
        assert!(session
            .begin_attempt(now + Duration::from_secs(11), sample_candidate(12), &store)
            .is_ok());
    }

    #[test]
    fn identity_conflict_does_not_overwrite_existing_public_key() {
        let store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut session = PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();

        let original = sample_candidate(7);
        let a1 = session
            .begin_attempt(now, original.clone(), &store)
            .unwrap();
        session
            .fail_attempt(a1, PairingAbortReason::UserCancelled, &store)
            .unwrap();

        let mut spoofed = original.clone();
        spoofed.peer_public_key = vec![99; 65];
        assert_eq!(
            session.begin_attempt(now, spoofed, &store),
            Err(PairingAbortReason::IdentityConflict)
        );
        assert_eq!(
            store
                .device(&original.peer_id.to_string())
                .unwrap()
                .unwrap()
                .public_key,
            original.peer_public_key
        );
    }
}
