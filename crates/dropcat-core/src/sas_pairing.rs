use std::fmt;

use sha2::{Digest, Sha256};
use vodozemac::sas::{EstablishedSas, Mac, Sas};
use vodozemac::Curve25519PublicKey;

use crate::pairing::PairingVerifier;
use crate::tls_identity::device_id_from_p256_spki;
use crate::{DeviceId, ProtocolVersion};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingRole {
    Initiator,
    Responder,
}

/// 绑定到本次配对握手的不可伪造通道与双方长期身份上下文。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingChannelBinding {
    pub protocol_version: ProtocolVersion,
    pub initiator_id: DeviceId,
    pub responder_id: DeviceId,
    /// 从配对双向 TLS 1.3 连接通过 `TLS_PAIRING_EXPORTER_LABEL` 导出的 32 字节材料。
    pub tls_exporter_secret: [u8; 32],
}

impl PairingChannelBinding {
    fn canonical_context(&self) -> String {
        format!(
            "dropcat-sas-v1|{}|{}|{}|{}|{}",
            self.protocol_version.major,
            self.protocol_version.minor,
            self.initiator_id,
            self.responder_id,
            hex(&self.tls_exporter_secret),
        )
    }

    fn commitment_for(&self, responder_pub: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"dropcat-sas-commit-v1|");
        hasher.update(responder_pub);
        hasher.update(b"|");
        hasher.update(self.canonical_context().as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SasPairingError {
    CommitmentMismatch,
    InvalidPublicKey,
    SelfPairingForbidden,
}

impl fmt::Display for SasPairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommitmentMismatch => write!(f, "对端 SAS 承诺校验失败"),
            Self::InvalidPublicKey => write!(f, "对端临时密钥无效"),
            Self::SelfPairingForbidden => write!(f, "不允许与本机相同设备身份执行配对"),
        }
    }
}

impl std::error::Error for SasPairingError {}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 响应方（TLS 服务端）先生成临时 Curve25519 密钥并输出承诺摘要，收到发起方公钥后再揭示。
pub struct ResponderSas {
    sas: Sas,
    binding: PairingChannelBinding,
    commitment: [u8; 32],
}

impl ResponderSas {
    pub fn new(binding: PairingChannelBinding) -> Result<Self, SasPairingError> {
        if binding.initiator_id == binding.responder_id {
            return Err(SasPairingError::SelfPairingForbidden);
        }
        let sas = Sas::new();
        let pub_bytes = sas.public_key().to_bytes();
        let commitment = binding.commitment_for(&pub_bytes);
        Ok(Self {
            sas,
            binding,
            commitment,
        })
    }

    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    pub fn finish(
        self,
        initiator_public_key: [u8; 32],
    ) -> Result<(EstablishedPairingSas, [u8; 32]), SasPairingError> {
        let responder_pub = self.sas.public_key().to_bytes();
        let peer_key = Curve25519PublicKey::from_bytes(initiator_public_key);
        let established = self
            .sas
            .diffie_hellman(peer_key)
            .map_err(|_| SasPairingError::InvalidPublicKey)?;
        Ok((
            EstablishedPairingSas::new(
                established,
                PairingRole::Responder,
                self.binding,
                initiator_public_key,
                responder_pub,
            ),
            responder_pub,
        ))
    }
}

/// 发起方（TLS 客户端）先接收响应方承诺摘要，再发送己方公钥，最后校验承诺并完成 DH。
pub struct InitiatorSas {
    sas: Sas,
    binding: PairingChannelBinding,
    expected_commitment: [u8; 32],
}

impl InitiatorSas {
    pub fn new(
        binding: PairingChannelBinding,
        responder_commitment: [u8; 32],
    ) -> Result<Self, SasPairingError> {
        if binding.initiator_id == binding.responder_id {
            return Err(SasPairingError::SelfPairingForbidden);
        }
        Ok(Self {
            sas: Sas::new(),
            binding,
            expected_commitment: responder_commitment,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.sas.public_key().to_bytes()
    }

    pub fn finish(
        self,
        responder_public_key: [u8; 32],
    ) -> Result<EstablishedPairingSas, SasPairingError> {
        let actual_commitment = self.binding.commitment_for(&responder_public_key);
        if !constant_time_eq_32(&actual_commitment, &self.expected_commitment) {
            return Err(SasPairingError::CommitmentMismatch);
        }
        let initiator_pub = self.sas.public_key().to_bytes();
        let peer_key = Curve25519PublicKey::from_bytes(responder_public_key);
        let established = self
            .sas
            .diffie_hellman(peer_key)
            .map_err(|_| SasPairingError::InvalidPublicKey)?;
        Ok(EstablishedPairingSas::new(
            established,
            PairingRole::Initiator,
            self.binding,
            initiator_pub,
            responder_public_key,
        ))
    }
}

/// 已完成 Curve25519 密钥协商且绑定双方长期身份与 TLS 1.3 exporter 的 SAS 实例。
pub struct EstablishedPairingSas {
    sas: EstablishedSas,
    role: PairingRole,
    binding: PairingChannelBinding,
    transcript_info: String,
}

impl EstablishedPairingSas {
    fn new(
        sas: EstablishedSas,
        role: PairingRole,
        binding: PairingChannelBinding,
        initiator_pub: [u8; 32],
        responder_pub: [u8; 32],
    ) -> Self {
        let transcript_info = format!(
            "{}|{}|{}",
            binding.canonical_context(),
            hex(&initiator_pub),
            hex(&responder_pub),
        );
        Self {
            sas,
            role,
            binding,
            transcript_info,
        }
    }

    /// 导出 3 组 4 位十进制短码（39 bit 熵），仅用于双端人工核对。
    pub fn decimal_code(&self) -> (u16, u16, u16) {
        self.sas.bytes(&self.transcript_info).decimals()
    }

    pub fn formatted_code(&self) -> String {
        // 界面只展示 4 位数字短码（用户要求）；实际 SAS 派生仍使用 vodozemac 输出的全部三组
        // 4 位十进制数，仅缩短展示长度。配对失败有退避与速率限制，降低被猜测的空间。
        let (a, _, _) = self.decimal_code();
        format!("{a:04}")
    }

    /// 生成己方针对本次握手与双方身份的确认 MAC。
    pub fn local_confirmation_proof(&self) -> Vec<u8> {
        let (input, info) = self.mac_params(self.role, "confirm");
        self.sas.calculate_mac(&input, &info).as_bytes().to_vec()
    }

    /// 生成己方持久化落盘 `CommitUncertain` 后发给对端的完成确认 MAC。
    pub fn local_commit_ack(&self) -> Vec<u8> {
        let (input, info) = self.mac_params(self.role, "commit-ack");
        self.sas.calculate_mac(&input, &info).as_bytes().to_vec()
    }

    /// 构造绑定到本次本地 `attempt_id` 的 `PairingVerifier`，供 `PairingSession` 状态机调用。
    pub fn verifier_for_attempt(&self, expected_attempt_id: u64) -> SasPairingVerifier<'_> {
        SasPairingVerifier {
            sas: self,
            expected_attempt_id,
        }
    }

    fn peer_role(&self) -> PairingRole {
        match self.role {
            PairingRole::Initiator => PairingRole::Responder,
            PairingRole::Responder => PairingRole::Initiator,
        }
    }

    fn expected_peer_id(&self) -> DeviceId {
        match self.role {
            PairingRole::Initiator => self.binding.responder_id,
            PairingRole::Responder => self.binding.initiator_id,
        }
    }

    fn mac_params(&self, sender: PairingRole, purpose: &str) -> (String, String) {
        let (role_label, first_id, second_id) = match sender {
            PairingRole::Initiator => (
                "initiator",
                self.binding.initiator_id,
                self.binding.responder_id,
            ),
            PairingRole::Responder => (
                "responder",
                self.binding.responder_id,
                self.binding.initiator_id,
            ),
        };
        let input = format!("{first_id}:{second_id}");
        let info = format!("{}|{role_label}-{purpose}", self.transcript_info);
        (input, info)
    }

    fn verify_peer_mac(
        &self,
        purpose: &str,
        peer_id: &DeviceId,
        peer_public_key: &[u8],
        tag: &[u8],
    ) -> bool {
        if tag.len() != 32 {
            return false;
        }
        if *peer_id != self.expected_peer_id() {
            return false;
        }
        let Ok(derived_id) = device_id_from_p256_spki(peer_public_key) else {
            return false;
        };
        if derived_id != *peer_id {
            return false;
        }
        let (input, info) = self.mac_params(self.peer_role(), purpose);
        let mac = Mac::from_slice(tag);
        self.sas.verify_mac(&input, &info, &mac).is_ok()
    }
}

/// 将 `EstablishedPairingSas` 桥接到 `crate::pairing::PairingVerifier`。
pub struct SasPairingVerifier<'a> {
    sas: &'a EstablishedPairingSas,
    expected_attempt_id: u64,
}

impl PairingVerifier for SasPairingVerifier<'_> {
    fn verify_peer_confirmation(
        &self,
        attempt_id: u64,
        peer_id: &DeviceId,
        peer_public_key: &[u8],
        proof: &[u8],
    ) -> bool {
        attempt_id == self.expected_attempt_id
            && self
                .sas
                .verify_peer_mac("confirm", peer_id, peer_public_key, proof)
    }

    fn verify_peer_commit_ack(
        &self,
        attempt_id: u64,
        peer_id: &DeviceId,
        peer_public_key: &[u8],
        ack: &[u8],
    ) -> bool {
        attempt_id == self.expected_attempt_id
            && self
                .sas
                .verify_peer_mac("commit-ack", peer_id, peer_public_key, ack)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use dropcat_storage::{PairingState, Storage};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConnection};

    use super::*;
    use crate::crypto_session::SessionRole;
    use crate::pairing::{
        PairingAbortReason, PairingCandidate, PairingPhase, PairingSession, RateLimitConfig,
    };
    use crate::tls_identity::tests::TestExternalP256Signer as TestSigner;
    use crate::tls_identity::{
        build_client_config, build_server_config, derive_message_session_from_tls,
        drive_in_memory_handshake, export_tls_secret, extract_authenticated_peer,
        ExternalP256Signer, PeerCertPolicy, TLS_PAIRING_EXPORTER_LABEL,
    };
    use crate::{MessageId, CRYPTO_PROTOCOL_VERSION};

    #[test]
    fn full_two_device_pairing_then_pinned_mtls_and_aead_messages() {
        let alice = TestSigner::generate();
        let bob = TestSigner::generate();
        let alice_id = device_id_from_p256_spki(alice.spki_der()).unwrap();
        let bob_id = device_id_from_p256_spki(bob.spki_der()).unwrap();

        // 1. 首次配对阶段：建立临时双向 TLS 1.3（校验双方实时私钥持有权，尚不授信）。
        let p_client_cfg =
            build_client_config(alice.clone(), PeerCertPolicy::PairingModeUnverifiedPeer).unwrap();
        let p_server_cfg =
            build_server_config(bob.clone(), PeerCertPolicy::PairingModeUnverifiedPeer).unwrap();
        let mut p_client =
            ClientConnection::new(p_client_cfg, ServerName::try_from("dropcat.local").unwrap())
                .unwrap();
        let mut p_server = ServerConnection::new(p_server_cfg).unwrap();
        drive_in_memory_handshake(&mut p_client, &mut p_server).unwrap();

        let (seen_bob_id, seen_bob_spki) =
            extract_authenticated_peer(p_client.peer_certificates()).unwrap();
        let (seen_alice_id, seen_alice_spki) =
            extract_authenticated_peer(p_server.peer_certificates()).unwrap();
        assert_eq!(seen_bob_id, bob_id);
        assert_eq!(seen_alice_id, alice_id);

        let exporter_a =
            export_tls_secret(&p_client, TLS_PAIRING_EXPORTER_LABEL, b"pairing").unwrap();
        let exporter_b =
            export_tls_secret(&p_server, TLS_PAIRING_EXPORTER_LABEL, b"pairing").unwrap();
        assert_eq!(exporter_a, exporter_b);

        // 2. 运行 Matrix SAS 先承诺后揭示协商。
        let binding_a = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: alice_id,
            responder_id: seen_bob_id,
            tls_exporter_secret: exporter_a,
        };
        let binding_b = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: seen_alice_id,
            responder_id: bob_id,
            tls_exporter_secret: exporter_b,
        };
        let bob_sas = ResponderSas::new(binding_b).unwrap();
        let commitment = bob_sas.commitment();
        let alice_sas = InitiatorSas::new(binding_a, commitment).unwrap();
        let alice_pub = alice_sas.public_key_bytes();
        let (bob_est, bob_pub) = bob_sas.finish(alice_pub).unwrap();
        let alice_est = alice_sas.finish(bob_pub).unwrap();

        assert_eq!(alice_est.formatted_code(), bob_est.formatted_code());

        // 3. 接入两台独立设备的存储与 PairingSession 状态机，走完双方确认与两阶段持久化。
        let alice_store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let bob_store = Storage::open_in_memory(&crate::test_database_key()).unwrap();
        let now = Instant::now();
        let mut alice_session =
            PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        let mut bob_session =
            PairingSession::new(RateLimitConfig::default(), Duration::from_secs(30));
        alice_session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();
        bob_session
            .enter_pairing_mode(now, Duration::from_secs(60))
            .unwrap();

        let alice_attempt = alice_session
            .begin_attempt(
                now,
                PairingCandidate {
                    peer_id: seen_bob_id,
                    peer_public_key: seen_bob_spki.clone(),
                    display_name: "Bob Mac".into(),
                    address: Some("192.168.1.22:7777".into()),
                    sas_display: alice_est.formatted_code(),
                },
                &alice_store,
            )
            .unwrap();
        let bob_attempt = bob_session
            .begin_attempt(
                now,
                PairingCandidate {
                    peer_id: seen_alice_id,
                    peer_public_key: seen_alice_spki.clone(),
                    display_name: "Alice Mac".into(),
                    address: Some("192.168.1.21:7777".into()),
                    sas_display: bob_est.formatted_code(),
                },
                &bob_store,
            )
            .unwrap();

        let alice_verifier = alice_est.verifier_for_attempt(alice_attempt);
        let bob_verifier = bob_est.verifier_for_attempt(bob_attempt);

        // 反射防护：Alice 不能拿自己的 proof 当作 Bob 的 proof，且触发失败退避。
        assert_eq!(
            alice_session.receive_peer_confirmation(
                now,
                alice_attempt,
                &alice_est.local_confirmation_proof(),
                &alice_verifier,
                &alice_store,
            ),
            Err(PairingAbortReason::InvalidProof)
        );
        // 退避期（3s）内立即重试被限速拦截。
        assert_eq!(
            alice_session.begin_attempt(
                now + Duration::from_secs(1),
                PairingCandidate {
                    peer_id: seen_bob_id,
                    peer_public_key: seen_bob_spki.clone(),
                    display_name: "Bob Mac".into(),
                    address: Some("192.168.1.22:7777".into()),
                    sas_display: alice_est.formatted_code(),
                },
                &alice_store,
            ),
            Err(PairingAbortReason::RateLimited)
        );
        // 退避期后重新开启 Alice 尝试完成正常双方确认流程。
        let after_backoff = now + Duration::from_secs(4);
        let alice_attempt = alice_session
            .begin_attempt(
                after_backoff,
                PairingCandidate {
                    peer_id: seen_bob_id,
                    peer_public_key: seen_bob_spki,
                    display_name: "Bob Mac".into(),
                    address: Some("192.168.1.22:7777".into()),
                    sas_display: alice_est.formatted_code(),
                },
                &alice_store,
            )
            .unwrap();
        let alice_verifier = alice_est.verifier_for_attempt(alice_attempt);

        // 双方用户点击确认并交换证明 -> 进入 CommitUncertain。
        alice_session
            .confirm_local(after_backoff, alice_attempt, &alice_store)
            .unwrap();
        bob_session
            .confirm_local(after_backoff, bob_attempt, &bob_store)
            .unwrap();
        let alice_phase = alice_session
            .receive_peer_confirmation(
                after_backoff,
                alice_attempt,
                &bob_est.local_confirmation_proof(),
                &alice_verifier,
                &alice_store,
            )
            .unwrap();
        let bob_phase = bob_session
            .receive_peer_confirmation(
                after_backoff,
                bob_attempt,
                &alice_est.local_confirmation_proof(),
                &bob_verifier,
                &bob_store,
            )
            .unwrap();
        assert!(matches!(alice_phase, PairingPhase::CommitUncertain { .. }));
        assert!(matches!(bob_phase, PairingPhase::CommitUncertain { .. }));

        // 互换 commit-ack 后双方持久化为 Available。
        alice_session
            .receive_peer_commit_ack(
                after_backoff,
                alice_attempt,
                &bob_est.local_commit_ack(),
                &alice_verifier,
                &alice_store,
            )
            .unwrap();
        bob_session
            .receive_peer_commit_ack(
                after_backoff,
                bob_attempt,
                &alice_est.local_commit_ack(),
                &bob_verifier,
                &bob_store,
            )
            .unwrap();
        let stored_bob = alice_store.device(&bob_id.to_string()).unwrap().unwrap();
        let stored_alice = bob_store.device(&alice_id.to_string()).unwrap().unwrap();
        assert_eq!(stored_bob.pairing_state, PairingState::Available);
        assert_eq!(stored_alice.pairing_state, PairingState::Available);

        // 4. 配对完成后重连：使用各自数据库中持久化的 SPKI 建立严格双向固定 TLS 1.3 并通信。
        let r_client_cfg = build_client_config(
            alice,
            PeerCertPolicy::ExactSpki(stored_bob.public_key.clone()),
        )
        .unwrap();
        let r_server_cfg = build_server_config(
            bob,
            PeerCertPolicy::AllowedSpkis(vec![stored_alice.public_key.clone()]),
        )
        .unwrap();
        let mut r_client =
            ClientConnection::new(r_client_cfg, ServerName::try_from("dropcat.local").unwrap())
                .unwrap();
        let mut r_server = ServerConnection::new(r_server_cfg).unwrap();
        drive_in_memory_handshake(&mut r_client, &mut r_server).unwrap();

        let salt = [0xab; 16];
        let mut alice_msg = derive_message_session_from_tls(
            &r_client,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let mut bob_msg = derive_message_session_from_tls(
            &r_server,
            &salt,
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let encrypted = alice_msg
            .encrypt(MessageId([5; 16]), b"paired mac-to-mac message")
            .unwrap();
        assert_eq!(
            bob_msg.decrypt(&encrypted).unwrap(),
            b"paired mac-to-mac message"
        );
    }

    #[test]
    fn mitm_forwarding_sas_keys_across_split_tls_produces_mismatching_sas_and_macs() {
        let alice = TestSigner::generate();
        let bob = TestSigner::generate();
        let mallory = TestSigner::generate();
        let alice_id = device_id_from_p256_spki(alice.spki_der()).unwrap();
        let bob_id = device_id_from_p256_spki(bob.spki_der()).unwrap();
        let mallory_id = device_id_from_p256_spki(mallory.spki_der()).unwrap();

        // 攻击者 Mallory 分别与 Alice（TLS1）和 Bob（TLS2）建立配对 TLS 握手。
        let mut a_client = ClientConnection::new(
            build_client_config(alice.clone(), PeerCertPolicy::PairingModeUnverifiedPeer).unwrap(),
            ServerName::try_from("dropcat.local").unwrap(),
        )
        .unwrap();
        let mut m_server = ServerConnection::new(
            build_server_config(mallory.clone(), PeerCertPolicy::PairingModeUnverifiedPeer)
                .unwrap(),
        )
        .unwrap();
        drive_in_memory_handshake(&mut a_client, &mut m_server).unwrap();

        let mut m_client = ClientConnection::new(
            build_client_config(mallory, PeerCertPolicy::PairingModeUnverifiedPeer).unwrap(),
            ServerName::try_from("dropcat.local").unwrap(),
        )
        .unwrap();
        let mut b_server = ServerConnection::new(
            build_server_config(bob.clone(), PeerCertPolicy::PairingModeUnverifiedPeer).unwrap(),
        )
        .unwrap();
        drive_in_memory_handshake(&mut m_client, &mut b_server).unwrap();

        let exp_tls1 =
            export_tls_secret(&a_client, TLS_PAIRING_EXPORTER_LABEL, b"pairing").unwrap();
        let exp_tls2 =
            export_tls_secret(&b_server, TLS_PAIRING_EXPORTER_LABEL, b"pairing").unwrap();
        assert_ne!(exp_tls1, exp_tls2);

        // 即使 Mallory 尝试原样转发 Bob 与 Alice 的 SAS 公钥与承诺：
        let binding_a = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: alice_id,
            responder_id: mallory_id,
            tls_exporter_secret: exp_tls1,
        };
        let binding_b = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: mallory_id,
            responder_id: bob_id,
            tls_exporter_secret: exp_tls2,
        };
        let bob_sas = ResponderSas::new(binding_b).unwrap();
        // Mallory 伪造 TLS1 对应的承诺，但转发 Bob 的真实公钥：
        let alice_sas = InitiatorSas::new(
            binding_a.clone(),
            binding_a.commitment_for(&bob_sas.sas.public_key().to_bytes()),
        )
        .unwrap();
        let (bob_est, bob_pub) = bob_sas.finish(alice_sas.public_key_bytes()).unwrap();
        let alice_est = alice_sas.finish(bob_pub).unwrap();

        // 因为 TLS exporter 和对端长期身份都已绑定进 SAS info，短码与确认 MAC 必然全部失配。
        assert_ne!(alice_est.decimal_code(), bob_est.decimal_code());
        let alice_verifier = alice_est.verifier_for_attempt(1);
        assert!(!alice_verifier.verify_peer_confirmation(
            1,
            &mallory_id,
            bob.spki_der(),
            &bob_est.local_confirmation_proof()
        ));
    }

    #[test]
    fn commitment_mismatch_rejects_responder_key_substitution() {
        let binding = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: DeviceId::from_fingerprint([1; 32]),
            responder_id: DeviceId::from_fingerprint([2; 32]),
            tls_exporter_secret: [3; 32],
        };
        let bob1 = ResponderSas::new(binding.clone()).unwrap();
        let bob2 = ResponderSas::new(binding.clone()).unwrap();
        let alice = InitiatorSas::new(binding, bob1.commitment()).unwrap();
        let (_est, substituted_pub) = bob2.finish(alice.public_key_bytes()).unwrap();
        assert_eq!(
            alice.finish(substituted_pub).err(),
            Some(SasPairingError::CommitmentMismatch)
        );

        // 禁止本机与自身 DeviceId 执行配对。
        let same = DeviceId::from_fingerprint([7; 32]);
        let self_binding = PairingChannelBinding {
            protocol_version: CRYPTO_PROTOCOL_VERSION,
            initiator_id: same,
            responder_id: same,
            tls_exporter_secret: [9; 32],
        };
        assert_eq!(
            ResponderSas::new(self_binding.clone()).err(),
            Some(SasPairingError::SelfPairingForbidden)
        );
        assert_eq!(
            InitiatorSas::new(self_binding, [0; 32]).err(),
            Some(SasPairingError::SelfPairingForbidden)
        );
    }
}
