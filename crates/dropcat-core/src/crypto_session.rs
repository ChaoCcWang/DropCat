use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{DeviceId, MessageId, ProtocolVersion};

/// 单方向单加密会话允许的最大消息条数；达到上限后必须重建安全会话。
pub const MAX_MESSAGES_PER_DIRECTION: u64 = 1 << 24;
/// 单方向单加密会话允许的最大加密字节数（1 GiB）；达到上限后必须重建安全会话。
pub const MAX_BYTES_PER_DIRECTION: u64 = 1 << 30;
/// TLS 1.3 RFC 8446 exporter 标签，用于从已认证握手派生消息层主密钥材料。
pub const TLS_MESSAGE_EXPORTER_LABEL: &[u8] = b"EXPORTER-dropcat-msg-v1";

const KDF_DOMAIN_PREFIX: &[u8] = b"dropcat-msg-v1";
const AAD_DOMAIN_PREFIX: &[u8] = b"dropcat-aad-v1";
const FORMATTED_AAD_DOMAIN_PREFIX: &[u8] = b"dropcat-aad-v2";
const STICKER_AAD_DOMAIN_PREFIX: &[u8] = b"dropcat-aad-v3";
const STICKER_BLOB_AAD_DOMAIN_PREFIX: &[u8] = b"dropcat-aad-v4";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MessageAad {
    Legacy,
    Formatted,
    Sticker,
    StickerBlob,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectionTag {
    ClientToServer = 0,
    ServerToClient = 1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedMessageFrame {
    pub seq: u64,
    pub message_id: MessageId,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoSessionError {
    AuthenticationFailed,
    ReplayDetected,
    RekeyRequired,
    KeyDerivationFailed,
}

impl fmt::Display for CryptoSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AuthenticationFailed => "消息认证或解密失败",
            Self::ReplayDetected => "检测到重放或过期消息序号",
            Self::RekeyRequired => "加密会话达到安全上限，需要重建会话",
            Self::KeyDerivationFailed => "会话密钥派生失败",
        };
        f.write_str(message)
    }
}

impl std::error::Error for CryptoSessionError {}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DirectionKey {
    key: [u8; 32],
    nonce_salt: [u8; 4],
}

impl DirectionKey {
    fn derive(
        hk: &Hkdf<Sha256>,
        version: ProtocolVersion,
        client_id: &DeviceId,
        server_id: &DeviceId,
        direction: DirectionTag,
    ) -> Result<Self, CryptoSessionError> {
        let mut info = Vec::with_capacity(KDF_DOMAIN_PREFIX.len() + 4 + 32 + 32 + 4);
        info.extend_from_slice(KDF_DOMAIN_PREFIX);
        info.extend_from_slice(&version.major.to_be_bytes());
        info.extend_from_slice(&version.minor.to_be_bytes());
        info.extend_from_slice(client_id.as_bytes());
        info.extend_from_slice(server_id.as_bytes());
        match direction {
            DirectionTag::ClientToServer => info.extend_from_slice(b"\x00c2s"),
            DirectionTag::ServerToClient => info.extend_from_slice(b"\x01s2c"),
        }
        let mut okm = [0u8; 36];
        hk.expand(&info, &mut okm)
            .map_err(|_| CryptoSessionError::KeyDerivationFailed)?;
        let mut key = [0u8; 32];
        let mut nonce_salt = [0u8; 4];
        key.copy_from_slice(&okm[..32]);
        nonce_salt.copy_from_slice(&okm[32..36]);
        okm.zeroize();
        Ok(Self { key, nonce_salt })
    }

    fn nonce(&self, seq: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_salt);
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        nonce
    }
}

/// 64 位滑动防重放窗口；仅在 AEAD 认证通过后才更新窗口状态，防止伪造包污染窗口。
#[derive(Debug, Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    fn would_accept(&self, seq: u64) -> bool {
        let Some(highest) = self.highest else {
            return true;
        };
        if seq > highest {
            return true;
        }
        let delta = highest - seq;
        if delta >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    fn record(&mut self, seq: u64) {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.bitmap = 1;
            }
            Some(highest) if seq > highest => {
                let shift = seq - highest;
                if shift >= 64 {
                    self.bitmap = 1;
                } else {
                    self.bitmap = (self.bitmap << shift) | 1;
                }
                self.highest = Some(seq);
            }
            Some(highest) => {
                let delta = highest - seq;
                if delta < 64 {
                    self.bitmap |= 1u64 << delta;
                }
            }
        }
    }
}

/// 每安全连接独立的消息层 AEAD 加密上下文。
/// 密钥仅驻留内存并在销毁时清零，绝不写入日志或 SQLite。
pub struct MessageCryptoSession {
    version: ProtocolVersion,
    send_direction: DirectionTag,
    recv_direction: DirectionTag,
    send_key: DirectionKey,
    recv_key: DirectionKey,
    session_tag: [u8; 8],
    next_send_seq: u64,
    sent_bytes: u64,
    received_bytes: u64,
    max_messages: u64,
    max_bytes: u64,
    replay: ReplayWindow,
}

impl fmt::Debug for MessageCryptoSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageCryptoSession")
            .field("version", &self.version)
            .field("send_direction", &self.send_direction)
            .field("next_send_seq", &self.next_send_seq)
            .field("sent_bytes", &self.sent_bytes)
            .finish_non_exhaustive()
    }
}

impl MessageCryptoSession {
    /// 从双向认证 TLS 1.3 握手完成后导出的 `exporter_secret` 派生方向隔离密钥。
    pub fn from_exporter_secret(
        exporter_secret: &[u8; 32],
        session_salt: &[u8; 16],
        role: SessionRole,
        version: ProtocolVersion,
        client_id: &DeviceId,
        server_id: &DeviceId,
    ) -> Result<Self, CryptoSessionError> {
        Self::with_limits(
            exporter_secret,
            session_salt,
            role,
            version,
            client_id,
            server_id,
            MAX_MESSAGES_PER_DIRECTION,
            MAX_BYTES_PER_DIRECTION,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_limits(
        exporter_secret: &[u8; 32],
        session_salt: &[u8; 16],
        role: SessionRole,
        version: ProtocolVersion,
        client_id: &DeviceId,
        server_id: &DeviceId,
        max_messages: u64,
        max_bytes: u64,
    ) -> Result<Self, CryptoSessionError> {
        if client_id == server_id {
            return Err(CryptoSessionError::KeyDerivationFailed);
        }
        let hk = Hkdf::<Sha256>::new(Some(session_salt), exporter_secret);
        let c2s = DirectionKey::derive(
            &hk,
            version,
            client_id,
            server_id,
            DirectionTag::ClientToServer,
        )?;
        let s2c = DirectionKey::derive(
            &hk,
            version,
            client_id,
            server_id,
            DirectionTag::ServerToClient,
        )?;
        let (send_direction, recv_direction, send_key, recv_key) = match role {
            SessionRole::Client => (
                DirectionTag::ClientToServer,
                DirectionTag::ServerToClient,
                c2s,
                s2c,
            ),
            SessionRole::Server => (
                DirectionTag::ServerToClient,
                DirectionTag::ClientToServer,
                s2c,
                c2s,
            ),
        };
        let mut hasher = Sha256::new();
        hasher.update(KDF_DOMAIN_PREFIX);
        hasher.update(session_salt);
        let digest = hasher.finalize();
        let mut session_tag = [0u8; 8];
        session_tag.copy_from_slice(&digest[..8]);

        Ok(Self {
            version,
            send_direction,
            recv_direction,
            send_key,
            recv_key,
            session_tag,
            next_send_seq: 0,
            sent_bytes: 0,
            received_bytes: 0,
            max_messages,
            max_bytes,
            replay: ReplayWindow::default(),
        })
    }

    pub fn encrypt(
        &mut self,
        message_id: MessageId,
        plaintext: &[u8],
    ) -> Result<EncryptedMessageFrame, CryptoSessionError> {
        self.encrypt_with_aad(message_id, plaintext, MessageAad::Legacy)
    }

    pub(crate) fn encrypt_with_aad(
        &mut self,
        message_id: MessageId,
        plaintext: &[u8],
        domain: MessageAad,
    ) -> Result<EncryptedMessageFrame, CryptoSessionError> {
        if self.next_send_seq >= self.max_messages {
            return Err(CryptoSessionError::RekeyRequired);
        }
        let next_bytes = self
            .sent_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(CryptoSessionError::RekeyRequired)?;
        if next_bytes > self.max_bytes {
            return Err(CryptoSessionError::RekeyRequired);
        }

        let seq = self.next_send_seq;
        let nonce_bytes = self.send_key.nonce(seq);
        let aad = self.build_aad(self.send_direction, seq, &message_id, domain);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.send_key.key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoSessionError::AuthenticationFailed)?;

        self.next_send_seq = seq + 1;
        self.sent_bytes = next_bytes;
        Ok(EncryptedMessageFrame {
            seq,
            message_id,
            ciphertext,
        })
    }

    pub fn decrypt(
        &mut self,
        frame: &EncryptedMessageFrame,
    ) -> Result<Vec<u8>, CryptoSessionError> {
        self.decrypt_with_aad(frame, MessageAad::Legacy)
    }

    pub(crate) fn decrypt_with_aad(
        &mut self,
        frame: &EncryptedMessageFrame,
        domain: MessageAad,
    ) -> Result<Vec<u8>, CryptoSessionError> {
        if frame.seq >= self.max_messages {
            return Err(CryptoSessionError::RekeyRequired);
        }
        if !self.replay.would_accept(frame.seq) {
            return Err(CryptoSessionError::ReplayDetected);
        }
        let nonce_bytes = self.recv_key.nonce(frame.seq);
        let aad = self.build_aad(self.recv_direction, frame.seq, &frame.message_id, domain);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.recv_key.key));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &frame.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoSessionError::AuthenticationFailed)?;

        let next_received_bytes = self
            .received_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(CryptoSessionError::RekeyRequired)?;
        if next_received_bytes > self.max_bytes {
            return Err(CryptoSessionError::RekeyRequired);
        }

        // 只有在 AEAD 认证完全通过且未超接收上限后才推进防重放状态。
        self.received_bytes = next_received_bytes;
        self.replay.record(frame.seq);
        Ok(plaintext)
    }

    fn build_aad(&self, direction: DirectionTag, seq: u64, message_id: &MessageId, domain: MessageAad) -> [u8; 51] {
        let mut aad = [0u8; 51];
        aad[0..14].copy_from_slice(match domain {
            MessageAad::Legacy => AAD_DOMAIN_PREFIX,
            MessageAad::Formatted => FORMATTED_AAD_DOMAIN_PREFIX,
            MessageAad::Sticker => STICKER_AAD_DOMAIN_PREFIX,
            MessageAad::StickerBlob => STICKER_BLOB_AAD_DOMAIN_PREFIX,
        });
        aad[14..16].copy_from_slice(&self.version.major.to_be_bytes());
        aad[16..18].copy_from_slice(&self.version.minor.to_be_bytes());
        aad[18] = direction as u8;
        aad[19..27].copy_from_slice(&seq.to_be_bytes());
        aad[27..43].copy_from_slice(&message_id.0);
        aad[43..51].copy_from_slice(&self.session_tag);
        aad
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CRYPTO_PROTOCOL_VERSION, PROTOCOL_VERSION};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fixture() -> ([u8; 32], [u8; 16], DeviceId, DeviceId) {
        (
            [0x11; 32],
            [0x22; 16],
            DeviceId::from_fingerprint([0xaa; 32]),
            DeviceId::from_fingerprint([0xbb; 32]),
        )
    }

    #[test]
    fn deterministic_cross_platform_test_vector_and_bidirectional_isolation() {
        let (secret, salt, client_id, server_id) = fixture();
        let v1_version = ProtocolVersion { major: 1, minor: 0 };
        let mut client = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            v1_version,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut server = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Server,
            v1_version,
            &client_id,
            &server_id,
        )
        .unwrap();

        let msg_id = MessageId([0x33; 16]);
        let frame = client.encrypt(msg_id, b"hello dropcat").unwrap();
        assert_eq!(frame.seq, 0);
        // 锁定跨平台字节级测试向量（v1.0，已由独立 Apple CryptoKit 交叉验证）。
        assert_eq!(
            hex(&frame.ciphertext),
            "3dfc6d04cd6f308c5096698440b3db5b4828b200ebfa25c5b7a3633be0"
        );

        // 同时验证当前 CRYPTO_PROTOCOL_VERSION (2.0) 密文域分离且双向加解密正常。
        let mut client_v2 = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut server_v2 = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let frame_v2 = client_v2.encrypt(msg_id, b"hello dropcat").unwrap();
        assert_ne!(frame_v2.ciphertext, frame.ciphertext);
        assert_eq!(server_v2.decrypt(&frame_v2).unwrap(), b"hello dropcat");

        // 反射攻击：客户端不能解密自己发往服务端的密文（方向密钥与 AAD 均隔离）。
        assert_eq!(
            client.decrypt(&frame),
            Err(CryptoSessionError::AuthenticationFailed)
        );

        // 服务端正常解密。
        assert_eq!(server.decrypt(&frame).unwrap(), b"hello dropcat");

        // 服务端反向发送，客户端解密。
        let reply_id = MessageId([0x44; 16]);
        let reply = server.encrypt(reply_id, b"ack from mac-b").unwrap();
        assert_eq!(reply.seq, 0);
        assert_ne!(reply.ciphertext, frame.ciphertext);
        assert_eq!(client.decrypt(&reply).unwrap(), b"ack from mac-b");
    }

    #[test]
    fn rejects_tampering_replay_and_forged_high_seq_window_poisoning() {
        let (secret, salt, client_id, server_id) = fixture();
        let mut client = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut server = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();

        let frame0 = client.encrypt(MessageId([1; 16]), b"msg-0").unwrap();
        let frame1 = client.encrypt(MessageId([2; 16]), b"msg-1").unwrap();

        // 篡改密文。
        let mut tampered = frame0.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert_eq!(
            server.decrypt(&tampered),
            Err(CryptoSessionError::AuthenticationFailed)
        );

        // 篡改消息 ID（AAD 校验）。
        let mut wrong_id = frame0.clone();
        wrong_id.message_id = MessageId([9; 16]);
        assert_eq!(
            server.decrypt(&wrong_id),
            Err(CryptoSessionError::AuthenticationFailed)
        );

        // 伪造高序号帧企图污染防重放窗口。
        let forged_high = EncryptedMessageFrame {
            seq: 1000,
            message_id: MessageId([99; 16]),
            ciphertext: frame0.ciphertext.clone(),
        };
        assert_eq!(
            server.decrypt(&forged_high),
            Err(CryptoSessionError::AuthenticationFailed)
        );

        // 窗口未被污染，合法的 seq 0 和 seq 1 仍可正常解密。
        assert_eq!(server.decrypt(&frame0).unwrap(), b"msg-0");
        // 重放 seq 0 必须被拒绝。
        assert_eq!(
            server.decrypt(&frame0),
            Err(CryptoSessionError::ReplayDetected)
        );
        assert_eq!(server.decrypt(&frame1).unwrap(), b"msg-1");
    }

    #[test]
    fn enforces_session_limits_and_isolates_distinct_sessions() {
        let (secret, salt, client_id, server_id) = fixture();
        let mut limited = MessageCryptoSession::with_limits(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
            2,
            10,
        )
        .unwrap();
        limited.encrypt(MessageId([1; 16]), b"12345").unwrap();
        // 超过字节上限拒绝继续加密。
        assert_eq!(
            limited.encrypt(MessageId([2; 16]), b"123456"),
            Err(CryptoSessionError::RekeyRequired)
        );
        limited.encrypt(MessageId([3; 16]), b"12345").unwrap();
        // 超过消息条数上限拒绝继续加密。
        assert_eq!(
            limited.encrypt(MessageId([4; 16]), b""),
            Err(CryptoSessionError::RekeyRequired)
        );

        // 不同会话盐值（即不同连接）密钥完全隔离。
        let mut other_server = MessageCryptoSession::from_exporter_secret(
            &secret,
            &[0x99; 16],
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut client = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let frame = client.encrypt(MessageId([7; 16]), b"secret").unwrap();
        assert_eq!(
            other_server.decrypt(&frame),
            Err(CryptoSessionError::AuthenticationFailed)
        );

        // Debug 输出不得泄露密钥材料。
        let debug_text = format!("{client:?}");
        assert!(!debug_text.contains("send_key"));
        assert!(!debug_text.contains("recv_key"));

        // 禁止客户端与服务端使用同一 DeviceId 派生会话。
        assert_eq!(
            MessageCryptoSession::from_exporter_secret(
                &secret,
                &salt,
                SessionRole::Client,
                CRYPTO_PROTOCOL_VERSION,
                &client_id,
                &client_id,
            )
            .err(),
            Some(CryptoSessionError::KeyDerivationFailed)
        );
    }

    #[test]
    fn formatted_message_domain_is_isolated_but_shares_sequence_and_replay() {
        let (secret, salt, client_id, server_id) = fixture();
        let session = |role| MessageCryptoSession::from_exporter_secret(
            &secret, &salt, role, CRYPTO_PROTOCOL_VERSION, &client_id, &server_id,
        ).unwrap();
        let (mut sender, mut receiver) = (session(SessionRole::Client), session(SessionRole::Server));
        let id = MessageId([0x55; 16]);
        let legacy = sender.encrypt(id, b"plain").unwrap();
        let formatted = sender.encrypt_with_aad(id, b"formatted", MessageAad::Formatted).unwrap();
        assert_eq!((legacy.seq, formatted.seq), (0, 1));
        assert_eq!(receiver.decrypt(&formatted), Err(CryptoSessionError::AuthenticationFailed));
        assert_eq!(receiver.decrypt_with_aad(&legacy, MessageAad::Formatted), Err(CryptoSessionError::AuthenticationFailed));
        assert_eq!(receiver.decrypt_with_aad(&formatted, MessageAad::Formatted).unwrap(), b"formatted");
        assert_eq!(receiver.decrypt(&legacy).unwrap(), b"plain");
        assert_eq!(receiver.decrypt(&formatted), Err(CryptoSessionError::ReplayDetected));
        assert_eq!(receiver.decrypt_with_aad(&legacy, MessageAad::Formatted), Err(CryptoSessionError::ReplayDetected));
    }

    #[test]
    fn wire_minor_bump_keeps_crypto_domain_frozen() {
        assert_eq!(PROTOCOL_VERSION.major, CRYPTO_PROTOCOL_VERSION.major);
        assert_ne!(PROTOCOL_VERSION.minor, CRYPTO_PROTOCOL_VERSION.minor);
        let (secret, salt, client_id, server_id) = fixture();
        let mut client = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut server = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let frame = client.encrypt(MessageId([9; 16]), b"wire-compatible").unwrap();
        assert_eq!(server.decrypt(&frame).unwrap(), b"wire-compatible");
    }

    #[test]
    fn sticker_aad_domains_are_isolated_from_text_and_each_other() {
        let (secret, salt, client_id, server_id) = fixture();
        let mut client = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Client,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let mut server = MessageCryptoSession::from_exporter_secret(
            &secret,
            &salt,
            SessionRole::Server,
            CRYPTO_PROTOCOL_VERSION,
            &client_id,
            &server_id,
        )
        .unwrap();
        let message_id = MessageId([7; 16]);
        let sticker = client
            .encrypt_with_aad(message_id, b"sticker", MessageAad::Sticker)
            .unwrap();
        assert_eq!(
            server.decrypt_with_aad(&sticker, MessageAad::Legacy),
            Err(CryptoSessionError::AuthenticationFailed)
        );
        assert_eq!(
            server.decrypt_with_aad(&sticker, MessageAad::StickerBlob),
            Err(CryptoSessionError::AuthenticationFailed)
        );
        assert_eq!(
            server.decrypt_with_aad(&sticker, MessageAad::Sticker).unwrap(),
            b"sticker"
        );
        let blob = client
            .encrypt_with_aad(MessageId([8; 16]), b"blob", MessageAad::StickerBlob)
            .unwrap();
        assert_eq!(
            server.decrypt_with_aad(&blob, MessageAad::Sticker),
            Err(CryptoSessionError::AuthenticationFailed)
        );
        assert_eq!(
            server.decrypt_with_aad(&blob, MessageAad::StickerBlob).unwrap(),
            b"blob"
        );
    }
}
