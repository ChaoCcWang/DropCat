use std::ffi::c_void;
use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, RemoteKeyPair, SignatureAlgorithm as RcgenSignatureAlgorithm,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName as RustlsDn, Error,
    PeerIncompatible, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::crypto_session::{MessageCryptoSession, SessionRole, TLS_MESSAGE_EXPORTER_LABEL};
use crate::{CoreError, DeviceId, ProtocolVersion};

/// P-256 X.509 SubjectPublicKeyInfo 规范 DER 前缀（26 字节）+ 65 字节未压缩点 = 91 字节。
pub const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
pub const P256_SPKI_LEN: usize = 91;

/// 首次配对通道绑定专用的 TLS 1.3 exporter 标签。
pub const TLS_PAIRING_EXPORTER_LABEL: &[u8] = b"EXPORTER-dropcat-pairing-v1";
/// 每连接消息层会话盐专用 TLS 1.3 exporter 标签，确保每次连接均拥有独立不可预测的盐值。
pub const TLS_MESSAGE_SALT_EXPORTER_LABEL: &[u8] = b"EXPORTER-dropcat-msg-salt-v1";

/// 校验规范化 91 字节 P-256 SPKI DER 并计算完整 SHA-256 设备 ID。
pub fn device_id_from_p256_spki(spki: &[u8]) -> Result<DeviceId, CoreError> {
    validate_p256_spki(spki)?;
    let digest = Sha256::digest(spki);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(DeviceId::from_fingerprint(bytes))
}

pub fn validate_p256_spki(spki: &[u8]) -> Result<(), CoreError> {
    if spki.len() != P256_SPKI_LEN
        || spki[..P256_SPKI_HEADER.len()] != P256_SPKI_HEADER
        || spki[P256_SPKI_HEADER.len()] != 0x04
    {
        return Err(CoreError::InvalidInput);
    }
    Ok(())
}

/// Verifies an ASN.1 DER ECDSA-P256-SHA256 signature against a canonical 91-byte P-256 SPKI.
pub fn verify_p256_sha256_der(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CoreError> {
    validate_p256_spki(spki)?;
    if signature.is_empty() || signature.len() > 128 {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let uncompressed_point = &spki[P256_SPKI_HEADER.len()..];
    let provider = default_provider();
    let algs = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP256_SHA256)
        .map(|(_, algs)| *algs)
        .ok_or(CoreError::Unavailable)?;
    for alg in algs {
        if alg
            .verify_signature(uncompressed_point, message, signature)
            .is_ok()
        {
            return Ok(());
        }
    }
    Err(CoreError::IdentityVerificationFailed)
}

/// 外部 P-256 长期私钥签名边界（对应 macOS Keychain / Windows CNG）。
/// 私钥不导出到 Rust；每次签名只传入未哈希原始消息并返回 ASN.1 DER 编码的 ECDSA-SHA256 签名。
pub trait ExternalP256Signer: Send + Sync {
    fn spki_der(&self) -> &[u8];
    fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, CoreError>;
}

struct RemoteRcgenKey {
    signer: Arc<dyn ExternalP256Signer>,
    uncompressed_point: Vec<u8>,
}

impl RemoteKeyPair for RemoteRcgenKey {
    fn public_key(&self) -> &[u8] {
        &self.uncompressed_point
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.signer
            .sign_sha256_der(msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }

    fn algorithm(&self) -> &'static RcgenSignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// 使用外部签名器生成自签名 X.509 v3 身份证书（私钥不离开平台安全存储）。
/// 该证书仅承载规范 P-256 SPKI 并用于 TLS 1.3 `CertificateVerify` 证明私钥持有权。
pub fn build_self_signed_identity_cert(
    signer: Arc<dyn ExternalP256Signer>,
) -> Result<CertificateDer<'static>, CoreError> {
    let spki = signer.spki_der().to_vec();
    let device_id = device_id_from_p256_spki(&spki)?;
    let uncompressed_point = spki[P256_SPKI_HEADER.len()..].to_vec();

    let remote = RemoteRcgenKey {
        signer,
        uncompressed_point,
    };
    let key_pair = KeyPair::from_remote(Box::new(remote)).map_err(|_| CoreError::Unavailable)?;

    let mut params = CertificateParams::new(vec!["dropcat.local".to_owned()])
        .map_err(|_| CoreError::Unavailable)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, device_id.to_string());
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let cert = params
        .self_signed(&key_pair)
        .map_err(|_| CoreError::Unavailable)?;
    let der = cert.der().clone();
    // 断言生成证书中的 SPKI 与外部公钥逐字节一致。
    let parsed_spki = extract_cert_spki(&der)?;
    if parsed_spki != spki {
        return Err(CoreError::IdentityVerificationFailed);
    }
    Ok(der)
}

/// 从 X.509 叶证书提取规范化 P-256 SPKI DER 字节，拒绝非 P-256 或解析失败的证书。
pub fn extract_cert_spki(cert: &CertificateDer<'_>) -> Result<Vec<u8>, CoreError> {
    let (rem, parsed) = X509Certificate::from_der(cert.as_ref())
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    if !rem.is_empty() {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let spki = parsed.public_key().raw;
    validate_p256_spki(spki).map_err(|_| CoreError::IdentityVerificationFailed)?;
    Ok(spki.to_vec())
}

/// 从已认证 TLS 连接的对端证书链中提取对端 `DeviceId` 和规范化 SPKI。
pub fn extract_authenticated_peer(
    peer_certs: Option<&[CertificateDer<'_>]>,
) -> Result<(DeviceId, Vec<u8>), CoreError> {
    let certs = peer_certs.ok_or(CoreError::IdentityVerificationFailed)?;
    let leaf = certs.first().ok_or(CoreError::IdentityVerificationFailed)?;
    let spki = extract_cert_spki(leaf)?;
    let id = device_id_from_p256_spki(&spki).map_err(|_| CoreError::IdentityVerificationFailed)?;
    Ok((id, spki))
}

struct ExternalRustlsSigningKey {
    signer: Arc<dyn ExternalP256Signer>,
    spki: Vec<u8>,
}

impl fmt::Debug for ExternalRustlsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalRustlsSigningKey")
            .field("algorithm", &"ECDSA_P256_SHA256")
            .finish_non_exhaustive()
    }
}

struct ExternalRustlsSigner {
    signer: Arc<dyn ExternalP256Signer>,
}

impl fmt::Debug for ExternalRustlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalRustlsSigner(ECDSA_NISTP256_SHA256)")
    }
}

impl Signer for ExternalRustlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.signer
            .sign_sha256_der(message)
            .map_err(|_| Error::General("外部安全存储签名失败".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

impl SigningKey for ExternalRustlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(ExternalRustlsSigner {
                signer: Arc::clone(&self.signer),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.clone()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

/// 双向 TLS 证书验证策略。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerCertPolicy {
    /// 已配对客户端连接指定目标设备：严格要求对端叶证书 SPKI 与期望值逐字节相等。
    ExactSpki(Vec<u8>),
    /// 已配对服务端接受连接：严格要求对端叶证书 SPKI 在已配对可用设备列表中。
    AllowedSpkis(Vec<Vec<u8>>),
    /// 仅限首次配对模式的临时 TLS 通道：校验规范 P-256 证书和私钥持有签名，
    /// 不授予信任；必须由绑定 TLS exporter 的双方 SAS 核对确认后才能持久化信任。
    PairingModeUnverifiedPeer,
}

impl PeerCertPolicy {
    fn allows_spki(&self, spki: &[u8]) -> bool {
        match self {
            Self::ExactSpki(expected) => expected.as_slice() == spki,
            Self::AllowedSpkis(list) => list.iter().any(|allowed| allowed.as_slice() == spki),
            Self::PairingModeUnverifiedPeer => true,
        }
    }
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    local_spki: Vec<u8>,
    policy: PeerCertPolicy,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let spki = extract_cert_spki(end_entity)
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if spki == self.local_spki {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        if !self.policy.allows_spki(&spki) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[derive(Debug)]
struct PinnedClientCertVerifier {
    policy: PeerCertPolicy,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let spki = extract_cert_spki(end_entity)
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !self.policy.allows_spki(&spki) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn build_certified_key(
    local_signer: Arc<dyn ExternalP256Signer>,
) -> Result<Arc<CertifiedKey>, CoreError> {
    let spki = local_signer.spki_der().to_vec();
    validate_p256_spki(&spki)?;
    let cert = build_self_signed_identity_cert(Arc::clone(&local_signer))?;
    let signing_key: Arc<dyn SigningKey> = Arc::new(ExternalRustlsSigningKey {
        signer: local_signer,
        spki,
    });
    Ok(Arc::new(CertifiedKey::new(vec![cert], signing_key)))
}

/// 构造仅启用 TLS 1.3、禁用 0-RTT 与会话恢复、强制固定对端 SPKI 的客户端配置。
pub fn build_client_config(
    local_signer: Arc<dyn ExternalP256Signer>,
    policy: PeerCertPolicy,
) -> Result<Arc<ClientConfig>, CoreError> {
    let local_spki = local_signer.spki_der().to_vec();
    validate_p256_spki(&local_spki)?;
    let provider = Arc::new(default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let certified = build_certified_key(local_signer)?;
    let resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified));

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| CoreError::Unavailable)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier {
            local_spki,
            policy,
            algorithms,
        }))
        .with_client_cert_resolver(resolver);
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

type DynamicSpkiAllowFn = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

struct DynamicClientCertVerifier {
    local_spki: Vec<u8>,
    allow_fn: DynamicSpkiAllowFn,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for DynamicClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DynamicClientCertVerifier(TLS13_ECDSA_P256)")
    }
}

impl ClientCertVerifier for DynamicClientCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let spki = extract_cert_spki(end_entity)
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        // 拒绝与本机相同 SPKI 的自连反射。
        if spki == self.local_spki {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        if !(self.allow_fn)(&spki) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// 构造支持动态客户端 SPKI 策略的服务端 TLS 1.3 配置（用于统一监听端口区分已配对设备与配对模式临时通道）。
pub fn build_dynamic_server_config<F>(
    local_signer: Arc<dyn ExternalP256Signer>,
    allow_spki: F,
) -> Result<Arc<ServerConfig>, CoreError>
where
    F: Fn(&[u8]) -> bool + Send + Sync + 'static,
{
    let local_spki = local_signer.spki_der().to_vec();
    validate_p256_spki(&local_spki)?;
    let provider = Arc::new(default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let certified = build_certified_key(local_signer)?;
    let resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified));

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| CoreError::Unavailable)?
        .with_client_cert_verifier(Arc::new(DynamicClientCertVerifier {
            local_spki,
            allow_fn: Arc::new(allow_spki),
            algorithms,
        }))
        .with_cert_resolver(resolver);
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// 构造仅启用 TLS 1.3、禁用 0-RTT 与会话恢复、强制双向认证客户端证书的服务端配置。
pub fn build_server_config(
    local_signer: Arc<dyn ExternalP256Signer>,
    policy: PeerCertPolicy,
) -> Result<Arc<ServerConfig>, CoreError> {
    let provider = Arc::new(default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let certified = build_certified_key(local_signer)?;
    let resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified));

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| CoreError::Unavailable)?
        .with_client_cert_verifier(Arc::new(PinnedClientCertVerifier { policy, algorithms }))
        .with_cert_resolver(resolver);
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// 从已完成握手的 TLS 1.3 连接导出 RFC 8446 keying material（绝不使用 early exporter）。
pub fn export_tls_secret<C>(
    conn: &rustls::ConnectionCommon<C>,
    label: &[u8],
    context: &[u8],
) -> Result<[u8; 32], CoreError> {
    if conn.is_handshaking() {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let mut output = [0u8; 32];
    conn.export_keying_material(&mut output, label, Some(context))
        .map_err(|_| CoreError::Unavailable)?;
    Ok(output)
}

/// 从双向认证完成的 TLS 1.3 连接自动导出独立会话盐和消息主密钥，避免调用方误传固定盐。
pub fn derive_message_session_from_tls_auto_salt<C>(
    conn: &rustls::ConnectionCommon<C>,
    role: SessionRole,
    version: ProtocolVersion,
    client_id: &DeviceId,
    server_id: &DeviceId,
) -> Result<MessageCryptoSession, CoreError> {
    if client_id == server_id {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let mut salt_ctx = Vec::with_capacity(4 + 32 + 32);
    salt_ctx.extend_from_slice(&version.major.to_be_bytes());
    salt_ctx.extend_from_slice(&version.minor.to_be_bytes());
    salt_ctx.extend_from_slice(client_id.as_bytes());
    salt_ctx.extend_from_slice(server_id.as_bytes());
    let raw_salt = export_tls_secret(conn, TLS_MESSAGE_SALT_EXPORTER_LABEL, &salt_ctx)?;
    let mut session_salt = [0u8; 16];
    session_salt.copy_from_slice(&raw_salt[..16]);
    derive_message_session_from_tls(conn, &session_salt, role, version, client_id, server_id)
}

/// 从双向认证完成的 TLS 1.3 连接直接派生每连接独立的消息层加密上下文。
pub fn derive_message_session_from_tls<C>(
    conn: &rustls::ConnectionCommon<C>,
    session_salt: &[u8; 16],
    role: SessionRole,
    version: ProtocolVersion,
    client_id: &DeviceId,
    server_id: &DeviceId,
) -> Result<MessageCryptoSession, CoreError> {
    if client_id == server_id {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let mut context = Vec::with_capacity(4 + 32 + 32 + 16);
    context.extend_from_slice(&version.major.to_be_bytes());
    context.extend_from_slice(&version.minor.to_be_bytes());
    context.extend_from_slice(client_id.as_bytes());
    context.extend_from_slice(server_id.as_bytes());
    context.extend_from_slice(session_salt);

    let secret = export_tls_secret(conn, TLS_MESSAGE_EXPORTER_LABEL, &context)?;
    MessageCryptoSession::from_exporter_secret(
        &secret,
        session_salt,
        role,
        version,
        client_id,
        server_id,
    )
    .map_err(|_| CoreError::Unavailable)
}

/// 在内存中驱动一次完整的 TLS 1.3 双向握手（供测试与原语原型验证）。
pub fn drive_in_memory_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), Error> {
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        while client.wants_write() {
            client
                .write_tls(&mut buf)
                .map_err(|e| Error::General(e.to_string()))?;
        }
        if !buf.is_empty() {
            let mut slice = buf.as_slice();
            server
                .read_tls(&mut slice)
                .map_err(|e| Error::General(e.to_string()))?;
            server.process_new_packets()?;
        }

        buf.clear();
        while server.wants_write() {
            server
                .write_tls(&mut buf)
                .map_err(|e| Error::General(e.to_string()))?;
        }
        if !buf.is_empty() {
            let mut slice = buf.as_slice();
            client
                .read_tls(&mut slice)
                .map_err(|e| Error::General(e.to_string()))?;
            client.process_new_packets()?;
        }
    }
    Ok(())
}

/// C-ABI 外部签名回调函数类型：同步对 `msg`（长度 `msg_len`）执行 ECDSA-SHA256 签名，
/// 并将 ASN.1 DER 签名写入 `out_sig`（上限 `out_cap`），实际长度写入 `out_len`。返回 0 表示成功。
pub type DropCatExternalSignFn = extern "C" fn(
    context: *mut c_void,
    msg: *const u8,
    msg_len: usize,
    out_sig: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32;

pub(crate) struct CallbackExternalSigner {
    spki: Vec<u8>,
    callback: DropCatExternalSignFn,
    context: usize,
}

impl CallbackExternalSigner {
    pub(crate) fn new(spki: Vec<u8>, callback: DropCatExternalSignFn, context: *mut c_void) -> Self {
        Self {
            spki,
            callback,
            context: context as usize,
        }
    }
}

impl ExternalP256Signer for CallbackExternalSigner {
    fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        // P-256 ASN.1 DER 签名最大 72 字节；预留 128 字节安全裕量。
        let mut sig = vec![0u8; 128];
        let mut sig_len = 0usize;
        let code = (self.callback)(
            self.context as *mut c_void,
            message.as_ptr(),
            message.len(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut sig_len,
        );
        if code != 0 || sig_len == 0 || sig_len > sig.len() {
            return Err(CoreError::Unavailable);
        }
        sig.truncate(sig_len);
        Ok(sig)
    }
}

/// 原型验证入口：验证两把外部 Keychain P-256 长期私钥（不导出私钥）能否完整执行
/// TLS 1.3 双向 SPKI 固定认证、`CertificateVerify`、TLS exporter 导出、消息层 AEAD 双向加解密，
/// 以及冒用公钥拦截。
/// 返回 0 表示全部通过，负数为失败阶段码。
///
/// # Safety
/// 所有输入缓冲区与回调函数在本次同步调用期间必须有效；回调函数不得跨 FFI 展开异常。
#[no_mangle]
pub unsafe extern "C" fn dropcat_tls_prototype_verify_keychain_handshake(
    spki_a: *const u8,
    spki_a_len: usize,
    sign_a: Option<DropCatExternalSignFn>,
    ctx_a: *mut c_void,
    spki_b: *const u8,
    spki_b_len: usize,
    sign_b: Option<DropCatExternalSignFn>,
    ctx_b: *mut c_void,
) -> i32 {
    let (Some(sign_a), Some(sign_b)) = (sign_a, sign_b) else {
        return -1;
    };
    if spki_a.is_null() || spki_b.is_null() {
        return -1;
    }
    let spki_a_bytes = std::slice::from_raw_parts(spki_a, spki_a_len).to_vec();
    let spki_b_bytes = std::slice::from_raw_parts(spki_b, spki_b_len).to_vec();
    let Ok(id_a) = device_id_from_p256_spki(&spki_a_bytes) else {
        return -2;
    };
    let Ok(id_b) = device_id_from_p256_spki(&spki_b_bytes) else {
        return -2;
    };

    let signer_a: Arc<dyn ExternalP256Signer> = Arc::new(CallbackExternalSigner {
        spki: spki_a_bytes.clone(),
        callback: sign_a,
        context: ctx_a as usize,
    });
    let signer_b: Arc<dyn ExternalP256Signer> = Arc::new(CallbackExternalSigner {
        spki: spki_b_bytes.clone(),
        callback: sign_b,
        context: ctx_b as usize,
    });

    // 1. 正向测试：A（客户端）与 B（服务端）互相固定对方 SPKI 并完成双向 TLS 1.3 握手。
    let Ok(client_cfg) = build_client_config(
        Arc::clone(&signer_a),
        PeerCertPolicy::ExactSpki(spki_b_bytes.clone()),
    ) else {
        return -3;
    };
    let Ok(server_cfg) = build_server_config(
        Arc::clone(&signer_b),
        PeerCertPolicy::AllowedSpkis(vec![spki_a_bytes.clone()]),
    ) else {
        return -4;
    };
    let Ok(server_name) = ServerName::try_from("dropcat.local") else {
        return -5;
    };
    let Ok(mut client) = ClientConnection::new(client_cfg, server_name.clone()) else {
        return -5;
    };
    let Ok(mut server) = ServerConnection::new(server_cfg) else {
        return -5;
    };
    if drive_in_memory_handshake(&mut client, &mut server).is_err() {
        return -6;
    }
    let Ok((seen_server_id, _)) = extract_authenticated_peer(client.peer_certificates()) else {
        return -7;
    };
    let Ok((seen_client_id, _)) = extract_authenticated_peer(server.peer_certificates()) else {
        return -7;
    };
    if seen_server_id != id_b || seen_client_id != id_a {
        return -7;
    }

    // 2. 通过 TLS 1.3 双向握手 exporter 派生消息层 AEAD 密钥并完成双向加解密与 TLS 隧道流传输。
    let salt = [0x5a; 16];
    let Ok(mut client_msg) = derive_message_session_from_tls(
        &client,
        &salt,
        SessionRole::Client,
        crate::CRYPTO_PROTOCOL_VERSION,
        &id_a,
        &id_b,
    ) else {
        return -8;
    };
    let Ok(mut server_msg) = derive_message_session_from_tls(
        &server,
        &salt,
        SessionRole::Server,
        crate::CRYPTO_PROTOCOL_VERSION,
        &id_a,
        &id_b,
    ) else {
        return -8;
    };
    let Ok(frame) = client_msg.encrypt(crate::MessageId([0x77; 16]), b"keychain-tls-ping") else {
        return -9;
    };
    // 经 TLS 流写入加密帧，再由服务端解密。
    if client.writer().write_all(&frame.ciphertext).is_err() {
        return -10;
    }
    let mut wire = Vec::new();
    while client.wants_write() {
        if client.write_tls(&mut wire).is_err() {
            return -10;
        }
    }
    let mut slice = wire.as_slice();
    if server.read_tls(&mut slice).is_err() || server.process_new_packets().is_err() {
        return -10;
    }
    let mut received_ct = vec![0u8; frame.ciphertext.len()];
    if server.reader().read_exact(&mut received_ct).is_err() {
        return -10;
    }
    let received_frame = crate::crypto_session::EncryptedMessageFrame {
        seq: frame.seq,
        message_id: frame.message_id,
        ciphertext: received_ct,
    };
    let Ok(plain) = server_msg.decrypt(&received_frame) else {
        return -11;
    };
    if plain != b"keychain-tls-ping" {
        return -11;
    }

    // 3. 负向测试：服务端只允许 B 自己的 SPKI（不含 A），A 连接必须被 TLS 双向认证拒绝。
    let Ok(reject_client_cfg) = build_client_config(
        Arc::clone(&signer_a),
        PeerCertPolicy::ExactSpki(spki_b_bytes.clone()),
    ) else {
        return -12;
    };
    let Ok(reject_server_cfg) = build_server_config(
        Arc::clone(&signer_b),
        PeerCertPolicy::AllowedSpkis(vec![spki_b_bytes]),
    ) else {
        return -12;
    };
    let Ok(mut bad_client) = ClientConnection::new(reject_client_cfg, server_name) else {
        return -12;
    };
    let Ok(mut bad_server) = ServerConnection::new(reject_server_cfg) else {
        return -12;
    };
    if drive_in_memory_handshake(&mut bad_client, &mut bad_server).is_ok() {
        return -13;
    }

    0
}

/// 内存 P-256 长期签名器：供 Windows DPAPI 用户级加密密钥文件等平台受保护存储后端加载使用。
/// 调用方须确保 PKCS#8 原文仅经平台加密存储（如 DPAPI）持久化，并尽快通过 `Zeroizing` 擦除明文缓冲。
pub struct SoftwareP256Signer {
    signing_key: Arc<dyn SigningKey>,
    spki: Vec<u8>,
}

impl SoftwareP256Signer {
    /// 生成全新 P-256 密钥对并返回 `(Zeroizing<PKCS#8 DER>, Arc<SoftwareP256Signer>)`。
    pub fn generate() -> Result<(zeroize::Zeroizing<Vec<u8>>, Arc<Self>), CoreError> {
        let key_pair =
            rcgen::KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| CoreError::Unavailable)?;
        let pkcs8 = zeroize::Zeroizing::new(key_pair.serialized_der().to_vec());
        let signer = Self::from_pkcs8_der(&pkcs8)?;
        Ok((pkcs8, signer))
    }

    /// 从平台受保护存储解密得到的 P-256 PKCS#8 DER 字节构建签名器。
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Arc<Self>, CoreError> {
        let key_pair = rcgen::KeyPair::try_from(pkcs8_der)
            .map_err(|_| CoreError::IdentityVerificationFailed)?;
        let raw = key_pair.public_key_raw();
        if raw.len() != 65 || raw[0] != 0x04 {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let mut spki = Vec::with_capacity(P256_SPKI_LEN);
        spki.extend_from_slice(&P256_SPKI_HEADER);
        spki.extend_from_slice(raw);
        validate_p256_spki(&spki)?;

        let der_copy = zeroize::Zeroizing::new(pkcs8_der.to_vec());
        let signing_key = rustls::crypto::ring::sign::any_supported_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                der_copy.to_vec(),
            )),
        )
        .map_err(|_| CoreError::IdentityVerificationFailed)?;

        Ok(Arc::new(Self { signing_key, spki }))
    }

    pub fn device_id(&self) -> Result<DeviceId, CoreError> {
        device_id_from_p256_spki(&self.spki)
    }
}

impl ExternalP256Signer for SoftwareP256Signer {
    fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let signer = self
            .signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(CoreError::Unavailable)?;
        signer.sign(message).map_err(|_| CoreError::Unavailable)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::MessageId;
    use rcgen::KeyPair as RcgenKeyPair;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    /// 测试专用内存外部签名器（使用 rcgen + rustls::crypto::ring 模拟平台外部 ECDSA-SHA256 DER 签名）。
    pub(crate) struct TestExternalP256Signer {
        signing_key: Arc<dyn SigningKey>,
        spki: Vec<u8>,
    }

    impl TestExternalP256Signer {
        pub(crate) fn generate() -> Arc<Self> {
            let key_pair = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let raw = key_pair.public_key_raw();
            assert_eq!(raw.len(), 65);
            let mut spki = Vec::with_capacity(P256_SPKI_LEN);
            spki.extend_from_slice(&P256_SPKI_HEADER);
            spki.extend_from_slice(raw);
            let signing_key = rustls::crypto::ring::sign::any_supported_type(
                &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialized_der().to_vec())),
            )
            .unwrap();
            Arc::new(Self { signing_key, spki })
        }
    }

    impl ExternalP256Signer for TestExternalP256Signer {
        fn spki_der(&self) -> &[u8] {
            &self.spki
        }

        fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
            let signer = self
                .signing_key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .ok_or(CoreError::Unavailable)?;
            signer.sign(message).map_err(|_| CoreError::Unavailable)
        }
    }

    #[test]
    fn mutual_tls13_with_pinned_spki_and_exporter_message_session() {
        let alice = TestExternalP256Signer::generate();
        let bob = TestExternalP256Signer::generate();
        let alice_id = device_id_from_p256_spki(alice.spki_der()).unwrap();
        let bob_id = device_id_from_p256_spki(bob.spki_der()).unwrap();

        let client_cfg = build_client_config(
            alice.clone(),
            PeerCertPolicy::ExactSpki(bob.spki_der().to_vec()),
        )
        .unwrap();
        let server_cfg = build_server_config(
            bob.clone(),
            PeerCertPolicy::AllowedSpkis(vec![alice.spki_der().to_vec()]),
        )
        .unwrap();

        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("dropcat.local").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        drive_in_memory_handshake(&mut client, &mut server).unwrap();

        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let (peer_seen_by_client, _) =
            extract_authenticated_peer(client.peer_certificates()).unwrap();
        let (peer_seen_by_server, _) =
            extract_authenticated_peer(server.peer_certificates()).unwrap();
        assert_eq!(peer_seen_by_client, bob_id);
        assert_eq!(peer_seen_by_server, alice_id);

        // 同一 TLS 握手两端 exporter 导出一致密钥并支持双向加密通信。
        let salt = [0x42; 16];
        let mut c_msg = derive_message_session_from_tls(
            &client,
            &salt,
            SessionRole::Client,
            crate::CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let mut s_msg = derive_message_session_from_tls(
            &server,
            &salt,
            SessionRole::Server,
            crate::CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let frame = c_msg
            .encrypt(MessageId([1; 16]), b"hello over mTLS")
            .unwrap();
        assert_eq!(s_msg.decrypt(&frame).unwrap(), b"hello over mTLS");

        // 自动盐值导出：每次独立 TLS 1.3 握手自动产出不同盐与密钥，跨连接密文互不可解。
        let mut c_auto = derive_message_session_from_tls_auto_salt(
            &client,
            SessionRole::Client,
            crate::CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let mut s_auto = derive_message_session_from_tls_auto_salt(
            &server,
            SessionRole::Server,
            crate::CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        let auto_frame = c_auto
            .encrypt(MessageId([2; 16]), b"auto-salt-hello")
            .unwrap();
        assert_eq!(s_auto.decrypt(&auto_frame).unwrap(), b"auto-salt-hello");

        let mut client_b = ClientConnection::new(
            build_client_config(
                alice.clone(),
                PeerCertPolicy::ExactSpki(bob.spki_der().to_vec()),
            )
            .unwrap(),
            ServerName::try_from("dropcat.local").unwrap(),
        )
        .unwrap();
        let mut server_b = ServerConnection::new(
            build_server_config(
                bob.clone(),
                PeerCertPolicy::AllowedSpkis(vec![alice.spki_der().to_vec()]),
            )
            .unwrap(),
        )
        .unwrap();
        drive_in_memory_handshake(&mut client_b, &mut server_b).unwrap();
        let mut s_auto_b = derive_message_session_from_tls_auto_salt(
            &server_b,
            SessionRole::Server,
            crate::CRYPTO_PROTOCOL_VERSION,
            &alice_id,
            &bob_id,
        )
        .unwrap();
        assert!(s_auto_b.decrypt(&auto_frame).is_err());
    }

    #[test]
    fn mutual_tls13_rejects_impersonated_server_or_untrusted_client() {
        let alice = TestExternalP256Signer::generate();
        let bob = TestExternalP256Signer::generate();
        let mallory = TestExternalP256Signer::generate();

        // 1. 客户端期望 Bob，但服务端是 Mallory -> 必须拒绝。
        let client_cfg = build_client_config(
            alice.clone(),
            PeerCertPolicy::ExactSpki(bob.spki_der().to_vec()),
        )
        .unwrap();
        let mallory_server = build_server_config(
            mallory.clone(),
            PeerCertPolicy::AllowedSpkis(vec![alice.spki_der().to_vec()]),
        )
        .unwrap();
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("dropcat.local").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(mallory_server).unwrap();
        assert!(drive_in_memory_handshake(&mut client, &mut server).is_err());

        // 2. 服务端只允许 Alice，但客户端是 Mallory -> 必须拒绝。
        let mallory_client =
            build_client_config(mallory, PeerCertPolicy::ExactSpki(bob.spki_der().to_vec()))
                .unwrap();
        let bob_server = build_server_config(
            bob,
            PeerCertPolicy::AllowedSpkis(vec![alice.spki_der().to_vec()]),
        )
        .unwrap();
        let mut client2 = ClientConnection::new(
            mallory_client,
            ServerName::try_from("dropcat.local").unwrap(),
        )
        .unwrap();
        let mut server2 = ServerConnection::new(bob_server).unwrap();
        assert!(drive_in_memory_handshake(&mut client2, &mut server2).is_err());
    }
}
