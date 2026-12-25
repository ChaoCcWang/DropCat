use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType, PKCS_ECDSA_P256_SHA256};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebTlsMode {
    #[default]
    Off,
    CustomPem,
    SelfSigned,
}

impl WebTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::CustomPem => "custom_pem",
            Self::SelfSigned => "self_signed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "off" => Some(Self::Off),
            "custom_pem" => Some(Self::CustomPem),
            "self_signed" => Some(Self::SelfSigned),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SelfSignedCertInfo {
    pub cert_path: String,
    pub key_path: String,
    pub fingerprint_sha256: String,
}

pub fn self_signed_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = data_dir.join("web-tls");
    (dir.join("server.crt"), dir.join("server.key"))
}

/// Generates an independent ECDSA P-256 self-signed certificate exclusively for
/// local Web HTTPS/WSS (`127.0.0.1`, `localhost`, `::1`).
/// Never reuses the DropCat device identity key and never modifies OS trust stores.
pub fn generate_self_signed_cert(data_dir: &Path) -> Result<SelfSignedCertInfo, String> {
    let (cert_path, key_path) = self_signed_paths(data_dir);
    let dir = cert_path
        .parent()
        .ok_or_else(|| "无法解析证书目录。".to_owned())?;
    fs::create_dir_all(dir).map_err(|e| format!("无法创建 Web TLS 证书目录：{e}"))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "DropCat Local Web");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        SanType::DnsName(
            "localhost"
                .try_into()
                .map_err(|_| "无法构造 localhost SAN。".to_owned())?,
        ),
    ];

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("无法生成自签 TLS 私钥：{e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("无法签发本地自签证书：{e}"))?;

    let cert_pem = encode_pem("CERTIFICATE", cert.der().as_ref());
    let key_pem = encode_pem("PRIVATE KEY", &key_pair.serialize_der());
    let fingerprint_sha256 = sha256_colon_hex(cert.der().as_ref());

    fs::write(&cert_path, cert_pem.as_bytes())
        .map_err(|e| format!("无法写入自签证书文件：{e}"))?;
    write_private_key_file(&key_path, key_pem.as_bytes())?;

    Ok(SelfSignedCertInfo {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        fingerprint_sha256,
    })
}

pub fn load_cert_fingerprint(cert_path: &Path) -> Option<String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let leaf = certs.first()?;
    Some(sha256_colon_hex(leaf.as_ref()))
}

/// Validates a PEM certificate chain and private key, returning a rustls ServerConfig
/// and leaf certificate SHA-256 fingerprint.
pub fn validate_custom_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<ServerConfig>, String), String> {
    if !cert_path.is_file() {
        return Err(format!("找不到 TLS 证书文件：{}", cert_path.display()));
    }
    if !key_path.is_file() {
        return Err(format!("找不到 TLS 私钥文件：{}", key_path.display()));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("无法读取 PEM 证书文件：{e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("PEM 证书格式无效：{e}"))?;
    if certs.is_empty() {
        return Err("PEM 证书文件中不包含任何有效证书。".into());
    }
    validate_leaf_certificate(certs[0].as_ref())?;
    let fingerprint = sha256_colon_hex(certs[0].as_ref());

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("无法读取或解析 PEM 私钥文件：{e}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("无法初始化 TLS 协议配置：{e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS 证书与私钥不匹配或无效：{e}"))?;
    Ok((Arc::new(config), fingerprint))
}

fn validate_leaf_certificate(der: &[u8]) -> Result<(), String> {
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(der)
        .map_err(|_| "无法解析 X.509 证书内容。".to_owned())?;
    if !parsed.validity().is_valid() {
        return Err("TLS 证书尚未生效或已过期。".into());
    }
    let has_loopback_san = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value.general_names.iter().any(|name| match name {
                GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case("localhost"),
                GeneralName::IPAddress(bytes) => {
                    *bytes == [127, 0, 0, 1]
                        || *bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                }
                _ => false,
            })
        })
        .unwrap_or(false);
    if !has_loopback_san {
        return Err("TLS 证书的 SAN 必须覆盖 127.0.0.1 或 localhost。".into());
    }
    Ok(())
}

fn write_private_key_file(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("无法创建自签私钥文件：{e}"))?;
        file.write_all(data)
            .map_err(|e| format!("无法写入自签私钥文件：{e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data).map_err(|e| format!("无法写入自签私钥文件：{e}"))?;
    }
    Ok(())
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn sha256_colon_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 3);
    for (idx, b) in digest.iter().enumerate() {
        use std::fmt::Write as _;
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}
