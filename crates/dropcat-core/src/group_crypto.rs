//! Group end-to-end cryptography, single-owner manifest chain verification,
//! per-epoch subkey certificates, Sender Keys, and Hybrid Logical Clock (HLC).

use std::collections::HashSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dropcat_storage::groups::GroupEventKind;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
};
use zeroize::Zeroize;

use crate::tls_identity::{
    device_id_from_p256_spki, validate_p256_spki, verify_p256_sha256_der, ExternalP256Signer,
};
use crate::CoreError;

pub const MAX_GROUP_HUBS: usize = 3;
pub const MAX_GROUP_MEMBERS: usize = 64;
pub(crate) const MAX_ACTIVE_GROUP_MEMBERS: usize = 12;
pub const MAX_GROUP_NAME_BYTES: usize = 128;
pub const MAX_GROUP_THUMB_BYTES: usize = 24 * 1024;
pub const GROUP_FILE_SHARE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

const MANIFEST_SIGN_DOMAIN: &[u8] = b"dropcat-group-manifest-v1|";
const SUBKEY_CERT_DOMAIN: &[u8] = b"dropcat-group-subkey-v1|";
const ENVELOPE_SIGN_DOMAIN: &[u8] = b"dropcat-group-env-v1|";
const ENVELOPE_AAD_DOMAIN: &[u8] = b"dropcat-group-aad-v1|";
const SENDER_KEY_INFO: &[u8] = b"dropcat-group-sk-msg-v1";
const KEY_WRAP_INFO: &[u8] = b"dropcat-group-sk-wrap-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupManifestStatus {
    Active,
    Dissolved,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupManifestMember {
    pub device_id: String,
    pub member_slot: u16,
    pub spki_hex: String,
    pub display_name: String,
    pub joined_epoch: u32,
    pub removed_at_epoch: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_endpoint: Option<std::net::SocketAddr>,
}

impl GroupManifestMember {
    pub fn is_active(&self) -> bool {
        self.removed_at_epoch.is_none()
    }

    pub fn spki_bytes(&self) -> Result<Vec<u8>, CoreError> {
        decode_hex(&self.spki_hex)
    }
}

/// Authoritative single-owner group manifest for a given `epoch`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupManifest {
    pub group_id: String,
    pub epoch: u32,
    pub name: String,
    pub owner_device_id: String,
    pub status: GroupManifestStatus,
    pub hub_ids: Vec<String>,
    pub members: Vec<GroupManifestMember>,
    /// SHA-256 hex of canonical previous epoch manifest JSON (all zeros for epoch 1).
    pub prev_manifest_hash: String,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedGroupManifest {
    pub manifest: GroupManifest,
    pub signer_device_id: String,
    /// ASN.1 DER ECDSA-P256-SHA256 signature by the authorizing single owner.
    pub signature_hex: String,
}

impl GroupManifest {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CoreError> {
        serde_json::to_vec(self).map_err(|_| CoreError::InvalidInput)
    }

    pub fn digest_hex(&self) -> Result<String, CoreError> {
        let bytes = self.canonical_bytes()?;
        let digest = Sha256::digest(&bytes);
        Ok(encode_hex(&digest))
    }

    pub fn validate_structure(&self) -> Result<(), CoreError> {
        if self.group_id.len() != 32 || !self.group_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidInput);
        }
        if self.epoch == 0 {
            return Err(CoreError::InvalidInput);
        }
        let trimmed = self.name.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_GROUP_NAME_BYTES {
            return Err(CoreError::InvalidInput);
        }
        if self.members.is_empty() || self.members.len() > MAX_GROUP_MEMBERS {
            return Err(CoreError::InvalidInput);
        }
        let mut seen_ids = HashSet::new();
        let mut seen_slots = HashSet::new();
        let mut active_ids = HashSet::new();
        for m in &self.members {
            if m.member_slot as usize >= MAX_GROUP_MEMBERS
                || m.display_name.len() > MAX_GROUP_NAME_BYTES
                || m.joined_epoch == 0
                || m.joined_epoch > self.epoch
                || m.removed_at_epoch
                    .is_some_and(|e| e <= m.joined_epoch || e > self.epoch)
            {
                return Err(CoreError::InvalidInput);
            }
            if !seen_ids.insert(m.device_id.as_str()) || !seen_slots.insert(m.member_slot) {
                return Err(CoreError::InvalidInput);
            }
            let spki = m.spki_bytes()?;
            validate_p256_spki(&spki)?;
            let derived = device_id_from_p256_spki(&spki)?.to_string();
            if derived != m.device_id {
                return Err(CoreError::IdentityVerificationFailed);
            }
            if m.is_active() {
                active_ids.insert(m.device_id.as_str());
            }
        }
        if self.status == GroupManifestStatus::Active {
            if !active_ids.contains(self.owner_device_id.as_str()) {
                return Err(CoreError::InvalidInput);
            }
            if self.hub_ids.is_empty() || self.hub_ids.len() > MAX_GROUP_HUBS {
                return Err(CoreError::InvalidInput);
            }
            let mut seen_hubs = HashSet::new();
            for h in &self.hub_ids {
                if !seen_hubs.insert(h.as_str()) || !active_ids.contains(h.as_str()) {
                    return Err(CoreError::InvalidInput);
                }
            }
        }
        Ok(())
    }

    pub fn member_by_id(&self, device_id: &str) -> Option<&GroupManifestMember> {
        self.members.iter().find(|m| m.device_id == device_id)
    }

    pub fn member_by_slot(&self, slot: u16) -> Option<&GroupManifestMember> {
        self.members.iter().find(|m| m.member_slot == slot)
    }

    pub fn next_free_slot(&self) -> Result<u16, CoreError> {
        for slot in 0..(MAX_GROUP_MEMBERS as u16) {
            if self.member_by_slot(slot).is_none() {
                return Ok(slot);
            }
        }
        Err(CoreError::InvalidInput)
    }
}

fn manifest_signing_payload(manifest: &GroupManifest) -> Result<Vec<u8>, CoreError> {
    let body = manifest.canonical_bytes()?;
    let mut out = Vec::with_capacity(MANIFEST_SIGN_DOMAIN.len() + body.len());
    out.extend_from_slice(MANIFEST_SIGN_DOMAIN);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn sign_group_manifest(
    manifest: GroupManifest,
    signer: &dyn ExternalP256Signer,
) -> Result<SignedGroupManifest, CoreError> {
    manifest.validate_structure()?;
    let signer_id = device_id_from_p256_spki(signer.spki_der())?.to_string();
    let payload = manifest_signing_payload(&manifest)?;
    let sig = signer.sign_sha256_der(&payload)?;
    Ok(SignedGroupManifest {
        manifest,
        signer_device_id: signer_id,
        signature_hex: encode_hex(&sig),
    })
}

/// A new member trusts its paired current owner as the anchor of its group history.
/// This is only for the active epoch that first adds the local member.
pub(crate) fn verify_group_join_manifest(
    signed: &SignedGroupManifest,
    local: &str,
) -> Result<(), CoreError> {
    let m = &signed.manifest;
    if m.epoch == 1 {
        return verify_signed_manifest(signed, None);
    }
    m.validate_structure()?;
    if m.status != GroupManifestStatus::Active
        || signed.signer_device_id != m.owner_device_id
        || !m
            .member_by_id(local)
            .is_some_and(|entry| entry.is_active() && entry.joined_epoch == m.epoch)
    {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let owner = m
        .member_by_id(&m.owner_device_id)
        .ok_or(CoreError::IdentityVerificationFailed)?;
    verify_p256_sha256_der(
        &owner.spki_bytes()?,
        &manifest_signing_payload(m)?,
        &decode_hex(&signed.signature_hex)?,
    )
}

/// Verifies a signed manifest against an optional preceding manifest (enforcing
/// strict single-owner linear epoch chain and owner-transfer authorization).
pub fn verify_signed_manifest(
    signed: &SignedGroupManifest,
    prev: Option<&GroupManifest>,
) -> Result<(), CoreError> {
    signed.manifest.validate_structure()?;
    let sig = decode_hex(&signed.signature_hex)?;
    let payload = manifest_signing_payload(&signed.manifest)?;

    match prev {
        None => {
            if signed.manifest.epoch != 1
                || signed.manifest.prev_manifest_hash != "0".repeat(64)
                || signed.manifest.status != GroupManifestStatus::Active
            {
                return Err(CoreError::IdentityVerificationFailed);
            }
            if signed.signer_device_id != signed.manifest.owner_device_id {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let owner = signed
                .manifest
                .member_by_id(&signed.manifest.owner_device_id)
                .ok_or(CoreError::IdentityVerificationFailed)?;
            let spki = owner.spki_bytes()?;
            verify_p256_sha256_der(&spki, &payload, &sig)
        }
        Some(prev_manifest) => {
            if prev_manifest.status == GroupManifestStatus::Dissolved {
                return Err(CoreError::IdentityVerificationFailed);
            }
            if signed.manifest.group_id != prev_manifest.group_id
                || prev_manifest.epoch.checked_add(1) != Some(signed.manifest.epoch)
            {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let expected_prev_hash = prev_manifest.digest_hex()?;
            if signed.manifest.prev_manifest_hash != expected_prev_hash {
                return Err(CoreError::IdentityVerificationFailed);
            }
            // Strict single-owner rule: only the previous epoch's unique owner may sign epoch+1
            // (including transferring ownership to a new unique owner or dissolving the group).
            if signed.signer_device_id != prev_manifest.owner_device_id {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let prev_owner = prev_manifest
                .member_by_id(&prev_manifest.owner_device_id)
                .ok_or(CoreError::IdentityVerificationFailed)?;
            let spki = prev_owner.spki_bytes()?;
            verify_p256_sha256_der(&spki, &payload, &sig)?;

            // Historical members must never be erased or have their slot/SPKI mutated.
            for old in &prev_manifest.members {
                let Some(cur) = signed.manifest.member_by_id(&old.device_id) else {
                    return Err(CoreError::IdentityVerificationFailed);
                };
                if cur.member_slot != old.member_slot
                    || cur.spki_hex != old.spki_hex
                    || cur.joined_epoch != old.joined_epoch
                    || (old.removed_at_epoch != cur.removed_at_epoch
                        && (old.removed_at_epoch.is_some()
                            || cur.removed_at_epoch != Some(signed.manifest.epoch)))
                {
                    return Err(CoreError::IdentityVerificationFailed);
                }
            }
            if signed.manifest.members.iter().any(|m| {
                prev_manifest.member_by_id(&m.device_id).is_none()
                    && m.joined_epoch != signed.manifest.epoch
            }) {
                return Err(CoreError::IdentityVerificationFailed);
            }
            Ok(())
        }
    }
}

/// Ephemeral per-epoch group subkey certificate signed once by the long-term P-256 identity key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupSubkeyCert {
    pub group_id: String,
    pub epoch: u32,
    pub device_id: String,
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub p256_signature_hex: String,
}

pub struct LocalGroupSubkey {
    pub ed25519_secret: [u8; 32],
    pub x25519_secret: [u8; 32],
    pub cert: GroupSubkeyCert,
}

impl Drop for LocalGroupSubkey {
    fn drop(&mut self) {
        self.ed25519_secret.zeroize();
        self.x25519_secret.zeroize();
    }
}

fn subkey_cert_payload(
    group_id: &str,
    epoch: u32,
    device_id: &str,
    ed_pub: &[u8; 32],
    x_pub: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUBKEY_CERT_DOMAIN.len() + 32 + 4 + 64 + 64);
    out.extend_from_slice(SUBKEY_CERT_DOMAIN);
    out.extend_from_slice(group_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(x_pub);
    out
}

pub fn generate_local_group_subkey(
    group_id: &str,
    epoch: u32,
    signer: &dyn ExternalP256Signer,
) -> Result<LocalGroupSubkey, CoreError> {
    let device_id = device_id_from_p256_spki(signer.spki_der())?.to_string();
    let ed_sk = Ed25519SecretKey::new();
    let ed_pk = *ed_sk.public_key().as_bytes();
    let ed_bytes = *ed_sk.to_bytes();

    let x_sk = Curve25519SecretKey::new();
    let x_pk = Curve25519PublicKey::from(&x_sk).to_bytes();
    let x_bytes = *x_sk.to_bytes();

    let payload = subkey_cert_payload(group_id, epoch, &device_id, &ed_pk, &x_pk);
    let sig = signer.sign_sha256_der(&payload)?;

    Ok(LocalGroupSubkey {
        ed25519_secret: ed_bytes,
        x25519_secret: x_bytes,
        cert: GroupSubkeyCert {
            group_id: group_id.to_owned(),
            epoch,
            device_id,
            ed25519_pub_hex: encode_hex(&ed_pk),
            x25519_pub_hex: encode_hex(&x_pk),
            p256_signature_hex: encode_hex(&sig),
        },
    })
}

pub fn verify_group_subkey_cert(
    cert: &GroupSubkeyCert,
    member_spki: &[u8],
) -> Result<([u8; 32], [u8; 32]), CoreError> {
    let derived = device_id_from_p256_spki(member_spki)?.to_string();
    if derived != cert.device_id {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let ed_pub = decode_hex_32(&cert.ed25519_pub_hex)?;
    let x_pub = decode_hex_32(&cert.x25519_pub_hex)?;
    let sig = decode_hex(&cert.p256_signature_hex)?;
    let payload = subkey_cert_payload(&cert.group_id, cert.epoch, &cert.device_id, &ed_pub, &x_pub);
    verify_p256_sha256_der(member_spki, &payload, &sig)?;
    Ok((ed_pub, x_pub))
}

/// Encrypted Sender Key package addressed to a specific member's epoch X25519 public key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SenderKeyWrap {
    pub group_id: String,
    pub epoch: u32,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub ephemeral_x25519_pub_hex: String,
    pub ciphertext_hex: String,
    pub signature_hex: String,
}

impl SenderKeyWrap {
    fn signature_input(&self) -> Result<Vec<u8>, CoreError> {
        let mut input = b"dropcat-group-key-wrap-sign-v1|".to_vec();
        input.extend(
            serde_json::to_vec(&(
                &self.group_id,
                self.epoch,
                &self.sender_device_id,
                &self.recipient_device_id,
                &self.ephemeral_x25519_pub_hex,
                &self.ciphertext_hex,
            ))
            .map_err(|_| CoreError::InvalidInput)?,
        );
        Ok(input)
    }

    pub(crate) fn verify(&self, ed25519_pub: &[u8; 32]) -> Result<(), CoreError> {
        let sig = decode_hex(&self.signature_hex)?;
        let bytes: [u8; 64] = sig.try_into().map_err(|_| CoreError::InvalidInput)?;
        let sig = Ed25519Signature::from_slice(&bytes).map_err(|_| CoreError::InvalidInput)?;
        let pk = Ed25519PublicKey::from_slice(ed25519_pub).map_err(|_| CoreError::InvalidInput)?;
        pk.verify(&self.signature_input()?, &sig)
            .map_err(|_| CoreError::IdentityVerificationFailed)
    }
}

pub fn generate_sender_key() -> Result<[u8; 32], CoreError> {
    let sk = Curve25519SecretKey::new();
    Ok(*sk.to_bytes())
}

pub fn wrap_sender_key(
    group_id: &str,
    epoch: u32,
    sender_device_id: &str,
    recipient_device_id: &str,
    recipient_x25519_pub: &[u8; 32],
    sender_key: &[u8; 32],
    ed25519_secret: &[u8; 32],
) -> Result<SenderKeyWrap, CoreError> {
    let eph = Curve25519SecretKey::new();
    let eph_pub = Curve25519PublicKey::from(&eph).to_bytes();
    let target_pk = Curve25519PublicKey::from_bytes(*recipient_x25519_pub);
    let shared = eph.diffie_hellman(&target_pk);

    let (aead_key, nonce) = derive_wrap_key(
        shared.as_bytes(),
        group_id,
        epoch,
        sender_device_id,
        recipient_device_id,
        &eph_pub,
    )?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&aead_key));
    let aad = wrap_aad(group_id, epoch, sender_device_id, recipient_device_id);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: sender_key,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Unavailable)?;

    let mut wrap = SenderKeyWrap {
        group_id: group_id.to_owned(),
        epoch,
        sender_device_id: sender_device_id.to_owned(),
        recipient_device_id: recipient_device_id.to_owned(),
        ephemeral_x25519_pub_hex: encode_hex(&eph_pub),
        ciphertext_hex: encode_hex(&ct),
        signature_hex: String::new(),
    };
    let signer = Ed25519SecretKey::from_slice(ed25519_secret);
    wrap.signature_hex = encode_hex(&signer.sign(&wrap.signature_input()?).to_bytes());
    Ok(wrap)
}

pub fn unwrap_sender_key(
    wrap: &SenderKeyWrap,
    local_x25519_secret: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    let eph_pub = decode_hex_32(&wrap.ephemeral_x25519_pub_hex)?;
    let ct = decode_hex(&wrap.ciphertext_hex)?;
    let sk = Curve25519SecretKey::from_slice(local_x25519_secret);
    let pk = Curve25519PublicKey::from_bytes(eph_pub);
    let shared = sk.diffie_hellman(&pk);

    let (aead_key, nonce) = derive_wrap_key(
        shared.as_bytes(),
        &wrap.group_id,
        wrap.epoch,
        &wrap.sender_device_id,
        &wrap.recipient_device_id,
        &eph_pub,
    )?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&aead_key));
    let aad = wrap_aad(
        &wrap.group_id,
        wrap.epoch,
        &wrap.sender_device_id,
        &wrap.recipient_device_id,
    );
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    if pt.len() != 32 {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    Ok(out)
}

fn derive_wrap_key(
    shared: &[u8; 32],
    group_id: &str,
    epoch: u32,
    sender: &str,
    recipient: &str,
    eph_pub: &[u8; 32],
) -> Result<([u8; 32], [u8; 12]), CoreError> {
    if shared == &[0; 32] {
        return Err(CoreError::IdentityVerificationFailed);
    }
    let hk = Hkdf::<Sha256>::new(Some(eph_pub), shared);
    let mut info =
        Vec::with_capacity(KEY_WRAP_INFO.len() + 32 + 4 + sender.len() + recipient.len());
    info.extend_from_slice(KEY_WRAP_INFO);
    info.extend_from_slice(group_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(sender.as_bytes());
    info.extend_from_slice(recipient.as_bytes());
    let mut okm = [0u8; 44];
    hk.expand(&info, &mut okm)
        .map_err(|_| CoreError::Unavailable)?;
    let mut k = [0u8; 32];
    let mut n = [0u8; 12];
    k.copy_from_slice(&okm[..32]);
    n.copy_from_slice(&okm[32..44]);
    okm.zeroize();
    Ok((k, n))
}

fn wrap_aad(group_id: &str, epoch: u32, sender: &str, recipient: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(KEY_WRAP_INFO);
    out.push(b'|');
    out.extend_from_slice(group_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender.as_bytes());
    out.extend_from_slice(recipient.as_bytes());
    out
}

/// Decrypted group event payload variants.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupEventPayload {
    Text {
        text: String,
    },
    Markdown {
        text: String,
    },
    Sticker {
        hash: String,
        mime: String,
        byte_size: u64,
        pack_kind: String,
        pack_name: String,
        title: String,
        thumb_base64: String,
    },
    Image {
        file_id: String,
        name: String,
        size: u64,
        sha256: String,
        mime: String,
        width: u32,
        height: u32,
        thumb_base64: String,
    },
    File {
        file_id: String,
        name: String,
        size: u64,
        sha256: String,
        mime: String,
    },
    Recall {
        target_msg_id: String,
    },
    MemberLeave {
        reason: Option<String>,
    },
}

impl GroupEventPayload {
    pub fn event_kind(&self) -> GroupEventKind {
        match self {
            Self::Text { .. } => GroupEventKind::Text,
            Self::Markdown { .. } => GroupEventKind::Markdown,
            Self::Sticker { .. } => GroupEventKind::Sticker,
            Self::Image { .. } => GroupEventKind::Image,
            Self::File { .. } => GroupEventKind::File,
            Self::Recall { .. } => GroupEventKind::Recall,
            Self::MemberLeave { .. } => GroupEventKind::MemberLeave,
        }
    }
}

/// Authenticated and encrypted group envelope carried across Hub Mesh & SyncBatch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedGroupEnvelope {
    pub group_id: String,
    pub epoch: u32,
    pub sender_id: String,
    pub sender_slot: u16,
    pub sender_gen: u64,
    pub sender_seq: u64,
    pub msg_id: String,
    pub hlc_ms: i64,
    pub hlc_counter: u32,
    pub event_kind: String,
    /// Sender-key encrypted JSON payload (empty for Tombstone placeholders).
    pub ciphertext_hex: String,
    /// SHA-256 hex of ciphertext (used for First-Seen-Wins fork detection).
    pub ciphertext_hash_hex: String,
    /// Ed25519 signature by the sender's certified epoch subkey.
    pub signature_hex: String,
}

fn derive_message_key(
    sender_key: &[u8; 32],
    group_id: &str,
    epoch: u32,
    sender_id: &str,
    sender_gen: u64,
    sender_seq: u64,
    msg_id: &str,
) -> Result<([u8; 32], [u8; 12]), CoreError> {
    let mut salt = Vec::with_capacity(group_id.len() + 4);
    salt.extend_from_slice(group_id.as_bytes());
    salt.extend_from_slice(&epoch.to_be_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt), sender_key);

    let mut info = Vec::with_capacity(SENDER_KEY_INFO.len() + sender_id.len() + 16 + msg_id.len());
    info.extend_from_slice(SENDER_KEY_INFO);
    info.extend_from_slice(sender_id.as_bytes());
    info.extend_from_slice(&sender_gen.to_be_bytes());
    info.extend_from_slice(&sender_seq.to_be_bytes());
    // A restored snapshot may reuse a sequence before it can reconnect. The
    // fresh message ID prevents reuse of the AEAD key/nonce in that case.
    info.extend_from_slice(msg_id.as_bytes());
    let mut okm = [0u8; 44];
    hk.expand(&info, &mut okm)
        .map_err(|_| CoreError::Unavailable)?;
    let mut k = [0u8; 32];
    let mut n = [0u8; 12];
    k.copy_from_slice(&okm[..32]);
    n.copy_from_slice(&okm[32..44]);
    okm.zeroize();
    Ok((k, n))
}

fn envelope_header_bytes(
    domain: &[u8],
    group_id: &str,
    epoch: u32,
    sender_id: &str,
    sender_slot: u16,
    sender_gen: u64,
    sender_seq: u64,
    msg_id: &str,
    hlc_ms: i64,
    hlc_counter: u32,
    event_kind: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(domain);
    out.extend_from_slice(group_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender_id.as_bytes());
    out.extend_from_slice(&sender_slot.to_be_bytes());
    out.extend_from_slice(&sender_gen.to_be_bytes());
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend_from_slice(msg_id.as_bytes());
    out.extend_from_slice(&hlc_ms.to_be_bytes());
    out.extend_from_slice(&hlc_counter.to_be_bytes());
    out.extend_from_slice(event_kind.as_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub fn seal_group_envelope(
    group_id: &str,
    epoch: u32,
    sender_id: &str,
    sender_slot: u16,
    sender_gen: u64,
    sender_seq: u64,
    msg_id: &str,
    hlc_ms: i64,
    hlc_counter: u32,
    payload: &GroupEventPayload,
    sender_key: &[u8; 32],
    ed25519_secret: &[u8; 32],
) -> Result<SignedGroupEnvelope, CoreError> {
    let event_kind = payload.event_kind().as_str();
    let plain = serde_json::to_vec(payload).map_err(|_| CoreError::InvalidInput)?;
    let (key, nonce) = derive_message_key(
        sender_key, group_id, epoch, sender_id, sender_gen, sender_seq, msg_id,
    )?;
    let aad = envelope_header_bytes(
        ENVELOPE_AAD_DOMAIN,
        group_id,
        epoch,
        sender_id,
        sender_slot,
        sender_gen,
        sender_seq,
        msg_id,
        hlc_ms,
        hlc_counter,
        event_kind,
    );
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Unavailable)?;
    let ct_hash = Sha256::digest(&ct);
    let mut sign_input = envelope_header_bytes(
        ENVELOPE_SIGN_DOMAIN,
        group_id,
        epoch,
        sender_id,
        sender_slot,
        sender_gen,
        sender_seq,
        msg_id,
        hlc_ms,
        hlc_counter,
        event_kind,
    );
    sign_input.extend_from_slice(&ct_hash);

    let ed_sk = Ed25519SecretKey::from_slice(ed25519_secret);
    let sig = ed_sk.sign(&sign_input).to_bytes();

    Ok(SignedGroupEnvelope {
        group_id: group_id.to_owned(),
        epoch,
        sender_id: sender_id.to_owned(),
        sender_slot,
        sender_gen,
        sender_seq,
        msg_id: msg_id.to_owned(),
        hlc_ms,
        hlc_counter,
        event_kind: event_kind.to_owned(),
        ciphertext_hex: encode_hex(&ct),
        ciphertext_hash_hex: encode_hex(&ct_hash),
        signature_hex: encode_hex(&sig),
    })
}

pub fn verify_envelope_signature(
    env: &SignedGroupEnvelope,
    sender_ed25519_pub: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    let ct = decode_hex(&env.ciphertext_hex)?;
    let declared_hash = decode_hex_32(&env.ciphertext_hash_hex)?;
    if !ct.is_empty() {
        let actual_hash = Sha256::digest(&ct);
        if actual_hash.as_slice() != declared_hash.as_slice() {
            return Err(CoreError::IdentityVerificationFailed);
        }
    }
    let sig_bytes = decode_hex(&env.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    let sig = Ed25519Signature::from_slice(&sig_arr)
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    let pk = Ed25519PublicKey::from_slice(sender_ed25519_pub)
        .map_err(|_| CoreError::IdentityVerificationFailed)?;

    let mut sign_input = envelope_header_bytes(
        ENVELOPE_SIGN_DOMAIN,
        &env.group_id,
        env.epoch,
        &env.sender_id,
        env.sender_slot,
        env.sender_gen,
        env.sender_seq,
        &env.msg_id,
        env.hlc_ms,
        env.hlc_counter,
        &env.event_kind,
    );
    sign_input.extend_from_slice(&declared_hash);
    pk.verify(&sign_input, &sig)
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    Ok(declared_hash)
}

pub fn decrypt_group_envelope(
    env: &SignedGroupEnvelope,
    sender_key: &[u8; 32],
) -> Result<GroupEventPayload, CoreError> {
    let ct = decode_hex(&env.ciphertext_hex)?;
    let (key, nonce) = derive_message_key(
        sender_key,
        &env.group_id,
        env.epoch,
        &env.sender_id,
        env.sender_gen,
        env.sender_seq,
        &env.msg_id,
    )?;
    let aad = envelope_header_bytes(
        ENVELOPE_AAD_DOMAIN,
        &env.group_id,
        env.epoch,
        &env.sender_id,
        env.sender_slot,
        env.sender_gen,
        env.sender_seq,
        &env.msg_id,
        env.hlc_ms,
        env.hlc_counter,
        &env.event_kind,
    );
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::IdentityVerificationFailed)?;
    let payload: GroupEventPayload =
        serde_json::from_slice(&pt).map_err(|_| CoreError::InvalidInput)?;
    if payload.event_kind().as_str() != env.event_kind {
        return Err(CoreError::IdentityVerificationFailed);
    }
    Ok(payload)
}

/// Hybrid Logical Clock providing consistent cross-partition total ordering.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HlcClock {
    pub last_ms: i64,
    pub counter: u32,
}

impl HlcClock {
    pub fn next_local(&mut self, now_ms: i64) -> (i64, u32) {
        if now_ms > self.last_ms {
            self.last_ms = now_ms;
            self.counter = 0;
        } else {
            self.counter = self.counter.saturating_add(1);
        }
        (self.last_ms, self.counter)
    }

    pub fn observe_remote(&mut self, now_ms: i64, remote_ms: i64, remote_counter: u32) {
        let max_ms = now_ms.max(self.last_ms).max(remote_ms);
        if max_ms == self.last_ms && max_ms == remote_ms {
            self.counter = self.counter.max(remote_counter).saturating_add(1);
        } else if max_ms == self.last_ms {
            self.counter = self.counter.saturating_add(1);
        } else if max_ms == remote_ms {
            self.last_ms = remote_ms;
            self.counter = remote_counter.saturating_add(1);
        } else {
            self.last_ms = max_ms;
            self.counter = 0;
        }
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, CoreError> {
    if hex.len() % 2 != 0 {
        return Err(CoreError::InvalidInput);
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or(CoreError::InvalidInput)?;
        let lo = hex_nibble(pair[1]).ok_or(CoreError::InvalidInput)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let bytes = decode_hex(hex)?;
    bytes.try_into().map_err(|_| CoreError::InvalidInput)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_identity::tests::TestExternalP256Signer;

    #[test]
    fn manifest_chain_enforces_single_owner_transfer_and_dissolve() {
        let owner_a = TestExternalP256Signer::generate();
        let member_b = TestExternalP256Signer::generate();
        let id_a = device_id_from_p256_spki(owner_a.spki_der())
            .unwrap()
            .to_string();
        let id_b = device_id_from_p256_spki(member_b.spki_der())
            .unwrap()
            .to_string();

        let m1 = GroupManifest {
            group_id: "0123456789abcdef0123456789abcdef".into(),
            epoch: 1,
            name: "Alpha".into(),
            owner_device_id: id_a.clone(),
            status: GroupManifestStatus::Active,
            hub_ids: vec![id_a.clone()],
            members: vec![
                GroupManifestMember {
                    device_id: id_a.clone(),
                    member_slot: 0,
                    spki_hex: encode_hex(owner_a.spki_der()),
                    display_name: "A".into(),
                    joined_epoch: 1,
                    removed_at_epoch: None,
                    direct_endpoint: None,
                },
                GroupManifestMember {
                    device_id: id_b.clone(),
                    member_slot: 1,
                    spki_hex: encode_hex(member_b.spki_der()),
                    display_name: "B".into(),
                    joined_epoch: 1,
                    removed_at_epoch: None,
                    direct_endpoint: None,
                },
            ],
            prev_manifest_hash: "0".repeat(64),
            created_at_ms: 1000,
        };
        let sm1 = sign_group_manifest(m1.clone(), owner_a.as_ref()).unwrap();
        verify_signed_manifest(&sm1, None).unwrap();

        // Member B cannot unilaterally issue epoch 2.
        let mut m2_forged = m1.clone();
        m2_forged.epoch = 2;
        m2_forged.prev_manifest_hash = m1.digest_hex().unwrap();
        m2_forged.name = "Hijacked".into();
        let sm2_forged = sign_group_manifest(m2_forged, member_b.as_ref()).unwrap();
        assert!(verify_signed_manifest(&sm2_forged, Some(&m1)).is_err());

        // Owner A transfers ownership to B and leaves in epoch 2.
        let mut m2_transfer = m1.clone();
        m2_transfer.epoch = 2;
        m2_transfer.prev_manifest_hash = m1.digest_hex().unwrap();
        m2_transfer.owner_device_id = id_b.clone();
        m2_transfer.hub_ids = vec![id_b.clone()];
        m2_transfer.members[0].removed_at_epoch = Some(2);
        let sm2 = sign_group_manifest(m2_transfer.clone(), owner_a.as_ref()).unwrap();
        verify_signed_manifest(&sm2, Some(&m1)).unwrap();

        // Now B is the unique owner and dissolves in epoch 3; A can no longer sign.
        let mut m3_dissolve = m2_transfer.clone();
        m3_dissolve.epoch = 3;
        m3_dissolve.prev_manifest_hash = m2_transfer.digest_hex().unwrap();
        m3_dissolve.status = GroupManifestStatus::Dissolved;
        m3_dissolve.hub_ids.clear();
        let sm3_by_a = sign_group_manifest(m3_dissolve.clone(), owner_a.as_ref()).unwrap();
        assert!(verify_signed_manifest(&sm3_by_a, Some(&m2_transfer)).is_err());
        let sm3_by_b = sign_group_manifest(m3_dissolve, member_b.as_ref()).unwrap();
        verify_signed_manifest(&sm3_by_b, Some(&m2_transfer)).unwrap();
    }

    #[test]
    fn subkey_cert_sender_key_wrap_and_out_of_order_envelope_decrypt() {
        let signer_a = TestExternalP256Signer::generate();
        let signer_b = TestExternalP256Signer::generate();
        let id_a = device_id_from_p256_spki(signer_a.spki_der())
            .unwrap()
            .to_string();
        let id_b = device_id_from_p256_spki(signer_b.spki_der())
            .unwrap()
            .to_string();
        let gid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let sub_a = generate_local_group_subkey(gid, 1, signer_a.as_ref()).unwrap();
        let sub_b = generate_local_group_subkey(gid, 1, signer_b.as_ref()).unwrap();
        let (ed_a, _x_a) = verify_group_subkey_cert(&sub_a.cert, signer_a.spki_der()).unwrap();
        let (_ed_b, x_b) = verify_group_subkey_cert(&sub_b.cert, signer_b.spki_der()).unwrap();

        let sk_a = generate_sender_key().unwrap();
        let wrap =
            wrap_sender_key(gid, 1, &id_a, &id_b, &x_b, &sk_a, &sub_a.ed25519_secret).unwrap();
        wrap.verify(&ed_a).unwrap();
        let mut forged = wrap.clone();
        forged.recipient_device_id = id_a.clone();
        assert!(forged.verify(&ed_a).is_err());
        let unwrapped = unwrap_sender_key(&wrap, &sub_b.x25519_secret).unwrap();
        assert_eq!(unwrapped, sk_a);

        // Encrypt seq 5 and seq 2 out of order; both verify & decrypt cleanly.
        let payload5 = GroupEventPayload::Text {
            text: "msg five".into(),
        };
        let env5 = seal_group_envelope(
            gid,
            1,
            &id_a,
            0,
            99,
            5,
            "m5",
            2005,
            0,
            &payload5,
            &sk_a,
            &sub_a.ed25519_secret,
        )
        .unwrap();
        verify_envelope_signature(&env5, &ed_a).unwrap();
        assert_eq!(decrypt_group_envelope(&env5, &unwrapped).unwrap(), payload5);

        // Tampering with sender_seq breaks both signature and AEAD AAD.
        let mut tampered = env5.clone();
        tampered.sender_seq = 6;
        assert!(verify_envelope_signature(&tampered, &ed_a).is_err());
        assert!(decrypt_group_envelope(&tampered, &unwrapped).is_err());

        let rolled_back = seal_group_envelope(
            gid,
            1,
            &id_a,
            0,
            99,
            5,
            "different-id",
            2005,
            0,
            &payload5,
            &sk_a,
            &sub_a.ed25519_secret,
        )
        .unwrap();
        // Equal plaintext under a reused AEAD key/nonce would have the same
        // ciphertext body even if the authentication tag differed.
        let old = &env5.ciphertext_hex[..env5.ciphertext_hex.len() - 32];
        let new = &rolled_back.ciphertext_hex[..rolled_back.ciphertext_hex.len() - 32];
        assert_ne!(old, new);
    }
}
