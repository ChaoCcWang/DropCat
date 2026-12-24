use std::collections::{BTreeMap, HashMap};
use std::net::{SocketAddr, TcpStream};
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

use dropcat_storage::groups::{
    GroupEventInsertOutcome, GroupEventKind, GroupMemberState, GroupStatus, StoredGroup,
    StoredGroupEvent, StoredGroupManifest, StoredGroupMember, StoredKeyWrap, StoredLocalSubkey,
    SyncVectorEntry,
};
use dropcat_storage::{PairingState, Storage};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

use super::{
    complete_tls_handshake, configure_stream, current_unix_millis, generate_message_id_bytes,
    is_allowed_probe_addr, FileChunkBudget, FramedTlsTransport, LanRuntime, SessionIo,
    SessionSender, AUTHENTICATED_SESSION_IDLE_TIMEOUT, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT,
    KEEPALIVE_INTERVAL,
};
use crate::group_crypto::{
    decode_hex, decode_hex_32, decrypt_group_envelope, encode_hex, generate_local_group_subkey,
    generate_sender_key, seal_group_envelope, sign_group_manifest, unwrap_sender_key,
    verify_envelope_signature, verify_group_join_manifest, verify_group_subkey_cert,
    verify_signed_manifest, wrap_sender_key, GroupEventPayload, GroupManifest, GroupManifestMember,
    GroupManifestStatus, GroupSubkeyCert, HlcClock, SenderKeyWrap, SignedGroupEnvelope,
    SignedGroupManifest, MAX_ACTIVE_GROUP_MEMBERS, MAX_GROUP_MEMBERS, MAX_GROUP_NAME_BYTES,
};
use crate::service::group_candidate_unavailable_reason;
use crate::tls_identity::{build_client_config, verify_p256_sha256_der, PeerCertPolicy};
use crate::transport::TransportKind;
use crate::wire::{
    GroupWireMessage as Msg, WireAckEntry, WireAckSummaryEntry, WireFrame, WireGroupReadProof,
    WireSyncVectorEntry, GROUP_CHAT_MINOR, GROUP_MEMBER_ADD_MINOR, GROUP_READ_RECEIPT_MINOR,
    MAX_CONTROL_FRAME_BYTES,
};
use crate::CoreError;

pub(super) const SYNC_INTERVAL: Duration = Duration::from_secs(3);
const ACK_DELAY: Duration = Duration::from_millis(200);
const WINDOW: usize = 32;
const SYNC_BYTES: usize = 48 * 1024;
const MAX_VECTOR: usize = 256;
const MAX_CLOCK_SKEW_MS: i64 = 300_000;
const READ_PROOF_BATCH: usize = 8;
pub(crate) const MAX_GROUP_READ_IDS: usize = 500;

#[derive(Default)]
pub(super) struct GroupSessionSync {
    epochs: HashMap<String, u32>,
    read_cursors: HashMap<String, i64>,
}

fn read_proof_payload(id: &str, proof: &WireGroupReadProof) -> Result<Vec<u8>> {
    json(&(
        "dropcat group read v1",
        id,
        proof.epoch,
        &proof.reader_id,
        &proof.messages,
    ))
}

type Result<T, E = CoreError> = std::result::Result<T, E>;

trait DbResult<T> {
    fn db(self) -> Result<T>;
}

impl<T> DbResult<T> for dropcat_storage::Result<T> {
    fn db(self) -> Result<T> {
        self.map_err(|_| CoreError::Unavailable)
    }
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| CoreError::InvalidInput)
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| CoreError::InvalidInput)
}

fn json_text<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| CoreError::InvalidInput)
}

fn send(tx: &SessionSender, message: Msg) {
    let _ = tx.send(WireFrame::GroupControl(Box::new(message)));
}

fn from_stored(m: StoredGroupManifest) -> Result<SignedGroupManifest> {
    Ok(SignedGroupManifest {
        manifest: parse(m.manifest_json.as_bytes())?,
        signer_device_id: m.signer_device_id,
        signature_hex: encode_hex(&m.signature),
    })
}

fn manifest(s: &Storage, group: &str, epoch: u32) -> Result<SignedGroupManifest> {
    from_stored(
        s.get_group_manifest(group, epoch)
            .db()?
            .ok_or(CoreError::Unavailable)?,
    )
}

fn group(s: &Storage, id: &str) -> Result<StoredGroup> {
    s.get_group(id).db()?.ok_or(CoreError::InvalidInput)
}

fn member(s: &Storage, group: &str, id: &str) -> Result<StoredGroupMember> {
    s.get_group_member(group, id)
        .db()?
        .ok_or(CoreError::IdentityVerificationFailed)
}

fn active(s: &Storage, group: &str, id: &str) -> Result<StoredGroupMember> {
    let m = member(s, group, id)?;
    if m.state != GroupMemberState::Active {
        return Err(CoreError::IdentityVerificationFailed);
    }
    Ok(m)
}

fn historical_member<'a>(manifest: &'a GroupManifest, id: &str) -> Result<&'a GroupManifestMember> {
    manifest
        .member_by_id(id)
        .filter(|m| m.is_active())
        .ok_or(CoreError::IdentityVerificationFailed)
}

fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_seq(value: u64) -> bool {
    (1..=i64::MAX as u64).contains(&value)
}

fn fits(message: &Msg) -> bool {
    json(message).is_ok_and(|bytes| bytes.len() <= MAX_CONTROL_FRAME_BYTES)
}

fn to_wire_vector(s: &Storage, id: &str) -> Result<Vec<WireSyncVectorEntry>> {
    let rows = s.compute_group_sync_vector(id).db()?;
    if rows.len() > MAX_VECTOR {
        return Err(CoreError::Unavailable);
    }
    Ok(rows
        .into_iter()
        .map(|r| WireSyncVectorEntry {
            sender_slot: r.sender_slot,
            sender_gen: r.sender_gen,
            contiguous_seq: r.contiguous_seq,
            ahead_mask: r.ahead_mask,
        })
        .collect())
}

fn to_storage_vector(rows: Vec<WireSyncVectorEntry>) -> Result<Vec<SyncVectorEntry>> {
    if rows.len() > MAX_VECTOR
        || rows.iter().any(|r| {
            r.sender_slot >= 64 || !valid_seq(r.sender_gen) || r.contiguous_seq > i64::MAX as u64
        })
    {
        return Err(CoreError::InvalidInput);
    }
    Ok(rows
        .into_iter()
        .map(|r| SyncVectorEntry {
            sender_slot: r.sender_slot,
            sender_gen: r.sender_gen,
            contiguous_seq: r.contiguous_seq,
            ahead_mask: r.ahead_mask,
        })
        .collect())
}

fn cert(s: &Storage, id: &str, epoch: u32, device: &str) -> Result<Option<GroupSubkeyCert>> {
    s.get_group_subkey_cert(id, epoch, device)
        .db()?
        .map(|c| parse(&c))
        .transpose()
}

fn wrap_row(wrap: &SenderKeyWrap) -> Result<StoredKeyWrap> {
    Ok(StoredKeyWrap {
        group_id: wrap.group_id.clone(),
        epoch: wrap.epoch,
        sender_device_id: wrap.sender_device_id.clone(),
        recipient_device_id: wrap.recipient_device_id.clone(),
        wrap_blob: json(wrap)?,
    })
}

fn save_wrap(s: &Storage, local: &str, m: &GroupManifest, wrap: &SenderKeyWrap) -> Result<bool> {
    historical_member(m, &wrap.recipient_device_id)?;
    let sender = historical_member(m, &wrap.sender_device_id)?;
    let sender_cert =
        cert(s, &m.group_id, m.epoch, &sender.device_id)?.ok_or(CoreError::Unavailable)?;
    let (ed, _) = verify_group_subkey_cert(&sender_cert, &sender.spki_bytes()?)?;
    wrap.verify(&ed)?;
    if s.has_group_key_wrap(
        &m.group_id,
        m.epoch,
        &wrap.sender_device_id,
        &wrap.recipient_device_id,
    )
    .db()?
    {
        return Ok(false);
    }
    let key = if wrap.recipient_device_id == local && wrap.sender_device_id != local {
        let subkey = s
            .get_group_local_subkey(&m.group_id, m.epoch)
            .db()?
            .ok_or(CoreError::Unavailable)?;
        let secret = Zeroizing::new(secret_from_bytes(subkey.x25519_secret)?);
        Some(Zeroizing::new(unwrap_sender_key(wrap, &secret)?))
    } else {
        None
    };
    s.store_group_wrap_and_key(&wrap_row(wrap)?, key.as_ref().map(|k| k.as_slice()))
        .db()?;
    if let Some(key) = key {
        for ev in s
            .list_undecrypted_group_events(&m.group_id, m.epoch, &wrap.sender_device_id)
            .db()?
        {
            let Some(raw) = ev.raw_envelope else { continue };
            let env = parse(&raw)?;
            if let Ok(payload) = decrypt_group_envelope(&env, &key) {
                let Ok(asset) = super::group_assets::asset_metadata(
                    &m.group_id,
                    &ev.sender_id,
                    &payload,
                    ev.hlc_ms,
                ) else {
                    continue;
                };
                s.update_group_event_plaintext(
                    &m.group_id,
                    ev.sender_slot,
                    ev.sender_gen,
                    ev.sender_seq,
                    &json_text(&payload)?,
                    asset.as_ref(),
                )
                .db()?;
            }
        }
    }
    Ok(true)
}

fn secret_from_bytes(bytes: Vec<u8>) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(bytes);
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Unavailable)
}

#[derive(Default)]
pub(super) struct GroupLinks {
    sessions: HashMap<(String, String), GroupLink>,
    last_attempt: HashMap<(String, String), Instant>,
    hub_missing_since: HashMap<String, Instant>,
}

#[derive(Clone)]
pub(super) struct GroupLink {
    pub(super) conn: u64,
    pub(super) kind: TransportKind,
    pub(super) outgoing: SessionSender,
}

#[derive(Default)]
pub(super) struct PendingGroupAcks {
    deadline: Option<Instant>,
    entries: BTreeMap<(String, u16, u64, u64), u64>,
}

impl LanRuntime {
    fn selected_group_connections(
        &self,
        selected: &[String],
    ) -> Result<Vec<(Option<u16>, Option<SocketAddr>)>> {
        let peers = self
            .online_peers
            .lock()
            .map_err(|_| CoreError::Unavailable)?;
        Ok(selected
            .iter()
            .map(|id| {
                let Some(peer) = peers.get(id) else {
                    return (None, None);
                };
                let endpoint = if peer.transport_kind.is_direct_ip() {
                    peer.remote_addr
                        .parse::<SocketAddr>()
                        .ok()
                        .filter(|addr| is_allowed_probe_addr(self, *addr))
                } else {
                    None
                };
                (Some(peer.peer_minor), endpoint)
            })
            .collect())
    }

    pub(crate) fn online_group_protocol_minors(&self) -> Result<HashMap<String, u16>> {
        let peers = self
            .online_peers
            .lock()
            .map_err(|_| CoreError::Unavailable)?;
        Ok(peers
            .iter()
            .map(|(id, peer)| (id.clone(), peer.peer_minor))
            .collect())
    }

    fn append_group_members(
        s: &Storage,
        next: &mut GroupManifest,
        selected: &[String],
        connections: Vec<(Option<u16>, Option<SocketAddr>)>,
        required_minor: u16,
    ) -> Result<()> {
        if selected.is_empty()
            || selected.len()
                + next
                    .members
                    .iter()
                    .filter(|member| member.is_active())
                    .count()
                > MAX_ACTIVE_GROUP_MEMBERS
            || selected.len() + next.members.len() > MAX_GROUP_MEMBERS
        {
            return Err(CoreError::InvalidInput);
        }
        for (id, (online_minor, direct_endpoint)) in selected.iter().zip(connections) {
            if next.member_by_id(id).is_some() {
                return Err(CoreError::InvalidInput);
            }
            let dev = s
                .device(id)
                .db()?
                .filter(|d| d.pairing_state == PairingState::Available)
                .ok_or(CoreError::IdentityVerificationFailed)?;
            let minor = match online_minor {
                Some(minor) => Some(minor),
                None => s.device_protocol_minor(id).db()?,
            };
            if group_candidate_unavailable_reason(dev.pairing_state, minor, required_minor)
                .is_some()
            {
                return Err(CoreError::InvalidInput);
            }
            next.members.push(GroupManifestMember {
                device_id: id.clone(),
                member_slot: next.next_free_slot()?,
                spki_hex: encode_hex(&dev.public_key),
                display_name: dev.name,
                joined_epoch: next.epoch,
                removed_at_epoch: None,
                direct_endpoint,
            });
        }
        Ok(())
    }

    pub(crate) fn add_group_members(&self, id: &str, selected: &[String]) -> Result<()> {
        if self.shutdown.load(Ordering::Acquire)
            || selected.is_empty()
            || selected.len() >= MAX_ACTIVE_GROUP_MEMBERS
        {
            return Err(CoreError::InvalidInput);
        }
        let connections = self.selected_group_connections(selected)?;
        let local = self.local_id.to_string();
        self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active || g.owner_device_id != local {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let mut next = manifest(s, id, g.epoch)?.manifest;
            next.prev_manifest_hash = next.digest_hex()?;
            next.epoch = g.epoch.checked_add(1).ok_or(CoreError::Unavailable)?;
            next.created_at_ms = current_unix_millis();
            Self::append_group_members(
                s,
                &mut next,
                selected,
                connections,
                GROUP_MEMBER_ADD_MINOR,
            )?;
            let signed = sign_group_manifest(next, self.local_signer.as_ref())?;
            self.apply_group_manifest(s, &local, &signed)?;
            Ok(((), true))
        })
    }

    pub(crate) fn rename_group(&self, id: &str, name: &str) -> Result<()> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Unavailable);
        }
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_GROUP_NAME_BYTES {
            return Err(CoreError::InvalidInput);
        }
        let local = self.local_id.to_string();
        self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active || g.owner_device_id != local {
                return Err(CoreError::IdentityVerificationFailed);
            }
            if g.name == name {
                return Ok(((), false));
            }
            let mut next = manifest(s, id, g.epoch)?.manifest;
            next.prev_manifest_hash = next.digest_hex()?;
            next.epoch = g.epoch.checked_add(1).ok_or(CoreError::Unavailable)?;
            next.created_at_ms = current_unix_millis();
            next.name = name.to_owned();
            let signed = sign_group_manifest(next, self.local_signer.as_ref())?;
            self.apply_group_manifest(s, &local, &signed)?;
            Ok(((), true))
        })
    }

    /// Create a group with paired conversations; offline peers receive the signed roster on reconnect.
    pub fn create_group(&self, name: &str, selected: &[String]) -> Result<String> {
        if self.shutdown.load(Ordering::Acquire)
            || selected.is_empty()
            || selected.len() >= MAX_ACTIVE_GROUP_MEMBERS
        {
            return Err(CoreError::InvalidInput);
        }
        let local = self.local_id.to_string();
        let local_name = self
            .local_name
            .lock()
            .map_err(|_| CoreError::Unavailable)?
            .clone();
        let group_id = encode_hex(&generate_message_id_bytes()?);
        let connections = self.selected_group_connections(selected)?;
        let local_endpoint = super::collect_endpoints_for_exchange(self)
            .first()
            .map(|a| SocketAddr::new(a.ip, self.listen_port));
        self.service.with_group_storage(|s| {
            let mut next = GroupManifest {
                group_id: group_id.clone(),
                epoch: 1,
                name: name.trim().to_owned(),
                owner_device_id: local.clone(),
                status: GroupManifestStatus::Active,
                // The owner is the only fixed hub; any reachable active member can become the acting hub.
                hub_ids: vec![local.clone()],
                members: vec![GroupManifestMember {
                    device_id: local.clone(),
                    member_slot: 0,
                    spki_hex: encode_hex(&self.local_spki),
                    display_name: local_name,
                    joined_epoch: 1,
                    removed_at_epoch: None,
                    direct_endpoint: local_endpoint,
                }],
                prev_manifest_hash: "0".repeat(64),
                created_at_ms: current_unix_millis(),
            };
            Self::append_group_members(s, &mut next, selected, connections, GROUP_CHAT_MINOR)?;
            let signed = sign_group_manifest(next, self.local_signer.as_ref())?;
            self.apply_group_manifest(s, &local, &signed)?;
            Ok(((), true))
        })?;
        Ok(group_id)
    }

    fn online_group_peers(&self) -> Result<std::collections::HashSet<String>> {
        let peers = self
            .online_peers
            .lock()
            .map_err(|_| CoreError::Unavailable)?;
        Ok(peers
            .iter()
            .filter(|(_, peer)| peer.peer_minor >= GROUP_CHAT_MINOR)
            .map(|(id, _)| id.clone())
            .collect())
    }

    pub fn send_group_text(&self, id: &str, text: &str, markdown: bool) -> Result<String> {
        let payload = if markdown {
            GroupEventPayload::Markdown {
                text: crate::wire::normalize_markdown_source(text).into_owned(),
            }
        } else {
            GroupEventPayload::Text {
                text: text.to_owned(),
            }
        };
        self.send_group_message(id, payload, None)
    }

    pub(super) fn send_group_message(
        &self,
        id: &str,
        payload: GroupEventPayload,
        local_path: Option<&std::path::Path>,
    ) -> Result<String> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Unavailable);
        }
        match &payload {
            GroupEventPayload::Text { text } | GroupEventPayload::Markdown { text }
                if text.trim().is_empty() =>
            {
                return Err(CoreError::InvalidInput);
            }
            GroupEventPayload::Recall { .. } => return Err(CoreError::InvalidInput),
            _ => {}
        }
        let local = self.local_id.to_string();
        let msg_id = encode_hex(&generate_message_id_bytes()?);
        let peers = self.group_connections(id)?;
        let (env, targets) = self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active
                || (payload.event_kind() == GroupEventKind::MemberLeave
                    && g.owner_device_id == local)
            {
                return Err(CoreError::InvalidInput);
            }
            let m = active(s, id, &local)?;
            let targets = live_targets(s, &g, &local, &peers, None, g.epoch)?;
            let subkey = s
                .get_group_local_subkey(id, g.epoch)
                .db()?
                .ok_or(CoreError::Unavailable)?;
            let ed = Zeroizing::new(secret_from_bytes(subkey.ed25519_secret)?);
            let key = Zeroizing::new(secret_from_bytes(
                s.get_group_sender_key(id, g.epoch, &local)
                    .db()?
                    .ok_or(CoreError::Unavailable)?,
            )?);
            let now = current_unix_millis();
            let (last_ms, counter) = s.group_clock(id).db()?.unwrap_or_default();
            let (ms, counter) = HlcClock { last_ms, counter }.next_local(now);
            let plain = json_text(&payload)?;
            let mut asset = super::group_assets::asset_metadata(id, &local, &payload, ms)?;
            if let Some(a) = &mut asset {
                let path = local_path
                    .and_then(|p| p.to_str())
                    .ok_or(CoreError::InvalidInput)?;
                a.state = dropcat_storage::groups::GroupAssetState::Available;
                a.local_path = Some(path.to_owned());
            }
            let mut envelope = Err(CoreError::Unavailable);
            let result = s.allocate_group_event_with_asset(id, asset.as_ref(), |gen, seq| {
                envelope = (|| {
                    let env = seal_group_envelope(
                        id,
                        g.epoch,
                        &local,
                        m.member_slot,
                        gen,
                        seq,
                        &msg_id,
                        ms,
                        counter,
                        &payload,
                        &key,
                        &ed,
                    )?;
                    // Reserve room for the single-event sync batch wrapper as well.
                    if env.ciphertext_hex.len() > SYNC_BYTES - 2048 {
                        return Err(CoreError::InvalidInput);
                    }
                    Ok(env)
                })();
                let env = envelope
                    .as_ref()
                    .map_err(|_| dropcat_storage::Error::MessageConflict)?;
                event_row(env, now, Some(plain), 1 << m.member_slot, true)
                    .map_err(|_| dropcat_storage::Error::MessageConflict)
            });
            let env = envelope?;
            result.db()?;
            Ok(((env, targets), true))
        })?;
        send_live(&peers, targets, env, 0);
        Ok(msg_id)
    }

    pub fn leave_group(&self, id: &str) -> Result<()> {
        self.send_group_message(id, GroupEventPayload::MemberLeave { reason: None }, None)
            .map(|_| ())
    }

    pub fn transfer_group_and_leave(&self, id: &str, successor: &str) -> Result<()> {
        self.owner_change(id, Some(successor), false)
    }

    pub fn dissolve_group(&self, id: &str) -> Result<()> {
        self.owner_change(id, None, true)
    }

    fn owner_change(&self, id: &str, successor: Option<&str>, dissolve: bool) -> Result<()> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(CoreError::Unavailable);
        }
        let local = self.local_id.to_string();
        self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active || g.owner_device_id != local {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let last = manifest(s, id, g.epoch)?;
            let mut next = last.manifest.clone();
            next.epoch = g.epoch.checked_add(1).ok_or(CoreError::Unavailable)?;
            next.prev_manifest_hash = last.manifest.digest_hex()?;
            next.created_at_ms = current_unix_millis();
            let members = s.list_group_members(id).db()?;
            for old in &members {
                if old.state == GroupMemberState::LeftPendingEpoch
                    || (successor.is_some() && old.device_id == local)
                {
                    let m = next
                        .members
                        .iter_mut()
                        .find(|m| m.device_id == old.device_id)
                        .ok_or(CoreError::Unavailable)?;
                    m.removed_at_epoch = Some(next.epoch);
                    next.hub_ids.retain(|h| h != &old.device_id);
                }
            }
            if dissolve {
                next.status = GroupManifestStatus::Dissolved;
                next.hub_ids.clear();
            } else if let Some(successor) = successor {
                if successor == local {
                    return Err(CoreError::InvalidInput);
                }
                active(s, id, successor)?;
                if !s.has_group_subkey_cert(id, successor).db()? {
                    return Err(CoreError::InvalidInput);
                }
                next.owner_device_id = successor.to_owned();
                if next.hub_ids.is_empty() {
                    next.hub_ids.push(successor.to_owned());
                }
            } else if next.members == last.manifest.members {
                return Ok(((), false));
            }
            let signed = sign_group_manifest(next, self.local_signer.as_ref())?;
            self.apply_group_manifest(s, &local, &signed)?;
            Ok(((), true))
        })
    }

    fn apply_group_manifest(
        &self,
        s: &Storage,
        local: &str,
        signed: &SignedGroupManifest,
    ) -> Result<()> {
        let m = &signed.manifest;
        let old = s.get_group(&m.group_id).db()?;
        let previous = old
            .as_ref()
            .map(|g| manifest(s, &m.group_id, g.epoch))
            .transpose()?;
        if let Some(previous) = previous {
            verify_signed_manifest(signed, Some(&previous.manifest))?;
        } else {
            verify_group_join_manifest(signed, local)?;
        }
        let mut members = Vec::with_capacity(m.members.len());
        for entry in &m.members {
            let old_member = s.get_group_member(&m.group_id, &entry.device_id).db()?;
            let left = old_member.as_ref().is_some_and(|v| {
                matches!(
                    v.state,
                    GroupMemberState::LeftPendingEpoch | GroupMemberState::Left
                )
            });
            let state = match (entry.is_active(), left) {
                (true, true) => GroupMemberState::LeftPendingEpoch,
                (true, false) => GroupMemberState::Active,
                (false, true) => GroupMemberState::Left,
                (false, false) if entry.device_id == local && signed.signer_device_id == local => {
                    GroupMemberState::Left
                }
                (false, false) => GroupMemberState::Removed,
            };
            members.push(StoredGroupMember {
                group_id: m.group_id.clone(),
                device_id: entry.device_id.clone(),
                member_slot: entry.member_slot,
                spki: entry.spki_bytes()?,
                display_name: entry.display_name.clone(),
                joined_epoch: entry.joined_epoch,
                removed_at_epoch: entry.removed_at_epoch,
                state,
                subkey_epoch: None,
                ed25519_pub: None,
                x25519_pub: None,
                subkey_cert: None,
                leave_seq: old_member.and_then(|v| v.leave_seq),
            });
        }
        let me = members
            .iter()
            .find(|x| x.device_id == local)
            .ok_or(CoreError::IdentityVerificationFailed)?;
        let status = if m.status == GroupManifestStatus::Dissolved {
            GroupStatus::Dissolved
        } else {
            match me.state {
                GroupMemberState::Active => GroupStatus::Active,
                GroupMemberState::Removed => GroupStatus::Removed,
                _ => GroupStatus::Left,
            }
        };
        let stored = StoredGroup {
            id: m.group_id.clone(),
            name: m.name.clone(),
            owner_device_id: m.owner_device_id.clone(),
            epoch: m.epoch,
            status,
            hub_ids_json: json_text(&m.hub_ids)?,
            local_slot: Some(me.member_slot),
            pinned_at: None,
            pending_control_epoch: (signed.signer_device_id == local
                && old.as_ref().is_some_and(|g| g.owner_device_id == local)
                && matches!(status, GroupStatus::Left | GroupStatus::Dissolved)
                && members
                    .iter()
                    .any(|p| p.device_id != local && p.state == GroupMemberState::Active))
            .then_some(m.epoch),
            created_at: old.as_ref().map_or(m.created_at_ms, |g| g.created_at),
            updated_at: current_unix_millis(),
        };
        let keys = if status == GroupStatus::Active {
            let generated =
                generate_local_group_subkey(&m.group_id, m.epoch, self.local_signer.as_ref())?;
            Some((
                StoredLocalSubkey {
                    group_id: m.group_id.clone(),
                    epoch: m.epoch,
                    ed25519_secret: generated.ed25519_secret.to_vec(),
                    x25519_secret: generated.x25519_secret.to_vec(),
                    subkey_cert: json(&generated.cert)?,
                },
                Zeroizing::new(generate_sender_key()?),
            ))
        } else {
            None
        };
        s.apply_group_manifest(
            &stored,
            &StoredGroupManifest {
                group_id: m.group_id.clone(),
                epoch: m.epoch,
                manifest_json: json_text(m)?,
                signature: decode_hex(&signed.signature_hex)?,
                signer_device_id: signed.signer_device_id.clone(),
                created_at: m.created_at_ms,
            },
            &members,
            local,
            keys.as_ref().map(|(sub, key)| (sub, key.as_slice())),
        )
        .db()
    }

    fn check_group_creator(
        &self,
        s: &Storage,
        local: &str,
        peer: &str,
        signed: &SignedGroupManifest,
    ) -> Result<()> {
        if signed.signer_device_id != peer {
            return Err(CoreError::IdentityVerificationFailed);
        }
        historical_member(&signed.manifest, local)?;
        let owner = s
            .device(peer)
            .db()?
            .filter(|d| d.pairing_state == PairingState::Available)
            .ok_or(CoreError::IdentityVerificationFailed)?;
        if historical_member(&signed.manifest, peer)?.spki_bytes()? != owner.public_key {
            return Err(CoreError::IdentityVerificationFailed);
        }
        Ok(())
    }

    pub(super) fn group_transport_links(&self, group: &str) -> Result<HashMap<String, GroupLink>> {
        let mut peers = {
            let peers = self
                .online_peers
                .lock()
                .map_err(|_| CoreError::Unavailable)?;
            peers
                .iter()
                .filter(|(_, p)| p.peer_minor >= GROUP_CHAT_MINOR)
                .map(|(id, p)| {
                    (
                        id.clone(),
                        GroupLink {
                            conn: p.conn_id,
                            kind: p.transport_kind,
                            outgoing: p.outgoing.clone(),
                        },
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        let links = self
            .group_links
            .lock()
            .map_err(|_| CoreError::Unavailable)?;
        for ((id, peer), link) in &links.sessions {
            if id == group {
                peers.entry(peer.clone()).or_insert_with(|| link.clone());
            }
        }
        Ok(peers)
    }

    pub(crate) fn group_online_ids(
        &self,
        group: &str,
    ) -> Result<std::collections::HashSet<String>> {
        Ok(self.group_transport_links(group)?.into_keys().collect())
    }

    fn group_connections(&self, group: &str) -> Result<HashMap<String, SessionSender>> {
        Ok(self
            .group_transport_links(group)?
            .into_iter()
            .map(|(id, link)| (id, link.outgoing))
            .collect())
    }

    fn group_link_authorized(&self, id: &str, peer: &str, spki: &[u8]) -> bool {
        self.service
            .with_group_storage(|s| {
                let g = group(s, id)?;
                let remote = member(s, id, peer)?;
                let local = member(s, id, &self.local_id.to_string())?;
                let allowed = remote.spki == spki
                    && (g.status == GroupStatus::Active
                        || g.status == GroupStatus::Left
                        || g.status == GroupStatus::Dissolved)
                    && (remote.state == GroupMemberState::Active
                        || local.state == GroupMemberState::Active);
                Ok((allowed, false))
            })
            .unwrap_or(false)
    }

    fn can_share_avatar_on_group_link(&self, group_id: &str, local: &str, peer: &str) -> bool {
        self.service.with_group_storage(|s| {
            let allowed = group(s, group_id)?.status == GroupStatus::Active
                && active(s, group_id, local).is_ok()
                && active(s, group_id, peer).is_ok();
            Ok((allowed, false))
        }).unwrap_or(false)
    }

    pub(super) fn reconnect_group_links(self: &Arc<Self>, now: Instant) {
        let local = self.local_id.to_string();
        let Ok(paired) = self.online_group_peers() else {
            return;
        };
        let (scoped, missing) = match self.group_links.lock() {
            Ok(links) => (
                links
                    .sessions
                    .keys()
                    .cloned()
                    .collect::<std::collections::HashSet<_>>(),
                links.hub_missing_since.clone(),
            ),
            Err(_) => return,
        };
        let groups = self.service.with_group_storage(|s| {
            let mut offline_hubs = std::collections::HashSet::new();
            let mut candidates = Vec::new();
            for g in s.list_groups().db()? {
                // A departing device may retain a control-only connection until the terminal epoch is delivered.
                if matches!(g.status, GroupStatus::Removed | GroupStatus::Dissolved) {
                    continue;
                }
                let current = manifest(s, &g.id, g.epoch)?.manifest;
                let is_online = |id: &String| {
                    id == &local
                        || paired.contains(id)
                        || scoped.contains(&(g.id.clone(), id.clone()))
                };
                let mut targets = current.hub_ids;
                let hub_online = targets.iter().any(is_online);
                // Membership and control updates must remain reachable even when a different hub is online.
                if current.owner_device_id != local && !targets.contains(&current.owner_device_id) {
                    targets.push(current.owner_device_id.clone());
                }
                if !hub_online && g.status == GroupStatus::Active {
                    offline_hubs.insert(g.id.clone());
                    if missing
                        .get(&g.id)
                        .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(8))
                    {
                        let own_slot = g.local_slot.ok_or(CoreError::Unavailable)?;
                        let mut candidates = current
                            .members
                            .iter()
                            .filter(|m| {
                                m.is_active()
                                    && m.member_slot < own_slot
                                    && m.direct_endpoint.is_some()
                            })
                            .collect::<Vec<_>>();
                        candidates.sort_unstable_by_key(|m| m.member_slot);
                        for candidate in candidates {
                            if is_online(&candidate.device_id) {
                                break;
                            }
                            if !targets.contains(&candidate.device_id) {
                                targets.push(candidate.device_id.clone());
                            }
                        }
                    }
                }
                for id in targets {
                    if id == local || paired.contains(&id) {
                        continue;
                    }
                    let Some(m) = current.members.iter().find(|m| m.device_id == id) else {
                        continue;
                    };
                    let Some(addr) = m
                        .direct_endpoint
                        .filter(|a| is_allowed_probe_addr(self, *a))
                    else {
                        continue;
                    };
                    candidates.push((g.id.clone(), id, addr, m.spki_bytes()?));
                }
            }
            Ok(((candidates, offline_hubs), false))
        });
        let Ok((groups, offline_hubs)) = groups else {
            return;
        };
        let mut plans = Vec::new();
        if let Ok(mut links) = self.group_links.lock() {
            links
                .hub_missing_since
                .retain(|id, _| offline_hubs.contains(id));
            for id in offline_hubs {
                links.hub_missing_since.entry(id).or_insert(now);
            }
            links
                .last_attempt
                .retain(|_, at| now.duration_since(*at) < Duration::from_secs(60));
            for (group, peer, addr, spki) in groups {
                if plans.len() >= 4 || links.sessions.len() >= 24 {
                    break;
                }
                let key = (group, peer);
                if links.sessions.contains_key(&key)
                    || links
                        .last_attempt
                        .get(&key)
                        .is_some_and(|at| now.duration_since(*at) < Duration::from_secs(8))
                {
                    continue;
                }
                links.last_attempt.insert(key.clone(), now);
                plans.push((key, addr, spki));
            }
        }
        for ((id, peer), addr, spki) in plans {
            let rt = Arc::clone(self);
            let _ = self.spawn_worker("dropcat-group-connect", move || {
                let _ = rt.dial_group_link(id, peer, addr, spki);
            });
        }
    }

    fn dial_group_link(
        self: &Arc<Self>,
        id: String,
        peer: String,
        addr: SocketAddr,
        spki: Vec<u8>,
    ) -> Result<()> {
        if !self.group_link_authorized(&id, &peer, &spki) {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|_| CoreError::Unavailable)?;
        configure_stream(&stream).map_err(|_| CoreError::Unavailable)?;
        let config = build_client_config(
            self.local_signer.clone(),
            PeerCertPolicy::ExactSpki(spki.clone()),
        )?;
        let server = rustls::pki_types::ServerName::try_from("dropcat.local")
            .map_err(|_| CoreError::Unavailable)?;
        let mut conn =
            rustls::ClientConnection::new(config, server).map_err(|_| CoreError::Unavailable)?;
        complete_tls_handshake(&mut stream, &mut conn, &self.shutdown)
            .map_err(|_| CoreError::IdentityVerificationFailed)?;
        let mut transport = FramedTlsTransport::new(stream, conn.into());
        let hello = WireFrame::GroupHello {
            group_id: decode_hex(&id)?
                .try_into()
                .map_err(|_| CoreError::InvalidInput)?,
        };
        transport
            .send_now(&hello)
            .map_err(|_| CoreError::Unavailable)?;
        if transport
            .recv_until(HANDSHAKE_TIMEOUT, &self.shutdown)
            .ok()
            .as_ref()
            != Some(&hello)
        {
            return Err(CoreError::IdentityVerificationFailed);
        }
        let cid = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.run_group_link(cid, id, peer, spki, transport);
        Ok(())
    }

    pub(super) fn accept_group_link(
        self: &Arc<Self>,
        conn: u64,
        peer: crate::DeviceId,
        spki: &[u8],
        group_id: [u8; 16],
        mut transport: FramedTlsTransport,
    ) {
        let id = encode_hex(&group_id);
        let peer = peer.to_string();
        if self.group_link_authorized(&id, &peer, spki)
            && transport
                .send_now(&WireFrame::GroupHello { group_id })
                .is_ok()
        {
            self.run_group_link(conn, id, peer, spki.to_vec(), transport);
        }
    }

    fn run_group_link(
        self: &Arc<Self>,
        conn: u64,
        id: String,
        peer: String,
        spki: Vec<u8>,
        mut transport: FramedTlsTransport,
    ) {
        let kind = transport
            .stream
            .peer_addr()
            .map(|addr| self.transport_registry.classify_peer_addr(addr))
            .unwrap_or(TransportKind::Lan);
        let Ok((mut io, wake)) = SessionIo::new(&transport.stream) else {
            return;
        };
        let (tx, rx) = SessionSender::channel(Some(wake));
        let key = (id.clone(), peer.clone());
        {
            let Ok(mut links) = self.group_links.lock() else {
                return;
            };
            if links.sessions.len() >= 24 || links.sessions.contains_key(&key) {
                return;
            }
            links.sessions.insert(
                key.clone(),
                GroupLink {
                    conn,
                    kind,
                    outgoing: tx.clone(),
                },
            );
        }
        let _ = self.service.notify_change();
        let mut known = GroupSessionSync::default();
        let local = self.local_id.to_string();
        let peer_minor = transport.peer_minor();
        let mut sent_avatar_version = 0;
        let budget = Arc::new(FileChunkBudget::default());
        let mut incoming = Vec::new();
        let mut next_sync = Instant::now();
        let mut last_ping = Instant::now();
        'connected: while !self.shutdown.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= next_sync {
                if !self.group_link_authorized(&id, &peer, &spki) {
                    break;
                }
                self.sync_groups_on_session(&peer, &tx, &mut known, Some(&id), peer_minor);
                if peer_minor >= crate::wire::DEVICE_AVATAR_MINOR
                    && self.can_share_avatar_on_group_link(&id, &local, &peer)
                {
                    super::sync_device_avatar(&self.service, &tx, &mut sent_avatar_version);
                }
                next_sync = now + SYNC_INTERVAL;
            }
            if now.duration_since(last_ping) >= KEEPALIVE_INTERVAL {
                let _ = tx.send(WireFrame::Ping { nonce: conn });
                last_ping = now;
            }
            self.flush_group_acks(now);
            self.expire_group_asset_transfers(conn, now);
            match transport.poll_session(&mut io, &mut incoming, &rx) {
                Ok(true) if io.last_read_at.elapsed() < AUTHENTICATED_SESSION_IDLE_TIMEOUT => {}
                Ok(_) | Err(_) => break,
            }
            for frame in incoming.drain(..) {
                match frame {
                    WireFrame::Ping { nonce } => {
                        let _ = tx.send(WireFrame::Pong { nonce });
                    }
                    WireFrame::Pong { .. } => {}
                    WireFrame::DeviceAvatar { version, data } if peer_minor >= crate::wire::DEVICE_AVATAR_MINOR => {
                        self.service.receive_device_avatar(&peer, Some((&id, &local)), version, &data);
                    }
                    WireFrame::GroupControl(msg) if msg.group_id() == id => match *msg {
                        m @ (Msg::AssetAnnounce { .. }
                        | Msg::AssetPullRequest { .. }
                        | Msg::AssetPullResponse { .. }) => {
                            self.handle_group_asset_control(&peer, conn, kind, &tx, &budget, m)
                        }
                        m => self.handle_group_message(&peer, &tx, m, &mut known, peer_minor),
                    },
                    WireFrame::GroupAssetChunk {
                        group_id,
                        file_id,
                        offset,
                        eof,
                        data,
                    } if encode_hex(&group_id) == id => self.accept_group_asset_chunk(
                        &peer, conn, group_id, file_id, offset, eof, &data,
                    ),
                    _ => break 'connected,
                }
            }
        }
        budget.close();
        self.cleanup_group_asset_session(conn);
        if let Ok(mut links) = self.group_links.lock() {
            if links
                .sessions
                .get(&key)
                .is_some_and(|link| link.conn == conn)
            {
                links.sessions.remove(&key);
            }
        }
        let _ = self.service.notify_change();
    }

    pub(super) fn sync_groups_on_session(
        &self,
        peer: &str,
        tx: &SessionSender,
        known: &mut GroupSessionSync,
        scope: Option<&str>,
        peer_minor: u16,
    ) {
        let local = self.local_id.to_string();
        let _ = self.service.with_group_storage(|s| {
            for g in s.list_groups().db()? {
                if scope.is_some_and(|id| id != g.id) {
                    continue;
                }
                let Some(remote) = s.get_group_member(&g.id, peer).db()? else {
                    continue;
                };
                let epoch = known.epochs.get(&g.id).copied().unwrap_or(0);
                if peer_minor >= GROUP_READ_RECEIPT_MINOR
                    && epoch == g.epoch
                    && g.status == GroupStatus::Active
                    && remote.state == GroupMemberState::Active
                {
                    let after = known.read_cursors.get(&g.id).copied().unwrap_or(0);
                    let rows = s
                        .list_group_read_proofs(&g.id, after, remote.joined_epoch, READ_PROOF_BATCH)
                        .db()?;
                    if let Some((cursor, _)) = rows.last() {
                        let proofs = rows
                            .iter()
                            .map(|(_, raw)| parse(raw))
                            .collect::<Result<_>>()?;
                        let frame = WireFrame::GroupControl(Box::new(Msg::ReadProofs {
                            group_id: g.id.clone(),
                            proofs,
                        }));
                        if tx.send(frame).is_ok() {
                            known.read_cursors.insert(g.id.clone(), *cursor);
                        }
                    }
                }
                let terminal_epoch = remote.removed_at_epoch.unwrap_or(g.epoch).min(g.epoch);
                if epoch < terminal_epoch {
                    send_next_group_manifest(s, &g, &remote, epoch, &local, tx)?;
                }
                if (g.status == GroupStatus::Active && remote.state == GroupMemberState::Active)
                    || (g.status == GroupStatus::Left
                        && remote.state == GroupMemberState::Active
                        && member(s, &g.id, &local)?.state == GroupMemberState::LeftPendingEpoch)
                {
                    send(
                        tx,
                        Msg::SyncHello {
                            group_id: g.id.clone(),
                            local_epoch: g.epoch,
                            sync_vector: if g.status == GroupStatus::Active {
                                to_wire_vector(s, &g.id)?
                            } else {
                                vec![]
                            },
                            held_sha256s: vec![],
                        },
                    );
                } else if epoch < terminal_epoch {
                    // The terminal record still needs a response before delivery is considered known.
                    send(
                        tx,
                        Msg::SyncHello {
                            group_id: g.id.clone(),
                            local_epoch: g.epoch,
                            sync_vector: vec![],
                            held_sha256s: vec![],
                        },
                    );
                }
            }
            Ok(((), false))
        });
    }

    pub(super) fn handle_group_message(
        &self,
        peer: &str,
        tx: &SessionSender,
        msg: Msg,
        known: &mut GroupSessionSync,
        peer_minor: u16,
    ) {
        if matches!(&msg, Msg::ReadProofs { .. }) && peer_minor < GROUP_READ_RECEIPT_MINOR {
            return;
        }
        let id = msg.group_id().to_owned();
        if !valid_id(&id) {
            return;
        }
        let local = self.local_id.to_string();
        let Ok(peers) = self.group_connections(&id) else {
            return;
        };
        let _ = self.handle_group_control(peer, tx, msg, &mut known.epochs, &id, &local, &peers);
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_group_control(
        &self,
        peer: &str,
        tx: &SessionSender,
        msg: Msg,
        known: &mut HashMap<String, u32>,
        id: &str,
        local: &str,
        peers: &HashMap<String, SessionSender>,
    ) -> Result<()> {
        match msg {
            Msg::ManifestSync {
                manifests,
                subkeys,
                key_wraps,
                ..
            } => {
                if manifests.len() > 1 || subkeys.len() > WINDOW || key_wraps.len() > WINDOW {
                    return Err(CoreError::InvalidInput);
                }
                let is_control = !manifests.is_empty();
                let epoch = self.service.with_group_storage(|s| {
                    let mut g = s.get_group(id).db()?;
                    let mut changed = false;
                    if let Some(incoming) = manifests.first() {
                        if incoming.manifest.group_id != id {
                            return Err(CoreError::InvalidInput);
                        }
                        if let Some(old) = &g {
                            member(s, id, peer)?;
                            if incoming.manifest.epoch <= old.epoch {
                                if manifest(s, id, incoming.manifest.epoch)?.manifest
                                    != incoming.manifest
                                {
                                    return Err(CoreError::IdentityVerificationFailed);
                                }
                            } else {
                                self.apply_group_manifest(s, local, incoming)?;
                                g = s.get_group(id).db()?;
                                changed = true;
                            }
                        } else {
                            self.check_group_creator(s, local, peer, incoming)?;
                            if s.has_declined_group_invite(id).db()? {
                                return Err(CoreError::InvalidInput);
                            }
                            self.apply_group_manifest(s, local, incoming)?;
                            g = s.get_group(id).db()?;
                            changed = true;
                        }
                    }
                    let g = g.ok_or(CoreError::InvalidInput)?;
                    if !subkeys.is_empty() || !key_wraps.is_empty() {
                        if g.status != GroupStatus::Active {
                            return Err(CoreError::InvalidInput);
                        }
                        active(s, id, peer)?;
                    }
                    for c in subkeys {
                        if c.group_id != id {
                            return Err(CoreError::InvalidInput);
                        }
                        let m = manifest(s, id, c.epoch)?.manifest;
                        let author = historical_member(&m, &c.device_id)?;
                        let (_, x) = verify_group_subkey_cert(&c, &author.spki_bytes()?)?;
                        if !s
                            .save_group_subkey_cert(id, c.epoch, &c.device_id, &json(&c)?)
                            .db()?
                            && cert(s, id, c.epoch, &c.device_id)?.as_ref() != Some(&c)
                        {
                            return Err(CoreError::IdentityVerificationFailed);
                        }
                        if c.device_id != local
                            && s.get_group_member(id, &c.device_id)
                                .db()?
                                .is_some_and(|p| p.state == GroupMemberState::Active)
                            && !s
                                .has_group_key_wrap(id, c.epoch, local, &c.device_id)
                                .db()?
                        {
                            if let (Some(k), Some(sub)) = (
                                s.get_group_sender_key(id, c.epoch, local).db()?,
                                s.get_group_local_subkey(id, c.epoch).db()?,
                            ) {
                                let key = Zeroizing::new(secret_from_bytes(k)?);
                                let ed = Zeroizing::new(secret_from_bytes(sub.ed25519_secret)?);
                                let wrap = wrap_sender_key(
                                    id,
                                    c.epoch,
                                    local,
                                    &c.device_id,
                                    &x,
                                    &key,
                                    &ed,
                                )?;
                                s.save_group_key_wrap(&wrap_row(&wrap)?).db()?;
                            }
                        }
                    }
                    for wrap in key_wraps {
                        if wrap.group_id != id {
                            return Err(CoreError::InvalidInput);
                        }
                        let m = manifest(s, id, wrap.epoch)?.manifest;
                        changed |= save_wrap(s, local, &m, &wrap)?;
                    }
                    Ok((g.epoch, changed))
                })?;
                if is_control {
                    let vector = self.service.with_group_storage(|s| {
                        let entries = if group(s, id)?.status == GroupStatus::Active {
                            to_wire_vector(s, id)?
                        } else {
                            vec![]
                        };
                        Ok((entries, false))
                    })?;
                    send(
                        tx,
                        Msg::SyncHello {
                            group_id: id.to_owned(),
                            local_epoch: epoch,
                            sync_vector: vector,
                            held_sha256s: vec![],
                        },
                    );
                }
            }
            Msg::SyncHello {
                local_epoch,
                sync_vector,
                ..
            } => {
                let remote = to_storage_vector(sync_vector)?;
                self.service.with_group_storage(|s| {
                    let g = group(s, id)?;
                    let from = member(s, id, peer)?;
                    let control_delivered = g.pending_control_epoch.is_some_and(|epoch| {
                        local_epoch >= epoch
                            && from.state == GroupMemberState::Active
                            && (g.status == GroupStatus::Dissolved || peer == g.owner_device_id)
                    });
                    if control_delivered {
                        s.set_group_status(id, g.status, None, g.updated_at).db()?;
                    }
                    known
                        .entry(id.to_owned())
                        .and_modify(|e| *e = (*e).max(local_epoch.min(g.epoch)))
                        .or_insert(local_epoch.min(g.epoch));
                    if local_epoch < g.epoch {
                        send_next_group_manifest(s, &g, &from, local_epoch, local, tx)?;
                    } else if local_epoch == g.epoch
                        && g.status == GroupStatus::Active
                        && from.state == GroupMemberState::Active
                    {
                        let keys = send_batch(s, id, tx, &remote, from.joined_epoch)?;
                        if !keys.contains(&g.epoch) {
                            send_epoch_keys(s, id, g.epoch, tx)?;
                        }
                    } else if g.status == GroupStatus::Left
                        && from.state == GroupMemberState::Active
                    {
                        send_pending_leave(s, id, tx)?;
                    }
                    Ok(((), control_delivered))
                })?;
            }
            Msg::SyncRequest { sync_vector, .. } => {
                let remote = to_storage_vector(sync_vector)?;
                self.service.with_group_storage(|s| {
                    if group(s, id)?.status == GroupStatus::Active {
                        let from = active(s, id, peer)?;
                        send_batch(s, id, tx, &remote, from.joined_epoch)?;
                    }
                    Ok(((), false))
                })?;
            }
            Msg::Event { hop, envelope, .. } => {
                if hop > 1 {
                    return Err(CoreError::InvalidInput);
                }
                self.accept_group_events(peer, tx, id, local, peers, vec![envelope], Some(hop))?;
            }
            Msg::SyncBatch {
                events, has_more, ..
            } => {
                if events.len() > WINDOW {
                    return Err(CoreError::InvalidInput);
                }
                if self.accept_group_events(peer, tx, id, local, peers, events, None)? && has_more {
                    self.service.with_group_storage(|s| {
                        let g = group(s, id)?;
                        if g.status == GroupStatus::Active {
                            send(
                                tx,
                                Msg::SyncRequest {
                                    group_id: id.to_owned(),
                                    sync_vector: to_wire_vector(s, id)?,
                                },
                            );
                        }
                        Ok(((), false))
                    })?;
                }
            }
            Msg::Ack { entries, .. } => self.merge_group_acks(id, local, peer, entries)?,
            Msg::AckSummary { entries, .. } => self.merge_group_summary(id, peer, entries)?,
            Msg::ReadProofs { proofs, .. } => {
                self.accept_group_read_proofs(id, local, peer, proofs)?
            }
            _ => return Err(CoreError::InvalidInput),
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_group_events(
        &self,
        peer: &str,
        tx: &SessionSender,
        id: &str,
        local: &str,
        peers: &HashMap<String, SessionSender>,
        events: Vec<SignedGroupEnvelope>,
        hop: Option<u8>,
    ) -> Result<bool> {
        let mut ack = Vec::new();
        let mut leave = false;
        let mut progress = false;
        for env in events {
            let outcome = self.service.with_group_storage(|s| {
                let g = group(s, id)?;
                if g.status != GroupStatus::Active
                    || env.group_id != id
                    || !valid_id(&env.msg_id)
                    || !valid_seq(env.sender_gen)
                    || !valid_seq(env.sender_seq)
                    || env.epoch > g.epoch
                    || env.ciphertext_hex.is_empty()
                    || env.ciphertext_hex.len() > SYNC_BYTES - 2048
                    || env.hlc_ms > current_unix_millis().saturating_add(MAX_CLOCK_SKEW_MS)
                {
                    return Err(CoreError::InvalidInput);
                }
                let remote = member(s, id, peer)?;
                let me = active(s, id, local)?;
                if env.epoch < me.joined_epoch.max(remote.joined_epoch)
                    || (remote.state != GroupMemberState::Active
                        && !(env.event_kind == "member_leave" && peer == env.sender_id))
                {
                    return Err(CoreError::IdentityVerificationFailed);
                }
                let historical = manifest(s, id, env.epoch)?.manifest;
                let author = historical_member(&historical, &env.sender_id)?;
                let sender = member(s, id, &env.sender_id)?;
                let original = peer == env.sender_id;
                let after_leave = if let Some(last) = sender.leave_seq {
                    s.group_leave_epoch(id, &env.sender_id).db()?.is_some_and(
                        |(epoch, generation)| {
                            env.epoch > epoch
                                || (env.epoch == epoch
                                    && (env.sender_gen != generation || env.sender_seq > last))
                        },
                    )
                } else {
                    false
                };
                if author.member_slot != env.sender_slot
                    || after_leave
                    || (hop.is_some()
                        && !original
                        && !(hop == Some(1) && is_hub(s, &g, peer, local, peers)?))
                    || (env.event_kind == "member_leave"
                        && historical.owner_device_id == env.sender_id)
                {
                    return Err(CoreError::IdentityVerificationFailed);
                }
                let certificate =
                    cert(s, id, env.epoch, &env.sender_id)?.ok_or(CoreError::Unavailable)?;
                let (ed, _) = verify_group_subkey_cert(&certificate, &author.spki_bytes()?)?;
                verify_envelope_signature(&env, &ed)?;
                let kind = event_kind(&env.event_kind)?;
                let plaintext = s
                    .get_group_sender_key(id, env.epoch, &env.sender_id)
                    .db()?
                    .map(|key| {
                        let key = Zeroizing::new(secret_from_bytes(key)?);
                        decrypt_group_envelope(&env, &key)
                    })
                    .transpose()?;
                let asset = plaintext
                    .as_ref()
                    .map(|p| super::group_assets::asset_metadata(id, &env.sender_id, p, env.hlc_ms))
                    .transpose()?
                    .flatten();
                let bit = |slot| 1u64 << slot;
                let row = event_row(
                    &env,
                    current_unix_millis(),
                    plaintext.as_ref().map(json_text).transpose()?,
                    bit(me.member_slot) | bit(env.sender_slot),
                    false,
                )?;
                let result = s.insert_group_event_with_asset(&row, asset.as_ref()).db()?;
                if result != GroupEventInsertOutcome::ForkConflict
                    && env.sender_id == local
                    && s.get_sender_cursor(id).db()?.is_some_and(|cursor| {
                        cursor.sender_gen == env.sender_gen && cursor.last_seq < env.sender_seq
                    })
                {
                    // Only advance from an envelope signed by our own historical key.
                    s.advance_sender_cursor_to(id, env.sender_gen, env.sender_seq)
                        .db()?;
                }
                let forward = if result == GroupEventInsertOutcome::Inserted {
                    let from_hub = hop != Some(0) || is_hub(s, &g, peer, local, peers)?;
                    live_targets(s, &g, local, peers, Some((peer, from_hub)), env.epoch)?
                } else {
                    vec![]
                };
                Ok((
                    (
                        result,
                        forward,
                        kind == GroupEventKind::MemberLeave && g.owner_device_id == local,
                    ),
                    result == GroupEventInsertOutcome::Inserted,
                ))
            });
            let Ok((outcome, targets, is_leave)) = outcome else {
                continue;
            };
            if outcome == GroupEventInsertOutcome::ForkConflict {
                crate::diag_log::log_warn(
                    "group",
                    format!(
                        "群消息序号冲突：sender={}, gen={}, seq={}",
                        crate::diag_log::short_id(&env.sender_id),
                        env.sender_gen,
                        env.sender_seq
                    ),
                );
                continue;
            }
            progress |= outcome == GroupEventInsertOutcome::Inserted;
            ack.push(WireAckEntry {
                sender_slot: env.sender_slot,
                sender_gen: env.sender_gen,
                upto_seq: env.sender_seq,
                watermark: false,
            });
            leave |= is_leave;
            send_live(peers, targets, env, 1);
        }
        if !ack.is_empty() {
            if hop.is_none() {
                let vector = self
                    .service
                    .with_group_storage(|s| Ok((to_wire_vector(s, id)?, false)))?;
                let mut watermarks = Vec::new();
                ack.retain(|entry| {
                    let contiguous = vector
                        .iter()
                        .find(|v| {
                            v.sender_slot == entry.sender_slot && v.sender_gen == entry.sender_gen
                        })
                        .map_or(0, |v| v.contiguous_seq);
                    if contiguous < entry.upto_seq {
                        return true;
                    }
                    if !watermarks.iter().any(|v: &WireAckEntry| {
                        v.sender_slot == entry.sender_slot && v.sender_gen == entry.sender_gen
                    }) {
                        watermarks.push(WireAckEntry {
                            sender_slot: entry.sender_slot,
                            sender_gen: entry.sender_gen,
                            upto_seq: contiguous,
                            watermark: true,
                        });
                    }
                    false
                });
                ack.extend(watermarks);
            }
            send(
                tx,
                Msg::Ack {
                    group_id: id.to_owned(),
                    entries: ack,
                },
            );
        }
        if leave {
            self.owner_change(id, None, false)?;
        }
        Ok(progress)
    }

    pub(crate) fn record_group_reads(&self, id: &str, through: i64, seen: &[String]) -> Result<()> {
        if seen.len() > MAX_GROUP_READ_IDS {
            return Err(CoreError::InvalidInput);
        }
        let local = self.local_id.to_string();
        self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active {
                return Ok(((), false));
            }
            let me = active(s, id, &local)?;
            let mut epochs = BTreeMap::<_, Vec<_>>::new();
            for event_id in seen {
                let Some((sender, message)) = event_id.split_once(':') else {
                    continue;
                };
                if sender == local || sender.len() != 64 || !valid_id(message) {
                    continue;
                }
                let Some(event) = s.group_event_for_receipt(id, sender, message).db()? else {
                    continue;
                };
                if !event.event_kind.is_message()
                    || event.plaintext_json.is_none()
                    || event.hlc_ms > through
                    || event.epoch < me.joined_epoch
                    || s.group_message_read_mask(&event).db()? & (1 << me.member_slot) != 0
                {
                    continue;
                }
                epochs
                    .entry(event.epoch)
                    .or_default()
                    .push((event.sender_id, event.msg_id));
            }
            let mut changed = false;
            for (epoch, mut messages) in epochs {
                messages.sort_unstable();
                messages.dedup();
                for chunk in messages.chunks(WINDOW) {
                    let mut proof = WireGroupReadProof {
                        epoch,
                        reader_id: local.clone(),
                        messages: chunk.to_vec(),
                        signature_hex: String::new(),
                    };
                    let payload = read_proof_payload(id, &proof)?;
                    proof.signature_hex = encode_hex(&self.local_signer.sign_sha256_der(&payload)?);
                    changed |= save_read_proof(s, id, &proof)?;
                }
            }
            Ok(((), changed))
        })
    }

    fn accept_group_read_proofs(
        &self,
        id: &str,
        local: &str,
        peer: &str,
        proofs: Vec<WireGroupReadProof>,
    ) -> Result<()> {
        if proofs.len() > READ_PROOF_BATCH {
            return Err(CoreError::InvalidInput);
        }
        self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            if g.status != GroupStatus::Active {
                return Err(CoreError::InvalidInput);
            }
            let min_epoch = active(s, id, local)?
                .joined_epoch
                .max(active(s, id, peer)?.joined_epoch);
            let mut changed = false;
            for proof in &proofs {
                if proof.epoch < min_epoch
                    || proof.epoch > g.epoch
                    || proof.messages.is_empty()
                    || proof.messages.len() > WINDOW
                    || proof.signature_hex.len() > 256
                    || !proof.messages.windows(2).all(|pair| pair[0] < pair[1])
                {
                    continue;
                }
                let m = manifest(s, id, proof.epoch)?.manifest;
                let Ok(reader) = historical_member(&m, &proof.reader_id) else {
                    continue;
                };
                if !proof.messages.iter().all(|(sender, message)| {
                    sender != &proof.reader_id
                        && valid_id(message)
                        && historical_member(&m, sender).is_ok()
                }) {
                    continue;
                }
                let Ok(signature) = decode_hex(&proof.signature_hex) else {
                    continue;
                };
                if verify_p256_sha256_der(
                    &reader.spki_bytes()?,
                    &read_proof_payload(id, proof)?,
                    &signature,
                )
                .is_ok()
                {
                    changed |= save_read_proof(s, id, proof)?;
                }
            }
            Ok(((), changed))
        })
    }

    fn merge_group_acks(
        &self,
        id: &str,
        local: &str,
        peer: &str,
        entries: Vec<WireAckEntry>,
    ) -> Result<()> {
        if entries.len() > WINDOW {
            return Err(CoreError::InvalidInput);
        }
        let peers = self.group_connections(id)?;
        let updates = self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            let acker = active(s, id, peer)?;
            let aggregate = g.status == GroupStatus::Active && is_hub(s, &g, local, local, &peers)?;
            let mut updated = vec![];
            let local_slot = member(s, id, local)?.member_slot;
            let bit = 1u64 << acker.member_slot;
            for e in entries {
                if e.sender_slot >= 64 || !valid_seq(e.sender_gen) || !valid_seq(e.upto_seq) {
                    continue;
                }
                let entry_updates = if e.watermark {
                    s.merge_group_watermark_ack(id, e.sender_slot, e.sender_gen, e.upto_seq, bit)
                        .db()?
                } else {
                    s.merge_group_event_ack_mask(id, e.sender_slot, e.sender_gen, e.upto_seq, bit)
                        .db()?
                        .filter(|(changed, _)| *changed)
                        .map(|(_, mask)| (e.upto_seq, mask))
                        .into_iter()
                        .collect()
                };
                for (seq, mask) in entry_updates {
                    if local_slot == e.sender_slot {
                        s.clear_group_outbox_flag(id, local, e.sender_gen, seq)
                            .db()?;
                    }
                    updated.push((e.sender_slot, e.sender_gen, seq, mask));
                }
            }
            let changed = !updated.is_empty();
            Ok((if aggregate { updated } else { vec![] }, changed))
        })?;
        self.queue_group_acks(id, updates)
    }

    fn queue_group_acks(&self, id: &str, updates: Vec<(u16, u64, u64, u64)>) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut pending = self.group_acks.lock().map_err(|_| CoreError::Unavailable)?;
        for (slot, gen, seq, mask) in updates {
            if pending.entries.len() >= 4096 {
                break;
            }
            *pending
                .entries
                .entry((id.to_owned(), slot, gen, seq))
                .or_default() |= mask;
        }
        pending
            .deadline
            .get_or_insert_with(|| Instant::now() + ACK_DELAY);
        Ok(())
    }

    fn merge_group_summary(
        &self,
        id: &str,
        peer: &str,
        entries: Vec<WireAckSummaryEntry>,
    ) -> Result<()> {
        if entries.len() > WINDOW {
            return Err(CoreError::InvalidInput);
        }
        let local = self.local_id.to_string();
        let peers = self.group_connections(id)?;
        let updates = self.service.with_group_storage(|s| {
            let g = group(s, id)?;
            active(s, id, peer)?;
            if g.status != GroupStatus::Active || !is_hub(s, &g, peer, &local, &peers)? {
                return Err(CoreError::IdentityVerificationFailed);
            }
            let allowed = s
                .list_group_members(id)
                .db()?
                .into_iter()
                .filter(|m| m.state == GroupMemberState::Active)
                .fold(0u64, |mask, m| mask | 1u64 << m.member_slot);
            let mut updates = Vec::new();
            for e in entries {
                if e.sender_slot >= 64 || !valid_seq(e.sender_gen) || !valid_seq(e.sender_seq) {
                    continue;
                }
                if let Some((true, mask)) = s
                    .merge_group_event_ack_mask(
                        id,
                        e.sender_slot,
                        e.sender_gen,
                        e.sender_seq,
                        e.acked_mask & allowed,
                    )
                    .db()?
                {
                    updates.push((e.sender_slot, e.sender_gen, e.sender_seq, mask));
                }
            }
            let changed = !updates.is_empty();
            let local_hub = changed && is_hub(s, &g, &local, &local, &peers)?;
            Ok((if local_hub { updates } else { vec![] }, changed))
        })?;
        self.queue_group_acks(id, updates)
    }

    pub(super) fn flush_group_acks(&self, now: Instant) {
        let entries = {
            let Ok(mut pending) = self.group_acks.lock() else {
                return;
            };
            if pending.deadline.is_none_or(|deadline| now < deadline) {
                return;
            }
            pending.deadline = None;
            std::mem::take(&mut pending.entries)
        };
        let local = self.local_id.to_string();
        let mut grouped = BTreeMap::<String, Vec<_>>::new();
        for ((id, slot, gen, seq), mask) in entries {
            grouped.entry(id).or_default().push(WireAckSummaryEntry {
                sender_slot: slot,
                sender_gen: gen,
                sender_seq: seq,
                acked_mask: mask,
            });
        }
        for (id, entries) in grouped {
            let Ok(peers) = self.group_connections(&id) else {
                continue;
            };
            let _ = self.service.with_group_storage(|s| {
                let g = group(s, &id)?;
                if g.status != GroupStatus::Active || !is_hub(s, &g, &local, &local, &peers)? {
                    return Ok(((), false));
                }
                for target in live_targets(s, &g, &local, &peers, None, g.epoch)? {
                    for batch in entries.chunks(WINDOW) {
                        send(
                            &peers[&target],
                            Msg::AckSummary {
                                group_id: id.clone(),
                                entries: batch.to_vec(),
                            },
                        );
                    }
                }
                Ok(((), false))
            });
        }
    }
}

fn save_read_proof(s: &Storage, id: &str, proof: &WireGroupReadProof) -> Result<bool> {
    s.save_group_read_proof(
        id,
        proof.epoch,
        &proof.reader_id,
        proof
            .messages
            .iter()
            .map(|(sender, message)| (sender.as_str(), message.as_str())),
        &json(proof)?,
    )
    .db()
}

fn event_kind(kind: &str) -> Result<GroupEventKind> {
    GroupEventKind::from_db(kind, 0)
        .map_err(|_| CoreError::InvalidInput)
        .and_then(|k| {
            if k == GroupEventKind::Tombstone {
                Err(CoreError::InvalidInput)
            } else {
                Ok(k)
            }
        })
}

fn event_row(
    env: &SignedGroupEnvelope,
    received_at: i64,
    plaintext_json: Option<String>,
    acked_mask: u64,
    local_outbox: bool,
) -> Result<StoredGroupEvent> {
    Ok(StoredGroupEvent {
        group_id: env.group_id.clone(),
        sender_id: env.sender_id.clone(),
        sender_slot: env.sender_slot,
        sender_gen: env.sender_gen,
        sender_seq: env.sender_seq,
        msg_id: env.msg_id.clone(),
        epoch: env.epoch,
        hlc_ms: env.hlc_ms,
        hlc_counter: env.hlc_counter,
        received_at,
        event_kind: event_kind(&env.event_kind)?,
        plaintext_json,
        raw_envelope: Some(json(env)?),
        ciphertext_hash: decode_hex_32(&env.ciphertext_hash_hex)?.to_vec(),
        acked_mask,
        recalled_by_seq: None,
        local_outbox,
    })
}

fn active_members(s: &Storage, id: &str) -> Result<Vec<StoredGroupMember>> {
    Ok(s.list_group_members(id)
        .db()?
        .into_iter()
        .filter(|m| m.state == GroupMemberState::Active)
        .collect())
}

fn hub_ids(
    g: &StoredGroup,
    local: &str,
    peers: &HashMap<String, SessionSender>,
    members: &[StoredGroupMember],
) -> Result<Vec<String>> {
    let mut hubs: Vec<String> = parse(g.hub_ids_json.as_bytes())?;
    hubs.retain(|id| {
        members.iter().any(|m| m.device_id == *id) && (id == local || peers.contains_key(id))
    });
    if hubs.is_empty() {
        if let Some(acting) = members
            .iter()
            .filter(|m| m.device_id == local || peers.contains_key(&m.device_id))
            .min_by_key(|m| m.member_slot)
        {
            hubs.push(acting.device_id.clone());
        }
    }
    Ok(hubs)
}

fn is_hub(
    s: &Storage,
    g: &StoredGroup,
    device: &str,
    local: &str,
    peers: &HashMap<String, SessionSender>,
) -> Result<bool> {
    Ok(hub_ids(g, local, peers, &active_members(s, &g.id)?)?
        .iter()
        .any(|h| h == device))
}

fn live_targets(
    s: &Storage,
    g: &StoredGroup,
    local: &str,
    peers: &HashMap<String, SessionSender>,
    incoming: Option<(&str, bool)>,
    event_epoch: u32,
) -> Result<Vec<String>> {
    let mut members = active_members(s, &g.id)?;
    members.retain(|member| member.joined_epoch <= event_epoch);
    let hubs = hub_ids(g, local, peers, &members)?;
    if !hubs.iter().any(|id| id == local) {
        return Ok(if incoming.is_none() {
            hubs.into_iter().take(1).collect()
        } else {
            vec![]
        });
    }
    let primary = hubs.first().is_some_and(|h| h == local);
    // A backup hub can be the only link for one of its connected leaves. It
    // delivers relayed traffic on those links without forwarding to other hubs.
    let serve_leaves = primary || incoming.is_some();
    Ok(members
        .into_iter()
        .filter(|m| {
            let id = &m.device_id;
            let hub = hubs.contains(id);
            id != local
                && peers.contains_key(id)
                && match incoming {
                    Some((peer, relayed)) => {
                        id != peer && (if hub { !relayed } else { serve_leaves })
                    }
                    None => hub || primary,
                }
        })
        .map(|m| m.device_id)
        .collect())
}

fn send_live(
    peers: &HashMap<String, SessionSender>,
    mut targets: Vec<String>,
    env: SignedGroupEnvelope,
    hop: u8,
) {
    if let Some(last) = targets.pop() {
        for target in targets {
            send(
                &peers[&target],
                Msg::Event {
                    group_id: env.group_id.clone(),
                    hop,
                    envelope: env.clone(),
                },
            );
        }
        send(
            &peers[&last],
            Msg::Event {
                group_id: env.group_id.clone(),
                hop,
                envelope: env,
            },
        );
    }
}

fn send_next_group_manifest(
    s: &Storage,
    group: &StoredGroup,
    remote: &StoredGroupMember,
    known_epoch: u32,
    local: &str,
    tx: &SessionSender,
) -> Result<()> {
    let next = known_epoch.saturating_add(1).max(remote.joined_epoch);
    if next
        > remote
            .removed_at_epoch
            .unwrap_or(group.epoch)
            .min(group.epoch)
    {
        return Ok(());
    }
    let Some(record) = s.get_group_manifest(&group.id, next).db()? else {
        // This device joined after the requested epoch and cannot serve this history.
        return Ok(());
    };
    if known_epoch == 0 && record.signer_device_id != local {
        return Ok(());
    }
    let m = from_stored(record)?;
    send(
        tx,
        Msg::ManifestSync {
            group_id: group.id.clone(),
            manifests: vec![m],
            subkeys: vec![],
            key_wraps: vec![],
        },
    );
    Ok(())
}

fn send_epoch_keys(s: &Storage, id: &str, epoch: u32, tx: &SessionSender) -> Result<()> {
    for rows in s.group_subkey_certs(id, epoch).db()?.chunks(WINDOW) {
        let subkeys = rows.iter().map(|row| parse(row)).collect::<Result<_>>()?;
        send(
            tx,
            Msg::ManifestSync {
                group_id: id.to_owned(),
                manifests: vec![],
                subkeys,
                key_wraps: vec![],
            },
        );
    }
    for rows in s.list_group_key_wraps(id, epoch).db()?.chunks(WINDOW) {
        let key_wraps = rows.iter().map(|row| parse(row)).collect::<Result<_>>()?;
        send(
            tx,
            Msg::ManifestSync {
                group_id: id.to_owned(),
                manifests: vec![],
                subkeys: vec![],
                key_wraps,
            },
        );
    }
    Ok(())
}

fn send_pending_leave(s: &Storage, id: &str, tx: &SessionSender) -> Result<()> {
    let Some(raw) = s.pending_group_leave(id).db()? else {
        return Ok(());
    };
    let env: SignedGroupEnvelope = parse(&raw)?;
    if let Some(cert) = cert(s, id, env.epoch, &env.sender_id)? {
        send(
            tx,
            Msg::ManifestSync {
                group_id: id.to_owned(),
                manifests: vec![],
                subkeys: vec![cert],
                key_wraps: vec![],
            },
        );
    }
    send(
        tx,
        Msg::Event {
            group_id: id.to_owned(),
            hop: 0,
            envelope: env,
        },
    );
    Ok(())
}

fn send_batch(
    s: &Storage,
    id: &str,
    tx: &SessionSender,
    vector: &[SyncVectorEntry],
    joined_epoch: u32,
) -> Result<Vec<u32>> {
    let rows = s
        .list_group_events_missing_between(id, vector, joined_epoch, None, WINDOW + 1)
        .db()?;
    let mut events = Vec::new();
    let mut size = 256;
    let mut more = false;
    let mut epochs = Vec::new();
    for entry in rows {
        let Some(raw) = entry.raw_envelope else {
            continue;
        };
        if events.len() >= WINDOW || (!events.is_empty() && size + raw.len() + 1 > SYNC_BYTES) {
            more = true;
            break;
        }
        size += raw.len() + 1;
        if !epochs.contains(&entry.epoch) {
            epochs.push(entry.epoch);
        }
        events.push(parse(&raw)?);
    }
    if !events.is_empty() {
        for &epoch in &epochs {
            send_epoch_keys(s, id, epoch, tx)?;
        }
        let msg = Msg::SyncBatch {
            group_id: id.to_owned(),
            events,
            has_more: more,
            truncated_ranges: vec![],
        };
        if fits(&msg) {
            send(tx, msg);
        }
    }
    Ok(epochs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use crate::service::CoreService;
    use crate::tls_identity::{tests::TestExternalP256Signer, ExternalP256Signer};

    fn setup(
        name: &str,
    ) -> (
        Arc<CoreService>,
        Arc<LanRuntime>,
        Arc<dyn ExternalP256Signer>,
    ) {
        let service = Arc::new(CoreService::open_in_memory(&crate::test_database_key()).unwrap());
        let signer: Arc<dyn ExternalP256Signer> = TestExternalP256Signer::generate();
        let rt = LanRuntime::start(service.clone(), signer.clone(), name.into(), 0).unwrap();
        (service, rt, signer)
    }

    fn pair(a: &LanRuntime, b: &LanRuntime) {
        let id = b.local_id.to_string();
        a.service
            .with_storage(
                |s| {
                    s.save_device(&dropcat_storage::Device {
                        id: id.clone(),
                        public_key: b.local_spki.clone(),
                        name: b.display_name(),
                        note: None,
                        last_known_address: None,
                        pairing_state: PairingState::PendingConfirmation,
                        pinned_at: None,
                    })?;
                    s.update_pairing_state(&id, PairingState::CommitUncertain)?;
                    s.update_pairing_state(&id, PairingState::Available)
                },
                true,
            )
            .unwrap();
    }

    fn connect(a: &Arc<LanRuntime>, b: &Arc<LanRuntime>) {
        a.connect_paired(
            b.local_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, b.listen_port())),
        )
        .unwrap();
        wait(|| a.online_peers().len() == 1 && b.online_peers().len() == 1);
    }

    fn wait(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(9);
        while !ready() {
            assert!(Instant::now() < deadline, "group state did not converge");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stored(service: &CoreService, id: &str) -> Option<StoredGroup> {
        service.with_storage(|s| s.get_group(id), false).unwrap().0
    }

    fn received(service: &CoreService, id: &str, msg: &str, text: &str) -> bool {
        let event = service
            .with_storage(|s| s.find_group_event_by_msg_id(id, msg), false)
            .unwrap()
            .0;
        event
            .and_then(|e| e.plaintext_json)
            .and_then(|p| parse::<GroupEventPayload>(p.as_bytes()).ok())
            == Some(GroupEventPayload::Text { text: text.into() })
    }

    #[test]
    fn real_tcp_group_read_proofs_survive_reconnect_without_counting_delivery() {
        use crate::service::GroupRequest;
        let (sa, a, _) = setup("A");
        let (sb, b, b_signer) = setup("B");
        let (_sc, c, _) = setup("C");
        for rt in [&a, &b, &c] {
            rt.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
        }
        let a_id = a.local_id.to_string();
        let b_id = b.local_id.to_string();
        let c_id = c.local_id.to_string();
        for peer in [&b, &c] {
            pair(&a, peer);
            pair(peer, &a);
        }
        connect(&a, &b);
        sa.update_authenticated_peer_endpoint(&c_id, "C", None, Some(GROUP_CHAT_MINOR))
            .unwrap();
        let id = a
            .create_group("Read receipts", &[b_id.clone(), c_id.clone()])
            .unwrap();
        wait(|| stored(&sb, &id).is_some());
        let first = a.send_group_text(&id, "first", false).unwrap();
        let second = a.send_group_text(&id, "second", false).unwrap();
        let first_id = format!("{a_id}:{first}");
        let second_id = format!("{a_id}:{second}");
        wait(|| received(&sb, &id, &first, "first") && received(&sb, &id, &second, "second"));
        wait(|| {
            sa.with_storage(|s| s.find_group_event_by_msg_id(&id, &first), false)
                .unwrap()
                .0
                .is_some_and(|event| event.acked_mask.count_ones() == 2)
        });
        let timeline = |service: &CoreService, rt: &LanRuntime| {
            service
                .group_request(
                    Some(rt),
                    GroupRequest::Timeline {
                        group_id: id.clone(),
                        limit: None,
                    },
                )
                .unwrap()
        };
        let read = |unit: &serde_json::Value, event_id: &str, reader: &str| {
            unit["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["id"] == event_id)
                .unwrap()["read_members"]
                .as_array()
                .unwrap()
                .iter()
                .find(|member| member["id"] == reader)
                .unwrap()["read"]
                .as_bool()
                .unwrap()
        };
        assert!(!read(&timeline(&sa, &a), &first_id, &b_id));
        let received_timeline = timeline(&sb, &b);
        assert!(received_timeline["read_pending_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|seen| seen == &first_id));
        let through = received_timeline["latest"].as_i64().unwrap();
        let first_only = || GroupRequest::Read {
            group_id: id.clone(),
            through,
            seen: vec![first_id.clone()],
        };
        let mut forged = WireGroupReadProof {
            epoch: 1,
            reader_id: c_id.clone(),
            messages: vec![(a_id.clone(), first.clone())],
            signature_hex: String::new(),
        };
        forged.signature_hex = encode_hex(
            &b_signer
                .sign_sha256_der(&read_proof_payload(&id, &forged).unwrap())
                .unwrap(),
        );
        a.accept_group_read_proofs(&id, &a_id, &b_id, vec![forged])
            .unwrap();
        assert!(!read(&timeline(&sa, &a), &first_id, &c_id));
        b.stop();
        wait(|| a.online_peers().is_empty());
        let restarted = LanRuntime::start(sb.clone(), b_signer, "B".into(), 0).unwrap();
        restarted
            .auto_reconnect_paused_for_test
            .store(true, Ordering::Release);
        sb.group_request(Some(&restarted), first_only()).unwrap();
        sb.group_request(Some(&restarted), first_only()).unwrap();
        let pending = timeline(&sb, &restarted);
        assert_eq!(pending["read_pending_ids"], serde_json::json!([second_id]));
        assert!(!read(&timeline(&sa, &a), &first_id, &b_id));
        connect(&a, &restarted);
        wait(|| read(&timeline(&sa, &a), &first_id, &b_id));
        let result = timeline(&sa, &a);
        assert!(!read(&result, &first_id, &c_id));
        assert!(!read(&result, &second_id, &b_id));
        for rt in [&a, &restarted, &c] {
            rt.stop();
        }
    }

    #[test]
    fn real_tcp_group_creation_directly_adds_offline_members() {
        use crate::service::GroupRequest;

        let (sa, a, _) = setup("A");
        let (sb, b, b_signer) = setup("B");
        let (sc, c, c_signer) = setup("C");
        a.auto_reconnect_paused_for_test
            .store(true, Ordering::Release);
        for peer in [&b, &c] {
            peer.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
            pair(&a, peer);
            pair(peer, &a);
            connect(&a, peer);
            let id = peer.local_id.to_string();
            wait(|| {
                sa.with_storage(|s| s.device_protocol_minor(&id), false)
                    .unwrap()
                    .0
                    == Some(crate::PROTOCOL_VERSION.minor)
            });
            peer.stop();
            wait(|| a.online_peers().is_empty());
        }
        let selected = [b.local_id.to_string(), c.local_id.to_string()];
        let list = sa.group_request(Some(&a), GroupRequest::List).unwrap();
        for id in &selected {
            assert!(list["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == *id && item["unavailable_reason"].is_null()));
        }
        assert!(a.create_group("Empty", &[]).is_err());
        assert!(a
            .create_group("Duplicate", &[selected[0].clone(), selected[0].clone()])
            .is_err());
        let created = sa
            .group_request(
                Some(&a),
                GroupRequest::Create {
                    name: "Project".into(),
                    members: selected.to_vec(),
                },
            )
            .unwrap();
        let id = created["id"].as_str().unwrap();
        let timeline = |service: &CoreService, runtime: &LanRuntime| {
            service
                .group_request(
                    Some(runtime),
                    GroupRequest::Timeline {
                        group_id: id.into(),
                        limit: Some(1),
                    },
                )
                .unwrap()
        };
        let notice = timeline(&sa, &a)["events"][0].clone();
        assert_eq!(notice["kind"], "group_created");
        assert_eq!(notice["payload"]["text"], "A邀请B，C加入群聊");
        let list = sa.group_request(Some(&a), GroupRequest::List).unwrap();
        assert_eq!(
            list["groups"][0]["latest_preview"],
            notice["payload"]["text"]
        );
        assert!(list["groups"][0]["latest_sender"].is_null());
        assert!(stored(&sb, id).is_none());
        let message = a.send_group_text(id, "while offline", false).unwrap();
        let owner_list = sa.group_request(Some(&a), GroupRequest::List).unwrap();
        assert_eq!(owner_list["groups"][0]["latest_sender"], "我");
        let b = LanRuntime::start(sb.clone(), b_signer, "B".into(), 0).unwrap();
        let c = LanRuntime::start(sc.clone(), c_signer, "C".into(), 0).unwrap();
        connect(&a, &b);
        a.connect_paired(
            c.local_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, c.listen_port())),
        )
        .unwrap();
        wait(|| {
            received(&sb, id, &message, "while offline")
                && received(&sc, id, &message, "while offline")
        });
        for (service, runtime) in [(&sb, &b), (&sc, &c)] {
            let details = timeline(service, runtime);
            assert_eq!(details["status"], "active");
            assert_eq!(details["events"][0], notice);
            assert_eq!(details["events"][1]["payload"]["text"], "while offline");
            assert_eq!(details["events"].as_array().unwrap().len(), 2);
            let groups = service
                .group_request(Some(runtime), GroupRequest::List)
                .unwrap();
            assert_eq!(groups["groups"][0]["latest_preview"], "while offline");
            assert_eq!(groups["groups"][0]["latest_sender"], "A");
            assert_eq!(groups["groups"][0]["unread"], 1);
        }
        let owner_id = a.local_id.to_string();
        let assert_member_name = |details: &serde_json::Value, id: &str, expected: &str| {
            let entry = details["members"].as_array().unwrap().iter()
                .find(|entry| entry["id"] == id).unwrap();
            assert_eq!(entry["name"], expected);
        };
        let assert_sender_name = |expected: &str| {
            let details = timeline(&sb, &b);
            assert_member_name(&details, &owner_id, expected);
            assert_eq!(details["events"][0], notice);
            let list = sb.group_request(Some(&b), GroupRequest::List).unwrap();
            assert_eq!(list["groups"][0]["latest_sender"], expected);
        };
        assert_member_name(&timeline(&sb, &b), &selected[1], "C"); // No direct device record for C.
        a.set_display_name("自定义名称".into());
        wait(|| [&sb, &sc].into_iter().all(|service| {
            service.device_snapshot().unwrap().devices.iter()
                .any(|device| device.id == owner_id && device.name == "自定义名称")
        }));
        assert_member_name(&timeline(&sa, &a), &owner_id, "自定义名称");
        assert_sender_name("自定义名称");
        sb.update_device_note(&owner_id, Some("  本机备注  ".into())).unwrap();
        assert_sender_name("本机备注 (自定义名称)");
        assert_member_name(&timeline(&sc, &c), &owner_id, "自定义名称");
        a.set_display_name("A".into());
        wait(|| sb.device_snapshot().unwrap().devices.iter()
            .any(|device| device.id == owner_id && device.name == "A"));
        assert_sender_name("本机备注 (A)");
        sb.update_device_note(&owner_id, Some(" \t ".into())).unwrap();
        assert_sender_name("A");
        sb.update_device_note(&owner_id, None).unwrap();
        assert_sender_name("A");
        for rt in [&a, &b, &c] {
            rt.stop();
        }
    }

    #[test]
    fn real_tcp_group_owner_adds_offline_member_without_old_history() {
        use crate::service::GroupRequest;
        let (sa, a, _) = setup("A");
        let (sb, b, _) = setup("B");
        let (sc, c, c_signer) = setup("C");
        for rt in [&a, &b, &c] {
            rt.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
        }
        let a_id = a.local_id.to_string();
        let b_id = b.local_id.to_string();
        let c_id = c.local_id.to_string();
        pair(&a, &b);
        pair(&b, &a);
        pair(&b, &c);
        pair(&c, &a);
        connect(&a, &b);
        let candidates = || {
            sa.group_request(Some(&a), GroupRequest::List).unwrap()["candidates"]
                .as_array()
                .unwrap()
                .clone()
        };
        sa.with_storage(
            |s| {
                s.save_device(&dropcat_storage::Device {
                    id: c_id.clone(),
                    public_key: c.local_spki.clone(),
                    name: "C".into(),
                    note: None,
                    last_known_address: None,
                    pairing_state: PairingState::PendingConfirmation,
                    pinned_at: None,
                })
            },
            true,
        )
        .unwrap();
        assert!(candidates()
            .iter()
            .any(|row| row["id"] == c_id && row["unavailable_reason"] == "尚未配对"));
        let id = a.create_group("Project", &[b_id.clone()]).unwrap();
        assert!(a.add_group_members(&id, &[c_id.clone()]).is_err());
        pair(&a, &c);
        assert!(candidates().iter().any(|row| row["id"] == c_id
            && row["unavailable_reason"] == "协议版本未知，请让对方上线验证"));
        assert_eq!(
            a.create_group("Unknown", std::slice::from_ref(&c_id)),
            Err(CoreError::InvalidInput)
        );
        assert_eq!(
            a.add_group_members(&id, std::slice::from_ref(&c_id)),
            Err(CoreError::InvalidInput)
        );
        sa.update_authenticated_peer_endpoint(&c_id, "C", None, Some(GROUP_CHAT_MINOR - 1))
            .unwrap();
        assert!(candidates()
            .iter()
            .any(|row| row["id"] == c_id
                && row["unavailable_reason"] == "对方版本不支持群聊，请升级"));
        assert_eq!(
            a.add_group_members(&id, std::slice::from_ref(&c_id)),
            Err(CoreError::InvalidInput)
        );
        sa.update_authenticated_peer_endpoint(&c_id, "C", None, Some(GROUP_CHAT_MINOR))
            .unwrap();
        assert!(candidates().iter().any(|row| row["id"] == c_id
            && row["unavailable_reason"].is_null()
            && row["add_unavailable_reason"] == "对方需升级后才能加入已有群聊"));
        assert_eq!(
            a.add_group_members(&id, std::slice::from_ref(&c_id)),
            Err(CoreError::InvalidInput)
        );
        a.connect_paired(
            c.local_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, c.listen_port())),
        )
        .unwrap();
        wait(|| {
            sa.with_storage(|s| s.device_protocol_minor(&c_id), false)
                .unwrap()
                .0
                == Some(crate::PROTOCOL_VERSION.minor)
        });
        c.stop();
        wait(|| a.online_peers().len() == 1);
        assert!(candidates().iter().any(|row| row["id"] == c_id
            && row["add_unavailable_reason"].is_null()
            && row["unavailable_reason"].is_null()));
        wait(|| stored(&sb, &id).is_some());
        assert!(b.add_group_members(&id, &[c_id.clone()]).is_err());
        assert!(a.add_group_members(&id, &[b_id]).is_err());
        assert!(a
            .add_group_members(&id, &[c_id.clone(), c_id.clone()])
            .is_err());
        assert_eq!(stored(&sa, &id).unwrap().epoch, 1);
        let old = a.send_group_text(&id, "old", false).unwrap();
        wait(|| received(&sb, &id, &old, "old"));
        sa.group_request(
            Some(&a),
            GroupRequest::AddMembers {
                group_id: id.clone(),
                members: vec![c_id.clone()],
            },
        )
        .unwrap();
        assert!(stored(&sc, &id).is_none());
        wait(|| stored(&sb, &id).is_some_and(|g| g.epoch == 2));
        let new = a.send_group_text(&id, "new", false).unwrap();
        let c = LanRuntime::start(sc.clone(), c_signer, "C".into(), 0).unwrap();
        a.connect_paired(
            c.local_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, c.listen_port())),
        )
        .unwrap();
        wait(|| received(&sb, &id, &new, "new") && received(&sc, &id, &new, "new"));
        let from_c = c.send_group_text(&id, "from C", false).unwrap();
        wait(|| received(&sb, &id, &from_c, "from C"));
        let detail = |s: &CoreService, rt: &LanRuntime| {
            s.group_request(
                Some(rt),
                GroupRequest::Timeline {
                    group_id: id.clone(),
                    limit: None,
                },
            )
            .unwrap()
        };
        let owner = detail(&sa, &a);
        assert_eq!(owner["member_slots_available"], 9);
        let added = |value: &serde_json::Value| {
            value["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["kind"] == "group_members_added")
                .unwrap()
                .clone()
        };
        let remote = detail(&sc, &c);
        assert_eq!(remote["owner_id"], a_id);
        assert_eq!(added(&owner), added(&remote));
        assert_eq!(added(&remote)["payload"]["text"], "A邀请C加入群聊");
        assert!(remote["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["payload"]["text"] != "old"));
        sc.with_storage(
            |s| {
                assert!(s.get_group_manifest(&id, 1)?.is_none());
                assert!(s.get_group_sender_key(&id, 1, &a_id)?.is_none());
                assert_eq!(
                    s.find_group_event_by_msg_id(&id, &new)?.unwrap().sender_seq,
                    1
                );
                Ok(())
            },
            false,
        )
        .unwrap();
        for rt in [&a, &b, &c] {
            rt.stop();
        }
    }

    #[test]
    fn real_tcp_group_owner_renames_and_syncs_offline_member() {
        use crate::service::GroupRequest;

        let (sa, a, _) = setup("A");
        let (sb, b, _) = setup("B");
        let (sc, c, c_signer) = setup("C");
        for rt in [&a, &b, &c] {
            rt.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
        }
        for peer in [&b, &c] {
            pair(&a, peer);
            pair(peer, &a);
        }
        let reconnect_c = |c: &LanRuntime| {
            a.connect_paired(
                c.local_id,
                SocketAddr::from((Ipv4Addr::LOCALHOST, c.listen_port())),
            )
            .unwrap();
        };
        connect(&a, &b);
        reconnect_c(&c);
        let c_id = c.local_id.to_string();
        wait(|| a.online_group_protocol_minors().unwrap().contains_key(&c_id));
        let id = a
            .create_group("Project", &[b.local_id.to_string(), c_id])
            .unwrap();
        wait(|| stored(&sb, &id).is_some() && stored(&sc, &id).is_some());
        c.stop();
        wait(|| a.online_peers().len() == 1);

        let rename = |s: &CoreService, rt: &LanRuntime, name: &str| {
            let request = serde_json::from_value(serde_json::json!({
                "action": "rename", "group_id": id, "name": name,
            }))
            .unwrap();
            s.group_request(Some(rt), request)
        };
        let assert_titles = |s: &CoreService, rt: &LanRuntime, name: &str| {
            let list = s.group_request(Some(rt), GroupRequest::List).unwrap();
            assert_eq!(list["groups"][0]["id"], id);
            assert_eq!(list["groups"][0]["name"], name);
            let detail = s
                .group_request(
                    Some(rt),
                    GroupRequest::Timeline {
                        group_id: id.clone(),
                        limit: None,
                    },
                )
                .unwrap();
            assert_eq!(detail["name"], name);
        };
        assert_eq!(
            rename(&sb, &b, "Unauthorized"),
            Err(CoreError::IdentityVerificationFailed)
        );
        assert_eq!(rename(&sa, &a, " \t "), Err(CoreError::InvalidInput));
        let max_name = "é".repeat(MAX_GROUP_NAME_BYTES / 2);
        assert_eq!(
            rename(&sa, &a, &format!("{max_name}a")),
            Err(CoreError::InvalidInput)
        );
        rename(&sa, &a, " Project ").unwrap();
        assert_eq!(stored(&sa, &id).unwrap().epoch, 1);
        assert_eq!(stored(&sb, &id).unwrap().epoch, 1);
        assert_titles(&sa, &a, "Project");
        assert_titles(&sb, &b, "Project");

        rename(&sa, &a, &format!(" {max_name} ")).unwrap();
        wait(|| stored(&sb, &id).is_some_and(|g| g.epoch == 2));
        assert_titles(&sb, &b, &max_name);
        rename(&sa, &a, " 新项目 ").unwrap();
        assert_titles(&sa, &a, "新项目");
        wait(|| stored(&sb, &id).is_some_and(|g| g.epoch == 3));
        assert_titles(&sb, &b, "新项目");
        assert_titles(&sc, &c, "Project");

        let msg = a.send_group_text(&id, "after renaming", false).unwrap();
        let c = LanRuntime::start(sc.clone(), c_signer, "C".into(), 0).unwrap();
        c.auto_reconnect_paused_for_test.store(true, Ordering::Release);
        reconnect_c(&c);
        wait(|| received(&sc, &id, &msg, "after renaming"));
        assert_titles(&sc, &c, "新项目");
        sc.with_group_storage(|s| {
            let before = manifest(s, &id, 1)?.manifest;
            let intermediate = manifest(s, &id, 2)?.manifest;
            let renamed = manifest(s, &id, 3)?.manifest;
            assert_eq!(intermediate.name, max_name);
            assert_eq!(renamed.members, before.members);
            assert_eq!(renamed.owner_device_id, before.owner_device_id);
            assert_eq!(renamed.hub_ids, before.hub_ids);
            Ok(((), false))
        })
        .unwrap();
        for rt in [&a, &b, &c] {
            rt.stop();
        }
    }

    #[test]
    fn real_tcp_group_sync_and_single_owner_exit() {
        let (sa, a, _) = setup("A");
        let (sb, b, b_signer) = setup("B");
        pair(&a, &b);
        pair(&b, &a);
        connect(&a, &b);
        let id = a
            .create_group("Project", &[b.local_id.to_string()])
            .unwrap();
        wait(|| stored(&sb, &id).is_some_and(|g| g.status == GroupStatus::Active));
        let first = b.send_group_text(&id, "first", false).unwrap();
        wait(|| received(&sa, &id, &first, "first"));
        wait(|| {
            sb.with_storage(|s| s.find_group_event_by_msg_id(&id, &first), false)
                .unwrap()
                .0
                .is_some_and(|ev| ev.acked_mask == 3 && !ev.local_outbox)
        });
        assert!(b.dissolve_group(&id).is_err());
        assert!(a.leave_group(&id).is_err());

        b.stop();
        wait(|| a.online_peers().is_empty());
        let missed = a.send_group_text(&id, "offline", false).unwrap();
        let b = LanRuntime::start(sb.clone(), b_signer.clone(), "B".into(), 0).unwrap();
        connect(&a, &b);
        wait(|| received(&sb, &id, &missed, "offline"));
        let echoed = sb
            .with_storage(|s| s.list_group_timeline(&id, 20), false)
            .unwrap()
            .0;
        assert_eq!(echoed.iter().filter(|e| e.msg_id == missed).count(), 1);

        let successor = b.local_id.to_string();
        b.stop();
        wait(|| a.online_peers().is_empty());
        a.transfer_group_and_leave(&id, &successor).unwrap();
        let departing = stored(&sa, &id).unwrap();
        assert_eq!(departing.status, GroupStatus::Left);
        assert_eq!(departing.pending_control_epoch, Some(2));
        assert!(a.send_group_text(&id, "blocked", false).is_err());
        let b = LanRuntime::start(sb.clone(), b_signer, "B".into(), 0).unwrap();
        connect(&a, &b);
        wait(|| stored(&sb, &id).is_some_and(|g| g.epoch == 2 && g.owner_device_id == successor));
        wait(|| stored(&sa, &id).is_some_and(|g| g.pending_control_epoch.is_none()));
        b.dissolve_group(&id).unwrap();
        assert_eq!(stored(&sb, &id).unwrap().status, GroupStatus::Dissolved);
        assert!(b.send_group_text(&id, "blocked", false).is_err());
        a.stop();
        b.stop();
    }

    #[test]
    fn real_tcp_device_avatar_updates_reconnect_and_clear() {
        let (sa, a, _) = setup("A");
        let (sb, b, b_signer) = setup("B");
        for rt in [&a, &b] {
            rt.auto_reconnect_paused_for_test.store(true, Ordering::Release);
        }
        let avatar = include_bytes!("../tests/fixtures/sample.gif");
        let sender = a.local_id.to_string();
        let received = |data: &[u8]| sb.device_avatars().unwrap().iter().any(|a| {
            a.device_id.as_deref() == Some(sender.as_str()) && a.data == data
        });
        assert_eq!(sa.set_local_avatar(Some(b"not an avatar"), true), Err(CoreError::InvalidInput));
        sa.set_local_avatar(Some(avatar), true).unwrap();
        pair(&a, &b);
        pair(&b, &a);
        connect(&a, &b);
        wait(|| received(avatar));
        let mut next = Vec::new();
        image::DynamicImage::new_rgba8(128, 128)
            .write_to(&mut std::io::Cursor::new(&mut next), image::ImageFormat::Png).unwrap();
        sa.set_local_avatar(Some(&next), false).unwrap();
        wait(|| received(&next));
        b.stop();
        wait(|| a.online_peers().is_empty());
        sa.set_local_avatar(None, false).unwrap();
        let b = LanRuntime::start(sb.clone(), b_signer, "B".into(), 0).unwrap();
        connect(&a, &b);
        wait(|| sb.device_avatars().unwrap().is_empty());
        b.stop();
        a.stop();
    }

    #[test]
    fn real_tcp_group_merges_two_partitions_without_duplicate_events() {
        let (sa, a, _) = setup("A");
        let (sb, b, _) = setup("B");
        let (sc, c, c_signer) = setup("C");
        let (sd, d, d_signer) = setup("D");
        let a_id = a.local_id.to_string();
        a.allow_loopback_probe_for_test
            .store(true, Ordering::Release);
        *a.local_endpoints_override_for_test.lock().unwrap() = Some(vec![]);
        for peer in [&b, &c, &d] {
            pair(&a, peer);
            pair(peer, &a);
            a.connect_paired(
                peer.local_id,
                SocketAddr::from((Ipv4Addr::LOCALHOST, peer.listen_port())),
            )
            .unwrap();
        }
        for rt in [&a, &b, &c, &d] {
            rt.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
        }
        wait(|| a.online_peers().len() == 3);
        let invited = [
            b.local_id.to_string(),
            c.local_id.to_string(),
            d.local_id.to_string(),
        ];
        // B initially joins over its paired link; no endpoint in the other partition can reach it.
        a.online_peers
            .lock()
            .unwrap()
            .get_mut(&invited[0])
            .unwrap()
            .remote_addr
            .clear();
        let id = a.create_group("Partition", &invited).unwrap();
        assert_eq!(
            stored(&sa, &id).unwrap().hub_ids_json,
            json_text(&[&a_id]).unwrap()
        );
        wait(|| {
            [&sb, &sc, &sd]
                .into_iter()
                .all(|s| stored(s, &id).is_some_and(|g| g.status == GroupStatus::Active))
        });
        let before = a.send_group_text(&id, "before", false).unwrap();
        wait(|| {
            [&sb, &sc, &sd]
                .into_iter()
                .all(|s| received(s, &id, &before, "before"))
        });
        let c_port = c.listen_port();
        c.stop();
        d.stop();
        wait(|| a.online_peers().len() == 1);
        let c = LanRuntime::start(sc.clone(), c_signer, "C".into(), c_port).unwrap();
        let d = LanRuntime::start(sd.clone(), d_signer, "D".into(), 0).unwrap();
        for rt in [&c, &d] {
            rt.auto_reconnect_paused_for_test
                .store(true, Ordering::Release);
        }
        let d_id = d.local_id.to_string();
        d.allow_loopback_probe_for_test
            .store(true, Ordering::Release);
        let avatar = include_bytes!("../tests/fixtures/sample.gif");
        sd.set_local_avatar(Some(avatar), true).unwrap();
        let now = Instant::now();
        d.reconnect_group_links(now);
        assert!(!d
            .group_transport_links(&id)
            .unwrap()
            .contains_key(&c.local_id.to_string()));
        d.reconnect_group_links(now + Duration::from_secs(9));
        wait(|| c.group_transport_links(&id).unwrap().contains_key(&d_id));
        let c_id = c.local_id.to_string();
        for (local, rt) in [(&c_id, &c), (&d_id, &d)] {
            let peers = rt.group_connections(&id).unwrap();
            rt.service
                .with_group_storage(|s| {
                    let g = group(s, &id)?;
                    let hubs = hub_ids(&g, local, &peers, &active_members(s, &id)?)?;
                    assert_eq!(hubs.as_slice(), std::slice::from_ref(&c_id));
                    Ok(((), false))
                })
                .unwrap();
        }
        assert!(c.online_peers().is_empty());
        assert!(d.online_peers().is_empty());
        wait(|| sc.device_avatars().unwrap().iter().any(|a| {
            a.device_id.as_deref() == Some(d_id.as_str()) && a.data == avatar
        }));
        assert!(c.send_text_message(&d_id, "not a paired device").is_err());
        let left = b.send_group_text(&id, "left", false).unwrap();
        let right = d.send_group_text(&id, "right", false).unwrap();
        wait(|| received(&sa, &id, &left, "left") && received(&sc, &id, &right, "right"));
        assert!(!received(&sb, &id, &right, "right"));
        assert!(!received(&sd, &id, &left, "left"));
        a.connect_paired(
            c.local_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, c.listen_port())),
        )
        .unwrap();
        wait(|| {
            [&sa, &sb, &sc, &sd]
                .into_iter()
                .all(|s| received(s, &id, &left, "left") && received(s, &id, &right, "right"))
        });
        let timeline = |s: &CoreService| {
            s.with_storage(|db| db.list_group_timeline(&id, 20), false)
                .unwrap()
                .0
                .into_iter()
                .map(|event| event.msg_id)
                .collect::<Vec<_>>()
        };
        let left_sender = b.local_id.to_string();
        let left_id = format!("{left_sender}:{left}");
        let read = |service: &CoreService, rt: &LanRuntime| {
            service
                .group_request(
                    Some(rt),
                    crate::service::GroupRequest::Timeline {
                        group_id: id.clone(),
                        limit: None,
                    },
                )
                .unwrap()
        };
        let through = read(&sd, &d)["latest"].as_i64().unwrap();
        sd.group_request(
            Some(&d),
            crate::service::GroupRequest::Read {
                group_id: id.clone(),
                through,
                seen: vec![left_id.clone()],
            },
        )
        .unwrap();
        wait(|| {
            read(&sb, &b)["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| event["id"] == left_id)
                .is_some_and(|event| {
                    event["read_members"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|member| member["id"] == d_id && member["read"] == true)
                })
        });
        let expected = timeline(&sa);
        assert_eq!(expected.len(), 3);
        for s in [&sb, &sc, &sd] {
            assert_eq!(timeline(s), expected);
            assert_eq!(stored(s, &id).unwrap().owner_device_id, a_id);
        }
        for rt in [&a, &b, &c, &d] {
            rt.stop();
        }
    }

    #[test]
    fn real_tcp_group_file_pull_preserves_metadata_after_source_disappears() {
        use dropcat_storage::groups::GroupAssetState;
        let owner_data = tempfile::tempdir().unwrap();
        let sa = Arc::new(
            CoreService::open(
                owner_data.path().join("history.sqlite"),
                &crate::test_database_key(),
            )
            .unwrap(),
        );
        let a = LanRuntime::start(
            sa.clone(),
            TestExternalP256Signer::generate(),
            "A".into(),
            0,
        )
        .unwrap();
        let (sb, b, _) = setup("B");
        pair(&a, &b);
        pair(&b, &a);
        connect(&a, &b);
        let id = a
            .create_group("Files", &[b.local_id.to_string()])
            .unwrap();
        wait(|| stored(&sb, &id).is_some_and(|g| g.status == GroupStatus::Active));
        let source = tempfile::tempdir().unwrap();
        let download = tempfile::tempdir().unwrap();
        let path = source.path().join("payload.bin");
        let data = vec![42; 2 * crate::wire::MAX_GROUP_ASSET_CHUNK_BYTES + 7];
        std::fs::write(&path, &data).unwrap();
        let original = a.send_group_attachment(&id, &path, false).unwrap();
        let vanished = source.path().join("vanished.bin");
        std::fs::write(&vanished, b"metadata survives").unwrap();
        let missing = a.send_group_attachment(&id, &vanished, false).unwrap();
        std::fs::remove_file(vanished).unwrap();
        let photo = source.path().join("photo.png");
        image::RgbImage::from_pixel(2, 2, image::Rgb([9, 8, 7]))
            .save(&photo)
            .unwrap();
        let image = a.send_group_attachment(&id, &photo, true).unwrap();
        let image_row = sa
            .with_storage(|s| s.find_group_event_by_msg_id(&id, &image), false)
            .unwrap()
            .0
            .unwrap();
        let GroupEventPayload::Image {
            file_id: photo_id, ..
        } = parse(image_row.plaintext_json.unwrap().as_bytes()).unwrap()
        else {
            panic!("image payload");
        };
        let cache = sa
            .with_storage(|s| s.get_group_asset(&id, &photo_id), false)
            .unwrap()
            .0
            .unwrap();
        std::fs::remove_file(photo).unwrap();
        std::fs::remove_file(cache.local_path.unwrap()).unwrap();
        let file_id = |msg: &str| {
            let env = sa
                .with_storage(|s| s.find_group_event_by_msg_id(&id, msg), false)
                .unwrap()
                .0
                .unwrap();
            let Some(GroupEventPayload::File { file_id, .. }) =
                env.plaintext_json.and_then(|p| parse(p.as_bytes()).ok())
            else {
                panic!("file payload")
            };
            file_id
        };
        let available = file_id(&original);
        let missing = file_id(&missing);
        let asset = |file: &str| {
            sb.with_storage(|s| s.get_group_asset(&id, file), false)
                .unwrap()
                .0
        };
        wait(|| {
            asset(&available).is_some() && asset(&missing).is_some() && asset(&photo_id).is_some()
        });
        a.auto_reconnect_paused_for_test
            .store(true, Ordering::Release);
        b.auto_reconnect_paused_for_test
            .store(true, Ordering::Release);
        b.interrupt_after_file_chunk_for_test
            .store(true, Ordering::Release);
        b.fetch_group_attachment(&id, &available, download.path())
            .unwrap();
        wait(|| a.online_peers().is_empty() && b.online_peers().is_empty());
        assert_eq!(
            asset(&available).unwrap().state,
            GroupAssetState::SourceOffline
        );
        assert!(!download.path().join("payload.bin").exists());
        let partial = std::fs::read_dir(download.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        // Windows directory entries can report stale sizes while the receiver still has the file open.
        let partial_bytes = std::fs::read(partial.path()).unwrap();
        let first_chunk = &data[..crate::wire::MAX_GROUP_ASSET_CHUNK_BYTES];
        assert_eq!(partial_bytes.len(), first_chunk.len());
        assert!(partial_bytes == first_chunk, "partial file must contain the first chunk");
        connect(&a, &b);
        std::fs::write(download.path().join("payload.bin"), b"existing").unwrap();
        b.fetch_group_attachment(&id, &available, download.path())
            .unwrap();
        wait(|| asset(&available).is_some_and(|a| a.state == GroupAssetState::Available));
        assert_eq!(
            std::fs::read(download.path().join("payload.bin")).unwrap(),
            b"existing"
        );
        assert_eq!(
            std::fs::read(download.path().join("payload (1).bin")).unwrap(),
            data
        );
        b.fetch_group_attachment(&id, &missing, download.path())
            .unwrap();
        wait(|| asset(&missing).is_some_and(|a| a.state == GroupAssetState::FileMissing));
        let lost = asset(&missing).unwrap();
        assert_eq!(lost.name, "vanished.bin");
        assert_eq!(lost.size, 17);
        assert!(!download.path().join("vanished.bin").exists());
        b.fetch_group_attachment(&id, &photo_id, download.path())
            .unwrap();
        wait(|| asset(&photo_id).is_some_and(|a| a.state == GroupAssetState::FileMissing));
        let view = sb
            .group_request(
                Some(&b),
                crate::service::GroupRequest::Timeline {
                    group_id: id,
                    limit: None,
                },
            )
            .unwrap();
        assert!(view["events"].as_array().unwrap().iter().any(|item| {
            item["payload"]["name"] == "vanished.bin" && item["asset"]["state"] == "file_missing"
        }));
        let photo = view["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["asset"]["id"] == photo_id)
            .unwrap();
        assert_eq!(photo["asset"]["state"], "file_missing");
        assert_eq!(photo["payload"]["width"], 2);
        assert!(!photo["payload"]["thumb_base64"]
            .as_str()
            .unwrap()
            .is_empty());
        a.stop();
        b.stop();
    }

    #[test]
    fn real_tcp_group_member_leaves_while_owner_is_offline() {
        let (sa, a, a_signer) = setup("A");
        let (sb, b, _) = setup("B");
        pair(&a, &b);
        pair(&b, &a);
        connect(&a, &b);
        let id = a
            .create_group("Project", &[b.local_id.to_string()])
            .unwrap();
        wait(|| stored(&sb, &id).is_some_and(|g| g.status == GroupStatus::Active));
        a.stop();
        wait(|| b.online_peers().is_empty());
        b.leave_group(&id).unwrap();
        assert_eq!(stored(&sb, &id).unwrap().status, GroupStatus::Left);
        assert!(b.send_group_text(&id, "blocked", false).is_err());
        let a = LanRuntime::start(sa.clone(), a_signer, "A".into(), 0).unwrap();
        connect(&a, &b);
        wait(|| stored(&sa, &id).is_some_and(|g| g.epoch == 2));
        wait(|| stored(&sb, &id).is_some_and(|g| g.epoch == 2 && g.status == GroupStatus::Left));
        assert!(sb
            .with_storage(|s| s.pending_group_leave(&id), false)
            .unwrap()
            .0
            .is_none());
        a.stop();
        b.stop();
    }
}
