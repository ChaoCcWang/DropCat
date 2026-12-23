use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use dropcat_storage::groups::{
    GroupAssetKind, GroupAssetState, GroupMemberState, GroupStatus, StoredGroupAsset,
    StoredGroupMember,
};
use dropcat_storage::Storage;
use sha2::{Digest, Sha256};

use super::{
    current_unix_millis, generate_message_id_bytes, FileChunkBudget, LanRuntime, QueuedFile,
    QueuedFrame, SessionSender,
};
use crate::file_transfer::{
    sanitize_file_name, validate_outgoing_regular_file, StagedFileReceiver, MAX_IMAGE_BYTES,
};
use crate::group_crypto::{
    decode_hex, decode_hex_32, encode_hex, GroupEventPayload, GROUP_FILE_SHARE_TTL_MS,
};
use crate::transport::{TransportKind, MAX_RELAY_FILE_BYTES};
use crate::wire::{
    GroupWireMessage as Msg, WireAssetPullStatus as Status, WireFrame,
    MAX_GROUP_ASSET_CHUNK_BYTES as CHUNK,
};
use crate::CoreError;

type Result<T, E = CoreError> = std::result::Result<T, E>;
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_THUMB_BYTES: usize = 16 * 1024;
type AssetId = (String, String);

#[derive(Default)]
pub(super) struct GroupTransfers {
    incoming: HashMap<AssetId, Incoming>,
    outgoing: HashMap<u64, Arc<AtomicBool>>,
}

struct Incoming {
    peer: String,
    conn: Option<u64>,
    deadline: Instant,
    asset: StoredGroupAsset,
    receiver: StagedFileReceiver,
    alternatives: Vec<(String, super::group_runtime::GroupLink)>,
    started: bool,
}

fn db<T>(value: dropcat_storage::Result<T>) -> Result<T> {
    value.map_err(|_| CoreError::Unavailable)
}

fn ids(value: &str) -> Result<[u8; 16]> {
    let bytes: [u8; 16] = decode_hex(value)?
        .try_into()
        .map_err(|_| CoreError::InvalidInput)?;
    if encode_hex(&bytes) != value {
        return Err(CoreError::InvalidInput);
    }
    Ok(bytes)
}

fn authorized(s: &Storage, id: &str, device: &str) -> Result<StoredGroupMember> {
    if !db(s.get_group(id))?.is_some_and(|g| g.status == GroupStatus::Active) {
        return Err(CoreError::IdentityVerificationFailed);
    }
    db(s.get_group_member(id, device))?
        .filter(|m| m.state == GroupMemberState::Active)
        .ok_or(CoreError::IdentityVerificationFailed)
}

fn valid_thumb(data: &str) -> bool {
    data.len() <= MAX_THUMB_BYTES.div_ceil(3) * 4
        && STANDARD.decode(data).is_ok_and(|b| {
            b.len() <= MAX_THUMB_BYTES
                && b.starts_with(b"\x89PNG\r\n\x1a\n")
                && b.get(16..24).is_some_and(|dim| {
                    dim.chunks_exact(4)
                        .all(|d| (1..=320).contains(&u32::from_be_bytes(d.try_into().unwrap())))
                })
        })
}

pub(super) fn asset_metadata(
    group: &str,
    sender: &str,
    payload: &GroupEventPayload,
    sent_at: i64,
) -> Result<Option<StoredGroupAsset>> {
    let (id, name, size, sha, mime, kind) = match payload {
        GroupEventPayload::Image {
            file_id,
            name,
            size,
            sha256,
            mime,
            width,
            height,
            thumb_base64,
        } => {
            if *width == 0 || *height == 0 || *size > MAX_IMAGE_BYTES || !valid_thumb(thumb_base64)
            {
                return Err(CoreError::InvalidInput);
            }
            (file_id, name, size, sha256, mime, GroupAssetKind::Image)
        }
        GroupEventPayload::File {
            file_id,
            name,
            size,
            sha256,
            mime,
        } => (file_id, name, size, sha256, mime, GroupAssetKind::File),
        GroupEventPayload::Sticker { thumb_base64, .. } => {
            if !valid_thumb(thumb_base64) {
                return Err(CoreError::InvalidInput);
            }
            return Ok(None);
        }
        _ => return Ok(None),
    };
    ids(id)?;
    decode_hex_32(sha)?;
    if *size > i64::MAX as u64 || mime.len() > 128 || mime.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput);
    }
    let safe = sanitize_file_name(name).map_err(|_| CoreError::InvalidInput)?;
    Ok(Some(StoredGroupAsset {
        group_id: group.to_owned(),
        file_id: id.clone(),
        sha256: sha.clone(),
        kind,
        name: safe,
        size: *size,
        mime: mime.clone(),
        owner_device_id: sender.to_owned(),
        state: GroupAssetState::SourceOffline,
        local_path: None,
        thumb_path: None,
        shared_until_ms: Some(sent_at.saturating_add(GROUP_FILE_SHARE_TTL_MS)),
        holders_json: "[]".into(),
    }))
}

impl LanRuntime {
    pub fn send_group_sticker(&self, id: &str, hash: &str) -> Result<String> {
        let (info, thumbnail) = self.service.sticker_send_info(hash)?;
        self.send_group_message(
            id,
            GroupEventPayload::Sticker {
                hash: info.hash,
                mime: info.mime,
                byte_size: info.byte_size as u64,
                pack_kind: info.pack_kind.as_str().to_owned(),
                pack_name: info.pack_name,
                title: info.title,
                thumb_base64: STANDARD.encode(thumbnail),
            },
            None,
        )
    }

    pub fn send_group_attachment(&self, group: &str, path: &Path, image: bool) -> Result<String> {
        let (name, size) =
            validate_outgoing_regular_file(path).map_err(|_| CoreError::InvalidInput)?;
        let file_id = encode_hex(&generate_message_id_bytes()?);
        let path = fs::canonicalize(path).map_err(|_| CoreError::InvalidInput)?;
        if image {
            if size > MAX_IMAGE_BYTES {
                return Err(CoreError::InvalidInput);
            }
            let mut bytes = Vec::new();
            File::open(&path)
                .and_then(|file| file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut bytes))
                .map_err(|_| CoreError::Unavailable)?;
            if bytes.len() as u64 != size {
                return Err(CoreError::InvalidInput);
            }
            let (thumb, mime, width, height) = thumbnail(&bytes)?;
            let sha256 = encode_hex(&Sha256::digest(&bytes));
            let cache = self
                .service
                .media_cache_dir()
                .ok_or(CoreError::Unavailable)?
                .join("group-images")
                .join(&file_id);
            fs::create_dir_all(&cache).map_err(|_| CoreError::Unavailable)?;
            let dest = cache.join(&name);
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&dest)
                .and_then(|mut file| std::io::Write::write_all(&mut file, &bytes))
                .map_err(|_| CoreError::Unavailable)?;
            let result = self.send_group_message(
                group,
                GroupEventPayload::Image {
                    file_id,
                    name,
                    size,
                    sha256,
                    mime,
                    width,
                    height,
                    thumb_base64: STANDARD.encode(thumb),
                },
                Some(&dest),
            );
            if result.is_err() {
                let _ = fs::remove_file(dest);
                let _ = fs::remove_dir(cache);
            }
            result
        } else {
            let file = File::open(&path).map_err(|_| CoreError::Unavailable)?;
            let (sha256, actual) =
                digest(file.take(size.saturating_add(1))).map_err(|_| CoreError::Unavailable)?;
            if actual != size {
                return Err(CoreError::InvalidInput);
            }
            self.send_group_message(
                group,
                GroupEventPayload::File {
                    file_id,
                    name,
                    size,
                    sha256,
                    mime: "application/octet-stream".into(),
                },
                Some(&path),
            )
        }
    }

    pub fn fetch_group_attachment(
        &self,
        group: &str,
        file: &str,
        destination: &Path,
    ) -> Result<()> {
        let local = self.local_id.to_string();
        let mut asset = self.service.with_group_storage(|s| {
            authorized(s, group, &local)?;
            let a = db(s.get_group_asset(group, file))?.ok_or(CoreError::InvalidInput)?;
            Ok((a, false))
        })?;
        if asset
            .local_path
            .as_deref()
            .is_some_and(|p| Path::new(p).is_file())
        {
            if asset.state != GroupAssetState::Available {
                asset.state = GroupAssetState::Available;
                self.update_asset(&asset)?;
            }
            return Ok(());
        }
        if expired(&asset) {
            asset.state = GroupAssetState::Unavailable;
            return self.update_asset(&asset);
        }
        let holders: Vec<String> =
            serde_json::from_str(&asset.holders_json).map_err(|_| CoreError::InvalidInput)?;
        let links = self.group_transport_links(group)?;
        let (mut sources, relay_blocked) = self.service.with_group_storage(|s| {
            let mut sources = Vec::new();
            let mut relay_blocked = false;
            for id in holders
                .iter()
                .filter(|id| *id != &asset.owner_device_id)
                .chain(std::iter::once(&asset.owner_device_id))
            {
                let Some(link) = links.get(id) else { continue };
                if authorized(s, group, id).is_err()
                    || (id != &asset.owner_device_id && !local_link(link.kind))
                {
                    continue;
                }
                if link.kind == TransportKind::Relay && asset.size >= MAX_RELAY_FILE_BYTES {
                    relay_blocked = true;
                } else {
                    sources.push((id.clone(), link.clone()));
                }
            }
            Ok(((sources, relay_blocked), false))
        })?;
        let Some((peer, link)) = sources.pop() else {
            asset.state = if relay_blocked {
                GroupAssetState::BlockedByRelayLimit
            } else if asset.owner_device_id == local {
                GroupAssetState::FileMissing
            } else {
                GroupAssetState::SourceOffline
            };
            return self.update_asset(&asset);
        };
        let mut transfers = self
            .group_assets
            .lock()
            .map_err(|_| CoreError::Unavailable)?;
        let key = (group.to_owned(), file.to_owned());
        let paused = transfers.incoming.remove(&key);
        let receiver = match paused {
            Some(incoming) if incoming.conn.is_some() => {
                transfers.incoming.insert(key, incoming);
                return Err(CoreError::Unavailable);
            }
            Some(incoming) if incoming.deadline > Instant::now() => incoming.receiver,
            _ if transfers.incoming.len() < 8 => {
                let tid = encode_hex(&generate_message_id_bytes()?);
                StagedFileReceiver::create(destination, &asset.name, asset.size, &tid)
                    .map_err(|_| CoreError::Unavailable)?
            }
            _ => return Err(CoreError::Unavailable),
        };
        asset.state = GroupAssetState::Fetching;
        self.update_asset(&asset)?;
        let now = Instant::now();
        let mut incoming = Incoming {
            peer,
            conn: Some(link.conn),
            deadline: now + TRANSFER_TIMEOUT,
            asset,
            receiver,
            alternatives: sources,
            started: false,
        };
        if !request_asset(&incoming, &link.outgoing) && !self.try_alternate(&mut incoming) {
            self.pause_asset(&mut incoming, now);
        }
        transfers.incoming.insert(key, incoming);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_group_asset_control(
        self: &Arc<Self>,
        peer: &str,
        conn: u64,
        kind: TransportKind,
        tx: &SessionSender,
        budget: &Arc<FileChunkBudget>,
        msg: Msg,
    ) {
        let local = self.local_id.to_string();
        match msg {
            Msg::AssetAnnounce {
                group_id,
                file_id,
                sha256,
            } => {
                let _ = self.service.with_group_storage(|s| {
                    let member = authorized(s, &group_id, peer)?;
                    let Some(mut asset) = db(s.get_group_asset(&group_id, &file_id))? else {
                        return Ok(((), false));
                    };
                    if asset.sha256 != sha256
                        || !db(s.group_asset_epoch(&asset))?
                            .is_some_and(|epoch| epoch >= member.joined_epoch)
                    {
                        return Err(CoreError::InvalidInput);
                    }
                    let mut holders: Vec<String> = serde_json::from_str(&asset.holders_json)
                        .map_err(|_| CoreError::InvalidInput)?;
                    if holders.iter().any(|h| h == peer) {
                        return Ok(((), false));
                    }
                    holders.push(peer.to_owned());
                    asset.holders_json =
                        serde_json::to_string(&holders).map_err(|_| CoreError::Unavailable)?;
                    db(s.upsert_group_asset(&asset))?;
                    Ok(((), true))
                });
            }
            Msg::AssetPullResponse {
                group_id,
                file_id,
                status,
                total_size,
                resume_offset,
            } => {
                let Ok(mut xfers) = self.group_assets.lock() else {
                    return;
                };
                let key = (group_id, file_id);
                let Some(incoming) = xfers.incoming.get_mut(&key) else {
                    return;
                };
                if incoming.peer != peer || incoming.conn != Some(conn) {
                    return;
                }
                if status == Status::Ok
                    && total_size == incoming.asset.size
                    && resume_offset == incoming.receiver.bytes_written()
                {
                    incoming.started = true;
                    incoming.deadline = Instant::now() + TRANSFER_TIMEOUT;
                } else if !self.try_alternate(incoming) {
                    let Some(incoming) = xfers.incoming.remove(&key) else {
                        return;
                    };
                    self.fail_asset(
                        incoming,
                        match status {
                            Status::FileMissing => GroupAssetState::FileMissing,
                            Status::FileModified => GroupAssetState::FileModified,
                            Status::BlockedByRelayLimit => GroupAssetState::BlockedByRelayLimit,
                            _ => GroupAssetState::Unavailable,
                        },
                    );
                }
            }
            Msg::AssetPullRequest {
                group_id,
                file_id,
                sha256,
                offset,
                prefix_sha256_hex,
            } => {
                let result = self.service.with_group_storage(|s| {
                    let member = authorized(s, &group_id, peer)?;
                    authorized(s, &group_id, &local)?;
                    let Some(asset) = db(s.get_group_asset(&group_id, &file_id))? else {
                        return Ok((None, false));
                    };
                    if !db(s.group_asset_epoch(&asset))?
                        .is_some_and(|epoch| epoch >= member.joined_epoch)
                    {
                        return Err(CoreError::IdentityVerificationFailed);
                    }
                    Ok((Some(asset), false))
                });
                let Ok(Some(asset)) = result else {
                    response(tx, group_id, file_id, Status::Forbidden, 0, 0);
                    return;
                };
                let prefix = prefix_sha256_hex.as_deref().map(decode_hex_32).transpose();
                let Ok(prefix) = prefix else { return };
                if asset.sha256 != sha256
                    || offset > asset.size
                    || offset % CHUNK as u64 != 0
                    || (offset != 0) != prefix.is_some()
                    || expired(&asset)
                    || (asset.owner_device_id != local && !local_link(kind))
                {
                    response(tx, group_id, file_id, Status::Unavailable, 0, 0);
                    return;
                }
                if kind == TransportKind::Relay && asset.size >= MAX_RELAY_FILE_BYTES {
                    response(tx, group_id, file_id, Status::BlockedByRelayLimit, 0, 0);
                    return;
                }
                let live = Arc::new(AtomicBool::new(false));
                {
                    let Ok(mut xfers) = self.group_assets.lock() else {
                        return;
                    };
                    if xfers.outgoing.contains_key(&conn) || xfers.outgoing.len() >= 8 {
                        response(tx, group_id, file_id, Status::Unavailable, 0, 0);
                        return;
                    }
                    xfers.outgoing.insert(conn, live.clone());
                }
                let rt = self.clone();
                let sender = tx.clone();
                let budget = budget.clone();
                let peer = peer.to_owned();
                let worker = self.spawn_worker("dropcat-group-asset", move || {
                    let result =
                        stream(&rt, &asset, &peer, &sender, &budget, &live, offset, prefix);
                    if let Err(status) = result {
                        response(&sender, asset.group_id, asset.file_id, status, 0, 0);
                    }
                    if let Ok(mut xfers) = rt.group_assets.lock() {
                        xfers.outgoing.remove(&conn);
                    }
                });
                if worker.is_err() {
                    if let Ok(mut xfers) = self.group_assets.lock() {
                        xfers.outgoing.remove(&conn);
                    }
                    response(tx, group_id, file_id, Status::Unavailable, 0, 0);
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn accept_group_asset_chunk(
        &self,
        peer: &str,
        conn: u64,
        group_id: [u8; 16],
        file_id: [u8; 16],
        offset: u64,
        eof: bool,
        data: &[u8],
    ) {
        let key = (encode_hex(&group_id), encode_hex(&file_id));
        let Ok(mut xfers) = self.group_assets.lock() else {
            return;
        };
        let Some(incoming) = xfers.incoming.get_mut(&key) else {
            return;
        };
        if incoming.peer != peer || incoming.conn != Some(conn) || !incoming.started {
            return;
        }
        let local = self.local_id.to_string();
        let allowed = self
            .service
            .with_group_storage(|s| {
                authorized(s, &key.0, &local)?;
                authorized(s, &key.0, peer)?;
                Ok(((), false))
            })
            .is_ok();
        if !allowed
            || offset != incoming.receiver.bytes_written()
            || (!eof && data.len() != CHUNK)
            || incoming.receiver.write_chunk(data).is_err()
        {
            if let Some(incoming) = xfers.incoming.remove(&key) {
                self.fail_asset(incoming, GroupAssetState::Unavailable);
            }
            return;
        }
        incoming.deadline = Instant::now() + TRANSFER_TIMEOUT;
        if !eof {
            return;
        }
        let Some(incoming) = xfers.incoming.remove(&key) else {
            return;
        };
        let mut asset = incoming.asset;
        asset.state = match incoming.receiver.finalize_and_commit(&asset.sha256) {
            Ok((path, _)) => {
                asset.local_path = Some(path.to_string_lossy().into_owned());
                GroupAssetState::Available
            }
            Err(_) => GroupAssetState::FileModified,
        };
        let saved = asset.state == GroupAssetState::Available && self.update_asset(&asset).is_ok();
        drop(xfers);
        if saved {
            self.announce_group_asset(&asset);
        } else {
            let _ = self.update_asset(&asset);
        }
    }

    fn announce_group_asset(&self, asset: &StoredGroupAsset) {
        let Ok(peers) = self.group_transport_links(&asset.group_id) else {
            return;
        };
        let _ = self.service.with_group_storage(|s| {
            let Some(epoch) = db(s.group_asset_epoch(asset))? else {
                return Ok(((), false));
            };
            for (id, link) in peers {
                if local_link(link.kind)
                    && authorized(s, &asset.group_id, &id).is_ok_and(|m| epoch >= m.joined_epoch)
                {
                    let _ =
                        link.outgoing
                            .send(WireFrame::GroupControl(Box::new(Msg::AssetAnnounce {
                                group_id: asset.group_id.clone(),
                                file_id: asset.file_id.clone(),
                                sha256: asset.sha256.clone(),
                            })));
                }
            }
            Ok(((), false))
        });
    }

    pub(super) fn cleanup_group_asset_session(&self, conn: u64) {
        let Ok(mut xfers) = self.group_assets.lock() else {
            return;
        };
        if let Some(cancel) = xfers.outgoing.remove(&conn) {
            cancel.store(true, Ordering::Release);
        }
        let now = Instant::now();
        xfers.incoming.retain(|_, incoming| {
            if incoming.conn != Some(conn) {
                return true;
            }
            if !self.shutdown.load(Ordering::Acquire) && self.try_alternate(incoming) {
                return true;
            }
            self.pause_asset(incoming, now);
            !self.shutdown.load(Ordering::Acquire) && incoming.receiver.bytes_written() != 0
        });
    }

    pub(super) fn expire_group_asset_transfers(&self, conn: u64, now: Instant) {
        let Ok(mut xfers) = self.group_assets.lock() else {
            return;
        };
        xfers.incoming.retain(|_, incoming| {
            if incoming.deadline > now {
                return true;
            }
            if incoming.conn.is_none() {
                return false;
            }
            if incoming.conn != Some(conn) {
                return true;
            }
            incoming.asset.state = GroupAssetState::Unavailable;
            let _ = self.update_asset(&incoming.asset);
            false
        });
    }

    pub(super) fn expire_paused_group_assets(&self, now: Instant) {
        if let Ok(mut transfers) = self.group_assets.lock() {
            transfers
                .incoming
                .retain(|_, incoming| incoming.conn.is_some() || incoming.deadline > now);
        }
    }

    fn try_alternate(&self, incoming: &mut Incoming) -> bool {
        while let Some((peer, link)) = incoming.alternatives.pop() {
            if request_asset(incoming, &link.outgoing) {
                incoming.peer = peer;
                incoming.conn = Some(link.conn);
                incoming.started = false;
                incoming.deadline = Instant::now() + TRANSFER_TIMEOUT;
                return true;
            }
        }
        false
    }

    fn pause_asset(&self, incoming: &mut Incoming, now: Instant) {
        incoming.conn = None;
        incoming.started = false;
        incoming.deadline = now + Duration::from_secs(120);
        incoming.asset.state = GroupAssetState::SourceOffline;
        let _ = self.update_asset(&incoming.asset);
    }

    fn fail_asset(&self, mut incoming: Incoming, state: GroupAssetState) {
        incoming.asset.state = state;
        let _ = self.update_asset(&incoming.asset);
    }

    fn update_asset(&self, asset: &StoredGroupAsset) -> Result<()> {
        self.service.with_group_storage(|s| {
            let mut row = db(s.get_group_asset(&asset.group_id, &asset.file_id))?
                .ok_or(CoreError::InvalidInput)?;
            row.state = asset.state;
            if asset.state == GroupAssetState::Available {
                row.local_path.clone_from(&asset.local_path);
            }
            db(s.upsert_group_asset(&row))?;
            Ok(((), true))
        })
    }
}

fn request_asset(incoming: &Incoming, tx: &SessionSender) -> bool {
    let offset = incoming.receiver.bytes_written();
    tx.send(WireFrame::GroupControl(Box::new(Msg::AssetPullRequest {
        group_id: incoming.asset.group_id.clone(),
        file_id: incoming.asset.file_id.clone(),
        sha256: incoming.asset.sha256.clone(),
        offset,
        prefix_sha256_hex: (offset != 0).then(|| encode_hex(&incoming.receiver.prefix_sha256())),
    })))
    .is_ok()
}

fn local_link(kind: TransportKind) -> bool {
    matches!(kind, TransportKind::Lan | TransportKind::Awdl)
}
fn expired(asset: &StoredGroupAsset) -> bool {
    asset
        .shared_until_ms
        .is_none_or(|ms| ms <= current_unix_millis())
}

fn response(
    tx: &SessionSender,
    group_id: String,
    file_id: String,
    status: Status,
    total_size: u64,
    resume_offset: u64,
) {
    let _ = tx.send(WireFrame::GroupControl(Box::new(Msg::AssetPullResponse {
        group_id,
        file_id,
        status,
        total_size,
        resume_offset,
    })));
}

fn digest(mut reader: impl Read) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let n = io::copy(&mut reader, &mut hasher)?;
    Ok((encode_hex(&hasher.finalize()), n))
}

fn thumbnail(bytes: &[u8]) -> Result<(Vec<u8>, String, u32, u32)> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| CoreError::InvalidInput)?;
    let format = reader.format().ok_or(CoreError::InvalidInput)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().map_err(|_| CoreError::InvalidInput)?;
    for edge in [240, 120, 64] {
        let mut out = Vec::new();
        image
            .thumbnail(edge, edge)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .map_err(|_| CoreError::Unavailable)?;
        if out.len() <= MAX_THUMB_BYTES {
            return Ok((
                out,
                format.to_mime_type().to_owned(),
                image.width(),
                image.height(),
            ));
        }
    }
    Err(CoreError::InvalidInput)
}

#[allow(clippy::too_many_arguments)]
fn stream(
    rt: &LanRuntime,
    asset: &StoredGroupAsset,
    peer: &str,
    tx: &SessionSender,
    budget: &Arc<FileChunkBudget>,
    cancel: &Arc<AtomicBool>,
    start: u64,
    prefix: Option<[u8; 32]>,
) -> Result<(), Status> {
    let path = asset
        .local_path
        .as_deref()
        .map(Path::new)
        .ok_or(Status::FileMissing)?;
    let (_, size) = validate_outgoing_regular_file(path).map_err(|_| Status::FileMissing)?;
    if size != asset.size {
        return Err(Status::FileModified);
    }
    let mut file = File::open(path).map_err(|_| Status::FileMissing)?;
    // Commit each chunk before advertising success. Rechecking only the final
    // hash would send modified bytes if the source changed during streaming.
    let mut proofs: Vec<[u8; 32]> = Vec::new();
    let mut full = Sha256::new();
    let mut left = asset.size;
    let mut scratch = vec![0; left.min(CHUNK as u64) as usize];
    while left != 0 {
        if cancel.load(Ordering::Acquire) || rt.shutdown.load(Ordering::Acquire) {
            return Err(Status::Unavailable);
        }
        let n = left.min(CHUNK as u64) as usize;
        let bytes = &mut scratch[..n];
        file.read_exact(bytes).map_err(|_| Status::FileModified)?;
        full.update(&*bytes);
        proofs.push(Sha256::digest(&*bytes).into());
        left -= n as u64;
        if asset.size - left == start
            && prefix.is_some_and(|expected| full.clone().finalize().as_slice() != expected)
        {
            return Err(Status::FileModified);
        }
    }
    if encode_hex(&full.finalize()) != asset.sha256
        || file.metadata().map_err(|_| Status::FileMissing)?.len() != asset.size
    {
        return Err(Status::FileModified);
    }
    file.seek(io::SeekFrom::Start(start))
        .map_err(|_| Status::FileMissing)?;
    let group_id = ids(&asset.group_id).map_err(|_| Status::Unavailable)?;
    let file_id = ids(&asset.file_id).map_err(|_| Status::Unavailable)?;
    let local = rt.local_id.to_string();
    let check = || {
        rt.service
            .with_group_storage(|s| {
                authorized(s, &asset.group_id, peer)?;
                authorized(s, &asset.group_id, &local)?;
                Ok(((), false))
            })
            .is_ok()
    };
    if !check() {
        return Err(Status::Forbidden);
    }
    response(
        tx,
        asset.group_id.clone(),
        asset.file_id.clone(),
        Status::Ok,
        asset.size,
        start,
    );
    let mut offset = start;
    let mut proofs = proofs.into_iter().skip((start / CHUNK as u64) as usize);
    loop {
        let permit = budget
            .acquire_while(|| !cancel.load(Ordering::Acquire))
            .ok_or(Status::Unavailable)?;
        if !check() {
            return Err(Status::Forbidden);
        }
        let remaining = asset.size - offset;
        let mut data = vec![0; remaining.min(CHUNK as u64) as usize];
        file.read_exact(&mut data)
            .map_err(|_| Status::FileModified)?;
        if !data.is_empty()
            && proofs
                .next()
                .is_none_or(|expected| Sha256::digest(&data).as_slice() != expected)
        {
            return Err(Status::FileModified);
        }
        let eof = data.len() as u64 == remaining;
        let size = data.len() as u64;
        tx.enqueue(QueuedFrame {
            frame: WireFrame::GroupAssetChunk {
                group_id,
                file_id,
                offset,
                eof,
                data,
            },
            file: Some(QueuedFile {
                request_cancel: cancel.clone(),
                file_cancel: cancel.clone(),
                permit,
            }),
            relay_live: None,
            flushed: None,
        })
        .map_err(|_| Status::Unavailable)?;
        if eof {
            return Ok(());
        }
        offset += size;
    }
}
