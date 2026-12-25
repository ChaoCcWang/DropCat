use super::*;
use std::fs;

fn test_key() -> DatabaseKey {
    DatabaseKey::from_bytes(&[0x5a; DATABASE_KEY_LEN]).unwrap()
}

fn open_encrypted_file(path: &Path) -> Connection {
    open_encrypted_connection(path, &test_key()).unwrap()
}

fn device() -> Device {
    Device {
        id: "peer".into(),
        public_key: vec![1, 2, 3],
        name: "Laptop".into(),
        note: Some("work".into()),
        last_known_address: Some("192.0.2.1:1234".into()),
        pairing_state: PairingState::None,
        pinned_at: None,
    }
}
fn conversation() -> Conversation {
    Conversation {
        id: "chat".into(),
        device_id: "peer".into(),
        created_at: 1,
    }
}
fn message() -> Message {
    Message {
        sender_id: "peer".into(),
        id: "m1".into(),
        conversation_id: "chat".into(),
        direction: Direction::Incoming,
        text: "hello".into(),
        format: MessageFormat::Plain,
        status: MessageStatus::Received,
        created_at: 2,
        recalled_at: None,
        read_at: None,
        sticker: None,
    }
}
fn message_with_text(text: &str) -> Message {
    Message {
        text: text.into(),
        ..message()
    }
}
fn file(path: Option<String>) -> FileRecord {
    FileRecord {
        id: "f1".into(),
        conversation_id: "chat".into(),
        request_id: "request".into(),
        direction: Direction::Incoming,
        name: "file.txt".into(),
        size: 5,
        digest: None,
        local_path: path,
        created_at: 3,
        kind: FileKind::File,
        recalled_at: None,
        read_at: None,
    }
}
fn transfer() -> Transfer {
    Transfer {
        id: "t1".into(),
        file_id: "f1".into(),
        status: TransferStatus::Pending,
        bytes_transferred: 0,
        updated_at: 4,
        error: None,
    }
}
fn setup(storage: &Storage) {
    storage.save_device(&device()).unwrap();
    storage.create_conversation(&conversation()).unwrap();
}

#[test]
fn persistence_and_unpair_keep_history() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("dropcat.db");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    store.insert_message(&message()).unwrap();
    store
        .create_file_transfer(&file(Some("/download/file.txt".into())), &transfer())
        .unwrap();
    let settings = Settings {
        device_name: Some("本机".into()),
        download_directory: Some("/download".into()),
        pairing_notifications: false,
        file_notifications: true,
        message_notifications: false,
        launch_at_login: true,
        background_on_close: false,
        file_transfer_prompt: false,
        relay_enabled: true,
        relay_url: Some("wss://relay.example.com/ws".into()),
        web_enabled: true,
        web_port: 47901,
        web_tls_mode: WebTlsMode::SelfSigned,
        web_tls_cert_path: Some("/tmp/cert.pem".into()),
        web_tls_key_path: Some("/tmp/key.pem".into()),
    };
    store.save_settings(&settings).unwrap();
    store.unpair_device("peer").unwrap();
    drop(store);
    let store = Storage::open(&db, &test_key()).unwrap();
    let mut expected = device();
    expected.pairing_state = PairingState::None;
    assert_eq!(store.device("peer").unwrap(), Some(expected));
    assert_eq!(store.devices().unwrap().len(), 1);
    assert_eq!(
        store.conversation_for_device("peer").unwrap(),
        Some(conversation())
    );
    assert_eq!(store.messages("chat").unwrap(), vec![message()]);
    assert_eq!(
        store.files("chat").unwrap(),
        vec![file(Some("/download/file.txt".into()))]
    );
    assert_eq!(store.transfers("f1").unwrap(), vec![transfer()]);
    assert_eq!(store.settings().unwrap(), settings);
}

#[test]
fn markdown_round_trips_without_replacing_first_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    let markdown = Message {
        text: "    中文 code\n\n**bold**  \n".into(),
        format: MessageFormat::Markdown,
        ..message()
    };
    assert_eq!(store.insert_message(&markdown).unwrap(), InsertMessage::Inserted);
    let plain_retry = Message { format: MessageFormat::Plain, ..markdown.clone() };
    assert_eq!(store.insert_message(&plain_retry).unwrap(), InsertMessage::Duplicate);
    let different_body = Message { text: "different".into(), ..plain_retry };
    assert!(matches!(store.insert_message(&different_body), Err(Error::MessageConflict)));
    drop(store);

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(store.message("peer", "m1").unwrap(), Some(markdown.clone()));
    assert_eq!(store.messages("chat").unwrap(), vec![markdown.clone()]);
    assert_eq!(store.timeline_latest("chat", 20).unwrap().entries,
        vec![TimelineEntry::Message(markdown.clone())]);
    assert_eq!(store.latest_incoming_timeline_entry("chat").unwrap(),
        Some(TimelineEntry::Message(markdown)));
}

#[test]
fn history_v8_migration_preserves_existing_messages_and_device_store() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    let original = message_with_text("  **literal**\n");
    store.insert_message(&original).unwrap();
    assert_eq!(db_version(&store.history), HISTORY_SCHEMA_VERSION);
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    drop(store);
    let devices_path = devices_path_for(&db);
    let devices_before = fs::read(&devices_path).unwrap();

    // Recreate the exact v7 history layout by removing the only v8 column.
    let conn = open_encrypted_file(&db);
    conn.execute_batch(
        "ALTER TABLE messages DROP COLUMN format;
         ALTER TABLE messages DROP COLUMN sticker_hash;
         ALTER TABLE messages DROP COLUMN sticker_mime;
         ALTER TABLE messages DROP COLUMN sticker_byte_size;
         ALTER TABLE messages DROP COLUMN sticker_pack_kind;
         ALTER TABLE messages DROP COLUMN sticker_pack_name;
         ALTER TABLE messages DROP COLUMN sticker_title;
         ALTER TABLE messages DROP COLUMN sticker_asset_state;
         DROP TABLE group_subkey_certs;
         DROP TABLE group_invites;
         DROP TABLE group_read_proofs;
         DROP TABLE group_message_reads;
         PRAGMA user_version=7;",
    )
        .unwrap();
    drop(conn);

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(db_version(&store.history), HISTORY_SCHEMA_VERSION);
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    assert_eq!(store.messages("chat").unwrap(), vec![original]);
    let format = store.history.query_row("SELECT format FROM messages", [], |r| {
        MessageFormat::from_db(r.get(0)?, 0)
    }).unwrap();
    assert_eq!(format, MessageFormat::Plain);
    assert!(store.history.execute("UPDATE messages SET format='unknown'", []).is_err());
    drop(store);
    assert_eq!(fs::read(devices_path).unwrap(), devices_before);
}

#[test]
fn device_relay_settings_migrate_and_survive_history_reset() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let key = test_key();
    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(store.device_relay_settings().unwrap(), DeviceRelaySettings::default());
    setup(&store);
    let devices = store.devices().unwrap();
    let mut settings = store.settings().unwrap();
    settings.relay_enabled = true;
    settings.relay_url = Some("wss://relay.example.test/ws".to_owned());
    store.save_settings(&settings).unwrap();
    store.devices.execute_batch("DROP TABLE device_relay_settings; PRAGMA user_version=7;").unwrap();
    drop(store);

    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    assert_eq!(store.device_relay_settings().unwrap(), DeviceRelaySettings::default());
    assert_eq!(store.devices().unwrap(), devices);
    assert_eq!(store.settings().unwrap(), settings);
    let disabled = store.update_device_relay_settings(Some(false), false).unwrap();
    assert!(!disabled.enabled && !disabled.intro_seen);
    let seen = store.update_device_relay_settings(None, true).unwrap();
    assert!(!seen.enabled && seen.intro_seen);
    assert_eq!(store.update_device_relay_settings(None, false).unwrap(), seen);
    drop(store);

    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(store.device_relay_settings().unwrap(), seen);
    drop(store);
    fs::remove_file(&db).unwrap();
    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(store.device_relay_settings().unwrap(), seen);
    assert_eq!(store.devices().unwrap(), devices);
}

#[test]
fn device_protocol_migration_keeps_pairing_and_cached_version_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let key = test_key();
    let store = Storage::open(&db, &key).unwrap();
    setup(&store);
    store.update_pairing_state("peer", PairingState::PendingConfirmation).unwrap();
    store.update_pairing_state("peer", PairingState::CommitUncertain).unwrap();
    store.update_pairing_state("peer", PairingState::Available).unwrap();
    store.set_device_pinned("peer", Some(123)).unwrap();
    store.devices.execute_batch("ALTER TABLE devices DROP COLUMN last_protocol_minor; PRAGMA user_version = 10;").unwrap();
    drop(store);

    let store = Storage::open(&db, &key).unwrap();
    let mut device = store.device("peer").unwrap().unwrap();
    assert_eq!(device.pinned_at, Some(123));
    assert_eq!(device.pairing_state, PairingState::Available);
    assert_eq!(store.conversation_for_device("peer").unwrap(), Some(conversation()));
    assert_eq!(store.device_protocol_minor("peer").unwrap(), None);
    store.update_authenticated_device(&device, Some(0)).unwrap();
    device.name = "Renamed".into();
    store.update_authenticated_device(&device, None).unwrap();
    drop(store);

    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(store.devices_with_protocol_minor().unwrap(), vec![(device.clone(), Some(0))]);
    store.update_authenticated_device(&device, Some(12)).unwrap();
    assert_eq!(store.device_protocol_minor("peer").unwrap(), Some(12));
    store.update_authenticated_device(&device, Some(10)).unwrap();
    assert_eq!(store.device_protocol_minor("peer").unwrap(), Some(10));
    store.unpair_device("peer").unwrap();
    assert_eq!(store.device_protocol_minor("peer").unwrap(), None);
    assert!(matches!(store.update_authenticated_device(&device, Some(12)), Err(Error::InvalidPairingTransition)));
}

#[test]
fn device_avatar_migration_preserves_local_and_group_peer_after_history_reset() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let key = test_key();
    let store = Storage::open(&db, &key).unwrap();
    setup(&store);
    store.devices.execute_batch("DROP TABLE device_avatars; PRAGMA user_version=11;").unwrap();
    drop(store);

    let store = Storage::open(&db, &key).unwrap();
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    assert!(store.set_local_device_avatar(Some(b"local"), true, 50).unwrap());
    assert!(!store.set_local_device_avatar(Some(b"local"), true, 51).unwrap());
    assert!(store.set_peer_device_avatar("group-peer", Some(b"member"), 15).unwrap());
    drop(store);
    fs::remove_file(&db).unwrap();

    let store = Storage::open(&db, &key).unwrap();
    assert!(store.device("peer").unwrap().is_some());
    assert!(store.device_avatars().unwrap().contains(&DeviceAvatar { device_id: None, data: b"local".to_vec(), custom: true }));
    assert_eq!(store.local_device_avatar_after(0).unwrap(), Some((50, Some(b"local".to_vec()))));
    assert_eq!(store.peer_avatar_version("group-peer").unwrap(), Some(15));
    assert!(store.set_local_device_avatar(None, false, 40).unwrap());
    assert_eq!(store.local_device_avatar_after(50).unwrap(), Some((51, None)));
    assert_eq!(store.local_device_avatar_after(51).unwrap(), None);
    assert!(store.set_peer_device_avatar("group-peer", None, 16).unwrap());
    assert!(!store.set_peer_device_avatar("group-peer", Some(b"stale"), 15).unwrap());
    assert!(store.device_avatars().unwrap().is_empty());
}

fn db_version(conn: &Connection) -> i64 {
    conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap()
}

#[test]
fn migration_reopens_current_version_and_rejects_future_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("dropcat.db");
    let store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    drop(store);
    let conn = open_encrypted_file(&db);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
    conn.pragma_update(None, "user_version", HISTORY_SCHEMA_VERSION + 1)
        .unwrap();
    drop(conn);
    assert!(matches!(
        Storage::open(&db, &test_key()),
        Err(Error::UnsupportedVersion {
            found,
            supported
        }) if found == HISTORY_SCHEMA_VERSION + 1 && supported == HISTORY_SCHEMA_VERSION
    ));
    let conn = open_encrypted_file(&db);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION + 1
    );
    // Pairing records live in the plaintext device store and are independent of
    // the history schema version.
    let devices = Connection::open(devices_path_for(&db)).unwrap();
    assert_eq!(
        devices
            .query_row("SELECT name FROM devices WHERE id='peer'", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "Laptop"
    );
    drop(devices);
    conn.pragma_update(None, "user_version", HISTORY_SCHEMA_VERSION)
        .unwrap();
    drop(conn);
    assert_eq!(
        Storage::open(&db, &test_key()).unwrap().device("peer").unwrap(),
        Some(device())
    );
}

#[test]
fn migrate_v1_preserves_data_and_notification_preference() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v1.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    conn.execute(
        "INSERT INTO settings (id, download_directory, notifications_enabled, launch_at_login, background_on_close) VALUES (1, ?1, 0, 1, 0)",
        ["/downloads"],
    ).unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, paired) VALUES ('peer', X'010203', 'Laptop', 1)",
        [],
    ).unwrap();
    drop(conn);
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(
        store.settings().unwrap(),
        Settings {
            device_name: None,
            download_directory: Some("/downloads".into()),
            pairing_notifications: false,
            file_notifications: false,
            message_notifications: false,
            launch_at_login: true,
            background_on_close: false,
            file_transfer_prompt: true,
            relay_enabled: false,
            relay_url: None,
            ..Settings::default()
        }
    );
    assert_eq!(store.device("peer").unwrap().unwrap().name, "Laptop");
    assert_eq!(
        store
            .history
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
}

#[test]
fn failed_migration_rolls_back_schema_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("broken.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute("CREATE TABLE messages (original TEXT)", [])
        .unwrap();
    conn.execute("INSERT INTO messages VALUES ('keep')", [])
        .unwrap();
    drop(conn);
    assert!(matches!(Storage::open(&db, &test_key()), Err(Error::Sqlite(_))));
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row("SELECT original FROM messages", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "keep"
    );
    assert!(!conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='devices')",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap());
}

#[test]
fn failed_v2_migration_preserves_v1_data_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("failed-v2.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    conn.execute(
        "ALTER TABLE settings ADD COLUMN pairing_notifications INTEGER",
        [],
    )
    .unwrap();
    conn.execute("INSERT INTO devices (id, public_key, name, paired) VALUES ('peer', X'010203', 'Laptop', 1)", []).unwrap();
    drop(conn);

    assert!(matches!(Storage::open(&db, &test_key()), Err(Error::Sqlite(_))));
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row("SELECT name FROM devices WHERE id='peer'", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "Laptop"
    );
    let mut columns = conn.prepare("PRAGMA table_info(settings)").unwrap();
    let names: Vec<String> = columns
        .query_map([], |r| r.get(1))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(!names.iter().any(|name| name == "device_name"));
}

#[test]
fn deduplication_is_per_sender_and_never_overwrites_status() {
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    setup(&store);
    let mut outgoing = message();
    outgoing.sender_id = "self".into();
    outgoing.direction = Direction::Outgoing;
    outgoing.status = MessageStatus::Pending;
    assert_eq!(
        store.insert_message(&outgoing).unwrap(),
        InsertMessage::Inserted
    );
    store
        .set_message_status("self", "m1", MessageStatus::Acknowledged)
        .unwrap();
    assert_eq!(
        store.insert_message(&outgoing).unwrap(),
        InsertMessage::Duplicate
    );
    assert_eq!(
        store.messages("chat").unwrap()[0].status,
        MessageStatus::Acknowledged
    );
    let mut conflict = outgoing.clone();
    conflict.text = "different".into();
    assert!(matches!(
        store.insert_message(&conflict),
        Err(Error::MessageConflict)
    ));
    assert_eq!(
        store.insert_message(&message()).unwrap(),
        InsertMessage::Inserted
    );
    assert_eq!(
        store.insert_message(&message()).unwrap(),
        InsertMessage::Duplicate
    );
    assert_eq!(store.messages("chat").unwrap().len(), 2);
    assert!(matches!(
        store.set_message_status("peer", "m1", MessageStatus::Acknowledged),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.set_message_status("self", "m1", MessageStatus::Unknown),
        Err(Error::MessageAlreadyAcknowledged)
    ));
    assert_eq!(
        store
            .messages("chat")
            .unwrap()
            .iter()
            .find(|m| m.sender_id == "self")
            .unwrap()
            .status,
        MessageStatus::Acknowledged
    );
    assert!(store
        .set_message_status("self", "m1", MessageStatus::Received)
        .is_err());
}

#[test]
fn foreign_keys_constraints_and_atomic_file_transfer() {
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    assert!(store.create_conversation(&conversation()).is_err());
    setup(&store);
    let mut duplicate_conversation = conversation();
    duplicate_conversation.id = "other".into();
    assert!(store.create_conversation(&duplicate_conversation).is_err());
    let mut invalid = transfer();
    invalid.bytes_transferred = -1;
    assert!(store.create_file_transfer(&file(None), &invalid).is_err());
    assert!(store.files("chat").unwrap().is_empty());
    let mut bad_file = file(None);
    bad_file.conversation_id = "missing".into();
    assert!(store.create_file_transfer(&bad_file, &transfer()).is_err());
    store
        .create_file_transfer(&file(None), &transfer())
        .unwrap();
    let mut unrelated = transfer();
    unrelated.id = "other".into();
    let mut second = file(None);
    second.id = "f2".into();
    assert!(matches!(
        store.create_file_transfer(&second, &unrelated),
        Err(Error::NotFound)
    ));
    assert_eq!(store.files("chat").unwrap().len(), 1);
    assert_eq!(store.transfers("f1").unwrap().len(), 1);
    let mut retry = transfer();
    retry.id = "t2".into();
    retry.status = TransferStatus::Failed;
    retry.error = Some("disconnected".into());
    store.create_transfer(&retry).unwrap();
    retry.status = TransferStatus::Transferring;
    retry.bytes_transferred = 3;
    retry.error = None;
    store.update_transfer(&retry).unwrap();
    assert!(store.transfers("f1").unwrap().contains(&retry));
    store
        .update_file_location("f1", Some("/target"), Some("digest"))
        .unwrap();
    assert_eq!(
        store.files("chat").unwrap()[0].local_path.as_deref(),
        Some("/target")
    );
}

#[test]
fn clearing_history_keeps_files_and_other_devices() {
    let dir = tempfile::tempdir().unwrap();
    let physical_file = dir.path().join("file.txt");
    fs::write(&physical_file, b"hello").unwrap();
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    setup(&store);
    store.insert_message(&message()).unwrap();
    store
        .create_file_transfer(
            &file(Some(physical_file.to_string_lossy().into_owned())),
            &transfer(),
        )
        .unwrap();
    let mut other_device = device();
    other_device.id = "other".into();
    store.save_device(&other_device).unwrap();
    let mut other_conversation = conversation();
    other_conversation.id = "other-chat".into();
    other_conversation.device_id = "other".into();
    store.create_conversation(&other_conversation).unwrap();
    let mut other_message = message();
    other_message.id = "other-message".into();
    other_message.conversation_id = "other-chat".into();
    store.insert_message(&other_message).unwrap();
    store.clear_history("chat").unwrap();
    assert!(store.messages("chat").unwrap().is_empty());
    assert!(store.files("chat").unwrap().is_empty());
    assert!(store.transfers("f1").unwrap().is_empty());
    assert_eq!(fs::read(physical_file).unwrap(), b"hello");
    assert_eq!(store.messages("other-chat").unwrap(), vec![other_message]);
    assert_eq!(store.device("peer").unwrap(), Some(device()));
    assert!(matches!(
        store.clear_history("missing"),
        Err(Error::NotFound)
    ));
}

#[test]
fn delete_device_session_removes_history_and_device_but_keeps_files() {
    let dir = tempfile::tempdir().unwrap();
    let physical_file = dir.path().join("session-file.txt");
    fs::write(&physical_file, b"keep me").unwrap();
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    setup(&store);
    store.insert_message(&message()).unwrap();
    store
        .create_file_transfer(
            &file(Some(physical_file.to_string_lossy().into_owned())),
            &transfer(),
        )
        .unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: "peer".into(),
            transport_kind: EndpointTransport::Lan,
            address: "192.0.2.1:1234".into(),
            last_verified_ms: Some(1),
            last_rtt_ms: Some(3),
            updated_ms: 4,
        })
        .unwrap();

    store.delete_device_session("peer").unwrap();

    assert_eq!(store.device("peer").unwrap(), None);
    assert!(store.devices().unwrap().is_empty());
    assert_eq!(store.conversation_for_device("peer").unwrap(), None);
    assert!(store.messages("chat").unwrap().is_empty());
    assert!(store.files("chat").unwrap().is_empty());
    assert!(store.transfers("f1").unwrap().is_empty());
    assert!(store.list_device_endpoints("peer").unwrap().is_empty());
    assert_eq!(fs::read(physical_file).unwrap(), b"keep me");
    assert!(matches!(
        store.delete_device_session("missing"),
        Err(Error::NotFound)
    ));
}

#[test]
fn device_updates_preserve_identity_and_defaults_are_explicit() {
    let store = Storage::open_in_memory(&test_key()).unwrap();
    assert_eq!(store.settings().unwrap(), Settings::default());
    store.save_device(&device()).unwrap();
    let mut changed = device();
    changed.name = "New name".into();
    changed.last_known_address = None;
    store.save_device(&changed).unwrap();
    assert_eq!(store.device("peer").unwrap(), Some(changed.clone()));
    changed.public_key = vec![42];
    assert!(matches!(
        store.save_device(&changed),
        Err(Error::IdentityMismatch)
    ));
    assert_eq!(
        store.device("peer").unwrap().unwrap().public_key,
        device().public_key
    );
    assert!(matches!(
        store.unpair_device("missing"),
        Err(Error::NotFound)
    ));
}

#[test]
fn pairing_state_transitions_require_reviewed_progression() {
    let store = Storage::open_in_memory(&test_key()).unwrap();
    store.save_device(&device()).unwrap();
    // 新记录不允许直接声明已完成配对。
    assert!(matches!(
        store.update_pairing_state("missing", PairingState::Available),
        Err(Error::NotFound)
    ));
    let mut paired = device();
    paired.id = "unpaired-new".into();
    paired.pairing_state = PairingState::Available;
    assert!(matches!(
        store.save_device(&paired),
        Err(Error::InvalidPairingTransition)
    ));
    // 已有记录的 upsert 只刷新展示数据，不改变既有信任状态。
    paired.id = "peer".into();
    paired.name = "Renamed".into();
    store.save_device(&paired).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pairing_state,
        PairingState::None
    );
    assert_eq!(store.device("peer").unwrap().unwrap().name, "Renamed");
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    // 未完成确认不得跳到可用。
    assert!(matches!(
        store.update_pairing_state("peer", PairingState::Available),
        Err(Error::InvalidPairingTransition)
    ));
    store
        .update_pairing_state("peer", PairingState::CommitUncertain)
        .unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pairing_state,
        PairingState::CommitUncertain
    );
    drop(store);

    // 提交不确定的状态跨重启保留，等待显式恢复。
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("pairing.db");
    let store = Storage::open(&db, &test_key()).unwrap();
    store.save_device(&device()).unwrap();
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::CommitUncertain)
        .unwrap();
    drop(store);
    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pairing_state,
        PairingState::CommitUncertain
    );
    // 显式重新配对或放弃，之后才能再次进入待确认。
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::None)
        .unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pairing_state,
        PairingState::None
    );
    // 完整推进到可用后解除，恢复为未配对。
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::CommitUncertain)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::Available)
        .unwrap();
    let conn = Connection::open(devices_path_for(&db)).unwrap();
    assert!(conn
        .query_row("SELECT paired FROM devices WHERE id='peer'", [], |r| r
            .get::<_, bool>(0))
        .unwrap());
    assert_eq!(
        conn.query_row(
            "SELECT pairing_state FROM devices WHERE id='peer'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "available"
    );
    drop(conn);
    store.unpair_device("peer").unwrap();
    let conn = Connection::open(devices_path_for(&db)).unwrap();
    assert!(!conn
        .query_row("SELECT paired FROM devices WHERE id='peer'", [], |r| r
            .get::<_, bool>(0))
        .unwrap());
    assert_eq!(
        conn.query_row(
            "SELECT pairing_state FROM devices WHERE id='peer'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "none"
    );
}

#[test]
fn v3_migration_maps_legacy_paired_and_keeps_pending_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v2.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(MIGRATION_V2).unwrap();
    conn.pragma_update(None, "user_version", 2).unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, paired) VALUES ('legacy', X'01', 'Laptop', 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, paired) VALUES ('fresh', X'02', 'Phone', 0)",
        [],
    )
    .unwrap();
    drop(conn);
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();

    let store = Storage::open(&db, &test_key()).unwrap();
    let mut legacy = store.device("legacy").unwrap().unwrap();
    assert_eq!(legacy.pairing_state, PairingState::Available);
    assert_eq!(
        store.device("fresh").unwrap().unwrap().pairing_state,
        PairingState::None
    );
    assert_eq!(
        store
            .history
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
    // 迁移后的可用状态仍可解除；upsert 不改变既有信任状态。
    store.unpair_device("legacy").unwrap();
    let mut renamed = device();
    renamed.id = "legacy".into();
    renamed.public_key = vec![1];
    renamed.name = "Renamed".into();
    renamed.note = None;
    renamed.last_known_address = None;
    store.save_device(&renamed).unwrap();
    legacy = store.device("legacy").unwrap().unwrap();
    assert_eq!(legacy.pairing_state, PairingState::None);
    assert_eq!(legacy.name, "Renamed");
}

#[test]
fn v4_migration_seeds_non_loopback_endpoints_and_skips_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v4.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(MIGRATION_V2).unwrap();
    conn.execute_batch(MIGRATION_V3).unwrap();
    conn.execute_batch(MIGRATION_V4).unwrap();
    conn.pragma_update(None, "user_version", 4).unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, last_known_address, paired, pairing_state)
         VALUES ('lan-peer', X'01', 'LanMac', '192.168.1.42:47890', 1, 'available')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, last_known_address, paired, pairing_state)
         VALUES ('awdl-peer', X'02', 'AwdlMac', '127.0.0.1:47890', 1, 'available')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, last_known_address, paired, pairing_state)
         VALUES ('v6-loop', X'03', 'V6Loop', '[::1]:47890', 1, 'available')",
        [],
    )
    .unwrap();
    drop(conn);
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(
        store
            .history
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
    let lan_eps = store.list_device_endpoints("lan-peer").unwrap();
    assert_eq!(lan_eps.len(), 1);
    assert_eq!(lan_eps[0].transport_kind, EndpointTransport::Lan);
    assert_eq!(lan_eps[0].address, "192.168.1.42:47890");
    assert!(store.list_device_endpoints("awdl-peer").unwrap().is_empty());
    assert!(store.list_device_endpoints("v6-loop").unwrap().is_empty());
}

#[test]
fn device_endpoints_crud_rejects_loopback_and_enforces_lru_cap() {
    let store = Storage::open_in_memory(&test_key()).unwrap();
    let dev = device();
    store.save_device(&dev).unwrap();

    // Reject loopback, unspecified, empty, negative RTT.
    for bad in [
        "127.0.0.1:47890",
        "[::1]:47890",
        "127.0.1.1:47890",
        "0.0.0.0:47890",
        "   ",
    ] {
        let err = store
            .upsert_device_endpoint(&DeviceEndpoint {
                device_id: dev.id.clone(),
                transport_kind: EndpointTransport::Lan,
                address: bad.into(),
                last_verified_ms: Some(100),
                last_rtt_ms: Some(5),
                updated_ms: 100,
            })
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidEndpoint),
            "expected InvalidEndpoint for {bad}"
        );
    }

    // Insert AWDL hint + two LAN endpoints with different RTTs.
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Lan,
            address: "192.168.1.10:47890".into(),
            last_verified_ms: Some(200),
            last_rtt_ms: Some(12),
            updated_ms: 200,
        })
        .unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Lan,
            address: "10.0.0.5:47890".into(),
            last_verified_ms: Some(200),
            last_rtt_ms: Some(3),
            updated_ms: 200,
        })
        .unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Awdl,
            address: "awdl".into(),
            last_verified_ms: Some(150),
            last_rtt_ms: Some(8),
            updated_ms: 150,
        })
        .unwrap();

    // Re-upserting with unverified info preserves previous verified timestamp and RTT.
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Lan,
            address: "10.0.0.5:47890".into(),
            last_verified_ms: None,
            last_rtt_ms: None,
            updated_ms: 300,
        })
        .unwrap();

    let listed = store.list_device_endpoints(&dev.id).unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].transport_kind, EndpointTransport::Awdl);
    assert_eq!(listed[1].address, "10.0.0.5:47890");
    assert_eq!(listed[1].last_verified_ms, Some(200));
    assert_eq!(listed[1].last_rtt_ms, Some(3));
    assert_eq!(listed[1].updated_ms, 300);
    assert_eq!(listed[2].address, "192.168.1.10:47890");

    // LRU cap: insert 20 endpoints total -> only 16 freshest remain.
    store.clear_device_endpoints(&dev.id).unwrap();
    for idx in 1..=20i64 {
        store
            .upsert_device_endpoint(&DeviceEndpoint {
                device_id: dev.id.clone(),
                transport_kind: EndpointTransport::Lan,
                address: format!("192.168.2.{idx}:47890"),
                last_verified_ms: Some(1000 + idx),
                last_rtt_ms: Some(idx),
                updated_ms: 1000 + idx,
            })
            .unwrap();
    }
    let capped = store.list_device_endpoints(&dev.id).unwrap();
    assert_eq!(capped.len(), MAX_ENDPOINTS_PER_DEVICE);
    assert!(capped.iter().any(|e| e.address == "192.168.2.20:47890"));
    assert!(capped.iter().any(|e| e.address == "192.168.2.5:47890"));
    assert!(!capped.iter().any(|e| e.address == "192.168.2.1:47890"));
    assert!(!capped.iter().any(|e| e.address == "192.168.2.4:47890"));

    assert!(store
        .remove_device_endpoint(&dev.id, EndpointTransport::Lan, "192.168.2.20:47890")
        .unwrap());
    assert_eq!(
        store.list_device_endpoints(&dev.id).unwrap().len(),
        MAX_ENDPOINTS_PER_DEVICE - 1
    );
}

#[test]
fn device_pinning_migrates_from_v9_survives_history_reset_and_clears_on_unpair() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.sqlite");
    let key = test_key();
    let store = Storage::open(&history, &key).unwrap();
    setup(&store);
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::CommitUncertain)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::Available)
        .unwrap();

    // Simulate a v9 devices.sqlite without the pinned_at column.
    store
        .devices
        .execute_batch("ALTER TABLE devices DROP COLUMN pinned_at; PRAGMA user_version=9;")
        .unwrap();
    drop(store);

    let store = Storage::open(&history, &key).unwrap();
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    assert_eq!(store.device("peer").unwrap().unwrap().pinned_at, None);

    store.set_device_pinned("peer", Some(1_700_000_000_000)).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pinned_at,
        Some(1_700_000_000_000)
    );
    // save_device refresh must preserve existing pinned_at.
    let mut refreshed = store.device("peer").unwrap().unwrap();
    refreshed.name = "Renamed Laptop".into();
    refreshed.pinned_at = None;
    store.save_device(&refreshed).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pinned_at,
        Some(1_700_000_000_000)
    );
    drop(store);

    // Deleting history.sqlite preserves devices.sqlite pinned state.
    fs::remove_file(&history).unwrap();
    let store = Storage::open(&history, &key).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pinned_at,
        Some(1_700_000_000_000)
    );

    // Unpairing automatically clears pinned_at.
    store.unpair_device("peer").unwrap();
    let unpaired = store.device("peer").unwrap().unwrap();
    assert_eq!(unpaired.pairing_state, PairingState::None);
    assert_eq!(unpaired.pinned_at, None);

    assert!(matches!(
        store.set_device_pinned("missing", Some(123)),
        Err(Error::NotFound)
    ));
}

#[test]
fn ipv6_direct_endpoint_migrates_from_v8_and_orders_between_lan_and_relay() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().join("history.sqlite");
    let key = test_key();
    let store = Storage::open(&history, &key).unwrap();
    let dev = Device {
        id: "ipv6-peer".into(),
        ..device()
    };
    store.save_device(&dev).unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Lan,
            address: "192.168.1.20:47890".into(),
            last_verified_ms: Some(100),
            last_rtt_ms: Some(4),
            updated_ms: 100,
        })
        .unwrap();

    // Simulate a v8 devices.sqlite whose CHECK constraint only allows awdl/lan/relay.
    store
        .devices
        .execute_batch(
            "CREATE TABLE device_endpoints_v8 (
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                transport_kind TEXT NOT NULL CHECK(transport_kind IN ('awdl', 'lan', 'relay')),
                address TEXT NOT NULL CHECK(length(address)>0),
                last_verified_ms INTEGER,
                last_rtt_ms INTEGER CHECK(last_rtt_ms IS NULL OR last_rtt_ms >= 0),
                updated_ms INTEGER NOT NULL,
                PRIMARY KEY(device_id, transport_kind, address)
            );
            INSERT INTO device_endpoints_v8 SELECT * FROM device_endpoints;
            DROP TABLE device_endpoints;
            ALTER TABLE device_endpoints_v8 RENAME TO device_endpoints;
            PRAGMA user_version = 8;",
        )
        .unwrap();
    drop(store);

    let store = Storage::open(&history, &key).unwrap();
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Relay,
            address: "relay".into(),
            last_verified_ms: Some(300),
            last_rtt_ms: None,
            updated_ms: 300,
        })
        .unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Ipv6Direct,
            address: "[240e:390::42]:47890".into(),
            last_verified_ms: Some(250),
            last_rtt_ms: Some(18),
            updated_ms: 250,
        })
        .unwrap();
    store
        .upsert_device_endpoint(&DeviceEndpoint {
            device_id: dev.id.clone(),
            transport_kind: EndpointTransport::Awdl,
            address: "awdl".into(),
            last_verified_ms: Some(50),
            last_rtt_ms: None,
            updated_ms: 50,
        })
        .unwrap();

    let kinds: Vec<EndpointTransport> = store
        .list_device_endpoints(&dev.id)
        .unwrap()
        .into_iter()
        .map(|ep| ep.transport_kind)
        .collect();
    assert_eq!(
        kinds,
        vec![
            EndpointTransport::Awdl,
            EndpointTransport::Lan,
            EndpointTransport::Ipv6Direct,
            EndpointTransport::Relay,
        ]
    );
}

#[test]
fn v5_migration_adds_relay_settings_with_safe_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v5.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(MIGRATION_V2).unwrap();
    conn.execute_batch(MIGRATION_V3).unwrap();
    conn.execute_batch(MIGRATION_V4).unwrap();
    conn.execute_batch(MIGRATION_V5).unwrap();
    conn.pragma_update(None, "user_version", 5).unwrap();
    conn.execute(
        "INSERT INTO settings (id, device_name, download_directory, notifications_enabled, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt)
         VALUES (1, 'MacMini', '/tmp', 1, 1, 1, 1, 0, 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();

    let store = Storage::open(&db, &test_key()).unwrap();
    let settings = store.settings().unwrap();
    assert!(!settings.relay_enabled);
    assert_eq!(settings.relay_url, None);
    assert_eq!(settings.device_name.as_deref(), Some("MacMini"));

    let mut updated = settings;
    updated.relay_enabled = true;
    updated.relay_url = Some("wss://relay.example.com/ws".to_string());
    store.save_settings(&updated).unwrap();
    drop(store);

    let reopened = Storage::open(&db, &test_key()).unwrap();
    let loaded = reopened.settings().unwrap();
    assert!(loaded.relay_enabled);
    assert_eq!(
        loaded.relay_url.as_deref(),
        Some("wss://relay.example.com/ws")
    );
}

#[test]
fn database_key_validates_length_and_zeroizes() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    fn assert_zeroize<T: Zeroize>() {}
    assert_zeroize_on_drop::<DatabaseKey>();
    assert_zeroize::<DatabaseKey>();

    assert!(matches!(
        DatabaseKey::from_bytes(&[0u8; 31]),
        Err(Error::InvalidKeyLength {
            expected: DATABASE_KEY_LEN,
            found: 31
        })
    ));
    assert!(matches!(
        DatabaseKey::from_bytes(&[0u8; 33]),
        Err(Error::InvalidKeyLength {
            expected: DATABASE_KEY_LEN,
            found: 33
        })
    ));
    let key = DatabaseKey::from_bytes(&[0xab; DATABASE_KEY_LEN]).unwrap();
    assert_eq!(key.as_bytes().len(), DATABASE_KEY_LEN);
    assert_eq!(key.as_bytes()[0], 0xab);
    let debug = format!("{key:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("abab"));

    let generated = DatabaseKey::generate().unwrap();
    assert_eq!(generated.as_bytes().len(), DATABASE_KEY_LEN);
    assert_ne!(generated.as_bytes(), &[0u8; DATABASE_KEY_LEN]);
}

#[test]
fn database_status_distinguishes_missing_plaintext_and_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    assert_eq!(database_status(&missing).unwrap(), DatabaseStatus::Missing);

    let empty = dir.path().join("empty.db");
    fs::write(&empty, b"").unwrap();
    assert_eq!(database_status(&empty).unwrap(), DatabaseStatus::Missing);

    let plaintext = dir.path().join("plain.db");
    let conn = Connection::open(&plaintext).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    drop(conn);
    assert_eq!(
        database_status(&plaintext).unwrap(),
        DatabaseStatus::Plaintext
    );

    let encrypted = dir.path().join("encrypted.db");
    Storage::open(&encrypted, &test_key()).unwrap();
    assert_eq!(
        database_status(&encrypted).unwrap(),
        DatabaseStatus::Encrypted
    );
}

#[test]
fn plaintext_database_is_split_by_keyed_open() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("plain.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute(
        "INSERT INTO devices (id, public_key, name, paired) VALUES ('peer', X'01', 'Laptop', 1)",
        [],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 1)
        .unwrap();
    drop(conn);

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Encrypted);
    assert_eq!(
        database_status(devices_path_for(&db)).unwrap(),
        DatabaseStatus::Plaintext
    );
    assert_eq!(store.device("peer").unwrap().unwrap().name, "Laptop");
}

#[test]
fn wrong_key_is_rejected_without_returning_records() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let key = DatabaseKey::from_bytes(&[0x11; DATABASE_KEY_LEN]).unwrap();
    let wrong = DatabaseKey::from_bytes(&[0x22; DATABASE_KEY_LEN]).unwrap();
    {
        let mut store = Storage::open(&db, &key).unwrap();
        setup(&store);
        store.insert_message(&message()).unwrap();
    }
    let opened = Storage::open(&db, &wrong);
    assert!(
        matches!(opened, Err(Error::DecryptionFailed)),
        "expected decryption failure"
    );
}

#[test]
fn plaintext_database_migrates_records_version_and_hides_markers() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(MIGRATION_V2).unwrap();
        conn.execute_batch(MIGRATION_V3).unwrap();
        conn.execute_batch(MIGRATION_V4).unwrap();
        conn.execute_batch(MIGRATION_V5).unwrap();
        conn.execute_batch(MIGRATION_V6).unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();
        conn.execute(
            "INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state)
             VALUES ('peer', X'010203', 'SecretLaptopMarker', 'SecretNoteMarker', '192.0.2.1:1234', 1, 'available')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversations (id, device_id, created_at) VALUES ('chat', 'peer', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages (sender_id, id, conversation_id, direction, text, status, created_at)
             VALUES ('peer', 'm1', 'chat', 'incoming', 'SecretMessageMarker', 'received', 2)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO files (id, conversation_id, request_id, direction, name, size, digest, local_path, created_at)
             VALUES ('f1', 'chat', 'request', 'incoming', 'SecretFileNameMarker.txt', 5, NULL, '/downloads/SecretPathMarker/file.txt', 3)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transfers (id, file_id, status, bytes_transferred, updated_at, error)
             VALUES ('t1', 'f1', 'pending', 0, 4, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO settings (id, device_name, download_directory, notifications_enabled, pairing_notifications, file_notifications, message_notifications, launch_at_login, background_on_close, file_transfer_prompt, relay_enabled, relay_url)
             VALUES (1, 'SecretDeviceNameMarker', '/downloads', 1, 1, 1, 1, 0, 1, 1, 1, 'wss://SecretRelayMarker.example/ws')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO device_endpoints (device_id, transport_kind, address, last_verified_ms, last_rtt_ms, updated_ms)
             VALUES ('peer', 'lan', '192.0.2.1:1234', 5, 6, 7)",
            [],
        )
        .unwrap();
    }
    // Empty sidecar files must not survive a successful migration.
    for suffix in ["-journal", "-wal", "-shm"] {
        fs::write(sidecar_path(&db, suffix), b"").unwrap();
    }

    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();

    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Encrypted);
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(!sidecar_path(&db, suffix).exists(), "{suffix} not removed");
    }
    assert!(!encrypted_temp_path(&db).exists());
    let devices_db = devices_path_for(&db);
    assert_eq!(
        database_status(&devices_db).unwrap(),
        DatabaseStatus::Plaintext
    );
    assert!(!devices_temp_path(&devices_db).exists());
    let devices_bytes = fs::read(&devices_db).unwrap();
    for marker in [b"SecretLaptopMarker".as_slice(), b"SecretNoteMarker"] {
        assert!(
            devices_bytes
                .windows(marker.len())
                .any(|window| window == marker),
            "pairing data missing from plaintext device store"
        );
    }

    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(store.device("peer").unwrap().unwrap().name, "SecretLaptopMarker");
    assert_eq!(store.messages("chat").unwrap(), vec![message_with_text("SecretMessageMarker")]);
    assert_eq!(db_version(&store.devices), SCHEMA_VERSION);
    let format: String = store.history.query_row("SELECT format FROM messages", [], |r| r.get(0)).unwrap();
    assert_eq!(format, MessageFormat::Plain.as_str());
    let files = store.files("chat").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "SecretFileNameMarker.txt");
    assert_eq!(
        files[0].local_path.as_deref(),
        Some("/downloads/SecretPathMarker/file.txt")
    );
    assert_eq!(store.transfers("f1").unwrap().len(), 1);
    let settings = store.settings().unwrap();
    assert_eq!(settings.device_name.as_deref(), Some("SecretDeviceNameMarker"));
    assert_eq!(
        settings.relay_url.as_deref(),
        Some("wss://SecretRelayMarker.example/ws")
    );
    assert_eq!(
        store
            .history
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
    drop(store);

    let ciphertext = fs::read(&db).unwrap();
    assert!(!ciphertext.starts_with(SQLITE_HEADER));
    for marker in [
        b"SecretLaptopMarker".as_slice(),
        b"SecretNoteMarker",
        b"SecretMessageMarker",
        b"SecretFileNameMarker",
        b"SecretPathMarker",
        b"SecretDeviceNameMarker",
        b"SecretRelayMarker",
        b"Laptop",
        b"hello",
    ] {
        assert!(
            !ciphertext.windows(marker.len()).any(|window| window == marker),
            "plaintext marker leaked into encrypted database: {}",
            String::from_utf8_lossy(marker)
        );
    }
}

#[test]
fn migration_overwrites_stale_temp_file_and_can_retry_after_failure() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO devices (id, public_key, name, paired) VALUES ('peer', X'010203', 'Laptop', 1)",
            [],
        )
        .unwrap();
    }

    let temp = encrypted_temp_path(&db);
    fs::write(&temp, b"stale partial ciphertext").unwrap();
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();
    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Encrypted);
    assert!(!temp.exists());
    drop(Storage::open(&db, &test_key()).unwrap());

    // Recreate a stale temp artifact, this time as a directory so the migration
    // fails before exporting. The plaintext source must remain intact.
    let plaintext = dir.path().join("retry.sqlite");
    {
        let conn = Connection::open(&plaintext).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO devices (id, public_key, name, paired) VALUES ('peer', X'010203', 'Laptop', 1)",
            [],
        )
        .unwrap();
    }
    let retry_temp = encrypted_temp_path(&plaintext);
    fs::create_dir(&retry_temp).unwrap();
    assert!(migrate_plaintext_to_encrypted(&plaintext, &test_key()).is_err());
    assert_eq!(
        database_status(&plaintext).unwrap(),
        DatabaseStatus::Plaintext
    );
    let conn = Connection::open(&plaintext).unwrap();
    assert_eq!(
        conn.query_row("SELECT name FROM devices WHERE id='peer'", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "Laptop"
    );
    drop(conn);

    fs::remove_dir(&retry_temp).unwrap();
    migrate_plaintext_to_encrypted(&plaintext, &test_key()).unwrap();
    assert_eq!(
        database_status(&plaintext).unwrap(),
        DatabaseStatus::Encrypted
    );
    assert_eq!(
        Storage::open(&plaintext, &test_key())
            .unwrap()
            .device("peer")
            .unwrap()
            .unwrap()
            .name,
        "Laptop"
    );
}

#[test]
fn split_migration_rerun_overwrites_existing_device_store() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let legacy = {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(MIGRATION_V2).unwrap();
        conn.execute_batch(MIGRATION_V3).unwrap();
        conn.execute_batch(MIGRATION_V4).unwrap();
        conn.execute_batch(MIGRATION_V5).unwrap();
        conn.execute_batch(MIGRATION_V6).unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();
        conn.execute(
            "INSERT INTO devices (id, public_key, name, paired, pairing_state)
             VALUES ('peer', X'01', 'Laptop', 1, 'available')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversations (id, device_id, created_at) VALUES ('chat', 'peer', 1)",
            [],
        )
        .unwrap();
        drop(conn);
        fs::read(&db).unwrap()
    };

    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();
    let devices_path = devices_path_for(&db);
    assert!(devices_path.exists());

    // Simulate a crash after the device store was published but before the
    // encrypted history replaced the legacy plaintext file.
    fs::write(&db, &legacy).unwrap();
    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Plaintext);

    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();
    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Encrypted);
    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(
        store.device("peer").unwrap().unwrap().pairing_state,
        PairingState::Available
    );
    assert_eq!(
        store.conversation_for_device("peer").unwrap(),
        Some(conversation())
    );
}

#[test]
fn swift_fixture_schema_migrates() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let conn = Connection::open(&db).unwrap();
    let schema = r#"
    CREATE TABLE devices (
        id TEXT PRIMARY KEY NOT NULL,
        public_key BLOB NOT NULL,
        name TEXT NOT NULL,
        note TEXT,
        last_known_address TEXT,
        paired INTEGER NOT NULL,
        pairing_state TEXT NOT NULL DEFAULT 'none'
    );
    CREATE TABLE conversations (
        id TEXT PRIMARY KEY NOT NULL,
        device_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE RESTRICT,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE device_endpoints (
        device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        transport_kind TEXT NOT NULL,
        address TEXT NOT NULL,
        last_verified_ms INTEGER,
        last_rtt_ms INTEGER,
        updated_ms INTEGER NOT NULL,
        PRIMARY KEY(device_id, transport_kind, address)
    );
    CREATE TABLE messages (
        sender_id TEXT NOT NULL,
        id TEXT NOT NULL,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        direction TEXT NOT NULL,
        text TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY(sender_id, id)
    );
    CREATE INDEX messages_conversation ON messages(conversation_id, created_at);
    CREATE TABLE files (
        id TEXT PRIMARY KEY NOT NULL,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        request_id TEXT NOT NULL,
        direction TEXT NOT NULL,
        name TEXT NOT NULL,
        size INTEGER NOT NULL,
        digest TEXT,
        local_path TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX files_conversation ON files(conversation_id, created_at);
    CREATE TABLE transfers (
        id TEXT PRIMARY KEY NOT NULL,
        file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
        status TEXT NOT NULL,
        bytes_transferred INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        error TEXT
    );
    CREATE INDEX transfers_file ON transfers(file_id, updated_at);
    CREATE TABLE settings (
        id INTEGER PRIMARY KEY CHECK(id=1),
        device_name TEXT,
        download_directory TEXT,
        notifications_enabled INTEGER NOT NULL,
        pairing_notifications INTEGER NOT NULL DEFAULT 1,
        file_notifications INTEGER NOT NULL DEFAULT 1,
        message_notifications INTEGER NOT NULL DEFAULT 1,
        launch_at_login INTEGER NOT NULL,
        background_on_close INTEGER NOT NULL,
        file_transfer_prompt INTEGER NOT NULL DEFAULT 1,
        relay_enabled INTEGER NOT NULL DEFAULT 0,
        relay_url TEXT
    );
    INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state)
    VALUES ('peer', X'01', '设备', '备注', '192.0.2.5:1234', 1, 'available');
    INSERT INTO conversations (id, device_id, created_at) VALUES ('chat', 'peer', 1);
    PRAGMA user_version = 6;
    "#;
    conn.execute_batch(schema).unwrap();
    drop(conn);
    match migrate_plaintext_to_encrypted(&db, &test_key()) {
        Ok(()) => {}
        Err(err) => panic!("migration failed: {err} / {err:?}"),
    }
    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(store.device("peer").unwrap().unwrap().name, "设备");
    assert_eq!(store.conversation_for_device("peer").unwrap(), Some(conversation()));
}

#[test]
#[ignore = "requires DROPCAT_LEGACY_FIXTURE pointing to a real pre-change v6 plaintext database"]
fn real_legacy_fixture_rehearsal() {
    let fixture = std::env::var("DROPCAT_LEGACY_FIXTURE")
        .expect("set DROPCAT_LEGACY_FIXTURE to a pre-change v6 plaintext database");
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    fs::copy(&fixture, &db).unwrap();
    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Plaintext);

    let started = std::time::Instant::now();
    migrate_plaintext_to_encrypted(&db, &test_key()).unwrap();
    let elapsed = started.elapsed();

    assert_eq!(database_status(&db).unwrap(), DatabaseStatus::Encrypted);
    let devices_path = devices_path_for(&db);
    assert_eq!(
        database_status(&devices_path).unwrap(),
        DatabaseStatus::Plaintext
    );

    let store = Storage::open(&db, &test_key()).unwrap();
    let device = store.device("legacy-peer").unwrap().unwrap();
    assert_eq!(device.name, "旧版 MacBook");
    assert_eq!(device.note.as_deref(), Some("真实旧库备注"));
    assert_eq!(device.pairing_state, PairingState::Available);
    assert_eq!(
        store.conversation_for_device("legacy-peer").unwrap(),
        Some(Conversation {
            id: "legacy-chat".into(),
            device_id: "legacy-peer".into(),
            created_at: 1_700_000_000_000,
        })
    );
    let messages = store.messages("legacy-chat").unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].text, "这是旧版明文库里的消息");
    let files = store.files("legacy-chat").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "旧版报告.pdf");
    assert_eq!(
        files[0].local_path.as_deref(),
        Some("/Users/legacy/Downloads/旧版报告.pdf")
    );
    let transfers = store.transfers("legacy-file-1").unwrap();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].status, TransferStatus::Completed);
    let settings = store.settings().unwrap();
    assert_eq!(settings.device_name.as_deref(), Some("旧版本机名"));
    assert_eq!(
        settings.relay_url.as_deref(),
        Some("wss://relay.legacy.example/ws")
    );
    let endpoints = store.list_device_endpoints("legacy-peer").unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].address, "192.0.2.9:47890");
    assert_eq!(
        store
            .devices
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION
    );
    assert_eq!(
        store
            .history
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        HISTORY_SCHEMA_VERSION
    );
    drop(store);

    let ciphertext = fs::read(&db).unwrap();
    assert!(!ciphertext.starts_with(SQLITE_HEADER));
    for marker in [
        "这是旧版明文库里的消息".as_bytes(),
        b"old-relay-marker",
        "旧版报告.pdf".as_bytes(),
    ] {
        assert!(!ciphertext.windows(marker.len()).any(|w| w == marker));
    }
    println!(
        "real legacy fixture migrated in {:?}; history={} bytes devices={} bytes",
        elapsed,
        fs::metadata(&db).unwrap().len(),
        fs::metadata(&devices_path).unwrap().len()
    );
}

#[test]
fn sync_file_flushes_a_closed_database_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("devices.sqlite.splitting-1");
    fs::write(&path, b"sqlite temp").unwrap();
    sync_file(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"sqlite temp");
}

#[test]
fn v7_recall_read_state_and_media_cache_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(store.media_cache_dir(), Some(dir.path().join("media")));
    setup(&store);

    let incoming = message();
    store.insert_message(&incoming).unwrap();
    let outgoing = Message {
        sender_id: "self".into(),
        id: "m2".into(),
        conversation_id: "chat".into(),
        direction: Direction::Outgoing,
        text: "outgoing".into(),
        format: MessageFormat::Plain,
        status: MessageStatus::Acknowledged,
        created_at: 5,
        recalled_at: None,
        read_at: None,
        sticker: None,
    };
    store.insert_message(&outgoing).unwrap();

    store
        .set_message_recalled("peer", "m1", Direction::Incoming, 10, true)
        .unwrap();
    let recalled = store.messages("chat").unwrap();
    let m1 = recalled.iter().find(|m| m.id == "m1").unwrap();
    assert_eq!(m1.text, "");
    assert_eq!(m1.recalled_at, Some(10));

    store
        .set_message_recalled("self", "m2", Direction::Outgoing, 11, false)
        .unwrap();
    let m2 = store
        .messages("chat")
        .unwrap()
        .into_iter()
        .find(|m| m.id == "m2")
        .unwrap();
    assert_eq!(m2.text, "outgoing");
    assert_eq!(m2.recalled_at, Some(11));

    // A recalled incoming message tolerates a duplicate original delivery.
    assert_eq!(
        store.insert_message(&incoming).unwrap(),
        InsertMessage::Duplicate
    );

    let mut outgoing_file = file(None);
    outgoing_file.id = "f2".into();
    outgoing_file.conversation_id = "chat".into();
    outgoing_file.request_id = "request-2".into();
    outgoing_file.direction = Direction::Outgoing;
    outgoing_file.created_at = 4;
    let mut outgoing_transfer = transfer();
    outgoing_transfer.id = "t2".into();
    outgoing_transfer.file_id = "f2".into();
    outgoing_transfer.status = TransferStatus::Completed;
    store
        .create_file_transfer(&outgoing_file, &outgoing_transfer)
        .unwrap();
    store.set_file_recalled("f2", 12).unwrap();
    assert_eq!(
        store
            .files("chat")
            .unwrap()
            .into_iter()
            .find(|f| f.id == "f2")
            .unwrap()
            .recalled_at,
        Some(12)
    );

    let cursor = TimelineCursor {
        created_at: 5,
        kind: TimelineKind::Message,
        id: "m2".into(),
    };
    store
        .set_outgoing_read_through("chat", &cursor, 20)
        .unwrap();
    let after = store.messages("chat").unwrap();
    assert_eq!(
        after.iter().find(|m| m.id == "m2").unwrap().read_at,
        Some(20)
    );
    let after_file = store
        .files("chat")
        .unwrap()
        .into_iter()
        .find(|f| f.id == "f2")
        .unwrap();
    assert_eq!(after_file.read_at, Some(20));

    let state = ReadState {
        conversation_id: "chat".into(),
        last_read_created_at: 5,
        last_read_kind: TimelineKind::Message,
        last_read_id: "m2".into(),
        updated_at: 21,
    };
    store.set_read_state(&state).unwrap();
    assert_eq!(store.read_state("chat").unwrap(), Some(state));

    store.clear_history("chat").unwrap();
    assert!(store.messages("chat").unwrap().is_empty());
    assert!(store.files("chat").unwrap().is_empty());
    assert_eq!(store.read_state("chat").unwrap(), None);
}

#[test]
fn timeline_pagination_orders_messages_and_files_with_keyset_cursor() {
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    setup(&store);
    for (id, created_at) in [("m1", 1), ("m2", 2), ("m3", 3)] {
        let mut msg = message();
        msg.id = id.into();
        msg.created_at = created_at;
        store.insert_message(&msg).unwrap();
    }
    let mut f1 = file(None);
    f1.id = "f1".into();
    f1.created_at = 2;
    let mut t1 = transfer();
    t1.id = "t1".into();
    t1.file_id = "f1".into();
    store.create_file_transfer(&f1, &t1).unwrap();

    let mut f2 = file(None);
    f2.id = "f2".into();
    f2.created_at = 4;
    f2.kind = FileKind::Image;
    let mut t2 = transfer();
    t2.id = "t2".into();
    t2.file_id = "f2".into();
    t2.status = TransferStatus::Completed;
    store.create_file_transfer(&f2, &t2).unwrap();

    let latest = store.timeline_latest("chat", 10).unwrap();
    let ids: Vec<&str> = latest.entries.iter().map(|e| e.id()).collect();
    assert_eq!(ids, vec!["f2", "m3", "m2", "f1", "m1"]);
    assert!(!latest.has_more);

    let page = store.timeline_latest("chat", 2).unwrap();
    assert_eq!(page.entries.len(), 2);
    assert!(page.has_more);
    assert_eq!(page.entries[0].id(), "f2");

    let cursor = TimelineCursor {
        created_at: 2,
        kind: TimelineKind::Message,
        id: "m2".into(),
    };
    let before = store.timeline_before("chat", &cursor, 10).unwrap();
    let before_ids: Vec<&str> = before.entries.iter().map(|e| e.id()).collect();
    assert_eq!(before_ids, vec!["f1", "m1"]);

    let after = store.timeline_after("chat", &cursor, 10).unwrap();
    let after_ids: Vec<&str> = after.entries.iter().map(|e| e.id()).collect();
    assert_eq!(after_ids, vec!["m3", "f2"]);

    // f2 is the newest incoming item; m3 is next once f2 is recalled.
    let latest_incoming = store.latest_incoming_timeline_entry("chat").unwrap().unwrap();
    assert_eq!(latest_incoming.id(), "f2");
    store.set_file_recalled("f2", 9).unwrap();
    let latest_incoming = store.latest_incoming_timeline_entry("chat").unwrap().unwrap();
    assert_eq!(latest_incoming.id(), "m3");
    assert_eq!(store.incoming_count("chat").unwrap(), 4);

    let active = store.active_file_records("chat").unwrap();
    assert_eq!(active.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), vec!["f1"]);
    assert_eq!(store.latest_transfer("f2").unwrap().unwrap().status, TransferStatus::Completed);
}

#[test]
fn history_v9_migration_adds_sticker_columns_and_preserves_v8_messages() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    let original = message_with_text("v8 message");
    store.insert_message(&original).unwrap();
    drop(store);
    let conn = open_encrypted_file(&db);
    conn.execute_batch(
        "ALTER TABLE messages DROP COLUMN sticker_hash;
         ALTER TABLE messages DROP COLUMN sticker_mime;
         ALTER TABLE messages DROP COLUMN sticker_byte_size;
         ALTER TABLE messages DROP COLUMN sticker_pack_kind;
         ALTER TABLE messages DROP COLUMN sticker_pack_name;
         ALTER TABLE messages DROP COLUMN sticker_title;
         ALTER TABLE messages DROP COLUMN sticker_asset_state;
         DROP TABLE group_subkey_certs;
         DROP TABLE group_invites;
         DROP TABLE group_read_proofs;
         DROP TABLE group_message_reads;
         PRAGMA user_version=8;"
    )
    .unwrap();
    drop(conn);
    let store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(db_version(&store.history), HISTORY_SCHEMA_VERSION);
    let messages = store.messages("chat").unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].text, "v8 message");
    assert!(messages[0].sticker.is_none());
}

#[test]
fn authoritative_unread_count_and_monotonic_read_watermark() {
    let mut store = Storage::open_in_memory(&test_key()).unwrap();
    setup(&store);

    let incoming = |id: &str, created_at: i64| Message {
        sender_id: "peer".into(),
        id: id.into(),
        conversation_id: "chat".into(),
        direction: Direction::Incoming,
        text: id.into(),
        format: MessageFormat::Plain,
        status: MessageStatus::Received,
        created_at,
        recalled_at: None,
        read_at: None,
        sticker: None,
    };

    assert_eq!(store.unread_count("chat").unwrap(), 0);
    store.insert_message(&incoming("in-1", 10)).unwrap();
    store.insert_message(&incoming("in-2", 20)).unwrap();
    store
        .insert_message(&Message {
            sender_id: "self".into(),
            id: "out-1".into(),
            conversation_id: "chat".into(),
            direction: Direction::Outgoing,
            text: "sent".into(),
            format: MessageFormat::Plain,
            status: MessageStatus::Acknowledged,
            created_at: 25,
            recalled_at: None,
            read_at: None,
            sticker: None,
        })
        .unwrap(); // outgoing does not count
    assert_eq!(store.unread_count("chat").unwrap(), 2);

    // Advancing watermark to in-1 leaves in-2 unread.
    let advanced = store
        .advance_read_state(&ReadState {
            conversation_id: "chat".into(),
            last_read_created_at: 10,
            last_read_kind: TimelineKind::Message,
            last_read_id: "in-1".into(),
            updated_at: 100,
        })
        .unwrap();
    assert!(advanced);
    assert_eq!(store.unread_count("chat").unwrap(), 1);

    // Stale or equal cursor must not regress watermark.
    let regressed = store
        .advance_read_state(&ReadState {
            conversation_id: "chat".into(),
            last_read_created_at: 5,
            last_read_kind: TimelineKind::Message,
            last_read_id: "in-0".into(),
            updated_at: 200,
        })
        .unwrap();
    assert!(!regressed);
    assert_eq!(store.read_state("chat").unwrap().unwrap().last_read_id, "in-1");
    assert_eq!(store.unread_count("chat").unwrap(), 1);

    // Recalling an unread message drops unread count automatically.
    store
        .set_message_recalled("peer", "in-2", Direction::Incoming, 250, true)
        .unwrap();
    assert_eq!(store.unread_count("chat").unwrap(), 0);
}

#[test]
fn history_v13_migration_backfills_missing_read_state_and_adds_web_settings() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.sqlite");
    let mut store = Storage::open(&db, &test_key()).unwrap();
    setup(&store);
    store
        .insert_message(&Message {
            sender_id: "peer".into(),
            id: "old-1".into(),
            conversation_id: "chat".into(),
            direction: Direction::Incoming,
            text: "legacy unread".into(),
            format: MessageFormat::Plain,
            status: MessageStatus::Received,
            created_at: 100,
            recalled_at: None,
            read_at: None,
            sticker: None,
        })
        .unwrap();
    drop(store);

    // Simulate a v12 history database without web_* columns or conversation_read_state row.
    let conn = open_encrypted_file(&db);
    conn.execute_batch(
        "DELETE FROM conversation_read_state;
         ALTER TABLE settings DROP COLUMN web_enabled;
         ALTER TABLE settings DROP COLUMN web_port;
         ALTER TABLE settings DROP COLUMN web_tls_mode;
         ALTER TABLE settings DROP COLUMN web_tls_cert_path;
         ALTER TABLE settings DROP COLUMN web_tls_key_path;
         PRAGMA user_version=12;",
    )
    .unwrap();
    drop(conn);

    let mut store = Storage::open(&db, &test_key()).unwrap();
    assert_eq!(db_version(&store.history), HISTORY_SCHEMA_VERSION);
    assert_eq!(store.unread_count("chat").unwrap(), 0);
    assert_eq!(
        store.read_state("chat").unwrap().unwrap().last_read_id,
        "old-1"
    );
    let settings = store.settings().unwrap();
    assert!(!settings.web_enabled);
    assert_eq!(settings.web_port, DEFAULT_WEB_PORT);
    assert_eq!(settings.web_tls_mode, WebTlsMode::Off);

    // New messages arriving after migration count as unread.
    store
        .insert_message(&Message {
            sender_id: "peer".into(),
            id: "new-2".into(),
            conversation_id: "chat".into(),
            direction: Direction::Incoming,
            text: "fresh".into(),
            format: MessageFormat::Plain,
            status: MessageStatus::Received,
            created_at: 200,
            recalled_at: None,
            read_at: None,
            sticker: None,
        })
        .unwrap();
    assert_eq!(store.unread_count("chat").unwrap(), 1);
}
