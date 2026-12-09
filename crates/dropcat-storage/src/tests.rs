use super::*;
use std::fs;

fn device() -> Device {
    Device {
        id: "peer".into(),
        public_key: vec![1, 2, 3],
        name: "Laptop".into(),
        note: Some("work".into()),
        last_known_address: Some("192.0.2.1:1234".into()),
        pairing_state: PairingState::None,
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
        status: MessageStatus::Received,
        created_at: 2,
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
    let mut store = Storage::open(&db).unwrap();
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
    };
    store.save_settings(&settings).unwrap();
    store.unpair_device("peer").unwrap();
    drop(store);
    let store = Storage::open(&db).unwrap();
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
fn migration_reopens_current_version_and_rejects_future_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("dropcat.db");
    let store = Storage::open(&db).unwrap();
    setup(&store);
    drop(store);
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION
    );
    conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    drop(conn);
    assert!(matches!(
        Storage::open(&db),
        Err(Error::UnsupportedVersion {
            found,
            supported
        }) if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION
    ));
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION + 1
    );
    assert_eq!(
        conn.query_row("SELECT name FROM devices WHERE id='peer'", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "Laptop"
    );
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .unwrap();
    drop(conn);
    assert_eq!(
        Storage::open(&db).unwrap().device("peer").unwrap(),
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

    let store = Storage::open(&db).unwrap();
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
        }
    );
    assert_eq!(store.device("peer").unwrap().unwrap().name, "Laptop");
    assert_eq!(
        store
            .conn
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION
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
    assert!(matches!(Storage::open(&db), Err(Error::Sqlite(_))));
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

    assert!(matches!(Storage::open(&db), Err(Error::Sqlite(_))));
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
    let mut store = Storage::open_in_memory().unwrap();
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
    let mut store = Storage::open_in_memory().unwrap();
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
    let mut store = Storage::open_in_memory().unwrap();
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
    let mut store = Storage::open_in_memory().unwrap();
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
    let store = Storage::open_in_memory().unwrap();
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
    let store = Storage::open_in_memory().unwrap();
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
    let store = Storage::open(&db).unwrap();
    store.save_device(&device()).unwrap();
    store
        .update_pairing_state("peer", PairingState::PendingConfirmation)
        .unwrap();
    store
        .update_pairing_state("peer", PairingState::CommitUncertain)
        .unwrap();
    drop(store);
    let store = Storage::open(&db).unwrap();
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
    let conn = Connection::open(&db).unwrap();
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
    let conn = Connection::open(&db).unwrap();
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

    let store = Storage::open(&db).unwrap();
    let mut legacy = store.device("legacy").unwrap().unwrap();
    assert_eq!(legacy.pairing_state, PairingState::Available);
    assert_eq!(
        store.device("fresh").unwrap().unwrap().pairing_state,
        PairingState::None
    );
    assert_eq!(
        store
            .conn
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION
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

    let store = Storage::open(&db).unwrap();
    assert_eq!(
        store
            .conn
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        SCHEMA_VERSION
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
    let store = Storage::open_in_memory().unwrap();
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

    let store = Storage::open(&db).unwrap();
    let settings = store.settings().unwrap();
    assert!(!settings.relay_enabled);
    assert_eq!(settings.relay_url, None);
    assert_eq!(settings.device_name.as_deref(), Some("MacMini"));

    let mut updated = settings;
    updated.relay_enabled = true;
    updated.relay_url = Some("wss://relay.example.com/ws".to_string());
    store.save_settings(&updated).unwrap();
    drop(store);

    let reopened = Storage::open(&db).unwrap();
    let loaded = reopened.settings().unwrap();
    assert!(loaded.relay_enabled);
    assert_eq!(
        loaded.relay_url.as_deref(),
        Some("wss://relay.example.com/ws")
    );
}
