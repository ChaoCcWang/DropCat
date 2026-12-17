import Foundation
import SQLite3
import XCTest
@testable import DropCat

@MainActor
final class DatabaseKeyTests: XCTestCase {
    private func createPlaintextDatabase(at url: URL, deviceName: String) {
        var database: OpaquePointer?
        XCTAssertEqual(sqlite3_open(url.path, &database), SQLITE_OK)
        guard let database else { return XCTFail("无法创建测试明文数据库") }
        let schema = """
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
        CREATE TABLE transfers (
            id TEXT PRIMARY KEY NOT NULL,
            file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
            status TEXT NOT NULL,
            bytes_transferred INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            error TEXT
        );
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
        VALUES ('peer', X'01', '\(deviceName)', 'note', '192.0.2.5:1234', 1, 'available');
        INSERT INTO conversations (id, device_id, created_at) VALUES ('chat', 'peer', 1);
        PRAGMA user_version = 6;
        """
        XCTAssertEqual(sqlite3_exec(database, schema, nil, nil, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_close(database), SQLITE_OK)
    }

    private func waitUntil(
        timeout: TimeInterval = 5,
        _ condition: @escaping () -> Bool
    ) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        return condition()
    }

    func testDeviceRelayIntroAndDisablePersistSeparatelyFromPublicRelay() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("history.sqlite")
        let keyStore = InMemoryDatabaseKeyStore()
        let publicRelayURL = "wss://relay.example.invalid"
        let bridge = CoreBridge(databaseKeyStore: keyStore)
        defer { bridge.stop() }

        await bridge.refreshSettings(databaseURL: databaseURL)
        XCTAssertTrue(bridge.appSettings.deviceRelaySettingsAvailable)
        XCTAssertTrue(bridge.appSettings.deviceRelayEnabled)
        XCTAssertFalse(bridge.appSettings.deviceRelayIntroSeen)
        XCTAssertFalse(bridge.appSettings.shouldShowDeviceRelayIntro(windowInteractive: false))
        XCTAssertTrue(bridge.appSettings.shouldShowDeviceRelayIntro(windowInteractive: true))

        let savedPublicRelay = await bridge.saveRelaySettings(enabled: true, url: publicRelayURL)
        XCTAssertTrue(savedPublicRelay)
        let markedSeen = await bridge.saveDeviceRelaySettings(markIntroSeen: true)
        XCTAssertTrue(markedSeen)
        XCTAssertTrue(bridge.appSettings.deviceRelayEnabled)
        XCTAssertFalse(bridge.appSettings.shouldShowDeviceRelayIntro(windowInteractive: true))
        let disabled = await bridge.saveDeviceRelaySettings(enabled: false, markIntroSeen: true)
        XCTAssertTrue(disabled)
        XCTAssertFalse(bridge.appSettings.deviceRelayEnabled)
        bridge.stop()

        let restarted = CoreBridge(databaseKeyStore: keyStore)
        defer { restarted.stop() }
        await restarted.refreshSettings(databaseURL: databaseURL)
        XCTAssertTrue(restarted.appSettings.deviceRelaySettingsAvailable)
        XCTAssertFalse(restarted.appSettings.deviceRelayEnabled)
        XCTAssertTrue(restarted.appSettings.deviceRelayIntroSeen)
        XCTAssertFalse(restarted.appSettings.shouldShowDeviceRelayIntro(windowInteractive: true))
        XCTAssertTrue(restarted.appSettings.relayEnabled)
        XCTAssertEqual(restarted.appSettings.relayURL, publicRelayURL)
    }

    func testInMemoryDatabaseKeyStoreRoundTripAndValidation() throws {
        let store = InMemoryDatabaseKeyStore()
        XCTAssertNil(try store.loadKey())
        let key = DatabaseKeyMaterial.generate()
        try store.saveKey(key)
        XCTAssertEqual(try store.loadKey(), key)
        try store.deleteKey()
        XCTAssertNil(try store.loadKey())

        XCTAssertThrowsError(try store.saveKey(Data(repeating: 1, count: 31))) { error in
            guard case DatabaseKeyStoreError.invalidKeyLength(let expected, let found) = error else {
                return XCTFail("unexpected error: \(error)")
            }
            XCTAssertEqual(expected, DatabaseKeyMaterial.length)
            XCTAssertEqual(found, 31)
        }
    }

    func testKeychainDatabaseKeyStoreRoundTrip() throws {
        let service = "com.dropcat.desktop.tests.\(UUID().uuidString)"
        let store = KeychainDatabaseKeyStore(service: service, account: "database-key")
        defer { try? store.deleteKey() }

        XCTAssertNil(try store.loadKey())
        let key = DatabaseKeyMaterial.generate()
        try store.saveKey(key)
        XCTAssertEqual(try store.loadKey(), key)
        // 重复保存走更新路径。
        let replacement = DatabaseKeyMaterial.generate()
        try store.saveKey(replacement)
        XCTAssertEqual(try store.loadKey(), replacement)
        try store.deleteKey()
        XCTAssertNil(try store.loadKey())
    }

    /// 用变更前旧版本代码生成的真实 v6 明文库副本跑一次 CoreBridge 迁移。
    /// 本机没有该 fixture 时跳过（CI 不依赖 /tmp 路径）。
    func testRealLegacyFixtureMigration() async throws {
        let fixturePath = ProcessInfo.processInfo.environment["DROPCAT_LEGACY_FIXTURE"]
            ?? "/tmp/dropcat-legacy-fixture/history.sqlite"
        guard FileManager.default.fileExists(atPath: fixturePath) else {
            throw XCTSkip("未找到真实旧版数据库 fixture：\(fixturePath)")
        }
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("history.sqlite")
        try FileManager.default.copyItem(
            at: URL(fileURLWithPath: fixturePath),
            to: databaseURL
        )

        let key = Data(repeating: 0x41, count: DatabaseKeyMaterial.length)
        let bridge = CoreBridge(databaseKeyStore: InMemoryDatabaseKeyStore(initialKey: key))
        bridge.refreshHistory(databaseURL: databaseURL)
        let migrated = await waitUntil {
            if case .loaded(let devices) = bridge.deviceHistory {
                return devices.first?.name == "旧版 MacBook"
            }
            return false
        }
        XCTAssertTrue(migrated)
        XCTAssertNil(bridge.databaseIssue)
        if case .loaded(let devices) = bridge.deviceHistory {
            XCTAssertEqual(devices.first?.note, "真实旧库备注")
            XCTAssertEqual(devices.first?.pairingState, .available)
            XCTAssertEqual(devices.first?.address, "192.0.2.9:47890")
        } else {
            XCTFail("迁移后应加载旧版设备")
        }
        let historyStatus = databaseURL.path.withCString { dropcat_database_status($0) }
        XCTAssertEqual(historyStatus, 2, "history.sqlite 应已加密")
        XCTAssertTrue(
            FileManager.default.fileExists(
                atPath: directory.appendingPathComponent("devices.sqlite").path
            )
        )
        bridge.stop()
    }

    func testWrongKeyShowsNoPartialHistoryAndResetPreservesIdentityBoundary() async throws {        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("history.sqlite")
        createPlaintextDatabase(at: databaseURL, deviceName: "MigratedDevice")

        let correctKey = Data(repeating: 0x41, count: DatabaseKeyMaterial.length)
        let wrongKey = Data(repeating: 0x42, count: DatabaseKeyMaterial.length)

        let goodStore = InMemoryDatabaseKeyStore(initialKey: correctKey)
        let goodBridge = CoreBridge(databaseKeyStore: goodStore)
        goodBridge.refreshHistory(databaseURL: databaseURL)
        let migrated = await waitUntil {
            if case .loaded(let devices) = goodBridge.deviceHistory {
                return devices.first?.name == "MigratedDevice"
            }
            return false
        }
        XCTAssertTrue(migrated)
        XCTAssertNil(goodBridge.databaseIssue)
        XCTAssertEqual(try goodStore.loadKey(), correctKey)
        goodBridge.stop()

        let wrongStore = InMemoryDatabaseKeyStore(initialKey: wrongKey)
        let wrongBridge = CoreBridge(databaseKeyStore: wrongStore)
        wrongBridge.refreshHistory(databaseURL: databaseURL)
        let rejected = await waitUntil {
            wrongBridge.deviceHistory == .failed && wrongBridge.databaseIssue == .keyMismatch
        }
        XCTAssertTrue(rejected)
        // 错误密钥不得显示任何部分历史。
        if case .loaded = wrongBridge.deviceHistory {
            XCTFail("错误密钥下不应返回任何设备记录")
        }

        let reset = await wrongBridge.resetLocalHistory(databaseURL: databaseURL)
        XCTAssertTrue(reset)
        let reopened = await waitUntil {
            if case .loaded(let devices) = wrongBridge.deviceHistory {
                return devices.first?.name == "MigratedDevice"
            }
            return false
        }
        XCTAssertTrue(reopened)
        XCTAssertNil(wrongBridge.databaseIssue)
        // 重置只清除加密历史库与密钥；明文配对库保持不变。
        XCTAssertTrue(
            FileManager.default.fileExists(
                atPath: directory.appendingPathComponent("devices.sqlite").path
            )
        )
        let newKey = try XCTUnwrap(try wrongStore.loadKey())
        XCTAssertNotEqual(newKey, wrongKey)
        XCTAssertEqual(newKey.count, DatabaseKeyMaterial.length)
        wrongBridge.stop()
    }
}
