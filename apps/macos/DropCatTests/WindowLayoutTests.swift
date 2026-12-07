import AppKit
import Combine
import SQLite3
import SystemConfiguration
import XCTest
@testable import DropCat

@MainActor
final class CoreBridgeTests: XCTestCase {
    func testStatusEventAndStop() async {
        let bridge = CoreBridge()
        let delivered = expectation(description: "收到核心状态事件")
        let subscription = bridge.$status.dropFirst().sink { status in
            if status != nil { delivered.fulfill() }
        }
        bridge.start()
        await fulfillment(of: [delivered], timeout: 5)
        XCTAssertEqual(bridge.status, CoreStatus(protocolMajor: 2, protocolMinor: 0, available: false))
        bridge.stop()
        XCTAssertNil(bridge.status)
        subscription.cancel()
    }

    func testImmediateStopDoesNotDeliverStaleEvent() async {
        let bridge = CoreBridge()
        bridge.start()
        bridge.stop()
        // 让已调度的异步任务有机会执行，确认停用后不产生状态。
        for _ in 0..<10 { await Task.yield() }
        XCTAssertNil(bridge.status)
    }

    func testNetworkInfoIsDeliveredAndStopped() async {
        let bridge = CoreBridge()
        let delivered = expectation(description: "网络地址读取结束")
        let subscription = bridge.$networkInfo.dropFirst().sink { state in
            if case .loaded = state { delivered.fulfill() }
            if case .failed = state { delivered.fulfill() }
        }
        bridge.refreshNetwork()
        await fulfillment(of: [delivered], timeout: 5)
        if case .loaded(let addresses) = bridge.networkInfo {
            XCTAssertTrue(addresses.allSatisfy { !$0.name.isEmpty && !$0.address.isEmpty })
        } else {
            XCTFail("本机网络接口读取失败")
        }
        XCTAssertFalse(bridge.hostname?.isEmpty ?? true)
        let systemName = SCDynamicStoreCopyComputerName(nil, nil) as String?
        XCTAssertEqual(bridge.deviceName, systemName?.isEmpty == false ? systemName : nil)
        if case .loaded(let interfaces) = bridge.macInfo {
            XCTAssertTrue(interfaces.allSatisfy { !$0.name.isEmpty })
        } else {
            XCTFail("本机 MAC 接口读取失败")
        }
        bridge.stop()
        XCTAssertNil(bridge.hostname)
        XCTAssertNil(bridge.deviceName)
        XCTAssertEqual(bridge.macInfo, .loading)
        XCTAssertEqual(bridge.networkInfo, .loading)
        subscription.cancel()
    }

    func testImmediateNetworkStopDoesNotDeliverStaleEvent() async {
        let bridge = CoreBridge()
        bridge.refreshNetwork()
        bridge.stop()
        for _ in 0..<10 { await Task.yield() }
        XCTAssertEqual(bridge.networkInfo, .loading)
    }

    func testHistoryReadsEmptyDatabaseAndReportsFailure() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let bridge = CoreBridge()
        let loaded = expectation(description: "历史记录读取完成")
        let subscription = bridge.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { loaded.fulfill() }
        }
        bridge.refreshHistory(databaseURL: directory.appendingPathComponent("history.sqlite"))
        await fulfillment(of: [loaded], timeout: 5)
        XCTAssertEqual(bridge.deviceHistory, .loaded([]))
        subscription.cancel()

        let failed = expectation(description: "数据库错误可见")
        let failedSubscription = bridge.$deviceHistory.dropFirst().sink { state in
            if case .failed = state { failed.fulfill() }
        }
        bridge.refreshHistory(databaseURL: directory)
        await fulfillment(of: [failed], timeout: 5)
        XCTAssertEqual(bridge.deviceHistory, .failed)
        failedSubscription.cancel()
        bridge.stop()
    }

    func testHistoryRestoresDevicesAndRejectsNewerDatabase() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("history.sqlite")

        let initial = CoreBridge()
        let created = expectation(description: "创建测试数据库")
        let initialSubscription = initial.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { created.fulfill() }
        }
        initial.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [created], timeout: 5)
        initialSubscription.cancel()
        initial.stop()

        var database: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &database), SQLITE_OK)
        guard let database else { return XCTFail("无法打开测试数据库") }
        let insert = "INSERT INTO devices (id, public_key, name, note, last_known_address, paired) VALUES ('peer', X'01', '设备', '备注', '192.0.2.5:1234', 1)"
        XCTAssertEqual(sqlite3_exec(database, insert, nil, nil, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_close(database), SQLITE_OK)

        let restarted = CoreBridge()
        let restored = expectation(description: "重新读取历史设备")
        let restoredSubscription = restarted.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { restored.fulfill() }
        }
        restarted.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [restored], timeout: 5)
        XCTAssertEqual(restarted.deviceHistory, .loaded([
            HistoricalDevice(id: "peer", name: "设备", note: "备注", address: "192.0.2.5:1234")
        ]))
        restoredSubscription.cancel()
        restarted.stop()

        var newerDatabase: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &newerDatabase), SQLITE_OK)
        guard let newerDatabase else { return XCTFail("无法打开测试数据库") }
        XCTAssertEqual(sqlite3_exec(newerDatabase, "PRAGMA user_version = 9999", nil, nil, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_close(newerDatabase), SQLITE_OK)

        let rejected = expectation(description: "拒绝较新数据库版本")
        let rejectedSubscription = restarted.$deviceHistory.dropFirst().sink { state in
            if case .failed = state { rejected.fulfill() }
        }
        restarted.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [rejected], timeout: 5)
        XCTAssertEqual(restarted.deviceHistory, .failed)
        rejectedSubscription.cancel()
        restarted.stop()
    }

    func testPersistentCoreHandleUpdatesNoteAndResyncsOnSequenceGap() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("core.sqlite")

        let bridge = CoreBridge()
        let initialized = expectation(description: "初始化数据库")
        let initSub = bridge.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { initialized.fulfill() }
        }
        bridge.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [initialized], timeout: 5)
        initSub.cancel()
        bridge.stop()

        var database: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &database), SQLITE_OK)
        guard let database else { return XCTFail("无法打开测试数据库") }
        let insert = """
        INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state)
        VALUES ('peer-uncertain', X'0102', 'Mac Studio', NULL, '192.168.1.10:7777', 0, 'commit_uncertain')
        """
        XCTAssertEqual(sqlite3_exec(database, insert, nil, nil, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_close(database), SQLITE_OK)

        let loaded = expectation(description: "读取提交不确定状态")
        let loadSub = bridge.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { loaded.fulfill() }
        }
        bridge.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [loaded], timeout: 5)
        loadSub.cancel()
        XCTAssertEqual(bridge.deviceHistory, .loaded([
            HistoricalDevice(
                id: "peer-uncertain",
                name: "Mac Studio",
                note: nil,
                address: "192.168.1.10:7777",
                pairingState: .commitUncertain
            )
        ]))
        XCTAssertEqual(bridge.lastEventSequence, 0)

        let updated = expectation(description: "备注更新后刷新快照")
        let updateSub = bridge.$deviceHistory.dropFirst().sink { state in
            if case .loaded(let devices) = state, devices.first?.note == "办公室主力机" {
                updated.fulfill()
            }
        }
        let ok = await bridge.updateDeviceNote(deviceId: "peer-uncertain", note: "办公室主力机", databaseURL: databaseURL)
        XCTAssertTrue(ok)
        await fulfillment(of: [updated], timeout: 5)
        updateSub.cancel()
        XCTAssertEqual(bridge.lastEventSequence, 1)

        // 模拟事件断档/重启序号超前，触发全量快照重同步。
        let resynced = expectation(description: "断档触发快照重同步")
        let resyncSub = bridge.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { resynced.fulfill() }
        }
        let outcome = await bridge.pollAndResyncIfNeeded(simulatedLastSeen: 99, databaseURL: databaseURL)
        XCTAssertEqual(outcome, .resyncRequired(1))
        await fulfillment(of: [resynced], timeout: 5)
        resyncSub.cancel()
        bridge.stop()
    }

    func testImmediateHistoryStopDoesNotDeliverStaleEvent() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let bridge = CoreBridge()
        bridge.refreshHistory(databaseURL: directory.appendingPathComponent("history.sqlite"))
        bridge.stop()
        for _ in 0..<10 { await Task.yield() }
        XCTAssertEqual(bridge.deviceHistory, .loading)
    }

    func testBridgeCanBeReleasedAfterStarting() {
        weak var reference: CoreBridge?
        do {
            let bridge = CoreBridge()
            reference = bridge
            bridge.start()
        }
        XCTAssertNil(reference)
    }
}

final class WindowLayoutTests: XCTestCase {
    func testUsesDefaultContentSizeAndCentersInVisibleFrame() {
        let screen = NSRect(x: 100, y: 50, width: 1440, height: 1200)
        let frame = WindowLayout.initialFrame(in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(frame.size, NSSize(width: 440, height: 708))
        XCTAssertEqual(frame.midX, screen.midX)
        XCTAssertEqual(frame.midY, screen.midY)
    }

    func testSmallScreenConstrainsWindowToVisibleArea() {
        let screen = NSRect(x: -800, y: 50, width: 400, height: 600)
        let frame = WindowLayout.initialFrame(in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(frame, screen)
        XCTAssertTrue(screen.contains(frame))
    }

    func testOnlyConstrainedDimensionIsReduced() {
        let screen = NSRect(x: 0, y: 0, width: 1920, height: 640)
        let frame = WindowLayout.initialFrame(in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(frame.width, 440)
        XCTAssertEqual(frame.height, 640)
        XCTAssertTrue(screen.contains(frame))
    }

    func testFileNameDisplayFormatterSplitsPrefixAndExtension() {
        let pdf = FileNameDisplayFormatter.split("2026年第四季度项目文档最终版.pdf")
        XCTAssertEqual(pdf.stem, "2026年第四季度项目文档最终版")
        XCTAssertEqual(pdf.ext, ".pdf")

        let archive = FileNameDisplayFormatter.split("backup-2026-12-03.tar.gz")
        XCTAssertEqual(archive.stem, "backup-2026-12-03")
        XCTAssertEqual(archive.ext, ".tar.gz")

        let hidden = FileNameDisplayFormatter.split(".gitignore")
        XCTAssertEqual(hidden.stem, ".gitignore")
        XCTAssertEqual(hidden.ext, "")

        let hiddenWithExt = FileNameDisplayFormatter.split(".config.json")
        XCTAssertEqual(hiddenWithExt.stem, ".config")
        XCTAssertEqual(hiddenWithExt.ext, ".json")

        let noExt = FileNameDisplayFormatter.split("README")
        XCTAssertEqual(noExt.stem, "README")
        XCTAssertEqual(noExt.ext, "")

        let trailingDot = FileNameDisplayFormatter.split("notes.")
        XCTAssertEqual(trailingDot.stem, "notes.")
        XCTAssertEqual(trailingDot.ext, "")

        let overlyLongPseudoExt = FileNameDisplayFormatter.split("v1.20260401_very_long_release_notes")
        XCTAssertEqual(overlyLongPseudoExt.stem, "v1.20260401_very_long_release_notes")
        XCTAssertEqual(overlyLongPseudoExt.ext, "")
    }
}
