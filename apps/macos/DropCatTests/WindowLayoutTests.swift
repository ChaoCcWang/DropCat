import AppKit
import Combine
import SQLite3
import SystemConfiguration
import SwiftUI
import XCTest
@testable import DropCat

@MainActor
final class CoreBridgeTests: XCTestCase {
    /// 用系统 SQLite 创建旧版明文单库；应用启动时应拆分为明文配对库 + 加密历史库。
    private func createPlaintextDatabase(at url: URL, userVersion: Int, extraSQL: [String]) {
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
        """
        XCTAssertEqual(sqlite3_exec(database, schema, nil, nil, nil), SQLITE_OK)
        for sql in extraSQL {
            XCTAssertEqual(sqlite3_exec(database, sql, nil, nil, nil), SQLITE_OK)
        }
        XCTAssertEqual(sqlite3_exec(database, "PRAGMA user_version = \(userVersion)", nil, nil, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_close(database), SQLITE_OK)
    }

    func testStatusEventAndStop() async {
        let bridge = CoreBridge()
        let delivered = expectation(description: "收到核心状态事件")
        let subscription = bridge.$status.dropFirst().sink { status in
            if status != nil { delivered.fulfill() }
        }
        bridge.start()
        await fulfillment(of: [delivered], timeout: 5)
        XCTAssertEqual(bridge.status, CoreStatus(protocolMajor: 2, protocolMinor: 10, available: false))
        bridge.stop()
        XCTAssertNil(bridge.status)
        subscription.cancel()
    }

    func testAutomaticNetworkStartupWaitsForReleaseAndOnlyRunsOnce() async {
        let launched = expectation(description: "启动网络运行时")
        launched.assertForOverFulfill = true
        var launches = 0
        let bridge = CoreBridge(automaticNetworkStartOverride: {
            launches += 1
            launched.fulfill()
        })
        defer { bridge.stop() }
        bridge.start(deferNetworkStartup: true)
        for _ in 0..<10 { await Task.yield() }
        XCTAssertEqual(launches, 0)
        bridge.resumeAutomaticNetworkStartup()
        bridge.resumeAutomaticNetworkStartup()
        await fulfillment(of: [launched], timeout: 2)
        bridge.resumeAutomaticNetworkStartup()
        for _ in 0..<10 { await Task.yield() }
        XCTAssertEqual(launches, 1)
    }

    func testAutomaticNetworkStartupWithoutDeferralAndLateReleaseAfterStop() async {
        let launched = expectation(description: "无需引导，直接启动网络运行时")
        let direct = CoreBridge(automaticNetworkStartOverride: { launched.fulfill() })
        direct.start()
        await fulfillment(of: [launched], timeout: 2)
        direct.stop()

        let stopped = CoreBridge(automaticNetworkStartOverride: { XCTFail("退出后不得启动网络") })
        stopped.start(deferNetworkStartup: true)
        stopped.resumeAutomaticNetworkStartup()
        stopped.stop()
        stopped.resumeAutomaticNetworkStartup()
        for _ in 0..<10 { await Task.yield() }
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
        bridge.stop()
        XCTAssertNil(bridge.hostname)
        XCTAssertNil(bridge.deviceName)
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

        // 旧版明文库：启动后应自动迁移为加密库并完整读出设备。
        createPlaintextDatabase(at: databaseURL, userVersion: 6, extraSQL: [
            "INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state) VALUES ('peer', X'01', '设备', '备注', '192.0.2.5:1234', 1, 'available')"
        ])

        let restarted = CoreBridge()
        let restored = expectation(description: "重新读取历史设备")
        let restoredSubscription = restarted.$deviceHistory.dropFirst().sink { state in
            if case .loaded = state { restored.fulfill() }
        }
        restarted.refreshHistory(databaseURL: databaseURL)
        await fulfillment(of: [restored], timeout: 5)
        XCTAssertEqual(restarted.deviceHistory, .loaded([
            HistoricalDevice(
                id: "peer",
                name: "设备",
                note: "备注",
                address: "192.0.2.5:1234",
                pairingState: .available
            )
        ]))
        XCTAssertNil(restarted.databaseIssue)
        restoredSubscription.cancel()
        restarted.stop()

        // 较新版本创建的数据库：迁移后仍应拒绝打开，且不返回任何设备记录。
        let newerDatabaseURL = directory.appendingPathComponent("newer.sqlite")
        createPlaintextDatabase(at: newerDatabaseURL, userVersion: 9999, extraSQL: [])
        let rejected = expectation(description: "拒绝较新数据库版本")
        let rejectedSubscription = restarted.$deviceHistory.dropFirst().sink { state in
            if case .failed = state { rejected.fulfill() }
        }
        restarted.refreshHistory(databaseURL: newerDatabaseURL)
        await fulfillment(of: [rejected], timeout: 5)
        XCTAssertEqual(restarted.deviceHistory, .failed)
        XCTAssertEqual(restarted.databaseIssue, .unsupportedVersion)
        rejectedSubscription.cancel()
        restarted.stop()
    }

    func testPersistentCoreHandleUpdatesNoteAndResyncsOnSequenceGap() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("core.sqlite")
        createPlaintextDatabase(at: databaseURL, userVersion: 6, extraSQL: [
            "INSERT INTO devices (id, public_key, name, note, last_known_address, paired, pairing_state) VALUES ('peer-uncertain', X'0102', 'Mac Studio', NULL, '192.168.1.10:7777', 0, 'commit_uncertain')"
        ])

        let bridge = CoreBridge()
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
        // 重同步后的快照与当前内容一致时不会重复发布（避免整页重绘），
        // 因此这里以返回结果并等待一次刷新周期来确认重同步完成。
        let outcome = await bridge.pollAndResyncIfNeeded(simulatedLastSeen: 99, databaseURL: databaseURL)
        XCTAssertEqual(outcome, .resyncRequired(1))
        try await Task.sleep(nanoseconds: 200_000_000)
        if case .loaded(let devices) = bridge.deviceHistory {
            XCTAssertEqual(devices.first?.note, "办公室主力机")
        } else {
            XCTFail("重同步后应保持已加载的设备列表")
        }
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
    @MainActor
    func testStartupPagesKeepSameHeaderAndActionsOutsideScrollingBody() throws {
        let permissions = PermissionOnboarding()
        for size in [WindowLayout.compactMinimumContentSize, WindowLayout.compactDefaultContentSize, WindowLayout.desktopDefaultContentSize] {
            func viewport<Page: View>(for page: Page) throws -> CGRect {
                let host = NSHostingView(rootView: page.frame(width: size.width, height: size.height))
                host.frame.size = size
                host.layoutSubtreeIfNeeded()
                func findScrollView(in view: NSView) -> NSScrollView? {
                    if let scrollView = view as? NSScrollView { return scrollView }
                    return view.subviews.lazy.compactMap { findScrollView(in: $0) }.first
                }
                let scroll = try XCTUnwrap(findScrollView(in: host))
                return host.convert(scroll.bounds, from: scroll)
            }
            let permission = try viewport(for: PermissionOnboardingView(permissions: permissions, presentation: .startup))
            let relay = try viewport(for: StartupOnboardingPage(title: "设备中继") {
                Text("设备中继说明")
            } actions: {
                Button("关闭设备中继") {}
                Spacer()
                Button("继续进入") {}.buttonStyle(.borderedProminent)
            })
            XCTAssertGreaterThan(permission.height, 0, "正文需要可用的滚动区域")
            XCTAssertGreaterThan(permission.minY, 40, "滚动正文不可覆盖一端的固定操作或标题")
            XCTAssertGreaterThan(size.height - permission.maxY, 40, "滚动正文不可覆盖另一端的固定标题或操作")
            XCTAssertEqual(permission.width, size.width, accuracy: 1)
            XCTAssertEqual(relay.minY, permission.minY, accuracy: 1)
            XCTAssertEqual(relay.maxY, permission.maxY, accuracy: 1)
            XCTAssertEqual(relay.width, permission.width, accuracy: 1)
        }
    }

    @MainActor
    func testMarkdownDraftPreservesSourceAndResetsOnlyUnchangedSuccessfulDraft() throws {
        var draft = ChatComposerDraft()
        XCTAssertEqual(draft.format, .plain)
        draft.text = "    code\n\n**bold**  \n"
        draft.format = .markdown
        let original = try XCTUnwrap(draft.begin())
        XCTAssertEqual(original.text, draft.text)
        XCTAssertEqual(original.format, .markdown)
        XCTAssertNil(draft.begin())
        draft.finish(original, succeeded: false)
        XCTAssertEqual(draft.text, original.text)
        XCTAssertEqual(draft.format, .markdown)
        let pending = try XCTUnwrap(draft.begin())
        draft.text = "new draft"
        draft.finish(pending, succeeded: true)
        XCTAssertEqual(draft.text, "new draft")
        XCTAssertEqual(draft.format, .markdown)
        let next = try XCTUnwrap(draft.begin())
        draft.finish(next, succeeded: true)
        XCTAssertEqual(draft.text, "")
        XCTAssertEqual(draft.format, .plain)
    }

    func testMarkdownReeditRequiresConfirmationForDifferentDraftFormat() {
        var draft = ChatComposerDraft()
        draft.text = "existing"
        XCTAssertFalse(draft.reedit(text: "**original**", format: .markdown))
        XCTAssertEqual(draft.text, "existing")
        XCTAssertTrue(draft.reedit(text: "**original**", format: .markdown, replacing: true))
        XCTAssertEqual(draft.format, .markdown)
        XCTAssertTrue(draft.reedit(text: "    code", format: .markdown))
        XCTAssertEqual(draft.text, "**original**\n    code")
    }

    @MainActor
    func testChatTextBubblesUseTheSameWrappingWidthOnBothSides() throws {
        for rowWidth: CGFloat in [220, 310, 480] {
            for text in ["收到", String(repeating: "1", count: 50), "第一行\n第二行"] {
                let incoming = try measureChatTextBubble(text, rowWidth: rowWidth, isOutgoing: false)
                let outgoing = try measureChatTextBubble(text, rowWidth: rowWidth, isOutgoing: true)
                XCTAssertEqual(incoming.width, outgoing.width, accuracy: 1)
                XCTAssertEqual(incoming.height, outgoing.height, accuracy: 1)
                XCTAssertLessThanOrEqual(incoming.width, rowWidth - 48 - 20 - 6 - 24 + 1)
                if text == "收到" {
                    XCTAssertLessThan(incoming.width, 60, "短句不应撑满可用宽度")
                } else if text.contains("\n") {
                    let singleLine = try measureChatTextBubble("第一行", rowWidth: rowWidth, isOutgoing: false)
                    XCTAssertGreaterThan(incoming.height, singleLine.height, "应保留手动换行")
                }
            }
        }
        let text = String(repeating: "1", count: 50)
        let narrow = try measureChatTextBubble(text, rowWidth: 220, isOutgoing: false)
        let wide = try measureChatTextBubble(text, rowWidth: 480, isOutgoing: false)
        XCTAssertGreaterThan(wide.width, narrow.width, "长文本应使用新增的可用宽度")
        XCTAssertGreaterThan(narrow.height, wide.height, "窄窗口中的长文本应折成更多行")
    }

    @MainActor
    func testMarkdownBubbleRendersSelectableTextAndKeepsResourcesInert() throws {
        let raw = "**bold** <b>raw</b> ![alt](https://example.org/a.png)"
        let leaf: (String) -> ChatMarkdownNode = { ChatMarkdownNode(kind: .text, children: nil, text: $0, url: nil, level: nil, start: nil) }
        let strong = ChatMarkdownNode(kind: .strong, children: [leaf("bold")], text: nil, url: nil, level: nil, start: nil)
        let invalidLink = ChatMarkdownNode(kind: .link, children: [leaf("alt")], text: nil, url: "file:///tmp/a", level: nil, start: nil)
        let nodes = [strong, leaf(" <b>raw</b> "), invalidLink]
        let emphasis = ChatMarkdownNode(kind: .emphasis, children: [leaf("斜体")], text: nil, url: nil, level: nil, start: nil)
        let italic = ChatBubbleMarkdown.attributed(source: "*斜体*", nodes: [emphasis], isOutgoing: true)
        XCTAssertEqual((italic.attribute(.font, at: 0, effectiveRange: nil) as? NSFont)?.fontName, "PingFangSC-Regular")
        XCTAssertEqual(italic.attribute(.obliqueness, at: 0, effectiveRange: nil) as? Double, 0.18)
        let rich = ChatBubbleMarkdown.attributed(source: raw, nodes: nodes, isOutgoing: false)
        XCTAssertEqual(rich.string, "bold <b>raw</b> alt")
        XCTAssertNil(rich.attribute(.attachment, at: 0, effectiveRange: nil))
        XCTAssertNil(rich.attribute(.link, at: rich.length - 1, effectiveRange: nil))
        let plain = ChatBubbleMarkdown.attributed(source: raw, nodes: nil, isOutgoing: false)
        XCTAssertEqual(plain.string, raw)
        XCTAssertEqual((plain.attribute(.font, at: 0, effectiveRange: nil) as? NSFont)?.fontName, "PingFangSC-Regular")
        XCTAssertEqual((rich.attribute(.font, at: 0, effectiveRange: nil) as? NSFont)?.fontName, "PingFangSC-Semibold")
        XCTAssertEqual(rich.attribute(.foregroundColor, at: 0, effectiveRange: nil) as? NSColor, .labelColor)
        XCTAssertEqual(plain.attribute(.foregroundColor, at: 0, effectiveRange: nil) as? NSColor, .labelColor)
        for message in [plain, rich] {
            let paragraph = message.attribute(.paragraphStyle, at: 0, effectiveRange: nil) as? NSParagraphStyle
            XCTAssertEqual(paragraph?.lineSpacing, 4)
            XCTAssertEqual(paragraph?.paragraphSpacing, 4)
        }
        XCTAssertNil(ChatBubbleMarkdown.webURL("file:///tmp/a"))
        XCTAssertNotNil(ChatBubbleMarkdown.webURL("https://example.org/"))
        let view = CopyableNSTextView(frame: .zero)
        view.isSelectable = true
        view.textStorage?.setAttributedString(rich)
        view.setSelectedRange(NSRange(location: 0, length: 4))
        XCTAssertEqual(view.visibleCopyText(), "bold")

        let longCode = String(repeating: "x", count: 200)
        let block = ChatMarkdownNode(kind: .codeBlock, children: [leaf(longCode)], text: nil, url: nil, level: nil, start: nil)
        let code = ChatBubbleMarkdown.attributed(source: longCode, nodes: [block], isOutgoing: false)
        XCTAssertEqual((code.attribute(.font, at: 0, effectiveRange: nil) as? NSFont)?.fontName, "PingFangSC-Regular")
        let codeParagraph = code.attribute(.paragraphStyle, at: 0, effectiveRange: nil) as? NSParagraphStyle
        XCTAssertEqual(codeParagraph?.lineSpacing, 4)
        XCTAssertEqual(codeParagraph?.lineBreakMode, .byCharWrapping)
        let narrow = try measureChatTextBubble(longCode, rowWidth: 220, isOutgoing: false, markdown: [block])
        let wide = try measureChatTextBubble(longCode, rowWidth: 480, isOutgoing: false, markdown: [block])
        XCTAssertGreaterThan(narrow.height, wide.height)
        XCTAssertLessThanOrEqual(narrow.width, 220 - 48 - 20 - 6 - 24 + 1)
    }

    @MainActor
    func testMessageSelectionMenuOmitsServicesAndKeepsCopy() {
        let view = CopyableNSTextView(frame: .zero)
        view.string = "选中的消息"
        view.setSelectedRange(NSRange(location: 0, length: 2))

        XCTAssertNil(view.validRequestor(forSendType: .string, returnType: nil))
        XCTAssertEqual(view.messageMenu().items.map(\.title), ["全选", "复制"])
        XCTAssertEqual(view.visibleCopyText(), "选中")
    }

    @MainActor
    func testMarkdownRightClickTogglesSourceAndPreview() throws {
        let raw = "**加粗**"
        let leaf = ChatMarkdownNode(kind: .text, children: nil, text: "加粗", url: nil, level: nil, start: nil)
        let strong = ChatMarkdownNode(kind: .strong, children: [leaf], text: nil, url: nil, level: nil, start: nil)
        let makeRow = { (mode: ChatMarkdownDisplayMode, toggle: @escaping () -> Void) in
            ChatTextBubbleLine(text: raw, markdown: [strong], isMarkdown: true, displayMode: mode,
                               onToggleDisplay: toggle, isOutgoing: false, onHover: { _ in }) {
                Color.clear.frame(width: 20, height: 20)
            }.frame(width: 310)
        }
        var mode = ChatMarkdownDisplayMode.preview
        let toggle = { mode = mode == .preview ? .source : .preview }
        let host = NSHostingView(rootView: makeRow(mode, toggle))
        func layoutView() throws -> CopyableNSTextView {
            host.frame.size = host.fittingSize
            host.layoutSubtreeIfNeeded()
            return try XCTUnwrap(findMessageTextView(in: host))
        }

        let preview = try layoutView()
        XCTAssertEqual(preview.string, "加粗")
        preview.setSelectedRange(NSRange(location: 0, length: 2))
        let previewMenu = preview.messageMenu()
        XCTAssertEqual(previewMenu.items.map(\.title), ["全选", "复制", "复制 Markdown 源文", "展示原文"])
        previewMenu.performActionForItem(at: 3)
        XCTAssertEqual(mode, .source)

        host.rootView = makeRow(mode, toggle)
        let source = try layoutView()
        XCTAssertEqual(source.string, raw)
        XCTAssertEqual(source.markdownSource, raw)
        let sourceMenu = source.messageMenu()
        XCTAssertEqual(sourceMenu.items.last?.title, "展示预览")
        sourceMenu.performActionForItem(at: 3)
        XCTAssertEqual(mode, .preview)
        host.rootView = makeRow(mode, toggle)
        XCTAssertEqual(try layoutView().string, "加粗")
    }

    @MainActor
    private func measureChatTextBubble(_ text: String, rowWidth: CGFloat, isOutgoing: Bool, markdown: [ChatMarkdownNode]? = nil) throws -> CGSize {
        let row = ChatTextBubbleLine(text: text, markdown: markdown, isMarkdown: markdown != nil, isOutgoing: isOutgoing, onHover: { _ in }) {
            Color.clear.frame(width: 20, height: 20)
        }
        let host = NSHostingView(rootView: row.frame(width: rowWidth))
        host.frame.size = host.fittingSize
        host.layoutSubtreeIfNeeded()
        return try XCTUnwrap(findMessageTextView(in: host)).frame.size
    }

    @MainActor
    private func findMessageTextView(in view: NSView) -> CopyableNSTextView? {
        if let textView = view as? CopyableNSTextView { return textView }
        for child in view.subviews {
            if let textView = findMessageTextView(in: child) { return textView }
        }
        return nil
    }

    @MainActor
    private func hostedChat(_ timeline: [ChatTimelineItem]?, background: Color = .clear) -> some View {
        ZStack {
            background
            if let timeline {
                ChatView(
                    device: HistoricalDevice(id: "peer", name: "设备", note: nil, address: nil, pairingState: .available),
                    isOnline: true, onlineInfo: nil, availablePaths: [],
                    messages: [], files: [], timeline: timeline, fileTransferRates: [:], hasMoreOlder: false, isLoadingOlder: false,
                    loadOlder: {}, errorNotice: nil, isSwitchingTransport: false, transportNotice: nil,
                    goBack: {}, onOpenChat: {}, onCloseChat: {}, sendMessage: { _, _ in nil },
                    sendSticker: { _ in nil }, loadStickerPacks: { [] }, importStickerPack: { _, _ in false },
                    addStickerToPack: { _, _ in false }, deleteStickerPack: { _ in false },
                    sendFiles: { _ in }, sendImages: { _ in }, retryMessage: { _ in }, recallMessage: { _ in },
                    recallFile: { _ in }, clearHistory: {}, clearSession: {}, connectPaired: {}, switchTransport: { _ in false }
                )
            }
        }
    }

    @MainActor
    func testChatShowsLatestHistoryWithoutScrollingWhenOpened() async throws {
        let size = WindowLayout.compactDefaultContentSize
        let window = NSWindow(contentRect: CGRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        let host = NSHostingView(rootView: hostedChat(nil))
        window.contentView = host
        let latest = "最新消息"
        let timeline = (0..<19).map { index in
            let text = "历史消息 \(index)\n" + String(repeating: "较长的历史消息\n", count: index % 6 == 0 ? 24 : 0)
            return chatMessage(text, direction: .incoming)
        } + [chatMessage(latest, direction: .incoming)]

        func afterLayout() async {
            host.layoutSubtreeIfNeeded()
            await withCheckedContinuation { continuation in
                DispatchQueue.main.async { continuation.resume() }
            }
        }

        func isLatestVisible(in view: NSView, viewport: NSClipView? = nil) -> Bool {
            let viewport = (view as? NSScrollView)?.contentView ?? viewport
            if let text = view as? CopyableNSTextView, text.string == latest, let viewport {
                return viewport.bounds.intersects(viewport.convert(text.bounds, from: text))
            }
            return view.subviews.contains { isLatestVisible(in: $0, viewport: viewport) }
        }

        for opensWithHistory in [false, true] {
            host.rootView = hostedChat(opensWithHistory ? timeline : [])
            await afterLayout()
            if !opensWithHistory { host.rootView = hostedChat(timeline) }
            for _ in 0..<10 {
                await afterLayout()
                if isLatestVisible(in: host) { break }
            }
            XCTAssertTrue(isLatestVisible(in: host), "打开会话时无需手动滚动即可看到最新历史消息 (预加载: \(opensWithHistory))")
            host.rootView = hostedChat(nil)
            await afterLayout()
        }
    }

    @MainActor
    func testChatBackgroundStaysUniformAfterSendingAndReadReceipt() async throws {
        let size = WindowLayout.compactDefaultContentSize
        let sent = chatMessage("hello", direction: .outgoing)
        let read = chatMessage("hello", direction: .outgoing, readAtMs: 100)
        let stages = [("空会话", []), ("已发送", [sent]), ("已读", [read])]
        for name in [NSAppearance.Name.aqua, .darkAqua] {
            // Use a distinct root color so this also detects a white overlay on systems
            // where the default window and text backgrounds happen to match.
            let gray = name == .aqua ? 0.85 : 0.30
            let background = Color(.sRGB, red: gray, green: gray, blue: gray)
            let window = NSWindow(contentRect: CGRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: name)
            let host = NSHostingView(rootView: hostedChat(nil, background: background))
            window.contentView = host

            func snapshot() throws -> NSBitmapImageRep {
                host.layoutSubtreeIfNeeded()
                let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
                host.cacheDisplay(in: host.bounds, to: bitmap)
                return bitmap
            }

            func pixel(in bitmap: NSBitmapImageRep, x: Double, y: Double) throws -> NSColor {
                let color = bitmap.colorAt(x: Int(x * Double(bitmap.pixelsWide)), y: Int(y * Double(bitmap.pixelsHigh)))
                return try XCTUnwrap(color?.usingColorSpace(.sRGB))
            }

            // Render the plain surface through the same color pipeline as the chat.
            let expected = try pixel(in: snapshot(), x: 0.5, y: 0.5)
            for (stage, timeline) in stages {
                host.rootView = hostedChat(timeline, background: background)
                host.layoutSubtreeIfNeeded()
                // The timeline schedules bottom scrolling on the main queue.
                await withCheckedContinuation { continuation in
                    DispatchQueue.main.async { continuation.resume() }
                }
                let bitmap = try snapshot()
                XCTAssertEqual(findMessageTextView(in: host)?.string, timeline.isEmpty ? nil : "hello")
                // Sample the margin, blank timeline, and the right side of the editor.
                for (x, y) in [(0.02, 0.5), (0.30, 0.36), (0.50, 0.50), (0.75, 0.64), (0.85, 0.88)] {
                    let color = try pixel(in: bitmap, x: x, y: y)
                    let context = "\(name.rawValue) / \(stage) / (\(x), \(y))"
                    XCTAssertEqual(color.redComponent, expected.redComponent, accuracy: 0.02, context)
                    XCTAssertEqual(color.greenComponent, expected.greenComponent, accuracy: 0.02, context)
                    XCTAssertEqual(color.blueComponent, expected.blueComponent, accuracy: 0.02, context)
                }
            }
        }
    }

    func testChatScrollFollowsConsecutiveSendsEvenWhenLastBubbleIsNotAtBottom() {
        let first = chatMessage("one", direction: .outgoing)
        let second = chatMessage("two", direction: .outgoing)
        let third = chatMessage("three", direction: .outgoing)

        XCTAssertEqual(chatScrollUpdate(from: [], to: [first]), .followBottom)
        XCTAssertEqual(chatScrollUpdate(from: [first], to: [first, second]), .followBottom)
        XCTAssertEqual(chatScrollUpdate(from: [first, second], to: [first, second, third]), .followBottom)
    }

    func testChatScrollOnlyShowsNewIncomingWhenBrowsingHistory() {
        let current = chatMessage("current", direction: .outgoing)
        let received = chatMessage("incoming", direction: .incoming)
        let recalled = chatMessage("recalled", direction: .incoming, recalled: true)

        XCTAssertEqual(chatScrollUpdate(from: [current], to: [received, current]), .showNewMessages)
        XCTAssertEqual(chatScrollUpdate(from: [current], to: [current, received], followsBottom: true), .followBottom)
        XCTAssertEqual(chatScrollUpdate(from: [current], to: [received, current], restoringHistory: true), .none)
        XCTAssertEqual(chatScrollUpdate(from: [current], to: [received, current, chatMessage("new", direction: .incoming)], restoringHistory: true), .showNewMessages)
        XCTAssertEqual(chatScrollUpdate(from: [current], to: [current, recalled]), .none)
        let read = chatMessage("current", direction: .outgoing, readAtMs: 100)
        XCTAssertEqual(chatScrollUpdate(from: [current], to: [read]), .none)
    }

    func testChatScrollCorrectsBottomAfterContentResizesButNotAfterUserScroll() {
        let pinned = ChatScrollMetrics(contentFrame: CGRect(x: 0, y: -200, width: 400, height: 600), viewportHeight: 400)
        let grew = ChatScrollMetrics(contentFrame: CGRect(x: 0, y: -200, width: 400, height: 660), viewportHeight: 400)
        let scrolled = ChatScrollMetrics(contentFrame: CGRect(x: 0, y: -140, width: 400, height: 600), viewportHeight: 400)
        let smallerViewport = ChatScrollMetrics(contentFrame: pinned.contentFrame, viewportHeight: 360)
        XCTAssertTrue(pinned.isNearBottom)
        XCTAssertFalse(grew.isNearBottom)
        XCTAssertTrue(grew.needsBottomCorrection(from: pinned))
        XCTAssertTrue(smallerViewport.needsBottomCorrection(from: pinned))
        XCTAssertFalse(scrolled.needsBottomCorrection(from: pinned))
    }

    private func chatMessage(_ id: String, direction: ChatMessageDirection, recalled: Bool = false, readAtMs: Int64? = nil) -> ChatTimelineItem {
        .message(ChatMessage(senderId: "sender", messageId: id, direction: direction, text: id,
                             status: direction == .incoming ? .received : .acknowledged,
                             createdAtMs: 1, recalledAtMs: recalled ? 2 : nil, readAtMs: readAtMs))
    }

    private func chatScrollUpdate(from previous: [ChatTimelineItem], to current: [ChatTimelineItem],
                                  followsBottom: Bool = false, restoringHistory: Bool = false) -> ChatTimelineScrollUpdate {
        ChatTimelineScrollUpdate.resolve(previousIds: previous.map(\.id), current: current,
                                         followsBottom: followsBottom, restoringHistory: restoringHistory)
    }

    func testUsesDefaultDesktopContentSizeAndCentersInVisibleFrame() {
        let screen = NSRect(x: 100, y: 50, width: 1440, height: 1200)
        let desktopFrame = WindowLayout.initialFrame(in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(desktopFrame.size, NSSize(width: 960, height: 708))
        XCTAssertEqual(desktopFrame.midX, screen.midX)
        XCTAssertEqual(desktopFrame.midY, screen.midY)

        let compactFrame = WindowLayout.initialFrame(for: .compact, in: screen, frameInsets: NSSize(width: 0, height: 28))
        XCTAssertEqual(compactFrame.size, NSSize(width: 440, height: 708))
        XCTAssertEqual(compactFrame.midX, screen.midX)
        XCTAssertEqual(compactFrame.midY, screen.midY)
    }

    func testSmallScreenConstrainsWindowToVisibleArea() {
        let screen = NSRect(x: -800, y: 50, width: 400, height: 600)
        let frame = WindowLayout.initialFrame(for: .compact, in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(frame, screen)
        XCTAssertTrue(screen.contains(frame))
    }

    func testOnlyConstrainedDimensionIsReduced() {
        let screen = NSRect(x: 0, y: 0, width: 1920, height: 640)
        let frame = WindowLayout.initialFrame(for: .desktop, in: screen, frameInsets: NSSize(width: 0, height: 28))

        XCTAssertEqual(frame.width, 960)
        XCTAssertEqual(frame.height, 640)
        XCTAssertTrue(screen.contains(frame))
    }

    func testTransitionedFrameClampsInsideVisibleFrameAcrossModes() {
        let screen = NSRect(x: 0, y: 0, width: 1440, height: 900)
        let insets = NSSize(width: 0, height: 28)
        let desktop = NSRect(x: 240, y: 120, width: 960, height: 708)

        let compact = WindowLayout.transitionedFrame(from: desktop, to: .compact, in: screen, frameInsets: insets)
        XCTAssertEqual(compact.width, 440)
        XCTAssertEqual(compact.height, 708)
        XCTAssertTrue(screen.contains(compact))

        let backToDesktop = WindowLayout.transitionedFrame(from: compact, to: .desktop, in: screen, frameInsets: insets)
        XCTAssertEqual(backToDesktop.width, 960)
        XCTAssertTrue(screen.contains(backToDesktop))
    }

    func testSessionListSorterOrdersPinnedByLatestMessageThenPinnedTime() {
        let pOldMsg = HistoricalDevice(id: "p1", name: "Alpha", note: nil, address: nil, pairingState: .available, pinnedAtMs: 500)
        let pNewMsg = HistoricalDevice(id: "p2", name: "Beta", note: nil, address: nil, pairingState: .available, pinnedAtMs: 100)
        let pNoMsgNewPin = HistoricalDevice(id: "p3", name: "Gamma", note: nil, address: nil, pairingState: .available, pinnedAtMs: 900)
        let pNoMsgOldPin = HistoricalDevice(id: "p4", name: "Delta", note: nil, address: nil, pairingState: .available, pinnedAtMs: 400)
        let normalHot = HistoricalDevice(id: "n1", name: "Hot", note: nil, address: nil, pairingState: .available, pinnedAtMs: nil)
        let normalCold = HistoricalDevice(id: "n2", name: "Cold", note: nil, address: nil, pairingState: .available, pinnedAtMs: nil)

        let summaries: [String: DeviceConversationSummary] = [
            "p1": DeviceConversationSummary(deviceId: "p1", latestPreview: "old", latestTimestampMs: 1000, latestIsIncoming: true, incomingCount: 1),
            "p2": DeviceConversationSummary(deviceId: "p2", latestPreview: "new", latestTimestampMs: 2000, latestIsIncoming: true, incomingCount: 1),
            "n1": DeviceConversationSummary(deviceId: "n1", latestPreview: "hot", latestTimestampMs: 9999, latestIsIncoming: true, incomingCount: 1),
        ]

        let sorted = SessionListSorter.sort([normalCold, pNoMsgOldPin, normalHot, pOldMsg, pNoMsgNewPin, pNewMsg], summaries: summaries)
        XCTAssertEqual(sorted.map(\.id), ["p2", "p1", "p3", "p4", "n1", "n2"])
    }

    @MainActor
    func testStaleChatDisappearTokenDoesNotClearReopenedChatSession() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-session-token-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("history.sqlite")

        let key = Data(repeating: 0x33, count: 32)
        let keyStore = InMemoryDatabaseKeyStore(initialKey: key)
        let bridge = CoreBridge(databaseKeyStore: keyStore)
        defer { bridge.stop() }

        let tokenA = UUID()
        let tokenB = UUID()
        await bridge.openChat(peerId: "peer-1", sessionToken: tokenA, databaseURL: dbURL)
        await bridge.openChat(peerId: "peer-1", sessionToken: tokenB, databaseURL: dbURL)

        // 模拟动画切换时旧视图实例延迟触发 onDisappear，不得关闭新会话。
        bridge.closeChat(peerId: "peer-1", sessionToken: tokenA)
        XCTAssertEqual(bridge.selectedChatPeerId, "peer-1")

        // 只有当前会话 token 关闭时才会清理会话状态。
        bridge.closeChat(peerId: "peer-1", sessionToken: tokenB)
        XCTAssertNil(bridge.selectedChatPeerId)
    }

    func testFileTransferRateUsesProgressDeltasAndClearsStaleSpeed() {
        var sample = FileTransferRate(bytes: 1_000, now: 0)
        sample.observe(bytes: 2_000, now: 0.25)
        XCTAssertNil(sample.bytesPerSecond)
        sample.observe(bytes: 4_000, now: 0.5)
        XCTAssertEqual(sample.bytesPerSecond, 6_000)
        sample.observe(bytes: 4_000, now: 1)
        XCTAssertEqual(sample.bytesPerSecond, 6_000)
        sample.observe(bytes: 4_000, now: 2.5)
        XCTAssertEqual(sample.bytesPerSecond, 0)
        sample.observe(bytes: 5_000, now: 3)
        XCTAssertEqual(sample.bytesPerSecond, 2_000)
        sample.observe(bytes: 4_000, now: 3.5)
        XCTAssertNil(sample.bytesPerSecond)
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
