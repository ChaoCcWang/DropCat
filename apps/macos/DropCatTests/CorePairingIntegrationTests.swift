import AppKit
import CryptoKit
import Foundation
import Security
import XCTest
@testable import DropCat

private final class InMemoryKeychainBackend: KeychainIdentityBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [Data: (cryptoKey: P256.Signing.PrivateKey, secKey: SecKey)] = [:]

    func loadPrivateKey(tag: Data) throws -> SecKey? {
        lock.lock()
        defer { lock.unlock() }
        return entries[tag]?.secKey
    }

    func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel) {
        let cryptoKey = P256.Signing.PrivateKey()
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(cryptoKey.x963Representation as CFData, attributes as CFDictionary, &error) else {
            throw DeviceIdentityError.keyMissingOrInaccessible("无法构造内存测试 P-256 密钥")
        }
        lock.lock()
        entries[tag] = (cryptoKey, secKey)
        lock.unlock()
        return (secKey, .softwareKeychain)
    }

    func deletePrivateKey(tag: Data) throws {
        lock.lock()
        entries.removeValue(forKey: tag)
        lock.unlock()
    }

    func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data {
        lock.lock()
        let matched = entries.values.first(where: { CFEqual($0.secKey, privateKey) })?.cryptoKey
        lock.unlock()
        guard let cryptoKey = matched else {
            throw DeviceIdentityError.publicKeyEncodingFailed
        }
        return cryptoKey.publicKey.x963Representation
    }

    func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data {
        lock.lock()
        let matched = entries.values.first(where: { CFEqual($0.secKey, privateKey) })?.cryptoKey
        lock.unlock()
        guard let cryptoKey = matched else {
            throw DeviceIdentityError.signingFailed("未找到对应的内存私钥")
        }
        do {
            return try cryptoKey.signature(for: message).derRepresentation
        } catch {
            throw DeviceIdentityError.signingFailed(error.localizedDescription)
        }
    }
}

final class CorePairingIntegrationTests: XCTestCase {
    @MainActor
    private func waitUntil(
        timeout: TimeInterval = 10.0,
        pollNanoseconds: UInt64 = 50_000_000,
        condition: () async -> Bool
    ) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() {
                return true
            }
            try await Task.sleep(nanoseconds: pollNanoseconds)
        }
        return await condition()
    }

    @MainActor
    func testTwoBridgesCompletePairingReconnectWithoutPairingModeAndUnpair() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-pairing-e2e-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let dbA = directory.appendingPathComponent("peer-a.sqlite")
        let dbB = directory.appendingPathComponent("peer-b.sqlite")
        let metaA = directory.appendingPathComponent("peer-a-identity.txt")
        let metaB = directory.appendingPathComponent("peer-b-identity.txt")

        let storeA = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.e2e.a".utf8),
            metadataURL: metaA
        )
        let storeB = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.e2e.b".utf8),
            metadataURL: metaB
        )

        let bridgeA = CoreBridge()
        let bridgeB = CoreBridge()
        var bridgeB2: CoreBridge?
        defer {
            bridgeA.stop()
            bridgeB.stop()
            bridgeB2?.stop()
        }

        // 1. 启动双端局域网双向 TLS 1.3 运行时（动态端口，不触发系统钥匙串弹窗）
        let startedA = await bridgeA.startNetworkRuntime(identityStore: storeA, databaseURL: dbA, preferredPort: 0)
        let startedB = await bridgeB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedA, "设备 A 运行时应启动成功")
        XCTAssertTrue(startedB, "设备 B 运行时应启动成功")
        XCTAssertGreaterThan(bridgeA.listenPort, 0)
        XCTAssertGreaterThan(bridgeB.listenPort, 0)

        guard case .ready(let identityA) = bridgeA.localIdentity,
              case .ready(let identityB) = bridgeB.localIdentity else {
            return XCTFail("双端身份应就绪")
        }
        let idA = identityA.deviceId
        let idB = identityB.deviceId
        XCTAssertEqual(idA.count, 64)
        XCTAssertEqual(idB.count, 64)
        XCTAssertNotEqual(idA, idB)

        // Set the system avatar before the peer connects; the first trusted session should receive it.
        let systemAvatar = try deviceTestBitmap(width: 40, height: 30, color: .systemBlue)
        await bridgeA.refreshSystemDeviceAvatar { systemAvatar }

        // 2. 双端显式开启配对模式（关闭 Bonjour 避免测试依赖外部 mDNS）
        let modeA = await bridgeA.enterPairingMode(durationSeconds: 120, databaseURL: dbA, enableBonjour: false)
        let modeB = await bridgeB.enterPairingMode(durationSeconds: 120, databaseURL: dbB, enableBonjour: false)
        XCTAssertTrue(modeA)
        XCTAssertTrue(modeB)

        // 3. A 向 B 发起首次双向 TLS 1.3 + Matrix SAS 配对连接
        let initiated = await bridgeA.connectPairing(
            endpoint: ManualEndpoint(host: "127.0.0.1", port: bridgeB.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertTrue(initiated, "应成功发起配对连接")

        // 4. 等待双方均进入等待短码确认阶段，并验证 SAS 短码完全一致
        let reachedConfirmation = try await waitUntil(timeout: 10.0) {
            bridgeA.activePairing.phase == .awaitingConfirmation
                && bridgeB.activePairing.phase == .awaitingConfirmation
        }
        XCTAssertTrue(
            reachedConfirmation,
            "双端应进入 awaitingConfirmation，实际 A=\(bridgeA.activePairing), B=\(bridgeB.activePairing)"
        )
        XCTAssertFalse(bridgeA.activePairing.sasCode.isEmpty)
        XCTAssertEqual(bridgeA.activePairing.sasCode, bridgeB.activePairing.sasCode)
        XCTAssertEqual(bridgeA.activePairing.peerId, idB)
        XCTAssertEqual(bridgeB.activePairing.peerId, idA)

        // 5. 双方确认短码一致，验证配对完成、持久化状态为 available 且双端互认在线
        let confirmedA = await bridgeA.confirmActivePairing()
        let confirmedB = await bridgeB.confirmActivePairing()
        XCTAssertTrue(confirmedA)
        XCTAssertTrue(confirmedB)

        let pairingCompleted = try await waitUntil(timeout: 10.0) {
            guard bridgeA.activePairing.phase == .completed,
                  bridgeB.activePairing.phase == .completed,
                  bridgeA.onlineDeviceIDs.contains(idB),
                  bridgeB.onlineDeviceIDs.contains(idA),
                  case .loaded(let devicesA) = bridgeA.deviceHistory,
                  case .loaded(let devicesB) = bridgeB.deviceHistory else {
                return false
            }
            let hasB = devicesA.contains(where: { $0.id == idB && $0.pairingState == .available })
            let hasA = devicesB.contains(where: { $0.id == idA && $0.pairingState == .available })
            return hasB && hasA
        }
        XCTAssertTrue(
            pairingCompleted,
            "双方应完成配对并互相认证在线；A.phase=\(bridgeA.activePairing.phase), B.phase=\(bridgeB.activePairing.phase), A.online=\(bridgeA.onlineDevices), B.online=\(bridgeB.onlineDevices)"
        )

        let receivedAvatar = try await waitUntil {
            bridgeB.peerDeviceAvatars[idA]?.frames.first?.image.width == 40
        }
        XCTAssertTrue(receivedAvatar)
        let removedAvatar = await bridgeA.resetDeviceAvatar { nil }
        XCTAssertNil(removedAvatar)
        let clearedPeerAvatar = try await waitUntil { bridgeB.peerDeviceAvatars[idA] == nil }
        XCTAssertTrue(clearedPeerAvatar)

        let created = await bridgeA.groupRequest(.init(action: "create", name: "跨桥群聊", members: [idB]))
        let groupId = try XCTUnwrap(created?.id)
        let initialList = await bridgeA.groupRequest(.init(action: "list"))
        XCTAssertNil(try XCTUnwrap(initialList?.groups?.first { $0.id == groupId }).latestSender)
        let sent = await bridgeA.groupRequest(.init(action: "send", groupId: groupId, text: "群消息", markdown: false))
        XCTAssertNotNil(sent?.id)
        let activeGroup = await bridgeA.groupRequest(.init(action: "timeline", groupId: groupId))
        XCTAssertEqual(activeGroup?.ownerId, idA)
        let notice = try XCTUnwrap(activeGroup?.events?.first)
        XCTAssertEqual(notice.kind, "group_created")
        XCTAssertNotNil(notice.payload?.text)
        XCTAssertEqual(activeGroup?.events?.last?.payload?.text, "群消息")
        let sentAt = try XCTUnwrap(activeGroup?.events?.last?.createdAt)
        XCTAssertGreaterThan(sentAt, 0)
        let joinedWithoutConfirmation = try await waitUntil {
            let remote = await bridgeB.groupRequest(.init(action: "timeline", groupId: groupId))
            return remote?.status == "active" && remote?.events?.first?.id == notice.id
                && remote?.events?.first?.payload?.text == notice.payload?.text
                && remote?.events?.last?.payload?.text == "群消息"
                && remote?.events?.last?.createdAt == sentAt
        }
        XCTAssertTrue(joinedWithoutConfirmation)
        let sentList = await bridgeA.groupRequest(.init(action: "list"))
        XCTAssertEqual(sentList?.groups?.first { $0.id == groupId }?.latestSender, "我")
        let receivedList = await bridgeB.groupRequest(.init(action: "list"))
        let remoteGroup = try XCTUnwrap(receivedList?.groups?.first { $0.id == groupId })
        XCTAssertEqual(remoteGroup.latestPreview, "群消息")
        let defaultSender = try XCTUnwrap(remoteGroup.latestSender)
        XCTAssertNotEqual(defaultSender, "我")
        let noted = await bridgeB.updateDeviceNote(deviceId: idA, note: "跨桥本机备注")
        XCTAssertTrue(noted)
        let notedTimeline = await bridgeB.groupRequest(.init(action: "timeline", groupId: groupId))
        let senderId = try XCTUnwrap(notedTimeline?.events?.last?.senderId)
        XCTAssertEqual(senderId, idA)
        XCTAssertEqual(notedTimeline?.members?.first { $0.id == senderId }?.name, "跨桥本机备注 (\(defaultSender))")
        let clearedNote = await bridgeB.updateDeviceNote(deviceId: idA, note: nil)
        XCTAssertTrue(clearedNote)
        let fallbackTimeline = await bridgeB.groupRequest(.init(action: "timeline", groupId: groupId))
        XCTAssertEqual(fallbackTimeline?.members?.first { $0.id == senderId }?.name, defaultSender)
        let renamed = await bridgeA.groupRequest(.init(action: "rename", groupId: groupId, name: "跨桥新名称"))
        XCTAssertNotNil(renamed)
        let receivedRename = try await waitUntil {
            let remote = await bridgeB.groupRequest(.init(action: "timeline", groupId: groupId))
            return remote?.name == "跨桥新名称"
        }
        XCTAssertTrue(receivedRename)
        // 6. 退出配对模式并停止 B；重启新实例 bridgeB2（不开启配对模式），验证已配对固定 SPKI 重连
        await bridgeA.clearActivePairing()
        await bridgeB.clearActivePairing()
        await bridgeA.exitPairingMode(databaseURL: dbA)
        bridgeB.stop()

        let observedDisconnect = try await waitUntil(timeout: 5.0) {
            !bridgeA.onlineDeviceIDs.contains(idB)
        }
        XCTAssertTrue(observedDisconnect, "设备 B 停止后设备 A 应感知离线")
        let dissolved = await bridgeA.groupRequest(.init(action: "dissolve", groupId: groupId))
        XCTAssertNotNil(dissolved)
        let ownerList = await bridgeA.groupRequest(.init(action: "list"))
        XCTAssertEqual(ownerList?.groups?.map(\.id), [])
        let archived = await bridgeA.groupRequest(.init(action: "timeline", groupId: groupId))
        XCTAssertEqual(archived?.status, "dissolved")
        XCTAssertEqual(archived?.controlPending, true)
        XCTAssertEqual(archived?.events?.last?.payload?.text, "群消息")


        let restartedB = CoreBridge()
        bridgeB2 = restartedB
        let startedB2 = await restartedB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedB2)
        XCTAssertGreaterThan(restartedB.listenPort, 0)
        XCTAssertFalse(restartedB.pairingModeActive)
        XCTAssertFalse(bridgeA.pairingModeActive)

        let reconnected = await bridgeA.connectPaired(
            deviceId: idB,
            endpoint: ManualEndpoint(host: "127.0.0.1", port: restartedB.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertTrue(reconnected)

        let bothOnlineAfterReconnect = try await waitUntil(timeout: 10.0) {
            bridgeA.onlineDeviceIDs.contains(idB) && restartedB.onlineDeviceIDs.contains(idA)
        }
        XCTAssertTrue(
            bothOnlineAfterReconnect,
            "已配对设备无需配对模式即可重连在线；A.online=\(bridgeA.onlineDevices), B2.online=\(restartedB.onlineDevices)"
        )

        let receivedDissolution = try await waitUntil {
            let timeline = await restartedB.groupRequest(.init(action: "timeline", groupId: groupId))
            let list = await restartedB.groupRequest(.init(action: "list"))
            return timeline?.status == "dissolved" && list?.groups?.isEmpty == true
        }
        XCTAssertTrue(receivedDissolution)

        // 7. 在 bridgeB2 上解除配对，验证立即断开在线状态且持久化回退为 .none
        let unpaired = await restartedB.unpairDevice(deviceId: idA, databaseURL: dbB)
        XCTAssertTrue(unpaired)
        XCTAssertTrue(restartedB.onlineDevices.isEmpty)
        guard case .loaded(let historyAfterUnpair) = restartedB.deviceHistory else {
            return XCTFail("解除配对后应立即刷新本地设备历史，实际：\(restartedB.deviceHistory)")
        }
        let recordA = historyAfterUnpair.first(where: { $0.id == idA })
        XCTAssertNotNil(recordA)
        XCTAssertEqual(recordA?.pairingState, StoredPairingState.none)
    }

    @MainActor
    func testEncryptedTextMessagingAckOfflineReadOnlyAndClearHistory() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directoryURL(dir), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let dbA = dir.appendingPathComponent("msg-a.sqlite")
        let dbB = dir.appendingPathComponent("msg-b.sqlite")
        let storeA = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.msg.a".utf8),
            metadataURL: dir.appendingPathComponent("msg-id-a.txt")
        )
        let storeB = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.msg.b".utf8),
            metadataURL: dir.appendingPathComponent("msg-id-b.txt")
        )

        let bridgeA = CoreBridge()
        let bridgeB = CoreBridge()
        defer {
            bridgeA.stop()
            bridgeB.stop()
        }

        let startedA = await bridgeA.startNetworkRuntime(identityStore: storeA, databaseURL: dbA, preferredPort: 0)
        let startedB = await bridgeB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedA && startedB)
        guard case .ready(let idObjA) = bridgeA.localIdentity,
              case .ready(let idObjB) = bridgeB.localIdentity else {
            return XCTFail("本机身份未就绪")
        }
        let idA = idObjA.deviceId
        let idB = idObjB.deviceId

        let enterA = await bridgeA.enterPairingMode(durationSeconds: 60, databaseURL: dbA, enableBonjour: false)
        let enterB = await bridgeB.enterPairingMode(durationSeconds: 60, databaseURL: dbB, enableBonjour: false)
        XCTAssertTrue(enterA && enterB)
        let connStarted = await bridgeA.connectPairing(
            endpoint: ManualEndpoint(host: "127.0.0.1", port: bridgeB.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertTrue(connStarted)

        let bothAwaiting = try await waitUntil(timeout: 8.0) {
            bridgeA.activePairing.phase == .awaitingConfirmation && bridgeB.activePairing.phase == .awaitingConfirmation
        }
        XCTAssertTrue(bothAwaiting)
        let confA = await bridgeA.confirmActivePairing()
        let confB = await bridgeB.confirmActivePairing()
        XCTAssertTrue(confA && confB)

        let bothOnline = try await waitUntil(timeout: 8.0) {
            bridgeA.onlineDeviceIDs.contains(idB) && bridgeB.onlineDeviceIDs.contains(idA)
        }
        XCTAssertTrue(bothOnline)

        await bridgeA.clearActivePairing()
        await bridgeB.clearActivePairing()
        bridgeA.setChatWindowActive(true)
        bridgeB.setChatWindowActive(true)
        await bridgeA.openChat(peerId: idB, databaseURL: dbA)
        await bridgeB.openChat(peerId: idA, databaseURL: dbB)

        let msgAB = await bridgeA.sendMessage(to: idB, text: "你好，Mac B！", databaseURL: dbA)
        let msgBA = await bridgeB.sendMessage(to: idA, text: "收到，Mac A！", databaseURL: dbB)
        XCTAssertNotNil(msgAB)
        XCTAssertNotNil(msgBA)

        let deliveredBoth = try await waitUntil(timeout: 8.0) {
            let aMsgs = bridgeA.activeChatMessages
            let bMsgs = bridgeB.activeChatMessages
            return aMsgs.contains(where: { $0.messageId == msgAB && $0.status == .acknowledged })
                && aMsgs.contains(where: { $0.messageId == msgBA && $0.status == .received })
                && bMsgs.contains(where: { $0.messageId == msgBA && $0.status == .acknowledged })
                && bMsgs.contains(where: { $0.messageId == msgAB && $0.status == .received })
        }
        XCTAssertTrue(deliveredBoth, "双向 AEAD 加密消息应完成持久化确认；A=\(bridgeA.activeChatMessages), B=\(bridgeB.activeChatMessages)")
        let readBoth = try await waitUntil(timeout: 6.0) {
            bridgeA.activeChatMessages.contains(where: { $0.messageId == msgAB && $0.readAtMs != nil })
                && bridgeB.activeChatMessages.contains(where: { $0.messageId == msgBA && $0.readAtMs != nil })
        }
        XCTAssertTrue(readBoth, "双方会话窗口活跃时，新消息应直接回执已读")

        let markdown = "    中文 code\n\n**bold**\0  \n"
        let markdownID = await bridgeA.sendMessage(to: idB, text: markdown, format: .markdown, databaseURL: dbA)
        XCTAssertNotNil(markdownID)
        let receivedMarkdown = try await waitUntil(timeout: 6.0) {
            bridgeB.activeChatMessages.contains {
                $0.messageId == markdownID && $0.format == .markdown
                    && $0.text == "    中文 code\n\n**bold**�  \n"
                    && $0.markdown?.map(\.kind) == [.codeBlock, .paragraph]
                    && $0.markdown?.last?.children?.first?.kind == .strong
            }
        }
        XCTAssertTrue(receivedMarkdown)
        let oversized = await bridgeA.sendMessage(to: idB, text: String(repeating: "字", count: 11_000), format: .markdown, databaseURL: dbA)
        XCTAssertNil(oversized)
        XCTAssertEqual(bridgeA.chatErrorNotice, "消息不能超过 32 KiB。")

        bridgeA.setChatWindowActive(false)
        let msgInBackground = await bridgeB.sendMessage(to: idA, text: "窗口失焦时收到的新消息", databaseURL: dbB)
        XCTAssertNotNil(msgInBackground)
        let receivedInBackground = try await waitUntil(timeout: 6.0) {
            bridgeA.activeChatMessages.contains(where: { $0.messageId == msgInBackground })
                && bridgeA.unreadCounts[idB] == 1
                && bridgeB.activeChatMessages.contains(where: { $0.messageId == msgInBackground && $0.status == .acknowledged })
        }
        XCTAssertTrue(receivedInBackground, "失焦时会话仍更新，但消息应保留未读")
        XCTAssertNil(bridgeB.activeChatMessages.first(where: { $0.messageId == msgInBackground })?.readAtMs)
        bridgeA.setChatWindowActive(true)
        XCTAssertNil(bridgeA.unreadCounts[idB])
        let readOnFocus = try await waitUntil(timeout: 6.0) {
            bridgeB.activeChatMessages.contains(where: { $0.messageId == msgInBackground && $0.readAtMs != nil })
        }
        XCTAssertTrue(readOnFocus, "重新聚焦窗口后应补发回执，无需等待下一条消息")

        // A 退回设备列表后，收到消息仍应更新预览与未读提醒。
        await bridgeA.closeChat()
        let msgUnread = await bridgeB.sendMessage(to: idA, text: "设备列表未读红点与系统通知测试", databaseURL: dbB)
        XCTAssertNotNil(msgUnread)
        let unreadVisible = try await waitUntil(timeout: 6.0) {
            bridgeA.unreadCounts[idB] == 1
                && bridgeA.conversationSummaries[idB]?.latestPreview == "设备列表未读红点与系统通知测试"
        }
        XCTAssertTrue(unreadVisible, "未打开聊天页收到消息应更新预览与未读红点；unread=\(bridgeA.unreadCounts), summary=\(bridgeA.conversationSummaries)")
        XCTAssertNil(bridgeB.activeChatMessages.first(where: { $0.messageId == msgUnread })?.readAtMs)
        await bridgeA.openChat(peerId: idB, databaseURL: dbA)
        XCTAssertNil(bridgeA.unreadCounts[idB])
        let readOnOpen = try await waitUntil(timeout: 6.0) {
            bridgeB.activeChatMessages.contains(where: { $0.messageId == msgUnread && $0.readAtMs != nil })
        }
        XCTAssertTrue(readOnOpen, "打开会话后应将此前收到的消息回执已读")

        // B 下线后，A 发送新消息必须被拒绝（无离线队列），但历史只读仍保留。
        bridgeB.stop()
        let bOffline = try await waitUntil(timeout: 5.0) {
            !bridgeA.onlineDeviceIDs.contains(idB)
        }
        XCTAssertTrue(bOffline)

        let offlineSend = await bridgeA.sendMessage(to: idB, text: "离线应被拒绝", databaseURL: dbA)
        XCTAssertNil(offlineSend)
        XCTAssertNotNil(bridgeA.chatErrorNotice)
        XCTAssertEqual(bridgeA.activeChatMessages.count, 5)

        let cleared = await bridgeA.clearHistory(peerId: idB, databaseURL: dbA)
        XCTAssertTrue(cleared)
        XCTAssertTrue(bridgeA.activeChatMessages.isEmpty)
    }

    @MainActor
    func testMultiFileTransferUnifiedConfirmAutoRenameRejectDirectoryAndSettingsPersistence() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dropcat-files-e2e-\(UUID().uuidString)", isDirectory: true)
        let saveDirB = dir.appendingPathComponent("downloads-b", isDirectory: true)
        try FileManager.default.createDirectory(at: saveDirB, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let dbA = dir.appendingPathComponent("files-a.sqlite")
        let dbB = dir.appendingPathComponent("files-b.sqlite")
        let storeA = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.file.a".utf8),
            metadataURL: dir.appendingPathComponent("file-id-a.txt")
        )
        let storeB = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.file.b".utf8),
            metadataURL: dir.appendingPathComponent("file-id-b.txt")
        )

        let bridgeA = CoreBridge()
        let bridgeB = CoreBridge()
        defer {
            bridgeA.stop()
            bridgeB.stop()
        }

        let startedA = await bridgeA.startNetworkRuntime(identityStore: storeA, databaseURL: dbA, preferredPort: 0)
        let startedB = await bridgeB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedA && startedB)
        guard case .ready(let idObjA) = bridgeA.localIdentity,
              case .ready(let idObjB) = bridgeB.localIdentity else {
            return XCTFail("本机身份未就绪")
        }
        let idA = idObjA.deviceId
        let idB = idObjB.deviceId

        // 配对并上线
        let enterA = await bridgeA.enterPairingMode(durationSeconds: 60, databaseURL: dbA, enableBonjour: false)
        let enterB = await bridgeB.enterPairingMode(durationSeconds: 60, databaseURL: dbB, enableBonjour: false)
        XCTAssertTrue(enterA && enterB)
        let connStarted = await bridgeA.connectPairing(
            endpoint: ManualEndpoint(host: "127.0.0.1", port: bridgeB.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertTrue(connStarted)
        let bothAwaiting = try await waitUntil(timeout: 8.0) {
            bridgeA.activePairing.phase == .awaitingConfirmation && bridgeB.activePairing.phase == .awaitingConfirmation
        }
        XCTAssertTrue(bothAwaiting)
        let confA = await bridgeA.confirmActivePairing()
        let confB = await bridgeB.confirmActivePairing()
        XCTAssertTrue(confA && confB)
        let bothOnline = try await waitUntil(timeout: 8.0) {
            bridgeA.onlineDeviceIDs.contains(idB) && bridgeB.onlineDeviceIDs.contains(idA)
        }
        XCTAssertTrue(bothOnline)
        await bridgeA.clearActivePairing()
        await bridgeB.clearActivePairing()
        bridgeA.setChatWindowActive(true)
        bridgeB.setChatWindowActive(true)
        await bridgeA.openChat(peerId: idB, databaseURL: dbA)
        await bridgeB.openChat(peerId: idA, databaseURL: dbB)

        // 1. 拒绝发送目录
        let rejectedDir = await bridgeA.sendFiles(to: idB, fileURLs: [dir], databaseURL: dbA)
        XCTAssertNil(rejectedDir)
        XCTAssertTrue(bridgeA.chatErrorNotice?.contains("文件夹") == true)

        // 2. 多文件统一确认 + 同名不覆盖自动重命名
        let srcFile1 = dir.appendingPathComponent("photo.bin")
        let payload1 = Data((0..<(96 * 1024)).map { UInt8($0 % 251) })
        try payload1.write(to: srcFile1)
        let srcFile2 = dir.appendingPathComponent("note.txt")
        let payload2 = Data("抛猫多文件传输验证".utf8)
        try payload2.write(to: srcFile2)

        // 目标目录先放置同名 photo.bin 验证绝不覆盖
        let existingPhoto = saveDirB.appendingPathComponent("photo.bin")
        try Data("original-do-not-overwrite".utf8).write(to: existingPhoto)

        let reqId = await bridgeA.sendFiles(to: idB, fileURLs: [srcFile1, srcFile2], databaseURL: dbA)
        XCTAssertNotNil(reqId)

        let offerReceived = try await waitUntil(timeout: 6.0) {
            bridgeB.pendingFileOffers.contains(where: { $0.requestId == reqId })
        }
        XCTAssertTrue(offerReceived)
        let offer = bridgeB.pendingFileOffers.first(where: { $0.requestId == reqId })
        XCTAssertEqual(offer?.files.count, 2)
        // 确认前不落盘
        XCTAssertFalse(FileManager.default.fileExists(atPath: saveDirB.appendingPathComponent("photo (1).bin").path))

        let accepted = await bridgeB.acceptFileOffer(requestId: reqId!, saveDirectory: saveDirB, databaseURL: dbB)
        XCTAssertTrue(accepted)

        let bothCompleted = try await waitUntil(timeout: 10.0) {
            bridgeA.activeChatFiles.count == 2
                && bridgeB.activeChatFiles.count == 2
                && bridgeA.activeChatFiles.allSatisfy { $0.status == .completed }
                && bridgeB.activeChatFiles.allSatisfy { $0.status == .completed }
        }
        XCTAssertTrue(bothCompleted, "A=\(bridgeA.activeChatFiles), B=\(bridgeB.activeChatFiles)")
        let bothFilesRead = try await waitUntil(timeout: 6.0) {
            bridgeA.activeChatFiles.count == 2 && bridgeA.activeChatFiles.allSatisfy { $0.readAtMs != nil }
        }
        XCTAssertTrue(bothFilesRead, "会话保持打开时，完成传输的文件应回执已读")

        // 验证原文件未被覆盖，且新文件保存为 photo (1).bin，内容完全一致
        XCTAssertEqual(try Data(contentsOf: existingPhoto), Data("original-do-not-overwrite".utf8))
        XCTAssertEqual(try Data(contentsOf: saveDirB.appendingPathComponent("photo (1).bin")), payload1)
        XCTAssertEqual(try Data(contentsOf: saveDirB.appendingPathComponent("note.txt")), payload2)

        // 3. 清除历史记录绝不删除磁盘中已接收文件
        let clearedB = await bridgeB.clearHistory(peerId: idA, databaseURL: dbB)
        XCTAssertTrue(clearedB)
        XCTAssertTrue(bridgeB.activeChatFiles.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: saveDirB.appendingPathComponent("photo (1).bin").path))

        // 4. 设置持久化验证
        var customSettings = AppSettingsModel.defaults
        customSettings.deviceName = "抛猫主力机"
        customSettings.downloadDirectory = saveDirB.path
        customSettings.backgroundOnClose = false
        let saved = await bridgeB.saveSettings(customSettings, databaseURL: dbB)
        XCTAssertTrue(saved)
        await bridgeB.refreshSettings(databaseURL: dbB)
        XCTAssertEqual(bridgeB.appSettings.deviceName, "抛猫主力机")
        XCTAssertEqual(bridgeB.appSettings.downloadDirectory, saveDirB.path)
        XCTAssertFalse(bridgeB.appSettings.backgroundOnClose)
    }

    @MainActor
    func testDiagnosticLogFileAndAutoReconnectPresenceOnRestart() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dropcat-log-auto-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let logURL = dir.appendingPathComponent("dropcat.log")
        XCTAssertTrue(CoreBridge.initDiagnosticLog(at: logURL))
        CoreBridge.writeLog(tag: "xctest", "验证诊断日志落盘")

        let dbA = dir.appendingPathComponent("auto-a.sqlite")
        let dbB = dir.appendingPathComponent("auto-b.sqlite")
        let storeA = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.auto.a".utf8),
            metadataURL: dir.appendingPathComponent("auto-id-a.txt")
        )
        let storeB = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.auto.b".utf8),
            metadataURL: dir.appendingPathComponent("auto-id-b.txt")
        )

        let bridgeA = CoreBridge()
        let bridgeB = CoreBridge()
        var bridgeB2: CoreBridge?
        defer {
            bridgeA.stop()
            bridgeB.stop()
            bridgeB2?.stop()
        }

        let startedA = await bridgeA.startNetworkRuntime(identityStore: storeA, databaseURL: dbA, preferredPort: 0)
        let startedB = await bridgeB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedA && startedB)
        guard case .ready(let idObjA) = bridgeA.localIdentity,
              case .ready(let idObjB) = bridgeB.localIdentity else {
            return XCTFail("本机身份未就绪")
        }
        let idA = idObjA.deviceId
        let idB = idObjB.deviceId

        let enterA = await bridgeA.enterPairingMode(durationSeconds: 60, databaseURL: dbA, enableBonjour: false)
        let enterB = await bridgeB.enterPairingMode(durationSeconds: 60, databaseURL: dbB, enableBonjour: false)
        XCTAssertTrue(enterA && enterB)
        let connStarted = await bridgeA.connectPairing(
            endpoint: ManualEndpoint(host: "127.0.0.1", port: bridgeB.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertTrue(connStarted)
        let bothAwaiting = try await waitUntil(timeout: 8.0) {
            bridgeA.activePairing.phase == .awaitingConfirmation && bridgeB.activePairing.phase == .awaitingConfirmation
        }
        XCTAssertTrue(bothAwaiting)
        let confA = await bridgeA.confirmActivePairing()
        let confB = await bridgeB.confirmActivePairing()
        XCTAssertTrue(confA && confB)
        let bothOnline = try await waitUntil(timeout: 8.0) {
            bridgeA.onlineDeviceIDs.contains(idB) && bridgeB.onlineDeviceIDs.contains(idA)
        }
        XCTAssertTrue(bothOnline)

        // B 退出后 A 感知离线
        await bridgeA.exitPairingMode(databaseURL: dbA)
        bridgeB.stop()
        let bOffline = try await waitUntil(timeout: 5.0) {
            !bridgeA.onlineDeviceIDs.contains(idB)
        }
        XCTAssertTrue(bOffline)

        // B 重启上线（不开启配对模式、不调用 connectPaired），自动周知原已配对的 A 并刷新双方在线状态
        let restartedB = CoreBridge()
        bridgeB2 = restartedB
        let startedB2 = await restartedB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedB2)

        let autoReconnected = try await waitUntil(timeout: 8.0) {
            bridgeA.onlineDeviceIDs.contains(idB) && restartedB.onlineDeviceIDs.contains(idA)
        }
        XCTAssertTrue(
            autoReconnected,
            "终端重启上线后应自动周知已配对设备刷新在线状态；A.online=\(bridgeA.onlineDevices), B2.online=\(restartedB.onlineDevices)"
        )

        let logContent = try String(contentsOf: logURL, encoding: .utf8)
        XCTAssertTrue(logContent.contains("验证诊断日志落盘"))
        XCTAssertTrue(logContent.contains("已认证设备上线"))

        // 验证向本机监听端口发起配对会被直接拦截（无论是 127.0.0.1 还是其他物理/虚拟网口 IP），不允许自己配自己
        let enterSelf = await bridgeA.enterPairingMode(durationSeconds: 30, databaseURL: dbA, enableBonjour: false)
        XCTAssertTrue(enterSelf)
        let selfPaired = await bridgeA.connectPairing(
            endpoint: ManualEndpoint(host: "127.0.0.1", port: bridgeA.listenPort, isIPv6: false),
            databaseURL: dbA
        )
        XCTAssertFalse(selfPaired)
        XCTAssertTrue(bridgeA.runtimeNotice?.contains("不能与自己配对") == true)

        bridgeA.refreshNetwork()
        let netLoaded = try await waitUntil(timeout: 5.0) {
            if case .loaded = bridgeA.networkInfo { return true }
            return false
        }
        XCTAssertTrue(netLoaded)
        if case .loaded(let addresses) = bridgeA.networkInfo,
           let nonLoopback = addresses.first(where: { !$0.isLoopback }) {
            let cleanHost = LanDiscoveryBrowser.normalizeIP(nonLoopback.address)
            let isV6 = cleanHost.contains(":")
            let otherNicSelf = await bridgeA.connectPairing(
                endpoint: ManualEndpoint(host: cleanHost, port: bridgeA.listenPort, isIPv6: isV6),
                databaseURL: dbA
            )
            XCTAssertFalse(otherNicSelf)
            XCTAssertTrue(bridgeA.runtimeNotice?.contains("不能与自己配对") == true)
        }
    }

    @MainActor
    func testRelayPairingIsUnavailableWithoutConfiguredRelay() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("dropcat-relay-pairing-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let db = directory.appendingPathComponent("relay.sqlite")
        let meta = directory.appendingPathComponent("relay-identity.txt")
        let store = DeviceIdentityStore(
            backend: InMemoryKeychainBackend(),
            keyTag: Data("com.dropcat.test.relay.\(UUID().uuidString)".utf8),
            metadataURL: meta
        )
        let bridge = CoreBridge()
        defer { bridge.stop() }

        let started = await bridge.startNetworkRuntime(identityStore: store, databaseURL: db, preferredPort: 0)
        XCTAssertTrue(started)

        // 未配置 Relay：配对候选为空且中继配对不可用。
        XCTAssertTrue(bridge.relayPairingPeers.isEmpty)
        XCTAssertFalse(bridge.relayPairingAvailable)

        let entered = await bridge.enterPairingMode(durationSeconds: 30, databaseURL: db, enableBonjour: false)
        XCTAssertTrue(entered)

        let invalidPrefix = String(repeating: "a", count: 16)
        let startedRelayPairing = await bridge.connectPairingViaRelay(prefix: invalidPrefix, databaseURL: db)
        XCTAssertFalse(startedRelayPairing)
        XCTAssertTrue(bridge.runtimeNotice?.contains("中继") == true)
        XCTAssertTrue(bridge.relayPairingPeers.isEmpty)

        // 退出配对模式后候选仍为空（无注册残留）。
        await bridge.exitPairingMode(databaseURL: db)
        XCTAssertFalse(bridge.pairingModeActive)
        XCTAssertTrue(bridge.relayPairingPeers.isEmpty)
    }

    private func directoryURL(_ url: URL) -> URL { url }
}
