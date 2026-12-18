import CryptoKit
import Darwin
import Foundation
import Network
import Security
import XCTest
@testable import DropCat

// MARK: - 测试辅助桩

private final class FakeAwdlController: AwdlTransportControlling {
    struct ContextSnapshot: Equatable {
        let enabled: Bool
        let pairingModeActive: Bool
        let displayName: String
        let instanceToken: String?
        let hasPairedDevices: Bool
    }

    var state: AwdlTransportState = .idle
    var currentAdvertiseMode: AwdlAdvertiseMode = .none
    var activeBridgeCount: Int = 0
    var onStateChanged: ((AwdlTransportState) -> Void)?
    var onPeersChanged: (([AwdlDiscoveredPeer]) -> Void)?

    private(set) var startedPorts: [UInt16] = []
    private(set) var contextUpdates: [ContextSnapshot] = []
    private(set) var stopCallCount = 0
    private(set) var preparedOutboundPeerKeys: [String] = []
    var outboundBridgeHandler: ((NWEndpoint, String) -> Result<ManualEndpoint, AwdlBridgeError>)?
    var knownBridgePorts: Set<UInt16> = []

    func start(rustListenPort: UInt16, localDeviceIdPrefix: String?) {
        startedPorts.append(rustListenPort)
    }

    func updateContext(
        enabled: Bool,
        pairingModeActive: Bool,
        displayName: String,
        instanceToken: String?,
        hasPairedDevices: Bool
    ) {
        contextUpdates.append(ContextSnapshot(
            enabled: enabled,
            pairingModeActive: pairingModeActive,
            displayName: displayName,
            instanceToken: instanceToken,
            hasPairedDevices: hasPairedDevices
        ))
        if !enabled {
            currentAdvertiseMode = .none
            state = .disabled
        } else if pairingModeActive, let token = instanceToken {
            currentAdvertiseMode = .pairing(displayName: displayName, instanceToken: token, deviceIdPrefix: "0123456789abcdef")
            state = .listening
        } else if hasPairedDevices {
            currentAdvertiseMode = .presence(deviceIdPrefix: "0123456789abcdef")
            state = .listening
        } else {
            currentAdvertiseMode = .none
            state = .idle
        }
        onStateChanged?(state)
    }

    func prepareOutboundBridge(to endpoint: NWEndpoint, peerKey: String) -> Result<ManualEndpoint, AwdlBridgeError> {
        preparedOutboundPeerKeys.append(peerKey)
        if let handler = outboundBridgeHandler {
            return handler(endpoint, peerKey)
        }
        return .failure(.disabled)
    }

    func rewriteAddressIfBridged(_ address: String) -> String {
        AwdlAddressRewriter.rewrite(address, knownBridgePorts: knownBridgePorts)
    }

    func stop() {
        stopCallCount += 1
        currentAdvertiseMode = .none
        state = .idle
    }

    func emitPeers(_ peers: [AwdlDiscoveredPeer]) {
        onPeersChanged?(peers)
    }
}

/// 基于 POSIX `socketpair(AF_UNIX, SOCK_STREAM)` 的内存双端字节通道，用于确定性测试双向搬运、半关闭、大块传输与错误清理。
private func makeConnectedLoopbackPair() throws -> (LoopbackTcpByteChannel, LoopbackTcpByteChannel) {
    let listener = try PosixSingleUseLoopbackListener()
    let acceptExp = DispatchSemaphore(value: 0)
    final class Box: @unchecked Sendable {
        var accepted: Result<LoopbackTcpByteChannel, AwdlBridgeError>?
    }
    let box = Box()
    listener.acceptOnce(timeoutSeconds: 3.0) { result in
        box.accepted = result
        acceptExp.signal()
    }
    let client = try LoopbackTcpByteChannel.connectLoopback(port: listener.port, timeoutSeconds: 3.0)
    guard acceptExp.wait(timeout: .now() + 3.0) == .success, let result = box.accepted else {
        client.cancel()
        listener.cancel()
        throw AwdlBridgeError.acceptTimedOut
    }
    switch result {
    case .success(let server):
        return (client, server)
    case .failure(let err):
        client.cancel()
        throw err
    }
}

private func readAllBytes(from channel: AwdlByteChannel, expectedCount: Int, timeout: TimeInterval = 5.0) -> Data? {
    final class Collector: @unchecked Sendable {
        let lock = NSLock()
        var buffer = Data()
        var finished = false
        let sem = DispatchSemaphore(value: 0)
    }
    let collector = Collector()

    @Sendable func step() {
        channel.receive(maxLength: 32 * 1024) { data, isComplete, error in
            collector.lock.lock()
            if let data, !data.isEmpty {
                collector.buffer.append(data)
            }
            let reached = collector.buffer.count >= expectedCount
            let done = reached || isComplete || error != nil
            if done && !collector.finished {
                collector.finished = true
                collector.lock.unlock()
                collector.sem.signal()
                return
            }
            collector.lock.unlock()
            if !done {
                step()
            }
        }
    }

    step()
    guard collector.sem.wait(timeout: .now() + timeout) == .success else { return nil }
    return collector.buffer
}

private func sendAllBytes(to channel: AwdlByteChannel, data: Data, isComplete: Bool = false, timeout: TimeInterval = 5.0) -> Error? {
    let sem = DispatchSemaphore(value: 0)
    final class ErrBox: @unchecked Sendable {
        var error: Error?
    }
    let box = ErrBox()
    channel.send(data: data, isComplete: isComplete) { err in
        box.error = err
        sem.signal()
    }
    guard sem.wait(timeout: .now() + timeout) == .success else {
        return NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
    }
    return box.error
}

/// 可暂停发送回调，独立观测桥接提交顺序和窗口大小。
private final class ControlledAwdlByteChannel: AwdlByteChannel, @unchecked Sendable {
    struct Send {
        let data: Data
        let isComplete: Bool
        let complete: @Sendable (Error?) -> Void
    }

    private let lock = NSLock()
    private let sendReady = DispatchSemaphore(value: 0)
    private var reads: [Data]
    private var sends: [Send] = []

    init(reads: [Data] = []) {
        self.reads = reads
    }

    func receive(maxLength: Int, completion: @escaping @Sendable (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let data = reads.isEmpty ? nil : reads.removeFirst()
        lock.unlock()
        completion(data, data == nil, nil)
    }

    func send(data: Data, isComplete: Bool, completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        sends.append(Send(data: data, isComplete: isComplete, complete: completion))
        lock.unlock()
        sendReady.signal()
    }

    func nextSend(timeout: TimeInterval = 2) -> Send? {
        guard sendReady.wait(timeout: .now() + timeout) == .success else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return sends.removeFirst()
    }

    func cancel() {}
}

// MARK: - AWDL 综合单元测试

final class AwdlPeerToPeerTests: XCTestCase {
    // Task 1.1: 控制器启停回到 idle 且无残留监听器/浏览器
    @MainActor
    func testControllerStartStopReturnsToIdleWithoutLeakedListeners() {
        let controller = AwdlTransportController(enableSystemNetwork: false)
        XCTAssertEqual(controller.state, .idle)
        XCTAssertFalse(controller.hasActiveListener)
        XCTAssertFalse(controller.hasActiveBrowser)

        controller.start(rustListenPort: 47890, localDeviceIdPrefix: "aabbccdd11223344")
        controller.updateContext(
            enabled: true,
            pairingModeActive: true,
            displayName: "测试 Mac",
            instanceToken: "tok123456",
            hasPairedDevices: false
        )
        XCTAssertEqual(controller.state, .listening)
        XCTAssertEqual(
            controller.currentAdvertiseMode,
            .pairing(displayName: "测试 Mac", instanceToken: "tok123456", deviceIdPrefix: "aabbccdd11223344")
        )

        controller.stop()
        XCTAssertEqual(controller.state, .idle)
        XCTAssertEqual(controller.currentAdvertiseMode, .none)
        XCTAssertFalse(controller.hasActiveListener)
        XCTAssertFalse(controller.hasActiveBrowser)
    }

    @MainActor
    func testControllerUsesWifiRadioPowerRatherThanJoinedSsidState() {
        final class RadioStateBox: @unchecked Sendable {
            var status: AwdlWifiHardwareStatus = .poweredOn
        }
        let radio = RadioStateBox()
        let controller = AwdlTransportController(
            enableSystemNetwork: false,
            wifiHardwareStatusProvider: { radio.status }
        )

        // Wi-Fi 射频开启（即使未连接任何 Wi-Fi SSID）也必须就绪并允许 AWDL
        controller.start(rustListenPort: 47890, localDeviceIdPrefix: "aabbccdd11223344")
        controller.updateContext(
            enabled: true,
            pairingModeActive: true,
            displayName: "未连网的 Mac",
            instanceToken: "tok-no-ssid",
            hasPairedDevices: false
        )
        XCTAssertEqual(controller.state, .listening)

        // Wi-Fi 射频硬件真正关闭时才报告 wifiOff
        radio.status = .poweredOff
        controller.refreshWifiHardwareStatus()
        XCTAssertEqual(controller.state, .unavailable(.wifiOff))

        // 重新打开 Wi-Fi 射频立即恢复 listening
        radio.status = .poweredOn
        controller.refreshWifiHardwareStatus()
        XCTAssertEqual(controller.state, .listening)

        // 设备无 Wi-Fi 硬件时报告 unsupported
        radio.status = .noWifiHardware
        controller.refreshWifiHardwareStatus()
        XCTAssertEqual(controller.state, .unavailable(.unsupported))

        controller.stop()
    }

    // Task 2.1: 有界双向搬运器支持双向大块传输、半关闭与空闲超时清理
    func testBidirectionalBytePumpTransfersLargePayloadAndHandlesHalfClose() throws {
        let (appLeft, pumpLeft) = try makeConnectedLoopbackPair()
        let (pumpRight, appRight) = try makeConnectedLoopbackPair()
        defer {
            appLeft.cancel()
            appRight.cancel()
        }

        let closedExp = expectation(description: "pump closes cleanly after bidirectional EOF")
        let pump = BidirectionalBytePump(
            left: pumpLeft,
            right: pumpRight,
            chunkSize: 16 * 1024,
            idleTimeout: 10.0,
            onClosed: { closedExp.fulfill() }
        )
        pump.start()

        // 256 KiB 双向大块传输，验证跨多次 chunk 的背压与完整性
        let payloadAtoB = Data((0..<(256 * 1024)).map { UInt8($0 & 0xFF) })
        let payloadBtoA = Data((0..<(128 * 1024)).map { UInt8(($0 * 7) & 0xFF) })

        let recvBExp = expectation(description: "right received all A->B bytes")
        let recvAExp = expectation(description: "left received all B->A bytes")

        final class Results: @unchecked Sendable {
            var gotB: Data?
            var gotA: Data?
        }
        let results = Results()

        DispatchQueue.global().async {
            results.gotB = readAllBytes(from: appRight, expectedCount: payloadAtoB.count)
            recvBExp.fulfill()
        }
        DispatchQueue.global().async {
            results.gotA = readAllBytes(from: appLeft, expectedCount: payloadBtoA.count)
            recvAExp.fulfill()
        }

        XCTAssertNil(sendAllBytes(to: appLeft, data: payloadAtoB, isComplete: true))
        XCTAssertNil(sendAllBytes(to: appRight, data: payloadBtoA, isComplete: true))

        wait(for: [recvBExp, recvAExp, closedExp], timeout: 8.0)
        XCTAssertEqual(results.gotB, payloadAtoB)
        XCTAssertEqual(results.gotA, payloadBtoA)
    }

    func testBidirectionalBytePumpFillsBoundedWindowBeforeWriteCallbacks() throws {
        let window = BidirectionalBytePump.maxInFlightChunks
        let chunks = (0...window).map { Data([UInt8($0)]) }
        let left = ControlledAwdlByteChannel(reads: chunks)
        let right = ControlledAwdlByteChannel()
        let closed = DispatchSemaphore(value: 0)
        let pump = BidirectionalBytePump(left: left, right: right, idleTimeout: 15, onClosed: { closed.signal() })
        defer { pump.cancel() }
        pump.start()

        let reverseEOF = try XCTUnwrap(left.nextSend())
        XCTAssertTrue(reverseEOF.isComplete)
        reverseEOF.complete(nil)

        var inFlight: [ControlledAwdlByteChannel.Send] = []
        for data in chunks.prefix(window) {
            let send = try XCTUnwrap(right.nextSend())
            XCTAssertEqual(send.data, data)
            XCTAssertFalse(send.isComplete)
            inFlight.append(send)
        }
        XCTAssertNil(right.nextSend(timeout: 0.1), "window must pause before reading another chunk")

        inFlight.removeFirst().complete(nil)
        let tail = try XCTUnwrap(right.nextSend())
        XCTAssertEqual(tail.data, chunks.last)
        XCTAssertFalse(tail.isComplete)
        inFlight.removeFirst().complete(nil)
        let forwardEOF = try XCTUnwrap(right.nextSend())
        XCTAssertTrue(forwardEOF.isComplete)
        XCTAssertTrue(forwardEOF.data.isEmpty)

        // The bridge must not consider a direction finished until older callbacks drain.
        forwardEOF.complete(nil)
        XCTAssertEqual(closed.wait(timeout: .now() + 0.1), .timedOut)
        for send in inFlight { send.complete(nil) }
        tail.complete(nil)
        XCTAssertEqual(closed.wait(timeout: .now() + 2), .success)
    }

    func testLoopbackChannelDrainsQueuedWritesInOrderBeforeHalfClose() throws {
        var sockets = [Int32](repeating: -1, count: 2)
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else {
            XCTFail("socketpair failed: \(errno)")
            return
        }
        var smallBuffer: Int32 = 4 * 1024
        XCTAssertEqual(Darwin.setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &smallBuffer,
                                         socklen_t(MemoryLayout<Int32>.size)), 0)
        let sender = try LoopbackTcpByteChannel(fileDescriptor: sockets[0])
        let receiver = try LoopbackTcpByteChannel(fileDescriptor: sockets[1])
        defer {
            sender.cancel()
            receiver.cancel()
        }
        let first = Data(repeating: 0x12, count: 256 * 1024)
        let second = Data(repeating: 0x34, count: 256 * 1024)
        let sentFirst = expectation(description: "first write completes")
        let sentSecond = expectation(description: "second write and half-close complete")
        sender.send(data: first, isComplete: false) { error in
            XCTAssertNil(error)
            sentFirst.fulfill()
        }
        sender.send(data: second, isComplete: true) { error in
            XCTAssertNil(error)
            sentSecond.fulfill()
        }

        // Read more than the payload to require EOF, not just the last data byte.
        XCTAssertEqual(readAllBytes(from: receiver, expectedCount: first.count + second.count + 1), first + second)
        wait(for: [sentFirst, sentSecond], timeout: 2, enforceOrder: true)
    }

    func testBidirectionalBytePumpTriggersIdleTimeoutCleanup() throws {
        let (appLeft, pumpLeft) = try makeConnectedLoopbackPair()
        let (pumpRight, appRight) = try makeConnectedLoopbackPair()
        defer {
            appLeft.cancel()
            appRight.cancel()
        }

        let closedExp = expectation(description: "pump closes on idle timeout")
        let pump = BidirectionalBytePump(
            left: pumpLeft,
            right: pumpRight,
            chunkSize: 4096,
            idleTimeout: 0.25,
            onClosed: { closedExp.fulfill() }
        )
        pump.start()

        wait(for: [closedExp], timeout: 3.0)
    }

    func testBidirectionalBytePumpClosesHalfClosedBlackholedBridgeWithinHalfCloseTimeout() throws {
        let (appLeft, pumpLeft) = try makeConnectedLoopbackPair()
        let (pumpRight, appRight) = try makeConnectedLoopbackPair()
        defer {
            appLeft.cancel()
            appRight.cancel()
        }

        let closedExp = expectation(description: "half-closed pump closes within halfCloseTimeout")
        let pump = BidirectionalBytePump(
            left: pumpLeft,
            right: pumpRight,
            chunkSize: 4096,
            idleTimeout: 30.0,
            halfCloseTimeout: 0.25,
            onClosed: { closedExp.fulfill() }
        )
        pump.start()

        // Local side sends EOF while remote side stays silently open (blackholed AWDL peer).
        XCTAssertNil(sendAllBytes(to: appLeft, data: Data(), isComplete: true))
        wait(for: [closedExp], timeout: 2.0)
    }

    // Task 2.2: 入站桥接只连向本地 Rust 监听端口且受并发上限约束
    func testInboundBridgeConnectsOnlyToRustListenPortAndEnforcesConcurrencyLimit() throws {
        final class RecordedPorts: @unchecked Sendable {
            let lock = NSLock()
            var ports: [UInt16] = []
            var serverSides: [LoopbackTcpByteChannel] = []
        }
        let recorded = RecordedPorts()

        let expectedRustPort: UInt16 = 47899
        let manager = AwdlBridgeManager(
            config: AwdlBridgeConfig(maxConcurrentBridges: 2, idleTimeout: 30.0),
            loopbackClientFactory: { port, _ in
                let (client, server) = try makeConnectedLoopbackPair()
                recorded.lock.lock()
                recorded.ports.append(port)
                recorded.serverSides.append(server)
                recorded.lock.unlock()
                return client
            }
        )
        defer {
            manager.stopAll()
            for s in recorded.serverSides { s.cancel() }
        }

        // 未配置 Rust 端口时拒绝入站
        let (c0, r0) = try makeConnectedLoopbackPair()
        defer { c0.cancel() }
        XCTAssertEqual(manager.handleInbound(remoteChannel: r0), .failure(.invalidTargetPort))

        manager.configureRustListenPort(expectedRustPort)

        let (c1, r1) = try makeConnectedLoopbackPair()
        let (c2, r2) = try makeConnectedLoopbackPair()
        let (c3, r3) = try makeConnectedLoopbackPair()
        defer { c1.cancel(); c2.cancel(); c3.cancel() }

        let res1 = manager.handleInbound(remoteChannel: r1)
        let res2 = manager.handleInbound(remoteChannel: r2)
        let res3 = manager.handleInbound(remoteChannel: r3)

        if case .success(let p1) = res1 { XCTAssertGreaterThan(p1, 0) } else { XCTFail("第一条入站桥接应成功") }
        if case .success(let p2) = res2 { XCTAssertGreaterThan(p2, 0) } else { XCTFail("第二条入站桥接应成功") }
        XCTAssertEqual(res3, .failure(.concurrencyLimitReached))
        XCTAssertEqual(manager.activeBridgeCount, 2)
        XCTAssertEqual(recorded.ports, [expectedRustPort, expectedRustPort])
    }

    // Task 2.3: 出站桥接分配不等于 Rust 监听端口的回环端口，并在未连入时自动超时清理
    func testOutboundBridgeAllocatesDistinctPortForwardsDataAndCleansUpUnaccepted() throws {
        let rustPort: UInt16 = 47890
        let (remotePeerApp, remotePeerPump) = try makeConnectedLoopbackPair()
        defer { remotePeerApp.cancel() }

        let manager = AwdlBridgeManager(
            config: AwdlBridgeConfig(
                maxConcurrentBridges: 4,
                outboundAcceptTimeout: 0.4,
                idleTimeout: 10.0
            ),
            remoteChannelFactory: { _, _, completion in
                completion(.success(remotePeerPump))
            }
        )
        defer { manager.stopAll() }
        manager.configureRustListenPort(rustPort)

        let dummyEndpoint = NWEndpoint.service(name: "Peer", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil)

        // 1. 成功路径：Rust 客户端连入临时回环端口，字节透明转发到远端通道
        let prep = manager.prepareOutboundBridge(to: dummyEndpoint, peerKey: "peer-1")
        guard case .success(let endpoint) = prep else {
            return XCTFail("准备出站桥接失败：\(prep)")
        }
        XCTAssertEqual(endpoint.host, "127.0.0.1")
        XCTAssertGreaterThan(endpoint.port, 0)
        XCTAssertNotEqual(endpoint.port, rustPort)
        XCTAssertTrue(manager.isKnownAwdlLoopbackPort(endpoint.port))

        let localRustClient = try LoopbackTcpByteChannel.connectLoopback(port: endpoint.port, timeoutSeconds: 2.0)
        defer { localRustClient.cancel() }

        let msg = Data("hello-via-awdl-bridge".utf8)
        XCTAssertNil(sendAllBytes(to: localRustClient, data: msg, isComplete: false))
        let received = readAllBytes(from: remotePeerApp, expectedCount: msg.count, timeout: 3.0)
        XCTAssertEqual(received, msg)

        // 2. 未连入超时清理：不连入第二个桥接端口，等待超时后 pendingOutboundCount 归零
        let prepTimeout = manager.prepareOutboundBridge(to: dummyEndpoint, peerKey: "peer-timeout")
        guard case .success = prepTimeout else {
            return XCTFail("准备第二个出站桥接失败：\(prepTimeout)")
        }
        XCTAssertGreaterThanOrEqual(manager.pendingOutboundCount, 1)

        let deadline = Date().addingTimeInterval(2.0)
        while manager.pendingOutboundCount > 0 && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        XCTAssertEqual(manager.pendingOutboundCount, 0)
    }

    // Task 2.4 & Task 5.2 (桥接层): 重复启停无残留；关闭新桥接时保留已建立连接至自然断开
    func testBridgeManagerStopAllAndDisablePreservesEstablishedBridges() throws {
        final class ServerHolder: @unchecked Sendable {
            var servers: [LoopbackTcpByteChannel] = []
        }
        let holder = ServerHolder()
        let manager = AwdlBridgeManager(
            config: AwdlBridgeConfig(maxConcurrentBridges: 4, idleTimeout: 30.0),
            loopbackClientFactory: { _, _ in
                let (client, server) = try makeConnectedLoopbackPair()
                holder.servers.append(server)
                return client
            }
        )
        defer {
            manager.stopAll()
            for s in holder.servers { s.cancel() }
        }
        manager.configureRustListenPort(47890)

        let (remoteApp, remoteCh) = try makeConnectedLoopbackPair()
        defer { remoteApp.cancel() }
        guard case .success = manager.handleInbound(remoteChannel: remoteCh) else {
            return XCTFail("已有入站连接应建立成功")
        }
        XCTAssertEqual(manager.activeBridgeCount, 1)

        // 关闭开关（拒绝新建桥接）：已有连接保持存活，新建入站与出站全部拒绝
        manager.setAcceptingNewBridges(false)
        XCTAssertEqual(manager.activeBridgeCount, 1)

        let (rejectedApp, rejectedCh) = try makeConnectedLoopbackPair()
        defer { rejectedApp.cancel() }
        XCTAssertEqual(manager.handleInbound(remoteChannel: rejectedCh), .failure(.disabled))

        let dummyEndpoint = NWEndpoint.service(name: "Peer", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil)
        XCTAssertEqual(manager.prepareOutboundBridge(to: dummyEndpoint, peerKey: "p"), .failure(.disabled))

        // 验证已有连接仍能继续收发数据
        let payload = Data("still-alive-after-switch-off".utf8)
        XCTAssertNil(sendAllBytes(to: remoteApp, data: payload))
        XCTAssertEqual(readAllBytes(from: holder.servers[0], expectedCount: payload.count, timeout: 3.0), payload)

        // stopAll() 彻底清理所有桥接并支持重复调用
        manager.stopAll()
        XCTAssertEqual(manager.activeBridgeCount, 0)
        XCTAssertEqual(manager.pendingOutboundCount, 0)
        manager.stopAll()
        XCTAssertEqual(manager.activeBridgeCount, 0)
    }

    // Task 3.1 & 3.2: AWDL 候选展示文案、自过滤与双通道按 did 去重优先
    func testCandidateMergerDeduplicatesByDidPrioritizesAwdlAndPreservesFallback() {
        let ep = AwdlEndpointRef(
            endpoint: .service(name: "Mac-B", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil),
            stableIdentifier: "awdl-mac-b"
        )
        let awdlPeer = AwdlDiscoveredPeer(
            id: "Mac-B|_dropcat-awdl._tcp|local.|awdl0",
            displayName: "Mac-B",
            endpoint: ep,
            serviceName: "Mac-B",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: "instB",
            txtDeviceIdPrefix: "1122334455667788"
        )
        let awdlCandidate = awdlPeer.toDiscoveredCandidate()
        XCTAssertEqual(awdlCandidate.source, .awdl)
        XCTAssertEqual(awdlCandidate.subtitleDescription, "AWDL 点对点 · 绕过接入点隔离 · 未经身份认证")

        let bonjourSame = DiscoveredCandidate(
            id: "Mac-B|_dropcat._tcp|local.|en0",
            displayName: "Mac-B",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "Mac-B",
            serviceType: "_dropcat._tcp",
            serviceDomain: "local.",
            deviceIdPrefix: "1122334455667788"
        )
        let bonjourDifferent = DiscoveredCandidate(
            id: "Win-C|_dropcat._tcp|local.|en0",
            displayName: "Win-C",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "Win-C",
            serviceType: "_dropcat._tcp",
            serviceDomain: "local.",
            deviceIdPrefix: "abcdef0123456789"
        )
        let bonjourMissingDid = DiscoveredCandidate(
            id: "Legacy-D|_dropcat._tcp|local.|en0",
            displayName: "Legacy-D",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "Legacy-D",
            serviceType: "_dropcat._tcp",
            serviceDomain: "local.",
            deviceIdPrefix: nil
        )
        let awdlInvalidDid = DiscoveredCandidate(
            id: "awdl|NoDid",
            displayName: "NoDid-Mac",
            interfaceDescription: "绕过接入点隔离",
            source: .awdl,
            deviceIdPrefix: "not-hex!",
            awdlEndpoint: ep
        )

        let merged = CandidateMerger.merge(
            bonjourCandidates: [bonjourSame, bonjourDifferent, bonjourMissingDid],
            awdlCandidates: [awdlCandidate, awdlInvalidDid]
        )

        // Mac-B 被合并为 1 条 AWDL 候选并保留 Bonjour 回退；其余 3 条保持独立；AWDL 全部排在 Bonjour 之前
        XCTAssertEqual(merged.count, 4)
        XCTAssertEqual(merged[0].source, .awdl)
        XCTAssertEqual(merged[1].source, .awdl)
        XCTAssertEqual(merged[2].source, .bonjour)
        XCTAssertEqual(merged[3].source, .bonjour)

        let macB = merged.first(where: { $0.displayName == "Mac-B" })
        XCTAssertEqual(macB?.source, .awdl)
        XCTAssertEqual(macB?.fallbackBonjour?.serviceName, "Mac-B")
        XCTAssertEqual(macB?.fallbackBonjour?.interfaceDescription, "en0")
    }

    // Task 3.3: connectToCandidate 优先走 AWDL 出站桥接，失败时回退 Bonjour
    @MainActor
    func testConnectToCandidatePrioritizesAwdlAndFallsBackToBonjourOnBridgeFailure() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("awdl-connect.sqlite")

        let suiteName = "com.dropcat.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let fakeController = FakeAwdlController()
        var connectedEndpoints: [ManualEndpoint] = []

        let bridge = CoreBridge(
            awdlPreferences: AwdlPreferenceStore(userDefaults: defaults),
            awdlController: fakeController,
            pairingConnectOverride: { endpoint in
                connectedEndpoints.append(endpoint)
                return true
            },
            bonjourResolveOverride: { _ in
                .success(ResolvedBonjourService(
                    endpoints: [ManualEndpoint(host: "192.168.10.22", port: 47890, isIPv6: false)],
                    bestEndpoint: ManualEndpoint(host: "192.168.10.22", port: 47890, isIPv6: false),
                    txtInstanceToken: "instB",
                    txtDeviceIdPrefix: "1122334455667788"
                ))
            }
        )
        defer { bridge.stop() }

        let entered = await bridge.enterPairingMode(durationSeconds: 120, databaseURL: dbURL, enableBonjour: false)
        XCTAssertTrue(entered)

        let ep = AwdlEndpointRef(
            endpoint: .service(name: "Peer-Mac", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil),
            stableIdentifier: "peer-mac-awdl"
        )
        let candidateWithFallback = DiscoveredCandidate(
            id: "awdl|peer-mac",
            displayName: "Peer-Mac",
            interfaceDescription: "绕过接入点隔离",
            source: .awdl,
            deviceIdPrefix: "1122334455667788",
            instanceToken: "instB",
            awdlEndpoint: ep,
            fallbackBonjour: BonjourFallbackInfo(
                serviceName: "Peer-Mac",
                serviceType: "_dropcat._tcp",
                serviceDomain: "local.",
                interfaceDescription: "en0"
            )
        )

        // 1. AWDL 桥接成功时优先使用桥接回环端点
        fakeController.outboundBridgeHandler = { _, _ in
            .success(ManualEndpoint(host: "127.0.0.1", port: 54321, isIPv6: false))
        }
        await bridge.connectToCandidate(candidateWithFallback)
        XCTAssertEqual(connectedEndpoints, [ManualEndpoint(host: "127.0.0.1", port: 54321, isIPv6: false)])

        // 2. AWDL 桥接失败时自动回退至 Bonjour 解析端点
        fakeController.outboundBridgeHandler = { _, _ in
            .failure(.remoteConnectionFailed("AWDL 超时"))
        }
        await bridge.connectToCandidate(candidateWithFallback)
        XCTAssertEqual(
            connectedEndpoints.last,
            ManualEndpoint(host: "192.168.10.22", port: 47890, isIPv6: false)
        )
    }

    // Task 4.1: 存在性广播与配对模式广播的 TXT 最小化边界与启停条件
    func testAdvertiseModeMinimalTxtAndActivationConditions() {
        // 开关关闭：不广播
        XCTAssertEqual(
            AwdlTransportController.computeDesiredAdvertiseMode(
                enabled: false,
                pairingModeActive: true,
                displayName: "我的 Mac",
                instanceToken: "tok1",
                localDeviceIdPrefix: "0123456789abcdef",
                hasPairedDevices: true
            ),
            .none
        )

        // 空闲且无已配对设备：不广播
        XCTAssertEqual(
            AwdlTransportController.computeDesiredAdvertiseMode(
                enabled: true,
                pairingModeActive: false,
                displayName: "我的 Mac",
                instanceToken: nil,
                localDeviceIdPrefix: "0123456789abcdef",
                hasPairedDevices: false
            ),
            .none
        )

        // 非配对模式且有已配对设备：存在性广播，仅中性名 + did，严禁泄露显示名或敏感内容
        let presenceMode = AwdlTransportController.computeDesiredAdvertiseMode(
            enabled: true,
            pairingModeActive: false,
            displayName: "敏感电脑名",
            instanceToken: nil,
            localDeviceIdPrefix: "0123456789abcdef",
            hasPairedDevices: true
        )
        XCTAssertEqual(presenceMode, .presence(deviceIdPrefix: "0123456789abcdef"))
        let presenceDesc = presenceMode.makeServiceDescriptor()
        XCTAssertEqual(presenceDesc?.name, "dropcat-01234567")
        XCTAssertEqual(presenceDesc?.txtRecords, ["did": "0123456789abcdef"])
        XCTAssertNil(presenceDesc?.txtRecords["inst"])

        // 配对模式：包含 inst 与 did
        let pairingMode = AwdlTransportController.computeDesiredAdvertiseMode(
            enabled: true,
            pairingModeActive: true,
            displayName: "测试 Mac",
            instanceToken: "tok999",
            localDeviceIdPrefix: "0123456789abcdef",
            hasPairedDevices: true
        )
        let pairingDesc = pairingMode.makeServiceDescriptor()
        XCTAssertEqual(pairingDesc?.name, "测试 Mac")
        XCTAssertEqual(pairingDesc?.txtRecords, ["inst": "tok999", "did": "0123456789abcdef"])
    }

    // Task 4.2: AwdlReconnectCoordinator 离线触发、指数退避、上线重置、忽略未配对设备
    @MainActor
    func testReconnectCoordinatorTriggersOfflineBackoffResetsOnOnlineAndIgnoresUnpaired() async {
        var now = Date(timeIntervalSince1970: 1_000)
        var attempts: [String] = []
        var nextResult = false

        let coordinator = AwdlReconnectCoordinator(
            nowProvider: { now },
            reconnectHandler: { deviceId, _ in
                attempts.append(deviceId)
                return nextResult
            }
        )

        let pairedId = "1122334455667788aabbccddeeff00112233445566778899aabbccddeeff0011"
        let pairedDevice = HistoricalDevice(
            id: pairedId,
            name: "Mac-B",
            note: nil,
            address: "172.18.143.87:47890",
            pairingState: .available
        )
        let pendingDevice = HistoricalDevice(
            id: "ffeeddccbbaa998800112233445566778899aabbccddeeff0011223344556677",
            name: "Unconfirmed",
            note: nil,
            address: nil,
            pairingState: .pendingConfirmation
        )

        let pairedPeer = AwdlDiscoveredPeer(
            id: "p1",
            displayName: "dropcat-11223344",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-11223344", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "p1"),
            serviceName: "dropcat-11223344",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "1122334455667788"
        )
        let strangerPeer = AwdlDiscoveredPeer(
            id: "p2",
            displayName: "dropcat-99998888",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-99998888", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "p2"),
            serviceName: "dropcat-99998888",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "9999888877776666"
        )
        let pendingPeer = AwdlDiscoveredPeer(
            id: "p3",
            displayName: "dropcat-ffeeddcc",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-ffeeddcc", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "p3"),
            serviceName: "dropcat-ffeeddcc",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "ffeeddccbbaa9988"
        )

        // 首次评估：仅触发已配对且 Available 的设备，忽略陌生与未完成配对设备
        _ = await coordinator.evaluate(
            pairedDevices: [pairedDevice, pendingDevice],
            onlineDeviceIds: [],
            discoveredPeers: [pairedPeer, strangerPeer, pendingPeer]
        )
        XCTAssertEqual(attempts, [pairedId])

        // 2 秒后处于 5 秒退避期内：不得重复触发
        now = now.addingTimeInterval(2)
        _ = await coordinator.evaluate(
            pairedDevices: [pairedDevice],
            onlineDeviceIds: [],
            discoveredPeers: [pairedPeer]
        )
        XCTAssertEqual(attempts.count, 1)

        // 5 秒后退避到期：触发第 2 次
        now = now.addingTimeInterval(4)
        _ = await coordinator.evaluate(
            pairedDevices: [pairedDevice],
            onlineDeviceIds: [],
            discoveredPeers: [pairedPeer]
        )
        XCTAssertEqual(attempts.count, 2)

        // 6 秒后处于 10 秒退避期内：不得触发
        now = now.addingTimeInterval(6)
        _ = await coordinator.evaluate(
            pairedDevices: [pairedDevice],
            onlineDeviceIds: [],
            discoveredPeers: [pairedPeer]
        )
        XCTAssertEqual(attempts.count, 2)

        // 设备上线后清空退避；再次离线时立即重新触发
        _ = await coordinator.evaluate(
            pairedDevices: [pairedDevice],
            onlineDeviceIds: [pairedId],
            discoveredPeers: [pairedPeer]
        )
        nextResult = true
        let triggeredAfterReset = await coordinator.evaluate(
            pairedDevices: [pairedDevice],
            onlineDeviceIds: [],
            discoveredPeers: [pairedPeer]
        )
        XCTAssertEqual(triggeredAfterReset, [pairedId])
        XCTAssertEqual(attempts.count, 3)

        // 退避上限封顶 60s
        XCTAssertEqual(AwdlReconnectCoordinator.backoffDelay(forFailures: 1), 5)
        XCTAssertEqual(AwdlReconnectCoordinator.backoffDelay(forFailures: 2), 10)
        XCTAssertEqual(AwdlReconnectCoordinator.backoffDelay(forFailures: 5), 60)
        XCTAssertEqual(AwdlReconnectCoordinator.backoffDelay(forFailures: 10), 60)
    }

    // Task 4.3: 桥接回环地址改写为「AWDL 点对点」，未知端口保持原样
    func testAddressRewriterRewritesKnownBridgePortsOnly() {
        let known: Set<UInt16> = [51234, 51235]
        XCTAssertEqual(AwdlAddressRewriter.rewrite("127.0.0.1:51234", knownBridgePorts: known), "AWDL 点对点")
        XCTAssertEqual(AwdlAddressRewriter.rewrite("127.0.0.1:47890", knownBridgePorts: known), "127.0.0.1:47890")
        XCTAssertEqual(AwdlAddressRewriter.rewrite("192.168.1.25:51234", knownBridgePorts: known), "192.168.1.25:51234")
        XCTAssertEqual(AwdlAddressRewriter.rewrite("", knownBridgePorts: known), "")

        // 持久化地址：回环地址在重启后已不可直连，展示为「AWDL 点对点（上次连接）」
        XCTAssertEqual(AwdlAddressRewriter.rewriteStoredAddress("127.0.0.1:47890"), "AWDL 点对点（上次连接）")
        XCTAssertEqual(AwdlAddressRewriter.rewriteStoredAddress("[::1]:51234"), "AWDL 点对点（上次连接）")
        XCTAssertEqual(AwdlAddressRewriter.rewriteStoredAddress("192.168.1.25:47890"), "192.168.1.25:47890")
        XCTAssertEqual(AwdlAddressRewriter.rewriteStoredAddress("hostname.local:47890"), "hostname.local:47890")
        XCTAssertTrue(AwdlAddressRewriter.isLoopbackEndpoint("127.0.0.1:47890"))
        XCTAssertTrue(AwdlAddressRewriter.isLoopbackEndpoint("[::1]:1"))
        XCTAssertFalse(AwdlAddressRewriter.isLoopbackEndpoint("192.168.1.25:47890"))
        XCTAssertFalse(AwdlAddressRewriter.isLoopbackEndpoint(nil))

        // HistoricalDevice 展示地址同样改写，但保留原始 address 用于重连判断
        let stored = HistoricalDevice(
            id: "1122334455667788aabbccddeeff0011",
            name: "Mac-B",
            note: nil,
            address: "127.0.0.1:47890",
            pairingState: .available
        )
        XCTAssertEqual(stored.displayAddress, "AWDL 点对点（上次连接）")
        XCTAssertEqual(stored.address, "127.0.0.1:47890")
        XCTAssertTrue(stored.isAwdlStoredAddress)
    }

    func testMatchingAwdlPeerUsesDeviceIdPrefix() {
        let deviceId = "1122334455667788aabbccddeeff00112233445566778899aabbccddeeff0011"
        let matchingPeer = AwdlDiscoveredPeer(
            id: "peer-match",
            displayName: "dropcat-11223344",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-11223344", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "peer-match"),
            serviceName: "dropcat-11223344",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "1122334455667788"
        )
        let otherPeer = AwdlDiscoveredPeer(
            id: "peer-other",
            displayName: "dropcat-99998888",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-99998888", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "peer-other"),
            serviceName: "dropcat-99998888",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "9999888877776666"
        )

        XCTAssertEqual(CoreBridge.matchingAwdlPeer(deviceId: deviceId, in: [otherPeer, matchingPeer])?.id, "peer-match")
        XCTAssertNil(CoreBridge.matchingAwdlPeer(deviceId: deviceId, in: [otherPeer]))
        XCTAssertNil(CoreBridge.matchingAwdlPeer(deviceId: "not-a-hex-id", in: [matchingPeer]))
    }

    // Task 5.1 & 5.2: 设置开关持久化（默认开启）与运行时即时联动
    @MainActor
    func testAwdlPreferencePersistenceAndRuntimeToggleCoordination() async throws {
        let suiteName = "com.dropcat.tests.pref.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        // 无历史键时默认开启
        let store1 = AwdlPreferenceStore(userDefaults: defaults)
        XCTAssertTrue(store1.isEnabled)

        let fakeController = FakeAwdlController()
        let bridge1 = CoreBridge(awdlPreferences: store1, awdlController: fakeController)
        defer { bridge1.stop() }
        XCTAssertTrue(bridge1.awdlP2PEnabled)

        // 关闭开关立即持久化并驱动控制器进入 disabled
        bridge1.setAwdlP2PEnabled(false)
        XCTAssertFalse(bridge1.awdlP2PEnabled)
        XCTAssertEqual(bridge1.awdlState, .disabled)
        XCTAssertEqual(fakeController.contextUpdates.last?.enabled, false)

        // 模拟应用重启：新建实例读取上次保存值（false）
        let store2 = AwdlPreferenceStore(userDefaults: defaults)
        XCTAssertFalse(store2.isEnabled)
        let fakeController2 = FakeAwdlController()
        let bridge2 = CoreBridge(awdlPreferences: store2, awdlController: fakeController2)
        defer { bridge2.stop() }
        XCTAssertFalse(bridge2.awdlP2PEnabled)
        XCTAssertEqual(bridge2.awdlState, .disabled)

        // 运行时重新开启无需重启：立即恢复
        bridge2.setAwdlP2PEnabled(true)
        XCTAssertTrue(bridge2.awdlP2PEnabled)
        XCTAssertEqual(fakeController2.contextUpdates.last?.enabled, true)
    }

    // Task 5.3 & 6.1: 降级与诊断状态文案映射
    func testDiagnosticStateMappingDistinguishesDisabledWifiOffUnsupportedAndPermissionDenied() {
        XCTAssertEqual(AwdlTransportState.disabled.shortLabel, "AWDL 已关闭")
        XCTAssertEqual(AwdlTransportState.unavailable(.wifiOff).shortLabel, "Wi-Fi 未开启")
        XCTAssertEqual(AwdlTransportState.unavailable(.unsupported).shortLabel, "系统不支持")
        XCTAssertEqual(AwdlTransportState.unavailable(.permissionDenied).shortLabel, "本地网络权限被拒绝")
        XCTAssertTrue(AwdlTransportState.unavailable(.wifiOff).bannerMessage.contains("Wi-Fi 未开启"))
        XCTAssertTrue(AwdlTransportState.disabled.bannerMessage.contains("已在设置中关闭"))

        XCTAssertEqual(AwdlTransportController.classifyNWError(.posix(.EPERM)), .permissionDenied)
        XCTAssertEqual(AwdlTransportController.classifyNWError(.posix(.ENETDOWN)), .wifiOff)
        XCTAssertEqual(AwdlTransportController.classifyNWError(.posix(.ENOTSUP)), .unsupported)
        XCTAssertEqual(
            AwdlTransportController.classifyNWError(.dns(DNSServiceErrorType(kDNSServiceErr_PolicyDenied))),
            .permissionDenied
        )
    }

    // 端到端集成测试：两个真实 Rust CoreBridge 经由 AwdlBridgeManager（出站回环 -> 入站回环）完成双向 TLS 1.3 + SAS 配对、在线地址改写与文件传输
    @MainActor
    func testEndToEndRustMutualTlsPairingAndMessagingThroughAwdlBridge() async throws {
        final class TestKeychain: KeychainIdentityBackend, @unchecked Sendable {
            private let lock = NSLock()
            private var entries: [Data: (P256.Signing.PrivateKey, SecKey)] = [:]
            func loadPrivateKey(tag: Data) throws -> SecKey? {
                lock.lock(); defer { lock.unlock() }; return entries[tag]?.1
            }
            func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel) {
                let key = P256.Signing.PrivateKey()
                let attrs: [String: Any] = [
                    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                    kSecAttrKeySizeInBits as String: 256,
                ]
                var err: Unmanaged<CFError>?
                guard let secKey = SecKeyCreateWithData(key.x963Representation as CFData, attrs as CFDictionary, &err) else {
                    throw DeviceIdentityError.keyMissingOrInaccessible("test key failed")
                }
                lock.lock(); entries[tag] = (key, secKey); lock.unlock()
                return (secKey, .softwareKeychain)
            }
            func deletePrivateKey(tag: Data) throws {
                lock.lock(); entries.removeValue(forKey: tag); lock.unlock()
            }
            func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data {
                lock.lock()
                let matched = entries.values.first(where: { CFEqual($0.1, privateKey) })?.0
                lock.unlock()
                guard let key = matched else { throw DeviceIdentityError.publicKeyEncodingFailed }
                return key.publicKey.x963Representation
            }
            func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data {
                lock.lock()
                let matched = entries.values.first(where: { CFEqual($0.1, privateKey) })?.0
                lock.unlock()
                guard let key = matched else { throw DeviceIdentityError.signingFailed("missing") }
                return try key.signature(for: message).derRepresentation
            }
        }

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let dbA = dir.appendingPathComponent("a.sqlite")
        let dbB = dir.appendingPathComponent("b.sqlite")
        let storeA = DeviceIdentityStore(backend: TestKeychain(), keyTag: Data("com.dropcat.awdl.e2e.a.\(UUID().uuidString)".utf8), metadataURL: dir.appendingPathComponent("a.id"))
        let storeB = DeviceIdentityStore(backend: TestKeychain(), keyTag: Data("com.dropcat.awdl.e2e.b.\(UUID().uuidString)".utf8), metadataURL: dir.appendingPathComponent("b.id"))

        // 模拟一条 AWDL 无线链路：A 出站桥接 -> B 入站桥接 -> B 的 Rust TLS 监听端口
        let managerB = AwdlBridgeManager()
        let managerA = AwdlBridgeManager(remoteChannelFactory: { _, _, completion in
            do {
                let (sideA, sideB) = try makeConnectedLoopbackPair()
                switch managerB.handleInbound(remoteChannel: sideB) {
                case .success:
                    completion(.success(sideA))
                case .failure(let err):
                    sideA.cancel()
                    completion(.failure(err))
                }
            } catch let err as AwdlBridgeError {
                completion(.failure(err))
            } catch {
                completion(.failure(.remoteConnectionFailed(error.localizedDescription)))
            }
        })

        let suiteA = "com.dropcat.e2e.a.\(UUID().uuidString)"
        let suiteB = "com.dropcat.e2e.b.\(UUID().uuidString)"
        let defaultsA = UserDefaults(suiteName: suiteA)!
        let defaultsB = UserDefaults(suiteName: suiteB)!
        defer {
            defaultsA.removePersistentDomain(forName: suiteA)
            defaultsB.removePersistentDomain(forName: suiteB)
        }

        let ctrlA = AwdlTransportController(bridgeManager: managerA, enableSystemNetwork: false)
        let ctrlB = AwdlTransportController(bridgeManager: managerB, enableSystemNetwork: false)
        let bridgeA = CoreBridge(awdlPreferences: AwdlPreferenceStore(userDefaults: defaultsA), awdlController: ctrlA)
        let bridgeB = CoreBridge(awdlPreferences: AwdlPreferenceStore(userDefaults: defaultsB), awdlController: ctrlB)
        defer {
            bridgeA.stop()
            bridgeB.stop()
        }

        let startedA = await bridgeA.startNetworkRuntime(identityStore: storeA, databaseURL: dbA, preferredPort: 0)
        let startedB = await bridgeB.startNetworkRuntime(identityStore: storeB, databaseURL: dbB, preferredPort: 0)
        XCTAssertTrue(startedA)
        XCTAssertTrue(startedB)

        let enteredA = await bridgeA.enterPairingMode(durationSeconds: 120, databaseURL: dbA, enableBonjour: false)
        let enteredB = await bridgeB.enterPairingMode(durationSeconds: 120, databaseURL: dbB, enableBonjour: false)
        XCTAssertTrue(enteredA)
        XCTAssertTrue(enteredB)

        let epB = AwdlEndpointRef(
            endpoint: .service(name: "Mac-B", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil),
            stableIdentifier: "e2e-mac-b"
        )
        let candidateB = DiscoveredCandidate(
            id: "awdl|e2e-mac-b",
            displayName: "Mac-B",
            interfaceDescription: "绕过接入点隔离",
            source: .awdl,
            awdlEndpoint: epB
        )
        await bridgeA.connectToCandidate(candidateB)

        // 等待双方到达短码核对阶段且 SAS 一致，且配对面板地址被改写为「AWDL 点对点」
        let sasDeadline = Date().addingTimeInterval(6.0)
        while Date() < sasDeadline {
            if bridgeA.activePairing.phase == .awaitingConfirmation && bridgeB.activePairing.phase == .awaitingConfirmation {
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        XCTAssertEqual(bridgeA.activePairing.phase, .awaitingConfirmation)
        XCTAssertEqual(bridgeB.activePairing.phase, .awaitingConfirmation)
        XCTAssertFalse(bridgeA.activePairing.sasCode.isEmpty)
        XCTAssertEqual(bridgeA.activePairing.sasCode, bridgeB.activePairing.sasCode)
        XCTAssertEqual(bridgeA.activePairing.peerAddress, "AWDL 点对点")
        XCTAssertEqual(bridgeB.activePairing.peerAddress, "AWDL 点对点")

        // 双方确认短码完成配对，在线地址均展示为「AWDL 点对点」
        let confirmedA = await bridgeA.confirmActivePairing()
        let confirmedB = await bridgeB.confirmActivePairing()
        XCTAssertTrue(confirmedA)
        XCTAssertTrue(confirmedB)

        // 等待首次配对完成并落库
        let completedDeadline = Date().addingTimeInterval(6.0)
        while Date() < completedDeadline {
            if bridgeA.activePairing.phase == .completed && bridgeB.activePairing.phase == .completed {
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        XCTAssertEqual(bridgeA.activePairing.phase, .completed)
        XCTAssertEqual(bridgeB.activePairing.phase, .completed)

        let peerBId = bridgeA.activePairing.peerId
        let peerAId = bridgeB.activePairing.peerId
        XCTAssertFalse(peerBId.isEmpty)
        XCTAssertFalse(peerAId.isEmpty)

        // 模拟跨机 AWDL 重连：A 通过 AWDL 出站桥接向已配对设备 B 发起固定 SPKI 双向 TLS 1.3 重连
        let bridgePrep = ctrlA.prepareOutboundBridge(to: epB.endpoint, peerKey: "e2e-reconnect-b")
        guard case .success(let reconnectEndpoint) = bridgePrep else {
            return XCTFail("准备 AWDL 重连桥接失败：\(bridgePrep)")
        }
        let reconnected = await bridgeA.connectPaired(deviceId: peerBId, endpoint: reconnectEndpoint, databaseURL: dbA)
        XCTAssertTrue(reconnected)

        let onlineDeadline = Date().addingTimeInterval(6.0)
        while Date() < onlineDeadline {
            if bridgeA.onlinePeerInfo(for: peerBId)?.transportKind == .awdl
                && bridgeB.onlinePeerInfo(for: peerAId)?.transportKind == .awdl
                && bridgeA.peerPathsByDevice[peerBId]?.contains(where: { $0.transportKind == .awdl && $0.isActive }) == true {
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        XCTAssertGreaterThanOrEqual(ctrlA.activeBridgeCount, 1)
        XCTAssertGreaterThanOrEqual(ctrlB.activeBridgeCount, 1)
        XCTAssertEqual(bridgeA.onlineDevices.first?.address, "AWDL 点对点")
        XCTAssertEqual(bridgeB.onlineDevices.first?.address, "AWDL 点对点")
        // Task 4.1：双方 Rust TransportRegistry 必须识别为真正的 AWDL 通道，且路径快照中不含 127.0.0.1。
        XCTAssertEqual(bridgeA.onlineDevices.first?.transportKind, .awdl)
        XCTAssertEqual(bridgeB.onlineDevices.first?.transportKind, .awdl)
        let pathsA = bridgeA.peerPathsByDevice[peerBId] ?? []
        XCTAssertTrue(pathsA.contains(where: { $0.transportKind == .awdl && $0.isActive }))
        XCTAssertTrue(pathsA.allSatisfy { !$0.address.hasPrefix("127.0.0.1") })

        // 经由 AWDL 桥接通道发送 AEAD 端到端加密文本消息
        let msgId = await bridgeA.sendMessage(to: peerBId, text: "经由 AWDL 透明桥接发送的加密消息", databaseURL: dbA)
        XCTAssertNotNil(msgId)

        // 在切换到 LAN 前，经 AWDL 桥接发送超过 1 MiB 的文件，验证双方状态和接收内容。
        await bridgeA.openChat(peerId: peerBId, databaseURL: dbA)
        await bridgeB.openChat(peerId: peerAId, databaseURL: dbB)
        let source = dir.appendingPathComponent("awdl-payload.bin")
        let downloadDir = dir.appendingPathComponent("downloads-b", isDirectory: true)
        let payload = Data((0..<(1024 * 1024 + 17)).map { UInt8($0 % 251) })
        try payload.write(to: source)

        let sentRequestId = await bridgeA.sendFiles(to: peerBId, fileURLs: [source], databaseURL: dbA)
        let requestId = try XCTUnwrap(sentRequestId, bridgeA.chatErrorNotice ?? "未发出文件邀约")
        let offerDeadline = Date().addingTimeInterval(6.0)
        while Date() < offerDeadline && !bridgeB.pendingFileOffers.contains(where: { $0.requestId == requestId }) {
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        let offer = try XCTUnwrap(bridgeB.pendingFileOffers.first(where: { $0.requestId == requestId }), "未收到 AWDL 文件邀约")
        XCTAssertEqual(offer.peerId, peerAId)
        XCTAssertEqual(offer.totalBytes, UInt64(payload.count))
        guard await bridgeB.acceptFileOffer(requestId: requestId, saveDirectory: downloadDir, databaseURL: dbB) else {
            return XCTFail(bridgeB.runtimeNotice ?? "无法接受 AWDL 文件邀约")
        }

        let transferDeadline = Date().addingTimeInterval(10.0)
        while Date() < transferDeadline {
            if bridgeA.activeChatFiles.contains(where: { $0.requestId == requestId && $0.status == .completed })
                && bridgeB.activeChatFiles.contains(where: { $0.requestId == requestId && $0.status == .completed }) {
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        let outgoing = bridgeA.activeChatFiles.first(where: { $0.requestId == requestId })
        let incoming = bridgeB.activeChatFiles.first(where: { $0.requestId == requestId })
        XCTAssertEqual(outgoing?.status, .completed, outgoing?.error ?? "发送端未完成 AWDL 文件传输")
        XCTAssertEqual(incoming?.status, .completed, incoming?.error ?? "接收端未完成 AWDL 文件传输")
        XCTAssertEqual(try Data(contentsOf: downloadDir.appendingPathComponent(source.lastPathComponent)), payload)
        XCTAssertEqual(bridgeA.onlinePeerInfo(for: peerBId)?.transportKind, .awdl)
        XCTAssertEqual(bridgeB.onlinePeerInfo(for: peerAId)?.transportKind, .awdl)

        // Task 4.2：当前会话手动切换 AWDL -> LAN，验证 manualOverride 生效且展示徽标带「手动」。
        let lanTarget = PeerTransportPath(
            transportKind: .lan,
            address: "127.0.0.1:\(bridgeB.listenPort)",
            verified: true,
            rttMs: 2,
            isActive: false
        )
        let switched = await bridgeA.switchPeerTransport(deviceId: peerBId, to: lanTarget)
        XCTAssertTrue(switched)
        let switchDeadline = Date().addingTimeInterval(6.0)
        while Date() < switchDeadline {
            if let info = bridgeA.onlinePeerInfo(for: peerBId),
               info.transportKind == .lan && info.manualOverride {
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }
        let switchedInfo = bridgeA.onlinePeerInfo(for: peerBId)
        XCTAssertEqual(switchedInfo?.transportKind, .lan)
        XCTAssertEqual(switchedInfo?.manualOverride, true)
        XCTAssertTrue(switchedInfo?.transportBadgeLabel.contains("手动") == true)
    }

    // Task 4.1 & 4.2: 桥接端口注册/注销时序与通道徽标/路径文案验证
    func testBridgeLoopbackRegistrationAndTransportLabels() throws {
        let lockedLog = NSLock()
        var registeredPorts: [UInt16] = []
        var unregisteredPorts: [UInt16] = []

        let manager = AwdlBridgeManager(
            config: AwdlBridgeConfig(outboundAcceptTimeout: 0.4, handshakeTimeout: 1.0, idleTimeout: 5.0),
            remoteChannelFactory: { _, _, completion in
                completion(.failure(.remoteConnectionFailed("stub")))
            }
        )
        manager.configureRustListenPort(47890)
        manager.setLoopbackTransportRegistrationCallbacks(
            register: { port, _ in
                lockedLog.lock()
                registeredPorts.append(port)
                lockedLog.unlock()
            },
            unregister: { port in
                lockedLog.lock()
                unregisteredPorts.append(port)
                lockedLog.unlock()
            }
        )

        let ep = NWEndpoint.service(name: "Test", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil)
        let prep = manager.prepareOutboundBridge(to: ep, peerKey: "peer-1")
        guard case .success(let endpoint) = prep else {
            return XCTFail("准备出站桥接失败")
        }
        // 返回给 Rust 之前即已完成登记。
        lockedLog.lock()
        let wasRegisteredBeforeReturn = registeredPorts.contains(endpoint.port)
        lockedLog.unlock()
        XCTAssertTrue(wasRegisteredBeforeReturn)

        // 停止桥接后必须触发注销清理。
        manager.stopAll(drainTimeout: 1.0)
        lockedLog.lock()
        let wasUnregistered = unregisteredPorts.contains(endpoint.port)
        lockedLog.unlock()
        XCTAssertTrue(wasUnregistered)

        // 校验 UI 文案与 RTT 展示格式。
        let awdlInfo = OnlinePeerInfo(
            deviceId: "d1",
            displayName: "Mac",
            address: "AWDL 点对点",
            transportKind: .awdl,
            manualOverride: false,
            hasActiveFileTransfer: true
        )
        XCTAssertEqual(awdlInfo.transportBadgeLabel, "AWDL 点对点")
        XCTAssertTrue(awdlInfo.hasActiveFileTransfer)

        let manualLan = OnlinePeerInfo(
            deviceId: "d1",
            displayName: "Mac",
            address: "192.168.1.9:47890",
            transportKind: .lan,
            manualOverride: true,
            hasActiveFileTransfer: false
        )
        XCTAssertEqual(manualLan.transportBadgeLabel, "局域网 · 192.168.1.9:47890（手动）")

        let relayInfo = OnlinePeerInfo(
            deviceId: "d2",
            displayName: "Win",
            address: "relay",
            transportKind: .relay,
            manualOverride: false,
            hasActiveFileTransfer: false
        )
        XCTAssertEqual(relayInfo.transportBadgeLabel, "公网中继（小文件）")

        let manualRelay = OnlinePeerInfo(
            deviceId: "d2",
            displayName: "Win",
            address: "relay",
            transportKind: .relay,
            manualOverride: true,
            hasActiveFileTransfer: false
        )
        XCTAssertEqual(manualRelay.transportBadgeLabel, "公网中继（小文件·手动）")

        let deviceRelay = OnlinePeerInfo(
            deviceId: "d2",
            displayName: "Win",
            address: "relay-device-id",
            transportKind: .deviceRelay,
            relayDeviceName: "客厅 Mac"
        )
        XCTAssertEqual(deviceRelay.transportBadgeLabel, "经 客厅 Mac 中继")
        XCTAssertNotEqual(deviceRelay.transportKind.systemImageName, relayInfo.transportKind.systemImageName)

        let lanPath = PeerTransportPath(
            transportKind: .lan,
            address: "192.168.1.9:47890",
            verified: true,
            rttMs: 4,
            isActive: false
        )
        XCTAssertEqual(lanPath.displayTitle, "局域网 · 192.168.1.9:47890")
        XCTAssertEqual(lanPath.rttLabel, "4 ms")
    }
}
