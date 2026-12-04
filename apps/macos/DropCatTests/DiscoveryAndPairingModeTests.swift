import Foundation
import Network
import XCTest
@testable import DropCat

final class DiscoveryAndPairingModeTests: XCTestCase {
    @MainActor
    func testPairingModeEnterExitAndRejectInvalidDuration() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let dbURL = directory.appendingPathComponent("pairing-mode.sqlite")

        let bridge = CoreBridge()
        defer { bridge.stop() }

        XCTAssertFalse(bridge.pairingModeActive)
        XCTAssertEqual(bridge.pairingRemainingSeconds, 0)

        let zeroAccepted = await bridge.enterPairingMode(durationSeconds: 0, databaseURL: dbURL, enableBonjour: false)
        XCTAssertFalse(zeroAccepted)
        XCTAssertFalse(bridge.pairingModeActive)

        let excessiveAccepted = await bridge.enterPairingMode(durationSeconds: 601, databaseURL: dbURL, enableBonjour: false)
        XCTAssertFalse(excessiveAccepted)
        XCTAssertFalse(bridge.pairingModeActive)

        let entered = await bridge.enterPairingMode(durationSeconds: 120, databaseURL: dbURL, enableBonjour: false)
        XCTAssertTrue(entered)
        XCTAssertTrue(bridge.pairingModeActive)
        XCTAssertGreaterThan(bridge.pairingRemainingSeconds, 100)
        XCTAssertLessThanOrEqual(bridge.pairingRemainingSeconds, 120)
        XCTAssertEqual(bridge.discoveryStatus, .browsing)

        // 等待异步扫描计划加载完成
        let deadline = Date().addingTimeInterval(3)
        while bridge.discoveryScanPlan == .loading || bridge.discoveryScanPlan == .idle, Date() < deadline {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        guard case .loaded(let plan) = bridge.discoveryScanPlan else {
            return XCTFail("期望加载受限 IPv4 扫描计划，实际：\(bridge.discoveryScanPlan)")
        }
        XCTAssertEqual(plan.maxConcurrency, 16)
        XCTAssertEqual(plan.maxProbesPerSecond, 64)
        XCTAssertEqual(plan.interfaces.reduce(0) { $0 + $1.plannedCount }, plan.totalTargets)

        await bridge.exitPairingMode(databaseURL: dbURL)
        XCTAssertFalse(bridge.pairingModeActive)
        XCTAssertEqual(bridge.pairingRemainingSeconds, 0)
        XCTAssertEqual(bridge.discoveryStatus, .idle)
        XCTAssertTrue(bridge.discoveredCandidates.isEmpty)
    }

    func testManualEndpointParserValidatesIPv4IPv6AndRejectsInvalidInputs() {
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "192.168.1.25", port: "47890"),
            .success(ManualEndpoint(host: "192.168.1.25", port: 47890, isIPv6: false))
        )
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "[fe80::1]", port: "47890"),
            .success(ManualEndpoint(host: "fe80::1", port: 47890, isIPv6: true))
        )
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "  ", port: "47890"),
            .failure(.emptyHost)
        )
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "example.local", port: "47890"),
            .failure(.invalidIPAddress)
        )
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "192.168.1.25", port: "0"),
            .failure(.invalidPort)
        )
        XCTAssertEqual(
            ManualEndpointParser.parse(host: "192.168.1.25", port: "70000"),
            .failure(.invalidPort)
        )
    }

    func testAppBundleDeclaresChineseNameLocalNetworkAndBonjourServices() {
        let appBundle = Bundle(for: CoreBridge.self)
        XCTAssertEqual(appBundle.infoDictionary?["CFBundleDisplayName"] as? String, "DropCat")
        XCTAssertEqual(appBundle.infoDictionary?["CFBundleName"] as? String, "DropCat")
        XCTAssertEqual(appBundle.infoDictionary?["LSHasLocalizedDisplayName"] as? Bool, true)
        if let zhPath = appBundle.path(forResource: "InfoPlist", ofType: "strings", inDirectory: nil, forLocalization: "zh_CN"),
           let zhDict = NSDictionary(contentsOfFile: zhPath) as? [String: String] {
            XCTAssertEqual(zhDict["CFBundleDisplayName"], "抛猫")
            XCTAssertEqual(zhDict["CFBundleName"], "抛猫")
        } else {
            XCTFail("缺少 zh_CN.lproj/InfoPlist.strings 本地化配置")
        }
        let usage = appBundle.object(forInfoDictionaryKey: "NSLocalNetworkUsageDescription") as? String
        XCTAssertNotNil(usage)
        XCTAssertTrue(usage?.contains("抛猫") == true || usage?.contains("DropCat") == true)
        XCTAssertTrue(usage?.contains("点对点直连") == true || usage?.contains("peer-to-peer") == true)
        let services = appBundle.object(forInfoDictionaryKey: "NSBonjourServices") as? [String]
        XCTAssertEqual(services, ["_dropcat._tcp", "_dropcat-awdl._tcp"])
    }

    @MainActor
    func testPairingModeLifecycleIntegratesAwdlAndClearsAwdlCandidatesOnExit() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let dbURL = directory.appendingPathComponent("awdl-pairing-lifecycle.sqlite")

        let suiteName = "com.dropcat.tests.lifecycle.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let controller = AwdlTransportController(enableSystemNetwork: false)
        controller.start(rustListenPort: 47890, localDeviceIdPrefix: "0123456789abcdef")

        let bridge = CoreBridge(
            awdlPreferences: AwdlPreferenceStore(userDefaults: defaults),
            awdlController: controller
        )
        defer { bridge.stop() }

        // 即使关闭 Bonjour 开关，进入配对模式仍启动 AWDL 配对广播
        let entered = await bridge.enterPairingMode(durationSeconds: 120, databaseURL: dbURL, enableBonjour: false)
        XCTAssertTrue(entered)
        if case .pairing(_, let token, let did) = controller.currentAdvertiseMode {
            XCTAssertFalse(token.isEmpty)
            XCTAssertEqual(did, "0123456789abcdef")
        } else {
            XCTFail("期望 AWDL 进入配对广播模式，实际：\(controller.currentAdvertiseMode)")
        }

        // 模拟发现一台配对模式 AWDL 设备与一台仅存在性广播设备：仅前者进入配对候选列表
        let pairingPeer = AwdlDiscoveredPeer(
            id: "Mac-Peer|_dropcat-awdl._tcp|local.|awdl0",
            displayName: "Mac-Peer",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "Mac-Peer", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "awdl-peer-1"),
            serviceName: "Mac-Peer",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: "remote-tok",
            txtDeviceIdPrefix: "fedcba9876543210"
        )
        let presenceOnlyPeer = AwdlDiscoveredPeer(
            id: "dropcat-aaaaaaaa|_dropcat-awdl._tcp|local.|awdl0",
            displayName: "dropcat-aaaaaaaa",
            endpoint: AwdlEndpointRef(endpoint: .service(name: "dropcat-aaaaaaaa", type: "_dropcat-awdl._tcp", domain: "local.", interface: nil), stableIdentifier: "awdl-peer-2"),
            serviceName: "dropcat-aaaaaaaa",
            serviceType: "_dropcat-awdl._tcp",
            serviceDomain: "local.",
            interfaceName: "awdl0",
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "aaaaaaaaaaaaaaaa"
        )
        controller.onPeersChanged?([pairingPeer, presenceOnlyPeer])
        XCTAssertEqual(bridge.discoveredCandidates.count, 1)
        XCTAssertEqual(bridge.discoveredCandidates.first?.displayName, "Mac-Peer")
        XCTAssertEqual(bridge.discoveredCandidates.first?.source, .awdl)

        // 关闭 AWDL 开关后立即清空 AWDL 候选且控制器进入 disabled
        bridge.setAwdlP2PEnabled(false)
        XCTAssertTrue(bridge.discoveredCandidates.isEmpty)
        XCTAssertEqual(controller.state, .disabled)

        // 重新开启 AWDL 开关后恢复配对广播，退出配对模式后立刻停止广播并清空候选
        bridge.setAwdlP2PEnabled(true)
        XCTAssertEqual(controller.state, .listening)
        controller.onPeersChanged?([pairingPeer])
        XCTAssertEqual(bridge.discoveredCandidates.count, 1)

        await bridge.exitPairingMode(databaseURL: dbURL)
        XCTAssertEqual(controller.currentAdvertiseMode, .none)
        XCTAssertTrue(bridge.discoveredCandidates.isEmpty)
    }
}
