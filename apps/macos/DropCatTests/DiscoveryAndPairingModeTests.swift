import AppKit
import Foundation
import Network
import UserNotifications
import XCTest
@testable import DropCat

@MainActor
final class NotificationPermissionTests: XCTestCase {
    func testMapsSystemNotificationStates() {
        XCTAssertEqual(NotificationPermissionStatus(.notDetermined), .notDetermined)
        XCTAssertEqual(NotificationPermissionStatus(.denied), .denied)
        XCTAssertEqual(NotificationPermissionStatus(.authorized), .allowed)
        XCTAssertEqual(NotificationPermissionStatus(.provisional), .allowed)
    }

    func testExplicitRequestOnlyPromptsWhenUndeterminedAndRechecksSystem() async {
        var state = NotificationPermissionStatus.notDetermined
        var requests = 0
        var settingsOpens = 0
        let client = NotificationPermissionClient(
            status: { state },
            request: { requests += 1; state = .denied },
            openSettings: { settingsOpens += 1; return true }
        )
        let initial = await client.status()
        XCTAssertEqual(initial, .notDetermined)
        XCTAssertEqual(requests, 0)
        let declined = await client.requestIfUndetermined()
        XCTAssertEqual(declined, .denied)
        XCTAssertEqual(requests, 1)
        for known: NotificationPermissionStatus in [.denied, .allowed, .unavailable("无法查询")] {
            state = known
            let result = await client.requestIfUndetermined()
            XCTAssertEqual(result, known)
        }
        XCTAssertEqual(requests, 1)
        XCTAssertTrue(client.openSettings())
        XCTAssertEqual(settingsOpens, 1)
    }

    func testDeliveryNeverRequestsPermission() async {
        var state = NotificationPermissionStatus.notDetermined
        var requests = 0
        var delivered = 0
        let client = NotificationPermissionClient(
            status: { state },
            request: { requests += 1 },
            openSettings: { false }
        )
        await client.deliverIfAuthorized { delivered += 1 }
        state = .denied
        await client.deliverIfAuthorized { delivered += 1 }
        XCTAssertEqual(delivered, 0)
        state = .allowed
        await client.deliverIfAuthorized { delivered += 1 }
        XCTAssertEqual(delivered, 1)
        XCTAssertEqual(requests, 0)
    }

    func testNotificationSoundFallsBackOnlyWithoutSystemAuthorization() async {
        var state = NotificationPermissionStatus.denied
        var delivered = 0
        var localSounds = 0
        let client = NotificationPermissionClient(
            status: { state },
            request: { XCTFail("Incoming alerts must not request notification permission") },
            openSettings: { false }
        )
        for unauthorized: NotificationPermissionStatus in [.denied, .notDetermined, .unavailable("无法查询")] {
            state = unauthorized
            await client.deliverIfAuthorized(orElse: { localSounds += 1 }) { delivered += 1 }
        }
        XCTAssertEqual(delivered, 0)
        XCTAssertEqual(localSounds, 3)

        state = .allowed
        await client.deliverIfAuthorized(orElse: { localSounds += 1 }) { delivered += 1 }
        XCTAssertEqual(delivered, 1)
        XCTAssertEqual(localSounds, 3)
    }

    func testRequestErrorDoesNotClaimPermissionDenied() async {
        let client = NotificationPermissionClient(
            status: { .notDetermined },
            request: { throw CocoaError(.featureUnsupported) },
            openSettings: { false }
        )
        let result = await client.requestIfUndetermined()
        XCTAssertEqual(result, .unavailable("请求通知权限失败，请重试"))
        XCTAssertFalse(client.openSettings())
    }
}

@MainActor
final class LocalNetworkPermissionProbeTests: XCTestCase {
    private final class Driver {
        var events: [@MainActor (LocalNetworkPermissionProbe.Event) -> Void] = []
        var timeouts: [@MainActor () -> Void] = []
        var browserCancels = 0
        var timeoutCancels = 0

        @MainActor func makeProbe(supported: Bool = true) -> LocalNetworkPermissionProbe {
            LocalNetworkPermissionProbe(isSupported: supported, startBrowsing: { [weak self] event in
                self?.events.append(event)
                return { [weak self] in self?.browserCancels += 1 }
            }, scheduleTimeout: { [weak self] timeout in
                self?.timeouts.append(timeout)
                return { [weak self] in self?.timeoutCancels += 1 }
            })
        }
    }

    func testReadyDoesNotRequireResultsAndCanRecoverFromPolicyWaiting() {
        let driver = Driver()
        let probe = driver.makeProbe()
        var results: [LocalNetworkPermissionStatus] = []
        probe.start { results.append($0) }
        driver.events[0](.waiting(policyDenied: true))
        XCTAssertTrue(results.isEmpty)
        driver.events[0](.ready)
        driver.timeouts[0]()
        XCTAssertEqual(results, [.available])
        XCTAssertEqual(driver.browserCancels, 1)
        XCTAssertEqual(driver.timeoutCancels, 1)
    }

    func testTimeoutConfirmsPolicyRestrictionOnlyWhenStillBlocked() {
        let driver = Driver()
        let probe = driver.makeProbe()
        var results: [LocalNetworkPermissionStatus] = []
        probe.start { results.append($0) }
        driver.events[0](.waiting(policyDenied: true))
        driver.timeouts[0]()
        probe.start { results.append($0) }
        driver.events[1](.waiting(policyDenied: true))
        driver.events[1](.waiting(policyDenied: false))
        driver.timeouts[1]()
        probe.start { results.append($0) }
        driver.events[2](.failed(policyDenied: false))
        XCTAssertEqual(results, [.restricted, .inconclusive, .inconclusive])
    }

    func testCancelAndRetryDiscardOldCallbacksAndOldSystemsNeverBrowse() {
        let driver = Driver()
        let unsupported = driver.makeProbe(supported: false)
        unsupported.start { _ in XCTFail("旧系统不应探测") }
        XCTAssertTrue(driver.events.isEmpty)
        XCTAssertTrue(driver.timeouts.isEmpty)
        let probe = driver.makeProbe()
        var results: [LocalNetworkPermissionStatus] = []
        probe.start { results.append($0) }
        probe.start { results.append($0) }
        driver.events[0](.ready)
        driver.timeouts[0]()
        probe.cancel()
        driver.events[1](.ready)
        driver.timeouts[1]()
        XCTAssertTrue(results.isEmpty)
        XCTAssertEqual(driver.browserCancels, 2)
        XCTAssertEqual(driver.timeoutCancels, 2)
    }
}

@MainActor
final class PermissionOnboardingTests: XCTestCase {
    @MainActor
    private final class Driver {
        var notificationStatus: NotificationPermissionStatus = .notDetermined
        var notificationQueries = 0
        var notificationRequests = 0
        var localSettingsOpens = 0
        var settingsOpenSucceeds = true
        var browserEvents: [@MainActor (LocalNetworkPermissionProbe.Event) -> Void] = []
        var timeout: (@MainActor () -> Void)?
        var onQuery: (() async -> NotificationPermissionStatus)?

        func makeModel(supportsLocalNetwork: Bool,
                       startupTimeout: Duration = .seconds(1)) -> PermissionOnboarding {
            let notifications = NotificationPermissionClient(status: {
                self.notificationQueries += 1
                if let onQuery = self.onQuery { return await onQuery() }
                return self.notificationStatus
            }, request: {
                self.notificationRequests += 1
            }, openSettings: { self.settingsOpenSucceeds })
            let probe = LocalNetworkPermissionProbe(isSupported: supportsLocalNetwork, startBrowsing: { event in
                self.browserEvents.append(event)
                return {}
            }, scheduleTimeout: { timeout in
                self.timeout = timeout
                return {}
            })
            return PermissionOnboarding(notifications: notifications, probe: probe,
                                        openLocalNetworkSettings: {
                self.localSettingsOpens += 1
                return self.settingsOpenSucceeds
            }, startupTimeoutDuration: startupTimeout)
        }
    }

    private func eventually(_ condition: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(2))
        while !condition() && clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertTrue(condition(), file: file, line: line)
    }

    func testSkippingOnlySuppressesGuideForCurrentLaunch() async {
        let driver = Driver()
        let model = driver.makeModel(supportsLocalNetwork: true)
        var releases = 0
        model.onStartupHandled = { releases += 1 }
        XCTAssertFalse(model.prepareForLaunch(applicationActive: false))
        model.windowActivityChanged(active: false, applicationActive: false)
        XCTAssertNil(model.presentation)
        XCTAssertFalse(model.canShowFollowingOnboarding)
        XCTAssertEqual(driver.notificationQueries, 0)
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { model.presentation == .startup }
        XCTAssertFalse(model.canShowFollowingOnboarding)
        XCTAssertEqual(model.notificationStatus, .notDetermined)
        XCTAssertEqual(model.localNetworkStatus, .unchecked)
        XCTAssertEqual(driver.notificationRequests, 0)
        XCTAssertTrue(driver.browserEvents.isEmpty)
        model.dismiss()
        XCTAssertTrue(model.canShowFollowingOnboarding)
        model.windowClosed()
        XCTAssertEqual(releases, 1)
        model.windowActivityChanged(active: true, applicationActive: true)
        XCTAssertNil(model.presentation)
        XCTAssertEqual(driver.notificationQueries, 1)

        let relaunched = driver.makeModel(supportsLocalNetwork: true)
        XCTAssertTrue(relaunched.prepareForLaunch(applicationActive: true))
        relaunched.windowActivityChanged(active: true, applicationActive: true)
        await eventually { relaunched.presentation == .startup }
        XCTAssertEqual(driver.notificationQueries, 2)
        XCTAssertEqual(driver.notificationRequests, 0)
        XCTAssertTrue(driver.browserEvents.isEmpty)
    }

    func testRevokedOrResetNotificationPermissionShowsGuideOnNextLaunch() async {
        let driver = Driver()
        driver.notificationStatus = .allowed
        let initiallyAuthorized = driver.makeModel(supportsLocalNetwork: true)
        initiallyAuthorized.windowActivityChanged(active: true, applicationActive: true)
        await eventually { initiallyAuthorized.notificationStatus == .allowed }
        XCTAssertNil(initiallyAuthorized.presentation)

        for status: NotificationPermissionStatus in [.denied, .notDetermined] {
            driver.notificationStatus = status
            let relaunched = driver.makeModel(supportsLocalNetwork: true)
            relaunched.windowActivityChanged(active: true, applicationActive: true)
            await eventually { relaunched.presentation == .startup }
            XCTAssertEqual(relaunched.notificationStatus, status)
        }
        XCTAssertEqual(driver.notificationQueries, 3)
        XCTAssertEqual(driver.notificationRequests, 0)
        XCTAssertTrue(driver.browserEvents.isEmpty)
    }

    func testAllowedNotificationsNeverOpenGuideOrProbeOnEitherSystemVersion() async {
        let driver = Driver()
        driver.notificationStatus = .allowed
        let older = driver.makeModel(supportsLocalNetwork: false)
        XCTAssertFalse(older.prepareForLaunch(applicationActive: true))
        older.windowActivityChanged(active: true, applicationActive: true)
        await eventually { older.notificationStatus == .allowed }
        XCTAssertNil(older.presentation)
        XCTAssertTrue(older.canShowFollowingOnboarding)
        older.checkLocalNetwork()
        XCTAssertTrue(driver.browserEvents.isEmpty)

        let upgraded = driver.makeModel(supportsLocalNetwork: true)
        var releases = 0
        upgraded.onStartupHandled = { releases += 1 }
        XCTAssertTrue(upgraded.prepareForLaunch(applicationActive: true))
        upgraded.windowActivityChanged(active: true, applicationActive: true)
        await eventually { releases == 1 }
        XCTAssertEqual(upgraded.notificationStatus, .allowed)
        XCTAssertNil(upgraded.presentation)
        XCTAssertTrue(driver.browserEvents.isEmpty)
    }

    func testTimeoutReleasesNetworkAndIgnoresLateNotificationResult() async {
        let driver = Driver()
        var pending: CheckedContinuation<NotificationPermissionStatus, Never>?
        driver.onQuery = { await withCheckedContinuation { pending = $0 } }
        let model = driver.makeModel(supportsLocalNetwork: true, startupTimeout: .milliseconds(150))
        var releases = 0
        model.onStartupHandled = { releases += 1 }
        XCTAssertTrue(model.prepareForLaunch(applicationActive: true))
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { pending != nil }
        await eventually { releases == 1 }
        pending?.resume(returning: .notDetermined)
        for _ in 0..<10 { await Task.yield() }
        XCTAssertNil(model.presentation)
        XCTAssertEqual(releases, 1)
        XCTAssertTrue(driver.browserEvents.isEmpty)
        XCTAssertEqual(driver.notificationRequests, 0)
    }

    func testUnavailableNotificationQueryOrPriorityContentDoesNotOpenGuide() async {
        let driver = Driver()
        driver.notificationStatus = .unavailable("无法查询")
        let model = driver.makeModel(supportsLocalNetwork: true)
        var releases = 0
        model.onStartupHandled = { releases += 1 }
        XCTAssertTrue(model.prepareForLaunch(applicationActive: true))
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { releases == 1 }
        XCTAssertNil(model.presentation)

        driver.notificationStatus = .notDetermined
        let interrupted = driver.makeModel(supportsLocalNetwork: true)
        interrupted.onStartupHandled = { releases += 1 }
        XCTAssertTrue(interrupted.prepareForLaunch(applicationActive: true))
        interrupted.windowActivityChanged(active: true, applicationActive: true)
        interrupted.yieldToMainContent()
        for _ in 0..<10 { await Task.yield() }
        XCTAssertNil(interrupted.presentation)
        XCTAssertEqual(releases, 2)
        XCTAssertTrue(driver.browserEvents.isEmpty)
        XCTAssertEqual(driver.notificationRequests, 0)
    }

    func testSettingsReturnRefreshesOnlyTheSelectedPermission() async {
        let driver = Driver()
        driver.notificationStatus = .denied
        let model = driver.makeModel(supportsLocalNetwork: true)
        var releases = 0
        model.onStartupHandled = { releases += 1 }
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { model.presentation == .startup }
        model.dismiss()
        model.openFromSettings()
        await eventually { model.notificationStatus == .denied }
        let initialQueries = driver.notificationQueries
        model.windowActivityChanged(active: false, applicationActive: false)
        model.windowActivityChanged(active: true, applicationActive: true)
        XCTAssertTrue(driver.browserEvents.isEmpty)

        model.checkLocalNetwork()
        driver.browserEvents[0](.waiting(policyDenied: true))
        driver.timeout?()
        XCTAssertEqual(model.localNetworkStatus, .restricted)
        driver.settingsOpenSucceeds = false
        model.openSystemSettings(for: .localNetwork)
        XCTAssertEqual(model.settingsFallback, .localNetwork)
        driver.settingsOpenSucceeds = true
        model.openSystemSettings(for: .localNetwork)
        XCTAssertNil(model.settingsFallback)
        model.windowActivityChanged(active: true, applicationActive: true)
        XCTAssertEqual(driver.browserEvents.count, 1, "没有离开应用时不应重新探测")
        model.windowActivityChanged(active: false, applicationActive: false)
        model.windowActivityChanged(active: true, applicationActive: true)
        XCTAssertEqual(driver.browserEvents.count, 1)
        XCTAssertEqual(model.localNetworkStatus, .unchecked)
        XCTAssertEqual(driver.notificationQueries, initialQueries)
        model.checkLocalNetwork()
        XCTAssertEqual(driver.browserEvents.count, 2)
        driver.browserEvents.last?(.ready)
        XCTAssertEqual(model.localNetworkStatus, .available)

        model.openSystemSettings(for: .notifications)
        model.windowActivityChanged(active: false, applicationActive: false)
        driver.notificationStatus = .allowed
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { model.notificationStatus == .allowed }
        XCTAssertEqual(driver.browserEvents.count, 2)
        XCTAssertEqual(driver.notificationQueries, initialQueries + 1)
        XCTAssertEqual(driver.notificationRequests, 0)
        model.dismiss()
        XCTAssertEqual(releases, 1, "从设置重开不应再次释放网络启动")
    }

    func testDismissedPageIgnoresLateResults() async {
        let driver = Driver()
        let model = driver.makeModel(supportsLocalNetwork: true)
        model.windowActivityChanged(active: true, applicationActive: true)
        await eventually { model.presentation == .startup }
        model.dismiss()

        var pending: CheckedContinuation<NotificationPermissionStatus, Never>?
        driver.onQuery = { await withCheckedContinuation { pending = $0 } }
        model.openFromSettings()
        await eventually { pending != nil }
        model.checkLocalNetwork()
        model.dismiss()
        driver.onQuery = nil
        model.openFromSettings()
        await eventually { model.notificationStatus == .notDetermined }
        driver.browserEvents[0](.ready)
        pending?.resume(returning: .denied)
        for _ in 0..<10 { await Task.yield() }
        XCTAssertEqual(model.localNetworkStatus, .unchecked)
        XCTAssertEqual(model.notificationStatus, .notDetermined)
    }
}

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
    func testBundleIncludesFullResolutionAppIcon() throws {
        let appBundle = Bundle(for: CoreBridge.self)
        XCTAssertEqual(appBundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String, "AppIcon.icns")
        let icon = try XCTUnwrap(DropCatAppIcon.image)
        XCTAssertEqual(Set(icon.representations.map(\.pixelsWide)), [16, 32, 64, 128, 256, 512, 1024])
        let menuBarIcon = try XCTUnwrap(DropCatAppIcon.menuBarImage)
        XCTAssertEqual(menuBarIcon.size, NSSize(width: 18, height: 18))
        XCTAssertFalse(menuBarIcon.isTemplate)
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

    func testIpv6DirectTransportKindFormattingAndNonRelaySemantics() {
        XCTAssertEqual(TransportKindModel(rawValue: 5), .ipv6Direct)
        XCTAssertFalse(TransportKindModel.ipv6Direct.isRelay)
        XCTAssertEqual(TransportKindModel.ipv6Direct.displayLabel, "IPv6 直连")

        let path = PeerTransportPath(
            transportKind: .ipv6Direct,
            address: "[240e:390::42]:47890",
            verified: true,
            rttMs: 18,
            isActive: true
        )
        XCTAssertEqual(path.displayTitle, "IPv6 直连 · [240e:390::42]:47890")

        let autoPeer = OnlinePeerInfo(
            deviceId: "peer-v6",
            displayName: "RemoteMac",
            address: "[240e:390::42]:47890",
            transportKind: .ipv6Direct,
            manualOverride: false
        )
        XCTAssertEqual(autoPeer.transportBadgeLabel, "IPv6 直连 · [240e:390::42]:47890")

        let manualPeer = OnlinePeerInfo(
            deviceId: "peer-v6",
            displayName: "RemoteMac",
            address: "[240e:390::42]:47890",
            transportKind: .ipv6Direct,
            manualOverride: true
        )
        XCTAssertEqual(manualPeer.transportBadgeLabel, "IPv6 直连 · [240e:390::42]:47890（手动）")
    }
}
