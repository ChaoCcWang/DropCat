import CoreWLAN
import Foundation
import Network

/// 本机 Wi-Fi 射频硬件电源状态（AWDL 仅要求 Wi-Fi 射频开启，不要求接入任何 Wi-Fi 网络/SSID）。
enum AwdlWifiHardwareStatus: Equatable, Sendable {
    case poweredOn
    case poweredOff
    case noWifiHardware
}

/// 基于 CoreWLAN 监听 Wi-Fi 射频真实硬件开关状态，避免将「已开 Wi-Fi 但未连入 SSID」误判为「Wi-Fi 未开启」。
private final class CoreWlanWifiPowerObserver: NSObject, CWEventDelegate, @unchecked Sendable {
    private let client = CWWiFiClient()
    private let onPowerChanged: @Sendable (AwdlWifiHardwareStatus) -> Void

    init(onPowerChanged: @escaping @Sendable (AwdlWifiHardwareStatus) -> Void) {
        self.onPowerChanged = onPowerChanged
        super.init()
    }

    static func queryCurrentStatus(using client: CWWiFiClient = .shared()) -> AwdlWifiHardwareStatus {
        let interfaces = client.interfaces() ?? (client.interface().map { [$0] } ?? [])
        guard !interfaces.isEmpty else {
            return .noWifiHardware
        }
        if interfaces.contains(where: { $0.powerOn() }) {
            return .poweredOn
        }
        return .poweredOff
    }

    func start() {
        client.delegate = self
        try? client.startMonitoringEvent(with: .powerDidChange)
    }

    func stop() {
        try? client.stopMonitoringEvent(with: .powerDidChange)
        client.delegate = nil
    }

    func powerStateDidChangeForWiFiInterface(withName interfaceName: String) {
        let status = Self.queryCurrentStatus(using: client)
        onPowerChanged(status)
    }
}

/// macOS 本地持久化「AWDL 点对点直连」用户开关（不修改跨平台 SQLite 设置结构与 Rust 核心）。
final class AwdlPreferenceStore: @unchecked Sendable {
    static let defaultKey = "com.dropcat.awdl.p2p.enabled"

    private let defaults: UserDefaults
    private let key: String

    init(userDefaults: UserDefaults = .standard, key: String = AwdlPreferenceStore.defaultKey) {
        self.defaults = userDefaults
        self.key = key
    }

    var isEnabled: Bool {
        get {
            if defaults.object(forKey: key) == nil {
                return true
            }
            return defaults.bool(forKey: key)
        }
        set {
            defaults.set(newValue, forKey: key)
        }
    }
}

/// AWDL 点对点不可用的诊断原因，供配对页与设置页区分展示。
enum AwdlUnavailableReason: Equatable, Sendable {
    case switchDisabled
    case wifiOff
    case unsupported
    case permissionDenied
    case listenerFailed(String)

    var statusTitle: String {
        switch self {
        case .switchDisabled:
            return "AWDL 已关闭"
        case .wifiOff:
            return "Wi-Fi 未开启"
        case .unsupported:
            return "系统不支持"
        case .permissionDenied:
            return "本地网络权限被拒绝"
        case .listenerFailed:
            return "AWDL 暂不可用"
        }
    }

    var diagnosticDescription: String {
        switch self {
        case .switchDisabled:
            return "AWDL 点对点直连已在设置中关闭。仍可使用基础 Bonjour 或手动 IP 连接。"
        case .wifiOff:
            return "Wi-Fi 未开启，AWDL 点对点直连不可用。开启 Wi-Fi 后将自动恢复，或继续使用有线 Bonjour / 手动 IP。"
        case .unsupported:
            return "当前设备硬件或企业策略不支持 AWDL 点对点直连，已降级为普通局域网与手动 IP 连接。"
        case .permissionDenied:
            return "本地网络权限被拒绝。请在“系统设置 → 隐私与安全性 → 本地网络”中允许抛猫，以启用 AWDL 点对点直连。"
        case .listenerFailed(let detail):
            return "AWDL 点对点通道启动失败（\(detail)），仍可使用基础 Bonjour 或手动 IP 连接。"
        }
    }
}

/// `AwdlTransportController` 的可观测状态机。
enum AwdlTransportState: Equatable, Sendable {
    case disabled
    case idle
    case listening
    case connecting
    case active(bridgeCount: Int)
    case unavailable(AwdlUnavailableReason)

    var shortLabel: String {
        switch self {
        case .disabled:
            return "AWDL 已关闭"
        case .idle:
            return "AWDL 待命"
        case .listening:
            return "AWDL 已就绪"
        case .connecting:
            return "AWDL 连接中"
        case .active(let count):
            return "AWDL 已连接（\(count)）"
        case .unavailable(let reason):
            return reason.statusTitle
        }
    }

    var bannerMessage: String {
        switch self {
        case .disabled:
            return AwdlUnavailableReason.switchDisabled.diagnosticDescription
        case .idle:
            return "AWDL 点对点通道待命中（仅在配对模式或存在已配对设备时启用）。"
        case .listening:
            return "AWDL 点对点已就绪（绕过 Wi-Fi 接入点隔离，不经过任何中继）。"
        case .connecting:
            return "正在通过 AWDL 点对点通道建立安全直连…"
        case .active(let count):
            return "当前有 \(count) 条 AWDL 点对点直连通道活跃（不经过任何中继）。"
        case .unavailable(let reason):
            return reason.diagnosticDescription
        }
    }
}

/// AWDL 服务广播模式：严格区分空闲（不广播）、已配对存在性（仅 `did`）与配对模式（`inst` + `did`）。
enum AwdlAdvertiseMode: Equatable, Sendable {
    case none
    case presence(deviceIdPrefix: String)
    case pairing(displayName: String, instanceToken: String, deviceIdPrefix: String?)

    struct ServiceDescriptor: Equatable, Sendable {
        let name: String
        let txtRecords: [String: String]
    }

    static func sanitizeDeviceIdPrefix(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed.count >= 8 else { return nil }
        let validHex = trimmed.allSatisfy { ch in
            (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f")
        }
        guard validHex else { return nil }
        return String(trimmed.prefix(16))
    }

    func makeServiceDescriptor() -> ServiceDescriptor? {
        switch self {
        case .none:
            return nil
        case .presence(let rawDid):
            guard let did = Self.sanitizeDeviceIdPrefix(rawDid) else { return nil }
            return ServiceDescriptor(
                name: "dropcat-\(did.prefix(8))",
                txtRecords: ["did": did]
            )
        case .pairing(let displayName, let instanceToken, let rawDid):
            let cleanToken = instanceToken.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanToken.isEmpty else { return nil }
            let cleanName = LanPairingAdvertiser.sanitizeDisplayName(displayName)
            var txt: [String: String] = ["inst": cleanToken]
            if let did = Self.sanitizeDeviceIdPrefix(rawDid) {
                txt["did"] = did
            }
            return ServiceDescriptor(name: cleanName, txtRecords: txt)
        }
    }
}

/// 通过 `_dropcat-awdl._tcp` 发现的原始对端条目（既可能是配对模式广播，也可能是已配对存在性广播）。
struct AwdlDiscoveredPeer: Equatable, Identifiable, Sendable {
    let id: String
    let displayName: String
    let endpoint: AwdlEndpointRef
    let serviceName: String
    let serviceType: String
    let serviceDomain: String
    let interfaceName: String
    let txtInstanceToken: String?
    let txtDeviceIdPrefix: String?

    /// 仅包含 `did`、不含配对令牌 `inst` 的条目属于存在性广播，绝不得直接作为配对候选展示。
    var isPairingAdvertised: Bool {
        guard let token = txtInstanceToken?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return false
        }
        return !token.isEmpty
    }

    func toDiscoveredCandidate() -> DiscoveredCandidate {
        DiscoveredCandidate(
            id: "awdl|\(id)",
            displayName: displayName,
            interfaceDescription: "绕过接入点隔离",
            source: .awdl,
            serviceName: serviceName,
            serviceType: serviceType,
            serviceDomain: serviceDomain,
            deviceIdPrefix: AwdlAdvertiseMode.sanitizeDeviceIdPrefix(txtDeviceIdPrefix),
            instanceToken: txtInstanceToken?.trimmingCharacters(in: .whitespacesAndNewlines),
            awdlEndpoint: endpoint,
            fallbackBonjour: nil
        )
    }
}

/// 合并基础 Wi-Fi Bonjour 与 AWDL 候选：相同有效 `did` 前缀合并为单一 AWDL 候选并保留回退信息；AWDL 排前。
enum CandidateMerger {
    static func merge(
        bonjourCandidates: [DiscoveredCandidate],
        awdlCandidates: [DiscoveredCandidate]
    ) -> [DiscoveredCandidate] {
        var bonjourByDid: [String: DiscoveredCandidate] = [:]
        var unmatchedBonjour: [DiscoveredCandidate] = []

        for candidate in bonjourCandidates {
            if let did = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(candidate.deviceIdPrefix) {
                if bonjourByDid[did] == nil {
                    bonjourByDid[did] = candidate
                }
            } else {
                unmatchedBonjour.append(candidate)
            }
        }

        var mergedAwdl: [DiscoveredCandidate] = []
        var consumedDids: Set<String> = []
        var seenAwdlDids: Set<String> = []

        for awdl in awdlCandidates {
            if let did = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(awdl.deviceIdPrefix) {
                if seenAwdlDids.contains(did) {
                    continue
                }
                seenAwdlDids.insert(did)
                consumedDids.insert(did)
                if let bonjour = bonjourByDid[did],
                   let sName = bonjour.serviceName,
                   let sType = bonjour.serviceType,
                   let sDomain = bonjour.serviceDomain {
                    let fallback = BonjourFallbackInfo(
                        serviceName: sName,
                        serviceType: sType,
                        serviceDomain: sDomain,
                        interfaceDescription: bonjour.interfaceDescription
                    )
                    mergedAwdl.append(DiscoveredCandidate(
                        id: awdl.id,
                        displayName: awdl.displayName,
                        interfaceDescription: awdl.interfaceDescription,
                        source: .awdl,
                        serviceName: awdl.serviceName,
                        serviceType: awdl.serviceType,
                        serviceDomain: awdl.serviceDomain,
                        deviceIdPrefix: did,
                        instanceToken: awdl.instanceToken,
                        awdlEndpoint: awdl.awdlEndpoint,
                        fallbackBonjour: fallback
                    ))
                } else {
                    mergedAwdl.append(awdl)
                }
            } else {
                mergedAwdl.append(awdl)
            }
        }

        var remainingBonjour: [DiscoveredCandidate] = unmatchedBonjour
        for (did, bonjour) in bonjourByDid where !consumedDids.contains(did) {
            remainingBonjour.append(bonjour)
        }

        mergedAwdl.sort { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }
        remainingBonjour.sort { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }
        return mergedAwdl + remainingBonjour
    }
}

/// 将已知的 AWDL 本地回环桥接地址（`127.0.0.1:<port>`）改写为「AWDL 点对点」，未知端口保持原样。
/// 当存在活跃 AWDL 桥接时，Rust 在 `PairingHello`/`SessionHello` 中会将回环端口替换为对端声明的监听端口
/// （`127.0.0.1:<peer_listen_port>`），因此 `hasActiveBridges == true` 时也将其识别为 AWDL 点对点。
enum AwdlAddressRewriter {
    static let displayLabel = "AWDL 点对点"
    static let storedLoopbackLabel = "AWDL 点对点（上次连接）"

    static func rewrite(
        _ address: String,
        knownBridgePorts: Set<UInt16>,
        hasActiveBridges: Bool = false
    ) -> String {
        guard hasActiveBridges || !knownBridgePorts.isEmpty else { return address }
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = loopbackPort(in: trimmed) else { return address }
        if knownBridgePorts.contains(port) || hasActiveBridges {
            return displayLabel
        }
        return address
    }

    /// 持久化的「最后已知地址」若是回环地址，只可能来自 AWDL 桥接；跨进程重启后桥接端口早已失效，
    /// 将其展示为「AWDL 点对点（上次连接）」，避免误导为可直连的本机地址。
    static func rewriteStoredAddress(_ address: String) -> String {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        return loopbackPort(in: trimmed) == nil ? address : storedLoopbackLabel
    }

    static func isLoopbackEndpoint(_ address: String?) -> Bool {
        guard let address else { return false }
        return loopbackPort(in: address.trimmingCharacters(in: .whitespacesAndNewlines)) != nil
    }

    /// 仅识别由本应用回环桥接产生的 `127.0.0.1:<port>` / `[::1]:<port>` 形式。
    private static func loopbackPort(in address: String) -> UInt16? {
        let prefix4 = "127.0.0.1:"
        let prefix6 = "[::1]:"
        let prefix6Bare = "::1:"
        let portPart: Substring
        if address.hasPrefix(prefix4) {
            portPart = address.dropFirst(prefix4.count)
        } else if address.hasPrefix(prefix6) {
            portPart = address.dropFirst(prefix6.count)
        } else if address.hasPrefix(prefix6Bare) {
            portPart = address.dropFirst(prefix6Bare.count)
        } else {
            return nil
        }
        guard let port = UInt16(portPart), port > 0 else { return nil }
        return port
    }
}

/// 已配对设备的 AWDL 自动重连协调器（离线触发、指数退避、上线重置、忽略未配对设备）。
@MainActor
final class AwdlReconnectCoordinator {
    typealias NowProvider = () -> Date
    typealias ReconnectHandler = (_ deviceId: String, _ peer: AwdlDiscoveredPeer) async -> Bool

    private struct BackoffRecord {
        var failures: Int
        var lastAttempt: Date
    }

    static let baseBackoffSeconds: TimeInterval = 5.0
    static let maxBackoffSeconds: TimeInterval = 60.0

    private let nowProvider: NowProvider
    private let reconnectHandler: ReconnectHandler
    private var records: [String: BackoffRecord] = [:]
    private var inflightDeviceIds: Set<String> = []
    private var isEnabled = true

    init(
        nowProvider: @escaping NowProvider = { Date() },
        reconnectHandler: @escaping ReconnectHandler
    ) {
        self.nowProvider = nowProvider
        self.reconnectHandler = reconnectHandler
    }

    static func backoffDelay(forFailures failures: Int) -> TimeInterval {
        guard failures > 0 else { return 0 }
        let shift = min(failures - 1, 6)
        let delay = baseBackoffSeconds * pow(2.0, Double(shift))
        return min(delay, maxBackoffSeconds)
    }

    func setEnabled(_ enabled: Bool) {
        isEnabled = enabled
        if !enabled {
            records.removeAll()
        }
    }

    func reset() {
        records.removeAll()
        inflightDeviceIds.removeAll()
    }

    /// 根据最新已配对列表、在线集合与 AWDL 发现列表评估是否应发起固定 SPKI 重连。
    /// 返回本次实际发起重连的 `deviceId` 列表，方便单元测试断言。
    @discardableResult
    func evaluate(
        pairedDevices: [HistoricalDevice],
        onlineDeviceIds: Set<String>,
        discoveredPeers: [AwdlDiscoveredPeer]
    ) async -> [String] {
        // 先为已上线或已不再处于 Available 状态的设备清除退避记录。
        let availableByPrefix: [String: HistoricalDevice] = Dictionary(
            uniqueKeysWithValues: pairedDevices.compactMap { device in
                guard device.pairingState == .available,
                      let prefix = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(String(device.id.prefix(16))) else {
                    return nil
                }
                return (prefix, device)
            }
        )

        for device in pairedDevices {
            if onlineDeviceIds.contains(device.id) || device.pairingState != .available {
                records.removeValue(forKey: device.id)
            }
        }

        guard isEnabled, !availableByPrefix.isEmpty, !discoveredPeers.isEmpty else {
            return []
        }

        let now = nowProvider()
        var triggered: [String] = []

        for peer in discoveredPeers {
            guard let peerDid = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(peer.txtDeviceIdPrefix),
                  let device = availableByPrefix[peerDid] else {
                // 未配对设备的存在性广播严禁触发连接或信任。
                continue
            }
            if onlineDeviceIds.contains(device.id) || inflightDeviceIds.contains(device.id) {
                continue
            }
            if let record = records[device.id] {
                let requiredDelay = Self.backoffDelay(forFailures: record.failures)
                if now.timeIntervalSince(record.lastAttempt) < requiredDelay {
                    continue
                }
            }

            inflightDeviceIds.insert(device.id)
            let ok = await reconnectHandler(device.id, peer)
            inflightDeviceIds.remove(device.id)

            if ok {
                // 已成功向 Rust 发起固定 SPKI 握手；若尚未立即上线则记录一次尝试防止 200ms 轮询风暴，上线后即清空。
                let currentFailures = (records[device.id]?.failures ?? 0) + 1
                records[device.id] = BackoffRecord(failures: currentFailures, lastAttempt: nowProvider())
                triggered.append(device.id)
            } else {
                let currentFailures = (records[device.id]?.failures ?? 0) + 1
                records[device.id] = BackoffRecord(failures: currentFailures, lastAttempt: nowProvider())
            }
        }

        return triggered
    }
}

/// 供 `CoreBridge` 持有并支持测试注入的 AWDL 传输控制器协议。
@MainActor
protocol AwdlTransportControlling: AnyObject {
    var state: AwdlTransportState { get }
    var currentAdvertiseMode: AwdlAdvertiseMode { get }
    var activeBridgeCount: Int { get }
    var onStateChanged: ((AwdlTransportState) -> Void)? { get set }
    var onPeersChanged: (([AwdlDiscoveredPeer]) -> Void)? { get set }

    func start(rustListenPort: UInt16, localDeviceIdPrefix: String?)
    func updateContext(
        enabled: Bool,
        pairingModeActive: Bool,
        displayName: String,
        instanceToken: String?,
        hasPairedDevices: Bool
    )
    func prepareOutboundBridge(to endpoint: NWEndpoint, peerKey: String) -> Result<ManualEndpoint, AwdlBridgeError>
    func rewriteAddressIfBridged(_ address: String) -> String
    func setLoopbackTransportRegistrationCallbacks(
        register: (@Sendable (UInt16, String?) -> Void)?,
        unregister: (@Sendable (UInt16) -> Void)?
    )
    func stop()
}

extension AwdlTransportControlling {
    func setLoopbackTransportRegistrationCallbacks(
        register: (@Sendable (UInt16, String?) -> Void)?,
        unregister: (@Sendable (UInt16) -> Void)?
    ) {}
}

/// macOS AWDL 点对点传输控制器：使用 `NWListener` / `NWBrowser`（`includePeerToPeer = true`）管理
/// `_dropcat-awdl._tcp` 发现、广播、Wi-Fi 状态监控及回环字节桥接。
@MainActor
final class AwdlTransportController: AwdlTransportControlling {
    static let serviceType = "_dropcat-awdl._tcp"
    static let serviceDomain = "local."

    private let bridgeManager: AwdlBridgeManager
    private let networkQueue = DispatchQueue(label: "com.dropcat.awdl.transport")
    private let enableSystemNetwork: Bool
    private let wifiHardwareStatusProvider: @Sendable () -> AwdlWifiHardwareStatus

    private var listener: NWListener?
    private var browser: NWBrowser?
    private var wifiPowerObserver: CoreWlanWifiPowerObserver?
    private var pathMonitor: NWPathMonitor?

    private var isStarted = false
    private var rustListenPort: UInt16 = 0
    private var localDeviceIdPrefix: String?
    private var isEnabled = true
    private var pairingModeActive = false
    private var displayName = "抛猫"
    private var instanceToken: String?
    private var hasPairedDevices = false
    private var wifiHardwareStatus: AwdlWifiHardwareStatus = .poweredOn
    private var discoveredPeers: [AwdlDiscoveredPeer] = []

    private(set) var state: AwdlTransportState = .idle {
        didSet {
            if oldValue != state {
                onStateChanged?(state)
            }
        }
    }
    private(set) var currentAdvertiseMode: AwdlAdvertiseMode = .none

    var activeBridgeCount: Int {
        bridgeManager.activeBridgeCount
    }

    var onStateChanged: ((AwdlTransportState) -> Void)?
    var onPeersChanged: (([AwdlDiscoveredPeer]) -> Void)?

    init(
        bridgeManager: AwdlBridgeManager = AwdlBridgeManager(),
        enableSystemNetwork: Bool = true,
        wifiHardwareStatusProvider: @escaping @Sendable () -> AwdlWifiHardwareStatus = {
            CoreWlanWifiPowerObserver.queryCurrentStatus()
        }
    ) {
        self.bridgeManager = bridgeManager
        self.enableSystemNetwork = enableSystemNetwork
        self.wifiHardwareStatusProvider = wifiHardwareStatusProvider
        self.bridgeManager.setOnActiveCountChanged { [weak self] count in
            Task { @MainActor [weak self] in
                self?.handleActiveBridgeCountChanged(count)
            }
        }
    }

    /// 供单元测试检查是否存在残留监听器或浏览器。
    var hasActiveListener: Bool { listener != nil }
    var hasActiveBrowser: Bool { browser != nil }

    /// 供单元测试模拟 Wi-Fi 射频硬件电源状态切换。
    func refreshWifiHardwareStatus() {
        let current = enableSystemNetwork ? wifiHardwareStatusProvider() : wifiHardwareStatusProvider()
        if wifiHardwareStatus != current {
            wifiHardwareStatus = current
            reconcileComponents()
        }
    }

    func start(rustListenPort: UInt16, localDeviceIdPrefix: String?) {
        self.rustListenPort = rustListenPort
        self.localDeviceIdPrefix = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(localDeviceIdPrefix)
        self.isStarted = rustListenPort > 0
        bridgeManager.configureRustListenPort(rustListenPort)

        guard isStarted else {
            stop()
            return
        }

        // AWDL 仅依赖 Wi-Fi 射频硬件电源开启，不要求连入任何基础 Wi-Fi SSID；
        // 使用 CoreWLAN 读取真实射频电源状态，避免未连 Wi-Fi 时被误判为「Wi-Fi 未开启」。
        wifiHardwareStatus = wifiHardwareStatusProvider()

        if enableSystemNetwork && wifiPowerObserver == nil {
            let observer = CoreWlanWifiPowerObserver { [weak self] newStatus in
                Task { @MainActor [weak self] in
                    guard let self, self.isStarted else { return }
                    if self.wifiHardwareStatus != newStatus {
                        self.wifiHardwareStatus = newStatus
                        self.reconcileComponents()
                    }
                }
            }
            observer.start()
            wifiPowerObserver = observer
        }

        if enableSystemNetwork && pathMonitor == nil {
            // 仅作为系统唤醒/网络变化时的辅助触发，绝不以 path.status 判定 Wi-Fi 射频是否关闭。
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self, self.isStarted else { return }
                    let current = self.wifiHardwareStatusProvider()
                    if self.wifiHardwareStatus != current {
                        self.wifiHardwareStatus = current
                        self.reconcileComponents()
                    }
                }
            }
            pathMonitor = monitor
            monitor.start(queue: networkQueue)
        }

        reconcileComponents()
    }

    func updateContext(
        enabled: Bool,
        pairingModeActive: Bool,
        displayName: String,
        instanceToken: String?,
        hasPairedDevices: Bool
    ) {
        self.isEnabled = enabled
        self.pairingModeActive = pairingModeActive
        self.displayName = displayName
        self.instanceToken = instanceToken
        self.hasPairedDevices = hasPairedDevices

        if !isStarted {
            currentAdvertiseMode = .none
            state = enabled ? .idle : .disabled
            return
        }

        reconcileComponents()
    }

    func prepareOutboundBridge(to endpoint: NWEndpoint, peerKey: String) -> Result<ManualEndpoint, AwdlBridgeError> {
        guard isEnabled else {
            return .failure(.disabled)
        }
        guard isStarted, rustListenPort > 0 else {
            return .failure(.invalidTargetPort)
        }
        if case .unavailable(let reason) = state, reason == .wifiOff || reason == .unsupported || reason == .permissionDenied {
            return .failure(.remoteConnectionFailed(reason.statusTitle))
        }
        if activeBridgeCount == 0 {
            state = .connecting
        }
        let result = bridgeManager.prepareOutboundBridge(to: endpoint, peerKey: peerKey)
        if case .failure = result {
            refreshOperationalState()
        }
        return result
    }

    func rewriteAddressIfBridged(_ address: String) -> String {
        AwdlAddressRewriter.rewrite(
            address,
            knownBridgePorts: bridgeManager.registeredLoopbackPortsSnapshot(),
            hasActiveBridges: bridgeManager.activeBridgeCount > 0
        )
    }

    func setLoopbackTransportRegistrationCallbacks(
        register: (@Sendable (UInt16, String?) -> Void)?,
        unregister: (@Sendable (UInt16) -> Void)?
    ) {
        bridgeManager.setLoopbackTransportRegistrationCallbacks(register: register, unregister: unregister)
    }

    func stop() {
        isStarted = false
        rustListenPort = 0
        stopWifiMonitor()
        stopListener()
        stopBrowser()
        bridgeManager.stopAll()
        currentAdvertiseMode = .none
        clearDiscoveredPeers()
        state = .idle
    }

    // MARK: - 内部状态与 Network.framework 协调

    nonisolated static func computeDesiredAdvertiseMode(
        enabled: Bool,
        pairingModeActive: Bool,
        displayName: String,
        instanceToken: String?,
        localDeviceIdPrefix: String?,
        hasPairedDevices: Bool
    ) -> AwdlAdvertiseMode {
        guard enabled else { return .none }
        if pairingModeActive, let token = instanceToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
            return .pairing(
                displayName: displayName,
                instanceToken: token,
                deviceIdPrefix: localDeviceIdPrefix
            )
        }
        if hasPairedDevices, let did = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(localDeviceIdPrefix) {
            return .presence(deviceIdPrefix: did)
        }
        return .none
    }

    private func reconcileComponents() {
        guard isStarted else {
            stopListener()
            stopBrowser()
            currentAdvertiseMode = .none
            clearDiscoveredPeers()
            state = .idle
            return
        }

        if !isEnabled {
            // 关闭开关：立即停止广播、浏览并拒绝新建桥接，但保留已建立的活跃连接至自然断开。
            bridgeManager.setAcceptingNewBridges(false)
            stopListener()
            stopBrowser()
            currentAdvertiseMode = .none
            clearDiscoveredPeers()
            state = .disabled
            return
        }

        bridgeManager.setAcceptingNewBridges(true)

        switch wifiHardwareStatus {
        case .poweredOff:
            stopListener()
            stopBrowser()
            currentAdvertiseMode = .none
            clearDiscoveredPeers()
            state = .unavailable(.wifiOff)
            return
        case .noWifiHardware:
            stopListener()
            stopBrowser()
            currentAdvertiseMode = .none
            clearDiscoveredPeers()
            state = .unavailable(.unsupported)
            return
        case .poweredOn:
            break
        }

        let desiredMode = Self.computeDesiredAdvertiseMode(
            enabled: isEnabled,
            pairingModeActive: pairingModeActive,
            displayName: displayName,
            instanceToken: instanceToken,
            localDeviceIdPrefix: localDeviceIdPrefix,
            hasPairedDevices: hasPairedDevices
        )
        let shouldBrowse = pairingModeActive || hasPairedDevices

        applyAdvertiseMode(desiredMode)

        if shouldBrowse {
            ensureBrowserStarted()
        } else {
            stopBrowser()
            clearDiscoveredPeers()
        }

        refreshOperationalState()
    }

    private func applyAdvertiseMode(_ mode: AwdlAdvertiseMode) {
        guard mode != currentAdvertiseMode || (mode != .none && enableSystemNetwork && listener == nil) else {
            return
        }
        currentAdvertiseMode = mode

        guard enableSystemNetwork else {
            return
        }

        guard let descriptor = mode.makeServiceDescriptor() else {
            stopListener()
            return
        }

        let nwService = NWListener.Service(
            name: descriptor.name,
            type: Self.serviceType,
            domain: Self.serviceDomain,
            txtRecord: NWTXTRecord(descriptor.txtRecords)
        )

        if let existing = listener {
            existing.service = nwService
            return
        }

        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        do {
            let newListener = try NWListener(using: parameters)
            newListener.service = nwService
            newListener.stateUpdateHandler = { [weak self, weak newListener] newState in
                Task { @MainActor [weak self] in
                    guard let self, let newListener, self.listener === newListener else { return }
                    self.handleListenerState(newState)
                }
            }
            newListener.newConnectionHandler = { [weak self] connection in
                guard let self else {
                    connection.cancel()
                    return
                }
                self.handleInboundConnection(connection)
            }
            listener = newListener
            newListener.start(queue: networkQueue)
        } catch {
            listener = nil
            state = .unavailable(Self.classifyError(error))
        }
    }

    private func ensureBrowserStarted() {
        guard enableSystemNetwork else { return }
        if browser != nil { return }

        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(
            type: Self.serviceType,
            domain: Self.serviceDomain
        )
        let parameters = NWParameters()
        parameters.includePeerToPeer = true
        let newBrowser = NWBrowser(for: descriptor, using: parameters)
        browser = newBrowser

        newBrowser.stateUpdateHandler = { [weak self, weak newBrowser] newState in
            Task { @MainActor [weak self] in
                guard let self, let newBrowser, self.browser === newBrowser else { return }
                switch newState {
                case .failed(let error):
                    self.stopBrowser()
                    self.state = .unavailable(Self.classifyNWError(error))
                case .waiting(let error):
                    let classified = Self.classifyNWError(error)
                    if classified == .permissionDenied || classified == .unsupported {
                        self.state = .unavailable(classified)
                    } else if classified == .wifiOff && self.wifiHardwareStatus == .poweredOff {
                        self.state = .unavailable(.wifiOff)
                    }
                case .ready:
                    self.refreshOperationalState()
                default:
                    break
                }
            }
        }

        newBrowser.browseResultsChangedHandler = { [weak self, weak newBrowser] results, _ in
            Task { @MainActor [weak self] in
                guard let self, let newBrowser, self.browser === newBrowser else { return }
                let localToken = self.instanceToken
                let localDid = self.localDeviceIdPrefix
                let peers = Self.parseBrowseResults(
                    results,
                    excludingInstanceToken: localToken,
                    excludingDeviceIdPrefix: localDid
                )
                if self.discoveredPeers != peers {
                    self.discoveredPeers = peers
                    self.onPeersChanged?(peers)
                }
            }
        }

        newBrowser.start(queue: networkQueue)
    }

    nonisolated static func parseBrowseResults(
        _ results: Set<NWBrowser.Result>,
        excludingInstanceToken: String?,
        excludingDeviceIdPrefix: String?
    ) -> [AwdlDiscoveredPeer] {
        results.compactMap { result in
            guard case .service(let name, let type, let domain, let interface) = result.endpoint else {
                return nil
            }
            var txtInst: String?
            var txtDid: String?
            if case .bonjour(let txtRecord) = result.metadata {
                txtInst = txtRecord["inst"]
                txtDid = txtRecord["did"]
            }
            if LanDiscoveryBrowser.shouldExcludeSelf(
                txtInstanceToken: txtInst,
                localInstanceToken: excludingInstanceToken
            ) || LanDiscoveryBrowser.shouldExcludeSelf(
                txtInstanceToken: txtDid,
                localInstanceToken: excludingDeviceIdPrefix
            ) {
                return nil
            }
            let ifaceName = interface?.name ?? "awdl0"
            let stableId = "\(name)|\(type)|\(domain)|\(ifaceName)"
            return AwdlDiscoveredPeer(
                id: stableId,
                displayName: name,
                endpoint: AwdlEndpointRef(endpoint: result.endpoint, stableIdentifier: stableId),
                serviceName: name,
                serviceType: type,
                serviceDomain: domain,
                interfaceName: ifaceName,
                txtInstanceToken: txtInst?.trimmingCharacters(in: .whitespacesAndNewlines),
                txtDeviceIdPrefix: AwdlAdvertiseMode.sanitizeDeviceIdPrefix(txtDid)
            )
        }
        .sorted { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }
    }

    private nonisolated func handleInboundConnection(_ connection: NWConnection) {
        connection.start(queue: networkQueue)
        let channel = NWConnectionByteChannel(connection: connection, queue: networkQueue, startImmediately: false)
        _ = bridgeManager.handleInbound(remoteChannel: channel)
    }

    private func handleListenerState(_ newState: NWListener.State) {
        switch newState {
        case .ready:
            refreshOperationalState()
        case .failed(let error):
            stopListener()
            state = .unavailable(Self.classifyNWError(error))
        case .waiting(let error):
            let reason = Self.classifyNWError(error)
            if reason == .permissionDenied || reason == .unsupported {
                state = .unavailable(reason)
            } else if reason == .wifiOff && wifiHardwareStatus == .poweredOff {
                state = .unavailable(.wifiOff)
            }
        default:
            break
        }
    }

    private func handleActiveBridgeCountChanged(_ count: Int) {
        guard isStarted else { return }
        if !isEnabled {
            state = .disabled
            return
        }
        if count > 0 {
            state = .active(bridgeCount: count)
        } else {
            refreshOperationalState()
        }
    }

    private func refreshOperationalState() {
        guard isStarted else {
            state = .idle
            return
        }
        if !isEnabled {
            state = .disabled
            return
        }
        switch wifiHardwareStatus {
        case .poweredOff:
            state = .unavailable(.wifiOff)
            return
        case .noWifiHardware:
            state = .unavailable(.unsupported)
            return
        case .poweredOn:
            break
        }
        let bridges = activeBridgeCount
        if bridges > 0 {
            state = .active(bridgeCount: bridges)
        } else if currentAdvertiseMode != .none || pairingModeActive || hasPairedDevices {
            state = .listening
        } else {
            state = .idle
        }
    }

    private func stopListener() {
        listener?.stateUpdateHandler = nil
        listener?.newConnectionHandler = nil
        listener?.service = nil
        listener?.cancel()
        listener = nil
    }

    private func stopBrowser() {
        browser?.stateUpdateHandler = nil
        browser?.browseResultsChangedHandler = nil
        browser?.cancel()
        browser = nil
    }

    private func stopWifiMonitor() {
        wifiPowerObserver?.stop()
        wifiPowerObserver = nil
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    private func clearDiscoveredPeers() {
        if !discoveredPeers.isEmpty {
            discoveredPeers = []
            onPeersChanged?([])
        }
    }

    nonisolated static func classifyNWError(_ error: NWError) -> AwdlUnavailableReason {
        switch error {
        case .dns(let code) where code == kDNSServiceErr_PolicyDenied:
            return .permissionDenied
        case .posix(let code) where code == .EPERM || code == .EACCES:
            return .permissionDenied
        case .posix(let code) where code == .ENETDOWN || code == .ENETUNREACH || code == .EHOSTUNREACH:
            return .wifiOff
        case .posix(let code) where code == .ENOTSUP || code == .EOPNOTSUPP || code == .EAFNOSUPPORT:
            return .unsupported
        default:
            return .listenerFailed(error.localizedDescription)
        }
    }

    nonisolated static func classifyError(_ error: Error) -> AwdlUnavailableReason {
        if let nwError = error as? NWError {
            return classifyNWError(nwError)
        }
        return .listenerFailed(error.localizedDescription)
    }
}
