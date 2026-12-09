import Darwin
import Foundation
import Network

/// 可跨线程传递且可比较的 AWDL `NWEndpoint` 封装。
struct AwdlEndpointRef: Equatable, @unchecked Sendable {
    let endpoint: NWEndpoint
    let stableIdentifier: String

    init(endpoint: NWEndpoint, stableIdentifier: String? = nil) {
        self.endpoint = endpoint
        if let stableIdentifier {
            self.stableIdentifier = stableIdentifier
        } else {
            self.stableIdentifier = String(describing: endpoint)
        }
    }

    static func == (lhs: AwdlEndpointRef, rhs: AwdlEndpointRef) -> Bool {
        lhs.stableIdentifier == rhs.stableIdentifier
    }
}

/// 当同一设备同时通过 AWDL 与基础 Wi-Fi Bonjour 被发现时，保留 Bonjour 信息以便 AWDL 失败时回退。
struct BonjourFallbackInfo: Equatable, Sendable {
    let serviceName: String
    let serviceType: String
    let serviceDomain: String
    let interfaceDescription: String
}

/// 未经身份认证的局域网发现候选；展示名称、接口和地址均不构成设备身份，不可直接授信。
struct DiscoveredCandidate: Equatable, Identifiable, Sendable {
    let id: String
    let displayName: String
    let interfaceDescription: String
    let source: DiscoverySource
    let isTrusted: Bool = false
    let serviceName: String?
    let serviceType: String?
    let serviceDomain: String?
    let deviceIdPrefix: String?
    let instanceToken: String?
    let awdlEndpoint: AwdlEndpointRef?
    let fallbackBonjour: BonjourFallbackInfo?

    init(
        id: String,
        displayName: String,
        interfaceDescription: String,
        source: DiscoverySource,
        serviceName: String? = nil,
        serviceType: String? = nil,
        serviceDomain: String? = nil,
        deviceIdPrefix: String? = nil,
        instanceToken: String? = nil,
        awdlEndpoint: AwdlEndpointRef? = nil,
        fallbackBonjour: BonjourFallbackInfo? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.interfaceDescription = interfaceDescription
        self.source = source
        self.serviceName = serviceName
        self.serviceType = serviceType
        self.serviceDomain = serviceDomain
        self.deviceIdPrefix = deviceIdPrefix
        self.instanceToken = instanceToken
        self.awdlEndpoint = awdlEndpoint
        self.fallbackBonjour = fallbackBonjour
    }

    var subtitleDescription: String {
        "\(source.rawValue) · \(interfaceDescription) · 未经身份认证"
    }

    enum DiscoverySource: String, Equatable, Sendable {
        case awdl = "AWDL 点对点"
        case bonjour = "Bonjour/mDNS"
        case manual = "手动输入"
    }
}

enum LanDiscoveryStatus: Equatable, Sendable {
    case idle
    case browsing
    case waitingPermission(String)
    case failed(String)
}

/// 手动输入的 IP/端口解析结果；同样仅作未授信候选，不可跳过安全握手与双方核对。
struct ManualEndpoint: Equatable, Sendable {
    let host: String
    let port: UInt16
    let isIPv6: Bool

    var formatted: String {
        isIPv6 ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
}

enum ManualEndpointError: LocalizedError, Equatable, Sendable {
    case emptyHost
    case invalidIPAddress
    case invalidPort

    var errorDescription: String? {
        switch self {
        case .emptyHost:
            return "请输入对端设备的 IP 地址。"
        case .invalidIPAddress:
            return "请输入有效的 IPv4 或 IPv6 地址（不支持未经验证的域名）。"
        case .invalidPort:
            return "端口须为 1 至 65535 之间的整数。"
        }
    }
}

enum BonjourResolveError: LocalizedError, Equatable, Sendable {
    case missingServiceInfo
    case timedOut
    case noReachableAddress
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .missingServiceInfo:
            return "该候选设备缺少 Bonjour 服务信息，无法自动解析地址，请改用手动输入 IP 与端口。"
        case .timedOut:
            return "解析局域网设备地址超时，请确认设备处于同一局域网并仍在配对模式，或改用手动输入 IP 与端口。"
        case .noReachableAddress:
            return "已发现服务但未获取到可用的局域网 IP 地址，请改用手动输入 IP 与端口。"
        case .failed(let detail):
            return "解析局域网设备地址失败：\(detail)"
        }
    }
}

enum ManualEndpointParser {
    static func parse(host rawHost: String, port rawPort: String) -> Result<ManualEndpoint, ManualEndpointError> {
        let trimmedHost = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty else {
            return .failure(.emptyHost)
        }
        let cleanedHost: String
        if trimmedHost.hasPrefix("[") && trimmedHost.hasSuffix("]") {
            cleanedHost = String(trimmedHost.dropFirst().dropLast())
        } else {
            cleanedHost = trimmedHost
        }

        let isIPv6: Bool
        if IPv4Address(cleanedHost) != nil {
            isIPv6 = false
        } else if IPv6Address(cleanedHost) != nil {
            isIPv6 = true
        } else {
            return .failure(.invalidIPAddress)
        }

        let trimmedPort = rawPort.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = UInt16(trimmedPort), port > 0 else {
            return .failure(.invalidPort)
        }

        return .success(ManualEndpoint(host: cleanedHost, port: port, isIPv6: isIPv6))
    }
}

/// 仅在配对模式有效期间向局域网广播 `_dropcat._tcp.` Bonjour 服务；退出或超时后必须立即停止广播。
@MainActor
final class LanPairingAdvertiser: NSObject, NetServiceDelegate {
    static let serviceType = "_dropcat._tcp."
    static let serviceDomain = "local."

    private final class ActiveServiceHolder: @unchecked Sendable {
        private let lock = NSLock()
        private var service: NetService?
        private var serviceID: ObjectIdentifier?

        func set(_ newService: NetService) -> NetService? {
            lock.lock()
            let previous = service
            service = newService
            serviceID = ObjectIdentifier(newService)
            lock.unlock()
            return previous
        }

        func take() -> NetService? {
            lock.lock()
            let current = service
            service = nil
            serviceID = nil
            lock.unlock()
            return current
        }

        func matches(id: ObjectIdentifier) -> Bool {
            lock.lock()
            let matched = (serviceID == id)
            lock.unlock()
            return matched
        }

        func stopAndClear() {
            guard let current = take() else { return }
            Self.cleanup(current)
        }

        static func cleanup(_ service: NetService) {
            service.delegate = nil
            if Thread.isMainThread {
                service.stop()
                service.remove(from: .main, forMode: .common)
            } else {
                let boxed = UncheckedNetServiceBox(service: service)
                DispatchQueue.main.async {
                    boxed.service.stop()
                    boxed.service.remove(from: .main, forMode: .common)
                }
            }
        }
    }

    private let serviceHolder = ActiveServiceHolder()
    private(set) var isPublished = false
    private(set) var publishedServiceName: String?
    private(set) var publishedPort: UInt16?
    private(set) var publishedInstanceToken: String?
    private(set) var publishedDeviceIdPrefix: String?
    private(set) var lastErrorCode: Int?

    override init() {
        super.init()
    }

    deinit {
        serviceHolder.stopAndClear()
    }

    func start(
        displayName: String,
        port: UInt16,
        instanceToken: String? = nil,
        deviceIdPrefix: String? = nil
    ) {
        guard port > 0 else {
            stop()
            return
        }

        stop()

        let sanitizedName = Self.sanitizeDisplayName(displayName)
        let newService = NetService(
            domain: Self.serviceDomain,
            type: Self.serviceType,
            name: sanitizedName,
            port: Int32(port)
        )
        var txtDict: [String: Data] = [:]
        if let token = instanceToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
            txtDict["inst"] = Data(token.utf8)
            publishedInstanceToken = token
        } else {
            publishedInstanceToken = nil
        }
        if let did = deviceIdPrefix?.trimmingCharacters(in: .whitespacesAndNewlines), !did.isEmpty {
            txtDict["did"] = Data(did.prefix(16).utf8)
            publishedDeviceIdPrefix = String(did.prefix(16))
        } else {
            publishedDeviceIdPrefix = nil
        }
        // mDNS 的 A 记录会按网口过滤，跨网段的对端只能看到收到广播的那个网口的地址；
        // 把本机可路由地址写入 TXT，便于对方直接尝试。
        let routableAddrs = LanDiscoveryBrowser.localRoutableAddressesTXT()
        if !routableAddrs.isEmpty {
            txtDict["addrs"] = Data(routableAddrs.utf8)
        }
        if !txtDict.isEmpty {
            _ = newService.setTXTRecord(NetService.data(fromTXTRecord: txtDict))
        }
        if let previous = serviceHolder.set(newService) {
            ActiveServiceHolder.cleanup(previous)
        }

        publishedServiceName = sanitizedName
        publishedPort = port
        isPublished = false
        lastErrorCode = nil

        newService.delegate = self
        newService.schedule(in: .main, forMode: .common)
        newService.publish()
    }

    func stop() {
        serviceHolder.stopAndClear()
        isPublished = false
        publishedServiceName = nil
        publishedPort = nil
        publishedInstanceToken = nil
        publishedDeviceIdPrefix = nil
    }

    nonisolated static func sanitizeDisplayName(_ rawName: String) -> String {
        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "抛猫"
        }
        if trimmed.utf8.count <= 63 {
            return trimmed
        }
        var result = ""
        var byteCount = 0
        for character in trimmed {
            let charBytes = String(character).utf8.count
            if byteCount + charBytes > 63 {
                break
            }
            result.append(character)
            byteCount += charBytes
        }
        return result.isEmpty ? "抛猫" : result
    }

    nonisolated func netServiceDidPublish(_ sender: NetService) {
        let serviceID = ObjectIdentifier(sender)
        Task { @MainActor [weak self] in
            guard let self, self.serviceHolder.matches(id: serviceID) else { return }
            self.isPublished = true
            self.lastErrorCode = nil
        }
    }

    nonisolated func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
        let serviceID = ObjectIdentifier(sender)
        let code = errorDict[NetService.errorCode]?.intValue
        Task { @MainActor [weak self] in
            guard let self, self.serviceHolder.matches(id: serviceID) else { return }
            self.isPublished = false
            self.lastErrorCode = code
        }
    }

    nonisolated func netServiceDidStop(_ sender: NetService) {
        let serviceID = ObjectIdentifier(sender)
        Task { @MainActor [weak self] in
            guard let self, self.serviceHolder.matches(id: serviceID) else { return }
            self.isPublished = false
        }
    }
}

struct ResolvedBonjourService: Equatable, Sendable {
    let endpoints: [ManualEndpoint]
    let bestEndpoint: ManualEndpoint?
    let txtInstanceToken: String?
    let txtDeviceIdPrefix: String?
}

/// 仅在配对模式有效期间浏览局域网 `_dropcat._tcp` Bonjour 服务；退出或超时后立即停止并清空候选。
@MainActor
final class LanDiscoveryBrowser {
    static let serviceType = "_dropcat._tcp"

    private var browser: NWBrowser?
    private let queue = DispatchQueue(label: "com.dropcat.lan.bonjour")

    func start(
        excludingInstanceToken: String? = nil,
        excludingDeviceIdPrefix: String? = nil,
        onStatus: @escaping @MainActor (LanDiscoveryStatus) -> Void,
        onCandidates: @escaping @MainActor ([DiscoveredCandidate]) -> Void
    ) {
        stop()

        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(type: Self.serviceType, domain: "local.")
        let parameters = NWParameters()
        parameters.includePeerToPeer = false
        let newBrowser = NWBrowser(for: descriptor, using: parameters)
        browser = newBrowser

        newBrowser.stateUpdateHandler = { [weak newBrowser] state in
            Task { @MainActor in
                guard let newBrowser, self.browser === newBrowser else { return }
                switch state {
                case .setup:
                    break
                case .ready:
                    onStatus(.browsing)
                case .waiting(let error):
                    onStatus(.waitingPermission(Self.describeNetworkError(error)))
                case .failed(let error):
                    onStatus(.failed(Self.describeNetworkError(error)))
                    self.stop()
                case .cancelled:
                    onStatus(.idle)
                @unknown default:
                    onStatus(.failed("本地网络发现出现未知状态。"))
                }
            }
        }

        newBrowser.browseResultsChangedHandler = { [weak newBrowser] results, _ in
            let parsed: [DiscoveredCandidate] = results.compactMap { result in
                guard case .service(let name, let type, let domain, let interface) = result.endpoint else {
                    return nil
                }
                var discoveredToken: String?
                var discoveredDid: String?
                if case .bonjour(let txtRecord) = result.metadata {
                    discoveredToken = txtRecord["inst"]
                    discoveredDid = txtRecord["did"]
                }
                if Self.shouldExcludeSelf(
                    txtInstanceToken: discoveredToken,
                    localInstanceToken: excludingInstanceToken
                ) || Self.shouldExcludeSelf(
                    txtInstanceToken: discoveredDid,
                    localInstanceToken: excludingDeviceIdPrefix
                ) {
                    return nil
                }
                let ifaceDesc = interface?.name ?? "局域网"
                return DiscoveredCandidate(
                    id: "\(name)|\(type)|\(domain)|\(ifaceDesc)",
                    displayName: name,
                    interfaceDescription: ifaceDesc,
                    source: .bonjour,
                    serviceName: name,
                    serviceType: type,
                    serviceDomain: domain,
                    deviceIdPrefix: discoveredDid?.trimmingCharacters(in: .whitespacesAndNewlines),
                    instanceToken: discoveredToken?.trimmingCharacters(in: .whitespacesAndNewlines)
                )
            }
            .sorted { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }

            Task { @MainActor in
                guard let newBrowser, self.browser === newBrowser else { return }
                onCandidates(parsed)
            }
        }

        newBrowser.start(queue: queue)
    }

    nonisolated static func shouldExcludeSelf(txtInstanceToken: String?, localInstanceToken: String?) -> Bool {
        guard let local = localInstanceToken?.trimmingCharacters(in: .whitespacesAndNewlines), !local.isEmpty,
              let remote = txtInstanceToken?.trimmingCharacters(in: .whitespacesAndNewlines), !remote.isEmpty else {
            return false
        }
        return remote == local
    }

    nonisolated static func normalizeIP(_ rawHost: String) -> String {
        let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.split(separator: "%", maxSplits: 1).first.map(String.init) ?? trimmed
    }

    nonisolated static func isLoopbackOrUnspecifiedHost(_ rawHost: String) -> Bool {
        let host = normalizeIP(rawHost)
        if host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" || host == "::" {
            return true
        }
        if let v4 = IPv4Address(host), v4.isLoopback {
            return true
        }
        if let v6 = IPv6Address(host), v6.isLoopback {
            return true
        }
        return false
    }

    /// 结合 TXT 标识与解析出的全部多网口端点判断候选是否指向本机（含所有物理/虚拟/回环网口）。
    nonisolated static func isSelfResolvedService(
        _ resolved: ResolvedBonjourService,
        localIPs: Set<String>,
        localPort: UInt16,
        localInstanceToken: String?,
        localDeviceIdPrefix: String?
    ) -> Bool {
        if shouldExcludeSelf(txtInstanceToken: resolved.txtInstanceToken, localInstanceToken: localInstanceToken) {
            return true
        }
        if shouldExcludeSelf(txtInstanceToken: resolved.txtDeviceIdPrefix, localInstanceToken: localDeviceIdPrefix) {
            return true
        }
        guard localPort > 0 else { return false }
        let normalizedLocalIPs = Set(localIPs.map { normalizeIP($0) })
        for endpoint in resolved.endpoints where endpoint.port == localPort {
            let host = normalizeIP(endpoint.host)
            if isLoopbackOrUnspecifiedHost(host) || normalizedLocalIPs.contains(host) {
                return true
            }
        }
        return false
    }

    func stop() {
        browser?.cancel()
        browser = nil
    }

    /// 解析候选服务的全部网口端点与 TXT 记录，用于精准过滤本机多网卡服务及选出最佳连接地址。
    func resolveDetails(
        candidate: DiscoveredCandidate,
        timeoutSeconds: TimeInterval = 4.0
    ) async -> Result<ResolvedBonjourService, BonjourResolveError> {
        guard
            let rawName = candidate.serviceName?.trimmingCharacters(in: .whitespacesAndNewlines),
            !rawName.isEmpty,
            let rawType = candidate.serviceType?.trimmingCharacters(in: .whitespacesAndNewlines),
            !rawType.isEmpty,
            let rawDomain = candidate.serviceDomain?.trimmingCharacters(in: .whitespacesAndNewlines),
            !rawDomain.isEmpty
        else {
            return .failure(.missingServiceInfo)
        }

        guard timeoutSeconds > 0 else {
            return .failure(.timedOut)
        }

        if Task.isCancelled {
            return .failure(.failed("已取消地址解析。"))
        }

        let normalizedType = rawType.hasSuffix(".") ? rawType : "\(rawType)."
        let normalizedDomain = rawDomain.hasSuffix(".") ? rawDomain : "\(rawDomain)."

        let resolver = BonjourServiceResolver(
            domain: normalizedDomain,
            type: normalizedType,
            name: rawName,
            timeoutSeconds: timeoutSeconds
        )

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                resolver.start(continuation: continuation)
            }
        } onCancel: {
            resolver.cancel()
        }
    }

    /// 通过 Bonjour 解析候选服务的局域网地址与端口；返回结果仍为未授信候选，必须完成安全握手与双方核对。
    func resolve(
        candidate: DiscoveredCandidate,
        timeoutSeconds: TimeInterval = 4.0
    ) async -> Result<ManualEndpoint, BonjourResolveError> {
        switch await resolveDetails(candidate: candidate, timeoutSeconds: timeoutSeconds) {
        case .success(let details):
            if let best = details.bestEndpoint {
                return .success(best)
            }
            return .failure(.noReachableAddress)
        case .failure(let err):
            return .failure(err)
        }
    }

    nonisolated static func parseSocketAddress(_ data: Data) -> ManualEndpoint? {
        guard data.count >= MemoryLayout<sockaddr>.size else {
            return nil
        }
        var baseAddress = sockaddr()
        _ = withUnsafeMutableBytes(of: &baseAddress) { dest in
            data.copyBytes(to: dest, count: MemoryLayout<sockaddr>.size)
        }

        switch Int32(baseAddress.sa_family) {
        case AF_INET:
            guard data.count >= MemoryLayout<sockaddr_in>.size else {
                return nil
            }
            var ipv4Addr = sockaddr_in()
            _ = withUnsafeMutableBytes(of: &ipv4Addr) { dest in
                data.copyBytes(to: dest, count: MemoryLayout<sockaddr_in>.size)
            }
            let port = UInt16(bigEndian: ipv4Addr.sin_port)
            guard port > 0 else {
                return nil
            }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sinAddr = ipv4Addr.sin_addr
            guard inet_ntop(AF_INET, &sinAddr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            let host = String(cString: buffer)
            guard IPv4Address(host) != nil else {
                return nil
            }
            return ManualEndpoint(host: host, port: port, isIPv6: false)

        case AF_INET6:
            guard data.count >= MemoryLayout<sockaddr_in6>.size else {
                return nil
            }
            var ipv6Addr = sockaddr_in6()
            _ = withUnsafeMutableBytes(of: &ipv6Addr) { dest in
                data.copyBytes(to: dest, count: MemoryLayout<sockaddr_in6>.size)
            }
            let port = UInt16(bigEndian: ipv6Addr.sin6_port)
            guard port > 0 else {
                return nil
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            var sin6Addr = ipv6Addr.sin6_addr
            guard inet_ntop(AF_INET6, &sin6Addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            let rawHost = String(cString: buffer)
            let host = rawHost.split(separator: "%", maxSplits: 1).first.map(String.init) ?? rawHost
            guard IPv6Address(host) != nil else {
                return nil
            }
            return ManualEndpoint(host: host, port: port, isIPv6: true)

        default:
            return nil
        }
    }

    nonisolated static func selectBestEndpoint(from addresses: [Data]) -> ManualEndpoint? {
        var preferredIPv4: ManualEndpoint?
        var linkLocalIPv4: ManualEndpoint?
        var preferredIPv6: ManualEndpoint?
        var linkLocalIPv6: ManualEndpoint?

        for addressData in addresses {
            guard let endpoint = parseSocketAddress(addressData) else {
                continue
            }
            if endpoint.host.contains("%") {
                continue
            }
            if !endpoint.isIPv6 {
                guard let ipv4 = IPv4Address(endpoint.host) else {
                    continue
                }
                if ipv4.isLoopback || ipv4.isMulticast || ipv4.rawValue.allSatisfy({ $0 == 0 }) {
                    continue
                }
                if ipv4.isLinkLocal {
                    if linkLocalIPv4 == nil {
                        linkLocalIPv4 = endpoint
                    }
                } else if preferredIPv4 == nil {
                    preferredIPv4 = endpoint
                }
            } else {
                guard let ipv6 = IPv6Address(endpoint.host) else {
                    continue
                }
                if ipv6.isLoopback || ipv6.isMulticast || ipv6.rawValue.allSatisfy({ $0 == 0 }) {
                    continue
                }
                if ipv6.isLinkLocal {
                    if linkLocalIPv6 == nil {
                        linkLocalIPv6 = endpoint
                    }
                } else if preferredIPv6 == nil {
                    preferredIPv6 = endpoint
                }
            }
        }

        return preferredIPv4 ?? linkLocalIPv4 ?? preferredIPv6 ?? linkLocalIPv6
    }

    /// 判断端点是否为链路本地地址（IPv4 169.254.0.0/16 或 IPv6 fe80::/10）。
    nonisolated static func isLinkLocalEndpoint(_ endpoint: ManualEndpoint) -> Bool {
        if endpoint.isIPv6 {
            guard let ipv6 = IPv6Address(endpoint.host) else { return false }
            let head = Array(ipv6.rawValue.prefix(2))
            return head.count == 2 && head[0] == 0xfe && (head[1] & 0xc0) == 0x80
        }
        guard let ipv4 = IPv4Address(endpoint.host) else { return false }
        return ipv4.isLinkLocal
    }

    /// 本机可路由（非回环、非链路本地）IPv4 地址，用于写入 mDNS TXT 的 `addrs` 跨网段通告。
    nonisolated static func localRoutableAddresses() -> [String] {
        var result: [String] = []
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return result }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            cursor = current.pointee.ifa_next
            guard
                let addr = current.pointee.ifa_addr,
                addr.pointee.sa_family == UInt8(AF_INET)
            else { continue }
            var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &sin.sin_addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
                continue
            }
            let host = String(cString: buffer)
            guard
                let ipv4 = IPv4Address(host),
                !ipv4.isLoopback,
                !ipv4.isLinkLocal,
                !ipv4.isMulticast,
                !ipv4.rawValue.allSatisfy({ $0 == 0 })
            else { continue }
            if !result.contains(host) {
                result.append(host)
            }
        }
        return result
    }

    /// 生成 mDNS TXT `addrs` 值；TXT 单项上限 255 字节，超出时截断。
    nonisolated static func localRoutableAddressesTXT() -> String {
        var out = ""
        for host in localRoutableAddresses() {
            if out.utf8.count + host.utf8.count + 1 > 250 { break }
            if !out.isEmpty { out += "," }
            out += host
        }
        return out
    }

    /// 配对连接的地址尝试顺序：可路由 IPv4 > 链路本地 IPv4 > 可路由 IPv6。
    /// 链路本地 IPv6 在本应用中没有携带 scope id，无法直接连接，因此不参与尝试。
    nonisolated static func orderedConnectEndpoints(_ endpoints: [ManualEndpoint]) -> [ManualEndpoint] {
        var routableIPv4: [ManualEndpoint] = []
        var linkLocalIPv4: [ManualEndpoint] = []
        var routableIPv6: [ManualEndpoint] = []
        var seen = Set<String>()
        for endpoint in endpoints {
            guard seen.insert(endpoint.formatted.lowercased()).inserted else { continue }
            if endpoint.isIPv6 {
                guard let ipv6 = IPv6Address(endpoint.host) else { continue }
                if ipv6.isLoopback || ipv6.isMulticast || ipv6.rawValue.allSatisfy({ $0 == 0 }) {
                    continue
                }
                if isLinkLocalEndpoint(endpoint) {
                    continue
                }
                routableIPv6.append(endpoint)
            } else {
                guard let ipv4 = IPv4Address(endpoint.host) else { continue }
                if ipv4.isLoopback || ipv4.isMulticast || ipv4.rawValue.allSatisfy({ $0 == 0 }) {
                    continue
                }
                if ipv4.isLinkLocal {
                    linkLocalIPv4.append(endpoint)
                } else {
                    routableIPv4.append(endpoint)
                }
            }
        }
        return routableIPv4 + linkLocalIPv4 + routableIPv6
    }

    private static func describeNetworkError(_ error: NWError) -> String {
        switch error {
        case .dns(let code) where code == kDNSServiceErr_PolicyDenied:
            return "系统已拒绝本地网络权限。请在“系统设置 → 隐私与安全性 → 本地网络”中允许抛猫（DropCat）访问本地网络。"
        case .posix(let code) where code == .EPERM || code == .EACCES:
            return "无法访问局域网（权限被拒绝）。请检查本地网络权限或防火墙设置，或尝试手动输入 IP 与端口。"
        case .posix(let code) where code == .ENETDOWN || code == .ENETUNREACH:
            return "当前没有可用的局域网连接，请检查 Wi-Fi 或以太网接口状态。"
        default:
            return "局域网发现受限：\(error.localizedDescription)。可检查本地网络权限、防火墙或使用手动 IP 连接。"
        }
    }
}

private struct UncheckedNetServiceBox: @unchecked Sendable {
    let service: NetService
}

private final class BonjourServiceResolver: NSObject, NetServiceDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private let service: NetService
    private let timeoutSeconds: TimeInterval
    private var continuation: CheckedContinuation<Result<ResolvedBonjourService, BonjourResolveError>, Never>?
    private var fallbackTimer: DispatchWorkItem?
    private var isFinished = false
    private var isCancelledBeforeStart = false
    /// 自引用，确保解析期间 delegate 存活，结束后立即置 nil 避免泄漏。
    private var activeSelf: BonjourServiceResolver?

    init(domain: String, type: String, name: String, timeoutSeconds: TimeInterval) {
        self.service = NetService(domain: domain, type: type, name: name)
        self.timeoutSeconds = timeoutSeconds
        super.init()
    }

    func start(continuation: CheckedContinuation<Result<ResolvedBonjourService, BonjourResolveError>, Never>) {
        var shouldResumeImmediately = false

        lock.lock()
        if isFinished || isCancelledBeforeStart {
            isFinished = true
            shouldResumeImmediately = true
        } else {
            self.continuation = continuation
            self.activeSelf = self
        }
        lock.unlock()

        if shouldResumeImmediately {
            continuation.resume(returning: .failure(.failed("已取消地址解析。")))
            return
        }

        let startWork: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            let work = DispatchWorkItem { [weak self] in
                self?.finish(with: .failure(.timedOut))
            }
            self.lock.lock()
            if self.isFinished {
                self.lock.unlock()
                return
            }
            self.fallbackTimer = work
            self.lock.unlock()

            self.service.delegate = self
            self.service.schedule(in: .main, forMode: .common)
            self.service.resolve(withTimeout: self.timeoutSeconds)
            DispatchQueue.main.asyncAfter(deadline: .now() + self.timeoutSeconds + 0.25, execute: work)
        }

        if Thread.isMainThread {
            startWork()
        } else {
            DispatchQueue.main.async(execute: startWork)
        }
    }

    func cancel() {
        lock.lock()
        if continuation == nil && !isFinished {
            isCancelledBeforeStart = true
            lock.unlock()
            return
        }
        lock.unlock()
        finish(with: .failure(.failed("已取消地址解析。")))
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        let addresses = sender.addresses ?? []
        var allEndpoints = addresses.compactMap { LanDiscoveryBrowser.parseSocketAddress($0) }
        var instToken: String?
        var didPrefix: String?
        if let txtData = sender.txtRecordData() {
            let dict = NetService.dictionary(fromTXTRecord: txtData)
            if let instData = dict["inst"] {
                instToken = String(data: instData, encoding: .utf8)
            }
            if let didData = dict["did"] {
                didPrefix = String(data: didData, encoding: .utf8)
            }
            // TXT 中的 addrs 是对端主动通告的可路由地址，用于跨网段补齐被 A 记录网口过滤掉的地址。
            if let extraData = dict["addrs"],
               let extra = String(data: extraData, encoding: .utf8),
               sender.port > 0, sender.port <= Int(UInt16.max) {
                let port = UInt16(sender.port)
                for item in extra.split(separator: ",") {
                    let host = item.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard IPv4Address(host) != nil else { continue }
                    let endpoint = ManualEndpoint(host: host, port: port, isIPv6: false)
                    if !allEndpoints.contains(endpoint) {
                        allEndpoints.append(endpoint)
                    }
                }
            }
        }
        let best = LanDiscoveryBrowser.orderedConnectEndpoints(allEndpoints).first
            ?? LanDiscoveryBrowser.selectBestEndpoint(from: addresses)
        if !allEndpoints.isEmpty || instToken != nil || didPrefix != nil {
            finish(with: .success(ResolvedBonjourService(
                endpoints: allEndpoints,
                bestEndpoint: best,
                txtInstanceToken: instToken,
                txtDeviceIdPrefix: didPrefix
            )))
        } else {
            finish(with: .failure(.noReachableAddress))
        }
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        let code = errorDict[NetService.errorCode]?.intValue
        if code == NetService.ErrorCode.timeoutError.rawValue {
            finish(with: .failure(.timedOut))
        } else {
            finish(with: .failure(.failed(Self.describeError(errorDict))))
        }
    }

    private func finish(with result: Result<ResolvedBonjourService, BonjourResolveError>) {
        let cont: CheckedContinuation<Result<ResolvedBonjourService, BonjourResolveError>, Never>?
        let timer: DispatchWorkItem?
        let boxedService = UncheckedNetServiceBox(service: service)

        lock.lock()
        guard !isFinished else {
            lock.unlock()
            return
        }
        isFinished = true
        cont = continuation
        continuation = nil
        timer = fallbackTimer
        fallbackTimer = nil
        let retained = activeSelf
        activeSelf = nil
        lock.unlock()

        timer?.cancel()

        let cleanupService: @Sendable () -> Void = {
            boxedService.service.delegate = nil
            boxedService.service.stop()
            boxedService.service.remove(from: .main, forMode: .common)
            _ = retained
        }

        if Thread.isMainThread {
            cleanupService()
        } else {
            DispatchQueue.main.async(execute: cleanupService)
        }

        cont?.resume(returning: result)
    }

    private static func describeError(_ errorDict: [String: NSNumber]) -> String {
        guard let rawCode = errorDict[NetService.errorCode]?.intValue else {
            return "未知 Bonjour 错误。"
        }
        switch NetService.ErrorCode(rawValue: rawCode) {
        case .notFoundError:
            return "未找到该 Bonjour 服务（代码 \(rawCode)）。"
        case .cancelledError:
            return "已取消地址解析。"
        case .timeoutError:
            return "解析超时（代码 \(rawCode)）。"
        case .badArgumentError, .invalidError:
            return "Bonjour 服务参数无效（代码 \(rawCode)）。"
        case .activityInProgress:
            return "服务解析正在进行中（代码 \(rawCode)）。"
        case .collisionError:
            return "Bonjour 服务名称冲突（代码 \(rawCode)）。"
        default:
            return "Bonjour 错误代码 \(rawCode)。"
        }
    }
}
