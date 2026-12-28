import AppKit
import Foundation
import Security
import SystemConfiguration

struct CoreStatus: Equatable {
    let protocolMajor: UInt16
    let protocolMinor: UInt16
    let available: Bool
}

struct NetworkAddress: Equatable {
    let name: String
    let address: String
    let prefix: UInt8
    let isLoopback: Bool
}

enum NetworkInfoState: Equatable {
    case loading
    case loaded([NetworkAddress])
    case failed
}

/// 持久化配对状态；均不代表当前连接已通过身份认证。
enum StoredPairingState: Equatable {
    case none
    case pendingConfirmation
    case commitUncertain
    case available

    init(rawCode: UInt8) {
        switch rawCode {
        case UInt8(DROPCAT_PAIRING_STATE_PENDING_CONFIRMATION):
            self = .pendingConfirmation
        case UInt8(DROPCAT_PAIRING_STATE_COMMIT_UNCERTAIN):
            self = .commitUncertain
        case UInt8(DROPCAT_PAIRING_STATE_AVAILABLE):
            self = .available
        default:
            self = .none
        }
    }

    var displayLabel: String {
        switch self {
        case .none:
            return "未配对（仅本地记录）"
        case .pendingConfirmation:
            return "配对未完成（待确认，未建立信任）"
        case .commitUncertain:
            return "配对提交不确定，需显式恢复或重新配对"
        case .available:
            return "已配对（离线）"
        }
    }
}

struct HistoricalDevice: Equatable, Identifiable {
    let id: String
    let name: String
    let note: String?
    let address: String?
    let pairingState: StoredPairingState
    let pinnedAtMs: Int64?

    init(
        id: String,
        name: String,
        note: String?,
        address: String?,
        pairingState: StoredPairingState = .none,
        pinnedAtMs: Int64? = nil
    ) {
        self.id = id
        self.name = name
        self.note = note
        self.address = address
        self.pairingState = pairingState
        self.pinnedAtMs = pinnedAtMs
    }

    var isPinned: Bool {
        (pinnedAtMs ?? 0) > 0
    }

    func withName(_ name: String) -> Self {
        Self(
            id: id,
            name: name,
            note: note,
            address: address,
            pairingState: pairingState,
            pinnedAtMs: pinnedAtMs
        )
    }

    /// 展示用地址：AWDL 桥接持久化的回环地址在重启后已不可直连，改写为「AWDL 点对点（上次连接）」。
    var displayAddress: String? {        guard let address else { return nil }
        return AwdlAddressRewriter.rewriteStoredAddress(address)
    }

    var isAwdlStoredAddress: Bool {
        AwdlAddressRewriter.isLoopbackEndpoint(address)
    }
}

enum DeviceHistoryState: Equatable {
    case loading
    case loaded([HistoricalDevice])
    case failed
}

/// 打开加密历史库失败的具体原因，用于向用户展示可操作的状态。
enum DatabaseAccessIssue: Equatable {
    case keyUnavailable(String)
    case keyMismatch
    case migrationFailed(Int32)
    case unsupportedVersion
    case ioFailure
    case storageFailure

    var userMessage: String {
        switch self {
        case .keyUnavailable(let detail):
            return "本地历史记录无法解密：\(detail)"
        case .keyMismatch:
            return "本地历史记录无法解密：数据库密钥不匹配或数据已损坏。"
        case .migrationFailed(let code):
            return "本地历史记录升级失败（错误码 \(code)）。原明文数据库已保留，可重试。"
        case .unsupportedVersion:
            return "本地历史记录由更新版本的应用创建，当前版本无法读取。"
        case .ioFailure:
            return "无法读取本地历史数据库，请检查磁盘权限或文件是否损坏。"
        case .storageFailure:
            return "本地历史数据库打开失败。"
        }
    }
}

enum CorePollOutcome: Equatable {
    case upToDate(UInt64)
    case changed(UInt64)
    case resyncRequired(UInt64)
    case failed
}

struct DiscoveryInterfaceSummary: Equatable, Identifiable {
    let interfaceName: String
    let localIP: String
    let originalPrefix: UInt8
    let effectivePrefix: UInt8
    let subnetRestricted: Bool
    let plannedCount: UInt32
    let droppedByBudget: UInt32

    var id: String { "\(interfaceName)-\(localIP)" }
}

struct DiscoveryScanPlan: Equatable {
    let interfaces: [DiscoveryInterfaceSummary]
    let totalTargets: UInt32
    let skippedInterfaces: UInt32
    let maxConcurrency: UInt32
    let maxProbesPerSecond: UInt32
}

enum DiscoveryScanPlanState: Equatable {
    case idle
    case loading
    case loaded(DiscoveryScanPlan)
    case failed
}

enum ActivePairingPhase: UInt8, Equatable, Sendable {
    case idle = 0
    case handshaking = 1
    case awaitingConfirmation = 2
    case commitUncertain = 3
    case completed = 4
    case failed = 5
}

struct ActivePairingState: Equatable, Sendable {
    let phase: ActivePairingPhase
    let attemptId: UInt64
    let peerId: String
    let peerName: String
    let peerAddress: String
    let sasCode: String
    let localConfirmed: Bool
    let peerConfirmed: Bool
    let detail: String

    static let idle = ActivePairingState(
        phase: .idle,
        attemptId: 0,
        peerId: "",
        peerName: "",
        peerAddress: "",
        sasCode: "",
        localConfirmed: false,
        peerConfirmed: false,
        detail: ""
    )
}

enum TransportKindModel: UInt8, Equatable, Hashable, Sendable {
    case awdl = 1
    case lan = 2
    case relay = 3
    case deviceRelay = 4
    case ipv6Direct = 5

    var isRelay: Bool { self == .relay || self == .deviceRelay }

    var displayLabel: String {
        switch self {
        case .awdl:
            return "AWDL 点对点"
        case .lan:
            return "局域网"
        case .ipv6Direct:
            return "IPv6 直连"
        case .relay:
            return "公网中继（小文件）"
        case .deviceRelay:
            return "设备中继（小文件）"
        }
    }

    var systemImageName: String {
        switch self {
        case .awdl:
            return "dot.radiowaves.left.and.right"
        case .lan:
            return "wifi"
        case .ipv6Direct:
            return "globe"
        case .relay:
            return "cloud"
        case .deviceRelay:
            return "point.3.connected.trianglepath.dotted"
        }
    }
}

struct PeerTransportPath: Equatable, Identifiable, Sendable {
    var id: String { "\(transportKind.rawValue):\(address)" }
    let transportKind: TransportKindModel
    let address: String
    let verified: Bool
    let rttMs: Int32?
    let isActive: Bool

    var displayTitle: String {
        switch transportKind {
        case .awdl:
            return "AWDL 点对点"
        case .lan:
            return "局域网 · \(address)"
        case .ipv6Direct:
            return "IPv6 直连 · \(address)"
        case .relay:
            return "公网中继（小文件）"
        case .deviceRelay:
            return "设备中继（小文件）"
        }
    }

    var rttLabel: String? {
        guard let rttMs, rttMs >= 0 else { return nil }
        return "\(rttMs) ms"
    }
}

struct OnlinePeerInfo: Equatable, Identifiable, Sendable {
    var id: String { deviceId }
    let deviceId: String
    let displayName: String
    let address: String
    let transportKind: TransportKindModel
    let manualOverride: Bool
    let hasActiveFileTransfer: Bool
    let markdownSupported: Bool
    let relayDeviceName: String?

    init(
        deviceId: String,
        displayName: String,
        address: String,
        transportKind: TransportKindModel = .lan,
        manualOverride: Bool = false,
        hasActiveFileTransfer: Bool = false,
        markdownSupported: Bool = false,
        relayDeviceName: String? = nil
    ) {
        self.deviceId = deviceId
        self.displayName = displayName
        self.address = address
        self.transportKind = transportKind
        self.manualOverride = manualOverride
        self.hasActiveFileTransfer = hasActiveFileTransfer
        self.markdownSupported = markdownSupported
        self.relayDeviceName = relayDeviceName
    }

    var transportBadgeLabel: String {
        switch transportKind {
        case .awdl:
            return manualOverride ? "AWDL 点对点（手动）" : "AWDL 点对点"
        case .lan:
            let base = address.isEmpty ? "局域网" : "局域网 · \(address)"
            return manualOverride ? "\(base)（手动）" : base
        case .ipv6Direct:
            let base = address.isEmpty ? "IPv6 直连" : "IPv6 直连 · \(address)"
            return manualOverride ? "\(base)（手动）" : base
        case .relay:
            return manualOverride ? "公网中继（小文件·手动）" : "公网中继（小文件）"
        case .deviceRelay:
            return Self.deviceRelayLabel(via: address, name: relayDeviceName)
        }
    }

    static func deviceRelayLabel(via: String, name: String?) -> String {
        let label = name ?? (via.isEmpty ? "已配对设备" : "设备 \(via.prefix(8))…")
        return "经 \(label) 中继"
    }
}

struct ChatTransportNotice: Equatable, Sendable {
    let isError: Bool
    let text: String
}

enum ChatMessageDirection: UInt8, Equatable, Sendable {
    case incoming = 0
    case outgoing = 1
}

enum ChatMessageStatus: UInt8, Equatable, Sendable {
    case pending = 0
    case acknowledged = 1
    case failed = 2
    case unknown = 3
    case received = 4

    var displayLabel: String {
        switch self {
        case .pending:
            return "发送中…"
        case .acknowledged:
            return "已送达"
        case .failed:
            return "发送失败"
        case .unknown:
            return "结果未知"
        case .received:
            return "已接收"
        }
    }
}

enum ChatMessageFormat: UInt8, Equatable, Sendable {
    case plain = 0
    case markdown = 1
    case sticker = 2

    func outgoingBody(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return self == .markdown ? text.replacingOccurrences(of: "\0", with: "�") : trimmed
    }
}

struct ChatMarkdownNode: Decodable, Equatable, Sendable {
    enum Kind: String, Decodable, Sendable {
        case paragraph, heading, quote, list, item, table, emphasis, strong, strikethrough, link, group, text, code
        case codeBlock = "code_block"
        case lineBreak = "break"
        case tableHead = "table_head"
        case tableRow = "table_row"
        case tableCell = "table_cell"
    }

    enum TableAlignment: String, Decodable, Equatable, Sendable {
        case none, left, center, right
    }

    let kind: Kind
    let children: [ChatMarkdownNode]?
    let text: String?
    let url: String?
    let level: Int?
    let start: Int?
    let alignments: [TableAlignment]?
    let checked: Bool?

    init(
        kind: Kind,
        children: [ChatMarkdownNode]? = nil,
        text: String? = nil,
        url: String? = nil,
        level: Int? = nil,
        start: Int? = nil,
        alignments: [TableAlignment]? = nil,
        checked: Bool? = nil
    ) {
        self.kind = kind
        self.children = children
        self.text = text
        self.url = url
        self.level = level
        self.start = start
        self.alignments = alignments
        self.checked = checked
    }

    fileprivate static func decode(_ json: UnsafePointer<CChar>?) -> [Self]? {
        guard let json else { return nil }
        return try? JSONDecoder().decode([Self].self, from: Data(String(cString: json).utf8))
    }
}

struct ChatStickerInfo: Equatable, Sendable {
    let hash: String
    let mime: String
    let byteSize: Int64
    let packKind: UInt8
    let packName: String
    let title: String
    let assetState: UInt8
    let thumbPath: String?
    let originalPath: String?

    var isBuiltin: Bool { packKind == 0 }
    var isAvailable: Bool { assetState == 2 }
    var isPending: Bool { assetState == 1 }
}

struct StickerEntryInfo: Codable, Equatable, Identifiable, Sendable {
    let hash: String
    let mime: String
    let byteSize: Int64
    let title: String
    let thumbPath: String?
    let originalPath: String?

    var id: String { hash }
    enum CodingKeys: String, CodingKey {
        case hash, mime, title
        case byteSize = "byte_size"
        case thumbPath = "thumb_path"
        case originalPath = "original_path"
    }
}

struct StickerPackInfo: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let name: String
    let author: String?
    let builtin: Bool
    let version: UInt32?
    let coverHash: String?
    let entries: [StickerEntryInfo]

    enum CodingKeys: String, CodingKey {
        case id, name, author, builtin, version, entries
        case coverHash = "cover_hash"
    }
}

struct ChatMessage: Equatable, Identifiable, Sendable {
    let senderId: String
    let messageId: String
    let direction: ChatMessageDirection
    let text: String
    let status: ChatMessageStatus
    let createdAtMs: Int64
    let recalledAtMs: Int64?
    let readAtMs: Int64?
    var format: ChatMessageFormat = .plain
    var markdown: [ChatMarkdownNode]? = nil
    var sticker: ChatStickerInfo? = nil

    var id: String { "\(senderId):\(messageId)" }
    var isSticker: Bool { format == .sticker }
}

enum FileMessageKind: UInt8, Equatable, Sendable {
    case file = 0
    case image = 1
}

enum FileTransferStatus: UInt8, Equatable, Sendable {
    case pending = 0
    case accepted = 1
    case transferring = 2
    case completed = 3
    case failed = 4
    case rejected = 5
    case waitingForResume = 6

    var displayLabel: String {
        switch self {
        case .pending:
            return "等待确认"
        case .accepted:
            return "已同意，准备传输"
        case .transferring:
            return "传输中"
        case .completed:
            return "已完成"
        case .failed:
            return "传输失败"
        case .rejected:
            return "已拒绝"
        case .waitingForResume:
            return "连接中断，等待续传"
        }
    }
}

struct FileTransferItem: Equatable, Identifiable, Sendable {
    let fileId: String
    let requestId: String
    let direction: ChatMessageDirection
    let kind: FileMessageKind
    let fileName: String
    let totalBytes: UInt64
    let transferredBytes: UInt64
    let status: FileTransferStatus
    let localPath: String?
    let digest: String?
    let error: String?
    let createdAtMs: Int64
    let recalledAtMs: Int64?
    let readAtMs: Int64?

    var id: String { fileId }
}

/// Estimates per-file throughput from confirmed progress using monotonic snapshot times.
struct FileTransferRate {
    private var sampleBytes: UInt64
    private var sampleTime: TimeInterval
    private var lastBytes: UInt64
    private var lastAdvance: TimeInterval
    private(set) var bytesPerSecond: UInt64?

    init(bytes: UInt64, now: TimeInterval) {
        sampleBytes = bytes
        sampleTime = now
        lastBytes = bytes
        lastAdvance = now
    }

    mutating func observe(bytes: UInt64, now: TimeInterval) {
        if bytes < lastBytes || now < sampleTime {
            self = Self(bytes: bytes, now: now)
            return
        }
        if bytes > lastBytes {
            lastBytes = bytes
            lastAdvance = now
        } else if now - lastAdvance >= 2 {
            bytesPerSecond = 0
            sampleBytes = bytes
            sampleTime = now
            return
        }
        let elapsed = now - sampleTime
        if elapsed >= 0.5, bytes > sampleBytes {
            let rate = Double(bytes - sampleBytes) / elapsed
            bytesPerSecond = rate >= Double(UInt64.max) ? UInt64.max : UInt64(rate.rounded(.down))
            sampleBytes = bytes
            sampleTime = now
        }
    }
}

enum ChatTimelineItem: Identifiable, Equatable, Sendable {
    case message(ChatMessage)
    case file(FileTransferItem)

    var id: String {
        switch self {
        case .message(let message): return "msg:\(message.id)"
        case .file(let file): return "file:\(file.id)"
        }
    }

    var isReadableIncoming: Bool {
        switch self {
        case .message(let message):
            return message.direction == .incoming && message.recalledAtMs == nil
        case .file(let file):
            return file.direction == .incoming && file.recalledAtMs == nil && file.status == .completed
        }
    }

    var createdAtMs: Int64 {
        switch self {
        case .message(let message): return message.createdAtMs
        case .file(let file): return file.createdAtMs
        }
    }

    var timelineKindCode: UInt8 {
        switch self {
        case .message: return 1
        case .file: return 2
        }
    }

    var timelineCursorId: String {
        switch self {
        case .message(let message): return message.messageId
        case .file(let file): return file.fileId
        }
    }

    /// Must match the storage cursor order: files sort before messages at the
    /// same timestamp, then by the raw item id.
    var timelineSortKindRank: Int {
        switch self {
        case .file: return 0
        case .message: return 1
        }
    }

    var timelineSortId: String {
        switch self {
        case .message(let message): return message.messageId
        case .file(let file): return file.fileId
        }
    }
}

struct PendingOfferFile: Equatable, Identifiable, Sendable {
    let fileId: String
    let fileName: String
    let size: UInt64

    var id: String { fileId }
}

struct PendingFileOffer: Equatable, Identifiable, Sendable {
    let requestId: String
    let peerId: String
    let peerName: String
    let files: [PendingOfferFile]

    var id: String { requestId }
    var totalBytes: UInt64 {
        files.reduce(0) { $0 &+ $1.size }
    }
}

struct AppSettingsModel: Equatable, Sendable {
    var deviceName: String?
    var downloadDirectory: String?
    var pairingNotifications: Bool
    var fileNotifications: Bool
    var messageNotifications: Bool
    var launchAtLogin: Bool
    var backgroundOnClose: Bool
    /// 接收文件前是否弹确认；关闭后自动保存到默认下载目录。
    var fileTransferPrompt: Bool
    /// 是否启用公网 Relay 中继发现（默认关闭）。
    var relayEnabled: Bool = false
    /// 公网 Relay 服务地址。
    var relayURL: String = ""
    var deviceRelayEnabled: Bool = true
    var deviceRelayIntroSeen: Bool = false
    var deviceRelaySettingsAvailable = false

    func shouldShowDeviceRelayIntro(windowInteractive: Bool) -> Bool {
        windowInteractive && deviceRelaySettingsAvailable && !deviceRelayIntroSeen
    }

    mutating func copyDeviceRelaySettings(from other: Self) {
        deviceRelayEnabled = other.deviceRelayEnabled
        deviceRelayIntroSeen = other.deviceRelayIntroSeen
        deviceRelaySettingsAvailable = other.deviceRelaySettingsAvailable
    }

    static let defaults = AppSettingsModel(
        deviceName: nil,
        downloadDirectory: nil,
        pairingNotifications: true,
        fileNotifications: true,
        messageNotifications: true,
        launchAtLogin: false,
        backgroundOnClose: true,
        fileTransferPrompt: true,
        relayEnabled: false,
        relayURL: ""
    )
}

enum RelayConnectionStateModel: UInt8, Equatable, Sendable {
    case disabled = 0
    case notConfigured = 1
    case connecting = 2
    case connected = 3
    case unreachable = 4
    case tlsError = 5
    case versionMismatch = 6
    case rateLimited = 7
    case invalidURL = 8
    case stopped = 9

    var displayText: String {
        switch self {
        case .disabled: return "已关闭"
        case .notConfigured: return "未完成配置或暂无已配对设备"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .unreachable: return "无法连接服务器（自动重连中）"
        case .tlsError: return "TLS 证书校验失败"
        case .versionMismatch: return "协议版本不匹配"
        case .rateLimited: return "超出服务端并发或速率限制"
        case .invalidURL: return "中继地址格式无效（公网须使用 wss://）"
        case .stopped: return "已停止"
        }
    }
}

struct RelayStatusModel: Equatable, Sendable {
    let state: RelayConnectionStateModel
    let enabled: Bool
    let online: Bool
    let usedBytesToday: UInt64
    let dailyBudgetBytes: UInt64
    let matchedPeers: UInt32
    let lastError: String?

    static let disabled = RelayStatusModel(
        state: .disabled,
        enabled: false,
        online: false,
        usedBytesToday: 0,
        dailyBudgetBytes: 0,
        matchedPeers: 0,
        lastError: nil
    )
}

struct RelayCandidateInfo: Equatable, Sendable, Identifiable {
    let deviceId: String
    let didPrefix: String
    let kind: String
    let address: String

    var id: String { "\(deviceId)|\(kind)|\(address)" }
}

struct RelayTestOutcome: Equatable, Sendable {
    let ok: Bool
    let code: UInt8
    let message: String
}

struct DeviceConversationSummary: Equatable, Sendable {
    let deviceId: String
    let latestPreview: String
    let latestTimestampMs: Int64
    let latestIsIncoming: Bool
    let incomingCount: UInt64
    let unreadCount: UInt64

    init(
        deviceId: String,
        latestPreview: String,
        latestTimestampMs: Int64,
        latestIsIncoming: Bool,
        incomingCount: UInt64,
        unreadCount: UInt64 = 0
    ) {
        self.deviceId = deviceId
        self.latestPreview = latestPreview
        self.latestTimestampMs = latestTimestampMs
        self.latestIsIncoming = latestIsIncoming
        self.incomingCount = incomingCount
        self.unreadCount = unreadCount
    }
}

struct WebModeSettingsModel: Equatable, Codable, Sendable {
    var webEnabled: Bool
    var webPort: UInt16
    var webTlsMode: String
    var webTlsCertPath: String?
    var webTlsKeyPath: String?

    enum CodingKeys: String, CodingKey {
        case webEnabled = "web_enabled"
        case webPort = "web_port"
        case webTlsMode = "web_tls_mode"
        case webTlsCertPath = "web_tls_cert_path"
        case webTlsKeyPath = "web_tls_key_path"
    }

    static let defaults = WebModeSettingsModel(
        webEnabled: false,
        webPort: 47891,
        webTlsMode: "off",
        webTlsCertPath: nil,
        webTlsKeyPath: nil
    )
}

struct WebServerStatusModel: Equatable, Codable, Sendable {
    var enabled: Bool
    var running: Bool
    var scheme: String
    var port: UInt16
    var url: String?
    var tlsMode: String
    var certFingerprint: String?
    var activeConnections: Int
    var lastError: String?

    enum CodingKeys: String, CodingKey {
        case enabled, running, scheme, port, url
        case tlsMode = "tls_mode"
        case certFingerprint = "cert_fingerprint"
        case activeConnections = "active_connections"
        case lastError = "last_error"
    }

    static let disabled = WebServerStatusModel(
        enabled: false,
        running: false,
        scheme: "http",
        port: 47891,
        url: nil,
        tlsMode: "off",
        certFingerprint: nil,
        activeConnections: 0,
        lastError: nil
    )
}

struct WebModeError: Error, Equatable, Sendable {
    let message: String
}

struct WebSelfSignedCertInfo: Equatable, Codable, Sendable {
    let certPath: String
    let keyPath: String
    let fingerprintSha256: String

    enum CodingKeys: String, CodingKey {
        case certPath = "cert_path"
        case keyPath = "key_path"
        case fingerprintSha256 = "fingerprint_sha256"
    }
}

private let externalIdentitySignCallback: DropCatExternalSignFn = { context, msg, msgLen, outSig, outCap, outLen in
    guard let context, let msg, let outSig, let outLen, outCap > 0 else { return -1 }
    let store = Unmanaged<DeviceIdentityStore>.fromOpaque(context).takeUnretainedValue()
    let data = Data(bytes: msg, count: msgLen)
    guard let signature = try? store.sign(message: data), signature.count <= outCap else {
        return -2
    }
    signature.copyBytes(to: outSig, count: signature.count)
    outLen.pointee = signature.count
    return 0
}

private final class ActivePairingReceiver {
    var state: ActivePairingState = .idle
}

private let receiveActivePairing: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    UInt64,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UInt8,
    UnsafePointer<CChar>?
) -> Void = { context, phase, attemptId, peerId, peerName, peerAddress, sasCode, localConfirmed, peerConfirmed, detail in
    guard let context else { return }
    let receiver = Unmanaged<ActivePairingReceiver>.fromOpaque(context).takeUnretainedValue()
    receiver.state = ActivePairingState(
        phase: ActivePairingPhase(rawValue: phase) ?? .idle,
        attemptId: attemptId,
        peerId: peerId.map { String(cString: $0) } ?? "",
        peerName: peerName.map { String(cString: $0) } ?? "",
        peerAddress: peerAddress.map { String(cString: $0) } ?? "",
        sasCode: sasCode.map { String(cString: $0) } ?? "",
        localConfirmed: localConfirmed != 0,
        peerConfirmed: peerConfirmed != 0,
        detail: detail.map { String(cString: $0) } ?? ""
    )
}

private struct DeviceAvatarSnapshot: Sendable {
    struct Entry: Sendable {
        let payload: DeviceAvatarPayload
        let image: DeviceAvatarImage?
    }

    let version: UInt64
    let entries: [String?: Entry]
    let peerImages: [String: DeviceAvatarImage]

    var local: Entry? { entries[nil] }

    init(version: UInt64, rows: [String?: DeviceAvatarPayload], previous: Self?) {
        var entries: [String?: Entry] = [:]
        var peerImages: [String: DeviceAvatarImage] = [:]
        for (id, payload) in rows {
            let image: DeviceAvatarImage?
            if let old = previous?.entries[id], old.payload.data == payload.data {
                image = old.image
            } else {
                image = DeviceAvatarCodec.decode(payload.data)
            }
            entries[id] = Entry(payload: payload, image: image)
            if let id, let image { peerImages[id] = image }
        }
        self.version = version
        self.entries = entries
        self.peerImages = peerImages
    }
}

private final class DeviceAvatarReceiver {
    var rows: [String?: DeviceAvatarPayload] = [:]
}

private let receiveDeviceAvatar: @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafePointer<UInt8>?, Int, UInt8
) -> Void = { context, deviceId, bytes, count, custom in
    guard let context, let bytes, count > 0 else { return }
    let receiver = Unmanaged<DeviceAvatarReceiver>.fromOpaque(context).takeUnretainedValue()
    receiver.rows[deviceId.map { String(cString: $0) }] = DeviceAvatarPayload(
        data: Data(bytes: bytes, count: count), custom: custom != 0
    )
}

private final class OnlinePeersReceiver {
    var peers: [OnlinePeerInfo] = []
}

private let receiveOnlinePeerEx: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UInt8,
    UInt8,
    UInt8
) -> Void = { context, deviceId, displayName, address, transportCode, manualOverride, hasActiveTransfer, markdownSupported in
    guard let context, let deviceId, let displayName, let address else { return }
    Unmanaged<OnlinePeersReceiver>.fromOpaque(context).takeUnretainedValue().peers.append(
        OnlinePeerInfo(
            deviceId: String(cString: deviceId),
            displayName: String(cString: displayName),
            address: String(cString: address),
            transportKind: TransportKindModel(rawValue: transportCode) ?? .lan,
            manualOverride: manualOverride != 0,
            hasActiveFileTransfer: hasActiveTransfer != 0,
            markdownSupported: markdownSupported != 0
        )
    )
}

private final class PeerPathsReceiver {
    var paths: [PeerTransportPath] = []
}

private let receivePeerPath: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    UnsafePointer<CChar>?,
    UInt8,
    Int32,
    UInt8
) -> Void = { context, transportCode, address, verified, rttMs, isActive in
    guard let context, let address else { return }
    Unmanaged<PeerPathsReceiver>.fromOpaque(context).takeUnretainedValue().paths.append(
        PeerTransportPath(
            transportKind: TransportKindModel(rawValue: transportCode) ?? .lan,
            address: String(cString: address),
            verified: verified != 0,
            rttMs: rttMs >= 0 ? rttMs : nil,
            isActive: isActive != 0
        )
    )
}

private final class StickerInfoReceiver {
    var info: ChatStickerInfo?
}

private let receiveStickerInfo: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    Int64,
    UInt8,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?
) -> Void = { context, hash, mime, byteSize, packKind, packName, title, assetState, thumbPath, originalPath in
    guard let context, let hash, let mime, let packName, let title else { return }
    let thumb = thumbPath.map { String(cString: $0) }
    let original = originalPath.map { String(cString: $0) }
    Unmanaged<StickerInfoReceiver>.fromOpaque(context).takeUnretainedValue().info = ChatStickerInfo(
        hash: String(cString: hash),
        mime: String(cString: mime),
        byteSize: byteSize,
        packKind: packKind,
        packName: String(cString: packName),
        title: String(cString: title),
        assetState: assetState,
        thumbPath: thumb?.isEmpty == false ? thumb : nil,
        originalPath: original?.isEmpty == false ? original : nil
    )
}

struct GroupChatResponse: Decodable, Sendable {
    struct Member: Decodable, Identifiable, Sendable {
        let id: String
        let name: String
        let state: String?
        let paired: Bool?
        let online: Bool?
        let joined: Bool?
    }

    struct Group: Decodable, Equatable, Identifiable, Sendable {
        let id: String
        let name: String
        let ownerId: String
        let status: String
        let unread: Int
        let latestTimestampMs: Int64
        let pinnedAtMs: Int64?
        let latestPreview: String
        let latestSender: String?
    }

    struct Candidate: Decodable, Identifiable, Sendable {
        let id: String
        let name: String
        let unavailableReason: String?
        let addUnavailableReason: String?
    }

    struct Event: Decodable, Identifiable, Sendable {
        struct Payload: Decodable, Sendable {
            var text: String? = nil
            var name: String? = nil
            var title: String? = nil
            var thumbBase64: String? = nil
            var hash: String? = nil
            var mime: String? = nil
            var packKind: String? = nil
            var packName: String? = nil
            var size: Int64? = nil
            var width: Int? = nil
            var height: Int? = nil
        }

        let id: String
        let senderId: String
        let kind: String
        struct Asset: Decodable, Sendable {
            let id: String
            let size: Int64
            let state: String
            var localPath: String? = nil
        }

        struct StickerMedia: Decodable, Sendable {
            var originalPath: String? = nil
            var thumbPath: String? = nil
        }

        struct ReadMember: Decodable, Identifiable, Sendable {
            let id: String
            let name: String
            let read: Bool
        }

        let payload: Payload?
        let asset: Asset?
        var sticker: StickerMedia? = nil
        let markdown: [ChatMarkdownNode]?
        let readMembers: [ReadMember]?
        let createdAt: Int64?
    }

    let id: String?
    let name: String?
    let localId: String?
    let groups: [Group]?
    let candidates: [Candidate]?
    let members: [Member]?
    let events: [Event]?
    let status: String?
    let ownerId: String?
    let latest: Int64?
    let readPending: Bool?
    let readPendingIds: [String]?
    let backfilled: Int?
    let backfillTarget: String?
    let controlPending: Bool?
    let memberSlotsAvailable: Int?
}

struct GroupChatRequest: Encodable, Sendable {
    let action: String
    var groupId: String? = nil
    var name: String? = nil
    var members: [String]? = nil
    var successorId: String? = nil
    var text: String? = nil
    var markdown: Bool? = nil
    var path: String? = nil
    var image: Bool? = nil
    var hash: String? = nil
    var fileId: String? = nil
    var destination: String? = nil
    var through: Int64? = nil
    var seen: [String]? = nil
    var pinned: Bool? = nil
}

private final class GroupChatReceiver {
    var result: GroupChatResponse?
}

private let receiveGroupChatJSON: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, response in
    guard let context, let response else { return }
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    Unmanaged<GroupChatReceiver>.fromOpaque(context).takeUnretainedValue().result =
        try? decoder.decode(GroupChatResponse.self, from: Data(String(cString: response).utf8))
}

private final class StickerPacksReceiver {
    var packs: [StickerPackInfo] = []
}

private let receiveStickerPacksJSON: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, json in
    guard let context, let json else { return }
    let data = Data(String(cString: json).utf8)
    if let decoded = try? JSONDecoder().decode([StickerPackInfo].self, from: data) {
        Unmanaged<StickerPacksReceiver>.fromOpaque(context).takeUnretainedValue().packs = decoded
    }
}

private final class ChatMessagesReceiver {
    var messages: [ChatMessage] = []
}

private let receiveChatMessage: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UnsafePointer<CChar>?,
    UInt8,
    Int64,
    Int64,
    Int64,
    UInt8,
    UnsafePointer<CChar>?
) -> Void = { context, senderId, messageId, direction, text, status, createdAtMs, recalledAtMs, readAtMs, format, markdownJSON in
    guard let context, let senderId, let messageId, let text else { return }
    Unmanaged<ChatMessagesReceiver>.fromOpaque(context).takeUnretainedValue().messages.append(
        ChatMessage(
            senderId: String(cString: senderId),
            messageId: String(cString: messageId),
            direction: ChatMessageDirection(rawValue: direction) ?? .incoming,
            text: String(cString: text),
            status: ChatMessageStatus(rawValue: status) ?? .received,
            createdAtMs: createdAtMs,
            recalledAtMs: recalledAtMs > 0 ? recalledAtMs : nil,
            readAtMs: readAtMs > 0 ? readAtMs : nil,
            format: ChatMessageFormat(rawValue: format) ?? .plain,
            markdown: ChatMarkdownNode.decode(markdownJSON)
        )
    )
}

private final class PendingOffersReceiver {
    struct Row {
        let requestId: String
        let peerId: String
        let peerName: String
        let fileId: String
        let fileName: String
        let size: UInt64
    }
    var rows: [Row] = []
}

private let receivePendingFileOfferRow: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt64
) -> Void = { context, reqId, peerId, peerName, fileId, fileName, fileSize in
    guard let context, let reqId, let peerId, let peerName, let fileId, let fileName else { return }
    Unmanaged<PendingOffersReceiver>.fromOpaque(context).takeUnretainedValue().rows.append(
        PendingOffersReceiver.Row(
            requestId: String(cString: reqId),
            peerId: String(cString: peerId),
            peerName: String(cString: peerName),
            fileId: String(cString: fileId),
            fileName: String(cString: fileName),
            size: fileSize
        )
    )
}

private final class FileTransfersReceiver {
    var items: [FileTransferItem] = []
}

private let receiveFileTransferItem: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UnsafePointer<CChar>?,
    UInt64,
    UInt64,
    UInt8,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    Int64,
    UInt8,
    Int64,
    Int64
) -> Void = { context, fileId, reqId, direction, fileName, totalBytes, transferredBytes, status, localPath, digest, error, createdAtMs, kind, recalledAtMs, readAtMs in
    guard let context, let fileId, let reqId, let fileName else { return }
    let localStr = localPath.map { String(cString: $0) }
    let digestStr = digest.map { String(cString: $0) }
    let errorStr = error.map { String(cString: $0) }
    Unmanaged<FileTransfersReceiver>.fromOpaque(context).takeUnretainedValue().items.append(
        FileTransferItem(
            fileId: String(cString: fileId),
            requestId: String(cString: reqId),
            direction: ChatMessageDirection(rawValue: direction) ?? .incoming,
            kind: FileMessageKind(rawValue: kind) ?? .file,
            fileName: String(cString: fileName),
            totalBytes: totalBytes,
            transferredBytes: transferredBytes,
            status: FileTransferStatus(rawValue: status) ?? .pending,
            localPath: localStr?.isEmpty == false ? localStr : nil,
            digest: digestStr?.isEmpty == false ? digestStr : nil,
            error: errorStr?.isEmpty == false ? errorStr : nil,
            createdAtMs: createdAtMs,
            recalledAtMs: recalledAtMs > 0 ? recalledAtMs : nil,
            readAtMs: readAtMs > 0 ? readAtMs : nil
        )
    )
}

private final class TimelinePageReceiver {
    var items: [ChatTimelineItem] = []
}

private let receiveTimelineMessage: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UnsafePointer<CChar>?,
    UInt8,
    Int64,
    Int64,
    Int64,
    UInt8,
    UnsafePointer<CChar>?
) -> Void = { context, senderId, messageId, direction, text, status, createdAtMs, recalledAtMs, readAtMs, format, markdownJSON in
    guard let context, let senderId, let messageId, let text else { return }
    Unmanaged<TimelinePageReceiver>.fromOpaque(context).takeUnretainedValue().items.append(
        .message(ChatMessage(
            senderId: String(cString: senderId),
            messageId: String(cString: messageId),
            direction: ChatMessageDirection(rawValue: direction) ?? .incoming,
            text: String(cString: text),
            status: ChatMessageStatus(rawValue: status) ?? .received,
            createdAtMs: createdAtMs,
            recalledAtMs: recalledAtMs > 0 ? recalledAtMs : nil,
            readAtMs: readAtMs > 0 ? readAtMs : nil,
            format: ChatMessageFormat(rawValue: format) ?? .plain,
            markdown: ChatMarkdownNode.decode(markdownJSON)
        ))
    )
}

private let receiveTimelineFile: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UInt8,
    UnsafePointer<CChar>?,
    UInt64,
    UInt64,
    UInt8,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    Int64,
    Int64,
    Int64
) -> Void = { context, fileId, reqId, direction, kind, fileName, totalBytes, transferredBytes, status, localPath, digest, error, createdAtMs, recalledAtMs, readAtMs in
    guard let context, let fileId, let reqId, let fileName else { return }
    let localStr = localPath.map { String(cString: $0) }
    let digestStr = digest.map { String(cString: $0) }
    let errorStr = error.map { String(cString: $0) }
    Unmanaged<TimelinePageReceiver>.fromOpaque(context).takeUnretainedValue().items.append(
        .file(FileTransferItem(
            fileId: String(cString: fileId),
            requestId: String(cString: reqId),
            direction: ChatMessageDirection(rawValue: direction) ?? .incoming,
            kind: FileMessageKind(rawValue: kind) ?? .file,
            fileName: String(cString: fileName),
            totalBytes: totalBytes,
            transferredBytes: transferredBytes,
            status: FileTransferStatus(rawValue: status) ?? .pending,
            localPath: localStr?.isEmpty == false ? localStr : nil,
            digest: digestStr?.isEmpty == false ? digestStr : nil,
            error: errorStr?.isEmpty == false ? errorStr : nil,
            createdAtMs: createdAtMs,
            recalledAtMs: recalledAtMs > 0 ? recalledAtMs : nil,
            readAtMs: readAtMs > 0 ? readAtMs : nil
        ))
    )
}

private final class SettingsReceiver {
    var settings: AppSettingsModel = .defaults
}

private let receiveSettings: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UInt8,
    UInt8,
    UInt8,
    UInt8,
    UInt8
) -> Void = { context, deviceName, downloadDir, pairingN, fileN, msgN, launchLogin, bgClose, fileTransferPrompt in
    guard let context else { return }
    let devStr = deviceName.map { String(cString: $0) }
    let dirStr = downloadDir.map { String(cString: $0) }
    Unmanaged<SettingsReceiver>.fromOpaque(context).takeUnretainedValue().settings = AppSettingsModel(
        deviceName: devStr?.isEmpty == false ? devStr : nil,
        downloadDirectory: dirStr?.isEmpty == false ? dirStr : nil,
        pairingNotifications: pairingN != 0,
        fileNotifications: fileN != 0,
        messageNotifications: msgN != 0,
        launchAtLogin: launchLogin != 0,
        backgroundOnClose: bgClose != 0,
        fileTransferPrompt: fileTransferPrompt != 0
    )
}

private final class RelaySettingsReceiver {
    var enabled: Bool = false
    var url: String = ""
}

private let receiveRelaySettings: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    UnsafePointer<CChar>?
) -> Void = { context, enabled, urlPtr in
    guard let context else { return }
    let rec = Unmanaged<RelaySettingsReceiver>.fromOpaque(context).takeUnretainedValue()
    rec.enabled = enabled != 0
    rec.url = urlPtr.map { String(cString: $0) } ?? ""
}

private final class RelayStatusReceiver {
    var status: RelayStatusModel = .disabled
}

private let receiveRelayStatus: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    UInt8,
    UInt8,
    UInt64,
    UInt64,
    UInt32,
    UnsafePointer<CChar>?
) -> Void = { context, stateCode, enabled, online, usedBytes, budgetBytes, matchedPeers, errPtr in
    guard let context else { return }
    let rec = Unmanaged<RelayStatusReceiver>.fromOpaque(context).takeUnretainedValue()
    let errText = errPtr.map { String(cString: $0) }
    rec.status = RelayStatusModel(
        state: RelayConnectionStateModel(rawValue: stateCode) ?? .unreachable,
        enabled: enabled != 0,
        online: online != 0,
        usedBytesToday: usedBytes,
        dailyBudgetBytes: budgetBytes,
        matchedPeers: matchedPeers,
        lastError: errText?.isEmpty == false ? errText : nil
    )
}

private final class RelayCandidatesReceiver {
    var candidates: [RelayCandidateInfo] = []
}

private let receiveRelayCandidate: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?
) -> Void = { context, devIdPtr, prefixPtr, kindPtr, addrPtr in
    guard let context, let devIdPtr, let prefixPtr, let kindPtr, let addrPtr else { return }
    let rec = Unmanaged<RelayCandidatesReceiver>.fromOpaque(context).takeUnretainedValue()
    rec.candidates.append(
        RelayCandidateInfo(
            deviceId: String(cString: devIdPtr),
            didPrefix: String(cString: prefixPtr),
            kind: String(cString: kindPtr),
            address: String(cString: addrPtr)
        )
    )
}

private final class RelayTestReceiver {
    var code: UInt8 = UInt8(DROPCAT_RELAY_TEST_PROTOCOL_ERROR)
    var detail: String = ""
}

struct DeviceRelayPairingPeer: Hashable, Identifiable, Sendable {
    let via: String
    let peer: String
    let window: UInt64
    let displayName: String?
    var id: String { "\(via):\(peer):\(window)" }
    var title: String { displayName ?? "设备 \(peer.prefix(8))…" }
}

private final class DeviceRelayPairingReceiver {
    var peers: [DeviceRelayPairingPeer] = []
}

private let receiveDeviceRelayPairingPeer: @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UInt64, UnsafePointer<CChar>?
) -> Void = { context, via, peer, window, displayName in
    guard let context, let via, let peer else { return }
    let receiver = Unmanaged<DeviceRelayPairingReceiver>.fromOpaque(context).takeUnretainedValue()
    receiver.peers.append(DeviceRelayPairingPeer(via: String(cString: via), peer: String(cString: peer),
                                                 window: window, displayName: displayName.map { String(cString: $0) }))
}

struct RelayPairingPeerInfo: Equatable, Hashable, Sendable {
    let didPrefix: String
    let displayName: String?
}

private final class RelayPairingPeersReceiver {
    var peers: [RelayPairingPeerInfo] = []
}

private let receiveRelayPairingPeer: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?
) -> Void = { context, prefixPtr, namePtr in
    guard let context, let prefixPtr else { return }
    let rec = Unmanaged<RelayPairingPeersReceiver>.fromOpaque(context).takeUnretainedValue()
    let name = namePtr.map { String(cString: $0) }.flatMap { $0.isEmpty ? nil : $0 }
    rec.peers.append(RelayPairingPeerInfo(didPrefix: String(cString: prefixPtr), displayName: name))
}

private let receiveRelayTestResult: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    UnsafePointer<CChar>?
) -> Void = { context, code, detailPtr in
    guard let context else { return }
    let rec = Unmanaged<RelayTestReceiver>.fromOpaque(context).takeUnretainedValue()
    rec.code = code
    rec.detail = detailPtr.map { String(cString: $0) } ?? ""
}

private final class ConversationSummariesReceiver {
    var summaries: [DeviceConversationSummary] = []
}

private let receiveConversationSummaryV2: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    Int64,
    UInt8,
    UInt64,
    UInt64
) -> Void = { context, devId, preview, ts, isInc, incomingCount, unreadCount in
    guard let context, let devId, let preview else { return }
    Unmanaged<ConversationSummariesReceiver>.fromOpaque(context).takeUnretainedValue().summaries.append(
        DeviceConversationSummary(
            deviceId: String(cString: devId),
            latestPreview: String(cString: preview),
            latestTimestampMs: ts,
            latestIsIncoming: isInc != 0,
            incomingCount: incomingCount,
            unreadCount: unreadCount
        )
    )
}

private final class CStringReceiver {
    var value: String?
}

private let receiveCString: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = {
    context, strPtr in
    guard let context, let strPtr else { return }
    Unmanaged<CStringReceiver>.fromOpaque(context).takeUnretainedValue().value = String(cString: strPtr)
}

private final class DiscoveryPlanReceiver {
    var interfaces: [DiscoveryInterfaceSummary] = []
}

private let receiveDiscoveryPlanInterface: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    UInt8,
    UInt8,
    UInt32,
    UInt32
) -> Void = { context, name, localIP, orig, eff, restricted, planned, dropped in
    guard let context, let name, let localIP else { return }
    Unmanaged<DiscoveryPlanReceiver>.fromOpaque(context).takeUnretainedValue().interfaces.append(
        DiscoveryInterfaceSummary(
            interfaceName: String(cString: name),
            localIP: String(cString: localIP),
            originalPrefix: orig,
            effectivePrefix: eff,
            subnetRestricted: restricted != 0,
            plannedCount: planned,
            droppedByBudget: dropped
        )
    )
}

private final class SnapshotReceiver {
    var devices: [HistoricalDevice] = []
}

private let receiveSnapshotDevice: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt8,
    Int64
) -> Void = { context, id, name, note, address, state, pinnedAtMs in
    guard let context, let id, let name, let note, let address else { return }
    let noteValue = String(cString: note)
    let addressValue = String(cString: address)
    Unmanaged<SnapshotReceiver>.fromOpaque(context).takeUnretainedValue().devices.append(
        HistoricalDevice(
            id: String(cString: id),
            name: String(cString: name),
            note: noteValue.isEmpty ? nil : noteValue,
            address: addressValue.isEmpty ? nil : addressValue,
            pairingState: StoredPairingState(rawCode: state),
            pinnedAtMs: pinnedAtMs > 0 ? pinnedAtMs : nil
        )
    )
}

private final class HostnameReceiver {
    var name: String?
}

private let receiveHostname: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, name in
    guard let context, let name else { return }
    Unmanaged<HostnameReceiver>.fromOpaque(context).takeUnretainedValue().name = String(cString: name)
}

private final class NetworkReceiver {
    var addresses: [NetworkAddress] = []
}

private let receiveNetworkAddress: @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UInt8, UInt8
) -> Void = { context, name, address, prefix, loopback in
    guard let context, let name, let address else { return }
    let receiver = Unmanaged<NetworkReceiver>.fromOpaque(context).takeUnretainedValue()
    receiver.addresses.append(NetworkAddress(
        name: String(cString: name), address: String(cString: address),
        prefix: prefix, isLoopback: loopback != 0
    ))
}

/// 回调仅在同步 FFI 调用期间使用，引用不会跨越调用边界。
private final class StatusReceiver {
    var status: CoreStatus?
}

private let receiveCoreStatus: @convention(c) (UnsafeMutableRawPointer?, DropCatCoreStatus) -> Void = { context, raw in
    guard let context else { return }
    let receiver = Unmanaged<StatusReceiver>.fromOpaque(context).takeUnretainedValue()
    receiver.status = CoreStatus(
        protocolMajor: raw.protocol_major,
        protocolMinor: raw.protocol_minor,
        available: raw.available != 0
    )
}

/// 串行管理唯一的 Rust 核心句柄与 SQLite 连接，确保线程安全和精确释放。
private final class SerialCoreHandle: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.dropcat.core.handle")
    private let databaseKeyStore: DatabaseKeyStore
    private var handle: OpaquePointer?
    private var openedPath: String?
    private var databaseIssue: DatabaseAccessIssue?
    private var runtimeEpoch: UInt64 = 0
    private var handleEpoch: UInt64 = 0
    private var avatarVersion: UInt64 = 0
    private var avatarRevision: UInt64?
    private var avatarRows: [String?: DeviceAvatarPayload] = [:]
    /// 在 Rust 局域网运行时存活期间强引用外部签名器宿主，仅在 stop_network / destroy 同步 join 后释放。
    private var retainedSignerOwner: AnyObject?

    init(databaseKeyStore: DatabaseKeyStore) {
        self.databaseKeyStore = databaseKeyStore
    }

    /// 启动决策：缺失/明文库先取得（必要时生成并保存）密钥，必要时迁移；
    /// 加密库没有密钥时绝不自动生成新密钥覆盖原库。
    private func ensureOpenLocked(path: String) -> OpaquePointer? {
        if let existing = handle, openedPath == path {
            return existing
        }
        if let existing = handle {
            dropcat_core_destroy(existing)
            handle = nil
            openedPath = nil
            retainedSignerOwner = nil
        }
        databaseIssue = nil

        let key: Data
        do {
            let storedKey = try databaseKeyStore.loadKey()
            let status = path.withCString { dropcat_database_status($0) }
            switch status {
            case 0, 1: // 0 = 缺失，1 = 明文：首次使用或升级旧库
                if let storedKey {
                    key = storedKey
                } else {
                    let generated = DatabaseKeyMaterial.generate()
                    // 先持久化密钥，再改动数据；失败时宁可不迁移。
                    try databaseKeyStore.saveKey(generated)
                    key = generated
                }
                if status == 1 {
                    let result = path.withCString { pathPointer in
                        key.withUnsafeBytes { bytes in
                            dropcat_database_migrate(
                                pathPointer,
                                bytes.bindMemory(to: UInt8.self).baseAddress,
                                key.count
                            )
                        }
                    }
                    guard result == 0 else {
                        databaseIssue = result == -5 ? .unsupportedVersion : .migrationFailed(result)
                        return nil
                    }
                }
            case 2: // 加密库
                guard let storedKey else {
                    databaseIssue = .keyUnavailable("钥匙串中缺少数据库密钥，已阻止自动重建。")
                    return nil
                }
                key = storedKey
            default:
                databaseIssue = .ioFailure
                return nil
            }
        } catch {
            databaseIssue = .keyUnavailable(error.localizedDescription)
            return nil
        }

        var createStatus: Int32 = -1
        let created = path.withCString { pathPointer in
            key.withUnsafeBytes { bytes in
                dropcat_core_create_ex(
                    pathPointer,
                    bytes.bindMemory(to: UInt8.self).baseAddress,
                    key.count,
                    &createStatus
                )
            }
        }
        guard let created else {
            databaseIssue = Self.issue(forCreateStatus: createStatus)
            return nil
        }
        handle = created
        openedPath = path
        avatarRevision = nil
        avatarRows = [:]
        return created
    }

    private static func issue(forCreateStatus status: Int32) -> DatabaseAccessIssue {
        switch status {
        case Int32(DROPCAT_CREATE_KEY_INVALID):
            return .keyUnavailable("数据库密钥无效。")
        case Int32(DROPCAT_CREATE_KEY_MISMATCH):
            return .keyMismatch
        case Int32(DROPCAT_CREATE_VERSION_UNSUPPORTED):
            return .unsupportedVersion
        case Int32(DROPCAT_CREATE_IO_ERROR):
            return .ioFailure
        default:
            return .storageFailure
        }
    }

    func lastDatabaseIssue() -> DatabaseAccessIssue? {
        queue.sync { databaseIssue }
    }

    /// 用户显式重置本地历史后，丢弃当前句柄并在下次访问时重新建库。
    func resetDatabase() {
        queue.sync {
            handleEpoch &+= 1
            if let existing = handle {
                dropcat_core_destroy(existing)
            }
            handle = nil
            openedPath = nil
            retainedSignerOwner = nil
            databaseIssue = nil
        }
    }

    func nextRuntimeEpoch() -> UInt64 {
        queue.sync {
            runtimeEpoch &+= 1
            return runtimeEpoch
        }
    }

    func startNetwork(
        path: String,
        spki: Data,
        signFn: DropCatExternalSignFn,
        signCtx: UnsafeMutableRawPointer,
        signerOwner: AnyObject? = nil,
        displayName: String,
        preferredPort: UInt16,
        expectedEpoch: UInt64? = nil
    ) -> UInt16? {
        queue.sync {
            if let expectedEpoch, expectedEpoch != runtimeEpoch {
                return nil
            }
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            _ = dropcat_core_stop_network(active)
            retainedSignerOwner = signerOwner

            func attemptStart(port: UInt16) -> (Int32, UInt16) {
                var boundPort: UInt16 = 0
                let code: Int32 = spki.withUnsafeBytes { spkiBytes in
                    displayName.withCString { namePtr in
                        dropcat_core_start_network(
                            active,
                            spkiBytes.bindMemory(to: UInt8.self).baseAddress,
                            spki.count,
                            signFn,
                            signCtx,
                            namePtr,
                            port,
                            &boundPort
                        )
                    }
                }
                return (code, boundPort)
            }

            var (code, boundPort) = attemptStart(port: preferredPort)
            if code == -2 && preferredPort == 47890 {
                (code, boundPort) = attemptStart(port: 0)
            }
            if code == 0 && boundPort > 0 {
                return boundPort
            }
            retainedSignerOwner = nil
            return nil
        }
    }

    func stopNetwork() {
        queue.sync {
            runtimeEpoch &+= 1
            if let existing = handle {
                _ = dropcat_core_stop_network(existing)
            }
            retainedSignerOwner = nil
        }
    }

    func avatarAccessEpoch() -> UInt64 {
        queue.sync { handleEpoch }
    }

    // Read revision before the data: a remote update racing the read is picked up on the next tick.
    private func refreshAvatarRowsLocked(_ active: OpaquePointer) -> Bool {
        let revision = dropcat_core_device_avatar_revision(active)
        guard revision != avatarRevision else { return true }
        let receiver = DeviceAvatarReceiver()
        let context = Unmanaged.passUnretained(receiver).toOpaque()
        let status = withExtendedLifetime(receiver) {
            dropcat_core_device_avatars(active, receiveDeviceAvatar, context)
        }
        guard status == 0 else { return false }
        avatarRevision = revision
        avatarVersion &+= 1
        avatarRows = receiver.rows
        return true
    }

    func deviceAvatars(after version: UInt64?) -> (UInt64, [String?: DeviceAvatarPayload])? {
        queue.sync {
            guard let active = handle, refreshAvatarRowsLocked(active), avatarVersion != version else { return nil }
            return (avatarVersion, avatarRows)
        }
    }

    func setDeviceAvatar(path: String, epoch: UInt64, payload: DeviceAvatarPayload?, onlyIfNotCustom: Bool) -> DeviceAvatarError? {
        queue.sync {
            guard handleEpoch == epoch, let active = ensureOpenLocked(path: path), refreshAvatarRowsLocked(active) else {
                return .storageUnavailable
            }
            let current = avatarRows[nil]
            if (onlyIfNotCustom && current?.custom == true) || current == payload { return nil }
            let status: Int32
            if let payload {
                status = payload.data.withUnsafeBytes { bytes in
                    dropcat_core_set_device_avatar(active, bytes.bindMemory(to: UInt8.self).baseAddress,
                                                   bytes.count, payload.custom ? 1 : 0)
                }
            } else {
                status = dropcat_core_set_device_avatar(active, nil, 0, 0)
            }
            return status == 0 ? nil : (status == -1 ? .unreadable : .storageUnavailable)
        }
    }

    func setDisplayName(_ name: String) {
        queue.sync {
            guard let existing = handle else { return }
            _ = name.withCString { dropcat_core_set_display_name(existing, $0) }
        }
    }

    func connectPairing(path: String, ipPort: String) -> Int32 {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return -2
            }
            return ipPort.withCString { dropcat_core_connect_pairing(active, $0) }
        }
    }

    func connectPairingCandidates(path: String, ipPorts: String) -> Int32 {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return -2
            }
            return ipPorts.withCString { dropcat_core_connect_pairing_candidates(active, $0) }
        }
    }

    func connectPaired(path: String, deviceId: String, ipPort: String?) -> Int32 {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return -2
            }
            return deviceId.withCString { idPtr in
                if let ipPort, !ipPort.isEmpty {
                    return ipPort.withCString { addrPtr in
                        dropcat_core_connect_paired(active, idPtr, addrPtr)
                    }
                } else {
                    return dropcat_core_connect_paired(active, idPtr, nil)
                }
            }
        }
    }

    func activePairing() -> ActivePairingState {
        queue.sync {
            guard let existing = handle else {
                return .idle
            }
            let receiver = ActivePairingReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_active_pairing(existing, receiveActivePairing, context)
            }
            return code == 0 ? receiver.state : .idle
        }
    }

    func confirmPairing(attemptId: UInt64) -> Bool {
        queue.sync {
            guard let existing = handle else { return false }
            return dropcat_core_confirm_pairing(existing, attemptId) == 0
        }
    }

    func rejectPairing(attemptId: UInt64) -> Bool {
        queue.sync {
            guard let existing = handle else { return false }
            return dropcat_core_reject_pairing(existing, attemptId) == 0
        }
    }

    func clearPairing() {
        queue.sync {
            guard let existing = handle else { return }
            _ = dropcat_core_clear_pairing(existing)
        }
    }

    func onlineDevices() -> [OnlinePeerInfo] {
        queue.sync {
            guard let existing = handle else { return [] }
            let receiver = OnlinePeersReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_online_devices_ex(existing, receiveOnlinePeerEx, context)
            }
            return code == 0 ? receiver.peers : []
        }
    }

    func registerLoopbackTransport(port: UInt16, kind: TransportKindModel, peerHint: String?) {
        queue.sync {
            guard let existing = handle, port > 0 else { return }
            if let peerHint, !peerHint.isEmpty {
                peerHint.withCString { hintPtr in
                    _ = dropcat_core_register_loopback_transport(existing, port, kind.rawValue, hintPtr)
                }
            } else {
                _ = dropcat_core_register_loopback_transport(existing, port, kind.rawValue, nil)
            }
        }
    }

    func unregisterLoopbackTransport(port: UInt16) {
        queue.sync {
            guard let existing = handle, port > 0 else { return }
            _ = dropcat_core_unregister_loopback_transport(existing, port)
        }
    }

    func peerPaths(deviceId: String) -> [PeerTransportPath] {
        queue.sync {
            guard let existing = handle, !deviceId.isEmpty else { return [] }
            let receiver = PeerPathsReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                deviceId.withCString { idPtr in
                    dropcat_core_peer_paths(existing, idPtr, receivePeerPath, context)
                }
            }
            return code == 0 ? receiver.paths : []
        }
    }

    func switchPeerTransport(deviceId: String, transportKind: TransportKindModel, ipPort: String) -> Int32 {
        queue.sync {
            guard let existing = handle else { return -2 }
            return deviceId.withCString { idPtr in
                ipPort.withCString { addrPtr in
                    dropcat_core_switch_peer_transport(existing, idPtr, transportKind.rawValue, addrPtr)
                }
            }
        }
    }

    func requestAutoUpgrade(deviceId: String, ipPort: String) -> Int32 {
        queue.sync {
            guard let existing = handle else { return -2 }
            return deviceId.withCString { idPtr in
                ipPort.withCString { addrPtr in
                    dropcat_core_request_auto_upgrade(existing, idPtr, addrPtr)
                }
            }
        }
    }

    func unpairDevice(path: String, deviceId: String) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code = deviceId.withCString { dropcat_core_unpair_device(active, $0, &sequence) }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func sendMessage(path: String, peerId: String, text: String, format: ChatMessageFormat) -> String? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            var buffer = [CChar](repeating: 0, count: 64)
            let code: Int32 = peerId.withCString { peerPtr in
                text.withCString { textPtr in
                    buffer.withUnsafeMutableBufferPointer { bufPtr in
                        dropcat_core_send_message_with_format(active, peerPtr, textPtr, format.rawValue, bufPtr.baseAddress, bufPtr.count)
                    }
                }
            }
            guard code == 0 else { return nil }
            let messageId = String(cString: buffer)
            return messageId.isEmpty ? nil : messageId
        }
    }

    func retryMessage(path: String, peerId: String, messageId: String) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return false
            }
            let code: Int32 = peerId.withCString { peerPtr in
                messageId.withCString { msgPtr in
                    dropcat_core_retry_message(active, peerPtr, msgPtr)
                }
            }
            return code == 0
        }
    }

    func sendSticker(path: String, peerId: String, hashHex: String) -> String? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return nil }
            var buffer = [CChar](repeating: 0, count: 64)
            let code: Int32 = peerId.withCString { peerPtr in
                hashHex.withCString { hashPtr in
                    buffer.withUnsafeMutableBufferPointer { bufPtr in
                        dropcat_core_send_sticker(active, peerPtr, hashPtr, bufPtr.baseAddress, bufPtr.count)
                    }
                }
            }
            guard code == 0 else { return nil }
            let messageId = String(cString: buffer)
            return messageId.isEmpty ? nil : messageId
        }
    }

    private func stickerMessageInfoLocked(_ active: OpaquePointer, peerId: String, messageId: String) -> ChatStickerInfo? {
        let receiver = StickerInfoReceiver()
        let context = Unmanaged.passUnretained(receiver).toOpaque()
        let code = withExtendedLifetime(receiver) {
            peerId.withCString { peerPtr in
                messageId.withCString { msgPtr in
                    dropcat_core_sticker_message_info(active, peerPtr, msgPtr, receiveStickerInfo, context)
                }
            }
        }
        return code == 0 ? receiver.info : nil
    }

    func groupRequest(path: String, request: GroupChatRequest) -> GroupChatResponse? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return nil }
            let encoder = JSONEncoder()
            encoder.keyEncodingStrategy = .convertToSnakeCase
            guard let data = try? encoder.encode(request) else { return nil }
            let receiver = GroupChatReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let status = withExtendedLifetime(receiver) {
                String(decoding: data, as: UTF8.self).withCString {
                    dropcat_core_group_request_json(active, $0, receiveGroupChatJSON, context)
                }
            }
            return status == 0 ? receiver.result : nil
        }
    }

    func stickerPacks(path: String) -> [StickerPackInfo] {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return [] }
            let receiver = StickerPacksReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_sticker_packs_json(active, receiveStickerPacksJSON, context)
            }
            return code == 0 ? receiver.packs : []
        }
    }

    func importStickerPack(path: String, sourcePath: String, isZip: Bool) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return false }
            return sourcePath.withCString { sourcePtr in
                dropcat_core_import_sticker_pack(active, sourcePtr, isZip ? 1 : 0) == 0
            }
        }
    }

    func deleteStickerPack(path: String, packId: String) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return false }
            return packId.withCString { idPtr in
                dropcat_core_delete_sticker_pack(active, idPtr) == 0
            }
        }
    }

    func addStickerToPack(path: String, hashHex: String, packId: String?, packName: String?, title: String?) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return false }
            func withOptionalCString(_ value: String?, _ body: (UnsafePointer<CChar>?) -> Int32) -> Int32 {
                guard let value else { return body(nil) }
                return value.withCString { body($0) }
            }
            return hashHex.withCString { hashPtr in
                let code = withOptionalCString(packId) { packIdPtr in
                    withOptionalCString(packName) { packNamePtr in
                        withOptionalCString(title) { titlePtr in
                            dropcat_core_add_sticker_to_pack(active, hashPtr, packIdPtr, packNamePtr, titlePtr)
                        }
                    }
                }
                return code == 0
            }
        }
    }

    func markConversationRead(
        path: String,
        peerId: String,
        cursor: (createdAtMs: Int64, kind: UInt8, id: String)? = nil
    ) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return false
            }
            return peerId.withCString { peerPtr in
                if let cursor {
                    return cursor.id.withCString { idPtr in
                        dropcat_core_mark_conversation_read_cursor(
                            active,
                            peerPtr,
                            cursor.createdAtMs,
                            cursor.kind,
                            idPtr
                        ) == 0
                    }
                }
                return dropcat_core_mark_conversation_read_cursor(active, peerPtr, 0, 0, nil) == 0
            }
        }
    }

    func recallMessage(path: String, peerId: String, messageId: String) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return false
            }
            return peerId.withCString { peerPtr in
                messageId.withCString { msgPtr in
                    dropcat_core_recall_message(active, peerPtr, msgPtr) == 0
                }
            }
        }
    }

    func recallFile(path: String, peerId: String, fileId: String) -> Bool {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return false
            }
            return peerId.withCString { peerPtr in
                fileId.withCString { filePtr in
                    dropcat_core_recall_file(active, peerPtr, filePtr) == 0
                }
            }
        }
    }

    func timelinePage(
        path: String,
        peerId: String,
        mode: UInt8,
        before: ChatTimelineItem?,
        limit: Int
    ) -> ([ChatTimelineItem], Bool, UInt64)? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            let receiver = TimelinePageReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            var hasMore: UInt8 = 0
            var sequence: UInt64 = 0
            let beforeId = before?.timelineCursorId ?? ""
            let beforeKind = before?.timelineKindCode ?? 0
            let beforeCreatedAt = before?.createdAtMs ?? 0
            let code = withExtendedLifetime(receiver) {
                peerId.withCString { peerPtr in
                    beforeId.withCString { cursorPtr in
                        dropcat_core_timeline_page(
                            active,
                            peerPtr,
                            mode,
                            beforeCreatedAt,
                            beforeKind,
                            before == nil ? nil : cursorPtr,
                            limit,
                            receiveTimelineMessage,
                            receiveTimelineFile,
                            context,
                            &hasMore,
                            &sequence
                        )
                    }
                }
            }
            guard code == 0 else { return nil }
            var items = receiver.items
            for index in items.indices {
                if case .message(var message) = items[index], message.isSticker, message.sticker == nil {
                    message.sticker = self.stickerMessageInfoLocked(active, peerId: peerId, messageId: message.messageId)
                    items[index] = .message(message)
                }
            }
            return (items, hasMore != 0, sequence)
        }
    }

    func messages(path: String, peerId: String) -> ([ChatMessage], UInt64)? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            let receiver = ChatMessagesReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            var sequence: UInt64 = 0
            let code = withExtendedLifetime(receiver) {
                peerId.withCString { peerPtr in
                    dropcat_core_messages(active, peerPtr, receiveChatMessage, context, &sequence)
                }
            }
            guard code == 0 else { return nil }
            var messages = receiver.messages
            for index in messages.indices where messages[index].isSticker && messages[index].sticker == nil {
                messages[index].sticker = self.stickerMessageInfoLocked(active, peerId: peerId, messageId: messages[index].messageId)
            }
            return (messages, sequence)
        }
    }

    func clearHistory(path: String, peerId: String) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code = peerId.withCString { peerPtr in
                dropcat_core_clear_history(active, peerPtr, &sequence)
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func clearSession(path: String, peerId: String) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code = peerId.withCString { peerPtr in
                dropcat_core_clear_session(active, peerPtr, &sequence)
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    enum SendFilesOutcome {
        case ok(String)
        case relayFileTooLarge
        case failed
    }

    func sendFiles(path: String, peerId: String, filePaths: [String]) -> SendFilesOutcome {
        queue.sync {
            guard !filePaths.isEmpty, let active = ensureOpenLocked(path: path) else {
                return .failed
            }
            let cStrings = filePaths.map { strdup($0) }
            defer {
                for ptr in cStrings {
                    if let ptr { free(ptr) }
                }
            }
            let constPtrs: [UnsafePointer<CChar>?] = cStrings.map { UnsafePointer($0) }
            var reqBuf = [CChar](repeating: 0, count: 64)
            let code: Int32 = peerId.withCString { peerPtr in
                constPtrs.withUnsafeBufferPointer { arrPtr in
                    reqBuf.withUnsafeMutableBufferPointer { outPtr in
                        dropcat_core_send_files(
                            active,
                            peerPtr,
                            arrPtr.baseAddress,
                            constPtrs.count,
                            outPtr.baseAddress,
                            outPtr.count
                        )
                    }
                }
            }
            if code == DROPCAT_SEND_FILES_ERR_RELAY_TOO_LARGE {
                return .relayFileTooLarge
            }
            guard code == 0 else { return .failed }
            let reqId = String(cString: reqBuf)
            return reqId.isEmpty ? .failed : .ok(reqId)
        }
    }

    func sendImages(path: String, peerId: String, filePaths: [String]) -> SendFilesOutcome {
        queue.sync {
            guard !filePaths.isEmpty, let active = ensureOpenLocked(path: path) else {
                return .failed
            }
            let cStrings = filePaths.map { strdup($0) }
            defer {
                for ptr in cStrings {
                    if let ptr { free(ptr) }
                }
            }
            let constPtrs: [UnsafePointer<CChar>?] = cStrings.map { UnsafePointer($0) }
            var reqBuf = [CChar](repeating: 0, count: 64)
            let code: Int32 = peerId.withCString { peerPtr in
                constPtrs.withUnsafeBufferPointer { arrPtr in
                    reqBuf.withUnsafeMutableBufferPointer { outPtr in
                        dropcat_core_send_images(
                            active,
                            peerPtr,
                            arrPtr.baseAddress,
                            constPtrs.count,
                            outPtr.baseAddress,
                            outPtr.count
                        )
                    }
                }
            }
            if code == DROPCAT_SEND_FILES_ERR_RELAY_TOO_LARGE {
                return .relayFileTooLarge
            }
            guard code == 0 else { return .failed }
            let reqId = String(cString: reqBuf)
            return reqId.isEmpty ? .failed : .ok(reqId)
        }
    }

    func pendingFileOffers() -> [PendingFileOffer] {
        queue.sync {
            guard let existing = handle else { return [] }
            let receiver = PendingOffersReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_pending_file_offers(existing, receivePendingFileOfferRow, context)
            }
            guard code == 0 else { return [] }
            var order: [String] = []
            var grouped: [String: (peerId: String, peerName: String, files: [PendingOfferFile])] = [:]
            for row in receiver.rows {
                if grouped[row.requestId] == nil {
                    order.append(row.requestId)
                    grouped[row.requestId] = (row.peerId, row.peerName, [])
                }
                grouped[row.requestId]?.files.append(
                    PendingOfferFile(fileId: row.fileId, fileName: row.fileName, size: row.size)
                )
            }
            return order.compactMap { reqId in
                guard let g = grouped[reqId] else { return nil }
                return PendingFileOffer(requestId: reqId, peerId: g.peerId, peerName: g.peerName, files: g.files)
            }
        }
    }

    func acceptFileOffer(requestId: String, saveDirectory: String) -> Bool {
        queue.sync {
            guard let existing = handle else { return false }
            return requestId.withCString { reqPtr in
                saveDirectory.withCString { dirPtr in
                    dropcat_core_accept_file_offer(existing, reqPtr, dirPtr) == 0
                }
            }
        }
    }

    func rejectFileOffer(requestId: String) -> Bool {
        queue.sync {
            guard let existing = handle else { return false }
            return requestId.withCString { reqPtr in
                dropcat_core_reject_file_offer(existing, reqPtr) == 0
            }
        }
    }

    func files(path: String, peerId: String) -> ([FileTransferItem], UInt64)? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            let receiver = FileTransfersReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            var sequence: UInt64 = 0
            let code = withExtendedLifetime(receiver) {
                peerId.withCString { peerPtr in
                    dropcat_core_files(active, peerPtr, receiveFileTransferItem, context, &sequence)
                }
            }
            return code == 0 ? (receiver.items, sequence) : nil
        }
    }

    func settings(path: String) -> AppSettingsModel? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            let receiver = SettingsReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_settings(active, receiveSettings, context)
            }
            guard code == 0 else { return nil }
            let relayRec = RelaySettingsReceiver()
            let relayCtx = Unmanaged.passUnretained(relayRec).toOpaque()
            let relayCode = withExtendedLifetime(relayRec) {
                dropcat_core_get_relay_settings(active, receiveRelaySettings, relayCtx)
            }
            var model = receiver.settings
            if relayCode == 0 {
                model.relayEnabled = relayRec.enabled
                model.relayURL = relayRec.url
            }
            var enabled: UInt8 = 0
            var introSeen: UInt8 = 0
            if dropcat_core_get_device_relay_settings(active, &enabled, &introSeen) == 0 {
                model.deviceRelayEnabled = enabled != 0
                model.deviceRelayIntroSeen = introSeen != 0
                model.deviceRelaySettingsAvailable = true
            }
            return model
        }
    }

    func updateDeviceRelaySettings(path: String, enabled: Bool?, markIntroSeen: Bool) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return (false, nil) }
            let setting: Int8 = enabled.map { $0 ? 1 : 0 } ?? -1
            var sequence: UInt64 = 0
            let code = dropcat_core_update_device_relay_settings(
                active, setting, markIntroSeen ? 1 : 0, &sequence
            )
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func saveRelaySettings(path: String, enabled: Bool, url: String) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
            let code: Int32 = trimmed.withCString { urlPtr in
                dropcat_core_save_relay_settings(
                    active,
                    enabled ? 1 : 0,
                    trimmed.isEmpty ? nil : urlPtr,
                    &sequence
                )
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func relayStatus() -> RelayStatusModel {
        queue.sync {
            guard let existing = handle else {
                return .disabled
            }
            let receiver = RelayStatusReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_relay_status(existing, receiveRelayStatus, context)
            }
            return code == 0 ? receiver.status : .disabled
        }
    }

    func relayCandidates() -> [RelayCandidateInfo] {
        queue.sync {
            guard let existing = handle else {
                return []
            }
            let receiver = RelayCandidatesReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_relay_candidates(existing, receiveRelayCandidate, context)
            }
            return code == 0 ? receiver.candidates : []
        }
    }

    func deviceRelayPairingCandidates() -> [DeviceRelayPairingPeer] {
        queue.sync {
            guard let existing = handle else { return [] }
            let receiver = DeviceRelayPairingReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_device_relay_pairing_candidates(existing, receiveDeviceRelayPairingPeer, context)
            }
            return code == 0 ? receiver.peers : []
        }
    }

    func connectPairingViaDeviceRelay(_ candidate: DeviceRelayPairingPeer) -> Int32 {
        queue.sync {
            guard let existing = handle else { return -2 }
            return candidate.via.withCString { via in
                candidate.peer.withCString { peer in
                    dropcat_core_connect_pairing_via_device_relay(existing, via, peer, candidate.window)
                }
            }
        }
    }

    func relayPairingPeers() -> [RelayPairingPeerInfo] {
        queue.sync {
            guard let existing = handle else {
                return []
            }
            let receiver = RelayPairingPeersReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_relay_pairing_peers_named(existing, receiveRelayPairingPeer, context)
            }
            return code == 0 ? receiver.peers : []
        }
    }

    func relayPairingSupport() -> Bool {
        queue.sync {
            guard let existing = handle else {
                return false
            }
            var available: UInt8 = 0
            let code = dropcat_core_relay_pairing_support(existing, &available)
            return code == 0 && available != 0
        }
    }

    func connectPairingViaRelay(path: String, didPrefix: String) -> Int32 {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return -2
            }
            return didPrefix.withCString { dropcat_core_connect_pairing_via_relay(active, $0) }
        }
    }

    static func testRelayConnection(url: String) -> RelayTestOutcome {
        let receiver = RelayTestReceiver()
        let context = Unmanaged.passUnretained(receiver).toOpaque()
        let ret: Int32 = withExtendedLifetime(receiver) {
            url.withCString { urlPtr in
                dropcat_core_test_relay_connection(urlPtr, receiveRelayTestResult, context)
            }
        }
        guard ret == 0 else {
            return RelayTestOutcome(ok: false, code: UInt8(DROPCAT_RELAY_TEST_PROTOCOL_ERROR), message: "测试请求参数无效")
        }
        let localized: String
        switch Int32(receiver.code) {
        case DROPCAT_RELAY_TEST_OK:
            localized = "连接成功，TLS 证书有效"
        case DROPCAT_RELAY_TEST_UNREACHABLE:
            localized = "无法连接中继服务器，请检查域名、端口与网络"
        case DROPCAT_RELAY_TEST_TLS_ERROR:
            localized = "TLS 证书校验失败，请确认服务端证书受系统信任且与域名匹配"
        case DROPCAT_RELAY_TEST_VERSION_MISMATCH:
            localized = "Relay 协议版本不匹配，请升级客户端或服务端"
        case DROPCAT_RELAY_TEST_INVALID_URL:
            localized = "中继地址格式无效（公网地址须使用 wss://，不能含查询参数）"
        case DROPCAT_RELAY_TEST_RATE_LIMITED:
            localized = "服务端连接数或速率达到上限，请稍后再试"
        default:
            localized = receiver.detail.isEmpty ? "中继握手失败" : "中继握手失败：\(receiver.detail)"
        }
        return RelayTestOutcome(
            ok: Int32(receiver.code) == DROPCAT_RELAY_TEST_OK,
            code: receiver.code,
            message: localized
        )
    }

    func saveSettings(path: String, settings: AppSettingsModel) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let withOptionalCString: (String?, (UnsafePointer<CChar>?) -> Int32) -> Int32 = { str, body in
                if let str, !str.isEmpty {
                    return str.withCString(body)
                } else {
                    return body(nil)
                }
            }
            let code = withOptionalCString(settings.deviceName) { devPtr in
                withOptionalCString(settings.downloadDirectory) { dirPtr in
                    dropcat_core_save_settings(
                        active,
                        devPtr,
                        dirPtr,
                        settings.pairingNotifications ? 1 : 0,
                        settings.fileNotifications ? 1 : 0,
                        settings.messageNotifications ? 1 : 0,
                        settings.launchAtLogin ? 1 : 0,
                        settings.backgroundOnClose ? 1 : 0,
                        settings.fileTransferPrompt ? 1 : 0,
                        &sequence
                    )
                }
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func conversationSummaries(path: String) -> [DeviceConversationSummary]? {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return nil
            }
            let receiver = ConversationSummariesReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_conversation_summaries_v2(active, receiveConversationSummaryV2, context)
            }
            return code == 0 ? receiver.summaries : nil
        }
    }

    func webSetHostState(
        path: String,
        staticDir: String,
        dataDir: String,
        downloadDir: String,
        logPath: String,
        identityJson: String
    ) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return }
            staticDir.withCString { sPtr in
                dataDir.withCString { dPtr in
                    downloadDir.withCString { dlPtr in
                        logPath.withCString { lPtr in
                            identityJson.withCString { iPtr in
                                _ = dropcat_core_web_set_host_state(active, sPtr, dPtr, dlPtr, lPtr, iPtr)
                            }
                        }
                    }
                }
            }
        }
    }

    func webSetDiscoveredCandidates(path: String, candidatesJson: String) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return }
            candidatesJson.withCString { ptr in
                _ = dropcat_core_web_set_discovered_candidates(active, ptr)
            }
        }
    }

    func webSettings(path: String) -> WebModeSettingsModel {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return .defaults }
            let receiver = CStringReceiver()
            let ctx = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_get_web_settings(active, receiveCString, ctx)
            }
            guard code == 0, let raw = receiver.value?.data(using: .utf8),
                  let decoded = try? JSONDecoder().decode(WebModeSettingsModel.self, from: raw) else {
                return .defaults
            }
            return decoded
        }
    }

    func webStatus(path: String) -> WebServerStatusModel {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return .disabled }
            let receiver = CStringReceiver()
            let ctx = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_web_status(active, receiveCString, ctx)
            }
            guard code == 0, let raw = receiver.value?.data(using: .utf8),
                  let decoded = try? JSONDecoder().decode(WebServerStatusModel.self, from: raw) else {
                return .disabled
            }
            return decoded
        }
    }

    func webApplyConfig(path: String, settings: WebModeSettingsModel) -> Result<WebServerStatusModel, WebModeError> {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return .failure(WebModeError(message: "核心存储尚未初始化。"))
            }
            let receiver = CStringReceiver()
            let ctx = Unmanaged.passUnretained(receiver).toOpaque()
            let code: Int32 = withExtendedLifetime(receiver) {
                settings.webTlsMode.withCString { modePtr in
                    let callWithKey: (UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> Int32 = { certPtr, keyPtr in
                        dropcat_core_web_apply_config(
                            active,
                            settings.webEnabled ? 1 : 0,
                            settings.webPort,
                            modePtr,
                            certPtr,
                            keyPtr,
                            receiveCString,
                            ctx
                        )
                    }
                    if let cert = settings.webTlsCertPath, !cert.isEmpty {
                        return cert.withCString { certPtr in
                            if let key = settings.webTlsKeyPath, !key.isEmpty {
                                return key.withCString { keyPtr in callWithKey(certPtr, keyPtr) }
                            }
                            return callWithKey(certPtr, nil)
                        }
                    } else if let key = settings.webTlsKeyPath, !key.isEmpty {
                        return key.withCString { keyPtr in callWithKey(nil, keyPtr) }
                    }
                    return callWithKey(nil, nil)
                }
            }
            if code == 0, let raw = receiver.value?.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(WebServerStatusModel.self, from: raw) {
                return .success(decoded)
            }
            return .failure(WebModeError(message: receiver.value ?? "无法更新本地 Web 模式配置。"))
        }
    }

    func webCreateBootstrapUrl(path: String) -> Result<String, WebModeError> {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return .failure(WebModeError(message: "核心存储尚未初始化。"))
            }
            let receiver = CStringReceiver()
            let ctx = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_web_create_bootstrap_url(active, receiveCString, ctx)
            }
            if code == 0, let url = receiver.value, !url.isEmpty {
                return .success(url)
            }
            return .failure(WebModeError(message: receiver.value ?? "无法生成浏览器启动地址。"))
        }
    }

    func webRevokeSessions(path: String) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else { return }
            _ = dropcat_core_web_revoke_sessions(active)
        }
    }

    func webGenerateSelfSignedCert(path: String) -> Result<WebSelfSignedCertInfo, WebModeError> {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return .failure(WebModeError(message: "核心存储尚未初始化。"))
            }
            let receiver = CStringReceiver()
            let ctx = Unmanaged.passUnretained(receiver).toOpaque()
            let code = withExtendedLifetime(receiver) {
                dropcat_core_web_generate_self_signed_cert(active, receiveCString, ctx)
            }
            if code == 0, let raw = receiver.value?.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(WebSelfSignedCertInfo.self, from: raw) {
                return .success(decoded)
            }
            return .failure(WebModeError(message: receiver.value ?? "无法生成本地自签证书。"))
        }
    }

    func snapshot(path: String) -> (DeviceHistoryState, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (.failed, nil)
            }
            let receiver = SnapshotReceiver()
            let context = Unmanaged.passUnretained(receiver).toOpaque()
            var sequence: UInt64 = 0
            let code = withExtendedLifetime(receiver) {
                dropcat_core_snapshot_devices(active, receiveSnapshotDevice, context, &sequence)
            }
            return code == 0 ? (.loaded(receiver.devices), sequence) : (.failed, nil)
        }
    }

    func setDevicePinned(path: String, deviceId: String, pinned: Bool) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code = deviceId.withCString { idPtr in
                dropcat_core_set_device_pinned(active, idPtr, pinned ? 1 : 0, &sequence)
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func updateDeviceNote(path: String, deviceId: String, note: String?) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code: Int32 = deviceId.withCString { idPtr in
                if let note {
                    return note.withCString { notePtr in
                        dropcat_core_update_device_note(active, idPtr, notePtr, &sequence)
                    }
                } else {
                    return dropcat_core_update_device_note(active, idPtr, nil, &sequence)
                }
            }
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func pollChanges(path: String, lastSeen: UInt64) -> CorePollOutcome {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return .failed
            }
            var current: UInt64 = 0
            let code = dropcat_core_poll_changes(active, lastSeen, &current)
            switch code {
            case 0: return .upToDate(current)
            case 1: return .changed(current)
            case 2: return .resyncRequired(current)
            default: return .failed
            }
        }
    }

    func enterPairingMode(path: String, durationSeconds: UInt64) -> (Bool, UInt64, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, 0, nil)
            }
            var remainingMs: UInt64 = 0
            var sequence: UInt64 = 0
            let code = dropcat_core_enter_pairing_mode(active, durationSeconds, &remainingMs, &sequence)
            return code == 0 ? (true, remainingMs, sequence) : (false, 0, nil)
        }
    }

    func exitPairingMode(path: String) -> (Bool, UInt64?) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, nil)
            }
            var sequence: UInt64 = 0
            let code = dropcat_core_exit_pairing_mode(active, &sequence)
            return code == 0 ? (true, sequence) : (false, nil)
        }
    }

    func pairingModeStatus(path: String) -> (Bool, UInt64) {
        queue.sync {
            guard let active = ensureOpenLocked(path: path) else {
                return (false, 0)
            }
            var activeFlag: UInt8 = 0
            var remainingMs: UInt64 = 0
            let code = dropcat_core_pairing_mode_status(active, &activeFlag, &remainingMs)
            return code == 0 ? (activeFlag != 0, remainingMs) : (false, 0)
        }
    }

    func close() {
        queue.sync {
            runtimeEpoch &+= 1
            handleEpoch &+= 1
            if let existing = handle {
                dropcat_core_destroy(existing)
                handle = nil
                openedPath = nil
            }
            retainedSignerOwner = nil
        }
    }

    deinit {
        if let existing = handle {
            dropcat_core_destroy(existing)
            handle = nil
            openedPath = nil
        }
        retainedSignerOwner = nil
    }
}

/// 平台层负责异步调度与订阅生命周期，Rust 不持有 Swift 对象或回调。
@MainActor
final class CoreBridge: ObservableObject {
    @Published private(set) var status: CoreStatus?
    @Published private(set) var networkInfo: NetworkInfoState = .loading
    @Published private(set) var hostname: String?
    @Published private(set) var deviceName: String?
    @Published private(set) var deviceHistory: DeviceHistoryState = .loading
    /// 打开加密历史库失败的具体原因；nil 表示正常。
    @Published private(set) var databaseIssue: DatabaseAccessIssue?
    @Published private(set) var lastEventSequence: UInt64 = 0
    @Published private(set) var localIdentity: LocalIdentityState = .loading
    @Published private(set) var pairingModeActive = false
    @Published private(set) var pairingRemainingSeconds = 0
    @Published private(set) var discoveryScanPlan: DiscoveryScanPlanState = .idle
    @Published private(set) var discoveredCandidates: [DiscoveredCandidate] = [] {
        didSet {
            guard webStatus.running, discoveredCandidates != oldValue else { return }
            syncWebDiscoveredCandidates(discoveredCandidates)
        }
    }
    @Published private(set) var discoveryStatus: LanDiscoveryStatus = .idle
    @Published private(set) var listenPort: UInt16 = 0
    @Published private(set) var activePairing: ActivePairingState = .idle
    @Published private(set) var onlineDevices: [OnlinePeerInfo] = []
    @Published private(set) var peerPathsByDevice: [String: [PeerTransportPath]] = [:]
    @Published private(set) var runtimeNotice: String?
    @Published private(set) var selectedChatPeerId: String?
    private var activeChatSessionToken: UUID?
    @Published private(set) var activeChatMessages: [ChatMessage] = []
    @Published private(set) var activeChatFiles: [FileTransferItem] = []
    @Published private(set) var fileTransferRates: [String: UInt64] = [:]
    private var fileRateSamples: [String: FileTransferRate] = [:]
    @Published private(set) var chatTimeline: [ChatTimelineItem] = []
    @Published private(set) var chatHasMoreOlder = false
    @Published private(set) var chatIsLoadingOlder = false
    @Published private(set) var pendingFileOffers: [PendingFileOffer] = []
    @Published private(set) var conversationSummaries: [String: DeviceConversationSummary] = [:]
    @Published private(set) var unreadCounts: [String: Int] = [:]
    @Published private(set) var notificationTargetPeerId: String?
    @Published private(set) var chatErrorNotice: String?
    @Published private(set) var isSwitchingTransport: Bool = false
    @Published private(set) var chatTransportNotice: ChatTransportNotice?
    private var lastOnlineTransportKinds: [String: TransportKindModel] = [:]
    @Published private(set) var appSettings: AppSettingsModel = .defaults
    @Published private var avatarSnapshot: DeviceAvatarSnapshot?
    @Published private(set) var isUpdatingDeviceAvatar = false

    var localDeviceAvatar: DeviceAvatarImage? { avatarSnapshot?.local?.image }
    var hasCustomDeviceAvatar: Bool { avatarSnapshot?.local?.payload.custom == true }
    var peerDeviceAvatars: [String: DeviceAvatarImage] { avatarSnapshot?.peerImages ?? [:] }
    @Published private(set) var relayStatus: RelayStatusModel = .disabled
    @Published private(set) var relayCandidates: [RelayCandidateInfo] = []
    @Published private(set) var relayPairingPeers: [RelayPairingPeerInfo] = []
    @Published private(set) var deviceRelayPairingCandidates: [DeviceRelayPairingPeer] = []
    @Published private(set) var isSavingDeviceRelaySettings = false
    private var deviceRelaySettingsRevision: UInt64 = 0
    @Published private(set) var relayPairingAvailable: Bool = false
    @Published private(set) var relayTestOutcome: RelayTestOutcome?
    @Published private(set) var isTestingRelay: Bool = false
    @Published private(set) var loginItemStatus: SystemCapabilityStatus = .disabled
    @Published private(set) var downloadDirectoryNotice: String?
    @Published private(set) var awdlP2PEnabled: Bool
    @Published private(set) var awdlState: AwdlTransportState = .idle
    @Published private(set) var webSettings: WebModeSettingsModel = .defaults
    @Published private(set) var webStatus: WebServerStatusModel = .disabled
    @Published private(set) var webConfigError: String?
    @Published private(set) var isUpdatingWebConfig = false

    var totalUnreadCount: Int {
        unreadCounts.values.reduce(0, +)
    }

    var onlineDeviceIDs: Set<String> {
        Set(onlineDevices.map(\.deviceId))
    }

    /// 本机设备 ID 前缀，供配对模式页面与对端核对。
    var localDeviceIDPrefix: String? { localDeviceIdPrefix }

    /// 开发/验证隔离数据目录（`DROPCAT_DATA_DIR`）；未设置时使用真实 Application Support 与 Keychain。
    nonisolated static var isolatedDataDirectoryOverride: URL? {
        guard let raw = ProcessInfo.processInfo.environment["DROPCAT_DATA_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return URL(fileURLWithPath: raw, isDirectory: true)
    }

    private nonisolated static func makeDefaultDeviceIdentityStore(in directory: URL) -> DeviceIdentityStore {
        let metadataURL = directory.appendingPathComponent("identity-fingerprint.txt")
        if isolatedDataDirectoryOverride != nil {
            let keyFileURL = directory.appendingPathComponent(".dev-identity.key")
            return DeviceIdentityStore(
                backend: FileBackedIdentityBackend(keyFileURL: keyFileURL),
                metadataURL: metadataURL
            )
        }
        return DeviceIdentityStore(metadataURL: metadataURL)
    }

    /// 测试进程内共享固定密钥，避免真实 Keychain 交互，同时允许跨 CoreBridge
    /// 实例重新打开同一个临时数据库。生产环境始终使用 Keychain。
    private static let defaultDatabaseKeyStore: DatabaseKeyStore = {
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            return InMemoryDatabaseKeyStore(
                initialKey: Data(repeating: 0x37, count: DatabaseKeyMaterial.length)
            )
        }
        if let isolated = isolatedDataDirectoryOverride {
            return FileDatabaseKeyStore(fileURL: isolated.appendingPathComponent(".dev-history.key"))
        }
        return KeychainDatabaseKeyStore()
    }()

    private let coreHandle: SerialCoreHandle
    private let databaseKeyStore: DatabaseKeyStore
    private let discoveryBrowser = LanDiscoveryBrowser()
    private let pairingAdvertiser = LanPairingAdvertiser()
    private let awdlPreferences: AwdlPreferenceStore
    private let awdlController: AwdlTransportControlling
    private let pairingConnectOverride: ((ManualEndpoint) async -> Bool)?
    private let bonjourResolveOverride: ((DiscoveredCandidate) async -> Result<ResolvedBonjourService, BonjourResolveError>)?
    private var awdlReconnectCoordinator: AwdlReconnectCoordinator!
    private var latestAwdlPeers: [AwdlDiscoveredPeer] = []
    /// 在 Rust 局域网运行时激活期间保持强引用，仅在 stopNetwork() / close() 同步返回后释放。
    private var retainedIdentityStore: DeviceIdentityStore?
    private var activeDatabaseURL: URL?
    private var bonjourEnabledForCurrentPairing = false
    private var pairingInstanceToken: String?
    private var candidateSelfCache: [String: Bool] = [:]
    private var candidateVerifyingIDs: Set<String> = []
    private var latestRawCandidates: [DiscoveredCandidate] = []
    private var discoveryFilterGeneration: UInt64 = 0

    private var localDeviceIdPrefix: String? {
        if case .ready(let identity) = localIdentity {
            return String(identity.deviceId.prefix(16))
        }
        return nil
    }
    private var generation: UInt64 = 0
    private var historyGeneration: UInt64 = 0
    private var historyWorker: Task<Void, Never>?
    private var chatGeneration: UInt64 = 0
    private var lastChatSequence: UInt64 = 0
    private(set) var isChatWindowActive = false
    private var chatHasLoadedTimeline = false
    private var chatNeedsReadReceipt = false
    private var lastReadIncomingCounts: [String: UInt64] = [:]
    private var lastNotifiedIncomingCounts: [String: UInt64] = [:]
    private var summariesInitialized = false
    /// 最近一次成功拉取会话摘要时对应的事件序号；无新事件时跳过摘要查库。
    private var conversationSummariesSequence: UInt64?
    private var connectWatchdogTask: Task<Void, Never>?
    /// 已尝试自动接收的文件请求，避免同一请求在轮询中重复触发。
    private var autoAcceptingOfferIds: Set<String> = []
    private var identityGeneration: UInt64 = 0
    private var identityWorker: Task<Void, Never>?
    private var pairingTimerTask: Task<Void, Never>?
    private var runtimeGeneration: UInt64 = 0
    private var runtimePollTask: Task<Void, Never>?
    private var startupSettingsTask: Task<Void, Never>?
    private var systemAvatarTask: Task<Void, Never>?
    private var systemAvatarResetRevision: UInt64 = 0
    private var autoStartTask: Task<Void, Never>?
    private var hasScheduledNetworkStartup = false
    private let automaticNetworkStartOverride: (() async -> Void)?
    private var scanPlanGeneration: UInt64 = 0
    private var scanPlanWorker: Task<Void, Never>?
    private var started = false
    private var networkGeneration: UInt64 = 0
    private var worker: Task<Void, Never>?
    private var networkWorker: Task<Void, Never>?

    init(
        awdlPreferences: AwdlPreferenceStore = AwdlPreferenceStore(),
        awdlController: AwdlTransportControlling? = nil,
        pairingConnectOverride: ((ManualEndpoint) async -> Bool)? = nil,
        bonjourResolveOverride: ((DiscoveredCandidate) async -> Result<ResolvedBonjourService, BonjourResolveError>)? = nil,
        databaseKeyStore: DatabaseKeyStore? = nil,
        automaticNetworkStartOverride: (() async -> Void)? = nil
    ) {
        self.automaticNetworkStartOverride = automaticNetworkStartOverride
        self.awdlPreferences = awdlPreferences
        let initialEnabled = awdlPreferences.isEnabled
        self.awdlP2PEnabled = initialEnabled
        self.awdlController = awdlController ?? AwdlTransportController()
        self.pairingConnectOverride = pairingConnectOverride
        self.bonjourResolveOverride = bonjourResolveOverride
        self.awdlState = initialEnabled ? .idle : .disabled
        self.coreHandle = SerialCoreHandle(
            databaseKeyStore: databaseKeyStore ?? CoreBridge.defaultDatabaseKeyStore
        )
        self.databaseKeyStore = databaseKeyStore ?? CoreBridge.defaultDatabaseKeyStore

        self.awdlReconnectCoordinator = AwdlReconnectCoordinator { [weak self] deviceId, peer in
            guard let self else { return false }
            return await self.connectPairedViaAwdl(deviceId: deviceId, peer: peer)
        }
        self.awdlReconnectCoordinator.setEnabled(initialEnabled)

        let coreHandleRef = self.coreHandle
        self.awdlController.setLoopbackTransportRegistrationCallbacks(
            register: { port, peerHint in
                coreHandleRef.registerLoopbackTransport(port: port, kind: .awdl, peerHint: peerHint)
            },
            unregister: { port in
                coreHandleRef.unregisterLoopbackTransport(port: port)
            }
        )

        self.awdlController.onStateChanged = { [weak self] newState in
            guard let self else { return }
            self.awdlState = newState
            Self.writeLog(tag: "awdl", "AWDL 状态变更：\(newState.shortLabel)")
        }
        self.awdlController.onPeersChanged = { [weak self] peers in
            guard let self else { return }
            self.latestAwdlPeers = peers
            if self.pairingModeActive {
                self.publishVerifiedRemoteCandidates()
            }
            if self.listenPort > 0 && self.awdlP2PEnabled {
                Task { [weak self] in
                    await self?.evaluateAwdlAutoReconnect()
                }
            }
        }
    }

    private var hasAvailablePairedDevices: Bool {
        if case .loaded(let devices) = deviceHistory {
            return devices.contains(where: { $0.pairingState == .available })
        }
        return false
    }

    private var availablePairedDevices: [HistoricalDevice] {
        if case .loaded(let devices) = deviceHistory {
            return devices.filter { $0.pairingState == .available }
        }
        return []
    }

    /// 切换「AWDL 点对点直连」用户开关并持久化到 macOS UserDefaults，立即生效无需重启。
    func setAwdlP2PEnabled(_ enabled: Bool) {
        awdlPreferences.isEnabled = enabled
        awdlP2PEnabled = enabled
        awdlReconnectCoordinator.setEnabled(enabled)
        if !enabled {
            latestAwdlPeers = []
            if pairingModeActive {
                publishVerifiedRemoteCandidates()
            }
        }
        syncAwdlTransportContext()
        Self.writeLog(tag: "awdl", "用户切换 AWDL 点对点直连开关：enabled=\(enabled)")
    }

    private func syncAwdlTransportContext() {
        awdlController.updateContext(
            enabled: awdlP2PEnabled,
            pairingModeActive: pairingModeActive,
            displayName: effectiveDisplayName,
            instanceToken: pairingInstanceToken,
            hasPairedDevices: hasAvailablePairedDevices
        )
        // 该函数在 200ms 轮询路径中频繁调用；值未变化时不要赋值，避免无意义地触发全局视图重绘。
        let newState = awdlController.state
        if awdlState != newState {
            awdlState = newState
        }
    }

    private var lastAwdlUpgradeAttemptAt: [String: Date] = [:]

    private func evaluateAwdlAutoReconnect() async {
        guard awdlP2PEnabled, listenPort > 0 else { return }
        _ = await awdlReconnectCoordinator.evaluate(
            pairedDevices: availablePairedDevices,
            onlineDeviceIds: onlineDeviceIDs,
            discoveredPeers: latestAwdlPeers
        )
        // 对已通过低优先级通道（LAN/Relay）在线且未手动锁定的设备，若 AWDL 已发现对端且空闲，按 AWDL > LAN > Relay 自动升级。
        let now = Date()
        for online in onlineDevices {
            guard online.transportKind != .awdl,
                  !online.manualOverride,
                  !online.hasActiveFileTransfer else {
                continue
            }
            if let prev = lastAwdlUpgradeAttemptAt[online.deviceId], now.timeIntervalSince(prev) < 8.0 {
                continue
            }
            guard let awdlPeer = Self.matchingAwdlPeer(deviceId: online.deviceId, in: latestAwdlPeers) else {
                continue
            }
            lastAwdlUpgradeAttemptAt[online.deviceId] = now
            let bridgeResult = awdlController.prepareOutboundBridge(
                to: awdlPeer.endpoint.endpoint,
                peerKey: "upgrade:\(online.deviceId)"
            )
            if case .success(let bridgeEndpoint) = bridgeResult {
                let handle = coreHandle
                let devId = online.deviceId
                let addr = bridgeEndpoint.formatted
                let rc = await Task.detached(priority: .userInitiated) {
                    handle.requestAutoUpgrade(deviceId: devId, ipPort: addr)
                }.value
                if rc == 1 {
                    Self.writeLog(tag: "awdl", "已触发 AWDL 自动升级：device=\(devId.prefix(8)), port=\(bridgeEndpoint.port)")
                }
            }
        }
    }

    func onlinePeerInfo(for deviceId: String) -> OnlinePeerInfo? {
        onlineDevices.first(where: { $0.deviceId == deviceId })
    }

    func availablePaths(for deviceId: String) -> [PeerTransportPath] {
        var paths = peerPathsByDevice[deviceId] ?? []
        let awdlOperational: Bool = switch awdlState {
        case .disabled, .unavailable:
            false
        default:
            true
        }
        // 若 AWDL 开关开启、本地通道可用且发现列表中存在该对端，确保 AWDL 路径出现在可切换列表中。
        if awdlP2PEnabled, awdlOperational, Self.matchingAwdlPeer(deviceId: deviceId, in: latestAwdlPeers) != nil {
            let isAwdlActive = onlinePeerInfo(for: deviceId)?.transportKind == .awdl
            if !paths.contains(where: { $0.transportKind == .awdl }) {
                paths.insert(
                    PeerTransportPath(
                        transportKind: .awdl,
                        address: "awdl",
                        verified: true,
                        rttMs: nil,
                        isActive: isAwdlActive
                    ),
                    at: 0
                )
            }
        }
        return paths
    }

    func deviceRelayLabel(via: String) -> String {
        OnlinePeerInfo.deviceRelayLabel(via: via, name: relayDeviceName(for: via, peers: onlineDevices))
    }

    private func relayDeviceName(for deviceId: String, peers: [OnlinePeerInfo]) -> String? {
        var names: [String?] = []
        if case .loaded(let devices) = deviceHistory,
           let device = devices.first(where: { $0.id == deviceId && $0.pairingState == .available }) {
            names = [device.note, device.name]
        }
        names.append(peers.first(where: { $0.deviceId == deviceId })?.displayName)
        return names.lazy.compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty })
    }

    /// 手动切换在线设备的联通方式（仅当前会话生效）。设备中继由核心自动选择。
    @discardableResult
    func switchPeerTransport(deviceId: String, to path: PeerTransportPath) async -> Bool {
        guard !isSwitchingTransport else {
            return false
        }
        guard listenPort > 0 else {
            let msg = "网络服务尚未启动，无法切换联通方式。"
            runtimeNotice = msg
            chatTransportNotice = ChatTransportNotice(isError: true, text: msg)
            return false
        }
        let targetWireAddress: String
        switch path.transportKind {
        case .awdl:
            guard awdlP2PEnabled else {
                let msg = "AWDL 点对点直连已关闭，请先在设置中开启。"
                runtimeNotice = msg
                chatTransportNotice = ChatTransportNotice(isError: true, text: msg)
                return false
            }
            guard let awdlPeer = Self.matchingAwdlPeer(deviceId: deviceId, in: latestAwdlPeers) else {
                let msg = "当前未发现该设备的 AWDL 点对点通道。"
                runtimeNotice = msg
                chatTransportNotice = ChatTransportNotice(isError: true, text: msg)
                return false
            }
            let bridgeResult = awdlController.prepareOutboundBridge(
                to: awdlPeer.endpoint.endpoint,
                peerKey: "switch:\(deviceId)"
            )
            switch bridgeResult {
            case .success(let bridgeEndpoint):
                targetWireAddress = bridgeEndpoint.formatted
            case .failure(let error):
                let msg = "无法建立 AWDL 切换通道：\(error.localizedDescription)"
                runtimeNotice = msg
                chatTransportNotice = ChatTransportNotice(isError: true, text: msg)
                return false
            }
        case .lan, .ipv6Direct:
            targetWireAddress = path.address
        case .relay:
            targetWireAddress = "relay"
        case .deviceRelay:
            return false
        }

        isSwitchingTransport = true
        chatTransportNotice = ChatTransportNotice(isError: false, text: "正在切换至「\(path.displayTitle)」…")
        defer { isSwitchingTransport = false }

        let handle = coreHandle
        let kind = path.transportKind
        let rc = await Task.detached(priority: .userInitiated) {
            handle.switchPeerTransport(deviceId: deviceId, transportKind: kind, ipPort: targetWireAddress)
        }.value
        await syncRuntimeSnapshot(databaseURL: activeDatabaseURL)
        if rc == 0 {
            let msg = "已切换至「\(path.displayTitle)」（仅本次会话生效）"
            runtimeNotice = msg
            chatTransportNotice = ChatTransportNotice(isError: false, text: msg)
            Self.writeLog(tag: "multipath", "手动切换通道成功：device=\(deviceId.prefix(8)), target=\(path.displayTitle)")
            return true
        } else {
            let reason: String
            switch rc {
            case -1:
                reason = "目标地址无效或该设备尚未完成配对"
            case -2:
                reason = "局域网安全服务尚未就绪"
            case -4:
                reason = "安全握手未通过（对端可能已解除配对）"
            case -5:
                reason = "中继服务未连接，或对端当前未在中继上线"
            default:
                reason = switch path.transportKind {
                case .awdl:
                    "无法建立 AWDL 点对点连接，请确认双端 Wi-Fi 可达"
                case .relay, .deviceRelay:
                    "中继通道建立失败或超时"
                case .lan:
                    "目标网口不可达或连接超时"
                case .ipv6Direct:
                    "目标 IPv6 地址不可达或被防火墙拦截"
                }
            }
            let msg = "切换至「\(path.displayTitle)」失败：\(reason)（已保持当前连接）"
            runtimeNotice = msg
            chatTransportNotice = ChatTransportNotice(isError: true, text: msg)
            Self.writeLog(level: 2, tag: "multipath", "手动切换通道失败(rc=\(rc))：device=\(deviceId.prefix(8)), target=\(path.displayTitle)")
            return false
        }
    }

    private func connectPairedViaAwdl(deviceId: String, peer: AwdlDiscoveredPeer) async -> Bool {
        guard awdlP2PEnabled, listenPort > 0 else { return false }
        let bridgeResult = awdlController.prepareOutboundBridge(
            to: peer.endpoint.endpoint,
            peerKey: "paired:\(deviceId)"
        )
        switch bridgeResult {
        case .success(let bridgeEndpoint):
            Self.writeLog(tag: "awdl", "通过 AWDL 桥接重连已配对设备：port=\(bridgeEndpoint.port)")
            return await connectPaired(deviceId: deviceId, endpoint: bridgeEndpoint)
        case .failure(let error):
            Self.writeLog(level: 2, tag: "awdl", "准备 AWDL 重连桥接失败：\(error.localizedDescription)")
            return false
        }
    }

    /// 按完整设备 ID 的前 16 位十六进制前缀匹配 AWDL 发现列表中的对端。
    nonisolated static func matchingAwdlPeer(deviceId: String, in peers: [AwdlDiscoveredPeer]) -> AwdlDiscoveredPeer? {
        guard let prefix = AwdlAdvertiseMode.sanitizeDeviceIdPrefix(String(deviceId.prefix(16))) else {
            return nil
        }
        return peers.first {
            AwdlAdvertiseMode.sanitizeDeviceIdPrefix($0.txtDeviceIdPrefix) == prefix
        }
    }

    private func storedDeviceIsAwdlOnly(deviceId: String) -> Bool {
        guard case .loaded(let devices) = deviceHistory else { return false }
        return devices.first(where: { $0.id == deviceId })?.isAwdlStoredAddress == true
    }

    private var effectiveDisplayName: String {
        if let custom = appSettings.deviceName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return custom
        }
        if let deviceName, !deviceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return deviceName
        }
        if let hostname, !hostname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return hostname
        }
        if let computerName = SCDynamicStoreCopyComputerName(nil, nil) as String?,
           !computerName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return computerName
        }
        let fallback = ProcessInfo.processInfo.hostName
        return fallback.isEmpty ? "抛猫设备" : fallback
    }

    var effectiveDownloadDirectoryURL: URL {
        if let custom = appSettings.downloadDirectory, !custom.isEmpty {
            let url = URL(fileURLWithPath: custom, isDirectory: true)
            var isDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
                return url
            }
        }
        return MacSystemIntegration.defaultDownloadsDirectoryURL()
    }

    var logFileURL: URL {
        MacSystemIntegration.defaultLogFileURL()
    }

    @discardableResult
    nonisolated static func initDiagnosticLog(at url: URL = MacSystemIntegration.defaultLogFileURL()) -> Bool {
        url.path.withCString { dropcat_core_init_log($0) == 0 }
    }

    nonisolated static func writeLog(level: UInt8 = 1, tag: String, _ message: String) {
        tag.withCString { tagPtr in
            message.withCString { msgPtr in
                _ = dropcat_core_write_log(level, tagPtr, msgPtr)
            }
        }
    }

    func start(deferNetworkStartup: Bool = false) {
        guard !started else { return }
        started = true
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil {
            let logURL = logFileURL
            _ = Self.initDiagnosticLog(at: logURL)
            Self.writeLog(tag: "macos", "抛猫应用启动，日志文件：\(logURL.path)")
        }
        refreshHistory()
        let currentGeneration = generation
        worker = Task { [weak self] in
            let value = await Task.detached(priority: .userInitiated) { () -> CoreStatus? in
                let receiver = StatusReceiver()
                let context = Unmanaged.passUnretained(receiver).toOpaque()
                let result = withExtendedLifetime(receiver) {
                    dropcat_core_status_event(receiveCoreStatus, context)
                }
                return result == 0 ? receiver.status : nil
            }.value
            guard let self, self.generation == currentGeneration, !Task.isCancelled else { return }
            self.status = value
            self.worker = nil
        }

        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil,
           NSClassFromString("XCTestCase") == nil {
            refreshNetwork()
            startupSettingsTask = Task { [weak self] in
                guard let self, self.generation == currentGeneration, !Task.isCancelled else { return }
                await self.refreshSettings()
                await self.restoreWebModeIfEnabled()
            }
            systemAvatarTask = Task { [weak self] in
                await self?.refreshSystemDeviceAvatar()
            }
        }
        if !deferNetworkStartup {
            resumeAutomaticNetworkStartup()
        }
    }

    /// 仅释放本次应用启动的网络步骤，不重启已经运行的网络。
    func resumeAutomaticNetworkStartup() {
        guard started, !hasScheduledNetworkStartup else { return }
        let override = automaticNetworkStartOverride
        guard override != nil || (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil
            && NSClassFromString("XCTestCase") == nil) else { return }
        hasScheduledNetworkStartup = true
        let currentGeneration = generation
        let settings = startupSettingsTask
        autoStartTask = Task { [weak self] in
            await settings?.value
            guard let self, self.generation == currentGeneration, !Task.isCancelled else { return }
            self.startupSettingsTask = nil
            if let override {
                await override()
            } else {
                _ = await self.startNetworkRuntime()
            }
            guard self.generation == currentGeneration else { return }
            self.autoStartTask = nil
        }
    }

    /// 显式初始化本机长期身份并启动 Rust 双向 TLS 1.3 局域网监听运行时。
    @discardableResult
    func startNetworkRuntime(
        identityStore: DeviceIdentityStore? = nil,
        databaseURL: URL? = nil,
        preferredPort: UInt16 = 47890
    ) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        runtimeGeneration &+= 1
        let currentGeneration = runtimeGeneration
        runtimePollTask?.cancel()
        runtimePollTask = nil
        localIdentity = .loading

        let (resolvedStore, identityState) = await Task.detached(priority: .userInitiated) { () -> (DeviceIdentityStore?, LocalIdentityState) in
            do {
                let store: DeviceIdentityStore
                if let identityStore {
                    store = identityStore
                } else {
                    let directory = try Self.defaultAppSupportDirectory()
                    store = Self.makeDefaultDeviceIdentityStore(in: directory)
                }
                return (store, store.loadOrInitialize())
            } catch {
                return (nil, .failed("无法准备设备身份目录：\(error.localizedDescription)"))
            }
        }.value

        guard runtimeGeneration == currentGeneration, !Task.isCancelled else { return false }
        localIdentity = identityState
        Task { [weak self] in
            await self?.syncWebHostState()
        }

        guard let store = resolvedStore, case .ready(let identity) = identityState else {
            listenPort = 0
            runtimeNotice = "本机设备身份未就绪，暂未启动局域网安全监听。"
            return false
        }

        let handle = coreHandle
        let expectedEpoch = await Task.detached(priority: .userInitiated) { () -> UInt64 in
            handle.stopNetwork()
            return handle.nextRuntimeEpoch()
        }.value

        guard runtimeGeneration == currentGeneration, !Task.isCancelled else { return false }
        retainedIdentityStore = store
        let displayName = effectiveDisplayName

        let boundPort = await Task.detached(priority: .userInitiated) { () -> UInt16? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                let signCtx = Unmanaged.passUnretained(store).toOpaque()
                return withExtendedLifetime(store) {
                    handle.startNetwork(
                        path: path.path,
                        spki: identity.spkiPublicKey,
                        signFn: externalIdentitySignCallback,
                        signCtx: signCtx,
                        signerOwner: store,
                        displayName: displayName,
                        preferredPort: preferredPort,
                        expectedEpoch: expectedEpoch
                    )
                }
            } catch {
                return nil
            }
        }.value

        guard runtimeGeneration == currentGeneration else {
            return false
        }
        if Task.isCancelled {
            await Task.detached(priority: .userInitiated) {
                handle.stopNetwork()
            }.value
            if runtimeGeneration == currentGeneration {
                retainedIdentityStore = nil
                listenPort = 0
            }
            return false
        }

        guard let port = boundPort, port > 0 else {
            retainedIdentityStore = nil
            listenPort = 0
            databaseIssue = handle.lastDatabaseIssue()
            runtimeNotice = databaseIssue?.userMessage
                ?? "无法启动局域网安全监听端口，请检查系统防火墙或端口占用后重试。"
            return false
        }

        listenPort = port
        runtimeNotice = nil
        awdlController.start(rustListenPort: port, localDeviceIdPrefix: localDeviceIdPrefix)
        syncAwdlTransportContext()
        if pairingModeActive && bonjourEnabledForCurrentPairing {
            pairingAdvertiser.start(
                displayName: effectiveDisplayName,
                port: port,
                instanceToken: pairingInstanceToken,
                deviceIdPrefix: localDeviceIdPrefix
            )
        }
        refreshHistory(databaseURL: targetURL)
        startRuntimePolling(databaseURL: targetURL)
        return true
    }

    private func startRuntimePolling(databaseURL: URL?) {
        runtimePollTask?.cancel()
        let currentGeneration = runtimeGeneration
        runtimePollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, self.runtimeGeneration == currentGeneration else { return }
                await self.syncRuntimeSnapshot(databaseURL: databaseURL)
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
    }

    private func syncRuntimeSnapshot(databaseURL: URL?) async {
        let currentGeneration = runtimeGeneration
        let handle = coreHandle
        let requestedSummarySequence = lastEventSequence
        let shouldRefreshSummaries = conversationSummariesSequence != requestedSummarySequence
        let previousAvatars = avatarSnapshot
        let (pairing, peers, offers, summaries, pathsMap, currentRelayStatus, currentRelayCandidates, currentRelayPairingPeers, currentRelayPairingAvailable, currentDeviceRelayPairingCandidates, avatars) = await Task.detached(priority: .userInitiated) {
            () -> (ActivePairingState, [OnlinePeerInfo], [PendingFileOffer], [DeviceConversationSummary]?, [String: [PeerTransportPath]], RelayStatusModel, [RelayCandidateInfo], [RelayPairingPeerInfo], Bool, [DeviceRelayPairingPeer], DeviceAvatarSnapshot?) in
            let summaryList: [DeviceConversationSummary]?
            if shouldRefreshSummaries, let path = try? Self.resolveDatabaseURL(databaseURL) {
                summaryList = handle.conversationSummaries(path: path.path)
            } else {
                summaryList = nil
            }
            let currentPeers = handle.onlineDevices()
            var map: [String: [PeerTransportPath]] = [:]
            for p in currentPeers {
                map[p.deviceId] = handle.peerPaths(deviceId: p.deviceId)
            }
            return (
                handle.activePairing(),
                currentPeers,
                handle.pendingFileOffers(),
                summaryList,
                map,
                handle.relayStatus(),
                handle.relayCandidates(),
                handle.relayPairingPeers(),
                handle.relayPairingSupport(),
                handle.deviceRelayPairingCandidates(),
                Self.readDeviceAvatars(handle: handle, previous: previousAvatars)
            )
        }.value
        guard runtimeGeneration == currentGeneration, !Task.isCancelled else { return }
        applyDeviceAvatars(avatars)
        if relayStatus != currentRelayStatus {
            relayStatus = currentRelayStatus
        }
        if relayCandidates != currentRelayCandidates {
            relayCandidates = currentRelayCandidates
        }
        if relayPairingPeers != currentRelayPairingPeers {
            relayPairingPeers = currentRelayPairingPeers
        }
        if relayPairingAvailable != currentRelayPairingAvailable {
            relayPairingAvailable = currentRelayPairingAvailable
        }
        let candidates = pairingModeActive ? currentDeviceRelayPairingCandidates : []
        if deviceRelayPairingCandidates != candidates {
            deviceRelayPairingCandidates = candidates
        }
        let rewrittenPairing = ActivePairingState(
            phase: pairing.phase,
            attemptId: pairing.attemptId,
            peerId: pairing.peerId,
            peerName: pairing.peerName,
            peerAddress: awdlController.rewriteAddressIfBridged(pairing.peerAddress),
            sasCode: pairing.sasCode,
            localConfirmed: pairing.localConfirmed,
            peerConfirmed: pairing.peerConfirmed,
            detail: pairing.detail
        )
        let rewrittenPeers = peers.map { peer in
            OnlinePeerInfo(
                deviceId: peer.deviceId,
                displayName: peer.displayName,
                address: peer.transportKind == .awdl ? "AWDL 点对点" : awdlController.rewriteAddressIfBridged(peer.address),
                transportKind: peer.transportKind,
                manualOverride: peer.manualOverride,
                hasActiveFileTransfer: peer.hasActiveFileTransfer,
                markdownSupported: peer.markdownSupported,
                relayDeviceName: peer.transportKind == .deviceRelay ? relayDeviceName(for: peer.address, peers: peers) : nil
            )
        }
        if activePairing != rewrittenPairing {
            activePairing = rewrittenPairing
        }
        if onlineDevices != rewrittenPeers {
            onlineDevices = rewrittenPeers
        }
        // 对端在我们的会话存续期间修改展示名称时，同步更新本地设备历史中的名称。
        if case .loaded(let devices) = deviceHistory {
            var updated = devices
            var nameChanged = false
            for peer in rewrittenPeers {
                if let index = updated.firstIndex(where: { $0.id == peer.deviceId }),
                   updated[index].name != peer.displayName {
                    updated[index] = updated[index].withName(peer.displayName)
                    nameChanged = true
                }
            }
            if nameChanged {
                deviceHistory = .loaded(updated)
            }
        }
        // 在线通道变化提示（中继 -> 局域网/AWDL 自动升级，或回退中继）。
        let currentKinds = Dictionary(
            uniqueKeysWithValues: rewrittenPeers.map { ($0.deviceId, $0.transportKind) }
        )
        if !isSwitchingTransport, let chatId = selectedChatPeerId,
           let previous = lastOnlineTransportKinds[chatId],
           let current = currentKinds[chatId],
           previous != current {
            let label = rewrittenPeers.first(where: { $0.deviceId == chatId })?.transportBadgeLabel ?? ""
            if (previous == .relay && current != .relay) || (previous == .deviceRelay && !current.isRelay) {
                chatTransportNotice = ChatTransportNotice(isError: false, text: "已自动切换至「\(label)」")
                runtimeNotice = chatTransportNotice?.text
            } else if current.isRelay {
                chatTransportNotice = ChatTransportNotice(isError: false, text: "网络变化，已切换至「\(label)」")
                runtimeNotice = chatTransportNotice?.text
            }
        }
        lastOnlineTransportKinds = currentKinds
        if peerPathsByDevice != pathsMap {
            peerPathsByDevice = pathsMap
        }
        syncAwdlTransportContext()
        await evaluateAwdlAutoReconnect()
        if let summaries {
            let isNewer = conversationSummariesSequence.map { requestedSummarySequence >= $0 } ?? true
            if isNewer {
                applyConversationSummaries(summaries)
                conversationSummariesSequence = requestedSummarySequence
            }
        }
        if pendingFileOffers != offers {
            let newOffers = offers.filter { o in
                !pendingFileOffers.contains(where: { $0.requestId == o.requestId })
            }
            pendingFileOffers = offers
            autoAcceptingOfferIds.formIntersection(Set(offers.map(\.requestId)))
            if !appSettings.fileTransferPrompt {
                // 关闭“接收前确认”后：直接接收新请求到默认保存目录，不再弹确认面板。
                autoAcceptPendingOffersIfConfigured(newOffers)
            } else if let newOffer = newOffers.first, appSettings.fileNotifications {
                MacSystemIntegration.postLocalNotification(
                    title: "收到文件传输请求",
                    body: "\(newOffer.peerName) 请求向你发送 \(newOffer.files.count) 个文件",
                    peerId: newOffer.peerId
                )
            }
        }
        var shouldRefreshChat = false
        if historyWorker == nil {
            let outcome = await pollAndResyncIfNeeded(databaseURL: databaseURL)
            switch outcome {
            case .changed, .resyncRequired:
                shouldRefreshChat = true
            case .upToDate(let current):
                if current != lastChatSequence {
                    shouldRefreshChat = true
                }
            case .failed:
                break
            }
        } else {
            shouldRefreshChat = true
        }
        guard runtimeGeneration == currentGeneration, !Task.isCancelled else { return }
        if selectedChatPeerId != nil {
            let hasPendingOutgoing = activeChatMessages.contains(where: { $0.status == .pending })
            let hasActiveTransfers = activeChatFiles.contains(where: {
                $0.status == .pending || $0.status == .accepted || $0.status == .transferring || $0.status == .waitingForResume
            })
            if shouldRefreshChat || hasPendingOutgoing || hasActiveTransfers || lastChatSequence != lastEventSequence {
                await refreshActiveChatMessages(databaseURL: databaseURL)
            }
        }
    }

    private nonisolated static func defaultAppSupportDirectory() throws -> URL {
        // 测试进程绝不能读写真实的 ~/Library/Application Support/DropCat，
        // 否则测试用的固定密钥会污染生产历史库。
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent(
                    "DropCatTests-\(ProcessInfo.processInfo.processIdentifier)",
                    isDirectory: true
                )
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true
            )
            return directory
        }
        if let isolated = isolatedDataDirectoryOverride {
            try FileManager.default.createDirectory(
                at: isolated,
                withIntermediateDirectories: true
            )
            return isolated
        }
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let directory = support.appendingPathComponent("DropCat", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private nonisolated static func resolveDatabaseURL(_ targetURL: URL?) throws -> URL {
        if let targetURL {
            return targetURL
        }
        let directory = try defaultAppSupportDirectory()
        return directory.appendingPathComponent("history.sqlite")
    }

    /// - Parameter showLoading: 仅用户主动刷新或首次加载时显示 `.loading`。
    ///   后台轮询触发的刷新不得清空当前列表，否则设备列表会随事件频繁闪烁。
    func refreshHistory(databaseURL: URL? = nil, showLoading: Bool = true) {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        historyGeneration &+= 1
        let currentGeneration = historyGeneration
        historyWorker?.cancel()
        if showLoading {
            deviceHistory = .loading
        }
        let handle = coreHandle
        historyWorker = Task { [weak self] in
            let (result, sequence) = await Task.detached(priority: .userInitiated) { () -> (DeviceHistoryState, UInt64?) in
                do {
                    let path: URL
                    if let targetURL {
                        path = targetURL
                    } else {
                        let directory = try Self.defaultAppSupportDirectory()
                        path = directory.appendingPathComponent("history.sqlite")
                    }
                    return handle.snapshot(path: path.path)
                } catch {
                    return (.failed, nil)
                }
            }.value
            guard let self, self.historyGeneration == currentGeneration, !Task.isCancelled else { return }
            // 相同内容不重复发布，避免驱动整页重绘。
            if self.deviceHistory != result {
                self.deviceHistory = result
            }
            if result == .failed {
                self.databaseIssue = handle.lastDatabaseIssue() ?? .storageFailure
            } else {
                self.databaseIssue = nil
            }
            if let sequence {
                self.lastEventSequence = sequence
            }
            self.historyWorker = nil
            self.syncAwdlTransportContext()
        }
    }

    /// 用户在确认对话框中显式重置无法解密/损坏的本地历史。
    /// 仅删除历史数据库与其密钥，不触碰设备身份、配对状态或磁盘文件。
    @discardableResult
    func resetLocalHistory(databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let keyStore = databaseKeyStore
        let removed = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                handle.resetDatabase()
                let fileManager = FileManager.default
                for suffix in ["", "-journal", "-wal", "-shm"] {
                    let url = URL(fileURLWithPath: path.path + suffix)
                    if fileManager.fileExists(atPath: url.path) {
                        try fileManager.removeItem(at: url)
                    }
                }
                // 清理上次中断迁移遗留的临时库（<path>.encrypting-<pid>）。
                let directory = path.deletingLastPathComponent()
                let prefix = path.lastPathComponent + ".encrypting-"
                if let entries = try? fileManager.contentsOfDirectory(atPath: directory.path) {
                    for entry in entries where entry.hasPrefix(prefix) {
                        try? fileManager.removeItem(at: directory.appendingPathComponent(entry))
                    }
                }
                try keyStore.deleteKey()
                return true
            } catch {
                return false
            }
        }.value
        guard removed else {
            databaseIssue = .storageFailure
            return false
        }
        databaseIssue = nil
        conversationSummariesSequence = nil
        refreshHistory(databaseURL: targetURL)
        // The failed startup that produced the recovery UI may have left
        // listenPort == 0; always try to start the runtime after a reset.
        _ = await startNetworkRuntime(databaseURL: targetURL)
        return true
    }

    func setDevicePinned(deviceId: String, pinned: Bool, databaseURL: URL? = nil) async -> Bool {
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path: URL
                if let targetURL {
                    path = targetURL
                } else {
                    let directory = try Self.defaultAppSupportDirectory()
                    path = directory.appendingPathComponent("history.sqlite")
                }
                return handle.setDevicePinned(path: path.path, deviceId: deviceId, pinned: pinned)
            } catch {
                return (false, nil)
            }
        }.value
        if ok {
            if let seq {
                lastEventSequence = seq
            }
            refreshHistory(databaseURL: targetURL, showLoading: false)
        }
        return ok
    }

    func updateDeviceNote(deviceId: String, note: String?, databaseURL: URL? = nil) async -> Bool {
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path: URL
                if let targetURL {
                    path = targetURL
                } else {
                    let directory = try Self.defaultAppSupportDirectory()
                    path = directory.appendingPathComponent("history.sqlite")
                }
                return handle.updateDeviceNote(path: path.path, deviceId: deviceId, note: note)
            } catch {
                return (false, nil)
            }
        }.value
        if ok {
            if let seq {
                lastEventSequence = seq
            }
            refreshHistory(databaseURL: targetURL, showLoading: false)
        }
        return ok
    }

    /// 检查事件序号是否发生变更或断档；当存在变更或断档时自动拉取完整快照恢复状态。
    func pollAndResyncIfNeeded(simulatedLastSeen: UInt64? = nil, databaseURL: URL? = nil) async -> CorePollOutcome {
        let targetURL = databaseURL ?? activeDatabaseURL
        let seen = simulatedLastSeen ?? lastEventSequence
        let handle = coreHandle
        let outcome = await Task.detached(priority: .userInitiated) { () -> CorePollOutcome in
            do {
                let path: URL
                if let targetURL {
                    path = targetURL
                } else {
                    let directory = try Self.defaultAppSupportDirectory()
                    path = directory.appendingPathComponent("history.sqlite")
                }
                return handle.pollChanges(path: path.path, lastSeen: seen)
            } catch {
                return .failed
            }
        }.value
        switch outcome {
        case .changed, .resyncRequired:
            refreshHistory(databaseURL: targetURL, showLoading: false)
        case .upToDate(let current):
            // 每 200ms 轮询都会走到这里；序号未变化时不发布，避免驱动整个界面无谓重绘。
            if lastEventSequence != current {
                lastEventSequence = current
            }
        case .failed:
            deviceHistory = .failed
            databaseIssue = handle.lastDatabaseIssue() ?? .storageFailure
        }
        return outcome
    }

    func refreshIdentity(store: DeviceIdentityStore? = nil) {
        identityGeneration &+= 1
        let currentGeneration = identityGeneration
        identityWorker?.cancel()
        localIdentity = .loading
        identityWorker = Task { [weak self] in
            let state = await Task.detached(priority: .userInitiated) { () -> LocalIdentityState in
                do {
                    let identityStore: DeviceIdentityStore
                    if let store {
                        identityStore = store
                    } else {
                        let directory = try Self.defaultAppSupportDirectory()
                        identityStore = Self.makeDefaultDeviceIdentityStore(in: directory)
                    }
                    return identityStore.loadOrInitialize()
                } catch {
                    return .failed("无法准备设备身份目录：\(error.localizedDescription)")
                }
            }.value
            guard let self, self.identityGeneration == currentGeneration, !Task.isCancelled else { return }
            self.localIdentity = state
            self.identityWorker = nil
            Task { [weak self] in
                await self?.syncWebHostState()
            }
        }
    }

    func refreshDiscoveryScanPlan() {
        scanPlanGeneration &+= 1
        let currentGeneration = scanPlanGeneration
        scanPlanWorker?.cancel()
        discoveryScanPlan = .loading
        scanPlanWorker = Task { [weak self] in
            let state = await Task.detached(priority: .userInitiated) { () -> DiscoveryScanPlanState in
                let receiver = DiscoveryPlanReceiver()
                let context = Unmanaged.passUnretained(receiver).toOpaque()
                var totalTargets: UInt32 = 0
                var skippedInterfaces: UInt32 = 0
                var maxConcurrency: UInt32 = 0
                var maxProbesPerSecond: UInt32 = 0
                let code = withExtendedLifetime(receiver) {
                    dropcat_discovery_scan_plan(
                        receiveDiscoveryPlanInterface,
                        context,
                        &totalTargets,
                        &skippedInterfaces,
                        &maxConcurrency,
                        &maxProbesPerSecond
                    )
                }
                guard code == 0 else { return .failed }
                return .loaded(DiscoveryScanPlan(
                    interfaces: receiver.interfaces,
                    totalTargets: totalTargets,
                    skippedInterfaces: skippedInterfaces,
                    maxConcurrency: maxConcurrency,
                    maxProbesPerSecond: maxProbesPerSecond
                ))
            }.value
            guard let self, self.scanPlanGeneration == currentGeneration, !Task.isCancelled else { return }
            self.discoveryScanPlan = state
            self.scanPlanWorker = nil
        }
    }

    /// 进入配对模式（使用 Rust 核心的单调时钟权威计时）；仅在此期间启动 Bonjour 候选浏览。
    @discardableResult
    func enterPairingMode(
        durationSeconds: UInt64 = 180,
        databaseURL: URL? = nil,
        enableBonjour: Bool = (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil)
    ) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        // 进入新的配对会话前清除上次已结束的配对快照，避免重新开启配对模式时再次弹出历史设备。
        if activePairing.phase == .failed || activePairing.phase == .completed {
            await clearActivePairing()
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, remainingMs, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64, UInt64?) in
            do {
                let path: URL
                if let targetURL {
                    path = targetURL
                } else {
                    let directory = try Self.defaultAppSupportDirectory()
                    path = directory.appendingPathComponent("history.sqlite")
                }
                return handle.enterPairingMode(path: path.path, durationSeconds: durationSeconds)
            } catch {
                return (false, 0, nil)
            }
        }.value

        guard ok else { return false }
        if let seq {
            lastEventSequence = seq
        }
        pairingModeActive = true
        pairingRemainingSeconds = Int((remainingMs + 999) / 1000)
        discoveredCandidates = []
        latestRawCandidates = []
        candidateSelfCache = [:]
        candidateVerifyingIDs = []
        discoveryFilterGeneration &+= 1
        bonjourEnabledForCurrentPairing = enableBonjour
        let sessionToken = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16))
        pairingInstanceToken = sessionToken
        refreshDiscoveryScanPlan()

        if enableBonjour {
            if listenPort > 0 {
                pairingAdvertiser.start(
                    displayName: effectiveDisplayName,
                    port: listenPort,
                    instanceToken: sessionToken,
                    deviceIdPrefix: localDeviceIdPrefix
                )
                Self.writeLog(tag: "bonjour", "开启配对模式 Bonjour 广播：name=\(effectiveDisplayName), port=\(listenPort)")
            }
            discoveryBrowser.start(
                excludingInstanceToken: sessionToken,
                excludingDeviceIdPrefix: localDeviceIdPrefix,
                onStatus: { [weak self] status in
                    self?.discoveryStatus = status
                    Self.writeLog(tag: "bonjour", "Bonjour 发现状态变更：\(status)")
                },
                onCandidates: { [weak self] candidates in
                    guard let self, self.pairingModeActive else { return }
                    self.handleDiscoveredCandidatesUpdate(candidates)
                }
            )
        } else {
            discoveryStatus = .browsing
        }

        syncAwdlTransportContext()
        publishVerifiedRemoteCandidates()

        pairingTimerTask?.cancel()
        pairingTimerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, !Task.isCancelled else { return }
                await self.syncPairingModeStatus(databaseURL: targetURL)
                if !self.pairingModeActive {
                    return
                }
            }
        }
        return true
    }

    /// 立即退出配对模式，停止 Bonjour 与 AWDL 配对发现/广播并清空所有未授信未知候选。
    func exitPairingMode(databaseURL: URL? = nil) async {
        pairingTimerTask?.cancel()
        pairingTimerTask = nil
        bonjourEnabledForCurrentPairing = false
        pairingInstanceToken = nil
        discoveryFilterGeneration &+= 1
        latestRawCandidates = []
        candidateSelfCache = [:]
        candidateVerifyingIDs = []
        pairingAdvertiser.stop()
        discoveryBrowser.stop()
        pairingModeActive = false
        pairingRemainingSeconds = 0
        discoveredCandidates = []
        discoveryStatus = .idle
        syncAwdlTransportContext()

        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (_, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.exitPairingMode(path: path.path)
            } catch {
                return (false, nil)
            }
        }.value
        if let seq {
            lastEventSequence = seq
        }
    }

    private func syncPairingModeStatus(databaseURL: URL?) async {
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (active, remainingMs) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.pairingModeStatus(path: path.path)
            } catch {
                return (false, 0)
            }
        }.value
        if active {
            pairingModeActive = true
            pairingRemainingSeconds = Int((remainingMs + 999) / 1000)
        } else {
            pairingTimerTask?.cancel()
            pairingTimerTask = nil
            bonjourEnabledForCurrentPairing = false
            pairingInstanceToken = nil
            discoveryFilterGeneration &+= 1
            latestRawCandidates = []
            candidateSelfCache = [:]
            candidateVerifyingIDs = []
            pairingAdvertiser.stop()
            discoveryBrowser.stop()
            pairingModeActive = false
            pairingRemainingSeconds = 0
            discoveredCandidates = []
            discoveryStatus = .idle
            syncAwdlTransportContext()
        }
    }

    private func handleDiscoveredCandidatesUpdate(_ rawCandidates: [DiscoveredCandidate]) {
        latestRawCandidates = rawCandidates
        publishVerifiedRemoteCandidates()

        let currentGen = discoveryFilterGeneration
        let localPort = listenPort
        let localToken = pairingInstanceToken
        let localDid = localDeviceIdPrefix

        for candidate in rawCandidates {
            let cacheKey = "\(candidate.id)|\(localPort)"
            if candidateSelfCache[cacheKey] != nil || candidateVerifyingIDs.contains(cacheKey) {
                continue
            }
            candidateVerifyingIDs.insert(cacheKey)
            Task { [weak self] in
                guard let self else { return }
                let detailsResult = await self.discoveryBrowser.resolveDetails(candidate: candidate, timeoutSeconds: 1.5)
                guard self.pairingModeActive, self.discoveryFilterGeneration == currentGen else { return }
                self.candidateVerifyingIDs.remove(cacheKey)

                let localIPs = self.localAllInterfaceIPs()
                switch detailsResult {
                case .success(let resolved):
                    let isSelf = LanDiscoveryBrowser.isSelfResolvedService(
                        resolved,
                        localIPs: localIPs,
                        localPort: localPort,
                        localInstanceToken: localToken,
                        localDeviceIdPrefix: localDid
                    )
                    self.candidateSelfCache[cacheKey] = isSelf
                    if isSelf {
                        Self.writeLog(tag: "bonjour", "已自动过滤本机多网口 Bonjour 广播候选：name=\(candidate.displayName), iface=\(candidate.interfaceDescription)")
                    }
                case .failure:
                    // 若解析超时，且名称与本机正在广播名称一致（含系统重名后缀），保守过滤避免闪现本机；
                    // 若为其他名称，允许展示并在点击时再次做全地址自校验。
                    if let pubName = self.pairingAdvertiser.publishedServiceName,
                       candidate.displayName == pubName || candidate.displayName.hasPrefix("\(pubName) (") {
                        self.candidateSelfCache[cacheKey] = true
                    } else {
                        self.candidateSelfCache[cacheKey] = false
                    }
                }
                self.publishVerifiedRemoteCandidates()
            }
        }
    }

    private func publishVerifiedRemoteCandidates() {
        let localPort = listenPort
        let verifiedBonjour = latestRawCandidates.filter { candidate in
            let cacheKey = "\(candidate.id)|\(localPort)"
            return candidateSelfCache[cacheKey] == false
        }
        let awdlPairingCandidates: [DiscoveredCandidate]
        if pairingModeActive && awdlP2PEnabled {
            awdlPairingCandidates = latestAwdlPeers
                .filter(\.isPairingAdvertised)
                .map { $0.toDiscoveredCandidate() }
        } else {
            awdlPairingCandidates = []
        }
        let merged = CandidateMerger.merge(
            bonjourCandidates: verifiedBonjour,
            awdlCandidates: awdlPairingCandidates
        )
        if discoveredCandidates != merged {
            discoveredCandidates = merged
        }
    }

    /// 解析候选（AWDL 优先走出站桥接，Bonjour 走服务解析）并向对端发起双向 TLS 1.3 + Matrix SAS 首次配对。
    func connectToCandidate(_ candidate: DiscoveredCandidate) async {
        guard pairingModeActive else {
            runtimeNotice = "请先开启配对模式后再向局域网候选设备发起配对。"
            return
        }

        if candidate.source == .awdl {
            guard let awdlRef = candidate.awdlEndpoint else {
                await fallbackOrFailAwdlCandidate(candidate, reason: "缺少 AWDL 端点信息。")
                return
            }
            runtimeNotice = "正在通过 AWDL 点对点通道连接候选设备“\(candidate.displayName)”…"
            switch awdlController.prepareOutboundBridge(to: awdlRef.endpoint, peerKey: candidate.id) {
            case .success(let bridgeEndpoint):
                Self.writeLog(tag: "awdl", "发起 AWDL 配对桥接：port=\(bridgeEndpoint.port)")
                let ok: Bool
                if let override = pairingConnectOverride {
                    ok = await override(bridgeEndpoint)
                } else {
                    ok = await connectPairing(endpoint: bridgeEndpoint)
                }
                if ok {
                    runtimeNotice = "已通过 AWDL 点对点发起双向 TLS 1.3 配对握手，请等待双端短码确认…"
                    return
                }
                await fallbackOrFailAwdlCandidate(candidate, reason: "无法发起双向 TLS 1.3 握手。")
            case .failure(let error):
                Self.writeLog(level: 2, tag: "awdl", "AWDL 配对桥接失败：\(error.localizedDescription)")
                await fallbackOrFailAwdlCandidate(candidate, reason: error.localizedDescription)
            }
            return
        }

        await connectViaBonjourCandidate(candidate)
    }

    private func fallbackOrFailAwdlCandidate(_ candidate: DiscoveredCandidate, reason: String) async {
        if let fallback = candidate.fallbackBonjour {
            runtimeNotice = "AWDL 连接失败（\(reason)），正在回退至局域网 Bonjour 地址…"
            Self.writeLog(level: 2, tag: "awdl", "AWDL 失败，回退至 Bonjour：iface=\(fallback.interfaceDescription)")
            let bonjourCandidate = DiscoveredCandidate(
                id: "fallback|\(candidate.id)",
                displayName: candidate.displayName,
                interfaceDescription: fallback.interfaceDescription,
                source: .bonjour,
                serviceName: fallback.serviceName,
                serviceType: fallback.serviceType,
                serviceDomain: fallback.serviceDomain,
                deviceIdPrefix: candidate.deviceIdPrefix,
                instanceToken: candidate.instanceToken
            )
            await connectViaBonjourCandidate(bonjourCandidate)
            return
        }
        runtimeNotice = "无法通过 AWDL 连接候选设备“\(candidate.displayName)”：\(reason) 可重试或改用手动 IP 连接。"
    }

    private func connectViaBonjourCandidate(_ candidate: DiscoveredCandidate) async {
        runtimeNotice = "正在解析候选设备“\(candidate.displayName)”的局域网地址…"
        let resolved: Result<ResolvedBonjourService, BonjourResolveError>
        if let override = bonjourResolveOverride {
            resolved = await override(candidate)
        } else {
            resolved = await discoveryBrowser.resolveDetails(candidate: candidate)
        }
        switch resolved {
        case .success(let details):
            if LanDiscoveryBrowser.isSelfResolvedService(
                details,
                localIPs: localAllInterfaceIPs(),
                localPort: listenPort,
                localInstanceToken: pairingInstanceToken,
                localDeviceIdPrefix: localDeviceIdPrefix
            ) {
                let cacheKey = "\(candidate.id)|\(listenPort)"
                candidateSelfCache[cacheKey] = true
                publishVerifiedRemoteCandidates()
                runtimeNotice = "该候选属于本机网络接口，已过滤。"
                Self.writeLog(level: 2, tag: "bonjour", "拦截点击本机 Bonjour 候选：\(candidate.displayName)")
                return
            }
            // 链路本地 IPv6 缺少 scope id 无法直连，按优先级排列后逐个尝试，避免首选地址不可达即配对失败。
            let ordered = LanDiscoveryBrowser.orderedConnectEndpoints(details.endpoints)
            let remote = ordered.filter { !isSelfEndpoint($0) }
            guard !remote.isEmpty else {
                if details.endpoints.isEmpty {
                    runtimeNotice = "无法解析候选设备“\(candidate.displayName)”：\(BonjourResolveError.noReachableAddress.localizedDescription)"
                } else if ordered.isEmpty {
                    runtimeNotice = "候选设备“\(candidate.displayName)”仅通告了无法直接连接的链路本地 IPv6 地址，请检查对端网络或改用手动 IP。"
                } else {
                    runtimeNotice = "候选设备“\(candidate.displayName)”解析到的地址均指向本机，已忽略。"
                }
                return
            }
            Self.writeLog(
                tag: "bonjour",
                "解析候选“\(candidate.displayName)”得到 \(details.endpoints.count) 个地址，按顺序尝试：\(remote.map(\.formatted).joined(separator: ", "))"
            )
            if remote.allSatisfy({ LanDiscoveryBrowser.isLinkLocalEndpoint($0) }) {
                Self.writeLog(
                    level: 2,
                    tag: "bonjour",
                    "候选“\(candidate.displayName)”仅通告链路本地地址，可能表示对端未获取局域网 IP 或被网络隔离"
                )
            }
            if remote.count == 1 {
                runtimeNotice = "已解析候选地址 \(remote[0].formatted)，正在发起双向 TLS 1.3 安全握手…"
            } else {
                runtimeNotice = "已解析 \(remote.count) 个候选地址（\(remote.map(\.formatted).joined(separator: "、"))），正在依次发起双向 TLS 1.3 握手…"
            }
            if let override = pairingConnectOverride {
                _ = await override(remote[0])
            } else {
                await connectPairing(endpoints: remote)
            }
        case .failure(let error):
            runtimeNotice = "无法解析候选设备“\(candidate.displayName)”：\(error.localizedDescription)"
        }
    }

    private func localAllInterfaceIPs() -> Set<String> {
        var ips: Set<String> = ["127.0.0.1", "::1", "0.0.0.0", "::"]
        if case .loaded(let addresses) = networkInfo {
            for item in addresses {
                ips.insert(LanDiscoveryBrowser.normalizeIP(item.address))
            }
        }
        let receiver = NetworkReceiver()
        let context = Unmanaged.passUnretained(receiver).toOpaque()
        let code = withExtendedLifetime(receiver) {
            dropcat_network_addresses(receiveNetworkAddress, context)
        }
        if code == 0 {
            for item in receiver.addresses {
                ips.insert(LanDiscoveryBrowser.normalizeIP(item.address))
            }
        }
        return ips
    }

    private func isSelfEndpoint(_ endpoint: ManualEndpoint) -> Bool {
        guard listenPort > 0, endpoint.port == listenPort else {
            return false
        }
        let host = LanDiscoveryBrowser.normalizeIP(endpoint.host)
        if LanDiscoveryBrowser.isLoopbackOrUnspecifiedHost(host) {
            return true
        }
        return localAllInterfaceIPs().contains(host)
    }

    /// 在配对模式下向指定端点发起首次双向 TLS 1.3 + SAS 配对连接。
    @discardableResult
    func connectPairing(endpoint: ManualEndpoint, databaseURL: URL? = nil) async -> Bool {
        guard pairingModeActive else {
            runtimeNotice = "当前未开启配对模式，已阻止发起未授权首次配对。"
            return false
        }
        guard listenPort > 0 else {
            runtimeNotice = "局域网安全监听尚未启动，请等待初始化完成或检查本机身份状态。"
            return false
        }
        if isSelfEndpoint(endpoint) {
            runtimeNotice = "该地址指向本机设备（\(endpoint.formatted)），不能与自己配对。"
            Self.writeLog(level: 2, tag: "pairing", "已拦截指向本机监听端口的自配对请求：\(endpoint.formatted)")
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ipPort = endpoint.formatted
        let code = await Task.detached(priority: .userInitiated) { () -> Int32 in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.connectPairing(path: path.path, ipPort: ipPort)
            } catch {
                return -2
            }
        }.value

        switch code {
        case 0:
            runtimeNotice = "已向 \(ipPort) 发起双向 TLS 1.3 配对握手，请等待双端短码确认…"
            await syncRuntimeSnapshot(databaseURL: targetURL)
            return true
        case -1:
            runtimeNotice = "无法发起配对：目标地址无效或本机未处于有效配对模式。"
            return false
        default:
            runtimeNotice = "无法发起配对：当前已有进行中的配对或局域网运行时未就绪。"
            return false
        }
    }

    /// 在配对模式下按顺序尝试多个候选地址的首次配对；TCP 连接失败时由核心自动改用下一个地址。
    @discardableResult
    func connectPairing(endpoints: [ManualEndpoint], databaseURL: URL? = nil) async -> Bool {
        guard pairingModeActive else {
            runtimeNotice = "当前未开启配对模式，已阻止发起未授权首次配对。"
            return false
        }
        guard listenPort > 0 else {
            runtimeNotice = "局域网安全监听尚未启动，请等待初始化完成或检查本机身份状态。"
            return false
        }
        let targets = endpoints.filter { !isSelfEndpoint($0) }
        guard !targets.isEmpty else {
            runtimeNotice = "候选地址均指向本机设备，不能与自己配对。"
            return false
        }
        if targets.count < endpoints.count {
            Self.writeLog(level: 2, tag: "pairing", "已过滤 \(endpoints.count - targets.count) 个指向本机的候选地址")
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ipPorts = targets.map(\.formatted).joined(separator: ",")
        let code = await Task.detached(priority: .userInitiated) { () -> Int32 in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.connectPairingCandidates(path: path.path, ipPorts: ipPorts)
            } catch {
                return -2
            }
        }.value

        switch code {
        case 0:
            if targets.count > 1 {
                runtimeNotice = "已发起配对握手，正在依次尝试 \(targets.count) 个候选地址，请等待双端短码确认…"
            } else {
                runtimeNotice = "已向 \(targets[0].formatted) 发起双向 TLS 1.3 配对握手，请等待双端短码确认…"
            }
            await syncRuntimeSnapshot(databaseURL: targetURL)
            return true
        case -1:
            runtimeNotice = "无法发起配对：目标地址无效或本机未处于有效配对模式。"
            return false
        default:
            runtimeNotice = "无法发起配对：当前已有进行中的配对或局域网运行时未就绪。"
            return false
        }
    }

    @discardableResult
    func connectPairingViaDeviceRelay(_ candidate: DeviceRelayPairingPeer) async -> Bool {
        guard pairingModeActive, deviceRelayPairingCandidates.contains(where: { $0.id == candidate.id }) else {
            runtimeNotice = "该设备中继配对候选已失效，请确认双方仍处于配对模式。"
            return false
        }
        let handle = coreHandle
        let code = await Task.detached(priority: .userInitiated) {
            handle.connectPairingViaDeviceRelay(candidate)
        }.value
        guard code == 0 else {
            runtimeNotice = "无法经设备中继发起配对，请确认转发设备仍可用，然后重试。"
            return false
        }
        runtimeNotice = "已\(deviceRelayLabel(via: candidate.via))发起配对，请等待双端短码确认…"
        await syncRuntimeSnapshot(databaseURL: activeDatabaseURL)
        return true
    }

    /// 经 Relay 向同一中继上处于配对模式的设备前缀发起首次配对。
    @discardableResult
    func connectPairingViaRelay(prefix: String, databaseURL: URL? = nil) async -> Bool {
        guard pairingModeActive else {
            runtimeNotice = "当前未开启配对模式，已阻止发起未授权首次配对。"
            return false
        }
        guard relayPairingAvailable else {
            runtimeNotice = "中继未连接或服务端协议版本过旧，无法使用中继配对；请检查设置或升级 Relay 服务端。"
            return false
        }
        guard relayPairingPeers.contains(where: { $0.didPrefix == prefix }) else {
            runtimeNotice = "该设备已不在中继配对候选列表中，请刷新后重试。"
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let code = await Task.detached(priority: .userInitiated) { () -> Int32 in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.connectPairingViaRelay(path: path.path, didPrefix: prefix)
            } catch {
                return -2
            }
        }.value

        switch code {
        case 0:
            runtimeNotice = "已通过中继向设备 \(prefix.prefix(8))… 发起配对握手，请等待双端短码确认…"
            await syncRuntimeSnapshot(databaseURL: targetURL)
            return true
        case -1:
            runtimeNotice = "无法经中继发起配对：目标前缀无效、不在候选列表或本机配对模式已失效。"
            return false
        default:
            runtimeNotice = "无法经中继发起配对：中继未连接或当前已有进行中的配对。"
            return false
        }
    }

    /// 对已配对设备发起固定 SPKI 双向 TLS 1.3 重连；未指定端点时优先使用已发现的 AWDL 对端，
    /// 否则回退到最近已知地址。
    @discardableResult
    func connectPaired(deviceId: String, endpoint: ManualEndpoint? = nil, databaseURL: URL? = nil) async -> Bool {
        guard listenPort > 0 else {
            runtimeNotice = "局域网安全监听尚未启动，无法连接已配对设备。"
            return false
        }
        if endpoint == nil, awdlP2PEnabled,
           let peer = Self.matchingAwdlPeer(deviceId: deviceId, in: latestAwdlPeers) {
            runtimeNotice = "正在通过 AWDL 点对点通道重连已配对设备…"
            return await connectPairedViaAwdl(deviceId: deviceId, peer: peer)
        }
        if endpoint == nil, storedDeviceIsAwdlOnly(deviceId: deviceId) {
            runtimeNotice = "该设备上次通过 AWDL 点对点连接，当前未发现其广播。请确认对端抛猫正在运行、Wi-Fi 已开启且 AWDL 点对点直连已启用。"
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ipPort = endpoint?.formatted
        let code = await Task.detached(priority: .userInitiated) { () -> Int32 in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.connectPaired(path: path.path, deviceId: deviceId, ipPort: ipPort)
            } catch {
                return -2
            }
        }.value

        switch code {
        case 0:
            runtimeNotice = "正在对已配对设备发起双向 TLS 1.3 公钥认证连接…"
            startConnectWatchdog(deviceId: deviceId, databaseURL: targetURL)
            await syncRuntimeSnapshot(databaseURL: targetURL)
            return true
        case -1:
            runtimeNotice = "无法连接：该设备尚未完成有效配对，或缺少有效的目标地址。"
            return false
        default:
            runtimeNotice = "发起已配对设备连接失败，请确认对端在线且网络可达。"
            return false
        }
    }

    /// 关闭“接收文件前确认”时，把仍在等待确认的请求自动接收到默认目录。
    private func autoAcceptPendingOffersIfConfigured(_ offers: [PendingFileOffer]? = nil) {
        guard !appSettings.fileTransferPrompt else { return }
        for offer in offers ?? pendingFileOffers where !autoAcceptingOfferIds.contains(offer.requestId) {
            autoAcceptingOfferIds.insert(offer.requestId)
            Task { [weak self] in
                guard let self else { return }
                _ = await self.acceptFileOffer(requestId: offer.requestId)
            }
        }
    }

    /// 手动重连的看门狗：若数秒内仍未认证在线，清除“正在连接”状态并给出可操作提示，
    /// 避免对端已解除配对或网络不可达时界面一直停在连接中。
    private func startConnectWatchdog(deviceId: String, databaseURL: URL?) {
        connectWatchdogTask?.cancel()
        connectWatchdogTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 8_000_000_000)
            guard let self, !Task.isCancelled else { return }
            guard !self.onlineDeviceIDs.contains(deviceId) else { return }
            self.runtimeNotice = "连接失败：对端无响应或网络不可达；若对端已解除本机的配对，请重新配对。"
            await self.syncRuntimeSnapshot(databaseURL: databaseURL)
        }
    }

    func confirmActivePairing() async -> Bool {
        let attemptId = activePairing.attemptId
        guard attemptId != 0 else { return false }
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) {
            handle.confirmPairing(attemptId: attemptId)
        }.value
        await syncRuntimeSnapshot(databaseURL: activeDatabaseURL)
        return ok
    }

    func rejectActivePairing() async -> Bool {
        let attemptId = activePairing.attemptId
        guard attemptId != 0 else {
            await clearActivePairing()
            return false
        }
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) {
            handle.rejectPairing(attemptId: attemptId)
        }.value
        await syncRuntimeSnapshot(databaseURL: activeDatabaseURL)
        return ok
    }

    func clearActivePairing() async {
        let handle = coreHandle
        await Task.detached(priority: .userInitiated) {
            handle.clearPairing()
        }.value
        await syncRuntimeSnapshot(databaseURL: activeDatabaseURL)
        if activePairing.phase == .completed || activePairing.phase == .failed || activePairing.phase == .commitUncertain {
            activePairing = .idle
        }
    }

    func unpairDevice(deviceId: String, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, seq, refreshedHistory, refreshedSeq, refreshedPeers) = await Task.detached(priority: .userInitiated) {
            () -> (Bool, UInt64?, DeviceHistoryState?, UInt64?, [OnlinePeerInfo]) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                let (ok, seq) = handle.unpairDevice(path: path.path, deviceId: deviceId)
                guard ok else { return (false, nil, nil, nil, []) }
                let (hist, snapSeq) = handle.snapshot(path: path.path)
                let peers = handle.onlineDevices()
                return (true, seq, hist, snapSeq, peers)
            } catch {
                return (false, nil, nil, nil, [])
            }
        }.value

        if ok {
            if let refreshedHistory {
                historyGeneration &+= 1
                historyWorker?.cancel()
                historyWorker = nil
                deviceHistory = refreshedHistory
            }
            if let finalSeq = refreshedSeq ?? seq {
                lastEventSequence = finalSeq
            }
            onlineDevices = refreshedPeers
            runtimeNotice = "已解除该设备的配对授权并断开实时连接。"
        }
        return ok
    }

    func requestOpenChatFromNotification(peerId: String?) {
        guard let peerId, !peerId.isEmpty else { return }
        notificationTargetPeerId = peerId
    }

    func clearNotificationTargetPeerId() {
        notificationTargetPeerId = nil
    }

    func setChatWindowActive(_ active: Bool) {
        guard isChatWindowActive != active else { return }
        isChatWindowActive = active
        markActiveChatRead()
    }

    private func markActiveChatRead() {
        guard isChatWindowActive, chatHasLoadedTimeline, let peerId = selectedChatPeerId else { return }
        if let summary = conversationSummaries[peerId] {
            lastReadIncomingCounts[peerId] = summary.incomingCount
        }
        let hadUnread = unreadCounts[peerId] != nil
        if hadUnread {
            unreadCounts.removeValue(forKey: peerId)
            updateDockBadge()
        }
        let latestIncomingCursor: (createdAtMs: Int64, kind: UInt8, id: String)? = chatTimeline
            .reversed()
            .compactMap { item -> (Int64, UInt8, String)? in
                switch item {
                case .message(let msg) where msg.direction == .incoming && msg.recalledAtMs == nil:
                    return (msg.createdAtMs, 1, msg.messageId)
                case .file(let file) where file.direction == .incoming && file.recalledAtMs == nil:
                    return (file.createdAtMs, 2, file.fileId)
                default:
                    return nil
                }
            }
            .first
        guard chatNeedsReadReceipt || (hadUnread && latestIncomingCursor != nil) else { return }
        chatNeedsReadReceipt = false
        let handle = coreHandle
        let databaseURL = activeDatabaseURL
        // The FFI uses a serialized DB queue and may wait on a write lock.
        Task.detached(priority: .utility) {
            if let path = try? Self.resolveDatabaseURL(databaseURL) {
                _ = handle.markConversationRead(path: path.path, peerId: peerId, cursor: latestIncomingCursor)
            }
        }
    }

    private func displayNameForPeer(_ peerId: String) -> String {
        if case .loaded(let devices) = deviceHistory,
           let dev = devices.first(where: { $0.id == peerId }) {
            if let note = dev.note?.trimmingCharacters(in: .whitespacesAndNewlines), !note.isEmpty {
                return note
            }
            return dev.name
        }
        if let online = onlineDevices.first(where: { $0.deviceId == peerId }) {
            return online.displayName
        }
        return "抛猫设备"
    }

    private func applyConversationSummaries(_ summaries: [DeviceConversationSummary]) {
        var nextMap: [String: DeviceConversationSummary] = [:]
        for item in summaries {
            nextMap[item.deviceId] = item
        }
        if conversationSummaries != nextMap {
            conversationSummaries = nextMap
        }

        let firstLoad = !summariesInitialized
        var nextUnread: [String: Int] = [:]
        for item in summaries {
            let peerId = item.deviceId
            let prevNotified = lastNotifiedIncomingCounts[peerId] ?? item.incomingCount
            let authoritativeUnread = Int(min(item.unreadCount, UInt64(Int.max)))
            let isActivePeer = isChatWindowActive && chatHasLoadedTimeline && selectedChatPeerId == peerId

            if authoritativeUnread > 0 {
                if isActivePeer {
                    markActiveChatRead()
                } else {
                    nextUnread[peerId] = authoritativeUnread
                }
            }

            if !firstLoad && !isActivePeer && item.incomingCount > prevNotified {
                let peerName = displayNameForPeer(peerId)
                let preview = item.latestPreview.isEmpty ? "收到新消息" : item.latestPreview
                notifyIncomingMessage(peerId: peerId, peerName: peerName, preview: preview)
            }
            lastNotifiedIncomingCounts[peerId] = item.incomingCount
            lastReadIncomingCounts[peerId] = item.incomingCount >= item.unreadCount
                ? item.incomingCount - item.unreadCount : 0
        }
        summariesInitialized = true

        if unreadCounts != nextUnread {
            unreadCounts = nextUnread
        }
        updateDockBadge()
    }

    private func notifyIncomingMessage(peerId: String, peerName: String, preview: String) {
        let isRunningTests = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || NSClassFromString("XCTestCase") != nil
        guard !isRunningTests, NSApp != nil else { return }
        if appSettings.messageNotifications {
            MacSystemIntegration.postLocalNotification(
                title: "来自 \(peerName) 的新消息",
                body: preview,
                peerId: peerId
            )
        }
    }

    private func updateDockBadge() {
        guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil,
              NSClassFromString("XCTestCase") == nil,
              let app = NSApp else { return }
        let total = totalUnreadCount
        app.dockTile.badgeLabel = total > 0 ? (total > 99 ? "99+" : "\(total)") : nil
    }

    func openChat(peerId: String, sessionToken: UUID? = nil, databaseURL: URL? = nil) async {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        chatGeneration &+= 1
        if selectedChatPeerId != peerId {
            applyChatTimeline([])
            chatHasMoreOlder = false
            lastChatSequence = 0
        }
        selectedChatPeerId = peerId
        activeChatSessionToken = sessionToken
        chatErrorNotice = nil
        chatTransportNotice = nil
        chatHasLoadedTimeline = false
        chatNeedsReadReceipt = true
        await refreshActiveChatMessages(databaseURL: databaseURL)
    }

    func closeChat(peerId: String? = nil, sessionToken: UUID? = nil) {
        if let peerId, selectedChatPeerId != peerId {
            return
        }
        if let sessionToken, activeChatSessionToken != sessionToken {
            return
        }
        chatGeneration &+= 1
        selectedChatPeerId = nil
        activeChatSessionToken = nil
        chatHasLoadedTimeline = false
        chatNeedsReadReceipt = false
        applyChatTimeline([])
        chatHasMoreOlder = false
        chatIsLoadingOlder = false
        chatErrorNotice = nil
        chatTransportNotice = nil
        lastChatSequence = 0
    }

    private func applyChatTimeline(_ items: [ChatTimelineItem]) {
        // Keep the latest occurrence of each item ID so newer reads (e.g.
        // `latest` page after `window`) overwrite stale pending states.
        var byId: [String: ChatTimelineItem] = [:]
        byId.reserveCapacity(items.count)
        for item in items {
            byId[item.id] = item
        }
        let sorted = byId.values.sorted { lhs, rhs in
            if lhs.createdAtMs != rhs.createdAtMs {
                return lhs.createdAtMs < rhs.createdAtMs
            }
            if lhs.timelineSortKindRank != rhs.timelineSortKindRank {
                return lhs.timelineSortKindRank < rhs.timelineSortKindRank
            }
            return lhs.timelineSortId < rhs.timelineSortId
        }
        if chatTimeline != sorted {
            chatTimeline = sorted
        }
        let messages = sorted.compactMap { item -> ChatMessage? in
            if case .message(let message) = item { return message }
            return nil
        }
        let files = sorted.compactMap { item -> FileTransferItem? in
            if case .file(let file) = item { return file }
            return nil
        }
        if activeChatMessages != messages {
            activeChatMessages = messages
        }
        if activeChatFiles != files {
            activeChatFiles = files
        }
        updateFileTransferRates(files)
    }

    private func updateFileTransferRates(_ files: [FileTransferItem]) {
        let now = ProcessInfo.processInfo.systemUptime
        var samples: [String: FileTransferRate] = [:]
        var rates: [String: UInt64] = [:]
        for file in files where file.recalledAtMs == nil && (file.status == .accepted || file.status == .transferring) {
            let bytes = min(file.transferredBytes, file.totalBytes)
            var sample = fileRateSamples[file.id] ?? FileTransferRate(bytes: bytes, now: now)
            sample.observe(bytes: bytes, now: now)
            samples[file.id] = sample
            rates[file.id] = sample.bytesPerSecond
        }
        fileRateSamples = samples
        if fileTransferRates != rates {
            fileTransferRates = rates
        }
    }

    func refreshActiveChatMessages(databaseURL: URL? = nil) async {
        guard let peerId = selectedChatPeerId else { return }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let currentChatGen = chatGeneration
        let handle = coreHandle
        let oldest = chatTimeline.first
        let limit = max(20, chatTimeline.count + 20)
        let result = await Task.detached(priority: .userInitiated) { () -> ([ChatTimelineItem], Bool, UInt64)? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                if oldest == nil {
                    return handle.timelinePage(
                        path: path.path,
                        peerId: peerId,
                        mode: 0,
                        before: nil,
                        limit: 20
                    )
                }
                guard let window = handle.timelinePage(
                    path: path.path,
                    peerId: peerId,
                    mode: 3,
                    before: oldest,
                    limit: limit
                ) else {
                    return nil
                }
                // New items may carry timestamps older than the current oldest
                // (different device clocks); merge the latest page as well.
                let latest = handle.timelinePage(
                    path: path.path,
                    peerId: peerId,
                    mode: 0,
                    before: nil,
                    limit: 20
                )
                var items = window.0
                var sequence = window.2
                if let latest {
                    items.append(contentsOf: latest.0)
                    sequence = max(sequence, latest.2)
                }
                return (items, window.1, sequence)
            } catch {
                return nil
            }
        }.value

        guard chatGeneration == currentChatGen,
              selectedChatPeerId == peerId,
              !Task.isCancelled else {
            return
        }
        if let (items, hasMore, sequence) = result {
            let previousReadableIds = Set(chatTimeline.filter(\.isReadableIncoming).map(\.id))
            applyChatTimeline(items)
            if oldest == nil {
                chatHasMoreOlder = hasMore
            }
            lastChatSequence = sequence
            chatHasLoadedTimeline = true
            if chatTimeline.contains(where: { $0.isReadableIncoming && !previousReadableIds.contains($0.id) }) {
                chatNeedsReadReceipt = true
            }
            markActiveChatRead()
        }
    }

    func loadOlderChatMessages(databaseURL: URL? = nil) async {
        guard let peerId = selectedChatPeerId,
              let oldest = chatTimeline.first,
              chatHasMoreOlder,
              !chatIsLoadingOlder else {
            return
        }
        chatIsLoadingOlder = true
        defer { chatIsLoadingOlder = false }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let currentChatGen = chatGeneration
        let handle = coreHandle
        let result = await Task.detached(priority: .userInitiated) { () -> ([ChatTimelineItem], Bool, UInt64)? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.timelinePage(
                    path: path.path,
                    peerId: peerId,
                    mode: 1,
                    before: oldest,
                    limit: 20
                )
            } catch {
                return nil
            }
        }.value
        guard chatGeneration == currentChatGen,
              selectedChatPeerId == peerId,
              !Task.isCancelled else {
            return
        }
        if let (items, hasMore, sequence) = result {
            applyChatTimeline(chatTimeline + items)
            chatHasMoreOlder = hasMore
            lastChatSequence = sequence
        }
    }

    func groupRequest(_ request: GroupChatRequest) async -> GroupChatResponse? {
        let targetURL = activeDatabaseURL
        let handle = coreHandle
        return await Task.detached(priority: .userInitiated) {
            guard let path = try? Self.resolveDatabaseURL(targetURL) else { return nil as GroupChatResponse? }
            return handle.groupRequest(path: path.path, request: request)
        }.value
    }

    @discardableResult
    func sendMessage(to peerId: String, text: String, format: ChatMessageFormat = .plain, databaseURL: URL? = nil) async -> String? {
        guard let body = format.outgoingBody(text) else { return nil }
        guard body.utf8.count <= 32 * 1024 else {
            chatErrorNotice = "消息不能超过 32 KiB。"
            return nil
        }
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法发送消息（不提供离线队列）。"
            return nil
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let messageId = await Task.detached(priority: .userInitiated) { () -> String? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.sendMessage(path: path.path, peerId: peerId, text: body, format: format)
            } catch {
                return nil
            }
        }.value

        guard let messageId else {
            chatErrorNotice = onlineDeviceIDs.contains(peerId)
                ? "发送消息失败，请确认对方在线且双向认证连接正常后重试。"
                : "对方当前离线，无法发送消息（不提供离线队列）。"
            return nil
        }

        chatErrorNotice = nil
        if selectedChatPeerId == peerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return messageId
    }

    @discardableResult
    func retryMessage(peerId: String, messageId: String, databaseURL: URL? = nil) async -> Bool {
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法发送消息（不提供离线队列）。"
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.retryMessage(path: path.path, peerId: peerId, messageId: messageId)
            } catch {
                return false
            }
        }.value

        if ok {
            chatErrorNotice = nil
        } else {
            chatErrorNotice = "消息重试失败，请确认对方在线且该消息处于失败或结果未知状态。"
        }
        if selectedChatPeerId == peerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return ok
    }

    @discardableResult
    func recallMessage(peerId: String, messageId: String, databaseURL: URL? = nil) async -> Bool {
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法撤回消息。"
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.recallMessage(path: path.path, peerId: peerId, messageId: messageId)
            } catch {
                return false
            }
        }.value
        if !ok {
            chatErrorNotice = "无法撤回该消息；仅已送达的文本消息可撤回，且对端版本需支持撤回。"
        }
        if selectedChatPeerId == peerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return ok
    }

    @discardableResult
    func recallFile(peerId: String, fileId: String, databaseURL: URL? = nil) async -> Bool {
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法撤回或取消发送。"
            return false
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.recallFile(path: path.path, peerId: peerId, fileId: fileId)
            } catch {
                return false
            }
        }.value
        if !ok {
            chatErrorNotice = "无法撤回：普通文件已被对方接收并保存，或对端版本不支持撤回。"
        }
        if selectedChatPeerId == peerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return ok
    }

    @discardableResult
    func clearHistory(peerId: String, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, _) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.clearHistory(path: path.path, peerId: peerId)
            } catch {
                return (false, nil)
            }
        }.value

        if ok {
            chatErrorNotice = nil
            if selectedChatPeerId == peerId {
                await refreshActiveChatMessages(databaseURL: targetURL)
            }
        } else {
            chatErrorNotice = "清空本地聊天记录失败，请稍后重试。"
        }
        return ok
    }

    @discardableResult
    func clearSession(deviceId: String, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, seq, refreshedHistory, refreshedSeq) = await Task.detached(priority: .userInitiated) {
            () -> (Bool, UInt64?, DeviceHistoryState?, UInt64?) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                let (ok, seq) = handle.clearSession(path: path.path, peerId: deviceId)
                guard ok else { return (false, nil, nil, nil) }
                let (hist, snapSeq) = handle.snapshot(path: path.path)
                return (true, seq, hist, snapSeq)
            } catch {
                return (false, nil, nil, nil)
            }
        }.value

        if ok {
            if let refreshedHistory {
                historyGeneration &+= 1
                historyWorker?.cancel()
                historyWorker = nil
                deviceHistory = refreshedHistory
            }
            if let finalSeq = refreshedSeq ?? seq {
                lastEventSequence = finalSeq
            }
            if selectedChatPeerId == deviceId {
                closeChat()
            }
            unreadCounts.removeValue(forKey: deviceId)
            lastReadIncomingCounts.removeValue(forKey: deviceId)
            lastNotifiedIncomingCounts.removeValue(forKey: deviceId)
            updateDockBadge()
            chatErrorNotice = nil
            runtimeNotice = "已清除该设备的会话与全部本地历史记录。"
            await syncRuntimeSnapshot(databaseURL: targetURL)
        } else {
            chatErrorNotice = "清除会话失败，请稍后重试。"
        }
        return ok
    }

    @discardableResult
    func sendSticker(to peerId: String, hashHex: String, databaseURL: URL? = nil) async -> String? {
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法发送表情（不提供离线队列）。"
            return nil
        }
        if let databaseURL { activeDatabaseURL = databaseURL }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let messageId = await Task.detached(priority: .userInitiated) { () -> String? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.sendSticker(path: path.path, peerId: peerId, hashHex: hashHex)
            } catch { return nil }
        }.value
        guard let messageId else {
            chatErrorNotice = "表情发送失败，请确认对方在线且该表情属于本地表情库。"
            return nil
        }
        chatErrorNotice = nil
        if selectedChatPeerId == peerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return messageId
    }

    func loadStickerPacks(databaseURL: URL? = nil) async -> [StickerPackInfo]? {
        if let databaseURL { activeDatabaseURL = databaseURL }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        return await Task.detached(priority: .userInitiated) { () -> [StickerPackInfo]? in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.stickerPacks(path: path.path)
            } catch { return nil }
        }.value
    }

    func importStickerPack(sourcePath: String, isZip: Bool, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL { activeDatabaseURL = databaseURL }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.importStickerPack(path: path.path, sourcePath: sourcePath, isZip: isZip)
            } catch { return false }
        }.value
        chatErrorNotice = ok ? nil : "表情包导入失败：请确认内容为 GIF/APNG/WebP、单张不超过 30 MiB 且路径安全。"
        return ok
    }

    func deleteStickerPack(packId: String, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL { activeDatabaseURL = databaseURL }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        return await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.deleteStickerPack(path: path.path, packId: packId)
            } catch { return false }
        }.value
    }

    func addStickerToPack(hashHex: String, title: String?, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL { activeDatabaseURL = databaseURL }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.addStickerToPack(path: path.path, hashHex: hashHex, packId: nil, packName: "收到的表情", title: title)
            } catch { return false }
        }.value
        if ok, let peerId = selectedChatPeerId {
            await refreshActiveChatMessages(databaseURL: targetURL)
        }
        return ok
    }

    func sendFiles(to peerId: String, fileURLs: [URL], databaseURL: URL? = nil) async -> String? {
        guard !fileURLs.isEmpty else { return nil }
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法发送文件。"
            return nil
        }
        for url in fileURLs {
            var isDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
                chatErrorNotice = "不支持传输文件夹（“\(url.lastPathComponent)”），请选择普通文件。"
                return nil
            }
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let filePaths = fileURLs.map(\.path)
        let outcome = await Task.detached(priority: .userInitiated) { () -> SerialCoreHandle.SendFilesOutcome in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.sendFiles(path: path.path, peerId: peerId, filePaths: filePaths)
            } catch {
                return .failed
            }
        }.value

        switch outcome {
        case .ok(let reqId):
            chatErrorNotice = nil
            if selectedChatPeerId == peerId {
                await refreshActiveChatMessages(databaseURL: targetURL)
            }
            return reqId
        case .relayFileTooLarge:
            chatErrorNotice = "文件超过中继小文件上限（200 MB），请改用直连、AWDL 或有线后再试。"
            return nil
        case .failed:
            chatErrorNotice = "无法发起文件传输请求，请确认所选均为普通文件且对方处于在线状态。"
            return nil
        }
    }

    func sendImages(to peerId: String, fileURLs: [URL], databaseURL: URL? = nil) async -> String? {
        guard !fileURLs.isEmpty else { return nil }
        guard onlineDeviceIDs.contains(peerId) else {
            chatErrorNotice = "对方当前离线，无法发送图片。"
            return nil
        }
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let filePaths = fileURLs.map(\.path)
        let outcome = await Task.detached(priority: .userInitiated) { () -> SerialCoreHandle.SendFilesOutcome in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.sendImages(path: path.path, peerId: peerId, filePaths: filePaths)
            } catch {
                return .failed
            }
        }.value

        switch outcome {
        case .ok(let reqId):
            chatErrorNotice = nil
            if selectedChatPeerId == peerId {
                await refreshActiveChatMessages(databaseURL: targetURL)
            }
            return reqId
        case .relayFileTooLarge:
            chatErrorNotice = "图片超过中继小文件上限（200 MB），请改用直连、AWDL 或有线后再试。"
            return nil
        case .failed:
            chatErrorNotice = "无法发送图片，请确认文件为支持的图片格式且对方在线。"
            return nil
        }
    }

    @discardableResult
    func acceptFileOffer(requestId: String, saveDirectory: URL? = nil, databaseURL: URL? = nil) async -> Bool {
        let targetDir = saveDirectory ?? effectiveDownloadDirectoryURL
        do {
            try FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
        } catch {
            runtimeNotice = "保存目录不可用：\(error.localizedDescription)"
            return false
        }
        let handle = coreHandle
        let dirPath = targetDir.path
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            handle.acceptFileOffer(requestId: requestId, saveDirectory: dirPath)
        }.value
        if ok {
            pendingFileOffers.removeAll(where: { $0.requestId == requestId })
            if selectedChatPeerId != nil {
                await refreshActiveChatMessages(databaseURL: databaseURL)
            }
        } else {
            runtimeNotice = "接收文件失败（可能空间不足或发送端已离线）。"
        }
        return ok
    }

    @discardableResult
    func rejectFileOffer(requestId: String, databaseURL: URL? = nil) async -> Bool {
        let handle = coreHandle
        let ok = await Task.detached(priority: .userInitiated) { () -> Bool in
            handle.rejectFileOffer(requestId: requestId)
        }.value
        if ok {
            pendingFileOffers.removeAll(where: { $0.requestId == requestId })
            if selectedChatPeerId != nil {
                await refreshActiveChatMessages(databaseURL: databaseURL)
            }
        }
        return ok
    }

    private nonisolated static func readDeviceAvatars(handle: SerialCoreHandle, previous: DeviceAvatarSnapshot?) -> DeviceAvatarSnapshot? {
        guard let (version, rows) = handle.deviceAvatars(after: previous?.version) else { return nil }
        return DeviceAvatarSnapshot(version: version, rows: rows, previous: previous)
    }

    private func applyDeviceAvatars(_ snapshot: DeviceAvatarSnapshot?) {
        guard let snapshot, avatarSnapshot.map({ snapshot.version > $0.version }) ?? true else { return }
        avatarSnapshot = snapshot
    }

    func refreshSystemDeviceAvatar(lookup: @escaping @Sendable () -> Data? = { MacAccountAvatar.currentUserPNG() }) async {
        let currentGeneration = generation
        let revision = systemAvatarResetRevision
        let data = await Task.detached(priority: .utility) { lookup() }.value
        guard let data, generation == currentGeneration, systemAvatarResetRevision == revision, !Task.isCancelled else { return }
        _ = await persistDeviceAvatar(DeviceAvatarPayload(data: data, custom: false), onlyIfNotCustom: true)
    }

    func importDeviceAvatar(from url: URL) async -> DeviceAvatarError? {
        await editDeviceAvatar {
            DeviceAvatarPayload(data: try DeviceAvatarCodec.importFile(url), custom: true)
        }
    }

    func resetDeviceAvatar(lookup: @escaping @Sendable () -> Data? = { MacAccountAvatar.currentUserPNG() }) async -> DeviceAvatarError? {
        guard !isUpdatingDeviceAvatar else { return .storageUnavailable }
        systemAvatarResetRevision &+= 1
        return await editDeviceAvatar {
            lookup().map { DeviceAvatarPayload(data: $0, custom: false) }
        }
    }

    private func editDeviceAvatar(load: @escaping @Sendable () throws -> DeviceAvatarPayload?) async -> DeviceAvatarError? {
        guard !isUpdatingDeviceAvatar else { return .storageUnavailable }
        let currentGeneration = generation
        isUpdatingDeviceAvatar = true
        defer { if generation == currentGeneration { isUpdatingDeviceAvatar = false } }
        do {
            let payload = try await Task.detached(priority: .userInitiated) { try load() }.value
            guard generation == currentGeneration, !Task.isCancelled else { return .storageUnavailable }
            return await persistDeviceAvatar(payload)
        } catch let error as DeviceAvatarError {
            return error
        } catch {
            return .unreadable
        }
    }

    private func persistDeviceAvatar(_ payload: DeviceAvatarPayload?, onlyIfNotCustom: Bool = false) async -> DeviceAvatarError? {
        let currentGeneration = generation
        let targetURL = activeDatabaseURL
        let handle = coreHandle
        let epoch = handle.avatarAccessEpoch()
        let previous = avatarSnapshot
        let (error, avatars) = await Task.detached(priority: .userInitiated) { () -> (DeviceAvatarError?, DeviceAvatarSnapshot?) in
            guard let path = try? Self.resolveDatabaseURL(targetURL) else { return (.storageUnavailable, nil) }
            if let error = handle.setDeviceAvatar(path: path.path, epoch: epoch, payload: payload, onlyIfNotCustom: onlyIfNotCustom) {
                return (error, nil)
            }
            return (nil, Self.readDeviceAvatars(handle: handle, previous: previous))
        }.value
        guard generation == currentGeneration else { return .storageUnavailable }
        applyDeviceAvatars(avatars)
        return error
    }

    func refreshSettings(databaseURL: URL? = nil) async {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let relayRevision = deviceRelaySettingsRevision
        let currentGeneration = generation
        let previousAvatars = avatarSnapshot
        let (settings, avatars) = await Task.detached(priority: .userInitiated) { () -> (AppSettingsModel?, DeviceAvatarSnapshot?) in
            guard let path = try? Self.resolveDatabaseURL(targetURL) else { return (nil, nil) }
            let settings = handle.settings(path: path.path)
            return (settings, Self.readDeviceAvatars(handle: handle, previous: previousAvatars))
        }.value
        guard generation == currentGeneration, !Task.isCancelled else { return }
        applyDeviceAvatars(avatars)
        if var loaded = settings {
            if relayRevision != deviceRelaySettingsRevision {
                loaded.copyDeviceRelaySettings(from: appSettings)
            }
            appSettings = loaded
        } else if relayRevision == deviceRelaySettingsRevision {
            appSettings.deviceRelaySettingsAvailable = false
        }
        relayStatus = coreHandle.relayStatus()
        relayCandidates = coreHandle.relayCandidates()
        relayPairingPeers = coreHandle.relayPairingPeers()
        relayPairingAvailable = coreHandle.relayPairingSupport()
        autoAcceptPendingOffersIfConfigured()
        if let (restoredURL, accessed) = MacSystemIntegration.restoreDirectoryBookmark() {
            downloadDirectoryNotice = accessed ? "已恢复目录授权：\(restoredURL.path)" : "自定义目录授权已失效，请重新选择"
        }
        loginItemStatus = MacSystemIntegration.loginItemStatus()
    }

    @discardableResult
    func saveDeviceRelaySettings(enabled: Bool? = nil, markIntroSeen: Bool = false) async -> Bool {
        guard appSettings.deviceRelaySettingsAvailable, !isSavingDeviceRelaySettings else { return false }
        if enabled == nil && markIntroSeen && appSettings.deviceRelayIntroSeen { return true }
        isSavingDeviceRelaySettings = true
        defer { isSavingDeviceRelaySettings = false }
        deviceRelaySettingsRevision &+= 1
        let currentGeneration = generation
        let targetURL = activeDatabaseURL
        let handle = coreHandle
        let (ok, _) = await Task.detached(priority: .userInitiated) {
            guard let path = try? Self.resolveDatabaseURL(targetURL) else { return (false, nil as UInt64?) }
            return handle.updateDeviceRelaySettings(path: path.path, enabled: enabled, markIntroSeen: markIntroSeen)
        }.value
        guard generation == currentGeneration else { return false }
        deviceRelaySettingsRevision &+= 1
        if ok {
            var updated = appSettings
            if let enabled { updated.deviceRelayEnabled = enabled }
            if markIntroSeen { updated.deviceRelayIntroSeen = true }
            appSettings = updated
        }
        return ok
    }

    @discardableResult
    func saveSettings(_ newSettings: AppSettingsModel, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let (ok, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.saveSettings(path: path.path, settings: newSettings)
            } catch {
                return (false, nil)
            }
        }.value
        if ok {
            var updated = newSettings
            updated.copyDeviceRelaySettings(from: appSettings)
            appSettings = updated
            if let seq {
                lastEventSequence = seq
            }
            // 展示名称变更立即生效并推送给已在线对端。
            if listenPort > 0 {
                let name = effectiveDisplayName
                let handle = coreHandle
                Task.detached(priority: .utility) {
                    handle.setDisplayName(name)
                }
            }
        }
        return ok
    }

    @discardableResult
    func saveRelaySettings(enabled: Bool, url: String, databaseURL: URL? = nil) async -> Bool {
        if let databaseURL {
            activeDatabaseURL = databaseURL
        }
        let targetURL = databaseURL ?? activeDatabaseURL
        let handle = coreHandle
        let cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let (ok, seq) = await Task.detached(priority: .userInitiated) { () -> (Bool, UInt64?) in
            do {
                let path = try Self.resolveDatabaseURL(targetURL)
                return handle.saveRelaySettings(path: path.path, enabled: enabled, url: cleanURL)
            } catch {
                return (false, nil)
            }
        }.value
        if ok {
            var updated = appSettings
            updated.relayEnabled = enabled
            updated.relayURL = cleanURL
            appSettings = updated
            if let seq {
                lastEventSequence = seq
            }
            relayStatus = handle.relayStatus()
            relayCandidates = handle.relayCandidates()
            relayPairingPeers = handle.relayPairingPeers()
            relayPairingAvailable = handle.relayPairingSupport()
        }
        return ok
    }

    @discardableResult
    func testRelayConnection(url: String) async -> RelayTestOutcome {
        let cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        isTestingRelay = true
        relayTestOutcome = nil
        let outcome = await Task.detached(priority: .userInitiated) { () -> RelayTestOutcome in
            SerialCoreHandle.testRelayConnection(url: cleanURL)
        }.value
        isTestingRelay = false
        relayTestOutcome = outcome
        return outcome
    }

    func setLaunchAtLogin(_ enabled: Bool, databaseURL: URL? = nil) async {
        let (ok, status) = MacSystemIntegration.setLoginItemEnabled(enabled)
        loginItemStatus = status
        var updated = appSettings
        updated.launchAtLogin = ok && status == .enabled ? enabled : false
        _ = await saveSettings(updated, databaseURL: databaseURL)
    }

    func setCustomDownloadDirectory(_ url: URL?, databaseURL: URL? = nil) async {
        var updated = appSettings
        if let url {
            let bookmarked = MacSystemIntegration.saveDirectoryBookmark(for: url)
            updated.downloadDirectory = url.path
            downloadDirectoryNotice = bookmarked ? "已授权保存目录：\(url.path)" : "已记录保存目录：\(url.path)"
        } else {
            updated.downloadDirectory = nil
            downloadDirectoryNotice = nil
        }
        _ = await saveSettings(updated, databaseURL: databaseURL)
        await syncWebHostState()
    }

    func refreshNetwork() {
        networkGeneration &+= 1
        let currentGeneration = networkGeneration
        networkWorker?.cancel()
        networkInfo = .loading
        hostname = nil
        deviceName = nil
        networkWorker = Task { [weak self] in
            let (result, name, computerName) = await Task.detached(priority: .userInitiated) { () -> (NetworkInfoState, String?, String?) in
                let receiver = NetworkReceiver()
                let context = Unmanaged.passUnretained(receiver).toOpaque()
                let code = withExtendedLifetime(receiver) {
                    dropcat_network_addresses(receiveNetworkAddress, context)
                }
                let hostnameReceiver = HostnameReceiver()
                let hostnameContext = Unmanaged.passUnretained(hostnameReceiver).toOpaque()
                let hostnameCode = withExtendedLifetime(hostnameReceiver) {
                    dropcat_system_hostname(receiveHostname, hostnameContext)
                }
                let computerName = SCDynamicStoreCopyComputerName(nil, nil) as String?
                return (code == 0 ? .loaded(receiver.addresses) : .failed,
                        hostnameCode == 0 ? hostnameReceiver.name : nil,
                        computerName?.isEmpty == false ? computerName : nil)
            }.value
            guard let self, self.networkGeneration == currentGeneration, !Task.isCancelled else { return }
            self.hostname = name
            self.deviceName = computerName
            self.networkInfo = result
            self.networkWorker = nil
            if self.listenPort > 0 {
                let updatedName = self.effectiveDisplayName
                let handle = self.coreHandle
                Task.detached(priority: .utility) {
                    handle.setDisplayName(updatedName)
                }
            }
        }
    }

    private static func resolveWebStaticDirectory() -> String {
        if isolatedDataDirectoryOverride != nil,
           let raw = ProcessInfo.processInfo.environment["DROPCAT_WEB_STATIC_DIR"]?
               .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            let envDir = URL(fileURLWithPath: raw, isDirectory: true)
            if FileManager.default.fileExists(atPath: envDir.appendingPathComponent("index.html").path) {
                return envDir.path
            }
        }
        if let bundleWeb = Bundle.main.resourceURL?.appendingPathComponent("web-ui"),
           FileManager.default.fileExists(atPath: bundleWeb.appendingPathComponent("index.html").path) {
            return bundleWeb.path
        }
        let devDist = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("apps/windows/dist")
        return devDist.path
    }

    private func buildIdentityJsonForWeb() -> String {
        var payload: [String: Any] = [
            "status": "loading",
            "protection_level": "macOS Keychain",
            "detail": "",
        ]
        switch localIdentity {
        case .loading:
            break
        case .ready(let id):
            payload["status"] = "ready"
            payload["device_id"] = id.deviceId
            payload["protection_level"] = id.protectionLevel == .secureEnclave
                ? "Apple Secure Enclave" : "macOS Keychain"
        case .keyUnavailable(let expected, let detail):
            payload["status"] = "key_unavailable"
            if let expected { payload["device_id"] = expected }
            payload["detail"] = detail
        case .failed(let detail):
            payload["status"] = "failed"
            payload["detail"] = detail
        }
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return json
    }

    func syncWebHostState() async {
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let staticDir = Self.resolveWebStaticDirectory()
        let downloadDir = effectiveDownloadDirectoryURL.path
        let logPath = logFileURL.path
        let identityJson = buildIdentityJsonForWeb()
        await Task.detached(priority: .utility) {
            guard let path = try? Self.resolveDatabaseURL(dbURL) else { return }
            let dataDir = path.deletingLastPathComponent().path
            handle.webSetHostState(
                path: path.path,
                staticDir: staticDir,
                dataDir: dataDir,
                downloadDir: downloadDir,
                logPath: logPath,
                identityJson: identityJson
            )
        }.value
    }

    private func syncWebDiscoveredCandidates(_ candidates: [DiscoveredCandidate]) {
        let items: [[String: Any]] = candidates.map { c in
            var dict: [String: Any] = [
                "id": c.id,
                "display_name": c.displayName,
                "interface_description": c.interfaceDescription,
                "address": c.serviceName ?? c.interfaceDescription,
                "port": 0,
                "source": c.source.rawValue,
            ]
            if let prefix = c.deviceIdPrefix {
                dict["device_id_prefix"] = prefix
            }
            return dict
        }
        guard let data = try? JSONSerialization.data(withJSONObject: items),
              let json = String(data: data, encoding: .utf8) else { return }
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        Task.detached(priority: .utility) {
            if let path = try? Self.resolveDatabaseURL(dbURL) {
                handle.webSetDiscoveredCandidates(path: path.path, candidatesJson: json)
            }
        }
    }

    func restoreWebModeIfEnabled() async {
        await syncWebHostState()
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let (loaded, currentStatus) = await Task.detached(priority: .utility) { () -> (WebModeSettingsModel, WebServerStatusModel) in
            guard let path = try? Self.resolveDatabaseURL(dbURL) else {
                return (.defaults, .disabled)
            }
            var s = handle.webSettings(path: path.path)
            let env = ProcessInfo.processInfo.environment
            if Self.isolatedDataDirectoryOverride != nil,
               env["DROPCAT_WEB_AUTO_START"] == "1" {
                s.webEnabled = true
                if let portText = env["DROPCAT_WEB_PORT"],
                   let port = UInt16(portText), port > 0 {
                    s.webPort = port
                }
            }
            var finalStatus: WebServerStatusModel
            if s.webEnabled {
                switch handle.webApplyConfig(path: path.path, settings: s) {
                case .success(let st): finalStatus = st
                case .failure(let err):
                    var failed = handle.webStatus(path: path.path)
                    failed.lastError = err.message
                    finalStatus = failed
                }
            } else {
                finalStatus = handle.webStatus(path: path.path)
            }
            if Self.isolatedDataDirectoryOverride != nil,
               finalStatus.running,
               let outPath = env["DROPCAT_WEB_BOOTSTRAP_FILE"]?
                   .trimmingCharacters(in: .whitespacesAndNewlines),
               !outPath.isEmpty {
                if case .success(let bootstrapUrl) = handle.webCreateBootstrapUrl(path: path.path) {
                    let outURL = URL(fileURLWithPath: outPath)
                    try? FileManager.default.createDirectory(
                        at: outURL.deletingLastPathComponent(),
                        withIntermediateDirectories: true
                    )
                    try? (bootstrapUrl + "\n").write(to: outURL, atomically: true, encoding: .utf8)
                    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: outURL.path)
                }
            }
            return (s, finalStatus)
        }.value
        webSettings = loaded
        webStatus = currentStatus
        webConfigError = currentStatus.lastError
    }

    func refreshWebModeStatus() async {
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let (s, st) = await Task.detached(priority: .utility) { () -> (WebModeSettingsModel, WebServerStatusModel) in
            guard let path = try? Self.resolveDatabaseURL(dbURL) else { return (.defaults, .disabled) }
            return (handle.webSettings(path: path.path), handle.webStatus(path: path.path))
        }.value
        webSettings = s
        webStatus = st
    }

    @discardableResult
    func applyWebConfig(_ next: WebModeSettingsModel) async -> Bool {
        isUpdatingWebConfig = true
        webConfigError = nil
        defer { isUpdatingWebConfig = false }
        await syncWebHostState()
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let result = await Task.detached(priority: .userInitiated) { () -> Result<WebServerStatusModel, WebModeError> in
            guard let path = try? Self.resolveDatabaseURL(dbURL) else {
                return .failure(WebModeError(message: "无法解析本地数据目录。"))
            }
            return handle.webApplyConfig(path: path.path, settings: next)
        }.value
        switch result {
        case .success(let status):
            webSettings = next
            webStatus = status
            webConfigError = nil
            return true
        case .failure(let err):
            webConfigError = err.message
            await refreshWebModeStatus()
            return false
        }
    }

    func generateWebSelfSignedCert() async -> WebSelfSignedCertInfo? {
        isUpdatingWebConfig = true
        webConfigError = nil
        defer { isUpdatingWebConfig = false }
        await syncWebHostState()
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let result = await Task.detached(priority: .userInitiated) { () -> Result<WebSelfSignedCertInfo, WebModeError> in
            guard let path = try? Self.resolveDatabaseURL(dbURL) else {
                return .failure(WebModeError(message: "无法解析本地数据目录。"))
            }
            return handle.webGenerateSelfSignedCert(path: path.path)
        }.value
        switch result {
        case .success(let info):
            webStatus.certFingerprint = info.fingerprintSha256
            return info
        case .failure(let err):
            webConfigError = err.message
            return nil
        }
    }

    private func createWebBootstrapURL() async -> String? {
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        let result = await Task.detached(priority: .userInitiated) { () -> Result<String, WebModeError> in
            guard let path = try? Self.resolveDatabaseURL(dbURL) else {
                return .failure(WebModeError(message: "无法解析本地数据目录。"))
            }
            return handle.webCreateBootstrapUrl(path: path.path)
        }.value
        switch result {
        case .success(let rawUrl):
            webConfigError = nil
            return rawUrl
        case .failure(let err):
            webConfigError = err.message
            return nil
        }
    }

    func openWebInBrowser() async {
        guard let rawUrl = await createWebBootstrapURL(), let url = URL(string: rawUrl) else {
            return
        }
        NSWorkspace.shared.open(url)
    }

    @discardableResult
    func copyWebLink() async -> Bool {
        guard let rawUrl = await createWebBootstrapURL() else {
            return false
        }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        return pasteboard.setString(rawUrl, forType: .string)
    }

    func revokeWebSessions() async {
        let handle = coreHandle
        let dbURL = activeDatabaseURL
        await Task.detached(priority: .userInitiated) {
            if let path = try? Self.resolveDatabaseURL(dbURL) {
                handle.webRevokeSessions(path: path.path)
            }
        }.value
        await refreshWebModeStatus()
    }

    func stop() {
        started = false
        generation &+= 1
        runtimeGeneration &+= 1
        runtimePollTask?.cancel()
        runtimePollTask = nil
        connectWatchdogTask?.cancel()
        connectWatchdogTask = nil
        startupSettingsTask?.cancel()
        startupSettingsTask = nil
        systemAvatarTask?.cancel()
        systemAvatarTask = nil
        avatarSnapshot = nil
        isUpdatingDeviceAvatar = false
        autoStartTask?.cancel()
        autoStartTask = nil
        hasScheduledNetworkStartup = false
        historyGeneration &+= 1
        historyWorker?.cancel()
        historyWorker = nil
        deviceHistory = .loading
        lastEventSequence = 0
        identityGeneration &+= 1
        identityWorker?.cancel()
        identityWorker = nil
        localIdentity = .loading
        pairingTimerTask?.cancel()
        pairingTimerTask = nil
        bonjourEnabledForCurrentPairing = false
        pairingInstanceToken = nil
        latestRawCandidates = []
        candidateSelfCache = [:]
        candidateVerifyingIDs = []
        latestAwdlPeers = []
        pairingAdvertiser.stop()
        discoveryBrowser.stop()
        awdlReconnectCoordinator.reset()
        awdlController.stop()
        awdlState = awdlP2PEnabled ? .idle : .disabled
        pairingModeActive = false
        pairingRemainingSeconds = 0
        discoveredCandidates = []
        discoveryStatus = .idle
        scanPlanGeneration &+= 1
        scanPlanWorker?.cancel()
        scanPlanWorker = nil
        discoveryScanPlan = .idle
        networkGeneration &+= 1
        worker?.cancel()
        networkWorker?.cancel()
        worker = nil
        networkWorker = nil
        // 必须先同步停止并 join 所有 Rust 后台线程，关闭核心句柄后，才释放外部签名器对象。
        coreHandle.stopNetwork()
        coreHandle.close()
        retainedIdentityStore = nil
        activeDatabaseURL = nil
        listenPort = 0
        activePairing = .idle
        onlineDevices = []
        lastOnlineTransportKinds = [:]
        runtimeNotice = nil
        chatGeneration &+= 1
        selectedChatPeerId = nil
        chatHasLoadedTimeline = false
        chatNeedsReadReceipt = false
        applyChatTimeline([])
        chatHasMoreOlder = false
        chatIsLoadingOlder = false
        pendingFileOffers = []
        autoAcceptingOfferIds.removeAll()
        conversationSummaries = [:]
        unreadCounts = [:]
        lastReadIncomingCounts = [:]
        lastNotifiedIncomingCounts = [:]
        summariesInitialized = false
        conversationSummariesSequence = nil
        updateDockBadge()
        chatErrorNotice = nil
        chatTransportNotice = nil
        lastChatSequence = 0
        status = nil
        networkInfo = .loading
        hostname = nil
        deviceName = nil
    }

    deinit {
        historyWorker?.cancel()
        identityWorker?.cancel()
        pairingTimerTask?.cancel()
        runtimePollTask?.cancel()
        startupSettingsTask?.cancel()
        autoStartTask?.cancel()
        scanPlanWorker?.cancel()
        worker?.cancel()
        networkWorker?.cancel()
    }
}
