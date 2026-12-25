import AppKit
import Foundation
import ImageIO
import Network
import OpenDirectory
import ServiceManagement
import UniformTypeIdentifiers
import UserNotifications

struct DeviceAvatarPayload: Equatable, Sendable {
    let data: Data
    let custom: Bool
}

enum DeviceAvatarError: Error, Equatable {
    case unreadable
    case tooLarge
    case gifLimits
    case storageUnavailable

    var message: String {
        switch self {
        case .unreadable: return "无法读取该图片。请选择静态位图或 GIF。"
        case .tooLarge: return "头像文件不能超过 256 KiB。"
        case .gifLimits: return "GIF 的尺寸不能超过 512 × 512 像素，且最多 120 帧。"
        case .storageUnavailable: return "无法保存设备头像，请稍后重试。"
        }
    }
}

final class DeviceAvatarImage: @unchecked Sendable {
    let frames: [ImageViewerFrame]

    init(frames: [ImageViewerFrame]) {
        self.frames = frames
    }
}

enum DeviceAvatarCodec {
    private static let maxBytes = 256 * 1024
    private static let maxEdge = 512
    private static let maxFrames = 120
    private static let maxAccountPhotoBytes = 16 * 1024 * 1024

    static func importFile(_ url: URL) throws -> Data {
        let data = try readFile(url, limit: maxBytes)
        let source = try rasterSource(data)
        if CGImageSourceGetType(source) as String? == UTType.gif.identifier {
            let count = CGImageSourceGetCount(source)
            // The logical screen can be larger than an individual GIF frame.
            guard data.count >= 10 else { throw DeviceAvatarError.unreadable }
            let fits = data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                let width = Int(bytes[6]) | (Int(bytes[7]) << 8)
                let height = Int(bytes[8]) | (Int(bytes[9]) << 8)
                return (1...maxEdge).contains(width) && (1...maxEdge).contains(height)
            }
            guard fits, count <= maxFrames else { throw DeviceAvatarError.gifLimits }
            guard CGImageSourceGetStatus(source) == .statusComplete,
                  thumbnail(source, index: 0, edge: maxEdge) != nil else { throw DeviceAvatarError.unreadable }
            return data
        }
        guard CGImageSourceGetCount(source) == 1 else { throw DeviceAvatarError.unreadable }
        return try png(source)
    }

    static func accountPNG(_ data: Data) -> Data? {
        guard data.count <= maxAccountPhotoBytes, let source = try? rasterSource(data) else { return nil }
        return try? png(source)
    }

    static func accountPNG(at url: URL) -> Data? {
        guard let data = try? readFile(url, limit: maxAccountPhotoBytes) else { return nil }
        return accountPNG(data)
    }

    static func decode(_ data: Data) -> DeviceAvatarImage? {
        guard data.count <= maxBytes, let source = try? rasterSource(data) else { return nil }
        let animated = (CGImageSourceGetType(source) as String?) == UTType.gif.identifier
        let count = animated ? CGImageSourceGetCount(source) : 1
        guard count <= maxFrames else { return nil }
        var frames: [ImageViewerFrame] = []
        frames.reserveCapacity(count)
        for index in 0..<count {
            // The biggest avatar is 48 points; decode at Retina size and share the frames across rows.
            guard let image = thumbnail(source, index: index, edge: 96) else { return nil }
            let duration = count > 1 ? ImageViewerAssetLoader.gifFrameDelay(source: source, index: index) : 0
            frames.append(ImageViewerFrame(image: image, duration: duration))
        }
        return DeviceAvatarImage(frames: frames)
    }

    private static func readFile(_ url: URL, limit: Int) throws -> Data {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true, let size = values.fileSize else { throw DeviceAvatarError.unreadable }
        guard size <= limit else { throw DeviceAvatarError.tooLarge }
        guard let file = try? FileHandle(forReadingFrom: url) else { throw DeviceAvatarError.unreadable }
        defer { try? file.close() }
        guard let data = try? file.read(upToCount: limit + 1), !data.isEmpty else { throw DeviceAvatarError.unreadable }
        guard data.count <= limit else { throw DeviceAvatarError.tooLarge }
        return data
    }

    private static func rasterSource(_ data: Data) throws -> CGImageSource {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let identifier = CGImageSourceGetType(source) as String?,
              let type = UTType(identifier), type.conforms(to: .image), type != .svg, type != .pdf,
              CGImageSourceGetCount(source) > 0 else { throw DeviceAvatarError.unreadable }
        return source
    }

    private static func thumbnail(_ source: CGImageSource, index: Int, edge: Int) -> CGImage? {
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: edge,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, index, options as CFDictionary)
    }

    private static func png(_ source: CGImageSource) throws -> Data {
        for edge in [maxEdge, 384, 256, 128] {
            guard let image = thumbnail(source, index: 0, edge: edge) else { throw DeviceAvatarError.unreadable }
            guard let buffer = CFDataCreateMutable(nil, 0),
                  let dest = CGImageDestinationCreateWithData(buffer, UTType.png.identifier as CFString, 1, nil) else {
                throw DeviceAvatarError.unreadable
            }
            // Strip source metadata (including location data) from the shared avatar.
            CGImageDestinationAddImage(dest, image, nil)
            guard CGImageDestinationFinalize(dest) else { throw DeviceAvatarError.unreadable }
            if CFDataGetLength(buffer) <= maxBytes { return buffer as Data }
        }
        throw DeviceAvatarError.tooLarge
    }
}

enum MacAccountAvatar {
    static func currentUserPNG() -> Data? {
        // Look up the account running this GUI session, not the foreground user via /dev/console.
        let attributes = [kODAttributeTypeJPEGPhoto, kODAttributeTypePicture]
        guard let node = try? ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication)),
              let record = try? node.record(withRecordType: kODRecordTypeUsers, name: NSUserName(), attributes: attributes) else {
            return nil
        }
        for attribute in attributes {
            guard let values = try? record.values(forAttribute: attribute) else { continue }
            for value in values {
                if let data = value as? Data, let png = DeviceAvatarCodec.accountPNG(data) { return png }
                if let path = value as? String, path.hasPrefix("/"),
                   let png = DeviceAvatarCodec.accountPNG(at: URL(fileURLWithPath: path)) { return png }
            }
        }
        return nil
    }
}

enum SystemCapabilityStatus: Equatable {
    case enabled
    case disabled
    case requiresApproval
    case denied
    case unavailable(String)

    var label: String {
        switch self {
        case .enabled:
            return "系统已启用"
        case .disabled:
            return "未开启"
        case .requiresApproval:
            return "等待系统设置中授权"
        case .denied:
            return "已被系统拒绝"
        case .unavailable(let detail):
            return detail
        }
    }
}

enum NotificationPermissionStatus: Equatable {
    case checking
    case notDetermined
    case allowed
    case denied
    case unavailable(String)

    init(_ status: UNAuthorizationStatus) {
        switch status {
        case .authorized, .provisional: self = .allowed
        case .notDetermined: self = .notDetermined
        case .denied: self = .denied
        @unknown default: self = .unavailable("未知通知权限状态")
        }
    }

    var label: String {
        switch self {
        case .checking: return "正在检查…"
        case .notDetermined: return "尚未授权"
        case .allowed: return "已允许"
        case .denied: return "已拒绝"
        case .unavailable(let detail): return detail
        }
    }
}

@MainActor
struct NotificationPermissionClient {
    let status: () async -> NotificationPermissionStatus
    let request: () async throws -> Void
    let openSettings: () -> Bool

    func deliverIfAuthorized(orElse fallback: () -> Void = {}, _ deliver: () -> Void) async {
        if await status() == .allowed {
            deliver()
        } else {
            fallback()
        }
    }

    func requestIfUndetermined() async -> NotificationPermissionStatus {
        let current = await status()
        guard current == .notDetermined, !Task.isCancelled else { return current }
        do {
            try await request()
            return await status()
        } catch {
            CoreBridge.writeLog(level: 3, tag: "macos.notify", "请求系统通知权限失败：\(error.localizedDescription)")
            return .unavailable("请求通知权限失败，请重试")
        }
    }
}

enum LocalNetworkPermissionStatus: Equatable {
    case unchecked
    case checking
    case available
    case restricted
    case inconclusive

    var label: String {
        switch self {
        case .unchecked: return "待检查"
        case .checking: return "正在检查…"
        case .available: return "访问可用"
        case .restricted: return "访问受限"
        case .inconclusive: return "暂无法确认"
        }
    }
}

@MainActor
final class LocalNetworkPermissionProbe {
    enum Event: Sendable {
        case ready
        case waiting(policyDenied: Bool)
        case failed(policyDenied: Bool)
    }

    typealias StartBrowsing = (@escaping @MainActor (Event) -> Void) -> () -> Void
    typealias ScheduleTimeout = (@escaping @MainActor () -> Void) -> () -> Void

    private let startBrowsing: StartBrowsing
    private let scheduleTimeout: ScheduleTimeout
    private var generation = 0
    private var cancelBrowser: (() -> Void)?
    private var cancelTimeout: (() -> Void)?
    private var policyDenied = false
    let isSupported: Bool

    init(
        isSupported: Bool,
        startBrowsing: @escaping StartBrowsing,
        scheduleTimeout: @escaping ScheduleTimeout
    ) {
        self.isSupported = isSupported
        self.startBrowsing = startBrowsing
        self.scheduleTimeout = scheduleTimeout
    }

    convenience init() {
        self.init(
            isSupported: MacSystemIntegration.supportsLocalNetworkPermission,
            startBrowsing: { onEvent in
                let parameters = NWParameters()
                parameters.includePeerToPeer = false
                let browser = NWBrowser(
                    for: .bonjour(type: LanDiscoveryBrowser.serviceType, domain: "local."),
                    using: parameters
                )
                browser.stateUpdateHandler = { state in
                    let event: Event
                    switch state {
                    case .ready: event = .ready
                    case .waiting(let error): event = .waiting(policyDenied: Self.isPolicyDenied(error))
                    case .failed(let error): event = .failed(policyDenied: Self.isPolicyDenied(error))
                    default: return
                    }
                    DispatchQueue.main.async { onEvent(event) }
                }
                browser.start(queue: .main)
                return { browser.cancel() }
            },
            scheduleTimeout: { onTimeout in
                let task = Task { @MainActor in
                    do { try await Task.sleep(for: .seconds(12)) } catch { return }
                    onTimeout()
                }
                return { task.cancel() }
            }
        )
    }

    func start(onCompletion: @escaping @MainActor (LocalNetworkPermissionStatus) -> Void) {
        cancel()
        guard isSupported else { return }
        let id = generation
        func finish(_ probe: LocalNetworkPermissionProbe, _ status: LocalNetworkPermissionStatus) {
            probe.cancel()
            onCompletion(status)
        }
        let stopBrowser = startBrowsing { [weak self] event in
            guard let self, self.generation == id else { return }
            switch event {
            case .ready: finish(self, .available)
            case .waiting(let denied): self.policyDenied = denied
            case .failed(let denied): finish(self, denied ? .restricted : .inconclusive)
            }
        }
        guard generation == id else { stopBrowser(); return }
        cancelBrowser = stopBrowser
        let stopTimeout = scheduleTimeout { [weak self] in
            guard let self, self.generation == id else { return }
            finish(self, self.policyDenied ? .restricted : .inconclusive)
        }
        guard generation == id else { stopTimeout(); return }
        cancelTimeout = stopTimeout
    }

    func cancel() {
        generation &+= 1
        cancelBrowser?()
        cancelBrowser = nil
        cancelTimeout?()
        cancelTimeout = nil
        policyDenied = false
    }

    nonisolated private static func isPolicyDenied(_ error: NWError) -> Bool {
        if case .dns(let code) = error { return code == kDNSServiceErr_PolicyDenied }
        return false
    }
}

@MainActor
final class MacSystemIntegration {
    /// 默认诊断日志文件路径（~/Library/Logs/DropCat/dropcat.log；指定 `DROPCAT_DATA_DIR` 时写到该目录）。
    nonisolated static func defaultLogFileURL() -> URL {
        if let isolated = CoreBridge.isolatedDataDirectoryOverride {
            return isolated.appendingPathComponent("dropcat.log")
        }
        let logsRoot = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library", isDirectory: true)
        return logsRoot
            .appendingPathComponent("Logs", isDirectory: true)
            .appendingPathComponent("DropCat", isDirectory: true)
            .appendingPathComponent("dropcat.log")
    }

    /// 查询默认下载目录（若未自定义则使用当前用户的“下载”目录）。
    static func defaultDownloadsDirectoryURL() -> URL {
        FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads", isDirectory: true)
    }

    /// 持久化跨重启的目录安全作用域书签（若处于沙盒或自定义授权目录）。
    static func saveDirectoryBookmark(for url: URL, key: String = "com.dropcat.downloadDirBookmark") -> Bool {
        guard let data = try? url.bookmarkData(
            options: [.withSecurityScope],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) else {
            return false
        }
        UserDefaults.standard.set(data, forKey: key)
        return true
    }

    /// 尝试恢复持久化的保存目录（返回 URL 及是否持有 Security-Scoped 访问权）。
    static func restoreDirectoryBookmark(key: String = "com.dropcat.downloadDirBookmark") -> (URL, Bool)? {
        guard let data = UserDefaults.standard.data(forKey: key) else { return nil }
        var isStale = false
        guard let url = try? URL(
            resolvingBookmarkData: data,
            options: [.withSecurityScope],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        ) else {
            return nil
        }
        let accessed = url.startAccessingSecurityScopedResource()
        return (url, accessed)
    }

    /// 检查主登录项（SMAppService.mainApp）实际注册状态，不将数据库布尔默认值冒充系统授权。
    static func loginItemStatus() -> SystemCapabilityStatus {
        let status = SMAppService.mainApp.status
        switch status {
        case .enabled:
            return .enabled
        case .notRegistered:
            return .disabled
        case .requiresApproval:
            return .requiresApproval
        case .notFound:
            return .unavailable("未打包为签名应用，无法注册登录项")
        @unknown default:
            return .unavailable("未知登录项状态")
        }
    }

    /// 尝试开启或关闭登录时启动，返回实际生效的系统状态。
    static func setLoginItemEnabled(_ enabled: Bool) -> (Bool, SystemCapabilityStatus) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            return (true, loginItemStatus())
        } catch {
            return (false, .unavailable("登录项注册受限：\(error.localizedDescription)"))
        }
    }

    static let notificationPermissions = NotificationPermissionClient(
        status: {
            guard hasNotificationContext else { return .unavailable("无法读取系统通知权限") }
            let settings = await UNUserNotificationCenter.current().notificationSettings()
            return NotificationPermissionStatus(settings.authorizationStatus)
        },
        request: {
            _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        },
        openSettings: { openNotificationSettings() }
    )

    private static var hasNotificationContext: Bool {
        Bundle.main.bundleIdentifier != nil
            && ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil
            && NSClassFromString("XCTestCase") == nil
    }

    /// 打开系统设置中的通知面板，便于用户在系统拒绝后手动恢复授权。
    @discardableResult
    static func openNotificationSettings() -> Bool {
        openSystemSettings([
            "x-apple.systempreferences:com.apple.Notifications-Settings.extension",
            "x-apple.systempreferences:com.apple.preference.notifications",
        ])
    }

    static var supportsLocalNetworkPermission: Bool {
        if #available(macOS 15.0, *) { return true }
        return false
    }

    static func openLocalNetworkSettings() -> Bool {
        guard supportsLocalNetworkPermission else { return false }
        return openSystemSettings([
            "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork",
        ])
    }

    private static func openSystemSettings(_ candidates: [String]) -> Bool {
        candidates.compactMap(URL.init(string:)).contains { NSWorkspace.shared.open($0) }
    }

    /// 通知中心代理（保留强引用），确保前台时也能展示系统通知横幅并支持点击跳转。
    private static let notificationDelegate = DropCatNotificationDelegate()

    /// 在应用启动早期注册系统通知代理。
    static func installNotificationDelegate(onActivatePeer: @escaping @MainActor (String?) -> Void) {
        guard Bundle.main.bundleIdentifier != nil,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return
        }
        notificationDelegate.onActivatePeer = onActivatePeer
        UNUserNotificationCenter.current().delegate = notificationDelegate
    }

    /// 仅在系统已允许时投递，否则走本地提示音；两条路径互斥，不请求权限。
    static func postLocalNotification(title: String, body: String, peerId: String? = nil) {
        guard hasNotificationContext else { return }
        Task { @MainActor in
            await notificationPermissions.deliverIfAuthorized(orElse: playFallbackNotificationSound) {
                let content = UNMutableNotificationContent()
                content.title = title
                content.body = body
                content.sound = .default
                if let peerId, !peerId.isEmpty {
                    content.userInfo = ["peerId": peerId]
                }
                let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
                UNUserNotificationCenter.current().add(request) { error in
                    if let error {
                        CoreBridge.writeLog(level: 3, tag: "macos.notify", "投递系统通知失败：\(error.localizedDescription)")
                    } else {
                        CoreBridge.writeLog(level: 1, tag: "macos.notify", "已投递系统通知：\(title)")
                    }
                }
            }
        }
    }

    private static func playFallbackNotificationSound() {
        if let sound = NSSound(named: NSSound.Name("Glass")) {
            sound.play()
        } else {
            NSSound.beep()
        }
    }
}

private final class DropCatNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    var onActivatePeer: (@MainActor (String?) -> Void)?

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let peerId = response.notification.request.content.userInfo["peerId"] as? String
        let callback = onActivatePeer
        Task { @MainActor in
            if let callback {
                callback(peerId)
            } else {
                NSApp.unhide(nil)
                NSApp.activate(ignoringOtherApps: true)
                for window in NSApp.windows where window.canBecomeMain {
                    if window.isMiniaturized {
                        window.deminiaturize(nil)
                    }
                    window.makeKeyAndOrderFront(nil)
                    break
                }
            }
        }
        completionHandler()
    }
}
