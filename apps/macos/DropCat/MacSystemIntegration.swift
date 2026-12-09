import AppKit
import Foundation
import ServiceManagement
import UserNotifications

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

@MainActor
final class MacSystemIntegration {
    /// 默认诊断日志文件路径（~/Library/Logs/DropCat/dropcat.log）。
    nonisolated static func defaultLogFileURL() -> URL {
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

    /// 查询系统通知授权真实状态（测试环境无应用包时安全降级为 unavailable）。
    static func notificationAuthorizationStatus() async -> SystemCapabilityStatus {
        guard Bundle.main.bundleIdentifier != nil,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return .unavailable("当前测试宿主无通知授权上下文")
        }
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        CoreBridge.writeLog(
            level: 1,
            tag: "macos.notify",
            "通知授权原始状态：auth=\(settings.authorizationStatus.rawValue) alert=\(settings.alertSetting.rawValue) sound=\(settings.soundSetting.rawValue) bundle=\(Bundle.main.bundleURL.path)"
        )
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return .enabled
        case .denied:
            return .denied
        case .notDetermined:
            return .disabled
        @unknown default:
            return .unavailable("未知通知权限状态")
        }
    }

    /// 打开系统设置中的通知面板，便于用户在系统拒绝后手动恢复授权。
    static func openNotificationSettings() {
        let candidates = [
            "x-apple.systempreferences:com.apple.Notifications-Settings.extension",
            "x-apple.systempreferences:com.apple.preference.notifications",
        ]
        for candidate in candidates {
            if let url = URL(string: candidate), NSWorkspace.shared.open(url) {
                return
            }
        }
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

    /// 显式请求系统通知权限；系统拒绝时准确反映，不在 UI 伪装为可用。
    static func requestNotificationAuthorization() async -> SystemCapabilityStatus {
        guard Bundle.main.bundleIdentifier != nil,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return .unavailable("当前测试宿主不支持系统通知弹窗")
        }
        do {
            let granted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
            let status = granted ? .enabled : await notificationAuthorizationStatus()
            CoreBridge.writeLog(
                level: granted ? 1 : 2,
                tag: "macos.notify",
                "系统通知授权结果：granted=\(granted) status=\(status.label)"
            )
            return status
        } catch {
            CoreBridge.writeLog(level: 3, tag: "macos.notify", "请求系统通知权限失败：\(error.localizedDescription)")
            return .unavailable("请求通知权限失败：\(error.localizedDescription)")
        }
    }

    /// 投递一条本地系统通知（若尚未询问过权限则先自动请求；系统拒绝时不伪造成功）。
    static func postLocalNotificationIfAuthorized(title: String, body: String, peerId: String? = nil) {
        guard Bundle.main.bundleIdentifier != nil,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return
        }
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let deliver: () -> Void = {
                let content = UNMutableNotificationContent()
                content.title = title
                content.body = body
                content.sound = .default
                if let peerId, !peerId.isEmpty {
                    content.userInfo = ["peerId": peerId]
                }
                let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
                center.add(request) { error in
                    if let error {
                        CoreBridge.writeLog(level: 3, tag: "macos.notify", "投递系统通知失败：\(error.localizedDescription)")
                    } else {
                        CoreBridge.writeLog(level: 1, tag: "macos.notify", "已投递系统通知：\(title)")
                    }
                }
            }

            switch settings.authorizationStatus {
            case .authorized, .provisional, .ephemeral:
                deliver()
            case .notDetermined:
                center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, error in
                    if let error {
                        CoreBridge.writeLog(level: 3, tag: "macos.notify", "自动请求系统通知权限失败：\(error.localizedDescription)")
                        return
                    }
                    if granted {
                        deliver()
                    } else {
                        CoreBridge.writeLog(level: 2, tag: "macos.notify", "用户拒绝了系统通知权限，无法投递通知")
                    }
                }
            case .denied:
                CoreBridge.writeLog(level: 2, tag: "macos.notify", "系统通知权限处于拒绝状态，跳过投递")
            @unknown default:
                break
            }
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
