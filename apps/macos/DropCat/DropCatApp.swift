import AppKit
import SwiftUI

private enum MainWindowID {
    static let main = "main"
}

final class DropCatAppDelegate: NSObject, NSApplicationDelegate {
    weak var core: CoreBridge?
    weak var mainWindow: NSWindow?
    var openMainWindowAction: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacSystemIntegration.installNotificationDelegate { [weak self] peerId in
            self?.showMainWindow()
            self?.core?.requestOpenChatFromNotification(peerId: peerId)
        }
        // 统一使用系统渲染的应用图标（Dock 静态图标与运行态图标一致）。
        // macOS 26 会自动把旧的透明 icns 合成到圆角方形背景上，直接用 icns 会导致
        // 运行前后的 Dock 图标不一致，因此以系统合成后的图标为准。
        NSApp.applicationIconImage = NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !(core?.appSettings.backgroundOnClose ?? true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Task { @MainActor [weak self] in
            self?.showMainWindow()
        }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        core?.stop()
    }

    @MainActor
    func registerMainWindow(_ window: NSWindow) {
        mainWindow = window
    }

    @MainActor
    private func resolveMainWindow() -> NSWindow? {
        if let mainWindow {
            return mainWindow
        }
        let candidates = NSApp.windows.filter { window in
            window.canBecomeMain
                && !(window is NSPanel)
                && window.level == .normal
        }
        if let byId = candidates.first(where: { $0.identifier?.rawValue == MainWindowID.main }) {
            return byId
        }
        return candidates.first(where: { $0.isVisible || $0.isMiniaturized }) ?? candidates.first
    }

    @MainActor
    private func bringWindowToFront(_ window: NSWindow) {
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }

    /// 从菜单栏托盘、Dock 图标或系统通知唤起主窗口（覆盖已关闭、最小化、隐藏与后台遮挡状态）。
    @MainActor
    func showMainWindow(openWindow: (() -> Void)? = nil) {
        let openAction = openWindow ?? openMainWindowAction
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)

        if let window = resolveMainWindow(), window.isVisible || window.isMiniaturized {
            bringWindowToFront(window)
        } else {
            // 窗口已被关闭或尚未创建：通过 SwiftUI Window scene 重新打开主窗口。
            openAction?()
        }

        // MenuBarExtra 菜单收起时可能短暂影响前景聚焦，在下一轮主循环确认窗口置前。
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if let window = self.resolveMainWindow() {
                self.bringWindowToFront(window)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.06) { [weak self] in
            guard let self else { return }
            if let window = self.resolveMainWindow(), !window.isKeyWindow {
                self.bringWindowToFront(window)
            }
        }
    }
}

private struct MainWindowHostView: View {
    @ObservedObject var core: CoreBridge
    @ObservedObject var updater: AppUpdater
    let appDelegate: DropCatAppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        RootView(core: core, updater: updater)
            .background(
                WindowConfigurator { window in
                    appDelegate.registerMainWindow(window)
                }
            )
            .onAppear {
                appDelegate.core = core
                appDelegate.openMainWindowAction = { openWindow(id: MainWindowID.main) }
                updater.checkOnLaunchIfNeeded()
            }
    }
}

private struct DropCatMenuBarContent: View {
    @ObservedObject var core: CoreBridge
    @ObservedObject var updater: AppUpdater
    let appDelegate: DropCatAppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(core.listenPort > 0 ? "抛猫运行中（端口 \(core.listenPort)）" : "抛猫（未启动监听）")
        if core.pairingModeActive {
            Text("配对模式剩余 \(core.pairingRemainingSeconds) 秒")
        }
        Text("在线设备：\(core.onlineDevices.count) 台")
        Divider()
        Button("显示主窗口") {
            let openAction = { openWindow(id: MainWindowID.main) }
            appDelegate.openMainWindowAction = openAction
            appDelegate.showMainWindow(openWindow: openAction)
        }
        if let release = updater.availableRelease {
            switch updater.installState {
            case .idle:
                if release.canAutoInstall {
                    Button("下载并安装 v\(release.version)…") {
                        updater.startInstallation(release)
                    }
                }
                Button("手动下载 v\(release.version)…") {
                    updater.openDownload(release)
                }
            case .downloading(let received, let total):
                let percent = total > 0 ? Int((Double(received) / Double(total) * 100).rounded()) : 0
                Text(total > 0 ? "正在下载更新 \(percent)%…" : "正在下载更新…")
                Button("取消下载") {
                    updater.cancelInstallation()
                }
            case .verifying:
                Text("正在校验更新安装包…")
            case .installing:
                Text("正在请求授权并安装更新…")
            case .relaunching:
                Text("安装完成，正在重新启动抛猫…")
            case .failed(let message):
                Text("更新失败：\(message)")
                Button("重试安装") {
                    updater.startInstallation(release)
                }
                Button("手动下载") {
                    updater.openDownload(release)
                }
            }
        } else {
            Button("检查更新…") {
                let openAction = { openWindow(id: MainWindowID.main) }
                appDelegate.openMainWindowAction = openAction
                appDelegate.showMainWindow(openWindow: openAction)
                updater.requestCheckFromMenuBar()
            }
        }
        if core.pairingModeActive {
            Button("退出配对模式") {
                Task { await core.exitPairingMode() }
            }
        } else {
            Button("开启配对模式（3 分钟）") {
                Task { await core.enterPairingMode(durationSeconds: 180) }
            }
        }
        Divider()
        Button("退出抛猫") {
            core.stop()
            NSApp.terminate(nil)
        }
    }
}

@main
struct DropCatApp: App {
    @NSApplicationDelegateAdaptor(DropCatAppDelegate.self) private var appDelegate
    @StateObject private var core = CoreBridge()
    @StateObject private var updater = AppUpdater()

    init() {
        Self.terminateIfDuplicateInstanceRunning()
    }

    /// 只允许运行一个抛猫实例：重复启动时激活已有实例并退出，
    /// 避免两个进程争抢同一监听端口（第二个实例会退回随机端口）与配对/设备身份状态。
    private static func terminateIfDuplicateInstanceRunning() {
        // XCTest 宿主与正式应用使用同一 bundle id，测试期间跳过该检查。
        guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return
        }
        guard let bundleId = Bundle.main.bundleIdentifier else { return }
        let currentPID = ProcessInfo.processInfo.processIdentifier
        guard
            let existing = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
                .first(where: { $0.processIdentifier != currentPID })
        else { return }
        existing.activate(options: [.activateAllWindows])
        exit(0)
    }

    var body: some Scene {
        Window("抛猫", id: MainWindowID.main) {
            MainWindowHostView(core: core, updater: updater, appDelegate: appDelegate)
        }
        .windowStyle(.titleBar)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("关于抛猫") {
                    NSApp.orderFrontStandardAboutPanel(options: [
                        .applicationName: "抛猫",
                        .applicationVersion: updater.currentVersion,
                        .credits: NSAttributedString(
                            string: "抛猫（DropCat）· 局域网文件与消息安全传输",
                            attributes: [
                                .font: NSFont.systemFont(ofSize: 11),
                                .foregroundColor: NSColor.secondaryLabelColor,
                            ]
                        ),
                    ])
                }
            }
        }

        MenuBarExtra("抛猫", systemImage: "pawprint") {
            DropCatMenuBarContent(core: core, updater: updater, appDelegate: appDelegate)
        }
    }
}
