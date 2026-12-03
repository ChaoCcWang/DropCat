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
        // 主动从应用包资源加载 AppIcon，避免 macOS Dock / IconServices 旧缓存导致运行态无图标。
        if let icnsURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let icon = NSImage(contentsOf: icnsURL) {
            NSApp.applicationIconImage = icon
        } else if let icon = NSImage(named: "AppIcon") {
            NSApp.applicationIconImage = icon
        }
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
    let appDelegate: DropCatAppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        RootView(core: core)
            .background(
                WindowConfigurator { window in
                    appDelegate.registerMainWindow(window)
                }
            )
            .onAppear {
                appDelegate.core = core
                appDelegate.openMainWindowAction = { openWindow(id: MainWindowID.main) }
            }
    }
}

private struct DropCatMenuBarContent: View {
    @ObservedObject var core: CoreBridge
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

    var body: some Scene {
        Window("抛猫", id: MainWindowID.main) {
            MainWindowHostView(core: core, appDelegate: appDelegate)
        }
        .windowStyle(.titleBar)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("关于抛猫") {
                    NSApp.orderFrontStandardAboutPanel(options: [
                        .applicationName: "抛猫",
                        .applicationVersion: "0.1.0",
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
            DropCatMenuBarContent(core: core, appDelegate: appDelegate)
        }
    }
}
