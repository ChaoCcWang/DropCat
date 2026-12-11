import AppKit
import Combine
import SwiftUI

private enum MainWindowID {
    static let main = "main"
}

@MainActor
enum DropCatAppIcon {
    static let image = (Bundle.main.object(forInfoDictionaryKey: "CFBundleIconFile") as? String)
        .flatMap { Bundle.main.url(forResource: $0, withExtension: nil) }
        .flatMap { NSImage(contentsOf: $0) }

    static let menuBarImage: NSImage? = {
        guard let icon = image?.copy() as? NSImage else { return nil }
        icon.size = NSSize(width: 18, height: 18)
        return icon
    }()
}

final class DropCatAppDelegate: NSObject, NSApplicationDelegate {
    weak var core: CoreBridge?
    weak var permissions: PermissionOnboarding?
    weak var mainWindow: NSWindow?
    var openMainWindowAction: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacSystemIntegration.installNotificationDelegate { [weak self] peerId in
            self?.permissions?.yieldToMainContent()
            self?.showMainWindow()
            self?.core?.requestOpenChatFromNotification(peerId: peerId)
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
        guard mainWindow !== window else { return }
        mainWindow = window
        // Window attachment can occur during a SwiftUI update.
        DispatchQueue.main.async { [weak self] in
            self?.syncMainWindowActivity()
        }
    }

    @MainActor
    func syncMainWindowActivity() {
        let applicationActive = NSApp?.isActive == true
        permissions?.windowActivityChanged(active: mainWindowIsInteractive,
                                           applicationActive: applicationActive)
        syncChatWindowActivity()
    }

    @MainActor
    func syncChatWindowActivity() {
        core?.setChatWindowActive(mainWindowIsInteractive && permissions?.presentation == nil)
    }

    @MainActor
    private var mainWindowIsInteractive: Bool {
        NSApp?.isActive == true && NSApp?.isHidden == false
            && mainWindow?.isVisible == true && mainWindow?.isKeyWindow == true
            && mainWindow?.isMiniaturized == false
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

@MainActor
final class PermissionOnboarding: ObservableObject {
    enum Presentation { case startup, settings }

    enum Item: Equatable { case localNetwork, notifications }

    @Published private(set) var presentation: Presentation?
    @Published private(set) var notificationStatus: NotificationPermissionStatus = .checking
    @Published private(set) var localNetworkStatus: LocalNetworkPermissionStatus = .unchecked
    @Published private(set) var settingsFallback: Item?

    private let notifications: NotificationPermissionClient
    private let probe: LocalNetworkPermissionProbe
    private let openLocalNetworkSettings: () -> Bool
    private let isEnabled: Bool
    private var isWindowActive = false
    private var startupEvaluated = false
    private var startupTimeout: Task<Void, Never>?
    private let startupTimeoutDuration: Duration
    private var noticeTask: Task<Void, Never>?
    private var noticeGeneration = 0
    private var settingsReturn: Item?
    private var leftForSettings = false
    var onStartupHandled: (() -> Void)?

    init(
        notifications: NotificationPermissionClient,
        probe: LocalNetworkPermissionProbe,
        openLocalNetworkSettings: @escaping () -> Bool,
        isEnabled: Bool = true,
        startupTimeoutDuration: Duration = .seconds(1)
    ) {
        self.notifications = notifications
        self.probe = probe
        self.openLocalNetworkSettings = openLocalNetworkSettings
        self.isEnabled = isEnabled
        self.startupTimeoutDuration = startupTimeoutDuration
    }

    convenience init() {
        self.init(
            notifications: MacSystemIntegration.notificationPermissions,
            probe: LocalNetworkPermissionProbe(),
            openLocalNetworkSettings: { MacSystemIntegration.openLocalNetworkSettings() },
            isEnabled: ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil
                && NSClassFromString("XCTestCase") == nil
        )
    }

    var showsLocalNetwork: Bool { probe.isSupported }

    private var canEvaluateStartup: Bool {
        isEnabled && !startupEvaluated
    }

    func prepareForLaunch(applicationActive: Bool) -> Bool {
        // Let a foreground Mac attach its key window before evaluating notification permissions.
        // A background launch and older systems never defer the network.
        guard canEvaluateStartup, showsLocalNetwork, applicationActive else { return false }
        startEvaluationTimeout()
        return true
    }

    private func startEvaluationTimeout() {
        guard startupTimeout == nil else { return }
        let duration = startupTimeoutDuration
        startupTimeout = Task { [weak self] in
            do { try await Task.sleep(for: duration) } catch { return }
            self?.finishPendingStartup()
        }
    }

    private func finishPendingStartup() {
        guard !startupEvaluated else { return }
        startupEvaluated = true
        startupTimeout?.cancel()
        startupTimeout = nil
        noticeGeneration &+= 1
        noticeTask?.cancel()
        noticeTask = nil
        onStartupHandled?()
    }

    func yieldToMainContent() {
        if presentation != nil { dismiss() }
        finishPendingStartup()
    }

    func windowActivityChanged(active: Bool, applicationActive: Bool) {
        isWindowActive = active
        if !applicationActive, settingsReturn != nil { leftForSettings = true }
        guard isEnabled, active else { return }

        if leftForSettings, let item = settingsReturn {
            settingsReturn = nil
            leftForSettings = false
            switch item {
            case .localNetwork:
                probe.cancel()
                localNetworkStatus = .unchecked
            case .notifications: updateNotifications()
            }
        }
        if canEvaluateStartup, presentation == nil, noticeTask == nil {
            startEvaluationTimeout()
            updateNotifications(evaluatingStartup: true)
        }
    }

    func openFromSettings() {
        guard isEnabled, presentation == nil else { return }
        finishPendingStartup()
        settingsFallback = nil
        localNetworkStatus = .unchecked
        presentation = .settings
        updateNotifications()
    }

    func dismiss() {
        guard let presentation else { return }
        self.presentation = nil
        cancelPageWork()
        if presentation == .startup { onStartupHandled?() }
    }

    func windowClosed() {
        isWindowActive = false
        yieldToMainContent()
    }

    func checkLocalNetwork() {
        guard presentation != nil, isWindowActive, showsLocalNetwork else { return }
        settingsFallback = nil
        localNetworkStatus = .checking
        probe.start { [weak self] in self?.localNetworkStatus = $0 }
    }

    func requestNotifications() {
        guard presentation != nil, isWindowActive, noticeTask == nil else { return }
        updateNotifications(requesting: true)
    }

    func refreshNotifications() {
        guard presentation != nil, isWindowActive, noticeTask == nil else { return }
        settingsFallback = nil
        updateNotifications()
    }

    func openSystemSettings(for item: Item) {
        guard presentation != nil, isWindowActive else { return }
        // Arm the return check before opening Settings, which can immediately deactivate the app.
        settingsReturn = item
        leftForSettings = false
        let opened = item == .localNetwork ? openLocalNetworkSettings() : notifications.openSettings()
        settingsFallback = opened ? nil : item
        if !opened { settingsReturn = nil; leftForSettings = false }
    }

    private func updateNotifications(requesting: Bool = false, evaluatingStartup: Bool = false) {
        noticeTask?.cancel()
        noticeGeneration &+= 1
        let generation = noticeGeneration
        let notifications = notifications
        notificationStatus = .checking
        noticeTask = Task { [weak self] in
            let status = if requesting {
                await notifications.requestIfUndetermined()
            } else {
                await notifications.status()
            }
            guard let self, !Task.isCancelled, self.noticeGeneration == generation else { return }
            self.noticeTask = nil
            self.notificationStatus = status
            guard evaluatingStartup else { return }
            guard self.canEvaluateStartup, self.isWindowActive, self.presentation == nil,
                  status == .notDetermined || status == .denied else {
                self.finishPendingStartup()
                return
            }
            self.startupEvaluated = true
            self.startupTimeout?.cancel()
            self.startupTimeout = nil
            self.presentation = .startup
        }
    }

    private func cancelPageWork() {
        noticeGeneration &+= 1
        noticeTask?.cancel()
        noticeTask = nil
        probe.cancel()
        settingsReturn = nil
        leftForSettings = false
        settingsFallback = nil
    }
}

private struct MainWindowHostView: View {
    @ObservedObject var core: CoreBridge
    @ObservedObject var updater: AppUpdater
    @ObservedObject var permissions: PermissionOnboarding
    let appDelegate: DropCatAppDelegate
    @Environment(\.openWindow) private var openWindow

    private var windowActivityChanges: Publishers.MergeMany<NotificationCenter.Publisher> {
        Publishers.MergeMany([
            NSApplication.didBecomeActiveNotification,
            NSApplication.didResignActiveNotification,
            NSApplication.didUnhideNotification,
            NSApplication.didHideNotification,
            NSWindow.didBecomeKeyNotification,
            NSWindow.didResignKeyNotification,
            NSWindow.didDeminiaturizeNotification,
            NSWindow.didMiniaturizeNotification,
        ].map { NotificationCenter.default.publisher(for: $0) })
    }

    private var hasPriorityContent: Bool {
        core.activePairing.phase != .idle || !core.pendingFileOffers.isEmpty || core.notificationTargetPeerId != nil
    }

    var body: some View {
        let presentation = hasPriorityContent ? nil : permissions.presentation
        RootView(core: core, updater: updater, openSystemPermissions: {
            if !hasPriorityContent { permissions.openFromSettings() }
        })
            .disabled(presentation != nil)
            .allowsHitTesting(presentation == nil)
            .accessibilityHidden(presentation != nil)
            .overlay {
                if let presentation {
                    PermissionOnboardingView(permissions: permissions, presentation: presentation)
                }
            }
            .onChange(of: permissions.presentation) { page in
                if page != nil, !hasPriorityContent { appDelegate.mainWindow?.makeFirstResponder(nil) }
                appDelegate.syncChatWindowActivity()
            }
            .onChange(of: hasPriorityContent) { priority in
                if priority { permissions.yieldToMainContent() }
            }
            .background(
                WindowConfigurator { window in
                    appDelegate.registerMainWindow(window)
                }
            )
            .onReceive(windowActivityChanges) { _ in
                appDelegate.syncMainWindowActivity()
            }
            .onAppear {
                appDelegate.core = core
                appDelegate.permissions = permissions
                permissions.onStartupHandled = { [weak bridge = core] in bridge?.resumeAutomaticNetworkStartup() }
                if hasPriorityContent { permissions.yieldToMainContent() }
                let deferNetwork = permissions.prepareForLaunch(applicationActive: NSApp?.isActive == true)
                core.start(deferNetworkStartup: deferNetwork)
                appDelegate.openMainWindowAction = { openWindow(id: MainWindowID.main) }
                appDelegate.syncMainWindowActivity()
                updater.checkOnLaunchIfNeeded()
            }
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { note in
                guard let window = note.object as? NSWindow, window === appDelegate.mainWindow else { return }
                permissions.windowClosed()
            }
            .onDisappear {
                core.setChatWindowActive(false)
                permissions.windowClosed()
            }
    }
}

struct PermissionOnboardingView: View {
    @ObservedObject var permissions: PermissionOnboarding
    let presentation: PermissionOnboarding.Presentation

    var body: some View {
        VStack(spacing: 0) {
            Text("系统权限")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(20)
            Divider()
            ScrollView {
                permissionContent
                    .frame(maxWidth: 480, alignment: .leading)
                    .padding(20)
                    .frame(maxWidth: .infinity)
            }
            Divider()
            HStack {
                if presentation == .startup {
                    Button("稍后设置") { permissions.dismiss() }.keyboardShortcut(.cancelAction)
                }
                Spacer()
                Button(presentation == .startup ? "继续进入" : "返回") { permissions.dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(presentation == .startup ? .defaultAction : .cancelAction)
            }
            .padding(20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var permissionContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("按需开启以下权限，也可以稍后在抛猫的设置中调整。")
                .foregroundStyle(.secondary)
            if permissions.showsLocalNetwork {
                permissionRow("本地网络", icon: "network", status: permissions.localNetworkStatus.label,
                              detail: "用于发现附近设备、配对及传输。检查时，macOS 可能提示授权。") {
                    switch permissions.localNetworkStatus {
                    case .unchecked, .inconclusive, .available:
                        Button(permissions.localNetworkStatus == .unchecked ? "检查本地网络访问" : "重新检查") {
                            permissions.checkLocalNetwork()
                        }
                    case .restricted:
                        Button("打开系统设置") { permissions.openSystemSettings(for: .localNetwork) }
                        Button("重新检查") { permissions.checkLocalNetwork() }
                    case .checking:
                        EmptyView()
                    }
                }
                if permissions.localNetworkStatus == .restricted || permissions.settingsFallback == .localNetwork {
                    Text("请在「系统设置 → 隐私与安全性 → 本地网络」中允许抛猫（DropCat）访问。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            permissionRow("系统通知", icon: "bell", status: permissions.notificationStatus.label,
                          detail: "在收到消息、配对或文件请求时提醒你；不开启也可在应用内查看。") {
                switch permissions.notificationStatus {
                case .notDetermined:
                    Button("允许通知") { permissions.requestNotifications() }
                case .denied:
                    Button("打开系统设置") { permissions.openSystemSettings(for: .notifications) }
                case .unavailable:
                    Button("重新检查") { permissions.refreshNotifications() }
                case .checking, .allowed:
                    EmptyView()
                }
            }
            if permissions.settingsFallback == .notifications {
                Text("请打开「系统设置 → 通知」，找到抛猫（DropCat）并允许通知。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if presentation == .startup && permissions.showsLocalNetwork {
                Text("稍后设置也可继续使用。之后实际访问本地网络时，macOS 仍可能提示授权。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func permissionRow<Actions: View>(
        _ title: String, icon: String, status: String, detail: String,
        @ViewBuilder actions: () -> Actions
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon).font(.headline)
            Text(status).font(.subheadline.weight(.medium))
            Text(detail).font(.callout).foregroundStyle(.secondary)
            HStack { actions() }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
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
    @StateObject private var permissions = PermissionOnboarding()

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
            MainWindowHostView(core: core, updater: updater, permissions: permissions, appDelegate: appDelegate)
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

        MenuBarExtra {
            DropCatMenuBarContent(core: core, updater: updater, appDelegate: appDelegate)
        } label: {
            if let icon = DropCatAppIcon.menuBarImage {
                Image(nsImage: icon)
                    .renderingMode(.original)
                    .accessibilityLabel("抛猫")
            } else {
                Text("抛猫")
            }
        }
    }
}
