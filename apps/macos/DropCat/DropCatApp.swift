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

final class DropCatAppDelegate: NSObject, NSApplicationDelegate, ObservableObject {
    @Published private(set) var windowInteractive = false
    weak var core: CoreBridge?
    weak var permissions: PermissionOnboarding?
    weak var mainWindow: NSWindow?
    var openMainWindowAction: (() -> Void)?
    var relayIntroVisible = false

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
        let interactive = mainWindowIsInteractive
        if windowInteractive != interactive { windowInteractive = interactive }
        permissions?.windowActivityChanged(active: interactive,
                                           applicationActive: applicationActive)
        syncChatWindowActivity()
    }

    @MainActor
    func syncChatWindowActivity() {
        core?.setChatWindowActive(mainWindowIsInteractive && permissions?.presentation == nil && !relayIntroVisible)
    }

    @MainActor
    var mainWindowIsInteractive: Bool {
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
                && window.identifier?.rawValue != ImageViewerWindowID.viewer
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
    @Published private(set) var startupEvaluated = false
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
                && CoreBridge.isolatedDataDirectoryOverride == nil
        )
    }

    var showsLocalNetwork: Bool { probe.isSupported }
    var canShowFollowingOnboarding: Bool {
        (!isEnabled || startupEvaluated) && presentation == nil
    }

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
    @ObservedObject var appDelegate: DropCatAppDelegate
    @Environment(\.openWindow) private var openWindow
    @State private var relayIntroPresented = false
    @State private var relayIntroSaveFailed = false
    @State private var relayIntroDisableFailed = false
    @Binding var layoutMode: AppLayoutMode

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

    @MainActor
    private var canPresentRelayIntro: Bool {
        appDelegate.windowInteractive && permissions.canShowFollowingOnboarding && !hasPriorityContent
    }

    private var showsRelayIntro: Bool {
        permissions.canShowFollowingOnboarding && !hasPriorityContent
            && (relayIntroPresented || core.appSettings.shouldShowDeviceRelayIntro(windowInteractive: appDelegate.windowInteractive))
    }

    private var canUseRelayIntroActions: Bool {
        relayIntroPresented && !core.isSavingDeviceRelaySettings && core.appSettings.deviceRelaySettingsAvailable
    }

    @MainActor
    private var shouldSaveRelayIntro: Bool {
        canPresentRelayIntro && relayIntroPresented && !relayIntroSaveFailed
            && !core.isSavingDeviceRelaySettings
            && core.appSettings.shouldShowDeviceRelayIntro(windowInteractive: appDelegate.windowInteractive)
    }

    private var deviceRelayIntro: some View {
        StartupOnboardingPage(title: "设备中继") {
            VStack(alignment: .leading, spacing: 16) {
                Label("允许本设备作为中继", systemImage: TransportKindModel.deviceRelay.systemImageName)
                    .font(.headline)
                Text("设备中继默认开启，可为其他已配对设备转发加密数据。这会占用本机网络带宽，但本机无法读取转发内容。")
                Text("可随时在「设置 → 设备中继」关闭。关闭后，仍可借用其他设备的中继。")
                if relayIntroSaveFailed {
                    Text(relayIntroDisableFailed ? "无法保存关闭选择，请重试。" : "无法保存展示状态，设备暂不提供转发，请重试。")
                        .foregroundStyle(.orange)
                }
            }
            .font(.callout)
            .frame(maxWidth: .infinity, alignment: .leading)
        } actions: {
            Button(relayIntroDisableFailed ? "重试关闭设备中继" : "关闭设备中继") {
                Task { await saveRelayIntro(disable: true, dismiss: true) }
            }
            .keyboardShortcut(.cancelAction)
            .disabled(!canUseRelayIntroActions)
            Spacer()
            Button(relayIntroSaveFailed ? "重试确认" : "继续进入") {
                Task { await saveRelayIntro(disable: false, dismiss: true) }
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(!canUseRelayIntroActions || relayIntroDisableFailed)
        }
        .overlay {
            RelayIntroDisplayObserver { window in
                guard canPresentRelayIntro, appDelegate.mainWindowIsInteractive,
                      window === appDelegate.mainWindow, !relayIntroPresented,
                      !core.appSettings.deviceRelayIntroSeen else { return }
                relayIntroPresented = true
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    @MainActor
    private func saveRelayIntro(disable: Bool, dismiss: Bool) async {
        guard !core.isSavingDeviceRelaySettings else { return }
        let saved = await core.saveDeviceRelaySettings(enabled: disable ? false : nil, markIntroSeen: true)
        relayIntroSaveFailed = !saved
        relayIntroDisableFailed = !saved && disable
        if saved && (dismiss || !appDelegate.windowInteractive) { relayIntroPresented = false }
    }

    var body: some View {
        let presentation = hasPriorityContent ? nil : permissions.presentation
        let showsOnboarding = presentation != nil || showsRelayIntro
        RootView(
            core: core,
            updater: updater,
            layoutMode: $layoutMode,
            openSystemPermissions: {
                if !hasPriorityContent { permissions.openFromSettings() }
            }
        )
            .onChange(of: shouldSaveRelayIntro) { shouldSave in
                guard shouldSave else { return }
                Task {
                    guard shouldSaveRelayIntro else { return }
                    await saveRelayIntro(disable: false, dismiss: false)
                }
            }
            .onChange(of: appDelegate.windowInteractive) { interactive in
                if !interactive && core.appSettings.deviceRelayIntroSeen && !relayIntroSaveFailed {
                    relayIntroPresented = false
                }
            }
            .disabled(showsOnboarding)
            .allowsHitTesting(!showsOnboarding)
            .accessibilityHidden(showsOnboarding)
            .overlay {
                if let presentation {
                    PermissionOnboardingView(permissions: permissions, presentation: presentation)
                } else if showsRelayIntro {
                    deviceRelayIntro
                }
            }
            .onChange(of: showsRelayIntro) { visible in
                appDelegate.relayIntroVisible = visible
                if visible { appDelegate.mainWindow?.makeFirstResponder(nil) }
                appDelegate.syncChatWindowActivity()
            }
            .onChange(of: permissions.presentation) { page in
                if page != nil, !hasPriorityContent { appDelegate.mainWindow?.makeFirstResponder(nil) }
                appDelegate.syncChatWindowActivity()
            }
            .onChange(of: hasPriorityContent) { priority in
                if priority { permissions.yieldToMainContent() }
            }
            .background(
                WindowConfigurator(layoutMode: layoutMode) { window in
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
                appDelegate.relayIntroVisible = false
                core.setChatWindowActive(false)
                permissions.windowClosed()
            }
    }
}

private struct RelayIntroDisplayObserver: NSViewRepresentable {
    var onDisplay: (NSWindow) -> Void

    func makeNSView(context: Context) -> DisplayView {
        let view = DisplayView()
        view.onDisplay = onDisplay
        return view
    }

    func updateNSView(_ view: DisplayView, context: Context) {
        view.onDisplay = onDisplay
    }

    final class DisplayView: NSView {
        var onDisplay: ((NSWindow) -> Void)?
        private var displayCheckScheduled = false

        override func draw(_ dirtyRect: NSRect) {
            super.draw(dirtyRect)
            guard !displayCheckScheduled, !dirtyRect.isEmpty, let window else { return }
            displayCheckScheduled = true
            // Attaching the banner to the view hierarchy does not mean it has been drawn.
            DispatchQueue.main.async { [weak self, weak window] in
                guard let self else { return }
                self.displayCheckScheduled = false
                guard let window, self.window === window,
                      !self.isHiddenOrHasHiddenAncestor, !self.visibleRect.isEmpty else { return }
                self.onDisplay?(window)
            }
        }
    }
}

struct StartupOnboardingPage<Content: View, Actions: View>: View {
    let title: String
    @ViewBuilder let content: () -> Content
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 0) {
            Text(title)
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(20)
            Divider()
            ThinScrollView {
                content()
                    .frame(maxWidth: 480, alignment: .leading)
                    .padding(20)
                    .frame(maxWidth: .infinity)
            }
            Divider()
            HStack(content: actions)
                .padding(20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

struct PermissionOnboardingView: View {
    @ObservedObject var permissions: PermissionOnboarding
    let presentation: PermissionOnboarding.Presentation

    var body: some View {
        StartupOnboardingPage(title: "系统权限") {
            permissionContent
        } actions: {
            if presentation == .startup {
                Button("稍后设置") { permissions.dismiss() }.keyboardShortcut(.cancelAction)
            }
            Spacer()
            Button(presentation == .startup ? "继续进入" : "返回") { permissions.dismiss() }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(presentation == .startup ? .defaultAction : .cancelAction)
        }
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
        if core.webStatus.running {
            Button("在浏览器中打开抛猫") {
                Task { await core.openWebInBrowser() }
            }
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
    @AppStorage(AppLayoutMode.userDefaultsKey) private var layoutMode = AppLayoutMode.desktop

    init() {
        Self.terminateIfDuplicateInstanceRunning()
    }

    /// 只允许运行一个抛猫实例：重复启动时激活已有实例并退出，
    /// 避免两个进程争抢同一监听端口（第二个实例会退回随机端口）与配对/设备身份状态。
    private static func terminateIfDuplicateInstanceRunning() {
        // XCTest 宿主与显式指定 `DROPCAT_DATA_DIR` 的隔离开发实例跳过单实例互斥检查。
        guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil,
              CoreBridge.isolatedDataDirectoryOverride == nil else {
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
        let initialSize = layoutMode.savedContentSize() ?? layoutMode.defaultContentSize
        Window("抛猫", id: MainWindowID.main) {
            MainWindowHostView(core: core, updater: updater, permissions: permissions, appDelegate: appDelegate, layoutMode: $layoutMode)
        }
        .defaultSize(width: initialSize.width, height: initialSize.height)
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
