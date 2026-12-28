import AppKit
import ImageIO
import QuartzCore
import SwiftUI
import UniformTypeIdentifiers

/// Keeps SwiftUI scrolling (including ScrollViewReader) and changes only the AppKit indicator.
struct ThinScrollView<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        ScrollView {
            content().background(ScrollIndicatorInstaller().allowsHitTesting(false).accessibilityHidden(true))
        }
    }
}

private struct ScrollIndicatorInstaller: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { InstallerView() }
    func updateNSView(_ view: NSView, context: Context) {}

    private final class InstallerView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard window != nil else { return }
            DispatchQueue.main.async { [weak self] in
                guard let self, self.window != nil, let scrollView = self.enclosingScrollView,
                      scrollView.hasVerticalScroller, let original = scrollView.verticalScroller,
                      !(original is ThinScrollIndicator) else { return }
                let indicator = ThinScrollIndicator(frame: original.frame)
                indicator.controlSize = original.controlSize
                scrollView.verticalScroller = indicator
            }
        }
    }
}

private final class ThinScrollIndicator: NSScroller {
    override class var isCompatibleWithOverlayScrollers: Bool { true }

    override func drawKnob() {
        let knob = rect(for: .knob)
        guard !knob.isEmpty else { return }
        // Keep the native hit area and drag behavior; only the visible thumb is three points wide.
        let thumb = NSRect(x: (knob.midX - 1.5).rounded(), y: knob.minY, width: 3, height: knob.height)
        NSColor.secondaryLabelColor.setFill()
        thumb.fill()
    }

    override func drawKnobSlot(in slotRect: NSRect, highlight flag: Bool) {}
}

private enum CompactPage: Equatable {
    case devices
    case chat
    case discovery
    case manualConnect
    case settings
}

private enum DesktopDetail: Equatable {
    case chat
    case discovery
    case manualConnect
    case settings
}

private enum ActiveDetailPane {
    case devices
    case chat(HistoricalDevice)
    case groupChat(String)
    case emptyChat
    case discovery
    case manualConnect
    case settings
}

enum SessionID: Hashable {
    case direct(String)
    case group(String)
}

struct SessionListItem: Identifiable {
    enum Conversation {
        case direct(HistoricalDevice)
        case group(GroupChatResponse.Group)
    }

    let id: SessionID
    let conversation: Conversation
    let title: String
    let latestTimestampMs: Int64
    let pinnedAtMs: Int64

    var isPinned: Bool { pinnedAtMs > 0 }
}

enum SessionListSorter {
    static func formattedTitle(_ device: HistoricalDevice) -> String {
        if let note = device.note?.trimmingCharacters(in: .whitespacesAndNewlines), !note.isEmpty {
            return "\(note) (\(device.name))"
        }
        return device.name
    }

    /// 置顶会话排在普通会话上方；置顶区内按最新消息时间倒序浮起，无消息或时间相同时按置顶时间倒序，
    /// 其次按展示标题字典序；普通区按最新消息时间倒序 → 展示标题字典序。
    static func sort(
        devices: [HistoricalDevice],
        groups: [GroupChatResponse.Group],
        summaries: [String: DeviceConversationSummary]
    ) -> [SessionListItem] {
        var sessions: [SessionListItem] = []
        sessions.reserveCapacity(devices.count + groups.count)
        for device in devices {
            sessions.append(SessionListItem(id: .direct(device.id), conversation: .direct(device),
                                            title: formattedTitle(device), latestTimestampMs: summaries[device.id]?.latestTimestampMs ?? 0,
                                            pinnedAtMs: device.pinnedAtMs ?? 0))
        }
        for group in groups {
            sessions.append(SessionListItem(id: .group(group.id), conversation: .group(group),
                                            title: group.name, latestTimestampMs: group.latestTimestampMs,
                                            pinnedAtMs: group.pinnedAtMs ?? 0))
        }
        sessions.sort { lhs, rhs in
            if lhs.isPinned != rhs.isPinned { return lhs.isPinned }
            if lhs.latestTimestampMs != rhs.latestTimestampMs { return lhs.latestTimestampMs > rhs.latestTimestampMs }
            if lhs.isPinned && lhs.pinnedAtMs != rhs.pinnedAtMs { return lhs.pinnedAtMs > rhs.pinnedAtMs }
            if lhs.title != rhs.title { return lhs.title < rhs.title }
            switch (lhs.id, rhs.id) {
            case (.direct(let left), .direct(let right)), (.group(let left), .group(let right)):
                return left < right
            case (.direct, .group):
                return true
            case (.group, .direct):
                return false
            }
        }
        return sessions
    }
}

/// 参考 VS Code 顶部布局控件的桌面/精简双模式切换器。
private struct LayoutModeSwitchControl: View {
    let currentMode: AppLayoutMode
    let onSelect: (AppLayoutMode) -> Void

    var body: some View {
        HStack(spacing: 2) {
            modeButton(
                mode: .desktop,
                systemImage: "sidebar.left",
                label: "桌面模式（左右分栏）"
            )
            modeButton(
                mode: .compact,
                systemImage: "rectangle",
                label: "精简模式（单栏）"
            )
        }
        .padding(2)
        .background(Color(nsColor: .quaternaryLabelColor).opacity(0.22))
        .clipShape(RoundedRectangle(cornerRadius: 7))
        .overlay(
            RoundedRectangle(cornerRadius: 7)
                .strokeBorder(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 0.75)
        )
    }

    @ViewBuilder
    private func modeButton(mode: AppLayoutMode, systemImage: String, label: String) -> some View {
        let selected = currentMode == mode
        Button {
            if !selected {
                onSelect(mode)
            }
        } label: {
            Image(systemName: systemImage)
                .font(.system(size: 12, weight: selected ? .semibold : .regular))
                .foregroundColor(selected ? .accentColor : .secondary)
                .frame(width: 26, height: 22)
                .background(selected ? Color(nsColor: .controlBackgroundColor) : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: 5))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(label)
        .accessibilityLabel(label)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

private struct ChatToast: Equatable {
    let text: String
    let isError: Bool
}

/// Click-through AppKit tracking area used for bubble hover. SwiftUI `.onHover`
/// stops firing when the window/tracking state gets stale; `activeAlways`
/// keeps the menu button responsive without requiring a key window.
private struct HoverTrackingView: NSViewRepresentable {
    let onChange: (Bool) -> Void

    func makeNSView(context: Context) -> HoverTrackingNSView {
        let view = HoverTrackingNSView()
        view.onChange = onChange
        return view
    }

    func updateNSView(_ view: HoverTrackingNSView, context: Context) {
        view.onChange = onChange
    }
}

private final class HoverTrackingNSView: NSView {
    var onChange: ((Bool) -> Void)?
    private var trackingAreaRef: NSTrackingArea?

    override func hitTest(_ point: NSPoint) -> NSView? {
        nil
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let trackingAreaRef {
            removeTrackingArea(trackingAreaRef)
        }
        let area = NSTrackingArea(
            rect: .zero,
            options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingAreaRef = area
    }

    override func mouseEntered(with event: NSEvent) {
        onChange?(true)
    }

    override func mouseExited(with event: NSEvent) {
        onChange?(false)
    }
}

struct ConversationWorkspace<Sidebar: View, Detail: View>: View {
    let showsSidebar: Bool
    @ViewBuilder let sidebar: () -> Sidebar
    @ViewBuilder let detail: () -> Detail
    @State private var preferredWidth: CGFloat = 276

    var body: some View {
        GeometryReader { geometry in
            let maximum = geometry.size.width / 2
            let minimum = min(200, maximum)
            let width = min(maximum, max(minimum, preferredWidth))
            let resize: (CGFloat) -> Void = { proposed in
                preferredWidth = min(maximum, max(minimum, proposed))
            }
            HStack(spacing: 0) {
                if showsSidebar {
                    sidebar()
                        .frame(width: width)
                        .background(Color(nsColor: .controlBackgroundColor).opacity(0.45))
                        .transition(.move(edge: .leading).combined(with: .opacity))
                    ConversationDivider(width: width, resize: resize)
                        .frame(width: 6)
                        .accessibilityLabel("调整会话列表宽度")
                        .accessibilityValue("\(Int(width.rounded())) 点")
                        .accessibilityAdjustableAction { direction in
                            switch direction {
                            case .increment: resize(width + 16)
                            case .decrement: resize(width - 16)
                            @unknown default: break
                            }
                        }
                        .transition(.opacity)
                }
                detail().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
        }
    }
}

struct ConversationDivider: NSViewRepresentable {
    let width: CGFloat
    let resize: (CGFloat) -> Void

    func makeNSView(context: Context) -> Handle { Handle() }

    func updateNSView(_ view: Handle, context: Context) {
        view.sidebarWidth = width
        view.resize = resize
    }

    final class Handle: NSView {
        var sidebarWidth: CGFloat = 0
        var resize: ((CGFloat) -> Void)?
        private var start: (x: CGFloat, width: CGFloat)?
        private var hasHoverTracking = false
        private var previousCursor: NSCursor?
        private static var resizeCursor: NSCursor {
            if #available(macOS 15, *) { return .columnResize }
            return .resizeLeftRight
        }
        private var isHovered = false {
            didSet { if oldValue != isHovered { needsDisplay = true } }
        }

        override func updateTrackingAreas() {
            super.updateTrackingAreas()
            guard !hasHoverTracking else { return }
            let options: NSTrackingArea.Options = [.mouseEnteredAndExited, .mouseMoved, .cursorUpdate,
                                                   .activeInKeyWindow, .inVisibleRect, .enabledDuringMouseDrag]
            addTrackingArea(NSTrackingArea(rect: .zero, options: options, owner: self, userInfo: nil))
            hasHoverTracking = true
        }

        override func viewWillMove(toWindow newWindow: NSWindow?) {
            if let window {
                NotificationCenter.default.removeObserver(self, name: NSWindow.didResignKeyNotification, object: window)
            }
            endInteraction()
            super.viewWillMove(toWindow: newWindow)
            if let newWindow {
                NotificationCenter.default.addObserver(self, selector: #selector(windowResignedKey(_:)),
                                                       name: NSWindow.didResignKeyNotification, object: newWindow)
            }
        }

        @objc private func windowResignedKey(_ notification: Notification) {
            endInteraction()
        }

        private func endInteraction() {
            if start != nil { needsDisplay = true }
            start = nil
            isHovered = false
            restoreCursor()
        }

        private func applyResizeCursor() {
            let current = NSCursor.current
            let resize = Self.resizeCursor
            guard current != resize else { return }
            if previousCursor == nil { previousCursor = current }
            resize.set()
        }

        private func restoreCursor() {
            guard let previousCursor else { return }
            self.previousCursor = nil
            // AppKit may already have selected the cursor for the neighboring view.
            if NSCursor.current == Self.resizeCursor { previousCursor.set() }
        }

        override func draw(_ dirtyRect: NSRect) {
            let highlighted = isHovered || start != nil
            let lineWidth: CGFloat = highlighted ? 2 : 1
            let color: NSColor = highlighted ? .controlAccentColor : .separatorColor
            color.setFill()
            NSRect(x: bounds.midX - lineWidth / 2, y: bounds.minY, width: lineWidth, height: bounds.height).fill()
        }

        override func cursorUpdate(with event: NSEvent) { applyResizeCursor() }

        override func mouseEntered(with event: NSEvent) {
            isHovered = true
            applyResizeCursor()
            // The SwiftUI host can resolve its own cursor later in the same event.
            DispatchQueue.main.async { [weak self] in
                guard let self, isHovered, window?.isKeyWindow == true else { return }
                applyResizeCursor()
            }
        }

        override func mouseMoved(with event: NSEvent) {
            if isHovered { applyResizeCursor() }
        }

        override func mouseExited(with event: NSEvent) {
            isHovered = false
            if start == nil { restoreCursor() }
        }

        override func mouseDown(with event: NSEvent) {
            start = (event.locationInWindow.x, sidebarWidth)
            applyResizeCursor()
            needsDisplay = true
        }

        override func mouseDragged(with event: NSEvent) {
            guard let start else { return }
            applyResizeCursor()
            resize?(start.width + event.locationInWindow.x - start.x)
        }

        override func mouseUp(with event: NSEvent) {
            start = nil
            if !isHovered { restoreCursor() }
            needsDisplay = true
        }
    }
}

struct RootView: View {
    @ObservedObject var core: CoreBridge
    @ObservedObject var updater: AppUpdater
    @Binding var layoutMode: AppLayoutMode
    let openSystemPermissions: () -> Void
    @State private var selectedSession: SessionID?
    @State private var compactPage: CompactPage = .devices
    @State private var desktopDetail: DesktopDetail = .chat
    @State private var toast: ChatToast?
    @State private var toastGeneration = 0
    @State private var groupCreation: GroupCreationEntry?
    @State private var groupSessions: [GroupChatResponse.Group] = []
    @State private var groupCatalogRevision = 0

    private struct GroupCreationEntry: Identifiable {
        let id = UUID()
        let preselectedPeer: String?
    }

    private struct GroupCatalogKey: Equatable {
        let sequence: UInt64
        let revision: Int
        let available: Bool
        let runtimeReady: Bool
    }

    init(
        core: CoreBridge,
        updater: AppUpdater,
        layoutMode: Binding<AppLayoutMode> = .constant(.desktop),
        openSystemPermissions: @escaping () -> Void
    ) {
        self.core = core
        self.updater = updater
        self._layoutMode = layoutMode
        self.openSystemPermissions = openSystemPermissions
    }

    private func showToast(_ text: String, error: Bool = false) {
        toastGeneration &+= 1
        let generation = toastGeneration
        toast = ChatToast(text: text, isError: error)
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            if toastGeneration == generation {
                toast = nil
            }
        }
    }

    private var groupCatalogKey: GroupCatalogKey {
        let historyLoaded: Bool = if case .loaded = core.deviceHistory { true } else { false }
        return GroupCatalogKey(sequence: core.lastEventSequence, revision: groupCatalogRevision,
                               available: historyLoaded && core.databaseIssue == nil, runtimeReady: core.listenPort > 0)
    }

    private var selectedChat: ActiveDetailPane? {
        switch selectedSession {
        case .direct(let id):
            guard case .loaded(let devices) = core.deviceHistory,
                  let device = devices.first(where: { $0.id == id }) else { return nil }
            return .chat(device)
        case .group(let id):
            return core.databaseIssue == nil ? .groupChat(id) : nil
        case nil:
            return nil
        }
    }

    /// 桌面模式与精简模式共用同一组内容分支，避免模式切换时 SwiftUI 销毁并重建
    /// `ChatView` 导致旧视图延迟触发 `onDisappear` 清空消息列表或丢失输入草稿。
    private var activeDetailPane: ActiveDetailPane {
        if layoutMode == .desktop {
            switch desktopDetail {
            case .chat:
                return selectedChat ?? .emptyChat
            case .discovery:
                return .discovery
            case .manualConnect:
                return .manualConnect
            case .settings:
                return .settings
            }
        } else {
            switch compactPage {
            case .devices:
                return .devices
            case .chat:
                return selectedChat ?? .devices
            case .discovery:
                return .discovery
            case .manualConnect:
                return .manualConnect
            case .settings:
                return .settings
            }
        }
    }

    private func switchLayoutMode(to nextMode: AppLayoutMode) {
        guard nextMode != layoutMode else { return }
        if nextMode == .compact {
            switch desktopDetail {
            case .discovery:
                compactPage = .discovery
            case .manualConnect:
                compactPage = .manualConnect
            case .settings:
                compactPage = .settings
            case .chat:
                compactPage = selectedChat != nil ? .chat : .devices
            }
        } else {
            switch compactPage {
            case .discovery:
                desktopDetail = .discovery
            case .manualConnect:
                desktopDetail = .manualConnect
            case .settings:
                desktopDetail = .settings
            case .devices, .chat:
                desktopDetail = .chat
            }
        }
        withAnimation(.easeInOut(duration: 0.24)) {
            layoutMode = nextMode
        }
    }

    private func openChat(for device: HistoricalDevice) {
        openSession(.direct(device.id))
    }

    private func openSession(_ session: SessionID) {
        selectedSession = session
        withAnimation(.easeInOut(duration: 0.2)) {
            if layoutMode == .desktop {
                desktopDetail = .chat
            } else {
                compactPage = .chat
            }
        }
    }

    private func openGroupCreation(preselectedPeer: String? = nil) {
        groupCreation = GroupCreationEntry(preselectedPeer: preselectedPeer)
    }

    private func closeDissolvedGroup(_ id: String) {
        groupSessions.removeAll { $0.id == id }
        if selectedSession == .group(id) {
            selectedSession = nil
            if compactPage == .chat { compactPage = .devices }
        }
    }

    private func closeDirectSession(_ peerId: String) {
        guard selectedSession == .direct(peerId) else { return }
        selectedSession = nil
        core.closeChat(peerId: peerId)
        if layoutMode == .compact && compactPage == .chat {
            compactPage = .devices
        }
    }

    private func openDiscoveryPage() {
        withAnimation(.easeInOut(duration: 0.22)) {
            if layoutMode == .desktop {
                desktopDetail = (desktopDetail == .discovery || desktopDetail == .manualConnect) ? .chat : .discovery
            } else {
                compactPage = .discovery
            }
        }
    }

    private func openManualConnectPage() {
        withAnimation(.easeInOut(duration: 0.2)) {
            if layoutMode == .desktop {
                desktopDetail = .manualConnect
            } else {
                compactPage = .manualConnect
            }
        }
    }

    private func openSettingsPage() {
        withAnimation(.easeInOut(duration: 0.22)) {
            if layoutMode == .desktop {
                desktopDetail = desktopDetail == .settings ? .chat : .settings
            } else {
                compactPage = .settings
            }
        }
    }

    private var localIdentityTooltip: String {
        var lines: [String] = ["抛猫 · 局域网端到端加密消息与文件"]
        if case .ready(let identity) = core.localIdentity {
            lines.append("本机指纹：\(identity.deviceId.prefix(24))…")
        }
        return lines.joined(separator: "\n")
    }

    @ViewBuilder
    private var windowTopBar: some View {
        let isDiscoveryActive = (layoutMode == .desktop && (desktopDetail == .discovery || desktopDetail == .manualConnect))
            || (layoutMode == .compact && (compactPage == .discovery || compactPage == .manualConnect))
        let isSettingsActive = (layoutMode == .desktop && desktopDetail == .settings)
            || (layoutMode == .compact && compactPage == .settings)
        HStack(spacing: 10) {
            Text("抛猫")
                .font(.system(size: 15, weight: .bold))
                .help(localIdentityTooltip)

            if core.pairingModeActive {
                HStack(spacing: 5) {
                    Image(systemName: "dot.radiowaves.left.and.right")
                        .font(.system(size: 10.5))
                        .foregroundColor(.accentColor)
                    Text("配对中 \(formatCountdown(core.pairingRemainingSeconds))")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundColor(.accentColor)
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(Color.accentColor.opacity(0.10))
                .clipShape(Capsule())
            }

            Spacer(minLength: 8)

            Button(action: openDiscoveryPage) {
                Image(systemName: "link")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(isDiscoveryActive ? .accentColor : .secondary)
                    .frame(width: 28, height: 26)
                    .background(isDiscoveryActive ? Color.accentColor.opacity(0.12) : Color.clear)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("发现并配对新设备")
            .accessibilityLabel("配对新设备")

            Button {
                openGroupCreation()
            } label: {
                Image(systemName: "person.badge.plus")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(.secondary)
                    .frame(width: 28, height: 26)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("新建群聊")
            .accessibilityLabel("新建群聊")
            .disabled(core.databaseIssue != nil)

            LayoutModeSwitchControl(currentMode: layoutMode, onSelect: switchLayoutMode)

            Button(action: openSettingsPage) {
                Image(systemName: "gearshape")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(isSettingsActive ? .accentColor : .secondary)
                    .frame(width: 28, height: 26)
                    .background(isSettingsActive ? Color.accentColor.opacity(0.12) : Color.clear)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("设置")
            .accessibilityLabel("设置")
        }
        .padding(.horizontal, 14)
        .frame(height: 42)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    @ViewBuilder
    private func makeSessionsPane(isSidebar: Bool) -> some View {
        SessionsView(
            selectedSession: isSidebar ? selectedSession : nil,
            groupSessions: groupSessions,
            openChat: openChat,
            openGroup: { openSession(.group($0)) },
            history: core.deviceHistory,
            databaseIssue: core.databaseIssue,
            resetLocalHistory: {
                guard await core.resetLocalHistory() else { return false }
                groupSessions = []
                if case .group? = selectedSession { selectedSession = nil }
                groupCatalogRevision &+= 1
                return true
            },
            onlineDevices: core.onlineDevices,
            onlineDeviceIDs: core.onlineDeviceIDs,
            peerAvatars: core.peerDeviceAvatars,
            relayCandidates: core.relayCandidates,
            conversationSummaries: core.conversationSummaries,
            unreadCounts: core.unreadCounts,
            pairingModeActive: core.pairingModeActive,
            pairingRemainingSeconds: core.pairingRemainingSeconds,
            exitPairingMode: { Task { await core.exitPairingMode() } },
            refreshHistory: {
                core.refreshHistory()
                groupCatalogRevision &+= 1
            },
            connectPaired: { deviceId in
                Task { await core.connectPaired(deviceId: deviceId) }
            },
            unpairDevice: { deviceId in
                Task { await core.unpairDevice(deviceId: deviceId) }
            },
            clearSession: { deviceId in
                Task {
                    if await core.clearSession(deviceId: deviceId) {
                        closeDirectSession(deviceId)
                    }
                }
            },
            setDevicePinned: { deviceId, pinned in
                let ok = await core.setDevicePinned(deviceId: deviceId, pinned: pinned)
                if !ok {
                    showToast("无法更新置顶状态，请重试", error: true)
                }
            },
            setGroupPinned: { groupId, pinned in
                if await core.groupRequest(.init(action: "set_pinned", groupId: groupId, pinned: pinned)) != nil {
                    groupCatalogRevision &+= 1
                } else {
                    showToast("无法更新置顶状态，请重试", error: true)
                }
            },
            updateDeviceNote: { deviceId, note in
                let ok = await core.updateDeviceNote(deviceId: deviceId, note: note)
                showToast(ok ? "备注已保存" : "无法保存备注，请重试", error: !ok)
                return ok
            },
            updateBannerRelease: updater.visibleBannerRelease,
            updateInstallState: updater.installState,
            startUpdateInstall: { release in updater.startInstallation(release) },
            cancelUpdateInstall: { updater.cancelInstallation() },
            dismissUpdateInstallError: { updater.dismissInstallError() },
            openUpdateDownload: { release in updater.openDownload(release) },
            openUpdateDetails: openSettingsPage,
            dismissUpdateBanner: { version in updater.dismissBanner(for: version) }
        )
    }

    @ViewBuilder
    private func makeChatPane(for device: HistoricalDevice, showsBackButton: Bool) -> some View {
        let isOnline = device.pairingState == .available && core.onlineDeviceIDs.contains(device.id)
        let onlineInfo = core.onlinePeerInfo(for: device.id)
        let availablePaths = core.availablePaths(for: device.id)
        ChatView(
            device: device,
            isOnline: isOnline,
            onlineInfo: onlineInfo,
            availablePaths: availablePaths,
            messages: core.activeChatMessages,
            files: core.activeChatFiles,
            timeline: core.chatTimeline,
            fileTransferRates: core.fileTransferRates,
            hasMoreOlder: core.chatHasMoreOlder,
            isLoadingOlder: core.chatIsLoadingOlder,
            loadOlder: {
                Task { await core.loadOlderChatMessages() }
            },
            errorNotice: core.chatErrorNotice,
            isSwitchingTransport: core.isSwitchingTransport,
            transportNotice: core.chatTransportNotice,
            goBack: {
                core.closeChat(peerId: device.id)
                compactPage = .devices
            },
            onOpenChat: {},
            onCloseChat: {},
            sendMessage: { text, format in
                await core.sendMessage(to: device.id, text: text, format: format)
            },
            sendSticker: { hash in
                await core.sendSticker(to: device.id, hashHex: hash)
            },
            loadStickerPacks: {
                await core.loadStickerPacks()
            },
            importStickerPack: { path, isZip in
                await core.importStickerPack(sourcePath: path, isZip: isZip)
            },
            addStickerToPack: { hash, title in
                await core.addStickerToPack(hashHex: hash, title: title)
            },
            deleteStickerPack: { packId in
                await core.deleteStickerPack(packId: packId)
            },
            sendFiles: { urls in
                _ = await core.sendFiles(to: device.id, fileURLs: urls)
            },
            sendImages: { urls in
                _ = await core.sendImages(to: device.id, fileURLs: urls)
            },
            retryMessage: { messageId in
                Task { await core.retryMessage(peerId: device.id, messageId: messageId) }
            },
            recallMessage: { messageId in
                Task { await core.recallMessage(peerId: device.id, messageId: messageId) }
            },
            recallFile: { fileId in
                Task { await core.recallFile(peerId: device.id, fileId: fileId) }
            },
            clearHistory: {
                Task { await core.clearHistory(peerId: device.id) }
            },
            clearSession: {
                Task {
                    if await core.clearSession(deviceId: device.id) {
                        closeDirectSession(device.id)
                    }
                }
            },
            connectPaired: {
                Task { await core.connectPaired(deviceId: device.id) }
            },
            switchTransport: { path in
                await core.switchPeerTransport(deviceId: device.id, to: path)
            },
            showsBackButton: showsBackButton,
            createGroup: device.pairingState == .available && core.databaseIssue == nil
                ? { openGroupCreation(preselectedPeer: device.id) } : nil,
            onOpenChatSession: { token in
                Task { await core.openChat(peerId: device.id, sessionToken: token) }
            },
            onCloseChatSession: { token in
                core.closeChat(peerId: device.id, sessionToken: token)
            }
        )
        .id(device.id)
    }

    @ViewBuilder
    private func makeDiscoveryPane(goBack: @escaping () -> Void) -> some View {
        DiscoveryView(
            goBack: goBack,
            openManualConnect: openManualConnectPage,
            openSettings: openSettingsPage,
            openSystemPermissions: openSystemPermissions,
            pairingModeActive: core.pairingModeActive,
            pairingRemainingSeconds: core.pairingRemainingSeconds,
            discoveryStatus: core.discoveryStatus,
            awdlP2PEnabled: core.awdlP2PEnabled,
            awdlState: core.awdlState,
            candidates: core.discoveredCandidates,
            scanPlan: core.discoveryScanPlan,
            runtimeNotice: core.runtimeNotice,
            pairingConnectionInProgress: core.activePairing.phase == .handshaking,
            relayStatus: core.relayStatus,
            relayEnabled: core.appSettings.relayEnabled,
            relayPairingAvailable: core.relayPairingAvailable,
            relayPairingPeers: core.relayPairingPeers,
            deviceRelayPairingPeers: core.deviceRelayPairingCandidates,
            deviceRelayLabel: { core.deviceRelayLabel(via: $0) },
            localPrefix: core.localDeviceIDPrefix,
            enterPairingMode: { Task { await core.enterPairingMode(durationSeconds: 180) } },
            exitPairingMode: { Task { await core.exitPairingMode() } },
            refreshScanPlan: { core.refreshDiscoveryScanPlan() },
            onSelectCandidate: { candidate in
                Task { await core.connectToCandidate(candidate) }
            },
            onSelectRelayPeer: { prefix in
                Task { await core.connectPairingViaRelay(prefix: prefix) }
            },
            onSelectDeviceRelayPeer: { candidate in
                Task { await core.connectPairingViaDeviceRelay(candidate) }
            }
        )
    }

    @ViewBuilder
    private func makeManualConnectPane(goBack: @escaping () -> Void) -> some View {
        ManualConnectView(
            goBack: goBack,
            openDiscovery: openDiscoveryPage,
            pairingModeActive: core.pairingModeActive,
            pairingRemainingSeconds: core.pairingRemainingSeconds,
            runtimeNotice: core.runtimeNotice,
            enterPairingMode: { Task { await core.enterPairingMode(durationSeconds: 180) } },
            connectPairing: { endpoint in
                await core.connectPairing(endpoint: endpoint)
            }
        )
    }

    @ViewBuilder
    private func makeSettingsPane(goBack: @escaping () -> Void) -> some View {
        SettingsView(
            core: core,
            goBack: goBack,
            networkInfo: core.networkInfo,
            hostname: core.hostname,
            deviceName: core.deviceName,
            listenPort: core.listenPort,
            localIdentity: core.localIdentity,
            appSettings: core.appSettings,
            effectiveDownloadDir: core.effectiveDownloadDirectoryURL.path,
            downloadDirectoryNotice: core.downloadDirectoryNotice,
            logFileURL: core.logFileURL,
            loginItemStatus: core.loginItemStatus,
            openSystemPermissions: openSystemPermissions,
            refreshNetwork: core.refreshNetwork,
            refreshIdentity: { core.refreshIdentity() },
            refreshSettings: { Task { await core.refreshSettings() } },
            saveSettings: { updated in
                let ok = await core.saveSettings(updated)
                showToast(ok ? "已保存" : "保存失败，请重试", error: !ok)
                return ok
            },
            awdlP2PEnabled: core.awdlP2PEnabled,
            awdlState: core.awdlState,
            setAwdlP2PEnabled: { enabled in core.setAwdlP2PEnabled(enabled) },
            isSavingDeviceRelaySettings: core.isSavingDeviceRelaySettings,
            setDeviceRelayEnabled: { enabled in
                Task {
                    let ok = await core.saveDeviceRelaySettings(enabled: enabled)
                    showToast(ok ? "已保存" : "无法保存设备中继设置，请重试", error: !ok)
                }
            },
            relayStatus: core.relayStatus,
            relayTestOutcome: core.relayTestOutcome,
            isTestingRelay: core.isTestingRelay,
            saveRelaySettings: { enabled, url in
                let ok = await core.saveRelaySettings(enabled: enabled, url: url)
                showToast(ok ? "已保存" : "保存失败，请重试", error: !ok)
                return ok
            },
            testRelayConnection: { url in
                Task { _ = await core.testRelayConnection(url: url) }
            },
            setLaunchAtLogin: { enabled in Task { await core.setLaunchAtLogin(enabled) } },
            setCustomDownloadDirectory: { url in Task { await core.setCustomDownloadDirectory(url) } },
            appVersion: updater.currentVersion,
            updateState: updater.state,
            updateInstallState: updater.installState,
            checkForUpdates: { updater.checkForUpdatesManually() },
            startUpdateInstall: { release in updater.startInstallation(release) },
            cancelUpdateInstall: { updater.cancelInstallation() },
            dismissUpdateInstallError: { updater.dismissInstallError() },
            openReleasePage: { url in updater.openReleasePage(url) },
            openUpdateDownload: { release in updater.openDownload(release) }
        )
    }

    @ViewBuilder
    private var desktopEmptyChatPane: some View {
        VStack(spacing: 14) {
            Image(systemName: "bubble.left.and.bubble.right")
                .font(.system(size: 36, weight: .light))
                .foregroundColor(.secondary.opacity(0.6))
            Text("选择一个会话开始聊天")
                .font(.headline)
                .foregroundColor(.primary)
            Text("在左侧列表中选择单聊或群聊，也可以配对新设备建立会话。")
                .font(.callout)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 300)
            Button {
                openDiscoveryPage()
            } label: {
                Label("配对新设备", systemImage: "link")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    /// 配对确认与文件接收确认以浮层形式覆盖在主窗口之上，并带半透明蒙版阻挡底层交互。
    @ViewBuilder
    private var modalOverlay: some View {
        if core.activePairing.phase != .idle {
            modalBackdrop {
                PairingConfirmationSheet(
                    state: core.activePairing,
                    confirm: { Task { _ = await core.confirmActivePairing() } },
                    reject: { Task { _ = await core.rejectActivePairing() } },
                    close: { Task { await core.clearActivePairing() } }
                )
            }
        } else if let offer = core.pendingFileOffers.first {
            modalBackdrop {
                IncomingFileOfferSheet(
                    offer: offer,
                    defaultDirectory: core.effectiveDownloadDirectoryURL,
                    accept: { chosenDir in
                        Task { _ = await core.acceptFileOffer(requestId: offer.requestId, saveDirectory: chosenDir) }
                    },
                    reject: {
                        Task { _ = await core.rejectFileOffer(requestId: offer.requestId) }
                    }
                )
            }
        }
    }

    private func modalBackdrop<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        let panel = content()
        return ZStack {
            Color.black.opacity(0.35)
                .ignoresSafeArea()
                .onTapGesture {}
            GeometryReader { geo in
                ScrollView {
                    VStack {
                        Spacer(minLength: 0)
                        panel
                            .padding(.horizontal, 24)
                            .padding(.vertical, 24)
                            .frame(maxWidth: 620)
                        Spacer(minLength: 0)
                    }
                    // 最小高度放在居中容器上，避免把面板卡片本身拉满窗口造成大片空白。
                    .frame(maxWidth: .infinity, minHeight: geo.size.height)
                }
                .scrollIndicators(.never)
            }
        }
    }

    @ViewBuilder
    private var windowStatusBar: some View {
        let protocolText = core.status.map {
            "协议 \($0.protocolMajor).\($0.protocolMinor) · \(core.listenPort > 0 ? "TLS 1.3 就绪" : "准备安全运行时")"
        } ?? "正在检查核心状态…"
        HStack(spacing: 12) {
            if let notice = core.runtimeNotice?.trimmingCharacters(in: .whitespacesAndNewlines),
               !notice.isEmpty {
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color.accentColor.opacity(0.75))
                        .frame(width: 6, height: 6)
                    Text(notice)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .help(notice)
            } else {
                Spacer(minLength: 0)
            }

            Text(protocolText)
                .font(.system(size: 11))
                .foregroundColor(.secondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
        .padding(.horizontal, 12)
        .frame(height: 24)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    var body: some View {
        let showsDesktopSidebar = layoutMode == .desktop && desktopDetail == .chat
        let catalogKey = groupCatalogKey
        VStack(spacing: 0) {
            windowTopBar
            Divider()

            ConversationWorkspace(showsSidebar: showsDesktopSidebar) {
                makeSessionsPane(isSidebar: true)
            } detail: {
                Group {
                    switch activeDetailPane {
                    case .devices:
                        makeSessionsPane(isSidebar: false)
                    case .chat(let device):
                        makeChatPane(for: device, showsBackButton: layoutMode == .compact)
                    case .groupChat(let id):
                        GroupChatView(
                            core: core,
                            groupId: id,
                            summary: groupSessions.first { $0.id == id },
                            goBack: layoutMode == .compact ? { compactPage = .devices } : nil,
                            onDissolved: {
                                closeDissolvedGroup(id)
                                groupCatalogRevision &+= 1
                            },
                            onGroupChanged: { groupCatalogRevision &+= 1 }
                        )
                        .id(id)
                    case .emptyChat:
                        desktopEmptyChatPane
                    case .discovery:
                        makeDiscoveryPane(goBack: {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if layoutMode == .desktop {
                                    desktopDetail = .chat
                                } else {
                                    compactPage = .devices
                                }
                            }
                        })
                    case .manualConnect:
                        makeManualConnectPane(goBack: {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if layoutMode == .desktop {
                                    desktopDetail = .discovery
                                } else {
                                    compactPage = .discovery
                                }
                            }
                        })
                    case .settings:
                        makeSettingsPane(goBack: {
                            withAnimation(.easeInOut(duration: 0.22)) {
                                if layoutMode == .desktop {
                                    desktopDetail = .chat
                                } else {
                                    compactPage = .devices
                                }
                            }
                        })
                    }
                }
            }
            .animation(.easeInOut(duration: 0.24), value: layoutMode)
            .animation(.easeInOut(duration: 0.22), value: desktopDetail)

            Divider()
            windowStatusBar
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .overlay { modalOverlay }
        .sheet(item: $groupCreation) { entry in
            GroupMemberSheet(core: core, mode: .create(preselectedPeer: entry.preselectedPeer)) { response in
                if let id = response.id {
                    groupCatalogRevision &+= 1
                    openSession(.group(id))
                }
            }
        }
        .task(id: catalogKey) {
            if core.databaseIssue != nil {
                groupSessions = []
            } else if catalogKey.available,
                      let groups = await core.groupRequest(.init(action: "list"))?.groups,
                      !Task.isCancelled, catalogKey == groupCatalogKey, groups != groupSessions {
                if case .group(let id) = selectedSession,
                   groupSessions.contains(where: { $0.id == id }),
                   !groups.contains(where: { $0.id == id }) {
                    closeDissolvedGroup(id)
                }
                groupSessions = groups
            }
        }
        .overlay(alignment: .bottom) {
            if let toast {
                Text(toast.text)
                    .font(.caption)
                    .foregroundColor(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(toast.isError ? Color.red.opacity(0.92) : Color.black.opacity(0.82))
                    .clipShape(Capsule())
                    .padding(.bottom, 36)
                    .transition(.opacity)
            }
        }
        .onChange(of: core.activePairing.phase) { phase in
            // 双方确认完成后自动关闭配对确认面板并回到会话主视图。
            guard phase == .completed else { return }
            if layoutMode == .desktop {
                desktopDetail = .chat
            } else {
                compactPage = .devices
            }
            Task { await core.clearActivePairing() }
        }
        .onChange(of: core.notificationTargetPeerId) { targetPeerId in
            guard let targetPeerId else { return }
            core.clearNotificationTargetPeerId()
            if case .loaded(let devices) = core.deviceHistory,
               let target = devices.first(where: { $0.id == targetPeerId }) {
                openChat(for: target)
            }
        }
        .onChange(of: updater.openSettingsSignal) { _ in
            withAnimation(.easeInOut(duration: 0.22)) {
                if layoutMode == .desktop {
                    desktopDetail = .settings
                } else {
                    compactPage = .settings
                }
            }
        }
    }
}

@MainActor
private struct GroupMemberSheet: View {
    enum Mode {
        case create(preselectedPeer: String?)
        case add(groupId: String, roster: [String: String], slots: Int)
    }

    private struct CandidateLoadKey: Equatable {
        let onlineIDs: Set<String>
        let retry: Int
    }

    @Environment(\.dismiss) private var dismiss
    @ObservedObject var core: CoreBridge
    let mode: Mode
    let onSuccess: (GroupChatResponse) -> Void
    @State private var candidates: [GroupChatResponse.Candidate]?
    @State private var groupName = ""
    @State private var selectedMembers: Set<String> = []
    @State private var didPreselect = false
    @State private var loading = true
    @State private var retry = 0
    @State private var submitting = false
    @State private var submissionError: String?

    private var isCreating: Bool {
        if case .create = mode { return true }
        return false
    }

    private var limit: Int {
        if case .add(_, _, let slots) = mode { return slots }
        return 11
    }

    private var trimmedName: String { groupName.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var canSubmit: Bool {
        !submitting && !loading && candidates != nil && (!isCreating || !trimmedName.isEmpty)
            && !selectedMembers.isEmpty && selectedMembers.count <= limit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(isCreating ? "新建群聊" : "添加成员").font(.headline)
            if isCreating {
                TextField("群名称", text: $groupName)
                    .textFieldStyle(.roundedBorder)
                    .disabled(submitting)
            }
            Text(isCreating
                 ? "从已配对会话中选择 1–11 个设备。已验证兼容的离线设备可选。"
                 : "最多还可添加 \(limit) 个设备。已验证兼容的离线设备上线后自动加入。")
                .font(.caption)
                .foregroundStyle(.secondary)
            if loading && candidates == nil {
                ProgressView().controlSize(.small)
            } else if let candidates {
                if case .create(let preselectedPeer?) = mode,
                   !candidates.contains(where: { $0.id == preselectedPeer && unavailableReason(for: $0) == nil }) {
                    Text("当前设备不可加入群聊，请选择其他会话。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if candidates.isEmpty {
                    Text("暂无设备会话。")
                        .foregroundStyle(.secondary)
                } else {
                    ThinScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(candidates) { candidate in
                                memberRow(candidate)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 170)
                    .disabled(submitting)
                }
            } else {
                Text("无法读取设备会话。").font(.caption).foregroundStyle(.red)
                Button("重试") { retry &+= 1 }
            }
            if let submissionError {
                Text(submissionError).font(.caption).foregroundStyle(.red)
            }
            HStack {
                if candidates?.isEmpty == false {
                    Text("已选 \(selectedMembers.count)/\(limit)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(submitting)
                Button(isCreating ? "创建" : "添加", action: submit)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
            }
        }
        .padding(20)
        .frame(width: 320)
        .interactiveDismissDisabled(submitting)
        .task(id: CandidateLoadKey(onlineIDs: core.onlineDeviceIDs, retry: retry)) {
            await loadCandidates()
        }
    }

    private func unavailableReason(for candidate: GroupChatResponse.Candidate) -> String? {
        if case .add(_, let roster, _) = mode {
            if let state = roster[candidate.id] {
                return state == "active" ? "已是群成员" : "已离开的成员不可再次加入"
            }
            return candidate.unavailableReason ?? candidate.addUnavailableReason
        }
        return candidate.unavailableReason
    }

    private func memberRow(_ candidate: GroupChatResponse.Candidate) -> some View {
        let id = candidate.id
        let reason = unavailableReason(for: candidate)
        return Toggle(isOn: Binding(get: { selectedMembers.contains(id) }, set: { selected in
            if selected {
                guard reason == nil, selectedMembers.count < limit else { return }
                selectedMembers.insert(id)
            } else {
                selectedMembers.remove(id)
            }
        })) {
            HStack(spacing: 8) {
                DeviceAvatarIcon(avatar: core.peerDeviceAvatars[id], size: 24)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(candidate.name)
                    if let reason {
                        Text(reason).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .disabled(reason != nil || (selectedMembers.count >= limit && !selectedMembers.contains(id)))
    }

    private func loadCandidates() async {
        loading = true
        let result = await core.groupRequest(.init(action: "list"))
        guard !Task.isCancelled else { return }
        loading = false
        candidates = result?.candidates
        guard let choices = candidates else { return }
        selectedMembers.formIntersection(choices.lazy.filter { unavailableReason(for: $0) == nil }.map(\.id))
        if !didPreselect, selectedMembers.count < limit, case .create(let id?) = mode,
           choices.contains(where: { $0.id == id && unavailableReason(for: $0) == nil }) {
            selectedMembers.insert(id)
            didPreselect = true
        }
    }

    private func submit() {
        guard canSubmit else { return }
        submitting = true
        submissionError = nil
        let members = selectedMembers.sorted()
        let request: GroupChatRequest
        switch mode {
        case .create:
            request = .init(action: "create", name: trimmedName, members: members)
        case .add(let id, _, _):
            request = .init(action: "add_members", groupId: id, members: members)
        }
        Task {
            guard let response = await core.groupRequest(request), !isCreating || response.id != nil else {
                submitting = false
                submissionError = isCreating ? "无法创建群聊，请检查群名称和所选会话后重试。"
                    : "无法添加成员，请检查群状态和所选会话后重试。"
                return
            }
            onSuccess(response)
            dismiss()
        }
    }
}

@MainActor
private struct GroupChatView: View {
    private struct AddMembersEntry: Identifiable {
        let id = UUID()
        let roster: [String: String]
        let slots: Int
    }

    let core: CoreBridge
    let groupId: String
    let summary: GroupChatResponse.Group?
    let goBack: (() -> Void)?
    let onDissolved: () -> Void
    let onGroupChanged: () -> Void
    @State private var timeline: GroupChatResponse?
    @State private var draft = ChatComposerDraft()
    @State private var error: String?
    @State private var busy = false
    @State private var confirmingExit = false
    @State private var successor: String?
    @State private var readThrough: Int64?
    @State private var refreshRevision = 0
    @State private var timelineUnavailable = false
    @State private var backfilled = 0
    @State private var backfillTarget: String?
    @State private var showingGroupInfo = false
    @State private var addMembersEntry: AddMembersEntry?
    @State private var groupNameDraft: String?

    private var groupStatus: String? { timeline?.status ?? summary?.status }
    private var isActive: Bool { groupStatus == "active" }
    private var memberSlotsAvailable: Int? { isActive && isOwner ? timeline?.memberSlotsAvailable : nil }

    private var eligibleSuccessors: [GroupChatResponse.Member] {
        (timeline?.members ?? []).filter { $0.state == "active" && $0.joined == true && $0.id != timeline?.localId }
            .sorted {
                let rank: (GroupChatResponse.Member) -> Int = { ($0.online == true ? 2 : 0) + ($0.paired == true ? 1 : 0) }
                return rank($0) == rank($1) ? $0.id < $1.id : rank($0) > rank($1)
            }
    }

    private var isOwner: Bool {
        guard let id = timeline?.localId else { return false }
        return timeline?.ownerId == id
    }

    var body: some View {
        VStack(spacing: 0) {
            groupHistory
                .padding(16)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            if isActive {
                Divider()
                ChatComposer(
                    draft: $draft,
                    markdownSupported: true,
                    sendMessage: { text, format in
                        guard let body = format.outgoingBody(text) else { return nil }
                        return await sendGroupRequest(.init(action: "send", groupId: groupId, text: body, markdown: format == .markdown))?.id
                    },
                    sendSticker: { hash in
                        await sendGroupRequest(.init(action: "sticker", groupId: groupId, hash: hash))?.id
                    },
                    loadStickerPacks: { await core.loadStickerPacks() },
                    importStickerPack: { path, isZip in await core.importStickerPack(sourcePath: path, isZip: isZip) },
                    deleteStickerPack: { id in await core.deleteStickerPack(packId: id) },
                    sendFiles: { await shareAttachments($0, image: false) },
                    sendImages: { await shareAttachments($0, image: true) }
                )
                .disabled(busy)
            }
        }
        .disabled(showingGroupInfo)
        .allowsHitTesting(!showingGroupInfo)
        .accessibilityHidden(showingGroupInfo)
        .overlay {
            if showingGroupInfo {
                GeometryReader { geometry in
                    groupInfoPanel
                        .frame(width: min(340, geometry.size.width))
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .trailing)
                }
                .background(.black.opacity(0.08))
            }
        }
        .task(id: refreshRevision) {
            while !Task.isCancelled {
                await refresh()
                do { try await Task.sleep(for: .seconds(2)) } catch { break }
            }
        }
        .sheet(isPresented: $confirmingExit) { exitSheet }
        .sheet(item: $addMembersEntry) { entry in
            GroupMemberSheet(core: core, mode: .add(groupId: groupId, roster: entry.roster, slots: entry.slots)) { _ in
                refreshRevision &+= 1
                onGroupChanged()
            }
        }
    }

    private var groupHistory: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                if let goBack {
                    Button(action: goBack) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 16, weight: .semibold))
                            .frame(width: 32, height: 32)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("返回会话列表")
                    .accessibilityLabel("返回会话列表")
                }
                Text(timeline?.name ?? summary?.name ?? "群聊")
                    .font(.system(size: 17, weight: .bold))
                    .lineLimit(1)
                Spacer()
                if timeline != nil {
                    Button {
                        NSApp.keyWindow?.makeFirstResponder(nil)
                        showingGroupInfo = true
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 16, weight: .semibold))
                            .frame(width: 32, height: 32)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("群信息")
                    .accessibilityLabel("群信息")
                }
            }
            Divider()
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
            } else if timelineUnavailable {
                Text("无法读取群聊，正在重试…").font(.caption).foregroundStyle(.secondary)
            }
            if timeline?.controlPending == true {
                Text("群聊变更已保存在本机，等待送达。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            ScrollViewReader { proxy in
                if backfilled > 0 {
                    Button("补收了 \(backfilled) 条分区消息 · 查看历史") {
                        if let target = backfillTarget ?? timeline?.events?.first(where: { !isSystemNotice($0) })?.id {
                            proxy.scrollTo(target, anchor: .top)
                        }
                        backfilled = 0
                    }.font(.caption)
                }
                ThinScrollView {
                    LazyVStack(alignment: .leading, spacing: 20) {
                        ForEach(timeline?.events ?? []) { event in
                            eventRow(event).id(event.id)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
                .onChange(of: timeline?.events?.last?.id) { id in
                    if let id { proxy.scrollTo(id, anchor: .bottom) }
                }
            }
            .modifier(ChatTimelineFileDrop(isEnabled: isActive && !busy, sendFiles: { await shareAttachments($0, image: false) }))
            if !isActive {
                if groupStatus != nil {
                    Text("已离开群聊，历史记录只读。")
                        .font(.caption).foregroundStyle(.secondary)
                } else if !timelineUnavailable {
                    ProgressView().controlSize(.small)
                }
            }
        }
    }

    private var groupInfoPanel: some View {
        let members = timeline?.members ?? []
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("群信息").font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Button { groupNameDraft = nil; showingGroupInfo = false } label: {
                    Image(systemName: "xmark")
                        .frame(width: 28, height: 28)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("关闭群信息")
                .accessibilityLabel("关闭群信息")
                .keyboardShortcut(.cancelAction)
            }
            .padding(16)
            Divider()
            ThinScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(spacing: 10) {
                        DefaultConversationAvatar(isGroup: true, size: 40)
                            .accessibilityHidden(true)
                        Text(timeline?.name ?? summary?.name ?? "群聊").font(.title3.bold())
                        Spacer()
                        if isOwner && isActive && groupNameDraft == nil {
                            Button {
                                error = nil
                                groupNameDraft = timeline?.name ?? summary?.name ?? ""
                            } label: {
                                Image(systemName: "pencil").frame(width: 28, height: 28).contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .help("编辑群名称")
                            .accessibilityLabel("编辑群名称")
                            .disabled(busy)
                        }
                    }
                    if isOwner && isActive, let draftName = groupNameDraft {
                        let name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                        let valid = !name.isEmpty && name.utf8.count <= 128
                        VStack(alignment: .leading, spacing: 6) {
                            TextField("群名称", text: Binding(get: { groupNameDraft ?? "" }, set: { groupNameDraft = $0 }))
                                .textFieldStyle(.roundedBorder)
                                .onSubmit { if valid { renameGroup(name) } }
                            if name.utf8.count > 128 {
                                Text("群名称不能超过 128 字节").font(.caption).foregroundStyle(.red)
                            }
                            HStack {
                                Spacer()
                                Button("取消") { groupNameDraft = nil; error = nil }
                                Button("保存") { renameGroup(name) }.buttonStyle(.borderedProminent).disabled(!valid)
                            }
                        }
                        .disabled(busy)
                    }
                    Divider()
                    HStack {
                        Text("群成员").font(.headline).accessibilityAddTraits(.isHeader)
                        Text("\(members.count)").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        if let slots = memberSlotsAvailable {
                            Button {
                                let roster = Dictionary(uniqueKeysWithValues: members.lazy.map { ($0.id, $0.state ?? "active") })
                                addMembersEntry = AddMembersEntry(roster: roster, slots: slots)
                            } label: {
                                Image(systemName: "plus").frame(width: 28, height: 28).contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("添加成员")
                            .help(slots == 0 ? "群聊已达到成员上限" : "添加成员")
                            .disabled(busy || slots == 0)
                        }
                    }
                    VStack(spacing: 2) {
                        ForEach(members) { member in
                            let isLocal = member.id == timeline?.localId
                            GroupInfoMemberRow(member: member, isLocal: isLocal,
                                               isOwner: member.id == timeline?.ownerId,
                                               avatar: isLocal ? core.localDeviceAvatar : core.peerDeviceAvatars[member.id])
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
            }
            if isActive, timeline?.localId != nil {
                Divider()
                Button("退出群聊", role: .destructive) {
                    error = nil
                    successor = nil
                    confirmingExit = true
                }
                .foregroundStyle(.red)
                .disabled(busy)
                .padding(16)
            }
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
                    .padding([.horizontal, .bottom], 16)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Color(nsColor: .windowBackgroundColor))
        .overlay(alignment: .leading) {
            Rectangle().fill(Color(nsColor: .separatorColor))
                .frame(width: 1)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
    }

    private func isSystemNotice(_ event: GroupChatResponse.Event) -> Bool {
        event.kind == "group_created" || event.kind == "group_members_added"
    }

    @ViewBuilder
    private func eventRow(_ event: GroupChatResponse.Event) -> some View {
        if isSystemNotice(event) {
            Text(event.payload?.text ?? (event.kind == "group_created" ? "群聊已创建" : "有新成员加入群聊"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Color.secondary.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                .frame(maxWidth: .infinity)
        } else {
            GroupMessageRow(
                event: event, localId: timeline?.localId,
                senderName: timeline?.members?.first { $0.id == event.senderId }?.name,
                canDownload: groupStatus == "active", downloadDisabled: busy,
                peerAvatars: core.peerDeviceAvatars,
                onOpenImage: { assetId in openGroupImageViewer(initialId: assetId) },
                onDownload: { fileId in
                    Task {
                        _ = await sendGroupRequest(.init(action: "download", groupId: groupId, fileId: fileId,
                                                        destination: core.effectiveDownloadDirectoryURL.path))
                    }
                }
            )
        }
    }

    private func openGroupImageViewer(initialId: String) {
        let items: [ImageViewerItem] = (timeline?.events ?? []).compactMap { ev in
            guard ev.kind == "image",
                  let asset = ev.asset,
                  asset.state == "available",
                  let path = asset.localPath,
                  !path.isEmpty
            else { return nil }
            return ImageViewerItem(
                id: asset.id,
                fileName: ev.payload?.name ?? "图片",
                localPath: path,
                totalBytes: UInt64(max(0, asset.size)),
                createdAtMs: ev.createdAt ?? 0
            )
        }
        guard items.contains(where: { $0.id == initialId }) else { return }
        ImageViewerWindowController.shared.open(items: items, initialId: initialId)
    }

    private func shareAttachments(_ urls: [URL], image: Bool) async {
        guard isActive, !busy else { return }
        busy = true
        defer { busy = false }
        error = nil
        var shared = 0
        for url in urls {
            if await core.groupRequest(.init(action: "share", groupId: groupId, path: url.path, image: image)) != nil {
                shared += 1
            }
        }
        if shared > 0 { refreshRevision &+= 1 }
        if shared < urls.count { error = "有附件无法分享，请确认文件仍可访问且群聊未关闭。" }
    }

    private var exitSheet: some View {
        let candidates = isOwner ? eligibleSuccessors : []
        return VStack(alignment: .leading, spacing: 12) {
            Text("退出群聊").font(.headline)
            if !isActive {
                Text("群聊状态已变更，无法继续退出操作。")
            } else if isOwner {
                Text("群聊只能有一位群主。退出前请选择转移或解散。若对方离线，变更会留在本机，重连后再送达。")
                if !candidates.isEmpty {
                    Picker("继任群主", selection: $successor) {
                        Text("请选择成员").tag(nil as String?)
                        ForEach(candidates) { candidate in
                            Text("\(candidate.name) · \(candidate.id.prefix(12))").tag(Optional(candidate.id))
                        }
                    }
                    .disabled(busy)
                    Button("转移群主并退出") { confirmExit("transfer", successor: successor) }
                        .buttonStyle(.borderedProminent)
                        .disabled(busy || !candidates.contains { $0.id == successor })
                }
                Text("解散后无法恢复，群聊将从所有成员的会话列表移除，本地历史不会删除。")
                    .foregroundStyle(.secondary)
                Button("解散群聊", role: .destructive) { confirmExit("dissolve") }.disabled(busy)
            } else {
                Text("退出后将停止发送和接收消息。历史记录仍可查看。")
                Button("确认退出", role: .destructive) { confirmExit("leave") }.disabled(busy)
            }
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
            }
            Button("取消", role: .cancel) { confirmingExit = false }
                .keyboardShortcut(.cancelAction)
                .disabled(busy)
        }
        .padding(20)
        .frame(width: 320)
        .interactiveDismissDisabled(busy)
    }

    private func renameGroup(_ name: String) {
        Task {
            if await sendGroupRequest(.init(action: "rename", groupId: groupId, name: name)) != nil {
                groupNameDraft = nil
                onGroupChanged()
            }
        }
    }

    private func confirmExit(_ action: String, successor: String? = nil) {
        Task {
            if await sendGroupRequest(.init(action: action, groupId: groupId, successorId: successor)) != nil {
                confirmingExit = false
                showingGroupInfo = false
            }
        }
    }

    private func sendGroupRequest(_ request: GroupChatRequest) async -> GroupChatResponse? {
        guard isActive, !busy else { return nil }
        busy = true
        defer { busy = false }
        error = nil
        guard let result = await core.groupRequest(request) else {
            error = "操作失败，请检查群状态、成员和网络连接。"
            return nil
        }
        if request.action == "dissolve" {
            onDissolved()
        } else {
            refreshRevision &+= 1
        }
        return result
    }

    private func refresh() async {
        let result = await core.groupRequest(.init(action: "timeline", groupId: groupId))
        guard !Task.isCancelled else { return }
        guard let details = result else {
            timelineUnavailable = timeline == nil
            return
        }
        if details.status == "dissolved" {
            onDissolved()
            return
        }
        timelineUnavailable = false
        timeline = details
        if let count = details.backfilled, count > 0 {
            backfilled = count
            backfillTarget = details.backfillTarget
        }
        if core.isChatWindowActive, !showingGroupInfo, let latest = details.latest,
           readThrough != latest || details.readPending == true || (details.backfilled ?? 0) > 0 {
            let request = GroupChatRequest(action: "read", groupId: groupId, through: latest,
                                           seen: details.readPendingIds ?? [])
            if await core.groupRequest(request) != nil, !Task.isCancelled {
                readThrough = latest
            }
        }
    }
}

private enum ChatTimestamp {
    private static let today = formatter("HH:mm:ss")
    private static let historical = formatter("yyyy-MM-dd HH:mm:ss")

    private static func formatter(_ format: String) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.dateFormat = format
        return formatter
    }

    static func format(_ milliseconds: Int64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(milliseconds) / 1000.0)
        return (Calendar.current.isDateInToday(date) ? today : historical).string(from: date)
    }
}

struct GroupMessageHeader: View {
    let sender: String?
    let timestamp: Int64?
    let showsTimestamp: Bool

    var body: some View {
        HStack(spacing: 6) {
            if let sender {
                Text(sender)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            if let timestamp {
                Text(ChatTimestamp.format(timestamp)).fixedSize()
                    .opacity(showsTimestamp ? 1 : 0)
            }
        }
        .font(.caption2).foregroundStyle(.secondary)
    }
}

struct GroupMessageRow: View {
    let event: GroupChatResponse.Event
    let localId: String?
    let senderName: String?
    let canDownload: Bool
    let downloadDisabled: Bool
    var peerAvatars: [String: DeviceAvatarImage] = [:]
    var onOpenImage: ((String) -> Void)? = nil
    let onDownload: (String) -> Void

    @State private var hoveringBubble = false
    @State private var showsMarkdownSource = false

    var body: some View {
        if event.kind == "tombstone" {
            HStack {
                Spacer()
                Text("该消息已撤回")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color(nsColor: .separatorColor).opacity(0.18))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                Spacer()
            }
        } else {
            let isOutgoing = event.senderId == localId
            VStack(alignment: isOutgoing ? .trailing : .leading, spacing: 4) {
                GroupMessageHeader(
                    sender: isOutgoing ? nil : (senderName ?? String(event.senderId.prefix(12))),
                    timestamp: event.createdAt,
                    showsTimestamp: hoveringBubble
                )
                bubbleContent(isOutgoing: isOutgoing)
                if isOutgoing, let members = event.readMembers, !members.isEmpty {
                    GroupReadReceipt(members: members, peerAvatars: peerAvatars)
                }
            }
            .frame(maxWidth: .infinity, alignment: isOutgoing ? .trailing : .leading)
        }
    }

    @ViewBuilder
    private func bubbleContent(isOutgoing: Bool) -> some View {
        if let payload = event.payload, event.kind == "file" {
            fileBubbleRow(payload: payload, isOutgoing: isOutgoing)
        } else if let payload = event.payload, event.kind == "image" {
            imageBubbleRow(payload: payload, isOutgoing: isOutgoing)
        } else if let payload = event.payload, event.kind == "sticker" {
            stickerBubbleRow(payload: payload, isOutgoing: isOutgoing)
        } else {
            let isMarkdown = event.kind == "markdown"
            let canPreview = isMarkdown && event.markdown?.isEmpty == false
            let displayMode: ChatMarkdownDisplayMode = showsMarkdownSource ? .source : .preview
            ChatTextBubbleLine(
                text: text,
                markdown: event.markdown,
                isMarkdown: isMarkdown,
                displayMode: displayMode,
                onToggleDisplay: canPreview ? { showsMarkdownSource.toggle() } : nil,
                isOutgoing: isOutgoing,
                onHover: { hoveringBubble = $0 }
            ) {
                textHoverMenu(isMarkdown: isMarkdown, canPreview: canPreview, displayMode: displayMode)
            }
        }
    }

    @ViewBuilder
    private func fileBubbleRow(payload: GroupChatResponse.Event.Payload, isOutgoing: Bool) -> some View {
        let fileName = payload.name ?? "文件"
        let size = event.asset?.size ?? payload.size ?? 0
        let state = event.asset?.state
        let localPath = (state == "available") ? event.asset?.localPath : nil
        let downloadable = canDownload && event.asset != nil && state != "available" && state != "fetching"
        let ext = FileNameDisplayFormatter.split(fileName).ext
        let extUpper = ext.isEmpty ? "" : String(ext.dropFirst().uppercased())
        let metaText: String = {
            var parts = [formatByteSize(size)]
            if !extUpper.isEmpty { parts.append(extUpper) }
            if let state, let short = shortAssetStatus(state) { parts.append(short) }
            return parts.joined(separator: " · ")
        }()
        let errorInfo = state.flatMap(assetErrorDetail)

        HStack {
            if isOutgoing { Spacer(minLength: 48) }
            HStack(alignment: .bottom, spacing: 6) {
                if isOutgoing {
                    fileHoverMenu(localPath: localPath, downloadable: downloadable, isImage: false)
                }
                FileBubbleCard(
                    fileName: fileName,
                    metaText: metaText,
                    isOutgoing: isOutgoing,
                    errorText: errorInfo?.text,
                    errorIsWarning: errorInfo?.warning ?? false
                ) {
                    if let path = localPath {
                        Button {
                            revealInFinder(path)
                        } label: {
                            Image(systemName: "folder")
                                .font(.system(size: 13.5))
                                .frame(width: 20, height: 20)
                        }
                        .buttonStyle(.plain)
                        .foregroundColor(.secondary)
                        .help("打开目录")
                        .accessibilityLabel("打开目录")
                    } else if state == "fetching" {
                        ProgressView()
                            .controlSize(.mini)
                            .frame(width: 20, height: 20)
                            .accessibilityLabel("正在下载")
                    } else if downloadable, let asset = event.asset {
                        Button {
                            onDownload(asset.id)
                        } label: {
                            Image(systemName: "arrow.down.circle")
                                .font(.system(size: 13.5))
                                .frame(width: 20, height: 20)
                        }
                        .buttonStyle(.plain)
                        .foregroundColor(.secondary)
                        .disabled(downloadDisabled)
                        .help("下载")
                        .accessibilityLabel("下载")
                    }
                }
                if !isOutgoing {
                    fileHoverMenu(localPath: localPath, downloadable: downloadable, isImage: false)
                }
            }
            .overlay(HoverTrackingView { hoveringBubble = $0 })
            if !isOutgoing { Spacer(minLength: 48) }
        }
    }

    @ViewBuilder
    private func imageBubbleRow(payload: GroupChatResponse.Event.Payload, isOutgoing: Bool) -> some View {
        let state = event.asset?.state
        let localPath = (state == "available") ? event.asset?.localPath : nil
        let downloadable = canDownload && event.asset != nil && state != "available" && state != "fetching"
        let thumbImage = payload.thumbBase64.flatMap { Data(base64Encoded: $0) }.flatMap(NSImage.init(data:))

        VStack(alignment: isOutgoing ? .trailing : .leading, spacing: 4) {
            HStack {
                if isOutgoing { Spacer(minLength: 48) }
                HStack(alignment: .bottom, spacing: 6) {
                    if isOutgoing {
                        fileHoverMenu(localPath: localPath, downloadable: downloadable, isImage: true)
                    }
                    if let path = localPath, let asset = event.asset {
                        ImageMessageBubble(localPath: path) {
                            onOpenImage?(asset.id)
                        }
                    } else if let thumbImage {
                        Button {
                            if downloadable, let asset = event.asset { onDownload(asset.id) }
                        } label: {
                            Image(nsImage: thumbImage)
                                .resizable()
                                .scaledToFit()
                                .frame(maxWidth: 220, maxHeight: 220)
                                .clipShape(RoundedRectangle(cornerRadius: 12))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 12)
                                        .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                        .disabled(!downloadable || downloadDisabled)
                        .help(downloadable ? "点击下载原图" : "")
                    } else {
                        Label("图片", systemImage: "photo")
                            .font(.caption)
                            .padding(12)
                            .background(Color(nsColor: .separatorColor).opacity(0.25))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                    if !isOutgoing {
                        fileHoverMenu(localPath: localPath, downloadable: downloadable, isImage: true)
                    }
                }
                .overlay(HoverTrackingView { hoveringBubble = $0 })
                if !isOutgoing { Spacer(minLength: 48) }
            }
            if let asset = event.asset, asset.state != "available" {
                HStack(spacing: 6) {
                    Text("\(formatByteSize(asset.size)) · \(assetStatus(asset.state))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if downloadable {
                        Button("下载原图") { onDownload(asset.id) }
                            .buttonStyle(.link)
                            .font(.caption2)
                            .disabled(downloadDisabled)
                    }
                }
                .padding(.top, 2)
            }
        }
    }

    @ViewBuilder
    private func stickerBubbleRow(payload: GroupChatResponse.Event.Payload, isOutgoing: Bool) -> some View {
        let isBuiltin = payload.packKind == "builtin"
        let title = payload.title ?? "表情"
        let thumbData = payload.thumbBase64.flatMap { Data(base64Encoded: $0) }
        let showTooltip = isOutgoing || isBuiltin
        let tooltip: String = {
            guard showTooltip else { return "" }
            if let packName = payload.packName, !packName.isEmpty {
                return "\(packName) · \(title)"
            }
            return title
        }()

        HStack(alignment: .bottom, spacing: 6) {
            StickerBubbleContent(
                originalPath: event.sticker?.originalPath,
                thumbPath: event.sticker?.thumbPath,
                thumbData: thumbData,
                mime: payload.mime,
                isBuiltin: isBuiltin,
                title: title
            )
            .help(tooltip)
        }
        .overlay(HoverTrackingView { hoveringBubble = $0 })
    }

    @ViewBuilder
    private func hoverMenuGlyph() -> some View {
        Image(systemName: "ellipsis.circle")
            .font(.system(size: 14))
            .foregroundColor(.gray)
            .frame(width: 20, height: 20)
            .contentShape(Rectangle())
            .opacity(hoveringBubble ? 1 : 0)
            .allowsHitTesting(hoveringBubble)
    }

    @ViewBuilder
    private func textHoverMenu(isMarkdown: Bool, canPreview: Bool, displayMode: ChatMarkdownDisplayMode) -> some View {
        Menu {
            if canPreview {
                Button(displayMode.toggleTitle) { showsMarkdownSource.toggle() }
            }
            Button(isMarkdown ? "复制 Markdown 源文" : "复制") {
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(text, forType: .string)
            }
        } label: {
            hoverMenuGlyph()
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .tint(.gray)
        .fixedSize()
        .opacity(hoveringBubble ? 1 : 0)
        .allowsHitTesting(hoveringBubble)
        .accessibilityLabel("消息菜单")
    }

    @ViewBuilder
    private func fileHoverMenu(localPath: String?, downloadable: Bool, isImage: Bool) -> some View {
        if localPath != nil || downloadable {
            Menu {
                if isImage, localPath != nil, let asset = event.asset {
                    Button("查看图片") { onOpenImage?(asset.id) }
                }
                if let path = localPath {
                    Button("打开目录") { revealInFinder(path) }
                    Button("复制路径") {
                        let pb = NSPasteboard.general
                        pb.clearContents()
                        pb.setString(path, forType: .string)
                    }
                }
                if isImage, let path = localPath {
                    Button("复制图片") {
                        if let img = NSImage(contentsOfFile: path) {
                            let pb = NSPasteboard.general
                            pb.clearContents()
                            pb.writeObjects([img])
                        }
                    }
                }
                if downloadable, let asset = event.asset {
                    Button(isImage ? "下载原图" : "下载") { onDownload(asset.id) }
                        .disabled(downloadDisabled)
                }
            } label: {
                hoverMenuGlyph()
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .tint(.gray)
            .fixedSize()
            .opacity(hoveringBubble ? 1 : 0)
            .allowsHitTesting(hoveringBubble)
            .accessibilityLabel("文件消息菜单")
        }
    }

    private func revealInFinder(_ path: String) {
        let url = URL(fileURLWithPath: path)
        if FileManager.default.fileExists(atPath: path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            NSWorkspace.shared.open(url.deletingLastPathComponent())
        }
    }

    private var text: String {
        if event.kind == "member_leave" { return "已退出群聊" }
        guard let payload = event.payload else { return "等待同步消息密钥" }
        return payload.text ?? payload.name ?? payload.title ?? "群消息"
    }

    private func shortAssetStatus(_ state: String) -> String? {
        switch state {
        case "available": return nil
        case "fetching": return "正在下载"
        case "source_offline": return "未下载"
        case "file_missing": return "原件已删除"
        case "file_modified": return "原件已修改"
        case "blocked_by_relay_limit": return "超中继上限"
        case "lost": return "已失效"
        default: return "不可用"
        }
    }

    private func assetErrorDetail(_ state: String) -> (text: String, warning: Bool)? {
        switch state {
        case "file_missing": return ("原件已被移走或删除", false)
        case "file_modified": return ("原件已修改，无法下载", false)
        case "blocked_by_relay_limit": return ("超过中继上限，请在局域网下载", true)
        case "lost": return ("原件已失效", false)
        case "unavailable": return ("原件不可用或已停止共享", false)
        default: return nil
        }
    }

    private func assetStatus(_ state: String) -> String {
        switch state {
        case "available": return "本机可用"
        case "fetching": return "正在下载"
        case "source_offline": return "未下载"
        case "file_missing": return "原件已被移走或删除"
        case "file_modified": return "原件已修改，无法下载"
        case "blocked_by_relay_limit": return "超过中继上限，请在局域网下载"
        case "lost": return "原件已失效"
        default: return "原件不可用或已停止共享"
        }
    }
}

struct GroupInfoMemberRow: View {
    let member: GroupChatResponse.Member
    let isLocal: Bool
    let isOwner: Bool
    var avatar: DeviceAvatarImage? = nil

    var body: some View {
        let left = member.state != "active"
        let online = !left && (isLocal || member.online == true)
        GroupRosterRow(deviceId: member.id, avatar: avatar, paired: !isLocal && member.paired == true) {
            VStack(alignment: .leading, spacing: 2) {
                Text(member.name)
                if isLocal { Text("本机").font(.caption).foregroundStyle(.secondary) }
            }
            Spacer(minLength: 0)
            if isOwner {
                Label("群主", systemImage: "crown.fill")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
                    .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
                    .fixedSize()
            }
            let status = left ? "已离开" : online ? "在线" : "离线"
            HStack(spacing: 4) {
                Circle().frame(width: 6, height: 6).accessibilityHidden(true)
                Text(status).font(.caption2)
            }
            .foregroundStyle(online ? Color(nsColor: .systemGreen) : .secondary)
            .fixedSize()
        }
    }
}

private struct GroupRosterRow<Content: View>: View {
    let deviceId: String
    let avatar: DeviceAvatarImage?
    var paired = false
    @ViewBuilder let content: () -> Content
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 8) {
            DeviceAvatarIcon(avatar: avatar, size: 30)
                .accessibilityHidden(true)
                .overlay(alignment: .bottomTrailing) {
                    if paired {
                        Image(systemName: "link")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(.white)
                            .frame(width: 14, height: 14)
                            .background(Color.accentColor, in: Circle())
                            .overlay(Circle().strokeBorder(Color(nsColor: .windowBackgroundColor)))
                            .offset(x: 2, y: 2)
                            .accessibilityLabel("已配对")
                    }
                }
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 6)
        .padding(.vertical, 5)
        .background(hovering ? Color.primary.opacity(0.06) : .clear, in: RoundedRectangle(cornerRadius: 6))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .help(paired ? "设备号：\(deviceId) · 已配对" : "设备号：\(deviceId)")
    }
}

struct GroupReadReceipt: View {
    let members: [GroupChatResponse.Event.ReadMember]
    let peerAvatars: [String: DeviceAvatarImage]
    @State private var isPresented = false
    @State private var showsRead = false

    var body: some View {
        let unreadCount = members.reduce(into: 0) { if !$1.read { $0 += 1 } }
        Button {
            showsRead = false
            isPresented = true
        } label: {
            Text(unreadCount == 0 ? "全部已读" : "\(unreadCount)人未读")
                .font(.caption)
                .foregroundStyle(unreadCount == 0 ? Color.secondary : .accentColor)
                .padding(.vertical, 2)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(unreadCount == 0)
        .help(unreadCount == 0 ? "" : "查看已读和未读成员")
        .popover(isPresented: $isPresented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 18) {
                    receiptTab("未读", count: unreadCount, read: false)
                    receiptTab("已读", count: members.count - unreadCount, read: true)
                }
                .padding(.bottom, 8)
                Divider()
                ThinScrollView {
                    let visibleMembers = members.filter { $0.read == showsRead }
                    VStack(alignment: .leading, spacing: 2) {
                        if visibleMembers.isEmpty {
                            Text("暂无成员").foregroundStyle(.secondary)
                        }
                        ForEach(visibleMembers) { member in
                            GroupRosterRow(deviceId: member.id, avatar: peerAvatars[member.id]) { Text(member.name) }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 10)
                }
                .id(showsRead)
            }
            .padding(14)
            .frame(width: 280, height: 320)
        }
    }

    private func receiptTab(_ title: String, count: Int, read: Bool) -> some View {
        let selected = showsRead == read
        return Button { showsRead = read } label: {
            Text("\(title)(\(count))")
                .font(.system(size: 13, weight: selected ? .semibold : .regular))
                .foregroundStyle(selected ? Color.accentColor : Color.primary)
                .frame(minHeight: 24)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

private func formatCountdown(_ seconds: Int) -> String {
    let clamped = max(0, seconds)
    let minutes = clamped / 60
    let secs = clamped % 60
    return String(format: "%02d:%02d", minutes, secs)
}

private func formatByteSize(_ bytes: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: max(0, bytes), countStyle: .file)
}

private func updateInstallStatusText(_ state: UpdateInstallState) -> String? {
    switch state {
    case .idle:
        return nil
    case .downloading(let received, let total):
        let percent = total > 0 ? Int((state.progressFraction * 100).rounded()) : 0
        if total > 0 {
            return "正在下载更新安装包 \(percent)%（\(formatByteSize(received)) / \(formatByteSize(total))）"
        }
        return "正在下载更新安装包…（已下载 \(formatByteSize(received))）"
    case .verifying:
        return "正在校验安装包完整性（SHA-256）与开发者签名…"
    case .installing:
        return "正在请求管理员授权并安装，如系统弹出密码框请输入本机管理员密码…"
    case .relaunching:
        return "安装完成，正在自动重新启动抛猫…"
    case .failed(let message):
        return message
    }
}

private struct SessionRowStyle: ViewModifier {
    let isGroup: Bool
    let avatar: DeviceAvatarImage?
    let selected: Bool
    let hovered: Bool
    let pinned: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8)
        let fill = selected ? Color.accentColor.opacity(0.14)
            : hovered ? Color.primary.opacity(0.075)
            : pinned ? Color.accentColor.opacity(0.08) : Color.primary.opacity(0.04)
        let stroke = selected ? Color.accentColor.opacity(0.45)
            : hovered ? Color(nsColor: .separatorColor).opacity(0.75)
            : pinned ? Color.accentColor.opacity(0.22) : Color(nsColor: .separatorColor).opacity(0.45)
        return HStack(spacing: 8) {
            Group {
                if isGroup {
                    DefaultConversationAvatar(isGroup: true, size: 30)
                } else {
                    DeviceAvatarIcon(avatar: avatar, size: 30)
                }
            }
            .accessibilityLabel(isGroup ? "群聊" : "单聊")
            content
                .frame(maxWidth: .infinity, alignment: .leading)
        }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(fill, in: shape)
            .overlay(shape.strokeBorder(stroke, lineWidth: selected ? 1 : 0.75))
            .contentShape(shape)
    }
}

private struct SessionsView: View {
    @State private var confirmingResetHistory = false
    let selectedSession: SessionID?
    let groupSessions: [GroupChatResponse.Group]
    let openChat: (HistoricalDevice) -> Void
    let openGroup: (String) -> Void
    let history: DeviceHistoryState
    let databaseIssue: DatabaseAccessIssue?
    let resetLocalHistory: () async -> Bool
    let onlineDevices: [OnlinePeerInfo]
    let onlineDeviceIDs: Set<String>
    let peerAvatars: [String: DeviceAvatarImage]
    let relayCandidates: [RelayCandidateInfo]
    let conversationSummaries: [String: DeviceConversationSummary]
    let unreadCounts: [String: Int]
    let pairingModeActive: Bool
    let pairingRemainingSeconds: Int
    let exitPairingMode: () -> Void
    let refreshHistory: () -> Void
    let connectPaired: (String) -> Void
    let unpairDevice: (String) -> Void
    let clearSession: (String) -> Void
    let setDevicePinned: (String, Bool) async -> Void
    let setGroupPinned: (String, Bool) async -> Void
    let updateDeviceNote: (String, String?) async -> Bool
    let updateBannerRelease: AppReleaseInfo?
    let updateInstallState: UpdateInstallState
    let startUpdateInstall: (AppReleaseInfo) -> Void
    let cancelUpdateInstall: () -> Void
    let dismissUpdateInstallError: () -> Void
    let openUpdateDownload: (AppReleaseInfo) -> Void
    let openUpdateDetails: () -> Void
    let dismissUpdateBanner: (String) -> Void

    @State private var editingNoteDeviceId: String?
    @State private var draftNoteText = ""
    @State private var hoveredSession: SessionID?
    @State private var confirmUnpairDevice: HistoricalDevice?
    @State private var confirmClearSessionDevice: HistoricalDevice?

    private func formattedDeviceTitle(_ device: HistoricalDevice) -> String {
        SessionListSorter.formattedTitle(device)
    }

    private func formatShortTime(_ ms: Int64) -> String {
        guard ms > 0 else { return "" }
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000.0)
        let formatter = DateFormatter()
        if Calendar.current.isDateInToday(date) {
            formatter.dateFormat = "HH:mm"
        } else {
            formatter.dateFormat = "M/d"
        }
        return formatter.string(from: date)
    }

    private func transportBadgeSpec(
        for device: HistoricalDevice,
        isOnline: Bool,
        onlineInfo: OnlinePeerInfo?,
        relayCandidateCount: Int
    ) -> (symbol: String, tint: Color, title: String, subtitle: String?) {
        if device.pairingState != .available {
            return (
                "exclamationmark.triangle",
                .orange,
                device.pairingState.displayLabel,
                "仅可只读浏览本地历史，可在右键菜单清理会话"
            )
        }
        if isOnline, let onlineInfo {
            let tint: Color = onlineInfo.transportKind.isRelay ? .orange : .green
            return (
                onlineInfo.transportKind.systemImageName,
                tint,
                "联通方式：\(onlineInfo.transportBadgeLabel)",
                "已认证在线 · 端到端加密"
            )
        }
        if relayCandidateCount > 0 {
            return (
                "network",
                .accentColor,
                "离线 · 公网中继发现 \(relayCandidateCount) 个候选地址",
                "右键可尝试重新连接"
            )
        }
        let addrText = device.displayAddress.map { "最后已知地址：\($0)" } ?? "暂无已知地址"
        return (
            "wifi.slash",
            Color(nsColor: .secondaryLabelColor),
            "离线 · \(addrText)",
            device.address != nil ? "右键可尝试重新连接" : nil
        )
    }

    @ViewBuilder
    private func sessionRow(_ device: HistoricalDevice, session: SessionListItem) -> some View {
        let isOnline = device.pairingState == .available && onlineDeviceIDs.contains(device.id)
        let onlineInfo = onlineDevices.first(where: { $0.deviceId == device.id })
        let summary = conversationSummaries[device.id]
        let unread = unreadCounts[device.id] ?? 0
        let deviceRelayCandidates = relayCandidates.filter { $0.deviceId == device.id }
        let canReconnect = device.pairingState == .available
            && !isOnline
            && (device.address != nil || !deviceRelayCandidates.isEmpty)
        let badge = transportBadgeSpec(
            for: device,
            isOnline: isOnline,
            onlineInfo: onlineInfo,
            relayCandidateCount: deviceRelayCandidates.count
        )

        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 5) {
                Circle()
                    .fill(isOnline ? Color.green : Color(nsColor: .tertiaryLabelColor))
                    .frame(width: 7, height: 7)
                    .accessibilityLabel(isOnline ? "在线" : "离线")

                if device.isPinned {
                    Image(systemName: "pin.fill")
                        .font(.system(size: 9))
                        .foregroundColor(.accentColor.opacity(0.85))
                        .accessibilityLabel("已置顶")
                }

                Text(session.title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 4)

                if session.latestTimestampMs > 0 {
                    Text(formatShortTime(session.latestTimestampMs))
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                        .fixedSize()
                }

                Image(systemName: badge.symbol)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundColor(badge.tint)
                    .frame(width: 20, height: 20)
                    .background(badge.tint.opacity(0.13))
                    .clipShape(Circle())
                    .help([badge.title, badge.subtitle].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: "\n"))
                    .accessibilityLabel(badge.title)
            }

            if editingNoteDeviceId == device.id {
                HStack(spacing: 5) {
                    TextField("输入备注（留空清除）", text: $draftNoteText)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .onExitCommand { editingNoteDeviceId = nil }
                        .onSubmit {
                            let clean = draftNoteText.trimmingCharacters(in: .whitespacesAndNewlines)
                            let id = device.id
                            Task {
                                if await updateDeviceNote(id, clean.isEmpty ? nil : clean) {
                                    editingNoteDeviceId = nil
                                }
                            }
                        }
                    Button {
                        let clean = draftNoteText.trimmingCharacters(in: .whitespacesAndNewlines)
                        let id = device.id
                        Task {
                            if await updateDeviceNote(id, clean.isEmpty ? nil : clean) {
                                editingNoteDeviceId = nil
                            }
                        }
                    } label: {
                        Image(systemName: "checkmark.circle.fill")
                    }
                    .buttonStyle(.plain)
                    .foregroundColor(.accentColor)
                    .help("保存")
                    .accessibilityLabel("保存备注")
                    Button {
                        editingNoteDeviceId = nil
                    } label: {
                        Image(systemName: "xmark.circle")
                    }
                    .buttonStyle(.plain)
                    .foregroundColor(.secondary)
                    .help("取消")
                    .accessibilityLabel("取消编辑备注")
                }
            } else {
                HStack(alignment: .center, spacing: 5) {
                    if let summary, !summary.latestPreview.isEmpty {
                        HStack(spacing: 2) {
                            Text(summary.latestIsIncoming ? "对方：" : "我：")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundColor(summary.latestIsIncoming ? .accentColor : .secondary)
                                .fixedSize()
                            Text(summary.latestPreview)
                                .font(.system(size: 11.5, weight: unread > 0 ? .medium : .regular))
                                .foregroundColor(unread > 0 ? .primary : .secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    } else if device.pairingState != .available {
                        Text(device.pairingState.displayLabel)
                            .font(.system(size: 11))
                            .foregroundColor(.orange)
                            .lineLimit(1)
                    } else {
                        Text("暂无消息")
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary.opacity(0.75))
                            .lineLimit(1)
                    }

                    Spacer(minLength: 4)

                    unreadBadge(unread)
                }
            }
        }
        .modifier(rowStyle(id: session.id, pinned: session.isPinned))
        .onHover { updateHover(session.id, hovering: $0) }
        .onTapGesture {
            if editingNoteDeviceId != device.id {
                openChat(device)
            }
        }
        .contextMenu {
            Button {
                let id = device.id
                let nextPinned = !device.isPinned
                Task { await setDevicePinned(id, nextPinned) }
            } label: {
                Label(device.isPinned ? "取消置顶" : "置顶会话", systemImage: device.isPinned ? "pin.slash" : "pin")
            }

            Button {
                draftNoteText = device.note ?? ""
                editingNoteDeviceId = device.id
            } label: {
                Label("修改备注", systemImage: "pencil")
            }

            Divider()

            if device.pairingState == .available {
                if canReconnect {
                    Button {
                        connectPaired(device.id)
                    } label: {
                        Label("重新连接", systemImage: "arrow.clockwise")
                    }
                }
                Button(role: .destructive) {
                    confirmUnpairDevice = device
                } label: {
                    Label("解除配对", systemImage: "xmark.circle")
                }
            } else {
                Button(role: .destructive) {
                    confirmClearSessionDevice = device
                } label: {
                    Label("清理会话", systemImage: "trash")
                }
            }
        }
    }

    private func rowStyle(id: SessionID, pinned: Bool) -> SessionRowStyle {
        let isGroup = if case .group = id { true } else { false }
        let avatar: DeviceAvatarImage? = if case .direct(let deviceId) = id { peerAvatars[deviceId] } else { nil }
        return SessionRowStyle(isGroup: isGroup, avatar: avatar, selected: selectedSession == id,
                               hovered: hoveredSession == id, pinned: pinned)
    }

    private func updateHover(_ id: SessionID, hovering: Bool) {
        if hovering {
            hoveredSession = id
        } else if hoveredSession == id {
            hoveredSession = nil
        }
    }

    @ViewBuilder
    private func unreadBadge(_ unread: Int) -> some View {
        if unread > 0 {
            Text(unread > 99 ? "99+" : "\(unread)")
                .font(.system(size: 10, weight: .bold))
                .foregroundColor(.white)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Color.red)
                .clipShape(Capsule())
                .accessibilityLabel("未读消息 \(unread) 条")
        }
    }

    private func groupRow(_ group: GroupChatResponse.Group, session: SessionListItem) -> some View {
        let status: String? = switch group.status {
        case "active": nil
        case "dissolved": "群聊已解散"
        default: "已离开群聊"
        }
        let preview = if group.latestPreview.isEmpty { status ?? "暂无消息" }
            else if let sender = group.latestSender { "\(sender)：\(group.latestPreview)" }
            else { group.latestPreview }
        return Button {
            openGroup(group.id)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    if session.isPinned {
                        Image(systemName: "pin.fill")
                            .font(.system(size: 9))
                            .foregroundColor(.accentColor.opacity(0.85))
                            .accessibilityLabel("已置顶")
                    }
                    Text(session.title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if session.latestTimestampMs > 0 {
                        Text(formatShortTime(session.latestTimestampMs))
                            .font(.system(size: 10.5))
                            .foregroundColor(.secondary)
                            .fixedSize()
                    }
                }
                .frame(minHeight: 20)
                HStack(spacing: 5) {
                    Text(preview)
                        .font(.system(size: 11.5, weight: group.unread > 0 ? .medium : .regular))
                        .foregroundColor(group.unread > 0 ? .primary : .secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    unreadBadge(group.unread)
                }
            }
            .modifier(rowStyle(id: session.id, pinned: session.isPinned))
        }
        .buttonStyle(.plain)
        .onHover { updateHover(session.id, hovering: $0) }
        .contextMenu {
            Button {
                Task { await setGroupPinned(group.id, !session.isPinned) }
            } label: {
                Label(session.isPinned ? "取消置顶" : "置顶会话", systemImage: session.isPinned ? "pin.slash" : "pin")
            }
        }
        .accessibilityAddTraits(selectedSession == session.id ? .isSelected : [])
    }

    var body: some View {
        let devices: [HistoricalDevice] = if case .loaded(let devices) = history { devices } else { [] }
        let sessionCount = devices.count + groupSessions.count
        return VStack(spacing: 0) {
            if pairingModeActive {
                HStack(spacing: 8) {
                    Image(systemName: "dot.radiowaves.left.and.right")
                        .font(.caption)
                        .foregroundColor(.accentColor)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("配对模式已开启")
                            .font(.caption.weight(.semibold))
                        Text("剩余 \(formatCountdown(pairingRemainingSeconds))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Spacer(minLength: 4)
                    Button("退出", action: exitPairingMode)
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(Color.accentColor.opacity(0.08))

                Divider()
            }

            HStack(spacing: 6) {
                Text("会话")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.secondary)
                if sessionCount > 0 {
                    Text("\(sessionCount)")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color(nsColor: .quaternaryLabelColor).opacity(0.3))
                        .clipShape(Capsule())
                }
                Spacer()
                Button(action: refreshHistory) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(.secondary)
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(history == .loading)
                .help("刷新会话列表")
                .accessibilityLabel("刷新")
            }
            .padding(.horizontal, 12)
            .padding(.top, 8)
            .padding(.bottom, 6)

            ThinScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    if let release = updateBannerRelease {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(alignment: .center, spacing: 8) {
                                Image(systemName: updateInstallState == .idle ? "arrow.down.circle.fill" : "arrow.triangle.2.circlepath")
                                    .font(.caption)
                                    .foregroundColor(updateInstallState.isFailed ? .orange : .accentColor)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(updateInstallState == .idle ? "发现新版本 v\(release.version)" : "抛猫更新")
                                        .font(.caption.weight(.semibold))
                                    if let statusText = updateInstallStatusText(updateInstallState) {
                                        Text(statusText)
                                            .font(.caption2)
                                            .foregroundColor(updateInstallState.isFailed ? .red : .secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                Spacer(minLength: 4)
                                if updateInstallState == .idle {
                                    Button {
                                        dismissUpdateBanner(release.version)
                                    } label: {
                                        Image(systemName: "xmark")
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .help("暂不提醒此版本")
                                }
                            }
                            HStack(spacing: 6) {
                                switch updateInstallState {
                                case .idle:
                                    if release.canAutoInstall {
                                        Button("下载并安装") { startUpdateInstall(release) }
                                            .buttonStyle(.borderedProminent)
                                            .controlSize(.mini)
                                    }
                                    Button("详情", action: openUpdateDetails)
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                case .downloading:
                                    Button("取消", action: cancelUpdateInstall)
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                case .verifying, .installing, .relaunching:
                                    EmptyView()
                                case .failed:
                                    Button("重试") { startUpdateInstall(release) }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.mini)
                                    Button("手动下载") { openUpdateDownload(release) }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    Button("忽略", action: dismissUpdateInstallError)
                                        .buttonStyle(.plain)
                                        .controlSize(.mini)
                                }
                            }
                            if case .downloading = updateInstallState {
                                ProgressView(value: updateInstallState.progressFraction)
                                    .progressViewStyle(.linear)
                                    .tint(.accentColor)
                            } else if case .verifying = updateInstallState {
                                ProgressView().controlSize(.mini)
                            } else if case .installing = updateInstallState {
                                ProgressView().controlSize(.mini)
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background((updateInstallState.isFailed ? Color.orange : Color.accentColor).opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }

                    if let databaseIssue {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "lock.trianglebadge.exclamationmark")
                                    .font(.caption)
                                    .foregroundColor(.orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("本地历史无法读取")
                                        .font(.caption.weight(.semibold))
                                    Text(databaseIssue.userMessage)
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            HStack(spacing: 6) {
                                if confirmingResetHistory {
                                    Button("取消") { confirmingResetHistory = false }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    Button("确认重置") {
                                        confirmingResetHistory = false
                                        Task { _ = await resetLocalHistory() }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.red)
                                    .controlSize(.mini)
                                } else {
                                    Button("重置本地历史…") { confirmingResetHistory = true }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                }
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.10))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }

                    switch history {
                    case .loading:
                        Text("正在读取本地设备记录…")
                            .font(.callout)
                            .foregroundColor(.secondary)
                            .padding(.vertical, 8)
                    case .failed:
                        Text("无法读取本地设备记录，请检查数据目录并重试。")
                            .font(.callout)
                            .foregroundColor(.secondary)
                            .padding(.vertical, 8)
                    case .loaded:
                        if sessionCount == 0 {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("暂无会话。")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                                Text("点击顶部的链接图标可发现并配对新设备。")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12)
                            .background(Color(nsColor: .textBackgroundColor))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.75)
                            )
                        }
                    }

                    let sessions = SessionListSorter.sort(devices: devices, groups: groupSessions, summaries: conversationSummaries)
                    let firstUnpinned = sessions.firstIndex { !$0.isPinned }
                    let dividerBefore = firstUnpinned.flatMap { $0 > 0 ? sessions[$0].id : nil }
                    LazyVStack(spacing: 7) {
                        ForEach(sessions) { session in
                            if session.id == dividerBefore {
                                Divider()
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                            }
                            switch session.conversation {
                            case .direct(let device): sessionRow(device, session: session)
                            case .group(let group): groupRow(group, session: session)
                            }
                        }
                    }
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 10)
            }
        }
        .alert(
            "解除配对",
            isPresented: Binding(
                get: { confirmUnpairDevice != nil },
                set: { if !$0 { confirmUnpairDevice = nil } }
            ),
            presenting: confirmUnpairDevice
        ) { target in
            Button("取消", role: .cancel) { confirmUnpairDevice = nil }
            Button("确认解除", role: .destructive) {
                let id = target.id
                confirmUnpairDevice = nil
                unpairDevice(id)
            }
        } message: { target in
            Text("解除与“\(formattedDeviceTitle(target))”的配对授权后将立即断开连接，但会保留本地历史消息与已接收文件。")
        }
        .alert(
            "清理会话",
            isPresented: Binding(
                get: { confirmClearSessionDevice != nil },
                set: { if !$0 { confirmClearSessionDevice = nil } }
            ),
            presenting: confirmClearSessionDevice
        ) { target in
            Button("取消", role: .cancel) { confirmClearSessionDevice = nil }
            Button("清理会话", role: .destructive) {
                let id = target.id
                confirmClearSessionDevice = nil
                clearSession(id)
            }
        } message: { target in
            Text("将删除与“\(formattedDeviceTitle(target))”的全部聊天与文件记录（磁盘文件保留），并从设备列表移除。此操作不可撤销。")
        }
    }
}

enum ChatBubbleMarkdown {
    static let inlineCodeBackgroundKey = NSAttributedString.Key("DropCatInlineCodeBackground")
    static let codeBlockBackgroundKey = NSAttributedString.Key("DropCatCodeBlockBackground")

    static func webURL(_ value: String) -> URL? {
        guard value.utf8.count <= 2048,
              !value.unicodeScalars.contains(where: {
                  CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) || $0.value == 92
              }),
              let components = URLComponents(string: value),
              let scheme = components.scheme?.lowercased(), ["http", "https"].contains(scheme),
              value.lowercased().hasPrefix(scheme + "://"),
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else { return nil }
        return components.url
    }

    private static func paragraphStyle() -> NSMutableParagraphStyle {
        let style = NSMutableParagraphStyle()
        style.lineSpacing = 4
        style.paragraphSpacing = 4
        return style
    }

    private static func tableAlignment(_ alignment: ChatMarkdownNode.TableAlignment?) -> NSTextAlignment {
        switch alignment {
        case .some(.left): return .left
        case .some(.center): return .center
        case .some(.right): return .right
        case .some(.none), .none: return .natural
        }
    }

    static func font(size: CGFloat = NSFont.systemFontSize, emphasized: Bool = false) -> NSFont {
        NSFont(name: emphasized ? "PingFangSC-Semibold" : "PingFangSC-Regular", size: size)
            ?? NSFont.systemFont(ofSize: size, weight: emphasized ? .semibold : .regular)
    }

    static func attributed(source: String, nodes: [ChatMarkdownNode]?, isOutgoing: Bool) -> NSAttributedString {
        let size = NSFont.systemFontSize
        let bodyFont = font(size: size)
        let textColor: NSColor = isOutgoing
            ? NSColor(srgbRed: 24 / 255, green: 36 / 255, blue: 55 / 255, alpha: 1)
            : .labelColor
        let base: [NSAttributedString.Key: Any] = [
            .font: bodyFont,
            .foregroundColor: textColor,
            .paragraphStyle: paragraphStyle()
        ]
        guard let nodes, !nodes.isEmpty else { return NSAttributedString(string: source, attributes: base) }
        let result = NSMutableAttributedString(string: "")
        func append(_ text: String, _ attributes: [NSAttributedString.Key: Any]) {
            result.append(NSAttributedString(string: text, attributes: attributes))
        }
        func newline(_ attributes: [NSAttributedString.Key: Any]) {
            if result.length != 0, (result.string as NSString).character(at: result.length - 1) != 10 {
                append("\n", attributes)
            }
        }
        var spacingAfterPaddedBlock = false
        func blockParagraphStyle() -> NSMutableParagraphStyle {
            let paragraph = paragraphStyle()
            if spacingAfterPaddedBlock {
                paragraph.paragraphSpacingBefore = 6
                spacingAfterPaddedBlock = false
            }
            return paragraph
        }
        func render(_ nodes: [ChatMarkdownNode], _ attributes: [NSAttributedString.Key: Any], depth: Int = 0) {
            for node in nodes {
                let children = node.children ?? []
                var style = attributes
                switch node.kind {
                case .text: append(node.text ?? "", style)
                case .lineBreak: append("\n", style)
                case .code, .codeBlock:
                    let codeFill = textColor.withAlphaComponent(isOutgoing ? 0.09 : 0.11)
                    if node.kind == .code {
                        style[Self.inlineCodeBackgroundKey] = codeFill
                        append(node.text ?? "", style)
                    } else {
                        newline(attributes)
                        let paragraph = blockParagraphStyle()
                        if result.length > 0 && paragraph.paragraphSpacingBefore < 4 {
                            paragraph.paragraphSpacingBefore = 4
                        }
                        paragraph.paragraphSpacing = 0
                        paragraph.firstLineHeadIndent = 4
                        paragraph.headIndent = 4
                        paragraph.tailIndent = -4
                        paragraph.lineBreakMode = .byCharWrapping
                        style[Self.codeBlockBackgroundKey] = codeFill
                        style[.paragraphStyle] = paragraph
                        render(children, style, depth: depth)
                        newline(attributes)
                        spacingAfterPaddedBlock = true
                    }
                case .emphasis, .strong:
                    let currentFont = style[.font] as? NSFont ?? bodyFont
                    if node.kind == .strong {
                        style[.font] = font(size: currentFont.pointSize, emphasized: true)
                    } else {
                        // PingFang SC has no italic face; keep the family and slant the glyphs.
                        style[.obliqueness] = 0.18
                    }
                    render(children, style, depth: depth)
                case .strikethrough:
                    style[.strikethroughStyle] = NSUnderlineStyle.single.rawValue
                    render(children, style, depth: depth)
                case .link:
                    if let url = node.url.flatMap(webURL) {
                        style[.link] = url
                        style[.underlineStyle] = NSUnderlineStyle.single.rawValue
                    }
                    render(children, style, depth: depth)
                case .heading, .paragraph, .quote:
                    if node.kind != .paragraph { newline(attributes) }
                    if node.kind == .heading {
                        style[.font] = font(size: size + CGFloat(max(1, 6 - (node.level ?? 1))), emphasized: true)
                        if spacingAfterPaddedBlock { style[.paragraphStyle] = blockParagraphStyle() }
                    } else if node.kind == .quote {
                        let paragraph = blockParagraphStyle()
                        paragraph.firstLineHeadIndent = CGFloat(depth + 1) * 10
                        paragraph.headIndent = paragraph.firstLineHeadIndent
                        style[.paragraphStyle] = paragraph
                        append("│ ", style)
                    } else if spacingAfterPaddedBlock {
                        style[.paragraphStyle] = blockParagraphStyle()
                    }
                    render(children, style, depth: depth)
                    newline(attributes)
                case .list:
                    newline(attributes)
                    for (index, item) in children.enumerated() {
                        let marker: String
                        if let checked = item.checked {
                            marker = checked ? "☑ " : "☐ "
                        } else {
                            marker = node.start.map { "\($0 + index). " } ?? "• "
                        }
                        let paragraph = blockParagraphStyle()
                        paragraph.firstLineHeadIndent = CGFloat(depth) * 12
                        paragraph.headIndent = CGFloat(depth + 1) * 12
                        style[.paragraphStyle] = paragraph
                        append(marker, style)
                        render(item.children ?? [], style, depth: depth + 1)
                        newline(style)
                    }
                case .table:
                    let rows = children.filter { $0.kind == .tableHead || $0.kind == .tableRow }
                    let alignments = node.alignments ?? []
                    let columnCount = max(alignments.count, rows.map { ($0.children ?? []).count }.max() ?? 0)
                    guard !rows.isEmpty, columnCount > 0 else { break }
                    newline(attributes)
                    spacingAfterPaddedBlock = false
                    let table = NSTextTable()
                    table.numberOfColumns = columnCount
                    table.collapsesBorders = true
                    table.hidesEmptyCells = false
                    table.layoutAlgorithm = .automaticLayoutAlgorithm
                    let borderColor = textColor.withAlphaComponent(isOutgoing ? 0.20 : 0.24)
                    let headerFill = textColor.withAlphaComponent(isOutgoing ? 0.06 : 0.08)
                    for (rowIndex, row) in rows.enumerated() {
                        let isHeader = row.kind == .tableHead
                        let cells = row.children ?? []
                        for colIndex in 0..<columnCount {
                            let block = NSTextTableBlock(
                                table: table,
                                startingRow: rowIndex,
                                rowSpan: 1,
                                startingColumn: colIndex,
                                columnSpan: 1
                            )
                            block.setWidth(1, type: .absoluteValueType, for: .border)
                            block.setBorderColor(borderColor)
                            block.setWidth(4, type: .absoluteValueType, for: .padding, edge: .minY)
                            block.setWidth(4, type: .absoluteValueType, for: .padding, edge: .maxY)
                            block.setWidth(8, type: .absoluteValueType, for: .padding, edge: .minX)
                            block.setWidth(8, type: .absoluteValueType, for: .padding, edge: .maxX)
                            if isHeader {
                                block.backgroundColor = headerFill
                            }
                            let paragraph = NSMutableParagraphStyle()
                            paragraph.lineSpacing = 3
                            paragraph.paragraphSpacing = 0
                            paragraph.textBlocks = [block]
                            paragraph.alignment = tableAlignment(colIndex < alignments.count ? alignments[colIndex] : nil)
                            var cellStyle = attributes
                            cellStyle[.paragraphStyle] = paragraph
                            if isHeader {
                                let currentFont = cellStyle[.font] as? NSFont ?? bodyFont
                                cellStyle[.font] = font(size: currentFont.pointSize, emphasized: true)
                            }
                            let cellNodes = colIndex < cells.count ? (cells[colIndex].children ?? []) : []
                            render(cellNodes, cellStyle, depth: depth)
                            append("\n", cellStyle)
                        }
                    }
                    spacingAfterPaddedBlock = true
                case .item, .group, .tableHead, .tableRow, .tableCell:
                    render(children, style, depth: depth)
                }
            }
        }
        render(nodes, base)
        // Drop the layout-only separator after the last block, but preserve table cell terminators.
        if result.string.hasSuffix("\n") {
            let lastParagraph = result.attribute(.paragraphStyle, at: result.length - 1, effectiveRange: nil) as? NSParagraphStyle
            if lastParagraph?.textBlocks.isEmpty ?? true {
                result.deleteCharacters(in: NSRange(location: result.length - 1, length: 1))
            }
        }
        return result.length == 0 ? NSAttributedString(string: source, attributes: base) : result
    }
}

enum ChatMarkdownDisplayMode {
    case preview, source

    var toggleTitle: String { self == .preview ? "展示原文" : "展示预览" }
}

/// 消息气泡文本：支持选中，并用自定义菜单替换系统默认右键菜单。
private struct SelectableMessageText: NSViewRepresentable {
    let text: String
    let isOutgoing: Bool
    let markdown: [ChatMarkdownNode]?
    let isMarkdown: Bool
    let displayMode: ChatMarkdownDisplayMode
    let onToggleDisplay: (() -> Void)?

    func makeNSView(context: Context) -> CopyableNSTextView {
        let view = CopyableNSTextView.makeConfigured()
        view.isEditable = false
        view.isSelectable = true
        view.isRichText = false
        view.delegate = view
        view.isAutomaticLinkDetectionEnabled = false
        view.linkTextAttributes = [.underlineStyle: NSUnderlineStyle.single.rawValue]
        view.drawsBackground = false
        view.font = ChatBubbleMarkdown.font()
        view.textContainerInset = .zero
        view.isHorizontallyResizable = false
        view.isVerticallyResizable = true
        view.setContentHuggingPriority(.required, for: .vertical)
        return view
    }

    func updateNSView(_ nsView: CopyableNSTextView, context: Context) {
        nsView.markdownSource = isMarkdown ? text : nil
        nsView.toggleDisplayTitle = onToggleDisplay == nil ? nil : displayMode.toggleTitle
        nsView.onToggleDisplay = onToggleDisplay
        let nodes = isMarkdown && displayMode == .preview ? markdown : nil
        let attributed = ChatBubbleMarkdown.attributed(source: text, nodes: nodes, isOutgoing: isOutgoing)
        if let storage = nsView.textStorage, !storage.isEqual(to: attributed) {
            let selection = nsView.selectedRange()
            let preservesSelection = storage.string == attributed.string
            storage.setAttributedString(attributed)
            if preservesSelection, NSMaxRange(selection) <= storage.length {
                nsView.setSelectedRange(selection)
            }
        }
        let targetInset = nsView.containsCodeBackground ? NSSize(width: 4, height: 3) : .zero
        if nsView.textContainerInset != targetInset {
            nsView.textContainerInset = targetInset
        }
        nsView.invalidateIntrinsicContentSize()
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: CopyableNSTextView, context: Context) -> CGSize? {
        let maxWidth: CGFloat
        if let width = proposal.width, width.isFinite {
            maxWidth = max(1, width)
        } else {
            maxWidth = 600
        }
        return nsView.measure(maxWidth: maxWidth)
    }
}

/// Offer the text all available width after measuring the menu. HStack's
/// flexible-width negotiation otherwise gives different proposals when the menu moves sides.
private struct ChatTextBubbleLayout: Layout {
    let isOutgoing: Bool
    private func measure(_ proposal: ProposedViewSize, _ subviews: Subviews) -> (text: CGSize, menu: CGSize, spacing: CGFloat) {
        let menu = subviews.dropFirst().first?.sizeThatFits(.unspecified) ?? .zero
        let spacing: CGFloat = menu.width > 0 ? 6 : 0
        let width = proposal.width.map { max(0, $0 - menu.width - spacing) }
        let text = subviews[0].sizeThatFits(ProposedViewSize(width: width, height: nil))
        return (text, menu, spacing)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let (text, menu, spacing) = measure(proposal, subviews)
        return CGSize(width: text.width + spacing + menu.width, height: max(text.height, menu.height))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let (text, menu, spacing) = measure(proposal, subviews)
        let textX = isOutgoing ? bounds.minX + menu.width + spacing : bounds.minX
        let menuX = isOutgoing ? bounds.minX : bounds.minX + text.width + spacing
        subviews[0].place(at: CGPoint(x: textX, y: bounds.maxY), anchor: .bottomLeading, proposal: ProposedViewSize(text))
        subviews.dropFirst().first?.place(at: CGPoint(x: menuX, y: bounds.maxY), anchor: .bottomLeading, proposal: ProposedViewSize(menu))
    }
}

struct ChatTextBubbleLine<MenuContent: View>: View {
    let text: String
    var markdown: [ChatMarkdownNode]? = nil
    var isMarkdown = false
    var displayMode: ChatMarkdownDisplayMode = .preview
    var onToggleDisplay: (() -> Void)? = nil
    let isOutgoing: Bool
    var onHover: ((Bool) -> Void)? = nil
    @ViewBuilder let menu: () -> MenuContent

    var body: some View {
        let background = isOutgoing
            ? Color(.sRGB, red: 219 / 255, green: 231 / 255, blue: 223 / 255)
            : Color(nsColor: .separatorColor).opacity(0.30)
        let border = isOutgoing
            ? Color(.sRGB, red: 201 / 255, green: 216 / 255, blue: 206 / 255)
            : Color(nsColor: .separatorColor)
        ChatTextBubbleLayout(isOutgoing: isOutgoing) {
            SelectableMessageText(
                text: text, isOutgoing: isOutgoing, markdown: markdown, isMarkdown: isMarkdown,
                displayMode: displayMode, onToggleDisplay: isMarkdown ? onToggleDisplay : nil
            )
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background {
                    RoundedRectangle(cornerRadius: 12)
                        .fill(background)
                        .overlay {
                            RoundedRectangle(cornerRadius: 12)
                                .strokeBorder(border, lineWidth: 1)
                        }
                }
            menu()
        }
        .overlay {
            if let onHover { HoverTrackingView(onChange: onHover) }
        }
        .frame(maxWidth: .infinity, alignment: isOutgoing ? .trailing : .leading)
        .padding(isOutgoing ? .leading : .trailing, 48)
    }
}

final class ChatMarkdownLayoutManager: NSLayoutManager {
    private static func isSpacingCharacter(_ unit: unichar) -> Bool {
        unit == 9 || unit == 10 || unit == 13 || unit == 32 || unit == 0x3000
    }

    override func drawBackground(forGlyphRange glyphsToShow: NSRange, at origin: NSPoint) {
        super.drawBackground(forGlyphRange: glyphsToShow, at: origin)
        guard let storage = textStorage, storage.length > 0 else { return }
        let charRange = characterRange(forGlyphRange: glyphsToShow, actualGlyphRange: nil)
        let nsString = storage.string as NSString

        storage.enumerateAttribute(ChatBubbleMarkdown.codeBlockBackgroundKey, in: charRange) { value, range, _ in
            guard let color = value as? NSColor else { return }
            let glyphRange = self.glyphRange(forCharacterRange: range, actualCharacterRange: nil)
            guard glyphRange.length > 0 else { return }
            var minX = CGFloat.greatestFiniteMagnitude
            var maxX: CGFloat = 0
            var topY = CGFloat.greatestFiniteMagnitude
            var bottomY: CGFloat = 0
            self.enumerateLineFragments(forGlyphRange: glyphRange) { rect, usedRect, _, lineGlyphRange, _ in
                let firstGlyph = max(glyphRange.location, lineGlyphRange.location)
                let charIndex = min(storage.length - 1, self.characterIndexForGlyph(at: firstGlyph))
                let font = (storage.attribute(.font, at: charIndex, effectiveRange: nil) as? NSFont) ?? ChatBubbleMarkdown.font()
                let baseline = rect.minY + self.location(forGlyphAt: firstGlyph).y
                minX = min(minX, rect.minX)
                maxX = max(maxX, max(usedRect.maxX, rect.maxX))
                topY = min(topY, baseline - font.ascender)
                bottomY = max(bottomY, baseline - font.descender)
            }
            guard topY < bottomY else { return }
            let blockRect = CGRect(
                x: origin.x + minX - 4,
                y: origin.y + topY - 4,
                width: (maxX - minX) + 8,
                height: (bottomY - topY) + 8
            )
            color.setFill()
            NSBezierPath(roundedRect: blockRect, xRadius: 6, yRadius: 6).fill()
        }

        storage.enumerateAttribute(ChatBubbleMarkdown.inlineCodeBackgroundKey, in: charRange) { value, range, _ in
            guard let color = value as? NSColor else { return }
            let glyphRange = self.glyphRange(forCharacterRange: range, actualCharacterRange: nil)
            guard glyphRange.length > 0,
                  let container = self.textContainer(forGlyphAt: glyphRange.location, effectiveRange: nil) else { return }
            let looseLeft = range.location == 0 || Self.isSpacingCharacter(nsString.character(at: range.location - 1))
            let endLocation = NSMaxRange(range)
            let looseRight = endLocation >= nsString.length || Self.isSpacingCharacter(nsString.character(at: endLocation))
            let leftPad: CGFloat = looseLeft ? 4.0 : 2.0
            let rightPad: CGFloat = looseRight ? 4.0 : 2.0
            color.setFill()
            self.enumerateEnclosingRects(
                forGlyphRange: glyphRange,
                withinSelectedGlyphRange: NSRange(location: NSNotFound, length: 0),
                in: container
            ) { rect, _ in
                guard rect.width > 0, rect.height > 0 else { return }
                let glyphIndex = self.glyphIndex(for: CGPoint(x: rect.minX + 0.5, y: rect.midY), in: container)
                let charIndex = min(storage.length - 1, self.characterIndexForGlyph(at: glyphIndex))
                let font = (storage.attribute(.font, at: charIndex, effectiveRange: nil) as? NSFont) ?? ChatBubbleMarkdown.font()
                let lineOrigin = self.lineFragmentRect(forGlyphAt: glyphIndex, effectiveRange: nil).origin
                let baseline = lineOrigin.y + self.location(forGlyphAt: glyphIndex).y
                let glyphTop = baseline - font.ascender
                let glyphBottom = baseline - font.descender
                let pillRect = CGRect(
                    x: origin.x + rect.minX - leftPad,
                    y: origin.y + glyphTop - 2.0,
                    width: rect.width + leftPad + rightPad,
                    height: (glyphBottom - glyphTop) + 4.0
                )
                NSBezierPath(roundedRect: pillRect, xRadius: 4.5, yRadius: 4.5).fill()
            }
        }
    }
}

final class CopyableNSTextView: NSTextView, NSTextViewDelegate {
    var markdownSource: String?

    static func makeConfigured() -> CopyableNSTextView {
        let storage = NSTextStorage()
        let layout = ChatMarkdownLayoutManager()
        let container = NSTextContainer(size: NSSize(width: 0, height: CGFloat.greatestFiniteMagnitude))
        container.lineFragmentPadding = 0
        container.widthTracksTextView = false
        container.lineBreakMode = .byWordWrapping
        layout.addTextContainer(container)
        storage.addLayoutManager(layout)
        return CopyableNSTextView(frame: .zero, textContainer: container)
    }
    var toggleDisplayTitle: String?
    var onToggleDisplay: (() -> Void)?

    override func validRequestor(forSendType sendType: NSPasteboard.PasteboardType?, returnType: NSPasteboard.PasteboardType?) -> Any? {
        // Do not offer chat selections to macOS Services. Copy remains local to the view.
        nil
    }

    override func rightMouseDown(with event: NSEvent) {
        // Present an ordinary menu so AppKit does not inject contextual Services.
        showMessageMenu(at: convert(event.locationInWindow, from: nil))
    }

    override func mouseDown(with event: NSEvent) {
        if event.modifierFlags.contains(.control) {
            rightMouseDown(with: event)
        } else {
            super.mouseDown(with: event)
        }
    }

    @available(macOS 15.0, *)
    override func showContextMenuForSelection(_ sender: Any?) {
        let range = selectedRange()
        let location = range.location == NSNotFound ? nil : window.map {
            convert($0.convertFromScreen(firstRect(forCharacterRange: range, actualRange: nil)).origin, from: nil)
        }
        showMessageMenu(at: location ?? CGPoint(x: bounds.midX, y: bounds.midY))
    }

    private func showMessageMenu(at location: CGPoint) {
        messageMenu().popUp(positioning: nil, at: location, in: self)
    }

    func textView(_ textView: NSTextView, clickedOnLink link: Any, at charIndex: Int) -> Bool {
        let raw = (link as? URL)?.absoluteString ?? (link as? String)
        if let url = raw.flatMap(ChatBubbleMarkdown.webURL) { NSWorkspace.shared.open(url) }
        return true // Do not fall through to NSTextView's default URL handling.
    }

    func visibleCopyText() -> String {
        let range = selectedRange()
        return range.length > 0 ? (string as NSString).substring(with: range) : string
    }

    @objc private func copyMarkdownSource() {
        guard let markdownSource else { return }
        writeTextToPasteboard(markdownSource)
    }

    private func writeTextToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
    var containsCodeBackground: Bool {
        guard let storage = textStorage, storage.length > 0 else { return false }
        let fullRange = NSRange(location: 0, length: storage.length)
        var found = false
        for key in [ChatBubbleMarkdown.inlineCodeBackgroundKey, ChatBubbleMarkdown.codeBlockBackgroundKey] {
            storage.enumerateAttribute(key, in: fullRange) { value, _, stop in
                if value != nil {
                    found = true
                    stop.pointee = true
                }
            }
            if found { return true }
        }
        return false
    }

    private var containsTextBlocks: Bool {
        guard let storage = textStorage, storage.length > 0 else { return false }
        var found = false
        storage.enumerateAttribute(.paragraphStyle, in: NSRange(location: 0, length: storage.length)) { value, _, stop in
            if let style = value as? NSParagraphStyle, !style.textBlocks.isEmpty {
                found = true
                stop.pointee = true
            }
        }
        return found
    }

    func measure(maxWidth: CGFloat) -> CGSize {
        guard let container = textContainer, let layout = layoutManager else {
            return .zero
        }
        let insetX = textContainerInset.width * 2
        let insetY = textContainerInset.height * 2
        let hasBlocks = containsTextBlocks
        // Reserve 1pt when collapsing NSTextTable borders so the right outer stroke stays unclipped.
        let layoutWidth = max(1, maxWidth - insetX - (hasBlocks ? 1 : 0))
        container.containerSize = NSSize(width: layoutWidth, height: .greatestFiniteMagnitude)
        layout.ensureLayout(for: container)
        let glyphCount = layout.numberOfGlyphs
        guard glyphCount > 0 else { return .zero }
        var rect = layout.boundingRect(
            forGlyphRange: NSRange(location: 0, length: glyphCount),
            in: container
        )
        if hasBlocks {
            var used = layout.usedRect(for: container)
            let extra = layout.extraLineFragmentRect
            if extra.height > 0, abs(used.maxY - extra.maxY) < 1,
               let storage = textStorage, storage.length > 0,
               let lastStyle = storage.attribute(.paragraphStyle, at: storage.length - 1, effectiveRange: nil) as? NSParagraphStyle,
               !lastStyle.textBlocks.isEmpty {
                used.size.height = max(0, used.size.height - extra.height)
            }
            rect = rect.union(used)
        }
        let width = min(maxWidth, ceil(rect.width) + insetX)
        let height = ceil(rect.height) + insetY
        let lineHeight = ceil((font ?? NSFont.systemFont(ofSize: NSFont.systemFontSize)).boundingRectForFont.height) + insetY
        return CGSize(width: max(1, width), height: max(1, max(height, lineHeight)))
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        messageMenu()
    }

    func messageMenu() -> NSMenu {
        let menu = NSMenu()
        let selectAllItem = NSMenuItem(title: "全选", action: #selector(selectAllText), keyEquivalent: "")
        selectAllItem.target = self
        menu.addItem(selectAllItem)
        let copyItem = NSMenuItem(title: "复制", action: #selector(copySelectedOrAll), keyEquivalent: "")
        copyItem.target = self
        menu.addItem(copyItem)
        if markdownSource != nil {
            let source = NSMenuItem(title: "复制 Markdown 源文", action: #selector(copyMarkdownSource), keyEquivalent: "")
            source.target = self
            menu.addItem(source)
            if let toggleDisplayTitle, onToggleDisplay != nil {
                let toggle = NSMenuItem(title: toggleDisplayTitle, action: #selector(toggleDisplay), keyEquivalent: "")
                toggle.target = self
                menu.addItem(toggle)
            }
        }
        return menu
    }

    @objc private func toggleDisplay() {
        onToggleDisplay?()
    }

    @objc private func selectAllText() {
        window?.makeFirstResponder(self)
        selectAll(nil)
    }

    @objc private func copySelectedOrAll() {
        if selectedRange().length == 0 { selectAllText() }
        writeTextToPasteboard(visibleCopyText())
    }
}

private struct ChatComposerIconStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled
    var highlighted = false

    func makeBody(configuration: Configuration) -> some View {
        let active = isEnabled && highlighted
        return configuration.label
            .foregroundStyle(active ? Color.white : Color.primary.opacity(0.8))
            .frame(width: 26, height: 26)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(active ? Color.accentColor : Color.primary.opacity(configuration.isPressed ? 0.16 : 0.08))
            )
            .contentShape(RoundedRectangle(cornerRadius: 6))
            .opacity(configuration.isPressed ? 0.85 : 1)
    }
}

private enum ChatComposerGlyph: Shape {
    case markdown, send

    func path(in rect: CGRect) -> Path {
        let path = Path { path in
            if self == .send {
                path.move(to: CGPoint(x: 12, y: 20))
                path.addLine(to: CGPoint(x: 12, y: 4))
                path.move(to: CGPoint(x: 5, y: 11))
                path.addLine(to: CGPoint(x: 12, y: 4))
                path.addLine(to: CGPoint(x: 19, y: 11))
                return
            }
            path.move(to: CGPoint(x: 6, y: 2))
            path.addLine(to: CGPoint(x: 14, y: 2))
            path.addLine(to: CGPoint(x: 20, y: 8))
            path.addLine(to: CGPoint(x: 20, y: 20))
            path.addQuadCurve(to: CGPoint(x: 18, y: 22), control: CGPoint(x: 20, y: 22))
            path.addLine(to: CGPoint(x: 6, y: 22))
            path.addQuadCurve(to: CGPoint(x: 4, y: 20), control: CGPoint(x: 4, y: 22))
            path.addLine(to: CGPoint(x: 4, y: 4))
            path.addQuadCurve(to: CGPoint(x: 6, y: 2), control: CGPoint(x: 4, y: 2))
            path.closeSubpath()
            path.move(to: CGPoint(x: 14, y: 2))
            path.addLine(to: CGPoint(x: 14, y: 8))
            path.addLine(to: CGPoint(x: 20, y: 8))
            path.move(to: CGPoint(x: 8, y: 18))
            path.addLine(to: CGPoint(x: 8, y: 11))
            path.addLine(to: CGPoint(x: 12, y: 15))
            path.addLine(to: CGPoint(x: 16, y: 11))
            path.addLine(to: CGPoint(x: 16, y: 18))
        }
        let scale = min(rect.width, rect.height) / 24
        return path.applying(CGAffineTransform(a: scale, b: 0, c: 0, d: scale,
                                              tx: rect.midX - 12 * scale, ty: rect.midY - 12 * scale))
    }
    var icon: some View {
        stroke(style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            .frame(width: 18, height: 18)
            .accessibilityHidden(true)
    }
}

/// 聊天输入框：固定两行高度的多行文本编辑区，Enter 发送、Shift+Enter 换行，
/// 不自带系统边框与蓝色焦点环。
private struct ChatInputField: NSViewRepresentable {
    @Binding var text: String
    let onSubmit: () -> Void
    let onFilesReceived: ([URL]) -> Void
    let onImagesReceived: ([URL]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = ChatInputScrollView()
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        scrollView.hasVerticalScroller = false
        scrollView.hasHorizontalScroller = false
        scrollView.autohidesScrollers = true
        scrollView.focusRingType = .none

        let textView = ChatInputTextView(frame: .zero)
        textView.delegate = context.coordinator
        textView.onSubmit = { [weak coordinator = context.coordinator] value in
            coordinator?.submit(value)
        }
        textView.onFilesReceived = { [weak coordinator = context.coordinator] urls in
            coordinator?.receiveFiles(urls)
        }
        textView.onImagesReceived = { [weak coordinator = context.coordinator] urls in
            coordinator?.receiveImages(urls)
        }
        textView.isEditable = true
        textView.isSelectable = true
        textView.isRichText = false
        textView.drawsBackground = false
        textView.focusRingType = .none
        textView.font = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        textView.textColor = .labelColor
        textView.textContainerInset = NSSize(width: 6, height: 4)
        textView.textContainer?.lineFragmentPadding = 0
        textView.textContainer?.widthTracksTextView = true
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.minSize = NSSize(width: 0, height: 0)
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        textView.autoresizingMask = [.width]
        textView.registerForDraggedTypes([.fileURL])
        textView.placeholderText = "输入要加密发送的消息…"
        textView.string = text
        scrollView.documentView = textView
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.parent = self
        guard let textView = scrollView.documentView as? ChatInputTextView else { return }
        textView.onSubmit = { [weak coordinator = context.coordinator] value in
            coordinator?.submit(value)
        }
        textView.onFilesReceived = { [weak coordinator = context.coordinator] urls in
            coordinator?.receiveFiles(urls)
        }
        textView.onImagesReceived = { [weak coordinator = context.coordinator] urls in
            coordinator?.receiveImages(urls)
        }
        // 输入法组合（marked text）期间 textView.string 与绑定值不一致，但这段文本
        // 归输入法所有：此时覆盖 string 会丢弃未提交的候选，导致整个组合过程被取消。
        // 后台轮询/消息刷新都会触发 updateNSView，因此这里必须让输入法先完成组合。
        guard !textView.hasMarkedText() else { return }
        if textView.string != text {
            textView.string = text
            textView.needsDisplay = true
        }
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: ChatInputField

        init(parent: ChatInputField) {
            self.parent = parent
        }

        func textDidChange(_ notification: Notification) {
            guard let textView = notification.object as? NSTextView else { return }
            // 未提交的输入法组合文本不进入绑定：否则草稿里会出现拼音/候选串，
            // 发送按钮也会被误启用。等 commit 后 NSTextView 会再次回调这里。
            guard !textView.hasMarkedText() else {
                textView.needsDisplay = true
                return
            }
            if parent.text != textView.string {
                parent.text = textView.string
            }
            textView.needsDisplay = true
        }

        func submit(_ value: String) {
            if parent.text != value {
                parent.text = value
            }
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            parent.onSubmit()
        }

        func receiveFiles(_ urls: [URL]) {
            guard !urls.isEmpty else { return }
            parent.onFilesReceived(urls)
        }

        func receiveImages(_ urls: [URL]) {
            guard !urls.isEmpty else { return }
            parent.onImagesReceived(urls)
        }
    }
}

private final class ChatInputScrollView: NSScrollView {
    override func layout() {
        super.layout()
        guard let textView = documentView else { return }
        let visible = contentView.bounds
        var frame = textView.frame
        if frame.width != visible.width {
            frame.size.width = visible.width
        }
        if frame.height < visible.height {
            frame.size.height = visible.height
        }
        if frame != textView.frame {
            textView.frame = frame
        }
    }
}

private final class ChatInputTextView: NSTextView {
    var onSubmit: ((String) -> Void)?
    var onFilesReceived: (([URL]) -> Void)?
    var onImagesReceived: (([URL]) -> Void)?
    var placeholderText: String?

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        // 占位符跟随编辑器自身的真实内容（含输入法组合文本），而不是 SwiftUI 的绑定值：
        // 组合期间绑定值保持不变，若由 SwiftUI 覆盖层绘制占位符会遮住候选串。
        guard string.isEmpty, let placeholderText, !placeholderText.isEmpty else { return }
        let attributes: [NSAttributedString.Key: Any] = [
            .font: font ?? NSFont.systemFont(ofSize: NSFont.systemFontSize),
            .foregroundColor: NSColor.placeholderTextColor,
        ]
        let origin = textContainerOrigin
        let padding = textContainer?.lineFragmentPadding ?? 0
        let size = (placeholderText as NSString).size(withAttributes: attributes)
        let rect = NSRect(
            x: origin.x + padding,
            y: origin.y,
            width: min(size.width, max(0, bounds.width - origin.x - padding * 2)),
            height: ceil(size.height)
        )
        (placeholderText as NSString).draw(in: rect, withAttributes: attributes)
    }

    override func keyDown(with event: NSEvent) {
        let isReturn = event.keyCode == 36 || event.keyCode == 76
        if isReturn && !event.modifierFlags.contains(.shift) && !hasMarkedText() {
            onSubmit?(string)
            return
        }
        super.keyDown(with: event)
    }

    override func validateUserInterfaceItem(_ item: NSValidatedUserInterfaceItem) -> Bool {
        if item.action == #selector(paste(_:)) {
            let pasteboard = NSPasteboard.general
            if !draggedFileURLs(from: pasteboard).isEmpty || hasPasteboardImage(pasteboard) {
                return true
            }
        }
        return super.validateUserInterfaceItem(item)
    }

    override func paste(_ sender: Any?) {
        let pasteboard = NSPasteboard.general
        let urls = draggedFileURLs(from: pasteboard)
        if !urls.isEmpty {
            let images = urls.filter(isImageURL)
            if images.count == urls.count, let onImagesReceived {
                onImagesReceived(images.map(stageImageFile))
                return
            }
            if let onFilesReceived {
                onFilesReceived(urls)
                return
            }
        }
        if let staged = stagePasteboardImage(from: pasteboard),
           let onImagesReceived {
            onImagesReceived([staged])
            return
        }
        super.paste(sender)
    }

    private func hasPasteboardImage(_ pasteboard: NSPasteboard) -> Bool {
        let imageTypes: [NSPasteboard.PasteboardType] = [
            .png,
            .tiff,
            NSPasteboard.PasteboardType(UTType.jpeg.identifier),
            NSPasteboard.PasteboardType(UTType.gif.identifier),
            NSPasteboard.PasteboardType(UTType.webP.identifier),
            NSPasteboard.PasteboardType(UTType.bmp.identifier),
            NSPasteboard.PasteboardType(UTType.image.identifier),
        ]
        if pasteboard.availableType(from: imageTypes) != nil {
            return true
        }
        return NSImage.canInit(with: pasteboard)
    }

    private func stagePasteboardImage(from pasteboard: NSPasteboard) -> URL? {
        if let png = pasteboard.data(forType: .png),
           let staged = writePastedImageData(png, extension: "png") {
            return staged
        }
        let jpegType = NSPasteboard.PasteboardType(UTType.jpeg.identifier)
        if let jpeg = pasteboard.data(forType: jpegType),
           let staged = writePastedImageData(jpeg, extension: "jpg") {
            return staged
        }
        let gifType = NSPasteboard.PasteboardType(UTType.gif.identifier)
        if let gif = pasteboard.data(forType: gifType),
           let staged = writePastedImageData(gif, extension: "gif") {
            return staged
        }
        let webpType = NSPasteboard.PasteboardType(UTType.webP.identifier)
        if let webp = pasteboard.data(forType: webpType),
           let staged = writePastedImageData(webp, extension: "webp") {
            return staged
        }
        if let tiff = pasteboard.data(forType: .tiff),
           let staged = stageTIFFAsPNG(tiff) {
            return staged
        }
        if let image = NSImage(pasteboard: pasteboard),
           let tiff = image.tiffRepresentation,
           let staged = stageTIFFAsPNG(tiff) {
            return staged
        }
        return nil
    }

    private func isImageURL(_ url: URL) -> Bool {
        UTType(filenameExtension: url.pathExtension)?.conforms(to: .image) == true
    }

    private func pastedCacheDirectory() -> URL? {
        guard let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else {
            return nil
        }
        let dir = base.appendingPathComponent("DropCat/pasted", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        } catch {
            return nil
        }
    }

    private func stageImageFile(_ url: URL) -> URL {
        guard let dir = pastedCacheDirectory() else { return url }
        let ext = url.pathExtension.isEmpty ? "png" : url.pathExtension
        let target = dir.appendingPathComponent("\(UUID().uuidString).\(ext)")
        do {
            try FileManager.default.copyItem(at: url, to: target)
            return target
        } catch {
            return url
        }
    }

    private func writePastedImageData(_ data: Data, extension ext: String) -> URL? {
        guard let dir = pastedCacheDirectory() else { return nil }
        let target = dir.appendingPathComponent("\(UUID().uuidString).\(ext)")
        do {
            try data.write(to: target, options: .atomic)
            return target
        } catch {
            return nil
        }
    }

    private func stageTIFFAsPNG(_ data: Data) -> URL? {
        guard let rep = NSBitmapImageRep(data: data),
              let png = rep.representation(using: .png, properties: [:]) else {
            return nil
        }
        return writePastedImageData(png, extension: "png")
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        if !draggedFileURLs(from: sender.draggingPasteboard).isEmpty { return .copy }
        return super.draggingEntered(sender)
    }

    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        if !draggedFileURLs(from: sender.draggingPasteboard).isEmpty { return .copy }
        return super.draggingUpdated(sender)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        let urls = draggedFileURLs(from: sender.draggingPasteboard)
        if !urls.isEmpty, let onFilesReceived {
            onFilesReceived(urls)
            return true
        }
        return super.performDragOperation(sender)
    }

    private func draggedFileURLs(from pasteboard: NSPasteboard) -> [URL] {
        pasteboard.readObjects(
            forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]
        ) as? [URL] ?? []
    }
}

func fittedStickerDisplaySize(width: CGFloat, height: CGFloat, maxEdge: CGFloat = 100, maxAspect: CGFloat = 2) -> CGSize {
    guard width > 0, height > 0 else { return CGSize(width: 32, height: 32) }
    var cropW = width
    var cropH = height
    if width > height * maxAspect {
        cropW = height * maxAspect
    } else if height > width * maxAspect {
        cropH = width * maxAspect
    }
    let scale = min(1, maxEdge / max(cropW, cropH))
    return CGSize(width: max(1, (cropW * scale).rounded()), height: max(1, (cropH * scale).rounded()))
}

struct ChatScrollMetrics: Equatable {
    let contentFrame: CGRect
    let viewportHeight: CGFloat

    var isNearBottom: Bool { distanceFromBottom <= 36 }
    var distanceFromBottom: CGFloat { contentFrame.maxY - viewportHeight }

    func needsBottomCorrection(from previous: Self) -> Bool {
        let resized = contentFrame.height != previous.contentFrame.height || viewportHeight != previous.viewportHeight
        return resized && distanceFromBottom > 1
    }
}

enum ChatTimelineScrollUpdate: Equatable {
    case none, followBottom, showNewMessages

    static func resolve(previousIds: [String], current: [ChatTimelineItem], followsBottom: Bool, restoringHistory: Bool) -> Self {
        guard !current.isEmpty else { return .none }
        if previousIds.isEmpty { return .followBottom }
        let knownIds = Set(previousIds)
        // A history page prepends entries; those are not newly sent or received.
        let candidates = restoringHistory ? current.drop(while: { !knownIds.contains($0.id) }) : current[...]
        var hasNewIncoming = false
        for item in candidates where !knownIds.contains(item.id) {
            let direction: ChatMessageDirection
            switch item {
            case .message(let message):
                guard message.recalledAtMs == nil else { continue }
                direction = message.direction
            case .file(let file):
                guard file.recalledAtMs == nil else { continue }
                direction = file.direction
            }
            if direction == .outgoing || followsBottom { return .followBottom }
            hasNewIncoming = true
        }
        return hasNewIncoming ? .showNewMessages : .none
    }
}

private struct ChatScrollMetricsKey: PreferenceKey {
    static let defaultValue: ChatScrollMetrics? = nil

    static func reduce(value: inout ChatScrollMetrics?, nextValue: () -> ChatScrollMetrics?) {
        value = nextValue() ?? value
    }
}

private enum ChatScrollAnchor: Hashable {
    case viewport, bottom
}

struct ChatComposerDraft {
    struct Submission {
        let text: String
        let format: ChatMessageFormat
        fileprivate let revision: UInt64
    }

    var text = "" { didSet { if !text.utf8.elementsEqual(oldValue.utf8) { revision &+= 1 } } }
    var format: ChatMessageFormat = .plain { didSet { if format != oldValue { revision &+= 1 } } }
    private(set) var isSending = false
    private var revision: UInt64 = 0

    var canSend: Bool { !isSending && format.outgoingBody(text) != nil }

    mutating func begin() -> Submission? {
        guard canSend else { return nil }
        isSending = true
        return Submission(text: text, format: format, revision: revision)
    }

    mutating func finish(_ submission: Submission, succeeded: Bool) {
        isSending = false
        guard succeeded, revision == submission.revision else { return }
        text = ""
        format = .plain
    }

    mutating func reedit(text source: String, format sourceFormat: ChatMessageFormat, replacing: Bool = false) -> Bool {
        if !text.isEmpty, format != sourceFormat, !replacing { return false }
        text = text.isEmpty || replacing ? source : text + "\n" + source
        format = sourceFormat
        return true
    }
}

private struct ChatComposer: View {
    @Environment(\.isEnabled) private var isEnabled
    @Binding var draft: ChatComposerDraft
    var isAvailable = true
    let markdownSupported: Bool
    let sendMessage: (String, ChatMessageFormat) async -> String?
    let sendSticker: (String) async -> String?
    let loadStickerPacks: () async -> [StickerPackInfo]?
    let importStickerPack: (String, Bool) async -> Bool
    let deleteStickerPack: (String) async -> Bool
    let sendFiles: ([URL]) async -> Void
    let sendImages: ([URL]) async -> Void

    @State private var stickerPacks: [StickerPackInfo] = []
    @State private var stickerLoadFailed = false
    @State private var showStickerPicker = false
    @State private var stickerBusy = false
    @State private var stickerActiveTab = "default"
    @State private var stickerRecent: [String] = []

    var body: some View {
        if isAvailable {
            VStack(spacing: 6) {
                ChatInputField(
                    text: $draft.text,
                    onSubmit: submitMessage,
                    onFilesReceived: { urls in
                        guard isEnabled else { return }
                        Task { await sendFiles(urls) }
                    },
                    onImagesReceived: { urls in
                        guard isEnabled else { return }
                        Task { await sendImages(urls) }
                    }
                )
                .frame(height: 56)

                HStack(spacing: 8) {
                    Text("Enter 发送 · Shift+Enter 换行 · 可拖入/粘贴文件")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Menu {
                        Button("分享图片…") { chooseAttachment(image: true) }
                        Button("分享文件…") { chooseAttachment(image: false) }
                    } label: {
                        Image(systemName: "paperclip")
                            .font(.system(size: 15))
                            .foregroundStyle(Color.primary.opacity(0.8))
                            .frame(width: 26, height: 26)
                            .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .accessibilityLabel("附件")
                    .help("选择图片或文件")
                    Button {
                        showStickerPicker.toggle()
                        if showStickerPicker { reloadStickerPacks() }
                    } label: {
                        Image(systemName: "face.smiling")
                            .font(.system(size: 15))
                    }
                    .buttonStyle(ChatComposerIconStyle(highlighted: showStickerPicker))
                    .accessibilityLabel("表情")
                    .help("选择表情")
                    .popover(isPresented: $showStickerPicker, arrowEdge: .bottom) {
                        stickerPopoverView
                    }
                    Button {
                        draft.format = draft.format == .markdown ? .plain : .markdown
                    } label: {
                        ChatComposerGlyph.markdown.icon
                    }
                    .buttonStyle(ChatComposerIconStyle(highlighted: draft.format == .markdown))
                    .accessibilityLabel("Markdown")
                    .accessibilityAddTraits(draft.format == .markdown ? .isSelected : [])
                    .help("仅将当前消息以 Markdown 发送")
                    Button(action: submitMessage) {
                        ChatComposerGlyph.send.icon
                    }
                    .buttonStyle(ChatComposerIconStyle(highlighted: draft.canSend))
                    .disabled(!draft.canSend)
                    .help("发送")
                    .accessibilityLabel("发送")
                }
                if draft.format == .markdown, !markdownSupported {
                    Text("当前连接不支持 Markdown，对方将看到源文。")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 6)
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
            )
            .padding(12)
            .onDrop(of: [UTType.fileURL], isTargeted: nil) { providers in
                isEnabled && ChatFileDrop.send(providers, using: sendFiles)
            }
        }
    }

    private func submitMessage() {
        guard isAvailable, isEnabled, let submission = draft.begin() else { return }
        showStickerPicker = false
        Task {
            let sentId = await sendMessage(submission.text, submission.format)
            draft.finish(submission, succeeded: sentId != nil)
        }
    }

    private func chooseAttachment(image: Bool) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        if image { panel.allowedContentTypes = [.image] }
        panel.begin { response in
            guard response == .OK else { return }
            let urls = panel.urls
            Task {
                if image {
                    await sendImages(urls)
                } else {
                    await sendFiles(urls)
                }
            }
        }
    }

    private func reloadStickerPacks() {
        stickerLoadFailed = false
        Task { @MainActor in
            if let packs = await loadStickerPacks(), !packs.isEmpty {
                stickerPacks = packs
            } else {
                stickerLoadFailed = true
            }
        }
    }

    private func importStickerFolder() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            Task { @MainActor in
                stickerBusy = true
                let previousIds = Set(stickerPacks.map(\.id))
                let ok = await importStickerPack(url.path, false)
                if ok, let packs = await loadStickerPacks() {
                    stickerPacks = packs
                    if let added = packs.first(where: { !$0.builtin && !previousIds.contains($0.id) }) {
                        stickerActiveTab = added.id
                    }
                }
                stickerBusy = false
            }
        }
    }

    private var builtinStickerPack: StickerPackInfo? {
        stickerPacks.first(where: \.builtin)
    }

    private var customStickerPacks: [StickerPackInfo] {
        stickerPacks.filter { !$0.builtin }
    }

    private var favoritesPack: StickerPackInfo? {
        customStickerPacks.first(where: { $0.name == "收到的表情" })
    }

    private var stickerPackTabs: [StickerPackInfo] {
        customStickerPacks.filter { $0.name != "收到的表情" }
    }

    private var activeCustomPack: StickerPackInfo? {
        stickerPackTabs.first(where: { $0.id == stickerActiveTab })
    }

    private var stickerTabTitle: String {
        if stickerActiveTab == "favorites" { return "收藏表情" }
        if let pack = activeCustomPack { return pack.name }
        return "默认表情"
    }

    private var activeStickerEntries: [StickerEntryInfo] {
        if stickerActiveTab == "favorites" {
            return favoritesPack?.entries ?? []
        }
        if let pack = activeCustomPack {
            return pack.entries
        }
        return builtinStickerPack?.entries ?? []
    }

    private var recentStickerEntries: [StickerEntryInfo] {
        var byHash: [String: StickerEntryInfo] = [:]
        for pack in stickerPacks {
            for entry in pack.entries where byHash[entry.hash] == nil {
                byHash[entry.hash] = entry
            }
        }
        return Array(stickerRecent.lazy.compactMap { byHash[$0] }.prefix(12))
    }

    private func sendStickerFromPicker(_ entry: StickerEntryInfo) {
        showStickerPicker = false
        stickerRecent.removeAll { $0 == entry.hash }
        stickerRecent.insert(entry.hash, at: 0)
        if stickerRecent.count > 24 { stickerRecent.removeLast() }
        Task {
            stickerBusy = true
            _ = await sendSticker(entry.hash)
            stickerBusy = false
        }
    }

    @ViewBuilder
    private func stickerGrid(_ entries: [StickerEntryInfo], emptyText: String) -> some View {
        if entries.isEmpty {
            Text(emptyText)
                .font(.caption)
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 24)
        } else {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 2), count: 8), spacing: 2) {
                ForEach(entries) { entry in
                    Button {
                        sendStickerFromPicker(entry)
                    } label: {
                        Group {
                            if let thumbPath = entry.thumbPath,
                               let image = NSImage(contentsOfFile: thumbPath) {
                                Image(nsImage: image)
                                    .resizable()
                                    .interpolation(.high)
                                    .aspectRatio(contentMode: .fit)
                            } else {
                                Text(String(entry.title.prefix(2))).font(.caption2)
                            }
                        }
                        .frame(width: 36, height: 36)
                        .padding(2)
                    }
                    .buttonStyle(.plain)
                    .disabled(stickerBusy)
                    .help(entry.title)
                }
            }
        }
    }

    @ViewBuilder
    private func stickerTabButton<Label: View>(_ id: String, title: String, @ViewBuilder label: () -> Label) -> some View {
        let active = stickerActiveTab == id
        Button {
            stickerActiveTab = id
        } label: {
            label()
                .frame(width: 24, height: 24)
                .padding(5)
                .background(active ? Color(nsColor: .separatorColor).opacity(0.35) : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
        .help(title)
        .accessibilityLabel(title)
        .accessibilityAddTraits(active ? .isSelected : [])
    }

    @ViewBuilder
    private var stickerPopoverView: some View {
        VStack(spacing: 0) {
            HStack {
                Text(stickerTabTitle).font(.callout.weight(.semibold))
                Spacer()
                if let pack = activeCustomPack {
                    Button("删除表情包") {
                        Task {
                            _ = await deleteStickerPack(pack.id)
                            stickerActiveTab = "default"
                            reloadStickerPacks()
                        }
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                    .disabled(stickerBusy)
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)
            .padding(.bottom, 4)
            ThinScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if stickerLoadFailed && stickerPacks.isEmpty {
                        Button("无法读取表情包，重试", action: reloadStickerPacks)
                            .font(.caption)
                            .frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 24)
                    } else if stickerPacks.isEmpty {
                        Text("正在读取表情包…").font(.caption).foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 24)
                    } else if stickerActiveTab == "default" {
                        if !recentStickerEntries.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("最近使用").font(.caption).foregroundColor(.secondary)
                                stickerGrid(recentStickerEntries, emptyText: "")
                            }
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(builtinStickerPack?.name ?? "默认表情").font(.caption).foregroundColor(.secondary)
                            stickerGrid(activeStickerEntries, emptyText: "暂无内置表情")
                        }
                    } else if stickerActiveTab == "favorites" {
                        stickerGrid(activeStickerEntries, emptyText: "暂无收藏表情，收到贴纸后点「添加到表情」即可收藏。")
                    } else {
                        stickerGrid(activeStickerEntries, emptyText: "这个表情包里还没有表情。")
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            HStack(spacing: 4) {
                stickerTabButton("default", title: "默认表情") {
                    Image(systemName: "face.smiling").font(.system(size: 15))
                }
                stickerTabButton("favorites", title: "收藏表情") {
                    Image(systemName: "heart").font(.system(size: 15))
                }
                ForEach(stickerPackTabs) { pack in
                    stickerTabButton(pack.id, title: pack.name) {
                        if let coverHash = pack.coverHash,
                           let cover = pack.entries.first(where: { $0.hash == coverHash }) ?? pack.entries.first,
                           let thumbPath = cover.thumbPath,
                           let image = NSImage(contentsOfFile: thumbPath) {
                            Image(nsImage: image).resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                        } else {
                            Text(String(pack.name.prefix(1))).font(.caption2)
                        }
                    }
                }
                Spacer(minLength: 0)
                Button {
                    importStickerFolder()
                } label: {
                    Image(systemName: "folder.badge.plus")
                        .font(.system(size: 15))
                        .frame(width: 24, height: 24)
                        .padding(5)
                }
                .buttonStyle(.plain)
                .disabled(stickerBusy)
                .help("导入表情包文件夹")
                .accessibilityLabel("导入表情包文件夹")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
        }
        .frame(width: 352, height: 342)
    }
}

private struct ChatTimelineFileDrop: ViewModifier {
    let isEnabled: Bool
    let sendFiles: ([URL]) async -> Void
    @State private var isTargeted = false

    func body(content: Content) -> some View {
        content
            .overlay {
                if isTargeted && isEnabled {
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [6]))
                        .background(Color.accentColor.opacity(0.08))
                        .padding(8)
                        .overlay {
                            Text("松开以发送普通文件（不支持文件夹）")
                                .font(.callout.weight(.semibold))
                                .foregroundColor(.accentColor)
                        }
                }
            }
            .onDrop(of: [UTType.fileURL], isTargeted: $isTargeted) { providers in
                isEnabled && ChatFileDrop.send(providers, using: sendFiles)
            }
    }
}

private enum ChatFileDrop {
    static func send(_ providers: [NSItemProvider], using sendFiles: @escaping ([URL]) async -> Void) -> Bool {
        guard !providers.isEmpty else { return false }
        Task {
            var urls: [URL] = []
            for provider in providers {
                if let url = await loadFileURL(from: provider) {
                    urls.append(url)
                }
            }
            if !urls.isEmpty {
                await sendFiles(urls)
            }
        }
        return true
    }

    private static func loadFileURL(from provider: NSItemProvider) async -> URL? {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                if let data = item as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                    continuation.resume(returning: url)
                } else if let url = item as? URL {
                    continuation.resume(returning: url)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }
}

struct ChatView: View {
    let device: HistoricalDevice
    let isOnline: Bool
    let onlineInfo: OnlinePeerInfo?
    let availablePaths: [PeerTransportPath]
    let messages: [ChatMessage]
    let files: [FileTransferItem]
    let timeline: [ChatTimelineItem]
    let fileTransferRates: [String: UInt64]
    let hasMoreOlder: Bool
    let isLoadingOlder: Bool
    let loadOlder: () -> Void
    let errorNotice: String?
    let isSwitchingTransport: Bool
    let transportNotice: ChatTransportNotice?
    let goBack: () -> Void
    let onOpenChat: () -> Void
    let onCloseChat: () -> Void
    let sendMessage: (String, ChatMessageFormat) async -> String?
    let sendSticker: (String) async -> String?
    let loadStickerPacks: () async -> [StickerPackInfo]?
    let importStickerPack: (String, Bool) async -> Bool
    let addStickerToPack: (String, String?) async -> Bool
    let deleteStickerPack: (String) async -> Bool
    let sendFiles: ([URL]) async -> Void
    let sendImages: ([URL]) async -> Void
    let retryMessage: (String) -> Void
    let recallMessage: (String) -> Void
    let recallFile: (String) -> Void
    let clearHistory: () -> Void
    let clearSession: () -> Void
    let connectPaired: () -> Void
    let switchTransport: (PeerTransportPath) async -> Bool
    var showsBackButton: Bool = true
    var createGroup: (() -> Void)? = nil
    var onOpenChatSession: ((UUID) -> Void)? = nil
    var onCloseChatSession: ((UUID) -> Void)? = nil

    @State private var chatSessionToken = UUID()
    @State private var draft = ChatComposerDraft()
    @State private var pendingReedit: ChatMessage?
    @State private var showReeditAlert = false
    @State private var showClearAlert = false
    @State private var showClearSessionAlert = false
    @State private var showTransportPopover = false
    @State private var pendingSwitchPath: PeerTransportPath?
    @State private var showSwitchTransferWarning = false
    @State private var followsBottom = true
    @State private var isScrollingToBottom = false
    @State private var visibleTimelineIds: [String] = []
    @State private var scrollMetrics: ChatScrollMetrics?
    @State private var hasNewMessages = false
    @State private var pendingOlderAnchor: String?
    @State private var hoveredTimelineId: String?
    @State private var markdownSourceIDs: Set<String> = []
    @State private var lastOlderLoadAt = Date.distantPast

    private var deviceTitle: String {
        if let note = device.note?.trimmingCharacters(in: .whitespacesAndNewlines), !note.isEmpty {
            return "\(note) (\(device.name))"
        }
        return device.name
    }

    private var timelineItems: [ChatTimelineItem] {
        timeline
    }

    private func copyTextToPasteboard(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
    }

    private func copyImageToPasteboard(_ path: String) {
        guard let image = NSImage(contentsOfFile: path) else { return }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.writeObjects([image])
    }

    private func openImageViewer(for file: FileTransferItem) {
        let gallery = ChatImageGallery.items(from: files)
        if gallery.contains(where: { $0.id == file.fileId }) {
            ImageViewerWindowController.shared.open(items: gallery, initialId: file.fileId)
        } else if let path = file.localPath, !path.isEmpty {
            let fallback = ImageViewerItem(
                id: file.fileId,
                fileName: file.fileName,
                localPath: path,
                totalBytes: file.totalBytes,
                createdAtMs: file.createdAtMs
            )
            ImageViewerWindowController.shared.open(items: [fallback], initialId: file.fileId)
        }
    }

    @ViewBuilder
    private func hoverMenuLabel(isVisible: Bool) -> some View {
        Image(systemName: "ellipsis.circle")
            .font(.system(size: 14))
            .foregroundColor(.gray)
            .frame(width: 20, height: 20)
            .contentShape(Rectangle())
            .opacity(isVisible ? 1 : 0)
            .allowsHitTesting(isVisible)
    }

    private func toggleMarkdownDisplay(for messageID: String) {
        if markdownSourceIDs.remove(messageID) == nil {
            markdownSourceIDs.insert(messageID)
        }
    }

    @ViewBuilder
    private func messageHoverMenu(_ msg: ChatMessage, displayMode: ChatMarkdownDisplayMode) -> some View {
        Menu {
            if msg.format == .markdown, let nodes = msg.markdown, !nodes.isEmpty {
                Button(displayMode.toggleTitle) { toggleMarkdownDisplay(for: msg.id) }
            }
            Button(msg.format == .markdown ? "复制 Markdown 源文" : "复制") {
                copyTextToPasteboard(msg.text)
            }
            if msg.isSticker, msg.direction == .incoming, let sticker = msg.sticker,
               !sticker.isBuiltin, sticker.isAvailable {
                Button("收藏表情") {
                    Task { _ = await addStickerToPack(sticker.hash, sticker.title) }
                }
            }
            if msg.direction == .outgoing, isOnline, msg.status == .acknowledged {
                Button("撤回", role: .destructive) {
                    recallMessage(msg.messageId)
                }
            }
        } label: {
            hoverMenuLabel(isVisible: hoveredTimelineId == msg.id)
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .tint(.gray)
        .fixedSize()
        .opacity(hoveredTimelineId == msg.id ? 1 : 0)
        .allowsHitTesting(hoveredTimelineId == msg.id)
        .accessibilityLabel("消息菜单")
    }

    @ViewBuilder
    private func fileHoverMenu(_ file: FileTransferItem) -> some View {
        let unfinished = file.status == .pending || file.status == .accepted || file.status == .transferring || file.status == .waitingForResume
        Menu {
            if file.kind == .image,
               file.localPath != nil,
               file.status != .failed,
               file.status != .rejected,
               file.direction == .outgoing || file.status == .completed {
                Button("查看图片") {
                    openImageViewer(for: file)
                }
            }
            if let path = file.localPath {
                Button("打开目录") {
                    let url = URL(fileURLWithPath: path)
                    if FileManager.default.fileExists(atPath: path) {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    } else {
                        NSWorkspace.shared.open(url.deletingLastPathComponent())
                    }
                }
                Button("复制路径") {
                    copyTextToPasteboard(path)
                }
            }
            if file.kind == .image, let path = file.localPath {
                Button("复制图片") {
                    copyImageToPasteboard(path)
                }
            }
            if file.direction == .outgoing, file.status == .completed, file.kind == .file {
                Button("撤回") {}
                    .disabled(true)
            } else if isOnline, file.direction == .outgoing {
                if unfinished {
                    Button("取消发送", role: .destructive) {
                        recallFile(file.fileId)
                    }
                } else if file.status == .completed, file.kind == .image {
                    Button("撤回", role: .destructive) {
                        recallFile(file.fileId)
                    }
                } else if (file.status == .failed || file.status == .rejected),
                          let path = file.localPath {
                    Button("重新发送") {
                        Task { await sendFiles([URL(fileURLWithPath: path)]) }
                    }
                }
            }
        } label: {
            hoverMenuLabel(isVisible: hoveredTimelineId == file.id)
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .tint(.gray)
        .fixedSize()
        .opacity(hoveredTimelineId == file.id ? 1 : 0)
        .allowsHitTesting(hoveredTimelineId == file.id)
        .accessibilityLabel("文件消息菜单")
    }

    @ViewBuilder
    private func messageHeader(id: String, createdAtMs: Int64, isOutgoing: Bool) -> some View {
        HStack(spacing: 6) {
            if !isOutgoing {
                Text(deviceTitle)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Text(ChatTimestamp.format(createdAtMs))
                .font(.caption2)
                .foregroundColor(.secondary)
                .opacity(hoveredTimelineId == id ? 1 : 0)
        }
    }

    @ViewBuilder
    private func messageRow(_ msg: ChatMessage) -> some View {
        if msg.recalledAtMs != nil {
            HStack(spacing: 8) {
                Spacer()
                Text(msg.direction == .outgoing ? "你撤回了一条消息" : "对方撤回了一条消息")
                    .font(.caption)
                    .foregroundColor(.secondary)
                if msg.direction == .outgoing, !msg.text.isEmpty {
                    Button("重新编辑") {
                        if !draft.reedit(text: msg.text, format: msg.format) {
                            pendingReedit = msg
                            showReeditAlert = true
                        }
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
                Spacer()
            }
            .padding(.vertical, 4)
        } else if msg.isSticker {
            stickerMessageRow(msg)
        } else {
            let isOutgoing = msg.direction == .outgoing
            let canPreview = msg.format == .markdown && msg.markdown?.isEmpty == false
            let displayMode: ChatMarkdownDisplayMode = markdownSourceIDs.contains(msg.id) ? .source : .preview
            VStack(alignment: isOutgoing ? .trailing : .leading, spacing: 4) {
                messageHeader(id: msg.id, createdAtMs: msg.createdAtMs, isOutgoing: isOutgoing)

                ChatTextBubbleLine(
                    text: msg.text, markdown: msg.markdown, isMarkdown: msg.format == .markdown,
                    displayMode: displayMode,
                    onToggleDisplay: canPreview ? { toggleMarkdownDisplay(for: msg.id) } : nil,
                    isOutgoing: isOutgoing,
                    onHover: { hovering in
                        if hovering {
                            hoveredTimelineId = msg.id
                        } else if hoveredTimelineId == msg.id {
                            hoveredTimelineId = nil
                        }
                    }
                ) {
                    if isOutgoing && msg.status == .pending {
                        bubbleLoadingView
                    } else {
                        messageHoverMenu(msg, displayMode: displayMode)
                    }
                }

                if isOutgoing {
                    outgoingStatusMeta(msg)
                }
            }
        }
    }

    @ViewBuilder
    private func stickerMessageRow(_ msg: ChatMessage) -> some View {
        let isOutgoing = msg.direction == .outgoing
        let sticker = msg.sticker
        VStack(alignment: isOutgoing ? .trailing : .leading, spacing: 4) {
            messageHeader(id: msg.id, createdAtMs: msg.createdAtMs, isOutgoing: isOutgoing)
            HStack(alignment: .bottom, spacing: 6) {
                if isOutgoing {
                    if msg.status == .pending {
                        bubbleLoadingView
                    } else {
                        messageHoverMenu(msg, displayMode: .preview)
                    }
                }
                StickerBubbleContent(
                    originalPath: sticker?.isAvailable == true ? sticker?.originalPath : nil,
                    thumbPath: sticker?.thumbPath,
                    thumbData: nil,
                    mime: sticker?.mime,
                    isBuiltin: sticker?.isBuiltin == true,
                    title: sticker?.title ?? "表情",
                    isPending: sticker?.isPending == true,
                    missingLabel: sticker?.assetState == 0 ? "未接收" : nil
                )
                if !isOutgoing {
                    messageHoverMenu(msg, displayMode: .preview)
                }
            }
            .overlay(HoverTrackingView { hovering in
                if hovering {
                    hoveredTimelineId = msg.id
                } else if hoveredTimelineId == msg.id {
                    hoveredTimelineId = nil
                }
            })
            if isOutgoing {
                outgoingStatusMeta(msg)
            }
        }
        .frame(maxWidth: .infinity, alignment: isOutgoing ? .trailing : .leading)
    }

    @ViewBuilder
    private func fileRow(_ file: FileTransferItem) -> some View {
        if file.recalledAtMs != nil {
            HStack {
                Spacer()
                Text(file.direction == .outgoing
                     ? (file.kind == .image ? "你撤回了一条图片消息" : "你撤回了一条文件消息")
                     : (file.kind == .image ? "对方撤回了一条图片消息" : "对方撤回了一条文件消息"))
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color(nsColor: .separatorColor).opacity(0.18))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                Spacer()
            }
        } else {
            HStack {
                if file.direction == .outgoing {
                    Spacer(minLength: 48)
                }
                VStack(alignment: file.direction == .outgoing ? .trailing : .leading, spacing: 4) {
                    messageHeader(id: file.id, createdAtMs: file.createdAtMs, isOutgoing: file.direction == .outgoing)

                    let rateText = fileTransferRates[file.id].map { "\(formatByteCount($0))/s" }
                    HStack(alignment: .bottom, spacing: 6) {
                        if file.direction == .outgoing {
                            fileHoverMenu(file)
                        }
                        if file.kind == .image,
                           let path = file.localPath,
                           file.status != .failed,
                           file.status != .rejected,
                           file.direction == .outgoing || file.status == .completed {
                            ImageMessageBubble(
                                localPath: path,
                                onOpen: {
                                    openImageViewer(for: file)
                                }
                            )
                        } else {
                            FileMessageBubble(
                                file: file,
                                isOnline: isOnline,
                                sizeText: formatByteCount(file.totalBytes),
                                rateText: rateText,
                                onOpenFolder: { path in
                                    let url = URL(fileURLWithPath: path)
                                    if FileManager.default.fileExists(atPath: path) {
                                        NSWorkspace.shared.activateFileViewerSelecting([url])
                                    } else {
                                        NSWorkspace.shared.open(url.deletingLastPathComponent())
                                    }
                                },
                                onResend: { path in
                                    Task { await sendFiles([URL(fileURLWithPath: path)]) }
                                }
                            )
                        }
                        if file.direction == .incoming {
                            fileHoverMenu(file)
                        }
                    }
                    .overlay(HoverTrackingView { hovering in
                        if hovering {
                            hoveredTimelineId = file.id
                        } else if hoveredTimelineId == file.id {
                            hoveredTimelineId = nil
                        }
                    })

                    fileMetaRow(file)
                }
                if file.direction == .incoming {
                    Spacer(minLength: 48)
                }
            }
        }
    }

    @ViewBuilder
    private func fileMetaRow(_ file: FileTransferItem) -> some View {
        if file.direction == .incoming && file.kind == .file {
            EmptyView()
        } else {
        HStack(spacing: 6) {
            if let rate = fileTransferRates[file.id], file.status == .accepted || file.status == .transferring,
               file.kind == .image, file.direction == .outgoing, file.localPath != nil {
                Text("\(formatByteCount(rate))/s")
                    .font(.caption2.monospacedDigit())
                    .foregroundColor(.secondary)
            }
            if file.direction == .outgoing, file.status == .completed || file.readAtMs != nil {
                if file.readAtMs != nil {
                    readDotsView
                } else {
                    deliveredDotView
                }
            } else {
                Text(fileMetaLabel(file))
                    .font(.caption2)
                    .foregroundColor(file.readAtMs != nil ? .accentColor : .secondary)
            }
        }
        .padding(.top, 4)
        }
    }

    private func fileMetaLabel(_ file: FileTransferItem) -> String {
        if file.direction == .outgoing {
            if file.readAtMs != nil { return "已读" }
            return file.kind == .image ? "已发送" : "发出文件"
        }
        return file.kind == .image ? "收到图片" : "收到文件"
    }

    private var bubbleLoadingView: some View {
        ProgressView()
            .controlSize(.mini)
            .frame(width: 22, height: 22)
            .accessibilityLabel("发送中")
    }

    private var deliveredDotView: some View {
        Circle()
            .fill(Color(red: 0.56, green: 0.80, blue: 1.0))
            .frame(width: 6, height: 6)
            .accessibilityLabel("已送达")
    }

    private var readDotsView: some View {
        HStack(spacing: 2) {
            Circle().fill(Color.gray.opacity(0.55)).frame(width: 5, height: 5)
            Circle().fill(Color.gray.opacity(0.55)).frame(width: 5, height: 5)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("已读")
    }

    @ViewBuilder
    private func outgoingStatusMeta(_ msg: ChatMessage) -> some View {
        switch msg.status {
        case .pending:
            EmptyView()
        case .acknowledged:
            Group {
                if msg.readAtMs != nil {
                    readDotsView
                } else {
                    deliveredDotView
                }
            }
            .padding(.top, 4)
        case .failed, .unknown:
            HStack(spacing: 6) {
                Text(messageStatusLabel(msg))
                    .font(.caption2)
                    .foregroundColor(messageStatusColor(msg))
                if isOnline {
                    Button("重试") {
                        retryMessage(msg.messageId)
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
            }
            .padding(.top, 4)
        case .received:
            EmptyView()
        }
    }

    private func messageStatusLabel(_ msg: ChatMessage) -> String {
        if msg.readAtMs != nil && msg.status == .acknowledged {
            return "已读"
        }
        return msg.status.displayLabel
    }

    private func messageStatusColor(_ msg: ChatMessage) -> Color {
        if msg.status == .failed || msg.status == .unknown {
            return .orange
        }
        return msg.readAtMs != nil ? .accentColor : .secondary
    }

    private func formatByteCount(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }

    private var chatTimelineRows: some View {
        LazyVStack(alignment: .leading, spacing: 20) {
            if isLoadingOlder {
                HStack {
                    Spacer()
                    ProgressView().controlSize(.small)
                    Text("正在加载更早消息…")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    Spacer()
                }
            }
            if timelineItems.isEmpty {
                Text("暂无消息或文件记录。可将普通文件拖入窗口发送。")
                    .font(.callout)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 40)
            }
            ForEach(timelineItems) { item in
                switch item {
                case .message(let msg): messageRow(msg).id(item.id)
                case .file(let file): fileRow(file).id(item.id)
                }
            }
            // Scrolling to a target inside the lazy stack lays out the last rows.
            // Its 4 pt height plus the 20 pt stack spacing preserves the bottom inset.
            Color.clear.frame(height: 4)
                .id(ChatScrollAnchor.bottom)
                .allowsHitTesting(false)
        }
    }

    private var chatTimelineView: some View {
        ScrollViewReader { proxy in
            VStack(spacing: 0) {
                GeometryReader { viewport in
                    chatTimelineScrollView(proxy, viewportHeight: viewport.size.height)
                }
                if hasNewMessages {
                    newMessagesButton(proxy)
                }
            }
        }
    }

    private func chatTimelineScrollView(_ proxy: ScrollViewProxy, viewportHeight: CGFloat) -> some View {
        ThinScrollView {
            chatTimelineRows
                .padding([.top, .horizontal], 16)
                .background {
                    GeometryReader { content in
                        Color.clear.preference(key: ChatScrollMetricsKey.self, value: ChatScrollMetrics(
                            contentFrame: content.frame(in: .named(ChatScrollAnchor.viewport)),
                            viewportHeight: viewportHeight
                        ))
                    }
                }
        }
        // Let the root window surface show through the timeline's AppKit scroll view.
        .scrollContentBackground(.hidden)
        .clipped()
        .coordinateSpace(name: ChatScrollAnchor.viewport)
        .onPreferenceChange(ChatScrollMetricsKey.self) { metrics in
            guard let metrics else { return }
            let previous = scrollMetrics
            scrollMetrics = metrics
            if pendingOlderAnchor != nil || isScrollingToBottom { return }
            if followsBottom, let previous, metrics.needsBottomCorrection(from: previous) {
                scrollChatToBottom(proxy)
            } else {
                followsBottom = metrics.isNearBottom
                if followsBottom {
                    hasNewMessages = false
                } else if metrics.contentFrame.minY >= -48 {
                    requestOlderMessages()
                }
            }
        }
        .onAppear {
            visibleTimelineIds = timelineItems.map(\.id)
            if !visibleTimelineIds.isEmpty { scrollChatToBottom(proxy) }
        }
        .onChange(of: timelineItems.map(\.id)) { ids in
            let previousIds = visibleTimelineIds
            visibleTimelineIds = ids
            let update = ChatTimelineScrollUpdate.resolve(
                previousIds: previousIds, current: timelineItems, followsBottom: followsBottom,
                restoringHistory: pendingOlderAnchor != nil
            )
            switch update {
            case .followBottom:
                pendingOlderAnchor = nil
                scrollChatToBottom(proxy)
            case .showNewMessages:
                hasNewMessages = true
            case .none:
                if ids.isEmpty {
                    hasNewMessages = false
                    followsBottom = true
                }
            }
            if let anchor = pendingOlderAnchor, ids.first != previousIds.first {
                DispatchQueue.main.async {
                    guard pendingOlderAnchor == anchor else { return }
                    proxy.scrollTo(anchor, anchor: .top)
                    pendingOlderAnchor = nil
                }
            }
        }
        .onChange(of: isLoadingOlder) { loading in
            // A failed or empty page does not change the timeline IDs.
            if !loading, let anchor = pendingOlderAnchor, anchor == timelineItems.first?.id {
                pendingOlderAnchor = nil
            }
        }
    }

    private func newMessagesButton(_ proxy: ScrollViewProxy) -> some View {
        Button {
            pendingOlderAnchor = nil
            scrollChatToBottom(proxy)
        } label: {
            Text("有新消息")
                .font(.system(size: 12))
                .foregroundStyle(Color.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(Color.accentColor, in: Capsule())
        }
        .buttonStyle(.plain)
        .shadow(color: .black.opacity(0.18), radius: 6, y: 4)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity)
    }

    private func requestOlderMessages() {
        guard hasMoreOlder, !isLoadingOlder, pendingOlderAnchor == nil,
              Date().timeIntervalSince(lastOlderLoadAt) > 0.4,
              let anchor = timelineItems.first?.id else { return }
        lastOlderLoadAt = Date()
        pendingOlderAnchor = anchor
        loadOlder()
    }

    private func scrollChatToBottom(_ proxy: ScrollViewProxy) {
        followsBottom = true
        hasNewMessages = false
        guard !isScrollingToBottom else { return }
        isScrollingToBottom = true
        DispatchQueue.main.async {
            proxy.scrollTo(ChatScrollAnchor.bottom, anchor: .bottom)
            isScrollingToBottom = false
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                if showsBackButton {
                    Button(action: goBack) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 16, weight: .semibold))
                            .frame(width: 32, height: 32)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("返回会话列表")
                    .accessibilityLabel("返回会话列表")
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(deviceTitle)
                        .font(.system(size: 17, weight: .bold))
                        .lineLimit(1)
                    if isOnline, let onlineInfo {
                        HStack(spacing: 8) {
                            Button {
                                showTransportPopover.toggle()
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: onlineInfo.transportKind.systemImageName)
                                        .font(.caption2)
                                    Text(onlineInfo.transportBadgeLabel)
                                        .font(.caption)
                                        .lineLimit(1)
                                    Image(systemName: "chevron.down")
                                        .font(.system(size: 9, weight: .semibold))
                                }
                                .foregroundColor(.green)
                            }
                            .buttonStyle(.plain)
                            .help("查看或切换联通方式（仅本次会话生效）")
                            .popover(isPresented: $showTransportPopover, arrowEdge: .bottom) {
                                transportSwitcherPopoverContent(onlineInfo: onlineInfo)
                            }
                            if isSwitchingTransport {
                                HStack(spacing: 4) {
                                    ProgressView()
                                        .controlSize(.mini)
                                    Text("切换中…")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                    } else {
                        Text(isOnline ? "已认证在线 · 端到端加密" : "离线（仅可只读浏览历史）")
                            .font(.caption)
                            .foregroundColor(isOnline ? .green : .secondary)
                    }
                }

                Spacer()

                if !isOnline && device.pairingState == .available && device.address != nil {
                    Button(action: connectPaired) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("重新连接")
                    .accessibilityLabel("重新连接")
                }

                if device.pairingState == .available {
                    Button(role: .destructive) {
                        showClearAlert = true
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("清空记录")
                    .accessibilityLabel("清空记录")
                } else {
                    Button("清理会话", role: .destructive) {
                        showClearSessionAlert = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if let createGroup {
                    Button(action: createGroup) {
                        Image(systemName: "plus")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("与此设备创建群聊")
                    .accessibilityLabel("新建群聊")
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if let transportNotice {
                HStack(spacing: 6) {
                    if isSwitchingTransport {
                        ProgressView()
                            .controlSize(.mini)
                    }
                    Text(transportNotice.text)
                        .font(.caption)
                        .foregroundColor(transportNotice.isError ? .red : .accentColor)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((transportNotice.isError ? Color.red : Color.accentColor).opacity(0.08))
                Divider()
            }

            if let errorNotice {
                Text(errorNotice)
                    .font(.caption)
                    .foregroundColor(.red)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.08))
                Divider()
            }

            chatTimelineView
                .modifier(ChatTimelineFileDrop(isEnabled: isOnline, sendFiles: sendFiles))

            Divider()

            if isOnline, let onlineInfo, onlineInfo.transportKind.isRelay {
                HStack(spacing: 6) {
                    Image(systemName: onlineInfo.transportKind.systemImageName)
                        .font(.caption2)
                        .foregroundColor(.orange)
                    let route = onlineInfo.transportKind == .deviceRelay ? onlineInfo.transportBadgeLabel : "通过公网中继"
                    Text("当前\(route)（仅支持单文件小于 200 MiB；大文件请改用直连）")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(Color.orange.opacity(0.08))
            }

            ChatComposer(
                draft: $draft,
                isAvailable: isOnline,
                markdownSupported: onlineInfo?.markdownSupported == true,
                sendMessage: sendMessage,
                sendSticker: sendSticker,
                loadStickerPacks: loadStickerPacks,
                importStickerPack: importStickerPack,
                deleteStickerPack: deleteStickerPack,
                sendFiles: sendFiles,
                sendImages: sendImages
            )
            if !isOnline {
                Text("设备当前离线，可浏览历史消息与文件；在线且通过双向身份认证后方可发送（不提供离线队列）。")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(12)
                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.4))
            }
        }
        .onAppear {
            if let onOpenChatSession {
                onOpenChatSession(chatSessionToken)
            } else {
                onOpenChat()
            }
        }
        .onDisappear {
            if let onCloseChatSession {
                onCloseChatSession(chatSessionToken)
            } else {
                onCloseChat()
            }
        }
        .alert("替换当前草稿？", isPresented: $showReeditAlert, presenting: pendingReedit) { message in
            Button("取消", role: .cancel) { pendingReedit = nil }
            Button("替换草稿", role: .destructive) {
                _ = draft.reedit(text: message.text, format: message.format, replacing: true)
                pendingReedit = nil
            }
        } message: { _ in
            Text("撤回的消息与当前草稿格式不同。替换会丢弃当前草稿。")
        }
        .alert("清空本地聊天记录", isPresented: $showClearAlert) {
            Button("取消", role: .cancel) {}
            Button("清空记录", role: .destructive, action: clearHistory)
        } message: {
            Text("仅清除本机聊天与文件记录，不会删除已接收的磁盘文件。")
        }
        .alert("清理会话", isPresented: $showClearSessionAlert) {
            Button("取消", role: .cancel) {}
            Button("清理会话", role: .destructive, action: clearSession)
        } message: {
            Text("将删除与“\(deviceTitle)”的全部聊天与文件记录（磁盘文件保留），并从设备列表移除。此操作不可撤销。")
        }
        .alert("正在传输文件", isPresented: $showSwitchTransferWarning) {
            Button("取消", role: .cancel) {
                pendingSwitchPath = nil
            }
            Button("继续切换", role: .destructive) {
                if let target = pendingSwitchPath {
                    pendingSwitchPath = nil
                    Task { _ = await switchTransport(target) }
                }
            }
        } message: {
            Text("当前有文件正在传输，立即切换联通方式可能会中断传输。是否继续切换？")
        }
    }

    @ViewBuilder
    private func transportSwitcherPopoverContent(onlineInfo: OnlinePeerInfo) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("联通方式（仅本次会话生效）")
                    .font(.headline)
                Text("自动优选：AWDL > 局域网 > IPv6 直连 > 设备中继 > 公网中继。在线时双方空闲才自动切换，手动选择在断开后恢复自动。")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }

            Divider()

            if availablePaths.isEmpty {
                Text("当前仅有活跃连接：\(onlineInfo.transportBadgeLabel)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            } else {
                VStack(spacing: 6) {
                    ForEach(availablePaths) { path in
                        HStack(spacing: 8) {
                            Image(systemName: path.transportKind.systemImageName)
                                .font(.system(size: 13))
                                .foregroundColor(path.isActive ? .green : .secondary)
                                .frame(width: 18)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(path.isActive && path.transportKind == .deviceRelay ? onlineInfo.transportBadgeLabel : path.displayTitle)
                                    .font(.callout)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    Text(path.verified ? "已验证可达" : "缓存网口")
                                        .font(.caption2)
                                        .foregroundColor(path.verified ? .green : .secondary)
                                    if let rtt = path.rttLabel {
                                        Text(rtt)
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                    }
                                }
                            }
                            Spacer(minLength: 8)
                            if path.isActive {
                                Label("当前", systemImage: "checkmark.circle.fill")
                                    .font(.caption)
                                    .foregroundColor(.green)
                            } else if path.verified && path.transportKind != .deviceRelay {
                                Button(isSwitchingTransport ? "切换中…" : "切换") {
                                    showTransportPopover = false
                                    if onlineInfo.hasActiveFileTransfer {
                                        pendingSwitchPath = path
                                        showSwitchTransferWarning = true
                                    } else {
                                        Task { _ = await switchTransport(path) }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(isSwitchingTransport)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
        .padding(12)
        .frame(width: 300)
    }
}

enum FileNameDisplayFormatter {
    private static let compoundExtensions = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4"]
    private static let maxExtensionLength = 12

    /// 将文件名拆分为前缀与扩展名后缀，用于单行超长截断时保留后缀名（前缀…后缀名）。
    static func split(_ fileName: String) -> (stem: String, ext: String) {
        guard !fileName.isEmpty else { return ("", "") }
        let lower = fileName.lowercased()
        for compound in compoundExtensions {
            if lower.hasSuffix(compound), fileName.count > compound.count {
                let splitIndex = fileName.index(fileName.endIndex, offsetBy: -compound.count)
                let stem = String(fileName[..<splitIndex])
                if !stem.isEmpty && stem != "." {
                    return (stem, String(fileName[splitIndex...]))
                }
            }
        }
        guard let dotIndex = fileName.lastIndex(of: "."),
              dotIndex != fileName.startIndex else {
            return (fileName, "")
        }
        let ext = String(fileName[dotIndex...])
        guard ext.count > 1,
              ext.count <= maxExtensionLength,
              !ext.contains(where: { $0.isWhitespace }) else {
            return (fileName, "")
        }
        return (String(fileName[..<dotIndex]), ext)
    }
}

private struct ImageMessageBubble: View {
    let localPath: String
    let onOpen: () -> Void

    var body: some View {
        Button(action: onOpen) {
            if let image = NSImage(contentsOfFile: localPath) {
                Image(nsImage: image)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 220, maxHeight: 220)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
                    )
            } else {
                Label("图片", systemImage: "photo")
                    .font(.caption)
                    .padding(12)
                    .background(Color(nsColor: .separatorColor).opacity(0.25))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
            }
        }
        .buttonStyle(.plain)
    }
}

private struct FileDocIcon: View {
    let label: String

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7)
                .fill(Color(nsColor: .textBackgroundColor))
                .frame(width: 34, height: 40)
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .strokeBorder(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 1)
                )
            VStack(alignment: .trailing, spacing: 3) {
                ForEach(0..<3, id: \.self) { _ in
                    RoundedRectangle(cornerRadius: 1)
                        .fill(Color(nsColor: .separatorColor).opacity(0.45))
                        .frame(width: 10, height: 3)
                }
            }
            .frame(maxWidth: .infinity, alignment: .trailing)
            .padding(.trailing, 6)
            Text(label)
                .font(.system(size: label.count > 3 ? 7 : 8.5, weight: .bold))
                .foregroundColor(.white)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .padding(.horizontal, 4)
                .padding(.vertical, 2.5)
                .frame(minWidth: 22, maxWidth: 30)
                .background(RoundedRectangle(cornerRadius: 4).fill(Color(red: 0.56, green: 0.61, blue: 0.73)))
                .offset(x: -4)
        }
        .frame(width: 34, height: 40)
    }
}

private struct StickerBubbleContent: View {
    let originalPath: String?
    let thumbPath: String?
    let thumbData: Data?
    let mime: String?
    let isBuiltin: Bool
    let title: String
    var isPending: Bool = false
    var missingLabel: String? = nil

    private let stickerSize: CGFloat = 32

    private func targetSize(for natural: CGSize) -> CGSize {
        let size = natural.width > 0 && natural.height > 0 ? natural : CGSize(width: 100, height: 100)
        if isBuiltin {
            return CGSize(
                width: size.width * min(1, stickerSize / max(1, size.height)),
                height: min(stickerSize, size.height)
            )
        }
        return fittedStickerDisplaySize(width: size.width, height: size.height)
    }

    var body: some View {
        let displayPath = originalPath ?? thumbPath
        VStack(spacing: 4) {
            if let displayPath, FileManager.default.fileExists(atPath: displayPath),
               let nsImage = NSImage(contentsOfFile: displayPath) {
                let target = targetSize(for: nsImage.size)
                if mime == "image/png" || originalPath == nil {
                    Image(nsImage: nsImage)
                        .resizable()
                        .interpolation(.high)
                        .aspectRatio(contentMode: isBuiltin ? .fit : .fill)
                        .frame(width: target.width, height: target.height)
                        .clipped()
                } else {
                    StickerAssetView(
                        path: displayPath,
                        fallbackPath: thumbPath,
                        title: title,
                        width: target.width,
                        height: target.height
                    )
                    .frame(width: target.width, height: target.height)
                    .clipped()
                }
            } else if let thumbData, let nsImage = NSImage(data: thumbData) {
                let target = targetSize(for: nsImage.size)
                Image(nsImage: nsImage)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: isBuiltin ? .fit : .fill)
                    .frame(width: target.width, height: target.height)
                    .clipped()
            } else {
                HStack(spacing: 4) {
                    Image(systemName: "face.smiling")
                        .font(.system(size: 14))
                    if let missingLabel {
                        Text(missingLabel)
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                }
                .frame(height: stickerSize)
            }
            if isPending {
                Text("正在接收原图…")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
    }
}

private struct FileBubbleCard<Actions: View>: View {
    let fileName: String
    let metaText: String
    let isOutgoing: Bool
    var errorText: String? = nil
    var errorIsWarning: Bool = false
    var progressFraction: Double? = nil
    @ViewBuilder let actions: () -> Actions

    private var extText: String {
        let ext = FileNameDisplayFormatter.split(fileName).ext
        if ext.isEmpty { return "FILE" }
        return String(ext.dropFirst().uppercased().prefix(5))
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            FileDocIcon(label: extText)
            VStack(alignment: .leading, spacing: 2) {
                Text(fileName)
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundColor(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .help(fileName)

                HStack(spacing: 6) {
                    Text(metaText)
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    HStack(spacing: 4) {
                        actions()
                    }
                }

                if let err = errorText, !err.isEmpty {
                    Text(err)
                        .font(.caption2)
                        .foregroundColor(errorIsWarning ? .orange : .red)
                }

                if let progressFraction {
                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule()
                                .fill(Color.green.opacity(0.14))
                            Capsule()
                                .fill(Color(red: 0.45, green: 0.86, blue: 0.58))
                                .frame(width: max(6, geo.size.width * progressFraction))
                        }
                    }
                    .frame(height: 4)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 8)
        .frame(minWidth: 240, maxWidth: 320, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 14)
                .fill(isOutgoing ? Color(nsColor: .textBackgroundColor) : Color(nsColor: .separatorColor).opacity(0.30))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(
                    isOutgoing ? Color.accentColor.opacity(0.35) : Color(nsColor: .separatorColor),
                    lineWidth: 1
                )
        )
    }
}

private struct FileMessageBubble: View {
    let file: FileTransferItem
    let isOnline: Bool
    let sizeText: String
    let rateText: String?
    let onOpenFolder: (String) -> Void
    let onResend: (String) -> Void

    private var isOutgoing: Bool {
        file.direction == .outgoing
    }

    private var isTransferring: Bool {
        file.status == .transferring || file.status == .accepted
    }

    private var progressFraction: Double {
        guard file.totalBytes > 0 else {
            return file.status == .completed ? 1.0 : 0.0
        }
        return min(1.0, max(0.0, Double(file.transferredBytes) / Double(file.totalBytes)))
    }

    private var statusBadgeText: String {
        switch file.status {
        case .pending:
            return "等待确认"
        case .accepted:
            return "准备传输"
        case .transferring:
            let pct = Int((progressFraction * 100).rounded())
            return "传输中 \(pct)%"
        case .waitingForResume:
            let pct = Int((progressFraction * 100).rounded())
            return "等待续传 \(pct)%"
        case .completed:
            return "完成"
        case .rejected:
            return "拒绝"
        case .failed:
            return "失败"
        }
    }

    private var metaText: String {
        var parts = [sizeText]
        let ext = FileNameDisplayFormatter.split(file.fileName).ext
        if !ext.isEmpty {
            parts.append(String(ext.dropFirst().uppercased()))
        }
        if file.status != .completed {
            parts.append(statusBadgeText)
        }
        if isTransferring, let rateText {
            parts.append(rateText)
        }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        FileBubbleCard(
            fileName: file.fileName,
            metaText: metaText,
            isOutgoing: isOutgoing,
            errorText: file.error,
            errorIsWarning: file.status == .rejected,
            progressFraction: (isTransferring || file.status == .waitingForResume) ? progressFraction : nil
        ) {
            if let path = file.localPath, (file.status == .completed || isOutgoing) {
                Button {
                    onOpenFolder(path)
                } label: {
                    Image(systemName: "folder")
                        .font(.system(size: 13.5))
                        .frame(width: 20, height: 20)
                }
                .buttonStyle(.plain)
                .foregroundColor(.secondary)
                .help("打开目录")
                .accessibilityLabel("打开目录")
            }
            if isOnline && isOutgoing
                && (file.status == .failed || file.status == .rejected),
               let path = file.localPath {
                Button {
                    onResend(path)
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13.5))
                        .frame(width: 20, height: 20)
                }
                .buttonStyle(.plain)
                .foregroundColor(.secondary)
                .help("重新发送")
                .accessibilityLabel("重新发送")
            }
        }
    }
}

private struct IncomingFileOfferSheet: View {
    let offer: PendingFileOffer
    let defaultDirectory: URL
    let accept: (URL) -> Void
    let reject: () -> Void

    @State private var selectedDirectory: URL?

    private var activeDirectory: URL {
        selectedDirectory ?? defaultDirectory
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "arrow.down.doc.fill")
                    .font(.title2)
                    .foregroundColor(.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("收到文件传输请求")
                        .font(.title3.weight(.bold))
                    Text("来自已认证设备：\(offer.peerName)")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                Spacer()
            }

            Divider()

            Text("共 \(offer.files.count) 个文件，合计 \(ByteCountFormatter.string(fromByteCount: Int64(min(offer.totalBytes, UInt64(Int64.max))), countStyle: .file))（确认前不会写入文件内容，同名文件将自动重命名保留原文件）：")
                .font(.caption)
                .foregroundColor(.secondary)

            ThinScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(offer.files) { file in
                        HStack {
                            Image(systemName: "doc")
                                .foregroundColor(.secondary)
                            Text(file.fileName)
                                .font(.callout)
                                .lineLimit(1)
                            Spacer()
                            Text(ByteCountFormatter.string(fromByteCount: Int64(min(file.size, UInt64(Int64.max))), countStyle: .file))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            // 按文件数量自适应高度（单文件时不再占满 160pt），超过 160pt 后滚动。
            .frame(height: min(CGFloat(offer.files.count) * 34 + 20, 160))
            .padding(10)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
            .clipShape(RoundedRectangle(cornerRadius: 10))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("保存位置")
                        .font(.caption.weight(.medium))
                    Text(activeDirectory.path)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                Button("选择其他位置…") {
                    let panel = NSOpenPanel()
                    panel.canChooseFiles = false
                    panel.canChooseDirectories = true
                    panel.canCreateDirectories = true
                    panel.allowsMultipleSelection = false
                    panel.directoryURL = activeDirectory
                    if panel.runModal() == .OK, let url = panel.url {
                        selectedDirectory = url
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Divider()

            HStack {
                Button("拒绝", role: .destructive, action: reject)
                    .buttonStyle(.bordered)
                Spacer()
                Button("确认接收全部") {
                    accept(activeDirectory)
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(Color.accentColor.opacity(0.45), lineWidth: 1.5)
        )
    }
}

private struct DiscoveryView: View {
    let goBack: () -> Void
    let openManualConnect: () -> Void
    let openSettings: () -> Void
    let openSystemPermissions: () -> Void
    let pairingModeActive: Bool
    let pairingRemainingSeconds: Int
    let discoveryStatus: LanDiscoveryStatus
    let awdlP2PEnabled: Bool
    let awdlState: AwdlTransportState
    let candidates: [DiscoveredCandidate]
    let scanPlan: DiscoveryScanPlanState
    let runtimeNotice: String?
    /// 当前是否真的有一次配对握手在进行；只依据该状态展示“连接中”，避免失败后徽标一直残留。
    let pairingConnectionInProgress: Bool
    let relayStatus: RelayStatusModel
    let relayEnabled: Bool
    let relayPairingAvailable: Bool
    let relayPairingPeers: [RelayPairingPeerInfo]
    let deviceRelayPairingPeers: [DeviceRelayPairingPeer]
    let deviceRelayLabel: (String) -> String
    let localPrefix: String?
    let enterPairingMode: () -> Void
    let exitPairingMode: () -> Void
    let refreshScanPlan: () -> Void
    let onSelectCandidate: (DiscoveredCandidate) -> Void
    let onSelectRelayPeer: (String) -> Void
    let onSelectDeviceRelayPeer: (DeviceRelayPairingPeer) -> Void

    @State private var connectingCandidateId: String?

    private var deviceRelayPairingSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("设备中继配对候选（未认证）")
                .font(.headline)
            if !pairingModeActive {
                Text("开启配对模式后，可通过双方都已配对并直连的中继设备互相发现。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else if deviceRelayPairingPeers.isEmpty {
                Text("暂无经设备中继发现的候选。请确认对方也已开启配对模式。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(deviceRelayPairingPeers) { candidate in
                    HStack(spacing: 8) {
                        Image(systemName: TransportKindModel.deviceRelay.systemImageName)
                            .foregroundStyle(Color.accentColor)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(candidate.title)
                                .font(.callout.weight(.semibold))
                                .lineLimit(1)
                                .help(candidate.title)
                            Text(deviceRelayLabel(candidate.via))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("设备 ID 前缀 \(candidate.peer.prefix(16)) · 未认证")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        Spacer(minLength: 4)
                        Button("发起配对") { onSelectDeviceRelayPeer(candidate) }
                            .buttonStyle(.bordered)
                            .disabled(pairingConnectionInProgress)
                    }
                    .padding(10)
                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// 已在 Relay 配对候选中展示的同一设备不再重复出现在局域网候选列表。
    private var lanCandidates: [DiscoveredCandidate] {
        let relayPrefixes = Set(relayPairingPeers.map { $0.didPrefix.lowercased() })
        let relayNames = Set(
            relayPairingPeers.compactMap { peer -> String? in
                let name = (peer.displayName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return name.isEmpty ? nil : name
            }
        )
        return candidates.filter { candidate in
            if let did = candidate.deviceIdPrefix?.lowercased(), !did.isEmpty,
               relayPrefixes.contains(did) {
                return false
            }
            if (candidate.deviceIdPrefix?.isEmpty ?? true), relayNames.contains(candidate.displayName) {
                return false
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button(action: goBack) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 16, weight: .semibold))
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("返回设备列表")
                .accessibilityLabel("返回设备列表")

                Text("发现并配对设备")
                    .font(.system(size: 20, weight: .bold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 18)

            Divider()

            ThinScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // 配对模式单调计时与开关卡片
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(alignment: .center) {
                            Image(systemName: pairingModeActive ? "dot.radiowaves.left.and.right" : "antenna.radiowaves.left.and.right.slash")
                                .font(.title2)
                                .foregroundColor(pairingModeActive ? .accentColor : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pairingModeActive ? "配对模式已开启" : "配对模式未开启")
                                    .font(.headline)
                                Text(pairingModeActive
                                     ? "剩余有效时间 \(formatCountdown(pairingRemainingSeconds))（单调计时，防系统时间回拨）"
                                     : "仅在双方均开启配对模式时才允许发现未知设备与配对握手")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                        }

                        if pairingModeActive {
                            ProgressView(value: Double(min(pairingRemainingSeconds, 180)), total: 180.0)
                                .tint(.accentColor)
                            HStack(spacing: 10) {
                                Button("关闭配对模式", role: .destructive, action: exitPairingMode)
                                    .buttonStyle(.bordered)
                                Button("重新计时 3 分钟", action: enterPairingMode)
                                    .buttonStyle(.bordered)
                            }
                        } else {
                            Button(action: enterPairingMode) {
                                Label("开启配对模式（3 分钟）", systemImage: "play.circle")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                        }
                        if #available(macOS 15, *) {
                            Text("发现附近设备需要本地网络访问。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("查看系统权限", action: openSystemPermissions)
                                .buttonStyle(.link)
                        }
                    }
                    .padding(16)
                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    // AWDL 点对点状态提示（区分已关闭 / Wi-Fi 未开启 / 系统不支持 / 已就绪，绝不阻塞基础 Bonjour 与手动连接）
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: awdlStatusIcon)
                            .foregroundColor(awdlStatusColor)
                            .padding(.top, 2)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text("AWDL 点对点直连")
                                    .font(.callout.weight(.semibold))
                                Text(awdlEffectiveState.shortLabel)
                                    .font(.caption2.weight(.medium))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(awdlStatusColor.opacity(0.14))
                                    .foregroundColor(awdlStatusColor)
                                    .clipShape(Capsule())
                            }
                            Text(awdlEffectiveState.bannerMessage)
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 4)
                        if !awdlP2PEnabled {
                            Button("前往设置", action: openSettings)
                                .controlSize(.small)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.5))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    // Bonjour 与 AWDL 候选设备列表（始终标记未授信）
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("局域网候选设备（未认证）")
                                .font(.headline)
                            Spacer()
                            Text("点击发起短码核对")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }

                        if !pairingModeActive {
                            Text("配对模式关闭时不会广播或发现未知设备。")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        } else {
                            if !lanCandidates.isEmpty {
                                ForEach(lanCandidates) { candidate in
                                    Button {
                                        connectingCandidateId = candidate.id
                                        onSelectCandidate(candidate)
                                    } label: {
                                        HStack {
                                            VStack(alignment: .leading, spacing: 3) {
                                                HStack(spacing: 6) {
                                                    Text(candidate.displayName)
                                                        .font(.headline)
                                                    if candidate.source == .awdl {
                                                        Text("AWDL")
                                                            .font(.caption2.weight(.semibold))
                                                            .padding(.horizontal, 6)
                                                            .padding(.vertical, 2)
                                                            .background(Color.accentColor.opacity(0.15))
                                                            .foregroundColor(.accentColor)
                                                            .clipShape(Capsule())
                                                    }
                                                }
                                                Text(candidate.subtitleDescription)
                                                    .font(.caption)
                                                    .foregroundColor(.secondary)
                                            }
                                            Spacer()
                                            if connectingCandidateId == candidate.id && pairingConnectionInProgress {
                                                Text("连接中")
                                                    .font(.caption)
                                                    .padding(.horizontal, 8)
                                                    .padding(.vertical, 3)
                                                    .background(Color.accentColor.opacity(0.15))
                                                    .foregroundColor(.accentColor)
                                                    .clipShape(Capsule())
                                            } else {
                                                Text("发起配对")
                                                    .font(.caption)
                                                    .padding(.horizontal, 8)
                                                    .padding(.vertical, 3)
                                                    .background(Color.orange.opacity(0.15))
                                                    .foregroundColor(.orange)
                                                    .clipShape(Capsule())
                                            }
                                        }
                                        .padding(12)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color(nsColor: .textBackgroundColor))
                                        .clipShape(RoundedRectangle(cornerRadius: 12))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 12)
                                                .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
                                        )
                                    }
                                    .buttonStyle(.plain)
                                }
                            } else {
                                switch discoveryStatus {
                                case .idle, .browsing:
                                    HStack(spacing: 8) {
                                        ProgressView()
                                            .controlSize(.small)
                                        Text(awdlP2PEnabled
                                             ? "正在通过 AWDL 点对点与 Bonjour（_dropcat._tcp）搜索处于配对模式的抛猫设备…"
                                             : "正在通过 Bonjour（_dropcat._tcp）搜索同一局域网内处于配对模式的抛猫设备…")
                                            .font(.callout)
                                            .foregroundColor(.secondary)
                                    }
                                case .waitingPermission(let message):
                                    Text(message)
                                        .font(.callout)
                                        .foregroundColor(.orange)
                                case .failed(let message):
                                    Text(message)
                                        .font(.callout)
                                        .foregroundColor(.red)
                                }
                            }
                        }

                        if let runtimeNotice {
                            Text(runtimeNotice)
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.accentColor.opacity(0.08))
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                        }
                    }

                    deviceRelayPairingSection

                    // 同一公网 Relay 上的配对模式设备：仅展示 16 位前缀。
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("同一公网中继上的配对模式设备（未认证）")
                                .font(.headline)
                            Spacer()
                            if let localPrefix {
                                Text("本机前缀 \(String(localPrefix.prefix(8)))…")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                                    .textSelection(.enabled)
                            }
                        }

                        if !pairingModeActive {
                            Text("开启配对模式后，可在同一 Relay 上发现其他同样处于配对模式的设备。")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        } else if !relayEnabled {
                            Text("公网中继未启用：请在「设置 → 公网中继发现」中开启并填写 wss:// 地址，即可跨网络发现并配对。")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        } else if !relayStatus.online {
                            Text("中继未连接（\(relayStatus.state.displayText)）。请检查地址、网络与证书，或先测试连接。")
                                .font(.callout)
                                .foregroundColor(.orange)
                        } else if !relayPairingAvailable {
                            Text("当前 Relay 服务端协议版本过旧，中继配对不可用；请升级 Relay 服务端。")
                                .font(.callout)
                                .foregroundColor(.orange)
                        } else if relayPairingPeers.isEmpty {
                            HStack(spacing: 8) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("正在等待同一 Relay 上的其他配对模式设备…")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                            }
                        } else {
                            ForEach(relayPairingPeers, id: \.didPrefix) { peer in
                                let name = (peer.displayName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                                Button {
                                    onSelectRelayPeer(peer.didPrefix)
                                } label: {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 3) {
                                            HStack(spacing: 6) {
                                                Text(name.isEmpty ? String(peer.didPrefix.prefix(8)) + "…" : name)
                                                    .font(name.isEmpty ? .headline.monospaced() : .headline)
                                                Text("公网中继")
                                                    .font(.caption2.weight(.semibold))
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.blue.opacity(0.15))
                                                    .foregroundColor(.blue)
                                                    .clipShape(Capsule())
                                            }
                                            Text(name.isEmpty ? "设备 ID 前缀 \(peer.didPrefix)（请与对端核对）" : "广播名称 · 设备 ID 前缀 \(peer.didPrefix)（请与对端核对）")
                                                .font(.caption.monospaced())
                                                .foregroundColor(.secondary)
                                                .textSelection(.enabled)
                                        }
                                        Spacer()
                                        Text("经中继发起配对")
                                            .font(.caption)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(Color.orange.opacity(0.15))
                                            .foregroundColor(.orange)
                                            .clipShape(Capsule())
                                    }
                                    .padding(12)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color(nsColor: .textBackgroundColor))
                                    .clipShape(RoundedRectangle(cornerRadius: 12))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 12)
                                            .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1)
                                    )
                                }
                                .buttonStyle(.plain)
                                .disabled(pairingConnectionInProgress)
                            }
                        }
                    }

                    // 多网卡受限 IPv4 扫描范围摘要
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("多网卡受限 IPv4 扫描范围")
                                .font(.headline)
                            Spacer()
                            Button("刷新范围", action: refreshScanPlan)
                                .controlSize(.small)
                                .disabled(scanPlan == .loading)
                        }

                        switch scanPlan {
                        case .idle, .loading:
                            Text("正在计算受限局域网扫描范围…")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        case .failed:
                            Text("无法读取本机网络接口，请检查系统网络状态或使用手动连接。")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        case .loaded(let plan):
                            Text("总目标上限：\(plan.totalTargets)（并发 ≤ \(plan.maxConcurrency)，速率 ≤ \(plan.maxProbesPerSecond)/秒）；已跳过 \(plan.skippedInterfaces) 个回环/公网/IPv6 接口。")
                                .font(.caption)
                                .foregroundColor(.secondary)

                            if plan.interfaces.isEmpty {
                                Text("未检测到可扫描的 RFC 1918 私网或链路本地 IPv4 接口。")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                            } else {
                                ForEach(plan.interfaces) { item in
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text("\(item.interfaceName) · \(item.localIP)/\(item.originalPrefix)")
                                            .font(.callout.weight(.medium))
                                        let restrictionText = item.subnetRestricted
                                            ? "大网段已收窄至 /\(item.effectivePrefix)"
                                            : "网段 /\(item.effectivePrefix)"
                                        let budgetText = item.droppedByBudget > 0
                                            ? "，按全局上限截断 \(item.droppedByBudget) 个地址"
                                            : ""
                                        Text("\(restrictionText)，计划探测 \(item.plannedCount) 个候选\(budgetText)")
                                            .font(.caption)
                                            .foregroundColor(.secondary)
                                    }
                                    .padding(10)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.45))
                                    .clipShape(RoundedRectangle(cornerRadius: 10))
                                }
                            }
                        }
                    }

                    Button(action: openManualConnect) {
                        Label("搜不到设备？改用手动 IP / 端口连接", systemImage: "network")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
                .padding(24)
            }
        }
        .onAppear {
            refreshScanPlan()
        }
        .onChange(of: pairingConnectionInProgress) { inProgress in
            // 握手结束（成功、失败或取消）后立即清除“连接中”徽标，避免卡片一直显示历史状态。
            if !inProgress {
                connectingCandidateId = nil
            }
        }
        .onChange(of: pairingModeActive) { active in
            if !active {
                connectingCandidateId = nil
            }
        }
    }

    private var awdlEffectiveState: AwdlTransportState {
        awdlP2PEnabled ? awdlState : .disabled
    }

    private var awdlStatusIcon: String {
        switch awdlEffectiveState {
        case .disabled:
            return "wifi.slash"
        case .idle:
            return "dot.radiowaves.left.and.right"
        case .listening, .connecting, .active:
            return "antenna.radiowaves.left.and.right"
        case .unavailable:
            return "exclamationmark.triangle"
        }
    }

    private var awdlStatusColor: Color {
        switch awdlEffectiveState {
        case .disabled, .idle:
            return .secondary
        case .listening, .connecting, .active:
            return .accentColor
        case .unavailable:
            return .orange
        }
    }
}

private struct ManualConnectView: View {
    let goBack: () -> Void
    let openDiscovery: () -> Void
    let pairingModeActive: Bool
    let pairingRemainingSeconds: Int
    let runtimeNotice: String?
    let enterPairingMode: () -> Void
    let connectPairing: (ManualEndpoint) async -> Bool

    @State private var hostText = ""
    @State private var portText = "47890"
    @State private var feedbackMessage: String?
    @State private var feedbackIsError = false
    @State private var isConnecting = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button(action: goBack) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 16, weight: .semibold))
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("返回设备列表")
                .accessibilityLabel("返回设备列表")

                Text("手动连接")
                    .font(.system(size: 20, weight: .bold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 18)

            Divider()

            ThinScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text("当跨子网、路由器隔离或 Bonjour 受限时，可手动输入对端 IP 地址与端口。手动地址仅作为未授信候选，不替代双方短码核对与公钥认证。")
                        .font(.callout)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    if !pairingModeActive {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("当前未开启配对模式")
                                .font(.callout.weight(.semibold))
                                .foregroundColor(.orange)
                            Text("首次配对要求双方均处于有效配对模式。")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Button("先开启配对模式（3 分钟）", action: enterPairingMode)
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    } else {
                        Text("配对模式有效中（剩余 \(formatCountdown(pairingRemainingSeconds))）")
                            .font(.caption)
                            .foregroundColor(.accentColor)
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        Text("对端 IP 地址（IPv4 或 IPv6）")
                            .font(.callout.weight(.medium))
                        TextField("例如 192.168.1.23", text: $hostText)
                            .textFieldStyle(.roundedBorder)

                        Text("端口")
                            .font(.callout.weight(.medium))
                        TextField("1 - 65535", text: $portText)
                            .textFieldStyle(.roundedBorder)
                    }

                    Button {
                        initiateManualPairing()
                    } label: {
                        Label(isConnecting ? "正在发起安全握手…" : "发起安全配对连接", systemImage: "lock.shield")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(isConnecting)

                    if let feedbackMessage {
                        Text(feedbackMessage)
                            .font(.callout)
                            .foregroundColor(feedbackIsError ? .red : .secondary)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background((feedbackIsError ? Color.red : Color.accentColor).opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    } else if let runtimeNotice {
                        Text(runtimeNotice)
                            .font(.callout)
                            .foregroundColor(feedbackIsError ? .red : .secondary)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background((feedbackIsError ? Color.red : Color.accentColor).opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    Button("查看自动发现与扫描范围", action: openDiscovery)
                        .buttonStyle(.bordered)
                }
                .padding(24)
            }
        }
    }

    private func initiateManualPairing() {
        switch ManualEndpointParser.parse(host: hostText, port: portText) {
        case .failure(let error):
            feedbackIsError = true
            feedbackMessage = error.localizedDescription
        case .success(let endpoint):
            if !pairingModeActive {
                feedbackIsError = true
                feedbackMessage = "地址 \(endpoint.formatted) 格式有效，但本机未开启配对模式，已阻止发起未授权首次配对。"
            } else {
                isConnecting = true
                feedbackIsError = false
                feedbackMessage = "正在向 \(endpoint.formatted) 发起双向 TLS 1.3 + Matrix SAS 安全配对握手…"
                Task {
                    let ok = await connectPairing(endpoint)
                    isConnecting = false
                    if ok {
                        feedbackIsError = false
                        feedbackMessage = "已向 \(endpoint.formatted) 发起配对连接，请在页面上方核对双方短码。"
                    } else {
                        feedbackIsError = true
                        feedbackMessage = nil
                    }
                }
            }
        }
    }
}

private struct PairingConfirmationSheet: View {
    let state: ActivePairingState
    let confirm: () -> Void
    let reject: () -> Void
    let close: () -> Void

    private var titleText: String {
        switch state.phase {
        case .handshaking:
            return "正在建立安全配对握手"
        case .awaitingConfirmation:
            return "核对双方配对短码"
        case .commitUncertain:
            return "配对提交状态不确定"
        case .completed:
            return "设备配对成功"
        case .failed:
            return "设备配对失败"
        case .idle:
            return "设备配对"
        }
    }

    private var headerIcon: String {
        switch state.phase {
        case .handshaking:
            return "lock.rotation"
        case .awaitingConfirmation:
            return "checkmark.shield"
        case .commitUncertain:
            return "exclamationmark.triangle"
        case .completed:
            return "checkmark.circle.fill"
        case .failed:
            return "xmark.octagon.fill"
        case .idle:
            return "lock.shield"
        }
    }

    /// Relay/AWDL 配对走临时回环桥接，界面不要把 127.0.0.1 当成真实地址展示。
    private var displayPeerAddress: String {
        let trimmed = state.peerAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("127.0.0.1:")
            || trimmed.hasPrefix("[::1]:")
            || trimmed.hasPrefix("::1:") {
            return "中继配对"
        }
        return trimmed
    }

    private var headerTint: Color {
        switch state.phase {
        case .completed:
            return .green
        case .failed:
            return .red
        case .commitUncertain:
            return .orange
        default:
            return .accentColor
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                Image(systemName: headerIcon)
                    .font(.system(size: 26))
                    .foregroundColor(headerTint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(titleText)
                        .font(.title3.weight(.bold))
                    if !state.detail.isEmpty {
                        Text(state.detail)
                            .font(.callout)
                            .foregroundColor(.secondary)
                    }
                }
                Spacer()
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("对端设备")
                        .foregroundColor(.secondary)
                    Spacer()
                    Text(state.peerName.isEmpty ? "正在识别…" : state.peerName)
                        .fontWeight(.medium)
                }
                if !state.peerAddress.isEmpty {
                    HStack {
                        Text("连接地址")
                            .foregroundColor(.secondary)
                        Spacer()
                        Text(displayPeerAddress)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                if !state.peerId.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("对端公钥 SHA-256 指纹")
                            .foregroundColor(.secondary)
                        Text(state.peerId)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundColor(.primary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.top, 2)
                }
            }
            .font(.callout)
            .padding(14)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
            .clipShape(RoundedRectangle(cornerRadius: 12))

            if state.phase == .handshaking {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("正在完成双向 TLS 1.3 证书验证与 Matrix SAS 短码派生…")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
            }

            if !state.sasCode.isEmpty && (state.phase == .awaitingConfirmation || state.phase == .commitUncertain || state.phase == .completed) {
                VStack(spacing: 8) {
                    Text("安全核对短码（Matrix SAS）")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text(state.sasCode)
                        .font(.system(size: 28, weight: .bold, design: .monospaced))
                        .tracking(1.5)
                        .foregroundColor(.primary)
                        .textSelection(.enabled)
                    Text("请与对端设备屏幕核对以上 4 位短码，确认完全一致后再点击确认。")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
                .padding(.horizontal, 12)
                .background(Color.accentColor.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }

            if state.phase == .awaitingConfirmation || state.phase == .commitUncertain || state.phase == .completed {
                HStack(spacing: 10) {
                    confirmationPill(
                        title: state.localConfirmed ? "本机已确认" : "等待本机确认",
                        confirmed: state.localConfirmed
                    )
                    confirmationPill(
                        title: state.peerConfirmed ? "对方已确认" : "等待对方确认",
                        confirmed: state.peerConfirmed
                    )
                    Spacer()
                }
            }

            Divider()

            HStack(spacing: 10) {
                switch state.phase {
                case .handshaking:
                    Spacer()
                    Button("拒绝并断开", role: .destructive, action: reject)
                        .buttonStyle(.bordered)
                case .awaitingConfirmation:
                    Button("拒绝并断开", role: .destructive, action: reject)
                        .buttonStyle(.bordered)
                    Spacer()
                    Button("确认短码一致", action: confirm)
                        .buttonStyle(.borderedProminent)
                        .disabled(state.localConfirmed)
                case .completed, .failed, .commitUncertain, .idle:
                    Spacer()
                    Button("关闭", action: close)
                        .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(headerTint.opacity(0.45), lineWidth: 1.5)
        )
    }

    private func confirmationPill(title: String, confirmed: Bool) -> some View {
        HStack(spacing: 5) {
            Image(systemName: confirmed ? "checkmark.circle.fill" : "clock")
                .font(.caption)
            Text(title)
                .font(.caption.weight(.medium))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background((confirmed ? Color.green : Color.orange).opacity(0.14))
        .foregroundColor(confirmed ? .green : .orange)
        .clipShape(Capsule())
    }
}

private struct SettingsView: View {
    @ObservedObject var core: CoreBridge
    let goBack: () -> Void
    let networkInfo: NetworkInfoState
    let hostname: String?
    let deviceName: String?
    let listenPort: UInt16
    let localIdentity: LocalIdentityState
    let appSettings: AppSettingsModel
    let effectiveDownloadDir: String
    let downloadDirectoryNotice: String?
    let logFileURL: URL
    let loginItemStatus: SystemCapabilityStatus
    let openSystemPermissions: () -> Void
    let refreshNetwork: () -> Void
    let refreshIdentity: () -> Void
    let refreshSettings: () -> Void
    let saveSettings: (AppSettingsModel) async -> Bool
    let awdlP2PEnabled: Bool
    let awdlState: AwdlTransportState
    let setAwdlP2PEnabled: (Bool) -> Void
    let isSavingDeviceRelaySettings: Bool
    let setDeviceRelayEnabled: (Bool) -> Void
    let relayStatus: RelayStatusModel
    let relayTestOutcome: RelayTestOutcome?
    let isTestingRelay: Bool
    let saveRelaySettings: (Bool, String) async -> Bool
    let testRelayConnection: (String) -> Void
    let setLaunchAtLogin: (Bool) -> Void
    let setCustomDownloadDirectory: (URL?) -> Void
    let appVersion: String
    let updateState: UpdateCheckState
    let updateInstallState: UpdateInstallState
    let checkForUpdates: () -> Void
    let startUpdateInstall: (AppReleaseInfo) -> Void
    let cancelUpdateInstall: () -> Void
    let dismissUpdateInstallError: () -> Void
    let openReleasePage: (URL?) -> Void
    let openUpdateDownload: (AppReleaseInfo) -> Void

    @State private var draftDeviceName = ""
    @State private var draftRelayURL = ""
    @State private var editingDeviceName = false
    @State private var editingRelayURL = false
    @State private var deviceDetailsExpanded = false

    private var identityNeedsAttention: Bool {
        switch localIdentity {
        case .keyUnavailable, .failed:
            return true
        case .loading, .ready:
            return false
        }
    }

    private var showDeviceDetails: Bool {
        deviceDetailsExpanded || identityNeedsAttention
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button(action: goBack) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 16, weight: .semibold))
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("返回设备列表")
                .accessibilityLabel("返回设备列表")

                Text("设置")
                    .font(.system(size: 21, weight: .bold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 20)

            Divider()

            ThinScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    SettingsSection(title: "设备") {
                        DeviceAvatarSettingRow(core: core)
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "megaphone")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("广播展示名称（留空使用系统名）")
                                if editingDeviceName {
                                    TextField("留空使用系统名", text: $draftDeviceName)
                                        .textFieldStyle(.roundedBorder)
                                } else {
                                    Text(appSettings.deviceName?.isEmpty == false ? appSettings.deviceName! : "使用系统名")
                                        .foregroundColor(.secondary)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            if editingDeviceName {
                                Button {
                                    var updated = appSettings
                                    let clean = draftDeviceName.trimmingCharacters(in: .whitespacesAndNewlines)
                                    updated.deviceName = clean.isEmpty ? nil : clean
                                    Task {
                                        if await saveSettings(updated) {
                                            editingDeviceName = false
                                        }
                                    }
                                } label: {
                                    Image(systemName: "checkmark.circle.fill")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.accentColor)
                                .help("保存")
                                Button {
                                    editingDeviceName = false
                                } label: {
                                    Image(systemName: "xmark.circle")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.secondary)
                                .help("取消")
                            } else {
                                Button {
                                    draftDeviceName = appSettings.deviceName ?? ""
                                    editingDeviceName = true
                                } label: {
                                    Image(systemName: "pencil")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.secondary)
                                .help("编辑")
                            }
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                        Button {
                            guard !identityNeedsAttention else { return }
                            withAnimation(.easeInOut(duration: 0.16)) {
                                deviceDetailsExpanded.toggle()
                            }
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "info.circle")
                                    .frame(width: 20)
                                    .foregroundColor(identityNeedsAttention ? .orange : .secondary)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("设备与网络详情")
                                        .foregroundColor(.primary)
                                    Text(identityNeedsAttention
                                         ? "本机身份异常，请检查"
                                         : "监听端口 \(listenPort > 0 ? String(listenPort) : "未启动") · 身份指纹与网络接口")
                                        .font(.caption)
                                        .foregroundColor(identityNeedsAttention ? .orange : .secondary)
                                }
                                Spacer(minLength: 8)
                                Image(systemName: showDeviceDetails ? "chevron.down" : "chevron.right")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundColor(.secondary)
                            }
                            .font(.callout)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(identityNeedsAttention)
                        .accessibilityLabel(showDeviceDetails ? "收起设备与网络详情" : "展开设备与网络详情")
                        if showDeviceDetails {
                            Divider()
                                .padding(.leading, 46)
                            IdentitySettingRow(state: localIdentity, refresh: refreshIdentity)
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: "network")
                                    .frame(width: 20)
                                    .foregroundColor(.secondary)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("本机监听端口")
                                    Text(verbatim: listenPort > 0 ? String(listenPort) : "未启动")
                                        .foregroundColor(.secondary)
                                        .textSelection(.enabled)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .font(.callout)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 13)
                            HStack(spacing: 12) {
                                Image(systemName: "desktopcomputer")
                                    .frame(width: 20)
                                    .foregroundColor(.secondary)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("系统设备名称")
                                    Text(deviceName ?? (networkInfo == .loading ? "正在读取…" : "不可用"))
                                        .foregroundColor(.secondary)
                                        .textSelection(.enabled)
                                }
                                Spacer(minLength: 8)
                                Text("仅供展示")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            .font(.callout)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 13)
                            HStack(spacing: 12) {
                                Image(systemName: "desktopcomputer")
                                    .frame(width: 20)
                                    .foregroundColor(.secondary)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("系统主机名")
                                    Text(hostname ?? (networkInfo == .loading ? "正在读取…" : "不可用"))
                                        .foregroundColor(.secondary)
                                        .textSelection(.enabled)
                                }
                                Spacer(minLength: 8)
                                Text("仅供展示")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            .font(.callout)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 13)
                            NetworkSettingRow(state: networkInfo, refresh: refreshNetwork)
                        }
                    }

                    SettingsSection(title: "点对点直连") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "antenna.radiowaves.left.and.right")
                                .frame(width: 20)
                                .foregroundColor(awdlP2PEnabled ? .accentColor : .secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("AWDL 点对点直连")
                                Text("仅 Apple 设备可用，通过点对点 Wi-Fi 绕过接入点隔离直连，不经过任何中继服务器；部分企业网络或 MDM 策略可能限制 AWDL。关闭后立即停止广播与新建连接，进行中的传输保持至自然断开。")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                Text("当前状态：\((awdlP2PEnabled ? awdlState : .disabled).shortLabel)")
                                    .font(.caption)
                                    .foregroundColor(awdlP2PEnabled ? .secondary : .orange)
                            }
                            Spacer(minLength: 8)
                            Toggle("", isOn: Binding(
                                get: { awdlP2PEnabled },
                                set: { setAwdlP2PEnabled($0) }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    SettingsSection(title: "设备中继") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: TransportKindModel.deviceRelay.systemImageName)
                                .frame(width: 20)
                                .foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("允许本设备作为中继")
                                Text("默认开启。为其他已配对设备转发密文会占用本机带宽。关闭后立即停止提供转发，不影响本机借用其他设备中继或使用公网中继。")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                if !appSettings.deviceRelaySettingsAvailable {
                                    Button("重新读取设备中继设置", action: refreshSettings)
                                        .buttonStyle(.link)
                                        .font(.caption)
                                }
                            }
                            Spacer(minLength: 8)
                            Toggle("允许本设备作为中继", isOn: Binding(
                                get: { appSettings.deviceRelayEnabled && appSettings.deviceRelaySettingsAvailable },
                                set: setDeviceRelayEnabled
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .disabled(!appSettings.deviceRelaySettingsAvailable || isSavingDeviceRelaySettings)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    SettingsSection(title: "公网中继发现") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "network")
                                .frame(width: 20)
                                .foregroundColor(appSettings.relayEnabled ? .accentColor : .secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("启用公网中继发现与配对")
                                Text("默认关闭。开启后经 WSS 交换已配对设备的候选地址；本机处于配对模式时，同一 Relay 上其他配对模式设备也可互相发现并发起首次配对。优先走 AWDL 与局域网直连，绝不上报聊天内容、文件名或备注。")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                HStack(spacing: 8) {
                                    Text("连接状态：\(relayStatus.state.displayText)")
                                        .font(.caption)
                                        .foregroundColor(relayStatus.online ? .green : .secondary)
                                    if relayStatus.online {
                                        Text("已匹配 \(relayStatus.matchedPeers) 台设备")
                                            .font(.caption)
                                            .foregroundColor(.secondary)
                                    }
                                }
                                if relayStatus.dailyBudgetBytes > 0 {
                                    Text("今日流量：\(formatByteSize(Int64(min(relayStatus.usedBytesToday, UInt64(Int64.max))))) / \(formatByteSize(Int64(min(relayStatus.dailyBudgetBytes, UInt64(Int64.max)))))")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                                if let err = relayStatus.lastError, !err.isEmpty, !relayStatus.online, appSettings.relayEnabled {
                                    Text(err)
                                        .font(.caption2)
                                        .foregroundColor(.orange)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            Spacer(minLength: 8)
                            Toggle("", isOn: Binding(
                                get: { appSettings.relayEnabled },
                                set: { enabled in
                                    let urlToUse = draftRelayURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                        ? appSettings.relayURL
                                        : draftRelayURL
                                    Task { _ = await saveRelaySettings(enabled, urlToUse) }
                                }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        Divider()
                            .padding(.leading, 46)

                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "link")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                Text("中继服务地址（WSS）")
                                if editingRelayURL {
                                    TextField("wss://relay.example.com/ws", text: $draftRelayURL)
                                        .textFieldStyle(.roundedBorder)
                                } else {
                                    Text(appSettings.relayURL.isEmpty ? "未设置" : appSettings.relayURL)
                                        .foregroundColor(.secondary)
                                        .textSelection(.enabled)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            if editingRelayURL {
                                Button {
                                    Task {
                                        if await saveRelaySettings(appSettings.relayEnabled, draftRelayURL) {
                                            editingRelayURL = false
                                        }
                                    }
                                } label: {
                                    Image(systemName: "checkmark.circle.fill")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.accentColor)
                                .help("保存")
                                Button {
                                    editingRelayURL = false
                                } label: {
                                    Image(systemName: "xmark.circle")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.secondary)
                                .help("取消")
                            } else {
                                Button {
                                    draftRelayURL = appSettings.relayURL
                                    editingRelayURL = true
                                } label: {
                                    Image(systemName: "pencil")
                                }
                                .buttonStyle(.plain)
                                .foregroundColor(.secondary)
                                .help("编辑")
                            }
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        Divider()
                            .padding(.leading, 46)

                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "bolt.horizontal")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("连接诊断")
                                if let outcome = relayTestOutcome {
                                    Text(outcome.message)
                                        .font(.caption)
                                        .foregroundColor(outcome.ok ? .green : .orange)
                                        .fixedSize(horizontal: false, vertical: true)
                                } else {
                                    Text("检测域名可达性、TLS 证书与协议版本，不影响当前连接")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            Spacer(minLength: 8)
                            Button(isTestingRelay ? "测试中…" : "测试连接") {
                                let urlToTest = draftRelayURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    ? appSettings.relayURL
                                    : draftRelayURL
                                testRelayConnection(urlToTest)
                            }
                            .controlSize(.small)
                            .disabled(isTestingRelay)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    SettingsSection(title: "文件") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "folder")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("默认保存位置")
                                Text(effectiveDownloadDir)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .textSelection(.enabled)
                                if let downloadDirectoryNotice {
                                    Text(downloadDirectoryNotice)
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                            Spacer(minLength: 8)
                            HStack(spacing: 6) {
                                Button("选择…") {
                                    let panel = NSOpenPanel()
                                    panel.canChooseFiles = false
                                    panel.canChooseDirectories = true
                                    panel.canCreateDirectories = true
                                    panel.allowsMultipleSelection = false
                                    if panel.runModal() == .OK, let url = panel.url {
                                        setCustomDownloadDirectory(url)
                                    }
                                }
                                .controlSize(.small)
                                if appSettings.downloadDirectory != nil {
                                    Button("恢复默认") {
                                        setCustomDownloadDirectory(nil)
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        HStack(spacing: 12) {
                            Image(systemName: "arrow.down.doc")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("接收文件前确认")
                                Text(appSettings.fileTransferPrompt
                                     ? "每次接收前确认；同名自动重命名不覆盖"
                                     : "自动接收并保存到默认保存位置；同名自动重命名不覆盖")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer(minLength: 8)
                            Toggle("", isOn: Binding(
                                get: { appSettings.fileTransferPrompt },
                                set: { newValue in
                                    var updated = appSettings
                                    updated.fileTransferPrompt = newValue
                                    Task { _ = await saveSettings(updated) }
                                }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    WebModeSettingsSection(core: core)

                    SettingsSection(title: "系统") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "lock.shield")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("系统权限")
                                Text("查看权限状态和授权方式")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer(minLength: 8)
                            Button("查看", action: openSystemPermissions)
                                .accessibilityLabel("查看系统权限")
                                .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "power")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("登录时启动")
                                Text("实际系统状态：\(loginItemStatus.label)")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            Toggle("", isOn: Binding(
                                get: { appSettings.launchAtLogin && loginItemStatus == .enabled },
                                set: { setLaunchAtLogin($0) }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        HStack(spacing: 12) {
                            Image(systemName: "menubar.rectangle")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            Text("关闭窗口后后台驻留菜单栏")
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Toggle("", isOn: Binding(
                                get: { appSettings.backgroundOnClose },
                                set: { enabled in
                                    var updated = appSettings
                                    updated.backgroundOnClose = enabled
                                    Task { _ = await saveSettings(updated) }
                                }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    SettingsSection(title: "日志与诊断") {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "doc.text.magnifyingglass")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("运行日志文件")
                                Text(logFileURL.path)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .textSelection(.enabled)
                                Text("仅记录脱敏连接/配对/传输事件，不记录私钥、会话密钥或消息明文。")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            Spacer(minLength: 8)
                            VStack(alignment: .trailing, spacing: 6) {
                                Button("在访达中显示") {
                                    if FileManager.default.fileExists(atPath: logFileURL.path) {
                                        NSWorkspace.shared.activateFileViewerSelecting([logFileURL])
                                    } else {
                                        NSWorkspace.shared.open(logFileURL.deletingLastPathComponent())
                                    }
                                }
                                .controlSize(.small)
                                Button("打开日志") {
                                    if FileManager.default.fileExists(atPath: logFileURL.path) {
                                        NSWorkspace.shared.open(logFileURL)
                                    }
                                }
                                .controlSize(.small)
                            }
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }

                    SettingsSection(title: "关于") {
                        HStack(spacing: 12) {
                            if let icon = DropCatAppIcon.image {
                                Image(nsImage: icon)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(width: 20, height: 20)
                                    .accessibilityHidden(true)
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text("抛猫（DropCat）")
                                Text("版本 \(appVersion) · 局域网安全文件与消息工具")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer(minLength: 8)
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)

                        Divider()
                            .padding(.leading, 46)

                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .frame(width: 20)
                                .foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("软件更新（GitHub Release）")
                                switch updateState {
                                case .idle:
                                    Text("点击右侧按钮从 GitHub 检查最新正式版本。")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                case .checking:
                                    HStack(spacing: 6) {
                                        ProgressView()
                                            .controlSize(.small)
                                        Text("正在连接 GitHub 检查最新版本…")
                                            .font(.caption)
                                            .foregroundColor(.secondary)
                                    }
                                case .upToDate(let current):
                                    Text("当前版本 v\(current) 已是最新版本。")
                                        .font(.caption)
                                        .foregroundColor(.green)
                                case .noPublishedRelease(let current):
                                    Text("当前版本 v\(current)，GitHub 尚未发布正式 Release。")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                case .failed(let message):
                                    Text(message)
                                        .font(.caption)
                                        .foregroundColor(.orange)
                                case .updateAvailable(let current, let release):
                                    Text("发现新版本 v\(release.version)（当前 v\(current)）")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(.accentColor)
                                    if !release.notes.isEmpty {
                                        Text(release.notes)
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                            .lineLimit(4)
                                    }
                                    if let statusText = updateInstallStatusText(updateInstallState) {
                                        Text(statusText)
                                            .font(.caption2)
                                            .foregroundColor(updateInstallState.isFailed ? .red : .secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    if case .downloading = updateInstallState {
                                        ProgressView(value: updateInstallState.progressFraction)
                                            .progressViewStyle(.linear)
                                            .tint(.accentColor)
                                    }
                                    HStack(spacing: 8) {
                                        switch updateInstallState {
                                        case .idle:
                                            if release.canAutoInstall {
                                                Button("下载并安装") {
                                                    startUpdateInstall(release)
                                                }
                                                .buttonStyle(.borderedProminent)
                                                .controlSize(.small)
                                            }
                                            Button("手动下载", action: { openUpdateDownload(release) })
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                        case .downloading:
                                            Button("取消下载", action: cancelUpdateInstall)
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                        case .verifying, .installing, .relaunching:
                                            EmptyView()
                                        case .failed:
                                            Button("重试") {
                                                startUpdateInstall(release)
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .controlSize(.small)
                                            Button("手动下载", action: { openUpdateDownload(release) })
                                                .buttonStyle(.bordered)
                                                .controlSize(.small)
                                            Button("忽略", action: dismissUpdateInstallError)
                                                .buttonStyle(.plain)
                                                .controlSize(.small)
                                        }
                                        Button("查看发布页") {
                                            openReleasePage(release.releasePageURL)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                    .padding(.top, 2)
                                }
                            }
                            Spacer(minLength: 8)
                            VStack(alignment: .trailing, spacing: 6) {
                                Button(updateState == .checking ? "检查中…" : "检查更新", action: checkForUpdates)
                                    .controlSize(.small)
                                    .disabled(updateState == .checking)
                                if case .failed = updateState {
                                    Button("打开发布页") {
                                        openReleasePage(nil)
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 13)
                    }
                }
                .padding(24)
            }
        }
        .onAppear {
            draftDeviceName = appSettings.deviceName ?? ""
            draftRelayURL = appSettings.relayURL
            refreshNetwork()
            if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil {
                refreshIdentity()
                refreshSettings()
            }
        }
        .onChange(of: appSettings.relayURL) { newURL in
            if draftRelayURL.isEmpty && !newURL.isEmpty {
                draftRelayURL = newURL
            }
        }
    }
}

private struct IdentitySettingRow: View {
    let state: LocalIdentityState
    let refresh: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "key")
                .frame(width: 20)
                .foregroundColor(.secondary)
            VStack(alignment: .leading, spacing: 4) {
                Text("本机设备身份（SHA-256 指纹）")
                switch state {
                case .loading:
                    Text("正在检查本机钥匙串身份…")
                        .foregroundColor(.secondary)
                case .ready(let identity):
                    Text(identity.deviceId)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                    Text(identity.protectionLevel == .secureEnclave ? "保护级别：安全隔区（不导出私钥）" : "保护级别：软件钥匙串（不导出私钥，非硬件隔离）")
                        .font(.caption)
                        .foregroundColor(.secondary)
                case .keyUnavailable(let expected, let detail):
                    Text(detail)
                        .foregroundColor(.orange)
                    if let expected {
                        Text("原身份指纹：\(expected)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundColor(.secondary)
                            .textSelection(.enabled)
                    }
                case .failed(let message):
                    Text(message)
                        .foregroundColor(.red)
                }
            }
            .font(.callout)
            Spacer(minLength: 8)
            Button("重试", action: refresh)
                .disabled(state == .loading)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 13)
    }
}

private struct NetworkSettingRow: View {
    let state: NetworkInfoState
    let refresh: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "network")
                .frame(width: 20)
                .foregroundColor(.secondary)
            VStack(alignment: .leading, spacing: 4) {
                Text("网络接口与 IP")
                switch state {
                case .loading:
                    Text("正在读取…")
                case .failed:
                    Text("无法读取网络接口，请重试")
                case .loaded(let addresses):
                    if addresses.isEmpty {
                        Text("未发现网络地址")
                    } else {
                        ForEach(Array(addresses.enumerated()), id: \.offset) { _, item in
                            Text("\(item.name): \(item.address)/\(item.prefix)\(item.isLoopback ? "（回环）" : "")")
                        }
                    }
                }
            }
            .font(.callout)
            .textSelection(.enabled)
            Spacer(minLength: 8)
            Button("刷新", action: refresh)
                .disabled(state == .loading)
                .accessibilityLabel("刷新网络接口和地址")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 13)
    }
}

private struct WebModeSettingsSection: View {
    @ObservedObject var core: CoreBridge
    @State private var showConfigSheet = false
    @State private var initialized = false
    @State private var copiedLink = false
    @State private var copiedResetTask: Task<Void, Never>?

    private func toggleWebEnabled(_ enabled: Bool) {
        var next = core.webSettings
        next.webEnabled = enabled
        Task { await core.applyWebConfig(next) }
    }

    private func copyBrowserLink() {
        Task {
            if await core.copyWebLink() {
                copiedLink = true
                copiedResetTask?.cancel()
                copiedResetTask = Task {
                    try? await Task.sleep(nanoseconds: 2_500_000_000)
                    guard !Task.isCancelled else { return }
                    await MainActor.run { copiedLink = false }
                }
            }
        }
    }

    var body: some View {
        SettingsSection(title: "Web 模式") {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "globe")
                    .frame(width: 20)
                    .foregroundColor(.secondary)
                VStack(alignment: .leading, spacing: 4) {
                    Text("启用本地 Web 模式")
                    if core.webStatus.running, let url = core.webStatus.url {
                        Text("运行中：\(url) · 活跃连接 \(core.webStatus.activeConnections) 个")
                            .font(.caption)
                            .foregroundColor(.green)
                    } else {
                        Text("仅绑定 127.0.0.1（端口 \(core.webSettings.webPort)）")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    if copiedLink {
                        Text("已复制浏览器链接（30 秒内有效，一次性）")
                            .font(.caption)
                            .foregroundColor(.green)
                    }
                    if let err = core.webConfigError, !err.isEmpty {
                        Text(err)
                            .font(.caption)
                            .foregroundColor(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                HStack(spacing: 4) {
                    Button {
                        showConfigSheet = true
                    } label: {
                        Image(systemName: "slider.horizontal.3")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.secondary)
                            .frame(width: 28, height: 26)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("端口与协议设置")
                    .accessibilityLabel("端口与协议设置")
                    .disabled(core.isUpdatingWebConfig)

                    Button(action: copyBrowserLink) {
                        Image(systemName: copiedLink ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(copiedLink ? .green : (core.webStatus.running ? .secondary : .secondary.opacity(0.45)))
                            .frame(width: 28, height: 26)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("复制浏览器链接（点击时生成一次性令牌）")
                    .accessibilityLabel("复制浏览器链接")
                    .disabled(!core.webStatus.running || core.isUpdatingWebConfig)

                    Button {
                        Task { await core.openWebInBrowser() }
                    } label: {
                        Image(systemName: "arrow.up.right.square")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(core.webStatus.running ? .accentColor : .secondary.opacity(0.45))
                            .frame(width: 28, height: 26)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("在浏览器中打开")
                    .accessibilityLabel("在浏览器中打开")
                    .disabled(!core.webStatus.running || core.isUpdatingWebConfig)

                    Toggle("", isOn: Binding(
                        get: { core.webSettings.webEnabled },
                        set: { enabled in toggleWebEnabled(enabled) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(core.isUpdatingWebConfig)
                }
            }
            .font(.callout)
            .padding(.horizontal, 14)
            .padding(.vertical, 13)
        }
        .sheet(isPresented: $showConfigSheet) {
            WebModeConfigSheet(core: core)
        }
        .onAppear {
            if !initialized {
                initialized = true
                Task { await core.refreshWebModeStatus() }
            }
        }
        .onDisappear {
            copiedResetTask?.cancel()
            copiedResetTask = nil
        }
    }
}

private struct WebModeConfigSheet: View {
    @ObservedObject var core: CoreBridge
    @Environment(\.dismiss) private var dismiss
    @State private var portText: String = "47891"
    @State private var tlsMode: String = "off"
    @State private var certPath: String = ""
    @State private var keyPath: String = ""
    @State private var validationError: String?

    private func syncFromCore() {
        portText = String(core.webSettings.webPort)
        tlsMode = core.webSettings.webTlsMode
        certPath = core.webSettings.webTlsCertPath ?? ""
        keyPath = core.webSettings.webTlsKeyPath ?? ""
        validationError = nil
    }

    private func saveAndApply() {
        let trimmedPort = portText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsedPort = UInt16(trimmedPort), parsedPort >= 1024 else {
            validationError = "端口需为 1024–65535 之间的整数。"
            return
        }
        validationError = nil
        let cleanCert = certPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanKey = keyPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let next = WebModeSettingsModel(
            webEnabled: core.webSettings.webEnabled,
            webPort: parsedPort,
            webTlsMode: tlsMode,
            webTlsCertPath: cleanCert.isEmpty ? nil : cleanCert,
            webTlsKeyPath: cleanKey.isEmpty ? nil : cleanKey
        )
        Task {
            let ok = await core.applyWebConfig(next)
            if ok {
                dismiss()
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("Web 模式端口与协议设置")
                    .font(.headline)
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("关闭")
            }

            Text("仅绑定 127.0.0.1 本机回环；未启用或无网页连接时不订阅也不转发业务消息。修改端口会变更浏览器来源，需要重新授予浏览器通知权限。")
                .font(.caption)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("回环端口")
                        .frame(width: 72, alignment: .leading)
                    TextField("47891", text: $portText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 120)
                        .disabled(core.isUpdatingWebConfig)
                }
                GridRow {
                    Text("传输协议")
                        .frame(width: 72, alignment: .leading)
                    Picker("", selection: $tlsMode) {
                        Text("HTTP / WS").tag("off")
                        Text("HTTPS / WSS（自签证书）").tag("self_signed")
                        Text("HTTPS / WSS（自定义 PEM）").tag("custom_pem")
                    }
                    .labelsHidden()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .disabled(core.isUpdatingWebConfig)
                }
            }

            if tlsMode == "custom_pem" {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("PEM 证书路径（.pem / .crt）", text: $certPath)
                        .textFieldStyle(.roundedBorder)
                    TextField("PEM 私钥路径（.pem / .key）", text: $keyPath)
                        .textFieldStyle(.roundedBorder)
                }
                .disabled(core.isUpdatingWebConfig)
            }

            if tlsMode == "self_signed" {
                HStack(spacing: 10) {
                    Button("一键生成自签证书") {
                        Task { _ = await core.generateWebSelfSignedCert() }
                    }
                    .disabled(core.isUpdatingWebConfig)
                    if let fp = core.webStatus.certFingerprint, !fp.isEmpty {
                        Text("指纹：\(fp.prefix(24))…")
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }

            if let fp = core.webStatus.certFingerprint, !fp.isEmpty, tlsMode != "self_signed" {
                Text("当前证书指纹：\(fp)")
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
                    .textSelection(.enabled)
            }

            if let err = validationError ?? core.webConfigError, !err.isEmpty {
                Text(err)
                    .font(.caption)
                    .foregroundColor(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack(spacing: 10) {
                if core.webStatus.running {
                    Button("撤销所有 Web 会话") {
                        Task { await core.revokeWebSessions() }
                    }
                    .disabled(core.isUpdatingWebConfig)
                }
                Spacer()
                Button("取消") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                Button("保存并应用") {
                    saveAndApply()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(core.isUpdatingWebConfig)
            }
        }
        .font(.callout)
        .padding(20)
        .frame(width: 440)
        .onAppear {
            syncFromCore()
        }
    }
}

private struct SettingsSection<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text(title)
                .font(.headline)
            VStack(alignment: .leading, spacing: 0) {
                content
            }
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
            .clipShape(RoundedRectangle(cornerRadius: 12))
        }
    }
}

private struct UnavailableSettingRow: View {
    let icon: String
    let title: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .frame(width: 20)
                .foregroundColor(.secondary)
            Text(title)
            Spacer(minLength: 8)
            Text("未实现")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 13)
        .accessibilityElement(children: .combine)
    }
}

private struct DeviceAvatarSettingRow: View {
    @ObservedObject var core: CoreBridge
    @State private var error: DeviceAvatarError?

    private var source: String {
        if core.hasCustomDeviceAvatar { return "自定义头像" }
        return core.localDeviceAvatar != nil ? "macOS 登录账户头像" : "默认图标"
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            DeviceAvatarIcon(avatar: core.localDeviceAvatar, size: 48).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text("本机头像").accessibilityAddTraits(.isHeader)
                Text(source).foregroundStyle(.secondary)
                Text("支持静态图与 GIF（≤ 256 KiB）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .help("头像会同步给支持此功能的设备。支持静态位图或 GIF，文件最大 256 KiB；GIF 最大 512 × 512 像素、120 帧。")
                HStack {
                    Button("选择图片…", action: chooseImage)
                        .accessibilityLabel("选择本机头像图片")
                    Button("恢复系统头像") {
                        error = nil
                        Task { error = await core.resetDeviceAvatar() }
                    }
                }
                .disabled(core.isUpdatingDeviceAvatar)
                if core.isUpdatingDeviceAvatar {
                    ProgressView().controlSize(.small).accessibilityLabel("正在更新设备头像")
                }
                if let error {
                    Label(error.message, systemImage: "exclamationmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                        .accessibilityElement(children: .combine)
                }
            }
            Spacer(minLength: 0)
        }
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 13)
    }

    private func chooseImage() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.image]
        panel.prompt = "设为头像"
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            Task { @MainActor in
                error = nil
                error = await core.importDeviceAvatar(from: url)
            }
        }
    }
}

struct DefaultConversationAvatar: View {
    var isGroup = false
    let size: CGFloat

    private static let direct = load("default-direct-avatar")
    private static let group = load("default-group-avatar")

    private static func load(_ name: String) -> NSImage? {
        Bundle.main.url(forResource: name, withExtension: "png").flatMap { NSImage(contentsOf: $0) }
    }

    var body: some View {
        Group {
            if let artwork = isGroup ? Self.group : Self.direct {
                Image(nsImage: artwork).resizable()
            }
        }
        .frame(width: size, height: size)
        .clipShape(Circle())
    }
}

private struct DeviceAvatarIcon: View {
    let avatar: DeviceAvatarImage?
    let size: CGFloat
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if let avatar, let first = avatar.frames.first {
                if avatar.frames.count > 1 && !reduceMotion {
                    AnimatedDeviceAvatar(avatar: avatar)
                        .allowsHitTesting(false)
                } else {
                    Image(decorative: first.image, scale: 1)
                        .resizable()
                        .scaledToFill()
                }
            } else {
                DefaultConversationAvatar(size: size)
            }
        }
        .frame(width: size, height: size)
        .background(Color.accentColor.opacity(0.13), in: Circle())
        .clipShape(Circle())
    }
}

private struct AnimatedDeviceAvatar: NSViewRepresentable {
    let avatar: DeviceAvatarImage

    func makeNSView(context: Context) -> AnimatedDeviceAvatarView {
        AnimatedDeviceAvatarView(frame: .zero)
    }

    func updateNSView(_ view: AnimatedDeviceAvatarView, context: Context) {
        view.configure(avatar)
    }
}

final class AnimatedDeviceAvatarView: NSView {
    private var avatar: DeviceAvatarImage?
    private let imageLayer = CALayer()
    private static let animationKey = "device-avatar-frames"

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.addSublayer(imageLayer)
        imageLayer.contentsGravity = .resizeAspectFill
        imageLayer.masksToBounds = true
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        imageLayer.frame = bounds
        imageLayer.cornerRadius = min(bounds.width, bounds.height) / 2
        CATransaction.commit()
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        updatePlayback()
    }

    override func viewDidHide() {
        super.viewDidHide()
        updatePlayback()
    }

    override func viewDidUnhide() {
        super.viewDidUnhide()
        updatePlayback()
    }

    func configure(_ avatar: DeviceAvatarImage) {
        guard self.avatar !== avatar else { return }
        self.avatar = avatar
        imageLayer.contents = avatar.frames.first?.image
        imageLayer.removeAnimation(forKey: Self.animationKey)
        updatePlayback()
    }

    var frameAnimation: CAKeyframeAnimation? {
        imageLayer.animation(forKey: Self.animationKey) as? CAKeyframeAnimation
    }

    private func updatePlayback() {
        guard window != nil, !isHiddenOrHasHiddenAncestor, let frames = avatar?.frames, frames.count > 1 else {
            imageLayer.removeAnimation(forKey: Self.animationKey)
            return
        }
        guard imageLayer.animation(forKey: Self.animationKey) == nil else { return }
        let duration = frames.reduce(0) { $0 + $1.duration }
        var elapsed: TimeInterval = 0
        var keyTimes = frames.map { frame in
            let keyTime = NSNumber(value: elapsed / duration)
            elapsed += frame.duration
            return keyTime
        }
        keyTimes.append(1)
        let animation = CAKeyframeAnimation(keyPath: "contents")
        animation.values = frames.map(\.image)
        animation.keyTimes = keyTimes
        animation.duration = duration
        animation.calculationMode = .discrete
        animation.repeatCount = .infinity
        imageLayer.add(animation, forKey: Self.animationKey)
    }
}

/// Displays an animated sticker with native NSImageView GIF playback and pauses
/// when the hosting window resigns key or the app hides.
struct StickerAssetView: NSViewRepresentable {
    let path: String
    let fallbackPath: String?
    let title: String
    let width: CGFloat
    let height: CGFloat

    func makeNSView(context: Context) -> StickerNSView {
        let view = StickerNSView(width: width, height: height)
        view.configure(path: path, fallbackPath: fallbackPath)
        return view
    }

    func updateNSView(_ nsView: StickerNSView, context: Context) {
        nsView.updateSize(width: width, height: height)
        nsView.configure(path: path, fallbackPath: fallbackPath)
    }
}

final class StickerNSView: NSView {
    private let imageView = NSImageView()
    private var fixedWidth: CGFloat
    private var fixedHeight: CGFloat
    private var currentPath: String?
    private var fallbackPath: String?
    private var isPlaying = true
    private var observers: [NSObjectProtocol] = []
    private var frames: [NSImage] = []
    private var frameDelays: [TimeInterval] = []
    private var frameIndex = 0
    private var frameTimer: Timer?
    private var usesFramePlayer = false

    init(width: CGFloat, height: CGFloat) {
        fixedWidth = width
        fixedHeight = height
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: height))
        wantsLayer = true
        layer?.masksToBounds = true
        imageView.imageScaling = .scaleProportionallyUpOrDown
        imageView.animates = true
        imageView.frame = bounds
        imageView.autoresizingMask = []
        addSubview(imageView)
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
            self?.applyPlaying(false)
        })
        observers.append(center.addObserver(forName: NSApplication.didUnhideNotification, object: nil, queue: .main) { [weak self] _ in
            self?.applyPlaying(true)
        })
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override var intrinsicContentSize: NSSize {
        NSSize(width: fixedWidth, height: fixedHeight)
    }

    func updateSize(width: CGFloat, height: CGFloat) {
        guard fixedWidth != width || fixedHeight != height else { return }
        fixedWidth = width
        fixedHeight = height
        invalidateIntrinsicContentSize()
        needsLayout = true
    }

    override func layout() {
        super.layout()
        guard let imageSize = imageView.image?.size,
              imageSize.width > 0, imageSize.height > 0,
              bounds.width > 0, bounds.height > 0 else {
            imageView.frame = bounds
            return
        }
        // Aspect-fill (center crop) into the fixed display box.
        let scale = max(bounds.width / imageSize.width, bounds.height / imageSize.height)
        let size = NSSize(width: imageSize.width * scale, height: imageSize.height * scale)
        imageView.frame = NSRect(
            x: bounds.midX - size.width / 2,
            y: bounds.midY - size.height / 2,
            width: size.width,
            height: size.height
        )
    }

    deinit {
        frameTimer?.invalidate()
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        let center = NotificationCenter.default
        if let window {
            observers.append(center.addObserver(forName: NSWindow.didResignKeyNotification, object: window, queue: .main) { [weak self] _ in
                self?.applyPlaying(false)
            })
            observers.append(center.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { [weak self] _ in
                self?.applyPlaying(true)
            })
        }
        applyPlaying(window != nil && window?.isKeyWindow == true || window == nil)
    }

    func configure(path: String, fallbackPath: String?) {
        guard currentPath != path || self.fallbackPath != fallbackPath else { return }
        currentPath = path
        self.fallbackPath = fallbackPath
        stopFramePlayer()
        let url = URL(fileURLWithPath: path)
        let source = CGImageSourceCreateWithURL(url as CFURL, nil)
        let frameCount = source.map { CGImageSourceGetCount($0) } ?? 0
        let isGif = path.lowercased().hasSuffix(".gif")
        if let source, frameCount > 1, !isGif {
            // Downsample each frame for display; cap frames and frame rate.
            let limit = min(frameCount, 120)
            var loadedFrames: [NSImage] = []
            var delays: [TimeInterval] = []
            let options: [CFString: Any] = [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceThumbnailMaxPixelSize: 320,
                kCGImageSourceShouldCacheImmediately: true,
            ]
            var totalDuration: TimeInterval = 0
            for index in 0..<limit {
                guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, index, options as CFDictionary) else { continue }
                let delay = (CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any])
                    .flatMap { $0[kCGImagePropertyGIFDictionary] as? [CFString: Any] }
                    .flatMap { $0[kCGImagePropertyGIFUnclampedDelayTime] as? Double }
                let clamped = max(0.05, min(delay ?? 0.1, 2.0))
                if totalDuration + clamped > 30 { break }
                totalDuration += clamped
                loadedFrames.append(NSImage(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height)))
                delays.append(clamped)
            }
            if loadedFrames.count > 1 {
                frames = loadedFrames
                frameDelays = delays
                frameIndex = 0
                usesFramePlayer = true
                imageView.animates = false
                imageView.image = frames[0]
                needsLayout = true
                applyPlaying(isPlaying)
                return
            }
        }
        usesFramePlayer = false
        frames = []
        var image = NSImage(contentsOfFile: path)
        if image == nil, let fallbackPath {
            image = NSImage(contentsOfFile: fallbackPath)
        }
        imageView.image = image
        imageView.animates = isPlaying
        needsLayout = true
    }

    private func stopFramePlayer() {
        frameTimer?.invalidate()
        frameTimer = nil
    }

    private func startFramePlayer() {
        guard usesFramePlayer, frames.count > 1, frameTimer == nil else { return }
        frameIndex = 0
        imageView.image = frames[0]
        needsLayout = true
        scheduleNextFrame()
    }

    private func scheduleNextFrame() {
        guard usesFramePlayer, frames.count > 1 else { return }
        let delay = frameDelays.indices.contains(frameIndex) ? frameDelays[frameIndex] : 0.1
        frameTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            guard let self, self.usesFramePlayer, self.isPlaying else { return }
            self.frameIndex = (self.frameIndex + 1) % self.frames.count
            self.imageView.image = self.frames[self.frameIndex]
            self.needsLayout = true
            self.scheduleNextFrame()
        }
    }

    func applyPlaying(_ playing: Bool) {
        isPlaying = playing
        if usesFramePlayer {
            if playing {
                startFramePlayer()
            } else {
                stopFramePlayer()
            }
        } else {
            imageView.animates = playing
        }
    }

    var isAnimatingForTesting: Bool { usesFramePlayer ? (frameTimer != nil) : imageView.animates }

    override func viewDidHide() {
        super.viewDidHide()
        applyPlaying(false)
    }

    override func viewDidUnhide() {
        super.viewDidUnhide()
        applyPlaying(true)
    }
}
