import AppKit
import SwiftUI

enum AppLayoutMode: String, CaseIterable, Equatable {
    case desktop
    case compact

    static let userDefaultsKey = "dropcat.ui.layoutMode"

    var defaultContentSize: NSSize {
        switch self {
        case .desktop:
            return NSSize(width: 960, height: 680)
        case .compact:
            return NSSize(width: 440, height: 680)
        }
    }

    var minimumContentSize: NSSize {
        switch self {
        case .desktop:
            return NSSize(width: 760, height: 480)
        case .compact:
            return NSSize(width: 340, height: 420)
        }
    }

    /// 精简模式限制最大宽度，避免单栏被拉成过宽的阅读区域；桌面模式不限制最大宽度。
    var maximumContentWidth: CGFloat? {
        switch self {
        case .desktop:
            return nil
        case .compact:
            return 720
        }
    }

    var allowsZoom: Bool {
        self == .desktop
    }

    var toggled: AppLayoutMode {
        self == .desktop ? .compact : .desktop
    }

    var switchTooltip: String {
        switch self {
        case .desktop:
            return "切换到精简模式（单栏）"
        case .compact:
            return "切换到桌面模式（左右分栏）"
        }
    }

    var savedSizeDefaultsKey: String {
        "dropcat.ui.windowSize.\(rawValue)"
    }
}

enum WindowLayout {
    static let defaultMode: AppLayoutMode = .desktop
    static let desktopDefaultContentSize = AppLayoutMode.desktop.defaultContentSize
    static let desktopMinimumContentSize = AppLayoutMode.desktop.minimumContentSize
    static let compactDefaultContentSize = AppLayoutMode.compact.defaultContentSize
    static let compactMinimumContentSize = AppLayoutMode.compact.minimumContentSize
    static let compactMaximumContentWidth: CGFloat = 720

    static func clampedContentSize(
        _ preferred: NSSize,
        for mode: AppLayoutMode,
        visibleFrame: NSRect,
        frameInsets: NSSize
    ) -> NSSize {
        let availableWidth = max(0, visibleFrame.width - frameInsets.width)
        let availableHeight = max(0, visibleFrame.height - frameInsets.height)
        let minWidth = min(mode.minimumContentSize.width, availableWidth)
        let minHeight = min(mode.minimumContentSize.height, availableHeight)
        let maxWidth = mode.maximumContentWidth.map { min($0, availableWidth) } ?? availableWidth
        let width = min(max(preferred.width, minWidth), maxWidth)
        let height = min(max(preferred.height, minHeight), availableHeight)
        return NSSize(width: width, height: height)
    }

    static func initialFrame(
        for mode: AppLayoutMode = defaultMode,
        in visibleFrame: NSRect,
        frameInsets: NSSize,
        savedContentSize: NSSize? = nil
    ) -> NSRect {
        let content = clampedContentSize(
            savedContentSize ?? mode.defaultContentSize,
            for: mode,
            visibleFrame: visibleFrame,
            frameInsets: frameInsets
        )
        let width = min(content.width + frameInsets.width, visibleFrame.width)
        let height = min(content.height + frameInsets.height, visibleFrame.height)
        return NSRect(
            x: visibleFrame.midX - width / 2,
            y: visibleFrame.midY - height / 2,
            width: width,
            height: height
        )
    }

    /// 切换模式时平滑调整窗口尺寸，尽量保持当前窗口中心与顶部位置且不越出屏幕可用工作区。
    static func transitionedFrame(
        from currentFrame: NSRect,
        to mode: AppLayoutMode,
        in visibleFrame: NSRect,
        frameInsets: NSSize,
        savedContentSize: NSSize? = nil
    ) -> NSRect {
        let preferred = savedContentSize ?? NSSize(
            width: mode.defaultContentSize.width,
            height: max(mode.minimumContentSize.height, currentFrame.height - frameInsets.height)
        )
        let content = clampedContentSize(
            preferred,
            for: mode,
            visibleFrame: visibleFrame,
            frameInsets: frameInsets
        )
        let width = min(content.width + frameInsets.width, visibleFrame.width)
        let height = min(content.height + frameInsets.height, visibleFrame.height)
        let rawX = currentFrame.midX - width / 2
        let rawY = currentFrame.maxY - height
        let clampedX = min(max(rawX, visibleFrame.minX), visibleFrame.maxX - width)
        let clampedY = min(max(rawY, visibleFrame.minY), visibleFrame.maxY - height)
        return NSRect(x: clampedX, y: clampedY, width: width, height: height)
    }
}

struct WindowConfigurator: NSViewRepresentable {
    var layoutMode: AppLayoutMode = .desktop
    var onAttachWindow: ((NSWindow) -> Void)?

    func makeNSView(context: Context) -> WindowConfigurationView {
        let view = WindowConfigurationView()
        view.layoutMode = layoutMode
        view.onAttachWindow = onAttachWindow
        return view
    }

    func updateNSView(_ view: WindowConfigurationView, context: Context) {
        view.onAttachWindow = onAttachWindow
        view.updateLayoutMode(layoutMode)
        if let window = view.window {
            onAttachWindow?(window)
            view.applyWindowConstraints()
        }
    }
}

final class WindowConfigurationView: NSView {
    private weak var configuredWindow: NSWindow?
    private var appliedMode: AppLayoutMode?
    private var isTransitioningMode = false
    private var transitionGeneration: UInt64 = 0
    private var resizeObserver: NSObjectProtocol?
    private var endResizeObserver: NSObjectProtocol?
    var layoutMode: AppLayoutMode = .desktop
    var onAttachWindow: ((NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        onAttachWindow?(window)
        configure(window)
    }

    func updateLayoutMode(_ newMode: AppLayoutMode) {
        let previous = layoutMode
        layoutMode = newMode
        guard let window = configuredWindow, previous != newMode || appliedMode != newMode else { return }
        if let appliedMode, appliedMode != newMode {
            saveCurrentContentSize(of: window, for: appliedMode)
        }
        transition(window, to: newMode)
    }

    func applyWindowConstraints() {
        guard let window else { return }
        configure(window)
    }

    private func savedContentSize(for mode: AppLayoutMode) -> NSSize? {
        let defaults = UserDefaults.standard
        guard let dict = defaults.dictionary(forKey: mode.savedSizeDefaultsKey),
              let w = dict["width"] as? Double,
              let h = dict["height"] as? Double,
              w > 0, h > 0 else {
            return nil
        }
        return NSSize(width: w, height: h)
    }

    private func saveCurrentContentSize(of window: NSWindow, for mode: AppLayoutMode) {
        guard !window.styleMask.contains(.fullScreen) else { return }
        let content = window.contentRect(forFrameRect: window.frame).size
        guard content.width >= mode.minimumContentSize.width - 2,
              content.height >= mode.minimumContentSize.height - 2 else { return }
        UserDefaults.standard.set(
            ["width": Double(content.width), "height": Double(content.height)],
            forKey: mode.savedSizeDefaultsKey
        )
    }

    private func frameInsets(for window: NSWindow) -> NSSize {
        let contentRect = window.contentRect(forFrameRect: window.frame)
        return NSSize(
            width: max(0, window.frame.width - contentRect.width),
            height: max(0, window.frame.height - contentRect.height)
        )
    }

    private func configure(_ window: NSWindow) {
        applyLimits(to: window, for: layoutMode)
        applyZoomBehavior(to: window, for: layoutMode)

        guard configuredWindow !== window else {
            if let appliedMode, appliedMode != layoutMode {
                saveCurrentContentSize(of: window, for: appliedMode)
                transition(window, to: layoutMode)
            }
            return
        }
        if let resizeObserver {
            NotificationCenter.default.removeObserver(resizeObserver)
        }
        if let endResizeObserver {
            NotificationCenter.default.removeObserver(endResizeObserver)
        }
        configuredWindow = window
        appliedMode = layoutMode
        // SwiftUI 可能在布局阶段重设窗口尺寸约束；监听尺寸变化并在越界时强制收敛。
        resizeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didResizeNotification,
            object: window,
            queue: .main
        ) { [weak self, weak window] _ in
            guard let self, let window, !self.isTransitioningMode else { return }
            self.enforceFrameLimits(window)
        }
        endResizeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didEndLiveResizeNotification,
            object: window,
            queue: .main
        ) { [weak self, weak window] _ in
            guard let self, let window, !self.isTransitioningMode else { return }
            self.saveCurrentContentSize(of: window, for: self.layoutMode)
        }
        if let screen = window.screen ?? NSScreen.main {
            let insets = frameInsets(for: window)
            let target = WindowLayout.initialFrame(
                for: layoutMode,
                in: screen.visibleFrame,
                frameInsets: insets,
                savedContentSize: savedContentSize(for: layoutMode)
            )
            isTransitioningMode = true
            window.setFrame(target, display: true)
            isTransitioningMode = false
        }
    }

    private func transition(_ window: NSWindow, to mode: AppLayoutMode) {
        appliedMode = mode
        transitionGeneration &+= 1
        let generation = transitionGeneration
        isTransitioningMode = true
        applyLimits(to: window, for: mode)
        applyZoomBehavior(to: window, for: mode)
        if let screen = window.screen ?? NSScreen.main, !window.styleMask.contains(.fullScreen) {
            let insets = frameInsets(for: window)
            let target = WindowLayout.transitionedFrame(
                from: window.frame,
                to: mode,
                in: screen.visibleFrame,
                frameInsets: insets,
                savedContentSize: savedContentSize(for: mode)
            )
            NSAnimationContext.runAnimationGroup { context in
                context.duration = 0.25
                context.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
                context.allowsImplicitAnimation = true
                window.animator().setFrame(target, display: true)
            } completionHandler: { [weak self] in
                Task { @MainActor in
                    guard let self, self.transitionGeneration == generation else { return }
                    self.isTransitioningMode = false
                }
            }
        } else {
            isTransitioningMode = false
        }
    }

    private func applyZoomBehavior(to window: NSWindow, for mode: AppLayoutMode) {
        var behavior = window.collectionBehavior
        if mode.allowsZoom {
            behavior.remove(.fullScreenNone)
            behavior.insert(.fullScreenPrimary)
        } else {
            behavior.remove(.fullScreenPrimary)
            behavior.remove(.fullScreenAllowsTiling)
            behavior.insert(.fullScreenNone)
        }
        window.collectionBehavior = behavior
        window.standardWindowButton(.zoomButton)?.isEnabled = mode.allowsZoom
    }

    private func applyLimits(to window: NSWindow, for mode: AppLayoutMode) {
        let visibleFrame = (window.screen ?? NSScreen.main)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let insets = frameInsets(for: window)
        let availableWidth = max(0, visibleFrame.width - insets.width)
        let availableHeight = max(0, visibleFrame.height - insets.height)
        let minContent = NSSize(
            width: min(mode.minimumContentSize.width, availableWidth),
            height: min(mode.minimumContentSize.height, availableHeight)
        )
        let maxContentWidth = mode.maximumContentWidth.map { min($0, availableWidth) } ?? 10000
        let maxContent = NSSize(width: maxContentWidth, height: 10000)
        let previousMax = window.contentMaxSize
        window.contentMinSize = minContent
        window.contentMaxSize = maxContent
        window.minSize = NSSize(width: minContent.width + insets.width, height: minContent.height + insets.height)
        window.maxSize = NSSize(width: maxContent.width + insets.width, height: maxContent.height + insets.height)
        if previousMax != maxContent {
            NSLog(
                "DropCat window limits applied (%@): min=%@ max=%@ frame=%@",
                mode.rawValue,
                NSStringFromSize(window.minSize),
                NSStringFromSize(window.maxSize),
                NSStringFromRect(window.frame)
            )
        }
    }

    private func enforceFrameLimits(_ window: NSWindow) {
        guard configuredWindow === window else { return }
        applyLimits(to: window, for: layoutMode)
        var frame = window.frame
        let clampedWidth = min(max(frame.width, window.minSize.width), window.maxSize.width)
        let clampedHeight = min(max(frame.height, window.minSize.height), window.maxSize.height)
        guard abs(clampedWidth - frame.width) > 0.5 || abs(clampedHeight - frame.height) > 0.5 else { return }
        frame.size = NSSize(width: clampedWidth, height: clampedHeight)
        window.setFrame(frame, display: true)
    }

    deinit {
        if let resizeObserver {
            NotificationCenter.default.removeObserver(resizeObserver)
        }
        if let endResizeObserver {
            NotificationCenter.default.removeObserver(endResizeObserver)
        }
    }
}
