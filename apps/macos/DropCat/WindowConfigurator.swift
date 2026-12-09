import AppKit
import SwiftUI

enum WindowLayout {
    static let defaultContentSize = NSSize(width: 440, height: 680)
    static let minimumContentSize = NSSize(width: 340, height: 420)
    /// 窗口最大内容宽度，避免在宽屏上被拉成过宽的阅读/操作区域。
    static let maximumContentWidth: CGFloat = 720

    static func initialFrame(in visibleFrame: NSRect, frameInsets: NSSize) -> NSRect {
        let width = min(defaultContentSize.width + frameInsets.width, visibleFrame.width)
        let height = min(defaultContentSize.height + frameInsets.height, visibleFrame.height)
        return NSRect(
            x: visibleFrame.midX - width / 2,
            y: visibleFrame.midY - height / 2,
            width: width,
            height: height
        )
    }
}

struct WindowConfigurator: NSViewRepresentable {
    var onAttachWindow: ((NSWindow) -> Void)?

    func makeNSView(context: Context) -> WindowConfigurationView {
        let view = WindowConfigurationView()
        view.onAttachWindow = onAttachWindow
        return view
    }

    func updateNSView(_ view: WindowConfigurationView, context: Context) {
        view.onAttachWindow = onAttachWindow
        if let window = view.window {
            onAttachWindow?(window)
            view.applyWindowConstraints()
        }
    }
}

final class WindowConfigurationView: NSView {
    private weak var configuredWindow: NSWindow?
    private var resizeObserver: NSObjectProtocol?
    var onAttachWindow: ((NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        onAttachWindow?(window)
        configure(window)
    }

    func applyWindowConstraints() {
        guard let window else { return }
        configure(window)
    }

    private func configure(_ window: NSWindow) {
        applyLimits(to: window)
        // 禁用全屏与绿色缩放按钮，避免窗口被拉成全屏展示。
        var behavior = window.collectionBehavior
        behavior.remove(.fullScreenPrimary)
        behavior.remove(.fullScreenAllowsTiling)
        behavior.insert(.fullScreenNone)
        window.collectionBehavior = behavior
        window.standardWindowButton(.zoomButton)?.isEnabled = false

        guard configuredWindow !== window else { return }
        if let resizeObserver {
            NotificationCenter.default.removeObserver(resizeObserver)
        }
        configuredWindow = window
        // SwiftUI 可能在布局阶段重设窗口尺寸约束；监听尺寸变化并在越界时强制收敛。
        resizeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didResizeNotification,
            object: window,
            queue: .main
        ) { [weak self, weak window] _ in
            guard let self, let window else { return }
            self.enforceFrameLimits(window)
        }
        if let screen = window.screen ?? NSScreen.main {
            let contentRect = window.contentRect(forFrameRect: window.frame)
            let frameInsets = NSSize(
                width: max(0, window.frame.width - contentRect.width),
                height: max(0, window.frame.height - contentRect.height)
            )
            window.setFrame(WindowLayout.initialFrame(in: screen.visibleFrame, frameInsets: frameInsets), display: true)
        }
    }

    private func applyLimits(to window: NSWindow) {
        let screenWidth = (window.screen ?? NSScreen.main)?.visibleFrame.width ?? 1440
        let contentRect = window.contentRect(forFrameRect: window.frame)
        let insets = NSSize(
            width: max(0, window.frame.width - contentRect.width),
            height: max(0, window.frame.height - contentRect.height)
        )
        let minContent = NSSize(
            width: min(WindowLayout.minimumContentSize.width, max(0, screenWidth - insets.width)),
            height: WindowLayout.minimumContentSize.height
        )
        let maxContent = NSSize(
            width: min(WindowLayout.maximumContentWidth, max(0, screenWidth - insets.width)),
            height: 10000
        )
        let previousMax = window.contentMaxSize
        window.contentMinSize = minContent
        window.contentMaxSize = maxContent
        window.minSize = NSSize(width: minContent.width + insets.width, height: minContent.height + insets.height)
        window.maxSize = NSSize(width: maxContent.width + insets.width, height: maxContent.height + insets.height)
        if previousMax != maxContent {
            NSLog(
                "DropCat window limits applied: min=%@ max=%@ frame=%@",
                NSStringFromSize(window.minSize),
                NSStringFromSize(window.maxSize),
                NSStringFromRect(window.frame)
            )
        }
    }

    private func enforceFrameLimits(_ window: NSWindow) {
        guard configuredWindow === window else { return }
        applyLimits(to: window)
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
    }
}
