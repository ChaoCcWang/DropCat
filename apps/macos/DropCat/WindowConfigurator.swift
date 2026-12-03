import AppKit
import SwiftUI

enum WindowLayout {
    static let defaultContentSize = NSSize(width: 440, height: 680)
    static let minimumContentSize = NSSize(width: 340, height: 420)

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
        }
    }
}

final class WindowConfigurationView: NSView {
    private var configuredWindow: NSWindow?
    var onAttachWindow: ((NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window else { return }
        onAttachWindow?(window)
        guard configuredWindow !== window,
              let screen = window.screen ?? NSScreen.main else { return }

        let contentRect = window.contentRect(forFrameRect: window.frame)
        let frameInsets = NSSize(
            width: max(0, window.frame.width - contentRect.width),
            height: max(0, window.frame.height - contentRect.height)
        )
        let visibleFrame = screen.visibleFrame
        window.contentMinSize = NSSize(
            width: min(WindowLayout.minimumContentSize.width, max(0, visibleFrame.width - frameInsets.width)),
            height: min(WindowLayout.minimumContentSize.height, max(0, visibleFrame.height - frameInsets.height))
        )
        window.setFrame(WindowLayout.initialFrame(in: visibleFrame, frameInsets: frameInsets), display: true)
        configuredWindow = window
    }
}
