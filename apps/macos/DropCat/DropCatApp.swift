import AppKit
import SwiftUI

final class DropCatAppDelegate: NSObject, NSApplicationDelegate {
    weak var core: CoreBridge?

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacSystemIntegration.installNotificationDelegate { [weak self] peerId in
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

    func applicationWillTerminate(_ notification: Notification) {
        core?.stop()
    }
}

@main
struct DropCatApp: App {
    @NSApplicationDelegateAdaptor(DropCatAppDelegate.self) private var appDelegate
    @StateObject private var core = CoreBridge()

    var body: some Scene {
        WindowGroup("抛猫") {
            RootView(core: core)
                .background(WindowConfigurator())
                .onAppear {
                    appDelegate.core = core
                }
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
            Text(core.listenPort > 0 ? "抛猫运行中（端口 \(core.listenPort)）" : "抛猫（未启动监听）")
            if core.pairingModeActive {
                Text("配对模式剩余 \(core.pairingRemainingSeconds) 秒")
            }
            Text("在线设备：\(core.onlineDevices.count) 台")
            Divider()
            Button("显示主窗口") {
                NSApp.activate(ignoringOtherApps: true)
                for window in NSApp.windows where window.canBecomeMain {
                    window.makeKeyAndOrderFront(nil)
                    break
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
}
