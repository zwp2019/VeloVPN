import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    var onWillTerminate: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationWillTerminate(_ notification: Notification) {
        onWillTerminate?()
    }
}

@main
struct UniVPNClientApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var profileStore = ProfileStore()
    @StateObject private var tunnelManager = TunnelManager()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("UniVPN 客户端", id: "main") {
            ContentView(profileStore: profileStore, tunnelManager: tunnelManager)
                .onAppear {
                    let tm = tunnelManager
                    appDelegate.onWillTerminate = { [weak tm] in
                        tm?.disconnectImmediatelyForTermination()
                    }
                }
        }
        .defaultSize(width: 440, height: 700)
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)

        MenuBarExtra("UniVPN", systemImage: menuBarIcon) {
            Text("状态：\(tunnelManager.state.displayText)")
            if !tunnelManager.assignedVIP.isEmpty {
                Button("复制虚拟 IP：\(tunnelManager.assignedVIP)") {
                    tunnelManager.copyText(tunnelManager.assignedVIP)
                }
            }
            if tunnelManager.isHelperInstalled {
                Text("后台服务：免密已就绪")
            }
            Divider()
            Button("打开主窗口") {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "main")
            }
            if tunnelManager.state.isActive {
                Button("断开连接") {
                    tunnelManager.disconnect()
                }
            }
            Divider()
            Button("退出 UniVPN 客户端") {
                tunnelManager.disconnectImmediatelyForTermination()
                NSApp.terminate(nil)
            }
        }
    }

    private var menuBarIcon: String {
        switch tunnelManager.state {
        case .connected: return "lock.shield.fill"
        case .failed: return "exclamationmark.shield"
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return "shield.lefthalf.filled"
        case .disconnected: return "shield"
        }
    }
}
