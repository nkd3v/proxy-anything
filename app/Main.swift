import SwiftUI

@main
enum Main {
    static func main() {
        let args = CommandLine.arguments
        if args.count >= 3, args[1] == "--launch-engine" {
            EngineLauncher.run(socket: args[2], udpDirect: args.contains("--udp-direct"))
        }
        ProxyAnythingApp.main()
    }
}

struct ProxyAnythingApp: App {
    @StateObject private var tunnel = Tunnel()

    var body: some Scene {
        Window("Proxy Anything", id: "main") {
            ContentView().environmentObject(tunnel)
        }
        .windowResizability(.contentSize)
        MenuBarExtra {
            MenuContent().environmentObject(tunnel)
        } label: {
            Image(systemName: tunnel.phase == .on ? "arrow.triangle.merge" : "arrow.triangle.branch")
                .accessibilityLabel(tunnel.phase == .on ? "Proxy Anything, on" : "Proxy Anything, off")
        }
    }
}

private struct MenuContent: View {
    @EnvironmentObject var tunnel: Tunnel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(tunnel.headline)
        Button(tunnel.phase == .off ? "Turn On" : "Turn Off") { tunnel.toggle() }
            .disabled(tunnel.phase == .off && tunnel.systemProxy == nil)
        Divider()
        Button("Show Window") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Quit Proxy Anything") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}
