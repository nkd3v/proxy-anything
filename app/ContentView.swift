import SwiftUI

struct ContentView: View {
    @EnvironmentObject var tunnel: Tunnel

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            if let problem = tunnel.problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            path
            Divider()
            udpOption
            if tunnel.phase == .on {
                if let names = tunnel.status?.outside, !names.isEmpty { outside(names) }
                Divider()
                activity
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(tunnel.headline).font(.title2.weight(.semibold))
                Text(tunnel.detail)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 16)
            Toggle("Route all traffic through the system proxy", isOn: Binding(
                get: { tunnel.phase == .on || tunnel.phase == .starting },
                set: { $0 ? tunnel.start() : tunnel.stop() }))
                .toggleStyle(.switch)
                .controlSize(.large)
                .labelsHidden()
                .disabled(tunnel.phase == .stopping || (tunnel.phase == .off && tunnel.systemProxy == nil))
        }
    }

    /// Where traffic goes, in order.
    private var path: some View {
        let on = tunnel.phase == .on
        let status = tunnel.status
        let proxy = status.map { $0.proxy.isEmpty ? nil : "\($0.kind) \($0.proxy)" } ?? tunnel.systemProxy
        let app = status?.proxyApp ?? ""
        return HStack(alignment: .top, spacing: 0) {
            stop("laptopcomputer", "Your apps", on ? "\(status?.active ?? 0) open" : " ", lit: true)
            link(lit: on)
            stop("network", "VPN interface", status?.interface ?? "Off", lit: on)
            link(lit: on && !tunnel.isBlocking)
            stop("arrow.triangle.merge", app.isEmpty ? "System proxy" : app, proxy ?? "Not set",
                 lit: proxy != nil && !tunnel.isBlocking)
        }
    }

    private func stop(_ symbol: String, _ title: String, _ detail: String, lit: Bool) -> some View {
        VStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.title2)
                .frame(height: 26)
                .foregroundStyle(lit ? Color.accentColor : .secondary)
            Text(title).font(.callout.weight(.medium)).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            Text(detail).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }
        .frame(width: 118)
        .accessibilityElement(children: .combine)
    }

    private func link(lit: Bool) -> some View {
        Rectangle()
            .fill(lit ? Color.accentColor : Color.secondary.opacity(0.3))
            .frame(height: 2)
            .padding(.top, 12)
            .accessibilityHidden(true)
    }

    private var udpOption: some View {
        let carries = tunnel.status?.udp == true
        return VStack(alignment: .leading, spacing: 4) {
            Toggle("Let UDP bypass the proxy", isOn: $tunnel.udpDirect).disabled(carries)
            Text(carries
                ? "This proxy carries UDP, so nothing needs to bypass it."
                : "HTTP proxies can’t carry UDP, which many games and calls need. When this is off, UDP is blocked. When it’s on, UDP connects directly and shows your real IP address.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.leading, 20)
        }
    }

    private func outside(_ names: [String]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label("Still connected outside the proxy", systemImage: "arrow.turn.up.right")
                .font(.callout.weight(.medium))
            Text("\(names.formatted(.list(type: .and))). Connections that were already open stay where they were. Restart these apps to move them. Other VPNs always connect directly.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var activity: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Recent connections").font(.headline)
                Spacer()
                Text("\(bytes(tunnel.status?.received)) down, \(bytes(tunnel.status?.sent)) up")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if tunnel.connections.isEmpty {
                Text("Connections appear here as apps make them.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 220)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(tunnel.connections) { row($0) }
                    }
                }
                .frame(height: 220)
            }
        }
    }

    private func row(_ c: Connection) -> some View {
        HStack(spacing: 8) {
            Image(systemName: c.failed ? "xmark.circle" : c.route == "direct" ? "arrow.turn.up.right" : "arrow.triangle.merge")
                .foregroundStyle(c.failed ? Color.red : c.route == "direct" ? .orange : .accentColor)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 1) {
                Text("\(c.host):\(String(c.port))").lineLimit(1).truncationMode(.middle)
                Text([c.app, c.udp ? "UDP" : "", c.outcome].filter { !$0.isEmpty }.joined(separator: ", "))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 5)
        .help(c.outcome)
        .accessibilityElement(children: .combine)
    }

    private func bytes(_ n: Int64?) -> String {
        ByteCountFormatter.string(fromByteCount: n ?? 0, countStyle: .file)
    }
}
