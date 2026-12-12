import CFNetwork
import Foundation
import SwiftUI

struct EngineStatus: Decodable, Equatable {
    var interface, proxy, kind, proxyApp: String
    var reachable, udp, ipv6, pac, captured: Bool
    var outside: [String]
    var sent, received, active: Int64
}

struct Connection: Decodable, Identifiable {
    let app, host, route: String
    let port: Int
    let udp: Bool
    let why, error: String?
    var id = UUID()
    enum CodingKeys: CodingKey { case app, host, route, port, udp, why, error }

    var failed: Bool { error != nil || route == "blocked" }
    var outcome: String {
        if route == "blocked" { return "Blocked: \(why ?? "")" }
        if let error { return "Failed: \(error)" }
        return route == "direct" ? "Direct: \(why ?? "")" : "Through the proxy"
    }
}

@MainActor
final class Tunnel: ObservableObject {
    enum Phase { case off, starting, on, stopping }

    @Published private(set) var phase = Phase.off
    @Published private(set) var status: EngineStatus?
    @Published private(set) var problem: String?
    @Published private(set) var connections: [Connection] = []
    @Published private(set) var systemProxy: String?
    @Published var udpDirect = UserDefaults.standard.bool(forKey: "udpDirect") {
        didSet {
            UserDefaults.standard.set(udpDirect, forKey: "udpDirect")
            control?.send(["cmd": "udp-direct", "allow": udpDirect])
        }
    }
    private var control: ControlSocket?

    init() {
        refreshSystemProxy()
        // open -a "Proxy Anything" --args --on
        if CommandLine.arguments.contains("--on"), systemProxy != nil {
            DispatchQueue.main.async { self.start() }
        }
        Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshSystemProxy() }
        }
    }

    var headline: String {
        switch phase {
        case .starting: return "Turning on…"
        case .stopping: return "Turning off…"
        case .off: return systemProxy == nil ? "No system proxy is set" : "Off"
        case .on:
            guard let status, !status.proxy.isEmpty else { return "Blocked: no system proxy" }
            if !status.captured { return "Traffic is bypassing the proxy" }
            return status.reachable ? "On" : "Blocked: the proxy is not responding"
        }
    }

    /// On, but the proxy is gone, so connections are held back.
    var isBlocking: Bool { phase == .on && !(status?.reachable ?? false) }

    var detail: String {
        switch phase {
        case .starting: return "Enter your password to create the VPN interface."
        case .stopping: return "Restoring your normal network."
        case .off:
            return systemProxy == nil
                ? "Start your proxy app and have it set the macOS system proxy, or set one in System Settings › Network."
                : "Apps that ignore the system proxy connect directly."
        case .on:
            if status?.captured == false {
                return "Another VPN has taken over routing. Turn it off, or turn this off and on again."
            }
            return isBlocking
                ? "Connections are held back so nothing bypasses the proxy. They resume when it returns. Turn off to connect directly."
                : "Apps that ignore the system proxy go through it too."
        }
    }

    func toggle() { phase == .off ? start() : stop() }

    func start() {
        guard phase == .off else { return }
        problem = nil
        connections = []
        status = nil
        let control: ControlSocket
        do { control = try ControlSocket() } catch {
            problem = error.localizedDescription
            return
        }
        self.control = control
        phase = .starting
        control.start(
            line: { data in Task { @MainActor [weak self] in self?.receive(data, from: control) } },
            ended: { Task { @MainActor [weak self] in self?.ended(control) } })

        let launcher = Process()
        launcher.executableURL = Bundle.main.executableURL
        launcher.arguments = ["--launch-engine", control.path] + (udpDirect ? ["--udp-direct"] : [])
        let errors = Pipe()
        launcher.standardError = errors
        launcher.terminationHandler = { process in
            let code = process.terminationStatus
            let message = String(decoding: errors.fileHandleForReading.availableDataIfClosed(), as: UTF8.self)
            Task { @MainActor [weak self] in self?.launched(control, code: code, message: message) }
        }
        do { try launcher.run() } catch {
            problem = error.localizedDescription
            control.shutDown()
            phase = .off
        }
    }

    func stop() {
        guard let control, phase == .on || phase == .starting else { return }
        phase = .stopping
        control.send(["cmd": "stop"])
        // If the engine was never reached, or does not answer, hanging up ends it.
        DispatchQueue.main.asyncAfter(deadline: .now() + (status == nil ? 0 : 3)) { control.shutDown() }
    }

    private func launched(_ control: ControlSocket, code: Int32, message: String) {
        guard self.control === control else { return }
        guard code == 0 else {
            if code != EngineLauncher.cancelled {
                problem = message.isEmpty ? "The VPN engine could not be started." : message
            }
            control.shutDown()
            finish()
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 15) { [weak self] in
            guard let self, self.control === control, self.phase == .starting else { return }
            self.problem = "The VPN engine did not respond."
            control.shutDown()
            self.finish()
        }
    }

    private func receive(_ data: Data, from control: ControlSocket) {
        guard self.control === control,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        switch object["type"] as? String {
        case "status":
            guard let new = try? JSONDecoder().decode(EngineStatus.self, from: data) else { return }
            if new != status { status = new }
            if phase == .starting { phase = .on }
        case "flow":
            guard let c = try? JSONDecoder().decode(Connection.self, from: data) else { return }
            connections.insert(c, at: 0)
            if connections.count > 100 { connections.removeLast() }
        case "error":
            problem = (object["message"] as? String).map { $0.prefix(1).uppercased() + $0.dropFirst() + "." }
        default: break
        }
    }

    private func ended(_ control: ControlSocket) {
        guard self.control === control else { return }
        if phase == .on && problem == nil { problem = "The VPN engine stopped unexpectedly." }
        control.shutDown()
        finish()
    }

    private func finish() {
        control = nil
        status = nil
        phase = .off
    }

    private func refreshSystemProxy() {
        let all = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] ?? [:]
        var found: String?
        for (prefix, kind) in [("SOCKS", "SOCKS5"), ("HTTPS", "HTTP"), ("HTTP", "HTTP")] {
            if all[prefix + "Enable"] as? Int == 1, let host = all[prefix + "Proxy"] as? String, !host.isEmpty,
               let port = all[prefix + "Port"] as? Int {
                found = "\(kind) \(host):\(port)"
                break
            }
        }
        if found != systemProxy { systemProxy = found }
    }
}

private extension FileHandle {
    /// The launcher has exited, so whatever it wrote is already in the pipe.
    func availableDataIfClosed() -> Data {
        let flags = fcntl(fileDescriptor, F_GETFL)
        _ = fcntl(fileDescriptor, F_SETFL, flags | O_NONBLOCK)
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = Darwin.read(fileDescriptor, &buffer, buffer.count)
        return n > 0 ? Data(buffer[0..<n]) : Data()
    }
}
