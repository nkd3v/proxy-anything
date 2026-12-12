import Foundation

/// Runs in a short-lived copy of this app, so the password dialog carries the
/// app's name and never blocks its window.
enum EngineLauncher {
    static let cancelled: Int32 = 2

    static func run(socket: String, udpDirect: Bool) -> Never {
        let engine = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/proxy-anything-engine").path
        func literal(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let source = """
            do shell script (quoted form of \(literal(engine))) & " --control " & (quoted form of \(literal(socket))) \
            & "\(udpDirect ? " --udp-direct" : "") >/dev/null 2>&1 &" \
            with prompt "Proxy Anything needs to create a VPN interface." with administrator privileges
            """
        var error: NSDictionary?
        NSAppleScript(source: source)?.executeAndReturnError(&error)
        guard let error else { exit(0) }
        if error[NSAppleScript.errorNumber] as? Int == -128 { exit(cancelled) }
        FileHandle.standardError.write(Data("\(error[NSAppleScript.errorMessage] ?? "")".utf8))
        exit(1)
    }
}
