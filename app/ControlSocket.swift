import Foundation

/// A private Unix socket the root engine connects back to. The engine treats the
/// connection as its lease: when it closes, for any reason, networking is restored.
final class ControlSocket: @unchecked Sendable {
    let path: String
    private let listener: Int32
    private let lock = NSLock()
    private var connection: Int32 = -1
    private var closed = false

    init() throws {
        path = NSTemporaryDirectory() + "proxy-anything-\(getpid())-\(UInt32.random(in: 0...UInt32.max)).sock"
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let fits = path.withCString { strlcpy(&addr.sun_path.0, $0, 104) } < 104
        let bound = fits && withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        } == 0
        guard listener >= 0, bound, chmod(path, 0o600) == 0, listen(listener, 1) == 0 else {
            let reason = String(cString: strerror(errno))
            close(listener)
            throw NSError(domain: "ProxyAnything", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Could not open the control socket: \(reason)"])
        }
    }

    /// Delivers each line from the engine, then calls `ended` once.
    func start(line: @escaping @Sendable (Data) -> Void, ended: @escaping @Sendable () -> Void) {
        Thread.detachNewThread { [self] in
            defer { ended() }
            let fd = accept(listener, nil, nil)
            unlink(path)
            guard fd >= 0 else { return }
            var uid: uid_t = 1, gid: gid_t = 0
            lock.lock()
            // Only the engine we started as root may speak here.
            guard getpeereid(fd, &uid, &gid) == 0, uid == 0, !closed else {
                lock.unlock()
                Darwin.close(fd)
                return
            }
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            connection = fd
            lock.unlock()

            var pending = Data()
            var buffer = [UInt8](repeating: 0, count: 16384)
            while true {
                let n = read(fd, &buffer, buffer.count)
                guard n > 0 else { break }
                pending.append(contentsOf: buffer[0..<n])
                while let end = pending.firstIndex(of: 10) {
                    line(Data(pending[pending.startIndex..<end]))
                    pending = Data(pending[(end + 1)...])
                }
            }
            lock.lock()
            connection = -1
            Darwin.close(fd)
            lock.unlock()
        }
    }

    func send(_ command: [String: Any]) {
        guard var data = try? JSONSerialization.data(withJSONObject: command) else { return }
        data.append(10)
        lock.lock()
        defer { lock.unlock() }
        guard connection >= 0 else { return }
        _ = data.withUnsafeBytes { write(connection, $0.baseAddress, $0.count) }
    }

    /// Stops waiting for an engine, or hangs up on the running one.
    func shutDown() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        if connection >= 0 { shutdown(connection, SHUT_RDWR) }
        close(listener)
        unlink(path)
    }
}
