import Darwin
import Foundation

/// The Unix socket `rabbo` reaches the app through (AG1): its address and the one-line framing, for both ends. Plain POSIX calls
/// with a deadline on every wait, so a peer that stops halfway can hold neither side.
enum AgentSocket {
    /// `~/Library/Application Support/Rabbo/agent.sock`, beside the configuration backup.
    static func defaultPath() -> String { supportDirectory().appendingPathComponent("agent.sock").path }

    static func supportDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("Rabbo", isDirectory: true)
    }

    enum Failure: Error, Equatable {
        /// `sun_path` holds 104 bytes with its terminator; a longer path would be cut and reach another file.
        case pathTooLong(bytes: Int)
        case system(Int32)

        /// Nobody listens: no file, or a file left behind by a process that is gone.
        var isNobodyListening: Bool { self == .system(ENOENT) || self == .system(ECONNREFUSED) }
        /// The caller may not connect: an agent's sandbox, not a stopped Rabbo.
        var isForbidden: Bool { self == .system(EPERM) || self == .system(EACCES) }
    }

    static let maximumPathBytes = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1

    static func withAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T) throws -> T {
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumPathBytes else { throw Failure.pathTooLong(bytes: bytes.count) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return try withUnsafePointer(to: &address) {
            try $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { try body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }

    /// A stream socket that raises no SIGPIPE and is not inherited by child processes.
    static func make() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.system(errno) }
        prepare(fd)
        return fd
    }

    static func prepare(_ fd: Int32) {
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    }

    static func connect(to path: String) throws -> Int32 {
        let fd = try make()
        do {
            try withAddress(path) { address, length in
                // A Unix socket connects at once or fails: a full backlog is ECONNREFUSED, never a wait.
                guard Darwin.connect(fd, address, length) == 0 else { throw Failure.system(errno) }
            }
            return fd
        } catch {
            close(fd)
            throw error
        }
    }

    // MARK: Framing

    enum Line: Equatable {
        case line(Data)
        case tooLong
        /// Closed before a whole line arrived.
        case closed
        case timedOut
    }

    /// Reads up to the first newline. Text that the peer ended by closing instead counts as a line too.
    static func readLine(from fd: Int32, limit: Int, timeout: TimeInterval) -> Line {
        let deadline = Date().addingTimeInterval(timeout)
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            guard wait(fd, for: POLLIN, until: deadline) else { return .timedOut }
            let count = read(fd, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return .closed
            }
            if count == 0 { return data.isEmpty ? .closed : .line(data) }
            let chunk = buffer[..<count]
            if let newline = chunk.firstIndex(of: 0x0A) {
                data.append(contentsOf: chunk[..<newline])
                return data.count > limit ? .tooLong : .line(data)
            }
            data.append(contentsOf: chunk)
            if data.count > limit { return .tooLong }
        }
    }

    @discardableResult
    static func write(_ text: String, to fd: Int32, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        let bytes = Array((text + "\n").utf8)
        var sent = 0
        while sent < bytes.count {
            guard wait(fd, for: POLLOUT, until: deadline) else { return false }
            let count = bytes[sent...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return false
            }
            sent += count
        }
        return true
    }

    private static func wait(_ fd: Int32, for events: Int32, until deadline: Date) -> Bool {
        while true {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { return false }
            var poll = pollfd(fd: fd, events: Int16(events), revents: 0)
            let ready = Darwin.poll(&poll, 1, Int32(min(left * 1000, 60_000)) + 1)
            if ready > 0 { return true }
            if ready < 0, errno != EINTR { return false }
        }
    }
}
