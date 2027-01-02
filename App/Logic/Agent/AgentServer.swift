import Darwin
import Foundation

/// Listens on the agent socket and answers one request per connection (AG1). Everything here runs off the main actor; only `handler`
/// decides where the work is done. A connection is refused when the peer is another user, when too many are open, or when a slow
/// command (`why`, `test`) would take the last places: `status` must always get through.
final class AgentServer: @unchecked Sendable {
    typealias Handler = @Sendable (AgentQuery) async -> AgentResponse
    /// The program behind the request being answered.
    @TaskLocal static var caller: String?

    struct Limits: Sendable {
        var connections = 16
        var slow = 4
        /// How long a peer may take to send its line, and to read the answer.
        var idle: TimeInterval = 5
    }

    enum StartFailure: Error, Equatable {
        case pathTooLong(bytes: Int)
        /// Another instance answers on this path; it keeps it.
        case alreadyServed
        /// The path exists and is not a socket.
        case notASocket
        case system(Int32)
    }

    let path: String
    private let limits: Limits
    private let handler: Handler
    private let accepting = DispatchQueue(label: "Rabbo.Agent.accept", qos: .userInitiated)
    private let serving = DispatchQueue(label: "Rabbo.Agent.serve", qos: .userInitiated, attributes: .concurrent)

    private let lock = NSLock()
    private var source: DispatchSourceRead?
    private var identity: (device: dev_t, inode: ino_t)?
    private var open = 0
    private var slow = 0

    init(path: String, limits: Limits = Limits(), handler: @escaping Handler) {
        self.path = path
        self.limits = limits
        self.handler = handler
    }

    deinit { stop() }

    func start() throws(StartFailure) {
        do {
            try clearStaleFile()
            let fd = try AgentSocket.make()
            do {
                try AgentSocket.withAddress(path) { address, length in
                    guard bind(fd, address, length) == 0 else { throw AgentSocket.Failure.system(errno) }
                }
                // Before `listen`: until then nobody can connect, so the file is never reachable with wider permissions.
                guard chmod(path, 0o600) == 0, listen(fd, 16) == 0 else {
                    let code = errno
                    unlink(path)
                    throw AgentSocket.Failure.system(code)
                }
            } catch {
                close(fd)
                throw error
            }
            var info = stat()
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: accepting)
            source.setEventHandler { [weak self] in self?.accept(on: fd) }
            source.setCancelHandler { close(fd) }
            lock.withLock {
                identity = lstat(path, &info) == 0 ? (info.st_dev, info.st_ino) : nil
                self.source = source
            }
            source.resume()
        } catch let failure as StartFailure {
            throw failure
        } catch AgentSocket.Failure.pathTooLong(let bytes) {
            throw .pathTooLong(bytes: bytes)
        } catch AgentSocket.Failure.system(let code) {
            throw .system(code)
        } catch {
            throw .system(EIO)
        }
    }

    func stop() {
        let (source, identity) = lock.withLock {
            defer { self.source = nil; self.identity = nil }
            return (self.source, self.identity)
        }
        guard let source else { return }
        source.cancel()
        // Only the file this instance made: another one may have taken the path since.
        var info = stat()
        if let identity, lstat(path, &info) == 0, info.st_dev == identity.device, info.st_ino == identity.inode { unlink(path) }
    }

    /// A socket somebody answers on is left alone; one nobody listens on is what a crash leaves behind.
    private func clearStaleFile() throws {
        var info = stat()
        guard lstat(path, &info) == 0 else {
            if errno == ENOENT { return }
            throw AgentSocket.Failure.system(errno)
        }
        guard info.st_mode & S_IFMT == S_IFSOCK else { throw StartFailure.notASocket }
        do {
            close(try AgentSocket.connect(to: path))
            throw StartFailure.alreadyServed
        } catch AgentSocket.Failure.system(ECONNREFUSED) {
            guard unlink(path) == 0 || errno == ENOENT else { throw AgentSocket.Failure.system(errno) }
        }
    }

    // MARK: Connections

    private func accept(on listener: Int32) {
        let fd = Darwin.accept(listener, nil, nil)
        guard fd >= 0 else {
            // Out of descriptors: the source fires again at once, so do not spin on it.
            if errno == EMFILE || errno == ENFILE { Thread.sleep(forTimeInterval: 0.2) }
            return
        }
        AgentSocket.prepare(fd)
        var user = uid_t.max, group = gid_t.max
        guard getpeereid(fd, &user, &group) == 0, user == getuid() else {
            close(fd)
            return
        }
        guard (lock.withLock { () -> Bool in
            guard open < limits.connections else { return false }
            open += 1
            return true
        }) else {
            AgentSocket.write(AgentResponse.failure(Self.busy).json.encoded, to: fd, timeout: 0.1)
            close(fd)
            return
        }
        serving.async { [self] in serve(fd) }
    }

    static let busy = AgentFailure(code: .busy, message: "同时进行的请求太多", hint: "等前面的命令结束后再试")

    private func serve(_ fd: Int32) {
        let query: AgentQuery
        do {
            switch AgentSocket.readLine(from: fd, limit: AgentProtocol.requestLimit, timeout: limits.idle) {
            case let .line(data): query = try AgentQuery(AgentRequest(line: data))
            case .tooLong: throw AgentFailure.badRequest("请求超过 64 KiB")
            case .closed, .timedOut: return finish(fd, with: nil)
            }
        } catch {
            return finish(fd, with: .failure(error as? AgentFailure ?? .badRequest("请求无效")))
        }
        let isSlow = query.isSlow
        guard (lock.withLock { () -> Bool in
            guard isSlow else { return true }
            guard slow < limits.slow else { return false }
            slow += 1
            return true
        }) else { return finish(fd, with: .failure(Self.busy)) }
        let caller = query.isSlow ? AgentCaller.name(ofPeer: fd) : nil
        Task { [self] in
            let response = await Self.$caller.withValue(caller) { await handler(query) }
            if isSlow { lock.withLock { slow -= 1 } }
            // Writing may wait for the peer: not on the cooperative pool.
            serving.async { [self] in finish(fd, with: response) }
        }
    }

    private func finish(_ fd: Int32, with response: AgentResponse?) {
        if let response { AgentSocket.write(response.json.encoded, to: fd, timeout: limits.idle) }
        close(fd)
        lock.withLock { open -= 1 }
    }
}

extension AgentQuery {
    /// Waits for the network, so only a few run at a time.
    var isSlow: Bool {
        switch self {
        case .why, .test, .write, .refreshSubscription, .refreshRuleSet, .keep, .revert: true
        default: false
        }
    }
}
