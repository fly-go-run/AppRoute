import Foundation

/// OBS2's independent DNS evidence. Tokens retain bookkeeping only; no query bytes, names, addresses or app identity.
/// The callback only enqueues bounded file writes. A full bookkeeping table drops observation, never DNS traffic.
final class DNSDiagnosticCollector: @unchecked Sendable {
    typealias Transport = CoreNetworkDiagnostic.Transport
    typealias Counters = CoreNetworkDiagnostic.DNSCounters
    enum Path: Sendable { case fake, forward, refuse, drop }
    enum End: Sendable { case delivered, timeout, cancelled, writeError, transportError, dropped }
    enum Response: Sendable {
        case noError(empty: Bool), nxDomain, servfail, refused, other, malformed

        /// Reads only the DNS header. NOERROR is not a claim of address resolution; CNAME semantics are not inferred.
        static func read(_ data: Data) -> Response {
            guard data.count >= 12 else { return .malformed }
            let bytes = data.prefix(12)
            func byte(_ offset: Int) -> UInt8 { bytes[bytes.startIndex + offset] }
            guard byte(2) & 0x80 != 0 else { return .malformed }
            switch byte(3) & 0x0f {
            case 0: return .noError(empty: byte(6) == 0 && byte(7) == 0)
            case 2: return .servfail
            case 3: return .nxDomain
            case 5: return .refused
            default: return .other
            }
        }
    }

    final class Token: @unchecked Sendable {
        private let run: Run
        private let id: UInt64
        fileprivate init(run: Run, id: UInt64) { self.run = run; self.id = id }
        func path(_ path: Path) { run.path(id, path) }
        func held() { run.held(id) }
        func sent() { run.sent(id) }
        func reply(_ bytes: Data) { run.reply(id, Response.read(bytes)) }
        func finish(_ end: End) { run.finish(id, end) }
        deinit { run.finish(id, .cancelled) }
    }

    /// A flow captures its provider run when admitted. Queued callbacks from an old flow must never begin a
    /// question in a later provider run, even when no token existed before the old provider stopped.
    struct Scope: Sendable {
        fileprivate let run: Run?
        func begin(_ transport: Transport) -> Token? { run?.begin(transport) }
    }

    private final class IDs: @unchecked Sendable {
        private let lock = NSLock()
        private var value: UInt64 = 0
        func next() -> UInt64 { lock.lock(); defer { lock.unlock() }; value &+= 1; return value }
    }
    private static let ids = IDs()
    /// NE may create a replacement provider before the previous one's asynchronous flush finishes. Keep one
    /// writer for this process/file, including its retention timer, rather than one writer per provider instance.
    private static let processLog: NetworkDiagnosticLog = {
        let log = NetworkDiagnosticLog(url: SharedPaths.dnsNetworkDiagnosticLog)
        log.start(lifecycle: false)
        return log
    }()
    private let lock = NSLock()
    private let log: NetworkDiagnosticLog?
    private let ownsLogLifecycle: Bool
    private let emit: @Sendable (Int64, CoreNetworkDiagnostic) -> Void
    private let now: @Sendable () -> TimeInterval
    private let wallTime: @Sendable () -> Int64
    private let maximumPending: Int
    private let interval: TimeInterval
    private var current: Run?
    private var timer: DispatchSourceTimer?

    convenience init() { self.init(log: Self.processLog, ownsLogLifecycle: false) }

    init(log: NetworkDiagnosticLog?, ownsLogLifecycle: Bool = true,
         maximumPending: Int = 4096, interval: TimeInterval = 10,
         now: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         wallTime: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
         emit: (@Sendable (Int64, CoreNetworkDiagnostic) -> Void)? = nil) {
        self.log = log
        self.ownsLogLifecycle = ownsLogLifecycle
        self.maximumPending = max(1, maximumPending)
        self.interval = interval
        self.now = now
        self.wallTime = wallTime
        self.emit = emit ?? { at, value in log?.append(atMs: at, diagnostic: value) }
    }

    func start() {
        lock.lock()
        guard current == nil else { lock.unlock(); return }
        if ownsLogLifecycle { log?.start(lifecycle: false) }
        let run = Run(id: Self.ids.next(), maximumPending: maximumPending, now: now, wallTime: wallTime, emit: emit)
        current = run
        run.started()
        if interval > 0 {
            let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-diagnostics", qos: .utility))
            timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(100))
            timer.setEventHandler { [weak run] in run?.flush() }
            timer.resume()
            self.timer = timer
        }
        lock.unlock()
    }

    func begin(_ transport: Transport) -> Token? {
        scope().begin(transport)
    }

    func scope() -> Scope {
        lock.lock()
        let run = current
        lock.unlock()
        return Scope(run: run)
    }

    func flushWindow() {
        lock.lock()
        let run = current
        lock.unlock()
        run?.flush()
    }

    func stop() {
        lock.lock()
        let run = current
        current = nil
        timer?.cancel()
        timer = nil
        lock.unlock()
        run?.stop()
        lock.lock()
        // A newer start may already own this writer; the old stop must not stop its retention timer.
        if current == nil && ownsLogLifecycle { log?.stop(lifecycle: false) }
        lock.unlock()
    }

    /// For provider shutdown or tests, never a query callback.
    func flushStorage() { log?.flush() }

    fileprivate final class Run: @unchecked Sendable {
        private struct Pending {
            let transport: Transport
            let began: TimeInterval
            var pathSet = false
            var held = false
            var sends: UInt64 = 0
            var replied = false
        }
        private let lock = NSLock()
        // Serializes the tiny window enqueue operations across timer/stop without holding the query counter lock.
        private let emissionLock = NSLock()
        private let id: UInt64
        private let maximumPending: Int
        private let now: @Sendable () -> TimeInterval
        private let wallTime: @Sendable () -> Int64
        private let emit: @Sendable (Int64, CoreNetworkDiagnostic) -> Void
        private var sequence: UInt64 = 0
        private var nextToken: UInt64 = 0
        private var stopped = false
        private var began: TimeInterval
        private var pending: [UInt64: Pending] = [:]
        private var counters: [Transport: Counters] = [:]

        init(id: UInt64, maximumPending: Int, now: @escaping @Sendable () -> TimeInterval,
             wallTime: @escaping @Sendable () -> Int64, emit: @escaping @Sendable (Int64, CoreNetworkDiagnostic) -> Void) {
            self.id = id
            self.maximumPending = maximumPending
            self.now = now
            self.wallTime = wallTime
            self.emit = emit
            began = now()
        }

        func started() {
            emissionLock.lock()
            defer { emissionLock.unlock() }
            lock.lock()
            let value = record(.providerStart)
            lock.unlock()
            emit(wallTime(), value)
        }

        func begin(_ transport: Transport) -> Token? {
            lock.lock()
            defer { lock.unlock() }
            guard !stopped else { return nil }
            guard pending.count < maximumPending else {
                add(transport, \.trackingDrops)
                return nil
            }
            nextToken &+= 1
            pending[nextToken] = Pending(transport: transport, began: now())
            add(transport, \.started)
            return Token(run: self, id: nextToken)
        }

        func path(_ id: UInt64, _ path: Path) {
            lock.lock()
            defer { lock.unlock() }
            guard var p = pending[id], !p.pathSet else { return }
            p.pathSet = true
            pending[id] = p
            let field: WritableKeyPath<Counters, UInt64?>
            switch path {
            case .fake: field = \.fake
            case .forward: field = \.forwarded
            case .refuse: field = \.policyRefused
            case .drop: field = \.dropped
            }
            add(p.transport, field)
        }

        func held(_ id: UInt64) {
            lock.lock()
            defer { lock.unlock() }
            guard var p = pending[id], !p.held else { return }
            p.held = true
            pending[id] = p
            add(p.transport, \.held)
        }

        func sent(_ id: UInt64) {
            lock.lock()
            defer { lock.unlock() }
            guard var p = pending[id] else { return }
            p.sends &+= 1
            pending[id] = p
            add(p.transport, \.attempts)
            if p.sends == 2 { add(p.transport, \.retried) }
        }

        func reply(_ id: UInt64, _ response: Response) {
            lock.lock()
            defer { lock.unlock() }
            guard var p = pending[id], !p.replied else { return }
            p.replied = true
            pending[id] = p
            add(p.transport, \.replies)
            switch response {
            case let .noError(empty):
                add(p.transport, \.noError)
                if empty { add(p.transport, \.noData) }
            case .nxDomain: add(p.transport, \.nxDomain)
            case .servfail: add(p.transport, \.servfail)
            case .refused: add(p.transport, \.refused)
            case .other: add(p.transport, \.otherResponses)
            case .malformed: add(p.transport, \.malformed)
            }
        }

        func finish(_ id: UInt64, _ end: End) {
            lock.lock()
            defer { lock.unlock() }
            finishLocked(id, end, at: now())
        }

        private func finishLocked(_ id: UInt64, _ end: End, at: TimeInterval) {
            guard let p = pending.removeValue(forKey: id) else { return }
            add(p.transport, \.completed)
            add(p.transport, \.elapsedCount)
            let elapsed = milliseconds(at - p.began)
            add(p.transport, \.elapsedSumMs, elapsed)
            var c = counters[p.transport, default: Counters()]
            c.elapsedMaxMs = max(c.elapsedMaxMs ?? 0, elapsed)
            counters[p.transport] = c
            switch end {
            case .delivered: add(p.transport, \.delivered)
            case .timeout: add(p.transport, \.timeouts)
            case .cancelled: add(p.transport, \.cancelled)
            case .writeError: add(p.transport, \.writeErrors)
            case .transportError: add(p.transport, \.transportErrors)
            case .dropped: break // path(.drop) counts the decision, completion just ends the query.
            }
        }

        func flush() {
            emissionLock.lock()
            defer { emissionLock.unlock() }
            lock.lock()
            guard !stopped else { lock.unlock(); return }
            let values = windows(at: now())
            lock.unlock()
            guard !values.isEmpty else { return }
            let at = wallTime()
            values.forEach { emit(at, $0) }
        }

        func stop() {
            emissionLock.lock()
            defer { emissionLock.unlock() }
            lock.lock()
            guard !stopped else { lock.unlock(); return }
            let at = now()
            for id in Array(pending.keys) { finishLocked(id, .cancelled, at: at) }
            var values = windows(at: at)
            stopped = true
            values.append(record(.providerStop))
            lock.unlock()
            let wall = wallTime()
            values.forEach { emit(wall, $0) }
        }

        private func windows(at: TimeInterval) -> [CoreNetworkDiagnostic] {
            var values: [CoreNetworkDiagnostic] = []
            for transport in [Transport.tcp, .udp] {
                let running = pending.values.filter { $0.transport == transport }
                guard counters[transport] != nil || !running.isEmpty else { continue }
                var c = counters[transport, default: Counters()]
                c.pending = UInt64(running.count)
                c.oldestPendingMs = running.map { milliseconds(at - $0.began) }.max() ?? 0
                var value = record(.dnsWindow)
                value.transport = transport
                value.windowMs = milliseconds(at - began)
                value.dns = c
                values.append(value)
            }
            counters.removeAll(keepingCapacity: true)
            began = at
            return values
        }

        private func record(_ event: CoreNetworkDiagnostic.Event) -> CoreNetworkDiagnostic {
            sequence &+= 1
            return CoreNetworkDiagnostic(schema: 1, runID: id, sequence: sequence, generation: 0, event: event, source: .dnsProxy)
        }

        private func add(_ transport: Transport, _ key: WritableKeyPath<Counters, UInt64?>, _ value: UInt64 = 1) {
            var c = counters[transport, default: Counters()]
            c[keyPath: key] = (c[keyPath: key] ?? 0) &+ value
            counters[transport] = c
        }

        private func milliseconds(_ duration: TimeInterval) -> UInt64 {
            guard duration.isFinite, duration > 0 else { return 0 }
            return UInt64(min(duration * 1000, Double(UInt64.max).nextDown))
        }
    }
}
