import Foundation

/// Hands out the synthetic source ports that join a flow's `FlowRecord` to the core's events. A port is never given
/// to two live flows: `allocate` skips ports still in use and wraps around at the end of the range.
struct SourcePortAllocator: Sendable {
    /// Loopback source ports 1024...61023 (60 000 live core connections at most).
    static let defaultRange: ClosedRange<UInt16> = 1024...61023

    private let range: ClosedRange<UInt16>
    private var next: UInt16
    private var live = Set<UInt16>()

    init(range: ClosedRange<UInt16> = defaultRange) {
        self.range = range
        next = range.lowerBound
    }

    var liveCount: Int { live.count }

    /// nil when every port in the range is in use.
    mutating func allocate() -> UInt16? {
        guard live.count < range.count else { return nil }
        while live.contains(next) { advance() }
        let port = next
        live.insert(port)
        advance()
        return port
    }

    mutating func release(_ port: UInt16) {
        live.remove(port)
    }

    private mutating func advance() {
        next = next == range.upperBound ? range.lowerBound : next + 1
    }
}

/// One event from the core (`AppRouteCoreSetEventHandler`): the rule match of a core connection and, when it ends,
/// its traffic. Decoded from the core's JSON; fields the contract does not name are ignored.
struct CoreEvent: Decodable, Equatable, Sendable {
    /// The flow token given to `AppRouteCoreOpenTCPFrom`; events are joined to flows by it.
    var token: UInt64
    var port: UInt16
    /// Unix milliseconds.
    var at: Int64
    var rule: String?
    var rulePayload: String?
    var chain: [String]?
    /// "global" | "direct" when the rule is the outbound mode's MATCH (the core stamps it when the decision is made); absent otherwise.
    var mode: String?
    var upload: Int64?
    var download: Int64?
    var closed: Bool?
    /// The classified dial failure (`FlowFailure`) of a connection that never reached its destination; end event only.
    var failure: String?
    var elapsedMs: Int64?
    /// The host the core sniffed for a flow opened with an IP only (the core's `host`; its `dstIP` is not needed here).
    /// Also the domain a fake IP was turned back into (enhanced mode).
    var host: String?
    /// A fixed token for a failure the kind alone does not explain: "fake-ip-missing" (kind `dns`).
    var reason: String?
    /// The entry node a chained landing node dialled through (outermost first); absent for a flow through no chain.
    var entry: [String]?
    /// DNS1: "core" | "doh" | "fake" for a port-53 flow the core answers itself, with the query counts on the end event.
    var dns: String?
    var dnsAnswered: Int64?
    var dnsFailed: Int64?
    /// "missing-targets" for the one event that is no connection's: after a publish nobody asked for (a subscription
    /// refresh) the app-policy targets that name no group or node changed. `token` and `port` are 0 then.
    var kind: String?
    var missingTargets: [String]?
    var diagnostic: CoreNetworkDiagnostic?

    var isFinal: Bool { closed == true }
    var isMissingTargetsChange: Bool { kind == "missing-targets" }
    var isNetworkDiagnostic: Bool { kind == "network-diagnostic" }

    func flowUpdate(flowID: UUID) -> FlowUpdate {
        let time = Date(timeIntervalSince1970: Double(at) / 1000)
        return FlowUpdate(flowID: flowID, timestamp: time, rule: rule, rulePayload: rulePayload, chain: chain,
                          uploadBytes: upload, downloadBytes: download, closedAt: isFinal ? time : nil,
                          reason: reason, failure: failure, elapsedMs: elapsedMs, effectiveHost: host, entry: entry,
                          dns: dns, dnsAnswered: dnsAnswered, dnsFailed: dnsFailed, mode: mode)
    }
}

/// The extension's core connections: flow token -> flow id for the core's events, and the source ports in use.
/// The two lifetimes are independent. A port is held from `begin` until the flow's pump has finished
/// (`portFinished`), whether or not the core's events ever arrive; the core refuses a port it still considers live,
/// and `begin` then simply picks another. A token is never reused, so a late event of an old flow can never be
/// written to a newer flow that got the same port. Thread-safe: the core's events arrive on its own thread while
/// flows start on the provider's.
final class CoreFlowTable: @unchecked Sendable {
    struct Exhausted: Error {}
    /// Thrown by the `begin` body when the core refuses the port because a connection on it has not unwound yet.
    struct PortInUse: Error {}

    /// A flow whose pump finished but whose end event never came is forgotten after this long.
    static let staleAfter: TimeInterval = 300

    private let lock = NSLock()
    private let now: @Sendable () -> Date
    private var ports: SourcePortAllocator
    private var nextToken: UInt64 = 1
    private var flows: [UInt64: UUID] = [:]
    private var heldPorts: [UInt64: UInt16] = [:]
    /// Tokens currently inside `begin`: early core events arriving before `body` finishes writing the `FlowRecord`
    /// are buffered here and drained in strict FIFO order once `body` succeeds.
    private var pendingEvents: [UInt64: [FlowUpdate]] = [:]
    private var finished: [(token: UInt64, at: Date)] = []
    private var finishedHead = 0

    init(ports: SourcePortAllocator = SourcePortAllocator(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.ports = ports
        self.now = now
    }

    /// Flows still waiting for their end event.
    var liveCount: Int { locked { flows.count } }
    /// Ports currently held.
    var heldPortCount: Int { locked { heldPorts.count } }

    /// Reserves a source port, a token and a flow id and runs `body` (which opens the core connection and writes
    /// the flow's `FlowRecord`) without holding the table's lock. Any core events arriving for this token before
    /// `body` returns are buffered inside the table instead of being returned from `update(for:)`. If `body` throws
    /// `PortInUse` another port is tried; any other error releases everything and is rethrown.
    func begin<T>(_ body: (_ port: UInt16, _ token: UInt64, _ flowID: UUID) throws -> T) throws -> T {
        try begin(onBuffered: { _ in }, body)
    }

    /// Same as `begin(_:)`, invoking `onBuffered` outside the lock with any core events that arrived while `body` was
    /// running, guaranteeing they are emitted strictly after `body` wrote the `FlowRecord` and strictly before any
    /// later events returned by `update(for:)`.
    func begin<T>(onBuffered: ([FlowUpdate]) -> Void,
                  _ body: (_ port: UInt16, _ token: UInt64, _ flowID: UUID) throws -> T) throws -> T {
        for _ in 0..<16 {
            let allocated: (port: UInt16, token: UInt64, flowID: UUID) = try locked {
                guard let port = ports.allocate() else { throw Exhausted() }
                let token = nextToken
                nextToken += 1
                let flowID = UUID()
                flows[token] = flowID
                heldPorts[token] = port
                pendingEvents[token] = []
                return (port, token, flowID)
            }
            do {
                let result = try body(allocated.port, allocated.token, allocated.flowID)
                drainPending(token: allocated.token, onBuffered: onBuffered)
                return result
            } catch {
                locked {
                    flows[allocated.token] = nil
                    heldPorts[allocated.token] = nil
                    pendingEvents[allocated.token] = nil
                    ports.release(allocated.port)
                }
                if error is PortInUse { continue }
                throw error
            }
        }
        throw Exhausted()
    }

    /// Drains buffered events outside the lock while keeping `pendingEvents[token]` present so newly arriving events
    /// queue behind the batch being flushed rather than overtaking it.
    private func drainPending(token: UInt64, onBuffered: ([FlowUpdate]) -> Void) {
        while true {
            let batch: [FlowUpdate]? = locked {
                guard let queued = pendingEvents[token], !queued.isEmpty else {
                    pendingEvents.removeValue(forKey: token)
                    return nil
                }
                pendingEvents[token] = []
                return queued
            }
            guard let batch else { return }
            onBuffered(batch)
        }
    }

    /// The flow's pump has finished: its port may be reused (the core refuses it while a connection on it is still
    /// unwinding). The flow stays known until its end event arrives, or is forgotten after `staleAfter`.
    func portFinished(token: UInt64) {
        locked {
            if let port = heldPorts.removeValue(forKey: token) { ports.release(port) }
            let time = now()
            finished.append((token, time))
            while finishedHead < finished.count, time.timeIntervalSince(finished[finishedHead].at) > Self.staleAfter {
                flows[finished[finishedHead].token] = nil
                finishedHead += 1
            }
            if finishedHead > 1024 {
                finished.removeFirst(finishedHead)
                finishedHead = 0
            }
        }
    }

    /// The update to write for a core event, or nil for a flow that is unknown (or already ended, or still inside `begin`,
    /// in which case the update is buffered for `begin` to flush right after writing the `FlowRecord`). A final event
    /// forgets the flow; it does not touch the port.
    func update(for event: CoreEvent) -> FlowUpdate? {
        locked {
            guard let flowID = flows[event.token] else { return nil }
            if event.isFinal { flows[event.token] = nil }
            let update = event.flowUpdate(flowID: flowID)
            if pendingEvents[event.token] != nil {
                pendingEvents[event.token]!.append(update)
                return nil
            }
            return update
        }
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}
