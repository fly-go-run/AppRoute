import Darwin
import XCTest

/// DNS4 (docs/specs/DNS4-never-end-a-pending-dns-flow.md): a UDP/53 flow is never ended because of the core or a policy.
/// `DNSFlowOwner` holds it, answers locally while the core cannot take it, and goes back to the core on the next query.

private final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
    func update(_ change: (inout Value) -> Void) { lock.lock(); change(&stored); lock.unlock() }
}

/// An app UDP flow driven by the test: one read at a time is checked, writes and closes are recorded.
private final class OwnerFlow: UDPFlowTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var pendingRead: (@Sendable ([UDPDatagram]?, Error?) -> Void)?
    private var scripted: [([UDPDatagram]?, Error?)] = []
    private var writeCompletions: [@Sendable (Error?) -> Void] = []
    private(set) var written: [UDPDatagram] = []
    private(set) var closes: [FlowCloseKind?] = []
    private(set) var openCount = 0
    private(set) var maxConcurrentReads = 0
    private(set) var maxConcurrentWrites = 0
    private var reads = 0
    private var writes = 0
    var completeWrites = true
    var openError: Error?

    func open(_ completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock(); openCount += 1; let error = openError; lock.unlock()
        completion(error)
    }

    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) {
        lock.lock()
        reads += 1
        maxConcurrentReads = max(maxConcurrentReads, reads)
        if scripted.isEmpty {
            pendingRead = { [self] datagrams, error in
                lock.lock(); reads -= 1; lock.unlock()
                completion(datagrams, error)
            }
            lock.unlock()
        } else {
            let next = scripted.removeFirst()
            reads -= 1
            lock.unlock()
            completion(next.0, next.1)
        }
    }

    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        writes += 1
        maxConcurrentWrites = max(maxConcurrentWrites, writes)
        written += datagrams
        let complete = completeWrites
        if complete { writes -= 1 } else { writeCompletions.append { [self] error in
            lock.lock(); writes -= 1; lock.unlock()
            completion(error)
        } }
        lock.unlock()
        if complete { completion(nil) }
    }

    func close(_ kind: FlowCloseKind?) {
        lock.lock(); closes.append(kind); lock.unlock()
    }

    /// The app sends these datagrams (delivered to the pending or next read); nil with an error is a read failure, nil alone EOF.
    func app(sends datagrams: [UDPDatagram]?, error: Error? = nil) {
        lock.lock()
        if let read = pendingRead {
            pendingRead = nil
            lock.unlock()
            read(datagrams, error)
        } else {
            scripted.append((datagrams, error))
            lock.unlock()
        }
    }

    func finishWrites(_ error: Error? = nil) {
        lock.lock()
        let pending = writeCompletions
        writeCompletions = []
        lock.unlock()
        pending.forEach { $0(error) }
    }

    var readPending: Bool { lock.lock(); defer { lock.unlock() }; return pendingRead != nil }
    var replies: [UDPDatagram] { lock.lock(); defer { lock.unlock() }; return written }
    var closed: [FlowCloseKind?] { lock.lock(); defer { lock.unlock() }; return closes }
}

/// Time and timers the test moves by hand.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var time = Date(timeIntervalSince1970: 1_000_000)
    private var blocks: [@Sendable () -> Void] = []
    var now: Date { lock.lock(); defer { lock.unlock() }; return time }
    func advance(_ seconds: TimeInterval) { lock.lock(); time.addTimeInterval(seconds); lock.unlock() }
    func schedule(_ delay: TimeInterval, _ block: @escaping @Sendable () -> Void) { lock.lock(); blocks.append(block); lock.unlock() }
    /// Runs every timer that is waiting (each may arm another).
    func fire() {
        lock.lock(); let due = blocks; blocks = []; lock.unlock()
        due.forEach { $0() }
    }
    var armed: Int { lock.lock(); defer { lock.unlock() }; return blocks.count }
}

private let router = UDPEndpoint(host: .ipv4([192, 168, 100, 1]), port: 53)
private let publicDNS = UDPEndpoint(host: .ipv4([223, 5, 5, 5]), port: 53)

/// A plain query: the given id, RD, one question "<name>.com" A IN.
private func query(_ id: UInt16 = 0x1234, name: String = "chatgpt", to endpoint: UDPEndpoint = router) -> UDPDatagram {
    var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in [name, "com"] { bytes.append(UInt8(label.count)); bytes += Array(label.utf8) }
    bytes += [0, 0, 1, 0, 1]
    return UDPDatagram(endpoint: endpoint, payload: Data(bytes))
}

private func idOf(_ datagram: UDPDatagram) -> UInt16 { UInt16(datagram.payload[0]) << 8 | UInt16(datagram.payload[1]) }
private func rcodeOf(_ datagram: UDPDatagram) -> UInt8 { datagram.payload[3] & 0x0F }

private func eventually(_ what: String, timeout: TimeInterval = 3, _ condition: () -> Bool,
                        file: StaticString = #filePath, line: UInt = #line) {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() > deadline { return XCTFail("timed out waiting for \(what)", file: file, line: line) }
        usleep(2_000)
    }
}

/// A core association the test can watch: the owner's pump gets one end, the test is the core on the other.
private final class FakeLeg: @unchecked Sendable {
    let core: Int32
    let leg: DNSCoreLeg
    private let handles = Locked<[LiveFlowHandle]>([])
    private let finishedCount = Locked(0)

    init(testCase: XCTestCase, onRegister: (@Sendable (LiveFlowHandle) -> Void)? = nil) {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds), 0)
        _ = fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK)
        core = fds[1]
        let handles = handles, finished = finishedCount
        leg = DNSCoreLeg(fd: fds[0], register: { handle in
            handles.update { $0.append(handle) }
            onRegister?(handle)
        }, finished: { finished.update { $0 += 1 } })
    }

    var registered: [LiveFlowHandle] { handles.value }
    var finished: Int { finishedCount.value }

    func receive(within seconds: TimeInterval = 2) -> UDPWire.Message? {
        var buffer = [UInt8](repeating: 0, count: UDPWire.maxMessage + 1)
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            let count = recv(core, &buffer, buffer.count, 0)
            if count >= 0 { return Data(buffer[0..<count]).withUnsafeBytes { UDPWire.decode($0) } }
            usleep(2_000)
        }
        return nil
    }

    func send(_ data: Data) {
        let sent = data.withUnsafeBytes { Darwin.send(core, $0.baseAddress, $0.count, 0) }
        XCTAssertEqual(sent, data.count)
    }

    /// Whether anything but a close message reaches the core within a moment.
    func carriedADatagram(within seconds: TimeInterval = 0.1) -> Bool {
        while let message = receive(within: seconds) {
            if case .datagram = message { return true }
        }
        return false
    }

    func sendReply(_ datagram: UDPDatagram) { send(UDPWire.encode(datagram)!) }

    /// The core ends the association (`reason` 0 normal, 1 refused, 2 unreachable, 3 aborted).
    func sendClose(reason: UInt8) { send(Data([0, reason])) }

    func closeCore() { Darwin.close(core) }
}

private let dnsApp = CoreIdentity(executablePath: "/Applications/Dns.app/Contents/MacOS/Dns", bundleIdentifier: "com.dns", signingIdentifier: "com.dns")

private func dnsPolicy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns", action: action, strict: strict)
}

/// The provider's decision for a DNS flow, with the core refusing the open (`refuse`) or taking it.
private func dnsDecision(_ state: RoutingState, refuse: Bool = true, leg: @escaping @Sendable () -> DNSCoreLeg = { fatalError() }) -> DNSFlowDecision {
    let outcome: UDPFlowOutcome<DNSCoreLeg> = UDPFlowDecider.decide(
        snapshot: state.snapshot, identity: dnsApp, hostname: nil, fakeIP: false, tailnet: false,
        open: { _, _, _ in
            if refuse { throw CoreFlowTable.Exhausted() }
            return leg()
        })
    switch outcome {
    case let .core(opened, _): return .core(opened)
    case let .other(verdict): return .closing(verdict, episode: nil)
    }
}


final class DNSFlowOwnerTests: XCTestCase {
    private let clock = TestClock()

    private func owner(_ flow: OwnerFlow, initial: DNSFlowDecision,
                       decide: @escaping @Sendable () -> DNSFlowDecision = { .local(rcode: DNSResponseCode.servfail, episode: nil) },
                       idle: TimeInterval = 60, legIdle: TimeInterval = 300, maxInFlight: Int = DNSFlowOwner.maxInFlight,
                       episodeEnded: @escaping @Sendable (UUID, Int, Int) -> Void = { _, _, _ in }) -> DNSFlowOwner {
        let owner = DNSFlowOwner(flow: flow, initial: initial, decide: decide, idleTimeout: idle, legIdleTimeout: legIdle,
                                 maxInFlight: maxInFlight, now: { [clock] in clock.now },
                                 schedule: { [clock] delay, block in clock.schedule(delay, block) }, episodeEnded: episodeEnded)
        owner.start()
        return owner
    }

    private func local(_ rcode: UInt8 = DNSResponseCode.servfail) -> DNSFlowDecision { .local(rcode: rcode, episode: nil) }

    // MARK: local mode

    func testLocalModeAnswersEveryQueryWithTheSameIDAndQuestionAndStaysOpen() {
        let flow = OwnerFlow()
        let owner = owner(flow, initial: local())
        eventually("reading") { flow.readPending }
        for i in 0..<100 {
            flow.app(sends: [query(UInt16(i), name: "n\(i)", to: i % 2 == 0 ? router : publicDNS)])
            eventually("answer \(i)") { flow.replies.count == i + 1 }
        }
        for (i, reply) in flow.replies.enumerated() {
            XCTAssertEqual(idOf(reply), UInt16(i))
            XCTAssertEqual(rcodeOf(reply), DNSResponseCode.servfail)
            XCTAssertEqual(reply.payload[2] & 0x80, 0x80, "a response")
            XCTAssertEqual(reply.endpoint, i % 2 == 0 ? router : publicDNS, "from the server the app asked")
            XCTAssertEqual(Data(reply.payload[12...]), Data(query(UInt16(i), name: "n\(i)").payload[12...]), "the question is repeated")
        }
        XCTAssertTrue(flow.closed.isEmpty, "stays open across many queries")
        XCTAssertEqual(flow.maxConcurrentReads, 1)
        XCTAssertEqual(owner.localAnswers, 100)
    }

    func testBlockedAppGetsRefusedAndNonDNSDatagramsAreIgnored() {
        let flow = OwnerFlow()
        _ = owner(flow, initial: local(DNSResponseCode.refused), decide: { .local(rcode: DNSResponseCode.refused, episode: nil) })
        eventually("reading") { flow.readPending }
        flow.app(sends: [UDPDatagram(endpoint: router, payload: Data([1, 2, 3])), query(7)])
        eventually("the one answer") { flow.replies.count == 1 }
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.refused)
        XCTAssertEqual(idOf(flow.replies[0]), 7)
        flow.app(sends: [UDPDatagram(endpoint: router, payload: Data([9]))])
        eventually("reading again") { flow.readPending }
        XCTAssertEqual(flow.replies.count, 1)
        XCTAssertTrue(flow.closed.isEmpty)
    }

    // MARK: ends

    func testItEndsOnAppEOFAndOnAnUnrecoverableReadError() {
        let eof = OwnerFlow()
        _ = owner(eof, initial: local())
        eventually("reading") { eof.readPending }
        eof.app(sends: nil)
        eventually("closed") { !eof.closed.isEmpty }
        XCTAssertEqual(eof.closed.count, 1)
        XCTAssertEqual(eof.closed, [nil], "a clean end for the app's own EOF")

        let broken = OwnerFlow()
        _ = owner(broken, initial: local())
        eventually("reading") { broken.readPending }
        broken.app(sends: nil, error: NSError(domain: "x", code: 1))
        eventually("closed") { !broken.closed.isEmpty }
        XCTAssertEqual(broken.closed, [.aborted])
    }

    func testItEndsWhenOpenFailsAndOnAnUnrecoverableWriteError() {
        let failing = OwnerFlow()
        failing.openError = NSError(domain: "x", code: 2)
        _ = owner(failing, initial: local())
        eventually("closed") { !failing.closed.isEmpty }
        XCTAssertEqual(failing.closed, [.aborted])

        let flow = OwnerFlow()
        flow.completeWrites = false
        _ = owner(flow, initial: local())
        eventually("reading") { flow.readPending }
        flow.app(sends: [query()])
        eventually("a write") { flow.replies.count == 1 }
        flow.finishWrites(NSError(domain: "x", code: 3))
        eventually("closed") { !flow.closed.isEmpty }
        XCTAssertEqual(flow.closed, [.aborted])
    }

    func testIdleLimitEndsALocalFlowOnlyWhenNothingIsPending() {
        let flow = OwnerFlow()
        _ = owner(flow, initial: local(), idle: 60)
        eventually("reading") { flow.readPending }
        eventually("the idle timer") { self.clock.armed == 1 }
        flow.app(sends: [query()])
        eventually("answer") { flow.replies.count == 1 }
        clock.advance(50)
        clock.fire()
        eventually("re-armed") { self.clock.armed == 1 }
        XCTAssertTrue(flow.closed.isEmpty, "50 s after the last query: still within the limit")
        clock.advance(11)
        clock.fire()
        eventually("closed after 61 s") { !flow.closed.isEmpty }
        XCTAssertEqual(flow.closed, [nil])
    }

    func testAnUnansweredWriteKeepsTheFlowPastTheIdleLimit() {
        let flow = OwnerFlow()
        flow.completeWrites = false
        _ = owner(flow, initial: local(), idle: 60)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query()])
        eventually("a write") { flow.replies.count == 1 }
        clock.advance(500)
        clock.fire()
        eventually("re-armed") { self.clock.armed == 1 }
        XCTAssertTrue(flow.closed.isEmpty, "a pending write is not idle")
        flow.finishWrites()
        usleep(100_000)
        clock.advance(70)
        clock.fire()
        eventually("closed once nothing is pending") { !flow.closed.isEmpty }
    }

    /// A non-strict app's DNS flow while the core restarts: the re-decision is "direct" (core unavailable), which a flow that is
    /// already ours cannot be given to the system. It is answered SERVFAIL and kept; the core coming back is picked up.
    func testADirectReDecisionAnswersServfailAndKeepsTheFlowThenReturnsToTheCore() throws {
        let state = RoutingState(policies: [], paused: false, coreRunning: true)
        let flow = OwnerFlow()
        let first = FakeLeg(testCase: self)
        let second = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(first.leg), decide: {
            let outcome: UDPFlowOutcome<DNSCoreLeg> = UDPFlowDecider.decide(
                snapshot: state.snapshot, identity: dnsApp, hostname: nil, fakeIP: false, tailnet: false, open: { _, _, _ in second.leg })
            switch outcome {
            case let .core(leg, _): return .core(leg)
            case let .other(verdict): return .closing(verdict, episode: nil)
            }
        })
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(1)])
        XCTAssertNotNil(first.receive())
        state.setCoreRunning(false) // the core restarts: the leg ends, the next verdict is .direct
        first.sendClose(reason: 3)
        eventually("SERVFAIL for the owed query") { flow.replies.count == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(2, name: "during")])
        eventually("SERVFAIL while the core is down") { flow.replies.count == 2 }
        XCTAssertEqual(rcodeOf(flow.replies[1]), DNSResponseCode.servfail)
        XCTAssertTrue(flow.closed.isEmpty, "never ended because the verdict is direct")
        XCTAssertFalse(second.carriedADatagram(), "nothing was sent anywhere")
        state.setCoreRunning(true)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(3, name: "after")])
        guard case let .datagram(forwarded)? = second.receive() else { return XCTFail("not back on the core") }
        XCTAssertEqual(idOf(forwarded), 3)
        XCTAssertTrue(flow.closed.isEmpty)
    }

    // MARK: core mode and switching

    func testWhenTheCoreEndsInFlightQueriesGetServfailAtOnceAndTheFlowStaysOpen() throws {
        let flow = OwnerFlow()
        let first = FakeLeg(testCase: self)
        let decisions = Locked<[DNSFlowDecision]>([])
        _ = owner(flow, initial: .core(first.leg), decide: { decisions.update { $0.append(.local(rcode: DNSResponseCode.servfail, episode: nil)) }; return .local(rcode: DNSResponseCode.servfail, episode: nil) })
        eventually("reading") { flow.readPending }
        XCTAssertEqual(first.registered.count, 1, "registered before the pump started")
        flow.app(sends: [query(1), query(2, name: "other")])
        for expected in [1, 2] as [UInt16] {
            guard case let .datagram(forwarded)? = first.receive() else { return XCTFail("not forwarded") }
            XCTAssertEqual(idOf(forwarded), expected)
        }
        first.sendReply(UDPDatagram(endpoint: router, payload: Data([0, 1, 0x81, 0x80])))
        eventually("the reply reaches the app") { flow.replies.count == 1 }
        first.sendClose(reason: 3)
        eventually("SERVFAIL for the query still owed") { flow.replies.count == 2 }
        XCTAssertEqual(idOf(flow.replies[1]), 2)
        XCTAssertEqual(rcodeOf(flow.replies[1]), DNSResponseCode.servfail)
        XCTAssertEqual(flow.replies[1].endpoint, router)
        XCTAssertTrue(flow.closed.isEmpty, "the core side ended, the flow did not")
        eventually("the association released") { first.finished == 1 }
        XCTAssertEqual(decisions.value.count, 0, "no re-decision until the next query")
        // The next query is decided again; the core cannot take it, so it is answered locally.
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(3)])
        eventually("local answer") { flow.replies.count == 3 }
        XCTAssertEqual(idOf(flow.replies[2]), 3)
        XCTAssertEqual(decisions.value.count, 1)
        XCTAssertEqual(flow.maxConcurrentReads, 1, "one reader for the flow's whole life")
        XCTAssertEqual(flow.maxConcurrentWrites, 1)
    }

    func testEveryWayTheCoreSideCanEndKeepsTheFlowAlive() throws {
        for reason in [UInt8(0), 1, 2, 3] {
            let flow = OwnerFlow()
            let leg = FakeLeg(testCase: self)
            _ = owner(flow, initial: .core(leg.leg))
            eventually("reading") { flow.readPending }
            flow.app(sends: [query(5)])
            XCTAssertNotNil(leg.receive())
            leg.sendClose(reason: reason)
            eventually("SERVFAIL after close reason \(reason)") { flow.replies.count == 1 }
            XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
            XCTAssertTrue(flow.closed.isEmpty, "close reason \(reason) must not end the flow")
        }
    }

    func testTheCoreSocketFailingAndTheCoresIdleLimitAlsoKeepTheFlowAlive() throws {
        // The core went away: the pump's send fails.
        let flow = OwnerFlow()
        let gone = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(gone.leg))
        eventually("reading") { flow.readPending }
        gone.closeCore()
        flow.app(sends: [query(8)])
        eventually("SERVFAIL after the socket failed") { flow.replies.count == 1 }
        XCTAssertEqual(idOf(flow.replies[0]), 8)
        XCTAssertTrue(flow.closed.isEmpty)

        // The pump's own idle limit (the core applies the same) ends the leg, not the flow.
        let idleFlow = OwnerFlow()
        let idleLeg = FakeLeg(testCase: self)
        _ = owner(idleFlow, initial: .core(idleLeg.leg), legIdle: 0.2)
        eventually("the association released") { idleLeg.finished == 1 }
        XCTAssertTrue(idleFlow.closed.isEmpty)
        eventually("reading") { idleFlow.readPending }
    }

    func testBackToTheCoreOnTheNextQueryOnAFreshAssociation() throws {
        let flow = OwnerFlow()
        let first = FakeLeg(testCase: self)
        let second = FakeLeg(testCase: self)
        let calls = Locked(0)
        let ended = Locked<[(UUID, Int, Int)]>([])
        let episode = UUID()
        _ = owner(flow, initial: .core(first.leg), decide: {
            calls.update { $0 += 1 }
            // First query: still unavailable. Second: recovered.
            return calls.value == 1 ? .local(rcode: DNSResponseCode.servfail, episode: episode) : .core(second.leg)
        }, episodeEnded: { id, answers, switches in ended.update { $0.append((id, answers, switches)) } })
        eventually("reading") { flow.readPending }
        first.sendClose(reason: 3)
        eventually("released") { first.finished == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(10)])
        eventually("local answer") { flow.replies.count == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(11, name: "again")])
        guard case let .datagram(forwarded)? = second.receive() else { return XCTFail("not on the fresh association") }
        XCTAssertEqual(idOf(forwarded), 11)
        XCTAssertFalse(first.carriedADatagram(), "the old association is never reused")
        XCTAssertEqual(second.registered.count, 1)
        // A reply through the new association reaches the app.
        second.sendReply(UDPDatagram(endpoint: router, payload: Data([0, 11, 0x81, 0x80])))
        eventually("the reply") { flow.replies.count == 2 }
        XCTAssertEqual(idOf(flow.replies[1]), 11)
        XCTAssertTrue(flow.closed.isEmpty)
        XCTAssertEqual(flow.maxConcurrentReads, 1)
        eventually("the local stretch reported") { ended.value.count == 1 }
        XCTAssertEqual(ended.value[0].0, episode)
        XCTAssertEqual(ended.value[0].1, 1, "one query answered locally")
        XCTAssertEqual(ended.value[0].2, 2, "core to local and back")
    }

    func testTheInFlightTableIsBoundedAndRepliesRemoveEntries() throws {
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(leg.leg), maxInFlight: 64)
        eventually("reading") { flow.readPending }
        flow.app(sends: (0..<100).map { query(UInt16($0), name: "n\($0)") })
        for _ in 0..<100 { XCTAssertNotNil(leg.receive()) }
        leg.sendReply(UDPDatagram(endpoint: router, payload: Data([0, 99, 0x81, 0x80]))) // 99 answered
        eventually("the reply") { flow.replies.count == 1 }
        leg.sendClose(reason: 3)
        eventually("SERVFAIL for what was owed") { flow.replies.count == 1 + 63 }
        usleep(50_000)
        let failures = flow.replies.dropFirst().map(idOf)
        XCTAssertEqual(failures.count, 63, "64 kept, one of them answered")
        XCTAssertEqual(Set(failures), Set((36..<99).map { UInt16($0) }), "the oldest 36 were dropped, 99 was answered")
        XCTAssertTrue(flow.closed.isEmpty)
    }

    func testAStaleQueryIsNotAnsweredWhenTheCoreEndsMuchLater() throws {
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(leg.leg))
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(1)])
        XCTAssertNotNil(leg.receive())
        clock.advance(DNSFlowOwner.inFlightLife + 1)
        leg.sendClose(reason: 3)
        eventually("released") { leg.finished == 1 }
        usleep(50_000)
        XCTAssertTrue(flow.replies.isEmpty, "the querier gave up on it long ago")
        XCTAssertTrue(flow.closed.isEmpty)
    }

    // MARK: policy and registry

    func testAPolicyChangeThroughTheRegistryEndsTheLegAndTheNextQueryIsDecidedUnderTheNewPolicy() throws {
        let state = RoutingState(policies: [dnsPolicy(.proxy(target: "HK"), strict: true)], paused: false, coreRunning: true)
        let registry = LiveFlowRegistry()
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self) { handle in
            registry.register(token: 1, flowID: UUID(), identity: dnsApp, handle: handle, transport: .udp)
        }
        _ = owner(flow, initial: .core(leg.leg), decide: { dnsDecision(state) })
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(1)])
        XCTAssertNotNil(leg.receive())
        // The app becomes 禁止联网.
        let old = state.snapshot
        state.setPolicies([dnsPolicy(.block)])
        XCTAssertEqual(registry.terminateChanged(from: old, to: state.snapshot).count, 1)
        eventually("SERVFAIL for the owed query") { flow.replies.count == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(2)])
        eventually("REFUSED for the next one") { flow.replies.count == 2 }
        XCTAssertEqual(rcodeOf(flow.replies[1]), DNSResponseCode.refused)
        XCTAssertTrue(flow.closed.isEmpty, "a policy change does not end the flow")
        XCTAssertFalse(leg.carriedADatagram(), "nothing more went to the core")
    }

    func testAPolicyThatBecameStrictIsHonouredOnTheFreshAssociation() throws {
        let state = RoutingState(policies: [dnsPolicy(.proxy(target: "HK"))], paused: false, coreRunning: true)
        let registry = LiveFlowRegistry()
        let flow = OwnerFlow()
        let first = FakeLeg(testCase: self) { handle in registry.register(token: 1, flowID: UUID(), identity: dnsApp, handle: handle, transport: .udp) }
        let flagsSeen = Locked<[UInt32]>([])
        let second = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(first.leg), decide: {
            let outcome: UDPFlowOutcome<DNSCoreLeg> = UDPFlowDecider.decide(
                snapshot: state.snapshot, identity: dnsApp, hostname: nil, fakeIP: false, tailnet: false,
                open: { verdict, _, _ in flagsSeen.update { $0.append(verdict.coreFlags) }; return second.leg })
            if case let .core(leg, _) = outcome { return .core(leg) }
            return .local(rcode: DNSResponseCode.servfail, episode: nil)
        })
        eventually("reading") { flow.readPending }
        let old = state.snapshot
        state.setPolicies([dnsPolicy(.proxy(target: "HK"), strict: true)])
        XCTAssertEqual(registry.terminateChanged(from: old, to: state.snapshot).count, 1, "UDP flows end when the app becomes strict")
        eventually("released") { first.finished == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(4)])
        guard case .datagram? = second.receive() else { return XCTFail("not forwarded") }
        XCTAssertEqual(flagsSeen.value, [FlowDecision.CoreFlowFlags.strict], "decided again, with the strict flag")
        XCTAssertTrue(flow.closed.isEmpty)
    }

    func testTheGenerationCheckAtRegistrationEndsTheLegNotTheFlow() throws {
        let state = RoutingState(policies: [dnsPolicy(.proxy(target: "HK"))], paused: false, coreRunning: true)
        let decidedUnder = state.snapshot
        state.setPolicies([dnsPolicy(.block)]) // lands between the decision and the registration
        let registry = LiveFlowRegistry()
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self) { handle in
            let killed = registry.register(token: 1, flowID: UUID(), identity: dnsApp, handle: handle, transport: .udp,
                                           decidedUnder: decidedUnder, current: { state.snapshot })
            XCTAssertEqual(killed.count, 1)
        }
        _ = owner(flow, initial: .core(leg.leg), decide: { dnsDecision(state) })
        eventually("the association released without ever opening") { leg.finished == 1 }
        eventually("reading") { flow.readPending }
        XCTAssertTrue(flow.closed.isEmpty)
        flow.app(sends: [query(6)])
        eventually("REFUSED") { flow.replies.count == 1 }
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.refused)
        XCTAssertFalse(leg.carriedADatagram(), "the ended association carried nothing")
    }

    func testTheStrictDirectEventEndsTheLegNotTheFlow() throws {
        let registry = LiveFlowRegistry()
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self) { handle in registry.register(token: 5, flowID: UUID(), identity: dnsApp, handle: handle, transport: .udp) }
        _ = owner(flow, initial: .core(leg.leg))
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(9)])
        XCTAssertNotNil(leg.receive())
        registry.terminate(token: 5, kind: .hostUnreachable)
        eventually("SERVFAIL for the owed query") { flow.replies.count == 1 }
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
        XCTAssertTrue(flow.closed.isEmpty)
    }

    func testAStaleHandleNeverEndsANewerLeg() throws {
        let flow = OwnerFlow()
        let first = FakeLeg(testCase: self)
        let second = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(first.leg), decide: { .core(second.leg) })
        eventually("reading") { flow.readPending }
        first.sendClose(reason: 0)
        eventually("released") { first.finished == 1 }
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(1)])
        XCTAssertNotNil(second.receive())
        first.registered.forEach { $0.terminate(.aborted) } // the registry's old entry fires late
        usleep(50_000)
        flow.app(sends: [query(2, name: "next")])
        guard case let .datagram(next)? = second.receive() else { return XCTFail("the newer leg was ended") }
        XCTAssertEqual(idOf(next), 2)
        XCTAssertEqual(second.finished, 0)
    }

    func testEndingTheFlowTellsTheCoreAndReleasesTheAssociation() throws {
        let flow = OwnerFlow()
        let leg = FakeLeg(testCase: self)
        _ = owner(flow, initial: .core(leg.leg))
        eventually("reading") { flow.readPending }
        flow.app(sends: nil) // the app closed its socket
        eventually("closed") { !flow.closed.isEmpty }
        var last: UDPWire.Message?
        while let message = leg.receive(within: 0.2) { last = message }
        XCTAssertEqual(last, .close(.aborted), "the DNS owner cancels its outstanding resolver leg")
        eventually("released") { leg.finished == 1 }
    }
}

// MARK: decisions

final class DNSFlowDecisionTests: XCTestCase {
    private let app = CoreIdentity(executablePath: "/Applications/Dns.app/Contents/MacOS/Dns", bundleIdentifier: "com.dns", signingIdentifier: "com.dns")

    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns", action: action, strict: strict)
    }

    private func outcome(_ state: RoutingState, refuse: Bool = false, fakeIP: Bool = false, tailnet: Bool = false) -> UDPFlowOutcome<Int> {
        UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: fakeIP, tailnet: tailnet,
                              open: { _, _, _ in if refuse { throw CoreFlowTable.Exhausted() }; return 7 })
    }

    /// What a DNS flow does with each verdict that closes a flow today: answers locally, never ends.
    private func dns(_ outcome: UDPFlowOutcome<Int>) -> (kind: String, rcode: UInt8?) {
        switch outcome {
        case .core: return ("core", nil)
        case let .other(verdict):
            if verdict.action == .direct { return ("direct", nil) }
            guard case let .local(rcode, _) = DNSFlowDecision.closing(verdict, episode: nil) else { return ("?", nil) }
            return ("local", rcode)
        }
    }

    func testEveryClosingVerdictBecomesALocalAnswerAndOnlyBlockIsRefused() {
        let servfail = DNSResponseCode.servfail, refused = DNSResponseCode.refused
        let proxy = AppPolicy.Action.proxy(target: "HK")
        // strict, core unavailable (starting, failed, reload failed)
        XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(proxy, strict: true)], coreRunning: false))).rcode, servfail)
        // strict, routing paused
        XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(proxy, strict: true)], paused: true, coreRunning: true))).rcode, servfail)
        // 禁止联网, in every state
        for (paused, running) in [(false, true), (true, true), (false, false)] {
            XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(.block)], paused: paused, coreRunning: running))).rcode, refused)
        }
        // strict with a missing target
        XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(proxy, strict: true)], coreRunning: true, missingTargets: ["HK"]))).rcode, servfail)
        // a restrictive policy exists and the flow's identity is too incomplete to rule it out
        let unidentified = UDPFlowDecider.decide(snapshot: RoutingState(policies: [policy(.block)], coreRunning: true).snapshot,
                                                 identity: CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: ""),
                                                 hostname: nil, fakeIP: false, tailnet: false, open: { _, _, _ in 1 })
        XCTAssertEqual(dns(unidentified).rcode, servfail)
        // a tailnet address or a fake IP while the core is unavailable
        let tailscale = RoutingState(coreRunning: false)
        tailscale.setTailscale(true)
        XCTAssertEqual(dns(outcome(tailscale, tailnet: true)).rcode, servfail)
        XCTAssertEqual(dns(outcome(RoutingState(coreRunning: false), fakeIP: true)).rcode, servfail)
    }

    func testTheReDecisionAfterTheCoreRefusesTheOpen() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        let failures = Locked(0)
        func decide(_ state: RoutingState) -> (kind: String, rcode: UInt8?) {
            dns(UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false, tailnet: false,
                                      open: { _, _, _ in throw CoreFlowTable.Exhausted() }, openFailed: { _ in failures.update { $0 += 1 } }))
        }
        XCTAssertEqual(decide(RoutingState(policies: [policy(proxy, strict: true)], coreRunning: true)).rcode, DNSResponseCode.servfail,
                       "strict: closed becomes SERVFAIL")
        XCTAssertEqual(decide(RoutingState(policies: [policy(proxy)], coreRunning: true)).kind, "direct",
                       "non-strict: the system carries it (flow start), or the flow ends so the app's next flow does")
        XCTAssertEqual(decide(RoutingState(coreRunning: true)).kind, "direct")
        XCTAssertEqual(failures.value, 3)
        // A fake-IP flow is never given to the system.
        XCTAssertEqual(dns(UDPFlowDecider.decide(snapshot: RoutingState(coreRunning: true).snapshot, identity: app, hostname: nil,
                                                 fakeIP: true, tailnet: false, open: { _, _, _ in throw CoreFlowTable.Exhausted() })).rcode,
                       DNSResponseCode.servfail)
    }

    func testADirectVerdictAfterTheFlowStartedIsAlsoAnswerLocally() {
        for state in [RoutingState(coreRunning: false), RoutingState(policies: [policy(.direct)], coreRunning: true),
                      RoutingState(paused: true, coreRunning: true)] {
            guard case let .other(verdict) = outcome(state), verdict.action == .direct else { return XCTFail("expected direct") }
            guard case let .local(rcode, _) = DNSFlowDecision.closing(verdict, episode: nil) else { return XCTFail("ended") }
            XCTAssertEqual(rcode, DNSResponseCode.servfail)
        }
    }

    func testTheCoreTakingTheFlowOrTheAppBeingDirectIsNotLocal() {
        XCTAssertEqual(dns(outcome(RoutingState(coreRunning: true))).kind, "core")
        XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(.proxy(target: "HK"), strict: true)], coreRunning: true))).kind, "core")
        XCTAssertEqual(dns(outcome(RoutingState(policies: [policy(.direct)], coreRunning: true))).kind, "direct")
        XCTAssertEqual(dns(outcome(RoutingState(coreRunning: false))).kind, "direct", "non-strict with the core unavailable: unchanged, direct at flow start")
    }
}

// MARK: DNS5, held while the core starts

/// docs/specs/DNS5-hold-strict-dns-while-core-starts.md: a strict app's query during `coreStarting` is held, not answered; the
/// end of the start (up, failed, cancelled) or the hold limit releases it.
final class DNSFlowOwnerHoldTests: XCTestCase {
    private let clock = TestClock()
    private let strictHK = AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns",
                                     action: .proxy(target: "HK"), strict: true)

    /// A routing state in the middle of a core start, the way `CoreLifecycle.launch` leaves it.
    private func startingState(_ policy: AppPolicy? = nil) -> RoutingState {
        let state = RoutingState(policies: [policy ?? strictHK], coreRunning: false)
        state.setCoreStarting(true)
        return state
    }

    /// The provider's decision for a DNS query: held while the core starts, local when it cannot be, the core otherwise.
    private func decision(_ state: RoutingState, legs: Locked<[FakeLeg]>, episode: UUID? = nil) -> DNSFlowDecision {
        let outcome: UDPFlowOutcome<DNSCoreLeg> = UDPFlowDecider.decide(
            snapshot: state.snapshot, identity: dnsApp, hostname: nil, fakeIP: false, tailnet: false,
            open: { _, _, _ in
                let leg = FakeLeg(testCase: self)
                legs.update { $0.append(leg) }
                return leg.leg
            })
        switch outcome {
        case let .core(opened, _): return .core(opened)
        case let .other(verdict):
            if DNSFlowDecision.holds(verdict, coreStarting: state.snapshot.coreStarting) { return .hold(expired: { episode }) }
            return .closing(verdict, episode: episode)
        }
    }

    private func owner(_ flow: OwnerFlow, state: RoutingState, legs: Locked<[FakeLeg]>, episode: UUID? = nil,
                       holdLimit: TimeInterval = 5, maxHeld: Int = DNSFlowOwner.maxHeld, budget: DNSHoldBudget = DNSHoldBudget(),
                       awaitStart: (@Sendable (@escaping @Sendable () -> Void) -> Void)? = nil,
                       episodeEnded: @escaping @Sendable (UUID, Int, Int) -> Void = { _, _, _ in }) -> DNSFlowOwner {
        nonisolated(unsafe) let test = self
        let owner = DNSFlowOwner(
            flow: flow, initial: decision(state, legs: legs, episode: episode),
            decide: { test.decision(state, legs: legs, episode: episode) },
            holdLimit: holdLimit, maxHeld: maxHeld, holdBudget: budget, now: { [clock] in clock.now },
            schedule: { [clock] delay, block in clock.schedule(delay, block) },
            awaitStart: awaitStart ?? { work in state.whenStartEnds(work) }, episodeEnded: episodeEnded)
        owner.start()
        return owner
    }

    private func quiet(_ flow: OwnerFlow) {
        usleep(80_000)
        XCTAssertTrue(flow.replies.isEmpty, "nothing is answered while held")
    }

    func testAHeldQueryGoesThroughTheCoreOnceTheStartSucceedsAndIsNotCountedAsLocal() throws {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        let ended = Locked(0)
        let owner = owner(flow, state: state, legs: legs, episode: UUID(), episodeEnded: { _, _, _ in ended.update { $0 += 1 } })
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(21)])
        quiet(flow)
        XCTAssertTrue(legs.value.isEmpty, "no association is opened for a held query")
        // The start finishes the way CoreSwitchOn leaves the state.
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        eventually("a fresh association") { legs.value.count == 1 }
        let leg = legs.value[0]
        guard case let .datagram(forwarded)? = leg.receive() else { return XCTFail("not forwarded through the core") }
        XCTAssertEqual(idOf(forwarded), 21)
        XCTAssertEqual(leg.registered.count, 1)
        leg.sendReply(UDPDatagram(endpoint: router, payload: Data([0, 21, 0x81, 0x80])))
        eventually("the core's reply") { flow.replies.count == 1 }
        XCTAssertEqual(flow.replies[0].payload[3] & 0x0F, 0, "the core's answer, not an error")
        XCTAssertEqual(owner.localAnswers, 0)
        XCTAssertEqual(ended.value, 0, "no local stretch is reported")
        XCTAssertEqual(flow.maxConcurrentReads, 1)
        XCTAssertTrue(flow.closed.isEmpty)
    }

    func testQueriesThatArriveBeforeTheStartEndsAreAllForwardedInOrder() throws {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs)
        eventually("reading") { flow.readPending }
        for id in 1...3 {
            flow.app(sends: [query(UInt16(id), name: "n\(id)", to: id == 2 ? publicDNS : router)])
            eventually("read again \(id)") { flow.readPending }
        }
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        eventually("a fresh association") { legs.value.count == 1 }
        var ids: [UInt16] = []
        while ids.count < 3, case let .datagram(datagram)? = legs.value[0].receive() { ids.append(idOf(datagram)) }
        XCTAssertEqual(ids, [1, 2, 3])
    }

    func testAFailedOrCancelledStartAnswersTheHeldQueryAtOnce() {
        for failure in ["failed", "cancelled"] {
            let state = startingState()
            let legs = Locked<[FakeLeg]>([])
            let flow = OwnerFlow()
            _ = owner(flow, state: state, legs: legs)
            eventually("reading") { flow.readPending }
            flow.app(sends: [query(31)])
            quiet(flow)
            // Failed: CoreSwitchOn.fail / coreFailed; cancelled: deactivate. Both leave the core not running and the start over.
            state.setCoreRunning(false)
            if failure == "failed" { state.setCoreError("x") }
            state.setCoreStarting(false)
            eventually("the answer (\(failure))") { flow.replies.count == 1 }
            XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
            XCTAssertEqual(idOf(flow.replies[0]), 31)
            XCTAssertTrue(legs.value.isEmpty, "nothing reaches the core")
            XCTAssertTrue(flow.closed.isEmpty)
        }
    }

    func testBlockedAppsAreRefusedAtOnceAndNeverHeld() {
        let block = AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns", action: .block)
        let state = startingState(block)
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(41)])
        eventually("answered while the core still starts") { flow.replies.count == 1 }
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.refused)
    }

    func testOnlyAStrictCoreUnavailableVerdictIsHeldAndOnlyWhileStarting() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        func verdict(_ state: RoutingState) -> FlowDecision.Verdict {
            state.snapshot.decide(identity: dnsApp, transport: .udp, ownProcess: false)
        }
        let strictStarting = startingState()
        XCTAssertTrue(DNSFlowDecision.holds(verdict(strictStarting), coreStarting: true))
        XCTAssertFalse(DNSFlowDecision.holds(verdict(strictStarting), coreStarting: false), "a failed or cancelled start is answered")
        let paused = RoutingState(policies: [strictHK], paused: true, coreRunning: true)
        XCTAssertFalse(DNSFlowDecision.holds(verdict(paused), coreStarting: true), "paused strict is rejected, not waiting for a core")
        let missing = RoutingState(policies: [strictHK], coreRunning: false, missingTargets: ["HK"])
        XCTAssertFalse(DNSFlowDecision.holds(verdict(missing), coreStarting: true), "a missing target is blocked")
        let nonStrict = RoutingState(policies: [AppPolicy(match: strictHK.match, displayName: "Dns", action: proxy)], coreRunning: false)
        XCTAssertFalse(DNSFlowDecision.holds(verdict(nonStrict), coreStarting: true), "non-strict: direct, never held")
        let block = RoutingState(policies: [AppPolicy(match: strictHK.match, displayName: "Dns", action: .block)], coreRunning: false)
        XCTAssertFalse(DNSFlowDecision.holds(verdict(block), coreStarting: true))
    }

    func testTheHoldLimitAnswersServfailAndLaterQueriesGoThroughTheCore() throws {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        let ended = Locked<[(UUID, Int, Int)]>([])
        let episode = UUID()
        _ = owner(flow, state: state, legs: legs, episode: episode, episodeEnded: { id, answers, switches in ended.update { $0.append((id, answers, switches)) } })
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(51)])
        eventually("the idle and the hold timer") { self.clock.armed >= 2 }
        clock.advance(4.9)
        clock.fire()
        quiet(flow)
        clock.advance(0.2)
        clock.fire()
        eventually("SERVFAIL after the limit") { flow.replies.count == 1 }
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
        XCTAssertEqual(idOf(flow.replies[0]), 51)
        XCTAssertTrue(legs.value.isEmpty)
        // The core comes up later: the next query is a core query.
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        usleep(50_000)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(52, name: "later")])
        eventually("a fresh association") { legs.value.count == 1 }
        guard case let .datagram(forwarded)? = legs.value[0].receive() else { return XCTFail("not forwarded") }
        XCTAssertEqual(idOf(forwarded), 52)
        eventually("the local stretch reported") { ended.value.count == 1 }
        XCTAssertEqual(ended.value[0].0, episode)
        XCTAssertEqual(ended.value[0].1, 1)
    }

    func testTheHoldLimitCountsFromEachQuerysArrival() {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(1)])
        eventually("read again") { flow.readPending }
        eventually("the idle and the hold timer") { self.clock.armed >= 2 }
        clock.advance(3)
        flow.app(sends: [query(2, name: "second")])
        eventually("read again") { flow.readPending }
        clock.advance(2.5) // first: 5.5 s, second: 2.5 s
        clock.fire()
        eventually("only the first expired") { flow.replies.count == 1 }
        XCTAssertEqual(idOf(flow.replies[0]), 1)
        clock.advance(2.6)
        clock.fire()
        eventually("the second one") { flow.replies.count == 2 }
        XCTAssertEqual(idOf(flow.replies[1]), 2)
    }

    func testThe65thHeldQueryAnswersTheOldestAndARepeatIsHeldOnce() throws {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs)
        eventually("reading") { flow.readPending }
        for id in 1...65 {
            flow.app(sends: [query(UInt16(id), name: "n\(id)")])
            eventually("read again \(id)") { flow.readPending }
        }
        eventually("one eviction") { flow.replies.count == 1 }
        XCTAssertEqual(idOf(flow.replies[0]), 1, "the oldest")
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
        // A repeat of a held query (same server, ID and question) adds nothing and evicts nothing.
        flow.app(sends: [query(65, name: "n65")])
        eventually("read again") { flow.readPending }
        usleep(50_000)
        XCTAssertEqual(flow.replies.count, 1)
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        eventually("a fresh association") { legs.value.count == 1 }
        var ids: [UInt16] = []
        while case let .datagram(datagram)? = legs.value[0].receive(within: 0.3) { ids.append(idOf(datagram)) }
        XCTAssertEqual(ids, Array(UInt16(2)...65), "64 queries, each once")
    }

    func testTheGlobalBudgetAnswersSurplusQueriesAtOnceAndEndingTheFlowReleasesIt() {
        let budget = DNSHoldBudget(limit: 2)
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs, budget: budget)
        eventually("reading") { flow.readPending }
        for id in 1...3 {
            flow.app(sends: [query(UInt16(id), name: "n\(id)")])
            eventually("read again \(id)") { flow.readPending }
        }
        eventually("the third answered at once") { flow.replies.count == 1 }
        XCTAssertEqual(idOf(flow.replies[0]), 3)
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
        XCTAssertEqual(budget.held, 2)
        flow.app(sends: nil) // the app closes its socket while two are held
        eventually("closed") { !flow.closed.isEmpty }
        eventually("budget released") { budget.held == 0 }
        XCTAssertEqual(flow.replies.count, 1, "nothing is answered to a closed flow")
    }

    /// A start that ends into another start at once keeps the held queries and their arrival times: the limit counts from the
    /// first arrival however many starts follow.
    func testBackToBackStartsDoNotRestartTheHoldLimit() {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        let waiters = Locked<[@Sendable () -> Void]>([])
        _ = owner(flow, state: state, legs: legs, awaitStart: { work in waiters.update { $0.append(work) } })
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(71)])
        eventually("the idle and the hold timer") { self.clock.armed >= 2 }
        eventually("waiting for the start") { waiters.value.count == 1 }
        clock.advance(3)
        // The first start ends and the next one is already running (coreStarting stays true): held again, 3 s used.
        let first = waiters.value
        waiters.update { $0 = [] }
        first.forEach { $0() }
        eventually("waiting for the next start") { waiters.value.count == 1 }
        XCTAssertTrue(flow.replies.isEmpty)
        clock.advance(2.5) // 5.5 s since arrival, 2.5 s since the second start began
        clock.fire()
        eventually("SERVFAIL 5 s after arrival") { flow.replies.count == 1 }
        XCTAssertEqual(idOf(flow.replies[0]), 71)
        XCTAssertEqual(rcodeOf(flow.replies[0]), DNSResponseCode.servfail)
        XCTAssertTrue(legs.value.isEmpty)
    }

    func testAStartThatBeginsAgainKeepsTheQueriesHeldWithTheirOriginalDeadline() throws {
        let state = startingState()
        let legs = Locked<[FakeLeg]>([])
        let flow = OwnerFlow()
        _ = owner(flow, state: state, legs: legs)
        eventually("reading") { flow.readPending }
        flow.app(sends: [query(61)])
        eventually("read again") { flow.readPending }
        eventually("the idle and the hold timer") { self.clock.armed >= 2 }
        // The first start ends without a core and a retry begins at once: the query stays held.
        state.setCoreStarting(true)
        state.setCoreStarting(false)
        state.setCoreStarting(true)
        usleep(100_000)
        XCTAssertTrue(flow.replies.isEmpty || rcodeOf(flow.replies[0]) == DNSResponseCode.servfail)
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        eventually("a fresh association or an answer") { legs.value.count == 1 || flow.replies.count >= 1 }
    }
}

private final class StartSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var waiters: [@Sendable () -> Void] = []
    func await(_ work: @escaping @Sendable () -> Void) { lock.lock(); waiters.append(work); lock.unlock() }
    func end() { lock.lock(); let due = waiters; waiters = []; lock.unlock(); due.forEach { $0() } }
}

final class DNSStartHoldTests: XCTestCase {
    private func make(budget: DNSHoldBudget = DNSHoldBudget(), signal: StartSignal, clock: TestClock) -> DNSStartHold {
        DNSStartHold(budget: budget, limit: 5, awaitStart: { signal.await($0) }, schedule: { delay, work in clock.schedule(delay, work) })
    }

    func testTheStartEndingResolvesOnceAndTheLimitAfterwardsDoesNothing() {
        let signal = StartSignal(), clock = TestClock(), budget = DNSHoldBudget()
        let outcomes = Locked<[DNSStartHold.Outcome]>([])
        let hold = make(budget: budget, signal: signal, clock: clock)
        XCTAssertTrue(hold.hold { outcome in outcomes.update { $0.append(outcome) } })
        XCTAssertEqual(budget.held, 1)
        XCTAssertTrue(outcomes.value.isEmpty, "nothing before the start ends")
        signal.end()
        XCTAssertEqual(outcomes.value.count, 1)
        guard case .startEnded? = outcomes.value.first else { return XCTFail("the start end resolved it") }
        XCTAssertEqual(budget.held, 0)
        clock.fire()
        XCTAssertEqual(outcomes.value.count, 1, "the limit after the end does nothing")
    }

    func testTheLimitResolvesOnceAndALateStartEndDoesNothing() {
        let signal = StartSignal(), clock = TestClock(), budget = DNSHoldBudget()
        let outcomes = Locked<[DNSStartHold.Outcome]>([])
        let hold = make(budget: budget, signal: signal, clock: clock)
        XCTAssertTrue(hold.hold { outcome in outcomes.update { $0.append(outcome) } })
        clock.fire()
        signal.end()
        XCTAssertEqual(outcomes.value.count, 1)
        guard case .limitPassed? = outcomes.value.first else { return XCTFail("the limit resolved it") }
        XCTAssertEqual(budget.held, 0)
    }

    func testAnExhaustedBudgetRefusesToHoldWithoutResolving() {
        let signal = StartSignal(), clock = TestClock()
        let budget = DNSHoldBudget(limit: 1)
        let hold = make(budget: budget, signal: signal, clock: clock)
        let resolved = Locked(0)
        XCTAssertTrue(hold.hold { _ in resolved.update { $0 += 1 } })
        XCTAssertFalse(hold.hold { _ in resolved.update { $0 += 1 } })
        signal.end()
        XCTAssertEqual(resolved.value, 1)
    }

    func testOnlyAStrictRefusalIsHeldAndOnlyWhileStarting() {
        XCTAssertTrue(DNSQueryDecision.holds(.refuse, access: .strict, coreStarting: true))
        XCTAssertFalse(DNSQueryDecision.holds(.refuse, access: .strict, coreStarting: false))
        for access in [DNSQueryDecision.Access.blocked, .unverified, .allowed, .passthrough, .direct] {
            XCTAssertFalse(DNSQueryDecision.holds(.refuse, access: access, coreStarting: true), "\(access) is answered at once")
        }
        XCTAssertFalse(DNSQueryDecision.holds(.forward, access: .strict, coreStarting: true))
        XCTAssertFalse(DNSQueryDecision.holds(.fake, access: .strict, coreStarting: true))
    }

    /// A held query whose transparent proxy unregistered before the hold ended (the proxy stopped) is refused locally, never
    /// forwarded: with no registration a fresh query is forwarded unchanged, a held one belongs to a strict app.
    func testAHeldQueryIsRefusedNotForwardedWhenTheRegistrationIsGoneAtRelease() {
        let strictApp = AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns",
                                  action: .proxy(target: "HK"), strict: true)
        let state = RoutingState(policies: [strictApp], coreRunning: false)
        state.setCoreStarting(true)
        // The bridge's registration, as the DNS proxy reads it.
        let registered = Locked<RoutingState.Snapshot?>(state.snapshot)
        let fresh = DNSQueryDecision.access(snapshot: registered.value, identity: dnsApp, ownProcess: false, wasHeld: false)
        XCTAssertEqual(fresh, .strict)
        XCTAssertTrue(DNSQueryDecision.holds(.refuse, access: fresh, coreStarting: state.snapshot.coreStarting))

        let signal = StartSignal(), clock = TestClock()
        let hold = DNSStartHold(budget: DNSHoldBudget(), limit: 5, awaitStart: { signal.await($0) },
                                schedule: { delay, work in clock.schedule(delay, work) })
        let decided = Locked<DNSQueryDecision.Action?>(nil)
        XCTAssertTrue(hold.hold { _ in
            let access = DNSQueryDecision.access(snapshot: registered.value, identity: dnsApp, ownProcess: false, wasHeld: true)
            decided.value = DNSQueryDecision.decide(question: DNSQuestion(name: "api.example.com", type: 1, qclass: 1),
                                                    issuingFakes: false, access: access, ownProcess: false, supplementalDomains: [])
        })
        registered.value = nil // the transparent proxy stops (unregister) while the query is held
        state.setCoreStarting(false)
        signal.end()
        XCTAssertEqual(decided.value, .refuse)
        // Without the held flag the same missing registration forwards, which is what a fresh query gets.
        let freshAfter = DNSQueryDecision.access(snapshot: nil, identity: dnsApp, ownProcess: false, wasHeld: false)
        XCTAssertEqual(DNSQueryDecision.decide(question: DNSQuestion(name: "api.example.com", type: 1, qclass: 1),
                                               issuingFakes: false, access: freshAfter, ownProcess: false, supplementalDomains: []),
                       .forward)
    }

    func testRoutingStateReleasesWaitersWhenAStartEndsAndRunsAtOnceWhenNoneIsInProgress() {
        let state = RoutingState()
        let ran = Locked(0)
        state.whenStartEnds { ran.update { $0 += 1 } }
        XCTAssertEqual(ran.value, 1, "no start in progress: at once")
        state.setCoreStarting(true)
        state.whenStartEnds { ran.update { $0 += 1 } }
        state.whenStartEnds { ran.update { $0 += 1 } }
        state.setCoreStarting(true)
        XCTAssertEqual(ran.value, 1)
        state.setCoreRunning(true)
        state.setCoreStarting(false)
        XCTAssertEqual(ran.value, 3)
        state.setCoreStarting(false)
        XCTAssertEqual(ran.value, 3, "each waiter once")
    }
}
