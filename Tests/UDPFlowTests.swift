import Darwin
import XCTest

/// U1: the wire format of the UDP socket pair, the pump between an app UDP flow and the core, and what a policy change does
/// to live UDP flows (docs/specs/U1-udp-by-rules.md).

private func ip4(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> UDPEndpoint.Host { .ipv4([a, b, c, d]) }

private func datagram(_ host: UDPEndpoint.Host, _ port: UInt16, _ payload: String) -> UDPDatagram {
    UDPDatagram(endpoint: UDPEndpoint(host: host, port: port), payload: Data(payload.utf8))
}

private func decode(_ data: Data) -> UDPWire.Message? {
    data.withUnsafeBytes { UDPWire.decode($0) }
}

// MARK: wire format

final class UDPWireTests: XCTestCase {
    func testDatagramsRoundTripForEveryAddressType() throws {
        let cases = [datagram(ip4(93, 184, 216, 34), 3478, "stun"),
                     datagram(.ipv6([0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), 443, "v6"),
                     datagram(.name("example.com"), 53, "by name"),
                     datagram(ip4(10, 0, 0, 1), 9, "")]
        for original in cases {
            let encoded = try XCTUnwrap(UDPWire.encode(original))
            XCTAssertEqual(decode(encoded), .datagram(original))
        }
    }

    func testTheLayoutIsTheOneTheCoreReads() throws {
        // type 1, the four address bytes, the port big endian, the payload: what the Rust core parses.
        XCTAssertEqual(UDPWire.encode(datagram(ip4(1, 2, 3, 4), 0x1234, "x")), Data([1, 1, 2, 3, 4, 0x12, 0x34, 0x78]))
        XCTAssertEqual(UDPWire.encode(datagram(.name("ab"), 80, "")), Data([3, 2, 0x61, 0x62, 0, 80]))
    }

    func testLimits() {
        let largest = Data(repeating: 1, count: UDPWire.maxPayload)
        XCTAssertNotNil(UDPWire.encode(UDPDatagram(endpoint: UDPEndpoint(host: ip4(1, 1, 1, 1), port: 1), payload: largest)))
        XCTAssertNil(UDPWire.encode(UDPDatagram(endpoint: UDPEndpoint(host: ip4(1, 1, 1, 1), port: 1), payload: largest + [0])),
                     "a payload over 65535 bytes is not carried")
        XCTAssertNil(UDPWire.encode(datagram(.name(""), 1, "x")))
        XCTAssertNil(UDPWire.encode(datagram(.name(String(repeating: "a", count: 256)), 1, "x")))
        XCTAssertNil(UDPWire.encode(datagram(ip4(1, 1, 1, 1), 0, "x")), "port 0 is not a destination")
        XCTAssertNil(UDPWire.encode(datagram(.ipv4([1, 2, 3]), 1, "x")))
        let name255 = datagram(.name(String(repeating: "a", count: 255)), 1, "")
        XCTAssertLessThanOrEqual(UDPWire.encode(name255)!.count, UDPWire.maxMessage)
    }

    func testMalformedMessagesAreRejected() {
        XCTAssertNil(decode(Data()))
        XCTAssertNil(decode(Data([9, 1, 2, 3, 4, 0, 80])), "unknown address type")
        XCTAssertNil(decode(Data([1, 1, 2, 3])), "short IPv4")
        XCTAssertNil(decode(Data([1, 1, 2, 3, 4, 0])), "no port")
        XCTAssertNil(decode(Data([1, 1, 2, 3, 4, 0, 0])), "port 0")
        XCTAssertNil(decode(Data([3, 0, 0, 80])), "empty name")
        XCTAssertNil(decode(Data([3, 5, 0x61, 0, 80])), "name longer than the message")
        XCTAssertNil(decode(Data([4] + [UInt8](repeating: 0, count: 17))), "short IPv6")
    }

    func testCloseMessages() {
        XCTAssertEqual(UDPWire.closeMessage, Data([0]))
        XCTAssertEqual(decode(Data([0])), .close(.normal))
        XCTAssertEqual(decode(Data([0, 0])), .close(.normal))
        XCTAssertEqual(decode(Data([0, 1])), .close(.refused))
        XCTAssertEqual(decode(Data([0, 2])), .close(.unreachable))
        XCTAssertEqual(decode(Data([0, 3])), .close(.aborted))
        XCTAssertEqual(decode(Data([0, 77])), .close(.aborted), "an unknown reason is an abort")
        XCTAssertNil(UDPWire.CloseReason.normal.flowCloseKind, "an idle or stopped flow ends cleanly")
        XCTAssertEqual(UDPWire.CloseReason.refused.flowCloseKind, .refused)
        XCTAssertEqual(UDPWire.CloseReason.unreachable.flowCloseKind, .hostUnreachable)
    }
}

// MARK: policy change

private let udpApp = CoreIdentity(executablePath: "/Applications/Udp.app/Contents/MacOS/Udp", bundleIdentifier: "com.udp", signingIdentifier: "com.udp")

private final class FakeHandle: LiveFlowHandle, @unchecked Sendable {
    private let lock = NSLock()
    private var kinds: [FlowCloseKind] = []
    func terminate(_ kind: FlowCloseKind) { lock.lock(); kinds.append(kind); lock.unlock() }
    var terminated: [FlowCloseKind] { lock.lock(); defer { lock.unlock() }; return kinds }
}

final class UDPPolicyChangeTests: XCTestCase {
    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.udp", path: "/Applications/Udp.app"), displayName: "Udp", action: action, strict: strict)
    }

    private func state(_ policies: [AppPolicy], paused: Bool = false) -> RoutingState {
        RoutingState(policies: policies, paused: paused, coreRunning: true)
    }

    /// What happens to a live flow of `transport` when `state` is changed by `apply`.
    private func change(_ transport: FlowDecision.Transport, from: RoutingState, _ apply: (RoutingState) -> Void) -> FlowCloseKind? {
        let old = from.snapshot
        apply(from)
        return PolicyChange.closeKind(for: udpApp, from: old, to: from.snapshot, transport: transport)
    }

    func testNativeUDPNeedsWholeAppConsentAndSafeContext() throws {
        let original = policy(.proxy(target: "HK"))
        var split = original
        split.nativeUDP = true
        XCTAssertFalse(AppPolicyCoding.encode([original]).contains("nativeUDP"))
        XCTAssertEqual(AppPolicyCoding.decode(AppPolicyCoding.encode([original, split])), [original, split])
        let routing = state([split])
        func verdict(_ transport: FlowDecision.Transport = .udp, allowed: Bool = true,
                     fake: Bool = false, tail: Bool = false) -> FlowDecision.Verdict {
            routing.snapshot.decide(identity: udpApp, transport: transport, ownProcess: false,
                                    fakeIPDestination: fake, tailnetDestination: tail, allowNativeUDP: allowed)
        }
        XCTAssertEqual(verdict().reason, FlowReason.nativeUDP)
        XCTAssertEqual(verdict(.tcp).action, .core)
        XCTAssertEqual(verdict(allowed: false).action, .core) // DNS or remembered fake range
        XCTAssertEqual(verdict(fake: true).action, .core)
        XCTAssertEqual(routing.snapshot.dnsAccess(identity: udpApp), .allowed)
        routing.setTailscale(true)
        XCTAssertEqual(verdict().action, .core) // next datagram might be tailnet
        XCTAssertEqual(verdict(tail: true).action, .core)
        routing.setTailscale(false)
        routing.setPolicies([original])
        XCTAssertEqual(verdict().action, .core)
        XCTAssertEqual(change(.udp, from: state([original])) { $0.setPolicies([split]) }, .aborted)
        XCTAssertEqual(change(.udp, from: state([split])) { $0.setPolicies([original]) }, .aborted)
        XCTAssertNil(change(.tcp, from: state([original])) { $0.setPolicies([split]) })
        split.strict = true
        routing.setPolicies([split])
        XCTAssertTrue(verdict().strictExit)
        split.action = .block
        routing.setPolicies([split])
        XCTAssertEqual(verdict().action, .close)
        XCTAssertEqual(routing.snapshot.dnsAccess(identity: udpApp), .blocked)
    }

    func testTurningStrictOnEndsALiveUDPFlowButNotATCPOne() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(change(.udp, from: state([policy(proxy)])) { $0.setPolicies([policy(proxy, strict: true)]) }, .aborted,
                       "its associations were dialled without the strict flag")
        XCTAssertNil(change(.tcp, from: state([policy(proxy)])) { $0.setPolicies([policy(proxy, strict: true)]) },
                     "a TCP connection's one dial is already made; unchanged behaviour")
        XCTAssertEqual(change(.udp, from: state([])) { $0.setPolicies([policy(proxy, strict: true)]) }, .aborted, "跟随默认 → strict")
        XCTAssertEqual(change(.udp, from: state([policy(.direct)])) { $0.setPolicies([policy(proxy, strict: true)]) }, .aborted)
    }

    func testBecomingBlockedEndsALiveUDPFlow() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        for from in [[policy(proxy)], [policy(proxy, strict: true)], [policy(.direct)], []] {
            XCTAssertEqual(change(.udp, from: state(from)) { $0.setPolicies([policy(.block)]) }, .refused)
        }
    }

    func testChangingTheTargetEndsALiveUDPFlow() {
        XCTAssertEqual(change(.udp, from: state([policy(.proxy(target: "HK"))])) { $0.setPolicies([policy(.proxy(target: "US"))]) }, .aborted)
        XCTAssertEqual(change(.udp, from: state([policy(.proxy(target: "HK"), strict: true)])) {
            $0.setPolicies([policy(.proxy(target: "US"), strict: true)])
        }, .aborted)
    }

    func testThingsThatMustNotEndALiveUDPFlow() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertNil(change(.udp, from: state([policy(proxy, strict: true)])) { $0.setPaused(true) }, "pause: the extension keeps enforcing")
        XCTAssertNil(change(.udp, from: state([policy(proxy)])) { $0.setPaused(true) })
        XCTAssertNil(change(.udp, from: state([policy(proxy, strict: true)])) { $0.setPolicies([policy(proxy, strict: true)]) }, "unchanged")
        XCTAssertNil(change(.udp, from: state([policy(proxy, strict: true)])) { $0.setPolicies([policy(proxy)]) }, "strict turned off")
        XCTAssertNil(change(.tcp, from: state([policy(proxy)])) { $0.setPolicies([policy(.direct)]) }, "直连 leaves a live TCP flow alone")
    }

    /// A UDP flow of a 直连 app to a fake IP carries the direct flag for its whole life; it must not outlive the app's
    /// policy being 直连.
    func testAnyChangeOfThePolicyActionEndsALiveUDPFlow() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(change(.udp, from: state([policy(.direct)])) { $0.setPolicies([policy(proxy)]) }, .aborted, "直连 then 代理")
        XCTAssertEqual(change(.udp, from: state([policy(.direct)])) { $0.setPolicies([]) }, .aborted, "直连 then 跟随默认")
        XCTAssertEqual(change(.udp, from: state([policy(proxy)])) { $0.setPolicies([policy(.direct)]) }, .aborted, "代理 then 直连")
        XCTAssertEqual(change(.udp, from: state([])) { $0.setPolicies([policy(proxy)]) }, .aborted, "跟随默认 then 代理")
        XCTAssertNil(change(.tcp, from: state([policy(.direct)])) { $0.setPolicies([policy(proxy)]) }, "a TCP flow is unaffected")
        XCTAssertNil(change(.udp, from: state([policy(.direct)])) { $0.setPolicies([policy(.direct)]) }, "unchanged")
        XCTAssertNil(change(.udp, from: state([policy(.direct)])) { $0.setPaused(true) }, "pause is not a policy change")
    }

    func testRegistryEndsUDPAndTCPFlowsByTheirOwnRules() {
        let registry = LiveFlowRegistry()
        let udp = FakeHandle(), tcp = FakeHandle()
        let udpID = UUID(), tcpID = UUID()
        registry.register(token: 1, flowID: udpID, identity: udpApp, handle: udp, transport: .udp)
        registry.register(token: 2, flowID: tcpID, identity: udpApp, handle: tcp, transport: .tcp)
        let proxy = AppPolicy.Action.proxy(target: "HK")
        let s = state([policy(proxy)])
        let old = s.snapshot
        s.setPolicies([policy(proxy, strict: true)])
        let killed = registry.terminateChanged(from: old, to: s.snapshot)
        XCTAssertEqual(killed.map(\.flowID), [udpID], "strict ends the UDP flow only")
        XCTAssertEqual(udp.terminated, [.aborted])
        XCTAssertEqual(tcp.terminated, [])
        XCTAssertEqual(registry.count, 1)
        // 禁止联网 ends what is left.
        let blocked = state([policy(.block)])
        XCTAssertEqual(registry.terminateChanged(from: s.snapshot, to: blocked.snapshot).map(\.flowID), [tcpID])
    }

    func testAUDPFlowDecidedBeforeStrictWasTurnedOnIsEndedWhenItRegisters() {
        let registry = LiveFlowRegistry()
        let handle = FakeHandle()
        let s = state([policy(.proxy(target: "HK"))])
        let decidedUnder = s.snapshot
        s.setPolicies([policy(.proxy(target: "HK"), strict: true)]) // lands between the decision and the registration
        let killed = registry.register(token: 9, flowID: UUID(), identity: udpApp, handle: handle, transport: .udp,
                                       decidedUnder: decidedUnder, current: { s.snapshot })
        XCTAssertEqual(killed.count, 1)
        XCTAssertEqual(handle.terminated, [.aborted], "ended before the pump opens the flow")
    }
}

// MARK: pump

/// An app UDP flow driven by the test: reads are scripted, writes and closes are recorded.
private final class FakeUDPFlow: UDPFlowTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var pendingRead: (@Sendable ([UDPDatagram]?, Error?) -> Void)?
    private var scripted: [([UDPDatagram]?, Error?)] = []
    private var writeCompletions: [@Sendable (Error?) -> Void] = []
    private(set) var written: [[UDPDatagram]] = []
    private(set) var closes: [FlowCloseKind?] = []
    private(set) var opened = false
    var completeWrites = true

    func open(_ completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock(); opened = true; lock.unlock()
        completion(nil)
    }

    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) {
        lock.lock()
        if scripted.isEmpty {
            pendingRead = completion
            lock.unlock()
        } else {
            let next = scripted.removeFirst()
            lock.unlock()
            completion(next.0, next.1)
        }
    }

    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        written.append(datagrams)
        let complete = completeWrites
        if !complete { writeCompletions.append(completion) }
        lock.unlock()
        if complete { completion(nil) }
    }

    func close(_ kind: FlowCloseKind?) {
        lock.lock(); closes.append(kind); lock.unlock()
    }

    /// The app sends these datagrams (delivered to the pump's pending or next read).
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

    /// Completes every write the pump is waiting on.
    func failWrites(_ error: Error?) {
        lock.lock()
        let pending = writeCompletions
        writeCompletions = []
        lock.unlock()
        pending.forEach { $0(error) }
    }

    var writtenCount: Int { lock.lock(); defer { lock.unlock() }; return written.reduce(0) { $0 + $1.count } }
    var closed: [FlowCloseKind?] { lock.lock(); defer { lock.unlock() }; return closes }
}

final class UDPFlowPumpTests: XCTestCase {
    /// The pump's end of a socket pair, and the test's end standing in for the core.
    private func pair(buffer: Int? = nil) -> (pump: Int32, core: Int32) {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds), 0)
        if var size = buffer.map({ Int32($0) }) {
            for fd in fds {
                setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
                setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
            }
        }
        _ = fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK)
        let coreEnd = fds[1]
        addTeardownBlock { Darwin.close(coreEnd) }
        return (fds[0], coreEnd)
    }

    private func coreReceive(_ fd: Int32, within seconds: TimeInterval = 2) -> Data? {
        var buffer = [UInt8](repeating: 0, count: UDPWire.maxMessage + 1)
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            let count = recv(fd, &buffer, buffer.count, 0)
            if count >= 0 { return Data(buffer[0..<count]) }
            usleep(5_000)
        }
        return nil
    }

    private func coreSend(_ fd: Int32, _ data: Data) {
        let sent = data.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        XCTAssertEqual(sent, data.count)
    }

    private func eventually(_ what: String, timeout: TimeInterval = 2, _ condition: () -> Bool,
                            file: StaticString = #filePath, line: UInt = #line) {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            if Date() > deadline { return XCTFail("timed out waiting for \(what)", file: file, line: line) }
            usleep(5_000)
        }
    }

    private func start(_ flow: FakeUDPFlow, _ fd: Int32, idle: TimeInterval = 300, maxQueued: Int = 256,
                       finished: XCTestExpectation? = nil) -> UDPFlowPump {
        let pump = UDPFlowPump(flow: flow, fd: fd, idleTimeout: idle, maxQueued: maxQueued, onFinish: { finished?.fulfill() })
        pump.start()
        return pump
    }

    func testEachDatagramCarriesItsOwnDestination() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        _ = start(flow, pumpFD)
        let a = datagram(ip4(1, 1, 1, 1), 53, "dns"), b = datagram(.name("stun.example.com"), 3478, "stun")
        flow.app(sends: [a, b])
        XCTAssertEqual(decode(try XCTUnwrap(coreReceive(core))), .datagram(a))
        XCTAssertEqual(decode(try XCTUnwrap(coreReceive(core))), .datagram(b),
                       "one flow, two destinations: each datagram keeps the endpoint the app gave it")
        // The app keeps sending on the same flow.
        let c = datagram(ip4(8, 8, 8, 8), 53, "again")
        flow.app(sends: [c])
        XCTAssertEqual(decode(try XCTUnwrap(coreReceive(core))), .datagram(c))
    }

    func testRepliesAreWrittenWithTheirOwnSourceNotTheFlowsFirstEndpoint() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        _ = start(flow, pumpFD)
        let first = datagram(ip4(1, 1, 1, 1), 53, "q")
        flow.app(sends: [first])
        _ = coreReceive(core)
        let fromOther = datagram(ip4(9, 9, 9, 9), 3478, "binding response")
        coreSend(core, try XCTUnwrap(UDPWire.encode(fromOther)))
        coreSend(core, try XCTUnwrap(UDPWire.encode(datagram(ip4(1, 1, 1, 1), 53, ""))))
        eventually("two replies") { flow.writtenCount == 2 }
        XCTAssertEqual(flow.written.flatMap { $0 }, [fromOther, datagram(ip4(1, 1, 1, 1), 53, "")],
                       "the source the core reports, in order, empty payloads included")
    }

    func testManyIndependentUDPAssociations() throws {
        let done = expectation(description: "all finished")
        done.expectedFulfillmentCount = 128
        let pairs = (0..<128).map { _ in (pair(), FakeUDPFlow()) }
        let packet = try XCTUnwrap(UDPWire.encode(datagram(ip4(192, 0, 2, 1), 4444, "tail")))
        for (fds, flow) in pairs { _ = start(flow, fds.pump, finished: done) }
        for (fds, _) in pairs {
            coreSend(fds.core, packet)
            coreSend(fds.core, UDPWire.closeMessage)
        }
        wait(for: [done], timeout: 5)
        for (_, flow) in pairs {
            XCTAssertEqual(flow.writtenCount, 1)
            XCTAssertEqual(flow.closed, [nil])
        }
    }

    func testNormalCloseAfterReplyInSameBatch() throws {
        for _ in 0..<20 {
            let (fd, core) = pair()
            let flow = FakeUDPFlow()
            let reply = datagram(ip4(192, 0, 2, 1), 4444, "tail")
            coreSend(core, try XCTUnwrap(UDPWire.encode(reply)))
            coreSend(core, Data([0, 0]))
            let done = expectation(description: "finished")
            _ = start(flow, fd, finished: done)
            wait(for: [done], timeout: 2)
            XCTAssertEqual(flow.written, [[reply]])
            XCTAssertEqual(flow.closed, [nil])
        }
    }

    func testDrainWhileWriting() throws {
        enum End { case success, failure, revoke, timeout, refused }
        for end in [End.success, .failure, .revoke, .timeout, .refused] {
            let (fd, core) = pair()
            let flow = FakeUDPFlow()
            flow.completeWrites = false
            let done = expectation(description: "finished")
            let pump = start(flow, fd, finished: done)
            let packet = try XCTUnwrap(UDPWire.encode(datagram(ip4(192, 0, 2, 1), 4444, "tail")))
            coreSend(core, packet)
            eventually("first write") { flow.writtenCount == 1 }
            coreSend(core, packet)
            coreSend(core, Data([0, end == .refused ? 1 : 0]))
            if end != .refused {
                usleep(30_000)
                XCTAssertTrue(flow.closed.isEmpty)
            }
            switch end {
            case .success:
                flow.failWrites(nil)
                eventually("second write") { flow.writtenCount == 2 }
                flow.failWrites(nil)
            case .failure: flow.failWrites(NSError(domain: "test", code: 1))
            case .revoke: pump.terminate(.hostUnreachable)
            case .timeout, .refused: break
            }
            wait(for: [done], timeout: 2)
            flow.failWrites(nil)
            let stats = pump.droppedCounters // barrier after the late completion
            XCTAssertEqual(stats.drainTimeouts, end == .timeout ? 1 : 0)
            XCTAssertEqual(stats.writeFailures, end == .failure ? 1 : 0)
            XCTAssertEqual(stats.replies, 2)
            XCTAssertEqual(stats.peakToFlow, 1)
            let expected: FlowCloseKind? = switch end {
            case .success: nil
            case .revoke: .hostUnreachable
            case .refused: .refused
            default: .aborted
            }
            XCTAssertEqual(flow.closed, [expected])
        }
    }

    func testTheCoresCloseMessageEndsTheFlowWithItsReason() {
        for (reason, expected) in [(UInt8(1), FlowCloseKind.refused), (2, .hostUnreachable), (3, .aborted)] {
            let (pumpFD, core) = pair()
            let flow = FakeUDPFlow()
            let done = expectation(description: "finished \(reason)")
            _ = start(flow, pumpFD, finished: done)
            coreSend(core, Data([0, reason]))
            wait(for: [done], timeout: 2)
            XCTAssertEqual(flow.closed.count, 1)
            XCTAssertEqual(flow.closed.first, .some(expected))
            XCTAssertNil(coreReceive(core, within: 0.1), "the core ended it: nothing to tell it")
        }
        // A clean end (idle, core stopped) is not an error for the app.
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished normal")
        _ = start(flow, pumpFD, finished: done)
        coreSend(core, Data([0, 0]))
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.closed.count, 1)
        XCTAssertEqual(flow.closed.first, .some(nil))
    }

    func testTheAppEndingTheFlowTellsTheCore() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished")
        _ = start(flow, pumpFD, finished: done)
        flow.app(sends: nil, error: NSError(domain: "x", code: 1))
        wait(for: [done], timeout: 2)
        XCTAssertEqual(try XCTUnwrap(coreReceive(core)), UDPWire.abortMessage, "an explicit close, not just a closed descriptor")
        XCTAssertEqual(flow.closed.count, 1)
    }

    func testClosedPumpIsReleasedBeforeItsIdleDeadline() {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished")
        var pump: UDPFlowPump? = start(flow, pumpFD, finished: done)
        weak var released = pump
        // Complete the pending read so the fake itself does not retain the pump through its callback.
        flow.app(sends: nil)
        XCTAssertEqual(coreReceive(core), UDPWire.closeMessage)
        coreSend(core, Data([0, 0]))
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.closed, [nil])
        pump = nil
        eventually("closed pump to be released, without waiting for its 300-second idle timer") { released == nil }
    }

    func testTerminateEndsTheFlowWithTheKindAndTellsTheCore() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished")
        let pump = start(flow, pumpFD, finished: done)
        eventually("open") { flow.opened }
        pump.terminate(.aborted)
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.closed.first, .some(.aborted))
        XCTAssertEqual(try XCTUnwrap(coreReceive(core)), UDPWire.abortMessage)
        // Terminating twice, or after the end, does nothing more.
        pump.terminate(.refused)
        usleep(50_000)
        XCTAssertEqual(flow.closed.count, 1)
    }

    func testPolicyTerminationInterruptsNormalEOF() {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished after policy change")
        let pump = start(flow, pumpFD, finished: done)
        flow.app(sends: nil)
        XCTAssertEqual(coreReceive(core), UDPWire.closeMessage)
        pump.terminate(.refused)
        XCTAssertEqual(coreReceive(core), UDPWire.abortMessage)
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.closed, [.refused])
    }

    func testATerminatedPumpNeverOpensTheFlow() {
        let (pumpFD, _) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished")
        let pump = UDPFlowPump(flow: flow, fd: pumpFD, onFinish: { done.fulfill() })
        pump.terminate(.refused) // registered, ended by a policy change, then started
        pump.start()
        wait(for: [done], timeout: 2)
        usleep(50_000)
        XCTAssertFalse(flow.opened)
    }

    func testAFlowWithoutTrafficEndsAfterTheIdleTime() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let done = expectation(description: "finished")
        _ = start(flow, pumpFD, idle: 0.4, finished: done)
        // Traffic in either direction keeps it alive.
        for _ in 0..<3 {
            usleep(200_000)
            coreSend(core, try XCTUnwrap(UDPWire.encode(datagram(ip4(1, 1, 1, 1), 1, "reply"))))
        }
        XCTAssertTrue(flow.closed.isEmpty, "replies count as traffic")
        usleep(200_000)
        flow.app(sends: [datagram(ip4(1, 1, 1, 1), 1, "send")])
        usleep(300_000)
        XCTAssertTrue(flow.closed.isEmpty, "sends count as traffic")
        wait(for: [done], timeout: 3)
        XCTAssertEqual(flow.closed.count, 1)
        XCTAssertEqual(flow.closed.first, .some(nil), "idle is a clean end")
        // The core is told too (after the datagram the app sent).
        var last: Data?
        while let message = coreReceive(core, within: 0.1) { last = message }
        XCTAssertEqual(last, UDPWire.abortMessage)
        XCTAssertEqual(UDPFlowPump.defaultIdleTimeout, 300, "the figure of the spec, as in the core")
    }

    func testTheQueueTowardsTheCoreIsBoundedAndNothingIsLostSilently() throws {
        // The default socket buffer holds only a few datagrams, so the pump has to queue (bounded) and drop the rest.
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let pump = start(flow, pumpFD, maxQueued: 4)
        let payload = String(repeating: "x", count: 1200)
        let batch = (0..<60).map { _ in datagram(ip4(1, 1, 1, 1), 9, payload) }
        flow.app(sends: batch)
        eventually("the pump to fill its queue") { pump.droppedCounters.droppedToCore > 0 }
        var received = 0
        while coreReceive(core, within: 0.3) != nil { received += 1 }
        let dropped = pump.droppedCounters.droppedToCore
        XCTAssertGreaterThan(dropped, 0)
        XCTAssertEqual(received + dropped, 60, "every datagram was delivered or counted as dropped")
        XCTAssertLessThan(received, 60)
        // Once drained, the pump reads from the app again.
        let again = datagram(ip4(2, 2, 2, 2), 9, "after")
        flow.app(sends: [again])
        XCTAssertEqual(decode(try XCTUnwrap(coreReceive(core))), .datagram(again))
    }

    func testTheQueueTowardsTheAppIsBoundedAndCounted() throws {
        let (pumpFD, core) = pair(buffer: 256 << 10)
        let flow = FakeUDPFlow()
        flow.completeWrites = false // the app does not accept replies
        let pump = start(flow, pumpFD, maxQueued: 4)
        eventually("open") { flow.opened }
        let reply = try XCTUnwrap(UDPWire.encode(datagram(ip4(1, 1, 1, 1), 9, "r")))
        for _ in 0..<100 { coreSend(core, reply) }
        eventually("replies to be dropped") { pump.droppedCounters.droppedToFlow > 0 }
        XCTAssertLessThanOrEqual(flow.writtenCount, 32 + 4 * 2, "in flight plus the bounded queue")
        XCTAssertGreaterThan(pump.droppedCounters.droppedToFlow, 0)
    }

    func testUnrepresentableDatagramsAreDroppedAndCounted() throws {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        let pump = start(flow, pumpFD)
        let tooLong = UDPDatagram(endpoint: UDPEndpoint(host: ip4(1, 1, 1, 1), port: 1), payload: Data(count: UDPWire.maxPayload + 1))
        let fine = datagram(ip4(1, 1, 1, 1), 1, "ok")
        flow.app(sends: [tooLong, fine])
        XCTAssertEqual(decode(try XCTUnwrap(coreReceive(core))), .datagram(fine))
        XCTAssertEqual(pump.droppedCounters.droppedToCore, 1)
    }

    func testOversizeAndMalformedMessagesFromTheCoreAreDroppedNotFatal() throws {
        let (pumpFD, core) = pair(buffer: 256 << 10)
        let flow = FakeUDPFlow()
        let pump = start(flow, pumpFD)
        eventually("open") { flow.opened }
        coreSend(core, Data(repeating: 1, count: UDPWire.maxMessage + 500)) // bigger than any valid message
        coreSend(core, Data([9, 9, 9]))                                      // unknown address type
        let good = datagram(ip4(3, 3, 3, 3), 3, "fine")
        coreSend(core, try XCTUnwrap(UDPWire.encode(good)))
        eventually("the good reply") { flow.writtenCount == 1 }
        XCTAssertEqual(flow.written.first, [good])
        XCTAssertEqual(pump.droppedCounters.droppedToFlow, 2)
        XCTAssertTrue(flow.closed.isEmpty, "the flow survived")
    }

    func testAWriteErrorFromTheAppEndsTheFlow() {
        let (pumpFD, core) = pair()
        let flow = FakeUDPFlow()
        flow.completeWrites = false
        let done = expectation(description: "finished")
        _ = start(flow, pumpFD, finished: done)
        eventually("open") { flow.opened }
        coreSend(core, UDPWire.encode(datagram(ip4(1, 1, 1, 1), 1, "r"))!)
        eventually("a write") { flow.writtenCount == 1 }
        flow.failWrites(NSError(domain: "x", code: 2))
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.closed.first, .some(.aborted))
    }
}
