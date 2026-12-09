import Darwin
import Network
import XCTest

/// Uses the production adapter's read path; only the system's raw read callback is scripted.
private final class AdaptedUDPFlow: UDPFlowTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var batches: [[(Data, NWEndpoint)]]
    private var reads = 0
    private var closes: [FlowCloseKind?] = []
    private lazy var read: NEUDPFlowTransport.ReadDatagrams = { [weak self] completion in
        guard let self else { return }
        lock.lock()
        reads += 1
        let batch = batches.isEmpty ? nil : batches.removeFirst()
        lock.unlock()
        // A read after the scripted EOF is a test failure, not an endless busy loop.
        completion(batch, batch == nil ? NSError(domain: "unexpected read after EOF", code: 1) : nil)
    }

    init(_ batches: [[(Data, NWEndpoint)]]) { self.batches = batches }
    func open(_ completion: @escaping @Sendable (Error?) -> Void) { completion(nil) }
    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) { NEUDPFlowTransport.readDatagrams(using: read, completion: completion) }
    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) { completion(nil) }
    func close(_ kind: FlowCloseKind?) { lock.withLock { closes.append(kind) } }
    var readCount: Int { lock.withLock { reads } }
    var closed: [FlowCloseKind?] { lock.withLock { closes } }
}

final class NEUDPFlowTransportTests: XCTestCase {
    func testAnEmptySystemBatchIsEOF() {
        let done = expectation(description: "EOF")
        NEUDPFlowTransport.readDatagrams(using: { $0([], nil) }) { datagrams, error in
            XCTAssertNil(datagrams, "NE's empty array means EOF, not a filtered batch to read past")
            XCTAssertNil(error)
            done.fulfill()
        }
        wait(for: [done], timeout: 1)
    }

    func testAnUnmappableBatchIsEmptyButNotEOF() {
        let endpoint = NWEndpoint.service(name: "example", type: "_test._udp", domain: "local", interface: nil)
        let done = expectation(description: "filtered batch")
        NEUDPFlowTransport.readDatagrams(using: { $0([(Data([1]), endpoint)], nil) }) { datagrams, error in
            XCTAssertNotNil(datagrams)
            XCTAssertEqual(datagrams, [])
            XCTAssertNil(error)
            done.fulfill()
        }
        wait(for: [done], timeout: 1)
    }

    func testAScopedLinkLocalAddressTravelsAsAZonedNameAndComesBackAsTheAddress() throws {
        let scoped = try XCTUnwrap(IPv6Address("fe80::1%lo0"))
        XCTAssertNotNil(scoped.interface)
        let sent = NEUDPFlowTransport.endpoint(.hostPort(host: .ipv6(scoped), port: 5353))
        XCTAssertEqual(sent, UDPEndpoint(host: .name("fe80::1%lo0"), port: 5353))
        // The wire carries it as a name-type address, so the core parses the zone.
        let wire = try XCTUnwrap(UDPWire.encode(UDPDatagram(endpoint: try XCTUnwrap(sent), payload: Data([1]))))
        XCTAssertEqual(wire[0], 3, "address type: name")
        // The reply's source is the same literal; the app gets its own endpoint back.
        let back = try XCTUnwrap(NEUDPFlowTransport.nwEndpoint(try XCTUnwrap(sent)))
        XCTAssertEqual(back, .hostPort(host: .ipv6(scoped), port: 5353))
    }

    func testPlainIPv6AndUnscopedLinkLocalStayRawBytes() throws {
        let global = try XCTUnwrap(IPv6Address("2001:db8::1"))
        guard case let .ipv6(bytes)? = NEUDPFlowTransport.endpoint(.hostPort(host: .ipv6(global), port: 53))?.host else {
            return XCTFail("a global IPv6 address must stay 16 bytes")
        }
        XCTAssertEqual(bytes.count, 16)
        let unscoped = try XCTUnwrap(IPv6Address("fe80::1"))
        guard case .ipv6? = NEUDPFlowTransport.endpoint(.hostPort(host: .ipv6(unscoped), port: 53))?.host else {
            return XCTFail("a link-local address without an interface has no zone to carry")
        }
        // A name that only looks like an address stays a name.
        XCTAssertEqual(NEUDPFlowTransport.nwEndpoint(UDPEndpoint(host: .name("example.com"), port: 53)),
                       .hostPort(host: .name("example.com", nil), port: 53))
        XCTAssertEqual(NEUDPFlowTransport.nwEndpoint(UDPEndpoint(host: .ipv6([UInt8](global.rawValue)), port: 53)),
                       .hostPort(host: .ipv6(global), port: 53))
    }

    func testNilAndReadErrorsStillEndTheFlow() {
        for error in [nil, NSError(domain: "read", code: 1)] {
            let done = expectation(description: "ended")
            NEUDPFlowTransport.readDatagrams(using: { $0(nil, error) }) { datagrams, receivedError in
                XCTAssertNil(datagrams)
                XCTAssertEqual(receivedError as NSError?, error)
                done.fulfill()
            }
            wait(for: [done], timeout: 1)
        }
    }

    private func pair() -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds), 0)
        _ = fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK)
        let core = fds[1]
        addTeardownBlock { Darwin.close(core) }
        return (fds[0], core)
    }

    private func receive(_ fd: Int32, timeout: TimeInterval = 1) -> Data? {
        var bytes = [UInt8](repeating: 0, count: UDPWire.maxMessage + 1)
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            let count = recv(fd, &bytes, bytes.count, 0)
            if count >= 0 { return Data(bytes[0..<count]) }
            usleep(1_000)
        } while Date() < deadline
        return nil
    }

    func testSystemEOFClosesOnceAndTellsTheCoreOnce() throws {
        let (fd, core) = pair()
        let flow = AdaptedUDPFlow([[]])
        let done = expectation(description: "closed once")
        done.assertForOverFulfill = true
        let pump = UDPFlowPump(flow: flow, fd: fd, onFinish: { done.fulfill() })
        pump.start()
        XCTAssertEqual(try XCTUnwrap(receive(core)), UDPWire.closeMessage)
        XCTAssertEqual(send(core, [0, 0] as [UInt8], 2, 0), 2)
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.readCount, 1, "EOF must not schedule another read")
        XCTAssertEqual(flow.closed, [nil])
        pump.terminate(.aborted)
        XCTAssertNil(receive(core, timeout: 0.05), "a later terminate must not send a second close")
        XCTAssertEqual(flow.closed.count, 1)
    }

    func testFilteredBatchIsReadPastAndEmptyPayloadIsForwardedBeforeEOF() throws {
        let (fd, core) = pair()
        let unrouteable = NWEndpoint.service(name: "example", type: "_test._udp", domain: "local", interface: nil)
        let destination = NWEndpoint.hostPort(host: .ipv4(IPv4Address("127.0.0.1")!), port: 5353)
        let flow = AdaptedUDPFlow([[(Data([1]), unrouteable)], [(Data(), destination)], []])
        let done = expectation(description: "EOF after real datagram")
        let pump = UDPFlowPump(flow: flow, fd: fd, onFinish: { done.fulfill() })
        pump.start()
        let packet = try XCTUnwrap(receive(core))
        XCTAssertEqual(packet.withUnsafeBytes { UDPWire.decode($0) },
                       .datagram(UDPDatagram(endpoint: UDPEndpoint(host: .ipv4([127, 0, 0, 1]), port: 5353), payload: Data())),
                       "filtering an unsupported endpoint must not discard the following valid, zero-payload datagram")
        XCTAssertEqual(try XCTUnwrap(receive(core)), UDPWire.closeMessage)
        XCTAssertEqual(send(core, [0, 0] as [UInt8], 2, 0), 2)
        wait(for: [done], timeout: 2)
        XCTAssertEqual(flow.readCount, 3)
        XCTAssertEqual(flow.closed, [nil])
    }
}
