import Darwin
import XCTest

final class SystemProxyTests: XCTestCase {
    func testNothingEnabledFindsNothing() {
        XCTAssertEqual(SystemProxy.findings(from: [:]), [])
        // The address stays in the settings after the switch is turned off.
        XCTAssertEqual(SystemProxy.findings(from: ["HTTPEnable": 0, "HTTPProxy": "127.0.0.1", "HTTPPort": 1082]), [])
        XCTAssertEqual(SystemProxy.findings(from: ["HTTPEnable": 1]), [], "enabled without an address")
    }

    func testHTTPHTTPSAndSOCKSInOrder() {
        let found = SystemProxy.findings(from: [
            "SOCKSEnable": 1, "SOCKSProxy": "10.0.0.2", "SOCKSPort": 7890,
            "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 1082,
            "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 1082,
        ])
        XCTAssertEqual(found.map(\.kind), [.http, .https, .socks])
        XCTAssertEqual(found.first?.address, "127.0.0.1:1082")
        XCTAssertEqual(found.last?.address, "10.0.0.2:7890")
    }

    func testNumbersMayBeNSNumber() {
        let found = SystemProxy.findings(from: ["HTTPEnable": NSNumber(value: 1), "HTTPProxy": "proxy.local", "HTTPPort": NSNumber(value: 8080)])
        XCTAssertEqual(found.first?.address, "proxy.local:8080")
    }

    func testPACShowsNoAddress() {
        let found = SystemProxy.findings(from: ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://example.com/p.pac?token=secret"])
        XCTAssertEqual(found, [SystemProxyFinding(kind: .pac, host: nil, port: nil)])
        XCTAssertNil(found.first?.address)
        XCTAssertFalse(found.first?.description.contains("secret") ?? true)
        XCTAssertEqual(SystemProxy.findings(from: ["ProxyAutoConfigEnable": 0, "ProxyAutoConfigURLString": "http://x/p.pac"]), [])
        XCTAssertEqual(SystemProxy.findings(from: ["ProxyAutoConfigEnable": 1]), [], "enabled without a file")
    }

    func testLocalProxiesCanBeAskedWhetherAnythingListens() {
        XCTAssertTrue(SystemProxyFinding(kind: .http, host: "127.0.0.1", port: 1).isLocal)
        XCTAssertTrue(SystemProxyFinding(kind: .http, host: "localhost", port: 1).isLocal)
        XCTAssertFalse(SystemProxyFinding(kind: .http, host: "10.0.0.2", port: 1).isLocal)
        XCTAssertFalse(SystemProxyFinding(kind: .pac, host: nil, port: nil).isLocal)
    }

    // MARK: probe

    /// A listening socket on the loopback address of the family, on a free port.
    private func listener(ipv6: Bool) -> (fd: Int32, port: Int)? {
        let fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var length: socklen_t
        let bound: Int32
        if ipv6 {
            var address = sockaddr_in6()
            address.sin6_family = sa_family_t(AF_INET6)
            address.sin6_addr = in6addr_loopback
            length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, length) } }
        } else {
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
            bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, length) } }
        }
        guard bound == 0, Darwin.listen(fd, 4) == 0 else { close(fd); return nil }
        var storage = sockaddr_storage()
        var size = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &storage) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &size) } }
        let port = withUnsafePointer(to: &storage) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { Int(UInt16(bigEndian: $0.pointee.sin_port)) }
        }
        return (fd, port)
    }

    func testProbeUsesTheConfiguredHostAndFamily() throws {
        let v4 = try XCTUnwrap(listener(ipv6: false))
        defer { close(v4.fd) }
        XCTAssertEqual(LocalPortProbe.probe(host: "127.0.0.1", port: v4.port), true)
        XCTAssertEqual(LocalPortProbe.probe(host: "localhost", port: v4.port), true, "one of localhost's addresses answers")
        // Closed port: bind, learn the port, close.
        let gone = try XCTUnwrap(listener(ipv6: false))
        close(gone.fd)
        XCTAssertEqual(LocalPortProbe.probe(host: "127.0.0.1", port: gone.port), false)
        // The IPv6 loopback is asked as IPv6: an IPv4 listener does not answer it.
        XCTAssertNotEqual(LocalPortProbe.probe(host: "::1", port: v4.port), true)
        if let v6 = listener(ipv6: true) {
            defer { close(v6.fd) }
            // sockaddr_in6's port sits at the same offset as sockaddr_in's.
            XCTAssertEqual(LocalPortProbe.probe(host: "::1", port: v6.port), true)
        }
    }

    func testAHostThatCannotBeProbedDrawsNoConclusion() {
        XCTAssertNil(LocalPortProbe.probe(host: "nonexistent.invalid", port: 1082))
        XCTAssertNil(LocalPortProbe.probe(host: "127.0.0.1", port: 0))
        XCTAssertNil(LocalPortProbe.probe(host: "127.0.0.1", port: 70_000))
    }
}
