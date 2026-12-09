import Network
import XCTest

/// LAN1 (docs/specs/LAN1-local-network-direct.md): the local network goes direct for every app that is not closed.
final class LocalNetworkTests: XCTestCase {
    private let routings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ routing: FlowDecision.Routing,
                        transport: FlowDecision.Transport = .tcp, hostname: String? = nil, local: Bool = true,
                        linkScoped: Bool = false, missing: Bool = false, unverified: Bool = false) -> FlowDecision.Verdict {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: false,
                            identityUnverified: unverified, targetMissing: missing, hostname: hostname,
                            localNetwork: local, linkScopedLocal: linkScoped)
    }

    private func endpoint(_ text: String, _ port: UInt16) -> NWEndpoint {
        if let v4 = IPv4Address(text) { return .hostPort(host: .ipv4(v4), port: NWEndpoint.Port(rawValue: port)!) }
        return .hostPort(host: .ipv6(IPv6Address(text)!), port: NWEndpoint.Port(rawValue: port)!)
    }

    // MARK: Decision (acceptance 1, 2, 4)

    func testLocalTCPGoesDirectForProxyStrictAndFollowRulesInEveryState() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        for routing in routings {
            for (policy, strict) in [(proxy, true), (proxy, false), (nil, false)] as [(AppPolicy.Action?, Bool)] {
                XCTAssertEqual(decide(policy, strict: strict, routing),
                               .init(action: .direct, handling: .direct, reason: "local-network"), "\(String(describing: policy)) strict \(strict) \(routing)")
                // A local name keeps its own reason, strict apps included.
                XCTAssertEqual(decide(policy, strict: strict, routing, hostname: "nas.local").reason, "local-name")
            }
        }
    }

    func testClosedStaysClosedForLocalDestinations() {
        for routing in routings {
            XCTAssertEqual(decide(.block, routing), .init(action: .close, handling: .rejected, reason: "blocked"))
            XCTAssertEqual(decide(.proxy(target: "HK"), routing, missing: true).reason, "missing-target")
            XCTAssertEqual(decide(.proxy(target: "HK"), strict: true, routing, missing: true).action, .close)
            XCTAssertEqual(decide(nil, routing, unverified: true), .init(action: .close, handling: .rejected, reason: "unidentified"))
            // 直连 is unchanged: no reason, the app's own policy.
            XCTAssertEqual(decide(.direct, routing), .init(action: .direct, handling: .direct))
        }
    }

    func testUDPDecisionsDoNotChange() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        // A strict UDP flow whose first endpoint is private unicast (RFC1918 / ULA) stays a strict core flow: the core decides per destination.
        XCTAssertEqual(decide(proxy, strict: true, .active, transport: .udp),
                       .init(action: .core, handling: .core, strictExit: true))
        XCTAssertEqual(decide(proxy, strict: true, .paused, transport: .udp), .init(action: .close, handling: .rejected, reason: "strict"))
        XCTAssertEqual(decide(nil, .active, transport: .udp), .init(action: .core, handling: .core))
        // A local name still goes back to the system for a non-strict UDP flow only.
        XCTAssertEqual(decide(nil, .active, transport: .udp, hostname: "nas", local: false).reason, "local-name")
        XCTAssertEqual(decide(proxy, strict: true, .active, transport: .udp, hostname: "nas", local: false).action, .core)
    }

    func testLinkScopedLocalUDPGoesDirectInEveryStateExceptClosed() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        for routing in routings {
            for (policy, strict) in [(proxy, true), (proxy, false), (nil, false)] as [(AppPolicy.Action?, Bool)] {
                XCTAssertEqual(decide(policy, strict: strict, routing, transport: .udp, local: false, linkScoped: true),
                               .init(action: .direct, handling: .direct, reason: "local-network"),
                               "\(String(describing: policy)) strict \(strict) \(routing)")
            }
            // Closed policies stay closed even for link-scoped UDP.
            XCTAssertEqual(decide(.block, routing, transport: .udp, local: false, linkScoped: true),
                           .init(action: .close, handling: .rejected, reason: "blocked"))
            XCTAssertEqual(decide(proxy, strict: true, routing, transport: .udp, local: false, linkScoped: true, missing: true).reason,
                           "missing-target")
            XCTAssertEqual(decide(nil, routing, transport: .udp, local: false, linkScoped: true, unverified: true),
                           .init(action: .close, handling: .rejected, reason: "unidentified"))
            XCTAssertEqual(decide(.direct, routing, transport: .udp, local: false, linkScoped: true),
                           .init(action: .direct, handling: .direct))
        }
    }

    func testNotLocalIsDecidedAsBefore() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(decide(proxy, strict: true, .active, local: false), .init(action: .core, handling: .core, strictExit: true))
        XCTAssertEqual(decide(proxy, strict: true, .paused, local: false).action, .close)
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable, local: false).action, .close)
        XCTAssertEqual(decide(proxy, .paused, local: false).reason, "paused")
    }

    // MARK: Addresses (acceptance 3)

    func testLocalAddresses() {
        for text in ["10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1", "224.0.0.251", "239.255.255.250",
                     "255.255.255.255"] {
            XCTAssertTrue(LocalNetwork.contains(endpoint(text, 80)), text)
        }
        for text in ["fe80::1", "febf::1", "fc00::1", "fd00::1", "fdff::1", "ff02::fb", "ff05::1:3"] {
            XCTAssertTrue(LocalNetwork.contains(endpoint(text, 80)), text)
        }
        XCTAssertTrue(LocalNetwork.contains(endpoint("::ffff:192.168.1.1", 80)), "an IPv4-mapped address is judged as the IPv4 address")
        for text in ["172.15.255.255", "172.32.0.1", "100.64.1.1", "100.127.255.255", "8.8.8.8", "127.0.0.1", "198.18.0.5", "192.169.0.1",
                     "255.255.255.254", "11.0.0.1", "169.255.0.1"] {
            XCTAssertFalse(LocalNetwork.contains(endpoint(text, 80)), text)
        }
        for text in ["fd7a:115c:a1e0::1", "fd7a:115c:a1e0:ffff::1", "2001:db8::1", "::1", "fec0::1", "::ffff:8.8.8.8", "::ffff:100.64.0.1"] {
            XCTAssertFalse(LocalNetwork.contains(endpoint(text, 80)), text)
        }
        // The rest of fd7a:... outside the tailnet's /48 is an ordinary ULA.
        XCTAssertTrue(LocalNetwork.contains(endpoint("fd7a:115c:a1e1::1", 80)))
    }

    func testPort53IsNeverLocal() {
        for text in ["192.168.1.1", "10.0.0.1", "169.254.1.1", "fe80::1", "fd00::1"] {
            XCTAssertFalse(LocalNetwork.contains(endpoint(text, 53)), text)
            XCTAssertFalse(LocalNetwork.isLinkScoped(endpoint(text, 53)), text)
            XCTAssertTrue(LocalNetwork.contains(endpoint(text, 853)), "DNS over TLS is not port 53")
        }
    }

    func testLinkScopedAddressesSeparateLinkLocalMulticastFromPrivateUnicast() {
        for text in ["169.254.1.1", "224.0.0.251", "239.255.255.250", "255.255.255.255", "fe80::1", "febf::1", "ff02::fb", "ff05::1:3",
                     "::ffff:169.254.1.1", "::ffff:224.0.0.251"] {
            XCTAssertTrue(LocalNetwork.isLinkScoped(endpoint(text, 50000)), text)
            XCTAssertTrue(LocalNetwork.contains(endpoint(text, 50000)), "every link-scoped address is a subset of LocalNetwork: \(text)")
        }
        // Scoped IPv6 link-local (like iPhone Mirroring over awdl0 or lo0) is matched by its prefix regardless of interface.
        if let scoped = IPv6Address("fe80::1%lo0") {
            let ep = NWEndpoint.hostPort(host: .ipv6(scoped), port: 49555)
            XCTAssertTrue(LocalNetwork.isLinkScoped(ep))
            XCTAssertFalse(LocalNetwork.isLinkScoped(.hostPort(host: .ipv6(scoped), port: 53)))
        }
        // RFC1918, ULA, tailnet, fake IP and global addresses are NOT link-scoped.
        for text in ["10.0.0.1", "172.16.0.1", "192.168.1.1", "fc00::1", "fd00::1", "fd7a:115c:a1e0::1",
                     "100.64.1.1", "198.18.0.5", "8.8.8.8", "127.0.0.1", "::1", "::ffff:192.168.1.1"] {
            XCTAssertFalse(LocalNetwork.isLinkScoped(endpoint(text, 50000)), text)
        }
        XCTAssertFalse(LocalNetwork.isLinkScoped(.hostPort(host: .name("nas.local", nil), port: 5353)))
    }

    /// The address decides, not the name: a strict app's `nas` that resolved to a public, tailnet or fake address is not local.
    func testTheNameNeverMakesAnAddressLocal() {
        XCTAssertFalse(LocalNetwork.contains(endpoint("8.8.8.8", 443)))
        XCTAssertFalse(LocalNetwork.contains(endpoint("100.64.1.1", 443)))
        XCTAssertFalse(LocalNetwork.contains(endpoint("198.18.0.5", 443)), "a fake IP")
        XCTAssertFalse(LocalNetwork.contains(.hostPort(host: .name("nas", nil), port: 443)), "no address, not local")
        XCTAssertTrue(LocalNetwork.contains(endpoint("192.168.1.9", 443)), "an intranet name whose address is local")
        // So the decision for a strict app stays the strict core flow, and a closed one stays closed.
        let proxy = AppPolicy.Action.proxy(target: "HK")
        for host in ["nas", "printer.local"] {
            XCTAssertEqual(decide(proxy, strict: true, .active, hostname: host, local: false), .init(action: .core, handling: .core, strictExit: true))
            XCTAssertEqual(decide(proxy, strict: true, .paused, hostname: host, local: false).action, .close)
            XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable, hostname: host, local: false).action, .close)
        }
        // A non-strict app keeps the name hand-back that existed before LAN1.
        XCTAssertEqual(decide(nil, .active, hostname: "nas", local: false).reason, "local-name")
    }

    // MARK: One definition with the core (acceptance 5)

    private func goSource(_ path: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    private func quotedList(_ go: String, after start: String) -> [String] {
        let lines = go.components(separatedBy: "\n")
        guard let begin = lines.firstIndex(where: { $0.hasPrefix(start) }),
              let end = lines[begin...].firstIndex(of: "}") else { return [] }
        return lines[(begin + 1)..<end].compactMap { line in
            let parts = line.components(separatedBy: "\"")
            return parts.count >= 3 ? parts[1] : nil
        }
    }

    func testRangesEqualTheCores() throws {
        let go = try goSource("V2/exit/localnet.go")
        XCTAssertEqual(quotedList(go, after: "var LocalNetworkRanges"), LocalNetwork.ranges)
        XCTAssertEqual(quotedList(go, after: "var LocalNetworkExcluded"), LocalNetwork.excluded)
        XCTAssertTrue(go.contains("const LocalNetworkDNSPort = \(LocalNetwork.dnsPort)"))
        // The rules text the app shows is the one the engine writes, in the same order.
        let engine = try goSource("core/engine/config.go")
        XCTAssertEqual(quotedList(engine, after: "var localNetworkRules"), BuiltinDirect.localNetworkRules)
        XCTAssertEqual(BuiltinDirect.localNetworkRanges, LocalNetwork.ranges)
        XCTAssertTrue(engine.contains("LocalNetworkHeader = \"\(BuiltinDirect.localNetworkHeader)\""))
        XCTAssertTrue(engine.contains("LocalNetworkFooter = \"\(BuiltinDirect.localNetworkFooter)\""))
    }

    // MARK: Explanation (acceptance 6)

    func testOutcomeAndInspectorSayLocalNetwork() {
        let outcome = FlowOutcome.make(handling: .direct, reason: "local-network", chain: nil)
        XCTAssertEqual(outcome.text, "直连")
        XCTAssertEqual(outcome.detail, "本地网络")
        XCTAssertEqual(outcome.group, .direct)
    }

    func testTheBlockIsRecognisedByItsPayload() {
        XCTAssertTrue(BuiltinDirect.isLocalNetworkRule(type: "AND", payload: "((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))"))
        XCTAssertTrue(BuiltinDirect.isLocalNetworkRule(type: "And", payload: "((IPCIDR,fc00::/7) && (NOT,(!(IPCIDR,fd7a:115c:a1e0::/48))) && (NOT,(!(DstPort,53))))"))
        XCTAssertTrue(BuiltinDirect.isLocalNetworkRule(type: "AND", payload: "((IPCIDR,FE80::/10) && (NOT,(!(DstPort,53))))"))
        // The owner's own rules read as written.
        XCTAssertFalse(BuiltinDirect.isLocalNetworkRule(type: "AND", payload: "((IPCIDR,192.168.1.0/24) && (NOT,(!(DstPort,53))))"))
        XCTAssertFalse(BuiltinDirect.isLocalNetworkRule(type: "AND", payload: "((IPCIDR,192.168.0.0/16) && (DstPort,443))"))
        XCTAssertFalse(BuiltinDirect.isLocalNetworkRule(type: "IPCIDR", payload: "192.168.0.0/16"))
        XCTAssertFalse(BuiltinDirect.isLocalNetworkRule(type: "AND", payload: nil))
    }

    func testACustomRuleInsideTheLocalNetworkIsShadowedUnlessDirect() {
        func shadowed(_ line: String) -> Bool { BuiltinDirect.isShadowedByLocalNetwork(RulesDocument.Rule(line: line)!) }
        XCTAssertTrue(shadowed("IP-CIDR,192.168.1.0/24,节点选择,no-resolve"))
        XCTAssertTrue(shadowed("IP-CIDR,10.0.0.0/8,REJECT"))
        XCTAssertTrue(shadowed("IP-CIDR6,fe80::/64,节点选择"))
        XCTAssertTrue(shadowed("IP-CIDR6,fd00::/16,节点选择"))
        XCTAssertFalse(shadowed("IP-CIDR6,fd00::/8,节点选择"), "it holds the tailnet's range")
        XCTAssertFalse(shadowed("IP-CIDR,192.168.1.0/24,DIRECT"), "already direct")
        XCTAssertFalse(shadowed("IP-CIDR,192.0.0.0/8,节点选择"), "wider than the local range")
        XCTAssertFalse(shadowed("IP-CIDR,8.8.8.0/24,节点选择"))
        XCTAssertFalse(shadowed("IP-CIDR,100.64.0.0/10,节点选择"), "the tailnet keeps its rules")
        XCTAssertFalse(shadowed("IP-CIDR6,fd7a:115c:a1e0::/48,节点选择"))
        XCTAssertFalse(shadowed("IP-CIDR6,fc00::/6,节点选择"))
        XCTAssertFalse(shadowed("DOMAIN,example.com,节点选择"))
    }
}
