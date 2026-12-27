import XCTest

/// Section 2 of docs/specs/E0-enhanced-mode-prototype.md: forward or fake for each case, REFUSED for blocked and
/// unverified apps; plus the wire-format helpers the DNS proxy uses.
final class DNSQueryDecisionTests: XCTestCase {
    private func question(_ name: String, _ type: UInt16 = DNSRecordType.a, qclass: UInt16 = 1) -> DNSQuestion {
        DNSQuestion(name: name, type: type, qclass: qclass)
    }

    private func decide(_ q: DNSQuestion?, fakes: Bool = true, access: DNSQueryDecision.Access = .allowed, own: Bool = false,
                        supplemental: [String] = []) -> DNSQueryDecision.Action {
        DNSQueryDecision.decide(question: q, issuingFakes: fakes, access: access, ownProcess: own, supplementalDomains: supplemental)
    }

    func testOrdinaryNamesGetFakes() {
        for type in [DNSRecordType.a, DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb] {
            XCTAssertEqual(decide(question("github.com", type)), .fake, "type \(type)")
            XCTAssertEqual(decide(question("github.com", type), access: .strict), .fake, "type \(type)")
        }
        XCTAssertEqual(decide(question("use-application-dns.net")), .fake, "the core answers it with NXDOMAIN")
        XCTAssertEqual(decide(question("raw.githubusercontent.com")), .fake)
        XCTAssertEqual(decide(question("apple.com.cn")), .fake, "only exact captive hosts are exempt")
        XCTAssertEqual(decide(question("a.captive.apple.com")), .fake)
    }

    func testNoFakesWhileRoutingCannotUseThem() {
        XCTAssertEqual(decide(question("github.com"), fakes: false), .forward)
        XCTAssertEqual(decide(question("github.com", DNSRecordType.aaaa), fakes: false), .forward)
        XCTAssertEqual(decide(nil, fakes: false), .forward)
    }

    func testStrictAppsRefuseQueriesThatWouldNeedForwarding() {
        for name in ["printer.local", "nas", "router.home.arpa", "ipv4only.arpa", "captive.apple.com",
                     "_dns.resolver.arpa", "git.corp.example.com"] {
            XCTAssertEqual(decide(question(name), access: .strict, supplemental: ["corp.example.com"]), .refuse, name)
        }
        for type in [DNSRecordType.a, DNSRecordType.aaaa] {
            XCTAssertEqual(decide(question("github.com", type), fakes: false, access: .strict), .refuse)
        }
        for fakes in [true, false] {
            XCTAssertEqual(decide(nil, fakes: fakes, access: .strict), .refuse)
        }
    }

    func testLocalNamesAreForwarded() {
        for name in ["printer.local", "nas", "localhost", "router.home.arpa", "x.service.arpa", "ipv4only.arpa",
                     "Printer.LOCAL", "mac.local."] {
            XCTAssertEqual(decide(question(name)), .forward, name)
        }
    }

    func testSupplementalResolverDomainsAreForwarded() {
        let domains = ["corp.example.com", "Internal.", ""]
        XCTAssertEqual(decide(question("git.corp.example.com"), supplemental: domains), .forward)
        XCTAssertEqual(decide(question("corp.example.com"), supplemental: domains), .forward)
        XCTAssertEqual(decide(question("wiki.internal"), supplemental: domains), .forward, "case and a trailing dot do not matter")
        XCTAssertEqual(decide(question("notcorp.example.com"), supplemental: domains), .fake, "a label boundary, not a suffix of text")
        XCTAssertEqual(decide(question("example.com"), supplemental: domains), .fake)
        XCTAssertEqual(decide(question("github.com"), supplemental: domains), .fake, "an empty match domain does not match everything")
    }

    func testCaptivePortalProbeHostsAreForwarded() {
        for host in ["captive.apple.com", "www.apple.com", "connectivitycheck.gstatic.com", "www.msftconnecttest.com",
                     "detectportal.firefox.com", "nmcheck.gnome.org", "Captive.Apple.com"] {
            XCTAssertEqual(decide(question(host)), .forward, host)
        }
        XCTAssertEqual(DNSQueryDecision.captiveProbeHosts.count, 6)
    }

    func testEncryptedDNSDiscoveryIsForwarded() {
        XCTAssertEqual(decide(question("_dns.resolver.arpa", DNSRecordType.svcb)), .forward)
        XCTAssertEqual(decide(question("_dns.resolver.arpa", DNSRecordType.a)), .forward)
        XCTAssertEqual(decide(question("resolver.arpa")), .forward)
        XCTAssertEqual(decide(question("_dns.dns.example.net.", DNSRecordType.svcb)), .fake)
    }

    func testOtherQueryTypesAndClassesAreForwarded() {
        for type: UInt16 in [2, 5, 6, 12, 15, 16, 33, 255] { // NS CNAME SOA PTR MX TXT SRV ANY
            XCTAssertEqual(decide(question("github.com", type)), .forward, "type \(type)")
            XCTAssertEqual(decide(question("github.com", type), access: .strict), .refuse, "type \(type)")
        }
        XCTAssertEqual(decide(question("github.com", qclass: 3)), .forward, "CHAOS")
        XCTAssertEqual(decide(question("github.com", qclass: 3), access: .strict), .refuse, "CHAOS")
    }

    func testBlockedAndUnverifiedAppsAreRefusedNeverForwarded() {
        for access in [DNSQueryDecision.Access.blocked, .unverified] {
            for fakes in [true, false] {
                for name in ["github.com", "printer.local", "captive.apple.com", "_dns.resolver.arpa"] {
                    XCTAssertEqual(decide(question(name), fakes: fakes, access: access), .refuse, "\(access) \(name) fakes \(fakes)")
                }
                XCTAssertEqual(decide(question("github.com", DNSRecordType.a + 14), fakes: fakes, access: access), .refuse)
                XCTAssertEqual(decide(nil, fakes: fakes, access: access), .refuse, "an unreadable query is not forwarded for them either")
            }
        }
    }

    func testOwnQueriesAreForwardedUnchanged() {
        XCTAssertEqual(decide(question("github.com"), own: true), .forward, "the core's own lookups never get a fake")
        XCTAssertEqual(decide(question("github.com"), access: .blocked, own: true), .forward)
        XCTAssertEqual(decide(question("github.com"), access: .strict, own: true), .forward)
    }

    func testDirectAppsAreForwardedNeverFaked() {
        for fakes in [true, false] {
            for type in [DNSRecordType.a, DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb] {
                XCTAssertEqual(decide(question("auth.58corp.com", type), fakes: fakes, access: .direct), .forward, "type \(type) fakes \(fakes)")
            }
            XCTAssertEqual(decide(question("github.com", DNSRecordType.a + 14), fakes: fakes, access: .direct), .forward)
            XCTAssertEqual(decide(nil, fakes: fakes, access: .direct), .forward)
        }
        XCTAssertEqual(decide(question("github.com"), access: .allowed), .fake, "跟随默认 and 代理 apps still get fakes")
        XCTAssertFalse(DNSQueryDecision.holds(.forward, access: .direct, coreStarting: true), "never held for the core")
        XCTAssertEqual(DNSQueryDecision.finalAction(.forward, access: .direct, fakeAnswerAvailable: false), .forward)
    }

    func testAccessFollowsFlowDecisionRules() {
        let blocked = AppPolicy(match: .bundle(identifier: "com.b", path: "/B.app"), displayName: "B", action: .block)
        let strict = AppPolicy(match: .bundle(identifier: "com.s", path: "/S.app"), displayName: "S", action: .proxy(target: "HK"), strict: true)
        let strictGone = AppPolicy(match: .bundle(identifier: "com.g", path: "/G.app"), displayName: "G", action: .proxy(target: "Gone"), strict: true)
        let loose = AppPolicy(match: .bundle(identifier: "com.l", path: "/L.app"), displayName: "L", action: .proxy(target: "Gone"))
        let direct = AppPolicy(match: .bundle(identifier: "com.d", path: "/D.app"), displayName: "D", action: .direct)
        let state = RoutingState(policies: [blocked, strict, strictGone, loose, direct], coreRunning: true, missingTargets: ["Gone"])
        func access(_ bundle: String?, path: String? = "/x") -> DNSQueryDecision.Access {
            state.snapshot.dnsAccess(identity: bundle.map { CoreIdentity(executablePath: path, bundleIdentifier: $0, signingIdentifier: $0) })
        }
        XCTAssertEqual(access("com.b"), .blocked)
        XCTAssertEqual(access("com.g"), .blocked, "a strict app whose target is gone is closed like 禁止联网")
        XCTAssertEqual(access("com.l"), .allowed, "a non-strict app whose target is gone follows the fallback order (R1)")
        XCTAssertEqual(access("com.s"), .strict, "strict apps are marked: their queries are never forwarded")
        XCTAssertEqual(access("com.d"), .direct, "a 直连 app sees real answers (DNS7)")
        XCTAssertEqual(access("com.other"), .allowed)
        // mDNSResponder's own identity resolves to no policy, so lookups it makes for blocked apps cannot be attributed.
        XCTAssertEqual(state.snapshot.dnsAccess(identity: CoreIdentity(executablePath: "/usr/sbin/mDNSResponder", bundleIdentifier: nil,
                                                                       signingIdentifier: "com.apple.mDNSResponder")), .allowed)
        // No identity at all while a restrictive policy exists: unverified.
        XCTAssertEqual(state.snapshot.dnsAccess(identity: nil), .unverified)
        XCTAssertEqual(RoutingState().snapshot.dnsAccess(identity: nil), .allowed, "nothing restrictive to clear")
    }

    func testADirectPolicyOnTheResolverDoesNotSwitchOffFakes() {
        let resolver = AppPolicy(match: .executable(path: "/usr/sbin/mDNSResponder"), displayName: "mDNSResponder", action: .direct)
        let direct = AppPolicy(match: .bundle(identifier: "com.d", path: "/D.app"), displayName: "D", action: .direct)
        let snapshot = RoutingState(policies: [resolver, direct], coreRunning: true).snapshot
        let byPath = CoreIdentity(executablePath: "/usr/sbin/mDNSResponder", bundleIdentifier: nil, signingIdentifier: "com.apple.mDNSResponder")
        XCTAssertEqual(snapshot.dnsAccess(identity: byPath), .allowed, "it carries other apps' lookups: they keep their fakes")
        let byIdentifier = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "com.apple.mDNSResponder")
        XCTAssertEqual(snapshot.dnsAccess(identity: byIdentifier), .allowed)
        let app = CoreIdentity(executablePath: "/x", bundleIdentifier: "com.d", signingIdentifier: "com.d")
        XCTAssertEqual(snapshot.dnsAccess(identity: app), .direct, "a 直连 app still sees real answers")
        // 禁止联网 on the resolver is judged as before.
        let blocked = AppPolicy(match: .executable(path: "/usr/sbin/mDNSResponder"), displayName: "mDNSResponder", action: .block)
        XCTAssertEqual(RoutingState(policies: [blocked], coreRunning: true).snapshot.dnsAccess(identity: byPath), .blocked)
    }

    func testAStrictAppIsNeverGivenAForward() {
        let names = ["github.com", "x.local", "nas", "captive.apple.com", "_dns.resolver.arpa", "corp.example.com", "a.b.c.d"]
        for name in names {
            for type: UInt16 in [1, 2, 5, 12, 15, 16, 28, 33, 64, 65, 255] {
                for fakes in [true, false] {
                    XCTAssertNotEqual(decide(question(name, type), fakes: fakes, access: .strict, supplemental: ["corp.example.com"]), .forward,
                                      "\(name) type \(type) fakes \(fakes)")
                }
            }
        }
    }

    /// The core may have stopped between the decision and the answer: a fake that cannot be had is forwarded for an
    /// ordinary app and refused for a strict one.
    func testAFakeThatCannotBeHadIsRefusedForAStrictApp() {
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .strict, fakeAnswerAvailable: false), .refuse)
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .allowed, fakeAnswerAvailable: false), .forward)
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .strict, fakeAnswerAvailable: true), .fake)
        XCTAssertEqual(DNSQueryDecision.finalAction(.refuse, access: .strict, fakeAnswerAvailable: false), .refuse)
        XCTAssertEqual(DNSQueryDecision.finalAction(.forward, access: .allowed, fakeAnswerAvailable: false), .forward)
    }

    func testGate() {
        XCTAssertTrue(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: .active, tailscaleOnly: false))
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: false, captureApplied: true, routing: .active, tailscaleOnly: false))
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: false, routing: .active, tailscaleOnly: false))
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: .paused, tailscaleOnly: false))
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: .coreUnavailable, tailscaleOnly: false))
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: .active, tailscaleOnly: true),
                       "仅 Tailscale never issues fakes, whatever else is set")
    }
}

final class DNSMessageTests: XCTestCase {
    /// A query for `name` (labels, no compression), like the system's resolver sends.
    private func query(_ name: String, type: UInt16 = 1, id: UInt16 = 0xBEEF, flags: UInt16 = 0x0100, extra: [UInt8] = []) -> Data {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), UInt8(flags >> 8), UInt8(flags & 0xFF), 0, 1, 0, 0, 0, 0, 0, extra.isEmpty ? 0 : 1]
        for label in name.split(separator: ".") {
            bytes.append(UInt8(label.utf8.count))
            bytes += Array(label.utf8)
        }
        bytes += [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
        bytes += extra
        return Data(bytes)
    }

    func testReadsTheQuestion() {
        let q = DNSMessage.question(of: query("GitHub.com", type: 28))
        XCTAssertEqual(q, DNSQuestion(name: "github.com", type: 28, qclass: 1))
        XCTAssertEqual(DNSMessage.question(of: query("a.b.c.example.org", type: 65))?.name, "a.b.c.example.org")
        // An EDNS0 OPT record after the question does not matter.
        XCTAssertEqual(DNSMessage.question(of: query("x.com", extra: [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]))?.name, "x.com")
        XCTAssertEqual(DNSMessage.question(of: query("", type: 2))?.name, "", "the root")
    }

    func testRejectsWhatIsNotAPlainQuery() {
        XCTAssertNil(DNSMessage.question(of: Data()))
        XCTAssertNil(DNSMessage.question(of: Data([1, 2, 3])))
        XCTAssertNil(DNSMessage.question(of: query("x.com", flags: 0x8180)), "a response")
        XCTAssertNil(DNSMessage.question(of: query("x.com", flags: 0x2800)), "opcode NOTIFY")
        var truncated = query("example.com")
        truncated.removeLast(3)
        XCTAssertNil(DNSMessage.question(of: truncated))
        var twoQuestions = [UInt8](query("x.com"))
        twoQuestions[5] = 2
        XCTAssertNil(DNSMessage.question(of: Data(twoQuestions)))
        var pointer = [UInt8](query("x.com"))
        pointer[12] = 0xC0
        XCTAssertNil(DNSMessage.question(of: Data(pointer)), "a compression pointer in the question")
        var overrun = [UInt8](query("x.com"))
        overrun[12] = 60
        XCTAssertNil(DNSMessage.question(of: Data(overrun)))
    }

    func testRefusedResponse() throws {
        let request = query("blocked.example.com", type: 28, id: 0x1234, flags: 0x0100,
                            extra: [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0])
        let response = try XCTUnwrap(DNSMessage.errorResponse(to: request, rcode: DNSResponseCode.refused))
        let bytes = [UInt8](response)
        XCTAssertEqual(Array(bytes[0..<2]), [0x12, 0x34], "same id")
        XCTAssertEqual(bytes[2] & 0x80, 0x80, "QR")
        XCTAssertEqual(bytes[2] & 0x01, 0x01, "RD copied")
        XCTAssertEqual(bytes[3] & 0x0F, 5, "REFUSED")
        XCTAssertEqual(bytes[3] & 0x80, 0x80, "RA")
        XCTAssertEqual(Array(bytes[4..<12]), [0, 1, 0, 0, 0, 0, 0, 0], "one question, no records (the OPT is dropped)")
        let echoed = DNSMessage.question(of: Data([UInt8](response)).withFlags(0x0100))
        XCTAssertEqual(echoed, DNSQuestion(name: "blocked.example.com", type: 28, qclass: 1), "the question is echoed")
        XCTAssertNil(DNSMessage.errorResponse(to: Data([1, 2, 3]), rcode: 5))
    }

    func testTCPFramer() {
        let first = query("a.example.com"), second = query("b.example.com", type: 28)
        var framer = DNSTCPFramer()
        let stream = DNSTCPFramer.frame(first) + DNSTCPFramer.frame(second)
        // Byte by byte: a read can end anywhere.
        var out: [Data] = []
        for byte in stream { out += framer.append(Data([byte])) }
        XCTAssertEqual(out, [first, second])
        XCTAssertEqual(framer.pendingBytes, 0)
        // Both in one read, and a partial third.
        var again = DNSTCPFramer()
        let third = DNSTCPFramer.frame(query("c.example.com"))
        XCTAssertEqual(again.append(stream + third.prefix(5)), [first, second])
        XCTAssertEqual(again.pendingBytes, 5)
        XCTAssertEqual(again.append(third.dropFirst(5)).count, 1)
        XCTAssertEqual(DNSTCPFramer.frame(Data([9, 9, 9])), Data([0, 3, 9, 9, 9]))
    }
}

private extension Data {
    /// The same message with the flags word replaced, to read a response's question with the query parser.
    func withFlags(_ flags: UInt16) -> Data {
        var bytes = [UInt8](self)
        bytes[2] = UInt8(flags >> 8)
        bytes[3] = UInt8(flags & 0xFF)
        return Data(bytes)
    }
}

final class FakeIPRangeTests: XCTestCase {
    func testCompetingInterfacesAndDedicatedRoutes() throws {
        XCTAssertEqual(FakeIPOccupancy.occupied(address: 0xc6120001, mask: 0xfffe0000), .both)
        XCTAssertEqual(FakeIPOccupancy.occupied(address: 0xc6132345, mask: .max), .spare)
        XCTAssertEqual(FakeIPOccupancy.occupied(address: 0xc0a86401, mask: 0xffffff00), [])
        func route(_ second: UInt8, _ mask: UInt8, flags: Int32 = RTF_UP) -> [UInt8] {
            var message = rt_msghdr()
            message.rtm_flags = flags
            message.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK
            message.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + 24)
            return withUnsafeBytes(of: message) { Array($0) }
                + [8, 2, 0, 0, 198, second, 0, 0, 8, 2, 0, 0, 10, 0, 0, 1, 6, 0, 0, 0, 255, mask, 0, 0]
        }
        let first = route(18, 255)
        let second = route(19, 255)
        XCTAssertEqual(first.withUnsafeBytes(FakeIPOccupancy.parse), .primary)
        XCTAssertEqual((first + second).withUnsafeBytes(FakeIPOccupancy.parse), .both)
        XCTAssertEqual(route(18, 254).withUnsafeBytes(FakeIPOccupancy.parse), .both)
        XCTAssertEqual(route(18, 0).withUnsafeBytes(FakeIPOccupancy.parse), [])
        XCTAssertEqual(route(18, 255, flags: RTF_UP | RTF_WASCLONED).withUnsafeBytes(FakeIPOccupancy.parse), [])
        XCTAssertNil(Array(first.dropLast()).withUnsafeBytes(FakeIPOccupancy.parse))
    }

    func testAlternatePoolUsesActualOwnershipAndReservesDNSPortOnly() throws {
        let range = try XCTUnwrap(FakeIPRange(cidr: "198.18.0.1/16"))
        let resolver = SystemResolverSet(servers: ["198.19.0.10"])
        let literal = try XCTUnwrap(RoutePreviewDecision.IPLiteral("::ffff:198.19.0.10"))
        XCTAssertTrue(literal.isFakeIP(in: range, claim: { $0 == 0xc613000a }))
        XCTAssertFalse(literal.isFakeIP(in: range, claim: { _ in true }, dns: resolver))
        XCTAssertFalse(range.contains(octets: [198,18,0,10], claim: { _ in false }))
        XCTAssertTrue(range.contains(octets: [198,19,0,10], claim: { _ in nil }))
        XCTAssertFalse(range.contains(octets: [192,168,100,1], claim: { _ in true }))
    }

    func testPrefixCheck() throws {
        let range = try XCTUnwrap(FakeIPRange(cidr: "198.18.0.1/16"))
        XCTAssertFalse(range.contains("198.18.0.2"))
        XCTAssertFalse(range.contains("::ffff:198.18.0.3"))
        XCTAssertTrue(range.contains("198.18.0.4"))
        XCTAssertTrue(range.contains("198.18.255.254"))
        XCTAssertTrue(range.contains("198.18.0.1"), "a prefix check, not a lookup")
        XCTAssertFalse(range.contains("198.19.0.1"))
        XCTAssertFalse(range.contains("198.17.255.255"))
        XCTAssertFalse(range.contains("10.0.0.1"))
        XCTAssertTrue(range.contains("::ffff:198.18.3.4"), "IPv4-mapped IPv6")
        XCTAssertTrue(range.contains("198.18.3.4%en0"))
        XCTAssertFalse(range.contains("2001:db8::1"))
        XCTAssertFalse(range.contains("example.com"))
        XCTAssertTrue(range.contains(octets: [198, 18, 7, 7]))
        XCTAssertFalse(range.contains(octets: [198, 19, 7, 7]))
        XCTAssertFalse(range.contains(octets: [198, 18, 7]))
    }

    func testOtherRanges() throws {
        let slash15 = try XCTUnwrap(FakeIPRange(cidr: "198.18.0.0/15"))
        XCTAssertTrue(slash15.contains("198.19.200.1"))
        XCTAssertFalse(slash15.contains("198.20.0.1"))
        let slash24 = try XCTUnwrap(FakeIPRange(cidr: "10.9.8.77/24"))
        XCTAssertTrue(slash24.contains("10.9.8.1"))
        XCTAssertFalse(slash24.contains("10.9.9.1"))
    }

    func testRejectsMalformedRanges() {
        for text in ["", "198.18.0.1", "198.18.0.1/", "198.18.0.1/0", "198.18.0.1/31", "198.18.0.1/x", "300.1.1.1/16",
                     "198.18.0/16", "fd00::/64", "198.18.0.1/16/1", "1.2.3.4.5/16"] {
            XCTAssertNil(FakeIPRange(cidr: text), text)
        }
    }

    func testConfigurationIsOffUnlessAskedFor() {
        XCTAssertFalse(EnhancedModeConfiguration(providerConfiguration: nil).isEnabled)
        XCTAssertFalse(EnhancedModeConfiguration(providerConfiguration: [:]).isEnabled)
        XCTAssertFalse(EnhancedModeConfiguration(providerConfiguration: [CoreConfigurationKey.enhancedMode: false]).isEnabled)
        XCTAssertFalse(EnhancedModeConfiguration(providerConfiguration: [CoreConfigurationKey.fakeIPRange: "198.18.0.1/16"]).isEnabled,
                       "a range alone does not turn it on")
        let on = EnhancedModeConfiguration(providerConfiguration: [CoreConfigurationKey.enhancedMode: true])
        XCTAssertTrue(on.isEnabled)
        XCTAssertEqual(on.rangeText, CoreDefaults.fakeIPRange, "the default range when none is passed")
        XCTAssertTrue(on.range?.contains("198.18.9.9") ?? false)
        let custom = EnhancedModeConfiguration(providerConfiguration: [CoreConfigurationKey.enhancedMode: true,
                                                                       CoreConfigurationKey.fakeIPRange: "100.64.0.1/16"])
        XCTAssertEqual(custom.rangeText, "100.64.0.1/16")
        XCTAssertFalse(custom.range?.contains("198.18.9.9") ?? true)
        let bad = EnhancedModeConfiguration(providerConfiguration: [CoreConfigurationKey.enhancedMode: true,
                                                                    CoreConfigurationKey.fakeIPRange: "nonsense"])
        XCTAssertFalse(bad.isEnabled, "an unusable range means off, never a guess")
        XCTAssertEqual(bad.rangeText, "")
    }
}

/// Acceptance criterion 1: with the switch off nothing reaches the configuration, the extension's settings or the system's
/// DNS proxy configuration.
final class EnhancedModeSwitchOffTests: XCTestCase {
    func testTheSwitchIsOffByDefault() throws {
        let suite = isolatedDefaults()
        XCTAssertFalse(EnhancedModeSwitch.isOn(suite))
        suite.set(true, forKey: EnhancedModeSwitch.defaultsKey)
        XCTAssertTrue(EnhancedModeSwitch.isOn(suite))
        XCTAssertEqual(EnhancedModeSwitch.defaultsKey, "EnhancedMode", "the documented `defaults write` key")
    }

    func testTheConfigurationHasNoEnhancedKeysWhileOff() {
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        XCTAssertFalse(config.enhancedMode)
        XCTAssertEqual(Set(config.providerConfiguration.keys), [
            CoreConfigurationKey.shareLinks, CoreConfigurationKey.rules, CoreConfigurationKey.appPolicies,
            CoreConfigurationKey.routingPaused, CoreConfigurationKey.controllerPort, CoreConfigurationKey.controllerSecret,
            CoreConfigurationKey.profile,
        ], "the keys a configuration had before E0, plus the profile (UI6b2): no enhanced-mode keys")
        config.enhancedMode = true
        let written = config.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.enhancedMode] as? Bool, true)
        XCTAssertEqual(written[CoreConfigurationKey.fakeIPRange] as? String, CoreDefaults.fakeIPRange)
        XCTAssertTrue(ProxyConfiguration(providerConfiguration: written).enhancedMode)
        XCTAssertFalse(ProxyConfiguration(providerConfiguration: ProxyConfiguration(providerConfiguration: nil).providerConfiguration).enhancedMode)
    }

    func testTheExtensionStartsWithoutEnhancedModeUnlessAsked() throws {
        let base: [String: Any] = [
            CoreConfigurationKey.shareLinks: "trojan://pw@example.com:443#a", CoreConfigurationKey.controllerSecret: "s",
        ]
        XCTAssertEqual(try CoreStartSettings(providerConfiguration: base).fakeIP, FakeIPResolution())
        var on = base
        on[CoreConfigurationKey.enhancedMode] = true
        on[CoreConfigurationKey.fakeIPRange] = "198.18.0.1/16"
        let fake = try CoreStartSettings(providerConfiguration: on).fakeIP
        XCTAssertTrue(fake.issuing)
        XCTAssertEqual(fake.rangeText, "198.18.0.1/16")
    }

    func testNoDNSProxyConfigurationIsCreatedWhileOff() {
        // Off with nothing there: nothing is saved. Off with another product's DNS proxy: left alone.
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: false, isOurs: false), .none)
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: false, isOurs: true), .none)
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: true, isOurs: false), .none)
        // Off with ours still enabled (the switch was turned off since): take it out.
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: true, isOurs: true), .disable)
        // On: enable ours, unless it already is.
        XCTAssertEqual(DNSProxyPlan.step(switchOn: true, isEnabled: false, isOurs: false), .enable)
        XCTAssertEqual(DNSProxyPlan.step(switchOn: true, isEnabled: true, isOurs: false), .enable, "another product's proxy: ask, the status says if it did not stick")
        XCTAssertEqual(DNSProxyPlan.step(switchOn: true, isEnabled: false, isOurs: true), .enable)
        XCTAssertEqual(DNSProxyPlan.step(switchOn: true, isEnabled: true, isOurs: true), .none)
        XCTAssertEqual(DNSProxyPlan.notEnabledStatus, "DNS 代理未启用")
    }
}

/// FX1 item E (`docs/specs/FX1-small-fixes-2026-11-26.md`): the Settings switch while AppRoute is off.
final class EnhancedModeSwitchedWhileOffTests: XCTestCase {
    func testSwitchedWhileAppRouteIsOffNeverEnablesTheDNSProxy() {
        // Stopped, on or off: only the preference is stored, the DNS proxy is made sure to be off.
        XCTAssertEqual(EnhancedModeChange.after(isRunning: false), .keepDNSProxyOff)
        // What keeping it off asks of the system: nothing when ours is not enabled, a disable when it is, never an enable.
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: false, isOurs: true), .none)
        XCTAssertEqual(DNSProxyPlan.step(switchOn: false, isEnabled: true, isOurs: true), .disable)
    }

    func testSwitchedWhileRunningRestartsAsBefore() {
        XCTAssertEqual(EnhancedModeChange.after(isRunning: true), .restart)
    }
}
