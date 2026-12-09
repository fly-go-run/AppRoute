import Network
import XCTest

/// IN1 (docs/specs/IN1-intranet-and-split-dns.md): office intranet names. The Go side has its own tests; these cover the
/// Swift types, the copies of the core's lists and what the app and the extension decide from them.
final class IntranetTests: XCTestCase {
    private func goSource(_ relative: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(relative), encoding: .utf8)
    }

    private func normalized(_ text: String) -> String? {
        if case let .success(name) = IntranetDomains.normalize(text) { return name }
        return nil
    }

    private func problem(_ text: String, existing: [String] = []) -> IntranetDomains.Problem? {
        if case let .failure(problem) = IntranetDomains.validate(text, existing: existing) { return problem }
        return nil
    }

    func testUDPHostnameHintRequiresANamedPeerWithAResolvedAddress() {
        let name = "bookkeeper.itunes.apple.com"
        let ip = NWEndpoint.Host("17.253.61.140")
        let peer = NWEndpoint.hostPort(host: ip, port: 443)
        XCTAssertEqual(FlowDestination.udpHint(hostname: name, endpoint: peer),
                       FlowDestination.Value(host: name, port: 443, systemAddress: "17.253.61.140"))
        XCTAssertNil(FlowDestination.udpHint(hostname: nil, endpoint: peer))
        XCTAssertNil(FlowDestination.udpHint(hostname: "17.253.61.140", endpoint: peer))
        XCTAssertNil(FlowDestination.udpHint(hostname: name, endpoint: .hostPort(host: ip, port: 53)))
        XCTAssertNil(FlowDestination.udpHint(hostname: name, endpoint: .hostPort(host: .name(name, nil), port: 443)))
    }

    // MARK: normalisation

    func testNormalisedForm() {
        XCTAssertEqual(normalized("corp.example.com"), "corp.example.com")
        XCTAssertEqual(normalized("  Corp.Example.COM "), "corp.example.com")
        XCTAssertEqual(normalized("*.corp.example.com"), "corp.example.com")
        XCTAssertEqual(normalized(".corp.example.com"), "corp.example.com")
        XCTAssertEqual(normalized("corp.example.com."), "corp.example.com")
        XCTAssertEqual(normalized("公司.中国"), "xn--55qx5d.xn--fiqs8s", "IDNA ASCII, as the core stores it")
        XCTAssertEqual(normalized("a_b.corp"), "a_b.corp")
    }

    func testRefusedInput() {
        XCTAssertEqual(problem(""), .empty)
        XCTAssertEqual(problem("   "), .empty)
        XCTAssertEqual(problem("10.1.2.3"), .address)
        XCTAssertEqual(problem("::1"), .address)
        XCTAssertEqual(problem("[fe80::1]"), .address)
        XCTAssertEqual(problem("10.1"), .address)
        XCTAssertEqual(problem("https://corp.example.com"), .syntax)
        XCTAssertEqual(problem("corp.example.com:8080"), .syntax)
        XCTAssertEqual(problem("corp.example.com/wiki"), .syntax)
        XCTAssertEqual(problem("a.*.corp"), .syntax)
        XCTAssertEqual(problem("a b.corp"), .syntax)
        XCTAssertEqual(problem("a..corp"), .label)
        XCTAssertEqual(problem("-a.corp"), .label)
        XCTAssertEqual(problem(String(repeating: "a", count: 64) + ".corp"), .label)
        XCTAssertEqual(problem(String(repeating: "a.", count: 130) + "corp"), .tooLong)
    }

    func testDuplicatesIncludeBuiltInSuffixes() {
        XCTAssertEqual(problem("corp.example.com", existing: ["corp.example.com"]), .duplicate)
        XCTAssertEqual(problem("*.Corp.Example.com", existing: ["corp.example.com"]), .duplicate)
        XCTAssertEqual(problem("lan"), .duplicate, "a built-in suffix")
        XCTAssertEqual(problem("INTERNAL."), .duplicate)
        XCTAssertNil(problem("corp.example.com", existing: ["other.example.com"]))
        XCTAssertFalse(IntranetDomains.Problem.duplicate.message.isEmpty)
    }

    // MARK: matching and the core's copy

    func testSuffixesMatchOnALabelBoundary() {
        let user = ["corp.example.com"]
        XCTAssertTrue(IntranetDomains.isIntranet("corp.example.com", user: user))
        XCTAssertTrue(IntranetDomains.isIntranet("Wiki.Corp.Example.com.", user: user))
        XCTAssertFalse(IntranetDomains.isIntranet("notcorp.example.com", user: user))
        XCTAssertFalse(IntranetDomains.isIntranet("example.com", user: user))
        XCTAssertTrue(IntranetDomains.isIntranet("git.internal", user: []))
        XCTAssertTrue(IntranetDomains.isIntranet("nas.lan", user: []))
        XCTAssertTrue(IntranetDomains.isIntranet("lan", user: []), "the suffix itself is a name under it")
        XCTAssertFalse(IntranetDomains.isIntranet("landing.example.com", user: []))
    }

    func testBuiltinDirectMatchesTheCoresBlock() throws {
        let go = try goSource("core/engine/intranet.go")
        let line = try XCTUnwrap(go.components(separatedBy: "\n").first { $0.hasPrefix("var builtinIntranetSuffixes") })
        let suffixes = line.components(separatedBy: "\"").enumerated().filter { $0.offset % 2 == 1 }.map(\.element)
        XCTAssertEqual(suffixes, IntranetDomains.builtin)
        XCTAssertTrue(go.contains("IntranetHeader = \"\(BuiltinDirect.intranetHeader)\""))
        XCTAssertTrue(go.contains("IntranetFooter = \"\(BuiltinDirect.intranetFooter)\""))
        // One rule per suffix, DIRECT, for the non-strict inbound name only.
        XCTAssertTrue(go.contains("\"AND,((DOMAIN-SUFFIX,\"+s+\"),(IN-NAME,\"+flowInName+\")),DIRECT\""))
        XCTAssertTrue(go.contains("flowInName       = \"approute\""))
        XCTAssertEqual(IntranetDomains.rules(user: ["corp.test"]).last, "AND,((DOMAIN-SUFFIX,corp.test),(IN-NAME,approute)),DIRECT")
        XCTAssertEqual(IntranetDomains.rules(user: []).count, IntranetDomains.builtin.count)
        // The block is inserted right after the local-network block.
        let config = try goSource("core/engine/config.go")
        XCTAssertTrue(config.contains("names := append(append([]string{IntranetHeader}, intranetRules(intranet)...), IntranetFooter)"))
    }

    func testComposedTextPutsTheIntranetBlockRightAfterTheLocalNetwork() {
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let lines = BuiltinDirect.composed(policies: [policy], rules: "MATCH,DIRECT\n", intranetDomains: ["corp.test"])
            .components(separatedBy: "\n")
        let local = BuiltinDirect.localNetworkBlock.count
        XCTAssertEqual(Array(lines.prefix(local)), BuiltinDirect.localNetworkBlock)
        let block = BuiltinDirect.intranetBlock(user: ["corp.test"])
        XCTAssertEqual(Array(lines[local..<(local + block.count)]), block)
        XCTAssertEqual(lines[local + block.count], RoutingRules.policyHeader)
        // With Tailscale on, its block is above both.
        let on = BuiltinDirect.composed(policies: [policy], rules: "MATCH,DIRECT\n", tailscale: true, intranetDomains: ["corp.test"])
            .components(separatedBy: "\n")
        XCTAssertEqual(Array(on.prefix(TailscaleBuiltin.block.count)), TailscaleBuiltin.block)
        XCTAssertEqual(Array(on.dropFirst(TailscaleBuiltin.block.count)), lines)
    }

    // MARK: profile

    func testProfileRoundTripAndAbsentKey() throws {
        var profile = RoutingProfile()
        XCTAssertEqual(profile.intranetDomains, [])
        XCTAssertFalse(RoutingProfileCoding.encode(profile).contains("intranetDomains"), "an empty list is not written")
        profile.intranetDomains = ["corp.example.com", "git.internal"]
        let text = RoutingProfileCoding.encode(profile)
        XCTAssertTrue(text.contains("\"intranetDomains\":[\"corp.example.com\",\"git.internal\"]"))
        XCTAssertEqual(RoutingProfileCoding.decode(text), profile)
        XCTAssertEqual(IntranetDomains.user(profile: text), ["corp.example.com", "git.internal"])
        // Older JSON has no key.
        let old = "{\"version\":1,\"groups\":[],\"ruleSets\":[],\"systemDNSDomains\":[]}"
        XCTAssertEqual(RoutingProfileCoding.decode(old)?.intranetDomains, [])
        XCTAssertEqual(IntranetDomains.user(profile: old), [])
        XCTAssertEqual(IntranetDomains.user(profile: nil), [])
        XCTAssertEqual(IntranetDomains.user(profile: "not json"), [])
    }

    func testTheListCommitsAsAProfile() {
        XCTAssertEqual(IntranetDomainList.profile(nil, setting: ["a.corp"]).intranetDomains, ["a.corp"])
        var base = RoutingProfile()
        base.systemDNSDomains = ["+.apple.com"]
        let next = IntranetDomainList.profile(base, setting: ["a.corp"])
        XCTAssertEqual(next.systemDNSDomains, ["+.apple.com"], "everything else is kept")
        XCTAssertEqual(IntranetDomainList.countText(user: ["a.corp", "b.corp"]), "2 条")
        XCTAssertEqual(IntranetDomainList.countText(user: []), "未添加", "a value even while the owner added none, like the rows above it")
        XCTAssertEqual(IntranetDomainList.display("corp.example.com"), "*.corp.example.com")
    }

    // MARK: what the network names

    func testZoneReaderIgnoresEmptyReverseAndLocal() {
        let services: [[String: Any]] = [
            ["SupplementalMatchDomains": ["Vpn.Example.com", "", "10.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa", "local", "corp.test."],
             "ServerAddresses": ["10.9.0.2"]],
            ["SupplementalMatchDomains": ["vpn.example.com", "in-addr.arpa", "ip6.arpa"]],
            ["ServerAddresses": ["10.0.0.1"]],
            ["SupplementalMatchDomains": [""]], // a proxy client's resolver: no match domains
        ]
        XCTAssertEqual(NetworkDNSDomains.splitZones(services: services), ["corp.test", "vpn.example.com"])
        XCTAssertEqual(NetworkDNSDomains.splitZones(services: []), [])
    }

    func testSearchDomainsComeFromTheGlobalAndServiceEntries() {
        let global: [String: Any] = ["SearchDomains": ["Office.Example.com", "local"]]
        let services: [[String: Any]] = [["SearchDomains": ["office.example.com", "10.in-addr.arpa", ""]], ["SearchDomains": ["lab.example.com"]]]
        XCTAssertEqual(NetworkDNSDomains.searchDomains(global: global, services: services), ["lab.example.com", "office.example.com"])
        XCTAssertEqual(NetworkDNSDomains.searchDomains(global: nil, services: []), [])
    }

    func testSignatureChangesWithAnyServiceEntry() {
        let a: [String: [String: Any]] = ["State:/Network/Service/A/DNS": ["ServerAddresses": ["10.0.0.1"]]]
        var b = a
        b["State:/Network/Service/V/DNS"] = ["ServerAddresses": ["10.9.0.2"], "SupplementalMatchDomains": ["vpn.example.com"]]
        XCTAssertNotEqual(NetworkDNSDomains.signature(global: nil, services: a), NetworkDNSDomains.signature(global: nil, services: b))
        var c = b
        c["State:/Network/Service/V/DNS"] = ["ServerAddresses": ["10.9.0.3"], "SupplementalMatchDomains": ["vpn.example.com"]]
        XCTAssertNotEqual(NetworkDNSDomains.signature(global: nil, services: b), NetworkDNSDomains.signature(global: nil, services: c),
                          "the same zones answered by another server")
        XCTAssertEqual(NetworkDNSDomains.signature(global: nil, services: b), NetworkDNSDomains.signature(global: nil, services: b))
    }

    func testCandidatesAreWhatIsNotInEffectYet() {
        let found = IntranetDomainList.candidates(zones: ["vpn.example.com", "corp.example.com", "wiki.lan", "10.1.2.3"],
                                                  searchDomains: ["office.example.com", "vpn.example.com", "example.com", "dev.corp.example.com"],
                                                  user: ["corp.example.com"])
        XCTAssertEqual(found.map(\.domain), ["vpn.example.com", "office.example.com", "example.com"],
                       "one already in effect, one under a suffix in effect, one under a built-in suffix, an address: left out")
        XCTAssertEqual(found.map(\.source), [.splitDNS, .searchDomain, .searchDomain])
        XCTAssertEqual(found.first?.sourceText, "分域解析")
        XCTAssertEqual(found.last?.sourceText, "搜索域")
        XCTAssertEqual(IntranetDomainList.candidates(zones: [], searchDomains: [], user: []), [])
    }

    // MARK: the extension

    func testDNSProxyForwardsIntranetNamesWhenFakesAreIssued() {
        func decide(_ name: String, access: DNSQueryDecision.Access = .allowed, user: [String] = []) -> DNSQueryDecision.Action {
            DNSQueryDecision.decide(question: DNSQuestion(name: name, type: DNSRecordType.a, qclass: 1), issuingFakes: true,
                                    access: access, ownProcess: false, supplementalDomains: [], intranetDomains: user)
        }
        XCTAssertEqual(decide("wiki.corp.example.com", user: ["corp.example.com"]), .forward)
        XCTAssertEqual(decide("git.internal"), .forward, "a built-in suffix needs no list")
        XCTAssertEqual(decide("nas.lan."), .forward)
        XCTAssertEqual(decide("wiki.corp.example.com"), .fake, "not in the owner's list")
        XCTAssertEqual(decide("notcorp.example.com", user: ["corp.example.com"]), .fake)
        XCTAssertEqual(decide("wiki.corp.example.com", access: .strict, user: ["corp.example.com"]), .refuse,
                       "a strict app's query is never forwarded")
        XCTAssertEqual(decide("github.com", user: ["corp.example.com"]), .fake)
        XCTAssertTrue(DNSQueryDecision.isForwardedName("x.corp.test", supplementalDomains: [], intranetDomains: ["corp.test"]))
    }

    func testRoutingStateKeepsTheOwnersSuffixes() {
        let state = RoutingState()
        XCTAssertEqual(state.snapshot.intranetDomains, [])
        state.setIntranetDomains(["corp.test"])
        XCTAssertEqual(state.snapshot.intranetDomains, ["corp.test"])
        var profile = RoutingProfile()
        profile.intranetDomains = ["corp.test"]
        let config = RoutingConfiguration(providerConfiguration: [CoreConfigurationKey.profile: RoutingProfileCoding.encode(profile)])
        XCTAssertEqual(config.intranetDomains, ["corp.test"])
        XCTAssertEqual(RoutingConfiguration(providerConfiguration: [:]).intranetDomains, [])
    }

    func testTCPDNSKeepsTheResolverEndpointInsteadOfTheQueryName() {
        let resolvers: [NWEndpoint.Host] = [
            .ipv4(IPv4Address("192.168.100.1")!),
            .ipv6(IPv6Address("fd00::53")!)
        ]
        for resolver in resolvers {
            let destination = FlowDestination.make(hostname: "www.google.com", endpoint: resolver, port: 53)
            XCTAssertEqual(destination, FlowDestination.Value(host: "\(resolver)", port: 53, systemAddress: nil))
        }
        let named = FlowDestination.make(hostname: "www.google.com", endpoint: .name("resolver.corp.test", nil), port: 53)
        XCTAssertEqual(named, FlowDestination.Value(host: "www.google.com", port: 53, systemAddress: nil))
    }

    func testTheHintIsTheEndpointOnlyWhenTheAppConnectedByName() {
        let byName = FlowDestination.make(hostname: "wiki.corp.test", endpoint: .ipv4(IPv4Address("10.1.2.3")!), port: 443)
        XCTAssertEqual(byName, FlowDestination.Value(host: "wiki.corp.test", port: 443, systemAddress: "10.1.2.3"))
        let byIP = FlowDestination.make(hostname: nil, endpoint: .ipv4(IPv4Address("10.1.2.3")!), port: 443)
        XCTAssertEqual(byIP, FlowDestination.Value(host: "10.1.2.3", port: 443, systemAddress: nil))
        let empty = FlowDestination.make(hostname: "", endpoint: .ipv6(IPv6Address("2001:db8::1")!), port: 80)
        XCTAssertNil(empty.systemAddress)
        let v6 = FlowDestination.make(hostname: "wiki.corp.test", endpoint: .ipv6(IPv6Address("2001:db8::1")!), port: 80)
        XCTAssertEqual(v6.systemAddress, "2001:db8::1")
        let named = FlowDestination.make(hostname: "wiki.corp.test", endpoint: .name("wiki.corp.test", nil), port: 80)
        XCTAssertNil(named.systemAddress, "a name is no address")
    }

    func testDNSConfigurationChangesAskTheCoreToRefresh() {
        var tracker = DNSConfigTracker()
        XCTAssertFalse(tracker.observe(signature: "a"), "the first reading only records where we are")
        XCTAssertFalse(tracker.observe(signature: "a"))
        XCTAssertTrue(tracker.observe(signature: "b"), "a VPN's resolver came")
        XCTAssertFalse(tracker.observe(signature: "b"))
        XCTAssertTrue(tracker.observe(signature: "a"), "and went")
    }

    func testSplitZonesAreSentOnlyWhenTheyChangeAndReplayedBeforeAStart() {
        let relay = SplitDNSZonesRelay()
        var sent: [[String]] = []
        XCTAssertFalse(relay.set([]) { sent.append($0) }, "nothing yet and nothing now")
        XCTAssertTrue(relay.set(["vpn.test", "corp.test"]) { sent.append($0) })
        XCTAssertFalse(relay.set(["corp.test", "vpn.test"]) { sent.append($0) }, "the same set in another order")
        XCTAssertEqual(sent, [["corp.test", "vpn.test"]])
        var replayed: [[String]] = []
        relay.replay { replayed.append($0) }
        XCTAssertEqual(replayed, [["corp.test", "vpn.test"]])
        XCTAssertTrue(relay.set([]) { sent.append($0) })
        XCTAssertEqual(relay.current, [])
    }

    // MARK: 连接

    private func record(handling: FlowHandling, proto: String = "tcp", host: String? = "wiki.corp.example.com",
                        endpoint: String = "10.20.30.41:443") -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: proto, signingIdentifier: "curl", pid: 4182,
                   executablePath: "/usr/bin/curl", remoteHostname: host, remoteEndpoint: endpoint, handling: handling)
    }

    private func steps(_ record: FlowRecord, _ info: FlowCoreInfo) -> [DecisionChain.Step] {
        DecisionChain.make(record: record, app: AppIdentity(record: record, home: "/Users/x"), info: info, activeSeconds: nil, ended: true).steps
    }

    func testTheBlockReadsAsBuiltInRuleThenDirect() {
        let payload = "((DomainSuffix,corp.example.com) && (InName,approute))"
        let result = steps(record(handling: .core), FlowCoreInfo(rule: "AND", rulePayload: payload, chain: ["DIRECT"]))
        XCTAssertEqual(result.dropFirst().map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }, ["内网域名|内置规则", "直连|出口"])
        XCTAssertEqual(result[1].help, "*.corp.example.com", "the suffix is the tooltip")
        XCTAssertEqual(BuiltinDirect.intranetSuffix(type: "AND", payload: payload), "corp.example.com")
        XCTAssertEqual(BuiltinDirect.intranetSuffix(type: "And", payload: payload.uppercased()), "CORP.EXAMPLE.COM")
        // The owner's own AND rules read as written.
        XCTAssertNil(BuiltinDirect.intranetSuffix(type: "AND", payload: "((DomainSuffix,corp.example.com) && (DstPort,443))"))
        XCTAssertNil(BuiltinDirect.intranetSuffix(type: "AND", payload: "((Domain,corp.example.com) && (InName,approute))"))
        XCTAssertNil(BuiltinDirect.intranetSuffix(type: "DomainSuffix", payload: "corp.example.com"))
        XCTAssertNil(BuiltinDirect.intranetSuffix(type: "AND", payload: nil))
        let own = steps(record(handling: .core), FlowCoreInfo(rule: "AND", rulePayload: "((DomainSuffix,x.test) && (DstPort,443))", chain: ["DIRECT"]))
        XCTAssertNotEqual(own[1].name, "内网域名")
    }

    func testForwardedDNSReadsAsAnsweredByTheAppsResolver() {
        let flow = record(handling: .core, proto: "udp", host: nil, endpoint: "10.20.30.1:53")
        let info = FlowCoreInfo(rule: "InUser", rulePayload: "com.example.app", chain: ["节点选择", "154"], closedAt: Date(), dns: FlowDNS.forward)
        let outcome = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dns: FlowDNS.forward)
        XCTAssertEqual(outcome.text, "DNS 已应答")
        XCTAssertEqual(outcome.detail, "内网解析")
        XCTAssertEqual(outcome.group, .direct)
        XCTAssertNil(outcome.node)
        let rows = steps(flow, info)
        XCTAssertEqual(rows.dropFirst().map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }, ["内网解析|应答"],
                       "no policy target, group or node: the query went to the resolver the app asked")
        XCTAssertEqual(rows.last?.tone, .final)
        let failed = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dialFailed: true,
                                      failure: FlowFailure.dns, dns: FlowDNS.forward)
        XCTAssertEqual(failed.text, "DNS 解析失败")
        XCTAssertEqual(failed.detail, "内网解析失败")
        XCTAssertEqual(failed.emphasis, .error)
        let failedRows = steps(flow, FlowCoreInfo(rule: "InUser", rulePayload: "com.example.app", chain: ["节点选择", "154"], closedAt: Date(),
                                                  failure: FlowFailure.dns, dns: FlowDNS.forward))
        XCTAssertEqual([failedRows.last?.name, failedRows.last?.via], ["内网解析", "失败"])
    }

    func testForwardEventCarriesThePath() throws {
        let json = #"{"token":1,"port":100,"at":1000,"rule":"InUser","rulePayload":"x","chain":["节点选择","154"],"dns":"forward","dnsAnswered":3,"closed":true}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
        XCTAssertEqual(event.flowUpdate(flowID: UUID()).dns, FlowDNS.forward)
    }

    // MARK: 规则

    func testACustomRuleUnderAnIntranetSuffixIsShadowedUnlessDirect() {
        func shadowed(_ line: String, user: [String] = ["corp.example.com"]) -> Bool {
            BuiltinDirect.isShadowedByIntranet(RulesDocument.Rule(line: line)!, user: user)
        }
        XCTAssertTrue(shadowed("DOMAIN-SUFFIX,corp.example.com,节点选择"))
        XCTAssertTrue(shadowed("DOMAIN-SUFFIX,wiki.corp.example.com,REJECT"))
        XCTAssertTrue(shadowed("DOMAIN,wiki.corp.example.com,节点选择"))
        XCTAssertTrue(shadowed("DOMAIN-SUFFIX,git.internal,节点选择", user: []), "a built-in suffix")
        XCTAssertTrue(shadowed("DOMAIN,printer.lan,REJECT", user: []))
        XCTAssertFalse(shadowed("DOMAIN-SUFFIX,corp.example.com,DIRECT"), "already direct")
        XCTAssertFalse(shadowed("DOMAIN-SUFFIX,example.com,节点选择"), "wider than the suffix: it still matches other names")
        XCTAssertFalse(shadowed("DOMAIN-SUFFIX,notcorp.example.com,节点选择"))
        XCTAssertFalse(shadowed("DOMAIN-KEYWORD,corp,节点选择"))
        XCTAssertFalse(shadowed("DOMAIN-SUFFIX,corp.example.com,节点选择", user: []))
    }
}
