import Network
import XCTest

/// DNS9 (docs/specs/DNS9-system-resolver-dns-stays-with-the-system.md): a 跟随默认 app's DNS to one of the system's own resolvers on
/// the local network is handed to the system; every other flow is decided as before.
final class SystemResolverTests: XCTestCase {
    private typealias V = FlowDecision.Verdict
    private let systemDNS = V(action: .direct, handling: .direct, reason: FlowReason.systemDNS)
    private let routings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]
    private let transports: [FlowDecision.Transport] = [.tcp, .udp]
    private let proxy = AppPolicy.Action.proxy(target: "HK")

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ routing: FlowDecision.Routing = .active,
                        _ transport: FlowDecision.Transport = .tcp, resolver: Bool = true, missing: Bool = false,
                        unverified: Bool = false, fakeIP: Bool = false, tailnet: Bool = false, protected: Bool = false,
                        tailscaleOnly: Bool = false, own: Bool = false) -> V {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: own,
                            identityUnverified: unverified, targetMissing: missing, fakeIPDestination: fakeIP,
                            tailnetDestination: tailnet, protectedClient: protected, tailscaleOnly: tailscaleOnly,
                            systemResolver: resolver)
    }

    // MARK: FlowDecision rows

    func testFollowDefaultAppGoesBackToTheSystemForTCPAndUDP() {
        for transport in transports {
            XCTAssertEqual(decide(nil, .active, transport), systemDNS, "\(transport)")
        }
        XCTAssertEqual(FlowReason.systemDNS, "system-dns")
    }

    func testPausedAndCoreUnavailableAreUnchanged() {
        for transport in transports {
            XCTAssertEqual(decide(nil, .paused, transport), V(action: .direct, handling: .direct, reason: FlowReason.paused))
            XCTAssertEqual(decide(nil, .coreUnavailable, transport), V(action: .direct, handling: .direct, reason: FlowReason.coreUnavailable))
        }
    }

    /// Every other policy, state and flag decides exactly as without the input.
    func testEverythingButAnActiveFollowDefaultFlowIsDecidedAsBefore() {
        let policies: [(AppPolicy.Action?, Bool)] = [(nil, false), (.direct, false), (.block, false), (proxy, false), (proxy, true)]
        for (policy, strict) in policies {
            for routing in routings {
                for transport in transports {
                    for flags in [[], ["missing"], ["unverified"], ["fake"], ["tailnet"], ["protected"], ["tailscaleOnly"], ["own"]] as [Set<String>] {
                        func run(_ resolver: Bool) -> V {
                            decide(policy, strict: strict, routing, transport, resolver: resolver, missing: flags.contains("missing"),
                                   unverified: flags.contains("unverified"), fakeIP: flags.contains("fake"),
                                   tailnet: flags.contains("tailnet"), protected: flags.contains("protected"),
                                   tailscaleOnly: flags.contains("tailscaleOnly"), own: flags.contains("own"))
                        }
                        // A resolver is on the local network, so it is never a tailnet address.
                        if flags.contains("tailnet") { continue }
                        let plain = run(false)
                        // "missing" concerns a 代理 policy only.
                        if policy == nil, routing == .active, flags.isSubset(of: ["missing"]) {
                            XCTAssertEqual(run(true), systemDNS)
                        } else {
                            XCTAssertEqual(run(true), plain, "\(String(describing: policy)) strict \(strict) \(routing) \(transport) \(flags)")
                        }
                    }
                }
            }
        }
    }

    func testClosingChecksAndTheFakeIPVerdictComeBeforeIt() {
        XCTAssertEqual(decide(nil, unverified: true), V(action: .close, handling: .rejected, reason: FlowReason.unidentified))
        // A fake-IP destination is a core flow, never the system's.
        XCTAssertEqual(decide(nil, fakeIP: true), V(action: .core, handling: .core))
        XCTAssertEqual(decide(.block), V(action: .close, handling: .rejected, reason: FlowReason.blocked))
    }

    func testNonStrictProxyAndStrictAppsKeepTheCoreForDNS() {
        for transport in transports {
            XCTAssertEqual(decide(proxy, .active, transport), V(action: .core, handling: .core))
            XCTAssertEqual(decide(proxy, strict: true, .active, transport), V(action: .core, handling: .core, strictExit: true))
            XCTAssertEqual(decide(.direct, .active, transport), V(action: .direct, handling: .direct))
        }
    }

    func testLocalNetworkStillExcludesPort53ForEveryoneElse() {
        // The destination on port 53 is not "local network"; the caller never sets the flag for it.
        let endpoint = NWEndpoint.hostPort(host: .ipv4(IPv4Address("192.168.100.1")!), port: 53)
        XCTAssertFalse(LocalNetwork.contains(endpoint))
    }

    // MARK: The resolver set

    private func ep(_ text: String, _ port: UInt16 = 53) -> NWEndpoint {
        if let v4 = IPv4Address(text) { return .hostPort(host: .ipv4(v4), port: NWEndpoint.Port(rawValue: port)!) }
        return .hostPort(host: .ipv6(IPv6Address(text)!), port: NWEndpoint.Port(rawValue: port)!)
    }

    func testParsesIPv4IPv6AndScopedLinkLocalAndSkipsWhatIsNotAnAddress() {
        let set = SystemResolverSet(servers: ["192.168.100.1", "fe80::1%en0", "fd00::53", "dns.example.com", "", "300.1.1.1", "192.168.100.1"])
        XCTAssertEqual(set.descriptions.count, 3)
        XCTAssertTrue(set.serves(ep("192.168.100.1"), issuingFakeIPs: false))
        XCTAssertTrue(set.serves(ep("fe80::1"), issuingFakeIPs: false), "the zone is dropped on both sides")
        XCTAssertTrue(set.serves(ep("fd00::53"), issuingFakeIPs: false))
        XCTAssertTrue(set.serves(host: "fe80::1%en0", port: 53, issuingFakeIPs: false))
    }

    func testAnIPv4MappedAddressIsTheIPv4Address() {
        let mapped = SystemResolverSet(servers: ["::ffff:10.0.0.2"])
        XCTAssertTrue(mapped.serves(ep("10.0.0.2"), issuingFakeIPs: false))
        let plain = SystemResolverSet(servers: ["10.0.0.2"])
        XCTAssertTrue(plain.serves(ep("::ffff:10.0.0.2"), issuingFakeIPs: false))
    }

    func testOnlyLocalCurrentResolversOnPort53Count() {
        let set = SystemResolverSet(servers: ["192.168.100.1", "8.8.8.8", "100.100.100.100", "127.0.0.1", "198.18.0.2"])
        XCTAssertTrue(set.serves(ep("192.168.100.1"), issuingFakeIPs: false))
        // A public resolver, the tailnet's, loopback and a fake-IP-range address are not the local network.
        for other in ["8.8.8.8", "100.100.100.100", "127.0.0.1", "198.18.0.2"] {
            XCTAssertFalse(set.serves(ep(other), issuingFakeIPs: false), other)
        }
        // A local address that is not a current resolver.
        XCTAssertFalse(set.serves(ep("192.168.100.2"), issuingFakeIPs: false))
        // Another port, and a name.
        XCTAssertFalse(set.serves(ep("192.168.100.1", 853), issuingFakeIPs: false))
        XCTAssertFalse(set.serves(ep("192.168.100.1", 443), issuingFakeIPs: false))
        XCTAssertFalse(set.serves(.hostPort(host: .name("router.lan", nil), port: 53), issuingFakeIPs: false))
        XCTAssertFalse(set.serves(host: "router.lan", port: 53, issuingFakeIPs: false))
    }

    func testEnhancedModeIssuingFakeIPsBypassesNothing() {
        let set = SystemResolverSet(servers: ["192.168.100.1"])
        XCTAssertFalse(set.serves(ep("192.168.100.1"), issuingFakeIPs: true))
        XCTAssertFalse(set.serves(host: "192.168.100.1", port: 53, issuingFakeIPs: true))
    }

    func testAnEmptyOrUnreadableStoreBypassesNothing() {
        let empty = SystemResolverSet()
        XCTAssertTrue(empty.isEmpty)
        XCTAssertFalse(empty.serves(ep("192.168.100.1"), issuingFakeIPs: false))
        XCTAssertEqual(NetworkDNSDomains.Snapshot().servers, [], "the store could not be read")
        XCTAssertEqual(SystemResolverSet(servers: NetworkDNSDomains.Snapshot().servers), empty)
    }

    func testServerAddressesAreTheUnionOfGlobalAndEveryServiceEntry() {
        let global: [String: Any] = ["ServerAddresses": ["192.168.100.1", "8.8.8.8"]]
        let services: [[String: Any]] = [
            ["ServerAddresses": ["10.8.0.1", "192.168.100.1"], "SupplementalMatchDomains": ["corp.test"]],
            ["ServerAddresses": ["fe80::1%en0"]],
            ["SearchDomains": ["x.test"]],
            ["ServerAddresses": 5],
        ]
        XCTAssertEqual(NetworkDNSDomains.serverAddresses(global: global, services: services),
                       ["10.8.0.1", "192.168.100.1", "8.8.8.8", "fe80::1%en0"])
        XCTAssertEqual(NetworkDNSDomains.serverAddresses(global: nil, services: []), [])
    }

    func testTheStoreIsReplacedAndSaysWhenItChanged() {
        let store = SystemResolverStore()
        XCTAssertTrue(store.current.isEmpty)
        XCTAssertFalse(store.replace(SystemResolverSet()), "empty over empty is no change")
        XCTAssertTrue(store.replace(SystemResolverSet(servers: ["192.168.100.1"])))
        XCTAssertFalse(store.replace(SystemResolverSet(servers: ["192.168.100.1"])))
        XCTAssertTrue(store.current.serves(ep("192.168.100.1"), issuingFakeIPs: false))
        // A DNS key change replaces the whole set: the old resolver no longer counts.
        XCTAssertTrue(store.replace(SystemResolverSet(servers: ["10.8.0.1"])))
        XCTAssertFalse(store.current.serves(ep("192.168.100.1"), issuingFakeIPs: false))
        XCTAssertTrue(store.replace(SystemResolverSet()))
        XCTAssertFalse(store.current.serves(ep("10.8.0.1"), issuingFakeIPs: false))
    }

    // MARK: Through the snapshot, UDP and the preview

    private let app = CoreIdentity(executablePath: "/Applications/Dns.app/Contents/MacOS/Dns", bundleIdentifier: "com.dns", signingIdentifier: "com.dns")

    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.dns", path: "/Applications/Dns.app"), displayName: "Dns", action: action, strict: strict)
    }

    func testDNSOpenFailureNeverHandsSelectedCoreFlowToSystem() {
        enum Failure: Error { case unavailable }
        for policies in [[], [policy(proxy)], [policy(proxy, strict: true)]] {
            let state = RoutingState(policies: policies, coreRunning: true)
            let outcome: UDPFlowOutcome<Int> = UDPFlowDecider.decide(
                snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false, tailnet: false,
                failClosedOnOpenError: true, open: { _, _, _ in throw Failure.unavailable })
            guard case let .other(verdict) = outcome else { return XCTFail("unexpected open") }
            XCTAssertEqual(verdict.action, .close)
            XCTAssertEqual(verdict.handling, .failed)
        }
    }

    func testUDPDeciderHandsTheFlowBackWithoutOpeningTheCore() {
        let state = RoutingState(coreRunning: true)
        var opened = 0
        let outcome: UDPFlowOutcome<Int> = UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false,
                                                                  tailnet: false, systemResolver: true,
                                                                  open: { _, _, _ in opened += 1; return 1 })
        guard case let .other(verdict) = outcome else { return XCTFail("expected a verdict") }
        XCTAssertEqual(verdict, systemDNS)
        XCTAssertEqual(opened, 0)
        // The re-decision of a later query on an owned flow never asks for it: the core takes it.
        let later: UDPFlowOutcome<Int> = UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false,
                                                               tailnet: false, systemResolver: false, open: { _, _, _ in 1 })
        guard case .core = later else { return XCTFail("expected the core") }
        // A strict app keeps the core for the same query.
        let strict = RoutingState(policies: [policy(proxy, strict: true)], coreRunning: true)
        let strictOutcome: UDPFlowOutcome<Int> = UDPFlowDecider.decide(snapshot: strict.snapshot, identity: app, hostname: nil, fakeIP: false,
                                                                        tailnet: false, systemResolver: true, open: { _, _, _ in 1 })
        guard case .core = strictOutcome else { return XCTFail("strict stays with the core") }
    }

    func testSnapshotDecisionHonoursPolicyAndRouting() {
        XCTAssertEqual(RoutingState(coreRunning: true).decide(identity: app, transport: .tcp, ownProcess: false, systemResolver: true), systemDNS)
        XCTAssertEqual(RoutingState(policies: [policy(proxy)], coreRunning: true)
            .decide(identity: app, transport: .tcp, ownProcess: false, systemResolver: true), V(action: .core, handling: .core))
        XCTAssertEqual(RoutingState(policies: [policy(.block)], coreRunning: true)
            .decide(identity: app, transport: .udp, ownProcess: false, systemResolver: true).reason, FlowReason.blocked)
        // An identity too incomplete to rule a restrictive policy out is closed first.
        XCTAssertEqual(RoutingState(policies: [policy(.block)], coreRunning: true)
            .decide(identity: CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: ""), transport: .tcp,
                    ownProcess: false, systemResolver: true).reason, FlowReason.unidentified)
    }

    func testRoutePreviewExplainsTheSameOutcome() throws {
        let set = SystemResolverSet(servers: ["192.168.100.1"])
        func preview(_ host: String, port: UInt16 = 53, network: String = "tcp", identity: RoutePreviewIdentity? = nil,
                     policies: [AppPolicy] = [], issuing: Bool = false, paused: Bool = false) throws -> (RoutePreviewResult, Int) {
            let state = RoutingState(policies: policies, paused: paused, coreRunning: true)
            var calls = 0
            let result = try RoutePreviewDecision.decide(
                RoutePreviewRequest(host: host, port: port, network: network, identity: identity), snapshot: state.snapshot,
                fakeIPRange: nil, resolvers: set, issuingFakeIPs: issuing,
                core: { _, _, _, _, _ in calls += 1; return CorePreviewReport(rule: "Match", payload: "", candidateChain: ["DIRECT"], outcome: "direct") })
            return (result, calls)
        }
        for network in ["tcp", "udp"] {
            let (result, calls) = try preview("192.168.100.1", network: network)
            XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: FlowReason.systemDNS), network)
            XCTAssertEqual(calls, 0)
        }
        // Not a current resolver, another port, a name, enhanced mode on: the core is asked as before.
        XCTAssertEqual(try preview("192.168.100.2").1, 1)
        // Another port is the ordinary local-network TCP case.
        XCTAssertEqual(try preview("192.168.100.1", port: 443).0, RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork))
        XCTAssertEqual(try preview("router.lan").1, 1)
        XCTAssertEqual(try preview("192.168.100.1", issuing: true).1, 1)
        // A strict app: the core, with its strict flag.
        let identity = RoutePreviewIdentity(executablePath: "/Applications/Dns.app/Contents/MacOS/Dns", bundleIdentifier: "com.dns",
                                            signingIdentifier: "com.dns")
        XCTAssertEqual(try preview("192.168.100.1", identity: identity, policies: [policy(proxy, strict: true)]).1, 1)
        // Paused: direct as before, with the paused reason.
        XCTAssertEqual(try preview("192.168.100.1", paused: true).0.reason, FlowReason.paused)
    }

    // MARK: BP2: a resolver off the local network (docs/specs/BP2-ip-decided-direct-to-the-system.md)

    private let publicResolvers = SystemResolverSet(servers: ["43.144.202.158", "109.244.8.168", "192.168.100.1", "100.100.100.100",
                                                              "127.0.0.1", "198.18.0.2", "2001:4860:4860::8888"])
    private let yes = CoreDirectMatch(rule: "IPCIDR", payload: "43.144.202.0/24", chain: ["DIRECT"])

    /// What the provider does for a DNS query: the plain verdict under `state`, then the ask closure (counted) only if `RuleDirectAsk` allows.
    private func ask(_ endpoint: NWEndpoint, network: String = "tcp", state: RoutingState = RoutingState(coreRunning: true),
                     identity: CoreIdentity? = nil, resolvers: SystemResolverSet? = nil, issuing: Bool = false, fakeIP: Bool = false,
                     tailnet: Bool = false) -> (match: CoreDirectMatch?, asked: [RuleDirectAsk.Question]) {
        let snapshot = state.snapshot
        let identity = identity ?? app
        let plain = snapshot.decide(identity: identity, transport: network == "udp" ? .udp : .tcp, ownProcess: false,
                                    fakeIPDestination: fakeIP, tailnetDestination: tailnet)
        var asked: [RuleDirectAsk.Question] = []
        let match = RuleDirectAsk.dnsMatch(policy: snapshot.policy(for: identity)?.action, verdict: plain, endpoint: endpoint, network: network,
                                           resolvers: resolvers ?? publicResolvers, issuingFakeIPs: issuing, fakeIPDestination: fakeIP,
                                           tailnetDestination: tailnet, ask: { asked.append($0); return yes })
        return (match, asked)
    }

    func testOnlyACurrentResolverOffTheLocalNetworkIsAsked() {
        for network in ["tcp", "udp"] {
            let result = ask(ep("43.144.202.158"), network: network)
            XCTAssertEqual(result.match, yes, network)
            XCTAssertEqual(result.asked, [RuleDirectAsk.Question(host: "", ip: "43.144.202.158", port: 53, network: network)])
        }
        XCTAssertEqual(ask(ep("2001:4860:4860::8888")).asked.first?.ip, "2001:4860:4860::8888")
        // A resolver on the local network is DNS9's: handed over without asking.
        XCTAssertNil(ask(ep("192.168.100.1")).match)
        XCTAssertEqual(ask(ep("192.168.100.1")).asked, [])
        // An address that is not a current resolver, another port, a name, the tailnet's, loopback and the fake range: never asked.
        for endpoint in [ep("43.144.202.159"), ep("43.144.202.158", 853), ep("43.144.202.158", 443), ep("100.100.100.100"), ep("127.0.0.1"),
                         .hostPort(host: .name("dns.example.com", nil), port: 53)] {
            XCTAssertEqual(ask(endpoint).asked, [], "\(endpoint)")
        }
        // Enhanced mode issuing fake IPs, a fake-IP destination (the provider's range check; the core also answers no for 198.18/15)
        // and a tailnet one: never asked.
        XCTAssertEqual(ask(ep("43.144.202.158"), issuing: true).asked, [])
        XCTAssertEqual(ask(ep("43.144.202.158"), fakeIP: true).asked, [])
        XCTAssertEqual(ask(ep("43.144.202.158"), tailnet: true).asked, [])
        XCTAssertEqual(ask(ep("43.144.202.158"), resolvers: SystemResolverSet()).asked, [])
        // The core's no is no.
        XCTAssertNil(RuleDirectAsk.dnsMatch(policy: nil, verdict: V(action: .core, handling: .core), endpoint: ep("43.144.202.158"),
                                            network: "udp", resolvers: publicResolvers, issuingFakeIPs: false, fakeIPDestination: false,
                                            tailnetDestination: false, ask: { _ in nil }))
    }

    /// A strict, 代理, 拦截 or 直连 app, an unverified one, and every state but active never reach the core's question.
    func testNoOtherPolicyOrStateEverCallsTheCore() {
        let states: [(String, RoutingState)] = [
            ("strict", RoutingState(policies: [policy(proxy, strict: true)], coreRunning: true)),
            ("proxy", RoutingState(policies: [policy(proxy)], coreRunning: true)),
            ("block", RoutingState(policies: [policy(.block)], coreRunning: true)),
            ("direct", RoutingState(policies: [policy(.direct)], coreRunning: true)),
            ("paused", RoutingState(paused: true, coreRunning: true)),
            ("core unavailable", RoutingState(coreRunning: false)),
        ]
        for network in ["tcp", "udp"] {
            for (name, state) in states {
                XCTAssertEqual(ask(ep("43.144.202.158"), network: network, state: state).asked, [], "\(name) \(network)")
            }
            // An identity too incomplete to rule a restrictive policy out is closed first.
            let unknown = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "")
            XCTAssertEqual(ask(ep("43.144.202.158"), network: network, state: RoutingState(policies: [policy(.block)], coreRunning: true),
                               identity: unknown).asked, [], "unverified \(network)")
        }
        // Control: 跟随默认, active.
        XCTAssertEqual(ask(ep("43.144.202.158")).asked.count, 1)
    }

    /// The table stays the guard: the yes lets the query through only for a 跟随默认 app with routing active, TCP and UDP alike.
    func testTheYesChangesTheVerdictOnlyForAnActiveFollowDefaultApp() {
        for (policyAction, strict) in [(nil, false), (.direct, false), (.block, false), (proxy, false), (proxy, true)] as [(AppPolicy.Action?, Bool)] {
            for routing in routings {
                for transport in transports {
                    let without = decide(policyAction, strict: strict, routing, transport, resolver: false)
                    let with = decide(policyAction, strict: strict, routing, transport, resolver: true)
                    if policyAction == nil, routing == .active {
                        XCTAssertEqual(with, systemDNS)
                    } else {
                        XCTAssertEqual(with, without, "\(String(describing: policyAction)) strict \(strict) \(routing) \(transport)")
                    }
                }
            }
        }
    }

    /// DNS4: a flow `DNSFlowOwner` holds is decided again with no resolver flag, so the core keeps it however the first query went.
    func testAHeldUDPDNSFlowIsNeverHandedOverOnALaterQuery() {
        let state = RoutingState(coreRunning: true)
        let first: UDPFlowOutcome<Int> = UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false,
                                                               tailnet: false, systemResolver: true, open: { _, _, _ in 1 })
        guard case let .other(verdict) = first else { return XCTFail("the first query is handed over") }
        XCTAssertEqual(verdict, systemDNS)
        let later: UDPFlowOutcome<Int> = UDPFlowDecider.decide(snapshot: state.snapshot, identity: app, hostname: nil, fakeIP: false,
                                                               tailnet: false, systemResolver: false, open: { _, _, _ in 1 })
        guard case .core = later else { return XCTFail("a later query on a flow in our hands goes to the core") }
    }

    // MARK: Queried-domain DNS routing (DNS9 / BP2 with remoteHostname)

    func testLocalSystemResolverOnlyBypassesWithoutAskingWhenNoExternalDomainIsAttached() {
        let lan = ep("192.168.100.1")
        let pub = ep("43.144.202.158")
        // No queried domain, IP literal, or local name: LAN resolver goes straight to the system (DNS9).
        XCTAssertTrue(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: nil, resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertTrue(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "", resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertTrue(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "192.168.100.1", resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertTrue(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "printer.local", resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertTrue(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "nas", resolvers: publicResolvers, issuingFakeIPs: false))
        // A real external queried domain must ask the core first so proxy-routed domains are not leaked.
        XCTAssertFalse(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "daily-cloudcode-pa.googleapis.com",
                                                          resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertFalse(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: "log.zijieapi.com",
                                                          resolvers: publicResolvers, issuingFakeIPs: false))
        // Off-local resolvers and enhanced mode never take the unconditional local shortcut.
        XCTAssertFalse(RuleDirectAsk.directLocalSystemDNS(endpoint: pub, hostname: nil, resolvers: publicResolvers, issuingFakeIPs: false))
        XCTAssertFalse(RuleDirectAsk.directLocalSystemDNS(endpoint: lan, hostname: nil, resolvers: publicResolvers, issuingFakeIPs: true))
    }

    func testDNSQuestionCarriesQueriedDomainForBothLocalAndOffLocalSystemResolvers() {
        let state = RoutingState(coreRunning: true)
        let plain = V(action: .core, handling: .core)
        for network in ["tcp", "udp"] {
            // Both LAN and off-local system resolvers ask the core with host = queried domain and ip = resolver IP.
            let qLAN = RuleDirectAsk.dnsQuestion(policy: nil, verdict: plain, endpoint: ep("192.168.100.1"), network: network,
                                                 hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                 issuingFakeIPs: false, fakeIPDestination: false, tailnetDestination: false)
            XCTAssertEqual(qLAN, RuleDirectAsk.Question(host: "daily-cloudcode-pa.googleapis.com", ip: "192.168.100.1",
                                                        port: 53, network: network), network)
            let qPub = RuleDirectAsk.dnsQuestion(policy: nil, verdict: plain, endpoint: ep("43.144.202.158"), network: network,
                                                 hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                 issuingFakeIPs: false, fakeIPDestination: false, tailnetDestination: false)
            XCTAssertEqual(qPub, RuleDirectAsk.Question(host: "daily-cloudcode-pa.googleapis.com", ip: "43.144.202.158",
                                                        port: 53, network: network), network)
            // When the core says no (proxy domain), dnsMatch returns nil so the flow enters the core.
            let denied = RuleDirectAsk.dnsMatch(policy: nil, verdict: plain, endpoint: ep("43.144.202.158"), network: network,
                                                hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                issuingFakeIPs: false, fakeIPDestination: false, tailnetDestination: false, ask: { _ in nil })
            XCTAssertNil(denied, network)
            // Strict / proxy / block / direct policies never ask the core even with a queried domain.
            for action in [proxy, .direct, .block] as [AppPolicy.Action] {
                XCTAssertNil(RuleDirectAsk.dnsQuestion(policy: action, verdict: plain, endpoint: ep("43.144.202.158"), network: network,
                                                       hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                       issuingFakeIPs: false, fakeIPDestination: false, tailnetDestination: false))
            }
            // Enhanced mode, fake IP, tailnet and non-system resolvers still never ask.
            XCTAssertNil(RuleDirectAsk.dnsQuestion(policy: nil, verdict: plain, endpoint: ep("43.144.202.158"), network: network,
                                                   hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                   issuingFakeIPs: true, fakeIPDestination: false, tailnetDestination: false))
            XCTAssertNil(RuleDirectAsk.dnsQuestion(policy: nil, verdict: plain, endpoint: ep("1.1.1.1"), network: network,
                                                   hostname: "daily-cloudcode-pa.googleapis.com", resolvers: publicResolvers,
                                                   issuingFakeIPs: false, fakeIPDestination: false, tailnetDestination: false))
        }
        // Snapshot guard: strict policy stays with the core.
        let strictState = RoutingState(policies: [policy(proxy, strict: true)], coreRunning: true)
        XCTAssertEqual(ask(ep("43.144.202.158"), network: "udp", state: strictState).asked, [])
        _ = state
    }
}
