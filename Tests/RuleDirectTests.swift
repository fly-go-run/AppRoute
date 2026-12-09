import Network
import XCTest

/// BP1, BP2 (docs/specs/BP1-rule-direct-tcp-to-the-system.md, BP2-ip-decided-direct-to-the-system.md): a 跟随默认 app's TCP flow (with its
/// hostname, or by address alone) and its DNS to a system resolver off the local network, that the core says the rules send DIRECT, go
/// back to the system; every other policy, state and destination class is decided as before, whatever the core
/// would answer, and the core is never asked about them.
final class RuleDirectTests: XCTestCase {
    private typealias V = FlowDecision.Verdict
    private let ruleDirect = V(action: .direct, handling: .direct, reason: FlowReason.ruleDirect)
    private let routings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]
    private let transports: [FlowDecision.Transport] = [.tcp, .udp]
    private let proxy = AppPolicy.Action.proxy(target: "HK")

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ routing: FlowDecision.Routing = .active,
                        _ transport: FlowDecision.Transport = .tcp, yes: Bool = true, hostname: String? = "a.example.com",
                        missing: Bool = false, unverified: Bool = false, fakeIP: Bool = false, tailnet: Bool = false,
                        protected: Bool = false, tailscaleOnly: Bool = false, own: Bool = false, local: Bool = false,
                        captive: Bool = false) -> V {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: own,
                            identityUnverified: unverified, targetMissing: missing, hostname: hostname, captiveAssistant: captive,
                            fakeIPDestination: fakeIP, tailnetDestination: tailnet, protectedClient: protected,
                            localNetwork: local, tailscaleOnly: tailscaleOnly, ruleDirect: yes)
    }

    // MARK: FlowDecision rows

    func testFollowDefaultActiveTCPWithAYesGoesBackToTheSystem() {
        XCTAssertEqual(decide(nil), ruleDirect)
        XCTAssertEqual(FlowReason.ruleDirect, "rule-direct")
        // Without the core's yes it is a core flow, as before.
        XCTAssertEqual(decide(nil, yes: false), V(action: .core, handling: .core))
    }

    /// Every other policy, state and destination class decides exactly as without the input.
    func testEverythingButAnActiveFollowDefaultTCPFlowIsDecidedAsBefore() {
        let policies: [(AppPolicy.Action?, Bool)] = [(nil, false), (.direct, false), (.block, false), (proxy, false), (proxy, true)]
        let flagSets: [Set<String>] = [[], ["missing"], ["unverified"], ["fake"], ["tailnet"], ["protected"], ["tailscaleOnly"], ["own"],
                                       ["local"], ["captive"]]
        for (policy, strict) in policies {
            for routing in routings {
                for transport in transports {
                    for flags in flagSets {
                        func run(_ yes: Bool, hostname: String? = "a.example.com") -> V {
                            decide(policy, strict: strict, routing, transport, yes: yes, hostname: hostname,
                                   missing: flags.contains("missing"), unverified: flags.contains("unverified"),
                                   fakeIP: flags.contains("fake"), tailnet: flags.contains("tailnet"),
                                   protected: flags.contains("protected"), tailscaleOnly: flags.contains("tailscaleOnly"),
                                   own: flags.contains("own"), local: flags.contains("local"), captive: flags.contains("captive"))
                        }
                        let plain = run(false)
                        // The one place the input counts: a 跟随默认 app's TCP flow with routing active that is a plain core flow.
                        if policy == nil, routing == .active, transport == .tcp, flags.isSubset(of: ["missing"]) {
                            XCTAssertEqual(run(true), ruleDirect)
                        } else {
                            XCTAssertEqual(run(true), plain, "\(String(describing: policy)) strict \(strict) \(routing) \(transport) \(flags)")
                        }
                    }
                }
            }
        }
    }

    func testALocalNameKeepsItsOwnReason() {
        for name in ["printer.local", "nas"] {
            XCTAssertEqual(decide(nil, hostname: name), V(action: .direct, handling: .direct, reason: FlowReason.localName), name)
        }
    }

    func testPausedAndCoreUnavailableKeepTheirReasonsForAYes() {
        XCTAssertEqual(decide(nil, .paused), V(action: .direct, handling: .direct, reason: FlowReason.paused))
        XCTAssertEqual(decide(nil, .coreUnavailable), V(action: .direct, handling: .direct, reason: FlowReason.coreUnavailable))
    }

    func testTheSnapshotPassesTheAnswerOn() {
        let snapshot = RoutingState.Snapshot(index: AppPolicyIndex([]), paused: false, coreRunning: true)
        let identity = CoreIdentity(executablePath: "/Applications/Free.app/Contents/MacOS/Free", bundleIdentifier: "com.example.free",
                                    signingIdentifier: "com.example.free")
        XCTAssertEqual(snapshot.decide(identity: identity, transport: .tcp, ownProcess: false, hostname: "a.example.com", ruleDirect: true), ruleDirect)
        XCTAssertEqual(snapshot.decide(identity: identity, transport: .tcp, ownProcess: false, hostname: "a.example.com"),
                       V(action: .core, handling: .core))
    }

    // MARK: Who the core is asked about

    private let core = V(action: .core, handling: .core)

    private func question(policy: AppPolicy.Action? = nil, verdict: V? = nil, hostname: String? = "a.example.com",
                          address: String? = "203.0.113.7", endpoint: String? = "203.0.113.7", port: UInt16 = 443,
                          fakeIP: Bool = false, tailnet: Bool = false) -> RuleDirectAsk.Question? {
        RuleDirectAsk.question(policy: policy, verdict: verdict ?? core, hostname: hostname, systemAddress: address,
                               endpointAddress: endpoint, port: port, fakeIPDestination: fakeIP, tailnetDestination: tailnet)
    }

    func testTheCoreIsAskedForAHostnameFlowOfAFollowDefaultApp() {
        XCTAssertEqual(question(), RuleDirectAsk.Question(host: "a.example.com", ip: "203.0.113.7", port: 443, network: "tcp"))
        // The endpoint was a name too: no address, the core decides what that allows.
        XCTAssertEqual(question(address: nil, endpoint: nil)?.ip, "")
    }

    /// BP2: a flow without a hostname (or whose hostname is itself an address) is asked by the endpoint's address.
    func testTheCoreIsAskedByAddressForAFlowWithoutAHostname() {
        let byAddress = RuleDirectAsk.Question(host: "", ip: "203.0.113.7", port: 443, network: "tcp")
        XCTAssertEqual(question(hostname: nil, address: nil), byAddress)
        XCTAssertEqual(question(hostname: "", address: nil), byAddress)
        XCTAssertEqual(question(hostname: "203.0.113.7"), byAddress)
        XCTAssertEqual(question(hostname: "2001:db8::1", address: "2001:db8::1", endpoint: "2001:db8::1")?.host, "")
        // A name endpoint with no hostname has no address to ask by.
        XCTAssertNil(question(hostname: nil, address: nil, endpoint: nil))
    }

    func testTheCoreIsNeverAskedForTheExcludedClasses() {
        for hostname in ["a.example.com", nil] as [String?] {
            XCTAssertNil(question(hostname: hostname, port: 53), "DNS")
            XCTAssertNil(question(hostname: hostname, fakeIP: true), "fake IP")
            XCTAssertNil(question(hostname: hostname, tailnet: true), "tailnet")
            // Another policy: 代理 (strict or not), 直连, 拦截.
            for policy in [proxy, .direct, .block] as [AppPolicy.Action] {
                XCTAssertNil(question(policy: policy, hostname: hostname), "\(policy)")
            }
        }
    }

    /// Only a bare core verdict is asked about: strict, 禁止联网, closed, paused, unavailable, 仅 Tailscale and every other direct verdict are not.
    func testTheCoreIsNeverAskedWhenTheVerdictIsAnythingButAPlainCoreFlow() {
        let verdicts: [V] = [
            V(action: .core, handling: .core, strictExit: true),
            V(action: .core, handling: .core, directExit: true),
            V(action: .direct, handling: .direct),
            V(action: .direct, handling: .direct, reason: FlowReason.paused),
            V(action: .direct, handling: .direct, reason: FlowReason.coreUnavailable),
            V(action: .direct, handling: .direct, reason: FlowReason.tailscaleOnly),
            V(action: .direct, handling: .direct, reason: FlowReason.localNetwork),
            V(action: .direct, handling: .direct, reason: FlowReason.localName),
            V(action: .close, handling: .rejected, reason: FlowReason.blocked),
            V(action: .close, handling: .rejected, reason: FlowReason.unidentified),
            V(action: .close, handling: .rejected, reason: FlowReason.strict),
            V(action: .close, handling: .failed, reason: FlowReason.coreUnavailable),
        ]
        for verdict in verdicts {
            XCTAssertNil(question(verdict: verdict), "\(verdict)")
            XCTAssertNil(question(verdict: verdict, hostname: nil, address: nil), "by address \(verdict)")
        }
    }

    /// The path the provider takes, over the real decision table: the core is asked exactly when the answer can change the verdict.
    func testTheCoreIsAskedOnlyWhereAYesCouldChangeTheVerdict() {
        let policies: [(AppPolicy.Action?, Bool)] = [(nil, false), (.direct, false), (.block, false), (proxy, false), (proxy, true)]
        for (policy, strict) in policies {
            for routing in routings {
                for flags in [[], ["fake"], ["tailnet"], ["unverified"], ["local"]] as [Set<String>] {
                    for hostname in ["a.example.com", nil] as [String?] {
                        func verdict(_ yes: Bool) -> V {
                            decide(policy, strict: strict, routing, .tcp, yes: yes, hostname: hostname, unverified: flags.contains("unverified"),
                                   fakeIP: flags.contains("fake"), tailnet: flags.contains("tailnet"), local: flags.contains("local"))
                        }
                        let asked = question(policy: policy, verdict: verdict(false), hostname: hostname, fakeIP: flags.contains("fake"),
                                             tailnet: flags.contains("tailnet")) != nil
                        // A yes changes the verdict exactly where the core is asked.
                        XCTAssertEqual(asked, verdict(true) != verdict(false),
                                       "\(String(describing: policy)) strict \(strict) \(routing) \(flags) \(hostname ?? "-")")
                    }
                }
            }
        }
    }

    func testTheCoreAnswerDecodesToleranty() throws {
        let json = #"{"rule":"GeoSite","payload":"cn","chain":["节点选择","DIRECT"],"mode":"global","extra":1}"#
        let match = try JSONDecoder().decode(CoreDirectMatch.self, from: Data(json.utf8))
        XCTAssertEqual(match, CoreDirectMatch(rule: "GeoSite", payload: "cn", chain: ["节点选择", "DIRECT"], mode: "global"))
        XCTAssertEqual(try JSONDecoder().decode(CoreDirectMatch.self, from: Data("{}".utf8)), CoreDirectMatch())
    }
}
