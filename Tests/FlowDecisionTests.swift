import XCTest

/// The per-flow decision table of docs/specs/S2a-strict-enforcement.md, row by row. The only flows handed back to the
/// system (return false) are the extension's own, 直连 apps, and non-strict apps while paused or without a core.
final class FlowDecisionTests: XCTestCase {
    private typealias V = FlowDecision.Verdict
    private let routings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ routing: FlowDecision.Routing,
                        _ transport: FlowDecision.Transport = .tcp, own: Bool = false) -> V {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: own)
    }

    private let direct = V(action: .direct, handling: .direct)
    private let core = V(action: .core, handling: .core)

    // MARK: TCP

    func testOwnFlowsAreAlwaysDirect() {
        for policy in [nil, .direct, .block, .proxy(target: "HK")] as [AppPolicy.Action?] {
            for strict in [false, true] {
                for routing in routings {
                    for transport in [FlowDecision.Transport.tcp, .udp] {
                        XCTAssertEqual(decide(policy, strict: strict, routing, transport, own: true), direct)
                    }
                }
            }
        }
    }

    func testBlockedAppsAreClosedInEveryState() {
        for routing in routings {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(decide(.block, routing, transport), V(action: .close, handling: .rejected, reason: "blocked"))
            }
        }
    }

    func testDirectAppsSkipTheCoreInEveryState() {
        for routing in routings {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(decide(.direct, routing, transport), direct)
            }
        }
    }

    func testStrictProxyTCP() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(decide(proxy, strict: true, .active), V(action: .core, handling: .core, strictExit: true))
        XCTAssertEqual(decide(proxy, strict: true, .paused), V(action: .close, handling: .rejected, reason: "strict"))
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable), V(action: .close, handling: .failed, reason: "strict"))
    }

    /// The strict flag goes to the core exactly for the flows `FlowDecision` treats as strict core flows.
    func testCoreFlagsCarryStrictOnlyForStrictFlows() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(decide(proxy, strict: true, .active).coreFlags, FlowDecision.CoreFlowFlags.strict)
        XCTAssertEqual(FlowDecision.CoreFlowFlags.strict, 1, "bit 0 of the C API's flags")
        XCTAssertTrue(decide(proxy, strict: true, .active).strictExit)
        for policy in [proxy, nil] as [AppPolicy.Action?] {
            for routing in routings {
                XCTAssertEqual(decide(policy, strict: false, routing).coreFlags, 0, "a non-strict flow never carries the flag")
            }
        }
        // Strict flows that do not reach the core carry nothing (they are closed).
        XCTAssertEqual(decide(proxy, strict: true, .paused).coreFlags, 0)
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable).coreFlags, 0)
        XCTAssertEqual(decide(.direct, .active).coreFlags, 0)
        XCTAssertEqual(decide(.block, .active).coreFlags, 0)
        XCTAssertEqual(decide(proxy, strict: true, .active, own: true).coreFlags, 0)
    }

    func testNonStrictProxyAndNoPolicyTCP() {
        for policy in [.proxy(target: "HK"), nil] as [AppPolicy.Action?] {
            XCTAssertEqual(decide(policy, .active), core)
            XCTAssertEqual(decide(policy, .paused), V(action: .direct, handling: .direct, reason: "paused"))
            XCTAssertEqual(decide(policy, .coreUnavailable), V(action: .direct, handling: .direct, reason: "core-unavailable"))
        }
    }

    func testTCPIsNeverDirectForBlockedOrStrictApps() {
        for routing in routings {
            XCTAssertNotEqual(decide(.block, routing).action, .direct)
            XCTAssertNotEqual(decide(.proxy(target: "HK"), strict: true, routing).action, .direct)
        }
    }

    // MARK: UDP (U1)

    // UDP is decided for the whole flow exactly like TCP. Destinations are decided later, per datagram, by the core.

    func testUDPRowsAreTheTCPRows() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        for policy in [nil, .direct, .block, proxy] as [AppPolicy.Action?] {
            for strict in [false, true] {
                for routing in routings {
                    XCTAssertEqual(decide(policy, strict: strict, routing, .udp), decide(policy, strict: strict, routing, .tcp),
                                   "\(String(describing: policy)) strict=\(strict) \(routing)")
                }
            }
        }
    }

    func testStrictProxyUDPGoesToTheCoreWithTheStrictFlag() {
        let proxy = AppPolicy.Action.proxy(target: "HK")
        XCTAssertEqual(decide(proxy, strict: true, .active, .udp), V(action: .core, handling: .core, strictExit: true))
        XCTAssertEqual(decide(proxy, strict: true, .active, .udp).coreFlags, FlowDecision.CoreFlowFlags.strict)
        XCTAssertEqual(decide(proxy, strict: true, .paused, .udp), V(action: .close, handling: .rejected, reason: "strict"))
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable, .udp), V(action: .close, handling: .failed, reason: "strict"))
    }

    func testNonStrictUDPGoesToTheCoreWhileActiveNoMatterThePort() {
        // QUIC is no longer special-cased here: the core closes UDP/443 only when the destination's policy is a proxy.
        for policy in [.proxy(target: "HK"), nil] as [AppPolicy.Action?] {
            XCTAssertEqual(decide(policy, .active, .udp), core)
        }
    }

    func testPausedOrCoreDownUDPFromNonStrictAppsIsDirect() {
        for policy in [.proxy(target: "HK"), nil] as [AppPolicy.Action?] {
            XCTAssertEqual(decide(policy, .paused, .udp), V(action: .direct, handling: .direct, reason: "paused"))
            XCTAssertEqual(decide(policy, .coreUnavailable, .udp), V(action: .direct, handling: .direct, reason: "core-unavailable"))
        }
    }

    /// Whatever a rule or a node decides later, a UDP flow is handed back to the system only in the whole-flow cases.
    func testUDPIsNeverDirectForBlockedOrStrictApps() {
        for routing in routings {
            XCTAssertNotEqual(decide(.block, routing, .udp).action, .direct)
            XCTAssertNotEqual(decide(.proxy(target: "HK"), strict: true, routing, .udp).action, .direct)
        }
    }

    func testReasonsAreShortAndFreeOfUserData() {
        for reason in [FlowReason.blocked, FlowReason.strict, FlowReason.paused, FlowReason.coreUnavailable] {
            XCTAssertLessThan(reason.count, 20)
            XCTAssertNil(reason.rangeOfCharacter(from: CharacterSet.whitespaces))
        }
    }
}

final class AppPolicyIndexTests: XCTestCase {
    private let chrome = AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"),
                                   displayName: "Chrome", action: .proxy(target: "HK"), strict: true)
    private let curl = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block)

    func testBundlePolicyCoversHelpersByOuterBundleID() {
        let index = AppPolicyIndex([chrome, curl])
        let helper = CoreIdentity(
            executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            bundleIdentifier: "com.google.Chrome", signingIdentifier: "com.google.Chrome.helper")
        XCTAssertEqual(index.lookup(helper), chrome)
        XCTAssertNil(index.lookup(CoreIdentity(executablePath: "/Applications/Other.app/Contents/MacOS/Other",
                                               bundleIdentifier: "com.google.Chrome.canary", signingIdentifier: "x")))
    }

    func testExecutablePolicyMatchesTheExactPathOnly() {
        let index = AppPolicyIndex([chrome, curl])
        XCTAssertEqual(index.lookup(CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")), curl)
        for path in ["/usr/bin/curl2", "/usr/local/bin/curl", "/usr/bin/", "/usr/bin/curl/x"] {
            XCTAssertNil(index.lookup(CoreIdentity(executablePath: path, bundleIdentifier: nil, signingIdentifier: "com.apple.curl")), path)
        }
        XCTAssertNil(index.lookup(CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "com.apple.curl")))
    }

    func testBundlePolicyWinsOverExecutablePolicy() {
        let tool = AppPolicy(match: .executable(path: "/Applications/Foo.app/Contents/MacOS/Foo"), displayName: "Foo exe", action: .direct)
        let app = AppPolicy(match: .bundle(identifier: "com.foo", path: "/Applications/Foo.app"), displayName: "Foo", action: .block)
        let index = AppPolicyIndex([tool, app])
        let id = CoreIdentity(executablePath: "/Applications/Foo.app/Contents/MacOS/Foo", bundleIdentifier: "com.foo", signingIdentifier: "com.foo")
        XCTAssertEqual(index.lookup(id), app)
    }

    func testStateDecidesFromTheLookedUpPolicy() {
        let state = RoutingState(policies: [chrome, curl], coreRunning: true)
        let chromeID = CoreIdentity(executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                    bundleIdentifier: "com.google.Chrome", signingIdentifier: "com.google.Chrome")
        let curlID = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")
        let other = CoreIdentity(executablePath: "/usr/bin/ssh", bundleIdentifier: nil, signingIdentifier: "com.apple.ssh")

        XCTAssertEqual(state.decide(identity: chromeID, transport: .tcp, ownProcess: false).action, .core)
        XCTAssertEqual(state.decide(identity: curlID, transport: .tcp, ownProcess: false).action, .close)
        XCTAssertEqual(state.decide(identity: other, transport: .tcp, ownProcess: false).action, .core)

        state.setPaused(true)
        XCTAssertEqual(state.decide(identity: chromeID, transport: .tcp, ownProcess: false).action, .close, "strict stays closed")
        XCTAssertEqual(state.decide(identity: curlID, transport: .tcp, ownProcess: false).action, .close, "blocked stays closed")
        XCTAssertEqual(state.decide(identity: other, transport: .tcp, ownProcess: false).action, .direct)

        state.setPaused(false)
        state.setCoreRunning(false)
        XCTAssertEqual(state.decide(identity: chromeID, transport: .tcp, ownProcess: false).action, .close)
        XCTAssertEqual(state.decide(identity: other, transport: .tcp, ownProcess: false).action, .direct)
        // The core refusing one flow while running: decided as unavailable for that flow only.
        state.setCoreRunning(true)
        XCTAssertEqual(state.decide(identity: chromeID, transport: .tcp, ownProcess: false, routing: .coreUnavailable).handling, .failed)
        XCTAssertEqual(state.decide(identity: other, transport: .tcp, ownProcess: false, routing: .coreUnavailable).action, .direct)
    }
}

final class CoreIdentityTests: XCTestCase {
    func testAppHelperUsesBasenamePathAndBundleID() {
        let id = CoreIdentity(
            executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome.helper")
        XCTAssertEqual(id.process, "Google Chrome Helper")
        XCTAssertTrue(id.processPath.hasPrefix("/Applications/Google Chrome.app/"))
        XCTAssertEqual(id.user, "com.google.Chrome")
    }

    func testCommandLineToolFallsBackToSigningIdentifier() {
        let id = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")
        XCTAssertEqual(id.process, "curl")
        XCTAssertEqual(id.processPath, "/usr/bin/curl")
        XCTAssertEqual(id.user, "com.apple.curl")
    }

    func testUnknownPathUsesSigningIdentifierAsProcess() {
        let id = CoreIdentity(executablePath: nil, bundleIdentifier: "", signingIdentifier: "com.example.tool")
        XCTAssertEqual(id.process, "com.example.tool")
        XCTAssertEqual(id.processPath, "")
        XCTAssertEqual(id.user, "com.example.tool")
    }
}

final class CoreStartSettingsTests: XCTestCase {
    private func config(_ overrides: [String: Any] = [:]) -> [String: Any] {
        var base: [String: Any] = [
            CoreConfigurationKey.shareLinks: "trojan://pw@example.com:443#a",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.controllerPort: 19191,
            CoreConfigurationKey.controllerSecret: "s3cret",
        ]
        base.merge(overrides) { $1 }
        return base
    }

    func testReadsContractKeys() throws {
        let settings = try CoreStartSettings(providerConfiguration: config())
        XCTAssertEqual(settings.rules, "MATCH,DIRECT")
        XCTAssertEqual(settings.controllerPort, 19191)
        XCTAssertEqual(settings.controllerSecret, "s3cret")
        XCTAssertTrue(settings.shareLinks.hasPrefix("trojan://"))
    }

    func testDefaultsPortAndRules() throws {
        var c = config()
        c[CoreConfigurationKey.controllerPort] = nil
        c[CoreConfigurationKey.rules] = nil
        let settings = try CoreStartSettings(providerConfiguration: c)
        XCTAssertEqual(settings.controllerPort, CoreDefaults.controllerPort)
        XCTAssertEqual(settings.rules, "")
    }

    func testMissingShareLinksFailsStart() {
        for value in [nil, "", "  \n\t"] as [String?] {
            var c = config()
            c[CoreConfigurationKey.shareLinks] = value
            XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: c)) {
                XCTAssertEqual($0 as? CoreStartSettings.Failure, .missingShareLinks)
            }
        }
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: nil))
    }

    func testMissingSecretFailsStart() {
        var c = config()
        c[CoreConfigurationKey.controllerSecret] = ""
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: c)) {
            XCTAssertEqual($0 as? CoreStartSettings.Failure, .missingSecret)
        }
    }

    func testInvalidPortFailsStart() {
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: config([CoreConfigurationKey.controllerPort: 70000])))
    }

    func testNeverPrintsShareLinks() throws {
        let settings = try CoreStartSettings(providerConfiguration: config())
        for text in ["\(settings)", String(reflecting: settings)] {
            XCTAssertFalse(text.contains("trojan://"))
            XCTAssertFalse(text.contains("s3cret"))
        }
    }
}

/// A flow whose identity is too incomplete to rule out a restrictive policy is closed, not treated as "no policy".
final class UnidentifiedFlowTests: XCTestCase {
    private let blockedTool = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block)
    private let strictTool = AppPolicy(match: .executable(path: "/usr/bin/ssh"), displayName: "ssh", action: .proxy(target: "HK"), strict: true)
    private let looseTool = AppPolicy(match: .executable(path: "/usr/bin/git"), displayName: "git", action: .proxy(target: "HK"))
    private let directTool = AppPolicy(match: .executable(path: "/usr/bin/nc"), displayName: "nc", action: .direct)
    private let blockedApp = AppPolicy(match: .bundle(identifier: "com.blocked", path: "/B.app"), displayName: "B", action: .block)
    private let strictApp = AppPolicy(match: .bundle(identifier: "com.strict", path: "/S.app"), displayName: "S", action: .proxy(target: "HK"), strict: true)

    /// Signing identifier present, no executable path (a CLI tool that sent UDP and exited).
    private let noPath = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "com.apple.sometool")
    /// Path present, neither bundle id nor signing id.
    private let noBundleID = CoreIdentity(executablePath: "/opt/x/tool", bundleIdentifier: nil, signingIdentifier: "")
    private let complete = CoreIdentity(executablePath: "/opt/x/tool", bundleIdentifier: nil, signingIdentifier: "com.x.tool")

    private let unidentified = FlowDecision.Verdict(action: .close, handling: .rejected, reason: "unidentified")

    private func verdict(_ state: RoutingState, _ identity: CoreIdentity?, _ transport: FlowDecision.Transport, port: UInt16? = 53) -> FlowDecision.Verdict {
        state.decide(identity: identity, transport: transport, ownProcess: false)
    }

    func testResolveDistinguishesConfirmedNoPolicyFromInsufficientIdentity() {
        let withExec = AppPolicyIndex([blockedTool])
        XCTAssertEqual(withExec.resolve(noPath), .unidentified)
        XCTAssertEqual(withExec.resolve(complete), .none)
        XCTAssertEqual(withExec.resolve(noBundleID), .none, "bundle identity is irrelevant without a restrictive bundle policy")
        XCTAssertEqual(AppPolicyIndex([strictTool]).resolve(noPath), .unidentified)

        let withBundle = AppPolicyIndex([blockedApp])
        XCTAssertEqual(withBundle.resolve(noBundleID), .unidentified)
        XCTAssertEqual(withBundle.resolve(noPath), .none, "a signing id is there to compare, and the path is irrelevant")
        XCTAssertEqual(AppPolicyIndex([strictApp]).resolve(noBundleID), .unidentified)

        XCTAssertEqual(withExec.resolve(nil), .unidentified)
        XCTAssertEqual(AppPolicyIndex([]).resolve(nil), .none)
        // A positive match always wins, however incomplete the rest of the identity.
        let known = CoreIdentity(executablePath: nil, bundleIdentifier: "com.blocked", signingIdentifier: "com.blocked")
        XCTAssertEqual(AppPolicyIndex([blockedTool, blockedApp]).resolve(known), .policy(blockedApp))
    }

    func testOnlyRestrictivePoliciesMakeAMissingIdentityMatter() {
        for policies in [[], [looseTool], [directTool], [looseTool, directTool]] as [[AppPolicy]] {
            XCTAssertEqual(AppPolicyIndex(policies).resolve(noPath), .none)
            XCTAssertEqual(AppPolicyIndex(policies).resolve(noBundleID), .none)
        }
    }

    func testUnresolvedIdentityIsClosedForTCPAndUDPInEveryState() {
        for policies in [[blockedTool], [strictTool], [blockedApp, looseTool]] as [[AppPolicy]] {
            let identity = policies.contains(blockedApp) ? noBundleID : noPath
            for (paused, coreRunning) in [(false, true), (true, true), (false, false)] {
                let state = RoutingState(policies: policies, paused: paused, coreRunning: coreRunning)
                XCTAssertEqual(verdict(state, identity, .tcp), unidentified, "tcp paused=\(paused) core=\(coreRunning)")
                XCTAssertEqual(verdict(state, identity, .udp), unidentified, "udp paused=\(paused) core=\(coreRunning)")
                XCTAssertEqual(verdict(state, identity, .udp), unidentified)
            }
        }
    }

    func testUnresolvedIdentityBehavesAsBeforeWithoutRestrictivePolicies() {
        let state = RoutingState(policies: [looseTool, directTool], coreRunning: true)
        XCTAssertEqual(verdict(state, noPath, .tcp).action, .core)
        XCTAssertEqual(verdict(state, noPath, .udp).action, .core)
        state.setPaused(true)
        XCTAssertEqual(verdict(state, noPath, .tcp).action, .direct)
        // Same for a completely known identity with no policy, next to restrictive policies.
        let strict = RoutingState(policies: [blockedTool], paused: true, coreRunning: true)
        XCTAssertEqual(verdict(strict, complete, .tcp).action, .direct)
        strict.setPaused(false)
        XCTAssertEqual(verdict(strict, complete, .tcp).action, .core)
        XCTAssertEqual(verdict(strict, complete, .udp).action, .core)
    }

    func testOwnFlowsAreNeverUnidentified() {
        let state = RoutingState(policies: [blockedTool], coreRunning: true)
        XCTAssertEqual(state.decide(identity: nil, transport: .udp, ownProcess: true).action, .direct)
        XCTAssertEqual(state.decide(identity: nil, transport: .tcp, ownProcess: true).action, .direct)
    }

    func testPureDecisionClosesUnverifiedFlowsWithoutPolicy() {
        for routing in [FlowDecision.Routing.active, .paused, .coreUnavailable] {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(FlowDecision.decide(policy: nil, strict: false, routing: routing, transport: transport,
                                                   ownProcess: false, identityUnverified: true), unidentified)
            }
        }
    }
}

final class FlowRecordReasonTests: XCTestCase {
    func testReasonRoundTripsAndOlderLogsDecodeWithoutIt() throws {
        var record = FlowRecord(timestamp: Date(timeIntervalSince1970: 0), proto: "tcp", signingIdentifier: "com.a")
        record.handling = .rejected
        record.reason = FlowReason.strict
        let line = try JSONEncoder.flowLog.encode(record)
        XCTAssertEqual(try JSONDecoder.flowLog.decode(FlowRecord.self, from: line).reason, "strict")

        let old = Data(#"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","proto":"tcp","signingIdentifier":"com.a","timestamp":"1970-01-01T00:00:00Z","handling":"core"}"#.utf8)
        let decoded = try JSONDecoder.flowLog.decode(FlowRecord.self, from: old)
        XCTAssertNil(decoded.reason)
        XCTAssertEqual(decoded.handling, .core)
    }
}
