import XCTest

private let alphaPolicy = AppPolicy(match: .bundle(identifier: "com.alpha", path: "/Applications/Alpha.app"), displayName: "Alpha",
                                    action: .proxy(target: "HK"))
private let alphaID = CoreIdentity(executablePath: "/Applications/Alpha.app/Contents/MacOS/Alpha", bundleIdentifier: "com.alpha",
                                   signingIdentifier: "com.alpha")
private let betaID = CoreIdentity(executablePath: "/Applications/Beta.app/Contents/MacOS/Beta", bundleIdentifier: "com.beta",
                                  signingIdentifier: "com.beta")
private let plainID = CoreIdentity(executablePath: "/usr/bin/ssh", bundleIdentifier: nil, signingIdentifier: "com.apple.ssh")

private func policy(_ action: AppPolicy.Action, id: String = "com.alpha", strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
}

private let allRoutings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]

// MARK: 1. missing targets

final class MissingTargetTests: XCTestCase {
    private let missing = FlowDecision.Verdict(action: .close, handling: .rejected, reason: "missing-target")

    func testMissingTargetIsClosedForTCPAndUDPInEveryState() {
        for strict in [false, true] {
            for routing in allRoutings {
                for transport in [FlowDecision.Transport.tcp, .udp] {
                    XCTAssertEqual(FlowDecision.decide(policy: .proxy(target: "HK"), strict: strict, routing: routing, transport: transport,
                                                       ownProcess: false, targetMissing: true),
                                   missing, "strict=\(strict) \(routing) \(transport)")
                }
            }
        }
    }

    func testStateClosesOnlyStrictPoliciesWhoseTargetIsMissing() {
        let other = policy(.proxy(target: "US"), id: "com.beta")
        let direct = policy(.direct, id: "com.gamma")
        let gammaID = CoreIdentity(executablePath: nil, bundleIdentifier: "com.gamma", signingIdentifier: "com.gamma")
        for (paused, coreRunning) in [(false, true), (true, true), (false, false)] {
            let state = RoutingState(policies: [policy(.proxy(target: "HK"), strict: true), other, direct], paused: paused, coreRunning: coreRunning,
                                     missingTargets: ["HK"])
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(state.decide(identity: alphaID, transport: transport, ownProcess: false), missing)
                XCTAssertNotEqual(state.decide(identity: betaID, transport: transport, ownProcess: false).reason, "missing-target")
            }
            // A 直连 policy never names a target; the missing set cannot touch it.
            XCTAssertEqual(state.decide(identity: gammaID, transport: .tcp, ownProcess: false).action, .direct)
        }
    }

    /// R1: a non-strict app whose target is gone is not closed. While the core runs its flow goes to the core, whose rule for the
    /// app falls back to 自动选择 and then DIRECT; paused or without a core it is direct like any non-strict app.
    func testNonStrictPolicyWhoseTargetIsMissingFollowsTheFallbackOrder() {
        for transport in [FlowDecision.Transport.tcp, .udp] {
            let active = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["HK"])
            XCTAssertEqual(active.decide(identity: alphaID, transport: transport, ownProcess: false),
                           FlowDecision.Verdict(action: .core, handling: .core), "\(transport)")
            for (paused, coreRunning) in [(true, true), (false, false)] {
                let state = RoutingState(policies: [policy(.proxy(target: "HK"))], paused: paused, coreRunning: coreRunning, missingTargets: ["HK"])
                let verdict = state.decide(identity: alphaID, transport: transport, ownProcess: false)
                XCTAssertEqual(verdict.action, .direct)
                XCTAssertNotEqual(verdict.reason, "missing-target")
            }
        }
    }

    /// The same information as data for the problem report (ST1): which apps lost their target and whether they are blocked.
    func testTargetGoneListsThePoliciesAndWhetherTheyAreBlocked() {
        let loose = policy(.proxy(target: "HK"), id: "com.loose")
        let strict = policy(.proxy(target: "HK"), id: "com.strict", strict: true)
        let fine = policy(.proxy(target: "US"), id: "com.fine")
        let direct = policy(.direct, id: "com.direct")
        let state = RoutingState(policies: [loose, strict, fine, direct], coreRunning: true, missingTargets: ["HK"])
        XCTAssertEqual(state.snapshot.targetGone, [TargetGone(policy: loose, target: "HK"), TargetGone(policy: strict, target: "HK")])
        XCTAssertEqual(state.snapshot.targetGone.map(\.blocksTraffic), [false, true])
        state.setMissingTargets([])
        XCTAssertEqual(state.snapshot.targetGone, [])
    }

    func testMissingSetIsReplacedNotAccumulated() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"), strict: true)], coreRunning: true, missingTargets: ["HK"])
        XCTAssertEqual(state.decide(identity: alphaID, transport: .tcp, ownProcess: false), missing)
        state.setMissingTargets([])
        XCTAssertEqual(state.decide(identity: alphaID, transport: .tcp, ownProcess: false).action, .core)
    }

    /// An incomplete identity (no executable path) cannot rule out a strict executable policy, whatever its target; a non-strict
    /// policy whose target is gone is not restrictive (R1: it falls back instead of closing).
    func testOnlyAStrictExecutablePolicyIsRestrictiveForIncompleteIdentities() {
        let strictTool = AppPolicy(match: .executable(path: "/usr/bin/git"), displayName: "git", action: .proxy(target: "HK"), strict: true)
        let tool = AppPolicy(match: .executable(path: "/usr/bin/git"), displayName: "git", action: .proxy(target: "HK"))
        let noPath = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "com.apple.git")
        let unidentified = FlowDecision.Verdict(action: .close, handling: .rejected, reason: "unidentified")
        for routing in [(false, true), (true, true), (false, false)] {
            let state = RoutingState(policies: [strictTool], paused: routing.0, coreRunning: routing.1, missingTargets: ["HK"])
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(state.decide(identity: noPath, transport: transport, ownProcess: false), unidentified,
                               "\(transport) paused=\(routing.0) core=\(routing.1)")
            }
        }
        let loose = RoutingState(policies: [tool], coreRunning: true, missingTargets: ["HK"])
        XCTAssertEqual(loose.decide(identity: noPath, transport: .tcp, ownProcess: false).action, .core)
        loose.setMissingTargets([])
        XCTAssertEqual(loose.decide(identity: noPath, transport: .tcp, ownProcess: false).action, .core)
    }

    func testOnlyAStrictBundlePolicyIsRestrictiveForIdentitiesWithoutABundleId() {
        let strict = policy(.proxy(target: "HK"), strict: true)
        let loose = policy(.proxy(target: "HK"))
        let noBundle = CoreIdentity(executablePath: "/opt/x/tool", bundleIdentifier: nil, signingIdentifier: "")
        XCTAssertEqual(RoutingState(policies: [strict], coreRunning: true, missingTargets: ["HK"])
            .decide(identity: noBundle, transport: .tcp, ownProcess: false).reason, "unidentified")
        XCTAssertEqual(RoutingState(policies: [loose], coreRunning: true, missingTargets: ["HK"])
            .decide(identity: noBundle, transport: .tcp, ownProcess: false).action, .core)
    }

    func testOwnProcessIsNeverClosedByMissingTarget() {
        XCTAssertEqual(FlowDecision.decide(policy: .proxy(target: "HK"), strict: true, routing: .active, transport: .tcp,
                                           ownProcess: true, targetMissing: true).action, .direct)
    }
}

// MARK: 2. policy change reaches live flows

private final class FakeFlow: LiveFlowHandle, @unchecked Sendable {
    private let lock = NSLock()
    private var kinds: [FlowCloseKind] = []
    func terminate(_ kind: FlowCloseKind) { lock.lock(); kinds.append(kind); lock.unlock() }
    var terminated: [FlowCloseKind] { lock.lock(); defer { lock.unlock() }; return kinds }
}

final class PolicyChangeTests: XCTestCase {
    private func state(_ policies: [AppPolicy], paused: Bool = false, missing: [String] = []) -> RoutingState {
        RoutingState(policies: policies, paused: paused, coreRunning: true, missingTargets: missing)
    }

    /// The kind a live flow of `identity` would be ended with when `from` becomes `to`.
    private func change(_ identity: CoreIdentity = alphaID, from: RoutingState, to apply: (RoutingState) -> Void) -> FlowCloseKind? {
        let old = from.snapshot
        apply(from)
        return PolicyChange.closeKind(for: identity, from: old, to: from.snapshot)
    }

    func testBecomingBlockedClosesWithRefused() {
        XCTAssertEqual(change(from: state([policy(.proxy(target: "HK"))])) { $0.setPolicies([policy(.block)]) }, .refused)
        XCTAssertEqual(change(from: state([])) { $0.setPolicies([policy(.block)]) }, .refused, "跟随默认 → 禁止联网")
        XCTAssertEqual(change(from: state([policy(.direct)])) { $0.setPolicies([policy(.block)]) }, .refused)
    }

    func testTargetGoingMissingClosesAStrictAppWithRefused() {
        let from = state([policy(.proxy(target: "HK"), strict: true)])
        XCTAssertEqual(change(from: from) { $0.update(missingTargets: ["HK"]) }, .refused)
        // Already missing before: nothing new to close.
        let already = state([policy(.proxy(target: "HK"), strict: true)], missing: ["HK"])
        XCTAssertNil(change(from: already) { $0.update(missingTargets: ["HK"]) })
        // A target that came back does not close anything.
        XCTAssertNil(change(from: already) { $0.update(missingTargets: []) })
    }

    /// R1: a non-strict app keeps its live flows when its target goes missing (new flows fall back in the core).
    func testTargetGoingMissingLeavesANonStrictAppAlone() {
        XCTAssertNil(change(from: state([policy(.proxy(target: "HK"))])) { $0.update(missingTargets: ["HK"]) })
    }

    func testChangingTheProxyTargetResetsTheFlow() {
        XCTAssertEqual(change(from: state([policy(.proxy(target: "HK"))])) { $0.setPolicies([policy(.proxy(target: "US"))]) }, .aborted)
        XCTAssertEqual(change(from: state([policy(.proxy(target: "HK"), strict: true)])) { $0.setPolicies([policy(.proxy(target: "US"), strict: true)]) }, .aborted)
    }

    func testChangesThatLeaveTheFlowAllowedKeepIt() {
        let proxy = [policy(.proxy(target: "HK"))]
        XCTAssertNil(change(from: state(proxy)) { $0.setPolicies(proxy) }, "same policies")
        XCTAssertNil(change(from: state(proxy)) { $0.setPolicies([policy(.proxy(target: "HK"), strict: true)]) }, "strict while the core runs")
        XCTAssertNil(change(from: state(proxy)) { $0.setPolicies([policy(.direct)]) }, "→ 直连 leaves the live flow")
        XCTAssertNil(change(from: state([])) { $0.setPolicies(proxy) }, "跟随默认 → 代理")
        XCTAssertNil(change(from: state([policy(.block)])) { $0.setPolicies(proxy) }, "nothing live was open for a blocked app")
        // A node list update that leaves every target in place.
        XCTAssertNil(change(from: state(proxy)) { $0.update(missingTargets: []) })
    }

    func testPauseAndResumeNeverClose() {
        for policies in [[policy(.proxy(target: "HK"))], [policy(.proxy(target: "HK"), strict: true)], [policy(.block)], []] {
            let from = state(policies)
            let before = from.snapshot
            from.setPaused(true)
            XCTAssertNil(PolicyChange.closeKind(for: alphaID, from: before, to: from.snapshot), "pause")
            let paused = from.snapshot
            from.setPaused(false)
            XCTAssertNil(PolicyChange.closeKind(for: alphaID, from: paused, to: from.snapshot), "resume")
        }
    }

    func testStrictTurnedOnWhilePausedClosesBecauseNewFlowsWouldBeClosed() {
        let from = state([policy(.proxy(target: "HK"))], paused: true)
        XCTAssertEqual(change(from: from) { $0.setPolicies([policy(.proxy(target: "HK"), strict: true)]) }, .refused)
    }

    func testOtherAppsAreNotAffected() {
        let from = state([policy(.proxy(target: "HK")), policy(.proxy(target: "US"), id: "com.beta")])
        let old = from.snapshot
        from.setPolicies([policy(.block), policy(.proxy(target: "US"), id: "com.beta")])
        XCTAssertEqual(PolicyChange.closeKind(for: alphaID, from: old, to: from.snapshot), .refused)
        XCTAssertNil(PolicyChange.closeKind(for: betaID, from: old, to: from.snapshot))
        XCTAssertNil(PolicyChange.closeKind(for: plainID, from: old, to: from.snapshot))
    }

    // MARK: registry

    func testRegistryEndsOnlyTheChangedAppsFlowsAndRecordsThem() {
        let registry = LiveFlowRegistry()
        let a1 = FakeFlow(), a2 = FakeFlow(), b = FakeFlow()
        let ids = [UUID(), UUID(), UUID()]
        registry.register(token: 1, flowID: ids[0], identity: alphaID, handle: a1)
        registry.register(token: 2, flowID: ids[1], identity: alphaID, handle: a2)
        registry.register(token: 3, flowID: ids[2], identity: betaID, handle: b)
        XCTAssertEqual(registry.count, 3)

        let s = state([policy(.proxy(target: "HK")), policy(.proxy(target: "US"), id: "com.beta")])
        let old = s.snapshot
        s.setPolicies([policy(.block), policy(.proxy(target: "US"), id: "com.beta")])
        let killed = registry.terminateChanged(from: old, to: s.snapshot)
        XCTAssertEqual(Set(killed.map(\.flowID)), [ids[0], ids[1]])
        XCTAssertEqual(killed.map(\.kind), [.refused, .refused])
        XCTAssertEqual(a1.terminated, [.refused])
        XCTAssertEqual(a2.terminated, [.refused])
        XCTAssertEqual(b.terminated, [])
        XCTAssertEqual(registry.count, 1, "ended flows are forgotten")
        // A second pass finds nothing left to end.
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot), [])
        XCTAssertEqual(a1.terminated.count, 1)
    }

    func testRegistryEndsOneFlowByTokenAndForgetsFinishedOnes() {
        let registry = LiveFlowRegistry()
        let a = FakeFlow(), b = FakeFlow()
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: a)
        registry.register(token: 2, flowID: UUID(), identity: alphaID, handle: b)
        registry.terminate(token: 1, kind: .hostUnreachable)
        XCTAssertEqual(a.terminated, [.hostUnreachable])
        XCTAssertEqual(b.terminated, [])
        registry.remove(token: 2)
        registry.terminate(token: 2, kind: .hostUnreachable)
        registry.terminate(token: 99, kind: .hostUnreachable)
        XCTAssertEqual(b.terminated, [], "a flow that already finished is not ended again")
    }

    func testRegistryOnlyOneIdentityAndRemoveOnFinish() {
        let registry = LiveFlowRegistry()
        let a = FakeFlow(), b = FakeFlow()
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: a)
        registry.register(token: 2, flowID: UUID(), identity: betaID, handle: b)
        let s = RoutingState(policies: [], coreRunning: true)
        let old = s.snapshot
        s.setPolicies([policy(.block), policy(.block, id: "com.beta")])
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot, only: betaID).count, 1)
        XCTAssertEqual(a.terminated, [])
        XCTAssertEqual(b.terminated, [.refused])
        registry.remove(token: 1)
        XCTAssertEqual(registry.count, 0)
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot), [], "a finished flow is not ended")
        XCTAssertEqual(a.terminated, [])
        registry.remove(token: 99)   // unknown token: no effect
    }

    func testRegistryPauseDoesNotEndFlows() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow)
        let s = state([policy(.proxy(target: "HK"), strict: true)])
        let old = s.snapshot
        s.setPaused(true)
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot), [])
        XCTAssertEqual(flow.terminated, [])
        XCTAssertEqual(registry.count, 1)
    }

    /// A strict app's live flow, routing paused (strict closes new flows already), then a stricter restriction arrives:
    /// the old and new decisions both "close", but the restriction differs, so the live flow must end.
    func testStrictLiveFlowIsEndedByARestrictionAddedWhilePaused() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        let s = state([policy(.proxy(target: "HK"), strict: true)])
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow)

        let beforePause = s.snapshot
        s.setPaused(true)
        XCTAssertEqual(registry.terminateChanged(from: beforePause, to: s.snapshot), [], "pausing alone ends nothing")
        let paused = s.snapshot
        s.setPolicies([policy(.block)])
        XCTAssertEqual(registry.terminateChanged(from: paused, to: s.snapshot).map(\.kind), [.refused], "→ 禁止联网 while paused")
        XCTAssertEqual(flow.terminated, [.refused])
    }

    func testStrictLiveFlowIsEndedWhenItsTargetGoesMissingWhilePaused() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        let s = state([policy(.proxy(target: "HK"), strict: true)], paused: true)
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow)
        let old = s.snapshot
        s.update(missingTargets: ["HK"])
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot).count, 1)
        XCTAssertEqual(flow.terminated, [.refused])
        // The same missing target reported again is not a new restriction.
        let again = state([policy(.proxy(target: "HK"), strict: true)], paused: true, missing: ["HK"])
        let before = again.snapshot
        again.update(missingTargets: ["HK"])
        XCTAssertNil(PolicyChange.closeKind(for: alphaID, from: before, to: again.snapshot))
    }

    // MARK: registration race

    /// The flow was decided under S0; a policy change landed before it registered. Registering must end it before
    /// the caller starts the pump.
    func testFlowRegisteredAfterAPolicyChangeIsEndedBeforeItStarts() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        let s = state([policy(.proxy(target: "HK"))])
        let decidedUnder = s.snapshot
        s.setPolicies([policy(.block)])   // lands between the decision and the registration
        let killed = registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow,
                                       decidedUnder: decidedUnder, current: { s.snapshot })
        XCTAssertEqual(killed.map(\.kind), [.refused])
        XCTAssertEqual(flow.terminated, [.refused], "terminated at registration, before `start`")
        XCTAssertEqual(registry.count, 0)
    }

    func testFlowRegisteredUnderTheCurrentPolicyIsKept() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        let s = state([policy(.proxy(target: "HK"))])
        XCTAssertEqual(registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow,
                                         decidedUnder: s.snapshot, current: { s.snapshot }), [])
        // Only the policy state counts: a pause between decision and registration does not end it.
        let decidedUnder = s.snapshot
        s.setPaused(true)
        XCTAssertEqual(registry.register(token: 2, flowID: UUID(), identity: alphaID, handle: flow,
                                         decidedUnder: decidedUnder, current: { s.snapshot }), [])
        XCTAssertEqual(flow.terminated, [])
        XCTAssertEqual(registry.count, 2)
    }

    func testChangeAfterTheRegistrationCheckFindsTheFlowInTheRegistry() {
        let registry = LiveFlowRegistry()
        let flow = FakeFlow()
        let s = state([policy(.proxy(target: "HK"))])
        let decidedUnder = s.snapshot
        // The state is read inside `register`, after the entry exists: a change landing after that read is
        // delivered to `terminateChanged` and finds the flow.
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow, decidedUnder: decidedUnder, current: { s.snapshot })
        let old = s.snapshot
        s.setPolicies([policy(.block)])
        XCTAssertEqual(registry.terminateChanged(from: old, to: s.snapshot).count, 1)
        XCTAssertEqual(flow.terminated, [.refused])
    }

    func testGenerationAdvancesOnPolicyAndMissingChangesOnly() {
        let s = RoutingState(coreRunning: true)
        let g0 = s.snapshot.generation
        s.setPaused(true)
        s.setCoreRunning(false)
        XCTAssertEqual(s.snapshot.generation, g0)
        s.setPolicies([])
        XCTAssertEqual(s.snapshot.generation, g0 &+ 1)
        s.setMissingTargets(["x"])
        XCTAssertEqual(s.snapshot.generation, g0 &+ 2)
    }
}

// MARK: 3. local names and the captive assistant

final class LocalNameTests: XCTestCase {
    private let captive = CoreIdentity(executablePath: "/System/Library/CoreServices/Captive Network Assistant.app/Contents/MacOS/Captive Network Assistant",
                                       bundleIdentifier: "com.apple.CaptiveNetworkAssistant", signingIdentifier: "com.apple.CaptiveNetworkAssistant")

    func testLocalNameMatching() {
        for name in ["printer.local", "MacBook-Pro.LOCAL", "a.b.local", "nas", "router", "printer.local.", "local", "localhost",
                     "nas.home.arpa", "Router.HOME.ARPA.", "a.b.home.arpa", "svc.service.arpa", "SVC.Service.Arpa.", "ipv4only.arpa", "IPV4ONLY.ARPA."] {
            XCTAssertTrue(LocalName.matches(name), name)
        }
        for name in ["example.com", "local.example.com", "a.localhost", "home.arpa", "service.arpa", "example.home.arpa.com", "example.arpa", "xipv4only.arpa", "10.0.0.1", "fe80::1", "::1", "[::1]", "fe80::1%en0", "", ".", nil] as [String?] {
            XCTAssertFalse(LocalName.matches(name), name ?? "nil")
        }
    }

    func testNonStrictAppsGoDirectToLocalNames() {
        let direct = FlowDecision.Verdict(action: .direct, handling: .direct, reason: "local-name")
        for action in [nil, .proxy(target: "HK")] as [AppPolicy.Action?] {
            for routing in [FlowDecision.Routing.active] {
                for host in ["printer.local", "nas"] {
                    for (transport, port) in [(FlowDecision.Transport.tcp, nil), (.udp, 443), (.udp, 53)] as [(FlowDecision.Transport, UInt16?)] {
                        XCTAssertEqual(FlowDecision.decide(policy: action, strict: false, routing: routing, transport: transport,
                                                           ownProcess: false, hostname: host), direct)
                    }
                }
            }
        }
        // A normal name is routed as before.
        XCTAssertEqual(FlowDecision.decide(policy: nil, strict: false, routing: .active, transport: .tcp, ownProcess: false,
                                           hostname: "example.com").action, .core)
        XCTAssertEqual(FlowDecision.decide(policy: nil, strict: false, routing: .active, transport: .tcp, ownProcess: false).action, .core)
    }

    func testStrictAndBlockedAppsAreUnaffectedByLocalNames() {
        for routing in allRoutings {
            let strict = FlowDecision.decide(policy: .proxy(target: "HK"), strict: true, routing: routing, transport: .tcp,
                                             ownProcess: false, hostname: "printer.local")
            let strictPlain = FlowDecision.decide(policy: .proxy(target: "HK"), strict: true, routing: routing, transport: .tcp,
                                                  ownProcess: false, hostname: "example.com")
            XCTAssertEqual(strict, strictPlain, "strict \(routing)")
            XCTAssertNotEqual(strict.action, .direct)
            let blocked = FlowDecision.decide(policy: .block, strict: false, routing: routing, transport: .tcp,
                                              ownProcess: false, hostname: "nas")
            XCTAssertEqual(blocked.action, .close)
            // Missing target wins over a local name.
            XCTAssertEqual(FlowDecision.decide(policy: .proxy(target: "HK"), strict: false, routing: routing, transport: .tcp,
                                               ownProcess: false, targetMissing: true, hostname: "nas").reason, "missing-target")
        }
    }

    func testCaptiveAssistantIsAlwaysDirectUnlessItHasARestrictivePolicy() {
        XCTAssertTrue(captive.isCaptiveAssistant)
        let direct = FlowDecision.Verdict(action: .direct, handling: .direct, reason: "captive-assistant")
        for coreRunning in [true, false] {
            for paused in [true, false] {
                let none = RoutingState(policies: [], paused: paused, coreRunning: coreRunning)
                XCTAssertEqual(none.decide(identity: captive, transport: .tcp, ownProcess: false), direct)
                XCTAssertEqual(none.decide(identity: captive, transport: .udp, ownProcess: false), direct)
                // A restrictive policy on any other app does not make the assistant "unidentified".
                let restrictive = RoutingState(policies: [policy(.block, id: "com.beta")], paused: paused, coreRunning: coreRunning)
                XCTAssertEqual(restrictive.decide(identity: captive, transport: .tcp, ownProcess: false), direct)
            }
        }
        // Strict / 禁止联网 are never sent to the system, even for the assistant.
        let strict = RoutingState(policies: [policy(.proxy(target: "HK"), id: "com.apple.CaptiveNetworkAssistant", strict: true)], coreRunning: true)
        XCTAssertEqual(strict.decide(identity: captive, transport: .tcp, ownProcess: false).action, .core)
        let blocked = RoutingState(policies: [policy(.block, id: "com.apple.CaptiveNetworkAssistant")], coreRunning: true)
        XCTAssertEqual(blocked.decide(identity: captive, transport: .tcp, ownProcess: false).action, .close)
    }

    func testAnImpostorWithTheAssistantsBundleIdButAnotherPathIsNotTheAssistant() {
        let impostor = CoreIdentity(executablePath: "/tmp/evil/tool", bundleIdentifier: "com.apple.CaptiveNetworkAssistant",
                                    signingIdentifier: "com.apple.CaptiveNetworkAssistant")
        XCTAssertFalse(impostor.isCaptiveAssistant)
        // No resolvable path: the signing identifier is all there is.
        XCTAssertTrue(CoreIdentity(executablePath: nil, bundleIdentifier: nil,
                                   signingIdentifier: "com.apple.CaptiveNetworkAssistant").isCaptiveAssistant)
        XCTAssertFalse(alphaID.isCaptiveAssistant)
    }
}

// MARK: 4. applyNodes / queryStatus

final class NodeMessageTests: XCTestCase {
    private struct Leaky: LocalizedError {
        var errorDescription: String? { "parse vless://uuid@secret-host.example.com:443?pbk=KEY#名字 failed" }
    }

    private func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }

    private func process(_ message: ProviderMessage, _ state: RoutingState,
                         updateNodes: (String) throws -> [String] = { _ in [] },
                         coreStatus: () -> CoreStatusReport? = { nil },
                         changed: @escaping (RoutingState.Snapshot, RoutingState.Snapshot) -> Void = { _, _ in }) -> ProviderReply {
        ProviderMessageHandler.process(data(message), state: state, reload: { _ in XCTFail("no reload"); return [] },
                                       updateNodes: updateNodes, coreStatus: coreStatus, policyChanged: changed)
    }

    func testApplyNodesPassesTheLinksAndReplacesTheMissingTargets() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["old"])
        nonisolated(unsafe) var received: String?
        let reply = process(.applyNodes(shareLinks: "trojan://x@h:1#a"), state, updateNodes: { received = $0; return ["HK"] })
        XCTAssertEqual(received, "trojan://x@h:1#a")
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.missingTargets, ["HK"])
        XCTAssertEqual(state.snapshot.missingTargets, ["HK"], "replaced, not merged")
        XCTAssertEqual(reply.status?.missingTargets, ["HK"])
    }

    func testApplyNodesReportsTheChangeSoLiveFlowsCanBeClosed() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"), strict: true)], coreRunning: true)
        let registry = LiveFlowRegistry()
        let flow = FakeFlowForNodes()
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow)
        _ = process(.applyNodes(shareLinks: "x"), state, updateNodes: { _ in ["HK"] }, changed: { old, new in
            registry.terminateChanged(from: old, to: new)
        })
        XCTAssertEqual(flow.kinds, [.refused], "the node the strict app's policy named is gone")
        XCTAssertEqual(registry.count, 0)
    }

    /// R1: a non-strict app keeps its live flows when its node goes (new flows fall back in the core).
    func testApplyNodesLeavesANonStrictAppsLiveFlowsWhenItsNodeGoes() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true)
        let registry = LiveFlowRegistry()
        let flow = FakeFlowForNodes()
        registry.register(token: 1, flowID: UUID(), identity: alphaID, handle: flow)
        _ = process(.applyNodes(shareLinks: "x"), state, updateNodes: { _ in ["HK"] }, changed: { old, new in
            registry.terminateChanged(from: old, to: new)
        })
        XCTAssertEqual(flow.kinds, [])
        XCTAssertEqual(registry.count, 1)
    }

    func testFailedNodeUpdateKeepsStateAndLeaksNothing() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["old"])
        let generation = state.snapshot.generation
        nonisolated(unsafe) var changes = 0
        let reply = process(.applyNodes(shareLinks: "vless://uuid@secret-host.example.com:443"), state,
                            updateNodes: { _ in throw Leaky() }, changed: { _, _ in changes += 1 })
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "节点未能更新")
        XCTAssertEqual(changes, 0)
        XCTAssertEqual(state.snapshot.missingTargets, ["old"])
        XCTAssertEqual(state.snapshot.generation, generation)
        let sent = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        for text in [reply.error ?? "", sent] {
            for secret in ["vless", "secret-host", "uuid", "pbk", "KEY", "名字"] { XCTAssertFalse(text.contains(secret), secret) }
        }
    }

    func testApplyNodesWithoutACoreIsRefusedWithoutCallingIt() {
        let state = RoutingState(coreRunning: false)
        let reply = process(.applyNodes(shareLinks: "x"), state, updateNodes: { _ in XCTFail("no core"); return [] })
        XCTAssertFalse(reply.ok)
        XCTAssertNotNil(reply.error)
    }

    func testUnsupportedCoreCallIsAnOrdinaryRedactedFailure() {
        let state = RoutingState(coreRunning: true)
        let reply = ProviderMessageHandler.process(data(.applyNodes(shareLinks: "x")), state: state, reload: { _ in [] })
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "节点未能更新")
    }

    // MARK: applyConfiguration

    private func processConfiguration(_ state: RoutingState, policies: [AppPolicy] = [], rules: String = "MATCH,DIRECT",
                                      apply: (String, String, String) throws -> CoreApplyResult,
                                      changed: @escaping (RoutingState.Snapshot, RoutingState.Snapshot) -> Void = { _, _ in }) -> ProviderReply {
        let message = ProviderMessage.applyConfiguration(shareLinks: "links", rules: rules, profile: "{\"version\":1}", appPolicies: policies)
        return ProviderMessageHandler.process(data(message), state: state, reload: { _ in XCTFail("no reload"); return [] },
                                              updateNodes: { _ in XCTFail("no nodes"); return [] }, apply: apply,
                                              groupIssues: { XCTFail("the apply result is used"); return [] }, policyChanged: changed)
    }

    func testApplyConfigurationMessageRoundTrips() throws {
        let message = ProviderMessage.applyConfiguration(shareLinks: "vless://a", rules: "MATCH,DIRECT", profile: "{\"version\":1}",
                                                         appPolicies: [policy(.block)])
        let decoded = try JSONDecoder().decode(ProviderMessage.self, from: data(message))
        guard case let .applyConfiguration(links, rules, profile, policies, _, _) = decoded else { return XCTFail("wrong case") }
        XCTAssertEqual(links, "vless://a")
        XCTAssertEqual(rules, "MATCH,DIRECT")
        XCTAssertEqual(profile, "{\"version\":1}")
        XCTAssertEqual(policies, [policy(.block)])
        // The app's builder encodes the profile the way it is stored, and "" for none.
        let built = try ProviderExchange.configurationRequest(shareLinks: "l", rules: "r", profile: DefaultProfile.make().profile, policies: [], mode: .rule)
        guard case let .applyConfiguration(_, _, builtProfile, _, _, _) = try JSONDecoder().decode(ProviderMessage.self, from: built)
        else { return XCTFail("wrong case") }
        XCTAssertEqual(RoutingProfileCoding.decode(builtProfile), DefaultProfile.make().profile)
        guard case let .applyConfiguration(_, _, none, _, _, _) = try JSONDecoder().decode(
            ProviderMessage.self, from: try ProviderExchange.configurationRequest(shareLinks: "l", rules: "r", profile: nil, policies: [], mode: .rule))
        else { return XCTFail("wrong case") }
        XCTAssertEqual(none, "")
    }

    func testApplyConfigurationAppliesInOneCallAndTakesPoliciesAndResult() {
        let state = RoutingState(coreRunning: true, missingTargets: ["old"])
        nonisolated(unsafe) var received: (String, String, String)?
        let strict = policy(.proxy(target: "HK"), strict: true)
        let reply = processConfiguration(state, policies: [strict], apply: { links, rules, profile in
            received = (links, rules, profile)
            return CoreApplyResult(missingTargets: ["HK"], groupIssues: ["台湾节点"])
        })
        XCTAssertEqual(received?.0, "links")
        XCTAssertEqual(received?.1, RoutingRules.compose(policies: [strict], userRules: "MATCH,DIRECT"), "the app policies go in front of the rules")
        XCTAssertEqual(received?.2, "{\"version\":1}")
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.missingTargets, ["HK"])
        XCTAssertEqual(state.snapshot.missingTargets, ["HK"], "replaced, not merged")
        XCTAssertEqual(state.snapshot.index.policies, [strict])
        XCTAssertEqual(reply.status?.groupIssues, ["台湾节点"])
    }

    func testFailedApplyConfigurationKeepsPoliciesAndStateAndLeaksNothing() {
        let old = policy(.proxy(target: "HK"))
        let state = RoutingState(policies: [old], coreRunning: true, missingTargets: ["old"])
        let generation = state.snapshot.generation
        let reply = processConfiguration(state, policies: [policy(.block)], apply: { _, _, _ in throw Leaky() })
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "配置未能应用")
        XCTAssertEqual(state.snapshot.index.policies, [old], "the policies follow the core: a refused apply changes nothing")
        XCTAssertEqual(state.snapshot.missingTargets, ["old"])
        XCTAssertEqual(state.snapshot.generation, generation)
        let sent = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        for secret in ["vless", "secret-host", "uuid", "pbk", "KEY", "名字"] { XCTAssertFalse(sent.contains(secret), secret) }
    }

    func testApplyConfigurationWhileTheCoreStartsWaitsAndKeepsTheProfile() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let strict = policy(.proxy(target: "HK"), strict: true)
        let reply = processConfiguration(state, policies: [strict], apply: { _, _, _ in XCTFail("no core call while starting"); return CoreApplyResult() })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(state.snapshot.index.policies, [strict], "enforced by the extension at once")
        let pending = state.takePending()
        XCTAssertEqual(pending.shareLinks, "links")
        XCTAssertEqual(pending.profile, "{\"version\":1}")
        XCTAssertEqual(pending.policies, [strict])
        XCTAssertEqual(pending.userRules, "MATCH,DIRECT")
    }

    func testApplyConfigurationWithoutACoreStillTakesTheEnforcedPolicies() {
        let state = RoutingState(coreRunning: false)
        let block = policy(.block)
        let reply = processConfiguration(state, policies: [block], apply: { _, _, _ in XCTFail("no core"); return CoreApplyResult() })
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.status?.coreRunning, false, "the app asks for a restart")
        XCTAssertEqual(state.snapshot.index.policies, [block])
    }

    func testQueryStatusReportsTheRuntimeState() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], paused: true, coreRunning: true, missingTargets: ["B", "A"])
        let reply = process(.queryStatus, state, coreStatus: { CoreStatusReport(running: true) })
        XCTAssertTrue(reply.ok)
        XCTAssertNil(reply.error)
        XCTAssertEqual(reply.status, ExtensionRuntimeStatus(coreRunning: true, paused: true, coreError: nil, missingTargets: ["A", "B"], coreStarting: false))
        XCTAssertEqual(reply.missingTargets, ["A", "B"])
    }

    func testStatusNeverClaimsMoreThanIsTrue() {
        // The extension thinks the core runs, the core says it does not.
        let state = RoutingState(coreRunning: true)
        let down = process(.queryStatus, state, coreStatus: { CoreStatusReport(running: false, error: "start: vless://uuid@secret-host:443 bad") })
        XCTAssertEqual(down.status?.coreRunning, false)
        XCTAssertEqual(down.status?.coreError, "内核未能启动")
        XCTAssertFalse(String(decoding: ProviderMessageHandler.encode(down), as: UTF8.self).contains("secret-host"))
        // The core cannot be asked (nil): the extension's own flag is used.
        XCTAssertEqual(process(.queryStatus, RoutingState(coreRunning: true), coreStatus: { nil }).status?.coreRunning, true)
        XCTAssertEqual(process(.queryStatus, RoutingState(coreRunning: false), coreStatus: { nil }).status?.coreRunning, false)
        // The extension knows why the core is down.
        let failed = RoutingState(coreRunning: false)
        failed.setCoreError("内核配置无效")
        XCTAssertEqual(process(.queryStatus, failed).status?.coreError, "内核配置无效")
        // A running core has no error to show.
        XCTAssertNil(process(.queryStatus, state, coreStatus: { CoreStatusReport(running: true, error: "old") }).status?.coreError)
        // A rule-line error is reduced to its line number.
        XCTAssertEqual(process(.queryStatus, RoutingState(coreRunning: false),
                               coreStatus: { CoreStatusReport(running: false, error: "rule on line 4 is invalid") }).status?.coreError, "第 4 行规则无效")
    }

    func testEveryReplyCarriesTheStatus() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true)
        let reload: (String) throws -> [String] = { _ in ["HK"] }
        func send(_ message: ProviderMessage) -> ProviderReply {
            ProviderMessageHandler.process(data(message), state: state, reload: reload, updateNodes: { _ in [] })
        }
        let routing = send(.applyRouting(appPolicies: [policy(.proxy(target: "HK"))], rules: ""))
        XCTAssertEqual(routing.status?.missingTargets, ["HK"], "status is read after the message was applied")
        XCTAssertEqual(send(.setRoutingPaused(true)).status?.paused, true)
        XCTAssertEqual(send(.applyNodes(shareLinks: "x")).status?.missingTargets, [])
        XCTAssertNotNil(send(.queryStatus).status)
        let garbage = ProviderMessageHandler.process(Data("garbage".utf8), state: state, reload: { _ in [] })
        XCTAssertFalse(garbage.ok)
        XCTAssertNotNil(garbage.status)
        let decoded = try? JSONDecoder().decode(ProviderReply.self, from: ProviderMessageHandler.encode(routing))
        XCTAssertEqual(decoded?.status, routing.status)
    }

    func testReloadReplacesMissingTargetsAndReportsTheChange() {
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["gone"])
        nonisolated(unsafe) var seen: (RoutingState.Snapshot, RoutingState.Snapshot)?
        let reply = ProviderMessageHandler.process(data(.applyRouting(appPolicies: [policy(.proxy(target: "US"))], rules: "")), state: state,
                                                   reload: { _ in ["US"] }, policyChanged: { seen = ($0, $1) })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(state.snapshot.missingTargets, ["US"])
        XCTAssertEqual(seen?.0.missingTargets, ["gone"])
        XCTAssertEqual(seen?.1.missingTargets, ["US"])
        XCTAssertEqual(seen?.1.index.policies.map(\.action), [.proxy(target: "US")])
    }

    func testFailedReloadChangesNothing() {
        struct Boom: Error {}
        let state = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["gone"])
        nonisolated(unsafe) var changes = 0
        let reply = ProviderMessageHandler.process(data(.applyRouting(appPolicies: [policy(.block)], rules: "")), state: state,
                                                   reload: { _ in throw Boom() }, policyChanged: { _, _ in changes += 1 })
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(changes, 0)
        XCTAssertEqual(state.snapshot.missingTargets, ["gone"])
    }

    func testCoreDownApplyRoutingStillReportsThePolicyChange() {
        let state = RoutingState(policies: [], coreRunning: false)
        nonisolated(unsafe) var changes = 0
        _ = ProviderMessageHandler.process(data(.applyRouting(appPolicies: [policy(.block)], rules: "")), state: state, reload: { _ in [] },
                                           policyChanged: { _, _ in changes += 1 })
        XCTAssertEqual(changes, 1)
    }

    func testPauseNeverReportsAPolicyChange() {
        let state = RoutingState(coreRunning: true)
        nonisolated(unsafe) var changes = 0
        _ = ProviderMessageHandler.process(data(.setRoutingPaused(true)), state: state, reload: { _ in [] }, policyChanged: { _, _ in changes += 1 })
        XCTAssertEqual(changes, 0)
    }

    /// Messages share one serial queue: a slow node update is applied before the rule reload that follows it, and
    /// the status query behind them sees both.
    func testNodeUpdatesAndReloadsApplyInArrivalOrder() {
        final class Log: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [String] = []
            func add(_ item: String) { lock.lock(); items.append(item); lock.unlock() }
            var all: [String] { lock.lock(); defer { lock.unlock() }; return items }
        }
        let log = Log()
        let queue = DispatchQueue(label: "test.nodes")
        let state = RoutingState(coreRunning: true)
        let processor = ProviderMessageProcessor(
            executor: { work in queue.async(execute: work) }, state: state,
            reload: { _ in log.add("reload"); return ["B"] },
            updateNodes: { _ in Thread.sleep(forTimeInterval: 0.15); log.add("nodes"); return ["A"] })
        let done = expectation(description: "replies")
        done.expectedFulfillmentCount = 3
        nonisolated(unsafe) var statusReply: ProviderReply?
        processor.handle(data(.applyNodes(shareLinks: "x"))) { _ in done.fulfill() }
        processor.handle(data(.applyRouting(appPolicies: [], rules: ""))) { _ in done.fulfill() }
        processor.handle(data(.queryStatus)) { statusReply = $0; done.fulfill() }
        wait(for: [done], timeout: 5)
        XCTAssertEqual(log.all, ["nodes", "reload"])
        XCTAssertEqual(statusReply?.status?.missingTargets, ["B"])
    }

    func testCoreStatusReportDecoding() throws {
        func decode(_ json: String) throws -> CoreStatusReport { try JSONDecoder().decode(CoreStatusReport.self, from: Data(json.utf8)) }
        XCTAssertEqual(try decode(#"{"running":true}"#), CoreStatusReport(running: true))
        XCTAssertEqual(try decode(#"{"running":false,"error":"boom"}"#), CoreStatusReport(running: false, error: "boom"))
        XCTAssertEqual(try decode(#"{"running":false,"lastError":"boom"}"#), CoreStatusReport(running: false, error: "boom"))
        XCTAssertEqual(try decode(#"{"running":false,"error":""}"#), CoreStatusReport(running: false))
    }
}

private final class FakeFlowForNodes: LiveFlowHandle, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [FlowCloseKind] = []
    func terminate(_ kind: FlowCloseKind) { lock.lock(); recorded.append(kind); lock.unlock() }
    var kinds: [FlowCloseKind] { lock.lock(); defer { lock.unlock() }; return recorded }
}

// MARK: 5. close codes

final class FlowCloseCodeTests: XCTestCase {
    func testRefusedStyleForPolicyCloses() {
        XCTAssertEqual(FlowCloseCode.kind(handling: .rejected, reason: FlowReason.blocked), .refused)
        XCTAssertEqual(FlowCloseCode.kind(handling: .rejected, reason: FlowReason.unidentified), .refused)
        XCTAssertEqual(FlowCloseCode.kind(handling: .rejected, reason: FlowReason.missingTarget), .refused)
        XCTAssertEqual(FlowCloseCode.kind(handling: .rejected, reason: FlowReason.strict), .refused, "strict while paused / UDP: a policy close")
        XCTAssertEqual(FlowCloseCode.kind(handling: .rejected, reason: nil), .refused, "QUIC")
    }

    func testStrictAppsWithoutACoreAreHostUnreachable() {
        XCTAssertEqual(FlowCloseCode.kind(handling: .failed, reason: FlowReason.strict), .hostUnreachable)
    }

    func testOtherFailuresAreAborted() {
        XCTAssertEqual(FlowCloseCode.kind(handling: .failed, reason: nil), .aborted)
        XCTAssertEqual(FlowCloseCode.kind(handling: .failed, reason: "no destination"), .aborted)
    }

    func testMappingFromRealVerdicts() {
        func kind(_ policy: AppPolicy.Action?, strict: Bool = false, routing: FlowDecision.Routing, transport: FlowDecision.Transport = .tcp,
                  missing: Bool = false, port: UInt16? = nil) -> FlowCloseKind? {
            let verdict = FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport,
                                              ownProcess: false, targetMissing: missing)
            return verdict.action == .close ? FlowCloseCode.kind(for: verdict) : nil
        }
        for routing in allRoutings {
            XCTAssertEqual(kind(.block, routing: routing), .refused)
            XCTAssertEqual(kind(.proxy(target: "HK"), routing: routing, missing: true), .refused)
        }
        XCTAssertEqual(kind(.proxy(target: "HK"), strict: true, routing: .coreUnavailable), .hostUnreachable)
        XCTAssertEqual(kind(.proxy(target: "HK"), strict: true, routing: .paused), .refused)
        XCTAssertEqual(kind(.proxy(target: "HK"), strict: true, routing: .paused, transport: .udp), .refused)
        XCTAssertEqual(kind(.proxy(target: "HK"), strict: true, routing: .coreUnavailable, transport: .udp), .hostUnreachable)
        XCTAssertNil(kind(.proxy(target: "HK"), strict: true, routing: .active, transport: .udp), "strict UDP goes to the core")
    }
}

// MARK: 6. log format

final class FlowUpdateReasonTests: XCTestCase {
    func testPolicyChangedUpdateRoundTripsThroughTheFlowLog() throws {
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(timeIntervalSince1970: 1_700_000_000), rule: nil, rulePayload: nil, chain: nil,
                                uploadBytes: nil, downloadBytes: nil, closedAt: Date(timeIntervalSince1970: 1_700_000_000), reason: FlowReason.policyChanged)
        let data = try JSONEncoder.flowLog.encode(update)
        guard case let .update(decoded) = try JSONDecoder.flowLog.decode(FlowLogLine.self, from: data) else { return XCTFail("not an update") }
        XCTAssertEqual(decoded.reason, "policy-changed")
        // Older lines have no reason.
        let old = Data(#"{"kind":"update","flowID":"E621E1F8-C36C-495A-93FC-0C247A3E6E5F","timestamp":"2023-11-14T22:13:20Z"}"#.utf8)
        guard case let .update(legacy) = try JSONDecoder.flowLog.decode(FlowLogLine.self, from: old) else { return XCTFail("not an update") }
        XCTAssertNil(legacy.reason)
    }
}
