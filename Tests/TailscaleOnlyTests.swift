import XCTest

/// 仅 Tailscale (TS5) and the inbound forwards (TS4): the profile shape, the per-flow table, the messages that carry the mode, and the
/// settings sheet's input rules.
final class TailscaleOnlyTests: XCTestCase {
    private func profile(only: Bool = false, keep: Bool = false, forwards: [RoutingProfile.Tailscale.Forward] = [], enabled: Bool = true) -> String {
        RoutingProfileCoding.encode(RoutingProfile(tailscale: .init(enabled: enabled, hostname: "approute", only: only, keepWhenOff: keep, forwards: forwards)))
    }

    // MARK: profile

    func testProfileRoundTripAndAbsentFields() throws {
        let forward = RoutingProfile.Tailscale.Forward(port: 7656, target: "127.0.0.1:7656", allow: ["tag:relay"])
        let json = profile(only: true, keep: true, forwards: [forward])
        let decoded = try XCTUnwrap(RoutingProfileCoding.decode(json)?.tailscale)
        XCTAssertEqual(decoded, .init(enabled: true, hostname: "approute", only: true, keepWhenOff: true, forwards: [forward]))
        // A profile saved before the fields reads as off and none, and writes back without them (byte-identical to what it was).
        let older = try XCTUnwrap(RoutingProfileCoding.decode(profile())?.tailscale)
        XCTAssertFalse(older.only); XCTAssertFalse(older.keepWhenOff); XCTAssertTrue(older.forwards.isEmpty)
        let plain = profile()
        XCTAssertFalse(plain.contains("only")); XCTAssertFalse(plain.contains("forwards")); XCTAssertFalse(plain.contains("keepWhenOff"))
        // The core's strict parser knows these names.
        XCTAssertTrue(json.contains("\"only\"")); XCTAssertTrue(json.contains("\"forwards\"")); XCTAssertTrue(json.contains("\"keepWhenOff\""))
    }

    func testTheModeNeedsTheNodeOn() {
        XCTAssertTrue(TailscaleSwitch.isOnly(profile: profile(only: true)))
        XCTAssertFalse(TailscaleSwitch.isOnly(profile: profile(only: true, enabled: false)))
        XCTAssertFalse(TailscaleSwitch.isOnly(profile: profile()))
        XCTAssertFalse(TailscaleSwitch.isOnly(profile: nil))
    }

    func testStatusCarriesForwardsAndSleeping() throws {
        var status = TailscaleStatus(state: .running, forwards: [.init(port: 7656, listening: true)], sleeping: true)
        let decoded = try JSONDecoder().decode(TailscaleStatus.self, from: JSONEncoder().encode(status))
        XCTAssertEqual(decoded, status)
        // An older core's status has neither.
        status = try JSONDecoder().decode(TailscaleStatus.self, from: Data(#"{"enabled":true,"state":"running"}"#.utf8))
        XCTAssertTrue(status.forwards.isEmpty); XCTAssertFalse(status.sleeping)
        XCTAssertTrue(status.summary.forwards.isEmpty || status.summary.forwards == status.forwards)
    }

    // MARK: flow decision

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, routing: FlowDecision.Routing = .active,
                        transport: FlowDecision.Transport = .tcp, tailnet: Bool = false, fake: Bool = false,
                        own: Bool = false, protected: Bool = false, only: Bool = true) -> FlowDecision.Verdict {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: own,
                            fakeIPDestination: fake, tailnetDestination: tailnet, protectedClient: protected, tailscaleOnly: only)
    }

    /// AppRoute is off for everyone but the tailnet: no policy, strict mode or 禁止联网 applies, exactly like a stopped extension.
    func testEverythingButTheTailnetGoesBackToTheSystem() {
        let policies: [(AppPolicy.Action?, Bool)] = [(nil, false), (.direct, false), (.block, false), (.proxy(target: "G"), false), (.proxy(target: "G"), true)]
        for (policy, strict) in policies {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                for routing in [FlowDecision.Routing.active, .paused, .coreUnavailable] {
                    let verdict = decide(policy, strict: strict, routing: routing, transport: transport)
                    XCTAssertEqual(verdict.action, .direct, "\(String(describing: policy)) strict \(strict) \(transport) \(routing)")
                    XCTAssertEqual(verdict.reason, FlowReason.tailscaleOnly)
                    XCTAssertFalse(verdict.strictExit); XCTAssertFalse(verdict.directExit)
                }
            }
        }
    }

    func testTheTailnetGoesToTheCoreForEveryApp() {
        for (policy, strict) in [(nil, false), (.direct, false), (.block, false), (.proxy(target: "G"), true)] as [(AppPolicy.Action?, Bool)] {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                let verdict = decide(policy, strict: strict, transport: transport, tailnet: true)
                XCTAssertEqual(verdict.action, .core, "\(String(describing: policy)) \(transport)")
                XCTAssertFalse(verdict.strictExit, "the core must not refuse the tailnet exit for a strict app")
                // Never from a cold core: the physical network has no route for it.
                let down = decide(policy, strict: strict, routing: .coreUnavailable, transport: transport, tailnet: true)
                XCTAssertEqual(down.action, .close)
            }
        }
    }

    func testOwnFlowsAndProtectedClientsStayDirectAndTheFakeRangeGoesBackToTheSystem() {
        XCTAssertEqual(decide(nil, tailnet: true, own: true).action, .direct, "the node's own sockets never re-enter the core")
        XCTAssertEqual(decide(nil, tailnet: true, protected: true).action, .direct)
        // Another client may own the range while AppRoute is off: Shadowrocket's DNS server is 198.18.0.2.
        for transport in [FlowDecision.Transport.tcp, .udp] {
            for routing in [FlowDecision.Routing.active, .coreUnavailable] {
                let v = decide(.proxy(target: "节点选择"), strict: true, routing: routing, transport: transport, fake: true)
                XCTAssertEqual(v.action, .direct, "\(transport) \(routing)")
                XCTAssertEqual(v.reason, FlowReason.tailscaleOnly)
            }
        }
        // The mode off changes nothing.
        XCTAssertEqual(decide(.block, only: false).action, .close)
        XCTAssertEqual(decide(nil, routing: .coreUnavailable, only: false).reason, FlowReason.coreUnavailable)
    }

    // MARK: run state

    /// To every page AppRoute is off in the mode, though the tunnel is connected.
    @MainActor func testPagesReadTheModeAsStopped() {
        let run = RunState()
        run.proxyStatus = .connected
        run.runtimeStatus = ExtensionRuntimeStatus(coreRunning: true, paused: false, coreError: nil)
        run.refreshDerived()
        XCTAssertTrue(run.isConnected); XCTAssertTrue(run.isCoreServing)
        run.tailscaleOnly = true
        run.refreshDerived()
        XCTAssertFalse(run.isConnected); XCTAssertFalse(run.isCoreServing)
        run.tailscaleOnly = false
        run.refreshDerived()
        XCTAssertTrue(run.isCoreServing)
    }

    // MARK: messages

    func testEveryConfigurationMessageCarriesTheMode() {
        func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }
        for (running, starting) in [(false, false), (true, false), (true, true)] {
            let state = RoutingState(policies: [], coreRunning: running)
            state.setCoreStarting(starting)
            for on in [true, false] {
                let message = ProviderMessage.applyConfiguration(shareLinks: "", rules: "", profile: profile(only: on), appPolicies: [])
                _ = ProviderMessageHandler.process(data(message), state: state, reload: { _ in [] }, apply: { _, _, _ in CoreApplyResult(missingTargets: []) })
                XCTAssertEqual(state.snapshot.tailscaleOnly, on, "running \(running) starting \(starting)")
            }
            let retry = ProviderMessage.retryCore(CoreRetryRequest(shareLinks: "", rules: "", appPolicies: [], profile: profile(only: true)))
            _ = ProviderMessageHandler.process(data(retry), state: state, reload: { _ in [] }, retryCore: { _ in })
            XCTAssertTrue(state.snapshot.tailscaleOnly)
        }
    }

    /// A configuration the core refuses leaves the mode as it was (the extension follows the core's acceptance).
    func testARefusedConfigurationKeepsTheMode() {
        struct Refused: Error {}
        let state = RoutingState(policies: [], coreRunning: true)
        let message = ProviderMessage.applyConfiguration(shareLinks: "", rules: "", profile: profile(only: true), appPolicies: [])
        let reply = ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: state, reload: { _ in [] }, apply: { _, _, _ in throw Refused() })
        XCTAssertFalse(reply.ok)
        XCTAssertFalse(state.snapshot.tailscaleOnly)
    }

    /// Leaving the mode ends what a 禁止联网 app opened to the tailnet meanwhile (the core keeps the connection, it keeps the node).
    func testLeavingTheModeEndsABlockedAppsLiveFlows() {
        let blocked = AppPolicy(match: .bundle(identifier: "com.alpha", path: "/Applications/Alpha.app"), displayName: "Alpha", action: .block)
        let identity = CoreIdentity(executablePath: "/Applications/Alpha.app/Contents/MacOS/Alpha", bundleIdentifier: "com.alpha",
                                    signingIdentifier: "com.alpha")
        let state = RoutingState(policies: [blocked], coreRunning: true)
        state.setProfile(profile(only: true))
        let before = state.snapshot
        state.setProfile(profile(only: false))
        XCTAssertEqual(PolicyChange.closeKind(for: identity, from: before, to: state.snapshot), .refused)
        // Entering the mode closes nothing.
        let after = state.snapshot
        state.setProfile(profile(only: true))
        XCTAssertNil(PolicyChange.closeKind(for: identity, from: after, to: state.snapshot))
    }

    func testTheStatusSaysWhenTheModeIsOn() {
        let state = RoutingState(policies: [], coreRunning: true)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: nil).tailscaleOnly)
        state.setProfile(profile(only: true))
        XCTAssertEqual(ProviderMessageHandler.status(of: state, core: nil).tailscaleOnly, true)
    }

    func testTheCoreStartsWithoutNodesInTheMode() throws {
        func config(_ profile: String) -> [String: Any] {
            [CoreConfigurationKey.shareLinks: "", CoreConfigurationKey.rules: "", CoreConfigurationKey.profile: profile,
             CoreConfigurationKey.controllerSecret: "s", CoreConfigurationKey.controllerPort: 9090]
        }
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: config(profile())))
        XCTAssertNoThrow(try CoreStartSettings(providerConfiguration: config(profile(only: true))))
    }

    // MARK: settings sheet

    private typealias Form = TailscaleForwardForm

    private func draft(_ port: String = "7656", local: String = "7656", v6: Bool = false, allow: String = "") -> Form.Draft {
        var d = Form.Draft(); d.port = port; d.localPort = local; d.ipv6 = v6; d.allow = allow; return d
    }

    func testTheSheetBuildsLoopbackTargetsOnly() throws {
        XCTAssertEqual(try Form.make(draft(), existing: [], editing: nil).get(), .init(port: 7656, target: "127.0.0.1:7656"))
        XCTAssertEqual(try Form.make(draft("8000", local: "80", v6: true), existing: [], editing: nil).get().target, "[::1]:80")
        let withAllow = try Form.make(draft(allow: "tag:relay, 100.81.235.82  100.64.0.0/10"), existing: [], editing: nil).get()
        XCTAssertEqual(withAllow.allow, ["tag:relay", "100.81.235.82", "100.64.0.0/10"])
    }

    func testTheSheetRefusesBadInput() {
        func problem(_ d: Form.Draft, existing: [RoutingProfile.Tailscale.Forward] = [], editing: Int? = nil) -> Form.Problem? {
            if case let .failure(p) = Form.make(d, existing: existing, editing: editing) { return p } else { return nil }
        }
        XCTAssertEqual(problem(draft("")), .port)
        XCTAssertEqual(problem(draft("0")), .port)
        XCTAssertEqual(problem(draft("65536")), .port)
        XCTAssertEqual(problem(draft("７６５６")), .port, "full-width digits")
        XCTAssertEqual(problem(draft(local: "abc")), .localPort)
        for bad in ["relay", "tag:", "tag:a b", "999.1.1.1", "100.64.0.0/33", "::1/129", "100.64.0.0/x"] {
            XCTAssertEqual(problem(draft(allow: bad)), .allow, bad)
        }
        let taken = RoutingProfile.Tailscale.Forward(port: 7656, target: "127.0.0.1:1")
        XCTAssertEqual(problem(draft(), existing: [taken]), .duplicate)
        XCTAssertNil(problem(draft(), existing: [taken], editing: 7656), "an edit may keep its port")
        let full = (1...16).map { RoutingProfile.Tailscale.Forward(port: $0, target: "127.0.0.1:1") }
        XCTAssertEqual(problem(draft("9000"), existing: full), .limit)
    }

    func testTheSheetReadsAForwardBack() {
        let forward = RoutingProfile.Tailscale.Forward(port: 7656, target: "[::1]:7700", allow: ["tag:relay", "100.64.0.9"])
        let d = Form.Draft(forward)
        XCTAssertEqual(d.port, "7656"); XCTAssertEqual(d.localPort, "7700"); XCTAssertTrue(d.ipv6)
        XCTAssertEqual(try? Form.make(d, existing: [forward], editing: 7656).get(), forward)
    }

    func testRowTexts() {
        let forward = RoutingProfile.Tailscale.Forward(port: 7656, target: "127.0.0.1:7656")
        XCTAssertEqual(Form.summary(forward), "7656 → 127.0.0.1:7656")
        XCTAssertEqual(Form.allowHelp(forward), "按 tailnet 策略")
        XCTAssertEqual(Form.allowHelp(.init(port: 1, target: "127.0.0.1:1", allow: ["tag:relay"])), "仅 tag:relay")
        XCTAssertNil(Form.statusWord(listening: nil, sleeping: false))
        XCTAssertEqual(Form.statusWord(listening: true, sleeping: false), "已开放")
        XCTAssertEqual(Form.statusWord(listening: true, sleeping: true), "睡眠中暂停")
        XCTAssertEqual(Form.statusWord(listening: false, sleeping: false), "未开放")
    }
}
