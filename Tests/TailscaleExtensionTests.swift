import XCTest

final class TailscaleExtensionTests: XCTestCase {
    private let fakeURL = "https://login.tailscale.com/a/1a2b3c4d5e6f7a8b"

    private func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }

    private final class Recorder: @unchecked Sendable {
        var actions: [TailscaleAction] = []
        var statusCalls = 0
        var failure: Error?
    }

    private func control(_ recorder: Recorder, status: TailscaleStatus?) -> TailscaleControl {
        TailscaleControl(status: { recorder.statusCalls += 1; return status },
                         perform: { recorder.actions.append($0); if let failure = recorder.failure { throw failure } })
    }

    private func process(_ message: ProviderMessage, running: Bool = true, starting: Bool = false, tailscale: TailscaleControl,
                         coreStatus: () -> CoreStatusReport? = { nil }) -> ProviderReply {
        let state = RoutingState(policies: [], coreRunning: running)
        state.setCoreStarting(starting)
        return ProviderMessageHandler.process(data(message), state: state, reload: { _ in XCTFail("no reload"); return [] },
                                              coreStatus: coreStatus, tailscale: tailscale)
    }

    func testMessagesRoundTrip() throws {
        for action in [nil, TailscaleAction.login, .logout, .reconnect] {
            let encoded = try ProviderExchange.tailscaleRequest(action)
            let decoded = try JSONDecoder().decode(ProviderMessage.self, from: encoded)
            switch (action, decoded) {
            case (nil, .tailscaleStatus), (.login?, .tailscaleLogin), (.logout?, .tailscaleLogout), (.reconnect?, .tailscaleReconnect): break
            default: XCTFail("\(String(describing: action)) decoded as \(decoded)")
            }
        }
    }

    func testReplyCarriesTheFullStatusToTheApp() throws {
        let status = TailscaleStatus(state: .needsLogin, authURL: fakeURL)
        let reply = process(.tailscaleStatus, tailscale: control(Recorder(), status: status))
        let outcome = ProviderExchange.interpret(ProviderMessageHandler.encode(reply))
        XCTAssertEqual(outcome.tailscale?.loginURL?.absoluteString, fakeURL, "the status call is where the link travels")
        XCTAssertNil(outcome.error)
    }

    func testStatusIsNotAskedWhileTheCoreStartsOrIsDown() {
        for (running, starting) in [(false, false), (true, true)] {
            let recorder = Recorder()
            let reply = process(.tailscaleStatus, running: running, starting: starting,
                                tailscale: control(recorder, status: TailscaleStatus(state: .running)))
            XCTAssertTrue(reply.ok)
            XCTAssertNil(reply.tailscale)
            XCTAssertEqual(recorder.statusCalls, 0, "the core holds its lock while it starts")
        }
    }

    func testActionsRunAndAnswerWithTheStatus() {
        for (message, action) in [(ProviderMessage.tailscaleLogin, TailscaleAction.login), (.tailscaleLogout, .logout), (.tailscaleReconnect, .reconnect)] {
            let recorder = Recorder()
            let reply = process(message, tailscale: control(recorder, status: TailscaleStatus(state: .starting)))
            XCTAssertTrue(reply.ok)
            XCTAssertEqual(recorder.actions, [action])
            XCTAssertEqual(reply.tailscale?.state, .starting)
        }
    }

    func testActionsNeedARunningCoreAndNeverReachIt() {
        for (running, starting) in [(false, false), (true, true)] {
            let recorder = Recorder()
            let reply = process(.tailscaleLogin, running: running, starting: starting, tailscale: control(recorder, status: nil))
            XCTAssertFalse(reply.ok)
            XCTAssertEqual(reply.category, CoreErrorCategory.coreNotRunning)
            XCTAssertTrue(recorder.actions.isEmpty)
        }
    }

    func testAFailedActionAnswersWithAFixedSentence() {
        struct Leaky: Error, LocalizedError { var errorDescription: String? { "dial tcp 100.64.0.1: https://login.tailscale.com/a/secret tskey-auth-xyz" } }
        let recorder = Recorder()
        recorder.failure = Leaky()
        let reply = process(.tailscaleLogin, tailscale: control(recorder, status: TailscaleStatus(state: .needsLogin, authURL: fakeURL)))
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "Tailscale 没有响应")
        XCTAssertNil(reply.tailscale, "nothing of the failed call, the link included, is passed on")
        let text = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        XCTAssertFalse(text.contains("tskey") || text.contains("/a/"))
    }

    func testThePeriodicStatusCarriesTheSummaryNeverTheLink() throws {
        // A core that (wrongly) sent the link and peers in its status: the extension drops both.
        let json = """
        {"enabled":true,"state":"needs-login","authURL":"\(fakeURL)",
         "peers":[{"name":"nas","ips":["100.1.1.1"],"online":true}]}
        """
        let node = try JSONDecoder().decode(TailscaleStatus.self, from: Data(json.utf8))
        let report = CoreStatusReport(running: true, tailscale: node)
        XCTAssertEqual(report.tailscale?.state, .needsLogin)
        XCTAssertNil(report.tailscale?.authURL)
        XCTAssertEqual(report.tailscale?.peers, [])

        let reply = process(.queryStatus, tailscale: .unavailable, coreStatus: { report })
        let wire = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        XCTAssertEqual(reply.status?.tailscale?.state, .needsLogin)
        XCTAssertFalse(wire.contains("/a/") || wire.contains("authURL"), "the periodic reply never holds the link")
    }

    func testNoTailscaleInTheStatusWhenTheCoreIsDown() {
        let report = CoreStatusReport(running: false, tailscale: TailscaleStatus(state: .running))
        let reply = process(.queryStatus, running: false, tailscale: .unavailable, coreStatus: { report })
        XCTAssertNil(reply.status?.tailscale)
    }

    // The extension decides 直连 and 禁止联网 before the core, whatever the destination or name: a tailnet name or address changes nothing.
    func testFlowDecisionIsUnchangedForDirectAndBlock() {
        for routing in [FlowDecision.Routing.active, .paused, .coreUnavailable] {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                for hostname in [nil, "nas.tail1234.ts.net", "100.101.1.5"] {
                    let direct = FlowDecision.decide(policy: .direct, strict: false, routing: routing, transport: transport,
                                                     ownProcess: false, hostname: hostname)
                    XCTAssertEqual(direct.action, .direct, "a 直连 app never reaches the core, so never the tailnet")
                    let block = FlowDecision.decide(policy: .block, strict: false, routing: routing, transport: transport,
                                                    ownProcess: false, hostname: hostname)
                    XCTAssertEqual(block.action, .close)
                    XCTAssertEqual(block.reason, FlowReason.blocked)
                }
            }
        }
        // A strict app's flows go to the core while it is active (Tailscale is not DIRECT) and are closed otherwise.
        let strict = FlowDecision.decide(policy: .proxy(target: "节点选择"), strict: true, routing: .active, transport: .tcp,
                                         ownProcess: false, hostname: "nas.tail1234.ts.net")
        XCTAssertEqual(strict.action, .core)
        XCTAssertTrue(strict.strictExit)
        for routing in [FlowDecision.Routing.paused, .coreUnavailable] {
            XCTAssertEqual(FlowDecision.decide(policy: .proxy(target: "节点选择"), strict: true, routing: routing, transport: .tcp,
                                               ownProcess: false).action, .close)
        }
    }

    // MARK: Tailnet destinations while the core cannot take flows

    func testTailnetAddressRanges() {
        XCTAssertTrue(TailnetAddress.contains(ipv4: [100, 64, 0, 0]))
        XCTAssertTrue(TailnetAddress.contains(ipv4: [100, 101, 1, 5]))
        XCTAssertTrue(TailnetAddress.contains(ipv4: [100, 127, 255, 255]))
        for outside: [UInt8] in [[100, 63, 255, 255], [100, 128, 0, 0], [99, 64, 0, 1], [101, 64, 0, 1], [10, 0, 0, 1]] {
            XCTAssertFalse(TailnetAddress.contains(ipv4: outside), "\(outside)")
        }
        XCTAssertFalse(TailnetAddress.contains(ipv4: [100, 64, 0]))
        func v6(_ head: [UInt8], tail: UInt8 = 1) -> [UInt8] { head + [UInt8](repeating: 0, count: 16 - head.count - 1) + [tail] }
        XCTAssertTrue(TailnetAddress.contains(ipv6: v6([0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0])))
        XCTAssertTrue(TailnetAddress.contains(ipv6: [0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0, 0xFF, 0xFF, 1, 2, 3, 4, 5, 6, 7, 8]))
        XCTAssertFalse(TailnetAddress.contains(ipv6: v6([0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE1])))
        XCTAssertFalse(TailnetAddress.contains(ipv6: v6([0x26, 0x00])))
        XCTAssertTrue(TailnetAddress.contains(ipv6: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 100, 101, 1, 5]), "IPv4-mapped")
        XCTAssertFalse(TailnetAddress.contains(ipv6: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1]))
    }

    func testTheSwitchIsReadFromTheProfileJSON() {
        var profile = RoutingProfile()
        XCTAssertFalse(TailscaleSwitch.isOn(profile: RoutingProfileCoding.encode(profile)))
        profile.tailscale = .init(enabled: true, hostname: "approute")
        XCTAssertTrue(TailscaleSwitch.isOn(profile: RoutingProfileCoding.encode(profile)))
        profile.tailscale?.enabled = false
        XCTAssertFalse(TailscaleSwitch.isOn(profile: RoutingProfileCoding.encode(profile)))
        for bad in [nil, "", "not json"] { XCTAssertFalse(TailscaleSwitch.isOn(profile: bad)) }
        let config: [String: Any] = [CoreConfigurationKey.profile: RoutingProfileCoding.encode(RoutingProfile(tailscale: .init(enabled: true, hostname: "a")))]
        XCTAssertTrue(RoutingConfiguration(providerConfiguration: config).tailscaleOn)
        XCTAssertFalse(RoutingConfiguration(providerConfiguration: [:]).tailscaleOn)
    }

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, routing: FlowDecision.Routing, transport: FlowDecision.Transport,
                        tailnet: Bool = true) -> FlowDecision.Verdict {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport, ownProcess: false,
                            tailnetDestination: tailnet)
    }

    // The tailnet has no route on the physical network: while the core is down or refuses, a flow to it is closed, never handed back.
    func testTailnetFlowsAreClosedWhileTheCoreCannotTakeThem() {
        for transport in [FlowDecision.Transport.tcp, .udp] {
            for policy in [nil, AppPolicy.Action.proxy(target: "节点选择")] {
                let down = decide(policy, routing: .coreUnavailable, transport: transport)
                XCTAssertEqual(down.action, .close, "\(String(describing: policy)) \(transport)")
                XCTAssertEqual(down.handling, .failed)
                XCTAssertEqual(down.reason, FlowReason.coreUnavailable)
                // The same flow to any other address is handed to the system as before.
                let elsewhere = decide(policy, routing: .coreUnavailable, transport: transport, tailnet: false)
                XCTAssertEqual(elsewhere.action, .direct)
                XCTAssertEqual(elsewhere.reason, FlowReason.coreUnavailable)
                // Running: the core takes it. Paused: the owner switched AppRoute off, so it goes direct (accepted).
                XCTAssertEqual(decide(policy, routing: .active, transport: transport).action, .core)
                let paused = decide(policy, routing: .paused, transport: transport)
                XCTAssertEqual(paused.action, .direct)
                XCTAssertEqual(paused.reason, FlowReason.paused)
            }
        }
    }

    func testDirectBlockAndStrictAreUnchangedForTailnetDestinations() {
        for routing in [FlowDecision.Routing.active, .paused, .coreUnavailable] {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(decide(.direct, routing: routing, transport: transport), decide(.direct, routing: routing, transport: transport, tailnet: false))
                XCTAssertEqual(decide(.block, routing: routing, transport: transport), decide(.block, routing: routing, transport: transport, tailnet: false))
                XCTAssertEqual(decide(.proxy(target: "G"), strict: true, routing: routing, transport: transport),
                               decide(.proxy(target: "G"), strict: true, routing: routing, transport: transport, tailnet: false))
                XCTAssertEqual(decide(.direct, routing: routing, transport: transport).action, .direct, "a 直连 app never reaches the tailnet")
            }
        }
        XCTAssertEqual(decide(.block, routing: .coreUnavailable, transport: .tcp).reason, FlowReason.blocked)
    }

    func testTheSnapshotClosesTailnetFlowsOnlyWithTheSwitchOn() {
        let state = RoutingState(policies: [], coreRunning: false)
        func verdict() -> FlowDecision.Verdict {
            state.decide(identity: nil, transport: .tcp, ownProcess: false, tailnetDestination: true)
        }
        XCTAssertEqual(verdict().action, .direct, "Tailscale off: as before")
        state.setTailscale(true)
        XCTAssertEqual(verdict().action, .close)
        // The core refused this one flow while running: decided again as unavailable, with the destination kept.
        state.setCoreRunning(true)
        XCTAssertEqual(verdict().action, .core)
        XCTAssertEqual(state.decide(identity: nil, transport: .udp, ownProcess: false, routing: .coreUnavailable, tailnetDestination: true).action, .close)
        // The extension's own flows (the node's control and DERP traffic) are never closed.
        state.setCoreRunning(false)
        XCTAssertEqual(state.decide(identity: nil, transport: .tcp, ownProcess: true, tailnetDestination: true).action, .direct)
        state.setTailscale(false)
        XCTAssertEqual(verdict().action, .direct)
    }

    func testTheSwitchReachesTheExtensionWithEveryConfigurationMessage() {
        func profile(_ on: Bool) -> String { RoutingProfileCoding.encode(RoutingProfile(tailscale: .init(enabled: on, hostname: "approute"))) }
        for (running, starting) in [(false, false), (true, false), (true, true)] {
            let state = RoutingState(policies: [], coreRunning: running)
            state.setCoreStarting(starting)
            for on in [true, false] {
                let message = ProviderMessage.applyConfiguration(shareLinks: "x", rules: "", profile: profile(on), appPolicies: [])
                _ = ProviderMessageHandler.process(data(message), state: state, reload: { _ in [] }, apply: { _, _, _ in CoreApplyResult(missingTargets: []) })
                XCTAssertEqual(state.snapshot.tailscale, on, "running \(running) starting \(starting)")
            }
            let retry = ProviderMessage.retryCore(CoreRetryRequest(shareLinks: "x", rules: "", appPolicies: [], profile: profile(true)))
            _ = ProviderMessageHandler.process(data(retry), state: state, reload: { _ in [] }, retryCore: { _ in })
            XCTAssertTrue(state.snapshot.tailscale)
            // An older app's retry carries no profile: the held switch stays.
            let older = ProviderMessage.retryCore(CoreRetryRequest(shareLinks: "x", rules: "", appPolicies: []))
            _ = ProviderMessageHandler.process(data(older), state: state, reload: { _ in [] }, retryCore: { _ in })
            XCTAssertTrue(state.snapshot.tailscale)
        }
    }

    // A tailnet address closes even when the app also used a local-looking name, or the flow is the captive assistant's.
    func testTailnetAddressBeatsTheLocalNameAndCaptiveExceptions() {
        for transport in [FlowDecision.Transport.tcp, .udp] {
            for hostname in ["nas.local", "printer.lan", "localhost"] {
                let down = FlowDecision.decide(policy: nil, strict: false, routing: .coreUnavailable, transport: transport, ownProcess: false,
                                               hostname: hostname, tailnetDestination: true)
                XCTAssertEqual(down.action, .close, hostname)
                XCTAssertEqual(down.reason, FlowReason.coreUnavailable)
                // Not a tailnet address: the local name still goes to the system.
                let local = FlowDecision.decide(policy: nil, strict: false, routing: .coreUnavailable, transport: transport, ownProcess: false,
                                                hostname: hostname)
                XCTAssertEqual(local.action, .direct)
                // Running and paused keep their answers; 直连 and the extension's own flows stay first.
                XCTAssertEqual(FlowDecision.decide(policy: nil, strict: false, routing: .paused, transport: transport, ownProcess: false,
                                                   hostname: hostname, tailnetDestination: true).action, .direct)
                XCTAssertEqual(FlowDecision.decide(policy: .direct, strict: false, routing: .coreUnavailable, transport: transport,
                                                   ownProcess: false, hostname: hostname, tailnetDestination: true).action, .direct)
                XCTAssertEqual(FlowDecision.decide(policy: nil, strict: false, routing: .coreUnavailable, transport: transport, ownProcess: true,
                                                   hostname: hostname, tailnetDestination: true).action, .direct)
            }
        }
        let captive = FlowDecision.decide(policy: nil, strict: false, routing: .coreUnavailable, transport: .tcp, ownProcess: false,
                                          captiveAssistant: true, tailnetDestination: true)
        XCTAssertEqual(captive.action, .close)
    }

    // The switch follows a successful apply; a refused configuration keeps the old value.
    func testARefusedApplyKeepsTheOldTailscaleSwitch() {
        func profile(_ on: Bool) -> String { RoutingProfileCoding.encode(RoutingProfile(tailscale: .init(enabled: on, hostname: "approute"))) }
        struct Refused: Error {}
        let state = RoutingState(policies: [], coreRunning: true)
        state.setTailscale(false)
        let message = ProviderMessage.applyConfiguration(shareLinks: "x", rules: "", profile: profile(true), appPolicies: [])
        let failed = ProviderMessageHandler.process(data(message), state: state, reload: { _ in [] }, apply: { _, _, _ in throw Refused() })
        XCTAssertFalse(failed.ok)
        XCTAssertFalse(state.snapshot.tailscale, "the core kept its old configuration, so the switch stays")
        let ok = ProviderMessageHandler.process(data(message), state: state, reload: { _ in [] }, apply: { _, _, _ in CoreApplyResult() })
        XCTAssertTrue(ok.ok)
        XCTAssertTrue(state.snapshot.tailscale)
        // Switching off, refused: stays on.
        let off = ProviderMessage.applyConfiguration(shareLinks: "x", rules: "", profile: profile(false), appPolicies: [])
        _ = ProviderMessageHandler.process(data(off), state: state, reload: { _ in [] }, apply: { _, _, _ in throw Refused() })
        XCTAssertTrue(state.snapshot.tailscale)
    }
}
