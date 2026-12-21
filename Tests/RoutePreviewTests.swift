import XCTest
import os

/// RT1 (docs/specs/RT1-route-preview.md): the message, the extension's decision with no flow, the reply -> DecisionChain mapping and
/// the 连接 search text that offers 试算.
final class RoutePreviewTests: XCTestCase {
    // MARK: Message

    private func request(_ host: String = "github.com", port: UInt16 = 443, network: String = "tcp",
                         identity: RoutePreviewIdentity? = nil) -> RoutePreviewRequest {
        RoutePreviewRequest(host: host, port: port, network: network, identity: identity)
    }

    func testMessageRoundTripsAndOlderExtensionsRefuseIt() throws {
        let identity = RoutePreviewIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")
        let data = try ProviderExchange.previewRequest(request(identity: identity))
        guard case let .previewRoute(decoded) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return XCTFail("wrong message")
        }
        XCTAssertEqual(decoded, request(identity: identity))
        // Without an identity (其他应用) the key is absent and decodes back to nil.
        let other = try JSONEncoder().encode(ProviderMessage.previewRoute(request()))
        guard case let .previewRoute(back) = try JSONDecoder().decode(ProviderMessage.self, from: other) else { return XCTFail() }
        XCTAssertNil(back.identity)
        // An extension that predates the message answers its generic refusal, which the app reads as "no preview".
        let refusal = try JSONEncoder().encode(ProviderReply(ok: false, error: "无法识别的消息"))
        XCTAssertNil(ProviderExchange.interpretPreview(refusal))
        XCTAssertNil(ProviderExchange.interpretPreview(nil))
        XCTAssertNil(ProviderExchange.interpretPreview(Data("not json".utf8)))
    }

    func testReplyIsDecodedTolerantly() throws {
        let json = #"{"ok":true,"missingTargets":[],"preview":{"handling":"core","rule":"Match","chain":["节点选择","香港"],"somethingNew":1},"future":true}"#
        let result = try XCTUnwrap(ProviderExchange.interpretPreview(Data(json.utf8)))
        XCTAssertEqual(result.handling, .core)
        XCTAssertEqual(result.chain, ["节点选择", "香港"])
        XCTAssertNil(result.outcome)
        // The core's own report: odd or missing fields become nil, not a failure.
        let report = try JSONDecoder().decode(CorePreviewReport.self, from: Data(#"{"rule":"InUser","candidateChain":"x","outcome":"proxy"}"#.utf8))
        XCTAssertEqual(report, CorePreviewReport(rule: "InUser", outcome: "proxy"))
    }

    func testRequestValidation() {
        XCTAssertTrue(request().isValid)
        XCTAssertFalse(request("").isValid)
        XCTAssertFalse(request("a b.com").isValid)
        XCTAssertFalse(request("a.com\n").isValid)
        XCTAssertFalse(request(port: 0).isValid)
        XCTAssertFalse(request(network: "icmp").isValid)
        XCTAssertFalse(request(String(repeating: "a", count: 300)).isValid)
    }

    // MARK: The extension's decision

    private let chrome = RoutePreviewIdentity(executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                              bundleIdentifier: "com.google.Chrome", signingIdentifier: "com.google.Chrome")

    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"), displayName: "Chrome",
                  action: action, strict: strict)
    }

    private final class CoreSpy {
        var calls: [(host: String, port: UInt16, network: String, identity: CoreIdentity, flags: UInt32)] = []
        var report = CorePreviewReport(rule: "Match", payload: "", candidateChain: ["节点选择", "香港"], outcome: "proxy")
        var error: Error?
        lazy var core: RoutePreviewDecision.Core = { [self] host, port, network, identity, flags in
            calls.append((host, port, network, identity, flags))
            if let error { throw error }
            return report
        }
    }

    private func decide(_ request: RoutePreviewRequest, policies: [AppPolicy] = [], paused: Bool = false, coreRunning: Bool = true,
                        missing: [String] = [], tailscale: Bool = false, fakeIP: FakeIPRange? = nil,
                        spy: CoreSpy = CoreSpy()) throws -> (RoutePreviewResult, CoreSpy) {
        let state = RoutingState(policies: policies, paused: paused, coreRunning: coreRunning, missingTargets: missing)
        state.setTailscale(tailscale)
        let result = try RoutePreviewDecision.decide(request, snapshot: state.snapshot, fakeIPRange: fakeIP, core: spy.core)
        return (result, spy)
    }

    func testNativeUDPPreviewPreservesSpecialRoutes() throws {
        var app = policy(.proxy(target: "AI"))
        app.nativeUDP = true
        let packet = request("192.0.2.1", port: 4444, network: "udp", identity: chrome)
        let (result, spy) = try decide(packet, policies: [app])
        XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: FlowReason.nativeUDP))
        XCTAssertTrue(spy.calls.isEmpty)
        XCTAssertEqual(try decide(request(identity: chrome), policies: [app]).0.handling, .core)
        XCTAssertEqual(try decide(request("192.0.2.1", port: 53, network: "udp", identity: chrome), policies: [app]).0.handling, .core)
        XCTAssertEqual(try decide(packet, policies: [app], tailscale: true).0.handling, .core)
        let range = try XCTUnwrap(FakeIPRange(cidr: "198.18.0.1/16"))
        XCTAssertEqual(try decide(packet, policies: [app], fakeIP: range).0.handling, .core)
        let fake = request("198.18.0.5", port: 4444, network: "udp", identity: chrome)
        XCTAssertEqual(try decide(fake, policies: [app], fakeIP: range).0.handling, .core)
    }

    func testAppWithoutAPolicyAsksTheCoreWithAnIdentityNoPolicyMatches() throws {
        // Even when a restrictive policy exists, 其他应用 is not "unidentified".
        let (result, spy) = try decide(request(), policies: [policy(.block)])
        XCTAssertEqual(result, RoutePreviewResult(handling: .core, rule: "Match", rulePayload: "", chain: ["节点选择", "香港"], outcome: "proxy"))
        XCTAssertEqual(spy.calls.count, 1)
        XCTAssertEqual(spy.calls.first?.flags, 0)
        XCTAssertEqual(spy.calls.first?.identity, RoutePreviewDecision.otherApp)
        XCTAssertEqual(spy.calls.first?.host, "github.com")
    }

    func testOtherAppIsNeverMatchedByAPolicyOrARule() throws {
        // Any restrictive policy, including ones on the names the old stand-in identity used, leaves 其他应用 alone, and the core is
        // given nothing a PROCESS-PATH-WILDCARD, PROCESS-NAME or IN-USER rule could match.
        let policies = [
            policy(.block),
            AppPolicy(match: .bundle(identifier: "com.approute.preview.other", path: "/x"), displayName: "x", action: .block),
            AppPolicy(match: .executable(path: "/usr/local/bin/approute-preview-other"), displayName: "y", action: .proxy(target: "A"), strict: true),
            AppPolicy(match: .executable(path: "/usr/local/bin/tool"), displayName: "z", action: .block),
        ]
        let (result, spy) = try decide(request(), policies: policies)
        XCTAssertEqual(result.handling, .core)
        let sent = try XCTUnwrap(spy.calls.first?.identity)
        XCTAssertEqual([sent.process, sent.processPath, sent.user], ["", "", ""])
        XCTAssertNil(sent.signed)
        // The destination checks still apply: the local network goes direct, a strict-looking state does not close it.
        let (local, localSpy) = try decide(request("10.0.0.5"), policies: policies)
        XCTAssertEqual(local, RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork))
        XCTAssertTrue(localSpy.calls.isEmpty)
        let (down, _) = try decide(request("100.100.100.100"), policies: policies, coreRunning: false, tailscale: true)
        XCTAssertEqual(down.handling, .failed)
        let (paused, _) = try decide(request(), paused: true)
        XCTAssertEqual(paused, RoutePreviewResult(handling: .direct, reason: FlowReason.paused))
    }

    func testDirectPolicyNeverAsksTheCore() throws {
        let (result, spy) = try decide(request(identity: chrome), policies: [policy(.direct)])
        XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: nil))
        XCTAssertTrue(spy.calls.isEmpty)
    }

    func testBlockPolicyIsRejectedLikeARealFlow() throws {
        for network in ["tcp", "udp"] {
            let (result, spy) = try decide(request(network: network, identity: chrome), policies: [policy(.block)])
            XCTAssertEqual(result, RoutePreviewResult(handling: .rejected, reason: FlowReason.blocked))
            XCTAssertTrue(spy.calls.isEmpty)
        }
    }

    func testStrictProxyAsksTheCoreWithTheStrictFlagAndFailsClosedWhenNotActive() throws {
        let strict = policy(.proxy(target: "节点选择"), strict: true)
        let (result, spy) = try decide(request(identity: chrome), policies: [strict])
        XCTAssertEqual(result.handling, .core)
        XCTAssertEqual(spy.calls.first?.flags, FlowDecision.CoreFlowFlags.strict)
        // Paused and a missing target close like a real strict flow; the core is not asked.
        let (paused, pausedSpy) = try decide(request(identity: chrome), policies: [strict], paused: true)
        XCTAssertEqual(paused, RoutePreviewResult(handling: .rejected, reason: FlowReason.strict))
        XCTAssertTrue(pausedSpy.calls.isEmpty)
        let (missing, missingSpy) = try decide(request(identity: chrome), policies: [strict], missing: ["节点选择"])
        XCTAssertEqual(missing, RoutePreviewResult(handling: .rejected, reason: FlowReason.missingTarget))
        XCTAssertTrue(missingSpy.calls.isEmpty)
    }

    func testNonStrictProxyWithAMissingTargetStillAsksTheCore() throws {
        // The core's rule falls back to 自动选择 and then DIRECT (R1); the extension does not close it.
        let (result, spy) = try decide(request(identity: chrome), policies: [policy(.proxy(target: "旧组"))], missing: ["旧组"])
        XCTAssertEqual(result.handling, .core)
        XCTAssertEqual(spy.calls.first?.flags, 0)
    }

    func testStrictDirectOutcomeComesFromTheCore() throws {
        let spy = CoreSpy()
        spy.report = CorePreviewReport(rule: "InUser", payload: "com.google.Chrome", candidateChain: ["公司网络", "DIRECT"], outcome: "strict-direct")
        let (result, _) = try decide(request(identity: chrome), policies: [policy(.proxy(target: "公司网络"), strict: true)], spy: spy)
        XCTAssertEqual(result.outcome, "strict-direct")
    }

    func testLocalNetworkIPGoesDirectForEveryAppButTheBlockedOne() throws {
        let strict = policy(.proxy(target: "节点选择"), strict: true)
        for policies in [[], [strict]] {
            let (result, spy) = try decide(request("192.168.1.1", identity: policies.isEmpty ? nil : chrome), policies: policies)
            XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork))
            XCTAssertTrue(spy.calls.isEmpty)
        }
        let (blocked, _) = try decide(request("192.168.1.1", identity: chrome), policies: [policy(.block)])
        XCTAssertEqual(blocked.handling, .rejected)
        // Port 53 and UDP are the core's to decide; a hostname is not assumed to be local.
        let (dns, dnsSpy) = try decide(request("192.168.1.1", port: 53))
        XCTAssertEqual(dns.handling, .core)
        XCTAssertEqual(dnsSpy.calls.count, 1)
        let (udp, udpSpy) = try decide(request("192.168.1.1", network: "udp"))
        XCTAssertEqual(udp.handling, .core)
        XCTAssertEqual(udpSpy.calls.count, 1)
        // Link-scoped local UDP (fe80::/10, 169.254/16, multicast/broadcast, non-port-53) goes direct to macOS like TCP.
        for host in ["fe80::b8f6:49ff:fe15:a834%awdl0", "169.254.1.1", "224.0.0.251", "ff02::fb", "255.255.255.255"] {
            let (linkUDP, linkSpy) = try decide(request(host, port: 49555, network: "udp", identity: chrome), policies: [strict])
            XCTAssertEqual(linkUDP, RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork), host)
            XCTAssertTrue(linkSpy.calls.isEmpty, host)
        }
        let (linkDNS, linkDNSSpy) = try decide(request("fe80::1%en0", port: 53, network: "udp"))
        XCTAssertEqual(linkDNS.handling, .core)
        XCTAssertEqual(linkDNSSpy.calls.count, 1)
        let (linkBlocked, _) = try decide(request("fe80::1%awdl0", port: 49555, network: "udp", identity: chrome), policies: [policy(.block)])
        XCTAssertEqual(linkBlocked.handling, .rejected)
        let (named, namedSpy) = try decide(request("nas.example.com"))
        XCTAssertEqual(named.handling, .core)
        XCTAssertEqual(namedSpy.calls.count, 1)
    }

    func testLocalNamesGoDirectLikeARealFlow() throws {
        let (result, spy) = try decide(request("printer.local"))
        XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: FlowReason.localName))
        XCTAssertTrue(spy.calls.isEmpty)
    }

    func testTailnetAddressFollowsTheCoreWhileItRunsAndClosesWhenItCannot() throws {
        let (running, spy) = try decide(request("100.100.100.100"), tailscale: true)
        XCTAssertEqual(running.handling, .core)
        XCTAssertEqual(spy.calls.count, 1)
        let (down, downSpy) = try decide(request("100.100.100.100"), coreRunning: false, tailscale: true)
        XCTAssertEqual(down, RoutePreviewResult(handling: .failed, reason: FlowReason.coreUnavailable))
        XCTAssertTrue(downSpy.calls.isEmpty)
    }

    func testFakeIPWithADirectPolicyAsksTheCoreWithTheDirectFlag() throws {
        let range = FakeIPRange(cidr: "198.18.0.1/16")
        let (result, spy) = try decide(request("198.18.0.7", identity: chrome), policies: [policy(.direct)], fakeIP: range)
        XCTAssertEqual(result.handling, .core)
        XCTAssertEqual(result.reason, FlowReason.fakeIPDirect)
        XCTAssertEqual(spy.calls.first?.flags, FlowDecision.CoreFlowFlags.direct)
    }

    func testProtectedClientTunnelIsLeftAlone() throws {
        let tunnel = RoutePreviewIdentity(executablePath: nil, bundleIdentifier: nil,
                                          signingIdentifier: ProtectedClient.shadowrocketTunnel.identifier,
                                          signedIdentifier: ProtectedClient.shadowrocketTunnel.identifier,
                                          signedTeam: ProtectedClient.shadowrocketTunnel.team)
        let (result, spy) = try decide(request(identity: tunnel))
        XCTAssertEqual(result, RoutePreviewResult(handling: .direct, reason: FlowReason.protectedClient))
        XCTAssertTrue(spy.calls.isEmpty)
    }

    func testSignedToolReachesTheCoreAsItsPolicyKey() throws {
        let signed = AppPolicy(match: .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: "/x/claude"),
                               displayName: "claude", action: .proxy(target: "AI"))
        let tool = RoutePreviewIdentity(executablePath: "/x/claude-2", bundleIdentifier: nil, signingIdentifier: "com.anthropic.claude-code",
                                        signedIdentifier: "com.anthropic.claude-code", signedTeam: "Q6L2SF6YDW")
        let (_, spy) = try decide(request(identity: tool), policies: [signed])
        XCTAssertEqual(spy.calls.first?.identity.user, "signed:Q6L2SF6YDW:com.anthropic.claude-code")
    }

    func testACoreFailureIsAFailureNotADirectVerdict() {
        struct Boom: Error {}
        let spy = CoreSpy()
        spy.error = Boom()
        XCTAssertThrowsError(try decide(request(), spy: spy))
    }

    // MARK: Message handler

    func testHandlerAnswersWithThePreviewAndRefusesWhenItCannot() throws {
        let data = try ProviderExchange.previewRequest(request())
        let answer = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "香港"], outcome: "proxy")
        let running = RoutingState(coreRunning: true)
        let ok = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, previewRoute: { _, _ in answer })
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.preview, answer)
        XCTAssertNotNil(ok.status, "every reply carries the status")
        // A failing core is "无法试算", with nothing of the host in it.
        struct Boom: Error {}
        let failed = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, previewRoute: { _, _ in throw Boom() })
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.error, "无法试算")
        XCTAssertNil(failed.preview)
        // Core down or starting: the core is not asked.
        for state in [RoutingState(coreRunning: false), { let s = RoutingState(coreRunning: true); s.setCoreStarting(true); return s }()] {
            var asked = false
            let reply = ProviderMessageHandler.process(data, state: state, reload: { _ in [] }, previewRoute: { _, _ in asked = true; return answer })
            XCTAssertFalse(reply.ok)
            XCTAssertFalse(asked)
        }
        // An invalid request never reaches the decision.
        let bad = try JSONEncoder().encode(ProviderMessage.previewRoute(request("a b.com")))
        var asked = false
        let refused = ProviderMessageHandler.process(bad, state: running, reload: { _ in [] }, previewRoute: { _, _ in asked = true; return answer })
        XCTAssertFalse(refused.ok)
        XCTAssertFalse(asked)
    }

    func testAPreviewRunsOffTheSerialUpdateQueue() throws {
        final class Queue: @unchecked Sendable {
            var work: [@Sendable () -> Void] = []
            func add(_ item: @escaping @Sendable () -> Void) { work.append(item) }
        }
        let serial = Queue(), background = Queue()
        let state = RoutingState(coreRunning: true)
        let processor = ProviderMessageProcessor(executor: { serial.add($0) }, background: { background.add($0) }, state: state,
                                                 reload: { _ in [] },
                                                 previewRoute: { _, _ in RoutePreviewResult(handling: .direct) })
        let replies = OSAllocatedUnfairLock(initialState: 0)
        processor.handle(try ProviderExchange.previewRequest(request())) { reply in
            XCTAssertEqual(reply.preview, RoutePreviewResult(handling: .direct))
            replies.withLock { $0 += 1 }
        }
        XCTAssertTrue(serial.work.isEmpty, "a slow preview must not hold the queue an apply or a switch waits on")
        XCTAssertEqual(background.work.count, 1)
        background.work.forEach { $0() }
        XCTAssertEqual(replies.withLock { $0 }, 1)
        // Every other message keeps its place in the serial order.
        processor.handle(try ProviderExchange.statusRequest()) { _ in }
        processor.handle(try ProviderExchange.pauseRequest(true)) { _ in }
        XCTAssertEqual(serial.work.count, 2)
        XCTAssertEqual(background.work.count, 1)
        XCTAssertFalse(ProviderMessageProcessor.isPreview(try ProviderExchange.configurationRequest(
            shareLinks: "", rules: "previewRoute", profile: nil, policies: [], mode: .rule)))
    }

    // MARK: Reply -> DecisionChain

    private let curl = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "com.apple.curl",
                                                      executablePath: "/usr/bin/curl"), home: "/Users/x")

    private func lines(_ result: RoutePreviewResult, host: String = "github.com", port: UInt16 = 443,
                       network: RoutePreviewNetwork = .tcp, app: PreviewApp? = nil, policies: [AppPolicy] = []) -> [String] {
        let chain = RoutePreviewChain.make(host: host, port: port, network: network,
                                           app: app ?? PreviewApp(id: curl.key, name: curl.name, identity: curl),
                                           result: result, policies: policies)
        return chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }
    }

    func testRuleGroupAndNodeRowsMatchARealFlow() {
        let result = RoutePreviewResult(handling: .core, rule: "DomainSuffix", rulePayload: "github.com", chain: ["节点选择", "香港 Reality"],
                                        outcome: "proxy")
        XCTAssertEqual(lines(result), ["curl", "github.com|规则", "节点选择|策略组", "香港 Reality|节点"])
        // The same inputs as a real flow's record give the same rows (one renderer).
        let record = FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "com.apple.curl", executablePath: "/usr/bin/curl",
                                remoteHostname: "github.com", remoteEndpoint: "github.com:443", handling: .core)
        let real = DecisionChain.make(record: record, app: curl, info: FlowCoreInfo(rule: "DomainSuffix", rulePayload: "github.com",
                                                                                    chain: ["节点选择", "香港 Reality"]),
                                      activeSeconds: nil, ended: false)
        XCTAssertEqual(real.steps.map(\.name), RoutePreviewChain.make(host: "github.com", port: 443, network: .tcp,
                                                                      app: PreviewApp(id: curl.key, name: curl.name, identity: curl),
                                                                      result: result, policies: []).steps.map(\.name))
    }

    func testOtherAppIsNamedAndHasNoPolicyRow() {
        let result = RoutePreviewResult(handling: .core, rule: "GeoIP", rulePayload: "CN", chain: ["DIRECT"], outcome: "direct")
        let rows = lines(result, host: "baidu.com", app: PreviewApps.other)
        XCTAssertEqual(rows.first, "其他应用")
        XCTAssertEqual(rows.dropFirst().first, "CN|规则")
        XCTAssertEqual(rows.last, "直连|出口")
    }

    func testBlockedAndStrictRowsAreTheRealOnes() {
        XCTAssertEqual(lines(RoutePreviewResult(handling: .rejected, reason: FlowReason.blocked)), ["curl", "已拦截|应用策略"])
        XCTAssertEqual(lines(RoutePreviewResult(handling: .rejected, reason: FlowReason.strict)), ["curl", "已拦截|严格模式"])
        XCTAssertEqual(lines(RoutePreviewResult(handling: .rejected, reason: FlowReason.missingTarget)), ["curl", "目标已失效|应用策略"])
        let strictDirect = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "DIRECT"], outcome: "strict-direct")
        let rows = lines(strictDirect)
        XCTAssertEqual(rows.last, "已拦截|严格模式", "a strict app cut off at DIRECT is blocked, not a failure of the exit")
    }

    func testLocalNetworkAndModeRows() {
        XCTAssertEqual(lines(RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork), host: "192.168.1.1"),
                       ["curl", "直连|本地网络"])
        let global = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "香港 Reality"], outcome: "proxy", mode: "global")
        XCTAssertEqual(lines(global), ["curl", "全局|出站模式", "节点选择|策略组", "香港 Reality|节点"])
        let direct = RoutePreviewResult(handling: .core, rule: "Match", chain: ["DIRECT"], outcome: "direct", mode: "direct")
        XCTAssertEqual(lines(direct), ["curl", "直连|出站模式"])
    }

    func testUDPOutcomesCarryTheirWords() {
        let quic = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "香港 Reality"], outcome: "quic-blocked")
        XCTAssertEqual(lines(quic, network: .udp).last, "已拦截|QUIC")
        let none = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "美国 VLESS"], outcome: "udp-unsupported")
        XCTAssertNotEqual(lines(none, network: .udp).last, "美国 VLESS|节点", "the node that cannot carry UDP says so")
    }

    func testDestinationIsTheHostAndPortWithoutTimeOrTrafficRows() {
        let result = RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "香港 Reality"], outcome: "proxy")
        let name = RoutePreviewChain.make(host: "github.com", port: 8443, network: .tcp, app: PreviewApps.other, result: result, policies: [])
        XCTAssertEqual(name.destination, "github.com:8443")
        XCTAssertTrue(name.destinationIsHostname)
        XCTAssertNil(name.status)
        let literal = RoutePreviewChain.make(host: "::1", port: 443, network: .udp, app: PreviewApps.other, result: result, policies: [])
        XCTAssertEqual(literal.destination, "[::1]:443")
        XCTAssertEqual(literal.transport, "UDP")
        XCTAssertFalse(literal.destinationIsHostname)
    }

    // MARK: Search text and app choices

    func testQueryParsing() {
        XCTAssertEqual(RoutePreviewQuery.parse("github.com"), .init(host: "github.com", port: nil))
        XCTAssertEqual(RoutePreviewQuery.parse(" github.com:8443 "), .init(host: "github.com", port: 8443))
        XCTAssertEqual(RoutePreviewQuery.parse("192.168.1.1"), .init(host: "192.168.1.1", port: nil))
        XCTAssertEqual(RoutePreviewQuery.parse("192.168.1.1:80"), .init(host: "192.168.1.1", port: 80))
        XCTAssertEqual(RoutePreviewQuery.parse("::1"), .init(host: "::1", port: nil))
        XCTAssertEqual(RoutePreviewQuery.parse("[::1]:8080"), .init(host: "::1", port: 8080))
        XCTAssertEqual(RoutePreviewQuery.parse("fd7a:115c:a1e0::1"), .init(host: "fd7a:115c:a1e0::1", port: nil))
        XCTAssertEqual(RoutePreviewQuery.parse("例子.中国"), .init(host: "例子.中国", port: nil))
        for text in ["", "Chrome", "chrome helper", "github", "github.com/path", "https://github.com", "github.com:0",
                     "github.com:99999", "github.com:abc", "1.2.3", "1.2.3.4.5", "999.1.1.1", "a..com", "-a.com", "a.com:", "[::1", "tab\tx.com"] {
            XCTAssertNil(RoutePreviewQuery.parse(text), text)
        }
    }

    func testAppChoicesListPolicyAppsThenRecentThenOther() {
        let safari = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "com.apple.Safari",
                                                    executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
                                                    appBundlePath: "/Applications/Safari.app", appBundleIdentifier: "com.apple.Safari"),
                                 home: "/Users/x")
        let chromeHelper = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "com.google.Chrome.helper",
                                                          executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Helper",
                                                          appBundlePath: "/Applications/Google Chrome.app",
                                                          appBundleIdentifier: "com.google.Chrome"), home: "/Users/x")
        let unknown = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "mystery"), home: "/Users/x")
        let policies = [policy(.direct)]
        let options = PreviewApps.options(policies: policies, recent: [chromeHelper, safari, curl, unknown])
        XCTAssertEqual(options.map(\.name), ["Chrome", "Safari", "curl", "其他应用"], "the policy's app once, no unattributed flows, 其他应用 last")
        XCTAssertEqual(options.last, PreviewApps.other)
        XCTAssertNil(PreviewApps.other.identity)

        // The default is the 连接 page's app filter when it names one of the options.
        XCTAssertEqual(PreviewApps.defaultID(filter: nil, policies: policies, options: options), PreviewApps.otherID)
        XCTAssertEqual(PreviewApps.defaultID(filter: AppFilter(id: "com.apple.Safari", name: "Safari"), policies: policies, options: options),
                       "com.apple.Safari")
        XCTAssertEqual(PreviewApps.defaultID(filter: AppFilter(id: "bundle:com.google.Chrome", name: "Chrome", key: "x", policyID: "bundle:com.google.Chrome"),
                                             policies: policies, options: options), "com.google.Chrome")
        XCTAssertEqual(PreviewApps.defaultID(filter: AppFilter(id: "gone", name: "Gone"), policies: policies, options: options), PreviewApps.otherID)
    }

    func testRequestIdentityCarriesTheVerifiedSigningIdentity() {
        let tool = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: "com.anthropic.claude-code",
                                                  executablePath: "/x/claude", teamIdentifier: "Q6L2SF6YDW",
                                                  verifiedSigningIdentifier: "com.anthropic.claude-code"), home: "/Users/x")
        let identity = PreviewApps.requestIdentity(tool)
        XCTAssertEqual(identity?.signed, SignedIdentity(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW"))
        XCTAssertEqual(identity?.executablePath, "/x/claude")
        XCTAssertNil(PreviewApps.requestIdentity(nil))
    }

    /// The port field's text (committed by 诊断 as well as by Return) is a port or nothing; the wiring itself is view-only.
    func testPortFieldTextIsAValidPortOrNothing() {
        XCTAssertEqual(RoutePreviewQuery.port(fromField: "8443"), 8443)
        XCTAssertEqual(RoutePreviewQuery.port(fromField: " 443 "), 443)
        XCTAssertEqual(RoutePreviewQuery.port(fromField: "65535"), 65535)
        for bad in ["", "0", "65536", "-1", "80a", "https"] { XCTAssertNil(RoutePreviewQuery.port(fromField: bad), bad) }
    }
}
