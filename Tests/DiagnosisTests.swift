import XCTest
import os

/// DG1 (docs/specs/DG1-diagnose.md): the message, the extension's routing of a diagnose request per policy, the handler, the words of
/// the 诊断 section and the model that drives it.
final class DiagnosisTests: XCTestCase {
    private func request(_ host: String = "github.com", port: UInt16 = 443, network: String = "tcp",
                         identity: RoutePreviewIdentity? = nil) -> RoutePreviewRequest {
        RoutePreviewRequest(host: host, port: port, network: network, identity: identity)
    }

    private let chrome = RoutePreviewIdentity(executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                              bundleIdentifier: "com.google.Chrome", signingIdentifier: "com.google.Chrome")

    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"), displayName: "Chrome",
                  action: action, strict: strict)
    }

    private let probeSteps = [
        DiagnosisStep(step: "dns", outcome: "by-node"),
        DiagnosisStep(step: "node", outcome: "ok", ms: 86),
        DiagnosisStep(step: "target", outcome: "ok", ms: 230, detail: "403"),
    ]

    // MARK: Message

    func testMessageRoundTripsAndOlderExtensionsRefuseIt() throws {
        let data = try ProviderExchange.diagnoseRequest(request(identity: chrome))
        guard case let .diagnose(decoded) = try JSONDecoder().decode(ProviderMessage.self, from: data) else { return XCTFail("wrong message") }
        XCTAssertEqual(decoded, request(identity: chrome))
        // A diagnosis runs off the serial update queue like a preview; no other message is mistaken for one.
        XCTAssertTrue(ProviderMessageProcessor.isPreview(data))
        XCTAssertFalse(ProviderMessageProcessor.isPreview(try ProviderExchange.configurationRequest(
            shareLinks: "", rules: "diagnose", profile: nil, policies: [], mode: .rule)))
        // An extension that predates the message answers its generic refusal, which the app reads as "no diagnosis".
        let refusal = try JSONEncoder().encode(ProviderReply(ok: false, error: "无法识别的消息"))
        XCTAssertNil(ProviderExchange.interpretDiagnosis(refusal))
        XCTAssertNil(ProviderExchange.interpretDiagnosis(nil))
        XCTAssertNil(ProviderExchange.interpretDiagnosis(Data("not json".utf8)))
        // And an older app's reply without a diagnosis is the same.
        XCTAssertNil(ProviderExchange.interpretDiagnosis(try JSONEncoder().encode(ProviderReply(ok: true))))
    }

    func testReplyAndCoreReportAreDecodedTolerantly() throws {
        let json = #"""
        {"ok":true,"missingTargets":[],"diagnosis":{"preview":{"handling":"core","rule":"Match","chain":["节点选择","香港"],"future":1},
         "steps":[{"step":"policy","outcome":"ok"},{"step":"dns","outcome":"by-node","ms":0},
                  {"step":"target","outcome":"ok","ms":12,"detail":"","extra":true},{"outcome":"ok"}]},"future":true}
        """#
        let result = try XCTUnwrap(ProviderExchange.interpretDiagnosis(Data(json.utf8)))
        XCTAssertEqual(result.preview.chain, ["节点选择", "香港"])
        // A step without a name stays (the app shows it as a failure); empty detail and zero time are absent.
        XCTAssertEqual(result.steps.map(\.step), ["policy", "dns", "target", ""])
        XCTAssertNil(result.steps[1].ms)
        XCTAssertNil(result.steps[2].detail)
        XCTAssertEqual(result.steps[2].ms, 12)

        // The core's own report: the route is read as a preview and steps without a name are dropped.
        let core = #"{"rule":"InUser","payload":"x","candidateChain":["a","b"],"outcome":"proxy","steps":[{"step":"node","outcome":"timeout","ms":5000},{"ms":3}]}"#
        let report = try JSONDecoder().decode(CoreDiagnosisReport.self, from: Data(core.utf8))
        XCTAssertEqual(report.route, CorePreviewReport(rule: "InUser", payload: "x", candidateChain: ["a", "b"], outcome: "proxy"))
        XCTAssertEqual(report.steps, [DiagnosisStep(step: "node", outcome: "timeout", ms: 5000)])
        let bare = try JSONDecoder().decode(CoreDiagnosisReport.self, from: Data(#"{"outcome":"reject","steps":"x"}"#.utf8))
        XCTAssertEqual(bare.route.outcome, "reject")
        XCTAssertEqual(bare.steps, [])
    }

    // MARK: The extension's routing

    private final class CoreSpy {
        var calls: [(host: String, port: UInt16, identity: CoreIdentity, flags: UInt32, timeoutMs: Int)] = []
        var report = CoreDiagnosisReport(route: CorePreviewReport(rule: "Match", payload: "", candidateChain: ["节点选择", "香港"], outcome: "proxy"),
                                         steps: [])
        var error: Error?
        lazy var core: RoutePreviewDecision.DiagnoseCore = { [self] host, port, identity, flags, timeoutMs in
            calls.append((host, port, identity, flags, timeoutMs))
            if let error { throw error }
            return report
        }
    }

    private func diagnose(_ request: RoutePreviewRequest, policies: [AppPolicy] = [], paused: Bool = false, coreRunning: Bool = true,
                          missing: [String] = [], spy: CoreSpy) throws -> DiagnosisResult {
        let state = RoutingState(policies: policies, paused: paused, coreRunning: coreRunning, missingTargets: missing)
        return try RoutePreviewDecision.diagnose(request, snapshot: state.snapshot, fakeIPRange: nil, core: spy.core)
    }

    func testAnAppWithoutAPolicyIsDiagnosedAsOtherAppWithTheRulesRoute() throws {
        let spy = CoreSpy()
        spy.report.steps = probeSteps
        let result = try diagnose(request(), spy: spy)
        XCTAssertEqual(result.steps, [.allowed] + probeSteps)
        XCTAssertEqual(result.preview, RoutePreviewResult(handling: .core, rule: "Match", rulePayload: "", chain: ["节点选择", "香港"], outcome: "proxy"))
        XCTAssertEqual(spy.calls.count, 1)
        XCTAssertEqual(spy.calls.first?.identity, RoutePreviewDecision.otherApp)
        XCTAssertEqual(spy.calls.first?.flags, 0)
        XCTAssertEqual(spy.calls.first?.host, "github.com")
        XCTAssertEqual(spy.calls.first?.port, 443)
        XCTAssertEqual(spy.calls.first?.timeoutMs, 15_000)
    }

    func testAStrictAppIsDiagnosedWithItsStrictFlag() throws {
        let spy = CoreSpy()
        spy.report.steps = probeSteps
        _ = try diagnose(request(identity: chrome), policies: [policy(.proxy(target: "节点选择"), strict: true)], spy: spy)
        XCTAssertEqual(spy.calls.first?.flags, FlowDecision.CoreFlowFlags.strict)
        XCTAssertEqual(spy.calls.first?.identity.user, "com.google.Chrome")
        // Not strict: no flag.
        let loose = CoreSpy()
        _ = try diagnose(request(identity: chrome), policies: [policy(.proxy(target: "节点选择"))], spy: loose)
        XCTAssertEqual(loose.calls.first?.flags, 0)
    }

    func testClosedRoutesDialNothing() throws {
        // 拦截, a strict app without a target (missing) and a strict app while routing is paused: the policy step is the answer.
        let cases: [(AppPolicy, Bool, [String], FlowHandling, String)] = [
            (policy(.block), false, [], .rejected, FlowReason.blocked),
            (policy(.proxy(target: "旧组"), strict: true), false, ["旧组"], .rejected, FlowReason.missingTarget),
            (policy(.proxy(target: "节点选择"), strict: true), true, [], .rejected, FlowReason.strict),
        ]
        for (policy, paused, missing, handling, reason) in cases {
            let spy = CoreSpy()
            let result = try diagnose(request(identity: chrome), policies: [policy], paused: paused, missing: missing, spy: spy)
            XCTAssertEqual(result.steps, [.blocked], reason)
            XCTAssertEqual(result.preview, RoutePreviewResult(handling: handling, reason: reason))
            XCTAssertTrue(spy.calls.isEmpty, "\(reason): nothing is dialled")
        }
    }

    func testARouteTheCoreClosesIsABlockedPolicyToo() throws {
        for outcome in ["reject", "strict-direct"] {
            let spy = CoreSpy()
            spy.report = CoreDiagnosisReport(route: CorePreviewReport(rule: "InUser", candidateChain: ["公司网络", "DIRECT"], outcome: outcome), steps: [])
            let result = try diagnose(request(identity: chrome), policies: [policy(.proxy(target: "公司网络"), strict: true)], spy: spy)
            XCTAssertEqual(result.steps, [.blocked], outcome)
            XCTAssertEqual(result.preview.outcome, outcome)
        }
    }

    func testDirectAppAndLocalNetworkAreDialledDirectByTheCore() throws {
        // 直连: the system would carry the flow, so the extension dials it itself, with the direct flag and no rules.
        let spy = CoreSpy()
        spy.report.steps = [DiagnosisStep(step: "target", outcome: "ok", ms: 40, detail: "200")]
        let direct = try diagnose(request(identity: chrome), policies: [policy(.direct)], spy: spy)
        XCTAssertEqual(direct.steps, [.allowed] + spy.report.steps)
        XCTAssertEqual(direct.preview, RoutePreviewResult(handling: .direct, reason: nil))
        XCTAssertEqual(spy.calls.first?.flags, FlowDecision.CoreFlowFlags.direct)
        // The local network goes direct for a strict app too, and keeps no strict flag (a strict direct flow is not allowed).
        let local = CoreSpy()
        let result = try diagnose(request("192.168.1.1", identity: chrome),
                                  policies: [policy(.proxy(target: "节点选择"), strict: true)], spy: local)
        XCTAssertEqual(result.preview, RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork))
        XCTAssertEqual(local.calls.first?.flags, FlowDecision.CoreFlowFlags.direct)
        // 拦截 beats the local network exception.
        let blocked = CoreSpy()
        XCTAssertEqual(try diagnose(request("192.168.1.1", identity: chrome), policies: [policy(.block)], spy: blocked).steps, [.blocked])
        XCTAssertTrue(blocked.calls.isEmpty)
    }

    func testUDPIsNotDiagnosedAndAFailingCoreIsNeverAVerdict() {
        let spy = CoreSpy()
        XCTAssertThrowsError(try diagnose(request(network: "udp"), spy: spy))
        XCTAssertTrue(spy.calls.isEmpty)
        struct Boom: Error {}
        spy.error = Boom()
        XCTAssertThrowsError(try diagnose(request(), spy: spy))
        XCTAssertThrowsError(try diagnose(request(identity: chrome), policies: [policy(.direct)], spy: spy))
    }

    // MARK: Handler

    func testHandlerAnswersWithTheDiagnosisAndRefusesWhenItCannot() throws {
        let data = try ProviderExchange.diagnoseRequest(request())
        let answer = DiagnosisResult(preview: RoutePreviewResult(handling: .core, rule: "Match", outcome: "proxy"), steps: [.allowed] + probeSteps)
        let running = RoutingState(coreRunning: true)
        let ok = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, diagnose: { _, _ in answer })
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.diagnosis, answer)
        XCTAssertNil(ok.preview)
        XCTAssertNotNil(ok.status, "every reply carries the status")
        // A failing core is "无法诊断", with nothing of the host in it.
        struct Boom: Error {}
        let failed = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, diagnose: { _, _ in throw Boom() })
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.error, "无法诊断")
        XCTAssertNil(failed.diagnosis)
        // Core down or starting: the core is not asked.
        for state in [RoutingState(coreRunning: false), { let s = RoutingState(coreRunning: true); s.setCoreStarting(true); return s }()] {
            var asked = false
            let reply = ProviderMessageHandler.process(data, state: state, reload: { _ in [] }, diagnose: { _, _ in asked = true; return answer })
            XCTAssertFalse(reply.ok)
            XCTAssertFalse(asked)
        }
        // An invalid request and a UDP request never reach the decision.
        for bad in [request("a b.com"), request(network: "udp")] {
            var asked = false
            let refused = ProviderMessageHandler.process(try JSONEncoder().encode(ProviderMessage.diagnose(bad)), state: running, reload: { _ in [] },
                                                         diagnose: { _, _ in asked = true; return answer })
            XCTAssertFalse(refused.ok)
            XCTAssertFalse(asked)
        }
    }

    func testADiagnosisRunsOffTheSerialUpdateQueue() throws {
        final class Queue: @unchecked Sendable {
            var work: [@Sendable () -> Void] = []
            func add(_ item: @escaping @Sendable () -> Void) { work.append(item) }
        }
        let serial = Queue(), background = Queue()
        let processor = ProviderMessageProcessor(executor: { serial.add($0) }, background: { background.add($0) },
                                                 state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                 diagnose: { _, _ in DiagnosisResult(preview: RoutePreviewResult(handling: .direct), steps: [.allowed]) })
        let replies = OSAllocatedUnfairLock(initialState: 0)
        processor.handle(try ProviderExchange.diagnoseRequest(request())) { reply in
            XCTAssertEqual(reply.diagnosis?.steps, [.allowed])
            replies.withLock { $0 += 1 }
        }
        XCTAssertTrue(serial.work.isEmpty, "a probe of up to 15 s must not hold the queue an apply or a switch waits on")
        XCTAssertEqual(background.work.count, 1)
        background.work.forEach { $0() }
        XCTAssertEqual(replies.withLock { $0 }, 1)
    }

    // MARK: Words

    private func rows(_ steps: [DiagnosisStep]) -> [DiagnosisRow] {
        DiagnosisPresentation.rows(for: DiagnosisResult(preview: RoutePreviewResult(handling: .core), steps: steps))
    }

    func testAHealthyNodeRouteReadsStepByStep() {
        let rows = rows([.allowed] + probeSteps)
        XCTAssertEqual(rows.map(\.name), ["策略", "域名解析", "节点", "目标"])
        XCTAssertEqual(rows.map(\.word), ["允许", "由节点解析", "86 ms", "可以访问"])
        XCTAssertEqual(rows.last?.time, "230 ms")
        // Any HTTP answer is reachable; the status is in the tooltip.
        XCTAssertEqual(rows.last?.help, "HTTP 403")
        // A run that got through has an answer too: the target's word, with the time grey beside it.
        XCTAssertEqual(rows.map(\.isAnswer), [false, false, false, true])
        // No fallback group in the route: the node row says nothing more.
        XCTAssertNil(rows[2].help)
    }

    func testTheFirstFailingStepIsTheAnswer() {
        let cases: [(DiagnosisStep, String)] = [
            (DiagnosisStep(step: "node", outcome: "unreachable", ms: 5000), "无法连接"),
            (DiagnosisStep(step: "node", outcome: "handshake", ms: 80), "握手失败"),
            (DiagnosisStep(step: "node", outcome: "timeout", ms: 5000), "超时"),
            (DiagnosisStep(step: "dns", outcome: "failed", ms: 30), "解析失败"),
            (DiagnosisStep(step: "target", outcome: "refused", ms: 4), "连接被拒绝"),
            (DiagnosisStep(step: "target", outcome: "timeout", ms: 5000), "超时"),
            (DiagnosisStep(step: "target", outcome: "tls", ms: 90), "TLS 失败"),
            (DiagnosisStep(step: "target", outcome: "http5xx", ms: 90, detail: "503"), "目标返回 503"),
            (DiagnosisStep(step: "target", outcome: "failed", ms: 90), "连接失败"),
            (DiagnosisStep(step: "future", outcome: "whatever"), "失败"),
        ]
        for (step, word) in cases {
            let rows = rows([.allowed, step])
            XCTAssertEqual(rows.last?.word, word, "\(step)")
            XCTAssertEqual(rows.last?.isAnswer, true, "\(step)")
            XCTAssertNil(rows.last?.time, "a failed step's time is not shown")
            XCTAssertEqual(rows.first?.isAnswer, false)
        }
        // Only the first failure is the answer.
        let twice = rows([.allowed, DiagnosisStep(step: "node", outcome: "timeout"), DiagnosisStep(step: "target", outcome: "failed")])
        XCTAssertEqual(twice.map(\.isAnswer), [false, true, false])
    }

    func testTheNodeRowSaysWhenTheRealConnectionWouldFallBack() {
        // A non-strict app's route goes through its hidden fallback group: the diagnosis dials the selected node only.
        let fallback = DiagnosisResult(preview: RoutePreviewResult(handling: .core, chain: ["流媒体 · 可回退", "流媒体", "日本"], outcome: "proxy"),
                                       steps: [.allowed] + probeSteps)
        let rows = DiagnosisPresentation.rows(for: fallback)
        XCTAssertEqual(rows[2].help, "实际连接会改用自动选择或直连")
        XCTAssertNil(rows[1].help)
        XCTAssertEqual(rows[3].help, "HTTP 403")
        // A strict app has no fallback group.
        let strict = DiagnosisResult(preview: RoutePreviewResult(handling: .core, chain: ["流媒体", "日本"], outcome: "proxy"), steps: fallback.steps)
        XCTAssertNil(DiagnosisPresentation.rows(for: strict)[2].help)
    }

    func testABlockedRouteSaysSoWithTheChainsReason() {
        let blocked = DiagnosisPresentation.rows(for: DiagnosisResult(preview: RoutePreviewResult(handling: .rejected), steps: [.blocked]),
                                                 blockedHelp: "已设为拦截")
        XCTAssertEqual(blocked, [DiagnosisRow(id: "policy", name: "策略", word: "已拦截", time: nil, help: "已设为拦截", isAnswer: true)])
    }

    func testDirectRouteShowsTheLookupTime() {
        let rows = rows([.allowed, DiagnosisStep(step: "dns", outcome: "ok", ms: 12), DiagnosisStep(step: "target", outcome: "ok", ms: 86, detail: "200")])
        XCTAssertEqual(rows.map(\.word), ["允许", "12 ms", "可以访问"])
    }

    func testNetworkProblemsAreNamedWithTheSameWordsAsTheProblemList() {
        XCTAssertEqual(DiagnosisPresentation.networkRow(.needsLogin)?.word, "需要登录 Wi-Fi")
        // The row is named 网络, so its word is 不可用, not the list's 网络不可用.
        XCTAssertEqual(DiagnosisPresentation.networkRow(.offline)?.word, "不可用")
        XCTAssertEqual(DiagnosisPresentation.networkRow(.noInternet)?.word, "不可用")
        XCTAssertEqual(DiagnosisPresentation.networkRow(.needsLogin)?.isAnswer, true)
        for state in [ExtensionNetworkState.online, .asleep, .checking, nil] {
            XCTAssertNil(DiagnosisPresentation.networkRow(state))
        }
    }

    // MARK: Model and request

    @MainActor func testModelRunsAndDropsAnOlderAnswer() async throws {
        let model = DiagnosisModel()
        XCTAssertFalse(model.hasOutcome)
        model.run(request: request(), network: .online, blockedHelp: { _ in nil }, send: { _ in
            try? await Task.sleep(for: .milliseconds(300))
            return DiagnosisResult(preview: RoutePreviewResult(handling: .core), steps: [.allowed, DiagnosisStep(step: "node", outcome: "timeout")])
        })
        XCTAssertTrue(model.isRunning)
        // A newer question replaces it; the older answer arriving later changes nothing.
        let probeSteps = self.probeSteps
        model.run(request: request(), network: .online, blockedHelp: { _ in nil }, send: { _ in
            DiagnosisResult(preview: RoutePreviewResult(handling: .core), steps: [.allowed] + probeSteps)
        })
        try await Task.sleep(for: .milliseconds(100))
        guard case let .done(rows) = model.phase else { return XCTFail("\(model.phase)") }
        XCTAssertEqual(rows.last?.word, "可以访问")
        try await Task.sleep(for: .milliseconds(400))
        guard case let .done(after) = model.phase else { return XCTFail("\(model.phase)") }
        XCTAssertEqual(after, rows)
        XCTAssertTrue(model.hasOutcome)
        model.clear()
        XCTAssertEqual(model.phase, .idle)
    }

    @MainActor func testAKnownNetworkProblemIsTheAnswerAndNothingIsSent() async {
        let model = DiagnosisModel()
        var sent = false
        model.run(request: request(), network: .needsLogin, blockedHelp: { _ in nil }, send: { _ in sent = true; return nil })
        XCTAssertEqual(model.phase, .done([DiagnosisPresentation.networkRow(.needsLogin)!]))
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(sent, "no probe runs while the Wi-Fi wants a login")
    }

    @MainActor func testNoAnswerIsFailedNotAGuess() async throws {
        let model = DiagnosisModel()
        model.run(request: request(), network: .online, blockedHelp: { _ in nil }, send: { _ in nil })
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(model.phase, .failed)
        XCTAssertTrue(model.hasOutcome)
    }

    func testEndpointSplit() {
        XCTAssertEqual(ConnectionRow.split(endpoint: "93.184.216.34:443")?.host, "93.184.216.34")
        XCTAssertEqual(ConnectionRow.split(endpoint: "93.184.216.34:443")?.port, 443)
        XCTAssertEqual(ConnectionRow.split(endpoint: "[2001:db8::1]:8443")?.host, "2001:db8::1")
        XCTAssertEqual(ConnectionRow.split(endpoint: "[2001:db8::1]:8443")?.port, 8443)
        XCTAssertNil(ConnectionRow.split(endpoint: nil))
        XCTAssertNil(ConnectionRow.split(endpoint: "no-port"))
        XCTAssertNil(ConnectionRow.split(endpoint: "host:0"))
    }
}
