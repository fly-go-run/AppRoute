import XCTest
import os

/// NT1 (docs/specs/NT1-test-before-adding.md): the message and its reply, the extension's handler, what a row shows, the add
/// sheet's concurrency limit and its session.
final class NodeTestTests: XCTestCase {
    private let link = "vless://11111111-1111-1111-1111-111111111111@hk.example.com:443?security=reality&sni=www.example.com&pbk=KEY&sid=ab#HK"

    // MARK: Message

    func testMessageRoundTripsAndOlderExtensionsRefuseIt() throws {
        let data = try ProviderExchange.nodeTestRequest(links: [link, "ss://x@y:1"])
        guard case let .testNodes(links) = try JSONDecoder().decode(ProviderMessage.self, from: data) else { return XCTFail("wrong message") }
        XCTAssertEqual(links, [link, "ss://x@y:1"])
        XCTAssertTrue(ProviderMessageProcessor.isNodeTest(data))
        XCTAssertFalse(ProviderMessageProcessor.isPreview(data))
        // A message about a link elsewhere in the body is not a node test (the key is checked at the start).
        XCTAssertFalse(ProviderMessageProcessor.isNodeTest(try ProviderExchange.configurationRequest(
            shareLinks: "", rules: "testNodes", profile: nil, policies: [], mode: .rule)))
        // An extension that predates the message answers its generic refusal, which the app shows as 无法测试.
        let refusal = try JSONEncoder().encode(ProviderReply(ok: false, error: "无法识别的消息"))
        XCTAssertNil(ProviderExchange.interpretNodeTests(refusal, count: 1))
        XCTAssertNil(ProviderExchange.interpretNodeTests(nil, count: 1))
        XCTAssertNil(ProviderExchange.interpretNodeTests(Data("not json".utf8), count: 1))
    }

    func testReplyIsDecodedTolerantly() throws {
        let json = #"{"ok":true,"missingTargets":[],"nodeTests":[{"index":1,"failure":"timeout","x":1},{"index":0,"ms":86}],"future":true}"#
        let results = try XCTUnwrap(ProviderExchange.interpretNodeTests(Data(json.utf8), count: 2))
        XCTAssertEqual(results, [NodeTestResult(index: 0, ms: 86), NodeTestResult(index: 1, failure: "timeout")])
        // The wrong number of results is no answer (a row would otherwise show another link's delay).
        XCTAssertNil(ProviderExchange.interpretNodeTests(Data(json.utf8), count: 3))
        // The core's own report: an odd entry is dropped, the rest stay.
        let report = try JSONDecoder().decode(CoreNodeTestReport.self, from: Data(#"{"results":[{"index":0,"ms":"x"},{"nope":1},{"index":2,"failure":"auth"}]}"#.utf8))
        XCTAssertEqual(report.results, [NodeTestResult(index: 0), NodeTestResult(index: 2, failure: "auth")])
    }

    // MARK: The extension's handler

    func testHandlerAnswersAndRefusesWithoutQuotingTheLink() throws {
        let data = try ProviderExchange.nodeTestRequest(links: [link])
        let answer = [NodeTestResult(index: 0, ms: 86)]
        let running = RoutingState(coreRunning: true)
        let ok = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, testNodes: { _ in answer })
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.nodeTests, answer)
        // A failing core is "无法测试", with nothing of the link in the reply.
        struct Boom: Error, LocalizedError { var errorDescription: String? { "boom \(String(describing: "11111111-1111"))" } }
        let failed = ProviderMessageHandler.process(data, state: running, reload: { _ in [] }, testNodes: { _ in throw Boom() })
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.error, "无法测试")
        XCTAssertNil(failed.nodeTests)
        let encoded = String(decoding: try JSONEncoder().encode(failed), as: UTF8.self)
        XCTAssertFalse(encoded.contains("11111111"))
        // Core down or starting: the core is not asked.
        for state in [RoutingState(coreRunning: false), { let s = RoutingState(coreRunning: true); s.setCoreStarting(true); return s }()] {
            var asked = false
            let reply = ProviderMessageHandler.process(data, state: state, reload: { _ in [] }, testNodes: { _ in asked = true; return answer })
            XCTAssertFalse(reply.ok)
            XCTAssertFalse(asked)
        }
        // Nothing to test, too many links or a huge one never reach the core.
        for links in [[], [String](repeating: "x", count: NodeTestLimits.maxLinks + 1), [String(repeating: "a", count: NodeTestLimits.maxLinkBytes + 1)]] {
            var asked = false
            let reply = ProviderMessageHandler.process(try ProviderExchange.nodeTestRequest(links: links), state: running, reload: { _ in [] },
                                                       testNodes: { _ in asked = true; return answer })
            XCTAssertFalse(reply.ok)
            XCTAssertFalse(asked)
        }
    }

    func testATestRunsOffTheSerialUpdateQueue() throws {
        final class Queue: @unchecked Sendable {
            var work: [@Sendable () -> Void] = []
            func add(_ item: @escaping @Sendable () -> Void) { work.append(item) }
        }
        let serial = Queue(), background = Queue()
        let processor = ProviderMessageProcessor(executor: { serial.add($0) }, background: { background.add($0) },
                                                 state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                 testNodes: { _ in [NodeTestResult(index: 0, ms: 5)] })
        let replies = OSAllocatedUnfairLock(initialState: [NodeTestResult]())
        processor.handle(try ProviderExchange.nodeTestRequest(links: [link])) { reply in
            replies.withLock { $0 = reply.nodeTests ?? [] }
        }
        XCTAssertTrue(serial.work.isEmpty, "a test takes seconds and must not hold the queue an apply waits on")
        XCTAssertEqual(background.work.count, 1)
        background.work.forEach { $0() }
        XCTAssertEqual(replies.withLock { $0 }, [NodeTestResult(index: 0, ms: 5)])
    }

    // MARK: What a row shows

    func testStateFromTheCoresAnswer() {
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, ms: 86)), .delay(86))
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "timeout")), .timeout)
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "handshake")), .failed("握手失败"))
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "auth")), .failed("认证失败"))
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "refused")), .failed("无法连接服务器"))
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "something new")), .failed("无法完成测试"))
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0)), .failed("无法完成测试"), "no delay and no reason is not a success")
        // The shared delay cell does the colours: slow and 超时 orange, a failure grey (DS3).
        XCTAssertEqual(NodeTestState.delay(1200).delayState.level, .slow)
        XCTAssertEqual(NodeTestState.timeout.delayState.level, .timeout)
        XCTAssertEqual(NodeTestState.failed("握手失败").delayState.text, "失败")
        XCTAssertEqual(NodeTestState.failed("握手失败").help, "握手失败")
        XCTAssertNil(NodeTestState.testing.delayState.text, "a spinner while it runs")
    }

    func testOnlyAFailureOfTheNodeUnchecksItsRow() {
        for state in [NodeTestState.failed("握手失败"), .failed("认证失败"), .failed("无法连接服务器"), .failed("无法解析服务器地址")] {
            XCTAssertTrue(state.isDefiniteFailure, "\(state)")
        }
        // A slow server, a test that could not run, a network that was down and a delay say nothing against the node.
        for state in [NodeTestState.timeout, .unavailable, .offline, .unknown, .testing, .delay(10)] {
            XCTAssertFalse(state.isDefiniteFailure, "\(state)")
        }
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "offline")), .offline)
        XCTAssertEqual(NodeTestState(NodeTestResult(index: 0, failure: "unknown")), .unknown)
    }

    func testCellLabelsForVoiceOver() {
        XCTAssertEqual(NodeTestState.testing.accessibilityLabel, "测试中")
        XCTAssertEqual(NodeTestState.failed("握手失败").accessibilityLabel, "失败，握手失败")
        XCTAssertNil(NodeTestState.delay(86).accessibilityLabel)
        XCTAssertNil(NodeTestState.timeout.accessibilityLabel)
    }

    // MARK: The add sheet's limit and session

    private final class InFlight: @unchecked Sendable {
        private let lock = NSLock()
        private var current = 0
        private(set) var peak = 0
        private(set) var started: [String] = []
        func begin(_ link: String) { lock.withLock { current += 1; peak = max(peak, current); started.append(link) } }
        func end() { lock.withLock { current -= 1 } }
    }

    @MainActor func testTenLinksRunFourAtATimeAndEachAnswerIsReported() async {
        let inFlight = InFlight()
        let links = (0..<10).map { "link-\($0)" }
        var reported: [String: NodeTestState] = [:]
        await NodeTestRunner.run(links: links, test: { link in
            inFlight.begin(link)
            try? await Task.sleep(for: .milliseconds(30))
            inFlight.end()
            return link == "link-3" ? .timeout : .delay(Int(link.dropFirst(5))! + 1)
        }, report: { link, state in reported[link] = state })
        XCTAssertEqual(inFlight.peak, NodeTestRunner.parallel)
        XCTAssertEqual(NodeTestRunner.parallel, 4)
        XCTAssertEqual(Set(reported.keys), Set(links))
        XCTAssertEqual(reported["link-3"], .timeout)
        XCTAssertEqual(reported["link-9"], .delay(10))
        XCTAssertEqual(Set(inFlight.started.prefix(4)), Set(links.prefix(4)), "the first four rows go first")
    }

    @MainActor func testFewerLinksThanTheLimitAndNone() async {
        let inFlight = InFlight()
        var count = 0
        await NodeTestRunner.run(links: ["a", "b"], test: { link in inFlight.begin(link); inFlight.end(); return .delay(1) },
                                 report: { _, _ in count += 1 })
        XCTAssertEqual(count, 2)
        await NodeTestRunner.run(links: [], test: { _ in XCTFail("nothing to test"); return .timeout }, report: { _, _ in XCTFail() })
    }

    @MainActor func testSessionShowsSpinnersThenResultsAndCancelDropsLateAnswers() async throws {
        let session = NodeTestSession()
        XCTAssertFalse(session.hasResults, "no column before a test")
        let gate = AsyncStream<Void>.makeStream()
        session.start(links: ["a", "b", "a"]) { link in
            for await _ in gate.stream { break }
            return .delay(link == "a" ? 10 : 20)
        }
        XCTAssertTrue(session.isRunning)
        XCTAssertEqual(session.states, ["a": .testing, "b": .testing], "a duplicate link is tested once")
        gate.continuation.yield()
        gate.continuation.yield()
        try await waitUntil { !session.isRunning }
        XCTAssertEqual(session.states, ["a": .delay(10), "b": .delay(20)])
        XCTAssertNil(session.state(of: nil))
        XCTAssertNil(session.state(of: "never tested"))

        // 取消 / closing the sheet: a test still running leaves no spinner behind, and its answer goes nowhere.
        let slow = NodeTestSession()
        let never = AsyncStream<Void>.makeStream()
        slow.start(links: ["x"]) { _ in
            for await _ in never.stream { break }
            return .delay(1)
        }
        XCTAssertTrue(slow.hasResults, "the 延迟 column exists once a test was started")
        slow.cancel()
        XCTAssertTrue(slow.hasResults, "and stays after 取消")
        XCTAssertFalse(slow.isRunning)
        XCTAssertTrue(slow.states.isEmpty)
        never.continuation.yield()
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertTrue(slow.states.isEmpty)
    }

    @MainActor func testRunningAgainReplacesTheEarlierRun() async throws {
        let session = NodeTestSession()
        let first = AsyncStream<Void>.makeStream()
        session.start(links: ["a"]) { _ in
            for await _ in first.stream { break }
            return .delay(1)
        }
        session.start(links: ["a"]) { _ in .delay(2) }
        try await waitUntil { !session.isRunning }
        first.continuation.yield()
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(session.states["a"], .delay(2), "the first run's late answer must not write over the second's")
    }

    // MARK: Rows

    func testOnlyAddableRowsCarryALinkToTest() {
        let list = NodeList(text: link)
        let rows = list.previewAdding([link, "ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@us.example.net:8388#US", "not a link"].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.isAddable), [false, true, false], "the first is already a node")
        XCTAssertNil(rows[0].linkForTesting)
        XCTAssertNotNil(rows[1].linkForTesting)
        XCTAssertNil(rows[2].linkForTesting)
        XCTAssertFalse("\(rows[1])".contains("secretpw"), "the link is not part of a row's description")
    }

    @MainActor private func waitUntil(_ condition: @MainActor () -> Bool) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("timed out")
    }
}
