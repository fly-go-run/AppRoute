import XCTest

/// LR2 (docs/specs/LR2-node-quality.md): on-demand quality decoding, formatting, request building, tile speed and store lifecycle.
@MainActor
final class NodeQualityTests: XCTestCase {
    private static let json = """
    {"attempts":5,"succeeded":4,"medianDelay":340,"minDelay":318,"maxDelay":372,"jitter":18,
     "downloadBytes":10485760,"downloadDurationMs":845,"downloadBps":12409183,"measuredAt":1796190000000}
    """

    private func decode(_ text: String = NodeQualityTests.json) throws -> NodeQuality {
        try JSONDecoder().decode(NodeQuality.self, from: Data(text.utf8))
    }

    func testDecodesFullAndPartialQualityAnswers() throws {
        let q = try decode()
        XCTAssertEqual(q.attempts, 5)
        XCTAssertEqual(q.succeeded, 4)
        XCTAssertEqual(q.lossPercent, 20)
        XCTAssertEqual(q.lossText, "20%")
        XCTAssertEqual(q.lossHelp, "5 次探测中 1 次无响应")
        XCTAssertEqual(q.medianDelayState, .milliseconds(340))
        XCTAssertEqual(q.medianDelayHelp, "4 次响应中位数，范围 318–372 ms")
        XCTAssertEqual(q.jitterText, "18 ms")
        XCTAssertEqual(q.downloadSpeedText, "12.4 MB/s")
        XCTAssertTrue(q.downloadHelp.contains("经当前节点测得，含节点到测速站链路"))
        XCTAssertEqual(q.measuredDate, Date(timeIntervalSince1970: 1_796_190_000))

        // Zero jitter is preserved as "0 ms", and total failure leaves optional fields nil.
        let clean = try decode(#"{"attempts":5,"succeeded":5,"medianDelay":80,"jitter":0,"measuredAt":1000}"#)
        XCTAssertEqual(clean.lossPercent, 0)
        XCTAssertEqual(clean.lossHelp, "5 次探测均响应")
        XCTAssertEqual(clean.jitterText, "0 ms")
        XCTAssertNil(clean.downloadSpeedText)

        let dead = try decode(#"{"attempts":5,"succeeded":0,"measuredAt":1000}"#)
        XCTAssertEqual(dead.lossPercent, 100)
        XCTAssertEqual(dead.lossHelp, "5 次探测均无响应")
        XCTAssertNil(dead.medianDelayState)
        XCTAssertNil(dead.jitterText)
        XCTAssertNil(dead.downloadSpeedText)
    }

    func testQualityRequestEncodesNodeSegmentAndReadsAnswer() async throws {
        let client = ControllerClient(port: 19190, secret: "s3cret") { _ in throw URLError(.cancelled) }
        let req = client.qualityRequest(node: "日本/东京 #1")
        XCTAssertEqual(req.httpMethod, "GET")
        XCTAssertEqual(req.url?.host, "127.0.0.1")
        XCTAssertEqual(req.url?.path(percentEncoded: true), "/proxies/%E6%97%A5%E6%9C%AC%2F%E4%B8%9C%E4%BA%AC%20%231/quality")
        XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")

        func stub(status: Int, body: String = "") -> ControllerClient {
            ControllerClient(port: 1, secret: "s") { request in
                (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
            }
        }
        let found = try await stub(status: 200, body: Self.json).quality(of: "a")
        XCTAssertEqual(found?.downloadSpeedText, "12.4 MB/s")
        let notTestable = try await stub(status: 400, body: #"{"message":"Cannot be tested"}"#).quality(of: "G")
        XCTAssertNil(notTestable)
        do {
            _ = try await stub(status: 504, body: #"{"message":"Timeout"}"#).quality(of: "a")
            XCTFail("504 must throw")
        } catch ControllerError.unexpectedStatus(let code) {
            XCTAssertEqual(code, 504)
        }
    }

    func testTileCarriesDownloadSpeedOnlyWhileServing() {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        let row = NodeRow(name: "a", type: "VLESS", delay: .milliseconds(80), isCurrent: false, isTestable: true, downloadSpeed: "12.4 MB/s")
        XCTAssertEqual(NodeTile.make(row, groups: [], protocols: index, showsDelay: true).downloadSpeed, "12.4 MB/s")
        XCTAssertNil(NodeTile.make(row, groups: [], protocols: index, showsDelay: false).downloadSpeed)
    }

    private final class MockAPI: ControllerAPI, @unchecked Sendable {
        var answer: NodeQuality?
        var fails = false
        let gate = AsyncStream<Void>.makeStream()
        var waitForGate = false

        func proxies() async throws -> ProxiesResponse {
            let json = #"{"proxies":{"S":{"name":"S","type":"Selector","now":"a","all":["a","DIRECT"],"history":[]},"a":{"name":"a","type":"Vless","history":[]},"DIRECT":{"name":"DIRECT","type":"Direct","history":[]}}}"#
            return try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        }
        func select(group: String, node: String) async throws {}
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { ConnectionsResponse(connections: [], uploadTotal: 0, downloadTotal: 0) }
        func ruleProviders() async throws -> RuleProvidersResponse { throw URLError(.cancelled) }
        func updateRuleProvider(name: String) async throws {}
        func quality(of node: String) async throws -> NodeQuality? {
            if waitForGate { for await _ in gate.stream { break } }
            if fails { throw ControllerError.unexpectedStatus(503) }
            return answer
        }
    }

    func testStoreRecordsQualityUpdatesDelayAndDropsStaleAnswerOnNetworkChange() async throws {
        let api = MockAPI()
        api.answer = try decode()
        let store = NodeStore()
        await store.refresh(api: api)

        await store.testQuality(of: "a", api: api)
        XCTAssertEqual(store.quality(of: "a")?.downloadSpeedText, "12.4 MB/s")
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(340))
        XCTAssertEqual(store.groups.first?.rows.first { $0.name == "a" }?.downloadSpeed, "12.4 MB/s")
        XCTAssertTrue(store.testingQualities.isEmpty)
        XCTAssertFalse(store.failedQualities.contains("a"))

        // Failure keeps the previous quality result and marks failedQualities.
        api.fails = true
        await store.testQuality(of: "a", api: api)
        XCTAssertEqual(store.quality(of: "a")?.downloadSpeedText, "12.4 MB/s")
        XCTAssertTrue(store.failedQualities.contains("a"))

        // Network change clears stored quality and drops an in-flight answer from the old network.
        api.fails = false
        api.waitForGate = true
        store.networkChanged()
        XCTAssertNil(store.quality(of: "a"))
        XCTAssertNil(store.groups.first?.rows.first { $0.name == "a" }?.downloadSpeed)
        XCTAssertTrue(store.failedQualities.isEmpty)

        let pending = Task { await store.testQuality(of: "a", api: api) }
        while !store.testingQualities.contains("a") { await Task.yield() }
        store.networkChanged()
        api.gate.continuation.yield()
        await pending.value
        XCTAssertNil(store.quality(of: "a"), "late answer from old network must be ignored")
        XCTAssertTrue(store.testingQualities.isEmpty)
    }
}
