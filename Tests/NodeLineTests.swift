import XCTest

/// LR1 (docs/specs/LR1-node-line.md): the controller's answer, the request, what a tile says, and when the store asks.
@MainActor
final class NodeLineTests: XCTestCase {
    private static let json = """
    {"line":"CN2 GIA","isp":"电信","rtt":159,"measuredAt":1788000000000,"stations":[
      {"name":"本地网络","rtt":8,"hops":["192.168.100.1","192.168.1.1"]},
      {"name":"电信 CN2","rtt":170,"hops":["59.43.46.82"]},
      {"name":"hk.example.com","rtt":159,"hops":["198.51.100.28"]}]}
    """

    private func decode(_ text: String = NodeLineTests.json) throws -> NodeLine {
        try JSONDecoder().decode(NodeLine.self, from: Data(text.utf8))
    }

    func testTheAnswerIsDecodedWithOptionalFieldsMissing() throws {
        let line = try decode()
        XCTAssertEqual(line.line, "CN2 GIA")
        XCTAssertEqual(line.isp, "电信")
        XCTAssertEqual(line.rtt, 159)
        XCTAssertEqual(line.routeStations.map(\.name), ["本地网络", "电信 CN2"])
        XCTAssertEqual(line.serverStation?.name, "hk.example.com")
        XCTAssertEqual(line.rttText(of: line.routeStations[0]), "8 ms")
        XCTAssertEqual(line.routeStations[0].hopsHelp, "192.168.100.1\n192.168.1.1")
        XCTAssertEqual(line.measuredDate, Date(timeIntervalSince1970: 1_788_000_000))
        // An unreached server has no round trip and no ISP when no backbone was seen.
        let bare = try decode(#"{"line":"未识别","measuredAt":1,"stations":[{"name":"1.2.3.4","hops":["1.2.3.4"]}]}"#)
        XCTAssertNil(bare.isp)
        XCTAssertNil(bare.rtt)
        XCTAssertNil(bare.serverStation?.rtt)
    }

    func testPassedStationsAreTheRouteWithoutTheServerAndWithoutAContradictingNumber() throws {
        let line = try decode()
        // 本地网络 and 电信 CN2: the server is not one of them, and 电信 CN2 (170 ms) answered slower than the server (159 ms).
        XCTAssertEqual(line.passedStations.map(\.name), ["本地网络", "电信 CN2"])
        XCTAssertEqual(line.rttText(of: line.passedStations[0]), "8 ms")
        XCTAssertNil(line.rttText(of: line.passedStations[1]))
        // Only the local network: nothing worth a section.
        let local = try decode(#"{"line":"未识别","rtt":80,"measuredAt":1,"stations":[{"name":"本地网络","rtt":3,"hops":["192.168.1.1"]},{"name":"x.example.com","rtt":80,"hops":["1.2.3.4"]}]}"#)
        XCTAssertEqual(local.passedStations, [])
        // The server never answered: every number of a station stands.
        let silent = try decode(#"{"line":"CN2 GIA","measuredAt":1,"stations":[{"name":"电信 CN2","rtt":170,"hops":["59.43.1.1"]},{"name":"x.example.com","hops":["1.2.3.4"]}]}"#)
        XCTAssertEqual(silent.rttText(of: silent.passedStations[0]), "170 ms")
    }

    func testOnlyGatewayTakeoverIsAWordOnTheTile() throws {
        XCTAssertNil(try decode().tileWord, "LR2: ordinary outbound lines stay in the inspector")
        XCTAssertNil(try decode(#"{"line":"移动 CMI","measuredAt":1,"stations":[]}"#).tileWord)
        XCTAssertNil(try decode(#"{"line":"国内中转","measuredAt":1,"stations":[]}"#).tileWord)
        XCTAssertNil(try decode(#"{"line":"未识别","measuredAt":1,"stations":[]}"#).tileWord)
        XCTAssertEqual(try decode(#"{"line":"网关接管","measuredAt":1,"stations":[]}"#).tileWord, "网关接管")
    }

    func testTheRequestAsksTheNodesLineWithTheRefreshFlag() throws {
        let client = ControllerClient(port: 19190, secret: "s3cret") { _ in throw URLError(.cancelled) }
        let cached = client.lineRequest(node: "日本/东京 #1", refresh: false)
        XCTAssertEqual(cached.httpMethod, "GET")
        XCTAssertEqual(cached.url?.host, "127.0.0.1")
        XCTAssertEqual(cached.url?.path(percentEncoded: true), "/proxies/%E6%97%A5%E6%9C%AC%2F%E4%B8%9C%E4%BA%AC%20%231/line")
        XCTAssertEqual(URLComponents(url: try XCTUnwrap(cached.url), resolvingAgainstBaseURL: false)?.queryItems?.first?.value, "0")
        XCTAssertEqual(cached.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
        let fresh = client.lineRequest(node: "x", refresh: true)
        XCTAssertEqual(URLComponents(url: try XCTUnwrap(fresh.url), resolvingAgainstBaseURL: false)?.queryItems?.first?.value, "1")
    }

    private func client(status: Int, body: String = "") -> ControllerClient {
        ControllerClient(port: 1, secret: "s") { request in
            (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
        }
    }

    func testTheClientReadsTheAnswerAndTreatsAnExitWithoutALineAsNil() async throws {
        let line = try await client(status: 200, body: Self.json).line(of: "a", refresh: false)
        XCTAssertEqual(line?.line, "CN2 GIA")
        let none = try await client(status: 400, body: #"{"message":"No line"}"#).line(of: "G", refresh: false)
        XCTAssertNil(none)
        do {
            _ = try await client(status: 503, body: #"{"message":"x"}"#).line(of: "a", refresh: true)
            XCTFail("503 must throw")
        } catch ControllerError.unexpectedStatus(let status) {
            XCTAssertEqual(status, 503)
        }
        do {
            _ = try await client(status: 200, body: "not json").line(of: "a", refresh: true)
            XCTFail("a malformed answer must throw")
        } catch ControllerError.malformedResponse {}
    }

    // MARK: Tiles

    private func row(_ name: String, line: String?) -> NodeRow {
        NodeRow(name: name, type: "VLESS", delay: .milliseconds(80), isCurrent: false, isTestable: true, line: line)
    }

    func testATileShowsTheLineOnlyForANodeWhileTheCoreServes() {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        XCTAssertEqual(NodeTile.make(row("a", line: "163"), groups: [], protocols: index, showsDelay: true).line, "163")
        XCTAssertNil(NodeTile.make(row("a", line: "163"), groups: [], protocols: index, showsDelay: false).line, "AppRoute off: no line")
        XCTAssertNil(NodeTile.make(row("a", line: nil), groups: [], protocols: index, showsDelay: true).line)
        let group = NodeRow(name: "自动选择", type: "自动选择", delay: .unknown, isCurrent: false, isTestable: false, isGroup: true, line: "163")
        XCTAssertNil(NodeTile.make(group, groups: [], protocols: index, showsDelay: true).line)
    }

    // MARK: The store

    private final class Lines: ControllerAPI, @unchecked Sendable {
        let lock = NSLock()
        private(set) var asked: [(String, Bool)] = []
        var answers: [String: NodeLine] = [:]
        var fails = false

        func proxies() async throws -> ProxiesResponse {
            let json = #"{"proxies":{"S":{"name":"S","type":"Selector","now":"a","all":["a","b","DIRECT"],"history":[]},"a":{"name":"a","type":"Vless","history":[]},"b":{"name":"b","type":"Vless","history":[]},"DIRECT":{"name":"DIRECT","type":"Direct","history":[]}}}"#
            return try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        }
        func select(group: String, node: String) async throws {}
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { ConnectionsResponse(connections: [], uploadTotal: 0, downloadTotal: 0) }
        func ruleProviders() async throws -> RuleProvidersResponse { throw URLError(.cancelled) }
        func updateRuleProvider(name: String) async throws {}
        func line(of node: String, refresh: Bool) async throws -> NodeLine? {
            lock.withLock { asked.append((node, refresh)) }
            if fails { throw ControllerError.unexpectedStatus(503) }
            return answers[node]
        }
    }

    private func line(_ name: String) -> NodeLine { NodeLine(line: name, isp: "电信", rtt: 100, stations: [], measuredAt: 1) }

    func testATestAsksTheLinesAfterTheDelaysFromTheCacheAndOnlyShowsTakeoverOnTheRows() async {
        let api = Lines()
        api.answers = ["a": line("CN2 GIA"), "b": line("网关接管")]
        let store = NodeStore()
        await store.refresh(api: api)
        await store.testNodes(["a", "b", "S"], api: api)
        XCTAssertEqual(Set(api.asked.map(\.0)), ["a", "b"], "a group is not tested")
        XCTAssertTrue(api.asked.allSatisfy { !$0.1 }, "测速 asks from the cache")
        XCTAssertEqual(store.line(of: "a")?.line, "CN2 GIA")
        let rows = store.groups.first?.rows
        XCTAssertNil(rows?.first { $0.name == "a" }?.line, "ordinary line stays in inspector")
        XCTAssertEqual(rows?.first { $0.name == "b" }?.line, "网关接管", "takeover stays on tile")
        XCTAssertFalse(store.isTesting)
    }

    /// An answer for a request made before a network change.
    private final class Gated: ControllerAPI, @unchecked Sendable {
        let inner = Lines()
        let gate = AsyncStream<Void>.makeStream()
        func proxies() async throws -> ProxiesResponse { try await inner.proxies() }
        func select(group: String, node: String) async throws {}
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { try await inner.connections() }
        func ruleProviders() async throws -> RuleProvidersResponse { throw URLError(.cancelled) }
        func updateRuleProvider(name: String) async throws {}
        func line(of node: String, refresh: Bool) async throws -> NodeLine? {
            for await _ in gate.stream { break }
            return try await inner.line(of: node, refresh: refresh)
        }
    }

    func testANetworkChangeClearsTheLinesAndAnAnswerAskedBeforeItIsDropped() async {
        let api = Lines()
        api.answers = ["a": line("网关接管")]
        let store = NodeStore()
        await store.refresh(api: api)
        await store.testNodes(["a"], api: api)
        XCTAssertEqual(store.groups.first?.rows.first { $0.name == "a" }?.line, "网关接管")
        store.networkChanged()
        XCTAssertNil(store.line(of: "a"))
        XCTAssertNil(store.groups.first?.rows.first { $0.name == "a" }?.line, "the tile loses the word too")
        XCTAssertTrue(store.failedLines.isEmpty)

        // 重新检测 asked on the old network answers after the change: dropped.
        let gated = Gated()
        gated.inner.answers = ["a": line("163")]
        await store.refresh(api: gated)
        let pending = Task { await store.detectLine(of: "a", api: gated) }
        while !store.tracingLines.contains("a") { await Task.yield() }
        store.networkChanged()
        gated.gate.continuation.yield()
        await pending.value
        XCTAssertNil(store.line(of: "a"), "a late answer from the old network is ignored")
        XCTAssertTrue(store.tracingLines.isEmpty)
        // The next one counts.
        gated.gate.continuation.yield()
        await store.detectLine(of: "a", api: gated)
        XCTAssertEqual(store.line(of: "a")?.line, "163")
    }

    func testOnlyADifferentNetworkNameIsAChange() {
        var timeline = NetworkNameTimeline()
        let now = Date()
        XCTAssertFalse(timeline.observe("Home", at: now), "the first network read is not a change")
        XCTAssertFalse(timeline.observe(nil, at: now), "no network is not a name")
        XCTAssertFalse(timeline.observe("Home", at: now), "the same network again, after a wake or an outage")
        XCTAssertTrue(timeline.observe("Office", at: now))
        XCTAssertTrue(timeline.observe("Home", at: now))
    }

    func testAFailedAskLeavesNoLineAndNoError() async {
        let api = Lines()
        api.fails = true
        let store = NodeStore()
        await store.refresh(api: api)
        await store.testNodes(["a"], api: api)
        XCTAssertNil(store.line(of: "a"))
        XCTAssertNil(store.actionError)
    }

    func testDetectingAsksAgainAndKeepsTheOldResultWhenItFails() async {
        let api = Lines()
        api.answers = ["a": line("163")]
        let store = NodeStore()
        await store.refresh(api: api)
        await store.detectLine(of: "a", api: api)
        XCTAssertEqual(api.asked.map(\.1), [true], "检测 measures again")
        XCTAssertEqual(store.line(of: "a")?.line, "163")
        XCTAssertTrue(store.tracingLines.isEmpty)
        XCTAssertFalse(store.failedLines.contains("a"))

        api.fails = true
        await store.detectLine(of: "a", api: api)
        XCTAssertEqual(store.line(of: "a")?.line, "163", "a failed 重新检测 keeps what was measured")
        XCTAssertTrue(store.failedLines.contains("a"))
        api.fails = false
        await store.detectLine(of: "a", api: api)
        XCTAssertFalse(store.failedLines.contains("a"))
    }
}
