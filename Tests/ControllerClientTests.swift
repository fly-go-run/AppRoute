import XCTest

final class ControllerClientTests: XCTestCase {
    private let client = ControllerClient(port: 19190, secret: "s3cret") { _ in
        XCTFail("request-building tests must not send anything")
        throw URLError(.cancelled)
    }

    private static let proxiesJSON = """
    {"proxies": {
      "节点选择": {"name":"节点选择","type":"Selector","now":"香港 Reality","all":["自动选择","香港 Reality","日本 Hysteria2","美国 Reality","DIRECT"],"history":[]},
      "自动选择": {"name":"自动选择","type":"URLTest","now":"香港 Reality","all":["香港 Reality","日本 Hysteria2"],"history":[]},
      "香港 Reality": {"name":"香港 Reality","type":"Vless","history":[{"time":"2026-10-07T09:00:00Z","delay":120},{"time":"2026-10-07T10:00:00Z","delay":86}],"udp":true,"xudp":false},
      "日本 Hysteria2": {"name":"日本 Hysteria2","type":"Hysteria2","history":[{"time":"2026-10-07T10:00:00Z","delay":0}]},
      "美国 Reality": {"name":"美国 Reality","type":"Vless","history":[]},
      "DIRECT": {"name":"DIRECT","type":"Direct","history":[]}
    }}
    """

    // MARK: Request building

    func testProxiesRequest() throws {
        let request = client.proxiesRequest()
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.url?.absoluteString, "http://127.0.0.1:19190/proxies")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
    }

    func testSelectRequestEncodesChineseGroupAndBody() throws {
        let request = client.selectRequest(group: "节点选择", node: "香港 Reality")
        XCTAssertEqual(request.httpMethod, "PUT")
        XCTAssertEqual(request.url?.absoluteString,
                       "http://127.0.0.1:19190/proxies/%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
        let body = try XCTUnwrap(request.httpBody)
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: body), ["name": "香港 Reality"])
    }

    func testDelayRequestEncodesNodeNameAndQuery() throws {
        let request = client.delayRequest(node: "日本/东京 #1?")
        let url = try XCTUnwrap(request.url)
        XCTAssertEqual(url.host, "127.0.0.1")
        XCTAssertEqual(url.port, 19190)
        // "/", "#" and "?" inside the name must stay inside one path segment.
        XCTAssertEqual(url.path(percentEncoded: true),
                       "/proxies/%E6%97%A5%E6%9C%AC%2F%E4%B8%9C%E4%BA%AC%20%231%3F/delay")
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "url" }?.value, "https://www.gstatic.com/generate_204")
        XCTAssertEqual(items.first { $0.name == "timeout" }?.value, "5000")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
    }

    func testRequestsOnlyEverTargetLoopback() {
        for request in [client.proxiesRequest(), client.selectRequest(group: "a@evil.example.com", node: "x"),
                        client.delayRequest(node: "@evil.example.com")] {
            XCTAssertEqual(request.url?.host, "127.0.0.1")
            XCTAssertEqual(request.url?.scheme, "http")
        }
    }

    // MARK: Decoding

    func testDecodesCapturedProxiesResponse() throws {
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.proxiesJSON.utf8))
        let group = try XCTUnwrap(response.proxies[CoreDefaults.selectGroup])
        XCTAssertEqual(group.type, "Selector")
        XCTAssertEqual(group.now, "香港 Reality")
        XCTAssertEqual(group.all, ["自动选择", "香港 Reality", "日本 Hysteria2", "美国 Reality", "DIRECT"])
        let node = try XCTUnwrap(response.proxies["香港 Reality"])
        XCTAssertEqual(node.type, "Vless")
        XCTAssertNil(node.all)
        XCTAssertEqual(node.history?.last, .init(time: "2026-10-07T10:00:00Z", delay: 86))
    }

    func testNodeHistoryPreservesItsMeasurementTime() throws {
        let sample = ProxyEntry.Sample(time: "2026-10-07T10:00:00.123456789+08:00", delay: 86)
        let wholeSecond = try Date("2026-10-07T02:00:00Z", strategy: .iso8601)
        XCTAssertEqual(try XCTUnwrap(sample.measuredAt).timeIntervalSince(wholeSecond), 0.123456789, accuracy: 0.000001)
        XCTAssertNil(ProxyEntry.Sample(time: "0001-01-01T00:00:00Z", delay: 0).measuredAt)
        XCTAssertNil(ProxyEntry.Sample(time: "unknown", delay: 86).measuredAt)
    }

    func testSnapshotRowsTypesDelaysAndCurrent() throws {
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.proxiesJSON.utf8))
        let snapshot = try XCTUnwrap(response.snapshot(group: CoreDefaults.selectGroup))
        XCTAssertEqual(snapshot.current, "香港 Reality")
        XCTAssertEqual(snapshot.rows.map(\.name), ["自动选择", "香港 Reality", "日本 Hysteria2", "美国 Reality", "DIRECT"])
        XCTAssertEqual(snapshot.rows.map(\.type), ["自动选择", "VLESS", "Hysteria 2", "VLESS", "直连"])
        XCTAssertEqual(snapshot.rows.map(\.isCurrent), [false, true, false, false, false])
        // A group member (自动选择) shows the delay of the node it resolves to.
        XCTAssertEqual(snapshot.rows.map(\.delay), [.milliseconds(86), .milliseconds(86), .timeout, .unknown, .unknown])
        XCTAssertEqual(snapshot.rows.map(\.isTestable), [false, true, true, true, false])
    }

    /// The group list says only the current node, and after it only a dead node's 超时 / 失败 (UX10): never milliseconds.
    func testGroupListShowsTheCurrentNodeAndOnlyAFailedTest() {
        func group(current: String?, node: String?, delay: DelayState) -> GroupSnapshot {
            GroupSnapshot(name: "节点选择", kind: .selector, current: current, currentNode: node, currentDelay: delay, rows: [])
        }
        let measured = group(current: "香港 Reality", node: "香港 Reality", delay: .milliseconds(86))
        XCTAssertEqual(measured.currentText, "香港 Reality")
        XCTAssertNil(measured.listFailure, "a number is the detail column's")
        XCTAssertNil(group(current: "香港 Reality", node: "香港 Reality", delay: .milliseconds(900)).listFailure, "slow is not broken")
        XCTAssertEqual(group(current: "自动选择", node: "香港 Reality", delay: .milliseconds(86)).currentText, "自动选择 → 香港 Reality")
        XCTAssertEqual(group(current: "香港 Reality", node: "香港 Reality", delay: .timeout).listFailure, .timeout)
        XCTAssertEqual(group(current: "香港 Reality", node: "香港 Reality", delay: .failed).listFailure, .failed)
        XCTAssertNil(group(current: "香港 Reality", node: "香港 Reality", delay: .unknown).listFailure, "no 'dash' for an unmeasured node")
        XCTAssertNil(group(current: "香港 Reality", node: "香港 Reality", delay: .testing).listFailure)
        let direct = group(current: "DIRECT", node: "DIRECT", delay: .unknown)
        XCTAssertEqual(direct.currentText, "直连")
        XCTAssertNil(direct.listFailure)
        XCTAssertNil(group(current: "DIRECT", node: "DIRECT", delay: .timeout).listFailure, "a built-in has no latency")
        XCTAssertEqual(group(current: nil, node: nil, delay: .unknown).currentText, "—")
        // The row names the node that carries traffic, not the chain; a group with nothing to show has no text (an icon).
        XCTAssertEqual(group(current: "自动选择", node: "香港 Reality", delay: .unknown).listText, "香港 Reality")
        XCTAssertEqual(direct.listText, "直连")
        XCTAssertEqual(group(current: nil, node: nil, delay: .unknown).listText, "—")
        var empty = group(current: nil, node: nil, delay: .unknown)
        empty.availability = .empty
        XCTAssertNil(empty.listText)
        empty.availability = .notLoaded
        XCTAssertNil(empty.listText)
    }

    func testTypeHelpHoldsTheTimingFacts() {
        XCTAssertNil(PolicyGroupKind.selector.typeHelp())
        XCTAssertEqual(PolicyGroupKind.urlTest.typeHelp(), "每 300 秒测速，快 100 ms 以上才切换")
        XCTAssertEqual(PolicyGroupKind.urlTest.typeHelp(interval: 600, tolerance: 50), "每 600 秒测速，快 50 ms 以上才切换")
        XCTAssertEqual(PolicyGroupKind.fallback.typeHelp(), "每 30 秒测速，按顺序用第一个可用节点")
    }

    func testMeasuredDelayOverridesHistory() throws {
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.proxiesJSON.utf8))
        let snapshot = try XCTUnwrap(response.snapshot(group: CoreDefaults.selectGroup,
                                                       tested: ["香港 Reality": .milliseconds(40), "美国 Reality": .testing]))
        XCTAssertEqual(snapshot.rows[1].delay, .milliseconds(40))
        XCTAssertEqual(snapshot.rows[3].delay, .testing)
    }

    func testMissingGroupGivesNoSnapshot() throws {
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(#"{"proxies":{}}"#.utf8))
        XCTAssertNil(response.snapshot(group: CoreDefaults.selectGroup))
    }

    // MARK: Behavior through an injected transport

    private func stubbed(status: Int, body: String = "", capture: (@Sendable (URLRequest) -> Void)? = nil) -> ControllerClient {
        ControllerClient(port: 19190, secret: "s3cret") { request in
            capture?(request)
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
            return (Data(body.utf8), response)
        }
    }

    func testProxiesDecodesThroughTransport() async throws {
        let response = try await stubbed(status: 200, body: Self.proxiesJSON).proxies()
        XCTAssertEqual(response.proxies.count, 6)
    }

    func testUnauthorizedAndUnexpectedStatus() async {
        do { _ = try await stubbed(status: 401).proxies(); XCTFail() } catch { XCTAssertEqual(error as? ControllerError, .unauthorized) }
        do { try await stubbed(status: 500).select(group: "g", node: "n"); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .unexpectedStatus(500))
        }
        do { _ = try await stubbed(status: 200, body: "nope").proxies(); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .malformedResponse)
        }
    }

    func testSelectAcceptsNoContent() async throws {
        try await stubbed(status: 204).select(group: "节点选择", node: "日本 Hysteria2")
    }

    func testDelayResults() async throws {
        let ok = try await stubbed(status: 200, body: #"{"delay": 123}"#).delay(of: "x")
        XCTAssertEqual(ok, .milliseconds(123))
        for status in [504, 408] {
            let timeout = try await stubbed(status: status, body: #"{"message":"An error occurred in the delay test"}"#).delay(of: "x")
            XCTAssertEqual(timeout, .timeout)
        }
        let failed = try await stubbed(status: 503, body: #"{"message":"boom"}"#).delay(of: "x")
        XCTAssertEqual(failed, .failed)
        let timedOut = try await ControllerClient(port: 1, secret: "s") { _ in throw URLError(.timedOut) }.delay(of: "x")
        XCTAssertEqual(timedOut, .timeout)
    }

    func testConnectionsRequestAndDecode() async throws {
        let request = client.connectionsRequest()
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.url?.absoluteString, "http://127.0.0.1:19190/connections")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")

        let body = #"{"downloadTotal":1,"uploadTotal":2,"connections":[{"id":"a","metadata":{"sourcePort":"40123","host":"x.test"},"upload":1,"download":2,"chains":["n","g"],"rule":"Match","rulePayload":""}]}"#
        let response = try await stubbed(status: 200, body: body).connections()
        XCTAssertEqual(response.connections.first?.metadata.sourcePort, "40123")
        do { _ = try await stubbed(status: 401).connections(); XCTFail() } catch { XCTAssertEqual(error as? ControllerError, .unauthorized) }
        do { _ = try await stubbed(status: 200, body: "nope").connections(); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .malformedResponse)
        }
    }
}
