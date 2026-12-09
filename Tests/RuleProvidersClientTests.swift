import XCTest

final class RuleProvidersClientTests: XCTestCase {
    private static let json = """
    {"providers":{
      "geosite-cn":{"name":"geosite-cn","type":"Rule","vehicleType":"HTTP","behavior":"Domain","format":"MrsRule","ruleCount":103248,"skipped":7,"updatedAt":"2026-10-07T12:00:00.123456789+08:00"},
      "geoip-cn":{"name":"geoip-cn","type":"Rule","vehicleType":"HTTP","behavior":"IPCIDR","format":"MrsRule","ruleCount":8653,"updatedAt":"2026-10-07T04:00:00Z"},
      "fresh":{"name":"fresh","type":"Rule","vehicleType":"HTTP","behavior":"Domain","ruleCount":0,"updatedAt":"0001-01-01T00:00:00Z"}
    }}
    """

    private func stubbed(status: Int, body: String = "", capture: (@Sendable (URLRequest) -> Void)? = nil) -> ControllerClient {
        ControllerClient(port: 19190, secret: "s3cret") { request in
            capture?(request)
            return (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
        }
    }

    func testListRequestAndDecode() async throws {
        nonisolated(unsafe) var seen: URLRequest?
        let response = try await stubbed(status: 200, body: Self.json) { seen = $0 }.ruleProviders()
        XCTAssertEqual(seen?.httpMethod, "GET")
        XCTAssertEqual(seen?.url?.absoluteString, "http://127.0.0.1:19190/providers/rules")
        XCTAssertEqual(seen?.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
        XCTAssertEqual(response.providers["geosite-cn"]?.ruleCount, 103248)
        XCTAssertEqual(response.providers["geosite-cn"]?.skipped, 7)
        XCTAssertEqual(response.providers["geoip-cn"]?.skipped, 0)
        // Go's nine fractional digits and its zone offset both read; the zero time is "no update yet".
        XCTAssertEqual(response.providers["geosite-cn"]?.updatedAt, ISO8601DateFormatter().date(from: "2026-10-07T04:00:00Z"))
        XCTAssertEqual(response.providers["geoip-cn"]?.updatedAt, ISO8601DateFormatter().date(from: "2026-10-07T04:00:00Z"))
        XCTAssertNil(response.providers["fresh"]?.updatedAt)
    }

    func testUpdateRequestEncodesTheSetName() async throws {
        nonisolated(unsafe) var seen: URLRequest?
        try await stubbed(status: 204) { seen = $0 }.updateRuleProvider(name: "geosite-ai-cn")
        XCTAssertEqual(seen?.httpMethod, "PUT")
        XCTAssertEqual(seen?.url?.absoluteString, "http://127.0.0.1:19190/providers/rules/geosite-ai-cn")
        let odd = ControllerClient(port: 1, secret: "s").updateRuleProviderRequest(name: "a/b?c")
        XCTAssertEqual(odd.url?.path(percentEncoded: true), "/providers/rules/a%2Fb%3Fc")
        XCTAssertEqual(odd.url?.host, "127.0.0.1")
    }

    func testFailuresAreReported() async {
        do { try await stubbed(status: 503, body: #"{"message":"x"}"#).updateRuleProvider(name: "a"); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .unexpectedStatus(503))
        }
        do { _ = try await stubbed(status: 401).ruleProviders(); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .unauthorized)
        }
        do { _ = try await stubbed(status: 200, body: "nope").ruleProviders(); XCTFail() } catch {
            XCTAssertEqual(error as? ControllerError, .malformedResponse)
        }
    }

    // MARK: The status the extension adds

    func testCoreStatusCarriesOnlyTheKnownErrorKinds() throws {
        let json = #"{"running":true,"ruleSets":[{"name":"a","entries":1,"error":"download"},{"name":"b","entries":2},{"name":"c","error":"parse"},{"name":"d","error":"http://x/y?token=1"}]}"#
        let report = try JSONDecoder().decode(CoreStatusReport.self, from: Data(json.utf8))
        XCTAssertEqual(report.ruleSetErrors, ["a": "download", "c": "parse"])
        XCTAssertEqual(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true}"#.utf8)).ruleSetErrors, [:])
    }

    func testStatusReplyHasTheErrorsOnlyWhileTheCoreRuns() {
        let state = RoutingState(coreRunning: true)
        let errors = ["geosite-cn": "download"]
        XCTAssertEqual(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: true, ruleSetErrors: errors)).ruleSetErrors, errors)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: true)).ruleSetErrors)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: false, ruleSetErrors: errors)).ruleSetErrors)
        // An older extension's reply has no such key.
        let old = try? JSONDecoder().decode(ExtensionRuntimeStatus.self, from: Data(#"{"coreRunning":true,"paused":false,"missingTargets":[]}"#.utf8))
        XCTAssertNil(old?.ruleSetErrors)
    }
}
