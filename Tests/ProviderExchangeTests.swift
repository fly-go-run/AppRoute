import XCTest

final class ProviderExchangeTests: XCTestCase {
    func testRequestIsTheApplyRoutingMessage() throws {
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let data = try ProviderExchange.request(policies: [policy], rules: "MATCH,DIRECT", mode: .rule)
        guard case let .applyRouting(policies, rules, _) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return XCTFail("wrong message")
        }
        XCTAssertEqual(policies, [policy])
        XCTAssertEqual(rules, "MATCH,DIRECT")
    }

    func testReplies() throws {
        let ok = try JSONEncoder().encode(ProviderReply(ok: true, error: nil, missingTargets: ["旧组"]))
        XCTAssertEqual(ProviderExchange.interpret(ok), .init(error: nil, missingTargets: ["旧组"]))
        let failed = try JSONEncoder().encode(ProviderReply(ok: false, error: "规则无效"))
        XCTAssertEqual(ProviderExchange.interpret(failed), .init(error: "规则无效", missingTargets: []))
        XCTAssertNotNil(ProviderExchange.interpret(nil).error)
        XCTAssertNotNil(ProviderExchange.interpret(Data("not json".utf8)).error)
    }

    func testPauseRequestIsTheSetRoutingPausedMessage() throws {
        for paused in [true, false] {
            let data = try ProviderExchange.pauseRequest(paused)
            guard case let .setRoutingPaused(value) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
                return XCTFail("wrong message")
            }
            XCTAssertEqual(value, paused)
        }
    }
}
