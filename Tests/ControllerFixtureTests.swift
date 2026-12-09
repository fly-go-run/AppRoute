import XCTest

/// The controller's answers recorded in `core/engine/testdata/rest` (the Go test `TestRESTAnswersMatchTheRecordedMihomoController…`
/// compares the engine's own controller with them field by field), decoded by the models the app uses.
final class ControllerFixtureTests: XCTestCase {
    private func fixture(_ name: String) throws -> Data {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try Data(contentsOf: root.appendingPathComponent("core/engine/testdata/rest/\(name)"))
    }

    private func proxies(lowercasingTypes: Bool) throws -> ProxiesResponse {
        var data = try fixture("proxies.json")
        if lowercasingTypes {
            // The engine's controller writes mihomo's type names in lower case; the app must read both.
            var text = try XCTUnwrap(String(data: data, encoding: .utf8))
            for type in ["Selector", "URLTest", "Fallback", "Socks5", "Direct", "Reject", "RejectDrop", "Pass", "PassRule", "Compatible"] {
                text = text.replacingOccurrences(of: "\"type\": \"\(type)\"", with: "\"type\": \"\(type.lowercased())\"")
            }
            data = Data(text.utf8)
        }
        return try JSONDecoder().decode(ProxiesResponse.self, from: data)
    }

    func testProxiesDecodeAndTheGroupsComeInGlobalOrder() throws {
        for lowercase in [false, true] {
            let response = try proxies(lowercasingTypes: lowercase)
            let global = try XCTUnwrap(response.proxies["GLOBAL"]?.all)
            XCTAssertEqual(global.prefix(2), ["DIRECT", "REJECT"], "lowercase \(lowercase)")
            let groups = response.policyGroups()
            // Hidden groups (the built-in fallback for downloads) stay out; the rest follow GLOBAL's order.
            XCTAssertEqual(groups.map(\.name), global.filter { ["自动选择", "节点选择", "Pick", "Quick", "Spare"].contains($0) }, "lowercase \(lowercase)")
            XCTAssertEqual(groups.map(\.kind), [.urlTest, .selector, .selector, .urlTest, .fallback], "lowercase \(lowercase)")
            let pick = try XCTUnwrap(groups.first { $0.name == "Pick" })
            XCTAssertEqual(pick.current, "DIRECT")
            XCTAssertEqual(pick.rows.map(\.name), ["Live", "Dead", "DIRECT"])
            XCTAssertEqual(pick.rows.map(\.isCurrent), [false, false, true])
            XCTAssertEqual(pick.rows.map(\.isTestable), [true, true, false], "a node can be tested, DIRECT cannot")
            XCTAssertEqual(response.proxies["规则更新 · 内置"]?.isHiddenFromUser, true)
            XCTAssertNil(response.proxies["Live"]?.all, "a node has no member list")
            XCTAssertEqual(response.proxies["Live"]?.udp, false)
        }
    }

    func testConnectionsFixtureDecodes() throws {
        let response = try JSONDecoder().decode(ConnectionsResponse.self, from: try fixture("connections.json"))
        let row = try XCTUnwrap(response.connections.first)
        XCTAssertEqual(response.connections.count, 1)
        XCTAssertEqual(row.metadata.sourcePort, "41001")
        XCTAssertEqual(row.metadata.destinationIP, "127.0.0.1")
        XCTAssertFalse(row.metadata.destinationPort.isEmpty)
        XCTAssertEqual(row.chains, ["DIRECT", "Pick"], "innermost first")
        XCTAssertEqual(row.rule, "Match")
        XCTAssertNotNil(row.startDate)
        XCTAssertGreaterThan(row.upload, 0)
        XCTAssertEqual(response.uploadTotal, row.upload)
    }

    func testRuleProvidersAndVersionFixturesDecode() throws {
        let providers = try JSONDecoder().decode(RuleProvidersResponse.self, from: try fixture("providers_rules.json"))
        let ads = try XCTUnwrap(providers.providers["ads"])
        XCTAssertEqual(ads.ruleCount, 3)
        XCTAssertNotNil(ads.updatedAt)
        struct Body: Decodable { var version: String }
        XCTAssertEqual(try JSONDecoder().decode(Body.self, from: try fixture("version.json")).version, "v1.19.32")
    }
}
