import XCTest

final class UnsupportedNodeTests: XCTestCase {
    func testUnsupportedKeepsIdentityAndOverridesStaleDelay() throws {
        let data = Data(#"{"proxies":{"Legacy":{"name":"Legacy","type":"vless","udp":false,"history":[{"time":"2026-10-10T00:00:00Z","delay":10}],"unsupported":["network","tfo"]},"Pick":{"name":"Pick","type":"selector","now":"Legacy","all":["Legacy"],"history":[]}}}"#.utf8)
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: data)
        XCTAssertEqual(response.proxies["Legacy"]?.name, "Legacy")
        XCTAssertEqual(response.proxies["Legacy"]?.type, "vless")
        XCTAssertEqual(response.delay(of: "Legacy", tested: ["Legacy": .milliseconds(20)]), .unsupported(["network", "tfo"]))
        let group = try XCTUnwrap(response.snapshot(group: "Pick"))
        XCTAssertEqual(group.rows.first?.isTestable, false)
        XCTAssertEqual(group.listFailure?.text, "不支持")
        XCTAssertEqual(group.currentNode, "Legacy")
    }

    func testOldControllerResponseStillDecodes() throws {
        let entry = try JSONDecoder().decode(ProxyEntry.self, from: Data(#"{"name":"Node","type":"socks5","udp":true,"history":[]}"#.utf8))
        XCTAssertNil(entry.unsupported)
    }
}
