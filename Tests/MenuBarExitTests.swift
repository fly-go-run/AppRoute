import XCTest

final class MenuBarExitTests: XCTestCase {
    private func group(now: String, nodeType: String = "Vless") throws -> GroupSnapshot {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"\(now)","all":["自动选择","🇸🇬 新加坡 03","DIRECT"]},
          "自动选择": {"name":"自动选择","type":"URLTest","now":"🇸🇬 新加坡 03","all":["🇸🇬 新加坡 03"]},
          "🇸🇬 新加坡 03": {"name":"🇸🇬 新加坡 03","type":"\(nodeType)","history":[{"time":"t","delay":418}]},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let groups = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)).policyGroups()
        return try XCTUnwrap(groups.first { $0.name == "节点选择" })
    }

    func testExitIsTheNodeTheSelectGroupUses() throws {
        let exit = MenuBarExit.resolve(mode: .rule, isOn: true, isLive: true, selectGroup: try group(now: "🇸🇬 新加坡 03"))
        XCTAssertEqual(exit, .node("🇸🇬 新加坡 03"))
    }

    func testExitFollowsANestedGroupDownToTheNode() throws {
        let exit = MenuBarExit.resolve(mode: .global, isOn: true, isLive: true, selectGroup: try group(now: "自动选择"))
        XCTAssertEqual(exit, .node("🇸🇬 新加坡 03"))
    }

    func testDirectIsTheExitWhenTheSelectGroupIsSetToDirect() throws {
        XCTAssertEqual(MenuBarExit.resolve(mode: .rule, isOn: true, isLive: true, selectGroup: try group(now: "DIRECT")), .direct)
    }

    func testDirectModeIsDirectWhateverTheGroupSays() throws {
        XCTAssertEqual(MenuBarExit.resolve(mode: .direct, isOn: true, isLive: true, selectGroup: try group(now: "🇸🇬 新加坡 03")), .direct)
        XCTAssertEqual(MenuBarExit.resolve(mode: .direct, isOn: true, isLive: true, selectGroup: nil), .direct)
    }

    func testDirectModeDoesNotHideTheGroupWhileOff() throws {
        // Off, the mode is not in force: the row still names the node the group would use.
        XCTAssertEqual(MenuBarExit.resolve(mode: .direct, isOn: false, isLive: false, selectGroup: try group(now: "🇸🇬 新加坡 03")),
                       .node("🇸🇬 新加坡 03"))
    }

    func testNoRowWithoutAGroup() {
        XCTAssertNil(MenuBarExit.resolve(mode: .rule, isOn: true, isLive: true, selectGroup: nil))
    }

    func testNoRowForAnEmptyOrUnknownRememberedGroup() throws {
        var empty = try group(now: "🇸🇬 新加坡 03")
        empty.availability = .empty
        XCTAssertNil(MenuBarExit.resolve(mode: .rule, isOn: true, isLive: true, selectGroup: empty))
        var unknown = try group(now: "🇸🇬 新加坡 03")
        unknown.currentIsUnknown = true
        XCTAssertNil(MenuBarExit.resolve(mode: .rule, isOn: false, isLive: false, selectGroup: unknown))
    }

    func testGroupSourceIsLiveOnlyWhileTheCoreAnswers() {
        XCTAssertEqual(MenuBarGroupSource.of(routingOn: true, connected: true, hasLoaded: true, loadFailed: false), .live)
        XCTAssertEqual(MenuBarGroupSource.of(routingOn: false, connected: true, hasLoaded: true, loadFailed: false), .remembered)
        XCTAssertEqual(MenuBarGroupSource.of(routingOn: true, connected: false, hasLoaded: true, loadFailed: false), .remembered)
        XCTAssertEqual(MenuBarGroupSource.of(routingOn: true, connected: true, hasLoaded: false, loadFailed: false), .remembered)
        XCTAssertEqual(MenuBarGroupSource.of(routingOn: true, connected: true, hasLoaded: true, loadFailed: true), .remembered)
    }

    func testNoExitWhileOnButTheCoreDoesNotServe() throws {
        let remembered = try group(now: "🇸🇬 新加坡 03")
        // Starting (core preparing), or the start failed and a retry is pending: the source is the remembered groups.
        let preparing = MenuBarGroupSource.of(routingOn: true, connected: false, hasLoaded: true, loadFailed: false)
        let failed = MenuBarGroupSource.of(routingOn: true, connected: false, hasLoaded: false, loadFailed: true)
        for source in [preparing, failed] {
            XCTAssertNil(MenuBarExit.resolve(mode: .rule, isOn: true, isLive: source == .live, selectGroup: remembered))
            XCTAssertNil(MenuBarExit.resolve(mode: .direct, isOn: true, isLive: source == .live, selectGroup: remembered))
        }
    }

    func testStoppedKeepsTheRememberedNextNode() throws {
        let source = MenuBarGroupSource.of(routingOn: false, connected: false, hasLoaded: false, loadFailed: false)
        XCTAssertEqual(MenuBarExit.resolve(mode: .rule, isOn: false, isLive: source == .live, selectGroup: try group(now: "🇸🇬 新加坡 03")),
                       .node("🇸🇬 新加坡 03"))
    }

    func testShortNamesShareARowAndLongOnesTakeAColumn() {
        XCTAssertEqual(MenuBarTileLayout.columns(forNames: ["香港 01", "台湾 02", "直连", "自动选择"]), 2)
        XCTAssertEqual(MenuBarTileLayout.columns(forNames: ["香港 01", "台湾 02", "日本 Hysteria2 高速专线"]), 2, "one long name is cut at its end, it does not decide")
        XCTAssertEqual(MenuBarTileLayout.columns(forNames: ["香港 Hysteria2 专线", "日本 Hysteria2 专线", "新加坡 Reality 高速"]), 1, "when the typical name is cut, one column")
        XCTAssertEqual(MenuBarTileLayout.columns(forNames: []), 2)
    }
}
