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

    func testWhileOnButTheCoreDoesNotServeTheExitIsTheRememberedNode() throws {
        let remembered = try group(now: "🇸🇬 新加坡 03")
        // Starting (core preparing), or the start failed and a retry is pending: the source is the remembered groups, and the
        // exit block keeps its shape (MB2); the header says why it carries no traffic.
        let preparing = MenuBarGroupSource.of(routingOn: true, connected: false, hasLoaded: true, loadFailed: false)
        let failed = MenuBarGroupSource.of(routingOn: true, connected: false, hasLoaded: false, loadFailed: true)
        for source in [preparing, failed] {
            XCTAssertEqual(MenuBarExit.resolve(mode: .rule, isOn: true, isLive: source == .live, selectGroup: remembered),
                           .node("🇸🇬 新加坡 03"))
        }
    }

    func testStoppedKeepsTheRememberedNextNode() throws {
        let source = MenuBarGroupSource.of(routingOn: false, connected: false, hasLoaded: false, loadFailed: false)
        XCTAssertEqual(MenuBarExit.resolve(mode: .rule, isOn: false, isLive: source == .live, selectGroup: try group(now: "🇸🇬 新加坡 03")),
                       .node("🇸🇬 新加坡 03"))
    }

    func testNodeListPreservesTheChosenGroupAndHidesOldDelaysWhenStopped() throws {
        let snapshot = try group(now: CoreDefaults.autoGroup)
        let protocols = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        func rows(live: Bool, query: String = "") -> [NodeTile] {
            MenuBarNodeList.sections(group: snapshot, groups: [snapshot], protocols: protocols,
                                     isLive: live, search: query).flatMap(\.tiles)
        }
        XCTAssertEqual(rows(live: true).filter(\.isCurrent).map(\.id), [CoreDefaults.autoGroup])
        XCTAssertEqual(rows(live: true, query: " 新加坡 ").first?.delay, .milliseconds(418))
        XCTAssertEqual(rows(live: false, query: "新加坡").first?.delay, .unknown)
        XCTAssertTrue(rows(live: true, query: "不存在").isEmpty)
    }
}
