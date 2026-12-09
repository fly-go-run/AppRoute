import XCTest

final class PolicyGroupTests: XCTestCase {
    /// GLOBAL lists groups first (config order), then nodes; AI is a Selector pointing at a nested group's node.
    private static let json = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","自动选择","AI","流媒体","香港","日本","新加坡","DIRECT"],"history":[]},
      "流媒体": {"name":"流媒体","type":"Fallback","now":"日本","all":["日本","香港"],"history":[]},
      "AI": {"name":"AI","type":"Selector","now":"自动选择","all":["自动选择","新加坡"],"history":[]},
      "自动选择": {"name":"自动选择","type":"URLTest","now":"香港","all":["香港","日本","新加坡"],"history":[]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"日本","all":["自动选择","香港","日本","新加坡","DIRECT"],"history":[]},
      "香港": {"name":"香港","type":"Vless","history":[{"time":"t","delay":86}]},
      "日本": {"name":"日本","type":"Hysteria2","history":[{"time":"t","delay":300}]},
      "新加坡": {"name":"新加坡","type":"Vless","history":[{"time":"t","delay":301}]},
      "DIRECT": {"name":"DIRECT","type":"Direct","history":[]},
      "LB": {"name":"LB","type":"LoadBalance","all":["香港"],"history":[]}
    }}
    """

    private func response(_ json: String = json) throws -> ProxiesResponse {
        try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
    }

    func testGroupsFollowGlobalOrderAndSkipGlobalNodesAndUnsupportedTypes() throws {
        let groups = try response().policyGroups()
        XCTAssertEqual(groups.map(\.name), ["节点选择", "自动选择", "AI", "流媒体"])
        XCTAssertEqual(groups.map(\.kind), [.selector, .urlTest, .selector, .fallback])
    }

    func testWithoutGlobalTheAppsOwnGroupsComeFirst() throws {
        let json = """
        {"proxies": {
          "B组": {"name":"B组","type":"Selector","now":"x","all":["x"]},
          "自动选择": {"name":"自动选择","type":"URLTest","now":"x","all":["x"]},
          "A组": {"name":"A组","type":"Selector","now":"x","all":["x"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"x","all":["x"]},
          "x": {"name":"x","type":"Vless"}
        }}
        """
        XCTAssertEqual(try response(json).policyGroups().map(\.name), ["节点选择", "自动选择", "A组", "B组"])
    }

    func testSelectorLetsTheUserPickAndAutomaticGroupsDoNot() {
        XCTAssertTrue(PolicyGroupKind.selector.isManual)
        XCTAssertFalse(PolicyGroupKind.urlTest.isManual)
        XCTAssertFalse(PolicyGroupKind.fallback.isManual)
        XCTAssertEqual(PolicyGroupKind(type: "URLTest"), .urlTest)
        XCTAssertNil(PolicyGroupKind(type: "Vless"))
    }

    func testCurrentMemberAndItsNestedNode() throws {
        let groups = try response().policyGroups()
        let select = try XCTUnwrap(groups.first { $0.name == "节点选择" })
        XCTAssertEqual(select.current, "日本")
        XCTAssertEqual(select.currentNode, "日本")
        XCTAssertEqual(select.rows.filter(\.isCurrent).map(\.name), ["日本"])

        // AI points at the url-test group, which currently uses 香港.
        let ai = try XCTUnwrap(groups.first { $0.name == "AI" })
        XCTAssertEqual(ai.current, "自动选择")
        XCTAssertEqual(ai.currentNode, "香港")
        XCTAssertEqual(ai.currentDelay, .milliseconds(86))
        XCTAssertEqual(ai.rows.map(\.delay), [.milliseconds(86), .milliseconds(301)])
        XCTAssertEqual(ai.rows.map(\.isTestable), [false, true])
    }

    func testAutomaticGroupExposesItsCurrentNode() throws {
        let auto = try XCTUnwrap(try response().policyGroups().first { $0.name == "自动选择" })
        XCTAssertEqual(auto.kind, .urlTest)
        XCTAssertEqual(auto.currentNode, "香港")
        XCTAssertEqual(auto.rows.map(\.name), ["香港", "日本", "新加坡"])
    }

    func testEmptyProfileGroupIsReachableWithoutOfferingRejectAsANode() throws {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","all":["节点选择","韩国节点"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"x","all":["x"]},
          "韩国节点": {"name":"韩国节点","type":"URLTest","now":"REJECT","all":["REJECT"],"hidden":true},
          "x · 可回退": {"name":"x · 可回退","type":"Fallback","all":["REJECT"],"hidden":true},
          "x · 入口": {"name":"x · 入口","type":"URLTest","all":["REJECT"],"hidden":true},
          "REJECT": {"name":"REJECT","type":"Reject"},
          "x": {"name":"x","type":"Vless"}
        }}
        """
        let profile = RoutingProfile(version: 1, groups: [.init(name: "韩国节点", type: .urlTest, filter: "KR")],
                                     ruleSets: [], systemDNSDomains: [])
        let response = try response(json)
        XCTAssertEqual(response.policyGroups().map(\.name), ["节点选择"], "no unrelated hidden groups are exposed")
        let groups = response.policyGroups(profile: profile)
        XCTAssertEqual(groups.map(\.name), ["节点选择", "韩国节点"])
        let empty = try XCTUnwrap(groups.last)
        XCTAssertEqual(empty.availability, .empty)
        XCTAssertEqual(empty.currentText, "没有可用节点")
        XCTAssertTrue(empty.rows.isEmpty)
        XCTAssertNil(empty.currentNode)
        XCTAssertNil(empty.listFailure)
    }

    func testStoredGroupNotReturnedByCoreRemainsReachableWithAnExplicitState() throws {
        let profile = RoutingProfile(version: 1, groups: [.init(name: "尚未加载", type: .fallback)],
                                     ruleSets: [], systemDNSDomains: [])
        let groups = try response(#"{"proxies":{}}"#).policyGroups(profile: profile)
        let group = try XCTUnwrap(groups.first)
        XCTAssertEqual(group.name, "尚未加载")
        XCTAssertEqual(group.kind, .fallback)
        XCTAssertEqual(group.availability, .notLoaded)
        XCTAssertEqual(group.currentText, "尚未加载")
        XCTAssertTrue(group.rows.isEmpty)
    }

    func testHiddenProfileGroupWithRealMembersIsNotTreatedAsEmpty() throws {
        let profile = RoutingProfile(version: 1, groups: [.init(name: "隐藏组", type: .select)],
                                     ruleSets: [], systemDNSDomains: [])
        let json = #"{"proxies":{"隐藏组":{"name":"隐藏组","type":"Selector","now":"x","all":["x"],"hidden":true},"x":{"name":"x","type":"Vless"}}}"#
        XCTAssertTrue(try response(json).policyGroups(profile: profile).isEmpty)
    }

    func testMeasuredDelayWinsAndFeedsTheGroupSummary() throws {
        let groups = try response().policyGroups(tested: ["香港": .timeout])
        let auto = try XCTUnwrap(groups.first { $0.name == "自动选择" })
        XCTAssertEqual(auto.currentDelay, .timeout)
        XCTAssertEqual(auto.rows.first?.delay, .timeout)
    }

    func testNestedGroupCycleTerminates() throws {
        let json = """
        {"proxies": {
          "a": {"name":"a","type":"Selector","now":"b","all":["b"]},
          "b": {"name":"b","type":"Selector","now":"a","all":["a"]}
        }}
        """
        let groups = try response(json).policyGroups()
        XCTAssertEqual(groups.map(\.name), ["a", "b"])
    }

    // MARK: Delay presentation

    func testDelayLevelThresholds() {
        XCTAssertEqual(DelayState.milliseconds(0).level, .fast)
        XCTAssertEqual(DelayState.milliseconds(500).level, .fast)
        XCTAssertEqual(DelayState.milliseconds(501).level, .normal)
        XCTAssertEqual(DelayState.milliseconds(999).level, .normal)
        XCTAssertEqual(DelayState.milliseconds(1000).level, .slow)
        XCTAssertEqual(DelayState.timeout.level, .timeout)
        for other in [DelayState.unknown, .testing, .failed] { XCTAssertEqual(other.level, .normal) }
    }

    func testDelayText() {
        XCTAssertEqual(DelayState.milliseconds(86).text, "86 ms")
        XCTAssertEqual(DelayState.timeout.text, "超时")
        XCTAssertEqual(DelayState.unknown.text, "—")
        XCTAssertEqual(DelayState.failed.text, "失败")
        XCTAssertNil(DelayState.testing.text)
    }

    func testBuiltinOutboundsAreShownByTheirChineseNameWithoutARepeatedProtocol() throws {
        let select = try XCTUnwrap(try response().policyGroups().first { $0.name == "节点选择" })
        let direct = try XCTUnwrap(select.rows.first { $0.name == "DIRECT" })
        XCTAssertEqual(direct.displayName, "直连")
        XCTAssertEqual(direct.protocolText, "")
        let node = try XCTUnwrap(select.rows.first { $0.name == "香港" })
        XCTAssertEqual(node.displayName, "香港")
        XCTAssertEqual(node.protocolText, "VLESS")
        XCTAssertEqual(ProxyTypeLabel.displayName("REJECT"), "拦截")
    }
}
