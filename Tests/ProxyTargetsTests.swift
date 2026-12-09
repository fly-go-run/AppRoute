import XCTest

final class ProxyTargetsTests: XCTestCase {
    func testDuplicateOrderUsesFirstRankAndUnlistedNodesSortByName() {
        var proxies = Dictionary(uniqueKeysWithValues: ["A", "B", "C", "D"].map { ($0, ProxyEntry(name: $0, type: "Vless")) })
        proxies["GLOBAL"] = ProxyEntry(name: "GLOBAL", type: "Selector", all: ["B", "A", "B"])
        XCTAssertEqual(ProxyTargets(ProxiesResponse(proxies: proxies)).nodes.map(\.name), ["B", "A", "C", "D"])
    }

    private static let json = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","AI","日本","香港","DIRECT"]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"AI","all":["AI","香港"]},
      "AI": {"name":"AI","type":"Selector","now":"日本","all":["日本"]},
      "香港": {"name":"香港","type":"Vless"},
      "日本": {"name":"日本","type":"Hysteria2"},
      "DIRECT": {"name":"DIRECT","type":"Direct"},
      "REJECT": {"name":"REJECT","type":"Reject"}
    }}
    """

    private func targets() throws -> ProxyTargets {
        ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.json.utf8)))
    }

    func testGroupsComeFirstWithTheirCurrentNodeAndNodesFollowCoreOrder() throws {
        let targets = try targets()
        XCTAssertEqual(targets.groups.map(\.name), ["节点选择", "AI"])
        XCTAssertEqual(targets.groups.map(\.label), ["节点选择", "AI"], "menu entries are the group's name only")
        XCTAssertEqual(targets.currentNodeHelp(for: "AI"), "当前节点：日本", "the resolved node is the picker's tooltip, not its text")
        XCTAssertNil(targets.currentNodeHelp(for: "日本"), "a single node has nothing to resolve")
        XCTAssertNil(targets.currentNodeHelp(for: "旧组"))
        XCTAssertEqual(targets.nodes.map(\.name), ["日本", "香港"])
    }

    func testClosedMenuLabelTellsSameNamedNodesOfTwoSubscriptionsApart() throws {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","香港 01 · ab12","香港 01 · cd34","日本 · ab12"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"DIRECT","all":["DIRECT"]},
          "香港 01 · ab12": {"name":"香港 01 · ab12","type":"Vless"},
          "香港 01 · cd34": {"name":"香港 01 · cd34","type":"Vless"},
          "日本 · ab12": {"name":"日本 · ab12","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let targets = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        XCTAssertEqual(targets.closedLabel(for: "香港 01 · ab12"), "香港 01（极光云）")
        XCTAssertEqual(targets.closedLabel(for: "香港 01 · cd34"), "香港 01（备用）")
        XCTAssertEqual(targets.closedLabel(for: "日本 · ab12"), "日本", "a name that is alone keeps the plain name")
        XCTAssertEqual(targets.closedLabel(for: "节点选择"), "节点选择")
        XCTAssertEqual(targets.closedLabel(for: RoutingRules.direct), "直连")
        XCTAssertEqual(targets.closedLabel(for: RoutingRules.reject), "拦截")
        XCTAssertEqual(targets.closedLabel(for: "已删除 · ab12"), "已删除", "a target the core does not list reads its plain name")
        XCTAssertEqual(ProxyTargets.empty.closedLabel(for: "香港 01 · ab12"), "香港 01")
    }

    func testMenuSectionsSplitBuiltInServiceRegionAndNodes() throws {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","自动选择","国外 AI","国外 AI · 可回退","香港节点","DIRECT"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"DIRECT","all":["自动选择","香港 01","DIRECT"]},
          "自动选择": {"name":"自动选择","type":"URLTest","now":"香港 01","all":["香港 01"]},
          "国外 AI": {"name":"国外 AI","type":"Selector","now":"节点选择","all":["节点选择","香港节点"]},
          "国外 AI · 可回退": {"name":"国外 AI · 可回退","type":"Fallback","now":"国外 AI","all":["国外 AI","DIRECT"]},
          "香港节点": {"name":"香港节点","type":"URLTest","now":"香港 01","all":["香港 01"]},
          "香港 01": {"name":"香港 01","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let targets = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        let menu = targets.menuSections(including: "节点选择")
        XCTAssertEqual(menu.top.map(\.name), ["节点选择", "自动选择"])
        XCTAssertEqual(menu.services.map(\.name), ["国外 AI"], "the core's own fallback group is not offered")
        XCTAssertEqual(menu.regions.map(\.name), ["香港节点"])
        XCTAssertEqual(menu.nodes.map(\.name), ["香港 01"])
        XCTAssertEqual(targets.currentNodeHelp(for: "节点选择"), "当前节点：直连", "a group on DIRECT says so")
        XCTAssertEqual(menu.top.first?.label, "节点选择")
        // A stored target the core does not list leads the top section.
        XCTAssertEqual(targets.menuSections(including: "旧组").top.map(\.name), ["旧组", "节点选择", "自动选择"])
        XCTAssertEqual(ProxyTargets.empty.menuSections(including: "旧组").top.map(\.name), ["旧组"])
    }

    func testGroupsResolvingToDirectFollowNestedGroups() throws {
        let json = """
        {"proxies": {
          "节点选择": {"name":"节点选择","type":"Selector","now":"DIRECT","all":["香港","DIRECT"]},
          "外层": {"name":"外层","type":"Selector","now":"节点选择","all":["节点选择","香港"]},
          "AI": {"name":"AI","type":"Selector","now":"香港","all":["香港"]},
          "香港": {"name":"香港","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        XCTAssertEqual(response.groupsResolvingToDirect(), ["节点选择", "外层"])
    }

    func testStoredTargetThatTheCoreDoesNotListStaysSelectable() throws {
        let options = try targets().options(including: "旧组")
        XCTAssertEqual(options.groups.map(\.name), ["旧组", "节点选择", "AI"])
        XCTAssertEqual(try targets().options(including: "香港").groups.map(\.name), ["节点选择", "AI"])
        XCTAssertEqual(ProxyTargets.empty.options(including: "AI").groups.map(\.name), ["AI"])
        XCTAssertTrue(ProxyTargets.empty.options(including: nil).groups.isEmpty)
    }

    func testNamesTheRuleSyntaxCannotCarryAreNotOffered() throws {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"A","all":["A","US,West","Ok"]},
          "A": {"name":"A","type":"Selector","now":"Ok","all":["Ok"]},
          "Bad,Group": {"name":"Bad,Group","type":"Selector","now":"Ok","all":["Ok"]},
          "US,West": {"name":"US,West","type":"Vless"},
          "Ok": {"name":"Ok","type":"Vless"}
        }}
        """
        let targets = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        XCTAssertEqual(targets.groups.map(\.name), ["A"])
        XCTAssertEqual(targets.nodes.map(\.name), ["Ok"])
    }

    func testMissingTargetKeepsItsPlainNameInThePicker() throws {
        XCTAssertEqual(try targets().options(including: "旧组").groups.first?.label, "旧组")
        XCTAssertEqual(ProxyTargets.empty.options(including: "旧组").groups.first?.label, "旧组")
    }

    func testMissingTargetIsOnlyReportedWhenTheCoreListIsKnown() throws {
        let known = try targets()
        XCTAssertTrue(known.isMissing("旧组"))
        XCTAssertEqual(known.missingNote(for: "旧组"), "「旧组」已不存在")
        for present in [known.groups[0].name, known.nodes[0].name] { XCTAssertFalse(known.isMissing(present)) }
        XCTAssertFalse(known.isMissing(RoutingRules.direct))
        XCTAssertFalse(known.isMissing(RoutingRules.reject))
        XCTAssertFalse(known.isMissing(nil))
        // The proxy is not running: the list is empty and nothing can be called missing.
        XCTAssertFalse(ProxyTargets.empty.isMissing("旧组"))
        XCTAssertNil(ProxyTargets.empty.missingNote(for: "旧组"))
    }

    /// A group whose nodes are all gone stays in the core (hidden, REJECT): it is not "missing", and the note says traffic is blocked.
    func testEmptyGroupIsNotMissingAndSaysTrafficIsBlocked() throws {
        let known = try targets()
        XCTAssertTrue(known.isMissing("韩国节点"))
        XCTAssertFalse(known.isMissing("韩国节点", emptyGroups: ["韩国节点"]))
        XCTAssertNil(known.missingNote(for: "韩国节点", emptyGroups: ["韩国节点"]))
        XCTAssertEqual(known.targetNote(for: "韩国节点", emptyGroups: ["韩国节点"]), "「韩国节点」没有节点，流量会被拦截")
        XCTAssertEqual(known.targetNote(for: "旧组", emptyGroups: ["韩国节点"]), "「旧组」已不存在，流量会被拦截")
        XCTAssertNil(known.targetNote(for: known.groups[0].name, emptyGroups: ["韩国节点"]))
        XCTAssertNil(known.targetNote(for: nil, emptyGroups: ["韩国节点"]))
        // The proxy is not running: no list, but the extension's issue list still names the empty group.
        XCTAssertEqual(ProxyTargets.empty.targetNote(for: "韩国节点", emptyGroups: ["韩国节点"]), "「韩国节点」没有节点，流量会被拦截")
    }

    /// A group that currently resolves to an empty group is as blocked as the empty group itself, and reads the same.
    func testGroupResolvingToAnEmptyGroupIsEmptyToo() throws {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"AI","all":["AI","区域","DIRECT"]},
          "AI": {"name":"AI","type":"Selector","now":"区域","all":["区域","DIRECT"]},
          "区域": {"name":"区域","type":"Selector","now":"韩国节点","all":["韩国节点","DIRECT"]},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let known = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        XCTAssertEqual(known.targetIssue(for: "AI", emptyGroups: ["韩国节点"]), .empty)
        XCTAssertEqual(known.targetNote(for: "AI", emptyGroups: ["韩国节点"]), "「AI」没有节点，流量会被拦截")
        XCTAssertNil(known.targetIssue(for: "AI", emptyGroups: []))
        XCTAssertEqual(known.targetIssue(for: "旧组", emptyGroups: ["韩国节点"]), .missing)
        XCTAssertEqual(ProxyTargets.TargetIssue.missing.word, "目标已失效")
        XCTAssertEqual(ProxyTargets.TargetIssue.empty.word, "没有节点")
    }

    func testMissingTargetIsSaidOnceAsANote() {
        func entry(_ policy: AppPolicy?, missing: Bool) -> AppEntry {
            AppEntry(id: "x", identity: AppIdentity(bundlePath: "/Applications/X.app", bundleIdentifier: "x", name: "X", executablePath: nil),
                     match: nil, policy: policy, stat: nil, targetMissing: missing)
        }
        let policy = AppPolicy(match: .bundle(identifier: "x", path: "/Applications/X.app"), displayName: "X", action: .proxy(target: "香港 专线"))
        var strict = policy
        strict.strict = true
        XCTAssertEqual(entry(strict, missing: true).missingTargetNote, "「香港 专线」已不存在，流量会被拦截")
        XCTAssertTrue(entry(strict, missing: true).missingTargetBlocks, "the red triangle only where traffic is blocked")
        // R1: a non-strict app moved to 自动选择; nothing is blocked.
        XCTAssertEqual(entry(policy, missing: true).missingTargetNote, "「香港 专线」已不存在，现在使用自动选择")
        XCTAssertFalse(entry(policy, missing: true).missingTargetBlocks)
        XCTAssertNil(entry(policy, missing: false).missingTargetNote)
        XCTAssertNil(entry(nil, missing: true).missingTargetNote)
    }

    /// Shape of `GET /proxies` when the core has made a fallback group for strict-mode app "AI": the group is flagged
    /// `hidden` and also listed in GLOBAL.all.
    private static let withFallbackGroup = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","AI","AI · 可回退","日本","DIRECT"]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"AI","all":["AI","日本"]},
      "AI": {"name":"AI","type":"Selector","now":"日本","all":["日本"]},
      "AI · 可回退": {"name":"AI · 可回退","type":"Fallback","now":"AI","all":["AI","REJECT"],"hidden":true},
      "日本": {"name":"日本","type":"Hysteria2"},
      "DIRECT": {"name":"DIRECT","type":"Direct"},
      "REJECT": {"name":"REJECT","type":"Reject"}
    }}
    """

    func testHiddenFallbackGroupsAreNeitherGroupsNorTargets() throws {
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.withFallbackGroup.utf8))
        XCTAssertEqual(response.proxies["AI · 可回退"]?.hidden, true)
        XCTAssertEqual(response.policyGroups().map(\.name), ["节点选择", "AI"])
        let targets = ProxyTargets(response)
        XCTAssertEqual(targets.groups.map(\.name), ["节点选择", "AI"])
        XCTAssertEqual(targets.nodes.map(\.name), ["日本"])
    }

    func testFallbackSuffixAloneHidesAGroupEvenWithoutTheHiddenFlag() throws {
        let json = Self.withFallbackGroup.replacingOccurrences(of: ",\"hidden\":true", with: "")
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        XCTAssertNil(response.proxies["AI · 可回退"]?.hidden)
        XCTAssertEqual(response.policyGroups().map(\.name), ["节点选择", "AI"])
        XCTAssertEqual(ProxyTargets(response).groups.map(\.name), ["节点选择", "AI"])
    }
}
