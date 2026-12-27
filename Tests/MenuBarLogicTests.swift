import XCTest

final class MenuBarLogicTests: XCTestCase {
    private static let json = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"代理","all":["代理","自动","AI","流媒体","其他","更多","又一个","节点"]},
      "代理": {"name":"代理","type":"Selector","now":"节点","all":["自动","节点"]},
      "自动": {"name":"自动","type":"URLTest","now":"节点","all":["节点"]},
      "AI": {"name":"AI","type":"Selector","now":"节点","all":["节点"]},
      "流媒体": {"name":"流媒体","type":"Selector","now":"节点","all":["节点"]},
      "其他": {"name":"其他","type":"Selector","now":"节点","all":["节点"]},
      "更多": {"name":"更多","type":"Fallback","now":"节点","all":["节点"]},
      "又一个": {"name":"又一个","type":"Selector","now":"节点","all":["节点"]},
      "AI · 可回退": {"name":"AI · 可回退","type":"Fallback","now":"AI","all":["AI","DIRECT"]},
      "隐藏组": {"name":"隐藏组","type":"Selector","hidden":true,"now":"节点","all":["节点"]},
      "节点": {"name":"节点","type":"Vless","history":[{"time":"t","delay":50}]},
      "DIRECT": {"name":"DIRECT","type":"Direct"}
    }}
    """

    private func groups() throws -> [GroupSnapshot] {
        try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.json.utf8)).policyGroups()
    }

    private func names(_ groups: [GroupSnapshot]) -> [String] { groups.map(\.name) }

    // MARK: groups

    func testDefaultIsTheFirstTwoSelectorGroupsInControllerOrder() throws {
        // 自动 (URLTest) is skipped; fallback and hidden groups are not listed by the core view at all.
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: nil)), ["代理", "AI"])
    }

    func testHiddenAndFallbackGroupsNeverAppear() throws {
        let all = try groups()
        XCTAssertFalse(names(all).contains("AI · 可回退"))
        XCTAssertFalse(names(all).contains("隐藏组"))
        // Even if the owner's stored choice names them.
        XCTAssertEqual(names(MenuBarGroups.shown(all, chosen: ["AI · 可回退", "隐藏组", "AI"])), ["AI"])
    }

    func testExplicitChoiceFollowsControllerOrderAndMayIncludeAutomaticGroups() throws {
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: ["流媒体", "自动"])), ["自动", "流媒体"])
    }

    func testExplicitEmptyChoiceShowsNothing() throws {
        XCTAssertEqual(MenuBarGroups.shown(try groups(), chosen: []), [])
    }

    func testAtMostFourGroups() throws {
        let chosen = ["代理", "自动", "AI", "流媒体", "其他", "更多"]
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: chosen)), ["代理", "自动", "AI", "流媒体"])
        XCTAssertFalse(MenuBarGroups.canShowMore(try groups(), chosen: ["代理", "自动", "AI", "流媒体"]))
        XCTAssertTrue(MenuBarGroups.canShowMore(try groups(), chosen: ["代理", "自动", "AI"]))
    }

    func testVanishedNamesAreIgnoredAndDoNotCountTowardsTheMaximum() throws {
        let chosen = ["已删除", "AI", "也没了", "流媒体", "代理"]
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: chosen)), ["代理", "AI", "流媒体"])
        XCTAssertTrue(MenuBarGroups.canShowMore(try groups(), chosen: chosen))
    }

    func testToggleStartsFromTheDefaultAndStoresTheResult() throws {
        let all = try groups()
        XCTAssertEqual(MenuBarGroups.toggled("AI", in: all, chosen: nil), ["代理"])
        XCTAssertEqual(MenuBarGroups.toggled("流媒体", in: all, chosen: nil), ["代理", "AI", "流媒体"])
    }

    func testToggleRefusesAFifthGroupAndKeepsVanishedNames() throws {
        let all = try groups()
        let full = ["代理", "自动", "AI", "流媒体"]
        XCTAssertEqual(MenuBarGroups.toggled("其他", in: all, chosen: full), full)
        XCTAssertEqual(MenuBarGroups.toggled("AI", in: all, chosen: ["已删除", "AI"]), ["已删除"])
    }

    // MARK: Settings: groups by name from the stored profile

    /// An older profile still has its region url-test groups next to the default's service groups.
    private func candidates(chosen: [String]? = nil) -> [MenuBarGroups.Candidate] {
        var profile = DefaultProfile.make().profile
        profile.groups.append(.init(name: "香港节点", type: .urlTest, filter: "HK", interval: 600, tolerance: 100))
        return MenuBarGroups.candidates(profile: profile, chosen: chosen)
    }

    func testSettingsOffersNodeSelectionAndTheProfileSelectGroupsOnly() {
        XCTAssertEqual(candidates().map(\.name), ["节点选择", "Claude", "OpenAI", "Gemini", "其他国外 AI", "国内 AI", "流媒体", "Telegram", "谷歌服务", "微软服务", "苹果服务"],
                       "no 自动选择 and none of the six region groups")
        XCTAssertEqual(MenuBarGroups.candidates(profile: nil, chosen: nil).map(\.name), ["节点选择"], "before a profile is loaded")
    }

    func testAnAutomaticGroupStaysListedWhileTheStoredChoiceNamesItSoItCanBeSwitchedOff() {
        let listed = candidates(chosen: ["节点选择", "自动选择", "香港节点"]).map(\.name)
        XCTAssertEqual(listed.prefix(2), ["节点选择", "自动选择"])
        XCTAssertTrue(listed.contains("香港节点"))
        XCTAssertFalse(candidates(chosen: ["节点选择"]).map(\.name).contains("香港节点"))
    }

    func testSettingsDefaultMatchesWhatThePanelShowsWithoutAChoice() {
        XCTAssertEqual(MenuBarGroups.shown(candidates(), chosen: nil).map(\.name), ["节点选择", "Claude"])
    }

    func testSettingsToggleStoresNamesAndStopsAtFour() {
        let list = candidates()
        XCTAssertEqual(MenuBarGroups.toggled("Claude", in: list, chosen: nil), ["节点选择"])
        var chosen = MenuBarGroups.toggled("流媒体", in: list, chosen: nil)
        XCTAssertEqual(chosen, ["节点选择", "Claude", "流媒体"])
        chosen = MenuBarGroups.toggled("Telegram", in: list, chosen: chosen)
        XCTAssertFalse(MenuBarGroups.canShowMore(list, chosen: chosen), "four are on")
        XCTAssertEqual(MenuBarGroups.toggled("谷歌服务", in: list, chosen: chosen), chosen, "a fifth is refused")
        XCTAssertEqual(MenuBarGroups.toggled("流媒体", in: list, chosen: chosen), ["节点选择", "Claude", "Telegram"])
    }

    // MARK: icon

    func testIconIsActiveOnlyWhileRouting() {
        XCTAssertEqual(MenuBarIcon(phase: .running, needsAttention: false), MenuBarIcon(active: true, badge: false))
        XCTAssertTrue(MenuBarIcon(phase: .starting, needsAttention: false).active)
        XCTAssertFalse(MenuBarIcon(phase: .stopped, needsAttention: false).active)
        XCTAssertFalse(MenuBarIcon(phase: .stopping, needsAttention: false).active)
    }

    func testIconBadgeMeansTheOwnerIsNeeded() {
        let attention = MenuBarIcon(phase: .stopped, needsAttention: true)
        XCTAssertTrue(attention.badge)
        XCTAssertFalse(attention.active)
        XCTAssertTrue(MenuBarIcon(phase: .running, needsAttention: true).badge)
    }

    func testIconBadgeWhenTheCoreIsDownAndNotStarting() {
        func badge(_ runtime: ExtensionRuntimeStatus?, phase: RunPhase = .running) -> Bool {
            MenuBarIcon.coreNeedsAttention(phase: phase, runtime: runtime)
        }
        XCTAssertTrue(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动", coreStarting: false)))
        XCTAssertTrue(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false)), "an old extension never says it is starting")
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: true)), "preparing is transient")
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: true, paused: false, coreStarting: false)))
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: false), phase: .stopped))
        XCTAssertFalse(badge(nil))
    }

    // MARK: switch

    func testSwitchIsEnabledWithoutNodesOnlyWhileOn() {
        // No node: the switch cannot be turned on, but a running one can still be turned off, also mid-transition.
        XCTAssertFalse(RoutingSwitch.isEnabled(needsNodes: true, isOn: false))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: true, isOn: true))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: false, isOn: false))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: false, isOn: true))
    }
}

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

/// MB2: the panel's card, the group rows' trailing value, the node page's layout and the keys the panel answers.
final class MenuBarPanelLogicTests: XCTestCase {
    private static let json = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","自动选择","其他国外 AI","Gemini","流媒体"]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"🇭🇰 香港 01","all":["自动选择","🇭🇰 香港 01","🇯🇵 日本 01","DIRECT"]},
      "自动选择": {"name":"自动选择","type":"URLTest","now":"🇯🇵 日本 01","all":["🇭🇰 香港 01","🇯🇵 日本 01"]},
      "其他国外 AI": {"name":"其他国外 AI","type":"Selector","now":"🇯🇵 日本 01","all":["节点选择","🇯🇵 日本 01"]},
      "Gemini": {"name":"Gemini","type":"Selector","now":"节点选择","all":["其他国外 AI","节点选择","自动选择","DIRECT","🇭🇰 香港 01","🇯🇵 日本 01"]},
      "流媒体": {"name":"流媒体","type":"Selector","now":"DIRECT","all":["DIRECT","🇭🇰 香港 01"]},
      "🇭🇰 香港 01": {"name":"🇭🇰 香港 01","type":"Vless","history":[{"time":"t","delay":80}]},
      "🇯🇵 日本 01": {"name":"🇯🇵 日本 01","type":"Vless","history":[{"time":"t","delay":0}]},
      "DIRECT": {"name":"DIRECT","type":"Direct"}
    }}
    """

    private func groups() throws -> [GroupSnapshot] {
        try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.json.utf8)).policyGroups()
    }

    private func group(_ name: String) throws -> GroupSnapshot {
        try XCTUnwrap(groups().first { $0.name == name })
    }

    // MARK: Card

    func testExitBlockStandsForTheSelectGroupAndOpensIt() throws {
        let all = try groups()
        let listed = all.filter { ["节点选择", "其他国外 AI", "流媒体"].contains($0.name) }
        let select = try group("节点选择")
        let layout = MenuBarCard.layout(exit: .node("🇭🇰 香港 01"), mode: .rule, isOn: true, listed: listed, selectGroup: select)
        XCTAssertEqual(layout.exit, .node("🇭🇰 香港 01"))
        XCTAssertEqual(layout.exitGroup, "节点选择")
        XCTAssertEqual(layout.rows, ["其他国外 AI", "流媒体"])
    }

    func testDirectModeFoldsTheExitIntoAnOrdinaryRow() throws {
        let all = try groups()
        let listed = all.filter { ["节点选择", "流媒体"].contains($0.name) }
        let layout = MenuBarCard.layout(exit: .direct, mode: .direct, isOn: true, listed: listed, selectGroup: try group("节点选择"))
        XCTAssertNil(layout.exit)
        XCTAssertNil(layout.exitGroup)
        XCTAssertEqual(layout.rows, ["节点选择", "流媒体"])
    }

    func testTheExitShapeFollowsTheModeNotTheRunState() throws {
        let select = try group("节点选择")
        // Stopped in 直连 mode: an ordinary row, not a large node the next start would not use.
        let stoppedDirect = MenuBarCard.layout(exit: .node("🇭🇰 香港 01"), mode: .direct, isOn: false, listed: [select], selectGroup: select)
        XCTAssertNil(stoppedDirect.exit)
        XCTAssertEqual(stoppedDirect.rows, ["节点选择"])
        // Stopped, starting or with the core down in 规则 / 全局: the exit block, with the remembered node.
        for mode in [OutboundMode.rule, .global] {
            for isOn in [false, true] {
                let layout = MenuBarCard.layout(exit: .node("🇭🇰 香港 01"), mode: mode, isOn: isOn, listed: [select], selectGroup: select)
                XCTAssertEqual(layout.exit, .node("🇭🇰 香港 01"))
                XCTAssertEqual(layout.exitGroup, "节点选择")
                XCTAssertEqual(layout.rows, [])
            }
        }
    }

    func testWithoutAnExitTheSelectGroupIsARowOnlyWhenChosen() throws {
        // Nothing to name (a remembered automatic choice): the groups can still be chosen ahead.
        let listed = [try group("节点选择"), try group("流媒体")]
        XCTAssertEqual(MenuBarCard.layout(exit: nil, mode: .rule, isOn: true, listed: listed, selectGroup: try group("节点选择")).rows,
                       ["节点选择", "流媒体"])
        XCTAssertEqual(MenuBarCard.layout(exit: nil, mode: .rule, isOn: true, listed: [try group("流媒体")],
                                          selectGroup: try group("节点选择")).rows, ["流媒体"])
    }

    func testTheExitIsNotAControlWhenTheSelectGroupIsAutomatic() throws {
        let automatic = try group("自动选择")
        let layout = MenuBarCard.layout(exit: .node("🇯🇵 日本 01"), mode: .rule, isOn: true, listed: [], selectGroup: automatic)
        XCTAssertNil(layout.exitGroup)
    }

    // MARK: Group rows

    func testRowNamesTheChosenNode() throws {
        let text = try XCTUnwrap(MenuBarMemberText.of(try group("其他国外 AI")))
        XCTAssertEqual(text.text, "🇯🇵 日本 01")
        XCTAssertTrue(text.isNode)
    }

    func testAMemberGroupIsNamedAsTheMenusNameItWithTheNodeInTheTooltip() throws {
        let text = try XCTUnwrap(MenuBarMemberText.of(try group("Gemini")))
        XCTAssertEqual(text.text, ServiceRouting.followLabel)
        XCTAssertFalse(text.isNode)
        XCTAssertEqual(text.help, "节点选择 → 🇭🇰 香港 01")
        XCTAssertEqual(MenuBarMemberText.followLabel(DefaultProfile.foreignAI), ServiceRouting.followForeignAILabel)
        XCTAssertEqual(MenuBarMemberText.followLabel("自动选择"), "自动选择")
    }

    func testDirectIsNotANode() throws {
        let text = try XCTUnwrap(MenuBarMemberText.of(try group("流媒体")))
        XCTAssertEqual(text.text, "直连")
        XCTAssertFalse(text.isNode)
    }

    func testNothingForAnAutomaticGroupRememberedFromTheLastRun() throws {
        var remembered = try group("自动选择")
        remembered.currentIsUnknown = true
        XCTAssertNil(MenuBarMemberText.of(remembered))
    }

    func testTimeoutOfTheChosenNodeIsTheRowsFailure() throws {
        XCTAssertEqual(try group("其他国外 AI").listFailure, .timeout)
        XCTAssertNil(try group("节点选择").listFailure)
    }

    // MARK: Figures

    func testFigureSplitsNumberAndUnit() {
        XCTAssertTrue(MenuBarFigure.split("12.4 MB/s") == ("12.4", "MB/s"))
        XCTAssertTrue(MenuBarFigure.split("1.2 GB") == ("1.2", "GB"))
        XCTAssertTrue(MenuBarFigure.split("—") == ("—", ""))
    }

    // MARK: Node page

    private func sections(_ name: String, search: String = "") throws -> [NodeTileSections.Section] {
        let all = try groups()
        let protocols = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        return MenuBarNodeList.sections(group: try group(name), groups: all, protocols: protocols, isLive: true, search: search)
    }

    func testRowsComeFirstAndNodesFormOneGrid() throws {
        let blocks = MenuBarNodePage.blocks(try sections("Gemini"))
        let rows = blocks.compactMap { if case .row(let tile) = $0 { return tile.title } else { return nil } }
        XCTAssertEqual(rows, [ServiceRouting.followForeignAILabel, ServiceRouting.followLabel, "自动选择", "直连"])
        guard case .grid(_, let tiles)? = blocks.last else { return XCTFail("nodes are a grid") }
        XCTAssertEqual(tiles.map(\.id), ["🇭🇰 香港 01", "🇯🇵 日本 01"])
        XCTAssertEqual(blocks.filter { if case .row = $0 { return true } else { return false } }.count, 4)
    }

    func testEachRowIsARunOfItsOwnForTheArrowKeys() throws {
        let runs = MenuBarNodePage.focusRuns(MenuBarNodePage.blocks(try sections("节点选择")))
        XCTAssertEqual(runs, [["自动选择"], ["DIRECT"], ["🇭🇰 香港 01", "🇯🇵 日本 01"]])
        // Down from 直连 enters the grid; up from the grid's first tile goes back to 直连.
        XCTAssertEqual(TileFocus.next(from: "DIRECT", .down, sections: runs, columns: MenuBarNodePage.columns), "🇭🇰 香港 01")
        XCTAssertEqual(TileFocus.next(from: "🇯🇵 日本 01", .up, sections: runs, columns: MenuBarNodePage.columns), "DIRECT")
    }

    func testRegionTitlesOnlyWhenTheListIsLong() throws {
        // Two nodes: one grid, no region titles.
        XCTAssertFalse(MenuBarNodePage.blocks(try sections("节点选择")).contains { if case .title = $0 { return true } else { return false } })
        var long = try group("节点选择")
        long.rows += (1...12).map { NodeRow(name: "🇺🇸 美国 \($0)", type: "Vless", delay: .unknown, isCurrent: false, isTestable: true) }
        let protocols = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        let blocks = MenuBarNodePage.blocks(MenuBarNodeList.sections(group: long, groups: [long], protocols: protocols, isLive: true, search: ""))
        let titles = blocks.compactMap { if case .title(let title) = $0 { return title } else { return nil } }
        XCTAssertEqual(titles, ["香港", "日本", "美国"])
        XCTAssertTrue(MenuBarNodePage.offersSearch(memberCount: long.rows.count))
        XCTAssertFalse(MenuBarNodePage.offersSearch(memberCount: 12))
    }

    func testSearchKeepsOnlyMatchingMembers() throws {
        let blocks = MenuBarNodePage.blocks(try sections("节点选择", search: "日本"))
        XCTAssertEqual(MenuBarNodePage.focusRuns(blocks), [["🇯🇵 日本 01"]])
    }

    // MARK: Keys

    func testCommandQAndCommaAreTheFootersShortcuts() {
        XCTAssertEqual(MenuBarKey.action(characters: "q", command: true, otherModifiers: false, isEscape: false, onNodePage: false), .quit)
        XCTAssertEqual(MenuBarKey.action(characters: ",", command: true, otherModifiers: false, isEscape: false, onNodePage: true), .settings)
        XCTAssertNil(MenuBarKey.action(characters: "q", command: true, otherModifiers: true, isEscape: false, onNodePage: false))
        XCTAssertNil(MenuBarKey.action(characters: "q", command: false, otherModifiers: false, isEscape: false, onNodePage: false))
        XCTAssertNil(MenuBarKey.action(characters: "w", command: true, otherModifiers: false, isEscape: false, onNodePage: false))
    }

    func testEscapeClearsTheSearchBeforeLeavingAndLeavesUnconfirmedInputToTheInputMethod() {
        XCTAssertEqual(MenuBarKey.action(characters: "\u{1b}", command: false, otherModifiers: false, isEscape: true, onNodePage: true,
                                         searchHasText: true), .clearSearch)
        XCTAssertNil(MenuBarKey.action(characters: "\u{1b}", command: false, otherModifiers: false, isEscape: true, onNodePage: true,
                                       hasMarkedText: true, searchHasText: true))
        XCTAssertNil(MenuBarKey.action(characters: "\u{1b}", command: false, otherModifiers: false, isEscape: true, onNodePage: true,
                                       hasMarkedText: true))
    }

    func testEscapeGoesBackOnlyFromTheNodePage() {
        XCTAssertEqual(MenuBarKey.action(characters: "\u{1b}", command: false, otherModifiers: false, isEscape: true, onNodePage: true), .back)
        XCTAssertNil(MenuBarKey.action(characters: "\u{1b}", command: false, otherModifiers: false, isEscape: true, onNodePage: false))
    }
}
