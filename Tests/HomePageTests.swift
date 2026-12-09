import XCTest

/// UX8b, OV1a: the window's order, the page it opens on, 节点选择 as the first selection, and the texts the mode adds.
final class HomePageTests: XCTestCase {
    func testSidebarOrderAndShortcuts() {
        XCTAssertEqual(Page.allCases, [.overview, .nodes, .apps, .connections, .rules])
        // The window's title is the sidebar's name for every page.
        XCTAssertEqual(Page.allCases.map(\.title), ["概览", "节点", "应用", "连接", "规则"])
        XCTAssertEqual(Page.allCases.map { String($0.shortcut.character) }, ["1", "2", "3", "4", "5"])
        XCTAssertEqual(Set(Page.stackOrder), Set(Page.allCases))
    }

    func testRenamingTheRulesPageKeepsItsStoredName() {
        XCTAssertEqual(Page.rules.rawValue, "rules")
        XCTAssertEqual(Page(rawValue: "rules")?.title, "规则", "a window that last showed it reopens on it")
    }

    // MARK: default page

    func testOpensOnOverviewWhenNothingIsStored() {
        XCTAssertEqual(DefaultPage.resolve(explicit: nil, stored: nil), .overview)
    }

    func testOpensOnTheStoredPage() {
        XCTAssertEqual(DefaultPage.resolve(explicit: nil, stored: "connections"), .connections)
        XCTAssertEqual(DefaultPage.resolve(explicit: nil, stored: "rules"), .rules)
    }

    func testAnExplicitPageWinsOverTheStoredOne() {
        XCTAssertEqual(DefaultPage.resolve(explicit: "apps", stored: "rules"), .apps)
    }

    func testUnknownNamesFallThrough() {
        XCTAssertEqual(DefaultPage.resolve(explicit: "bogus", stored: "rules"), .rules)
        XCTAssertEqual(DefaultPage.resolve(explicit: nil, stored: "bogus"), .overview)
    }

    // MARK: what the 节点 page shows (NF1)

    func testTilesWhenNodeSelectionIsListedAndTheTableOtherwise() {
        XCTAssertEqual(NodesPageView.resolve(style: .tiles, requestedGroup: nil, listed: ["自动选择", CoreDefaults.selectGroup]), .tiles)
        XCTAssertEqual(NodesPageView.resolve(style: .table, requestedGroup: nil, listed: [CoreDefaults.selectGroup]), .table)
        // Nothing listed yet (never started, nothing remembered): the table works from the stored links.
        XCTAssertEqual(NodesPageView.resolve(style: .tiles, requestedGroup: nil, listed: []), .table)
    }

    func testAListedGroupOpensItsMembersAndNodeSelectionIsThePageItself() {
        let listed = [CoreDefaults.selectGroup, "自动选择", "公司网络"]
        XCTAssertEqual(NodesPageView.resolve(style: .tiles, requestedGroup: "自动选择", listed: listed), .members)
        XCTAssertEqual(NodesPageView.resolve(style: .table, requestedGroup: "公司网络", listed: listed), .members)
        XCTAssertEqual(NodesPageView.resolve(style: .tiles, requestedGroup: CoreDefaults.selectGroup, listed: listed), .tiles)
        // A group the core no longer lists falls back to the page.
        XCTAssertEqual(NodesPageView.resolve(style: .tiles, requestedGroup: "已删除", listed: listed), .tiles)
    }

    func testStyleResolution() {
        XCTAssertEqual(NodesStyle.resolve(explicit: nil, stored: nil), .tiles)
        XCTAssertEqual(NodesStyle.resolve(explicit: nil, stored: "table"), .table)
        XCTAssertEqual(NodesStyle.resolve(explicit: "tiles", stored: "table"), .tiles)
        XCTAssertEqual(NodesStyle.resolve(explicit: "bogus", stored: "bogus"), .tiles)
    }

    // MARK: sidebar status line

    func testRunningAndStoppedSayNothingBecauseTheSwitchDoes() {
        for title in [RoutingStatus.runningTitle, RoutingStatus.stoppedTitle] {
            XCTAssertNil(SidebarStatus.line(extensionLine: nil, routingTitle: title))
            XCTAssertNil(SidebarStatus.spinnerText(extensionLine: nil, routingTitle: title))
        }
        XCTAssertEqual(RoutingStatus.lines(phase: .stopped).title, RoutingStatus.stoppedTitle)
    }

    func testTransitionsAreTheSpinnersTextAndNeverALine() {
        for title in ["正在启动…", "正在停止…", "正在重连…", "正在准备内核…"] {
            XCTAssertNil(SidebarStatus.line(extensionLine: nil, routingTitle: title))
            XCTAssertEqual(SidebarStatus.spinnerText(extensionLine: nil, routingTitle: title), title)
            // `其他应用现在是直连` goes with the preparing core, which is no problem yet.
            XCTAssertNil(SidebarStatus.note(routingTitle: title, note: RoutingStatus.directNote))
        }
    }

    func testTheCoreDownTitleIsALineWithItsNote() {
        XCTAssertEqual(SidebarStatus.line(extensionLine: nil, routingTitle: RoutingStatus.coreDownTitle), RoutingStatus.coreDownTitle)
        XCTAssertNil(SidebarStatus.spinnerText(extensionLine: nil, routingTitle: RoutingStatus.coreDownTitle))
        XCTAssertEqual(SidebarStatus.note(routingTitle: RoutingStatus.coreDownTitle, note: RoutingStatus.directNote), RoutingStatus.directNote)
    }

    func testTheExtensionsLineAlwaysWinsAndHasNoSpinner() {
        XCTAssertEqual(SidebarStatus.line(extensionLine: "等待批准", routingTitle: RoutingStatus.stoppedTitle), "等待批准")
        XCTAssertEqual(SidebarStatus.line(extensionLine: "正在激活…", routingTitle: "正在启动…"), "正在激活…")
        XCTAssertNil(SidebarStatus.spinnerText(extensionLine: "正在激活…", routingTitle: "正在启动…"))
    }

    // MARK: group list sections

    private func snapshot(_ name: String, _ kind: PolicyGroupKind) -> GroupSnapshot {
        GroupSnapshot(name: name, kind: kind, current: nil, currentNode: nil, currentDelay: .unknown, rows: [])
    }

    func testListSectionsSplitTopServiceAndRegionGroups() {
        let groups = [snapshot("Telegram", .selector), snapshot(CoreDefaults.autoGroup, .urlTest), snapshot("日本", .urlTest),
                      snapshot(CoreDefaults.selectGroup, .selector), snapshot("流媒体", .fallback), snapshot("新加坡", .urlTest)]
        let sections = GroupSection.listSections(groups)
        // 节点选择 and 自动选择 first, then the selectors and fallbacks in core order.
        XCTAssertEqual(sections.top.map(\.name), [CoreDefaults.selectGroup, CoreDefaults.autoGroup])
        XCTAssertEqual(sections.services.map(\.name), ["Telegram", "流媒体"])
        XCTAssertEqual(sections.regions.map(\.name), ["日本", "新加坡"])
    }

    func testListSectionsOmitWhatIsNotThere() {
        let sections = GroupSection.listSections([snapshot("Telegram", .selector)])
        XCTAssertTrue(sections.top.isEmpty)
        XCTAssertEqual(sections.services.map(\.name), ["Telegram"])
        XCTAssertTrue(sections.regions.isEmpty)
        XCTAssertTrue(GroupSection.listSections([]).services.isEmpty)
    }

    // MARK: member protocol text

    func testAGroupMemberHasNoProtocolButATooltipAndBuiltinsStayEmpty() {
        let group = NodeRow(name: "自动选择", type: "自动选择", delay: .unknown, isCurrent: false, isTestable: false, isGroup: true)
        let node = NodeRow(name: "新加坡 Reality", type: "VLESS", delay: .milliseconds(80), isCurrent: true, isTestable: true)
        let direct = NodeRow(name: "DIRECT", type: "直连", delay: .unknown, isCurrent: false, isTestable: false)
        XCTAssertEqual(group.protocolText, "")
        XCTAssertEqual(group.protocolHelp, "策略组")
        XCTAssertEqual(node.protocolText, "VLESS")
        XCTAssertNil(node.protocolHelp)
        XCTAssertEqual(direct.protocolText, "")
        XCTAssertNil(direct.protocolHelp)
    }

    // MARK: mode texts

    func testRulesBadgeHelpOnlyOutsideRuleMode() {
        XCTAssertNil(OutboundMode.rule.rulesBadgeHelp)
        XCTAssertEqual(OutboundMode.global.rulesBadgeHelp, "出站模式为全局，这些规则不生效")
        XCTAssertEqual(OutboundMode.direct.rulesBadgeHelp, "出站模式为直连，这些规则不生效")
    }

    func testFollowDefaultHelpNamesTheLiveModeOnlyOutsideRule() {
        XCTAssertNil(OutboundMode.rule.followDefaultHelp)
        XCTAssertEqual(OutboundMode.global.followDefaultHelp, "出站模式：全局")
        XCTAssertEqual(OutboundMode.direct.followDefaultHelp, "出站模式：直连")
    }
}
