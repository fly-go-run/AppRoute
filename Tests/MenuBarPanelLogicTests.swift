import XCTest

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
