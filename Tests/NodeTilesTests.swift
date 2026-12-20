import XCTest

final class NodeTilesTests: XCTestCase {
    private func row(_ name: String, current: Bool = false, group: Bool = false, delay: DelayState = .milliseconds(80)) -> NodeRow {
        NodeRow(name: name, type: group ? "选择" : "VLESS", delay: delay, isCurrent: current,
                isTestable: !group && ProxyTypeLabel.builtinName(name) == nil, isGroup: group)
    }

    private func group(_ name: String, _ kind: PolicyGroupKind, _ rows: [NodeRow], current: String? = nil) -> GroupSnapshot {
        GroupSnapshot(name: name, kind: kind, current: current, currentNode: current, currentDelay: .unknown, rows: rows)
    }

    private func tiles(_ rows: [NodeRow]) -> [NodeTile] {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        return rows.map { NodeTile.make($0, groups: [], protocols: index, showsDelay: true) }
    }

    private func nodeNames(_ count: Int, prefix: String) -> [String] { (1...count).map { "\(prefix) \($0)" } }

    // MARK: Regions (from names, NF1)

    func testARegionComesFromTheNameAndTheFlagNotFromAGroup() {
        XCTAssertEqual(NodeFlag.region(of: "HK 01"), "香港")
        XCTAssertEqual(NodeFlag.region(of: "香港 Reality"), "香港")
        XCTAssertEqual(NodeFlag.region(of: "🇯🇵 节点 7"), "日本", "a flag in the name is read, not only the words")
        XCTAssertEqual(NodeFlag.region(of: "Singapore 02"), "新加坡")
        XCTAssertEqual(NodeFlag.region(of: "高雄 01"), "台湾")
        XCTAssertEqual(NodeFlag.region(of: "首尔 01"), "韩国")
        XCTAssertNil(NodeFlag.region(of: "家宽 VLESS"))
        XCTAssertNil(NodeFlag.region(of: "Russia 01"), "US does not match Russia")
    }

    func testTheRegionsAreListedInTheOwnersOrderWithOtherLast() {
        XCTAssertEqual(NodeTileSections.regionOrder, ["香港", "台湾", "日本", "新加坡", "美国", "韩国", "其他"])
    }

    // MARK: Sections

    func testUpToTwelveNodesAreOneGridWithTheSpecialsFirst() {
        let all = tiles(nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(3, prefix: "JP").map { row($0) } + [row("DIRECT"), row("自动选择", group: true)])
        let sections = NodeTileSections.make(all: all, shown: all)
        XCTAssertEqual(sections.count, 1)
        XCTAssertNil(sections[0].title)
        XCTAssertEqual(Array(sections[0].tiles.map(\.id).prefix(2)), ["DIRECT", "自动选择"], "specials ahead of the nodes, whatever order the core lists")
        XCTAssertEqual(sections[0].tiles.count, 13)
    }

    func testMoreThanTwelveNodesAcrossRegionsAreSplitWithTheSpecialsInARowOfTheirOwn() {
        let rows = [row("自动选择", group: true), row("DIRECT")] + nodeNames(4, prefix: "JP").map { row($0) } +
            nodeNames(8, prefix: "HK").map { row($0) } + [row("Home"), row("US 1")]
        let all = tiles(rows)
        let sections = NodeTileSections.make(all: all, shown: all)
        XCTAssertEqual(sections.map(\.title), [nil, "香港", "日本", "美国", "其他"])
        XCTAssertEqual(sections.map(\.kind), [.leading, .region, .region, .region, .region])
        XCTAssertEqual(sections[0].tiles.map(\.id), ["自动选择", "DIRECT"])
        XCTAssertEqual(sections[1].tiles.map(\.id), nodeNames(8, prefix: "HK"))
        XCTAssertEqual(sections[2].tiles.map(\.id), nodeNames(4, prefix: "JP"))
        XCTAssertEqual(sections[3].tiles.map(\.id), ["US 1"])
        XCTAssertEqual(sections[4].tiles.map(\.id), ["Home"])
    }

    func testSectioningNeedsNoGroupAtAll() {
        // The sections are the same whatever groups exist: they are read from the names.
        let all = tiles(nodeNames(13, prefix: "HK").map { row($0) } + [row("JP 1")])
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all).map(\.title), ["香港", "日本"])
    }

    func testSectionIdsAreUnique() {
        let all = tiles([row("自动选择", group: true)] + nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(4, prefix: "JP").map { row($0) } + [row("Y 1")])
        let sections = NodeTileSections.make(all: all, shown: all)
        XCTAssertEqual(Set(sections.map(\.id)).count, sections.count)
    }

    func testTilesSharingATitleInOneSectionNameTheirSource() {
        // Two subscriptions' `香港 01` show one display name; the core names differ by the subscription id.
        var all = tiles([row("香港 01 · a"), row("香港 01 · b"), row("日本 01")])
        all[0].title = "香港 01"; all[0].source = "机场 A"
        all[1].title = "香港 01"; all[1].source = "机场 B"
        // By source the two sit in sections of their own (UX13); the layout that keeps them together is the region one.
        let sections = NodeTileSections.make(all: all, shown: all, bySource: false)
        XCTAssertEqual(sections[0].tiles.map(\.showsSource), [true, true, false])
        // A search that leaves one of them still reads the same way only if both remain.
        XCTAssertEqual(NodeTileSections.make(all: all, shown: [all[0], all[2]], bySource: false)[0].tiles.map(\.showsSource), [false, false])
    }

    func testAFlagInTheNameStaysInTheTitle() {
        let tile = tiles([row("🇭🇰 香港 01")])[0]
        XCTAssertEqual(tile.title, "🇭🇰 香港 01")
    }

    func testThirteenNodesInOneRegionStayOneGrid() {
        let all = tiles(nodeNames(13, prefix: "HK").map { row($0) })
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all).count, 1)
    }

    func testTwelveIsNotEnoughAndThirteenIs() {
        let twelve = tiles(nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(4, prefix: "JP").map { row($0) })
        let thirteen = tiles(nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(4, prefix: "JP").map { row($0) } + [row("Home")])
        XCTAssertEqual(NodeTileSections.make(all: twelve, shown: twelve).count, 1)
        XCTAssertEqual(NodeTileSections.make(all: thirteen, shown: thirteen).count, 3)
    }

    func testASearchFiltersTilesButNotTheLayout() {
        let rows = nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(4, prefix: "JP").map { row($0) } + [row("Home")]
        let all = tiles(rows)
        let shown = all.filter { $0.id.hasPrefix("JP") }
        XCTAssertEqual(NodeTileSections.make(all: all, shown: shown).map(\.title), ["日本"])
        XCTAssertTrue(NodeTileSections.make(all: all, shown: []).isEmpty)
    }

    // MARK: Tiles

    func testTileKindsAndDelayRules() {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        let auto = group("自动选择", .urlTest, [row("HK 1")], current: "HK 1")
        func make(_ r: NodeRow, live: Bool = true) -> NodeTile { NodeTile.make(r, groups: [auto], protocols: index, showsDelay: live) }
        let node = make(row("HK 1", delay: .milliseconds(120)))
        XCTAssertEqual(node.kind, .node)
        XCTAssertEqual(node.delay, .milliseconds(120))
        XCTAssertEqual(make(row("HK 1", delay: .milliseconds(120)), live: false).delay, .unknown)
        XCTAssertEqual(make(row("HK 1", delay: .testing)).delay, .testing)
        let direct = make(row("DIRECT"))
        XCTAssertEqual(direct.kind, .builtin)
        XCTAssertEqual(direct.title, "直连")
        XCTAssertEqual(direct.delay, .unknown)
        let member = make(row("自动选择", group: true, delay: .milliseconds(90)))
        XCTAssertEqual(member.kind, .group)
        XCTAssertEqual(member.resolved, "HK 1")
        XCTAssertEqual(member.delay, .unknown)
    }

    func testAGroupMemberResolvingToDirectReadsDirectAndAnUnknownOneNothing() {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        var remembered = group("自动选择", .urlTest, [row("HK 1")])
        remembered.currentIsUnknown = true
        let toDirect = group("国内 AI", .selector, [row("DIRECT")], current: "DIRECT")
        let member = row("国内 AI", group: true)
        XCTAssertEqual(NodeTile.make(member, groups: [toDirect], protocols: index, showsDelay: false).resolved, "直连")
        XCTAssertNil(NodeTile.make(row("自动选择", group: true), groups: [remembered], protocols: index, showsDelay: false).resolved)
    }

    func testTheTooltipCarriesProtocolServerAndSourceNotTheTile() {
        let manual = NodeList(text: "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Manual")
        let sections = [SubscriptionNodeSection(id: "sub", name: "机场", nodes: [
            .init(id: "Sub 1", name: "Sub 1", protocolLabel: "Hysteria 2", hostPort: "hy.example.org:10700")])]
        let index = NodeProtocolIndex(manual: manual, subscriptions: sections)
        let subscribed = NodeTile.make(row("Sub 1"), groups: [], protocols: index, showsDelay: true)
        XCTAssertEqual(subscribed.help, "Sub 1\nHysteria 2\nhy.example.org:10700\n来源 机场")
        let local = NodeTile.make(row("Manual"), groups: [], protocols: index, showsDelay: true)
        XCTAssertEqual(local.help, "Manual\n\(manual.nodes[0].protocolLabel)\nexample.com:443")
    }

    func testAChainedNodeKeepsItsNoteInTheTooltip() {
        var chained = row("Landing")
        chained.chainNote = ChainRules.Note(text: "入口 香港节点", isProblem: false)
        let tile = NodeTile.make(chained, groups: [], protocols: NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: []), showsDelay: true)
        XCTAssertTrue(tile.help.hasSuffix("入口 香港节点"))
        XCTAssertEqual(tile.chainNote?.isProblem, false)
    }

    // MARK: Sections by source (UX13)

    /// Tiles of one source; the id and name are what `NodeTile.make` would read from the index. The id is the name unless given.
    private func sourced(_ source: String, id: String? = nil, _ names: [String]) -> [NodeTile] {
        let manual = source == NodeTileSections.manualSource
        return tiles(names.map { row($0) }).map {
            var tile = $0
            tile.source = source
            tile.sourceID = id ?? (manual ? NodeTileSections.manualSourceID : source)
            return tile
        }
    }

    private let tableOrder = [NodeTileSections.manualSourceID, "极光云", "备用订阅"]

    func testTwoSourcesGetOneSectionEachInTheTablesOrderWithRegionsInside() {
        // The core lists the subscription first and the regions mixed; the table lists 手动添加 first.
        let all = tiles([row("自动选择", group: true), row("DIRECT")]) + sourced("极光云", ["日本 01", "香港 01", "Z 1"])
            + sourced(NodeTileSections.manualSource, ["美国 1", "香港 A", "日本 A", "香港 B"])
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder)
        XCTAssertEqual(sections.map(\.title), [nil, "手动添加", "极光云"])
        XCTAssertEqual(sections.map(\.kind), [.leading, .source, .source])
        XCTAssertEqual(sections[0].tiles.map(\.id), ["自动选择", "DIRECT"])
        XCTAssertEqual(sections[1].tiles.map(\.id), ["香港 A", "香港 B", "日本 A", "美国 1"], "by region, the group's order inside one")
        XCTAssertEqual(sections[2].tiles.map(\.id), ["香港 01", "日本 01", "Z 1"], "no region last")
    }

    func testTwoSourcesAlwaysSplitHoweverFewNodesThereAre() {
        let all = sourced(NodeTileSections.manualSource, ["香港 A"]) + sourced("极光云", ["香港 B"])
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder).map(\.title), ["手动添加", "极光云"])
    }

    func testSubscriptionsFollowTheirConfiguredOrderAndAnUnlistedSourceComesLast() {
        let all = sourced("备用订阅", ["日本 1"]) + sourced("极光云", ["日本 2"]) + sourced("新来源", ["日本 3"])
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder).map(\.title), ["极光云", "备用订阅", "新来源"])
    }

    func testTwoSubscriptionsWithTheSameNameStayTwoSources() {
        let a = sourced("example.com", id: "aaaa", ["香港 A1", "日本 A1"])
        let b = sourced("example.com", id: "bbbb", ["香港 B1"])
        // Without a manual node: two sections, not one source.
        var all = a + b
        var sections = NodeTileSections.make(all: all, shown: all, sourceOrder: [NodeTileSections.manualSourceID, "aaaa", "bbbb"])
        XCTAssertEqual(sections.map(\.title), ["example.com", "example.com"])
        XCTAssertEqual(sections.map { $0.tiles.map(\.id) }, [["香港 A1", "日本 A1"], ["香港 B1"]])
        XCTAssertEqual(Set(sections.map(\.id)).count, 2, "section ids differ although the titles do not")
        // With one: three sections, ids unique.
        all = sourced(NodeTileSections.manualSource, ["美国 M1"]) + a + b
        sections = NodeTileSections.make(all: all, shown: all, sourceOrder: [NodeTileSections.manualSourceID, "aaaa", "bbbb"])
        XCTAssertEqual(sections.map(\.title), ["手动添加", "example.com", "example.com"])
        XCTAssertEqual(Set(sections.map(\.id)).count, 3)
        // A search keeps each node in its own subscription's section.
        let shown = all.filter { $0.id == "香港 B1" }
        XCTAssertEqual(NodeTileSections.make(all: all, shown: shown, sourceOrder: ["aaaa", "bbbb"]).map { $0.tiles.map(\.id) }, [["香港 B1"]])
    }

    func testTheIndexGivesANodesSubscriptionId() {
        let sections = [SubscriptionNodeSection(id: "s1", name: "机场", nodes: [
            .init(id: "Sub 1", name: "Sub 1", protocolLabel: "Hysteria 2", hostPort: "h:1")])]
        let manual = NodeList(text: "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Manual")
        let index = NodeProtocolIndex(manual: manual, subscriptions: sections)
        XCTAssertEqual(NodeTile.make(row("Sub 1"), groups: [], protocols: index, showsDelay: true).sourceID, "s1")
        XCTAssertEqual(NodeTile.make(row("Manual"), groups: [], protocols: index, showsDelay: true).sourceID, NodeTileSections.manualSourceID)
    }

    func testOneSourceKeepsTheRegionLayout() {
        let rows = nodeNames(8, prefix: "HK").map { row($0) } + nodeNames(4, prefix: "JP").map { row($0) } + [row("Home")]
        let all = tiles(rows).map { var tile = $0; tile.source = "极光云"; return tile }
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder).map(\.title), ["香港", "日本", "其他"])
        let few = Array(all.prefix(5))
        XCTAssertEqual(NodeTileSections.make(all: few, shown: few, sourceOrder: tableOrder).count, 1)
    }

    func testASearchKeepsTheSourceLayout() {
        let all = sourced(NodeTileSections.manualSource, ["香港 A", "日本 A"]) + sourced("极光云", ["香港 B", "日本 B"])
        let shown = all.filter { $0.id == "日本 B" }
        XCTAssertEqual(NodeTileSections.make(all: all, shown: shown, sourceOrder: tableOrder).map(\.title), ["极光云"])
        XCTAssertTrue(NodeTileSections.make(all: all, shown: [], sourceOrder: tableOrder).isEmpty)
    }

    func testThePanelKeepsRegionSectionsWhateverTheSources() {
        let all = sourced(NodeTileSections.manualSource, nodeNames(8, prefix: "HK")) + sourced("极光云", nodeNames(5, prefix: "JP"))
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, bySource: false).map(\.title), ["香港", "日本"])
    }

    // MARK: Folding source sections and regions inside a source (UX15)

    func testASourceSectionFoldsOnlyWhenItIsFoldedAndHoldsNoCurrentChoice() {
        var current = sourced("极光云", ["香港 B"])
        current[0].isCurrent = true
        let all = sourced(NodeTileSections.manualSource, ["香港 A"]) + current
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder)
        let (manual, subscription) = (sections[0], sections[1])
        let folded: Set<String> = [NodeTileSections.manualSourceID, "极光云"]
        XCTAssertFalse(NodeTileSections.isOpen(manual, folded: folded, query: ""))
        XCTAssertTrue(NodeTileSections.isOpen(manual, folded: [], query: ""))
        XCTAssertTrue(NodeTileSections.isOpen(subscription, folded: folded, query: ""), "the section holding the choice never folds")
        XCTAssertTrue(NodeTileSections.canFold(manual, query: ""))
        XCTAssertFalse(NodeTileSections.canFold(subscription, query: ""), "its chevron is off")
    }

    func testASearchOpensEveryFoldedSection() {
        let all = sourced(NodeTileSections.manualSource, ["香港 A"]) + sourced("极光云", ["香港 B"])
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder)
        let folded: Set<String> = [NodeTileSections.manualSourceID, "极光云"]
        XCTAssertEqual(sections.map { NodeTileSections.isOpen($0, folded: folded, query: "香港") }, [true, true])
        XCTAssertEqual(sections.map { NodeTileSections.canFold($0, query: "香港") }, [false, false])
        XCTAssertEqual(sections.map { NodeTileSections.isOpen($0, folded: folded, query: "") }, [false, false], "folding returns when the search is cleared")
    }

    func testOnlySourceSectionsFold() {
        let leading = NodeTileSections.Section(title: nil, tiles: tiles([row("DIRECT")]), kind: .leading)
        let region = NodeTileSections.Section(title: "香港", tiles: tiles([row("香港 1")]), kind: .region)
        XCTAssertTrue(NodeTileSections.isOpen(leading, folded: ["leading:"], query: ""))
        XCTAssertTrue(NodeTileSections.isOpen(region, folded: ["region:香港", "香港"], query: ""))
        XCTAssertFalse(NodeTileSections.canFold(region, query: ""))
    }

    func testFoldedSourcesRoundTripThroughTheirStoredString() throws {
        var folded = FoldedSources()
        folded.toggle("a1b2c3d4")
        folded.toggle(NodeTileSections.manualSourceID)
        let stored = try XCTUnwrap(FoldedSources(rawValue: folded.rawValue))
        XCTAssertEqual(stored, folded)
        XCTAssertTrue(stored.contains(NodeTileSections.manualSourceID))
        folded.toggle("a1b2c3d4")
        XCTAssertFalse(folded.contains("a1b2c3d4"), "toggled again it opens")
        XCTAssertNil(FoldedSources(rawValue: "not json"))
        XCTAssertEqual(FoldedSources(rawValue: "[]"), FoldedSources())
    }

    func testALargeSourceStaysOneGridInRegionOrder() {
        let names = nodeNames(8, prefix: "日本") + nodeNames(7, prefix: "香港") + nodeNames(5, prefix: "美国")
        let all = sourced(NodeTileSections.manualSource, ["香港 A"]) + sourced("极光云", names)
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder)
        XCTAssertEqual(sections.map(\.title), ["手动添加", "极光云"])
        XCTAssertEqual(sections.map(\.kind), [.source, .source])
        XCTAssertEqual(sections[1].tiles.map(\.id), nodeNames(7, prefix: "香港") + nodeNames(8, prefix: "日本") + nodeNames(5, prefix: "美国"))
    }

    func testAPageWhoseOnlySourceIsASubscriptionHasTheSourceSection() {
        let all = tiles([row("自动选择", group: true), row("DIRECT")]) + sourced("极光云", id: "a1", ["日本 01", "香港 01"])
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: [NodeTileSections.manualSourceID, "a1"])
        XCTAssertEqual(sections.map(\.kind), [.leading, .source])
        XCTAssertEqual(sections[1].title, "极光云")
        XCTAssertEqual(sections[1].key, "a1")
        XCTAssertEqual(sections[1].tiles.map(\.id), ["香港 01", "日本 01"])
        // The menu bar panel keeps its regions.
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, sourceOrder: [], bySource: false).map(\.kind), [.plain])
    }

    func testAOnlySubscriptionOverTwelveNodesStaysOneSourceGridInRegionOrder() {
        let all = sourced("极光云", id: "a1", nodeNames(8, prefix: "日本") + nodeNames(6, prefix: "香港"))
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: [NodeTileSections.manualSourceID, "a1"])
        XCTAssertEqual(sections.count, 1)
        XCTAssertEqual(sections[0].kind, .source)
        XCTAssertEqual(sections[0].tiles.map(\.id), nodeNames(6, prefix: "香港") + nodeNames(8, prefix: "日本"))
    }

    func testAManualOnlyPageStaysAsItWas() {
        let all = sourced(NodeTileSections.manualSource, nodeNames(8, prefix: "HK") + nodeNames(5, prefix: "JP"))
        XCTAssertEqual(NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder).map(\.kind), [.region, .region])
        let few = sourced(NodeTileSections.manualSource, ["香港 A", "日本 A"])
        XCTAssertEqual(NodeTileSections.make(all: few, shown: few, sourceOrder: tableOrder).map(\.kind), [.plain])
    }

    func testASearchInALargeSourceKeepsRegionOrder() {
        let names = nodeNames(8, prefix: "日本") + nodeNames(7, prefix: "香港") + nodeNames(5, prefix: "美国")
        let all = sourced(NodeTileSections.manualSource, ["香港 A"]) + sourced("极光云", names)
        let shown = all.filter { $0.id == "美国 2" || $0.id == "日本 3" }
        let sections = NodeTileSections.make(all: all, shown: shown, sourceOrder: tableOrder)
        XCTAssertEqual(sections.map(\.title), ["极光云"])
        XCTAssertEqual(sections[0].tiles.map(\.id), ["日本 3", "美国 2"])
    }

    func testArrowKeysSkipAFoldedSourceSection() {
        let names = nodeNames(7, prefix: "香港") + nodeNames(7, prefix: "日本")
        let all = sourced(NodeTileSections.manualSource, ["美国 M"]) + sourced("极光云", names)
        let sections = NodeTileSections.make(all: all, shown: all, sourceOrder: tableOrder)
        let folded: Set<String> = [NodeTileSections.manualSourceID]
        let open = sections.filter { NodeTileSections.isOpen($0, folded: folded, query: "") }
        let ids = open.map { $0.tiles.map(\.id) }
        XCTAssertEqual(ids.count, 1)
        XCTAssertEqual(TileFocus.next(from: "香港 7", .right, sections: ids, columns: 4), "日本 1")
        XCTAssertNil(TileFocus.next(from: "香港 1", .left, sections: ids, columns: 4), "the folded section above is skipped")
    }

    // MARK: The tile's bottom line (UX13)

    func testANodeTileSaysItsProtocolOnTheLeading() {
        let sections = [SubscriptionNodeSection(id: "sub", name: "机场", nodes: [
            .init(id: "Sub 1", name: "Sub 1", protocolLabel: "Hysteria 2", hostPort: "hy.example.org:10700")])]
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: sections)
        let tile = NodeTile.make(row("Sub 1"), groups: [], protocols: index, showsDelay: true)
        XCTAssertEqual(tile.protocolLabel, "Hysteria 2")
        XCTAssertEqual(tile.bottomLeading, "Hysteria 2")
        // AppRoute off: the protocol stays, the delay goes.
        let off = NodeTile.make(row("Sub 1"), groups: [], protocols: index, showsDelay: false)
        XCTAssertEqual(off.bottomLeading, "Hysteria 2")
        XCTAssertEqual(off.delay, .unknown)
    }

    func testTheSourceReplacesTheProtocolOnlyForTheSameNameException() {
        var tile = tiles([row("Sub 1")])[0]
        tile.protocolLabel = "VLESS Reality"
        tile.source = "极光云"
        XCTAssertEqual(tile.bottomLeading, "VLESS Reality")
        tile.showsSource = true
        XCTAssertEqual(tile.bottomLeading, "极光云")
        tile.protocolLabel = ""
        tile.showsSource = false
        XCTAssertNil(tile.bottomLeading, "no protocol known: nothing on the left")
    }

    func testTheProtocolIsLeftOutWhereTheNameAlreadySaysIt() {
        func line(_ title: String, _ label: String) -> String? {
            var tile = tiles([row("x")])[0]
            tile.title = title
            tile.protocolLabel = label
            return tile.bottomLeading
        }
        XCTAssertNil(line("香港 Hysteria2", "Hysteria 2"))
        XCTAssertNil(line("日本 hysteria 2", "Hysteria 2"))
        XCTAssertNil(line("HK vless 01", "VLESS Reality"))
        XCTAssertEqual(line("美国 Reality", "VLESS Reality"), "VLESS Reality")
        XCTAssertEqual(line("香港 01", "Hysteria 2"), "Hysteria 2")
        XCTAssertEqual(line("香港 Hysteria", "Hysteria 2"), "Hysteria 2", "the version is part of the name")
        // The tooltip keeps it either way.
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        let hy = NodeTile.make(NodeRow(name: "香港 Hysteria2", type: "Hysteria2", delay: .unknown, isCurrent: false, isTestable: true, isGroup: false),
                               groups: [], protocols: index, showsDelay: true)
        XCTAssertTrue(hy.help.contains(hy.protocolLabel))
    }

    func testTheLeadingSideSaysOneFactGatewaySourceSpeedThenProtocol() {
        var tile = tiles([row("Sub 1")])[0]
        tile.protocolLabel = "VLESS Reality"
        tile.help = "Sub 1\nVLESS Reality"
        XCTAssertEqual(tile.leadingFact, .label("VLESS Reality"))
        tile.downloadSpeed = "12.4 MB/s"
        XCTAssertEqual(tile.leadingFact, .speed("12.4 MB/s"), "a measured speed pushes the protocol out")
        tile.line = "网关接管"
        XCTAssertEqual(tile.leadingFact, .warning("网关接管"), "the gateway warning wins over both")
        XCTAssertTrue(tile.help.contains("VLESS Reality"), "what gives way stays in the tooltip")
        // Two tiles of the section share the title: the source says which one, ahead of a measurement.
        tile.source = "极光云"
        tile.showsSource = true
        XCTAssertEqual(tile.leadingFact, .warning("网关接管"))
        tile.line = nil
        XCTAssertEqual(tile.leadingFact, .source("极光云"), "the source is not pushed out by a speed")
        tile.showsSource = false
        tile.line = nil
        tile.downloadSpeed = nil
        tile.protocolLabel = ""
        XCTAssertNil(tile.leadingFact)
        let all = tiles([row("自动选择", group: true), row("DIRECT")])
        XCTAssertEqual(all.map(\.leadingFact), [nil, nil])
    }

    func testGroupsAndBuiltinsHaveNoProtocolLine() {
        let all = tiles([row("自动选择", group: true), row("DIRECT")])
        XCTAssertEqual(all.map(\.bottomLeading), [nil, nil])
        XCTAssertEqual(all.map(\.protocolLabel), ["", ""])
    }

    // MARK: Keyboard

    private let grid = [["a", "b", "c", "d", "e"], ["f", "g", "h"]]

    func testArrowsMoveWithinASectionAndAcrossTheEnds() {
        func move(_ id: String, _ d: TileFocus.Direction) -> String? { TileFocus.next(from: id, d, sections: grid, columns: 3) }
        XCTAssertEqual(move("a", .right), "b")
        XCTAssertEqual(move("c", .right), "d")
        XCTAssertEqual(move("e", .right), "f")
        XCTAssertEqual(move("f", .left), "e")
        XCTAssertNil(move("a", .left))
        XCTAssertNil(move("h", .right))
        XCTAssertEqual(move("a", .down), "d")
        XCTAssertEqual(move("c", .down), "e")
        XCTAssertEqual(move("d", .up), "a")
    }

    func testVerticalMovesEnterTheNextAndPreviousSectionInTheSameColumn() {
        func move(_ id: String, _ d: TileFocus.Direction) -> String? { TileFocus.next(from: id, d, sections: grid, columns: 3) }
        XCTAssertEqual(move("d", .down), "f")
        XCTAssertEqual(move("e", .down), "g")
        XCTAssertEqual(move("f", .up), "d")
        XCTAssertEqual(move("g", .up), "e")
        // The shorter last row above has no third column: its last tile.
        XCTAssertEqual(move("h", .up), "e")
        XCTAssertNil(move("g", .down))
        XCTAssertNil(move("b", .up))
        // A column the shorter row above does not have lands on its last tile.
        XCTAssertEqual(TileFocus.next(from: "h", .up, sections: [["a", "b", "c", "d"], ["f", "g", "h"]], columns: 3), "d")
    }

    func testOneColumnIsAList() {
        XCTAssertEqual(TileFocus.next(from: "b", .down, sections: [["a", "b", "c"]], columns: 1), "c")
        XCTAssertEqual(TileFocus.next(from: "b", .up, sections: [["a", "b", "c"]], columns: 1), "a")
        XCTAssertEqual(TileFocus.next(from: "x", .up, sections: [["a"]], columns: 1), nil)
    }

    // MARK: Columns (UX12, UX13)

    private func columns(_ width: CGFloat, _ sizes: [Int]) -> Int {
        TileColumns.count(width: width, margin: 20, spacing: 8, sectionSizes: sizes)
    }

    func testColumnsFollowTheLargestSectionWhenThereIsRoom() {
        // About the grid at the default window: room for 5 columns at 180 pt, but no section has more than 3 tiles.
        XCTAssertEqual(columns(980, [3, 3, 2, 1]), 3)
        XCTAssertEqual(columns(980, [1]), 1)
    }

    func testColumnsFollowTheWidthWhenASectionIsLarger() {
        // (980 - 40 + 8) / 188 = 5.04
        XCTAssertEqual(columns(980, [12]), 5)
        XCTAssertEqual(columns(980, [12, 3]), 5)
        // Exactly six columns: 6 * 180 + 5 * 8 + 40 = 1160; one point less is five.
        XCTAssertEqual(columns(1160, [12]), 6)
        XCTAssertEqual(columns(1159, [12]), 5)
    }

    func testColumnsAreAtLeastOne() {
        XCTAssertEqual(columns(0, [5]), 1)
        XCTAssertEqual(columns(100, [5]), 1)
        XCTAssertEqual(columns(980, []), 1)
        XCTAssertEqual(columns(980, [0]), 1)
    }

    func testTilesStretchFromTheMinimumToTheMaximum() {
        XCTAssertEqual(TileColumns.minimumTileWidth, 180)
        XCTAssertEqual(TileColumns.maximumTileWidth, 360)
    }

    func testEveryWidthFillsTheRowWhileTheLargestSectionHasTilesEnough() {
        // With the largest section at least as big as the columns that fit, tiles stay between the minimum and the maximum at any
        // window width: dragging never leaves an empty band.
        for width in stride(from: CGFloat(600), through: 2400, by: 7) {
            let count = columns(width, [40])
            let tile = (width - 40 - CGFloat(count - 1) * 8) / CGFloat(count)
            XCTAssertGreaterThanOrEqual(tile, TileColumns.minimumTileWidth, "width \(width)")
            XCTAssertLessThanOrEqual(tile, TileColumns.maximumTileWidth, "width \(width)")
        }
    }

    func testAppsListWidthIsClamped() {
        XCTAssertEqual(AppsListWidth.clamped(268, available: 900), 268)
        XCTAssertEqual(AppsListWidth.clamped(100, available: 1000), 240)
        XCTAssertEqual(AppsListWidth.clamped(500, available: 1000), 360)
        // The detail column keeps its 320 pt: 600 - 320 - 1 = 279.
        XCTAssertEqual(AppsListWidth.clamped(360, available: 600), 279)
        // Never below the list's own minimum, even in a pane too small for both.
        XCTAssertEqual(AppsListWidth.clamped(300, available: 400), 240)
        XCTAssertEqual(AppsListWidth.standard, 268)
    }
}
