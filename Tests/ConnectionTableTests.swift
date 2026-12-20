import XCTest

final class ConnectionTableTests: XCTestCase {
    private func ids(_ count: Int) -> [UUID] { (0 ..< count).map { _ in UUID() } }

    // MARK: Row diff

    func testSameRowsAreUnchanged() {
        let rows = ids(5)
        XCTAssertEqual(ConnectionTableDiff.between(old: rows, new: rows), .unchanged)
        XCTAssertEqual(ConnectionTableDiff.between(old: [], new: []), .unchanged)
    }

    func testNewRowsAtTheTopAreInserted() {
        let old = ids(4)
        let added = ids(2)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: added + old),
                       .changes(removed: [], inserted: [0, 1]))
    }

    func testNewRowsAtTheEndAreInserted() {
        let old = ids(3)
        let added = ids(1)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: old + added), .changes(removed: [], inserted: [3]))
    }

    func testRemovedAndInsertedRowsAreIndexedInTheirOwnLists() {
        let old = ids(4)
        let added = UUID()
        // The second row went, a new one came in front of the last.
        let new = [old[0], old[2], added, old[3]]
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: new), .changes(removed: [1], inserted: [2]))
    }

    func testAReorderReloads() {
        let old = ids(3)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: old.reversed()), .reload, "a re-sort")
    }

    func testALargeChangeReloads() {
        let old = ids(10)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: ids(300) + old), .reload)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: ids(5) + old, maxChanges: 4), .reload)
    }

    func testAnEmptiedTableIsAChangeNotAReload() {
        let old = ids(3)
        XCTAssertEqual(ConnectionTableDiff.between(old: old, new: []), .changes(removed: [0, 1, 2], inserted: []))
    }

    func testDuplicateIdsReload() {
        let id = UUID()
        XCTAssertEqual(ConnectionTableDiff.between(old: [id], new: [id, id]), .reload)
    }

    // MARK: Context menu

    private func row(host: String? = "x.test", app: String = "curl", path: String = "/usr/bin/curl",
                     bundle: String? = nil) -> ConnectionRow {
        let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: app, executablePath: path,
                                appBundlePath: bundle, remoteHostname: host, remoteEndpoint: "1.1.1.1:443", handling: .direct)
        let entry = FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
        return ConnectionRows.make(entries: [entry], updates: [:], snapshot: .empty)[0]
    }

    private func titles(_ items: [ConnectionMenuItem]) -> [String] {
        items.map { if case let .action(title, _) = $0 { title } else { "-" } }
    }

    func testASingleRowOffersCopyThenTheItsActions() {
        let items = ConnectionMenu.items(for: [row()], policies: [], canEditPolicies: true, filterIncludes: nil)
        XCTAssertEqual(titles(items), ["拷贝域名", "拷贝远端地址", "-", "更改「curl」的策略…", "按路径添加…", "为此域名添加规则…", "只看此应用"])
        XCTAssertEqual(items[0], .action(title: "拷贝域名", .copy("x.test")))
        XCTAssertEqual(items[1], .action(title: "拷贝远端地址", .copy("1.1.1.1:443")))
    }

    func testSeveralRowsOnlyCopy() {
        let items = ConnectionMenu.items(for: [row(host: "a.test"), row(host: "b.test")], policies: [], canEditPolicies: true,
                                         filterIncludes: nil)
        XCTAssertEqual(titles(items), ["拷贝域名", "拷贝远端地址"])
        XCTAssertEqual(items[0], .action(title: "拷贝域名", .copy("a.test\nb.test")))
    }

    func testRuleAndFilterItemsFollowTheirConditions() {
        let single = [row()]
        XCTAssertFalse(titles(ConnectionMenu.items(for: single, policies: [], canEditPolicies: false, filterIncludes: nil))
            .contains("为此域名添加规则…"), "policies cannot be edited")
        XCTAssertFalse(titles(ConnectionMenu.items(for: single, policies: [], canEditPolicies: true, filterIncludes: { _ in true }))
            .contains("只看此应用"), "the filter already shows this app")
        XCTAssertFalse(titles(ConnectionMenu.items(for: [row(host: nil)], policies: [], canEditPolicies: true, filterIncludes: nil))
            .contains("为此域名添加规则…"), "no domain to make a rule for")
    }

    func testABundleAppCanBeShownInTheFinderAfterASeparator() {
        let bundled = row(app: "com.example.app", path: "/Applications/Example.app/Contents/MacOS/Example",
                          bundle: "/Applications/Example.app")
        let items = ConnectionMenu.items(for: [bundled], policies: [], canEditPolicies: false, filterIncludes: { _ in true })
        XCTAssertEqual(items.last, .action(title: "在访达中显示应用", .revealInFinder(path: "/Applications/Example.app")))
        XCTAssertEqual(items.dropLast().last, .separator)
        XCTAssertNotEqual(items.first, .separator, "no separator first")
    }

    func testNoRowsNoMenu() {
        XCTAssertTrue(ConnectionMenu.items(for: [], policies: [], canEditPolicies: true, filterIncludes: nil).isEmpty)
    }
}

// MARK: - Column fit

final class ConnectionColumnFitTests: XCTestCase {
    private typealias Column = ConnectionColumnFit.Column
    /// The production configuration: 时间, 应用, 目标, 结果, 流量, 时长, at their ideals.
    private let columns: [Column] = [
        .init(width: 62, min: 58, max: 80), .init(width: 124, min: 110, max: 10_000), .init(width: 180, min: 100, max: 10_000),
        .init(width: 132, min: 130, max: 220), .init(width: 56, min: 50, max: 70), .init(width: 72, min: 66, max: 80),
    ]
    private let grow: [ConnectionColumnFit.GrowStep] = [
        .init(index: 2, ceiling: 300), .init(index: 1, ceiling: 170), .init(index: 3, ceiling: .greatestFiniteMagnitude),
    ]
    private let shrink = [2, 1, 3, 5, 4, 0]

    private func fit(_ columns: [Column], _ available: CGFloat) -> [CGFloat] {
        ConnectionColumnFit.fit(columns, available: available, grow: grow, rest: 2, shrinkOrder: shrink)
    }

    func testExactRoomKeepsThePreferredWidths() {
        XCTAssertEqual(fit(columns, 626), [62, 124, 180, 132, 56, 72])
    }

    func testExtraWidthGrowsTargetThenApplicationThenOutcomeThenTarget() {
        // 626 + 120: 目标 reaches its soft cap of 300.
        XCTAssertEqual(fit(columns, 746), [62, 124, 300, 132, 56, 72])
        // + 46 more: 应用 reaches 170.
        XCTAssertEqual(fit(columns, 792), [62, 170, 300, 132, 56, 72])
        // + 88 more: 结果 reaches its maximum of 220.
        XCTAssertEqual(fit(columns, 880), [62, 170, 300, 220, 56, 72])
        // The rest goes to 目标 again.
        XCTAssertEqual(fit(columns, 1000), [62, 170, 420, 220, 56, 72])
        XCTAssertEqual(fit(columns, 1000).reduce(0, +), 1000, accuracy: 0.001)
    }

    func testAColumnAboveItsCeilingGetsNothingInItsStep() {
        var dragged = columns
        dragged[2].width = 400 // 目标 dragged wider than its soft cap
        let result = fit(dragged, 900)
        XCTAssertEqual(result[2], 400)
        XCTAssertEqual(result[1], 170)
        XCTAssertEqual(result[3], 140)
        XCTAssertEqual(result.reduce(0, +), 900, accuracy: 0.001)
    }

    func testADraggedColumnLeftOutOfTheGrowStepsKeepsItsWidth() {
        var dragged = columns
        dragged[1].width = 115 // 应用 dragged narrower than its 170 step ceiling
        let withoutApp = Array(grow.filter { $0.index != 1 })
        let result = ConnectionColumnFit.fit(dragged, available: 900, grow: withoutApp, rest: 2, shrinkOrder: shrink)
        XCTAssertEqual(result[1], 115)
        XCTAssertEqual(result.reduce(0, +), 900, accuracy: 0.001)
        // 目标 to its cap, 结果 to its maximum, the remainder back to 目标.
        XCTAssertEqual(result[3], 220)
        XCTAssertEqual(result[2], 900 - (62 + 115 + 220 + 56 + 72), accuracy: 0.001)
    }

    func testOverflowIsTakenFromTargetThenApplicationThenOutcome() {
        XCTAssertEqual(fit(columns, 587), [62, 124, 141, 132, 56, 72])
        // 目标 at its minimum, 应用 next.
        XCTAssertEqual(fit(columns, 540), [62, 118, 100, 132, 56, 72])
        // Then 结果 (only 2 pt above its minimum).
        XCTAssertEqual(fit(columns, 530), [62, 110, 100, 130, 56, 72])
        // Then the number columns, which only reach their minimums at 514.
        XCTAssertEqual(fit(columns, 514), [58, 110, 100, 130, 50, 66])
    }

    func testNumberColumnsDraggedWideStillFitWithTheInspectorAt1120() {
        var wide = columns
        wide[0].width = 80
        wide[4].width = 70
        wide[5].width = 80
        // About the table pane at the 1120 pt window with the inspector (below that 时长 is hidden first): 528 pt of column widths.
        let result = fit(wide, 528)
        XCTAssertEqual(result.reduce(0, +), 528, accuracy: 0.001)
        XCTAssertEqual(result[2], 100)
        XCTAssertEqual(result[1], 110)
        XCTAssertEqual(result[3], 130)
        XCTAssertEqual(result[0] + result[4] + result[5], 528 - 340, accuracy: 0.001)
    }

    func testEverythingAtItsMinimumStaysThere() {
        let floor = columns.map { Column(width: $0.min, min: $0.min, max: $0.max) }
        // No room at all: the table scrolls rather than squeezing a column below its minimum.
        XCTAssertEqual(fit(floor, 300), columns.map(\.min))
        XCTAssertEqual(fit(columns, 300), columns.map(\.min))
    }

    func testWidthsOutsideTheLimitsAreClamped() {
        var bad = columns
        bad[3].width = 400
        bad[0].width = 10
        let result = fit(bad, 1000)
        XCTAssertEqual(result[3], 220)
        XCTAssertEqual(result[0], 58)
        XCTAssertEqual(result.reduce(0, +), 1000, accuracy: 0.001)
    }

    func testANarrowPaneHidesDurationThenTrafficSoTheTargetKeepsItsMinimum() {
        let minimums: [(id: String, min: CGFloat)] = [("time", 58), ("app", 96), ("target", 110), ("outcome", 92), ("traffic", 58), ("duration", 66)]
        let order = ["duration", "traffic"]
        // 20 pt of padding and 10 pt per column.
        func room(_ width: CGFloat) -> (Int) -> CGFloat { { width - 20 - 10 * CGFloat($0) } }
        XCTAssertEqual(ConnectionColumnFit.hidden(minimums: minimums, dropOrder: order, room: room(560)), [])
        XCTAssertEqual(ConnectionColumnFit.hidden(minimums: minimums, dropOrder: order, room: room(520)), ["duration"])
        XCTAssertEqual(ConnectionColumnFit.hidden(minimums: minimums, dropOrder: order, room: room(450)), ["duration", "traffic"])
        // Narrower still: nothing else goes; the table scrolls.
        XCTAssertEqual(ConnectionColumnFit.hidden(minimums: minimums, dropOrder: order, room: room(300)), ["duration", "traffic"])
    }
}
