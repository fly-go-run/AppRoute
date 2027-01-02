import XCTest

/// The review build in demo mode: what VoiceOver reads on the 节点 page and how the tiles lay out by text size.
/// Values are read into locals first: XCTAssert's autoclosures are not on the main actor.
@MainActor
final class IOSTilesUITests: XCTestCase {
    override func setUp() async throws {
        continueAfterFailure = false
    }

    private func launch(_ arguments: [String]) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = arguments + ["-AppleLanguages", "(zh-Hans)"]
        app.launch()
        return app
    }

    private func tile(_ app: XCUIApplication, _ name: String) -> XCUIElement {
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name)).firstMatch
    }

    func testTilesAreSelectableButtonsThatSayWhichIsSelected() {
        let app = launch(["-demo", "connected", "-demoTab", "nodes"])
        let selected = tile(app, "自建 AnyTLS")
        let appeared = selected.waitForExistence(timeout: 15)
        XCTAssertTrue(appeared)
        // VoiceOver joins the name and the latency (with 、 in Chinese) into one element read as selected.
        let selectedIsSelected = selected.isSelected
        let selectedLabel = selected.label
        XCTAssertTrue(selectedIsSelected)
        XCTAssertTrue(selectedLabel.hasSuffix("449 ms"))
        let other = tile(app, "自建 VLESS Reality")
        let otherExists = other.exists
        let otherIsSelected = other.isSelected
        XCTAssertTrue(otherExists)
        XCTAssertFalse(otherIsSelected)
        // A group member reads its current member; 直连 reads its name only.
        let autoLabel = tile(app, "自动选择").label
        let directLabel = tile(app, "直连").label
        XCTAssertTrue(autoLabel.hasSuffix("香港 01"))
        XCTAssertEqual(directLabel, "直连")
    }

    /// A latency measured hours ago is grey; VoiceOver, which has no colour, says it on both pages.
    func testAnOutdatedLatencyIsReadAsOutdated() {
        let app = launch(["-demo", "connected", "-demoTab", "nodes", "-demoShow", "outdated"])
        let selected = tile(app, "自建 AnyTLS")
        let appeared = selected.waitForExistence(timeout: 15)
        XCTAssertTrue(appeared)
        let label = selected.label
        XCTAssertTrue(label.hasSuffix("449 ms，已过期"), label)
        app.terminate()

        let overview = launch(["-demo", "connected", "-demoShow", "outdated"])
        let exit = overview.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "节点选择")).firstMatch
        let exitAppeared = exit.waitForExistence(timeout: 15)
        XCTAssertTrue(exitAppeared)
        let exitLabel = exit.label
        XCTAssertTrue(exitLabel.contains("449 ms，已过期"), exitLabel)
    }

    func testTwoColumnsThenOneAtAccessibilitySizes() {
        let app = launch(["-demo", "connected", "-demoTab", "nodes"])
        let first = tile(app, "自动选择")
        let appeared = first.waitForExistence(timeout: 15)
        XCTAssertTrue(appeared)
        let left = first.frame
        let right = tile(app, "直连").frame
        XCTAssertEqual(left.minY, right.minY, accuracy: 1)
        XCTAssertLessThan(left.maxX, right.minX)
        app.terminate()

        let large = launch(["-demo", "connected", "-demoTab", "nodes",
                            "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityL"])
        let top = tile(large, "自动选择")
        let largeAppeared = top.waitForExistence(timeout: 15)
        XCTAssertTrue(largeAppeared)
        let upper = top.frame
        let lower = tile(large, "直连").frame
        XCTAssertEqual(upper.minX, lower.minX, accuracy: 1)
        XCTAssertGreaterThanOrEqual(lower.minY, upper.maxY)
    }

    func testGroupPageAndOverviewExit() {
        let app = launch(["-demo", "connected", "-demoTab", "nodes", "-demoShow", "group"])
        let current = tile(app, "美国节点")
        let appeared = current.waitForExistence(timeout: 15)
        let currentIsSelected = current.isSelected
        XCTAssertTrue(appeared)
        XCTAssertTrue(currentIsSelected)
        app.terminate()

        // The exit tile is one button that opens 节点.
        let overview = launch(["-demo", "connected"])
        let exit = overview.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "节点选择")).firstMatch
        let exitAppeared = exit.waitForExistence(timeout: 15)
        XCTAssertTrue(exitAppeared)
        exit.tap()
        let nodesShown = tile(overview, "自建 AnyTLS").waitForExistence(timeout: 10)
        XCTAssertTrue(nodesShown)
    }

    /// 概览's add buttons reach 节点 also when 节点 was opened before (its request arrives by onChange, not onAppear).
    func testOverviewAddButtonOpensTheFormOnNodes() {
        let app = launch(["-demo", "empty"])
        let nodesTab = app.tabBars.buttons["节点"]
        let tabAppeared = nodesTab.waitForExistence(timeout: 15)
        XCTAssertTrue(tabAppeared)
        nodesTab.tap()
        let emptyShown = app.buttons["添加订阅…"].waitForExistence(timeout: 10)
        XCTAssertTrue(emptyShown)
        app.tabBars.buttons["概览"].tap()
        let overviewAdd = app.buttons["添加订阅…"]
        let overviewShown = overviewAdd.waitForExistence(timeout: 10)
        XCTAssertTrue(overviewShown)
        overviewAdd.tap()
        let sheetShown = app.navigationBars["添加订阅"].waitForExistence(timeout: 10)
        XCTAssertTrue(sheetShown)
        let nodesSelected = app.tabBars.buttons["节点"].isSelected
        XCTAssertTrue(nodesSelected)
    }

    /// The + menu says the names the Mac and Android use, in their order (粘贴链接… is the paste preview, 添加节点… the form).
    func testAddMenuNamesAndOrder() {
        let app = launch(["-demo", "connected", "-demoTab", "nodes"])
        let plus = app.navigationBars.buttons["添加"]
        let plusShown = plus.waitForExistence(timeout: 15)
        XCTAssertTrue(plusShown)
        plus.tap()
        let titles = ["粘贴链接…", "添加节点…", "添加订阅…", "从文件导入…"]
        let first = app.buttons[titles[0]]
        let menuShown = first.waitForExistence(timeout: 10)
        XCTAssertTrue(menuShown)
        let tops = titles.map { app.buttons[$0].frame.minY }
        XCTAssertEqual(tops, tops.sorted(), "top to bottom in this order")
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "add-menu"
        shot.lifetime = .keepAlways
        add(shot)
        app.buttons[titles[0]].tap()
        let sheetShown = app.navigationBars["粘贴链接"].waitForExistence(timeout: 10)
        XCTAssertTrue(sheetShown)
    }
}
