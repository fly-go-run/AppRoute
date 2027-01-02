import XCTest

/// IUI2 in the review build: while off, 节点 shows the remembered tiles, a tap chooses, 概览's exit follows, and the next start
/// uses the choice. Values are read into locals first: XCTAssert's autoclosures are not on the main actor.
@MainActor
final class IOSOffNodesUITests: XCTestCase {
    override func setUp() async throws {
        continueAfterFailure = false
    }

    private func tile(_ app: XCUIApplication, _ name: String) -> XCUIElement {
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name)).firstMatch
    }

    func testChoosingWhileOffIsWhatTheNextStartUses() {
        let app = XCUIApplication()
        app.launchArguments = ["-demo", "off", "-demoTab", "nodes", "-AppleLanguages", "(zh-Hans)"]
        app.launch()

        let remembered = tile(app, "自建 AnyTLS")
        let appeared = remembered.waitForExistence(timeout: 15)
        XCTAssertTrue(appeared)
        let rememberedIsSelected = remembered.isSelected
        // No latency while off: the tile reads its name only, and there is nothing to test.
        let rememberedLabel = remembered.label
        let testShown = app.navigationBars.buttons["测速"].exists
        XCTAssertTrue(rememberedIsSelected)
        XCTAssertEqual(rememberedLabel, "自建 AnyTLS")
        XCTAssertFalse(testShown)

        let chosen = tile(app, "自建 VLESS Reality")
        chosen.tap()
        let chosenIsSelected = chosen.isSelected
        let previousIsSelected = remembered.isSelected
        XCTAssertTrue(chosenIsSelected)
        XCTAssertFalse(previousIsSelected)

        app.tabBars.buttons["概览"].tap()
        let exit = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "节点选择")).firstMatch
        let exitAppeared = exit.waitForExistence(timeout: 10)
        XCTAssertTrue(exitAppeared)
        let exitLabel = exit.label
        XCTAssertTrue(exitLabel.contains("自建 VLESS Reality"), exitLabel)

        // Today's figure stays while off; the rate does not.
        let today = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", "今日代理")).firstMatch
        let todayShown = today.exists
        let rateShown = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", "速率")).firstMatch.exists
        XCTAssertTrue(todayShown)
        XCTAssertFalse(rateShown)

        let toggle = app.switches["Rabbo"]
        let toggleExists = toggle.exists
        XCTAssertTrue(toggleExists)
        toggle.tap()
        let connected = app.staticTexts["已连接"].waitForExistence(timeout: 10)
        XCTAssertTrue(connected)

        app.tabBars.buttons["节点"].tap()
        let current = tile(app, "自建 VLESS Reality")
        let currentAppeared = current.waitForExistence(timeout: 10)
        XCTAssertTrue(currentAppeared)
        let currentIsSelected = current.isSelected
        let currentLabel = current.label
        XCTAssertTrue(currentIsSelected)
        XCTAssertTrue(currentLabel.hasSuffix("683 ms"), currentLabel)
    }
}
