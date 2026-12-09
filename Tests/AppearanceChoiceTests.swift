import AppKit
import XCTest

final class AppearanceChoiceTests: XCTestCase {
    func testDefaultIsFollowSystem() {
        XCTAssertEqual(AppearanceChoice.stored(isolatedDefaults()), .system)
    }

    func testUnknownStoredValueIsFollowSystem() {
        let defaults = isolatedDefaults()
        defaults.set("sepia", forKey: AppearanceChoice.defaultsKey)
        XCTAssertEqual(AppearanceChoice.stored(defaults), .system)
    }

    func testStoredValueRoundTrips() {
        let defaults = isolatedDefaults()
        for choice in AppearanceChoice.allCases {
            choice.store(defaults)
            XCTAssertEqual(AppearanceChoice.stored(defaults), choice)
        }
    }

    func testMappingToNSAppearance() {
        XCTAssertNil(AppearanceChoice.system.nsAppearance)
        XCTAssertEqual(AppearanceChoice.light.nsAppearance?.name, .aqua)
        XCTAssertEqual(AppearanceChoice.dark.nsAppearance?.name, .darkAqua)
    }

    func testTitles() {
        XCTAssertEqual(AppearanceChoice.allCases.map(\.title), ["跟随系统", "浅色", "深色"])
    }

    func testLaunchUsesStoredChoiceOutsideFixtures() {
        let defaults = isolatedDefaults()
        AppearanceChoice.dark.store(defaults)
        XCTAssertEqual(AppearanceChoice.atLaunch(isFixture: false, flag: "light", defaults: defaults), .dark)
    }

    func testFixtureLaunchTakesTheFlagAndIgnoresTheStoredChoice() {
        let defaults = isolatedDefaults()
        AppearanceChoice.dark.store(defaults)
        XCTAssertEqual(AppearanceChoice.atLaunch(isFixture: true, flag: "light", defaults: defaults), .light)
        XCTAssertEqual(AppearanceChoice.atLaunch(isFixture: true, flag: "dark", defaults: defaults), .dark)
        XCTAssertEqual(AppearanceChoice.atLaunch(isFixture: true, flag: nil, defaults: defaults), .system)
    }
}
