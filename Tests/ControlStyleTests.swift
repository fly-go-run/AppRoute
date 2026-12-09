import AppKit
import XCTest

final class ControlStyleTests: XCTestCase {
    private func resolved(_ color: NSColor, _ name: NSAppearance.Name) throws -> NSColor {
        let appearance = try XCTUnwrap(NSAppearance(named: name))
        var result: NSColor?
        appearance.performAsCurrentDrawingAppearance { result = color.usingColorSpace(.sRGB) }
        return try XCTUnwrap(result)
    }

    func testSelectedPillIsWhiteInLightAndWhiteAtAboutAQuarterInDark() throws {
        let light = try resolved(NeutralSegmentColors.pill, .aqua)
        XCTAssertEqual(light.redComponent, 1, accuracy: 0.001)
        XCTAssertEqual(light.alphaComponent, 1, accuracy: 0.001)
        let dark = try resolved(NeutralSegmentColors.pill, .darkAqua)
        XCTAssertEqual(dark.redComponent, 1, accuracy: 0.001)
        XCTAssertEqual(dark.alphaComponent, 0.22, accuracy: 0.001)
    }

    func testTrackIsBlackAtSevenPercentInLightAndWhiteAtTenInDark() throws {
        let light = try resolved(NeutralSegmentColors.track, .aqua)
        XCTAssertEqual(light.redComponent, 0, accuracy: 0.001)
        XCTAssertEqual(light.alphaComponent, 0.07, accuracy: 0.001)
        let dark = try resolved(NeutralSegmentColors.track, .darkAqua)
        XCTAssertEqual(dark.redComponent, 1, accuracy: 0.001)
        XCTAssertEqual(dark.alphaComponent, 0.10, accuracy: 0.001)
    }

    func testArrowKeysMoveOneSegmentAndStopAtTheEnds() {
        let modes = OutboundMode.allCases
        XCTAssertEqual(SegmentedSelection.moved(from: modes[0], by: 1, in: modes), modes[1])
        XCTAssertEqual(SegmentedSelection.moved(from: modes[1], by: -1, in: modes), modes[0])
        XCTAssertEqual(SegmentedSelection.moved(from: modes[0], by: -1, in: modes), modes[0], "no wrap at the start")
        XCTAssertEqual(SegmentedSelection.moved(from: modes[modes.count - 1], by: 1, in: modes), modes[modes.count - 1], "no wrap at the end")
        XCTAssertNil(SegmentedSelection.moved(from: modes[0], by: 1, in: [OutboundMode]()))
        // A bound value that is not a segment: the first key press lands on the nearest end.
        XCTAssertEqual(SegmentedSelection.moved(from: AppChoice.proxy, by: 1, in: [AppChoice.direct, .block]), .direct)
        XCTAssertEqual(SegmentedSelection.moved(from: nil, by: -1, in: modes), modes.last)
    }

    func testTheSegmentsFollowTheAppOnScreen() {
        // The 联网方式 segments are the app's choices; one app has no 代理, so the third segment is 拦截 there and 代理 elsewhere.
        let all = AppChoice.allCases
        let proxyClient = all.filter { $0 != .proxy }
        XCTAssertEqual(SegmentedSelection.moved(from: proxyClient[1], by: 1, in: proxyClient), .block)
        XCTAssertEqual(SegmentedSelection.moved(from: all[1], by: 1, in: all), .proxy)
        XCTAssertEqual(SegmentedSelection.moved(from: AppChoice.block, by: 1, in: proxyClient), .block)
    }

    func testAChoiceStaysUntilTheBindingFollowsOrTheRefusalDelayEnds() {
        XCTAssertEqual(SegmentedSelection.displayed(pending: OutboundMode.global, bound: .rule), .global, "the pill moves at once")
        XCTAssertEqual(SegmentedSelection.displayed(pending: nil, bound: OutboundMode.rule), .rule)
        XCTAssertFalse(SegmentedSelection.isSettled(pending: OutboundMode.global, bound: .rule), "the binding has not followed yet")
        XCTAssertTrue(SegmentedSelection.isSettled(pending: OutboundMode.global, bound: .global))
        XCTAssertTrue(SegmentedSelection.isSettled(pending: nil, bound: OutboundMode.rule))
        XCTAssertEqual(SegmentedSelection.refusalDelay, .seconds(1))
    }

    func testHeaderTextStylesAreTheSizesOfTheMockup() {
        // SectionHeader uses `.body` (sections, card titles) and `.subheadline` (list columns): 13 and 11 pt on macOS.
        XCTAssertEqual(NSFont.preferredFont(forTextStyle: .body).pointSize, 13)
        XCTAssertEqual(NSFont.preferredFont(forTextStyle: .subheadline).pointSize, 11)
    }
}
