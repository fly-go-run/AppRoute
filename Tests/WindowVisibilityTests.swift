import AppKit
import XCTest

/// PERF9-B follow-up: closing the window must report "not visible" at once (`willClose` fires while `isVisible` is still true).
@MainActor
final class WindowVisibilityTests: XCTestCase {
    func testClosingReportsNotVisibleAndReopeningReportsVisibleAgain() {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100), styleMask: [.titled, .closable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        var reports: [Bool] = []
        let coordinator = WindowVisibility.Coordinator { reports.append($0) }

        coordinator.isOnScreen = { $0.isVisible }

        window.orderFrontRegardless()
        coordinator.observe(window)
        XCTAssertEqual(reports, [true])
        reports.removeAll()

        window.close()
        XCTAssertEqual(reports, [false])

        window.orderFrontRegardless()
        coordinator.update()
        XCTAssertEqual(reports, [false, true])

        window.close()
    }
}
