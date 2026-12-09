import XCTest

final class BoundedTests: XCTestCase {
    private actor Gauge {
        private(set) var running = 0
        private(set) var peak = 0
        private(set) var done = 0
        func enter() { running += 1; peak = max(peak, running) }
        func leave() { running -= 1; done += 1 }
    }

    func testNeverExceedsLimitAndRunsEverything() async {
        let gauge = Gauge()
        await Bounded.forEach(Array(0..<40), limit: 8) { _ in
            await gauge.enter()
            try? await Task.sleep(for: .milliseconds(5))
            await gauge.leave()
        }
        let (peak, done) = (await gauge.peak, await gauge.done)
        XCTAssertEqual(done, 40)
        XCTAssertLessThanOrEqual(peak, 8)
        XCTAssertGreaterThan(peak, 1)
    }

    func testEmptyInput() async {
        await Bounded.forEach([Int](), limit: 8) { _ in XCTFail("no work expected") }
    }
}
