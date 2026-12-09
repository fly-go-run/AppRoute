import XCTest

/// DNS8 (docs/specs/DNS8-mixed-resolver-negative-cache-and-forward-retry.md): a UDP forward of the enhanced-mode DNS proxy is
/// re-sent once when nothing answered within `retryAfter`, inside the unchanged budget, and delivers exactly once.
final class DNSForwardRetryTests: XCTestCase {
    /// Collects scheduled blocks by delay; the test fires them by hand.
    private final class ManualScheduler: @unchecked Sendable {
        private let lock = NSLock()
        private var blocks: [(delay: TimeInterval, block: @Sendable () -> Void)] = []
        func schedule(_ delay: TimeInterval, _ block: @escaping @Sendable () -> Void) {
            lock.lock(); blocks.append((delay, block)); lock.unlock()
        }
        /// Runs (and forgets) every block scheduled with this delay.
        func fire(_ delay: TimeInterval) {
            lock.lock()
            let due = blocks.filter { $0.delay == delay }
            blocks.removeAll { $0.delay == delay }
            lock.unlock()
            due.forEach { $0.block() }
        }
    }

    /// Records what was sent and keeps each send's completion so the test decides whether it succeeded.
    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var _sent: [Data] = []
        private var _completions: [@Sendable (Bool) -> Void] = []
        private var _delivered: [(answer: Data?, sends: Int)] = []
        var sent: [Data] { lock.lock(); defer { lock.unlock() }; return _sent }
        var delivered: [(answer: Data?, sends: Int)] { lock.lock(); defer { lock.unlock() }; return _delivered }
        func send(_ data: Data, _ completion: @escaping @Sendable (Bool) -> Void) {
            lock.lock(); _sent.append(data); _completions.append(completion); lock.unlock()
        }
        func complete(_ index: Int, ok: Bool) {
            lock.lock(); let completion = _completions[index]; lock.unlock()
            completion(ok)
        }
        func deliver(_ answer: Data?, _ sends: Int) {
            lock.lock(); _delivered.append((answer, sends)); lock.unlock()
        }
    }

    private let query = Data([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x61, 0, 0, 1, 0, 1])
    private let answer = Data([0x12, 0x34, 0x81, 0x80])
    private let lateAnswer = Data([0x12, 0x34, 0x81, 0x80, 0xFF])
    private let retryAfter: TimeInterval = 1.5
    private let timeout: TimeInterval = 5

    private func make() -> (DNSForwardRetry, Recorder, ManualScheduler) {
        let recorder = Recorder()
        let scheduler = ManualScheduler()
        let forward = DNSForwardRetry(
            query: query, retryAfter: retryAfter, timeout: timeout,
            send: { recorder.send($0, $1) },
            schedule: { scheduler.schedule($0, $1) },
            deliver: { recorder.deliver($0.answer, $1) })
        forward.start()
        XCTAssertTrue(forward.ready())
        return (forward, recorder, scheduler)
    }

    func testReplyBeforeRetryAfterSendsOnce() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: true)
        forward.received(answer)
        scheduler.fire(retryAfter)
        scheduler.fire(timeout)
        XCTAssertEqual(recorder.sent, [query])
        XCTAssertEqual(forward.sends, 1)
        XCTAssertEqual(recorder.delivered.count, 1)
        XCTAssertEqual(recorder.delivered.first?.answer, answer)
        XCTAssertEqual(recorder.delivered.first?.sends, 1)
    }

    func testSilenceSendsTheSameBytesAgain() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: true)
        scheduler.fire(retryAfter)
        XCTAssertEqual(recorder.sent, [query, query])
        recorder.complete(1, ok: true)
        forward.received(answer)
        scheduler.fire(timeout)
        XCTAssertEqual(recorder.delivered.count, 1)
        XCTAssertEqual(recorder.delivered.first?.answer, answer)
        XCTAssertEqual(recorder.delivered.first?.sends, 2)
    }

    func testOnlyTheFirstOfTwoRepliesIsDelivered() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: true)
        scheduler.fire(retryAfter)
        recorder.complete(1, ok: true)
        forward.received(lateAnswer) // the first copy's reply, late
        forward.received(answer)     // the second copy's
        forward.failed()             // the cancelled connection reports itself
        scheduler.fire(timeout)
        scheduler.fire(retryAfter)
        XCTAssertEqual(recorder.delivered.count, 1, "the cleanup (connection cancel) runs with the one delivery")
        XCTAssertEqual(recorder.delivered.first?.answer, lateAnswer)
        XCTAssertEqual(forward.sends, 2)
        XCTAssertFalse(forward.ready(), "a ready state after the end sends nothing")
        XCTAssertEqual(recorder.sent.count, 2)
    }

    func testNothingAnswersEndsWithNilAfterTwoSends() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: true)
        scheduler.fire(retryAfter)
        recorder.complete(1, ok: true)
        XCTAssertTrue(recorder.delivered.isEmpty)
        scheduler.fire(timeout)
        XCTAssertEqual(recorder.delivered.count, 1)
        XCTAssertNil(recorder.delivered.first?.answer)
        XCTAssertEqual(recorder.delivered.first?.sends, 2)
        XCTAssertEqual(forward.sends, 2)
        XCTAssertEqual(recorder.sent, [query, query])
    }

    func testSendErrorOnTheFirstCopyEndsAtOnce() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: false)
        XCTAssertEqual(recorder.delivered.count, 1)
        XCTAssertNil(recorder.delivered.first?.answer)
        scheduler.fire(retryAfter)
        scheduler.fire(timeout)
        XCTAssertEqual(forward.sends, 1, "no re-send follows a send error")
        XCTAssertEqual(recorder.delivered.count, 1)
    }

    func testSendErrorOnTheSecondCopyEndsWithoutAThird() {
        let (forward, recorder, scheduler) = make()
        recorder.complete(0, ok: true)
        scheduler.fire(retryAfter)
        recorder.complete(1, ok: false)
        XCTAssertEqual(recorder.delivered.count, 1)
        XCTAssertNil(recorder.delivered.first?.answer)
        scheduler.fire(retryAfter)
        scheduler.fire(timeout)
        forward.received(answer)
        XCTAssertEqual(forward.sends, 2)
        XCTAssertEqual(recorder.delivered.count, 1)
    }

    /// The connection is ready only once per forward: a second ready (a path that became viable again) sends nothing.
    func testReadyTwiceSendsOnce() {
        let (forward, recorder, _) = make()
        XCTAssertFalse(forward.ready())
        XCTAssertEqual(recorder.sent.count, 1)
    }
}
