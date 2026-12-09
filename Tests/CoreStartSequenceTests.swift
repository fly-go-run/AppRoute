import XCTest

/// Drives `CoreStartSequence` through every ordering of settings, core start, timer and completion by hand: the core
/// starter blocks until the test releases it, the timer fires when the test says so.
private final class Harness: @unchecked Sendable {
    struct Boom: Error {}

    private let lock = NSLock()
    private var log: [String] = []
    private var settingsDone: [@Sendable (Error?) -> Void] = []
    private var background: [@Sendable () -> Void] = []
    private var timers: [(fire: @Sendable () -> Void, cancelled: Bool)] = []
    private var completions: [String] = []
    /// What the core starter does when its background work runs.
    var coreResult: Result<Void, Error> = .success(())
    /// Settings apply at once (true) or when the test calls `finishSettings`.
    var settingsImmediate = true
    var settingsResult: Error?
    private(set) var sequence: CoreStartSequence!

    init() {
        sequence = CoreStartSequence(
            effects: .init(
                applySettings: { [self] done in
                    record("settings")
                    if settingsImmediate { done(settingsResult) } else { lock.withLock { settingsDone.append(done) } }
                },
                startCore: { [self] in
                    record("start-core")
                    try coreResult.get()
                },
                background: { [self] work in lock.withLock { background.append(work) } },
                schedule: { [self] delay, fire in
                    record("timer \(Int(delay))")
                    let index = lock.withLock { () -> Int in timers.append((fire, false)); return timers.count - 1 }
                    return { [self] in lock.withLock { timers[index].cancelled = true } }
                },
                coreStarted: { [self] done in
                    record("core-started")
                    done(nil)
                },
                coreFailed: { [self] error in record("core-failed \(CoreStartSequence.message(for: error))") },
                stopCore: { [self] in record("stop-core") },
                cancelStart: { [self] in record("cancel-start") }),
            completion: { [self] error in
                lock.withLock { completions.append(error.map { "error \(CoreStartSequence.message(for: $0))" } ?? "ok") }
                record("complete")
            })
    }

    private func record(_ event: String) { lock.withLock { log.append(event) } }
    var events: [String] { lock.withLock { log } }
    var completionResults: [String] { lock.withLock { completions } }
    func runCore() {
        let work = lock.withLock { background.isEmpty ? nil : background.removeFirst() }
        work?()
    }
    func fireTimer() {
        let timer = lock.withLock { timers.last }
        if let timer, !timer.cancelled { timer.fire() }
    }
    func fireTimerIgnoringCancel() { lock.withLock { timers.last }?.fire() }
    var timerCancelled: Bool { lock.withLock { timers.last?.cancelled ?? false } }
    func finishSettings(_ error: Error? = nil) {
        let done = lock.withLock { settingsDone.isEmpty ? nil : settingsDone.removeFirst() }
        done?(error)
    }
}

final class CoreStartSequenceTests: XCTestCase {
    func testSettingsAreAppliedBeforeTheCoreStartBegins() {
        let h = Harness()
        h.settingsImmediate = false
        h.sequence.begin()
        // Settings are in flight; the core has not been touched and no timer runs yet.
        XCTAssertEqual(h.events, ["settings"])
        h.finishSettings()
        // The start completes (the system's ready signal) as soon as the settings are applied, before the core runs.
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15"])
        XCTAssertEqual(h.completionResults, ["ok"])
        h.runCore()
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15", "start-core", "core-started"])
        XCTAssertEqual(h.completionResults, ["ok"])
        XCTAssertTrue(h.timerCancelled)
    }

    func testFailedCoreStillCompletesWithoutError() {
        let h = Harness()
        h.coreResult = .failure(Harness.Boom())
        h.sequence.begin()
        h.runCore()
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15", "start-core", "core-failed 内核未能启动"])
        XCTAssertEqual(h.completionResults, ["ok"])
    }

    func testSettingsFailureNeverStartsTheCoreAndCompletesOnceWithTheError() {
        let h = Harness()
        h.settingsResult = Harness.Boom()
        h.sequence.begin()
        XCTAssertEqual(h.events, ["settings", "complete"])
        XCTAssertEqual(h.completionResults, ["error 内核未能启动"])
        h.runCore()
        XCTAssertEqual(h.completionResults.count, 1)
    }

    func testTimeoutOnlyMarksSlowThenLateSuccessSwitchesToRunning() {
        let h = Harness()
        h.sequence.begin()
        h.fireTimer()
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15", "core-failed 准备时间较长，仍在继续…"])
        XCTAssertEqual(h.completionResults, ["ok"])
        h.runCore()
        // Running again (this clears the error in the lifecycle); no second completion, nothing stopped.
        XCTAssertEqual(h.events.suffix(2), ["start-core", "core-started"])
        XCTAssertEqual(h.events.filter { $0 == "core-started" }.count, 1)
        XCTAssertEqual(h.events.filter { $0 == "complete" }.count, 1)
        XCTAssertFalse(h.events.contains("stop-core"))
    }

    func testTimeoutThenLateFailureKeepsTheCoreDown() {
        let h = Harness()
        h.coreResult = .failure(Harness.Boom())
        h.sequence.begin()
        h.fireTimer()
        h.runCore()
        XCTAssertEqual(h.completionResults, ["ok"])
        XCTAssertFalse(h.events.contains("core-started"))
        XCTAssertEqual(h.events.filter { $0.hasPrefix("core-failed") }.count, 2)
    }

    func testTimerFiringAfterTheCoreFinishedDoesNothing() {
        let h = Harness()
        h.sequence.begin()
        h.runCore()
        // A timer already queued when it was cancelled still runs: it must not fail a running core.
        h.fireTimerIgnoringCancel()
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15", "start-core", "core-started"])
        XCTAssertEqual(h.completionResults, ["ok"])
    }

    // MARK: cancelled and superseded starts

    func testCancelInvalidatesTheStartAtOnceAndALateSuccessStopsOnlyItsOwnCore() {
        let h = Harness()
        h.sequence.begin()
        h.sequence.cancel()
        // The core's generation is cancelled without waiting for the start to return.
        XCTAssertEqual(h.events.last, "cancel-start")
        XCTAssertTrue(h.timerCancelled)
        h.runCore()
        // The effect is bound to this start's generation (see CoreLifecycleTests for the cross-generation proof).
        XCTAssertEqual(h.events.suffix(2), ["start-core", "stop-core"])
        XCTAssertFalse(h.events.contains("core-started"))
        XCTAssertEqual(h.completionResults.count, 1)
    }

    func testCancelledStartIgnoresTheTimerAndALateFailure() {
        let h = Harness()
        h.coreResult = .failure(Harness.Boom())
        h.sequence.begin()
        h.sequence.cancel()
        h.fireTimerIgnoringCancel()
        h.runCore()
        XCTAssertFalse(h.events.contains { $0.hasPrefix("core-failed") })
        XCTAssertFalse(h.events.contains("stop-core"))
    }

    func testCancelBeforeTheCoreStartBeginsNeverStartsIt() {
        let h = Harness()
        h.settingsImmediate = false
        h.sequence.begin()
        h.sequence.cancel()
        h.finishSettings()
        XCTAssertEqual(h.events, ["settings", "cancel-start", "complete"])
        h.runCore()
        XCTAssertEqual(h.completionResults.count, 1)
    }

    func testSupersededStartChangesNothing() {
        let h = Harness()
        h.coreResult = .failure(CoreStartSequence.Superseded())
        h.sequence.begin()
        h.runCore()
        // Overtaken by a newer start: it reports nothing and stops nothing (the newer start owns the state).
        XCTAssertEqual(h.events, ["settings", "complete", "timer 15", "start-core"])
        XCTAssertEqual(h.completionResults, ["ok"])
    }

    func testMessages() {
        XCTAssertEqual(CoreStartSequence.message(for: CoreStartSequence.TimedOut()), "准备时间较长，仍在继续…")
        XCTAssertEqual(CoreStartSequence.message(for: CoreStartSequence.InvalidConfiguration()), "内核配置无效")
        XCTAssertEqual(CoreStartSequence.message(for: Harness.Boom()), "内核未能启动")
    }
}
