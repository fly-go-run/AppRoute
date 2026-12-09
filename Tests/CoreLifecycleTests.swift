import XCTest

private func policy(_ action: AppPolicy.Action, id: String = "com.alpha", strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
}

private let alphaID = CoreIdentity(executablePath: "/Applications/com.alpha.app/Contents/MacOS/Alpha", bundleIdentifier: "com.alpha",
                                   signingIdentifier: "com.alpha")

private func settings(policies: [AppPolicy] = [], profile: String? = nil) -> CoreStartSettings {
    var config: [String: Any] = [
        CoreConfigurationKey.shareLinks: "trojan://secret@example.com:443#a",
        CoreConfigurationKey.controllerSecret: "s",
        CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
    ]
    if let profile { config[CoreConfigurationKey.profile] = profile }
    return try! CoreStartSettings(providerConfiguration: config)
}

/// Mirrors the ownership rules of `core/engine/lifecycle.go` (the Go tests prove them on the real core): one core
/// at a time behind a mutex, a start only proceeds while its generation is the latest, a stop only stops the core
/// its generation started. Each start can be held at a gate so a test decides when it "finishes downloading".
private final class FakeCore: @unchecked Sendable {
    struct Boom: Error {}

    private let state = NSLock()
    private let core = NSLock() // the engine's mutex
    private var requested: UInt64 = 0
    private var owner: UInt64 = 0
    private var runningCore = false
    private var gates: [UInt64: DispatchSemaphore] = [:]
    private var reached: [UInt64: DispatchSemaphore] = [:]
    private var failing: Set<UInt64> = []
    private(set) var stops: [UInt64] = []
    private(set) var reserved: [UInt64] = []
    private var startProfiles: [String] = []

    /// The profile each start was handed, in order.
    var profilesStarted: [String] { state.withLock { startProfiles } }

    var control: CoreControl {
        CoreControl(reserve: { [self] in reserve() }, cancel: { [self] in cancel($0) },
                    start: { [self] generation, settings in
                        state.withLock { startProfiles.append(settings.profile) }
                        try start(generation)
                    }, stop: { [self] in stop($0) })
    }

    var isRunning: Bool { state.withLock { runningCore } }
    var ownerGeneration: UInt64 { state.withLock { owner } }
    var stopped: [UInt64] { state.withLock { stops } }
    var reservations: [UInt64] { state.withLock { reserved } }

    /// The next reserved generation blocks in its start until `release` (and signals `waitUntilStarted`).
    func hold(_ generation: UInt64) {
        state.withLock {
            gates[generation] = DispatchSemaphore(value: 0)
            reached[generation] = DispatchSemaphore(value: 0)
        }
    }
    func fail(_ generation: UInt64) { state.withLock { _ = failing.insert(generation) } }
    func waitUntilStarted(_ generation: UInt64) -> Bool {
        guard let semaphore = state.withLock({ reached[generation] }) else { return false }
        return semaphore.wait(timeout: .now() + 5) == .success
    }
    func release(_ generation: UInt64) { state.withLock { gates[generation] }?.signal() }

    private func reserve() -> UInt64 {
        state.withLock { requested += 1; reserved.append(requested); return requested }
    }

    private func cancel(_ generation: UInt64) {
        state.withLock { if generation != 0, requested == generation { requested = generation + 1 } }
    }

    private func start(_ generation: UInt64) throws {
        core.lock()
        defer { core.unlock() }
        let proceed = state.withLock { () -> Bool in
            guard generation != 0, requested == generation else { return false }
            owner = generation
            runningCore = false
            return true
        }
        guard proceed else { throw CoreStartSequence.Superseded() }
        let gate = state.withLock { gates[generation] }
        state.withLock { reached[generation] }?.signal()
        gate?.wait()
        let result = state.withLock { () -> Result<Void, Error> in
            if requested != generation { runningCore = false; owner = 0; return .failure(CoreStartSequence.Superseded()) }
            if failing.contains(generation) { return .failure(Boom()) }
            runningCore = true
            return .success(())
        }
        try result.get()
    }

    private func stop(_ generation: UInt64) {
        cancel(generation)
        core.lock()
        defer { core.unlock() }
        state.withLock {
            stops.append(generation)
            if generation != 0, owner == generation { runningCore = false; owner = 0 }
        }
    }
}

/// What a `whenStartEnds` waiter saw, in order.
private final class Released: @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [Bool] = []
    func add(_ running: Bool) { lock.withLock { seen.append(running) } }
    var value: [Bool] { lock.withLock { seen } }
}

private final class Fixture: @unchecked Sendable {
    let core = FakeCore()
    let state: RoutingState
    let routing = DispatchQueue(label: "test.routing")
    private let lock = NSLock()
    private var timerFires: [@Sendable () -> Void] = []
    private var logged: [String] = []
    private var reloads: [String] = []
    private var applies: [[String]] = []
    private(set) var lifecycle: CoreLifecycle!

    init(policies: [AppPolicy] = [], paused: Bool = false) {
        state = RoutingState(policies: policies, paused: paused)
        let routing = routing
        lifecycle = CoreLifecycle(
            core: core.control, state: state,
            environment: CoreLifecycleEnvironment(
                background: { work in DispatchQueue.global().async(execute: work) },
                schedule: { [self] _, fire in
                    lock.withLock { timerFires.append(fire) }
                    return {}
                },
                routingQueue: { work in routing.async(execute: work) },
                reload: { [self] rules in lock.withLock { reloads.append(rules) }; return [] },
                apply: { [self] links, rules, profile in
                    lock.withLock { applies.append([links, rules, profile]) }
                    return CoreApplyResult()
                },
                startMissingTargets: { [] },
                policyChanged: { _, _ in },
                log: { [self] _, message in lock.withLock { logged.append(message) } }))
    }

    var log: [String] { lock.withLock { logged } }
    /// Rules the switch-on handed to the core (updates that arrived during a start).
    var reloaded: [String] { lock.withLock { reloads } }
    /// What the switch-on handed to `apply`: [links, rules, profile] each.
    var applied: [[String]] { lock.withLock { applies } }
    func fireTimer() { lock.withLock { timerFires.last }?() }

    /// Waits for the serial routing queue and the state to settle on `condition`.
    func wait(_ description: String = "", until condition: () -> Bool) -> Bool {
        for _ in 0..<500 {
            routing.sync {}
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return false
    }
}

final class CoreLifecycleTests: XCTestCase {
    // MARK: ownership

    /// The scenario from the live test: the system stops the proxy and starts it again while the old start is still
    /// running (downloading geodata). The new core must end up running with routing on, and the old start's late end
    /// must neither stop it nor change the state.
    func testStopThenStartWhileTheOldStartIsRunningEndsWithTheNewCoreRunning() {
        let f = Fixture()
        f.core.hold(1)
        f.lifecycle.activate()
        XCTAssertTrue(f.lifecycle.launch(settings: settings()))
        XCTAssertTrue(f.core.waitUntilStarted(1))

        // stopProxy: no more launches, the start in flight is cancelled; its stop waits for the core lock.
        let deactivation = f.lifecycle.deactivate()
        XCTAssertTrue(deactivation.wasStarting)
        let stopDone = expectation(description: "stop returned")
        DispatchQueue.global().async { deactivation.stop(); stopDone.fulfill() }

        // startProxy again, same process.
        f.lifecycle.activate()
        XCTAssertTrue(f.lifecycle.launch(settings: settings()))
        XCTAssertEqual(f.core.reservations, [1, 3], "the cancel moved the counter past 1; the new start is generation 3")

        f.core.release(1) // the old start finishes late
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning }, "the new core must switch routing on")
        wait(for: [stopDone], timeout: 5)

        XCTAssertTrue(f.core.isRunning)
        XCTAssertEqual(f.core.ownerGeneration, 3)
        XCTAssertFalse(f.state.snapshot.coreStarting)
        XCTAssertFalse(f.state.snapshot.paused)
        XCTAssertEqual(f.state.snapshot.routing, .active)
        XCTAssertNil(f.state.snapshot.coreError)
        XCTAssertFalse(f.core.stopped.contains(3), "nothing stopped the new core")
    }

    func testCancelledStartThatComesUpLateStopsOnlyItsOwnCore() {
        let f = Fixture()
        f.core.hold(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.core.waitUntilStarted(1))
        let deactivation = f.lifecycle.deactivate()
        DispatchQueue.global().async { deactivation.stop() }
        f.core.release(1)
        XCTAssertTrue(f.wait { !f.core.isRunning })
        XCTAssertFalse(f.core.isRunning, "完全停止 cancels any late success")
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)
        XCTAssertFalse(f.state.snapshot.coreRunning)
    }

    func testStopOfAnOlderGenerationNeverStopsANewerCore() {
        let f = Fixture()
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        // A retry cannot overlap a running core in the app (refused), but a second launch of the proxy can: it
        // supersedes the first; the first generation's stop is then a no-op.
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.wait { f.core.ownerGeneration == 2 && f.state.snapshot.coreRunning })
        FakeCoreStop.stop(f.core.control, generation: 1)
        XCTAssertTrue(f.core.isRunning)
        XCTAssertEqual(f.core.ownerGeneration, 2)
    }

    /// DNS5: a strict DNS query held while the core starts is released by every way the start can end, and sees the state the
    /// end left (running after a success, not running after a failure or a stop).
    func testEveryEndOfAStartReleasesAHeldQueryWithTheStateItLeft() {
        func waiter(_ f: Fixture) -> Released {
            let seen = Released()
            f.state.whenStartEnds { seen.add(f.state.snapshot.coreRunning) }
            return seen
        }
        // success
        let up = Fixture()
        up.core.hold(1)
        up.lifecycle.activate()
        up.lifecycle.launch(settings: settings())
        XCTAssertTrue(up.core.waitUntilStarted(1))
        let upSeen = waiter(up)
        XCTAssertEqual(upSeen.value, [], "held while the start runs")
        up.core.release(1)
        XCTAssertTrue(up.wait { !up.state.snapshot.coreStarting })
        XCTAssertEqual(upSeen.value, [true], "released with the core running")
        // failure
        let failed = Fixture()
        failed.core.hold(1)
        failed.core.fail(1)
        failed.lifecycle.activate()
        failed.lifecycle.launch(settings: settings())
        XCTAssertTrue(failed.core.waitUntilStarted(1))
        let failedSeen = waiter(failed)
        failed.core.release(1)
        XCTAssertTrue(failed.wait { !failed.state.snapshot.coreStarting })
        XCTAssertEqual(failedSeen.value, [false], "released with the core not running")
        // cancelled by the proxy stopping
        let stopped = Fixture()
        stopped.core.hold(1)
        stopped.lifecycle.activate()
        stopped.lifecycle.launch(settings: settings())
        XCTAssertTrue(stopped.core.waitUntilStarted(1))
        let stoppedSeen = waiter(stopped)
        let deactivation = stopped.lifecycle.deactivate()
        XCTAssertEqual(stoppedSeen.value, [false], "released at once, not running")
        DispatchQueue.global().async { deactivation.stop() }
        stopped.core.release(1)
        XCTAssertTrue(stopped.wait { !stopped.core.isRunning })
        XCTAssertEqual(stoppedSeen.value, [false], "once")
    }

    func testLaunchAfterDeactivateDoesNothing() {
        let f = Fixture()
        f.lifecycle.activate()
        _ = f.lifecycle.deactivate()
        XCTAssertFalse(f.lifecycle.launch(settings: settings()))
        XCTAssertEqual(f.core.reservations, [], "no generation is reserved once stopped")
        XCTAssertFalse(f.state.snapshot.coreStarting)
    }

    // MARK: preparing, slow, failed, retry

    func testSlowStartOnlyMarksSlowAndALateSuccessSwitchesRoutingOn() {
        let f = Fixture()
        f.core.hold(1)
        f.lifecycle.activate()
        let completed = ManualCompletion()
        f.lifecycle.launch(settings: settings(), applySettings: { done in done(nil) }, completion: { completed.add($0) })
        XCTAssertEqual(completed.results, ["ok"], "the start completes once capture is on, long before the core")
        XCTAssertTrue(f.core.waitUntilStarted(1))
        XCTAssertTrue(f.state.snapshot.coreStarting)
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)

        f.fireTimer() // 15 s: slow, not failed
        XCTAssertTrue(f.state.snapshot.coreStarting, "still preparing")
        XCTAssertEqual(f.state.snapshot.coreError, CoreStartSequence.timedOutMessage)
        XCTAssertFalse(f.state.snapshot.coreRunning)

        f.core.release(1)
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertNil(f.state.snapshot.coreError)
        XCTAssertFalse(f.state.snapshot.coreStarting)
        XCTAssertEqual(f.core.stopped, [], "a late success is used, not stopped")
        XCTAssertEqual(completed.results, ["ok"])
    }

    func testFailedStartThenRetryRunsWithoutTouchingCapture() {
        let f = Fixture()
        f.core.fail(1)
        f.lifecycle.activate()
        let settingsApplied = ManualCompletion()
        f.lifecycle.launch(settings: settings(), applySettings: { done in settingsApplied.add(nil); done(nil) })
        XCTAssertTrue(f.wait { !f.state.snapshot.coreStarting })
        XCTAssertFalse(f.state.snapshot.coreRunning)
        XCTAssertEqual(f.state.snapshot.coreError, CoreStartSequence.failedMessage)
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)

        // 重试: the same extension, no settings call, a new generation.
        XCTAssertTrue(f.lifecycle.launch(settings: settings()))
        XCTAssertEqual(settingsApplied.results.count, 1, "retry does not apply network settings again")
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertNil(f.state.snapshot.coreError)
        XCTAssertEqual(f.core.ownerGeneration, 2)
    }

    func testSettingsFailureCompletesOnceWithTheErrorAndNeverStartsTheCore() {
        let f = Fixture()
        f.lifecycle.activate()
        let completed = ManualCompletion()
        f.lifecycle.launch(settings: settings(), applySettings: { done in done(FakeCore.Boom()) },
                           completion: { completed.add($0) })
        XCTAssertEqual(completed.results, ["error"])
        XCTAssertFalse(f.state.snapshot.coreStarting)
        XCTAssertFalse(f.state.snapshot.coreRunning)
        XCTAssertEqual(f.core.reservations.count, 1)
        XCTAssertEqual(f.core.ownerGeneration, 0, "the core was never started")
    }

    func testInvalidConfigurationStillCapturesAndExplainsWhyTheCoreIsDown() {
        let f = Fixture()
        f.lifecycle.activate()
        let completed = ManualCompletion()
        f.lifecycle.launch(settings: nil, applySettings: { done in done(nil) }, completion: { completed.add($0) })
        XCTAssertEqual(completed.results, ["ok"])
        XCTAssertTrue(f.wait { !f.state.snapshot.coreStarting })
        XCTAssertEqual(f.state.snapshot.coreError, CoreStartSequence.invalidConfigurationMessage)
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)
        XCTAssertEqual(f.core.ownerGeneration, 0)
    }

    // MARK: network invariants while the core is not running

    /// 禁止联网 and strict apps are closed, never handed back, while the core prepares, is slow, failed or superseded;
    /// only non-strict apps go direct (其余应用暂时直连).
    func testRestrictiveAppsStayClosedInEveryNotRunningState() {
        let blocked = policy(.block, id: "com.alpha")
        let strict = policy(.proxy(target: "HK"), id: "com.beta", strict: true)
        let plain = policy(.proxy(target: "HK"), id: "com.gamma")
        let betaID = CoreIdentity(executablePath: "/Applications/com.beta.app/Contents/MacOS/B", bundleIdentifier: "com.beta", signingIdentifier: "com.beta")
        let gammaID = CoreIdentity(executablePath: "/Applications/com.gamma.app/Contents/MacOS/G", bundleIdentifier: "com.gamma", signingIdentifier: "com.gamma")

        func assertHeld(_ f: Fixture, _ label: String, file: StaticString = #filePath, line: UInt = #line) {
            let snapshot = f.state.snapshot
            XCTAssertEqual(snapshot.decide(identity: alphaID, transport: .tcp, ownProcess: false).action, .close, "blocked, \(label)", file: file, line: line)
            XCTAssertEqual(snapshot.decide(identity: betaID, transport: .tcp, ownProcess: false).action, .close, "strict, \(label)", file: file, line: line)
            XCTAssertEqual(snapshot.decide(identity: gammaID, transport: .tcp, ownProcess: false).action, .direct, "non-strict, \(label)", file: file, line: line)
        }

        // Preparing and slow.
        let preparing = Fixture(policies: [blocked, strict, plain])
        preparing.core.hold(1)
        preparing.lifecycle.activate()
        preparing.lifecycle.launch(settings: settings(policies: [blocked, strict, plain]))
        XCTAssertTrue(preparing.core.waitUntilStarted(1))
        assertHeld(preparing, "preparing")
        preparing.fireTimer()
        assertHeld(preparing, "slow")

        // Superseded (stop, start again) while the old start is still running.
        let deactivation = preparing.lifecycle.deactivate()
        assertHeld(preparing, "stopped")
        DispatchQueue.global().async { deactivation.stop() }
        preparing.lifecycle.activate()
        preparing.core.hold(3)
        preparing.lifecycle.launch(settings: settings(policies: [blocked, strict, plain]))
        assertHeld(preparing, "retrying")
        preparing.core.release(1)
        XCTAssertTrue(preparing.core.waitUntilStarted(3))
        assertHeld(preparing, "superseded old start returned")
        preparing.core.release(3)
        XCTAssertTrue(preparing.wait { preparing.state.snapshot.coreRunning })

        // Failed.
        let failed = Fixture(policies: [blocked, strict, plain])
        failed.core.fail(1)
        failed.lifecycle.activate()
        failed.lifecycle.launch(settings: settings(policies: [blocked, strict, plain]))
        XCTAssertTrue(failed.wait { !failed.state.snapshot.coreStarting })
        assertHeld(failed, "failed")
    }

    // MARK: pending updates and replacement

    func testStaleUpdatesQueuedDuringAFailedStartAreDroppedByTheRetry() {
        let f = Fixture()
        f.core.hold(1)
        f.core.fail(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.core.waitUntilStarted(1))
        // A bad rules update arrives while the first start is preparing; the start then fails.
        f.state.setPendingRouting(policies: [], userRules: "BAD RULE LINE")
        f.core.release(1)
        XCTAssertTrue(f.wait { !f.state.snapshot.coreStarting })
        XCTAssertFalse(f.state.snapshot.coreRunning)

        // The owner corrects the configuration and retries: the stale update must not overwrite it.
        XCTAssertTrue(f.lifecycle.launch(settings: settings()))
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertEqual(f.core.ownerGeneration, 2)
        XCTAssertEqual(f.reloaded, [], "the stale update was not applied at the switch-on")
    }

    func testUpdatesArrivingDuringTheNewRoundStillReachTheCore() {
        let f = Fixture()
        f.core.hold(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.core.waitUntilStarted(1))
        f.state.setPendingRouting(policies: [], userRules: "DOMAIN,new.example,DIRECT")
        f.core.release(1)
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertEqual(f.reloaded.count, 1)
        XCTAssertTrue(f.reloaded[0].contains("DOMAIN,new.example,DIRECT"))
    }

    // MARK: the routing profile

    private let profileJSON = #"{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}"#

    func testEveryStartCarriesTheProfileTheSettingsHold() {
        let f = Fixture()
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings(profile: profileJSON))
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        // A retry builds its settings from the request: its profile is the one handed on.
        let newer = #"{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":["+.example.com"]}"#
        XCTAssertTrue(f.lifecycle.launch(settings: settings(profile: newer)))
        XCTAssertTrue(f.wait { f.core.ownerGeneration == 2 && f.state.snapshot.coreRunning })
        XCTAssertEqual(f.core.profilesStarted, [profileJSON, newer])
    }

    func testAProfileDeliveredDuringTheStartReachesTheCoreAtTheSwitchOn() {
        let f = Fixture()
        f.core.hold(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.core.waitUntilStarted(1))
        // The migration's applyConfiguration arrives while the core starts (launch ran before it, so it is kept).
        f.state.setPendingConfiguration(policies: [], userRules: "MATCH,DIRECT", shareLinks: "trojan://secret@example.com:443#a",
                                        profile: profileJSON)
        f.core.release(1)
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertEqual(f.applied.count, 1, "one apply")
        XCTAssertEqual(f.applied.first?[2], profileJSON)
        XCTAssertEqual(f.reloaded, [], "no separate reload")
    }

    func testARetryDropsStalePendingButItsOwnSettingsCarryTheProfile() {
        let f = Fixture()
        f.core.hold(1)
        f.core.fail(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.core.waitUntilStarted(1))
        f.state.setPendingConfiguration(policies: [], userRules: "", shareLinks: "old", profile: "stale")
        f.core.release(1)
        XCTAssertTrue(f.wait { !f.state.snapshot.coreStarting })
        XCTAssertTrue(f.lifecycle.launch(settings: settings(profile: profileJSON)))
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertEqual(f.applied, [], "the stale pending profile is gone")
        XCTAssertEqual(f.core.profilesStarted.last, profileJSON, "the retry started with the profile of its request")
    }

    func testReplacingARunningCoreHoldsTheCoreUnavailableDecisionUntilTheNewOneRuns() {
        let blocked = policy(.block)
        let f = Fixture(policies: [blocked])
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings(policies: [blocked]))
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })

        f.core.hold(2)
        XCTAssertTrue(f.lifecycle.launch(settings: settings(policies: [blocked])))
        XCTAssertTrue(f.core.waitUntilStarted(2))
        // During the swap: routing off, the blocked app closed, never handed back.
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)
        XCTAssertEqual(f.state.snapshot.decide(identity: alphaID, transport: .tcp, ownProcess: false).action, .close)
        XCTAssertTrue(f.state.snapshot.coreStarting)
        f.core.release(2)
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertEqual(f.core.ownerGeneration, 2)
    }

    /// EM1: from the moment a restart is launched the DNS proxy stops issuing fakes, before the new core is up.
    func testARestartSwitchesFakesOffBeforeTheNewCoreRuns() {
        let f = Fixture()
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
        XCTAssertTrue(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: f.state.snapshot.routing,
                                                   tailscaleOnly: false))

        f.core.hold(2)
        XCTAssertTrue(f.lifecycle.launch(settings: settings()))
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable, "cleared by launch itself, before the start is queued")
        XCTAssertFalse(EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: f.state.snapshot.routing,
                                                    tailscaleOnly: false))
        XCTAssertTrue(f.core.waitUntilStarted(2))
        XCTAssertEqual(f.state.snapshot.routing, .coreUnavailable)
        f.core.release(2)
        XCTAssertTrue(f.wait { f.state.snapshot.coreRunning })
    }

    func testCategoriesAreFixedPublicValues() {
        XCTAssertEqual(CoreErrorCategory.of(CoreStartSequence.TimedOut()), "timeout")
        XCTAssertEqual(CoreErrorCategory.of(CoreStartSequence.Superseded()), "superseded")
        XCTAssertEqual(CoreErrorCategory.of(CoreStartSequence.InvalidConfiguration()), "other")
        XCTAssertEqual(CoreErrorCategory.of(coreMessage: "core is not running"), "coreNotRunning")
        XCTAssertEqual(CoreErrorCategory.of(coreMessage: "core start superseded"), "superseded")
        XCTAssertEqual(CoreErrorCategory.of(coreMessage: "apply configuration: rule on line 7 is invalid"), "ruleLine(7)")
        XCTAssertEqual(CoreErrorCategory.of(coreMessage: "dial vless://uuid@secret-host:443 refused"), "other")
        XCTAssertEqual(CoreErrorCategory.of(userMessage: "第 12 行规则无效"), "ruleLine(12)")
        XCTAssertEqual(CoreErrorCategory.of(userMessage: "节点未能更新"), "other")
        XCTAssertEqual(CoreErrorCategory.of(userMessage: nil), "other")
    }

    func testLogLinesNeverCarrySettingsOrCoreText() {
        let f = Fixture()
        f.core.fail(1)
        f.lifecycle.activate()
        f.lifecycle.launch(settings: settings())
        XCTAssertTrue(f.wait { !f.state.snapshot.coreStarting })
        for line in f.log {
            XCTAssertFalse(line.contains("trojan://"), line)
            XCTAssertFalse(line.contains("secret"), line)
        }
        XCTAssertTrue(f.log.contains { $0.contains("core preparation: other") })
    }
}

private enum FakeCoreStop {
    static func stop(_ control: CoreControl, generation: UInt64) { control.stop(generation) }
}

private final class ManualCompletion: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []
    func add(_ error: Error?) { lock.withLock { items.append(error == nil ? "ok" : "error") } }
    var results: [String] { lock.withLock { items } }
}
