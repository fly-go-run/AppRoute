import XCTest

/// An old delay is not shown as today's: what is outdated, what the core's newer sample replaces, and when the exit is measured again.
final class DelayFreshnessTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_798_000_000)

    private func entry(_ name: String, delay: Int?, at date: Date?) -> ProxyEntry {
        ProxyEntry(name: name, type: "Vless", history: delay.map { [.init(time: date!.formatted(.iso8601), delay: $0)] } ?? [])
    }

    private func response(_ nodes: [ProxyEntry], now selected: String) -> ProxiesResponse {
        var proxies = Dictionary(uniqueKeysWithValues: nodes.map { ($0.name, $0) })
        proxies["节点选择"] = ProxyEntry(name: "节点选择", type: "Selector", now: selected, all: ["自动选择", "DIRECT"] + nodes.map(\.name))
        proxies["自动选择"] = ProxyEntry(name: "自动选择", type: "URLTest", now: nodes[0].name, all: nodes.map(\.name))
        proxies["DIRECT"] = ProxyEntry(name: "DIRECT", type: "Direct", history: [])
        return ProxiesResponse(proxies: proxies)
    }

    // MARK: Freshness

    func testADelayIsOutdatedByAgeOrByANetworkChange() {
        var freshness = DelayFreshness(maxAge: 600)
        XCTAssertFalse(freshness.isOutdated(now.addingTimeInterval(-600), now: now))
        XCTAssertTrue(freshness.isOutdated(now.addingTimeInterval(-601), now: now))
        freshness.networkChangedAt = now.addingTimeInterval(-60)
        XCTAssertTrue(freshness.isOutdated(now.addingTimeInterval(-61), now: now), "measured on the network before")
        XCTAssertFalse(freshness.isOutdated(now.addingTimeInterval(-59), now: now))
    }

    /// A group in use is measured once per interval; its delays must not turn grey between two rounds.
    func testTheLimitsLeaveRoomForTheCoresAutomaticInterval() {
        XCTAssertFalse(DelayFreshness(maxAge: DelayFreshness.macMaxAge).isOutdated(now.addingTimeInterval(-300 - 30), now: now))
        XCTAssertFalse(DelayFreshness(maxAge: DelayFreshness.phoneMaxAge).isOutdated(now.addingTimeInterval(-1800 - 30), now: now))
    }

    func testRowsAndTheCurrentNodeCarryTheTimeOnlyWhenOutdated() throws {
        let old = now.addingTimeInterval(-86_400)
        let response = response([entry("旧", delay: 2142, at: old), entry("新", delay: 80, at: now), entry("未测", delay: nil, at: nil)], now: "自动选择")
        let outdated = response.outdatedDelays(manual: ManualDelays(), freshness: DelayFreshness(maxAge: 600), now: now)
        XCTAssertEqual(outdated, ["旧": old])
        let group = try XCTUnwrap(response.snapshot(group: "节点选择", outdated: outdated))
        XCTAssertEqual(group.currentDelay, .milliseconds(2142), "the figure stays")
        XCTAssertEqual(group.currentDelayOutdatedAt, old)
        let times = Dictionary(uniqueKeysWithValues: group.rows.map { ($0.name, $0.delayOutdatedAt) })
        XCTAssertEqual(times["旧"], .some(old))
        XCTAssertEqual(times["自动选择"], .some(old), "a group member shows its node's delay")
        XCTAssertEqual(times["新"], .some(nil))
        XCTAssertEqual(times["未测"], .some(nil))
        XCTAssertEqual(times["DIRECT"], .some(nil))
    }

    func testTheExitCardAndTheTilesPassItOnOnlyWhileTheCoreServes() throws {
        let old = now.addingTimeInterval(-3600)
        let response = response([entry("旧", delay: 90, at: old)], now: "旧")
        let groups = response.policyGroups(outdated: ["旧": old])
        XCTAssertEqual(ExitCardContent.make(isRunning: true, mode: .rule, live: groups, remembered: [])?.delayOutdatedAt, old)
        XCTAssertNil(ExitCardContent.make(isRunning: false, mode: .rule, live: groups, remembered: groups)?.delayOutdatedAt)
    }

    // MARK: Measured by hand

    func testANewerSampleOfTheCoreReplacesADelayMeasuredByHand() {
        var manual = ManualDelays()
        manual.record(.milliseconds(300), for: "a", at: now)
        manual.record(.timeout, for: "b", at: now)
        manual.begin("c")
        let later = now.addingTimeInterval(1800)
        let response = response([entry("a", delay: 90, at: later), entry("b", delay: 70, at: now.addingTimeInterval(-5)),
                                 entry("c", delay: 60, at: later)], now: "a")
        manual.dropSuperseded(by: response)
        XCTAssertEqual(manual.states, ["b": .timeout, "c": .testing], "older samples and a running test keep theirs")
        XCTAssertEqual(response.delay(of: "a", tested: manual.states), .milliseconds(90))
        XCTAssertEqual(response.measuredAt(of: "a", manual: manual), later)
        XCTAssertNil(response.measuredAt(of: "c", manual: manual), "not the core's time while the test runs")
    }

    /// On the iPhone a whole group can be tested while one of its nodes still is: the group's result counts, whichever comes first.
    func testTheLaterOfTwoOverlappingTestsCounts() {
        for singleFirst in [true, false] {
            var manual = ManualDelays()
            let single = manual.begin("a")
            let group = manual.begin("a")
            if singleFirst {
                manual.finish(single, with: .failed, for: "a", at: now)
                XCTAssertEqual(manual.states, ["a": .testing], "the group's test still runs")
                manual.finish(group, with: .milliseconds(80), for: "a", at: now)
            } else {
                manual.finish(group, with: .milliseconds(80), for: "a", at: now)
                manual.finish(single, with: .failed, for: "a", at: now.addingTimeInterval(5))
            }
            XCTAssertEqual(manual.states, ["a": .milliseconds(80)], "single first: \(singleFirst)")
            XCTAssertEqual(manual.times, ["a": now])
        }
    }

    func testAResultOfADroppedTestIsNotRecorded() {
        var manual = ManualDelays()
        let request = manual.begin("a")
        manual.remove("a")
        manual.finish(request, with: .milliseconds(80), for: "a")
        XCTAssertEqual(manual.states, [:])
        manual.begin("a")
        manual.finish(request, with: .milliseconds(80), for: "a")
        XCTAssertEqual(manual.states, ["a": .testing], "a test begun before the delay was dropped")
    }

    // MARK: The store

    /// A core that stores what it measures, like the real one.
    @MainActor private final class Core: TestController {
        var nodes: [String: (delay: Int, at: Date)]
        var selected: String
        var asked: [String] = []
        var answer: DelayResult? = .milliseconds(948)
        var waits = false
        var path: UInt64?
        var samplePath: UInt64?
        var nodeID: UInt64?
        var hasHistory = true
        let gate = AsyncStream.makeStream(of: Void.self)

        init(_ nodes: [String: (delay: Int, at: Date)], selected: String) {
            self.nodes = nodes
            self.selected = selected
        }

        func proxies() async throws -> ProxiesResponse {
            var proxies = nodes.reduce(into: [String: ProxyEntry]()) { result, node in
                result[node.key] = ProxyEntry(name: node.key, type: "Vless",
                                              history: hasHistory ? [.init(time: node.value.at.formatted(.iso8601),
                                                                          delay: node.value.delay, path: samplePath)] : [],
                                              probeID: nodeID)
            }
            proxies["DIRECT"] = ProxyEntry(name: "DIRECT", type: "Direct", history: [])
            proxies["节点选择"] = ProxyEntry(name: "节点选择", type: "Selector", now: selected, all: nodes.keys.sorted() + ["DIRECT"])
            return ProxiesResponse(proxies: proxies, probePath: path)
        }

        func delay(of node: String) async throws -> DelayResult {
            asked.append(node)
            if waits { for await _ in gate.stream { break } }
            guard let answer else { throw URLError(.timedOut) }
            if case .milliseconds(let ms) = answer { nodes[node] = (ms, Date()) } else { nodes[node] = (0, Date()) }
            return answer
        }
    }

    /// Polls as a visible surface does until `done`, or for a few ticks.
    @MainActor private func poll(_ store: NodeStore, _ core: Core, shows: Bool = true, until done: @MainActor () -> Bool = { false }) async {
        let task = Task { await store.poll(api: core, interval: .milliseconds(5), showsExitDelay: { shows }) }
        for _ in 0..<(done() ? 0 : 40) where !done() { try? await Task.sleep(for: .milliseconds(5)) }
        task.cancel()
        await task.value
    }

    @MainActor func testAVisibleSurfaceMeasuresOnlyTheExitAgain() async {
        let old = Date().addingTimeInterval(-86_400)
        let core = Core(["a": (2142, old), "b": (500, old)], selected: "a")
        let store = NodeStore()
        await poll(store, core) { store.groups.first?.currentDelay == .milliseconds(948) }
        XCTAssertEqual(store.groups.first?.currentDelay, .milliseconds(948))
        XCTAssertNil(store.groups.first?.currentDelayOutdatedAt)
        XCTAssertNotNil(store.delayOutdatedAt(of: "b"), "the other nodes stay as they are, marked outdated")
        await poll(store, core)
        XCTAssertEqual(core.asked, ["a"], "once, and only the exit")
    }

    @MainActor func testNothingIsMeasuredForAFreshDelayAHiddenFigureOrDirect() async {
        let old = Date().addingTimeInterval(-86_400)
        for (core, shows) in [(Core(["a": (90, Date().addingTimeInterval(-240))], selected: "a"), true),
                              (Core(["a": (90, old)], selected: "a"), false),
                              (Core(["a": (90, old)], selected: "DIRECT"), true)] {
            await poll(NodeStore(), core, shows: shows)
            XCTAssertEqual(core.asked, [])
        }
    }

    @MainActor func testTheOldFigureStaysWhileTheExitIsMeasured() async {
        let core = Core(["a": (2142, Date().addingTimeInterval(-86_400))], selected: "a")
        core.waits = true
        let store = NodeStore()
        await poll(store, core)
        XCTAssertEqual(core.asked, ["a"], "one request at a time")
        XCTAssertEqual(store.groups.first?.currentDelay, .milliseconds(2142))
        XCTAssertNotNil(store.groups.first?.currentDelayOutdatedAt)
        core.gate.continuation.yield()
    }

    @MainActor func testARequestWithoutAnAnswerIsNotRepeatedOnEveryTick() async {
        let core = Core(["a": (90, Date().addingTimeInterval(-86_400))], selected: "a")
        core.answer = nil
        await poll(NodeStore(), core)
        XCTAssertEqual(core.asked, ["a"])
    }

    @MainActor func testAFailedExitIsTriedAgainSooner() async {
        let recent = Date().addingTimeInterval(-90)
        let failed = Core(["a": (0, recent)], selected: "a")
        await poll(NodeStore(), failed) { !failed.asked.isEmpty }
        XCTAssertEqual(failed.asked, ["a"])
        let working = Core(["a": (90, recent)], selected: "a")
        await poll(NodeStore(), working)
        XCTAssertEqual(working.asked, [])
    }

    @MainActor func testADifferentNetworkOutdatesEveryDelayAndTheExitIsMeasuredAgain() async {
        let recent = Date().addingTimeInterval(-30)
        let core = Core(["a": (90, recent), "b": (70, recent)], selected: "a")
        let store = NodeStore()
        await store.refresh(api: core)
        XCTAssertNil(store.delayOutdatedAt(of: "b"))
        store.networkChanged(now: Date().addingTimeInterval(-10))
        XCTAssertEqual(store.groups.first?.currentDelay, .milliseconds(90))
        XCTAssertNotNil(store.groups.first?.currentDelayOutdatedAt, "marked at once, without a poll")
        XCTAssertNotNil(store.delayOutdatedAt(of: "b"))
        await poll(store, core) { store.groups.first?.currentDelay == .milliseconds(948) }
        XCTAssertEqual(core.asked, ["a"])
        XCTAssertNil(store.groups.first?.currentDelayOutdatedAt)
    }

    @MainActor func testAnExitMeasuredAcrossANetworkChangeStaysOutdated() async {
        let core = Core(["a": (90, Date().addingTimeInterval(-86_400))], selected: "a")
        core.waits = true
        let store = NodeStore()
        await poll(store, core) { !core.asked.isEmpty }
        store.networkChanged()
        core.gate.continuation.yield()
        for _ in 0..<100 where core.nodes["a"]?.delay != 948 { try? await Task.sleep(for: .milliseconds(5)) }
        try? await Task.sleep(for: .milliseconds(20))
        await store.refresh(api: core)
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(948))
        XCTAssertNotNil(store.delayOutdatedAt(of: "a"), "it was measured, at least in part, on the network before")
    }

    @MainActor func testManualProbeAcrossNetworkChange() async {
        let core = Core(["a": (85, Date().addingTimeInterval(-150))], selected: "a")
        core.waits = true
        let store = NodeStore()
        await store.refresh(api: core)
        let task = Task { await store.testNodes(["a"], api: core) }
        for _ in 0..<100 where core.asked.isEmpty { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertEqual(core.asked, ["a"])
        store.networkChanged()
        try? await Task.sleep(for: .milliseconds(20))
        core.gate.continuation.yield()
        await task.value
        await store.refresh(api: core)
        XCTAssertNotNil(store.delayOutdatedAt(of: "a"), "Manual result after network change still looks fresh: \(store.delay(of: "a"))")
    }

    @MainActor func testRemovedThenReaddedNode() async {
        let core = Core(["a": (85, Date().addingTimeInterval(-150))], selected: "a")
        let store = NodeStore()
        await store.refresh(api: core)
        await store.testNodes(["a"], api: core)
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(948))
        core.nodes = [:]
        core.selected = "DIRECT"
        await store.configurationEdited(serving: true, api: core)
        XCTAssertFalse(store.isListed("a"))
        core.nodes = ["a": (55, Date().addingTimeInterval(-60))]
        core.selected = "a"
        await store.configurationEdited(serving: true, api: core)
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(55), "Reusing a name should not inherit the deleted node's manual result")
    }

    @MainActor func testTheFirstSampleIsOnlyRequestedOnceWhileVisible() async {
        let core = Core(["a": (0, Date())], selected: "a")
        core.hasHistory = false
        let store = NodeStore()
        await poll(store, core, shows: false)
        XCTAssertTrue(core.asked.isEmpty)
        await poll(store, core)
        XCTAssertEqual(core.asked, ["a"])
    }

    @MainActor func testSameNameWithNewNodeIdentityDropsManualDelay() async {
        let core = Core(["a": (85, Date())], selected: "a")
        core.nodeID = 10
        let store = NodeStore()
        await store.refresh(api: core)
        await store.testNodes(["a"], api: core)
        core.nodes["a"] = (55, Date().addingTimeInterval(-60))
        await store.refresh(api: core)
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(948))
        core.nodeID = 11
        await store.refresh(api: core)
        XCTAssertEqual(store.delay(of: "a"), .milliseconds(55))
    }

    @MainActor func testChangedPathWithSameWiFiNameInvalidatesOnlyOldSamples() async {
        let core = Core(["a": (85, Date())], selected: "a")
        core.path = 1
        core.samplePath = 1
        let store = NodeStore()
        await store.refresh(api: core)
        await store.testNodes(["a"], api: core)
        core.path = 2
        await store.refresh(api: core)
        XCTAssertNotNil(store.delayOutdatedAt(of: "a"))
        core.samplePath = 2
        await store.refresh(api: core)
        XCTAssertNil(store.delayOutdatedAt(of: "a"))
    }

    func testMillisecondsAfterSwitch() throws {
        let sample = ProxyEntry.Sample(time: "2027-01-01T00:00:00.900Z", delay: 54)
        let switched = try Date("2027-01-01T00:00:00Z", strategy: .iso8601).addingTimeInterval(0.100)
        let actual = try XCTUnwrap(sample.measuredAt)
        let freshness = DelayFreshness(maxAge: 600, networkChangedAt: switched)
        XCTAssertFalse(freshness.isOutdated(actual, now: switched.addingTimeInterval(1)), "The probe completed 800ms after the switch")
    }
}
