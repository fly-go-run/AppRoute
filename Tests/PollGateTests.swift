import XCTest

/// PERF9-B: a page polls only while it is selected, the proxy runs and its window is visible.
final class PollGateTests: XCTestCase {
    func testOpensOnlyWhenSelectedConnectedAndVisible() {
        for active in [false, true] {
            for connected in [false, true] {
                for visible in [false, true] {
                    let gate = PollGate(active: active, connected: connected, windowVisible: visible)
                    XCTAssertEqual(gate.isOpen, active && connected && visible, "\(gate)")
                }
            }
        }
    }

    func testClosingTheWindowChangesTheTaskIDAndReopeningRestoresIt() {
        // `.task(id:)` cancels the running poll when the id changes and starts a fresh one (which polls at once) when it changes back.
        let open = PollGate(active: true, connected: true, windowVisible: true)
        let closed = PollGate(active: true, connected: true, windowVisible: false)
        XCTAssertNotEqual(open, closed)
        XCTAssertFalse(closed.isOpen)
        XCTAssertEqual(open, PollGate(active: true, connected: true, windowVisible: true))
    }

    func testOnlyAShownPageWithAStoppedProxyClearsWhatWasLive() {
        XCTAssertTrue(PollGate(active: true, connected: false, windowVisible: true).clearsLive)
        XCTAssertTrue(PollGate(active: true, connected: false, windowVisible: false).clearsLive)
        XCTAssertFalse(PollGate(active: false, connected: false, windowVisible: true).clearsLive, "a page off screen is left alone")
        XCTAssertFalse(PollGate(active: true, connected: true, windowVisible: false).clearsLive, "a closed window keeps its last rows")
    }
}

/// PERF9-B follow-up: a closed window does not cancel its page's task, so each poll loop asks `WindowVisibilityFlag` itself.
@MainActor
final class PollPauseTests: XCTestCase {
    private final class CountingAPI: ControllerAPI, @unchecked Sendable {
        private let lock = NSLock()
        private var proxyCalls = 0
        private var connectionCalls = 0
        var proxies: Int { lock.withLock { proxyCalls } }
        var connections: Int { lock.withLock { connectionCalls } }
        func proxies() async throws -> ProxiesResponse { lock.withLock { proxyCalls += 1 }; return ProxiesResponse(proxies: [:]) }
        func select(group: String, node: String) async throws {}
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { lock.withLock { connectionCalls += 1 }; return .init(connections: []) }
        func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
        func updateRuleProvider(name: String) async throws {}
    }

    private let tick: Duration = .milliseconds(20)

    private func settle(_ ticks: Int = 8) async { try? await Task.sleep(for: tick * ticks) }

    func testFlagStartsVisibleAndFollowsTheWindow() {
        let flag = WindowVisibilityFlag()
        XCTAssertFalse(flag.isHidden)
        flag.set(false)
        XCTAssertTrue(flag.isHidden)
        flag.set(true)
        XCTAssertFalse(flag.isHidden)
    }

    func testLivePollSendsNothingWhileHiddenAndResumesInTheSameLoop() async {
        let api = CountingAPI()
        let flag = WindowVisibilityFlag()
        let store = LiveConnectionsStore()
        let loop = Task { @MainActor in
            await store.poll(api: api, interval: tick, records: { [] }, isHidden: { flag.isHidden })
        }
        await settle()
        XCTAssertGreaterThan(api.connections, 0, "polls while the window shows")

        flag.set(false)
        await settle(2) // a round already under way may finish
        let paused = api.connections
        await settle(10)
        XCTAssertEqual(api.connections, paused, "no request while the window is hidden")

        flag.set(true)
        await settle()
        XCTAssertGreaterThan(api.connections, paused, "the same loop resumes without being restarted")
        loop.cancel()
        await loop.value
    }

    func testNodePollSendsNothingWhileHiddenAndResumesInTheSameLoop() async {
        let api = CountingAPI()
        let flag = WindowVisibilityFlag()
        let store = NodeStore()
        let loop = Task { @MainActor in
            await store.poll(api: api, interval: tick, isHidden: { flag.isHidden })
        }
        await settle()
        XCTAssertGreaterThan(api.proxies, 0)

        flag.set(false)
        await settle(2)
        let paused = api.proxies
        await settle(10)
        XCTAssertEqual(api.proxies, paused)

        flag.set(true)
        await settle()
        XCTAssertGreaterThan(api.proxies, paused)
        loop.cancel()
        await loop.value
    }

    func testPollStartedHiddenWaitsForTheWindow() async {
        let api = CountingAPI()
        let flag = WindowVisibilityFlag()
        flag.set(false)
        let store = LiveConnectionsStore()
        let loop = Task { @MainActor in
            await store.poll(api: api, interval: tick, records: { [] }, isHidden: { flag.isHidden })
        }
        await settle(10)
        XCTAssertEqual(api.connections, 0)
        flag.set(true)
        await settle()
        XCTAssertGreaterThan(api.connections, 0)
        loop.cancel()
        await loop.value
    }
}
