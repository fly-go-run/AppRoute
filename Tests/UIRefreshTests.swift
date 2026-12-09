import XCTest
import Combine

final class UIRefreshTests: XCTestCase {
    @MainActor func testHiddenPageKeepsSnapshotAndCatchesUpOnReturn() {
        let source = FlowStore(reader: nil, fixture: nil)
        let page = FlowStore(reader: nil, fixture: nil)
        var index = FlowIndex()
        index.apply(SampleFlows.batch())
        source.apply(.init(recent: index.recent, apps: index.apps, updates: index.updates))
        page.follow(source, active: true)
        XCTAssertEqual(page.recent.map(\.id), source.recent.map(\.id))
        page.follow(source, active: false)
        let retained = page.recent.map(\.id)
        var publishes = 0
        let observer = page.objectWillChange.sink { publishes += 1 }
        source.apply(.init(recent: [], apps: [], updates: [:]))
        XCTAssertEqual(page.recent.map(\.id), retained)
        XCTAssertEqual(publishes, 0, "hidden pages must not invalidate on source updates")
        page.follow(source, active: true)
        XCTAssertTrue(page.recent.isEmpty)
        XCTAssertTrue(page.apps.isEmpty)
        XCTAssertTrue(page.updates.isEmpty)
        source.apply(.init(recent: index.recent, apps: index.apps, updates: index.updates))
        XCTAssertEqual(page.recent.map(\.id), index.recent.map(\.id))
        // Update-only batches must preserve membership while replacing outcomes.
        source.apply(.init(recent: nil, apps: nil, updates: [:]))
        XCTAssertEqual(page.recent.map(\.id), index.recent.map(\.id))
        XCTAssertTrue(page.updates.isEmpty)
        withExtendedLifetime(observer) {}
    }

    @MainActor func testInitiallyHiddenPageIsSeededButDoesNotFollow() {
        let source = FlowStore(reader: nil, fixture: "sample")
        let page = FlowStore(reader: nil, fixture: nil)
        page.follow(source, active: false)
        XCTAssertFalse(page.recent.isEmpty, "warm up the actual page, not an empty placeholder")
        source.apply(.init(recent: [], apps: [], updates: [:]))
        XCTAssertFalse(page.recent.isEmpty)
        page.follow(source, active: true)
        XCTAssertTrue(page.recent.isEmpty)
    }

    @MainActor func testBurstOfDelayResultsPublishesTogetherAndFlushesAtCompletion() async {
        let store = NodeStore()
        let api = DelayFixture()
        await store.refresh(api: api)
        var publications = 0
        let observer = store.$groups.dropFirst().sink { _ in publications += 1 }
        await store.testMembers(of: "Selector", api: api)
        XCTAssertFalse(store.isTesting)
        XCTAssertEqual(store.groups.first?.rows.count, 64)
        XCTAssertTrue(store.groups[0].rows.allSatisfy { $0.delay == .milliseconds(42) })
        XCTAssertLessThan(publications, 10, "64 immediate results should not publish 64 rebuilds")
        let completedPublications = publications
        try? await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(publications, completedPublications, "no delayed publication after the final flush")
        withExtendedLifetime(observer) {}
    }
}

private struct DelayFixture: ControllerAPI {
    func proxies() async throws -> ProxiesResponse {
        let names = (0..<64).map { "Node \($0)" }
        var entries = Dictionary(uniqueKeysWithValues: names.map { ($0, ProxyEntry(name: $0, type: "Vless")) })
        entries["Selector"] = ProxyEntry(name: "Selector", type: "Selector", now: names[0], all: names)
        return ProxiesResponse(proxies: entries)
    }
    func select(group: String, node: String) async throws {}
    func delay(of node: String) async throws -> DelayResult { .milliseconds(42) }
    func connections() async throws -> ConnectionsResponse { .init(connections: []) }
    func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
    func updateRuleProvider(name: String) async throws {}
}
