import XCTest

/// NF2: a deleted subscription or node leaves the tiles of 节点 at once, running or off.
final class NF2Tests: XCTestCase {
    // Subscription s1 holds two nodes, s2 one; "Live" is a manual node.
    private func member(_ name: String, _ type: String = "VLESS", group: Bool = false) -> RememberedGroup.Member {
        .init(name: name, type: type, isGroup: group)
    }

    private var remembered: RememberedGroups {
        RememberedGroups(groups: [
            RememberedGroup(name: "节点选择", kind: .selector,
                            members: [member("自动选择", "自动选择", group: true), member("HK · s1"), member("JP · s1"), member("US · s2"),
                                      member("Live"), member("DIRECT", "直连")],
                            current: "JP · s1"),
            RememberedGroup(name: "自动选择", kind: .urlTest, members: [member("HK · s1"), member("JP · s1"), member("US · s2"), member("Live")],
                            current: "HK · s1"),
        ])
    }

    private func profile(subscriptions: [String]) -> RoutingProfile {
        var profile = RoutingProfile(version: 1, groups: [], ruleSets: [], systemDNSDomains: [])
        profile.subscriptions = subscriptions.map { .init(id: $0, name: $0) }
        return profile
    }

    private func state(_ id: String, _ names: String...) -> SubscriptionState {
        SubscriptionState(id: id, nodes: names.count, updatedAt: 1, nodeList: names.map { .init(name: $0, type: "vless") })
    }

    private func members(_ shown: [GroupSnapshot], _ group: String) -> [String] { shown.first { $0.name == group }?.rows.map(\.name) ?? [] }

    func testDeletedSubscriptionLeavesTheRememberedTilesAndOrderStays() throws {
        // s1 was deleted: its profile entry and state are gone, s2 and the manual node stay.
        let known = KnownNodes(manual: ["Live"], profile: profile(subscriptions: ["s2"]), states: ["s2": state("s2", "US")])
        let shown = remembered.snapshots(profile: profile(subscriptions: ["s2"]), nodes: known)
        XCTAssertEqual(members(shown, "节点选择"), ["自动选择", "US · s2", "Live", "DIRECT"], "groups, built-ins and the other nodes stay in order")
        XCTAssertEqual(members(shown, "自动选择"), ["US · s2", "Live"])
        // JP · s1 was the choice: the group shows no current member, as for any unknown choice.
        let selector = try XCTUnwrap(shown.first { $0.name == "节点选择" })
        XCTAssertNil(selector.current)
        XCTAssertTrue(selector.rows.allSatisfy { !$0.isCurrent })
    }

    func testDeletedManualNodeLeavesTheRememberedTiles() {
        let known = KnownNodes(manual: [], profile: profile(subscriptions: ["s1", "s2"]),
                               states: ["s1": state("s1", "HK", "JP"), "s2": state("s2", "US")])
        let shown = remembered.snapshots(profile: profile(subscriptions: ["s1", "s2"]), nodes: known)
        XCTAssertEqual(members(shown, "节点选择"), ["自动选择", "HK · s1", "JP · s1", "US · s2", "DIRECT"])
        XCTAssertEqual(shown.first { $0.name == "节点选择" }?.current, "JP · s1", "a kept choice stays")
    }

    func testASourceWithoutANodeListKeepsItsMembersButNothingElse() {
        // s1 is in the profile but has no node list yet (never fetched, no cache): its members cannot be judged. s2's node list does
        // not hold "US", and the manual node is gone: both are known to be gone.
        let known = KnownNodes(manual: [], profile: profile(subscriptions: ["s1", "s2"]), states: ["s2": state("s2", "Other")])
        let shown = remembered.snapshots(profile: profile(subscriptions: ["s1", "s2"]), nodes: known)
        XCTAssertEqual(members(shown, "节点选择"), ["自动选择", "HK · s1", "JP · s1", "DIRECT"])
        XCTAssertEqual(shown.first { $0.name == "节点选择" }?.current, "JP · s1")
    }

    func testNothingIsFilteredBeforeTheConfigurationIsKnown() {
        XCTAssertEqual(members(remembered.snapshots(profile: nil, nodes: nil), "自动选择"), ["HK · s1", "JP · s1", "US · s2", "Live"])
    }

    func testAGroupMemberIsKeptEvenWhenNoNodeHasItsName() {
        let known = KnownNodes(manual: [], profile: nil, states: [:])
        XCTAssertTrue(members(remembered.snapshots(profile: nil, nodes: known), "节点选择").contains("自动选择"))
    }

    @MainActor func testStoreRebuildsTheRememberedTilesWhenTheKnownNodesChange() {
        let store = NodeStore(seed: remembered)
        XCTAssertEqual(members(store.remembered, "自动选择").count, 4)
        store.setKnownNodes(KnownNodes(manual: ["Live"], profile: profile(subscriptions: ["s2"]), states: ["s2": state("s2", "US")]))
        XCTAssertEqual(members(store.remembered, "自动选择"), ["US · s2", "Live"])
        store.setKnownNodes(nil)
        XCTAssertEqual(members(store.remembered, "自动选择").count, 4, "the remembered list itself was never cut")
    }

    @MainActor func testAnEditAsksTheCoreOnceWhileItServesAndNeverWhileItDoesNot() async {
        let api = CountingController()
        let store = NodeStore()
        await store.configurationEdited(serving: false, api: api)
        XCTAssertEqual(api.calls, 0)
        await store.configurationEdited(serving: true, api: api)
        XCTAssertEqual(api.calls, 1)
        XCTAssertTrue(store.hasLoaded)
    }

    @MainActor func testTheRefreshAfterAnEditReplacesTheTiles() async {
        func response(_ names: [String]) -> ProxiesResponse {
            var proxies = ["节点选择": ProxyEntry(name: "节点选择", type: "Selector", now: names[0], all: names)]
            for name in names { proxies[name] = ProxyEntry(name: name, type: "Vless") }
            return ProxiesResponse(proxies: proxies)
        }
        let api = CountingController(response: response(["HK · s1", "US · s2"]))
        let store = NodeStore()
        await store.configurationEdited(serving: true, api: api)
        XCTAssertEqual(members(store.groups, "节点选择"), ["HK · s1", "US · s2"])
        api.response = response(["US · s2"])
        await store.configurationEdited(serving: true, api: api)
        XCTAssertEqual(members(store.groups, "节点选择"), ["US · s2"])
    }
}

private final class CountingController: ControllerAPI, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    private var stored: ProxiesResponse
    init(response: ProxiesResponse = ProxiesResponse(proxies: [:])) { stored = response }
    var calls: Int { lock.withLock { count } }
    var response: ProxiesResponse {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
    func proxies() async throws -> ProxiesResponse { lock.withLock { count += 1; return stored } }
    func select(group: String, node: String) async throws {}
    func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
    func connections() async throws -> ConnectionsResponse { .init(connections: []) }
    func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
    func updateRuleProvider(name: String) async throws {}
}
