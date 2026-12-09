import XCTest

/// UX10: the groups of 节点与策略组 while AppRoute is off, and the choices made there.
final class RememberedGroupsTests: XCTestCase {
    private func response() -> ProxiesResponse {
        func node(_ name: String, _ type: String = "Vless", delay: Int = 80) -> ProxyEntry {
            ProxyEntry(name: name, type: type, history: [.init(time: "2026-10-07T10:00:00Z", delay: delay)])
        }
        return ProxiesResponse(proxies: [
            "GLOBAL": ProxyEntry(name: "GLOBAL", type: "Selector", now: "节点选择", all: ["节点选择", "自动选择", "国外 AI", "香港"]),
            "节点选择": ProxyEntry(name: "节点选择", type: "Selector", now: "自动选择", all: ["自动选择", "HK 1", "JP 1", "DIRECT"]),
            "自动选择": ProxyEntry(name: "自动选择", type: "URLTest", now: "HK 1", all: ["HK 1", "JP 1"]),
            "国外 AI": ProxyEntry(name: "国外 AI", type: "Selector", now: "JP 1", all: ["HK 1", "JP 1", "节点选择"]),
            "香港": ProxyEntry(name: "香港", type: "URLTest", now: "HK 1", all: ["HK 1"]),
            "HK 1": node("HK 1"), "JP 1": node("JP 1", "Hysteria2", delay: 0), "DIRECT": ProxyEntry(name: "DIRECT", type: "Direct"),
        ])
    }

    private func profile(_ names: String...) -> RoutingProfile {
        RoutingProfile(version: 1, groups: names.map { .init(name: $0, type: .select) }, ruleSets: [], systemDNSDomains: [])
    }

    private var live: [GroupSnapshot] { response().policyGroups() }

    func testRemembersNamesMembersAndTheCurrentOneButNoDelay() {
        let remembered = RememberedGroups(live: live)
        let selector = remembered.groups.first { $0.name == "节点选择" }
        XCTAssertEqual(selector?.members.map(\.name), ["自动选择", "HK 1", "JP 1", "DIRECT"])
        XCTAssertEqual(selector?.current, "自动选择")
        let shown = remembered.snapshots(profile: profile("国外 AI", "香港"))
        XCTAssertTrue(shown.flatMap(\.rows).allSatisfy { $0.delay == .unknown && !$0.isTestable }, "nothing to test or measure while off")
        XCTAssertTrue(shown.allSatisfy { $0.currentDelay == .unknown && $0.listFailure == nil })
        // 节点选择 points at 自动选择: the list says that group, not a node the automatic group picked last time.
        XCTAssertEqual(shown.first { $0.name == "节点选择" }?.listText, "自动选择")
        XCTAssertEqual(shown.first { $0.name == "国外 AI" }?.listText, "JP 1", "a select group keeps its remembered choice")
    }

    func testAutomaticGroupsShowNoCurrentMemberWhileOff() throws {
        let shown = RememberedGroups(live: live).snapshots(profile: profile("国外 AI", "香港"))
        for name in ["自动选择", "香港"] {
            let group = try XCTUnwrap(shown.first { $0.name == name })
            XCTAssertTrue(group.currentIsUnknown, name)
            XCTAssertNil(group.current, name)
            XCTAssertTrue(group.rows.allSatisfy { !$0.isCurrent }, "no checkmark in \(name)")
        }
        XCTAssertFalse(try XCTUnwrap(shown.first { $0.name == "节点选择" }).currentIsUnknown)
        XCTAssertFalse(try XCTUnwrap(shown.first { $0.name == "节点选择" }).rows.filter(\.isCurrent).isEmpty)
        // Memory still holds what they used, so a live listing is not needed to keep the file whole.
        XCTAssertEqual(RememberedGroups(live: live).groups.first { $0.name == "自动选择" }?.current, "HK 1")
    }

    func testGroupsAreFilteredByTheCurrentProfile() {
        let remembered = RememberedGroups(live: live)
        // 香港 was removed from the profile while AppRoute was off; the built-in two always exist.
        XCTAssertEqual(remembered.snapshots(profile: profile("国外 AI")).map(\.name), ["节点选择", "自动选择", "国外 AI"])
        XCTAssertEqual(remembered.snapshots(profile: nil).map(\.name), ["节点选择", "自动选择"])
        // A profile group that never ran has nothing remembered, so it does not appear.
        XCTAssertEqual(remembered.snapshots(profile: profile("国外 AI", "新分组")).map(\.name), ["节点选择", "自动选择", "国外 AI"])
    }

    func testOnlyListedGroupsWithMembersAreRemembered() {
        var empty = live[0]
        empty.availability = .empty
        empty.rows = []
        XCTAssertTrue(RememberedGroups(live: [empty]).groups.isEmpty)
    }

    func testChoosingMovesTheCurrentMemberAndTheNodeOfGroupsPointingAtIt() throws {
        let remembered = RememberedGroups(live: live)
        let chosen = try XCTUnwrap(remembered.choosing("JP 1", in: "节点选择"))
        let shown = chosen.snapshots(profile: profile("国外 AI"))
        let selector = try XCTUnwrap(shown.first { $0.name == "节点选择" })
        XCTAssertEqual(selector.current, "JP 1")
        XCTAssertEqual(selector.rows.filter(\.isCurrent).map(\.name), ["JP 1"])
        XCTAssertEqual(selector.listText, "JP 1", "a node chosen in the select group is the row's text")
        // 国外 AI lists 节点选择 as a member: choose that, and it follows.
        let nested = try XCTUnwrap(chosen.choosing("节点选择", in: "国外 AI"))
        XCTAssertEqual(nested.snapshots(profile: profile("国外 AI")).first { $0.name == "国外 AI" }?.listText, "JP 1")
    }

    func testChoosingRefusesWhatIsNotAChoice() {
        let remembered = RememberedGroups(live: live)
        XCTAssertNil(remembered.choosing("JP 1", in: "自动选择"), "an automatic group chooses by itself")
        XCTAssertNil(remembered.choosing("Gone", in: "节点选择"), "not a member")
        XCTAssertNil(remembered.choosing("自动选择", in: "节点选择"), "already the choice")
        XCTAssertNil(remembered.choosing("HK 1", in: "没有这个组"))
    }

    func testStoreRoundTripsAndATornFileIsNothing() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("remembered-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = RememberedGroupsStore(fileURL: directory.appendingPathComponent("groups.json"))
        XCTAssertTrue(store.load().groups.isEmpty, "a fresh install remembers nothing")
        let remembered = RememberedGroups(live: live)
        store.save(remembered)
        XCTAssertEqual(store.load(), remembered)
        try Data("{".utf8).write(to: store.fileURL)
        XCTAssertTrue(store.load().groups.isEmpty)
    }

    // MARK: NodeStore

    @MainActor func testStoreWritesOnlyWhenTheGroupsChanged() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("remembered-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = RememberedGroupsStore(fileURL: directory.appendingPathComponent("groups.json"))
        let store = NodeStore(memory: file)
        let api = StubController(response: response())
        store.setProfile(profile("国外 AI", "香港"))
        await store.refresh(api: api)
        try await waitForFile(file.fileURL)
        XCTAssertEqual(store.remembered.map(\.name), ["节点选择", "自动选择", "国外 AI", "香港"])
        try FileManager.default.removeItem(at: file.fileURL)
        await store.refresh(api: api) // the same answer on the next tick (a delay test changes no group)
        await store.testMembers(of: "节点选择", api: api)
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.fileURL.path), "an unchanged list is not written again")
        // A new run brings the remembered groups back without asking the core.
        XCTAssertEqual(NodeStore(memory: file).remembered.count, 0, "nothing on disk now, as removed")
        file.save(RememberedGroups(live: live))
        XCTAssertEqual(NodeStore(memory: file).remembered.map(\.name), ["节点选择", "自动选择"])
    }

    @MainActor func testChoiceWhileOffIsKeptWithTheGroupsAndFollowsTheProfile() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("remembered-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = RememberedGroupsStore(fileURL: directory.appendingPathComponent("groups.json"))
        let store = NodeStore(memory: file, seed: RememberedGroups(live: live))
        store.setProfile(profile("国外 AI"))
        XCTAssertTrue(store.chooseRemembered("JP 1", in: "节点选择"))
        XCTAssertEqual(store.remembered.first { $0.name == "节点选择" }?.current, "JP 1", "the row changes at once")
        XCTAssertFalse(store.chooseRemembered("JP 1", in: "节点选择"), "nothing to hand to the next start twice")
        XCTAssertFalse(store.chooseRemembered("JP 1", in: "自动选择"))
        try await waitForFile(file.fileURL)
        XCTAssertEqual(NodeStore(memory: file).remembered.first { $0.name == "节点选择" }?.current, "JP 1", "kept for the next launch")
        // The profile loses a group while off: it goes from the list.
        store.setProfile(profile())
        XCTAssertEqual(store.remembered.map(\.name), ["节点选择", "自动选择"])
    }

    @MainActor private func waitForFile(_ url: URL) async throws {
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: url.path) { try await Task.sleep(for: .milliseconds(40)) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
    }

    // MARK: Configuration

    func testPendingSelectionsTravelInTheProviderConfigurationAndOnlyWhenThereAreSome() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        XCTAssertNil(configuration.providerConfiguration[CoreConfigurationKey.pendingSelections])
        configuration.pendingSelections = ["节点选择": "JP 1"]
        let stored = configuration.providerConfiguration
        XCTAssertEqual(stored[CoreConfigurationKey.pendingSelections] as? [String: String], ["节点选择": "JP 1"])
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: stored).pendingSelections, ["节点选择": "JP 1"])
        configuration.pendingSelections = [:]
        XCTAssertNil(configuration.providerConfiguration[CoreConfigurationKey.pendingSelections], "dropped once the core serves")
    }

    func testTheExtensionReadsThemForTheStartButARestartInsideTheRunDoesNot() throws {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.shareLinks = "vless://x"
        configuration.pendingSelections = ["节点选择": "JP 1", "国外 AI": "HK 1"]
        let settings = try CoreStartSettings(providerConfiguration: configuration.providerConfiguration)
        XCTAssertEqual(settings.pendingSelections, ["节点选择": "JP 1", "国外 AI": "HK 1"])
        XCTAssertEqual(settings.pendingSelectionsJSON, #"{"国外 AI":"HK 1","节点选择":"JP 1"}"#)
        let empty = try CoreStartSettings(providerConfiguration: ProxyConfiguration(providerConfiguration: ["shareLinks": "vless://x", "controllerSecret": "s"]).providerConfiguration)
        XCTAssertEqual(empty.pendingSelectionsJSON, "")
        // A core restart (retry) would put a stale choice over a later one made while running.
        let retry = CoreRetryRequest(shareLinks: "l", rules: "r", appPolicies: []).restartConfiguration(base: configuration.providerConfiguration, currentSecretURLs: nil)
        XCTAssertNil(retry[CoreConfigurationKey.pendingSelections])
    }
}

private struct StubController: ControllerAPI {
    var response: ProxiesResponse
    func proxies() async throws -> ProxiesResponse { response }
    func select(group: String, node: String) async throws {}
    func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
    func connections() async throws -> ConnectionsResponse { .init(connections: []) }
    func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
    func updateRuleProvider(name: String) async throws {}
}
