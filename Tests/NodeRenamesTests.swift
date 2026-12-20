import XCTest

/// R1: the references the app owns follow a renamed subscription node.
final class NodeRenamesTests: XCTestCase {
    private func state(_ id: String, _ renames: [(String, String)]) -> SubscriptionState {
        SubscriptionState(id: id, nodes: 3, renames: renames.map { SubscriptionState.Rename(from: $0.0, to: $0.1) })
    }

    private func policy(_ id: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
    }

    private func configuration() -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.policies = [
            policy("com.a", .proxy(target: "HK 01 · s1")),
            policy("com.b", .proxy(target: "HK 01 · s1"), strict: true),
            policy("com.c", .proxy(target: "JP 01 · s1")),
            policy("com.d", .direct),
        ]
        config.profile = RoutingProfile(
            groups: [
                RoutingProfile.Group(name: "我的组", type: .select, members: ["HK 01 · s1", "JP 01 · s1", "香港 01 · s1", "DIRECT"], initial: "HK 01 · s1"),
                RoutingProfile.Group(name: "地区", type: .urlTest, filter: "HK"),
            ],
            chains: [RoutingProfile.Chain(node: "US 01 · s1", via: "HK 01 · s1"), RoutingProfile.Chain(node: "HK 01 · s1", via: CoreDefaults.autoGroup)])
        return config
    }

    func testMovesAreTheInternalNamesOfEverySubscription() {
        let moves = NodeRenames.moves(from: ["s1": state("s1", [("HK 01", "香港 01")]), "s2": state("s2", [("A", "B")]), "s3": SubscriptionState(id: "s3", nodes: 0)])
        XCTAssertEqual(moves, ["HK 01 · s1": "香港 01 · s1", "A · s2": "B · s2"])
    }

    func testEveryReferenceTheAppOwnsMoves() throws {
        let existing: Set<String> = ["香港 01 · s1", "JP 01 · s1", "US 01 · s1"]
        let result = try XCTUnwrap(NodeRenames.applying(["HK 01 · s1": "香港 01 · s1"], to: configuration(), existing: existing))
        let config = result.configuration
        XCTAssertEqual(config.policies.map(\.action), [.proxy(target: "香港 01 · s1"), .proxy(target: "香港 01 · s1"), .proxy(target: "JP 01 · s1"), .direct])
        XCTAssertEqual(config.policies.map(\.strict), [false, true, false, false], "strictness stays")
        let groups = try XCTUnwrap(config.profile?.groups)
        XCTAssertEqual(groups[0].members, ["香港 01 · s1", "JP 01 · s1", "DIRECT"], "the successor is listed once")
        XCTAssertEqual(groups[0].initial, "香港 01 · s1")
        XCTAssertEqual(config.profile?.chains, [RoutingProfile.Chain(node: "US 01 · s1", via: "香港 01 · s1"),
                                                RoutingProfile.Chain(node: "香港 01 · s1", via: CoreDefaults.autoGroup)])
        XCTAssertEqual(result.policies, 2)
        XCTAssertEqual(result.chains, 2)
        XCTAssertEqual(result.groupMembers, 2)
        // The rest of the configuration is untouched.
        XCTAssertEqual(config.rules, configuration().rules)
        XCTAssertEqual(config.shareLinks, configuration().shareLinks)
    }

    func testNothingMovesWhileTheOldNameStillIsANode() {
        // The name means that node again (it came back, or another node took it).
        let existing: Set<String> = ["HK 01 · s1", "香港 01 · s1"]
        XCTAssertNil(NodeRenames.applying(["HK 01 · s1": "香港 01 · s1"], to: configuration(), existing: existing))
    }

    func testNothingMovesToASuccessorThatIsNotThere() {
        XCTAssertNil(NodeRenames.applying(["HK 01 · s1": "香港 01 · s1"], to: configuration(), existing: ["JP 01 · s1"]))
    }

    func testNothingMovesWhenNothingPointsAtTheOldName() {
        var config = configuration()
        config.policies = [policy("com.d", .direct)]
        config.profile = RoutingProfile()
        XCTAssertNil(NodeRenames.applying(["HK 01 · s1": "香港 01 · s1"], to: config, existing: ["香港 01 · s1"]))
    }

    /// PL2-M1: the core's `applyRenames` (iOS and Android save with it) and this app's mover give the same profile; both
    /// read rust-core/tests/conformance/renames.json (the core in rust-core/tests/selections.rs).
    func testProfileMovesMatchTheCoresApplyRenames() throws {
        struct Case: Decodable {
            let name: String
            let profile: RoutingProfile
            let moves: [String: String]
            let existing: [String]
            let count: Int
            let result: RoutingProfile
        }
        struct File: Decodable { let cases: [Case] }
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("rust-core/tests/conformance/renames.json"))
        let cases = try JSONDecoder().decode(File.self, from: data).cases
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            var config = ProxyConfiguration(providerConfiguration: nil)
            config.policies = []
            config.profile = c.profile
            let result = NodeRenames.applying(c.moves, to: config, existing: Set(c.existing))
            XCTAssertEqual(result?.count ?? 0, c.count, c.name)
            XCTAssertEqual(result?.configuration.profile ?? c.profile, c.result, c.name)
        }
    }

    func testReportedRenamesSurviveTheExtensionsSanitizing() throws {
        let json = #"{"id":"s1","nodes":2,"renames":[{"from":"A","to":"B"},{"from":"","to":"X"},{"from":"\#(String(repeating: "n", count: 300))","to":"Y"}]}"#
        let decoded = try JSONDecoder().decode(SubscriptionState.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.sanitized().renames, [SubscriptionState.Rename(from: "A", to: "B")])
        let plain = try JSONDecoder().decode(SubscriptionState.self, from: Data(#"{"id":"s1","nodes":2}"#.utf8))
        XCTAssertNil(plain.renames)
        XCTAssertNil(plain.sanitized().renames)
        // Round trip through the app's cache file.
        let again = try JSONDecoder().decode(SubscriptionState.self, from: JSONEncoder().encode(decoded))
        XCTAssertEqual(again.renames?.count, 3)
    }
}

/// Review 5: renames that arrive while a save is in flight are applied when it ends; a failed save is not repeated.
@MainActor
final class RenameMoverTests: XCTestCase {
    private func policy(_ id: String, _ target: String) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: .proxy(target: target))
    }

    @MainActor private final class Harness {
        var states: [String: SubscriptionState] = [:]
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        var nodes: Set<String> = []
        var saved: [ProxyConfiguration] = []
        var failures = 0
        var gate: CheckedContinuation<Void, Never>?
        var hold = false
        lazy var mover = RenameMover(
            inputs: { [unowned self] in RenameMover.Inputs(canEdit: true, moves: NodeRenames.moves(from: states), configuration: configuration, existing: nodes) },
            save: { [unowned self] build in
                guard let config = build() else { return nil }
                saved.append(config)
                if hold { await withCheckedContinuation { gate = $0 } }
                if failures > 0 { failures -= 1; return "没有生效" }
                configuration = config
                return nil
            },
            log: { _, _ in })
    }

    private func state(_ renames: [(String, String)]) -> SubscriptionState {
        SubscriptionState(id: "s1", nodes: 3, renames: renames.map { SubscriptionState.Rename(from: $0.0, to: $0.1) })
    }

    private func settle(_ harness: Harness) async {
        for _ in 0..<50 where harness.mover.isSaving { try? await Task.sleep(for: .milliseconds(10)) }
    }

    func testPendingMoveUsesTheConfigurationAtCommitTime() async {
        let h = Harness()
        h.configuration.policies = [policy("com.a", "A · s1")]
        h.nodes = ["A2 · s1"]
        h.states = ["s1": state([("A", "A2")])]
        h.mover.run()
        // The proposal is pending on the main actor behind another edit.
        h.configuration.policies.append(policy("com.b", "stable"))
        await settle(h)
        XCTAssertEqual(h.saved.count, 1)
        XCTAssertEqual(h.configuration.policies.map(\.action), [.proxy(target: "A2 · s1"), .proxy(target: "stable")])
    }

    func testRenamesThatArriveDuringASaveAreAppliedWhenItEnds() async {
        let h = Harness()
        h.configuration.policies = [policy("com.a", "A · s1"), policy("com.b", "B · s1")]
        h.nodes = ["A2 · s1", "B2 · s1"]
        h.states = ["s1": state([("A", "A2")])]
        h.hold = true
        h.mover.run()
        for _ in 0..<200 where h.gate == nil { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNotNil(h.gate, "the first save is waiting")
        // The second batch arrives while the first save is still running: skipped for now.
        h.states = ["s1": state([("A", "A2"), ("B", "B2")])]
        h.mover.run()
        XCTAssertEqual(h.saved.count, 1)
        h.hold = false
        h.gate?.resume()
        await settle(h)
        XCTAssertEqual(h.saved.count, 2, "the second batch is picked up after the first save")
        XCTAssertEqual(h.configuration.policies.map(\.action), [.proxy(target: "A2 · s1"), .proxy(target: "B2 · s1")])
        // Nothing left to move: no further save.
        h.mover.run()
        await settle(h)
        XCTAssertEqual(h.saved.count, 2)
    }

    func testAFailedSaveIsNotRepeatedUntilOtherRenamesArrive() async {
        let h = Harness()
        h.configuration.policies = [policy("com.a", "A · s1"), policy("com.b", "B · s1")]
        h.nodes = ["A2 · s1", "B2 · s1"]
        h.states = ["s1": state([("A", "A2")])]
        h.failures = 1
        h.mover.run()
        await settle(h)
        XCTAssertEqual(h.saved.count, 1, "one try, and the re-check after it does not loop on the same moves")
        h.mover.run()
        await settle(h)
        XCTAssertEqual(h.saved.count, 1)
        // Other moves are tried (and include the first again, since it was never saved).
        h.states = ["s1": state([("A", "A2"), ("B", "B2")])]
        h.mover.run()
        await settle(h)
        XCTAssertEqual(h.saved.count, 2)
        XCTAssertEqual(h.configuration.policies.map(\.action), [.proxy(target: "A2 · s1"), .proxy(target: "B2 · s1")])
    }
}
