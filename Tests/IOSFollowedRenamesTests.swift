import XCTest

/// R1, PL2-M1 on iOS: the tunnel records the renamed nodes the core follows (`nodeRenames`), the app saves them into its
/// profile once (`IOSFollowedRenames`, `RoutingProfile.renaming`).
final class IOSFollowedRenamesTests: XCTestCase {
    private func profile() -> RoutingProfile {
        RoutingProfile(
            groups: [
                RoutingProfile.Group(name: "我的组", type: .select, members: ["HK 01 · s1", "JP 01 · s1", "DIRECT"], initial: "HK 01 · s1"),
                RoutingProfile.Group(name: "地区", type: .urlTest, filter: "HK"),
            ],
            chains: [RoutingProfile.Chain(node: "US 01 · s1", via: "HK 01 · s1")])
    }

    /// The node sources the tunnel applied and the app has, unless a test changes them.
    private static let s1 = IOSFollowedRenames.sources(links: "", ids: ["s1"], secrets: ["s1": "https://a.example/sub?token=1"])

    /// The app's side: settles into `profile`, recording each save.
    private final class App {
        var profile: RoutingProfile
        var sources = IOSFollowedRenamesTests.s1
        var saves = 0
        var failNext = false
        init(_ profile: RoutingProfile) { self.profile = profile }

        @discardableResult
        func settle(_ table: IOSFollowedRenames) -> RoutingProfile.Renamed? {
            table.settle(profile, sources: sources) { next in
                if failNext { failNext = false; return false }
                saves += 1
                profile = next
                return true
            }
        }
    }

    func testMovesTheTunnelRecordedAreSavedOnce() throws {
        let store = isolatedDefaults()
        IOSFollowedRenames(store: store).record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        let app = App(profile())
        let table = IOSFollowedRenames(store: store)
        let moved = try XCTUnwrap(app.settle(table))
        XCTAssertEqual(moved.count, 3)
        XCTAssertEqual(moved.nodes, ["HK 01 · s1": "香港 01 · s1"])
        XCTAssertEqual(app.saves, 1)
        XCTAssertEqual(app.profile.groups[0].members, ["香港 01 · s1", "JP 01 · s1", "DIRECT"])
        XCTAssertEqual(app.profile.groups[0].initial, "香港 01 · s1")
        XCTAssertEqual(app.profile.chains, [RoutingProfile.Chain(node: "US 01 · s1", via: "香港 01 · s1")])
        XCTAssertEqual(table.moves, [:], "applied moves leave the table")
        // Next foreground: nothing to do, nothing saved.
        XCTAssertNil(app.settle(table))
        XCTAssertEqual(app.saves, 1)
        // The tunnel records the same moves again (the core keeps following the old name while it runs): the saved
        // profile no longer has it, so nothing is saved and the table is emptied.
        table.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        XCTAssertNil(app.settle(table))
        XCTAssertEqual(app.saves, 1)
        XCTAssertEqual(table.moves, [:])
    }

    /// A→B then B→C. The core composes them (`nodeRenames` answers A→C and B→C), whether the app saved the first move
    /// before the second update or was not opened in between.
    func testStackedRenamesEndAtTheLastName() throws {
        let store = isolatedDefaults()
        let tunnel = IOSFollowedRenames(store: store)
        // Opened between the two updates.
        let between = App(profile())
        tunnel.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        between.settle(tunnel)
        tunnel.record(["HK 01 · s1": "香港 01A · s1", "香港 01 · s1": "香港 01A · s1"], sources: Self.s1)
        between.settle(tunnel)
        // Not opened until after both: the second answer replaced the first.
        let late = App(profile())
        tunnel.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        tunnel.record(["HK 01 · s1": "香港 01A · s1", "香港 01 · s1": "香港 01A · s1"], sources: Self.s1)
        late.settle(tunnel)
        for app in [between, late] {
            XCTAssertEqual(app.profile.groups[0].members, ["香港 01A · s1", "JP 01 · s1", "DIRECT"])
            XCTAssertEqual(app.profile.groups[0].initial, "香港 01A · s1")
            XCTAssertEqual(app.profile.chains, [RoutingProfile.Chain(node: "US 01 · s1", via: "香港 01A · s1")])
        }
        XCTAssertEqual(between.saves, 2)
        XCTAssertEqual(late.saves, 1)
        XCTAssertEqual(tunnel.moves, [:])
    }

    /// The app moves the references of its current profile: what the owner changed after the tunnel recorded stays.
    func testAProfileEditedMeanwhileIsNotClobbered() throws {
        let store = isolatedDefaults()
        IOSFollowedRenames(store: store).record(["HK 01 · s1": "香港 01 · s1", "SG 01 · s1": "新加坡 01 · s1"], sources: Self.s1)
        var edited = profile()
        edited.groups[0].members = ["SG 01 · s1", "HK 01 · s1", "DIRECT"]   // reordered, JP removed, SG added
        edited.groups[0].initial = "DIRECT"                                  // chose another initial member
        edited.groups.append(RoutingProfile.Group(name: "新组", type: .select, members: ["JP 01 · s1"]))
        edited.chains = []                                                   // removed the chain
        edited.mixedPort = 7890
        let app = App(edited)
        let moved = try XCTUnwrap(app.settle(IOSFollowedRenames(store: store)))
        var expected = edited
        expected.groups[0].members = ["新加坡 01 · s1", "香港 01 · s1", "DIRECT"]
        XCTAssertEqual(app.profile, expected)
        XCTAssertEqual(moved.count, 2)
    }

    func testNothingHappensWithoutMoves() {
        let store = isolatedDefaults()
        let table = IOSFollowedRenames(store: store)
        let app = App(profile())
        XCTAssertNil(app.settle(table))
        // The core follows nothing: an empty answer, or only no-op entries, record nothing.
        table.record([:], sources: Self.s1)
        table.record(["HK 01 · s1": "HK 01 · s1", "": "x"], sources: Self.s1)
        XCTAssertNil(store.object(forKey: "rust.nodeRenames.v2"))
        XCTAssertNil(app.settle(table))
        // Moves of names the profile does not have: nothing saved, the table is emptied.
        table.record(["KR 01 · s1": "韩国 01 · s1"], sources: Self.s1)
        XCTAssertNil(app.settle(table))
        XCTAssertEqual(app.saves, 0)
        XCTAssertEqual(app.profile, profile())
        XCTAssertEqual(table.moves, [:])
        // No profile yet: the table stays for when there is one.
        table.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        XCTAssertNil(table.settle(nil, sources: Self.s1) { _ in XCTFail("nothing to save"); return true })
        XCTAssertEqual(table.moves, ["HK 01 · s1": "香港 01 · s1"])
    }

    func testAFailedSaveKeepsTheMovesAndAnAnswerRecordedDuringTheSaveStays() throws {
        let store = isolatedDefaults()
        let table = IOSFollowedRenames(store: store)
        table.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
        let app = App(profile())
        app.failNext = true
        XCTAssertNil(app.settle(table))
        XCTAssertEqual(app.profile, profile())
        XCTAssertEqual(table.moves, ["HK 01 · s1": "香港 01 · s1"], "kept for the next try")
        // The tunnel answers again while the app saves: the newer answer stays for the next settle.
        _ = table.settle(app.profile, sources: Self.s1) { next in
            table.record(["HK 01 · s1": "香港 01A · s1"], sources: Self.s1)
            app.profile = next
            return true
        }
        XCTAssertEqual(table.moves, ["HK 01 · s1": "香港 01A · s1"])
        XCTAssertNil(app.settle(table), "the profile already names 香港 01 · s1, which the newer answer does not move")
        XCTAssertEqual(table.moves, [:])
    }

    /// Codex P2 on e01dbcb4: the tunnel answered "HK 01 · s1 → 香港 01 · s1" for one config, then (tunnel off) the owner
    /// imports a config that reuses source id s1 and still has a node HK 01 · s1. The answer is about other nodes: it is
    /// dropped unapplied, and the profile (and so iCloud) keeps naming HK 01 · s1.
    func testAnAnswerForOtherNodeSourcesIsDroppedUnapplied() {
        let store = isolatedDefaults()
        let tunnel = IOSFollowedRenames(store: store)
        let changes = [
            "s1 given another URL": IOSFollowedRenames.sources(links: "", ids: ["s1"], secrets: ["s1": "https://b.example/sub"]),
            "a subscription added": IOSFollowedRenames.sources(links: "", ids: ["s1", "s2"],
                                                               secrets: ["s1": "https://a.example/sub?token=1", "s2": "https://c.example"]),
            "manual nodes changed": IOSFollowedRenames.sources(links: "vless://x", ids: ["s1"], secrets: ["s1": "https://a.example/sub?token=1"]),
        ]
        for (change, sources) in changes {
            XCTAssertNotEqual(sources, Self.s1, change)
            tunnel.record(["HK 01 · s1": "香港 01 · s1"], sources: Self.s1)
            let app = App(profile())
            app.sources = sources
            XCTAssertNil(app.settle(tunnel), change)
            XCTAssertEqual(app.saves, 0, change)
            XCTAssertEqual(app.profile, profile(), change)
            XCTAssertNil(tunnel.answer, "\(change): a stale answer is removed")
        }
        // The tunnel applies the new config and answers for it; that answer is the one saved.
        let app = App(profile())
        app.sources = changes["s1 given another URL"]!
        tunnel.record(["HK 01 · s1": "香港 01 · s1"], sources: app.sources)
        XCTAssertEqual(app.settle(tunnel)?.count, 3)
        XCTAssertEqual(app.profile.groups[0].initial, "香港 01 · s1")
        // e01dbcb4's table carries no sources: never applied, removed.
        store.set(["HK 01 · s1": "香港 01 · s1"], forKey: "rust.nodeRenames.v1")
        let unsourced = App(profile())
        XCTAssertNil(unsourced.settle(tunnel))
        XCTAssertEqual(unsourced.saves, 0)
        XCTAssertNil(store.object(forKey: "rust.nodeRenames.v1"))
    }

    /// The normal case end to end: the tunnel's sources (from the profile JSON and merged secrets it is given) equal the app's
    /// (from its projected profile's ids), also after edits that do not touch the node sources.
    func testTheTunnelAndTheAppAgreeOnTheSources() throws {
        var routing = profile()
        routing.subscriptions = [RoutingProfile.Subscription(id: "s1", name: "机场"), RoutingProfile.Subscription(id: "s2", name: "备用")]
        routing.localSources = [RoutingProfile.LocalSource(id: "l1", name: "clash.yaml")]
        let urls = ["s1": "https://a.example/sub?token=1", "s2": "https://b.example/sub", "httpModulePayload": "{}"]
        let files = ["l1": "proxies: []"]
        let links = "vless://manual"
        let appSources = IOSFollowedRenames.sources(links: links, ids: ["s1", "s2", "l1"], secrets: urls.merging(files) { _, new in new })
        let tunnelSources = IOSFollowedRenames.sources(links: links, profile: RoutingProfileCoding.encode(routing),
                                                       secrets: files.merging(urls) { old, _ in old })
        XCTAssertEqual(tunnelSources, appSources)
        XCTAssertFalse(appSources.contains("token"), "a digest, not the URLs")
        var edited = routing
        edited.groups[0].members.append("DIRECT")
        edited.subscriptions[0].interval = RoutingProfile.Subscription.manualInterval
        XCTAssertEqual(IOSFollowedRenames.sources(links: links, profile: RoutingProfileCoding.encode(edited), secrets: urls.merging(files) { a, _ in a }),
                       appSources)
        XCTAssertEqual(IOSFollowedRenames.sources(links: "", profile: "", secrets: [:]), IOSFollowedRenames.sources(links: "", ids: [], secrets: urls))

        let store = isolatedDefaults()
        IOSFollowedRenames(store: store).record(["HK 01 · s1": "香港 01 · s1"], sources: tunnelSources)
        let app = App(edited)
        app.sources = appSources
        let moved = try XCTUnwrap(app.settle(IOSFollowedRenames(store: store)))
        XCTAssertEqual(moved.nodes, ["HK 01 · s1": "香港 01 · s1"])
        XCTAssertEqual(app.saves, 1)
        XCTAssertNil(IOSFollowedRenames(store: store).answer)
    }

    /// `RoutingProfile.renaming` is the core's `applyRenames` (rust-core/tests/conformance/renames.json) with the moves
    /// filtered as the core filters them (only a move from a name no node has to one that exists), which `nodeRenames`
    /// answers already are.
    func testRenamingMatchesTheCoresApplyRenames() throws {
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
            let existing = Set(c.existing)
            let renamed = c.profile.renaming(c.moves.filter { !existing.contains($0.key) && existing.contains($0.value) })
            XCTAssertEqual(renamed.count, c.count, c.name)
            XCTAssertEqual(renamed.count == 0 ? c.profile : renamed.profile, c.result, c.name)
        }
    }
}
