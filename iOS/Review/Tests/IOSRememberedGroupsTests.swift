import XCTest

/// IUI2: the groups the iPhone keeps from the last run, the choice made while off, and the exit tile they give.
@MainActor
final class IOSRememberedGroupsTests: XCTestCase {
    private var directory: URL!

    override func setUp() async throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("IUI2-" + UUID().uuidString, isDirectory: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var store: RememberedGroupsStore {
        RememberedGroupsStore(fileURL: directory.appendingPathComponent("AppRoute").appendingPathComponent("groups.json"))
    }

    private let profile: RoutingProfile = {
        var profile = RoutingProfile()
        profile.subscriptions = [RoutingProfile.Subscription(id: "sub-a", name: "极光云")]
        profile.groups = [RoutingProfile.Group(name: "Claude", type: .select, members: ["节点选择", "美国 01 · sub-a", "DIRECT"])]
        return profile
    }()

    /// 节点选择 on `now`, Claude on `claude`, 自动选择 on 香港.
    private func live(now: String = "家宽", claude: String = "节点选择") -> [GroupSnapshot] {
        let nodes = ["家宽", "香港 01 · sub-a", "美国 01 · sub-a"]
        var proxies: [String: ProxyEntry] = ["DIRECT": ProxyEntry(name: "DIRECT", type: "Direct")]
        for node in nodes { proxies[node] = ProxyEntry(name: node, type: "VLESS", history: [.init(time: "2026-12-17T00:00:00Z", delay: 80)]) }
        proxies["节点选择"] = ProxyEntry(name: "节点选择", type: "Selector", now: now, all: ["自动选择", "DIRECT"] + nodes)
        proxies["自动选择"] = ProxyEntry(name: "自动选择", type: "URLTest", now: "香港 01 · sub-a", all: nodes)
        proxies["Claude"] = ProxyEntry(name: "Claude", type: "Selector", now: claude, all: ["节点选择", "美国 01 · sub-a", "DIRECT"])
        proxies["GLOBAL"] = ProxyEntry(name: "GLOBAL", type: "Selector", now: "节点选择", all: ["节点选择", "自动选择", "Claude"])
        return ProxiesResponse(proxies: proxies).policyGroups(profile: profile)
    }

    func testRemembersWhatTheCoreListedAndReadsItBack() throws {
        let kept = IOSRememberedGroups(store: store)
        kept.remember(live: live())
        // The write is queued; a choice is written after it on the same queue, so reading back after one sees both.
        XCTAssertTrue(try kept.choose("美国 01 · sub-a", in: "Claude"))

        let read = IOSRememberedGroups(store: store)
        XCTAssertEqual(read.model, kept.model)
        let groups = read.snapshots(profile: profile, shareLinks: "vless://u@h:443#家宽")
        let select = try XCTUnwrap(groups.first { $0.name == "节点选择" })
        XCTAssertEqual(select.current, "家宽")
        XCTAssertEqual(select.rows.map(\.name), ["自动选择", "DIRECT", "家宽", "香港 01 · sub-a", "美国 01 · sub-a"])
        XCTAssertTrue(select.rows.allSatisfy { $0.delay == .unknown && !$0.isTestable })
        XCTAssertEqual(groups.first { $0.name == "Claude" }?.current, "美国 01 · sub-a")
        // An automatic group's last member is not a fact while off.
        XCTAssertNil(groups.first { $0.name == "自动选择" }?.current)
        let attributes = try FileManager.default.attributesOfItem(atPath: store.fileURL.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testChoosingHandsTheChoiceOnAndRefusesWhatIsNoChoice() throws {
        var handed: [String: String] = [:]
        let kept = IOSRememberedGroups(store: nil, seed: RememberedGroups(live: live())) { handed[$0] = $1 }
        XCTAssertTrue(try kept.choose("美国 01 · sub-a", in: "节点选择"))
        XCTAssertEqual(handed, ["节点选择": "美国 01 · sub-a"])
        XCTAssertFalse(try kept.choose("美国 01 · sub-a", in: "节点选择"), "already the choice")
        XCTAssertFalse(try kept.choose("家宽", in: "自动选择"), "an automatic group picks by itself")
        XCTAssertFalse(try kept.choose("不存在", in: "节点选择"), "not a member")
        XCTAssertEqual(handed.count, 1)

        let shown = IOSRememberedGroups(store: nil, seed: RememberedGroups(live: live()), canChoose: false)
        XCTAssertFalse(try shown.choose("美国 01 · sub-a", in: "节点选择"))
    }

    func testAChoiceThatCannotBeWrittenChangesNothing() throws {
        // A file where the directory should be: the write fails.
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try Data().write(to: directory.appendingPathComponent("AppRoute"))
        var handed = false
        let kept = IOSRememberedGroups(store: store, seed: RememberedGroups(live: live())) { _, _ in handed = true }
        XCTAssertThrowsError(try kept.choose("美国 01 · sub-a", in: "节点选择"))
        XCTAssertEqual(kept.model, RememberedGroups(live: live()))
        XCTAssertFalse(handed)
    }

    func testMembersTheConfigurationNoLongerHasAreLeftOut() throws {
        var groups = live()
        // A node of a subscription deleted since, and two manual links.
        groups[groups.firstIndex { $0.name == "节点选择" }!].rows.append(
            NodeRow(name: "旧 01 · sub-gone", type: "VLESS", delay: .unknown, isCurrent: false, isTestable: true, isGroup: false))
        let model = RememberedGroups(live: groups)
        func members(_ shareLinks: String, profile: RoutingProfile?) -> [String] {
            let known = IOSKnownNodes.make(shareLinks: shareLinks, profile: profile, remembered: model)
            return model.snapshots(profile: profile, nodes: known).first { $0.name == "节点选择" }?.rows.map(\.name) ?? []
        }
        // The manual link is still saved (by its percent-encoded name), the subscription is there: only the deleted one goes.
        XCTAssertEqual(members("vless://u@h:443#%E5%AE%B6%E5%AE%BD", profile: profile),
                       ["自动选择", "DIRECT", "家宽", "香港 01 · sub-a", "美国 01 · sub-a"])
        // No manual link left and the subscription deleted: only the built-ins stay.
        XCTAssertEqual(members("", profile: RoutingProfile()), ["自动选择", "DIRECT"])
        // A link without a name could be any node: never guess, keep them.
        XCTAssertEqual(members("vmess://eyJwcyI6IiJ9", profile: RoutingProfile()),
                       ["自动选择", "DIRECT", "家宽", "香港 01 · sub-a", "美国 01 · sub-a", "旧 01 · sub-gone"])
        // A remaining manual link with another name: 家宽 was deleted.
        XCTAssertEqual(members("anytls://p@h:443#东京", profile: profile),
                       ["自动选择", "DIRECT", "香港 01 · sub-a", "美国 01 · sub-a"])
    }

    func testExitTileWhileOff() {
        func exit(_ live: [GroupSnapshot], mode: OutboundMode = .rule, tailscaleOnly: Bool = false) -> IOSRememberedExit.Value? {
            IOSRememberedExit.value(groups: RememberedGroups(live: live).snapshots(profile: profile), mode: mode, tailscaleOnly: tailscaleOnly)
        }
        XCTAssertEqual(exit(live(now: "美国 01 · sub-a")), .init(group: "节点选择", target: "美国 01 · sub-a"))
        // A select group in 节点选择 resolves to its own choice; an automatic one stays its name.
        let viaClaude = RememberedGroups(live: live(claude: "美国 01 · sub-a"))
        var nested = viaClaude
        nested.groups[nested.groups.firstIndex { $0.name == "节点选择" }!].members.append(.init(name: "Claude", type: "Selector", isGroup: true))
        nested = nested.choosing("Claude", in: "节点选择") ?? nested
        XCTAssertEqual(IOSRememberedExit.value(groups: nested.snapshots(profile: profile), mode: .global, tailscaleOnly: false),
                       .init(group: "节点选择", target: "美国 01 · sub-a"))
        XCTAssertEqual(exit(live(now: "自动选择")), .init(group: "节点选择", target: "自动选择"))
        XCTAssertNil(exit(live(), mode: .direct))
        XCTAssertNil(exit(live(), tailscaleOnly: true))
        XCTAssertNil(IOSRememberedExit.value(groups: [], mode: .rule, tailscaleOnly: false))
    }
}
