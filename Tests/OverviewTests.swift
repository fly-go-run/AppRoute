import XCTest

/// OV1a / OV5: the last minute's app list, the rates beside it, the events and the exit card.
final class OverviewTests: XCTestCase {
    private func app(_ key: String, name: String? = nil) -> MinuteApp {
        MinuteApp(key: key, name: name ?? key, kind: .unknown)
    }

    private let hk = MinuteExit(group: "节点选择", node: "香港 Reality")
    private let jp = MinuteExit(group: "流媒体", node: "日本 Hysteria2")

    // MARK: exits

    func testAnExitIsTheOutermostGroupAndTheFinalNode() {
        XCTAssertEqual(MinuteExit.reading(chain: ["节点选择", "自动选择", "香港 Reality"]), .exit(MinuteExit(group: "节点选择", node: "香港 Reality")))
        XCTAssertEqual(MinuteExit.reading(chain: ["家宽 VLESS"]), .exit(MinuteExit(group: nil, node: "家宽 VLESS")))
    }

    func testAFallbackWrapperIsFoldedIntoTheGroupItWraps() {
        XCTAssertEqual(MinuteExit.reading(chain: ["流媒体 · 可回退", "流媒体", "日本 Hysteria2"]), .exit(jp))
        // The fallback sent it to DIRECT: that is where it left.
        XCTAssertEqual(MinuteExit.reading(chain: ["流媒体 · 可回退", "DIRECT"]), .exit(.direct))
    }

    func testDirectIsDirectAndRejectIsBlockedAndNothingIsNothing() {
        XCTAssertEqual(MinuteExit.reading(chain: ["DIRECT"]), .exit(.direct))
        XCTAssertEqual(MinuteExit.reading(chain: ["节点选择", "DIRECT"]), .exit(.direct))
        XCTAssertEqual(MinuteExit.reading(chain: ["REJECT"]), .blocked)
        XCTAssertNil(MinuteExit.reading(chain: []))
    }

    func testExitNamesAreTheNodeAndDirect() {
        XCTAssertEqual(hk.title, "香港 Reality")
        XCTAssertEqual(hk.groupTitle, "节点选择")
        XCTAssertEqual(MinuteExit.direct.title, "直连")
        XCTAssertNil(MinuteExit.direct.groupTitle)
    }

    // MARK: groups (OV6)

    private func flow(_ key: String, _ exit: MinuteExit, _ bytes: Double, name: String? = nil) -> MinuteFlow {
        MinuteFlow(app: app(key, name: name), exit: exit, bytes: bytes)
    }

    private let us = MinuteExit(group: "国外 AI", node: "美国 Hysteria2")

    func testGroupsAreTheFinalNodeWithPolicyGroupsFoldedAway() {
        // One node reached through two policy groups is one exit; a rule straight at a node is the same node.
        let a = MinuteExit(group: "谷歌服务", node: "154-hy2")
        let b = MinuteExit(group: "国外 AI", node: "154-hy2")
        let c = MinuteExit(group: nil, node: "154-hy2")
        let groups = MinuteExitGroups(flows: [flow("x", a, 40, name: "X"), flow("y", b, 35, name: "Y"), flow("z", c, 5, name: "Z"), flow("x", .direct, 20, name: "X")])
        XCTAssertEqual(groups.groups.map(\.title), [NodeFlag.prefixed("154-hy2"), "直连"])
        XCTAssertEqual(groups.groups.map(\.bytes), [80, 20])
        XCTAssertEqual(groups.groups[0].rows.map(\.title), ["X", "Y", "Z"])
    }

    func testGroupsGoByBytesThenDirectLastThenName() {
        let busy = MinuteExitGroups(flows: [flow("a", hk, 10), flow("a", .direct, 30), flow("a", jp, 20)])
        XCTAssertEqual(busy.groups.map(\.id), [MinuteExit.direct.id, MinuteExit(group: nil, node: jp.node).id, MinuteExit(group: nil, node: hk.node).id])
        // Equal bytes: 直连 after the nodes, nodes by name.
        let tied = MinuteExitGroups(flows: [flow("a", .direct, 10), flow("a", jp, 10), flow("a", hk, 10), flow("a", us, 10)])
        XCTAssertEqual(tied.groups.map(\.title), [hk, jp, us].sorted { $0.title < $1.title }.map(\.shownTitle) + ["直连"])
        XCTAssertTrue(MinuteExitGroups(flows: []).isEmpty)
        XCTAssertTrue(MinuteExitGroups(flows: [flow("a", hk, 0)]).isEmpty)
    }

    func testAnAppIsInEveryGroupItUsedWithThatExitsBytes() throws {
        let groups = MinuteExitGroups(flows: [flow("chrome", jp, 100, name: "Chrome"), flow("chrome", .direct, 50, name: "Chrome"), flow("curl", .direct, 70, name: "curl")])
        XCTAssertEqual(groups.groups.map(\.title), ["直连", NodeFlag.prefixed("日本 Hysteria2")], "直连 carried 120, the node 100")
        let node = try XCTUnwrap(groups.groups.first { $0.id != MinuteExit.direct.id })
        let direct = try XCTUnwrap(groups.groups.first { $0.id == MinuteExit.direct.id })
        XCTAssertEqual(node.rows.map(\.title), ["Chrome"])
        XCTAssertEqual(node.rows[0].bytes, 100)
        XCTAssertEqual(direct.rows.map(\.title), ["curl", "Chrome"])
        XCTAssertEqual(direct.rows.map(\.bytes), [70, 50])
        XCTAssertEqual(direct.bytes, 120)
        XCTAssertEqual(Set(groups.groups.flatMap(\.rows).map(\.id)).count, 3, "row ids differ across groups")
    }

    func testSevenAppsOfAnExitBecomeFiveAndOther() throws {
        let flows = (1...7).map { flow("a\($0)", hk, Double(100 - $0)) } + [flow("solo", jp, 5)]
        let groups = MinuteExitGroups(flows: flows)
        let group = try XCTUnwrap(groups.groups.first { $0.id == MinuteExit(group: nil, node: hk.node).id })
        XCTAssertEqual(group.rows.map(\.title), ["a1", "a2", "a3", "a4", "a5", "其他 2 个应用"])
        XCTAssertEqual(group.rows.last?.appKeys, ["a6", "a7"])
        XCTAssertEqual(group.rows.last?.bytes, 94 + 93)
        XCTAssertNil(group.rows.last?.kind)
        XCTAssertEqual(group.rows.reduce(0) { $0 + $1.bytes }, group.bytes)
        // Another group is counted by itself: one app there is no 其他.
        XCTAssertEqual(groups.groups.last?.rows.map(\.isOther), [false])
    }

    func testOtherAppearsOnlyWithBytes() {
        XCTAssertFalse(MinuteExitGroups(flows: (1...5).map { flow("a\($0)", hk, 10) }).groups[0].rows.contains(where: \.isOther))
        XCTAssertTrue(MinuteExitGroups(flows: (1...6).map { flow("a\($0)", hk, 10) }).groups[0].rows.contains(where: \.isOther))
        let silent = (1...5).map { flow("a\($0)", hk, 10) } + [flow("a6", hk, 0)]
        XCTAssertEqual(MinuteExitGroups(flows: silent).groups[0].rows.count, 5)
    }

    func testBusiestAppFirstWithinAGroup() {
        let groups = MinuteExitGroups(flows: [flow("b", hk, 10, name: "B"), flow("a", hk, 20, name: "A"), flow("c", hk, 30, name: "C")])
        XCTAssertEqual(groups.groups[0].rows.map(\.title), ["C", "A", "B"])
    }

    func testTiesKeepThePreviousOrderOfTheGroupThenGoByName() {
        let id = MinuteExit(group: nil, node: hk.node).id
        let first = MinuteExitGroups(flows: [flow("b", hk, 10, name: "B"), flow("a", hk, 10, name: "A"), flow("c", hk, 10, name: "C")])
        XCTAssertEqual(first.groups[0].rows.map(\.title), ["A", "B", "C"], "with no history, by name")
        // Everyone ties again, and c came first last time: c stays first, b and a follow in the order they had.
        let before = MinuteExitGroups(flows: [flow("c", hk, 30, name: "C"), flow("b", hk, 20, name: "B"), flow("a", hk, 10, name: "A")])
        XCTAssertEqual(before.ranking[id], ["c", "b", "a"])
        let tied = [flow("a", hk, 10, name: "A"), flow("b", hk, 10, name: "B"), flow("c", hk, 10, name: "C")]
        XCTAssertEqual(MinuteExitGroups(flows: tied, previousRanking: before.ranking).groups[0].rows.map(\.title), ["C", "B", "A"])
        // The order is the group's own: another exit's history does not apply.
        XCTAssertEqual(MinuteExitGroups(flows: tied, previousRanking: ["other-exit": ["c", "b", "a"]]).groups[0].rows.map(\.title), ["A", "B", "C"])
        // More bytes beat the old place; a new app after the old ones.
        let moved = MinuteExitGroups(flows: [flow("a", hk, 50, name: "A"), flow("b", hk, 10, name: "B"), flow("d", hk, 10, name: "D"), flow("c", hk, 10, name: "C")],
                                     previousRanking: before.ranking)
        XCTAssertEqual(moved.groups[0].rows.map(\.title), ["A", "C", "B", "D"])
    }

    func testMoreThanFourExitsLeaveTheSmallestInOtherExits() throws {
        let nodes = (1...6).map { MinuteExit(group: "节点选择", node: "node\($0)") }
        // node1 is the busiest ... node6 the smallest; app "shared" used node5 and node6.
        var flows = nodes.enumerated().map { flow("app\($0.offset)", $0.element, Double(100 - $0.offset * 10), name: "App\($0.offset)") }
        flows.append(flow("shared", nodes[4], 7, name: "Shared"))
        flows.append(flow("shared", nodes[5], 3, name: "Shared"))
        let groups = MinuteExitGroups(flows: flows)
        XCTAssertEqual(groups.groups.count, MinuteExitGroups.maxGroups)
        XCTAssertEqual(groups.groups.map(\.id).prefix(3), nodes.prefix(3).map { MinuteExit(group: nil, node: $0.node).id }[...])
        let overflow = try XCTUnwrap(groups.groups.last)
        XCTAssertEqual(overflow.title, "其他出口")
        XCTAssertEqual(overflow.id, MinuteExitGroups.overflowID)
        // node4 (70), node5 (60 + 7), node6 (50 + 3): four apps in the group, the shared one counted once.
        XCTAssertEqual(overflow.bytes, 70 + 67 + 53)
        let shared = try XCTUnwrap(overflow.rows.first { $0.title == "Shared" })
        XCTAssertEqual(shared.bytes, 10)
        XCTAssertEqual(overflow.rows.map(\.title), ["App3", "App4", "App5", "Shared"])
        // The rows name the exits that carried them; their click is limited to those exits.
        XCTAssertEqual(shared.help, ["节点选择 → node5  \(ByteText.format(7))", "节点选择 → node6  \(ByteText.format(3))"].joined(separator: "\n"))
        XCTAssertEqual(shared.filter.exit, .routes(nodes[3...].map { MinuteExit(group: nil, node: $0.node) }))
        // Exactly four exits are not folded.
        XCTAssertFalse(MinuteExitGroups(flows: Array(flows.prefix(4))).groups.contains { $0.id == MinuteExitGroups.overflowID })
    }

    func testARowsFilterIsItsAppsAndItsExit() throws {
        let flows = [flow("chrome", jp, 100, name: "Chrome"), flow("chrome", .direct, 50, name: "Chrome")] + (1...6).map { flow("x\($0)", hk, Double(20 - $0)) }
        let groups = MinuteExitGroups(flows: flows)
        let hkGroup = try XCTUnwrap(groups.groups.first { $0.id == MinuteExit(group: nil, node: hk.node).id })
        let jpGroup = try XCTUnwrap(groups.groups.first { $0.id == MinuteExit(group: nil, node: jp.node).id })
        let directGroup = try XCTUnwrap(groups.groups.first { $0.id == MinuteExit.direct.id })
        let filter = jpGroup.rows[0].filter
        XCTAssertEqual(filter.name, "Chrome")
        XCTAssertEqual(filter.appKeys, ["chrome"])
        XCTAssertEqual(filter.exit, .route(MinuteExit(group: nil, node: jp.node)))
        XCTAssertEqual(directGroup.rows[0].filter.exit, .route(.direct))
        XCTAssertNotEqual(filter.id, directGroup.rows[0].filter.id)
        XCTAssertFalse(filter.allApps)
        let chrome = AppIdentity(record: FlowRecord(timestamp: now, proto: "tcp", signingIdentifier: "x", appBundlePath: "/Applications/Chrome.app", appBundleIdentifier: "chrome"))
        let other = AppIdentity(record: FlowRecord(timestamp: now, proto: "tcp", signingIdentifier: "y", appBundlePath: "/Applications/Other.app", appBundleIdentifier: "other"))
        XCTAssertTrue(filter.includes(chrome, policies: []))
        XCTAssertFalse(filter.includes(other, policies: []))
        XCTAssertTrue(AppFilter.blocked.includes(other, policies: []))
        // 其他: its merged apps and that group's exit.
        let rest = try XCTUnwrap(hkGroup.rows.last?.filter)
        XCTAssertEqual(rest.name, "其他 1 个应用")
        XCTAssertEqual(rest.appKeys, ["x6"])
        XCTAssertEqual(rest.exit, .route(MinuteExit(group: nil, node: hk.node)))
    }

    func testARowsTooltipNamesThePolicyGroupsOnlyWhenTheyAddSomething() {
        let a = MinuteExit(group: "谷歌服务", node: "154-hy2")
        let b = MinuteExit(group: "国外 AI", node: "154-hy2")
        let groups = MinuteExitGroups(flows: [flow("x", a, 40_000, name: "Chrome"), flow("x", b, 35_000, name: "Chrome"),
                                              flow("y", MinuteExit(group: "节点选择", node: "154-hy2"), 5, name: "Y"),
                                              flow("z", MinuteExit(group: nil, node: "154-hy2"), 4, name: "Z"),
                                              flow("w", MinuteExit(group: "谷歌服务", node: "154-hy2"), 3, name: "W"), flow("d", .direct, 1, name: "D")])
        let rows = groups.groups[0].rows
        let flag = NodeFlag.prefixed("154-hy2")
        XCTAssertEqual(rows[0].help, ["谷歌服务 → \(flag)  \(ByteText.format(40_000))", "国外 AI → \(flag)  \(ByteText.format(35_000))"].joined(separator: "\n"))
        XCTAssertNil(rows[1].help, "only 节点选择: nothing to add")
        XCTAssertNil(rows[2].help, "straight at the node")
        XCTAssertEqual(rows[3].help, "谷歌服务 → \(flag)  \(ByteText.format(3))")
        XCTAssertNil(groups.groups[1].rows[0].help)
    }

    func testARowReadsNameExitAndBytesForVoiceOver() {
        let groups = MinuteExitGroups(flows: [flow("a", MinuteExit(group: "节点选择", node: "hk-vless-reality"), 82_400_000, name: "Google Chrome")]
                                      + (1...5).map { flow("o\($0)", MinuteExit(group: "节点选择", node: "hk-vless-reality"), 1) })
        XCTAssertEqual(groups.groups[0].rows[0].accessibilityLabel, "Google Chrome，hk-vless-reality，82.4 MB")
        XCTAssertEqual(groups.groups[0].rows.last?.accessibilityLabel, "其他 1 个应用，hk-vless-reality，\(ByteText.format(1))")
    }

    // MARK: rates

    private func connection(_ id: String, up: Int64 = 0, down: Int64, start: Date? = nil) -> TrafficTracker.Connection {
        .init(id: id, upload: up, download: down, start: start)
    }

    func testTheFirstPollIsOnlyABaseline() {
        var tracker = TrafficTracker()
        let out = tracker.ingest(connections: [connection("a", down: 1_000_000)], totals: nil, at: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(out.isWarming)
        XCTAssertEqual(out.down, 0)
    }

    func testRatesAreByteDifferencesOverTime() {
        var tracker = TrafficTracker()
        _ = tracker.ingest(connections: [connection("a", up: 0, down: 1000)], totals: nil, at: Date(timeIntervalSince1970: 0))
        let out = tracker.ingest(connections: [connection("a", up: 500, down: 3500)], totals: nil, at: Date(timeIntervalSince1970: 1))
        XCTAssertFalse(out.isWarming)
        XCTAssertEqual(out.up, 500, accuracy: 0.001)
        XCTAssertEqual(out.down, 2500, accuracy: 0.001)
    }

    func testAConnectionAlreadyOldWhenFirstSeenOnlySetsABaseline() {
        var tracker = TrafficTracker()
        let t0 = Date(timeIntervalSince1970: 100)
        _ = tracker.ingest(connections: [], totals: nil, at: t0)
        let out = tracker.ingest(connections: [connection("old", down: 9_000_000_000, start: t0.addingTimeInterval(-3600)),
                                               connection("fresh", down: 800, start: t0.addingTimeInterval(0.4))],
                                 totals: nil, at: t0.addingTimeInterval(1))
        // The old one would be a spike of its whole history; the new one counts from its start.
        XCTAssertEqual(out.down, 800, accuracy: 0.001)
    }

    func testTheNetworkCardKeepsItsTwoSecondRate() {
        var tracker = TrafficTracker()
        _ = tracker.ingest(connections: [connection("a", down: 0)], totals: nil, at: Date(timeIntervalSince1970: 0))
        var out: TrafficTracker.Output?
        for second in 1...12 {
            // 1000 B/s for 8 s, then 9000 B/s: the last three polls are all fast.
            let total: Int64 = second <= 8 ? Int64(second) * 1000 : 8_000 + Int64(second - 8) * 9_000
            out = tracker.ingest(connections: [connection("a", down: total)], totals: nil, at: Date(timeIntervalSince1970: Double(second)))
        }
        XCTAssertEqual(out?.down ?? 0, 9_000, accuracy: 0.001)
    }

    func testClosedConnectionsStopCountingAndCannotGoNegative() {
        var tracker = TrafficTracker()
        _ = tracker.ingest(connections: [connection("a", down: 5000)], totals: nil, at: Date(timeIntervalSince1970: 0))
        // The connection is gone (closed) and a counter that went down would not make a negative rate.
        let out = tracker.ingest(connections: [connection("b", down: 0, start: Date(timeIntervalSince1970: -100))], totals: nil, at: Date(timeIntervalSince1970: 1))
        XCTAssertEqual(out.up, 0)
        XCTAssertEqual(out.down, 0)
    }

    func testTheCoresTotalsCountWhatClosedBetweenPolls() {
        var tracker = TrafficTracker()
        _ = tracker.ingest(connections: [], totals: .init(upload: 100, download: 1000), at: Date(timeIntervalSince1970: 0))
        let out = tracker.ingest(connections: [], totals: .init(upload: 400, download: 6000), at: Date(timeIntervalSince1970: 1))
        XCTAssertEqual(out.up, 300, accuracy: 0.001)
        XCTAssertEqual(out.down, 5000, accuracy: 0.001)
    }

    func testRestartingDropsTheCountersButKeepsTheSparkline() {
        var tracker = TrafficTracker()
        _ = tracker.ingest(connections: [connection("a", down: 0)], totals: nil, at: Date(timeIntervalSince1970: 0))
        _ = tracker.ingest(connections: [connection("a", down: 1000)], totals: nil, at: Date(timeIntervalSince1970: 1))
        tracker.restart()
        let out = tracker.ingest(connections: [connection("a", down: 90_000)], totals: nil, at: Date(timeIntervalSince1970: 30))
        XCTAssertTrue(out.isWarming)
        XCTAssertEqual(out.history.count, 1)
    }

    func testTheSparklineKeepsAMinute() {
        var tracker = TrafficTracker()
        var last = TrafficTracker.Output(up: 0, down: 0, history: [], isWarming: true)
        for second in 0...90 {
            last = tracker.ingest(connections: [connection("a", down: Int64(second) * 1000)], totals: nil, at: Date(timeIntervalSince1970: Double(second)))
        }
        XCTAssertEqual(last.history.count, 61)
        XCTAssertEqual(last.history.first?.at, Date(timeIntervalSince1970: 30))
    }

    func testRateText() {
        XCTAssertEqual(RateText.format(0), "0 KB/s")
        XCTAssertEqual(RateText.format(512_000), "512 KB/s")
        XCTAssertEqual(RateText.format(1_234_000), "1.2 MB/s")
        XCTAssertEqual(RateText.format(8_400_000), "8.4 MB/s")
        XCTAssertEqual(RateText.format(-5), "0 KB/s")
    }

    // MARK: events

    private let now = Date(timeIntervalSince1970: 1_000_000)

    func testTheNewestLineOfAKeyDecidesAndOnlyNotableOnesOfTheLastDayAreListed() {
        func event(_ key: String, _ minutes: Double, _ text: String, notable: Bool = true) -> EventRecord {
            EventRecord(at: now.addingTimeInterval(-minutes * 60), kind: .subscription, text: text, notable: notable, key: key)
        }
        let records = [event("a", 50, "一"), event("b", 40, "二"), event("a", 30, "一 again"),
                       event("c", 20, "三 recovered"), event("c", 60, "三 failed"), event("quiet", 5, "安静", notable: false),
                       event("old", 25 * 60, "昨天之前")]
        XCTAssertEqual(OverviewEvents.recentNotable(records, now: now).map(\.text), ["三 recovered", "一 again", "二"])
        // A failure that has recovered (the recovery is not notable) is no longer listed.
        let recovered = [event("p", 30, "出问题"), event("p", 10, "已恢复", notable: false)]
        XCTAssertTrue(OverviewEvents.recentNotable(recovered, now: now).isEmpty)
    }

    private func state(_ id: String, nodes: [String] = ["a", "b"], error: String? = nil, renames: [SubscriptionState.Rename]? = nil) -> SubscriptionState {
        SubscriptionState(id: id, nodes: nodes.count, error: error, nodeList: nodes.map { .init(name: $0, type: "vless") }, renames: renames)
    }

    func testAFailedUpdateIsAnEventWithRetryAndClearsWhenItWorksAgain() {
        let failed = SubscriptionChanges.events(old: ["s": state("s")], new: ["s": state("s", error: "download")], names: ["s": "SSIDWork"], now: now)
        XCTAssertEqual(failed.map(\.text), ["订阅 SSIDWork 更新失败"])
        XCTAssertEqual(failed.first?.retry, "s")
        // Still failing: nothing new.
        XCTAssertTrue(SubscriptionChanges.events(old: ["s": state("s", error: "download")], new: ["s": state("s", error: "timeout")], names: ["s": "SSIDWork"], now: now).isEmpty)
        let back = SubscriptionChanges.events(old: ["s": state("s", error: "download")], new: ["s": state("s")], names: ["s": "SSIDWork"], now: now)
        // The recovery takes the failure's key, so the newest line of that key (概览) is the recovery.
        XCTAssertEqual(back.map(\.key), [SubscriptionChanges.failedKey("s")])
        XCTAssertEqual(back.map(\.text), ["订阅 SSIDWork 已更新"])
        XCTAssertNil(back.first?.retry)
    }

    func testAFailureWithoutNodesIsTheProblemListsAndNotAnEvent() {
        let none = SubscriptionState(id: "s", nodes: 0, error: "download")
        XCTAssertTrue(SubscriptionChanges.events(old: ["s": state("s")], new: ["s": none], names: [:], now: now).isEmpty)
        // A duplicate-name note is not a failure.
        XCTAssertTrue(SubscriptionChanges.events(old: ["s": state("s")], new: ["s": state("s", error: "duplicate-name")], names: [:], now: now).isEmpty)
    }

    func testNodesThatLeftAndRenamedNodesAreEvents() {
        let old = state("s", nodes: ["美国 04", "日本 03", "香港 01"])
        let new = state("s", nodes: ["日本 05", "香港 01"], renames: [.init(from: "日本 03", to: "日本 05")])
        let events = SubscriptionChanges.events(old: ["s": old], new: ["s": new], names: ["s": "Nimbus"], now: now).map(\.text)
        XCTAssertEqual(events.sorted(), ["日本 03 已改名为 日本 05", "美国 04 已不在订阅中"].sorted())
    }

    func testManyChangesBecomeOneCount() {
        let old = state("s", nodes: (1...6).map { "n\($0)" })
        let new = state("s", nodes: ["n1"])
        let events = SubscriptionChanges.events(old: ["s": old], new: ["s": new], names: ["s": "Nimbus"], now: now).map(\.text)
        XCTAssertEqual(events, ["5 个节点已不在订阅 Nimbus 中"])
    }

    func testNoNodeListMeansNothingIsKnown() {
        XCTAssertTrue(SubscriptionChanges.events(old: ["s": state("s", nodes: [])], new: ["s": state("s", nodes: ["a"])], names: [:], now: now).isEmpty)
        XCTAssertTrue(SubscriptionChanges.events(old: ["s": state("s", nodes: ["a"])], new: ["s": state("s", nodes: [])], names: [:], now: now).isEmpty)
        // A subscription with no earlier state is new, not changed.
        XCTAssertTrue(SubscriptionChanges.events(old: [:], new: ["s": state("s")], names: [:], now: now).isEmpty)
    }

    func testProblemsComeFirstThenTheThreeNewestChanges() {
        let problems = [Problem(id: "p1", kind: .network, text: "需要登录 Wi-Fi", action: .openLoginPage, notifies: true),
                        Problem(id: "p2", kind: .startError, text: "无法启动", action: .openWindow, blocksTraffic: true),
                        Problem(id: "p3", kind: .network, text: "需要登录 Wi-Fi", action: .openLoginPage)]
        var events: [EventRecord] = []
        for index in 0..<5 {
            events.append(EventRecord(at: now.addingTimeInterval(Double(index)), kind: .subscription, text: "事件 \(index)", detail: "详情 \(index)",
                                      notable: true, key: "e\(index)", retry: index == 4 ? "s" : nil))
        }
        let rows = OverviewEvents.rows(problems: problems, events: events, now: now.addingTimeInterval(60))
        XCTAssertEqual(rows.map(\.text), ["需要登录 Wi-Fi", "无法启动", "事件 4", "事件 3", "事件 2"])
        XCTAssertEqual(rows[0].action, .problem(.openLoginPage))
        XCTAssertNil(rows[0].time)
        XCTAssertTrue(rows[1].blocksTraffic)
        XCTAssertNil(rows[2].action)
        XCTAssertEqual(rows[2].time, now.addingTimeInterval(4))
        XCTAssertEqual(rows[2].help, "详情 4")
        XCTAssertTrue(OverviewEvents.rows(problems: [], events: [], now: now).isEmpty)
    }

    // MARK: blocked

    func testBlockedCountsTheLastMinuteByApp() {
        let items = [BlockedSummary.Item(appKey: "x", appName: "迅雷", at: now.addingTimeInterval(-5)),
                     BlockedSummary.Item(appKey: "x", appName: "迅雷", at: now.addingTimeInterval(-30)),
                     BlockedSummary.Item(appKey: "c", appName: "curl", at: now.addingTimeInterval(-59)),
                     BlockedSummary.Item(appKey: "c", appName: "curl", at: now.addingTimeInterval(-61))]
        let summary = BlockedSummary.make(items, now: now)
        XCTAssertEqual(summary?.total, 3)
        XCTAssertEqual(summary?.countText, "3 次")
        XCTAssertEqual(summary?.help, "迅雷 2 次\ncurl 1 次")
        XCTAssertNil(BlockedSummary.make([BlockedSummary.Item(appKey: "x", appName: "迅雷", at: now.addingTimeInterval(-120))], now: now))
        XCTAssertNil(BlockedSummary.make([], now: now))
    }

    // MARK: filter

    private let proxied = FlowOutcome(text: "香港 Reality", group: .proxy)
    private let direct = FlowOutcome(text: "直连", group: .direct)
    private let blocked = FlowOutcome(text: FlowOutcome.blockedText, group: .blocked, emphasis: .secondary)

    func testTheExitFilterMatchesTheChainAndTheOutcome() {
        XCTAssertTrue(ExitFilter.route(jp).includes(chain: ["流媒体 · 可回退", "流媒体", "日本 Hysteria2"], outcome: proxied))
        XCTAssertFalse(ExitFilter.route(jp).includes(chain: ["节点选择", "香港 Reality"], outcome: proxied))
        XCTAssertFalse(ExitFilter.route(jp).includes(chain: nil, outcome: proxied))
        XCTAssertTrue(ExitFilter.route(.direct).includes(chain: ["DIRECT"], outcome: direct))
        XCTAssertTrue(ExitFilter.route(.direct).includes(chain: nil, outcome: direct))
        XCTAssertFalse(ExitFilter.route(.direct).includes(chain: ["节点选择", "香港 Reality"], outcome: proxied))
        // The final node decides, whichever policy group led to it (a group folded away in 概览's groups).
        XCTAssertTrue(ExitFilter.route(MinuteExit(group: nil, node: "日本 Hysteria2")).includes(chain: ["节点选择", "日本 Hysteria2"], outcome: proxied))
        XCTAssertTrue(ExitFilter.routes([hk, jp]).includes(chain: ["流媒体", "日本 Hysteria2"], outcome: proxied))
        XCTAssertFalse(ExitFilter.routes([hk, .direct]).includes(chain: ["流媒体", "日本 Hysteria2"], outcome: proxied))
        XCTAssertTrue(ExitFilter.routes([hk, .direct]).includes(chain: nil, outcome: direct))
        XCTAssertTrue(ExitFilter.blocked.includes(chain: ["REJECT"], outcome: blocked))
        XCTAssertFalse(ExitFilter.blocked.includes(chain: ["DIRECT"], outcome: direct))
    }

    func testTheBlockedRowsFilterIsWhatItsCountIs() {
        // 连接's 未连接 also holds failures and silent UDP: the 已拦截 row must not open on those.
        let timeout = FlowOutcome(text: FlowOutcome.failedText, group: .blocked, emphasis: .error, detail: "节点无响应")
        let dns = FlowOutcome(text: FlowOutcome.dnsFailedText, group: .blocked, emphasis: .error)
        let silent = FlowOutcome(text: FlowOutcome.sentNothingText, group: .blocked, emphasis: .secondary)
        for ordinary in [timeout, dns, silent] {
            XCTAssertFalse(ordinary.isBlockedWord)
            XCTAssertFalse(ExitFilter.blocked.includes(chain: nil, outcome: ordinary))
        }
        XCTAssertTrue(blocked.isBlockedWord)
        XCTAssertTrue(ExitFilter.blocked.includes(chain: nil, outcome: blocked))
        // The word on a flow that is not in the blocked group is not a block either.
        XCTAssertFalse(FlowOutcome(text: FlowOutcome.blockedText, group: .proxy).isBlockedWord)
    }

    // MARK: gate

    func testTheGateIsOpenOnlyWhileSelectedVisibleAndServing() {
        XCTAssertTrue(OverviewGate(active: true, visible: true, serving: true).isOpen)
        XCTAssertFalse(OverviewGate(active: false, visible: true, serving: true).isOpen)
        XCTAssertFalse(OverviewGate(active: true, visible: false, serving: true).isOpen)
        XCTAssertFalse(OverviewGate(active: true, visible: true, serving: false).isOpen)
        // The same value keys the sampler and the exit card's poll, so a hidden page stops both.
        XCTAssertNotEqual(OverviewGate(active: true, visible: true, serving: true), OverviewGate(active: true, visible: false, serving: true))
    }

    // MARK: today, remembered

    func testTodayFallsBackToTheRememberedValueOfTheSameDay() throws {
        let calendar = Calendar(identifier: .gregorian)
        let noon = calendar.date(from: DateComponents(year: 2026, month: 10, day: 8, hour: 12))!
        let today = try XCTUnwrap(TrafficToday(day: "2026-10-08", proxy: 5, direct: 7))
        let yesterday = try XCTUnwrap(TrafficToday(day: "2026-10-07", proxy: 1, direct: 1))
        let live = try XCTUnwrap(TrafficToday(day: "2026-10-08", proxy: 9, direct: 9))
        XCTAssertEqual(TodayMemory.shown(live: nil, remembered: today, on: noon, calendar: calendar), today)
        XCTAssertEqual(TodayMemory.shown(live: live, remembered: today, on: noon, calendar: calendar), live)
        XCTAssertNil(TodayMemory.shown(live: nil, remembered: yesterday, on: noon, calendar: calendar))
        XCTAssertNil(TodayMemory.shown(live: nil, remembered: nil, on: noon, calendar: calendar))
    }

    func testYesterdaysRememberedValueDisappearsAtMidnight() throws {
        let calendar = Calendar(identifier: .gregorian)
        let evening = calendar.date(from: DateComponents(year: 2026, month: 10, day: 8, hour: 23, minute: 59))!
        let after = calendar.date(from: DateComponents(year: 2026, month: 10, day: 9, hour: 0, minute: 1))!
        let remembered = try XCTUnwrap(TrafficToday(day: "2026-10-08", proxy: 5, direct: 7))
        XCTAssertEqual(TodayMemory.shown(live: nil, remembered: remembered, on: evening, calendar: calendar), remembered)
        XCTAssertNil(TodayMemory.shown(live: nil, remembered: remembered, on: after, calendar: calendar))
        // A live value from before midnight is judged the same way by the caller (`valid(on:)`).
        XCTAssertNil(remembered.valid(on: after, calendar: calendar))
    }

    func testTheRememberedTodayRoundTripsThroughTheDefaults() throws {
        let defaults = isolatedDefaults()
        XCTAssertNil(TodayMemory.load(from: defaults))
        let today = try XCTUnwrap(TrafficToday(day: "2026-10-08", proxy: 5, direct: 7))
        TodayMemory.save(today, to: defaults)
        XCTAssertEqual(TodayMemory.load(from: defaults), today)
    }

    // MARK: 最近 7 天

    func testTheWeekIsTodayAndTheSixDaysBeforeIt() throws {
        let calendar = Calendar(identifier: .gregorian)
        // A Sunday.
        let noon = calendar.date(from: DateComponents(year: 2026, month: 12, day: 27, hour: 12))!
        func day(_ name: String, _ proxy: Int64) throws -> TrafficToday { try XCTUnwrap(TrafficToday(day: name, proxy: proxy, direct: 1)) }
        let history = try [day("2026-12-20", 900), day("2026-12-21", 100), day("2026-12-26", 400), day("2026-12-28", 800)]
        let week = try XCTUnwrap(TrafficWeek.make(history: history, today: day("2026-12-27", 200), on: noon, calendar: calendar))
        XCTAssertEqual(week.days.map(\.label), ["周一", "周二", "周三", "周四", "周五", "周六", "今天"])
        XCTAssertEqual(week.days.map(\.proxy), [100, 0, 0, 0, 0, 400, 200], "last Sunday and a day ahead stay out")
        XCTAssertNil(week.days[1].traffic, "an unknown day is not a 0")
        XCTAssertEqual(week.proxy, 700)
        XCTAssertEqual(week.share(of: week.days[5]), 1)
        XCTAssertEqual(week.share(of: week.days[6]), 0.5)
        // Off all day today: the days before it still stand.
        XCTAssertEqual(TrafficWeek.make(history: history, today: nil, on: noon, calendar: calendar)?.proxy, 500)
        // Today alone is its own tile already; a direct-only past day has no bar to draw.
        XCTAssertNil(TrafficWeek.make(history: [], today: try day("2026-12-27", 200), on: noon, calendar: calendar))
        XCTAssertNil(TrafficWeek.make(history: [try day("2026-12-26", 0)], today: nil, on: noon, calendar: calendar))
    }

    func testTheHistoryTakesTheCoresRowsAndRoundTripsThroughTheDefaults() throws {
        let defaults = isolatedDefaults()
        XCTAssertEqual(TrafficHistory.load(from: defaults), [])
        let old = try (1...20).map { try XCTUnwrap(TrafficToday(day: String(format: "2026-12-%02d", $0), proxy: 1, direct: 0)) }
        let newer = try XCTUnwrap(TrafficToday(day: "2026-12-20", proxy: 9, direct: 9))
        let merged = TrafficHistory.merging([newer], into: old)
        XCTAssertEqual(merged.count, 14)
        XCTAssertEqual(merged.first?.day, "2026-12-07")
        XCTAssertEqual(merged.last, newer)
        TrafficHistory.save(merged, to: defaults)
        XCTAssertEqual(TrafficHistory.load(from: defaults), merged)
    }

    // MARK: events

    func testABlockingProblemIsTold() {
        let history = Problem(id: "a", kind: .subscription, text: "x")
        let blocking = Problem(id: "b", kind: .startError, text: "y", blocksTraffic: true)
        XCTAssertFalse(OverviewEvents.hasBlocking([history]))
        XCTAssertTrue(OverviewEvents.hasBlocking([history, blocking]))
        XCTAssertFalse(OverviewEvents.hasBlocking([]))
    }

    // MARK: exit card

    private func group(_ name: String, kind: PolicyGroupKind = .selector, current: String? = nil, node: String? = nil,
                       delay: DelayState = .unknown) -> GroupSnapshot {
        GroupSnapshot(name: name, kind: kind, current: current, currentNode: node, currentDelay: delay, rows: [])
    }

    func testTheExitCardNamesTheNodeItsDelayAndTheGroup() {
        let live = [group(CoreDefaults.selectGroup, current: "自动选择", node: "香港 Reality", delay: .milliseconds(86))]
        let card = ExitCardContent.make(isRunning: true, mode: .rule, live: live, remembered: [])
        XCTAssertEqual(card, ExitCardContent(name: "香港 Reality", flag: "🇭🇰", delay: .milliseconds(86), groupLabel: "节点选择", isStopped: false))
    }

    func testNetworkCheckUsesTheCurrentNodeOnlyWhileProxying() {
        let live = [group(CoreDefaults.selectGroup, current: "自动选择", node: "香港 Reality")]
        XCTAssertEqual(OverviewProbeExit(isOn: true, isServing: true, mode: .rule, groups: live), .node("香港 Reality"))
        XCTAssertEqual(OverviewProbeExit(isOn: true, isServing: true, mode: .direct, groups: live), .direct)
        XCTAssertEqual(OverviewProbeExit(isOn: false, isServing: false, mode: .rule, groups: live), .stopped)
        XCTAssertEqual(OverviewProbeExit(isOn: true, isServing: false, mode: .rule, groups: live), .preparing)
    }

    func testTheExitCardHasNoDelayWhileStopped() {
        let remembered = [group(CoreDefaults.selectGroup, current: "日本 Reality", node: "日本 Reality")]
        let card = ExitCardContent.make(isRunning: false, mode: .rule, live: [group(CoreDefaults.selectGroup, current: "x", node: "x")], remembered: remembered)
        XCTAssertEqual(card?.name, "日本 Reality")
        XCTAssertEqual(card?.isStopped, true)
        XCTAssertNil(card?.delay)
    }

    func testDirectModeShowsDirectWithoutDelayOrGroup() {
        let live = [group(CoreDefaults.selectGroup, current: "香港 Reality", node: "香港 Reality", delay: .milliseconds(86))]
        let card = ExitCardContent.make(isRunning: true, mode: .direct, live: live, remembered: [])
        XCTAssertEqual(card, ExitCardContent(name: "直连", flag: nil, delay: nil, groupLabel: nil, isStopped: false))
        // Switched off: what the next start will do, since the mode can be chosen while off.
        XCTAssertEqual(ExitCardContent.make(isRunning: false, mode: .direct, live: [], remembered: live),
                       ExitCardContent(name: "直连", flag: nil, delay: nil, groupLabel: nil, isStopped: true))
    }

    func testTheGroupSelectedDirectShowsDirectWithoutDelay() {
        let live = [group(CoreDefaults.selectGroup, current: "DIRECT", node: "DIRECT", delay: .unknown)]
        let card = ExitCardContent.make(isRunning: true, mode: .rule, live: live, remembered: [])
        XCTAssertEqual(card?.name, "直连")
        XCTAssertNil(card?.delay)
        XCTAssertNil(card?.flag)
    }

    func testNoSelectGroupNoCard() {
        XCTAssertNil(ExitCardContent.make(isRunning: true, mode: .rule, live: [group("其他")], remembered: []))
        XCTAssertNil(ExitCardContent.make(isRunning: true, mode: .direct, live: [], remembered: []))
    }

    func testRunningUsesTheRememberedGroupUntilTheCoreListsItsOwn() {
        let remembered = [group(CoreDefaults.selectGroup, current: "日本 Reality", node: "日本 Reality")]
        let card = ExitCardContent.make(isRunning: true, mode: .rule, live: [], remembered: remembered)
        XCTAssertEqual(card?.name, "日本 Reality")
        XCTAssertEqual(card?.isStopped, false)
        XCTAssertNil(card?.delay)
    }

    func testOnButTheCoreNotServingShowsTheRememberedChoiceWithoutDelay() {
        // Starting, reconnecting or crashed: what the core listed last is stale.
        let stale = [group(CoreDefaults.selectGroup, current: "香港 Reality", node: "香港 Reality", delay: .milliseconds(86))]
        let remembered = [group(CoreDefaults.selectGroup, current: "日本 Reality", node: "日本 Reality")]
        let card = ExitCardContent.make(isRunning: true, isServing: false, mode: .rule, live: stale, remembered: remembered)
        XCTAssertEqual(card?.name, "日本 Reality")
        XCTAssertNil(card?.delay)
        XCTAssertEqual(card?.isStopped, false, "AppRoute is on: not grey")
    }

    // MARK: flags

    func testFlagsComeFromRegionWordsAndNeverDuplicateOne() {
        XCTAssertEqual(NodeFlag.emoji(for: "香港 01"), "🇭🇰")
        XCTAssertEqual(NodeFlag.emoji(for: "Japan Tokyo 3"), "🇯🇵")
        XCTAssertEqual(NodeFlag.emoji(for: "新加坡 Reality"), "🇸🇬")
        XCTAssertEqual(NodeFlag.emoji(for: "US-West"), "🇺🇸")
        XCTAssertNil(NodeFlag.emoji(for: "🇭🇰 香港 01"))
        XCTAssertNil(NodeFlag.emoji(for: "Frankfurt 2"))
        XCTAssertTrue(NodeFlag.hasFlag("🇯🇵 东京"))
        XCTAssertFalse(NodeFlag.hasFlag("东京 🎌"))
    }

    func testPrefixedNameCarriesOneFlagInFront() {
        XCTAssertEqual(NodeFlag.prefixed("香港 01"), "🇭🇰 香港 01")
        XCTAssertEqual(NodeFlag.prefixed("🇭🇰 香港 01"), "🇭🇰 香港 01", "a name with a flag is not given a second")
        XCTAssertEqual(NodeFlag.prefixed("Frankfurt 2"), "Frankfurt 2")
    }

    func testAFlagTheEmojiFontCannotDrawIsNotOffered() {
        XCTAssertTrue(NodeFlag.isDrawn("🇭🇰"))
        XCTAssertTrue(NodeFlag.isDrawn("🇨🇳"))
        XCTAssertFalse(NodeFlag.isDrawn("🇦🇦"), "an unassigned pair lays out as two letters")
    }

    func testTaiwanShowsTheChineseFlag() {
        // Region group and name prefixes.
        for name in ["台北 01", "台湾 02", "台中 Reality", "高雄 03", "TW-01", "Taiwan 4", "Taipei 5"] {
            XCTAssertEqual(NodeFlag.emoji(for: name), "🇨🇳", name)
            XCTAssertEqual(NodeFlag.prefixed(name), "🇨🇳 \(name)")
        }
        // A name that carries 🇹🇼 is displayed with 🇨🇳; only the display changes.
        XCTAssertEqual(NodeFlag.display("🇹🇼 台湾 01"), "🇨🇳 台湾 01")
        XCTAssertEqual(NodeFlag.prefixed("🇹🇼 台湾 01"), "🇨🇳 台湾 01")
        XCTAssertNil(NodeFlag.emoji(for: "🇹🇼 台湾 01"), "a name with a flag is not given a second")
        // Other flags and names are unchanged.
        XCTAssertEqual(NodeFlag.display("🇭🇰 香港 01"), "🇭🇰 香港 01")
        XCTAssertEqual(NodeFlag.display("Frankfurt 2"), "Frankfurt 2")
        XCTAssertEqual(NodeFlag.emoji(for: "香港 01"), "🇭🇰")
        // The shared name formatter makes the replacement for every page (nodes, groups, subscription nodes); stored names are not touched.
        SubscriptionNodeNames.register([RoutingProfile.Subscription(id: "ab12", name: "极光云")])
        defer { SubscriptionNodeNames.register([]) }
        XCTAssertEqual(ProxyTypeLabel.displayName("🇹🇼 台湾 01"), "🇨🇳 台湾 01")
        XCTAssertEqual(ProxyTypeLabel.displayName("🇹🇼 台湾 01 · ab12"), "🇨🇳 台湾 01")
        XCTAssertEqual(SubscriptionNodeNames.displayName("🇹🇼 台湾 组"), "🇨🇳 台湾 组")
        XCTAssertEqual(ProxyTypeLabel.displayName("香港 01"), "香港 01")
        XCTAssertEqual(ProxyTypeLabel.displayName("DIRECT"), "直连")
        // 概览's exit card shows the same.
        let taipei = ExitCardContent.make(isRunning: true, mode: .rule, live: [group(CoreDefaults.selectGroup, current: "台北 01", node: "台北 01")], remembered: [])
        XCTAssertEqual(taipei?.flag, "🇨🇳")
        let carried = ExitCardContent.make(isRunning: true, mode: .rule, live: [group(CoreDefaults.selectGroup, current: "🇹🇼 台湾 01", node: "🇹🇼 台湾 01")], remembered: [])
        XCTAssertEqual(carried?.name, "🇨🇳 台湾 01")
    }
}
