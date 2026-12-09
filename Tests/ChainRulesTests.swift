import XCTest

final class ChainRulesTests: XCTestCase {
    private typealias Chain = RoutingProfile.Chain

    // MARK: Profile contract

    func testProfileRoundTripsWithAndWithoutChains() throws {
        var profile = RoutingProfile(groups: [RoutingProfile.Group(name: "香港节点", type: .urlTest, filter: "香港")])
        // No chains: the key is not written, so an older core's strict parser still accepts the profile.
        let plain = RoutingProfileCoding.encode(profile)
        XCTAssertFalse(plain.contains("chains"))
        XCTAssertEqual(RoutingProfileCoding.decode(plain), profile)

        profile.chains = [Chain(node: "家宽 VLESS", via: "香港节点"), Chain(node: "美国 家宽", via: "自动选择")]
        let json = RoutingProfileCoding.encode(profile)
        XCTAssertTrue(json.contains(#""chains":[{"node":"家宽 VLESS","via":"香港节点"},{"node":"美国 家宽","via":"自动选择"}]"#), json)
        XCTAssertEqual(RoutingProfileCoding.decode(json), profile)
    }

    func testAProfileWithoutTheChainsFieldDecodesAsNone() throws {
        let json = #"{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}"#
        XCTAssertEqual(RoutingProfileCoding.decode(json)?.chains, [])
    }

    func testEntrySuffixIsReservedForGroupNames() {
        XCTAssertFalse(RoutingProfile.isValidGroupName("家宽 VLESS" + RoutingProfile.entrySuffix))
        XCTAssertTrue(RoutingProfile.isValidGroupName("香港节点"))
    }

    // MARK: validEntries

    private let nodes = [("香港 03", "Vless"), ("香港 05", "Vless"), ("家宽 VLESS", "Vless"), ("日本 Hy2", "Hysteria2"), ("美国 家宽", "Vless")]
        .map { ChainRules.Node(name: $0.0, type: $0.1) }

    private let groups = [
        RoutingProfile.Group(name: "香港节点", type: .urlTest, filter: "香港"),
        RoutingProfile.Group(name: "故障转移", type: .fallback, members: ["家宽 VLESS"]),
        RoutingProfile.Group(name: "手选", type: .select, members: ["香港 03"]),
    ]

    private var groupNodes: [String: [String]] {
        [CoreDefaults.autoGroup: nodes.map(\.name), "香港节点": ["香港 03", "香港 05"], "故障转移": ["家宽 VLESS"], "手选": ["香港 03"]]
    }

    private func entries(for name: String, chains: [Chain] = []) -> ChainRules.Entries {
        let landing = nodes.first { $0.name == name }!
        return ChainRules.validEntries(for: landing, nodes: nodes, groups: groups, chains: chains, groupNodes: groupNodes)
    }

    func testEntriesExcludeTheLandingNodeSelectGroupsAndGroupsWithNothingLeft() {
        let result = entries(for: "家宽 VLESS")
        XCTAssertEqual(result.nodes, ["香港 03", "香港 05", "日本 Hy2", "美国 家宽"], "never itself")
        // 自动选择 and the region group are offered; the select group is not; 故障转移 holds only the landing node.
        XCTAssertEqual(result.groups, [CoreDefaults.autoGroup, "香港节点"])
    }

    func testEntriesExcludeNodesThatHaveAnEntryThemselves() {
        let chains = [Chain(node: "美国 家宽", via: "香港 03")]
        let result = entries(for: "家宽 VLESS", chains: chains)
        XCTAssertFalse(result.nodes.contains("美国 家宽"), "two hops at most: a chained node is no entry")
        XCTAssertTrue(result.nodes.contains("香港 03"))
        // A group made of chained nodes only is not offered either.
        let onlyChained = ChainRules.validEntries(
            for: nodes[0], nodes: nodes, groups: groups, chains: [Chain(node: "家宽 VLESS", via: "日本 Hy2")],
            groupNodes: groupNodes)
        XCTAssertFalse(onlyChained.groups.contains("故障转移"))
    }

    func testAUDPLandingNodeOrAnEntryOfAnotherNodeCanTakeNoEntry() {
        XCTAssertEqual(ChainRules.blocker(for: nodes[3], chains: []), .udpBased)
        XCTAssertTrue(entries(for: "日本 Hy2").isEmpty)
        XCTAssertEqual(ChainRules.blocker(for: nodes[0], chains: [Chain(node: "家宽 VLESS", via: "香港 03")]), .usedAsEntry)
        XCTAssertTrue(entries(for: "香港 03", chains: [Chain(node: "家宽 VLESS", via: "香港 03")]).isEmpty)
        XCTAssertNil(ChainRules.blocker(for: nodes[2], chains: []))
        XCTAssertEqual(ChainRules.Blocker.udpBased.help, "基于 UDP 的节点暂不支持作落地节点")
        for type in ["Hysteria", "Hysteria2", "Tuic", "WireGuard"] { XCTAssertTrue(ChainRules.isUDPBased(type: type), type) }
        for type in ["Vless", "Vmess", "Trojan", "Shadowsocks", "AnyTLS", "Http", "Socks5"] { XCTAssertFalse(ChainRules.isUDPBased(type: type), type) }
    }

    func testAnEntryNeverOffersDirectOrASelectGroup() {
        let result = entries(for: "家宽 VLESS")
        XCTAssertFalse(result.groups.contains("手选"))
        XCTAssertFalse(result.groups.contains(CoreDefaults.selectGroup))
        XCTAssertFalse((result.groups + result.nodes).contains("DIRECT"))
    }

    func testAutoSelectIsOfferedOnlyWhileANodeIsLeft() {
        let lonely = [ChainRules.Node(name: "唯一", type: "Vless")]
        let result = ChainRules.validEntries(for: lonely[0], nodes: lonely, groups: [], chains: [], groupNodes: [CoreDefaults.autoGroup: ["唯一"]])
        XCTAssertTrue(result.isEmpty)
    }

    // MARK: Editing

    func testSettingAnEntryAddsReplacesAndRemoves() {
        var chains = ChainRules.setting("香港节点", for: "A", in: [])
        XCTAssertEqual(chains, [Chain(node: "A", via: "香港节点")])
        chains = ChainRules.setting("自动选择", for: "B", in: chains)
        chains = ChainRules.setting("香港 03", for: "A", in: chains)
        XCTAssertEqual(chains, [Chain(node: "A", via: "香港 03"), Chain(node: "B", via: "自动选择")])
        XCTAssertEqual(ChainRules.setting(nil, for: "A", in: chains), [Chain(node: "B", via: "自动选择")])
        XCTAssertEqual(ChainRules.setting(nil, for: "Z", in: chains), chains, "removing a node without an entry changes nothing")
        XCTAssertEqual(ChainRules.entries(of: chains), ["A": "香港 03", "B": "自动选择"])
    }

    // MARK: Row text

    func testRowNoteTexts() {
        XCTAssertEqual(ChainRules.note(via: "香港节点", current: "香港 03", problem: nil),
                       ChainRules.Note(text: "入口 香港节点", isProblem: false, help: "当前 香港 03"), "the current entry is a tooltip, not row text")
        XCTAssertEqual(ChainRules.note(via: "香港 03", current: nil, problem: nil), ChainRules.Note(text: "入口 香港 03", isProblem: false))
        XCTAssertNil(ChainRules.note(via: "香港 03", current: "香港 03", problem: nil).help)
        XCTAssertEqual(ChainRules.note(via: "x", current: nil, problem: .missingEntry("香港节点")),
                       ChainRules.Note(text: "入口「香港节点」已不存在", isProblem: true))
        XCTAssertEqual(ChainRules.Problem.noUsableEntry.text, "入口组没有可用节点")
    }

    func testNoteNamesASubscriptionNodeWithoutItsSubscriptionId() {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云")])
        defer { SubscriptionNodeNames.register([]) }
        XCTAssertEqual(ChainRules.note(via: "香港 03 · ab12", current: "香港 05 · ab12", problem: nil),
                       ChainRules.Note(text: "入口 香港 03", isProblem: false, help: "当前 香港 05"))
        XCTAssertEqual(ChainRules.note(via: "x", current: nil, problem: .missingEntry("香港 03 · ab12")),
                       ChainRules.Note(text: "入口「香港 03」已不存在", isProblem: true))
    }

    func testTwoEntriesWithTheSameNameAreToldApartBySubscription() {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        let labels = ChainRules.NodeLabels(names: ["香港 01 · ab12", "香港 01 · cd34", "东京 01 · ab12", "家宽 VLESS"])
        XCTAssertEqual(labels.label("香港 01 · ab12"), "香港 01（极光云）")
        XCTAssertEqual(labels.label("香港 01 · cd34"), "香港 01（备用）")
        XCTAssertEqual(labels.label("东京 01 · ab12"), "东京 01", "a name nothing else shares stays short")
        XCTAssertEqual(labels.label("家宽 VLESS"), "家宽 VLESS")
        XCTAssertEqual(labels.label("DIRECT"), "直连")
        XCTAssertEqual(ChainRules.note(via: "香港 01 · cd34", current: nil, problem: nil, labels: labels).text, "入口 香港 01（备用）")
        XCTAssertEqual(ChainRules.Problem.missingEntry("香港 01 · ab12").text(labels: labels), "入口「香港 01（极光云）」已不存在")
    }

    private static let proxiesJSON = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","自动选择","香港节点","香港 03","香港 05","家宽 VLESS","美国 家宽","备用 家宽","DIRECT"]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"自动选择","all":["自动选择","香港 03","家宽 VLESS","DIRECT"]},
      "自动选择": {"name":"自动选择","type":"URLTest","now":"香港 03","all":["香港 03","香港 05"]},
      "香港节点": {"name":"香港节点","type":"URLTest","now":"香港 05","all":["香港 03","香港 05"]},
      "家宽 VLESS · 入口": {"name":"家宽 VLESS · 入口","type":"URLTest","now":"香港 05","hidden":true,"all":["香港 03","香港 05"]},
      "美国 家宽 · 入口": {"name":"美国 家宽 · 入口","type":"Selector","now":"REJECT","hidden":true,"all":["REJECT"]},
      "香港 03": {"name":"香港 03","type":"Vless"}, "香港 05": {"name":"香港 05","type":"Vless"},
      "家宽 VLESS": {"name":"家宽 VLESS","type":"Vless"}, "美国 家宽": {"name":"美国 家宽","type":"Vless"},
      "备用 家宽": {"name":"备用 家宽","type":"Vless"},
      "DIRECT": {"name":"DIRECT","type":"Direct"}, "REJECT": {"name":"REJECT","type":"Reject"}
    }}
    """

    private func response() throws -> ProxiesResponse {
        try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.proxiesJSON.utf8))
    }

    func testNotesCombineTheProfileWithWhatTheControllerReports() throws {
        let chains = [Chain(node: "家宽 VLESS", via: "香港节点"), Chain(node: "美国 家宽", via: "自动选择"), Chain(node: "备用 家宽", via: "旧入口"),
                      Chain(node: "没导入的节点", via: "香港 03")]
        let notes = ChainRules.notes(chains: chains, groups: [RoutingProfile.Group(name: "香港节点", type: .urlTest, filter: "香港")], response: try response())
        XCTAssertEqual(notes["家宽 VLESS"]?.text, "入口 香港节点")
        XCTAssertEqual(notes["家宽 VLESS"]?.help, "当前 香港 05", "the hidden group's current member")
        XCTAssertEqual(notes["美国 家宽"]?.text, "入口组没有可用节点", "a hidden group that is a lone REJECT")
        XCTAssertEqual(notes["美国 家宽"]?.isProblem, true)
        XCTAssertEqual(notes["备用 家宽"]?.text, "入口「旧入口」已不存在")
        XCTAssertNil(notes["没导入的节点"], "a chain whose node is not imported shows nowhere")
    }

    func testNotesShowSubscriptionNodesByTheirNames() throws {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云")])
        defer { SubscriptionNodeNames.register([]) }
        let json = """
        {"proxies": {"GLOBAL": {"name":"GLOBAL","type":"Selector","now":"DIRECT","all":["DIRECT","东京 01 · ab12","香港 01 · ab12"]},
          "东京 01 · ab12": {"name":"东京 01 · ab12","type":"Vless"}, "香港 01 · ab12": {"name":"香港 01 · ab12","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}}}
        """
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        let notes = ChainRules.notes(chains: [Chain(node: "东京 01 · ab12", via: "香港 01 · ab12"), Chain(node: "香港 01 · ab12", via: "旧 · ab12")],
                                     groups: [], response: response)
        XCTAssertEqual(notes["东京 01 · ab12"]?.text, "入口 香港 01")
        XCTAssertEqual(notes["香港 01 · ab12"]?.text, "入口「旧」已不存在")
    }

    func testANodeEntryNeedsNoGroupAndHiddenEntryGroupsNeverAppear() throws {
        let response = try response()
        let notes = ChainRules.notes(chains: [Chain(node: "家宽 VLESS", via: "香港 03")], groups: [], response: response)
        XCTAssertEqual(notes["家宽 VLESS"]?.text, "入口 香港 03")
        XCTAssertFalse(response.policyGroups().map(\.name).contains { $0.hasSuffix(RoutingProfile.entrySuffix) })
        XCTAssertFalse(ProxyTargets(response).groups.contains { $0.name.hasSuffix(RoutingProfile.entrySuffix) })
        XCTAssertFalse(ProxyTargets(response).nodes.contains { $0.name.hasSuffix(RoutingProfile.entrySuffix) })
        // The row of a chained node carries its note.
        let rows = try XCTUnwrap(response.snapshot(group: "节点选择", notes: notes)).rows
        XCTAssertEqual(rows.first { $0.name == "家宽 VLESS" }?.chainNote?.text, "入口 香港 03")
        XCTAssertNil(rows.first { $0.name == "香港 03" }?.chainNote)
    }

    func testLeafNodesFollowNestedGroupsAndDropBuiltins() throws {
        let response = try response()
        XCTAssertEqual(response.leafNodes(of: "节点选择"), ["香港 03", "香港 05", "家宽 VLESS"], "自动选择 (which leaves landing nodes out) first, then the rest, each once")
        XCTAssertEqual(response.leafNodes(of: "香港节点"), ["香港 03", "香港 05"])
    }

    func testTheStrictSwitchExplainsAChainOnlyForAnAppThatIsNotStrict() {
        let base = "节点不可用时断网，不会直连。"
        XCTAssertEqual(ChainRules.strictModeExplanation(isStrict: false, targetIsChained: false), base)
        XCTAssertEqual(ChainRules.strictModeExplanation(isStrict: true, targetIsChained: true), base)
        // Only the chain hint, not after the generic sentence.
        XCTAssertEqual(ChainRules.strictModeExplanation(isStrict: false, targetIsChained: true),
                       "链路故障时出口会变。严格模式可固定出口 IP。")
    }

    func testTheEntryFooterIsOnlyThereWhileAnEntryIsChosenAndSaysMoreForAGroup() {
        let exclusion = "落地节点不再参加自动选择和地区自动组。"
        XCTAssertNil(ChainRules.entryFooter(via: nil, viaIsGroup: false))
        XCTAssertNil(ChainRules.entryFooter(via: "", viaIsGroup: true), "不使用 has no footer")
        XCTAssertEqual(ChainRules.entryFooter(via: "香港 03", viaIsGroup: false), exclusion)
        XCTAssertEqual(ChainRules.entryFooter(via: "香港节点", viaIsGroup: true), exclusion + "\n入口出故障会换组内其他节点，出口 IP 不变。")
    }

    func testTheMenuItemIsOfferedForNodesOnlyAndOnlyWhenItHasSomethingToDo() throws {
        let response = try response()
        let profile = RoutingProfile(groups: [RoutingProfile.Group(name: "香港节点", type: .urlTest, filter: "香港")])
        // DIRECT, REJECT and groups get no options at all.
        for name in ["DIRECT", "REJECT", "自动选择", "节点选择", "香港节点", "不存在"] {
            XCTAssertNil(ChainRules.options(for: name, response: response, profile: profile), name)
        }
        let plain = try XCTUnwrap(ChainRules.options(for: "家宽 VLESS", response: response, profile: profile))
        XCTAssertTrue(plain.isOffered)
        XCTAssertFalse(plain.isChained)

        // A UDP-based node is not offered while it has no chain, and stays offered (to remove it) once it has one.
        let udp = try JSONDecoder().decode(ProxiesResponse.self, from: Data("""
        {"proxies": {"自动选择": {"name":"自动选择","type":"URLTest","now":"a","all":["a","h"]},
          "a": {"name":"a","type":"Vless"}, "h": {"name":"h","type":"Hysteria2"}}}
        """.utf8))
        let without = try XCTUnwrap(ChainRules.options(for: "h", response: udp, profile: RoutingProfile()))
        XCTAssertEqual(without.blocker, .udpBased)
        XCTAssertFalse(without.isOffered)
        let chained = try XCTUnwrap(ChainRules.options(for: "h", response: udp, profile: RoutingProfile(chains: [Chain(node: "h", via: "a")])))
        XCTAssertTrue(chained.isOffered)
        XCTAssertTrue(chained.entries.isEmpty, "only 不使用 is left in the sheet")

        // Nothing left to offer: a lone node.
        let lone = try JSONDecoder().decode(ProxiesResponse.self, from: Data(#"{"proxies":{"a":{"name":"a","type":"Vless"}}}"#.utf8))
        XCTAssertFalse(try XCTUnwrap(ChainRules.options(for: "a", response: lone, profile: RoutingProfile())).isOffered)
    }
}

final class ChainDecisionTests: XCTestCase {
    private func record() -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: "tcp", signingIdentifier: "com.example.app", pid: 1,
                   executablePath: "/Applications/App.app/Contents/MacOS/App", appBundlePath: "/Applications/App.app",
                   appBundleIdentifier: "com.example.app", remoteHostname: "example.com", remoteEndpoint: "93.184.216.34:443", handling: .core)
    }

    /// The last row's name and the entry line under it, as the inspector shows them.
    private func landing(_ info: FlowCoreInfo, configured: [String: String] = [:]) -> (name: String?, via: String?, entry: String?) {
        let flow = record()
        let chain = DecisionChain.make(record: flow, app: AppIdentity(record: flow, home: "/Users/x"), info: info, activeSeconds: nil, ended: true,
                                       configuredChains: configured)
        return (chain.steps.last?.name, chain.steps.last?.via, chain.steps.last?.entry?.name)
    }

    func testTheLandingRowNamesTheRealEntryOrTheConfiguredOne() {
        let base = FlowCoreInfo(rule: "InUser", rulePayload: "com.example.app", chain: ["家宽 VLESS · 可回退", "家宽 VLESS"])
        XCTAssertNil(landing(base).entry, "no chain, no entry: unchanged")

        var reported = base
        reported.entry = ["家宽 VLESS · 入口", "香港 03"]
        XCTAssertEqual(landing(reported, configured: ["家宽 VLESS": "香港节点"]).entry, "香港 03")

        // An older event: the configured entry.
        XCTAssertEqual(landing(base, configured: ["家宽 VLESS": "香港节点"]).entry, "香港节点")
        // A node that is not chained is never annotated, also when another node is configured.
        XCTAssertNil(landing(base, configured: ["其他": "香港节点"]).entry)
    }

    func testTheEntryTravelsFromTheCoreEventToTheDecision() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...100))
        let flowID = try table.begin { _, _, id in id }
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":1,"port":100,"at":1,"rule":"InUser","rulePayload":"com.example.app","chain":["家宽 VLESS"],"entry":["家宽 VLESS · 入口","香港 03"],"closed":true}"#.utf8))
        let update = try XCTUnwrap(table.update(for: event))
        XCTAssertEqual(update.flowID, flowID)
        XCTAssertEqual(update.entry, ["家宽 VLESS · 入口", "香港 03"])
        // The rule-match event may carry it, the end event too; the later line wins, an event without one keeps it.
        var early = update
        early.closedAt = nil
        var late = update
        late.entry = nil
        XCTAssertEqual(early.merged(with: late).entry, ["家宽 VLESS · 入口", "香港 03"])
        XCTAssertEqual(FlowCoreInfo(update: update, live: nil).entry, ["家宽 VLESS · 入口", "香港 03"])
        // The log line round-trips with the field and decodes without it.
        let data = try JSONEncoder().encode(update)
        XCTAssertEqual(try JSONDecoder().decode(FlowUpdate.self, from: data).entry, update.entry)
        XCTAssertNil(try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":1,"port":1,"at":1}"#.utf8)).entry)
    }
}
