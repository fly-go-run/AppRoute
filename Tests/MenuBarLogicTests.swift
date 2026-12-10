import XCTest

final class MenuBarLogicTests: XCTestCase {
    private static let json = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"代理","all":["代理","自动","AI","流媒体","其他","更多","又一个","节点"]},
      "代理": {"name":"代理","type":"Selector","now":"节点","all":["自动","节点"]},
      "自动": {"name":"自动","type":"URLTest","now":"节点","all":["节点"]},
      "AI": {"name":"AI","type":"Selector","now":"节点","all":["节点"]},
      "流媒体": {"name":"流媒体","type":"Selector","now":"节点","all":["节点"]},
      "其他": {"name":"其他","type":"Selector","now":"节点","all":["节点"]},
      "更多": {"name":"更多","type":"Fallback","now":"节点","all":["节点"]},
      "又一个": {"name":"又一个","type":"Selector","now":"节点","all":["节点"]},
      "AI · 可回退": {"name":"AI · 可回退","type":"Fallback","now":"AI","all":["AI","DIRECT"]},
      "隐藏组": {"name":"隐藏组","type":"Selector","hidden":true,"now":"节点","all":["节点"]},
      "节点": {"name":"节点","type":"Vless","history":[{"time":"t","delay":50}]},
      "DIRECT": {"name":"DIRECT","type":"Direct"}
    }}
    """

    private func groups() throws -> [GroupSnapshot] {
        try JSONDecoder().decode(ProxiesResponse.self, from: Data(Self.json.utf8)).policyGroups()
    }

    private func names(_ groups: [GroupSnapshot]) -> [String] { groups.map(\.name) }

    // MARK: groups

    func testDefaultIsTheFirstTwoSelectorGroupsInControllerOrder() throws {
        // 自动 (URLTest) is skipped; fallback and hidden groups are not listed by the core view at all.
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: nil)), ["代理", "AI"])
    }

    func testHiddenAndFallbackGroupsNeverAppear() throws {
        let all = try groups()
        XCTAssertFalse(names(all).contains("AI · 可回退"))
        XCTAssertFalse(names(all).contains("隐藏组"))
        // Even if the owner's stored choice names them.
        XCTAssertEqual(names(MenuBarGroups.shown(all, chosen: ["AI · 可回退", "隐藏组", "AI"])), ["AI"])
    }

    func testExplicitChoiceFollowsControllerOrderAndMayIncludeAutomaticGroups() throws {
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: ["流媒体", "自动"])), ["自动", "流媒体"])
    }

    func testExplicitEmptyChoiceShowsNothing() throws {
        XCTAssertEqual(MenuBarGroups.shown(try groups(), chosen: []), [])
    }

    func testAtMostFourGroups() throws {
        let chosen = ["代理", "自动", "AI", "流媒体", "其他", "更多"]
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: chosen)), ["代理", "自动", "AI", "流媒体"])
        XCTAssertFalse(MenuBarGroups.canShowMore(try groups(), chosen: ["代理", "自动", "AI", "流媒体"]))
        XCTAssertTrue(MenuBarGroups.canShowMore(try groups(), chosen: ["代理", "自动", "AI"]))
    }

    func testVanishedNamesAreIgnoredAndDoNotCountTowardsTheMaximum() throws {
        let chosen = ["已删除", "AI", "也没了", "流媒体", "代理"]
        XCTAssertEqual(names(MenuBarGroups.shown(try groups(), chosen: chosen)), ["代理", "AI", "流媒体"])
        XCTAssertTrue(MenuBarGroups.canShowMore(try groups(), chosen: chosen))
    }

    func testToggleStartsFromTheDefaultAndStoresTheResult() throws {
        let all = try groups()
        XCTAssertEqual(MenuBarGroups.toggled("AI", in: all, chosen: nil), ["代理"])
        XCTAssertEqual(MenuBarGroups.toggled("流媒体", in: all, chosen: nil), ["代理", "AI", "流媒体"])
    }

    func testToggleRefusesAFifthGroupAndKeepsVanishedNames() throws {
        let all = try groups()
        let full = ["代理", "自动", "AI", "流媒体"]
        XCTAssertEqual(MenuBarGroups.toggled("其他", in: all, chosen: full), full)
        XCTAssertEqual(MenuBarGroups.toggled("AI", in: all, chosen: ["已删除", "AI"]), ["已删除"])
    }

    // MARK: Settings: groups by name from the stored profile

    /// An older profile still has its region url-test groups next to the default's service groups.
    private func candidates(chosen: [String]? = nil) -> [MenuBarGroups.Candidate] {
        var profile = DefaultProfile.make().profile
        profile.groups.append(.init(name: "香港节点", type: .urlTest, filter: "HK", interval: 600, tolerance: 100))
        return MenuBarGroups.candidates(profile: profile, chosen: chosen)
    }

    func testSettingsOffersNodeSelectionAndTheProfileSelectGroupsOnly() {
        XCTAssertEqual(candidates().map(\.name), ["节点选择", "Claude", "OpenAI", "Gemini", "其他国外 AI", "国内 AI", "流媒体", "Telegram", "谷歌服务", "微软服务", "苹果服务"],
                       "no 自动选择 and none of the six region groups")
        XCTAssertEqual(MenuBarGroups.candidates(profile: nil, chosen: nil).map(\.name), ["节点选择"], "before a profile is loaded")
    }

    func testAnAutomaticGroupStaysListedWhileTheStoredChoiceNamesItSoItCanBeSwitchedOff() {
        let listed = candidates(chosen: ["节点选择", "自动选择", "香港节点"]).map(\.name)
        XCTAssertEqual(listed.prefix(2), ["节点选择", "自动选择"])
        XCTAssertTrue(listed.contains("香港节点"))
        XCTAssertFalse(candidates(chosen: ["节点选择"]).map(\.name).contains("香港节点"))
    }

    func testSettingsDefaultMatchesWhatThePanelShowsWithoutAChoice() {
        XCTAssertEqual(MenuBarGroups.shown(candidates(), chosen: nil).map(\.name), ["节点选择", "Claude"])
    }

    func testSettingsToggleStoresNamesAndStopsAtFour() {
        let list = candidates()
        XCTAssertEqual(MenuBarGroups.toggled("Claude", in: list, chosen: nil), ["节点选择"])
        var chosen = MenuBarGroups.toggled("流媒体", in: list, chosen: nil)
        XCTAssertEqual(chosen, ["节点选择", "Claude", "流媒体"])
        chosen = MenuBarGroups.toggled("Telegram", in: list, chosen: chosen)
        XCTAssertFalse(MenuBarGroups.canShowMore(list, chosen: chosen), "four are on")
        XCTAssertEqual(MenuBarGroups.toggled("谷歌服务", in: list, chosen: chosen), chosen, "a fifth is refused")
        XCTAssertEqual(MenuBarGroups.toggled("流媒体", in: list, chosen: chosen), ["节点选择", "Claude", "Telegram"])
    }

    // MARK: icon

    func testIconIsActiveOnlyWhileRouting() {
        XCTAssertEqual(MenuBarIcon(phase: .running, needsAttention: false), MenuBarIcon(active: true, badge: false))
        XCTAssertTrue(MenuBarIcon(phase: .starting, needsAttention: false).active)
        XCTAssertFalse(MenuBarIcon(phase: .stopped, needsAttention: false).active)
        XCTAssertFalse(MenuBarIcon(phase: .stopped, needsAttention: false).active)
        XCTAssertFalse(MenuBarIcon(phase: .stopping, needsAttention: false).active)
    }

    func testIconBadgeMeansTheOwnerIsNeeded() {
        let attention = MenuBarIcon(phase: .stopped, needsAttention: true)
        XCTAssertTrue(attention.badge)
        XCTAssertFalse(attention.active)
        XCTAssertTrue(MenuBarIcon(phase: .running, needsAttention: true).badge)
    }

    func testIconBadgeWhenTheCoreIsDownAndNotStarting() {
        func badge(_ runtime: ExtensionRuntimeStatus?, phase: RunPhase = .running) -> Bool {
            MenuBarIcon.coreNeedsAttention(phase: phase, runtime: runtime)
        }
        XCTAssertTrue(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动", coreStarting: false)))
        XCTAssertTrue(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false)), "an old extension never says it is starting")
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: true)), "preparing is transient")
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: true, paused: false, coreStarting: false)))
        XCTAssertFalse(badge(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: false), phase: .stopped))
        XCTAssertFalse(badge(nil))
    }

    // MARK: switch

    func testSwitchIsEnabledWithoutNodesOnlyWhileOn() {
        // No node: the switch cannot be turned on, but a running one can still be turned off, also mid-transition.
        XCTAssertFalse(RoutingSwitch.isEnabled(needsNodes: true, isOn: false))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: true, isOn: true))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: false, isOn: false))
        XCTAssertTrue(RoutingSwitch.isEnabled(needsNodes: false, isOn: true))
    }
}
