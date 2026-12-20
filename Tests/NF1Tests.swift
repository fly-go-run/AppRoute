import XCTest

/// NF1: the 节点 page is node-first. Policy groups stay in the engine; the default has no region groups, service groups hold every
/// node, and an existing profile only gains members.
final class NF1DefaultProfileTests: XCTestCase {
    func testTheDefaultHasNoRegionGroupsAndTenServiceGroupsHoldingEveryNode() {
        let (profile, rules) = DefaultProfile.make()
        XCTAssertEqual(profile.groups.map(\.name), ["Claude", "OpenAI", "Gemini", "其他国外 AI", "国内 AI", "流媒体", "Telegram", "谷歌服务", "微软服务", "苹果服务"])
        XCTAssertEqual(profile.groups.map(\.name), DefaultProfile.serviceGroups)
        XCTAssertTrue(profile.groups.allSatisfy { $0.type == .select && $0.filter == RoutingProfile.allNodesFilter })
        XCTAssertFalse(profile.groups.contains { $0.type == .urlTest }, "no region url-test groups")
        XCTAssertFalse(rules.contains("节点\n"), "no rule points at a region group")
    }

    func testServiceGroupsStartWhereTheyDidAndListNodeSelectionAutoAndDirect() {
        let groups = Dictionary(uniqueKeysWithValues: DefaultProfile.make().profile.groups.map { ($0.name, $0) })
        for name in ["Claude", "OpenAI", "Gemini"] {
            XCTAssertEqual(groups[name]?.initial, DefaultProfile.foreignAI, name)
            XCTAssertEqual(groups[name]?.members, [DefaultProfile.foreignAI, CoreDefaults.selectGroup, CoreDefaults.autoGroup, "DIRECT"], name)
        }
        for name in ["其他国外 AI", "流媒体", "Telegram", "谷歌服务"] {
            XCTAssertEqual(groups[name]?.initial, CoreDefaults.selectGroup, name)
            XCTAssertEqual(groups[name]?.members, [CoreDefaults.selectGroup, CoreDefaults.autoGroup, "DIRECT"], name)
        }
        for name in ["国内 AI", "微软服务", "苹果服务"] {
            XCTAssertEqual(groups[name]?.initial, "DIRECT", name)
            XCTAssertEqual(groups[name]?.members, ["DIRECT", CoreDefaults.selectGroup, CoreDefaults.autoGroup], name)
        }
    }

    func testTheSameRuleSetsRulesAndDNSAsBefore() {
        let (profile, rules) = DefaultProfile.make()
        XCTAssertEqual(profile.ruleSets.count, 22)
        XCTAssertEqual(profile.systemDNSDomains, ["+.apple.com", "+.icloud.com"])
        XCTAssertTrue(rules.contains("RULE-SET,geosite-anthropic,Claude"))
        XCTAssertTrue(rules.contains("RULE-SET,geosite-openai,OpenAI"))
        XCTAssertTrue(rules.contains("RULE-SET,geosite-gemini,Gemini"))
        XCTAssertTrue(rules.contains("RULE-SET,geosite-ai,其他国外 AI"))
        XCTAssertTrue(rules.contains("RULE-SET,geosite-ai-cn,国内 AI"))
        XCTAssertTrue(rules.hasSuffix("MATCH,节点选择\n"))
    }

    func testAFreshConfigurationNeedsNoMigration() {
        let configuration = ProxyConfiguration(providerConfiguration: nil)
        XCTAssertNil(ServiceRouting.migrate(configuration))
    }

    func testTheNameFilterNoticeIgnoresTheMatchAllFilter() {
        // `hasNameMatchedGroups` (the rename footnote) is about groups that pick nodes by name; a service group takes every node.
        XCTAssertEqual(RoutingProfile.allNodesFilter, ".*")
    }
}

final class NF1MigrationTests: XCTestCase {
    /// The built-in default as it was before NF1: region url-test groups, service groups that list them.
    private func legacy() -> RoutingProfile {
        var profile = DefaultProfile.make().profile
        let regions = DefaultProfile.regions.map { RoutingProfile.Group(name: $0.name, type: .urlTest, filter: $0.filter, interval: 600, tolerance: 100) }
        profile.groups = profile.groups.map { group in
            var old = group
            old.members = (DefaultProfile.directServiceGroups.contains(group.name) ? ["DIRECT"] : []) + [CoreDefaults.selectGroup] + regions.map(\.name)
            old.filter = nil
            return old
        } + regions
        return profile
    }

    private func configuration(_ profile: RoutingProfile) -> ProxyConfiguration {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = profile
        configuration.rules = "DOMAIN-SUFFIX,corp.example.com,香港节点\n" + DefaultProfile.make().rules
        configuration.policies = [AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/X.app"),
                                            displayName: "X", action: .proxy(target: "日本节点"), strict: true)]
        configuration.profile?.chains = [.init(node: "家宽", via: "香港节点")]
        return configuration
    }

    func testServiceGroupsGainEveryNodeAndKeepEveryMemberAndChoice() throws {
        let before = configuration(legacy())
        let after = try XCTUnwrap(ServiceRouting.migrate(before))
        let old = Dictionary(uniqueKeysWithValues: before.profile!.groups.map { ($0.name, $0) })
        for group in after.profile!.groups where DefaultProfile.serviceGroups.contains(group.name) {
            let was = try XCTUnwrap(old[group.name])
            XCTAssertEqual(Array(group.members.prefix(was.members.count)), was.members, "\(group.name): every member kept, in order")
            XCTAssertEqual(group.filter, RoutingProfile.allNodesFilter)
            XCTAssertEqual(group.initial, was.initial, "the choice is not rewritten")
            XCTAssertTrue(group.members.contains(CoreDefaults.autoGroup) && group.members.contains("DIRECT"))
            XCTAssertEqual(group.type, was.type)
        }
    }

    func testNothingElseChangesRoutingStaysTheSame() throws {
        let before = configuration(legacy())
        let after = try XCTUnwrap(ServiceRouting.migrate(before))
        XCTAssertEqual(after.rules, before.rules, "rule lines")
        XCTAssertEqual(after.policies, before.policies, "app targets and strict")
        XCTAssertEqual(after.profile?.chains, before.profile?.chains, "chains.via")
        XCTAssertEqual(after.profile?.ruleSets, before.profile?.ruleSets)
        XCTAssertEqual(after.profile?.systemDNSDomains, before.profile?.systemDNSDomains)
        XCTAssertEqual(after.pendingSelections, before.pendingSelections)
        XCTAssertEqual(after.outboundMode, before.outboundMode)
        // The region groups stay as they were and keep working (rules, an app and a chain point at them).
        XCTAssertEqual(after.profile?.groups.filter { $0.type == .urlTest }, before.profile?.groups.filter { $0.type == .urlTest })
        // The group list and order are the same: nothing is added or removed.
        XCTAssertEqual(after.profile?.groups.map(\.name), before.profile?.groups.map(\.name))
    }

    func testRunningItAgainChangesNothing() throws {
        let once = try XCTUnwrap(ServiceRouting.migrate(configuration(legacy())))
        XCTAssertNil(ServiceRouting.migrate(once))
    }

    func testAGroupTheOwnerShapedIsLeftAlone() {
        var profile = legacy()
        // 流媒体 lists a node by name and 谷歌服务 has its own filter: neither is the default's shape.
        profile.groups[2].members = [CoreDefaults.selectGroup, "香港 01"]
        profile.groups[4].filter = "HK"
        let after = ServiceRouting.migrate(configuration(profile))?.profile
        XCTAssertEqual(after?.groups[2], profile.groups[2])
        XCTAssertEqual(after?.groups[4], profile.groups[4])
        XCTAssertEqual(after?.groups[0].filter, RoutingProfile.allNodesFilter, "the others still migrate")
    }

    func testAGroupOfTheSameNameFromAnImportIsNotTakenForAService() {
        var profile = RoutingProfile(groups: [.init(name: "办公", type: .select, members: ["DIRECT", CoreDefaults.selectGroup])])
        XCTAssertNil(ServiceRouting.migrate(configuration(profile)), "not a built-in service group")
        profile.groups.append(.init(name: "Telegram", type: .select, members: ["香港 01 · q9w8e7r6", "DIRECT"]))
        XCTAssertNil(ServiceRouting.migrate(configuration(profile)), "a Telegram group with its own nodes is not the default's")
    }

    func testAProfileWithoutGroupsOrWithoutAProfileIsLeftAlone() {
        XCTAssertNil(ServiceRouting.migrate(configuration(RoutingProfile())))
        var none = ProxyConfiguration(providerConfiguration: ["rules": "MATCH,DIRECT"])
        none.profile = nil
        XCTAssertNil(ServiceRouting.migrate(none))
    }
}

final class NF1ServiceRowsTests: XCTestCase {
    private func row(_ name: String, current: Bool = false, group: Bool = false, delay: DelayState = .unknown) -> NodeRow {
        NodeRow(name: name, type: "VLESS", delay: delay, isCurrent: current, isTestable: !group && ProxyTypeLabel.builtinName(name) == nil, isGroup: group)
    }

    private func service(_ name: String, now: String, nodeNames: [String] = ["香港 01", "日本 01", "美国 01", "家宽"], resolved: String? = nil) -> GroupSnapshot {
        let rows = [row(CoreDefaults.selectGroup, current: now == CoreDefaults.selectGroup, group: true),
                    row(CoreDefaults.autoGroup, current: now == CoreDefaults.autoGroup, group: true),
                    row("DIRECT", current: now == "DIRECT")] + nodeNames.map { row($0, current: $0 == now) }
        return GroupSnapshot(name: name, kind: .selector, current: now, currentNode: resolved ?? now, currentDelay: .unknown, rows: rows)
    }

    func testRowsAreTheSevenServiceGroupsInOrderAndNothingElse() {
        let groups = [service("流媒体", now: "香港 01"), service("其他国外 AI", now: "美国 01"),
                      // A user-made or imported select group is a group, not a service.
                      GroupSnapshot(name: "公司网络", kind: .selector, current: "DIRECT", currentNode: "DIRECT", currentDelay: .unknown, rows: [row("DIRECT", current: true)]),
                      GroupSnapshot(name: "香港节点", kind: .urlTest, current: "香港 01", currentNode: "香港 01", currentDelay: .unknown, rows: [row("香港 01", current: true)]),
                      GroupSnapshot(name: CoreDefaults.selectGroup, kind: .selector, current: "香港 01", currentNode: "香港 01", currentDelay: .unknown, rows: [row("香港 01")])]
        XCTAssertEqual(ServiceRouting.rows(groups).map(\.name), ["其他国外 AI", "流媒体"])
    }

    func testOverviewPrioritisesExplicitChoicesAndShowsSharedAIOnlyOnce() {
        let services = DefaultProfile.specificForeignAIGroups.map { service($0, now: DefaultProfile.foreignAI, resolved: "美国 01") }
        var groups = services + [service(DefaultProfile.foreignAI, now: "美国 01"),
                                 service("流媒体", now: CoreDefaults.selectGroup),
                                 service("Telegram", now: CoreDefaults.selectGroup)]
        for index in services.indices {
            groups[index].rows.insert(row(DefaultProfile.foreignAI, current: true, group: true), at: 0)
        }
        XCTAssertEqual(ServiceRouting.featured(from: ServiceRouting.rows(groups)).map(\.name), ["其他国外 AI", "流媒体", "Telegram"])
        groups[2] = service("Gemini", now: "DIRECT")
        XCTAssertEqual(ServiceRouting.featured(from: ServiceRouting.rows(groups)).map(\.name), ["Gemini", "其他国外 AI", "流媒体"])
    }

    func testServiceRowsIgnoreNodeLatencyAndKeepTheirOrderWhenSwitchingToDirect() {
        var gemini = service("Gemini", now: DefaultProfile.foreignAI, resolved: "美国 01")
        gemini.rows.insert(row(DefaultProfile.foreignAI, current: true, group: true), at: 0)
        gemini.currentDelay = .milliseconds(160)
        let other = service(DefaultProfile.foreignAI, now: "美国 01")
        let rows = ServiceRouting.rows([other, gemini])
        XCTAssertEqual(rows.map(\.name), ["Gemini", "其他国外 AI"])
        XCTAssertEqual(rows.first?.targetIsGone, false)
        gemini.currentDelay = .timeout
        XCTAssertEqual(ServiceRouting.rows([other, gemini]), rows)
        gemini = service("Gemini", now: "DIRECT")
        let direct = ServiceRouting.rows([other, gemini])
        XCTAssertEqual(direct.map(\.name), rows.map(\.name))
        XCTAssertEqual(direct.first?.label, "直连")
    }

    func testTheClosedMenuReadsFollowDirectAutoOrTheNode() {
        XCTAssertEqual(ServiceRouting.row(for: service("其他国外 AI", now: CoreDefaults.selectGroup, resolved: "日本 01")).label, "跟随节点选择")
        XCTAssertEqual(ServiceRouting.row(for: service("其他国外 AI", now: "DIRECT")).label, "直连")
        XCTAssertEqual(ServiceRouting.row(for: service("其他国外 AI", now: CoreDefaults.autoGroup, resolved: "香港 01")).label, "自动选择")
        XCTAssertEqual(ServiceRouting.row(for: service("其他国外 AI", now: "美国 01")).label, NodeFlag.prefixed("美国 01"))
    }

    func testSpecificAIGroupOffersFollowForeignAIAsTopSpecial() {
        var claude = service("Claude", now: DefaultProfile.foreignAI, resolved: "美国 01")
        claude.rows.insert(row(DefaultProfile.foreignAI, current: true, group: true), at: 0)
        let built = ServiceRouting.row(for: claude)
        XCTAssertEqual(built.label, "跟随其他国外 AI")
        XCTAssertEqual(built.resolvedHelp, "当前节点：" + NodeFlag.prefixed("美国 01"))
        XCTAssertEqual(built.menu.specials.map(\.id), [DefaultProfile.foreignAI, CoreDefaults.selectGroup, "DIRECT", CoreDefaults.autoGroup])
        XCTAssertEqual(built.menu.specials.map(\.label), ["跟随其他国外 AI", "跟随节点选择", "直连", "自动选择"])
    }

    func testTheResolvedNodeIsATooltipForFollowAndAutoOnly() {
        XCTAssertEqual(ServiceRouting.row(for: service("其他国外 AI", now: CoreDefaults.selectGroup, resolved: "日本 01")).resolvedHelp,
                       "当前节点：" + NodeFlag.prefixed("日本 01"))
        XCTAssertNil(ServiceRouting.row(for: service("其他国外 AI", now: "美国 01")).resolvedHelp)
        XCTAssertNil(ServiceRouting.row(for: service("其他国外 AI", now: "DIRECT")).resolvedHelp)
    }

    func testTheMenuOffersFollowDirectAutoThenNodesByRegion() {
        let menu = ServiceRouting.row(for: service("其他国外 AI", now: "DIRECT")).menu
        XCTAssertEqual(menu.specials.map(\.id), [CoreDefaults.selectGroup, "DIRECT", CoreDefaults.autoGroup])
        XCTAssertEqual(menu.specials.map(\.label), ["跟随节点选择", "直连", "自动选择"])
        XCTAssertEqual(menu.regions.map(\.title), ["香港", "日本", "美国", "其他"])
        XCTAssertEqual(menu.regions.last?.options.map(\.id), ["家宽"])
    }

    func testAGroupThatLacksDirectDoesNotOfferIt() {
        var group = service("其他国外 AI", now: CoreDefaults.selectGroup)
        group.rows.removeAll { $0.name == "DIRECT" }
        XCTAssertEqual(ServiceRouting.row(for: group).menu.specials.map(\.id), [CoreDefaults.selectGroup, CoreDefaults.autoGroup])
    }

    func testARegionGroupAnOlderProfileChoseStaysSelectableButIsNotOffered() {
        var group = service("流媒体", now: "香港节点")
        group.rows.insert(row("香港节点", current: true, group: true), at: 1)
        let result = ServiceRouting.row(for: group)
        XCTAssertEqual(result.label, "香港节点", "the choice reads as itself")
        XCTAssertFalse(result.menu.specials.contains { $0.id == "香港节点" })
        XCTAssertFalse(result.menu.regions.flatMap(\.options).contains { $0.id == "香港节点" })
    }

    func testAChoiceThePinnedNodeLeftIsMarkedGone() {
        var group = service("其他国外 AI", now: "美国 01")
        XCTAssertFalse(ServiceRouting.row(for: group).targetIsGone)
        group.rows.removeAll { $0.name == "美国 01" }
        let row = ServiceRouting.row(for: group)
        XCTAssertTrue(row.targetIsGone)
        XCTAssertEqual(row.label, NodeFlag.prefixed("美国 01"), "still reads what it was set to")
    }

    func testANotLoadedOrEmptyGroupHasNoRow() {
        let hollow = GroupSnapshot(name: "其他国外 AI", kind: .selector, current: nil, currentNode: nil, currentDelay: .unknown, rows: [], availability: .empty)
        let notLoaded = GroupSnapshot(name: "流媒体", kind: .selector, current: nil, currentNode: nil, currentDelay: .unknown, rows: [], availability: .notLoaded)
        XCTAssertTrue(ServiceRouting.rows([hollow, notLoaded]).isEmpty)
    }

    func testForeignAISplitMigrationRenamesPreservesChoicesAndInsertsSpecificAI() throws {
        var oldProfile = DefaultProfile.make().profile
        oldProfile.groups.removeAll { DefaultProfile.specificForeignAIGroups.contains($0.name) }
        oldProfile.groups[0].name = "国外 AI"
        oldProfile.ruleSets.removeAll { ["geosite-anthropic", "geosite-openai", "geosite-gemini"].contains($0.name) }
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.profile = oldProfile
        config.rules = "# AppRoute 内置默认规则\nRULE-SET,geosite-ai-cn,国内 AI\nRULE-SET,geosite-ai,国外 AI\nMATCH,节点选择\n"
        config.policies = [
            AppPolicy(match: .bundle(identifier: "com.example.a", path: "/A.app"), displayName: "A", action: .proxy(target: "国外 AI")),
            AppPolicy(match: .bundle(identifier: "com.example.b", path: "/B.app"), displayName: "B", action: .proxy(target: "国外 AI · 可回退")),
        ]
        config.pendingSelections = ["国外 AI": "美国 01"]

        let migrated = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(config))
        XCTAssertEqual(migrated.profile?.groups.prefix(4).map(\.name), ["Claude", "OpenAI", "Gemini", "其他国外 AI"])
        XCTAssertEqual(migrated.profile?.groups[0].initial, "其他国外 AI")
        XCTAssertEqual(migrated.pendingSelections["其他国外 AI"], "美国 01")
        XCTAssertNil(migrated.pendingSelections["国外 AI"])
        XCTAssertEqual(migrated.policies.map(\.action), [.proxy(target: "其他国外 AI"), .proxy(target: "其他国外 AI · 可回退")])
        XCTAssertTrue(migrated.rules.contains("RULE-SET,geosite-anthropic,Claude\nRULE-SET,geosite-openai,OpenAI\nRULE-SET,geosite-gemini,Gemini\nRULE-SET,geosite-ai,其他国外 AI"))
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(migrated), "idempotent")

        // Skipped when user has a node with one of the new names.
        config.shareLinks = "vless://a@b:1#Claude"
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(config))

        // Remembered live selection carries over into pendingSelections when no pending choice exists.
        var fromLive = config
        fromLive.shareLinks = ""
        fromLive.pendingSelections = [:]
        let migratedLive = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(fromLive, rememberedForeignAI: "美国 02"))
        XCTAssertEqual(migratedLive.pendingSelections["其他国外 AI"], "美国 02")

        // Customised geosite-ai target (e.g. REJECT) is preserved on the newly inserted AI rule lines so blocking is never bypassed.
        var blocked = fromLive
        blocked.rules = "# AppRoute 内置默认规则\nRULE-SET,geosite-ai-cn,国内 AI\nRULE-SET,geosite-ai,REJECT\nMATCH,节点选择\n"
        let migratedBlocked = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(blocked))
        XCTAssertTrue(migratedBlocked.rules.contains("RULE-SET,geosite-anthropic,REJECT\nRULE-SET,geosite-openai,REJECT\nRULE-SET,geosite-gemini,REJECT\nRULE-SET,geosite-ai,REJECT"))

        // When rules have no geosite-ai line (e.g. Clash replaced the rules section), rename only and do not create orphan AI groups.
        var clashRules = fromLive
        clashRules.rules = "DOMAIN-SUFFIX,example.com,国外 AI\nMATCH,节点选择\n"
        let migratedClash = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(clashRules))
        XCTAssertEqual(migratedClash.profile?.groups.first?.name, "其他国外 AI")
        XCTAssertFalse(migratedClash.profile?.groups.contains { DefaultProfile.specificForeignAIGroups.contains($0.name) } ?? true)
        XCTAssertTrue(migratedClash.rules.contains("DOMAIN-SUFFIX,example.com,其他国外 AI"))

        // When split was skipped, legacy 「国外 AI」 stays visible in ServiceRouting.rows and protected in PolicyGroupList.
        let legacyGroups = [service("国外 AI", now: "美国 01"), service("流媒体", now: "香港 01")]
        XCTAssertEqual(ServiceRouting.rows(legacyGroups).map(\.name), ["国外 AI", "流媒体"])
        XCTAssertNil(ProfileGroupEdit.deleting("国外 AI", from: config), "legacy foreign-AI stays protected when split was skipped")
    }

    func testBrowserIdentityDetection() {
        let chrome = AppIdentity(bundlePath: "/Applications/Google Chrome.app", bundleIdentifier: "com.google.Chrome", name: "Google Chrome", executablePath: nil)
        let safari = AppIdentity(bundlePath: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app", bundleIdentifier: "com.apple.Safari", name: "Safari", executablePath: nil)
        let arc = AppIdentity(bundlePath: "/Applications/Arc.app", bundleIdentifier: "company.thebrowser.Browser", name: "Arc", executablePath: nil)
        let claude = AppIdentity(bundlePath: "/Applications/Claude.app", bundleIdentifier: "com.anthropic.claudefordesktop", name: "Claude", executablePath: nil)
        XCTAssertTrue(chrome.isBrowser)
        XCTAssertTrue(safari.isBrowser)
        XCTAssertTrue(arc.isBrowser)
        XCTAssertFalse(claude.isBrowser)
    }
}

final class NF1PolicyGroupListTests: XCTestCase {
    private func snapshot(_ name: String, _ kind: PolicyGroupKind, current: String? = "香港 01", availability: GroupSnapshot.Availability = .available) -> GroupSnapshot {
        GroupSnapshot(name: name, kind: kind, current: current, currentNode: current, currentDelay: .unknown,
                      rows: availability == .available ? [NodeRow(name: "香港 01", type: "VLESS", delay: .unknown, isCurrent: true, isTestable: true)] : [],
                      availability: availability)
    }

    func testEveryGroupIsListedWithItsTypeAndCurrentMember() {
        let profile = RoutingProfile(groups: [.init(name: "其他国外 AI", type: .select), .init(name: "香港节点", type: .urlTest, filter: "HK"),
                                              .init(name: "办公", type: .select)])
        let groups = [snapshot(CoreDefaults.selectGroup, .selector), snapshot(CoreDefaults.autoGroup, .urlTest), snapshot("其他国外 AI", .selector),
                      snapshot("香港节点", .urlTest), snapshot("办公", .selector, current: "DIRECT")]
        let rows = PolicyGroupList.rows(groups, profile: profile)
        XCTAssertEqual(rows.map(\.name), [CoreDefaults.selectGroup, CoreDefaults.autoGroup, "其他国外 AI", "香港节点", "办公"])
        XCTAssertEqual(rows.map(\.kind), ["手动选择", "自动选择", "手动选择", "自动选择", "手动选择"])
        XCTAssertEqual(rows.last?.current, "直连")
        // Only what the owner or an import made can be deleted: not the built-in two, not a service group.
        XCTAssertEqual(rows.map(\.isDeletable), [false, false, false, true, true])
    }

    func testAHollowGroupHasNothingToOpen() {
        let rows = PolicyGroupList.rows([snapshot("台湾节点", .urlTest, current: nil, availability: .empty)],
                                        profile: RoutingProfile(groups: [.init(name: "台湾节点", type: .urlTest, filter: "TW")]))
        XCTAssertTrue(rows[0].isEmpty)
        XCTAssertNil(rows[0].current)
    }

    func testDeletingAGroupLeavesItsPlaceInNoMemberListAndNoImport() throws {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = RoutingProfile(
            groups: [.init(name: "A", type: .select, members: ["B", "DIRECT"]), .init(name: "B", type: .select, members: ["DIRECT"]),
                     .init(name: "其他国外 AI", type: .select, members: [CoreDefaults.selectGroup])],
            localSources: [.init(id: "q9w8e7r6", name: "x.yaml", groups: ["A", "B"])])
        let edited = try XCTUnwrap(ProfileGroupEdit.deleting("B", from: configuration))
        XCTAssertEqual(edited.profile?.groups.map(\.name), ["A", "其他国外 AI"])
        XCTAssertEqual(edited.profile?.groups[0].members, ["DIRECT"])
        XCTAssertEqual(edited.profile?.localSources[0].groups, ["A"])
        XCTAssertNil(ProfileGroupEdit.deleting("其他国外 AI", from: configuration), "a service group stays")
        XCTAssertNil(ProfileGroupEdit.deleting("不存在", from: configuration))
    }

    func testAGroupAnotherGroupListsCannotBeDeleted() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = RoutingProfile(groups: [.init(name: "A", type: .select, members: ["B", "DIRECT"], initial: "B"),
                                                        .init(name: "B", type: .select, members: ["DIRECT"]),
                                                        .init(name: "C", type: .select, members: ["B"])])
        configuration.rules = "DOMAIN-SUFFIX,corp.example.com,A\nMATCH,节点选择\n"
        XCTAssertEqual(ProfileGroupEdit.holders(of: "B", in: configuration.profile), ["A", "C"])
        XCTAssertEqual(ProfileGroupEdit.refusal(deleting: "B", from: configuration), "策略组 A、C 包含此策略组。")
        XCTAssertNotNil(ProfileGroupEdit.refusal(deleting: "A", from: configuration), "the rule names A")
    }

    func testARuleOrAHolderRefusesButAnAppAloneDoesNot() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = RoutingProfile(groups: [.init(name: "办公", type: .select, members: ["DIRECT"])])
        configuration.rules = "DOMAIN-SUFFIX,corp.example.com,办公\n"
        XCTAssertEqual(ProfileGroupEdit.refusal(deleting: "办公", from: configuration), "规则 *.corp.example.com 指向此策略组，删除后配置无法生效。")
        configuration.rules = "MATCH,节点选择\n"
        configuration.policies = [AppPolicy(match: .bundle(identifier: "a.b", path: "/Applications/B.app"), displayName: "B", action: .proxy(target: "办公"))]
        XCTAssertNil(ProfileGroupEdit.refusal(deleting: "办公", from: configuration), "an app only loses its target, which the confirmation says")
    }

    func testTheDeleteConfirmationSaysWhatPointsAtTheGroup() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = RoutingProfile(groups: [.init(name: "办公", type: .select)])
        configuration.rules = "DOMAIN-SUFFIX,corp.example.com,办公\n"
        configuration.policies = [AppPolicy(match: .bundle(identifier: "a.b", path: "/Applications/B.app"), displayName: "B", action: .proxy(target: "办公"))]
        let found = NodeReferences.find(["办公"], policies: configuration.policies, rulesText: configuration.rules, profile: configuration.profile)
        XCTAssertEqual(found.deletionSentences(multiple: false, noun: "策略组"),
                       ["B 使用此策略组，删除后会被拦截。", "规则 *.corp.example.com 指向此策略组，删除后配置无法生效。"])
    }
}

/// Choosing a special tile: 节点选择's choice is 自动选择 or a group, the tile is the current one and the node under it is not a
/// manual pick (NF1).
@MainActor
final class NF1SelectionTests: XCTestCase {
    private func response(now: String) throws -> ProxiesResponse {
        let json = """
        {"proxies": {
          "节点选择": {"name":"节点选择","type":"Selector","now":"\(now)","all":["自动选择","香港 01","日本 01","DIRECT"]},
          "自动选择": {"name":"自动选择","type":"URLTest","now":"日本 01","all":["香港 01","日本 01"]},
          "香港 01": {"name":"香港 01","type":"Vless"}, "日本 01": {"name":"日本 01","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        return try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
    }

    private struct API: ControllerAPI {
        var response: ProxiesResponse
        func proxies() async throws -> ProxiesResponse { response }
        func select(group: String, node: String) async throws {}
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { .init(connections: []) }
        func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
        func updateRuleProvider(name: String) async throws {}
    }

    func testAnAutomaticGroupAsTheChoiceIsTheSelectedTileAndShowsItsNode() async throws {
        let store = NodeStore()
        await store.refresh(api: API(response: try response(now: "自动选择")))
        let home = try XCTUnwrap(store.groups.first { $0.name == CoreDefaults.selectGroup })
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        let tiles = home.rows.map { NodeTile.make($0, groups: store.groups, protocols: index, showsDelay: true) }
        let auto = try XCTUnwrap(tiles.first { $0.id == "自动选择" })
        XCTAssertTrue(auto.isCurrent)
        XCTAssertEqual(auto.kind, .group)
        XCTAssertEqual(auto.resolved, "日本 01", "its secondary line is the node it resolves to")
        XCTAssertFalse(try XCTUnwrap(tiles.first { $0.id == "日本 01" }).isCurrent, "never drawn as a manual pick of that node")
    }

    func testChoosingADirectOrNodeTileSwitchesNodeSelectionLive() async throws {
        let store = NodeStore()
        let api = API(response: try response(now: "自动选择"))
        await store.refresh(api: api)
        store.switchTo("香港 01", in: CoreDefaults.selectGroup, api: api)
        XCTAssertEqual(store.groups.first { $0.name == CoreDefaults.selectGroup }?.current, "香港 01", "the tile updates at once")
        store.switchTo("DIRECT", in: CoreDefaults.selectGroup, api: api)
        XCTAssertEqual(store.groups.first { $0.name == CoreDefaults.selectGroup }?.current, "DIRECT")
        store.switchTo("自动选择", in: CoreDefaults.selectGroup, api: api)
        XCTAssertEqual(store.groups.first { $0.name == CoreDefaults.selectGroup }?.current, "自动选择")
    }

    private struct FailingAPI: ControllerAPI {
        var response: ProxiesResponse
        func proxies() async throws -> ProxiesResponse { response }
        func select(group: String, node: String) async throws { throw URLError(.cannotConnectToHost) }
        func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
        func connections() async throws -> ConnectionsResponse { .init(connections: []) }
        func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
        func updateRuleProvider(name: String) async throws {}
    }

    func testAFailedSwitchSaysSoAndPutsTheRealChoiceBack() async throws {
        let store = NodeStore()
        let api = FailingAPI(response: try response(now: "自动选择"))
        await store.refresh(api: api)
        store.switchTo("香港 01", in: CoreDefaults.selectGroup, api: api)
        XCTAssertEqual(store.groups.first { $0.name == CoreDefaults.selectGroup }?.current, "香港 01", "optimistic at once")
        for _ in 0..<100 where store.actionError == nil || store.groups.first(where: { $0.name == CoreDefaults.selectGroup })?.current != "自动选择" {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNotNil(store.actionError, "the pages show it")
        XCTAssertEqual(store.groups.first { $0.name == CoreDefaults.selectGroup }?.current, "自动选择", "reverted to what the core really uses")
    }

    func testChoosingWhileOffKeepsTheChoiceForTheNextStart() throws {
        let seed = RememberedGroups(live: try response(now: "自动选择").policyGroups())
        let store = NodeStore(seed: seed)
        XCTAssertTrue(store.chooseRemembered("香港 01", in: CoreDefaults.selectGroup))
        XCTAssertEqual(store.remembered.first { $0.name == CoreDefaults.selectGroup }?.current, "香港 01")
    }
}

final class ForeignAIUpgradeTests: XCTestCase {
    private func legacy() -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: nil)
        let original = DefaultProfile.make(legacyAI: true)
        config.profile = original.profile
        config.rules = original.rules
        return config
    }

    func testNestedSelectionAndRollback() throws {
        var config = legacy()
        config.profile?.groups.append(.init(name: "办公", type: .select, members: ["国外 AI", "DIRECT"], initial: "国外 AI"))
        config.pendingSelections = ["办公": "国外 AI", "国外 AI": "US", "其他": "DIRECT"]
        config.lastGood = config.snapshot
        let migrated = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(config))
        XCTAssertEqual(migrated.profile?.groups.last?.members, ["其他国外 AI", "DIRECT"])
        XCTAssertEqual(migrated.profile?.groups.last?.initial, "其他国外 AI")
        XCTAssertEqual(migrated.pendingSelections, ["办公": "其他国外 AI", "其他国外 AI": "US", "其他": "DIRECT"])
        XCTAssertEqual(migrated.lastGood, migrated.snapshot)
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(migrated))
    }

    func testRepairAlreadyRenamedProfileOnlyWhenReferenceIsDangling() throws {
        var c = ProxyConfiguration(providerConfiguration: nil)
        c.profile?.groups.append(.init(name: "办公", type: .select, members: ["国外 AI", "DIRECT"], initial: "国外 AI"))
        c.lastGood = c.snapshot
        let repaired = try XCTUnwrap(ServiceRouting.migrateForeignAISplit(c))
        XCTAssertEqual(repaired.profile?.groups.last?.members, ["其他国外 AI", "DIRECT"])
        XCTAssertEqual(repaired.rules, c.rules)
        XCTAssertEqual(repaired.lastGood, repaired.snapshot)
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(repaired))
        c.shareLinks = "trojan://demo@example.org:443?remarks=国外+AI"
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(c))
    }

    func testCollisionViaRemarksAndVMessNameProtectsBothSnapshots() throws {
        var config = legacy()
        let vmess = Data(#"{"ps":"OpenAI"}"#.utf8).base64EncodedString()
        for link in ["trojan://demo@example.org:443?remarks=%43laude", "socks://example.org:1080?remarks=其他国外+AI",
                     "vmess://\(vmess)#other", "trojan://demo@example.org:443#Gemini"] {
            config.shareLinks = link
            XCTAssertNil(ServiceRouting.migrateForeignAISplit(config))
            config.lastGood = config.snapshot
            config.shareLinks = ""
            XCTAssertNil(ServiceRouting.migrateForeignAISplit(config))
            config.lastGood = nil
        }
        config.shareLinks = "trojan://demo@example.org:443?remarks=Claude#Other"
        XCTAssertNotNil(ServiceRouting.migrateForeignAISplit(config))
    }

    func testMissingProfileRestoresLegacyRulesAndPreservesConflictingNode() throws {
        var c = legacy()
        c.profile = nil
        let migrated = try XCTUnwrap(ProfileMigration.migrate(c)).configuration
        XCTAssertEqual(migrated.profile, DefaultProfile.make().profile)
        XCTAssertEqual(migrated.rules, DefaultProfile.make().rules)
        c.shareLinks = "trojan://demo@example.org:443?remarks=Claude"
        let kept = try XCTUnwrap(ProfileMigration.migrate(c)).configuration
        XCTAssertEqual(kept.profile, DefaultProfile.make(legacyAI: true).profile)
        XCTAssertEqual(kept.rules, c.rules)
    }

    func testCustomAndImportedAISelectorsRemainEditable() throws {
        var c = legacy()
        c.profile?.groups.append(.init(name: "OpenAI", type: .select, members: ["DIRECT"]))
        XCTAssertNil(ServiceRouting.migrate(c))
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(c))
        XCTAssertNotNil(ProfileGroupEdit.deleting("OpenAI", from: c))
        c.profile?.localSources = [.init(id: "q9w8e7r6", name: "source.yaml", groups: ["国外 AI"])]
        c.profile?.groups.removeAll { $0.name == "OpenAI" }
        XCTAssertNil(ServiceRouting.migrateForeignAISplit(c))
        XCTAssertNil(ServiceRouting.migrate(c))
        XCTAssertFalse(ServiceRouting.isService("国外 AI", in: try XCTUnwrap(c.profile)))
    }

    func testImportedMenuMovesOnlyWhenGroupMigrates() {
        let current = ProxyConfiguration(providerConfiguration: nil)
        var doc = ConfigurationDocument.make(from: legacy(), enhancedMode: false,
                                             menuBarGroups: ["国外 AI", "AI", "其他国外 AI"], includeSecrets: true, appVersion: "0.1.1")
        let plan = doc.importPlan(replacing: current)
        XCTAssertEqual(plan.menuBarGroups, ["其他国外 AI", "AI"])
        let options = MenuBarGroups.candidates(profile: plan.configuration.profile, chosen: plan.menuBarGroups)
        XCTAssertEqual(MenuBarGroups.shown(options, chosen: plan.menuBarGroups).map(\.name), ["其他国外 AI"])
        doc.shareLinks = "trojan://demo@example.org:443?remarks=Claude"
        XCTAssertEqual(doc.importPlan(replacing: current).menuBarGroups, doc.menuBarGroups)
    }
}
