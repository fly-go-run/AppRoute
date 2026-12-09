import XCTest

/// RS0: a rules / profile candidate is checked before anything is stored.
@MainActor
final class ConfigurationCommitTests: XCTestCase {
    private struct StoreFailure: Error {}

    private func base(rules: String = "DOMAIN,a.example,DIRECT\nMATCH,节点选择") -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.shareLinks = "trojan://pw@hk.example.com:443#HK\ntrojan://pw@jp.example.com:443#JP"
        config.profile = RoutingProfile(groups: [.init(name: "流媒体", type: .select, members: ["节点选择", "DIRECT"])])
        config.rules = rules
        return config
    }

    private final class Store {
        var persisted: [ProxyConfiguration] = []
        var undone: [ProxyConfiguration] = []
    }

    private func run(_ candidate: ProxyConfiguration, over current: ProxyConfiguration, core: ConfigurationCommit.CoreVerdict,
                     store: Store = Store(), coreAsked: ((ProxyConfiguration) -> Void)? = nil) async throws -> ConfigurationCommit.Result {
        try await ConfigurationCommit.run(candidate, replacing: current, apply: { coreAsked?($0); return core },
                                          persist: { store.persisted.append($0) }, undo: { store.undone.append($0) })
    }

    // MARK: the core refuses

    func testCoreRejectionStoresNothingAndReturnsTheReason() async throws {
        let current = base()
        var candidate = current
        candidate.rules = "DOMAIN,a.example,DIRECT\nDOMAIN-REGEX,(,DIRECT\nMATCH,节点选择"
        let store = Store()
        let result = try await run(candidate, over: current, core: .refused("第 2 行规则无效"), store: store)
        XCTAssertEqual(result, .refused("第 2 行规则无效"))
        XCTAssertTrue(store.persisted.isEmpty, "a refused candidate never reaches the store")
    }

    func testAcceptedByTheCoreIsStoredAndClearsTheOlderVersion() async throws {
        var current = base()
        current.lastGood = .init(rules: "MATCH,DIRECT", profile: nil, shareLinks: "")
        var candidate = current
        candidate.rules += "\nDOMAIN,b.example,DIRECT"
        let store = Store()
        let result = try await run(candidate, over: current, core: .applied, store: store)
        guard case let .committed(stored, applied) = result else { return XCTFail("refused") }
        XCTAssertEqual(stored.rules, candidate.rules)
        XCTAssertNil(stored.lastGood, "the core took this version: nothing older is needed")
        XCTAssertEqual(store.persisted, [stored])
        XCTAssertTrue(applied, "the core holds it already: nothing is sent again")
    }

    func testStoringFailsThenNothingIsCommitted() async {
        let current = base()
        var candidate = current
        candidate.rules = "MATCH,DIRECT"
        do {
            _ = try await ConfigurationCommit.run(candidate, replacing: current, apply: { _ in .applied }, persist: { _ in throw StoreFailure() }, undo: { _ in })
            XCTFail("the failure was swallowed")
        } catch {
            XCTAssertTrue(error is StoreFailure)
        }
    }

    // MARK: the app's own check

    func testBadTargetAndBadSyntaxAreRefusedWithoutAskingTheCore() async throws {
        let current = base()
        for (rules, line) in [("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,没有这个节点\nMATCH,节点选择", 2),
                              ("NOT-A-RULE,a.example,DIRECT\nMATCH,节点选择", 1),
                              ("DOMAIN,a.example\nMATCH,节点选择", 1),
                              ("DOMAIN,a.example,DIRECT\nRULE-SET,missing,DIRECT\nMATCH,节点选择", 2),
                              ("MATCH", 1)] {
            var candidate = current
            candidate.rules = rules
            let store = Store()
            let result = try await run(candidate, over: current, core: .applied, store: store, coreAsked: { _ in XCTFail("asked the core about \(rules)") })
            XCTAssertEqual(result, .refused("第 \(line) 行规则无效"), rules)
            XCTAssertTrue(store.persisted.isEmpty)
        }
    }

    func testTheLineNumberCountsTheAppPolicyBlockLikeTheCoreDoes() async throws {
        var current = base()
        current.policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/A.app"), displayName: "A", action: .block)]
        var candidate = current
        candidate.rules = "DOMAIN,a.example,DIRECT\nDOMAIN,b.example,没有这个节点\nMATCH,节点选择"
        let result = try await run(candidate, over: current, core: .applied)
        guard case let .refused(message) = result, let number = RulesDocument.coreLineNumber(in: message) else { return XCTFail("\(result)") }
        let composed = RoutingRules.compose(policies: current.policies, userRules: candidate.rules).components(separatedBy: "\n")
        XCTAssertTrue(composed[number - 1].hasPrefix("DOMAIN,b.example"), "N is the line in the text the core receives")
        // And the page maps it back to the row.
        XCTAssertEqual(RulesDocument(parsing: candidate.rules).owner(ofCoreLine: number, policies: current.policies), .custom(id: 1))
    }

    func testTargetsOnlyTheCoreCanKnowAreNotRefused() async throws {
        var current = base()
        current.profile?.subscriptions = [.init(id: "sub1", name: "机场")]
        var candidate = current
        candidate.rules = "DOMAIN,a.example,香港 01 @sub1\nMATCH,节点选择" // a node the app has never seen
        let result = try await run(candidate, over: current, core: .notApplied)
        guard case .committed = result else { return XCTFail("\(result)") }
    }

    func testARuleThatWasAlreadyWrongDoesNotBlockAnUnrelatedEdit() async throws {
        var current = base(rules: "DOMAIN,a.example,已经不存在\nMATCH,节点选择")
        current.lastGood = nil
        var candidate = current
        candidate.rules += "\nDOMAIN,b.example,DIRECT"
        let result = try await run(candidate, over: current, core: .notApplied)
        guard case .committed = result else { return XCTFail("\(result)") }
    }

    func testRemovingANodeARuleNamesIsRefused() async throws {
        var current = base(rules: "DOMAIN,a.example,JP\nMATCH,节点选择")
        current.lastGood = nil
        var candidate = current
        candidate.shareLinks = "trojan://pw@hk.example.com:443#HK"
        let result = try await run(candidate, over: current, core: .notApplied)
        XCTAssertEqual(result, .refused("第 1 行规则无效"))
    }

    func testTheBuiltInDefaultPassesTheAppCheck() {
        let made = DefaultProfile.make()
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.rules = made.rules
        config.profile = made.profile
        config.shareLinks = "trojan://pw@hk.example.com:443#HK"
        XCTAssertTrue(ConfigurationCheck.problems(in: config).isEmpty, "\(ConfigurationCheck.problems(in: config))")
        // Also with an app policy block and the default plus custom lines in front.
        config.rules = "DOMAIN-SUFFIX,example.com,流媒体\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nPROCESS-NAME,curl,REJECT\n" + made.rules
        XCTAssertTrue(ConfigurationCheck.problems(in: config).isEmpty)
    }

    func testPolicyAndModeChangesAreNotChecked() async throws {
        let current = base(rules: "NOT-A-RULE\nMATCH,DIRECT") // already wrong, stored long ago
        var candidate = current
        candidate.policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/A.app"), displayName: "A", action: .block)]
        candidate.outboundMode = .global
        let result = try await run(candidate, over: current, core: .refused("never asked"), coreAsked: { _ in XCTFail("asked") })
        guard case .committed = result else { return XCTFail("\(result)") }
    }

    // MARK: last good

    func testACandidateOnlyTheAppCheckedKeepsTheLastVersionTheCoreTook() async throws {
        let current = base()
        var candidate = current
        candidate.rules = "DOMAIN,b.example,DIRECT\nMATCH,节点选择"
        guard case let .committed(first, _) = try await run(candidate, over: current, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertEqual(first.lastGood, current.snapshot)

        // A second off-state edit still falls back to the version a core took, not to the unproven first edit.
        var second = first
        second.rules = "DOMAIN,c.example,DIRECT\nMATCH,节点选择"
        guard case let .committed(next, _) = try await run(second, over: first, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertEqual(next.lastGood, current.snapshot)

        // Back to what the core took: nothing left to fall back to.
        var back = next
        back.rules = current.rules
        guard case let .committed(restored, _) = try await run(back, over: next, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertNil(restored.lastGood)
    }

    func testTheEditorsCopyNeverSetsTheBookkeeping() async throws {
        let current = base()
        var candidate = current
        candidate.rules = "MATCH,DIRECT"
        candidate.lastGood = .init(rules: "garbage", profile: nil, shareLinks: "")
        guard case let .committed(stored, _) = try await run(candidate, over: current, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertEqual(stored.lastGood?.rules, current.rules)
    }

    func testLastGoodSurvivesTheStoredForm() {
        var config = base()
        config.lastGood = .init(rules: "MATCH,DIRECT", profile: RoutingProfile(groups: []), shareLinks: "trojan://x@h:1#a", localSources: ["l1": "proxies: []"], secretURLs: ["s1": "https://example.com/sub"])
        let stored = config.providerConfiguration
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: stored).lastGood, config.lastGood)
        config.lastGood = nil
        XCTAssertNil(config.providerConfiguration[CoreConfigurationKey.lastGoodRules], "a configuration without one is stored as before")
        XCTAssertNil(config.providerConfiguration[CoreConfigurationKey.lastGoodProfile])
    }

    func testAStartThatRefusesTheRulesFallsBackToTheLastVersion() {
        var current = base(rules: "DOMAIN,bad.example,没有这个节点\nMATCH,节点选择")
        current.lastGood = .init(rules: "MATCH,DIRECT", profile: nil, shareLinks: "trojan://pw@old.example.com:443#Old")
        let restored = ConfigurationCommit.fallback(from: current, coreError: "第 1 行规则无效")
        XCTAssertEqual(restored?.rules, "MATCH,DIRECT")
        XCTAssertNil(restored?.profile)
        XCTAssertNil(restored?.lastGood)
        XCTAssertEqual(restored?.shareLinks, "trojan://pw@old.example.com:443#Old", "the nodes the rules depend on go back with them")
        // Other start failures are not a rules problem; nothing to fall back to is nothing to do.
        XCTAssertNil(ConfigurationCommit.fallback(from: current, coreError: "内核未能启动"))
        XCTAssertNil(ConfigurationCommit.fallback(from: current, coreError: nil))
        XCTAssertNil(ConfigurationCommit.fallback(from: base(), coreError: "第 1 行规则无效"))
    }

    // MARK: the extension's answer

    func testACoreThatTookTheCandidateIsPutBackWhenStoringFails() async {
        let current = base()
        var candidate = current
        candidate.rules = "MATCH,DIRECT"
        let store = Store()
        do {
            _ = try await ConfigurationCommit.run(candidate, replacing: current, apply: { _ in .applied }, persist: { _ in throw StoreFailure() },
                                                  undo: { store.undone.append($0) })
            XCTFail("the failure was swallowed")
        } catch {
            XCTAssertEqual(store.undone, [current], "the core is handed the version that is still stored")
        }
        // A core that never took it has nothing to put back.
        let untouched = Store()
        _ = try? await ConfigurationCommit.run(candidate, replacing: current, apply: { _ in .notApplied }, persist: { _ in throw StoreFailure() },
                                               undo: { untouched.undone.append($0) })
        XCTAssertTrue(untouched.undone.isEmpty)
    }

    func testInGlobalAndDirectModeTheNodesAreStillProvedButNotTheUserRules() async throws {
        for mode in [OutboundMode.global, .direct] {
            var current = base()
            current.outboundMode = mode
            current.lastGood = .init(rules: "MATCH,DIRECT", profile: nil, shareLinks: current.shareLinks)
            var candidate = current
            candidate.rules = "DOMAIN,b.example,DIRECT\nMATCH,节点选择"
            let store = Store()
            nonisolated(unsafe) var asked = 0
            let result = try await run(candidate, over: current, core: .applied, store: store, coreAsked: { _ in asked += 1 })
            guard case let .committed(stored, applied) = result else { return XCTFail("\(result)") }
            XCTAssertEqual(asked, 1, "the configuration is still handed to the core in \(mode)")
            XCTAssertTrue(applied)
            XCTAssertEqual(stored.lastGood, current.lastGood, "the older version is kept: nothing proved the user rules")
            // The app's own check still runs on the rules.
            candidate.rules = "NOT-A-RULE,x,DIRECT"
            let refused = try await run(candidate, over: current, core: .applied)
            XCTAssertEqual(refused, .refused("第 1 行规则无效"))
        }
    }

    func testInGlobalModeANodeTheCoreRefusesIsNotStored() async throws {
        var current = base(rules: "MATCH,节点选择")
        current.outboundMode = .global
        var candidate = current
        candidate.shareLinks = "vless://11111111-1111-1111-1111-111111111111@hk.example.com:443?security=reality&pbk=bad#HK" // the only node
        let store = Store()
        let result = try await run(candidate, over: current, core: .refused("配置未能应用"), store: store)
        XCTAssertEqual(result, .refused("配置未能应用"))
        XCTAssertTrue(store.persisted.isEmpty, "nothing is stored")
    }

    func testTheSnapshotIsOneRestorableVersion() async throws {
        // Off: a node used by a rule is renamed (nodes, rules and the app policy that points at it move together)...
        var old = base(rules: "DOMAIN,a.example,JP\nMATCH,节点选择")
        old.policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/A.app"), displayName: "A", action: .proxy(target: "JP"))]
        guard case let .success(renamed) = NodeEdit.renaming("JP", to: "日本", in: old) else { return XCTFail("rename refused") }
        XCTAssertEqual(renamed.policies.first?.action, .proxy(target: "日本"))
        guard case let .committed(afterRename, _) = try await run(renamed, over: old, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertEqual(afterRename.lastGood, old.snapshot)
        // ...then a rule the app check passes but a core refuses (a regex that does not compile) is stored.
        var bad = afterRename
        bad.rules += "\nDOMAIN-REGEX,(,日本"
        guard case let .committed(stored, _) = try await run(bad, over: afterRename, core: .notApplied) else { return XCTFail("refused") }
        XCTAssertEqual(stored.lastGood, old.snapshot, "the snapshot is still the version a core took, nodes included")

        // The start refuses it: the fallback restores rules AND nodes (and profile, sources), keeps the current policies.
        guard let restored = ConfigurationCommit.fallback(from: stored, coreError: "第 3 行规则无效") else { return XCTFail("no fallback") }
        XCTAssertEqual(restored.rules, old.rules)
        XCTAssertEqual(restored.shareLinks, old.shareLinks)
        XCTAssertEqual(restored.profile, old.profile)
        XCTAssertEqual(restored.policies, stored.policies)
        XCTAssertNil(restored.lastGood)
        // It is a version the app check accepts, and the extension can start from what is stored.
        XCTAssertTrue(ConfigurationCheck.problems(in: restored).isEmpty)
        XCTAssertNoThrow(try CoreStartSettings(providerConfiguration: restored.providerConfiguration))
        let settings = try CoreStartSettings(providerConfiguration: restored.providerConfiguration)
        XCTAssertTrue(settings.shareLinks.contains("#JP"), "the node the restored rule names is there")
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: restored.providerConfiguration), restored)
    }

    func testRegexRulesTakeTheLastFieldAsTheTarget() async throws {
        let current = base()
        var candidate = current
        candidate.rules = "DOMAIN-REGEX,^a{1,3}\\.example$,DIRECT\nPROCESS-NAME-REGEX,^foo{1,3}$,JP\nPROCESS-PATH-REGEX,/x{2,4}/y,节点选择\nDOMAIN,c.example,PASS-RULE\nMATCH,节点选择"
        guard case .committed = try await run(candidate, over: current, core: .notApplied) else { return XCTFail("refused a valid regex rule") }
        candidate.rules = "DOMAIN-REGEX,^a{1,3}$,没有这个节点\nMATCH,节点选择"
        let r = try await run(candidate, over: current, core: .notApplied)
        XCTAssertEqual(r, .refused("第 1 行规则无效"))
        candidate.rules = "DOMAIN-REGEX,^a$\nMATCH,节点选择"
        let r2 = try await run(candidate, over: current, core: .notApplied)
        XCTAssertEqual(r2, .refused("第 1 行规则无效"), "a regex rule without a target")
    }

    func testTheProblemIsOrdinary() {
        var input = ProblemInputs()
        XCTAssertTrue(Problems.compute(input).isEmpty)
        input.rulesFellBack = true
        let list = Problems.compute(input)
        XCTAssertEqual(list.map(\.text), ["规则无法生效，已使用上一次的版本"])
        XCTAssertFalse(list[0].needsAttention, "no notification and no badge: traffic is not affected")
    }
}
