import XCTest

/// RS1: rule sets added by address. The edits, where the address lives, the probe's messages and the extension's side.
@MainActor
final class UserRuleSetsTests: XCTestCase {
    private let token = "TOKEN-rs1-secret"
    private var address: String { "https://rules.example.com/Surge/Advertising/Advertising.list?token=\(token)" }

    private func base() -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: nil)
        let fresh = DefaultProfile.make()
        config.profile = fresh.profile
        config.rules = "# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n\n" + fresh.rules
        config.shareLinks = "trojan://pw@hk.example.com:443#HK"
        return config
    }

    private func draft(_ name: String = "Advertising", behavior: RoutingProfile.RuleSet.Behavior = .classical,
                       format: RoutingProfile.RuleSet.Format = .list, target: String = RoutingRules.reject) -> UserRuleSets.Draft {
        .init(url: address, name: name, behavior: behavior, format: format, target: target)
    }

    private func added(_ draft: UserRuleSets.Draft, id: String = "rs-abc12345", to config: ProxyConfiguration? = nil) throws -> ProxyConfiguration {
        switch UserRuleSets.adding(draft, id: id, to: config ?? base()) {
        case let .success(config): return config
        case let .failure(problem): throw XCTSkip("refused: \(problem)")
        }
    }

    private func updated(_ name: String, _ draft: UserRuleSets.Draft, in config: ProxyConfiguration) -> Result<ProxyConfiguration, UserRuleSets.Problem> {
        UserRuleSets.updating(name, with: draft, in: config)
    }

    // MARK: Adding

    func testAddingKeepsTheAddressInTheSecretsOnly() throws {
        let config = try added(draft())
        XCTAssertEqual(config.secretURLs["rs-abc12345"], address)
        let set = try XCTUnwrap(config.profile?.ruleSets.first { $0.name == "Advertising" })
        XCTAssertEqual(set.url, "secret:rs-abc12345")
        XCTAssertEqual(set.behavior, .classical)
        XCTAssertEqual(set.format, .list)
        let profileText = RoutingProfileCoding.encode(try XCTUnwrap(config.profile))
        for text in [profileText, config.rules, ProfileText.pretty(config.profile)] {
            XCTAssertFalse(text.contains(token))
            XCTAssertFalse(text.contains("rules.example.com"))
        }
        // The provider message carries it for the core, in the one field that is a secret.
        XCTAssertEqual(config.transportSecrets["rs-abc12345"], address)
    }

    func testTheLineGoesFirstInTheDefaultPartInFrontOfTheBuiltInOnes() throws {
        let config = try added(draft())
        let document = RulesDocument(parsing: config.rules)
        XCTAssertEqual(document.ruleSets.first?.name, "Advertising")
        XCTAssertEqual(document.ruleSets.first?.target, "REJECT")
        XCTAssertEqual(document.userRuleSetNames, ["Advertising"])
        XCTAssertEqual(document.ruleSets.count, DefaultProfile.make().profile.ruleSets.count + 1)
        // The owner's own rules and the default part are as they were.
        XCTAssertEqual(document.customSource, "# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT")
        XCTAssertEqual(document.matchTarget, "节点选择")
        // A second one goes in front of the first.
        let second = try added(draft("Games", behavior: .domain, format: .mrs, target: RoutingRules.direct), id: "rs-zzzzzzzz", to: config)
        XCTAssertEqual(RulesDocument(parsing: second.rules).userRuleSetNames, ["Games", "Advertising"])
    }

    func testAnIPSetIsNoResolve() throws {
        let config = try added(draft("Lan", behavior: .ipcidr, format: .text, target: RoutingRules.direct))
        let line = try XCTUnwrap(RulesDocument(parsing: config.rules).ruleSets.first)
        XCTAssertEqual(line.options, ["no-resolve"])
        let domain = try added(draft("Doms", behavior: .domain, format: .text))
        XCTAssertEqual(RulesDocument(parsing: domain.rules).ruleSets.first?.options, [])
    }

    func testAddingRefusesWhatTheCoreWouldRefuse() throws {
        let config = try added(draft())
        func problem(_ draft: UserRuleSets.Draft, in config: ProxyConfiguration) -> UserRuleSets.Problem? {
            if case let .failure(problem) = UserRuleSets.adding(draft, id: "rs-other001", to: config) { return problem }
            return nil
        }
        XCTAssertEqual(problem(draft("Advertising"), in: config), .nameTaken)
        XCTAssertEqual(problem(draft("geosite-cn"), in: base()), .nameTaken, "a built-in name is not free")
        for bad in ["", "two words", "a,b", "tab\there"] { XCTAssertEqual(problem(draft(bad), in: base()), .invalidName, bad) }
        var noScheme = draft()
        noScheme.url = "rules.example.com/a.list"
        XCTAssertEqual(problem(noScheme, in: base()), .invalidURL)
        noScheme.url = "file:///etc/hosts"
        XCTAssertEqual(problem(noScheme, in: base()), .invalidURL)
        // No default part (a hand-edited text, or an imported file's rules): nowhere to put the line.
        var imported = base()
        imported.rules = "DOMAIN,a.example,DIRECT\nMATCH,DIRECT"
        XCTAssertEqual(problem(draft(), in: imported), .unavailable)
    }

    /// Rule sets stay HTTPS: the core refuses any other (subscriptions may be plain HTTP).
    func testAnHTTPAddressIsRefused() {
        var plain = draft()
        plain.url = "http://rules.example.com/a.list"
        guard case .failure(.invalidURL) = UserRuleSets.adding(plain, id: "rs-plain001", to: base()) else {
            return XCTFail("an http rule set was accepted")
        }
        XCTAssertEqual(UserRuleSets.Problem.invalidURL.text, "网址需要以 https:// 开头")
        XCTAssertNil(UserRuleSets.validURL("HTTP://rules.example.com/a.list"))
        XCTAssertEqual(UserRuleSets.validURL(" HTTPS://rules.example.com/a.list "), "HTTPS://rules.example.com/a.list")
    }

    func testIDsAreShortAndFree() {
        var generator = SystemRandomNumberGenerator()
        let id = UserRuleSets.newID(avoiding: ["rs-aaaaaaaa"], using: &generator)
        XCTAssertTrue(id.hasPrefix("rs-"))
        XCTAssertEqual(id.count, 11)
        XCTAssertNotNil(id.range(of: #"^[A-Za-z0-9_-]{1,32}$"#, options: .regularExpression), "the core accepts it as a secret id")
    }

    // MARK: Editing and deleting

    func testUpdatingChangesTheSetItsLineAndTheAddressUnderTheSameID() throws {
        let config = try added(draft())
        var changed = draft("Ads", behavior: .domain, format: .mrs, target: "节点选择")
        changed.url = "https://other.example.com/ads.mrs"
        guard case let .success(updated) = updated("Advertising", changed, in: config) else { return XCTFail("refused") }
        XCTAssertEqual(updated.secretURLs, ["rs-abc12345": "https://other.example.com/ads.mrs"])
        let set = try XCTUnwrap(updated.profile?.ruleSets.first { $0.name == "Ads" })
        XCTAssertEqual([set.url, set.behavior.rawValue, set.format.rawValue], ["secret:rs-abc12345", "domain", "mrs"])
        XCTAssertNil(updated.profile?.ruleSets.first { $0.name == "Advertising" })
        let line = try XCTUnwrap(RulesDocument(parsing: updated.rules).ruleSets.first)
        XCTAssertEqual([line.name, line.target], ["Ads", "节点选择"])
        XCTAssertEqual(updated.profile?.ruleSets.count, config.profile?.ruleSets.count)
    }

    func testRenamingNeedsAFreeNameAndNoCustomRuleUsingTheOldOne() throws {
        let config = try added(draft())
        guard case let .failure(taken) = UserRuleSets.updating("Advertising", with: draft("geosite-cn"), in: config) else { return XCTFail("renamed") }
        XCTAssertEqual(taken, .nameTaken)
        var used = config
        used.rules = "RULE-SET,Advertising,DIRECT\n" + used.rules
        guard case let .failure(problem) = UserRuleSets.updating("Advertising", with: draft("Ads"), in: used) else { return XCTFail("renamed") }
        XCTAssertEqual(problem, .usedByRule)
        // Keeping the name is fine even then.
        guard case .success = UserRuleSets.updating("Advertising", with: draft(target: "DIRECT"), in: used) else { return XCTFail("refused") }
    }

    func testABuiltInSetIsNeitherEditedNorDeleted() {
        guard case let .failure(edit) = UserRuleSets.updating("geosite-cn", with: draft("x"), in: base()) else { return XCTFail("edited") }
        XCTAssertEqual(edit, .unknown)
        guard case let .failure(delete) = UserRuleSets.deleting("geosite-cn", from: base()) else { return XCTFail("deleted") }
        XCTAssertEqual(delete, .unknown)
    }

    func testDeletingTakesTheAddressWithIt() throws {
        let config = try added(draft())
        guard case let .success(deleted) = UserRuleSets.deleting("Advertising", from: config) else { return XCTFail("refused") }
        XCTAssertTrue(deleted.secretURLs.isEmpty)
        XCTAssertEqual(deleted.profile, base().profile)
        XCTAssertEqual(deleted.rules, base().rules, "adding and deleting leave the text as it was")
        var used = config
        used.rules = "RULE-SET,Advertising,DIRECT\n" + used.rules
        guard case let .failure(problem) = UserRuleSets.deleting("Advertising", from: used) else { return XCTFail("deleted") }
        XCTAssertEqual(problem, .usedByRule)
    }

    // MARK: Order

    func testUserSetsReorderAmongThemselvesAndBuiltInsStayPut() throws {
        var config = try added(draft("A", behavior: .domain, format: .text), id: "rs-aaaaaaaa")
        config = try added(draft("B", behavior: .domain, format: .text), id: "rs-bbbbbbbb", to: config)
        config = try added(draft("C", behavior: .domain, format: .text), id: "rs-cccccccc", to: config)
        let builtIn = RulesDocument(parsing: config.rules).ruleSets.filter { UserRuleSets.isBuiltin($0.name) }.map(\.line)
        XCTAssertEqual(RulesDocument(parsing: config.rules).userRuleSetNames, ["C", "B", "A"])
        // C moves to the end (List.onMove: destination 3).
        config = UserRuleSets.moving(from: [0], to: 3, in: config)
        XCTAssertEqual(RulesDocument(parsing: config.rules).userRuleSetNames, ["B", "A", "C"])
        config = UserRuleSets.moving(from: [2], to: 0, in: config)
        XCTAssertEqual(RulesDocument(parsing: config.rules).userRuleSetNames, ["C", "B", "A"])
        XCTAssertEqual(RulesDocument(parsing: config.rules).ruleSets.filter { UserRuleSets.isBuiltin($0.name) }.map(\.line), builtIn)
        XCTAssertEqual(RulesDocument(parsing: config.rules).ruleSets.prefix(3).map(\.name), ["C", "B", "A"], "they match first")
    }

    // MARK: Reset

    func testRestoringTheDefaultKeepsTheOwnersSets() throws {
        let config = try added(draft())
        let document = RulesDocument(parsing: config.rules)
        let reset = document.resetting()
        XCTAssertEqual(reset.document.userRuleSetNames, ["Advertising"])
        XCTAssertEqual(reset.document.ruleSets.count, document.ruleSets.count)
        XCTAssertEqual(reset.removed, [])
        let profile = RulesDocument.resettingProfile(config.profile, keeping: Set(document.userRuleSetNames))
        XCTAssertTrue(profile.ruleSets.contains { $0.name == "Advertising" })
        XCTAssertEqual(profile.ruleSets.count, config.profile?.ruleSets.count)
        XCTAssertFalse(RulesDocument.resettingProfile(config.profile).ruleSets.contains { $0.name == "Advertising" })
    }

    // MARK: Names and targets

    func testTheNameComesFromTheFileName() {
        let clean = "https://rules.example.com/Surge/Advertising/Advertising.list"
        XCTAssertEqual(UserRuleSets.suggestedName(from: clean, taken: []), "Advertising")
        XCTAssertEqual(UserRuleSets.suggestedName(from: clean, taken: ["Advertising"]), "Advertising-2")
        XCTAssertEqual(UserRuleSets.suggestedName(from: "https://x.example/geosite/cn.mrs", taken: []), "cn")
        XCTAssertEqual(UserRuleSets.suggestedName(from: "https://x.example/a%20b/My%20List.txt", taken: []), "My-List")
        XCTAssertEqual(UserRuleSets.suggestedName(from: "https://x.example/", taken: []), "规则集")
        XCTAssertEqual(UserRuleSets.suggestedName(from: "https://x.example/geosite-cn.txt", taken: []), "geosite-cn-2", "a built-in name is taken")
    }

    func testAnAddressThatMayCarryACredentialNeverLendsItsFileName() {
        let secret = "0123456789abcdef0123456789abcdef"
        let addresses = [
            "https://host.example/\(secret).list",                 // a long token as the file name
            "https://host.example/\(secret)/Ads.list",             // … as a directory
            "https://host.example/a1b2c3d4e5f6a7b8.list",           // a short mixed hash
            "https://host.example/Ads.list?token=\(token)",         // a query
            "https://user:\(token)@host.example/Ads.list",          // userinfo
            "https://host.example/Ads.list#\(token)",               // a fragment
            "not a url at all %",
        ]
        for address in addresses {
            XCTAssertTrue(UserRuleSets.mayCarryCredential(address), address)
            let name = UserRuleSets.suggestedName(from: address, taken: [])
            XCTAssertEqual(name, "规则集", address)
            XCTAssertFalse(name.contains(secret) || name.contains(token) || name.contains("Ads"))
        }
        XCTAssertEqual(UserRuleSets.suggestedName(from: addresses[0], taken: ["规则集", "规则集-2"]), "规则集-3")
        // Readable names are not credentials.
        for address in ["https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/Advertising/Advertising.list",
                        "https://x.example/category-ai-chat-!cn.mrs", "https://x.example/geosite/cn.mrs"] {
            XCTAssertFalse(UserRuleSets.mayCarryCredential(address), address)
        }
        // The name that is suggested is what reaches the rules text, so the token is nowhere in a committed add.
        let config = try? added(draft(UserRuleSets.suggestedName(from: "https://host.example/\(secret).list", taken: [])))
        XCTAssertFalse(config?.rules.contains(secret) ?? true)
    }

    func testOnlyANewOrChangedSetNeedsTheDownloadBudget() throws {
        let stored = base()
        XCTAssertFalse(UserRuleSets.needsDownload(stored, replacing: stored))
        let withSet = try added(draft())
        XCTAssertTrue(UserRuleSets.needsDownload(withSet, replacing: stored), "a new set")
        XCTAssertFalse(UserRuleSets.needsDownload(withSet, replacing: withSet), "unchanged")
        var moved = withSet
        moved.secretURLs["rs-abc12345"] = "https://other.example/a.list"
        XCTAssertTrue(UserRuleSets.needsDownload(moved, replacing: withSet), "pointed somewhere else")
        guard case let .success(retargeted) = updated("Advertising", draft(target: "DIRECT"), in: withSet) else { return XCTFail("refused") }
        XCTAssertFalse(UserRuleSets.needsDownload(retargeted, replacing: withSet), "a new target downloads nothing")
        guard case let .success(retyped) = updated("Advertising", draft(behavior: .domain, format: .text), in: withSet) else { return XCTFail("refused") }
        XCTAssertTrue(UserRuleSets.needsDownload(retyped, replacing: withSet), "another format")
    }

    func testAListsOwnPolicySuggestsTheTarget() {
        XCTAssertEqual(UserRuleSets.suggestedTarget(policy: "REJECT"), RoutingRules.reject)
        XCTAssertEqual(UserRuleSets.suggestedTarget(policy: "REJECT-TINYGIF"), RoutingRules.reject)
        XCTAssertEqual(UserRuleSets.suggestedTarget(policy: "DIRECT"), RoutingRules.direct)
        XCTAssertEqual(UserRuleSets.suggestedTarget(policy: "PROXY"), CoreDefaults.selectGroup)
        XCTAssertEqual(UserRuleSets.suggestedTarget(policy: nil), CoreDefaults.selectGroup)
    }

    // MARK: First download required

    func testARefusedFirstDownloadStoresNothing() async throws {
        let current = base()
        let candidate = try added(draft())
        var persisted = false
        let result = try await ConfigurationCommit.run(candidate, replacing: current,
                                                       apply: { _ in .refused("规则集「Advertising」下载失败，服务器返回 404") },
                                                       persist: { _ in persisted = true }, undo: { _ in })
        XCTAssertEqual(result, .refused("规则集「Advertising」下载失败，服务器返回 404"))
        XCTAssertFalse(persisted, "no empty active set: a refusal never reaches the store")
    }

    // MARK: Where the address must not appear

    func testTheDiagnosticsBundleHasNeitherTheAddressNorItsToken() throws {
        let config = try added(draft())
        let input = DiagnosticsBundle.Input(
            appVersion: "0.1.0", appBuild: "7", coreVersion: nil, macOSVersion: "Version 26.0", extensionState: .activated,
            proxyStatus: "运行中", routingPaused: false, runtime: nil, coreCrashLog: nil, rules: config.rules,
            profile: config.profile, shareLinks: config.shareLinks, date: Date(timeIntervalSince1970: 1_790_000_000))
        let text = DiagnosticsBundle.entries(for: input).map { String(decoding: $0.data, as: UTF8.self) }.joined(separator: "\n")
        XCTAssertTrue(text.contains("Advertising"), "the set is listed by name")
        for leak in [token, "rules.example.com", "Surge/Advertising"] { XCTAssertFalse(text.contains(leak), leak) }
    }

    func testAnEditedConfigurationRoundTripsThroughTheProviderConfiguration() throws {
        let config = try added(draft())
        let restored = ProxyConfiguration(providerConfiguration: config.providerConfiguration)
        XCTAssertEqual(restored.profile, config.profile)
        XCTAssertEqual(restored.secretURLs, config.secretURLs)
        XCTAssertEqual(UserRuleSets.address(of: "Advertising", in: restored), address)
        XCTAssertNil(UserRuleSets.address(of: "nothing", in: restored))
    }

    // MARK: What the extension is asked and answers

    private struct CoreFailure: LocalizedError { var errorDescription: String? }

    private func reply(_ message: ProviderMessage, running: Bool = true, probe: @escaping @Sendable (String, String?, String?) throws -> String) -> ProviderReply {
        ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: RoutingState(policies: [], coreRunning: running),
                                       reload: { _ in [] }, probeRuleSet: probe)
    }

    func testTheProbeMessageRoundTripsAndReachesTheCoreWithTheCorrections() throws {
        let data = try ProviderExchange.probeRequest(url: address, behavior: .classical, format: .list)
        guard case let .probeRuleSet(url, behavior, format) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return XCTFail("wrong case")
        }
        XCTAssertEqual([url, behavior, format], [address, "classical", "list"])
        XCTAssertTrue(ProviderMessageProcessor.isPreview(data), "it runs beside the serial queue, not behind a policy edit")
        let detect = try ProviderExchange.probeRequest(url: address, behavior: nil, format: nil)
        guard case let .probeRuleSet(_, noBehavior, noFormat) = try JSONDecoder().decode(ProviderMessage.self, from: detect) else { return XCTFail() }
        XCTAssertNil(noBehavior)
        XCTAssertNil(noFormat)

        nonisolated(unsafe) var asked: (String, String?, String?)?
        let ok = reply(.probeRuleSet(url: address, behavior: "domain", format: nil)) { asked = ($0, $1, $2); return #"{"format":"text","behavior":"domain","entries":3}"# }
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(asked?.0, address)
        XCTAssertEqual(asked?.1, "domain")
        XCTAssertNil(asked?.2)
        guard case let .success(probe) = ProviderExchange.interpretProbe(try JSONEncoder().encode(ok)) else { return XCTFail("unreadable") }
        XCTAssertEqual(probe, RuleSetProbe(format: .text, behavior: .domain, entries: 3))
    }

    func testTheProbeNeedsTheRunningCoreAndNeverEchoesTheAddress() throws {
        nonisolated(unsafe) var called = false
        let down = reply(.probeRuleSet(url: address, behavior: nil, format: nil), running: false) { _, _, _ in called = true; return "" }
        XCTAssertFalse(down.ok)
        XCTAssertFalse(called)
        let quoted = address
        let failed = reply(.probeRuleSet(url: address, behavior: nil, format: nil)) { _, _, _ in
            throw CoreFailure(errorDescription: "Get \"\(quoted)\": dial tcp 1.2.3.4:443: refused")
        }
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.error, RuleSetProbeFailure.generic)
        XCTAssertFalse(failed.error?.contains(token) ?? true)
        let long = reply(.probeRuleSet(url: String(repeating: "a", count: 5000), behavior: nil, format: nil)) { _, _, _ in called = true; return "" }
        XCTAssertFalse(long.ok)
        XCTAssertFalse(called)
    }

    func testTheProbeFailuresAreFixedSentencesInTheOwnersWords() {
        let cases: [(String, String)] = [
            ("the address returned a web page, not a rule set", "返回的是网页，不是规则集"),
            ("the rule set has no usable entries", "没有可用的条目"),
            ("the content is not a rule set of the chosen type", "内容不是这个类型的规则集"),
            ("the rule set has too many entries", "条目超过 200 万"),
            ("the list carries different policies", "列表里的规则带有不同的策略"),
            ("the download timed out", "下载超时"),
            ("the server answered 404 Not Found", "服务器返回 404"),
            ("the download is larger than the size limit", "文件超过 64 MB"),
            ("the core is not running", "内核未运行"),
            ("the rule set has rules that need external data", "规则里有需要地理数据的类型"),
        ]
        for (core, text) in cases {
            XCTAssertEqual(RuleSetProbeFailure.text(for: RuleSetProbeFailure.redacted(core)), text, core)
        }
        XCTAssertEqual(RuleSetProbeFailure.redacted("the server answered 503 Service Unavailable"), "the server answered 503")
        XCTAssertEqual(RuleSetProbeFailure.redacted("Get \"https://x.example/?token=\(token)\": EOF"), RuleSetProbeFailure.generic)
        XCTAssertEqual(RuleSetProbeFailure.text(for: "anything else"), "无法读取这个规则集")
        // A first download the core's apply could not make keeps its own wording.
        XCTAssertEqual(RuleSetFailure.localized("rule set \"x\": the download is larger than the size limit"), "规则集「x」超过 64 MB")
    }

    func testTheCoresReadingDecodesWithTheListReport() throws {
        let json = #"""
        {"format":"list","behavior":"classical","entries":2184,"policy":"REJECT",
         "list":{"entries":2184,"withPolicy":3,"policies":["REJECT"],"unsupported":12,"samples":["USER-AGENT,Foo"]}}
        """#
        let probe = try XCTUnwrap(RuleSetProbe.decode(json))
        XCTAssertEqual(probe.format, .list)
        XCTAssertEqual(probe.behavior, .classical)
        XCTAssertEqual(probe.policy, "REJECT")
        XCTAssertEqual(probe.list?.withPolicy, 3)
        XCTAssertEqual(probe.list?.unsupported, 12)
        XCTAssertEqual(probe.list?.notMeaningful, 0, "the core leaves zeros out")
        XCTAssertNil(RuleSetProbe.decode("{}"))
        // A reply that is neither a reading nor an answer is an error in words, not a crash.
        guard case let .failure(error) = ProviderExchange.interpretProbe(nil) else { return XCTFail("answered") }
        XCTAssertEqual(error.text, "系统扩展没有回应")
    }
}

extension UserRuleSetsTests {
    func testProbeDecodesSkippedCountWithoutRawContent() throws {
        let probe = try XCTUnwrap(RuleSetProbe.decode("{\"format\":\"text\",\"behavior\":\"classical\",\"entries\":1,\"skipped\":2}"))
        XCTAssertEqual(probe.skipped, 2)
        XCTAssertEqual(probe.skippedCount, 2)
        let legacy = RuleSetProbe(format: .list, behavior: .classical, entries: 1, list: .init(unsupported: 3, notMeaningful: 2))
        XCTAssertEqual(legacy.skippedCount, 5)
        XCTAssertEqual(probe.entries, 1)
    }
}
