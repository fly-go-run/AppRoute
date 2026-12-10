import XCTest

/// IMP1: reading a Clash file into a candidate configuration, the preview, the imported-rules area, the secrets, and the
/// extension's side of the analysis message. Passwords, provider URLs and rule-set URLs with tokens are secrets throughout:
/// they appear only in `localSources` / `secretURLs` (and the Keychain item), never in the profile, the rules, an error,
/// the diagnostics bundle or a message shown to the owner.
final class ClashImportTests: XCTestCase {
    private let password = "pw-clash-9f8e"
    private let token = "tok-clash-7d6c"
    private let ruleKey = "key-clash-5b4a"
    private let id = "q9w8e7r6"

    // MARK: Fixtures

    private func base(policies: [AppPolicy] = [], rules: String? = nil, profile: RoutingProfile? = nil) -> ProxyConfiguration {
        let defaults = DefaultProfile.make()
        var config = ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "trojan://p@a.example.com:443#本地",
            CoreConfigurationKey.rules: rules ?? defaults.rules,
            CoreConfigurationKey.profile: RoutingProfileCoding.encode(profile ?? defaults.profile),
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
        ], makeSecret: { "s" })
        config.controllerPort = 19190
        return config
    }

    private func app(_ name: String, target: String, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.example.\(name)", path: "/Applications/\(name).app"), displayName: name,
                  action: .proxy(target: target), strict: strict)
    }

    /// What the core would say about a file with nodes, a provider, groups (one that the default has too, one renamed, one
    /// hollow), rule sets (one with a secret URL), rules ending in MATCH, and unsupported things.
    private func analysis(rules: Bool = true, groups: [RoutingProfile.Group]? = nil) -> ClashAnalysis {
        let own = { (name: String) in name + " · " + self.id }
        return ClashAnalysis(
            localYAML: "proxies:\n  - {name: HK, type: ss, server: hk.example.com, port: 1, cipher: aes-128-gcm, password: \(password)}\n",
            nodes: [.init(name: "HK", type: "ss", server: "hk.example.com:1"), .init(name: "JP", type: "ss", server: "jp.example.com:1")],
            providers: [.init(id: id + "-p1", name: "机场 A", url: "https://sub.example.com/a?token=\(token)", interval: 21600)],
            groups: groups ?? [
                .init(name: "节点选择（导入）", type: .select, members: [own("HK"), "DIRECT"]),
                .init(name: "自动选择（导入）", type: .urlTest, sources: [id + "-p1", id], excludeFilter: "过期"),
                .init(name: "流媒体", type: .select, members: ["节点选择（导入）", own("JP")]),
                .init(name: "链式", type: .fallback),
            ],
            ruleSets: [
                .init(name: "ads", url: "secret:\(id)-r1", behavior: .domain, format: .yaml, interval: 3600),
                .init(name: "cn", url: "https://rules.example.com/cn.mrs", behavior: .ipcidr, format: .mrs),
            ],
            secrets: ["\(id)-r1": "https://rules.example.com/ads.yaml?key=\(ruleKey)"],
            rules: rules ? ["RULE-SET,ads,REJECT", "DOMAIN-SUFFIX,corp.example.com,\(own("HK"))", "MATCH,节点选择（导入）"] : [],
            hasMatch: rules,
            renamed: ["节点选择": "节点选择（导入）"],
            unsupported: [.init(kind: "group", item: "链式", reason: "type", detail: "relay"),
                          .init(kind: "node", reason: "dialer-proxy", count: 2),
                          .init(kind: "rule", item: "9", reason: "type", detail: "SUB-RULE")],
            ignored: ["dns", "tun"], probeOptions: true)
    }

    private func draft(_ configuration: ProxyConfiguration? = nil, file: String = "办公.yaml", rules: Bool = true) -> ClashImportDraft {
        ClashImport.draft(analysis: analysis(rules: rules), fileName: file, sourceID: id, configuration: configuration ?? base())
    }

    // MARK: The analysis

    func testTheCoresJSONDecodesWithoutGoZeroValuesLeakingIntoGroups() throws {
        let json = """
        {"localYAML":"","nodes":null,"providers":null,
         "groups":[{"name":"G","type":"url-test","members":null,"initial":"","filter":"","interval":0,"tolerance":0,"sources":["a"],"excludeFilter":""}],
         "ruleSets":null,"secrets":null,"rules":null,"hasMatch":false,"renamed":null,"unsupported":null,"ignored":null,"probeOptions":false}
        """
        let decoded = try XCTUnwrap(ClashAnalysis.decode(json))
        let group = try XCTUnwrap(decoded.groups.first)
        XCTAssertEqual(group, RoutingProfile.Group(name: "G", type: .urlTest, sources: ["a"]))
        XCTAssertNil(group.filter)
        XCTAssertNil(group.interval)
        XCTAssertNil(ClashAnalysis.decode("not json"))
    }

    // MARK: The candidate and its secrets

    func testNoSecretReachesTheProfileTheRulesOrThePreview() throws {
        let draft = draft()
        let profileText = RoutingProfileCoding.encode(try XCTUnwrap(draft.candidate.profile))
        let lines = (draft.preview.replaced + draft.preview.blockingGroups + draft.preview.notImported).flatMap { [$0.subject, $0.note ?? ""] }
        var previewParts: [String] = []
        previewParts.append(contentsOf: draft.preview.counts.flatMap(\.items))
        previewParts.append(contentsOf: lines)
        previewParts.append(contentsOf: draft.preview.blockers)
        previewParts.append(contentsOf: draft.preview.blockedApps.map(\.displayName))
        for group in draft.preview.groups {
            previewParts.append(group.name)
            previewParts.append(contentsOf: group.members)
            previewParts.append(contentsOf: group.sources)
            previewParts.append(group.filter ?? "")
            previewParts.append(group.excludeFilter ?? "")
        }
        let preview = previewParts.joined(separator: "\n")
        for secret in [password, token, ruleKey, "sub.example.com", "ads.yaml", "?key", "?token"] {
            XCTAssertFalse(profileText.contains(secret), "profile: \(secret)")
            XCTAssertFalse(draft.candidate.rules.contains(secret), "rules: \(secret)")
            XCTAssertFalse(preview.contains(secret), "preview: \(secret)")
        }
        // The secrets are where they belong.
        XCTAssertEqual(draft.candidate.secretURLs[id + "-p1"], "https://sub.example.com/a?token=\(token)")
        XCTAssertEqual(draft.candidate.secretURLs[id + "-r1"], "https://rules.example.com/ads.yaml?key=\(ruleKey)")
        XCTAssertTrue(try XCTUnwrap(draft.candidate.localSources[id]).contains(password))
        XCTAssertEqual(draft.candidate.profile?.ruleSets.first { $0.name == "ads" }?.url, "secret:\(id)-r1")
        // They travel to the extension as one map; the profile and the rest stay as they were.
        XCTAssertEqual(draft.candidate.transportSecrets.count, 3)
        XCTAssertEqual(draft.candidate.providerConfiguration[CoreConfigurationKey.localSources] as? [String: String], draft.candidate.localSources)
    }

    /// FX1 B: a rule-provider address with a token in its path comes from the core as a `secret:` reference (as every address does),
    /// and the export without secrets carries neither the address nor the token.
    func testAPathTokenRuleSetAddressIsNotInAnExportWithoutSecrets() throws {
        let pathToken = "tok-path-3c2d"
        var analysis = analysis()
        analysis.ruleSets.append(.init(name: "path", url: "secret:\(id)-r2", behavior: .domain, format: .yaml))
        analysis.secrets["\(id)-r2"] = "https://rules.example.com/\(pathToken)/path.yaml"
        let draft = ClashImport.draft(analysis: analysis, fileName: "办公.yaml", sourceID: id, configuration: base())
        let document = ConfigurationDocument.make(from: draft.candidate, enhancedMode: false, menuBarGroups: nil, includeSecrets: false,
                                                  appVersion: "test")
        let text = String(decoding: try ConfigurationFile.encode(document, password: nil), as: UTF8.self)
        XCTAssertTrue(text.contains("secret:\(id)-r2"), "the set is exported by reference")
        for secret in [pathToken, "path.yaml"] {
            XCTAssertFalse(text.contains(secret), "\(secret) must not be in a file without secrets")
        }
        XCTAssertEqual(draft.candidate.secretURLs["\(id)-r2"], "https://rules.example.com/\(pathToken)/path.yaml")
    }

    func testTheImportAddsTheSourceItsGroupsSetsSubscriptionsAndRules() throws {
        let draft = draft()
        let profile = try XCTUnwrap(draft.candidate.profile)
        XCTAssertEqual(profile.localSources, [.init(id: id, name: "办公.yaml", groups: ["节点选择（导入）", "自动选择（导入）", "流媒体", "链式"],
                                                    ruleSets: ["ads", "cn"], subscriptions: [id + "-p1"], rules: true)])
        XCTAssertEqual(profile.subscriptions, [.init(id: id + "-p1", name: "机场 A", interval: 21600)])
        XCTAssertEqual(profile.groups.filter { $0.name == "流媒体" }.count, 1, "a name the profile has is redefined, not duplicated")
        XCTAssertEqual(profile.groups.first { $0.name == "流媒体" }?.members, ["节点选择（导入）", "JP · \(id)"])
        XCTAssertEqual(profile.groups.first { $0.name == "自动选择（导入）" }?.sources, [id + "-p1", id])
        XCTAssertTrue(profile.groups.contains { $0.name == DefaultProfile.foreignAI }, "the default's other groups stay")
        // The rules area replaces the built-in default; the owner's own lines stay above.
        let document = RulesDocument(parsing: draft.candidate.rules)
        XCTAssertEqual(document.importedRules, ["RULE-SET,ads,REJECT", "DOMAIN-SUFFIX,corp.example.com,JP".replacingOccurrences(of: "JP", with: "HK · \(id)"),
                                                "MATCH,节点选择（导入）"])
        XCTAssertFalse(document.hasDefault)
        XCTAssertTrue(draft.preview.canImport)
        XCTAssertTrue(draft.downloadsSets)
        XCTAssertEqual(draft.base, base())
    }

    func testAppPoliciesAreNeverRemovedOrRewritten() {
        let policies = [app("Cursor", target: "国外 AI", strict: true), app("Slack", target: "流媒体"),
                        AppPolicy(match: .bundle(identifier: "com.example.x", path: "/x"), displayName: "X", action: .block)]
        let draft = draft(base(policies: policies))
        XCTAssertEqual(draft.candidate.policies, policies)
        // The app that uses a redefined group is told.
        XCTAssertTrue(draft.preview.replaced.contains(.init("Slack", "用的策略组有新定义")), "\(draft.preview.replaced)")
        XCTAssertFalse(draft.preview.replaced.contains { $0.subject == "Cursor" }, "国外 AI is not redefined by this file")
        XCTAssertTrue(draft.preview.blockedApps.isEmpty)
    }

    func testAFileWithoutRulesLeavesTheDefaultRulesAlone() throws {
        let draft = draft(rules: false)
        XCTAssertEqual(draft.candidate.rules, base().rules)
        XCTAssertTrue(RulesDocument(parsing: draft.candidate.rules).hasDefault)
        XCTAssertEqual(draft.candidate.profile?.localSources.first?.rules, false)
        XCTAssertFalse(draft.preview.replaced.contains(.init("内置默认规则")))
    }

    func testAFileWithoutAMatchGetsTheNodeSelectionAndSaysSo() {
        var a = analysis()
        a.rules = ["DOMAIN,a.example.com,DIRECT"]
        a.hasMatch = false
        let draft = ClashImport.draft(analysis: a, fileName: "x.yaml", sourceID: id, configuration: base())
        XCTAssertEqual(RulesDocument(parsing: draft.candidate.rules).importedMatchTarget, CoreDefaults.selectGroup)
        XCTAssertTrue(draft.preview.replaced.contains(.init("其余流量", "走 节点选择")))
    }

    func testPreviewIsCountsAndOnlyTheExceptions() {
        let preview = draft().preview
        XCTAssertEqual(preview.counts.map(\.kind), [.nodes, .subscriptions, .groups, .ruleSets, .rules])
        XCTAssertEqual(preview.counts.map(\.value), [2, 1, 4, 2, 3])
        XCTAssertEqual(preview.counts[0].items, ["HK  Shadowsocks", "JP  Shadowsocks"])
        XCTAssertEqual(preview.counts[1].items, ["机场 A"])
        XCTAssertEqual(preview.counts[2].items, ["节点选择（导入）", "自动选择（导入）", "流媒体", "链式"])
        XCTAssertEqual(preview.counts[4].items, ["ads → 拦截", "corp.example.com → HK", "其他 → 节点选择（导入）"],
                       "rules read as match → target, the import's own suffix left off a node")
        // 替换: the thing, and trailing, what it is or what it becomes.
        XCTAssertEqual(preview.replaced, [.init("内置默认规则"), .init("流媒体", "策略组"), .init("节点选择", "→ 节点选择（导入）")])
        // 被拦截的策略组: the group is imported (empty), so it is not under 没有导入; the row gives only the reason.
        XCTAssertEqual(preview.blockingGroups, [.init("链式", "不支持链式", help: "不支持 relay")])
        // 没有导入: the thing, and trailing, why, in one wording (不支持 X / X 不存在).
        XCTAssertEqual(preview.notImported, [.init("2 个节点", "不支持前置代理", help: "dialer-proxy"),
                                             .init("第 9 条", "不支持 SUB-RULE"), .init("DNS、TUN", "不适用"), .init("测速地址和超时", "用默认值")])
        XCTAssertFalse(preview.notImported.contains { $0.subject == "链式" }, "an empty group that blocks is not 没有导入")
        for line in preview.replaced + preview.blockingGroups + preview.notImported {
            XCTAssertFalse((line.subject + (line.note ?? "")).contains("没有导入"), line.subject)
            XCTAssertFalse((line.subject + (line.note ?? "")).contains("改为拦截"), "the section title says it: \(line)")
            XCTAssertFalse(line.subject.contains("「"), line.subject)
            XCTAssertLessThanOrEqual((line.note ?? "").filter { $0 == "「" }.count, 1, "one pair of 「」 per note: \(line)")
        }
    }

    func testGroupPreviewShowsTypeMembersAndSourcesWithoutInternalIDsOrURLs() throws {
        let groups = draft().preview.groups
        let select = try XCTUnwrap(groups.first { $0.name == "节点选择（导入）" })
        XCTAssertEqual(select.typeLabel, "手动选择")
        XCTAssertEqual(select.members, ["HK（办公.yaml）", "直连"])
        let auto = try XCTUnwrap(groups.first { $0.name == "自动选择（导入）" })
        XCTAssertEqual(auto.typeLabel, "自动选择")
        XCTAssertEqual(auto.sources, ["机场 A", "办公.yaml"])
        XCTAssertEqual(auto.excludeFilter, "过期")
        XCTAssertEqual(groups.first { $0.name == "链式" }?.typeLabel, "故障转移")
        for group in groups {
            let text = ([group.name] + group.members + group.sources).joined(separator: "\n")
            for secret in [id, token, password, "sub.example.com", "https://"] { XCTAssertFalse(text.contains(secret)) }
        }
    }

    func testNamesInNotesAreMarkedAndKeywordsAreNot() {
        var a = analysis()
        a.unsupported = [
            .init(kind: "group", item: "A", reason: "type", detail: "relay"),
            .init(kind: "group", item: "B", reason: "option", detail: "dialer-proxy"),
            .init(kind: "group", item: "C", reason: "bad-filter", detail: "filter"),
            .init(kind: "group", item: "D", reason: "no-members"),
            .init(kind: "group", item: "E", reason: "cycle"),
            .init(kind: "group", item: "F", reason: "member", detail: "旧出口"),
            .init(kind: "group", item: "G", reason: "provider", detail: "备用机场"),
            .init(kind: "rule", item: "3", reason: "target", detail: "旧分组"),
            .init(kind: "rule", item: "4", reason: "rule-set", detail: "ads"),
            .init(kind: "rule", item: "5", reason: "type", detail: "SUB-RULE"),
            .init(kind: "provider", item: "P", reason: "type", detail: "file"),
            .init(kind: "ruleSet", item: "R", reason: "format", detail: "text"),
        ]
        let preview = ClashImport.draft(analysis: a, fileName: "x.yaml", sourceID: id, configuration: base()).preview
        XCTAssertEqual(preview.blockingGroups, [.init("A", "不支持链式", help: "不支持 relay"), .init("B", "不支持前置代理", help: "不支持 dialer-proxy"),
                                                .init("C", "名称过滤无效", help: "filter 无效"),
                                                .init("D", "没有成员"), .init("E", "互相包含")])
        XCTAssertEqual(preview.notImported, [
            .init("F", "去掉不存在的成员 旧出口"), .init("G", "去掉不存在的订阅 备用机场"),
            .init("P", "不支持类型 file"), .init("R", "不支持格式 text"),
            .init("第 3 条", "目标「旧分组」不存在"), .init("第 4 条", "规则集「ads」不可用"), .init("第 5 条", "不支持 SUB-RULE"),
            .init("DNS、TUN", "不适用"), .init("测速地址和超时", "用默认值")])
    }

    func testAProviderNameFilterIsNamedInPlainWords() {
        var a = analysis()
        a.unsupported = [.init(kind: "provider", item: "备用机场", reason: "option", detail: "filter"),
                         .init(kind: "provider", item: "P2", reason: "option", detail: "health-check")]
        let preview = ClashImport.draft(analysis: a, fileName: "x.yaml", sourceID: id, configuration: base()).preview
        XCTAssertEqual(Array(preview.notImported.prefix(2)), [.init("备用机场", "不支持名称过滤", help: "不支持 filter"),
                                                              .init("P2", "不支持 health-check")])
    }

    func testManyUnsupportedRulesAreFoldedAfterFive() {
        var a = analysis()
        a.unsupported = (1...9).map { .init(kind: "rule", item: "\($0)", reason: "type", detail: "SUB-RULE") }
        let preview = ClashImport.draft(analysis: a, fileName: "x.yaml", sourceID: id, configuration: base()).preview
        XCTAssertEqual(preview.notImported.filter { $0.subject.hasPrefix("第 ") }.count, 5)
        XCTAssertTrue(preview.notImported.contains(.init("另有 4 条规则")))
    }

    // MARK: Importing again, and deleting

    func testImportingTheSameFileAgainReplacesTheWholePreviousImport() throws {
        let first = draft()
        var secondAnalysis = analysis(groups: [.init(name: "新组", type: .select, members: ["DIRECT"])])
        secondAnalysis.providers = []
        secondAnalysis.rules = ["MATCH,新组"]
        let second = ClashImport.draft(analysis: secondAnalysis, fileName: "办公.yaml", sourceID: "n3w1d000", configuration: first.candidate)
        let profile = try XCTUnwrap(second.candidate.profile)
        XCTAssertEqual(profile.localSources.map(\.id), ["n3w1d000"], "one source per file")
        XCTAssertNil(second.candidate.localSources[id])
        XCTAssertNil(second.candidate.secretURLs[id + "-p1"], "the old provider's address goes with it")
        XCTAssertTrue(profile.subscriptions.isEmpty)
        XCTAssertFalse(profile.groups.contains { $0.name == "自动选择（导入）" })
        XCTAssertTrue(second.preview.replaced.contains(.init("办公.yaml", "上次导入")))
        XCTAssertTrue(second.preview.removedGroups.contains("自动选择（导入）"), "\(second.preview.removedGroups)")
        // Only one imported-rules area exists, and the old source no longer owns it.
        XCTAssertEqual(profile.localSources.filter(\.rules).count, 1)
    }

    func testRulesOrChainsThatNameAGroupThatGoesBlockTheImport() throws {
        let first = draft()
        var config = first.candidate
        config.rules = "DOMAIN,a.example.com,链式\n" + config.rules
        config.profile?.chains = [.init(node: "L", via: "自动选择（导入）")]
        let second = ClashImport.draft(analysis: analysis(groups: [.init(name: "新组", type: .select, members: ["DIRECT"])]),
                                       fileName: "办公.yaml", sourceID: "n3w1d000", configuration: config)
        XCTAssertFalse(second.preview.canImport)
        XCTAssertTrue(second.preview.blockers.contains { $0.hasPrefix("改掉规则") && $0.hasSuffix("的目标后再导入") }, "\(second.preview.blockers)")
        XCTAssertTrue(second.preview.blockers.contains("取消 L 的链路后再导入"), "\(second.preview.blockers)")
    }

    func testAnAppThatUsesAGroupThatGoesIsToldItWillBeBlocked() {
        let first = draft(base(policies: [app("Slack", target: "自动选择（导入）", strict: true)]))
        var changed = analysis(groups: [.init(name: "新组", type: .select, members: ["DIRECT"])])
        changed.rules = ["MATCH,新组"]
        let second = ClashImport.draft(analysis: changed, fileName: "办公.yaml", sourceID: "n3w1d000", configuration: first.candidate)
        XCTAssertTrue(second.preview.canImport, "an app is never a reason to refuse: the core blocks it")
        XCTAssertEqual(second.preview.blockedApps.map(\.displayName), ["Slack"])
        XCTAssertEqual(second.preview.blockedApps.compactMap(ClashImportPreview.blockedReason), ["自动选择（导入） 已删除"])
        XCTAssertFalse(second.preview.blockedApps.compactMap(ClashImportPreview.blockedReason).joined().contains("拦截"), "the section title says it, the row does not")
        XCTAssertEqual(second.candidate.policies, first.candidate.policies, "the policy itself is untouched")
    }

    func testDeletingTakesExactlyWhatTheImportCreated() throws {
        var config = draft().candidate
        // Something the owner added after the import stays.
        config.profile?.groups.append(.init(name: "我的组", type: .select, members: ["DIRECT"]))
        let source = try XCTUnwrap(config.profile?.localSources.first)
        XCTAssertEqual(source.groups.count, 4)
        let deleted = try ClashImportEdit.deleting(id, from: config).get()
        let profile = try XCTUnwrap(deleted.profile)
        XCTAssertTrue(profile.localSources.isEmpty)
        XCTAssertTrue(profile.subscriptions.isEmpty)
        XCTAssertFalse(profile.groups.contains { ["节点选择（导入）", "自动选择（导入）", "链式"].contains($0.name) })
        XCTAssertTrue(profile.groups.contains { $0.name == "我的组" })
        XCTAssertFalse(profile.ruleSets.contains { ["ads", "cn"].contains($0.name) })
        XCTAssertTrue(deleted.localSources.isEmpty)
        XCTAssertTrue(deleted.secretURLs.isEmpty, "the provider's and the rule set's addresses go too")
        XCTAssertNil(RulesDocument(parsing: deleted.rules).importedRules)
    }

    func testDeletingIsRefusedWhileRulesStillNameItsGroupsOrItIsTheLastSource() throws {
        var config = draft().candidate
        config.rules = "DOMAIN,a.example.com,流媒体\n" + config.rules
        // 流媒体 belongs to the file (it was redefined by it): a custom rule that uses it blocks the delete.
        XCTAssertEqual(ClashImportEdit.deleting(id, from: config), .failure(.referenced("规则 a.example.com 指向这个配置，先改掉这些规则")))

        var only = base()
        only.shareLinks = ""
        let importedOnly = ClashImport.draft(analysis: analysis(), fileName: "办公.yaml", sourceID: id, configuration: only).candidate
        // The file's nodes are a node source, and so are its providers; after deleting there would be none.
        XCTAssertEqual(ClashImportEdit.deleting(id, from: importedOnly), .failure(.lastSource))
        XCTAssertEqual(ClashImportEdit.deleting("nope", from: config), .failure(.unknown))
    }

    func testRollingBackRestoresTheImportsFieldsAndKeepsLaterPolicyEdits() {
        let draft = draft()
        var now = draft.candidate
        now.policies = [app("Late", target: "DIRECT")]
        let back = ClashImportEdit.rollingBack(draft, from: now)
        XCTAssertEqual(back.profile, draft.base.profile)
        XCTAssertEqual(back.rules, draft.base.rules)
        XCTAssertEqual(back.secretURLs, [:])
        XCTAssertEqual(back.localSources, [:])
        XCTAssertEqual(back.policies, now.policies)
    }

    // MARK: Ids, ownership, refusals, first import

    func testImportingTheSameFileAgainKeepsEveryInternalName() throws {
        let landing = "HK · \(id)", entry = "JP · \(id)"
        let first = draft(base(policies: [app("Slack", target: landing, strict: true)])).candidate
        var config = first
        config.profile?.chains = [.init(node: landing, via: entry)]
        config.rules = "DOMAIN,a.example.com,\(entry)\n" + config.rules
        // The controller asks the file's recorded id before reading the file, and reads it again under that id.
        XCTAssertEqual(ClashImport.existingID(forFile: "办公.yaml", in: config), id)
        XCTAssertNil(ClashImport.existingID(forFile: "别的.yaml", in: config))
        let again = ClashImport.draft(analysis: analysis(), fileName: "办公.yaml", sourceID: try XCTUnwrap(ClashImport.existingID(forFile: "办公.yaml", in: config)),
                                      configuration: config)
        XCTAssertTrue(again.preview.canImport)
        XCTAssertEqual(again.candidate.policies, config.policies, "the app policy on an imported node is untouched")
        XCTAssertEqual(again.candidate.profile?.chains, [.init(node: landing, via: entry)], "the chain through imported nodes survives")
        XCTAssertTrue(again.candidate.rules.hasPrefix("DOMAIN,a.example.com,\(entry)\n"))
        XCTAssertEqual(again.candidate.profile?.localSources.map(\.id), [id])
        XCTAssertEqual(again.candidate.profile?.subscriptions.map(\.id), [id + "-p1"], "an unchanged provider keeps its subscription id")
        XCTAssertEqual(again.candidate.localSources.keys.sorted(), [id])
        // Still pointing at names the node source publishes.
        XCTAssertTrue(try XCTUnwrap(again.candidate.localSources[id]).contains("name: HK"))
    }

    func testRedefiningAnotherImportsGroupMovesItsOwnership() throws {
        let a = draft(file: "A.yaml").candidate
        var other = analysis(groups: [.init(name: "流媒体", type: .select, members: ["DIRECT"]), .init(name: "只有B", type: .select, members: ["DIRECT"])])
        other.providers = []
        other.ruleSets = []
        other.secrets = [:]
        other.rules = []
        let b = ClashImport.draft(analysis: other, fileName: "B.yaml", sourceID: "b0b0b0b0", configuration: a).candidate
        let sources = try XCTUnwrap(b.profile?.localSources)
        XCTAssertFalse(try XCTUnwrap(sources.first { $0.id == id }).groups.contains("流媒体"), "A no longer owns the group B redefined")
        XCTAssertEqual(sources.first { $0.id == "b0b0b0b0" }?.groups, ["流媒体", "只有B"])
        let afterDelete = try ClashImportEdit.deleting(id, from: b).get()
        XCTAssertTrue(afterDelete.profile?.groups.contains { $0.name == "流媒体" } ?? false, "deleting A keeps what B owns")
        XCTAssertFalse(afterDelete.profile?.groups.contains { $0.name == "节点选择（导入）" } ?? true)
    }

    func testAnUnchangedExistingRuleSetIsNotRecordedAsTheImports() throws {
        let existing = RoutingProfile.RuleSet(name: "cn", url: "https://rules.example.com/cn.mrs", behavior: .ipcidr, format: .mrs)
        var config = base()
        config.profile?.ruleSets.append(existing)
        let imported = ClashImport.draft(analysis: analysis(), fileName: "办公.yaml", sourceID: id, configuration: config).candidate
        XCTAssertEqual(imported.profile?.localSources.first?.ruleSets, ["ads"], "cn was there already and is the same")
        XCTAssertEqual(imported.profile?.ruleSets.filter { $0.name == "cn" }.count, 1)
        // Deleting the import leaves it, and the sets it does own go.
        let deleted = try ClashImportEdit.deleting(id, from: imported).get()
        XCTAssertTrue(deleted.profile?.ruleSets.contains(existing) ?? false)
        XCTAssertFalse(deleted.profile?.ruleSets.contains { $0.name == "ads" } ?? true)
        // A different definition under the same name is replaced and becomes the import's.
        var changed = analysis()
        changed.ruleSets[1].url = "https://rules.example.com/other.mrs"
        let replaced = ClashImport.draft(analysis: changed, fileName: "办公.yaml", sourceID: id, configuration: config).candidate
        XCTAssertEqual(replaced.profile?.localSources.first?.ruleSets, ["ads", "cn"])
    }

    func testDeletingIsRefusedWhileAppsRulesOrChainsNameItsNodesGroupsOrRuleSets() throws {
        let config = draft().candidate
        // An app on one of its nodes, one on one of its groups.
        var withApps = config
        withApps.policies = [app("Slack", target: "HK · \(id)"), app("Cursor", target: "自动选择（导入）", strict: true)]
        XCTAssertEqual(ClashImportEdit.deleting(id, from: withApps),
                       .failure(.referenced("应用 Slack、Cursor 用着这个配置的节点或策略组，先在「应用」中改掉")))
        XCTAssertEqual(withApps.policies.count, 2, "nothing of the owner's is rewritten")
        // A custom rule on a node, a raw custom line on one of its rule sets, a chain through a node.
        var withRules = config
        withRules.rules = "DOMAIN,a.example.com,JP · \(id)\nRULE-SET,ads,REJECT\n" + config.rules
        XCTAssertEqual(ClashImportEdit.deleting(id, from: withRules),
                       .failure(.referenced("规则 a.example.com、ads 指向这个配置，先改掉这些规则")))
        var withChain = config
        withChain.profile?.chains = [.init(node: "Elsewhere", via: "HK · \(id)")]
        XCTAssertEqual(ClashImportEdit.deleting(id, from: withChain), .failure(.referenced("有节点通过这个配置的节点或策略组连接，先取消这些链路")))
        // The import's own rules do not count.
        XCTAssertNoThrow(try ClashImportEdit.deleting(id, from: config).get())
    }

    func testTheFirstImportNeedsNoNodeAndGivesTheCoreANodeSource() throws {
        var empty = base()
        empty.shareLinks = ""
        empty.profile?.subscriptions = []
        XCTAssertFalse(empty.hasNodeSource)
        let imported = ClashImport.draft(analysis: analysis(), fileName: "办公.yaml", sourceID: id, configuration: empty)
        XCTAssertTrue(imported.preview.canImport)
        XCTAssertTrue(imported.candidate.hasNodeSource)
        // What the extension would start the core with: the source alone is enough, with its content and addresses in one map.
        let settings = try CoreStartSettings(providerConfiguration: imported.candidate.providerConfiguration)
        XCTAssertEqual(settings.secretURLs[id], imported.candidate.localSources[id])
        XCTAssertEqual(settings.secretURLs[id + "-p1"], "https://sub.example.com/a?token=\(token)")
        XCTAssertTrue(settings.rules.contains("MATCH,节点选择（导入）"))
        // Without anything it still cannot start: the import is the way in.
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: empty.providerConfiguration))
    }

    func testTheOwnersSwitchTakesTheImportsStopAway() {
        var claim = ImportStartClaim()
        claim.claim()
        claim.userTouched()
        XCTAssertFalse(claim.release(), "preview open, the owner paused or started: cancel leaves AppRoute as they left it")
        claim.claim()
        XCTAssertTrue(claim.release(), "untouched: cancel stops what the import started")
        XCTAssertFalse(claim.release(), "once")
        // A failed import releases the claim (AppRoute is stopped again); the retry claims again.
        claim.claim()
        XCTAssertTrue(claim.release())
        claim.claim()
        XCTAssertTrue(claim.release(), "a retry from the off state starts it once more and may stop it again")
        XCTAssertFalse(claim.started)
    }

    func testGroupsThatDrawFromASubscriptionAreFound() throws {
        let profile = try XCTUnwrap(draft().candidate.profile)
        XCTAssertEqual(ClashImport.groups(using: id + "-p1", in: profile), ["自动选择（导入）"])
        XCTAssertEqual(ClashImport.groups(using: "zzzz", in: profile), [])
    }

    // MARK: Names and storage

    func testRegisteredLocalSourcesSplitNodeNamesLikeSubscriptions() {
        SubscriptionNodeNames.register([], localSources: [.init(id: id, name: "办公.yaml")])
        defer { SubscriptionNodeNames.register([]) }
        XCTAssertEqual(SubscriptionNodeNames.split("香港 01 · \(id)")?.original, "香港 01")
        XCTAssertEqual(SubscriptionNodeNames.displayName("香港 01 · \(id)"), "香港 01")
        XCTAssertEqual(SubscriptionNodeNames.subscriptionName(of: id), "办公.yaml")
    }

    func testSectionsAndStatesCoverLocalSources() {
        let state = SubscriptionState(id: id, nodes: 1, nodeList: [.init(name: "HK", type: "ss", server: "hk.example.com:1")])
        let local = RoutingProfile.LocalSource(id: id, name: "办公.yaml")
        let sections = SubscriptionNodeSection.sections(subscriptions: [], states: [id: state], localSources: [local])
        XCTAssertEqual(sections.map(\.name), ["办公.yaml"])
        XCTAssertEqual(sections.first?.nodes.first?.id, "HK · \(id)")
        XCTAssertEqual(SubscriptionStateCache.merged([:], reported: [state], subscriptions: [], localSources: [local]), [id: state])
        XCTAssertEqual(SubscriptionStateCache.merged([:], reported: [state], subscriptions: []), [:], "without the source in the profile the state is dropped")
    }

    func testProfileRoundTripsAndOmitsWhatItDoesNotUse() throws {
        let plain = RoutingProfile(groups: [.init(name: "G", type: .select, members: ["DIRECT"])])
        let text = RoutingProfileCoding.encode(plain)
        XCTAssertFalse(text.contains("localSources"))
        XCTAssertFalse(text.contains("sources"))
        XCTAssertFalse(text.contains("excludeFilter"))
        let rich = try XCTUnwrap(draft().candidate.profile)
        XCTAssertEqual(RoutingProfileCoding.decode(RoutingProfileCoding.encode(rich)), rich)
        XCTAssertTrue(RoutingProfileCoding.encode(rich).contains("\"format\":\"yaml\""))
    }

    func testTheProviderConfigurationKeepsLocalSourcesApartAndTheExtensionMergesBoth() {
        var config = base()
        XCTAssertNil(config.providerConfiguration[CoreConfigurationKey.localSources], "absent while there is none")
        config.secretURLs = ["sub1": "https://s.example.com/x?t=1"]
        config.localSources = ["l1": "proxies: []"]
        let stored = config.providerConfiguration
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: stored, makeSecret: { "s" }).localSources, ["l1": "proxies: []"])
        XCTAssertEqual(SecretURLs.read(stored), ["sub1": "https://s.example.com/x?t=1", "l1": "proxies: []"])
        // A retry carries the app's merged map under secretURLs; it wins over a stale local copy of the same id.
        var restart = stored
        restart[CoreConfigurationKey.secretURLs] = ["l1": "proxies: [new]"]
        XCTAssertEqual(SecretURLs.read(restart)["l1"], "proxies: [new]")
        XCTAssertEqual(config.transportSecrets, ["sub1": "https://s.example.com/x?t=1", "l1": "proxies: []"])
    }

    private final class MemorySecrets: SecretStore {
        var value: String?
        func read() throws -> String? { value }
        func write(_ value: String?) throws { self.value = value }
    }

    func testTheBackupKeepsLocalSourcesInTheSecretItemOnly() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-imp-backup-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let links = MemorySecrets(), urls = MemorySecrets()
        let backup = ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: links, urlSecrets: urls)
        let config = draft().candidate
        try backup.save(config)
        let file = try String(contentsOf: backup.fileURL, encoding: .utf8)
        for secret in [password, token, ruleKey] {
            XCTAssertFalse(file.contains(secret), "file: \(secret)")
            XCTAssertFalse(links.value?.contains(secret) ?? false, "share-link item: \(secret)")
            XCTAssertTrue(try XCTUnwrap(urls.value).contains(secret), "secret item: \(secret)")
        }
        XCTAssertEqual(try backup.load(), config)

        // The item written before IMP1 (a flat {id: url}) still reads; without local sources the item stays flat.
        urls.value = #"{"ab12":"https://old.example.com/x"}"#
        XCTAssertEqual(try backup.load()?.secretURLs, ["ab12": "https://old.example.com/x"])
        var plain = base()
        plain.secretURLs = ["ab12": "https://old.example.com/x"]
        try backup.save(plain)
        XCTAssertEqual(urls.value, #"{"ab12":"https:\/\/old.example.com\/x"}"#)
    }

    func testDiagnosticsNeverHoldTheImportsSecrets() {
        let config = draft().candidate
        let input = DiagnosticsBundle.Input(
            appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26", extensionState: .activated, proxyStatus: "运行中",
            routingPaused: false, runtime: nil, coreCrashLog: nil, rules: config.rules, profile: config.profile, shareLinks: config.shareLinks)
        let text = DiagnosticsBundle.entries(for: input).map { String(decoding: $0.data, as: UTF8.self) }.joined(separator: "\n")
        for secret in [password, token, ruleKey, "sub.example.com", "ads.yaml", "localSources\":{"] {
            XCTAssertFalse(text.contains(secret), "\(secret) must not be in the diagnostics bundle")
        }
    }

    // MARK: The imported-rules area

    private let importedText = "DOMAIN,mine.example.com,DIRECT\n\n# AppRoute 导入的规则\nRULE-SET,a,REJECT\nGEOIP,CN,DIRECT\nMATCH,G\n"

    func testImportedAreaParsesAndWritesBackByteForByte() {
        let document = RulesDocument(parsing: importedText)
        XCTAssertEqual(document.text, importedText)
        XCTAssertEqual(document.importedRules, ["RULE-SET,a,REJECT", "GEOIP,CN,DIRECT", "MATCH,G"])
        XCTAssertEqual(document.importedMatchTarget, "G")
        XCTAssertEqual(document.customRows.count, 1, "the area is not part of 自定义规则")
        XCTAssertFalse(document.hasDefault)
    }

    func testImportedAreaBeforeADefaultPartKeepsBoth() {
        let text = importedText + "# AppRoute 内置默认规则\nRULE-SET,x,DIRECT\nMATCH,节点选择\n"
        let document = RulesDocument(parsing: text)
        XCTAssertEqual(document.text, text)
        XCTAssertEqual(document.importedRules?.count, 3)
        XCTAssertTrue(document.hasDefault)
        XCTAssertEqual(document.matchTarget, "节点选择")
        // An imported area that follows the default is part of a hand-edited default: the text is custom rows only.
        let odd = RulesDocument(parsing: "# AppRoute 内置默认规则\nMATCH,A\n# AppRoute 导入的规则\nDOMAIN,a,B\n")
        XCTAssertNil(odd.importedRules)
    }

    func testSettingTheImportedAreaReplacesTheDefaultAndRemovingKeepsTheOwnersLines() {
        var document = RulesDocument(parsing: "DOMAIN,mine.example.com,DIRECT\n\n" + DefaultProfile.make().rules)
        document.setImported(rules: ["DOMAIN,a.example.com,REJECT", "MATCH,G"])
        XCTAssertFalse(document.hasDefault)
        XCTAssertEqual(document.text, "DOMAIN,mine.example.com,DIRECT\n\n# AppRoute 导入的规则\nDOMAIN,a.example.com,REJECT\nMATCH,G")
        document.addCustom(RulesDocument.Rule(kind: .domain, value: "new.example.com", target: "DIRECT")!)
        XCTAssertTrue(document.text.hasPrefix("DOMAIN,new.example.com,DIRECT\nDOMAIN,mine.example.com,DIRECT\n\n# AppRoute 导入的规则"))
        document.removeImported()
        XCTAssertNil(document.importedRules)
        XCTAssertEqual(document.text, "DOMAIN,new.example.com,DIRECT\nDOMAIN,mine.example.com,DIRECT")
    }

    func testResettingBringsTheDefaultBackAndSaysWhatItRemoves() throws {
        let imported = draft().candidate
        let reset = RulesDocument(parsing: imported.rules).resetting()
        XCTAssertTrue(reset.document.hasDefault)
        XCTAssertNil(reset.document.importedRules)
        XCTAssertTrue(reset.removed.contains("导入的规则（3 条）"), "\(reset.removed)")
        XCTAssertEqual(reset.document.text, DefaultProfile.make().rules.trimmingCharacters(in: .newlines) + "\n")
    }

    func testACoreErrorLineInTheImportedAreaBelongsToIt() {
        let document = RulesDocument(parsing: importedText)
        // Line 1 is the owner's rule, 2 the blank, 3 the header, 4... the imported rules.
        XCTAssertEqual(document.owner(ofCoreLine: 1, policies: []), .custom(id: 0))
        XCTAssertNil(document.owner(ofCoreLine: 3, policies: []))
        XCTAssertEqual(document.owner(ofCoreLine: 5, policies: []), .imported)
    }

    func testReferencesToImportedRulesBlockRenamingAndListOnDelete() {
        let config = draft().candidate
        let found = NodeReferences.find(["HK · \(id)"], policies: [], rulesText: config.rules, profile: config.profile)
        XCTAssertEqual(found.rules.map(\.place), [.imported])
        XCTAssertEqual(found.deletionSentences(multiple: false), ["规则 导入的规则 指向此节点，删除后配置无法生效。"])
    }

    func testRuleTargetsAreReadTheWayMihomoReadsThem() {
        XCTAssertEqual(ImportedRules.target(of: "DOMAIN-SUFFIX,a.com,Proxy,no-resolve"), "Proxy")
        XCTAssertEqual(ImportedRules.target(of: "MATCH,Final"), "Final")
        XCTAssertEqual(ImportedRules.target(of: "AND,((DOMAIN,a.com),(NETWORK,UDP)),Block"), "Block")
        XCTAssertEqual(ImportedRules.target(of: "DOMAIN-REGEX,^a,b$,Direct"), "Direct")
        XCTAssertNil(ImportedRules.target(of: "MATCH"))
    }

    // MARK: The extension's side

    private struct CoreFailure: LocalizedError { var errorDescription: String? }

    private func reply(_ message: ProviderMessage, running: Bool = true, analyze: (String, String) throws -> String) -> ProviderReply {
        ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: RoutingState(policies: [], coreRunning: running),
                                       reload: { _ in [] }, analyzeClash: analyze)
    }

    func testTheAnalysisMessageRunsInTheCoreAndReturnsItsPayloadEvenWithTheCoreDown() throws {
        nonisolated(unsafe) var asked: (String, String)?
        let ok = reply(.analyzeClash(yaml: "proxies: []", localID: id), running: false) { asked = ($0, $1); return #"{"nodes":[]}"# }
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.payload, #"{"nodes":[]}"#)
        XCTAssertEqual(asked?.0, "proxies: []")
        XCTAssertEqual(asked?.1, id)
        // The message round trips.
        let data = try ProviderExchange.analyzeRequest(yaml: "a: b", localID: id)
        guard case let .analyzeClash(yaml, localID) = try JSONDecoder().decode(ProviderMessage.self, from: data) else { return XCTFail("wrong case") }
        XCTAssertEqual([yaml, localID], ["a: b", id])
    }

    func testAnalysisFailuresAreOneOfTheFixedSentencesAndNeverQuoteTheFile() {
        let failed = reply(.analyzeClash(yaml: "password: \(password)", localID: id)) { _, _ in
            throw CoreFailure(errorDescription: "the file is not a Clash configuration")
        }
        XCTAssertFalse(failed.ok)
        XCTAssertNil(failed.payload)
        XCTAssertEqual(failed.error, "the file is not a Clash configuration")
        let odd = reply(.analyzeClash(yaml: "x", localID: id)) { _, _ in throw CoreFailure(errorDescription: "yaml: line 3: did not find \(self.password)") }
        XCTAssertEqual(odd.error, "the file could not be read")
        for text in [failed.error, odd.error] { XCTAssertFalse(text?.contains(password) ?? false) }
        XCTAssertEqual(ClashImportFailure.text(for: "the file is not a Clash configuration"), "这不是 Clash 配置文件")
        XCTAssertEqual(ClashImportFailure.text(for: "something else"), "无法读取这个文件")
        // Refused before the core: a bad id, an empty or a too large file.
        nonisolated(unsafe) var called = false
        XCTAssertFalse(reply(.analyzeClash(yaml: "x", localID: "../x")) { _, _ in called = true; return "" }.ok)
        XCTAssertFalse(reply(.analyzeClash(yaml: "", localID: id)) { _, _ in called = true; return "" }.ok)
        XCTAssertFalse(reply(.analyzeClash(yaml: String(repeating: "a", count: ClashImportFailure.maxBytes + 1), localID: id)) { _, _ in called = true; return "" }.ok)
        XCTAssertFalse(called)
    }

    func testTheReplyInterpretationGivesTheAppAReasonInChinese() throws {
        let ok = try JSONEncoder().encode(ProviderReply(ok: true, error: nil, payload: "{}"))
        XCTAssertEqual(try ProviderExchange.interpretAnalysis(ok).get(), "{}")
        let failed = try JSONEncoder().encode(ProviderReply(ok: false, error: "the file is empty"))
        XCTAssertEqual(ProviderExchange.interpretAnalysis(failed), .failure(.init(text: "文件是空的")))
        XCTAssertEqual(ProviderExchange.interpretAnalysis(nil), .failure(.init(text: "系统扩展没有回应。重新激活或重启 AppRoute 后再试。")))
        XCTAssertEqual(ProviderExchange.interpretAnalysis(Data("nope".utf8)), .failure(.init(text: "无法解析系统扩展的回应")))
    }

    func testARuleSetThatCouldNotBeFetchedReachesTheAppByNameAndReasonOnly() {
        let state = RoutingState(policies: [], coreRunning: true)
        let message = ProviderMessage.applyConfiguration(shareLinks: "l", rules: "MATCH,DIRECT", profile: "{\"version\":1}", appPolicies: [])
        let failed = ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: state, reload: { _ in [] },
                                                    apply: { _, _, _ in throw CoreFailure(errorDescription: "rule set \"ads\": the server answered 404 Not Found") })
        XCTAssertEqual(failed.error, "rule set \"ads\": the server answered 404")
        XCTAssertEqual(SubscriptionFailure.localized("已保存，但没有生效：" + (failed.error ?? ""), names: [:]), "规则集「ads」下载失败，服务器返回 404")
        XCTAssertEqual(RuleSetFailure.localized("rule set \"x\": the download timed out"), "规则集「x」下载超时")
        XCTAssertEqual(RuleSetFailure.localized("rule set \"x\": a rule set has no usable local data"), "规则集「x」没有可用数据")
        XCTAssertEqual(RuleSetFailure.redacted("rule set \"x\": Get https://h.example.com/p?token=\(token): boom"),
                       "rule set \"x\": the rule set could not be prepared")
        XCTAssertNil(RuleSetFailure.redacted("rule on line 3 is invalid"))
    }

    func testStartSettingsAcceptALocalSourceAsTheOnlyNodeSource() throws {
        var profile = RoutingProfile()
        profile.localSources = [.init(id: id, name: "办公.yaml")]
        let config: [String: Any] = [
            CoreConfigurationKey.profile: RoutingProfileCoding.encode(profile),
            CoreConfigurationKey.localSources: [id: "proxies: []"],
            CoreConfigurationKey.controllerSecret: "s",
        ]
        let settings = try CoreStartSettings(providerConfiguration: config)
        XCTAssertEqual(settings.secretURLs, [id: "proxies: []"])
    }
}
