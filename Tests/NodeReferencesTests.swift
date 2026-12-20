import XCTest

final class NodeReferencesTests: XCTestCase {
    func testOfflineNodesReflectSavedRenamesAndCopies() {
        var profile = RoutingProfile()
        profile.localSources = [.init(id: "file", name: "本地"), .init(id: "manual-copies", name: "手动副本")]
        let rows = ["HK · file", "HK · sub"].map {
            NodeRow(name: $0, type: "SOCKS5", delay: .unknown, isCurrent: false, isTestable: false)
        }
        let group = GroupSnapshot(name: CoreDefaults.selectGroup, kind: .selector, current: "HK · file",
                                  currentNode: "HK · file", currentDelay: .unknown, rows: rows)
        let result = LocalNodeIndex.reconcile([group], local: ["SG · file", "HK · manual-copies"], profile: profile)
        XCTAssertEqual(result[0].rows.map(\.name), ["HK · sub", "SG · file", "HK · manual-copies"])
        XCTAssertNil(result[0].current)
    }

    func testMenuChecksExactOwnershipEvenWithSharedDisplayNames() {
        var profile = RoutingProfile()
        profile.localSources = [.init(id: "file", name: "本地")]
        profile.subscriptions = [.init(id: "sub", name: "订阅")]
        for action in [SourceNodeEdit.Action.edit, .rename, .delete] {
            XCTAssertNotNil(SourceNodeEdit(target: "HK · file", manual: false, profile: profile, action: action))
            XCTAssertNil(SourceNodeEdit(target: "HK · sub", manual: false, profile: profile, action: action))
            XCTAssertNil(SourceNodeEdit(target: "HK · file", manual: true, profile: profile, action: action))
        }
        for action in [SourceNodeEdit.Action.copy, .details] {
            XCTAssertNotNil(SourceNodeEdit(target: "HK · sub", manual: false, profile: profile, action: action))
            XCTAssertNotNil(SourceNodeEdit(target: "HK", manual: true, profile: profile, action: action))
            XCTAssertNil(SourceNodeEdit(target: "DIRECT", manual: false, profile: profile, action: action))
        }
    }

    func testRenameIncludesRawRuleTargetsWithoutChangingPayloadsOrFormatting() throws {
        let lines = [
            " AND,((NETWORK,TCP),(DST-PORT,443)), HK \r",
            "OR,((DOMAIN,HK),(DOMAIN,other.example)),HK",
            "NOT,((DOMAIN,HK)),HK",
            "DOMAIN-REGEX,^(HK|a{1,3})\\.example$,HK",
            "PROCESS-NAME-REGEX,^tool{1,3}$,HK",
            "PROCESS-PATH-REGEX,^/tmp/(HK|tool{1,3})$,HK",
            "PROCESS-NAME,Foo (bar),HK",
            "RULE-SET,custom,HK,no-resolve",
            "GEOIP,CN,HK,no-resolve",
            "MATCH,HK",
        ]
        let untouched = ["# DOMAIN,example.com,HK", "DOMAIN,HK,DIRECT", "SUB-RULE,(NETWORK,TCP),HK", ""]
        var config = configuration()
        config.shareLinks = "trojan://sample-password@a.example.com:443#HK"
        config.rules = (lines + untouched).joined(separator: "\n")
        let found = NodeReferences.find(["HK"], policies: [], rulesText: config.rules, profile: nil)
        XCTAssertEqual(found.rules.count, lines.count)
        XCTAssertFalse(found.deletionSentences(multiple: false).isEmpty)

        let updated = try NodeEdit.renaming("HK", to: "Tokyo (备用)", in: config).get()
        let expected = lines.map { line in
            // All test targets have a following comma or end-of-line; payload occurrences must stay untouched.
            let range = line.range(of: "HK", options: .backwards)!
            return line.replacingCharacters(in: range, with: "Tokyo (备用)")
        }
        XCTAssertEqual(updated.rules, (expected + untouched).joined(separator: "\n"))
        XCTAssertEqual(NodeList(text: updated.shareLinks).nodes.map(\.name), ["Tokyo (备用)"])
        XCTAssertTrue(NodeReferences.find(["HK"], policies: [], rulesText: updated.rules, profile: nil).isEmpty)
        XCTAssertEqual(NodeReferences.find(["Tokyo (备用)"], policies: [], rulesText: updated.rules, profile: nil).rules.count, lines.count)
    }

    func testRawRuleReferencePreventsRenameToAnUnexpressibleTarget() {
        var config = configuration()
        config.shareLinks = "trojan://sample-password@a.example.com:443#HK"
        config.rules = "AND,((NETWORK,TCP),(DST-PORT,443)),HK\nMATCH,DIRECT"
        guard case .failure(.notExpressible) = NodeEdit.renaming("HK", to: "Tokyo,2", in: config) else {
            return XCTFail("a raw rule's outbound cannot contain a comma")
        }
    }

    private let node = "日本 Hysteria2"

    private func policy(_ id: String, _ name: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(name).app"), displayName: name, action: action, strict: strict)
    }

    /// Apps on the node (one strict), a rule, a rule set and the final rule on it, and the node as landing node and as entry.
    private func configuration() -> ProxyConfiguration {
        var document = RulesDocument(parsing: "# 公司内网\nDOMAIN-SUFFIX,corp.example.com,\(node)\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\n" + DefaultProfile.make().rules)
        document.setRuleSetTarget(name: "geosite-netflix", to: node)
        document.setMatchTarget(node)
        var profile = DefaultProfile.make().profile
        profile.chains = [RoutingProfile.Chain(node: "家宽", via: node), RoutingProfile.Chain(node: node, via: CoreDefaults.autoGroup),
                          RoutingProfile.Chain(node: "其他", via: "香港")]
        return ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: [NodeFixtures.hysteria2, NodeFixtures.vless, NodeFixtures.trojan].joined(separator: "\n"),
            CoreConfigurationKey.rules: document.text,
            CoreConfigurationKey.profile: RoutingProfileCoding.encode(profile),
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode([
                policy("a.cursor", "Cursor", .proxy(target: node), strict: true),
                policy("b.chrome", "Chrome", .proxy(target: node)),
                policy("c.slack", "Slack", .proxy(target: "国外 AI")),
                policy("d.wechat", "WeChat", .direct),
            ]),
            CoreConfigurationKey.controllerSecret: "fixture",
        ])
    }

    // MARK: References

    func testFindsPoliciesRulesAndChainsThatNameANode() {
        let config = configuration()
        let found = NodeReferences.find([node], policies: config.policies, rulesText: config.rules, profile: config.profile)
        XCTAssertEqual(found.apps.map(\.displayName), ["Cursor", "Chrome"])
        XCTAssertEqual(found.rules.map(\.place), [.custom(text: "*.corp.example.com"), .ruleSet(name: "geosite-netflix"), .final])
        XCTAssertEqual(found.chains.map(\.role), [.entry, .landing])
        XCTAssertEqual(found.chains.map(\.chain.node), ["家宽", node])
        XCTAssertFalse(found.isEmpty)
    }

    func testANodeNothingNamesHasNoReferences() {
        let config = configuration()
        let found = NodeReferences.find(["Trojan 示例"], policies: config.policies, rulesText: config.rules, profile: config.profile)
        XCTAssertTrue(found.isEmpty)
        XCTAssertTrue(found.deletionSentences(multiple: false).isEmpty)
    }

    func testSeveralNodesAreFoundTogether() {
        let config = configuration()
        let found = NodeReferences.find([node, "香港"], policies: config.policies, rulesText: config.rules, profile: config.profile)
        XCTAssertEqual(found.chains.map(\.node), [node, node, "香港"])
    }

    func testTheDeleteMessageNamesTheAppsRulesAndEntryChains() {
        let config = configuration()
        let found = NodeReferences.find([node], policies: config.policies, rulesText: config.rules, profile: config.profile)
        let sentences = found.deletionSentences(multiple: false)
        XCTAssertEqual(sentences[0], "Cursor、Chrome 使用此节点，删除后会被拦截。")
        XCTAssertEqual(sentences[1], "规则 *.corp.example.com、Netflix、其他流量 指向此节点，删除后配置无法生效。")
        XCTAssertEqual(sentences[2], "家宽 以此节点为入口，删除后链式代理失效。")
        XCTAssertEqual(sentences.count, 3, "the node's own chain as a landing node is not a consequence")
    }

    func testALongListStaysOneSentence() {
        let names = (1...6).map { "App\($0)" }
        let policies = names.map { policy("id.\($0)", $0, .proxy(target: node)) }
        let found = NodeReferences.find([node], policies: policies, rulesText: "", profile: nil)
        XCTAssertEqual(found.deletionSentences(multiple: true)[0], "App1、App2、App3、App4 等 6 项 使用这些节点，删除后会被拦截。")
    }

    // MARK: Rename cascade

    func testRenameRewritesLinksPoliciesRulesAndChainsInOneResult() throws {
        let config = configuration()
        let new = "东京 Hysteria2"
        let result = try XCTUnwrap(try? NodeEdit.renaming(node, to: new, in: config).get())

        XCTAssertEqual(NodeList(text: result.shareLinks).nodes.map(\.name), [new, "香港 Reality", "Trojan 示例"])
        XCTAssertEqual(result.policies.map(\.action), [.proxy(target: new), .proxy(target: new), .proxy(target: "国外 AI"), .direct])
        XCTAssertEqual(result.policies.map(\.strict), [true, false, false, false], "only the target changes")
        let document = RulesDocument(parsing: result.rules)
        XCTAssertEqual(document.ruleSets.first { $0.name == "geosite-netflix" }?.target, new)
        XCTAssertEqual(document.matchTarget, new)
        XCTAssertTrue(result.rules.contains("DOMAIN-SUFFIX,corp.example.com,\(new)"))
        XCTAssertTrue(result.rules.contains("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"), "other lines are byte for byte")
        XCTAssertEqual(result.profile?.chains, [RoutingProfile.Chain(node: "家宽", via: new), RoutingProfile.Chain(node: new, via: CoreDefaults.autoGroup),
                                               RoutingProfile.Chain(node: "其他", via: "香港")])
        let after = NodeReferences.find([node], policies: result.policies, rulesText: result.rules, profile: result.profile)
        XCTAssertTrue(after.isEmpty, "nothing names the old name any more")
        XCTAssertEqual(result.profile?.groups, config.profile?.groups)
        XCTAssertEqual(result.enhancedMode, config.enhancedMode)
    }

    func testChainsAreWrittenAsOnePathEntryFirstForEitherRole() {
        let config = configuration()
        let found = NodeReferences.find([node], policies: [], rulesText: "", profile: config.profile)
        XCTAssertEqual(found.chainPaths(hidingOwnEntry: false), ["\(node) → 家宽", "\(CoreDefaults.autoGroup) → \(node)"])
        // With the 入口 row shown, the node's own chain (it is the landing node) is not repeated.
        XCTAssertEqual(found.chainPaths(hidingOwnEntry: true), ["\(node) → 家宽"])
    }

    func testChainPathsShowSubscriptionNodesByTheirNames() {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        var profile = RoutingProfile()
        profile.chains = [.init(node: "东京 01 · ab12", via: "香港 01 · ab12")]
        let found = NodeReferences.find(["香港 01 · ab12", "东京 01 · ab12"], policies: [], rulesText: "", profile: profile)
        XCTAssertEqual(found.chainPaths(hidingOwnEntry: false), ["香港 01 → 东京 01"])
        // Two nodes of one name are told apart by their subscription, as the pickers do.
        let labels = ChainRules.NodeLabels(names: ["香港 01 · ab12", "香港 01 · cd34", "东京 01 · ab12"])
        XCTAssertEqual(found.chainPaths(hidingOwnEntry: false, labels: labels), ["香港 01（极光云） → 东京 01"])
    }

    func testRenameOfAnUnreferencedNodeChangesOnlyTheLinks() throws {
        let config = configuration()
        let result = try XCTUnwrap(try? NodeEdit.renaming("Trojan 示例", to: "办公室", in: config).get())
        XCTAssertEqual(result.policies, config.policies)
        XCTAssertEqual(result.rules, config.rules)
        XCTAssertEqual(result.profile, config.profile)
        XCTAssertNotEqual(result.shareLinks, config.shareLinks)
    }

    func testRenameToTheSameNameChangesNothingAndABadNameChangesNothing() throws {
        let config = configuration()
        XCTAssertEqual(try NodeEdit.renaming(node, to: node, in: config).get(), config)
        for bad in ["", "香港 Reality", "Claude", "其他国外 AI", "DIRECT", "A · 入口"] {
            guard case let .failure(problem) = NodeEdit.renaming(node, to: bad, in: config) else { return XCTFail("\(bad) was accepted") }
            XCTAssertNotNil(problem.text)
        }
    }

    func testARenamedNodeThatRulesNameCannotGetACommaName() {
        guard case let .failure(problem) = NodeEdit.renaming(node, to: "东京, 1", in: configuration()) else { return XCTFail("accepted") }
        XCTAssertEqual(problem, .notExpressible)
    }

    // MARK: Delete

    func testDeleteRemovesTheLinksAndRewritesNothingElse() throws {
        let config = configuration()
        let result = try NodeEdit.deleting([node], from: config).get()
        XCTAssertEqual(NodeList(text: result.shareLinks).nodes.map(\.name), ["香港 Reality", "Trojan 示例"])
        XCTAssertEqual(result.policies, config.policies, "a policy that pointed at it stays; the core blocks it as 目标不存在")
        XCTAssertEqual(result.rules, config.rules)
        XCTAssertEqual(result.profile, config.profile)
    }

    func testTheLastNodeCannotBeDeleted() throws {
        let config = configuration()
        let names = Set(NodeList(text: config.shareLinks).nodes.map(\.name))
        guard case let .failure(refusal) = NodeEdit.deleting(names, from: config) else { return XCTFail("deleted every node") }
        XCTAssertEqual(refusal.text, "至少保留一个节点")
        XCTAssertNoThrow(try NodeEdit.deleting(names.subtracting(["Trojan 示例"]), from: config).get(), "one left is enough")
    }

    func testDeletingTheFirstOfTwoSameNamedNodesDoesNotMoveWhatNamedTheOther() throws {
        var config = configuration()
        config.shareLinks = "trojan://sample-password@a.example.com:443#HK\ntrojan://sample-password@b.example.com:443#HK\n"
        config.policies = [policy("a.cursor", "Cursor", .proxy(target: "HK-2"))]
        let result = try NodeEdit.deleting(["HK"], from: config).get()
        XCTAssertEqual(NodeList(text: result.shareLinks).nodes.map(\.name), ["HK-2"])
        XCTAssertEqual(result.policies, config.policies, "Cursor still names HK-2, which is still the b server")
    }

    // MARK: Parentheses in a name

    func testRenamingToANameWithParenthesesRewritesTheRulesToo() throws {
        let config = configuration()
        let new = "东京 (备用)"
        let result = try NodeEdit.renaming(node, to: new, in: config).get()
        XCTAssertTrue(result.rules.contains("DOMAIN-SUFFIX,corp.example.com,\(new)"))
        XCTAssertEqual(result.policies.first?.action, .proxy(target: new))
        let document = RulesDocument(parsing: result.rules)
        XCTAssertEqual(document.matchTarget, new)
        XCTAssertEqual(document.ruleSets.first { $0.name == "geosite-netflix" }?.target, new)
        XCTAssertTrue(NodeReferences.find([node], policies: result.policies, rulesText: result.rules, profile: result.profile).isEmpty)
        XCTAssertFalse(NodeReferences.find([new], policies: result.policies, rulesText: result.rules, profile: result.profile).rules.isEmpty,
                       "the rule is still shown as a rule")
    }

    func testARuleLineWithParenthesesInTheMatchStaysARawRow() {
        let document = RulesDocument(parsing: "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\nPROCESS-NAME,Foo (bar),DIRECT\nDOMAIN-SUFFIX,a.com,HK (备用)")
        XCTAssertEqual(document.customRows.map { row -> Bool in if case .rule = row.entry { return true } else { return false } }, [false, false, true])
    }

    func testARenameThatARuleLineCannotCarryIsRefusedBeforeAnythingChanges() {
        var config = configuration()
        config.rules = "DOMAIN-SUFFIX,corp.example.com,\(node)\n" + DefaultProfile.make().rules
        XCTAssertNotNil(try? NodeEdit.renaming(node, to: "东京", in: config).get())
        // A comma cannot be written into a rule line: refused up front, and `NodeEdit` re-checks that nothing is left on the old name.
        guard case let .failure(problem) = NodeEdit.renaming(node, to: "东京,2", in: config) else { return XCTFail("accepted") }
        XCTAssertEqual(problem, .notExpressible)
        XCTAssertEqual(NodeNaming.Problem.referencesBlocked.text, "引用这个节点的规则无法改写")
    }
}
