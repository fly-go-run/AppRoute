import XCTest

private func proxyPolicy(_ target: String, id: String = "com.a") -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: .proxy(target: target))
}

private func olderConfiguration(rules: String, policies: [AppPolicy] = []) -> ProxyConfiguration {
    var config = ProxyConfiguration(providerConfiguration: [
        CoreConfigurationKey.shareLinks: "vless://a@b:1#x",
        CoreConfigurationKey.rules: rules,
        CoreConfigurationKey.controllerSecret: "s",
    ])
    config.policies = policies
    return config
}

/// Turning the built-in default on for a configuration saved before profiles existed.
final class ProfileMigrationTests: XCTestCase {
    private let defaultRules = DefaultProfile.make().rules

    func testTheOldTemplateAloneBecomesTheDefaultRules() throws {
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: ProfileMigration.legacyTemplate)))
        XCTAssertEqual(outcome.configuration.rules, defaultRules)
        XCTAssertEqual(outcome.configuration.profile, DefaultProfile.make().profile)
        XCTAssertEqual(outcome.keptLines, 0)
        XCTAssertFalse(outcome.configuration.rules.contains("GEOSITE,"), "no geodata needed any more")
        XCTAssertFalse(outcome.configuration.rules.contains("GEOIP,"))
    }

    func testOwnLinesAndCommentsStayAboveTheDefaultRules() throws {
        let rules = """
        # 公司
        DOMAIN-SUFFIX,corp.example.com,DIRECT
        \(ProfileMigration.legacyTemplate)
        PROCESS-NAME,curl,节点选择
        """
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: rules)))
        XCTAssertEqual(outcome.configuration.rules,
                       "# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\nPROCESS-NAME,curl,节点选择\n\n" + defaultRules)
        XCTAssertEqual(outcome.keptLines, 3)
        XCTAssertTrue(outcome.configuration.rules.hasSuffix("MATCH,节点选择\n"))
    }

    func testMigrationIsIdempotent() throws {
        let once = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: "DOMAIN,a.com,DIRECT\n" + ProfileMigration.legacyTemplate)))
        XCTAssertNil(ProfileMigration.migrate(once.configuration), "a profile is stored: nothing left to do")
        // The profile key dropped by an older build that saved the configuration again: only the profile is missing.
        var dropped = once.configuration
        dropped.profile = nil
        let again = try XCTUnwrap(ProfileMigration.migrate(dropped))
        XCTAssertEqual(again.configuration.rules, once.configuration.rules, "the default rules are not appended twice")
        XCTAssertEqual(again.configuration.profile, DefaultProfile.make().profile)
    }

    func testAFreshInstallStartsWithTheDefaultAndNeedsNoMigration() {
        let fresh = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        XCTAssertEqual(fresh.profile, DefaultProfile.make().profile)
        XCTAssertEqual(fresh.rules, CoreDefaults.rulesTemplate)
        XCTAssertEqual(CoreDefaults.rulesTemplate, defaultRules)
        XCTAssertNil(ProfileMigration.migrate(fresh))
        // Survives a save and reload.
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: fresh.providerConfiguration).profile, fresh.profile)
    }

    func testCRLFTemplateOnlyTextBecomesExactlyTheDefaultRules() throws {
        for newline in ["\r\n", "\r"] {
            let text = ProfileMigration.legacyTemplate.components(separatedBy: "\n").joined(separator: newline) + newline
            let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: text)))
            XCTAssertEqual(outcome.configuration.rules, defaultRules, "the old MATCH must not survive and shadow the default")
        }
    }

    func testCRLFAITargetIsRewritten() throws {
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: "DOMAIN-SUFFIX,x.com,AI\r\nDOMAIN-SUFFIX,y.com,DIRECT\r\n")))
        XCTAssertTrue(outcome.configuration.rules.hasPrefix("DOMAIN-SUFFIX,x.com,其他国外 AI\nDOMAIN-SUFFIX,y.com,DIRECT\n\n"))
        XCTAssertFalse(outcome.configuration.rules.contains("\r"))
        XCTAssertEqual(outcome.renamedRuleLines, 1)
    }

    func testANodeNamedAIKeepsItsPolicyAndRuleReferences() throws {
        var config = olderConfiguration(rules: "DOMAIN-SUFFIX,x.com,AI\nMATCH,AI", policies: [proxyPolicy("AI"), proxyPolicy("AI" + RoutingRules.fallbackSuffix, id: "com.b")])
        for links in ["vless://a@b:1#AI", "vless://a@b:1#x\ntrojan://p@h:2#%41I", "vmess://" + Data(#"{"ps":"AI","add":"h"}"#.utf8).base64EncodedString()] {
            config.shareLinks = links
            let outcome = try XCTUnwrap(ProfileMigration.migrate(config))
            XCTAssertEqual(outcome.renamedPolicies, 0, links)
            XCTAssertEqual(outcome.renamedRuleLines, 0, links)
            XCTAssertTrue(outcome.configuration.rules.hasPrefix("DOMAIN-SUFFIX,x.com,AI\n"), links)
            XCTAssertEqual(outcome.configuration.policies, config.policies, links)
        }
    }

    func testNodesWhoseNamesOnlyContainAIDoNotStopTheRename() throws {
        var config = olderConfiguration(rules: "DOMAIN-SUFFIX,x.com,AI", policies: [proxyPolicy("AI")])
        config.shareLinks = "vless://a@b:1#AI-2\nvless://a@b:1#MAIN AI"
        let outcome = try XCTUnwrap(ProfileMigration.migrate(config))
        XCTAssertEqual(outcome.renamedPolicies, 1)
        XCTAssertEqual(outcome.renamedRuleLines, 1)
    }

    func testAnOwnMatchMovesToTheEndInPlaceOfTheDefaultOne() throws {
        let rules = "DOMAIN,a.com,DIRECT\nMATCH,AI\nDOMAIN,late.com,DIRECT\n" + ProfileMigration.legacyTemplate
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: rules)))
        let lines = outcome.configuration.rules.components(separatedBy: "\n").filter { !$0.isEmpty }
        XCTAssertEqual(lines.last, "MATCH,其他国外 AI", "the owner's final rule stays final (and follows the rename)")
        XCTAssertEqual(lines.filter { $0.hasPrefix("MATCH") }.count, 1, "no default MATCH before it")
        XCTAssertTrue(outcome.configuration.rules.hasPrefix("DOMAIN,a.com,DIRECT\nDOMAIN,late.com,DIRECT\n\n# AppRoute 内置默认规则\n"))
        XCTAssertEqual(lines.dropLast().last, "RULE-SET,geoip-cn,DIRECT", "the default rules keep their order up to the end")
        XCTAssertEqual(outcome.movedMatch, 1)
        XCTAssertEqual(outcome.keptLines, 3)
    }

    // MARK: AI -> 国外 AI

    func testPoliciesTargetingAIFollowTheRename() throws {
        let policies = [proxyPolicy("AI", id: "com.a"), proxyPolicy("AI · 可回退", id: "com.b"), proxyPolicy("AI Pro", id: "com.c"),
                        proxyPolicy("流媒体", id: "com.d"),
                        AppPolicy(match: .bundle(identifier: "com.e", path: "/E.app"), displayName: "e", action: .block)]
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: "", policies: policies)))
        XCTAssertEqual(outcome.configuration.policies.map(\.action), [
            .proxy(target: "其他国外 AI"), .proxy(target: "其他国外 AI · 可回退"), .proxy(target: "AI Pro"), .proxy(target: "流媒体"), .block,
        ])
        XCTAssertEqual(outcome.renamedPolicies, 2)
        XCTAssertNil(ProfileMigration.migrate(outcome.configuration))
    }

    func testRuleLinesWithExactlyAIAsTargetAreRewrittenAndNothingElse() throws {
        let rules = """
        DOMAIN-SUFFIX,x.com,AI
        DOMAIN-SUFFIX,ai.example.com,DIRECT
        DOMAIN-KEYWORD,AI,DIRECT
        DOMAIN-SUFFIX,y.com,AI Tools
        DOMAIN-SUFFIX,z.com,MY AI
        IP-CIDR,10.0.0.0/8,AI,no-resolve
        AND,((DOMAIN,a.com),(NETWORK,UDP)),AI
         DOMAIN-SUFFIX,w.com, AI
        # DOMAIN-SUFFIX,c.com,AI
        """
        let outcome = try XCTUnwrap(ProfileMigration.migrate(olderConfiguration(rules: rules)))
        XCTAssertEqual(outcome.configuration.rules, """
        DOMAIN-SUFFIX,x.com,其他国外 AI
        DOMAIN-SUFFIX,ai.example.com,DIRECT
        DOMAIN-KEYWORD,AI,DIRECT
        DOMAIN-SUFFIX,y.com,AI Tools
        DOMAIN-SUFFIX,z.com,MY AI
        IP-CIDR,10.0.0.0/8,其他国外 AI,no-resolve
        AND,((DOMAIN,a.com),(NETWORK,UDP)),其他国外 AI
         DOMAIN-SUFFIX,w.com, 其他国外 AI
        # DOMAIN-SUFFIX,c.com,AI

        \(defaultRules)
        """)
        XCTAssertEqual(outcome.renamedRuleLines, 4)
    }

    func testNoRenameWhenTheStoredProfileHasItsOwnAIGroup() {
        var config = olderConfiguration(rules: "DOMAIN-SUFFIX,x.com,AI", policies: [proxyPolicy("AI")])
        config.profile = RoutingProfile(groups: [.init(name: "AI", type: .select, members: ["节点选择"])])
        XCTAssertNil(ProfileMigration.migrate(config), "a stored profile is never migrated, so the owner's AI group keeps its policies and rules")
    }
}

/// The Swift default and the Go core's fixtures are one definition: they must not drift apart.
final class DefaultProfileDriftTests: XCTestCase {
    private func fixture(_ name: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("core/engine/testdata/\(name)"), encoding: .utf8)
    }

    func testDefaultProfileEqualsTheGoFixture() throws {
        let (profile, rules) = DefaultProfile.make()
        XCTAssertEqual(try fixture("default_rules.txt"), rules)
        let json = try fixture("default_profile.json")
        XCTAssertEqual(RoutingProfileCoding.decode(json), profile)
        XCTAssertEqual(RoutingProfileCoding.encode(profile), json, "regenerate the Go testdata (see profile_test.go) when the default changes")
    }
}

final class ProfileGroupsInTheUseMenuTests: XCTestCase {
    func testRegionGroupsAreOfferedAndHiddenOnesAreNot() throws {
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","自动选择","国外 AI","香港节点","台湾节点","规则更新 · 内置","国外 AI · 可回退","DIRECT"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"自动选择","all":["自动选择","香港 01","DIRECT"]},
          "自动选择": {"name":"自动选择","type":"URLTest","now":"香港 01","all":["香港 01"]},
          "国外 AI": {"name":"国外 AI","type":"Selector","now":"节点选择","all":["节点选择","香港节点"]},
          "香港节点": {"name":"香港节点","type":"URLTest","now":"香港 01","all":["香港 01"]},
          "台湾节点": {"name":"台湾节点","type":"URLTest","now":"REJECT","all":["REJECT"],"hidden":true},
          "规则更新 · 内置": {"name":"规则更新 · 内置","type":"Fallback","now":"香港 01","all":["节点选择","DIRECT"],"hidden":true},
          "国外 AI · 可回退": {"name":"国外 AI · 可回退","type":"Fallback","now":"国外 AI","all":["国外 AI","DIRECT"]},
          "香港 01": {"name":"香港 01","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"},
          "REJECT": {"name":"REJECT","type":"Reject"}
        }}
        """
        let targets = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        XCTAssertEqual(targets.groups.map(\.name), ["节点选择", "自动选择", "国外 AI", "香港节点"],
                       "region groups listed; hollow (hidden), 规则更新 · 内置 and fallback groups are not")
        XCTAssertEqual(targets.nodes.map(\.name), ["香港 01"])
    }
}

final class MenuBarForeignAITests: XCTestCase {
    func testStoredChoiceFollowsTheRename() {
        XCTAssertEqual(MenuBarGroups.renamingForeignAI(["节点选择", "AI", "流媒体"]), ["节点选择", "其他国外 AI", "流媒体"])
        XCTAssertEqual(MenuBarGroups.renamingForeignAI(["节点选择", "国外 AI", "流媒体"]), ["节点选择", "其他国外 AI", "流媒体"])
        XCTAssertEqual(MenuBarGroups.renamingForeignAI(["AI", "国外 AI", "其他国外 AI"]), ["其他国外 AI"], "no duplicate")
        XCTAssertNil(MenuBarGroups.renamingForeignAI(["节点选择", "AI Tools"]))
    }

    func testMigrationRewritesTheStoredPreferenceOnce() throws {
        let defaults = isolatedDefaults()
        XCTAssertFalse(MenuBarGroups.migrateStoredForeignAI(in: defaults, key: "menuBarGroups"), "nothing stored")
        defaults.set(["AI", "流媒体"], forKey: "menuBarGroups")
        XCTAssertTrue(MenuBarGroups.migrateStoredForeignAI(in: defaults, key: "menuBarGroups"))
        XCTAssertEqual(defaults.stringArray(forKey: "menuBarGroups"), ["其他国外 AI", "流媒体"])
        XCTAssertFalse(MenuBarGroups.migrateStoredForeignAI(in: defaults, key: "menuBarGroups"), "once")
    }
}

final class CoreProfileHandoffTests: XCTestCase {
    func testStartSettingsCarryTheStoredProfile() throws {
        let json = RoutingProfileCoding.encode(DefaultProfile.make().profile)
        let settings = try CoreStartSettings(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x", CoreConfigurationKey.controllerSecret: "s",
            CoreConfigurationKey.profile: json,
        ])
        XCTAssertEqual(settings.profile, json, "handed to the core as stored; the core parses it strictly")
        XCTAssertEqual(try CoreStartSettings(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x", CoreConfigurationKey.controllerSecret: "s",
        ]).profile, "")
    }

    func testApplyResultDecodesTheCoresJSON() {
        let json = """
        {"missingTargets":["X"],"groupIssues":[{"group":"台湾节点","reason":"no-match"},{"group":"台湾节点","reason":"bad-filter"},{"group":"韩国节点","reason":"no-match"}],
         "ruleSets":[{"name":"a","entries":1,"updatedAt":1}],"dnsAtNextStart":true}
        """
        XCTAssertEqual(CoreApplyResult.decode(json), CoreApplyResult(missingTargets: ["X"], groupIssues: ["台湾节点", "韩国节点"]))
        XCTAssertEqual(CoreApplyResult.decode("{}"), CoreApplyResult())
        XCTAssertNil(CoreApplyResult.decode("not json"))
        // The status JSON has the same shape.
        XCTAssertEqual(CoreApplyResult.decode(#"{"running":true,"groupIssues":[{"group":"A","reason":"no-match"}]}"#)?.groupIssues, ["A"])
    }

    func testBackupKeepsTheProfile() throws {
        let profile = DefaultProfile.make().profile
        let document = ConfigurationBackup.Document(rules: "r", appPolicies: [], routingPaused: false, controllerPort: 1, controllerSecret: "s",
                                                    profile: RoutingProfileCoding.encode(profile))
        let decoded = try JSONDecoder().decode(ConfigurationBackup.Document.self, from: JSONEncoder().encode(document))
        XCTAssertEqual(RoutingProfileCoding.decode(decoded.profile), profile)
        // A backup written before the profile existed still decodes.
        let old = try JSONDecoder().decode(ConfigurationBackup.Document.self, from: Data(
            #"{"rules":"r","appPolicies":[],"routingPaused":false,"controllerPort":1,"controllerSecret":"s"}"#.utf8))
        XCTAssertNil(old.profile)
    }
}
