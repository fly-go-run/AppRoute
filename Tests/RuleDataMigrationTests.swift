import XCTest

/// V2-R1: saved profiles move from the MetaCubeX `.mrs` built-in sets to our own `text` sets.
final class RuleDataMigrationTests: XCTestCase {
    private let old = "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo"
    private let new = "https://github.com/fly-go-run/approute-rules/raw/release"

    /// The default as a build before V2-R1 stored it: `.mrs` sets at the MetaCubeX address, plus the Netflix IP set and its rule line.
    private func legacyConfiguration(extraSets: [RoutingProfile.RuleSet] = [], extraRules: String = "") -> ProxyConfiguration {
        var (profile, rules) = DefaultProfile.make()
        profile.ruleSets = profile.ruleSets.map { set in
            var legacy = set
            legacy.url = set.url.replacingOccurrences(of: new, with: old).replacingOccurrences(of: ".txt", with: ".mrs")
            legacy.format = .mrs
            return legacy
        }
        let netflix = RoutingProfile.RuleSet(name: "geoip-netflix", url: "\(old)/geoip/netflix.mrs", behavior: .ipcidr, format: .mrs)
        let at = profile.ruleSets.firstIndex { $0.name == "geoip-google" }!
        profile.ruleSets.insert(netflix, at: at)
        profile.ruleSets += extraSets
        rules = rules.replacingOccurrences(of: "RULE-SET,geoip-google,", with: "RULE-SET,geoip-netflix,流媒体,no-resolve\nRULE-SET,geoip-google,")
        var configuration = ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x", CoreConfigurationKey.controllerSecret: "s",
        ])
        configuration.profile = profile
        configuration.rules = extraRules + rules
        return configuration
    }

    func testBuiltInSetsMoveToOurAddressAndTextFormat() throws {
        let before = legacyConfiguration()
        XCTAssertEqual(before.profile?.ruleSets.count, 23)
        let outcome = try XCTUnwrap(RuleDataMigration.migrate(before))
        XCTAssertEqual(outcome.moved, 22)
        XCTAssertEqual(outcome.removed, 1)
        XCTAssertEqual(outcome.configuration.profile, DefaultProfile.make().profile, "the migrated default is the new default")
        XCTAssertEqual(outcome.configuration.rules, DefaultProfile.make().rules, "the Netflix IP rule is gone, the others keep their order")
    }

    func testNameBehaviorIntervalAndTargetsStay() throws {
        var before = legacyConfiguration()
        let at = try XCTUnwrap(before.profile?.ruleSets.firstIndex { $0.name == "geosite-cn" })
        before.profile?.ruleSets[at].interval = 3600
        before.rules = before.rules.replacingOccurrences(of: "RULE-SET,geosite-cn,DIRECT", with: "RULE-SET,geosite-cn,节点选择")
        let after = try XCTUnwrap(RuleDataMigration.migrate(before)).configuration
        let cn = try XCTUnwrap(after.profile?.ruleSets.first { $0.name == "geosite-cn" })
        XCTAssertEqual(cn.url, "\(new)/geosite/cn.txt")
        XCTAssertEqual(cn.format, .text)
        XCTAssertEqual(cn.behavior, .domain)
        XCTAssertEqual(cn.interval, 3600)
        XCTAssertTrue(after.rules.contains("RULE-SET,geosite-cn,节点选择"))
    }

    func testUserSetsAreNeverTouched() throws {
        let mine = RoutingProfile.RuleSet(name: "geosite-cn-mine", url: "https://rules.example.com/geosite/cn.mrs", behavior: .domain, format: .mrs)
        // Same file name at another host, and a look-alike under the MetaCubeX address (other branch): neither is a built-in address.
        let lookalike = RoutingProfile.RuleSet(name: "other", url: "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geo/geosite/cn.mrs",
                                               behavior: .domain, format: .mrs, interval: 600)
        let after = try XCTUnwrap(RuleDataMigration.migrate(legacyConfiguration(extraSets: [mine, lookalike]))).configuration
        XCTAssertEqual(after.profile?.ruleSets.suffix(2), [mine, lookalike])
    }

    func testAUserRuleNamingNetflixIPKeepsItsOtherLinesAndAComment() throws {
        let extra = "# geoip-netflix 以前走流媒体\nDOMAIN-SUFFIX,netflix.example,DIRECT\n"
        let after = try XCTUnwrap(RuleDataMigration.migrate(legacyConfiguration(extraRules: extra))).configuration
        XCTAssertTrue(after.rules.hasPrefix(extra), "only the RULE-SET line of the removed set goes")
        XCTAssertFalse(after.rules.contains("RULE-SET,geoip-netflix"))
    }

    func testARenamedNetflixIPSetIsRemovedWithItsLine() throws {
        var before = legacyConfiguration()
        let at = try XCTUnwrap(before.profile?.ruleSets.firstIndex { $0.name == "geoip-netflix" })
        before.profile?.ruleSets[at].name = "nf-ip"
        before.rules = before.rules.replacingOccurrences(of: "geoip-netflix", with: "nf-ip")
        let after = try XCTUnwrap(RuleDataMigration.migrate(before)).configuration
        XCTAssertFalse(after.rules.contains("nf-ip"))
        XCTAssertNil(after.profile?.ruleSets.first { $0.name == "nf-ip" })
    }

    func testCRAndCRLFRulesKeepTheOtherLinesAndDropTheNetflixIPOne() throws {
        for newline in ["\r\n", "\r"] {
            var before = legacyConfiguration(extraRules: "DOMAIN-SUFFIX,corp.example.com,DIRECT\n")
            before.rules = before.rules.components(separatedBy: "\n").joined(separator: newline)
            let after = try XCTUnwrap(RuleDataMigration.migrate(before)).configuration
            XCTAssertFalse(after.rules.contains("geoip-netflix"))
            XCTAssertFalse(after.rules.contains("\r"))
            XCTAssertEqual(after.rules, "DOMAIN-SUFFIX,corp.example.com,DIRECT\n" + DefaultProfile.make().rules)
        }
    }

    func testOnlyTheLastGoodCopyBeingOldIsMigratedAndNodesStay() throws {
        var config = legacyConfiguration()
        let old = config.snapshot
        config = ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x", CoreConfigurationKey.controllerSecret: "s",
        ])
        config.lastGood = ProxyConfiguration.LastGood(rules: old.rules, profile: old.profile, shareLinks: "vless://keep@h:2#k",
                                                      secretURLs: ["id": "https://sub.example/t?token=1"])
        let outcome = try XCTUnwrap(RuleDataMigration.migrate(config))
        XCTAssertEqual(outcome.configuration.profile, config.profile, "the current profile was already new")
        XCTAssertEqual(outcome.configuration.rules, config.rules)
        let last = try XCTUnwrap(outcome.configuration.lastGood)
        XCTAssertEqual(last.profile, DefaultProfile.make().profile)
        XCTAssertEqual(last.rules, DefaultProfile.make().rules)
        XCTAssertEqual(last.shareLinks, "vless://keep@h:2#k")
        XCTAssertEqual(last.secretURLs, ["id": "https://sub.example/t?token=1"])
        XCTAssertNil(RuleDataMigration.migrate(outcome.configuration))
    }

    func testRunningItAgainOrOnTheNewDefaultChangesNothing() throws {
        let once = try XCTUnwrap(RuleDataMigration.migrate(legacyConfiguration())).configuration
        XCTAssertNil(RuleDataMigration.migrate(once))
        XCTAssertNil(RuleDataMigration.migrate(ProxyConfiguration(providerConfiguration: nil)), "a fresh install already has the new data")
    }

    func testNoProfileMeansNothingToMigrate() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = nil
        XCTAssertNil(RuleDataMigration.migrate(configuration))
    }

    func testEveryOldBuiltInAddressHasAMove() {
        let moves = DefaultProfile.legacyRuleSetMoves
        XCTAssertEqual(moves.count, 23)
        XCTAssertEqual(moves.filter { $0.new == nil }.map(\.old), ["\(old)/geoip/netflix.mrs"])
        XCTAssertEqual(Set(moves.compactMap(\.new)), Set(DefaultProfile.make().profile.ruleSets.map(\.url)))
    }
}
