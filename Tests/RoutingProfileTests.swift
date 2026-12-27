import XCTest

final class RoutingProfileTests: XCTestCase {
    private func sample() -> RoutingProfile {
        RoutingProfile(
            groups: [
                .init(name: "AI", type: .select, members: ["节点选择", "香港节点", "美国节点"], initial: "节点选择"),
                .init(name: "香港节点", type: .urlTest, filter: "🇭🇰|HK|Hong|香港", interval: 600, tolerance: 100),
                .init(name: "兜底", type: .fallback, members: ["香港节点", "DIRECT"], interval: 300),
            ],
            ruleSets: [
                .init(name: "ai", url: "https://example.com/ai.mrs", behavior: .domain, format: .mrs, interval: 86400),
                .init(name: "cidr", url: "https://example.com/c.txt", behavior: .ipcidr, format: .text),
                .init(name: "mixed", url: "https://example.com/m.list", behavior: .classical, format: .list),
            ],
            systemDNSDomains: ["+.apple.com", "+.icloud.com"])
    }

    func testJSONRoundTrip() {
        let profile = sample()
        let json = RoutingProfileCoding.encode(profile)
        XCTAssertEqual(RoutingProfileCoding.decode(json), profile)
    }

    func testExactFieldNames() throws {
        let json = RoutingProfileCoding.encode(sample())
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["version", "groups", "ruleSets", "systemDNSDomains"])
        XCTAssertEqual(object["version"] as? Int, 1)
        let groups = try XCTUnwrap(object["groups"] as? [[String: Any]])
        XCTAssertEqual(Set(groups[0].keys), ["name", "type", "members", "initial"])
        XCTAssertEqual(Set(groups[1].keys), ["name", "type", "members", "filter", "interval", "tolerance"])
        XCTAssertEqual(groups.map { $0["type"] as? String }, ["select", "url-test", "fallback"])
        let sets = try XCTUnwrap(object["ruleSets"] as? [[String: Any]])
        XCTAssertEqual(Set(sets[0].keys), ["name", "url", "behavior", "format", "interval"])
        XCTAssertEqual(sets.map { $0["behavior"] as? String }, ["domain", "ipcidr", "classical"])
        XCTAssertEqual(sets.map { $0["format"] as? String }, ["mrs", "text", "list"])
        XCTAssertTrue(json.contains("https://example.com/ai.mrs"), "slashes are not escaped")
    }

    /// The JSON example of docs/specs/UI6-config-model.md, verbatim: the url-test group has no `members`.
    func testDecodesTheSpecExampleVerbatim() throws {
        let json = """
        {
          "version": 1,
          "groups": [
            {"name": "AI", "type": "select", "members": ["节点选择", "香港节点", "美国节点"], "initial": "节点选择"},
            {"name": "香港节点", "type": "url-test", "filter": "🇭🇰|HK|Hong|香港", "interval": 600, "tolerance": 100}
          ],
          "ruleSets": [
            {"name": "ai", "url": "https://…/geosite/category-ai-!cn.mrs", "behavior": "domain", "format": "mrs", "interval": 86400}
          ],
          "systemDNSDomains": ["+.apple.com", "+.icloud.com"]
        }
        """
        let profile = try XCTUnwrap(RoutingProfileCoding.decode(json), "a missing members key must not lose the profile")
        XCTAssertEqual(profile.groups[0].members, ["节点选择", "香港节点", "美国节点"])
        XCTAssertEqual(profile.groups[1].type, .urlTest)
        XCTAssertEqual(profile.groups[1].members, [])
        XCTAssertEqual(profile.groups[1].filter, "🇭🇰|HK|Hong|香港")
        XCTAssertEqual(profile.groups[1].tolerance, 100)
        XCTAssertEqual(profile.ruleSets[0].behavior, .domain)
        XCTAssertEqual(profile.ruleSets[0].format, .mrs)
        XCTAssertEqual(profile.systemDNSDomains, ["+.apple.com", "+.icloud.com"])
    }

    func testUnreadableOrNewerProfileDecodesToNil() {
        XCTAssertNil(RoutingProfileCoding.decode(nil))
        XCTAssertNil(RoutingProfileCoding.decode(""))
        XCTAssertNil(RoutingProfileCoding.decode("not json"))
        XCTAssertNil(RoutingProfileCoding.decode(#"{"version":2,"groups":[],"ruleSets":[],"systemDNSDomains":[]}"#))
        XCTAssertNil(RoutingProfileCoding.decode(#"{"version":1,"groups":[{"name":"x","type":"load-balance","members":[]}],"ruleSets":[],"systemDNSDomains":[]}"#))
        XCTAssertNil(RoutingProfileCoding.decode(#"{"version":1,"groups":[],"ruleSets":[{"name":"x","url":"https://e.com/x","behavior":"domain","format":"xml","interval":1}],"systemDNSDomains":[]}"#))
    }

    func testGroupNameRules() {
        for bad in ["", "DIRECT", "direct", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "节点选择", "自动选择", "AI · 可回退", " AI"] {
            XCTAssertFalse(RoutingProfile.isValidGroupName(bad), bad)
        }
        for good in ["AI", "流媒体", "谷歌服务", "PROXY", "香港节点"] {
            XCTAssertTrue(RoutingProfile.isValidGroupName(good), good)
        }
    }

    func testProfileKeyName() {
        XCTAssertEqual(CoreConfigurationKey.profile, "profile")
    }

    func testProxyConfigurationReadsAndWritesProfile() {
        var config = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.rules: "MATCH,DIRECT"], makeSecret: { "s" })
        XCTAssertNil(config.profile, "rules without a profile key: an older configuration (ProfileMigration turns the default on)")
        XCTAssertNil(config.providerConfiguration[CoreConfigurationKey.profile], "nil profile writes no key")

        config.profile = sample()
        let written = config.providerConfiguration
        let stored = written[CoreConfigurationKey.profile] as? String
        XCTAssertEqual(RoutingProfileCoding.decode(stored), sample())
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: written), config)

        XCTAssertNil(ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.rules: "", CoreConfigurationKey.profile: "garbage"]).profile)
    }
}

final class DefaultProfileTests: XCTestCase {
    private func ruleLines() -> [String] {
        DefaultProfile.make().rules.split(separator: "\n").filter { !$0.hasPrefix("#") }.map(String.init)
    }

    func testDefaultProfileIsValid() {
        let (profile, rules) = DefaultProfile.make()
        assertValid(profile: profile, rules: rules)
        XCTAssertEqual(profile.version, 1)
        XCTAssertEqual(ruleLines().last, "MATCH,节点选择")
    }

    func testDefaultShape() {
        let (profile, rules) = DefaultProfile.make()
        XCTAssertEqual(profile.groups.map(\.name), DefaultProfile.serviceGroups)
        XCTAssertEqual(RoutingProfile.allNodesFilter, ".*")
        XCTAssertEqual(profile.ruleSets.count, 22)
        XCTAssertFalse(rules.contains("节点\n"))
        XCTAssertTrue(rules.hasSuffix("MATCH,节点选择\n"))
        XCTAssertEqual(profile.groups.map(\.name), ["Claude", "OpenAI", "Gemini", "其他国外 AI", "国内 AI", "流媒体", "Telegram", "谷歌服务", "微软服务", "苹果服务"])
        for name in ["Claude", "OpenAI", "Gemini"] {
            let group = profile.groups.first { $0.name == name }
            XCTAssertEqual(group?.members, ["其他国外 AI", "节点选择", "自动选择", "DIRECT"], name)
            XCTAssertEqual(group?.initial, "其他国外 AI", name)
        }
        for name in ["其他国外 AI", "流媒体", "Telegram", "谷歌服务"] {
            let group = profile.groups.first { $0.name == name }
            XCTAssertEqual(group?.members, ["节点选择", "自动选择", "DIRECT"], name)
            XCTAssertEqual(group?.initial, "节点选择", name)
        }
        for name in ["国内 AI", "微软服务", "苹果服务"] {
            let group = profile.groups.first { $0.name == name }
            XCTAssertEqual(group?.members, ["DIRECT", "节点选择", "自动选择"], name)
            XCTAssertEqual(group?.initial, "DIRECT", name)
        }
        for group in profile.groups {
            XCTAssertEqual(group.type, .select)
            XCTAssertEqual(group.filter, RoutingProfile.allNodesFilter, "every node is a member")
        }
        XCTAssertEqual(profile.systemDNSDomains, ["+.apple.com", "+.icloud.com"])
    }

    func testRulesFollowTheSpecOrderAndHaveNoGeoLines() {
        XCTAssertEqual(ruleLines(), [
            "RULE-SET,geosite-private,DIRECT",
            // Domestic AI first, then specific foreign AI before the catch-all 其他国外 AI.
            "RULE-SET,geosite-ai-cn,国内 AI",
            "RULE-SET,geosite-anthropic,Claude",
            "RULE-SET,geosite-openai,OpenAI",
            "RULE-SET,geosite-gemini,Gemini",
            "RULE-SET,geosite-ai,其他国外 AI",
            "RULE-SET,geosite-youtube,流媒体", "RULE-SET,geosite-netflix,流媒体", "RULE-SET,geosite-disney,流媒体",
            "RULE-SET,geosite-hbo,流媒体", "RULE-SET,geosite-spotify,流媒体",
            "RULE-SET,geosite-telegram,Telegram",
            "RULE-SET,geosite-google,谷歌服务",
            // github before microsoft: every GitHub domain is also in geosite-microsoft.
            "RULE-SET,geosite-github,节点选择",
            "RULE-SET,geosite-microsoft,微软服务",
            "RULE-SET,geosite-apple,苹果服务",
            "RULE-SET,geosite-global,节点选择",
            "RULE-SET,geosite-cn,DIRECT",
            "RULE-SET,geoip-private,DIRECT,no-resolve",
            "RULE-SET,geoip-telegram,Telegram,no-resolve",
            "RULE-SET,geoip-google,谷歌服务,no-resolve",
            "RULE-SET,geoip-cn,DIRECT",
            "MATCH,节点选择",
        ])
        XCTAssertFalse(DefaultProfile.make().rules.contains("GEOSITE,"))
        XCTAssertFalse(DefaultProfile.make().rules.contains("GEOIP,"))
    }

    func testIPSetsComeAfterDomainSetsAndOnlyTheResolvingSetLacksNoResolve() throws {
        let (profile, _) = DefaultProfile.make()
        let behavior = Dictionary(uniqueKeysWithValues: profile.ruleSets.map { ($0.name, $0.behavior) })
        let rules = ruleLines()
        let ruleSetLines = rules.filter { $0.hasPrefix("RULE-SET,") }.map { $0.split(separator: ",").map(String.init) }
        let lastDomain = try XCTUnwrap(ruleSetLines.lastIndex { behavior[$0[1]] == .domain })
        let firstIP = try XCTUnwrap(ruleSetLines.firstIndex { behavior[$0[1]] == .ipcidr })
        XCTAssertLessThan(lastDomain, firstIP, "no IP set may precede a domain set (it would force a lookup)")
        let resolving = ruleSetLines.filter { behavior[$0[1]] == .ipcidr && !$0.contains("no-resolve") }
        XCTAssertEqual(resolving.map { $0[1] }, ["geoip-cn"])
        XCTAssertEqual(ruleSetLines.last?[1], "geoip-cn", "the resolving set comes after every other set")
        XCTAssertTrue(ruleSetLines.filter { behavior[$0[1]] == .domain }.allSatisfy { !$0.contains("no-resolve") })
    }

    func testRuleSetsAreOurOwnCompiledTextSets() {
        let sets = DefaultProfile.make().profile.ruleSets
        let prefix = "https://github.com/fly-go-run/approute-rules/raw/release/"
        for set in sets {
            XCTAssertTrue(set.url.hasPrefix(prefix + (set.behavior == .domain ? "geosite/" : "geoip/")), set.url)
            XCTAssertTrue(set.url.hasSuffix(".txt"), set.url)
            XCTAssertEqual(set.format, .text)
            XCTAssertEqual(set.interval, 86400)
        }
        XCTAssertEqual(sets.first { $0.name == "geosite-anthropic" }?.url, prefix + "geosite/anthropic.txt")
        XCTAssertEqual(sets.first { $0.name == "geosite-openai" }?.url, prefix + "geosite/openai.txt")
        XCTAssertEqual(sets.first { $0.name == "geosite-gemini" }?.url, prefix + "geosite/google-deepmind.txt")
        XCTAssertEqual(sets.first { $0.name == "geosite-ai" }?.url, prefix + "geosite/category-ai-!cn.txt")
        XCTAssertEqual(sets.first { $0.name == "geosite-ai-cn" }?.url, prefix + "geosite/category-ai-cn.txt")
        XCTAssertEqual(sets.first { $0.name == "geosite-global" }?.url, prefix + "geosite/geolocation-!cn.txt")
        XCTAssertEqual(sets.count, 22, "no Netflix IP set: there is no usable source")
        XCTAssertNil(sets.first { $0.name == "geoip-netflix" })
        XCTAssertNil(DefaultProfile.ruleSetTitles["geoip-netflix"])
        XCTAssertTrue(sets.allSatisfy { !$0.url.contains("MetaCubeX") }, "GPL-licensed data is not shipped")
    }

    /// The region words (`DefaultProfile.regions`) still drive the flag and the region of a node name, and an older profile's region
    /// groups use them as their filters.
    func testRegionFiltersMatchTheRightRegionOnly() throws {
        let regions = DefaultProfile.regions
        func matches(_ node: String) throws -> [String] {
            try regions.filter { region in
                let regex = try NSRegularExpression(pattern: region.filter)
                return regex.firstMatch(in: node, range: NSRange(node.startIndex..., in: node)) != nil
            }.map(\.name)
        }
        let expected: [(String, String)] = [
            ("香港 01", "香港节点"), ("hong kong 02", "香港节点"), ("🇭🇰 HK 03", "香港节点"),
            ("Taipei 01", "台湾节点"), ("台北 02", "台湾节点"),
            ("Tokyo 01", "日本节点"), ("大阪 02", "日本节点"),
            ("Sing 01", "新加坡节点"), ("狮城 02", "新加坡节点"),
            ("首尔 01", "韩国节点"), ("Korea 02", "韩国节点"),
            ("America 01", "美国节点"), ("US 02", "美国节点"), ("洛杉矶 03", "美国节点"),
        ]
        for (node, group) in expected {
            XCTAssertEqual(try matches(node), [group], node)
        }
        XCTAssertEqual(try matches("Russia 01"), [], "case-sensitive: US must not match Russia")
    }

    func testDefaultSurvivesRoundTripThroughProxyConfiguration() {
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        let (profile, rules) = DefaultProfile.make()
        config.profile = profile
        config.rules = rules
        let reloaded = ProxyConfiguration(providerConfiguration: config.providerConfiguration)
        XCTAssertEqual(reloaded.profile, profile)
        XCTAssertEqual(reloaded.rules, rules)
    }
}
