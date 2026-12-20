import XCTest

final class RuleSetRowsTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func document() -> RulesDocument { RulesDocument(parsing: DefaultProfile.make().rules) }

    func testEveryDefaultSetHasAChineseTitle() {
        let sets = DefaultProfile.make().profile.ruleSets.map(\.name)
        XCTAssertEqual(Set(sets), Set(DefaultProfile.ruleSetTitles.keys), "a new built-in set needs a title, a removed one a table edit")
        XCTAssertEqual(DefaultProfile.ruleSetTitles["geosite-ai-cn"], "国内 AI")
        XCTAssertEqual(DefaultProfile.ruleSetTitles["geoip-cn"], "中国大陆 IP")
    }

    func testRowsFollowTheRuleLinesInOrder() {
        let doc = document()
        let rows = RuleSetRow.make(sets: doc.ruleSets, profile: DefaultProfile.make().profile, providers: [:], errors: [:], now: now)
        XCTAssertEqual(rows.map(\.name), doc.ruleSets.map(\.name))
        XCTAssertEqual(rows.first?.title, "局域网域名")
        XCTAssertEqual(rows.last?.title, "中国大陆 IP")
        XCTAssertEqual(rows.last?.target, "DIRECT")
    }

    func testSizeAndAgeAreOnlyATooltipAndRowsCarryNoSubtitle() {
        let doc = document()
        let providers = ["geosite-cn": RuleProvidersResponse.Provider(name: "geosite-cn", ruleCount: 103248, updatedAt: now.addingTimeInterval(-7200))]
        let rows = RuleSetRow.make(sets: doc.ruleSets, profile: DefaultProfile.make().profile, providers: providers, errors: [:], now: now)
        XCTAssertEqual(rows.first { $0.name == "geosite-cn" }?.help, "103248 条，2 小时前更新")
        XCTAssertEqual(rows.first { $0.name == "geosite-cn" }?.countText, "103248 条", "the row says the count alone")
        XCTAssertNil(rows.first { $0.name == "geoip-cn" }?.countText)
        // Nothing from the core yet: nothing to say, and no "内置快照" line on every row.
        XCTAssertNil(rows.first { $0.name == "geoip-cn" }?.help)
        XCTAssertNil(rows.first?.problem)
        // A set the profile does not have is an exception, so it is the one line a row shows.
        var trimmed = DefaultProfile.make().profile
        trimmed.ruleSets.removeFirst()
        let stale = RuleSetRow.make(sets: doc.ruleSets, profile: trimmed, providers: [:], errors: [:], now: now)
        XCTAssertEqual(stale.first?.problem, "配置里没有这个规则集")
        XCTAssertNil(stale.last?.problem)
        XCTAssertFalse(stale.first?.updateFailed ?? true)
        XCTAssertEqual(stale.first?.word, "无效")
    }

    func testProblemOnlyWhenSomethingIsWrong() {
        let doc = document()
        let rows = RuleSetRow.make(sets: doc.ruleSets, profile: nil, providers: [:],
                                   errors: ["geosite-netflix": "download", "geosite-cn": "parse", "geosite-ai": "other"], now: now)
        XCTAssertEqual(rows.first { $0.name == "geosite-netflix" }?.problem, "下载失败，用的是上次的数据")
        XCTAssertEqual(rows.first { $0.name == "geosite-cn" }?.problem, "解析失败")
        XCTAssertNil(rows.first { $0.name == "geosite-ai" }?.problem)
        XCTAssertEqual(rows.filter { $0.problem != nil }.count, 2)
        // 重试 covers the two the core failed to refresh, not a set the profile lacks.
        XCTAssertEqual(rows.filter(\.updateFailed).map(\.name).sorted(), ["geosite-cn", "geosite-netflix"])
        XCTAssertEqual(rows.first { $0.name == "geosite-netflix" }?.word, "无法更新")
        XCTAssertNil(rows.first { $0.name == "geosite-ai" }?.word)
    }

    func testAgeText() {
        XCTAssertEqual(RuleSetRow.age(of: now.addingTimeInterval(-10), now: now), "刚刚")
        XCTAssertEqual(RuleSetRow.age(of: now.addingTimeInterval(-300), now: now), "5 分钟前")
        XCTAssertEqual(RuleSetRow.age(of: now.addingTimeInterval(-86400 * 3), now: now), "3 天前")
        XCTAssertEqual(RuleSetRow.age(of: now.addingTimeInterval(60), now: now), "刚刚", "a clock a little behind never shows a negative age")
    }

    func testBuiltinDirectMatchesTheCore() throws {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/engine/config.go")
        let go = try String(contentsOf: source, encoding: .utf8)
        func block(_ start: String) -> [String] {
            let lines = go.components(separatedBy: "\n")
            guard let begin = lines.firstIndex(where: { $0.hasPrefix(start) }),
                  let end = lines[begin...].firstIndex(of: "}") else { return [] }
            return lines[(begin + 1)..<end].compactMap { line in
                let parts = line.components(separatedBy: "\"")
                return parts.count >= 3 ? parts[1] : nil
            }
        }
        XCTAssertEqual(block("var captiveHosts"), BuiltinDirect.captiveHosts)
        XCTAssertEqual(block("var systemRules"), BuiltinDirect.systemRules)
        XCTAssertTrue(go.contains("\"\(BuiltinDirect.captiveHeader)\""))
        XCTAssertTrue(go.contains("\"\(BuiltinDirect.systemFooter)\""))
        XCTAssertEqual(BuiltinDirect.count, 17)
    }

    func testComposedTextPutsTheBuiltinBlocksAfterThePolicyBlock() {
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let lines = BuiltinDirect.composed(policies: [policy], rules: "MATCH,DIRECT\n").components(separatedBy: "\n")
        // The local-network block is the very first thing (LAN1), the 内网域名 block right after it (IN1), then the policy block.
        XCTAssertEqual(Array(lines.prefix(BuiltinDirect.localNetworkBlock.count)), BuiltinDirect.localNetworkBlock)
        let top = BuiltinDirect.localNetworkBlock.count + BuiltinDirect.intranetBlock(user: []).count
        XCTAssertEqual(Array(lines[BuiltinDirect.localNetworkBlock.count..<top]), BuiltinDirect.intranetBlock(user: []))
        XCTAssertEqual(lines[top], RoutingRules.policyHeader)
        let footer = lines.firstIndex(of: RoutingRules.policyFooter)!
        XCTAssertEqual(lines[footer + 1], BuiltinDirect.captiveHeader)
        XCTAssertEqual(lines.firstIndex(of: BuiltinDirect.systemHeader), lines.firstIndex(of: BuiltinDirect.captiveFooter)! + 1)
        XCTAssertEqual(lines[lines.firstIndex(of: BuiltinDirect.systemFooter)! + 1], "MATCH,DIRECT")
        // No policies: the blocks come first, the local network above the others.
        let bare = BuiltinDirect.composed(policies: [], rules: "A").components(separatedBy: "\n")
        XCTAssertEqual(bare.first, BuiltinDirect.localNetworkHeader)
        XCTAssertEqual(bare[top], BuiltinDirect.captiveHeader)
    }
}

final class RawRuleSummaryTests: XCTestCase {
    func testPlainAndReadsAsNetworkAndPort() {
        let summary = RawRuleSummary(line: "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
        XCTAssertEqual(summary?.match, "UDP 443")
        XCTAssertEqual(summary?.target, "REJECT")
        XCTAssertEqual(RawRuleSummary(line: "AND,((DST-PORT,8080),(DOMAIN-SUFFIX,a.com)),DIRECT")?.match, "端口 8080 *.a.com")
        XCTAssertEqual(RawRuleSummary(line: "OR,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT")?.match, "a.com 或 b.com")
    }

    /// A nested NOT or logic rule is never summarised as its inner conditions: that would read as the opposite.
    func testNestedAndNegatedLogicIsCompound() {
        XCTAssertEqual(RawRuleSummary(line: "AND,((NETWORK,UDP),(NOT,((DST-PORT,443)))),REJECT")?.match, RawRuleSummary.compound)
        XCTAssertEqual(RawRuleSummary(line: "NOT,((DST-PORT,443)),REJECT")?.match, RawRuleSummary.compound)
        XCTAssertEqual(RawRuleSummary(line: "OR,((NETWORK,UDP),(AND,((DST-PORT,443),(DOMAIN,a.com)))),REJECT")?.match, RawRuleSummary.compound)
        XCTAssertEqual(RawRuleSummary(line: "AND,((NETWORK,UDP),(IP-ASN,13335)),REJECT")?.match, RawRuleSummary.compound, "an unknown condition")
        XCTAssertEqual(RawRuleSummary(line: "AND,((NETWORK,UDP),(NOT,((DST-PORT,443)))),REJECT")?.target, "REJECT")
    }

    func testRegexRulesTakeTheLastFieldAsTheTarget() {
        let summary = RawRuleSummary(line: "PROCESS-NAME-REGEX,^tool{1,3}$,REJECT")
        XCTAssertEqual(summary?.match, "进程正则")
        XCTAssertEqual(summary?.target, "REJECT")
        XCTAssertEqual(RawRuleSummary(line: "DOMAIN-REGEX,^ad[0-9]{1,3}\\.example\\.com$,DIRECT")?.target, "DIRECT")
    }

    func testSimpleRulesOfKnownTypesAndNothingElse() {
        XCTAssertEqual(RawRuleSummary(line: "GEOIP,CN,DIRECT")?.match, "地区 CN")
        XCTAssertEqual(RawRuleSummary(line: "RULE-SET,geosite-cn,DIRECT")?.match, "规则集 geosite-cn")
        XCTAssertNil(RawRuleSummary(line: "IP-ASN,13335,DIRECT"), "an unknown type is shown as written")
        XCTAssertNil(RawRuleSummary(line: "# a comment"))
        XCTAssertNil(RawRuleSummary(line: "garbage"))
    }
}

extension RuleSetRowsTests {
    func testUpdateFailureKeepsSkippedCountInHelp() {
        let row = RuleSetRow(name: "a", title: "a", target: "DIRECT", help: nil, problem: "下载失败，用的是上次的数据", updateFailed: true, skipped: 3)
        XCTAssertEqual(row.problemHelp, "下载失败，用的是上次的数据\n3 行内核不支持，其余照常生效")
        XCTAssertEqual(RuleSetRow.problem(for: "cache"), "缓存写入失败，用的是上次的数据")
    }
}

extension RuleSetRowsTests {
    func testSkippedLinesAreOneGreyWordWithTheReasonAsTheTooltip() {
        let row = RuleSetRow(name: "a", title: "a", target: "DIRECT", help: nil, problem: nil, updateFailed: false, skipped: 3)
        XCTAssertEqual(row.skippedWord, "已跳过 3 行")
        XCTAssertEqual(row.skippedNote, "3 行内核不支持，其余照常生效")
        XCTAssertEqual(RuleSetRow.skippedWord(3), row.skippedWord, "the sheet says the same")
        XCTAssertEqual(RuleSetRow.skippedNote(3), row.skippedNote)
        XCTAssertNil(row.problemHelp, "no problem: the word is not a status")
        let clean = RuleSetRow(name: "a", title: "a", target: "DIRECT", help: nil, problem: nil, updateFailed: false)
        XCTAssertNil(clean.skippedWord)
        XCTAssertNil(clean.skippedNote)
    }
}
