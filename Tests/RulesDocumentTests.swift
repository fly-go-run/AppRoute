import XCTest

final class RulesDocumentTests: XCTestCase {
    private let defaultRules = DefaultProfile.make().rules

    /// What `--fixture sample` stores above the default: a suffix rule with a note, a range, a process, a keyword, and a raw row.
    private static let sample = "# 公司内网\nDOMAIN-SUFFIX,corp.example.com,DIRECT\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nPROCESS-NAME,curl,国外 AI\n"
        + "DOMAIN-KEYWORD,tracker,REJECT\nAND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n\n"

    private func migrated(_ rules: String) throws -> String {
        let config = ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x", CoreConfigurationKey.rules: rules, CoreConfigurationKey.controllerSecret: "s",
        ])
        return try XCTUnwrap(ProfileMigration.migrate(config)).configuration.rules
    }

    private func rule(_ kind: RulesDocument.Kind, _ value: String, _ target: String = "DIRECT", note: String = "") throws -> RulesDocument.Rule {
        try XCTUnwrap(RulesDocument.Rule(kind: kind, value: value, target: target, note: note))
    }

    private func customLines(_ document: RulesDocument) -> [String] {
        document.customRows.flatMap { row -> [String] in
            switch row.entry {
            case let .rule(rule): return [rule.line]
            case let .raw(text), let .blank(text): return [text]
            }
        }
    }

    // MARK: Round trip

    func testTheMigratedDefaultRoundTripsByteForByte() throws {
        let texts = [
            defaultRules,
            try migrated(ProfileMigration.legacyTemplate),
            try migrated("# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n" + ProfileMigration.legacyTemplate + "\nPROCESS-NAME,curl,节点选择"),
            try migrated("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nMATCH,DIRECT\n"),
            Self.sample + defaultRules,
        ]
        for text in texts {
            let document = RulesDocument(parsing: text)
            XCTAssertTrue(document.hasDefault)
            XCTAssertEqual(document.text, text)
        }
    }

    func testOddTextsRoundTripToo() {
        for text in ["", "\n", "  \n", "MATCH,DIRECT", "a\r\nDOMAIN,x.com,DIRECT\r\n", "# only a comment", "\n\n# n\nDOMAIN,x.com,REJECT\n\n\n"] {
            XCTAssertEqual(RulesDocument(parsing: text).text, text)
        }
        let crlf = RulesDocument(parsing: "DOMAIN-SUFFIX,x.com,节点选择\r\n")
        XCTAssertEqual(crlf.customRows.count, 1)
        if case let .rule(rule) = crlf.customRows[0].entry { XCTAssertEqual(rule.target, "节点选择", "a CR never ends up in the target") }
    }

    func testRulesAndRuleSetsAreRead() throws {
        let document = RulesDocument(parsing: Self.sample + defaultRules)
        XCTAssertEqual(document.customRows.count, 5)
        guard case let .rule(first) = document.customRows[0].entry else { return XCTFail() }
        XCTAssertEqual(first.matchText, "*.corp.example.com")
        XCTAssertEqual(first.note, "公司内网")
        XCTAssertEqual(first.target, "DIRECT")
        guard case let .rule(range) = document.customRows[1].entry else { return XCTFail() }
        XCTAssertEqual(range.matchText, "IP 10.0.0.0/8")
        XCTAssertEqual(range.options, ["no-resolve"])
        guard case let .rule(process) = document.customRows[2].entry else { return XCTFail() }
        XCTAssertEqual(process.matchText, "进程 curl")
        XCTAssertEqual(process.target, "国外 AI")
        // A line the parser does not understand stays a raw row.
        guard case let .raw(text) = document.customRows[4].entry else { return XCTFail("AND is raw") }
        XCTAssertEqual(text, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
        XCTAssertEqual(document.ruleSets.count, DefaultProfile.make().profile.ruleSets.count)
        XCTAssertEqual(document.ruleSets.map(\.name), DefaultProfile.make().profile.ruleSets.map(\.name), "in match order")
        XCTAssertEqual(document.ruleSets.first { $0.name == "geoip-telegram" }?.options, ["no-resolve"])
        XCTAssertEqual(document.matchTarget, "节点选择")
    }

    func testANoteIsOnlyTheCommentDirectlyAboveARule() {
        let document = RulesDocument(parsing: "# alone\n\n# 备注\nDOMAIN,a.com,DIRECT\n# 另一条\n# 再一条\nDOMAIN,b.com,REJECT\n")
        let rows = document.customRows.map(\.entry)
        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows[0], .raw("# alone"))
        if case let .rule(a) = rows[1] { XCTAssertEqual(a.note, "备注") } else { XCTFail() }
        XCTAssertEqual(rows[2], .raw("# 另一条"))
        if case let .rule(b) = rows[3] { XCTAssertEqual(b.note, "再一条") } else { XCTFail() }
    }

    // MARK: Custom rule operations

    func testAddPutsTheRuleFirstWithTheNoteAboveIt() throws {
        var document = RulesDocument(parsing: defaultRules)
        try document.addCustom(rule(.domainSuffix, "*.Corp.Example.com", note: " 公司 "))
        XCTAssertEqual(document.text, "# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n\n" + defaultRules)
        try document.addCustom(rule(.process, "curl", "REJECT"))
        XCTAssertTrue(document.text.hasPrefix("PROCESS-NAME,curl,REJECT\n# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n\n# AppRoute"))
        XCTAssertEqual(RulesDocument(parsing: document.text).customRows.count, 2)
    }

    func testEditChangesOnlyThatRow() throws {
        let text = "# 公司\nDOMAIN-SUFFIX,corp.example.com,DIRECT\nPROCESS-NAME,curl,节点选择\n\n" + defaultRules
        var document = RulesDocument(parsing: text)
        let id = document.customRows[1].id
        try document.replaceCustom(at: id, with: rule(.process, "wget", "REJECT"))
        XCTAssertEqual(document.text, text.replacingOccurrences(of: "PROCESS-NAME,curl,节点选择", with: "PROCESS-NAME,wget,REJECT"))
    }

    func testTargetChangeKeepsTheMatchTheNoteAndTheOptions() throws {
        var document = RulesDocument(parsing: Self.sample + defaultRules)
        guard case let .rule(range) = document.customRows[1].entry else { return XCTFail() }
        document.replaceCustom(at: document.customRows[1].id, with: try XCTUnwrap(range.with(target: "流媒体")))
        XCTAssertTrue(document.text.contains("IP-CIDR,10.0.0.0/8,流媒体,no-resolve\n"))
        guard case let .rule(first) = document.customRows[0].entry else { return XCTFail() }
        document.replaceCustom(at: document.customRows[0].id, with: try XCTUnwrap(first.with(target: "REJECT")))
        XCTAssertTrue(document.text.hasPrefix("# 公司内网\nDOMAIN-SUFFIX,corp.example.com,REJECT\n"))
        XCTAssertNil(first.with(target: "a,b"), "a target that would break the line is refused")
    }

    func testDeleteTakesTheNoteAndKeepsTheRest() {
        var document = RulesDocument(parsing: Self.sample + defaultRules)
        document.deleteCustom(at: document.customRows[0].id)
        XCTAssertFalse(document.text.contains("公司内网"))
        XCTAssertFalse(document.text.contains("corp.example.com"))
        XCTAssertEqual(document.customRows.count, 4)
        for _ in 0..<4 { document.deleteCustom(at: document.customRows[0].id) }
        XCTAssertEqual(document.text, defaultRules, "no custom rule left: no stray blank lines before the default")
    }

    func testMoveFollowsListOnMoveSemantics() throws {
        let text = "DOMAIN,a.com,DIRECT\nDOMAIN,b.com,DIRECT\nDOMAIN,c.com,DIRECT\n\n" + defaultRules
        func order(_ document: RulesDocument) -> [String] { customLines(document).map { String($0.split(separator: ",")[1]) } }
        var document = RulesDocument(parsing: text)
        document.moveCustom(from: [0], to: 3)        // a to the end
        XCTAssertEqual(order(document), ["b.com", "c.com", "a.com"])
        document.moveCustom(from: [2], to: 0)        // back to the top
        XCTAssertEqual(order(document), ["a.com", "b.com", "c.com"])
        document.moveCustom(from: [1], to: 3)        // "move down" of the middle one
        XCTAssertEqual(order(document), ["a.com", "c.com", "b.com"])
        document.moveCustom(from: [1], to: 0)        // "move up"
        XCTAssertEqual(order(document), ["c.com", "a.com", "b.com"])
        XCTAssertTrue(document.text.hasSuffix("\n\n" + defaultRules), "the default part stays where it was")
        XCTAssertEqual(RulesDocument(parsing: document.text).text, document.text)
    }

    func testEditingARawRowBecomesARuleWhenItNowParses() {
        var document = RulesDocument(parsing: "FOO,bar\n" + defaultRules)
        document.replaceCustom(at: 0, text: "DOMAIN,fixed.com,DIRECT")
        if case .rule = document.customRows[0].entry {} else { XCTFail() }
        document.replaceCustom(at: 0, text: "still not a rule")
        XCTAssertEqual(document.customRows[0].entry, .raw("still not a rule"))
        document.replaceCustom(at: 0, text: "  ")
        XCTAssertTrue(document.customRows.isEmpty, "emptied: the row goes")
    }

    // MARK: Default part

    func testSetTargetsRewriteOnlyTheirOwnLine() throws {
        var document = RulesDocument(parsing: defaultRules)
        document.setRuleSetTarget(name: "geoip-telegram", to: "REJECT")
        document.setRuleSetTarget(name: "geosite-youtube", to: "香港节点")
        document.setMatchTarget("DIRECT")
        let before = defaultRules.components(separatedBy: "\n"), after = document.text.components(separatedBy: "\n")
        XCTAssertEqual(before.count, after.count)
        let changed = zip(before, after).filter { $0 != $1 }.map(\.1)
        XCTAssertEqual(Set(changed), ["RULE-SET,geoip-telegram,REJECT,no-resolve", "RULE-SET,geosite-youtube,香港节点", "MATCH,DIRECT"])
        XCTAssertEqual(document.matchTarget, "DIRECT")
        document.setMatchTarget("a,b")
        document.setRuleSetTarget(name: "geosite-cn", to: "x\ny")
        XCTAssertEqual(document.matchTarget, "DIRECT", "an unsafe target changes nothing")
        XCTAssertEqual(document.ruleSets.first { $0.name == "geosite-cn" }?.target, "DIRECT")
    }

    func testResetKeepsCustomRulesAndReplacesTheDefaultPart() throws {
        var document = RulesDocument(parsing: Self.sample + defaultRules)
        document.setMatchTarget("DIRECT")
        document.setRuleSetTarget(name: "geosite-cn", to: "REJECT")
        let reset = document.resetting()
        XCTAssertEqual(reset.document.text, Self.sample + defaultRules)
        XCTAssertTrue(reset.removed.isEmpty, "an intact default part is just put back")
    }

    func testResetProfileReplacesGroupsAndSetsButKeepsWhatElseIsThere() {
        var stored = DefaultProfile.make().profile
        stored.groups.removeLast()
        stored.ruleSets.removeAll()
        stored.systemDNSDomains = []
        XCTAssertEqual(RulesDocument.resettingProfile(stored), DefaultProfile.make().profile)
        XCTAssertEqual(RulesDocument.resettingProfile(nil), DefaultProfile.make().profile)
    }

    func testResetProfileKeepsTheChains() {
        var stored = DefaultProfile.make().profile
        stored.chains = [RoutingProfile.Chain(node: "家宽 VLESS", via: "香港 Reality")]
        stored.groups.removeLast()
        let reset = RulesDocument.resettingProfile(stored)
        XCTAssertEqual(reset.chains, stored.chains, "chains are the owner's, not part of the default")
        XCTAssertEqual(reset.groups, DefaultProfile.make().profile.groups)
    }

    // MARK: Hand-edited text

    func testTextWithoutTheHeaderIsAllCustomAndRaw() {
        let text = "DOMAIN,a.com,DIRECT\nRULE-SET,geosite-cn,DIRECT\nGEOIP,CN,DIRECT\nMATCH,节点选择\n"
        let document = RulesDocument(parsing: text)
        XCTAssertFalse(document.hasDefault)
        XCTAssertNil(document.matchTarget)
        XCTAssertTrue(document.ruleSets.isEmpty)
        XCTAssertEqual(document.customRows.count, 4)
        XCTAssertEqual(document.text, text)
    }

    func testADefaultPartWithForeignLinesIsHandEdited() {
        let text = "DOMAIN,a.com,DIRECT\n\n" + defaultRules.replacingOccurrences(of: "MATCH,节点选择", with: "GEOIP,CN,DIRECT\nMATCH,节点选择")
        let document = RulesDocument(parsing: text)
        XCTAssertFalse(document.hasDefault, "nothing is dropped: it all shows as rows")
        XCTAssertEqual(document.text, text)
        // Two MATCH lines, or none, are no default part either.
        XCTAssertFalse(RulesDocument(parsing: defaultRules + "MATCH,DIRECT\n").hasDefault)
        XCTAssertFalse(RulesDocument(parsing: defaultRules.replacingOccurrences(of: "MATCH,节点选择\n", with: "")).hasDefault)
    }

    func testResetFromATextWithoutAMarkerKeepsEverythingAndMovesTheOwnMatch() {
        let reset = RulesDocument(parsing: "DOMAIN,a.com,DIRECT\n# keep\nPROCESS-NAME,curl,REJECT\nRULE-SET,geosite-cn,REJECT\nMATCH,DIRECT\nMATCH,REJECT\n").resetting()
        XCTAssertTrue(reset.document.hasDefault)
        // The owner's RULE-SET line stays above the default; the first own MATCH becomes the final one.
        XCTAssertEqual(reset.document.text, "DOMAIN,a.com,DIRECT\n# keep\nPROCESS-NAME,curl,REJECT\nRULE-SET,geosite-cn,REJECT\n\n"
                       + defaultRules.replacingOccurrences(of: "MATCH,节点选择", with: "MATCH,DIRECT"))
        XCTAssertEqual(reset.removed, ["MATCH,REJECT"], "an unreachable second MATCH is listed, never dropped silently")
        let empty = RulesDocument(parsing: "").resetting()
        XCTAssertEqual(empty.document.text, defaultRules)
        XCTAssertTrue(empty.removed.isEmpty)
    }

    func testResetKeepsOwnRuleSetLinesBeforeTheMarkerAndListsWhatItCannotAttribute() {
        // The default part has a foreign line, so the text is hand-edited; the owner's RULE-SET sits before the marker.
        let text = "RULE-SET,geosite-cn,REJECT\nDOMAIN,a.com,DIRECT\n\n"
            + defaultRules.replacingOccurrences(of: "MATCH,节点选择", with: "GEOIP,CN,DIRECT\nPROCESS-NAME,late,REJECT\nMATCH,节点选择")
        let document = RulesDocument(parsing: text)
        XCTAssertFalse(document.hasDefault)
        let reset = document.resetting()
        XCTAssertEqual(reset.document.text, "RULE-SET,geosite-cn,REJECT\nDOMAIN,a.com,DIRECT\nPROCESS-NAME,late,REJECT\n\n" + defaultRules,
                       "a rule the owner put after the marker stays theirs; the default's own lines are rewritten")
        XCTAssertEqual(reset.removed, ["GEOIP,CN,DIRECT"], "only a line that is neither the owner's nor the default's is listed")
    }

    func testResetLeavesExactlyOneMarkerAndParsesAsADefaultAgain() {
        // Two markers and a DOMAIN line in the first old block: the old code kept the first marker and fell back again.
        let text = "DOMAIN,a.com,DIRECT\n" + defaultRules + "DOMAIN,b.com,REJECT\n" + defaultRules
        let once = RulesDocument(parsing: text).resetting().document
        XCTAssertTrue(once.hasDefault)
        XCTAssertEqual(once.text.components(separatedBy: "\n").filter { $0 == RulesDocument.defaultHeader }.count, 1)
        let reparsed = RulesDocument(parsing: once.text)
        XCTAssertTrue(reparsed.hasDefault)
        XCTAssertEqual(reparsed.text, once.text)
        XCTAssertEqual(reparsed.customRows.count, 2, "both of the owner's DOMAIN lines are kept")
        let twice = reparsed.resetting()
        XCTAssertEqual(twice.document.text, once.text, "resetting again changes nothing")
        XCTAssertTrue(twice.removed.isEmpty)
    }

    func testResetReportsTheTargetsItPutsBack() {
        var document = RulesDocument(parsing: defaultRules)
        XCTAssertTrue(document.resetting().changes.isEmpty, "an untouched default has nothing to report")
        document.setRuleSetTarget(name: "geosite-ai", to: "香港节点")
        document.setRuleSetTarget(name: "geoip-cn", to: "REJECT")
        document.setMatchTarget("REJECT")
        let reset = document.resetting()
        XCTAssertEqual(reset.changes, ["其他国外 AI：香港节点 → 其他国外 AI", "中国大陆 IP：拦截 → 直连", "其他流量：拦截 → 节点选择"])
        XCTAssertEqual(reset.document.text, defaultRules)
        XCTAssertTrue(reset.removed.isEmpty)
    }

    func testADoubleResetOfAnOwnMatchReportsTheChangeTheSecondTime() {
        let first = RulesDocument(parsing: "MATCH,REJECT\n").resetting()
        XCTAssertEqual(first.document.matchTarget, "REJECT", "the first reset carries the owner's MATCH")
        XCTAssertTrue(first.changes.isEmpty)
        let reparsed = RulesDocument(parsing: first.document.text)
        XCTAssertTrue(reparsed.hasDefault)
        let second = reparsed.resetting()
        XCTAssertEqual(second.changes, ["其他流量：拦截 → 节点选择"])
        XCTAssertEqual(second.document.text, defaultRules)
        // And it is stable from there.
        let third = RulesDocument(parsing: second.document.text).resetting()
        XCTAssertEqual(third.document.text, defaultRules)
        XCTAssertTrue(third.changes.isEmpty)
        XCTAssertTrue(third.removed.isEmpty)
    }

    func testResetMessageListsBothAndCapsThem() {
        let message = RulesDocument.resetMessage(removed: ["GEOIP,CN,DIRECT"], changes: ["其他流量：拦截 → 节点选择"])
        XCTAssertTrue(message.contains("将改回默认的目标：\n其他流量：拦截 → 节点选择"))
        XCTAssertTrue(message.contains("将删除这些行：\nGEOIP,CN,DIRECT"))
        let many = RulesDocument.resetMessage(removed: [], changes: (1...12).map { "c\($0)" })
        XCTAssertTrue(many.contains("c8") && !many.contains("c9") && many.contains("…等 12 项"))
        XCTAssertFalse(RulesDocument.resetMessage(removed: [], changes: []).contains("将"))
    }

    // MARK: Building rules from the sheet

    func testSheetInputIsNormalisedOrRefused() {
        func line(_ kind: RulesDocument.Kind, _ value: String, _ target: String = "DIRECT") -> String? {
            RulesDocument.Rule(kind: kind, value: value, target: target)?.line
        }
        XCTAssertEqual(line(.domain, " WWW.Example.com "), "DOMAIN,www.example.com,DIRECT")
        XCTAssertEqual(line(.domainSuffix, "*.corp.example.com"), "DOMAIN-SUFFIX,corp.example.com,DIRECT")
        XCTAssertEqual(line(.keyword, "Tracker"), "DOMAIN-KEYWORD,tracker,DIRECT")
        XCTAssertEqual(line(.ipCIDR, "10.0.0.0/8"), "IP-CIDR,10.0.0.0/8,DIRECT")
        XCTAssertEqual(line(.ipCIDR, "1.2.3.4"), "IP-CIDR,1.2.3.4/32,DIRECT")
        XCTAssertEqual(line(.ipCIDR, "fd00::/8"), "IP-CIDR6,fd00::/8,DIRECT")
        XCTAssertEqual(line(.process, "curl", "REJECT"), "PROCESS-NAME,curl,REJECT")
        XCTAssertEqual(line(.process, "/usr/bin/curl"), "PROCESS-PATH,/usr/bin/curl,DIRECT")
        XCTAssertEqual(line(.process, "/Applications/Foo.app/*"), "PROCESS-PATH-WILDCARD,/Applications/Foo.app/*,DIRECT")
        for bad in [(RulesDocument.Kind.domain, ""), (.domain, "a b.com"), (.domain, "1.2.3.4"), (.domainSuffix, "a,b.com"), (.keyword, "a b"),
                    (.ipCIDR, "10.0.0.0/33"), (.ipCIDR, "300.1.1.1/8"), (.ipCIDR, "example.com"), (.ipCIDR, "1.2.3.4/x"),
                    (.process, "a,b"), (.process, "")] {
            XCTAssertNil(line(bad.0, bad.1), "\(bad)")
        }
        XCTAssertNil(line(.domain, "a.com", "x,y"), "a target with a comma cannot be written")
        XCTAssertNil(line(.domain, "a.com", "A 可回退".replacingOccurrences(of: "A 可回退", with: "A" + RoutingRules.fallbackSuffix)), "the core's hidden groups are no target")
        XCTAssertNil(RulesDocument.Rule(kind: .domain, value: "a.com", target: "DIRECT", note: "two\nlines"))
    }

    func testSheetValidationExplainsRejectedValuesWithoutEchoingThem() {
        let invalid: [(RulesDocument.Kind, String)] = [
            (.domain, "https://example.com/private?token=secret"), (.domainSuffix, "a,b.com"),
            (.keyword, "a b"), (.ipCIDR, "10.0.0.0/33"), (.process, "https://example.com/path"), (.process, ""),
        ]
        for (kind, value) in invalid {
            XCTAssertNil(RulesDocument.Rule(kind: kind, value: value, target: "DIRECT"))
            let message = RulesDocument.Rule.validationMessage(kind: kind, value: value, target: "DIRECT")
            XCTAssertNotNil(message)
            XCTAssertFalse(message?.contains("private") ?? true)
            XCTAssertFalse(message?.contains("secret") ?? true)
        }
        XCTAssertEqual(RulesDocument.Rule.validationMessage(kind: .domain, value: "1.2.3.4", target: "DIRECT"),
                       "IP 地址应选「IP 段」类型")
        XCTAssertEqual(RulesDocument.Rule.validationMessage(kind: .domainSuffix, value: "https://example.com/path", target: "DIRECT"),
                       "域名不含协议、端口和路径，如 example.com")
        XCTAssertEqual(RulesDocument.Rule.validationMessage(kind: .domain, value: "fd00::1", target: "DIRECT"),
                       "IP 地址应选「IP 段」类型")
        for (kind, value) in [(RulesDocument.Kind.domainSuffix, "*.Example.com"), (.ipCIDR, "fd00::/8"), (.process, "/usr/bin/curl")] {
            XCTAssertNotNil(RulesDocument.Rule(kind: kind, value: value, target: "DIRECT"))
            XCTAssertNil(RulesDocument.Rule.validationMessage(kind: kind, value: value, target: "DIRECT"))
        }
        XCTAssertNotNil(RulesDocument.Rule.validationMessage(kind: .domain, value: "example.com", target: "a,b"))
        XCTAssertNotNil(RulesDocument.Rule.validationMessage(kind: .domain, value: "example.com", target: "DIRECT", note: "two\nlines"))
    }

    // MARK: Core errors

    func testACoreLineErrorFindsItsRow() throws {
        let text = "# n\nDOMAIN,a.com,DIRECT\nFOO,bar\n\n" + defaultRules
        let document = RulesDocument(parsing: text)
        // No app policies: line 1 is the first stored line.
        XCTAssertEqual(document.owner(ofCoreLine: 2, policies: []), .custom(id: 0))
        XCTAssertEqual(document.owner(ofCoreLine: 3, policies: []), .custom(id: 1))
        XCTAssertNil(document.owner(ofCoreLine: 4, policies: []), "a blank line")
        XCTAssertNil(document.owner(ofCoreLine: 5, policies: []), "the header")
        XCTAssertEqual(document.owner(ofCoreLine: 6, policies: []), .ruleSet(name: "geosite-private"))
        let lines = text.components(separatedBy: "\n")
        XCTAssertEqual(document.owner(ofCoreLine: lines.firstIndex(of: "MATCH,节点选择")! + 1, policies: []), .match)
        XCTAssertNil(document.owner(ofCoreLine: 9999, policies: []))
        // The generated app-policy block (header, one line per policy, footer) comes first in what the core reads.
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        XCTAssertEqual(document.owner(ofCoreLine: 2 + 3, policies: [policy]), .custom(id: 0))
        XCTAssertNil(document.owner(ofCoreLine: 2, policies: [policy]), "inside the generated block")
    }

    func testTheLineNumberIsReadFromTheCoresMessage() {
        XCTAssertEqual(RulesDocument.coreLineNumber(in: "已保存，但没有生效：第 12 行规则无效"), 12)
        XCTAssertNil(RulesDocument.coreLineNumber(in: "无法保存：磁盘已满"))
    }
}

final class ReferencedTargetsTests: XCTestCase {
    func testTargetsAppsAndRulesPointAt() {
        let text = """
        # 公司内网
        DOMAIN-SUFFIX,corp.example.com,公司网络
        AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
        PROCESS-NAME-REGEX,^tool{1,3}$,韩国节点
        # AppRoute 内置默认规则
        RULE-SET,geosite-cn,DIRECT
        RULE-SET,geosite-netflix,流媒体
        MATCH,节点选择
        """
        let proxy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .proxy(target: "国外 AI"))
        let direct = AppPolicy(match: .executable(path: "/usr/bin/ssh"), displayName: "ssh", action: .direct)
        let targets = RulesDocument(parsing: text).referencedTargets(policies: [proxy, direct])
        XCTAssertEqual(targets, ["公司网络", "REJECT", "韩国节点", "DIRECT", "流媒体", "节点选择", "国外 AI"])
        XCTAssertFalse(targets.contains("香港节点"), "a group nothing points at is not referenced")
    }

    func testOnlyAnEmptyGroupSomethingPointsAtIsListed() {
        let text = """
        PROCESS-NAME-REGEX,^tool{1,3}$,韩国节点
        # AppRoute 内置默认规则
        MATCH,节点选择
        """
        let app = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .proxy(target: "台湾节点"))
        let document = RulesDocument(parsing: text)
        XCTAssertEqual(document.referencedEmptyGroups(["香港节点", "韩国节点", "台湾节点"], policies: [app]), ["台湾节点", "韩国节点"],
                       "香港节点 is empty but nothing points at it: it stays in 策略组…")
        XCTAssertEqual(document.referencedEmptyGroups(["香港节点"], policies: [app]), [], "no section while none is referenced")
    }

    func testAnEmptyGroupAServiceGroupHasSelectedIsListedButAMemberIsNot() {
        let document = RulesDocument(parsing: "MATCH,节点选择")
        // 流媒体's current member is the empty 香港节点; 日本节点 is only one of its members.
        XCTAssertEqual(document.referencedEmptyGroups(["香港节点", "日本节点"], policies: [], selected: ["香港节点", "香港 01"]), ["香港节点"])
        XCTAssertEqual(document.referencedEmptyGroups(["日本节点"], policies: [], selected: ["香港 01"]), [])
    }
}
