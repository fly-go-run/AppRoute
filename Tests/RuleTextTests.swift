import XCTest

/// RT2: the custom rules as text: translation of pasted Clash / Shadowrocket lines, line diagnostics, the stored source's round
/// trip, the commit path's refusal, and the file an external editor works on.
final class RuleTextTests: XCTestCase {
    private let context = RuleText.Context(targets: ["DIRECT", "REJECT", "节点选择", "自动选择", "国外 AI", "香港 01"], ruleSets: ["geosite-cn"])

    private func analyze(_ text: String, context: RuleText.Context? = nil) -> RuleText.Analysis {
        RuleText.analyze(text, context: context ?? self.context)
    }

    // MARK: Translation table

    func testDirectAndRejectMapInAnyCase() {
        let result = analyze("DOMAIN,a.example,direct\nDOMAIN,b.example,Reject\nDOMAIN,c.example,DIRECT")
        XCTAssertEqual(result.translated, "DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT\nDOMAIN,c.example,DIRECT")
        XCTAssertTrue(result.diagnostics.isEmpty, "the same word, no note")
    }

    func testProxyMapsToNodeSelectionWithANote() {
        let result = analyze("DOMAIN-SUFFIX,notion.so,Proxy\nDOMAIN-SUFFIX,openai.com,PROXY,no-resolve")
        XCTAssertEqual(result.translated, "DOMAIN-SUFFIX,notion.so,节点选择\nDOMAIN-SUFFIX,openai.com,节点选择,no-resolve")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 1 行：已把 Proxy 对应到 节点选择", "第 2 行：已把 PROXY 对应到 节点选择"])
        XCTAssertFalse(result.hasProblems)
    }

    func testAGroupCalledProxyKeepsItsName() {
        let named = RuleText.Context(targets: ["DIRECT", "REJECT", "Proxy"], ruleSets: nil)
        let result = analyze("DOMAIN,a.example,Proxy", context: named)
        XCTAssertEqual(result.translated, "DOMAIN,a.example,Proxy")
        XCTAssertTrue(result.diagnostics.isEmpty)
    }

    func testRejectVariantsOfOtherClientsMapToReject() {
        let result = analyze("DOMAIN,a.example,REJECT-TINYGIF")
        XCTAssertEqual(result.translated, "DOMAIN,a.example,REJECT")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 1 行：已把 REJECT-TINYGIF 对应到 拦截"])
    }

    func testUnknownPolicyStaysUnresolvedNeverDirect() {
        let result = analyze("DOMAIN,a.example,公司代理")
        XCTAssertEqual(result.translated, "DOMAIN,a.example,公司代理", "the line is not rewritten")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 1 行：找不到策略「公司代理」"])
        XCTAssertEqual(result.diagnostics.first?.unresolvedPolicy, "公司代理")
        XCTAssertTrue(result.hasProblems)
        XCTAssertEqual(result.firstProblemLine, 1)
    }

    func testWithoutAKnownListAnUnknownNameIsLeftToTheCore() {
        let unknown = RuleText.Context(targets: [], complete: false, ruleSets: nil)
        let result = analyze("DOMAIN,a.example,公司代理", context: unknown)
        XCTAssertFalse(result.hasProblems)
    }

    func testMappingRewritesOnlyThatLineAndSaysSo() throws {
        let text = "# 备注\nDOMAIN,a.example,公司代理\nDOMAIN,b.example,公司代理,no-resolve"
        let mapped = try XCTUnwrap(RuleText.mapping(line: 3, to: "香港 01", in: text))
        XCTAssertEqual(mapped.text, "# 备注\nDOMAIN,a.example,公司代理\nDOMAIN,b.example,香港 01,no-resolve")
        XCTAssertEqual(mapped.note, "已把 公司代理 对应到 香港 01")
        let direct = try XCTUnwrap(RuleText.mapping(line: 2, to: RoutingRules.direct, in: text))
        XCTAssertEqual(direct.note, "已把 公司代理 对应到 直连")
        XCTAssertNil(RuleText.mapping(line: 1, to: "DIRECT", in: text), "a comment has no policy")
    }

    func testLogicAndRegexRulesTakeTheLastFieldAsPolicy() {
        let result = analyze("AND,((NETWORK,UDP),(DST-PORT,443)),Proxy\nDOMAIN-REGEX,^a{1,3}\\.example$,Proxy")
        XCTAssertEqual(result.translated, "AND,((NETWORK,UDP),(DST-PORT,443)),节点选择\nDOMAIN-REGEX,^a{1,3}\\.example$,节点选择")
    }

    func testDNSOptionsAreRemovedAndReported() {
        let result = analyze("DOMAIN-SUFFIX,x.com,国外 AI,force-remote-dns\nIP-CIDR,1.2.3.0/24,DIRECT,no-resolve")
        XCTAssertEqual(result.translated, "DOMAIN-SUFFIX,x.com,国外 AI\nIP-CIDR,1.2.3.0/24,DIRECT,no-resolve")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 1 行：已忽略选项 force-remote-dns"])
        XCTAssertFalse(result.hasProblems)
    }

    // MARK: What the area refuses

    func testMatchAndFinalAreRefusedHere() {
        let result = analyze("DOMAIN,a.example,DIRECT\nMATCH,节点选择\nFINAL,DIRECT")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 2 行：MATCH 属于 其他流量，这里不能用", "第 3 行：FINAL 属于 其他流量，这里不能用"])
        XCTAssertEqual(result.problemLines, [2, 3])
    }

    func testUnknownTypeIncompleteLinesAndUnknownRuleSets() {
        let result = analyze("USER-AGENT,Foo*,DIRECT\nDOMAIN,a.example\nDOMAIN\nRULE-SET,nope,DIRECT\nRULE-SET,geosite-cn,DIRECT\nRULE-SET,https://x.example/a.list,DIRECT")
        XCTAssertEqual(result.diagnostics.map(\.text), [
            "第 1 行：不认识的规则类型「USER-AGENT」", "第 2 行：缺少策略", "第 3 行：规则不完整",
            "第 4 行：找不到规则集「nope」", "第 6 行：暂不支持网址规则集",
        ])
    }

    func testTheAreaMarkersAreRefused() {
        let result = analyze("DOMAIN,a.example,DIRECT\n# AppRoute 内置默认规则")
        XCTAssertEqual(result.diagnostics.map(\.text), ["第 2 行：这是 AppRoute 的内部标记，不能手写"])
    }

    func testCommentsAndBlankLinesAreNeverTouched() {
        let text = "# 公司内网\n\n   \n  # 缩进的备注  \nDOMAIN-SUFFIX,corp.example.com,DIRECT  \n"
        let result = analyze(text)
        XCTAssertEqual(result.translated, text, "byte for byte, trailing spaces and the final newline included")
        XCTAssertTrue(result.diagnostics.isEmpty)
    }

    func testTheCoreAcceptsEveryRuleKindOfTheSpecInTheUserArea() {
        let kinds = ["DOMAIN,a.example", "DOMAIN-SUFFIX,a.example", "DOMAIN-KEYWORD,ads", "DOMAIN-REGEX,^a", "IP-CIDR,10.0.0.0/8", "IP-CIDR6,fe80::/10",
                     "IP-ASN,13335", "GEOIP,CN", "GEOSITE,cn", "PROCESS-NAME,curl", "PROCESS-PATH,/usr/bin/curl", "PROCESS-PATH-WILDCARD,/usr/*",
                     "DST-PORT,443", "NETWORK,UDP", "RULE-SET,geosite-cn"]
        let result = analyze(kinds.map { $0 + ",DIRECT" }.joined(separator: "\n") + "\nAND,((NETWORK,UDP),(DST-PORT,443)),REJECT\nNOT,((DOMAIN,a.example)),DIRECT\nOR,((NETWORK,UDP),(DST-PORT,53)),DIRECT")
        XCTAssertTrue(result.diagnostics.isEmpty, "\(result.diagnostics.map(\.text))")
    }

    func testTwoHundredMixedLinesGiveOneListAndTheValidOnesStayAsTheyAre() {
        var lines: [String] = []
        for index in 0..<200 {
            switch index % 5 {
            case 0: lines.append("DOMAIN-SUFFIX,site\(index).example,Proxy")
            case 1: lines.append("DOMAIN,host\(index).example,DIRECT")
            case 2: lines.append("# note \(index)")
            case 3: lines.append("DOMAIN,odd\(index).example,Unknown\(index)")
            default: lines.append(index == 4 ? "MATCH,DIRECT" : "")
            }
        }
        let result = analyze(lines.joined(separator: "\n"))
        XCTAssertEqual(result.translated.components(separatedBy: "\n").count, 200)
        XCTAssertEqual(result.diagnostics.filter { $0.unresolvedPolicy != nil }.count, 40)
        XCTAssertEqual(result.diagnostics.filter { $0.message.hasPrefix("MATCH") }.count, 1)
        XCTAssertEqual(result.diagnostics.filter { $0.kind == .note }.count, 40, "every Proxy line says it was mapped")
        XCTAssertEqual(result.firstProblemLine, 4)
    }

    // MARK: The commit path's refusal

    func testRefusalMapsTheCoreLineBackToTheEditorLine() {
        // Two app-policy lines come first in the core's text.
        let diagnostic = RuleText.refusal("第 5 行规则无效", coreLineOffset: 2, lineCount: 6)
        XCTAssertEqual(diagnostic.line, 3)
        XCTAssertEqual(diagnostic.text, "第 3 行：规则无效")
        let outside = RuleText.refusal("第 40 行规则无效", coreLineOffset: 2, lineCount: 6)
        XCTAssertNil(outside.line, "a line past the custom area is not one of these")
        XCTAssertEqual(RuleText.refusal("无法启动内核", coreLineOffset: 0, lineCount: 3).text, "无法启动内核")
    }

    func testABadLineNeverReachesTheStoredConfiguration() {
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.rules = DefaultProfile.make().rules
        config.profile = DefaultProfile.make().profile
        var document = RulesDocument(parsing: config.rules)
        document.replaceCustom(source: "DOMAIN,a.example,不存在的组")
        var candidate = config
        candidate.rules = document.text
        // The app-side check of the commit path names the line the editor shows.
        let message = ConfigurationCheck.problem(in: candidate, replacing: config)
        XCTAssertEqual(message.flatMap(RulesDocument.coreLineNumber), RulesDocument.coreLineOffset(policies: []) + 1)
    }

    // MARK: The stored source

    private let tail = "# AppRoute 内置默认规则\nRULE-SET,geosite-cn,DIRECT\nMATCH,节点选择"

    func testCustomSourceIsTheStoredLinesExactly() {
        let stored = "# 公司内网\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n\nthis is no rule\nDOMAIN,a.example,REJECT\n\n\n" + tail
        let document = RulesDocument(parsing: stored)
        XCTAssertEqual(document.customSource, "# 公司内网\nDOMAIN-SUFFIX,corp.example.com,DIRECT\n\nthis is no rule\nDOMAIN,a.example,REJECT",
                       "comments, blanks and unknown rows as they are; the blanks that only separate from the default part are not text")
    }

    func testApplyingAnUntouchedSourceChangesNothing() {
        let stored = "# 公司内网\nDOMAIN,a.example,DIRECT\n\n\n" + tail
        var document = RulesDocument(parsing: stored)
        document.replaceCustom(source: document.customSource)
        XCTAssertEqual(document.text, stored, "not even the two blank lines are normalised")
    }

    func testReplacingTheSourceKeepsCommentsBlankLinesAndUnknownRowsByteForByte() {
        let stored = "DOMAIN,old.example,DIRECT\n\n" + tail
        var document = RulesDocument(parsing: stored)
        let source = "# 第一段\nDOMAIN,a.example,DIRECT  \n\n\n  # 缩进\nthis is no rule\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
        document.replaceCustom(source: source)
        XCTAssertEqual(document.customSource, source)
        XCTAssertEqual(document.text, source + "\n\n" + tail, "one separating blank line, the default part untouched")
        XCTAssertTrue(document.hasDefault)
        XCTAssertEqual(document.ruleSets.map(\.name), ["geosite-cn"])
        XCTAssertEqual(document.matchTarget, "节点选择")
    }

    func testAnEmptiedSourceLeavesTheDefaultPartAlone() {
        var document = RulesDocument(parsing: "DOMAIN,old.example,DIRECT\n\n" + tail)
        document.replaceCustom(source: "")
        XCTAssertEqual(document.text, tail)
        XCTAssertTrue(document.customRows.isEmpty)
    }

    func testASourceWithoutAnyTailIsTheWholeText() {
        var document = RulesDocument(parsing: "DOMAIN,old.example,DIRECT")
        document.replaceCustom(source: "DOMAIN,a.example,DIRECT\n")
        XCTAssertEqual(document.text, "DOMAIN,a.example,DIRECT\n")
    }

    func testAnImportedAreaIsKept() {
        let stored = "DOMAIN,old.example,DIRECT\n\n# AppRoute 导入的规则\nDOMAIN,imported.example,DIRECT\nMATCH,节点选择"
        var document = RulesDocument(parsing: stored)
        document.replaceCustom(source: "DOMAIN,a.example,DIRECT")
        XCTAssertEqual(document.text, "DOMAIN,a.example,DIRECT\n\n# AppRoute 导入的规则\nDOMAIN,imported.example,DIRECT\nMATCH,节点选择")
    }

    func testTheAnalysisOfAStoredSourceIsQuiet() {
        // What the sheet opens with must not complain about what is already stored.
        let document = RulesDocument(parsing: "# 公司内网\nDOMAIN-SUFFIX,corp.example.com,DIRECT\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nAND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n\n\n" + DefaultProfile.make().rules)
        let result = analyze(document.customSource, context: RuleText.Context(targets: [], complete: false, ruleSets: nil))
        XCTAssertTrue(result.diagnostics.isEmpty, "\(result.diagnostics.map(\.text))")
    }

    // MARK: The external file

    private func temporaryFile() -> ExternalRuleFile {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("rt2-\(UUID().uuidString)", isDirectory: true)
        return ExternalRuleFile(url: folder.appendingPathComponent("自定义规则.txt"))
    }

    private let instantly: @Sendable (Duration) async -> Void = { _ in }

    func testTheFileCarriesTheSheetsTextAndNothingChangedIsUnchanged() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        let text = "# 备注\nDOMAIN,a.example,DIRECT\n"
        try file.begin(with: text, committed: text)
        XCTAssertEqual(try String(contentsOf: file.url, encoding: .utf8), text)
        let change = await file.change(sleep: instantly)
        XCTAssertEqual(change, .unchanged)
    }

    func testAnEditIsReadByPathAndBecomesTheNewBaselineOnceApplied() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        try "DOMAIN,a.example,DIRECT\r\nDOMAIN,b.example,REJECT".write(to: file.url, atomically: false, encoding: .utf8)
        let first = await file.change(sleep: instantly)
        XCTAssertEqual(first, .changed("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT"), "line endings are normalised")
        file.applied("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT")
        let second = await file.change(sleep: instantly)
        XCTAssertEqual(second, .unchanged)
    }

    func testAnAtomicSaveByTheEditorIsPickedUp() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        // Write a sibling and swap it in: a new inode under the same path.
        let sibling = file.url.deletingLastPathComponent().appendingPathComponent(".sb-temp")
        try "DOMAIN,swapped.example,DIRECT".write(to: sibling, atomically: false, encoding: .utf8)
        _ = try FileManager.default.replaceItemAt(file.url, withItemAt: sibling)
        let change = await file.change(sleep: instantly)
        XCTAssertEqual(change, .changed("DOMAIN,swapped.example,DIRECT"))
    }

    func testAnEmptyOrDeletedFileIsNeverAnInstructionToClear() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        try "".write(to: file.url, atomically: false, encoding: .utf8)
        let empty = await file.change(sleep: instantly)
        XCTAssertEqual(empty, .empty)
        try " \n\t\n".write(to: file.url, atomically: false, encoding: .utf8)
        let blank = await file.change(sleep: instantly)
        XCTAssertEqual(blank, .empty)
        file.remove()
        let missing = await file.change(sleep: instantly)
        XCTAssertEqual(missing, .missing)
    }

    func testAFileThatReappearsAfterTheSwapIsWaitedFor() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        file.remove()
        let url = file.url
        let waits = Counter()
        // The editor's save lands during the first pause.
        let sleep: @Sendable (Duration) async -> Void = { _ in
            if waits.next() == 1 { try? "DOMAIN,saved.example,DIRECT".write(to: url, atomically: true, encoding: .utf8) }
        }
        let change = await file.change(sleep: sleep)
        XCTAssertEqual(change, .changed("DOMAIN,saved.example,DIRECT"))
    }

    func testATextStillBeingWrittenIsReadAgainUntilTwoReadsAgree() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        let url = file.url
        try "DOMAIN,half".write(to: url, atomically: false, encoding: .utf8)
        let waits = Counter()
        let sleep: @Sendable (Duration) async -> Void = { _ in
            if waits.next() == 1 { try? "DOMAIN,half.example,DIRECT".write(to: url, atomically: false, encoding: .utf8) }
        }
        let change = await file.change(sleep: sleep)
        XCTAssertEqual(change, .changed("DOMAIN,half.example,DIRECT"), "the first read was not the finished text")
    }

    func testABOMAndAnUnreadableFile() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "x", committed: "x")
        try Data([0xEF, 0xBB, 0xBF] + Array("DOMAIN,a.example,DIRECT".utf8)).write(to: file.url)
        XCTAssertEqual(file.read(), .text("DOMAIN,a.example,DIRECT"))
        try Data([0xFF, 0xFE, 0x00, 0xD8]).write(to: file.url)
        XCTAssertEqual(file.read(), .unreadable)
    }

    func testTheStandardFileLivesInTheAppsOwnSupportFolder() {
        let url = ExternalRuleFile.standardURL
        XCTAssertEqual(url.lastPathComponent, "自定义规则.txt")
        XCTAssertEqual(url.deletingLastPathComponent().lastPathComponent, "AppRoute")
        XCTAssertTrue(url.path.contains("Application Support"))
    }

    // MARK: Review round 1

    func testEveryMarkerTheCoreTextCarriesIsRefusedInTheCustomArea() {
        // The text the core receives, with every generated and built-in block present.
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let composed = BuiltinDirect.composed(policies: [policy], rules: "DOMAIN,a.example,DIRECT", tailscale: true, mode: .global,
                                              intranetDomains: ["corp.test"])
        let comments = composed.components(separatedBy: "\n").filter { $0.hasPrefix("#") }
        XCTAssertGreaterThanOrEqual(Set(comments).count, 12, "every block brings its header and footer")
        for comment in comments {
            let result = analyze(comment)
            XCTAssertTrue(result.hasProblems, "\(comment) must not be accepted as a comment in the custom area")
        }
        // A pasted block cannot be swallowed: the area is refused as a whole.
        let pasted = analyze("DOMAIN,a.example,DIRECT\n" + BuiltinDirect.systemHeader + "\nDOMAIN,b.example,REJECT\n" + BuiltinDirect.systemFooter)
        XCTAssertEqual(pasted.problemLines, [2, 4])
        for marker in [RoutingRules.policyHeader, OutboundMode.blockFooter, RulesDocument.importedHeader, TailscaleBuiltin.header] {
            XCTAssertTrue(analyze("  \(marker)  ").hasProblems, "indentation does not hide a marker")
        }
        XCTAssertFalse(analyze("# 我自己的备注").hasProblems)
    }

    func testAKnownNameIsAlwaysKeptWhetherTheListIsCompleteOrNot() {
        for complete in [true, false] {
            let known = RuleText.Context(targets: ["DIRECT", "REJECT", "Proxy", "国外 AI"], complete: complete, ruleSets: nil)
            let result = analyze("DOMAIN,a.example,Proxy\nDOMAIN,b.example,国外 AI", context: known)
            XCTAssertEqual(result.translated, "DOMAIN,a.example,Proxy\nDOMAIN,b.example,国外 AI", "a group named Proxy is not rewritten (complete: \(complete))")
            XCTAssertTrue(result.diagnostics.isEmpty)
        }
    }

    func testOnlyAnUnknownNameIsDeferredWhenTheListIsIncomplete() {
        let incomplete = RuleText.Context(targets: ["DIRECT", "REJECT", "国外 AI"], complete: false, ruleSets: nil)
        let result = analyze("DOMAIN,a.example,订阅里的节点\nDOMAIN,b.example,Proxy\nDOMAIN,c.example,direct", context: incomplete)
        XCTAssertEqual(result.translated, "DOMAIN,a.example,订阅里的节点\nDOMAIN,b.example,节点选择\nDOMAIN,c.example,DIRECT")
        XCTAssertFalse(result.hasProblems, "the unknown name is left to the core")
        let complete = RuleText.Context(targets: ["DIRECT", "REJECT", "国外 AI"], complete: true, ruleSets: nil)
        XCTAssertTrue(analyze("DOMAIN,a.example,订阅里的节点", context: complete).hasProblems)
    }

    func testUnappliedSheetEditsStayChangesWhenTheTextGoesToTheEditor() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        // The sheet holds an edit nobody applied; the app has the committed text.
        try file.begin(with: "DOMAIN,a.example,DIRECT\nDOMAIN,typed.example,REJECT", committed: "DOMAIN,a.example,DIRECT")
        XCTAssertEqual(try String(contentsOf: file.url, encoding: .utf8), "DOMAIN,a.example,DIRECT\nDOMAIN,typed.example,REJECT")
        let change = await file.change(sleep: instantly)
        XCTAssertEqual(change, .changed("DOMAIN,a.example,DIRECT\nDOMAIN,typed.example,REJECT"), "ending the editor offers them, they are not lost")
        file.applied("DOMAIN,a.example,DIRECT\nDOMAIN,typed.example,REJECT")
        let after = await file.change(sleep: instantly)
        XCTAssertEqual(after, .unchanged)
    }

    func testATextThatKeepsChangingIsNotCommittable() async throws {
        var file = temporaryFile()
        defer { file.remove() }
        try file.begin(with: "DOMAIN,a.example,DIRECT", committed: "DOMAIN,a.example,DIRECT")
        let url = file.url
        let waits = Counter()
        let sleep: @Sendable (Duration) async -> Void = { _ in
            try? "DOMAIN,growing\(waits.next()).example,DIRECT".write(to: url, atomically: false, encoding: .utf8)
        }
        let change = await file.change(sleep: sleep)
        XCTAssertEqual(change, .unsettled)
    }

    func testAWebAddressWithACredentialIsFound() {
        XCTAssertEqual(RuleText.credentialLine(in: "DOMAIN,a.example,DIRECT\n# https://user:pw@host.example/list"), 2)
        XCTAssertEqual(RuleText.credentialLine(in: "RULE-SET,https://rules.example/a.yaml?token=abc,DIRECT"), 1)
        XCTAssertEqual(RuleText.credentialLine(in: "# https://rules.example/0123456789abcdefghijklmnop/list.txt"), 1)
        XCTAssertEqual(RuleText.credentialLine(in: "# [订阅](https://sub.example/0123456789abcdefghijklmnop)"), 1, "a closing bracket does not hide the token")
        XCTAssertEqual(RuleText.credentialLine(in: "# <https://sub.example/0123456789abcdefghijklmnop.yaml>."), 1, "nor a file extension")
        XCTAssertEqual(RuleText.credentialLine(in: "# \"https://sub.example/dl/0123456789abcdefghijklmnop.txt\";"), 1)
        XCTAssertNil(RuleText.credentialLine(in: "# (https://example.com/docs/rules.html)"))
        XCTAssertNil(RuleText.credentialLine(in: "DOMAIN-SUFFIX,example.com,DIRECT\nDOMAIN,a.example,节点选择"))
        XCTAssertNil(RuleText.credentialLine(in: "# see https://example.com/docs/rules\nDOMAIN,a.example,DIRECT"))
        XCTAssertNil(RuleText.credentialLine(in: "DOMAIN-SUFFIX,example.com,DIRECT"))
    }

    func testTheTintSpansFollowTheFieldsOfALine() {
        XCTAssertEqual(RuleText.spans(of: "DOMAIN-SUFFIX,example.com,DIRECT"), RuleText.Spans(type: 0..<13, policy: 26..<32))
        XCTAssertEqual(RuleText.spans(of: "  # note").isComment, true)
        XCTAssertEqual(RuleText.spans(of: "IP-CIDR,10.0.0.0/8, 国外 AI ,no-resolve").policy, 20..<25)
        let logic = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
        XCTAssertEqual(RuleText.spans(of: logic).policy, 35..<41, "the last field for a logic rule")
        XCTAssertEqual(RuleText.spans(of: ""), RuleText.Spans())
    }

    // MARK: Undo and redo are measured against what is stored

    @MainActor
    func testARedoQueuedBehindAnUndoStillBeingCommittedIsNotSkipped() async {
        final class Stored { var rules = "DOMAIN,a.example,DIRECT\n\n# AppRoute 内置默认规则\nMATCH,节点选择" }
        let stored = Stored()
        let hooks = PolicySync.Hooks(save: { _, _ in "" }, delivery: { .never }, currentRules: { "" }, send: { _, _ in nil },
                                     sendPaused: { _ in nil }, rollback: { _ in }, rollbackPaused: { _ in }, applied: { _ in }, report: { _ in })
        let sync = PolicySync(hooks: hooks)
        var release: CheckedContinuation<Void, Never>?
        var committing = false
        let commit: @MainActor (String) async -> CustomRulesCommit.Outcome = { text in
            if text.hasPrefix("DOMAIN,b") {
                committing = true
                await withCheckedContinuation { release = $0 }
            }
            stored.rules = text
            return .stored(warning: nil)
        }
        // The undo (to B) is slow; the redo (back to A) is asked for while it runs.
        let undo = Task { @MainActor in
            await sync.serial { await CustomRulesCommit.run(source: "DOMAIN,b.example,DIRECT", stored: { stored.rules }, commit: commit) }
        }
        for _ in 0..<50 where !committing { await Task.yield() }
        XCTAssertTrue(committing)
        let redo = Task { @MainActor in
            await sync.serial { await CustomRulesCommit.run(source: "DOMAIN,a.example,DIRECT", stored: { stored.rules }, commit: commit) }
        }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(stored.rules.hasPrefix("DOMAIN,a"), true, "nothing stored yet: the undo is still committing")
        release?.resume()
        let first = await undo.value
        let second = await redo.value
        guard case .committed = first else { return XCTFail("\(first)") }
        guard case .committed = second else { return XCTFail("the redo was skipped: \(second)") }
        XCTAssertEqual(RulesDocument(parsing: stored.rules).customSource, "DOMAIN,a.example,DIRECT")
        XCTAssertTrue(stored.rules.hasSuffix("MATCH,节点选择"), "the default part is untouched")
    }

    @MainActor
    func testACommitThatIsRefusedStoresNothing() async {
        let result = await CustomRulesCommit.run(source: "DOMAIN,bad,不存在", stored: { "DOMAIN,a.example,DIRECT" }, commit: { _ in .refused("第 1 行规则无效") })
        XCTAssertEqual(result, .refused("第 1 行规则无效"))
        let same = await CustomRulesCommit.run(source: "DOMAIN,a.example,DIRECT", stored: { "DOMAIN,a.example,DIRECT" }, commit: { _ in
            XCTFail("an unchanged text is not committed")
            return .stored(warning: nil)
        })
        XCTAssertEqual(same, .unchanged)
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func next() -> Int { lock.lock(); defer { lock.unlock() }; value += 1; return value }
    }
}
