import XCTest

final class DecisionChainTests: XCTestCase {
    private let cursorID = "com.todesktop.230313mzl4w4u92"

    private func record(handling: FlowHandling?, reason: String? = nil, proto: String = "tcp", host: String? = "api.anthropic.com",
                        endpoint: String = "160.79.104.10:443") -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: proto, signingIdentifier: "node", pid: 4182,
                   executablePath: "/Applications/Cursor.app/Contents/Resources/node", appBundlePath: "/Applications/Cursor.app",
                   appBundleIdentifier: cursorID, remoteHostname: host, remoteEndpoint: endpoint, handling: handling, reason: reason)
    }

    private func app(_ record: FlowRecord) -> AppIdentity { AppIdentity(record: record, home: "/Users/x") }

    private func chain(_ record: FlowRecord, info: FlowCoreInfo = .none, active: TimeInterval? = nil,
                       ended: Bool = false) -> DecisionChain {
        DecisionChain.make(record: record, app: app(record), info: info, activeSeconds: active, ended: ended)
    }

    /// `name|via` per row, the app first; a row without a trailing word is just its name.
    private func lines(_ chain: DecisionChain) -> [String] {
        chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }
    }

    private func lines(_ record: FlowRecord, _ info: FlowCoreInfo = .none, ended: Bool = false) -> [String] {
        lines(chain(record, info: info, ended: ended))
    }

    private func core(_ info: FlowCoreInfo, ended: Bool = false) -> DecisionChain {
        chain(record(handling: .core), info: info, ended: ended)
    }

    private func policy(_ chain: [String]?, closedAt: Date? = nil, failure: String? = nil, entry: [String]? = nil) -> FlowCoreInfo {
        FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: chain, closedAt: closedAt, failure: failure, entry: entry)
    }

    // MARK: Core flows

    func testAppPolicyThroughAFallbackGroup() {
        let result = chain(record(handling: .core), info: policy(["AI · 可回退", "AI", "美国 洛杉矶"]), active: 134)
        XCTAssertEqual(lines(result), ["Cursor", "AI|应用策略", "美国 洛杉矶|节点"])
        XCTAssertEqual(result.steps.map(\.tone), [.normal, .normal, .final])
        XCTAssertEqual(result.steps.map(\.isApp), [true, false, false], "the app is the first row, drawn with its icon")
        XCTAssertEqual(result.details.first { $0.label == "进程 ID" }?.value, "4182")
        XCTAssertEqual(result.destination, "api.anthropic.com:443")
        XCTAssertTrue(result.destinationIsHostname)
        XCTAssertEqual(result.transport, "TCP")
        XCTAssertEqual(result.status, "活跃 2 分 14 秒")
    }

    func testPolicyTargetComesFromTheRecordedChainNotTheCurrentPolicy() {
        // Without a fallback wrapper (a strict policy's chain) the outermost group is the target; groups inside it are 策略组.
        XCTAssertEqual(lines(core(policy(["AI", "美国 洛杉矶"]))), ["Cursor", "AI|应用策略", "美国 洛杉矶|节点"])
        XCTAssertEqual(lines(core(policy(["AI", "节点选择", "美国 洛杉矶"]))),
                       ["Cursor", "AI|应用策略", "节点选择|策略组", "美国 洛杉矶|节点"])
        // A node as the target: one row, where it ended.
        let node = core(policy(["香港 Reality · 可回退", "香港 Reality"]))
        XCTAssertEqual(lines(node), ["Cursor", "香港 Reality|应用策略"])
        XCTAssertEqual(node.steps.last?.tone, .final)
        // The policy sent it to DIRECT or REJECT.
        XCTAssertEqual(lines(core(policy(["DIRECT"]))), ["Cursor", "直连|应用策略"])
        let reject = core(policy(["REJECT"]))
        XCTAssertEqual(lines(reject), ["Cursor", "已拦截|应用策略"])
        XCTAssertEqual(reject.steps.last?.tone, .blocked)
        // No chain recorded: the policy line is known, its target is not.
        XCTAssertEqual(lines(core(policy(nil))), ["Cursor", "未知|应用策略"])
    }

    func testFallbackToAutoSelectionAndToDirectIsARowOfItsOwn() {
        // The target did not serve: the fallback group took 自动选择, which picked a node.
        let auto = core(policy(["AI · 可回退", "自动选择", "香港 03"]))
        XCTAssertEqual(lines(auto), ["Cursor", "AI|应用策略", "自动选择|回退", "香港 03|节点"])
        XCTAssertEqual(auto.steps.map(\.tone), [.normal, .normal, .normal, .final])
        // Or DIRECT.
        let direct = core(policy(["AI · 可回退", "DIRECT"]), ended: true)
        XCTAssertEqual(lines(direct), ["Cursor", "AI|应用策略", "直连|回退"])
        XCTAssertEqual(direct.steps.last?.tone, .final)
        XCTAssertNil(direct.status, "an ended flow has no status line; the table says so")
        // The target is 自动选择 itself: served, and falling to DIRECT.
        XCTAssertEqual(lines(core(policy(["自动选择 · 可回退", "自动选择", "香港 03"]))), ["Cursor", "自动选择|应用策略", "香港 03|节点"])
        XCTAssertEqual(lines(core(policy(["自动选择 · 可回退", "DIRECT"]))), ["Cursor", "自动选择|应用策略", "直连|回退"])
        // The target served it: no 回退 anywhere.
        XCTAssertFalse(lines(core(policy(["AI · 可回退", "AI", "美国 洛杉矶"]))).contains { $0.hasSuffix("|回退") })
    }

    func testToolPolicyIsRecognisedByPath() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "com.apple.curl", executablePath: "/usr/bin/curl",
                              remoteHostname: "a.test", remoteEndpoint: "1.2.3.4:443", handling: .core)
        let info = FlowCoreInfo(rule: "ProcessPath", rulePayload: "/usr/bin/curl", chain: ["香港 Reality · 可回退", "香港 Reality"])
        XCTAssertEqual(lines(flow, info), ["curl", "香港 Reality|应用策略"])
    }

    func testToolPolicyByPathPatternIsRecognisedByItsRule() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "claude", executablePath: "/Users/x/.local/bin/claude",
                              remoteHostname: "a.test", remoteEndpoint: "1.2.3.4:443", handling: .core)
        let info = FlowCoreInfo(rule: "ProcessPathWildcard", rulePayload: "/Users/x/.local/bin/*", chain: ["AI", "美国 洛杉矶"])
        let claimed = DecisionChain.make(record: flow, app: app(flow), info: info, activeSeconds: nil, ended: false,
                                         policyName: "本地工具", policyPattern: "/Users/x/.local/bin/*")
        XCTAssertEqual(lines(claimed), ["本地工具", "AI|应用策略", "美国 洛杉矶|节点"])
        // The same rule type in the user's rules, with no pattern policy claiming the tool, stays an ordinary rule.
        XCTAssertEqual(lines(flow, info), ["claude", "/Users/x/.local/bin/*|规则", "AI|策略组", "美国 洛杉矶|节点"])
        // The claiming pattern policy's rule is told apart from another pattern the user wrote.
        let other = FlowCoreInfo(rule: "ProcessPathWildcard", rulePayload: "/Users/x/*", chain: ["DIRECT"])
        let byRule = DecisionChain.make(record: flow, app: app(flow), info: other, activeSeconds: nil, ended: false,
                                        policyName: "本地工具", policyPattern: "/Users/x/.local/bin/*")
        XCTAssertEqual(lines(byRule), ["claude", "/Users/x/*|规则", "直连|出口"])
    }

    func testBundlePolicyMatchedBySigningIdentifierIsNamedAsThePolicy() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "com.anthropic.claude-code",
                              executablePath: "/Users/x/.local/share/claude/versions/2.1.284",
                              remoteHostname: "a.test", remoteEndpoint: "1.2.3.4:443", handling: .core)
        let info = FlowCoreInfo(rule: "InUser", rulePayload: "com.anthropic.claude-code", chain: ["154"])
        XCTAssertEqual(lines(flow, info), ["claude", "154|应用策略"])
        // The policy's own name when a bundle policy claims the tool, like its 应用 row.
        let named = DecisionChain.make(record: flow, app: app(flow), info: info, activeSeconds: nil, ended: false, policyName: "Claude")
        XCTAssertEqual(lines(named), ["Claude", "154|应用策略"])
        // A flow decided by an ordinary rule keeps the app's own name.
        let byRule = DecisionChain.make(record: flow, app: app(flow), info: FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"]),
                                        activeSeconds: nil, ended: false, policyName: "Claude")
        XCTAssertEqual(lines(byRule).first, "claude")
    }

    func testRuleSetDirectFlow() {
        let result = core(FlowCoreInfo(rule: "GeoSite", rulePayload: "cn", chain: ["DIRECT"]))
        XCTAssertEqual(lines(result), ["Cursor", "cn|规则集", "直连|出口"])
        XCTAssertEqual(result.steps.last?.tone, .final)
    }

    func testMatchFlowIsOtherTraffic() {
        let info = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["节点选择", "香港 Reality"])
        XCTAssertEqual(lines(core(info)), ["Cursor", "其他流量|规则", "节点选择|策略组", "香港 Reality|节点"])
    }

    func testOtherRulesShowTypeAndPayload() {
        let info = FlowCoreInfo(rule: "DomainSuffix", rulePayload: "anthropic.com", chain: ["AI", "美国 洛杉矶"])
        XCTAssertEqual(lines(core(info)), ["Cursor", "anthropic.com|规则", "AI|策略组", "美国 洛杉矶|节点"])
        // An IN-USER rule for another app's identifier is not this app's policy line.
        let other = FlowCoreInfo(rule: "InUser", rulePayload: "com.other", chain: ["DIRECT"])
        XCTAssertEqual(lines(core(other))[1], "com.other|规则")
        XCTAssertEqual(core(other).steps[1].help, "IN-USER com.other", "the raw rule is the tooltip, not the label")
        // A process-path rule that is not this tool's own path is an ordinary rule too.
        let path = FlowCoreInfo(rule: "ProcessPath", rulePayload: "/usr/bin/other", chain: ["DIRECT"])
        XCTAssertEqual(lines(core(path))[1], "/usr/bin/other|规则")
    }

    func testARuleSetBuiltForAGroupDoesNotRepeatTheGroupsName() {
        // The rule set carries the group's name: one row, not two with the same name.
        let info = FlowCoreInfo(rule: "RuleSet", rulePayload: "流媒体", chain: ["流媒体", "日本 Hysteria2"])
        XCTAssertEqual(lines(core(info)), ["Cursor", "流媒体|规则集", "日本 Hysteria2|节点"])
    }

    func testRuleRejectIsABlockedRow() {
        let result = core(FlowCoreInfo(rule: "DomainSuffix", rulePayload: "ads.example.com", chain: ["REJECT"]))
        XCTAssertEqual(lines(result), ["Cursor", "ads.example.com|规则", "已拦截|规则"])
        XCTAssertEqual(result.steps.last?.tone, .blocked)
    }

    func testCoreFlowWithoutAnUpdateDegradesGracefully() {
        let plain = chain(record(handling: .core))
        XCTAssertEqual(lines(plain), ["Cursor", "未知|规则"], "the app's current policy is never used to explain an old flow")
        XCTAssertEqual(plain.steps.last?.tone, .dim)
        XCTAssertNil(plain.status)
    }

    func testDialFailureWithoutAnythingRecorded() {
        let info = FlowCoreInfo(closedAt: Date())
        XCTAssertTrue(info.isDialFailure)
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "连接|失败"], "the bold destination above names the target")
        XCTAssertEqual(result.steps.last?.tone, .error)
        // A closed flow that transferred something is just one the extension could not describe.
        XCTAssertFalse(FlowCoreInfo(upload: 10, download: 20, closedAt: Date()).isDialFailure)
    }

    func testClassifiedDialFailureKeepsTheDecisionAndTheLastRowCarriesTheWord() {
        let info = policy(["AI · 可回退", "AI", "美国 洛杉矶"], closedAt: Date(), failure: FlowFailure.timeout)
        XCTAssertTrue(info.isDialFailure)
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "AI|应用策略", "美国 洛杉矶|超时"])
        XCTAssertEqual(result.steps.map(\.tone), [.normal, .normal, .error])
        XCTAssertEqual(result.steps.last?.help, "节点无响应")
        let words: [(String, String, String)] = [
            (FlowFailure.refused, "被拒绝", "对方拒绝"), (FlowFailure.timeout, "超时", "对方无响应"), (FlowFailure.offline, "无网络", "本机无网络"),
            (FlowFailure.auth, "认证失败", "节点认证失败"), (FlowFailure.dns, "DNS 失败", "DNS 失败"),
            (FlowFailure.udpUnsupported, "不支持 UDP", "节点不支持 UDP"), ("unknown", "失败", "连接失败"),
        ]
        for (kind, word, help) in words {
            let step = core(FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"], closedAt: Date(), failure: kind), ended: true).steps.last
            XCTAssertEqual(step?.name, "直连")
            XCTAssertEqual(step?.via, word)
            XCTAssertEqual(step?.help, help)
            XCTAssertEqual(step?.tone, .error)
        }
    }

    func testStrictDirectIsABlockedRowNamingTheGroupInItsTooltip() {
        let info = policy(["节点选择", "DIRECT"], closedAt: Date(), failure: FlowFailure.strictDirect)
        XCTAssertTrue(info.isDialFailure)
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "节点选择|应用策略", "已拦截|严格模式"])
        XCTAssertEqual(result.steps.map(\.tone), [.normal, .normal, .error], "red once, on the row that says why")
        XCTAssertEqual(result.steps.last?.help, "严格模式下 节点选择 当前是直连")
    }

    func testIPOnlyFlowShowsTheSniffedHostAsDestination() {
        let flow = record(handling: .core, host: nil, endpoint: "93.184.216.34:443")
        let sniffed = chain(flow, info: FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"], effectiveHost: "example.com"))
        XCTAssertEqual(sniffed.destination, "example.com:443")
        XCTAssertTrue(sniffed.destinationIsHostname)
        XCTAssertTrue(sniffed.details.contains { $0.label == "远端地址" && $0.value == "93.184.216.34:443" }, "the IP stays in the details")
        let bare = chain(flow, info: .none)
        XCTAssertEqual(bare.destination, "93.184.216.34:443")
        XCTAssertFalse(bare.destinationIsHostname)
        // A name the app used wins over a sniffed one.
        XCTAssertEqual(chain(record(handling: .core), info: FlowCoreInfo(effectiveHost: "other.example")).destination, "api.anthropic.com:443")
    }

    func testRejectedFailureIsNotADialFailure() {
        let info = policy(["REJECT"], closedAt: Date(), failure: FlowFailure.rejected)
        XCTAssertFalse(info.isDialFailure)
        XCTAssertEqual(lines(core(info, ended: true)).last, "已拦截|应用策略")
    }

    func testFlowCoreInfoReadsTheFailureFromTheUpdate() {
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: "Match", rulePayload: "", chain: ["DIRECT"], uploadBytes: nil,
                                downloadBytes: nil, closedAt: Date(), failure: FlowFailure.dns, elapsedMs: 12)
        let info = FlowCoreInfo(update: update, live: nil)
        XCTAssertEqual(info.failure, FlowFailure.dns)
        XCTAssertEqual(info.elapsedMs, 12)
        XCTAssertTrue(info.isDialFailure)
    }

    func testAFailedTailscaleFlowKeepsItsFailureWordAfterTheMerge() {
        for (kind, word) in [(FlowFailure.timeout, "超时"), (FlowFailure.refused, "被拒绝")] {
            let info = FlowCoreInfo(rule: "IPCIDR", rulePayload: "100.64.0.0/10", chain: ["Tailscale"], closedAt: Date(), failure: kind)
            let result = core(info, ended: true)
            XCTAssertEqual(lines(result), ["Cursor", "Tailscale|\(word)"], "the rule's word does not hide the failure")
            XCTAssertEqual(result.steps.last?.tone, .error)
        }
    }

    func testTheAppRowsTooltipIsItsIdentifier() {
        XCTAssertEqual(chain(record(handling: .direct)).steps.first?.help, cursorID)
        let tool = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "com.apple.curl", executablePath: "/usr/bin/curl",
                              remoteEndpoint: "1.2.3.4:443", handling: .direct)
        XCTAssertEqual(chain(tool).steps.first?.help, "/usr/bin/curl")
    }

    func testLocalNetworkBlockReadsAsBuiltInRuleThenDirect() {
        let info = FlowCoreInfo(rule: "AND", rulePayload: "((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))", chain: ["DIRECT"])
        let result = core(info)
        XCTAssertEqual(lines(result), ["Cursor", "本地网络|内置规则", "直连|出口"])
        XCTAssertEqual(result.steps[1].help, "AND ((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))", "the raw rule is the tooltip")
        XCTAssertEqual(result.steps.last?.tone, .final)
        // An AND rule of the owner's own is shown as written.
        let own = core(FlowCoreInfo(rule: "AND", rulePayload: "((IPCIDR,192.168.1.0/24) && (DstPort,443))", chain: ["DIRECT"]))
        XCTAssertNotEqual(own.steps[1].name, "本地网络")
        // The extension handed a local-network TCP flow to the system.
        XCTAssertEqual(lines(record(handling: .direct), FlowCoreInfo(reason: "local-network")), ["Cursor", "直连|本地网络"])
        // DNS9: a DNS query the extension handed back to the system.
        XCTAssertEqual(lines(record(handling: .direct), FlowCoreInfo(reason: "system-dns")), ["Cursor", "直连|系统 DNS"])
    }

    /// BP1: a TCP flow the rules send DIRECT that the extension handed to the system reads like a core one: the matched rule and route
    /// when the update has them (the last row says who carried it), a bare 直连 when it has not.
    func testRuleDirectFlowReadsLikeACoreOne() {
        let ruleDirect = record(handling: .direct, reason: "rule-direct")
        XCTAssertEqual(lines(ruleDirect, FlowCoreInfo(rule: "GeoSite", rulePayload: "cn", chain: ["DIRECT"])), ["Cursor", "cn|规则集", "直连|出口"])
        XCTAssertEqual(lines(ruleDirect, FlowCoreInfo(rule: "DomainSuffix", rulePayload: "apple.com", chain: ["苹果服务", "DIRECT"])),
                       ["Cursor", "apple.com|规则", "苹果服务|策略组", "直连|出口"])
        XCTAssertEqual(lines(ruleDirect), ["Cursor", "直连"])
        XCTAssertEqual(chain(ruleDirect, info: FlowCoreInfo(rule: "GeoSite", rulePayload: "cn", chain: ["DIRECT"])).steps.last?.help,
                       "规则直连，由系统处理")
    }

    /// BP2: a DNS query to a public system resolver that the core matched to DIRECT reads like a core flow; one to a resolver on the
    /// local network (no rule in the update) keeps the plain 系统 DNS row.
    func testSystemDNSFlowWithAMatchReadsLikeACoreOne() {
        let dns = record(handling: .direct, reason: "system-dns")
        XCTAssertEqual(lines(dns, FlowCoreInfo(rule: "IPCIDR", rulePayload: "43.144.0.0/16", chain: ["DIRECT"])), ["Cursor", "43.144.0.0/16|规则", "直连|出口"])
        XCTAssertEqual(lines(dns, FlowCoreInfo(reason: "system-dns")), ["Cursor", "直连|系统 DNS"])
    }

    func testTailscaleBuiltInRuleIsOneRowNamedOnce() {
        let info = FlowCoreInfo(rule: "IPCIDR", rulePayload: "100.64.0.0/10", chain: ["Tailscale"])
        let result = core(info)
        XCTAssertEqual(lines(result), ["Cursor", "Tailscale|内置规则"])
        XCTAssertEqual(result.steps.last?.tone, .final)
    }

    // MARK: Chain proxy (C1)

    private let matchChained = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["节点选择", "家宽 VLESS"])

    func testChainedLandingNodeIsTheFinalRowWithItsEntryUnderIt() {
        var info = matchChained
        info.entry = ["香港 03"]
        let result = core(info)
        XCTAssertEqual(lines(result), ["Cursor", "其他流量|规则", "节点选择|策略组", "家宽 VLESS|落地"])
        XCTAssertEqual(result.steps.last?.tone, .final, "the site sees the landing node's IP")
        XCTAssertEqual(result.steps.last?.entry, DecisionChain.Entry(name: "香港 03", help: nil))
        XCTAssertNil(result.steps.dropLast().compactMap(\.entry).first, "only the landing row has an entry")
        // An entry group: the node it used, the group in the tooltip.
        info.entry = ["家宽 VLESS · 入口", "香港 03"]
        let group = DecisionChain.make(record: record(handling: .core), app: app(record(handling: .core)), info: info, activeSeconds: nil,
                                       ended: false, configuredChains: ["家宽 VLESS": "香港节点"])
        XCTAssertEqual(group.steps.last?.entry, DecisionChain.Entry(name: "香港 03", help: "入口组 香港节点"))
    }

    func testChainedAppPolicyTargetKeepsItsPolicyWord() {
        // The landing node is the policy's own target: one row, `应用策略`, with the entry under it.
        var info = policy(["家宽 VLESS · 可回退", "家宽 VLESS"])
        info.entry = ["香港 03"]
        let result = core(info)
        XCTAssertEqual(lines(result), ["Cursor", "家宽 VLESS|应用策略"])
        XCTAssertEqual(result.steps.last?.entry?.name, "香港 03")
    }

    func testOlderEventShowsTheConfiguredEntryWithoutAMarker() {
        let flow = record(handling: .core)
        let result = DecisionChain.make(record: flow, app: app(flow), info: matchChained, activeSeconds: nil, ended: false,
                                        configuredChains: ["家宽 VLESS": "香港节点"])
        XCTAssertEqual(lines(result).last, "家宽 VLESS|落地")
        XCTAssertEqual(result.steps.last?.entry, DecisionChain.Entry(name: "香港节点", help: nil))
        // A node that is not chained gets nothing, also when another node is configured.
        let plain = DecisionChain.make(record: flow, app: app(flow), info: matchChained, activeSeconds: nil, ended: false,
                                       configuredChains: ["其他": "香港节点"])
        XCTAssertNil(plain.steps.last?.entry)
        XCTAssertEqual(lines(plain).last, "家宽 VLESS|节点")
    }

    func testAnEntryThatIsRejectMakesTheLandingRowRedAndTheEntryUnavailable() {
        var info = matchChained
        info.closedAt = Date()
        info.failure = FlowFailure.refused
        info.entry = ["家宽 VLESS · 入口", "REJECT"]
        let flow = record(handling: .core)
        let withProblem = DecisionChain.make(record: flow, app: app(flow), info: info, activeSeconds: nil, ended: true,
                                             configuredChains: ["家宽 VLESS": "旧入口"], entryProblems: ["家宽 VLESS": "入口「旧入口」已不存在"])
        XCTAssertEqual(lines(withProblem).last, "家宽 VLESS|落地", "no failure word: the core did not fail at the landing node")
        XCTAssertEqual(withProblem.steps.last?.tone, .error)
        XCTAssertEqual(withProblem.steps.last?.entry, DecisionChain.Entry(name: "旧入口", help: "入口「旧入口」已不存在", isUnavailable: true))
        // Without a problem from the node store the tooltip still says it.
        let plain = DecisionChain.make(record: flow, app: app(flow), info: info, activeSeconds: nil, ended: true,
                                       configuredChains: ["家宽 VLESS": "旧入口"])
        XCTAssertEqual(plain.steps.last?.entry?.help, "入口不可用")
        XCTAssertEqual(plain.steps.last?.entry?.isUnavailable, true)
    }

    func testATimeoutThroughAChainNamesNoHop() {
        var info = matchChained
        info.closedAt = Date()
        info.failure = FlowFailure.timeout
        info.entry = ["香港 03"]
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result).last, "家宽 VLESS|超时", "the failure word is on the landing row")
        XCTAssertEqual(result.steps.last?.help, "入口或落地节点无响应")
        XCTAssertEqual(result.steps.last?.entry, DecisionChain.Entry(name: "香港 03", help: nil), "the entry line stays neutral")
        XCTAssertEqual(result.steps.last?.tone, .error)
        info.failure = FlowFailure.refused
        XCTAssertEqual(core(info, ended: true).steps.last?.help, "入口或落地节点拒绝")
    }

    func testAFlowThatFellBackFromAChainedNodeShowsNoEntry() {
        // The landing node failed and 自动选择 served it: the core reports no entry for that exit.
        let info = policy(["家宽 VLESS · 可回退", "自动选择", "日本 Reality"])
        let flow = record(handling: .core)
        let result = DecisionChain.make(record: flow, app: app(flow), info: info, activeSeconds: nil, ended: false,
                                        configuredChains: ["家宽 VLESS": "香港节点"])
        XCTAssertEqual(lines(result), ["Cursor", "家宽 VLESS|应用策略", "自动选择|回退", "日本 Reality|节点"])
        XCTAssertNil(result.steps.compactMap(\.entry).first)
    }

    // MARK: Extension decisions

    func testExtensionDecisions() {
        XCTAssertEqual(lines(record(handling: .direct)), ["Cursor", "直连"])
        XCTAssertEqual(lines(record(handling: .rejected, reason: FlowReason.blocked)), ["Cursor", "已拦截|应用策略"])
        XCTAssertEqual(chain(record(handling: .rejected, reason: FlowReason.blocked)).steps.last?.tone, .blocked)
        XCTAssertEqual(lines(record(handling: .direct, reason: FlowReason.paused)), ["Cursor", "直连|已暂停"])
        XCTAssertEqual(lines(record(handling: .direct, reason: FlowReason.coreUnavailable)), ["Cursor", "直连|内核不可用"])
        XCTAssertEqual(lines(record(handling: .rejected)), ["Cursor", "已拦截|QUIC"])
        XCTAssertEqual(lines(record(handling: .failed)), ["Cursor", "无法处理此连接|内核"])
        XCTAssertEqual(lines(record(handling: .direct, proto: "udp")), ["Cursor", "直连"])
        XCTAssertEqual(lines(record(handling: nil)), ["Cursor", "直连"])
    }

    /// EM1: a flow closed because the core was unavailable names the kind of address the system could not reach.
    func testFailedForWantOfTheCoreNamesTheAddress() {
        let fake = chain(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "198.18.0.5:443"), ended: true)
        XCTAssertEqual(lines(fake), ["Cursor", "内核不可用|增强模式地址"])
        XCTAssertEqual(fake.steps.last?.tone, .error)
        XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "198.19.255.1:443")),
                       ["Cursor", "内核不可用|增强模式地址"])
        XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "100.64.0.9:443")),
                       ["Cursor", "内核不可用|Tailscale 地址"])
        XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "[fd7a:115c:a1e0::1]:443")),
                       ["Cursor", "内核不可用|Tailscale 地址"])
        XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "93.184.216.34:443")),
                       ["Cursor", "内核不可用"])
        // IPv4-mapped addresses, as the extension's fake range and tailnet check match them.
        for endpoint in ["[::ffff:198.18.0.5]:443", "[::ffff:c612:5]:443"] {
            XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: endpoint)),
                           ["Cursor", "内核不可用|增强模式地址"], endpoint)
        }
        XCTAssertEqual(lines(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: "[::ffff:100.64.0.9]:443")),
                       ["Cursor", "内核不可用|Tailscale 地址"])
        XCTAssertEqual(lines(record(handling: .failed)), ["Cursor", "无法处理此连接|内核"])
    }

    func testStrictBlocksAreRedAndComeOnlyFromTheRecordedReason() {
        let paused = chain(record(handling: .rejected, reason: FlowReason.strict), ended: true)
        XCTAssertEqual(lines(paused), ["Cursor", "已拦截|严格模式"])
        XCTAssertEqual(paused.steps.last?.help, "AppRoute 已暂停")
        XCTAssertEqual(paused.steps.last?.tone, .error)

        let down = chain(record(handling: .failed, reason: FlowReason.strict), ended: true)
        XCTAssertEqual(lines(down), ["Cursor", "内核不可用|严格模式"])

        let udp = chain(record(handling: .rejected, reason: FlowReason.strict, proto: "udp"))
        XCTAssertEqual(udp.steps.last?.tone, .error)
        XCTAssertEqual(udp.transport, "UDP")

        let unknown = chain(record(handling: .rejected, reason: FlowReason.unidentified))
        XCTAssertEqual(lines(unknown), ["Cursor", "已拦截|来源未知"])
        XCTAssertEqual(unknown.steps.last?.tone, .error)
        // Only real errors are red, and only on the row with the reason.
        let reds = [paused, down, udp, unknown].flatMap(\.steps).filter { $0.tone == .error }
        XCTAssertEqual(reds.count, 4)
    }

    // MARK: DNS, QUIC, policy change

    func testQUICBlockEndsTheUsualRowsInABlockedRow() {
        let info = policy(["流媒体 · 可回退", "流媒体", "日本 Hysteria2"], closedAt: Date(), failure: FlowFailure.quicBlocked)
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "流媒体|应用策略", "日本 Hysteria2|节点", "已拦截|QUIC"])
        XCTAssertEqual(result.steps.last?.tone, .blocked)
    }

    func testPolicyChangedIsReadFromTheExtensionsUpdate() {
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: nil, rulePayload: nil, chain: nil, uploadBytes: nil,
                                downloadBytes: nil, closedAt: Date(), reason: FlowReason.policyChanged)
        let info = FlowCoreInfo(update: update, live: nil)
        XCTAssertEqual(info.reason, FlowReason.policyChanged)
        let cut = chain(record(handling: .core), info: info, ended: true)
        XCTAssertEqual(lines(cut), ["Cursor", "未知|规则", "应用策略已更改|已断开"])
        XCTAssertEqual(cut.steps.last?.tone, .blocked)
    }

    func testCoreDNSAnswerFailedReasonRendersAsADNSFailure() {
        // The core's reason for a port-53 flow whose every query failed: read now, rendered as the failure kind says.
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: "Match", rulePayload: "", chain: ["节点选择", "154"],
                                uploadBytes: 0, downloadBytes: 0, closedAt: Date(), reason: "dns-answer-failed", failure: FlowFailure.dns,
                                dns: FlowDNS.doh)
        let info = FlowCoreInfo(update: update, live: nil)
        let flow = record(handling: .core, proto: "udp", host: nil, endpoint: "8.8.8.8:53")
        XCTAssertEqual(lines(chain(flow, info: info, ended: true)), ["Cursor", "其他流量|规则", "节点选择|策略组", "154|节点", "DoH 解析|失败"])
        let outcome = FlowOutcome.make(record: flow, info: info)
        XCTAssertEqual(outcome.text, FlowOutcome.dnsFailedText)
        XCTAssertEqual(outcome.detail, "经 154 DoH 解析失败")
        XCTAssertEqual(diagnosis(flow, info: info)?.reason, "DNS 解析失败")
    }

    func testPolicyChangedCutsTheFlowAfterHowItWent() {
        let info = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"], closedAt: Date(), reason: "policy-changed")
        let result = core(info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "其他流量|规则", "直连|出口", "应用策略已更改|已断开"])
        XCTAssertEqual(result.steps.last?.tone, .blocked)
    }

    // MARK: Shape

    func testNoRowUsesAnArrowOrRepeatsTheNameAbove() {
        let flows: [(FlowRecord, FlowCoreInfo)] = [
            (record(handling: .core), policy(["AI · 可回退", "AI", "节点选择", "美国 洛杉矶"])),
            (record(handling: .core), policy(["AI · 可回退", "自动选择", "香港 03"])),
            (record(handling: .core), policy(["AI · 可回退", "DIRECT"])),
            (record(handling: .core), FlowCoreInfo(rule: "RuleSet", rulePayload: "流媒体", chain: ["流媒体", "日本 Hysteria2"])),
            (record(handling: .core), FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["节点选择", "家宽 VLESS"], entry: ["香港 03"])),
            (record(handling: .core), FlowCoreInfo(rule: "IPCIDR", rulePayload: "100.64.0.0/10", chain: ["Tailscale"])),
            (record(handling: .core), policy(["节点选择", "DIRECT"], closedAt: Date(), failure: FlowFailure.strictDirect)),
            (record(handling: .core), FlowCoreInfo(closedAt: Date())),
            (record(handling: .core, proto: "udp", host: nil, endpoint: "192.168.1.1:53"),
             FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(), dns: FlowDNS.doh)),
            (record(handling: .rejected, reason: FlowReason.strict), .none),
        ]
        for (flow, info) in flows {
            let steps = chain(flow, info: info, ended: true).steps
            for (previous, next) in zip(steps, steps.dropFirst()) {
                XCTAssertNotEqual(previous.name, next.name, "\(steps.map(\.name))")
            }
            for step in steps {
                XCTAssertFalse(step.name.contains("→") || (step.via ?? "").contains("→"), step.name)
                XCTAssertFalse(step.name.contains("（") || (step.via ?? "").contains("（"), step.name)
            }
        }
    }

    // MARK: Destination and details

    func testDestinationForAnIPOnlyFlowAndDetails() {
        let flow = record(handling: .core, host: nil, endpoint: "1.1.1.1:443")
        let result = chain(flow, info: FlowCoreInfo(upload: 1_000, download: 2_000_000))
        XCTAssertEqual(result.destination, "1.1.1.1:443")
        XCTAssertFalse(result.destinationIsHostname)
        XCTAssertEqual(result.details.map(\.label), ["开始", "上传 / 下载", "远端地址", "进程 ID", "进程"])
        // The file name on one line, the path behind it for the tooltip and the context menu.
        let process = result.details.first { $0.label == "进程" }
        XCTAssertEqual(process?.value, "node")
        XCTAssertEqual(process?.help, "/Applications/Cursor.app/Contents/Resources/node")
        XCTAssertEqual(process?.path, "/Applications/Cursor.app/Contents/Resources/node")
    }

    func testSigningIdentifierThatDiffersFromTheAppAndTheProcessIsShownWithItsTooltip() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "com.vendor.helper-service", pid: 7,
                              executablePath: "/Applications/Cursor.app/Contents/Resources/node", appBundlePath: "/Applications/Cursor.app",
                              appBundleIdentifier: cursorID, remoteEndpoint: "1.1.1.1:443", handling: .core)
        let identifier = chain(flow).details.first { $0.label == "签名标识" }
        XCTAssertEqual(identifier?.value, "com.vendor.helper-service")
        XCTAssertEqual(identifier?.help, "com.vendor.helper-service")
    }

    func testProcessRowIsOmittedWhenItIsTheAppsOwnName() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "curl", pid: 9, executablePath: "/usr/bin/curl",
                              remoteEndpoint: "1.1.1.1:443", handling: .core)
        let result = chain(flow)
        XCTAssertEqual(app(flow).name, "curl")
        XCTAssertFalse(result.details.contains { $0.label == "进程" }, "the path's first step already says curl")
        XCTAssertFalse(result.details.contains { $0.label == "签名标识" })
        XCTAssertTrue(result.details.contains { $0.label == "进程 ID" })
    }

    func testSigningIdentifierThatRepeatsTheProcessFileNameIsOmitted() {
        // `node` signs as `node`: the 进程 row already says it.
        XCTAssertFalse(chain(record(handling: .core)).details.contains { $0.label == "签名标识" })
    }

    func testSigningIdentifierIsOmittedWhenItIsTheAppsOwnIdentifier() {
        let flow = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: cursorID, pid: 1,
                              executablePath: "/Applications/Cursor.app/Contents/MacOS/Cursor", appBundlePath: "/Applications/Cursor.app",
                              appBundleIdentifier: cursorID, remoteEndpoint: "1.1.1.1:443", handling: .core)
        XCTAssertFalse(chain(flow).details.contains { $0.label == "签名标识" })
    }

    func testDetailsOmitWhatIsUnknown() {
        let flow = FlowRecord(timestamp: Date(), proto: "udp", signingIdentifier: "x", handling: .rejected)
        let result = chain(flow)
        XCTAssertEqual(result.details.map(\.label), ["开始", "签名标识"])
        XCTAssertEqual(result.destination, "—")
    }

    func testFormatting() {
        XCTAssertEqual(DurationText.format(14), "14 秒")
        XCTAssertEqual(DurationText.format(134), "2 分 14 秒")
        XCTAssertEqual(DurationText.format(3_780), "1 小时 3 分")
        XCTAssertEqual(DurationText.format(-5), "0 秒")
        XCTAssertFalse(ByteText.format(0).isEmpty)
    }

    func testMeasuredTimeIsRelativeWithinTheHourThenTheTime() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let now = calendar.date(from: DateComponents(year: 2026, month: 10, day: 7, hour: 15))!
        XCTAssertEqual(MeasuredText.format(now.addingTimeInterval(-20), now: now, calendar: calendar), "刚刚")
        XCTAssertEqual(MeasuredText.format(now.addingTimeInterval(-180), now: now, calendar: calendar), "3 分钟前")
        XCTAssertEqual(MeasuredText.format(now.addingTimeInterval(-3 * 3600), now: now, calendar: calendar), "12:00:00")
    }

    func testKeywordCharacterRuleShowsOnlyAsValidationAfterInvalidInput() {
        XCTAssertNil(RulesDocument.Rule.validationMessage(kind: .keyword, value: "example", target: "DIRECT"))
        XCTAssertEqual(RulesDocument.Rule.validationMessage(kind: .keyword, value: "a b", target: "DIRECT"),
                       "关键字格式无效，只能使用字母、数字、点、短横线和下划线，最多 63 个字符")
    }

    func testStartShowsTheTimeOnlyForTodayAndNoYear() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let now = calendar.date(from: DateComponents(year: 2026, month: 10, day: 7, hour: 15))!
        let earlier = calendar.date(from: DateComponents(year: 2026, month: 10, day: 7, hour: 9, minute: 5, second: 7))!
        let yesterday = calendar.date(from: DateComponents(year: 2026, month: 10, day: 6, hour: 23, minute: 59, second: 1))!
        XCTAssertEqual(StartText.format(earlier, now: now, calendar: calendar), "09:05:07")
        let older = StartText.format(yesterday, now: now, calendar: calendar)
        XCTAssertTrue(older.contains("10月6日"), older)
        XCTAssertTrue(older.contains("23:59:01"), older)
        XCTAssertFalse(older.contains("2026"), older)
    }

    func testRuleTypeNamesAcceptBothSpellings() {
        XCTAssertEqual(RuleTypeNames.display("InUser"), "IN-USER")
        XCTAssertEqual(RuleTypeNames.display("IN-USER"), "IN-USER")
        XCTAssertEqual(RuleTypeNames.display("ProcessPathWildcard"), "PROCESS-PATH-WILDCARD")
        XCTAssertEqual(RuleTypeNames.display("SomethingNew"), "SOMETHINGNEW")
    }

    func testExtensionReasonsFromHardening() {
        XCTAssertEqual(lines(record(handling: .direct), FlowCoreInfo(reason: "local-name")), ["Cursor", "直连|本地网络"])
        XCTAssertEqual(lines(record(handling: .direct), FlowCoreInfo(reason: "captive-assistant")), ["Cursor", "直连|Wi-Fi 登录助手"])
        let missing = chain(record(handling: .rejected, reason: "missing-target"))
        XCTAssertEqual(lines(missing), ["Cursor", "目标已失效|应用策略"])
        XCTAssertEqual(missing.steps.last?.tone, .error)
        // Cut after a policy change: only a closing time and the reason arrived. Not a dial failure.
        let info = FlowCoreInfo(closedAt: Date(), reason: "policy-changed")
        XCTAssertFalse(info.isDialFailure)
        let cut = chain(record(handling: .core), info: info, ended: true)
        XCTAssertEqual(lines(cut), ["Cursor", "未知|规则", "应用策略已更改|已断开"])
        XCTAssertEqual(cut.steps.last?.tone, .blocked)
    }

    func testConnectOnlyUDPEndsInADimStepWithoutADiagnosis() {
        let flow = record(handling: .core, proto: "udp", host: nil, endpoint: "8.8.8.8:53")
        let info = FlowCoreInfo(upload: 0, download: 0, closedAt: Date())
        XCTAssertTrue(info.sentNothing(proto: "udp"))
        XCTAssertFalse(info.sentNothing(proto: "tcp"))
        XCTAssertFalse(info.dialFailed(proto: "udp"))
        XCTAssertTrue(info.dialFailed(proto: "tcp"))
        let result = chain(flow, info: info, ended: true)
        XCTAssertEqual(lines(result), ["Cursor", "应用没有发送数据"])
        XCTAssertEqual(result.steps.last?.tone, .dim)
        XCTAssertNil(ConnectionFailureDiagnosis.make(record: flow, info: info, outcome: FlowOutcome.make(record: flow, info: info)))
        // TCP with the same update keeps the failure steps; UDP with a classified failure too.
        XCTAssertEqual(chain(record(handling: .core), info: info, ended: true).steps.last?.tone, .error)
        let failed = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["HK"], closedAt: Date(), failure: FlowFailure.timeout)
        XCTAssertEqual(chain(flow, info: failed, ended: true).steps.last?.tone, .error)
        // Traffic without a rule is not "nothing sent".
        XCTAssertFalse(FlowCoreInfo(upload: 5, download: 0, closedAt: Date()).sentNothing(proto: "udp"))
    }

    private func diagnosis(_ flow: FlowRecord, info: FlowCoreInfo) -> ConnectionFailureDiagnosis? {
        let outcome = FlowOutcome.make(handling: flow.handling, reason: info.reason ?? flow.reason, chain: info.chain,
                                       dialFailed: info.isDialFailure, failure: info.failure, dns: info.dns)
        return ConnectionFailureDiagnosis.make(record: flow, info: info, outcome: outcome)
    }

    /// EM1: a flow closed for want of the core has a known cause; nothing was dialled, so no time.
    func testFailureDiagnosisOfAFlowClosedForWantOfTheCore() throws {
        func down(_ endpoint: String, _ info: FlowCoreInfo = .none) throws -> ConnectionFailureDiagnosis {
            try XCTUnwrap(diagnosis(record(handling: .failed, reason: FlowReason.coreUnavailable, endpoint: endpoint), info: info))
        }
        for info in [FlowCoreInfo.none, FlowCoreInfo(elapsedMs: 40)] {
            let fake = try down("198.18.0.5:443", info)
            XCTAssertEqual(fake.phase, "交给内核")
            XCTAssertEqual(fake.reason, "内核不可用，增强模式地址无法直连")
            XCTAssertTrue(fake.causeIsKnown)
            XCTAssertNil(fake.elapsedMs)
            XCTAssertNil(fake.guidance)
        }
        XCTAssertEqual(try down("100.64.0.9:443").reason, "内核不可用，Tailscale 地址无法直连")
        XCTAssertEqual(try down("[::ffff:198.18.0.5]:443").reason, "内核不可用，增强模式地址无法直连")
        XCTAssertEqual(try down("[::ffff:c612:5]:443").reason, "内核不可用，增强模式地址无法直连")
        XCTAssertEqual(try down("[::ffff:100.64.0.9]:443").reason, "内核不可用，Tailscale 地址无法直连")
        XCTAssertEqual(try down("93.184.216.34:443").reason, "内核不可用")

        let unknown = try XCTUnwrap(diagnosis(record(handling: .failed), info: .none))
        XCTAssertEqual(unknown.phase, "交给内核")
        XCTAssertEqual(unknown.reason, "内核无法处理此连接")
        XCTAssertFalse(unknown.causeIsKnown)
    }

    func testFailureDiagnosisUsesTheRecordedClassificationAndElapsedTime() throws {
        let flow = record(handling: .core)
        let timeout = try XCTUnwrap(diagnosis(flow, info: FlowCoreInfo(chain: ["DIRECT"], closedAt: Date(),
                                                                    failure: FlowFailure.timeout, elapsedMs: 5000)))
        XCTAssertEqual(timeout.phase, "建立连接")
        XCTAssertEqual(timeout.reason, "对方无响应")
        XCTAssertEqual(timeout.elapsedMs, 5000)
        XCTAssertNil(timeout.guidance, "no boilerplate: a step is named only when AppRoute has one to take")
        let dns = try XCTUnwrap(diagnosis(flow, info: FlowCoreInfo(closedAt: Date(), failure: FlowFailure.dns)))
        XCTAssertEqual(dns.phase, "名称解析")
        let auth = try XCTUnwrap(diagnosis(flow, info: FlowCoreInfo(closedAt: Date(), failure: FlowFailure.auth)))
        XCTAssertEqual(auth.phase, "节点握手")
        XCTAssertNil(auth.guidance)
        let udp = try XCTUnwrap(diagnosis(record(handling: .core, proto: "udp"),
                                        info: FlowCoreInfo(closedAt: Date(), failure: FlowFailure.udpUnsupported)))
        XCTAssertEqual(udp.phase, "出口能力检查")
        XCTAssertEqual(udp.reason, "节点不支持 UDP")
        XCTAssertNil(udp.guidance)
        let timed = try XCTUnwrap(diagnosis(record(handling: .core, proto: "udp"),
                                            info: FlowCoreInfo(closedAt: Date(), failure: FlowFailure.udpUnsupported, elapsedMs: 40)))
        XCTAssertNil(timed.elapsedMs, "nothing was dialled")
    }

    func testUnknownFailureRemainsUnknownAndPolicyBlocksOfferNoFailureDiagnosis() throws {
        let flow = record(handling: .core)
        for failure in [nil, "future-classification"] as [String?] {
            let unknown = try XCTUnwrap(diagnosis(flow, info: FlowCoreInfo(closedAt: Date(), failure: failure, elapsedMs: -1)))
            XCTAssertEqual(unknown.phase, "未记录")
            XCTAssertEqual(unknown.reason, "日志未记录具体失败原因")
            XCTAssertFalse(unknown.causeIsKnown)
            XCTAssertNil(unknown.elapsedMs)
            XCTAssertNil(unknown.guidance)
        }
        XCTAssertNil(diagnosis(flow, info: FlowCoreInfo(chain: ["REJECT"], closedAt: Date(), failure: FlowFailure.rejected)))
        XCTAssertNil(diagnosis(flow, info: FlowCoreInfo(chain: ["HK"], closedAt: Date(), failure: FlowFailure.quicBlocked)))
        XCTAssertNil(diagnosis(record(handling: .rejected, reason: FlowReason.strict), info: .none))
        let oldDNS = try XCTUnwrap(diagnosis(flow, info: FlowCoreInfo(closedAt: Date(), dns: FlowDNS.core)))
        XCTAssertEqual(oldDNS.phase, "名称解析")
        XCTAssertFalse(oldDNS.causeIsKnown)
    }

    func testAnUnknownSourceHasNoDiagnosisBecauseTheChainSaysIt() {
        XCTAssertNil(diagnosis(record(handling: .rejected, reason: FlowReason.unidentified), info: .none))
    }

    func testLinkLocalRefusalIsNotBlamedOnTheNodeInTheInspector() {
        for rule in ["DomainSuffix", nil] as [String?] {
            let info = FlowCoreInfo(rule: rule, chain: ["节点选择", "HK"], closedAt: Date(), reason: FlowReason.linkLocalViaProxy,
                                    failure: FlowFailure.refused)
            let last = chain(record(handling: .core), info: info, ended: true).steps.last
            XCTAssertEqual(last?.via, "失败")
            XCTAssertEqual(last?.help, "本地网络地址只能直连")
            XCTAssertEqual(last?.tone, .error)
        }
        // The same failure without the reason is still the node's.
        let plain = chain(record(handling: .core), info: FlowCoreInfo(rule: "DomainSuffix", chain: ["节点选择", "HK"], closedAt: Date(),
                                                                      failure: FlowFailure.refused), ended: true).steps.last
        XCTAssertEqual(plain?.via, "被拒绝")
        XCTAssertEqual(plain?.help, "节点拒绝")
    }

    func testFailureDiagnosisPrioritizesTheRecordedExtensionReason() throws {
        let fake = try XCTUnwrap(diagnosis(record(handling: .core), info: FlowCoreInfo(closedAt: Date(),
                                                                                  reason: FlowReason.fakeIPMissing,
                                                                                  failure: FlowFailure.dns)))
        XCTAssertEqual(fake.phase, "域名还原")
        XCTAssertTrue(fake.reason.contains("映射"))
        let linkLocal = try XCTUnwrap(diagnosis(record(handling: .core), info: FlowCoreInfo(chain: ["节点选择", "HK"], closedAt: Date(),
                                                                                       reason: FlowReason.linkLocalViaProxy,
                                                                                       failure: FlowFailure.refused)))
        XCTAssertEqual(linkLocal.phase, "路由检查")
        XCTAssertEqual(linkLocal.reason, "本地网络地址只能直连")
        XCTAssertNil(linkLocal.guidance)
        let missing = try XCTUnwrap(diagnosis(record(handling: .rejected, reason: FlowReason.missingTarget), info: .none))
        XCTAssertEqual(missing.phase, "策略目标检查")
        XCTAssertEqual(missing.guidance, "为此应用选择一个仍存在的节点或策略组")
    }
}
