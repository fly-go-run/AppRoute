import XCTest

final class FlowOutcomeTests: XCTestCase {
    func testUnknownExitDoesNotNameANodeAsTheFailingParty() {
        XCTAssertEqual(FlowOutcome.failureReason(FlowFailure.timeout), "连接超时")
        XCTAssertEqual(FlowOutcome.failureReason(FlowFailure.refused, chain: []), "连接被拒绝")
        XCTAssertEqual(FlowOutcome.failureReason(FlowFailure.timeout, chain: ["DIRECT"]), "对方无响应")
        XCTAssertEqual(FlowOutcome.failureReason(FlowFailure.timeout, chain: ["AI", "HK"]), "节点无响应")
    }
    private func outcome(_ handling: FlowHandling?, _ reason: String? = nil, chain: [String]? = nil,
                         dialFailed: Bool = false, failure: String? = nil) -> FlowOutcome {
        FlowOutcome.make(handling: handling, reason: reason, chain: chain, dialFailed: dialFailed, failure: failure)
    }

    /// EM1: a fake IP closed while the core was unavailable says why in the tooltip; other failures are unchanged.
    func testFailedForWantOfTheCoreNamesTheCore() {
        let down = outcome(.failed, FlowReason.coreUnavailable)
        XCTAssertEqual(down.text, FlowOutcome.failedText)
        XCTAssertEqual(down.text, "失败")
        XCTAssertEqual(down.detail, "内核不可用")
        XCTAssertEqual(down.group, .blocked)
        XCTAssertEqual(down.emphasis, .error)

        XCTAssertEqual(outcome(.failed, FlowReason.strict),
                       FlowOutcome(text: "已拦截", group: .blocked, emphasis: .secondary, detail: "严格模式"))
        XCTAssertEqual(outcome(.failed, nil), FlowOutcome(text: "失败", group: .blocked, emphasis: .error))
    }

    func testDirectFlows() {
        XCTAssertEqual(outcome(nil).text, "直连", "stage 0 logs carry no handling: everything was direct")
        XCTAssertEqual(outcome(.direct).text, "直连")
        XCTAssertEqual(outcome(.direct, FlowReason.paused).text, "直连", "the cell is one word; why is the tooltip")
        XCTAssertEqual(outcome(.direct, FlowReason.paused).detail, "已暂停")
        XCTAssertEqual(outcome(.direct, FlowReason.coreUnavailable).detail, "内核不可用")
        for reason in [nil, FlowReason.paused, FlowReason.coreUnavailable] {
            XCTAssertEqual(outcome(.direct, reason).group, .direct)
            XCTAssertEqual(outcome(.direct, reason).emphasis, .normal)
        }
    }

    func testCoreFlowResultIsTheFinalNode() {
        let result = outcome(.core, chain: ["AI · 可回退", "AI", "美国 洛杉矶"])
        XCTAssertEqual(result.text, "美国 洛杉矶")
        XCTAssertEqual(result.group, .proxy)
        XCTAssertEqual(result.node, "美国 洛杉矶")
        XCTAssertEqual(outcome(.core, chain: ["节点选择", "香港 Reality"]).text, "香港 Reality")
    }

    func testCoreFlowWithoutAnUpdateIsJustProxied() {
        XCTAssertEqual(outcome(.core, chain: nil).text, "代理")
        XCTAssertEqual(outcome(.core, chain: []).text, "代理")
        XCTAssertEqual(outcome(.core, chain: nil).group, .proxy)
    }

    func testFallbackGroupThatEndedDirectNamesTheUnavailableTarget() {
        let result = outcome(.core, chain: ["AI · 可回退", "DIRECT"])
        XCTAssertEqual(result.text, "直连")
        XCTAssertEqual(result.detail, "AI 不可用", "the cell says 直连, the tooltip says why")
        XCTAssertEqual(result.group, .direct)
        XCTAssertEqual(outcome(.core, chain: ["DIRECT"]).text, "直连", "a rule that says DIRECT is plain 直连")
    }

    func testRuleRejectIsASecondaryBlock() {
        let result = outcome(.core, chain: ["REJECT"])
        XCTAssertEqual(result.text, "已拦截")
        XCTAssertEqual(result.detail, "规则")
        XCTAssertEqual(result.emphasis, .secondary)
        XCTAssertEqual(result.group, .blocked)
    }

    func testBlocksAndErrors() {
        let blocked = outcome(.rejected, FlowReason.blocked)
        XCTAssertEqual(blocked.text, "已拦截")
        XCTAssertEqual(blocked.detail, "应用设为拦截")
        XCTAssertEqual(blocked.emphasis, .secondary, "the owner's own choice is not red")

        let legacy = outcome(.rejected)
        XCTAssertEqual(legacy.text, "QUIC 已拦截", "only logs from before the core's QUIC handling reject without a reason")
        XCTAssertEqual(legacy.emphasis, .secondary)

        // Strict mode is by design: secondary.
        for strict in [outcome(.rejected, FlowReason.strict), outcome(.failed, FlowReason.strict)] {
            XCTAssertEqual(strict.text, "已拦截")
            XCTAssertEqual(strict.detail, "严格模式")
            XCTAssertEqual(strict.emphasis, .secondary)
            XCTAssertEqual(strict.group, .blocked)
        }
        // Only what needs the owner is `.error` (drawn grey like the rest).
        XCTAssertEqual(outcome(.rejected, FlowReason.unidentified).text, "已拦截")
        XCTAssertEqual(outcome(.rejected, FlowReason.unidentified).detail, "来源未知")
        XCTAssertEqual(outcome(.failed).text, "失败")
        XCTAssertEqual(outcome(.core, dialFailed: true).text, "失败", "the core could not dial")
        for result in [outcome(.rejected, FlowReason.unidentified), outcome(.failed), outcome(.core, dialFailed: true)] {
            XCTAssertEqual(result.emphasis, .error)
            XCTAssertEqual(result.group, .blocked)
        }
    }

    func testEveryBlockedTextUsesTheOneVocabulary() {
        let blocks = [outcome(.rejected, FlowReason.blocked), outcome(.rejected, FlowReason.strict), outcome(.core, chain: ["REJECT"]),
                      outcome(.rejected, FlowReason.missingTarget), outcome(.rejected, FlowReason.unidentified),
                      outcome(.core, chain: ["节点选择", "DIRECT"], dialFailed: true, failure: FlowFailure.strictDirect)]
        for block in blocks {
            XCTAssertEqual(block.text, "已拦截", "one word; the reason is the tooltip")
            XCTAssertEqual(block.group, .blocked)
        }
        XCTAssertEqual(blocks.map(\.detail), ["应用设为拦截", "严格模式", "规则", "目标已失效", "来源未知", "严格模式下 节点选择 当前是直连"])
        XCTAssertEqual(blocks.map(\.emphasis), [.secondary, .secondary, .secondary, .error, .error, .secondary])
    }

    func testBlockedAndFailedFlowsNeverCarriedAnything() {
        let refused = [outcome(.rejected, FlowReason.blocked), outcome(.rejected, FlowReason.strict), outcome(.core, chain: ["REJECT"]),
                       outcome(.failed), outcome(.core, dialFailed: true), outcome(.core, failure: FlowFailure.quicBlocked)]
        for result in refused { XCTAssertTrue(result.neverCarried, result.text) }
        for result in [outcome(.direct), outcome(.core, chain: ["AI", "HK"]), outcome(.core, "policy-changed", chain: ["AI", "HK"])] {
            XCTAssertFalse(result.neverCarried, result.text)
        }
    }

    func testDialFailureTextPerKind() {
        let expected: [(String?, String)] = [
            (FlowFailure.timeout, "节点无响应"), (FlowFailure.refused, "节点拒绝"),
            (FlowFailure.offline, "本机无网络"), (FlowFailure.auth, "节点认证失败"),
            (FlowFailure.dns, "DNS 失败"), ("unknown", ""), (nil, ""),
        ]
        for (kind, reason) in expected {
            let result = outcome(.core, chain: ["AI", "HK"], dialFailed: true, failure: kind)
            XCTAssertEqual(result.text, "失败", "one word in the cell")
            XCTAssertEqual(result.detail, reason.isEmpty ? nil : reason, "kind \(kind ?? "nil"): the reason is the tooltip")
            XCTAssertEqual(FlowOutcome.failureDetail(kind, chain: ["AI", "HK"]), reason.isEmpty ? "连接失败" : reason, "the inspector's step is the reason alone")
            XCTAssertEqual(result.emphasis, .error)
            XCTAssertEqual(result.group, .blocked)
        }
    }

    func testStrictDirectIsOneShortBlockedOutcomeWithTheGroupInTheDetail() {
        let direct = outcome(.core, chain: ["节点选择", "DIRECT"], dialFailed: true, failure: FlowFailure.strictDirect)
        XCTAssertEqual(direct.text, "已拦截", "one word, like the other strict blocks")
        XCTAssertEqual(direct.detail, "严格模式下 节点选择 当前是直连", "the tooltip names the group")
        XCTAssertEqual(FlowOutcome.failureDetail(FlowFailure.strictDirect, chain: ["节点选择", "DIRECT"]),
                       "严格模式下 节点选择 当前是直连", "the inspector says the same")
        XCTAssertEqual(direct.emphasis, .secondary)
        XCTAssertEqual(direct.group, .blocked, "sorted and filtered with the other blocked outcomes")
        XCTAssertTrue(ConnectionFilter.blocked.includes(direct.group))
        XCTAssertFalse(ConnectionFilter.proxy.includes(direct.group))
        // The text does not depend on the chain; the detail names the group before DIRECT (a hidden fallback group is
        // folded into the name it wraps).
        XCTAssertEqual(outcome(.core, chain: nil, dialFailed: true, failure: FlowFailure.strictDirect).text, direct.text)
        let detail = { (chain: [String]?) in FlowOutcome.failureDetail(FlowFailure.strictDirect, chain: chain) }
        XCTAssertEqual(detail(["AI · 可回退", "节点选择", "DIRECT"]), "严格模式下 节点选择 当前是直连")
        XCTAssertEqual(detail(["AI · 可回退", "DIRECT"]), "严格模式下 AI 当前是直连")
        XCTAssertEqual(detail(["DIRECT"]), "严格模式下策略是直连", "a rule that points at DIRECT has no group to name")
        XCTAssertEqual(detail(nil), "严格模式下策略是直连")
        XCTAssertEqual(FlowOutcome.failureDetail(FlowFailure.timeout, chain: ["AI", "HK"]), "节点无响应")
    }

    /// The 应用 page's recent list and the 连接 table read a flow through the same function.
    func testOutcomeOfARecordWithItsUpdate() {
        let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "x", remoteHostname: "a.test",
                                remoteEndpoint: "1.2.3.4:443", handling: .core)
        let strict = FlowUpdate(flowID: record.id, timestamp: Date(), rule: "InUser", rulePayload: "x", chain: ["节点选择", "DIRECT"],
                                closedAt: Date(), failure: FlowFailure.strictDirect, elapsedMs: 0)
        XCTAssertEqual(FlowOutcome.make(record: record, update: strict).text, "已拦截")
        let timeout = FlowUpdate(flowID: record.id, timestamp: Date(), rule: "InUser", rulePayload: "x", chain: ["AI", "HK"],
                                 closedAt: Date(), failure: FlowFailure.timeout, elapsedMs: 5000)
        XCTAssertEqual(FlowOutcome.make(record: record, update: timeout).detail, "节点无响应")
        let ok = FlowUpdate(flowID: record.id, timestamp: Date(), rule: "InUser", rulePayload: "x", chain: ["AI", "HK"])
        XCTAssertEqual(FlowOutcome.make(record: record, update: ok).text, "HK")
        XCTAssertEqual(FlowOutcome.make(record: record, update: nil).text, "代理", "no update yet")
    }

    /// An app that connects a UDP socket and closes it without sending: the core reports only a closing time.
    func testConnectOnlyUDPIsNotAFailure() {
        let closed = FlowCoreInfo(upload: 0, download: 0, closedAt: Date())
        let udp = FlowRecord(timestamp: Date(), proto: "udp", signingIdentifier: "x", remoteHostname: nil,
                             remoteEndpoint: "8.8.8.8:53", handling: .core)
        var tcp = udp
        tcp.proto = "tcp"
        let quiet = FlowOutcome.make(record: udp, info: closed)
        XCTAssertEqual(quiet.text, "未发送数据")
        XCTAssertEqual(quiet.emphasis, .secondary)
        XCTAssertEqual(quiet.group, .blocked, "under 未连接")
        XCTAssertTrue(quiet.neverCarried)
        // The same update on TCP is still the old fallback: a failure.
        XCTAssertEqual(FlowOutcome.make(record: tcp, info: closed).text, "失败")
        // A classified failure stays a failure on UDP.
        let timeout = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["HK"], closedAt: Date(), failure: FlowFailure.timeout)
        XCTAssertEqual(FlowOutcome.make(record: udp, info: timeout).text, "失败")
        // A UDP flow that carried bytes without a rule is not 未发送数据.
        let carried = FlowCoreInfo(upload: 10, download: 20, closedAt: Date())
        XCTAssertNotEqual(FlowOutcome.make(record: udp, info: carried).text, "未发送数据")
        // Still open: nothing is claimed yet.
        XCTAssertNotEqual(FlowOutcome.make(record: udp, info: FlowCoreInfo()).text, "未发送数据")
        // The 应用 page reads it through the same builder from the raw update.
        let update = FlowUpdate(flowID: udp.id, timestamp: Date(), uploadBytes: 0, downloadBytes: 0, closedAt: Date())
        XCTAssertEqual(FlowOutcome.make(record: udp, update: update).text, "未发送数据")
    }

    func testFilterMembership() {
        let proxied = outcome(.core, chain: ["节点选择", "香港 Reality"])
        let direct = outcome(.direct)
        let blocked = [outcome(.rejected, FlowReason.blocked), outcome(.rejected), outcome(.failed),
                       outcome(.rejected, FlowReason.strict), outcome(.core, chain: ["REJECT"])]

        XCTAssertTrue(ConnectionFilter.all.includes(proxied.group) && ConnectionFilter.all.includes(direct.group))
        XCTAssertTrue(ConnectionFilter.proxy.includes(proxied.group))
        XCTAssertFalse(ConnectionFilter.proxy.includes(direct.group))
        XCTAssertTrue(ConnectionFilter.direct.includes(direct.group))
        XCTAssertFalse(ConnectionFilter.direct.includes(proxied.group))
        for item in blocked {
            XCTAssertTrue(ConnectionFilter.blocked.includes(item.group), item.text)
            XCTAssertFalse(ConnectionFilter.proxy.includes(item.group))
            XCTAssertFalse(ConnectionFilter.direct.includes(item.group))
        }
        XCTAssertEqual(ConnectionFilter.allCases.map(\.label), ["全部", "代理", "直连", "未连接"])
    }

    // MARK: Chain reading

    func testChainItemsFoldTheHiddenFallbackGroupIntoItsTarget() {
        XCTAssertEqual(ChainReading(chain: ["AI · 可回退", "AI", "美国 洛杉矶"])?.items,
                       ["AI", "美国 洛杉矶"], "the hidden fallback group is no news until it is used")
        XCTAssertEqual(ChainReading(chain: ["AI", "美国 洛杉矶"])?.items, ["AI", "美国 洛杉矶"], "strict: no fallback")
        XCTAssertEqual(ChainReading(chain: ["香港 Reality · 可回退", "香港 Reality"])?.items, ["香港 Reality"])
    }

    func testChainItemsAfterAFallbackToDirect() {
        let reading = ChainReading(chain: ["AI · 可回退", "DIRECT"])
        XCTAssertEqual(reading?.items, ["AI", "已回落直连"])
        XCTAssertEqual(reading?.fellBackToDirect, true)
        XCTAssertEqual(ChainReading(chain: ["DIRECT"])?.items, ["直连"])
        XCTAssertEqual(ChainReading(chain: ["REJECT"])?.items, ["拦截"])
        XCTAssertNil(ChainReading(chain: []))
    }

    func testExtensionReasonsFromHardening() {
        XCTAssertEqual(outcome(.direct, "local-name").text, "直连")
        XCTAssertEqual(outcome(.direct, "local-name").detail, "本地网络")
        XCTAssertEqual(outcome(.direct, "captive-assistant").detail, "Wi-Fi 登录")
        XCTAssertEqual(outcome(.direct, "local-name").group, .direct)
        XCTAssertEqual(outcome(.direct, "local-network").text, "直连")
        XCTAssertEqual(outcome(.direct, "local-network").detail, "本地网络")
        // DNS9: a 跟随默认 app's query to the system's own resolver.
        XCTAssertEqual(outcome(.direct, "system-dns").text, "系统 DNS")
        XCTAssertEqual(outcome(.direct, "system-dns").group, .direct)
        XCTAssertEqual(outcome(.direct, "system-dns").detail, "由系统处理")
        // BP1: a TCP flow the rules send DIRECT, carried by the system.
        XCTAssertEqual(outcome(.direct, "rule-direct").text, "直连")
        XCTAssertEqual(outcome(.direct, "rule-direct").group, .direct)
        XCTAssertEqual(outcome(.direct, "rule-direct").detail, "规则直连，由系统处理")
        let missing = outcome(.rejected, "missing-target")
        XCTAssertEqual(missing.text, "已拦截")
        XCTAssertEqual(missing.detail, "目标已失效")
        XCTAssertEqual(missing.emphasis, .error)
        XCTAssertEqual(missing.group, .blocked)
        XCTAssertEqual(outcome(.failed, "missing-target").detail, "目标已失效")
        // A flow cut after a policy change keeps its group but is not an error.
        let cut = outcome(.core, "policy-changed", chain: ["AI", "美国 洛杉矶"])
        XCTAssertEqual(cut.text, "已断开")
        XCTAssertEqual(cut.detail, "应用策略已更改")
        XCTAssertEqual(cut.emphasis, .secondary)
        XCTAssertEqual(cut.group, .proxy)
    }
}

/// U1: how UDP outcomes read on the 连接 page.
final class UDPOutcomeTests: XCTestCase {
    func testQUICBlockedIsASecondaryChoiceNotAnError() {
        let outcome = FlowOutcome.make(handling: .core, reason: nil, chain: ["HK"], dialFailed: false, failure: FlowFailure.quicBlocked)
        XCTAssertEqual(outcome.text, "QUIC 已拦截", "short in the cell")
        XCTAssertEqual(outcome.detail, "浏览器会改用 TCP", "the tooltip says what happens next")
        XCTAssertEqual(outcome.emphasis, .secondary)
        XCTAssertEqual(outcome.group, .proxy)
        // A fallback to TCP is not a block: 已拦截 does not list it, 全部 and 代理 do.
        XCTAssertFalse(ConnectionFilter.blocked.includes(outcome.group))
        XCTAssertTrue(ConnectionFilter.all.includes(outcome.group))
        XCTAssertTrue(ConnectionFilter.proxy.includes(outcome.group))
    }

    func testQUICBlockedIsNotADialFailure() {
        var info = FlowCoreInfo(rule: "InUser", rulePayload: "com.x", chain: ["HK"], closedAt: Date(), failure: FlowFailure.quicBlocked)
        XCTAssertFalse(info.isDialFailure)
        info.failure = FlowFailure.udpUnsupported
        XCTAssertTrue(info.isDialFailure)
    }

    func testNodeWithoutUDPIsAFailureThatNamesTheCause() {
        let outcome = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "TCP only"], dialFailed: true,
                                       failure: FlowFailure.udpUnsupported)
        XCTAssertEqual(outcome.text, "失败")
        XCTAssertEqual(outcome.detail, "TCP only 不支持 UDP", "names the node that cannot carry it")
        XCTAssertEqual(outcome.emphasis, .error)
        let unnamed = FlowOutcome.make(handling: .core, reason: nil, chain: nil, dialFailed: true, failure: FlowFailure.udpUnsupported)
        XCTAssertEqual(unnamed.detail, "节点不支持 UDP", "without a recorded exit the text stays generic")
    }

    func testTheInspectorExplainsAQUICBlockAfterTheUsualSteps() {
        let record = FlowRecord(timestamp: Date(), proto: "udp", signingIdentifier: "com.google.Chrome", pid: 1,
                                executablePath: "/Applications/Chrome.app/Contents/MacOS/Chrome", appBundleIdentifier: "com.google.Chrome",
                                remoteEndpoint: "142.250.1.1:443", handling: .core)
        let info = FlowCoreInfo(rule: "InUser", rulePayload: "com.google.Chrome", chain: ["节点选择", "HK"], closedAt: Date(),
                                failure: FlowFailure.quicBlocked)
        let chain = DecisionChain.make(record: record, app: AppIdentity(record: record), info: info, activeSeconds: nil, ended: true)
        XCTAssertEqual(chain.steps.last?.name, "已拦截")
        XCTAssertEqual(chain.steps.last?.help, "浏览器会改用 TCP")
        XCTAssertEqual(chain.steps.last?.via, "QUIC")
        XCTAssertEqual(chain.steps.last?.tone, .blocked)
        XCTAssertTrue(chain.steps.contains { $0.via == "策略组" || $0.via == "节点" }, "the rule and the exit stay visible")
    }

    /// UX6 point 9: a chained flow's 结果 stays the landing node; the entry is in the tooltip only.
    func testAChainedFlowKeepsTheLandingNodeAndNamesTheEntryInTheTooltip() {
        let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "x", remoteHostname: "a.test",
                                remoteEndpoint: "1.2.3.4:443", handling: .core)
        let chained = FlowCoreInfo(rule: "InUser", rulePayload: "x", chain: ["家宽 VLESS · 可回退", "家宽 VLESS"], entry: ["香港 Reality"])
        let result = FlowOutcome.make(record: record, info: chained)
        XCTAssertEqual(result.text, "家宽 VLESS")
        XCTAssertEqual(result.detail, "入口 香港 Reality")
        XCTAssertEqual(result.group, .proxy)
        // An entry group: the node it really used.
        let group = FlowCoreInfo(rule: "InUser", rulePayload: "x", chain: ["美国 家宽"], entry: ["美国 家宽 · 入口", "日本 Reality"])
        XCTAssertEqual(FlowOutcome.make(record: record, info: group).detail, "入口 日本 Reality")
        // A failure keeps its reason and gains the entry on its own line.
        let failed = FlowCoreInfo(rule: "InUser", rulePayload: "x", chain: ["家宽 VLESS"], closedAt: Date(),
                                  failure: FlowFailure.timeout, entry: ["香港 Reality"])
        XCTAssertEqual(FlowOutcome.make(record: record, info: failed).detail, "节点无响应\n入口 香港 Reality")
        // A REJECT entry is not a route.
        let rejected = FlowCoreInfo(rule: "InUser", rulePayload: "x", chain: ["备用 家宽"], closedAt: Date(),
                                    failure: FlowFailure.refused, entry: ["备用 家宽 · 入口", "REJECT"])
        XCTAssertEqual(FlowOutcome.make(record: record, info: rejected).detail, "节点拒绝")
        // Without an entry nothing is added.
        XCTAssertNil(FlowOutcome.make(record: record, info: FlowCoreInfo(rule: "InUser", rulePayload: "x", chain: ["AI", "HK"])).detail)
    }

    func testFallbackHopsAreFlaggedOnlyWhenTheTargetDidNotServe() {
        XCTAssertEqual(ChainReading(chain: ["AI · 可回退", "AI", "美国"])?.hops,
                       [.init(name: "AI", isFallback: false), .init(name: "美国", isFallback: false)])
        XCTAssertEqual(ChainReading(chain: ["AI · 可回退", "自动选择", "香港"])?.hops,
                       [.init(name: "AI", isFallback: false), .init(name: "自动选择", isFallback: true), .init(name: "香港", isFallback: false)])
        XCTAssertEqual(ChainReading(chain: ["AI · 可回退", "DIRECT"])?.hops,
                       [.init(name: "AI", isFallback: false), .init(name: "DIRECT", isFallback: true)])
        XCTAssertEqual(ChainReading(chain: ["节点选择", "香港"])?.hops, [.init(name: "节点选择", isFallback: false), .init(name: "香港", isFallback: false)])
        XCTAssertEqual(ChainReading(chain: ["香港 · 可回退", "香港"])?.hops, [.init(name: "香港", isFallback: false)])
    }

    func testAFailureFollowsTheLineThatKnowsTheRuleWhenUpdatesMerge() {
        let flow = UUID(), t = Date()
        let failed = FlowUpdate(flowID: flow, timestamp: t, rule: "InUser", rulePayload: "com.x", chain: ["NoUDP"], uploadBytes: nil,
                                downloadBytes: nil, closedAt: nil, failure: FlowFailure.udpUnsupported)
        let worked = FlowUpdate(flowID: flow, timestamp: t, rule: "Match", rulePayload: "", chain: ["DIRECT"], uploadBytes: nil,
                                downloadBytes: nil, closedAt: nil)
        XCTAssertNil(failed.merged(with: worked).failure, "a later association that worked clears the earlier failure")
        XCTAssertEqual(worked.merged(with: failed).failure, FlowFailure.udpUnsupported)
        let final = FlowUpdate(flowID: flow, timestamp: t, rule: nil, rulePayload: nil, chain: nil, uploadBytes: 5, downloadBytes: 6,
                               closedAt: t)
        XCTAssertEqual(failed.merged(with: final).failure, FlowFailure.udpUnsupported, "a line with nothing to say about it keeps it")
    }
}
