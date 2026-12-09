import XCTest

private func policy(_ action: AppPolicy.Action, id: String = "com.alpha", strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
}

private final class Received: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []
    func add(_ item: String) { lock.withLock { items.append(item) } }
    var all: [String] { lock.withLock { items } }
}

/// UX8a (docs/specs/UX8-outbound-mode-and-home.md): the outbound mode replaces only the user rules area.
final class OutboundModeTests: XCTestCase {
    private let stored = "DOMAIN,stored.example,REJECT\nRULE-SET,geosite-cn,DIRECT\nMATCH,节点选择"
    private let policies = [policy(.direct, id: "com.alpha"), policy(.proxy(target: "香港"), id: "com.beta", strict: true), policy(.block, id: "com.gamma")]

    // MARK: Rules text

    func testRulesForEachMode() {
        XCTAssertEqual(OutboundMode.rule.rules(stored: stored), stored, "规则 passes the stored text through, byte for byte")
        XCTAssertEqual(OutboundMode.rule.rules(stored: "  odd \n\n"), "  odd \n\n")
        XCTAssertEqual(OutboundMode.global.rules(stored: stored), "# 出站模式（由 AppRoute 生成）\nMATCH,节点选择\n# 出站模式结束")
        XCTAssertEqual(OutboundMode.direct.rules(stored: stored), "# 出站模式（由 AppRoute 生成）\nMATCH,DIRECT\n# 出站模式结束")
        XCTAssertEqual(OutboundMode.global.rules(stored: ""), OutboundMode.global.rules(stored: stored), "the stored text plays no part")
    }

    func testMarkersMatchTheCore() throws {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/engine/config.go")
        let go = try String(contentsOf: source, encoding: .utf8)
        XCTAssertTrue(go.contains("ModeHeader = \"\(OutboundMode.blockHeader)\""))
        XCTAssertTrue(go.contains("ModeFooter = \"\(OutboundMode.blockFooter)\""))
        XCTAssertTrue(go.contains("case \"MATCH,\" + SelectGroup:"))
        XCTAssertEqual(CoreDefaults.selectGroup, "节点选择")
    }

    func testComposeKeepsTheStoredRulesInRuleMode() {
        XCTAssertEqual(RoutingRules.compose(policies: policies, userRules: stored),
                       RoutingRules.compose(policies: policies, userRules: stored, mode: .rule))
        XCTAssertTrue(RoutingRules.compose(policies: policies, userRules: stored).hasSuffix("\n" + stored))
        XCTAssertEqual(RoutingRules.compose(policies: [], userRules: stored), stored)
    }

    func testComposeInGlobalAndDirectKeepsEveryBlockAboveTheMode() {
        for mode in [OutboundMode.global, .direct] {
            let text = BuiltinDirect.composed(policies: policies, rules: stored, tailscale: true, mode: mode)
            let lines = text.components(separatedBy: "\n")
            // No stored line, no rule set, exactly one MATCH.
            XCTAssertFalse(text.contains("stored.example"), "\(mode)")
            XCTAssertFalse(text.contains("RULE-SET"), "\(mode)")
            XCTAssertEqual(lines.filter { $0.hasPrefix("MATCH") }.count, 1, "\(mode)")
            // Order: Tailscale, local network, app policies, captive, system, then the mode block, last.
            let order = [
                lines.firstIndex(of: TailscaleBuiltin.header), lines.firstIndex(of: BuiltinDirect.localNetworkHeader),
                lines.firstIndex(of: RoutingRules.policyHeader), lines.firstIndex(of: BuiltinDirect.captiveHeader),
                lines.firstIndex(of: BuiltinDirect.systemHeader), lines.firstIndex(of: OutboundMode.blockHeader),
            ]
            XCTAssertFalse(order.contains { $0 == nil }, "\(mode): a block is missing")
            XCTAssertEqual(order.compactMap { $0 }, order.compactMap { $0 }.sorted(), "\(mode): blocks out of order")
            XCTAssertEqual(lines.suffix(3), Array(mode.rules(stored: stored).components(separatedBy: "\n")), "\(mode): the mode block is last")
            // Every policy line is there.
            for line in policies.compactMap(RoutingRules.rule(for:)) { XCTAssertTrue(lines.contains(line), "\(mode): \(line)") }
            XCTAssertEqual(Array(lines.prefix(TailscaleBuiltin.block.count)), TailscaleBuiltin.block)
        }
        // Without policies the mode block follows the built-in blocks.
        let bare = BuiltinDirect.composed(policies: [], rules: stored, mode: .direct).components(separatedBy: "\n")
        XCTAssertEqual(bare.first, BuiltinDirect.localNetworkHeader)
        XCTAssertEqual(bare.last, OutboundMode.blockFooter)
        XCTAssertEqual(RoutingRules.compose(policies: [], userRules: stored, mode: .global), OutboundMode.global.rules(stored: stored))
    }

    func testTheModeNeverChangesAnAppPolicyLine() {
        let rule = RoutingRules.compose(policies: policies, userRules: stored).components(separatedBy: "\n")
        for mode in OutboundMode.allCases {
            let lines = RoutingRules.compose(policies: policies, userRules: stored, mode: mode).components(separatedBy: "\n")
            let footer = lines.firstIndex(of: RoutingRules.policyFooter)!
            XCTAssertEqual(Array(lines[...footer]), Array(rule[...rule.firstIndex(of: RoutingRules.policyFooter)!]), "\(mode)")
        }
    }

    // MARK: Provider configuration

    func testConfigurationKeyIsAbsentForRuleAndDecodesAsRule() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        XCTAssertEqual(configuration.outboundMode, .rule)
        XCTAssertNil(configuration.providerConfiguration[CoreConfigurationKey.outboundMode], "written only when not 规则")
        configuration.outboundMode = .global
        XCTAssertEqual(configuration.providerConfiguration[CoreConfigurationKey.outboundMode] as? String, "global")
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: configuration.providerConfiguration).outboundMode, .global)
        configuration.outboundMode = .direct
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: configuration.providerConfiguration).outboundMode, .direct)
        configuration.outboundMode = .rule
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: configuration.providerConfiguration).outboundMode, .rule)
        // An unknown value reads as 规则.
        var stored = configuration.providerConfiguration
        stored[CoreConfigurationKey.outboundMode] = "mystery"
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: stored).outboundMode, .rule)
        XCTAssertEqual(configuration.rules, ProxyConfiguration(providerConfiguration: configuration.providerConfiguration).rules,
                       "the stored rules are never rewritten by the mode")
    }

    func testTheExtensionStartsWithTheStoredMode() throws {
        var config: [String: Any] = [
            CoreConfigurationKey.shareLinks: "trojan://x@h:1#a", CoreConfigurationKey.rules: stored,
            CoreConfigurationKey.controllerSecret: "s", CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
        ]
        let rule = try CoreStartSettings(providerConfiguration: config)
        XCTAssertEqual(rule.outboundMode, .rule, "an absent key is 规则")
        XCTAssertEqual(rule.rules, RoutingRules.compose(policies: policies, userRules: stored))
        for mode in [OutboundMode.global, .direct] {
            config[CoreConfigurationKey.outboundMode] = mode.rawValue
            let settings = try CoreStartSettings(providerConfiguration: config)
            XCTAssertEqual(settings.outboundMode, mode)
            XCTAssertEqual(settings.rules, RoutingRules.compose(policies: policies, userRules: stored, mode: mode))
            XCTAssertFalse(settings.rules.contains("stored.example"))
        }
    }

    // MARK: Messages

    func testMessagesCarryTheModeAndOlderOnesDecodeAsRule() throws {
        let routing = try ProviderExchange.request(policies: [], rules: "r", mode: .global)
        guard case let .applyRouting(_, _, mode) = try JSONDecoder().decode(ProviderMessage.self, from: routing) else { return XCTFail("case") }
        XCTAssertEqual(mode, .global)
        let configuration = try ProviderExchange.configurationRequest(shareLinks: "l", rules: "r", profile: nil, policies: [], mode: .direct)
        guard case let .applyConfiguration(_, _, _, _, _, direct) = try JSONDecoder().decode(ProviderMessage.self, from: configuration)
        else { return XCTFail("case") }
        XCTAssertEqual(direct, .direct)

        let oldRouting = #"{"applyRouting":{"appPolicies":[],"rules":"x"}}"#
        guard case let .applyRouting(_, _, none) = try JSONDecoder().decode(ProviderMessage.self, from: Data(oldRouting.utf8))
        else { return XCTFail("case") }
        XCTAssertNil(none, "absent = 规则")
        let oldConfiguration = #"{"applyConfiguration":{"shareLinks":"l","rules":"r","profile":"","appPolicies":[]}}"#
        guard case let .applyConfiguration(_, _, _, _, _, noMode) = try JSONDecoder().decode(ProviderMessage.self, from: Data(oldConfiguration.utf8))
        else { return XCTFail("case") }
        XCTAssertNil(noMode)
        let oldRetry = #"{"retryCore":{"_0":{"shareLinks":"l","rules":"r","appPolicies":[]}}}"#
        guard case let .retryCore(request) = try JSONDecoder().decode(ProviderMessage.self, from: Data(oldRetry.utf8)) else { return XCTFail("case") }
        XCTAssertNil(request.mode)

        var stored = ProxyConfiguration(providerConfiguration: nil)
        stored.outboundMode = .global
        guard case let .retryCore(retry) = try JSONDecoder().decode(ProviderMessage.self, from: ProviderExchange.retryRequest(configuration: stored))
        else { return XCTFail("case") }
        XCTAssertEqual(retry.mode, .global)
    }

    func testRetryStartsFromTheRequestsMode() {
        let base: [String: Any] = [CoreConfigurationKey.outboundMode: "direct", CoreConfigurationKey.controllerSecret: "s"]
        func restart(_ mode: OutboundMode?) -> [String: Any] {
            CoreRetryRequest(shareLinks: "l", rules: "r", appPolicies: [], mode: mode).restartConfiguration(base: base, currentSecretURLs: nil)
        }
        XCTAssertEqual(restart(.global)[CoreConfigurationKey.outboundMode] as? String, "global")
        XCTAssertNil(restart(.rule)[CoreConfigurationKey.outboundMode], "like the app, written only when not 规则")
        XCTAssertNil(restart(nil)[CoreConfigurationKey.outboundMode], "a request from an older app is 规则")
        XCTAssertEqual(base[CoreConfigurationKey.outboundMode] as? String, "direct", "the base is not changed")
    }

    // MARK: The extension composes with the mode

    private func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }

    func testApplyRoutingComposesTheModeIntoTheReload() {
        let state = RoutingState(coreRunning: true)
        let received = Received()
        for mode in [OutboundMode?.none, .some(.rule), .some(.global), .some(.direct)] {
            let reply = ProviderMessageHandler.process(data(.applyRouting(appPolicies: policies, rules: stored, mode: mode)), state: state,
                                                       reload: { received.add($0); return [] })
            XCTAssertTrue(reply.ok)
        }
        XCTAssertEqual(received.all, [
            RoutingRules.compose(policies: policies, userRules: stored),
            RoutingRules.compose(policies: policies, userRules: stored),
            RoutingRules.compose(policies: policies, userRules: stored, mode: .global),
            RoutingRules.compose(policies: policies, userRules: stored, mode: .direct),
        ])
    }

    func testApplyConfigurationComposesTheModeIntoTheApply() {
        let state = RoutingState(coreRunning: true)
        let received = Received()
        let reply = ProviderMessageHandler.process(
            data(.applyConfiguration(shareLinks: "l", rules: stored, profile: "", appPolicies: policies, mode: .direct)), state: state,
            reload: { _ in XCTFail("one apply"); return [] },
            apply: { _, rules, _ in received.add(rules); return CoreApplyResult() })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(received.all, [RoutingRules.compose(policies: policies, userRules: stored, mode: .direct)])
    }

    func testRoutingDeliveredWhileTheCoreStartsKeepsItsModeUntilSwitchOn() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        // The core started in 规则; the owner picked 全局 during the start.
        let startedWith = CoreStartedWith(shareLinks: "l", rules: RoutingRules.compose(policies: policies, userRules: stored))
        _ = ProviderMessageHandler.process(data(.applyRouting(appPolicies: policies, rules: stored, mode: .global)), state: state,
                                           reload: { _ in XCTFail("no core call while starting"); return [] })
        XCTAssertEqual(state.snapshot.index.policies.count, policies.count, "enforcement is current at once")
        let received = Received()
        CoreSwitchOn.run(state: state, startedWith: startedWith,
                         reload: { received.add($0); return [] },
                         apply: { _, _, _ in XCTFail("same links"); return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertEqual(received.all, [RoutingRules.compose(policies: policies, userRules: stored, mode: .global)])
        XCTAssertTrue(state.snapshot.coreRunning)

        // A retry request that carries the mode while the core starts is kept the same way, and one equal to the start's changes nothing.
        let second = RoutingState(coreRunning: false)
        second.setCoreStarting(true)
        _ = ProviderMessageHandler.process(
            data(.retryCore(CoreRetryRequest(shareLinks: "l", rules: stored, appPolicies: policies, mode: .direct))), state: second,
            reload: { _ in [] }, retryCore: { _ in XCTFail("no second start") })
        let again = Received()
        CoreSwitchOn.run(state: second, startedWith: CoreStartedWith(shareLinks: "l", rules: RoutingRules.compose(policies: policies, userRules: stored, mode: .direct)),
                         reload: { again.add($0); return [] }, apply: { _, _, _ in XCTFail("same links"); return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertEqual(again.all, [], "the core already runs the retry's mode")
    }

    // MARK: Events and the decision chain

    func testTheCoresModeFieldTravelsFromEventToInfo() throws {
        let json = #"{"token":1,"port":100,"at":1700000000000,"rule":"Match","rulePayload":"","chain":["节点选择","HK"],"mode":"global"}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
        XCTAssertEqual(event.mode, "global")
        let update = event.flowUpdate(flowID: UUID())
        XCTAssertEqual(update.mode, "global")
        XCTAssertEqual(FlowCoreInfo(update: update, live: nil).mode, .global)
        // The closing update has no rule of its own in this merge; the mode stays with the rule it was stamped on.
        var closing = update
        closing.rule = nil
        closing.rulePayload = nil
        closing.mode = nil
        closing.closedAt = Date()
        let merged = update.merged(with: closing)
        XCTAssertEqual(merged.mode, "global")
        // A later decision without a mode (a policy rule on another association) replaces it with its rule.
        var policyHit = update
        policyHit.rule = "InUser"
        policyHit.mode = nil
        XCTAssertNil(update.merged(with: policyHit).mode)
        // Old lines and other events carry none; an unknown value is no mode.
        let plain = try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":1,"port":100,"at":1,"rule":"Match"}"#.utf8))
        XCTAssertNil(plain.mode)
        var odd = update
        odd.mode = "mystery"
        XCTAssertNil(FlowCoreInfo(update: odd, live: nil).mode)
    }

    private let cursorID = "com.todesktop.230313mzl4w4u92"

    private func flow() -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: "tcp", signingIdentifier: "node", pid: 4182,
                   executablePath: "/Applications/Cursor.app/Contents/Resources/node", appBundlePath: "/Applications/Cursor.app",
                   appBundleIdentifier: cursorID, remoteHostname: "api.example.com", remoteEndpoint: "93.184.216.34:443", handling: .core)
    }

    private func rows(_ info: FlowCoreInfo, ended: Bool = false) -> [String] {
        let record = flow()
        let chain = DecisionChain.make(record: record, app: AppIdentity(record: record, home: "/Users/x"), info: info, activeSeconds: nil, ended: ended)
        return chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }
    }

    func testDecisionChainForTheModes() {
        let global = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["节点选择", "香港 Reality"], mode: .global)
        XCTAssertEqual(rows(global), ["Cursor", "全局|出站模式", "节点选择|策略组", "香港 Reality|节点"])
        let direct = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"], mode: .direct)
        XCTAssertEqual(rows(direct), ["Cursor", "直连|出站模式"], "one row: the mode is also the exit")
        let record = flow()
        let steps = DecisionChain.make(record: record, app: AppIdentity(record: record, home: "/Users/x"), info: direct, activeSeconds: nil, ended: false).steps
        XCTAssertEqual(steps.last?.tone, .final)
        // 全局 with 节点选择 set to DIRECT by hand.
        XCTAssertEqual(rows(FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["节点选择", "DIRECT"], mode: .global)),
                       ["Cursor", "全局|出站模式", "节点选择|策略组", "直连|出口"])
        // Without the stamp the same rule is the stored rules' other traffic.
        XCTAssertEqual(rows(FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"])), ["Cursor", "其他流量|规则", "直连|出口"])
    }

    func testAPolicyOrBuiltinHitNeverShowsTheMode() {
        // An app policy decided it (the core stamps nothing): the policy row, whatever the switch says now.
        let policyHit = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "香港 Reality"])
        XCTAssertEqual(rows(policyHit), ["Cursor", "节点选择|应用策略", "香港 Reality|节点"])
        // Even if a mode were attached to a non-MATCH rule, the rule's own reason is shown.
        let stray = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["DIRECT"], mode: .direct)
        XCTAssertEqual(rows(stray), ["Cursor", "直连|应用策略"])
        let local = FlowCoreInfo(rule: "AND", rulePayload: "((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))", chain: ["DIRECT"], mode: .direct)
        XCTAssertEqual(rows(local).dropFirst().first, "本地网络|内置规则")
    }

    func testAFailedFlowInDirectModeKeepsTheFailureWord() {
        let info = FlowCoreInfo(rule: "Match", rulePayload: "", chain: ["DIRECT"], closedAt: Date(), failure: FlowFailure.timeout, mode: .direct)
        let record = flow()
        let steps = DecisionChain.make(record: record, app: AppIdentity(record: record, home: "/Users/x"), info: info, activeSeconds: nil, ended: true).steps
        XCTAssertEqual(steps.map(\.name), ["Cursor", "直连"])
        XCTAssertEqual(steps.last?.tone, .error)
        XCTAssertNotEqual(steps.last?.via, "出站模式", "the failure is the row's point")
    }

    // MARK: Problems

    func testRuleSetErrorsAreOnlyRaisedInRuleMode() {
        var input = ProblemInputs(now: Date(timeIntervalSince1970: 1_800_000_000))
        input.proxyRunning = true
        input.ruleSetErrors = ["geosite-cn": "download", "geoip-cn": "parse"]
        XCTAssertEqual(Problems.compute(input).map(\.text), ["2 个规则集无法更新"])
        for mode in [OutboundMode.global, .direct] {
            input.outboundMode = mode
            XCTAssertEqual(Problems.compute(input).map(\.text), [], "\(mode)")
        }
        // Everything else is unchanged by the mode.
        input.outboundMode = .global
        input.policyError = "无法保存"
        XCTAssertEqual(Problems.compute(input).map(\.text), ["无法保存"])
    }

    func testModeTitles() {
        XCTAssertEqual(OutboundMode.allCases.map(\.title), ["规则", "全局", "直连"])
        XCTAssertEqual(AppChoice.followRules.label, "跟随默认")
    }
}
