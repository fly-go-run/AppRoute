import XCTest

final class RoutingRulesTests: XCTestCase {
    private func policy(_ match: AppPolicy.Match, _ action: AppPolicy.Action, name: String = "App", strict: Bool = false) -> AppPolicy {
        AppPolicy(match: match, displayName: name, action: action, strict: strict)
    }

    func testBundlePolicyUsesInUser() {
        let p = policy(.bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"), .proxy(target: "节点选择"), strict: true)
        XCTAssertEqual(RoutingRules.rule(for: p), "IN-USER,com.google.Chrome,节点选择")
    }

    /// Non-strict 代理 gets the fallback suffix (the core builds a [target, DIRECT] group for it), strict stays plain.
    func testNonStrictProxyTargetCarriesTheFallbackSuffix() {
        let match = AppPolicy.Match.bundle(identifier: "com.a", path: "/A.app")
        XCTAssertEqual(RoutingRules.fallbackSuffix, " · 可回退") // core/engine FallbackSuffix
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .proxy(target: "HK 01"))), "IN-USER,com.a,HK 01 · 可回退")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .proxy(target: "HK 01"), strict: true)), "IN-USER,com.a,HK 01")
        let tool = AppPolicy.Match.executable(path: "/usr/bin/x")
        XCTAssertEqual(RoutingRules.rule(for: policy(tool, .proxy(target: "节点选择"))), "PROCESS-PATH,/usr/bin/x,节点选择 · 可回退")
        // Strictness is meaningless for the other actions: no suffix there.
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .direct)), "IN-USER,com.a,DIRECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .block, strict: true)), "IN-USER,com.a,REJECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .direct, strict: true)), "IN-USER,com.a,DIRECT")
    }

    func testExecutablePolicyUsesProcessPath() {
        let p = policy(.executable(path: "/opt/homebrew/bin/curl"), .direct)
        XCTAssertEqual(RoutingRules.rule(for: p), "PROCESS-PATH,/opt/homebrew/bin/curl,DIRECT")
    }

    func testActionMapping() {
        let match = AppPolicy.Match.bundle(identifier: "com.a", path: "/A.app")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .direct)), "IN-USER,com.a,DIRECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .block)), "IN-USER,com.a,REJECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(match, .proxy(target: "HK 01"), strict: true)), "IN-USER,com.a,HK 01")
    }

    /// An internal fallback group (named with the suffix) can never be a stored policy target.
    func testTargetAlreadyCarryingTheFallbackSuffixIsInexpressible() {
        let match = AppPolicy.Match.bundle(identifier: "com.a", path: "/A.app")
        let internalGroup = "HK 01" + RoutingRules.fallbackSuffix
        XCTAssertNil(RoutingRules.rule(for: policy(match, .proxy(target: internalGroup))), "non-strict would double-suffix")
        XCTAssertNil(RoutingRules.rule(for: policy(match, .proxy(target: internalGroup), strict: true)), "strict would fall back to DIRECT")
        XCTAssertNil(RoutingRules.rule(for: policy(match, .proxy(target: RoutingRules.fallbackSuffix))))
        XCTAssertEqual(RoutingRules.compose(policies: [policy(match, .proxy(target: internalGroup), strict: true)], userRules: "MATCH,DIRECT"),
                       "MATCH,DIRECT")
        // Only a trailing suffix counts.
        XCTAssertNotNil(RoutingRules.rule(for: policy(match, .proxy(target: "可回退 HK"))))
    }

    func testUnsafeValuesAreSkipped() {
        let bundle = AppPolicy.Match.bundle(identifier: "com.a", path: "/A.app")
        XCTAssertNil(RoutingRules.rule(for: policy(.bundle(identifier: "com.a,DIRECT", path: ""), .block)))
        XCTAssertNil(RoutingRules.rule(for: policy(.bundle(identifier: "com.a\nMATCH,DIRECT", path: ""), .block)))
        XCTAssertNil(RoutingRules.rule(for: policy(.bundle(identifier: "", path: ""), .block)))
        XCTAssertNil(RoutingRules.rule(for: policy(.executable(path: "/tmp/a,b"), .direct)))
        XCTAssertNil(RoutingRules.rule(for: policy(bundle, .proxy(target: "a,b"))))
        XCTAssertNil(RoutingRules.rule(for: policy(bundle, .proxy(target: ""))))
        XCTAssertNil(RoutingRules.rule(for: policy(bundle, .proxy(target: "x\ry"))))
    }

    func testComposePutsPoliciesBeforeUserRulesInStableOrder() {
        let b = policy(.bundle(identifier: "com.b", path: ""), .block)
        let a = policy(.bundle(identifier: "com.a", path: ""), .direct)
        let tool = policy(.executable(path: "/usr/bin/x"), .proxy(target: "节点选择"), strict: true)
        let loose = policy(.bundle(identifier: "com.c", path: ""), .proxy(target: "节点选择"))
        let user = "GEOIP,CN,DIRECT\nMATCH,节点选择"
        let expected = [
            "# 应用策略（由 AppRoute 生成）",
            "IN-USER,com.a,DIRECT",
            "IN-USER,com.b,REJECT",
            "IN-USER,com.c,节点选择 · 可回退",
            "PROCESS-PATH,/usr/bin/x,节点选择",
            "# 应用策略结束",
            user,
        ].joined(separator: "\n")
        // The core finds the block by these exact marker lines (core/engine PolicyHeader / PolicyFooter).
        XCTAssertEqual(RoutingRules.policyHeader, "# 应用策略（由 AppRoute 生成）")
        XCTAssertEqual(RoutingRules.policyFooter, "# 应用策略结束")
        XCTAssertEqual(RoutingRules.compose(policies: [b, tool, loose, a], userRules: user), expected)
        XCTAssertEqual(RoutingRules.compose(policies: [a, loose, tool, b], userRules: user), expected)
    }

    func testComposeWithoutUsablePoliciesLeavesUserRulesUntouched() {
        XCTAssertEqual(RoutingRules.compose(policies: [], userRules: "MATCH,DIRECT"), "MATCH,DIRECT")
        let unsafe = policy(.bundle(identifier: "a,b", path: ""), .block)
        XCTAssertEqual(RoutingRules.compose(policies: [unsafe], userRules: "MATCH,DIRECT"), "MATCH,DIRECT")
    }

    func testComposeKeepsOnlySafePolicies() {
        let ok = policy(.bundle(identifier: "com.ok", path: ""), .block)
        let bad = policy(.bundle(identifier: "com.bad\n", path: ""), .block)
        let text = RoutingRules.compose(policies: [bad, ok], userRules: "MATCH,DIRECT")
        XCTAssertTrue(text.contains("IN-USER,com.ok,REJECT"))
        XCTAssertFalse(text.contains("com.bad"))
    }
}

final class AppPolicyCodingTests: XCTestCase {
    private let policies = [
        AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"),
                  displayName: "Chrome", action: .proxy(target: "节点选择"), strict: true),
        AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct),
        AppPolicy(match: .bundle(identifier: "com.x", path: "/X.app"), displayName: "X", action: .block),
    ]

    func testRoundTrip() {
        XCTAssertEqual(AppPolicyCoding.decode(AppPolicyCoding.encode(policies)), policies)
    }

    func testEncodingIsStable() {
        XCTAssertEqual(AppPolicyCoding.encode(policies), AppPolicyCoding.encode(policies))
    }

    func testAbsentEmptyOrBrokenDecodesToNoPolicies() {
        XCTAssertEqual(AppPolicyCoding.decode(nil), [])
        XCTAssertEqual(AppPolicyCoding.decode(""), [])
        XCTAssertEqual(AppPolicyCoding.decode("not json"), [])
        XCTAssertEqual(AppPolicyCoding.decode("{\"a\":1}"), [])
        XCTAssertEqual(AppPolicyCoding.encode([]), "[]")
    }

    func testIDs() {
        XCTAssertEqual(policies[0].id, "bundle:com.google.Chrome")
        XCTAssertEqual(policies[1].id, "exec:/usr/bin/curl")
    }
}

final class ProviderMessageTests: XCTestCase {
    private let policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: .block)]

    func testMessageRoundTrip() throws {
        let message = ProviderMessage.applyRouting(appPolicies: policies, rules: "MATCH,DIRECT")
        let data = try JSONEncoder().encode(message)
        guard case let .applyRouting(decodedPolicies, rules, _) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return XCTFail("wrong case")
        }
        XCTAssertEqual(decodedPolicies, policies)
        XCTAssertEqual(rules, "MATCH,DIRECT")
    }

    func testReplyRoundTrip() throws {
        let reply = ProviderReply(ok: false, error: "boom", missingTargets: ["HK", "US"])
        let decoded = try JSONDecoder().decode(ProviderReply.self, from: JSONEncoder().encode(reply))
        XCTAssertFalse(decoded.ok)
        XCTAssertEqual(decoded.error, "boom")
        XCTAssertEqual(decoded.missingTargets, ["HK", "US"])
    }
}

final class ProviderMessageHandlerTests: XCTestCase {
    private struct Boom: LocalizedError { var errorDescription: String? { "core said no" } }
    private struct Leaky: LocalizedError {
        var errorDescription: String? { "rules[2] [DOMAIN,x.com,vless://uuid@secret-host.example.com:443] error: proxy not found" }
    }
    private struct LineError: LocalizedError { var errorDescription: String? { "apply rules: rule on line 3 is invalid" } }
    private let state = RoutingState(coreRunning: true)

    private func message(rules: String = "MATCH,DIRECT") throws -> Data {
        let policy = AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: .proxy(target: "HK"), strict: true)
        return try JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: [policy], rules: rules))
    }

    func testAppliesComposedRulesAndReportsMissingTargets() throws {
        var received: String?
        let reply = ProviderMessageHandler.process(try message(), state: state) { rules in
            received = rules
            return ["HK"]
        }
        XCTAssertTrue(reply.ok)
        XCTAssertNil(reply.error)
        XCTAssertEqual(reply.missingTargets, ["HK"])
        XCTAssertEqual(received, "# 应用策略（由 AppRoute 生成）\nIN-USER,com.a,HK\n# 应用策略结束\nMATCH,DIRECT")
    }

    func testAcceptedPoliciesBecomeTheEnforcedOnesAfterTheCoreTookThem() throws {
        XCTAssertTrue(state.snapshot.index.policies.isEmpty)
        _ = ProviderMessageHandler.process(try message(), state: state) { _ in [] }
        XCTAssertEqual(state.snapshot.index.policies.map(\.displayName), ["A"])
    }

    func testFailedReloadKeepsTheLastGoodPolicies() throws {
        let good = AppPolicy(match: .bundle(identifier: "com.good", path: "/G.app"), displayName: "Good", action: .block)
        state.setPolicies([good])
        let reply = ProviderMessageHandler.process(try message(), state: state) { _ in throw Boom() }
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(state.snapshot.index.policies, [good])
    }

    func testCoreDownStillEnforcesNewPoliciesButSaysSo() throws {
        let down = RoutingState(policies: [], coreRunning: false)
        let reply = ProviderMessageHandler.process(try message(), state: down) { _ in
            XCTFail("no core to reload"); return []
        }
        XCTAssertFalse(reply.ok)
        XCTAssertNotNil(reply.error)
        XCTAssertEqual(down.snapshot.index.policies.map(\.displayName), ["A"])
    }

    func testSetRoutingPausedFlipsTheStateAndRepliesOK() throws {
        func send(_ paused: Bool) throws -> ProviderReply {
            let data = try JSONEncoder().encode(ProviderMessage.setRoutingPaused(paused))
            return ProviderMessageHandler.process(data, state: state) { _ in
                XCTFail("pausing must not touch the core"); return []
            }
        }
        XCTAssertFalse(state.snapshot.paused)
        let paused = try send(true)
        XCTAssertTrue(paused.ok)
        XCTAssertNil(paused.error)
        XCTAssertTrue(state.snapshot.paused)
        XCTAssertEqual(state.snapshot.routing, .paused)
        XCTAssertTrue(try send(false).ok)
        XCTAssertFalse(state.snapshot.paused)
        XCTAssertEqual(state.snapshot.routing, .active)
    }

    func testPauseMessageRoundTrips() throws {
        for value in [true, false] {
            let data = try JSONEncoder().encode(ProviderMessage.setRoutingPaused(value))
            guard case let .setRoutingPaused(decoded) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
                return XCTFail("wrong case")
            }
            XCTAssertEqual(decoded, value)
        }
    }

    func testReloadFailureIsReportedWithoutCoreText() throws {
        let reply = ProviderMessageHandler.process(try message(), state: state) { _ in throw Boom() }
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "规则未能应用")
        XCTAssertFalse((reply.error ?? "").contains("core said no"))
        XCTAssertTrue(reply.missingTargets.isEmpty)
    }

    func testRuleErrorIsReportedByLineNumber() throws {
        let reply = ProviderMessageHandler.process(try message(), state: state) { _ in throw LineError() }
        XCTAssertEqual(reply.error, "第 3 行规则无效")
    }

    func testCoreErrorQuotingARuleLineNeverReachesReplyOrLog() throws {
        let reply = ProviderMessageHandler.process(try message(rules: "vless://uuid@secret-host.example.com:443"), state: state) { _ in throw Leaky() }
        XCTAssertFalse(reply.ok)
        // The reply is what the provider logs (`reply.error`) and what it sends back (`encode`).
        let sent = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        for text in [reply.error ?? "", sent] {
            XCTAssertFalse(text.contains("vless"))
            XCTAssertFalse(text.contains("secret-host"))
            XCTAssertFalse(text.contains("uuid"))
        }
        XCTAssertEqual(CoreErrorRedactor.userMessage(for: "rules[0] [vless://uuid@host] error: format invalid"), "规则未能应用")
    }

    func testMalformedMessageDoesNotTouchTheCore() {
        for data in [Data(), Data("garbage".utf8), Data("{\"unknown\":{}}".utf8)] {
            let reply = ProviderMessageHandler.process(data, state: state) { _ in
                XCTFail("reload must not run")
                return []
            }
            XCTAssertFalse(reply.ok)
            XCTAssertNotNil(reply.error)
        }
    }

    func testErrorNeverEchoesTheMessageBody() {
        let reply = ProviderMessageHandler.process(Data("DOMAIN,secret-host.example.com,DIRECT".utf8), state: state) { _ in [] }
        XCTAssertFalse((reply.error ?? "").contains("secret-host"))
    }
}

final class ProviderMessageProcessorTests: XCTestCase {
    private func message(_ action: AppPolicy.Action) throws -> Data {
        let policy = AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: action)
        return try JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: [policy], rules: "MATCH,DIRECT"))
    }

    private final class Applied: @unchecked Sendable {
        private let lock = NSLock()
        private var rules: [String] = []
        func append(_ rule: String) { lock.lock(); rules.append(rule); lock.unlock() }
        var all: [String] { lock.lock(); defer { lock.unlock() }; return rules }
    }

    /// The first update is slow, the second fast: on a concurrent queue the second would finish (and be applied)
    /// first and the older DIRECT would win. On the serial executor the later REJECT is applied last.
    func testConsecutiveUpdatesAreAppliedInArrivalOrder() throws {
        let applied = Applied()
        let queue = DispatchQueue(label: "test.routing")
        let processor = ProviderMessageProcessor(executor: { work in queue.async(execute: work) }, state: RoutingState(coreRunning: true), reload: { rules in
            if rules.contains("DIRECT\n") || rules.contains("com.a,DIRECT") { Thread.sleep(forTimeInterval: 0.15) }
            applied.append(rules)
            return []
        })
        let done = expectation(description: "both replies")
        done.expectedFulfillmentCount = 2
        processor.handle(try message(.direct)) { reply in XCTAssertTrue(reply.ok); done.fulfill() }
        processor.handle(try message(.block)) { reply in XCTAssertTrue(reply.ok); done.fulfill() }
        wait(for: [done], timeout: 5)

        let all = applied.all
        XCTAssertEqual(all.count, 2)
        XCTAssertTrue(all.first?.contains("IN-USER,com.a,DIRECT") == true)
        XCTAssertTrue(all.last?.contains("IN-USER,com.a,REJECT") == true, "the later update must win")
    }

    func testRepliesFollowArrivalOrderToo() throws {
        let queue = DispatchQueue(label: "test.routing.replies")
        let order = Applied()
        let processor = ProviderMessageProcessor(executor: { work in queue.async(execute: work) }, state: RoutingState(coreRunning: true), reload: { _ in [] })
        let done = expectation(description: "replies")
        done.expectedFulfillmentCount = 3
        for name in ["one", "two", "three"] {
            processor.handle(try message(.proxy(target: name))) { _ in order.append(name); done.fulfill() }
        }
        wait(for: [done], timeout: 5)
        XCTAssertEqual(order.all, ["one", "two", "three"])
    }

    /// FX1 G: a refresh waits on a download of up to 20 s; a policy edit sent meanwhile is applied at once, and the refresh's reply still
    /// arrives once the download ends.
    func testAPolicyEditIsNotHeldUpByASubscriptionRefresh() throws {
        let applied = Applied()
        let queue = DispatchQueue(label: "test.routing.refresh")
        let release = DispatchSemaphore(value: 0)
        let processor = ProviderMessageProcessor(executor: { work in queue.async(execute: work) }, state: RoutingState(coreRunning: true),
                                                 reload: { rules in applied.append(rules); return [] },
                                                 refreshSubscription: { _ in _ = release.wait(timeout: .now() + 5) })
        let refreshed = expectation(description: "refresh reply")
        let edited = expectation(description: "policy reply")
        processor.handle(try JSONEncoder().encode(ProviderMessage.refreshSubscription(id: "ab12"))) { reply in
            XCTAssertTrue(reply.ok)
            refreshed.fulfill()
        }
        processor.handle(try message(.block)) { reply in
            XCTAssertTrue(reply.ok)
            edited.fulfill()
        }
        wait(for: [edited], timeout: 2)
        XCTAssertTrue(applied.all.first?.contains("IN-USER,com.a,REJECT") == true, "the edit is applied while the download runs")
        release.signal()
        wait(for: [refreshed], timeout: 5)
    }

    /// The refresh's checks and its reply stay in arrival order on the serial queue; only the download runs beside it.
    func testARefreshDownloadsOffTheSerialQueueAndRepliesOnIt() throws {
        final class Queue: @unchecked Sendable {
            var work: [@Sendable () -> Void] = []
            func add(_ item: @escaping @Sendable () -> Void) { work.append(item) }
            func runAll() { let items = work; work = []; items.forEach { $0() } }
        }
        let serial = Queue(), background = Queue()
        nonisolated(unsafe) var asked: String?
        let processor = ProviderMessageProcessor(executor: { serial.add($0) }, background: { background.add($0) },
                                                 state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                 refreshSubscription: { asked = $0 })
        nonisolated(unsafe) var reply: ProviderReply?
        processor.handle(try JSONEncoder().encode(ProviderMessage.refreshSubscription(id: "ab12"))) { reply = $0 }
        XCTAssertEqual(serial.work.count, 1)
        XCTAssertTrue(background.work.isEmpty, "the checks run in order first")
        serial.runAll()
        XCTAssertNil(asked)
        XCTAssertEqual(background.work.count, 1)
        background.runAll()
        XCTAssertEqual(asked, "ab12")
        XCTAssertNil(reply, "the reply is made back on the serial queue")
        XCTAssertEqual(serial.work.count, 1)
        serial.runAll()
        XCTAssertEqual(reply?.ok, true)
        XCTAssertNotNil(reply?.status)

        // A refused refresh never leaves the serial queue.
        nonisolated(unsafe) var refused: ProviderReply?
        processor.handle(try JSONEncoder().encode(ProviderMessage.refreshSubscription(id: "../x"))) { refused = $0 }
        serial.runAll()
        XCTAssertEqual(refused?.ok, false)
        XCTAssertTrue(background.work.isEmpty)
    }

    func testDecodingHappensOnTheExecutor() throws {
        nonisolated(unsafe) var queued: [@Sendable () -> Void] = []
        let processor = ProviderMessageProcessor(executor: { queued.append($0) }, state: RoutingState(coreRunning: true), reload: { _ in
            XCTFail("must not run for garbage"); return []
        })
        nonisolated(unsafe) var reply: ProviderReply?
        processor.handle(Data("garbage".utf8)) { reply = $0 }
        XCTAssertNil(reply, "nothing runs until the executor runs the work")
        XCTAssertEqual(queued.count, 1)
        queued.forEach { $0() }
        XCTAssertEqual(reply?.ok, false)
    }
}

final class CoreStartSettingsPoliciesTests: XCTestCase {
    private func config(_ extra: [String: Any]) -> [String: Any] {
        var base: [String: Any] = [
            CoreConfigurationKey.shareLinks: "trojan://pw@example.com:443#a",
            CoreConfigurationKey.controllerSecret: "s",
        ]
        base.merge(extra) { $1 }
        return base
    }

    /// A restarted extension comes back in the state the owner left it.
    func testStartReadsTheRoutingPausedFlag() throws {
        XCTAssertFalse(try CoreStartSettings(providerConfiguration: config([:])).routingPaused)
        XCTAssertTrue(try CoreStartSettings(providerConfiguration: config([CoreConfigurationKey.routingPaused: true])).routingPaused)
        XCTAssertFalse(try CoreStartSettings(providerConfiguration: config([CoreConfigurationKey.routingPaused: false])).routingPaused)
        XCTAssertTrue(RoutingConfiguration(providerConfiguration: [CoreConfigurationKey.routingPaused: true]).paused)
        XCTAssertFalse(RoutingConfiguration(providerConfiguration: [CoreConfigurationKey.routingPaused: "yes"]).paused)
        XCTAssertFalse(RoutingConfiguration(providerConfiguration: nil).paused)
    }

    /// Policies and the paused flag are readable even when the core settings are not (no nodes): the extension can
    /// still enforce 禁止联网 and strict mode.
    func testRoutingConfigurationIsIndependentOfTheCoreSettings() {
        let policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: .block)]
        let raw: [String: Any] = [CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies), CoreConfigurationKey.routingPaused: true]
        XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: raw))
        let routing = RoutingConfiguration(providerConfiguration: raw)
        XCTAssertEqual(routing.policies, policies)
        XCTAssertTrue(routing.paused)
    }

    func testRequiresEnforcementOnlyForBlockedOrStrictApps() {
        func routing(_ policies: [AppPolicy]) -> RoutingConfiguration {
            RoutingConfiguration(providerConfiguration: [CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies)])
        }
        let match = AppPolicy.Match.bundle(identifier: "com.a", path: "/A.app")
        XCTAssertFalse(routing([]).requiresEnforcement)
        XCTAssertFalse(routing([AppPolicy(match: match, displayName: "A", action: .direct)]).requiresEnforcement)
        XCTAssertFalse(routing([AppPolicy(match: match, displayName: "A", action: .proxy(target: "HK"))]).requiresEnforcement)
        XCTAssertTrue(routing([AppPolicy(match: match, displayName: "A", action: .proxy(target: "HK"), strict: true)]).requiresEnforcement)
        XCTAssertTrue(routing([AppPolicy(match: match, displayName: "A", action: .block)]).requiresEnforcement)
    }

    func testStartComposesPoliciesBeforeUserRules() throws {
        let policies = [AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: .block)]
        let settings = try CoreStartSettings(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "trojan://pw@example.com:443#a",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.controllerSecret: "s",
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
        ])
        XCTAssertEqual(settings.appPolicies, policies)
        XCTAssertEqual(settings.rules, "# 应用策略（由 AppRoute 生成）\nIN-USER,com.a,REJECT\n# 应用策略结束\nMATCH,DIRECT")
    }

    func testBrokenPoliciesStartWithUserRulesOnly() throws {
        let settings = try CoreStartSettings(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "trojan://pw@example.com:443#a",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.controllerSecret: "s",
            CoreConfigurationKey.appPolicies: "nonsense",
        ])
        XCTAssertEqual(settings.rules, "MATCH,DIRECT")
    }
}
