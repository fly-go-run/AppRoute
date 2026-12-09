import XCTest

final class ProblemsTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func input(_ configure: (inout ProblemInputs) -> Void = { _ in }) -> ProblemInputs {
        var input = ProblemInputs(now: now)
        configure(&input)
        return input
    }

    private func texts(_ configure: (inout ProblemInputs) -> Void = { _ in }) -> [String] {
        Problems.compute(input(configure)).map(\.text)
    }

    private func strictPolicy(_ name: String = "Chrome", target: String = "节点选择") -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.google.\(name)", path: "/Applications/\(name).app"), displayName: name,
                  action: .proxy(target: target), strict: true)
    }

    private func failures(_ policy: AppPolicy, count: Int, age: TimeInterval = 5) -> [StrictFailure] {
        (0..<count).map { _ in StrictFailure(policyID: policy.id, appName: policy.displayName, at: now.addingTimeInterval(-age)) }
    }

    // MARK: all is well, extension

    func testNothingWhenAllIsWell() {
        XCTAssertEqual(texts(), [])
        XCTAssertEqual(texts { $0.extensionState = .checking }, [])
        XCTAssertEqual(texts { $0.extensionState = .requesting }, [])
        XCTAssertEqual(texts { $0.extensionState = .needsReboot }, [])
        // A running proxy stands in while the lookup has not answered.
        XCTAssertEqual(texts { $0.extensionState = .checking; $0.proxyRunning = true }, [])
    }

    func testExtensionThatNeedsTheOwnerIsAProblemWithItsButton() {
        func problem(_ state: ExtensionState) -> Problem? { Problems.compute(input { $0.extensionState = state }).first }
        XCTAssertEqual(problem(.notActivated)?.text, "需要激活系统扩展")
        XCTAssertEqual(problem(.notActivated)?.action, .openWindow)
        XCTAssertEqual(problem(.awaitingApproval)?.text, "等待批准")
        XCTAssertEqual(problem(.awaitingApproval)?.action, .openSystemSettings)
        XCTAssertEqual(problem(.disabled)?.text, "系统扩展已关闭")
        XCTAssertEqual(problem(.disabled)?.action, .openSystemSettings)
        XCTAssertEqual(problem(.failed("x"))?.text, "激活失败")
        for state in [ExtensionState.notActivated, .awaitingApproval, .disabled, .failed("x")] {
            XCTAssertEqual(problem(state)?.id, "extension")
            XCTAssertEqual(problem(state)?.needsAttention, true)
        }
        // Only a switch-off is announced: for the others the activation view is already asking.
        XCTAssertEqual(problem(.disabled)?.notifies, true)
        for state in [ExtensionState.notActivated, .awaitingApproval, .failed("x")] { XCTAssertEqual(problem(state)?.notifies, false) }
    }

    func testDisconnectErrorIsAProblemOnlyWhileNotRunning() {
        let stopped = Problems.compute(input { $0.disconnectError = "NEVPNConnectionErrorDomain 3" })
        XCTAssertEqual(stopped.first?.text, "系统扩展已断开")
        XCTAssertEqual(stopped.first?.help, "NEVPNConnectionErrorDomain 3")
        XCTAssertEqual(stopped.first?.id, "extension", "one extension problem at a time")
        XCTAssertEqual(stopped.first?.notifies, true)
        XCTAssertEqual(texts { $0.disconnectError = "x"; $0.proxyRunning = true }, [])
        XCTAssertEqual(texts { $0.extensionState = .disabled; $0.disconnectError = "x" }, ["系统扩展已关闭"])
    }

    func testStartAndPolicyErrorsAreProblemsAndStartComesFirst() {
        XCTAssertEqual(texts { $0.policyError = "无法保存" }, ["无法保存"])
        XCTAssertEqual(texts { $0.lastError = "启动失败"; $0.policyError = "无法保存" }, ["启动失败", "无法保存"])
        // The extension comes first: nothing else can work until it is activated.
        XCTAssertEqual(texts { $0.extensionState = .notActivated; $0.lastError = "启动失败" }, ["需要激活系统扩展", "启动失败"])
    }

    // MARK: network

    func testNetworkKinds() {
        XCTAssertEqual(texts { $0.network = .needsLogin }, ["需要登录 Wi-Fi"])
        let login = Problems.compute(input { $0.network = .needsLogin }).first
        XCTAssertEqual(login?.action, .openLoginPage)
        XCTAssertEqual(login?.notifies, true)
        XCTAssertEqual(texts { $0.network = .noInternet }, ["网络不可用"])
        XCTAssertEqual(Problems.compute(input { $0.network = .noInternet }).first?.action, .openNetworkSettings, "no dead end")
        XCTAssertEqual(texts { $0.network = .offline }, ["网络不可用"])
        XCTAssertEqual(Problems.compute(input { $0.network = .offline }).first?.notifies, false)
        XCTAssertEqual(Problems.compute(input { $0.network = .offline }).first?.needsAttention, false, "the mark stays plain")
        for state in [ExtensionNetworkState.online, .asleep, .checking] { XCTAssertEqual(texts { $0.network = state }, [], "\(state)") }
        XCTAssertEqual(texts { $0.network = nil }, [], "an older extension says nothing about the network")
    }

    func testNetworkStateRoundTripsAndAnOlderReplyDecodesWithoutIt() throws {
        let status = ExtensionRuntimeStatus(coreRunning: true, paused: false, network: .needsLogin)
        let decoded = try JSONDecoder().decode(ExtensionRuntimeStatus.self, from: JSONEncoder().encode(status))
        XCTAssertEqual(decoded.network, .needsLogin)
        let old = try JSONDecoder().decode(ExtensionRuntimeStatus.self, from: Data(#"{"coreRunning":true,"paused":false,"missingTargets":[]}"#.utf8))
        XCTAssertNil(old.network)
    }

    // MARK: strict blocked

    func testStrictBlockedNeedsRepeatedRecentFailuresOnAnOnlineNetwork() {
        let chrome = strictPolicy()
        func list(count: Int = 3, network: ExtensionNetworkState? = .online, change: TimeInterval? = nil, age: TimeInterval = 5) -> [Problem] {
            Problems.compute(input {
                $0.policies = [chrome]
                $0.strictFailures = failures(chrome, count: count, age: age)
                $0.network = network
                $0.lastNetworkChange = change.map { now.addingTimeInterval(-$0) }
            })
        }
        let problem = list().first
        XCTAssertEqual(problem?.text, "「Chrome」的节点不可用")
        XCTAssertEqual(problem?.action, .switchNode(appID: chrome.id))
        XCTAssertEqual(problem?.notifies, true)
        XCTAssertEqual(problem?.id, "strictBlocked")
        XCTAssertEqual(list(count: 2), [], "one or two failures can be the destination")
        XCTAssertEqual(list(age: 61), [], "older than 60 s no longer counts")
        XCTAssertEqual(list(network: nil), [])
        for state in [ExtensionNetworkState.offline, .asleep, .checking, .noInternet] {
            XCTAssertEqual(list(network: state).filter { $0.kind == .strictBlocked }, [], "\(state)")
        }
        XCTAssertEqual(list(change: 19), [], "within 20 s of a network change")
        XCTAssertEqual(list(change: 21).count, 1)
    }

    func testStrictBlockedForSeveralAppsIsOneProblem() {
        let chrome = strictPolicy("Chrome"), slack = strictPolicy("Slack")
        let list = Problems.compute(input {
            $0.network = .online
            $0.policies = [chrome, slack]
            $0.strictFailures = failures(chrome, count: 3) + failures(slack, count: 5)
        })
        XCTAssertEqual(list.map(\.text), ["2 个应用的节点不可用"])
        XCTAssertEqual(list.first?.action, .switchNode(appID: slack.id), "the app with the most failures")
    }

    func testStrictFailuresAreReadFromTheFlowLog() {
        let chrome = strictPolicy()
        let loose = AppPolicy(match: .bundle(identifier: "com.example.loose", path: "/Applications/Loose.app"), displayName: "Loose",
                              action: .proxy(target: "节点选择"), strict: false)
        func entry(_ id: String, _ app: String, handling: FlowHandling = .core) -> FlowIndex.Entry {
            let record = FlowRecord(id: UUID(), timestamp: now, proto: "tcp", signingIdentifier: id, pid: 1, executablePath: "/Applications/\(app).app/Contents/MacOS/\(app)",
                                    appBundlePath: "/Applications/\(app).app", appBundleIdentifier: id, teamIdentifier: nil, remoteHostname: "example.com",
                                    remoteEndpoint: "1.2.3.4:443", handling: handling)
            return FlowIndex.Entry(record: record, app: AppIdentity(record: record))
        }
        func update(for entry: FlowIndex.Entry, failure: String?, closedAgo: TimeInterval = 5) -> (UUID, FlowUpdate) {
            (entry.id, FlowUpdate(flowID: entry.id, timestamp: now, chain: ["节点选择", "香港"], closedAt: now.addingTimeInterval(-closedAgo), failure: failure))
        }
        let timedOut = entry("com.google.Chrome", "Chrome"), refused = entry("com.google.Chrome", "Chrome")
        let strictDirect = entry("com.google.Chrome", "Chrome"), looseApp = entry("com.example.loose", "Loose")
        let stale = entry("com.google.Chrome", "Chrome"), rejected = entry("com.google.Chrome", "Chrome", handling: .rejected)
        let updates = Dictionary(uniqueKeysWithValues: [
            update(for: timedOut, failure: FlowFailure.timeout), update(for: refused, failure: FlowFailure.refused),
            update(for: strictDirect, failure: FlowFailure.strictDirect), update(for: looseApp, failure: FlowFailure.timeout),
            update(for: stale, failure: FlowFailure.timeout, closedAgo: 90), update(for: rejected, failure: FlowFailure.timeout),
        ])
        let found = StrictFailures.recent(entries: [timedOut, refused, strictDirect, looseApp, stale, rejected], updates: updates,
                                          policies: [chrome, loose], now: now)
        XCTAssertEqual(found.count, 2, "node failures of strict apps within 60 s; a strict-direct cut, a loose app, an old and a rejected flow do not count")
        XCTAssertEqual(Set(found.map(\.policyID)), [chrome.id])
        XCTAssertEqual(found.first?.appName, "Chrome")
        XCTAssertEqual(StrictFailures.recent(entries: [timedOut], updates: updates, policies: [loose], now: now), [])
    }

    func testStrictFailuresOfAToolSetByPathPattern() {
        let tools = AppPolicy(match: .pathPattern(pattern: "/Users/x/.local/bin/*"), displayName: "本地工具",
                              action: .proxy(target: "节点选择"), strict: true)
        func entry(_ path: String) -> FlowIndex.Entry {
            let record = FlowRecord(id: UUID(), timestamp: now, proto: "tcp", signingIdentifier: "claude", pid: 1, executablePath: path,
                                    remoteHostname: "example.com", remoteEndpoint: "1.2.3.4:443", handling: .core)
            return FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
        }
        let claude = entry("/Users/x/.local/bin/claude"), own = entry("/Users/x/.local/bin/own")
        let updates = Dictionary(uniqueKeysWithValues: [claude, own].map {
            ($0.id, FlowUpdate(flowID: $0.id, timestamp: now, chain: ["节点选择", "香港"], closedAt: now.addingTimeInterval(-5),
                               failure: FlowFailure.timeout))
        })
        // `own` has an exact path policy of its own, which the extension applies before any pattern.
        let exact = AppPolicy(match: .executable(path: "/Users/x/.local/bin/own"), displayName: "own", action: .direct)
        let found = StrictFailures.recent(entries: [claude, own], updates: updates, policies: [tools, exact], now: now)
        XCTAssertEqual(found.map(\.policyID), [tools.id])
        XCTAssertEqual(found.first?.appName, "本地工具")
    }

    // MARK: gone targets

    func testGoneTargetNamesTheAppOrCountsThem() {
        let chrome = strictPolicy("Chrome", target: "香港 01 · ab12"), slack = strictPolicy("Slack", target: "香港 01 · ab12")
        let one = Problems.compute(input { $0.policies = [chrome]; $0.missingTargets = ["香港 01 · ab12"] })
        XCTAssertEqual(one.map(\.text), ["「Chrome」的目标已失效"])
        XCTAssertEqual(one.first?.action, .switchNode(appID: chrome.id))
        XCTAssertEqual(one.first?.notifies, true)
        XCTAssertEqual(one.first?.blocksTraffic, true, "a strict app stays blocked")
        XCTAssertEqual(one.first?.id, "targetGone:香港 01 · ab12", "once per node")
        XCTAssertEqual(texts { $0.policies = [chrome, slack]; $0.missingTargets = ["香港 01 · ab12"] }, ["2 个应用的目标已失效"])
        XCTAssertEqual(texts { $0.policies = []; $0.missingTargets = ["香港 01 · ab12"] }, [], "nothing points at it")
    }

    /// R1: a non-strict app whose node is gone falls back to 自动选择; the problem says so, still notifies once, and is not red.
    func testGoneTargetOfANonStrictAppSaysItFallsBack() {
        let strict = strictPolicy("Chrome", target: "香港 01 · ab12")
        var loose = strictPolicy("Slack", target: "香港 01 · ab12")
        loose.strict = false
        let one = Problems.compute(input { $0.policies = [loose]; $0.missingTargets = ["香港 01 · ab12"] })
        XCTAssertEqual(one.map(\.text), ["「Slack」已改用自动选择"])
        XCTAssertEqual(one.first?.help, "目标已失效")
        XCTAssertEqual(one.first?.notifies, true)
        XCTAssertEqual(one.first?.blocksTraffic, false)
        XCTAssertEqual(one.first?.action, .switchNode(appID: loose.id))
        // Both kinds on one node: one problem, red, and the button leads to the app that is blocked.
        let both = Problems.compute(input { $0.policies = [loose, strict]; $0.missingTargets = ["香港 01 · ab12"] })
        XCTAssertEqual(both.map(\.text), ["2 个应用的目标已失效"])
        XCTAssertEqual(both.first?.blocksTraffic, true)
        XCTAssertEqual(both.first?.action, .switchNode(appID: strict.id))
    }

    // MARK: subscriptions

    func testSubscriptionProblems() {
        func list(_ state: SubscriptionState) -> [Problem] {
            Problems.compute(input { $0.subscriptions = [ProblemSubscription(id: "ab12", name: "极光云", state: state)] })
        }
        let expired = list(SubscriptionState(id: "ab12", nodes: 3, expire: Int64(now.timeIntervalSince1970 - 10)))
        XCTAssertEqual(expired.map(\.text), ["「极光云」已到期"])
        XCTAssertEqual(expired.first?.notifies, true)
        XCTAssertEqual(expired.first?.id, "subscription:ab12:expired")
        let usedUp = list(SubscriptionState(id: "ab12", nodes: 3, used: 200, total: 200))
        XCTAssertEqual(usedUp.map(\.text), ["「极光云」流量已用完"])
        XCTAssertEqual(usedUp.first?.notifies, true)
        let failed = list(SubscriptionState(id: "ab12", nodes: 0, error: "download", reason: "the server answered 403"))
        XCTAssertEqual(failed.map(\.text), ["「极光云」没有节点"])
        XCTAssertEqual(failed.first?.notifies, false, "only expired and used up notify")
        XCTAssertEqual(failed.first?.blocksTraffic, false, "a subscription without nodes is not dangerous; its empty groups carry the triangle")
        XCTAssertEqual(failed.first?.needsAttention, false, "no badge, no blocking event")
        XCTAssertEqual(list(SubscriptionState(id: "ab12", nodes: 3, error: "download")), [], "old nodes still work")
        XCTAssertEqual(list(SubscriptionState(id: "ab12", nodes: 3, used: 190, total: 200)), [], "nearly used up is only a word in the row")
        XCTAssertEqual(list(SubscriptionState(id: "ab12", nodes: 3, expire: Int64(now.timeIntervalSince1970 + 86400))), [])
        XCTAssertEqual(list(SubscriptionState(id: "ab12", nodes: 4, duplicates: 2, nodeList: [])), [])
        // Expired wins over a failed update in the problem list too.
        XCTAssertEqual(list(SubscriptionState(id: "ab12", nodes: 0, expire: Int64(now.timeIntervalSince1970 - 10), error: "download")).map(\.text), ["「极光云」已到期"])
    }

    func testRuleSetsCountsTheFailures() {
        let list = Problems.compute(input { $0.ruleSetErrors = ["a": "download", "b": "parse"] })
        XCTAssertEqual(list.map(\.text), ["2 个规则集无法更新"])
        XCTAssertEqual(list.first?.notifies, false)
        XCTAssertEqual(list.first?.needsAttention, false, "no badge on the mark")
        XCTAssertEqual(list.first?.action, .openRules)
    }

    // MARK: system proxy

    func testSystemProxyIsAProblemOnlyForALocalProxyNobodyAnswers() {
        let local = SystemProxyFinding(kind: .http, host: "127.0.0.1", port: 1082)
        let refused = SystemProxyNotice(findings: [local], nothingListens: true)
        XCTAssertEqual(texts { $0.systemProxy = refused }, [], "stopped")
        let list = Problems.compute(input { $0.systemProxy = refused; $0.proxyRunning = true })
        XCTAssertEqual(list.map(\.text), ["系统代理 127.0.0.1:1082 无响应"])
        XCTAssertEqual(list.first?.action, .openNetworkSettings)
        XCTAssertEqual(list.first?.notifies, false)
        XCTAssertEqual(list.first?.needsAttention, true, "it breaks the apps that follow it")
        // Something answers: a local proxy that works is the owner's choice.
        XCTAssertEqual(texts { $0.systemProxy = SystemProxyNotice(findings: [local]); $0.proxyRunning = true }, [])
        // A proxy on another host and a PAC file are legitimate, whatever the probe says.
        let remote = SystemProxyNotice(findings: [SystemProxyFinding(kind: .socks, host: "10.0.0.2", port: 7890)], nothingListens: true)
        XCTAssertEqual(texts { $0.systemProxy = remote; $0.proxyRunning = true }, [])
        let pac = SystemProxyNotice(findings: [SystemProxyFinding(kind: .pac, host: nil, port: nil)], nothingListens: true)
        XCTAssertEqual(texts { $0.systemProxy = pac; $0.proxyRunning = true }, [])
    }

    // MARK: fake-IP state

    func testFakeIPStateThatCannotBeSavedIsAGreyRowWithoutAction() {
        XCTAssertEqual(texts { _ in }, [])
        let list = Problems.compute(input { $0.fakeIPPersistFailing = true })
        XCTAssertEqual(list.map(\.text), ["增强模式状态无法保存"])
        XCTAssertEqual(list.first?.help, "无法写入磁盘，重启后部分连接可能失败")
        XCTAssertNil(list.first?.action)
        XCTAssertEqual(list.first?.notifies, false)
        XCTAssertEqual(list.first?.needsAttention, false, "nothing is blocked now")
    }

    // MARK: order, identity, clearing

    func testOrderFollowsTheKindsAndClearedProblemsDisappear() {
        let chrome = strictPolicy("Chrome", target: "x")
        func all(clearing: Bool = false) -> [Problem] {
            Problems.compute(input {
                $0.extensionState = clearing ? .activated : .awaitingApproval
                $0.proxyRunning = true
                $0.network = clearing ? .online : .needsLogin
                $0.policies = [chrome]
                $0.missingTargets = clearing ? [] : ["x"]
                $0.ruleSetErrors = clearing ? [:] : ["a": "download"]
                $0.systemProxy = clearing ? nil : SystemProxyNotice(findings: [SystemProxyFinding(kind: .socks, host: "127.0.0.1", port: 7890)], nothingListens: true)
                $0.policyError = clearing ? nil : "无法保存"
                $0.lastError = clearing ? nil : "启动失败"
                $0.subscriptions = [ProblemSubscription(id: "s", name: "S", state: SubscriptionState(id: "s", nodes: 1, used: 5, total: 5))]
            })
        }
        XCTAssertEqual(all().map(\.kind), [.systemExtension, .needsLogin, .targetGone, .subscription, .ruleSets, .systemProxy, .startError, .policyError])
        XCTAssertEqual(all(clearing: true).map(\.kind), [.subscription], "what cleared is gone; the used-up subscription stays")
    }

    func testIdsAreStableAcrossComputations() {
        let chrome = strictPolicy()
        func ids() -> [String] {
            Problems.compute(input {
                $0.network = .needsLogin
                $0.policies = [chrome]
                $0.missingTargets = ["x", "y"]
                $0.ruleSetErrors = ["a": "download"]
            }).map(\.id)
        }
        XCTAssertEqual(ids(), ids())
        XCTAssertEqual(Set(ids()).count, ids().count, "no two problems share an id")
    }

    func testActionKeysRoundTripForNotifications() {
        for action in [ProblemAction.openSystemSettings, .openLoginPage, .switchNode(appID: "bundle:com.x"), .openSubscriptions, .openRules, .openNetworkSettings, .openWindow] {
            XCTAssertEqual(ProblemAction(key: action.key), action)
        }
        XCTAssertEqual(ProblemAction.switchNode(appID: "bundle:com.x").kindKey, "switchNode")
        XCTAssertNil(ProblemAction(key: "nope"))
    }
}
