import XCTest

private func policy(_ action: AppPolicy.Action, id: String = "com.alpha", strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
}

private final class Calls: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [CoreRetryRequest] = []
    func add(_ request: CoreRetryRequest) { lock.withLock { items.append(request) } }
    var all: [CoreRetryRequest] { lock.withLock { items } }
}

/// `retryCore` in the message handler: it only ever restarts or replaces the core inside the running extension.
final class RetryCoreMessageTests: XCTestCase {
    private func request(links: String = "trojan://x@h:1#new", rules: String = "DOMAIN,a.example,DIRECT",
                         policies: [AppPolicy] = [], profile: String? = nil) -> ProviderMessage {
        .retryCore(CoreRetryRequest(shareLinks: links, rules: rules, appPolicies: policies, profile: profile))
    }

    private func send(_ message: ProviderMessage, _ state: RoutingState, calls: Calls = Calls(),
                      retry: (@Sendable (CoreRetryRequest) throws -> Void)? = nil) -> ProviderReply {
        let data = try! JSONEncoder().encode(message)
        return ProviderMessageHandler.process(data, state: state, reload: { _ in XCTFail("no reload"); return [] },
                                              retryCore: { request in
                                                  calls.add(request)
                                                  if let retry { try retry(request) }
                                              })
    }

    func testRetryWhileStartingQueuesTheLatestAndLaunchesNothing() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let calls = Calls()
        let strict = policy(.proxy(target: "HK"), strict: true)
        let reply = send(request(policies: [strict], profile: #"{"version":1}"#), state, calls: calls)
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.category, "coreStarting")
        XCTAssertTrue(calls.all.isEmpty, "no second start while one is in progress")
        // Enforcement is current at once; the core gets the rest before forwarding begins.
        XCTAssertEqual(state.snapshot.policy(for: CoreIdentity(executablePath: nil, bundleIdentifier: "com.alpha", signingIdentifier: "com.alpha"))?.strict, true)
        let pending = state.takePending()
        XCTAssertEqual(pending.shareLinks, "trojan://x@h:1#new")
        XCTAssertEqual(pending.userRules, "DOMAIN,a.example,DIRECT")
        XCTAssertEqual(pending.policies, [strict])
        XCTAssertEqual(pending.profile, #"{"version":1}"#, "the profile of the latest request is applied before forwarding begins")
        XCTAssertTrue(reply.status?.coreStarting == true)
    }

    func testRetryWhileFailedStartsTheCoreOnceAfterTakingThePolicies() {
        let state = RoutingState(coreRunning: false)
        state.setCoreError("内核未能启动")
        let calls = Calls()
        let blocked = policy(.block)
        nonisolated(unsafe) var policiesWhenLaunched: Bool?
        let reply = send(request(policies: [blocked]), state, calls: calls) { _ in
            policiesWhenLaunched = state.snapshot.policy(for: CoreIdentity(executablePath: nil, bundleIdentifier: "com.alpha", signingIdentifier: "com.alpha")) != nil
        }
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(calls.all.count, 1)
        XCTAssertEqual(calls.all.first?.shareLinks, "trojan://x@h:1#new")
        XCTAssertEqual(policiesWhenLaunched, true, "enforcement is current before the core is asked to start")
    }

    func testRetryWhileRunningReplacesTheCoreOnceAndKeepsEnforcement() {
        // A save that changes nodes and rules together cannot be applied live: the app asks for a replacement.
        let state = RoutingState(coreRunning: true)
        let calls = Calls()
        let blocked = policy(.block)
        nonisolated(unsafe) var policiesWhenLaunched: Bool?
        let reply = send(request(policies: [blocked]), state, calls: calls) { _ in
            policiesWhenLaunched = state.snapshot.policy(for: CoreIdentity(executablePath: nil, bundleIdentifier: "com.alpha", signingIdentifier: "com.alpha")) != nil
        }
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(calls.all.count, 1, "launched exactly once")
        XCTAssertEqual(policiesWhenLaunched, true, "enforcement is current before the replacement starts")
    }

    func testRetryWhileRunningThatCannotLaunchReportsAndKeepsEnforcement() {
        struct Failure: Error {}
        let state = RoutingState(coreRunning: true)
        let reply = send(request(policies: [policy(.block)]), state) { _ in throw Failure() }
        XCTAssertFalse(reply.ok)
        XCTAssertNotNil(state.snapshot.policy(for: CoreIdentity(executablePath: nil, bundleIdentifier: "com.alpha", signingIdentifier: "com.alpha")))
    }

    func testRetryThatCannotLaunchIsRedactedAndKeepsEnforcement() {
        struct Leaky: LocalizedError { var errorDescription: String? { "bad vless://uuid@secret-host.example.com:443" } }
        let state = RoutingState(coreRunning: false)
        let reply = send(request(links: "vless://uuid@secret-host.example.com:443", policies: [policy(.block)]), state) { _ in throw Leaky() }
        XCTAssertFalse(reply.ok)
        XCTAssertEqual(reply.error, "无法重试内核")
        XCTAssertFalse(String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self).contains("secret-host"))
        XCTAssertNotNil(state.snapshot.policy(for: CoreIdentity(executablePath: nil, bundleIdentifier: "com.alpha", signingIdentifier: "com.alpha")))
    }

    func testRequestIsNeverPrinted() {
        let request = CoreRetryRequest(shareLinks: "trojan://secret@h:1", rules: "DOMAIN,private.example,DIRECT", appPolicies: [])
        XCTAssertFalse("\(request)".contains("secret"))
        XCTAssertFalse(String(reflecting: request).contains("private.example"))
    }

    func testExchangeBuildsTheRetryMessageFromTheConfiguration() throws {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.shareLinks = "trojan://x@h:1#a"
        configuration.rules = "DOMAIN,a.example,DIRECT"
        configuration.policies = [policy(.block)]
        XCTAssertNotNil(configuration.profile, "a fresh configuration has the default profile")
        let data = try ProviderExchange.retryRequest(configuration: configuration)
        guard case let .retryCore(decoded) = try JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return XCTFail("not a retryCore message")
        }
        XCTAssertEqual(decoded.shareLinks, "trojan://x@h:1#a")
        XCTAssertEqual(decoded.rules, "DOMAIN,a.example,DIRECT")
        XCTAssertEqual(decoded.appPolicies, [policy(.block)])
        XCTAssertEqual(RoutingProfileCoding.decode(decoded.profile), configuration.profile, "a retry carries the profile the app has now")
    }

    func testStatusReplyCarriesPreparingAndAnOldExtensionDecodesWithoutIt() throws {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let reply = ProviderMessageHandler.process(try JSONEncoder().encode(ProviderMessage.queryStatus), state: state, reload: { _ in [] })
        XCTAssertEqual(reply.status?.coreStarting, true)
        let old = Data(#"{"coreRunning":false,"paused":false,"missingTargets":[]}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(ExtensionRuntimeStatus.self, from: old).coreStarting)
    }

    func testFailureRepliesCarryAFixedCategory() throws {
        let down = RoutingState(coreRunning: false)
        let reply = ProviderMessageHandler.process(
            try JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: [], rules: "")), state: down, reload: { _ in [] })
        XCTAssertEqual(reply.category, "coreNotRunning")
        let running = RoutingState(coreRunning: true)
        struct RuleFailure: LocalizedError { var errorDescription: String? { "rule on line 5 is invalid: secret" } }
        let failed = ProviderMessageHandler.process(
            try JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: [], rules: "x")), state: running,
            reload: { _ in throw RuleFailure() })
        XCTAssertEqual(failed.category, "ruleLine(5)")
        XCTAssertEqual(failed.error, "第 5 行规则无效")
    }
}

/// The status lines and where 重试 is offered.
final class PreparingStatusTests: XCTestCase {
    private func lines(_ runtime: ExtensionRuntimeStatus?) -> RoutingStatus.Lines {
        RoutingStatus.lines(phase: .running, runtime: runtime)
    }

    func testPreparingFailedAndRunningLines() {
        let preparing = lines(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: nil, coreStarting: true))
        XCTAssertEqual(preparing.title, "正在准备内核…")
        XCTAssertEqual(preparing.note, "其他应用现在是直连")

        let slow = lines(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: CoreStartSequence.timedOutMessage, coreStarting: true))
        XCTAssertEqual(slow.title, "正在准备内核…")
        XCTAssertEqual(slow.help, CoreStartSequence.timedOutMessage)

        let failed = lines(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动", coreStarting: false))
        XCTAssertEqual(failed.title, "内核未运行")
        XCTAssertEqual(failed.note, "其他应用现在是直连")
        XCTAssertEqual(failed.help, "内核未能启动")

        for reason in [ExtensionRuntimeStatus.noUsableNode, ExtensionRuntimeStatus.subscriptionUnavailable] {
            let empty = lines(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: reason, coreStarting: false))
            XCTAssertEqual(empty.title, "没有可用的节点", "says what to fix")
            XCTAssertEqual(empty.help, reason)
            XCTAssertEqual(SidebarStatus.line(extensionLine: nil, routingTitle: empty.title), empty.title)
        }

        XCTAssertEqual(lines(ExtensionRuntimeStatus(coreRunning: true, paused: false, coreStarting: false)).title, "运行中")
    }

    func testOneWordingForTheNonStrictHandBack() {
        let states: [ExtensionRuntimeStatus] = [
            ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: true),
            ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: false),
            ExtensionRuntimeStatus(coreRunning: false, paused: false), // an old extension
        ]
        for runtime in states { XCTAssertEqual(lines(runtime).note, "其他应用现在是直连") }
    }

    func testRetryOnlyWhenTheCoreIsDownAndNotStarting() {
        func can(_ runtime: ExtensionRuntimeStatus?, phase: RunPhase = .running) -> Bool {
            RoutingStatus.canRetryCore(phase: phase, runtime: runtime)
        }
        XCTAssertTrue(can(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: false)))
        XCTAssertTrue(can(ExtensionRuntimeStatus(coreRunning: false, paused: false)), "an old extension never says it is starting")
        XCTAssertFalse(can(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: true)))
        XCTAssertFalse(can(ExtensionRuntimeStatus(coreRunning: true, paused: false, coreStarting: false)))
        XCTAssertFalse(can(nil))
        XCTAssertFalse(can(ExtensionRuntimeStatus(coreRunning: false, paused: false, coreStarting: false), phase: .stopped))
    }
}
