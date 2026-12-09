import XCTest

private func policy(_ action: AppPolicy.Action, id: String = "com.alpha", strict: Bool = false) -> AppPolicy {
    AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
}

private let alphaID = CoreIdentity(executablePath: "/Applications/com.alpha.app/Contents/MacOS/Alpha", bundleIdentifier: "com.alpha",
                                   signingIdentifier: "com.alpha")

private final class Calls: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []
    func add(_ item: String) { lock.lock(); items.append(item); lock.unlock() }
    var all: [String] { lock.lock(); defer { lock.unlock() }; return items }
}

private final class ReplyLog: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [ProviderReply] = []
    func add(_ reply: ProviderReply) { lock.lock(); items.append(reply); lock.unlock() }
    var all: [ProviderReply] { lock.lock(); defer { lock.unlock() }; return items }
}

private struct Failure: LocalizedError {
    var errorDescription: String? { "rule on line 3 is invalid: vless://uuid@secret-host:443" }
}

/// The step between the core's start and routing being switched on: what arrived during the start reaches the core
/// first, a failure keeps routing off.
final class CoreSwitchOnTests: XCTestCase {
    private func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }

    private func startedWith(_ policies: [AppPolicy], links: String = "links", userRules: String = "") -> CoreStartedWith {
        CoreStartedWith(shareLinks: links, rules: RoutingRules.compose(policies: policies, userRules: userRules))
    }

    func testPolicyDeliveredDuringTheStartIsAppliedBeforeRoutingTurnsOn() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let strict = policy(.proxy(target: "HK"), strict: true)
        let calls = Calls()
        // The message arrives while the core starts: the core is not called, the extension enforces it at once.
        let reply = ProviderMessageHandler.process(data(.applyRouting(appPolicies: [strict], rules: "DOMAIN,a.com,DIRECT")), state: state,
                                                   reload: { _ in XCTFail("no core call while starting"); return [] },
                                                   coreStatus: { XCTFail("no core call while starting"); return nil })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(reply.status?.coreRunning, false)
        XCTAssertEqual(state.snapshot.decide(identity: alphaID, transport: .tcp, ownProcess: false).action, .close,
                       "a strict app listed during the start is closed, not sent to the core or direct")

        nonisolated(unsafe) var runningDuringReload: Bool?
        CoreSwitchOn.run(state: state, startedWith: startedWith([]),
                         reload: { rules in
                             runningDuringReload = state.snapshot.coreRunning
                             calls.add("reload \(rules.contains("DOMAIN,a.com,DIRECT"))")
                             return ["HK"]
                         },
                         apply: { _, _, _ in XCTFail("same links"); return CoreApplyResult() },
                         startMissingTargets: { XCTFail("the reload result is used"); return [] },
                         policyChanged: { _, _ in calls.add("changed") })
        XCTAssertEqual(calls.all, ["reload true", "changed"])
        XCTAssertEqual(runningDuringReload, false, "routing is still off while the update is applied")
        let snapshot = state.snapshot
        XCTAssertTrue(snapshot.coreRunning)
        XCTAssertFalse(snapshot.coreStarting)
        XCTAssertNil(snapshot.coreError)
        XCTAssertEqual(snapshot.missingTargets, ["HK"])
        XCTAssertEqual(state.takePending(), RoutingState.Pending(), "taken once")
    }

    func testNodesAndRulesArriveAtTheCoreInOneApply() {
        let state = RoutingState()
        state.setCoreStarting(true)
        state.setPendingNodes(shareLinks: "new-links")
        state.setPendingRouting(policies: [policy(.block)], userRules: "")
        let calls = Calls()
        CoreSwitchOn.run(state: state, startedWith: startedWith([], links: "old-links"),
                         reload: { _ in XCTFail("nodes changed: one apply, not two calls"); return [] },
                         apply: { links, rules, profile in
                             calls.add("apply \(links) \(rules.contains("com.alpha")) [\(profile)]")
                             return CoreApplyResult(missingTargets: ["A"], groupIssues: ["HK"])
                         },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertEqual(calls.all, ["apply new-links true []"])
        XCTAssertEqual(state.snapshot.missingTargets, ["A"])
        XCTAssertEqual(state.snapshot.groupIssues, ["HK"])
        XCTAssertTrue(state.snapshot.coreRunning)
    }

    /// The profile that arrived during the start is applied before routing is switched on, with the stored nodes and rules
    /// of the start; the rules of the policies that arrived with it are composed on top.
    func testProfileDeliveredDuringTheStartIsApplied() {
        let state = RoutingState()
        state.setCoreStarting(true)
        state.setPendingConfiguration(policies: [policy(.block)], userRules: "MATCH,DIRECT", shareLinks: "links", profile: "{\"version\":1}")
        let calls = Calls()
        nonisolated(unsafe) var runningDuringApply: Bool?
        CoreSwitchOn.run(state: state, startedWith: startedWith([], userRules: "MATCH,DIRECT"),
                         reload: { _ in XCTFail("the profile changed: apply"); return [] },
                         apply: { links, rules, profile in
                             runningDuringApply = state.snapshot.coreRunning
                             calls.add("apply \(links) \(rules.hasSuffix("MATCH,DIRECT")) \(profile)")
                             return CoreApplyResult()
                         },
                         startMissingTargets: { XCTFail("the apply result is used"); return [] }, policyChanged: { _, _ in })
        XCTAssertEqual(calls.all, ["apply links true {\"version\":1}"])
        XCTAssertEqual(runningDuringApply, false)
        XCTAssertTrue(state.snapshot.coreRunning)

        // A profile equal to the one the core started with is not pushed again.
        state.setCoreStarting(true)
        state.setPendingConfiguration(policies: [], userRules: "MATCH,DIRECT", shareLinks: "links", profile: "{\"version\":1}")
        CoreSwitchOn.run(state: state, startedWith: CoreStartedWith(shareLinks: "links", rules: RoutingRules.compose(policies: [], userRules: "MATCH,DIRECT"),
                                                                    profile: "{\"version\":1}"),
                         reload: { _ in XCTFail("same rules"); return [] },
                         apply: { _, _, _ in XCTFail("same profile"); return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertTrue(state.snapshot.coreRunning)
    }

    func testRulesOnlyChangeStillUsesReloadAndKeepsTheStartGroupIssues() {
        let state = RoutingState()
        state.setCoreStarting(true)
        state.setPendingRouting(policies: [policy(.block)], userRules: "")
        CoreSwitchOn.run(state: state, startedWith: startedWith([]), reload: { _ in ["R"] },
                         apply: { _, _, _ in XCTFail("only the rules changed"); return CoreApplyResult() },
                         startMissingTargets: { [] }, startGroupIssues: { ["台湾节点"] }, policyChanged: { _, _ in })
        XCTAssertEqual(state.snapshot.missingTargets, ["R"])
        XCTAssertEqual(state.snapshot.groupIssues, ["台湾节点"])
    }

    func testNothingPendingOrUnchangedMakesNoCoreCall() {
        let state = RoutingState()
        state.setCoreStarting(true)
        CoreSwitchOn.run(state: state, startedWith: startedWith([]), reload: { _ in XCTFail("no reload"); return [] },
                         apply: { _, _, _ in XCTFail("no apply"); return CoreApplyResult() },
                         startMissingTargets: { ["X"] }, policyChanged: { _, _ in XCTFail("nothing applied") })
        XCTAssertEqual(state.snapshot.missingTargets, ["X"])
        XCTAssertTrue(state.snapshot.coreRunning)

        // The same rules and links as the start (an update that changed nothing) are not pushed again.
        let same = [policy(.block)]
        state.setCoreStarting(true)
        state.setPendingRouting(policies: same, userRules: "")
        state.setPendingNodes(shareLinks: "links")
        CoreSwitchOn.run(state: state, startedWith: startedWith(same), reload: { _ in XCTFail("no reload"); return [] },
                         apply: { _, _, _ in XCTFail("no apply"); return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertTrue(state.snapshot.coreRunning)
    }

    func testFailedReloadKeepsRoutingOffAndSetsAnError() {
        let strict = policy(.proxy(target: "HK"), strict: true)
        let state = RoutingState(policies: [strict])
        state.setCoreStarting(true)
        state.setPendingRouting(policies: [strict], userRules: "bad")
        CoreSwitchOn.run(state: state, startedWith: startedWith([]), reload: { _ in throw Failure() },
                         apply: { _, _, _ in CoreApplyResult() }, startMissingTargets: { [] }, policyChanged: { _, _ in })
        let snapshot = state.snapshot
        XCTAssertFalse(snapshot.coreRunning)
        XCTAssertFalse(snapshot.coreStarting)
        XCTAssertEqual(snapshot.coreError, "第 3 行规则无效", "redacted: no text of the core's error")
        XCTAssertEqual(snapshot.decide(identity: alphaID, transport: .tcp, ownProcess: false).action, .close,
                       "fail closed: the strict app is not forwarded and not direct")
    }

    func testFailedApplyKeepsRoutingOffAndSkipsTheReload() {
        let state = RoutingState()
        state.setCoreStarting(true)
        state.setPendingNodes(shareLinks: "new")
        state.setPendingRouting(policies: [policy(.block)], userRules: "")
        CoreSwitchOn.run(state: state, startedWith: startedWith([], links: "old"), reload: { _ in XCTFail("no reload after a failed node update"); return [] },
                         apply: { _, _, _ in throw Failure() }, startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertFalse(state.snapshot.coreRunning)
        XCTAssertEqual(state.snapshot.coreError, "第 3 行规则无效", "redacted like a failed reload")
    }

    /// A core whose start holds its lock for a while, like the Go engine's `Start` during a geodata download: any other
    /// call blocks until it returns.
    private final class HangingCore: @unchecked Sendable {
        private let lock = NSLock()
        private let entered = DispatchSemaphore(value: 0)
        private let release = DispatchSemaphore(value: 0)
        func start() {
            lock.lock()
            entered.signal()
            release.wait()
            lock.unlock()
        }
        func waitUntilStarting() { entered.wait() }
        func finish() { release.signal() }
        func status() -> CoreStatusReport? { lock.lock(); defer { lock.unlock() }; return CoreStatusReport(running: true) }
        func call() -> [String] { lock.lock(); defer { lock.unlock() }; return [] }
    }

    func testMessagesAreHandledWhileTheCoreStartHangs() {
        let core = HangingCore()
        let queue = DispatchQueue(label: "test.routing")
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let processor = ProviderMessageProcessor(
            executor: { work in queue.async(execute: work) }, state: state,
            reload: { _ in core.call() }, updateNodes: { _ in core.call() },
            apply: { _, _, _ in _ = core.call(); return CoreApplyResult() }, coreStatus: { core.status() })
        let starter = Thread { core.start() }
        starter.start()
        core.waitUntilStarting()

        let done = expectation(description: "replies")
        done.expectedFulfillmentCount = 5
        let replyLog = ReplyLog()
        let collect: @Sendable (ProviderReply) -> Void = { reply in replyLog.add(reply); done.fulfill() }
        let block = policy(.block)
        processor.handle(data(.setRoutingPaused(true)), completion: collect)
        processor.handle(data(.applyRouting(appPolicies: [block], rules: "")), completion: collect)
        processor.handle(data(.applyNodes(shareLinks: "new-links")), completion: collect)
        processor.handle(data(.queryStatus), completion: collect)
        processor.handle(data(.setRoutingPaused(false)), completion: collect)
        // A blocked queue would time out here: the start is still hanging.
        wait(for: [done], timeout: 5)
        XCTAssertEqual(state.snapshot.paused, false)
        XCTAssertEqual(state.snapshot.index.policies, [block], "the extension enforces the new policy at once")
        XCTAssertFalse(state.snapshot.coreRunning)
        XCTAssertTrue(replyLog.all.allSatisfy { $0.status?.coreRunning == false })

        // The start returns: the switch-on runs on the same queue and applies what arrived meanwhile before routing is on.
        core.finish()
        let switched = expectation(description: "switch-on")
        nonisolated(unsafe) var order: [String] = []
        queue.async {
            CoreSwitchOn.run(state: state, startedWith: self.startedWith([], links: "old-links"),
                             reload: { _ in order.append("reload"); return [] },
                             apply: { links, _, _ in order.append("apply \(links)"); return CoreApplyResult() },
                             startMissingTargets: { [] }, policyChanged: { _, _ in })
            switched.fulfill()
        }
        wait(for: [switched], timeout: 5)
        XCTAssertEqual(order, ["apply new-links"], "nodes and rules go in one call")
        XCTAssertTrue(state.snapshot.coreRunning)
    }
}
