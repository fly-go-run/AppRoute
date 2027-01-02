import XCTest

/// AG1, 验收 · 恢复: whatever happens, a change nobody kept is taken out again, and only that change.
@MainActor
final class AgentChangesTests: XCTestCase {
    private let names = AgentNames(nodes: ["HK 01", "JP 01", "Dead"], groups: ["节点选择", "AI"])

    private func configuration() -> ProxyConfiguration {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.controllerSecret = "secret"
        configuration.shareLinks = "ss://YWVzLTI1Ni1nY206cGFzcw@hk.example.com:8388#HK%2001\nss://YWVzLTI1Ni1nY206cGFzcw@jp.example.com:8388#JP%2001"
        configuration.rules = "DOMAIN-SUFFIX,a.example,DIRECT\nDOMAIN-SUFFIX,b.example,节点选择\n\nMATCH,节点选择"
        configuration.profile = RoutingProfile(groups: [.init(name: "AI", type: .select, members: ["节点选择", "HK 01", "JP 01"])])
        configuration.policies = [policy("com.strict", .proxy(target: "AI"), strict: true), policy("com.plain", .proxy(target: "AI"))]
        return configuration
    }

    private func policy(_ id: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
    }

    private func make(_ store: AgentJournalMemory = AgentJournalMemory(), timing: AgentChanges.Timing? = nil,
                      prepare: (Host) -> Void = { _ in }) async -> (AgentChanges, Host, AgentJournalMemory) {
        let host = Host(configuration())
        prepare(host)
        var short = AgentChanges.Timing()
        short.waiting = 0.2
        short.retry = [0.01, 0.01]
        let changes = AgentChanges(host: host, store: store, timing: timing ?? short)
        await changes.recover()
        return (changes, host, store)
    }

    private func use(_ member: String) -> AgentProposal { AgentProposal(command: "use", choice: ("节点选择", member)) }

    private func addRule(_ line: String = "DOMAIN-SUFFIX,new.example,AI") -> AgentProposal {
        AgentProposal(command: "rule add", edit: { current in
            var next = current
            next.rules = line + "\n" + current.rules
            return next
        })
    }

    private func set(_ id: String, _ action: AppPolicy.Action, strict: Bool = false) -> AgentProposal {
        let policy = policy(id, action, strict: strict)
        return AgentProposal(command: "app set", edit: { current in
            var next = current
            next.policies = next.policies.map { $0.id == policy.id ? policy : $0 }
            return next
        })
    }

    private func start(_ proposal: AgentProposal, options: AgentChangeOptions = .init(), in changes: AgentChanges) async throws -> String {
        let answer = try await changes.submit(proposal, options: options, names: names)
        return try XCTUnwrap(answer["change"]?.stringValue)
    }

    private func failure(_ work: () async throws -> AgentJSON) async -> AgentFailure.Code? {
        do { _ = try await work(); return nil } catch { return (error as? AgentFailure)?.code }
    }

    private func wait(_ text: String, until condition: () -> Bool) async {
        for _ in 0..<400 where !condition() { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(condition(), text)
    }

    // MARK: The window

    func testDefaultExitOnADeadNodeComesBackWhenNobodyKeepsIt() async throws {
        let (changes, host, store) = await make()
        let answer = try await changes.submit(use("Dead"), options: .init(window: 0.1), names: names)
        XCTAssertEqual(answer["state"]?.stringValue, "pending")
        XCTAssertNotNil(answer["deadline"]?.stringValue)
        XCTAssertEqual(host.choices["节点选择"], "Dead")
        XCTAssertEqual(store.journal.active?.state, .pending)
        await wait("taken back") { changes.active == nil }
        XCTAssertEqual(host.choices["节点选择"], "HK 01")
        XCTAssertNil(store.journal.active)
        XCTAssertEqual(host.events.map(\.outcome), [.reverted])
    }

    func testOldConnectionsProveNothing() async throws {
        let (changes, host, _) = await make { $0.dead = ["Dead"] }
        let id = try await start(use("Dead"), in: changes)
        var code = await failure { try await changes.keep(id, verify: []) }
        XCTAssertEqual(code, .verifyFailed)
        XCTAssertEqual(changes.active?.state, .pending)
        // The exit answers, the agent's own API does not.
        host.dead = []
        host.verdicts = ["api.example.com": .targetFailed]
        code = await failure { try await changes.keep(id, verify: ["api.example.com"]) }
        XCTAssertEqual(code, .verifyFailed)
        host.verdicts = [:]
        let kept = try await changes.keep(id, verify: ["api.example.com"])
        XCTAssertEqual(kept["state"]?.stringValue, "kept")
        XCTAssertNil(changes.active)
        XCTAssertEqual(host.choices["节点选择"], "Dead")
        XCTAssertTrue(changes.canUndo(id))
    }

    func testTheWindowClosesWhileKeepIsStillChecking() async throws {
        let (changes, host, _) = await make { $0.checkDelay = .milliseconds(300) }
        let id = try await start(use("JP 01"), options: .init(window: 0.1), in: changes)
        let code = await failure { try await changes.keep(id, verify: []) }
        XCTAssertEqual(code, .conflict)
        XCTAssertEqual(host.choices["节点选择"], "HK 01")
        XCTAssertFalse(changes.canUndo(id))
    }

    func testOnlyOneChangeWaits() async throws {
        let (changes, _, _) = await make()
        let id = try await start(addRule(), in: changes)
        let code = await failure { try await changes.submit(use("JP 01"), names: names) }
        XCTAssertEqual(code, .busy)
        // A dry run changes nothing, so it may.
        let dry = try await changes.submit(use("JP 01"), options: .init(isDryRun: true), names: names)
        XCTAssertEqual(dry["touchesTraffic"]?.boolValue, true)
        await changes.revert(id)
        _ = try await changes.submit(use("JP 01"), names: names)
    }

    // MARK: The owner edits meanwhile

    func testTheOwnersOtherEditsStay() async throws {
        let (changes, host, _) = await make()
        let before = host.configuration
        let id = try await start(addRule(), in: changes)
        host.configuration.rules = "DOMAIN,mine.example,DIRECT\n" + host.configuration.rules
        host.configuration.policies.append(policy("com.mine", .block))
        host.configuration.outboundMode = .global
        let result = await changes.revert(id)
        XCTAssertEqual(try result.get(), [])
        XCTAssertEqual(host.configuration.rules, "DOMAIN,mine.example,DIRECT\n" + before.rules)
        XCTAssertEqual(host.configuration.policies.count, before.policies.count + 1)
        XCTAssertEqual(host.configuration.outboundMode, .global)
    }

    func testTheOwnersVersionOfTheSameThingStaysAsAConflict() async throws {
        let (changes, host, _) = await make()
        var id = try await start(addRule(), in: changes)
        let edited = host.configuration.rules.replacingOccurrences(of: "new.example,AI", with: "new.example,REJECT")
        host.configuration.rules = edited
        var result = await changes.revert(id)
        XCTAssertEqual(try result.get(), [.rules])
        XCTAssertEqual(host.configuration.rules, edited)
        XCTAssertEqual(host.events.last?.conflicts, [.rules])

        id = try await start(use("JP 01"), in: changes)
        host.choices["节点选择"] = "AI"
        result = await changes.revert(id)
        XCTAssertEqual(try result.get(), [.choice])
        XCTAssertEqual(host.choices["节点选择"], "AI")
    }

    // MARK: The app goes away

    func testQuittingTakesItBackFirst() async throws {
        let (changes, host, store) = await make()
        let before = host.configuration
        _ = try await changes.submit(addRule(), names: names)
        XCTAssertTrue(changes.hasUnfinished)
        await changes.prepareToQuit()
        XCTAssertEqual(host.configuration, before)
        XCTAssertNil(store.journal.active)
        XCTAssertFalse(changes.hasUnfinished)
    }

    func testQuittingInTheMiddleOfAnApplyTakesItBack() async throws {
        let (changes, host, _) = await make { $0.commitDelay = .milliseconds(100) }
        let before = host.configuration
        let work = Task { await failure { try await changes.submit(addRule(), names: names) } }
        await wait("applying") { changes.active?.state == .applying }
        await changes.prepareToQuit()
        XCTAssertEqual(host.configuration, before)
        let code = await work.value
        XCTAssertEqual(code, .conflict)
    }

    func testACrashIsMadeGoodAtTheNextLaunch() async throws {
        let (changes, host, store) = await make()
        let before = host.configuration
        _ = try await changes.submit(addRule(), names: names)
        // The process is gone; the stored configuration and the journal are what the next one finds.
        let next = Host(host.configuration)
        let restarted = AgentChanges(host: next, store: store)
        XCTAssertEqual(next.holds, [true], "nothing may be uploaded before it is taken back")
        let code = await failure { try await restarted.submit(use("JP 01"), names: names) }
        XCTAssertEqual(code, .busy)
        await restarted.recover()
        XCTAssertEqual(next.configuration, before)
        XCTAssertEqual(next.holds, [true, false])
        XCTAssertNil(store.journal.active)
        _ = changes
    }

    func testACrashBeforeTheApplyLeavesNothingToTakeBack() async throws {
        let store = AgentJournalMemory()
        var after = configuration()
        after.rules = "DOMAIN,x.example,AI\n" + after.rules
        store.journal.active = AgentChange(id: "c1", command: "rule add", at: Date(), state: .applying, patch: AgentPatch(from: configuration(), to: after))
        let (changes, host, _) = await make(store)
        XCTAssertEqual(host.configuration, configuration())
        XCTAssertNil(changes.active)
    }

    // MARK: iCloud

    func testNothingIsUploadedUntilKept() async throws {
        let (changes, host, _) = await make()
        host.onCommit = { XCTAssertEqual(host.holds.last, true, "held before the change is stored") }
        let id = try await start(addRule(), in: changes)
        XCTAssertEqual(host.holds, [true])
        _ = try await changes.keep(id, verify: [])
        XCTAssertEqual(host.holds, [true, false])
    }

    // MARK: Strict apps

    func testAStrictAppNeverGoesDirect() async throws {
        let (changes, host, _) = await make()
        let strict = host.configuration.policies[0]
        host.onCommit = {
            XCTAssertEqual(host.configuration.policies.first { $0.id == strict.id }?.strict, true)
            let rules = RoutingRules.compose(policies: host.configuration.policies, userRules: host.configuration.rules, mode: host.configuration.outboundMode)
            XCTAssertFalse(rules.components(separatedBy: "\n").contains { $0.contains("com.strict") && $0.hasSuffix("DIRECT") })
        }
        for proposal in [addRule(), set("com.strict", .proxy(target: "HK 01"), strict: true), set("com.plain", .block)] {
            let id = try await start(proposal, in: changes)
            await changes.revert(id)
        }
        XCTAssertEqual(host.commits, 6)
        // Taking the protection away is the owner's call, whichever way it is asked for.
        for action in [AppPolicy.Action.proxy(target: "AI"), .direct, .block] {
            let dry = try await changes.submit(set("com.strict", action), options: .init(isDryRun: true), names: names)
            XCTAssertEqual(dry["needsConfirmation"]?.arrayValue?.contains("less_strict"), true)
        }
    }

    // MARK: Confirmation

    func testNoOrNoAnswerChangesNothing() async throws {
        let (changes, host, store) = await make()
        let before = host.configuration
        var mode = AgentProposal(command: "mode")
        mode.edit = { var next = $0; next.outboundMode = .direct; return next }
        // Nobody answers.
        var code = await failure { try await changes.submit(mode, names: names) }
        XCTAssertEqual(code, .declined)
        // The owner says no.
        let work = Task { await failure { try await changes.submit(mode, names: names) } }
        await wait("asked") { changes.asking != nil }
        let other = await failure { try await changes.submit(addRule(), names: names) }
        XCTAssertEqual(other, .busy, "one question at a time")
        changes.respond(to: changes.asking!.id, allow: false)
        code = await work.value
        XCTAssertEqual(code, .declined)
        XCTAssertEqual(host.configuration, before)
        XCTAssertEqual(host.commits, 0)
        XCTAssertNil(store.journal.active)
        XCTAssertEqual(host.events.map(\.outcome), [.declined, .declined])
    }

    func testAYesStillHasAWindow() async throws {
        let (changes, host, _) = await make()
        let proposal = set("com.plain", .direct)
        let code = await failure { try await changes.submit(proposal, options: .init(window: 0.2, waits: false), names: names) }
        XCTAssertEqual(code, .needsConfirmation)
        let id = try XCTUnwrap(changes.asking?.id)
        let early = await failure { try await changes.keep(id, verify: []) }
        XCTAssertEqual(early, .needsConfirmation, "keep is no way around the question")
        changes.respond(to: id, allow: true)
        await wait("applied") { changes.active?.state == .pending }
        XCTAssertEqual(host.configuration.policies.last?.action, .direct)
        await wait("taken back") { changes.active == nil }
        XCTAssertEqual(host.configuration.policies.last?.action, .proxy(target: "AI"))
    }

    // MARK: Refusals

    func testARefusedConfigurationIsNotStoredAndNothingWaits() async throws {
        let (changes, host, store) = await make()
        let before = host.configuration
        host.refusal = "第 1 行规则无效"
        let code = await failure { try await changes.submit(addRule(), names: names) }
        XCTAssertEqual(code, .invalidRule)
        XCTAssertEqual(host.configuration, before)
        XCTAssertNil(changes.active)
        XCTAssertNil(store.journal.active)
        XCTAssertEqual(host.holds.last, false)
        host.refusal = nil
        _ = try await changes.submit(addRule(), names: names)
    }

    func testAVersionTheCoreDidNotTakeIsTakenOut() async throws {
        let (changes, host, _) = await make { $0.notApplied = "系统扩展没有回答" }
        let before = host.configuration
        let code = await failure { try await changes.submit(addRule(), names: names) }
        XCTAssertEqual(code, .invalidRule)
        XCTAssertEqual(host.configuration, before)
    }

    func testNothingIsAppliedThatCannotBeWrittenDown() async throws {
        let store = FailingStore()
        let host = Host(configuration())
        let changes = AgentChanges(host: host, store: store)
        await changes.recover()
        let code = await failure { try await changes.submit(addRule(), names: names) }
        XCTAssertEqual(code, .noResponse)
        XCTAssertEqual(host.configuration, configuration())
    }

    // MARK: Undo

    func testUndoOnlyWhatNobodyTouchedSince() async throws {
        let (changes, host, _) = await make()
        let before = host.configuration
        let id = try await start(addRule(), in: changes)
        _ = try await changes.keep(id, verify: [])
        let kept = host.configuration
        host.configuration.rules = kept.rules.replacingOccurrences(of: "new.example,AI", with: "new.example,REJECT")
        do { _ = try await changes.undoing(id, caller: nil); XCTFail("edited since") } catch { XCTAssertEqual(error.code, .conflict) }
        let refused = await changes.undoByOwner(id)
        XCTAssertNotNil(refused)
        host.configuration = kept
        let undo = try await changes.undoing(id, caller: nil)
        let second = try await start(undo, in: changes)
        XCTAssertEqual(host.configuration, before)
        XCTAssertEqual(changes.active?.state, .pending, "an undo touches traffic too")
        _ = try await changes.keep(second, verify: [])
        XCTAssertFalse(changes.canUndo(id))
        let owner = await changes.undoByOwner(second)
        XCTAssertNil(owner)
        XCTAssertEqual(host.configuration, kept)
    }

    func testWhileOffThereIsNothingToProtect() async throws {
        let (changes, host, _) = await make { $0.isOn = false }
        let answer = try await changes.submit(addRule(), names: names)
        XCTAssertEqual(answer["state"]?.stringValue, "kept")
        XCTAssertNil(changes.active)
        XCTAssertEqual(host.holds.last, false)
    }
}

@MainActor
private final class FailingStore: AgentChangeStore {
    func load() -> AgentJournal { AgentJournal() }
    func save(_ journal: AgentJournal) throws { if journal.active != nil { throw CocoaError(.fileWriteOutOfSpace) } }
}

@MainActor
private final class Host: AgentChangeHost {
    var configuration: ProxyConfiguration
    var choices = ["节点选择": "HK 01", "AI": "节点选择"]
    var isOn = true
    var isServing = true
    var dead = Set<String>()
    var verdicts: [String: AgentVerdict] = [:]
    var refusal: String?
    var notApplied: String?
    var checkDelay = Duration.zero
    var commitDelay = Duration.zero
    var onCommit = {}
    private(set) var commits = 0
    private(set) var holds: [Bool] = []
    private(set) var events: [AgentChangeEvent] = []

    init(_ configuration: ProxyConfiguration) { self.configuration = configuration }

    func chosen() async -> [String: String] { choices }

    func commit(_ edit: @escaping (ProxyConfiguration) -> ProxyConfiguration?) async -> AgentCommit {
        guard let next = edit(configuration) else { return .abandoned }
        try? await Task.sleep(for: commitDelay)
        if let refusal { return .refused(refusal) }
        configuration = next
        commits += 1
        onCommit()
        defer { notApplied = nil }
        return notApplied.map(AgentCommit.notApplied) ?? .stored
    }

    func choose(_ member: String, in group: String) async -> String? {
        choices[group] = member
        return nil
    }

    func preview(_ configuration: ProxyConfiguration, choosing: [String: String]) async -> Result<CandidatePreview, CandidateRefusal>? {
        .success(CandidatePreview(sampled: 1))
    }

    func answers(_ exit: String) async -> Bool {
        try? await Task.sleep(for: checkDelay)
        return !dead.contains(exit)
    }

    func verdict(on host: String) async -> AgentVerdict? { verdicts[host] ?? .reachable }
    func holdSync(_ held: Bool) { holds.append(held) }
    func record(_ event: AgentChangeEvent) { events.append(event) }
}
