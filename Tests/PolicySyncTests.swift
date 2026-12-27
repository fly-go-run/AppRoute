import XCTest

@MainActor
private final class Gate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var isOpen = false

    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { continuation = $0 }
    }

    func open() {
        isOpen = true
        continuation?.resume()
        continuation = nil
    }
}

@MainActor
private final class Recorder {
    var saves: [[AppPolicy]] = []
    /// The pause state each save was asked to write.
    var savedPaused: [Bool] = []
    var sends: [(policies: [AppPolicy], rules: String)] = []
    var rollbacks: [[AppPolicy]] = []
    var applied: [[String]] = []
    var reports: [String] = []
    var delivery = PolicySync.Delivery.now
    var rules = "MATCH,DIRECT"
    var reply: Data? = try? JSONEncoder().encode(ProviderReply(ok: true, error: nil, missingTargets: []))
    var failSaves: Set<Int> = []
    /// Called inside `save` with the 1-based save number, to delay it.
    var beforeSave: (Int) async -> Void = { _ in }

    struct SaveFailure: Error {}

    func hooks() -> PolicySync.Hooks {
        .init(
            save: { [self] policies, paused in
                saves.append(policies)
                savedPaused.append(paused)
                let number = saves.count
                await beforeSave(number)
                if failSaves.contains(number) { throw SaveFailure() }
                return rules
            },
            delivery: { [self] in delivery },
            currentRules: { [self] in rules },
            send: { [self] policies, rules in
                sends.append((policies, rules))
                return reply
            },
            rollback: { [self] in rollbacks.append($0) },
            applied: { [self] in applied.append($0) },
            report: { [self] in reports.append($0) })
    }
}

@MainActor
final class PolicySyncTests: XCTestCase {
    private func policy(_ id: String, _ action: AppPolicy.Action) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action)
    }

    private func settle() async {
        for _ in 0..<20 { await Task.yield() }
    }

    func testEditsAreSavedInOrderEachWithItsOwnSnapshot() async {
        let recorder = Recorder()
        let gate = Gate()
        recorder.beforeSave = { number in if number == 1 { await gate.wait() } }
        let sync = PolicySync(hooks: recorder.hooks())
        let first = [policy("a", .direct)]
        let second = first + [policy("b", .block)]

        sync.submit(first)
        sync.submit(second)
        await settle()
        XCTAssertEqual(recorder.saves, [first], "the second save waits for the delayed first one")
        XCTAssertTrue(recorder.sends.isEmpty)
        XCTAssertEqual(sync.persisted, [], "nothing is persisted before its save finished")

        gate.open()
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.saves, [first, second])
        XCTAssertEqual(recorder.sends.map(\.policies), [first, second], "each send carries its own snapshot")
        XCTAssertEqual(sync.persisted, second)
        XCTAssertTrue(recorder.rollbacks.isEmpty)
    }

    func testFailedOlderSaveDoesNotRollBackOrOverwriteANewerEdit() async {
        let recorder = Recorder()
        let gate = Gate()
        recorder.failSaves = [1]
        recorder.beforeSave = { number in if number == 1 { await gate.wait() } }
        let sync = PolicySync(persisted: [policy("old", .direct)], hooks: recorder.hooks())
        let first = [policy("a", .direct)]
        let second = [policy("a", .direct), policy("b", .block)]

        sync.submit(first)
        sync.submit(second)
        gate.open()
        await sync.waitUntilIdle()

        XCTAssertTrue(recorder.rollbacks.isEmpty, "a newer edit is queued, so the list must stay as the owner left it")
        XCTAssertEqual(recorder.saves, [first, second])
        XCTAssertEqual(sync.persisted, second)
        XCTAssertEqual(recorder.sends.map(\.policies), [second], "the failed edit is never sent")
        XCTAssertEqual(recorder.reports.count, 1)
    }

    func testFailedNewestSaveRollsBackToWhatIsStoredAndMarksNothingPersisted() async {
        let recorder = Recorder()
        recorder.failSaves = [2]
        let stored = [policy("a", .direct)]
        let sync = PolicySync(persisted: stored, hooks: recorder.hooks())
        let first = stored + [policy("b", .block)]
        let second = first + [policy("c", .direct)]

        sync.submit(first)
        await sync.waitUntilIdle()
        sync.submit(second)
        await sync.waitUntilIdle()

        XCTAssertEqual(recorder.rollbacks, [first], "back to the last version that was really saved")
        XCTAssertEqual(sync.persisted, first)
        XCTAssertEqual(recorder.sends.map(\.policies), [first])
        XCTAssertEqual(recorder.reports.count, 1)
    }

    func testNothingIsSentWhileTheProxyIsStoppedAndRulesComeFromTheSave() async {
        let recorder = Recorder()
        recorder.delivery = .never
        let sync = PolicySync(hooks: recorder.hooks())
        sync.submit([policy("a", .direct)])
        await sync.waitUntilIdle()
        XCTAssertTrue(recorder.sends.isEmpty)
        XCTAssertFalse(sync.unsent)

        recorder.delivery = .now
        recorder.rules = "MATCH,节点选择"
        sync.submit([policy("a", .block)])
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.sends.first?.rules, "MATCH,节点选择")
    }

    func testEditSavedWhileConnectingIsSentOnceConnected() async {
        let recorder = Recorder()
        recorder.delivery = .later
        recorder.reply = try? JSONEncoder().encode(ProviderReply(ok: true, error: nil, missingTargets: ["旧组"]))
        let sync = PolicySync(hooks: recorder.hooks())
        let edited = [policy("a", .proxy(target: "旧组"))]

        sync.submit(edited)
        await sync.waitUntilIdle()
        XCTAssertTrue(recorder.sends.isEmpty)
        XCTAssertTrue(sync.unsent)

        recorder.delivery = .now
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.sends.map(\.policies), [edited])
        XCTAssertEqual(recorder.applied, [["旧组"]], "the reply restores the missing-target marks")
        XCTAssertFalse(sync.unsent)
    }

    func testConnectedSendsStoredPoliciesOnlyWhenThereAreSome() async {
        let recorder = Recorder()
        let empty = PolicySync(hooks: recorder.hooks())
        empty.connected()
        await empty.waitUntilIdle()
        XCTAssertTrue(recorder.sends.isEmpty)

        let stored = [policy("a", .block)]
        let sync = PolicySync(persisted: stored, hooks: recorder.hooks())
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.sends.map(\.policies), [stored])
        XCTAssertEqual(recorder.sends.first?.rules, "MATCH,DIRECT")
    }

    func testRejectedOrUnansweredMessagesAreReportedAndKeptForRetry() async {
        let recorder = Recorder()
        recorder.reply = try? JSONEncoder().encode(ProviderReply(ok: false, error: "规则无效"))
        let sync = PolicySync(hooks: recorder.hooks())
        sync.submit([policy("a", .direct)])
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.reports, ["已保存，但没有生效：规则无效"])
        XCTAssertEqual(sync.persisted, [policy("a", .direct)])
    }

    func testRejectedRemovalOfAllPoliciesRetriesAndDoesNotMarkItApplied() async {
        let recorder = Recorder()
        recorder.reply = try? JSONEncoder().encode(ProviderReply(ok: false, error: "无法识别的消息"))
        let sync = PolicySync(persisted: [policy("a", .block)], hooks: recorder.hooks())
        sync.submit([])
        await sync.waitUntilIdle()
        XCTAssertTrue(sync.unsent)
        XCTAssertTrue(recorder.applied.isEmpty)
        recorder.reply = try? JSONEncoder().encode(ProviderReply(ok: true, error: nil))
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.sends.map(\.policies), [[], []])
        XCTAssertFalse(sync.unsent)
    }

    func testPolicyEditsPreserveTheStoredPauseFlagUntilStartClearsIt() async {
        let recorder = Recorder()
        let sync = PolicySync(persistedPaused: true, hooks: recorder.hooks())
        let first = [policy("a", .direct)]
        sync.submit(first)
        await sync.waitUntilIdle()
        sync.resetPersistedPaused(false)
        sync.submit([])
        await sync.waitUntilIdle()
        XCTAssertEqual(recorder.savedPaused, [true, false])
        XCTAssertEqual(recorder.saves, [first, []])
        XCTAssertTrue(sync.isSettled)
    }

    // MARK: One commit at a time

    /// An import in flight, a mode chosen meanwhile: the mode is applied on top of the import's result, so what is stored and what
    /// runs is the last choice (`ProxyController.setOutboundMode` and `save` both run through `serial`).
    func testASlowCommitIsFinishedBeforeTheNextOneAndTheNextBuildsOnIt() async {
        final class Stored { var profile = "old"; var mode = "rule"; var log: [String] = [] }
        let stored = Stored()
        let sync = PolicySync(hooks: Recorder().hooks())
        let gate = Gate()
        let importing = Task { @MainActor in
            await sync.serial {
                stored.log.append("import start")
                await gate.wait()
                stored.profile = "imported"
                stored.log.append("import stored")
            }
        }
        await settle()
        let switching = Task { @MainActor in
            await sync.serial {
                // Built from the stored state of this moment, not of the moment the owner tapped.
                let snapshot = (stored.profile, "direct")
                stored.profile = snapshot.0
                stored.mode = snapshot.1
                stored.log.append("mode stored")
            }
        }
        await settle()
        XCTAssertEqual(stored.log, ["import start"], "the mode waits for the import")
        gate.open()
        await importing.value
        await switching.value
        XCTAssertEqual(stored.log, ["import start", "import stored", "mode stored"])
        XCTAssertEqual(stored.profile, "imported")
        XCTAssertEqual(stored.mode, "direct", "the last choice is the one stored")
    }

    func testSerialReturnsTheBodysResultAndKeepsOrderWithPolicySaves() async {
        let recorder = Recorder()
        let sync = PolicySync(hooks: recorder.hooks())
        sync.submit([policy("a", .direct)])
        let seen: Int = await sync.serial { recorder.saves.count }
        XCTAssertEqual(seen, 1, "queued policy saves finish first")
    }
}
