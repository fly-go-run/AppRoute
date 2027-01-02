import Foundation

/// One change a command asks for. `edit` runs on the configuration as it is when the change is made, which may be later than when it was
/// asked for.
struct AgentProposal {
    var command: String
    var caller: String?
    var edit: (ProxyConfiguration) throws(AgentFailure) -> ProxyConfiguration = { $0 }
    /// A member to choose in a group: kept by the core, not by the configuration.
    var choice: (group: String, member: String)?
    var rename: AgentPatch.Pair<String>?
    /// Work that needs the network and so waits for the owner's yes (reading a new rule set); the edit may use what it found.
    var prepare: (() async throws(AgentFailure) -> Void)?
    /// The kept change this one undoes.
    var undoes: String?
}

struct AgentFact: Equatable, Sendable {
    var label: String
    var value: String
}

struct AgentChangeOptions: Equatable, Sendable {
    var isDryRun = false
    var window = TimeInterval(AgentWriteOptions().window)
    var waits = true
}

/// What the owner is asked. One at a time.
struct AgentConfirmation: Equatable, Identifiable, Sendable {
    var id: String
    var command: String
    var caller: String?
    var facts: [AgentFact]
    var concerns: [AgentEffect.Concern]
}

enum AgentCommit: Equatable, Sendable {
    case stored
    /// Stored, and the running core did not take it.
    case notApplied(String)
    /// Nothing changed.
    case refused(String)
    /// The edit had nothing to do.
    case abandoned
}

/// The app, as far as a change needs it.
@MainActor
protocol AgentChangeHost: AnyObject, Sendable {
    var configuration: ProxyConfiguration { get }
    /// Traffic goes through Rabbo.
    var isOn: Bool { get }
    /// The core answers.
    var isServing: Bool { get }
    /// The member each group is on now.
    func chosen() async -> [String: String]
    /// Runs `edit` on the commit queue and applies its result as one version; nil abandons it.
    func commit(_ edit: @escaping (ProxyConfiguration) -> ProxyConfiguration?) async -> AgentCommit
    /// Returns why not, or nil.
    func choose(_ member: String, in group: String) async -> String?
    /// nil: no answer.
    func preview(_ configuration: ProxyConfiguration, choosing: [String: String]) async -> Result<CandidatePreview, CandidateRefusal>?
    /// A new connection through a node or group gets an answer.
    func answers(_ exit: String) async -> Bool
    func verdict(on host: String) async -> AgentVerdict?
    /// iCloud: nothing is sent or taken while held. Letting go syncs.
    func holdSync(_ held: Bool)
    func record(_ event: AgentChangeEvent)
}

struct AgentChangeEvent: Equatable, Sendable {
    enum Outcome: String, Sendable { case kept, reverted, declined, failed }
    var id: String
    var command: String
    var caller: String?
    var outcome: Outcome
    var conflicts: [AgentPatch.Part] = []
}

/// Changes made by command (AG1, 提交与自动恢复). One at a time; each that touches traffic is taken back unless it is kept, whatever
/// happens to the agent, its network or this app.
@MainActor
final class AgentChanges: ObservableObject {
    /// How long the owner has, with a command waiting and without.
    struct Timing: Sendable {
        var waiting: TimeInterval = 120
        var notWaiting: TimeInterval = 600
        var retry: [TimeInterval] = [1, 2, 5, 5, 10, 15, 30, 30, 30]
    }

    enum Outcome: String, Sendable { case kept, reverted, declined, failed }

    @Published private(set) var asking: AgentConfirmation?
    @Published private(set) var active: AgentChange?
    @Published private(set) var history: [AgentChange] = []

    private let host: any AgentChangeHost
    private let store: any AgentChangeStore
    private let timing: Timing
    /// From asking to done: the one change there may be.
    private var busyWith: String?
    private var answer: ((Bool) -> Void)?
    /// Answered before the question was waiting for it.
    private var early: Bool?
    private var applying: Task<Void, Never>?
    private var taking: Task<Result<[AgentPatch.Part], AgentFailure>, Never>?
    private var timer: Task<Void, Never>?
    private var unread = false
    private var outcomes: [String: Outcome] = [:]
    private var hasRecovered = false

    init(host: any AgentChangeHost, store: any AgentChangeStore, timing: Timing = Timing()) {
        self.host = host
        self.store = store
        self.timing = timing
        load()
    }

    private func load() {
        do {
            let journal = try store.load()
            unread = false
            active = journal.active
            history = journal.history
            busyWith = active?.id
        } catch {
            unread = true
        }
        if active != nil || unread { host.holdSync(true) }
    }

    // MARK: Asking for a change

    /// Returns what happened as the command's `data`.
    func submit(_ proposal: AgentProposal, options: AgentChangeOptions = .init(), names: AgentNames) async throws(AgentFailure) -> AgentJSON {
        let plan = try await plan(proposal, names: names)
        guard !plan.patch.isEmpty else { return ["changed": false] }
        if options.isDryRun { return .object(plan.members) }
        guard busyWith == nil, !unread, hasRecovered else { throw busy }
        let id = AgentChange.newID()
        busyWith = id
        guard !plan.concerns.isEmpty else {
            defer { settle(id) }
            return try await run(proposal, id: id, plan: plan, options: options, names: names)
        }
        asking = AgentConfirmation(id: id, command: proposal.command, caller: proposal.caller, facts: AgentChangeAnswers.facts(plan.patch), concerns: plan.concerns)
        let work = Task { () -> Result<AgentJSON, AgentFailure> in
            defer { settle(id) }
            do throws(AgentFailure) {
                try await confirm(id, proposal: proposal, limit: options.waits ? timing.waiting : timing.notWaiting)
                return .success(try await run(proposal, id: id, plan: plan, options: options, names: names))
            } catch {
                return .failure(error)
            }
        }
        guard options.waits else {
            throw AgentFailure(code: .needsConfirmation, message: "等用户在 Rabbo 里确认", hint: "用 rabbo status 查看结果；确认后要在期限内 keep", change: id)
        }
        return try await work.value.get()
    }

    private var busy: AgentFailure {
        let id = busyWith
        let hint = asking != nil ? "等用户在 Rabbo 里确认" : id.map { "先运行 rabbo keep \($0) 或 rabbo revert \($0)" } ?? "稍后再试"
        return AgentFailure(code: .busy, message: "上一项改动还没结束", hint: hint, change: id)
    }

    /// The change is over unless it waits to be kept.
    private func settle(_ id: String) {
        if busyWith == id, active?.id != id { busyWith = nil }
    }

    private struct Plan {
        var patch: AgentPatch
        var concerns: [AgentEffect.Concern]
        var touchesTraffic: Bool
        var preview: CandidatePreview?
        var members: [AgentJSON.Member]
    }

    /// The change worked out on the configuration as it is now, and nothing applied.
    private func plan(_ proposal: AgentProposal, names: AgentNames) async throws(AgentFailure) -> Plan {
        guard !host.isOn || host.isServing else {
            throw AgentFailure(code: .notRunning, message: "内核未运行", hint: "运行 rabbo status 查看原因")
        }
        let before = host.configuration, chosen = await host.chosen()
        let after = try proposal.edit(before)
        let patch = Self.patch(proposal, from: before, to: after, chosen: chosen)
        guard patch.isEmpty || patch.restores(before, from: after) else {
            throw AgentFailure(code: .conflict, message: "这项改动无法自动撤回，所以没有执行", hint: "请用户在 Rabbo 里修改")
        }
        let concerns = AgentEffect.concerns(patch, before: before, after: after, chosen: chosen)
        let touches = host.isOn && AgentEffect.touchesTraffic(patch, before: before, after: after, chosen: chosen)
        var preview: CandidatePreview?
        // A source that is not downloaded yet says nothing, but the configuration around it still has to compile.
        if host.isOn, !patch.isEmpty {
            switch await host.preview(after, choosing: patch.choice.map { [$0.group: $0.after] } ?? [:]) {
            case let .success(result)?: preview = result
            case let .failure(refusal)?:
                throw AgentFailure(code: .invalidRule, message: AgentText.clean(refusal.text), hint: "没有任何改动生效")
            case nil: throw AgentFailure(code: .noResponse, message: "系统扩展没有回答，没有改动", hint: "运行 rabbo status 查看状态")
            }
        }
        let members: [AgentJSON.Member] = [
            .init(key: "changed", value: .bool(!patch.isEmpty)),
            .init(key: "changes", value: AgentChangeAnswers.changes(patch, names: names)),
            .init(key: "needsConfirmation", value: .strings(concerns.map(\.rawValue))),
            .init(key: "touchesTraffic", value: .bool(touches)),
            .init(key: "preview", value: preview.map { AgentChangeAnswers.preview($0, names: names) } ?? .null),
        ]
        return Plan(patch: patch, concerns: concerns, touchesTraffic: touches, preview: preview, members: members)
    }

    private static func patch(_ proposal: AgentProposal, from before: ProxyConfiguration, to after: ProxyConfiguration, chosen: [String: String]) -> AgentPatch {
        AgentPatch(from: before, to: after,
                   choice: proposal.choice.map { .init(group: $0.group, before: chosen[$0.group], after: $0.member) }, rename: proposal.rename)
    }

    // MARK: The owner's yes

    private func confirm(_ id: String, proposal: AgentProposal, limit: TimeInterval) async throws(AgentFailure) {
        let timeout = Task { [weak self] in
            try await Task.sleep(for: .seconds(limit), clock: .continuous)
            self?.respond(to: id, allow: false)
        }
        let allowed = await withCheckedContinuation { continuation in
            if let early { continuation.resume(returning: early) } else { answer = { continuation.resume(returning: $0) } }
            early = nil
        }
        timeout.cancel()
        guard allowed else {
            finish(id, command: proposal.command, caller: proposal.caller, outcome: .declined)
            throw AgentFailure(code: .declined, message: "用户没有同意，没有改动", hint: "不要重试；先问用户", change: id)
        }
    }

    /// The owner's answer, or none in time. Only the app calls this: no command leads here.
    func respond(to id: String, allow: Bool) {
        guard asking?.id == id else { return }
        asking = nil
        guard let answer else { return early = allow }
        self.answer = nil
        answer(allow)
    }

    // MARK: Applying

    private func run(_ proposal: AgentProposal, id: String, plan: Plan, options: AgentChangeOptions, names: AgentNames) async throws(AgentFailure) -> AgentJSON {
        var failure: AgentFailure?
        let work = Task { do throws(AgentFailure) { try await apply(proposal, id: id, plan: plan, window: options.window) } catch { failure = error } }
        applying = work
        await work.value
        applying = nil
        if let failure { throw failure }
        // Quitting or the owner took it back while it was being applied.
        if let taking {
            _ = await taking.value
            throw AgentFailure(code: .conflict, message: "改动已经撤回", hint: nil, change: id)
        }
        let change = active?.id == id ? active : history.last { $0.id == id }
        return .object([
            .init(key: "change", value: .string(id)),
            .init(key: "state", value: .string(change?.state == .pending ? "pending" : "kept")),
            .init(key: "deadline", value: .date(change?.state == .pending ? change?.deadline : nil)),
        ] + plan.members)
    }

    private func apply(_ proposal: AgentProposal, id: String, plan: Plan, window: TimeInterval) async throws(AgentFailure) {
        if let prepare = proposal.prepare { try await prepare() }
        let chosen = await host.chosen()
        var refusal: AgentFailure?
        host.holdSync(true)
        // The change is measured on the commit queue, against exactly what it replaces, and written down before it is applied.
        func write(_ patch: AgentPatch, from before: ProxyConfiguration, to after: ProxyConfiguration) -> Bool {
            guard Set(AgentEffect.concerns(patch, before: before, after: after, chosen: chosen)).isSubset(of: plan.concerns) else {
                refusal = AgentFailure(code: .conflict, message: "配置刚刚变了，没有改动", hint: "重新运行这条命令")
                return false
            }
            let change = AgentChange(id: id, command: proposal.command, caller: proposal.caller, at: Date(), state: .applying, patch: patch,
                                     exits: [], hasSecrets: !patch.secrets.isEmpty)
            do {
                try store.save(AgentJournal(active: change, history: history))
                active = change
                return true
            } catch {
                refusal = AgentFailure(code: .noResponse, message: "无法保存撤回所需的信息，没有改动", hint: "让用户检查磁盘空间和钥匙串")
                return false
            }
        }
        var result = AgentCommit.abandoned
        if !plan.patch.changesNothingStored {
            result = await host.commit { [self] current in
                let after: ProxyConfiguration
                do throws(AgentFailure) { after = try proposal.edit(current) } catch {
                    refusal = error
                    return nil
                }
                return write(Self.patch(proposal, from: current, to: after, chosen: chosen), from: current, to: after) ? after : nil
            }
        } else if let choice = plan.patch.choice {
            _ = write(AgentPatch(from: host.configuration, to: host.configuration,
                                 choice: .init(group: choice.group, before: chosen[choice.group], after: choice.after)),
                      from: host.configuration, to: host.configuration)
        }
        if refusal == nil {
            switch result {
            case .stored, .abandoned: break
            case let .notApplied(text), let .refused(text):
                refusal = AgentFailure(code: .invalidRule, message: AgentText.clean(text), hint: "没有任何改动生效")
            }
        }
        if refusal == nil, let choice = active?.patch.choice, let text = await host.choose(choice.after, in: choice.group) {
            refusal = AgentFailure(code: .noResponse, message: AgentText.clean(text), hint: "没有任何改动生效")
        }
        if let refusal {
            if let change = active, change.id == id {
                await finishTaking(change)
            }
            host.holdSync(false)
            throw refusal
        }
        guard var change = active, change.id == id else { return host.holdSync(false) }
        change.at = Date()
        guard plan.touchesTraffic else {
            keep(change, undoes: proposal.undoes)
            return
        }
        change.state = .pending
        change.deadline = change.at.addingTimeInterval(window)
        change.exits = Self.exits(change.patch, after: host.configuration, preview: plan.preview)
        active = change
        pendingUndo = proposal.undoes
        // The journal on disk says `applying` already, which is taken back the same way.
        try? store.save(AgentJournal(active: change, history: history))
        timer = Task { [weak self] in
            guard (try? await Task.sleep(for: .seconds(window), clock: .continuous)) != nil else { return }
            _ = await self?.revert(change.id)
        }
    }

    private var pendingUndo: String?

    static func exits(_ patch: AgentPatch, after: ProxyConfiguration, preview: CandidatePreview?) -> [String] {
        var seen: Set<String> = [RoutingRules.direct, RoutingRules.reject, ""]
        let found = AgentEffect.exits(patch, after: after) + (preview?.moves.compactMap(\.to) ?? []) + (preview?.groups.map(\.to) ?? [])
        return Array(found.filter { seen.insert($0).inserted }.prefix(10))
    }

    // MARK: Keeping

    /// Existing connections keep their route, so they prove nothing: `keep` makes new ones first.
    func keep(_ id: String, verify hosts: [String]) async throws(AgentFailure) -> AgentJSON {
        let change = try pending(id)
        guard let change else { return Self.answer(id, .kept) }
        async let exits = failures(change.exits) { [host] in await host.answers($0) ? nil : "unreachable" }
        async let targets = failures(hosts) { [host] in
            let verdict = await host.verdict(on: $0)
            return verdict == .reachable ? nil : verdict?.rawValue ?? "no_response"
        }
        let failed = (await exits).map { "出口 \(AgentText.clean(SubscriptionNodeNames.displayName($0.0)))" } + (await targets).map { "\(AgentText.clean($0.0))（\($0.1)）" }
        guard active?.id == id, taking == nil else {
            throw AgentFailure(code: .conflict, message: "改动已经撤回", hint: nil, change: id)
        }
        guard failed.isEmpty else {
            throw AgentFailure(code: .verifyFailed, message: "新连接不通：" + failed.joined(separator: "、"), hint: "改动还没有保留，到期会自动撤回", change: id)
        }
        timer?.cancel()
        keep(change, undoes: pendingUndo)
        busyWith = nil
        return Self.answer(id, .kept)
    }

    private func failures(_ items: [String], _ check: @escaping @MainActor (String) async -> String?) async -> [(String, String)] {
        await withTaskGroup(of: (Int, String, String?).self) { group in
            for (index, item) in items.enumerated() { group.addTask { (index, item, await check(item)) } }
            var found: [(Int, String, String)] = []
            for await (index, item, reason) in group { if let reason { found.append((index, item, reason)) } }
            return found.sorted { $0.0 < $1.0 }.map { ($0.1, $0.2) }
        }
    }

    private func keep(_ change: AgentChange, undoes: String?) {
        var change = change
        change.state = .kept
        change.deadline = nil
        active = nil
        pendingUndo = nil
        history.removeAll { $0.id == undoes }
        history.append(change)
        save()
        host.holdSync(false)
        finish(change.id, command: change.command, caller: change.caller, outcome: .kept)
    }

    /// The change `id` while it waits to be kept; nil when it is kept already.
    private func pending(_ id: String) throws(AgentFailure) -> AgentChange? {
        if asking?.id == id { throw AgentFailure(code: .needsConfirmation, message: "等用户在 Rabbo 里确认", hint: nil, change: id) }
        if let active, active.id == id {
            guard active.state == .pending, taking == nil else { throw busy }
            return active
        }
        switch outcomes[id] ?? (history.contains { $0.id == id } ? .kept : nil) {
        case .kept: return nil
        case .reverted: throw AgentFailure(code: .conflict, message: "改动已经撤回", hint: nil, change: id)
        case .declined: throw AgentFailure(code: .declined, message: "用户没有同意，没有改动", hint: "不要重试；先问用户", change: id)
        case .failed: throw AgentFailure(code: .conflict, message: "改动没能撤回", hint: "请用户在 Rabbo 里检查", change: id)
        case nil: throw AgentFailure(code: .notFound, message: "没有这项改动", hint: "运行 rabbo status 查看待保留的改动")
        }
    }

    // MARK: Taking back

    /// Takes the waiting change back: when its time is up, when asked, when the app quits and when it starts again after a crash.
    @discardableResult
    func revert(_ id: String) async -> Result<[AgentPatch.Part], AgentFailure> {
        if asking?.id == id {
            respond(to: id, allow: false)
            return .success([])
        }
        if let taking, active?.id == id { return await taking.value }
        guard active?.id == id else { return .failure(AgentFailure(code: .notFound, message: "没有待撤回的改动", hint: "已保留的改动用 rabbo undo")) }
        let task = Task { () -> Result<[AgentPatch.Part], AgentFailure> in
            // What is still on its way to the core comes first, or it would land on top of the inverse.
            await applying?.value
            // It may have been refused meanwhile.
            guard let change = active, change.id == id else { return .success([]) }
            let result = await finishTaking(change)
            host.holdSync(false)
            return result
        }
        taking = task
        timer?.cancel()
        let result = await task.value
        taking = nil
        if busyWith == id { busyWith = nil }
        return result
    }

    /// Takes the change out and says how it ended. What could not be taken out stays in the history, where it can still be tried by hand.
    @discardableResult
    private func finishTaking(_ change: AgentChange) async -> Result<[AgentPatch.Part], AgentFailure> {
        let result = await takeOut(change, retrying: timing.retry)
        active = nil
        pendingUndo = nil
        let isDone = (try? result.get()) != nil
        if !isDone {
            var left = change
            left.state = .kept
            left.deadline = nil
            history.append(left)
        }
        save()
        finish(change.id, command: change.command, caller: change.caller, outcome: isDone ? .reverted : .failed, conflicts: (try? result.get()) ?? [])
        return result
    }

    /// The inverse edit, on the configuration as it is when its turn comes. Tried again while the app cannot store or apply it.
    private func takeOut(_ change: AgentChange, retrying delays: [TimeInterval]) async -> Result<[AgentPatch.Part], AgentFailure> {
        var reason = ""
        for delay in [0] + delays {
            if delay > 0 { try? await Task.sleep(for: .seconds(delay), clock: .continuous) }
            var conflicts: [AgentPatch.Part] = []
            var stored = change.patch
            stored.choice = nil
            if !stored.changesNothingStored {
                let result = await host.commit { current in
                    let undone = stored.undoing(in: current, chosen: nil)
                    conflicts = undone.conflicts
                    return undone.configuration == current ? nil : undone.configuration
                }
                if case let .refused(text) = result {
                    reason = text
                    continue
                }
            }
            if change.patch.choice != nil {
                var choice = change.patch
                choice.rename = nil
                let undone = choice.undoing(in: host.configuration, chosen: await host.chosen()[choice.choice?.group ?? ""])
                if undone.conflicts.contains(.choice) { conflicts.append(.choice) }
                if let back = undone.choice, let text = await host.choose(back.member, in: back.group) {
                    reason = text
                    continue
                }
            }
            return .success(conflicts)
        }
        return .failure(AgentFailure(code: .conflict, message: AgentText.clean(reason), hint: "请用户在 Rabbo 里检查", change: change.id))
    }

    /// Once the configuration is read: a change nobody kept before the app went away is taken back before anything else may change.
    func recover() async {
        guard !hasRecovered else { return }
        for delay in timing.retry where unread {
            try? await Task.sleep(for: .seconds(delay), clock: .continuous)
            load()
        }
        if unread {
            unread = false
            host.holdSync(false)
        }
        hasRecovered = true
        if let active { await revert(active.id) }
    }

    /// Before the app quits, which ends the only timer there is.
    func prepareToQuit() async {
        if let asking { respond(to: asking.id, allow: false) }
        if let id = busyWith, active?.id == id || applying != nil {
            await applying?.value
            await revert(id)
        }
    }

    var hasUnfinished: Bool { asking != nil || active != nil || applying != nil }

    // MARK: Undoing what was kept

    func canUndo(_ id: String) -> Bool { active?.id == id || history.contains { $0.id == id } }

    /// `undo`: a change like any other, with the same questions and the same window.
    func undoing(_ id: String, caller: String?) async throws(AgentFailure) -> AgentProposal {
        guard let change = history.last(where: { $0.id == id }) else {
            if active?.id == id { throw AgentFailure(code: .conflict, message: "这项改动还没保留", hint: "用 rabbo revert \(id)", change: id) }
            throw AgentFailure(code: .notFound, message: "没有这项改动", hint: "运行 rabbo log 查看可撤销的改动")
        }
        let patch = change.patch
        let undone = patch.undoing(in: host.configuration, chosen: patch.choice == nil ? nil : await host.chosen()[patch.choice!.group])
        guard undone.conflicts.isEmpty else { throw Self.changedSince(id) }
        return AgentProposal(command: "undo", caller: caller, edit: { current throws(AgentFailure) in
            var stored = patch
            stored.choice = nil
            let undone = stored.undoing(in: current, chosen: nil)
            guard undone.conflicts.isEmpty else { throw Self.changedSince(id) }
            return undone.configuration
        }, choice: undone.choice, rename: patch.rename.map { .init(before: $0.after, after: $0.before) }, undoes: id)
    }

    /// 撤销 in the app: the owner's own click needs no window. Returns why not.
    func undoByOwner(_ id: String) async -> String? {
        if active?.id == id {
            if case let .failure(failure) = await revert(id) { return failure.message }
            return nil
        }
        guard let change = history.last(where: { $0.id == id }) else { return nil }
        let undone = change.patch.undoing(in: host.configuration, chosen: change.patch.choice == nil ? nil : await host.chosen()[change.patch.choice!.group])
        guard undone.conflicts.isEmpty else { return Self.changedSince(id).message }
        switch await takeOut(change, retrying: []) {
        case let .failure(failure): return failure.message
        case .success:
            history.removeAll { $0.id == id }
            save()
            finish(id, command: change.command, caller: change.caller, outcome: .reverted)
            return nil
        }
    }

    private static func changedSince(_ id: String) -> AgentFailure {
        AgentFailure(code: .conflict, message: "之后又改过，无法撤销", hint: "用 rabbo rules、groups 或 apps 查看现在的配置", change: id)
    }

    // MARK: Bookkeeping

    private func save() {
        var journal = AgentJournal(active: active, history: history)
        journal.prune(now: Date())
        if journal.history.count != history.count { history = journal.history }
        try? store.save(journal)
    }

    private func finish(_ id: String, command: String, caller: String?, outcome: AgentChangeEvent.Outcome, conflicts: [AgentPatch.Part] = []) {
        outcomes[id] = Outcome(rawValue: outcome.rawValue)
        host.record(AgentChangeEvent(id: id, command: command, caller: caller, outcome: outcome, conflicts: conflicts))
    }

    private static func answer(_ id: String, _ outcome: Outcome) -> AgentJSON {
        ["change": .string(id), "state": .string(outcome.rawValue)]
    }

    /// What `status` says about it; nil when nothing waits.
    var waiting: AgentJSON? {
        if let asking { return ["id": .string(asking.id), "command": .string(asking.command), "state": "needs_confirmation", "deadline": .null] }
        guard let active else { return nil }
        return ["id": .string(active.id), "command": .string(active.command), "state": .string(taking == nil ? active.state.rawValue : "reverting"),
                "deadline": .date(active.deadline)]
    }

    /// The last thing that happened to a change, for an agent that did not wait.
    func outcome(of id: String) -> Outcome? { outcomes[id] }
}
