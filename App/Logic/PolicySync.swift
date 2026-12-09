import Foundation

/// Saves app policy edits and tells the running extension, one edit after the other. Every edit carries its own
/// snapshot of the policies: saving, sending and the "persisted" bookkeeping all use that snapshot, so a slow or failed
/// older edit can neither overwrite nor roll back a newer one. The NE and extension calls are injected so the ordering
/// can be tested.
@MainActor
final class PolicySync {
    /// Whether the extension can take the message right now.
    enum Delivery: Equatable {
        /// Running: send after saving.
        case now
        /// Connecting or replacing: save now, and send after the matching extension is ready.
        case later
        /// Not running: it reads the saved policies when it starts.
        case never
    }

    struct Hooks {
        /// Writes the snapshots to the NE preferences with the rest of the current configuration and returns the rules
        /// text that was written alongside them. `paused` is the last pause state this queue saved, so a policy edit
        /// never writes a newer pause state than the extension was told about, and the other way round.
        var save: @MainActor (_ policies: [AppPolicy], _ paused: Bool) async throws -> String
        var delivery: @MainActor () -> Delivery
        /// The rules text as currently stored (for sends that follow no save).
        var currentRules: @MainActor () -> String
        /// Sends `applyRouting` and returns the reply data (nil when the extension did not answer).
        var send: @MainActor (_ policies: [AppPolicy], _ rules: String) async throws -> Data?
        /// Sends `setRoutingPaused` and returns the reply data (nil when the extension did not answer).
        var sendPaused: @MainActor (_ paused: Bool) async throws -> Data?
        /// The newest edit could not be saved: put the in-memory list back to what is stored.
        var rollback: @MainActor (_ persisted: [AppPolicy]) -> Void
        /// The newest pause change could not be saved: put the in-memory flag back to what is stored.
        var rollbackPaused: @MainActor (_ persisted: Bool) -> Void
        var applied: @MainActor (_ missingTargets: [String]) -> Void
        var report: @MainActor (_ message: String) -> Void
        /// Sends `applyNodes` and returns the reply data (nil when the extension did not answer).
        var sendNodes: @MainActor (_ shareLinks: String) async throws -> Data? = { _ in nil }
        /// The share links as currently stored (for sends that follow no save).
        var currentShareLinks: @MainActor () -> String = { "" }
        /// Sends `applyConfiguration` (nodes, rules, profile and policies together) and returns the reply data.
        var sendConfiguration: @MainActor (_ policies: [AppPolicy], _ shareLinks: String, _ rules: String,
                                           _ profile: RoutingProfile?) async throws -> Data? = { _, _, _, _ in nil }
        /// The routing profile as currently stored (for sends that follow no save).
        var currentProfile: @MainActor () -> RoutingProfile? = { nil }
        /// The runtime status a reply carried.
        var statusReported: @MainActor (_ status: ExtensionRuntimeStatus) -> Void = { _ in }
        /// A configuration save could not be applied live because the core is not running: the only way left is a
        /// restart. Gets the policies so the caller can confirm first when 禁止联网 or strict mode would lapse.
        var requestRestart: @MainActor (_ policies: [AppPolicy]) -> Void = { _ in }
    }

    /// Policies as last written to the NE preferences by this queue (or loaded at start).
    private(set) var persisted: [AppPolicy]
    /// The pause state as last written to the NE preferences by this queue (or loaded at start).
    private(set) var persistedPaused: Bool
    /// The rules text as last written to the NE preferences by this queue (nil until known: a rules edit that
    /// fails then has nothing to roll back to).
    private(set) var persistedRules: String?
    /// Saved, but not yet delivered to a running extension.
    private(set) var unsent = false
    private(set) var unsentPaused = false
    private(set) var unsentNodes = false
    /// A profile change, or nodes and rules together, saved but not yet delivered: goes out as one `applyConfiguration`.
    private(set) var unsentConfiguration = false
    /// Queued or running jobs; the system's configuration-change reload waits for zero so it cannot overwrite an edit in flight.
    private var pendingJobs = 0
    var isIdle: Bool { pendingJobs == 0 }
    /// Nothing queued and nothing saved that the extension has not been told: the running core holds what is stored.
    var isSettled: Bool { isIdle && !unsent && !unsentPaused && !unsentNodes && !unsentConfiguration }

    private let hooks: Hooks
    private var latestVersion = 0
    private var latestPausedVersion = 0
    private var tail: Task<Void, Never>?

    init(persisted: [AppPolicy] = [], persistedPaused: Bool = false, hooks: Hooks) {
        self.persisted = persisted
        self.persistedPaused = persistedPaused
        self.hooks = hooks
    }

    func resetPersisted(_ policies: [AppPolicy], paused: Bool, rules: String? = nil) {
        persisted = policies
        persistedPaused = paused
        if let rules { persistedRules = rules }
    }

    /// The configuration editor wrote these rules (outside this queue).
    func resetPersistedRules(_ rules: String) { persistedRules = rules }

    /// A start wrote this pause state together with the rest of the configuration.
    func resetPersistedPaused(_ paused: Bool) {
        persistedPaused = paused
        unsentPaused = false
    }

    /// Queues an edit with its snapshot; returns at once.
    func submit(_ policies: [AppPolicy]) {
        latestVersion += 1
        let version = latestVersion
        enqueue { [self] in await saveAndDeliver(policies, version: version) }
    }

    /// Queues a pause (true) or resume (false); returns at once.
    func submitPaused(_ paused: Bool) {
        latestPausedVersion += 1
        let version = latestPausedVersion
        enqueue { [self] in await savePausedAndDeliver(paused, version: version) }
    }

    /// The configuration editor saved (outside this queue, already in the NE preferences): tell the extension. A change
    /// of the profile, or of nodes and rules together, goes as one `applyConfiguration` (the core checks the three as a
    /// whole, so a node renamed together with the rule that names it applies live); a single nodes or rules change keeps
    /// its own message, which the core runs as the same apply with the other parts unchanged. If the core is not
    /// running, ask for a restart instead. Policies changed in the same save (a node renamed together with the apps that use
    /// it) go in the same message: sent apart, the core would see the new node names with the old policy targets.
    func submitConfiguration(rulesChanged: Bool, nodesChanged: Bool, profileChanged: Bool = false, policiesChanged: Bool = false) {
        enqueue { [self] in
            await deliverConfigurationEdit(rulesChanged: rulesChanged, nodesChanged: nodesChanged, profileChanged: profileChanged,
                                           policiesChanged: policiesChanged)
        }
    }

    /// Runs `body` after everything queued before it and before anything queued after it, and returns its result. Edits that must see
    /// the result of the one before (a commit, a mode switch, a policy save) all go through here, so each builds on the latest stored
    /// state. `body` must not wait for this queue (`waitUntilIdle`, `submit…`): it would wait for itself.
    func serial<T: Sendable>(_ body: @escaping @MainActor () async -> T) async -> T {
        await withCheckedContinuation { continuation in
            enqueue { continuation.resume(returning: await body()) }
        }
    }

    /// The body of `submitConfiguration`, for a caller that is already on the queue (`serial`).
    func deliverConfigurationEdit(rulesChanged: Bool, nodesChanged: Bool, profileChanged: Bool = false, policiesChanged: Bool = false) async {
        let together = profileChanged || policiesChanged || (rulesChanged && nodesChanged)
        switch hooks.delivery() {
        case .now:
            if together {
                await deliverConfiguration(configurationEdit: true)
                return
            }
            if nodesChanged, await deliverNodes(hooks.currentShareLinks(), configurationEdit: true) { return }
            if rulesChanged, await deliver(persisted, rules: hooks.currentRules(), configurationEdit: true) { return }
        case .later:
            // Starting: the extension may have read the old configuration; `connected()` sends it.
            if together {
                unsentConfiguration = true
            } else {
                if rulesChanged { unsent = true }
                if nodesChanged { unsentNodes = true }
            }
        case .never:
            break
        }
    }

    /// The extension became connected (a start, or the app found it running): send what is stored, which also tells
    /// which targets are missing. Skipped when there is nothing to tell. A pause saved while it was still starting
    /// is sent too (the extension may have read the configuration before it was written).
    func connected() {
        enqueue { [self] in
            guard hooks.delivery() == .now else { return }
            if unsentConfiguration || (unsentNodes && unsent) {
                // Both parts are waiting (or the profile is): one apply, as they were saved.
                await deliverConfiguration(configurationEdit: false)
            } else {
                if unsentNodes { await deliverNodes(hooks.currentShareLinks(), configurationEdit: false) }
                if !persisted.isEmpty || unsent { await deliver(persisted, rules: hooks.currentRules()) }
            }
            if unsentPaused { await deliverPaused(persistedPaused) }
        }
    }

    /// Completes when everything queued so far has run (tests).
    func waitUntilIdle() async { await tail?.value }

    private func enqueue(_ job: @escaping @MainActor () async -> Void) {
        let previous = tail
        pendingJobs += 1
        tail = Task { @MainActor [self] in
            await previous?.value
            await job()
            pendingJobs -= 1
        }
    }

    private func saveAndDeliver(_ policies: [AppPolicy], version: Int) async {
        let rules: String
        do {
            rules = try await hooks.save(policies, persistedPaused)
        } catch {
            // Only the newest edit puts the list back; an older failure is superseded by the edit queued after it.
            if version == latestVersion { hooks.rollback(persisted) }
            hooks.report("无法保存：\(error.localizedDescription)")
            return
        }
        persisted = policies
        persistedRules = rules
        switch hooks.delivery() {
        case .now: await deliver(policies, rules: rules)
        case .later: unsent = true
        case .never: unsent = false
        }
    }

    /// Returns true when a restart was requested (the core is not running and this was a configuration save).
    @discardableResult
    private func deliver(_ policies: [AppPolicy], rules: String, configurationEdit: Bool = false) async -> Bool {
        guard hooks.delivery() == .now else { unsent = true; return false }
        do {
            let outcome = ProviderExchange.interpret(try await hooks.send(policies, rules))
            unsent = outcome.error != nil
            if outcome.error == nil { hooks.applied(outcome.missingTargets) }
            if let status = outcome.status { hooks.statusReported(status) }
            if configurationEdit, outcome.cannotApply {
                hooks.requestRestart(persisted)
                return true
            }
            // The choice stays saved; the extension keeps the previous routing until it can apply this one.
            if let error = outcome.error { hooks.report("已保存，但没有生效：\(error)") }
        } catch {
            unsent = true
            hooks.report("已保存，但没有生效：\(error.localizedDescription)")
        }
        return false
    }

    /// Same contract as `deliver`, for nodes, rules and profile together.
    @discardableResult
    fileprivate func deliverConfiguration(configurationEdit: Bool) async -> Bool {
        guard hooks.delivery() == .now else { unsentConfiguration = true; return false }
        do {
            let reply = try await hooks.sendConfiguration(persisted, hooks.currentShareLinks(), hooks.currentRules(),
                                                          hooks.currentProfile())
            let outcome = ProviderExchange.interpret(reply)
            unsentConfiguration = outcome.error != nil
            if outcome.error == nil {
                unsent = false
                unsentNodes = false
            }
            if outcome.error == nil { hooks.applied(outcome.missingTargets) }
            if let status = outcome.status { hooks.statusReported(status) }
            if configurationEdit, outcome.cannotApply {
                hooks.requestRestart(persisted)
                return true
            }
            if let error = outcome.error { hooks.report("已保存，但没有生效：\(error)") }
        } catch {
            unsentConfiguration = true
            hooks.report("已保存，但没有生效：\(error.localizedDescription)")
        }
        return false
    }

    /// Same contract as `deliver`, for the share links.
    @discardableResult
    fileprivate func deliverNodes(_ shareLinks: String, configurationEdit: Bool) async -> Bool {
        guard hooks.delivery() == .now else { unsentNodes = true; return false }
        do {
            let outcome = ProviderExchange.interpret(try await hooks.sendNodes(shareLinks))
            unsentNodes = outcome.error != nil
            if outcome.error == nil { hooks.applied(outcome.missingTargets) }
            if let status = outcome.status { hooks.statusReported(status) }
            if configurationEdit, outcome.cannotApply {
                hooks.requestRestart(persisted)
                return true
            }
            if let error = outcome.error { hooks.report("已保存，但没有生效：\(error)") }
        } catch {
            unsentNodes = true
            hooks.report("已保存，但没有生效：\(error.localizedDescription)")
        }
        return false
    }
}

extension PolicySync {
    fileprivate func savePausedAndDeliver(_ paused: Bool, version: Int) async {
        do {
            _ = try await hooks.save(persisted, paused)
        } catch {
            if version == latestPausedVersion { hooks.rollbackPaused(persistedPaused) }
            hooks.report("无法保存：\(error.localizedDescription)")
            return
        }
        persistedPaused = paused
        switch hooks.delivery() {
        case .now: await deliverPaused(paused)
        case .later: unsentPaused = true
        case .never: unsentPaused = false
        }
    }

    fileprivate func deliverPaused(_ paused: Bool) async {
        guard hooks.delivery() == .now else { unsentPaused = true; return }
        do {
            let outcome = ProviderExchange.interpret(try await hooks.sendPaused(paused))
            unsentPaused = outcome.error != nil
            if let status = outcome.status { hooks.statusReported(status) }
            if let error = outcome.error { hooks.report("已保存，但没有生效：\(error)") }
        } catch {
            unsentPaused = true
            hooks.report("已保存，但没有生效：\(error.localizedDescription)")
        }
    }
}
