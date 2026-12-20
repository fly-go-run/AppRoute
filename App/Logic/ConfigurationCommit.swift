import Foundation

/// The one gate every change of rules, profile or nodes goes through before it is stored (RS0): a rejected candidate changes
/// nothing, neither the stored configuration nor the running core. The checks, strongest first: the running core itself (the
/// candidate is applied to it, and stored only after it accepted; an apply is atomic, so a refusal leaves the core as it was), else
/// what the app can tell from the text (`ConfigurationCheck`). A candidate only the app could check is stored together with the
/// last version a core took (`lastGood`), so a start that refuses it can fall back.
@MainActor
enum ConfigurationCommit {
    /// What happened when the candidate was handed to the running core.
    enum CoreVerdict: Equatable, Sendable {
        /// The core accepted it and now holds it: the stored copy must follow.
        case applied
        /// The core was not asked, or did not take it for a reason that is no verdict (off, starting, no answer).
        case notApplied
        case refused(String)
    }

    enum Result: Equatable {
        /// Stored; this is what was stored, and whether the running core already holds it.
        case committed(ProxyConfiguration, applied: Bool)
        /// Nothing was stored; this is why.
        case refused(String)
    }

    /// A subscription new to the core is downloaded before it applies anything (20 s at most), so a message that carries one waits longer.
    static let fetchTimeout: Duration = .seconds(30)
    /// An import can bring a dozen rule sets and subscriptions, downloaded four at a time before anything is applied.
    static let importTimeout: Duration = .seconds(150)

    /// How long a message that hands the core a candidate waits for its answer. Too short a wait is not a verdict: it reads as
    /// `.notApplied` and the candidate is stored, so every commit that can bring a download must wait the long time.
    static func applyTimeout(isImporting: Bool, fetchPending: Bool) -> Duration {
        isImporting ? importTimeout : (fetchPending ? fetchTimeout : .seconds(8))
    }

    /// Whether the candidate changes anything a rules check looks at. Policies and the outbound mode are generated or chosen from
    /// what exists and never make rules invalid.
    static func changesRouting(_ candidate: ProxyConfiguration, from current: ProxyConfiguration) -> Bool {
        candidate.modules != current.modules || candidate.rules != current.rules || candidate.profile != current.profile || candidate.shareLinks != current.shareLinks
            || candidate.localSources != current.localSources || candidate.secretURLs != current.secretURLs
    }

    /// Checks the candidate and, only if it is accepted, stores it with `persist` (which throws when storing fails, and then stores
    /// nothing; a core that already took the candidate is put back to `current` with `undo`). A refusal never reaches `persist`.
    /// `apply` hands the candidate to the running core. In 全局 and 直连 the core is never given the user rules, so an accepted
    /// apply there proves the nodes, profile and sources but nothing about the user rules: it is still stored after the core took it
    /// (and a refusal still stops it), but the older good version is kept.
    static func run(_ candidate: ProxyConfiguration, replacing current: ProxyConfiguration,
                    apply: (ProxyConfiguration) async -> CoreVerdict,
                    persist: (ProxyConfiguration) async throws -> Void,
                    undo: (ProxyConfiguration) async -> Void) async throws -> Result {
        var candidate = candidate
        // The bookkeeping belongs to the stored configuration, never to the editor's copy.
        candidate.lastGood = current.lastGood
        var applied = false
        if changesRouting(candidate, from: current) {
            if let message = candidate.moduleProjection.problem { return .refused(message) }
            if let message = ConfigurationCheck.problem(in: candidate, replacing: current) { return .refused(message) }
            let verdict = await apply(candidate)
            if case let .refused(message) = verdict { return .refused(message) }
            applied = verdict == .applied
            if applied, candidate.outboundMode == .rule {
                candidate.lastGood = nil
            } else {
                let base = current.lastGood ?? current.snapshot
                candidate.lastGood = candidate.snapshot == base ? nil : base
            }
        }
        do {
            try await persist(candidate)
        } catch {
            if applied { await undo(current) }
            throw error
        }
        return .committed(candidate, applied: applied)
    }

    /// A start refused the stored rules with a rule error and a last good version exists: the configuration to put back. Policies and
    /// the mode stay current; a policy that names a node the snapshot does not have follows the missing-target rules.
    static func fallback(from current: ProxyConfiguration, coreError: String?) -> ProxyConfiguration? {
        guard let lastGood = current.lastGood, let coreError,
              RulesDocument.coreLineNumber(in: coreError) != nil || coreError == HTTPModuleFailure.invalid else { return nil }
        var restored = current
        restored.restore(lastGood)
        restored.lastGood = nil
        return restored
    }
}
