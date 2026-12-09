import Foundation

/// R1: a subscription update that renames a node (same type, server and port) must not leave what pointed at the old name pointing
/// at nothing. The core finds the successors and reports them in each subscription's state (`SubscriptionState.renames`); the select
/// groups' choices it carries over itself. This moves the references the app owns, in one configuration: app policies, the
/// profile's chain entries and landing nodes, and the explicit members and initial choice of custom groups.
enum NodeRenames {
    /// Old internal name -> new internal name, over every subscription state. A name that appears twice keeps the first state's
    /// (sorted by id, so the result does not depend on dictionary order).
    static func moves(from states: [String: SubscriptionState]) -> [String: String] {
        var moves: [String: String] = [:]
        for id in states.keys.sorted() {
            for rename in states[id]?.renames ?? [] {
                let from = SubscriptionNodeNames.internalName(original: rename.from, id: id)
                let to = SubscriptionNodeNames.internalName(original: rename.to, id: id)
                if from != to, moves[from] == nil { moves[from] = to }
            }
        }
        return moves
    }

    struct Result: Equatable {
        var configuration: ProxyConfiguration
        /// What changed, for the log: references moved by kind.
        var policies = 0
        var chains = 0
        var groupMembers = 0
        var nodes: [String: String] = [:]
        var count: Int { policies + chains + groupMembers }
    }

    /// The configuration with every reference to a renamed node moved, or nil when none is. `existing` are the names of the nodes
    /// that exist now: a reference to one of those is left alone (the name means that node again), and a successor that does not
    /// exist is not moved to.
    static func applying(_ moves: [String: String], to configuration: ProxyConfiguration, existing: Set<String>) -> Result? {
        let moves = moves.filter { !existing.contains($0.key) && existing.contains($0.value) }
        guard !moves.isEmpty else { return nil }
        var result = Result(configuration: configuration)
        func moved(_ name: String) -> String? {
            guard let to = moves[name] else { return nil }
            result.nodes[name] = to
            return to
        }
        result.configuration.policies = configuration.policies.map { policy in
            guard case let .proxy(target) = policy.action, let to = moved(target) else { return policy }
            result.policies += 1
            var changed = policy
            changed.action = .proxy(target: to)
            return changed
        }
        if var profile = configuration.profile {
            profile.chains = profile.chains.map { chain in
                var changed = chain
                if let to = moved(chain.node) { changed.node = to; result.chains += 1 }
                if let to = moved(chain.via) { changed.via = to; result.chains += 1 }
                return changed
            }
            profile.groups = profile.groups.map { group in
                var changed = group
                changed.members = group.members.map { member in
                    guard let to = moved(member) else { return member }
                    result.groupMembers += 1
                    return to
                }
                // A member listed twice after the move (the group already had the successor) is listed once.
                var seen = Set<String>()
                changed.members = changed.members.filter { seen.insert($0).inserted }
                if let initial = group.initial, let to = moved(initial) { changed.initial = to; result.groupMembers += 1 }
                return changed
            }
            result.configuration.profile = profile
        }
        return result.count == 0 ? nil : result
    }
}

/// Applies the renames the core reports, one save at a time. Renames that arrive while a save is in flight are not lost: when
/// it ends (either way) the latest state is looked at once more. A failed save is remembered by the moves it tried, so the same
/// moves are not tried again until the core reports others (no save loop); a successful one leaves nothing to move.
@MainActor
final class RenameMover {
    struct Inputs {
        var canEdit: Bool
        var moves: [String: String]
        var configuration: ProxyConfiguration
        /// The names of the nodes that exist now.
        var existing: Set<String>
    }

    private let inputs: @MainActor () -> Inputs
    private let save: @MainActor (ProxyConfiguration) async -> String?
    private let log: @MainActor (NodeRenames.Result, _ failed: Bool) -> Void
    private(set) var isSaving = false
    private var failedMoves: [String: String] = [:]

    init(inputs: @escaping @MainActor () -> Inputs, save: @escaping @MainActor (ProxyConfiguration) async -> String?,
         log: @escaping @MainActor (NodeRenames.Result, _ failed: Bool) -> Void) {
        self.inputs = inputs
        self.save = save
        self.log = log
    }

    func run() {
        guard !isSaving else { return }
        let now = inputs()
        guard now.canEdit, !now.moves.isEmpty, now.moves != failedMoves,
              let result = NodeRenames.applying(now.moves, to: now.configuration, existing: now.existing) else { return }
        isSaving = true
        Task { [weak self] in
            guard let self else { return }
            let failure = await save(result.configuration)
            isSaving = false
            failedMoves = failure == nil ? [:] : now.moves
            log(result, failure != nil)
            run()
        }
    }
}
