import Foundation

extension RoutingProfile {
    /// What `renaming` moved: the profile and the references moved by kind.
    struct Renamed: Equatable {
        var profile: RoutingProfile
        var chains = 0
        var groupMembers = 0
        /// Old name -> new name, for the moves that changed a reference.
        var nodes: [String: String] = [:]
        var count: Int { chains + groupMembers }
    }

    /// The profile with every reference to a renamed node moved (R1, PL2-M1): each chain's landing node and entry, each
    /// group's explicit members and initial choice; a member listed twice after the move (the group already had the
    /// successor) is listed once. This is the core's `ar_document("applyRenames")` for hosts that do not link the core (the
    /// macOS app, the iOS app); NodeRenamesTests pins both to rust-core/tests/conformance/renames.json. `moves` are old
    /// name -> new name as the core's `nodeRenames` answers; filtering them by the nodes that exist is the caller's.
    func renaming(_ moves: [String: String]) -> Renamed {
        var result = Renamed(profile: self)
        guard !moves.isEmpty else { return result }
        func moved(_ name: String) -> String? {
            guard let to = moves[name] else { return nil }
            result.nodes[name] = to
            return to
        }
        result.profile.chains = chains.map { chain in
            var changed = chain
            if let to = moved(chain.node) { changed.node = to; result.chains += 1 }
            if let to = moved(chain.via) { changed.via = to; result.chains += 1 }
            return changed
        }
        result.profile.groups = groups.map { group in
            var changed = group
            changed.members = group.members.map { member in
                guard let to = moved(member) else { return member }
                result.groupMembers += 1
                return to
            }
            var seen = Set<String>()
            changed.members = changed.members.filter { seen.insert($0).inserted }
            if let initial = group.initial, let to = moved(initial) { changed.initial = to; result.groupMembers += 1 }
            return changed
        }
        return result
    }
}
