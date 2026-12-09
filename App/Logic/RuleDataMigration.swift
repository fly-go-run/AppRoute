import Foundation

/// V2-R1: a saved profile whose built-in rule sets still point at the MetaCubeX `.mrs` files moves to our own compiled `text`
/// sets (`DefaultProfile.base`). Only a set whose URL is exactly one of the old built-in addresses is touched; its name, behavior,
/// interval and the rule lines that use it stay, so no choice moves. A rule set the user added (any other URL) is left alone,
/// whatever its name. Netflix's IP set has no replacement: the set and its `RULE-SET` line go (the Netflix domains still route).
enum RuleDataMigration {
    struct Outcome: Equatable {
        var configuration: ProxyConfiguration
        /// Sets moved to the new address and sets removed, for the log: counts only.
        var moved = 0
        var removed = 0
    }

    /// nil when nothing needs to change (running it again changes nothing). The stored `lastGood` copy (the version a failed core
    /// falls back to) gets the same treatment, so a fallback does not bring the old addresses back; nodes and credentials stay.
    static func migrate(_ configuration: ProxyConfiguration) -> Outcome? {
        var migrated = configuration
        var moved = 0, removed = 0
        if let profile = configuration.profile, let result = move(profile: profile, rules: configuration.rules) {
            migrated.profile = result.profile
            migrated.rules = result.rules
            moved += result.moved
            removed += result.removed
        }
        if var last = configuration.lastGood, let profile = last.profile, let result = move(profile: profile, rules: last.rules) {
            last.profile = result.profile
            last.rules = result.rules
            migrated.lastGood = last
            moved += result.moved
            removed += result.removed
        }
        guard moved > 0 || removed > 0 else { return nil }
        return Outcome(configuration: migrated, moved: moved, removed: removed)
    }

    private static func move(profile: RoutingProfile, rules: String) -> (profile: RoutingProfile, rules: String, moved: Int, removed: Int)? {
        var profile = profile
        let moves = Dictionary(DefaultProfile.legacyRuleSetMoves.map { ($0.old, $0.new) }, uniquingKeysWith: { first, _ in first })
        var moved = 0
        var removedNames = Set<String>()
        var kept: [RoutingProfile.RuleSet] = []
        for var set in profile.ruleSets {
            guard let replacement = moves[set.url] else { kept.append(set); continue }
            guard let url = replacement else { removedNames.insert(set.name); continue }
            set.url = url
            set.format = .text
            moved += 1
            kept.append(set)
        }
        guard moved > 0 || !removedNames.isEmpty else { return nil }
        profile.ruleSets = kept
        return (profile, removedNames.isEmpty ? rules : removingRuleLines(naming: removedNames, in: rules), moved, removedNames.count)
    }

    /// Drops the plain `RULE-SET,<name>,…` lines of the removed sets; a comment or any other line stays as it is.
    static func removingRuleLines(naming names: Set<String>, in rules: String) -> String {
        // A pasted CRLF (or CR) text is one line to a split on "\n": normalise first, as ProfileMigration does.
        rules.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n").components(separatedBy: "\n").filter { line in
            let fields = line.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            return !(fields.count >= 3 && fields[0].uppercased() == "RULE-SET" && names.contains(fields[1]))
        }.joined(separator: "\n")
    }
}
