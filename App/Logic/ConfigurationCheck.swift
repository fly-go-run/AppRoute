import Foundation

/// What the app can tell about a rules candidate without the core (RS0): the mistakes that are certain from the text, the
/// profile and the node list. It runs on every candidate and is the only check while AppRoute is off (the app does not link
/// the core). It must never refuse what the core would take: a target that could be a subscription's node, or anything it
/// cannot know, passes, and the running core (the apply that follows) or the next start decides.
enum ConfigurationCheck {
    /// Every rule type the core accepts (Clash-compatible names; `rust-core/src/rules.rs` compiles them).
    static let ruleTypes: Set<String> = [
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD", "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN",
        "SRC-IP-ASN", "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX", "SRC-PORT", "DST-PORT", "IN-PORT", "DSCP",
        "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
        "NETWORK", "UID", "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME", "SUB-RULE", "AND", "OR", "NOT", "RULE-SET", "MATCH",
    ]

    /// Their payload holds commas inside parentheses, so the line is not split here.
    private static let logicTypes: Set<String> = ["AND", "OR", "NOT", "SUB-RULE"]

    private static let builtinTargets: Set<String> = [
        RoutingRules.direct, RoutingRules.reject, "REJECT-DROP", "PASS", "PASS-RULE", "GLOBAL", "COMPATIBLE", CoreDefaults.selectGroup, CoreDefaults.autoGroup,
        NodeNaming.ruleUpdateGroup,
    ]

    /// The lines that are certainly wrong, as the core words its own errors (`第 N 行规则无效`, N counting the text the core
    /// receives, so the 规则 page maps it to a row), each with its text.
    static func problems(in candidate: ProxyConfiguration) -> [(message: String, text: String)] {
        let offset = RulesDocument.coreLineOffset(policies: candidate.policies)
        let targets = knownTargets(in: candidate)
        let ruleSets = candidate.profile.map { Set($0.ruleSets.map(\.name)) }
        let lines = candidate.rules.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
        var found: [(message: String, text: String)] = []
        for (index, raw) in lines.enumerated() {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if !isValid(line, targets: targets, ruleSets: ruleSets) { found.append(("第 \(offset + index + 1) 行规则无效", line)) }
        }
        return found
    }

    /// The first line the candidate gets wrong that `current` did not already get wrong (a rule that was refused before this edit
    /// does not stop an unrelated one), or nil.
    static func problem(in candidate: ProxyConfiguration, replacing current: ProxyConfiguration) -> String? {
        let before = Set(problems(in: current).map(\.text))
        return problems(in: candidate).first { !before.contains($0.text) }?.message
    }

    private static func isValid(_ line: String, targets: Set<String>?, ruleSets: Set<String>?) -> Bool {
        let fields = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        let type = fields[0].uppercased()
        guard ruleTypes.contains(type) else { return false }
        if logicTypes.contains(type) { return true }
        if type != "MATCH" {
            guard fields.count >= 3, !fields[1].isEmpty else { return false }
            if type == "RULE-SET", let ruleSets, !ruleSets.contains(fields[1]) { return false }
        }
        // The regex types take the last field as the target (the pattern may hold commas, `{1,3}`); the others the third.
        guard let target = ImportedRules.target(of: line), !target.isEmpty else { return false }
        if let targets, !targets.contains(target) { return false }
        return true
    }

    /// Every name a rule may point at, or nil when the app cannot know them all: a subscription, an imported file or Tailscale
    /// brings nodes only the core sees, and a configuration without a profile has no group list to check against.
    private static func knownTargets(in candidate: ProxyConfiguration) -> Set<String>? {
        let known = listedTargets(in: candidate)
        return known.complete ? known.names : nil
    }

    /// The names the app can read from the configuration itself, and whether that is every name there is. The rule text editor
    /// adds the names the running core lists when it is not.
    static func listedTargets(in candidate: ProxyConfiguration) -> (names: Set<String>, complete: Bool) {
        guard let profile = candidate.profile else { return (builtinTargets, false) }
        let list = NodeList(text: candidate.shareLinks, taken: NodeNaming.taken(profile: profile))
        var names = builtinTargets.union(profile.groups.map(\.name)).union(list.nodes.map(\.name))
        names.formUnion(profile.chains.map { $0.node + RoutingProfile.entrySuffix })
        // A link the app cannot read is one whose name the core may give differently.
        let complete = profile.subscriptions.isEmpty && profile.localSources.isEmpty && profile.tailscale?.enabled != true
            && list.unrecognisedCount == 0
        return (names, complete)
    }
}
