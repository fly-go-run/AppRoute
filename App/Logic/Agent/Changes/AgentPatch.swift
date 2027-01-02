import Foundation

/// What one command changed, item by item (AG1). It is undone by an inverse edit on the configuration as it is then, never by putting a
/// whole snapshot back: what the owner changed meanwhile stays. Coded without `secrets`, which go to the Keychain.
struct AgentPatch: Codable, Equatable, Sendable {
    struct Pair<Value: Codable & Equatable & Sendable>: Codable, Equatable, Sendable {
        var before: Value
        var after: Value
    }

    struct Item<Value: Codable & Equatable & Sendable>: Codable, Equatable, Sendable {
        var key: String
        var before: Value?
        var after: Value?
        /// The keys in front of it before the change, nearest first: where it goes back to.
        var following: [String] = []
    }

    struct Choice: Codable, Equatable, Sendable {
        var group: String
        var before: String?
        var after: String
    }

    /// Share links and addresses, passwords included.
    struct Secrets: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        var shareLinks: Pair<String>?
        var urls: [Item<String>] = []

        var isEmpty: Bool { shareLinks == nil && urls.isEmpty }
        var description: String { "AgentPatch.Secrets(<redacted>)" }
        var debugDescription: String { description }
    }

    var mode: Pair<OutboundMode>?
    var rules: Pair<String>?
    var policies: [Item<AppPolicy>] = []
    var groups: [Item<RoutingProfile.Group>] = []
    var ruleSets: [Item<RoutingProfile.RuleSet>] = []
    var subscriptions: [Item<RoutingProfile.Subscription>] = []
    var localSources: [Item<RoutingProfile.LocalSource>] = []
    var chains: [Item<RoutingProfile.Chain>] = []
    var choice: Choice?
    /// A renamed node is renamed back, so what was pointed at the new name meanwhile follows.
    var rename: Pair<String>?
    var secrets = Secrets()

    private enum CodingKeys: String, CodingKey { case mode, rules, policies, groups, ruleSets, subscriptions, localSources, chains, choice, rename }

    init(from before: ProxyConfiguration, to after: ProxyConfiguration, choice: Choice? = nil, rename: Pair<String>? = nil) {
        mode = Self.pair(before.outboundMode, after.outboundMode)
        rules = Self.pair(before.rules, after.rules)
        policies = Self.items(before.policies, after.policies, key: \.id)
        let (old, new) = (before.profile ?? RoutingProfile(), after.profile ?? RoutingProfile())
        groups = Self.items(old.groups, new.groups, key: \.name)
        ruleSets = Self.items(old.ruleSets, new.ruleSets, key: \.name)
        subscriptions = Self.items(old.subscriptions, new.subscriptions, key: \.id)
        localSources = Self.items(old.localSources, new.localSources, key: \.id)
        chains = Self.items(old.chains, new.chains, key: \.node)
        self.choice = choice.flatMap { $0.before == $0.after ? nil : $0 }
        self.rename = rename
        secrets.shareLinks = Self.pair(before.shareLinks, after.shareLinks)
        secrets.urls = Set(before.secretURLs.keys).union(after.secretURLs.keys).sorted().compactMap { id in
            before.secretURLs[id] == after.secretURLs[id] ? nil : Item(key: id, before: before.secretURLs[id], after: after.secretURLs[id])
        }
    }

    var isEmpty: Bool { changesNothingStored && choice == nil }

    var changesNothingStored: Bool {
        mode == nil && rules == nil && policies.isEmpty && groups.isEmpty && ruleSets.isEmpty && subscriptions.isEmpty && localSources.isEmpty
            && chains.isEmpty && secrets.isEmpty
    }

    private static func pair<Value>(_ before: Value, _ after: Value) -> Pair<Value>? {
        before == after ? nil : Pair(before: before, after: after)
    }

    private static func items<Value>(_ before: [Value], _ after: [Value], key: KeyPath<Value, String>) -> [Item<Value>] {
        let old = Dictionary(before.map { ($0[keyPath: key], $0) }, uniquingKeysWith: { first, _ in first })
        let new = Dictionary(after.map { ($0[keyPath: key], $0) }, uniquingKeysWith: { first, _ in first })
        var seen = Set<String>()
        return (before + after).map { $0[keyPath: key] }.filter { seen.insert($0).inserted }.compactMap { name in
            guard old[name] != new[name] else { return nil }
            let place = new[name] == nil ? before.firstIndex { $0[keyPath: key] == name } : nil
            return Item(key: name, before: old[name], after: new[name], following: place.map { before[..<$0].reversed().map { $0[keyPath: key] } } ?? [])
        }
    }
}

// MARK: Undoing

extension AgentPatch {
    /// The kinds of thing a conflict can be about; the log names no more than this.
    enum Part: String, Codable, CaseIterable, Sendable {
        case mode, rules, app, group, ruleSet = "ruleset", subscription = "sub", chain, node, choice
    }

    struct Undoing: Equatable {
        var configuration: ProxyConfiguration
        /// The group to put back on a member; nil when there is none or somebody chose another since.
        var choice: (group: String, member: String)?
        /// Changed by somebody else since: their version stays.
        var conflicts: [Part] = []

        static func == (a: Undoing, b: Undoing) -> Bool {
            a.configuration == b.configuration && a.choice?.group == b.choice?.group && a.choice?.member == b.choice?.member && a.conflicts == b.conflicts
        }
    }

    /// The inverse edit on `current`. `chosen` is what the group of `choice` is on now.
    func undoing(in current: ProxyConfiguration, chosen: String?) -> Undoing {
        var result = Undoing(configuration: current)
        if let choice, chosen != choice.before {
            if chosen == choice.after, let member = choice.before { result.choice = (choice.group, member) } else { result.conflicts.append(.choice) }
        }
        if let rename {
            switch NodeEdit.renaming(rename.after, to: rename.before, in: current) {
            case let .success(renamed): result.configuration = renamed
            case .failure:
                let names = current.nodeList.nodes.map(\.name)
                if names.contains(rename.after) || !names.contains(rename.before) { result.conflicts.append(.node) }
            }
            return result
        }

        var (config, conflicts) = (current, [Part]())
        if let mode {
            if config.outboundMode == mode.after { config.outboundMode = mode.before } else if config.outboundMode != mode.before { conflicts.append(.mode) }
        }
        if let rules {
            if let text = Self.undo(rules, in: config.rules) { config.rules = text } else { conflicts.append(.rules) }
        }
        if let shareLinks = secrets.shareLinks {
            if let text = Self.undo(shareLinks, in: config.shareLinks) { config.shareLinks = text } else { conflicts.append(.node) }
        }
        if !Self.undo(policies, in: &config.policies, key: \.id) { conflicts.append(.app) }
        if var profile = config.profile {
            if !Self.undo(groups, in: &profile.groups, key: \.name) { conflicts.append(.group) }
            if !Self.undo(ruleSets, in: &profile.ruleSets, key: \.name) { conflicts.append(.ruleSet) }
            if !Self.undo(subscriptions, in: &profile.subscriptions, key: \.id) { conflicts.append(.subscription) }
            if !Self.undo(chains, in: &profile.chains, key: \.node) { conflicts.append(.chain) }
            // Which groups an import made is bookkeeping: nothing to keep apart.
            _ = Self.undo(localSources, in: &profile.localSources, key: \.id)
            config.profile = profile
        }
        for item in secrets.urls where config.secretURLs[item.key] != item.before {
            if config.secretURLs[item.key] == item.after {
                config.secretURLs[item.key] = item.before
            } else {
                conflicts.append(ruleSets.isEmpty ? .subscription : .ruleSet)
            }
        }
        // A rule set is an entry, a rule line and an address, a subscription an entry and an address: half of one would not compile.
        let isTied = !(ruleSets.isEmpty && subscriptions.isEmpty && secrets.urls.isEmpty)
        if !(isTied && !conflicts.isEmpty) { result.configuration = config }
        var seen = Set<Part>()
        result.conflicts += conflicts.filter { seen.insert($0).inserted }
        return result
    }

    /// Whether the change can be taken out again exactly. Checked before anything is applied: a part this type does not know would stay.
    func restores(_ before: ProxyConfiguration, from after: ProxyConfiguration) -> Bool {
        let undone = undoing(in: after, chosen: choice?.after)
        guard undone.conflicts.isEmpty else { return false }
        if rename != nil { return undone.configuration.nodeList.nodes.map(\.name) == before.nodeList.nodes.map(\.name) && undone.configuration.rules == before.rules }
        return undone.configuration == before
    }

    private static func undo(_ text: Pair<String>, in current: String) -> String? {
        ThreeWay.undo(before: text.before.components(separatedBy: "\n"), after: text.after.components(separatedBy: "\n"),
                      current: current.components(separatedBy: "\n"))?.joined(separator: "\n")
    }

    /// Returns whether every item could be put back.
    private static func undo<Value>(_ items: [Item<Value>], in list: inout [Value], key: KeyPath<Value, String>) -> Bool {
        var isClean = true
        for item in items {
            let index = list.firstIndex { $0[keyPath: key] == item.key }
            let current = index.map { list[$0] }
            if current == item.before { continue }
            guard current == item.after else {
                isClean = false
                continue
            }
            switch (index, item.before) {
            case let (index?, before?): list[index] = before
            case let (index?, nil): list.remove(at: index)
            case let (nil, before?):
                let present = list.map { $0[keyPath: key] }
                let front = item.following.first(where: present.contains).flatMap(present.firstIndex(of:))
                list.insert(before, at: front.map { $0 + 1 } ?? 0)
            case (nil, nil): break
            }
        }
        return isClean
    }
}
