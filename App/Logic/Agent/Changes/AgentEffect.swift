import Foundation

/// The groups and nodes traffic can end at under a configuration: what the rules, the app policies and the mode point at, followed through
/// the groups. Errs towards more: a group whose choice is not known counts with all its members.
struct AgentReach {
    private(set) var names = Set<String>()
    /// 自动选择 is among them, or a group that may hold any node: a node that exists is a node in use.
    private(set) var anyNode = false
    private var computed: [(filter: String?, sources: [String])] = []

    private let groups: [String: RoutingProfile.Group]
    private let chosen: [String: String]

    init(_ configuration: ProxyConfiguration, chosen: [String: String]) {
        groups = Dictionary((configuration.profile?.groups ?? []).map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        self.chosen = chosen
        if configuration.outboundMode == .global { visit(CoreDefaults.selectGroup) }
        for policy in configuration.policies { if case let .proxy(target) = policy.action { visit(target) } }
        for line in configuration.rules.components(separatedBy: "\n") where !line.hasPrefix("#") {
            if let target = ImportedRules.target(of: line) { visit(target) }
        }
        for chain in configuration.profile?.chains ?? [] where uses(node: chain.node) { visit(chain.via) }
    }

    private mutating func visit(_ name: String) {
        guard names.insert(name).inserted else { return }
        if name == CoreDefaults.autoGroup {
            anyNode = true
            return
        }
        let group = groups[name]
        if group == nil, name != CoreDefaults.selectGroup { return }
        if group?.type ?? .select == .select, let member = chosen[name] {
            visit(member)
            return
        }
        guard let group, group.filter != RoutingProfile.allNodesFilter else {
            anyNode = true
            return
        }
        group.members.forEach { visit($0) }
        if group.filter != nil || !group.sources.isEmpty { computed.append((group.filter, group.sources)) }
    }

    func uses(node name: String) -> Bool {
        anyNode || names.contains(name) || computed.contains { item in
            guard let filter = item.filter else { return true }
            guard let pattern = try? NSRegularExpression(pattern: filter) else { return true }
            return pattern.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
        }
    }

    func uses(subscription id: String) -> Bool {
        anyNode || computed.contains { $0.sources.isEmpty || $0.sources.contains(id) } || names.contains { $0.hasSuffix(" · " + id) }
    }
}

/// What ends at DIRECT under a configuration, whatever stands in between: an app pointed at DIRECT, or at a group that is on it, goes out
/// directly as much as one set to 直连. Rules the owner can read line by line are not looked at (D2).
private struct AgentDirect {
    private let configuration: ProxyConfiguration
    private let groups: [String: RoutingProfile.Group]
    private let chosen: [String: String]

    init(_ configuration: ProxyConfiguration, chosen: [String: String]) {
        self.configuration = configuration
        groups = Dictionary((configuration.profile?.groups ?? []).map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        self.chosen = chosen
    }

    func isNew(since old: AgentDirect) -> Bool {
        let existing = Set(old.groups.keys).union([CoreDefaults.selectGroup])
        if existing.contains(where: { ends($0) && !old.ends($0) }) { return true }
        if configuration.outboundMode == .global, ends(CoreDefaults.selectGroup), !old.isDefaultDirect { return true }
        let ids = Set((configuration.policies + old.configuration.policies).map(\.id))
        return ids.contains { goesDirect($0) && !old.goesDirect($0) }
    }

    /// 直连 mode, or 全局 while its group is on DIRECT: where an app without a policy goes.
    private var isDefaultDirect: Bool {
        configuration.outboundMode == .direct || configuration.outboundMode == .global && ends(CoreDefaults.selectGroup)
    }

    private func goesDirect(_ id: String) -> Bool {
        switch configuration.policies.first(where: { $0.id == id })?.action {
        case nil: isDefaultDirect
        case .direct?: true
        case .block?: false
        case let .proxy(target)?: ends(target)
        }
    }

    /// A group that picks by itself counts when it may pick DIRECT.
    private func ends(_ name: String, seen: Set<String> = []) -> Bool {
        if name == RoutingRules.direct { return true }
        guard !seen.contains(name) else { return false }
        let seen = seen.union([name])
        let group = groups[name]
        if group?.type ?? .select == .select {
            return (chosen[name] ?? group?.initial ?? group?.members.first).map { ends($0, seen: seen) } ?? false
        }
        return group?.members.contains { ends($0, seen: seen) } ?? false
    }
}

/// What a change means for the owner (AG1), read from the two configurations and never from the command's name.
enum AgentEffect {
    /// Why the owner has to agree first.
    enum Concern: String, CaseIterable, Sendable {
        /// A node, subscription or rule-set address nobody checked.
        case newAddress = "new_address"
        /// Credentials that cannot be had back.
        case removesSource = "removes_source"
        /// Traffic that was proxied goes out directly.
        case goesDirect = "goes_direct"
        /// Strict mode or 拦截 taken off an app.
        case lessStrict = "less_strict"
    }

    static func concerns(_ patch: AgentPatch, before: ProxyConfiguration, after: ProxyConfiguration, chosen: [String: String]) -> [Concern] {
        var found = Set<Concern>()
        if patch.mode?.after == .direct { found.insert(.goesDirect) }
        var next = chosen
        if let choice = patch.choice { next[choice.group] = choice.after }
        if AgentDirect(after, chosen: next).isNew(since: AgentDirect(before, chosen: chosen)) { found.insert(.goesDirect) }
        for item in patch.policies {
            if item.before?.strict == true, item.after?.strict != true { found.insert(.lessStrict) }
            if item.before?.action == .block, item.after?.action != .block { found.insert(.lessStrict) }
            if item.after?.action == .direct, item.before?.action != .direct { found.insert(.goesDirect) }
        }
        // A new name for a node is the same node.
        if patch.rename == nil, let links = patch.secrets.shareLinks {
            let (old, new) = (nodes(links.before), nodes(links.after))
            if new.contains(where: { old[$0.key] != $0.value }) { found.insert(.newAddress) }
            if old.keys.contains(where: { new[$0] == nil }) { found.insert(.removesSource) }
        }
        for item in patch.secrets.urls where item.after != nil { found.insert(.newAddress) }
        if patch.subscriptions.contains(where: { $0.after == nil }) { found.insert(.removesSource) }
        return Concern.allCases.filter(found.contains)
    }

    /// Whether connections may take another way, so the change has to be kept. A node no group draws from, a group nothing points at, or
    /// a subscription's name are not in anybody's way.
    static func touchesTraffic(_ patch: AgentPatch, before: ProxyConfiguration, after: ProxyConfiguration, chosen: [String: String]) -> Bool {
        if patch.mode != nil || patch.rules != nil || !patch.policies.isEmpty || !patch.ruleSets.isEmpty { return true }
        let old = AgentReach(before, chosen: chosen)
        var next = chosen
        if let choice = patch.choice { next[choice.group] = choice.after }
        let new = AgentReach(after, chosen: next)
        if let choice = patch.choice, old.names.contains(choice.group) || new.names.contains(choice.group) { return true }
        if let rename = patch.rename { return old.uses(node: rename.before) || new.uses(node: rename.after) }
        if let links = patch.secrets.shareLinks {
            let (was, now) = (nodes(links.before), nodes(links.after))
            if was.contains(where: { now[$0.key] != $0.value && old.uses(node: $0.key) }) { return true }
            if now.contains(where: { was[$0.key] != $0.value && new.uses(node: $0.key) }) { return true }
        }
        if patch.groups.contains(where: { old.names.contains($0.key) || new.names.contains($0.key) }) { return true }
        if patch.chains.contains(where: { old.uses(node: $0.key) || new.uses(node: $0.key) }) { return true }
        let sources = Set(patch.secrets.urls.map(\.key)).union(patch.subscriptions.filter { $0.before == nil || $0.after == nil }.map(\.key))
        return sources.contains { $0.hasPrefix(UserRuleSets.idPrefix) || old.uses(subscription: $0) || new.uses(subscription: $0) }
    }

    /// Where the change itself sends traffic: what `keep` has to find working, whatever the sample of connections says.
    static func exits(_ patch: AgentPatch, after: ProxyConfiguration) -> [String] {
        var found: [String] = []
        if let choice = patch.choice { found.append(choice.after) }
        if patch.mode?.after == .global { found.append(CoreDefaults.selectGroup) }
        for item in patch.policies { if case let .proxy(target)? = item.after?.action { found.append(target) } }
        found += patch.groups.compactMap { $0.after?.name }
        if let rules = patch.rules {
            let old = Set(rules.before.components(separatedBy: "\n"))
            found += rules.after.components(separatedBy: "\n").filter { !old.contains($0) && !$0.hasPrefix("#") }.compactMap(ImportedRules.target(of:))
        }
        if let rename = patch.rename { found.append(rename.after) }
        var seen: Set<String> = [RoutingRules.direct, RoutingRules.reject]
        return found.filter { seen.insert($0).inserted }
    }

    private static func nodes(_ links: String) -> [String: String] {
        let list = NodeList(text: links)
        return Dictionary(list.nodes.map { ($0.name, list.link(of: $0.name) ?? "") }, uniquingKeysWith: { first, _ in first })
    }
}
