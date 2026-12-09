import Foundation

/// UX10: the policy groups the core last listed, kept by the app so 节点与策略组 can show them (and take a choice in a
/// select group) while AppRoute is off. Names, kinds, member order and the current member only: no delays, no server, no
/// credential.
struct RememberedGroup: Codable, Equatable, Sendable {
    struct Member: Codable, Equatable, Sendable {
        var name: String
        /// The protocol as the member table shows it (`ProxyTypeLabel.text`).
        var type: String
        var isGroup: Bool
    }

    var name: String
    var kind: PolicyGroupKind
    var members: [Member]
    var current: String?
}

struct RememberedGroups: Codable, Equatable, Sendable {
    var groups: [RememberedGroup] = []

    init(groups: [RememberedGroup] = []) { self.groups = groups }

    /// What a running core listed. A group that is empty or not loaded has no members to remember.
    init(live: [GroupSnapshot]) {
        groups = live.filter { $0.availability == .available && !$0.rows.isEmpty }.map { group in
            RememberedGroup(name: group.name, kind: group.kind,
                            members: group.rows.map { .init(name: $0.name, type: $0.type, isGroup: $0.isGroup) }, current: group.current)
        }
    }

    /// The groups the list shows while AppRoute is off: the remembered ones the profile still has (the two built-in groups
    /// always exist), in the order the core listed them. A group renamed or removed meanwhile is left out, and a profile
    /// group that never ran is not here to begin with.
    ///
    /// `nodes` (NF2) takes out the members that are nodes the stored configuration no longer has, so a deleted subscription or
    /// node leaves the tiles while AppRoute is off; nil (not read yet, fixtures) keeps every member.
    func snapshots(profile: RoutingProfile?, nodes: KnownNodes? = nil) -> [GroupSnapshot] {
        let known = Set([CoreDefaults.selectGroup, CoreDefaults.autoGroup] + (profile?.groups.map(\.name) ?? []))
        let shown = groups.filter { known.contains($0.name) }.map { nodes?.filtering($0) ?? $0 }
        let byName = Dictionary(shown.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        return shown.map { group in
            // An automatic group picks by itself while AppRoute runs: what it picked last time is not a fact now (UX10).
            let current = group.kind.isManual ? group.current : nil
            let node = current.map { leaf(of: $0, in: byName) }
            var snapshot = GroupSnapshot(name: group.name, kind: group.kind, current: current, currentNode: node, currentDelay: .unknown,
                                         rows: group.members.map { member in
                                             NodeRow(name: member.name, type: member.type, delay: .unknown, isCurrent: member.name == current,
                                                     isTestable: false, isGroup: member.isGroup)
                                         })
            snapshot.currentIsUnknown = !group.kind.isManual
            return snapshot
        }
    }

    /// What a select group's choice resolves to: through the select groups it points at (their choices are the owner's), but
    /// not through an automatic group, which stays as its own name (stops on a cycle).
    private func leaf(of name: String, in byName: [String: RememberedGroup]) -> String {
        var name = name
        var seen: Set<String> = []
        while let group = byName[name], group.kind.isManual, let next = group.current, seen.insert(name).inserted { name = next }
        return name
    }

    /// These groups with `member` chosen in the select group `group`; nil when there is nothing to change (not a select group,
    /// not a member, already the choice).
    func choosing(_ member: String, in group: String) -> RememberedGroups? {
        guard let index = groups.firstIndex(where: { $0.name == group }), groups[index].kind.isManual,
              groups[index].current != member, groups[index].members.contains(where: { $0.name == member }) else { return nil }
        var result = self
        result.groups[index].current = member
        return result
    }
}

/// NF2: the node names the stored configuration still has, to drop remembered members that are gone. A node source that has no
/// node list yet (never fetched, no cache) could own any member named after it, so those members are kept: never guess.
struct KnownNodes: Equatable, Sendable {
    /// Manual nodes, the core names of every listed source's nodes, and the group names.
    private(set) var names: Set<String>
    /// Ids of the profile's subscriptions and local sources without a node list in their state. The core names a source's nodes
    /// `<name> · <id>` (`SubscriptionNodeNames`), so the id tells whose a member would be.
    private(set) var unlistedSources: Set<String>

    init(names: Set<String>, unlistedSources: Set<String> = []) {
        self.names = names
        self.unlistedSources = unlistedSources
    }

    init(manual: [String], profile: RoutingProfile?, states: [String: SubscriptionState]) {
        var names = Set(manual + [CoreDefaults.selectGroup, CoreDefaults.autoGroup] + (profile?.groups.map(\.name) ?? []))
        var unlisted: Set<String> = []
        for id in (profile?.subscriptions.map(\.id) ?? []) + (profile?.localSources.map(\.id) ?? []) {
            let listed = states[id]?.nodeList ?? []
            if listed.isEmpty { unlisted.insert(id) }
            for node in listed { names.insert(SubscriptionNodeNames.internalName(original: node.name, id: id)) }
        }
        self.init(names: names, unlistedSources: unlisted)
    }

    /// The group without its members that are unknown nodes; a current member that went with them is cleared.
    fileprivate func filtering(_ group: RememberedGroup) -> RememberedGroup {
        var result = group
        result.members.removeAll { member in
            !member.isGroup && ProxyTypeLabel.builtinName(member.name) == nil && !names.contains(member.name)
                && !unlistedSources.contains { member.name.hasSuffix(SubscriptionNodeNames.separator + $0) }
        }
        if let current = result.current, !result.members.contains(where: { $0.name == current }) { result.current = nil }
        return result
    }
}

/// The file behind `RememberedGroups`, next to the subscription states.
struct RememberedGroupsStore: Sendable {
    let fileURL: URL

    /// `~/Library/Application Support/AppRoute/groups.json`
    static func defaultFileURL() -> URL {
        ConfigurationBackup.defaultFileURL().deletingLastPathComponent().appendingPathComponent("groups.json")
    }

    func load() -> RememberedGroups {
        guard let data = try? Data(contentsOf: fileURL), let groups = try? JSONDecoder().decode(RememberedGroups.self, from: data) else {
            return RememberedGroups()
        }
        return groups
    }

    func save(_ groups: RememberedGroups) {
        let directory = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(groups), (try? data.write(to: fileURL, options: .atomic)) != nil else { return }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }
}
