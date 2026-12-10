import Foundation

/// 策略组…: every group the core lists, for the ones the 节点 page and 按服务分流 do not show (NF1). A row opens the group's
/// members; a group the owner made or imported can be deleted.
enum PolicyGroupList {
    struct Row: Identifiable, Equatable, Sendable {
        var id: String { name }
        var name: String
        /// 手动选择 / 自动选择 / 故障转移.
        var kind: String
        /// The member the group uses now (the node that carries traffic for an automatic group); nil when it has none to show.
        var current: String?
        /// A group nothing built in depends on: not 节点选择, 自动选择 or one of the seven service groups.
        var isDeletable: Bool
        /// No member to open (the group is hollow or not loaded yet).
        var isEmpty: Bool
    }

    static func rows(_ groups: [GroupSnapshot], profile: RoutingProfile?) -> [Row] {
        let stored = Set((profile?.groups ?? []).map(\.name))
        let protectsLegacy = !stored.contains(DefaultProfile.foreignAI)
        return groups.map { group in
            let isService = DefaultProfile.serviceGroups.contains(group.name)
                || (protectsLegacy && group.name == ServiceRouting.legacyForeignAI)
            return Row(name: group.name, kind: group.kind.label,
                       current: group.availability == .available && !group.currentIsUnknown ? group.listText : nil,
                       isDeletable: stored.contains(group.name) && !isService,
                       isEmpty: group.availability != .available || group.rows.isEmpty)
        }
    }
}

/// Deleting a group the owner made or imported (策略组…): the group goes, and so does its place in other groups' member lists and in
/// the import that made it. What points at it (an app, a rule, a chain) is left as it is and named in the confirmation: the core
/// blocks traffic to a target that is gone, never sends it direct.
enum ProfileGroupEdit {
    static func deleting(_ name: String, from configuration: ProxyConfiguration) -> ProxyConfiguration? {
        guard var profile = configuration.profile, profile.groups.contains(where: { $0.name == name }) else { return nil }
        let protectsLegacy = !profile.groups.contains(where: { $0.name == DefaultProfile.foreignAI })
        guard !DefaultProfile.serviceGroups.contains(name), !(protectsLegacy && name == ServiceRouting.legacyForeignAI) else { return nil }
        profile.groups.removeAll { $0.name == name }
        for index in profile.groups.indices { profile.groups[index].members.removeAll { $0 == name } }
        for index in profile.localSources.indices { profile.localSources[index].groups.removeAll { $0 == name } }
        var result = configuration
        result.profile = profile
        return result
    }

    /// The groups that list `name` as a member. Deleting it would drop it from their lists: a group that was on it falls to another
    /// member, which may be DIRECT, so it is refused instead (the owner removes it from them first).
    static func holders(of name: String, in profile: RoutingProfile?) -> [String] {
        (profile?.groups ?? []).filter { $0.members.contains(name) }.map(\.name)
    }

    /// Why the group cannot be deleted now, as the alert's sentences; nil when it can. A rule that names it would stop the whole
    /// configuration from taking effect, and another group that lists it would silently change what it uses. Apps and chains that
    /// name it only lose their target (the core blocks them); the confirmation says so.
    static func refusal(deleting name: String, from configuration: ProxyConfiguration) -> String? {
        var found = NodeReferences.find([name], policies: configuration.policies, rulesText: configuration.rules, profile: configuration.profile)
        found.apps = []
        found.chains = []
        var sentences = found.deletionSentences(multiple: false, noun: "策略组")
        let holders = holders(of: name, in: configuration.profile)
        if !holders.isEmpty { sentences.append("策略组 \(holders.joined(separator: "、")) 包含此策略组。") }
        return sentences.isEmpty ? nil : sentences.joined(separator: "\n")
    }
}
