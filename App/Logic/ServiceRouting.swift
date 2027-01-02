import Foundation

/// 按服务分流 (NF1): the built-in service groups as one row each, with a quiet menu to point a group at 节点选择, 直连,
/// 自动选择 or one node. Policy groups stay in the engine; this is the everyday view of the seven the default profile has.
enum ServiceRouting {
    /// One row: a service group, what it uses now, and what it can use.
    struct Row: Identifiable, Equatable, Sendable {
        var id: String { name }
        var name: String
        /// The member the group has chosen, by core name.
        var current: String?
        /// What the closed menu reads: 跟随节点选择, 直连, 自动选择, or the node's name with its flag.
        var label: String
        /// The node the group resolves to when it is not a node itself (跟随节点选择, 自动选择); nil otherwise.
        var resolvedHelp: String?
        /// The choice names a member the group no longer has (a node a subscription update removed, kept in what was remembered):
        /// the row says 目标已失效.
        var targetIsGone = false
        var menu: Menu
    }

    struct Option: Identifiable, Equatable, Sendable {
        /// The member's core name, which is what the switch sends.
        var id: String
        var label: String
    }

    struct Region: Identifiable, Equatable, Sendable {
        var title: String
        var options: [Option]
        var id: String { title }
    }

    struct Menu: Equatable, Sendable {
        /// 跟随节点选择, 直连, 自动选择: the members the group has of those, in that order.
        var specials: [Option] = []
        /// The nodes by region, in the page's order (`NodeTileSections.regionOrder`), regions without a node left out.
        var regions: [Region] = []
    }

    /// An import can own a group with the same name as a built-in.
    /// The split AI groups always have a parent or a legacy region layout.
    static func isService(_ name: String, in profile: RoutingProfile) -> Bool {
        guard !profile.localSources.contains(where: { $0.groups.contains(name) }) else { return false }
        if name == legacyForeignAI {
            return !profile.groups.contains { $0.name == DefaultProfile.foreignAI }
        }
        guard DefaultProfile.specificForeignAIGroups.contains(name) else {
            return DefaultProfile.serviceGroups.contains(name)
        }
        guard let group = profile.groups.first(where: { $0.name == name }), group.type == .select,
              group.sources.isEmpty, group.excludeFilter == nil else { return false }
        if group.members.contains(DefaultProfile.foreignAI) { return true }
        guard let entry = DefaultProfile.specificForeignAIRuleSets.first(where: { $0.target == name }),
              profile.ruleSets.contains(where: { $0.name == entry.set.name && $0.url == entry.set.url }) else { return false }
        return group.members.contains(CoreDefaults.selectGroup) && profile.groups.contains {
            $0.type == .urlTest && group.members.contains($0.name)
        }
    }

    /// The service groups among `groups`, in the order the page lists them. Only built-in service groups: an imported or user-made
    /// group is never shown as a service, even when it is a select group (it is under 策略组…). A group that is not loaded or has
    /// no member is left out.
    static func rows(_ groups: [GroupSnapshot], profile: RoutingProfile? = nil) -> [Row] {
        let hasNewForeignAI = groups.contains { $0.name == DefaultProfile.foreignAI }
        return DefaultProfile.serviceGroups.compactMap { name in
            // If foreign-AI split migration was skipped (e.g. a user node named Claude), keep showing the legacy 「国外 AI」 row.
            let lookup = (name == DefaultProfile.foreignAI && !hasNewForeignAI) ? legacyForeignAI : name
            if let profile, !isService(lookup, in: profile) { return nil }
            guard let group = groups.first(where: { $0.name == lookup }), group.kind == .selector, group.availability == .available,
                  !group.rows.isEmpty else { return nil }
            return row(for: group)
        }
    }

    /// 概览 shows up to three choices. A service inheriting the shared AI policy needs no
    /// separate slot when the parent is visible. Explicit choices take priority.
    static func featured(from rows: [Row]) -> [Row] {
        let customised = rows.filter { row in
            guard let current = row.current else { return false }
            return current != DefaultProfile.defaultChoice(for: row.name)
        }
        var picked = Array(customised.prefix(3))
        let defaults = [DefaultProfile.foreignAI, legacyForeignAI, "流媒体", "Telegram", "谷歌服务"]
        for name in defaults where picked.count < 3 {
            if let row = rows.first(where: { $0.name == name }), !picked.contains(where: { $0.id == row.id }) {
                picked.append(row)
            }
        }
        return picked
    }

    static func row(for group: GroupSnapshot) -> Row {
        var menu = Menu()
        var byRegion: [String: [Option]] = [:]
        for member in group.rows {
            switch member.name {
            case DefaultProfile.foreignAI: menu.specials.append(Option(id: member.name, label: followForeignAILabel))
            case CoreDefaults.selectGroup: menu.specials.append(Option(id: member.name, label: followLabel))
            case "DIRECT": menu.specials.append(Option(id: member.name, label: String(localized: "直连")))
            case CoreDefaults.autoGroup: menu.specials.append(Option(id: member.name, label: ProxyTypeLabel.displayName(CoreDefaults.autoGroup)))
            default:
                // A group an older profile put in (a region group) is not offered; it is shown while it is the choice.
                guard !member.isGroup, ProxyTypeLabel.builtinName(member.name) == nil else { continue }
                let title = NodeFlag.region(of: member.displayName) ?? NodeTileSections.otherTitle
                byRegion[title, default: []].append(Option(id: member.name, label: NodeFlag.prefixed(member.displayName)))
            }
        }
        menu.specials.sort { rank($0.id) < rank($1.id) }
        menu.regions = NodeTileSections.regionOrder.compactMap { title in byRegion[title].map { Region(title: title.inAppLanguage, options: $0) } }
        let current = group.current
        let label = current.map { member in
            Self.label(for: member, menu: menu, isGroup: group.rows.first { $0.name == member }?.isGroup == true)
        } ?? "—"
        let resolved: String? = {
            guard let current, current == DefaultProfile.foreignAI || current == CoreDefaults.selectGroup || current == CoreDefaults.autoGroup
                    || group.rows.first(where: { $0.name == current })?.isGroup == true,
                  let node = group.currentNode, node != current else { return nil }
            return String(localized: "当前节点：\(NodeFlag.prefixed(ProxyTypeLabel.displayName(node)))")
        }()
        let gone = current.map { member in !group.rows.contains { $0.name == member } } ?? false
        return Row(name: group.name, current: current, label: label, resolvedHelp: resolved, targetIsGone: gone, menu: menu)
    }

    static let followLabel = String(localized: "跟随节点选择")
    static let followForeignAILabel = String(localized: "跟随\(ProxyTypeLabel.displayName(DefaultProfile.foreignAI))")
    /// Previous name of `DefaultProfile.foreignAI` before Claude / OpenAI / Gemini were split out.
    static let legacyForeignAI = DefaultProfile.legacyForeignAI

    private static func rank(_ name: String) -> Int {
        switch name {
        case DefaultProfile.foreignAI: return 0
        case CoreDefaults.selectGroup: return 1
        case "DIRECT": return 2
        default: return 3
        }
    }

    private static func label(for member: String, menu: Menu, isGroup: Bool) -> String {
        if let special = menu.specials.first(where: { $0.id == member }) { return special.label }
        if let option = menu.regions.lazy.flatMap(\.options).first(where: { $0.id == member }) { return option.label }
        // A choice the menu does not list: a region group of an older profile (its own name, a group has no flag), or a node that left.
        if isGroup { return ProxyTypeLabel.displayName(member) }
        return NodeFlag.prefixed(ProxyTypeLabel.displayName(member))
    }

    // MARK: Migration

    /// What an older profile's service groups gain (NF1): every node as a member (`allNodesFilter`), and 自动选择 and DIRECT where they
    /// were missing, so 按服务分流 can offer them. Additive: every member, the group's order and its current choice stay, so routing
    /// does not change. A group the owner or an import shaped differently (a filter, sources, members that are neither
    /// 节点选择, 自动选择, DIRECT nor one of the profile's own url-test groups) is left alone. nil when nothing changes.
    static func migrate(_ configuration: ProxyConfiguration) -> ProxyConfiguration? {
        guard var profile = configuration.profile else { return nil }
        let regionGroups = Set(profile.groups.filter { $0.type == .urlTest }.map(\.name))
        let usual = regionGroups.union([CoreDefaults.selectGroup, CoreDefaults.autoGroup, "DIRECT"])
        var changed = false
        for index in profile.groups.indices {
            let group = profile.groups[index]
            guard isService(group.name, in: profile),
                  group.type == .select, group.filter == nil, group.sources.isEmpty,
                  group.excludeFilter == nil, Set(group.members).isSubset(of: usual) else { continue }
            profile.groups[index].filter = RoutingProfile.allNodesFilter
            for member in [CoreDefaults.autoGroup, "DIRECT"] where !group.members.contains(member) {
                profile.groups[index].members.append(member)
            }
            changed = true
        }
        guard changed else { return nil }
        var migrated = configuration
        migrated.profile = profile
        return migrated
    }

    /// Splits a saved configuration's built-in 「国外 AI」 group into Claude, OpenAI, Gemini (each defaulting to
    /// 「其他国外 AI」 so existing routing stays unchanged) plus 「其他国外 AI」. Idempotent: returns nil when the profile
    /// already migrated, has no built-in 「国外 AI」 group, or a user node takes one of the new names.
    ///
    /// `rememberedForeignAI`: the last live node chosen for 「国外 AI」 from `RememberedGroupsStore`, staged into
    /// `pendingSelections["其他国外 AI"]` when no pending choice already exists so upgrading preserves the live choice.
    static func migrateForeignAISplit(_ configuration: ProxyConfiguration, rememberedForeignAI: String? = nil) -> ProxyConfiguration? {
        guard let profile = configuration.profile else { return nil }
        guard let result = DefaultProfile.splitForeignAI(profile: profile, rules: configuration.rules,
                                                         shareLinks: configuration.shareLinks) else { return nil }

        var migrated = configuration
        // Rollback shares the current policies. If the old snapshot cannot
        // safely adopt the same group name, keep the entire configuration.
        if var last = migrated.lastGood, let lastProfile = last.profile {
            if let split = DefaultProfile.splitForeignAI(profile: lastProfile, rules: last.rules, shareLinks: last.shareLinks) {
                last.profile = split.profile
                last.rules = split.rules
                migrated.lastGood = last
            } else if lastProfile.groups.contains(where: { $0.name == legacyForeignAI }) {
                return nil
            }
        }
        migrated.profile = result.profile
        migrated.rules = result.rules
        for index in migrated.policies.indices {
            guard case let .proxy(target) = migrated.policies[index].action else { continue }
            switch target {
            case legacyForeignAI:
                migrated.policies[index].action = .proxy(target: DefaultProfile.foreignAI)
            case legacyForeignAI + RoutingRules.fallbackSuffix:
                migrated.policies[index].action = .proxy(target: DefaultProfile.foreignAI + RoutingRules.fallbackSuffix)
            default: break
            }
        }
        let pending = migrated.pendingSelections.removeValue(forKey: legacyForeignAI)
        if migrated.pendingSelections[DefaultProfile.foreignAI] == nil,
           let choice = pending ?? rememberedForeignAI?.trimmingCharacters(in: .whitespacesAndNewlines), !choice.isEmpty {
            migrated.pendingSelections[DefaultProfile.foreignAI] = choice
        }
        migrated.pendingSelections = migrated.pendingSelections.mapValues {
            $0 == legacyForeignAI ? DefaultProfile.foreignAI : $0
        }
        return migrated
    }
}
