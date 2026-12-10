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
        /// The measured delay of the currently resolved node (nil when direct, unmeasured, or not live).
        var resolvedDelay: DelayState? = nil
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

    /// The service groups among `groups`, in the order the page lists them. Only built-in service groups: an imported or user-made
    /// group is never shown as a service, even when it is a select group (it is under 策略组…). A group that is not loaded or has
    /// no member is left out.
    static func rows(_ groups: [GroupSnapshot]) -> [Row] {
        DefaultProfile.serviceGroups.compactMap { name in
            guard let group = groups.first(where: { $0.name == name }), group.kind == .selector, group.availability == .available,
                  !group.rows.isEmpty else { return nil }
            return row(for: group)
        }
    }

    static func row(for group: GroupSnapshot) -> Row {
        var menu = Menu()
        var byRegion: [String: [Option]] = [:]
        for member in group.rows {
            switch member.name {
            case DefaultProfile.foreignAI: menu.specials.append(Option(id: member.name, label: followForeignAILabel))
            case CoreDefaults.selectGroup: menu.specials.append(Option(id: member.name, label: followLabel))
            case "DIRECT": menu.specials.append(Option(id: member.name, label: "直连"))
            case CoreDefaults.autoGroup: menu.specials.append(Option(id: member.name, label: CoreDefaults.autoGroup))
            default:
                // A group an older profile put in (a region group) is not offered; it is shown while it is the choice.
                guard !member.isGroup, ProxyTypeLabel.builtinName(member.name) == nil else { continue }
                let title = NodeFlag.region(of: member.displayName) ?? NodeTileSections.otherTitle
                byRegion[title, default: []].append(Option(id: member.name, label: NodeFlag.prefixed(member.displayName)))
            }
        }
        menu.specials.sort { rank($0.id) < rank($1.id) }
        menu.regions = NodeTileSections.regionOrder.compactMap { title in byRegion[title].map { Region(title: title, options: $0) } }
        let current = group.current
        let label = current.map { member in
            Self.label(for: member, menu: menu, isGroup: group.rows.first { $0.name == member }?.isGroup == true)
        } ?? "—"
        let resolved: String? = {
            guard let current, current == DefaultProfile.foreignAI || current == CoreDefaults.selectGroup || current == CoreDefaults.autoGroup
                    || group.rows.first(where: { $0.name == current })?.isGroup == true,
                  let node = group.currentNode, node != current else { return nil }
            return "当前节点：\(NodeFlag.prefixed(ProxyTypeLabel.displayName(node)))"
        }()
        let gone = current.map { member in !group.rows.contains { $0.name == member } } ?? false
        let isDirect = current == "DIRECT" || group.currentNode == "DIRECT"
        let delay: DelayState? = isDirect ? nil : group.currentDelay
        return Row(name: group.name, current: current, label: label, resolvedHelp: resolved, resolvedDelay: delay, targetIsGone: gone, menu: menu)
    }

    static let followLabel = "跟随节点选择"
    static let followForeignAILabel = "跟随\(DefaultProfile.foreignAI)"
    /// Previous name of `DefaultProfile.foreignAI` before Claude / OpenAI / Gemini were split out.
    static let legacyForeignAI = "国外 AI"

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
            guard DefaultProfile.serviceGroups.contains(group.name) || group.name == legacyForeignAI,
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
    static func migrateForeignAISplit(_ configuration: ProxyConfiguration) -> ProxyConfiguration? {
        guard let profile = configuration.profile else { return nil }
        let newNames = Set(DefaultProfile.specificForeignAIGroups + [DefaultProfile.foreignAI])
        guard !newNames.contains(where: { ProfileMigration.hasNode(named: $0, in: configuration.shareLinks) }) else { return nil }
        guard let result = splitForeignAI(profile: profile, rules: configuration.rules) else { return nil }

        var migrated = configuration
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
        if let remembered = migrated.pendingSelections.removeValue(forKey: legacyForeignAI) {
            migrated.pendingSelections[DefaultProfile.foreignAI] = remembered
        }
        if var last = migrated.lastGood, let lastProfile = last.profile,
           let movedLast = splitForeignAI(profile: lastProfile, rules: last.rules) {
            last.profile = movedLast.profile
            last.rules = movedLast.rules
            migrated.lastGood = last
        }
        return migrated
    }

    private static func splitForeignAI(profile: RoutingProfile, rules: String) -> (profile: RoutingProfile, rules: String)? {
        guard let foreignIndex = profile.groups.firstIndex(where: { $0.name == legacyForeignAI && $0.type == .select }),
              !profile.groups.contains(where: { $0.name == DefaultProfile.foreignAI }),
              !profile.groups.contains(where: { DefaultProfile.specificForeignAIGroups.contains($0.name) }) else {
            return nil
        }
        var profile = profile
        profile.groups[foreignIndex].name = DefaultProfile.foreignAI
        let specificGroups = DefaultProfile.specificForeignAIGroups.map { name in
            RoutingProfile.Group(
                name: name, type: .select,
                members: [DefaultProfile.foreignAI, CoreDefaults.selectGroup, CoreDefaults.autoGroup, "DIRECT"],
                initial: DefaultProfile.foreignAI,
                filter: RoutingProfile.allNodesFilter
            )
        }
        profile.groups.insert(contentsOf: specificGroups, at: foreignIndex)

        // Insert the three specific rule sets right before `geosite-ai` (if present and not already added).
        let existingSets = Set(profile.ruleSets.map(\.name))
        let toAdd = DefaultProfile.specificForeignAIRuleSets.filter { !existingSets.contains($0.set.name) }
        if !toAdd.isEmpty, let aiSetIndex = profile.ruleSets.firstIndex(where: { $0.name == "geosite-ai" }) {
            profile.ruleSets.insert(contentsOf: toAdd.map(\.set), at: aiSetIndex)
        }

        // Rewrite `国外 AI` targets to `其他国外 AI` and insert the specific `RULE-SET` lines before `geosite-ai`.
        let normalized = rules.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.components(separatedBy: "\n")
        var out: [String] = []
        var insertedRuleLines = false
        for line in lines {
            let rewritten = ProfileMigration.renamingTarget(in: line, from: legacyForeignAI, to: DefaultProfile.foreignAI) ?? line
            let trimmed = rewritten.trimmingCharacters(in: .whitespaces)
            if !insertedRuleLines, !toAdd.isEmpty, trimmed.uppercased().hasPrefix("RULE-SET,GEOSITE-AI,") {
                for entry in toAdd {
                    out.append("RULE-SET,\(entry.set.name),\(entry.target)")
                }
                insertedRuleLines = true
            }
            out.append(rewritten)
        }
        return (profile, out.joined(separator: "\n"))
    }
}
