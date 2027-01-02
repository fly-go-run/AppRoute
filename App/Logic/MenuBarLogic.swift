import Foundation

/// Which policy groups the menu bar panel lists.
enum MenuBarGroups {
    /// The panel stays short: at most this many groups.
    static let maxShown = 4
    /// Until the owner has chosen, the first selectable groups in the controller's order.
    static let defaultCount = 2

    /// A group the choice can name. The panel works on the core's live groups, Settings on the stored profile (so it works
    /// while Rabbo is off); both reduce to this, so the rules below are written once.
    struct Candidate: Equatable {
        var name: String
        /// A select group: the owner can switch its node from the panel (what the default picks from).
        var isManual: Bool
    }

    static func candidates(of groups: [GroupSnapshot]) -> [Candidate] {
        groups.map { Candidate(name: $0.name, isManual: $0.kind.isManual) }
    }

    /// The groups Settings offers, from the stored profile: 节点选择 and the profile's select groups, in that order. An
    /// automatic group (自动选择, a region group) is offered only while the stored choice already names it, so it can
    /// be switched off again without cluttering the list with the six region groups.
    static func candidates(profile: RoutingProfile?, chosen: [String]?) -> [Candidate] {
        let wanted = Set(chosen ?? [])
        var list = [Candidate(name: CoreDefaults.selectGroup, isManual: true)]
        if wanted.contains(CoreDefaults.autoGroup) { list.append(Candidate(name: CoreDefaults.autoGroup, isManual: false)) }
        for group in profile?.groups ?? [] {
            let manual = group.type == .select
            guard manual || wanted.contains(group.name), !list.contains(where: { $0.name == group.name }) else { continue }
            list.append(Candidate(name: group.name, isManual: manual))
        }
        return list
    }

    /// The candidates the panel lists: the stored names (`chosen`), or the first selectable ones while the owner has not
    /// chosen; names that are not candidates (the core no longer has them) are ignored.
    static func shown(_ candidates: [Candidate], chosen: [String]?) -> [Candidate] {
        guard let chosen else { return Array(candidates.filter(\.isManual).prefix(defaultCount)) }
        let wanted = Set(chosen)
        return Array(candidates.filter { wanted.contains($0.name) }.prefix(maxShown))
    }

    /// `groups` is what `NodeStore` lists (the core's own fallback groups are already left out). `chosen` is the
    /// stored names, or nil while the owner has not chosen; names the core no longer has are ignored.
    static func shown(_ groups: [GroupSnapshot], chosen: [String]?) -> [GroupSnapshot] {
        let names = Set(shown(candidates(of: groups), chosen: chosen).map(\.name))
        return groups.filter { names.contains($0.name) }
    }

    /// Another group may be switched on only below the maximum.
    static func canShowMore(_ candidates: [Candidate], chosen: [String]?) -> Bool {
        shown(candidates, chosen: chosen).count < maxShown
    }

    static func canShowMore(_ groups: [GroupSnapshot], chosen: [String]?) -> Bool {
        canShowMore(candidates(of: groups), chosen: chosen)
    }

    /// The stored choice after the group 「AI」 or 「国外 AI」 became 「其他国外 AI」; nil when neither is named.
    static func renamingForeignAI(_ chosen: [String],
                                  oldNames: Set<String> = [ProfileMigration.oldForeignAI, ServiceRouting.legacyForeignAI]) -> [String]? {
        guard chosen.contains(where: { oldNames.contains($0) }) else { return nil }
        var names: [String] = []
        for name in chosen {
            let renamed = oldNames.contains(name) ? DefaultProfile.foreignAI : name
            if !names.contains(renamed) { names.append(renamed) }
        }
        return names
    }

    /// Rewrites the stored choice in `defaults`; returns whether anything changed.
    static func migrateStoredForeignAI(in defaults: UserDefaults, key: String,
                                       oldNames: Set<String> = [ProfileMigration.oldForeignAI, ServiceRouting.legacyForeignAI]) -> Bool {
        guard let stored = defaults.stringArray(forKey: key),
              let renamed = renamingForeignAI(stored, oldNames: oldNames) else { return false }
        defaults.set(renamed, forKey: key)
        return true
    }

    /// The names to store after the owner toggles `name`. Starts from what is shown now (the default included), and keeps
    /// stored names that are not candidates at the moment: a subscription that is briefly missing must not lose the choice.
    static func toggled(_ name: String, in candidates: [Candidate], chosen: [String]?) -> [String] {
        var names = chosen ?? shown(candidates, chosen: nil).map(\.name)
        if let index = names.firstIndex(of: name) {
            names.remove(at: index)
        } else if canShowMore(candidates, chosen: names) {
            names.append(name)
        }
        return names
    }

    static func toggled(_ name: String, in groups: [GroupSnapshot], chosen: [String]?) -> [String] {
        toggled(name, in: candidates(of: groups), chosen: chosen)
    }
}

/// The menu bar mark's state: bright while Rabbo runs, dimmed while stopped, with a badge when the owner is needed.
struct MenuBarIcon: Equatable {
    var active: Bool
    var badge: Bool

    init(active: Bool, badge: Bool) {
        self.active = active
        self.badge = badge
    }

    init(phase: RunPhase, needsAttention: Bool) {
        active = RoutingStatus.isOn(phase: phase)
        badge = needsAttention
    }

    /// The core is down and not on its way up while routing should work: non-strict apps silently go direct, so the
    /// icon says so. Not while preparing (transient).
    static func coreNeedsAttention(phase: RunPhase, runtime: ExtensionRuntimeStatus?) -> Bool {
        RoutingStatus.canRetryCore(phase: phase, runtime: runtime)
    }
}

/// When the 开关 can be flipped, shared by the sidebar and the menu bar panel. It is disabled while there is no node to
/// proxy to, so turning it on always has something to start.
enum RoutingSwitch {
    /// The switch cannot be turned on without a node; one that is on can always be turned off, also mid-transition
    /// (the last tap wins).
    static func isEnabled(needsNodes: Bool, isOn: Bool) -> Bool { isOn || !needsNodes }
}

/// The panel's first row: where traffic leaves now, as the overview's exit card says it (the node 节点选择 uses, or 直连).
enum MenuBarExit: Equatable {
    case direct
    case node(String)

    /// 直连 mode sends everything direct while Rabbo is on; otherwise the exit is 节点选择's current node, followed through
    /// nested groups. Nil when there is nothing to name (no such group, an empty one, or a remembered one that does not say).
    /// While the core does not serve (off, starting, failed) `selectGroup` is the remembered one: the node the next start uses,
    /// which the panel shows without a delay while the header says why it carries no traffic (MB2).
    static func resolve(mode: OutboundMode, isOn: Bool, isLive: Bool, selectGroup: GroupSnapshot?) -> MenuBarExit? {
        if isOn, isLive, mode == .direct { return .direct }
        guard let group = selectGroup, group.availability == .available, !group.currentIsUnknown,
              let node = group.currentNode ?? group.current else { return nil }
        return node == RoutingRules.direct ? .direct : .node(ProxyTypeLabel.displayName(node))
    }
}

/// Whether the panel lists the running core's groups or the ones remembered from its last run (UX10, so a node can be chosen
/// before switching on).
enum MenuBarGroupSource: Equatable {
    case live, remembered

    static func of(routingOn: Bool, connected: Bool, hasLoaded: Bool, loadFailed: Bool) -> MenuBarGroupSource {
        routingOn && connected && hasLoaded && !loadFailed ? .live : .remembered
    }
}

/// Menu bar choices use the same names, duplicate markers and regions as the main node list.
enum MenuBarNodeList {
    static func sections(group: GroupSnapshot, groups: [GroupSnapshot], protocols: NodeProtocolIndex,
                         isLive: Bool, search: String) -> [NodeTileSections.Section] {
        let tiles = group.rows.map { row in
            var tile = NodeTile.make(row, groups: groups, protocols: protocols, showsDelay: isLive)
            if tile.kind == .group {
                if tile.id == CoreDefaults.selectGroup { tile.title = ServiceRouting.followLabel }
                if tile.id == DefaultProfile.foreignAI { tile.title = ServiceRouting.followForeignAILabel }
            }
            return tile
        }
        // Mark duplicates before filtering, so a search by subscription still shows that subscription.
        let sections = NodeTileSections.make(all: tiles, shown: tiles, bySource: false)
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return sections }
        return sections.compactMap { section in
            var result = section
            result.tiles = section.tiles.filter {
                $0.title.localizedCaseInsensitiveContains(query) || ($0.kind == .group && $0.id.localizedCaseInsensitiveContains(query))
                    || $0.source?.localizedCaseInsensitiveContains(query) == true
            }
            return result.tiles.isEmpty ? nil : result
        }
    }
}

/// The panel's card under the mode (MB2): 节点选择 as the exit block on top, then the other groups the owner chose, one row each.
enum MenuBarCard {
    struct Layout: Equatable {
        /// The exit block: the node 节点选择 uses (or 直连). Its shape follows the outbound mode only, not the run state: nil in 直连
        /// mode (the mode control says it, also while stopped: the next start would not use that node) and when there is no exit
        /// to name (no such group, a remembered automatic one).
        var exit: MenuBarExit?
        /// The group the exit block opens; nil when it is not a select group (the block is then not a control).
        var exitGroup: String?
        /// The groups shown as plain rows, in the controller's order.
        var rows: [String]
    }

    /// - Parameters:
    ///   - listed: the groups chosen in Settings (`MenuBarSettings.shown`), in the controller's order.
    ///   - selectGroup: 节点选择 among the groups the panel works on, listed or not.
    static func layout(exit: MenuBarExit?, mode: OutboundMode, isOn: Bool, listed: [GroupSnapshot],
                       selectGroup: GroupSnapshot?) -> Layout {
        let shownExit = mode == .direct ? nil : exit
        let exitGroup = shownExit != nil && selectGroup?.kind.isManual == true ? selectGroup?.name : nil
        // The exit block is 节点选择: its row would say the same node again.
        let rows = listed.map(\.name).filter { shownExit == nil || $0 != CoreDefaults.selectGroup }
        return Layout(exit: shownExit, exitGroup: exitGroup, rows: rows)
    }
}

/// What a group's row says on its trailing side (MB2): the member chosen in the group. A member that is a group is named as
/// the 使用 menus name it (`跟随节点选择`), not by the node it resolves to; that node is in the tooltip (taste 4).
struct MenuBarMemberText: Equatable {
    var text: String
    /// A node (the view puts its flag in front); false for a member group and for 直连.
    var isNode: Bool
    /// The chain down to the node that carries traffic (`节点选择 → 香港 Reality`).
    var help: String

    /// Nil when there is nothing to name: an automatic group remembered from the last run, a group the core does not list.
    static func of(_ group: GroupSnapshot) -> MenuBarMemberText? {
        guard !group.currentIsUnknown, let listed = group.listText else { return nil }
        if let current = group.current, group.rows.contains(where: { $0.name == current && $0.isGroup }) {
            return MenuBarMemberText(text: followLabel(current), isNode: false, help: group.currentText)
        }
        let isNode = (group.currentNode ?? group.current).map { ProxyTypeLabel.builtinName($0) == nil } ?? false
        return MenuBarMemberText(text: listed, isNode: isNode && listed != "—", help: group.currentText)
    }

    /// A member group as the service groups' 使用 menus name it.
    static func followLabel(_ group: String) -> String {
        switch group {
        case CoreDefaults.selectGroup: return ServiceRouting.followLabel
        case DefaultProfile.foreignAI: return ServiceRouting.followForeignAILabel
        default: return ProxyTypeLabel.displayName(group)
        }
    }
}

/// A formatted figure split for the panel's tiles: the number large, the unit small beside it (`12.4` `MB/s`).
enum MenuBarFigure {
    static func split(_ text: String) -> (number: String, unit: String) {
        guard let space = text.lastIndex(of: " ") else { return (text, "") }
        return (String(text[..<space]), String(text[text.index(after: space)...]))
    }
}

/// How the node page lays out a group's members (MB2): 自动选择, 直连 and member groups as full-width rows, nodes as two-column
/// tiles under their region's title.
enum MenuBarNodePage {
    enum Block: Equatable, Identifiable {
        case row(NodeTile)
        case title(String)
        case grid(id: String, tiles: [NodeTile])

        var id: String {
            switch self {
            case .row(let tile): return "row:\(tile.id)"
            case .title(let title): return "title:\(title)"
            case .grid(let id, _): return "grid:\(id)"
            }
        }
    }

    static let columns = 2

    static func blocks(_ sections: [NodeTileSections.Section]) -> [Block] {
        var blocks: [Block] = []
        for section in sections {
            let rows = section.tiles.filter { !$0.isNode }
            let nodes = section.tiles.filter(\.isNode)
            blocks += rows.map(Block.row)
            if let title = section.title, !nodes.isEmpty { blocks.append(.title(title)) }
            if !nodes.isEmpty { blocks.append(.grid(id: section.id, tiles: nodes)) }
        }
        return blocks
    }

    /// The tiles in the order the arrow keys move through them (`TileFocus`): a full-width row is a run of its own, so up and
    /// down step from a row to the grid below it and back.
    static func focusRuns(_ blocks: [Block]) -> [[String]] {
        blocks.compactMap { block in
            switch block {
            case .row(let tile): return [tile.id]
            case .grid(_, let tiles): return tiles.map(\.id)
            case .title: return nil
            }
        }
    }

    /// The search field is offered past this many members, as on the 节点 page.
    static func offersSearch(memberCount: Int) -> Bool { memberCount > NodeTileSections.threshold }

    /// However short the home page is (stopped), the node page has room for a few rows of tiles.
    static let minimumHeight: CGFloat = 340
}

/// The keys the panel answers itself while it is the key window (MB2). The panel belongs to an app that is usually not active,
/// so the footer's ⌘Q and ⌘, are handled here rather than left to the menu bar; Esc leaves the node page.
enum MenuBarKey: Equatable {
    case quit, settings, clearSearch, back

    /// Esc goes as on the Mac elsewhere: to the input method while it holds unconfirmed text, then it clears the search, then it
    /// leaves the node page.
    /// - Parameters:
    ///   - characters: the key without modifiers.
    ///   - command: ⌘ is held; `otherModifiers`: ⇧, ⌥ or ⌃ is held too (another shortcut, left alone).
    ///   - hasMarkedText: the focused text has unconfirmed input-method text.
    static func action(characters: String?, command: Bool, otherModifiers: Bool, isEscape: Bool, onNodePage: Bool,
                       hasMarkedText: Bool = false, searchHasText: Bool = false) -> MenuBarKey? {
        guard !otherModifiers, !hasMarkedText else { return nil }
        if command {
            switch characters?.lowercased() {
            case "q": return .quit
            case ",": return .settings
            default: return nil
            }
        }
        guard isEscape, onNodePage else { return nil }
        return searchHasText ? .clearSearch : .back
    }
}
