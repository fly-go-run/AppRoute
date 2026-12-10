import AppKit
import Foundation

/// Which policy groups the menu bar panel lists.
enum MenuBarGroups {
    /// The panel stays short: at most this many groups.
    static let maxShown = 4
    /// Until the owner has chosen, the first selectable groups in the controller's order.
    static let defaultCount = 2

    /// A group the choice can name. The panel works on the core's live groups, Settings on the stored profile (so it works
    /// while AppRoute is off); both reduce to this, so the rules below are written once.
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
    static func renamingForeignAI(_ chosen: [String]) -> [String]? {
        let oldNames: Set<String> = [ProfileMigration.oldForeignAI, ServiceRouting.legacyForeignAI]
        guard chosen.contains(where: { oldNames.contains($0) }) else { return nil }
        var names: [String] = []
        for name in chosen {
            let renamed = oldNames.contains(name) ? DefaultProfile.foreignAI : name
            if !names.contains(renamed) { names.append(renamed) }
        }
        return names
    }

    /// Rewrites the stored choice in `defaults`; returns whether anything changed.
    static func migrateStoredForeignAI(in defaults: UserDefaults, key: String) -> Bool {
        guard let stored = defaults.stringArray(forKey: key), let renamed = renamingForeignAI(stored) else { return false }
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

/// The menu bar mark's state: bright while AppRoute runs, dimmed while stopped, with a badge when the owner is needed.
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

    /// 直连 mode sends everything direct while AppRoute is on; otherwise the exit is 节点选择's current node, followed through
    /// nested groups. Nil when there is nothing to name (no such group, an empty one, or a remembered one that does not say), and
    /// while the switch is on but the core does not serve (starting, failed, retrying): a remembered node carries no traffic then,
    /// and the header says why. Off, the remembered node is the one the next start uses.
    static func resolve(mode: OutboundMode, isOn: Bool, isLive: Bool, selectGroup: GroupSnapshot?) -> MenuBarExit? {
        if isOn, !isLive { return nil }
        if isOn, mode == .direct { return .direct }
        guard let group = selectGroup, group.availability == .available, !group.currentIsUnknown,
              let node = group.currentNode ?? group.current else { return nil }
        return ProxyTypeLabel.builtinName(node) == "直连" ? .direct : .node(ProxyTypeLabel.displayName(node))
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

/// How many tiles sit in a row of the panel's expanded group. A compact tile is about 140 pt wide: flag, name and delay leave
/// the name about 56 pt, and a longer name is cut at its end (`新加…`). Two columns is the layout; the nodes take one only when the
/// names truly do not fit, that is when the typical (median) name would be cut: one long name among short ones does not decide it.
/// The specials (自动选择, 直连) are always two across.
enum MenuBarTileLayout {
    private static var nameFont: NSFont { NSFont.systemFont(ofSize: 12.5) }
    /// The widest name that is not cut to a few letters in a two-column tile, and what the median may reach.
    static let twoColumnMedianWidth: CGFloat = 80

    static func columns(forNames names: [String]) -> Int {
        let widths = names.map { ceil(($0 as NSString).size(withAttributes: [.font: nameFont]).width) }.sorted()
        guard !widths.isEmpty else { return 2 }
        return widths[widths.count / 2] <= twoColumnMedianWidth ? 2 : 1
    }
}
