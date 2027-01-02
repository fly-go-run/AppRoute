import Foundation

/// What an app set to 代理 can use, as the core reports it: policy groups first, then single nodes.
struct ProxyTargets: Equatable, Sendable {
    struct Option: Identifiable, Equatable, Sendable {
        var id: String { name }
        var name: String
        /// Menu text and the picker's closed state: the group's name only. The node it currently resolves to goes into
        /// the picker's tooltip (`ProxyTargets.currentNodeHelp`), so the picker reads like the ones on 规则.
        var label: String
        /// The node a group currently resolves to (`直连` for DIRECT); nil for a single node.
        var currentNode: String?
        /// The group type; nil for a single node and for a stored target the core does not list.
        var kind: PolicyGroupKind?
    }

    /// The 使用 menu in its sections: the two built-in groups, the service groups (selectors and fallbacks the
    /// profile defines), the region groups (url-test) and the single nodes.
    struct MenuSections: Equatable, Sendable {
        var top: [Option] = []
        var services: [Option] = []
        var regions: [Option] = []
        var nodes: [Option] = []

        /// What the menu shows once closed: the chosen option's label (a node with its flag, like its row), else the stored name.
        func label(of target: String) -> String {
            if let node = nodes.first(where: { $0.name == target }) { return NodeFlag.prefixed(node.label) }
            if let group = (top + services + regions).first(where: { $0.name == target }) { return group.label }
            return ProxyTypeLabel.displayName(target)
        }
    }

    var groups: [Option] = []
    var nodes: [Option] = []

    static let empty = ProxyTargets()

    init() {}

    init(_ response: ProxiesResponse) {
        groups = response.policyGroups().filter { AppList.isExpressible(target: $0.name) }.map { group in
            // `（直连）` shows a group whose current node is DIRECT, as for every other group's node.
            Option(name: group.name, label: ProxyTypeLabel.displayName(group.name), currentNode: group.currentNode.map(ProxyTypeLabel.displayName), kind: group.kind)
        }
        let order = response.proxies["GLOBAL"]?.all ?? []
        // Preserve the first occurrence if a core response repeats a name.
        let ranks = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: min)
        let rank = { (name: String) in ranks[name] ?? Int.max }
        let names = response.proxies
            .filter {
                !ProxyTypeLabel.isGroupOrBuiltin($0.value.type) && $0.key != "GLOBAL" && !$0.value.isHiddenFromUser
                    && AppList.isExpressible(target: $0.key)
            }
            .keys
            .sorted { (rank($0), $0) < (rank($1), $1) }
        // A subscription node is listed by its original name; the subscription is added only where two nodes would read alike.
        var shown: [String: Int] = [:]
        for name in names { shown[SubscriptionNodeNames.displayName(name), default: 0] += 1 }
        nodes = names.map { name in
            let display = SubscriptionNodeNames.displayName(name)
            return Option(name: name, label: shown[display, default: 0] > 1 ? SubscriptionNodeNames.qualifiedName(name) : display)
        }
    }

    /// The picker's tooltip for a group target: the node it resolves to now; nil for a single node and an unknown target.
    func currentNodeHelp(for stored: String?) -> String? {
        guard let node = groups.first(where: { $0.name == stored })?.currentNode else { return nil }
        return String(localized: "当前节点：\(node)")
    }

    /// A stored target the core does not list, while its list is known (an empty list means the proxy is not running, not that
    /// everything is gone). DIRECT, REJECT and nil are never missing. Every picker says this once, as `missingNote`.
    /// A group that lost all its nodes (`emptyGroups`, the extension's `groupIssues`) still exists, so it is not missing.
    func isMissing(_ stored: String?, emptyGroups: Set<String> = []) -> Bool {
        guard let stored, !emptyGroups.contains(stored), stored != RoutingRules.direct, stored != RoutingRules.reject, !(groups.isEmpty && nodes.isEmpty) else { return false }
        return !groups.contains { $0.name == stored } && !nodes.contains { $0.name == stored }
    }

    /// `「香港 专线」已不存在`, the red line under a picker (or rule row) whose stored target is missing; nil otherwise.
    func missingNote(for stored: String?, emptyGroups: Set<String> = []) -> String? {
        guard isMissing(stored, emptyGroups: emptyGroups), let stored else { return nil }
        return String(localized: "「\(ProxyTypeLabel.displayName(stored))」已不存在")
    }

    /// The exception line under a picker for a stored target the core cannot use: an empty group (its traffic is blocked) or a
    /// missing one. nil when the target is fine.
    func targetNote(for stored: String?, emptyGroups: Set<String>) -> String? {
        guard let stored, let issue = targetIssue(for: stored, emptyGroups: emptyGroups) else { return nil }
        switch issue {
        case .empty: return String(localized: "「\(ProxyTypeLabel.displayName(stored))」没有节点，流量会被拦截")
        case .missing: return String(localized: "「\(ProxyTypeLabel.displayName(stored))」已不存在，流量会被拦截")
        }
    }

    /// Why a stored target cannot be used, as the icon plus word a row shows (the full sentence, `targetNote`, is its tooltip).
    enum TargetIssue: Equatable, Sendable {
        case missing
        case empty

        var word: String { self == .missing ? String(localized: "目标已失效") : String(localized: "没有节点") }
    }

    /// A group is empty also when the member it currently resolves to is an empty group (a selector pointing at one): its traffic
    /// is blocked all the same.
    func targetIssue(for stored: String?, emptyGroups: Set<String>) -> TargetIssue? {
        var name = stored
        var seen = Set<String>()
        while let current = name, seen.insert(current).inserted {
            if emptyGroups.contains(current) { return .empty }
            name = groups.first { $0.name == current }?.currentNode
        }
        return isMissing(stored, emptyGroups: emptyGroups) ? .missing : nil
    }

    /// What a closed target menu reads for `target`: 直连 / 拦截, or the option's own label, so two subscriptions' nodes of the
    /// same name stay told apart (`香港 01（极光云）`); a target the core does not list reads its plain name.
    func closedLabel(for target: String) -> String {
        switch target {
        case RoutingRules.direct: return String(localized: "直连")
        case RoutingRules.reject: return String(localized: "拦截")
        default:
            let options = options(including: target)
            return (options.groups + options.nodes).first { $0.name == target }?.label ?? ProxyTypeLabel.displayName(target)
        }
    }

    /// The menu content for an app whose stored target is `stored`: a target the core does not list (the proxy is
    /// not running, or the target was removed) stays selectable as the first group entry, so the picker never
    /// shows an empty selection.
    /// It keeps its plain name; the 应用 detail says once that it no longer exists (`AppEntry.missingTargetNote`).
    func options(including stored: String?) -> (groups: [Option], nodes: [Option]) {
        guard let stored, !groups.contains(where: { $0.name == stored }), !nodes.contains(where: { $0.name == stored }) else {
            return (groups, nodes)
        }
        return ([Option(name: stored, label: ProxyTypeLabel.displayName(stored))] + groups, nodes)
    }
}

extension ProxyTargets {
    /// `options(including:)` split into the menu's sections. A stored target the core does not list
    /// goes first in the top section, so the picker never shows an empty selection.
    func menuSections(including stored: String?) -> MenuSections {
        let options = options(including: stored)
        var sections = MenuSections(nodes: options.nodes)
        for group in options.groups {
            guard let kind = group.kind else { sections.top.insert(group, at: 0); continue }
            switch GroupSection(name: group.name, kind: kind) {
            case .top: sections.top.append(group)
            case .regions: sections.regions.append(group)
            case .services: sections.services.append(group)
            }
        }
        return sections
    }
}

/// Which part of a group list a group belongs to: the two built-in groups on top, the service groups the profile defines
/// (selectors and fallbacks), and the region groups (url-test). The 使用 menu and the 节点与策略组 list share the split.
enum GroupSection: Equatable, Sendable {
    case top, services, regions

    init(name: String, kind: PolicyGroupKind) {
        if name == CoreDefaults.selectGroup || name == CoreDefaults.autoGroup {
            self = .top
        } else {
            self = kind == .urlTest ? .regions : .services
        }
    }

    /// The 节点 list's groups in core order: 节点选择 and 自动选择 first without a header, then `服务` (selectors and fallbacks)
    /// and `地区` (url-test).
    static func listSections(_ groups: [GroupSnapshot]) -> (top: [GroupSnapshot], services: [GroupSnapshot], regions: [GroupSnapshot]) {
        let sections = groups.map { ($0, GroupSection(name: $0.name, kind: $0.kind)) }
        let top = [CoreDefaults.selectGroup, CoreDefaults.autoGroup].compactMap { name in groups.first { $0.name == name } }
        return (top, sections.filter { $0.1 == .services }.map(\.0), sections.filter { $0.1 == .regions }.map(\.0))
    }
}
