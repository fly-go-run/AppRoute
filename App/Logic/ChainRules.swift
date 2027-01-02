import Foundation

/// 链式代理 (C1): which entries a landing node may be given, how a chained node is described in 节点与策略组, and
/// how the profile's chain list is edited. A pure type: it applies the same rules the core enforces
/// (`rust-core/src/chain.rs`), so the app never stores what the core would refuse.
enum ChainRules {
    /// A node as the app knows it: its imported name and the type the controller reports (`Vless`, `Hysteria2`, ...).
    struct Node: Equatable, Sendable {
        var name: String
        var type: String
    }

    /// Why a node cannot be given an entry.
    enum Blocker: Equatable, Sendable {
        /// Its own transport is UDP (Hysteria, Hysteria 2, TUIC, WireGuard): v1 needs a TCP landing node.
        case udpBased
        /// Another node uses it as its entry: two hops at most.
        case usedAsEntry

        var help: String {
            switch self {
            case .udpBased: return String(localized: "基于 UDP 的节点暂不支持作落地节点")
            case .usedAsEntry: return String(localized: "此节点已被其他节点用作入口")
            }
        }
    }

    static let udpTypes: Set<String> = ["hysteria", "hysteria2", "tuic", "wireguard"]

    static func isUDPBased(type: String) -> Bool { udpTypes.contains(type.lowercased()) }

    /// nil when `landing` may be given an entry.
    static func blocker(for landing: Node, chains: [RoutingProfile.Chain]) -> Blocker? {
        if isUDPBased(type: landing.type) { return .udpBased }
        if chains.contains(where: { $0.via == landing.name }) { return .usedAsEntry }
        return nil
    }

    /// What the 入口 picker offers.
    struct Entries: Equatable, Sendable {
        /// 自动选择 (when it has a node left) and the url-test / fallback profile groups that have members for this node.
        var groups: [String] = []
        /// Single nodes.
        var nodes: [String] = []

        var isEmpty: Bool { groups.isEmpty && nodes.isEmpty }
    }

    /// The entries the picker may offer for `landing`: never itself, never a node that has an entry of its own, never
    /// DIRECT or a select group (a select group's choice belongs to the user and may be the landing node or DIRECT), and
    /// a group only while it still has a node left once the landing node and the chained nodes are taken out. A UDP-based
    /// landing node, or one that is another node's entry, gets none.
    /// - Parameters:
    ///   - nodes: every imported node.
    ///   - groups: the profile's groups.
    ///   - groupNodes: the nodes behind each group name, nested groups followed (`ProxiesResponse.leafNodes(of:)`).
    static func validEntries(for landing: Node, nodes: [Node], groups: [RoutingProfile.Group],
                             chains: [RoutingProfile.Chain], groupNodes: [String: [String]]) -> Entries {
        guard blocker(for: landing, chains: chains) == nil else { return Entries() }
        let chained = Set(chains.map(\.node))
        let usable = { (name: String) in name != landing.name && !chained.contains(name) }
        var entries = Entries()
        entries.nodes = nodes.map(\.name).filter(usable)
        // 自动选择 and the region groups by what the core reports they hold (landing nodes are not in them), minus this landing
        // node and the chained ones.
        if (groupNodes[CoreDefaults.autoGroup] ?? []).contains(where: usable) { entries.groups.append(CoreDefaults.autoGroup) }
        for group in groups where group.type != .select {
            if (groupNodes[group.name] ?? []).contains(where: usable) { entries.groups.append(group.name) }
        }
        return entries
    }

    /// What the 链式代理 menu item and sheet need for one row.
    struct Options: Equatable, Sendable {
        var node: Node
        var blocker: Blocker?
        var entries: Entries
        /// The node already has an entry: the item stays so the owner can remove it, whatever else changed.
        var isChained: Bool

        /// The item is shown when a new entry can be chosen, or when there is a chain to remove (a node that became
        /// UDP-based keeps its chain, and the sheet then offers 不使用 only). Otherwise it is absent, not disabled.
        var isOffered: Bool { isChained || (blocker == nil && !entries.isEmpty) }
    }

    /// The options for the row `name`; nil for anything that is not an imported node (a group, DIRECT, REJECT).
    static func options(for name: String, response: ProxiesResponse, profile: RoutingProfile) -> Options? {
        guard let entry = response.proxies[name], entry.all == nil, !ProxyTypeLabel.isGroupOrBuiltin(entry.type) else { return nil }
        let node = Node(name: name, type: entry.type)
        let groupNodes = Dictionary(uniqueKeysWithValues: ([CoreDefaults.autoGroup] + profile.groups.map(\.name)).map { ($0, response.leafNodes(of: $0)) })
        return Options(node: node, blocker: blocker(for: node, chains: profile.chains),
                       entries: validEntries(for: node, nodes: response.importedNodes(), groups: profile.groups, chains: profile.chains, groupNodes: groupNodes),
                       isChained: profile.chains.contains { $0.node == name })
    }

    /// `chains` with `landing`'s entry set to `via` (nil removes it). Other chains keep their order; a chain whose node
    /// is not imported right now stays, so a node that is re-added gets its chain back.
    static func setting(_ via: String?, for landing: String, in chains: [RoutingProfile.Chain]) -> [RoutingProfile.Chain] {
        var result = chains
        if let index = result.firstIndex(where: { $0.node == landing }) {
            if let via { result[index].via = via } else { result.remove(at: index) }
        } else if let via {
            result.append(RoutingProfile.Chain(node: landing, via: via))
        }
        return result
    }

    // MARK: Row text

    /// How the chain texts name a node: as the rest of the app does (`ProxyTypeLabel.displayName`, a subscription node without
    /// its id), and with its subscription added (`香港 01（极光云）`, as the target pickers do) only where two of `names` would
    /// read alike. Stored values, tags and what is compared with the core's names stay raw; this is for display only.
    struct NodeLabels: Equatable, Sendable {
        private var ambiguous: Set<String> = []

        init(names: [String] = []) {
            var counts: [String: Int] = [:]
            for name in names { counts[ProxyTypeLabel.displayName(name), default: 0] += 1 }
            ambiguous = Set(counts.filter { $0.value > 1 }.keys)
        }

        func label(_ name: String) -> String {
            let shown = ProxyTypeLabel.displayName(name)
            return ambiguous.contains(shown) ? SubscriptionNodeNames.qualifiedName(name) : shown
        }
    }

    enum Problem: Equatable, Sendable {
        /// The entry node or group is gone.
        case missingEntry(String)
        /// The entry group has no node left for this landing node.
        case noUsableEntry
        /// The landing node became UDP-based (a subscription update changed its type).
        case udpBased

        /// `labels` names the missing entry; the default reads it as the rest of the app does.
        func text(labels: NodeLabels = NodeLabels()) -> String {
            switch self {
            case .missingEntry(let name): return String(localized: "入口「\(labels.label(name))」已不存在")
            case .noUsableEntry: return String(localized: "入口组没有可用节点")
            case .udpBased: return Blocker.udpBased.help
            }
        }

        var text: String { text() }
    }

    /// The second line of a chained node's row.
    struct Note: Equatable, Sendable {
        var text: String
        var isProblem: Bool
        /// The transient part (the entry node an entry group currently uses): a tooltip, not part of the row.
        var help: String? = nil
    }

    /// `入口 香港节点`: the entry the owner chose. For an entry group the node it currently uses (the hidden group's `now`)
    /// is transient and goes into `help`. A problem replaces the whole line.
    static func note(via: String, current: String?, problem: Problem?, labels: NodeLabels = NodeLabels()) -> Note {
        if let problem { return Note(text: problem.text(labels: labels), isProblem: true) }
        return Note(text: String(localized: "入口 \(labels.label(via))"), isProblem: false, help: current.flatMap { $0 == via ? nil : String(localized: "当前 \(labels.label($0))") })
    }

    /// The notes of the chained nodes the core lists, by landing node name. What the app knows (the profile) is combined
    /// with what the controller reports: the hidden `<node> · 入口` group's current member, and a lone REJECT in it, which
    /// is how the core marks an entry that cannot work.
    static func notes(chains: [RoutingProfile.Chain], groups: [RoutingProfile.Group], response: ProxiesResponse) -> [String: Note] {
        let groupNames = Set(groups.map(\.name)).union([CoreDefaults.autoGroup])
        var notes: [String: Note] = [:]
        let labels = NodeLabels(names: response.importedNodes().map(\.name))
        for chain in chains {
            guard let entry = response.proxies[chain.node], entry.all == nil else { continue } // an imported node only
            let hidden = response.proxies[chain.node + RoutingProfile.entrySuffix]
            var problem: Problem?
            var current: String?
            if isUDPBased(type: entry.type) {
                problem = .udpBased
            } else if groupNames.contains(chain.via) {
                if let hidden, hidden.all == ["REJECT"] {
                    problem = .noUsableEntry
                } else if let hidden, let now = hidden.now {
                    current = response.leaf(of: now)
                }
            } else if response.proxies[chain.via] == nil {
                problem = .missingEntry(chain.via)
            }
            notes[chain.node] = note(via: chain.via, current: current, problem: problem, labels: labels)
        }
        return notes
    }

    /// The strict switch's explanation. A non-strict app on a chained node is told only that a broken chain changes its exit.
    static func strictModeExplanation(isStrict: Bool, targetIsChained: Bool) -> String {
        if !isStrict, targetIsChained { return String(localized: "链路故障时出口会变。严格模式可固定出口 IP。") }
        return String(localized: "节点不可用时断网，不会直连。")
    }

    /// The footer under every 入口 picker (sheet, inspector, edit form), only while an entry is chosen: landing nodes leave the
    /// automatic groups (the core does that for every chain), and for an entry group that a failing entry changes the node but
    /// not the exit IP (that the exit stays is true of every chain, so it is said only here).
    static func entryFooter(via: String?, viaIsGroup: Bool) -> String? {
        guard let via, !via.isEmpty else { return nil }
        let exclusion = String(localized: "落地节点不再参加自动选择和地区自动组。")
        return viaIsGroup ? exclusion + "\n" + String(localized: "入口出故障会换组内其他节点，出口 IP 不变。") : exclusion
    }

    /// Landing node -> entry name, as the 连接 inspector falls back to for an event that did not report its entry.
    static func entries(of chains: [RoutingProfile.Chain]) -> [String: String] {
        Dictionary(chains.map { ($0.node, $0.via) }, uniquingKeysWith: { first, _ in first })
    }
}

extension ProxiesResponse {
    /// The nodes behind a group (nested groups followed, DIRECT and the like left out), in member order.
    func leafNodes(of group: String) -> [String] {
        var result: [String] = []
        var seen: Set<String> = []
        func visit(_ name: String) {
            guard seen.insert(name).inserted, let entry = proxies[name] else { return }
            if let members = entry.all {
                members.forEach(visit)
            } else if !ProxyTypeLabel.isGroupOrBuiltin(entry.type) {
                result.append(name)
            }
        }
        visit(group)
        return result
    }

    /// Every imported node (not a group, not a built-in, not hidden), in the core's order.
    func importedNodes() -> [ChainRules.Node] {
        let order = proxies["GLOBAL"]?.all ?? []
        let rank = { (name: String) in order.firstIndex(of: name) ?? Int.max }
        return proxies
            .filter { !ProxyTypeLabel.isGroupOrBuiltin($0.value.type) && $0.key != "GLOBAL" && !$0.value.isHiddenFromUser }
            .keys
            .sorted { (rank($0), $0) < (rank($1), $1) }
            .map { ChainRules.Node(name: $0, type: proxies[$0]?.type ?? "") }
    }
}
