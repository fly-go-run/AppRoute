import Foundation

/// Where a live core connection leaves Rabbo, as 概览's 最近 1 分钟 reads it: the outermost group and the final node of its chain,
/// or 直连. A hidden `X · 可回退` wrapper is folded into `X`, as everywhere else (`ChainReading`).
struct MinuteExit: Hashable, Sendable {
    /// nil when a rule points straight at a node, and for 直连.
    var group: String?
    /// nil: DIRECT.
    var node: String?

    static let direct = MinuteExit(group: nil, node: nil)

    var isDirect: Bool { node == nil }
    var id: String { isDirect ? "direct" : (group ?? "") + "|" + (node ?? "") }
    /// The one name that stands for the exit in a tooltip or a filter: the node that carries the traffic, else 直连.
    var title: String { node.map(ProxyTypeLabel.displayName) ?? String(localized: "直连") }
    var groupTitle: String? { group.map(ProxyTypeLabel.displayName) }
    /// The node as tiles and the exit card write it, with its region's flag; 直连 as it is.
    var shownTitle: String { node.map { NodeFlag.prefixed(ProxyTypeLabel.displayName($0)) } ?? String(localized: "直连") }
    /// `节点选择 → 香港 VLESS`, or just the node when a rule points straight at it, or 直连.
    var shownLabel: String { groupTitle.map { "\($0) → \(shownTitle)" } ?? shownTitle }

    enum Reading: Equatable, Sendable {
        case exit(MinuteExit)
        /// REJECT: carries no bytes, so it is counted and not listed.
        case blocked
    }

    /// `chain` is the core's, outermost group first, final node last (`LiveConnection.chain`). nil when it says nothing.
    static func reading(chain: [String]) -> Reading? {
        guard let reading = ChainReading(chain: chain) else { return nil }
        if reading.endedInReject { return .blocked }
        // A fallback to DIRECT is where the traffic really leaves.
        if reading.endedInDirect { return .exit(.direct) }
        let names = reading.hops.map(\.name)
        guard let node = names.last else { return nil }
        return .exit(MinuteExit(group: names.count > 1 ? names.first : nil, node: node))
    }
}

/// An app of the minute, resolved the way the 应用 page groups apps (`AppIdentity.key`: helpers under their app).
struct MinuteApp: Hashable, Sendable {
    var key: String
    var name: String
    var kind: AppIdentity.Kind
}

/// Bytes from one app to one exit in the minute.
struct MinuteFlow: Equatable, Sendable {
    var app: MinuteApp
    var exit: MinuteExit
    var bytes: Double
}

/// What 最近 1 分钟 lists (OV6): one group per exit, the final node with its policy groups folded away (or 直连), busiest first;
/// in each group at most five apps by the bytes they sent through that exit, the rest merged into one 其他 row, last. An app
/// is in every group it used. More than `maxGroups` exits leave the smallest in a last 其他出口 group. Plain values; `ranking`
/// is this minute's order per group, which the next minute's ties keep.
struct MinuteExitGroups: Equatable, Sendable {
    static let maxGroups = 4
    static let maxApps = 5
    static let otherID = "other"
    static let overflowID = "overflow"
    static let overflowTitle = String(localized: "其他出口")

    /// What one policy group and node carried for a row.
    struct ExitBytes: Equatable, Sendable {
        var exit: MinuteExit
        var bytes: Int64
    }

    struct Row: Equatable, Identifiable, Sendable {
        var id: String
        /// The app's name; `其他 N 个应用` for the merged row.
        var title: String
        /// nil for 其他.
        var kind: AppIdentity.Kind?
        /// The apps behind the row (several for 其他), for the 连接 filter.
        var appKeys: [String]
        var bytes: Int64
        /// What the row's bytes went through, busiest first.
        var exits: [ExitBytes]
        /// The group the row is in, as it is read aloud.
        var exitName: String
        /// 连接 filtered to these apps and the group's exit (or exits).
        var filter: AppFilter
        var isOther: Bool
        /// The policy groups that led to the node with their bytes, one per line; nil when there is only the obvious one.
        var help: String?

        var accessibilityLabel: String { [title, exitName, ByteText.format(bytes)].joined(separator: String(localized: "，")) }
    }

    struct Group: Equatable, Identifiable, Sendable {
        var id: String
        /// The exit as tiles write it (flag included), or 其他出口.
        var title: String
        var bytes: Int64
        var rows: [Row]
    }

    private(set) var groups: [Group] = []
    /// The apps of each group by bytes, busiest first (every named app, not only the five shown): what the next minute's ties keep.
    private(set) var ranking: [String: [String]] = [:]

    var isEmpty: Bool { groups.isEmpty }

    private struct Entry {
        var app: MinuteApp
        var exits: [MinuteExit: Double]
        var total: Double { exits.values.reduce(0, +) }
    }

    private struct Draft {
        var id: String
        var title: String
        /// The nodes behind the group (one, or several in 其他出口), policy groups folded away.
        var nodes: [MinuteExit]
        var apps: [String: Entry]
        var isOverflow = false
        var bytes: Int64 { Int64(apps.values.reduce(0) { $0 + $1.total }.rounded()) }
    }

    /// - Parameters:
    ///   - flows: the minute's bytes per app and exit.
    ///   - previousRanking: the last minute's `ranking`; apps with equal bytes keep that order within a group, then go by name.
    init(flows: [MinuteFlow], previousRanking: [String: [String]] = [:]) {
        var byNode: [MinuteExit: [String: Entry]] = [:]
        for flow in flows where flow.bytes > 0 {
            let node = MinuteExit(group: nil, node: flow.exit.node)
            byNode[node, default: [:]][flow.app.key, default: Entry(app: flow.app, exits: [:])].exits[flow.exit, default: 0] += flow.bytes
        }
        var drafts = byNode.map { Draft(id: $0.key.id, title: $0.key.shownTitle, nodes: [$0.key], apps: $0.value) }
        // Busiest first; a tie puts 直连 last, then goes by name.
        drafts.sort { a, b in
            if a.bytes != b.bytes { return a.bytes > b.bytes }
            if a.nodes[0].isDirect != b.nodes[0].isDirect { return b.nodes[0].isDirect }
            return (a.nodes[0].title, a.id) < (b.nodes[0].title, b.id)
        }
        if drafts.count > Self.maxGroups {
            let rest = drafts[(Self.maxGroups - 1)...]
            var merged = Draft(id: Self.overflowID, title: Self.overflowTitle, nodes: rest.flatMap(\.nodes), apps: [:], isOverflow: true)
            for draft in rest {
                for (key, entry) in draft.apps {
                    merged.apps[key, default: Entry(app: entry.app, exits: [:])].exits.merge(entry.exits, uniquingKeysWith: +)
                }
            }
            drafts = Array(drafts.prefix(Self.maxGroups - 1)) + [merged]
        }
        for draft in drafts {
            let (group, order) = Self.group(draft, previous: previousRanking[draft.id] ?? [])
            groups.append(group)
            ranking[draft.id] = order
        }
    }

    private static func group(_ draft: Draft, previous: [String]) -> (Group, [String]) {
        let previous = Dictionary(previous.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        func total(_ key: String) -> Int64 { Int64((draft.apps[key]?.total ?? 0).rounded()) }
        // What could not be named (`MinuteApp.other`) is only ever part of 其他.
        let order = draft.apps.keys.filter { $0 != otherID }.sorted { a, b in
            let (x, y) = (total(a), total(b))
            if x != y { return x > y }
            let (i, j) = (previous[a] ?? Int.max, previous[b] ?? Int.max)
            if i != j { return i < j }
            return ((draft.apps[a]?.app.name ?? ""), a) < ((draft.apps[b]?.app.name ?? ""), b)
        }
        let exitFilter: ExitFilter = draft.isOverflow ? .routes(draft.nodes) : .route(draft.nodes[0])
        let exitName = draft.isOverflow ? overflowTitle : draft.nodes[0].title

        func row(id: String, title: String, kind: AppIdentity.Kind?, keys: [String]) -> Row {
            var sum: [MinuteExit: Double] = [:]
            for key in keys { for (exit, bytes) in draft.apps[key]?.exits ?? [:] { sum[exit, default: 0] += bytes } }
            let exits = sum.map { ExitBytes(exit: $0.key, bytes: Int64($0.value.rounded())) }
                .sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.exit.id < $1.exit.id }
            // One policy group that every row shares says nothing; 其他出口 always names the exits its rows used.
            let obvious = exits.count == 1 && (exits[0].exit.group == nil || exits[0].exit.group == CoreDefaults.selectGroup)
            let help = draft.isOverflow || !obvious
                ? exits.map { "\($0.exit.shownLabel)  \(ByteText.format($0.bytes))" }.joined(separator: "\n") : nil
            let bytes = exits.reduce(0) { $0 + $1.bytes }
            return Row(id: draft.id + "|" + id, title: title, kind: kind, appKeys: keys, bytes: bytes, exits: exits, exitName: exitName,
                       filter: AppFilter(id: "overview|" + draft.id + "|" + id, name: title, appKeys: Set(keys), exit: exitFilter),
                       isOther: id == otherID, help: help)
        }

        let named = Array(order.prefix(maxApps))
        var rows = named.compactMap { key in draft.apps[key].map { row(id: key, title: $0.app.name, kind: $0.app.kind, keys: [key]) } }
        let merged = draft.apps.keys.filter { !named.contains($0) }.sorted()
        if !merged.isEmpty { rows.append(row(id: otherID, title: String(localized: "其他 \(merged.count) 个应用"), kind: nil, keys: merged)) }
        return (Group(id: draft.id, title: draft.title, bytes: draft.bytes, rows: rows), order)
    }
}

/// The exit part of a 连接 filter that 概览 sets when the 已拦截 row is clicked.
enum ExitFilter: Hashable, Sendable {
    /// Left through this final node (or 直连), whichever policy group led to it.
    case route(MinuteExit)
    /// Left through any of these (a group of exits merged into 其他出口).
    case routes([MinuteExit])
    case blocked

    /// - Parameters: `chain` is the core's chain for the flow, `outcome` its 结果 as the 连接 table shows it.
    func includes(chain: [String]?, outcome: FlowOutcome) -> Bool {
        switch self {
        case .blocked:
            return outcome.isBlockedWord
        case let .route(exit):
            return Self.includes(exit, chain: chain, outcome: outcome)
        case let .routes(exits):
            return exits.contains { Self.includes($0, chain: chain, outcome: outcome) }
        }
    }
}

extension ExitFilter {
    private static func includes(_ exit: MinuteExit, chain: [String]?, outcome: FlowOutcome) -> Bool {
        // 直连 includes what the extension handed to the system, which has no chain.
        if exit.isDirect { return outcome.group == .direct }
        guard let chain, case .exit(let reading)? = MinuteExit.reading(chain: chain) else { return false }
        return reading.node == exit.node
    }
}

extension FlowOutcome {
    /// Really blocked: the word 已拦截 (a policy, a rule, strict mode). 连接's 未连接 group also holds timeouts, DNS failures and silent
    /// UDP, which are not what 概览's 已拦截 row counts, so its click must not show them.
    var isBlockedWord: Bool { group == .blocked && text == Self.blockedText }
}

extension AppFilter {
    /// The 已拦截 row: every app, only what was blocked.
    static let blocked = AppFilter(id: "overview|blocked", name: String(localized: "已拦截"), allApps: true, exit: .blocked)
}
