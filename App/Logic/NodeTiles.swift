import Foundation

/// What one tile of 节点与策略组 shows (UX11): a value snapshot, so the grid redraws only the tiles whose snapshot changed.
struct NodeTile: Equatable, Identifiable, Sendable {
    enum Kind: Equatable, Sendable {
        /// An imported node.
        case node
        /// A policy group that is a member of this one (节点选择 → 自动选择).
        case group
        /// DIRECT or REJECT.
        case builtin
    }

    /// The member's core name.
    var id: String
    /// The name as the lists show it (no subscription id).
    var title: String
    var kind: Kind
    /// A group member: the node it currently resolves to, as secondary text. Nil when the group has none to show.
    var resolved: String?
    /// `.unknown` shows nothing: untested, and every state while AppRoute is off. The line stays reserved.
    var delay: DelayState
    var chainNote: ChainRules.Note?
    /// Actionable line warning on the tile (`网关接管`, LR2); nil for ordinary lines and while AppRoute is off.
    var line: String? = nil
    /// Formatted download speed from an on-demand quality test in this session (LR2); nil until measured or while AppRoute is off.
    var downloadSpeed: String? = nil
    var isCurrent: Bool
    /// The subscription a node comes from (`手动添加` for a stored node of its own); nil for groups and built-ins.
    var source: String?
    /// What tells sources apart (`NodeTileSections.manualSourceID` or the subscription's id); two subscriptions can share a name.
    var sourceID: String?
    /// Another tile of the same section has this title: the source tells them apart on the bottom line. An exception, set by the
    /// sections, never a permanent subtitle.
    var showsSource = false
    /// The protocol as the 全部节点 table's 协议 column says it (`VLESS Reality`, `Hysteria 2`); empty for groups, built-ins and a
    /// node whose protocol is not known.
    var protocolLabel = ""
    /// The tooltip: protocol, server, source and the chain.
    var help: String

    /// Groups and DIRECT / REJECT; they come first, apart from the region sections.
    var isNode: Bool { kind == .node }

    /// A node tile's bottom line, leading side (UX13): the protocol, or the source where `showsSource` says another tile of the
    /// section has the same title. Nil when there is nothing to say.
    var bottomLeading: String? {
        guard kind == .node else { return nil }
        if showsSource, let source { return source }
        guard !protocolLabel.isEmpty, !titleNamesProtocol else { return nil }
        return protocolLabel
    }

    /// The one fact on the leading side of a node tile's bottom line (MW1): the delay owns the trailing side, so the leading side
    /// says a single thing, the first there is of the gateway warning (LR2), the source where another tile of the section has
    /// the same title (it says which node this is; a speed is one measurement), the speed measured in this session, the
    /// protocol. What gives way stays in the tooltip (`help` always has the protocol and the source).
    enum LeadingFact: Equatable, Sendable {
        /// `网关接管`: actionable, never shortened.
        case warning(String)
        /// The source of a node whose title another tile of the section shares; shortened in the middle, never dropped.
        case source(String)
        case speed(String)
        case label(String)
    }

    var leadingFact: LeadingFact? {
        guard kind == .node else { return nil }
        if let line { return .warning(line) }
        if showsSource, let source { return .source(source) }
        if let downloadSpeed { return .speed(downloadSpeed) }
        return bottomLeading.map(LeadingFact.label)
    }

    /// The title already says the protocol (`香港 Hysteria2` for `Hysteria 2`): the line would repeat it. Compared by the label's
    /// name (its first word, with a version number that follows, `Hysteria 2`), case and spaces ignored, so `美国 Reality` still
    /// gets `VLESS Reality`.
    private var titleNamesProtocol: Bool {
        let words = protocolLabel.split(separator: " ")
        guard let first = words.first else { return false }
        var name = String(first)
        if words.count > 1, words[1].allSatisfy(\.isNumber) { name += words[1] }
        func squashed(_ text: String) -> String { text.lowercased().filter { !$0.isWhitespace } }
        return squashed(title).contains(squashed(name))
    }

    /// - Parameters:
    ///   - groups: the groups shown beside this one, to say what a group member currently resolves to.
    ///   - showsDelay: false while AppRoute is off (the delays would be old).
    static func make(_ row: NodeRow, groups: [GroupSnapshot], protocols: NodeProtocolIndex, showsDelay: Bool) -> NodeTile {
        let builtin = ProxyTypeLabel.builtinName(row.name) != nil
        let kind: Kind = row.isGroup ? .group : (builtin ? .builtin : .node)
        var lines = [row.displayName]
        var resolved: String?
        switch kind {
        case .group:
            resolved = groups.first { $0.name == row.name }.flatMap { $0.currentIsUnknown ? nil : $0.listText }
            lines.append("策略组")
        case .builtin:
            break
        case .node:
            let label = protocols.label(for: row)
            if !label.isEmpty { lines.append(label) }
            if let hostPort = protocols.hostPort(for: row) { lines.append(hostPort) }
            if let source = protocols.source(for: row) { lines.append("来源 \(source)") }
            if let note = row.chainNote { lines.append(note.text) }
        }
        return NodeTile(id: row.name, title: row.displayName, kind: kind, resolved: resolved,
                        delay: kind == .node && showsDelay && row.delay != .unknown ? row.delay : .unknown,
                        chainNote: kind == .node ? row.chainNote : nil, line: kind == .node && showsDelay ? row.line : nil,
                        downloadSpeed: kind == .node && showsDelay ? row.downloadSpeed : nil,
                        isCurrent: row.isCurrent,
                        source: kind == .node ? (protocols.source(for: row) ?? NodeTileSections.manualSource) : nil,
                        sourceID: kind == .node ? (protocols.sourceID(for: row) ?? NodeTileSections.manualSourceID) : nil,
                        protocolLabel: kind == .node ? protocols.label(for: row) : "", help: lines.joined(separator: "\n"))
    }
}

/// The grid's sections (UX11, NF1, UX13, UX15): the group members and DIRECT first, the nodes after them, one section per source when
/// the group's nodes come from more than one or from a subscription alone, else split by region when there are many.
/// A node's region is read from its name and flag (`NodeFlag.region(of:)`), never from a policy group, so the sections do not
/// depend on which groups a profile has.
enum NodeTileSections {
    struct Section: Equatable, Identifiable, Sendable {
        enum Kind: Equatable, Sendable {
            /// The only grid of a short list: the specials, then the nodes.
            case plain
            /// Group members and DIRECT / REJECT, a row of their own ahead of the regions.
            case leading
            case region
            /// A subscription, or the user's own nodes (UX13).
            case source
        }

        /// Nil for a short list's one grid and for the leading row.
        var title: String?
        var tiles: [NodeTile]
        var kind: Kind = .plain
        /// A source section: the source's id (two subscriptions can share a name).
        var key: String?
        /// Unique even when a region is called like a fixed section.
        var id: String { "\(kind):\(key ?? title ?? "")" }
    }

    /// More nodes than this, across more than one region, are split by region.
    static let threshold = 12
    /// Nodes that name no region.
    static let otherTitle = "其他"
    /// The source of a node the user stored themselves; the 全部节点 table's section of the same name.
    static let manualSource = "手动添加"
    /// Its id among the sources; a subscription's id never starts with a NUL.
    static let manualSourceID = "\u{0}manual"

    /// The section a node belongs to.
    static func region(of tile: NodeTile) -> String { NodeFlag.region(of: tile.title) ?? otherTitle }

    /// The region titles in the order the page lists them, 其他 last.
    static let regionOrder = NodeFlag.regionOrder + [otherTitle]

    private static func regionRank(of tile: NodeTile) -> Int { regionOrder.firstIndex(of: region(of: tile)) ?? regionOrder.count }

    /// - Parameters:
    ///   - all: every member of the group; the threshold counts these, so a search does not change the layout.
    ///   - shown: the members that match the search, in the group's order.
    ///   - sourceOrder: the source ids in the order the 全部节点 table lists them (`manualSourceID` first, then the subscriptions); a
    ///     source it does not name follows, in the order its first node appears.
    ///   - bySource: false for the menu bar panel, whose compact tiles keep the region sections.
    static func make(all: [NodeTile], shown: [NodeTile], sourceOrder: [String] = [], bySource: Bool = true) -> [Section] {
        guard !shown.isEmpty else { return [] }
        let nodes = all.filter(\.isNode)
        let leading = shown.filter { !$0.isNode }
        let shownNodes = shown.filter(\.isNode)
        let sources = Set(nodes.compactMap(\.sourceID))
        // A page whose only source is a subscription has the section too, for the subscription's facts and actions in its header (UX15).
        let namesSources = sources.count > 1 || (sources.count == 1 && !sources.contains(manualSourceID))
        if bySource, namesSources {
            var sections: [Section] = []
            if !leading.isEmpty { sections.append(Section(title: nil, tiles: leading, kind: .leading)) }
            var seen: [String] = []
            for tile in nodes { if let id = tile.sourceID, !seen.contains(id) { seen.append(id) } }
            let ordered = sourceOrder.filter(sources.contains) + seen.filter { !sourceOrder.contains($0) }
            for source in ordered {
                // Stable: inside a region the group's order stays. No marking of same titles: one source says nothing new.
                let tiles = shownNodes.filter { $0.sourceID == source }
                    .enumerated().sorted { a, b in
                        let (ra, rb) = (regionRank(of: a.element), regionRank(of: b.element))
                        return ra != rb ? ra < rb : a.offset < b.offset
                    }.map(\.element)
                guard let title = tiles.first?.source else { continue }
                sections.append(Section(title: title, tiles: tiles, kind: .source, key: source))
            }
            return sections
        }
        guard nodes.count > threshold, Set(nodes.map(region(of:))).count > 1 else {
            return [Section(title: nil, tiles: markingSameNames(leading + shownNodes))]
        }
        var sections: [Section] = []
        if !leading.isEmpty { sections.append(Section(title: nil, tiles: leading, kind: .leading)) }
        for title in regionOrder {
            let tiles = shownNodes.filter { region(of: $0) == title }
            if !tiles.isEmpty { sections.append(Section(title: title, tiles: markingSameNames(tiles), kind: .region)) }
        }
        return sections
    }

    /// Whether a section's tiles are shown (UX15). Only source sections fold; the one holding the group's current choice never
    /// does, and a search opens everything.
    static func isOpen(_ section: Section, folded: Set<String>, query: String) -> Bool {
        guard section.kind == .source, let key = section.key else { return true }
        return !query.isEmpty || !folded.contains(key) || holdsCurrentChoice(section)
    }

    /// The chevron of this section can fold it.
    static func canFold(_ section: Section, query: String) -> Bool {
        section.kind == .source && query.isEmpty && !holdsCurrentChoice(section)
    }

    static func holdsCurrentChoice(_ section: Section) -> Bool { section.tiles.contains(where: \.isCurrent) }

    /// A node whose title another tile of the grid shares (two `香港 01` from two subscriptions) says where it comes from.
    private static func markingSameNames(_ tiles: [NodeTile]) -> [NodeTile] {
        var counts: [String: Int] = [:]
        for tile in tiles where tile.isNode { counts[tile.title, default: 0] += 1 }
        return tiles.map { tile in
            var tile = tile
            tile.showsSource = tile.isNode && counts[tile.title, default: 0] > 1
            return tile
        }
    }
}

/// Which source sections are folded (UX15), stored under one `UserDefaults` key (`@AppStorage`) so the 节点选择 page and a group's members
/// view share it and it survives a relaunch. The ids of deleted subscriptions may stay in it.
struct FoldedSources: RawRepresentable, Equatable {
    /// A fixture run keeps its own, so a review never reads or changes the app's.
    static var storageKey: String { LaunchOptions.isFixture ? "FoldedNodeSources.fixture" : "FoldedNodeSources" }

    var ids: Set<String>

    init(ids: Set<String> = []) { self.ids = ids }

    init?(rawValue: String) {
        guard let data = rawValue.data(using: .utf8), let list = try? JSONDecoder().decode([String].self, from: data) else { return nil }
        ids = Set(list)
    }

    var rawValue: String {
        // Sorted, so an unchanged set writes the same string.
        (try? JSONEncoder().encode(ids.sorted())).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
    }

    func contains(_ id: String) -> Bool { ids.contains(id) }

    mutating func toggle(_ id: String) {
        if !ids.insert(id).inserted { ids.remove(id) }
    }
}

/// How many columns every section of the tile grid has (UX12, UX13): as many as fit the width at the minimum tile width, but no
/// more than the largest section has tiles, so a region of three nodes is three wide tiles instead of three narrow ones and two
/// empty columns. Tiles stretch to fill the row, so the window can be dragged to any width without an empty band. One count for
/// all sections keeps tiles in line between regions, and the arrow keys move by the same count.
enum TileColumns {
    /// What the two-line tile (name; protocol and delay) needs.
    static let minimumTileWidth: CGFloat = 180
    /// Tiles stretch to fill their column up to this; only a profile whose largest section is tiny, on a very wide window, leaves
    /// the rest of the row empty.
    static let maximumTileWidth: CGFloat = 360

    /// - Parameters:
    ///   - width: the grid's width including its side margins.
    ///   - sectionSizes: the tile count of every section.
    static func count(width: CGFloat, margin: CGFloat, spacing: CGFloat, sectionSizes: [Int]) -> Int {
        let fitting = max(1, Int((width - 2 * margin + spacing) / (minimumTileWidth + spacing)))
        return max(1, min(fitting, sectionSizes.max() ?? 1))
    }
}

/// Arrow-key movement over the grid (UX11): each section is its own grid of `columns` columns.
enum TileFocus {
    enum Direction: Equatable, Sendable { case left, right, up, down }

    /// The tile that gets focus when `direction` is pressed on `id`; nil at an edge (focus stays).
    /// - Parameter sections: the ids of every section's tiles, in order.
    static func next(from id: String, _ direction: Direction, sections: [[String]], columns: Int) -> String? {
        let columns = max(1, columns)
        guard let s = sections.firstIndex(where: { $0.contains(id) }), let i = sections[s].firstIndex(of: id) else { return nil }
        let ids = sections[s]
        switch direction {
        case .left:
            if i > 0 { return ids[i - 1] }
            return sections[..<s].last { !$0.isEmpty }?.last
        case .right:
            if i + 1 < ids.count { return ids[i + 1] }
            return sections[(s + 1)...].first { !$0.isEmpty }?.first
        case .up:
            if i >= columns { return ids[i - columns] }
            guard let previous = sections[..<s].last(where: { !$0.isEmpty }) else { return nil }
            let lastRow = (previous.count - 1) / columns * columns
            return previous[min(lastRow + i % columns, previous.count - 1)]
        case .down:
            if i + columns < ids.count { return ids[i + columns] }
            // A shorter last row below this column ends the section; the next section starts at its first row.
            if (i / columns + 1) * columns < ids.count { return ids[ids.count - 1] }
            guard let following = sections[(s + 1)...].first(where: { !$0.isEmpty }) else { return nil }
            return following[min(i % columns, following.count - 1)]
        }
    }
}
