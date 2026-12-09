import SwiftUI

/// What a tile can do. The closures are not part of a tile's identity (see `NodeTileView.==`); they only reach reference
/// types and values that `NodeTileContext` covers.
struct NodeTileActions {
    var choose: (String) -> Void
    /// A group member's own page.
    var open: (String) -> Void
    /// Asked when the context menu opens, not for every tile on every render.
    var offersChain: (String) -> Bool
    var chain: (String) -> Void
    /// 编辑…: a manual node the form can show (AN2). Asked when the context menu opens.
    var offersEdit: (String) -> Bool = { _ in false }
    var edit: (String) -> Void = { _ in }
    /// 显示详情: the node's row in 全部节点 with its inspector. Asked when the context menu opens.
    var offersDetails: (String) -> Bool = { _ in false }
    var showDetails: (String) -> Void = { _ in }
    /// 删除…: a manual node that can be deleted (main window only, never the menu bar). Asked when the context menu opens.
    var offersDelete: (String) -> Bool = { _ in false }
    var delete: (String) -> Void = { _ in }
}

/// The part of the page a tile's closures depend on, so a tile whose snapshot is unchanged is not redrawn but never keeps a
/// closure for a state that is gone.
struct NodeTileContext: Equatable {
    var group: String
    /// A `select` group: a tile is a button. An automatic group chooses by itself.
    var isChoosable: Bool
    var isLive: Bool
    /// The menu bar panel's tile: one line (flag, name, delay), no group chevron or menu entry for opening a group.
    var isCompact = false
}

/// What a source section's header carries besides its name (UX15): the tooltip, a subscription's trailing facts with its ⋯ menu, and
/// the same actions for the context menu. A source without any (手动添加, an imported file's nodes) has a tooltip only.
struct SourceHeaderAccessory {
    var help = ""
    var trailing: AnyView?
    var contextMenu: AnyView?
}

/// 节点与策略组: the members of a group as tiles (UX11). Choosing is a click, the arrow keys move focus, Return and Space choose.
struct NodeTileGrid: View {
    let sections: [NodeTileSections.Section]
    let context: NodeTileContext
    let actions: NodeTileActions
    /// Space above the first row: a view with a header of its own needs less.
    var topPadding: CGFloat = 2
    /// The search text: every source section is open while there is some.
    var query = ""
    var sourceAccessory: (NodeTileSections.Section) -> SourceHeaderAccessory = { _ in SourceHeaderAccessory() }
    /// A source section to bring into view once it is listed (a subscription just added); cleared when done.
    @Binding var scrollRequest: String?

    @AppStorage(FoldedSources.storageKey) private var folded = FoldedSources(ids: LaunchOptions.isFixture ? LaunchOptions.foldedSources : [])
    @Environment(\.colorScheme) private var scheme

    @FocusState private var focused: String?
    /// The tile focus belongs to the owner: made by a click or by the keyboard. The system's focus on the first tile at launch is
    /// neither, so it neither draws nor is a place the arrow keys start from.
    @State private var focusIsExplicit = false
    /// The ring is drawn only for the keyboard; a click clears it (the tile's own selection shows what was chosen).
    @State private var showsRing = false

    private static let spacing: CGFloat = 10
    private static let margin: CGFloat = 20

    init(sections: [NodeTileSections.Section], context: NodeTileContext, actions: NodeTileActions, topPadding: CGFloat = 2, query: String = "",
         sourceAccessory: @escaping (NodeTileSections.Section) -> SourceHeaderAccessory = { _ in SourceHeaderAccessory() },
         scrollRequest: Binding<String?> = .constant(nil)) {
        self.sections = sections
        self.context = context
        self.actions = actions
        self.topPadding = topPadding
        self.query = query
        self.sourceAccessory = sourceAccessory
        self._scrollRequest = scrollRequest
    }

    private func gridColumns(_ columns: Int) -> [GridItem] {
        Array(repeating: GridItem(.flexible(minimum: TileColumns.minimumTileWidth, maximum: TileColumns.maximumTileWidth), spacing: Self.spacing), count: columns)
    }

    var body: some View {
        // Measure the available space before laying out the grid. Measuring the ScrollView afterward lets the previous
        // column count's minimum widths hold it open when the window narrows, pushing tiles underneath the sidebar.
        GeometryReader { geometry in
            let columns = TileColumns.count(width: geometry.size.width, margin: Self.margin, spacing: Self.spacing,
                                            sectionSizes: sections.map(\.tiles.count))
            grid(columns: columns)
        }
    }

    private func grid(columns: Int) -> some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(sections) { section in
                        let isOpen = NodeTileSections.isOpen(section, folded: folded.ids, query: query)
                        if let title = section.title {
                            Group {
                                if section.kind == .source { sourceHeader(section, title: title, isOpen: isOpen) } else { regionHeader(title) }
                            }
                            .padding(.top, section.id == sections.first?.id ? 4 : (section.kind == .source ? 20 : 16))
                            .padding(.bottom, section.kind == .source ? 6 : 7)
                        }
                        if isOpen {
                            tileGrid(section, columns: columns)
                        }
                    }
                }
                .padding(.horizontal, Self.margin)
                .padding(.top, topPadding)
                .padding(.bottom, 22)
            }
            .background(CalmTheme.canvas(scheme))
            .onKeyPress { press in handle(press, columns: columns) }
            .onChange(of: focused) { _, id in if let id { proxy.scrollTo(id) } }
            .onChange(of: sections.map(\.id), initial: true) { scrollToRequested(proxy) }
            .onChange(of: scrollRequest) { scrollToRequested(proxy) }
        }
    }

    private func scrollToRequested(_ proxy: ScrollViewProxy) {
        guard let wanted = scrollRequest, let section = sections.first(where: { $0.kind == .source && $0.key == wanted }) else { return }
        scrollRequest = nil
        proxy.scrollTo(section.id, anchor: .top)
    }

    private func regionHeader(_ title: String) -> some View {
        Text(title)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 2)
            .accessibilityAddTraits(.isHeader)
    }

    /// A subscription or 手动添加: the disclosure and the name on the leading side, a subscription's facts and actions trailing.
    private func sourceHeader(_ section: NodeTileSections.Section, title: String, isOpen: Bool) -> some View {
        let accessory = sourceAccessory(section)
        let canFold = NodeTileSections.canFold(section, query: query)
        let holdsChoice = NodeTileSections.holdsCurrentChoice(section)
        return HStack(spacing: 8) {
            Button {
                guard canFold, let key = section.key else { return }
                withAnimation(.easeInOut(duration: 0.15)) { folded.toggle(key) }
            } label: {
                HStack(spacing: 5) {
                    // The slot stays where there is no chevron (a search shows everything; the section the choice is in), so names align.
                    // An empty Group takes no width: the chevron is always laid out and hidden instead.
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isOpen ? 90 : 0))
                        .frame(width: 10)
                        .opacity(canFold ? 1 : 0)
                        .accessibilityHidden(true)
                    Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.primary).lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .focusable(false)
            .help(holdsChoice ? "正在使用这里的节点" : accessory.help)
            .accessibilityLabel(title)
            .accessibilityValue(isOpen ? "已展开" : "已折叠")
            .accessibilityAddTraits(canFold ? .isButton : [])
            .accessibilityActions {
                if canFold, let key = section.key {
                    Button(isOpen ? "折叠" : "展开") { withAnimation(.easeInOut(duration: 0.15)) { folded.toggle(key) } }
                }
            }
            Spacer(minLength: 8)
            if let trailing = accessory.trailing { trailing.font(.caption) }
        }
        .padding(.horizontal, 2)
        .frame(minHeight: 22)
        .help(accessory.help)
        .contextMenu { if let menu = accessory.contextMenu { menu } }
        .id(section.id)
        .accessibilityAddTraits(.isHeader)
    }

    private func tileGrid(_ part: NodeTileSections.Section, columns: Int) -> some View {
        LazyVGrid(columns: gridColumns(columns), alignment: .leading, spacing: Self.spacing) {
            ForEach(part.tiles) { tile in
                tileCell(tile)
            }
        }
    }

    private func tileCell(_ tile: NodeTile) -> some View {
        NodeTileView(tile: tile, context: context, actions: actions)
            .equatable()
            .id(tile.id)
            .focusable(context.isChoosable)
            .focused($focused, equals: tile.id)
            // The system's ring is a rectangle; the tile's corner is 10 pt.
            .focusEffectDisabled()
            .overlay {
                if focused == tile.id, focusIsExplicit, showsRing {
                    RoundedRectangle(cornerRadius: Surface.cornerRadius, style: .continuous)
                        .strokeBorder(Color.accentColor.opacity(0.5), lineWidth: 2)
                        .allowsHitTesting(false)
                }
            }
            .simultaneousGesture(TapGesture().onEnded {
                guard context.isChoosable else { return }
                focused = tile.id
                focusIsExplicit = true
                showsRing = false
            })
    }

    private func handle(_ press: KeyPress, columns: Int) -> KeyPress.Result {
        guard context.isChoosable, press.modifiers.isDisjoint(with: [.command, .option, .control, .shift]) else { return .ignored }
        let direction: TileFocus.Direction
        switch press.key {
        case .leftArrow: direction = .left
        case .rightArrow: direction = .right
        case .upArrow: direction = .up
        case .downArrow: direction = .down
        case .return, .space:
            guard let focused, focusIsExplicit else { return .ignored }
            showsRing = true
            actions.choose(focused)
            return .handled
        default: return .ignored
        }
        showsRing = true
        // A folded section has no tiles on screen: the arrow keys skip it.
        let open = sections.filter { NodeTileSections.isOpen($0, folded: folded.ids, query: query) }
        let ids = open.map { $0.tiles.map(\.id) }
        if let focused, focusIsExplicit {
            if let next = TileFocus.next(from: focused, direction, sections: ids, columns: columns) { self.focused = next }
        } else {
            // First arrow press: the group's current member, else the first tile.
            self.focused = open.lazy.flatMap(\.tiles).first(where: \.isCurrent)?.id ?? ids.first(where: { !$0.isEmpty })?.first
            focusIsExplicit = true
        }
        return .handled
    }
}

/// One tile. A button in a `select` group (the selected one filled with the accent colour at low opacity and outlined), a plain
/// outline in an automatic group: no fill, no hover, so it does not read as a control at rest; the current member has the
/// accent outline only.
struct NodeTileView: View, Equatable {
    let tile: NodeTile
    let context: NodeTileContext
    let actions: NodeTileActions
    @Environment(\.colorScheme) private var scheme

    nonisolated static func == (lhs: NodeTileView, rhs: NodeTileView) -> Bool { lhs.tile == rhs.tile && lhs.context == rhs.context }

    private static let height: CGFloat = 60
    private var tileRadius: CGFloat { context.isCompact ? CalmRadius.control : Surface.cornerRadius }
    private var tileShape: RoundedRectangle { RoundedRectangle(cornerRadius: tileRadius, style: .continuous) }

    var body: some View {
        ZStack(alignment: .topTrailing) {
            if context.isChoosable {
                Button { actions.choose(tile.id) } label: { content }
                    .buttonStyle(SurfaceButtonStyle(radius: tileRadius))
                    // The grid's focus target is the tile, so one ring and one place the arrow keys start from.
                    .focusable(false)
                    .overlay {
                        if tile.isCurrent {
                            ZStack {
                                tileShape.fill(Color.accentColor.opacity(scheme == .dark ? 0.14 : 0.08))
                                tileShape.strokeBorder(Color.accentColor, lineWidth: 1.25)
                            }
                            .allowsHitTesting(false)
                        }
                    }
            } else {
                content
                    .overlay {
                        if tile.isCurrent {
                            tileShape.strokeBorder(Color.accentColor, lineWidth: 1.25)
                        } else {
                            tileShape.strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                        }
                    }
            }
            if tile.kind == .group, !context.isCompact {
                OpenGroupButton { actions.open(tile.id) }
                    .padding(.top, 6)
                    .padding(.trailing, 5)
            }
        }
        .help(tile.help)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(tile.isCurrent ? .isSelected : [])
        .contextMenu {
            if context.isChoosable { Button("使用此节点") { actions.choose(tile.id) } }
            if tile.kind == .node, actions.offersDetails(tile.id) { Button("显示详情") { actions.showDetails(tile.id) } }
            if tile.kind == .group, !context.isCompact { Button("打开策略组") { actions.open(tile.id) } }
            // Absent, not disabled, when there is nothing to offer (a UDP-based node, no entry left).
            if tile.kind == .node, actions.offersChain(tile.id) { Button("链式代理…") { actions.chain(tile.id) } }
            if tile.kind == .node, actions.offersEdit(tile.id) { Button("编辑…") { actions.edit(tile.id) } }
            if tile.kind == .node, !context.isCompact, actions.offersDelete(tile.id) {
                Divider()
                Button("删除…") { actions.delete(tile.id) }
            }
        }
    }

    private var symbol: String? {
        switch tile.kind {
        case .node: return nil
        case .group: return "arrow.triangle.branch"
        case .builtin: return ProxyTypeLabel.builtinName(tile.id) == "直连" ? "arrow.right" : "nosign"
        }
    }

    @ViewBuilder private var content: some View {
        if context.isCompact { compactContent } else { fullContent }
    }

    /// The panel's tile: the mockup's `.tile.compact`, 38 pt, flag and name leading, the delay trailing.
    private var compactContent: some View {
        HStack(spacing: 5) {
            if let symbol {
                Image(systemName: symbol).foregroundStyle(.secondary)
            } else if let flag = NodeFlag.emoji(for: tile.title) {
                Text(flag)
            }
            Text(tile.title).font(.system(size: 12.5)).lineLimit(1).truncationMode(.tail)
            Spacer(minLength: 2)
            if tile.delay != .unknown || tile.chainNote?.isProblem == true {
                // One line always: the name gives way first.
                NodeDelayCell(state: tile.delay, note: tile.chainNote).font(.system(size: 11.5)).lineLimit(1).fixedSize()
            }
        }
        .padding(.horizontal, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .frame(height: 36)
        .contentShape(tileShape)
    }

    private var fullContent: some View {
        VStack(alignment: .leading, spacing: 0) {
            // A tile with nothing under its name centres the name (the spacers above and below); the height stays the same.
            if !hasBottomLine { Spacer(minLength: 0) }
            HStack(spacing: 6) {
                if let symbol { Image(systemName: symbol).foregroundStyle(.secondary) }
                Text(tile.kind == .node ? NodeFlag.prefixed(tile.title) : tile.title).lineLimit(1).truncationMode(.middle)
                if tile.chainNote?.isProblem == false {
                    // The entry is in the tooltip; the glyph only says this node goes through one.
                    Image(systemName: "link").font(.caption2).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            // The group's chevron sits over the top right corner.
            .padding(.trailing, tile.kind == .group ? 20 : 0)
            Spacer(minLength: 0)
            if hasBottomLine { bottomLine }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .frame(height: Self.height)
        .contentShape(tileShape)
    }

    private var hasBottomLine: Bool {
        switch tile.kind {
        case .node: return tile.bottomLeading != nil || tile.line != nil || tile.downloadSpeed != nil || tile.delay != .unknown || tile.chainNote?.isProblem == true
        case .group, .builtin: return tile.resolved != nil
        }
    }

    /// The tile's height is fixed, so a test starting or ending never changes it.
    private var bottomLine: some View {
        HStack(spacing: 0) {
            if tile.kind == .node {
                // The protocol (UX13), or the source where two tiles of the section share a title; the delay never gives way.
                if let leading = tile.bottomLeading {
                    Text(leading).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                }
                Spacer(minLength: 4)
                let trailingSpace: CGFloat = tile.delay != .unknown || tile.chainNote?.isProblem == true ? 8 : 0
                if let line = tile.line {
                    // Actionable warning (`网关接管`, LR2); never shortened.
                    Text(line)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                        .layoutPriority(1)
                        .padding(.trailing, trailingSpace)
                        .help("TCP 连接被本地网关应答，路由器可能在代理此节点")
                } else if let speed = tile.downloadSpeed {
                    // Download speed measured in this session (LR2).
                    Text(speed)
                        .font(.system(size: 12))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                        .layoutPriority(1)
                        .padding(.trailing, trailingSpace)
                        .help("经节点下载速度")
                }
                if tile.delay != .unknown || tile.chainNote?.isProblem == true {
                    NodeDelayCell(state: tile.delay, note: tile.chainNote).font(.system(size: 12)).fixedSize().layoutPriority(1)
                }
            } else {
                if let resolved = tile.resolved {
                    Text(resolved).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
        }
        .frame(height: 16)
    }
}

/// The small chevron of a group member: opens that group. A double-click on the tile would not do, its first click already
/// switches the parent group.
private struct OpenGroupButton: View {
    let action: () -> Void
    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: "chevron.right")
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(isHovering ? .secondary : .tertiary)
                .frame(width: 22, height: 22)
                .background(isHovering ? Color.primary.opacity(0.08) : .clear, in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .focusable(false)
        .onHover { isHovering = $0 }
        .help("打开策略组")
        .accessibilityLabel("打开策略组")
    }
}
