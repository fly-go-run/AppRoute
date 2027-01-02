import SwiftUI

/// What a tile can do. The closures are not part of a tile's identity (see `NodeTileView.==`); they only reach reference
/// types and values that `NodeTileContext` covers.
struct NodeTileActions {
    var choose: (String) -> Void
    /// A group member's own page.
    var open: (String) -> Void
    /// Whether a member group offers 打开策略组 (the menu bar panel opens select groups only). Asked when the context menu opens.
    var offersOpen: (String) -> Bool = { _ in true }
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
    var nodeMenu: ((String) -> AnyView)?
}

/// The part of the page a tile's closures depend on, so a tile whose snapshot is unchanged is not redrawn but never keeps a
/// closure for a state that is gone.
struct NodeTileContext: Equatable {
    var group: String
    /// A `select` group: a tile is a button. An automatic group chooses by itself.
    var isChoosable: Bool
    var isLive: Bool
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

    @FocusState private var focused: String?
    /// The tile focus belongs to the owner: made by a click or by the keyboard. The system's focus on the first tile at launch is
    /// neither, so it neither draws nor is a place the arrow keys start from.
    @State private var focusIsExplicit = false
    /// The ring is drawn only for the keyboard; a click clears it (the tile's own selection shows what was chosen).
    @State private var showsRing = false

    private static let spacing: CGFloat = 12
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
                            .padding(.top, section.id == sections.first?.id ? 4 : (section.kind == .source ? 20 : 12))
                            .padding(.bottom, 8)
                        }
                        if isOpen {
                            tileGrid(section, columns: columns)
                        }
                    }
                }
                .padding(.horizontal, Self.margin)
                .padding(.top, topPadding)
                .padding(.bottom, 20)
            }
            .background(CalmTheme.canvas)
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
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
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
                HStack(spacing: 4) {
                    // The slot stays where there is no chevron (a search shows everything; the section the choice is in), so names align.
                    // An empty Group takes no width: the chevron is always laid out and hidden instead.
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isOpen ? 90 : 0))
                        .frame(width: 10)
                        .opacity(canFold ? 1 : 0)
                        .accessibilityHidden(true)
                    Text(title).font(.system(size: 13, weight: .semibold)).foregroundStyle(.primary).lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .focusable(false)
            .help(holdsChoice ? String(localized: "正在使用这里的节点") : accessory.help)
            .accessibilityLabel(title)
            .accessibilityValue(isOpen ? "已展开" : "已折叠")
            .accessibilityAddTraits(canFold ? .isButton : [])
            .accessibilityActions {
                if canFold, let key = section.key {
                    Button(isOpen ? "折叠" : "展开") { withAnimation(.easeInOut(duration: 0.15)) { folded.toggle(key) } }
                }
            }
            Spacer(minLength: 8)
            // The figures in the size of a small note, grey (MW1: no bar, no colour).
            if let trailing = accessory.trailing { trailing.font(.system(size: 11)).foregroundStyle(.secondary) }
        }
        .padding(.horizontal, 4)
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
            // The system's ring is a rectangle; the tile's corner is the `Surface`'s.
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

/// One tile. A button in a `select` group, a plain outline in an automatic group: no fill, no hover, so it does not read as a
/// control at rest. The current member is a light accent fill with its text in the accent's dark tone, in both (owner, 2026-12-17:
/// no outline, no ✓; `NodeTileSelection`).
struct NodeTileView: View, Equatable {
    let tile: NodeTile
    let context: NodeTileContext
    let actions: NodeTileActions
    /// The menu bar panel's size (MB2): a 42 pt node tile with the delay alone on its second line, and a member group, 自动选择
    /// or 直连 as a 32 pt full-width row with the node it uses trailing.
    var compact = false
    @Environment(\.colorScheme) private var scheme

    nonisolated static func == (lhs: NodeTileView, rhs: NodeTileView) -> Bool {
        lhs.tile == rhs.tile && lhs.context == rhs.context && lhs.compact == rhs.compact
    }

    /// Two lines of text and the 8 pt padding (MW1, 60 before).
    private static let height: CGFloat = 52
    private var tileRadius: CGFloat { compact ? 11 : Surface.cornerRadius }
    private var tileShape: RoundedRectangle { RoundedRectangle(cornerRadius: tileRadius, style: .continuous) }

    var body: some View {
        ZStack(alignment: .topTrailing) {
            if context.isChoosable {
                Button { actions.choose(tile.id) } label: { label }
                    .buttonStyle(NodeTileButtonStyle(radius: tileRadius, isCurrent: tile.isCurrent, compact: compact))
                    // The grid's focus target is the tile, so one ring and one place the arrow keys start from.
                    .focusable(false)
                    // VoiceOver lands on the button itself: it says which member is chosen too.
                    .accessibilityAddTraits(tile.isCurrent ? .isSelected : [])
            } else {
                label
                    .background { if tile.isCurrent { tileShape.fill(NodeTileSelection.fill(scheme)) } }
                    .overlay {
                        if !tile.isCurrent {
                            tileShape.strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                        }
                    }
            }
            if tile.kind == .group, !compact {
                OpenGroupButton { actions.open(tile.id) }
                    .padding(.top, 4)
                    .padding(.trailing, 4)
            }
        }
        .help(tile.help)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(tile.isCurrent ? .isSelected : [])
        .contextMenu {
            if context.isChoosable, !tile.delay.isUnsupported { Button("使用此节点") { actions.choose(tile.id) } }
            if tile.kind == .node, actions.offersDetails(tile.id) { Button("显示详情") { actions.showDetails(tile.id) } }
            if tile.kind == .group, actions.offersOpen(tile.id) { Button("打开策略组") { actions.open(tile.id) } }
            // Absent, not disabled, when there is nothing to offer (a UDP-based node, no entry left).
            if tile.kind == .node, actions.offersChain(tile.id) { Button("链式代理…") { actions.chain(tile.id) } }
            if tile.kind == .node, let menu = actions.nodeMenu { menu(tile.id) }
            if tile.kind == .node, actions.offersEdit(tile.id) { Button("编辑…") { actions.edit(tile.id) } }
            if tile.kind == .node, actions.offersDelete(tile.id) {
                Divider()
                Button("删除…") { actions.delete(tile.id) }
            }
        }
    }

    /// Secondary text on the selection fill takes the fill's text tone, so it does not turn grey on blue.
    private var secondaryText: AnyShapeStyle {
        tile.isCurrent ? AnyShapeStyle(NodeTileSelection.text(scheme).opacity(0.85)) : AnyShapeStyle(.secondary)
    }

    private var label: some View {
        Group { if compact { compactContent } else { content } }
            .foregroundStyle(tile.isCurrent ? AnyShapeStyle(NodeTileSelection.text(scheme)) : AnyShapeStyle(.primary))
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            // The name is always on the first line, so it sits level with its neighbours' whether or not a second line follows.
            // No icon for 自动选择 or 直连: the name says what it is, and a group's chevron says it opens (MW1).
            HStack(spacing: 4) {
                Text(tile.kind == .node ? NodeFlag.prefixed(tile.title) : tile.title).lineLimit(1).truncationMode(.middle)
                if tile.chainNote?.isProblem == false {
                    // The entry is in the tooltip; the glyph only says this node goes through one.
                    Image(systemName: "link").font(.caption2).foregroundStyle(secondaryText)
                }
                Spacer(minLength: 0)
            }
            // The group's chevron sits over the top right corner.
            .padding(.trailing, tile.kind == .group ? 20 : 0)
            Spacer(minLength: 0)
            if hasBottomLine { bottomLine }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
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

    /// The panel's tile (MB2): flag and name, then the delay trailing (the source leading only where two tiles share a name).
    /// Members that are not nodes are one line, the node they use trailing.
    @ViewBuilder private var compactContent: some View {
        if tile.kind == .node {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 5) {
                    Text(NodeFlag.prefixed(tile.title)).lineLimit(1).truncationMode(.middle)
                    if tile.chainNote?.isProblem == false {
                        Image(systemName: "link").font(.system(size: 9)).foregroundStyle(secondaryText)
                    }
                    Spacer(minLength: 0)
                }
                .font(.system(size: 12))
                Spacer(minLength: 0)
                HStack(spacing: 6) {
                    if tile.showsSource, let source = tile.source {
                        Text(source).foregroundStyle(secondaryText).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer(minLength: 4)
                    if tile.delay == .testing {
                        ProgressView().controlSize(.mini).accessibilityLabel("测速中")
                    } else if tile.delay != .unknown || tile.chainNote?.isProblem == true {
                        NodeDelayCell(state: tile.delay, outdatedAt: tile.delayOutdatedAt, note: tile.chainNote).fixedSize().layoutPriority(1)
                    }
                }
                .font(.system(size: 11))
                .frame(height: 14)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: 42)
            .contentShape(tileShape)
        } else {
            HStack(spacing: 8) {
                Text(tile.title).lineLimit(1)
                Spacer(minLength: 8)
                if let resolved = tile.resolved {
                    Text(NodeFlag.prefixed(resolved)).font(.system(size: 12)).foregroundStyle(secondaryText)
                        .lineLimit(1).truncationMode(.middle)
                }
            }
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: 32)
            .contentShape(tileShape)
        }
    }

    /// The tile's height is fixed, so a test starting or ending never changes it. A node's line is one fact on the leading side
    /// (`NodeTile.leadingFact`, MW1) and the figures trailing: the measured speed, only where it fits (详情 has it too), and the
    /// delay, which never gives way.
    private var bottomLine: some View {
        Group {
            if tile.kind == .node {
                if let speed = tile.downloadSpeed {
                    ViewThatFits(in: .horizontal) {
                        nodeLine(speed: speed)
                        nodeLine(speed: nil)
                    }
                } else {
                    nodeLine(speed: nil)
                }
            } else {
                HStack(spacing: 8) {
                    if let resolved = tile.resolved {
                        Text(resolved).foregroundStyle(secondaryText).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer(minLength: 0)
                }
            }
        }
        .font(.system(size: 12))
        .frame(height: 16)
    }

    private func nodeLine(speed: String?) -> some View {
        HStack(spacing: 8) {
            Group {
                switch tile.leadingFact {
                case let .warning(text):
                    // Actionable (`网关接管`, LR2); never shortened.
                    Text(text).fixedSize().help("TCP 连接被本地网关应答，路由器可能在代理此节点")
                case let .source(text), let .label(text):
                    // The source where two tiles of the section share a title, or the protocol (UX13): shortened before the delay.
                    Text(text).lineLimit(1).truncationMode(.middle)
                case nil:
                    EmptyView()
                }
            }
            .foregroundStyle(secondaryText)
            Spacer(minLength: 0)
            if let speed {
                // Download speed measured in this session (LR2).
                Text(speed).monospacedDigit().foregroundStyle(secondaryText).fixedSize().help("经节点下载速度")
            }
            if tile.delay != .unknown || tile.chainNote?.isProblem == true {
                NodeDelayCell(state: tile.delay, outdatedAt: tile.delayOutdatedAt, note: tile.chainNote).fixedSize().layoutPriority(1)
            }
        }
    }
}

/// The current member of a group, in the main window and the menu bar panel alike (owner, 2026-12-17): a light accent fill and
/// the text in the accent's dark tone, without an outline or a ✓. Fixed values, so the fill reads the same whatever accent
/// colour the owner set.
enum NodeTileSelection {
    static func fill(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0x2A / 255, green: 0x47 / 255, blue: 0x78 / 255) : Color(red: 0xD3 / 255, green: 0xE4 / 255, blue: 0xFC / 255)
    }

    static func text(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0xD3 / 255, green: 0xE4 / 255, blue: 0xFC / 255) : Color(red: 0x00 / 255, green: 0x40 / 255, blue: 0x94 / 255)
    }

    /// The panel's tiles and card sit on the menu bar's material, where `Surface`'s own tint is too faint; stronger with 增强对比度.
    static let compactFill = AnyShapeStyle(Color(nsColor: IconTint.panelFill))
}

/// A choosable tile: the `Surface` look (hairline, darker under the pointer and while pressed), the current member filled as
/// `NodeTileSelection` says. The panel's compact tiles have no hairline.
private struct NodeTileButtonStyle: ButtonStyle {
    var radius: CGFloat
    var isCurrent: Bool
    var compact: Bool

    func makeBody(configuration: Configuration) -> some View {
        NodeTileButtonBody(configuration: configuration, radius: radius, isCurrent: isCurrent, compact: compact)
    }
}

private struct NodeTileButtonBody: View {
    let configuration: ButtonStyle.Configuration
    let radius: CGFloat
    let isCurrent: Bool
    let compact: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovering = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        let rest = compact ? NodeTileSelection.compactFill : AnyShapeStyle(Surface.fill(scheme))
        configuration.label
            .contentShape(shape)
            .background {
                shape
                    .fill(isCurrent ? AnyShapeStyle(NodeTileSelection.fill(scheme)) : rest)
                    .overlay {
                        shape.fill(configuration.isPressed ? CalmTheme.controlPress(scheme) : (isHovering && isEnabled ? CalmTheme.controlHover(scheme) : .clear))
                    }
            }
            .overlay {
                if !compact, !isCurrent {
                    shape.strokeBorder(isHovering && isEnabled ? CalmTheme.controlHoverBorder(scheme) : CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                }
            }
            .onHover { isHovering = $0 }
    }
}

/// The small chevron of a group member: opens that group. A double-click on the tile would not do, its first click already
/// switches the parent group.
private struct OpenGroupButton: View {
    let action: () -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: "chevron.right")
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(isHovering ? .secondary : .tertiary)
                .frame(width: 22, height: 22)
                .background(isHovering ? CalmTheme.controlPress(scheme) : .clear, in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .focusable(false)
        .onHover { isHovering = $0 }
        .help("打开策略组")
        .accessibilityLabel("打开策略组")
    }
}
