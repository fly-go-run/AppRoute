import SwiftUI

/// The menu bar panel's node page (MB2): one group's members in the panel itself, at the home page's height. 自动选择, 直连 and
/// member groups are full-width rows, nodes two-column tiles by region; a click switches and goes back, Esc clears the search and
/// then goes back without switching (`MenuBarKey`). Stopped, the choice is remembered for the next start (UX10).
struct MenuBarNodePageView: View {
    let group: GroupSnapshot
    let groups: [GroupSnapshot]
    let isLive: Bool
    /// Kept by the panel, so Esc can clear it before it leaves the page.
    @Binding var search: String
    let back: () -> Void
    /// A member group's own page (its tile's context menu), offered for select groups only.
    let open: (String) -> Void
    let opens: (String) -> Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @FocusState private var focused: String?
    /// The tile focus was given when the page opened (so the arrow keys have a place to start); it gets no ring until a key moves it.
    @State private var initialFocus: String?
    @State private var keyboardMoved = false

    private var offersSearch: Bool { MenuBarNodePage.offersSearch(memberCount: group.rows.count) }
    /// Stopped, a choice is stored for the next start, which needs the configuration.
    private var canChoose: Bool { isLive || controller.canEditPolicies }

    var body: some View {
        let protocols = NodeProtocolIndex(manual: controller.nodeList, subscriptions: controller.subscriptionSections)
        let sections = MenuBarNodeList.sections(group: group, groups: groups, protocols: protocols, isLive: isLive, search: search)
        let blocks = MenuBarNodePage.blocks(sections)
        VStack(alignment: .leading, spacing: 0) {
            header
            if offersSearch {
                MenuBarSearchField(text: $search, placeholder: String(localized: "搜索节点或订阅"), focusesOnAppear: true,
                                   moveDown: { focusFirst(of: blocks) }, submit: { submit(blocks) })
                    .padding(.top, 8)
            }
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(blocks) { block(_: $0) }
                    }
                    .padding(.bottom, 2)
                }
                .scrollBounceBehavior(.basedOnSize)
                .overlay {
                    if blocks.isEmpty { Text("没有符合的节点").foregroundStyle(.secondary) }
                }
                .onKeyPress { press in handle(press, runs: MenuBarNodePage.focusRuns(blocks)) }
                .onAppear {
                    if let current = group.current { proxy.scrollTo(current, anchor: .center) }
                    // The search field takes focus by itself. Without one, the arrow keys start from the current member, which
                    // gets no ring until a key is pressed.
                    if !offersSearch {
                        initialFocus = group.current ?? MenuBarNodePage.focusRuns(blocks).first?.first
                        focused = initialFocus
                    }
                }
                .onChange(of: search) {
                    if let first = MenuBarNodePage.focusRuns(blocks).first?.first { proxy.scrollTo(first, anchor: .top) }
                }
                .onChange(of: focused) { _, id in
                    if let id { proxy.scrollTo(id) }
                    if id != initialFocus { keyboardMoved = true }
                }
            }
            .padding(.top, 8)
        }
        .task(id: isLive) {
            // Design review (`--menubar-testing`): the page as it looks while 测速 runs.
            guard LaunchOptions.isFixture, LaunchOptions.menuBarTesting, isLive else { return }
            await nodes.testMembers(of: group.name, api: controller.controllerAPI)
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 8) {
            Button(action: back) {
                Image(systemName: "chevron.left").fontWeight(.semibold)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.circle)
            .controlSize(.small)
            .help("返回")
            .accessibilityLabel("返回")
            Text(ProxyTypeLabel.displayName(group.name)).font(.headline).lineLimit(1).truncationMode(.middle)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            // Only while Rabbo runs: stopped, there is nothing to measure through.
            if isLive, group.rows.contains(where: \.isTestable) {
                Button(nodes.isTesting ? "测速中…" : "测速") {
                    Task { await nodes.testMembers(of: group.name, api: controller.controllerAPI) }
                }
                .controlSize(.small)
                .buttonBorderShape(.capsule)
                .disabled(nodes.isTesting)
            }
        }
        .frame(height: 26)
        .padding(.horizontal, 2)
    }

    // MARK: Members

    @ViewBuilder private func block(_ block: MenuBarNodePage.Block) -> some View {
        switch block {
        case .row(let tile):
            tileView(tile)
        case .title(let title):
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                // 12 + 6: the panel's left edge for text outside a surface.
                .padding(.horizontal, 6)
                .padding(.top, 6)
                .accessibilityAddTraits(.isHeader)
        case .grid(_, let tiles):
            // Not lazy: the page scrolls to the current member when it opens, which a lazy grid may not have built yet.
            VStack(spacing: 6) {
                ForEach(Array(stride(from: 0, to: tiles.count, by: MenuBarNodePage.columns)), id: \.self) { start in
                    HStack(spacing: 6) {
                        ForEach(tiles[start..<min(start + MenuBarNodePage.columns, tiles.count)]) { tileView($0) }
                        if tiles.count - start < MenuBarNodePage.columns {
                            Color.clear.frame(maxWidth: .infinity, maxHeight: 0)
                        }
                    }
                }
            }
        }
    }

    private func tileView(_ tile: NodeTile) -> some View {
        NodeTileView(tile: tile, context: NodeTileContext(group: group.name, isChoosable: true, isLive: isLive),
                     actions: actions, compact: true)
            .equatable()
            .frame(maxWidth: .infinity)
            .id(tile.id)
            .disabled(!canChoose)
            .focusable(canChoose)
            .focused($focused, equals: tile.id)
            // The system's ring is a rectangle; the tile's corner is 11 pt.
            .focusEffectDisabled()
            .overlay {
                if focused == tile.id, keyboardMoved {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(Color.accentColor.opacity(0.5), lineWidth: 2)
                        .allowsHitTesting(false)
                }
            }
    }

    private var actions: NodeTileActions {
        NodeTileActions(choose: choose, open: open, offersOpen: opens, offersChain: { _ in false }, chain: { _ in })
    }

    private func choose(_ id: String) {
        guard canChoose else { return }
        chooseMember(id, in: group.name, isLive: isLive, nodes: nodes, controller: controller)
        back()
    }

    /// ↓ in the search field: the first result.
    private func focusFirst(of blocks: [MenuBarNodePage.Block]) {
        guard canChoose, let first = MenuBarNodePage.focusRuns(blocks).first?.first else { return }
        keyboardMoved = true
        focused = first
    }

    /// Return in the search field: the one result is chosen; with more, the first gets focus.
    private func submit(_ blocks: [MenuBarNodePage.Block]) {
        let results = MenuBarNodePage.focusRuns(blocks).joined()
        if results.count == 1, let only = results.first { choose(only) } else { focusFirst(of: blocks) }
    }

    /// The arrow keys move between tiles, a full-width row counting as a row of its own; Return and Space choose.
    private func handle(_ press: KeyPress, runs: [[String]]) -> KeyPress.Result {
        guard canChoose, press.modifiers.isDisjoint(with: [.command, .option, .control, .shift]) else { return .ignored }
        let direction: TileFocus.Direction
        switch press.key {
        case .leftArrow: direction = .left
        case .rightArrow: direction = .right
        case .upArrow: direction = .up
        case .downArrow: direction = .down
        case .return, .space:
            guard let focused else { return .ignored }
            choose(focused)
            return .handled
        default: return .ignored
        }
        keyboardMoved = true
        if let focused {
            if let next = TileFocus.next(from: focused, direction, sections: runs, columns: MenuBarNodePage.columns) { self.focused = next }
        } else {
            self.focused = group.current.flatMap { current in runs.joined().first { $0 == current } } ?? runs.first?.first
        }
        return .handled
    }
}

/// The page's search: the system search field (magnifier, clear button, focus ring only while the panel is key). ↓ and Return
/// leave it for the results; Esc is the panel's (`MenuBarKey`: it clears the text first).
private struct MenuBarSearchField: NSViewRepresentable {
    @Binding var text: String
    let placeholder: String
    var focusesOnAppear = false
    let moveDown: () -> Void
    let submit: () -> Void

    func makeNSView(context: Context) -> Field {
        let field = Field()
        field.placeholderString = placeholder
        field.stringValue = text
        field.delegate = context.coordinator
        field.sendsSearchStringImmediately = true
        field.focusesOnAppear = focusesOnAppear
        field.setAccessibilityLabel(placeholder)
        return field
    }

    func updateNSView(_ field: Field, context: Context) {
        context.coordinator.parent = self
        if field.stringValue != text { field.stringValue = text }
    }

    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    final class Field: NSSearchField {
        var focusesOnAppear = false

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard focusesOnAppear, let window else { return }
            focusesOnAppear = false
            // After SwiftUI has placed its own first responder for the new page.
            DispatchQueue.main.async { [weak self] in
                guard let self, self.window === window else { return }
                window.makeFirstResponder(self)
            }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var parent: MenuBarSearchField

        init(parent: MenuBarSearchField) { self.parent = parent }

        func controlTextDidChange(_ notification: Notification) {
            guard let field = notification.object as? NSSearchField else { return }
            if parent.text != field.stringValue { parent.text = field.stringValue }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
            switch selector {
            case #selector(NSResponder.moveDown(_:)):
                parent.moveDown()
                return true
            case #selector(NSResponder.insertNewline(_:)):
                parent.submit()
                return true
            default:
                return false
            }
        }
    }
}
