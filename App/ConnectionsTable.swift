import AppKit
import SwiftUI

/// The 连接 table in AppKit. A SwiftUI `Table` hosts every cell in an `NSHostingView` and recomputes automatic row
/// heights while scrolling, which measured at 130-150 ms per scroll step and 1.8 s to tear down with ~500 rows
/// (`docs/specs/PERF1-ui-hangs.md`). Here rows have a fixed height and plain `NSTableCellView` cells that are
/// reconfigured in place.
struct ConnectionsTable: NSViewRepresentable {
    /// The rows in display order, and for a merged failure the number of flows behind it.
    var rows: [ConnectionRow]
    var repeated: [UUID: Int]
    @Binding var selection: Set<UUID>
    /// 时间 is the only sortable column.
    @Binding var newestFirst: Bool
    var menuItems: ([ConnectionRow]) -> [ConnectionMenuItem]
    var perform: (ConnectionMenuAction) -> Void
    /// Space with the table focused; returns whether it was used.
    var onSpace: () -> Bool
    /// A kept page that is not on screen: its table gives up focus and ignores keys, ⌘C and the menu.
    var isActive: Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        context.coordinator.makeScrollView()
    }

    func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.update(self)
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate, NSViewToolTipOwner {
        private var parent: ConnectionsTable
        private let tableView = ConnectionsNSTableView()
        private let scrollView = NSScrollView()
        private var rows: [ConnectionRow] = []
        private var repeated: [UUID: Int] = [:]
        private var ids: [UUID] = []
        private var indexByID: [UUID: Int] = [:]
        /// Set while the table is changed from the SwiftUI side, so its delegate callbacks do not write back.
        private var isApplying = false
        /// The selection as of the last sync or user change; a different binding value came from outside (`--select`).
        private var knownSelection: Set<UUID> = []

        /// English names (`Google Chrome`, `Hong Kong Reality`) are longer than the Chinese ones 应用 and 结果 start with.
        private static let appWidth: CGFloat = AppLanguage.isChinese ? 0 : 126
        private static let outcomeWidth: CGFloat = AppLanguage.isChinese ? 0 : 118
        private static let columns: [Column] = [
            // A 12-hour clock (`10:08:08 PM`) is wider than the 24-hour one the column was made for.
            Column(id: "time", title: String(localized: "时间"), min: max(58, TimeCell.width), ideal: max(62, TimeCell.width),
                   max: max(80, TimeCell.width), sortable: true),
            // With the inspector open the pane is about 540 pt for the columns: 目标 is the one that must stay readable, 结果's
            // words are short (`日本 Hysteria2` is about 95 pt), so it starts narrow and grows only with a wide pane.
            Column(id: "app", title: String(localized: "应用|one", defaultValue: "应用"), min: max(96, appWidth), ideal: max(116, appWidth), max: nil, sortable: false),
            Column(id: "target", title: String(localized: "目标|host", defaultValue: "目标"), min: 110, ideal: 200, max: nil, sortable: false),
            Column(id: "outcome", title: String(localized: "结果"), min: max(92, outcomeWidth), ideal: max(104, outcomeWidth), max: 220, sortable: false),
            // Wide enough for `641 KB`: a number column is never cut, it goes as a whole (`droppedIDs`).
            Column(id: "traffic", title: String(localized: "流量"), min: 58, ideal: 60, max: 72, sortable: false, numeric: true),
            Column(id: "duration", title: String(localized: "时长"), min: 66, ideal: 72, max: 80, sortable: false, numeric: true),
        ]

        private struct Column {
            var id: String
            var title: String
            var min: CGFloat
            var ideal: CGFloat
            var max: CGFloat?
            var sortable: Bool
            var numeric = false
        }

        init(_ parent: ConnectionsTable) {
            self.parent = parent
            super.init()
        }

        func makeScrollView() -> NSScrollView {
            for spec in Self.columns {
                let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(spec.id))
                let header = ConnectionHeaderCell(textCell: spec.title)
                header.drawsSortArrow = spec.sortable
                column.headerCell = header
                // The number columns' headers sit over their right-aligned values.
                if spec.numeric { column.headerCell.alignment = .right }
                column.minWidth = spec.min
                column.maxWidth = spec.max ?? 10_000
                column.width = preferredWidth(spec)
                // Widths are set only by `fitColumns`, from the preferred widths; AppKit's autoresizing stays out of it.
                column.resizingMask = .userResizingMask
                if spec.sortable {
                    column.sortDescriptorPrototype = NSSortDescriptor(key: "timestamp", ascending: false)
                }
                tableView.addTableColumn(column)
            }
            tableView.coordinator = self
            tableView.dataSource = self
            tableView.delegate = self
            tableView.style = .inset
            tableView.usesAutomaticRowHeights = false
            tableView.rowHeight = 24
            tableView.intercellSpacing = NSSize(width: 17, height: 0)
            tableView.allowsMultipleSelection = true
            tableView.allowsEmptySelection = true
            tableView.allowsColumnReordering = false
            // Zebra stripes instead of separator lines, like the mockup and Apple's own tables. Painted per row (`restripe`), not
            // by the table, which would also stripe the empty space under a short list and make it look like a loading skeleton.
            tableView.usesAlternatingRowBackgroundColors = false
            tableView.gridStyleMask = []
            tableView.columnAutoresizingStyle = .noColumnAutoresizing
            tableView.setAccessibilityLabel(String(localized: "连接"))
            // Right-click goes through the table's own menu so AppKit outlines the clicked row; the items are built per click.
            let menu = NSMenu()
            menu.autoenablesItems = false
            menu.delegate = self
            tableView.menu = menu
            scrollView.documentView = tableView
            scrollView.hasVerticalScroller = true
            scrollView.autohidesScrollers = true
            scrollView.borderType = .noBorder
            scrollView.drawsBackground = true
            scrollView.backgroundColor = IconTint.canvas
            tableView.backgroundColor = IconTint.canvas
            isApplying = true
            tableView.sortDescriptors = [NSSortDescriptor(key: "timestamp", ascending: !parent.newestFirst)]
            isApplying = false
            // Fit the columns to the pane whenever its width changes: at first layout, when the window or the
            // inspector changes size.
            scrollView.contentView.postsFrameChangedNotifications = true
            NotificationCenter.default.addObserver(
                self, selector: #selector(paneWidthChanged), name: NSView.frameDidChangeNotification, object: scrollView.contentView)
            return scrollView
        }

        /// Past this, extra pane width goes to 应用 and 结果 before 目标 grows further, so the gap between a target and
        /// its outcome stays readable on a wide window.
        private static let growSteps: [(id: String, ceiling: CGFloat)] = [("target", 300), ("app", 170), ("outcome", .greatestFiniteMagnitude)]
        private static let restID = "target"
        /// The columns hidden, in this order, when the pane is too narrow for all of them at their minimums: 目标 stays
        /// readable, and the selected flow's duration and traffic are in the inspector (MW1).
        private static let droppedIDs = ["duration", "traffic"]
        /// When the pane is narrower than the preferred widths: 结果 and 应用 give way before 目标 (a host is what people look for and
        /// the outcome's words are short), then the number columns.
        private static let shrinkOrder = ["outcome", "app", "target", "duration", "traffic", "time"]

        /// Only widths the user dragged are remembered; the widths on screen are derived from them and the pane.
        private static let widthsKey = "ConnectionsTable.columnWidths"
        private lazy var dragged: [String: CGFloat] = {
            let stored = UserDefaults.standard.dictionary(forKey: Self.widthsKey) as? [String: Double] ?? [:]
            return stored.mapValues { CGFloat($0) }
        }()

        private func preferredWidth(_ spec: Column) -> CGFloat {
            min(max(dragged[spec.id] ?? spec.ideal, spec.min), spec.max ?? 10_000)
        }

        @objc private func paneWidthChanged(_ note: Notification) {
            fitColumns()
            scrollToTarget()
        }

        func tableViewColumnDidResize(_ notification: Notification) {
            guard !isFitting, let column = notification.userInfo?["NSTableColumn"] as? NSTableColumn else { return }
            dragged[column.identifier.rawValue] = column.width
            UserDefaults.standard.set(dragged.mapValues { Double($0) }, forKey: Self.widthsKey)
            // A drag must not push 结果 out of the pane: the other columns give way.
            fitColumns()
        }

        private var isFitting = false

        /// Sets the widths so the columns fill the pane exactly, starting from the preferred widths. Spacing and the
        /// inset style's padding are measured from the table, not assumed.
        private func fitColumns() {
            let paneWidth = scrollView.contentView.bounds.width
            guard !isFitting, paneWidth > 1 else { return }
            isFitting = true
            defer { isFitting = false }
            // Everything in the table's width that is not a column width: spacing between and after the columns, and padding,
            // measured on the columns shown now and scaled by `spacing` per column for any other count.
            let all = tableView.tableColumns
            let shown = all.filter { !$0.isHidden }
            guard let firstShown = shown.first, let lastShown = shown.last,
                  let firstIndex = all.firstIndex(of: firstShown), let lastIndex = all.firstIndex(of: lastShown) else { return }
            let spacing = tableView.intercellSpacing.width
            let measured = tableView.rect(ofColumn: lastIndex).maxX - shown.reduce(0) { $0 + $1.width } + tableView.rect(ofColumn: firstIndex).minX
            func overheadFor(_ count: Int) -> CGFloat { measured + spacing * CGFloat(count - shown.count) }
            // 时长, then 流量, go when the pane cannot hold the others at their minimums: no column is ever partly visible, and
            // the inspector still has both.
            let hidden = ConnectionColumnFit.hidden(
                minimums: all.map { ($0.identifier.rawValue, $0.minWidth) }, dropOrder: Self.droppedIDs,
                room: { paneWidth - overheadFor($0) })
            for column in all where Self.droppedIDs.contains(column.identifier.rawValue) {
                let hides = hidden.contains(column.identifier.rawValue)
                if column.isHidden != hides { column.isHidden = hides }
            }
            let columns = all.filter { !$0.isHidden }
            func index(_ id: String) -> Int? { columns.firstIndex { $0.identifier.rawValue == id } }
            guard let rest = index(Self.restID) else { return }
            let overhead = overheadFor(columns.count)
            let preferred = columns.map { column -> ConnectionColumnFit.Column in
                let spec = Self.columns.first { $0.id == column.identifier.rawValue }
                return .init(width: spec.map(preferredWidth) ?? column.width, min: column.minWidth, max: column.maxWidth)
            }
            let widths = ConnectionColumnFit.fit(
                preferred, available: paneWidth - overhead,
                // A column the user dragged keeps the width they chose; extra room goes to the other steps, then to 目标.
                grow: Self.growSteps.compactMap { step in
                    dragged[step.id] == nil ? index(step.id).map { .init(index: $0, ceiling: step.ceiling) } : nil
                },
                rest: rest, shrinkOrder: Self.shrinkOrder.compactMap(index))
            for (column, width) in zip(columns, widths) where abs(column.width - width) > 0.01 { column.width = width }
        }

        // MARK: Updates from SwiftUI

        func update(_ new: ConnectionsTable) {
            parent = new
            if !new.isActive, let window = tableView.window, window.firstResponder === tableView { window.makeFirstResponder(nil) }
            // Allow the initial warm-up, then retain hidden rows/selection/scroll position until shown again.
            guard new.isActive || ids.isEmpty else { return }
            let newIDs = new.rows.map(\.id)
            let diff = ConnectionTableDiff.between(old: ids, new: newIDs)
            // Rows added above the ones in view must not push them away; at the top the newest stay in view.
            let anchor: (id: UUID, offset: CGFloat)? = { if case .changes = diff { scrollAnchor() } else { nil } }()
            rows = new.rows
            repeated = new.repeated
            ids = newIDs
            if diff != .unchanged { indexByID = Dictionary(uniqueKeysWithValues: newIDs.enumerated().map { ($1, $0) }) }

            isApplying = true
            defer { isApplying = false }
            let wanted = [NSSortDescriptor(key: "timestamp", ascending: !new.newestFirst)]
            if tableView.sortDescriptors.first?.ascending != wanted[0].ascending { tableView.sortDescriptors = wanted }
            switch diff {
            case .unchanged:
                break
            case let .changes(removed, inserted):
                tableView.beginUpdates()
                if !removed.isEmpty { tableView.removeRows(at: removed, withAnimation: []) }
                if !inserted.isEmpty { tableView.insertRows(at: inserted, withAnimation: []) }
                tableView.endUpdates()
                if let anchor, let index = indexByID[anchor.id] {
                    let clip = scrollView.contentView
                    clip.scroll(to: NSPoint(x: clip.bounds.origin.x, y: tableView.rect(ofRow: index).minY - anchor.offset))
                    scrollView.reflectScrolledClipView(clip)
                }
            case .reload:
                tableView.reloadData()
            }
            if diff != .unchanged { restripe() }
            refreshVisibleCells()
            syncSelection(from: new.selection)
        }

        private func scrollAnchor() -> (id: UUID, offset: CGFloat)? {
            let top = scrollView.contentView.bounds.origin.y
            if top <= -scrollView.contentInsets.top + 1 { return nil }
            let range = tableView.rows(in: tableView.visibleRect)
            guard range.length > 0, range.location < ids.count else { return nil }
            return (ids[range.location], tableView.rect(ofRow: range.location).minY - top)
        }

        private func refreshVisibleCells() {
            let range = tableView.rows(in: tableView.visibleRect)
            guard range.length > 0 else { return }
            for row in range.location ..< min(NSMaxRange(range), rows.count) {
                for column in 0 ..< tableView.numberOfColumns {
                    (tableView.view(atColumn: column, row: row, makeIfNecessary: false) as? ConnectionCell)?
                        .configure(rows[row], repeated: repeated[rows[row].id])
                }
            }
        }

        private func syncSelection(from selection: Set<UUID>) {
            let wanted = IndexSet(selection.compactMap { indexByID[$0] })
            if wanted != tableView.selectedRowIndexes {
                tableView.selectRowIndexes(wanted, byExtendingSelection: false)
            }
            guard selection != knownSelection else { return }
            knownSelection = selection
            // A selection made from outside (`--select`, a link from another page) is brought into view, once the table has its size.
            if let id = selection.first(where: { indexByID[$0] != nil }) {
                scrollTarget = (id, Date().addingTimeInterval(2))
                DispatchQueue.main.async { [weak self] in self?.scrollToTarget() }
            }
        }

        /// The row an outside selection named. The table is laid out again a few times while the page and the inspector open, and
        /// a layout can put the scroll position back at the top, so the row is brought into view again on each pane change for a
        /// moment, until the owner picks or scrolls.
        private var scrollTarget: (id: UUID, until: Date)?

        private func scrollToTarget() {
            guard let target = scrollTarget else { return }
            guard Date() < target.until else { scrollTarget = nil; return }
            guard let row = indexByID[target.id], tableView.visibleRect.height > 0 else { return }
            let visible = tableView.rows(in: tableView.visibleRect)
            if !NSLocationInRange(row, visible) { tableView.scrollRowToVisible(row) }
        }

        // MARK: Data source and delegate

        func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            guard let tableColumn, row < rows.count else { return nil }
            let id = tableColumn.identifier
            let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? ConnectionCell) ?? Self.makeCell(for: id)
            cell.configure(rows[row], repeated: repeated[rows[row].id])
            return cell
        }

        private static func makeCell(for id: NSUserInterfaceItemIdentifier) -> ConnectionCell {
            let cell: ConnectionCell
            switch id.rawValue {
            case "time": cell = TimeCell()
            case "app": cell = AppCell()
            case "target": cell = TargetCell()
            case "outcome": cell = OutcomeCell()
            case "traffic": cell = NumberCell(isDuration: false)
            default: cell = NumberCell(isDuration: true)
            }
            cell.identifier = id
            return cell
        }

        func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
            let view = (tableView.makeView(withIdentifier: StripedRowView.identifier, owner: nil) as? StripedRowView) ?? {
                let view = StripedRowView()
                view.identifier = StripedRowView.identifier
                return view
            }()
            view.isStriped = row % 2 == 1
            return view
        }

        // MARK: Tooltips

        /// The text for the cell the table's one tooltip rect covers (`ConnectionsNSTableView.refreshToolTip`).
        func view(_ view: NSView, stringForToolTip tag: NSView.ToolTipTag, point: NSPoint, userData data: UnsafeMutableRawPointer?) -> String {
            let row = tableView.row(at: point)
            let column = tableView.column(at: point)
            guard row >= 0, row < rows.count, column >= 0 else { return "" }
            return rows[row].toolTip(column: tableView.tableColumns[column].identifier.rawValue) ?? ""
        }

        func hasToolTip(row: Int, column: Int) -> Bool {
            row < rows.count && column < tableView.tableColumns.count
                && rows[row].toolTip(column: tableView.tableColumns[column].identifier.rawValue) != nil
        }

        /// Rows keep their views when others are inserted above them, so the stripes follow the new positions.
        private func restripe() {
            tableView.enumerateAvailableRowViews { view, row in (view as? StripedRowView)?.isStriped = row % 2 == 1 }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !isApplying else { return }
            let selected = Set(tableView.selectedRowIndexes.compactMap { $0 < ids.count ? ids[$0] : nil })
            knownSelection = selected
            scrollTarget = nil
            if parent.selection != selected { parent.selection = selected }
        }

        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
            guard !isApplying, let descriptor = tableView.sortDescriptors.first else { return }
            if parent.newestFirst != !descriptor.ascending { parent.newestFirst = !descriptor.ascending }
        }

        // MARK: Keyboard and menu

        var isPageActive: Bool { parent.isActive }

        func handleSpace() -> Bool { parent.isActive && parent.onSpace() }

        private var selectedRows: [ConnectionRow] {
            tableView.selectedRowIndexes.compactMap { $0 < rows.count ? rows[$0] : nil }
        }

        /// ⌘C: the domains of the selected rows, as the context menu's 拷贝域名.
        var copyText: String? { parent.isActive ? ConnectionRows.hostLines(selectedRows) : nil }

        func copySelection() {
            guard let text = copyText else { return }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }

        /// Right-click on a selected row acts on the selection, on another row on that row only, on empty space nothing.
        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard parent.isActive else { return }
            let row = tableView.clickedRow
            guard row >= 0, row < rows.count else { return }
            let selected = tableView.selectedRowIndexes
            let indexes = selected.contains(row) ? Array(selected) : [row]
            let items = parent.menuItems(indexes.compactMap { $0 < rows.count ? rows[$0] : nil })
            for item in items {
                switch item {
                case .separator:
                    menu.addItem(.separator())
                case let .action(title, action):
                    let menuItem = NSMenuItem(title: title, action: #selector(runMenuItem(_:)), keyEquivalent: "")
                    menuItem.target = self
                    menuItem.representedObject = MenuActionBox(action)
                    menu.addItem(menuItem)
                }
            }
        }

        @objc private func runMenuItem(_ sender: NSMenuItem) {
            guard let box = sender.representedObject as? MenuActionBox else { return }
            parent.perform(box.action)
        }

        private final class MenuActionBox: NSObject {
            let action: ConnectionMenuAction
            init(_ action: ConnectionMenuAction) { self.action = action }
        }
    }
}

/// A row that paints its own zebra stripe, as the inset style draws it (rounded, 10 pt in from each side). The table's own
/// alternating colours also fill the empty space under a short list.
private final class StripedRowView: NSTableRowView {
    static let identifier = NSUserInterfaceItemIdentifier("stripedRow")

    var isStriped = false {
        didSet { if isStriped != oldValue { needsDisplay = true } }
    }

    override func drawBackground(in dirtyRect: NSRect) {
        guard isStriped else { return }
        IconTint.stripe.setFill()
        NSBezierPath(roundedRect: bounds.insetBy(dx: 10, dy: 0), xRadius: 5, yRadius: 5).fill()
    }
}

/// A header whose sort arrow sits right after the title instead of at the far edge of the column. The system arrow reserves
/// its room at the right edge and cuts a short title down to one character, so it is drawn here and reserves nothing.
private final class ConnectionHeaderCell: NSTableHeaderCell {
    override func sortIndicatorRect(forBounds rect: NSRect) -> NSRect { .zero }

    /// Left-aligned titles start 7 pt in, like the cells' text under the header's own padding; right-aligned ones end 7 pt in.
    override func titleRect(forBounds rect: NSRect) -> NSRect {
        let size = attributedStringValue.size()
        let width = min(size.width + 1, rect.width - 14)
        let x = alignment == .right ? rect.maxX - 7 - width : rect.minX + 7
        return NSRect(x: x, y: rect.minY + (rect.height - size.height) / 2, width: width, height: size.height)
    }

    /// Set on the sortable column: its arrow follows the table's sort descriptor.
    var drawsSortArrow = false

    override func drawInterior(withFrame cellFrame: NSRect, in controlView: NSView) {
        let title = titleRect(forBounds: cellFrame)
        attributedStringValue.draw(in: title)
        guard drawsSortArrow, let ascending = (controlView as? NSTableHeaderView)?.tableView?.sortDescriptors.first?.ascending else { return }
        let x = title.maxX + 5
        let y = cellFrame.midY
        // The header is flipped: larger y is lower. Newest first (descending) points down, as Finder's list does.
        let dy: CGFloat = ascending ? -1.5 : 1.5
        let path = NSBezierPath()
        path.move(to: NSPoint(x: x, y: y - dy))
        path.line(to: NSPoint(x: x + 3.5, y: y + dy))
        path.line(to: NSPoint(x: x + 7, y: y - dy))
        path.lineWidth = 1.3
        path.lineCapStyle = .round
        path.lineJoinStyle = .round
        NSColor.secondaryLabelColor.setStroke()
        path.stroke()
    }
}

/// Space and ⌘C go to the coordinator, which knows the rows.
final class ConnectionsNSTableView: NSTableView {
    weak var coordinator: ConnectionsTable.Coordinator?
    private var toolTipTag: NSView.ToolTipTag?
    private var toolTipRect: NSRect?
    private var trackingArea: NSTrackingArea?

    // Tooltips: AppKit asks the owner for the text only when the pointer enters a tooltip rect, so a rect over the whole table
    // would keep the first text. One rect is registered, over the cell under the pointer, and moved when the pointer or a
    // scroll puts another cell there. A `toolTip` on every cell (or a rect per cell) made AppKit recompute hundreds of tracking
    // areas while scrolling.

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let trackingArea { removeTrackingArea(trackingArea) }
        let area = NSTrackingArea(rect: .zero, options: [.mouseMoved, .mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                                  owner: self, userInfo: nil)
        addTrackingArea(area)
        trackingArea = area
    }

    override func mouseEntered(with event: NSEvent) { refreshToolTip(at: convert(event.locationInWindow, from: nil)) }
    override func mouseMoved(with event: NSEvent) { refreshToolTip(at: convert(event.locationInWindow, from: nil)) }
    override func mouseExited(with event: NSEvent) { refreshToolTip(at: nil) }

    override func viewDidMoveToSuperview() {
        super.viewDidMoveToSuperview()
        NotificationCenter.default.removeObserver(self, name: NSView.boundsDidChangeNotification, object: nil)
        guard let clip = superview as? NSClipView else { return }
        clip.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrolled), name: NSView.boundsDidChangeNotification, object: clip)
    }

    /// A scroll moves other cells under a still pointer.
    @objc private func scrolled(_ note: Notification) {
        guard let window, window.isKeyWindow else { return }
        let point = convert(window.mouseLocationOutsideOfEventStream, from: nil)
        refreshToolTip(at: visibleRect.contains(point) ? point : nil)
    }

    /// Moves the one tooltip rect to the cell at `point` (table coordinates), only when that cell's frame changed; no rect for
    /// a column without a tooltip, or when the pointer is outside.
    private func refreshToolTip(at point: NSPoint?) {
        var rect: NSRect?
        if let point, let coordinator {
            let row = self.row(at: point), column = self.column(at: point)
            if row >= 0, column >= 0, coordinator.hasToolTip(row: row, column: column) { rect = frameOfCell(atColumn: column, row: row) }
        }
        guard rect != toolTipRect else { return }
        if let toolTipTag { removeToolTip(toolTipTag) }
        toolTipTag = nil
        toolTipRect = rect
        if let rect, let coordinator { toolTipTag = addToolTip(rect, owner: coordinator, userData: nil) }
    }

    override func keyDown(with event: NSEvent) {
        // Focus is handed away when the page is hidden; this covers the turn before that happens.
        guard coordinator?.isPageActive != false else { return }
        let plain = event.modifierFlags.intersection(.deviceIndependentFlagsMask).isEmpty
        if plain, event.charactersIgnoringModifiers == " ", coordinator?.handleSpace() == true { return }
        super.keyDown(with: event)
    }

    @objc func copy(_ sender: Any?) {
        coordinator?.copySelection()
    }

    override func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        if item.action == #selector(copy(_:)) { return coordinator?.copyText != nil }
        return super.validateUserInterfaceItem(item)
    }
}

extension ConnectionRow {
    /// The tooltip of the cell in `column`: the app's name; the target with its address; the outcome with its reason.
    fileprivate func toolTip(column: String) -> String? {
        switch column {
        case "app": app.name
        case "target": target.secondary.map { "\(target.text)（\($0)）" } ?? target.text
        case "outcome": outcome.detail ?? outcome.text
        default: nil
        }
    }
}

// MARK: - Cells

/// A table cell whose colours follow its row: on a selected row in a key window (`.emphasized`) a red outcome turns to
/// the normal selected text colour, secondary text adapts as AppKit does.
@MainActor
class ConnectionCell: NSTableCellView {
    func configure(_ row: ConnectionRow, repeated: Int?) {}
    func applyColors() {}
    var isEmphasized: Bool { backgroundStyle == .emphasized }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            guard oldValue != backgroundStyle else { return }
            for case let field as NSTextField in allSubviews { (field.cell as? NSTextFieldCell)?.backgroundStyle = backgroundStyle }
            applyColors()
        }
    }

    private var allSubviews: [NSView] {
        subviews.flatMap { ($0 as? NSStackView)?.arrangedSubviews ?? [$0] }
    }

    static let font = NSFont.systemFont(ofSize: 13)
    static let digitsFont = NSFont.monospacedDigitSystemFont(ofSize: 13, weight: .regular)
    static let captionFont = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize - 1)

    static func label(font: NSFont = ConnectionCell.font, truncation: NSLineBreakMode = .byTruncatingTail) -> NSTextField {
        let field = NSTextField(labelWithString: "")
        field.font = font
        field.lineBreakMode = truncation
        field.maximumNumberOfLines = 1
        field.usesSingleLineMode = true
        field.translatesAutoresizingMaskIntoConstraints = false
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    static func stack(_ views: [NSView], spacing: CGFloat) -> NSStackView {
        let stack = NSStackView(views: views)
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.spacing = spacing
        stack.translatesAutoresizingMaskIntoConstraints = false
        return stack
    }

    /// Pins `content` to the cell: leading edge, trailing edge at most, centred vertically.
    func place(_ content: NSView, fillWidth: Bool = false) {
        addSubview(content)
        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: leadingAnchor),
            content.centerYAnchor.constraint(equalTo: centerYAnchor),
            fillWidth ? content.trailingAnchor.constraint(equalTo: trailingAnchor)
                      : content.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor),
        ])
    }

    static func set(_ field: NSTextField, _ text: String) {
        if field.stringValue != text { field.stringValue = text }
    }
}

private final class TimeCell: ConnectionCell {
    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = .autoupdatingCurrent
        formatter.setLocalizedDateFormatFromTemplate("jms")
        return formatter
    }()
    /// What the longest time of day takes, with a label's own 2 pt on each side.
    static let width: CGFloat = {
        let start = Calendar.current.startOfDay(for: Date())
        let times = [10, 22].map { formatter.string(from: start.addingTimeInterval($0 * 3600 + 8 * 60 + 8)) }
        return times.map { ($0 as NSString).size(withAttributes: [.font: ConnectionCell.digitsFont]).width.rounded(.up) + 4 }.max() ?? 0
    }()
    private let field = ConnectionCell.label(font: ConnectionCell.digitsFont)
    private var shown: Date?

    override init(frame: NSRect) {
        super.init(frame: frame)
        textField = field
        place(field, fillWidth: true)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func configure(_ row: ConnectionRow, repeated: Int?) {
        guard shown != row.timestamp else { return }
        shown = row.timestamp
        field.stringValue = Self.formatter.string(from: row.timestamp)
    }
}

private final class AppCell: ConnectionCell {
    private let icon = NSImageView()
    private let name = ConnectionCell.label()
    private var kind: AppIdentity.Kind?

    override init(frame: NSRect) {
        super.init(frame: frame)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([icon.widthAnchor.constraint(equalToConstant: 16), icon.heightAnchor.constraint(equalToConstant: 16)])
        icon.setAccessibilityElement(false)
        imageView = icon
        textField = name
        place(Self.stack([icon, name], spacing: 8), fillWidth: true)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func configure(_ row: ConnectionRow, repeated: Int?) {
        let app = row.app
        if kind != app.kind {
            kind = app.kind
            if case .unknown = app.kind {
                // No app to show an icon of: a plain symbol, not a generic app icon that looks like a real one.
                icon.image = NSImage(systemSymbolName: "questionmark.app", accessibilityDescription: nil)
            } else {
                icon.image = AppIcons.icon(for: app.kind)
            }
            applyColors()
        }
        Self.set(name, app.name)
    }

    override func applyColors() {
        if case .unknown? = kind { icon.contentTintColor = isEmphasized ? .alternateSelectedControlTextColor : .secondaryLabelColor } else { icon.contentTintColor = nil }
    }
}

private final class TargetCell: ConnectionCell {
    private let target = ConnectionCell.label(truncation: .byTruncatingMiddle)
    // TCP is the common case and stays unmarked, so a UDP flow stands out quietly.
    private let udp = ConnectionCell.label(font: ConnectionCell.captionFont)
    private var isHostname = true

    override init(frame: NSRect) {
        super.init(frame: frame)
        udp.stringValue = "UDP"
        udp.textColor = .secondaryLabelColor
        udp.setContentCompressionResistancePriority(.required, for: .horizontal)
        udp.setContentHuggingPriority(.required, for: .horizontal)
        textField = target
        udp.isHidden = true
        place(Self.stack([target, udp], spacing: 4), fillWidth: true)
        applyColors()
    }

    required init?(coder: NSCoder) { fatalError() }

    override func configure(_ row: ConnectionRow, repeated: Int?) {
        // An IP-only flow whose host the core sniffed shows the host; the address is in the tooltip.
        let info = row.target
        Self.set(target, info.text)
        if isHostname != info.isHostname {
            isHostname = info.isHostname
            applyColors()
        }
        udp.isHidden = !row.isUDP
    }

    override func applyColors() {
        target.textColor = isHostname ? .labelColor : .secondaryLabelColor
    }
}

private final class OutcomeCell: ConnectionCell {
    private let text = ConnectionCell.label()
    private let count = ConnectionCell.label(font: .monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize - 1, weight: .regular))
    private var emphasis = FlowOutcome.Emphasis.normal

    override init(frame: NSRect) {
        super.init(frame: frame)
        count.setContentCompressionResistancePriority(.required, for: .horizontal)
        count.setContentHuggingPriority(.required, for: .horizontal)
        // Starts hidden: a first row without a count must not leave an empty view and its spacing.
        count.isHidden = true
        textField = text
        // The ×N count sits 5 pt after the word.
        place(Self.stack([text, count], spacing: 4), fillWidth: true)
        applyColors()
    }

    required init?(coder: NSCoder) { fatalError() }

    override func configure(_ row: ConnectionRow, repeated: Int?) {
        let outcome = row.outcome
        Self.set(text, outcome.text)
        if let repeated {
            Self.set(count, "×\(repeated)")
            count.setAccessibilityLabel(String(localized: "共 \(repeated) 次相同失败"))
            count.isHidden = false
        } else {
            count.isHidden = true
        }
        if emphasis != outcome.emphasis {
            emphasis = outcome.emphasis
            applyColors()
        }
    }

    override func applyColors() {
        // A failure is the same grey word as a block (owner, 2026-10-09: no red in the main UI).
        text.textColor = emphasis == .normal ? .labelColor : .secondaryLabelColor
        count.textColor = isEmphasized ? .alternateSelectedControlTextColor : .labelColor
    }
}

private final class NumberCell: ConnectionCell {
    private let field = ConnectionCell.label(font: ConnectionCell.digitsFont)
    private let isDuration: Bool
    private var isActive = false

    init(isDuration: Bool) {
        self.isDuration = isDuration
        super.init(frame: .zero)
        field.alignment = .right
        field.textColor = .secondaryLabelColor
        textField = field
        place(field, fillWidth: true)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func configure(_ row: ConnectionRow, repeated: Int?) {
        Self.set(field, (isDuration ? row.durationText : row.trafficText) ?? "—")
        // Live connections are the ones still counting.
        let active = isDuration && row.isActive
        if isActive != active {
            isActive = active
            applyColors()
        }
    }

    override func applyColors() {
        field.textColor = isActive ? .labelColor : .secondaryLabelColor
    }
}
