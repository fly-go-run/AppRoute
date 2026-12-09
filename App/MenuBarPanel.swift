import AppKit
import SwiftUI

/// The menu bar mark (`MenuBarGlyph`). Bright = running, dimmed = stopped; the badge dot is drawn into the image when the owner is needed.
struct MenuBarLabel: View {
    @ObservedObject var controller: ProxyController
    @ObservedObject var problems: ProblemCenter
    @ObservedObject private var linkInbox = LinkInbox.shared
    @ObservedObject private var configurationInbox = ConfigurationImportInbox.shared
    @Environment(\.openWindow) private var openWindow
    /// The status item is rendered outside the window's view tree, so the run state (Observation) also redraws it by name.
    @State private var runTick = 0

    var body: some View {
        let _ = runTick
        let icon = MenuBarIcon(phase: controller.runPhase,
                               needsAttention: problems.problems.contains(where: \.needsAttention)
                                   || MenuBarIcon.coreNeedsAttention(phase: controller.runPhase, runtime: controller.runtimeStatus))
        Image(nsImage: MenuBarGlyph.image(active: icon.active, badge: icon.badge))
            .accessibilityLabel(icon.badge ? "AppRoute，需要处理" : "AppRoute")
            // The one view that exists from launch: a notification's button opens the window through it.
            .task { problems.openMainWindow = { openWindow(id: MainWindow.id) } }
            .onReceive(controller.runChanges) { runTick &+= 1 }
            // A link from outside (LNK1) brings the window up, also when it was closed; the window shows the sheet.
            .onChange(of: linkInbox.pending.count, initial: true) { old, new in
                guard new > 0, new >= old else { return }
                if !LaunchOptions.background { NSApp.activate() }
                openWindow(id: MainWindow.id)
            }
            // The same for a configuration file (MIG1): double-clicked while the window is closed, it opens the window for the import sheet.
            .onChange(of: configurationInbox.pending.count, initial: true) { old, new in
                guard new > 0, new >= old else { return }
                if !LaunchOptions.background { NSApp.activate() }
                openWindow(id: MainWindow.id)
            }
    }
}

/// The menu bar extra's panel (`.window` style, system material): the 开关, the groups the owner chose, and the way into the app.
struct MenuBarPanel: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @EnvironmentObject private var settings: MenuBarSettings
    @EnvironmentObject private var problems: ProblemCenter
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    /// One group is open at a time; `--show menubar --select <group>` opens one for design review.
    @State private var expanded: String? = LaunchOptions.show == "menubar" ? LaunchOptions.select : nil
    @State private var isVisible = false
    /// Why the last mode change was not applied (the control is back on the mode in force).
    @State private var modeError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            if controller.isRoutingOn { modeRow }
            problemRows
            // Only while the switch is on and the node is not up; it leads to the Tailscale tab (登录 is there).
            if let line = TailscaleText.menuBarLine(enabled: controller.tailscaleEnabled, status: controller.tailscale,
                                                    coreRunning: controller.isCoreServing) {
                MenuBarItem(TailscaleText.menuBarItem(line)) {
                    SettingsNavigation.shared.tab = .tailscale
                    showSettings()
                }
            }
            // First use: the switch above is disabled until there is a node.
            if controller.isExtensionReady, controller.needsNodes, !controller.isRoutingOn {
                MenuBarItem("添加节点…") { showAddNodes() }
            }
            if showsSurface { surfaceGroup }
            CalmDivider(inset: Self.inset)
                .padding(.vertical, 8)
            footer
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(width: 336)
        .background(WindowVisibility {
            isVisible = $0
            controller.setSurface("menubar", visible: $0)
            // The reason belongs to the last change; a panel opened later starts clean.
            if !$0 {
                modeError = nil
            }
        })
        // The controller is only asked while the panel is open and routing is on, like the 节点 page.
        .task(id: PollKey(active: pollsControllerWhenVisible && isVisible)) {
            guard pollsControllerWhenVisible, isVisible else { return }
            await nodes.poll(api: controller.controllerAPI)
        }
    }

    /// The surface's inset from the panel's padding; the mode control, divider and footer share it.
    private static let inset: CGFloat = 2

    private struct PollKey: Hashable { var active: Bool }

    private var pollsControllerWhenVisible: Bool { controller.isRoutingOn && controller.isConnected }

    /// The running core's groups once its controller answered; otherwise (AppRoute off, or still starting) the ones it listed last
    /// time, so a node can be chosen before switching on (UX10).
    private var groupSource: MenuBarGroupSource {
        .of(routingOn: controller.isRoutingOn, connected: controller.isCoreServing, hasLoaded: nodes.hasLoaded, loadFailed: nodes.loadError != nil)
    }

    private var availableGroups: [GroupSnapshot] { groupSource == .live ? nodes.groups : nodes.remembered }

    private var listedGroups: [GroupSnapshot] { settings.shown(in: availableGroups) }

    private var selectGroup: GroupSnapshot? { availableGroups.first { $0.name == CoreDefaults.selectGroup } }

    private var exit: MenuBarExit? {
        MenuBarExit.resolve(mode: controller.outboundMode, isOn: controller.isRoutingOn, isLive: groupSource == .live, selectGroup: selectGroup)
    }

    private var showsSurface: Bool { exit != nil || !listedGroups.isEmpty }

    // MARK: Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                // The switch beside it says on or off; a status dot would say it a second time.
                Text("AppRoute")
                    .font(.system(size: 14, weight: .semibold))
                Spacer()
                // The switch exists once the extension is usable; before that the problem row says what is needed.
                if controller.isExtensionReady {
                    Toggle("AppRoute 开关", isOn: Binding(get: { controller.isRoutingOn }, set: { controller.setSwitch($0) }))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .disabled(!RoutingSwitch.isEnabled(needsNodes: controller.needsNodes, isOn: controller.isRoutingOn))
                }
            }
            // The line keeps its height from the moment the core serves, so the panel does not jump when the first sample lands.
            if pollsControllerWhenVisible {
                MenuBarLiveRatesView(api: controller.controllerAPI, isActive: isVisible)
            }
            // Only when something other than a plain running state needs saying, as in the sidebar; 已停止 is said once, by the exit row.
            if controller.isExtensionReady, controller.statusLines.title != RoutingStatus.runningTitle, !(exit != nil && controller.statusLines.title == RoutingStatus.stoppedTitle) {
                Text(controller.statusLines.title).font(.caption).foregroundStyle(.secondary)
                    .help(controller.statusLines.help ?? "")
                if let note = controller.statusLines.note {
                    Text(note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if controller.canRetryCore {
                    Button("重试") { Task { await controller.retryCore() } }
                        .controlSize(.small)
                        .padding(.top, 2)
                }
            }
        }
        .padding(.horizontal, Self.inset + 4)
        .padding(.bottom, 8)
    }

    // MARK: Mode

    /// The outbound mode, only while routing is on (when it is off the panel keeps just the switch and the window rows).
    private var modeRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            CalmSegmentedPill(
                items: OutboundMode.allCases.map { .init(value: $0, label: $0.title) },
                selection: Binding(get: { controller.outboundMode }, set: { setMode($0) }),
                fillsWidth: true
            )
            .disabled(!controller.canEditPolicies)
            .help(OutboundMode.controlHelp)
            .accessibilityLabel("出站模式")
            if let modeError {
                Text(modeError).font(.caption).foregroundStyle(.secondary).lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true).help(modeError)
            }
        }
        .padding(.horizontal, Self.inset)
        .padding(.bottom, 10)
    }

    private func setMode(_ mode: OutboundMode) {
        modeError = nil
        Task { modeError = await controller.setOutboundMode(mode) }
    }

    /// 添加节点…: the main window on 全部节点 with the add sheet.
    private func showAddNodes() {
        AddNodesLauncher.shared.isRequested = true
        showWindow(MainWindow.id)
    }

    private func showWindow(_ id: String) {
        NSApp.activate()
        openWindow(id: id)
    }

    private func showSettings() {
        NSApp.activate()
        openSettings()
    }

    // MARK: Problem

    /// The problems the owner can act on, one row each: the fact and its action. Past `maxProblemRows` the rest sit in one menu,
    /// each entry performing its action.
    @ViewBuilder private var problemRows: some View {
        let list = problems.problems
        ForEach(list.prefix(Self.maxProblemRows)) { problemRow($0) }
        if list.count > Self.maxProblemRows {
            Menu {
                ForEach(list.dropFirst(Self.maxProblemRows)) { problem in
                    Button(problem.text) { problems.perform(problem.action ?? .openWindow) { showWindow(MainWindow.id) } }
                }
            } label: {
                Text("另有 \(list.count - Self.maxProblemRows) 个问题")
            }
            .menuStyle(.borderlessButton)
            // The borderless menu already insets its label by about 4 pt; the rest brings it to the rows' column.
            .padding(.leading, 2)
            .padding(.vertical, 4)
        }
    }

    private static let maxProblemRows = 3

    private func problemRow(_ problem: Problem) -> some View {
        HStack(spacing: 8) {
            Text(problem.text)
                .lineLimit(2)
                .help(problem.help ?? "")
            Spacer(minLength: 8)
            actionButton(problem).controlSize(.small)
        }
        // The header's text column, so the facts line up with the title and the footer's items above and below.
        .padding(.horizontal, Self.inset + 4)
        .padding(.vertical, 4)
    }

    private func actionButton(_ problem: Problem) -> some View {
        let action = problem.action ?? .openWindow
        return Button(action.title) { problems.perform(action) { showWindow(MainWindow.id) } }
    }

    // MARK: Exit and groups

    /// The 节点选择 group the exit row stands for: the exit is the node it uses, so the two are one row, which opens that group's
    /// nodes. Not in 直连 mode (the exit is then not its node) and not when the owner hid the group from the panel.
    private var mergedExitGroup: GroupSnapshot? {
        guard exit != nil, !(controller.isRoutingOn && controller.outboundMode == .direct) else { return nil }
        return listedGroups.first { $0.name == CoreDefaults.selectGroup && $0.kind.isManual }
    }

    /// One surface: the current exit (which is 节点选择 when that is listed), then the other groups the owner chose.
    @ViewBuilder private var surfaceGroup: some View {
        let merged = mergedExitGroup
        let rest = listedGroups.filter { $0.name != merged?.name }
        VStack(alignment: .leading, spacing: 0) {
            if let exit {
                if let merged {
                    groupRow(merged, exit: exit)
                } else {
                    exitRow(exit)
                }
            }
            ForEach(Array(rest.enumerated()), id: \.element.id) { index, group in
                if exit != nil || index > 0 {
                    CalmDivider(inset: 10)
                        .padding(.vertical, 2)
                }
                groupRow(group, exit: nil)
            }
        }
        .padding(5)
        .surface()
        .padding(.horizontal, Self.inset)
        // Without the mode control the header sits right above.
        .padding(.top, controller.isRoutingOn ? 0 : 4)
        if let error = nodes.actionError {
            Text(error).font(.caption).foregroundStyle(.secondary).padding(.horizontal, 6).padding(.top, 4)
        }
    }

    private func groupRow(_ group: GroupSnapshot, exit: MenuBarExit?) -> some View {
        MenuBarGroupRow(group: group, groups: availableGroups, isLive: groupSource == .live, isExpanded: expanded == group.name,
                        exit: exit.map { exit in AnyView(exitContent(exit)) }, exitLabel: exit.map(exitAccessibilityLabel)) {
            withAnimation(.snappy(duration: 0.2)) { expanded = expanded == group.name ? nil : group.name }
        }
    }

    /// Where traffic leaves now: the node 节点选择 uses and its delay, `已停止` while AppRoute is off. Not a button.
    private func exitRow(_ exit: MenuBarExit) -> some View {
        exitContent(exit)
            .padding(.horizontal, 8)
            .frame(minHeight: 30)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(exitAccessibilityLabel(exit))
    }

    /// The exit's flag and name, and trailing its delay or `已停止`.
    private func exitContent(_ exit: MenuBarExit) -> some View {
        HStack(spacing: 8) {
            switch exit {
            case .direct:
                Image(systemName: "globe").foregroundStyle(.secondary)
                Text("直连").fontWeight(.medium)
            case .node(let name):
                // The same flag as the node tiles and the overview; a name that carries one is shown as it is.
                if let flag = NodeFlag.emoji(for: name) { Text(flag) }
                Text(name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            if !controller.isRoutingOn {
                Text(RoutingStatus.stoppedTitle).foregroundStyle(.secondary)
            } else if case .node = exit, groupSource == .live, let group = selectGroup {
                DelayText(state: group.currentDelay).font(.callout)
            }
        }
    }

    private func exitAccessibilityLabel(_ exit: MenuBarExit) -> String {
        var parts = ["当前出口"]
        switch exit {
        case .direct: parts.append("直连")
        case .node(let name): parts.append(name)
        }
        if !controller.isRoutingOn {
            parts.append(RoutingStatus.stoppedTitle)
        } else if case .node = exit, groupSource == .live, let text = selectGroup?.currentDelay.text {
            parts.append(text)
        }
        return parts.joined(separator: "，")
    }

    // MARK: Footer

    private var footer: some View {
        VStack(alignment: .leading, spacing: 0) {
            MenuBarItem("打开 AppRoute") { showWindow(MainWindow.id) }
            MenuBarItem("设置…", shortcut: "⌘,") { showSettings() }
            // Quitting the app leaves the extension running; the switch is what stops it.
            MenuBarItem("退出 AppRoute", shortcut: "⌘Q") { NSApp.terminate(nil) }
                .keyboardShortcut("q")
        }
        .padding(.horizontal, Self.inset)
    }
}

/// Isolated subview owning the 1 s rate poll so ticking rates do not redraw the panel's group rows or expanded node tiles.
private struct MenuBarLiveRatesView: View {
    let api: any ControllerAPI
    let isActive: Bool

    @State private var liveRates: (down: Double, up: Double)?

    var body: some View {
        HStack(spacing: 12) {
            Text("↓ \(RateText.format(liveRates?.down ?? 0))")
            Text("↑ \(RateText.format(liveRates?.up ?? 0))")
        }
        .font(.system(size: 11.5))
        .foregroundStyle(.secondary)
        .monospacedDigit()
        .opacity(liveRates == nil ? 0 : 1)
        .accessibilityElement(children: .combine)
        .accessibilityHidden(liveRates == nil)
        .task(id: isActive) {
            guard isActive else { liveRates = nil; return }
            await sampleRates()
        }
    }

    /// The core's rates while the panel is open, through the same tracker as 概览 (baseline, closed connections, a pause).
    private func sampleRates() async {
        var tracker = TrafficTracker()
        while !Task.isCancelled {
            if let summary = try? await api.trafficSummary() {
                let totals = TrafficTracker.Totals(upload: summary.uploadTotal, download: summary.downloadTotal)
                let output = tracker.ingest(connections: [], totals: totals, at: Date())
                if !output.isWarming { liveRates = (output.down, output.up) }
            } else {
                tracker.restart()
            }
            try? await Task.sleep(for: .seconds(1))
        }
    }
}

/// One group: `组名   当前节点  ›`; a selector opens in place into its members. An automatic group (url-test, fallback) chooses
/// by itself, so it shows the node it uses and does not open. While AppRoute is off the choice is the next start's (UX10).
private struct MenuBarGroupRow: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    let group: GroupSnapshot
    /// Every group the panel knows, to say what a group member resolves to.
    let groups: [GroupSnapshot]
    let isLive: Bool
    let isExpanded: Bool
    /// The exit row's content when this row is also the exit: it replaces the group's name and node.
    var exit: AnyView?
    var exitLabel: String?
    let toggle: () -> Void

    private static let tilesMaxHeight: CGFloat = 232
    @State private var tilesHeight: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if group.kind.isManual {
                Button(action: toggle) { summary }
                    .buttonStyle(MenuSurfaceRowStyle())
                    .accessibilityLabel(exitLabel ?? group.name)
                    .accessibilityValue(isExpanded ? "已展开" : "已折叠")
            } else {
                summary
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .accessibilityElement(children: .combine)
            }
            if isExpanded && group.kind.isManual { tiles }
        }
    }

    /// The members as the node page's tiles in their compact size, two to a row: the specials first, then the nodes split by region
    /// as on the page (NF1); past `tilesMaxHeight` they scroll, so a group with many nodes never pushes the footer off the screen.
    /// Read-only (an automatic group) is not offered here: it does not open. Two to a row while the names fit a 140 pt tile, else one.
    private var columnCount: Int { MenuBarTileLayout.columns(forNames: group.rows.filter { !$0.isGroup && ProxyTypeLabel.builtinName($0.name) == nil }.map(\.displayName)) }

    private var tiles: some View {
        let protocols = NodeProtocolIndex(manual: controller.nodeList, subscriptions: controller.subscriptionSections)
        let context = NodeTileContext(group: group.name, isChoosable: true, isLive: isLive, isCompact: true)
        let actions = NodeTileActions(choose: use, open: { _ in }, offersChain: { _ in false }, chain: { _ in })
        let all = group.rows.map { NodeTile.make($0, groups: groups, protocols: protocols, showsDelay: isLive) }.map { tile -> NodeTile in
            // Another group's choice of 节点选择 reads as what it does.
            var tile = tile
            if tile.id == CoreDefaults.selectGroup, group.name != CoreDefaults.selectGroup { tile.title = ServiceRouting.followLabel }
            return tile
        }
        let two = Array(repeating: GridItem(.flexible(), spacing: 6), count: 2)
        let nodeColumns = Array(repeating: GridItem(.flexible(), spacing: 6), count: columnCount)
        let sections = NodeTileSections.make(all: all, shown: all, bySource: false)
        return ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(sections) { section in
                    if let title = section.title {
                        Text(title).font(.caption).foregroundStyle(.secondary).padding(.horizontal, 2).padding(.top, 8).padding(.bottom, 4)
                    }
                    // The specials are two across whatever the nodes' names need; the nodes follow in their own grid.
                    let specials = section.tiles.filter { !$0.isNode }
                    let nodes = section.tiles.filter(\.isNode)
                    if !specials.isEmpty {
                        LazyVGrid(columns: two, spacing: 6) {
                            ForEach(specials) { NodeTileView(tile: $0, context: context, actions: actions).equatable() }
                        }
                    }
                    if !nodes.isEmpty {
                        LazyVGrid(columns: nodeColumns, spacing: 6) {
                            ForEach(nodes) { NodeTileView(tile: $0, context: context, actions: actions).equatable() }
                        }
                        .padding(.top, specials.isEmpty ? 0 : 6)
                    }
                }
            }
            .padding(.top, 4)
            .padding(.bottom, 6)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { tilesHeight = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: min(tilesHeight, Self.tilesMaxHeight))
        // Past the cap the last row fades out instead of being cut against the next row's divider: it reads as "scroll for more".
        .mask {
            if tilesHeight > Self.tilesMaxHeight {
                VStack(spacing: 0) {
                    Color.black
                    LinearGradient(colors: [.black, .clear], startPoint: .top, endPoint: .bottom).frame(height: 18)
                }
            } else {
                Color.black
            }
        }
    }

    private func use(_ name: String) {
        chooseMember(name, in: group.name, isLive: isLive, nodes: nodes, controller: controller)
    }

    private var summary: some View {
        HStack(spacing: 8) {
            if let exit {
                exit.help(group.name)
            } else {
                Text(group.name).lineLimit(1)
                Spacer(minLength: 8)
                // The node that carries traffic, cut in the middle so its end stays readable; the chain is in the tooltip.
                if !group.currentIsUnknown, let text = group.listText {
                    Text(text).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(group.currentText)
                    if isLive, let failure = group.listFailure { DelayText(state: failure).font(.callout) }
                }
            }
            // An automatic group does not open, but keeps the chevron's width so the values line up.
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
                .rotationEffect(.degrees(isExpanded ? 90 : 0))
                .opacity(group.kind.isManual ? 1 : 0)
                .accessibilityHidden(true)
        }
        .contentShape(Rectangle())
    }
}

/// A plain menu-like row: text on the left, an optional shortcut hint on the right, a quiet fill on hover.
private struct MenuBarItem: View {
    let title: String
    var shortcut: String?
    let action: () -> Void

    init(_ title: String, shortcut: String? = nil, action: @escaping () -> Void) {
        self.title = title
        self.shortcut = shortcut
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            HStack {
                Text(title)
                Spacer()
                if let shortcut { Text(shortcut).menuSecondary() }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(MenuRowStyle())
    }
}

/// Menu-like row: on hover or press it takes the accent selection fill with a white label, as a menu item does.
private struct MenuRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration)
    }

    private struct Row: View {
        let configuration: ButtonStyleConfiguration
        @State private var hovering = false

        var body: some View {
            let highlighted = hovering || configuration.isPressed
            configuration.label
                .environment(\.menuRowHighlighted, highlighted)
                .foregroundStyle(highlighted ? Color.white : Color.primary)
                .padding(.horizontal, 6)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.accentColor).opacity(highlighted ? 1 : 0))
                .onHover { hovering = $0 }
        }
    }
}

/// Rows on the panel's surface: a quiet grey fill on hover (the accent fill is the footer items').
private struct MenuSurfaceRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration)
    }

    private struct Row: View {
        let configuration: ButtonStyleConfiguration
        @State private var hovering = false

        var body: some View {
            configuration.label
                .padding(.horizontal, 8)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.primary.opacity(0.06)).opacity(hovering || configuration.isPressed ? 1 : 0))
                .onHover { hovering = $0 }
        }
    }
}

extension EnvironmentValues {
    /// True inside a row that is under the pointer, pressed or focused: its secondary text switches to the selected style.
    @Entry var menuRowHighlighted = false
}

private extension View {
    /// Secondary label colour that stays readable on the accent selection fill.
    func menuSecondary() -> some View { modifier(MenuSecondary()) }
}

private struct MenuSecondary: ViewModifier {
    @Environment(\.menuRowHighlighted) private var highlighted

    func body(content: Content) -> some View {
        content.foregroundStyle(highlighted ? AnyShapeStyle(Color.white.opacity(0.75)) : AnyShapeStyle(.secondary))
    }
}

/// Design review only (`--show menubar`): a MenuBarExtra panel cannot be opened from code, so the same view is shown
/// in an ordinary window that can be captured by window id.
@MainActor
func openMenuBarPanelForReview(controller: ProxyController, nodes: NodeStore, settings: MenuBarSettings, problems: ProblemCenter) async {
    guard LaunchOptions.show == "menubar" else { return }
    try? await Task.sleep(for: .milliseconds(800))
    let panel = MenuBarPanel()
        .background(Color(nsColor: .windowBackgroundColor))
        .environmentObject(controller)
        .environmentObject(nodes)
        .environmentObject(settings)
        .environmentObject(problems)
    let window = NSWindow(contentViewController: NSHostingController(rootView: panel))
    window.title = "MenuBarPanel"
    window.styleMask = [.titled, .closable]
    window.isReleasedWhenClosed = false
    window.makeKeyAndOrderFront(nil)
    reviewWindow = window
}

@MainActor private var reviewWindow: NSWindow?
