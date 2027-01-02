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
            .accessibilityLabel(icon.badge ? "Rabbo，需要处理" : "Rabbo")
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

/// The menu bar extra's panel (`.window` style, system material), MB2: the 开关, problems, the mode, the exit and the groups the
/// owner chose, rate and today's traffic, and three menu items. A group opens its node page inside the panel.
struct MenuBarPanel: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @EnvironmentObject private var settings: MenuBarSettings
    @EnvironmentObject private var problems: ProblemCenter
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    @State private var isVisible = false
    /// Why the last mode change was not applied (the control is back on the mode in force).
    @State private var modeError: String?
    /// The group whose node page is open; nil on the home page.
    @State private var nodePage: String?
    /// The node page's search; here, so Esc can clear it before it leaves the page (`MenuBarKey`).
    @State private var pageSearch = ""

    var body: some View {
        let page = pageGroup
        // The home page stays laid out under the node page, which is drawn over it at its size: the panel keeps its height when
        // the page changes, and a short (stopped) home page grows to the node page's minimum.
        home
            .padding(EdgeInsets(top: 12, leading: Self.margin, bottom: 8, trailing: Self.margin))
            .frame(minHeight: page == nil ? nil : MenuBarNodePage.minimumHeight, alignment: .top)
            .opacity(page == nil ? 1 : 0)
            .disabled(page != nil)
            .allowsHitTesting(page == nil)
            .accessibilityHidden(page != nil)
            .overlay(alignment: .top) {
                if let page {
                    MenuBarNodePageView(group: page, groups: availableGroups, isLive: groupSource == .live, search: $pageSearch,
                                        back: { nodePage = nil }, open: openNodePage, opens: opensNodePage)
                        // Another group's page (a member group's 打开策略组) starts afresh: its own focus and scroll position.
                        .id(page.name)
                        .padding(Self.margin)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                }
            }
            .animation(.easeOut(duration: 0.15), value: page?.name)
            .frame(width: 336)
            .background(PanelKeyMonitor(handle: handleKey))
            .background(WindowVisibility {
                isVisible = $0
                controller.setSurface("menubar", visible: $0)
                // The reason belongs to the last change, and a panel opened again starts on its home page.
                if !$0 {
                    nodePage = nil
                    modeError = nil
                }
            })
            // The controller is only asked while the panel is open and routing is on, like the 节点 page; also on the node page.
            .task(id: PollKey(active: pollsControllerWhenVisible && isVisible)) {
                guard pollsControllerWhenVisible, isVisible else { return }
                // 直连 shows no node, so there is no delay to keep up to date.
                await nodes.poll(api: controller.controllerAPI, showsExitDelay: { controller.outboundMode != .direct })
            }
            .onChange(of: nodePage) { pageSearch = "" }
            // A group that is gone closes its page, so the page does not open by itself when the group comes back.
            .onChange(of: availableGroups.map(\.name)) { _, names in
                if let nodePage, !names.contains(nodePage) { self.nodePage = nil }
            }
            .task {
                // Design review (`--show menubar --select <group>`): the node page, opened as a click on the group would.
                guard LaunchOptions.isFixture, LaunchOptions.show == "menubar", let name = LaunchOptions.select else { return }
                try? await Task.sleep(for: .milliseconds(600))
                guard !Task.isCancelled else { return }
                nodePage = name
                try? await Task.sleep(for: .milliseconds(100))
                if let search = LaunchOptions.menuBarSearch { pageSearch = search }
            }
    }

    private static let margin: CGFloat = 12

    private struct PollKey: Hashable { var active: Bool }

    private var pollsControllerWhenVisible: Bool { controller.isRoutingOn && controller.isConnected }

    /// The running core's groups once its controller answered; otherwise (Rabbo off, or still starting) the ones it listed last
    /// time, so a node can be chosen before switching on (UX10).
    private var groupSource: MenuBarGroupSource {
        .of(routingOn: controller.isRoutingOn, connected: controller.isCoreServing, hasLoaded: nodes.hasLoaded, loadFailed: nodes.loadError != nil)
    }

    private var availableGroups: [GroupSnapshot] { groupSource == .live ? nodes.groups : nodes.remembered }

    private var listedGroups: [GroupSnapshot] { settings.shown(in: availableGroups) }

    private var selectGroup: GroupSnapshot? { availableGroups.first { $0.name == CoreDefaults.selectGroup } }

    /// The open node page's group, while the core (or the memory of it) still has it as a select group.
    private var pageGroup: GroupSnapshot? {
        guard let nodePage else { return nil }
        return availableGroups.first { $0.name == nodePage && $0.kind.isManual }
    }

    private var card: MenuBarCard.Layout {
        let exit = MenuBarExit.resolve(mode: controller.outboundMode, isOn: controller.isRoutingOn, isLive: groupSource == .live,
                                       selectGroup: selectGroup)
        return MenuBarCard.layout(exit: exit, mode: controller.outboundMode, isOn: controller.isRoutingOn, listed: listedGroups,
                                  selectGroup: selectGroup)
    }

    private func opensNodePage(_ name: String) -> Bool {
        availableGroups.contains { $0.name == name && $0.kind.isManual }
    }

    private func openNodePage(_ name: String) {
        guard opensNodePage(name) else { return }
        nodePage = name
    }

    // MARK: Home

    private var home: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            problemRows
            modeRow
            cardView
            figures
            footer
        }
    }

    // MARK: Header

    /// The status word beside the switch, only while Rabbo is not simply running (已停止, 正在启动…, 内核未运行…).
    private var statusWord: String? {
        guard controller.isExtensionReady, controller.statusLines.title != RoutingStatus.runningTitle else { return nil }
        return controller.statusLines.title
    }

    @ViewBuilder private var header: some View {
        HStack(spacing: 8) {
            Text("Rabbo").font(.headline)
                .accessibilityHidden(controller.isExtensionReady)
            Spacer(minLength: 8)
            if let statusWord {
                Text(statusWord).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1)
                    .help(controller.statusLines.help?.inAppLanguage ?? "")
            }
            // The switch exists once the extension is usable; before that the problem row says what is needed.
            if controller.isExtensionReady {
                Toggle("Rabbo", isOn: Binding(get: { controller.isRoutingOn }, set: { controller.setSwitch($0) }))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.regular)
                    .disabled(!RoutingSwitch.isEnabled(needsNodes: controller.needsNodes, isOn: controller.isRoutingOn))
            }
        }
        .frame(minHeight: 26)
        .padding(.leading, 6)
        .padding(.trailing, 4)
        // The core is preparing or down: what that means for the other apps, and 重试 where a failure can be retried.
        if statusWord != nil, controller.statusLines.note != nil || controller.canRetryCore {
            HStack(spacing: 8) {
                if let note = controller.statusLines.note {
                    Text(note).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                if controller.canRetryCore {
                    Button("重试") { Task { await controller.retryCore() } }
                        .controlSize(.small)
                }
            }
            .frame(minHeight: 24)
            .padding(.leading, 6)
            .padding(.trailing, 4)
        }
    }

    // MARK: Problems

    /// The problems the owner can act on, one row each: the fact and its action. Past `maxProblemRows` the rest sit in one menu,
    /// each entry performing its action. Then the Tailscale line and, on first use, 粘贴链接….
    @ViewBuilder private var problemRows: some View {
        let list = problems.problems
        ForEach(list.prefix(Self.maxProblemRows)) { problemRow($0) }
        if list.count > Self.maxProblemRows {
            Menu {
                ForEach(list.dropFirst(Self.maxProblemRows)) { problem in
                    Button(problem.text.inAppLanguage) { problems.perform(problem.action ?? .openWindow) { showWindow(MainWindow.id) } }
                }
            } label: {
                Text("另有 \(list.count - Self.maxProblemRows) 个问题")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            // The borderless menu already insets its label by about 4 pt; the rest brings it to the title's column.
            .padding(.leading, 2)
            .frame(minHeight: 30)
        }
        // Only while the switch is on and the node is not up; it leads to the Tailscale tab (登录 is there).
        if let line = TailscaleText.menuBarLine(enabled: controller.tailscaleEnabled, status: controller.tailscale,
                                                coreRunning: controller.isCoreServing) {
            MenuBarItem(TailscaleText.menuBarItem(line)) {
                SettingsNavigation.shared.tab = .tailscale
                showSettings()
            }
            .padding(.top, 4)
        }
        // First use: the switch above is disabled until there is a node.
        if controller.isExtensionReady, controller.needsNodes, !controller.isRoutingOn {
            MenuBarItem(String(localized: "粘贴链接…")) { showAddNodes() }
                .padding(.top, 4)
        }
    }

    private static let maxProblemRows = 3

    private func problemRow(_ problem: Problem) -> some View {
        HStack(spacing: 8) {
            Text(problem.text.inAppLanguage)
                .lineLimit(2)
                .help(problem.help?.inAppLanguage ?? "")
            Spacer(minLength: 8)
            actionButton(problem).controlSize(.small)
        }
        .frame(minHeight: 30)
        .padding(.leading, 6)
        .padding(.trailing, 4)
        .padding(.top, 4)
    }

    private func actionButton(_ problem: Problem) -> some View {
        let action = problem.action ?? .openWindow
        return Button(action.title) { problems.perform(action) { showWindow(MainWindow.id) } }
    }

    // MARK: Mode

    private var modeRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            NeutralSegmentedControl(
                segments: OutboundMode.allCases.map { .init(value: $0, label: $0.title) },
                selection: Binding(get: { controller.outboundMode }, set: { setMode($0) }),
                accessibilityLabel: String(localized: "出站模式"),
                // The panel uses the window's sizes (13 / 12 / 11 pt), no half sizes.
                fontSize: 12
            )
            .disabled(!controller.canSwitchMode)
            .help(OutboundMode.controlHelp)
            if let modeError {
                Text(modeError.inAppLanguage).font(.caption).foregroundStyle(.secondary).lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true).help(modeError.inAppLanguage)
                    .padding(.horizontal, 6)
            }
        }
        .padding(.top, 8)
    }

    private func setMode(_ mode: OutboundMode) {
        modeError = nil
        Task { modeError = await controller.setOutboundMode(mode) }
    }

    // MARK: Exit and groups

    @ViewBuilder private var cardView: some View {
        let layout = card
        let rows = layout.rows.compactMap { name in listedGroups.first { $0.name == name } }
        if layout.exit != nil || !rows.isEmpty {
            VStack(spacing: 0) {
                if let exit = layout.exit {
                    exitBlock(exit, opens: layout.exitGroup)
                }
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, group in
                    if index > 0 || layout.exit != nil { CardDivider() }
                    groupRow(group)
                }
            }
            .padding(3)
            .background(NodeTileSelection.compactFill, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .padding(.top, 8)
        }
        if let error = nodes.actionError {
            Text(error.inAppLanguage).font(.caption).foregroundStyle(.secondary).padding(.horizontal, 6).padding(.top, 4)
        }
    }

    /// Where traffic leaves now: the node 节点选择 uses, large, with its delay while Rabbo runs. Opens 节点选择's node page.
    @ViewBuilder private func exitBlock(_ exit: MenuBarExit, opens group: String?) -> some View {
        let content = VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 3) {
                Text(ProxyTypeLabel.displayName(CoreDefaults.selectGroup))
                if group != nil {
                    Image(systemName: "chevron.right").font(.system(size: 8, weight: .bold))
                }
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(exitTitle(exit))
                    .font(.system(size: 17, weight: .semibold))
                    // Never grey, also while off: the node can still be changed, and the header's status word says it is off.
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                if let delay = exitDelay(exit) {
                    DelayText(state: delay, outdatedAt: selectGroup?.currentDelayOutdatedAt).font(.system(size: 13))
                }
            }
            .frame(minHeight: 24)
        }
        .padding(EdgeInsets(top: 7, leading: 9, bottom: 8, trailing: 9))
        .frame(maxWidth: .infinity, alignment: .leading)
        if let group {
            Button { openNodePage(group) } label: { content }
                .buttonStyle(PanelRowStyle(radius: 11))
                .help(selectGroup?.currentText ?? "")
                .accessibilityLabel(ProxyTypeLabel.displayName(CoreDefaults.selectGroup))
                .accessibilityValue(exitAccessibilityValue(exit))
                .accessibilityHint("选择节点")
        } else {
            content
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(ProxyTypeLabel.displayName(CoreDefaults.selectGroup))
                .accessibilityValue(exitAccessibilityValue(exit))
        }
    }

    private func exitTitle(_ exit: MenuBarExit) -> String {
        switch exit {
        case .direct: return String(localized: "直连")
        // The same flag as the node tiles and the overview; a name that carries one is shown as it is.
        case .node(let name): return NodeFlag.prefixed(name)
        }
    }

    private var exitCarriesTraffic: Bool { controller.isRoutingOn && groupSource == .live }

    /// The exit's delay, only while the core serves (a remembered one would be old) and only when there is one.
    private func exitDelay(_ exit: MenuBarExit) -> DelayState? {
        guard exitCarriesTraffic, case .node = exit, let delay = selectGroup?.currentDelay, delay != .unknown else { return nil }
        return delay
    }

    /// The chain (`自动选择 → 香港 Reality`), so VoiceOver also says what the large name goes through.
    private func exitAccessibilityValue(_ exit: MenuBarExit) -> String {
        var parts = [selectGroup.map(\.currentText) ?? exitTitle(exit)]
        if let text = exitDelay(exit)?.text { parts.append(text) }
        return parts.joined(separator: String(localized: "，"))
    }

    /// A group: its name, and trailing the member it uses with `超时` when that member is down. A select group opens its node page;
    /// an automatic one (chosen in Settings) is information only.
    @ViewBuilder private func groupRow(_ group: GroupSnapshot) -> some View {
        let member = MenuBarMemberText.of(group)
        let failure = groupSource == .live ? group.listFailure : nil
        let content = HStack(spacing: 6) {
            Text(ProxyTypeLabel.displayName(group.name)).lineLimit(1).layoutPriority(1)
            Spacer(minLength: 8)
            if let member {
                Text(member.isNode ? NodeFlag.prefixed(member.text) : member.text)
                    .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(member.help)
            }
            if let failure { DelayText(state: failure, outdatedAt: group.currentDelayOutdatedAt) }
            // An automatic group does not open, but keeps the chevron's width so the values line up.
            Image(systemName: "chevron.right")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.tertiary)
                .opacity(group.kind.isManual ? 1 : 0)
                .accessibilityHidden(true)
        }
        .padding(.leading, 9)
        .padding(.trailing, 8)
        .frame(minHeight: 30)
        let value = [member?.text, failure?.text].compactMap { $0 }.joined(separator: String(localized: "，"))
        if group.kind.isManual {
            Button { openNodePage(group.name) } label: { content }
                .buttonStyle(PanelRowStyle(radius: 9))
                .accessibilityLabel(ProxyTypeLabel.displayName(group.name))
                .accessibilityValue(value)
                .accessibilityHint("选择节点")
        } else {
            content
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(ProxyTypeLabel.displayName(group.name))
                .accessibilityValue(value)
        }
    }

    // MARK: Rate and today

    /// Only while Rabbo runs and its core serves: the rate the panel samples while open, and today's proxied bytes when known.
    @ViewBuilder private var figures: some View {
        if controller.isRoutingOn, controller.isConnected, controller.isCoreServing {
            HStack(spacing: 6) {
                MenuBarRatesTile(api: controller.controllerAPI, isActive: isVisible)
                if let today = controller.todayTrafficShown {
                    MenuBarFigureTile(label: String(localized: "今日代理")) {
                        let figure = MenuBarFigure.split(ByteText.format(today.proxy))
                        MenuBarFigureText(number: figure.number, unit: figure.unit, size: 15)
                    }
                    .frame(width: Self.todayTileWidth)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("今日代理")
                    .accessibilityValue(ByteText.format(today.proxy))
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 6)
        }
    }

    /// The rate tile takes the rest of the row: about 1.3 : 1, so a wide rate still fits on one line.
    private static let todayTileWidth: CGFloat = 132

    // MARK: Footer

    private var footer: some View {
        VStack(spacing: 0) {
            CardDivider(inset: 0).padding(.horizontal, 2)
            MenuBarItem(String(localized: "打开 Rabbo")) { showWindow(MainWindow.id) }
                .padding(.top, 5)
            MenuBarItem(String(localized: "设置…"), shortcut: ",", action: showSettings)
            MenuBarItem(String(localized: "退出 Rabbo"), shortcut: "Q", action: quit)
        }
        .padding(.top, 8)
    }

    // MARK: Actions

    /// 粘贴链接…: the main window on 全部节点 with the add sheet.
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

    private func quit() { NSApp.terminate(nil) }

    /// ⌘Q, ⌘, and Esc while the panel is the key window (`PanelKeyMonitor`).
    private func handleKey(_ event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        let composing = (event.window?.firstResponder as? NSTextInputClient)?.hasMarkedText() ?? false
        let action = MenuBarKey.action(characters: event.charactersIgnoringModifiers, command: flags.contains(.command),
                                       otherModifiers: !flags.isDisjoint(with: [.shift, .option, .control]),
                                       isEscape: event.keyCode == 53, onNodePage: pageGroup != nil,
                                       hasMarkedText: composing, searchHasText: !pageSearch.isEmpty)
        switch action {
        case .quit?: quit()
        case .settings?: showSettings()
        case .clearSearch?: pageSearch = ""
        case .back?: nodePage = nil
        case nil: return false
        }
        return true
    }
}

/// A hairline between the card's rows, inset to their text.
private struct CardDivider: View {
    var inset: CGFloat = 9
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        Rectangle()
            .fill(CalmTheme.divider(scheme))
            .frame(height: 0.5)
            .padding(.horizontal, inset)
            .accessibilityHidden(true)
    }
}

/// One of the two tiles under the card: a small label over one value.
private struct MenuBarFigureTile<Value: View>: View {
    let label: String
    @ViewBuilder let value: Value

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
            value
        }
        // Inset like the card's rows (3 + 9), so the text inside every surface starts on one line.
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(NodeTileSelection.compactFill, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

/// A figure: the number large, its unit small and grey beside it.
private struct MenuBarFigureText: View {
    let number: String
    let unit: String
    var prefix = ""
    let size: CGFloat

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            Text(prefix + number).font(.system(size: size, weight: .semibold))
            Text(unit).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
        }
        .monospacedDigit()
        .lineLimit(1)
        .fixedSize()
    }
}

/// Isolated subview owning the 1 s rate poll so ticking rates do not redraw the panel's group rows or the node page.
private struct MenuBarRatesTile: View {
    let api: any ControllerAPI
    let isActive: Bool

    @State private var liveRates: (down: Double, up: Double)?

    var body: some View {
        let down = MenuBarFigure.split(RateText.format(liveRates?.down ?? 0))
        let up = "↑ " + RateText.format(liveRates?.up ?? 0)
        MenuBarFigureTile(label: String(localized: "速率")) {
            // Down large and up small on one line; a wide pair takes a smaller size, then two lines, and is never cut.
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    MenuBarFigureText(number: down.number, unit: down.unit, prefix: "↓ ", size: 15)
                    upText(up)
                }
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    MenuBarFigureText(number: down.number, unit: down.unit, prefix: "↓ ", size: 13)
                    upText(up)
                }
                VStack(alignment: .leading, spacing: 0) {
                    MenuBarFigureText(number: down.number, unit: down.unit, prefix: "↓ ", size: 15)
                    upText(up)
                }
            }
            .opacity(liveRates == nil ? 0 : 1)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("速率")
        .accessibilityValue(liveRates == nil ? "" : "下行 \(RateText.format(liveRates?.down ?? 0))，上行 \(RateText.format(liveRates?.up ?? 0))")
        .task(id: isActive) {
            guard isActive else { liveRates = nil; return }
            await sampleRates()
        }
    }

    private func upText(_ text: String) -> some View {
        Text(text).font(.system(size: 11)).foregroundStyle(.secondary).monospacedDigit().lineLimit(1).fixedSize()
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

/// A full-width item that looks and behaves like a menu item: the accent fill with a white label under the pointer, the
/// shortcut right-aligned in grey.
struct MenuBarItem: View {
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
            MenuBarItemLabel(title: title, shortcut: shortcut)
        }
        .buttonStyle(MenuRowStyle())
    }
}

private struct MenuBarItemLabel: View {
    let title: String
    let shortcut: String?
    @Environment(\.menuRowHighlighted) private var highlighted

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
            Spacer(minLength: 8)
            if let shortcut {
                // As a menu draws it: ⌘ in one column, the key left-aligned in a fixed column after it.
                HStack(spacing: 1) {
                    Text("⌘")
                    Text(shortcut).frame(width: 11, alignment: .leading)
                }
                .font(.system(size: 12))
                .foregroundStyle(highlighted ? Color.white.opacity(0.8) : Color.secondary)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Command \(shortcut)")
            }
        }
        .contentShape(Rectangle())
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
                // 12 + 6: the same left edge as the title and the problem rows.
                .padding(.horizontal, 6)
                .frame(maxWidth: .infinity, minHeight: 24, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(Color.accentColor).opacity(highlighted ? 1 : 0))
                .contentShape(.focusEffect, RoundedRectangle(cornerRadius: 6, style: .continuous))
                .onHover { hovering = $0 }
        }
    }
}

/// The card's rows and the exit block: a quiet grey fill under the pointer (the accent fill is the footer items').
private struct PanelRowStyle: ButtonStyle {
    var radius: CGFloat

    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration, radius: radius)
    }

    private struct Row: View {
        let configuration: ButtonStyleConfiguration
        let radius: CGFloat
        @Environment(\.colorScheme) private var scheme
        @State private var hovering = false

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
            configuration.label
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(shape)
                .contentShape(.focusEffect, shape)
                .background(shape.fill(configuration.isPressed ? CalmTheme.controlPress(scheme) : CalmTheme.controlHover(scheme)).opacity(hovering || configuration.isPressed ? 1 : 0))
                .onHover { hovering = $0 }
        }
    }
}

extension EnvironmentValues {
    /// True inside a row that is under the pointer, pressed or focused: its secondary text switches to the selected style.
    @Entry var menuRowHighlighted = false
}

/// The keys the panel answers itself (`MenuBarKey`), seen before the menu bar and the focused control. Only events of the window
/// this view is in, and only while that window is key: every other window keeps its own shortcuts.
private struct PanelKeyMonitor: NSViewRepresentable {
    let handle: (NSEvent) -> Bool

    func makeNSView(context: Context) -> MonitorView {
        let view = MonitorView()
        view.handle = handle
        return view
    }

    func updateNSView(_ nsView: MonitorView, context: Context) { nsView.handle = handle }

    final class MonitorView: NSView {
        var handle: ((NSEvent) -> Bool)?
        nonisolated(unsafe) private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                // Local monitors run on the main thread.
                nonisolated(unsafe) let event = event
                let handled = MainActor.assumeIsolated { () -> Bool in
                    guard let self, let window = self.window, event.window === window, window.isKeyWindow,
                          let handle = self.handle else { return false }
                    return handle(event)
                }
                return handled ? nil : event
            }
        }

        deinit {
            if let monitor { NSEvent.removeMonitor(monitor) }
        }
    }
}

/// Design review only (`--show menubar`): a MenuBarExtra panel cannot be opened from code, so the same view is shown
/// in an ordinary window that can be captured by window id.
@MainActor
func openMenuBarPanelForReview(controller: ProxyController, nodes: NodeStore, settings: MenuBarSettings, problems: ProblemCenter) async {
    // Fixture only: the groups below go through `MenuBarSettings`, which writes the real defaults outside a fixture.
    guard LaunchOptions.isFixture, LaunchOptions.show == "menubar" else { return }
    if let names = LaunchOptions.menuBarGroups { settings.replace(chosen: names) }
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
