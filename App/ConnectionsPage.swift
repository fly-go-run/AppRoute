import SwiftUI

/// 连接: the connections newest first, and for the selected one the decision chain in the inspector.
///
/// The page owns the UI state, the toolbar, the inspector's presentation and the sheets, and observes neither `FlowStore` nor
/// `LiveConnectionsStore`: an `@EnvironmentObject` / `@StateObject` invalidates the body on every `objectWillChange` even when
/// nothing is read, and a body run rebuilds the window toolbar (PERF6). The rows are built by `ConnectionsList` and
/// `ConnectionsInspectorContent`, which observe the stores; the toolbar gets `hasRows` and `selectionExists` from the list as
/// plain values that change only when they flip.
struct ConnectionsPage: View {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    /// Held in `@State`, not `@StateObject`: the page must not subscribe to it. The list and the inspector observe it.
    @State private var live = LiveConnectionsStore()
    let isActive: Bool

    @State private var filter = ConnectionFilter.all
    @State private var activeOnly = false
    /// Connect-only UDP probes (`未发送数据`) are noisy and hidden by default; toggleable in 筛选.
    @State private var hideSentNothing = true
    @State private var mergeFailures = false
    /// 暂停: the list stops following the log while the owner reads; `frozenRows` is the copy the list takes when it starts.
    @State private var paused = false
    @State private var frozenRows: [ConnectionRow]?
    @State private var selection: Set<UUID> = []
    @State private var showInspector = false
    /// What `showInspector` was when the page was left: the inspector closes with the page, and reopens as it was.
    @State private var inspectorOnReturn = false
    @State private var newestFirst = true
    @State private var ruleRequest: RuleRequest?
    /// 试算 (RT1): the preview the inspector shows instead of a connection. Selecting a connection leaves it.
    @State private var previewModel = RoutePreviewModel()
    @State private var previewShown = false
    /// Reported by the list for the toolbar: whether the log has rows, and whether one connection is selected.
    @State private var hasRows = false
    @State private var selectionExists = false

    private struct RuleRequest: Identifiable {
        var host: String
        var id: String { host }
    }

    var body: some View {
        ConnectionsList(
            live: live,
            filter: $filter,
            options: ConnectionsListOptions(filter: filter, activeOnly: activeOnly, hideSentNothing: hideSentNothing, paused: paused),
            mergeFailures: $mergeFailures,
            frozenRows: $frozenRows,
            selection: $selection,
            newestFirst: $newestFirst,
            previewShown: previewShown,
            hasRows: $hasRows,
            selectionExists: $selectionExists,
            isActive: isActive,
            perform: perform,
            toggleInspector: { showInspector.toggle() },
            startPreview: { startPreview($0, appName: $1, network: $2, options: $3) })
        .inspector(isPresented: Binding(get: { isActive && showInspector && (selectionExists || previewShown) }, set: { showInspector = $0 })) {
            ConnectionsInspectorContent(
                live: live,
                options: ConnectionsListOptions(filter: filter, activeOnly: activeOnly, hideSentNothing: hideSentNothing, paused: paused),
                mergeFailures: mergeFailures,
                frozenRows: frozenRows,
                selection: selection,
                previewModel: previewModel,
                previewShown: previewShown,
                rerun: runPreview(options:),
                addRule: { ruleRequest = RuleRequest(host: $0) })
            .paneTint()
            .inspectorColumnWidth(min: 240, ideal: 270, max: 420)
        }
        // Nothing scrolls under the toolbar here, and the system's grey behind it would stand out from the canvas.
        .toolbarBackgroundVisibility(isActive ? .hidden : .automatic, for: .windowToolbar)
        .onChange(of: selection) {
            if !selection.isEmpty { previewShown = false }
            if selection.count == 1 { showInspector = true }
        }
        .onChange(of: isActive) {
            if isActive { showInspector = inspectorOnReturn } else { inspectorOnReturn = showInspector }
        }
        .sheet(item: $ruleRequest) { AddRuleSheet(host: $0.host) }
        .onChange(of: mergeFailures) {
            selection = []
            showInspector = false
        }
        .onChange(of: nav.connectionFilter?.id, initial: true) {
            nav.connectionsQuery = ""
            filter = .all
            activeOnly = false
            paused = false
            frozenRows = nil
            selection = []
            showInspector = false
            previewShown = false
        }
        .toolbar { toolbar(selectionExists: selectionExists || previewShown, hasRows: hasRows).hidden(!isActive) }
    }

    private func startPreview(_ query: RoutePreviewQuery, appName: String? = nil, network: RoutePreviewNetwork = .tcp, options: [PreviewApp]) {
        let named = appName.flatMap { name in options.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.id }
        previewModel.begin(host: query.host, port: query.port ?? 443, network: network,
                           appID: named ?? PreviewApps.defaultID(filter: nav.connectionFilter, policies: controller.configuration.policies,
                                                                  options: options))
        selection = []
        previewShown = true
        showInspector = true
        runPreview(options: options)
    }

    private func runPreview(options: [PreviewApp]) {
        previewModel.run(options: options, send: { [controller] in await controller.previewRoute($0) })
    }

    /// Pause/resume, one filter menu and the inspector toggle; the search field is the window's (`ShellSearch`).
    @ToolbarContentBuilder private func toolbar(selectionExists: Bool, hasRows: Bool) -> some ToolbarContent {
        ToolbarItem {
            Button { paused.toggle() } label: {
                Label(paused ? "继续刷新" : "暂停刷新", systemImage: paused ? "play.circle.fill" : "pause.circle")
            }
            .help(paused ? "继续刷新连接" : "暂停刷新连接")
            .disabled(!hasRows && !paused)
            .accessibilityHidden(!isActive)
        }
        ToolbarItem {
            Menu {
                // 全部 / 代理 / 直连 / 未连接 is the pill above the table; the menu keeps only what the pill does not show.
                Toggle("仅活跃", isOn: $activeOnly)
                Toggle("隐藏未发送数据", isOn: $hideSentNothing)
            } label: {
                Label("筛选", systemImage: filterIsActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
            }
            .menuIndicator(.hidden)
            .help("筛选连接")
            .disabled(!hasRows && !paused)
            .accessibilityHidden(!isActive)
        }
        ToolbarItem {
            Button { showInspector.toggle() } label: { Label("检查器", systemImage: "sidebar.trailing") }
                .help("显示或隐藏检查器（空格）")
                .disabled(!selectionExists)
                .accessibilityHidden(!isActive)
        }
    }

    /// The filter icon is filled while the list is narrowed by a filter choice.
    private var filterIsActive: Bool { activeOnly }

    private func perform(_ action: ConnectionMenuAction) {
        switch action {
        case let .copy(text):
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        case let .showApp(id):
            nav.showApp(id: id)
        case let .addRule(host):
            ruleRequest = RuleRequest(host: host)
        case let .filterApp(app):
            nav.connectionFilter = AppList.connectionFilter(for: app, policies: controller.configuration.policies)
        case let .setPath(offer):
            nav.showPathSheet(offer)
        case let .revealInFinder(path):
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
        }
    }
}

/// The list's settings that are plain values, shared by the list and the inspector so both derive the same rows.
private struct ConnectionsListOptions: Equatable {
    var filter: ConnectionFilter
    var activeOnly: Bool
    var hideSentNothing: Bool
    var paused: Bool
}

/// What the list and the inspector both derive from the stores.
@MainActor private enum ConnectionsFeed {
    /// Membership of the app filter, decided per flow against the current policies.
    static func filterMatch(nav: NavigationModel, controller: ProxyController) -> ((AppIdentity) -> Bool)? {
        let policies = controller.configuration.policies
        return nav.connectionFilter.map { filter in { filter.includes($0, policies: policies) } }
    }

    static func currentRows(flows: FlowStore, live: LiveConnectionsStore, filterMatch: ((AppIdentity) -> Bool)?) -> [ConnectionRow] {
        ConnectionRows.make(entries: flows.connectionEntries(matching: filterMatch), updates: flows.updates, snapshot: live.snapshot)
    }

    /// The table's rows before merging, and the one lookup for the inspector: a selected flow stays inspectable when a filter hides it.
    static func visible(from rows: [ConnectionRow], filterMatch: ((AppIdentity) -> Bool)?, nav: NavigationModel,
                        options: ConnectionsListOptions, newestFirst: Bool) -> [ConnectionRow] {
        ConnectionRows.filter(rows, matching: filterMatch, exit: nav.connectionFilter?.exit, filter: options.filter,
                              activeOnly: options.activeOnly, hideSentNothing: options.hideSentNothing, query: nav.connectionsQuery)
            .sorted(using: sortOrder(newestFirst: newestFirst))
    }

    static func sortOrder(newestFirst: Bool) -> [KeyPathComparator<ConnectionRow>] {
        [KeyPathComparator(\ConnectionRow.timestamp, order: newestFirst ? .reverse : .forward)]
    }

    static func previewApps(flows: FlowStore, controller: ProxyController) -> [PreviewApp] {
        // Apps seen in the log, most recent first.
        let recent = flows.apps.sorted { ($0.recent.first?.record.timestamp ?? .distantPast) > ($1.recent.first?.record.timestamp ?? .distantPast) }
            .map(\.identity)
        return PreviewApps.options(policies: controller.configuration.policies, recent: recent)
    }
}

/// The scope bar, the table, the bottom bar and the empty state: everything that follows the data. It is the only observer of
/// `FlowStore` and `LiveConnectionsStore` besides the inspector, so a tick re-runs this body and not the page's.
private struct ConnectionsList: View {
    @EnvironmentObject private var flows: FlowStore
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @ObservedObject var live: LiveConnectionsStore
    @Binding var filter: ConnectionFilter
    let options: ConnectionsListOptions
    @Binding var mergeFailures: Bool
    @Binding var frozenRows: [ConnectionRow]?
    @Binding var selection: Set<UUID>
    @Binding var newestFirst: Bool
    let previewShown: Bool
    @Binding var hasRows: Bool
    @Binding var selectionExists: Bool
    let isActive: Bool
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()
    let perform: (ConnectionMenuAction) -> Void
    let toggleInspector: () -> Void
    let startPreview: (RoutePreviewQuery, String?, RoutePreviewNetwork, [PreviewApp]) -> Void

    @State private var requestedSelectionApplied = false

    private var filterMatch: ((AppIdentity) -> Bool)? { ConnectionsFeed.filterMatch(nav: nav, controller: controller) }

    private var currentRows: [ConnectionRow] {
        ConnectionsFeed.currentRows(flows: flows, live: live, filterMatch: filterMatch)
    }

    private var previewApps: [PreviewApp] { ConnectionsFeed.previewApps(flows: flows, controller: controller) }

    /// The search text as a destination to preview, only while the core serves (what cannot be used is not shown).
    private var previewQuery: RoutePreviewQuery? {
        controller.isCoreServing(visible: pageIsActive) ? RoutePreviewQuery.parse(nav.connectionsQuery) : nil
    }

    var body: some View {
        // While paused the rows are the copy taken when the pause began (until it arrives, the live ones).
        let rows = options.paused ? (frozenRows ?? currentRows) : currentRows
        let filtered = ConnectionsFeed.visible(from: rows, filterMatch: filterMatch, nav: nav, options: options, newestFirst: newestFirst)
        let grouped = ConnectionRows.coalesceFailures(filtered, enabled: mergeFailures)
        // `filtered` is already sorted by `newestFirst`; only re-sort when failure coalescing reshaped the list.
        let shown = mergeFailures ? grouped.rows.sorted(using: ConnectionsFeed.sortOrder(newestFirst: newestFirst)) : grouped.rows
        // The inspector explains one connection; with several rows selected only the context menu's copy items apply.
        let selected = selection.count == 1 ? selection.first.flatMap { id in rows.first { $0.id == id } } : nil
        // Column minimums (472 pt) plus spacing and padding (about 122 pt) fit the table pane at the 900 pt window without the inspector; with the inspector (270 pt) they fit from 1120 pt; below that 时长 is hidden first, and under the columns' minimums the table scrolls sideways.
        // The widths are derived from the pane every time (ConnectionColumnFit): 目标 grows first, then 应用 and 结果.
        // NSTableView does not consistently honor a SwiftUI safe-area inset. Give the scope its own layout space
        // above the table instead of asking the native scroll view to reserve it.
        VStack(spacing: 0) {
            scopeBar(rows: filtered, hasAnyRows: !rows.isEmpty)
                .layoutPriority(1)
            ConnectionsTable(
                rows: shown,
                repeated: grouped.members.mapValues(\.count),
                selection: $selection,
                newestFirst: $newestFirst,
                menuItems: { menuItems(for: $0) },
                perform: perform,
                onSpace: {
                    guard selected != nil || previewShown else { return false }
                    toggleInspector()
                    return true
                },
                isActive: isActive)
            .overlay { emptyState(all: rows, shown: shown) }
            .frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity)
            bottomBar(count: shown.count)
        }
        // Keep the native split view's minimum independent of the scope's changing intrinsic size.
        .frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity, alignment: .topLeading)
        // The page's toolbar needs these two facts; `onChange` writes them only when one flips.
        .onChange(of: !rows.isEmpty, initial: true) { hasRows = !rows.isEmpty }
        .onChange(of: selected != nil, initial: true) { selectionExists = selected != nil }
        // The copy the pause keeps is taken here, where the rows are known.
        .onChange(of: options.paused, initial: true) { frozenRows = options.paused ? currentRows : nil }
        .trackingWindowVisibility($windowVisible, flag: visibility)
        // Polls only while this page is on screen, its window is visible, the proxy runs and the list is not paused; cancelled otherwise.
        .task(id: PollKey(gate: pollGate, frozen: options.paused)) {
            // Stopped: nothing runs through the core, so nothing is live. The list freeze is separate:
            // it only stops polling, and the rows it shows are its own copy.
            let gate = pollGate
            if gate.clearsLive { live.clear(); return }
            guard gate.isOpen, !options.paused else { return }
            let visibility = visibility
            await live.poll(api: controller.controllerAPI, records: { flows.connectionEntries(matching: filterMatch).map(\.record) },
                            isHidden: { visibility.isHidden },
                            waitUntilVisible: { await visibility.waitUntilVisible() })
        }
        .onAppear(perform: applyRequestedSelection)
        // The sample log arrives after the page is built; `--select` waits for rows.
        .onChange(of: rows.count) { applyRequestedSelection() }
        // Return in the search field runs 试算 when the text is a destination (`ShellSearch` counts the submits).
        .onChange(of: nav.searchSubmitCount) {
            if isActive, let query = previewQuery { startPreview(query, nil, .tcp, previewApps) }
        }
        // Design review: `--preview` opens a preview once the page has settled (the filter reset above clears the search text).
        .task(id: isActive) {
            guard isActive, let wanted = LaunchOptions.preview else { return }
            try? await Task.sleep(for: .milliseconds(400))
            nav.connectionsQuery = wanted
            if let query = previewQuery { startPreview(query, LaunchOptions.previewApp, LaunchOptions.previewUDP ? .udp : .tcp, previewApps) }
        }
    }

    private var pollGate: PollGate {
        PollGate(active: isActive, connected: controller.isConnected(visible: pageIsActive), windowVisible: windowVisible)
    }

    private struct PollKey: Hashable {
        var gate: PollGate
        var frozen: Bool
    }

    private func menuItems(for rows: [ConnectionRow]) -> [ConnectionMenuItem] {
        ConnectionMenu.items(for: rows, policies: controller.configuration.policies,
                             canEditPolicies: controller.canEditPolicies, filterIncludes: filterMatch)
    }

    /// The bar under the table: how many connections the list shows, and trailing 试算 whenever the search text names a
    /// destination, whether or not rows match.
    private func bottomBar(count: Int) -> some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 8) {
                Text("\(count) 个连接").foregroundStyle(.secondary).monospacedDigit()
                if options.paused {
                    Text("已暂停").foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                if let query = previewQuery {
                    Button { startPreview(query, nil, .tcp, previewApps) } label: { Text("试算 \(query.host)").lineLimit(1).truncationMode(.middle) }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                        .accessibilityLabel("试算 \(query.host)")
                }
            }
            .font(.system(size: 12))
            .padding(.horizontal, 20)
            .frame(height: 40)
        }
        .background(CalmTheme.canvas)
    }

    /// One calm bar above the table: quick 1-click segmented filter (全部 / 代理 / 直连 / 未连接), plus app chip & failure summary when active.
    @ViewBuilder private func scopeBar(rows: [ConnectionRow], hasAnyRows: Bool) -> some View {
        let failures = ConnectionRows.failureSummary(rows)
        if hasAnyRows || filter != .all || nav.connectionFilter != nil || failures.count > 0 || mergeFailures {
            let affectedApps = Dictionary(grouping: rows.filter { $0.outcome.emphasis == .error }, by: { $0.app.key })
                .compactMap { $0.value.first?.app }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    CalmSegmentedPill(
                        items: ConnectionFilter.allCases.map { .init(value: $0, label: $0.label) },
                        selection: $filter
                    )
                    if let app = nav.connectionFilter { appChip(app) }
                    if failures.count > 0 {
                        failureScope(failures, apps: affectedApps)
                    }
                    if failures.count > 0 || mergeFailures { mergeFailuresControl }
                    Spacer(minLength: 0)
                }
                .font(.system(size: 12))
                .padding(.horizontal, 12)
                .frame(height: 44)
                Divider()
            }
            .background(CalmTheme.canvas)
        }
    }

    /// The app the list is narrowed to: an accent-tinted capsule with its remove button.
    private func appChip(_ app: AppFilter) -> some View {
        HStack(spacing: 4) {
            Text(app.name).lineLimit(1)
            Button { nav.connectionFilter = nil } label: { Image(systemName: "xmark").font(.system(size: 9, weight: .semibold)) }
                .buttonStyle(.plain)
                .help("移除筛选")
                .accessibilityLabel("清除应用筛选")
        }
        .foregroundStyle(Color.accentColor)
        .padding(.leading, 8)
        .padding(.trailing, 8)
        .frame(height: 22)
        .background(Color.accentColor.opacity(0.14), in: Capsule())
        .help("只看 \(app.name) 的连接")
        .accessibilityElement(children: .contain)
    }

    /// `4 条失败 ⌄`: one menu whose items are the apps with failures.
    private func failureScope(_ failures: ConnectionRows.FailureSummary, apps: [AppIdentity]) -> some View {
        Menu("\(failures.count) 条失败") {
            ForEach(apps, id: \.key) { app in
                Button(app.name) {
                    nav.connectionFilter = AppList.connectionFilter(for: app, policies: controller.configuration.policies)
                }
            }
        }
        .menuStyle(.borderlessButton)
        .font(.system(size: 12))
        .foregroundStyle(.secondary)
        .fixedSize()
        .help(failures.unclassifiedCount > 0 ? "其中 \(failures.unclassifiedCount) 条未记录原因" : "按应用筛选失败的连接")
    }

    private var mergeFailuresControl: some View {
        Toggle("合并重复失败", isOn: $mergeFailures)
            .toggleStyle(.checkbox)
            .fixedSize()
            .help("合并相同应用、目标和出口的失败")
    }

    @ViewBuilder private func emptyState(all: [ConnectionRow], shown: [ConnectionRow]) -> some View {
        if all.isEmpty {
            ContentUnavailableView("还没有连接", systemImage: "arrow.left.arrow.right")
        } else if shown.isEmpty {
            ContentUnavailableView("没有符合的连接", systemImage: "magnifyingglass")
        }
    }

    /// `--select <host or app name>` (design review): selects the newest matching connection, once.
    private func applyRequestedSelection() {
        guard !requestedSelectionApplied, selection.isEmpty, let wanted = LaunchOptions.select?.lowercased() else { return }
        let match = currentRows.sorted { $0.timestamp > $1.timestamp }.first { row in
            row.record.remoteHostname?.lowercased() == wanted || row.app.name.lowercased() == wanted
        }
        guard let match else { return }
        requestedSelectionApplied = true
        selection = [match.id]
    }
}

/// The inspector's content: the selected connection (it keeps counting its duration while live) or the preview. Observes the
/// stores itself so the page does not have to.
private struct ConnectionsInspectorContent: View {
    @EnvironmentObject private var flows: FlowStore
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @ObservedObject var live: LiveConnectionsStore
    let options: ConnectionsListOptions
    let mergeFailures: Bool
    let frozenRows: [ConnectionRow]?
    let selection: Set<UUID>
    let previewModel: RoutePreviewModel
    let previewShown: Bool
    let rerun: ([PreviewApp]) -> Void
    let addRule: (String) -> Void

    var body: some View {
        let filterMatch = selection.count == 1 ? ConnectionsFeed.filterMatch(nav: nav, controller: controller) : nil
        let selected = selection.count == 1 ? selection.first.flatMap { selectedRow(id: $0, filterMatch: filterMatch) } : nil
        if let selected {
            // Merged failures list their members; only build rows for the selected app when enabled and this row is a failure.
            let members: [ConnectionRow] = {
                guard mergeFailures, selected.outcome.emphasis == .error else { return [] }
                let appKey = selected.app.key
                let appRows: [ConnectionRow]
                if options.paused, let frozenRows {
                    appRows = frozenRows.filter { $0.app.key == appKey }
                } else {
                    let entries = flows.connectionEntries(matching: filterMatch).filter { $0.app.key == appKey }
                    appRows = ConnectionRows.make(entries: entries, updates: flows.updates, snapshot: live.snapshot)
                }
                let visible = ConnectionsFeed.visible(from: appRows, filterMatch: filterMatch, nav: nav, options: options, newestFirst: true)
                return ConnectionRows.coalesceFailures(visible, enabled: true).members[selected.id] ?? []
            }()
            ConnectionInspector(row: selected, repeated: members, onAddRule: addRule)
        } else if previewShown {
            let options = ConnectionsFeed.previewApps(flows: flows, controller: controller)
            RoutePreviewInspector(model: previewModel, options: options, rerun: { rerun(options) }, onAddRule: addRule)
        }
    }

    private func selectedRow(id: UUID, filterMatch: ((AppIdentity) -> Bool)?) -> ConnectionRow? {
        if options.paused, let frozenRows {
            return frozenRows.first { $0.id == id }
        }
        if let entry = flows.recent.first(where: { $0.id == id }) {
            return ConnectionRows.make(entries: [entry], updates: flows.updates, snapshot: live.snapshot).first
        }
        if let filterMatch {
            for stat in flows.apps where filterMatch(stat.identity) {
                if let entry = stat.recent.first(where: { $0.id == id }) {
                    return ConnectionRows.make(entries: [entry], updates: flows.updates, snapshot: live.snapshot).first
                }
            }
        }
        return nil
    }
}

/// 结果 as the 应用 page's recent list shows it: the word, grey for every block and failure (no red, no symbol). The 连接
/// table draws the same in `OutcomeCell`.
struct OutcomeText: View {
    let outcome: FlowOutcome

    var body: some View {
        let label = Text(outcome.text).lineLimit(1)
        // The reason behind the word, on every list that shows an outcome.
        Group {
            if outcome.emphasis == .normal { label } else { label.foregroundStyle(.secondary) }
        }
        .help(outcome.detail ?? outcome.text)
    }
}
