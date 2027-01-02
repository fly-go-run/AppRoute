import Combine
import SwiftUI

/// The main window: sidebar with the pages and the on/off switch, the selected page to the right. Every page lives in
/// the one detail column; those with a list and a detail split it themselves.
struct ContentView: View {
    /// Handed in, not an `@EnvironmentObject`: the shell must not re-run on every flow-log tick (PERF7). Only `ShellSearch` needs it.
    let flows: FlowStore
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var changes: AgentChanges
    @Environment(NavigationModel.self) private var nav
    @Environment(\.openSettings) private var openSettings
    @ObservedObject private var addNodesLauncher = AddNodesLauncher.shared
    @ObservedObject private var linkInbox = LinkInbox.shared
    @ObservedObject private var configurationInbox = ConfigurationImportInbox.shared
    @StateObject private var importFlow = ConfigurationImportFlow()
    /// Pages that have been shown or warmed up; they stay in the view tree.
    @State private var built: Set<Page> = []
    @State private var columnVisibility: NavigationSplitViewVisibility = .automatic

    var body: some View {
        splitView
            // Under the toolbar too, where a page drawn by AppKit (连接) does not reach.
            .containerBackground(CalmTheme.canvas, for: .window)
            .background(WindowVisibility {
                controller.setSurface("main", visible: $0)
                flows.setMainWindowVisible($0 || LaunchOptions.background)
            })
            .sheet(item: Bindable(nav).sourceNode) { request in
                SourceNodeSheet(request: request, document: { controller.configuration },
                                cachedNode: controller.cachedNode, save: controller.saveNodeEdit)
            }
            .sheet(item: Bindable(nav).nodeRename) { RenameNodeSheet(name: $0.id) }
            .sheet(item: Bindable(nav).addNodes) { AddNodesSheet(request: $0) }
            .sheet(item: Bindable(nav).nodeForm) { NodeFormSheet(request: $0, original: $0.editing.flatMap { controller.nodeList.link(of: $0) },
                                                                         entry: $0.editing.flatMap { controller.chainEntries[$0] }) }
            .sheet(item: Bindable(nav).subscriptionSheet) { SubscriptionSheet(request: $0) }
            .sheet(item: Bindable(nav).clashImport) { ClashImportSheet(draft: $0) }
            .sheet(isPresented: Bindable(nav).showsEvents) { EventsSheet() }
            .sheet(item: Bindable(nav).agentQuestion) { AgentConfirmationSheet(question: $0) }
            .task(id: changes.asking?.id) {
                if nav.agentQuestion?.id != changes.asking?.id { nav.agentQuestion = nil }
                while !Task.isCancelled, let question = changes.asking, nav.agentQuestion == nil {
                    if !nav.hasSheet, !NSApp.windows.contains(where: { $0.attachedSheet != nil }) { nav.agentQuestion = question }
                    try? await Task.sleep(for: .milliseconds(400))
                }
            }
            .sheet(item: Bindable(nav).pathSheet) { request in
                switch request.offer {
                case let .set(path):
                    PathPatternSheet(editing: nil, prefill: path,
                                     existing: AppList.pathPatterns(policies: controller.configuration.policies, pending: nav.pendingApps))
                case let .edit(pattern, name):
                    PathPatternSheet(editing: (pattern, name), existing: AppList.pathPatterns(
                        policies: controller.configuration.policies, pending: nav.pendingApps, excluding: pattern))
                }
            }
            // The menu bar panel's 添加节点… (it has no navigation model of its own); also fires when the window opens for it.
            .onChange(of: addNodesLauncher.isRequested, initial: true) {
                guard addNodesLauncher.isRequested else { return }
                addNodesLauncher.isRequested = false
                nav.showAddNodes()
            }
            // Links opened from outside (LNK1): shown as soon as no other sheet is in the way, polled while one waits because a
            // page's own sheet gives no signal when it closes.
            .task(id: linkInbox.pending.count) {
                while !Task.isCancelled, !linkInbox.pending.isEmpty {
                    nav.takeLink(from: linkInbox)
                    if linkInbox.pending.isEmpty { break }
                    try? await Task.sleep(for: .milliseconds(400))
                }
            }
            // Configuration files opened from outside or dropped on the window (MIG1): the import sheet, once nothing else is in the way.
            .task(id: configurationInbox.pending.count) {
                while !Task.isCancelled, let url = configurationInbox.pending.first {
                    if importFlow.isIdle, !nav.hasSheet, !NSApp.windows.contains(where: { $0.attachedSheet != nil }) {
                        configurationInbox.removeFirst()
                        importFlow.start(url: url)
                    }
                    try? await Task.sleep(for: .milliseconds(400))
                }
            }
            .configurationImport(importFlow)
            .dropDestination(for: URL.self) { urls, _ in configurationInbox.receive(urls) }
            .task {
                // Design review only (`--show import-config`, `import-password`): the import sheet on a sample file, never read from disk.
                guard LaunchOptions.isFixture, let show = LaunchOptions.show, show.hasPrefix("import-config") || show == "import-password" else { return }
                try? await Task.sleep(for: .milliseconds(500))
                await ConfigurationImportReview.present(on: importFlow, controller: controller, locked: show == "import-password")
            }
            .task {
                // Design review only (`--show add-nodes` the empty sheet, `add-nodes-pasted` prefilled from fake links, `add-nodes-failed` with lines that fail, `add-nodes-tested`
                // with 测试 already run).
                guard LaunchOptions.isFixture, let show = LaunchOptions.show, show.hasPrefix("add-nodes") else { return }
                try? await Task.sleep(for: .milliseconds(500))
                nav.showAddNodes(prefill: show == "add-nodes" ? nil : show == "add-nodes-failed" ? SampleConfiguration.addNodesFailedPaste : SampleConfiguration.addNodesPaste)
            }
            .task {
                // Design review only (`--show node-form-vless` the empty form for VLESS + Reality, `node-form-hysteria2`, `node-form-vmess` (WebSocket + TLS), `node-form-tuic`, `node-form-anytls`, `node-form-edit` the
                // sample VLESS node 家宽 VLESS, `node-form-error` a filled form with a field error on each of several fields).
                guard LaunchOptions.isFixture, let show = LaunchOptions.show, show.hasPrefix("node-form") else { return }
                try? await Task.sleep(for: .milliseconds(500))
                nav.page = .nodes
                nav.nodesGroup = nil
                nav.nodesStyleOverride = .table
                switch show {
                case "node-form-hysteria2": nav.nodeForm = NodeFormRequest(draft: NodeLinkForm.Draft(kind: .hysteria2))
                case "node-form-vmess":
                    var draft = NodeLinkForm.Draft(kind: .vmess)
                    draft.transport = .ws
                    nav.nodeForm = NodeFormRequest(draft: draft)
                case "node-form-tuic": nav.nodeForm = NodeFormRequest(draft: NodeLinkForm.Draft(kind: .tuic))
                case "node-form-anytls": nav.nodeForm = NodeFormRequest(draft: NodeLinkForm.Draft(kind: .anytls))
                case "node-form-edit": nav.nodeForm = NodeFormRequest(editing: "家宽 VLESS".sample)
                case "node-form-error":
                    var draft = NodeLinkForm.Draft(kind: .vless, name: "香港 Reality".sample, host: "hk9.example.com")
                    draft.port = "70000"
                    draft.secret = "not-a-uuid"
                    draft.publicKey = "SAMPLEKEY"
                    draft.shortID = "xyz"
                    nav.nodeForm = NodeFormRequest(draft: draft)
                default: nav.nodeForm = NodeFormRequest()
                }
            }
            .task {
                // Design review only (`--show subscriptions`): the 订阅… sheet on 节点.
                guard LaunchOptions.isFixture, LaunchOptions.show == "subscriptions" else { return }
                try? await Task.sleep(for: .milliseconds(500))
                nav.showSubscriptions()
            }
            .task {
                // Design review only (`--show add-subscription`, `edit-subscription` for the first subscription): the sheet on 节点.
                guard LaunchOptions.isFixture, let show = LaunchOptions.show, show == "add-subscription" || show == "edit-subscription" else { return }
                try? await Task.sleep(for: .milliseconds(500))
                nav.subscriptionSheet = SubscriptionSheetRequest(editing: show == "edit-subscription" ? controller.subscriptions.first?.id : nil)
            }
            .task {
                // Design review only (`--show import-preview`, `-expanded` with a count open, `-blocked` with a rule that refuses it): the preview of a sample Clash file, never read from disk.
                guard LaunchOptions.isFixture, let show = LaunchOptions.show, show.hasPrefix("import-preview") else { return }
                try? await Task.sleep(for: .milliseconds(500))
                nav.clashImport = SampleConfiguration.importDraft(blocked: show == "import-preview-blocked")
            }
            .task {
                // Design review only (`--show path-from-process`): the path sheet as 连接's row menu opens it for a sample tool.
                guard LaunchOptions.isFixture, LaunchOptions.show == "path-from-process" else { return }
                try? await Task.sleep(for: .milliseconds(1500))
                nav.showPathSheet(.set(path: "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"))
            }
            .task {
                // Design review only (`--show settings`); the scene is not ready the instant the first view appears.
                guard LaunchOptions.isFixture, LaunchOptions.show == "settings" else { return }
                try? await Task.sleep(for: .milliseconds(800))
                openSettings()
            }
            .alert("操作未完成", isPresented: Binding(get: { controller.lastError != nil },
                                                  set: { if !$0 { controller.dismissError() } })) {
                Button("好") {}
            } message: {
                Text(controller.lastError?.inAppLanguage ?? "")
            }
            .alert("应用策略未生效", isPresented: Binding(get: { controller.policyError != nil },
                                                      set: { if !$0 { controller.dismissPolicyError() } })) {
                Button("好") {}
            } message: {
                Text(controller.policyError?.inAppLanguage ?? "")
            }
            .alert(nav.pathDeletion.map { "删除“\($0.name)”？" } ?? "",
                   isPresented: Binding(get: { nav.pathDeletion != nil }, set: { if !$0 { nav.pathDeletion = nil } }),
                   presenting: nav.pathDeletion) { deletion in
                Button("删除", role: .destructive) {
                    controller.setPolicies(controller.configuration.policies.filter { $0.pathPattern != deletion.pattern })
                    nav.removePathEntry(pattern: deletion.pattern)
                }
                Button("取消", role: .cancel) {}
            }
            // The mode control is in the sidebar header, so its failure is shown whatever page is open.
            .alert("操作未完成", isPresented: Binding(get: { nav.outboundModeFailure != nil },
                                                  set: { if !$0 { nav.outboundModeFailure = nil } })) {
                Button("好") {}
            } message: {
                Text(nav.outboundModeFailure?.inAppLanguage ?? "")
            }
    }

    /// One split view for every page, so a sidebar switch replaces only the detail. The pages stay alive once built
    /// (see `detail`): tearing down and rebuilding the window's content cost 300-400 ms per switch (PERF2).
    private var splitView: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            // The column width last: under `.toolbar(removing:)` it was not read, and the sidebar opened at AppKit's own
            // 140 pt minimum (160 with its glass inset) wherever no width was saved yet.
            Sidebar(page: nav.page)
                .toolbar(removing: .sidebarToggle)
                .navigationSplitViewColumnWidth(min: 190, ideal: 210, max: 260)
        } detail: {
            detail
        }
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button(action: toggleSidebar) {
                    Label(columnVisibility == .detailOnly ? "显示边栏" : "隐藏边栏", systemImage: "sidebar.left")
                }
                .help(columnVisibility == .detailOnly ? "显示边栏" : "隐藏边栏")
            }
        }
    }

    private func toggleSidebar() {
        // AppKit's sidebar animation repeatedly lays out the toolbar and the visible page. Apply one final size instead.
        var transaction = Transaction(animation: nil)
        transaction.disablesAnimations = true
        withTransaction(transaction) {
            columnVisibility = columnVisibility == .detailOnly ? .all : .detailOnly
        }
    }

    @ViewBuilder private var detail: some View {
        if controller.isExtensionReady {
            // A page is built on its first visit (or by the warm-up below) and then kept, hidden while another one shows:
            // it keeps its rows, selection and scroll position, and a switch builds nothing.
            KeptViewLayout {
                ForEach(Page.stackOrder) { page in
                    if built.contains(page) || nav.page == page {
                        pageView(page, isActive: nav.page == page).keptPage(isActive: nav.page == page)
                    }
                }
            }
            .navigationTitle(nav.page.title)
            .background { ShellSearch(flows: flows, controller: controller) }
            .task {
                // Build the remaining pages right after the first one is on screen, one per run-loop turn, so the first
                // switch to each is as fast as the later ones.
                try? await Task.sleep(for: .milliseconds(500))
                for page in Page.allCases where !built.contains(page) {
                    built.insert(page)
                    try? await Task.sleep(for: .milliseconds(50))
                }
            }
            .onChange(of: nav.page, initial: true) {
                built.insert(nav.page)
                dropFocusOffScreen()
            }
        } else if controller.extensionState == .checking {
            ProgressView().controlSize(.small)
        } else {
            ActivationView()
        }
    }

    /// Each page is told whether it is on screen instead of reading `nav.page` itself: a switch then re-evaluates the two
    /// pages involved and not all four.
    @ViewBuilder private func pageView(_ page: Page, isActive: Bool) -> some View {
        switch page {
        case .overview: PageFlows(isActive: isActive) { OverviewPage(isActive: isActive) }
        case .apps: PageFlows(isActive: isActive) { AppsPage(isActive: isActive) }
        case .connections: PageFlows(isActive: isActive) { ConnectionsPage(isActive: isActive) }
        case .nodes: NodesPage(isActive: isActive)
        case .rules: RulesPage(isActive: isActive)
        }
    }

}

/// Isolate live flow observation from the window shell, so a log update does not invalidate every kept page.
private struct ShellSearch: View {
    /// Plain references: the facts below reach the view as values that change only when they flip, so a flow-log tick or a
    /// controller publish does not re-evaluate the toolbar's search item (PERF7).
    let flows: FlowStore
    let controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    /// Whether 应用 has apps or policies to list; the apps pending in `nav` are read there directly.
    @State private var storesHaveAppsList: Bool

    init(flows: FlowStore, controller: ProxyController) {
        self.flows = flows
        self.controller = controller
        _storesHaveAppsList = State(wrappedValue: !flows.apps.isEmpty || !controller.configuration.policies.isEmpty)
    }

    /// The window's only search field, one view that stays in place across 应用, 连接 and 节点与策略组: its text and
    /// prompt follow the page. Two fields, or one that is removed and inserted again while a page swaps its detail,
    /// meet in the toolbar as a duplicate item and crash. 规则 (and an empty 应用) have none.
    var body: some View {
        Group {
            if let search = searchField {
                Color.clear.searchable(text: search.text, prompt: search.prompt)
                    .onSubmit(of: .search) { nav.searchSubmitCount &+= 1 }
            }
        }
        // On every page: 应用 may fill or empty while another page shows. Deduplicated, so the body runs only on a flip.
        .onReceive(flows.$apps.map { !$0.isEmpty }
            .combineLatest(controller.$configuration.map { !$0.policies.isEmpty }) { $0 || $1 }
            .removeDuplicates()) { storesHaveAppsList = $0 }
    }

    private var searchField: (text: Binding<String>, prompt: String)? {
        let bindable = Bindable(nav)
        switch nav.page {
        case .apps:
            return storesHaveAppsList || !nav.pendingApps.isEmpty ? (bindable.appsQuery, String(localized: "搜索应用")) : nil
        case .connections: return (bindable.connectionsQuery, String(localized: "搜索连接，或输入域名试算"))
        case .nodes: return (bindable.nodesQuery, String(localized: "搜索节点"))
        case .rules: return (bindable.rulesQuery, String(localized: "搜索规则或规则集"))
        case .overview: return nil
        }
    }
}

/// 应用: the list and the selected app's detail side by side, or the empty state while there is nothing to list.
private struct AppsPage: View {
    let isActive: Bool
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var flows: FlowStore
    @Environment(NavigationModel.self) private var nav
    /// A custom handle, not an `HSplitView`: that one restores a divider position saved by an older build.
    @AppStorage(AppsListWidth.storageKey) private var listWidth = Double(AppsListWidth.standard)
    @State private var sectionsCache = AppSectionsCache()

    /// Only when there is something to list and something to show next to it.
    @MainActor static func hasList(flows: FlowStore, controller: ProxyController, nav: NavigationModel) -> Bool {
        !flows.apps.isEmpty || !controller.configuration.policies.isEmpty || !nav.pendingApps.isEmpty
    }

    var body: some View {
        if Self.hasList(flows: flows, controller: controller, nav: nav) {
            let sections = sectionsCache.sections(flows: flows, controller: controller, nav: nav)
            let selected = sections.selected(id: nav.selectedApp)
            GeometryReader { proxy in
                let width = AppsListWidth.clamped(listWidth, available: proxy.size.width)
                HStack(spacing: 0) {
                    AppsList(isActive: isActive, sections: sections).frame(width: width)
                    AppsListDivider(width: $listWidth, current: width, available: proxy.size.width)
                        // The strip reaches into the detail column, which is drawn after it.
                        .zIndex(1)
                    AppDetailColumn(isActive: isActive, entry: selected, sectionsCache: sectionsCache)
                }
            }
        } else {
            AppsEmptyState(isActive: isActive)
        }
    }
}

/// The 1 pt line between the list and the detail, with a wider strip to grab; the pointer says it can be dragged.
private struct AppsListDivider: View {
    @Binding var width: Double
    let current: CGFloat
    let available: CGFloat
    @State private var startWidth: CGFloat?

    var body: some View {
        Divider()
            .overlay {
                Color.clear
                    .frame(width: 9)
                    .contentShape(Rectangle())
                    .pointerStyle(.columnResize)
                    .gesture(
                        DragGesture(minimumDistance: 1, coordinateSpace: .global)
                            .onChanged { drag in
                                let start = startWidth ?? current
                                startWidth = start
                                width = Double(AppsListWidth.clamped(start + drag.translation.width, available: available))
                            }
                            .onEnded { _ in startWidth = nil })
                    .accessibilityLabel("调整列表宽度")
                    .accessibilityAdjustableAction { direction in
                        let step: CGFloat = direction == .increment ? 20 : -20
                        width = Double(AppsListWidth.clamped(current + step, available: available))
                    }
            }
    }
}

/// Settings opens its own scene, so it stays outside the list selection and page shortcuts.
private struct SidebarSettingsLink: View {
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        SettingsLink {
            HStack(spacing: 8) {
                Image(systemName: "gearshape")
                    .font(.system(size: 15))
                    .frame(width: 18)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text("设置")
                Spacer(minLength: 0)
                Text("⌘,")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 10)
            .frame(height: 32)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(hovering ? CalmTheme.controlHover(scheme) : .clear, in: Capsule())
        .contentShape(.focusEffect, Capsule())
        .onHover { hovering = $0 }
        .help("打开 Rabbo 设置")
        .padding(.horizontal, 10)
        .padding(.bottom, 10)
    }
}

private struct Sidebar: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    /// What the list highlights. A click changes only this; `nav.page` follows after the highlight has been drawn, because a
    /// page switch blocks the main thread for 120-220 ms (framework layout of the new page and the toolbar) and the highlight
    /// would otherwise appear only when it is over (PERF8).
    @State private var selection: Page
    @State private var pendingSwitch: Task<Void, Never>?
    /// The page our own switch is about to set, so the `onChange` it causes is not taken for a navigation from elsewhere
    /// (a click made in between would otherwise be undone).
    @State private var committed: Page?

    init(page: Page) {
        _selection = State(wrappedValue: page)
    }

    var body: some View {
        List(selection: Binding<Page?>(get: { selection }, set: { if let page = $0 { choose(page) } })) {
            ForEach(Page.allCases) { page in
                Label(page.title, systemImage: page.symbol).tag(page)
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) { header }
        .safeAreaInset(edge: .bottom, spacing: 0) { SidebarSettingsLink() }
        .background(ReleaseInitialSidebarFocus())
        .paneTint()
        // Every other way to change the page (commands, 显示应用, the menu bar panel, links) moves the highlight here. A click
        // still waiting is dropped: the later change wins. Our own commit below arrives with the same value and changes nothing.
        .onChange(of: nav.page) {
            if committed == nav.page { committed = nil; return }
            committed = nil
            pendingSwitch?.cancel()
            pendingSwitch = nil
            selection = nav.page
        }
    }

    /// A click: highlight now, switch the page once the highlight is on screen. Rapid clicks leave one switch, to the last row.
    private func choose(_ page: Page) {
        guard page != selection else { return }
        selection = page
        pendingSwitch?.cancel()
        pendingSwitch = Task { @MainActor in
            await SidebarCommit.afterCurrentCommit()
            guard !Task.isCancelled else { return }
            pendingSwitch = nil
            committed = selection
            nav.page = selection
        }
    }

    /// Keep the saved mode visible while stopped so toggling the proxy never moves the page list.
    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                // The switch is Rabbo itself (owner, 2026-12-17), as the menu bar panel's title says; the name is never cut.
                Text("Rabbo")
                    .font(.headline)
                    .lineLimit(1)
                    .fixedSize()
                    .padding(.leading, 6)
                    .accessibilityHidden(controller.isExtensionReady)
                Spacer(minLength: 0)
                if let text = spinnerText {
                    ProgressView().controlSize(.small).help(text).accessibilityLabel(text)
                }
                if controller.isExtensionReady {
                    Toggle("Rabbo", isOn: Binding(get: { controller.isRoutingOn }, set: { controller.setSwitch($0) }))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.regular)
                        // Nothing to proxy to: the switch stays off until a node is added (a running one can always be turned off).
                        .disabled(!RoutingSwitch.isEnabled(needsNodes: controller.needsNodes, isOn: controller.isRoutingOn))
                }
            }
            OutboundModePicker()
            if statusLine != nil || statusNote != nil {
                VStack(alignment: .leading, spacing: 2) {
                    if let line = statusLine {
                        Text(line).font(.caption).foregroundStyle(.secondary).help(statusHelp ?? "")
                    }
                    if let note = statusNote {
                        Text(note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if controller.canRetryCore {
                Button("重试") { Task { await controller.retryCore() } }
                    .controlSize(.small)
            }
            Divider().padding(.top, 4)
        }
        .padding(.horizontal, 12)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .animation(.default, value: statusLine)
        .animation(.default, value: statusNote)
        .animation(.default, value: controller.canRetryCore)
    }

    private var statusLine: String? {
        // The activation view already says the extension is off.
        if controller.extensionState == .disabled { return nil }
        return SidebarStatus.line(extensionLine: controller.extensionState.statusLine, routingTitle: controller.statusLines.title)
    }

    private var spinnerText: String? {
        if controller.extensionState == .disabled { return nil }
        return SidebarStatus.spinnerText(extensionLine: controller.extensionState.statusLine, routingTitle: controller.statusLines.title)
    }

    /// Only while the extension is usable; an activation problem is the one thing the sidebar says then.
    private var statusNote: String? {
        guard controller.extensionState.statusLine == nil else { return nil }
        if controller.needsNodes, !controller.isRoutingOn { return String(localized: "添加节点或订阅后即可开启") }
        return controller.notice?.inAppLanguage ?? SidebarStatus.note(routingTitle: controller.statusLines.title, note: controller.statusLines.note)
    }

    /// The core's reason, when it is not running.
    private var statusHelp: String? {
        controller.extensionState.statusLine == nil ? controller.statusLines.help?.inAppLanguage : nil
    }
}

/// Shown instead of the pages while the extension is not activated; the only place that offers 激活….
private struct ActivationView: View {
    @EnvironmentObject private var controller: ProxyController

    private var needsApplicationsFolder: Bool {
        !LaunchOptions.isFixture && !AppLocationCheck.isInApplicationsFolder()
            && (controller.extensionState == .notActivated || isFailed)
    }

    private var isFailed: Bool {
        if case .failed = controller.extensionState { return true }
        return false
    }

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: "puzzlepiece.extension")
        } description: {
            Text(message.inAppLanguage).textSelection(.enabled)
        } actions: {
            if needsApplicationsFolder {
                Button("打开「应用程序」") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications", isDirectory: true))
                }
                .buttonStyle(.borderedProminent)
            } else {
                ExtensionActivationActions(prominent: true)
            }
        }
        .navigationTitle("Rabbo")
    }

    private var title: String {
        if needsApplicationsFolder { return String(localized: "需要移至「应用程序」") }
        switch controller.extensionState {
        case .requesting: return String(localized: "正在激活系统扩展")
        case .deactivating: return String(localized: "正在移除系统扩展")
        case .awaitingApproval: return String(localized: "等待批准")
        case .disabled: return String(localized: "系统扩展已关闭")
        case .failed: return String(localized: "激活失败")
        default: return String(localized: "需要激活系统扩展")
        }
    }

    private var message: String {
        if needsApplicationsFolder {
            return String(localized: "将 Rabbo.app 移入 /Applications 后重新打开，再激活系统扩展。")
        }
        switch controller.extensionState {
        case .awaitingApproval: return String(localized: "在系统设置 → 通用 → 登录项与扩展 →\n网络扩展中允许 Rabbo")
        case .disabled: return String(localized: "在系统设置 → 通用 → 登录项与扩展 →\n网络扩展中打开 Rabbo")
        case .failed(let reason): return reason
        case .requesting, .deactivating: return ""
        default: return String(localized: "Rabbo 通过系统扩展识别每个连接属于哪个应用。")
        }
    }
}

/// Waits until the transaction that draws what the current run-loop turn changed has been committed. An observer ordered just
/// after Core Animation's own (2_000_000, before waiting) fires once that commit is done; a plain `DispatchQueue.main.async` or
/// `Task.yield` may run earlier in the same turn, before the highlight has been handed to the render server.
@MainActor private enum SidebarCommit {
    static func afterCurrentCommit() async {
        await withCheckedContinuation { continuation in
            let observer = CFRunLoopObserverCreateWithHandler(nil, CFRunLoopActivity.beforeWaiting.rawValue | CFRunLoopActivity.exit.rawValue,
                                                              false, 2_000_001) { observer, _ in
                CFRunLoopRemoveObserver(CFRunLoopGetMain(), observer, .commonModes)
                continuation.resume()
            }
            CFRunLoopAddObserver(CFRunLoopGetMain(), observer, .commonModes)
        }
    }
}

/// The window opens with the sidebar list as first responder, which draws the selected page in the accent colour (a capsule that
/// competes with the content). Once, when the window first becomes key, the list lets go of the focus; the selection then draws
/// in the neutral grey of the mockup, and a later click on the sidebar focuses it again as any list. Nothing is custom-drawn.
private struct ReleaseInitialSidebarFocus: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Observer() }
    func updateNSView(_ view: NSView, context: Context) {}

    private final class Observer: NSView {
        nonisolated(unsafe) private var token: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            if window.isKeyWindow {
                release(in: window)
            } else {
                token = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { [weak self, weak window] _ in
                    MainActor.assumeIsolated {
                        guard let self, let window else { return }
                        self.stopObserving()
                        self.release(in: window)
                    }
                }
            }
        }

        private func stopObserving() {
            if let token { NotificationCenter.default.removeObserver(token) }
            token = nil
        }

        /// After the first layout: only the sidebar's own list is released (this view sits behind it), never a list the owner has
        /// already clicked in the detail.
        private func release(in window: NSWindow) {
            Task { @MainActor [weak window, weak self] in
                try? await Task.sleep(for: .milliseconds(150))
                guard let window, let self, let table = self.sidebarTable(in: window), window.firstResponder === table else { return }
                window.makeFirstResponder(nil)
            }
        }

        /// The table of the scroll view that contains this view: the sidebar's list, a sibling in the hosting tree.
        private func sidebarTable(in window: NSWindow) -> NSTableView? {
            guard let content = window.contentView else { return nil }
            let mine = convert(bounds, to: nil)
            func scrollViews(in view: NSView) -> [NSScrollView] {
                (view as? NSScrollView).map { [$0] } ?? view.subviews.flatMap(scrollViews(in:))
            }
            for scroll in scrollViews(in: content) {
                guard let table = scroll.documentView as? NSTableView else { continue }
                if scroll.convert(scroll.bounds, to: nil).contains(NSPoint(x: mine.midX, y: mine.midY)) { return table }
            }
            return nil
        }

        deinit { if let token { NotificationCenter.default.removeObserver(token) } }
    }
}
