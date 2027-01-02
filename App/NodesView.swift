import SwiftUI

/// The groups the 节点 page shows: what the running core lists, or (UX10) the groups it listed last while Rabbo is off, the core is
/// still starting or has not answered yet. Without anything remembered that is nothing, and the page shows only the 全部节点 table.
@MainActor func visibleGroups(_ nodes: NodeStore, serving: Bool) -> (groups: [GroupSnapshot], isLive: Bool) {
    let live = serving && nodes.hasLoaded
    return (live ? nodes.groups : nodes.remembered, live)
}

/// The `+` of 节点: 粘贴链接… / 添加节点… / 添加订阅…, the names the iPhone and Android use. No ⌘V of its own: Edit > 粘贴 owns the
/// key, and a search field must keep it.
struct AddNodesButton: View {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController

    var body: some View {
        Menu {
            Button("粘贴链接…") { nav.addNodesFromClipboard(canAddSubscription: controller.canEditPolicies) }
            Button("添加节点…") { nav.nodeForm = NodeFormRequest() }
                .disabled(!controller.canEditPolicies)
            Button("添加订阅…") { nav.subscriptionSheet = SubscriptionSheetRequest() }
                .disabled(!controller.canEditPolicies)
        } label: {
            Label("添加", systemImage: "plus")
        }
        .menuIndicator(.hidden)
        .help("添加节点或订阅")
    }
}

/// 出站模式 in the sidebar header, full width under the switch.
struct OutboundModePicker: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        NeutralSegmentedControl(segments: OutboundMode.allCases.map { .init(value: $0, label: $0.title) },
                                selection: Binding(get: { controller.outboundMode }, set: { set($0) }),
                                accessibilityLabel: String(localized: "出站模式"))
            .disabled(!controller.canSwitchMode)
            .help(OutboundMode.controlHelp)
    }

    private func set(_ mode: OutboundMode) {
        Task { nav.outboundModeFailure = await controller.setOutboundMode(mode) }
    }
}

/// The 节点 page: 节点选择's choice as tiles, the 全部节点 table, or the members of one group (NF1). The three stay in the tree and
/// the unused ones sit off screen (PERF5), so a switch is a state change and not a new table.
struct NodesPage: View {
    let isActive: Bool
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.pageIsActive) private var pageIsActive
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()

    var body: some View {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
        let view = NodesPageView.resolve(style: nav.effectiveNodesStyle, requestedGroup: nav.nodesGroup, listed: shown.groups.map(\.name))
        KeptViewLayout {
            AllNodesDetail(isActive: isActive && view == .table, offersTiles: shown.groups.contains { $0.name == CoreDefaults.selectGroup })
                .keptView(isActive: view == .table)
            NodeTilesDetail(role: .home, isActive: isActive && view == .tiles)
                .keptView(isActive: view == .tiles)
            NodeTilesDetail(role: .members, isActive: isActive && view == .members)
                .keptView(isActive: view == .members)
        }
        .frame(minWidth: 320)
        .onChange(of: view) { dropFocusOffScreen() }
        .trackingWindowVisibility($windowVisible, flag: visibility)
        // Runs only while this page is on screen, its window is visible and the proxy is connected; cancelled otherwise.
        .task(id: pollGate) {
            guard pollGate.isOpen else { return }
            let visibility = visibility
            await nodes.poll(api: controller.controllerAPI, showsExitDelay: { controller.outboundMode != .direct }, isHidden: { visibility.isHidden },
                             waitUntilVisible: { await visibility.waitUntilVisible() })
        }
        .onChange(of: controller.configuration.profile, initial: true) {
            nodes.setProfile(controller.configuration.profile)
            nodes.setKnownNodes(controller.knownNodes)
        }
        // Manual nodes and the nodes a source listed decide which remembered members still exist (NF2).
        .onChange(of: controller.configuration.shareLinks, initial: true) { nodes.setKnownNodes(controller.knownNodes) }
        .onChange(of: controller.subscriptionStates) { nodes.setKnownNodes(controller.knownNodes) }
        .onChange(of: controller.isConfigurationLoaded) { nodes.setKnownNodes(controller.knownNodes) }
        .onChange(of: shown.groups.isEmpty, initial: true) { applyRequestedGroup() }
        .sheet(isPresented: Bindable(nav).showsPolicyGroups) { PolicyGroupsSheet() }
        .sheet(isPresented: Bindable(nav).showsSubscriptions) { SubscriptionsSheet() }
        // What 更新全部订阅 could not do that no subscription's own state shows (the core did not answer).
        .alert("无法更新订阅", isPresented: Binding(get: { isActive && nav.subscriptionUpdateFailure != nil },
                                              set: { if !$0 && isActive { nav.subscriptionUpdateFailure = nil } })) {
            Button("好") {}
        } message: {
            Text(nav.subscriptionUpdateFailure?.inAppLanguage ?? "")
        }
    }

    private var pollGate: PollGate {
        PollGate(active: isActive, connected: controller.isConnected(visible: pageIsActive), windowVisible: windowVisible)
    }

    /// `--select <name>` (design review): opens that group's members, once, when it is listed; 节点选择 is the page itself.
    private func applyRequestedGroup() {
        guard nav.nodesGroup == nil, let wanted = LaunchOptions.select, wanted != "全部节点",
              let group = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive)).groups
                .first(where: { $0.name.lowercased() == wanted.lowercased() }) else { return }
        nav.showGroup(group.name)
    }
}

/// The Finder-style switch of the 节点 toolbar: 方块 and 全部节点 in one control.
struct NodesStyleSwitch: View {
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        Picker("显示方式", selection: Binding(
            get: { nav.nodesGroup == nil ? nav.effectiveNodesStyle : .tiles },
            // Clear the temporary view first: picking a style is a choice, and it is remembered.
            set: { nav.nodesStyleOverride = nil; nav.nodesGroup = nil; nav.nodesStyle = $0 })) {
            ForEach(NodesStyle.allCases) { style in
                Label(style.title, systemImage: style.symbol).labelStyle(.iconOnly).tag(style)
            }
        }
        .pickerStyle(.segmented)
        .help("方块或全部节点")
    }
}

/// The ⋯ of 节点: the subscriptions (订阅…) and the groups the page does not show (策略组…), which stay reachable.
struct MoreNodesMenu: View {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController

    var body: some View {
        Menu {
            if controller.isCoreServing && !controller.subscriptions.isEmpty {
                Button("更新全部订阅") { Task { nav.subscriptionUpdateFailure = await controller.refreshAllSubscriptions() } }
                    .disabled(!controller.refreshingSubscriptions.isEmpty)
                Divider()
            }
            Button("订阅…") { nav.showsSubscriptions = true }
            Button("策略组…") { nav.showsPolicyGroups = true }
        } label: {
            Label("更多", systemImage: "ellipsis")
        }
        .menuIndicator(.hidden)
        .help("更多")
    }
}

/// The toolbar of every 节点 view: the style switch (when there are tiles), `+` and 测速, and on the table the inspector button.
struct NodesToolbar: ToolbarContent {
    struct Inspector {
        var isDisabled: Bool
        var toggle: () -> Void
    }

    let isActive: Bool
    let offersTiles: Bool
    /// Nil hides 测速 (Rabbo is off, or there is nothing to test).
    var test: (() -> Void)?
    var isTesting = false
    var inspector: Inspector?

    var body: some ToolbarContent {
        // Only the view on screen has toolbar items: the kept ones behind it would add the same items twice.
        ToolbarItem {
            if offersTiles { NodesStyleSwitch().accessibilityHidden(!isActive) }
        }
        .hidden(!isActive || !offersTiles)
        ToolbarItemGroup {
            AddNodesButton().accessibilityHidden(!isActive)
            if let test {
                Button(action: test) { Label("测速", systemImage: "speedometer") }
                    .help("测速")
                    .disabled(isTesting)
                    .accessibilityHidden(!isActive)
            }
            MoreNodesMenu().accessibilityHidden(!isActive)
        }
        .hidden(!isActive)
        ToolbarItem {
            if let inspector {
                Button(action: inspector.toggle) { Label("检查器", systemImage: "sidebar.trailing") }
                    .help("显示或隐藏检查器")
                    .disabled(inspector.isDisabled)
                    .accessibilityHidden(!isActive)
            }
        }
        .hidden(!isActive || inspector == nil)
    }
}

/// 全部节点 without a node, and the 应用 page while there is nothing to route to yet: the one way forward.
struct NoNodesView: View {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController

    var body: some View {
        ContentUnavailableView {
            Label("还没有节点", systemImage: "server.rack")
        } actions: {
            Button("添加订阅…") { nav.subscriptionSheet = SubscriptionSheetRequest() }
                .disabled(!controller.canEditPolicies)
            Button("粘贴链接…") { nav.showAddNodes() }
                .disabled(!controller.canEditPolicies)
        }
    }
}

/// The node whose 链式代理 sheet is open.
struct ChainTarget: Identifiable { let id: String }

/// The node tiles: 节点选择's choice (`.home`, the page itself), or the members of another group (`.members`, with a way back).
struct NodeTilesDetail: View {
    enum Role { case home, members }

    let role: Role
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.pageIsActive) private var pageIsActive
    /// The node whose 链式代理 sheet is open.
    @State private var chainTarget: ChainTarget?
    /// The actions of the subscription headers (UX15): the rename sheet, the delete confirmation, what could not be done.
    @State private var subscriptionActions = SubscriptionActionState()
    /// A subscription just added: its source section is brought into view once it is listed.
    @State private var scrollRequest: String?
    @State private var knownSubscriptions: Set<String>?
    @State private var deleteTarget: TileDeleteRequest?
    @State private var deleteProblem: String?

    private struct TileDeleteRequest {
        var name: String
        var message: String
    }
    /// The shell owns the search field and its text (see `ContentView.shellSearch`).
    private var query: String {
        get { nav.nodesQuery }
        nonmutating set { nav.nodesQuery = newValue }
    }

    private var shownGroups: (groups: [GroupSnapshot], isLive: Bool) {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
        guard !shown.isLive, !controller.isFixture, !controller.configuration.localSources.isEmpty else { return shown }
        return (LocalNodeIndex.reconcile(shown.groups, local: controller.savedLocalNames(), profile: controller.configuration.profile), false)
    }

    private var group: GroupSnapshot? {
        let name = role == .home ? CoreDefaults.selectGroup : nav.nodesGroup
        return shownGroups.groups.first { $0.name == name }
    }

    var body: some View {
        let group = group
        // Remembered groups (Rabbo off, or the core still starting) have no delays to show or to measure.
        let isLive = shownGroups.isLive
        let list = controller.nodeList
        let subSections = controller.subscriptionSections
        let protocols = NodeProtocolIndex(manual: list, subscriptions: subSections)
        let rows = group.map { $0.rows + (role == .home ? list.skippedRows(besides: $0.rows) : []) } ?? []
        let shown = protocols.filter(rows, query: query)
        let inspectedManual = nav.inspectedNode.flatMap(list.entry(named:))
        let inspectedSubscribed = nav.inspectedNode.flatMap { id in subSections.flatMap(\.nodes).first { $0.id == id } }
        let hasInspected = inspectedManual != nil || inspectedSubscribed != nil
        let defaultInspectTarget = (group?.currentNode ?? group?.current).flatMap { canInspect($0, list: list, sections: subSections) ? $0 : nil }
        VStack(spacing: 0) {
            if role == .members, let group {
                header(group)
            } else if role == .home, let error = nodes.actionError {
                // A switch the core did not take: next to the tiles it was made on, in grey (the selection is back on what the core uses).
                Text(error.inAppLanguage).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 20).padding(.top, 8)
            }
            if let group, group.availability != .available || group.rows.isEmpty {
                unavailableGroup(group).frame(maxHeight: .infinity)
            } else if group != nil, shown.isEmpty {
                NodesSearchEmptyState(query: query) { query = "" }
            } else {
                // Without a group the grid stays, empty: it is the kept one, ready for the next group.
                NodeTileGrid(sections: tileSections(all: rows, shown: shown, protocols: protocols, isLive: isLive),
                             context: NodeTileContext(group: group?.name ?? "", isChoosable: group?.kind.isManual == true, isLive: isLive),
                             actions: tileActions(in: group, isLive: isLive), topPadding: role == .home ? 20 : 2, query: query,
                             sourceAccessory: { sourceAccessory(for: $0) }, scrollRequest: $scrollRequest)
                    .id(group?.name)
                    .accessibilityHidden(!isActive)
            }
        }
        .frame(minWidth: 320)
        .inspector(isPresented: Binding(get: { isActive && nav.showsNodeInspector && hasInspected },
                                        set: { if isActive { nav.showsNodeInspector = $0 } })) {
            if let single = inspectedManual {
                NodeInspector(entry: single, onDelete: { requestDelete(single.name, list: list) },
                              onCopy: { copyLink(single.name, list: list) }, onRenamed: { nav.inspectedNode = $0 })
                    .id(single.name)
                    .scrollContentBackground(.hidden)
                    .paneTint()
                    .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
            } else if let subscribed = inspectedSubscribed {
                SubscriptionNodeInspector(node: subscribed)
                    .id(subscribed.id)
                    .scrollContentBackground(.hidden)
                    .paneTint()
                    .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
            }
        }
        // ⌘V works on the tiles as on the table (AN1).
        .onPasteCommand(of: [.plainText]) { nav.receivePaste($0, canAddSubscription: controller.canEditPolicies) }
        .onChange(of: nav.nodesGroup) { if !query.isEmpty { query = "" } }
        .sheet(item: $chainTarget) { ChainEntrySheet(landing: $0.id, current: controller.chainEntries[$0.id]) }
        .subscriptionActions($subscriptionActions, isActive: isActive)
        .alert("删除 \(deleteTarget?.name ?? "")？",
               isPresented: Binding(get: { deleteTarget != nil }, set: { if !$0 { deleteTarget = nil } }),
               presenting: deleteTarget) { target in
            Button("删除", role: .destructive) { confirmDelete(target.name) }
            Button("取消", role: .cancel) {}
        } message: { target in
            if !target.message.isEmpty { Text(target.message) }
        }
        .alert("操作未完成", isPresented: Binding(get: { isActive && deleteProblem != nil }, set: { if !$0 { deleteProblem = nil } })) {
            Button("好") {}
        } message: {
            Text(deleteProblem?.inAppLanguage ?? "")
        }
        .task(id: isActive) {
            guard isActive else { scrollRequest = nil; return }
            if let group { openRequestedChainSheet(in: group) }
        }
        .onChange(of: controller.subscriptions.map(\.id), initial: true) { _, ids in noteAdded(Set(ids)) }
        .toolbar {
            NodesToolbar(isActive: isActive, offersTiles: role == .home, test: testAction(for: group, isLive: isLive), isTesting: nodes.isTesting,
                         inspector: .init(isDisabled: !hasInspected && defaultInspectTarget == nil) {
                             if nav.showsNodeInspector && hasInspected {
                                 nav.showsNodeInspector = false
                             } else if hasInspected, let target = nav.inspectedNode {
                                 nav.selectedNodes = [target]
                                 nav.showsNodeInspector = true
                             } else if let target = defaultInspectTarget {
                                 nav.inspectedNode = target
                                 nav.selectedNodes = [target]
                                 nav.showsNodeInspector = true
                             }
                         }).hidden(!isActive)
        }
    }

    private func testAction(for group: GroupSnapshot?, isLive: Bool) -> (() -> Void)? {
        guard isLive, let group, group.rows.contains(where: \.isTestable) else { return nil }
        let api = controller.controllerAPI
        return { Task { await nodes.testMembers(of: group.name, api: api) } }
    }

    /// The way back to the page, the group's name and (for automatic groups) a quiet summary; full timing facts stay in the tooltip.
    private func header(_ group: GroupSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                // The window's title already says 节点: the way back is the chevron, then the group's name.
                Button { nav.nodesGroup = nil } label: {
                    Image(systemName: "chevron.left").font(.system(size: 13, weight: .semibold))
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.accentColor)
                .help("回到节点")
                .accessibilityLabel("回到节点")
                Text(ProxyTypeLabel.displayName(group.name)).font(.title3).fontWeight(.semibold).textSelection(.enabled)
                    .help([group.kind.label, typeHelp(group)].compactMap { $0 }.joined(separator: "\n"))
                if let summary = groupSummary(group) {
                    Text(summary)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(typeHelp(group) ?? group.kind.label)
                }
                Spacer()
            }
            if let error = nodes.actionError {
                // Next to the button that failed, in grey.
                Text(error.inAppLanguage).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 4)
    }

    private func groupSummary(_ group: GroupSnapshot) -> String? {
        let settings = controller.configuration.profile?.groups.first { $0.name == group.name }
        switch group.kind {
        case .selector:
            return nil
        case .urlTest:
            let seconds = settings?.interval.flatMap { $0 > 0 ? $0 : nil } ?? 300
            return String(localized: "每 \(seconds) 秒测速")
        case .fallback:
            return String(localized: "故障转移")
        }
    }

    /// The type tag's tooltip: the timing facts, and for a group with nothing to show what it was built from.
    private func typeHelp(_ group: GroupSnapshot) -> String? {
        let settings = controller.configuration.profile?.groups.first { $0.name == group.name }
        var lines = [group.kind.typeHelp(interval: settings?.interval, tolerance: settings?.tolerance)].compactMap { $0 }
        if group.availability != .available, let settings {
            if let filter = settings.filter { lines.append(String(localized: "按名称筛选：\(filter)")) }
            if let exclude = settings.excludeFilter { lines.append(String(localized: "排除名称：\(exclude)")) }
            if !settings.sources.isEmpty { lines.append(String(localized: "来源：\(sourceNames(settings.sources).listed)")) }
        }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    private func unavailableGroup(_ group: GroupSnapshot) -> some View {
        ContentUnavailableView {
            Label(group.availability == .notLoaded ? "策略组尚未加载" : "没有可用节点", systemImage: "tray")
        } description: {
            if group.availability != .notLoaded { Text("流量会被拦截") }
        } actions: {
            Button("添加订阅…") { nav.subscriptionSheet = SubscriptionSheetRequest() }.disabled(!controller.canEditPolicies)
            Button("粘贴链接…") { nav.showAddNodes() }.disabled(!controller.canEditPolicies)
        }
    }

    /// The facts and actions of a source section's header: a subscription's, or only the node count for 手动添加 and an imported file.
    private func sourceAccessory(for section: NodeTileSections.Section) -> SourceHeaderAccessory {
        guard let row = controller.subscriptionRows.first(where: { $0.id == section.key }) else {
            return SourceHeaderAccessory(help: String(localized: "\(section.tiles.count) 个节点"))
        }
        let refreshing = controller.refreshingSubscriptions.contains(row.id)
        let actions = { SubscriptionActionButtons(row: row, refreshing: refreshing, state: $subscriptionActions) }
        return SourceHeaderAccessory(
            help: SubscriptionHelp.text(row, isServing: controller.isCoreServing(visible: pageIsActive)),
            trailing: AnyView(HStack(spacing: 8) {
                if refreshing { ProgressView().controlSize(.small) }
                // The figures without a bar: a bar turning orange near the quota would be a second coloured value (MW1).
                SubscriptionTrailing(row: row)
                RowActionsMenu(name: row.name) { actions() }
            }),
            contextMenu: AnyView(actions()))
    }

    /// A subscription that was not there before: the page brings its section into view when it has one.
    private func noteAdded(_ ids: Set<String>) {
        defer { knownSubscriptions = ids }
        guard isActive, let known = knownSubscriptions, let added = ids.subtracting(known).first else { return }
        scrollRequest = added
    }

    private func sourceNames(_ ids: [String]) -> [String] {
        ids.map { id in
            controller.subscriptions.first { $0.id == id }?.name ??
                controller.localSources.first { $0.id == id }?.shownName ?? String(localized: "已移除的来源")
        }
    }

    /// `--show chain-sheet` (design review): opens the sheet for the first chained node, or the first node that can have one.
    private func openRequestedChainSheet(in group: GroupSnapshot) {
        guard LaunchOptions.show == "chain-sheet", chainTarget == nil else { return }
        let name = group.rows.first { controller.chainEntries[$0.name] != nil }?.name ?? group.rows.first { nodes.chainOptions(for: $0.name)?.isOffered == true }?.name
        chainTarget = name.map(ChainTarget.init)
    }

    /// The tiles of the group: the specials first, the nodes split by source when there are several, else by region when there are many (UX11, UX13). Delays are shown only for
    /// the running core's.
    private func tileSections(all: [NodeRow], shown: [NodeRow], protocols: NodeProtocolIndex, isLive: Bool) -> [NodeTileSections.Section] {
        let groups = shownGroups.groups
        let make = { (rows: [NodeRow]) in rows.map { NodeTile.make($0, groups: groups, protocols: protocols, showsDelay: isLive) } }
        // The 全部节点 table's order: the user's own nodes, then the subscriptions as configured.
        let sourceOrder = [NodeTileSections.manualSourceID] + controller.subscriptionSections.map(\.id)
        return NodeTileSections.make(all: make(all), shown: make(shown), sourceOrder: sourceOrder)
    }

    private func tileActions(in group: GroupSnapshot?, isLive: Bool) -> NodeTileActions {
        NodeTileActions(
            choose: { name in
                if controller.nodeList.entry(named: name)?.unsupported != nil {
                    // Not a member the core can use: its details say why.
                    nav.showsNodeInspector = true
                } else if let group, group.kind.isManual { chooseMember(name, in: group.name, isLive: isLive, nodes: nodes, controller: controller) }
                if nav.showsNodeInspector, canInspect(name, list: controller.nodeList, sections: controller.subscriptionSections) {
                    nav.inspectedNode = name
                    nav.selectedNodes = [name]
                }
            },
            open: { name in if shownGroupNames.contains(name) { nav.nodesGroup = name } },
            offersChain: { nodes.chainOptions(for: $0)?.isOffered == true },
            chain: { chainTarget = ChainTarget(id: $0) },
            offersEdit: { controller.canEditPolicies && controller.nodeList.canEdit($0) },
            edit: { nav.nodeForm = NodeFormRequest(editing: $0) },
            offersDetails: { name in canInspect(name, list: controller.nodeList, sections: controller.subscriptionSections) },
            showDetails: { name in
                nav.inspectedNode = name
                nav.selectedNodes = [name]
                nav.showsNodeInspector = true
            },
            offersDelete: { controller.canEditPolicies && controller.nodeList.entry(named: $0) != nil },
            delete: { requestDelete($0, list: controller.nodeList) },
            nodeMenu: { name in
                let manual = controller.nodeList.entry(named: name) != nil
                return AnyView(Group {
                    if isLive {
                        Button("测速") { Task { await nodes.testNodes([name], api: controller.controllerAPI) } }
                    }
                    if controller.canEditPolicies {
                        SourceNodeMenu(name: name, manual: manual, profile: controller.configuration.profile, details: false) {
                            nav.sourceNode = $0
                        }
                        if manual { Button("重命名…") { nav.nodeRename = .init(id: name) } }
                    }
                })
            })
    }

    private func canInspect(_ name: String, list: NodeList, sections: [SubscriptionNodeSection]) -> Bool {
        list.entry(named: name) != nil || sections.contains { $0.nodes.contains { $0.id == name } }
    }

    private func copyLink(_ name: String, list: NodeList) {
        let text = list.links(of: [name])
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func requestDelete(_ name: String, list: NodeList) {
        guard list.entry(named: name) != nil, controller.canEditPolicies else { return }
        guard !controller.subscriptions.isEmpty || !controller.localSources.isEmpty || list.nodes.contains(where: { $0.name != name }) else {
            deleteProblem = NodeEdit.keepOneNode
            return
        }
        let found = NodeReferences.find([name], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                                        profile: controller.configuration.profile)
        let sentences = found.deletionSentences(multiple: false)
        deleteTarget = TileDeleteRequest(name: name, message: sentences.joined(separator: "\n"))
    }

    private func confirmDelete(_ name: String) {
        Task {
            let message = await controller.deleteNodes([name])
            if message == nil {
                nav.selectedNodes.remove(name)
                if nav.inspectedNode == name {
                    nav.inspectedNode = nil
                    nav.showsNodeInspector = false
                }
            }
            deleteProblem = message
        }
    }

    private var shownGroupNames: Set<String> { Set(shownGroups.groups.map(\.name)) }
}

/// Picks a member of a select group. Running: the live switch. Otherwise (UX10) the remembered choice, which the next start hands
/// to the core.
@MainActor func chooseMember(_ name: String, in group: String, isLive: Bool, nodes: NodeStore, controller: ProxyController) {
    if isLive {
        nodes.switchTo(name, in: group, api: controller.controllerAPI)
    } else if controller.canEditPolicies, nodes.chooseRemembered(name, in: group) {
        controller.setPendingSelection(group: group, member: name)
    }
}

/// Shared by the two node tables, with a clear way to restore the full list.
struct NodesSearchEmptyState: View {
    let query: String
    let clear: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label("没有符合的节点", systemImage: "magnifyingglass")
        } description: {
            Text("未找到与「\(query)」匹配的节点")
        } actions: {
            Button("清除搜索", action: clear)
        }
    }
}

/// Monospaced delay: fast green, normal in the text colour, slow and timeout orange (owner, 2026-11-08: grey read too dim); also used by
/// the menu bar panel. The normal level is the hierarchical primary, so on a selected tile it takes the tile's text tone.
/// An outdated delay (`DelayFreshness`) is grey whatever its level, and the tooltip says when it was measured.
struct DelayText: View {
    let state: DelayState
    var outdatedAt: Date? = nil
    /// On the menu bar panel's accent selection fill every colour but white would be unreadable.
    @Environment(\.menuRowHighlighted) private var onSelection
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        if let outdatedAt {
            figure.help("测速时间：\(MeasuredText.format(outdatedAt))")
        } else {
            figure
        }
    }

    @ViewBuilder private var figure: some View {
        if let text = state.text {
            Text(text)
                .monospacedDigit()
                .foregroundStyle(onSelection ? AnyShapeStyle(Color.white.opacity(0.75)) : style)
        } else {
            ProgressView().controlSize(.small)
        }
    }

    private var style: AnyShapeStyle {
        if outdatedAt != nil { return AnyShapeStyle(.secondary) }
        switch state.level {
        case .fast: return AnyShapeStyle(DelayColors.fast(scheme))
        case .normal: return AnyShapeStyle(.primary)
        case .slow, .timeout: return AnyShapeStyle(DelayColors.slow(scheme))
        }
    }
}

/// The two delay colours, the same values as the iPhone app's: the system green and orange read at about 2:1 on a light window
/// and 1.7:1 on the selected tile's fill; these keep 4.5:1 on both.
enum DelayColors {
    static func fast(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0x71 / 255, green: 0xD6 / 255, blue: 0x9B / 255) : Color(red: 0x06 / 255, green: 0x70 / 255, blue: 0x35 / 255)
    }

    static func slow(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0xFF / 255, green: 0xB3 / 255, blue: 0x6F / 255) : Color(red: 0x9C / 255, green: 0x46 / 255, blue: 0x00 / 255)
    }
}

/// 策略组…: every group the core lists with its type and current member. A row opens the group's members; a group the owner made
/// or imported can be deleted here (the seven service groups and the two built-in ones stay). Groups are no longer part of the
/// everyday path, so this is where an older profile's region groups and a Clash import's groups are found.
struct PolicyGroupsSheet: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.dismiss) private var dismiss
    @Environment(\.pageIsActive) private var pageIsActive

    @State private var deleting: String?
    @State private var problem: Problem?

    private struct Problem: Identifiable {
        let id = UUID()
        let title: String
        let message: String
    }

    private var rows: [PolicyGroupList.Row] {
        PolicyGroupList.rows(visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive)).groups,
                             profile: controller.configuration.profile)
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    ForEach(rows) { row in
                        HStack(spacing: 8) {
                            Button { open(row) } label: {
                                HStack(spacing: 8) {
                                    Text(ProxyTypeLabel.displayName(row.name)).lineLimit(1).layoutPriority(1)
                                    Spacer(minLength: 8)
                                    Text(row.kind).foregroundStyle(.secondary)
                                    Text(row.current.map(NodeFlag.prefixed) ?? "—").foregroundStyle(.secondary).lineLimit(1)
                                        .truncationMode(.middle).frame(maxWidth: 140, alignment: .trailing)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .disabled(row.isEmpty)
                            RowActionsMenu(name: row.name) {
                                Button("打开") { open(row) }.disabled(row.isEmpty)
                                if row.isDeletable {
                                    Divider()
                                    Button("删除…", role: .destructive) { requestDelete(row.name) }
                                }
                            }
                        }
                    }
                } header: {
                    SectionHeader(String(localized: "策略组"))
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(minWidth: 420, idealWidth: 480, maxWidth: .infinity, minHeight: 320, idealHeight: 420, maxHeight: .infinity)
        .alert(problem?.title ?? "", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } }), presenting: problem) { _ in
            Button("好") {}
        } message: { problem in
            Text(problem.message.inAppLanguage)
        }
        .alert("删除 \(deleting ?? "")？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
               presenting: deleting) { name in
            Button("删除", role: .destructive) { delete(name) }
            Button("取消", role: .cancel) {}
        } message: { name in
            Text(references(to: name).deletionSentences(multiple: false, ofGroup: true).joined(separator: "\n"))
        }
    }

    private func open(_ row: PolicyGroupList.Row) {
        dismiss()
        nav.showGroup(row.name)
    }

    private func references(to name: String) -> NodeReferences {
        NodeReferences.find([name], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                            profile: controller.configuration.profile)
    }

    /// Refused before anything is saved when a rule or another group depends on it (`ProfileGroupEdit.refusal`).
    private func requestDelete(_ name: String) {
        guard controller.canEditPolicies else { return }
        if let message = ProfileGroupEdit.refusal(deleting: name, from: controller.configuration) {
            problem = Problem(title: String(localized: "无法删除策略组"), message: message)
        } else {
            deleting = name
        }
    }

    private func delete(_ name: String) {
        guard let edited = ProfileGroupEdit.deleting(name, from: controller.configuration), let profile = edited.profile else { return }
        Task {
            if let message = await controller.saveRules(controller.configuration.rules, profile: profile) {
                problem = Problem(title: String(localized: "无法删除策略组"), message: message)
            }
        }
    }
}
