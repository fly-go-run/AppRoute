import SwiftUI
import UniformTypeIdentifiers

/// One row of the 全部节点 table: a node, or the single quiet row for lines that are no node.
private struct NodeTableRow: Identifiable {
    private static let unrecognisedPrefix = "\u{0}unrecognised-"

    static func unrecognisedID(_ line: Int) -> String { unrecognisedPrefix + String(line) }

    /// The line number of an `unrecognisedID`, nil for a node's id.
    static func unrecognisedLine(of id: String) -> Int? {
        id.hasPrefix(unrecognisedPrefix) ? Int(id.dropFirst(unrecognisedPrefix.count)) : nil
    }

    var id: String
    var name: String
    var protocolText: String
    var hostPort: String
    var delay: DelayState
    /// When `delay` was measured, only while it is outdated (`DelayFreshness`).
    var delayOutdatedAt: Date? = nil
    var note: ChainRules.Note?
    var isNode: Bool

    /// Sorting by delay: measured fast to slow, then unknown, then timeouts.
    var delayKey: Int {
        switch delay {
        case .milliseconds(let ms): return ms
        case .unknown, .testing: return Int.max - 1
        case .timeout, .failed, .unsupported: return Int.max
        }
    }
}

/// A delete waiting for the owner's answer.
private enum DeleteRequest: Identifiable {
    case nodes(Set<String>, message: String)
    case unrecognised(Set<Int>)

    var id: String {
        switch self {
        case .nodes(let names, _): return names.sorted().joined(separator: "\n")
        case .unrecognised: return "unrecognised"
        }
    }

    var title: String {
        switch self {
        case .nodes(let names, _): return names.count == 1 ? String(localized: "删除 \(names.first ?? "")？") : String(localized: "删除 \(names.count) 个节点？")
        case .unrecognised(let lines): return lines.count == 1 ? String(localized: "删除这一行？") : String(localized: "删除这 \(lines.count) 行？")
        }
    }

    var message: String {
        switch self {
        case .nodes(_, let message): return message
        case .unrecognised: return ""
        }
    }
}

/// 节点, the 全部节点 table: every stored node with its protocol, server and (while the core runs) delay. Double-click or Return
/// makes a node 节点选择's choice, the default exit, as clicking its tile does.
/// Works while Rabbo is off: the rows come from the stored share links, not from the core.
struct AllNodesDetail: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav

    @State private var sortOrder: [KeyPathComparator<NodeTableRow>] = []
    /// Counts the times the selected row is to be brought into view (显示详情, `--select-node`).
    @State private var revealToken = 0
    /// The shell owns the search field and its text (see `ContentView.shellSearch`).
    private var query: String {
        get { nav.nodesQuery }
        nonmutating set { nav.nodesQuery = newValue }
    }
    @State private var renaming: String?
    @State private var deleteRequest: DeleteRequest?
    @State private var chainTarget: ChainTarget?
    @State private var problem: String?
    let isActive: Bool
    /// The tiles can be switched to (节点选择 is listed).
    let offersTiles: Bool

    var body: some View {
        let list = controller.nodeList
        let sections = controller.subscriptionSections
        let rows = tableRows(list)
        let sectionRows = sections.map { ($0, subscriptionRows($0)) }
        let selectedIDs = nav.selectedNodes
        let selectedNames = selectedIDs.filter { NodeTableRow.unrecognisedLine(of: $0) == nil }
        let visibleNames = Set(rows.filter(\.isNode).map(\.id) + sectionRows.flatMap { $0.1.map(\.id) })
        let selectedSingleID = selectedNames.count == 1 && selectedIDs.count == 1 ? selectedNames.first.flatMap { visibleNames.contains($0) ? $0 : nil } : nil
        let singleID = selectedSingleID ?? (selectedIDs.isEmpty ? nav.inspectedNode.flatMap { visibleNames.contains($0) ? $0 : nil } : nil)
        let defaultInspectTarget = defaultInspectorNode(rows: rows, sections: sectionRows, visibleNames: visibleNames)
        let single = singleID.flatMap(list.entry(named:))
        let subscribed = singleID.flatMap { id in sections.flatMap(\.nodes).first { $0.id == id } }
        Group {
            if list.isEmpty && sections.isEmpty {
                if controller.subscriptions.isEmpty && controller.localSources.isEmpty {
                    NoNodesView()
                } else {
                    ContentUnavailableView {
                        Label("订阅还没有节点", systemImage: "server.rack")
                    } description: {
                        if let reason = controller.subscriptionRows.compactMap({ $0.status?.help }).first { Text(reason.inAppLanguage) }
                    } actions: {
                        Button("订阅…") { nav.showsSubscriptions = true }
                    }
                }
            } else if rows.isEmpty && sectionRows.allSatisfy({ $0.1.isEmpty }), !query.trimmingCharacters(in: .whitespaces).isEmpty {
                NodesSearchEmptyState(query: query) { query = "" }
            } else {
                table(rows, sections: sectionRows, list: list, selectedNames: selectedNames)
            }
        }
        .inspector(isPresented: Binding(get: { isActive && nav.showsNodeInspector && singleID != nil },
                                        set: { if isActive { nav.showsNodeInspector = $0 } })) {
            if let single {
                NodeInspector(entry: single, onDelete: { requestDelete([single.name], list: list) },
                              onCopy: { copy([single.name], list: list) }, onRenamed: { nav.inspectedNode = $0 })
                    .id(single.name)
                    .scrollContentBackground(.hidden)
                    .paneTint()
                    .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
            } else if let subscribed {
                SubscriptionNodeInspector(node: subscribed)
                    .id(subscribed.id)
                    .scrollContentBackground(.hidden)
                    .paneTint()
                    .inspectorColumnWidth(min: 240, ideal: 300, max: 420)
            }
        }
        .onChange(of: nav.selectedNodes) {
            guard isActive else { return }
            if nav.selectedNodes.count == 1, let id = nav.selectedNodes.first, NodeTableRow.unrecognisedLine(of: id) == nil {
                nav.inspectedNode = id
                nav.showsNodeInspector = true
            }
        }
        .onAppear {
            openRequestedInspector()
            if LaunchOptions.selectNode != nil { revealToken += 1 }
        }
        .onChange(of: nav.opensNodeInspector) { openRequestedInspector() }
        .onChange(of: isActive) {
            guard isActive, nav.showsNodeInspector, nav.selectedNodes.isEmpty,
                  let target = nav.inspectedNode, visibleNames.contains(target) else { return }
            nav.selectedNodes = [target]
            revealToken += 1
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if !query.trimmingCharacters(in: .whitespaces).isEmpty {
                Text("找到 \(visibleNames.count) 个节点")
                    .font(.subheadline).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(12)
            }
        }
        .sheet(item: $chainTarget) { ChainEntrySheet(landing: $0.id, current: controller.chainEntries[$0.id]) }
        .sheet(item: Binding(get: { renaming.map(RenameTarget.init) }, set: { renaming = $0?.id })) { RenameNodeSheet(name: $0.id) }
        .alert(deleteRequest?.title ?? "", isPresented: Binding(get: { deleteRequest != nil }, set: { if !$0 { deleteRequest = nil } }),
               presenting: deleteRequest) { request in
            Button("删除", role: .destructive) { confirm(request) }
            Button("取消", role: .cancel) {}
        } message: { request in
            if !request.message.isEmpty { Text(request.message) }
        }
        // Only the page on screen presents it: `nodes.actionError` is shared with the group's detail.
        .alert("操作未完成", isPresented: Binding(get: { isActive && (problem != nil || nodes.actionError != nil) }, set: {
            if !$0 { problem = nil; nodes.dismissActionError() }
        })) {
            Button("好") {}
        } message: {
            Text((problem ?? nodes.actionError ?? "").inAppLanguage)
        }
        .toolbar {
            let canToggleInspector = singleID != nil || (selectedIDs.isEmpty && defaultInspectTarget != nil)
            NodesToolbar(isActive: isActive, offersTiles: offersTiles, test: testAction(list: list, sections: sections),
                         inspector: list.isEmpty && sections.isEmpty ? nil : .init(isDisabled: !canToggleInspector) {
                             if nav.showsNodeInspector && singleID != nil {
                                 nav.showsNodeInspector = false
                             } else if let id = singleID {
                                 nav.inspectedNode = id
                                 if nav.selectedNodes.isEmpty { nav.selectedNodes = [id]; revealToken += 1 }
                                 nav.showsNodeInspector = true
                             } else if selectedIDs.isEmpty, let target = defaultInspectTarget {
                                 nav.inspectedNode = target
                                 nav.selectedNodes = [target]
                                 nav.showsNodeInspector = true
                                 revealToken += 1
                             }
                         })
        }
    }

    private func testAction(list: NodeList, sections: [SubscriptionNodeSection]) -> (() -> Void)? {
        guard isServing, !(list.nodes.isEmpty && sections.isEmpty) else { return nil }
        let api = controller.controllerAPI
        let names = list.nodes.filter { $0.unsupported == nil }.map(\.name) + sections.flatMap { $0.nodes.map(\.id) }
        return { Task { await nodes.testNodes(names, api: api) } }
    }

    private struct RenameTarget: Identifiable { let id: String }

    /// Delays and the 测速 button only while this detail is the one shown: the kept 全部节点 behind a group's members does not
    /// redraw its table when the core starts or stops (PERF5).
    private var isServing: Bool { isActive && controller.isCoreServing(visible: pageIsActive) }

    /// 显示详情 on a tile selected the node before this table existed or while it showed another selection.
    private func openRequestedInspector() {
        guard nav.opensNodeInspector else { return }
        nav.opensNodeInspector = false
        if nav.selectedNodes.count == 1, let id = nav.selectedNodes.first {
            nav.inspectedNode = id
            nav.showsNodeInspector = true
            revealToken += 1
        }
    }

    /// Fallback target for the toolbar inspector button when no row is selected: current exit node, else the first visible node.
    private func defaultInspectorNode(rows: [NodeTableRow], sections: [(SubscriptionNodeSection, [NodeTableRow])],
                                      visibleNames: Set<String>) -> String? {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
        if let group = shown.groups.first(where: { $0.name == CoreDefaults.selectGroup }),
           let current = group.currentNode ?? group.current, visibleNames.contains(current) {
            return current
        }
        return rows.first(where: \.isNode)?.id ?? sections.lazy.flatMap(\.1).first?.id
    }

    // MARK: Content

    private func table(_ rows: [NodeTableRow], sections: [(SubscriptionNodeSection, [NodeTableRow])], list: NodeList,
                       selectedNames: Set<String>) -> some View {
        // Keep latency next to the name so it remains visible beside the inspector; the inspector also shows the full
        // server, protocol and latency when the trailing columns need horizontal scrolling.
        Table(of: NodeTableRow.self, selection: Bindable(nav).selectedNodes, sortOrder: $sortOrder) {
            TableColumn("名称", value: \.name) { row in nameCell(row) }
                .width(min: 130, ideal: 170)
            if isServing {
                TableColumn("延迟", value: \.delayKey) { row in
                    if row.isNode { NodeDelayCell(state: row.delay, outdatedAt: row.delayOutdatedAt, note: row.note) }
                }
                .width(min: 56, ideal: 64, max: 80)
                .alignment(.numeric)
            }
            TableColumn("协议", value: \.protocolText) { row in
                Text(row.protocolText).foregroundStyle(.secondary).lineLimit(1)
            }
            .width(min: 70, ideal: 96, max: 130)
            // The room that is left: `host:port` in full (UX10), shortened in the middle only when the window is narrow.
            TableColumn("服务器", value: \.hostPort) { row in
                Text(row.hostPort).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            .width(min: 150, ideal: 200)
        } rows: {
            if sections.isEmpty {
                ForEach(rows) { TableRow($0) }
            } else {
                // Beside subscriptions the stored nodes say where they come from.
                if !rows.isEmpty { Section("手动添加") { ForEach(rows) { TableRow($0) } } }
            }
            // One section per subscription, read-only: the nodes are the source's, so no rename, delete or link.
            ForEach(sections, id: \.0.id) { section, subscriptionRows in
                if !subscriptionRows.isEmpty { Section(section.name) {
                    ForEach(subscriptionRows) { TableRow($0) }
                } }
            }
        }
        .alternatingRowBackgrounds(.disabled)
        .scrollContentBackground(.hidden)
        .background(CalmTheme.canvas)
        .accessibilityHidden(!isActive)
        .background(RevealTableRow(index: revealIndex(rows: rows, sections: sections), token: revealToken))
        .contextMenu(forSelectionType: String.self) { ids in
            menu(ids, list: list)
        } primaryAction: { ids in
            // The same primary action for manual and subscribed rows (rename remains explicit in the menu): the node becomes the
            // default exit, as its tile does on the page; the inspector opens with the selection.
            if ids.count == 1, let name = ids.first, NodeTableRow.unrecognisedLine(of: name) == nil {
                nav.selectedNodes = ids
                nav.inspectedNode = name
                nav.showsNodeInspector = true
                useAsExit(name)
            }
        }
        .onCopyCommand {
            let links = list.links(of: selectedNames)
            guard !links.isEmpty else { return [] }
            return [NSItemProvider(object: links as NSString)]
        }
        // A paste the owner made (Edit > Paste, or ⌘V); the pasteboard is never read otherwise.
        .onPasteCommand(of: [.plainText]) { nav.receivePaste($0, canAddSubscription: controller.canEditPolicies) }
        .onDeleteCommand { requestDelete(selectedNames, list: list) }
        .onKeyPress(keys: [.delete]) { press in
            guard press.modifiers.contains(.command), !selectedNames.isEmpty else { return .ignored }
            requestDelete(selectedNames, list: list)
            return .handled
        }
    }

    /// The selected node's row in the table (its group rows counted), for 显示详情 to bring into view.
    private func revealIndex(rows: [NodeTableRow], sections: [(SubscriptionNodeSection, [NodeTableRow])]) -> Int? {
        guard nav.selectedNodes.count == 1, let id = nav.selectedNodes.first else { return nil }
        return TableRowOrder.index(of: id, manual: rows.map(\.id), sections: sections.map { $0.1.map(\.id) })
    }

    private func nameCell(_ row: NodeTableRow) -> some View {
        HStack(spacing: 4) {
            if row.isNode {
                NodeNameCell(name: row.name, note: row.note, showsProblem: !isServing, exitHelp: exitHelp(for: row.id))
                if !isServing, row.delay.isUnsupported {
                    Spacer(minLength: 4)
                    NodeDelayCell(state: row.delay, note: nil)
                }
            } else {
                Text(row.name).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    private func tableRows(_ list: NodeList) -> [NodeTableRow] {
        let serving = isServing
        let needle = query.trimmingCharacters(in: .whitespaces)
        var rows = list.nodes.map { entry in
            NodeTableRow(id: entry.name, name: entry.name, protocolText: entry.protocolLabel, hostPort: entry.hostPort,
                         delay: entry.unsupported ?? (serving ? nodes.delay(of: entry.name) : .unknown),
                         delayOutdatedAt: serving ? nodes.delayOutdatedAt(of: entry.name) : nil, note: serving ? nodes.chainNotes[entry.name] : nil,
                         isNode: true)
        }
        if !needle.isEmpty {
            rows = rows.filter { [$0.name, $0.hostPort, $0.protocolText].contains { $0.localizedCaseInsensitiveContains(needle) } }
        }
        rows.sort(using: sortOrder)
        // Lines that are no node, one row each, after the nodes: only the scheme is shown, never the rest of the line.
        if needle.isEmpty {
            rows += list.unrecognisedLines.map {
                NodeTableRow(id: NodeTableRow.unrecognisedID($0.id), name: $0.label, protocolText: $0.scheme ?? "", hostPort: "", delay: .unknown,
                             note: nil, isNode: false)
            }
        }
        return rows
    }

    private func subscriptionRows(_ section: SubscriptionNodeSection) -> [NodeTableRow] {
        let serving = isServing
        let needle = query.trimmingCharacters(in: .whitespaces)
        var rows = section.nodes.map { node in
            NodeTableRow(id: node.id, name: node.name, protocolText: node.protocolLabel, hostPort: node.hostPort,
                         delay: serving ? nodes.delay(of: node.id) : .unknown,
                         delayOutdatedAt: serving ? nodes.delayOutdatedAt(of: node.id) : nil, note: serving ? nodes.chainNotes[node.id] : nil, isNode: true)
        }
        if !needle.isEmpty { rows = rows.filter { [$0.name, $0.hostPort, $0.protocolText].contains { $0.localizedCaseInsensitiveContains(needle) } } }
        rows.sort(using: sortOrder)
        return rows
    }

    // MARK: Menu and actions

    @ViewBuilder private func menu(_ ids: Set<String>, list: NodeList) -> some View {
        let names = ids.filter { NodeTableRow.unrecognisedLine(of: $0) == nil }
        let lines = Set(ids.compactMap(NodeTableRow.unrecognisedLine(of:)))
        if names.isEmpty {
            if !lines.isEmpty {
                Button("删除…") { deleteRequest = .unrecognised(lines) }
            }
        } else {
            let isLocal = names.allSatisfy { list.entry(named: $0) != nil }
            if isServing {
                Button("测速") {
                    let api = controller.controllerAPI
                    let tested = Array(names)
                    Task { await nodes.testNodes(tested, api: api) }
                }
            }
            if names.count == 1, let name = names.first {
                Button("查看详情") {
                    nav.inspectedNode = name
                    nav.selectedNodes = [name]
                    nav.showsNodeInspector = true
                }
                SourceNodeMenu(name: name, manual: isLocal, profile: controller.configuration.profile, details: false) {
                    nav.sourceNode = $0
                }.disabled(!controller.canEditPolicies)
                // Return does it too: the table's default action.
                if exitGroup(offering: name) != nil { Button("使用此节点") { useAsExit(name) }.keyboardShortcut(.return, modifiers: []) }
                // Absent, not disabled, when there is nothing to offer (a UDP-based node, no entry left).
                if nodes.chainOptions(for: name)?.isOffered == true {
                    Button("链式代理…") { chainTarget = ChainTarget(id: name) }
                }
                if isLocal {
                    if list.canEdit(name) { Button("编辑…") { nav.nodeForm = NodeFormRequest(editing: name) }.disabled(!controller.canEditPolicies) }
                    Button("重命名…") { renaming = name }
                    Button("替换链接…") { nav.addNodes = AddNodesRequest(replacing: name) }
                }
            }
            if isLocal {
                Button("拷贝分享链接") { copy(names, list: list) }
                Divider()
                Button("删除…") { requestDelete(names, list: list) }
            }
        }
    }

    /// The checkmark's tooltip for the node 节点选择 resolves to (its own choice, or the node 自动选择 or a group picked); nil for the rest.
    private func exitHelp(for id: String) -> String? {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
        guard let group = shown.groups.first(where: { $0.name == CoreDefaults.selectGroup }), let node = group.currentNode ?? group.current,
              node == id else { return nil }
        return group.current == node ? String(localized: "节点选择 当前使用") : String(localized: "\(ProxyTypeLabel.displayName(group.current ?? CoreDefaults.selectGroup)) 当前使用")
    }

    /// 节点选择, when it lists the node (the core, or what it listed last while Rabbo is off).
    private func exitGroup(offering name: String) -> (group: GroupSnapshot, isLive: Bool)? {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
        guard let group = shown.groups.first(where: { $0.name == CoreDefaults.selectGroup }), group.kind.isManual,
              group.rows.contains(where: { $0.name == name }) else { return nil }
        return (group, shown.isLive)
    }

    /// Makes the node 节点选择's choice: the same switch as its tile (live, or kept for the next start while Rabbo is off).
    private func useAsExit(_ name: String) {
        guard let (group, isLive) = exitGroup(offering: name) else { return }
        chooseMember(name, in: group.name, isLive: isLive, nodes: nodes, controller: controller)
    }

    /// The owner's own action: the links go to the pasteboard (written, never read).
    private func copy(_ names: Set<String>, list: NodeList) {
        let text = list.links(of: names)
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func requestDelete(_ selected: Set<String>, list: NodeList) {
        // Only the stored share links can be deleted here; a subscription's nodes go with the subscription.
        let names = selected.filter { list.entry(named: $0) != nil }
        guard !names.isEmpty, controller.canEditPolicies else { return }
        // The core takes no configuration without a node source: refuse before anything is saved.
        guard !controller.subscriptions.isEmpty || !controller.localSources.isEmpty || list.nodes.contains(where: { !names.contains($0.name) }) else {
            problem = NodeEdit.keepOneNode
            return
        }
        let found = NodeReferences.find(names, policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                                        profile: controller.configuration.profile)
        let sentences = found.deletionSentences(multiple: names.count > 1)
        deleteRequest = .nodes(names, message: sentences.joined(separator: "\n"))
    }

    private func confirm(_ request: DeleteRequest) {
        Task {
            let message: String?
            switch request {
            case .nodes(let names, _):
                message = await controller.deleteNodes(names)
                nav.selectedNodes.subtract(names)
                if let inspected = nav.inspectedNode, names.contains(inspected) {
                    nav.inspectedNode = nil
                    nav.showsNodeInspector = false
                }
            case .unrecognised(let lines):
                // Highest first: deleting a line moves the ones after it.
                var failure: String?
                for line in lines.sorted(by: >) { failure = await controller.deleteUnrecognisedLine(line) ?? failure }
                message = failure
                nav.selectedNodes = nav.selectedNodes.filter { NodeTableRow.unrecognisedLine(of: $0) == nil }
            }
            problem = message
        }
    }
}


/// Scrolls the table behind it so one row sits in the middle when `token` changes. A SwiftUI `Table` has no scroll-to; its
/// `NSTableView` is a sibling in the hosting tree and may not have its rows yet, so the attempt repeats a few times.
private struct RevealTableRow: NSViewRepresentable {
    let index: Int?
    let token: Int

    final class Coordinator { var done = 0 }

    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ view: NSView, context: Context) {
        guard token != context.coordinator.done, let index else { return }
        context.coordinator.done = token
        attempt(view, index: index, remaining: 10)
    }

    private func attempt(_ view: NSView, index: Int, remaining: Int) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak view] in
            guard let view, let window = view.window, let content = window.contentView else { return }
            let mine = view.convert(view.bounds, to: nil)
            for scroll in Self.scrollViews(in: content) {
                guard let table = scroll.documentView as? NSTableView,
                      scroll.convert(scroll.bounds, to: nil).contains(NSPoint(x: mine.midX, y: mine.midY)),
                      table.numberOfRows > index else { continue }
                let rect = table.rect(ofRow: index)
                let clip = scroll.contentView
                let top = rect.midY - clip.bounds.height / 2
                let lower = -scroll.contentInsets.top
                let upper = max(lower, table.bounds.height - clip.bounds.height + scroll.contentInsets.bottom)
                clip.scroll(to: NSPoint(x: clip.bounds.origin.x, y: min(max(lower, top), upper)))
                scroll.reflectScrolledClipView(clip)
                return
            }
            if remaining > 1 { attempt(view, index: index, remaining: remaining - 1) }
        }
    }

    private static func scrollViews(in view: NSView) -> [NSScrollView] {
        (view as? NSScrollView).map { [$0] } ?? view.subviews.flatMap(scrollViews(in:))
    }
}
