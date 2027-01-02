import SwiftUI
import UniformTypeIdentifiers

enum NodesRoute: Hashable {
    case group(String)
}

/// 节点: the main select group as small cards. 自动选择 and 直连 first, then the nodes one section per source (手动添加, each
/// subscription, each local source), then the other policy groups as a list. A subscription's and an imported file's actions
/// are in its title's ⋯ menu; a manual node's in its own context menu (手动添加 has no ⋯: each action has one entry). While
/// Rabbo is off the same tiles come from the groups the core listed last time (IUI2), without latency; a page that never ran
/// lists only what is saved: the manual nodes' names and the subscriptions, each with its ⋯.
struct NodesTabView: View {
    @Bindable var manager: IOSProxyManager
    /// Set by 概览's add buttons: open that form here.
    @Binding var addRequest: IOSAddAction?
    @State private var path: [NodesRoute] = []
    @State private var showAddLinksSheet = false
    @State private var showAddSubSheet = false
    /// The subscription whose 编辑… is open.
    @State private var editingSubscription: RoutingProfile.Subscription?
    @State private var nodeActions = IOSNodeActions()
    @State private var showFileImporter = false
    /// The source whose 删除… waits for its confirmation.
    @State private var pendingDeletion: SourceDeletion? = nil
    /// The manual line that is no node whose 删除… waits for its confirmation (`NodeList.UnrecognisedLine.id`).
    @State private var pendingLineDeletion: Int? = nil
    /// Why a source could not be deleted.
    @State private var deletionRefusal: String? = nil
    #if RABBO_REVIEW_DEMO
    @State private var demoShown = false
    #endif

    /// A subscription or an imported file waiting for 删除's confirmation, with the nodes that go with it.
    struct SourceDeletion: Equatable {
        enum Kind: Equatable { case subscription, local }
        var kind: Kind
        var source: IOSNodeSections.Source
        var members: [String]
    }

    private var subscriptions: [RoutingProfile.Subscription] { manager.state.profile?.subscriptions ?? [] }
    private var localSources: [RoutingProfile.LocalSource] { manager.state.profile?.localSources ?? [] }

    var body: some View {
        let groups = manager.shownGroups
        let primary: GroupSnapshot? = groups.first { $0.name == CoreDefaults.selectGroup } ?? groups.first
        let rows = primary?.rows ?? []
        let rowByName = Dictionary(rows.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        let topRows = Self.topRows(rows)
        let nodeList = manager.nodeDocument.nodeList
        // Lines of the manual links that are no node: rows of 手动添加 with their own 删除…, so none is left without a way out.
        let unrecognised = nodeList.unrecognisedLines
        let sections = IOSNodeSections.make(
            members: rows.filter { !$0.isGroup && ProxyTypeLabel.builtinName($0.name) == nil }.map(\.name),
            subscriptions: subscriptions.map { .init(id: $0.id, name: $0.name) },
            localSources: localSources.map { .init(id: $0.id, name: $0.shownName) },
            keepManual: !nodeList.nodes.isEmpty || !unrecognised.isEmpty
        )
        // A group shown as a tile (自动选择) opens from its tile's 查看成员, so the list does not repeat it.
        let tileGroups = Set(topRows.filter(\.isGroup).map(\.name))
        let others = groups.filter { $0.name != primary?.name && !tileGroups.contains($0.name) }
        let isEmpty = rows.isEmpty && sections.isEmpty
        let manual = IOSNodeEdits.manual(in: manager.nodeDocument)

        NavigationStack(path: $path) {
            ScrollViewReader { scroller in
                List {
                    if isEmpty {
                        Section {
                            IOSAddNodeButtons(action: perform)
                                .listRowBackground(Color.clear)
                                .listRowInsets(EdgeInsets(top: 40, leading: 0, bottom: 0, trailing: 0))
                        }
                    } else if let primary {
                        tileSections(primary: primary, topRows: topRows, rowByName: rowByName, sections: sections, groups: groups,
                                     manual: manual, unrecognised: unrecognised)
                    } else {
                        savedSections(manual: manual, unrecognised: unrecognised)
                    }

                    if !others.isEmpty {
                        Section {
                            ForEach(others, id: \.name) { group in
                                NavigationLink(value: NodesRoute.group(group.name)) {
                                    LabeledContent(IOSDisplay.outbound(group.name)) {
                                        // Remembered automatic groups have none: what they used last time is not a fact now.
                                        if let current = group.current {
                                            Text(IOSDisplay.outbound(current))
                                                .lineLimit(1)
                                        }
                                    }
                                }
                            }
                        } header: {
                            IOSSectionTitle(String(localized: "策略组"))
                        }
                        .id("groups")
                    }
                }
                .listStyle(.insetGrouped)
                .listSectionSpacing(IOSLayout.tileSectionSpacing)
                .environment(\.defaultMinListRowHeight, 0)
                .contentMargins(.horizontal, 16, for: .scrollContent)
                .iosTabContentTop()
                .navigationTitle("节点")
                .navigationDestination(for: NodesRoute.self) { route in
                    switch route {
                    case .group(let name): IOSGroupView(manager: manager, groupName: name)
                    }
                }
                .onAppear {
                    if manager.isRunning && manager.proxiesResponse == nil {
                        Task { await manager.refreshProxies() }
                    }
                    takeAddRequest()
                    showDemo(scroller)
                }
                .onChange(of: addRequest) { _, _ in takeAddRequest() }
                .toolbar {
                    if let primary, primary.rows.contains(where: \.isTestable) {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("测速") {
                                Task { await manager.testAllNodes(in: primary) }
                            }
                            .disabled(manager.isTestingNodes)
                        }
                    }
                    // The empty page has its two large buttons instead.
                    if !isEmpty {
                        ToolbarItem(placement: .topBarTrailing) {
                            Menu {
                                addMenuItems
                            } label: {
                                Label("添加", systemImage: "plus")
                            }
                        }
                    }
                }
                .refreshable {
                    await manager.refreshProxies()
                }
                .iosNodeActions(nodeActions, manager: manager)
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.rabboConfiguration, .json]
            ) { result in
                if case .success(let url) = result {
                    // Defer one runloop turn so UIKit finishes dismissing UIDocumentPickerViewController before presenting our sheet/alert.
                    Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(250))
                        manager.handleIncomingURL(url)
                    }
                }
            }
            .sheet(isPresented: $showAddLinksSheet) {
                AddLinksSheet(manager: manager)
            }
            .sheet(isPresented: $showAddSubSheet) {
                IOSSubscriptionSheet(manager: manager)
            }
            .sheet(item: $editingSubscription) { subscription in
                IOSSubscriptionSheet(manager: manager, editing: subscription)
            }
            .alert(
                "删除 \(pendingDeletion?.source.name ?? "")？",
                isPresented: Binding(get: { pendingDeletion != nil }, set: { if !$0 { pendingDeletion = nil } }),
                presenting: pendingDeletion
            ) { deletion in
                Button("删除", role: .destructive) { delete(deletion) }
                Button("取消", role: .cancel) {}
            } message: { deletion in
                let message = IOSNodeEdits.sourceDeletionMessage(members: deletion.members, in: manager.nodeDocument)
                if !message.isEmpty { Text(message) }
            }
            .alert(
                "删除这一行？",
                isPresented: Binding(get: { pendingLineDeletion != nil }, set: { if !$0 { pendingLineDeletion = nil } }),
                presenting: pendingLineDeletion
            ) { line in
                Button("删除", role: .destructive) { manager.deleteUnrecognisedLine(line) }
                Button("取消", role: .cancel) {}
            }
            .alert("无法删除", isPresented: Binding(get: { deletionRefusal != nil }, set: { if !$0 { deletionRefusal = nil } })) {
                Button("好", role: .cancel) {}
            } message: {
                Text(deletionRefusal?.inAppLanguage ?? "")
            }
            .alert(
                "无法切换节点",
                isPresented: Binding(get: { manager.selectError != nil }, set: { if !$0 { manager.selectError = nil } })
            ) {
                Button("好", role: .cancel) {}
            } message: {
                Text(manager.selectError?.inAppLanguage ?? "")
            }
        }
    }

    // MARK: - Sections

    /// Connected: the main group's tiles, 自动选择 and 直连 first, then one section per source.
    @ViewBuilder
    private func tileSections(primary: GroupSnapshot, topRows: [NodeRow], rowByName: [String: NodeRow],
                              sections: [IOSNodeSections.Section], groups: [GroupSnapshot], manual: IOSNodeEdits.Manual,
                              unrecognised: [NodeList.UnrecognisedLine]) -> some View {
        if !topRows.isEmpty {
            Section {
                IOSTileRows(ids: topRows.map(\.name)) { name in
                    if let row = rowByName[name] { tile(row, in: primary, groups: groups, manual: manual) }
                }
            }
        }

        ForEach(sections) { section in
            Section {
                IOSTileRows(ids: section.members) { name in
                    if let row = rowByName[name] { tile(row, in: primary, groups: groups, manual: manual) }
                }
                if section.kind == .manual { unrecognisedRows(unrecognised) }
            } header: {
                sectionTitle(section)
            }
        }
    }

    /// A manual line that is no node: what it is, its scheme when it has one (never the rest: it may hold a credential), and
    /// 删除… on a long press.
    @ViewBuilder
    private func unrecognisedRows(_ lines: [NodeList.UnrecognisedLine]) -> some View {
        ForEach(lines) { line in
            LabeledContent(line.label) {
                if let scheme = line.scheme { Text(scheme) }
            }
            .foregroundStyle(.secondary)
            .contextMenu {
                Button("删除…", systemImage: "trash", role: .destructive) { pendingLineDeletion = line.id }
            }
        }
    }

    /// Off and never run: what is saved, as a plain list. The manual nodes by name (the core reports latency and the selection once
    /// connected), then one row per subscription and local source.
    @ViewBuilder
    private func savedSections(manual: IOSNodeEdits.Manual, unrecognised: [NodeList.UnrecognisedLine]) -> some View {
        if !manager.nodeDocument.nodeList.nodes.isEmpty || !unrecognised.isEmpty {
            Section {
                // By the names the core will give them, so a rename or delete here names the node it means.
                ForEach(manager.nodeDocument.nodeList.nodes) { node in
                    Text(IOSDisplay.outbound(node.name))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .contextMenu {
                            IOSNodeMenuItems(manager: manager, actions: nodeActions, manual: manual, name: node.name)
                        }
                }
                unrecognisedRows(unrecognised)
            } header: {
                IOSSectionTitle(IOSNodeSections.manualTitle)
            }
        }
        if !subscriptions.isEmpty {
            Section {
                ForEach(subscriptions, id: \.id) { sub in
                    HStack(spacing: 8) {
                        Text(sub.name)
                            .lineLimit(1)
                        Spacer(minLength: 8)
                        subscriptionMenu(.init(id: sub.id, name: sub.name), members: [])
                            // The round ⋯ is taller than a line of text: keep these rows as tall as the others.
                            .padding(.vertical, -4)
                    }
                }
            } header: {
                IOSSectionTitle(String(localized: "订阅"))
            }
        }
        // An imported file is not a subscription: its own section, so the title above stays true.
        if !localSources.isEmpty {
            let names = manager.localIndex.names(in: manager.nodeDocument)
            Section {
                ForEach(localSources, id: \.id) { local in
                    let members = names.filter { $0.hasSuffix(" · " + local.id) }
                    HStack(spacing: 8) {
                        Text(local.shownName)
                            .lineLimit(1)
                        Spacer(minLength: 8)
                        localSourceMenu(.init(id: local.id, name: local.shownName), members: members)
                            .padding(.vertical, -4)
                    }
                    ForEach(members, id: \.self) { name in
                        Text(IOSDisplay.outbound(name)).frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                            .contextMenu {
                                IOSNodeMenuItems(manager: manager, actions: nodeActions, manual: manual, name: name)
                            }
                    }
                }
            } header: {
                IOSSectionTitle(String(localized: "导入的配置"))
            }
        }
    }

    // MARK: - Tiles

    /// 自动选择 and 直连 open the page, then any other group or built-in member of the main group.
    static func topRows(_ rows: [NodeRow]) -> [NodeRow] {
        let top = rows.filter { $0.isGroup || ProxyTypeLabel.builtinName($0.name) != nil }
        func rank(_ row: NodeRow) -> Int {
            if row.name == CoreDefaults.autoGroup { return 0 }
            if row.name == "DIRECT" { return 1 }
            return row.isGroup ? 2 : 3
        }
        return top.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element)
    }

    @ViewBuilder
    private func tile(_ row: NodeRow, in group: GroupSnapshot, groups: [GroupSnapshot], manual: IOSNodeEdits.Manual) -> some View {
        IOSSelectableTile(
            tile: IOSNodeTile(name: row.displayName, detail: Self.detail(row, proxies: manager.proxiesResponse, groups: groups),
                              isSelected: row.isCurrent),
            action: manager.tileAction(member: row.name, in: group)
        )
        .contextMenu {
            if row.isGroup, groups.contains(where: { $0.name == row.name }) {
                Button("查看成员", systemImage: "list.bullet") { path.append(.group(row.name)) }
            }
            if manager.isRunning, row.isTestable {
                Button("测速", systemImage: "speedometer") { Task { await manager.testDelay(of: row.name) } }
            }
            IOSNodeMenuItems(manager: manager, actions: nodeActions, manual: manual, name: row.name)
        }
    }

    /// A group member says which member it is on; a built-in says nothing; a node shows its latency. While off (no `proxies`)
    /// a remembered select group says its choice and an automatic one nothing (`groups`).
    static func detail(_ row: NodeRow, proxies: ProxiesResponse?, groups: [GroupSnapshot] = []) -> IOSNodeTile.Detail {
        if row.isGroup {
            let now = proxies.map { $0.proxies[row.name]?.now } ?? groups.first { $0.name == row.name }?.current
            guard let now else { return .none }
            return .member(IOSDisplay.outbound(now))
        }
        if ProxyTypeLabel.builtinName(row.name) != nil { return .none }
        return .delay(row.delay, isOutdated: row.delayOutdatedAt != nil)
    }

    // MARK: - Section titles

    @ViewBuilder
    private func sectionTitle(_ section: IOSNodeSections.Section) -> some View {
        switch section.kind {
        case .manual:
            IOSSectionTitle(section.title)
        case .subscription:
            IOSSectionTitle(title: section.title) {
                subscriptionMenu(.init(id: section.sourceID ?? "", name: section.title), members: section.members)
            }
        case .local:
            IOSSectionTitle(title: section.title) {
                localSourceMenu(.init(id: section.sourceID ?? "", name: section.title), members: section.members)
            }
        }
    }

    /// A subscription's ⋯: 更新 while connected, 编辑…, 删除… after a confirmation (the Mac's and Android's three).
    @ViewBuilder
    private func subscriptionMenu(_ source: IOSNodeSections.Source, members: [String]) -> some View {
        if manager.refreshingSubscriptionIDs.contains(source.id) {
            ProgressView()
                .controlSize(.small)
        }
        IOSMoreMenu {
            if manager.isRunning {
                Button("更新", systemImage: "arrow.clockwise") {
                    Task { await manager.refreshSubscription(id: source.id) }
                }
            }
            if let subscription = subscriptions.first(where: { $0.id == source.id }) {
                Button("编辑…", systemImage: "square.and.pencil") { editingSubscription = subscription }
            }
            Button("删除…", systemImage: "trash", role: .destructive) {
                pendingDeletion = SourceDeletion(kind: .subscription, source: source, members: members)
            }
        }
    }

    /// An imported file's ⋯: 删除…, refused before the confirmation when something still names what it created (as on the Mac).
    private func localSourceMenu(_ source: IOSNodeSections.Source, members: [String]) -> some View {
        IOSMoreMenu {
            Button("删除…", systemImage: "trash", role: .destructive) {
                if let refusal = manager.deletionRefusal(ofLocalSource: source.id) {
                    deletionRefusal = refusal
                } else {
                    pendingDeletion = SourceDeletion(kind: .local, source: source, members: members)
                }
            }
        }
    }

    private func delete(_ deletion: SourceDeletion) {
        switch deletion.kind {
        case .subscription: deletionRefusal = manager.removeSubscription(id: deletion.source.id)
        case .local: deletionRefusal = manager.deleteLocalSource(id: deletion.source.id)
        }
    }

    // MARK: - Adding

    @ViewBuilder
    private var addMenuItems: some View {
        ForEach(IOSAddAction.menuOrder, id: \.self) { add in
            Button(add.title, systemImage: add.symbol) { perform(add) }
        }
    }

    private func perform(_ add: IOSAddAction) {
        switch add {
        case .links:
            showAddLinksSheet = true
        case .form:
            nodeActions.add()
        case .subscription:
            showAddSubSheet = true
        case .file:
            showFileImporter = true
        }
    }

    private func takeAddRequest() {
        guard let add = addRequest else { return }
        addRequest = nil
        perform(add)
    }

    /// Review build only (`-demoShow`): open a page, a sheet or a scroll position without a tap.
    private func showDemo(_ scroller: ScrollViewProxy) {
        #if RABBO_REVIEW_DEMO
        guard !demoShown, let show = IOSDemoLaunch.show else { return }
        demoShown = true
        switch show {
        case "group": path = [.group("Claude")]
        case "auto-group": path = [.group(CoreDefaults.autoGroup)]
        case "add-links", "add-links-filled": showAddLinksSheet = true
        case "add-subscription": showAddSubSheet = true
        case "node-form", "node-form-error": nodeActions.add()
        case "node-form-hysteria2":
            nodeActions.form = .init(model: NodeFormModel(draft: NodeLinkForm.Draft(kind: .hysteria2, name: "东京 Hysteria2", host: "jp.example.com")))
        case "edit-node":
            if let name = manager.nodeDocument.nodeList.nodes.first(where: { manager.canEditNode($0.name) })?.name {
                nodeActions.edit(name, manager: manager)
            }
        case "rename-node":
            nodeActions.renaming = manager.nodeDocument.nodeList.nodes.first.map { .init(id: $0.name) }
        case "delete-node":
            nodeActions.deleting = manager.nodeDocument.nodeList.nodes.first.map { .init(id: $0.name) }
        case "edit-subscription": editingSubscription = subscriptions.first
        case "delete-subscription":
            if let sub = subscriptions.first {
                let members = (manager.shownGroups.first { $0.name == CoreDefaults.selectGroup }?.rows ?? [])
                    .map(\.name).filter { $0.hasSuffix(IOSNodeSections.separator + sub.id) }
                pendingDeletion = SourceDeletion(kind: .subscription, source: .init(id: sub.id, name: sub.name), members: members)
            }
        case "groups":
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(300))
                scroller.scrollTo("groups", anchor: UnitPoint(x: 0.5, y: 0.15))
            }
        default: break
        }
        #endif
    }
}

/// The members of one policy group as small cards (reached from 节点 › 策略组). Only a select group can be changed by hand;
/// an automatic group's tiles show which member it uses.
struct IOSGroupView: View {
    @Bindable var manager: IOSProxyManager
    let groupName: String
    @State private var nodeActions = IOSNodeActions()

    var body: some View {
        let groups = manager.shownGroups
        let group = groups.first { $0.name == groupName }
        let manual = IOSNodeEdits.manual(in: manager.nodeDocument)
        List {
            if let group {
                let rowByName = Dictionary(group.rows.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
                Section {
                    IOSTileRows(ids: group.rows.map(\.name)) { name in
                        if let row = rowByName[name] {
                            IOSSelectableTile(
                                tile: IOSNodeTile(name: row.displayName,
                                                  detail: NodesTabView.detail(row, proxies: manager.proxiesResponse, groups: groups),
                                                  isSelected: row.isCurrent),
                                action: manager.tileAction(member: row.name, in: group)
                            )
                            .contextMenu {
                                if manager.isRunning, row.isTestable {
                                    Button("测速", systemImage: "speedometer") { Task { await manager.testDelay(of: row.name) } }
                                }
                                IOSNodeMenuItems(manager: manager, actions: nodeActions, manual: manual, name: row.name)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(.compact)
        .environment(\.defaultMinListRowHeight, 0)
        .contentMargins(.horizontal, 16, for: .scrollContent)
        .contentMargins(.top, 8, for: .scrollContent)
        .navigationTitle(IOSDisplay.outbound(groupName))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if manager.isRunning, let group, group.rows.contains(where: \.isTestable) {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("测速") { Task { await manager.testAllNodes(in: group) } }
                        .disabled(manager.isTestingNodes)
                }
            }
        }
        .refreshable { await manager.refreshProxies() }
        .iosNodeActions(nodeActions, manager: manager)
    }
}

/// 粘贴链接: share links typed or pasted, one per line. Nothing is read from the clipboard until 粘贴 is pressed (the system's
/// own paste control, so iOS does not ask). Under the text one row per line as the Mac's preview reads it (`NodeList.previewAdding`):
/// the node's name, or what it is when it is not added (已存在, 订阅地址, 无法解析, …). Only the new nodes are added.
private struct AddLinksSheet: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    var body: some View {
        // The same split as the Mac's sheet (a base64 block of links is expanded), read against the stored nodes.
        let draft = NodePasteDraft(text)
        let rows = manager.nodeDocument.nodeList.previewAdding(draft.text)
        let count = rows.filter(\.isAddable).count
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $text)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 160)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section {
                    PasteButton(payloadType: String.self) { strings in
                        guard let clip = strings.first, !clip.isEmpty else { return }
                        text = clip
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
                if !rows.isEmpty {
                    Section {
                        ForEach(rows) { row in
                            previewRow(row, draft: draft)
                        }
                    }
                }
            }
            .navigationTitle("粘贴链接")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(count == 0 ? "添加" : "添加 \(count) 个节点") {
                        manager.addNodes(rows)
                        dismiss()
                    }
                    .disabled(count == 0)
                }
            }
            #if RABBO_REVIEW_DEMO
            .onAppear {
                if IOSDemoLaunch.show == "add-links-filled" {
                    text = "anytls://pw@node1.example.com:443#新加坡%20AnyTLS\nvless://00000000-0000-4000-8000-000000000002@node4.example.com:443?security=reality#东京%20Reality\nhysteria2://pw@node3.example.com:443#自建%20Hysteria%202\nhttps://example.com/sub\nvless://broken"
                }
            }
            #endif
        }
    }

    /// The name on the leading side (for a line that is no node, its scheme and host only: the rest may be a credential), and on
    /// the trailing side one grey word when the line is not added.
    private func previewRow(_ row: NodeList.AddRow, draft: NodePasteDraft) -> some View {
        let isSubscription = draft.subscriptionAddress(at: row.id) != nil
        return LabeledContent {
            if isSubscription {
                Text("订阅地址")
            } else if let status = row.status.text {
                Text(status.inAppLanguage)
            }
        } label: {
            Text(row.name ?? draft.excerpt(at: row.id) ?? String(localized: "第 \(row.id + 1) 行", locale: AppLanguage.numbers))
                .foregroundStyle(row.isAddable ? .primary : .secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}
