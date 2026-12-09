import SwiftUI
import UniformTypeIdentifiers

struct NodesTabView: View {
    @Bindable var manager: IOSProxyManager
    @State private var showAddLinksSheet = false
    @State private var showAddSubSheet = false
    @State private var showFileImporter = false
    @State private var showManualLinksSheet = false
    @State private var initialClipLinks = ""

    private var savedManualLines: [String] {
        manager.state.shareLinks
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private var subscriptions: [RoutingProfile.Subscription] { manager.state.profile?.subscriptions ?? [] }
    private var localSources: [RoutingProfile.LocalSource] { manager.state.profile?.localSources ?? [] }

    var body: some View {
        let groups: [GroupSnapshot] = manager.isRunning ? manager.policyGroups : []
        let primary: GroupSnapshot? = groups.first { $0.name == CoreDefaults.selectGroup } ?? groups.first

        NavigationStack {
            List {
                if let primary, !primary.rows.isEmpty {
                    Section(primary.name) {
                        ForEach(primary.rows, id: \.name) { row in
                            IOSNodeRow(row: row, selectable: primary.kind == .selector) {
                                Task { await manager.selectNode(group: primary.name, node: row.name) }
                            }
                            .swipeActions(edge: .trailing) {
                                if row.isTestable {
                                    Button("测速") { Task { await manager.testDelay(of: row.name) } }
                                }
                            }
                        }
                    }

                    let others = groups.filter { $0.name != primary.name }
                    if !others.isEmpty {
                        Section("策略组") {
                            ForEach(others, id: \.name) { group in
                                NavigationLink {
                                    IOSGroupView(manager: manager, groupName: group.name)
                                } label: {
                                    LabeledContent(group.name) {
                                        Text(IOSDisplay.outbound(group.current ?? ""))
                                            .lineLimit(1)
                                    }
                                }
                            }
                        }
                    }

                    if !savedManualLines.isEmpty {
                        Section {
                            Button {
                                showManualLinksSheet = true
                            } label: {
                                LabeledContent("手动节点", value: "\(savedManualLines.count)")
                                    .foregroundStyle(Color(.label))
                            }
                        }
                    }
                } else if !savedManualLines.isEmpty {
                    Section("手动节点") {
                        ForEach(savedManualLines, id: \.self) { line in
                            Text(Self.nodeName(line))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .onDelete { offsets in
                            var kept = savedManualLines
                            kept.remove(atOffsets: offsets)
                            manager.replaceShareLinks(kept.joined(separator: "\n"))
                        }
                    }
                }

                if !subscriptions.isEmpty {
                    Section("订阅") {
                        ForEach(subscriptions, id: \.id) { sub in
                            HStack {
                                Text(sub.name)
                                    .lineLimit(1)
                                Spacer()
                                if manager.refreshingSubscriptionIDs.contains(sub.id) {
                                    ProgressView()
                                        .controlSize(.small)
                                }
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button("删除", role: .destructive) {
                                    manager.removeSubscription(id: sub.id)
                                }
                                if manager.isRunning {
                                    Button("更新") {
                                        Task { await manager.refreshSubscription(id: sub.id) }
                                    }
                                    .tint(.accentColor)
                                }
                            }
                        }
                    }
                }

                if !localSources.isEmpty {
                    Section("本地来源") {
                        ForEach(localSources, id: \.id) { src in
                            Text(src.name)
                                .lineLimit(1)
                        }
                    }
                }
            }
            .overlay {
                if (primary?.rows.isEmpty ?? true) && savedManualLines.isEmpty && subscriptions.isEmpty && localSources.isEmpty {
                    ContentUnavailableView {
                        Label("没有节点", systemImage: "server.rack")
                    } actions: {
                        Menu("添加…") { addMenuItems }
                    }
                }
            }
            .navigationTitle("节点")
            .onAppear {
                if manager.isRunning && manager.proxiesResponse == nil {
                    Task { await manager.refreshProxies() }
                }
            }
            .toolbar {
                if let primary, primary.rows.contains(where: \.isTestable) {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("测速") {
                            Task { await manager.testAllNodes(in: primary) }
                        }
                        .disabled(manager.isTestingNodes)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        addMenuItems
                    } label: {
                        Label("添加", systemImage: "plus")
                    }
                }
            }
            .refreshable {
                await manager.refreshProxies()
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.approuteConfiguration, .json]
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
                AddLinksSheet(initialText: initialClipLinks) { text in
                    manager.appendShareLinks(text)
                }
            }
            .sheet(isPresented: $showAddSubSheet) {
                AddSubscriptionSheet { name, url in
                    manager.addSubscription(name: name, url: url)
                }
            }
            .sheet(isPresented: $showManualLinksSheet) {
                ManualLinksManageSheet(manager: manager)
            }
        }
    }

    @ViewBuilder
    private var addMenuItems: some View {
        Button("粘贴分享链接", systemImage: "doc.on.clipboard") {
            initialClipLinks = UIPasteboard.general.string ?? ""
            showAddLinksSheet = true
        }
        Button("添加订阅", systemImage: "link") {
            showAddSubSheet = true
        }
        Button("导入配置文件", systemImage: "doc") {
            showFileImporter = true
        }
    }

    /// The name after `#` in a share link; a line that is not a link shows its protocol label or prefix.
    static func nodeName(_ line: String) -> String {
        if line.contains("://"), let hash = line.lastIndex(of: "#") {
            let raw = String(line[line.index(after: hash)...])
            let decoded = raw.removingPercentEncoding ?? raw
            if !decoded.isEmpty { return ProxyTypeLabel.displayName(decoded) }
        }
        if let scheme = line.components(separatedBy: "://").first, line.contains("://") {
            let canonical = ShareLinks.canonicalScheme(scheme)
            if canonical == "ss" { return "Shadowsocks" }
            return ProxyTypeLabel.text(for: canonical)
        }
        return String(line.prefix(32))
    }
}

private struct ManualLinksManageSheet: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.dismiss) private var dismiss

    private var lines: [String] {
        manager.state.shareLinks
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(lines, id: \.self) { line in
                    Text(NodesTabView.nodeName(line))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .onDelete { offsets in
                    var kept = lines
                    kept.remove(atOffsets: offsets)
                    manager.replaceShareLinks(kept.joined(separator: "\n"))
                }
            }
            .navigationTitle("手动节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

private struct AddLinksSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var text: String
    let onAdd: (String) -> Void

    init(initialText: String, onAdd: @escaping (String) -> Void) {
        _text = State(initialValue: initialText)
        self.onAdd = onAdd
    }

    private var canSubmit: Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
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
                    Button("粘贴") {
                        if let clip = UIPasteboard.general.string, !clip.isEmpty {
                            text = clip
                        }
                    }
                }
            }
            .navigationTitle("添加节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("添加") {
                        onAdd(text)
                        dismiss()
                    }
                    .disabled(!canSubmit)
                }
            }
        }
    }
}

private struct AddSubscriptionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""
    let onAdd: (String, String) -> Void

    private var trimmedURL: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var urlValid: Bool { IOSProxyManager.isValidSubscriptionURL(trimmedURL) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称", text: $name)
                    TextField("地址", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                } footer: {
                    if !trimmedURL.isEmpty && !urlValid {
                        Text("地址需以 http:// 或 https:// 开头")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("添加订阅")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("添加") {
                        onAdd(name, trimmedURL)
                        dismiss()
                    }
                    .disabled(!urlValid)
                }
            }
        }
    }
}
