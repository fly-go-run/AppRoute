import SwiftUI
import UniformTypeIdentifiers

/// 粘贴链接…: the preview of what was pasted (AN1). There is no input field: a link arrives by ⌘V, the PasteButton, a drop or the
/// prefill, is parsed into rows and is never shown back as text. The pasted lines live in this view's @State only (no SceneStorage,
/// no UserDefaults): they hold credentials. With `replacing` it is the single-link form of 替换链接….
struct AddNodesSheet: View {
    let request: AddNodesRequest

    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    @Environment(\.dismiss) private var dismiss

    @State private var pasted: NodePasteDraft
    /// The sheet itself takes the focus, so ⌘V (Edit > 粘贴) reaches `onPasteCommand` also before anything was clicked.
    @FocusState private var hasFocus: Bool
    @State private var isDropTarget = false
    @State private var subscriptionPrefill: SubscriptionPrefill?
    @State private var isSaving = false
    @State private var failure: String?
    /// 测试 results by link; in memory only, like the pasted lines.
    @State private var tests = NodeTestSession()

    /// The sheet and its secret input travel as one temporary value; presentation cannot precede the address update.
    private struct SubscriptionPrefill: Identifiable, CustomStringConvertible, CustomDebugStringConvertible {
        let id = UUID()
        let line: Int
        let address: String
        let name: String?
        var description: String { "SubscriptionPrefill(line: \(line + 1))" }
        var debugDescription: String { description }
    }

    init(request: AddNodesRequest) {
        self.request = request
        _pasted = State(initialValue: NodePasteDraft(request.prefill))
    }

    private var isReplacing: Bool { request.replacing != nil }

    /// Recomputed against the stored nodes each time, so a row saved a moment ago shows as 已存在.
    private var rows: [NodeList.AddRow] {
        let list = controller.nodeList
        let text = pasted.text
        if let name = request.replacing { return list.previewReplacing(name, with: text).map { [$0] } ?? [] }
        return list.previewAdding(text)
    }

    private func isChecked(_ row: NodeList.AddRow) -> Bool { row.isAddable && !pasted.unchecked.contains(row.id) }

    private func failedIDs(_ rows: [NodeList.AddRow]) -> Set<Int> {
        Set(rows.filter { !$0.isAddable && $0.status != .duplicate }.map(\.id))
    }

    var body: some View {
        let rows = rows
        let count = rows.filter(isChecked).count
        VStack(alignment: .leading, spacing: 12) {
            Text(request.replacing.map { "替换 \($0) 的链接" } ?? "粘贴链接").font(.headline)
            if rows.isEmpty {
                emptyState
            } else {
                preview(rows)
            }
            if let failure {
                Text(failure.inAppLanguage).foregroundStyle(.secondary).textSelection(.enabled)
            }
            footer(rows, count: count)
        }
        .padding(20)
        // The height follows the content: the empty state is short, the table grows to its cap and scrolls beyond.
        .frame(minWidth: 680, idealWidth: 680, maxWidth: .infinity)
        .focusable()
        .focusEffectDisabled()
        .focused($hasFocus)
        .onAppear { hasFocus = true }
        // A paste the owner made (Edit > Paste, or ⌘V); the pasteboard is never read otherwise.
        .onPasteCommand(of: [.plainText]) { providers in
            for provider in providers.prefix(1) {
                _ = provider.loadObject(ofClass: String.self) { text, _ in
                    guard let text else { return }
                    Task { @MainActor in add(text) }
                }
            }
        }
        .onDrop(of: [.plainText, .fileURL], isTargeted: $isDropTarget) { providers, _ in drop(providers) }
        .overlay {
            if isDropTarget {
                // Inset from the sheet's own corner (about 26 pt), so the two curves run parallel.
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .strokeBorder(Color.accentColor, lineWidth: 2)
                    .padding(6)
                    .allowsHitTesting(false)
            }
        }
        // A link opened while this sheet is up (LNK1) adds its lines to the ones here.
        .onChange(of: nav.joiningLines, initial: true) { takeJoiningLines() }
        .onChange(of: isSaving) { takeJoiningLines() }
        // Closing the sheet drops tests still running: nothing was saved, and their answers go nowhere.
        .onDisappear { tests.cancel() }
        // A node that definitely failed is not added by accident; the row can be checked again.
        .onChange(of: tests.isRunning) { _, running in
            guard !running else { return }
            for row in rows where isChecked(row) && tests.state(of: row.linkForTesting)?.isDefiniteFailure == true {
                pasted.setChecked(false, at: row.id)
            }
        }
        .task {
            // Design review only (`--show add-nodes-tested`): the sheet with 测试 already run.
            guard LaunchOptions.isFixture, LaunchOptions.show == "add-nodes-tested" else { return }
            try? await Task.sleep(for: .milliseconds(300))
            runTests(rows)
        }
        .sheet(item: $subscriptionPrefill, onDismiss: { subscriptionPrefill = nil }) { prefill in
            SubscriptionSheet(request: SubscriptionSheetRequest(prefillName: prefill.name), initialAddress: prefill.address) {
                pasted.remove([prefill.line])
            }
        }
    }

    /// Nothing pasted yet, or the clipboard held no text. A `ContentUnavailableView` is about 90 pt taller than a sheet wants.
    private var emptyState: some View {
        VStack(spacing: 6) {
            Image(systemName: "doc.on.clipboard").font(.system(size: 30)).foregroundStyle(.secondary)
                .padding(.bottom, 2)
                .accessibilityHidden(true)
            // The sheet's title already says 粘贴链接; a replacement says which link it replaces, so its new link is named here.
            if isReplacing { Text("粘贴新的分享链接").font(.title3.weight(.semibold)) }
            Text("拷贝链接后按 ⌘V，或拖到这里").foregroundStyle(.secondary)
            // The system control reads the pasteboard on the owner's click, so the privacy alert never appears.
            PasteButton(payloadType: String.self) { strings in add(strings.joined(separator: "\n")) }
                .padding(.top, 8)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private func footer(_ rows: [NodeList.AddRow], count: Int) -> some View {
        let failed = failedIDs(rows)
        let hasAddable = rows.contains { $0.isAddable }
        HStack {
            // One failed row has its own 移除.
            if failed.count > 1 {
                Button("移除失败项") { pasted.remove(failed) }
                    .disabled(isSaving)
            }
            Spacer()
            // Nothing to add (nothing pasted, or only failed and existing lines): no 测试 and no 添加.
            if hasAddable {
                Button("测试") { runTests(rows) }
                    .disabled(testable(rows).isEmpty || tests.isRunning || isSaving || !controller.isCoreServing)
                    // A Table header takes no tooltip, so the chain note (only a replaced link can have an entry) lives on the button.
                    .help(!controller.isCoreServing ? "Rabbo 运行时才能测试" : isReplacing ? "有入口的落地节点按直连测试" : "")
            }
            Button("取消", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            if hasAddable {
                Button(isReplacing ? "保存" : count == 0 ? "添加" : "添加 \(count) 个节点") { save(rows) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(count == 0 || isSaving)
            }
        }
    }

    private static let tableRowHeight: CGFloat = 25
    private static let tableHeaderHeight: CGFloat = 28
    /// Two text lines, 6 pt of padding above and below and the divider.
    private static let recoveryRowHeight: CGFloat = 46

    @ViewBuilder private func preview(_ rows: [NodeList.AddRow]) -> some View {
        let parsed = rows.filter { $0.isAddable || $0.status == .duplicate }
        let failed = rows.filter { !$0.isAddable && $0.status != .duplicate }
        // 状态 exists once a row has something to say (已存在); before that the room goes to the other columns.
        let showsStatus = parsed.contains { $0.status.text != nil }
        if !parsed.isEmpty {
            Table(parsed) {
                if !isReplacing {
                    TableColumn("") { row in
                        Toggle("添加 \(row.name ?? "")", isOn: Binding(get: { isChecked(row) }, set: { on in
                            pasted.setChecked(on, at: row.id)
                        }))
                        .labelsHidden()
                        .disabled(!row.isAddable)
                    }
                    .width(24)
                }
                TableColumn("名称") { row in
                    Text(row.name ?? "—").foregroundStyle(row.isAddable ? .primary : .secondary).lineLimit(1)
                }
                .width(min: 90, ideal: 120)
                TableColumn("协议") { row in Text(row.protocolLabel ?? "").foregroundStyle(.secondary).lineLimit(1) }
                    .width(min: 90, ideal: 100, max: 110)
                TableColumn("服务器") { row in
                    Text(row.hostPort ?? "").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                .width(min: 120, ideal: 140)
                if showsStatus {
                    TableColumn("状态") { row in
                        Text(row.status.text?.inAppLanguage ?? "").foregroundStyle(.secondary).lineLimit(1)
                    }
                    .width(min: 70, ideal: 80, max: 100)
                }
                // The column exists once a test was started; before that the room goes to 服务器 and 状态.
                if tests.hasResults {
                    TableColumn("延迟") { row in
                        if let state = tests.state(of: row.linkForTesting) {
                            DelayText(state: state.delayState)
                                .help(state.help?.inAppLanguage ?? "")
                                .accessibilityLabel(state.accessibilityLabel ?? state.delayState.text ?? "")
                        }
                    }
                    .width(min: 64, ideal: 72, max: 90)
                    .alignment(.numeric)
                }
            }
            .alternatingRowBackgrounds(.disabled)
            // A Table does not pick up a changed set of columns by itself.
            .id("\(tests.hasResults)-\(showsStatus)")
            // Header plus rows, as measured; a longer list scrolls.
            .frame(height: min(CGFloat(parsed.count) * Self.tableRowHeight + Self.tableHeaderHeight, 260))
        }
        if !failed.isEmpty {
            recoveryRows(failed)
        }
    }

    /// Failed content has no node fields. Keep its recovery actions outside Table cells so they remain visible and focusable.
    private func recoveryRows(_ rows: [NodeList.AddRow]) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(rows) { row in
                    HStack(alignment: .center, spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            // Scheme and host only: userinfo, path and query hold credentials.
                            Text(pasted.excerpt(at: row.id) ?? String(localized: "第 \(row.id + 1) 行")).font(.callout)
                                .lineLimit(1).truncationMode(.middle)
                            Text(pasted.subscriptionAddress(at: row.id) == nil ? (row.status.text?.inAppLanguage ?? String(localized: "无法解析")) : String(localized: "订阅地址"))
                                .font(.callout).foregroundStyle(.secondary).lineLimit(2)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        if pasted.subscriptionAddress(at: row.id) != nil {
                            Button("添加订阅…") { showSubscription(at: row.id) }
                                .accessibilityLabel("将第 \(row.id + 1) 行添加为订阅")
                        }
                        Button("移除") { pasted.remove([row.id]) }
                            .accessibilityLabel("移除第 \(row.id + 1) 行")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isSaving)
                    // The table's rows start 16 pt in; the recovery rows line up with their content.
                    .padding(.horizontal, 16)
                    .padding(.vertical, 6)
                    Divider()
                }
            }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: min(CGFloat(rows.count) * Self.recoveryRowHeight, 208))
    }

    /// The checked rows 测试 would send: the replacement's one row, or each checked new row.
    private func testable(_ rows: [NodeList.AddRow]) -> [String] {
        rows.filter(isChecked).compactMap(\.linkForTesting)
    }

    private func runTests(_ rows: [NodeList.AddRow]) {
        let controller = controller
        tests.start(links: testable(rows)) { link in await controller.testNode(link: link) }
    }

    /// Lines from a link opened meanwhile wait while a save is running: they would join rows that are being written.
    private func takeJoiningLines() {
        guard !isReplacing, !isSaving, let lines = nav.joiningLines else { return }
        nav.joiningLines = nil
        pasted.insert(lines)
    }

    /// Pasted, dropped or typed-in text becomes lines of the preview. Replacing keeps only the newest link.
    private func add(_ text: String) {
        failure = nil
        if isSaving {
            // The rows are being written: new lines wait and join afterwards (LNK1); a replacement has nothing to join.
            guard !isReplacing else { return }
            nav.joiningLines = nav.joiningLines.map { $0 + "\n" + text } ?? text
            return
        }
        pasted.insert(text, singleLink: isReplacing)
    }

    private func drop(_ providers: [NSItemProvider]) -> Bool {
        var accepted = false
        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                // Finder offers the file name as text as well; the file's content is what is meant.
                accepted = true
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    guard let url, let text = Self.textFile(at: url) else { return }
                    Task { @MainActor in add(text) }
                }
            } else if provider.canLoadObject(ofClass: String.self) {
                accepted = true
                _ = provider.loadObject(ofClass: String.self) { text, _ in
                    guard let text else { return }
                    Task { @MainActor in add(text) }
                }
            }
        }
        return accepted
    }

    /// A `.txt` file of links, small enough to be a list and not something else.
    private nonisolated static func textFile(at url: URL) -> String? {
        guard url.pathExtension.lowercased() == "txt",
              let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 1_000_000 else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func showSubscription(at id: Int) {
        guard let address = pasted.subscriptionAddress(at: id) else { return }
        subscriptionPrefill = SubscriptionPrefill(line: id, address: address, name: pasted.subscriptionName(at: id))
    }

    private func save(_ rows: [NodeList.AddRow]) {
        guard !isSaving else { return }
        isSaving = true
        failure = nil
        Task {
            let message: String?
            if let name = request.replacing {
                guard let row = rows.first else { isSaving = false; return }
                message = await controller.replaceLink(of: name, with: row)
            } else {
                let chosen = Set(rows.filter(isChecked).map(\.id))
                message = await controller.addNodes(rows, chosen: chosen)
                if message == nil {
                    // Highlight the new nodes only in the table: a hidden selection would open the inspector later.
                    if nav.showsNodesTable { nav.selectedNodes = Set(rows.filter { chosen.contains($0.id) }.compactMap(\.name)) }
                }
            }
            isSaving = false
            // The links stay in the preview when the extension objected: they are saved, and now show as 已存在.
            if let message {
                failure = message
            } else if nav.joiningLines != nil, !isReplacing {
                // A link arrived during 添加: the saved rows go, the new lines stay for the owner to confirm.
                pasted.remove(Set(rows.filter(isChecked).map(\.id)))
                takeJoiningLines()
            } else {
                dismiss()
            }
        }
    }
}
