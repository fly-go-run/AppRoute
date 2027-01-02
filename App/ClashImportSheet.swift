import SwiftUI

/// The preview of 导入 Clash 配置…, as a grouped form like the app's other sheets: what the file brings (each count opens to
/// what it is), then only the exceptions, one section each. Nothing is saved until 导入; the core applies the candidate in one
/// validated step (downloading rule sets and subscriptions first) and a refusal leaves the configuration as it was.
struct ClashImportSheet: View {
    let draft: ClashImportDraft

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.dismiss) private var dismiss
    @State private var isApplying = false
    @State private var failure: String?
    @State private var expanded: Set<ClashImportPreview.Count.Kind> = LaunchOptions.show == "import-preview-expanded" ? [.groups] : []

    /// Items listed under an opened count before the rest folds into "另有 N 个" (a file can carry thousands of rules).
    private static let itemLimit = 200

    private var preview: ClashImportPreview { draft.preview }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                // What stops the import gets its own first section; otherwise the counts carry the title.
                if hasProblems {
                    Section {
                        ForEach(preview.blockers, id: \.self) { problem($0) }
                        if let failure { problem(failure) }
                    } header: { title }
                    Section { ForEach(preview.counts) { count(row: $0) } }
                } else {
                    Section { ForEach(preview.counts) { count(row: $0) } } header: { title }
                }
                if !preview.blockedApps.isEmpty {
                    Section("被拦截的应用") {
                        ForEach(preview.blockedApps) { policy in
                            LabeledContent {
                                if let reason = ClashImportPreview.blockedReason(of: policy) { Text(reason).lineLimit(1).truncationMode(.middle).help(reason) }
                            } label: {
                                HStack(spacing: 8) {
                                    AppIconView(kind: AppIdentity(policy: policy).kind, size: 18)
                                    Text(policy.displayName)
                                }
                            }
                        }
                    }
                }
                if !preview.blockingGroups.isEmpty {
                    Section("被拦截的策略组") { lines(preview.blockingGroups) }
                }
                if !preview.notImported.isEmpty {
                    Section("没有导入") { lines(preview.notImported) }
                }
                if !preview.replaced.isEmpty {
                    Section("替换") {
                        lines(preview.replaced)
                        Text("重新导入会覆盖对同一配置中节点的本地修改。")
                    }
                }
                if !preview.removedGroups.isEmpty {
                    Section("删除的策略组") {
                        ForEach(preview.removedGroups, id: \.self) { Text($0) }
                    }
                }
            }
            .formStyle(.grouped)
            .textSelection(.enabled)
            // The form scrolls under a fixed button bar; the line shows where it is cut.
            Divider()
            buttons
        }
        .frame(width: 500)
        .frame(minHeight: 280, maxHeight: 680)
        .onDisappear { Task { await controller.cancelImport() } }
    }

    private var hasProblems: Bool { !preview.blockers.isEmpty || failure != nil }

    private var title: some View {
        Text("导入“\(preview.fileName)”")
            .font(.headline)
            .foregroundStyle(.primary)
            .lineLimit(1)
            .truncationMode(.middle)
    }

    // MARK: Rows

    private func problem(_ text: String) -> some View {
        Text(text.inAppLanguage).foregroundStyle(.red)
    }

    private func count(row count: ClashImportPreview.Count) -> some View {
        DisclosureGroup(isExpanded: Binding(
            get: { expanded.contains(count.kind) },
            set: { isOpen in if isOpen { expanded.insert(count.kind) } else { expanded.remove(count.kind) } }
        )) {
            VStack(alignment: .leading, spacing: 4) {
                if count.kind == .groups {
                    ForEach(Array(preview.groups.prefix(Self.itemLimit))) { group in
                        DisclosureGroup {
                            groupDetails(group)
                        } label: {
                            LabeledContent(ProxyTypeLabel.displayName(group.name)) { Text(group.typeLabel) }
                        }
                    }
                } else {
                ForEach(Array(count.items.prefix(Self.itemLimit).enumerated()), id: \.offset) { _, item in
                    Text(item)
                        .font(count.kind == .rules ? .system(.body, design: .monospaced) : .body)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                }
                if count.items.count > Self.itemLimit {
                    Text("另有 \(count.items.count - Self.itemLimit) 个")
                }
            }
            // Under the row's title (past the disclosure chevron), secondary so the rows stay the outline.
            .foregroundStyle(.secondary)
            .padding(.leading, 11)
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            LabeledContent(count.title) { Text("\(count.value)").monospacedDigit() }
        }
    }

    private func groupDetails(_ group: ClashImportPreview.GroupDetail) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if !group.members.isEmpty {
                Text("成员").fontWeight(.medium)
                ForEach(Array(group.members.prefix(Self.itemLimit).enumerated()), id: \.offset) { _, member in
                    Text(member).fixedSize(horizontal: false, vertical: true)
                }
                if group.members.count > Self.itemLimit { Text("另有 \(group.members.count - Self.itemLimit) 个成员") }
            }
            if !group.sources.isEmpty {
                LabeledContent("节点来源") { Text(group.sources.listed) }
            }
            if let filter = group.filter {
                LabeledContent("名称匹配") { Text(filter).font(.system(.body, design: .monospaced)) }
            }
            if let filter = group.excludeFilter {
                LabeledContent("排除名称") { Text(filter).font(.system(.body, design: .monospaced)) }
            }
            if group.members.isEmpty && group.sources.isEmpty {
                Text(group.filter == nil ? "没有成员" : "匹配可用节点名称")
            }
        }
        .padding(.leading, 11)
        .padding(.vertical, 4)
    }

    /// One exception per row: the thing, and trailing, what happens to it or why.
    private func lines(_ items: [ClashImportPreview.Line]) -> some View {
        ForEach(Array(items.enumerated()), id: \.offset) { _, line in
            LabeledContent(line.subject) {
                if let note = line.note { Text(note).lineLimit(1).truncationMode(.middle).help(line.help ?? note) }
            }
        }
    }

    // MARK: Buttons

    private var buttons: some View {
        HStack {
            if isApplying {
                ProgressView().controlSize(.small)
                if draft.downloadsSets { Text("正在下载规则集").foregroundStyle(.secondary) }
            }
            Spacer()
            Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(isApplying)
            Button("导入", action: apply)
                .keyboardShortcut(.defaultAction)
                .disabled(isApplying || !preview.canImport)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private func apply() {
        guard !isApplying else { return }
        isApplying = true
        failure = nil
        Task {
            let message = await controller.applyImport(draft)
            isApplying = false
            if let message { failure = message } else { dismiss() }
        }
    }
}
