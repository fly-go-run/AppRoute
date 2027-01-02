import SwiftUI

/// The 入口 row of 链式代理: the one picker that the sheet, the 全部节点 inspector and the node edit form share. It offers only
/// what `ChainRules` allows for `landing` (`NodeStore.chainOptions`). `via` is the chosen entry, "" is 不使用 (no real node or
/// group has an empty name).
struct ChainEntryPicker: View {
    let landing: String
    @Binding var via: String

    @EnvironmentObject private var nodes: NodeStore

    private var entries: ChainRules.Entries { nodes.chainOptions(for: landing)?.entries ?? ChainRules.Entries() }

    /// What the picker shows: the entry's name, also when the core no longer lists it (until the owner picks another). Rows,
    /// tags and `via` keep the stored name; only the text is the name the rest of the app shows.
    private func selectionLabel(_ labels: ChainRules.NodeLabels) -> String { via.isEmpty ? String(localized: "不使用") : labels.label(via) }

    /// An entry the core no longer lists. One that is listed but not offered (the node became UDP-based) is not missing.
    private var entryIsMissing: Bool { !via.isEmpty && !nodes.isListed(via) && via != CoreDefaults.autoGroup }

    var body: some View {
        let labels = nodes.chainLabels
        LabeledContent("入口") {
            Menu {
                Picker("入口", selection: $via) {
                    Text("不使用").tag("")
                    ForEach(entries.groups, id: \.self) { Text(labels.label($0)).tag($0) }
                }
                .pickerStyle(.inline)
                .labelsHidden()
                if !entries.nodes.isEmpty {
                    Menu("节点") {
                        Picker("节点", selection: $via) {
                            ForEach(entries.nodes, id: \.self) { Text(labels.label($0)).tag($0) }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                    }
                }
            } label: {
                Text(selectionLabel(labels))
            }
            .fixedSize()
        }
        if entryIsMissing {
            Text("「\(labels.label(via))」已不存在").foregroundStyle(.secondary)
        }
    }
}

/// The section footer under a `ChainEntryPicker`, once per view and only while an entry is chosen (`ChainRules.entryFooter`).
struct ChainEntryFooter: View {
    let landing: String
    let via: String

    @EnvironmentObject private var nodes: NodeStore

    var body: some View {
        let isGroup = nodes.chainOptions(for: landing)?.entries.groups.contains(via) == true
        if let text = ChainRules.entryFooter(via: via, viaIsGroup: isGroup) { Text(text) }
    }
}

/// The 入口 section of the 全部节点 inspector: absent (never disabled) when the node cannot be given an entry. A change is saved
/// at once; while it saves the picker is disabled, and a problem or error is a grey line under the row.
struct ChainEntrySection: View {
    let landing: String

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    /// The choice being saved, shown until the configuration has it.
    @State private var pending: String?
    @State private var isSaving = false
    @State private var message: String?

    private var current: String { pending ?? controller.chainEntries[landing] ?? "" }

    var body: some View {
        if nodes.chainOptions(for: landing)?.isOffered == true {
            Section {
                ChainEntryPicker(landing: landing, via: Binding(get: { current }, set: { change(to: $0) }))
                    .disabled(isSaving || !controller.canEditPolicies)
                if let message { Text(message.inAppLanguage).font(.caption).foregroundStyle(.secondary) }
            } footer: {
                ChainEntryFooter(landing: landing, via: current)
            }
        }
    }

    private func change(to new: String) {
        guard new != current, !isSaving else { return }
        pending = new
        isSaving = true
        message = nil
        Task {
            do {
                // The profile is saved either way; a message means the running core did not take it yet.
                message = try await controller.setChain(node: landing, via: new.isEmpty ? nil : new)
            } catch {
                message = String(localized: "无法保存：\(error.localizedDescription)")
            }
            pending = nil
            isSaving = false
        }
    }
}
