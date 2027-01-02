import SwiftUI

/// 链式代理: picks the entry a landing node connects through (C1). The picker offers only what `ChainRules` allows.
struct ChainEntrySheet: View {
    let landing: String

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.dismiss) private var dismiss

    /// The chosen entry; "" is 不使用 (no real node or group has an empty name).
    @State private var via: String
    @State private var isSaving = false
    @State private var error: String?

    private let initial: String

    init(landing: String, current: String?) {
        self.landing = landing
        initial = current ?? ""
        _via = State(initialValue: current ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("链式代理").font(.headline).padding(.horizontal, 20).padding(.top, 20)
            Form {
                // Traffic order: the entry first, then the node the owner opened this for.
                Section {
                    ChainEntryPicker(landing: landing, via: $via)
                    LabeledContent("落地", value: nodes.chainLabels.label(landing))
                    if let error {
                        Text(error.inAppLanguage).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                } footer: {
                    ChainEntryFooter(landing: landing, via: via)
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("保存") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSaving)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 440)
    }

    private func save() {
        guard via != initial else { dismiss(); return }
        isSaving = true
        error = nil
        Task {
            do {
                // The profile is saved either way; a message means the running core did not take it yet.
                let problem = try await controller.setChain(node: landing, via: via.isEmpty ? nil : via)
                isSaving = false
                if let problem { error = problem } else { dismiss() }
            } catch {
                isSaving = false
                self.error = String(localized: "无法保存：\(error.localizedDescription)")
            }
        }
    }
}
