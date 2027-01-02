import SwiftUI

/// 导入的配置 on 规则: one row per imported Clash file (shown only while there is one): its name, and a failure when
/// there is one. The file's nodes are in 全部节点, its groups in 节点与策略组; here it can be imported again (the whole file
/// is replaced) or deleted (everything it created).
struct ImportedConfigsSection: View {
    let rows: [ProxyController.ImportedConfigRow]
    let reimport: () -> Void

    @EnvironmentObject private var controller: ProxyController
    @State private var deleting: String?
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("导入的配置")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: 44) }
                    HStack(spacing: 12) {
                        RuleRowIcon(systemName: "doc.text")
                        Text(row.name).font(.system(size: 13)).lineLimit(1)
                        Spacer(minLength: 8)
                        if let failure = row.failure { StatusBadge(word: String(localized: "无法读取"), help: failure) }
                        RowActionsMenu(name: row.name) { actions(row) }
                    }
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .contextMenu { actions(row) }
                }
            }
            .surface()
        }
        .alert("无法删除", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("好") {}
        } message: {
            Text(problem?.inAppLanguage ?? "")
        }
        .alert(deleteTitle, isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { id in
            Button("删除", role: .destructive) { delete(id) }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text("节点、策略组、规则集、订阅和规则会一起删除。")
        }
    }

    @ViewBuilder private func actions(_ row: ProxyController.ImportedConfigRow) -> some View {
        Button("重新导入…", action: reimport)
        Divider()
        Button("删除…", role: .destructive) { requestDelete(row.id) }
    }

    private var deleteTitle: String {
        guard let id = deleting, let row = rows.first(where: { $0.id == id }) else { return String(localized: "删除导入的配置？") }
        return String(localized: "删除 \(row.name)？")
    }

    private func requestDelete(_ id: String) {
        if let refusal = controller.deletionRefusal(ofImport: id) {
            problem = refusal
        } else {
            problem = nil
            deleting = id
        }
    }

    private func delete(_ id: String) {
        Task { problem = await controller.deleteImport(id) }
    }
}
