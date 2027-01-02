import SwiftUI

/// The 诊断 section under the decision chain of the 连接 inspectors (DG1): one row per step, the name leading and the outcome
/// trailing. The first failing step's word is the answer, in the primary colour; no red and no icon (UX4). Nothing is shown until
/// 诊断 was pressed.
struct DiagnosisSection: View {
    let model: DiagnosisModel

    /// What the inspector scrolls to.
    static let anchor = "diagnosis"

    var body: some View {
        content.id(Self.anchor)
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .idle:
            EmptyView()
        case .running:
            InspectorBlock(String(localized: "诊断")) {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 8)
                    .accessibilityLabel("正在诊断")
            }
        case let .done(rows):
            InspectorBlock(String(localized: "诊断")) {
                ForEach(rows) { DiagnosisRowView(row: $0) }
            }
        case .failed:
            InspectorBlock(String(localized: "诊断")) {
                Text("无法诊断").foregroundStyle(.secondary).padding(.vertical, 4)
            }
        }
    }
}

private struct DiagnosisRowView: View {
    let row: DiagnosisRow

    var body: some View {
        HStack(spacing: 8) {
            Text(row.name).lineLimit(1).fixedSize()
            Spacer(minLength: 8)
            if let time = row.time {
                Text(time).foregroundStyle(.secondary).monospacedDigit().lineLimit(1).fixedSize()
            }
            Text(row.word)
                .foregroundStyle(row.isAnswer ? AnyShapeStyle(.primary) : AnyShapeStyle(.secondary))
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .frame(minHeight: 26)
        .help(row.help ?? "")
        .accessibilityElement(children: .combine)
    }
}

/// 诊断; pressing it again runs it again. One bordered button in the inspector's bar; the tooltip says it is a real connection.
struct DiagnoseButton: View {
    let model: DiagnosisModel
    let action: () -> Void

    var body: some View {
        Button("诊断", action: action)
            .disabled(model.isRunning)
            .help("会经过该应用的出口连接一次目标")
    }
}
