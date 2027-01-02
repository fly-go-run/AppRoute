import AppKit
import SwiftUI

/// 事件记录: everything of the last seven days, newest first, in day sections. A search field and a category menu narrow it;
/// the detail of a line is its tooltip, and 拷贝 (context menu) takes the time and the line.
struct EventsSheet: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var changes: AgentChanges
    @Environment(\.dismiss) private var dismiss

    @State private var category: EventCategory = .all
    @State private var search = ""
    @State private var undoProblem: String?

    var body: some View {
        // A change that waits to be kept has no outcome yet, but it can be taken back.
        let all = controller.sessionEvents.records + [changes.active.map(AgentChangeAnswers.pendingRecord)].compactMap { $0 }
        let shown = EventList.filtered(all, category: category, search: search)
        let sections = EventList.sections(shown)
        let now = Date()
        VStack(spacing: 0) {
            Text("事件记录").font(.headline)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 20)
                .padding(.top, 16)
            HStack(spacing: 10) {
                TextField("搜索", text: $search)
                    .textFieldStyle(.roundedBorder)
                Picker("类别", selection: $category) {
                    ForEach(EventCategory.allCases) { Text($0.title).tag($0) }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .fixedSize()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            Divider()
            if sections.isEmpty {
                ContentUnavailableView {
                    Label(search.isEmpty ? "没有事件" : "没有匹配的事件", systemImage: "list.bullet")
                }
                .frame(maxHeight: .infinity)
            } else {
                List {
                    ForEach(sections) { section in
                        Section(EventList.title(of: section.day, now: now)) {
                            ForEach(section.records) { record in
                                row(record)
                            }
                        }
                    }
                }
                .listStyle(.plain)
            }
            HStack {
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .alert(undoProblem?.inAppLanguage ?? "", isPresented: Binding(get: { undoProblem != nil }, set: { if !$0 { undoProblem = nil } })) {}
        .frame(minWidth: 480, idealWidth: 520, maxWidth: .infinity, minHeight: 360, idealHeight: 520, maxHeight: .infinity)
    }

    /// The change this line can take back: only the line of the change itself, not the one that says it was taken back.
    private func undoable(_ record: EventRecord) -> String? {
        AgentChangeAnswers.changeID(of: record).flatMap { changes.canUndo($0) ? $0 : nil }
    }

    private func row(_ record: EventRecord) -> some View {
        HStack(spacing: 12) {
            Text(record.at, format: .dateTime.hour().minute())
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .frame(width: 46, alignment: .leading)
            Text(record.text.inAppLanguage).lineLimit(2)
            Spacer(minLength: 8)
            if let id = undoable(record) {
                Button("撤销") { Task { undoProblem = await changes.undoByOwner(id) } }
                    .controlSize(.small)
            }
        }
        .help(record.detail?.inAppLanguage ?? "")
        .contextMenu {
            Button("拷贝") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(EventList.copyText(record), forType: .string)
            }
        }
    }
}
