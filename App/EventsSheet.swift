import AppKit
import SwiftUI

/// 事件记录: everything of the last seven days, newest first, in day sections. A search field and a category menu narrow it;
/// the detail of a line is its tooltip, and 拷贝 (context menu) takes the time and the line.
struct EventsSheet: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.dismiss) private var dismiss

    @State private var category: EventCategory = .all
    @State private var search = ""

    var body: some View {
        let all = controller.sessionEvents.records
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
        .frame(minWidth: 480, idealWidth: 520, maxWidth: .infinity, minHeight: 360, idealHeight: 520, maxHeight: .infinity)
    }

    private func row(_ record: EventRecord) -> some View {
        HStack(spacing: 12) {
            Text(record.at, format: .dateTime.hour().minute())
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .frame(width: 46, alignment: .leading)
            Text(record.text).lineLimit(2)
            Spacer(minLength: 8)
        }
        .help(record.detail ?? "")
        .contextMenu {
            Button("拷贝") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(EventList.copyText(record), forType: .string)
            }
        }
    }
}
