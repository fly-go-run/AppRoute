import SwiftUI

/// The 订阅 list: a row per subscription with the facts the user looks for, in the 订阅… sheet of 节点 (UX15). The address is not shown
/// anywhere; 编辑… takes a new one.
struct SubscriptionsSection: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    let isActive: Bool
    /// Where 添加… and 编辑… open the subscription sheet; the page's own when nil. A sheet of its own presents it itself, as
    /// the window cannot show a second sheet over it.
    var present: ((SubscriptionSheetRequest) -> Void)?

    @State private var actionState = SubscriptionActionState()

    var body: some View {
        let rows = controller.subscriptionRows
        Section {
            // An empty list shows only 添加…, no placeholder row.
            ForEach(rows) { row in
                rowView(row, refreshing: controller.refreshingSubscriptions.contains(row.id))
            }
        } header: {
            Text("订阅").font(.headline).foregroundStyle(.primary)
        } footer: {
            // Under the list and outside its card, like the mockup's 添加订阅…: a small capsule, not a word in the header.
            Button("添加…") { open(SubscriptionSheetRequest()) }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
                .disabled(!controller.canEditPolicies)
        }
        .subscriptionActions($actionState, isActive: isActive)
    }

    private func rowView(_ row: SubscriptionRow, refreshing: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.name).lineLimit(1)
                // An exception a node may be missing for; the update time is every row's, so it is in the tooltip.
                if let note = row.note { Text(note).font(.caption).foregroundStyle(.secondary) }
            }
            Spacer(minLength: 8)
            if refreshing { ProgressView().controlSize(.small) }
            SubscriptionTrailing(row: row)
            RowActionsMenu(name: row.name) { SubscriptionActionButtons(row: row, refreshing: refreshing, state: $actionState, present: open) }
        }
        .help(SubscriptionHelp.text(row, isServing: controller.isCoreServing(visible: pageIsActive)))
        .contextMenu { SubscriptionActionButtons(row: row, refreshing: refreshing, state: $actionState, present: open) }
    }

    @Environment(\.pageIsActive) private var pageIsActive

    private func open(_ request: SubscriptionSheetRequest) {
        if let present { present(request) } else { nav.subscriptionSheet = request }
    }
}

/// 订阅… in the ⋯ menu of 节点 (UX15): the list of subscriptions with their actions and 添加….
struct SubscriptionsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var request: SubscriptionSheetRequest?

    var body: some View {
        VStack(spacing: 0) {
            Form {
                SubscriptionsSection(isActive: true) { request = $0 }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(minWidth: 420, idealWidth: 480, maxWidth: .infinity, minHeight: 240, idealHeight: 300, maxHeight: .infinity)
        .sheet(item: $request) { SubscriptionSheet(request: $0) }
    }
}

/// What a subscription action in progress needs shown: the delete confirmation, or what could not be done.
/// Held by whoever lists subscriptions (`SubscriptionsSection`, the tiles' source headers) and attached with `.subscriptionActions`.
struct SubscriptionActionState {
    struct Problem: Identifiable {
        let id = UUID()
        let title: String
        let message: String
    }

    var deleting: String?
    /// What an action just taken could not do: an alert, not a paragraph in the section.
    var problem: Problem?
}

/// 更新 / 编辑… / 删除…, the one implementation behind a subscription's ⋯ menu and context menu, wherever it is listed (the
/// same three on the iPhone and Android).
struct SubscriptionActionButtons: View {
    let row: SubscriptionRow
    let refreshing: Bool
    @Binding var state: SubscriptionActionState
    /// Where 编辑… opens the subscription sheet; the page's own when nil.
    var present: ((SubscriptionSheetRequest) -> Void)?

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        if controller.isCoreServing(visible: pageIsActive) {
            Button("更新") { refresh() }
                .disabled(refreshing)
        }
        Button("编辑…") {
            let request = SubscriptionSheetRequest(editing: row.id)
            if let present { present(request) } else { nav.subscriptionSheet = request }
        }
        Divider()
        Button("删除…", role: .destructive) { requestDelete() }
    }

    /// The last node source cannot go: say so before asking.
    private func requestDelete() {
        if let refusal = controller.deletionRefusal(of: row.id) {
            state.problem = .init(title: String(localized: "无法删除订阅"), message: refusal)
        } else {
            state.problem = nil
            state.deleting = row.id
        }
    }

    private func refresh() {
        state.problem = nil
        Task { state.problem = await controller.refreshSubscription(row.id).map { .init(title: String(localized: "无法更新订阅"), message: $0) } }
    }
}

extension View {
    /// The alerts behind `SubscriptionActionButtons`. `isActive` keeps a kept page that is off screen from
    /// presenting them.
    func subscriptionActions(_ state: Binding<SubscriptionActionState>, isActive: Bool) -> some View {
        modifier(SubscriptionActionsModifier(state: state, isActive: isActive))
    }
}

private struct SubscriptionActionsModifier: ViewModifier {
    @Binding var state: SubscriptionActionState
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController

    func body(content: Content) -> some View {
        content
            .alert(state.problem?.title ?? "", isPresented: Binding(get: { isActive && state.problem != nil }, set: { if !$0 && isActive { state.problem = nil } }),
                   presenting: state.problem) { _ in
                Button("好") {}
            } message: { problem in
                Text(problem.message.inAppLanguage)
            }
            .alert(deleteTitle, isPresented: Binding(get: { state.deleting != nil }, set: { if !$0 { state.deleting = nil } }),
                   presenting: state.deleting) { id in
                Button("删除", role: .destructive) { delete(id) }
                Button("取消", role: .cancel) {}
            } message: { id in
                let message = deletionMessage(id)
                if !message.isEmpty { Text(message) }
            }
    }

    /// The nodes that go with it, then what breaks: apps, rules and chains that name its nodes, and the groups that draw from it
    /// (they go empty, and what points at them is blocked). Empty when there is nothing to say.
    private func deletionMessage(_ id: String) -> String {
        let nodes = SubscriptionEdit.nodeNames(of: id, state: controller.subscriptionStates[id]).count
        var sentences = nodes > 0 ? [String(localized: "同时删除 \(nodes) 个节点")] : []
        sentences += controller.references(toSubscription: id).deletionSentences(multiple: true)
        let groups = controller.groups(using: id)
        if !groups.isEmpty { sentences.append(String(localized: "策略组 \(ClashImport.names(groups)) 用到它，删除后这些组为空，指向它们的流量会被拦截。")) }
        return sentences.joined(separator: "\n")
    }

    private var deleteTitle: String {
        guard let id = state.deleting, let name = controller.subscriptionNames[id] else { return String(localized: "删除订阅？") }
        return String(localized: "删除 \(name)？")
    }

    private func delete(_ id: String) {
        Task { state.problem = await controller.deleteSubscription(id).map { .init(title: String(localized: "无法删除订阅"), message: $0) } }
    }
}

/// One value on the trailing side of a subscription's row: an exception when there is one, else the usage. Shared with 概览.
struct SubscriptionTrailing: View {
    let row: SubscriptionRow

    var body: some View {
        if let status = row.status {
            StatusBadge(word: status.word, help: status.help, blocksTraffic: status.blocksTraffic)
        } else if let usage = row.usage {
            Text(usage).foregroundStyle(.secondary).help(row.usageHelp ?? "")
        }
    }
}
