import SwiftUI

/// A page's manual-node actions (节点 and a group's page): 编辑… / 重命名… / 删除… in a tile's context menu, and the sheets and the
/// confirmation they open. SourceNodeMenu handles local imports and subscription copies.
@MainActor
@Observable
final class IOSNodeActions {
    struct Form: Identifiable {
        let id = UUID()
        let model: NodeFormModel
    }

    struct Target: Identifiable {
        /// The node's core name.
        let id: String
    }

    var sourceNode: SourceNodeEdit?
    var form: Form?
    var renaming: Target?
    var deleting: Target?
    var problem: String?

    func add() { form = Form(model: NodeFormModel()) }

    func edit(_ name: String, manager: IOSProxyManager) {
        guard let model = IOSNodeEdits.form(editing: name, in: manager.nodeDocument) else { return }
        form = Form(model: model)
    }
}

/// The context menu of a node in a source or a group.
struct IOSNodeMenuItems: View {
    let manager: IOSProxyManager
    let actions: IOSNodeActions
    let manual: IOSNodeEdits.Manual
    let name: String

    var body: some View {
        SourceNodeMenu(name: name, manual: manual.owned.contains(name), profile: manager.state.profile) {
            actions.sourceNode = $0
        }
        if manual.owned.contains(name) {
            if manual.editable.contains(name) {
                Button("编辑…", systemImage: "square.and.pencil") { actions.edit(name, manager: manager) }
            }
            // Not a second pencil beside 编辑…'s.
            Button("重命名…", systemImage: "character.cursor.ibeam") { actions.renaming = .init(id: name) }
            Divider()
            Button("删除…", systemImage: "trash", role: .destructive) { actions.deleting = .init(id: name) }
        }
    }
}

private struct IOSNodeActionsModifier: ViewModifier {
    @Bindable var actions: IOSNodeActions
    let manager: IOSProxyManager

    func body(content: Content) -> some View {
        content
            .sheet(item: $actions.sourceNode) { request in
                SourceNodeSheet(request: request, document: { manager.nodeDocument },
                                cachedNode: manager.cachedNode, save: { manager.saveSourceNode($0) })
            }
            .sheet(item: $actions.form) { form in
                IOSNodeFormSheet(manager: manager, model: form.model)
            }
            .sheet(item: $actions.renaming) { target in
                IOSRenameNodeSheet(manager: manager, name: target.id)
            }
            // The one delete confirmation of the app: 删除 <name>？, what breaks only when something does, 删除 / 取消.
            .alert(
                "删除 \(IOSDisplay.outbound(actions.deleting?.id ?? ""))？",
                isPresented: Binding(get: { actions.deleting != nil }, set: { if !$0 { actions.deleting = nil } }),
                presenting: actions.deleting
            ) { target in
                Button("删除", role: .destructive) {
                    actions.problem = manager.deleteNode(target.id)
                }
                Button("取消", role: .cancel) {}
            } message: { target in
                let message = IOSNodeEdits.deletionMessage(target.id, in: manager.nodeDocument)
                if !message.isEmpty { Text(message) }
            }
            .alert("操作未完成", isPresented: Binding(get: { actions.problem != nil }, set: { if !$0 { actions.problem = nil } })) {
                Button("好") {}
            } message: {
                Text(actions.problem?.inAppLanguage ?? "")
            }
    }
}

extension View {
    /// Presents what `actions` asks for: the node form, 重命名…, the delete confirmation and a refusal.
    func iosNodeActions(_ actions: IOSNodeActions, manager: IOSProxyManager) -> some View {
        modifier(IOSNodeActionsModifier(actions: actions, manager: manager))
    }
}
