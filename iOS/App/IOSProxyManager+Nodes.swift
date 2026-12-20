import Foundation

/// The 节点 page's node and subscription edits (`IOSNodeEdits`). Each is saved, synced to iCloud and, while connected, applied
/// to the running tunnel the way adding a node or a subscription is (`persistAndApplyIfRunning`). Each answers the words of an
/// alert, or nil.
extension IOSProxyManager {
    var nodeDocument: IOSNodeDocument {
        IOSNodeDocument(shareLinks: state.shareLinks, rules: state.rules, profile: state.profile, secretURLs: state.secretURLs,
                        localSources: state.localSources)
    }

    /// The last node may go when no running core has to take the result.
    private var allowsNoNode: Bool { !isRunning || tailscaleOnly }

    private func save(_ document: IOSNodeDocument) -> String? {
        guard document != nodeDocument else { return nil }
        let previous = state
        state.shareLinks = document.shareLinks
        state.rules = document.rules
        state.profile = document.profile
        state.secretURLs = document.secretURLs
        state.localSources = document.localSources
        return saveSources(previous: previous)
    }

    func ownsNode(_ name: String) -> Bool { IOSNodeEdits.ownsNode(name, in: nodeDocument) }

    func canEditNode(_ name: String) -> Bool { IOSNodeEdits.canEdit(name, in: nodeDocument) }

    /// 添加 / 保存 of the node form. A field message stays in the form; a refusal comes back as the alert's words.
    func saveNodeForm(_ model: inout NodeFormModel) -> String? {
        switch model.save(into: nodeDocument) {
        case .failure(let refusal): return refusal.text
        case .success(let saved):
            return save(saved.document)
        }
    }

    /// 粘贴链接's 添加: the new rows of its preview, named as it showed them (`NodeList.adding`); lines that are not added
    /// (already there, a subscription address, unreadable) are not stored.
    func addNodes(_ rows: [NodeList.AddRow]) {
        var document = nodeDocument
        document.shareLinks = document.nodeList.adding(rows, chosen: Set(rows.filter(\.isAddable).map(\.id)))
        if let failure = save(document) { importAlertMessage = failure }
    }

    /// 删除… of a manual line that is no node (`NodeList.unrecognisedLines`).
    func deleteUnrecognisedLine(_ id: Int) {
        var document = nodeDocument
        document.shareLinks = document.nodeList.deletingUnrecognised(id)
        if let failure = save(document) { importAlertMessage = failure }
    }

    func renameNode(_ name: String, to proposed: String) -> String? {
        switch IOSNodeEdits.renaming(name, to: proposed, in: nodeDocument) {
        case .failure(let refusal): return refusal.text
        case .success(let document):
            return save(document)
        }
    }

    func deleteNode(_ name: String) -> String? {
        switch IOSNodeEdits.deleting(name, from: nodeDocument, allowsNoNode: allowsNoNode) {
        case .failure(let refusal): return refusal.text
        case .success(let document):
            return save(document)
        }
    }

    func editSubscription(id: String, name: String, url: String, interval: Int) -> String? {
        switch IOSNodeEdits.editingSubscription(id, name: name, url: url, interval: interval, in: nodeDocument) {
        case .failure(let problem): return problem.text
        case .success(let document):
            return save(document)
        }
    }

    /// Why an imported file cannot be deleted (something still names what it created, or it is the last node source), or nil.
    /// Asked before the confirmation, as on the Mac.
    func deletionRefusal(ofLocalSource id: String) -> String? {
        if case let .failure(problem) = ClashImportEdit.deleting(id, from: nodeDocument) { return problem.text }
        return nil
    }

    /// 删除… of an imported file: everything it created goes (the Mac's `ClashImportEdit.deleting`).
    func deleteLocalSource(id: String) -> String? {
        switch ClashImportEdit.deleting(id, from: nodeDocument) {
        case .failure(let problem): return problem.text
        case .success(let document):
            return save(document)
        }
    }

    /// The host of a subscription's address, the only part of it the page may show.
    func subscriptionSourceHost(id: String) -> String? { SubscriptionEdit.sourceHost(state.secretURLs[id]) }
}
