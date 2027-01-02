import Foundation

/// The parts of the iPhone's saved state that node and subscription edits change, as a `NodeDocument`, so the 节点 page edits
/// through the Mac's `NodeEdit`, `SubscriptionEdit` and `NodeFormModel` rather than a copy of them. The iPhone has no app
/// policies: `policies` is always empty and writing it does nothing.
struct IOSNodeDocument: ImportedSourceDocument, Equatable {
    var shareLinks: String
    var rules: String
    var profile: RoutingProfile?
    var secretURLs: [String: String]
    /// An imported file's node YAML by source id (`RoutingProfile.localSources`), so deleting the file takes it too.
    var localSources: [String: String] = [:]

    var policies: [AppPolicy] {
        get { [] }
        set {}
    }
}

/// The 节点 page's edits on the iPhone, pure so the Mac's test target drives them. Each answers the document to save or the
/// words of an alert; nothing is saved here.
enum IOSNodeEdits {
    /// Link imports use the same identity and naming rules as the paste sheet.
    static func importing(_ text: String, in document: IOSNodeDocument) -> String? {
        let list = document.nodeList
        let rows = list.previewAdding(NodePasteDraft(text).text)
        let chosen = Set(rows.filter(\.isAddable).map(\.id))
        guard !chosen.isEmpty else { return nil }
        return list.adding(rows, chosen: chosen)
    }

    /// A manual node (one of the stored share links) by its core name; subscription and imported nodes are read-only.
    static func ownsNode(_ name: String, in document: IOSNodeDocument) -> Bool {
        document.nodeList.entry(named: name) != nil
    }

    /// 编辑… is offered for a manual node whose link the form can show (as on the Mac, `NodeList.canEdit`).
    static func canEdit(_ name: String, in document: IOSNodeDocument) -> Bool {
        document.nodeList.canEdit(name)
    }

    /// The form for `name`, opened on its stored link; nil when it is not a manual node the form can show.
    static func form(editing name: String, in document: IOSNodeDocument) -> NodeFormModel? {
        guard let link = document.nodeList.link(of: name), NodeLinkForm.parse(link) != nil else { return nil }
        return NodeFormModel(editing: name, original: link)
    }

    /// 重命名…: what is wrong with `proposed`, nil when it can be saved (or is the current name).
    static func renameProblem(_ name: String, to proposed: String, in document: IOSNodeDocument) -> String? {
        let trimmed = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed != name else { return nil }
        if var edit = form(editing: name, in: document) {
            edit.draft.name = trimmed
            if let problem = edit.certificateProblem { return problem }
        }
        let referenced = !document.references(to: [name]).isEmpty
        return document.nodeList.nameProblem(proposed, renaming: name, needsRuleSafeName: referenced)?.text
    }

    /// 重命名…: the share link renamed, and every rule, chain and group that named the node moved with it.
    static func renaming(_ name: String, to proposed: String, in document: IOSNodeDocument) -> Result<IOSNodeDocument, NodeEdit.EditRefusal> {
        if let problem = renameProblem(name, to: proposed, in: document) {
            return .failure(NodeEdit.EditRefusal(text: problem))
        }
        return NodeEdit.renaming(name, to: proposed, in: document).mapError { NodeEdit.EditRefusal(text: $0.text) }
    }

    /// The delete confirmation's message: what breaks, one sentence per kind; empty when nothing does.
    static func deletionMessage(_ name: String, in document: IOSNodeDocument) -> String {
        document.references(to: [name]).deletionSentences(multiple: false).joined(separator: "\n")
    }

    /// 删除…: the node's line gone. The last node may go only when no running core has to take the result (`allowsNoNode`:
    /// Rabbo off, or 仅 Tailscale).
    static func deleting(_ name: String, from document: IOSNodeDocument, allowsNoNode: Bool) -> Result<IOSNodeDocument, NodeEdit.DeleteRefusal> {
        guard ownsNode(name, in: document) else { return .failure(NodeEdit.DeleteRefusal(text: "只能删除手动添加的节点")) }
        return NodeEdit.deleting([name], from: document, allowsNoNode: allowsNoNode)
    }

    /// 编辑… of a subscription: name, interval and, unless `url` is blank, a new address, checked as the Mac's sheet checks it.
    static func editingSubscription(_ id: String, name: String, url: String, interval: Int? = nil,
                                    in document: IOSNodeDocument) -> Result<IOSNodeDocument, SubscriptionEdit.Problem> {
        let address = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return SubscriptionEdit.editing(id, name: name, url: address.isEmpty ? nil : address, interval: interval, in: document)
    }

    /// The delete confirmation's message for a source (a subscription or an imported file) whose nodes are `members`: how many
    /// go with it, then what breaks; empty when there is nothing to say.
    static func sourceDeletionMessage(members: [String], in document: IOSNodeDocument) -> String {
        var sentences = members.isEmpty ? [] : [String(localized: "同时删除 \(members.count) 个节点", locale: AppLanguage.numbers)]
        sentences += document.references(to: Set(members)).deletionSentences(multiple: true)
        return sentences.joined(separator: "\n")
    }
}

extension IOSNodeEdits {
    /// The manual nodes by core name, and those 编辑… can open: read once per page, not once per tile.
    struct Manual: Equatable {
        var owned: Set<String> = []
        var editable: Set<String> = []
    }

    static func manual(in document: IOSNodeDocument) -> Manual {
        let list = document.nodeList
        let owned = Set(list.nodes.map(\.name))
        return Manual(owned: owned, editable: owned.filter(list.canEdit))
    }
}
