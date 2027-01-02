import Foundation

/// The node form (AN2, AN3) apart from how it is drawn: the draft and what it started from, which field messages show, the link it
/// writes, and whether 添加 / 保存 may go ahead. The Mac's `NodeFormSheet` and the iPhone's `IOSNodeFormSheet` both draw this one
/// model, so a field is checked, a type change resets and a link is written the same way on both. Holds credentials in `draft`
/// only; it is never stored or logged.
struct NodeFormModel: Equatable {
    typealias FieldID = NodeLinkForm.FieldID

    /// What the name is checked against: the stored nodes, and whether rules or chains name the edited node (then its new name
    /// must be one a rule can carry).
    struct Context {
        var list: NodeList
        var isReferenced: Bool

        init(list: NodeList, isReferenced: Bool) {
            self.list = list
            self.isReferenced = isReferenced
        }

        init<D: NodeDocument>(document: D, editing: String?) {
            list = document.nodeList
            isReferenced = editing.map { !document.references(to: [$0]).isEmpty } ?? false
        }
    }

    /// The node's core name when editing (`HK-2` for a second `HK`); nil when adding.
    let editing: String?
    /// The edited node's link as stored; nil when adding.
    let original: String?
    var draft: NodeLinkForm.Draft
    /// What the form showed when it opened, to tell whether 保存 has anything to save; nil when adding.
    let initial: NodeLinkForm.Draft?
    /// A message shows once its field was left, or once 添加 / 保存 was pressed.
    private(set) var touched: Set<FieldID> = []
    var attempted = false

    /// Editing starts from the stored link read into fields; adding from `draft` (a type's defaults when nil). A link the form
    /// cannot read (`NodeLinkForm.parse` is nil) opens as an add of `draft`; callers offer 编辑… only where `NodeList.canEdit`.
    init(editing: String? = nil, original: String? = nil, draft: NodeLinkForm.Draft? = nil) {
        self.editing = editing
        self.original = original
        var start = draft ?? NodeLinkForm.Draft(kind: .vless)
        var initial: NodeLinkForm.Draft?
        if let editing, let original, var parsed = NodeLinkForm.parse(original) {
            // The name the core uses, which is what rules and policies refer to.
            parsed.name = editing
            start = parsed
            initial = parsed
        }
        self.draft = start
        self.initial = initial
    }

    var isAdding: Bool { editing == nil }
    var title: String { isAdding ? String(localized: "添加节点") : String(localized: "编辑节点") }
    var confirmTitle: String { isAdding ? String(localized: "添加") : String(localized: "保存") }

    /// The name as it is saved.
    var name: String { draft.name.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// The line the form writes; parameters it does not show and fields the edit did not touch keep the original's text.
    var link: String { NodeLinkForm.link(from: draft, keeping: original) }

    // A migrated exception is tied to the exact saved link. Changing it must
    // either restore normal verification or supply a supported HY2 pin.
    var certificateProblem: String? {
        guard draft.skipsCertificateCheck, link != original,
              NodeLinkForm.parse(link)?.skipsCertificateCheck == true,
              !(draft.kind == .hysteria2 && !draft.certificatePin.isEmpty) else { return nil }
        return "请先恢复证书验证，再保存节点"
    }

    // MARK: Checking

    func problems(in context: Context) -> [FieldID: String] {
        var found = NodeLinkForm.problems(in: draft)
        if name != editing, let problem = context.list.nameProblem(draft.name, renaming: editing, needsRuleSafeName: context.isReferenced) {
            found[.name] = problem.text
        }
        return found
    }

    /// The field's message, once it was left or 添加 / 保存 was pressed.
    func message(for field: FieldID, in context: Context) -> String? {
        attempted || touched.contains(field) ? problems(in: context)[field] : nil
    }

    /// The same node already exists: the link without its name is the identity (AN1's 已存在).
    func isDuplicate(in context: Context) -> Bool {
        guard problems(in: context).keys.allSatisfy({ $0 == .name }) else { return false }
        if let editing { return context.list.previewReplacing(editing, with: link)?.status == .duplicate }
        return context.list.previewAdding(link).first?.status == .duplicate
    }

    /// Whether the draft differs from what the form opened with (always, when adding).
    var hasDraftChanges: Bool { initial == nil || draft != initial }

    /// Every field but the name is fine, so the link can be tested.
    func isTestable(in context: Context) -> Bool { problems(in: context).keys.allSatisfy { $0 == .name } }

    // MARK: Changing

    mutating func leave(_ field: FieldID?) {
        if let field { touched.insert(field) }
    }

    /// Another type starts from that type's defaults; what the types share (name, address) stays.
    mutating func changeKind(_ kind: NodeLinkForm.Kind) {
        guard kind != draft.kind else { return }
        draft = NodeLinkForm.Draft(kind: kind, name: draft.name, host: draft.host)
        touched = []
    }

    /// After 传输 or 安全 changed: WebSocket has no Reality, and Vision needs TCP with TLS or Reality.
    mutating func fitChoices() {
        if draft.transport == .ws, draft.security == .reality { draft.security = .tls }
        if draft.transport != .tcp || draft.security == .none { draft.usesVision = false }
    }

    /// 添加 / 保存 pressed: the document with the node added, or with the edited node replaced and renamed (every reference
    /// moved as 重命名… does), and the node's name afterwards. Nothing changes when a field is wrong or the node exists.
    /// `entry` is the 入口 the Mac form offers (nil leaves the chain as it is).
    mutating func save<D: NodeDocument>(into document: D, entry: String? = nil) -> Result<(document: D, name: String), NodeEdit.EditRefusal> {
        attempted = true
        let context = Context(document: document, editing: editing)
        // The fields say what is wrong once `attempted` is set; the refusal carries the first message for a caller without them.
        if let problem = problems(in: context).sorted(by: { "\($0.key)" < "\($1.key)" }).first?.value {
            return .failure(NodeEdit.EditRefusal(text: problem))
        }
        if let certificateProblem { return .failure(NodeEdit.EditRefusal(text: certificateProblem)) }
        guard !isDuplicate(in: context) else { return .failure(NodeEdit.EditRefusal(text: "已存在")) }
        if let editing {
            return NodeEdit.editing(editing, link: link, name: name, entry: entry, in: document).map { ($0, name) }
        }
        return NodeEdit.adding(link: link, to: document).map { ($0.document, $0.name.isEmpty ? name : $0.name) }
    }

    // MARK: What the form shows

    /// UUID for the types that authenticate with one, else 密码.
    var secretTitle: String { [.vless, .vmess, .tuic].contains(draft.kind) ? "UUID" : String(localized: "密码") }
    var secretPrompt: String { draft.secretIsOptional ? String(localized: "可选") : String(localized: "必填") }
    var passwordPrompt: String { draft.passwordIsOptional ? String(localized: "可选") : String(localized: "必填") }
    /// SNI and Host default to the address.
    var sameAsHostPrompt: String { draft.host.isEmpty ? String(localized: "同地址") : draft.host }

    /// The 传输 choices: VLESS has all three; Trojan and VMess TCP or WebSocket; the others none.
    var transports: [NodeLinkForm.Transport] {
        switch draft.kind {
        case .vless: return NodeLinkForm.Transport.allCases
        case .vmess, .trojan: return [.tcp, .ws]
        case .hysteria2, .tuic, .shadowsocks, .anytls: return []
        }
    }

    /// 路径 and Host follow any transport but TCP.
    var showsPathAndHost: Bool { !transports.isEmpty && draft.transport != .tcp }

    /// The 安全 choices: VLESS all three (no Reality over WebSocket), VMess 无 or TLS; the others have none to choose.
    var securities: [NodeLinkForm.Security] {
        switch draft.kind {
        case .vless: return NodeLinkForm.Security.allCases.filter { !($0 == .reality && draft.transport == .ws) }
        case .vmess: return [.none, .tls]
        case .hysteria2, .tuic, .trojan, .shadowsocks, .anytls: return []
        }
    }

    /// 流控 (Vision): VLESS over TCP with TLS or Reality.
    var offersVision: Bool { draft.kind == .vless && draft.security != .none && draft.transport == .tcp }
}
