import Foundation

/// The add sheet's temporary secret input and row selections. Recovery never copies a stored credential back to a field.
struct NodePasteDraft: CustomStringConvertible, CustomDebugStringConvertible {
    private var lines: [String]
    private(set) var unchecked: Set<Int> = []

    init(_ text: String? = nil) { lines = Self.split(text ?? "") }

    var text: String { lines.joined(separator: "\n") }
    var description: String { "NodePasteDraft(\(lines.count) lines)" }
    var debugDescription: String { description }

    private static func split(_ text: String) -> [String] {
        if let expanded = expandBase64Links(text) { return expanded }
        return text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// A base64-encoded block of share links (as subscriptions or v2rayN / Shadowrocket export): expand only when the input
    /// has no `://` of its own and decodes to UTF-8 containing at least one link or subscription address.
    private static func expandBase64Links(_ text: String) -> [String]? {
        guard !text.contains("://") else { return nil }
        let compact = text.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) }
        guard compact.count >= 8 else { return nil }
        let candidate = String(String.UnicodeScalarView(compact))
        guard candidate.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+/=-_".contains($0)) }) else { return nil }
        guard let decoded = decodeBase64UTF8(candidate) else { return nil }
        let lines = decoded.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard lines.contains(where: { ShareLinks.looksLikeLink($0) || subscriptionInfo(of: $0) != nil }) else { return nil }
        return lines
    }

    private static func decodeBase64UTF8(_ text: String) -> String? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !s.isEmpty else { return nil }
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s), !data.isEmpty else { return nil }
        return String(data: data, encoding: .utf8)
    }

    mutating func setChecked(_ checked: Bool, at id: Int) {
        guard lines.indices.contains(id) else { return }
        if checked { unchecked.remove(id) } else { unchecked.insert(id) }
    }

    /// Appends the lines; a single-link draft (替换链接…) keeps only the newest one.
    mutating func insert(_ text: String, singleLink: Bool = false) {
        let added = Self.split(text)
        guard !added.isEmpty else { return }
        if singleLink {
            lines = [added[added.count - 1]]
            unchecked = []
        } else {
            lines.append(contentsOf: added)
        }
    }

    mutating func remove(_ ids: Set<Int>) {
        let remaining = lines.enumerated().filter { !ids.contains($0.offset) }
        unchecked = Set(remaining.enumerated().compactMap { index, line in unchecked.contains(line.offset) ? index : nil })
        lines = remaining.map(\.element)
    }

    /// What a recovery row shows instead of its number: `scheme://host` of the line. Never userinfo, path, query or fragment (they hold
    /// credentials and tokens), and no host when the text after `://` is not one (`vmess://` and `ss://` carry a base64 blob there).
    func excerpt(at id: Int) -> String? {
        guard lines.indices.contains(id) else { return nil }
        return Self.excerpt(of: lines[id])
    }

    static func excerpt(of line: String) -> String? {
        guard let separator = line.range(of: "://") else { return nil }
        let scheme = line[..<separator.lowerBound]
        guard (1...16).contains(scheme.count), scheme.first?.isLetter == true,
              scheme.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+.-".contains($0)) }) else { return nil }
        let rest = line[separator.upperBound...]
        let authority = rest.prefix { !"/?#".contains($0) }
        let hasUserinfo = authority.contains("@")
        var host = Substring(authority.split(separator: "@", omittingEmptySubsequences: false).last ?? "")
        if host.hasPrefix("[") {
            guard let close = host.firstIndex(of: "]") else { return "\(scheme)://" }
            host = host[host.startIndex...close]
        } else if let colon = host.firstIndex(of: ":") {
            host = host[..<colon]
        }
        let isName = !host.isEmpty && host.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || ".-_[]:".contains($0)) }
        // Without userinfo a host has a dot or is bracketed; a bare run of letters is a base64 payload.
        let looksLikeHost = isName && (hasUserinfo || host.contains(".") || host.hasPrefix("["))
        return looksLikeHost ? "\(scheme)://\(host)" : "\(scheme)://"
    }

    /// Only used to prefill the subscription's masked field, never a preview label or a navigation request.
    /// Recognises plain `http(s)://` addresses as well as Shadowrocket's `sub://base64(https://…)#remarks`.
    func subscriptionAddress(at id: Int) -> String? {
        guard lines.indices.contains(id) else { return nil }
        return Self.subscriptionInfo(of: lines[id])?.address
    }

    /// Suggested subscription name carried by a `sub://…#remarks` link, if any.
    func subscriptionName(at id: Int) -> String? {
        guard lines.indices.contains(id) else { return nil }
        return Self.subscriptionInfo(of: lines[id])?.name
    }

    static func subscriptionInfo(of line: String) -> (address: String, name: String?)? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if let direct = SubscriptionEdit.recognizedURL(trimmed) { return (direct, nil) }
        guard let sep = trimmed.range(of: "://"), trimmed[..<sep.lowerBound].lowercased() == "sub" else { return nil }
        let rest = String(trimmed[sep.upperBound...])
        let hashSplit = rest.firstIndex(of: "#")
        let beforeHash = hashSplit.map { String(rest[..<$0]) } ?? rest
        let fragment = hashSplit.map { String(rest[rest.index(after: $0)...]) }
        let querySplit = beforeHash.firstIndex(of: "?")
        let payload = querySplit.map { String(beforeHash[..<$0]) } ?? beforeHash
        let queryText = querySplit.map { String(beforeHash[beforeHash.index(after: $0)...]) }
        guard let decoded = decodeBase64UTF8(payload)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let valid = SubscriptionEdit.recognizedURL(decoded) else { return nil }
        var name = fragment.flatMap { $0.isEmpty ? nil : ($0.removingPercentEncoding ?? $0) }
        if name == nil, let queryText {
            for pair in queryText.split(separator: "&", omittingEmptySubsequences: true) {
                if let eq = pair.firstIndex(of: "="), pair[..<eq] == "remarks" {
                    let raw = String(pair[pair.index(after: eq)...]).replacingOccurrences(of: "+", with: " ")
                    let text = (raw.removingPercentEncoding ?? raw).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !text.isEmpty { name = text }
                    break
                }
            }
        }
        return (valid, name?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty)
    }
}

/// One node of the stored share-link text, as the 节点与策略组 page shows it. Deliberately holds no credential (UUID, password,
/// key): those stay in the link, which only `NodeList` reads. The descriptions list name, protocol and server only.
struct NodeEntry: Identifiable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The name the core gives the node (`NodeNaming.effectiveNames`), which is what rules, policies and chains refer to.
    let name: String
    let protocolLabel: String
    let server: String
    let port: Int?
    /// Display only: `WebSocket`, `gRPC`, ... nil when the link does not say (and for Shadowsocks).
    let transport: String?
    /// `TLS` or `Reality`.
    let security: String?
    let sni: String?
    let flow: String?
    /// The link asks to skip the certificate check and names no pin: the core leaves the node out (rust-core/README.md). A link
    /// carried over from before the iPhone's update is the one exception, so only the Mac shows this.
    var skipsCertificateCheck = false

    var id: String { name }

    /// What the core does not support about the node, as `DelayState.unsupported` carries it; nil for a node it runs.
    var unsupported: DelayState? { skipsCertificateCheck ? .unsupported([String(localized: "跳过证书验证")]) : nil }

    /// The inspector's 协议: 安全 has Reality there, so the protocol is not repeated with it (the table keeps `VLESS Reality`).
    var inspectorProtocol: String {
        NodeConnectionFacts.inspectorProtocol(protocolLabel, security: security)
    }

    /// `host:port`, IPv6 in brackets.
    var hostPort: String {
        let host = server.contains(":") ? "[\(server)]" : server
        return port.map { "\(host):\($0)" } ?? host
    }

    var description: String { "\(name) · \(protocolLabel) · \(server)" }
    var debugDescription: String { description }
}

/// How the core names nodes, so the app shows the name the core uses, and which names
/// a node may be given.
enum NodeNaming {
    /// The rule-update group the core creates for the profile's rule sets.
    static let ruleUpdateGroup = "规则更新 · 内置"

    /// Names a node cannot take besides built-in targets: the profile's groups, the core's rule-update group and the hidden
    /// entry group of a chained node.
    static func taken(profile: RoutingProfile?) -> Set<String> {
        var names: Set<String> = [ruleUpdateGroup]
        guard let profile else { return names }
        names.formUnion(profile.groups.map(\.name))
        names.formUnion(profile.chains.map { $0.node + RoutingProfile.entrySuffix })
        return names
    }

    /// How a name is written after the `#` of a link; the one encoder of rename and of the node form (AN2).
    static func encodedFragment(_ name: String) -> String {
        name.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? name
    }

    /// A group or node name the rule syntax can carry; one with a comma or newline can never be chosen.
    static func isExpressible(_ name: String) -> Bool {
        RoutingRules.rule(for: AppPolicy(match: .executable(path: "/"), displayName: "", action: .proxy(target: name))) != nil
    }

    /// The core renames a node with an empty or built-in name to `节点-<position>`.
    static func isReserved(_ name: String) -> Bool {
        RoutingProfile.reservedNames.contains(name) || RoutingProfile.reservedNames.contains(name.uppercased())
    }

    /// The names the core ends up with for nodes whose links carry `raw` (nil = no name), in order: trimmed, empty or built-in
    /// names replaced by `节点-<position>`, duplicates and names in `taken` suffixed `-2`, `-3`.
    static func effectiveNames(of raw: [String?], taken: Set<String>) -> [String] {
        var used = taken
        var names: [String] = []
        for (index, candidate) in raw.enumerated() {
            var name = (candidate ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if name.isEmpty || isReserved(name) { name = "节点-\(index + 1)" }
            let base = name
            var n = 2
            while used.contains(name) {
                name = "\(base)-\(n)"
                n += 1
            }
            used.insert(name)
            names.append(name)
        }
        return names
    }

    /// Why a name cannot be used.
    enum Problem: Error, Equatable, Sendable {
        case empty
        case taken
        case reserved
        case suffix
        case controlCharacters
        /// A comma cannot be written into a rule, so a node that rules refer to cannot be given such a name.
        case notExpressible
        /// A rule, policy or chain that names the node could not be rewritten: nothing is changed.
        case referencesBlocked

        var text: String {
            switch self {
            case .empty: return "不能为空"
            case .taken: return "已有同名节点"
            case .reserved: return "与策略组或内置目标重名"
            case .suffix: return "名称不能以「\(RoutingRules.fallbackSuffix.trimmingCharacters(in: .whitespaces))」或「\(RoutingProfile.entrySuffix.trimmingCharacters(in: .whitespaces))」结尾"
            case .controlCharacters: return "名称不能包含换行"
            case .notExpressible: return "名称含逗号，规则无法引用它"
            case .referencesBlocked: return "引用这个节点的规则无法改写"
            }
        }
    }
}

/// The share-link text (`ProxyConfiguration.shareLinks`, the one place links live) read as a list of nodes, one per link line.
/// A view of that text: every line keeps the exact text it was read from, so whatever an operation does not touch is
/// written back byte for byte, and a line that is no node (blank, comment, unknown scheme, unparsable) stays as an opaque
/// line. Operations return the new text; nothing is stored here.
///
/// Secrets stay in the link: nothing here logs, describes or exposes a credential, and `NodeEntry` has no field for one.
struct NodeList: Equatable, Sendable {
    private enum Slot: Equatable, Sendable {
        case node(NodeEntry, ParsedLink)
        /// Blank, comment or anything else; `isUnrecognised` says whether the page should count it.
        case opaque
    }

    private var lines: [String]
    private var slots: [Slot]
    /// Names the nodes may not take (profile groups, ...), as given at init.
    private let taken: Set<String>

    let nodes: [NodeEntry]
    /// Indices into `lines` of the lines that are neither blank, nor a `#` comment, nor a node.
    private let unrecognisedIndices: [Int]

    /// A line that is no node, as the page lists it: `无法识别的一行`, and only its scheme (`wireguard://`) when it has one. The rest
    /// of the line may be a credential and is never shown.
    struct UnrecognisedLine: Identifiable, Equatable, Sendable {
        /// The line's position in the text.
        let id: Int
        let label = String(localized: "无法识别的一行")
        let scheme: String?
    }

    var unrecognisedLines: [UnrecognisedLine] {
        unrecognisedIndices.map { UnrecognisedLine(id: $0, scheme: Self.scheme(of: lines[$0].trimmingCharacters(in: .whitespacesAndNewlines))) }
    }

    private static func scheme(of line: String) -> String? {
        guard let range = line.range(of: "://"), range.lowerBound != line.startIndex else { return nil }
        let scheme = line[line.startIndex..<range.lowerBound]
        guard scheme.count <= 24, scheme.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+-.".contains($0)) }) else { return nil }
        return scheme.lowercased() + "://"
    }

    var unrecognisedCount: Int { unrecognisedIndices.count }
    var text: String { lines.joined(separator: "\n") }
    var isEmpty: Bool { nodes.isEmpty && unrecognisedIndices.isEmpty }

    init(text: String, taken: Set<String> = []) {
        self.taken = taken
        let lines = text.components(separatedBy: "\n")
        var parsed: [(index: Int, link: ParsedLink)] = []
        var unrecognised: [Int] = []
        for (index, line) in lines.enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            if let link = ParsedLink(trimmed) { parsed.append((index, link)) } else { unrecognised.append(index) }
        }
        let names = NodeNaming.effectiveNames(of: parsed.map(\.link.name), taken: taken)
        var slots = [Slot](repeating: .opaque, count: lines.count)
        var nodes: [NodeEntry] = []
        for (position, item) in parsed.enumerated() {
            let entry = item.link.entry(named: names[position])
            slots[item.index] = .node(entry, item.link)
            nodes.append(entry)
        }
        self.lines = lines
        self.slots = slots
        self.nodes = nodes
        unrecognisedIndices = unrecognised
    }

    func entry(named name: String) -> NodeEntry? { nodes.first { $0.name == name } }

    /// The stored nodes the core leaves out, as rows after a group's `members`: a node that vanished without a word is looked for.
    func skippedRows(besides members: [NodeRow]) -> [NodeRow] {
        let listed = Set(members.map(\.name))
        return nodes.compactMap { node in
            guard let unsupported = node.unsupported, !listed.contains(node.name) else { return nil }
            return NodeRow(name: node.name, type: node.protocolLabel, delay: unsupported, isCurrent: false, isTestable: false)
        }
    }

    /// The raw link of a node, for 拷贝分享链接 (the owner's own action; the link is never shown or logged).
    func link(of name: String) -> String? {
        guard let index = index(of: name) else { return nil }
        return lines[index].trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// 编辑…: a manual node whose link the form can show (AN2).
    func canEdit(_ name: String) -> Bool {
        link(of: name).flatMap(NodeLinkForm.parse) != nil
    }

    /// The links of several nodes, one per line, in list order.
    func links(of names: Set<String>) -> String {
        nodes.filter { names.contains($0.name) }.compactMap { link(of: $0.name) }.joined(separator: "\n")
    }

    private func parsed(_ name: String) -> ParsedLink? {
        index(of: name).flatMap { if case let .node(_, link) = slots[$0] { return link } else { return nil } }
    }

    private func index(of name: String) -> Int? {
        slots.firstIndex { if case let .node(entry, _) = $0 { return entry.name == name } else { return false } }
    }

    // MARK: Names

    /// Why `proposed` (as typed; surrounding blanks are ignored) cannot be the name of the node `renaming`, or nil.
    /// `needsRuleSafeName`: rules, policies or chains refer to the node, and the rewritten rule line must stay valid.
    func nameProblem(_ proposed: String, renaming current: String?, needsRuleSafeName: Bool = false) -> NodeNaming.Problem? {
        let name = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty { return .empty }
        if name.rangeOfCharacter(from: .controlCharacters) != nil { return .controlCharacters }
        if name.hasSuffix(RoutingRules.fallbackSuffix) || name.hasSuffix(RoutingProfile.entrySuffix) { return .suffix }
        if NodeNaming.isReserved(name) || taken.contains(name) { return .reserved }
        if name != current, nodes.contains(where: { $0.name == name }) { return .taken }
        if needsRuleSafeName, name != current, !NodeNaming.isExpressible(name) { return .notExpressible }
        return nil
    }

    // MARK: Operations

    /// This list with every node's effective name written into its link wherever the stored name differs (a duplicate that
    /// the core calls `HK-2`, an unnamed node it calls `节点-3`). A rename or delete shifts those names (the second `#HK`
    /// becomes `HK` when the first goes), and every app policy, rule and chain that named the node would silently move to
    /// another server; pinning first keeps each remaining node under the name it has now.
    private var pinned: NodeList {
        var lines = lines
        var changed = false
        for (index, slot) in slots.enumerated() {
            guard case let .node(entry, link) = slot else { continue }
            if link.name?.trimmingCharacters(in: .whitespacesAndNewlines) != entry.name {
                lines[index] = link.rewritten(line: lines[index], name: entry.name)
                changed = true
            }
        }
        return changed ? NodeList(text: lines.joined(separator: "\n"), taken: taken) : self
    }

    /// The text with `name` renamed (the link's fragment, or the `ps` of a base64 vmess link rewritten; the rest of the line
    /// is untouched, apart from the names pinned as above).
    func rename(_ name: String, to proposed: String, needsRuleSafeName: Bool = false) -> Result<String, NodeNaming.Problem> {
        guard index(of: name) != nil else { return .success(text) }
        let new = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        if let problem = nameProblem(new, renaming: name, needsRuleSafeName: needsRuleSafeName) { return .failure(problem) }
        guard new != name else { return .success(text) }
        let base = pinned
        guard let index = base.index(of: name), case let .node(_, link) = base.slots[index] else { return .success(text) }
        var lines = base.lines
        lines[index] = link.rewritten(line: lines[index], name: new)
        return .success(lines.joined(separator: "\n"))
    }

    /// The text without the nodes called `names`; the nodes that stay keep the names they have now.
    func deleting(_ names: Set<String>) -> String {
        let base = pinned
        let doomed = Set(base.nodes.filter { names.contains($0.name) }.compactMap { base.index(of: $0.name) })
        return base.remove(doomed)
    }

    /// The text without the line `id` of `unrecognisedLines`.
    func deletingUnrecognised(_ id: Int) -> String { unrecognisedIndices.contains(id) ? remove([id]) : text }

    /// The text without any line that is no node (and no blank or comment line).
    func deletingUnrecognised() -> String { remove(Set(unrecognisedIndices)) }

    private func remove(_ indices: Set<Int>) -> String {
        lines.enumerated().filter { !indices.contains($0.offset) }.map(\.element).joined(separator: "\n")
    }

    // MARK: Adding

    /// One pasted line in the add sheet's preview.
    struct AddRow: Identifiable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        enum Status: Equatable, Sendable {
            case new
            /// The same link (ignoring the name) is already a node, or came earlier in the paste.
            case duplicate
            /// A scheme the core does not import (`xyz://`).
            case unsupported(String)
            /// A link the core refuses, with the reason (`旧版 XTLS 不支持`).
            case rejected(String)
            /// A known scheme with a body that cannot be read, or no scheme at all.
            case unparsable

            /// Text for the preview's status column: only something that is off says anything.
            var text: String? {
                switch self {
                case .new: return nil
                case .duplicate: return "已存在"
                case .unsupported(let scheme): return "不支持 \(scheme)"
                case .rejected(let reason): return reason
                case .unparsable: return "无法解析"
                }
            }
        }

        /// The position of the line in the pasted text (blank and comment lines are skipped but still count).
        let id: Int
        let status: Status
        /// The name the node will have (new rows and, in single-link mode, duplicates); nil when the line is no node.
        let name: String?
        let protocolLabel: String?
        let hostPort: String?
        /// The link that would be added, named; never shown, never part of a description.
        fileprivate let link: String?

        var isAddable: Bool { status == .new }

        /// The link as it would be added, for the add sheet's node test only: it is a credential, never shown, logged or stored.
        var linkForTesting: String? { link }

        /// `status.text`, with the line number in front of 无法解析 when several lines were pasted (`第 3 行无法解析`).
        func statusText(numbered: Bool) -> String? {
            guard numbered, status == .unparsable else { return status.text }
            return "第 \(id + 1) 行无法解析"
        }

        var description: String { "AddRow(\(name ?? "-"), \(status))" }
        var debugDescription: String { description }
    }

    /// What pasting `text` would add: one row per non-blank line that is not a `#` comment. Names are final: a name that
    /// is taken (by a node, a group, or an earlier new row of the same paste) gets ` 2`, ` 3`...; a link without a name is
    /// named `<协议> <服务器>`.
    func previewAdding(_ text: String) -> [AddRow] {
        var used = Set(nodes.map(\.name)).union(taken)
        // Each link already there (stored, or earlier in this paste) by identity, with the name it has: a duplicate row is shown
        // under that name, not under a fresh ` 2` it will never get.
        var identities: [String: String] = [:]
        for slot in slots {
            if case let .node(entry, link) = slot, identities[link.identity] == nil { identities[link.identity] = entry.name }
        }
        var rows: [AddRow] = []
        for (index, raw) in text.components(separatedBy: .newlines).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard let link = ParsedLink(line) else {
                rows.append(AddRow(id: index, status: Self.unreadableStatus(line), name: nil, protocolLabel: nil, hostPort: nil, link: nil))
                continue
            }
            if let existing = identities[link.identity] {
                let entry = link.entry(named: existing)
                rows.append(AddRow(id: index, status: .duplicate, name: existing, protocolLabel: entry.protocolLabel, hostPort: entry.hostPort, link: nil))
                continue
            }
            let name = Self.freshName(for: link, used: used)
            let entry = link.entry(named: name)
            if entry.skipsCertificateCheck {
                rows.append(AddRow(id: index, status: .rejected(VLESSRule.insecureCertCheck), name: name, protocolLabel: entry.protocolLabel,
                                   hostPort: entry.hostPort, link: nil))
                continue
            }
            used.insert(name)
            identities[link.identity] = name
            rows.append(AddRow(id: index, status: .new, name: name, protocolLabel: entry.protocolLabel, hostPort: entry.hostPort,
                               link: link.rewritten(line: line, name: name)))
        }
        return rows
    }

    /// The text with the rows that are `chosen` and addable appended (before a final newline, if the text ends with one).
    func adding(_ rows: [AddRow], chosen: Set<Int>) -> String {
        let links = rows.filter { chosen.contains($0.id) && $0.isAddable }.compactMap(\.link)
        guard !links.isEmpty else { return text }
        var lines = lines
        if lines == [""] { lines = [] }
        if let last = lines.last, last.trimmingCharacters(in: .whitespaces).isEmpty, !lines.isEmpty {
            lines.insert(contentsOf: links, at: lines.count - 1)
        } else {
            lines.append(contentsOf: links)
        }
        return lines.joined(separator: "\n")
    }

    private static func unreadableStatus(_ line: String) -> AddRow.Status {
        if case let .rejected(reason) = ParsedLink.reading(line) { return .rejected(reason) }
        guard let range = line.range(of: "://"), range.lowerBound != line.startIndex else { return .unparsable }
        let scheme = line[line.startIndex..<range.lowerBound]
        guard scheme.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+-.".contains($0)) }) else { return .unparsable }
        return ShareLinks.knownSchemes.contains(scheme.lowercased()) ? .unparsable : .unsupported(scheme.lowercased() + "://")
    }

    /// The name a new node gets: the link's own, made valid and unique; `<协议> <服务器>` when it has none.
    private static func freshName(for link: ParsedLink, used: Set<String>) -> String {
        var name = (link.name ?? "").components(separatedBy: .controlCharacters).joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        for suffix in [RoutingRules.fallbackSuffix, RoutingProfile.entrySuffix] where name.hasSuffix(suffix) {
            name = String(name.dropLast(suffix.count)).trimmingCharacters(in: .whitespaces)
        }
        if name.isEmpty || NodeNaming.isReserved(name) {
            name = "\(ProxyTypeLabel.text(for: link.proxyType)) \(link.server)"
        }
        let base = name
        var n = 2
        while used.contains(name) {
            name = "\(base) \(n)"
            n += 1
        }
        return name
    }

    // MARK: Replacing

    /// The preview row for 替换链接…: the first line of `text`, named as the node it replaces. `.duplicate` when another node
    /// has the link (the node's own link does not count).
    func previewReplacing(_ name: String, with text: String) -> AddRow? {
        guard let line = text.components(separatedBy: .newlines).map({ $0.trimmingCharacters(in: .whitespaces) })
            .first(where: { !$0.isEmpty && !$0.hasPrefix("#") }) else { return nil }
        guard let link = ParsedLink(line) else {
            return AddRow(id: 0, status: Self.unreadableStatus(line), name: nil, protocolLabel: nil, hostPort: nil, link: nil)
        }
        let others = slots.compactMap { slot -> String? in
            if case let .node(entry, parsed) = slot, entry.name != name { return parsed.identity }
            return nil
        }
        let entry = link.entry(named: name)
        let duplicate = others.contains(link.identity)
        // The node's own link, unchanged, stays as it is stored.
        let refused = entry.skipsCertificateCheck && link.identity != parsed(name)?.identity
        let status: AddRow.Status = duplicate ? .duplicate : refused ? .rejected(VLESSRule.insecureCertCheck) : .new
        return AddRow(id: 0, status: status, name: name, protocolLabel: entry.protocolLabel,
                      hostPort: entry.hostPort, link: status == .new ? link.rewritten(line: line, name: name) : nil)
    }

    /// The text with the link of `name` replaced by the (addable) row's, keeping the name.
    func replacingLink(of name: String, with row: AddRow) -> String? {
        guard row.isAddable, let link = row.link, let index = index(of: name) else { return nil }
        var lines = lines
        lines[index] = link
        return lines.joined(separator: "\n")
    }
}

/// A VLESS link written the Shadowrocket way, as the core's normaliser turns it into the standard form: the node form reads it
/// from here instead of repeating the normaliser. Holds the UUID, so it is never described or logged.
struct NormalisedVLESS: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    struct Item: Equatable, Sendable {
        let key: String
        let value: String
    }

    let uuid: String
    let host: String
    let port: Int
    let name: String?
    /// The standard keys that are left after normalising, sorted by key, first value of each.
    let query: [Item]

    var description: String { "NormalisedVLESS" }
    var debugDescription: String { description }
}

extension NodeList {
    /// The normalised form of a Shadowrocket VLESS link; nil for any other line, including a standard VLESS link.
    static func normalisedVLESS(_ line: String) -> NormalisedVLESS? {
        ParsedLink(line.trimmingCharacters(in: .whitespacesAndNewlines))?.normalisedVLESS
    }
}

/// A v2rayN `vmess://base64(JSON)` link read the way the core reads it: the members it uses, as text. Holds the UUID, so it is never
/// described or logged.
enum VMessJSON: CustomStringConvertible, CustomDebugStringConvertible {
    /// A standard `vmess://uuid@host:port` link, or no link at all.
    case notJSON
    /// JSON whose member is neither text, a number, a boolean nor null: the core refuses the link.
    case unreadable
    case members([String: String])

    var description: String { "VMessJSON" }
    var debugDescription: String { description }
}

extension NodeList {
    /// What the core accepts as an AnyTLS `hpkp`, for the node form to refuse the links the core refuses.
    static func isCertificatePin(_ text: String) -> Bool { ParsedLink.isCertificatePin(text) }

    /// The members of a v2rayN VMess link (AN3), for the node form to cut it into the standard URL form.
    static func vmessJSON(_ line: String) -> VMessJSON {
        ParsedLink.vmessMembers(line.trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

// MARK: Parsing one link

/// What is read from one link line. Credentials are used only to tell two links apart (`identity`) and are never exposed.
private struct ParsedLink: Equatable, Sendable {
    enum Form: Equatable, Sendable {
        /// `scheme://…#name`.
        case fragment
        /// `vmess://base64(json)`, the name is the `ps` field.
        case vmessJSON
    }

    let scheme: String
    let form: Form
    /// The name the link carries (percent-decoded fragment, or `ps`).
    let name: String?
    let server: String
    let port: Int?
    let transport: String?
    let security: String?
    let sni: String?
    let flow: String?
    /// The link without its name, to find the same node pasted twice. Holds credentials: never leaves this file.
    let identity: String
    /// A Shadowrocket-form VLESS link as the core reads it after normalising, for the node form (AN2); nil for every other link.
    var normalisedVLESS: NormalisedVLESS? = nil
    /// See `NodeEntry.skipsCertificateCheck`.
    var skipsCertificateCheck = false

    /// The `ProxyTypeLabel` type name.
    var proxyType: String {
        scheme == "ss" ? "shadowsocks" : scheme
    }

    func entry(named name: String) -> NodeEntry {
        let label = NodeConnectionFacts.protocolLabel(ProxyTypeLabel.text(for: proxyType), security: security)
        return NodeEntry(name: name, protocolLabel: label, server: server, port: port, transport: transport, security: security,
                         sni: sni, flow: flow, skipsCertificateCheck: skipsCertificateCheck)
    }

    /// The spellings of "do not check the certificate" a link can carry.
    private static func skipsCertificateCheck(_ value: (String) -> String) -> Bool {
        ["insecure", "allowInsecure", "allow_insecure", "allow-insecure", "skip-cert-verify"]
            .contains { ["1", "true"].contains(value($0).lowercased()) }
    }

    /// `line` with the name set to `name`: the fragment replaced, or the JSON's `ps`.
    func rewritten(line: String, name: String) -> String {
        // Already named so: keep the line as it was written.
        if self.name == name { return line }
        let trailing = line.hasSuffix("\r") ? "\r" : ""
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        switch form {
        case .fragment:
            let base = trimmed.firstIndex(of: "#").map { String(trimmed[..<$0]) } ?? trimmed
            return base + "#" + NodeNaming.encodedFragment(name) + trailing
        case .vmessJSON:
            guard let body = Self.vmessBody(of: trimmed), var object = Self.jsonObject(base64: body) else { return line }
            object["ps"] = name
            guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]) else { return line }
            return "vmess://" + data.base64EncodedString() + trailing
        }
    }

    // MARK: Parsing

    /// What one line is: a node, a VLESS link the core refuses (with the core's own reason), or not readable at all.
    enum Reading {
        case link(ParsedLink)
        case rejected(String)
        case unreadable
    }

    init?(_ line: String) {
        guard case let .link(parsed) = Self.reading(line) else { return nil }
        self = parsed
    }

    static func reading(_ line: String) -> Reading {
        guard let separator = line.range(of: "://"), separator.upperBound < line.endIndex else { return .unreadable }
        let scheme = ShareLinks.canonicalScheme(String(line[line.startIndex..<separator.lowerBound]))
        guard ShareLinks.knownSchemes.contains(scheme) else { return .unreadable }
        let body = String(line[separator.upperBound...])
        if scheme == "vmess" {
            if var json = vmessJSON(body) {
                if case let .members(members) = vmessMembers(line) { json.skipsCertificateCheck = skipsCertificateCheck { members[$0] ?? "" } }
                return .link(json)
            }
            if let sr = shadowrocketVMess(body) { return checked(sr, body: body) }
        }
        return checked(urlForm(scheme: scheme, body: body), body: body)
    }

    /// A Hysteria 2 pin stands in for the check, so the core takes `insecure` beside one.
    private static func checked(_ reading: Reading, body: String) -> Reading {
        guard case var .link(link) = reading else { return reading }
        let query = Query(queryItems(splitOnce(splitOnce(body, at: "#").0, at: "?").1, strict: false) ?? [])
        let pinned = link.scheme == "hysteria2" && ["pinSHA256", "hpkp"].contains { !query.get($0).isEmpty }
        link.skipsCertificateCheck = !pinned && skipsCertificateCheck(query.get)
        return .link(link)
    }

    private init(scheme: String, form: Form, name: String?, server: String, port: Int?, transport: String?, security: String?,
                 sni: String?, flow: String?, identity: String, normalisedVLESS: NormalisedVLESS? = nil) {
        self.scheme = scheme
        self.form = form
        self.name = name
        self.server = server
        self.port = port
        self.transport = transport
        self.security = security
        self.sni = sni
        self.flow = flow
        self.identity = identity
        self.normalisedVLESS = normalisedVLESS
    }

    private static func urlForm(scheme: String, body: String) -> Reading {
        if scheme == "anytls" || scheme == "socks5" { return plainProxyForm(scheme: scheme, body: body) }
        let (main, fragment) = splitOnce(body, at: "#")
        var name = fragment.flatMap { $0.isEmpty ? nil : ($0.removingPercentEncoding ?? $0) }
        let (beforeQuery, queryText) = splitOnce(main, at: "?")
        // Only VLESS goes through the core's normalizer, and a query it cannot parse is rejected there.
        var items: [(String, String)]
        if scheme == "vless" {
            guard let strict = queryItems(queryText, strict: true) else { return .rejected(VLESSRule.malformed) }
            items = strict
        } else {
            items = queryItems(queryText, strict: false) ?? []
        }
        var query = Query(items)
        var encodedMethod: String?
        var userinfoHasPassword = false
        let authority = beforeQuery.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        var hostPort: String
        var shadowrocket = false
        var vlessUserinfo: String?
        if scheme == "ss", !authority.contains("@") {
            // Legacy `ss://base64(method:password@host:port)`.
            guard let decoded = decodeBase64(authority), let at = decoded.lastIndex(of: "@") else { return .unreadable }
            hostPort = String(decoded[decoded.index(after: at)...])
        } else if let at = authority.lastIndex(of: "@") {
            hostPort = String(authority[authority.index(after: at)...])
            userinfoHasPassword = authority[..<at].contains(":")
            vlessUserinfo = String(authority[..<at])
        } else if scheme == "vless", splitHostPort(authority) == nil || authority.hasSuffix(":") {
            // Shadowrocket: `vless://base64(none:uuid@host:port)?remarks=…`.
            guard let decoded = decodeBase64(authority) else { return .unreadable }
            guard let at = decoded.lastIndex(of: "@") else { return .rejected(VLESSRule.malformed) }
            let userinfo = decoded[..<at]
            let method = userinfo.firstIndex(of: ":").map { String(userinfo[..<$0]) } ?? ""
            let uuid = userinfo.firstIndex(of: ":").map { String(userinfo[userinfo.index(after: $0)...]) } ?? String(userinfo)
            hostPort = String(decoded[decoded.index(after: at)...])
            guard let (host, portText) = splitHostPort(hostPort), !host.isEmpty, !uuid.isEmpty,
                  let port = Int(portText), (1...65535).contains(port) else { return .rejected(VLESSRule.malformed) }
            encodedMethod = method
            vlessUserinfo = uuid
        } else {
            hostPort = authority
        }
        if scheme == "vless" {
            switch VLESSRule.normalise(&query, encodedMethod: encodedMethod, userinfoHasPassword: userinfoHasPassword) {
            case .rejected(let reason): return .rejected(reason)
            case .accepted(let normalised, let remarks):
                shadowrocket = normalised
                if name == nil { name = remarks }
            }
        } else if name == nil, let remarks = query.first["remarks"], !remarks.isEmpty {
            name = remarks
        }

        var port: Int?
        let host: String
        if let (parsedHost, portText) = splitHostPort(hostPort), !parsedHost.isEmpty, !portText.isEmpty {
            host = parsedHost
            port = Int(portText)
            if let port, !(1...65535).contains(port) { return .unreadable }
            if port == nil, !(scheme == "hysteria2" || scheme == "tuic") { return .unreadable }
        } else if scheme == "hysteria2", !hostPort.isEmpty, !hostPort.hasPrefix("[") || hostPort.hasSuffix("]") {
            // The core's converter gives a Hysteria 2 link without a port 443.
            host = hostPort.hasPrefix("[") ? String(hostPort.dropFirst().dropLast()) : hostPort.hasSuffix(":") ? String(hostPort.dropLast()) : hostPort
            port = 443
            if host.isEmpty { return .unreadable }
        } else {
            return .unreadable
        }

        var transport: String?
        var security: String?
        let first = query.first
        switch scheme {
        case "vless", "vmess", "trojan":
            transport = NodeConnectionFacts.transportLabel(first["type"] ?? "tcp")
            switch (first["security"] ?? "").lowercased() {
            case "reality": security = NodeConnectionFacts.reality
            case "tls", "xtls": security = NodeConnectionFacts.tls
            default: security = scheme == "trojan" ? NodeConnectionFacts.tls : nil
            }
        case "hysteria2", "tuic":
            transport = NodeConnectionFacts.quic
            security = NodeConnectionFacts.tls
        default: break
        }
        // What makes two links the same node: the part before the query and the query as unambiguous pairs. The name is not part
        // of it, and for Shadowrocket's VLESS it sits in `remarks`. Keys and values are escaped so `&`, `=` and `%` inside a value
        // cannot make two different queries look alike.
        let identity = identity(scheme: scheme, beforeQuery: beforeQuery, items: items.filter { $0.0 != "remarks" })
        var normalisedVLESS: NormalisedVLESS?
        if shadowrocket, let port, let uuid = vlessUserinfo.map({ encodedMethod != nil ? $0 : ($0.removingPercentEncoding ?? $0) }) {
            normalisedVLESS = NormalisedVLESS(uuid: uuid, host: host, port: port, name: name,
                                              query: query.first.sorted { $0.key < $1.key }.map { .init(key: $0.key, value: $0.value) })
        }
        return .link(ParsedLink(scheme: scheme, form: .fragment, name: name, server: host, port: port, transport: transport, security: security,
                                sni: first["sni"] ?? first["peer"] ?? first["servername"], flow: first["flow"], identity: identity,
                                normalisedVLESS: normalisedVLESS))
    }

    private static func identity(scheme: String, beforeQuery: String, items: [(String, String)]) -> String {
        var identity = scheme + "://" + beforeQuery
        if !items.isEmpty {
            let pairs = items.enumerated().sorted { ($0.element.0, $0.offset) < ($1.element.0, $1.offset) }
                .map { escape($0.element.0) + "=" + escape($0.element.1) }
            identity += "?" + pairs.joined(separator: "&")
        }
        return identity
    }

    /// AnyTLS and SOCKS5 links, cut the way the core cuts them: `#`, then `?`, then the
    /// first `/`, the userinfo up to the last `@`. AnyTLS needs its userinfo (the password) and defaults to port 443; a SOCKS5
    /// proxy needs a port, and its credentials are optional. A query Go's `url.ParseQuery` rejects makes the link unreadable.
    private static func plainProxyForm(scheme: String, body: String) -> Reading {
        let (main, fragment) = splitOnce(body, at: "#")
        let (beforeQuery, queryText) = splitOnce(main, at: "?")
        guard let items = queryItems(queryText, strict: true) else { return .unreadable }
        let authority = beforeQuery.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        var hostPart = authority
        var userinfo = ""
        if let at = authority.lastIndex(of: "@") {
            userinfo = String(authority[..<at])
            hostPart = String(authority[authority.index(after: at)...])
        }
        var host: String
        var portText: String
        if hostPart.hasPrefix("[") {
            guard let close = hostPart.firstIndex(of: "]") else { return .unreadable }
            host = String(hostPart[hostPart.index(after: hostPart.startIndex)..<close])
            let tail = hostPart[hostPart.index(after: close)...]
            if tail.isEmpty {
                portText = ""
            } else if tail.hasPrefix(":") {
                portText = String(tail.dropFirst())
            } else {
                return .unreadable
            }
        } else if let colon = hostPart.lastIndex(of: ":") {
            host = String(hostPart[..<colon])
            portText = String(hostPart[hostPart.index(after: colon)...])
        } else {
            host = hostPart
            portText = ""
        }
        // A slash inside standard base64 is data. Try the whole payload
        // before the path-stripped form used by ordinary proxy URLs.
        if scheme == "socks5", userinfo.isEmpty, portText.isEmpty {
            for payload in beforeQuery == host ? [host] : [beforeQuery, host] {
                guard let decoded = decodeBase64(payload) else { continue }
                let addr = decoded.lastIndex(of: "@").map { String(decoded[decoded.index(after: $0)...]) } ?? decoded
                guard let (h, pt) = splitHostPort(addr), !h.isEmpty, let n = Int(pt), (1...65535).contains(n) else { continue }
                host = h
                portText = pt
                break
            }
        }
        guard !host.isEmpty else { return .unreadable }
        let port: Int
        if portText.isEmpty {
            guard scheme == "anytls" else { return .unreadable }
            port = 443
        } else {
            guard let number = Int(portText), (1...65535).contains(number) else { return .unreadable }
            port = number
        }
        if scheme == "anytls", userinfo.isEmpty { return .unreadable }

        // Without a fragment, fall back to Shadowrocket's `remarks`, then the address (`displayName` in the core).
        let query = Query(items).first
        let decoded = fragment.flatMap { $0.isEmpty ? nil : ($0.removingPercentEncoding ?? $0) }
            ?? query["remarks"].flatMap { $0.isEmpty ? nil : $0 }
        let name = decoded ?? (host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)")
        let isAnyTLS = scheme == "anytls"
        if isAnyTLS, let pin = query["hpkp"], !pin.isEmpty, !isCertificatePin(pin) { return .unreadable }
        let socksTLS = !isAnyTLS && ["1", "true"].contains((query["tls"] ?? "").lowercased())
        return .link(ParsedLink(scheme: scheme, form: .fragment, name: name, server: host, port: port,
                                transport: isAnyTLS ? "TCP" : nil, security: (isAnyTLS || socksTLS) ? "TLS" : nil,
                                sni: isAnyTLS ? query["sni"].flatMap { $0.isEmpty ? nil : $0 } : nil, flow: nil,
                                identity: identity(scheme: scheme, beforeQuery: beforeQuery, items: items.filter { $0.0 != "remarks" })))
    }

    /// What the core accepts as an AnyTLS `hpkp`: a SHA-256 as 64 hex digits, colons allowed;
    /// the browser names of the TLS fingerprint option are refused.
    static func isCertificatePin(_ text: String) -> Bool {
        let digits = text.replacingOccurrences(of: ":", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
        return digits.unicodeScalars.count == 64 && digits.unicodeScalars.allSatisfy { $0.isASCII && Character($0).isHexDigit }
    }

    /// Percent-encodes everything but unreserved characters.
    private static func escape(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")) ?? text
    }

    /// Match the Rust importer: percent-decode components, preserving literal plus signs. Strict mode
    /// returns nil where Go reports an error (a bad escape, a semicolon); otherwise those parts are kept raw.
    private static func queryItems(_ text: String?, strict: Bool) -> [(String, String)]? {
        guard let text else { return [] }
        var items: [(String, String)] = []
        for pair in text.split(separator: "&", omittingEmptySubsequences: true) {
            if strict, pair.contains(";") { return nil }
            let (key, value) = splitOnce(String(pair), at: "=")
            func decode(_ raw: String) -> String? {
                raw.removingPercentEncoding ?? (strict ? nil : raw)
            }
            guard let k = decode(key), let v = decode(value ?? "") else { return nil }
            items.append((k, v))
        }
        return items
    }

    /// Shadowrocket's private VMess form: `vmess://base64(cipher:uuid@host:port)?remarks=…&obfs=websocket&tls=1&peer=…`.
    /// Returns nil when `body` is not that form (so `urlForm` reads standard `vmess://uuid@host:port` links).
    private static func shadowrocketVMess(_ body: String) -> Reading? {
        let (main, fragment) = splitOnce(body, at: "#")
        let (beforeQuery, queryText) = splitOnce(main, at: "?")
        let authority = beforeQuery.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        guard !authority.contains("@"), let decoded = decodeBase64(authority) else { return nil }
        let trimmed = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.hasPrefix("{"), let at = trimmed.lastIndex(of: "@") else { return nil }

        let userinfo = trimmed[..<at]
        let uuid = userinfo.firstIndex(of: ":").map { String(userinfo[userinfo.index(after: $0)...]) } ?? String(userinfo)
        let hostPort = String(trimmed[trimmed.index(after: at)...])
        guard !uuid.isEmpty, let (host, portText) = splitHostPort(hostPort), !host.isEmpty,
              let port = Int(portText), (1...65535).contains(port) else { return .unreadable }
        guard let items = queryItems(queryText, strict: true) else { return .unreadable }
        let query = Query(items)

        var sec = query.get("security").lowercased()
        if query.has("tls") {
            let rawTLS = query.get("tls").lowercased()
            let want: String
            switch rawTLS {
            case "1", "true": want = "tls"
            case "", "0", "false": want = "none"
            default: return .unreadable
            }
            if !sec.isEmpty, sec != want { return .unreadable }
            sec = want
        }
        guard ["", "none", "tls"].contains(sec) else { return .unreadable }

        var sni = query.get("sni")
        let peer = query.get("peer")
        if !peer.isEmpty {
            if !sni.isEmpty, sni != peer { return .unreadable }
            sni = peer
        }
        let fp = query.get("fp")
        let srFP = query.get("fingerprint")
        if !fp.isEmpty, !srFP.isEmpty, fp != srFP { return .unreadable }

        var network = query.get("type").lowercased()
        let obfs = query.get("obfs").lowercased()
        var wsHost = query.get("host")
        switch obfs {
        case "", "none": break
        case "websocket", "ws":
            if !network.isEmpty, network != "ws" { return .unreadable }
            network = "ws"
            var param = query.get("obfsParam")
            if param.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
                guard let data = param.data(using: .utf8),
                      let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], !obj.isEmpty else { return .unreadable }
                var extracted = ""
                for (k, v) in obj {
                    guard let s = v as? String else { return .unreadable }
                    if k.lowercased() == "host" { extracted = s } else if !s.isEmpty { return .unreadable }
                }
                param = extracted
            }
            if !param.isEmpty {
                if !wsHost.isEmpty, wsHost != param { return .unreadable }
                wsHost = param
            }
        default:
            if !network.isEmpty, network != obfs { return .unreadable }
            network = obfs
        }
        if network == "ws", let ed = query.first["ed"], !ed.isEmpty, Int(ed) == nil { return .unreadable }
        let aid = query.get("alterId").isEmpty ? query.get("aid") : query.get("alterId")
        if !aid.isEmpty, Int(aid) == nil { return .unreadable }

        let name = fragment.flatMap { $0.isEmpty ? nil : ($0.removingPercentEncoding ?? $0) }
            ?? (query.get("remarks").isEmpty ? nil : query.get("remarks"))
        let transport = NodeConnectionFacts.transportLabel(network.isEmpty ? "tcp" : network)
        let security = sec == "tls" ? NodeConnectionFacts.tls : nil
        let effectiveSNI = sni.isEmpty ? (network == "ws" && !wsHost.isEmpty ? wsHost : nil) : sni
        return .link(ParsedLink(scheme: "vmess", form: .fragment, name: name, server: host, port: port,
                                transport: transport, security: security, sni: effectiveSNI, flow: nil,
                                identity: identity(scheme: "vmess", beforeQuery: beforeQuery, items: items.filter { $0.0 != "remarks" })))
    }

    private static func vmessJSON(_ body: String) -> ParsedLink? {
        // The core tries base64 first; a body that decodes to JSON is the v2rayN form.
        let encoded = splitOnce(body, at: "#").0
        guard var object = jsonObject(base64: encoded) else { return nil }
        let name = object.removeValue(forKey: "ps") as? String
        guard let server = (object["add"] as? String)?.trimmingCharacters(in: .whitespaces), !server.isEmpty else { return nil }
        let portValue = object["port"]
        let port = (portValue as? Int) ?? (portValue as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
        guard let port, (1...65535).contains(port) else { return nil }
        let net = (object["net"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "tcp"
        let tls = (object["tls"] as? String)?.lowercased()
        let sni = (object["sni"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let identityData = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        return ParsedLink(scheme: "vmess", form: .vmessJSON, name: name, server: server, port: port, transport: NodeConnectionFacts.transportLabel(net),
                          security: tls == "tls" ? NodeConnectionFacts.tls : nil, sni: sni, flow: nil,
                          identity: "vmess-json:" + (identityData.map { String(decoding: $0, as: UTF8.self) } ?? ""))
    }

    /// The members `linkVMessJSON` of the core reads; a value of another kind makes the core refuse the link.
    private static let vmessMemberKeys = ["add", "id", "port", "aid", "net", "type", "host", "path", "tls", "sni", "alpn", "fp", "pcs", "vcn", "ed", "eh",
                                          "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "scy", "ps"]

    static func vmessMembers(_ line: String) -> VMessJSON {
        guard let body = vmessBody(of: line), let object = jsonObject(base64: body) else { return .notJSON }
        var members: [String: String] = [:]
        for key in vmessMemberKeys {
            switch object[key] {
            case nil, is NSNull: break
            case let text as String: members[key] = text
            case let number as NSNumber:
                members[key] = CFGetTypeID(number) == CFBooleanGetTypeID() ? (number.boolValue ? "true" : "false") : number.stringValue
            default: return .unreadable
            }
        }
        return .members(members)
    }

    private static func vmessBody(of line: String) -> String? {
        guard let range = line.range(of: "://") else { return nil }
        return splitOnce(String(line[range.upperBound...]), at: "#").0
    }

    private static func jsonObject(base64 text: String) -> [String: Any]? {
        guard let decoded = decodeBase64Data(text) else { return nil }
        return (try? JSONSerialization.jsonObject(with: decoded)) as? [String: Any]
    }

    private static func splitOnce(_ text: String, at separator: Character) -> (String, String?) {
        guard let index = text.firstIndex(of: separator) else { return (text, nil) }
        return (String(text[..<index]), String(text[text.index(after: index)...]))
    }

    /// `host:port`, `[v6]:port`.
    private static func splitHostPort(_ text: String) -> (String, String)? {
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            guard rest.hasPrefix(":") else { return nil }
            return (host, String(rest.dropFirst()))
        }
        guard let colon = text.lastIndex(of: ":") else { return nil }
        let host = String(text[..<colon])
        // Unbracketed IPv6 literals (e.g. `2001:db8::2:8443`) are rejected by Go's `net.SplitHostPort`.
        guard !host.contains(":") else { return nil }
        return (host, String(text[text.index(after: colon)...]))
    }

    private static func decodeBase64(_ text: String) -> String? {
        decodeBase64Data(text).flatMap { String(data: $0, encoding: .utf8) }
    }

    /// Standard or URL-safe alphabet, with or without padding.
    private static func decodeBase64Data(_ text: String) -> Data? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !s.isEmpty else { return nil }
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s), !data.isEmpty else { return nil }
        return data
    }
}

/// A query as Go's `url.Values`: every key holds its values in order; `get` is the first.
private struct Query {
    private(set) var values: [String: [String]] = [:]

    init(_ items: [(String, String)]) {
        for (key, value) in items { values[key, default: []].append(value) }
    }

    func get(_ key: String) -> String { values[key]?.first ?? "" }
    func has(_ key: String) -> Bool { values[key] != nil }
    mutating func set(_ key: String, _ value: String) { values[key] = [value] }
    mutating func del(_ key: String) { values[key] = nil }

    /// The first value of each key, for the display fields.
    var first: [String: String] { values.compactMapValues(\.first) }
}

/// What the core does with a VLESS link before it builds a node. Ported from `normalizeShadowrocketLink` and
/// the core transport validation: keep the order of the checks, the reasons and their
/// texts identical, so that a link the core refuses is shown as unsupported with the core's reason and is not counted as a node
/// (not for 至少保留一个节点, name pinning or de-duplication). The core's negative cases are in `NodeListTests`.
private enum VLESSRule {
    static let malformed = "链接格式不支持"
    static let conflict = "参数相互矛盾"
    static let legacyXTLS = "旧版 XTLS 不支持"
    static let transport = "传输方式暂不支持"
    static let security = "安全层不支持"
    static let encryption = "加密方式不支持"
    static let insecureCertCheck = "跳过证书验证不支持"
    static let flow = "流控与安全层不匹配"
    static let realityTransport = "Reality 不支持该传输方式"

    enum Outcome {
        case rejected(String)
        /// `normalised`: the Shadowrocket path ran (an encoded host, or Shadowrocket-only keys). `remarks`: the name it gives
        /// when the link has no fragment.
        case accepted(normalised: Bool, remarks: String?)
    }

    /// The transports the converter and the VLESS outbound both build as such (`supportedVlessTypes` in the core).
    private static let supportedTypes: Set<String> = ["", "tcp", "http", "h2", "ws", "grpc", "xhttp"]

    /// `encodedMethod`: the method of a `base64(method:uuid@host:port)` host, nil for a standard link.
    static func normalise(_ query: inout Query, encodedMethod: String?, userinfoHasPassword: Bool) -> Outcome {
        let encoded = encodedMethod != nil
        let srKeys = ["tls", "peer", "xtls", "fingerprint", "obfs"].contains { query.has($0) }

        // Checks for every VLESS link, Shadowrocket or standard.
        if let reason = transportReason(query) { return .rejected(reason) }
        if !encoded, !srKeys { return .accepted(normalised: false, remarks: nil) }

        if let method = encodedMethod, method != "none" { return .rejected(encryption) }
        let insecure = query.get("allowInsecure")
        if insecure == "1" || insecure.lowercased() == "true" { return .rejected(insecureCertCheck) }

        // Security: tls=1 + pbk -> reality, tls=1 -> tls, tls=0 -> none. A standard `security` must agree.
        var security = query.get("security").lowercased()
        if query.has("tls") {
            guard let on = boolFlag(query.get("tls")) else { return .rejected(malformed) }
            var want = "none"
            if on { want = query.get("pbk").isEmpty ? "tls" : "reality" }
            if !security.isEmpty, security != want { return .rejected(conflict) }
            security = want
        }
        if security == "none" { security = "" }

        // peer -> sni, fingerprint -> fp: both spellings may be present only if they agree.
        for (from, to) in [("peer", "sni"), ("fingerprint", "fp")] where query.has(from) {
            let current = query.get(to)
            if !current.isEmpty, current != query.get(from) { return .rejected(conflict) }
            if !query.get(from).isEmpty { query.set(to, query.get(from)) }
        }

        // xtls=2 -> flow vision; xtls=1 is legacy XTLS and cannot be expressed.
        if query.has("xtls") {
            switch query.get("xtls") {
            case "", "0": break
            case "2":
                let flow = query.get("flow").lowercased()
                if !flow.isEmpty, flow != "xtls-rprx-vision" { return .rejected(conflict) }
                query.set("flow", "xtls-rprx-vision")
            case "1": return .rejected(legacyXTLS)
            default: return .rejected(malformed)
            }
        }
        if !query.get("flow").isEmpty, security != "tls", security != "reality" { return .rejected(flow) }

        // obfs: only websocket maps cleanly (type=ws, path, host=obfsParam); everything else is rejected.
        switch query.get("obfs").lowercased() {
        case "", "none": break
        case "websocket":
            let type = query.get("type").lowercased()
            if !type.isEmpty, type != "ws" { return .rejected(conflict) }
            let param = query.get("obfsParam")
            if param.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") { return .rejected(transport) } // a JSON header set
            query.set("type", "ws")
            if !param.isEmpty {
                let host = query.get("host")
                if !host.isEmpty, host != param { return .rejected(conflict) }
                query.set("host", param)
            }
        default: return .rejected(transport)
        }

        if security.isEmpty { query.del("security") } else { query.set("security", security) }
        if let reason = transportReason(query) { return .rejected(reason) } // again on the mapped keys (obfs=websocket -> type=ws)
        let remarks = query.get("remarks")
        for key in ["tls", "peer", "xtls", "fingerprint", "obfs", "obfsParam", "remarks", "allowInsecure"] { query.del(key) }
        if !encoded, userinfoHasPassword { return .rejected(malformed) }
        return .accepted(normalised: true, remarks: remarks.isEmpty ? nil : remarks)
    }

    private static func transportReason(_ query: Query) -> String? {
        let security = query.get("security").lowercased()
        guard ["", "none", "tls", "reality"].contains(security) else { return Self.security } // e.g. "xtls"
        let network = query.get("type").lowercased()
        guard supportedTypes.contains(network) else { return transport }
        if network == "ws" {
            // A non-integer `ed` makes the converter fail and log the whole link.
            let ed = query.get("ed")
            if !ed.isEmpty, Int(ed) == nil { return malformed }
            // The VLESS outbound's websocket path builds its own TLS config and never uses Reality.
            if security == "reality" { return realityTransport }
        }
        return nil
    }

    private static func boolFlag(_ text: String) -> Bool? {
        switch text.lowercased() {
        case "1", "true": return true
        case "", "0", "false": return false
        default: return nil
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
