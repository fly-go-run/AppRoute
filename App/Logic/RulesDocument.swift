import Foundation

/// The stored rules text (`ProxyConfiguration.rules`) as the 规则 page edits it: the owner's own lines first, then
/// the rules imported from a Clash file (IMP1: `# Rabbo 导入的规则` and its lines, up to its own `MATCH`), then the built-in
/// default (`# Rabbo 内置默认规则` and everything after it: `RULE-SET` lines and the final `MATCH`). An import replaces the
/// default (its `MATCH` ends the rules), so the two do not normally appear together.
///
/// Every line keeps the exact text it was read from, so whatever an edit does not touch serialises byte for byte, and a
/// line the parser does not understand stays as a raw row instead of being dropped or rewritten. A text without the
/// default header, or whose default part has anything but comments, `RULE-SET` lines and one `MATCH`, is a hand-edited
/// text: it shows as custom and raw rows only (`hasDefault == false`) and can be restored with `resetting()`.
struct RulesDocument: Equatable, Sendable {
    static let defaultHeader = "# Rabbo 内置默认规则"
    /// The marker above the rules imported from a Clash file; the lines below it are kept exactly as written and are not edited
    /// row by row (the whole area is replaced by a re-import or removed).
    static let importedHeader = "# Rabbo 导入的规则"

    /// What the 添加规则 sheet offers: the common matches.
    enum Kind: String, CaseIterable, Identifiable, Sendable {
        case domain, domainSuffix, keyword, ipCIDR, process

        var id: String { rawValue }

        var label: String {
            switch self {
            case .domain: return String(localized: "域名")
            case .domainSuffix: return String(localized: "域名后缀")
            case .keyword: return String(localized: "域名关键字")
            case .ipCIDR: return String(localized: "IP 段")
            case .process: return String(localized: "进程")
            }
        }

        var placeholder: String {
            switch self {
            case .domain: return "www.example.com"
            case .domainSuffix: return "example.com"
            case .keyword: return "example"
            case .ipCIDR: return "10.0.0.0/8"
            case .process: return String(localized: "curl 或 /usr/bin/curl")
            }
        }
    }

    /// A rule line the page can show as a match and a target. The line (and the note above it) is stored as read; an
    /// edit writes a new canonical line.
    struct Rule: Equatable, Sendable {
        static let supportedTypes: Set<String> = [
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
            "PROCESS-NAME", "PROCESS-PATH", "PROCESS-PATH-WILDCARD",
        ]

        /// The rule line as stored.
        let line: String
        /// The `# comment` line directly above it, as stored.
        let noteLine: String?
        let type: String
        let value: String
        let target: String
        /// Fields after the target (`no-resolve`), kept on edit.
        let options: [String]

        /// nil unless `line` is `TYPE,value,target[,options]` of a supported type (a parenthesised `AND` / `OR` is never one).
        init?(line: String, noteLine: String? = nil) {
            let text = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.hasPrefix("#") else { return nil }
            let fields = text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            // A parenthesis in the match is a logic rule (`AND,((…),(…)),X`) or an odd process name: not shown as a match. The
            // target may hold one (a node called `HK (备用)`): the core splits plain rules at commas only.
            guard fields.count >= 3, Self.supportedTypes.contains(fields[0].uppercased()),
                  !fields[1].isEmpty, !fields[2].isEmpty,
                  !fields[0].contains("("), !fields[1].contains("("), !fields.dropFirst(3).contains(where: { $0.contains("(") })
            else { return nil }
            self.line = line
            self.noteLine = noteLine
            type = fields[0].uppercased()
            value = fields[1]
            target = fields[2]
            options = Array(fields.dropFirst(3))
        }

        /// A new rule from the sheet; nil when the value or the target cannot be written safely.
        init?(kind: Kind, value: String, target: String, note: String = "", options: [String] = []) {
            guard let (type, value) = Self.normalised(kind: kind, value: value), Self.isSafe(target: target) else { return nil }
            let note = note.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !note.contains("\n"), !note.contains("\r") else { return nil }
            self.init(line: ([type, value, target] + options).joined(separator: ","), noteLine: note.isEmpty ? nil : "# " + note)
        }

        var kind: Kind {
            switch type {
            case "DOMAIN": return .domain
            case "DOMAIN-SUFFIX": return .domainSuffix
            case "DOMAIN-KEYWORD": return .keyword
            case "IP-CIDR", "IP-CIDR6": return .ipCIDR
            default: return .process
            }
        }

        var note: String? {
            guard let noteLine else { return nil }
            let text = noteLine.trimmingCharacters(in: .whitespacesAndNewlines).drop { $0 == "#" }
                .trimmingCharacters(in: .whitespaces)
            return text.isEmpty ? nil : text
        }

        /// The match as the page shows it: `*.corp.example.com`, `IP 10.0.0.0/8`, `进程 curl`.
        var matchText: String {
            switch type {
            case "DOMAIN-SUFFIX": return "*." + value
            case "DOMAIN-KEYWORD": return String(localized: "包含 \(value)")
            case "IP-CIDR", "IP-CIDR6": return "IP " + value
            case "PROCESS-NAME": return String(localized: "进程 \(value)")
            case "PROCESS-PATH", "PROCESS-PATH-WILDCARD": return String(localized: "路径 \(value)")
            default: return value
            }
        }

        func with(target: String) -> Rule? {
            guard Self.isSafe(target: target) else { return nil }
            return Rule(line: ([type, value, target] + options).joined(separator: ","), noteLine: noteLine)
        }

        static func isSafe(target: String) -> Bool {
            target == RoutingRules.direct || target == RoutingRules.reject || NodeNaming.isExpressible(target)
        }

        /// Explains the same checks as the sheet's rule constructor, without echoing potentially sensitive input.
        static func validationMessage(kind: Kind, value: String, target: String, note: String = "") -> String? {
            if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return String(localized: "填写\(kind.label)") }
            if normalised(kind: kind, value: value) == nil {
                switch kind {
                case .domain, .domainSuffix:
                    // A URL contains a colon too; only an address parsed as IP/CIDR should suggest the IP type.
                    let formatMessage = String(localized: "域名不含协议、端口和路径，如 example.com")
                    if value.contains("://") { return formatMessage }
                    return normalised(kind: .ipCIDR, value: value) != nil ? String(localized: "IP 地址应选「IP 段」类型") : formatMessage
                case .keyword: return String(localized: "关键字格式无效，只能使用字母、数字、点、短横线和下划线，最多 63 个字符")
                case .ipCIDR: return String(localized: "IP 段格式无效，如 10.0.0.0/8；IPv4 前缀为 0–32，IPv6 为 0–128")
                case .process: return String(localized: "进程名或以 / 开头的绝对路径，不含逗号或换行")
                }
            }
            if !isSafe(target: target) { return String(localized: "目标名称无法用于规则") }
            let note = note.trimmingCharacters(in: .whitespacesAndNewlines)
            if note.contains("\n") || note.contains("\r") { return String(localized: "备注只能填写一行") }
            return nil
        }

        /// The rule type and the cleaned value for what the owner typed; nil when it would not make a valid rule.
        static func normalised(kind: Kind, value raw: String) -> (type: String, value: String)? {
            var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            switch kind {
            case .domain, .domainSuffix:
                value = value.lowercased()
                // `*.example.com` and `.example.com` are how people write a suffix.
                if kind == .domainSuffix { while value.hasPrefix("*") || value.hasPrefix(".") { value.removeFirst() } }
                guard UserRules.isValid(domain: value), !UserRules.isIPAddress(value) else { return nil }
                return (kind == .domain ? "DOMAIN" : "DOMAIN-SUFFIX", value)
            case .keyword:
                guard !value.isEmpty, value.count <= 63,
                      value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-_.".contains($0)) }) else { return nil }
                return ("DOMAIN-KEYWORD", value.lowercased())
            case .ipCIDR:
                return cidr(value)
            case .process:
                guard !value.isEmpty, value.rangeOfCharacter(from: CharacterSet(charactersIn: ",()\n\r")) == nil else { return nil }
                if value.hasPrefix("/") { return (value.contains("*") ? "PROCESS-PATH-WILDCARD" : "PROCESS-PATH", value) }
                return value.contains("/") || value.contains("*") ? nil : ("PROCESS-NAME", value)
            }
        }

        /// `10.0.0.0/8`, a bare address (a host route) or IPv6; the type follows the address family.
        private static func cidr(_ text: String) -> (type: String, value: String)? {
            let parts = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard parts.count <= 2, let address = parts.first, !address.isEmpty else { return nil }
            var v4 = in_addr(), v6 = in6_addr()
            if inet_pton(AF_INET, address, &v4) == 1 {
                let bits = parts.count == 2 ? Int(parts[1]) : 32
                guard let bits, (0...32).contains(bits), parts.count == 1 || parts[1].allSatisfy(\.isNumber) else { return nil }
                return ("IP-CIDR", "\(address)/\(bits)")
            }
            if inet_pton(AF_INET6, address, &v6) == 1 {
                let bits = parts.count == 2 ? Int(parts[1]) : 128
                guard let bits, (0...128).contains(bits), parts.count == 1 || parts[1].allSatisfy(\.isNumber) else { return nil }
                return ("IP-CIDR6", "\(address)/\(bits)")
            }
            return nil
        }
    }

    enum Entry: Equatable, Sendable {
        case rule(Rule)
        /// A line the parser does not understand, or a comment that is no rule's note.
        case raw(String)
        /// A whitespace-only line.
        case blank(String)

        var isBlank: Bool { if case .blank = self { return true } else { return false } }

        fileprivate var lines: [String] {
            switch self {
            case let .rule(rule): return (rule.noteLine.map { [$0] } ?? []) + [rule.line]
            case let .raw(text), let .blank(text): return [text]
            }
        }
    }

    /// One `RULE-SET` line of the default part.
    struct RuleSetLine: Equatable, Sendable {
        let name: String
        let target: String
        let line: String
        let options: [String]
    }

    /// The default part: its lines after the header, as stored.
    private struct DefaultPart: Equatable, Sendable {
        var header: String
        var lines: [String]

        /// nil when the lines are not just comments, blanks, `RULE-SET` lines and exactly one `MATCH`.
        static func parse(header: String, lines: [String]) -> DefaultPart? {
            var matches = 0
            for line in lines {
                let text = trimmed(line)
                if text.isEmpty || text.hasPrefix("#") { continue }
                if ruleSet(in: line) != nil { continue }
                if matchTarget(in: line) != nil { matches += 1; continue }
                return nil
            }
            return matches == 1 ? DefaultPart(header: header, lines: lines) : nil
        }
    }

    /// The imported area: its header line and the lines after it as stored.
    private struct ImportedPart: Equatable, Sendable {
        var header: String
        var lines: [String]
    }

    private(set) var custom: [Entry]
    private var defaultPart: DefaultPart?
    private var importedPart: ImportedPart?

    // MARK: Parsing and writing

    init(parsing text: String) {
        let lines = text.components(separatedBy: "\n")
        let defaultIndex = lines.firstIndex(where: { Self.trimmed($0) == Self.defaultHeader })
        // The imported area sits before the default part (or ends the text); one after it is part of a hand-edited default.
        let importedIndex = lines.firstIndex(where: { Self.trimmed($0) == Self.importedHeader }).flatMap { index in
            defaultIndex.map { index < $0 } ?? true ? index : nil
        }
        let customEnd = importedIndex ?? defaultIndex ?? lines.count
        if let defaultIndex {
            guard let part = DefaultPart.parse(header: lines[defaultIndex], lines: Array(lines[(defaultIndex + 1)...])) else {
                custom = Self.entries(lines)
                defaultPart = nil
                return
            }
            defaultPart = part
        } else {
            defaultPart = nil
        }
        custom = Self.entries(Array(lines[..<customEnd]))
        if let importedIndex {
            importedPart = ImportedPart(header: lines[importedIndex], lines: Array(lines[(importedIndex + 1)..<(defaultIndex ?? lines.count)]))
        }
    }

    /// The text to store. Unedited parts are exactly what was parsed.
    var text: String {
        (custom.flatMap(\.lines) + (importedPart.map { [$0.header] + $0.lines } ?? [])
            + (defaultPart.map { [$0.header] + $0.lines } ?? [])).joined(separator: "\n")
    }

    /// Something follows the owner's own lines: the default part or the imported area.
    private var hasTail: Bool { defaultPart != nil || importedPart != nil }

    var hasDefault: Bool { defaultPart != nil }

    /// The rule lines of the imported area (comments and blank lines left out), in order; nil without the area.
    var importedRules: [String]? {
        importedPart.map { $0.lines.filter { !Self.trimmed($0).isEmpty && !Self.trimmed($0).hasPrefix("#") } }
    }

    /// The target of the imported area's own `MATCH`, when it has one.
    var importedMatchTarget: String? { importedPart?.lines.lazy.compactMap { Self.matchTarget(in: $0) }.first }

    /// Replaces the imported area with `rules` and removes the built-in default part: the import's own `MATCH` ends the rules, and
    /// a default after it could never match. 恢复默认规则 brings the default back (and removes the imported area).
    mutating func setImported(rules: [String]) {
        importedPart = rules.isEmpty ? nil : ImportedPart(header: Self.importedHeader, lines: rules)
        defaultPart = nil
        if !custom.isEmpty, !custom.last!.isBlank, importedPart != nil { custom.append(.blank("")) }
    }

    /// Takes the imported area out. The default part is not put back: that is 恢复默认规则's job.
    mutating func removeImported() {
        importedPart = nil
        while let last = custom.last, last.isBlank { custom.removeLast() }
        if !custom.isEmpty, defaultPart != nil { custom.append(.blank("")) }
    }

    private static func entries(_ lines: [String]) -> [Entry] {
        var result: [Entry] = []
        var pendingComment: String?
        func flush() {
            if let comment = pendingComment { result.append(.raw(comment)); pendingComment = nil }
        }
        for line in lines {
            let text = trimmed(line)
            if text.isEmpty {
                flush()
                result.append(.blank(line))
            } else if text.hasPrefix("#") {
                flush()
                pendingComment = line
            } else if let rule = Rule(line: line, noteLine: pendingComment) {
                pendingComment = nil
                result.append(.rule(rule))
            } else {
                flush()
                result.append(.raw(line))
            }
        }
        flush()
        return result
    }

    fileprivate static func trimmed(_ line: String) -> String { line.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// `RULE-SET,name,target[,options]`.
    static func ruleSet(in line: String) -> RuleSetLine? {
        let text = trimmed(line)
        guard !text.hasPrefix("#") else { return nil }
        let fields = text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard fields.count >= 3, fields[0].uppercased() == "RULE-SET", !fields[1].isEmpty, !fields[2].isEmpty,
              !fields[1].contains("("), !fields.dropFirst(3).contains(where: { $0.contains("(") }) else { return nil }
        return RuleSetLine(name: fields[1], target: fields[2], line: line, options: Array(fields.dropFirst(3)))
    }

    /// `MATCH,target`.
    fileprivate static func matchTarget(in line: String) -> String? {
        let text = trimmed(line)
        guard !text.hasPrefix("#") else { return nil }
        let fields = text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard fields.count == 2, fields[0].uppercased() == "MATCH", !fields[1].isEmpty else { return nil }
        return fields[1]
    }

    // MARK: Reading

    /// The rows the page lists in 自定义规则 (blank lines are formatting only). `id` is the position in `custom`.
    struct CustomRow: Identifiable, Equatable, Sendable {
        let id: Int
        let entry: Entry
    }

    var customRows: [CustomRow] {
        custom.enumerated().compactMap { $0.element.isBlank ? nil : CustomRow(id: $0.offset, entry: $0.element) }
    }

    /// The `RULE-SET` lines of the default part, in match order.
    var ruleSets: [RuleSetLine] { defaultPart?.lines.compactMap { Self.ruleSet(in: $0) } ?? [] }

    /// The target of the final `MATCH` (nil without a default part).
    var matchTarget: String? { defaultPart?.lines.lazy.compactMap { Self.matchTarget(in: $0) }.first }

    // MARK: Editing

    /// A new rule goes first, as one added from the 连接 inspector does, so it wins over everything after it.
    mutating func addCustom(_ rule: Rule) {
        if custom.allSatisfy(\.isBlank) { custom = [.rule(rule)] + (hasTail ? [.blank("")] : []) } else { custom.insert(.rule(rule), at: 0) }
    }

    /// Replaces a rule row (the sheet's edit).
    mutating func replaceCustom(at id: Int, with rule: Rule) {
        guard custom.indices.contains(id), !custom[id].isBlank else { return }
        custom[id] = .rule(rule)
    }

    /// Replaces a row with what the owner typed: one line, which becomes a rule row if it now parses.
    mutating func replaceCustom(at id: Int, text: String) {
        guard custom.indices.contains(id), !custom[id].isBlank else { return }
        let line = text.components(separatedBy: .newlines).first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
        guard !line.isEmpty else { deleteCustom(at: id); return }
        if let rule = Rule(line: line) { custom[id] = .rule(rule) } else { custom[id] = .raw(line) }
    }

    mutating func deleteCustom(at id: Int) {
        guard custom.indices.contains(id), !custom[id].isBlank else { return }
        custom.remove(at: id)
        if custom.allSatisfy(\.isBlank) { custom = [] }
    }

    /// `List.onMove` semantics on the visible rows. Blank lines are dropped (a blank line before the default part stays).
    mutating func moveCustom(from source: IndexSet, to destination: Int) {
        var rows = customRows.map(\.entry)
        let moving = source.sorted().compactMap { rows.indices.contains($0) ? rows[$0] : nil }
        let before = source.filter { $0 < destination }.count
        for index in source.sorted(by: >) where rows.indices.contains(index) { rows.remove(at: index) }
        rows.insert(contentsOf: moving, at: min(max(destination - before, 0), rows.count))
        custom = rows + (hasTail && !rows.isEmpty ? [.blank("")] : [])
    }

    /// The owner's own lines exactly as stored (RT2's text editor shows this): comments, blank lines and rows the page cannot
    /// show stay as they are. The blank line that only separates them from the imported or default part is formatting, not text.
    var customSource: String {
        var lines = custom.flatMap(\.lines)
        if hasTail { while let last = lines.last, Self.trimmed(last).isEmpty { lines.removeLast() } }
        return lines.joined(separator: "\n")
    }

    /// Replaces the owner's own lines with the text the editor returns. The text is the new source of truth for the area; a text
    /// equal to `customSource` changes nothing (not even the separating blank lines), so applying an untouched editor is a no-op.
    mutating func replaceCustom(source: String) {
        guard source != customSource else { return }
        var lines = source.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
        if hasTail { while let last = lines.last, Self.trimmed(last).isEmpty { lines.removeLast() } }
        if source.isEmpty || lines.isEmpty { custom = []; return }
        custom = Self.entries(lines) + (hasTail ? [.blank("")] : [])
    }

    /// The target of one `RULE-SET` line (the set's name is unique in the default).
    mutating func setRuleSetTarget(name: String, to target: String) {
        guard Rule.isSafe(target: target), var part = defaultPart else { return }
        for index in part.lines.indices {
            guard let set = Self.ruleSet(in: part.lines[index]), set.name == name else { continue }
            part.lines[index] = (["RULE-SET", set.name, target] + set.options).joined(separator: ",")
            break
        }
        defaultPart = part
    }

    mutating func setMatchTarget(_ target: String) {
        guard Rule.isSafe(target: target), var part = defaultPart else { return }
        if let index = part.lines.firstIndex(where: { Self.matchTarget(in: $0) != nil }) { part.lines[index] = "MATCH,\(target)" }
        defaultPart = part
    }

    /// The text after 恢复默认规则: the owner's own lines, then exactly one fresh default part. `removed` lists what the
    /// reset deletes and cannot attribute to the owner, for the confirmation dialog; it is empty when the default part was
    /// intact. `changes` lists the targets of the default part that differ from the default and are set back
    /// (`其他流量：拦截 → 节点选择`), so nothing changes silently; a reset of an untouched default has none. An own `MATCH`
    /// that a first reset carries into the default part is a target the owner chose, so the next reset reports it.
    ///
    /// From a hand-edited text (no usable default part), everything before the first `# Rabbo 内置默认规则` marker is
    /// the owner's, `RULE-SET` lines included. After the first marker (and with every further marker) the old default
    /// block is: its comments and rule lines the page can show are kept as the owner's, its `RULE-SET`, `MATCH` and other
    /// lines are replaced by the fresh default. An own `MATCH` ends the rules in place of the default's (as in
    /// `ProfileMigration`), so it takes the default's `MATCH` target and later ones, which could never match, go.
    func resetting() -> (document: RulesDocument, removed: [String], changes: [String]) {
        // The imported area goes with it (the default's `MATCH` ends the rules again), and the dialog says so.
        if let imported = importedRules {
            var stripped = self
            stripped.importedPart = nil
            let reset = stripped.resetting()
            return (reset.document, [String(localized: "导入的规则（\(imported.count) 条）", locale: AppLanguage.numbers)] + reset.removed, reset.changes)
        }
        let fresh = DefaultProfile.make().rules.components(separatedBy: "\n")
        guard let part = DefaultPart.parse(header: fresh[0], lines: Array(fresh.dropFirst())) else { return (self, [], []) }
        var result = self
        if let current = defaultPart {
            result.defaultPart = part
            // The owner's own rule sets (RS1) are not the default's to reset: they stay in front of it, in their order.
            result.defaultPart?.lines.insert(contentsOf: current.lines.filter { Self.ruleSet(in: $0).map(Self.isUser) == true }, at: 0)
            return (result, [], targetChanges(to: part))
        }
        let lines = text.components(separatedBy: "\n")
        let marker = lines.firstIndex { Self.trimmed($0) == Self.defaultHeader }
        var kept = Array(lines[..<(marker ?? lines.count)])
        // The blank line that stood before the marker is formatting: the rebuilt text writes its own.
        while let last = kept.last, Self.trimmed(last).isEmpty { kept.removeLast() }
        var removed: [String] = []
        let freshLines = Set(fresh.map(Self.trimmed))
        for line in lines.dropFirst((marker ?? lines.count - 1) + 1) {
            let text = Self.trimmed(line)
            if text.isEmpty || text == Self.defaultHeader { continue }
            if text.hasPrefix("#") || Rule(line: line) != nil { kept.append(line) } else if !freshLines.contains(text) { removed.append(text) }
        }
        var ownMatch: String?
        kept.removeAll { line in
            guard let target = Self.matchTarget(in: line) else { return false }
            if ownMatch == nil { ownMatch = target } else { removed.append(Self.trimmed(line)) }
            return true
        }
        result.custom = Self.entries(kept)
        while let last = result.custom.last, last.isBlank { result.custom.removeLast() }
        if !result.custom.isEmpty { result.custom.append(.blank("")) }
        result.defaultPart = part
        if let ownMatch { result.setMatchTarget(ownMatch) }
        return (result, removed, [])
    }

    /// `国外 AI：香港节点 → 节点选择` for every rule set (and `其他流量`) whose target is not the fresh default's.
    private func targetChanges(to fresh: DefaultPart) -> [String] {
        func shown(_ target: String) -> String {
            switch target {
            case RoutingRules.direct: return String(localized: "直连")
            case RoutingRules.reject: return String(localized: "拦截")
            default: return ProxyTypeLabel.displayName(target)
            }
        }
        var changes: [String] = []
        let freshSets = Dictionary(fresh.lines.compactMap { Self.ruleSet(in: $0) }.map { ($0.name, $0.target) }, uniquingKeysWith: { first, _ in first })
        for set in ruleSets {
            if let wanted = freshSets[set.name], wanted != set.target {
                changes.append(String(localized: "\(DefaultProfile.ruleSetTitles[set.name] ?? set.name)：\(shown(set.target)) → \(shown(wanted))"))
            }
        }
        if let current = matchTarget, let wanted = fresh.lines.lazy.compactMap({ Self.matchTarget(in: $0) }).first, current != wanted {
            changes.append(String(localized: "其他流量：\(shown(current)) → \(shown(wanted))"))
        }
        return changes
    }

    /// The confirmation text for 恢复默认规则, with the same cap on both lists.
    static func resetMessage(removed: [String], changes: [String]) -> String {
        var text = String(localized: "内置规则集和策略组会换回默认，你自己添加的规则会保留。")
        func list(_ title: String, _ items: [String]) {
            guard !items.isEmpty else { return }
            text += "\n\n\(title)\n" + items.prefix(8).joined(separator: "\n")
            if items.count > 8 { text += "\n" + String(localized: "…等 \(items.count) 项") }
        }
        list(String(localized: "将改回默认的目标："), changes)
        list(String(localized: "将删除这些行："), removed)
        return text
    }

    /// The profile that goes with `resetting()`: the default's groups, rule sets and DNS domains replace the stored
    /// ones; anything else the profile carries stays.
    /// `keeping` names the owner's own rule sets (`userRuleSetNames`), which stay.
    static func resettingProfile(_ stored: RoutingProfile?, keeping userSets: Set<String> = []) -> RoutingProfile {
        let fresh = DefaultProfile.make().profile
        guard var profile = stored else { return fresh }
        profile.groups = fresh.groups
        profile.ruleSets = profile.ruleSets.filter { userSets.contains($0.name) } + fresh.ruleSets
        profile.systemDNSDomains = fresh.systemDNSDomains
        return profile
    }

    // MARK: Core errors

    enum Owner: Equatable, Sendable {
        case imported
        case custom(id: Int)
        case ruleSet(name: String)
        case match
    }

    /// Which row a core error "第 N 行规则无效" belongs to. N counts the text the core receives: the generated app-policy
    /// block comes first, then these lines.
    func owner(ofCoreLine number: Int, policies: [AppPolicy]) -> Owner? {
        let offset = Self.coreLineOffset(policies: policies)
        var index = number - 1 - offset
        guard index >= 0 else { return nil }
        for (position, entry) in custom.enumerated() {
            let count = entry.lines.count
            if index < count { return entry.isBlank ? nil : .custom(id: position) }
            index -= count
        }
        if let imported = importedPart {
            let count = imported.lines.count + 1
            if index < count { return index == 0 ? nil : .imported }
            index -= count
        }
        guard let part = defaultPart else { return nil }
        if index == 0 { return nil }
        index -= 1
        guard part.lines.indices.contains(index) else { return nil }
        let line = part.lines[index]
        if let set = Self.ruleSet(in: line) { return .ruleSet(name: set.name) }
        return Self.matchTarget(in: line) != nil ? .match : nil
    }

    /// How many lines of the text the core receives come before the stored rules: the generated app-policy block.
    static func coreLineOffset(policies: [AppPolicy]) -> Int {
        let prefix = RoutingRules.compose(policies: policies, userRules: "")
        return prefix.isEmpty ? 0 : prefix.components(separatedBy: "\n").count - 1
    }

    /// The line number in "第 N 行规则无效", nil for any other message.
    static func coreLineNumber(in message: String) -> Int? {
        guard let range = message.range(of: #"第 (\d{1,6}) 行规则无效"#, options: .regularExpression) else { return nil }
        return Int(message[range].filter(\.isNumber))
    }
}

extension RulesDocument {
    /// Every target something points at: the apps set to 代理, the custom rules, the imported rules, the rule sets and the final
    /// rule. A group without nodes that is in this set blocks traffic (red); one that is not blocks nothing yet.
    func referencedTargets(policies: [AppPolicy]) -> Set<String> {
        var targets = Set<String>()
        for policy in policies {
            if case let .proxy(target) = policy.action { targets.insert(target) }
        }
        for entry in custom {
            switch entry {
            case let .rule(rule): targets.insert(rule.target)
            case let .raw(text): if let target = ImportedRules.target(of: text) { targets.insert(target) }
            case .blank: break
            }
        }
        for line in importedRules ?? [] {
            if let target = ImportedRules.target(of: line) { targets.insert(target) }
        }
        targets.formUnion(ruleSets.map(\.target))
        if let match = matchTarget ?? importedMatchTarget { targets.insert(match) }
        return targets
    }

    /// The groups without nodes that something points at, sorted: what 规则 lists. One nothing points at blocks nothing and is only
    /// in 策略组….
    /// - Parameter selected: what the listed groups currently have selected; a hollow group a service group has selected blocks that
    ///   group's traffic, so it counts as pointed at. Being a member does not (an older profile's service groups list every region group).
    func referencedEmptyGroups(_ emptyGroups: [String], policies: [AppPolicy], selected: Set<String> = []) -> [String] {
        let used = referencedTargets(policies: policies).union(selected)
        return emptyGroups.filter(used.contains).sorted()
    }
}

// MARK: The owner's own rule sets (RS1)

extension RulesDocument {
    /// A `RULE-SET` line is the owner's when its set is not one of the built-in default's.
    fileprivate static func isUser(_ set: RuleSetLine) -> Bool { !DefaultProfile.builtinRuleSetNames.contains(set.name) }

    /// The owner's rule sets in match order. They sit in front of the built-in ones, as a custom rule sits in front of them all.
    var userRuleSets: [RuleSetLine] { ruleSets.filter(Self.isUser) }

    var userRuleSetNames: [String] { userRuleSets.map(\.name) }

    /// The `RULE-SET` line a set writes: `no-resolve` for an IP set, so a domain that matched nothing is not looked up for it.
    static func ruleSetLine(name: String, target: String, behavior: RoutingProfile.RuleSet.Behavior) -> String {
        (["RULE-SET", name, target] + (behavior == .ipcidr ? ["no-resolve"] : [])).joined(separator: ",")
    }

    /// A new set goes first, as a new custom rule does. Without a default part there is nowhere to put it.
    mutating func addRuleSet(name: String, target: String, behavior: RoutingProfile.RuleSet.Behavior) {
        guard Rule.isSafe(target: target), var part = defaultPart else { return }
        part.lines.insert(Self.ruleSetLine(name: name, target: target, behavior: behavior), at: 0)
        defaultPart = part
    }

    /// Writes the set's line again under `new` (the name may change) with `target` and the options of its behavior.
    mutating func replaceRuleSet(name: String, with new: String, target: String, behavior: RoutingProfile.RuleSet.Behavior) {
        guard Rule.isSafe(target: target), var part = defaultPart,
              let index = part.lines.firstIndex(where: { Self.ruleSet(in: $0)?.name == name }) else { return }
        part.lines[index] = Self.ruleSetLine(name: new, target: target, behavior: behavior)
        defaultPart = part
    }

    mutating func removeRuleSet(name: String) {
        guard var part = defaultPart else { return }
        part.lines.removeAll { Self.ruleSet(in: $0)?.name == name }
        defaultPart = part
    }

    /// `List.onMove` semantics on `userRuleSets`: the order of the owner's own sets, which is their match order.
    mutating func moveUserRuleSets(from source: IndexSet, to destination: Int) {
        guard var part = defaultPart else { return }
        let positions = part.lines.indices.filter { Self.ruleSet(in: part.lines[$0]).map(Self.isUser) == true }
        var moving = positions.map { part.lines[$0] }
        let picked = source.sorted().compactMap { moving.indices.contains($0) ? moving[$0] : nil }
        let before = source.filter { $0 < destination }.count
        for index in source.sorted(by: >) where moving.indices.contains(index) { moving.remove(at: index) }
        moving.insert(contentsOf: picked, at: min(max(destination - before, 0), moving.count))
        for (position, line) in zip(positions, moving) { part.lines[position] = line }
        defaultPart = part
    }

    /// Whether a custom rule names the set (a `RULE-SET,name,…` line the owner wrote): deleting or renaming the set would leave it
    /// pointing at nothing.
    func customRulesUse(ruleSet name: String) -> Bool {
        custom.contains { entry in
            switch entry {
            case let .rule(rule): return Self.ruleSet(in: rule.line)?.name == name
            case let .raw(text): return Self.ruleSet(in: text)?.name == name
            case .blank: return false
            }
        }
    }
}

/// Reading the target of a rule line the way the core does, for the imported area.
enum ImportedRules {
    /// The types whose payload may hold commas, so the target is the last field, not the third.
    static let lastFieldTypes: Set<String> = ["NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"]

    static func target(of line: String) -> String? {
        let items = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard items.count > 1 else { return nil }
        let type = items[0].uppercased()
        if type == "MATCH" { return items[1] }
        if lastFieldTypes.contains(type) { return items.last }
        return items.count > 2 ? items[2] : nil
    }
}
