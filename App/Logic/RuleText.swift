import Foundation

/// RT2: the custom rules as plain text. Reads what an owner pastes or types (Clash, Shadowrocket, Surge lines), says line by line
/// what is wrong, and translates what has one clear meaning in AppRoute (`Proxy` is 节点选择, `direct` is DIRECT). Nothing is
/// guessed: a policy name AppRoute does not have stays unresolved until the owner maps it, and a line is never turned into DIRECT
/// because it could not be read. The line count never changes, so a diagnostic's line is the line in the editor.
enum RuleText {
    /// What the analysis may check against.
    struct Context: Equatable, Sendable {
        /// The policy names the app knows (DIRECT, REJECT, groups, nodes, chain entries). A name in it is always fine, whether the
        /// list is complete or not.
        var targets: Set<String> = []
        /// Whether `targets` holds every name there is. False when a subscription's nodes are only known to a core that is not
        /// running: a name the list does not hold is then left to the core, when the text is applied.
        var complete = true
        /// The rule sets a `RULE-SET` line may name; nil without a profile.
        var ruleSets: Set<String>?
    }

    struct Diagnostic: Equatable, Identifiable, Sendable {
        enum Kind: Sendable { case problem, note }

        /// The line in the editor; nil for a message about the text as a whole.
        let line: Int?
        let kind: Kind
        let message: String
        /// The policy name nothing in AppRoute matches: the view offers 对应到… for it.
        var unresolvedPolicy: String?

        var id: String { "\(line ?? 0)|\(kind)|\(message)" }
        var text: String { line.map { "第 \($0) 行：\(message)" } ?? message }
    }

    struct Analysis: Equatable, Sendable {
        /// The text with every clear translation applied; the same number of lines as the input.
        var translated: String
        var diagnostics: [Diagnostic]

        var problemLines: [Int] { diagnostics.compactMap { $0.kind == .problem ? $0.line : nil } }
        var hasProblems: Bool { diagnostics.contains { $0.kind == .problem } }
        var firstProblemLine: Int? { problemLines.min() }
    }

    /// Spellings of the block policy that other clients use; AppRoute has one.
    private static let rejectAliases: Set<String> = ["reject-tinygif", "reject-dict", "reject-array", "reject-no-drop"]
    /// Rule options that ask for a DNS behaviour AppRoute does not have. The rule works without them, so they are removed and said.
    private static let dnsOptions: Set<String> = ["force-remote-dns", "extended-matching", "pre-matching"]

    /// Every comment line the app itself writes into the rules text the core receives (the generated blocks, the built-in ones, the
    /// default and imported areas). The core and the page find a block by its marker, so a pasted marker would swallow or split the
    /// rules around it: refused in the custom area. One list; a test composes the core's text and checks that it covers it.
    static let structuralMarkers: Set<String> = [
        RoutingRules.policyHeader, RoutingRules.policyFooter, OutboundMode.blockHeader, OutboundMode.blockFooter,
        BuiltinDirect.captiveHeader, BuiltinDirect.captiveFooter, BuiltinDirect.systemHeader, BuiltinDirect.systemFooter,
        BuiltinDirect.localNetworkHeader, BuiltinDirect.localNetworkFooter, BuiltinDirect.intranetHeader, BuiltinDirect.intranetFooter,
        TailscaleBuiltin.header, TailscaleBuiltin.footer, RulesDocument.defaultHeader, RulesDocument.importedHeader,
    ]

    /// The types that belong to 其他流量 and would shadow the rule sets and the final rule below the custom area.
    private static let finalTypes: Set<String> = ["MATCH", "FINAL"]

    static func analyze(_ text: String, context: Context) -> Analysis {
        let lines = normalised(text).components(separatedBy: "\n")
        var out: [String] = []
        var found: [Diagnostic] = []
        out.reserveCapacity(lines.count)
        for (index, raw) in lines.enumerated() {
            let result = analyzeLine(raw, number: index + 1, context: context)
            out.append(result.line)
            found += result.diagnostics
        }
        return Analysis(translated: out.joined(separator: "\n"), diagnostics: found)
    }

    /// A line with its target replaced (the owner's choice in 对应到…), and the note that says so; nil when the line has no target
    /// to replace. The other lines are not touched.
    static func mapping(line number: Int, to target: String, in text: String) -> (text: String, note: String)? {
        var lines = normalised(text).components(separatedBy: "\n")
        guard lines.indices.contains(number - 1), let from = ImportedRules.target(of: lines[number - 1]),
              let rewritten = rewriting(lines[number - 1], target: target, dropping: []) else { return nil }
        lines[number - 1] = rewritten
        return (lines.joined(separator: "\n"), "已把 \(shown(from)) 对应到 \(targetName(target))")
    }

    /// The diagnostic for what the commit path refused (`第 N 行规则无效`, N counting the text the core receives: the generated
    /// app-policy block comes first, `coreLineOffset` lines), or the message as it is when it names no line.
    static func refusal(_ message: String, coreLineOffset offset: Int, lineCount: Int) -> Diagnostic {
        if let number = RulesDocument.coreLineNumber(in: message), (1...max(lineCount, 1)).contains(number - offset) {
            return Diagnostic(line: number - offset, kind: .problem, message: "规则无效")
        }
        return Diagnostic(line: nil, kind: .problem, message: message)
    }

    /// The first line holding a web address that carries a credential (a user name or password before the host, a query, or a long
    /// token as a path segment): such text must not be written to a file another app opens. Rule text has no use for these
    /// addresses, so the check is blunt on purpose.
    static func credentialLine(in text: String) -> Int? {
        let pattern = #"https?://[^\s,]+"#
        for (index, line) in normalised(text).components(separatedBy: "\n").enumerated() where line.contains("://") {
            var from = line.startIndex
            while let range = line.range(of: pattern, options: .regularExpression, range: from..<line.endIndex) {
                // The address as written in prose or Markdown: without the brackets, quotes and punctuation around it.
                var url = String(line[range])
                while let last = url.last, ")]>\"'.,;".contains(last) { url.removeLast() }
                from = range.upperBound
                let rest = url.drop { $0 != "/" }.dropFirst(2)
                let authority = rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
                let afterAuthority = rest.dropFirst(authority.count)
                if authority.contains("@") || afterAuthority.contains("?") { return index + 1 }
                // A long token as a path segment, also with a file extension (`/0123…xyz.yaml`).
                if afterAuthority.split(whereSeparator: { $0 == "/" || $0 == "#" }).contains(where: { segment in
                    let stem = segment.contains(".") ? segment.prefix { $0 != "." } : segment
                    return stem.count >= 24 && stem.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
                }) { return index + 1 }
            }
        }
        return nil
    }

    /// Where the editor tints a line: the rule type, the policy, or the whole line when it is a comment. UTF-16 offsets into `line`
    /// (what the text view counts in).
    struct Spans: Equatable, Sendable {
        var type: Range<Int>?
        var policy: Range<Int>?
        var isComment = false
    }

    static func spans(of line: String) -> Spans {
        let units = Array(line.utf16)
        var start = 0
        while start < units.count, units[start] == 0x20 || units[start] == 0x09 { start += 1 }
        if start == units.count { return Spans() }
        if units[start] == 0x23 { return Spans(isComment: true) }
        var commas: [Int] = []
        for (offset, unit) in units.enumerated() where unit == 0x2C { commas.append(offset) }
        guard let first = commas.first else { return Spans(type: start..<units.count) }
        var result = Spans(type: start..<first)
        let type = String(decoding: units[start..<first], as: UTF16.self).trimmingCharacters(in: .whitespaces).uppercased()
        let lastField = ImportedRules.lastFieldTypes.contains(type)
        let begin: Int?
        let end: Int
        if lastField {
            begin = commas.last.map { $0 + 1 }
            end = units.count
        } else {
            begin = commas.count >= 2 ? commas[1] + 1 : nil
            end = commas.count >= 3 ? commas[2] : units.count
        }
        if let begin, begin < end {
            var from = begin
            var to = end
            while from < to, units[from] == 0x20 { from += 1 }
            while to > from, units[to - 1] == 0x20 || units[to - 1] == 0x0D { to -= 1 }
            if from < to { result.policy = from..<to }
        }
        return result
    }

    static func normalised(_ text: String) -> String {
        text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    }

    // MARK: One line

    private static func analyzeLine(_ raw: String, number: Int, context: Context) -> (line: String, diagnostics: [Diagnostic]) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        func problem(_ message: String, unresolved: String? = nil) -> Diagnostic {
            Diagnostic(line: number, kind: .problem, message: message, unresolvedPolicy: unresolved)
        }
        func note(_ message: String) -> Diagnostic { Diagnostic(line: number, kind: .note, message: message) }

        if text.isEmpty { return (raw, []) }
        if structuralMarkers.contains(text) || text.hasPrefix("# AppRoute module ") {
            return (raw, [problem("这是 AppRoute 的内部标记，不能手写")])
        }
        if text.hasPrefix("#") { return (raw, []) }

        let fields = text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        let type = fields[0].uppercased()
        if finalTypes.contains(type) { return (raw, [problem("\(type) 属于 其他流量，这里不能用")]) }
        guard ConfigurationCheck.ruleTypes.contains(type) else {
            return (raw, [problem("不认识的规则类型「\(clipped(fields[0]))」")])
        }
        let lastField = ImportedRules.lastFieldTypes.contains(type)
        if fields.count < 2 || fields[1].isEmpty { return (raw, [problem("规则不完整")]) }
        if fields.count < 3 { return (raw, [problem("缺少策略")]) }
        if type == "RULE-SET" {
            if fields[1].contains("://") { return (raw, [problem("暂不支持网址规则集")]) }
            if let sets = context.ruleSets, !sets.contains(fields[1]) { return (raw, [problem("找不到规则集「\(clipped(fields[1]))」")]) }
        }
        guard let target = ImportedRules.target(of: text), !target.isEmpty else { return (raw, [problem("缺少策略")]) }

        var diagnostics: [Diagnostic] = []
        var newTarget: String?
        switch resolve(target, context: context) {
        case .known:
            break
        case let .translated(to, why):
            newTarget = to
            if let why { diagnostics.append(note(why)) }
        case .unresolved:
            diagnostics.append(problem("找不到策略「\(clipped(target))」", unresolved: target))
        }

        var dropped: Set<String> = []
        if !lastField {
            for option in fields.dropFirst(3) where dnsOptions.contains(option.lowercased()) {
                dropped.insert(option.lowercased())
                diagnostics.append(note("已忽略选项 \(option)"))
            }
        }
        guard newTarget != nil || !dropped.isEmpty else { return (raw, diagnostics) }
        return (rewriting(raw, target: newTarget, dropping: dropped) ?? raw, diagnostics)
    }

    private enum Resolution {
        case known
        case translated(String, why: String?)
        case unresolved
    }

    private static func resolve(_ target: String, context: Context) -> Resolution {
        if context.targets.contains(target) || target == RoutingRules.direct || target == RoutingRules.reject { return .known }
        let lower = target.lowercased()
        if lower == "direct" { return .translated(RoutingRules.direct, why: nil) }
        if lower == "reject" { return .translated(RoutingRules.reject, why: nil) }
        if rejectAliases.contains(lower) { return .translated(RoutingRules.reject, why: "已把 \(target) 对应到 拦截") }
        if lower == "proxy" { return .translated(CoreDefaults.selectGroup, why: "已把 \(target) 对应到 节点选择") }
        return context.complete ? .unresolved : .known
    }

    // MARK: Rewriting

    /// The line with its target replaced and the options in `dropped` (lower case) removed; every other character stays as it was.
    private static func rewriting(_ line: String, target: String?, dropping dropped: Set<String>) -> String? {
        var parts = line.components(separatedBy: ",")
        let type = parts[0].trimmingCharacters(in: .whitespaces).uppercased()
        let lastField = ImportedRules.lastFieldTypes.contains(type)
        let targetIndex = lastField ? parts.count - 1 : 2
        guard parts.indices.contains(targetIndex) else { return nil }
        if let target {
            let old = parts[targetIndex]
            let leading = old.prefix { $0 == " " || $0 == "\t" }
            let trailing = String(old.reversed().prefix { $0 == " " || $0 == "\t" }.reversed())
            parts[targetIndex] = leading + target + trailing
        }
        if !dropped.isEmpty && !lastField {
            parts = parts.enumerated().filter { $0.offset < 3 || !dropped.contains($0.element.trimmingCharacters(in: .whitespaces).lowercased()) }
                .map(\.element)
        }
        return parts.joined(separator: ",")
    }

    private static func clipped(_ text: String) -> String { text.count > 40 ? String(text.prefix(40)) + "…" : text }

    private static func shown(_ name: String) -> String { clipped(name) }

    private static func targetName(_ target: String) -> String {
        switch target {
        case RoutingRules.direct: return "直连"
        case RoutingRules.reject: return "拦截"
        default: return SubscriptionNodeNames.displayName(target)
        }
    }
}
