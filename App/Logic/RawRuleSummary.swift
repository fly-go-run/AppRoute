import Foundation

/// A rule line the page cannot edit row by row (`AND,((NETWORK,UDP),(DST-PORT,443)),REJECT`, `GEOIP,CN,DIRECT`) as the short
/// match and target the 自定义规则 rows show; the raw text stays in the tooltip and in the edit sheet.
///
/// Only shapes that are fully understood get a summary; a nested or unfamiliar logic rule reads `复合条件` rather than a
/// summary that could say the opposite. A line of an unknown type has no summary at all (the row shows it as written).
struct RawRuleSummary: Equatable, Sendable {
    static let compound = String(localized: "复合条件")

    let match: String
    /// The stored target (`REJECT`, `DIRECT`, a group); the view names it.
    let target: String

    init?(line: String) {
        let text = line.trimmingCharacters(in: .whitespacesAndNewlines)
        // The target is read the way the core reads it (the last field for regex and logic rules), never by position.
        guard let target = ImportedRules.target(of: text), !target.isEmpty else { return nil }
        let items = text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        let kind = items[0].uppercased()
        let match: String
        switch kind {
        case "AND", "OR", "NOT":
            let fields = Self.topLevelFields(text)
            match = fields.count >= 3 ? Self.logic(kind, fields[1]) : Self.compound
        case "DOMAIN-REGEX": match = String(localized: "域名正则")
        case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX": match = String(localized: "进程正则")
        default:
            guard items.count >= 3, let condition = Self.condition(kind, items[1], alone: true) else { return nil }
            match = condition
        }
        self.match = match
        self.target = target
    }

    /// `AND,((NETWORK,UDP),(DST-PORT,443)),X` -> `UDP 443`; an OR of plain conditions -> `a 或 b`. Anything else (NOT, a nested
    /// logic rule, a condition this does not know) is `复合条件`.
    private static func logic(_ kind: String, _ body: String) -> String {
        guard kind != "NOT", body.hasPrefix("("), body.hasSuffix(")") else { return compound }
        var texts: [String] = []
        let parts = topLevelFields(String(body.dropFirst().dropLast()))
        let hasNetwork = parts.contains { $0.uppercased().hasPrefix("(NETWORK,") }
        for part in parts {
            guard part.hasPrefix("("), part.hasSuffix(")") else { return compound }
            let inner = String(part.dropFirst().dropLast())
            // A flat `TYPE,value`: a further parenthesis is a nested rule (or a regex), which is not summarised.
            guard !inner.contains("("), !inner.contains(")") else { return compound }
            let pair = inner.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard pair.count == 2, let text = condition(pair[0].uppercased(), pair[1], alone: !hasNetwork) else { return compound }
            texts.append(text)
        }
        guard !texts.isEmpty else { return compound }
        return texts.joined(separator: kind == "OR" ? String(localized: " 或 ") : " ")
    }

    /// nil for a type this does not know.
    private static func condition(_ type: String, _ value: String, alone: Bool) -> String? {
        switch type {
        case "NETWORK": return value.uppercased()
        case "DST-PORT": return alone ? String(localized: "端口 \(value)") : value
        case "SRC-PORT": return String(localized: "源端口 \(value)")
        case "GEOIP": return String(localized: "地区 \(value)")
        case "GEOSITE": return String(localized: "站点 \(value)")
        case "RULE-SET": return String(localized: "规则集 \(value)")
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-PATH-WILDCARD":
            return RulesDocument.Rule(line: "\(type),\(value),X")?.matchText ?? value
        default: return nil
        }
    }

    /// Splits at commas outside parentheses.
    private static func topLevelFields(_ text: String) -> [String] {
        var fields: [String] = []
        var depth = 0
        var current = ""
        for character in text {
            switch character {
            case "(": depth += 1; current.append(character)
            case ")": depth = max(0, depth - 1); current.append(character)
            case "," where depth == 0:
                fields.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
            default: current.append(character)
            }
        }
        fields.append(current.trimmingCharacters(in: .whitespaces))
        return fields
    }
}
