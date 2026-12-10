import Foundation

/// Turns the built-in default on for a configuration saved before profiles existed (UI6b2). A stored configuration
/// without a `profile` gets `DefaultProfile`, and its rules become the owner's own lines followed by the default rules.
/// The owner's lines stay above the default rules, so they win exactly as they did above the old template.
/// The same step renames the group 「AI」 to 「国外 AI」 in the app policies and in the owner's rule lines (the default's
/// foreign-AI group had the old name for a short time; no running core had it before UI6b2, so no choice moves).
/// A node of the owner's own named 「AI」 keeps every reference to it: the rename is skipped altogether then.
enum ProfileMigration {
    static let oldForeignAI = "AI"

    /// The rules text a fresh install had before the default profile (`CoreDefaults.rulesTemplate`). Its lines are
    /// removed on migration: they are what the default replaces (the GEOSITE / GEOIP lines also needed geodata files).
    static let legacyTemplate = """
    # 按应用分流：PROCESS-PATH-WILDCARD 匹配整个 App（含 Helper 进程），PROCESS-NAME 匹配命令行工具
    # PROCESS-PATH-WILDCARD,/Applications/Google Chrome.app/*,节点选择
    # PROCESS-PATH-WILDCARD,/Applications/WeChat.app/*,DIRECT
    # PROCESS-NAME,curl,节点选择
    GEOIP,LAN,DIRECT,no-resolve
    GEOSITE,cn,DIRECT
    GEOIP,CN,DIRECT
    MATCH,节点选择
    """

    struct Outcome: Equatable {
        var configuration: ProxyConfiguration
        /// The owner's own lines that were kept (not blank, not from the old template), for the log: a count only.
        var keptLines: Int
        /// App policies and rule lines that named the old group and now name 国外 AI (counts for the log).
        var renamedPolicies = 0
        var renamedRuleLines = 0
        /// The owner had their own `MATCH`; it now ends the rules, in place of the default's (count for the log: 0 or 1).
        var movedMatch = 0
    }

    /// nil when the configuration already has a profile (nothing to do: running it again changes nothing).
    static func migrate(_ configuration: ProxyConfiguration) -> Outcome? {
        guard configuration.profile == nil else { return nil }
        let (profile, defaultRules) = DefaultProfile.make()
        var migrated = configuration
        migrated.profile = profile
        // No stored profile means no group of the owner's named 「AI」 (a profile that has one never reaches this point,
        // so a group the owner made later is never rewritten).
        let aiIsANode = hasNode(named: oldForeignAI, in: configuration.shareLinks)
        let renamedPolicies = aiIsANode ? 0 : renameForeignAI(in: &migrated.policies)

        let template = Set(legacyTemplate.components(separatedBy: "\n").map(trimmed))
        // A pasted CRLF (or CR) text must compare equal to the template, or its old MATCH would stay and shadow the default.
        let lines = configuration.rules.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
        // The profile can be gone while the default rules are already in the text (a build from before the profile
        // existed saved the configuration again and dropped the key): only the profile is missing then.
        let header = trimmed(defaultRules.components(separatedBy: "\n")[0])
        if lines.contains(where: { trimmed($0) == header }) {
            return Outcome(configuration: migrated, keptLines: 0, renamedPolicies: renamedPolicies)
        }

        var renamedLines = 0
        var own = lines.filter { !template.contains(trimmed($0)) }.map { line -> String in
            guard !aiIsANode, let renamed = renamingTarget(in: line) else { return line }
            renamedLines += 1
            return renamed
        }
        // The owner's own MATCH would shadow every default rule appended after it: it keeps being the final rule instead,
        // in place of the default's. Later MATCH lines were unreachable before and are dropped with it.
        let matches = own.filter { isMatch($0) }
        let ownMatch = matches.first.map(trimmed)
        own.removeAll { isMatch($0) }
        while let first = own.first, trimmed(first).isEmpty { own.removeFirst() }
        while let last = own.last, trimmed(last).isEmpty { own.removeLast() }
        let kept = own.filter { !trimmed($0).isEmpty }.count
        var tail = defaultRules
        if let ownMatch {
            var defaultLines = defaultRules.components(separatedBy: "\n")
            if let index = defaultLines.lastIndex(where: { isMatch($0) }) { defaultLines[index] = ownMatch }
            tail = defaultLines.joined(separator: "\n")
        }
        migrated.rules = own.isEmpty ? tail : own.joined(separator: "\n") + "\n\n" + tail
        return Outcome(configuration: migrated, keptLines: kept + (ownMatch == nil ? 0 : 1), renamedPolicies: renamedPolicies,
                       renamedRuleLines: renamedLines, movedMatch: ownMatch == nil ? 0 : 1)
    }

    /// Whether a share link names a node exactly `name`. The core takes the name from the `#fragment` (percent-decoded and
    /// trimmed; a clash only appends a numeric suffix, so the first node keeps it) and, for vmess, from the JSON `ps`.
    static func hasNode(named name: String, in shareLinks: String) -> Bool {
        shareLinks.components(separatedBy: .newlines).contains { line in
            let line = trimmed(line)
            guard !line.hasPrefix("#") else { return false }
            if line.lowercased().hasPrefix("vmess://"), let ps = vmessName(String(line.dropFirst(8))) { return ps == name }
            guard let hash = line.firstIndex(of: "#") else { return false }
            return trimmed(String(line[line.index(after: hash)...]).removingPercentEncoding ?? "") == name
        }
    }

    private static func vmessName(_ payload: String) -> String? {
        var base64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard let data = Data(base64Encoded: base64), let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ps = json["ps"] as? String else { return nil }
        return trimmed(ps)
    }

    /// 代理 policies whose target is exactly 「AI」 (or its stored fallback-suffixed form) now name 国外 AI.
    private static func renameForeignAI(in policies: inout [AppPolicy]) -> Int {
        var count = 0
        for index in policies.indices {
            guard case let .proxy(target) = policies[index].action else { continue }
            let renamed: String
            switch target {
            case oldForeignAI: renamed = DefaultProfile.foreignAI
            case oldForeignAI + RoutingRules.fallbackSuffix: renamed = DefaultProfile.foreignAI + RoutingRules.fallbackSuffix
            default: continue
            }
            policies[index].action = .proxy(target: renamed)
            count += 1
        }
        return count
    }

    /// The line with its target field rewritten when that field is exactly `old` (default 「AI」), else nil. The target is the
    /// second field of `MATCH` and the third of every other rule (after the value, which `AND` / `OR` / `NOT` write as a
    /// parenthesised group that holds commas of its own); `no-resolve` and the like come after it. A field that merely contains
    /// the name (a domain, another group's name) is never touched.
    static func renamingTarget(in line: String, from old: String = oldForeignAI, to replacement: String = DefaultProfile.foreignAI) -> String? {
        guard !trimmed(line).hasPrefix("#") else { return nil }
        var fields = topLevelFields(line)
        guard let type = fields.first?.trimmingCharacters(in: .whitespaces).uppercased() else { return nil }
        let position = type == "MATCH" ? 1 : 2
        guard fields.count > position, trimmed(fields[position]) == old else { return nil }
        let field = fields[position]
        let lead = field.prefix { $0 == " " || $0 == "\t" }
        let tail = field.reversed().prefix { $0 == " " || $0 == "\t" }
        fields[position] = String(lead) + replacement + String(tail)
        return fields.joined(separator: ",")
    }

    /// Splits on commas outside parentheses.
    private static func topLevelFields(_ line: String) -> [String] {
        var fields: [String] = [], current = "", depth = 0
        for character in line {
            switch character {
            case "(": depth += 1; current.append(character)
            case ")": depth = max(0, depth - 1); current.append(character)
            case "," where depth == 0: fields.append(current); current = ""
            default: current.append(character)
            }
        }
        fields.append(current)
        return fields
    }

    private static func isMatch(_ line: String) -> Bool {
        let text = trimmed(line)
        return !text.hasPrefix("#") && text.split(separator: ",", omittingEmptySubsequences: false).first
            .map { $0.trimmingCharacters(in: .whitespaces).uppercased() == "MATCH" } ?? false
    }

    private static func trimmed(_ line: String) -> String { line.trimmingCharacters(in: .whitespaces) }
}
