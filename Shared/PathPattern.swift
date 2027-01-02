import Foundation

/// A pattern for an executable path (AP3, docs/specs/AP3-path-pattern-policies.md). `*` stands for any run of characters
/// including `/`, `?` for one, case-insensitive. The core's `PROCESS-PATH-WILDCARD` (rust-core/src/rules.rs) reads the same
/// text the same way, so the extension's lookup and the generated rule always pick the same flows; both sides pin the same
/// cases in their tests (`PathPatternTests`, rust-core/src/rules.rs).
enum PathPattern {
    /// Why a typed pattern cannot be stored; the sheet shows the sentence under the field.
    enum Problem: Error, Equatable, Sendable {
        case empty
        case notAbsolute
        /// `/*`, `/priv*`: the first folder must be spelled out, or the pattern would reach every path on the Mac.
        case wildcardInFirstFolder
        /// A comma or a line break: the rule line `PROCESS-PATH-WILDCARD,<pattern>,<target>` could not carry it.
        case unsafeCharacter
        case duplicate

        var message: String {
            switch self {
            case .empty: return String(localized: "输入路径")
            case .notAbsolute: return String(localized: "路径要以 / 开头")
            case .wildcardInFirstFolder: return String(localized: "第一级目录不能用通配符")
            case .unsafeCharacter: return String(localized: "路径里不能有逗号或换行")
            case .duplicate: return String(localized: "已有相同的路径")
            }
        }
    }

    /// The system reports `/tmp`, `/var` and `/etc` as their targets under `/private`, so a pattern typed with the short name would
    /// match nothing.
    private static let privateFolders = ["/tmp/", "/var/", "/etc/"]

    /// The stored form of what the owner typed: trimmed, the short system folders spelled as the system reports them, and a
    /// trailing `/` (a folder) read as everything under it. Not validated.
    static func normalized(_ typed: String) -> String {
        var text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowered = Self.lowered(text)
        if let folder = privateFolders.first(where: { lowered.hasPrefix($0) }) {
            text = "/private" + folder + text.dropFirst(folder.count)
        }
        if text.hasSuffix("/") { text += "*" }
        return text
    }

    /// The stored pattern, or why the typed text is refused. `existing` are the patterns already stored (to refuse a repeat; the
    /// pattern being edited is left out by the caller).
    static func validate(_ typed: String, existing: [String] = []) -> Result<String, Problem> {
        let pattern = normalized(typed)
        if pattern.isEmpty { return .failure(.empty) }
        if pattern.rangeOfCharacter(from: CharacterSet(charactersIn: ",\n\r")) != nil { return .failure(.unsafeCharacter) }
        guard pattern.hasPrefix("/") else { return .failure(.notAbsolute) }
        let firstFolder = pattern.dropFirst().prefix { $0 != "/" }
        if firstFolder.isEmpty || firstFolder.contains(where: { $0 == "*" || $0 == "?" }) { return .failure(.wildcardInFirstFolder) }
        let lowered = Self.lowered(pattern)
        if existing.contains(where: { Self.lowered($0) == lowered }) { return .failure(.duplicate) }
        return .success(pattern)
    }

    /// Whether the text is a pattern as `validate` stores it. A stored pattern that is not (edited by hand, a bad backup) is
    /// ignored by the lookup and by the rule generator alike, never read as something wider than it says.
    static func isStorable(_ pattern: String) -> Bool {
        if case .success(pattern) = validate(pattern) { return true }
        return false
    }

    /// The text as the core compares it: Go's `strings.ToLower`, which maps each character on its own by the simple Unicode
    /// mapping, with no context. Swift's `lowercased()` differs (it reads Σ at the end of a word as ς and maps İ to two
    /// characters), so every lookup, the matcher and the sheet's preview all go through this one function.
    static func lowered(_ text: String) -> String {
        if text.utf8.allSatisfy({ $0 < 0x80 }) { return text.lowercased() }
        var result = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            if scalar.value == 0x130 {
                result.append("i")
            } else if scalar.isASCII {
                result.append(contentsOf: String(scalar).lowercased().unicodeScalars)
            } else {
                let mapped = scalar.properties.lowercaseMapping.unicodeScalars
                // A mapping of more than one character is a full mapping (no simple one exists): keep the character.
                if mapped.count == 1 { result.append(mapped.first!) } else { result.append(scalar) }
            }
        }
        return String(result)
    }

    /// Whether the path matches the pattern.
    static func matches(_ pattern: String, path: String) -> Bool {
        matches(loweredPattern: lowered(pattern), loweredPath: lowered(path))
    }

    /// The lookup per flow: the caller lowers the pattern once and the path once for all patterns. Bytewise like the core, whose `?`
    /// is one byte.
    static func matches(loweredPattern pattern: String, loweredPath path: String) -> Bool {
        // The same steps as the Rust wildcard matcher (our own code on both sides): backtracking only to the last `*`.
        let pattern = Array(pattern.utf8), s = Array(path.utf8)
        if pattern.isEmpty { return s.isEmpty }
        let star = UInt8(ascii: "*"), question = UInt8(ascii: "?")
        var p = 0, i = 0
        var starAt = -1, mark = 0
        while i < s.count {
            if p < pattern.count, pattern[p] == star {
                starAt = p
                mark = i
                p += 1
            } else if p < pattern.count, pattern[p] == question || pattern[p] == s[i] {
                p += 1
                i += 1
            } else if starAt >= 0 {
                mark += 1
                p = starAt + 1
                i = mark
            } else {
                return false
            }
        }
        while p < pattern.count, pattern[p] == star { p += 1 }
        return p == pattern.count
    }

    /// A pattern for the tool at `path` that survives its next version or run (AP4): the folders with a version or a volatile run in
    /// their name become `*`, the file name stays. `0.3.5` becomes `*`, `onefile_66851_1793959574_685266` becomes `onefile_*`, a UUID
    /// becomes `*`; every other folder (`.devTools`, `bin`) stays. The first folder is never touched: when it would be, or when the
    /// result is not a storable pattern, the exact path comes back.
    static func suggestion(for path: String) -> String {
        var parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard path.hasPrefix("/"), parts.count > 2, parts.last?.isEmpty == false else { return path }
        var changed = false
        // parts[0] is the empty text before the first `/`, parts[1] the first folder and the last one the file.
        for index in 1..<(parts.count - 1) {
            guard let generalised = generalisedFolder(parts[index]) else { continue }
            if index == 1 { return path }
            parts[index] = generalised
            changed = true
        }
        guard changed else { return path }
        let suggestion = parts.joined(separator: "/")
        return isStorable(suggestion) ? suggestion : path
    }

    /// `*` for a folder named like a version, the text before the volatile run for a folder with one, nil for a stable name.
    private static func generalisedFolder(_ folder: String) -> String? {
        if folder.prefixMatch(of: versionFolder) != nil { return "*" }
        guard let run = folder.firstMatch(of: volatileRun) else { return nil }
        return String(folder[..<run.range.lowerBound]) + "*"
    }

    /// `1.2`, `v0.3.5`, `1.2.3-beta`: the start of the name is a version.
    nonisolated(unsafe) private static let versionFolder = /v?\d+([._-]\d+)+/
    /// A run of four digits or more (a pid, a timestamp) or eight hex digits or more (a UUID, a hash).
    nonisolated(unsafe) private static let volatileRun = /\d{4,}|[0-9a-fA-F]{8,}/

    /// The order in which patterns are tried, by the extension and in the generated rules: the longest pattern first (the more
    /// specific one), equal lengths by the text.
    static func isTriedBefore(_ lhs: String, _ rhs: String) -> Bool {
        let (l, r) = (lhs.utf8.count, rhs.utf8.count)
        return l == r ? lhs < rhs : l > r
    }
}
