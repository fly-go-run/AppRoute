import Foundation

/// The 按路径添加 sheet's state and rules (AP3): what is typed, what it becomes, why it is refused and which recent processes it
/// would catch. Plain data so the tests drive it without a window.
struct PathPatternForm: Equatable {
    var path = ""
    var name = ""
    /// The name follows the path until the owner types one.
    private(set) var nameIsTyped = false
    /// Patterns of the other path entries, to refuse a repeat. The pattern being edited is not among them.
    var existing: [String] = []

    /// The pattern of the entry being edited, which the edited text replaces.
    private(set) var editedPattern: String?

    /// Set when the sheet starts from a process (AP4): the process's own path and the pattern suggested for it. Without them the
    /// sheet has no choice between the two.
    private(set) var exactPath: String?
    private(set) var suggestedPattern: String?

    /// `editing` is the entry being edited: its pattern and name are the starting text.
    init(existing: [String] = [], editing: (pattern: String, name: String)? = nil) {
        self.existing = existing
        if let editing {
            path = editing.pattern
            name = editing.name
            nameIsTyped = true
            editedPattern = editing.pattern
        }
    }

    /// A new entry that starts from a process (AP4): the suggested pattern, the file name as the name.
    init(existing: [String] = [], prefillingExecutable executablePath: String) {
        self.existing = existing
        let suggestion = PathPattern.suggestion(for: executablePath)
        path = suggestion
        name = (executablePath as NSString).lastPathComponent
        nameIsTyped = true
        exactPath = executablePath
        suggestedPattern = suggestion
    }

    /// What the path field holds, when it is one of the two the sheet started with.
    enum Scope: Hashable { case exact, pattern }

    /// Whether the sheet offers the choice at all: the suggestion differs from the exact path.
    var offersScope: Bool { exactPath != nil && suggestedPattern != exactPath }

    /// The choice the field shows, nil once the owner typed something else.
    var scope: Scope? {
        if path == exactPath { return .exact }
        if path == suggestedPattern { return .pattern }
        return nil
    }

    mutating func use(_ scope: Scope) {
        path = (scope == .exact ? exactPath : suggestedPattern) ?? path
    }

    mutating func setName(_ typed: String) {
        name = typed
        nameIsTyped = !typed.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private var result: Result<String, PathPattern.Problem> { PathPattern.validate(path, existing: existing) }

    /// The stored pattern, nil while the text is refused.
    var pattern: String? {
        if case let .success(pattern) = result { return pattern }
        return nil
    }

    /// Shown under the field once something was typed; an empty field is not an error yet.
    var problem: PathPattern.Problem? {
        guard !path.trimmingCharacters(in: .whitespaces).isEmpty, case let .failure(problem) = result else { return nil }
        return problem
    }

    /// The name that is saved: the typed one, else the last folder or file of the path that has no wildcard.
    var resolvedName: String {
        let typed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if nameIsTyped, !typed.isEmpty { return typed }
        return PathPattern.suggestedName(for: PathPattern.normalized(path))
    }

    var canAdd: Bool { pattern != nil }

    /// The executables seen in recent flows that the pattern would catch.
    struct Preview: Equatable {
        /// At most `shown`, in the order given.
        var paths: [String]
        var total: Int
        static let shown = 5
        var hasMore: Bool { total > paths.count }
    }

    /// The paths of recent flows (newest first) that the pattern would really claim: not those a bundle, an exact-path or a signed
    /// policy takes first, nor a longer pattern (`AppList.claimingPolicy`, the lookup order of the extension). nil while there is no
    /// valid pattern to try.
    func preview(records: [FlowRecord], policies: [AppPolicy]) -> Preview? {
        guard let pattern else { return nil }
        let candidate = AppPolicy(match: .pathPattern(pattern: pattern), displayName: resolvedName, action: .direct)
        let others = policies.filter { $0.pathPattern == nil || ($0.pathPattern != editedPattern && $0.pathPattern != pattern) }
        let claimed = others + [candidate]
        var seen: Set<String> = []
        var matching: [String] = []
        for record in records {
            guard let path = record.executablePath, !path.isEmpty, seen.insert(path).inserted else { continue }
            let identity = AppIdentity(record: record)
            if AppList.claimingPolicy(for: identity, in: claimed)?.pathPattern == pattern { matching.append(path) }
        }
        return Preview(paths: Array(matching.prefix(Preview.shown)), total: matching.count)
    }
}

extension PathPattern {
    /// A name for an entry: the last part of the path without a wildcard (`/private/tmp/.devTools/*` is `.devTools`).
    static func suggestedName(for pattern: String) -> String {
        let parts = pattern.split(separator: "/").map(String.init)
        return parts.last { !$0.contains("*") && !$0.contains("?") } ?? parts.last ?? pattern
    }
}
