import Foundation

/// Text on its way to an agent (AG1). Node, subscription and group names come from outside Rabbo, and an agent reads the output as
/// part of its own context.
enum AgentText {
    /// Without control characters, bidirectional overrides and invisible characters that can hide text from a person but not from a
    /// model, and with every `scheme://…` cut out (a pasted share link or subscription address, whoever wrote it). Emoji joiners stay.
    static func clean(_ text: String) -> String {
        // A line break or a tab stood between two words; taking it out would join them.
        let spaced = text.split { $0.isNewline || $0 == "\t" }.joined(separator: " ")
        let visible = String(String.UnicodeScalarView(spaced.unicodeScalars.filter { !isHidden($0) }))
        return EventLogCodec.stripped(visible)
    }

    static func clean(_ text: String?) -> String? { text.map(clean(_:)) }

    private static func isHidden(_ scalar: Unicode.Scalar) -> Bool {
        // The joiner and the text / emoji variation selectors make emoji. Every other character that draws nothing (bidi marks and
        // overrides, zero width spaces, tag letters, the other 254 variation selectors, Hangul fillers) can only carry hidden text.
        if scalar.value == 0x200D || scalar.value == 0xFE0E || scalar.value == 0xFE0F { return false }
        if scalar.properties.isDefaultIgnorableCodePoint { return true }
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: return true
        default: return false
        }
    }
}

/// How the agent's answers name nodes and groups, and how a name it gives back is found (AG1). Each name is written one way in every
/// answer, and that way always finds the same thing: the plain name, with its subscription only where two would read alike.
struct AgentNames: Sendable {
    /// Core name -> the name in the answers.
    private let labels: [String: String]
    private let groups: Set<String>

    init(nodes: [String], groups: [String]) {
        self.groups = Set(groups)
        let all = Set(nodes).union(groups).sorted()
        func repeated(_ names: [String: String]) -> Set<String> {
            Set(Dictionary(grouping: names.values, by: { $0 }).filter { $0.value.count > 1 }.keys)
        }
        var names = Dictionary(uniqueKeysWithValues: all.map { ($0, AgentText.clean(Self.plain($0))) })
        // First the subscription, then (two subscriptions with one name) the core's own name tells them apart.
        for better in [SubscriptionNodeNames.qualifiedName, { $0 }] as [(String) -> String] {
            let unclear = repeated(names)
            for (name, label) in names where unclear.contains(label) { names[name] = AgentText.clean(better(name)) }
        }
        labels = names
    }

    /// DIRECT and REJECT stay as the rules write them: they are values here, not labels.
    private static func plain(_ name: String) -> String { isBuiltin(name) ? name : SubscriptionNodeNames.displayName(name) }

    static func isBuiltin(_ name: String) -> Bool { ProxyTypeLabel.builtinName(name) != nil }

    func label(_ name: String) -> String { labels[name] ?? AgentText.clean(Self.plain(name)) }

    enum Match: Equatable {
        case node(String)
        case group(String)
    }

    /// What a rule's target is: rules write the core's own names.
    func match(coreName name: String) -> Match? {
        guard labels[name] != nil else { return nil }
        return groups.contains(name) ? .group(name) : .node(name)
    }

    /// The node or group `query` names. Exact spellings win over the plain name, which wins over a difference in case.
    func find(_ query: String) throws(AgentFailure) -> Match {
        let tests: [(String, String) -> Bool] = [
            { _, label in label == query },
            { name, _ in name == query },
            { name, _ in AgentText.clean(Self.plain(name)) == query },
            { name, label in label.caseInsensitiveCompare(query) == .orderedSame || Self.plain(name).caseInsensitiveCompare(query) == .orderedSame },
        ]
        for test in tests {
            let found = labels.filter { test($0.key, $0.value) }
            if found.count == 1, let name = found.first?.key { return groups.contains(name) ? .group(name) : .node(name) }
            if found.count > 1 {
                throw AgentFailure(code: .ambiguous, message: "有 \(found.count) 个同名的节点或组", hint: "用 candidates 里的完整名称再试",
                                   candidates: found.values.sorted())
            }
        }
        throw AgentFailure(code: .notFound, message: "没有这个节点或组", hint: "运行 rabbo nodes 或 rabbo groups 查看名称")
    }
}

/// The apps `--app` can name (AG1): those with a policy and those seen lately.
struct AgentApps {
    private struct Candidate {
        var name: String
        var id: String
        /// nil for a policy on a path pattern (AP3): it has no executable of its own to ask about.
        var identity: AppIdentity?
        var policyID: String?

        /// Apps of one policy take the same route, so one may stand for the other.
        var route: String { policyID ?? id }
    }

    /// `app` is nil for a path-pattern policy none of whose programs was seen.
    struct Match: Equatable {
        var name: String
        var identity: AppIdentity?
        var policyID: String?
    }

    private let policies: [AppPolicy]
    private let candidates: [Candidate]

    init(policies: [AppPolicy], recent: [AppIdentity]) {
        self.policies = policies
        candidates = policies.map { policy in
            let identity = AppIdentity(policy: policy)
            return Candidate(name: policy.displayName, id: Self.id(of: policy), identity: policy.pathPattern == nil ? identity : nil, policyID: policy.id)
        } + recent.compactMap { identity in
            if case .unknown = identity.kind { return nil }
            return Candidate(name: identity.name, id: identity.bundleIdentifier ?? identity.executablePath ?? identity.key, identity: identity,
                             policyID: AppList.decidingPolicy(for: identity, in: policies)?.id)
        }
    }

    /// What `apps` lists as `id`: the bundle identifier, the executable's path, or the pattern.
    static func id(of policy: AppPolicy) -> String {
        switch policy.match {
        case let .bundle(identifier, _): identifier
        case let .executable(path), let .signed(_, _, path): path
        case let .pathPattern(pattern): pattern
        }
    }

    /// A path or a bundle identifier wins over a name.
    func find(_ query: String) throws(AgentFailure) -> Match {
        let bundlePath = query.hasSuffix("/") ? String(query.dropLast()) : query
        let exact = candidates.filter { candidate in
            if candidate.id.caseInsensitiveCompare(query) == .orderedSame || candidate.identity?.executablePath == query { return true }
            if case let .bundle(path)? = candidate.identity?.kind { return path == bundlePath }
            return false
        }
        let found = exact.isEmpty ? candidates.filter { AgentText.clean($0.name).caseInsensitiveCompare(query) == .orderedSame } : exact
        guard let first = found.first else {
            throw AgentFailure(code: .notFound, message: "没有这个应用", hint: "只认设过策略的和最近连过网的应用；可以改用 Bundle ID 或可执行文件的完整路径")
        }
        guard Set(found.map(\.route)).count == 1 else {
            throw AgentFailure(code: .ambiguous, message: "有多个应用叫这个名字", hint: "用 candidates 里的 Bundle ID 或路径再试",
                               candidates: Set(found.map { AgentText.clean($0.id) }).sorted())
        }
        // The policy stands first; a pattern has no program of its own, so one it covers that was seen answers for it.
        let app = found.first { $0.identity != nil } ?? candidates.first { $0.identity != nil && $0.policyID != nil && $0.policyID == first.policyID }
        return Match(name: AgentText.clean(first.name), identity: app?.identity, policyID: first.policyID)
    }

    /// Whether a live connection belongs to `match`. `process` is the core's word for a connection the flow log no longer holds.
    func owns(_ match: Match, identity: AppIdentity?, process: String?) -> Bool {
        if let identity {
            if let policy = match.policyID { return AppList.decidingPolicy(for: identity, in: policies)?.id == policy }
            return identity.key == match.identity?.key
        }
        guard let process, let path = match.identity?.executablePath else { return false }
        return (path as NSString).lastPathComponent == process
    }
}
