import Foundation

/// The stored parts a node or subscription edit changes: `ProxyConfiguration` on the Mac, the iPhone app's saved state on iOS
/// (which has no app policies). `NodeEdit` and `SubscriptionEdit` work on either, so both apps rename, edit and delete one way.
protocol NodeDocument {
    var shareLinks: String { get set }
    var rules: String { get set }
    var policies: [AppPolicy] { get set }
    var profile: RoutingProfile? { get set }
    /// Subscription URLs by subscription id: secrets, never in the profile.
    var secretURLs: [String: String] { get set }
}

extension NodeDocument {
    var hasShareLinks: Bool { ShareLinks.summary(of: shareLinks).links > 0 }

    /// Whether any node source exists: a share link, a subscription or an imported file.
    var hasNodeSource: Bool {
        hasShareLinks || !(profile?.subscriptions.isEmpty ?? true) || !(profile?.localSources.isEmpty ?? true)
    }

    /// The share links read as nodes; names the profile's groups and chains hold are not available to a node.
    var nodeList: NodeList { NodeList(text: shareLinks, taken: NodeNaming.taken(profile: profile)) }

    /// Everything in this document that names one of `names`.
    func references(to names: Set<String>) -> NodeReferences {
        NodeReferences.find(names, policies: policies, rulesText: rules, profile: profile)
    }
}

/// What names a node: app policies set to it, rule lines (and the default part's rule sets and final rule) that target it, and
/// chains that use it as landing node or entry. Rename rewrites all of them in one result; delete lists them and rewrites
/// nothing (a policy that points at a missing node is blocked by the core, never sent direct).
struct NodeReferences: Equatable, Sendable {
    struct RuleUse: Equatable, Sendable {
        enum Place: Equatable, Sendable {
            /// One of the owner's own lines; `text` is its match (`*.corp.example.com`).
            case custom(text: String)
            /// A `RULE-SET` line of the built-in default; `name` is the set's name.
            case ruleSet(name: String)
            /// The default's final rule (其他流量).
            case final
            /// A line of the rules imported from a Clash file (IMP1); the match is not shown row by row.
            case imported
        }

        var place: Place
        var node: String
    }

    struct ChainUse: Equatable, Sendable {
        enum Role: Equatable, Sendable {
            /// The node is the one that connects through an entry.
            case landing
            /// The node is the entry another node connects through.
            case entry
        }

        var chain: RoutingProfile.Chain
        var role: Role
        var node: String
    }

    var apps: [AppPolicy] = []
    var rules: [RuleUse] = []
    var chains: [ChainUse] = []

    var isEmpty: Bool { apps.isEmpty && rules.isEmpty && chains.isEmpty }

    /// The chains as the inspector's 使用于 writes them, `入口 → 落地` in traffic order for either role. A landing node's own chain
    /// is left out when the inspector shows its 入口 row (`hidingOwnEntry`), which says the same. Names are the ones the app shows
    /// (`labels`), not the stored `<name> · <subscription id>`.
    func chainPaths(hidingOwnEntry: Bool, labels: ChainRules.NodeLabels = ChainRules.NodeLabels()) -> [String] {
        chains.filter { !(hidingOwnEntry && $0.role == .landing) }.map { "\(labels.label($0.chain.via)) → \(labels.label($0.chain.node))" }
    }

    /// Everything that names one of `names`.
    static func find(_ names: Set<String>, policies: [AppPolicy], rulesText: String, profile: RoutingProfile?) -> NodeReferences {
        find(where: { names.contains($0) }, policies: policies, rulesText: rulesText, profile: profile)
    }

    /// Everything whose target satisfies `matches` (a set of names, or a suffix such as an import's ` · <id>`).
    static func find(where matches: (String) -> Bool, policies: [AppPolicy], rulesText: String, profile: RoutingProfile?) -> NodeReferences {
        var found = NodeReferences()
        found.apps = policies.filter { policy in
            if case let .proxy(target) = policy.action { return matches(target) }
            return false
        }
        let document = RulesDocument(parsing: rulesText)
        for row in document.customRows {
            if case let .rule(rule) = row.entry, matches(rule.target) {
                found.rules.append(RuleUse(place: .custom(text: rule.matchText), node: rule.target))
            } else if case let .raw(line) = row.entry, let rule = NodeRuleTarget(line), matches(rule.target) {
                found.rules.append(RuleUse(place: .custom(text: line.trimmingCharacters(in: .whitespacesAndNewlines)), node: rule.target))
            }
        }
        for line in document.ruleSets where matches(line.target) {
            found.rules.append(RuleUse(place: .ruleSet(name: line.name), node: line.target))
        }
        if let target = document.matchTarget, matches(target) { found.rules.append(RuleUse(place: .final, node: target)) }
        for line in document.importedRules ?? [] {
            if let target = ImportedRules.target(of: line), matches(target) { found.rules.append(RuleUse(place: .imported, node: target)) }
        }
        for chain in profile?.chains ?? [] {
            if matches(chain.node) {
                found.chains.append(ChainUse(chain: chain, role: .landing, node: chain.node))
            } else if matches(chain.via) {
                found.chains.append(ChainUse(chain: chain, role: .entry, node: chain.via))
            }
        }
        return found
    }

    /// The sentences of the delete confirmation, one per kind of reference, as short as they can be. Empty when nothing breaks:
    /// a landing node's own chain is gone with it and says nothing.
    func deletionSentences(multiple: Bool, ofGroup: Bool = false) -> [String] {
        messages(multiple: multiple, ofGroup: ofGroup).map(\.inAppLanguage)
    }

    /// The same in Chinese, as the `rabbo` command answers.
    func messages(multiple: Bool, ofGroup: Bool = false) -> [String] {
        let this = ofGroup ? "此策略组" : multiple ? "这些节点" : "此节点"
        var sentences: [String] = []
        if !apps.isEmpty {
            sentences.append("\(Self.listed(apps.map(\.displayName))) 使用\(this)，删除后会被拦截。")
        }
        if !rules.isEmpty {
            let names = rules.map { use -> String in
                switch use.place {
                case .custom(let text): return text
                case .ruleSet(let name): return ProxyDefaults.routes.first { $0.name == name }?.title ?? name
                case .final: return "其他流量"
                case .imported: return "导入的规则"
                }
            }
            sentences.append("规则 \(Self.listed(names)) 指向\(this)，删除后配置无法生效。")
        }
        let entries = chains.filter { $0.role == .entry }.map(\.chain.node)
        if !entries.isEmpty {
            sentences.append("\(Self.listed(entries)) 以\(this)为入口，删除后链式代理失效。")
        }
        return sentences
    }

    /// `A、B、C、D 等 6 项`: a long list stays a sentence.
    private static func listed(_ names: [String]) -> String {
        let shown = names.prefix(4).joined(separator: "、")
        return names.count > 4 ? "\(shown) 等 \(names.count) 项" : shown
    }
}

/// Edits to the stored configuration that a node operation implies, as plain functions on a `NodeDocument` so the cascade
/// can be tested without the controller. Each returns the configuration to save in one go.
enum NodeEdit {
    /// `old` renamed to `new` in the share links, and in every app policy, custom rule, rule-set line, final rule, chain and
    /// group member that named it. Fails (nothing changed) when the name is not allowed.
    static func renaming<D: NodeDocument>(_ old: String, to new: String, in configuration: D) -> Result<D, NodeNaming.Problem> {
        let list = configuration.nodeList
        let references = configuration.references(to: [old])
        let name = new.trimmingCharacters(in: .whitespacesAndNewlines)
        switch list.rename(old, to: name, needsRuleSafeName: !references.isEmpty) {
        case .failure(let problem): return .failure(problem)
        case .success(let links):
            guard name != old else { return .success(configuration) }
            var result = configuration
            result.shareLinks = links
            result.policies = configuration.policies.map { policy in
                guard case let .proxy(target) = policy.action, target == old else { return policy }
                var renamed = policy
                renamed.action = .proxy(target: name)
                return renamed
            }
            result.rules = renamingRuleTargets(old, to: name, in: configuration.rules)
            // Chains (landing node and entry) and the groups that list the node or start on it: the one profile renaming the
            // followed subscription renames use too (R1).
            result.profile = configuration.profile?.renaming([old: name]).profile
            // Whatever could not be rewritten (a rule line the document cannot take the new name on) would silently keep pointing at
            // the old name: refuse before anything changes.
            guard NodeReferences.find([old], policies: result.policies, rulesText: result.rules, profile: result.profile).isEmpty else {
                return .failure(.referencesBlocked)
            }
            return .success(result)
        }
    }

    /// 重命名…'s footnote, shown when the profile has groups that take nodes by name (a region group's filter).
    static let renameFootnote = String(localized: "地区分组按名称匹配，改名可能换组。")

    static func hasNameMatchedGroups(_ profile: RoutingProfile?) -> Bool {
        profile?.groups.contains { $0.filter != nil && $0.filter != RoutingProfile.allNodesFilter } == true
    }

    /// Why 编辑… cannot be saved.
    struct EditRefusal: Error, Equatable {
        let text: String
    }

    /// The node `old` with the link the form wrote (`link`) in its place in the list, and renamed to `name` with every reference
    /// rewritten as 重命名… does: one configuration to save, one apply. Fails (nothing changed) when another node already has the
    /// link, when the link is not a node, or when the name is not allowed. `entry` is the form's 入口 (nil: the form did not offer
    /// it and the chain stays; "" is 不使用): it is applied to the node under its new name, so a rename and an entry change are
    /// one configuration whose chain carries both.
    static func editing<D: NodeDocument>(_ old: String, link: String, name: String, entry: String? = nil,
                                         in configuration: D) -> Result<D, EditRefusal> {
        let list = configuration.nodeList
        guard let row = list.previewReplacing(old, with: link) else { return .failure(EditRefusal(text: "无法解析")) }
        guard let links = list.replacingLink(of: old, with: row) else { return .failure(EditRefusal(text: row.status.text ?? "无法解析")) }
        var replaced = configuration
        replaced.shareLinks = links
        switch renaming(old, to: name, in: replaced) {
        case .success(var result):
            if let entry, var profile = result.profile {
                profile.chains = ChainRules.setting(entry.isEmpty ? nil : entry, for: name.trimmingCharacters(in: .whitespacesAndNewlines),
                                                    in: profile.chains)
                result.profile = profile
            }
            return .success(result)
        case .failure(let problem): return .failure(EditRefusal(text: problem.text))
        }
    }

    /// 添加 in the node form: the one link the form wrote, added to the share links. Fails (nothing changed) when it is no node or
    /// another node already has it. Answers the configuration and the name the node gets (the core's `HK-2` for a second `HK`).
    static func adding<D: NodeDocument>(link: String, to configuration: D) -> Result<(document: D, name: String), EditRefusal> {
        let list = configuration.nodeList
        let rows = list.previewAdding(link)
        guard let row = rows.first, row.isAddable else { return .failure(EditRefusal(text: rows.first?.status.text ?? "无法解析")) }
        var result = configuration
        result.shareLinks = list.adding(rows, chosen: [row.id])
        return .success((result, row.name ?? ""))
    }

    /// The rules text with every target `old` changed to `new`; lines that name nothing stay byte for byte.
    static func renamingRuleTargets(_ old: String, to new: String, in text: String) -> String {
        text.components(separatedBy: "\n").map { line in
            guard let rule = NodeRuleTarget(line), rule.target == old else { return line }
            return rule.replacingTarget(with: new)
        }.joined(separator: "\n")
    }

    /// Why a delete is refused: the core takes no configuration without a node (it would keep the old nodes while the stored
    /// list is empty).
    static let keepOneNode = "至少保留一个节点"

    /// The configuration without the nodes `names`, or `keepOneNode` when none would be left. Policies, rules and chains that
    /// named them are left as they are; the nodes that stay keep their names.
    /// `allowsNoNode` lets the last node go (the iPhone while Rabbo is off, or in 仅 Tailscale: no core takes the configuration).
    static func deleting<D: NodeDocument>(_ names: Set<String>, from configuration: D, allowsNoNode: Bool = false) -> Result<D, DeleteRefusal> {
        let list = configuration.nodeList
        // A subscription is a node source of its own: the share links may all go while one exists.
        let hasSubscriptions = !(configuration.profile?.subscriptions.isEmpty ?? true) || !(configuration.profile?.localSources.isEmpty ?? true)
        guard allowsNoNode || hasSubscriptions || list.nodes.contains(where: { !names.contains($0.name) }) else {
            return .failure(DeleteRefusal(text: keepOneNode))
        }
        var result = configuration
        result.shareLinks = list.deleting(names)
        return .success(result)
    }

    struct DeleteRefusal: Error, Equatable {
        let text: String
    }
}

/// Reads the outbound field even in rules the visual editor leaves as raw text:
/// logic/regex rules use the last field, MATCH the second,
/// and ordinary rules the third (before options). SUB-RULE names another rule collection, not a node.
private struct NodeRuleTarget {
    private var fields: [String]
    private let index: Int
    let target: String

    init?(_ line: String) {
        guard !line.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("#") else { return nil }
        let fields = line.components(separatedBy: ",")
        let type = fields[0].trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let index: Int
        switch type {
        case "", "SUB-RULE": return nil
        case "MATCH": index = 1
        case "AND", "OR", "NOT", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
            guard fields.count >= 3 else { return nil }
            index = fields.count - 1
        default: index = 2
        }
        guard fields.indices.contains(index) else { return nil }
        let target = fields[index].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return nil }
        self.fields = fields
        self.index = index
        self.target = target
    }

    func replacingTarget(with name: String) -> String {
        var fields = fields
        if let range = fields[index].range(of: target) { fields[index].replaceSubrange(range, with: name) }
        return fields.joined(separator: ",")
    }
}
