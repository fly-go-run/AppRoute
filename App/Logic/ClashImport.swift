import Foundation

/// The core's reading of a Clash file. It holds secrets (node
/// passwords in `localYAML`, provider and rule-set URLs with tokens): it lives only as long as the preview and goes into the
/// configuration's secret stores, never into the profile, a log or a message shown to the owner.
struct ClashAnalysis: Decodable, Equatable, Sendable {
    struct Node: Decodable, Equatable, Sendable {
        var name: String
        var type: String
        var server: String?
    }

    struct Provider: Decodable, Equatable, Sendable {
        var id: String
        var name: String
        var url: String
        var interval: Int
    }

    /// Something the import left out or changed; `reason` is a fixed code, `detail` a short specific (never a URL).
    struct Issue: Decodable, Equatable, Sendable {
        var kind: String
        var item: String?
        var reason: String
        var detail: String?
        var count: Int?
    }

    var localYAML: String
    var nodes: [Node]
    var providers: [Provider]
    var groups: [RoutingProfile.Group]
    var ruleSets: [RoutingProfile.RuleSet]
    /// `secret:<id>` references of the rule sets, by id.
    var secrets: [String: String]
    var rules: [String]
    var hasMatch: Bool
    var renamed: [String: String]
    var unsupported: [Issue]
    var ignored: [String]
    var probeOptions: Bool

    private enum Keys: String, CodingKey {
        case localYAML, nodes, providers, groups, ruleSets, secrets, rules, hasMatch, renamed, unsupported, ignored, probeOptions
    }

    /// The core writes Go's zero values (`null` lists, empty strings, 0): they decode to nothing, so a group carries no
    /// empty `filter` and no zero `interval` into the stored profile.
    private struct GroupJSON: Decodable {
        var name: String
        var type: RoutingProfile.Group.Kind
        var members: [String]?
        var initial: String?
        var filter: String?
        var interval: Int?
        var tolerance: Int?
        var sources: [String]?
        var excludeFilter: String?
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        localYAML = try c.decodeIfPresent(String.self, forKey: .localYAML) ?? ""
        nodes = try c.decodeIfPresent([Node].self, forKey: .nodes) ?? []
        providers = try c.decodeIfPresent([Provider].self, forKey: .providers) ?? []
        groups = (try c.decodeIfPresent([GroupJSON].self, forKey: .groups) ?? []).map {
            RoutingProfile.Group(name: $0.name, type: $0.type, members: $0.members ?? [], initial: $0.initial.nonEmpty,
                                 filter: $0.filter.nonEmpty, interval: $0.interval.positive, tolerance: $0.tolerance.positive,
                                 sources: $0.sources ?? [], excludeFilter: $0.excludeFilter.nonEmpty)
        }
        ruleSets = try c.decodeIfPresent([RoutingProfile.RuleSet].self, forKey: .ruleSets) ?? []
        secrets = try c.decodeIfPresent([String: String].self, forKey: .secrets) ?? [:]
        rules = try c.decodeIfPresent([String].self, forKey: .rules) ?? []
        hasMatch = try c.decodeIfPresent(Bool.self, forKey: .hasMatch) ?? false
        renamed = try c.decodeIfPresent([String: String].self, forKey: .renamed) ?? [:]
        unsupported = try c.decodeIfPresent([Issue].self, forKey: .unsupported) ?? []
        ignored = try c.decodeIfPresent([String].self, forKey: .ignored) ?? []
        probeOptions = try c.decodeIfPresent(Bool.self, forKey: .probeOptions) ?? false
    }

    init(localYAML: String = "", nodes: [Node] = [], providers: [Provider] = [], groups: [RoutingProfile.Group] = [],
         ruleSets: [RoutingProfile.RuleSet] = [], secrets: [String: String] = [:], rules: [String] = [], hasMatch: Bool = false,
         renamed: [String: String] = [:], unsupported: [Issue] = [], ignored: [String] = [], probeOptions: Bool = false) {
        self.localYAML = localYAML
        self.nodes = nodes
        self.providers = providers
        self.groups = groups
        self.ruleSets = ruleSets
        self.secrets = secrets
        self.rules = rules
        self.hasMatch = hasMatch
        self.renamed = renamed
        self.unsupported = unsupported
        self.ignored = ignored
        self.probeOptions = probeOptions
    }

    static func decode(_ json: String) -> ClashAnalysis? {
        try? JSONDecoder().decode(ClashAnalysis.self, from: Data(json.utf8))
    }
}

private extension Optional where Wrapped == String {
    var nonEmpty: String? { self.flatMap { $0.isEmpty ? nil : $0 } }
}

private extension Optional where Wrapped == Int {
    var positive: Int? { self.flatMap { $0 > 0 ? $0 : nil } }
}

/// What the owner is shown before anything changes: the counts (each expandable to what it is) and only the exceptions,
/// one short line each. Nothing in it is a sentence that explains the layout.
struct ClashImportPreview: Equatable, Sendable {
    struct GroupDetail: Equatable, Sendable, Identifiable {
        var name: String
        var type: RoutingProfile.Group.Kind
        var members: [String]
        var sources: [String]
        var filter: String?
        var excludeFilter: String?
        var id: String { name }

        var typeLabel: String {
            switch type {
            case .select: return String(localized: "手动选择")
            case .urlTest: return String(localized: "自动选择")
            case .fallback: return String(localized: "故障转移")
            }
        }
    }

    struct Count: Equatable, Sendable, Identifiable {
        enum Kind: String, Sendable { case nodes, subscriptions, groups, ruleSets, rules }

        var kind: Kind
        var value: Int
        /// What the count is made of, for the expansion: names, or `match → target` for rules.
        var items: [String]

        var id: Kind { kind }

        var title: String {
            switch kind {
            case .nodes: return String(localized: "节点")
            case .subscriptions: return String(localized: "订阅")
            case .groups: return String(localized: "策略组")
            case .ruleSets: return String(localized: "规则集")
            case .rules: return String(localized: "规则")
            }
        }
    }

    /// One exception as a form row: the thing, and trailing, what happens to it or why.
    struct Line: Equatable, Sendable {
        var subject: String
        var note: String?
        /// The Clash term behind a plain-worded note (`relay`, `dialer-proxy`), for the tooltip.
        var help: String?

        init(_ subject: String, _ note: String? = nil, help: String? = nil) {
            self.subject = subject
            self.note = note
            self.help = help
        }
    }

    var fileName: String
    var counts: [Count] = []
    /// Only names and matching semantics; provider URLs and local node credentials never enter the preview.
    var groups: [GroupDetail] = []
    /// Why the import cannot be applied as it is, and what to do.
    var blockers: [String] = []
    /// The apps that the core will 拦截 after this import (the group they use goes).
    var blockedApps: [AppPolicy] = []
    /// Groups imported empty because the file's definition cannot be mapped; they act as 拦截, and what points at them is blocked.
    var blockingGroups: [Line] = []
    /// What the file replaces.
    var replaced: [Line] = []
    /// The groups an earlier import of the file made that this one drops.
    var removedGroups: [String] = []
    /// What the file cannot bring.
    var notImported: [Line] = []

    var canImport: Bool { blockers.isEmpty }

    /// Why a blocked app is listed: the group it used is deleted. The section title says it will be 拦截.
    static func blockedReason(of policy: AppPolicy) -> String? {
        if case let .proxy(target) = policy.action { return String(localized: "\(target) 已删除") }
        return nil
    }
}

/// A read file turned into the configuration it would give, with the preview of what changes. Nothing is saved until the owner
/// confirms; `candidate` goes through `ProxyController.save`, i.e. one validated apply in the core.
struct ClashImportDraft: Equatable, Sendable, Identifiable {
    var id: String { sourceID }
    var sourceID: String
    var fileName: String
    var preview: ClashImportPreview
    var candidate: ProxyConfiguration
    /// The configuration the draft was made from (to undo an import the core refused).
    var base: ProxyConfiguration
    /// The candidate brings rule sets the core has to download first: the apply waits longer.
    var downloadsSets: Bool
}

enum ClashImport {
    /// A file as large as the core takes.
    static let maxBytes = ClashImportFailure.maxBytes

    /// The id a file keeps across imports: the source recorded under its name, so `<node> · <id>` stays the same name and app
    /// policies, rules and chains keep pointing at it.
    static func existingID(forFile name: String, in configuration: ProxyConfiguration) -> String? {
        configuration.profile?.localSources.first { $0.name == name }?.id
    }

    /// The draft for `analysis` against the stored configuration. A source with the same file name is the previous import of
    /// this file: it is replaced as a whole (its nodes, groups, rule sets, subscriptions and rules area), never merged. `sourceID`
    /// is that source's id when there is one (`existingID`), so nothing that names its nodes changes.
    static func draft(analysis: ClashAnalysis, fileName: String, sourceID: String, configuration: ProxyConfiguration) -> ClashImportDraft {
        var preview = ClashImportPreview(fileName: fileName)
        var config = configuration
        var profile = config.profile ?? RoutingProfile()

        // The previous import of this file goes first.
        let previous = profile.localSources.first { $0.name == fileName }
        var previousGroups: Set<String> = []
        if let previous {
            previousGroups = Set(previous.groups)
            config = ClashImportEdit.removingArtifacts(of: previous, from: config)
            profile = config.profile ?? RoutingProfile()
            preview.replaced.append(.init(fileName, String(localized: "上次导入")))
        }

        // Groups. A name the profile already has (the default's, or another import's) is redefined in place; the import then
        // owns it (the other import's record drops it).
        var redefinedGroups: [String] = []
        var groupNames: [String] = []
        for group in analysis.groups {
            groupNames.append(group.name)
            if let index = profile.groups.firstIndex(where: { $0.name == group.name }) {
                profile.groups[index] = group
                redefinedGroups.append(group.name)
            } else {
                profile.groups.append(group)
            }
        }
        let removedGroups = previousGroups.subtracting(groupNames)

        // Rule sets: an identical existing definition stays and is not the import's; a different one is replaced and becomes
        // the import's; a new one is added.
        let existingSets = Dictionary(profile.ruleSets.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        var replacedSets: [String] = []
        var ownedSets: [String] = []
        for set in analysis.ruleSets {
            if let id = secretID(of: set.url), let url = analysis.secrets[id] { config.secretURLs[id] = url }
            if let index = profile.ruleSets.firstIndex(where: { $0.name == set.name }) {
                if profile.ruleSets[index] != set {
                    replacedSets.append(set.name)
                    profile.ruleSets[index] = set
                    ownedSets.append(set.name)
                }
            } else {
                profile.ruleSets.append(set)
                ownedSets.append(set.name)
            }
        }
        let downloadsSets = analysis.ruleSets.contains { existingSets[$0.name] != $0 }

        // Ownership moves: what this import redefined is no longer another import's to delete.
        for index in profile.localSources.indices {
            profile.localSources[index].groups.removeAll { groupNames.contains($0) }
            profile.localSources[index].ruleSets.removeAll { ownedSets.contains($0) }
        }

        // Subscriptions (proxy-providers): the URL goes to the Keychain-backed secrets only.
        for provider in analysis.providers {
            profile.subscriptions.append(.init(id: provider.id, name: provider.name, interval: provider.interval))
            config.secretURLs[provider.id] = provider.url
        }

        // The rules area replaces the built-in default (its own MATCH ends the rules).
        var rulesAreaReplaced = false
        var document = RulesDocument(parsing: config.rules)
        let hadDefault = document.hasDefault
        var importedLines = analysis.rules
        if !analysis.rules.isEmpty {
            if !analysis.hasMatch { importedLines.append("MATCH,\(CoreDefaults.selectGroup)") }
            document.setImported(rules: importedLines)
            config.rules = document.text
            rulesAreaReplaced = true
            for index in profile.localSources.indices { profile.localSources[index].rules = false }
        }

        profile.localSources.append(.init(id: sourceID, name: fileName, groups: groupNames, ruleSets: ownedSets,
                                          subscriptions: analysis.providers.map(\.id), rules: rulesAreaReplaced))
        config.profile = profile
        config.localSources[sourceID] = analysis.localYAML

        // Counts, with what they are made of.
        func count(_ kind: ClashImportPreview.Count.Kind, _ items: [String]) {
            if !items.isEmpty { preview.counts.append(.init(kind: kind, value: items.count, items: items)) }
        }
        count(.nodes, analysis.nodes.map { "\($0.name)  \(SubscriptionNodeNames.protocolLabel($0.type))" })
        count(.subscriptions, analysis.providers.map(\.name))
        count(.groups, groupNames)
        let sourceNames = Dictionary(
            (configuration.profile?.subscriptions ?? []).map { ($0.id, $0.name) }
                + (configuration.profile?.localSources ?? []).map { ($0.id, $0.name) }
                + analysis.providers.map { ($0.id, $0.name) } + [(sourceID, fileName)],
            uniquingKeysWith: { _, newest in newest }
        )
        func memberName(_ name: String) -> String {
            for (id, source) in sourceNames {
                let suffix = SubscriptionNodeNames.separator + id
                if name.hasSuffix(suffix) { return String(name.dropLast(suffix.count)) + "（\(source)）" }
            }
            return shownTarget(name, localID: sourceID)
        }
        preview.groups = analysis.groups.map { group in
            .init(name: group.name, type: group.type, members: group.members.map(memberName),
                  sources: group.sources.map { sourceNames[$0] ?? String(localized: "未知来源") },
                  filter: group.filter, excludeFilter: group.excludeFilter)
        }
        count(.ruleSets, analysis.ruleSets.map(\.name))
        count(.rules, importedLines.map { ruleSummary($0, localID: sourceID) })

        if rulesAreaReplaced, hadDefault { preview.replaced.append(.init(String(localized: "内置默认规则"))) }
        for name in redefinedGroups.prefix(Self.shownLimit) { preview.replaced.append(.init(name, String(localized: "策略组|one", defaultValue: "策略组"))) }
        if redefinedGroups.count > Self.shownLimit { preview.replaced.append(.init(String(localized: "另有 \(redefinedGroups.count - Self.shownLimit) 个策略组"))) }
        for name in replacedSets.prefix(Self.shownLimit) { preview.replaced.append(.init(name, String(localized: "规则集|one", defaultValue: "规则集"))) }
        for (from, to) in analysis.renamed.sorted(by: { $0.key < $1.key }) { preview.replaced.append(.init(from, "→ \(to)")) }
        if !analysis.hasMatch, !analysis.rules.isEmpty { preview.replaced.append(.init(String(localized: "其余流量"), String(localized: "走 \(ProxyTypeLabel.displayName(CoreDefaults.selectGroup))"))) }

        // Existing things that point at a group that changes or goes.
        let changing = Set(redefinedGroups).union(removedGroups)
        if !changing.isEmpty {
            let found = NodeReferences.find(changing, policies: config.policies, rulesText: config.rules, profile: config.profile)
            let blocked = found.apps.filter { policy in
                if case let .proxy(target) = policy.action { return removedGroups.contains(target) }
                return false
            }
            let redefinedApps = found.apps.filter { !blocked.contains($0) }
            preview.blockedApps = blocked
            for policy in redefinedApps.prefix(Self.shownLimit) { preview.replaced.append(.init(policy.displayName, String(localized: "用的策略组有新定义"))) }
            let stuckRules = found.rules.filter { removedGroups.contains($0.node) }
            if !stuckRules.isEmpty { preview.blockers.append(String(localized: "改掉规则 \(names(stuckRules.map(Self.ruleName))) 的目标后再导入")) }
            let stuckChains = found.chains.filter { $0.role == .entry && removedGroups.contains($0.node) }
            if !stuckChains.isEmpty { preview.blockers.append(String(localized: "取消 \(names(stuckChains.map(\.chain.node))) 的链路后再导入")) }
            preview.removedGroups = Array(removedGroups.sorted().prefix(Self.shownLimit))
            if removedGroups.count > Self.shownLimit { preview.removedGroups.append(String(localized: "另有 \(removedGroups.count - Self.shownLimit) 个")) }
        }
        if !config.hasNodeSource { preview.blockers.append(String(localized: "加一个节点或订阅后再导入")) }

        let text = ClashImportText(analysis: analysis)
        preview.blockingGroups = text.blockingGroupLines
        preview.notImported = text.unsupportedLines
        if let line = text.notImportedLine { preview.notImported.append(.init(line, String(localized: "不适用"))) }
        if analysis.probeOptions { preview.notImported.append(.init(String(localized: "测速地址和超时"), String(localized: "用默认值"))) }

        return ClashImportDraft(sourceID: sourceID, fileName: fileName, preview: preview, candidate: config, base: configuration,
                                downloadsSets: downloadsSets)
    }

    private static func ruleName(_ use: NodeReferences.RuleUse) -> String {
        switch use.place {
        case .custom(let text): return text
        case .ruleSet(let name): return DefaultProfile.ruleSetTitles[name] ?? name
        case .final: return String(localized: "其他流量")
        case .imported: return String(localized: "导入的规则")
        }
    }

    /// The profile groups that draw members from the subscription or source `id` (an imported file's groups).
    static func groups(using id: String, in profile: RoutingProfile?) -> [String] {
        (profile?.groups ?? []).filter { $0.sources.contains(id) }.map(\.name)
    }

    /// Names listed one per line before the rest folds into "另有 N 个".
    static let shownLimit = 4

    static func secretID(of url: String) -> String? { ClashImportEdit.secretID(of: url) }

    static func names(_ names: [String]) -> String { ClashImportEdit.names(names) }

    /// One imported rule as the expansion shows it: `reject-ads → 拦截`, `corp.example.com → 办公`.
    static func ruleSummary(_ line: String, localID: String) -> String {
        let fields = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        let type = fields.first?.uppercased() ?? ""
        let target = ImportedRules.target(of: line).map { shownTarget($0, localID: localID) } ?? ""
        if type == "MATCH" { return String(localized: "其他 → \(target)") }
        let payload = fields.count > 1 ? fields[1] : ""
        switch type {
        case "AND", "OR", "NOT": return "\(type) → \(target)"
        default: return "\(payload) → \(target)"
        }
    }

    private static func shownTarget(_ target: String, localID: String) -> String {
        switch target {
        case RoutingRules.direct: return String(localized: "直连")
        case RoutingRules.reject, "REJECT-DROP": return String(localized: "拦截")
        default: return target.hasSuffix(" · " + localID) ? String(target.dropLast(3 + localID.count)) : ProxyTypeLabel.displayName(target)
        }
    }
}

/// The chinese lines of the analysis' issues: short, one fact each, no tails that only say "not imported" (the heading does).
struct ClashImportText {
    let analysis: ClashAnalysis

    private static let sectionNames: [String: String] = [
        "dns": "DNS", "tun": "TUN", "sniffer": String(localized: "嗅探"), "listeners": String(localized: "监听端口"), "hosts": "hosts", "script": String(localized: "脚本"),
        "sub-rules": "sub-rules", "tunnel": "tunnel", "ntp": "NTP",
    ]

    /// `DNS、TUN、监听端口`, or nil when the file has none of them.
    var notImportedLine: String? {
        guard !analysis.ignored.isEmpty else { return nil }
        return analysis.ignored.map { Self.sectionNames[$0] ?? $0 }.listed
    }

    /// Groups the core imports empty (so they act as 拦截); the group is imported, hence not among the unsupported lines.
    private static let blockingReasons: Set<String> = ["type", "option", "bad-filter", "no-members", "cycle"]

    private static func isBlockingGroup(_ issue: ClashAnalysis.Issue) -> Bool {
        issue.kind == "group" && blockingReasons.contains(issue.reason)
    }

    /// One line per group, the reason only: the section title says what happens.
    var blockingGroupLines: [ClashImportPreview.Line] {
        analysis.unsupported.filter(Self.isBlockingGroup).compactMap(line)
    }

    /// One line per thing; the rules, which can be many, are folded after a few.
    var unsupportedLines: [ClashImportPreview.Line] {
        var lines: [ClashImportPreview.Line] = []
        var rules: [ClashImportPreview.Line] = []
        for issue in analysis.unsupported where !Self.isBlockingGroup(issue) {
            if issue.kind == "rule" {
                if let text = rule(issue) { rules.append(text) }
            } else if let text = line(issue) {
                lines.append(text)
            }
        }
        lines += rules.prefix(5)
        if rules.count > 5 { lines.append(.init(String(localized: "另有 \(rules.count - 5) 条规则"))) }
        return lines
    }

    private typealias Line = ClashImportPreview.Line

    private func line(_ issue: ClashAnalysis.Issue) -> Line? {
        let item = issue.item ?? "", detail = issue.detail ?? ""
        let count = issue.count ?? 0
        switch (issue.kind, issue.reason) {
        case ("node", "dialer-proxy"): return Line(String(localized: "\(count) 个节点"), String(localized: "不支持前置代理"), help: "dialer-proxy")
        case ("node", "unusable"): return Line(String(localized: "\(count) 个节点"), String(localized: "类型或参数不支持"))
        case ("node", "duplicate"): return Line(String(localized: "\(count) 个节点"), String(localized: "重名，只留第一个"))
        case ("node", "none-usable"): return Line("proxies", String(localized: "没有可用的节点"))
        case ("provider", "type"): return Line(item, String(localized: "不支持类型 \(detail)"))
        case ("provider", "option") where detail == "filter" || detail == "exclude-filter":
            return Line(item, detail == "filter" ? String(localized: "不支持名称过滤") : String(localized: "不支持名称排除"), help: String(localized: "不支持 \(detail)"))
        case ("provider", "option"): return Line(item, String(localized: "不支持 \(detail)"))
        case ("provider", "url"): return Line(item, String(localized: "订阅地址无效"))
        case ("provider", _): return Line(item, String(localized: "订阅无法读取"))
        // The Clash terms for what the app has a word for stay in the tooltip; other option names stay bare.
        case ("group", "type") where detail == "relay": return Line(item, String(localized: "不支持链式"), help: String(localized: "不支持 relay"))
        case ("group", "option") where detail == "dialer-proxy": return Line(item, String(localized: "不支持前置代理"), help: String(localized: "不支持 dialer-proxy"))
        case ("group", "type"), ("group", "option"): return Line(item, String(localized: "不支持 \(detail)"))
        case ("group", "member"): return Line(item, String(localized: "去掉不存在的成员 \(detail)"))
        case ("group", "provider"): return Line(item, String(localized: "去掉不存在的订阅 \(detail)"))
        case ("group", "bad-filter"): return Line(item, detail == "filter" ? String(localized: "名称过滤无效") : String(localized: "名称排除无效"), help: String(localized: "\(detail) 无效"))
        case ("group", "no-members"): return Line(item, String(localized: "没有成员"))
        case ("group", "cycle"): return Line(item, String(localized: "互相包含"))
        case ("group", "name"): return Line(item, String(localized: "名称含逗号或换行"))
        case ("group", "duplicate"): return Line(item, String(localized: "重名，只留第一个"))
        case ("group", _): return Line(String(localized: "策略组|one", defaultValue: "策略组"), String(localized: "无法读取"))
        case ("ruleSet", "type"): return Line(item, String(localized: "不支持类型 \(detail)"))
        case ("ruleSet", "option"): return Line(item, String(localized: "不支持 \(detail)"))
        case ("ruleSet", "behavior"): return Line(item, String(localized: "behavior 无效"))
        case ("ruleSet", "format"): return Line(item, String(localized: "不支持格式 \(detail)"))
        case ("ruleSet", "url"): return Line(item, String(localized: "规则集地址无效"))
        case ("ruleSet", "name"): return Line(item, String(localized: "名称含空格或逗号"))
        case ("ruleSet", _): return Line(item, String(localized: "规则集无法读取"))
        default: return nil
        }
    }

    private func rule(_ issue: ClashAnalysis.Issue) -> Line? {
        let number = issue.item ?? "", detail = issue.detail ?? ""
        switch issue.reason {
        case "too-many": return Line(String(localized: "\(issue.count ?? 0) 条规则", locale: AppLanguage.numbers), String(localized: "超过 30000 条"))
        case "type", "geo": return Line(String(localized: "第 \(number) 条"), String(localized: "不支持 \(detail)"))
        case "target": return Line(String(localized: "第 \(number) 条"), String(localized: "目标「\(detail)」不存在"))
        case "rule-set": return Line(String(localized: "第 \(number) 条"), String(localized: "规则集「\(detail)」不可用"))
        default: return Line(String(localized: "第 \(number) 条"), String(localized: "无效"))
        }
    }
}

extension ClashImportEdit {
    /// Undoes an import the core refused: the profile, rules and secrets go back to what they were; app policies and anything
    /// else changed meanwhile stay.
    static func rollingBack(_ draft: ClashImportDraft, from configuration: ProxyConfiguration) -> ProxyConfiguration {
        var result = configuration
        result.profile = draft.base.profile
        result.rules = draft.base.rules
        result.secretURLs = draft.base.secretURLs
        result.localSources = draft.base.localSources
        return result
    }
}

/// Whether an import turned Rabbo on and so may turn it off again. The owner touching the switch (start, pause or resume,
/// stop, restart) while the preview is open takes the claim away: what they chose stays, whatever the import does next.
struct ImportStartClaim: Equatable, Sendable {
    private(set) var started = false

    mutating func claim() { started = true }

    mutating func userTouched() { started = false }

    /// Ends the claim; true when Rabbo is to be stopped because the import started it.
    mutating func release() -> Bool {
        defer { started = false }
        return started
    }
}
