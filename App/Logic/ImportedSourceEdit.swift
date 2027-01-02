import Foundation

/// A stored configuration that can hold imported files (`RoutingProfile.localSources`), with each file's node YAML by source id.
protocol ImportedSourceDocument: NodeDocument {
    var localSources: [String: String] { get set }
}

/// The edits an import implies on the stored configuration, as plain functions so the cascade can be tested without the controller.
/// Shared by the Mac (`ProxyConfiguration`) and the iPhone (`IOSNodeDocument`): both delete an imported file the same way.
enum ClashImportEdit {
    enum Problem: Error, Equatable {
        case unknown
        case lastSource
        case referenced(String)

        var text: String {
            switch self {
            case .unknown: return String(localized: "找不到这个导入")
            case .lastSource: return String(localized: "至少保留一个节点或订阅")
            case let .referenced(text): return text
            }
        }
    }

    /// The configuration without what `source` created: its nodes, groups, rule sets, subscriptions (with their addresses) and,
    /// when the source owns it, the imported rules area. App policies, custom rules and chains are left as they are.
    static func removingArtifacts<D: ImportedSourceDocument>(of source: RoutingProfile.LocalSource, from configuration: D) -> D {
        var config = configuration
        guard var profile = config.profile else { return config }
        profile.groups.removeAll { source.groups.contains($0.name) }
        for set in profile.ruleSets where source.ruleSets.contains(set.name) {
            if let id = secretID(of: set.url) { config.secretURLs[id] = nil }
        }
        profile.ruleSets.removeAll { source.ruleSets.contains($0.name) }
        profile.subscriptions.removeAll { source.subscriptions.contains($0.id) }
        for id in source.subscriptions { config.secretURLs[id] = nil }
        profile.localSources.removeAll { $0.id == source.id }
        config.localSources[source.id] = nil
        if source.rules {
            var document = RulesDocument(parsing: config.rules)
            if document.importedRules != nil {
                document.removeImported()
                config.rules = document.text
            }
        }
        config.profile = profile
        return config
    }

    /// 删除 on an imported file: everything the import created goes. Refused, never rewriting anything of the owner's, when app
    /// policies, rules or chains still name its nodes, groups or rule sets (the core would block those apps or refuse the
    /// configuration), or when it is the last node source.
    static func deleting<D: ImportedSourceDocument>(_ id: String, from configuration: D) -> Result<D, Problem> {
        guard let source = configuration.profile?.localSources.first(where: { $0.id == id }) else { return .failure(.unknown) }
        let result = removingArtifacts(of: source, from: configuration)
        let uses = users(of: source, in: configuration, after: result)
        if !uses.isEmpty { return .failure(.referenced(uses.joined(separator: "\n"))) }
        if !result.hasNodeSource { return .failure(.lastSource) }
        return .success(result)
    }

    /// The sentences of what still names the import's nodes (` · <id>`), groups or rule sets: apps, rules (the owner's, the
    /// default's and another import's; the import's own area goes with it) and chains. Empty when nothing does.
    static func users<D: ImportedSourceDocument>(of source: RoutingProfile.LocalSource, in configuration: D, after result: D) -> [String] {
        let suffix = " · " + source.id
        let groups = Set(source.groups)
        let matches: (String) -> Bool = { groups.contains($0) || $0.hasSuffix(suffix) }
        let found = NodeReferences.find(where: matches, policies: configuration.policies, rulesText: result.rules, profile: result.profile)
        var sentences: [String] = []
        if !found.apps.isEmpty {
            sentences.append(String(localized: "应用 \(names(found.apps.map(\.displayName))) 用着这个配置的节点或策略组，先在「应用」中改掉"))
        }
        var rules = found.rules.map { ruleText($0) }
        let sets = Set(source.ruleSets)
        for line in result.rules.components(separatedBy: "\n") {
            let fields = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            if fields.count > 2, fields[0].uppercased() == "RULE-SET", sets.contains(fields[1]) { rules.append(fields[1]) }
        }
        var seen = Set<String>()
        rules = rules.filter { seen.insert($0).inserted }
        if !rules.isEmpty { sentences.append(String(localized: "规则 \(names(rules)) 指向这个配置，先改掉这些规则")) }
        if !found.chains.isEmpty { sentences.append(String(localized: "有节点通过这个配置的节点或策略组连接，先取消这些链路")) }
        return sentences
    }

    private static func ruleText(_ use: NodeReferences.RuleUse) -> String {
        switch use.place {
        case .custom(let text): return text
        case .ruleSet(let name): return DefaultProfile.ruleSetTitles[name] ?? name
        case .final: return String(localized: "其他流量")
        case .imported: return String(localized: "导入的规则")
        }
    }

    static func secretID(of url: String) -> String? {
        url.hasPrefix("secret:") ? String(url.dropFirst("secret:".count)) : nil
    }

    /// `A、B、C、D 等 6 项`: a long list stays short.
    static func names(_ names: [String]) -> String {
        let shown = Array(names.prefix(4)).listed
        return names.count > 4 ? String(localized: "\(shown) 等 \(names.count) 项") : shown
    }
}
