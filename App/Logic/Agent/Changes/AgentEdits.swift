import Foundation

/// Turns a write command into a change (AG1). Names are found once, as they read in the answers; the edit then runs on whatever the
/// configuration is when its turn comes, through the same functions the pages use.
struct AgentEdits {
    var configuration: ProxyConfiguration
    /// The groups a person chooses in, with their members, as the app shows them now.
    var selectable: [String: [String]]
    var names: AgentNames
    var apps: AgentApps
    /// Reads a rule set nobody has downloaded, to learn its type and format.
    var probe: (String, RoutingProfile.RuleSet.Behavior?, RoutingProfile.RuleSet.Format?) async -> Result<RuleSetProbe, RuleSetProbeError>

    static func invalid(_ message: String, hint: String? = "没有任何改动") -> AgentFailure {
        AgentFailure(code: .invalidRule, message: message, hint: hint)
    }

    private static func unknown(_ message: String, _ command: String) -> AgentFailure {
        AgentFailure(code: .notFound, message: message, hint: "运行 rabbo \(command) 查看")
    }

    private typealias Edit = (ProxyConfiguration) throws(AgentFailure) -> ProxyConfiguration

    func proposal(for write: AgentWrite) throws(AgentFailure) -> AgentProposal {
        switch write {
        case let .use(group, member): return try use(group, member)
        case let .mode(mode):
            guard let mode = OutboundMode(rawValue: mode) else { throw .badRequest("模式无效") }
            return AgentProposal(command: "mode", edit: { var next = $0; next.outboundMode = mode; return next })

        case let .addRule(line, position):
            let line = try rule(line)
            return AgentProposal(command: "rule add", edit: Self.document { document throws(AgentFailure) in
                guard Self.row(line, in: document) == nil else { return }
                let source = document.customSource
                document.replaceCustom(source: source.isEmpty ? line : line + "\n" + source)
                document = RulesDocument(parsing: document.text)
                if position > 1 { document.moveCustom(from: [0], to: min(position, document.customRows.count)) }
            })
        case let .removeRule(line):
            return AgentProposal(command: "rule remove", edit: try Self.checked(configuration, Self.document { document throws(AgentFailure) in
                guard let row = Self.row(line, in: document) else { throw Self.unknown("没有这条自定义规则", "rules") }
                document.deleteCustom(at: row.id)
            }))
        case let .moveRule(line, position):
            return AgentProposal(command: "rule move", edit: try Self.checked(configuration, Self.document { document throws(AgentFailure) in
                guard let row = Self.row(line, in: document), let from = document.customRows.firstIndex(of: row) else {
                    throw Self.unknown("没有这条自定义规则", "rules")
                }
                let to = min(position, document.customRows.count) - 1
                if to != from { document.moveCustom(from: [from], to: to > from ? to + 1 : to) }
            }))

        case let .addGroup(name, type, members): return try addGroup(name, type: type, members: members)
        case let .editGroup(name, type, add, drop): return try editGroup(name, type: type, add: add, drop: drop)
        case let .removeGroup(query):
            let name = try group(query)
            return AgentProposal(command: "group remove", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                if let refusal = ProfileGroupEdit.refusal(deleting: name, from: current) { throw Self.invalid(refusal) }
                guard let next = ProfileGroupEdit.deleting(name, from: current) else { throw Self.invalid("这个策略组不能删除") }
                return next
            })

        case let .setApp(app, policy, target, strict): return try setApp(app, policy: policy, target: target, strict: strict)

        case let .addNode(link):
            return AgentProposal(command: "node add", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                switch NodeEdit.adding(link: link.value, to: current) {
                case let .success(result): return result.document
                case let .failure(refusal): throw Self.invalid(refusal.text)
                }
            })
        case let .renameNode(query, new):
            let old = try ownNode(query)
            return AgentProposal(command: "node rename", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                switch NodeEdit.renaming(old, to: new, in: current) {
                case let .success(next): return next
                case let .failure(problem): throw Self.invalid(problem.text)
                }
            }, rename: .init(before: old, after: new))
        case let .removeNode(query):
            let name = try ownNode(query)
            return AgentProposal(command: "node remove", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                // The core refuses rules with a target that is gone; an app pointing at it is blocked.
                let used = current.references(to: [name])
                guard used.rules.isEmpty, used.chains.allSatisfy({ $0.role == .landing }) else {
                    throw Self.invalid(used.messages(multiple: false).last ?? "节点正在使用")
                }
                switch NodeEdit.deleting([name], from: current) {
                case let .success(next): return next
                case let .failure(refusal): throw Self.invalid(refusal.text)
                }
            })

        case let .addSubscription(url, name, interval):
            var generator = SystemRandomNumberGenerator()
            let id = SubscriptionEdit.newID(avoiding: Set(configuration.profile?.subscriptions.map(\.id) ?? []), using: &generator)
            return AgentProposal(command: "sub add", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                try Self.take(SubscriptionEdit.adding(name: name ?? "", url: url.value, interval: interval ?? RoutingProfile.Subscription.defaultInterval, id: id, to: current))
            })
        case let .editSubscription(query, url, name, interval):
            let stored = try subscription(query)
            return AgentProposal(command: "sub edit", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                try Self.take(SubscriptionEdit.editing(stored.id, name: name ?? stored.name, url: url?.value, interval: interval, in: current))
            })
        case let .removeSubscription(query):
            let id = try subscription(query).id
            return AgentProposal(command: "sub remove", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                try Self.take(SubscriptionEdit.deleting(id, from: current))
            })

        case let .addRuleSet(name, url, target, type, format):
            return try ruleSet(name, command: "ruleset add", url: url, target: target, type: type, format: format)
        case let .editRuleSet(name, url, target, type, format):
            return try ruleSet(name, command: "ruleset edit", url: url, target: target, type: type, format: format)
        case let .removeRuleSet(name):
            return AgentProposal(command: "ruleset remove", edit: try Self.checked(configuration) { current throws(AgentFailure) in
                try Self.take(UserRuleSets.deleting(name, from: current))
            })
        // `AgentChanges.undoing`: it needs what was kept.
        case .undo: throw .badRequest("缺少改动")
        }
    }

    /// Runs the edit once now, so a wrong name is said before anything else is looked at.
    private static func checked(_ configuration: ProxyConfiguration, _ edit: @escaping Edit) throws(AgentFailure) -> Edit {
        _ = try edit(configuration)
        return edit
    }

    private static func take(_ result: Result<ProxyConfiguration, SubscriptionEdit.Problem>) throws(AgentFailure) -> ProxyConfiguration {
        switch result {
        case let .success(next): return next
        case let .failure(problem): throw problem == .unknown ? unknown("没有这个订阅", "subs") : invalid(problem.text)
        }
    }

    private static func take(_ result: Result<ProxyConfiguration, UserRuleSets.Problem>) throws(AgentFailure) -> ProxyConfiguration {
        switch result {
        case let .success(next): return next
        case let .failure(problem): throw problem == .unknown ? unknown("没有这个规则集，或它是内置的", "rules") : invalid(problem.text)
        }
    }

    // MARK: Names

    /// What traffic can be sent to, as rules write it.
    private func target(_ query: String) throws(AgentFailure) -> String {
        if let builtin = [RoutingRules.direct, RoutingRules.reject].first(where: { $0.caseInsensitiveCompare(query) == .orderedSame }) { return builtin }
        switch try names.find(query) { case let .node(name), let .group(name): return name }
    }

    private func targets(_ queries: [String]) throws(AgentFailure) -> [String] {
        var found: [String] = []
        for query in queries { found.append(try target(query)) }
        return found
    }

    private func group(_ query: String) throws(AgentFailure) -> String {
        guard case let .group(name) = try names.find(query) else { throw Self.unknown("这是节点，不是策略组", "groups") }
        return name
    }

    private func ownNode(_ query: String) throws(AgentFailure) -> String {
        guard case let .node(name) = try names.find(query) else { throw Self.unknown("这是策略组，不是节点", "nodes") }
        guard configuration.nodeList.nodes.contains(where: { $0.name == name }) else {
            throw Self.invalid("这个节点来自订阅，只能随订阅更新", hint: "只有手动添加的节点可以重命名或删除")
        }
        return name
    }

    func subscription(_ query: String) throws(AgentFailure) -> RoutingProfile.Subscription {
        let all = configuration.profile?.subscriptions ?? []
        func host(_ item: RoutingProfile.Subscription) -> String? { SubscriptionEdit.sourceHost(configuration.secretURLs[item.id]) }
        let byName = all.filter { AgentText.clean($0.name).caseInsensitiveCompare(query) == .orderedSame }
        let found = byName.count == 1 ? byName : all.filter { $0.id == query || host($0) == query }
        if found.count == 1 { return found[0] }
        if byName.count > 1 || found.count > 1 {
            throw AgentFailure(code: .ambiguous, message: "有多个订阅叫这个名字", hint: "用 candidates 里的编号再试", candidates: (byName.isEmpty ? found : byName).map(\.id))
        }
        throw Self.unknown("没有这个订阅", "subs")
    }

    // MARK: Groups

    private func use(_ query: String, _ member: String) throws(AgentFailure) -> AgentProposal {
        let name = try group(query)
        guard let members = selectable[name] else { throw Self.invalid("这个组自动选择，不能手动选", hint: "rabbo groups 里 type 是 select 的才能选") }
        let chosen = try target(member)
        guard members.contains(chosen) else { throw Self.unknown("这个组里没有它", "groups") }
        return AgentProposal(command: "use", choice: (name, chosen))
    }

    private func addGroup(_ name: String, type: String, members: [String]) throws(AgentFailure) -> AgentProposal {
        let members = try targets(members)
        guard let kind = RoutingProfile.Group.Kind(rawValue: type) else { throw .badRequest("类型无效") }
        guard RoutingProfile.isValidGroupName(name), NodeNaming.isExpressible(name) else { throw Self.invalid("这个名称不能用于策略组") }
        guard !members.isEmpty else { throw .badRequest("至少要有一个 --member") }
        return AgentProposal(command: "group add", edit: try Self.checked(configuration) { current throws(AgentFailure) in
            guard var profile = current.profile else { throw Self.invalid("没有可修改的配置") }
            guard !profile.groups.contains(where: { $0.name == name }), !current.nodeList.nodes.contains(where: { $0.name == name }) else {
                throw Self.invalid("名称已被使用")
            }
            profile.groups.append(.init(name: name, type: kind, members: members))
            var next = current
            next.profile = profile
            return next
        })
    }

    private func editGroup(_ query: String, type: String?, add: [String], drop: [String]) throws(AgentFailure) -> AgentProposal {
        let name = try group(query)
        let (added, dropped) = (try targets(add), try targets(drop))
        let kind = type.flatMap(RoutingProfile.Group.Kind.init(rawValue:))
        return AgentProposal(command: "group edit", edit: try Self.checked(configuration) { current throws(AgentFailure) in
            guard var profile = current.profile, let index = profile.groups.firstIndex(where: { $0.name == name }) else {
                throw Self.invalid("这个策略组不能编辑")
            }
            var group = profile.groups[index]
            guard dropped.allSatisfy(group.members.contains) else { throw Self.unknown("这个组没有要移除的成员", "groups") }
            group.members.removeAll(where: dropped.contains)
            group.members += added.filter { !group.members.contains($0) }
            if let initial = group.initial, dropped.contains(initial) { group.initial = nil }
            guard !group.members.isEmpty || group.filter != nil || !group.sources.isEmpty else { throw Self.invalid("策略组至少要有一个成员") }
            if let kind { group.type = kind }
            profile.groups[index] = group
            var next = current
            next.profile = profile
            return next
        })
    }

    // MARK: Apps

    private func setApp(_ query: String, policy: String, target query2: String?, strict: Bool?) throws(AgentFailure) -> AgentProposal {
        let match = try apps.find(query)
        let wanted: AppPolicy.Action?
        switch policy {
        case "follow": wanted = nil
        case "direct": wanted = .direct
        case "block": wanted = .block
        default:
            guard let query2 else { wanted = .proxy(target: ""); break }
            let target = try target(query2)
            guard AppList.isExpressible(target: target) else { throw Self.invalid("目标名称无法用于规则") }
            wanted = .proxy(target: target)
        }
        if policy != "proxy", query2 != nil || strict != nil { throw .badRequest("--target 和 --strict 只用于 proxy") }
        if case .proxy? = wanted, ProtectedClient.isClientApp(bundleIdentifier: match.identity?.bundleIdentifier) {
            throw Self.invalid("这个应用自带代理隧道，不能再走代理")
        }
        return AgentProposal(command: "app set", edit: try Self.checked(configuration) { current throws(AgentFailure) in
            var next = current
            let id = match.policyID ?? match.identity.flatMap { AppList.policyMatch(for: $0, in: current.policies) }.map(AppList.id(for:))
            let index = next.policies.firstIndex { $0.id == id }
            guard var action = wanted else {
                if let index { next.policies.remove(at: index) }
                return next
            }
            if case .proxy(target: "") = action {
                // Without a target an app stays on the one it has.
                if let index, case .proxy = next.policies[index].action { action = next.policies[index].action } else { action = .proxy(target: CoreDefaults.selectGroup) }
            }
            if let index {
                next.policies[index].action = action
                if let strict { next.policies[index].strict = strict }
            } else {
                guard let identity = match.identity, let rule = AppList.policyMatch(for: identity, in: current.policies) else {
                    throw Self.invalid("无法为这个应用设置策略")
                }
                next.policies.append(AppPolicy(match: rule, displayName: identity.name, action: action, strict: strict ?? false))
            }
            guard PolicyEdit.isSavable(next.policies, replacing: current.policies) else { throw Self.invalid("无法为这个应用设置策略") }
            return next
        })
    }

    // MARK: Rules

    /// The line with its target as the core writes it, or why it cannot be used.
    private func rule(_ typed: String) throws(AgentFailure) -> String {
        guard !typed.contains(where: \.isNewline), !typed.hasPrefix("#") else { throw Self.invalid("一次只能加一条规则") }
        guard let written = ImportedRules.target(of: typed), !written.isEmpty else {
            throw Self.invalid("规则格式无效", hint: "例如 DOMAIN-SUFFIX,example.com,节点选择")
        }
        let found = try target(written)
        let line = found == written ? typed : NodeEdit.renamingRuleTargets(written, to: found, in: typed)
        let analysis = RuleText.analyze(line, context: .init(targets: [found, RoutingRules.direct, RoutingRules.reject],
                                                             ruleSets: configuration.profile.map { Set($0.ruleSets.map(\.name)) }))
        if let problem = analysis.diagnostics.first(where: { $0.kind == .problem }) { throw Self.invalid(problem.message) }
        return analysis.translated
    }

    private static func document(_ change: @escaping (inout RulesDocument) throws(AgentFailure) -> Void) -> Edit {
        { current throws(AgentFailure) in
            var document = RulesDocument(parsing: current.rules)
            try change(&document)
            var next = current
            next.rules = document.text
            return next
        }
    }

    /// The custom rule that reads as `line` does in `rabbo rules`, with or without its target.
    private static func row(_ line: String, in document: RulesDocument) -> RulesDocument.CustomRow? {
        func plain(_ text: String) -> String {
            AgentText.clean(text).components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: ",").lowercased()
        }
        let wanted = plain(line)
        let rows = document.customRows.compactMap { row -> (RulesDocument.CustomRow, String, String)? in
            switch row.entry {
            case let .rule(rule): (row, plain(rule.line), plain("\(rule.type),\(rule.value)"))
            case let .raw(text): text.trimmingCharacters(in: .whitespaces).hasPrefix("#") ? nil : (row, plain(text), plain(text))
            case .blank: nil
            }
        }
        return (rows.first { $0.1 == wanted } ?? rows.first { $0.2 == wanted })?.0
    }

    // MARK: Rule sets

    private final class Probed { var behavior: RoutingProfile.RuleSet.Behavior?; var format: RoutingProfile.RuleSet.Format?; var target: String? }

    private func ruleSet(_ name: String, command: String, url: AgentSecret?, target query: String?, type: String?, format: String?) throws(AgentFailure) -> AgentProposal {
        let isNew = command == "ruleset add"
        let known = Probed()
        known.behavior = type.flatMap(RoutingProfile.RuleSet.Behavior.init(rawValue:))
        known.format = format.flatMap(RoutingProfile.RuleSet.Format.init(rawValue:))
        if let query { known.target = try target(query) }
        let stored = configuration.profile?.ruleSets.first { $0.name == name }
        if !isNew, stored == nil { throw Self.unknown("没有这个规则集", "rules") }
        var generator = SystemRandomNumberGenerator()
        let id = UserRuleSets.newID(avoiding: Set(configuration.secretURLs.keys), using: &generator)
        var proposal = AgentProposal(command: command, edit: try Self.checked(configuration) { current throws(AgentFailure) in
            let set = current.profile?.ruleSets.first { $0.name == name }
            let line = RulesDocument(parsing: current.rules).ruleSets.first { $0.name == name }
            let draft = UserRuleSets.Draft(
                url: url?.value ?? UserRuleSets.address(of: name, in: current) ?? "", name: name, behavior: known.behavior ?? set?.behavior ?? .classical,
                format: known.format ?? set?.format ?? .text, target: known.target ?? line?.target ?? CoreDefaults.selectGroup)
            return try Self.take(isNew ? UserRuleSets.adding(draft, id: id, to: current) : UserRuleSets.updating(name, with: draft, in: current))
        })
        if let url, known.behavior == nil || known.format == nil {
            let probe = probe
            proposal.prepare = { () async throws(AgentFailure) in
                switch await probe(url.value, known.behavior, known.format) {
                case let .success(found): (known.behavior, known.format) = (found.behavior, found.format)
                case let .failure(problem): throw Self.invalid(problem.text)
                }
            }
        }
        return proposal
    }
}
