import Foundation

/// A change in words: the JSON a command prints, and what the app shows the owner. Addresses appear as their host, links not at all.
enum AgentChangeAnswers {
    static let previewLimit = 50

    // MARK: For the command line

    static func changes(_ patch: AgentPatch, names: AgentNames) -> AgentJSON {
        var items: [AgentJSON] = []
        func add(_ kind: String, _ name: String?, _ from: AgentJSON, _ to: AgentJSON) {
            var members: [AgentJSON.Member] = [.init(key: "kind", value: .string(kind))]
            if let name { members.append(.init(key: "name", value: .string(name))) }
            items.append(.object(members + [.init(key: "from", value: from), .init(key: "to", value: to)]))
        }
        func text(_ value: String?) -> AgentJSON { .text(AgentText.clean(value)) }

        if let choice = patch.choice { add("choice", names.label(choice.group), .text(choice.before.map(names.label)), .string(names.label(choice.after))) }
        if let mode = patch.mode { add("mode", nil, .string(mode.before.rawValue), .string(mode.after.rawValue)) }
        if let rename = patch.rename { add("node", nil, text(rename.before), text(rename.after)) }
        for line in ruleLines(patch) { add("rule", nil, text(line.before), text(line.after)) }
        for item in patch.policies {
            let name: String = (item.after ?? item.before)?.displayName ?? item.key
            add("app", AgentText.clean(name), policy(item.before, names), policy(item.after, names))
        }
        func group(_ group: RoutingProfile.Group?) -> AgentJSON {
            group.map { ["type": .string($0.type.rawValue), "members": .strings($0.members.map(names.label))] } ?? .null
        }
        for item in patch.groups { add("group", AgentText.clean(item.key), group(item.before), group(item.after)) }
        func host(_ url: String?) -> AgentJSON { url.map { .text(SubscriptionEdit.sourceHost($0)) } ?? .null }
        func url(_ id: String) -> AgentPatch.Item<String>? { patch.secrets.urls.first { $0.key == id } }
        func sub(_ value: RoutingProfile.Subscription?) -> AgentJSON {
            value.map { ["name": .string(AgentText.clean($0.name)), "interval": .number($0.interval)] } ?? .null
        }
        for item in patch.subscriptions {
            let name: String = (item.after ?? item.before)?.name ?? ""
            add("sub", AgentText.clean(name), sub(item.before), sub(item.after))
        }
        func set(_ value: RoutingProfile.RuleSet?) -> AgentJSON {
            value.map { ["type": .string($0.behavior.rawValue), "format": .string($0.format.rawValue)] } ?? .null
        }
        for item in patch.ruleSets { add("ruleset", AgentText.clean(item.key), set(item.before), set(item.after)) }
        for item in patch.secrets.urls { add("source", nil, host(item.before), host(item.after)) }
        if patch.rename == nil { for node in nodeNames(patch) { add("node", nil, text(node.before), text(node.after)) } }
        return .list(items, limit: previewLimit)
    }

    private static func policy(_ policy: AppPolicy?, _ names: AgentNames) -> AgentJSON {
        guard let policy else { return .null }
        switch policy.action {
        case .direct: return ["policy": "direct"]
        case .block: return ["policy": "block"]
        case let .proxy(target): return ["policy": "proxy", "target": .string(names.label(target)), "strict": .bool(policy.strict)]
        }
    }

    /// Only a sample: the core remembers its newest connections, and says so here.
    static func preview(_ preview: CandidatePreview, names: AgentNames) -> AgentJSON {
        [
            "sampled": .number(preview.sampled),
            "moved": .number(Set(preview.moves.map(\.host)).count),
            "hosts": .list(preview.moves.map { move in
                ["host": .string(AgentText.clean(move.host)), "app": .text(move.process.isEmpty ? nil : AgentText.clean(move.process)),
                 "from": .text(move.from.map(names.label)), "to": .text(move.to.map(names.label))]
            }, limit: previewLimit),
            "groups": .list(preview.groups.map { ["name": .string(names.label($0.group)), "from": .string(names.label($0.from)), "to": .string(names.label($0.to))] }),
            "notDownloaded": .strings(preview.missingSources.map { AgentText.clean($0) }),
            "missingTargets": .strings(preview.missingTargets.map(names.label)),
        ]
    }

    /// A moved rule is one line out and the same line in.
    private static func ruleLines(_ patch: AgentPatch) -> [(before: String?, after: String?)] {
        guard let rules = patch.rules, patch.rename == nil else { return [] }
        let (old, new) = (rules.before.components(separatedBy: "\n"), rules.after.components(separatedBy: "\n"))
        func isRule(_ line: String) -> Bool { !line.trimmingCharacters(in: .whitespaces).isEmpty }
        return ThreeWay.hunks(from: old, to: new).flatMap { hunk in
            old[hunk.range].filter(isRule).map { ($0, nil) } + hunk.lines.filter(isRule).map { (nil, $0) }
        }
    }

    private static func nodeNames(_ patch: AgentPatch) -> [(before: String?, after: String?)] {
        guard let links = patch.secrets.shareLinks else { return [] }
        let (old, new) = (NodeList(text: links.before), NodeList(text: links.after))
        let (was, now) = (old.nodes.map(\.name), new.nodes.map(\.name))
        return was.filter { !now.contains($0) }.map { ($0, nil) } + now.filter { !was.contains($0) }.map { (nil, $0) }
            + now.filter { was.contains($0) && old.link(of: $0) != new.link(of: $0) }.map { ($0, $0) }
    }

    // MARK: For the owner

    /// In Chinese, as the event log stores it; shown with `inAppLanguage`.
    static func title(_ command: String) -> String {
        switch command {
        case "use": "切换节点"
        case "mode": "切换模式"
        case "rule add": "添加规则"
        case "rule remove": "删除规则"
        case "rule move": "移动规则"
        case "group add": "添加策略组"
        case "group edit": "编辑策略组"
        case "group remove": "删除策略组"
        case "app set": "修改应用策略"
        case "node add": "添加节点"
        case "node rename": "重命名节点"
        case "node remove": "删除节点"
        case "sub add": "添加订阅"
        case "sub edit": "编辑订阅"
        case "sub remove": "删除订阅"
        case "ruleset add": "添加规则集"
        case "ruleset edit": "编辑规则集"
        case "ruleset remove": "删除规则集"
        case "undo": "撤销改动"
        default: command
        }
    }

    /// The line in the event log: the kind of change and how it ended, never what was changed.
    static func record(_ event: AgentChangeEvent, at now: Date = Date()) -> EventRecord {
        let title = title(event.command)
        let text = switch event.outcome {
        case .kept: "\(title)：已保留"
        case .reverted: "\(title)：已撤回"
        case .declined: "\(title)：已拒绝"
        case .failed: "\(title)：未能撤回"
        }
        let kept = event.conflicts.map(part).joined(separator: "、")
        let detail = [event.caller.map(AgentText.clean(_:)), kept.isEmpty ? nil : "未撤回：\(kept)"].compactMap { $0 }
        return EventRecord(at: now, kind: .agent, text: text, detail: detail.isEmpty ? nil : detail.joined(separator: "\n"),
                           notable: event.outcome == .failed || !event.conflicts.isEmpty, key: eventKey(event.id))
    }

    static func pendingRecord(_ change: AgentChange) -> EventRecord {
        EventRecord(at: change.at, kind: .agent, text: "\(title(change.command))：待保留", detail: change.caller.map(AgentText.clean(_:)),
                    key: eventKey(change.id))
    }

    static func eventKey(_ id: String) -> String { "agent:" + id }

    /// The change an event line is about.
    static func changeID(of record: EventRecord) -> String? {
        record.kind == .agent && record.key.hasPrefix("agent:") ? String(record.key.dropFirst(6)) : nil
    }

    private static func part(_ part: AgentPatch.Part) -> String {
        switch part {
        case .mode: "模式"
        case .rules: "规则"
        case .app: "应用策略"
        case .group, .choice: "策略组"
        case .ruleSet: "规则集"
        case .subscription: "订阅"
        case .chain: "入口"
        case .node: "节点"
        }
    }

    /// What the confirmation lists: what changes, and where anything new comes from.
    static func facts(_ patch: AgentPatch) -> [AgentFact] {
        var facts: [AgentFact] = []
        func add(_ label: String, _ value: String?) {
            if let value, !value.isEmpty { facts.append(AgentFact(label: label, value: AgentText.clean(value))) }
        }
        func change(_ before: String?, _ after: String?) -> String { [before, after].compactMap { $0 }.joined(separator: " → ") }
        let plain = ProxyTypeLabel.displayName
        if let mode = patch.mode { add(String(localized: "模式"), change(mode.before.title, mode.after.title)) }
        if let choice = patch.choice { add(plain(choice.group), change(choice.before.map(plain), plain(choice.after))) }
        for item in patch.policies {
            add((item.after ?? item.before)?.displayName ?? "", change(policyText(item.before), policyText(item.after)))
        }
        if let links = patch.secrets.shareLinks, patch.rename == nil {
            let (old, new) = (NodeList(text: links.before), NodeList(text: links.after))
            for node in nodeNames(patch).prefix(8) {
                add(String(localized: "节点|one", defaultValue: "节点"), node.after ?? node.before)
                let entry = node.after.flatMap(new.entry(named:)) ?? node.before.flatMap(old.entry(named:))
                add(String(localized: "来源"), entry?.hostPort)
            }
        }
        for item in patch.subscriptions { add(String(localized: "订阅|one", defaultValue: "订阅"), (item.after ?? item.before)?.name) }
        for item in patch.ruleSets { add(String(localized: "规则集|one", defaultValue: "规则集"), item.key) }
        for item in patch.secrets.urls { add(String(localized: "来源"), SubscriptionEdit.sourceHost(item.after ?? item.before)) }
        return facts
    }

    private static func policyText(_ policy: AppPolicy?) -> String {
        switch policy?.action {
        case nil: String(localized: "跟随默认")
        case .direct?: String(localized: "直连")
        case .block?: String(localized: "拦截")
        case let .proxy(target)?:
            policy?.strict == true ? String(localized: "\(ProxyTypeLabel.displayName(target))（严格）") : ProxyTypeLabel.displayName(target)
        }
    }
}
