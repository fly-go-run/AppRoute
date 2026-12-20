import Foundation

/// What 订阅 needs from the controller: the profile's subscriptions, their nodes for 全部节点, and the edits. Every edit goes
/// through `save`, so the running core gets it as one validated apply (`AppRouteCoreApply`). The URL travels only in
/// `ProxyConfiguration.secretURLs` (NE preferences, the Keychain backup and the provider message), never in the profile.
extension ProxyController {
    var subscriptions: [RoutingProfile.Subscription] { configuration.profile?.subscriptions ?? [] }

    /// 全部节点's sections: one per subscription that has nodes (from the core's last report, kept for while it is off).
    var subscriptionSections: [SubscriptionNodeSection] {
        let locals = configuration.profile?.localSources ?? []
        let sections = SubscriptionNodeSection.sections(subscriptions: subscriptions, states: subscriptionStates, localSources: locals)
        guard !isFixture, !isTunnelUp, !locals.isEmpty else { return sections }
        let names = savedLocalNames()
        let ids = Set(locals.map(\.id))
        return sections.filter { !ids.contains($0.id) } + locals.compactMap { source in
            let suffix = " · " + source.id
            let cached = sections.first { $0.id == source.id }
            let byID = Dictionary((cached?.nodes ?? []).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let nodes = names.filter { $0.hasSuffix(suffix) }.map { name in
                byID[name] ?? SubscriptionNodeSection.Node(
                    id: name, name: String(name.dropLast(suffix.count)), protocolLabel: "", hostPort: "")
            }
            return nodes.isEmpty ? cached : SubscriptionNodeSection(id: source.id, name: source.name, nodes: nodes)
        }
    }

    var subscriptionRows: [SubscriptionRow] {
        subscriptions.map { SubscriptionRow.make(subscription: $0, state: subscriptionStates[$0.id],
                                                sourceHost: subscriptionSourceHost(of: $0.id)) }
    }

    /// A non-secret source summary: never return the path, query or credentials.
    func subscriptionSourceHost(of id: String) -> String? {
        SubscriptionEdit.sourceHost(configuration.secretURLs[id])
    }

    /// 添加订阅. While the core runs it fetches the address first and a failure rejects the add: the configuration goes back to
    /// what it was and the reason is returned. While it is off, the subscription is saved and the next start fetches it.
    func addSubscription(name: String, url: String, interval: Int) async -> String? {
        guard canEditPolicies else { return "配置尚未读取" }
        var generator = SystemRandomNumberGenerator()
        let id = SubscriptionEdit.newID(avoiding: Set(subscriptions.map(\.id)), using: &generator)
        switch SubscriptionEdit.adding(name: name, url: url, interval: interval, id: id, to: configuration) {
        case .failure(let problem): return problem.text
        case .success(let updated):
            let failure = await saveNodeEdit(updated)
            guard let failure else { return nil }
            // The add was refused (or could not be applied): take out the added subscription only. The fetch can take a while and
            // the owner may have changed policies meanwhile; those edits must survive.
            _ = await saveNodeEdit(SubscriptionEdit.rollingBack(id, from: configuration))
            return Self.withoutNotAppliedPrefix(failure)
        }
    }

    /// 编辑…: the name, a new address (nil keeps the stored one) and the interval, as one save. The core fetches from a new address
    /// at once; whether that worked shows in the row.
    func editSubscription(_ id: String, name: String, url: String?, interval: Int) async -> String? {
        switch SubscriptionEdit.editing(id, name: name, url: url, interval: interval, in: configuration) {
        case .failure(let problem): return problem.text
        case .success(let updated): return await saveNodeEdit(updated)
        }
    }

    /// Why a subscription cannot be deleted (it is the last node source), or nil. Asked before the confirmation.
    func deletionRefusal(of id: String) -> String? {
        if case let .failure(problem) = SubscriptionEdit.deleting(id, from: configuration) { return problem.text }
        return nil
    }

    /// 更新全部订阅 on 节点: every subscription in turn; the rows show what each reported. Returns the first failure that
    /// no row can show (the core is not running, the extension did not answer).
    func refreshAllSubscriptions() async -> String? {
        var failure: String?
        for subscription in subscriptions {
            if let message = await refreshSubscription(subscription.id), failure == nil { failure = message }
        }
        return failure
    }

    func deleteSubscription(_ id: String) async -> String? {
        switch SubscriptionEdit.deleting(id, from: configuration) {
        case .failure(let problem): return problem.text
        case .success(let updated): return await saveNodeEdit(updated)
        }
    }

    /// The profile groups that draw members from the subscription (an imported file's groups): they go empty when it is deleted.
    func groups(using id: String) -> [String] {
        ClashImport.groups(using: id, in: configuration.profile)
    }

    /// What names the nodes of a subscription (apps, rules, chains), for the delete confirmation.
    func references(toSubscription id: String) -> NodeReferences {
        NodeReferences.find(SubscriptionEdit.nodeNames(of: id, state: subscriptionStates[id]), policies: configuration.policies,
                            rulesText: configuration.rules, profile: configuration.profile)
    }

    /// R1: a subscription update renamed nodes and the core says so. What names the old node (an app's target, a chain's entry or
    /// landing node, a custom group's member) is moved to the new name and saved like any edit, so the running core gets it as one
    /// validated version. Only references to a name no node has are moved. Logged by count; the names are the owner's.
    func applyReportedRenames() { renameMover.run() }

    static func withoutNotAppliedPrefix(_ message: String) -> String {
        let prefix = "已保存，但没有生效："
        return message.hasPrefix(prefix) ? String(message.dropFirst(prefix.count)) : message
    }
}
