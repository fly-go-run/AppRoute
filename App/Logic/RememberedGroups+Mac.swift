import Foundation

// The Mac-only parts of `RememberedGroups.swift`, which the iPhone app compiles too (IUI2): they need the Mac's subscription
// node names and configuration location.

extension KnownNodes {
    init(manual: [String], profile: RoutingProfile?, states: [String: SubscriptionState]) {
        var names = Set(manual + [CoreDefaults.selectGroup, CoreDefaults.autoGroup] + (profile?.groups.map(\.name) ?? []))
        var unlisted: Set<String> = []
        for id in (profile?.subscriptions.map(\.id) ?? []) + (profile?.localSources.map(\.id) ?? []) {
            let listed = states[id]?.nodeList ?? []
            if listed.isEmpty { unlisted.insert(id) }
            for node in listed { names.insert(SubscriptionNodeNames.internalName(original: node.name, id: id)) }
        }
        self.init(names: names, unlistedSources: unlisted)
    }
}

extension RememberedGroupsStore {
    /// `~/Library/Application Support/AppRoute/groups.json`
    static func defaultFileURL() -> URL {
        ConfigurationBackup.defaultFileURL().deletingLastPathComponent().appendingPathComponent("groups.json")
    }
}
