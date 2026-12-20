import Foundation
import Observation

/// IUI2: the policy groups the core last listed, kept by the app (`RememberedGroups`, as on the Mac) so 概览 and 节点 can show
/// them, and take a choice in a select group, while AppRoute is off. Pure apart from the file it is given, so the review build's
/// tests drive it without the app.
@MainActor
@Observable
final class IOSRememberedGroups {
    private(set) var model: RememberedGroups
    @ObservationIgnored private let store: RememberedGroupsStore?
    /// Hands a choice made while off to the next start (the extension's selection table); nil where nothing can take it (the
    /// review demo, which has no App Group, and the Go core, whose selections the app cannot write).
    @ObservationIgnored private let handOff: ((_ group: String, _ member: String) -> Void)?
    /// Whether a choice can be made while off at all.
    @ObservationIgnored let canChoose: Bool
    @ObservationIgnored private let queue = DispatchQueue(label: "AppRoute.RememberedGroups", qos: .utility)
    @ObservationIgnored private var cache: (key: CacheKey, groups: [GroupSnapshot])?

    private struct CacheKey: Equatable {
        var model: RememberedGroups
        var profile: RoutingProfile?
        var shareLinks: String
    }

    /// - Parameters:
    ///   - store: where the groups are kept between runs; nil keeps nothing (tests, the review demo).
    ///   - seed: groups to start from instead of the file.
    ///   - canChoose: false shows the remembered choice without taking a new one.
    init(store: RememberedGroupsStore?, seed: RememberedGroups? = nil, canChoose: Bool = true,
         handOff: ((_ group: String, _ member: String) -> Void)? = nil) {
        self.store = store
        self.canChoose = canChoose
        self.handOff = handOff
        model = seed ?? store?.load() ?? RememberedGroups()
    }

    /// Reads the file again when nothing is kept yet: it could not be read before the first unlock after a restart (data
    /// protection).
    func reload() {
        guard let store, model.groups.isEmpty else { return }
        let loaded = store.load()
        if loaded != model { model = loaded }
    }

    /// Keeps what a running core lists. Written only when it differs from what is kept (a poll usually brings the same groups;
    /// delays are not part of it).
    func remember(live: [GroupSnapshot]) {
        let groups = RememberedGroups(live: live)
        guard !groups.groups.isEmpty, groups != model else { return }
        model = groups
        if let store { queue.async { store.save(groups) } }
    }

    /// Chooses `member` in the select group `group` while off. False when there was nothing to change. Throws when the choice
    /// could not be kept; nothing changes then.
    func choose(_ member: String, in group: String) throws -> Bool {
        guard canChoose, let changed = model.choosing(member, in: group) else { return false }
        if let store {
            // After any `remember` still queued, so an older listing cannot land over the choice.
            try queue.sync { try store.write(changed) }
        }
        model = changed
        handOff?(group, member)
        return true
    }

    /// The groups as 节点 shows them while off: the profile's, members the stored configuration no longer has taken out.
    func snapshots(profile: RoutingProfile?, shareLinks: String) -> [GroupSnapshot] {
        let key = CacheKey(model: model, profile: profile, shareLinks: shareLinks)
        if let cache, cache.key == key { return cache.groups }
        let known = IOSKnownNodes.make(shareLinks: shareLinks, profile: profile, remembered: model)
        let groups = model.snapshots(profile: profile, nodes: known)
        cache = (key, groups)
        return groups
    }
}

/// NF2 on the iPhone: which remembered members the stored configuration still has. The iPhone keeps no node list per source and
/// cannot name a share link exactly as the core does, so a member is dropped only when it is certainly gone (`KnownNodes`).
enum IOSKnownNodes {
    static func make(shareLinks: String, profile: RoutingProfile?, remembered: RememberedGroups) -> KnownNodes {
        let sources = Set((profile?.subscriptions.map(\.id) ?? []) + (profile?.localSources.map(\.id) ?? []))
        var names = Set([CoreDefaults.selectGroup, CoreDefaults.autoGroup] + (profile?.groups.map(\.name) ?? []))
        let lines = manualLines(shareLinks)
        for group in remembered.groups {
            for member in group.members where !member.isGroup && ProxyTypeLabel.builtinName(member.name) == nil {
                // A current source's node stays (no node list to check it against); anything else is a manual node or a
                // removed source's, kept while some saved link could still be it.
                let suffix = member.name.range(of: SubscriptionNodeNames.separator, options: .backwards)
                    .map { String(member.name[$0.upperBound...]) }
                if let suffix, sources.contains(suffix) { continue }
                if lines.contains(where: { couldName($0, member.name) }) { names.insert(member.name) }
            }
        }
        return KnownNodes(names: names, unlistedSources: sources)
    }

    private static func manualLines(_ text: String) -> [String] {
        text.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    /// Whether the core could have named this link's node `name`: by the name after `#` (or that name with a suffix that tells
    /// two alike apart). A link without one (vmess carries it inside, others get a made-up name) could be any node.
    private static func couldName(_ line: String, _ name: String) -> Bool {
        guard let hash = line.lastIndex(of: "#") else { return true }
        let raw = String(line[line.index(after: hash)...])
        let candidates = [raw, raw.removingPercentEncoding, raw.replacingOccurrences(of: "+", with: " ").removingPercentEncoding]
            .compactMap { $0?.trimmingCharacters(in: .whitespaces) }
        guard !candidates.contains(where: \.isEmpty) else { return true }
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        return candidates.contains { trimmed.hasPrefix($0) }
    }
}

/// 概览's exit tile while off (IUI2): the main select group and what it will use at the next start.
enum IOSRememberedExit {
    struct Value: Equatable {
        /// The group, as the small label says it.
        var group: String
        /// What the group resolves to through select groups; an automatic group stays its own name.
        var target: String
    }

    static func value(groups: [GroupSnapshot], mode: OutboundMode, tailscaleOnly: Bool) -> Value? {
        guard !tailscaleOnly, mode != .direct,
              let group = groups.first(where: { $0.name == CoreDefaults.selectGroup }) ?? groups.first,
              !group.rows.isEmpty, let target = group.currentNode ?? group.current else { return nil }
        return Value(group: group.name, target: target)
    }
}
