import Foundation

/// What the owner picks on the 应用 page. 跟随默认 is the absence of a policy.
enum AppChoice: CaseIterable, Hashable, Sendable {
    case followRules, direct, proxy, block

    var label: String {
        switch self {
        case .followRules: return String(localized: "跟随默认")
        case .direct: return String(localized: "直连")
        case .proxy: return String(localized: "代理")
        case .block: return String(localized: "拦截")
        }
    }
}

/// One row of the 应用 list: an app seen in flows, a stored policy, or an app the owner just added.
struct AppEntry: Identifiable {
    /// The policy id when a policy can be written for the app, else the flow grouping key.
    var id: String
    var identity: AppIdentity
    /// nil when no rule can express this app (unattributed flow, a comma in the path): nothing is selectable.
    var match: AppPolicy.Match?
    var policy: AppPolicy?
    var stat: FlowIndex.AppStat?
    /// The policy targets a node or group the core no longer has; the core blocks the app.
    var targetMissing: Bool

    var name: String { identity.name }
    var flows: Int { stat?.flows ?? 0 }
    var lastActivity: Date? { stat?.recent.first?.record.timestamp }
    var canSetPolicy: Bool { match != nil }

    /// A proxy client with a tunnel of its own (`ProtectedClient`): its tunnel's connections are never captured, and 代理 is not
    /// a choice for it (a stored one is read as 直连, `AppPolicy.normalizeProtectedClient`).
    var isProtectedClient: Bool { ProtectedClient.isClientApp(bundleIdentifier: identity.bundleIdentifier) }

    /// The choices the segmented control offers.
    /// A strict 代理 policy stored before stays as stored (fail closed), so its choice stays visible and can be changed away from.
    var choices: [AppChoice] {
        isProtectedClient && choice != .proxy ? AppChoice.allCases.filter { $0 != .proxy } : AppChoice.allCases
    }

    var choice: AppChoice {
        switch policy?.action {
        case nil: return .followRules
        case .direct: return .direct
        case .proxy: return .proxy
        case .block: return .block
        }
    }

    /// The one grey word on the trailing side of the list row: where the app goes. 代理 is written as its target, the group's or
    /// the node's name (IA §1; a column of 代理 says nothing, MW1); 直连 and 拦截 as themselves. Nil for an app without a policy
    /// (every row of 其他应用 would repeat it), for an app nothing can be set for, and for a missing target, which the 目标已失效
    /// badge says. The target reads as the detail's 使用 menu reads it closed (`ProxyTargets.closedLabel`), so two subscriptions'
    /// nodes of the same name carry their source in both places.
    func listWord(_ targets: ProxyTargets = .empty) -> String? {
        guard canSetPolicy, policy != nil, !targetMissing else { return nil }
        if let target = proxyTarget { return targets.closedLabel(for: target) }
        return choice.label
    }

    /// The 进程 section: only when there is more than one process (owner, DS1); a single process is the app itself or one
    /// helper whose name the recent connections already show.
    var showsProcesses: Bool { (stat?.processList.count ?? 0) > 1 }

    var proxyTarget: String? {
        if case let .proxy(target)? = policy?.action { return target }
        return nil
    }

    /// The 严格模式 switch exists for 代理 only; the other choices have nothing to fall back from.
    var offersStrictMode: Bool { choice == .proxy }

    /// Strict mode in effect: set, and the app is on 代理. A strict flag kept under another choice does nothing.
    var isStrict: Bool { offersStrictMode && policy?.strict == true }
}

extension AppEntry {
    /// The tooltip of the 目标已失效 badge when the stored target is gone: the picker keeps the plain name. A strict app is blocked;
    /// any other follows the fallback order, so the badge says what it uses now (R1).
    var missingTargetNote: String? {
        guard targetMissing, let target = proxyTarget else { return nil }
        let name = ProxyTypeLabel.displayName(target)
        return isStrict ? String(localized: "「\(name)」已不存在，流量会被拦截") : String(localized: "「\(name)」已不存在，现在使用自动选择")
    }

    /// Whether the app of this entry's policy is gone from this Mac: a policy outlives its app. Only for an app's policy: a tool's
    /// path changes with its versions. `locate` is where the system knows the app, for one that was moved; an app on a volume that is
    /// not mounted is not judged.
    func isNotInstalled(fileExists: (String) -> Bool, locate: (String) -> String?) -> Bool {
        guard case let .bundle(identifier, stored)? = policy?.match else { return false }
        var paths = [stored]
        if case let .bundle(seen) = identity.kind, seen != stored { paths.insert(seen, at: 0) }
        if paths.contains(where: fileExists) { return false }
        let volumes = paths.map { ($0 as NSString).pathComponents }.filter { $0.count > 2 && $0[1] == "Volumes" }
        if volumes.contains(where: { !fileExists("/Volumes/" + $0[2]) }) { return false }
        guard let moved = locate(identifier) else { return true }
        return moved.contains("/.Trash/") || !fileExists(moved)
    }

    static let notInstalledNote = String(localized: "这台 Mac 上已没有此应用，改为「跟随默认」可移除设置")

    /// Whether the 目标已失效 badge carries the red triangle: only an app that is blocked because of it (UX4).
    var missingTargetBlocks: Bool { isStrict }

    /// The tooltip of the 当前直连 badge for a strict app whose target currently resolves to DIRECT: the core refuses its
    /// flows then, so the app is offline. `directGroups` is `NodeStore.directGroups`, read from the core's `/proxies`; nil
    /// for any other app.
    func strictDirectWarning(directGroups: Set<String>) -> String? {
        guard isStrict, !targetMissing, let target = proxyTarget, directGroups.contains(target) else { return nil }
        return String(localized: "\(ProxyTypeLabel.displayName(target)) 当前选的是直连，严格模式下此应用没有网络")
    }
}

/// App filter on the 连接 page; carries the name so the filter stays readable if the app leaves the list.
struct AppFilter: Identifiable, Hashable {
    var id: String
    var name: String
    /// The grouping key of the app the filter was made for (a tool's path, a bundle identifier).
    var key: String
    /// Set when a bundle policy claims the app: every flow that policy claims is shown, also from members that appear
    /// later (the desktop app starting, the CLI under a new path after an update).
    var policyID: String?
    /// Set for a tool with a verified signing identity: every version of it is shown, except one a path policy was stored for.
    var signedKey: String?
    /// Set by 概览's 最近 1 分钟: the apps behind a row (several for 其他), or every app (`allApps`, the 已拦截 row).
    var appKeys: Set<String>?
    var allApps = false
    /// Set by 概览 as well: only the flows that left through this exit.
    var exit: ExitFilter?

    init(id: String, name: String, key: String? = nil, policyID: String? = nil, signedKey: String? = nil,
         appKeys: Set<String>? = nil, allApps: Bool = false, exit: ExitFilter? = nil) {
        self.id = id
        self.name = name
        self.key = key ?? id
        self.policyID = policyID
        self.signedKey = signedKey
        self.appKeys = appKeys
        self.allApps = allApps
        self.exit = exit
    }

    /// Whether a flow of `app` belongs to the filtered app, by the same lookup the 应用 list uses.
    func includes(_ app: AppIdentity, policies: [AppPolicy]) -> Bool {
        if allApps { return true }
        if let appKeys { return appKeys.contains(app.key) }
        if let policyID, AppList.claimingPolicy(for: app, in: policies)?.id == policyID { return true }
        if let signedKey, app.signed?.key == signedKey,
           !(app.executableMatch.map { match in policies.contains { $0.id == AppList.id(for: match) } } ?? false) { return true }
        return app.key == key
    }
}

enum AppList {
    enum Sort: String, CaseIterable, Identifiable {
        case name, recent
        var id: String { rawValue }
        var label: String { self == .name ? String(localized: "名称") : String(localized: "最近活动") }
    }
    struct Sections {
        /// 已设置: apps with a policy, plus apps the owner added and has not configured yet, by name.
        var configured: [AppEntry]
        /// 其他应用: seen in flows, no policy (user apps and command-line tools).
        var others: [AppEntry]
        /// 系统进程: macOS system daemons and `/System/Library/` helpers with no policy; folded by default in the list.
        var system: [AppEntry] = []

        var all: [AppEntry] { configured + others + system }
        var isEmpty: Bool { configured.isEmpty && others.isEmpty && system.isEmpty }

        func selected(id: String?) -> AppEntry? {
            guard let id else { return all.first }
            return all.first { $0.id == id }
        }
    }

    /// The id a policy for this match has; also the row id, so a selection survives an app gaining its first flow.
    static func id(for match: AppPolicy.Match) -> String {
        AppPolicy(match: match, displayName: "", action: .direct).id
    }

    /// The patterns of the path entries, stored or only added, but the one being edited: what a new pattern must differ from.
    static func pathPatterns(policies: [AppPolicy], pending: [AppIdentity], excluding edited: String? = nil) -> [String] {
        (policies.compactMap(\.pathPattern) + pending.compactMap(\.pathPattern)).filter { $0 != edited }
    }

    /// A match the core's rule syntax can carry (no comma or newline in the value).
    static func isExpressible(_ match: AppPolicy.Match) -> Bool {
        RoutingRules.rule(for: AppPolicy(match: match, displayName: "", action: .direct)) != nil
    }

    /// A group or node name the rule syntax can carry; one with a comma or newline can never be chosen.
    static func isExpressible(target: String) -> Bool { NodeNaming.isExpressible(target) }

    /// The bundle policy the extension would apply to a flow of this app: `AppPolicyIndex.lookup` finds a bundle policy
    /// by `CoreIdentity.user` (bundle identifier, else the signing identifier), and bundle policies win over executable
    /// ones. So a tool without a bundle whose signing identifier equals a bundle policy's identifier (the Claude CLI
    /// next to the Claude desktop app's embedded `com.anthropic.claude-code`) belongs to that policy, not to its own row.
    static func bundlePolicy(for identity: AppIdentity, in policies: [AppPolicy]) -> AppPolicy? {
        guard let user = identity.coreUser else { return nil }
        return policies.first { policy in
            if case let .bundle(identifier, _) = policy.match { return identifier == user }
            return false
        }
    }

    /// The path pattern policy the extension would apply to a tool (AP3): patterns are tried after the bundle, the exact path and
    /// the signed identity (`AppPolicyIndex.lookup`), so a tool one of those claims is not caught, and among the patterns that match
    /// the longest wins. A tool inside an app bundle is left out: its row is the app, which spans several executables.
    static func patternPolicy(for identity: AppIdentity, in policies: [AppPolicy]) -> AppPolicy? {
        guard let path = identity.executablePath, !path.isEmpty else { return nil }
        if case .bundle = identity.kind { return nil }
        let patterns = policies.compactMap { policy in policy.pathPattern.map { (pattern: $0, policy: policy) } }
        guard !patterns.isEmpty else { return nil }
        for policy in policies {
            switch policy.match {
            case let .executable(exact): if exact == path { return nil }
            case let .signed(id, team, signedPath):
                // A verified tool is claimed by its identity; one that could not be verified by the path the policy was made at.
                if let signed = identity.signed { if signed.identifier == id, signed.team == team { return nil } }
                else if !signedPath.isEmpty, signedPath == path { return nil }
            case .bundle, .pathPattern: break
            }
        }
        let lowered = PathPattern.lowered(path)
        return patterns
            .sorted { PathPattern.isTriedBefore($0.pattern, $1.pattern) }
            .first { PathPattern.matches(loweredPattern: PathPattern.lowered($0.pattern), loweredPath: lowered) }?.policy
    }

    /// The policy that takes the app's flows into its own row: a bundle policy, else a path pattern policy; a pattern entry is
    /// its own policy's.
    static func claimingPolicy(for identity: AppIdentity, in policies: [AppPolicy]) -> AppPolicy? {
        if let pattern = identity.pathPattern { return policies.first { $0.pathPattern == pattern } }
        return bundlePolicy(for: identity, in: policies) ?? patternPolicy(for: identity, in: policies)
    }

    /// The policy that decides the app's route, whichever row shows it: the extension's order (`AppPolicyIndex.lookup`), a bundle
    /// policy, the exact path, the signed identity (the stored path when the tool could not be verified), then a path pattern.
    static func decidingPolicy(for identity: AppIdentity, in policies: [AppPolicy]) -> AppPolicy? {
        if let claiming = bundlePolicy(for: identity, in: policies) { return claiming }
        if let path = identity.executablePath, !path.isEmpty {
            if let exact = policies.first(where: { $0.match == .executable(path: path) }) { return exact }
            let signed = policies.first { policy in
                guard case let .signed(id, team, stored) = policy.match else { return false }
                if let signed = identity.signed { return signed.identifier == id && signed.team == team }
                return stored == path
            }
            if let signed { return signed }
        }
        return claimingPolicy(for: identity, in: policies)
    }

    /// What 按路径添加… / 编辑路径… does for a process (AP4).
    enum PathOffer: Equatable {
        /// The sheet opens for a new pattern starting from this executable path.
        case set(path: String)
        /// A pattern policy already takes the process: its edit sheet.
        case edit(pattern: String, name: String)

        /// Whether this is the edit of that very pattern.
        func edits(pattern: String?) -> Bool {
            if case let .edit(own, _) = self { return own == pattern }
            return false
        }

        var title: String {
            switch self {
            case .set: return String(localized: "按路径添加…")
            case .edit: return String(localized: "编辑路径…")
            }
        }
    }

    /// The path item for a process, nil where it does not belong: apps (bundle policies stay as they are, a tool inside a bundle is
    /// the app's), system tools, path entries (they have their own edit), processes without a path or with one the rule syntax
    /// cannot carry, and a tool a bundle policy takes first (a pattern would never apply to it).
    static func pathOffer(for identity: AppIdentity, in policies: [AppPolicy]) -> PathOffer? {
        guard identity.pathPattern == nil, case .commandLine = identity.kind,
              let path = identity.executablePath, !path.isEmpty, !path.contains(".app/"),
              isExpressible(.executable(path: path)), bundlePolicy(for: identity, in: policies) == nil else { return nil }
        if let policy = patternPolicy(for: identity, in: policies), let pattern = policy.pathPattern {
            return .edit(pattern: pattern, name: policy.displayName)
        }
        return .set(path: path)
    }

    /// What a policy edit for this app writes: the claiming bundle policy, else the app's own match. A tool with a verified
    /// signing identity uses it for a new policy; a path-based policy stored before stays the one that is edited.
    static func policyMatch(for identity: AppIdentity, in policies: [AppPolicy]) -> AppPolicy.Match? {
        bundlePolicy(for: identity, in: policies)?.match ?? ownMatch(for: identity, ids: Set(policies.map(\.id)))
    }

    /// A path policy stored for this path is what the row edits, whatever else exists (the extension's precedence is bundle, then
    /// path, then signed identity); otherwise the tool's own match, the signed identity when it has one.
    private static func ownMatch(for identity: AppIdentity, ids: Set<String>) -> AppPolicy.Match? {
        if let stored = identity.executableMatch, ids.contains(id(for: stored)) { return stored }
        return identity.policyMatch
    }

    /// The 连接 filter for an app: its own flows plus the flows a bundle policy claims for it.
    static func connectionFilter(for identity: AppIdentity, policies: [AppPolicy]) -> AppFilter {
        guard let policy = claimingPolicy(for: identity, in: policies) else {
            let pathPolicy = identity.executableMatch.map { match in policies.contains { $0.id == id(for: match) } } ?? false
            return AppFilter(id: identity.key, name: identity.name, signedKey: pathPolicy ? nil : identity.signed?.key)
        }
        return AppFilter(id: policy.id, name: policy.displayName, key: identity.key, policyID: policy.id)
    }

    /// Folds the stats of flows a bundle policy claims into one stat per policy, so the row, the counts, the processes
    /// and the recent connections are the policy's. The policy's own app keeps its identity (bundle path, icon); without
    /// flows of its own, the stored policy supplies it.
    static func attributed(_ stats: [FlowIndex.AppStat], policies: [AppPolicy], home homeFolder: String) -> [FlowIndex.AppStat] {
        var order: [String] = []
        var groups: [String: [FlowIndex.AppStat]] = [:]
        for stat in stats {
            let policy = claimingPolicy(for: stat.identity, in: policies)
            let group = policy?.id ?? stat.id
            if groups[group] == nil { order.append(group) }
            groups[group, default: []].append(stat)
        }
        return order.map { group in
            let members = groups[group]!
            // The stat of the policy's own app, when it has flows: it supplies the identity (bundle path, icon).
            let home = members.first { stat in
                claimingPolicy(for: stat.identity, in: policies).map { stat.identity.policyMatch.map(id(for:)) == $0.id } ?? false
            }
            guard let policy = claimingPolicy(for: members[0].identity, in: policies) else { return members[0] }
            if members.count == 1, home != nil { return members[0] }
            var merged = FlowIndex.AppStat(identity: home?.identity ?? AppIdentity(policy: policy, home: homeFolder))
            for member in members {
                merged.flows += member.flows
                merged.processes.merge(member.processes, uniquingKeysWith: +)
                merged.processIdentities.merge(member.processIdentities) { first, _ in first }
                merged.recent += member.recent
            }
            merged.recent = Array(merged.recent.sorted { $0.record.timestamp > $1.record.timestamp }.prefix(FlowIndex.recentPerApp))
            return merged
        }
    }

    /// Folds the versions of a verified tool into one stat per signing identity, so a self-updating tool is one row. A version a
    /// path policy was stored for keeps its own row (that policy covers that path only, and an edit must change exactly it); the
    /// merged row shows the newest version, its path and its flows first.
    static func mergingVersions(_ stats: [FlowIndex.AppStat], policyIDs: Set<String>) -> [FlowIndex.AppStat] {
        var order: [String] = []
        var groups: [String: [FlowIndex.AppStat]] = [:]
        for stat in stats {
            var group = stat.id
            if let signed = stat.identity.signed, case .signed? = stat.identity.policyMatch,
               !(stat.identity.executableMatch.map { policyIDs.contains(id(for: $0)) } ?? false) {
                group = signed.key
            }
            if groups[group] == nil { order.append(group) }
            groups[group, default: []].append(stat)
        }
        return order.map { group in
            let members = groups[group]!
            guard members.count > 1 else { return members[0] }
            let newest = members.max { ($0.recent.first?.record.timestamp ?? .distantPast) < ($1.recent.first?.record.timestamp ?? .distantPast) }!
            var merged = FlowIndex.AppStat(identity: newest.identity)
            for member in members {
                merged.flows += member.flows
                merged.processes.merge(member.processes, uniquingKeysWith: +)
                merged.processIdentities.merge(member.processIdentities) { first, _ in first }
                merged.recent += member.recent
            }
            merged.recent = Array(merged.recent.sorted { $0.record.timestamp > $1.record.timestamp }.prefix(FlowIndex.recentPerApp))
            return merged
        }
    }

    static func sections(stats: [FlowIndex.AppStat], policies: [AppPolicy], pending: [AppIdentity] = [],
                         missingTargets: [String] = [], query: String = "", sort: Sort = .recent, home: String = NSHomeDirectory()) -> Sections {
        let policiesByID = Dictionary(policies.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let policyIDs = Set(policiesByID.keys)
        // Executable policies for a tool a bundle policy claims never apply (the extension finds the bundle policy first).
        let claimedPaths = Set(stats.compactMap { stat in
            bundlePolicy(for: stat.identity, in: policies) == nil ? nil : stat.identity.executablePath
        })
        let stats = mergingVersions(attributed(stats, policies: policies, home: home), policyIDs: policyIDs)
        var used: Set<String> = []
        var entries: [AppEntry] = []

        func entry(_ identity: AppIdentity, stat: FlowIndex.AppStat?, policy preset: AppPolicy? = nil) -> AppEntry {
            let match = ownMatch(for: identity, ids: policyIDs).flatMap { isExpressible($0) ? $0 : nil }
            let policy = preset ?? match.flatMap { policiesByID[id(for: $0)] }
            var missing = false
            if case let .proxy(target)? = policy?.action { missing = missingTargets.contains(target) }
            return AppEntry(id: match.map(id(for:)) ?? identity.key, identity: identity, match: match, policy: policy,
                            stat: stat, targetMissing: missing)
        }

        for stat in stats {
            let item = entry(stat.identity, stat: stat)
            guard !used.contains(item.id) else { continue }
            used.insert(item.id)
            entries.append(item)
        }
        // Policies keep their app in the list without any traffic this session.
        for policy in policies where !used.contains(policy.id) {
            if case let .executable(path) = policy.match, claimedPaths.contains(path) { continue }
            used.insert(policy.id)
            entries.append(entry(AppIdentity(policy: policy, home: home), stat: nil, policy: policy))
        }
        for identity in pending {
            let item = entry(identity, stat: nil)
            guard !used.contains(item.id) else { continue }
            used.insert(item.id)
            entries.append(item)
        }

        let visible = entries.filter { $0.identity.matches(query) }
        let configured = visible.filter { $0.policy != nil || $0.stat == nil }
            .sorted { lhs, rhs in
                let order = lhs.name.localizedStandardCompare(rhs.name)
                return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
            }
        let unconfigured = visible.filter { $0.policy == nil && $0.stat != nil }
            .sorted { lhs, rhs in
                if sort == .name {
                    let order = lhs.name.localizedStandardCompare(rhs.name)
                    return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
                }
                switch (lhs.lastActivity, rhs.lastActivity) {
                case let (l?, r?) where l != r: return l > r
                case (_?, nil): return true
                case (nil, _?): return false
                default:
                    let order = lhs.name.localizedStandardCompare(rhs.name)
                    return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
                }
            }
        let others = unconfigured.filter { !$0.identity.isSystemProcess }
        let system = unconfigured.filter { $0.identity.isSystemProcess }
        return Sections(configured: configured, others: others, system: system)
    }
}

/// Pure edits of the stored policy list, so the page and the tests share one definition of what each choice does.
enum PolicyEdit {
    /// The list after choosing `choice` for the app. 跟随默认 removes the policy; the other choices create or change
    /// it and keep its other fields. Unchanged input when nothing would change or the app cannot take a policy.
    static func policies(_ policies: [AppPolicy], choosing choice: AppChoice, for entry: AppEntry,
                         defaultTarget: String) -> [AppPolicy] {
        guard let match = entry.match, entry.choices.contains(choice) else { return policies }
        let id = AppList.id(for: match)
        let action: AppPolicy.Action
        switch choice {
        case .followRules: return policies.filter { $0.id != id }
        case .direct: action = .direct
        case .block: action = .block
        case .proxy: action = .proxy(target: entry.proxyTarget ?? defaultTarget)
        }
        return set(action, in: policies, match: match, name: entry.name)
    }

    /// The list after pointing a 代理 app at another group or node.
    static func policies(_ policies: [AppPolicy], proxyTarget target: String, for entry: AppEntry) -> [AppPolicy] {
        guard let match = entry.match, !entry.isProtectedClient else { return policies }
        return set(.proxy(target: target), in: policies, match: match, name: entry.name)
    }

    /// The list after switching strict mode for a 代理 app. Unchanged for any other choice or when nothing changes.
    static func policies(_ policies: [AppPolicy], strict: Bool, for entry: AppEntry) -> [AppPolicy] {
        guard entry.offersStrictMode, let match = entry.match,
              let index = policies.firstIndex(where: { $0.id == AppList.id(for: match) }),
              policies[index].strict != strict else { return policies }
        var result = policies
        result[index].strict = strict
        return result
    }

    /// The list after editing a path entry (AP3): the same policy under another pattern and name, its choice and strict mode kept.
    /// Unchanged input when no policy has the old pattern (an entry that was only added) or another entry has the new one.
    static func policies(_ policies: [AppPolicy], replacingPattern old: String, with pattern: String, name: String) -> [AppPolicy] {
        guard let index = policies.firstIndex(where: { $0.pathPattern == old }) else { return policies }
        if pattern != old, policies.contains(where: { $0.pathPattern == pattern }) { return policies }
        var result = policies
        result[index].match = .pathPattern(pattern: pattern)
        result[index].displayName = name
        return result
    }

    /// True when every policy that is new or changed compared with `old` can be written as a core rule. A policy that
    /// was already stored is not re-judged, so one bad old entry never blocks other edits.
    static func isSavable(_ new: [AppPolicy], replacing old: [AppPolicy]) -> Bool {
        new.allSatisfy { policy in old.contains(policy) || RoutingRules.rule(for: policy) != nil }
    }

    private static func set(_ action: AppPolicy.Action, in policies: [AppPolicy], match: AppPolicy.Match,
                            name: String) -> [AppPolicy] {
        // Never offer a choice the core could not take (a comma in a node name would split the rule line).
        guard RoutingRules.rule(for: AppPolicy(match: match, displayName: name, action: action)) != nil else { return policies }
        var result = policies
        let id = AppList.id(for: match)
        if let index = result.firstIndex(where: { $0.id == id }) {
            guard result[index].action != action else { return policies }
            result[index].action = action
        } else {
            result.append(AppPolicy(match: match, displayName: name, action: action))
        }
        return result
    }
}
