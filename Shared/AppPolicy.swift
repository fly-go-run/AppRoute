import Foundation

/// A per-app routing choice made on the 应用 page. "跟随默认" is the absence of a policy.
/// App policies always win over rule sets and the outbound mode (docs/design/IA.md).
struct AppPolicy: Hashable, Identifiable, Sendable {
    enum Match: Codable, Hashable, Sendable {
        /// An app bundle; matched by bundle identifier, which the extension sends to the core as `InUser`
        /// (outer bundle id for helpers, so a Chrome policy covers Chrome Helper).
        case bundle(identifier: String, path: String)
        /// A command-line tool without a bundle; matched by its full executable path.
        case executable(path: String)
        /// A command-line tool without a bundle, matched by its verified signing identity (`SignedIdentity`), so an update
        /// that moves the file keeps the policy. `path` is only for the name and icon. New selections of a signed tool use
        /// this; stored `executable` policies keep working as they are.
        case signed(identifier: String, team: String, path: String)
        /// Tools matched by their executable path against a pattern (AP3, `PathPattern`): a folder whose name changes with
        /// every version, a one-file bundle unpacked to a fresh folder on every run. Tried after every other kind.
        case pathPattern(pattern: String)
    }

    enum Action: Codable, Hashable, Sendable {
        case direct
        /// A policy group or a single node, by name.
        case proxy(target: String)
        case block
    }

    var match: Match
    var displayName: String
    var action: Action
    /// Strict mode (fail closed when the proxy is unavailable); only meaningful for `.proxy`. The extension
    /// enforces it (`FlowDecision`) and `RoutingRules.compose` leaves such a policy without a direct fallback.
    var strict: Bool = false

    var id: String {
        switch match {
        case let .bundle(identifier, _): return "bundle:" + identifier
        case let .executable(path): return "exec:" + path
        case let .signed(identifier, team, _): return "signed:" + team + ":" + identifier
        // Sorts after the other kinds, as the pattern rules come after the other policy rules.
        case let .pathPattern(pattern): return "zpattern:" + pattern
        }
    }

    /// The pattern of a `.pathPattern` policy.
    var pathPattern: String? {
        if case let .pathPattern(pattern) = match { return pattern }
        return nil
    }
}

/// Stored form (docs/specs/D1-startup-coexistence.md, D1c). An extension from before signed identities decodes the whole policy
/// array element by element and drops the array when one element does not decode, which would lose every block and strict
/// policy. So a `.signed` match is written as the `executable` match at its path (what that extension reads, path-based like an
/// unverified tool) plus a `signedIdentity` sibling it ignores; everything else is written exactly as before. A `.pathPattern`
/// (AP3) is written the same way: the `executable` match at the pattern plus a `pathPattern: true` sibling. An extension from
/// before reads an exact path with a `*` in it, which no process has: the policy matches nothing there, nothing fails to decode.
extension AppPolicy: Codable {
    private enum CodingKeys: String, CodingKey { case match, displayName, action, strict, signedIdentity, pathPattern }
    private struct StoredSignedIdentity: Codable { var identifier: String; var team: String }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if case let .signed(identifier, team, path) = match {
            try container.encode(Match.executable(path: path), forKey: .match)
            try container.encode(StoredSignedIdentity(identifier: identifier, team: team), forKey: .signedIdentity)
        } else if case let .pathPattern(pattern) = match {
            try container.encode(Match.executable(path: pattern), forKey: .match)
            try container.encode(true, forKey: .pathPattern)
        } else {
            try container.encode(match, forKey: .match)
        }
        try container.encode(displayName, forKey: .displayName)
        try container.encode(action, forKey: .action)
        try container.encode(strict, forKey: .strict)
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        var match = try container.decode(Match.self, forKey: .match)
        if case let .executable(path) = match,
           let stored = try container.decodeIfPresent(StoredSignedIdentity.self, forKey: .signedIdentity) {
            match = .signed(identifier: stored.identifier, team: stored.team, path: path)
        } else if case let .executable(path) = match, try container.decodeIfPresent(Bool.self, forKey: .pathPattern) == true {
            match = .pathPattern(pattern: path)
        }
        self.match = match
        displayName = try container.decode(String.self, forKey: .displayName)
        action = try container.decode(Action.self, forKey: .action)
        strict = try container.decode(Bool.self, forKey: .strict)
        normalizeProtectedClient()
    }

    /// 代理 is not a choice for a proxy client with a tunnel of its own (`ProtectedClient`), so one stored before that, or
    /// restored from a backup, becomes 直连 when it is read: no hidden state is left to read as 代理 elsewhere. A strict one
    /// stays as stored: the bundle identifier alone is no proof of who is asking, and a strict policy fails closed.
    mutating func normalizeProtectedClient() {
        guard case .proxy = action, !strict, case let .bundle(identifier, _) = match,
              ProtectedClient.isClientApp(bundleIdentifier: identifier) else { return }
        action = .direct
    }
}

extension CoreConfigurationKey {
    /// String. JSON-encoded `[AppPolicy]` (`AppPolicyCoding`). Absent or empty = no app policies.
    static let appPolicies = "appPolicies"
    /// Bool. Routing paused (the 开关 is off) — survives an extension restart. Absent = false.
    static let routingPaused = "routingPaused"
}

enum AppPolicyCoding {
    static func encode(_ policies: [AppPolicy]) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(policies) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }

    static func decode(_ string: String?) -> [AppPolicy] {
        guard let string, !string.isEmpty, let data = string.data(using: .utf8) else { return [] }
        return (try? JSONDecoder().decode([AppPolicy].self, from: data)) ?? []
    }
}

/// The outbound mode (docs/specs/UX8-outbound-mode-and-home.md): the default for every app without a policy. It replaces only
/// the user rules area, so the Tailscale, local-network, app-policy, captive and system blocks and the extension's own
/// decisions stay above it in every mode, and the core's own `mode` stays `rule`.
enum OutboundMode: String, Codable, Sendable, CaseIterable {
    case rule, global, direct

    /// The rules text the extension composes with, from the stored rules: 规则 passes them unchanged (the stored text is
    /// never rewritten); 全局 and 直连 replace them with one `MATCH` in a generated block, which the core recognises.
    func rules(stored: String) -> String {
        switch self {
        case .rule: return stored
        case .global: return Self.block(match: ProxyDefaults.matchGlobal)
        case .direct: return Self.block(match: ProxyDefaults.matchDirect)
        }
    }

    /// Markers around the generated block; keep both identical to the core's.
    static let blockHeader = "# 出站模式（由 Rabbo 生成）"
    static let blockFooter = "# 出站模式结束"

    private static func block(match: String) -> String { [blockHeader, match, blockFooter].joined(separator: "\n") }
}

extension CoreConfigurationKey {
    /// String (`OutboundMode.rawValue`). Written only when not `rule`; absent = `rule`.
    static let outboundMode = "outboundMode"
}

/// Turns app policies into rule lines placed before the user's rules.
enum RoutingRules {
    /// Rule targets the core understands for the non-proxy actions.
    static let direct = "DIRECT"
    static let reject = "REJECT"

    /// Appended to the target of a non-strict 代理 policy: the core then routes it through a hidden `fallback` group
    /// [<target>, 自动选择, DIRECT] ([自动选择, DIRECT] when the target is 自动选择), so a dead node falls back to another node, then direct, within one health-check interval. A strict policy's
    /// target stays plain (no way out to DIRECT). The core recognises the suffix;
    /// keep both identical. The app hides groups with this suffix from its group lists.
    static let fallbackSuffix = " · 可回退"

    /// One rule line per policy, or nil when the policy cannot be expressed safely
    /// (a comma or newline in a value would break the rule syntax).
    static func rule(for policy: AppPolicy) -> String? {
        let target: String
        switch policy.action {
        case .direct: target = direct
        case .block: target = reject
        case let .proxy(name): target = policy.strict || name.isEmpty ? name : name + fallbackSuffix
        }
        let (type, value): (String, String)
        switch policy.match {
        case let .bundle(identifier, _): (type, value) = ("IN-USER", identifier)
        case let .executable(path): (type, value) = ("PROCESS-PATH", path)
        // The core sees `CoreIdentity.user` = the identity's key for a verified tool no bundle policy claims.
        case let .signed(identifier, team, _):
            guard let identity = SignedIdentity(identifier: identifier, team: team) else { return nil }
            (type, value) = ("IN-USER", identity.key)
        case let .pathPattern(pattern):
            guard PathPattern.isStorable(pattern) else { return nil }
            (type, value) = ("PROCESS-PATH-WILDCARD", pattern)
        }
        // The core's internal fallback groups are named with the suffix: a stored target ending with it could point
        // a strict policy at such a group (a way out to DIRECT) or double-suffix into a missing target. Inexpressible.
        if case let .proxy(name) = policy.action, name.hasSuffix(fallbackSuffix) { return nil }
        let unsafe = CharacterSet(charactersIn: ",\n\r")
        guard !value.isEmpty, !target.isEmpty,
              value.rangeOfCharacter(from: unsafe) == nil, target.rangeOfCharacter(from: unsafe) == nil
        else { return nil }
        return "\(type),\(value),\(target)"
    }

    /// Markers around the generated policy rules. The core treats
    /// only the lines between them as policy rules (an unknown target there becomes REJECT); keep both pairs identical.
    static let policyHeader = "# 应用策略（由 Rabbo 生成）"
    static let policyFooter = "# 应用策略结束"

    /// App policy rules first (sorted by id for a stable order) between the two markers, then the user's rules area: the
    /// stored rules unchanged in 规则, the mode's single `MATCH` in 全局 and 直连. Path patterns come after every other policy,
    /// longest first, the order `AppPolicyIndex.lookup` tries them in, so the core picks the policy the extension does.
    static func compose(policies: [AppPolicy], userRules: String, mode: OutboundMode = .rule) -> String {
        let area = mode.rules(stored: userRules)
        let others = policies.filter { $0.pathPattern == nil }.sorted { $0.id < $1.id }
        let patterns = policies.filter { $0.pathPattern != nil }.sorted { PathPattern.isTriedBefore($0.pathPattern!, $1.pathPattern!) }
        let policyLines = (others + patterns).compactMap(rule(for:))
        guard !policyLines.isEmpty else { return area }
        return ([policyHeader] + policyLines + [policyFooter]).joined(separator: "\n") + "\n" + area
    }
}

/// App → extension messages over `NETunnelProviderSession.sendProviderMessage`.
enum ProviderMessage: Codable, Sendable {
    /// Apply new app policies and rules to the running core without dropping existing connections.
    /// The app saves the same values into the provider configuration first, so a restart sees them too.
    /// `mode` (`OutboundMode`) is the default for apps without a policy; nil from an older app = 规则.
    case applyRouting(appPolicies: [AppPolicy], rules: String, mode: OutboundMode? = nil)
    /// Pause or resume routing. Paused: non-strict apps go direct, 禁止联网 and strict-mode apps stay
    /// closed, the core keeps running for an instant resume. The app also saves `routingPaused`.
    case setRoutingPaused(Bool)
    /// Replace the imported nodes in place (unchanged nodes keep their objects, connections and the selector
    /// choices); the app saves the same share links into the provider configuration first.
    case applyNodes(shareLinks: String)
    /// Replace nodes, rules and the routing profile in one validated step (`RabboCoreApply`) together with the
    /// app policies. `profile` is the `RoutingProfile` JSON as stored (empty = none). Sent whenever the profile
    /// changes, or nodes and rules change together; a single nodes or rules change keeps its own message.
    /// `secretURLs` (`CoreConfigurationKey.secretURLs`, subscription URLs by id) replaces the core's; nil keeps the ones it
    /// has (an older app). Contains secrets: never log the message or its encoded body.
    case applyConfiguration(shareLinks: String, rules: String, profile: String, appPolicies: [AppPolicy], secretURLs: [String: String]? = nil,
                            mode: OutboundMode? = nil)
    /// Ask for the extension's runtime state (reply carries `status`).
    case queryStatus
    /// Restart only the embedded core, keeping flow capture and enforcement active.
    case retryCore(CoreRetryRequest)
    /// Refresh one subscription now (`RabboCoreRefreshSubscription`); the reply's error is `subscription <id>: <reason>`.
    case refreshSubscription(id: String)
    /// Read a Clash configuration (`RabboCoreAnalyzeClash`, IMP1): pure, needs no running core. The reply's `payload` is the
    /// analysis JSON, which holds secrets (node passwords, URLs with tokens). Contains secrets: never log the message.
    case analyzeClash(yaml: String, localID: String)
    /// Download a rule set the owner is about to add (`RabboCoreProbeRuleSet`, RS1) and say what it is; the reply's `payload` is the
    /// `RuleSetProbe` JSON. `behavior` and `format` are the owner's corrections (nil = detect). Contains an address that may carry a
    /// token: never log the message.
    case probeRuleSet(url: String, behavior: String?, format: String?)
    /// The built-in Tailscale node's full status (peers, and the login link while one is pending) in the reply's `tailscale`.
    case tailscaleStatus
    /// Start an interactive login; the link comes with the next `tailscaleStatus`.
    case tailscaleLogin
    /// Log the device out of the tailnet.
    case tailscaleLogout
    /// Drop and re-establish the node's control connection.
    case tailscaleReconnect
    /// Where a flow to this destination would go (RT1): decided like a real flow, nothing dialled or recorded. The reply's
    /// `preview` carries the answer. Contains the host the user typed: never log the message.
    case previewRoute(RoutePreviewRequest)
    /// Goes to a TCP destination once along the route the extension decides for that app and says which step failed (DG1). The
    /// reply's `diagnosis` carries the answer. A real network action through the app's own exit, never DIRECT as a fallback.
    /// Contains the host the user typed: never log the message.
    case diagnose(RoutePreviewRequest)
    /// Test share links that are in no configuration (NT1, the add sheet's 测试): the core builds an outbound for each outside the
    /// running configuration, measures it and closes it. The reply's `nodeTests` has one result per link. Contains credentials:
    /// never log the message or its encoded body.
    case testNodes(links: [String])
    /// What a configuration would change (AG1 dry run): compiled beside the one in effect and thrown away, nothing published,
    /// saved, downloaded or dialled. The reply's `candidate` has the answer. Contains credentials: never log the message.
    case previewCandidate(CandidateRequest)
}

/// What the extension is actually doing, so the UI never claims more than is true.
struct ExtensionRuntimeStatus: Codable, Sendable, Equatable {
    /// `coreError` when a start found no node to run on. Sent as they are and compared by the app, which has its own words.
    static let noUsableNode = "没有可用的节点"
    static let subscriptionUnavailable = "订阅下载失败，暂无可用节点"

    var coreRunning: Bool
    var paused: Bool
    /// Redacted reason when the core is not running (never share links or rule text).
    var coreError: String?
    var missingTargets: [String] = []
    /// Optional for compatibility with replies from an older extension.
    var coreStarting: Bool? = nil
    /// Profile groups that ended up without members (hidden, and a policy that targets one is blocked), as the core's
    /// last apply or start reported them. Group names are the user's: private. nil from an extension that predates it.
    var groupIssues: [String]? = nil
    /// Rule sets whose last download or parse failed (set name -> `download` | `parse`); nil when none, or from an
    /// extension that predates it. The sets' sources are never part of it.
    var ruleSetErrors: [String: String]? = nil
    /// The core's subscriptions: node counts, usage, last update and last failure kind, and the node names and protocols (never
    /// a URL or a server). nil when the core cannot be asked (starting, down) or from an extension that predates it.
    var subscriptions: [SubscriptionState]? = nil
    /// The built-in Tailscale node, as a summary (no peers, never the login link). nil when the core has none, cannot be asked, or
    /// from an extension that predates it.
    var tailscale: TailscaleStatus? = nil
    /// Build of the process answering the message, not just the extension registered with sysextd.
    /// Older extensions omit it; configuration delivery waits for the embedded build to answer.
    var extensionBuild: String? = nil
    /// How the Mac's network looks to the extension, for the app's problem line and notifications (ST1). nil: unknown (an extension
    /// that predates it); the app then claims nothing about the network.
    var network: ExtensionNetworkState? = nil
    /// Today's bytes through the core (OV1b). nil: unknown (core not running, or an extension that predates the counter).
    var traffic: TrafficToday? = nil
    /// The core's V2 summary line (counts and option names only), for the diagnostics bundle. nil: core not running, or an
    /// extension that predates it. Not shown anywhere in the UI.
    var v2Summary: String? = nil
    /// 仅 Tailscale (TS5): the extension runs for the tailnet node alone and hands every other flow back to the system. To the app
    /// Rabbo is then off. nil: not in that mode, or an extension that predates it.
    var tailscaleOnly: Bool? = nil
    /// Saving the fake-IP pool to disk is failing (a full disk, a read-only home): the mappings are lost at the next restart. nil: all well
    /// or unknown (an extension that predates it).
    var fakeIPPersistFailing: Bool? = nil

    func withTailscaleOnly(_ on: Bool) -> ExtensionRuntimeStatus {
        var copy = self
        copy.tailscaleOnly = on ? true : nil
        return copy
    }

    /// The status without the fast-moving counter: what the app compares and publishes as the extension's state.
    var withoutTraffic: ExtensionRuntimeStatus {
        var copy = self
        copy.traffic = nil
        return copy
    }
}

/// The Mac's network as the extension sees it. The app reads it only to decide which problem to name; it never routes on it.
enum ExtensionNetworkState: String, Codable, Sendable, Equatable {
    case online
    /// No usable interface.
    case offline
    /// The Mac is going to sleep or has just woken.
    case asleep
    /// A path change is being settled.
    case checking
    /// Connected, but the internet is not reachable.
    case noInternet
    /// A captive portal wants a login.
    case needsLogin
}


struct ProviderReply: Codable, Sendable {
    var ok: Bool
    /// Human-readable error (no share links), when `ok` is false.
    var error: String?
    /// Policies whose target no longer exists; the core routes them to REJECT (fail closed).
    var missingTargets: [String] = []
    /// Set for `queryStatus` (and may be set on other replies).
    /// Fixed public category of a failure or a queued update (`CoreErrorCategory`), for the extension's log. Never core text.
    var category: String? = nil
    var status: ExtensionRuntimeStatus? = nil
    /// The result of `analyzeClash` (JSON). Secret: only the app that asked reads it.
    var payload: String? = nil
    /// The Tailscale messages' answer: the full status of the node. Holds the login link while one is pending (a secret).
    var tailscale: TailscaleStatus? = nil
    /// The answer to `previewRoute` (RT1); nil for every other message. Holds the previewed host's route: never logged.
    var preview: RoutePreviewResult? = nil
    /// The answer to `diagnose` (DG1); nil for every other message. Holds the diagnosed host's route: never logged.
    var diagnosis: DiagnosisResult? = nil
    /// The answer to `testNodes` (NT1): one result per link, by index; nil for every other message.
    var nodeTests: [NodeTestResult]? = nil
    /// The answer to `previewCandidate` (AG1); nil for every other message. Holds hosts of recent connections: never logged.
    var candidate: CandidatePreview? = nil
}

/// Contains credentials; never log the request or its encoded body.
struct CoreRetryRequest: Codable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    var shareLinks: String
    var rules: String
    var appPolicies: [AppPolicy]
    /// The `RoutingProfile` JSON as stored ("" = none). The extension's own provider configuration is as old as its
    /// start, so a retry must carry the profile like it carries the nodes and rules. nil from an older app: unchanged.
    var profile: String? = nil
    /// Subscription URLs by id (`CoreConfigurationKey.secretURLs`); nil from an older app: unchanged.
    var secretURLs: [String: String]? = nil
    /// The outbound mode; nil from an older app = 规则.
    var mode: OutboundMode? = nil
    var description: String { "CoreRetryRequest(<redacted>)" }
    var debugDescription: String { description }
}
