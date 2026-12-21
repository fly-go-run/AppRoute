import Foundation

/// The app policies the extension enforces itself, looked up per flow. The same policies also reach the core as
/// rules (`RoutingRules.compose`); this index lets the extension decide the cases the core cannot (禁止联网 and
/// strict mode while routing is paused or the core is down) and skip the core for 直连 apps.
struct AppPolicyIndex: Equatable, Sendable {
    private var byBundle: [String: AppPolicy] = [:]
    private var byPath: [String: AppPolicy] = [:]
    /// Policies on a verified signing identity (`SignedIdentity.key`), and the same policies by the path they were made at,
    /// for a process whose signature could not be verified (see `lookup`).
    private var bySigned: [String: AppPolicy] = [:]
    private var signedByPath: [String: AppPolicy] = [:]
    /// Path patterns (AP3) with the pattern lower-cased once, longest first (`PathPattern.isTriedBefore`).
    private var patterns: [PatternEntry] = []
    private struct PatternEntry: Equatable, Sendable {
        var lowered: String
        var policy: AppPolicy
    }
    let policies: [AppPolicy]

    init(_ policies: [AppPolicy]) {
        self.policies = policies
        var bundles = false, executables = false
        for policy in policies {
            let restrictive: Bool
            switch policy.action {
            case .block: restrictive = true
            case .proxy: restrictive = policy.strict
            case .direct: restrictive = false
            }
            switch policy.match {
            case let .bundle(identifier, _):
                byBundle[identifier] = policy
                bundles = bundles || restrictive
            case let .executable(path):
                byPath[path] = policy
                executables = executables || restrictive
            case let .signed(identifier, team, path):
                // Judged like a tool: a flow without a path cannot be ruled out.
                guard let identity = SignedIdentity(identifier: identifier, team: team) else { continue }
                bySigned[identity.key] = policy
                if !path.isEmpty { signedByPath[path] = policy }
                executables = executables || restrictive
            case let .pathPattern(pattern):
                // Judged like a tool: a flow without a path cannot be ruled out. A pattern the rule generator refuses matches nothing.
                guard PathPattern.isStorable(pattern) else { continue }
                patterns.append(PatternEntry(lowered: PathPattern.lowered(pattern), policy: policy))
                executables = executables || restrictive
            }
        }
        patterns.sort { PathPattern.isTriedBefore($0.policy.pathPattern ?? "", $1.policy.pathPattern ?? "") }
        restrictiveBundles = bundles
        restrictiveExecutables = executables
    }

    enum Lookup: Equatable {
        case policy(AppPolicy)
        /// Confirmed: nothing matches and the identity was complete enough to say so.
        case none
        /// Nothing matched, but the identity lacks what a restrictive (禁止联网 or strict) policy would match on.
        case unidentified
    }

    private let restrictiveBundles: Bool
    private let restrictiveExecutables: Bool

    /// A bundle policy is matched by the identifier the core's IN-USER sees (`CoreIdentity.user`: the outer app's
    /// bundle id, so a Chrome policy covers Chrome Helper), an executable policy by the exact path. Bundle policies
    /// win, as in the generated rules (sorted by id: `bundle:` before `exec:`); then a signed identity, then path patterns.
    func lookup(_ identity: CoreIdentity) -> AppPolicy? {
        if let policy = byBundle[identity.user] { return policy }
        if !identity.processPath.isEmpty, let policy = byPath[identity.processPath] { return policy }
        if let policy = signedPolicy(for: identity) { return policy }
        return patternPolicy(for: identity)
    }

    /// The path pattern policy for the process, tried last (AP3): the longest matching pattern wins.
    private func patternPolicy(for identity: CoreIdentity) -> AppPolicy? {
        guard !patterns.isEmpty, !identity.processPath.isEmpty else { return nil }
        let path = PathPattern.lowered(identity.processPath)
        return patterns.first { PathPattern.matches(loweredPattern: $0.lowered, loweredPath: path) }?.policy
    }

    /// A policy on a signing identity (D1c). A verified process matches only its own identity, wherever the file is (a tool
    /// that updated itself to a new path keeps its policy; the same path under another team does not match). A process whose
    /// signature could not be verified (ad-hoc, unsigned, a failed lookup) falls back to the path the policy was made at, so
    /// a 禁止联网 or strict policy never lapses because verification failed; that is how `executable` policies work.
    private func signedPolicy(for identity: CoreIdentity) -> AppPolicy? {
        if let signed = identity.signed { return bySigned[signed.key] }
        if !identity.processPath.isEmpty { return signedByPath[identity.processPath] }
        return nil
    }

    /// The identity as the core must see it: when only a signed policy claims the process (no bundle and no path policy does),
    /// `user` is that policy's key, so the generated `IN-USER` rule matches the same flows `lookup` does. Any other identity is
    /// returned as it is.
    func forCore(_ identity: CoreIdentity) -> CoreIdentity {
        guard byBundle[identity.user] == nil, identity.processPath.isEmpty || byPath[identity.processPath] == nil,
              let policy = signedPolicy(for: identity), case let .signed(id, team, _) = policy.match,
              let key = SignedIdentity(identifier: id, team: team)?.key else { return identity }
        var copy = identity
        copy.user = key
        return copy
    }

    /// `lookup`, but "no match" is only "no policy" when the identity could have matched: a flow without an
    /// executable path (a CLI tool that sent UDP and exited) may belong to a restrictive executable policy, one
    /// without any bundle or signing identifier to a restrictive bundle policy. A nil identity knows neither.
    /// A strict 代理 policy is restrictive whatever its target: one whose target is missing is closed like 禁止联网, and a
    /// non-strict one follows the fallback order (R1), so it needs no identity to be told apart.
    func resolve(_ identity: CoreIdentity?) -> Lookup {
        if let identity, let policy = lookup(identity) { return .policy(policy) }
        if restrictiveExecutables, identity?.processPath.isEmpty ?? true { return .unidentified }
        if restrictiveBundles, identity?.user.isEmpty ?? true { return .unidentified }
        return .none
    }

    /// The 代理 policies whose target the core reports as missing (R1), in policy order. `strict` says what the app gets: closed
    /// (strict) or the fallback order, 自动选择 then DIRECT (non-strict). Data for the problem report (ST1); no flow decision
    /// reads the list, `Snapshot.decide` reads the strict ones through `FlowDecision`'s `targetMissing`.
    func targetGone(missingTargets: Set<String>) -> [TargetGone] {
        policies.compactMap { policy in
            guard case let .proxy(target) = policy.action, missingTargets.contains(target) else { return nil }
            return TargetGone(policy: policy, target: target)
        }
    }
}

/// An app policy whose target no longer exists.
struct TargetGone: Equatable, Sendable {
    var policy: AppPolicy
    var target: String
    /// Strict apps stay closed; a non-strict one has moved to 自动选择 (then DIRECT).
    var blocksTraffic: Bool { policy.strict }
}

/// Everything the extension knows about how to treat new flows; shared between the flow callbacks and the app
/// message queue, hence the lock.
final class RoutingState: @unchecked Sendable {
    struct Snapshot: Sendable {
        var index: AppPolicyIndex
        var paused: Bool
        var coreRunning: Bool
        /// The core's start has not returned yet (it holds the core's lock, so nothing may call into the core): app
        /// messages are answered from this state and routing updates wait in `Pending` for the switch-on.
        var coreStarting: Bool = false
        /// Policy targets the core reports as missing (replaced on every successful start, reload and node update).
        var missingTargets: Set<String> = []
        /// Redacted, fixed-template reason the core is not running (nil while it runs or before the first start).
        var coreError: String? = nil
        /// Profile groups without members, as the core's last start or apply reported them (names: private). Display
        /// only: a policy that targets one is blocked by the core itself, so no flow decision reads this.
        var groupIssues: Set<String> = []
        /// The built-in Tailscale switch, as the profile the extension was given says. With it on, flows to the tailnet's addresses are
        /// closed while the core cannot take flows (`FlowDecision`, `tailnetDestination`).
        var tailscale: Bool = false
        /// 仅 Tailscale (TS5), as the profile the extension was given says: only the tailnet's flows go to the core, every other flow
        /// goes back to the system whatever its app's policy is (AppRoute is off for them, like a stopped extension).
        var tailscaleOnly: Bool = false
        /// The owner's intranet suffixes (IN1), as the profile the extension was given says. The DNS proxy forwards those names
        /// (with the built-in ones) instead of answering with a fake.
        var intranetDomains: [String] = []
        /// Counts changes of the policies and the missing targets, so a flow that was decided just before such a
        /// change can notice it before it registers (see `LiveFlowRegistry`).
        var generation: UInt64 = 0

        var routing: FlowDecision.Routing {
            if !coreRunning { return .coreUnavailable }
            return paused ? .paused : .active
        }

        /// The policy that applies to the identity, nil for 跟随默认 and for an unidentifiable flow.
        func policy(for identity: CoreIdentity?) -> AppPolicy? {
            if case let .policy(found) = index.resolve(identity) { return found }
            return nil
        }

        /// The policies whose target is gone (R1): strict ones are closed, non-strict ones follow the fallback order.
        var targetGone: [TargetGone] { index.targetGone(missingTargets: missingTargets) }

        /// The decision for one flow under this snapshot, or under `routing` when the caller knows better (the core
        /// refused the flow, so decide again as if it were unavailable).
        func decide(identity: CoreIdentity?, transport: FlowDecision.Transport, ownProcess: Bool,
                    routing: FlowDecision.Routing? = nil, hostname: String? = nil,
                    fakeIPDestination: Bool = false, tailnetDestination: Bool = false,
                    localNetwork: Bool = false, linkScopedLocal: Bool = false,
                    systemResolver: Bool = false, ruleDirect: Bool = false,
                    allowNativeUDP: Bool = false) -> FlowDecision.Verdict {
            let resolved: AppPolicyIndex.Lookup = ownProcess ? .none : index.resolve(identity)
            return decide(resolved: resolved, identity: identity, transport: transport, ownProcess: ownProcess,
                          routing: routing, hostname: hostname, fakeIPDestination: fakeIPDestination,
                          tailnetDestination: tailnetDestination, localNetwork: localNetwork,
                          linkScopedLocal: linkScopedLocal, systemResolver: systemResolver, ruleDirect: ruleDirect, allowNativeUDP: allowNativeUDP)
        }

        /// Variant of `decide` taking a pre-resolved `AppPolicyIndex.Lookup` so callers that inspect the app's policy
        /// or re-evaluate BP1/BP2 on the same snapshot do not repeat `index.resolve`.
        func decide(resolved: AppPolicyIndex.Lookup, identity: CoreIdentity?, transport: FlowDecision.Transport,
                    ownProcess: Bool, routing: FlowDecision.Routing? = nil, hostname: String? = nil,
                    fakeIPDestination: Bool = false, tailnetDestination: Bool = false,
                    localNetwork: Bool = false, linkScopedLocal: Bool = false,
                    systemResolver: Bool = false, ruleDirect: Bool = false,
                    allowNativeUDP: Bool = false) -> FlowDecision.Verdict {
            var policy: AppPolicy?
            var unverified = false
            if !ownProcess {
                switch resolved {
                case let .policy(found): policy = found
                case .none: break
                case .unidentified: unverified = true
                }
            }
            // NE hands back the entire socket, including all future destinations.
            // Only explicit app-wide consent qualifies. Never infer it from a rule,
            // or allow it when a subsequent packet might require a special route.
            if allowNativeUDP, transport == .udp, policy?.usesNativeUDP == true,
               !tailscale, !tailscaleOnly, !fakeIPDestination, !tailnetDestination,
               !systemResolver, identity?.isSystemResolver != true, identity?.isProtectedTunnel != true {
                return .init(action: .direct, handling: .direct, reason: FlowReason.nativeUDP)
            }
            // Only a strict app is closed for a missing target; a non-strict one reaches the core, whose rule for it falls back to
            // 自动选择 and then DIRECT (R1).
            var missing = false
            if case let .proxy(target)? = policy?.action, policy?.strict == true { missing = missingTargets.contains(target) }
            return FlowDecision.decide(policy: policy?.action, strict: policy?.strict ?? false, routing: routing ?? self.routing,
                                       transport: transport, ownProcess: ownProcess,
                                       identityUnverified: unverified, targetMissing: missing, hostname: hostname,
                                       captiveAssistant: identity?.isCaptiveAssistant ?? false,
                                       fakeIPDestination: fakeIPDestination, tailnetDestination: tailscale && tailnetDestination,
                                       protectedClient: identity?.isProtectedTunnel ?? false, localNetwork: localNetwork,
                                       linkScopedLocal: linkScopedLocal, tailscaleOnly: tailscaleOnly,
                                       systemResolver: systemResolver, ruleDirect: ruleDirect)
        }
    }

    /// The latest rules, policies, share links and routing profile delivered while the core was starting; the core still
    /// holds the ones it started with, so they are applied before routing is switched on (`CoreSwitchOn`). Each field
    /// is replaced by the newest message that carries it (`applyConfiguration` carries all four).
    struct Pending: Equatable, Sendable {
        var policies: [AppPolicy]?
        var userRules: String?
        /// The outbound mode that goes with `userRules` (every message that carries rules carries it); nil = 规则.
        var mode: OutboundMode?
        var shareLinks: String?
        /// The `RoutingProfile` JSON as stored; "" = no profile.
        var profile: String?
        /// The subscription URLs (`CoreConfigurationKey.secretURLs`); a change alone is enough for a full apply.
        var secretURLs: [String: String]?
        var isEmpty: Bool { policies == nil && shareLinks == nil && profile == nil && secretURLs == nil }
    }

    private let lock = NSLock()
    private var state: Snapshot
    private var pending = Pending()
    private var startWaiters: [@Sendable () -> Void] = []

    init(policies: [AppPolicy] = [], paused: Bool = false, coreRunning: Bool = false, missingTargets: [String] = []) {
        state = Snapshot(index: AppPolicyIndex(policies), paused: paused, coreRunning: coreRunning,
                         missingTargets: Set(missingTargets))
    }

    var snapshot: Snapshot {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    func setPolicies(_ policies: [AppPolicy]) {
        _ = update(policies: policies)
    }

    func setMissingTargets(_ targets: [String]) {
        _ = update(missingTargets: targets)
    }

    /// Replaces the policies and/or the missing targets in one step and returns the snapshots before and after, so
    /// the caller can close the live flows whose decision changed.
    @discardableResult
    func update(policies: [AppPolicy]? = nil, missingTargets: [String]? = nil) -> (old: Snapshot, new: Snapshot) {
        lock.lock()
        defer { lock.unlock() }
        let old = state
        if let policies { state.index = AppPolicyIndex(policies) }
        if let missingTargets { state.missingTargets = Set(missingTargets) }
        state.generation &+= 1
        return (old, state)
    }

    func setTailscale(_ on: Bool) {
        lock.lock()
        state.tailscale = on
        lock.unlock()
    }

    /// The Tailscale switch, 仅 Tailscale and the intranet suffixes from the profile JSON the extension was given. Returns the
    /// snapshots before and after, so the caller can end the live flows whose decision changed.
    @discardableResult
    func setProfile(_ profile: String?) -> (old: Snapshot, new: Snapshot) {
        lock.lock()
        defer { lock.unlock() }
        let old = state
        state.tailscale = TailscaleSwitch.isOn(profile: profile)
        state.tailscaleOnly = TailscaleSwitch.isOnly(profile: profile)
        state.intranetDomains = IntranetDomains.user(profile: profile)
        if state.tailscaleOnly != old.tailscaleOnly { state.generation &+= 1 }
        return (old, state)
    }

    func setIntranetDomains(_ domains: [String]) {
        lock.lock()
        state.intranetDomains = domains
        lock.unlock()
    }

    func setPaused(_ paused: Bool) {
        lock.lock()
        state.paused = paused
        lock.unlock()
    }

    func setCoreRunning(_ running: Bool) {
        lock.lock()
        state.coreRunning = running
        lock.unlock()
    }

    func setCoreStarting(_ starting: Bool) {
        lock.lock()
        state.coreStarting = starting
        // Every way a start ends (up, failed, cancelled, the proxy stopping) comes through here with the running flag already
        // set, so whoever waited sees the state the start left.
        let waiters = starting ? [] : startWaiters
        if !starting { startWaiters = [] }
        lock.unlock()
        waiters.forEach { $0() }
    }

    /// Runs `work` once, when the core's start ends (`setCoreStarting(false)`), or at once when none is in progress. The check
    /// and the registration are one step, so a start that ends in between cannot be missed. `work` may run on any thread.
    func whenStartEnds(_ work: @escaping @Sendable () -> Void) {
        lock.lock()
        guard state.coreStarting else { lock.unlock(); return work() }
        startWaiters.append(work)
        lock.unlock()
    }

    func setPendingRouting(policies: [AppPolicy], userRules: String, mode: OutboundMode? = nil) {
        lock.lock()
        pending.policies = policies
        pending.userRules = userRules
        pending.mode = mode
        lock.unlock()
    }

    func setPendingNodes(shareLinks: String) {
        lock.lock()
        pending.shareLinks = shareLinks
        lock.unlock()
    }

    func setPendingProfile(_ profile: String) {
        lock.lock()
        pending.profile = profile
        lock.unlock()
    }

    func setPendingSecretURLs(_ urls: [String: String]) {
        lock.lock()
        pending.secretURLs = urls
        lock.unlock()
    }

    /// `applyConfiguration` during the start: nodes, rules, policies and profile together (and the subscription URLs when
    /// the message carried them; nil keeps what an earlier message left).
    func setPendingConfiguration(policies: [AppPolicy], userRules: String, shareLinks: String, profile: String,
                                 secretURLs: [String: String]? = nil, mode: OutboundMode? = nil) {
        lock.lock()
        pending.policies = policies
        pending.userRules = userRules
        pending.mode = mode
        pending.shareLinks = shareLinks
        pending.profile = profile
        if let secretURLs { pending.secretURLs = secretURLs }
        lock.unlock()
    }

    /// Returns what arrived during the start and clears it.
    func takePending() -> Pending {
        lock.lock()
        defer { lock.unlock() }
        let taken = pending
        pending = Pending()
        return taken
    }

    func setGroupIssues(_ groups: [String]) {
        lock.lock()
        state.groupIssues = Set(groups)
        lock.unlock()
    }

    func setCoreError(_ message: String?) {
        lock.lock()
        state.coreError = message
        lock.unlock()
    }

    /// The decision for one flow under the current state, or under `routing` when the caller knows better.
    func decide(identity: CoreIdentity?, transport: FlowDecision.Transport, ownProcess: Bool,
                routing: FlowDecision.Routing? = nil, hostname: String? = nil,
                fakeIPDestination: Bool = false, tailnetDestination: Bool = false,
                localNetwork: Bool = false, systemResolver: Bool = false) -> FlowDecision.Verdict {
        snapshot.decide(identity: identity, transport: transport, ownProcess: ownProcess,
                        routing: routing, hostname: hostname, fakeIPDestination: fakeIPDestination,
                        tailnetDestination: tailnetDestination, localNetwork: localNetwork, systemResolver: systemResolver)
    }
}
