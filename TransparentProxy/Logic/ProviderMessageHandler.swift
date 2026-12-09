import Foundation

/// Turns a core error message into text that is safe to log and show. The core already reports rule errors by line
/// number only ("rule on line N is invalid"), because mihomo's own errors quote the rule line, which could hold a
/// pasted credential. This is the second guard: only fixed templates are ever produced, never the original text.
enum CoreErrorRedactor {
    static func userMessage(for coreMessage: String) -> String {
        if let line = ruleLine(in: coreMessage) { return "第 \(line) 行规则无效" }
        return "规则未能应用"
    }

    /// A failed node update: the core's text can quote a share link (a credential), so nothing of it is kept.
    static let nodeUpdateMessage = "节点未能更新"

    /// A failed one-shot apply (nodes, rules and profile): a rule line number or a fixed text. The core's text can
    /// quote a share link or a rule-set URL, so nothing else of it is kept.
    static func configurationMessage(for coreMessage: String) -> String {
        if let line = ruleLine(in: coreMessage) { return "第 \(line) 行规则无效" }
        // A subscription that could not be fetched (SUB1): the core's reason is a fixed sentence without a URL or content;
        // it goes through as its canonical form, which the app turns into text with the subscription's name.
        if let subscription = SubscriptionFailure.redacted(coreMessage) { return subscription }
        // A rule set that could not be downloaded or read (IMP1): its name and a canonical reason, never the URL.
        if let ruleSet = RuleSetFailure.redacted(coreMessage) { return ruleSet }
        return "配置未能应用"
    }

    /// The core's own start error, for the status reply: a rule-line number or a fixed text.
    static func statusMessage(for coreMessage: String) -> String {
        if let line = ruleLine(in: coreMessage) { return "第 \(line) 行规则无效" }
        return "内核未能启动"
    }

    static func ruleLine(in message: String) -> Int? {
        guard let range = message.range(of: #"rule on line (\d{1,6}) is invalid"#, options: .regularExpression) else { return nil }
        let digits = message[range].filter(\.isNumber)
        return Int(digits)
    }
}

/// What `AppRouteCoreStatus()` reports (H1a: a small JSON with `running` and the last start error, already redacted).
/// Decoded tolerantly; the text is still run through `CoreErrorRedactor.statusMessage` before it leaves the extension.
struct CoreStatusReport: Decodable, Equatable, Sendable {
    var running: Bool
    var error: String?
    /// Rule sets whose last download or parse failed: set name -> `download` | `parse` (a fixed kind, never the URL or core text).
    var ruleSetErrors: [String: String] = [:]
    /// The subscriptions as the core reports them (sanitized: fixed kinds and reasons, node names and protocols only).
    var subscriptions: [SubscriptionState] = []
    /// The built-in Tailscale node's summary, as the core reports it; never carries peers or the login link here.
    var tailscale: TailscaleStatus?
    /// The network state the core reports (`online`, `offline`, `asleep`, `checking`, `noInternet`, `needsLogin`); nil when
    /// absent or not one of those.
    var network: ExtensionNetworkState?
    /// Today's bytes through the core; nil when absent or malformed (unknown, never 0).
    var traffic: TrafficToday?
    /// The core's content-free V2 summary line (counts and option names, no node name or server); nil when absent or empty.
    var v2Summary: String?
    /// The core cannot save the fake-IP pool; false when absent.
    var fakeIPPersistFailing = false

    private enum Keys: String, CodingKey { case running, error, lastError, ruleSets, subscriptions, tailscale, network, traffic, v2, fakeIPPersistFailing }
    private struct RuleSet: Decodable { var name: String; var error: String? }

    init(running: Bool, error: String? = nil, ruleSetErrors: [String: String] = [:], subscriptions: [SubscriptionState] = [],
         tailscale: TailscaleStatus? = nil, network: ExtensionNetworkState? = nil, traffic: TrafficToday? = nil,
         v2Summary: String? = nil, fakeIPPersistFailing: Bool = false) {
        self.running = running
        self.error = error
        self.ruleSetErrors = ruleSetErrors
        self.subscriptions = subscriptions
        self.tailscale = tailscale
        self.network = network
        self.traffic = traffic
        self.v2Summary = v2Summary
        self.fakeIPPersistFailing = fakeIPPersistFailing
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Keys.self)
        running = try container.decode(Bool.self, forKey: .running)
        let text = try container.decodeIfPresent(String.self, forKey: .error)
            ?? container.decodeIfPresent(String.self, forKey: .lastError)
        error = text.flatMap { $0.isEmpty ? nil : $0 }
        let sets = (try? container.decodeIfPresent([RuleSet].self, forKey: .ruleSets)) ?? []
        for set in sets {
            // Anything but the two kinds the core defines is dropped rather than passed on.
            if let kind = set.error, ["download", "parse"].contains(kind) { ruleSetErrors[set.name] = kind }
        }
        let states = (try? container.decodeIfPresent([SubscriptionState].self, forKey: .subscriptions)) ?? []
        subscriptions = states.filter { SubscriptionFailure.isValidID($0.id) }.map { $0.sanitized() }
        // The periodic status never holds the one-time login link, whatever the core sent.
        tailscale = (try? container.decodeIfPresent(TailscaleStatus.self, forKey: .tailscale))?.summary
        network = (try? container.decodeIfPresent(String.self, forKey: .network)).flatMap { $0 }.flatMap(ExtensionNetworkState.init(rawValue:))
        traffic = (try? container.decodeIfPresent(TrafficToday.self, forKey: .traffic)).flatMap { $0 }
        v2Summary = (try? container.decodeIfPresent(String.self, forKey: .v2)).flatMap { $0 }.flatMap { $0.isEmpty ? nil : $0 }
        fakeIPPersistFailing = (try? container.decodeIfPresent(Bool.self, forKey: .fakeIPPersistFailing)).flatMap { $0 } ?? false
    }
}

private extension Collection {
    var nilIfEmpty: Self? { isEmpty ? nil : self }
}

/// The node update the core cannot do (until H1a's `AppRouteCoreUpdateNodes` is linked in).
struct NodeUpdateUnsupported: Error {}

/// What the Tailscale messages call into: the node's full status and the three actions (`EmbeddedCore`'s wrappers in the extension,
/// fakes in tests). The status holds the login link while one is pending, so only the Tailscale reply carries it.
struct TailscaleControl: Sendable {
    var status: @Sendable () -> TailscaleStatus?
    var perform: @Sendable (TailscaleAction) throws -> Void

    static let unavailable = TailscaleControl(status: { nil }, perform: { _ in throw NodeUpdateUnsupported() })
}

/// Decodes an app → extension message, runs it, and encodes the reply. Pure so tests can drive it with fake core
/// operations. A malformed message gets `ok: false` and never reaches the core. Errors are redacted
/// (`CoreErrorRedactor`): neither the reply nor anything logged from it contains the message body. Every reply
/// carries the extension's runtime `status`.
enum ProviderMessageHandler {
    /// - Parameters:
    ///   - reload: applies composed rules to the running core and returns the policy targets that no longer exist.
    ///   - updateNodes: replaces the core's nodes from the share links in place and returns the missing targets.
    ///   - apply: replaces nodes, rules and the routing profile in one validated step (`applyConfiguration`). `reload` and
    ///     `updateNodes` are the single-change cases of the same core call and keep the running profile.
    ///   - groupIssues: the core's current profile groups without members (a node update can change them).
    ///   - coreStatus: the core's own view (nil when it cannot be asked: the extension's own flag is used).
    ///   - policyChanged: called with the snapshots before and after every policy or missing-target change, to end
    ///     the live flows whose decision changed.
    ///   - secretURLs: receives the subscription URLs an `applyConfiguration` carries, before anything else is done with
    ///     it, so the core's apply (now, or once the starting core is switched on) uses the URLs of the same message.
    /// `state` is what the extension enforces per flow itself: it takes the new policies only after the core accepted
    /// the rules (a failed reload keeps both on the last good version), and holds the paused flag.
    static func process(_ data: Data, state: RoutingState,
                        reload: (String) throws -> [String],
                        updateNodes: (String) throws -> [String] = { _ in throw NodeUpdateUnsupported() },
                        apply: (String, String, String) throws -> CoreApplyResult = { _, _, _ in throw NodeUpdateUnsupported() },
                        groupIssues: () -> [String] = { [] },
                        coreStatus: () -> CoreStatusReport? = { nil },
                        policyChanged: (RoutingState.Snapshot, RoutingState.Snapshot) -> Void = { _, _ in },
                        retryCore: (CoreRetryRequest) throws -> Void = { _ in throw NodeUpdateUnsupported() },
                        secretURLs: ([String: String]) -> Void = { _ in },
                        refreshSubscription: (String) throws -> Void = { _ in throw NodeUpdateUnsupported() },
                        analyzeClash: (String, String) throws -> String = { _, _ in throw NodeUpdateUnsupported() },
                        probeRuleSet: (String, String?, String?) throws -> String = { _, _, _ in throw NodeUpdateUnsupported() },
                        tailscale: TailscaleControl = .unavailable,
                        previewRoute: (RoutePreviewRequest, RoutingState.Snapshot) throws -> RoutePreviewResult = { _, _ in throw NodeUpdateUnsupported() },
                        diagnose: (RoutePreviewRequest, RoutingState.Snapshot) throws -> DiagnosisResult = { _, _ in throw NodeUpdateUnsupported() },
                        testNodes: ([String]) throws -> [NodeTestResult] = { _ in throw NodeUpdateUnsupported() }) -> ProviderReply {
        let reply = handle(data, state: state, reload: reload, updateNodes: updateNodes, apply: apply, groupIssues: groupIssues,
                           policyChanged: policyChanged, retryCore: retryCore, secretURLs: secretURLs,
                           refreshSubscription: refreshSubscription, analyzeClash: analyzeClash, probeRuleSet: probeRuleSet,
                           tailscale: tailscale, previewRoute: previewRoute, diagnose: diagnose, testNodes: testNodes)
        return withStatus(reply, state: state, coreStatus: coreStatus)
    }

    static func withStatus(_ reply: ProviderReply, state: RoutingState, coreStatus: () -> CoreStatusReport?) -> ProviderReply {
        var reply = reply
        // While the core starts it holds its lock (a first start may download geodata): asking it would block the
        // serial message queue, so the reply comes from the extension's own state.
        reply.status = status(of: state, core: state.snapshot.coreStarting ? nil : coreStatus())
        return reply
    }

    /// `.refreshSubscription` in two halves around the core's download, so `ProviderMessageProcessor` can run the download off the
    /// serial queue (FX1 G): the refusal before it (nil: go ahead), and the reply for its outcome.
    static func refreshRefusal(_ id: String, state: RoutingState) -> ProviderReply? {
        guard SubscriptionFailure.isValidID(id) else { return ProviderReply(ok: false, error: "无法识别的消息") }
        guard state.snapshot.coreRunning, !state.snapshot.coreStarting else {
            return ProviderReply(ok: false, error: "内核未运行", category: CoreErrorCategory.coreNotRunning)
        }
        return nil
    }

    static func refreshReply(_ id: String, outcome: Result<Void, any Error>, state: RoutingState) -> ProviderReply {
        switch outcome {
        case .success:
            return ProviderReply(ok: true, error: nil, missingTargets: state.snapshot.missingTargets.sorted())
        case let .failure(error):
            // The core's reason is a fixed sentence; only its canonical form goes on (`SubscriptionFailure`).
            let text = SubscriptionFailure.redacted(error.localizedDescription) ?? "subscription \(id): the subscription could not be fetched"
            return ProviderReply(ok: false, error: text, category: CoreErrorCategory.of(error))
        }
    }

    private static func handle(_ data: Data, state: RoutingState, reload: (String) throws -> [String],
                               updateNodes: (String) throws -> [String],
                               apply: (String, String, String) throws -> CoreApplyResult, groupIssues: () -> [String],
                               policyChanged: (RoutingState.Snapshot, RoutingState.Snapshot) -> Void,
                               retryCore: (CoreRetryRequest) throws -> Void,
                               secretURLs: ([String: String]) -> Void,
                               refreshSubscription: (String) throws -> Void,
                               analyzeClash: (String, String) throws -> String,
                               probeRuleSet: (String, String?, String?) throws -> String, tailscale: TailscaleControl,
                               previewRoute: (RoutePreviewRequest, RoutingState.Snapshot) throws -> RoutePreviewResult,
                               diagnose: (RoutePreviewRequest, RoutingState.Snapshot) throws -> DiagnosisResult,
                               testNodes: ([String]) throws -> [NodeTestResult]) -> ProviderReply {
        guard let message = try? JSONDecoder().decode(ProviderMessage.self, from: data) else {
            return ProviderReply(ok: false, error: "无法识别的消息")
        }
        switch message {
        case let .applyRouting(appPolicies, rules, mode):
            if state.snapshot.coreStarting {
                // The extension enforces 禁止联网 and strict mode at once; the core gets the rules before routing is
                // switched on (`CoreSwitchOn`), never a call while it starts.
                let change = state.update(policies: appPolicies)
                state.setPendingRouting(policies: appPolicies, userRules: rules, mode: mode)
                policyChanged(change.old, change.new)
                return ProviderReply(ok: true, error: nil, missingTargets: state.snapshot.missingTargets.sorted(),
                                     category: CoreErrorCategory.coreStarting)
            }
            guard state.snapshot.coreRunning else {
                // Nothing to reload, but 禁止联网 and strict mode are enforced by the extension itself: take them now.
                let change = state.update(policies: appPolicies)
                policyChanged(change.old, change.new)
                return ProviderReply(ok: false, error: "内核未运行，仅更新了拦截与严格模式",
                                     category: CoreErrorCategory.coreNotRunning)
            }
            do {
                let missing = try reload(RoutingRules.compose(policies: appPolicies, userRules: rules, mode: mode ?? .rule))
                let change = state.update(policies: appPolicies, missingTargets: missing)
                policyChanged(change.old, change.new)
                return ProviderReply(ok: true, error: nil, missingTargets: missing)
            } catch {
                return ProviderReply(ok: false, error: CoreErrorRedactor.userMessage(for: error.localizedDescription),
                                     category: CoreErrorCategory.of(error))
            }
        case let .setRoutingPaused(paused):
            // New flows follow the new state at once; existing flows are not torn down and the core keeps running.
            state.setPaused(paused)
            return ProviderReply(ok: true, error: nil)
        case let .applyNodes(shareLinks):
            if state.snapshot.coreStarting {
                state.setPendingNodes(shareLinks: shareLinks)
                return ProviderReply(ok: true, error: nil, missingTargets: state.snapshot.missingTargets.sorted(),
                                     category: CoreErrorCategory.coreStarting)
            }
            guard state.snapshot.coreRunning else {
                return ProviderReply(ok: false, error: "内核未运行，节点将在下次启动时生效",
                                     category: CoreErrorCategory.coreNotRunning)
            }
            do {
                let missing = try updateNodes(shareLinks)
                let change = state.update(missingTargets: missing)
                state.setGroupIssues(groupIssues())
                policyChanged(change.old, change.new)
                return ProviderReply(ok: true, error: nil, missingTargets: missing)
            } catch {
                // The previous nodes and rules stay active (the core's contract); nothing of its text is kept.
                return ProviderReply(ok: false, error: CoreErrorRedactor.nodeUpdateMessage, category: CoreErrorCategory.of(error))
            }
        case let .retryCore(request):
            if let urls = request.secretURLs { secretURLs(urls) }
            if let profile = request.profile {
                state.setProfile(profile)
            }
            if state.snapshot.coreStarting {
                // Keep the current start; use the latest request before forwarding any flows.
                let change = state.update(policies: request.appPolicies)
                state.setPendingRouting(policies: request.appPolicies, userRules: request.rules, mode: request.mode)
                state.setPendingNodes(shareLinks: request.shareLinks)
                if let profile = request.profile { state.setPendingProfile(profile) }
                if let urls = request.secretURLs { state.setPendingSecretURLs(urls) }
                policyChanged(change.old, change.new)
                return ProviderReply(ok: true, error: nil, category: CoreErrorCategory.coreStarting)
            }
            // A failed core is restarted; a running one is replaced (a save that changes nodes and rules together
            // cannot be applied live). Capture and enforcement stay in both cases; while the new core comes up the
            // core-unavailable decision applies (禁止联网 and strict closed, non-strict direct).
            do {
                // Enforcement first: the policies are in force before a core is asked for anything.
                let change = state.update(policies: request.appPolicies)
                policyChanged(change.old, change.new)
                // This callback validates and launches asynchronously on the same serial queue. It must mark
                // coreStarting before returning so a second request cannot overlap this start.
                try retryCore(request)
                return ProviderReply(ok: true, error: nil)
            } catch {
                return ProviderReply(ok: false, error: "无法重试内核", category: CoreErrorCategory.of(error))
            }
        case let .applyConfiguration(shareLinks, rules, profile, appPolicies, urls, mode):
            if let urls { secretURLs(urls) }
            // The Tailscale switch is enforced at once while the core is starting or down (a flow to the tailnet is then closed, not
            // handed back); with a running core it follows the apply, so a refused configuration keeps the old value.
            if state.snapshot.coreStarting {
                // Same as `applyRouting` and `applyNodes` during the start: enforced by the extension at once, handed to
                // the core in one apply before routing is switched on (`CoreSwitchOn`).
                state.setProfile(profile)
                let change = state.update(policies: appPolicies)
                state.setPendingConfiguration(policies: appPolicies, userRules: rules, shareLinks: shareLinks, profile: profile,
                                              secretURLs: urls, mode: mode)
                policyChanged(change.old, change.new)
                return ProviderReply(ok: true, error: nil, missingTargets: state.snapshot.missingTargets.sorted(),
                                     category: CoreErrorCategory.coreStarting)
            }
            guard state.snapshot.coreRunning else {
                state.setProfile(profile)
                let change = state.update(policies: appPolicies)
                policyChanged(change.old, change.new)
                return ProviderReply(ok: false, error: "内核未运行，仅更新了拦截与严格模式",
                                     category: CoreErrorCategory.coreNotRunning)
            }
            do {
                let result = try apply(shareLinks, RoutingRules.compose(policies: appPolicies, userRules: rules, mode: mode ?? .rule), profile)
                // The snapshots are taken around the profile too: leaving 仅 Tailscale must end the tailnet connections that a 禁止联网
                // app made while no policy applied (the core keeps them, it keeps the node).
                let flip = state.setProfile(profile)
                let change = state.update(policies: appPolicies, missingTargets: result.missingTargets)
                state.setGroupIssues(result.groupIssues)
                policyChanged(flip.old, change.new)
                return ProviderReply(ok: true, error: nil, missingTargets: result.missingTargets)
            } catch {
                // The previous nodes, rules and profile stay active (the core's contract); the policies stay too.
                return ProviderReply(ok: false, error: CoreErrorRedactor.configurationMessage(for: error.localizedDescription),
                                     category: CoreErrorCategory.of(error))
            }
        case let .refreshSubscription(id):
            if let refused = refreshRefusal(id, state: state) { return refused }
            return refreshReply(id, outcome: Result { try refreshSubscription(id) }, state: state)
        case let .analyzeClash(yaml, localID):
            // Pure reading, no core state: it works while the core is down too. The file and the result hold secrets and are
            // never logged; a failure is one of the core's fixed sentences, or a generic one.
            guard SubscriptionFailure.isValidID(localID), localID.count <= 20, !yaml.isEmpty, yaml.utf8.count <= ClashImportFailure.maxBytes else {
                return ProviderReply(ok: false, error: ClashImportFailure.tooLarge)
            }
            do {
                return ProviderReply(ok: true, error: nil, payload: try analyzeClash(yaml, localID))
            } catch {
                return ProviderReply(ok: false, error: ClashImportFailure.redacted(error.localizedDescription),
                                     category: CoreErrorCategory.of(error))
            }
        case let .probeRuleSet(url, behavior, format):
            // Needs the running core (the download goes through its update path). The address and the content are never logged; a
            // failure is one of the core's fixed sentences, in its canonical form, or a generic one.
            guard url.utf8.count <= 4096 else { return ProviderReply(ok: false, error: "the address is not a web address") }
            guard state.snapshot.coreRunning, !state.snapshot.coreStarting else {
                return ProviderReply(ok: false, error: "the core is not running", category: CoreErrorCategory.coreNotRunning)
            }
            do {
                return ProviderReply(ok: true, error: nil, payload: try probeRuleSet(url, behavior, format))
            } catch {
                return ProviderReply(ok: false, error: RuleSetProbeFailure.redacted(error.localizedDescription), category: CoreErrorCategory.of(error))
            }
        case .queryStatus:
            return ProviderReply(ok: true, error: nil, missingTargets: state.snapshot.missingTargets.sorted())
        case .tailscaleStatus:
            // The core holds its lock while it starts; the node is asked only when the core is up.
            guard state.snapshot.coreRunning, !state.snapshot.coreStarting else { return ProviderReply(ok: true, error: nil) }
            return ProviderReply(ok: true, error: nil, tailscale: tailscale.status())
        case .tailscaleLogin: return perform(.login, state: state, tailscale: tailscale)
        case .tailscaleLogout: return perform(.logout, state: state, tailscale: tailscale)
        case .tailscaleReconnect: return perform(.reconnect, state: state, tailscale: tailscale)
        case let .previewRoute(request):
            // The core holds its lock while it starts, and a preview must not wait for it. Nothing here logs the request: it holds
            // the host the user typed, and the answer is a fixed text on failure.
            guard request.isValid else { return ProviderReply(ok: false, error: "无法识别的消息") }
            let snapshot = state.snapshot
            guard snapshot.coreRunning, !snapshot.coreStarting else {
                return ProviderReply(ok: false, error: "内核未运行", category: CoreErrorCategory.coreNotRunning)
            }
            do {
                return ProviderReply(ok: true, error: nil, preview: try previewRoute(request, snapshot))
            } catch {
                return ProviderReply(ok: false, error: "无法试算", category: CoreErrorCategory.of(error))
            }
        case let .diagnose(request):
            // As a preview: the core must be up and the request is the user's host, so nothing here logs it. The core's own probe
            // takes seconds and runs off the serial update queue (`ProviderMessageProcessor`); UDP is not diagnosed.
            guard request.isValid, request.network == "tcp" else { return ProviderReply(ok: false, error: "无法识别的消息") }
            let snapshot = state.snapshot
            guard snapshot.coreRunning, !snapshot.coreStarting else {
                return ProviderReply(ok: false, error: "内核未运行", category: CoreErrorCategory.coreNotRunning)
            }
            do {
                return ProviderReply(ok: true, error: nil, diagnosis: try diagnose(request, snapshot))
            } catch {
                return ProviderReply(ok: false, error: "无法诊断", category: CoreErrorCategory.of(error))
            }
        case let .testNodes(links):
            // The links are credentials: nothing here logs them, and a failure is a fixed text. Like a preview, a test must not
            // wait for the core's lock while it starts.
            guard !links.isEmpty, links.count <= NodeTestLimits.maxLinks, links.allSatisfy({ $0.utf8.count <= NodeTestLimits.maxLinkBytes }) else {
                return ProviderReply(ok: false, error: "无法识别的消息")
            }
            let snapshot = state.snapshot
            guard snapshot.coreRunning, !snapshot.coreStarting else {
                return ProviderReply(ok: false, error: "内核未运行", category: CoreErrorCategory.coreNotRunning)
            }
            do {
                return ProviderReply(ok: true, error: nil, nodeTests: try testNodes(links))
            } catch {
                return ProviderReply(ok: false, error: "无法测试", category: CoreErrorCategory.of(error))
            }
        }
    }

    private static func perform(_ action: TailscaleAction, state: RoutingState, tailscale: TailscaleControl) -> ProviderReply {
        guard state.snapshot.coreRunning, !state.snapshot.coreStarting else {
            return ProviderReply(ok: false, error: "内核未运行", category: CoreErrorCategory.coreNotRunning)
        }
        do {
            try tailscale.perform(action)
            return ProviderReply(ok: true, error: nil, tailscale: tailscale.status())
        } catch {
            // The core's text is not passed on: a fixed sentence and the category.
            return ProviderReply(ok: false, error: "Tailscale 没有响应", category: CoreErrorCategory.of(error))
        }
    }

    /// Never claims more than is true: running needs the extension's flag and, when the core can be asked, the core's.
    static func status(of state: RoutingState, core: CoreStatusReport?) -> ExtensionRuntimeStatus {
        let snapshot = state.snapshot
        let running = snapshot.coreRunning && (core?.running ?? true)
        let error: String? = running ? nil : (snapshot.coreError ?? core?.error.map(CoreErrorRedactor.statusMessage(for:)))
        return ExtensionRuntimeStatus(coreRunning: running, paused: snapshot.paused, coreError: error,
                                      missingTargets: snapshot.missingTargets.sorted(), coreStarting: snapshot.coreStarting,
                                      groupIssues: running && !snapshot.groupIssues.isEmpty ? snapshot.groupIssues.sorted() : nil,
                                      ruleSetErrors: running ? core?.ruleSetErrors.nilIfEmpty : nil,
                                      subscriptions: running ? core?.subscriptions.nilIfEmpty : nil,
                                      tailscale: running ? core?.tailscale?.summary : nil,
                                      network: core?.network,
                                      traffic: running ? core?.traffic : nil,
                                      v2Summary: running ? core?.v2Summary : nil,
                                      fakeIPPersistFailing: running && core?.fakeIPPersistFailing == true ? true : nil)
        .withTailscaleOnly(snapshot.tailscaleOnly)
    }

    static func encode(_ reply: ProviderReply) -> Data {
        (try? JSONEncoder().encode(reply)) ?? Data()
    }
}

/// Applies provider messages strictly in arrival order. `executor` must run the work items one at a time in the
/// order given (the extension passes a serial DispatchQueue); with a concurrent queue an older update could finish
/// after a newer one and overwrite it (an old DIRECT replacing a newer REJECT). Node updates share the queue, so a
/// node update and a rule reload can never interleave.
final class ProviderMessageProcessor: @unchecked Sendable {
    typealias Executor = @Sendable (@escaping @Sendable () -> Void) -> Void

    private let executor: Executor
    /// Where a route preview runs: the core may resolve a name for an IP rule, which can take seconds, and the serial `executor` must not
    /// wait for it (an apply or a switch queued behind a preview would be late).
    private let background: Executor
    private let state: RoutingState
    private let reload: @Sendable (String) throws -> [String]
    private let updateNodes: @Sendable (String) throws -> [String]
    private let apply: @Sendable (String, String, String) throws -> CoreApplyResult
    private let groupIssues: @Sendable () -> [String]
    private let coreStatus: @Sendable () -> CoreStatusReport?
    private let retryCore: @Sendable (CoreRetryRequest) throws -> Void
    private let policyChanged: @Sendable (RoutingState.Snapshot, RoutingState.Snapshot) -> Void
    private let secretURLs: @Sendable ([String: String]) -> Void
    private let refreshSubscription: @Sendable (String) throws -> Void
    private let analyzeClash: @Sendable (String, String) throws -> String
    private let probeRuleSet: @Sendable (String, String?, String?) throws -> String
    private let tailscale: TailscaleControl
    private let previewRoute: @Sendable (RoutePreviewRequest, RoutingState.Snapshot) throws -> RoutePreviewResult
    private let diagnose: @Sendable (RoutePreviewRequest, RoutingState.Snapshot) throws -> DiagnosisResult
    private let testNodes: @Sendable ([String]) throws -> [NodeTestResult]

    init(executor: @escaping Executor, background: @escaping Executor = { work in DispatchQueue.global(qos: .userInitiated).async(execute: work) },
         state: RoutingState,
         reload: @escaping @Sendable (String) throws -> [String],
         updateNodes: @escaping @Sendable (String) throws -> [String] = { _ in throw NodeUpdateUnsupported() },
         apply: @escaping @Sendable (String, String, String) throws -> CoreApplyResult = { _, _, _ in throw NodeUpdateUnsupported() },
         groupIssues: @escaping @Sendable () -> [String] = { [] },
         coreStatus: @escaping @Sendable () -> CoreStatusReport? = { nil },
         policyChanged: @escaping @Sendable (RoutingState.Snapshot, RoutingState.Snapshot) -> Void = { _, _ in },
         retryCore: @escaping @Sendable (CoreRetryRequest) throws -> Void = { _ in throw NodeUpdateUnsupported() },
         secretURLs: @escaping @Sendable ([String: String]) -> Void = { _ in },
         refreshSubscription: @escaping @Sendable (String) throws -> Void = { _ in throw NodeUpdateUnsupported() },
         analyzeClash: @escaping @Sendable (String, String) throws -> String = { _, _ in throw NodeUpdateUnsupported() },
         probeRuleSet: @escaping @Sendable (String, String?, String?) throws -> String = { _, _, _ in throw NodeUpdateUnsupported() },
         tailscale: TailscaleControl = .unavailable,
         previewRoute: @escaping @Sendable (RoutePreviewRequest, RoutingState.Snapshot) throws -> RoutePreviewResult = { _, _ in throw NodeUpdateUnsupported() },
         diagnose: @escaping @Sendable (RoutePreviewRequest, RoutingState.Snapshot) throws -> DiagnosisResult = { _, _ in throw NodeUpdateUnsupported() },
         testNodes: @escaping @Sendable ([String]) throws -> [NodeTestResult] = { _ in throw NodeUpdateUnsupported() }) {
        self.executor = executor
        self.background = background
        self.state = state
        self.reload = reload
        self.updateNodes = updateNodes
        self.apply = apply
        self.groupIssues = groupIssues
        self.coreStatus = coreStatus
        self.retryCore = retryCore
        self.policyChanged = policyChanged
        self.secretURLs = secretURLs
        self.refreshSubscription = refreshSubscription
        self.analyzeClash = analyzeClash
        self.probeRuleSet = probeRuleSet
        self.tailscale = tailscale
        self.previewRoute = previewRoute
        self.diagnose = diagnose
        self.testNodes = testNodes
    }

    /// Call in arrival order (the provider's message callback is serial). Decoding and applying both happen on the executor.
    func handle(_ data: Data, completion: @escaping @Sendable (ProviderReply) -> Void) {
        let reload = reload, updateNodes = updateNodes, apply = apply, groupIssues = groupIssues, coreStatus = coreStatus
        let policyChanged = policyChanged
        let state = state, retryCore = retryCore, secretURLs = secretURLs, refreshSubscription = refreshSubscription
        let analyzeClash = analyzeClash, probeRuleSet = probeRuleSet
        let tailscale = tailscale, previewRoute = previewRoute, diagnose = diagnose, testNodes = testNodes
        let background = background
        let isPreview = Self.isPreview(data)
        let run: @Sendable () -> Void = {
            completion(ProviderMessageHandler.process(data, state: state, reload: reload, updateNodes: updateNodes,
                                                      apply: apply, groupIssues: groupIssues, coreStatus: coreStatus,
                                                      policyChanged: policyChanged, retryCore: retryCore, secretURLs: secretURLs,
                                                      refreshSubscription: refreshSubscription, analyzeClash: analyzeClash,
                                                      probeRuleSet: probeRuleSet, tailscale: tailscale, previewRoute: previewRoute,
                                                      diagnose: diagnose, testNodes: testNodes))
        }
        // A preview or a diagnosis reads the state and asks the core; it changes nothing, so it needs no place in the order of updates
        // (and a diagnosis takes seconds, which the serial queue must not wait for). Reading a rule set by address (RS1) is the same:
        // it waits on a download of up to 25 s, which must not hold up a policy edit. A node test is the same.
        if isPreview || Self.isNodeTest(data) { background(run); return }
        guard Self.isRefresh(data) else { executor(run); return }
        // A subscription refresh waits on a download of up to 20 s too, but it is checked and answered in arrival order: only the
        // download runs beside the queue (FX1 G). Two refreshes of one subscription do not overlap: the core's source refreshes
        // one at a time, as it does for its own timer.
        let executor = executor
        executor {
            guard case let .refreshSubscription(id)? = try? JSONDecoder().decode(ProviderMessage.self, from: data) else { return run() }
            if let refused = ProviderMessageHandler.refreshRefusal(id, state: state) {
                return completion(ProviderMessageHandler.withStatus(refused, state: state, coreStatus: coreStatus))
            }
            background {
                let outcome = Result { try refreshSubscription(id) }
                executor {
                    let reply = ProviderMessageHandler.refreshReply(id, outcome: outcome, state: state)
                    completion(ProviderMessageHandler.withStatus(reply, state: state, coreStatus: coreStatus))
                }
            }
        }
    }

    /// `previewRoute`, `diagnose` and `probeRuleSet` are the message's only key and the encoder writes it first: a prefix check, so
    /// the other (large) messages are not decoded twice. The handler still decodes and validates the whole message.
    static func isPreview(_ data: Data) -> Bool {
        let head = String(decoding: data.prefix(24), as: UTF8.self)
        return head.contains("\"previewRoute\"") || head.contains("\"diagnose\"") || head.contains("\"probeRuleSet\"")
    }

    /// Likewise for `testNodes`.
    static func isNodeTest(_ data: Data) -> Bool {
        String(decoding: data.prefix(24), as: UTF8.self).contains("\"testNodes\"")
    }

    /// Likewise for `refreshSubscription`.
    static func isRefresh(_ data: Data) -> Bool {
        String(decoding: data.prefix(24), as: UTF8.self).contains("\"refreshSubscription\"")
    }
}
