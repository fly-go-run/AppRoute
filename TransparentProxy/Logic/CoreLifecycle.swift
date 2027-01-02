import Foundation

/// The embedded core's start and stop as the lifecycle needs them, always by generation (`EmbeddedCore` in the
/// extension, a fake with the same rules in tests).
struct CoreControl: Sendable {
    /// A fresh token; supersedes every earlier one. Called before a start is queued.
    var reserve: @Sendable () -> UInt64
    /// Invalidates a start in flight without waiting for it; never affects a newer generation.
    var cancel: @Sendable (UInt64) -> Void
    /// Blocks (geodata download on a cold start). Throws `CoreStartSequence.Superseded` when overtaken.
    var start: @Sendable (UInt64, CoreStartSettings) throws -> Void
    /// Stops the core only if that generation started it.
    var stop: @Sendable (UInt64) -> Void
}

/// Everything around the core that is not the core itself: how work is queued, how the switch-on talks to the core,
/// and what is logged. Public metadata only; never settings, rules or the core's error text.
struct CoreLifecycleEnvironment: Sendable {
    var background: @Sendable (_ work: @escaping @Sendable () -> Void) -> Void
    var schedule: @Sendable (_ delay: TimeInterval, _ fire: @escaping @Sendable () -> Void) -> @Sendable () -> Void
    /// The serial queue of app messages: the switch-on runs on it so no message is handled in between.
    var routingQueue: @Sendable (_ work: @escaping @Sendable () -> Void) -> Void
    var reload: @Sendable (String) throws -> [String]
    /// Nodes, rules and profile in one validated step, for what arrived during the start.
    var apply: @Sendable (_ shareLinks: String, _ rules: String, _ profile: String) throws -> CoreApplyResult
    var startMissingTargets: @Sendable () -> [String]
    var startGroupIssues: @Sendable () -> [String] = { [] }
    var policyChanged: @Sendable (RoutingState.Snapshot, RoutingState.Snapshot) -> Void
    var log: @Sendable (_ level: Level, _ message: String) -> Void
    /// After a switch-on (also a failed one), with the state it left; for the provider's private logging.
    var switchedOn: @Sendable (RoutingState.Snapshot) -> Void = { _ in }
    /// The core of the current start did not come up (a timeout is not a failure: the start may still succeed). For the event log.
    var coreFailed: @Sendable (Error) -> Void = { _ in }

    enum Level: Sendable { case info, warning, error }
}

/// Owns which core start is current. Every start (the proxy's first, a retry) reserves a generation before it is
/// queued; effects are bound to it, so a start that was cancelled, timed out or overtaken can neither stop a newer
/// core nor touch the routing state it no longer owns. `deactivate` (stopProxy) makes later launches no-ops and
/// cancels the one in flight (完全停止 cancels any late success).
final class CoreLifecycle: @unchecked Sendable {
    private let core: CoreControl
    private let state: RoutingState
    private let env: CoreLifecycleEnvironment
    private let lock = NSLock()
    private var active = false
    private var current: (sequence: CoreStartSequence, generation: UInt64)?

    init(core: CoreControl, state: RoutingState, environment: CoreLifecycleEnvironment) {
        self.core = core
        self.state = state
        env = environment
    }

    func activate() {
        lock.withLock { active = true }
    }

    /// Starts the core in the background. `applySettings` is only given for the proxy's own start (capture first,
    /// then `completion` exactly once with the settings result); a retry leaves capture as it is. Without settings
    /// (`nil`: the saved configuration is invalid) capture and enforcement still come up and the core reports why it
    /// is down. Returns false when the proxy is not active (stopped).
    @discardableResult
    func launch(settings: CoreStartSettings?,
                applySettings: (@Sendable (_ done: @escaping @Sendable (Error?) -> Void) -> Void)? = nil,
                completion: (@Sendable (Error?) -> Void)? = nil) -> Bool {
        lock.lock()
        guard active else { lock.unlock(); return false }
        // Reserved before anything is queued: a start of an older generation that is still running is overtaken
        // from this moment (it stops itself when it returns), whatever it is waiting for.
        let generation = core.reserve()
        let effects = makeEffects(generation: generation, settings: settings, applySettings: applySettings)
        let sequence = CoreStartSequence(effects: effects) { [self] error in
            if error != nil { ifCurrent(generation) { state.setCoreStarting(false) } }
            completion?(error)
        }
        let previous = current
        current = (sequence, generation)
        lock.unlock()

        previous?.sequence.cancel()
        // Updates queued during an earlier round (a start that failed, or was replaced) belong to a configuration
        // this launch supersedes: applying them at the switch-on would overwrite the newer settings. Updates that
        // arrive from now on are queued for this round (launch runs on the message queue, so nothing slips between).
        _ = state.takePending()
        state.setCoreRunning(false)
        state.setCoreError(nil)
        state.setCoreStarting(true)
        sequence.begin()
        return true
    }

    /// The proxy is stopping. Later launches do nothing, the start in flight is cancelled, and the returned closure
    /// stops the core that start (or the last one) produced. It blocks while a start still holds the core, so run
    /// it off the caller's queue; `wasStarting` tells whether that can be long.
    func deactivate() -> (wasStarting: Bool, stop: @Sendable () -> Void) {
        lock.lock()
        active = false
        let last = current
        current = nil
        lock.unlock()
        let wasStarting = state.snapshot.coreStarting
        last?.sequence.cancel()
        state.setCoreRunning(false)
        state.setCoreStarting(false)
        _ = state.takePending()
        let core = core
        return (wasStarting, { if let generation = last?.generation { core.stop(generation) } })
    }

    var currentGeneration: UInt64? { lock.withLock { current?.generation } }

    private func isCurrent(_ generation: UInt64) -> Bool {
        lock.withLock { current?.generation == generation }
    }

    private func ifCurrent(_ generation: UInt64, _ body: () -> Void) {
        if isCurrent(generation) { body() }
    }

    private func makeEffects(generation: UInt64, settings: CoreStartSettings?,
                             applySettings: (@Sendable (@escaping @Sendable (Error?) -> Void) -> Void)?) -> CoreStartSequence.Effects {
        let core = core, state = state, env = env
        return .init(
            applySettings: { done in if let applySettings { applySettings(done) } else { done(nil) } },
            startCore: {
                guard let settings else { throw CoreStartSequence.InvalidConfiguration() }
                do {
                    try core.start(generation, settings)
                } catch let superseded as CoreStartSequence.Superseded {
                    env.log(.info, "core preparation: \(CoreErrorCategory.superseded)")
                    throw superseded
                }
            },
            background: env.background,
            schedule: env.schedule,
            coreStarted: { [self] done in
                env.log(.info, "core started")
                // On the message queue, so no routing update is handled between the core's start and the switch-on:
                // what arrived meanwhile reaches the core before flows are forwarded to it.
                env.routingQueue { [self] in
                    guard isCurrent(generation), let settings else { return done(nil) }
                    CoreSwitchOn.run(
                        state: state,
                        startedWith: CoreStartedWith(shareLinks: settings.shareLinks, rules: settings.rules, profile: settings.profile,
                                                       secretURLs: settings.secretURLs),
                        reload: env.reload, apply: env.apply,
                        startMissingTargets: env.startMissingTargets, startGroupIssues: env.startGroupIssues,
                        policyChanged: env.policyChanged)
                    let snapshot = state.snapshot
                    env.switchedOn(snapshot)
                    if !snapshot.coreRunning {
                        let category = CoreErrorCategory.of(userMessage: snapshot.coreError)
                        env.log(.error, "core started but the updates received meanwhile could not be applied; routing stays off (\(category))")
                    }
                    done(snapshot.coreRunning ? nil : CoreStartSequence.SwitchOnFailed())
                }
            },
            coreFailed: { [self] error in
                guard isCurrent(generation) else { return }
                let category = CoreErrorCategory.of(error)
                env.log(error is CoreStartSequence.TimedOut ? .warning : .error, "core preparation: \(category)")
                state.setCoreError(CoreStartSequence.message(for: error))
                env.coreFailed(error)
                // A timeout leaves the start running (it still holds the core's lock): only its real end counts.
                if !(error is CoreStartSequence.TimedOut) { state.setCoreStarting(false) }
            },
            stopCore: { [self] in
                core.stop(generation)
                // Queued behind a pending switch-on, so the stop is what the state ends up showing, and only
                // when this start still owns the state.
                env.routingQueue { [self] in
                    ifCurrent(generation) {
                        state.setCoreRunning(false)
                        state.setCoreStarting(false)
                    }
                }
            },
            cancelStart: { core.cancel(generation) })
    }
}

/// A fixed public category for every core start, reload and node-update failure, logged next to the redacted user
/// text. Never the core's own text (it can quote a rule or a share link).
enum CoreErrorCategory {
    static let coreNotRunning = "coreNotRunning"
    static let coreStarting = "coreStarting"
    static let superseded = "superseded"
    static let timeout = "timeout"
    static let other = "other"

    static func ruleLine(_ line: Int) -> String { "ruleLine(\(line))" }

    static func of(_ error: Error) -> String {
        switch error {
        case is CoreStartSequence.TimedOut: timeout
        case is CoreStartSequence.SubscriptionUnavailable: "subscriptionUnavailable"
        case is CoreStartSequence.NoUsableNode: "noUsableNode"
        case is CoreStartSequence.Superseded: superseded
        case is CoreStartSequence.InvalidConfiguration, is CoreStartSequence.SwitchOnFailed: other
        default: of(coreMessage: error.localizedDescription)
        }
    }

    /// From the core's raw text; only the fixed category or a line number leaves this function.
    static func of(coreMessage message: String) -> String {
        if let line = ruleLineNumber(in: message, pattern: #"rule on line (\d{1,6}) is invalid"#) { return ruleLine(line) }
        if message == "core is not running" { return coreNotRunning }
        if message == "core start superseded" { return superseded }
        return other
    }

    /// From the redacted text shown to the user (`CoreErrorRedactor`).
    static func of(userMessage message: String?) -> String {
        guard let message else { return other }
        if let line = ruleLineNumber(in: message, pattern: #"第 (\d{1,6}) 行规则无效"#) { return ruleLine(line) }
        return other
    }

    private static func ruleLineNumber(in message: String, pattern: String) -> Int? {
        guard let range = message.range(of: pattern, options: .regularExpression) else { return nil }
        return Int(message[range].filter(\.isNumber))
    }
}
