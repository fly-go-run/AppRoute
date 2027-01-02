import Foundation

/// The order of a proxy start: network settings first (flows are captured, so the completion, the system's ready
/// signal, comes as soon as they are applied), then the core in the background. Until the core runs, flows are decided
/// as "core unavailable": 禁止联网 and strict apps closed, the others direct. The 15 s timer only reports a slow
/// start; a later success still switches routing on. A retry inside the running extension uses the same sequence with
/// settings that are already applied. Effects are injected so cold starts, failures and cancellation are tested
/// without touching the network configuration.
///
/// Ownership: the effects are bound to one core generation by the caller (`CoreLifecycle`); a start that was
/// cancelled or overtaken by a newer one reports `Superseded` and changes nothing.
///
/// Every entry point is safe from any thread; effects are called outside the lock.
final class CoreStartSequence: @unchecked Sendable {
    static let timeout: TimeInterval = 15
    static let failedMessage = "内核未能启动"
    static let timedOutMessage = "准备时间较长，仍在继续…"
    static let invalidConfigurationMessage = "内核配置无效"

    struct TimedOut: Error, LocalizedError {
        var errorDescription: String? { "The core did not start within \(Int(CoreStartSequence.timeout)) seconds." }
    }

    /// The core's start was cancelled or overtaken by a newer start (`engine.ErrSupersededStart`).
    struct Superseded: Error, LocalizedError {
        var errorDescription: String? { "The core start was superseded." }
    }

    /// The saved configuration cannot start a core (no nodes, bad port, no secret).
    struct InvalidConfiguration: Error, LocalizedError {
        var errorDescription: String? { "The core configuration is invalid." }
    }

    struct SubscriptionUnavailable: Error {}

    /// Every node the user stored was skipped (a link the core refuses) and nothing else has one.
    struct NoUsableNode: Error {}

    struct InvalidHTTPModule: LocalizedError {
        var errorDescription: String? { HTTPModuleFailure.invalid }
    }

    /// The core is up but an update that arrived during its start could not be applied (routing stays off).
    struct SwitchOnFailed: Error, LocalizedError {
        var errorDescription: String? { "The core started but its pending updates could not be applied." }
    }

    /// The `coreError` text for a failed start.
    static func message(for error: Error) -> String {
        switch error {
        case is TimedOut: timedOutMessage
        case is InvalidHTTPModule: HTTPModuleFailure.invalid
        case is InvalidConfiguration: invalidConfigurationMessage
        case is SubscriptionUnavailable: ExtensionRuntimeStatus.subscriptionUnavailable
        case is NoUsableNode: ExtensionRuntimeStatus.noUsableNode
        default: failedMessage
        }
    }

    struct Effects: Sendable {
        /// `setTunnelNetworkSettings`; calls back once with its result.
        var applySettings: @Sendable (_ done: @escaping @Sendable (Error?) -> Void) -> Void
        /// Blocking core start (geodata download on first start), called through `background`.
        var startCore: @Sendable () throws -> Void
        /// Runs blocking work off the caller's queue.
        var background: @Sendable (_ work: @escaping @Sendable () -> Void) -> Void
        /// Calls `fire` once after `delay` seconds unless the returned closure (cancel) ran first.
        var schedule: @Sendable (_ delay: TimeInterval, _ fire: @escaping @Sendable () -> Void) -> @Sendable () -> Void
        /// The core's start returned successfully (also after a timeout): switch routing on, on whichever queue the
        /// effect chooses, then call `done` (with `SwitchOnFailed` if routing stayed off).
        var coreStarted: @Sendable (_ done: @escaping @Sendable (Error?) -> Void) -> Void
        /// The core did not start (`TimedOut`, which the start may still outlive, or the start's own error).
        var coreFailed: @Sendable (Error) -> Void
        /// Stops the core this start produced if the start was cancelled but still came up. Bound to this start's
        /// generation: it can never stop a newer core.
        var stopCore: @Sendable () -> Void
        /// Invalidates this start at once (without waiting for it), so a newer start is not overtaken by it.
        var cancelStart: @Sendable () -> Void
    }

    private let effects: Effects
    private let completion: @Sendable (Error?) -> Void
    private let lock = NSLock()
    private var coreDone = false
    private var timedOut = false
    private var completed = false
    private var cancelled = false
    private var cancelTimer: (@Sendable () -> Void)?

    init(effects: Effects, completion: @escaping @Sendable (Error?) -> Void) {
        self.effects = effects
        self.completion = completion
    }

    func begin() {
        effects.applySettings { [self] error in
            if let error {
                // The core was never started: nothing to stop.
                complete(error)
            } else {
                complete(nil)
                startCore()
            }
        }
    }

    /// The proxy is being stopped: a core that comes up later is stopped again instead of left running.
    func cancel() {
        lock.lock()
        cancelled = true
        let cancelTimer = cancelTimer
        self.cancelTimer = nil
        lock.unlock()
        cancelTimer?()
        effects.cancelStart()
    }

    private func startCore() {
        lock.lock()
        let cancelled = cancelled
        lock.unlock()
        if cancelled { return }
        let cancelTimer = effects.schedule(Self.timeout) { [self] in timeoutFired() }
        lock.lock()
        if !timedOut && !coreDone { self.cancelTimer = cancelTimer }
        lock.unlock()
        effects.background { [self] in
            do {
                try effects.startCore()
                coreFinished(nil)
            } catch {
                coreFinished(error)
            }
        }
    }

    private func coreFinished(_ error: Error?) {
        lock.lock()
        let cancelled = cancelled
        coreDone = true
        let cancelTimer = cancelTimer
        self.cancelTimer = nil
        lock.unlock()
        cancelTimer?()

        // Overtaken by a newer start or a stop: that one owns the state now.
        if error is Superseded { return }
        if cancelled {
            if error == nil { effects.stopCore() }
            return
        }
        if let error {
            effects.coreFailed(error)
        } else {
            // A failed switch-on already left routing off with its own error text; nothing more to report here.
            effects.coreStarted { _ in }
        }
    }

    private func timeoutFired() {
        lock.lock()
        guard !coreDone, !timedOut, !cancelled else { lock.unlock(); return }
        timedOut = true
        cancelTimer = nil
        lock.unlock()
        effects.coreFailed(TimedOut())
    }

    private func complete(_ error: Error?) {
        lock.lock()
        let skip = completed
        completed = true
        lock.unlock()
        if !skip { completion(error) }
    }
}
