import Foundation

/// DNS5 (docs/specs/DNS5-hold-strict-dns-while-core-starts.md): how many strict DNS queries the extension holds at once while
/// the core starts, across all flows. Held queries are only memory, but a start can last seconds and a misbehaving app can
/// ask a lot.
final class DNSHoldBudget: @unchecked Sendable {
    static let defaultLimit = 256

    private let limit: Int
    private let lock = NSLock()
    private var used = 0

    init(limit: Int = defaultLimit) { self.limit = limit }

    func tryAcquire() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard used < limit else { return false }
        used += 1
        return true
    }

    func release(_ count: Int = 1) {
        lock.lock()
        used = max(0, used - count)
        lock.unlock()
    }

    var held: Int { lock.lock(); defer { lock.unlock() }; return used }
}

/// DNS5: one held answer of the enhanced-mode DNS proxy (a strict app's query that arrives while the core starts). Exactly one
/// of two things happens: the core's start ends, or the hold limit passes. Nothing is sent anywhere meanwhile; what happens
/// next is the caller's (decide again under the state the start left, or give the answer it would have given).
final class DNSStartHold: @unchecked Sendable {
    enum Outcome: Sendable { case startEnded, limitPassed }

    /// A held query is answered after this long whatever the core is doing (a warm start takes 0.2 to 0.5 s; a cold one with a
    /// geodata download can take many seconds, and then the answer is the same as before DNS5).
    static let defaultLimit: TimeInterval = 5

    private let budget: DNSHoldBudget
    private let limit: TimeInterval
    private let awaitStart: @Sendable (_ work: @escaping @Sendable () -> Void) -> Void
    private let schedule: @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void

    /// - Parameters:
    ///   - awaitStart: runs the block once when the core's start ends, at once when none is in progress (`RoutingState.whenStartEnds`).
    ///   - schedule: runs the block after the delay, on any thread.
    init(budget: DNSHoldBudget, limit: TimeInterval = defaultLimit,
         awaitStart: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void,
         schedule: @escaping @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void) {
        self.budget = budget
        self.limit = limit
        self.awaitStart = awaitStart
        self.schedule = schedule
    }

    /// Holds one answer. `resolve` runs exactly once, on any thread. Returns false (and never calls `resolve`) when the budget is
    /// used up: the caller answers at once.
    func hold(resolve: @escaping @Sendable (Outcome) -> Void) -> Bool {
        guard budget.tryAcquire() else { return false }
        let once = Once(budget: budget, resolve: resolve)
        awaitStart { once.finish(.startEnded) }
        schedule(limit) { once.finish(.limitPassed) }
        return true
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var resolve: (@Sendable (Outcome) -> Void)?
        private let budget: DNSHoldBudget

        init(budget: DNSHoldBudget, resolve: @escaping @Sendable (Outcome) -> Void) {
            self.budget = budget
            self.resolve = resolve
        }

        func finish(_ outcome: Outcome) {
            lock.lock()
            let resolve = self.resolve
            self.resolve = nil
            lock.unlock()
            guard let resolve else { return }
            budget.release()
            resolve(outcome)
        }
    }
}
