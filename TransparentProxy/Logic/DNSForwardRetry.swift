import Foundation

/// DNS8 (docs/specs/DNS8-mixed-resolver-negative-cache-and-forward-retry.md): one UDP forward of the enhanced-mode DNS proxy.
/// mDNSResponder sends us each attempt once, so without a copy of our own one lost datagram on a lossy network is one failed
/// lookup where the system alone would have re-sent. The query goes out once when the connection is ready; if nothing has
/// answered `retryAfter` later, the identical bytes go out once more on the same connection (a reply to either copy arrives
/// there); `timeout` after `start` the forward ends. Exactly one typed delivery: the first reply, a timeout, a send
/// error (a network that refuses to send is not a lost datagram, so nothing follows it) or a failed connection.
final class DNSForwardRetry: @unchecked Sendable {
    static let defaultRetryAfter: TimeInterval = 1.5
    static let defaultTimeout: TimeInterval = 5

    /// OBS2 keeps the terminal cause without deriving a timeout from a missing answer. A reply is not yet NE delivery.
    enum Result: Sendable {
        case answer(Data), timeout, transportError, cancelled
        var answer: Data? { if case let .answer(data) = self { return data }; return nil }
    }

    private let query: Data
    private let retryAfter: TimeInterval
    private let timeout: TimeInterval
    private let send: @Sendable (Data, @escaping @Sendable (_ sent: Bool) -> Void) -> Void
    private let schedule: @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void

    private let lock = NSLock()
    private var deliver: (@Sendable (_ result: Result, _ sends: Int) -> Void)?
    private var sent = 0

    /// - Parameters:
    ///   - send: sends the bytes and reports once whether they went out.
    ///   - schedule: runs the block after the delay, on any thread.
    ///   - deliver: called exactly once, on any thread, with the terminal outcome and how many copies were handed to send.
    init(query: Data, retryAfter: TimeInterval = defaultRetryAfter, timeout: TimeInterval = defaultTimeout,
         send: @escaping @Sendable (Data, @escaping @Sendable (_ sent: Bool) -> Void) -> Void,
         schedule: @escaping @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void,
         deliver: @escaping @Sendable (_ result: Result, _ sends: Int) -> Void) {
        self.query = query
        self.retryAfter = retryAfter
        self.timeout = timeout
        self.send = send
        self.schedule = schedule
        self.deliver = deliver
    }

    /// How many copies of the query were handed to `send`.
    var sends: Int { lock.lock(); defer { lock.unlock() }; return sent }

    /// Arms the whole budget; call once, before the connection starts.
    func start() {
        schedule(timeout) { [self] in finish(.timeout) }
    }

    /// The connection is ready: sends the first copy. Returns false (and sends nothing) when the forward already sent it or
    /// already ended, so the caller sets up its receive only once.
    func ready() -> Bool {
        guard transmit(after: 0) else { return false }
        schedule(retryAfter) { [self] in _ = transmit(after: 1) }
        return true
    }

    /// A reply arrived (nil: the receive failed).
    func received(_ answer: Data?) {
        if let answer { finish(.answer(answer)) }
        else { finish(.transportError) }
    }

    /// These keep the existing terminal behavior but preserve their distinct diagnostic causes.
    func failed() { finish(.transportError) }
    func cancelled() { finish(.cancelled) }

    /// Sends a copy when exactly `previous` went out before and the forward has not ended.
    private func transmit(after previous: Int) -> Bool {
        lock.lock()
        guard deliver != nil, sent == previous else { lock.unlock(); return false }
        sent += 1
        lock.unlock()
        send(query) { [self] ok in
            if !ok { finish(.transportError) }
        }
        return true
    }

    private func finish(_ result: Result) {
        lock.lock()
        let deliver = self.deliver
        self.deliver = nil
        let sends = sent
        lock.unlock()
        deliver?(result, sends)
    }
}
