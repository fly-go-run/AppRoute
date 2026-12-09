import Dispatch
import Foundation

/// A core association a DNS flow can use (what `UDPFlowPump` needs, plus the bookkeeping around it).
struct DNSCoreLeg: Sendable {
    /// The app side of the datagram socket pair (`AppRouteCoreOpenUDP`); the owner's pump takes it over.
    var fd: Int32
    /// Called once, before the pump starts: registers the leg's handle so a policy change reaches it. A change that already
    /// landed may end the leg from inside this call; the owner then moves to local mode.
    var register: @Sendable (LiveFlowHandle) -> Void
    /// Called once when the association is fully closed (release its port and its registry entry).
    var finished: @Sendable () -> Void
}

/// What a DNS flow does with its next query.
enum DNSFlowDecision {
    /// Forward through a fresh core association.
    case core(DNSCoreLeg)
    /// Answer locally with this RCODE; nothing leaves the Mac. `episode` is the flow-log record of this stretch of local
    /// answers (nil when none was written); it gets the closing update with the counts.
    case local(rcode: UInt8, episode: UUID?)
    /// DNS5: the core is starting and the app is strict: keep the query, answer nothing, send nothing. The owner asks
    /// `awaitStart` for the end of the start and decides again then (core, or a local answer for a failed start); `expired`
    /// gives the episode of the SERVFAIL a query gets when the hold limit passes or a bound is exceeded (the flow-log record of
    /// that stretch, written only if it is needed).
    case hold(expired: @Sendable () -> UUID?)
}

/// DNS4: owns a UDP/53 flow of an app for its whole life, so AppRoute never ends it because of the core or a policy.
///
/// Why: a stub resolver (`mDNSResponder`) adopts one query socket for many lookups; ending that socket while the core was
/// unavailable correlated with a name that stayed broken for 15 minutes. The owner holds the flow and its only read loop,
/// and switches between
/// - core mode: datagrams go to and from a core association (an unchanged `UDPFlowPump` behind a `DNSLegTransport`, which
///   only relays; the pump never touches the app flow), and
/// - local mode: each query gets a DNS error (SERVFAIL, or REFUSED for 禁止联网) and nothing leaves the Mac.
///
/// A leg ends for any reason on the core side (the core's close message, its idle limit, socket errors, a policy change
/// through the registry, the strict-direct event). The flow then goes to local mode, the queries already forwarded and
/// unanswered get SERVFAIL at once (a bounded table), and the next query is decided again under the current state
/// (`decide`): a fresh association or another local answer (a "direct" verdict included: a flow already ours cannot be given to the
/// system, so it is answered SERVFAIL while the app's next flow, which arrives as a new flow, goes direct).
///
/// DNS5: while the core is starting, a strict app's query is held (`DNSFlowDecision.hold`) instead of answered, because an error
/// answered half a second before the core is ready is cached by `mDNSResponder` for a minute. When the start ends the held
/// queries are decided again like a query arriving then (the core, or a local answer if the start failed or was cancelled);
/// after `holdLimit` from its arrival a query is answered SERVFAIL, and the 65th held query answers the oldest SERVFAIL.
///
/// The flow itself ends only for: the app closing it, `open` failing, an unrecoverable read or write error, and
/// `idleTimeout` in local mode with no unanswered query and no pending write (a resource limit; in core mode the pump's
/// own idle limit applies, and the leg then ends into local mode).
///
/// All state is confined to `queue`; completions from the flow and the pump may run on any thread.
final class DNSFlowOwner: @unchecked Sendable {
    static let defaultIdleTimeout: TimeInterval = 60
    static let maxInFlight = 64
    /// Queries older than this are not answered when the leg ends: the querier has given up on them.
    static let inFlightLife: TimeInterval = 30
    private static let maxPendingWrites = 256
    /// DNS5: a held query is answered SERVFAIL after this long (a warm start takes 0.2 to 0.5 s; a cold one can take many seconds).
    static let defaultHoldLimit: TimeInterval = DNSStartHold.defaultLimit
    static let maxHeld = 64
    private static let workers = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-flow", qos: .userInitiated, attributes: .concurrent)

    private struct InFlight {
        var endpoint: UDPEndpoint
        var id: UInt16
        var query: Data
        var at: Date
    }

    private struct Held {
        var datagram: UDPDatagram
        var id: UInt16
        var question: DNSQuestion
        var at: Date
    }

    private struct Leg {
        var serial: Int
        var pump: UDPFlowPump
    }

    private struct PendingWrite {
        var datagrams: [UDPDatagram]
        var completion: (@Sendable (Error?) -> Void)?
    }

    private let flow: UDPFlowTransport
    private let decide: @Sendable () -> DNSFlowDecision
    private let episodeEnded: @Sendable (_ episode: UUID, _ localAnswers: Int, _ modeSwitches: Int) -> Void
    private let modeChanged: @Sendable (_ local: Bool) -> Void
    private let now: @Sendable () -> Date
    private let schedule: @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void
    private let idleTimeout: TimeInterval
    private let legIdleTimeout: TimeInterval
    private let maxInFlight: Int
    private let holdLimit: TimeInterval
    private let maxHeld: Int
    private let holdBudget: DNSHoldBudget
    private let awaitStart: @Sendable (_ work: @escaping @Sendable () -> Void) -> Void
    private let queue: DispatchQueue

    private var initial: DNSFlowDecision?
    private var leg: Leg?
    private var legSerial = 0
    private var legReadWaiting: (@Sendable ([UDPDatagram]?, Error?) -> Void)?
    private var pendingForLeg: [UDPDatagram] = []
    private var inFlight: [InFlight] = []
    private var held: [Held] = []
    private var holdExpired: (@Sendable () -> UUID?)?
    private var holdTimerArmed = false
    private var startWaiterArmed = false
    private var writes: [PendingWrite] = []
    private var writing = false
    private var reading = false
    private var opened = false
    private var finished = false
    private var idleArmed = false
    private var lastActivity: Date
    private var episode: UUID?
    private(set) var localAnswers = 0
    private(set) var modeSwitches = 0

    /// - Parameters:
    ///   - initial: the decision made for the flow's first query endpoint (the caller returns false for a "direct" verdict at flow start instead).
    ///   - decide: decides again for the next query of a flow in local mode. Called on the owner's queue; may open a core
    ///     association (cheap, like at flow start).
    ///   - episodeEnded: a run of local answers is over (the flow went back to the core or ended); for the closing update.
    ///   - schedule: runs the block after the delay, on any thread (a test clock replaces it).
    ///   - awaitStart: runs the block once when the core's start ends, at once when none is in progress
    ///     (`RoutingState.whenStartEnds`); only used for a `hold` decision. The default never runs it (the hold limit applies).
    ///   - holdBudget: the held queries of all flows together; a query over it is answered SERVFAIL at once.
    init(flow: UDPFlowTransport, initial: DNSFlowDecision, decide: @escaping @Sendable () -> DNSFlowDecision,
         idleTimeout: TimeInterval = defaultIdleTimeout, legIdleTimeout: TimeInterval = UDPFlowPump.defaultIdleTimeout,
         maxInFlight: Int = maxInFlight, holdLimit: TimeInterval = defaultHoldLimit, maxHeld: Int = maxHeld,
         holdBudget: DNSHoldBudget = DNSHoldBudget(), now: @escaping @Sendable () -> Date = { Date() },
         schedule: (@Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void)? = nil,
         awaitStart: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void = { _ in },
         episodeEnded: @escaping @Sendable (UUID, Int, Int) -> Void = { _, _, _ in },
         modeChanged: @escaping @Sendable (Bool) -> Void = { _ in }) {
        let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-flow.owner", target: Self.workers)
        self.flow = flow
        self.initial = initial
        self.decide = decide
        self.idleTimeout = idleTimeout
        self.legIdleTimeout = legIdleTimeout
        self.maxInFlight = maxInFlight
        self.holdLimit = holdLimit
        self.maxHeld = maxHeld
        self.holdBudget = holdBudget
        self.awaitStart = awaitStart
        self.now = now
        self.queue = queue
        self.schedule = schedule ?? { delay, work in queue.asyncAfter(deadline: .now() + delay, execute: work) }
        self.episodeEnded = episodeEnded
        self.modeChanged = modeChanged
        lastActivity = now()
    }

    /// Opens the flow and starts. Returns immediately.
    func start() {
        queue.async { [self] in
            guard !finished else { return }
            // The first leg is registered before the flow opens, so a policy change in between ends it before any datagram.
            let first = initial
            initial = nil
            let startLeg: UDPFlowPump?
            switch first {
            case let .core(coreLeg)?:
                startLeg = makeLeg(coreLeg)
            case let .local(_, episode)?:
                self.episode = episode
                armIdleIfNeeded()
                startLeg = nil
            case .hold?:
                // Nothing is answered yet: the first query is decided (and held) when it arrives.
                armIdleIfNeeded()
                startLeg = nil
            case nil:
                return finish(.aborted)
            }
            flow.open { [self] error in
                queue.async { [self] in
                    guard !finished else { return }
                    if error != nil { return finish(.aborted) }
                    opened = true
                    startLeg?.start()
                    ensureRead()
                }
            }
        }
    }

    // MARK: flow -> core or local

    /// The only read on the app flow; at most one is pending. In core mode it is issued only while the pump wants a read,
    /// which keeps the pump's backpressure (the system holds what the app sends meanwhile).
    private func ensureRead() {
        guard opened, !finished, !reading, leg == nil || legReadWaiting != nil else { return }
        reading = true
        flow.readDatagrams { [self] datagrams, error in
            queue.async { [self] in
                reading = false
                guard !finished else { return }
                guard error == nil, let datagrams else { return finish(error == nil ? nil : .aborted) }
                if !datagrams.isEmpty {
                    lastActivity = now()
                    if leg != nil { forwardToLeg(datagrams) } else { handleLocal(datagrams) }
                }
                ensureRead()
            }
        }
    }

    private func forwardToLeg(_ datagrams: [UDPDatagram]) {
        for datagram in datagrams { track(datagram) }
        if let waiting = legReadWaiting {
            legReadWaiting = nil
            waiting(datagrams, nil)
        } else {
            pendingForLeg += datagrams
        }
    }

    private func handleLocal(_ datagrams: [UDPDatagram]) {
        let queries = datagrams.filter { DNSMessage.question(of: $0.payload) != nil }
        guard !queries.isEmpty else { return } // not DNS: nothing to answer, nothing to send
        resolve(decide(), forwarding: datagrams, queries: queries)
    }

    /// What to do with queries that arrived (or were held) in local mode, under a fresh decision. Queries held earlier go with
    /// them: whatever the decision is, they get it too (the core, or the local answer), unless it is to hold.
    private func resolve(_ decision: DNSFlowDecision, forwarding datagrams: [UDPDatagram], queries: [UDPDatagram]) {
        switch decision {
        case let .core(coreLeg):
            modeSwitches += 1
            reportEpisode()
            modeChanged(false)
            let pump = makeLeg(coreLeg)
            pump.start()
            forwardToLeg(takeHeld() + datagrams)
        case let .local(rcode, newEpisode):
            useEpisode(newEpisode)
            answer(takeHeld() + queries, rcode: rcode)
        case let .hold(expired):
            hold(queries, expired: expired)
        }
    }

    private func useEpisode(_ newEpisode: UUID?) {
        if newEpisode != episode {
            reportEpisode()
            episode = newEpisode
        }
    }

    private func answer(_ queries: [UDPDatagram], rcode: UInt8) {
        let replies = queries.compactMap { query in
            DNSMessage.errorResponse(to: query.payload, rcode: rcode).map { UDPDatagram(endpoint: query.endpoint, payload: $0) }
        }
        localAnswers += replies.count
        if !replies.isEmpty { enqueueWrite(replies, completion: nil) }
    }

    // MARK: held queries (DNS5)

    /// Keeps strict queries while the core starts. Bounded per flow (the oldest is answered SERVFAIL) and across flows (a query
    /// over the budget is answered at once); a repeat of a held query (same server, ID and question) is held once.
    private func hold(_ queries: [UDPDatagram], expired: @escaping @Sendable () -> UUID?) {
        holdExpired = expired
        lastActivity = now()
        var refused: [UDPDatagram] = []
        for query in queries {
            guard let question = DNSMessage.question(of: query.payload), query.payload.count >= DNSMessage.headerLength else { continue }
            let id = UInt16(query.payload[query.payload.startIndex]) << 8 | UInt16(query.payload[query.payload.startIndex + 1])
            if held.contains(where: { $0.id == id && $0.question == question && $0.datagram.endpoint == query.endpoint }) { continue }
            guard holdBudget.tryAcquire() else { refused.append(query); continue }
            held.append(Held(datagram: query, id: id, question: question, at: now()))
            if held.count > maxHeld {
                holdBudget.release()
                refused.append(held.removeFirst().datagram)
            }
        }
        if !refused.isEmpty { answerHeldExpired(refused) }
        guard !held.isEmpty else { return }
        armStartWaiter()
        armHoldTimer()
    }

    /// SERVFAIL for queries that waited too long, were pushed out, or did not fit the budget. Never REFUSED: those are strict apps.
    private func answerHeldExpired(_ queries: [UDPDatagram]) {
        useEpisode(holdExpired?())
        answer(queries, rcode: DNSResponseCode.servfail)
    }

    private func takeHeld() -> [UDPDatagram] {
        let taken = held.map(\.datagram)
        holdBudget.release(held.count)
        held = []
        return taken
    }

    private func armStartWaiter() {
        guard !startWaiterArmed else { return }
        startWaiterArmed = true
        awaitStart { [weak self] in
            guard let self else { return }
            queue.async { [weak self] in self?.startEnded() }
        }
    }

    /// The core's start ended (up, failed, or cancelled): decide again for what is held, like a query arriving now.
    private func startEnded() {
        startWaiterArmed = false
        guard !finished, leg == nil, !held.isEmpty else { return }
        let decision = decide()
        if case let .hold(expired) = decision {
            // Another start began at once: the queries stay held with their own arrival times, so the limit counts from
            // the first arrival however many starts follow.
            holdExpired = expired
            armStartWaiter()
            armHoldTimer()
            return
        }
        let waiting = takeHeld()
        resolve(decision, forwarding: waiting, queries: waiting)
    }

    private func armHoldTimer() {
        guard !holdTimerArmed, let oldest = held.first else { return }
        holdTimerArmed = true
        let delay = holdLimit - now().timeIntervalSince(oldest.at)
        schedule(max(0.01, delay)) { [weak self] in
            guard let self else { return }
            queue.async { [weak self] in self?.holdTimerFired() }
        }
    }

    private func holdTimerFired() {
        holdTimerArmed = false
        guard !finished else { return }
        let cutoff = now().addingTimeInterval(-holdLimit)
        let due = held.prefix { $0.at <= cutoff }.map(\.datagram)
        if !due.isEmpty {
            held.removeFirst(due.count)
            holdBudget.release(due.count)
            answerHeldExpired(due)
        }
        armHoldTimer()
    }

    // MARK: core leg

    /// Builds the leg's pump and registers its handle; the caller starts the pump (after the flow is open).
    private func makeLeg(_ coreLeg: DNSCoreLeg) -> UDPFlowPump {
        legSerial += 1
        let serial = legSerial
        let transport = DNSLegTransport(owner: self, serial: serial)
        let finishedHook = coreLeg.finished
        let pump = UDPFlowPump(flow: transport, fd: coreLeg.fd, idleTimeout: legIdleTimeout, onFinish: { finishedHook() })
        leg = Leg(serial: serial, pump: pump)
        legReadWaiting = nil
        pendingForLeg = []
        coreLeg.register(DNSLegHandle(pump: pump))
        return pump
    }

    fileprivate func legRead(serial: Int, _ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) {
        queue.async { [self] in
            guard !finished, leg?.serial == serial else { return }
            if pendingForLeg.isEmpty {
                legReadWaiting = completion
                ensureRead()
            } else {
                let batch = pendingForLeg
                pendingForLeg = []
                completion(batch, nil)
            }
        }
    }

    fileprivate func legWrite(serial: Int, _ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) {
        queue.async { [self] in
            guard !finished, leg?.serial == serial else { return completion(nil) }
            lastActivity = now()
            for datagram in datagrams { settle(datagram) }
            enqueueWrite(datagrams, completion: completion)
        }
    }

    /// The pump closed the leg (by itself, or by `terminate` from the registry): the flow stays open in local mode.
    fileprivate func legClosed(serial: Int) {
        queue.async { [self] in
            guard !finished, leg?.serial == serial else { return }
            leg = nil
            legReadWaiting = nil
            pendingForLeg = []
            modeSwitches += 1
            lastActivity = now()
            modeChanged(true)
            armIdleIfNeeded()
            // The querier must not wait for a retransmission: every query the dead association owed an answer gets SERVFAIL.
            let cutoff = now().addingTimeInterval(-Self.inFlightLife)
            let owed = inFlight.filter { $0.at >= cutoff }
            inFlight = []
            let replies = owed.compactMap { entry in
                DNSMessage.errorResponse(to: entry.query, rcode: DNSResponseCode.servfail)
                    .map { UDPDatagram(endpoint: entry.endpoint, payload: $0) }
            }
            localAnswers += replies.count
            if !replies.isEmpty { enqueueWrite(replies, completion: nil) }
            ensureRead()
        }
    }

    // MARK: in-flight queries

    /// Remembers a query forwarded to the core until its reply passes. Bounded: the oldest is dropped.
    private func track(_ datagram: UDPDatagram) {
        guard datagram.payload.count >= DNSMessage.headerLength, datagram.payload.count <= 4096,
              DNSMessage.question(of: datagram.payload) != nil else { return }
        let id = UInt16(datagram.payload[datagram.payload.startIndex]) << 8 | UInt16(datagram.payload[datagram.payload.startIndex + 1])
        // A retransmission replaces its earlier copy (same endpoint and ID).
        inFlight.removeAll { $0.id == id && $0.endpoint == datagram.endpoint }
        inFlight.append(InFlight(endpoint: datagram.endpoint, id: id, query: datagram.payload, at: now()))
        if inFlight.count > maxInFlight { inFlight.removeFirst(inFlight.count - maxInFlight) }
    }

    /// A reply from the core passes: the query it answers is no longer owed.
    private func settle(_ reply: UDPDatagram) {
        guard !inFlight.isEmpty, reply.payload.count >= 2 else { return }
        let id = UInt16(reply.payload[reply.payload.startIndex]) << 8 | UInt16(reply.payload[reply.payload.startIndex + 1])
        if let index = inFlight.firstIndex(where: { $0.id == id && $0.endpoint == reply.endpoint }) { inFlight.remove(at: index) }
    }

    // MARK: writes to the app flow

    /// One write at a time on the app flow, whoever it is for (the pump's replies and local answers).
    private func enqueueWrite(_ datagrams: [UDPDatagram], completion: (@Sendable (Error?) -> Void)?) {
        lastActivity = now()
        if completion == nil, writes.count >= Self.maxPendingWrites { return } // local answers only; the pump is bounded itself
        writes.append(PendingWrite(datagrams: datagrams, completion: completion))
        pumpWrites()
    }

    private func pumpWrites() {
        guard !writing, !finished, !writes.isEmpty else { return }
        let next = writes.removeFirst()
        writing = true
        flow.writeDatagrams(next.datagrams) { [self] error in
            queue.async { [self] in
                writing = false
                next.completion?(error)
                guard !finished else { return }
                if error != nil { return finish(.aborted) } // unrecoverable I/O on the app flow
                lastActivity = now()
                pumpWrites()
            }
        }
    }

    // MARK: idle and end

    private func armIdleIfNeeded() {
        guard !idleArmed else { return }
        armIdle(after: idleTimeout)
    }

    private func armIdle(after delay: TimeInterval) {
        idleArmed = true
        schedule(max(0.01, delay)) { [weak self] in
            guard let self else { return }
            queue.async { [weak self] in self?.idleFired() }
        }
    }

    private func idleFired() {
        idleArmed = false
        // In core mode the pump's own idle limit applies; entering local mode arms this again.
        guard !finished, leg == nil else { return }
        let quiet = now().timeIntervalSince(lastActivity)
        if quiet < idleTimeout {
            armIdle(after: idleTimeout - quiet)
        } else if writing || !writes.isEmpty || !inFlight.isEmpty || !held.isEmpty {
            armIdle(after: 1) // an answer is still on its way: not idle
        } else {
            finish(nil)
        }
    }

    private func reportEpisode() {
        guard let ended = episode else { return }
        episode = nil
        episodeEnded(ended, localAnswers, modeSwitches)
    }

    private func finish(_ kind: FlowCloseKind?) {
        guard !finished else { return }
        finished = true
        reportEpisode()
        let pump = leg?.pump
        leg = nil
        legReadWaiting = nil
        pendingForLeg = []
        inFlight = []
        writes = []
        _ = takeHeld()
        pump?.terminate(.aborted) // tells the core, closes the association; its close of the relay is ignored now
        flow.close(kind)
    }
}

/// The pump's view of the app flow: a relay to the owner, which holds the real flow. A pump read is answered by the owner's
/// read; a pump write goes through the owner's single writer; the pump closing the relay ends the leg, not the flow.
private final class DNSLegTransport: UDPFlowTransport, @unchecked Sendable {
    private let owner: DNSFlowOwner
    private let serial: Int

    init(owner: DNSFlowOwner, serial: Int) {
        self.owner = owner
        self.serial = serial
    }

    func open(_ completion: @escaping @Sendable (Error?) -> Void) { completion(nil) } // the owner opened the real flow
    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) { owner.legRead(serial: serial, completion) }
    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) {
        owner.legWrite(serial: serial, datagrams, completion)
    }
    func close(_ kind: FlowCloseKind?) { owner.legClosed(serial: serial) }
}

/// What the registry holds for a leg: ending it ends that association only (a stale handle never touches a newer leg,
/// because it is bound to its own pump).
private final class DNSLegHandle: LiveFlowHandle, @unchecked Sendable {
    private let pump: UDPFlowPump
    init(pump: UDPFlowPump) { self.pump = pump }
    func terminate(_ kind: FlowCloseKind) { pump.terminate(kind) }
}
