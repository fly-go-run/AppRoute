import Foundation
import Network
import NetworkExtension
import os.log
import SystemConfiguration

/// Enhanced mode (E0, `docs/specs/E0-enhanced-mode-prototype.md`): answers the system's DNS queries with the core's fake
/// IPs, so a flow that reaches the transparent proxy with only an address can be turned back into the domain the app
/// asked for. Everything that is not answered with a fake is forwarded unchanged.
///
/// Returning false from `handleNewFlow` terminates a DNS flow ("In this case the flow is terminated"), so every DNS flow is
/// accepted and each query decided on its own (`DNSQueryDecision`). A forward goes to the server the system chose (the
/// flow's original remote endpoint), which keeps corporate split DNS and captive-portal resolvers working.
/// Lifecycle: this provider and the transparent proxy are separate objects; stopping this one never stops the core.
final class DNSProxyProvider: NEDNSProxyProvider {
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "dns")
    private let responder = DNSQueryResponder()
    private let diagnostics = DNSDiagnosticCollector()

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        logger.info("dns proxy started")
        diagnostics.start()
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("dns proxy stopped, reason \(reason.rawValue)")
        diagnostics.stop()
        DispatchQueue.global(qos: .utility).async { [diagnostics] in diagnostics.flushStorage() }
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let pid = AppIdentityResolver.pid(auditToken: flow.metaData.sourceAppAuditToken)
        let context = DNSFlowContext(auditToken: flow.metaData.sourceAppAuditToken,
                                     signingIdentifier: flow.metaData.sourceAppSigningIdentifier,
                                     own: pid == ProcessInfo.processInfo.processIdentifier)
        switch flow {
        case let udp as NEAppProxyUDPFlow:
            responder.noteFlow(context, proto: "udp")
            DNSUDPFlowSession(flow: udp, context: context, responder: responder, diagnostics: diagnostics.scope()).start()
            return true
        case let tcp as NEAppProxyTCPFlow:
            responder.noteFlow(context, proto: "tcp")
            DNSTCPFlowSession(flow: tcp, context: context, responder: responder, diagnostics: diagnostics.scope()).start()
            return true
        default:
            return false
        }
    }
}

/// Who a DNS flow belongs to, as the system reports it (what `mDNSResponder` or an app that resolves by itself carries
/// is one of the things E0 measures).
struct DNSFlowContext: Sendable {
    var auditToken: Data?
    var signingIdentifier: String
    /// The query comes from this extension (the core's own lookups): never answered with a fake.
    var own: Bool
}

/// What to do with one query on a DNS flow.
enum DNSQueryResponse {
    case reply(Data)
    case forward
    /// DNS5: a strict app's query while the core starts; the session asks `DNSQueryResponder.hold` to wait for the start.
    case hold
    /// Neither an answer nor a forward (a blocked app's query that cannot even be refused): the flow is closed.
    case drop
}

/// Decides per query: reads the question, asks `DNSQueryDecision`, and gets the fake answer from the core. Thread-safe.
final class DNSQueryResponder: @unchecked Sendable {
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "dns")
    private let identities = AppIdentityResolver.shared
    private let lock = NSLock()
    private var seenSigningIdentifiers = Set<String>()
    private var supplemental: (domains: [String], at: TimeInterval)?
    private var refreshingSupplemental = false
    private let startHold = DNSStartHold(
        budget: DNSHoldBudget(),
        awaitStart: { EnhancedModeBridge.shared.whenCoreStartEnds($0) },
        schedule: { delay, work in DNSForwarder.queue.asyncAfter(deadline: .now() + delay, execute: work) })

    /// - Parameter mayHold: false for the second look at a held query, which is answered whatever the core is doing.
    func respond(to query: Data, context: DNSFlowContext, mayHold: Bool = true,
                 diagnostic: DNSDiagnosticCollector.Token? = nil) -> DNSQueryResponse {
        let question = DNSMessage.question(of: query)
        let current = EnhancedModeBridge.shared.current()
        // Nothing registered: the transparent proxy is not running, so nothing is decided on its policies and no fake is made.
        let access = DNSQueryDecision.access(snapshot: current?.snapshot, identity: identity(of: context), ownProcess: context.own,
                                             wasHeld: !mayHold)
        let issuingFakes = current?.issuingFakes ?? false
        let action = DNSQueryDecision.decide(question: question, issuingFakes: issuingFakes, access: access,
                                             ownProcess: context.own,
                                             supplementalDomains: issuingFakes ? supplementalDomains() : [],
                                             intranetDomains: current?.snapshot.intranetDomains ?? [])
        switch action {
        case .refuse:
            // DNS5: a strict app's query that cannot be answered only because the core is starting is held, not refused (a refusal
            // is cached by `mDNSResponder`). Never forwarded while held.
            if mayHold, DNSQueryDecision.holds(action, access: access, coreStarting: current?.snapshot.coreStarting ?? false) {
                diagnostic?.held()
                return .hold
            }
            return refusedReply(to: query, diagnostic: diagnostic)
        case .fake:
            let answer = EmbeddedCore.dnsExchange(query)
            switch DNSQueryDecision.finalAction(.fake, access: access, fakeAnswerAvailable: answer != nil) {
            case .fake:
                if let answer {
                    diagnostic?.path(.fake)
                    return .reply(answer)
                }
                diagnostic?.path(.forward)
                return .forward
            case .forward:
                diagnostic?.path(.forward)
                return .forward
            case .refuse:
                // A strict app's query the core could not answer: never forwarded (a forward is a direct exit).
                return refusedReply(to: query, diagnostic: diagnostic)
            }
        case .forward:
            // `decide` never gives a strict app a forward; this keeps it true if that ever changes.
            if access == .strict { return refusedReply(to: query, diagnostic: diagnostic) }
            diagnostic?.path(.forward)
            return .forward
        }
    }

    /// DNS5: waits for the core's start to end (or the hold limit), then decides the query again under what the start left: a
    /// fake or the core's answer, or the same refusal as before if the start failed or the limit passed. `completion` runs once,
    /// on any thread, and never gets `.hold`.
    func hold(_ query: Data, context: DNSFlowContext, diagnostic: DNSDiagnosticCollector.Token? = nil,
              completion: @escaping @Sendable (DNSQueryResponse) -> Void) {
        let held = startHold.hold { [self] outcome in
            switch outcome {
            case .startEnded: completion(respond(to: query, context: context, mayHold: false, diagnostic: diagnostic))
            case .limitPassed: completion(refusedReply(to: query, diagnostic: diagnostic))
            }
        }
        if !held { completion(refusedReply(to: query, diagnostic: diagnostic)) }
    }

    private func refusedReply(to query: Data, diagnostic: DNSDiagnosticCollector.Token?) -> DNSQueryResponse {
        guard let refused = DNSMessage.errorResponse(to: query, rcode: DNSResponseCode.refused) else {
            diagnostic?.path(.drop)
            return .drop
        }
        diagnostic?.path(.refuse)
        return .reply(refused)
    }

    /// The first flow of each signing identifier is logged (public: a signing identifier, never a name asked for): E0
    /// measures whether DNS flows carry the resolver's identity or the app's.
    func noteFlow(_ context: DNSFlowContext, proto: String) {
        lock.lock()
        let isNew = seenSigningIdentifiers.insert(context.signingIdentifier).inserted
        lock.unlock()
        if isNew {
            logger.info("dns flow (\(proto, privacy: .public)) from \(context.signingIdentifier, privacy: .public)\(context.own ? " (own process)" : "", privacy: .public)")
        }
    }

    private func identity(of context: DNSFlowContext) -> CoreIdentity? {
        guard let resolved = identities.resolve(auditToken: context.auditToken) else { return nil }
        return CoreIdentity(executablePath: resolved.executablePath, bundleIdentifier: resolved.appBundleIdentifier,
                            signingIdentifier: context.signingIdentifier, signed: resolved.signed)
    }

    /// Match domains of the system's supplemental resolvers (corporate split DNS, VPN), cached for a few seconds.
    /// `NetworkDNSDomains.current()` performs SCDynamicStore IPC and always runs outside `lock`; expired entries refresh
    /// asynchronously in the background so DNS query handling never stalls on system config IPC.
    private func supplementalDomains() -> [String] {
        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        if let cached = supplemental {
            if now - cached.at < 5 {
                lock.unlock()
                return cached.domains
            }
            if !refreshingSupplemental {
                refreshingSupplemental = true
                lock.unlock()
                DispatchQueue.global(qos: .utility).async { [self] in
                    let domains = NetworkDNSDomains.current().zones
                    let refreshedAt = ProcessInfo.processInfo.systemUptime
                    lock.lock()
                    supplemental = (domains, refreshedAt)
                    refreshingSupplemental = false
                    lock.unlock()
                }
                return cached.domains
            }
            lock.unlock()
            return cached.domains
        }
        lock.unlock()

        let domains = NetworkDNSDomains.current().zones
        let refreshedAt = ProcessInfo.processInfo.systemUptime
        lock.lock()
        supplemental = (domains, refreshedAt)
        lock.unlock()
        return domains
    }
}

// MARK: forwarding

/// One-shot exchange with the server the system chose: a UDP datagram (or a framed TCP message) out, one reply back.
/// The provider's own sockets: whether they are re-captured, and whether they need the flow's interface, is measured (E0 4).
private enum DNSForwarder {
    static let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-forward", qos: .userInitiated, attributes: .concurrent)
    static let timeout: TimeInterval = 5
    typealias Result = DNSForwardRetry.Result
    private static let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "dns")

    /// `reply` is called exactly once with a typed result. DNS8 re-sends one unanswered query on the same connection,
    /// within the existing five-second budget; the send hook counts actual copies, not another logical question.
    static func udp(_ query: Data, to endpoint: NWEndpoint, diagnostic: DNSDiagnosticCollector.Token?,
                    reply: @escaping @Sendable (Result) -> Void) {
        let connection = NWConnection(to: endpoint, using: .udp)
        let server = endpoint.debugDescription
        let once = Once(reply) { connection.cancel() }
        let forward = DNSForwardRetry(
            query: query, timeout: timeout,
            send: { bytes, sent in
                diagnostic?.sent()
                connection.send(content: bytes, completion: .contentProcessed { error in sent(error == nil) })
            },
            schedule: { delay, work in queue.asyncAfter(deadline: .now() + delay, execute: work) },
            deliver: { result, sends in
                if sends > 1 {
                    if result.answer != nil {
                        logger.info("dns forward re-sent, answered, server \(server, privacy: .public)")
                    } else {
                        logger.info("dns forward re-sent, no answer, server \(server, privacy: .public)")
                    }
                }
                once.finish(result)
            })
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard forward.ready() else { return }
                connection.receiveMessage { data, _, _, error in
                    forward.received(error == nil ? data : nil)
                }
            case .failed:
                forward.failed()
            case .cancelled:
                forward.cancelled()
            default:
                break
            }
        }
        forward.start()
        connection.start(queue: queue)
    }

    /// Calls `reply` once with the DNS answer (without the length prefix) or a typed failure.
    static func tcp(_ query: Data, over connection: NWConnection, diagnostic: DNSDiagnosticCollector.Token?,
                    reply: @escaping @Sendable (Result) -> Void) {
        let once = Once(reply) {}
        queue.asyncAfter(deadline: .now() + timeout) { once.finish(.timeout) }
        diagnostic?.sent()
        connection.send(content: DNSTCPFramer.frame(query), completion: .contentProcessed { error in
            if error != nil { once.finish(.transportError) }
        })
        connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { header, _, _, error in
            guard error == nil, let header, header.count == 2 else { once.finish(.transportError); return }
            let length = Int(header[header.startIndex]) << 8 | Int(header[header.startIndex + 1])
            guard length > 0 else { once.finish(.transportError); return }
            connection.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                if error == nil, let body, body.count == length { once.finish(.answer(body)) }
                else { once.finish(.transportError) }
            }
        }
    }

    /// Runs `cleanup` then `reply` once, even if cancellation schedules another terminal callback.
    final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var reply: (@Sendable (Result) -> Void)?
        private let cleanup: @Sendable () -> Void

        init(_ reply: @escaping @Sendable (Result) -> Void, cleanup: @escaping @Sendable () -> Void) {
            self.reply = reply
            self.cleanup = cleanup
        }

        func finish(_ result: Result) {
            lock.lock()
            let reply = self.reply
            self.reply = nil
            lock.unlock()
            guard let reply else { return }
            cleanup()
            reply(result)
        }
    }
}

private extension DNSForwardRetry.Result {
    var end: DNSDiagnosticCollector.End {
        switch self {
        case .answer: return .delivered // Successful completion belongs to the NE write callback, not this result.
        case .timeout: return .timeout
        case .transportError: return .transportError
        case .cancelled: return .cancelled
        }
    }
}

/// Shared concurrent target queue for per-session serial DNS queues, avoiding unbounded root queues under load.
private enum DNSSessionQueues {
    static let workers = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-session", qos: .userInitiated, attributes: .concurrent)
}

/// A DNS flow over UDP: each datagram is one query; the reply goes back "sent by" the server the query was addressed to.
private final class DNSUDPFlowSession: @unchecked Sendable {
    private let flow: NEAppProxyUDPFlow
    private let context: DNSFlowContext
    private let responder: DNSQueryResponder
    private let diagnostics: DNSDiagnosticCollector.Scope
    private var observations: [ObjectIdentifier: DNSDiagnosticCollector.Token] = [:]
    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-udp", target: DNSSessionQueues.workers)
    private var closed = false

    init(flow: NEAppProxyUDPFlow, context: DNSFlowContext, responder: DNSQueryResponder, diagnostics: DNSDiagnosticCollector.Scope) {
        self.flow = flow
        self.context = context
        self.responder = responder
        self.diagnostics = diagnostics
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error { close(error); return }
                readLoop()
            }
        }
    }

    private func readLoop() {
        flow.readDatagrams { [self] datagrams, error in
            queue.async { [self] in
                guard error == nil, let datagrams, !datagrams.isEmpty else {
                    close(error)
                    return
                }
                for (query, endpoint) in datagrams { handle(query, endpoint: endpoint) }
                readLoop()
            }
        }
    }

    private func handle(_ query: Data, endpoint: NWEndpoint) {
        let token = diagnostics.begin(.udp)
        if let token { observations[ObjectIdentifier(token)] = token }
        apply(responder.respond(to: query, context: context, diagnostic: token), to: query, endpoint: endpoint, token: token)
    }

    private func apply(_ response: DNSQueryResponse, to query: Data, endpoint: NWEndpoint, token: DNSDiagnosticCollector.Token?) {
        // A held query's answer can arrive after the flow closed: nothing is written or forwarded for it.
        guard !closed else { finish(token, .cancelled); return }
        switch response {
        case .hold:
            responder.hold(query, context: context, diagnostic: token) { [self] response in
                queue.async { [self] in apply(response, to: query, endpoint: endpoint, token: token) }
            }
        case let .reply(answer):
            write(answer, from: endpoint, token: token)
        case .forward:
            DNSForwarder.udp(query, to: endpoint, diagnostic: token) { [self] result in
                queue.async { [self] in
                    if case let .answer(answer) = result { write(answer, from: endpoint, token: token) }
                    else { finish(token, result.end) }
                }
            }
        case .drop:
            finish(token, .dropped)
        }
    }

    private func write(_ answer: Data, from endpoint: NWEndpoint, token: DNSDiagnosticCollector.Token?) {
        guard !closed else { finish(token, .cancelled); return }
        token?.reply(answer)
        flow.writeDatagrams([(answer, endpoint)]) { [self] error in
            queue.async { [self] in finish(token, error == nil ? .delivered : .writeError) }
        }
    }

    private func finish(_ token: DNSDiagnosticCollector.Token?, _ end: DNSDiagnosticCollector.End) {
        guard let token else { return }
        token.finish(end)
        observations.removeValue(forKey: ObjectIdentifier(token))
    }

    private func close(_ error: Error?) {
        guard !closed else { return }
        closed = true
        for token in observations.values { token.finish(.cancelled) }
        observations.removeAll()
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
    }
}

/// A DNS flow over TCP: length-prefixed messages, answered one at a time in order. The forwarding connection to the
/// original server is opened with the first query that needs it and kept for the flow.
private final class DNSTCPFlowSession: @unchecked Sendable {
    private let flow: NEAppProxyTCPFlow
    private let context: DNSFlowContext
    private let responder: DNSQueryResponder
    private let diagnostics: DNSDiagnosticCollector.Scope
    private var observation: DNSDiagnosticCollector.Token?
    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-tcp", target: DNSSessionQueues.workers)
    private var framer = DNSTCPFramer()
    private var pending: [Data] = []
    private var busy = false
    private var upstream: NWConnection?
    private var closed = false

    init(flow: NEAppProxyTCPFlow, context: DNSFlowContext, responder: DNSQueryResponder, diagnostics: DNSDiagnosticCollector.Scope) {
        self.flow = flow
        self.context = context
        self.responder = responder
        self.diagnostics = diagnostics
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                if let error { close(error); return }
                readLoop()
            }
        }
    }

    private func readLoop() {
        flow.readData { [self] data, error in
            queue.async { [self] in
                guard !closed else { return }
                guard error == nil, let data, !data.isEmpty else { close(error); return }
                pending += framer.append(data)
                if framer.pendingBytes > DNSTCPFramer.maxMessage + 2 { close(nil); return }
                processNext()
                readLoop()
            }
        }
    }

    private func processNext() {
        guard !busy, !closed, !pending.isEmpty else { return }
        busy = true
        let query = pending.removeFirst()
        observation = diagnostics.begin(.tcp)
        apply(responder.respond(to: query, context: context, diagnostic: observation), to: query)
    }

    private func apply(_ response: DNSQueryResponse, to query: Data) {
        switch response {
        case .hold:
            // `busy` stays set, so the flow's next query waits behind this one as it does behind any other.
            responder.hold(query, context: context, diagnostic: observation) { [self] response in
                queue.async { [self] in
                    guard !closed else { return }
                    apply(response, to: query)
                }
            }
        case let .reply(answer):
            send(answer)
        case .forward:
            forward(query)
        case .drop:
            finish(.dropped)
            close(nil)
        }
    }

    private func forward(_ query: Data) {
        guard let connection = upstreamConnection() else { finish(.transportError); close(nil); return }
        DNSForwarder.tcp(query, over: connection, diagnostic: observation) { [self] result in
            queue.async { [self] in
                guard case let .answer(answer) = result else { finish(result.end); close(nil); return }
                send(answer)
            }
        }
    }

    private func upstreamConnection() -> NWConnection? {
        if let upstream { return upstream }
        guard case .hostPort = flow.remoteFlowEndpoint else { return nil }
        let connection = NWConnection(to: flow.remoteFlowEndpoint, using: .tcp)
        connection.start(queue: DNSForwarder.queue)
        upstream = connection
        return connection
    }

    private func send(_ answer: Data) {
        observation?.reply(answer)
        flow.write(DNSTCPFramer.frame(answer)) { [self] error in
            queue.async { [self] in
                if error != nil { finish(.writeError); close(error); return }
                finish(.delivered)
                busy = false
                processNext()
            }
        }
    }

    private func close(_ error: Error?) {
        guard !closed else { return }
        closed = true
        finish(.cancelled)
        upstream?.cancel()
        upstream = nil
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
    }

    private func finish(_ end: DNSDiagnosticCollector.End) {
        observation?.finish(end)
        observation = nil
    }
}
