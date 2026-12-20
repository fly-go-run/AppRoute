import Foundation
import Network
import NetworkExtension
import os.log

/// Stage 1/S2a: TCP and UDP flows are forwarded into the embedded core with the app identity attached, so the core's
/// rules route per app; the extension also enforces app policies itself (`FlowDecision`): 禁止联网 and strict-mode
/// apps are closed, never sent direct, in every state. A UDP flow is accepted first and the core decides per
/// destination, asynchronously (U1): the extension hands a whole UDP flow back to the system only for its own sockets,
/// 直连 apps, link-scoped local destinations (link-local/multicast/broadcast, non-port-53, LAN1), the paused / core-down
/// cases for non-strict apps, and a 跟随默认 app's DNS to one of the system's own resolvers on the local network (DNS9). A TCP flow of a 跟随默认 app goes back too when it carries the hostname the app used and the core, asked in
/// process, says the rules send it DIRECT (BP1). Every handled flow writes one FlowRecord. A policy
/// change (app message) ends the live flows of the apps it closes or re-targets (`LiveFlowRegistry`).
final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "proxy")
    private let writer = FlowLogWriter()
    private let identities = AppIdentityResolver.shared
    private let ownPid = ProcessInfo.processInfo.processIdentifier
    private let routingState = RoutingState()
    /// DNS5: strict DNS queries held while the core starts, across all flows.
    private let dnsHoldBudget = DNSHoldBudget()
    /// Live core connections: source port -> flow id, so the core's events join the right `FlowRecord`.
    private let coreFlows = CoreFlowTable()
    /// Live TCP pumps per app, so a policy change can end the flows it closes or re-targets.
    private let liveFlows = LiveFlowRegistry()
    /// Enhanced mode (E0): the fake-IP range of this run; nil (the default) means every flow is classified as before.
    private let enhancedRange = OSAllocatedUnfairLock<FakeIPRange?>(initialState: nil)
    private let lastFakeIP = OSAllocatedUnfairLock<FakeIPResolution?>(initialState: nil)
    /// The newest subscription URLs (provider configuration at start, then `applyConfiguration` / `retryCore`); the core's
    /// apply calls read them. Never logged.
    private let secretURLs = SecretURLStore()
    /// What happened on this Mac that the owner may ask about later (EV1): kept seven days in events.jsonl, metadata only.
    private let events = EventFileStore(url: SharedPaths.eventLog, fileMode: LogFileAccess.mode, restrict: { LogFileAccess.restrict($0) })
    private let networkDiagnostics = NetworkDiagnosticLog()
    private let networkEvents = OSAllocatedUnfairLock(initialState: NetworkEventRecorder())
    private let coreEvents = OSAllocatedUnfairLock(initialState: CoreEventTracker())
    private lazy var recordEvent: @Sendable (EventRecord) -> Void = { [events] record in events.append(record) }
    /// Path changes and sleep/wake -> `AppRouteCoreNetworkEvent`. One log line per event with the core's connection counts, no
    /// hostnames. Every wake is logged with its time, to measure dark wakes later.
    private lazy var networkWatcher = NetworkWatcher(apply: { [logger, events, networkEvents] event, interface in
        let answer = EmbeddedCore.networkEvent(event)
        let summary = answer ?? "core not reachable"
        logger.info("network \(event.logDescription, privacy: .public): \(summary, privacy: .public)")
        let now = Date()
        for record in networkEvents.withLock({ $0.record(event, summary: answer, interface: interface, at: now) }) { events.append(record) }
    }, resolversRead: { [logger, systemResolvers] set in
        // DNS9: replaced on every reading; one line per change, addresses only (public metadata).
        guard systemResolvers.replace(set) else { return }
        logger.info("system resolvers: \(set.isEmpty ? "none" : set.descriptions.joined(separator: ", "), privacy: .public)")
    })
    /// DNS9: the system's current resolvers; `NetworkWatcher` keeps it, a flow only reads it (never a system call on the flow path).
    private let systemResolvers = SystemResolverStore()
    private let routingQueue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).routing-updates", qos: .userInitiated)
    private lazy var routingUpdates: ProviderMessageProcessor = {
        nonisolated(unsafe) let provider = self
        return ProviderMessageProcessor(
            executor: { [routingQueue] work in routingQueue.async(execute: work) },
            state: routingState,
            reload: { [recordEvent, logger] rules in
                let missing = try ExtensionEvents.recordingFailure(recordEvent) { try EmbeddedCore.reload(rules: rules) }
                Self.logV2Summary(logger)
                return missing
            },
            updateNodes: { [recordEvent, logger] links in
                let missing = try ExtensionEvents.recordingFailure(recordEvent) { try EmbeddedCore.updateNodes(shareLinks: links) }
                Self.logV2Summary(logger)
                return missing
            },
            apply: { [secretURLs, recordEvent, logger] links, rules, profile in
                let result = try ExtensionEvents.recordingFailure(recordEvent) {
                    try EmbeddedCore.apply(shareLinks: links, rules: rules, profile: profile, secretURLs: secretURLs.current)
                }
                Self.logV2Summary(logger)
                return result
            },
            groupIssues: { EmbeddedCore.groupIssues },
            coreStatus: { EmbeddedCore.status() },
            policyChanged: endChangedFlows,
            retryCore: { request in try provider.retryCore(request) },
            secretURLs: { [secretURLs] in secretURLs.set($0) },
            refreshSubscription: { try EmbeddedCore.refreshSubscription(id: $0) },
            analyzeClash: { try EmbeddedCore.analyzeClash(yaml: $0, localID: $1) },
            probeRuleSet: { try EmbeddedCore.probeRuleSet(url: $0, behavior: $1, format: $2) },
            tailscale: TailscaleControl(status: { EmbeddedCore.tailscaleStatus() }, perform: { try EmbeddedCore.tailscale($0) }),
            previewRoute: { request, snapshot in
                try RoutePreviewDecision.decide(request, snapshot: snapshot, fakeIPRange: provider.enhancedRange.withLock { $0 },
                                                resolvers: provider.systemResolvers.current, issuingFakeIPs: provider.issuingFakeIPs,
                                                core: { try EmbeddedCore.previewRoute(host: $0, port: $1, network: $2, identity: $3, flags: $4) })
            },
            diagnose: { request, snapshot in
                try RoutePreviewDecision.diagnose(request, snapshot: snapshot, fakeIPRange: provider.enhancedRange.withLock { $0 },
                                                  resolvers: provider.systemResolvers.current, issuingFakeIPs: provider.issuingFakeIPs,
                                                  core: { try EmbeddedCore.diagnose(host: $0, port: $1, identity: $2, flags: $3, timeoutMs: $4) })
            },
            testNodes: { try EmbeddedCore.testNodes(links: $0) })
    }()

    /// The core's one-line V2 summary (counts and option names only, see core/engine/v2summary.go), so `log stream` shows which
    /// nodes and components V2 serves without reading a file inside the extension's container. Public by construction.
    private static func logV2Summary(_ logger: Logger) {
        guard let line = EmbeddedCore.status()?.v2Summary, !line.isEmpty else { return }
        logger.notice("\(line, privacy: .public)") // notice: shown by a plain `log stream` and kept for `log show`
    }

    /// Which core start is current (generation tokens), so a late, cancelled or timed-out start never stops or
    /// replaces a newer core, and 完全停止 cancels any late success.
    private lazy var lifecycle = CoreLifecycle(
        core: CoreControl(
            reserve: { EmbeddedCore.reserveGeneration() },
            cancel: { EmbeddedCore.cancel(generation: $0) },
            start: { [logger] generation, settings in
                let began = ContinuousClock.now
                defer {
                    // Public metadata: how long the start took (first start downloads geodata).
                    logger.info("core start took \((ContinuousClock.now - began).formatted(.units(allowed: [.seconds, .milliseconds], width: .abbreviated)), privacy: .public)")
                }
                try EmbeddedCore.start(generation: generation, homeDirectory: Self.coreHomeDirectory, settings: settings)
                Self.logV2Summary(logger)
            },
            stop: { EmbeddedCore.stop(generation: $0) }),
        state: routingState,
        environment: CoreLifecycleEnvironment(
            background: { work in DispatchQueue.global(qos: .userInitiated).async(execute: work) },
            schedule: { delay, fire in
                nonisolated(unsafe) let item = DispatchWorkItem(block: fire)
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + delay, execute: item)
                return { item.cancel() }
            },
            routingQueue: { [routingQueue] work in routingQueue.async(execute: work) },
            reload: { [recordEvent, logger] rules in
                let missing = try ExtensionEvents.recordingFailure(recordEvent) { try EmbeddedCore.reload(rules: rules) }
                Self.logV2Summary(logger)
                return missing
            },
            apply: { [secretURLs, recordEvent, logger] links, rules, profile in
                let result = try ExtensionEvents.recordingFailure(recordEvent) {
                    try EmbeddedCore.apply(shareLinks: links, rules: rules, profile: profile, secretURLs: secretURLs.current)
                }
                Self.logV2Summary(logger)
                return result
            },
            startMissingTargets: { EmbeddedCore.missingTargets },
            startGroupIssues: { EmbeddedCore.groupIssues },
            policyChanged: endChangedFlows,
            log: { [logger] level, message in
                switch level {
                case .info: logger.info("\(message, privacy: .public)")
                case .warning: logger.warning("\(message, privacy: .public)")
                case .error: logger.error("\(message, privacy: .public)")
                }
            },
            switchedOn: { [logger, events, coreEvents] snapshot in
                if let record = coreEvents.withLock({ $0.switchedOn(running: snapshot.coreRunning, error: snapshot.coreError, at: Date()) }) {
                    events.append(record)
                }
                if snapshot.coreRunning, !snapshot.missingTargets.isEmpty {
                    // The names are the user's group names: private. A strict app's policy routes to REJECT; the others fall back (R1).
                    logger.warning("\(snapshot.missingTargets.count, privacy: .public) app policy target(s) not found: \(snapshot.missingTargets.sorted().joined(separator: ", "), privacy: .private)")
                }
                if snapshot.coreRunning, !snapshot.groupIssues.isEmpty {
                    // Hollow groups are hidden and block whatever targets them; the names are the user's: private.
                    logger.warning("\(snapshot.groupIssues.count, privacy: .public) profile group(s) without members: \(snapshot.groupIssues.sorted().joined(separator: ", "), privacy: .private)")
                }
            },
            coreFailed: { [events, coreEvents] error in
                // A slow start is not a failure; it can still succeed, and that success is not a recovery.
                guard !(error is CoreStartSequence.TimedOut) else { return }
                events.append(coreEvents.withLock { $0.startFailed(detail: CoreStartSequence.message(for: error), at: Date()) })
            }))

    /// A policy or missing-target change ends the live flows whose decision changed.
    private lazy var endChangedFlows: @Sendable (RoutingState.Snapshot, RoutingState.Snapshot) -> Void = { [liveFlows, writer] old, new in
        let now = Date()
        for killed in liveFlows.terminateChanged(from: old, to: new) {
            // The flow's own record is already written; this update adds why it ended. Metadata only.
            writer.append(FlowUpdate(flowID: killed.flowID, timestamp: now, rule: nil, rulePayload: nil, chain: nil,
                                     uploadBytes: nil, downloadBytes: nil, closedAt: now, reason: FlowReason.policyChanged))
        }
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let completionHandler = completionHandler
        nonisolated(unsafe) let provider = self
        nonisolated(unsafe) let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        lifecycle.activate()
        events.start()
        networkDiagnostics.start()
        #if !APPROUTE_RUST_CORE
        reportCoreCrashLog()
        #endif
        // Policies and the paused flag come first and independent of the core: a restarted extension enforces
        // 禁止联网 and strict mode (and stays paused if it was) even if the core below cannot start.
        let routing = RoutingConfiguration(providerConfiguration: configuration)
        routingState.setPolicies(routing.policies)
        routingState.setPaused(routing.paused)
        routingState.setProfile(configuration?[CoreConfigurationKey.profile] as? String)
        // Enhanced mode: the switch decides whether new fake IPs are issued; the range last used (remembered in the
        // extension's data until the next reboot) decides which flows are recognised as fake-IP flows, so they are still
        // never handed to the system after the switch went off. With neither, nothing below changes.
        let rangeStore = FakeIPRangeStore(directory: Self.coreHomeDirectory)
        let fakeIP = FakeIPResolution.resolve(providerConfiguration: configuration, remembered: rangeStore.load(),
                                              bootSession: SystemBoot.session)
        rangeStore.apply(fakeIP)
        enhancedRange.withLock { $0 = fakeIP.range }
        lastFakeIP.withLock { $0 = fakeIP }
        if let configuration { secretURLs.set(SecretURLs.read(configuration)) }
        if fakeIP.issuing { EnhancedModeBridge.shared.register(state: routingState, enabled: true) }
        networkWatcher.start()
        // The core reports each connection's rule, chain and traffic here; they are written as `FlowUpdate` lines.
        // Never logged (rule payloads can be hostnames).
        EmbeddedCore.setEventHandler { [routingQueue, coreFlows, writer, liveFlows, routingState, endChangedFlows, networkDiagnostics] event in
            if event.isNetworkDiagnostic {
                if event.token == 0, event.port == 0, let diagnostic = event.diagnostic {
                    networkDiagnostics.append(atMs: event.at, diagnostic: diagnostic)
                }
                return
            }
            if event.isMissingTargetsChange {
                // ArEventHook borrows the core's worker. Read the latest policy after returning.
                routingQueue.async {
                    MissingTargetsSync.apply(state: routingState, currentMissing: { EmbeddedCore.missingTargets },
                                             currentGroupIssues: { EmbeddedCore.groupIssues }, policyChanged: endChangedFlows)
                }
                return
            }
            if let update = coreFlows.update(for: event) { writer.append(update) }
            // A strict flow the core refused to dial because its policy resolves to DIRECT: tell the app the host is
            // unreachable (as for a strict app while the node or core is down), not just that the stream ended.
            if event.isFinal, event.failure == FlowFailure.strictDirect {
                liveFlows.terminate(token: event.token, kind: .hostUnreachable)
            }
        }
        var settings: CoreStartSettings?
        do {
            settings = try CoreStartSettings(providerConfiguration: configuration, fakeIP: fakeIP)
        } catch {
            // Capture and enforcement still come up (the owner's restrictive apps stay closed); the core stays down.
            logger.error("invalid core configuration (\(CoreErrorCategory.other, privacy: .public)): \(error.localizedDescription, privacy: .public)")
        }
        // Capture first: `CoreStartSequence` applies the network settings and completes the start as soon as they are
        // applied; the core starts in the background (a cold start downloads geodata for many seconds). Until it runs,
        // 禁止联网 and strict apps are closed and the others go direct.
        lifecycle.launch(settings: settings, applySettings: { done in provider.applyNetworkSettings(done) },
                         completion: { [events] error in
                             if error == nil { events.append(ExtensionEvents.started(at: Date())) }
                             completionHandler(error)
                         })
    }

    /// Called on routingQueue; a retry never tears down the system extension or its capture settings.
    private func retryCore(_ request: CoreRetryRequest) throws {
        let base = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let config = request.restartConfiguration(base: base, currentSecretURLs: secretURLs.current)
        if config[CoreConfigurationKey.secretURLs] != nil { secretURLs.set(SecretURLs.read(config)) }
        // The enhanced-mode choice of this extension run (range remembered across restarts) stays what startProxy resolved.
        let settings = try CoreStartSettings(providerConfiguration: config, fakeIP: lastFakeIP.withLock { $0 })
        guard lifecycle.launch(settings: settings) else { throw NodeUpdateUnsupported() }
    }

    #if !APPROUTE_RUST_CORE
    /// The Go runtime's crash output goes to core-crash.log; one public line when a crash happened since the last start.
    private func reportCoreCrashLog() {
        let result = EmbeddedCore.setupCrashLog()
        if !result.ok {
            logger.error("core crash log could not be set up (\(CoreErrorCategory.other, privacy: .public))")
        } else if let crashedAt = result.unreported {
            logger.error("core crashed previously at \(crashedAt.formatted(.iso8601), privacy: .public), see core-crash.log")
            events.append(ExtensionEvents.coreCrashed(crashedAt: crashedAt, at: Date()))
        }
    }

    #endif

    private func applyNetworkSettings(_ completionHandler: @escaping (Error?) -> Void) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0, protocol: .TCP, direction: .outbound),
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0, protocol: .UDP, direction: .outbound),
        ]
        nonisolated(unsafe) let completionHandler = completionHandler
        setTunnelNetworkSettings(settings) { [logger] error in
            if let error {
                // A core already running is stopped by `CoreStartSequence`.
                logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
            } else {
                logger.info("transparent proxy started (core forwarding)")
                // From now on the DNS proxy may answer with fake IPs (a no-op unless enhanced mode registered).
                EnhancedModeBridge.shared.setCaptureApplied(true)
            }
            completionHandler(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("transparent proxy stopped, reason \(reason.rawValue)")
        // A core still starting is cancelled: it stops itself when its start returns, and cannot touch a newer one.
        let deactivation = lifecycle.deactivate()
        EnhancedModeBridge.shared.unregister()
        networkWatcher.stop()
        events.append(ExtensionEvents.stopped(reason: reason.rawValue, at: Date()))
        events.stop()
        networkDiagnostics.stop()
        nonisolated(unsafe) let completionHandler = completionHandler
        let stop = deactivation.stop
        if deactivation.wasStarting {
            // The stop would wait for a start that may be downloading geodata; the system's stop does not.
            DispatchQueue.global(qos: .utility).async { stop() }
        }
        DispatchQueue.global(qos: .userInitiated).async { [writer, events, networkDiagnostics] in
            if !deactivation.wasStarting { stop() }
            writer.flush()
            events.flush()
            networkDiagnostics.flush()
            completionHandler()
        }
    }

    // MARK: sleep and wake

    override func sleep(completionHandler: @escaping () -> Void) {
        networkWatcher.willSleep()
        completionHandler()
    }

    override func wake() {
        logger.info("wake at \(Date().formatted(.iso8601), privacy: .public)")
        networkWatcher.didWake()
    }

    // MARK: app messages

    /// The app pushes changed app policies here; they are applied to the running core without a restart, strictly in
    /// arrival order (serial queue). Never logs the message body (it carries the user's rules) or a core error text
    /// (it could quote a rule line): the reply's error is already redacted.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        nonisolated(unsafe) let completionHandler = completionHandler
        #if APPROUTE_RUST_CORE
        if let request = try? JSONDecoder().decode(SubscriptionNodeRequest.self, from: messageData) {
            DispatchQueue.global(qos: .userInitiated).async {
                completionHandler?(EmbeddedCore.cachedNode(request.subscriptionNode))
            }
            return
        }
        #endif
        routingUpdates.handle(messageData) { [logger] reply in
            var reply = reply
            reply.status?.extensionBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
            if !reply.ok {
                logger.error("routing update failed: \(reply.error ?? "unknown", privacy: .public) (\(reply.category ?? CoreErrorCategory.other, privacy: .public))")
            }
            completionHandler?(ProviderMessageHandler.encode(reply))
        }
    }

    // MARK: TCP

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        // UDP flows arrive through handleNewUDPFlow below; anything else here is TCP.
        guard let tcp = flow as? NEAppProxyTCPFlow else {
            // Unknown flow type: refuse it rather than let the system carry it unseen.
            record(flow, proto: "tcp", remoteEndpoint: nil, identity: nil, handling: .failed)
            close(flow)
            return true
        }
        let remote = describe(tcp.remoteFlowEndpoint)
        // Loop guard first and by pid only: it must hold even when the identity lookup fails.
        if Self.pid(of: tcp) == ownPid {
            record(tcp, proto: "tcp", remoteEndpoint: remote, identity: nil, handling: .direct)
            return false
        }

        let identity = identities.resolve(auditToken: tcp.metaData.sourceAppAuditToken)
        // One snapshot for the decision, so the generation check after registration knows what it was decided under.
        let decidedUnder = routingState.snapshot
        let coreIdentity = CoreIdentity(
            executablePath: identity?.executablePath, bundleIdentifier: identity?.appBundleIdentifier,
            signingIdentifier: tcp.metaData.sourceAppSigningIdentifier, signed: identity?.signed)
        let resolvedPolicy = decidedUnder.index.resolve(coreIdentity)
        let appPolicy: AppPolicy.Action? = if case let .policy(found) = resolvedPolicy { found.action } else { nil }
        let hostname = tcp.remoteHostname.flatMap { $0.isEmpty ? nil : $0 }
        let fakeIP = isFakeIP(tcp.remoteFlowEndpoint)
        let tailnet = Self.isTailnet(tcp.remoteFlowEndpoint)
        // The address decides, never the name: `nas` resolved to a public or tailnet IP is not the local network.
        let local = LocalNetwork.contains(tcp.remoteFlowEndpoint)
        let systemResolver = isSystemResolver(tcp.remoteFlowEndpoint, hostname: hostname)
        var verdict = decidedUnder.decide(resolved: resolvedPolicy, identity: coreIdentity, transport: .tcp, ownProcess: false,
                                          hostname: hostname, fakeIPDestination: fakeIP, tailnetDestination: tailnet,
                                          localNetwork: local, systemResolver: systemResolver)
        var directMatch: CoreDirectMatch?
        if verdict.action == .core {
            // Decisions and the live-flow registry keep the identity as it is, so a later bundle or path policy still finds the
            // flow; only what the core is given carries the signed key its `IN-USER` rule matches (`AppPolicyIndex.forCore`).
            let coreView = decidedUnder.index.forCore(coreIdentity)
            let destination = Self.destination(of: tcp)
            // BP1, BP2: a plain 跟随默认 core flow is first asked of the core, in process (no lookup, no sniffing, no wait): by the hostname
            // the app used, by address when it carries none, and for a DNS query to a current system resolver (by queried domain when macOS
            // supplies one, else by off-local resolver address). If the rules send it DIRECT and there is no name left to sniff, the system
            // carries it and it survives the extension. `RuleDirectAsk` gates who is asked; `FlowDecision` still guards the answer.
            if appPolicy == nil, verdict == FlowDecision.Verdict(action: .core, handling: .core), !fakeIP, !tailnet {
                if let question = RuleDirectAsk.question(policy: appPolicy, verdict: verdict, hostname: hostname,
                                                         systemAddress: destination?.systemAddress,
                                                         endpointAddress: Self.addressText(of: tcp.remoteFlowEndpoint),
                                                         port: destination?.port ?? 0, fakeIPDestination: fakeIP, tailnetDestination: tailnet),
                   let match = EmbeddedCore.matchDirect(question, identity: coreView) {
                    directMatch = match
                    verdict = decidedUnder.decide(resolved: resolvedPolicy, identity: coreIdentity, transport: .tcp, ownProcess: false,
                                                  hostname: hostname, fakeIPDestination: fakeIP, tailnetDestination: tailnet,
                                                  localNetwork: local, systemResolver: systemResolver, ruleDirect: true)
                } else if let match = RuleDirectAsk.dnsMatch(
                    policy: appPolicy, verdict: verdict, endpoint: tcp.remoteFlowEndpoint, network: "tcp", hostname: hostname,
                    resolvers: systemResolvers.current, issuingFakeIPs: issuingFakeIPs, fakeIPDestination: fakeIP,
                    tailnetDestination: tailnet, ask: { EmbeddedCore.matchDirect($0, identity: coreView) }) {
                    directMatch = match
                    verdict = decidedUnder.decide(resolved: resolvedPolicy, identity: coreIdentity, transport: .tcp, ownProcess: false,
                                                  hostname: hostname, fakeIPDestination: fakeIP, tailnetDestination: tailnet,
                                                  localNetwork: local, systemResolver: true)
                }
            }
            if verdict.action == .core {
                guard let destination else {
                    fail(tcp, remoteEndpoint: remote, identity: identity, reason: "no destination")
                    return true
                }
                let dnsByQuery = Self.isDNSPort(tcp.remoteFlowEndpoint) && appPolicy == nil
                    && verdict == FlowDecision.Verdict(action: .core, handling: .core)
                    && RuleDirectAsk.dnsQueryHost(hostname) != nil
                let openFlags = verdict.coreFlags | (dnsByQuery ? FlowDecision.CoreFlowFlags.dnsByQuery : 0)
                do {
                    // The record is written inside `begin`, before any early core event is flushed via `onBuffered`.
                    // The source port is freed when the pump finishes, independent of the core's events (a port the core
                    // still holds is refused and `begin` picks another).
                    let (fd, token, flowID) = try coreFlows.begin(onBuffered: { [writer] updates in
                        for update in updates { writer.append(update) }
                    }) { sourcePort, token, flowID in
                        let fd: Int32
                        do {
                            fd = try EmbeddedCore.openTCP(host: destination.host, port: destination.port,
                                                          identity: coreView, sourcePort: sourcePort, token: token,
                                                          flags: openFlags, systemAddress: destination.systemAddress)
                        } catch let failure as EmbeddedCore.Failure where failure.isPortInUse {
                            throw CoreFlowTable.PortInUse()
                        }
                        record(tcp, proto: "tcp", remoteEndpoint: remote, identity: identity, handling: .core,
                               reason: verdict.reason, id: flowID, coreSourcePort: sourcePort)
                        return (fd, token, flowID)
                    }
                    let pump = TCPFlowPump(flow: tcp, fd: fd, onFinish: { [coreFlows, liveFlows] in
                        coreFlows.portFinished(token: token)
                        liveFlows.remove(token: token)
                    })
                    // Registered before the pump starts, so a pump that finishes at once cannot remove it first; a policy
                    // change between the decision and now is caught by the check inside `register`, which ends the pump
                    // before it ever opens the flow (`start` does nothing on a terminated pump).
                    let killed = liveFlows.register(token: token, flowID: flowID, identity: coreIdentity, handle: pump,
                                                    decidedUnder: decidedUnder, current: { [routingState] in routingState.snapshot })
                    recordPolicyChanged(killed)
                    pump.start()
                    return true
                } catch {
                    logger.error("core refused a flow: \(error.localizedDescription, privacy: .public)")
                    // A DNS flow that policy handed to the core must not fall back
                    // to the system resolver after a failed open.
                    if Self.isDNSPort(tcp.remoteFlowEndpoint) {
                        fail(tcp, remoteEndpoint: remote, identity: identity, reason: FlowReason.coreUnavailable)
                        return true
                    }
                    // A fake-IP flow stays a fake-IP flow here: the system cannot reach the address, so it is closed.
                    verdict = routingState.decide(identity: coreIdentity, transport: .tcp, ownProcess: false,
                                                  routing: .coreUnavailable, hostname: hostname, fakeIPDestination: fakeIP,
                                                  tailnetDestination: tailnet, localNetwork: local)
                }
            }
        }
        let recordID = UUID()
        record(tcp, proto: "tcp", remoteEndpoint: remote, identity: identity, handling: verdict.handling, reason: verdict.reason, id: recordID)
        if verdict.reason == FlowReason.ruleDirect || verdict.reason == FlowReason.systemDNS,
           let match = directMatch, match.hasDetails {
            recordMatch(match, flowID: recordID)
        }
        if verdict.action == .direct { return false }
        close(tcp, kind: FlowCloseCode.kind(for: verdict))
        return true
    }

    /// The rule and route the core matched for a flow it handed to the system, so 连接 explains it like a core one. The flow has no bytes
    /// and no end.
    private func recordMatch(_ match: CoreDirectMatch, flowID: UUID) {
        writer.append(FlowUpdate(flowID: flowID, timestamp: Date(), rule: match.rule, rulePayload: match.payload, chain: match.chain,
                                 uploadBytes: nil, downloadBytes: nil, closedAt: nil, mode: match.mode))
    }

    /// The flow's own record is already written; this update adds why it ended. Metadata only.
    private func recordPolicyChanged(_ killed: [LiveFlowRegistry.Killed]) {
        let now = Date()
        for item in killed {
            writer.append(FlowUpdate(flowID: item.flowID, timestamp: now, rule: nil, rulePayload: nil, chain: nil,
                                     uploadBytes: nil, downloadBytes: nil, closedAt: now, reason: FlowReason.policyChanged))
        }
    }

    /// A flow the extension cannot handle at all (no destination): closed and recorded as failed.
    private func fail(_ flow: NEAppProxyTCPFlow, remoteEndpoint: String?, identity: AppIdentity?, reason: String) {
        logger.error("core refused a flow: \(reason, privacy: .public)")
        record(flow, proto: "tcp", remoteEndpoint: remoteEndpoint, identity: identity, handling: .failed)
        close(flow)
    }

    private func close(_ flow: NEAppProxyFlow, kind: FlowCloseKind = .aborted) {
        flow.closeReadWithError(kind.flowError)
        flow.closeWriteWithError(kind.flowError)
    }

    // MARK: UDP

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: NWEndpoint) -> Bool {
        let remote = describe(remoteEndpoint)
        // Loop guard first and by pid only, as for TCP: the core's own UDP (a Hysteria 2 node, DNS) must never re-enter it.
        if Self.pid(of: flow) == ownPid {
            record(flow, proto: "udp", remoteEndpoint: remote, identity: nil, handling: .direct)
            return false
        }
        let identity = identities.resolve(auditToken: flow.metaData.sourceAppAuditToken)
        var hostname: String?
        if case let .hostPort(.name(name, _), _) = remoteEndpoint { hostname = name }
        // Only the whole-flow cases are decided here. Rule matching, DNS and dialling happen in the core, per
        // destination and asynchronously, so nothing on this path waits for the network.
        let coreIdentity = CoreIdentity(
            executablePath: identity?.executablePath, bundleIdentifier: identity?.appBundleIdentifier,
            signingIdentifier: flow.metaData.sourceAppSigningIdentifier, signed: identity?.signed)
        let context = FlowRecordContext(flow)
        let decide = { [self] (systemResolver: Bool) in
            decideUDP(context: context, remote: remote, remoteEndpoint: remoteEndpoint, identity: identity,
                      coreIdentity: coreIdentity, hostname: hostname, systemResolver: systemResolver)
        }
        // DNS9, BP2: only the flow's first decision may hand it to the system (return false). Once `DNSFlowOwner` holds a flow it cannot
        // be given away, so its re-decision of a later query never asks for it. A resolver off the local network is first asked of the
        // core (BP2), for a 跟随默认 app only.
        var systemResolver = isSystemResolver(remoteEndpoint, hostname: context.hostname)
        var directMatch: CoreDirectMatch?
        if !systemResolver, Self.isDNSPort(remoteEndpoint) {
            let snapshot = routingState.snapshot
            let fake = isFakeIP(remoteEndpoint), tailnet = Self.isTailnet(remoteEndpoint)
            let resolved = snapshot.index.resolve(coreIdentity)
            let appPolicy: AppPolicy.Action? = if case let .policy(found) = resolved { found.action } else { nil }
            if appPolicy == nil, !fake, !tailnet {
                let plain = snapshot.decide(resolved: resolved, identity: coreIdentity, transport: .udp, ownProcess: false,
                                            hostname: hostname, fakeIPDestination: fake, tailnetDestination: tailnet)
                directMatch = RuleDirectAsk.dnsMatch(
                    policy: appPolicy, verdict: plain, endpoint: remoteEndpoint, network: "udp",
                    hostname: context.hostname, resolvers: systemResolvers.current, issuingFakeIPs: issuingFakeIPs,
                    fakeIPDestination: fake, tailnetDestination: tailnet,
                    ask: { EmbeddedCore.matchDirect($0, identity: snapshot.index.forCore(coreIdentity)) })
                systemResolver = directMatch != nil
            }
        }
        let outcome = decide(systemResolver)
        if Self.isDNSPort(remoteEndpoint) {
            return handleNewDNSFlow(flow, outcome: outcome, context: context, remote: remote, identity: identity,
                                    coreIdentity: coreIdentity, directMatch: directMatch, decide: { decide(false) })
        }
        switch outcome {
        case let .core(opened, decidedUnder):
            let (fd, token, flowID) = opened
            let pump = UDPFlowPump(flow: NEUDPFlowTransport(flow: flow), fd: fd, onFinish: { [coreFlows, liveFlows] in
                coreFlows.portFinished(token: token)
                liveFlows.remove(token: token)
            })
            // Registered before the pump starts, like TCP: a policy change between the decision and now ends the
            // flow before it opens (turning strict on included, which the registry treats as ending a UDP flow).
            let killed = liveFlows.register(token: token, flowID: flowID, identity: coreIdentity, handle: pump,
                                            transport: .udp, decidedUnder: decidedUnder,
                                            current: { [routingState] in routingState.snapshot })
            recordPolicyChanged(killed)
            pump.start()
            return true
        case let .other(verdict):
            record(context, proto: "udp", remoteEndpoint: remote, identity: identity, handling: verdict.handling, reason: verdict.reason)
            if verdict.action == .direct { return false }
            close(flow, kind: FlowCloseCode.kind(for: verdict))
            return true
        }
    }

    private typealias OpenedUDP = (fd: Int32, token: UInt64, flowID: UUID)

    /// The UDP decision of a new flow, and of a DNS flow's next query (DNS4): the verdict, then the core open, then the
    /// verdict again as if the core were unavailable when it refuses. The flow's record is written when the core takes it.
    private func decideUDP(context: FlowRecordContext, remote: String, remoteEndpoint: NWEndpoint, identity: AppIdentity?,
                           coreIdentity: CoreIdentity, hostname: String?, systemResolver: Bool) -> UDPFlowOutcome<OpenedUDP> {
        UDPFlowDecider.decide(
            snapshot: routingState.snapshot, identity: coreIdentity, hostname: hostname,
            // The flow's first endpoint decides the whole flow for fake IP, tailnet and link-scoped local destinations
            // (link-local/multicast/broadcast, non-port-53, so AWDL/Continuity/Bonjour keep native macOS sockets).
            fakeIP: isFakeIP(remoteEndpoint), tailnet: Self.isTailnet(remoteEndpoint),
            linkScopedLocal: LocalNetwork.isLinkScoped(remoteEndpoint), systemResolver: systemResolver,
            failClosedOnOpenError: Self.isDNSPort(remoteEndpoint),
            open: { verdict, coreView, decidedUnder in
                try coreFlows.begin(onBuffered: { [writer] updates in
                    for update in updates { writer.append(update) }
                }) { sourcePort, token, flowID in
                    let fd: Int32
                    do {
                        let hint = FlowDestination.udpHint(hostname: context.hostname, endpoint: remoteEndpoint)
                        var flags = verdict.coreFlags
                        #if APPROUTE_RUST_CORE
                        if flags == 0, Self.isDNSPort(remoteEndpoint), decidedUnder.index.resolve(coreIdentity) == .none {
                            flags = FlowDecision.CoreFlowFlags.dnsByQuery
                        }
                        #endif
                        fd = try EmbeddedCore.openUDP(identity: coreView, sourcePort: sourcePort, token: token,
                                                      flags: flags, hint: hint)
                    } catch let failure as EmbeddedCore.Failure where failure.isPortInUse {
                        throw CoreFlowTable.PortInUse()
                    }
                    record(context, proto: "udp", remoteEndpoint: remote, identity: identity, handling: .core,
                           reason: verdict.reason, id: flowID, coreSourcePort: sourcePort)
                    return (fd, token, flowID)
                }
            },
            openFailed: { [logger] error in logger.error("core refused a flow: \(error.localizedDescription, privacy: .public)") })
    }

    /// DNS4: a UDP flow to port 53 is never ended because of the core or a policy. `DNSFlowOwner` holds it and answers each
    /// query locally (SERVFAIL, REFUSED for 禁止联网) while the core cannot take it, and decides again on the next query.
    /// Only a `.direct` verdict at flow start is returned as false; later it is answered SERVFAIL too (the app's next flow, a new
    /// one, goes direct as usual).
    private func handleNewDNSFlow(_ flow: NEAppProxyUDPFlow, outcome: UDPFlowOutcome<OpenedUDP>, context: FlowRecordContext,
                                  remote: String, identity: AppIdentity?, coreIdentity: CoreIdentity, directMatch: CoreDirectMatch?,
                                  decide: @escaping () -> UDPFlowOutcome<OpenedUDP>) -> Bool {
        nonisolated(unsafe) let provider = self
        nonisolated(unsafe) let decide = decide
        let episodes = DNSLocalRecords()
        let translate: @Sendable (UDPFlowOutcome<OpenedUDP>) -> DNSFlowDecision = { outcome in
            provider.dnsDecision(outcome, context: context, remote: remote, identity: identity, coreIdentity: coreIdentity, episodes: episodes)
        }
        if case let .other(verdict) = outcome, verdict.action == .direct {
            let recordID = UUID()
            record(context, proto: "udp", remoteEndpoint: remote, identity: identity, handling: verdict.handling, reason: verdict.reason, id: recordID)
            if verdict.reason == FlowReason.systemDNS, let directMatch, directMatch.hasDetails {
                recordMatch(directMatch, flowID: recordID)
            }
            return false
        }
        DNSFlowOwner(
            flow: NEUDPFlowTransport(flow: flow), initial: translate(outcome),
            decide: { translate(decide()) },
            holdBudget: dnsHoldBudget,
            awaitStart: { [routingState] work in routingState.whenStartEnds(work) },
            episodeEnded: { [writer] episode, answers, switches in
                let now = Date()
                writer.append(FlowUpdate(flowID: episode, timestamp: now, closedAt: now, localAnswers: answers, modeSwitches: switches))
            },
            modeChanged: { [logger] local in
                // Metadata only: no name, no server.
                logger.info("dns flow now answers \(local ? "locally" : "through the core", privacy: .public)")
            }).start()
        return true
    }

    private func dnsDecision(_ outcome: UDPFlowOutcome<OpenedUDP>, context: FlowRecordContext, remote: String,
                             identity: AppIdentity?, coreIdentity: CoreIdentity, episodes: DNSLocalRecords) -> DNSFlowDecision {
        switch outcome {
        case let .core(opened, decidedUnder):
            episodes.reset()
            let (fd, token, flowID) = opened
            nonisolated(unsafe) let provider = self
            return .core(DNSCoreLeg(
                fd: fd,
                register: { [liveFlows, routingState] handle in
                    // Registered before the pump starts; a change since the decision ends the leg here, not the flow.
                    let killed = liveFlows.register(token: token, flowID: flowID, identity: coreIdentity, handle: handle,
                                                    transport: .udp, decidedUnder: decidedUnder,
                                                    current: { routingState.snapshot })
                    provider.recordPolicyChanged(killed)
                },
                finished: { [coreFlows, liveFlows] in
                    coreFlows.portFinished(token: token)
                    liveFlows.remove(token: token)
                }))
        case let .other(verdict):
            // One record per stretch of local answers, so each handled flow stays explainable without one line per query.
            nonisolated(unsafe) let provider = self
            let episode: @Sendable () -> UUID = {
                episodes.episode(for: verdict) { id in
                    // A "direct" verdict after the flow started is answered locally, so it is recorded as failed, not direct.
                    provider.record(context, proto: "udp", remoteEndpoint: remote, identity: identity,
                                    handling: verdict.action == .direct ? .failed : verdict.handling,
                                    reason: verdict.reason, id: id)
                }
            }
            // DNS5: a strict app's query while the core starts waits for the start instead of getting an error that
            // `mDNSResponder` would cache. The record is written only if a query ends up answered locally.
            if DNSFlowDecision.holds(verdict, coreStarting: routingState.snapshot.coreStarting) { return .hold(expired: episode) }
            return .closing(verdict, episode: episode())
        }
    }

    /// The remote endpoint's IP as text when it is an IP literal (a zone, if any, is the core's to read), nil for a name.
    private static func addressText(of endpoint: NWEndpoint) -> String? {
        guard case let .hostPort(host, _) = endpoint else { return nil }
        switch host {
        case .ipv4, .ipv6: return "\(host)"
        case .name: return nil
        @unknown default: return nil
        }
    }

    private static func isDNSPort(_ endpoint: NWEndpoint) -> Bool {
        guard case let .hostPort(_, port) = endpoint else { return false }
        return port.rawValue == 53
    }

    // MARK: helpers

    /// The flow's destination is an address of the tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48): a prefix check, never a lookup.
    static func isTailnet(_ endpoint: NWEndpoint) -> Bool {
        guard case let .hostPort(host, _) = endpoint else { return false }
        switch host {
        case let .ipv4(address): return TailnetAddress.contains(ipv4: [UInt8](address.rawValue))
        case let .ipv6(address): return TailnetAddress.contains(ipv6: [UInt8](address.rawValue))
        case .name: return false
        @unknown default: return false
        }
    }

    /// DNS9: the flow's initial endpoint is a query to one of the system's current resolvers on the local network, and this run issues
    /// no fake IPs. Reads the published set only.
    private func isSystemResolver(_ endpoint: NWEndpoint, hostname: String? = nil) -> Bool {
        RuleDirectAsk.directLocalSystemDNS(endpoint: endpoint, hostname: hostname, resolvers: systemResolvers.current,
                                           issuingFakeIPs: issuingFakeIPs)
    }

    /// Enhanced mode switched on for this run: new fake IPs are issued.
    private var issuingFakeIPs: Bool { lastFakeIP.withLock { $0 }?.issuing ?? false }

    /// Enhanced mode: the flow's destination is a fake IP. A prefix check on the configured range, never a lookup.
    private func isFakeIP(_ endpoint: NWEndpoint) -> Bool {
        guard let range = enhancedRange.withLock({ $0 }), case let .hostPort(host, _) = endpoint else { return false }
        switch host {
        case let .ipv4(address): return range.contains(octets: [UInt8](address.rawValue))
        case let .ipv6(address): return address.asIPv4.map { range.contains(octets: [UInt8]($0.rawValue)) } ?? false
        case .name: return false
        @unknown default: return false
        }
    }

    private static var coreHomeDirectory: URL {
        // Inside the extension's sandbox container; the core stores its cache and geodata here.
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        return base.appendingPathComponent("AppRoute/core", isDirectory: true)
    }

    private static func pid(of flow: NEAppProxyFlow) -> Int32? {
        AppIdentityResolver.pid(auditToken: flow.metaData.sourceAppAuditToken)
    }

    private static func destination(of flow: NEAppProxyTCPFlow) -> FlowDestination.Value? {
        guard case let .hostPort(host, port) = flow.remoteFlowEndpoint else { return nil }
        return FlowDestination.make(hostname: flow.remoteHostname, endpoint: host, port: port.rawValue)
    }

    private func record(_ flow: NEAppProxyFlow, proto: String, remoteEndpoint: String?, identity: AppIdentity?,
                        handling: FlowHandling, reason: String? = nil, id: UUID = UUID(), coreSourcePort: UInt16? = nil) {
        record(FlowRecordContext(flow), proto: proto, remoteEndpoint: remoteEndpoint, identity: identity, handling: handling,
               reason: reason, id: id, coreSourcePort: coreSourcePort)
    }

    private func record(_ flow: FlowRecordContext, proto: String, remoteEndpoint: String?, identity: AppIdentity?,
                        handling: FlowHandling, reason: String? = nil, id: UUID = UUID(), coreSourcePort: UInt16? = nil) {
        writer.append(FlowRecord(
            id: id,
            timestamp: Date(),
            proto: proto,
            signingIdentifier: flow.signingIdentifier,
            pid: identity?.pid ?? flow.pid,
            executablePath: identity?.executablePath,
            appBundlePath: identity?.appBundlePath,
            appBundleIdentifier: identity?.appBundleIdentifier,
            teamIdentifier: identity?.teamIdentifier,
            verifiedSigningIdentifier: identity?.signed?.identifier,
            remoteHostname: flow.hostname,
            remoteEndpoint: remoteEndpoint,
            handling: handling,
            reason: reason,
            coreSourcePort: coreSourcePort
        ))
    }

    private func describe(_ endpoint: NWEndpoint) -> String {
        guard case let .hostPort(host, port) = endpoint else { return "\(endpoint)" }
        if case .ipv6 = host { return "[\(host)]:\(port)" }
        return "\(host):\(port)"
    }
}

/// What a flow's record needs from the flow itself, taken once so a DNS flow can write records later from its own queue.
struct FlowRecordContext: Sendable {
    var signingIdentifier: String
    var pid: Int32?
    var hostname: String?

    init(_ flow: NEAppProxyFlow) {
        signingIdentifier = flow.metaData.sourceAppSigningIdentifier
        pid = AppIdentityResolver.pid(auditToken: flow.metaData.sourceAppAuditToken)
        hostname = flow.remoteHostname.flatMap { $0.isEmpty ? nil : $0 }
    }
}

/// Which stretch of local DNS answers already has a record, so a flow in local mode writes one record per stretch (a new one
/// when the verdict behind the answers changes, or after the flow went through the core in between). Used on the flow's own
/// queue only (after the first call, made before the owner starts).
final class DNSLocalRecords: @unchecked Sendable {
    private var key: String?
    private var id: UUID?

    func reset() { key = nil; id = nil }

    func episode(for verdict: FlowDecision.Verdict, write: (UUID) -> Void) -> UUID {
        let current = "\(verdict.action == .direct ? "direct" : "\(verdict.handling)")/\(verdict.reason ?? "")"
        if let id, key == current { return id }
        let fresh = UUID()
        key = current
        id = fresh
        write(fresh)
        return fresh
    }
}
