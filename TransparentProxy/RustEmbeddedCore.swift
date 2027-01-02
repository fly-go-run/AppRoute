import Foundation
import Network

/// Rust backend for the existing NEAppProxy TCP and UDP pumps.
/// A borrowed session stays alive until the native call has returned. Slow
/// operations (downloads and DNS) never hold the lifecycle lock.
enum EmbeddedCore {
    struct Failure: LocalizedError {
        var message = "Rust 内核无法处理本次请求"
        var errorDescription: String? { message }
    }

    struct OpenFailure: Error {
        let code: Int32
    }

    private final class Session: @unchecked Sendable {
        let core: OpaquePointer
        let generation: UInt64
        let home: URL
        var tailnet: String?
        let controllerPort: UInt16
        let fake: FakeIPResolution
        // Read together with the active generation under state.lock.
        var intranet: [String]
        /// The imported files' ids, for the status (`subscriptionStates`); under `state.lock`, as `intranet`.
        var localSources: [String]
        /// Read and replaced only under `state.changes`.
        var input: RustInput
        init(generation: UInt64, home: URL, input: RustInput, settings: CoreStartSettings) throws {
            self.home = home
            tailnet = try EmbeddedCore.tailnetSettings(input.profile)
            self.generation = generation
            self.input = input
            self.fake = settings.fakeIP
            self.intranet = IntranetDomains.user(profile: input.profile)
            self.localSources = EmbeddedCore.localSources(input.profile)
            try EmbeddedCore.validateHTTP(input)
            let json = try EmbeddedCore.config(input, fake: fake)
            // PL2-M3: the core reads its cache, downloads what has none and refreshes in the background.
            guard let sources = RustSources.open(home: home, input: input, legacy: EmbeddedCore.legacy(home)) else { throw Failure() }
            defer { ar_sources_free(sources) }
            let start = RustSources.Start()
            guard start.bind(sources) else { throw CoreStartSequence.Superseded() }
            defer { start.unbind() }
            try EmbeddedCore.state.lock.withLock {
                guard EmbeddedCore.state.serial == generation else { throw CoreStartSequence.Superseded() }
                EmbeddedCore.state.starting = start
            }
            defer { EmbeddedCore.state.lock.withLock { EmbeddedCore.state.starting = nil } }
            guard let c = CoreABI.start(json, desktop: true, home: home.path, sources: sources,
                                        tailnet: tailnet == nil ? nil : .init(id: generation, dial: ArTsDial),
                                        lineProbe: ArMacLine) else { throw EmbeddedCore.startFailure(json) }
            guard let port = UInt16(exactly: settings.controllerPort), !settings.controllerSecret.utf8.contains(0) else {
                ar_core_stop(c)
                throw Failure(message: "本机控制器配置无效")
            }
            core = c
            controllerPort = ar_core_listen(c, port, settings.controllerSecret)
            EmbeddedCore.state.sessions.enter()
            guard controllerPort != 0 else { throw Failure(message: "无法启动本机控制器") }
            ar_core_events(c, generation) { serial, json in
                guard let json, let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(bytes: json, count: strlen(json))) else { return }
                let callback = EmbeddedCore.state.lock.withLock {
                    EmbeddedCore.state.active?.generation == serial ? EmbeddedCore.state.callback : nil
                }
                callback?(event)
            }
            if !settings.pendingSelections.isEmpty, !TailscaleSwitch.isOnly(profile: input.profile) {
                let request: [String: Any] = ["op": "restoreSelections", "selections": settings.pendingSelections]
                let encoded = try JSONSerialization.data(withJSONObject: request)
                guard let raw = ar_core_control(c, String(decoding: encoded, as: UTF8.self)) else {
                    throw Failure(message: "无法恢复节点选择")
                }
                ar_string_free(raw)
            }
            if let tailnet { try configure(tailnet) }
        }
        func configure(_ settings: String) throws {
            guard ArTsConfigure(generation, home.path, settings) == 1 else {
                throw Failure(message: "无法启动内置 Tailscale，修改设备名后请重启代理")
            }
        }
        func readiness(enable: Bool = false) -> ExtensionNetworkState {
            let message = enable ? #"{"op":"readiness","enable":true}"# : #"{"op":"readiness"}"#
            guard let raw = ar_core_control(core, message) else { return .online }
            defer { ar_string_free(raw) }
            return (try? JSONDecoder().decode(ExtensionNetworkState.self,
                                              from: Data(bytes: raw, count: strlen(raw)))) ?? .online
        }
        deinit {
            // The core writes today's traffic as it stops.
            ar_core_stop(core)
            if tailnet != nil { ArTsStop(generation) }
            EmbeddedCore.state.sessions.leave()
        }
    }

    private final class State: @unchecked Sendable {
        let lock = NSLock()
        let changes = NSLock()
        let dnsUpdates = NSLock()
        // Serialize only host resource acquisition. Downloads are cancellable
        // by generation and never block a retry from reaching this gate.
        let startup = NSLock()
        let sessions = DispatchGroup()
        var serial: UInt64 = 0
        var connectivity = NetworkConnectivity.online
        var starting: RustSources.Start?
        var active: Session?
        var zones = [String]()
        var systemResolvers = [String]()
        var occupied: FakeIPOccupancy = []
        var dnsPending = false
        var callback: (@Sendable (CoreEvent) -> Void)?
    }
    private static let state = State()
    private static func current() throws -> Session {
        guard let session = state.lock.withLock({ state.active }) else { throw Failure() }
        return session
    }
    private static func tailnetSettings(_ profile: String) throws -> String? {
        guard let ts = RoutingProfileCoding.decode(profile)?.tailscale, ts.enabled else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let raw = String(decoding: try encoder.encode(ts), as: UTF8.self)
        guard ArTsCheck(raw) == 1 else { throw Failure(message: "Tailscale 设备名或端口转发配置无效") }
        return raw
    }

    // Classify module errors separately so a bad offline edit can restore the last accepted snapshot.
    private static func validateHTTP(_ input: RustInput) throws {
        guard let payload = input.secrets[CoreConfigurationKey.httpModulePayload] else { return }
        guard let modules = try? JSONSerialization.jsonObject(with: Data(payload.utf8)) as? [[String: Any]],
              let data = try? JSONSerialization.data(withJSONObject: ["version": 1, "rules": "MATCH,REJECT", "httpModules": modules]),
              ar_core_check_sources(String(decoding: data, as: UTF8.self), nil) >= 0 else {
            throw CoreStartSequence.InvalidHTTPModule()
        }
    }

    private static func config(_ input: RustInput, fake: FakeIPResolution) throws -> String {
        var dns = [String:Any]()
        if fake.range != nil { dns["fakeIpRange"] = fake.rangeText }
        if TailscaleSwitch.isOnly(profile: input.profile) {
            // A live transition must retain the existing Fake-IP range.
            let object: [String:Any] = ["version": 1, "rules": "MATCH,REJECT", "dns": dns]
            return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        }
        // Project only into the native policy. Keep the full profile for refresh and storage.
        let raw: Any = input.profile.isEmpty ? ["version": 1] : try JSONSerialization.jsonObject(with: Data(input.profile.utf8))
        guard var document = raw as? [String: Any] else { throw Failure() }
        if TailscaleSwitch.isOn(profile: input.profile) { document.removeValue(forKey: "tailscale") }
        let domains = IntranetDomains.user(profile: input.profile)
        guard domains.allSatisfy({ (try? IntranetDomains.normalize($0).get()) == $0 }) else { throw Failure() }
        dns["desktopDNS"] = true
        dns["splitZones"] = state.lock.withLock { state.zones }
        var object: [String:Any] = ["version":1, "shareLinks":input.links, "rules":input.rules, "builtinRules":RustBuiltinRules.request(domains: domains),
            "appProfile":document, "allowPartialSources":true, "dns":dns, "timeZone":RustTraffic.timeZone]
        object.merge(try input.sourceFields()) { _, sources in sources }
        if let payload = input.secrets[CoreConfigurationKey.httpModulePayload],
           !input.rules.split(whereSeparator: \.isNewline).contains(Substring(OutboundMode.blockHeader)) {
            object["httpModules"] = try JSONSerialization.jsonObject(with: Data(payload.utf8))
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }

    private static func localSources(_ profile: String) -> [String] {
        RoutingProfileCoding.decode(profile)?.localSources.map(\.id) ?? []
    }

    /// Why a start came to nothing: the core had no node to run on, because every subscription failed without a cache
    /// (`SubscriptionUnavailable`) or every stored node was skipped (`NoUsableNode`), or another reason. The core's offline
    /// check leaves the subscriptions out and stands in for each external rule set (PL2-M3), so it counts the nodes the rest
    /// of the configuration has (0), or says that all of them were skipped (-2).
    private static func startFailure(_ json: String) -> Error {
        let nodes = ar_core_check_sources(json, nil)
        guard nodes == 0 || nodes == -2,
              let object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { return Failure() }
        if let urls = object["sourceUrls"] as? [String: String], !urls.isEmpty { return CoreStartSequence.SubscriptionUnavailable() }
        return nodes == -2 ? CoreStartSequence.NoUsableNode() : Failure()
    }

    /// The extension's own caches before PL2-M3 (PL2 旧数据清理): `mac-subscriptions/<sha256(id\0url)>`, with the quota
    /// in `.usage` beside it, and the Go core's `subscriptions/`, keyed by id alone and so deleted without an import.
    private static func legacy(_ home: URL) -> RustSources.Legacy {
        let cache = home.appendingPathComponent("mac-subscriptions", isDirectory: true)
        return RustSources.Legacy(home: home, subscription: { id, url in
            [cache.appendingPathComponent(RustSources.Legacy.hex(Data("\(id)\0\(url)".utf8)))]
        }, directories: [cache, home.appendingPathComponent("subscriptions", isDirectory: true)])
    }

    static func reserveGeneration() -> UInt64 {
        state.lock.withLock {
            state.starting?.cancel()
            state.serial &+= 1
            return state.serial
        }
    }
    static func cancel(generation: UInt64) {
        state.lock.withLock { if state.serial == generation { state.starting?.cancel(); state.serial &+= 1 } }
    }
    static func stop(generation: UInt64) {
        let old = state.lock.withLock { () -> Session? in
            if state.serial == generation { state.starting?.cancel(); state.serial &+= 1 }
            guard state.active?.generation == generation else { return nil }
            defer { state.active = nil }
            return state.active
        }
        if let old { withExtendedLifetime(old) { ar_core_stop_inspections(old.core) } }
    }

    static func start(generation: UInt64, homeDirectory: URL, settings: CoreStartSettings) throws {
        try FileManager.default.createDirectory(at: homeDirectory, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let input = RustInput(links: settings.shareLinks, rules: settings.rules, profile: settings.profile, secrets: settings.secretURLs)
        state.startup.lock()
        defer { state.startup.unlock() }
        // Release the previous session outside state.lock. Outstanding
        // diagnostics may still borrow it, so wait for actual teardown.
        var previous = try state.lock.withLock { () throws -> Session? in
            guard state.serial == generation else { throw CoreStartSequence.Superseded() }
            defer { state.active = nil }
            return state.active
        }
        if let previous { withExtendedLifetime(previous) { ar_core_stop_inspections(previous.core) } }
        previous = nil
        guard state.sessions.wait(timeout: .now() + 10) == .success else {
            throw Failure(message: "旧代理尚未停止，请稍后重试")
        }
        guard state.lock.withLock({ state.serial == generation }) else { throw CoreStartSequence.Superseded() }
        let session = try Session(generation: generation, home: homeDirectory, input: input, settings: settings)
        // DNS may have changed while the session was downloading sources.
        // Serialize replay with the watcher so an older snapshot cannot win.
        try state.dnsUpdates.withLock {
            let snapshot = state.lock.withLock { (state.zones, state.systemResolvers, state.occupied) }
            try publishSystemDNS(session, zones: snapshot.0, resolvers: snapshot.1, occupied: snapshot.2)
            try state.lock.withLock {
                guard state.serial == generation else { throw CoreStartSequence.Superseded() }
                state.active = session
                state.dnsPending = false
            }
        }
        // The configuration it started from is the stored one: the cache of the sources it no longer names goes. Never in
        // 仅 Tailscale, whose configuration names none of the sources it returns to.
        if !TailscaleSwitch.isOnly(profile: input.profile) { RustSources.clean(session.core) }
        let connectivity = state.lock.withLock { state.connectivity }
        if connectivity != .online { _ = deliver(NetworkEvent(connectivity: connectivity), to: session) }
        #if !RABBO_MAC_TEST
        // Only the production Mac host starts direct reachability checks.
        _ = session.readiness(enable: true)
        #endif
    }

    private static func change(links: String? = nil, rules: String? = nil, profile: String? = nil,
                               secrets: [String:String]? = nil) throws {
        try state.changes.withLock {
            let session = try current()
            let old = session.input
            let next = RustInput(links: links ?? old.links, rules: rules ?? old.rules, profile: profile ?? old.profile,
                                 secrets: secrets ?? old.secrets)
            if next.secrets[CoreConfigurationKey.httpModulePayload] != old.secrets[CoreConfigurationKey.httpModulePayload] {
                try validateHTTP(next)
            }
            let json = try config(next, fake: session.fake)
            let nextTS = try tailnetSettings(next.profile)
            let oldTS = session.tailnet
            guard try current() === session else { throw Failure() }
            if nextTS != oldTS, let nextTS { try session.configure(nextTS) }
            // A subscription or rule set it adds is downloaded first (PL2-M3), through 节点选择's node, then direct.
            guard CoreABI.apply(session.core, json, tailnet: nextTS == nil ? nil : .init(id: session.generation, dial: ArTsDial)) else {
                if nextTS != oldTS {
                    if let oldTS {
                        do { try session.configure(oldTS) }
                        catch {
                            ArTsStop(session.generation)
                            state.lock.withLock { session.tailnet = nil }
                            throw error
                        }
                    } else { ArTsStop(session.generation) }
                }
                throw Failure()
            }
            if oldTS != nil && nextTS == nil { ArTsStop(session.generation) }
            let domains = IntranetDomains.user(profile: next.profile)
            let local = localSources(next.profile)
            state.lock.withLock {
                session.intranet = domains
                session.localSources = local
                session.tailnet = nextTS
            }
            session.input = next
        }
    }
    static func apply(shareLinks: String, rules: String, profile: String, secretURLs: [String:String]? = nil) throws -> CoreApplyResult {
        try change(links: shareLinks, rules: rules, profile: profile, secrets: secretURLs)
        return policyIssues
    }
    static func reload(rules: String) throws -> [String] { try change(rules: rules); return missingTargets }
    static func updateNodes(shareLinks: String) throws -> [String] { try change(links: shareLinks); return missingTargets }
    /// 更新: the core downloads it now and applies what is new; a refresh that put a policy into effect reaches the event
    /// handler as `missing-targets`, like the core's own timer refreshes.
    static func refreshSubscription(id: String) throws {
        let s = try current()
        defer { withExtendedLifetime(s) {} }
        if let failure = RustSources.refresh(s.core, id: id) { throw Failure(message: failure) }
    }

    static var controllerPort: UInt16? { state.lock.withLock { state.active?.controllerPort } }
    static func cachedNode(_ name: String) -> Data? {
        guard !name.utf8.contains(0), let session = try? current() else { return nil }
        return withExtendedLifetime(session) {
            guard let raw = ar_subscription_node(session.core, name) else { return nil }
            defer { ar_string_free(raw) }
            return Data(bytes: raw, count: strlen(raw))
        }
    }

    static func status() -> CoreStatusReport? {
        guard let s = try? current() else { return CoreStatusReport(running: false) }
        defer { withExtendedLifetime(s) {} }
        let network: ExtensionNetworkState = switch state.lock.withLock({ state.connectivity }) {
        case .online: s.readiness()
        case .offline: .offline
        case .asleep: .asleep
        }
        var failed = false
        if let raw = ar_core_control(s.core, #"{"op":"persistError"}"#) {
            failed = String(cString: raw) == "true"
            ar_string_free(raw)
        }
        let (subscriptions, skipped) = subscriptionStates(s)
        return CoreStatusReport(running: true, subscriptions: subscriptions,
                                tailscale: tailnetStatus(s, full: false), network: network,
                                traffic: RustTraffic.today(core: s.core),
                                v2Summary: skipped == 0 ? nil : "Rust · 已跳过 \(skipped) 个无效或不支持的节点",
                                fakeIPPersistFailing: failed)
    }

    /// Each subscription as the core keeps it (`{"op":"sources"}`: update time, error, quota) with its nodes and renames
    /// (`desktopSummary`), then each imported file's nodes; and how many nodes were left out.
    private static func subscriptionStates(_ s: Session) -> ([SubscriptionState], Int) {
        struct Summary: Decodable {
            let nodes: [String: [SubscriptionState.Node]]
            let renames: [String: [SubscriptionState.Rename]]?
            let skipped: Int
        }
        var summary: Summary?
        if let raw = ar_core_control(s.core, #"{"op":"desktopSummary"}"#) {
            defer { ar_string_free(raw) }
            summary = try? JSONDecoder().decode(Summary.self, from: Data(bytes: raw, count: strlen(raw)))
        }
        let sources = RustSources.status(s.core)
        let local = state.lock.withLock { s.localSources }
        let states = (sources.map(\.id) + local).map { id in
            let source = sources.first { $0.id == id }
            let list = (summary?.nodes[id] ?? []).sorted { $0.name < $1.name }
            return SubscriptionState(id: id, nodes: list.count, used: source?.usage?.used, total: source?.usage?.total,
                                     expire: source?.usage?.expire, updatedAt: source?.updatedAt, error: source?.error,
                                     nodeList: list, renames: summary?.renames?[id])
        }
        return (states, summary?.skipped ?? 0)
    }
    @discardableResult
    static func networkEvent(_ event: NetworkEvent) -> String? {
        let (session, wasOnline) = state.lock.withLock {
            let wasOnline = state.connectivity == .online
            state.connectivity = event.connectivity
            return (state.active, wasOnline)
        }
        guard let session else { return nil }
        return deliver(event, wasOnline: wasOnline, to: session)
    }
    private static func deliver(_ event: NetworkEvent, wasOnline: Bool = false, to s: Session) -> String? {
        defer { withExtendedLifetime(s) {} }
        if event.change >= .interfaces || event.connectivity != .online { ArMacClearLines() }
        ArTsNetwork(s.generation, event.connectivity == .asleep ? 1 : 0)
        if event.connectivity == .online && event.change >= .interfaces { ArTsRebind(s.generation) }
        guard let change = event.coreChange(wasOnline: wasOnline) else {
            // Only the DNS servers (or IPv6 appearing): the system resolver answers differently now, nothing else moved.
            ar_core_clear_cache(s.core, false)
            return nil
        }
        let request: [String: Any] = ["op": "network", "online": event.connectivity == .online,
            "change": change, "addresses": change == 2 ? MacInterfaceAddresses.current() : [],
            "timeZone": RustTraffic.timeZone]
        guard let data = try? JSONSerialization.data(withJSONObject: request) else { return nil }
        let json = String(decoding: data, as: UTF8.self)
        guard let raw = ar_core_control(s.core, json) else { return nil }
        defer { ar_string_free(raw) }
        guard let status = try? JSONSerialization.jsonObject(with: Data(bytes: raw, count: strlen(raw))) as? [String: Int],
              let kept = status["kept"] else { return nil }
        return "kept \(kept) connections, closed \(status["closed"] ?? 0)"
    }
    static func refreshDNS() {
        if let s = try? current() { withExtendedLifetime(s) { ar_core_clear_cache(s.core, false) } }
    }
    @discardableResult
    static func setSystemDNS(zones: [String], resolvers: [String], occupied: FakeIPOccupancy = []) -> Bool {
        let zones = Set(zones.compactMap { try? IntranetDomains.normalize($0).get() }
            .compactMap(NetworkDNSDomains.usable)).sorted()
        return state.dnsUpdates.withLock {
            let session = state.lock.withLock { () -> Session? in
                guard state.dnsPending || state.zones != zones || state.systemResolvers != resolvers ||
                      state.occupied != occupied else { return nil }
                state.occupied = occupied
                state.zones = zones
                state.systemResolvers = resolvers
                state.dnsPending = true
                return state.active
            }
            guard let session else { return false }
            do {
                try publishSystemDNS(session, zones: zones, resolvers: resolvers, occupied: occupied)
                state.lock.withLock { state.dnsPending = false }
                return true
            } catch { return false }
        }
    }
    private static func publishSystemDNS(_ session: Session, zones: [String], resolvers: [String],
                                         occupied: FakeIPOccupancy) throws {
        defer { withExtendedLifetime(session) {} }
        let excluded: FakeIPOccupancy = session.fake.issuing ? occupied : .both
        let request: [String: Any] = ["op":"splitZones", "zones":zones, "systemResolvers":resolvers,
                                      "occupiedFakePools": excluded.rawValue]
        let data = try JSONSerialization.data(withJSONObject: request)
        guard let raw = ar_core_control(session.core, String(decoding: data, as: UTF8.self)) else {
            throw Failure(message: "系统 DNS 配置未能应用")
        }
        ar_string_free(raw)
    }
    static func fakeIPClaim(_ ip: UInt32) -> Bool? {
        guard let session = try? current() else { return nil }
        let value = withExtendedLifetime(session) { ar_core_fake_ip_claim(session.core, ip) }
        return value < 0 ? nil : value != 0
    }
    static func dnsExchange(_ query: Data) -> Data? {
        guard let s = try? current(), s.fake.issuing, !query.isEmpty else { return nil }
        defer { withExtendedLifetime(s) {} }
        if state.lock.withLock({ s.tailnet != nil }), query.count <= 16384 {
            var reply = [UInt8](repeating: 0, count: 16384)
            let count = query.withUnsafeBytes {
                ArTsDNS(s.generation, $0.bindMemory(to: UInt8.self).baseAddress, Int32($0.count), &reply, 16384)
            }
            if count > 0 { return Data(reply.prefix(Int(count))) }
        }
        let (zones, intranet) = state.lock.withLock { (state.zones, s.intranet) }
        guard let question = DNSMessage.question(of: query),
              !DNSQueryDecision.isForwardedName(question.name, supplementalDomains: zones, intranetDomains: intranet)
        else { return nil }
        var data = [UInt8](repeating: 0, count: 16384)
        let count = query.withUnsafeBytes { bytes in
            ar_core_local_dns(s.core, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &data, 16384)
        }
        return count > 0 ? Data(data.prefix(count)) : nil
    }

    static func openTCP(host: String, port: UInt16, identity: CoreIdentity, sourcePort: UInt16,
                        token: UInt64, flags: UInt32 = 0, systemAddress: String? = nil) throws -> Int32 {
        let s = try current()
        defer { withExtendedLifetime(s) {} }
        guard !host.utf8.contains(0) else { throw Failure() }
        // The core checks the active intranet, split zones and Apple rule
        // set on the same policy snapshot that will dial the connection.
        let hint = flags == 0 && systemAddress?.utf8.contains(0) == false ? systemAddress : nil
        let destination: String
        if flags & FlowDecision.CoreFlowFlags.direct != 0, let ip = systemAddress {
            // DIRECT_RESTORE validates the actual cached address in either journal.
            destination = ip
        } else if let ip = systemAddress, state.lock.withLock({ s.tailnet != nil }),
           IPv4Address(ip).map({ TailnetAddress.contains(ipv4: Array($0.rawValue)) }) == true ||
           IPv6Address(ip).map({ TailnetAddress.contains(ipv6: Array($0.rawValue)) }) == true {
            destination = ip
        } else {
            destination = host
        }
        var code: Int32 = 0
        let fd = CoreABI.openTCP(s.core, host: destination, port: port, mode: flags, identity: identity.abi,
                                 token: token, sourcePort: sourcePort, hintIP: hint, openErrno: &code)
        guard fd >= 0 else { throw OpenFailure(code: code) }
        return fd
    }
    static func openUDP(identity: CoreIdentity, sourcePort: UInt16, token: UInt64, flags: UInt32 = 0,
                        hint: FlowDestination.Value? = nil) throws -> Int32 {
        let s = try current()
        defer { withExtendedLifetime(s) {} }
        let peer = hint.flatMap { value -> FlowDestination.Value? in
            guard !value.host.isEmpty, !value.host.utf8.contains(0), value.port > 0, value.port != 53,
                  let ip = value.systemAddress, !ip.utf8.contains(0), !ip.contains("%"),
                  IPv4Address(ip) != nil || IPv6Address(ip) != nil else { return nil }
            return value
        }
        var code: Int32 = 0
        let fd = CoreABI.openUDP(s.core, mode: flags, identity: identity.abi, token: token, sourcePort: sourcePort,
                                 hintHost: peer?.host, hintIP: peer?.systemAddress, hintPort: peer?.port ?? 0, openErrno: &code)
        guard fd >= 0 else { throw OpenFailure(code: code) }
        return fd
    }
    private static func preview(host: String, port: UInt16, network: String, identity: CoreIdentity,
                                flags: UInt32, resolve: Bool) throws -> CorePreviewReport {
        let s = try current()
        defer { withExtendedLifetime(s) {} }
        guard flags <= 1, ["tcp","udp"].contains(network), !host.utf8.contains(0),
              let result = ar_core_preview(s.core, host, port, identity.process, identity.processPath,
                                           identity.user, network == "udp", flags == 1, resolve) else { throw Failure() }
        defer { ar_string_free(result) }
        return try JSONDecoder().decode(CorePreviewReport.self, from: Data(bytes: result, count: strlen(result)))
    }
    static func previewRoute(host: String, port: UInt16, network: String, identity: CoreIdentity, flags: UInt32) throws -> CorePreviewReport {
        try preview(host: host, port: port, network: network, identity: identity, flags: flags, resolve: true)
    }
    static func matchDirect(_ question: RuleDirectAsk.Question, identity: CoreIdentity) -> CoreDirectMatch? {
        guard let s = try? current() else { return nil }
        defer { withExtendedLifetime(s) {} }
        guard ["tcp", "udp"].contains(question.network),
              !question.host.utf8.contains(0), !question.ip.utf8.contains(0),
              let raw = ar_core_handoff_preview(s.core, question.host, question.ip, question.port,
                                               identity.process, identity.processPath, identity.user,
                                               question.network == "udp") else { return nil }
        defer { ar_string_free(raw) }
        guard let p = try? JSONDecoder().decode(CorePreviewReport.self, from: Data(bytes: raw, count: strlen(raw))),
              p.outcome == "direct" else { return nil }
        return CoreDirectMatch(rule: p.rule, payload: p.payload, chain: p.candidateChain, mode: p.mode)
    }

    static func analyzeClash(yaml: String, localID: String) throws -> String {
        guard !yaml.utf8.contains(0), !localID.utf8.contains(0), let raw = ar_document("analyzeClash", "", yaml, "", localID, "") else { throw Failure() }
        defer { ar_string_free(raw) }
        return String(cString: raw)
    }
    static func probeRuleSet(url: String, behavior: String?, format: String?) throws -> String {
        guard !url.utf8.contains(0), let raw = ar_document("probeRuleSet", "", url, "", behavior ?? "", format ?? "") else { throw Failure() }
        defer { ar_string_free(raw) }
        return String(cString: raw)
    }
    static func diagnose(host: String, port: UInt16, identity: CoreIdentity, flags: UInt32, timeoutMs: Int) throws -> CoreDiagnosisReport {
        let session = try current()
        defer { withExtendedLifetime(session) {} }
        let request: [String:Any] = ["op":"diagnose","host":host,"port":port,"process":identity.process,
           "path":identity.processPath,"user":identity.user,"strict":flags == 1,
           "systemDirect":flags == FlowDecision.CoreFlowFlags.direct,"timeoutMs":timeoutMs]
        let json = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        guard flags <= FlowDecision.CoreFlowFlags.direct, let raw = ar_core_control(session.core, json) else { throw Failure() }
        defer { ar_string_free(raw) }
        var report = try JSONDecoder().decode(CoreDiagnosisReport.self, from: Data(bytes: raw, count: strlen(raw)))
        // RoutePreviewDecision supplies the policy step from the OS verdict.
        if report.steps.first?.step == DiagnosisStep.Name.policy { report.steps.removeFirst() }
        return report
    }
    /// The core's recent connections, newest first (AG1 dry run).
    static func history() throws -> Data {
        let session = try current()
        defer { withExtendedLifetime(session) {} }
        guard let raw = ar_core_control(session.core, #"{"op":"history"}"#) else { throw Failure() }
        defer { ar_string_free(raw) }
        return Data(bytes: raw, count: strlen(raw))
    }
    /// The configuration the request would give, compiled by the running core and thrown away.
    static func previewCandidate(_ request: CandidateRequest, rules: String, flows: [[String: Any]]) throws -> Data {
        let session = try current()
        defer { withExtendedLifetime(session) {} }
        let input = RustInput(links: request.shareLinks, rules: rules, profile: request.profile, secrets: request.secretURLs)
        let message: [String: Any] = ["op": "previewCandidate", "config": try config(input, fake: session.fake),
                                      "selections": request.selections, "flows": flows]
        let json = String(decoding: try JSONSerialization.data(withJSONObject: message), as: UTF8.self)
        guard let raw = ar_core_control(session.core, json) else { throw Failure() }
        defer { ar_string_free(raw) }
        return Data(bytes: raw, count: strlen(raw))
    }
    static func testNodes(links: [String]) throws -> [NodeTestResult] {
        guard links.count <= NodeTestLimits.maxLinks,
              links.allSatisfy({ $0.utf8.count <= NodeTestLimits.maxLinkBytes && !$0.utf8.contains(0) }) else {
            throw Failure()
        }
        final class Results: @unchecked Sendable {
            let lock = NSLock()
            var list = [NodeTestResult]()
        }
        let results = Results()
        DispatchQueue.concurrentPerform(iterations: min(4, links.count)) { worker in
            for index in stride(from: worker, to: links.count, by: 4) {
                let ms = Int(ar_probe_run_and_free(ar_link_probe(links[index])))
                let error = [-1:"invalid", -2:"timeout", -3:"refused", -4:"handshake"][ms] ?? "unknown"
                let result = ms > 0 ? NodeTestResult(index: index, ms: ms) : NodeTestResult(index: index, failure: error)
                results.lock.withLock { results.list.append(result) }
            }
        }
        return results.list.sorted { $0.index < $1.index }
    }
    private static func tailnetStatus(_ session: Session, full: Bool) -> TailscaleStatus? {
        guard let raw = ArTsStatus(session.generation, full ? 1 : 0) else { return nil }
        defer { ArTsFree(raw) }
        return try? JSONDecoder().decode(TailscaleStatus.self, from: Data(bytes: raw, count: strlen(raw)))
    }
    static func tailscaleStatus() -> TailscaleStatus? {
        guard let s = try? current() else { return nil }
        return tailnetStatus(s, full: true)
    }
    static func tailscale(_ action: TailscaleAction) throws {
        let s = try current()
        let code: Int32 = switch action { case .login: 1; case .logout: 2; case .reconnect: 3 }
        guard ArTsAction(s.generation, code) == 1 else { throw Failure(message: "Tailscale 操作失败") }
    }
    private static var policyIssues: CoreApplyResult {
        guard let s = try? current() else { return CoreApplyResult() }
        defer { withExtendedLifetime(s) {} }
        guard let raw = ar_core_control(s.core, #"{"op":"policyIssues"}"#) else { return CoreApplyResult() }
        defer { ar_string_free(raw) }
        return CoreApplyResult.decode(String(cString: raw)) ?? CoreApplyResult()
    }
    static var missingTargets: [String] { policyIssues.missingTargets }
    static var groupIssues: [String] { policyIssues.groupIssues }
    static func setEventHandler(_ handler: (@Sendable (CoreEvent) -> Void)?) { state.lock.withLock { state.callback = handler } }
}

private extension CoreIdentity {
    var abi: CoreABI.Identity { .init(process: process, path: processPath, user: user) }
}
