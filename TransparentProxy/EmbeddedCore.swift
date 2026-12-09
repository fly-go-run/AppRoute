import Foundation
import os

/// Swift wrapper around the embedded Go core (`core/` C ABI, with `V2/` linked in; no GPL code, see THIRD_PARTY.md).
/// The C functions are thread-safe; Start/Stop are serialized inside the core.
enum EmbeddedCore {
    struct Failure: LocalizedError {
        var message: String
        var errorDescription: String? { message }
        /// The core still has a live connection on the requested source port.
        var isPortInUse: Bool { message == "source port in use" }
    }

    static var version: String {
        takeString(AppRouteCoreVersion()) ?? "unknown"
    }

    /// Blocks until the core is up (first start may download geodata), so call it off the provider's queue.
    /// `snapshotDirectory` is the extension's `Contents/Resources` (the bundled rule-set snapshot, flat with `manifest.txt`);
    /// every start, the proxy's own and a retry, goes through here, so every start gets the profile and the snapshot.
    static func start(generation: UInt64, homeDirectory: URL, settings: CoreStartSettings,
                      snapshotDirectory: URL? = Bundle.main.resourceURL) throws {
        try FileManager.default.createDirectory(at: homeDirectory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        // Chosen before every start, so a switch turned off since the last one takes effect (an empty range = default).
        let enhanced = takeString(AppRouteCoreSetEnhancedMode(settings.fakeIP.coreMode, settings.fakeIP.rangeText))
        if let enhanced { throw Failure(message: enhanced) }
        // Only a start that carries choices sets them: the core keeps them until a start succeeds, so a retry of a failed start (which
        // carries none) still applies them, and a restart after a success never replays them.
        if !settings.pendingSelections.isEmpty,
           let pending = takeString(AppRouteCoreSetPendingSelections(settings.pendingSelectionsJSON)) { throw Failure(message: pending) }
        connectivity.replay { AppRouteCoreSetNetworkState($0.rawValue) }
        splitZones.replay { _ = AppRouteCoreSetSplitDNSZones(Self.zonesJSON($0)) }
        let message = takeString(AppRouteCoreStartOwned(generation, homeDirectory.path, settings.shareLinks, settings.rules,
                                                        settings.profile, snapshotDirectory?.path ?? "",
                                                        SecretURLs.json(settings.secretURLs),
                                                        Int32(settings.controllerPort), settings.controllerSecret))
        if message == supersededMessage { throw CoreStartSequence.Superseded() }
        if let message { throw Failure(message: message) }
    }

    /// `engine.ErrSupersededStart`: a newer start, a cancel or a stop overtook this start.
    private static let supersededMessage = "core start superseded"

    /// Sends the Go runtime's crash output to `core-crash.log` (see `SharedPaths.coreCrashLog`). Returns the time of a
    /// crash nobody has been told about yet (to log once), and whether the file could be set up.
    static func setupCrashLog() -> (unreported: Date?, ok: Bool) {
        let result = AppRouteCoreSetupCrashLog(SharedPaths.coreCrashLog.path)
        if result < 0 { return (nil, false) }
        return (result > 0 ? Date(timeIntervalSince1970: TimeInterval(result)) : nil, true)
    }

    static func reserveGeneration() -> UInt64 { AppRouteCoreReserveGeneration() }
    static func cancel(generation: UInt64) { AppRouteCoreCancelGeneration(generation) }
    static func stop(generation: UInt64) { AppRouteCoreStopOwned(generation) }

    /// The connectivity the core was last told. Applied again before every start (`start`), so a core that starts, restarts or
    /// is retried while the Mac is offline or asleep already knows it when its providers run their first checks.
    private static let connectivity = NetworkConnectivityRelay()

    /// The network went away, the Mac slept or woke up, or the path changed (see `NetworkEvent`). Going offline closes
    /// nothing in the core and pauses its node checks; coming back drops only what the change makes dead. Quick and safe to
    /// call at any time; without a running core the core only records the connectivity. Returns the core's content-free
    /// summary (connection counts) for the log.
    @discardableResult
    static func networkEvent(_ event: NetworkEvent) -> String? {
        connectivity.send(event) { takeString(AppRouteCoreNetworkEvent($0.connectivity.rawValue, $0.change.rawValue)) }
    }

    /// The split-DNS zones the core was last given (IN1). Applied again before every start (`start`).
    private static let splitZones = SplitDNSZonesRelay()

    /// The match domains of the system's supplemental resolvers changed (or are read for the first time). Sent to the core only when
    /// they differ from the last ones; cheap at any time, also without a running core. Returns whether they changed.
    @discardableResult
    static func setSplitDNSZones(_ zones: [String]) -> Bool {
        splitZones.set(zones) { _ = AppRouteCoreSetSplitDNSZones(zonesJSON($0)) }
    }

    /// A service's DNS configuration changed: the core clears its DNS caches and re-reads the system resolver; nothing is closed.
    static func refreshDNS() { AppRouteCoreRefreshDNS() }

    private static func zonesJSON(_ zones: [String]) -> String {
        guard let data = try? JSONEncoder().encode(zones) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }

    /// Replaces the running core's rules; nodes, the selected node and open connections are kept. On failure the
    /// previous rules stay active. Returns the app-policy targets that no longer exist (those policies now route to
    /// REJECT). Blocks briefly (rule parsing), so call it off the provider's queue.
    static func reload(rules: String) throws -> [String] {
        var missingPointer: UnsafeMutablePointer<CChar>?
        let message = takeString(AppRouteCoreReload(rules, &missingPointer))
        let missing = takeString(missingPointer)
        if let message { throw Failure(message: message) }
        return split(missing)
    }

    /// Replaces the running core's nodes in place (unchanged nodes keep their connections and selector choices) and
    /// returns the missing policy targets. On failure the previous nodes stay active.
    static func updateNodes(shareLinks: String) throws -> [String] {
        var missingPointer: UnsafeMutablePointer<CChar>?
        let message = takeString(AppRouteCoreUpdateNodes(shareLinks, &missingPointer))
        let missing = takeString(missingPointer)
        if let message { throw Failure(message: message) }
        return split(missing)
    }

    /// Refreshes one subscription now (download, parse, apply as a full candidate, write the cache) and blocks for it, 20 s
    /// at most, so call it off the provider's queue. The failure text is the core's, free of URLs and content.
    static func refreshSubscription(id: String) throws {
        if let message = takeString(AppRouteCoreRefreshSubscription(id)) { throw Failure(message: message) }
    }

    /// The core's own view of itself (`{"running": Bool, "error": String?}`); nil when it cannot be decoded.
    static func status() -> CoreStatusReport? {
        guard let json = takeString(AppRouteCoreStatus()), let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CoreStatusReport.self, from: data)
    }

    /// Missing policy targets of the last start or reload.
    static var missingTargets: [String] {
        split(takeString(AppRouteCoreMissingTargets()))
    }

    private static func split(_ joined: String?) -> [String] {
        joined?.split(separator: "\n").map(String.init) ?? []
    }

    /// Opens a core connection for one app flow. Returns the caller's end of a Unix socket pair (blocking mode).
    /// `sourcePort` is the connection's synthetic source port (unique among live core connections, see
    /// `SourcePortAllocator`; the core refuses one it still considers live, see `Failure.isPortInUse`), `token` the
    /// flow's token: the core reports its decision for the connection under it.
    /// `flags` is `FlowDecision.Verdict.coreFlags`: strict flows are never dialled when their policy resolves to DIRECT; the
    /// direct bit (enhanced mode) sends the flow to DIRECT without the rules.
    /// `systemAddress` is the address the system resolved when the app connected by name (an IP literal): the core dials it, instead
    /// of resolving the name, only for an intranet DIRECT connection (IN1).
    static func openTCP(host: String, port: UInt16, identity: CoreIdentity, sourcePort: UInt16, token: UInt64,
                        flags: UInt32 = 0, systemAddress: String? = nil) throws -> Int32 {
        var errorPointer: UnsafeMutablePointer<CChar>?
        let fd = AppRouteCoreOpenTCPWithHint(host, Int32(port), identity.process, identity.processPath, identity.user,
                                             Int32(sourcePort), token, flags, systemAddress, &errorPointer)
        guard fd >= 0 else {
            throw Failure(message: takeString(errorPointer) ?? "core refused the flow")
        }
        return fd
    }

    /// Opens a core flow for one app UDP flow (U1). Returns the caller's end of a datagram socket pair (blocking mode; every
    /// message is one datagram in the `UDPWire` format). The core matches the rules per destination on its own goroutines,
    /// so this does no rule matching and no DNS. `sourcePort`, `token` and `flags` are as for `openTCP`.
    static func openUDP(identity: CoreIdentity, sourcePort: UInt16, token: UInt64, flags: UInt32 = 0,
                        hint: FlowDestination.Value? = nil) throws -> Int32 {
        var errorPointer: UnsafeMutablePointer<CChar>?
        let fd = AppRouteCoreOpenUDPWithHint(identity.process, identity.processPath, identity.user, Int32(sourcePort),
                                             token, flags, hint?.host, hint?.systemAddress, Int32(hint?.port ?? 0), &errorPointer)
        guard fd >= 0 else {
            throw Failure(message: takeString(errorPointer) ?? "core refused the flow")
        }
        return fd
    }

    // MARK: enhanced mode

    /// The core's fake-ip answer to one DNS query message (no TCP length prefix), or nil when the query must be forwarded
    /// unchanged (not A / AAAA / HTTPS / SVCB, core not running or not in enhanced mode, unreadable). Blocks briefly.
    static func dnsExchange(_ query: Data) -> Data? {
        guard !query.isEmpty else { return nil }
        var response: UnsafeMutablePointer<UInt8>?
        var length: Int32 = 0
        let status = query.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 1 }
            return AppRouteCoreDNSExchange(base, Int32(raw.count), &response, &length)
        }
        guard status == 0, let response else { return nil }
        defer { response.withMemoryRebound(to: CChar.self, capacity: 1) { AppRouteCoreFree($0) } }
        return Data(bytes: response, count: Int(length))
    }

    // MARK: events

    /// Receives the core's events (`CoreEvent`) on one dedicated Swift queue (`CoreEventDispatcher`), one at a time. The
    /// core keeps the handler across Start and Stop; nil removes it. A malformed event is dropped.
    static func setEventHandler(_ handler: (@Sendable (CoreEvent) -> Void)?) {
        events.setHandler(handler)
        guard handler != nil else {
            AppRouteCoreSetEventHandler(nil)
            return
        }
        AppRouteCoreSetEventHandler { json in EmbeddedCore.events.deliver(json) }
    }

    private static let events = CoreEventDispatcher()

    private static func takeString(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { AppRouteCoreFree(pointer) }
        return String(cString: pointer)
    }
}
