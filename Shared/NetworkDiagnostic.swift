import Foundation
import os

/// The only core fields allowed into the exportable network log. Unknown JSON keys are ignored on decode and never
/// written back; strings must be one of these literal enums. Do not add addresses, error descriptions or node names.
struct CoreNetworkDiagnostic: Codable, Equatable, Sendable {
    enum Event: String, Codable, Sendable {
        case descriptors
        case providerStart = "provider-start", providerStop = "provider-stop"
        case coreStart = "core-start", coreStop = "core-stop", networkChange = "network-change"
        case probeStart = "probe-start", probeResult = "probe-result", probeCancel = "probe-cancel", tcpWindow = "tcp-window"
        case dnsWindow = "dns-window", udpWindow = "udp-window"
    }
    enum Source: String, Codable, Sendable { case core, transparentProxy = "transparent-proxy", dnsProxy = "dns-proxy" }
    enum DNSRole: String, Codable, Sendable { case plain, direct, bootstrap, domestic, proxy, unknown }
    enum Transport: String, Codable, Sendable { case tcp, udp }
    enum Trigger: String, Codable, Sendable {
        case startup, networkChange = "network-change", allNodesFailed = "all-nodes-failed", dialFailures = "dial-failures"
    }
    enum Result: String, Codable, Sendable { case ok, redirect, failed, cancelled, stale }
    enum Connectivity: String, Codable, Sendable { case online, offline, asleep }
    enum Change: String, Codable, Sendable { case same, minor, interfaces, major }

    var schema: Int
    var runID: UInt64
    var sequence: UInt64
    var generation: UInt64
    var event: Event
    var source: Source?
    var dnsRole: DNSRole?
    var transport: Transport?
    var descriptors: Descriptors?
    struct Descriptors: Codable, Equatable, Sendable {
        enum Reason: String, Codable, Sendable { case startup, network, open, stop }
        var reason: Reason
        var errorCode: Int32?
        var open: Int?
        var soft: UInt64?
        var hard: UInt64?
        var heldPorts: Int
        var awaitingCoreEnd: Int
    }
    var dns: DNSCounters?
    var udp: UDPCounters?
    var trigger: Trigger?
    var result: Result?
    var connectivity: Connectivity?
    var change: Change?
    var elapsedMs: UInt64?
    var windowMs: UInt64?
    // Absent counters mean zero, matching the core's omitempty encoding.
    var suppressed: UInt64?
    var established: UInt64?
    var failed: UInt64?
    var directEstablished: UInt64?
    var proxyEstablished: UInt64?
    var directFailed: UInt64?
    var proxyFailed: UInt64?
    var timeoutFailures: UInt64?
    var dnsFailures: UInt64?
    var refusedFailures: UInt64?
    var otherFailures: UInt64?
    var rejectedFailures: UInt64?
    var activeConnections: UInt64?
    var pendingTCPFlows: UInt64?
    var oldestPendingTCPMs: UInt64?
    var consecutiveFailures: UInt64?
    var maxConsecutiveFailures: UInt64?
    var droppedEvents: UInt64?
    /// Final lifetime download count of TCP flows that closed in this window; not HTTP success or window throughput.
    var closedWithData: UInt64?
    var closedWithoutData: UInt64?

    struct DNSCounters: Codable, Equatable, Sendable {
        var started: UInt64?
        var completed: UInt64?
        var pending: UInt64?
        var oldestPendingMs: UInt64?
        var trackingDrops: UInt64?
        var cacheHits: UInt64?
        var noError: UInt64?
        var noData: UInt64?
        var nxDomain: UInt64?
        var servfail: UInt64?
        var refused: UInt64?
        var otherResponses: UInt64?
        var malformed: UInt64?
        var timeouts: UInt64?
        var cancelled: UInt64?
        var errors: UInt64?
        var elapsedCount: UInt64?
        var elapsedSumMs: UInt64?
        var elapsedMaxMs: UInt64?
        var staleCompletions: UInt64?
        var fake: UInt64?
        var forwarded: UInt64?
        var policyRefused: UInt64?
        var dropped: UInt64?
        var held: UInt64?
        var attempts: UInt64?
        var retried: UInt64?
        var replies: UInt64?
        var delivered: UInt64?
        var writeErrors: UInt64?
        var transportErrors: UInt64?
    }

    struct UDPExitCounters: Codable, Equatable, Sendable {
        var associationsOpened: UInt64?
        var associationFailures: UInt64?
        var activeAssociations: UInt64?
        var sentPackets: UInt64?
        var receivedPackets: UInt64?
        var sentBytes: UInt64?
        var receivedBytes: UInt64?
        var writeErrors: UInt64?
        var closedWithReply: UInt64?
        var closedWithoutReply: UInt64?
        var idleCloses: UInt64?
        var networkChangeCloses: UInt64?
        var externalCloses: UInt64?
        var flowEndCloses: UInt64?
        var readErrorCloses: UInt64?
    }

    struct UDPCounters: Codable, Equatable, Sendable {
        var direct: UDPExitCounters?
        var proxy: UDPExitCounters?
        var unknown: UDPExitCounters?
        var queueDrops: UInt64?
        var oversizeDrops: UInt64?
        var noRouteDrops: UInt64?
        var policyDrops: UInt64?
        var quicDrops: UInt64?
        var deliveryErrors: UInt64?
    }
}

enum NetworkDiagnosticCodec {
    private struct Payload: Codable {
        var atMs: Int64
        var extensionBuild: String?
        var pid: UInt32
        var diagnostic: CoreNetworkDiagnostic
    }

    static func record(atMs: Int64, diagnostic: CoreNetworkDiagnostic, extensionBuild: String?, pid: UInt32) -> EventRecord? {
        guard diagnostic.schema == 1, atMs >= 0 else { return nil }
        // CFBundleVersion is normally numeric, but it is still untrusted text at this boundary.
        let build = extensionBuild.flatMap { value -> String? in
            guard !value.isEmpty, value.utf8.count <= 20, value.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
            return value
        }
        let payload = Payload(atMs: atMs, extensionBuild: build, pid: pid, diagnostic: diagnostic)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(payload), let detail = String(data: data, encoding: .utf8) else { return nil }
        return EventRecord(at: Date(timeIntervalSince1970: Double(atMs) / 1000), kind: .network,
                           text: diagnostic.event.rawValue, detail: detail, key: "network-diagnostic")
    }

    /// Reconstruct the whitelist at export too. A corrupt/old/edited file cannot introduce free text via either the
    /// EventRecord envelope or an unknown detail field. This is deliberately stronger than URL redaction.
    static func exportData(_ data: Data) -> Data? {
        let records = EventLogCodec.records(in: data).compactMap { record -> EventRecord? in
            guard record.kind == .network, record.key == "network-diagnostic", let detail = record.detail,
                  let payload = try? JSONDecoder().decode(Payload.self, from: Data(detail.utf8)) else { return nil }
            return self.record(atMs: payload.atMs, diagnostic: payload.diagnostic, extensionBuild: payload.extensionBuild, pid: payload.pid)
        }
        guard !records.isEmpty else { return nil }
        return EventLogCodec.data(for: records)
    }

    static func exportFile(_ url: URL) -> Data? {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
        return exportData(data)
    }
}

/// Separate from the user-facing event list and flow log, using the same 2 MB / seven-day retention and 0640 mode.
/// The core callback only enqueues a write. The file remains readable for diagnostics after the provider stops.
final class NetworkDiagnosticLog: Sendable {
    private let store: EventFileStore
    private let extensionBuild: String?
    private let pid: UInt32

    init(url: URL = SharedPaths.networkDiagnosticLog,
         extensionBuild: String? = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
         pid: UInt32 = UInt32(ProcessInfo.processInfo.processIdentifier),
         now: @escaping @Sendable () -> Date = { Date() }) {
        self.extensionBuild = extensionBuild
        self.pid = pid
        let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "network-diagnostics")
        store = EventFileStore(url: url, fileMode: LogFileAccess.mode, restrict: { LogFileAccess.restrict($0) }, now: now, pendingLimit: 64,
                               onFailure: { operation, code in
            logger.error("network diagnostic log \(operation.rawValue, privacy: .public) failed, code \(code, privacy: .public)")
        })
    }

    func start(lifecycle: Bool = true) {
        store.start()
        if lifecycle { appendLifecycle(.providerStart) }
    }
    func stop(lifecycle: Bool = true) {
        // A local stop-request marker does not depend on the asynchronous Go event queue draining before exit.
        if lifecycle { appendLifecycle(.providerStop) }
        store.stop()
    }
    func flush() { store.flush() }

    func append(atMs: Int64, diagnostic: CoreNetworkDiagnostic) {
        guard let record = NetworkDiagnosticCodec.record(atMs: atMs, diagnostic: diagnostic, extensionBuild: extensionBuild, pid: pid) else { return }
        store.append(record)
    }

    private func appendLifecycle(_ event: CoreNetworkDiagnostic.Event) {
        append(atMs: Int64(Date().timeIntervalSince1970 * 1000),
               diagnostic: CoreNetworkDiagnostic(schema: 1, runID: 0, sequence: 0, generation: 0, event: event, source: .transparentProxy))
    }
}
