import Foundation

/// One observed connection, written by the system extension as a JSON line.
struct FlowRecord: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    var timestamp: Date
    /// "tcp" or "udp"
    var proto: String
    /// Code-signing identifier reported by NEFlowMetaData (always present).
    var signingIdentifier: String
    var pid: Int32?
    /// Executable path resolved from the audit token.
    var executablePath: String?
    /// Outermost .app bundle that contains the executable, if any.
    var appBundlePath: String?
    var appBundleIdentifier: String?
    var teamIdentifier: String?
    /// The signing identifier, only when the extension verified it against an Apple-anchored requirement for
    /// `teamIdentifier` (`SignedIdentity`); nil for ad-hoc and unsigned code, for processes in a bundle and in older logs.
    var verifiedSigningIdentifier: String? = nil
    /// Hostname the app used when opening the connection (nil when it connected by IP).
    var remoteHostname: String?
    /// Remote endpoint as "host:port" (IP for most flows).
    var remoteEndpoint: String?
    /// How the extension handled the flow (nil in stage 0 logs, where everything was direct).
    var handling: FlowHandling? = nil
    /// Why the extension closed the flow or fell back to direct, for the UI to show later (`FlowReason`: short,
    /// fixed strings, never user data). nil for ordinary core-handled flows and in older logs.
    var reason: String? = nil
    /// Synthetic source port the extension gave this flow's core connection; unique among live core connections,
    /// so the app can join it with the core controller's `/connections` (`metadata.sourcePort`) for live traffic.
    /// nil for flows that did not go to the core.
    var coreSourcePort: UInt16? = nil
}

/// The core's side of a flow, written by the extension as its own JSON line when the core connection ends
/// (and, best effort, once when the rule match is known). Joined to `FlowRecord` by `flowID`.
/// A line is a `FlowUpdate` when it has `"kind":"update"`; otherwise it is a `FlowRecord`.
struct FlowUpdate: Codable, Hashable {
    var kind: String = "update"
    var flowID: UUID
    var timestamp: Date
    /// Rule type and payload that matched (e.g. "IN-USER" / "com.todesktop…", "GeoSite" / "cn", "Match" / "").
    /// nil when the core did not report it (e.g. a connection too short to observe).
    var rule: String?
    var rulePayload: String?
    /// Outbound chain as the core reports it, outermost group first, final node or DIRECT/REJECT last
    /// (e.g. ["AI · 可回退", "AI", "美国 洛杉矶"]).
    var chain: [String]?
    var uploadBytes: Int64?
    var downloadBytes: Int64?
    /// Set when the core connection has ended.
    var closedAt: Date?
    /// Why the extension itself ended the flow after it was opened (`FlowReason.policyChanged`); nil when the
    /// connection ended on its own.
    var reason: String? = nil
    /// Why the connection never reached its destination (`FlowFailure`: the core's classified dial failure); nil when
    /// it worked, was ended by the app, or in older logs.
    var failure: String? = nil
    /// Milliseconds the core spent dialing before it gave up; only set together with `failure`.
    var elapsedMs: Int64? = nil
    /// The destination name the core sniffed (TLS SNI / HTTP Host) for a flow the app opened with an IP only; nil when the
    /// app connected by name, nothing was sniffed, or in older logs. Never the rule payload.
    var effectiveHost: String? = nil
    /// The entry a chained node (C1) really dialled through, as the dial reported it: the hidden entry group, if any,
    /// then the node (["家宽 VLESS · 入口", "香港 03"] or ["香港 03"]). nil for a flow through no chain and in older logs.
    var entry: [String]? = nil
    /// How a flow to a DNS server address (port 53) was answered when the core answered it itself (`FlowDNS`); nil for every
    /// other flow and in older logs. `dnsAnswered` and `dnsFailed` count the queries, on the closing update.
    var dns: String? = nil
    var dnsAnswered: Int64? = nil
    var dnsFailed: Int64? = nil
    /// `OutboundMode` raw value (`global` | `direct`) when the rule that decided the flow is the outbound mode's `MATCH`, as the
    /// core stamped it when it made the decision; nil for every other decision and in older logs. Travels with `rule`.
    var mode: String? = nil
    /// DNS4: on the closing update of a stretch of local DNS answers (the core could not take a port-53 flow, so AppRoute
    /// answered each query with SERVFAIL / REFUSED instead of ending the flow): the queries the flow had answered locally
    /// and the switches between core and local mode it had made, both counted from the flow's start. nil for every other flow.
    var localAnswers: Int? = nil
    var modeSwitches: Int? = nil
}

/// Values of `FlowUpdate.dns`: who answered a hijacked port-53 flow.
enum FlowDNS {
    /// The core's own resolver.
    static let core = "core"
    /// DoH through the flow's route (strict apps).
    static let doh = "doh"
    /// Enhanced mode's fake-IP answer.
    static let fake = "fake"
    /// A non-strict query for an intranet name or split-DNS zone, sent unchanged to the resolver the app chose (IN1).
    static let forward = "forward"
}

/// Values of `FlowUpdate.failure`, as the core classifies a failed dial (raw errors never leave the core).
enum FlowFailure {
    /// No route / the network is down on this Mac.
    static let offline = "offline"
    /// The node or the destination refused the connection.
    static let refused = "refused"
    /// Nothing answered in time.
    static let timeout = "timeout"
    /// The node closed or rejected the handshake (credentials, TLS, protocol).
    static let auth = "auth"
    /// The destination name could not be resolved.
    static let dns = "dns"
    /// The rule's policy is REJECT (a block, not a failure; shown as before).
    static let rejected = "rejected"
    /// A strict-mode app's flow was not dialled because its policy currently resolves to DIRECT.
    static let strictDirect = "strict-direct"
    /// UDP: the matched node cannot carry UDP. The datagram is dropped; it never falls through to a later rule or DIRECT.
    static let udpUnsupported = "udp-unsupported"
    /// UDP/443 whose final policy is a proxy: the flow was closed so the client (a browser) falls back to TCP. Not an error.
    static let quicBlocked = "quic-blocked"
}

/// One line of the flow log.
enum FlowLogLine: Decodable {
    case record(FlowRecord)
    case update(FlowUpdate)

    private enum Key: String, CodingKey { case kind }

    init(from decoder: Decoder) throws {
        let kind = try decoder.container(keyedBy: Key.self).decodeIfPresent(String.self, forKey: .kind)
        if kind == "update" {
            self = .update(try FlowUpdate(from: decoder))
        } else {
            self = .record(try FlowRecord(from: decoder))
        }
    }
}

/// Values of `FlowRecord.reason`.
enum FlowReason {
    /// The app's policy is 禁止联网.
    static let blocked = "blocked"
    /// A strict-mode app's flow was closed (routing paused, core unavailable, or the core refused it).
    static let strict = "strict"
    /// The flow's app could not be identified well enough to rule out a 禁止联网 or strict policy, so it was closed.
    static let unidentified = "unidentified"
    /// A non-strict app went direct because routing is paused.
    static let paused = "paused"
    /// 仅 Tailscale (TS5): AppRoute is off for everything but the tailnet, so the flow went back to the system untouched.
    static let tailscaleOnly = "tailscale-only"
    /// A non-strict app went direct because the core could not take the flow.
    static let coreUnavailable = "core-unavailable"
    /// A 代理 app's target no longer exists (after a node update or reload): closed like 禁止联网, TCP and UDP, in every state.
    static let missingTarget = "missing-target"
    /// A live flow was closed because its app's policy changed (now 禁止联网, target missing, or another 代理 target).
    /// Written as a `FlowUpdate`, never on a `FlowRecord`.
    static let policyChanged = "policy-changed"
    /// A flow went direct because the hostname is `*.local` or a single label (the system resolves it); strict apps too (LAN1).
    static let localName = "local-name"
    /// A flow to the local network (private, link-local, multicast and broadcast addresses) went direct, for every app that is not
    /// closed: strict ones included (LAN1).
    static let localNetwork = "local-network"
    /// DNS9, BP2: a 跟随默认 app's DNS (TCP or UDP, port 53) to one of the system's own resolvers went back to the system, so it does not
    /// depend on the extension staying up: on the local network at once, off it only when the core matched the address to DIRECT.
    static let systemDNS = "system-dns"
    /// BP1, BP2: a 跟随默认 app's TCP flow that the core matched, in process, to DIRECT (the literal exit or select groups on it), by the
    /// hostname the app used or by its address alone, went back to the system, so it does not depend on the extension staying up.
    static let ruleDirect = "rule-direct"
    /// A flow of the system's Captive Network Assistant went direct.
    static let captiveAssistant = "captive-assistant"
    /// Enhanced mode: a flow to a fake IP that leaves DIRECT through the core (the app is 直连, or routing is paused).
    /// The core restores the domain from the fake IP; the flow is handled as `.core`.
    static let fakeIPDirect = "fake-ip-direct"
    /// Enhanced mode: the core no longer knows the domain behind a fake IP, so the connection was not dialled
    /// (the core's event reason, with failure `dns`).
    static let fakeIPMissing = "fake-ip-missing"
    /// A link-local IPv6 destination (`fe80::…%en0`) was routed to a proxy node, which cannot reach this Mac's neighbours;
    /// the core refused it before dialling (the core's event reason, with failure `refused`). Only DIRECT carries it.
    static let linkLocalViaProxy = "link-local-via-proxy"
    /// The flow is the tunnel process of another proxy client (`ProtectedClient`): handed back to the system in every state.
    static let protectedClient = "protected-client"
}

enum SharedPaths {
    static let logDirectory = URL(fileURLWithPath: "/Library/Application Support/AppRoute", isDirectory: true)
    static let flowLog = logDirectory.appendingPathComponent("flows.jsonl")
    static let rotatedFlowLog = logDirectory.appendingPathComponent("flows.1.jsonl")
    /// The extension's events (EV1): network switches, sleep and wake, core start and failure. Seven days, 2 MB at most.
    static let eventLog = logDirectory.appendingPathComponent("events.jsonl")
    static let networkDiagnosticLog = logDirectory.appendingPathComponent("network-diagnostics.jsonl")
    static let dnsNetworkDiagnosticLog = logDirectory.appendingPathComponent("dns-network-diagnostics.jsonl")
    /// The Go runtime's fatal-error output of the embedded core (stack traces only), see `EmbeddedCore.setupCrashLog`.
    static let coreCrashLog = logDirectory.appendingPathComponent("core-crash.log")
    static var extensionBundleIdentifier: String { AppIdentifiers.extensionBundleID }
}

extension JSONEncoder {
    static let flowLog: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()
}

extension JSONDecoder {
    static let flowLog: JSONDecoder = {
        let decoder = JSONDecoder()
        let plain = Date.ISO8601FormatStyle(includingFractionalSeconds: false)
        let fractional = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let text = try container.decode(String.self)
            if let date = try? plain.parse(text) { return date }
            if let date = try? fractional.parse(text) { return date }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid ISO8601 date: \(text)")
        }
        return decoder
    }()
}
