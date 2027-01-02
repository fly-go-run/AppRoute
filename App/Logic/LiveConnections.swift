import Foundation

/// Decoded `GET /connections` of the core's REST controller. Only the fields the app uses.
struct ConnectionsResponse: Decodable, Equatable, Sendable {
    var connections: [LiveConnectionEntry]
    /// The core's cumulative counters since it started, closed connections included (nil from a core that omits them).
    var uploadTotal: Int64?
    var downloadTotal: Int64?

    init(connections: [LiveConnectionEntry], uploadTotal: Int64? = nil, downloadTotal: Int64? = nil) {
        self.connections = connections
        self.uploadTotal = uploadTotal
        self.downloadTotal = downloadTotal
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        connections = try container.decodeIfPresent([LiveConnectionEntry].self, forKey: .connections) ?? []
        uploadTotal = try container.decodeIfPresent(Int64.self, forKey: .uploadTotal)
        downloadTotal = try container.decodeIfPresent(Int64.self, forKey: .downloadTotal)
    }

    private enum CodingKeys: String, CodingKey { case connections, uploadTotal, downloadTotal }
}

struct LiveConnectionEntry: Decodable, Equatable, Sendable {
    struct Metadata: Decodable, Equatable, Sendable {
        var sourcePort: String = ""
        var destinationIP: String = ""
        var destinationPort: String = ""
        var host: String = ""
        /// `tcp` or `udp`, and the name of the process; empty from a core that does not send them.
        var network: String = ""
        var process: String = ""

        init(sourcePort: String = "", destinationIP: String = "", destinationPort: String = "", host: String = "",
             network: String = "", process: String = "") {
            self.sourcePort = sourcePort
            self.destinationIP = destinationIP
            self.destinationPort = destinationPort
            self.host = host
            self.network = network
            self.process = process
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            // The controller API sends ports as strings; accept numbers too so a format change does not hide every connection.
            func text(_ key: CodingKeys) -> String {
                if let string = try? container.decodeIfPresent(String.self, forKey: key) { return string }
                if let number = try? container.decodeIfPresent(Int.self, forKey: key) { return String(number) }
                return ""
            }
            sourcePort = text(.sourcePort)
            destinationIP = text(.destinationIP)
            destinationPort = text(.destinationPort)
            host = text(.host)
            network = text(.network)
            process = text(.process)
        }

        private enum CodingKeys: String, CodingKey { case sourcePort, destinationIP, destinationPort, host, network, process }
    }

    var id: String
    var metadata: Metadata
    var upload: Int64
    var download: Int64
    /// RFC 3339 as the core writes it (nanosecond fraction, local offset); see `startDate`.
    let start: String?
    /// `start` parsed once, when the entry is made: a poll joins hundreds of connections every 1.5 s.
    let startDate: Date?
    /// Innermost first, as the controller reports it: node, then the groups around it.
    var chains: [String]
    var rule: String
    var rulePayload: String

    init(id: String = "", metadata: Metadata = Metadata(), upload: Int64 = 0, download: Int64 = 0, start: String? = nil,
         chains: [String] = [], rule: String = "", rulePayload: String = "") {
        self.id = id
        self.metadata = metadata
        self.upload = upload
        self.download = download
        self.start = start
        startDate = start.flatMap(Self.parse)
        self.chains = chains
        self.rule = rule
        self.rulePayload = rulePayload
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(String.self, forKey: .id) ?? ""
        metadata = try container.decodeIfPresent(Metadata.self, forKey: .metadata) ?? Metadata()
        upload = try container.decodeIfPresent(Int64.self, forKey: .upload) ?? 0
        download = try container.decodeIfPresent(Int64.self, forKey: .download) ?? 0
        start = try container.decodeIfPresent(String.self, forKey: .start)
        startDate = start.flatMap(Self.parse)
        chains = try container.decodeIfPresent([String].self, forKey: .chains) ?? []
        rule = try container.decodeIfPresent(String.self, forKey: .rule) ?? ""
        rulePayload = try container.decodeIfPresent(String.self, forKey: .rulePayload) ?? ""
    }

    private enum CodingKeys: String, CodingKey { case id, metadata, upload, download, start, chains, rule, rulePayload }

    /// Created once (the styles are immutable and `Sendable`); a formatter per call cost ~0.25 ms.
    private static let fractional = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    private static let plain = Date.ISO8601FormatStyle()

    private static func parse(_ text: String) -> Date? {
        if let date = try? fractional.parse(text) { return date }
        if let date = try? plain.parse(text) { return date }
        // A fraction longer than the style accepts: drop it (a second is precise enough).
        guard let dot = text.firstIndex(of: "."), text[text.index(after: dot)...].first?.isNumber == true else { return nil }
        let rest = text[text.index(after: dot)...].drop { $0.isNumber }
        return try? plain.parse(String(text[..<dot]) + String(rest))
    }
}

/// The controller's view of one running core connection, joined to a flow of the log.
struct LiveConnection: Equatable, Sendable {
    var upload: Int64
    var download: Int64
    var start: Date?
    /// Outermost group first, final node last (the order of `FlowUpdate.chain`).
    var chain: [String]
    var rule: String?
    var rulePayload: String?
}

/// What the last poll of `/connections` found.
struct LiveSnapshot: Equatable, Sendable {
    var byFlow: [UUID: LiveConnection] = [:]
    var fetchedAt: Date = .distantPast
    /// A poll succeeded: a core flow that is not in `byFlow` has really ended, rather than being unknown.
    var isKnown = false

    static let empty = LiveSnapshot()
}

enum LiveTraffic {
    /// Joins the controller's connections to the flows of the log. The extension gives every core connection a
    /// synthetic source port (`FlowRecord.coreSourcePort`), unique among live ones, so the port finds the connection;
    /// host or destination IP then guards against a recycled port belonging to a different, older flow.
    static func join(records: [FlowRecord], connections: [LiveConnectionEntry], fetchedAt: Date) -> LiveSnapshot {
        var byPort: [String: LiveConnectionEntry] = [:]
        for connection in connections where !connection.metadata.sourcePort.isEmpty {
            byPort[connection.metadata.sourcePort] = connection
        }
        var joined: [UUID: LiveConnection] = [:]
        for record in records {
            guard let port = record.coreSourcePort, let connection = byPort[String(port)],
                  agrees(record, connection.metadata) else { continue }
            joined[record.id] = LiveConnection(
                upload: connection.upload, download: connection.download, start: connection.startDate,
                // The controller lists the chain innermost first; the log's chain is outermost first.
                chain: connection.chains.reversed(),
                rule: connection.rule.isEmpty ? nil : connection.rule,
                rulePayload: connection.rule.isEmpty ? nil : connection.rulePayload)
        }
        return LiveSnapshot(byFlow: joined, fetchedAt: fetchedAt, isKnown: true)
    }

    /// False only when both sides name a host (or an IP) and they differ.
    static func agrees(_ record: FlowRecord, _ metadata: LiveConnectionEntry.Metadata) -> Bool {
        var compared = false
        if let host = record.remoteHostname, !host.isEmpty, !metadata.host.isEmpty {
            if host.caseInsensitiveCompare(metadata.host) == .orderedSame { return true }
            compared = true
        }
        if let address = endpointHost(record.remoteEndpoint), !metadata.destinationIP.isEmpty {
            if address == metadata.destinationIP { return true }
            compared = true
        }
        return !compared
    }

    /// `1.2.3.4:443` -> `1.2.3.4`; `[::1]:443` -> `::1`; nil for text without a port.
    static func endpointHost(_ endpoint: String?) -> String? {
        guard let endpoint, let colon = endpoint.lastIndex(of: ":") else { return nil }
        var host = String(endpoint[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return host.isEmpty ? nil : host
    }

    /// `1.2.3.4:443` -> 443.
    static func endpointPort(_ endpoint: String?) -> String? {
        guard let endpoint, let colon = endpoint.lastIndex(of: ":") else { return nil }
        let port = String(endpoint[endpoint.index(after: colon)...])
        return port.isEmpty ? nil : port
    }
}
