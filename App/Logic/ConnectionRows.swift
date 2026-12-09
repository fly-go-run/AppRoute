import Foundation

/// One row of the 连接 table: a flow with everything needed to sort, filter and explain it.
struct ConnectionRow: Identifiable {
    let entry: FlowIndex.Entry
    let info: FlowCoreInfo
    let live: LiveConnection?
    let outcome: FlowOutcome
    /// Seconds: live flows count up to the last poll, closed ones are start to close; nil when unknown.
    let duration: TimeInterval?
    /// A poll succeeded and did not list this core flow, or the flow never reached the core.
    let isEnded: Bool

    var id: UUID { entry.id }
    var record: FlowRecord { entry.record }
    var app: AppIdentity { entry.app }
    var timestamp: Date { record.timestamp }
    var isActive: Bool { live != nil }
    var isUDP: Bool { record.proto.lowercased() == "udp" }

    /// Upload + download, from the controller while live, else from the extension's last update.
    var trafficBytes: Int64? {
        guard !outcome.neverCarried, info.upload != nil || info.download != nil else { return nil }
        return (info.upload ?? 0) + (info.download ?? 0)
    }

    /// The 目标 column: the host the app used, or the one the core sniffed for an IP-only flow (with the IP secondary).
    var target: (text: String, isHostname: Bool, secondary: String?) {
        FlowTarget.text(for: record, effectiveHost: info.effectiveHost)
    }

    /// What 添加规则 offers as the domain: the name the app used, else the sniffed one. Never the rule payload.
    var ruleHost: String? { FlowTarget.ruleHost(for: record, effectiveHost: info.effectiveHost) }

    var trafficText: String? { trafficBytes.map(ByteText.format) }
    var durationText: String? { duration.map(DurationText.format) }

    /// Search over target, address, app and the nodes and groups on the way.
    func matches(_ query: String) -> Bool {
        if FlowTarget.matches(record, query: query, appName: app.name, effectiveHost: info.effectiveHost) { return true }
        let query = query.trimmingCharacters(in: .whitespaces)
        return (info.chain ?? []).contains { name in
            ProxyTypeLabel.displayName(name).localizedCaseInsensitiveContains(query)
                || name.localizedCaseInsensitiveContains(query)
        }
    }

    func chain(configuredChains: [String: String] = [:], policyName: String? = nil, policyPattern: String? = nil,
               entryProblems: [String: String] = [:]) -> DecisionChain {
        DecisionChain.make(record: record, app: app, info: info,
                           activeSeconds: isActive ? (duration ?? 0) : nil, ended: isEnded, configuredChains: configuredChains,
                           policyName: policyName, policyPattern: policyPattern, entryProblems: entryProblems)
    }

    var failureDiagnosis: ConnectionFailureDiagnosis? {
        ConnectionFailureDiagnosis.make(record: record, info: info, outcome: outcome)
    }
}

enum ConnectionRows {
    struct FailureSummary: Equatable {
        var count: Int
        var appCount: Int
        var unclassifiedCount: Int = 0
    }

    /// Presentation only: every original flow stays in `members` and can be shown again without another read.
    struct FailureGroups {
        var rows: [ConnectionRow]
        var members: [UUID: [ConnectionRow]]
    }

    private struct FailureKey: Hashable {
        var app: String
        var proto: String
        var host: String?
        var endpoint: String?
        var handling: String?
        var reason: String?
        var failure: String?
        var rule: String?
        var payload: String?
        var chain: [String]?
        var entry: [String]?
        var dns: String?
        var detail: String?
    }

    /// Policy blocks, including the intentional QUIC block, are not errors even when they never carried traffic.
    static func failureSummary(_ rows: [ConnectionRow]) -> FailureSummary {
        let failures = rows.filter { $0.outcome.emphasis == .error }
        return FailureSummary(count: failures.count, appCount: Set(failures.map { $0.app.key }).count,
                              unclassifiedCount: failures.filter { $0.failureDiagnosis?.causeIsKnown == false }.count)
    }

    /// Same app, destination, transport, recorded decision and failure. Different routes must not be hidden together.
    /// The representative is the newest original flow; nothing is synthesized into its inspector.
    static func coalesceFailures(_ rows: [ConnectionRow], enabled: Bool) -> FailureGroups {
        guard enabled else { return FailureGroups(rows: rows, members: [:]) }
        var groups: [FailureKey: [ConnectionRow]] = [:]
        var ordinary: [ConnectionRow] = []
        for row in rows {
            guard row.outcome.emphasis == .error else { ordinary.append(row); continue }
            let key = FailureKey(app: row.app.key, proto: row.record.proto.lowercased(), host: row.ruleHost,
                                 endpoint: row.record.remoteEndpoint, handling: row.record.handling?.rawValue,
                                 reason: row.info.reason ?? row.record.reason, failure: row.info.failure,
                                 rule: row.info.rule, payload: row.info.rulePayload, chain: row.info.chain,
                                 entry: row.info.entry, dns: row.info.dns, detail: row.outcome.detail)
            groups[key, default: []].append(row)
        }
        var members: [UUID: [ConnectionRow]] = [:]
        for group in groups.values {
            let ordered = group.sorted {
                $0.timestamp == $1.timestamp ? $0.id.uuidString < $1.id.uuidString : $0.timestamp > $1.timestamp
            }
            guard let newest = ordered.first else { continue }
            ordinary.append(newest)
            if ordered.count > 1 { members[newest.id] = ordered }
        }
        let positions = Dictionary(uniqueKeysWithValues: rows.enumerated().map { ($0.element.id, $0.offset) })
        ordinary.sort { positions[$0.id, default: 0] < positions[$1.id, default: 0] }
        return FailureGroups(rows: ordinary, members: members)
    }

    /// Rows for the flows in `entries` (kept in their order), with each flow's update and live data joined.
    static func make(entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate], snapshot: LiveSnapshot) -> [ConnectionRow] {
        entries.map { entry in
            let update = updates[entry.id]
            // A flow with a closing update has ended: a recycled source port must not make it look live again.
            let live = update?.closedAt == nil ? snapshot.byFlow[entry.id] : nil
            let info = FlowCoreInfo(update: update, live: live)
            let record = entry.record
            let outcome = FlowOutcome.make(record: record, info: info)
            let duration: TimeInterval?
            if outcome.neverCarried {
                duration = nil
            } else if let live {
                duration = max(0, snapshot.fetchedAt.timeIntervalSince(live.start ?? record.timestamp))
            } else {
                duration = info.closedAt.map { max(0, $0.timeIntervalSince(record.timestamp)) }
            }
            let ended: Bool
            switch record.handling {
            case .core?: ended = live == nil && (info.closedAt != nil || snapshot.isKnown)
            default: ended = true
            }
            return ConnectionRow(
                entry: entry, info: info, live: live,
                outcome: outcome, duration: duration, isEnded: ended)
        }
    }

    /// The rows of an app's latest flows (the 应用 page's 最近连接), built exactly as 连接 builds its own, so a flow reads
    /// the same in both places.
    static func recentRows(of app: FlowIndex.AppStat, updates: [UUID: FlowUpdate], snapshot: LiveSnapshot) -> [ConnectionRow] {
        make(entries: app.recent, updates: updates, snapshot: snapshot)
    }

    /// The domains of `rows` as lines (the copy item and ⌘C); nil when none has one.
    static func hostLines(_ rows: [ConnectionRow]) -> String? { lines(rows.compactMap(\.ruleHost)) }

    /// The remote addresses of `rows` as lines; nil when none has one.
    static func endpointLines(_ rows: [ConnectionRow]) -> String? { lines(rows.compactMap(\.record.remoteEndpoint)) }

    private static func lines(_ values: [String]) -> String? {
        var seen = Set<String>()
        let values = values.filter { !$0.isEmpty && seen.insert($0).inserted }
        return values.isEmpty ? nil : values.joined(separator: "\n")
    }

    /// Applies the toolbar and search choices; the order of `rows` is kept.
    static func filter(_ rows: [ConnectionRow], appKey: String? = nil, filter: ConnectionFilter = .all,
                       activeOnly: Bool = false, hideSentNothing: Bool = false, query: String = "") -> [ConnectionRow] {
        self.filter(rows, matching: appKey.map { key in { $0.key == key } }, filter: filter,
                    activeOnly: activeOnly, hideSentNothing: hideSentNothing, query: query)
    }

    static func filter(_ rows: [ConnectionRow], matching: ((AppIdentity) -> Bool)?, exit: ExitFilter? = nil,
                       filter: ConnectionFilter = .all, activeOnly: Bool = false,
                       hideSentNothing: Bool = false, query: String = "") -> [ConnectionRow] {
        rows.filter { row in
            (matching.map { $0(row.app) } ?? true)
                && (exit.map { $0.includes(chain: row.info.chain, outcome: row.outcome) } ?? true)
                && filter.includes(row.outcome.group)
                && (!activeOnly || row.isActive)
                && (!hideSentNothing || row.outcome.text != FlowOutcome.sentNothingText)
                && row.matches(query)
        }
    }
}
