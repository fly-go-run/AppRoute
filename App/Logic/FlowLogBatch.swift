import Foundation

/// One read of the flow log: the records and the core-side updates found in it, each in log order.
/// A batch holds both kinds because an update is written by the extension separately from its record and may
/// land in the same read or a later one (`FlowIndex` joins them by `flowID`).
struct FlowLogBatch: Sendable {
    /// What a backlog read in summary mode (`FlowLogDigest`) counted per app. When there are totals, `records` are only the
    /// flows the index keeps (the newest ones), not every record read: the counts and process breakdown come from here.
    struct AppTotal: Sendable {
        var identity: AppIdentity
        var flows = 0
        var processes: [String: Int] = [:]
        var processIdentities: [String: AppIdentity] = [:]

        init(identity: AppIdentity) { self.identity = identity }
    }

    var records: [FlowRecord] = []
    var updates: [FlowUpdate] = []
    var totals: [AppTotal] = []

    var isEmpty: Bool { records.isEmpty && updates.isEmpty && totals.isEmpty }
}

extension FlowUpdate {
    /// This update with the facts `newer` reports laid over it. The extension writes an update when the rule match is
    /// known and again when the connection ends, so later lines add (closing time, bytes) or correct earlier ones.
    func merged(with newer: FlowUpdate) -> FlowUpdate {
        var result = self
        result.timestamp = Swift.max(timestamp, newer.timestamp)
        // Rule type and payload belong together: take both from the line that knows the rule.
        if newer.rule != nil {
            result.rule = newer.rule
            result.rulePayload = newer.rulePayload
            result.mode = newer.mode
        }
        // A UDP flow reports one decision per association: the failure (and the time spent) belongs to the line that has
        // the rule, so a later association that worked clears an earlier association's failure. A line without a rule
        // (a name that could not be resolved) carries its own.
        if newer.rule != nil {
            result.failure = newer.failure
            result.elapsedMs = newer.elapsedMs
        } else if newer.failure != nil {
            result.failure = newer.failure
            result.elapsedMs = newer.elapsedMs
        }
        result.chain = newer.chain ?? chain
        result.uploadBytes = newer.uploadBytes ?? uploadBytes
        result.downloadBytes = newer.downloadBytes ?? downloadBytes
        result.closedAt = newer.closedAt ?? closedAt
        result.effectiveHost = newer.effectiveHost ?? effectiveHost
        result.entry = newer.entry ?? entry
        // DNS1: the path can change after the first event (a predicted doh turns out fake) and the counters come with the end
        // event, so the latest value wins and a line without one keeps the earlier.
        result.dns = newer.dns ?? dns
        result.dnsAnswered = newer.dnsAnswered ?? dnsAnswered
        result.dnsFailed = newer.dnsFailed ?? dnsFailed
        result.localAnswers = newer.localAnswers ?? localAnswers
        result.modeSwitches = newer.modeSwitches ?? modeSwitches
        // Sticky: the core's end event arrives after the extension cut the flow and must not erase `policy-changed`.
        result.reason = newer.reason ?? reason
        return result
    }
}
