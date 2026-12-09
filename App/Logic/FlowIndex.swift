import Foundation

/// Aggregates decoded flow records into the app list and the recent-flow lists the UI shows. Plain value type so the
/// bookkeeping (what an app's recent list keeps, what falls out of the global window) can be tested.
struct FlowIndex {
    /// One flow with the app it was attributed to, resolved once.
    struct Entry: Identifiable, Sendable {
        var id: UUID { record.id }
        let record: FlowRecord
        let app: AppIdentity
    }

    struct AppStat: Identifiable, Sendable {
        var id: String { identity.key }
        var identity: AppIdentity
        var flows = 0
        /// Process name -> flows, e.g. the helpers grouped under a browser.
        var processes: [String: Int] = [:]
        /// Process name -> the identity of the process (its path, signing), for the path item of the 进程 section (AP4).
        var processIdentities: [String: AppIdentity] = [:]
        /// The app's latest flows, newest first. Kept per app so they survive other apps' traffic pushing them out of
        /// the global recent window.
        var recent: [Entry] = []
        var name: String { identity.name }

        fileprivate mutating func add(_ entry: Entry, counted: Bool) {
            if counted {
                flows += 1
                let process = AppIdentity.processName(of: entry.record)
                processes[process, default: 0] += 1
                if processIdentities[process] == nil { processIdentities[process] = entry.app }
            }
            recent.insert(entry, at: 0)
            if recent.count > FlowIndex.recentPerApp { recent.removeLast() }
        }
        /// Busiest process first.
        var processList: [(name: String, flows: Int)] {
            processes.map { ($0.key, $0.value) }.sorted { ($1.1, $0.0) < ($0.1, $1.0) }
        }
    }

    static let recentPerApp = 5
    static let defaultRecentLimit = 500
    /// Updates whose record has not been seen (yet): written before the record's batch, or for a record that already
    /// left the window. Small and bounded; the oldest are dropped first.
    static let orphanLimit = 256

    private(set) var recent: [Entry] = []
    /// Outcomes for flows retained globally or in an app's recent list, merged by flowID.
    private(set) var updates: [UUID: FlowUpdate] = [:]
    private var retainedIDs: Set<UUID> = []
    private var orphans: [UUID: FlowUpdate] = [:]
    private var orphanOrder: [UUID] = []
    private(set) var apps: [AppStat] = []
    private var stats: [String: AppStat] = [:]
    private let recentLimit: Int

    init(recentLimit: Int = FlowIndex.defaultRecentLimit) { self.recentLimit = recentLimit }

    static func connectionEntries(recent: [Entry], apps: [AppStat], appKey: String?) -> [Entry] {
        connectionEntries(recent: recent, apps: apps, matching: appKey.map { key in { $0.key == key } })
    }

    /// `matching` decides per app (not per saved key), so an app that shows up after the filter was made is included.
    static func connectionEntries(recent: [Entry], apps: [AppStat], matching: ((AppIdentity) -> Bool)?) -> [Entry] {
        guard let matching else { return recent }
        var seen = Set(recent.map(\.id))
        let retained = apps.filter { matching($0.identity) }.flatMap(\.recent)
        return (recent + retained.filter { seen.insert($0.id).inserted })
            .sorted { $0.record.timestamp > $1.record.timestamp }
    }

    /// Applies one batch, oldest record first. `counted: false` for records whose flow count and process breakdown were already
    /// added from a summary (`absorb`): they only feed the recent lists.
    mutating func apply(_ batch: [FlowRecord], counted: Bool = true) {
        guard !batch.isEmpty else { return }
        let entries = batch.map { Entry(record: $0, app: AppIdentity(record: $0)) }
        for entry in entries {
            // In place: copying the stat out and back would copy its dictionary and list for every record.
            stats[entry.app.key, default: AppStat(identity: entry.app)].add(entry, counted: counted)
            // A record from after the extension began verifying signatures upgrades a path first seen without one.
            if entry.app.signed != nil, stats[entry.app.key]?.identity.signed == nil { stats[entry.app.key]?.identity = entry.app }
        }
        recent = Array((entries.suffix(recentLimit).reversed() + recent).prefix(recentLimit))
        apps = stats.values.sorted { ($0.flows, $1.name) > ($1.flows, $0.name) }
        retainedIDs = Set(recent.map(\.id) + apps.flatMap { $0.recent.map(\.id) })
        for entry in entries {
            if let early = orphans.removeValue(forKey: entry.id), retainedIDs.contains(entry.id) {
                updates[entry.id] = updates[entry.id].map { $0.merged(with: early) } ?? early
            }
        }
        updates = updates.filter { retainedIDs.contains($0.key) }
    }

    /// Records first, then updates, so an update in the same batch as its record joins it at once.
    mutating func apply(_ batch: FlowLogBatch) {
        _ = applyTrackingChanges(batch)
    }

    /// Applies one decoded batch and returns whether any visible state (`recent`, `apps`, or retained `updates`) changed.
    @discardableResult
    mutating func applyTrackingChanges(_ batch: FlowLogBatch) -> Bool {
        guard !batch.isEmpty else { return false }
        let hadTotals = !batch.totals.isEmpty
        if hadTotals { absorb(batch.totals) }
        if !batch.records.isEmpty {
            apply(batch.records, counted: !hadTotals)
        } else if hadTotals {
            apps = stats.values.sorted { ($0.flows, $1.name) > ($1.flows, $0.name) }
        }
        let updatesChanged = applyUpdatesTrackingChanges(batch.updates)
        return hadTotals || !batch.records.isEmpty || updatesChanged
    }

    /// Adds the per-app counts of records that are not in the batch one by one. An app first seen here takes the summary's
    /// identity; one already known takes it only for the signed-identity upgrade, as the per-record path does.
    private mutating func absorb(_ totals: [FlowLogBatch.AppTotal]) {
        for total in totals {
            let key = total.identity.key
            if stats[key] == nil {
                stats[key] = AppStat(identity: total.identity)
            } else if total.identity.signed != nil, stats[key]?.identity.signed == nil {
                stats[key]?.identity = total.identity
            }
            stats[key]?.flows += total.flows
            for (name, flows) in total.processes { stats[key]?.processes[name, default: 0] += flows }
            for (name, identity) in total.processIdentities where stats[key]?.processIdentities[name] == nil {
                stats[key]?.processIdentities[name] = identity
            }
        }
    }

    /// Merges updates into their flows; one for a flow that is not here yet waits in the orphan buffer.
    mutating func apply(updates batch: [FlowUpdate]) {
        _ = applyUpdatesTrackingChanges(batch)
    }

    private mutating func applyUpdatesTrackingChanges(_ batch: [FlowUpdate]) -> Bool {
        guard !batch.isEmpty else { return false }
        var changed = false
        for update in batch {
            if retainedIDs.contains(update.flowID) {
                let merged = updates[update.flowID].map { $0.merged(with: update) } ?? update
                if updates[update.flowID] != merged {
                    updates[update.flowID] = merged
                    changed = true
                }
            } else if let waiting = orphans[update.flowID] {
                orphans[update.flowID] = waiting.merged(with: update)
            } else {
                orphans[update.flowID] = update
                orphanOrder.append(update.flowID)
            }
        }
        trimOrphans()
        return changed
    }

    private mutating func trimOrphans() {
        guard orphans.count > Self.orphanLimit || orphanOrder.count > 2 * Self.orphanLimit else { return }
        // Entries adopted by a record stay in the order list until now; drop those, then the oldest.
        orphanOrder = orphanOrder.filter { orphans[$0] != nil }
        while orphans.count > Self.orphanLimit, let oldest = orphanOrder.first {
            orphanOrder.removeFirst()
            orphans[oldest] = nil
        }
    }
}
