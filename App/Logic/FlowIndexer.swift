import Foundation

/// Reads the flow log and aggregates it into a `FlowIndex` off the main actor, and hands the main actor only the bounded
/// result (the recent list, the app list, the retained updates) to assign. Aggregating a few thousand records takes tens of
/// milliseconds, a first read of a large log seconds in a debug build; on the main actor that is a frozen window.
actor FlowIndexer {
    /// What the main actor assigns. `recent` and `apps` are nil when no record arrived since the last snapshot, so a
    /// stream of updates alone leaves the lists untouched, as before.
    struct Snapshot: Sendable {
        var recent: [FlowIndex.Entry]?
        var apps: [FlowIndex.AppStat]?
        var updates: [UUID: FlowUpdate]
    }

    /// While a backlog is read in many batches, publish at most this often; the rest waits for the end of the read.
    static let publishInterval: Duration = .milliseconds(300)

    private let reader: FlowLogReader
    private var index = FlowIndex()
    private var pending = false
    private var recordsPending = false
    private var lastPublish = ContinuousClock.now

    init(reader: FlowLogReader) { self.reader = reader }

    /// Reads what is new and calls `publish` (on the main actor) when there is something to show: once at the end of the
    /// read, and in between only every `publishInterval`.
    func poll(publish: @MainActor @Sendable (Snapshot) -> Void) async {
        lastPublish = .now
        await reader.poll { batch in await self.ingest(batch, publish) }
        await flush(publish)
    }

    private func ingest(_ batch: FlowLogBatch, _ publish: @MainActor @Sendable (Snapshot) -> Void) async {
        guard !batch.isEmpty else { return }
        guard index.applyTrackingChanges(batch) else { return }
        pending = true
        recordsPending = recordsPending || !batch.records.isEmpty || !batch.totals.isEmpty
        if lastPublish.duration(to: .now) >= Self.publishInterval { await flush(publish) }
    }

    private func flush(_ publish: @MainActor @Sendable (Snapshot) -> Void) async {
        guard pending else { return }
        let snapshot = Snapshot(recent: recordsPending ? index.recent : nil, apps: recordsPending ? index.apps : nil,
                                updates: index.updates)
        pending = false
        recordsPending = false
        lastPublish = .now
        await publish(snapshot)
    }
}
