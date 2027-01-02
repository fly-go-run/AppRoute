import Foundation
import Combine
import SwiftUI

/// Tails the extension's flow log (via FlowLogReader, off the main actor) and keeps the app list and the recent flows for the UI.
@MainActor
final class FlowStore: ObservableObject {
    typealias Entry = FlowIndex.Entry
    typealias AppStat = FlowIndex.AppStat

    @Published private(set) var recent: [Entry] = []
    @Published private(set) var apps: [AppStat] = []
    /// The outcomes of global and per-app retained flows (rule, chain, bytes), by flow id.
    @Published private(set) var updates: [UUID: FlowUpdate] = [:]
    /// Monotonically bumped whenever `apps` changes, for O(1) view cache invalidation.
    private(set) var appsVersion: UInt64 = 0

    func connectionEntries(matching: ((AppIdentity) -> Bool)?) -> [Entry] {
        FlowIndex.connectionEntries(recent: recent, apps: apps, matching: matching)
    }

    private static let activePollInterval: TimeInterval = 1.5
    private static let activePollTolerance: TimeInterval = 0.5
    private static let backgroundPollInterval: TimeInterval = 10
    private static let backgroundPollTolerance: TimeInterval = 2

    /// Reads and aggregates the log off the main actor. nil in fixture mode: the store must not read the real log there.
    private let indexer: FlowIndexer?
    nonisolated(unsafe) private var timer: Timer?
    private var isMainWindowVisible = true
    private var isPolling = false
    private let snapshots = PassthroughSubject<FlowIndexer.Snapshot, Never>()
    private var sourceSubscription: AnyCancellable?
    private weak var followedSource: FlowStore?

    deinit {
        timer?.invalidate()
    }

    /// A kept page holds its last snapshot while hidden and catches up when shown again.
    /// The source keeps collecting flows even when no page is following it.
    func follow(_ source: FlowStore, active: Bool) {
        precondition(source !== self)
        sourceSubscription = nil
        if active || followedSource !== source {
            apply(.init(recent: source.recent, apps: source.apps, updates: source.updates))
        }
        followedSource = source
        guard active else { return }
        sourceSubscription = source.snapshots.sink { [weak self] snapshot in self?.apply(snapshot) }
    }

    init(reader: FlowLogReader? = FlowLogReader(backlog: .launch), fixture: String? = LaunchOptions.fixture) {
        if fixture == "sample" {
            self.indexer = nil
            var index = FlowIndex()
            index.apply(SampleFlows.batch())
            recent = index.recent
            apps = index.apps
            appsVersion &+= 1
            updates = index.updates
            return
        }
        self.indexer = fixture == nil ? reader.map(FlowIndexer.init) : nil
        guard self.indexer != nil else { return }
        scheduleTimer()
        poll()
    }

    /// Slows log polling while the main window is hidden (still periodic for background problem notifications) and refreshes immediately on return.
    func setMainWindowVisible(_ visible: Bool) {
        guard visible != isMainWindowVisible else { return }
        isMainWindowVisible = visible
        guard indexer != nil else { return }
        scheduleTimer()
        if visible { poll() }
    }

    private func scheduleTimer() {
        timer?.invalidate()
        let interval = isMainWindowVisible ? Self.activePollInterval : Self.backgroundPollInterval
        let newTimer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.poll() }
        }
        newTimer.tolerance = isMainWindowVisible ? Self.activePollTolerance : Self.backgroundPollTolerance
        timer = newTimer
    }

    private func poll() {
        Task { await refresh() }
    }

    /// Reads what the log gained since the last poll. The agent's `connections` calls it too: with no window open the timer is slow,
    /// and a connection opened since the last tick would have no app.
    func refresh() async {
        guard let indexer, !isPolling else { return }
        isPolling = true
        await indexer.poll { [weak self] snapshot in self?.apply(snapshot) }
        isPolling = false
    }

    /// Assigns an aggregated snapshot; the aggregation itself happened off the main actor.
    func apply(_ snapshot: FlowIndexer.Snapshot) {
        if let recent = snapshot.recent { self.recent = recent }
        if let apps = snapshot.apps {
            self.apps = apps
            appsVersion &+= 1
        }
        if updates != snapshot.updates { updates = snapshot.updates }
        snapshots.send(snapshot)
    }
}

/// Scope high-frequency flow data without unmounting the page's native tables and controls.
struct PageFlows<Content: View>: View {
    @EnvironmentObject private var source: FlowStore
    @StateObject private var presentation = FlowStore(reader: nil, fixture: nil)
    let isActive: Bool
    @ViewBuilder let content: Content

    var body: some View {
        content
            .environmentObject(presentation)
            .onChange(of: isActive, initial: true) { presentation.follow(source, active: isActive) }
            .onDisappear { presentation.follow(source, active: false) }
    }
}
