import Foundation

/// Live traffic of the connections the core still carries: polls the controller's `/connections` while the 连接 page
/// asks it to and joins the result to the flows of the log. Talks to the core only through `ControllerAPI`.
@MainActor
final class LiveConnectionsStore: ObservableObject {
    @Published private(set) var snapshot = LiveSnapshot.empty

    static let defaultInterval: Duration = .milliseconds(1500)

    /// Forgets what was live (the proxy stopped: nothing is carried through the core any more).
    func clear() { publish(.empty) }

    /// `fetchedAt` differs on every poll, so equality alone would republish every tick. A snapshot with live flows is always
    /// published (their durations count up to `fetchedAt`); one without any is kept when nothing else changed.
    private func publish(_ new: LiveSnapshot) {
        guard !new.byFlow.isEmpty || new.byFlow != snapshot.byFlow || new.isKnown != snapshot.isKnown else { return }
        snapshot = new
    }

    /// Polls now and then every 1.5 s until the calling task is cancelled (the page's `.task` is cancelled when the
    /// page disappears, the proxy stops, or the list is paused). `records` gives the flows to join, read on every poll.
    /// `isHidden` is asked before each round: while it is true nothing is requested and the loop only waits (a closed window never
    /// cancels its task, `WindowVisibilityFlag`).
    /// `observer` sees each poll's answer as well (both nil when the controller did not answer): 概览 reads its byte counters
    /// from it once a second instead of running a second loop of its own.
    func poll(api: any ControllerAPI, interval: Duration = LiveConnectionsStore.defaultInterval, records: @MainActor () -> [FlowRecord],
              isHidden: @MainActor () -> Bool = { false },
              waitUntilVisible: (@MainActor () async -> Void)? = nil,
              observer: (@MainActor (ConnectionsResponse?, LiveSnapshot?) -> Void)? = nil) async {
        while !Task.isCancelled {
            if isHidden() {
                if let waitUntilVisible {
                    await waitUntilVisible()
                } else {
                    try? await Task.sleep(for: interval)
                }
                continue
            }
            do {
                let response = try await api.connections()
                let candidates = records().filter { $0.coreSourcePort != nil }
                let snapshot = LiveTraffic.join(records: candidates, connections: response.connections, fetchedAt: Date())
                publish(snapshot)
                observer?(response, snapshot)
            } catch is CancellationError {
                return
            } catch {
                // Unreachable controller: nothing is known to be live, and nothing known to have ended.
                publish(.empty)
                observer?(nil, nil)
            }
            try? await Task.sleep(for: interval)
        }
    }
}
