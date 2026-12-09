import Foundation
import os

/// Remembers the connectivity last reported to the core and tells it again before every start (N3): a core that starts,
/// restarts or is retried while the Mac is offline or asleep must know it before its providers run their first health checks,
/// or they would mark every node dead. The state controls background work in the core only; no policy or flow decision
/// depends on it.
final class NetworkConnectivityRelay: Sendable {
    private let connectivity = OSAllocatedUnfairLock(initialState: NetworkConnectivity.online)

    /// An event from the watcher: remembered, then delivered. Both happen under one lock, so a start that replays the state
    /// cannot overtake an event that is being delivered.
    func send(_ event: NetworkEvent, deliver: (NetworkEvent) -> String?) -> String? {
        connectivity.withLockUnchecked { state in
            state = event.connectivity
            return deliver(event)
        }
    }

    /// Before a core starts: the remembered connectivity goes to the core first.
    func replay(_ deliver: (NetworkConnectivity) -> Void) {
        connectivity.withLockUnchecked { deliver($0) }
    }

    var current: NetworkConnectivity { connectivity.withLock { $0 } }
}
