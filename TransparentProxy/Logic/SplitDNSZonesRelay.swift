import Foundation
import os

/// Remembers the split-DNS zones last given to the core and gives them again before every start (IN1), like
/// `NetworkConnectivityRelay`: a core that starts or restarts must forward the first intranet query of its life to the right
/// resolver, so the zones are in place before it takes flows. Zones never change what a flow is allowed to do; they only select the
/// resolver a non-strict DNS query is sent to.
final class SplitDNSZonesRelay: Sendable {
    private let zones = OSAllocatedUnfairLock(initialState: [String]())

    /// The latest zones from the watcher: remembered, then delivered, under one lock, so a start that replays cannot overtake a
    /// delivery in progress. Returns whether they differ from the last ones.
    @discardableResult
    func set(_ new: [String], deliver: ([String]) -> Void) -> Bool {
        zones.withLockUnchecked { state in
            let sorted = new.sorted()
            guard sorted != state else { return false }
            state = sorted
            deliver(sorted)
            return true
        }
    }

    /// Before a core starts: the remembered zones go to the core first.
    func replay(_ deliver: ([String]) -> Void) {
        zones.withLockUnchecked { deliver($0) }
    }

    var current: [String] { zones.withLock { $0 } }
}
