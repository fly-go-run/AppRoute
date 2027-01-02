import Foundation

/// Keeps iCloud out while a change waits to be kept (AG1): an upload would hand it to the iPhone, a download could overwrite what it is
/// measured against. What was asked for by hand meanwhile runs afterwards.
struct SyncHold<Action: Equatable> {
    private(set) var isHeld = false
    private var waiting: Action?

    mutating func hold() { isHeld = true }

    /// Whether `action` may run now. One made by hand is remembered, the last one counts.
    mutating func admits(_ action: Action, isManual: Bool) -> Bool {
        if isHeld, isManual { waiting = action }
        return !isHeld
    }

    /// What waited, if anything.
    mutating func release() -> Action? {
        isHeld = false
        defer { waiting = nil }
        return waiting
    }
}
