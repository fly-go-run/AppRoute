import Foundation

/// When a page may poll the controller (PERF9-B): it is the page on screen, the proxy runs, and its window is open and not
/// covered. A kept page (PERF2) stays alive after the window closes, so being the selected page says nothing about being seen.
/// The page's `.task(id:)` takes the gate as its id: any change cancels the running loop, and a gate that opens again starts
/// the next one at once, so reopening the window shows live rows within one poll.
struct PollGate: Hashable, Sendable {
    var active: Bool
    var connected: Bool
    var windowVisible: Bool

    var isOpen: Bool { active && connected && windowVisible }

    /// The page is shown but the proxy is not running: nothing is live and what was drawn is cleared. A closed window leaves the
    /// last rows in place; they are replaced by the first poll after it opens.
    var clearsLive: Bool { active && !connected }
}

/// Whether the window is on screen, readable by a running poll loop without going through SwiftUI. A closed window's view graph
/// is not updated, so the `.task(id:)` above is not cancelled when it closes and its loop keeps ticking; the loop asks this
/// flag on each round instead, skips the request while it is false and picks up by itself within one interval after the window
/// shows again. One flag per page, written by `trackingWindowVisibility`.
@MainActor
final class WindowVisibilityFlag {
    private(set) var isVisible = true
    private var waiters: [UUID: CheckedContinuation<Void, Never>] = [:]
    var isHidden: Bool { !isVisible }

    func set(_ visible: Bool) {
        isVisible = visible
        if visible, !waiters.isEmpty {
            let pending = waiters
            waiters.removeAll()
            for continuation in pending.values {
                continuation.resume()
            }
        }
    }

    /// Suspends while the window is hidden and resumes as soon as it becomes visible again or the calling task is cancelled.
    func waitUntilVisible() async {
        guard isHidden, !Task.isCancelled else { return }
        let id = UUID()
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                if !isHidden || Task.isCancelled {
                    continuation.resume()
                } else {
                    waiters[id] = continuation
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.resumeWaiter(id)
            }
        }
    }

    private func resumeWaiter(_ id: UUID) {
        waiters.removeValue(forKey: id)?.resume()
    }
}
