import Foundation
import os

/// Hands the core's events from the C callback to one Swift queue. The callback runs on a Go thread whose stack may be
/// small (cgo gives a new thread the stack size of the thread that created it, and Go Ms are created from foreign
/// threads such as Network Extension flow callbacks), and JSON decoding plus the handler (flow log writes) need far more
/// than that: running them there crashed the extension with SIGBUS. The Go thread only copies the bytes and waits.
final class CoreEventDispatcher: @unchecked Sendable {
    typealias Handler = @Sendable (CoreEvent) -> Void

    let queue: DispatchQueue
    private struct HandlerState: Sendable { var callback: Handler? }
    private let handler = OSAllocatedUnfairLock(initialState: HandlerState(callback: nil))
    /// Confined to `queue`: reused across all events to avoid allocating a fresh `JSONDecoder` per event.
    private let decoder = JSONDecoder()
    /// Go calls `AppRouteCoreSetEventHandler`'s callback serially from one dedicated thread (`core/main.go`),
    /// so `deliverLock` is uncontended in production while making semaphore reuse safe even for concurrent callers.
    private let deliverLock = NSLock()
    private let done = DispatchSemaphore(value: 0)

    init(label: String = "\(AppIdentifiers.macAppBundleID).core-events") {
        queue = DispatchQueue(label: label, qos: .userInitiated)
    }

    var hasHandler: Bool { handler.withLock { $0.callback != nil } }

    func setHandler(_ newHandler: Handler?) {
        handler.withLock { $0.callback = newHandler }
    }

    /// The body of the C callback. Returns after the event was handled, so the core's backlog stays honest and the order
    /// is kept (one event at a time, the core calls it from one thread). Never `queue.sync`: it may run the block on the
    /// calling thread, which is the one thing to avoid. A malformed event is dropped; nothing is logged.
    func deliver(_ json: UnsafePointer<CChar>?) {
        guard let json else { return }
        let data = Data(bytes: json, count: strlen(json))
        deliverLock.lock()
        queue.async { [self] in
            defer { done.signal() }
            guard let event = try? decoder.decode(CoreEvent.self, from: data),
                  let handler = handler.withLock({ $0.callback }) else { return }
            handler(event)
        }
        done.wait()
        deliverLock.unlock()
    }
}
