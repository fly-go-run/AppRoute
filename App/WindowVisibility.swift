import AppKit
import SwiftUI

/// Tells when the window holding this view is on screen. A `.window` MenuBarExtra keeps its content alive while closed,
/// so `onAppear` is not enough to know when to ask the controller (also used for the main window).
struct WindowVisibility: NSViewRepresentable {
    let onChange: (Bool) -> Void

    func makeNSView(context: Context) -> NSView {
        let view = WindowObservingView()
        view.onWindow = { [coordinator = context.coordinator] window in coordinator.observe(window) }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.onChange = onChange
    }

    func makeCoordinator() -> Coordinator { Coordinator(onChange: onChange) }

    private final class WindowObservingView: NSView {
        var onWindow: ((NSWindow) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let window { onWindow?(window) }
        }
    }

    @MainActor
    final class Coordinator {
        var onChange: (Bool) -> Void
        private var last: Bool?
        nonisolated(unsafe) private var observers: [NSObjectProtocol] = []
        private weak var window: NSWindow?
        /// Replaced in tests: a headless test run reports every window as occluded.
        var isOnScreen: (NSWindow) -> Bool = { $0.isVisible && $0.occlusionState.contains(.visible) }

        init(onChange: @escaping (Bool) -> Void) { self.onChange = onChange }

        func observe(_ window: NSWindow) {
            guard window !== self.window else { return }
            observers.forEach(NotificationCenter.default.removeObserver)
            self.window = window
            let names: [Notification.Name] = [NSWindow.didChangeOcclusionStateNotification, NSWindow.didBecomeKeyNotification,
                                              NSWindow.didResignKeyNotification, NSWindow.willCloseNotification]
            observers = names.map { name in
                NotificationCenter.default.addObserver(forName: name, object: window, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.update(closing: name == NSWindow.willCloseNotification) }
                }
            }
            update()
        }

        /// `willClose` arrives while `isVisible` is still true and nothing else fires after the window is gone, so it
        /// reports not visible itself; reopening the same window comes back through `didBecomeKey` / occlusion.
        func update(closing: Bool = false) {
            guard let window else { return }
            let visible = !closing && isOnScreen(window)
            guard visible != last else { return }
            last = visible
            onChange(visible)
        }

        deinit {
            observers.forEach(NotificationCenter.default.removeObserver)
        }
    }
}
