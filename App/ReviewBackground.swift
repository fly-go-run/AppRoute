import AppKit
import ObjectiveC

/// Design review only (`--fixture ... --background`): the app never comes to the front and its windows sit beyond every
/// screen, so a review launch does not appear over what the owner is looking at. `screencapture -l <window id>` still
/// reads such a window. Every fixture launch (also without `--background`) keeps its windows from saving their frame and split
/// positions: the fixture app shares its bundle id, and so its defaults, with the installed app.
@MainActor
enum ReviewBackground {
    private static var observer: NSObjectProtocol?
    /// How often each window was moved: AppKit pulls a window back toward a screen whenever it is ordered, so it is moved
    /// again from its next update, but a bounded number of times (a move from its own update must not loop).
    private static var moves: [ObjectIdentifier: Int] = [:]
    /// Windows already resized (only the main window is wider than 800 pt at launch) for `--window-width`, so a later user resize is left alone.
    private static var resized: Set<ObjectIdentifier> = []

    static func install() {
        guard LaunchOptions.isFixture, observer == nil else { return }
        if LaunchOptions.background { moveBeyondScreens() }
        if let directory = LaunchOptions.snapshot { scheduleSnapshot(into: directory) }
        observer = NotificationCenter.default.addObserver(forName: NSWindow.didUpdateNotification, object: nil, queue: .main) { note in
            guard let window = note.object as? NSWindow else { return }
            MainActor.assumeIsolated {
                forgetSavedState(of: window)
                if LaunchOptions.background { place(window) }
            }
        }
    }

    /// `--snapshot`: draws each window (the content view, which leaves out an attached sheet) and each sheet into `<directory>/<n>.png`.
    private static func scheduleSnapshot(into directory: String) {
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(8))
            try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
            var windows: [NSWindow] = []
            for window in NSApp.windows { windows.append(window); if let sheet = window.attachedSheet { windows.append(sheet) } }
            for (index, window) in windows.enumerated() {
                guard let view = window.contentView, view.bounds.width > 200, view.bounds.height > 200,
                      let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { continue }
                view.cacheDisplay(in: view.bounds, to: rep)
                try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: directory).appendingPathComponent("\(index)-\(Int(view.bounds.width))x\(Int(view.bounds.height)).png"))
            }
        }
    }

    /// How many updates of a window are checked for split views that appeared after the first one.
    private static var passes: [ObjectIdentifier: Int] = [:]

    private static func forgetSavedState(of window: NSWindow) {
        guard window.styleMask.contains(.titled), window.sheetParent == nil, !window.isSheet else { return }
        window.isRestorable = false
        // An empty name stops the window from writing `NSWindow Frame <name>` when it moves or resizes.
        if !window.frameAutosaveName.isEmpty { window.setFrameAutosaveName("") }
        guard passes[ObjectIdentifier(window), default: 0] < 30 else { return }
        passes[ObjectIdentifier(window), default: 0] += 1
        if let root = window.contentView { clearSplitViewAutosave(in: root) }
    }

    private static func clearSplitViewAutosave(in view: NSView) {
        if let split = view as? NSSplitView, split.autosaveName != nil { split.autosaveName = nil }
        for child in view.subviews { clearSplitViewAutosave(in: child) }
    }

    private static func moveBeyondScreens() {
        // The policy stays regular: an accessory app does not open its window scene at launch. Launched with `open -g`, the
        // app is not activated, and nothing here calls `NSApp.activate()`.
        // AppKit keeps a strip of every titled window on a screen (`constrainFrameRect`); here a window may lie beside them.
        if let method = class_getInstanceMethod(NSWindow.self, #selector(NSWindow.constrainFrameRect(_:to:))) {
            let keepFrame: @convention(block) (NSWindow, NSRect, NSScreen?) -> NSRect = { _, frame, _ in frame }
            method_setImplementation(method, imp_implementationWithBlock(keepFrame))
        }
    }

    private static func place(_ window: NSWindow) {
        // Sheets belong to a window that has been moved; status items and popups are not titled windows.
        guard window.styleMask.contains(.titled), window.sheetParent == nil, !window.isSheet else { return }
        if let width = LaunchOptions.windowWidth, window.frame.width > 800, resized.insert(ObjectIdentifier(window)).inserted {
            // No ordering-in animation: the capture of a window left half way through it is scaled and unreadable.
            window.animationBehavior = .none
            // The full content height (the layout rect leaves out the title bar and toolbar, so the window would shrink).
            window.setContentSize(NSSize(width: width, height: window.contentRect(forFrameRect: window.frame).height))
        }
        // Fully off every screen `screencapture -l` cannot read the window, so one point of its top-left corner stays on the
        // bottom-right corner of the right-most screen: a single pixel, behind the owner's windows.
        guard let screen = NSScreen.screens.max(by: { $0.frame.maxX < $1.frame.maxX }) else { return }
        let origin = NSPoint(x: screen.frame.maxX - 1, y: screen.frame.minY + 1 - window.frame.height)
        guard window.frame.origin != origin, moves[ObjectIdentifier(window), default: 0] < 50 else { return }
        moves[ObjectIdentifier(window), default: 0] += 1
        window.setFrameOrigin(origin)
    }
}
