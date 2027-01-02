import AppKit

/// Login-item launches, and those by the command line, start with the menu bar only (`LoginLaunch`); everything else about the app
/// lifecycle stays with SwiftUI. The Dock icon and the window come back as soon as the owner opens a window.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var menuBarOnly = false
    private var decided = false
    private var windowObserver: NSObjectProtocol?

    private static weak var changes: AgentChanges?
    /// Longer than the app takes to store and apply an edit; what is not done by then is done at the next launch.
    private static let quitLimit: Duration = .seconds(10)

    /// A change made by command that nobody kept (AG1) is taken back first: the timer that would do it ends with the app.
    static func beforeQuitting(_ changes: AgentChanges) { self.changes = changes }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let changes = Self.changes, changes.hasUnfinished else { return .terminateNow }
        var hasReplied = false
        func reply() {
            guard !hasReplied else { return }
            hasReplied = true
            sender.reply(toApplicationShouldTerminate: true)
        }
        Task { await changes.prepareToQuit(); reply() }
        Task { try? await Task.sleep(for: Self.quitLimit); reply() }
        return .terminateLater
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        // Before any window exists, so the first one already has the chosen appearance.
        AppearanceChoice.atLaunch(isFixture: LaunchOptions.isFixture, flag: LaunchOptions.appearance).apply()
        ReviewBackground.install()
        decide()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // The launch event may only be readable here, depending on the macOS version.
        decide()
        guard menuBarOnly else { return }
        closeMainWindow()
        // SwiftUI may create the window after this point.
        DispatchQueue.main.async { [self] in
            closeMainWindow()
            // Only from here on does a window becoming main mean the owner opened it.
            windowObserver = NotificationCenter.default.addObserver(
                forName: NSWindow.didBecomeMainNotification, object: nil, queue: .main
            ) { _ in
                MainActor.assumeIsolated { Self.becomeRegular() }
            }
        }
    }

    /// `rabbo://` links and the share-link schemes (LNK1) and `.rabbo` files (MIG1); the window shows a sheet for them,
    /// nothing is saved here.
    func application(_ application: NSApplication, open urls: [URL]) {
        LinkInbox.shared.receive(urls)
        ConfigurationImportInbox.shared.receive(urls)
    }

    private func decide() {
        guard !decided else { return }
        let propData = LoginLaunch.propData(of: NSAppleEventManager.shared().currentAppleEvent)
        guard LoginLaunch.startsMenuBarOnly(propData: propData, arguments: ProcessInfo.processInfo.arguments) else { return }
        decided = true
        menuBarOnly = true
        NSApp.setActivationPolicy(.accessory)
    }

    private func closeMainWindow() {
        for window in NSApp.windows where window.identifier?.rawValue.hasPrefix(MainWindow.id) == true {
            window.close()
        }
    }

    private static func becomeRegular() {
        guard NSApp.activationPolicy() != .regular, !LaunchOptions.background else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
    }
}
