import AppKit

/// Login-item launches start with the menu bar only (`LoginLaunch`); everything else about the app lifecycle stays with
/// SwiftUI. The Dock icon and the window come back as soon as the owner opens a window.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var menuBarOnly = false
    private var decided = false
    private var windowObserver: NSObjectProtocol?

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

    /// `approute://` links and the share-link schemes (LNK1) and `.approute` files (MIG1); the window shows a sheet for them,
    /// nothing is saved here.
    func application(_ application: NSApplication, open urls: [URL]) {
        LinkInbox.shared.receive(urls)
        ConfigurationImportInbox.shared.receive(urls)
    }

    private func decide() {
        guard !decided else { return }
        let propData = LoginLaunch.propData(of: NSAppleEventManager.shared().currentAppleEvent)
        let simulated = ProcessInfo.processInfo.arguments.contains("--simulate-login-launch")
        guard LoginLaunch.startsMenuBarOnly(propData: propData, simulated: simulated) else { return }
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
