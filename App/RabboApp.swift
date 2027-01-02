import SwiftUI

@main
struct RabboApp: App {
    @NSApplicationDelegateAdaptor private var appDelegate: AppDelegate
    /// Not `@StateObject`: that would re-run `body` (the scene, its commands and the toolbar items) on every publish of a
    /// store, i.e. on every flow-log tick (PERF7). The views that show store data observe the stores themselves.
    @State private var stores: AppStores

    private var controller: ProxyController { stores.controller }
    private var flows: FlowStore { stores.flows }
    private var nodes: NodeStore { stores.nodes }
    private var nav: NavigationModel { stores.nav }
    private var menuBar: MenuBarSettings { stores.menuBar }
    private var problems: ProblemCenter { stores.problems }

    init() {
        _stores = State(wrappedValue: AppStores())
    }

    var body: some Scene {
        // A single window: closing it leaves the app in the menu bar, and 打开 Rabbo brings the same window back.
        Window("Rabbo", id: MainWindow.id) {
            ContentView(flows: flows)
                .environmentObject(controller)
                .environmentObject(flows)
                .environmentObject(nodes)
                .environment(nodes.targetState)
                .environment(nav)
                .environmentObject(menuBar)
                .environmentObject(problems)
                .environmentObject(stores.changes)
                .frame(minWidth: 900, minHeight: 560)
                .task { await openMenuBarPanelForReview(controller: controller, nodes: nodes, settings: menuBar, problems: problems) }
                // Held here, not in `ContentView`: a view that observes `NodeStore` is redrawn by every poll (PERF4).
                .onReceive(controller.configurationEdits) {
                    Task { await nodes.configurationEdited(serving: controller.isCoreServing, api: controller.controllerAPI) }
                }
        }
        .defaultSize(width: 1180, height: 720)
        .commands {
            CommandGroup(after: .sidebar) {
                ForEach(Page.allCases) { page in
                    Button(page.title) { nav.page = page }
                        .keyboardShortcut(page.shortcut, modifiers: .command)
                }
                Divider()
                EventsCommand(nav: nav)
            }
            CommandGroup(replacing: .appInfo) {
                Button("关于 Rabbo") { AboutPanel.show() }
            }
            // No help book ships, so the default 帮助 → Rabbo帮助 item would only show an error.
            CommandGroup(replacing: .help) {}
        }
        MenuBarExtra {
            MenuBarPanel()
                .environmentObject(controller)
                .environmentObject(nodes)
                .environmentObject(menuBar)
                .environmentObject(problems)
        } label: {
            MenuBarLabel(controller: controller, problems: problems)
        }
        .menuBarExtraStyle(.window)
        Settings {
            SettingsView()
                .environmentObject(controller)
                .environmentObject(menuBar)
        }
    }
}

/// 事件记录…: shows the sheet, and the main window first when it is closed (the app lives on in the menu bar). A view, because only
/// a view has the environment's `openWindow`.
private struct EventsCommand: View {
    let nav: NavigationModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("事件记录…") {
            nav.showsEvents = true
            openWindow(id: MainWindow.id)
        }
        .keyboardShortcut("e", modifiers: [.command, .shift])
    }
}

/// The app's long-lived objects, built once. A plain class, so that SwiftUI holds it without observing any of them.
@MainActor
private final class AppStores {
    let controller: ProxyController
    let flows: FlowStore
    let nodes: NodeStore
    let nav: NavigationModel
    let menuBar: MenuBarSettings
    let problems: ProblemCenter
    let changes: AgentChanges
    private let agent: AgentAccess

    /// The problem list reads the controller, the flow store and the navigation, so it is built from the same instances.
    init() {
        let controller = ProxyController()
        let flows = FlowStore()
        let nav = NavigationModel()
        self.controller = controller
        self.flows = flows
        self.nav = nav
        problems = ProblemCenter(controller: controller, flows: flows, nav: nav)
        let nodes = NodeStore.forApp()
        self.nodes = nodes
        controller.sessionEvents.onDifferentNetwork = { [weak nodes] in nodes?.networkChanged() }
        menuBar = MenuBarSettings()
        let changes = AgentChangeBridge.changes(controller: controller, nodes: nodes)
        self.changes = changes
        problems.follow(changes)
        AppDelegate.beforeQuitting(changes)
        agent = AgentAccess(controller: controller, flows: flows, nodes: nodes, problems: problems, changes: changes)
        agent.start()
        AgentSetup.prepareAtLaunch()
    }
}

enum MainWindow {
    static let id = "main"
}

enum AboutPanel {
    /// The standard About panel with the licence notices generated from `THIRD_PARTY.md` (`scripts/gen-credits.py`, run
    /// by the build), so the licence notices of the bundled third-party code are reachable from the app.
    @MainActor static func show() {
        var options: [NSApplication.AboutPanelOptionKey: Any] = [:]
        if let url = Bundle.main.url(forResource: "Credits", withExtension: "html"),
           let credits = try? NSAttributedString(url: url, options: [.documentType: NSAttributedString.DocumentType.html,
                                                                     .characterEncoding: String.Encoding.utf8.rawValue],
                                                 documentAttributes: nil) {
            options[.credits] = AboutPanel.adaptingColors(credits)
        }
        NSApp.activate()
        NSApp.orderFrontStandardAboutPanel(options: options)
    }

    /// The HTML import brings fixed colours (black text, grey licence line, its own blue links); map them to the system's
    /// dynamic ones so the panel reads in dark mode too.
    static func adaptingColors(_ credits: NSAttributedString) -> NSAttributedString {
        let adapted = NSMutableAttributedString(attributedString: credits)
        let whole = NSRange(location: 0, length: adapted.length)
        adapted.enumerateAttribute(.foregroundColor, in: whole) { value, range, _ in
            guard let color = (value as? NSColor)?.usingColorSpace(.sRGB) else { return }
            // 0x88 is the licence line's grey in `Credits.html`; everything else is body text.
            let isGrey = abs(color.redComponent - 0x88 / 255) < 0.02 && abs(color.greenComponent - 0x88 / 255) < 0.02
            adapted.addAttribute(.foregroundColor, value: isGrey ? NSColor.secondaryLabelColor : NSColor.labelColor, range: range)
        }
        adapted.enumerateAttribute(.link, in: whole) { value, range, _ in
            if value != nil { adapted.addAttribute(.foregroundColor, value: NSColor.linkColor, range: range) }
        }
        return adapted
    }
}
