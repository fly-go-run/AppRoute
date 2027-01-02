import AppKit
import Combine
import Darwin
import Foundation
import SystemConfiguration

/// Holds the current list of problems (`Problems`) for the menu bar panel and the glyph, and hands the notifying ones to the
/// notification scheduler. It reads what the controller and the flow store already know; nothing here talks to the extension.
@MainActor
final class ProblemCenter: ObservableObject {
    @Published private(set) var problems: [Problem] = []

    /// Opens the main window; set by the menu bar label, the one view that always exists (a notification's button has no view of its own).
    var openMainWindow: (() -> Void)?

    private let controller: ProxyController
    private let flows: FlowStore
    private let nav: NavigationModel
    private let scheduler: ProblemNotificationScheduler?
    private let client: UserNotificationClient?
    private var cancellables: Set<AnyCancellable> = []
    private var systemProxy: SystemProxyNotice?
    private var networkConflict: NetworkConflict?
    private var lastConflictCheck: Date?
    private var conflictCheckInFlight = false
    private var proxyCheckInFlight = false
    nonisolated(unsafe) private var timer: Timer?

    deinit {
        timer?.invalidate()
    }

    init(controller: ProxyController, flows: FlowStore, nav: NavigationModel) {
        self.controller = controller
        self.flows = flows
        self.nav = nav
        // A fixture run never touches the owner's notifications.
        let client = controller.isFixture ? nil : UserNotificationClient()
        self.client = client
        scheduler = client.map {
            ProblemNotificationScheduler(poster: ProblemNotificationDispatcher(client: $0), history: UserDefaultsNotificationHistory())
        }
        client?.onAction = { [weak self] action in self?.perform(action) }
        // No banner over the window the owner is already looking at.
        client?.shouldPresentBanner = { [weak controller] in
            ProblemNotificationDispatcher.showsBanner(appActive: NSApp.isActive, mainWindowVisible: controller?.isMainWindowVisible == true)
        }

        controller.objectWillChange.merge(with: flows.objectWillChange, controller.runChanges)
            .debounce(for: .milliseconds(400), scheduler: RunLoop.main)
            .sink { [weak self] _ in self?.refresh() }
            .store(in: &cancellables)
        // Time moves problems on their own (the 60 s and 20 s windows, the system proxy being changed elsewhere).
        let timer = Timer(timeInterval: 10, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refreshSystemProxy()
                self?.refresh()
            }
        }
        timer.tolerance = 5
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
        refreshSystemProxy()
        refresh()
    }

    /// A change that waits for a yes (AG1) is announced without taking the focus: the sheet is on the window when the owner comes to it.
    func follow(_ changes: AgentChanges) {
        client?.onQuestion = { [weak self] in
            self?.openMainWindow?()
            NSApp.activate()
        }
        var asked: String?
        changes.$asking.removeDuplicates().sink { [weak self] question in
            guard let self, let client else { return }
            if let asked, asked != question?.id { client.withdrawQuestion(asked) }
            asked = question?.id
            guard let question else { return }
            Task { if await !client.ask(question) { NSApp.requestUserAttention(.informationalRequest) } }
        }.store(in: &cancellables)
    }

    func refresh() {
        refreshNetworkConflict()
        let input = inputs(now: Date())
        let list = Problems.compute(input)
        if list != problems { problems = list }
        // A fixture run shows made-up problems and must not write the owner's history.
        if !controller.isFixture { controller.sessionEvents.problemsChanged(list, loaded: inputsLoaded, now: input.now) }
        scheduler?.update(problems: list, network: input.network, lastNetworkChange: input.lastNetworkChange, now: input.now,
                          inputsLoaded: inputsLoaded)
    }

    /// The configuration is read and, while the extension runs, it has answered once: before that the list is incomplete.
    private var inputsLoaded: Bool {
        controller.isConfigurationLoaded && controller.extensionState != .checking
            && (!controller.isRunning || controller.runtimeStatus != nil)
    }

    // MARK: Inputs

    private func inputs(now: Date) -> ProblemInputs {
        var input = ProblemInputs(now: now)
        input.extensionState = controller.extensionState
        input.proxyRunning = controller.isRunning
        input.policies = controller.configuration.policies
        input.network = controller.runtimeStatus?.network
        input.lastNetworkChange = controller.networkChangedAt
        input.lastError = controller.lastError
        input.policyError = controller.policyError
        // The owner's own stop, or a switch that is off, is not a disconnect to report.
        if controller.onDemandWanted, controller.switchIntent != false { input.disconnectError = controller.disconnectError }
        input.missingTargets = controller.missingTargets
        input.ruleSetErrors = controller.ruleSetErrors
        input.rulesFellBack = controller.rulesFellBack
        input.fakeIPPersistFailing = controller.runtimeStatus?.fakeIPPersistFailing == true
        input.outboundMode = controller.outboundMode
        input.subscriptions = controller.subscriptions.map {
            ProblemSubscription(id: $0.id, name: $0.name, state: controller.subscriptionStates[$0.id])
        }
        input.systemProxy = systemProxy
        input.networkConflict = networkConflict
        input.strictFailures = StrictFailures.recent(entries: flows.recent, updates: flows.updates, policies: input.policies, now: now)
        return controller.isFixture ? fixtureInputs(input) : input
    }

    /// Design review (`--fixture sample --problems one|several`): the sample is clean unless asked, one problem is the
    /// captive portal, several add what the sample data holds (a gone target, failed rule sets, a leftover system proxy).
    private func fixtureInputs(_ real: ProblemInputs) -> ProblemInputs {
        var input = ProblemInputs(now: real.now)
        input.proxyRunning = true
        switch LaunchOptions.problems {
        case "vpn":
            input.network = .online
            input.networkConflict = NetworkConflict(defaultInterfaces: ["utun6"], fakeIPInterfaces: ["utun6"])
        case "one":
            input.network = .needsLogin
        case "several":
            input.network = .needsLogin
            input.policies = real.policies
            input.missingTargets = real.missingTargets
            input.ruleSetErrors = real.ruleSetErrors
            input.fakeIPPersistFailing = true
            input.subscriptions = real.subscriptions
            input.systemProxy = SystemProxyNotice(findings: [SystemProxyFinding(kind: .http, host: "127.0.0.1", port: 1082)], nothingListens: true)
        default:
            break
        }
        return input
    }

    // MARK: System proxy

    private func refreshNetworkConflict() {
        guard !controller.isFixture, controller.isRunning else {
            networkConflict = nil
            lastConflictCheck = nil
            return
        }
        let now = Date()
        guard !conflictCheckInFlight, lastConflictCheck.map({ now.timeIntervalSince($0) >= 10 }) ?? true else { return }
        lastConflictCheck = now
        conflictCheckInFlight = true
        Task { [weak self] in
            let detected = await Task.detached(priority: .utility) { NetworkConflict.current() }.value
            guard let self else { return }
            self.conflictCheckInFlight = false
            guard !self.controller.isFixture, self.controller.isRunning else {
                if self.networkConflict != nil {
                    self.networkConflict = nil
                    self.refresh()
                }
                return
            }
            if self.networkConflict != detected {
                self.networkConflict = detected
                self.refresh()
            }
        }
    }

    private func refreshSystemProxy() {
        guard !controller.isFixture, controller.isRunning else {
            if systemProxy != nil {
                systemProxy = nil
                refresh()
            }
            return
        }
        guard !proxyCheckInFlight else { return }
        proxyCheckInFlight = true
        Task { [weak self] in
            let findings: [SystemProxyFinding] = await Task.detached(priority: .utility) {
                let settings = SCDynamicStoreCopyProxies(nil) as? [String: Any] ?? [:]
                return SystemProxy.findings(from: settings)
            }.value
            guard let self else { return }
            self.proxyCheckInFlight = false
            guard !self.controller.isFixture, self.controller.isRunning else {
                if self.systemProxy != nil {
                    self.systemProxy = nil
                    self.refresh()
                }
                return
            }
            guard let local = findings.first(where: \.isLocal), let host = local.host, let port = local.port else {
                let next = findings.isEmpty ? nil : SystemProxyNotice(findings: findings)
                if self.systemProxy != next {
                    self.systemProxy = next
                    self.refresh()
                }
                return
            }
            // Keep the last answer until the new one arrives, so the line does not flicker.
            let known = self.systemProxy?.findings == findings ? self.systemProxy?.nothingListens ?? false : false
            let provisional = SystemProxyNotice(findings: findings, nothingListens: known)
            if self.systemProxy != provisional {
                self.systemProxy = provisional
                self.refresh()
            }
            let listening = await LocalPortProbe.isListening(host: host, port: port)
            guard !self.controller.isFixture, self.controller.isRunning, self.systemProxy?.findings == findings else { return }
            // A host that could not be probed draws no conclusion.
            let nothingListens = listening == false
            if self.systemProxy?.nothingListens != nothingListens {
                self.systemProxy?.nothingListens = nothingListens
                self.refresh()
            }
        }
    }

    // MARK: Actions

    /// Runs a problem's action. `openWindow` is the caller's way to show the main window (a view has the environment's
    /// `openWindow`); without it the label's is used.
    func perform(_ action: ProblemAction, openWindow: (() -> Void)? = nil) {
        func showWindow() {
            NSApp.activate()
            if let open = openWindow ?? openMainWindow {
                open()
            } else {
                NSWorkspace.shared.open(Bundle.main.bundleURL)
            }
        }
        switch action {
        case .openSystemSettings: NSWorkspace.shared.open(SystemSettingsLinks.loginItems)
        case .openLoginPage: NSWorkspace.shared.open(Self.loginPage)
        case .openNetworkSettings: NSWorkspace.shared.open(Self.networkSettings)
        case let .switchNode(appID):
            nav.showApp(id: appID)
            showWindow()
        case .openSubscriptions:
            nav.showSubscriptions()
            showWindow()
        case .openRules:
            nav.page = .rules
            showWindow()
        case .openWindow: showWindow()
        }
    }

    /// Apple's own captive-portal probe address: it redirects to the portal's login page.
    private static let loginPage = URL(string: "http://captive.apple.com")!
    private static let networkSettings = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension")!
}
