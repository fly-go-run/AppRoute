import AppKit
import Combine
import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions
import os.log

/// Installs the system extension and starts/stops the transparent proxy configuration.
@MainActor
final class ProxyController: NSObject, ObservableObject {
    @Published private(set) var extensionState: ExtensionState = .checking
    /// Switch and status state lives in `RunState` (Observation), not in `@Published`: a view that reads it is redrawn when that
    /// value changes, and the four kept pages, which only read `isConnected` / `isCoreServing`, are not redrawn by a press or by
    /// the intermediate statuses of a start (PERF4).
    private let run = RunState()
    /// Fires after every change of `run` for the observers that are not views (`ProblemCenter`).
    let runChanges = PassthroughSubject<Void, Never>()
    /// Fires when `save` has stored an edit, applied to the core or not (NF2); the node lists re-read the core at once.
    let cloud = MacCloudSync()
    let configurationEdits = PassthroughSubject<Void, Never>()
    private(set) var proxyStatus: NEVPNStatus {
        get { run.proxyStatus }
        set {
            guard run.proxyStatus != newValue else { return }
            run.proxyStatus = newValue
            runStateChanged()
        }
    }
    @Published private(set) var lastError: String?
    /// The stored 增强模式 switch, which Settings shows: 导入配置 and its undo change it through `setEnhancedMode` while the window is
    /// open. A fixture run starts off and never reads the owner's default.
    @Published private(set) var enhancedModeOn = false
    /// Share links, rules and controller credentials as stored in the NE preferences. Never logged.
    @Published private(set) var configuration = ProxyConfiguration(providerConfiguration: nil) {
        didSet {
            SubscriptionNodeNames.register(configuration.profile?.subscriptions ?? [], localSources: configuration.profile?.localSources ?? [])
            if oldValue.profile?.tailscale?.only != configuration.profile?.tailscale?.only { runStateChanged() }
        }
    }
    /// What the core last said about each subscription (by id), kept across runs (`SubscriptionStateCache`) so 全部节点 lists the
    /// nodes while the proxy is off. Holds names, protocols, counts and times; never a URL.
    @Published private(set) var subscriptionStates: [String: SubscriptionState] = [:]
    /// Subscriptions an 更新 is running for.
    @Published private(set) var refreshingSubscriptions: Set<String> = []
    /// R1: moves what names a renamed subscription node to the new name (`applyReportedRenames`).
    lazy var renameMover = RenameMover(
        inputs: { [unowned self] in
            var existing = Set(nodeList.nodes.map(\.name))
            for (id, state) in subscriptionStates {
                for node in state.nodeList { existing.insert(SubscriptionNodeNames.internalName(original: node.name, id: id)) }
            }
            return RenameMover.Inputs(canEdit: !isFixture && canEditPolicies, moves: NodeRenames.moves(from: subscriptionStates),
                                      configuration: configuration, existing: existing)
        },
        save: { [unowned self] build in await savePendingRenames(build) },
        log: { [unowned self] result, failed in
            if failed {
                logger.warning("subscription node renames could not be applied to the configuration")
            } else {
                logger.info("subscription update renamed \(result.nodes.count, privacy: .public) node(s): \(result.policies, privacy: .public) app polic(ies), \(result.chains, privacy: .public) chain(s) and \(result.groupMembers, privacy: .public) group member(s) moved to the new names; \(result.nodes.map { "\($0.key) -> \($0.value)" }.sorted().joined(separator: ", "), privacy: .private)")
            }
        })
    private func savePendingRenames(_ build: @escaping RenameMover.Build) async -> String? {
        // Build the edit only after any queued configuration change has committed.
        await policySync.serial { [self] in
            guard canEditPolicies else { return "配置尚未读取" }
            guard let latest = build() else { return nil }
            do { return try await commitNow(latest) }
            catch { return "保存失败" }
        }
    }

    /// A Clash import or a configuration import (MIG1) is being applied: the core may download rule sets first, so the message waits longer (`ConfigurationCommit.importTimeout`).
    /// A count, not a flag: overlapping imports must not clear each other's longer wait.
    @Published var importsInProgress = 0
    var isImporting: Bool { importsInProgress > 0 }
    /// Rabbo was off when the import began and the import turned it on (`stopIfStartedForImport`); any switch the owner
    /// touches meanwhile takes it away.
    var importStart = ImportStartClaim()

    /// Why the last app policy change could not be applied (extension said no, or the save failed). Shown once.
    @Published private(set) var policyError: String?
    /// Profile groups the core reports without members (hidden, and a policy that targets one is blocked), as the running
    /// extension last said. The 规则 page shows them in one quiet line.
    @Published private(set) var groupIssues: [String] = []
    /// Rule sets whose last download or parse failed (set name -> `download` | `parse`), as the running extension last said.
    @Published private(set) var ruleSetErrors: [String: String] = [:]
    /// The stored rules were refused at a start and the last version a core took was put back (RS0); the menu bar panel says so
    /// until the next rules edit is stored.
    @Published private(set) var rulesFellBack = false
    /// The fallback was tried for this stored version: a failed attempt is not repeated on every status.
    private var fallbackTried = false
    /// The same for asking the running core to confirm the stored version.
    private var confirmTried = false
    /// Targets of app policies that the core no longer has, as the running extension last reported them.
    /// Those apps are blocked; the 应用 list says so.
    @Published private(set) var missingTargets: [String] = []

    /// What the extension last said about itself (nil while not connected or not yet answered). Only this can say the core is down.
    private(set) var runtimeStatus: ExtensionRuntimeStatus? {
        get { run.runtimeStatus }
        set {
            if newValue == nil {
                run.setTraffic(nil)
                trafficDaysReadOn = nil
            }
            guard run.runtimeStatus != newValue else { return }
            run.runtimeStatus = newValue
            runStateChanged()
        }
    }
    /// Today's bytes through the core, from the status the app already polls; nil while unknown (core down or starting, an extension
    /// that predates the counter, a status from yesterday). The 今日 card reads this; nothing else observes it.
    var todayTraffic: TrafficToday? { run.traffic?.valid() }
    /// What the 今日 card shows: the core's value, else the last one seen today (kept in the defaults), so a stopped Rabbo still
    /// says how much went through it.
    var todayTrafficShown: TrafficToday? {
        let now = sessionEvents.now
        return TodayMemory.shown(live: run.traffic?.valid(on: now), remembered: rememberedToday, on: now)
    }
    private var rememberedToday: TrafficToday? = LaunchOptions.isFixture ? nil : TodayMemory.load()
    /// 最近 7 天 on the overview, also while Rabbo is off; nil while no day before today is known to have carried traffic.
    var trafficWeek: TrafficWeek? {
        // The last value seen of an earlier day stands until the core's own row for it is read.
        let held = rememberedToday.map { TrafficHistory.merging(trafficDays, into: [$0]) } ?? trafficDays
        return TrafficWeek.make(history: held, today: todayTrafficShown, on: sessionEvents.now)
    }
    @Published private var trafficDays: [TrafficToday] = LaunchOptions.isFixture ? [] : TrafficHistory.load()
    /// The local day the ledger was last read on in this run of the core; nil reads it at the next status.
    private var trafficDaysReadOn: String?
    /// The built-in Tailscale node as last reported: the periodic status (state, tailnet, this device) and, once the Tailscale
    /// tab asked, the peers. Never holds the login link. nil while off, not running, or not yet answered.
    @Published private(set) var tailscale: TailscaleStatus?
    /// A one-time line for the sidebar (the configuration was restored from the backup).
    @Published private(set) var notice: String?
    /// Enhanced mode (hidden `EnhancedMode` default) is on but the system did not keep our DNS proxy enabled
    /// (`DNS 代理未启用`). Not shown anywhere yet (E0 has no UI); nil otherwise.
    @Published private(set) var dnsProxyStatus: String?
    /// The system's last disconnect error of the extension, as domain and code only (never a message); nil once it connects.
    /// The problem line names it only while the extension should be running.
    @Published private(set) var disconnectError: String?
    /// When the network last changed as far as the app knows (the extension's network state changed, or the Mac woke): the
    /// problem line stays quiet for a short while after it.
    @Published private(set) var networkChangedAt: Date?

    /// False until the stored configuration has been read from the NE preferences (always true in fixture mode).
    /// The configuration editor waits for it: a draft copied earlier would be empty and saving it would wipe the nodes.
    @Published private(set) var isConfigurationLoaded = false
    /// Set when the stored configuration could not be read; saving and starting are refused so defaults never overwrite it.
    @Published private(set) var configurationLoadError: String?

    /// True with `--fixture`: every operation below becomes a no-op so design review can never
    /// load, save or start the real NETransparentProxyManager configuration.
    let isFixture: Bool

    private var manager: NETransparentProxyManager?

    func cachedNode(_ name: String) async -> String? {
        guard let manager, isTunnelUp,
              let request = try? JSONEncoder().encode(SubscriptionNodeRequest(subscriptionNode: name)),
              let data = try? await Self.send(request, over: manager) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private let localIndex = LocalNodeIndex()
    func savedLocalNames() -> [String] { localIndex.names(in: configuration) }

    private var statusObserver: NSObjectProtocol?
    /// start() and save() wait for it: writing `configuration` before the stored one was read would overwrite it.
    private var loadTask: Task<Void, Never>?
    /// The request's delegate is not retained by the request.
    private var lookup: ExtensionLookup?
    private var deactivation: ExtensionDeactivation?
    private var recheckTask: Task<Void, Never>?
    private let sampleController = SampleController()
    let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "app")
    /// nil in fixture mode: it must never touch the Keychain or the backup file.
    private let backup: QueuedConfigurationBackup?
    /// nil in fixture mode, like the backup.
    private let stateCache: SubscriptionStateCache?
    private var configurationObserver: NSObjectProtocol?
    private var activeObserver: NSObjectProtocol?
    private var wakeObserver: NSObjectProtocol?
    private var terminateObserver: NSObjectProtocol?
    /// The extension was activated or confirmed activated at this time; a lookup right after it may not show it yet.
    private var lastActivationAt: Date?
    private var isReloadingSystemConfiguration = false
    private var isRestarting = false
    /// The backup's Keychain item could not be read at launch: the backup is left untouched for this session.
    private var backupUnreadable = false
    /// Where the owner last put the 开关, until the phase gets there or the attempt fails. nil: nothing pending.
    private(set) var switchIntent: Bool? {
        get { run.intent }
        set {
            guard run.intent != newValue else { return }
            run.intent = newValue
            runStateChanged()
        }
    }
    private var intentTask: Task<Void, Never>?
    /// Tap time of the pending request, for the duration log.
    private var intentStarted: ContinuousClock.Instant?
    /// The replace request for an older enabled extension is submitted once per launch.
    private var autoReplaceAttempted = false
    /// The windows that are showing (main window, menu bar panel); the status is polled only while one is.
    private var visibleSurfaces: Set<String> = []
    private var statusPoll: Task<Void, Never>?
    private var statusPollIsFast = false
    private static let statusPollInterval: Duration = .seconds(15)
    /// With no window or panel open the status is still read, so the menu bar mark and notifications stay current.
    private static let backgroundStatusPollInterval: Duration = .seconds(60)
    /// On-demand is on while Rabbo is on, so the system restarts a crashed extension; the switch turning off clears it.
    /// Every save writes this value, so a policy edit after a stop cannot switch it back on.
    private(set) var onDemandWanted: Bool {
        get { run.onDemandWanted }
        set {
            guard run.onDemandWanted != newValue else { return }
            run.onDemandWanted = newValue
            runStateChanged()
        }
    }

    private func runStateChanged() {
        run.tailscaleOnly = isTailscaleOnlyStored
        run.refreshDerived()
        runChanges.send()
    }

    /// Only `--fixture sample` carries sample data; any other fixture value is an empty, inert app (as in stage 0).
    private let usesSampleData: Bool

    /// What 概览 lists besides the open problems, and the network it names (OV1a).
    let sessionEvents = SessionEvents()

    init(fixture: String? = LaunchOptions.fixture) {
        isFixture = fixture != nil
        usesSampleData = fixture == "sample"
        backup = fixture == nil
            ? QueuedConfigurationBackup(ConfigurationBackup(fileURL: ConfigurationBackup.defaultFileURL(), secrets: KeychainSecretStore(),
                                                            urlSecrets: KeychainSecretStore.subscriptionURLs))
            : nil
        stateCache = fixture == nil ? SubscriptionStateCache(fileURL: SubscriptionStateCache.defaultFileURL()) : nil
        super.init()
        enhancedModeOn = !isFixture && EnhancedModeSwitch.isOn()
        if let stateCache { subscriptionStates = stateCache.load() }
        if isFixture {
            isConfigurationLoaded = true
            extensionState = .activated
            if !usesSampleData { sessionEvents.seedSample(withEvents: false) }
            if usesSampleData {
                configuration = SampleConfiguration.configuration
                if let mode = LaunchOptions.mode { configuration.outboundMode = mode }
                subscriptionStates = LaunchOptions.singleSource ? [:] : SampleConfiguration.subscriptionStates
                if LaunchOptions.show == "imported" {
                    // Design review: the sample after the Clash import (the file's nodes, groups, rule sets and rules in place).
                    configuration = SampleConfiguration.importedConfiguration.candidate
                    subscriptionStates[SampleConfiguration.importedState.id] = SampleConfiguration.importedState
                }
                sessionEvents.seedSample(withEvents: LaunchOptions.overview != "quiet")
                missingTargets = SampleConfiguration.missingTargets
                groupIssues = SampleConfiguration.groupIssues
                ruleSetErrors = SampleConfiguration.ruleSetErrors
                tailscale = SampleConfiguration.tailscaleStatus(LaunchOptions.tailscale)
                // Connected lets the 节点 view show its sample list; nothing real is started.
                proxyStatus = LaunchOptions.stopped ? .disconnected : .connected
                // The counter the core reports while it runs (OV1b), as the mockup shows it.
                let sampleToday = TrafficToday(day: TrafficToday.dayName(of: Date()), proxy: 1_200_000_000, direct: 3_400_000_000)
                if LaunchOptions.stopped { rememberedToday = sampleToday } else { run.setTraffic(sampleToday) }
                trafficDays = SampleFlows.trafficDays(before: Date())
                if LaunchOptions.coreDown {
                    runtimeStatus = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动", coreStarting: false)
                } else if LaunchOptions.corePreparing {
                    runtimeStatus = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: nil, coreStarting: true)
                }
            }
        } else {
            sessionEvents.start()
            loadTask = Task {
                await loadManager()
                cloud.configure(cloud.enabled, controller: self)
                // A status poll may have confirmed the build while preferences were still loading.
                if policyDelivery == .now { policySync.connected() }
                await refreshStatus()
            }
            refreshExtensionState()
            configurationObserver = NotificationCenter.default.addObserver(
                forName: .NEVPNConfigurationChange, object: nil, queue: .main
            ) { [weak self] _ in
                Task { @MainActor in await self?.systemConfigurationChanged() }
            }
            // The owner may come back from System Settings after approving the extension.
            activeObserver = NotificationCenter.default.addObserver(
                forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.cloud.edited(self)
                    switch self.extensionState {
                    case .awaitingApproval, .failed, .notActivated, .disabled: self.refreshExtensionState()
                    // The owner may have switched it off in System Settings meanwhile.
                    case .activated: self.refreshExtensionState(recheck: true)
                    default: break
                    }
                }
            }
            // A save queued a moment before quitting still reaches the Keychain and the file.
            terminateObserver = NotificationCenter.default.addObserver(
                forName: NSApplication.willTerminateNotification, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.backup?.flush() }
            }
            wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.networkChangedAt = Date()
                    Task { await self.refreshStatus() }
                    if self.extensionState == .activated { self.refreshExtensionState(recheck: true) }
                }
            }
        }
    }

    /// The tunnel is up (or coming up), whatever it runs for.
    var isTunnelUp: Bool { [.connected, .connecting, .reasserting].contains(proxyStatus) }

    /// Rabbo runs: the tunnel is up and it is not the 仅 Tailscale mode (TS5), in which Rabbo is off for everything but the tailnet.
    var isRunning: Bool { isTunnelUp && !isTailscaleOnlyStored }

    /// 仅 Tailscale, as stored: the profile says the node is on and Rabbo is off. The stored profile is the truth the app
    /// acts on: a change is committed only after the core accepted it (`save`), so it and the extension agree.
    var isTailscaleOnlyStored: Bool {
        guard let section = configuration.profile?.tailscale else { return false }
        return section.enabled && section.only
    }

    /// The node and its forwards can be asked: the tunnel is connected and the core runs (also in 仅 Tailscale, when `isCoreServing`
    /// is false because Rabbo itself is off).
    var isTailscaleServing: Bool {
        proxyStatus == .connected && runtimeStatus?.coreRunning != false && runtimeStatus?.coreStarting != true
    }

    /// Connected, as pages need it: changes once per start and stop, not with every intermediate status.
    var isConnected: Bool { run.isConnected }

    /// For a view inside a kept page (`pageIsActive`): the tracked value while the page is on screen, the current value without
    /// subscribing while it is hidden. A hidden page is then redrawn when it is shown, not by every start and stop (PERF4).
    func isConnected(visible: Bool) -> Bool { visible ? run.isConnected : run.isConnectedNow }
    func isCoreServing(visible: Bool) -> Bool { visible ? run.isCoreServing : run.isCoreServingNow }

    /// The core is running and can be asked: delays, groups and the chain menu exist only then.
    var isCoreServing: Bool { run.isCoreServing }

    var runPhase: RunPhase {
        // 仅 Tailscale: the tunnel stays up and the switch reads off.
        if isTailscaleOnlyStored, isTunnelUp { return .stopped }
        switch proxyStatus {
        case .invalid, .disconnected: return .stopped
        case .connecting: return .starting
        case .connected: return .running
        case .reasserting: return .reconnecting
        case .disconnecting: return .stopping
        @unknown default: return .stopped
        }
    }

    /// The 开关 follows the owner's tap at once; the slow work (saving, starting, stopping) runs behind it.
    var isRoutingOn: Bool { RoutingStatus.isOn(phase: runPhase, intent: switchIntent) }

    var statusLines: RoutingStatus.Lines {
        RoutingStatus.lines(phase: runPhase, intent: switchIntent, runtime: runtimeStatus)
    }

    /// 规则 / 全局 / 直连 can be chosen: while off it is stored for the next start; while on only a serving core takes it.
    var canSwitchMode: Bool { canEditPolicies && isExtensionReady && (!isRoutingOn || isCoreServing) }

    /// A running proxy stands in only until the lookup answers; a confirmed version mismatch keeps 激活… reachable.
    var isExtensionReady: Bool { extensionState.isUsable(proxyRunning: isRunning) }

    /// The real client for the core's controller on 127.0.0.1, or the in-process sample in fixture mode.
    var controllerAPI: any ControllerAPI {
        if isFixture { return usesSampleData ? sampleController : OfflineController() }
        return realController
    }

    /// Reused while the port and secret stay the same: every `ControllerClient` owns a `URLSession`.
    func moduleWeb(_ id: Int, _ payload: Data) async throws -> Data {
        try await realController.moduleWeb(id, payload)
    }

    func modulePanels(_ run: Int?) async throws -> [ModulePanel] {
        try await realController.modulePanels(run: run)
    }

    private var realController: ControllerClient {
        controllerClients.client(port: configuration.controllerPort, secret: configuration.controllerSecret)
    }
    private let controllerClients = ControllerClientCache()
    /// Caches parsed `NodeList` across view reads when `shareLinks` and taken profile names are unchanged.
    private var nodeListCache: (shareLinks: String, taken: Set<String>, list: NodeList)?

    func cachedNodeList(for shareLinks: String, profile: RoutingProfile?) -> NodeList {
        let taken = NodeNaming.taken(profile: profile)
        if let cached = nodeListCache, cached.shareLinks == shareLinks, cached.taken == taken {
            return cached.list
        }
        let list = NodeList(text: shareLinks, taken: taken)
        nodeListCache = (shareLinks, taken, list)
        return list
    }

    // MARK: Configuration

    /// The single commit path for rules, profile and nodes (RS0). While the core serves, the candidate is applied to it first and
    /// stored only after it accepted (an apply is atomic: a refusal leaves the core as it was and nothing is stored). Otherwise the
    /// app's own check (`ConfigurationCommit`) is all there is, and the stored version is marked unproven. Whatever the core has not
    /// taken yet is applied to the running extension in place afterwards, in order with the policy edits. Returns why the
    /// candidate was refused (nothing changed) or the extension did not apply it (the saved configuration stays), or nil. With the
    /// core down it asks for a restart instead.
    ///
    /// Every commit runs on the policy queue (`PolicySync.serial`): one at a time, each building on what the one before stored, so a
    /// slow import cannot overwrite a mode or a policy chosen while it ran, and no step skips work because an earlier one delivered.
    @discardableResult
    func save(_ new: ProxyConfiguration) async throws -> String? {
        await loadTask?.value
        guard !isFixture else {
            var updated = new
            updated.controllerPort = configuration.controllerPort
            updated.controllerSecret = configuration.controllerSecret
            updated.lastGood = configuration.lastGood
            configuration = updated
            return nil
        }
        let outcome: Result<String?, Error> = await policySync.serial { [self] in
            do { return .success(try await commitNow(new)) } catch { return .failure(error) }
        }
        return try outcome.get()
    }

    /// The module editor never sends its own copy of unrelated app settings.
    func saveModules(_ modules: [RouteModule], replacing original: [RouteModule]) async -> String? {
        guard canEditPolicies else { return "配置尚未读取" }
        return await policySync.serial { [self] in
            guard configuration.modules == original else { return "模块列表已变化，请重新打开" }
            var draft = configuration
            draft.modules = modules
            if let problem = draft.moduleProjection.problem { return problem }
            if isFixture { configuration = draft; return nil }
            do { return try await commitNow(draft) }
            catch { return "无法保存模块，请检查系统代理配置" }
        }
    }

    /// `save`'s work, on the queue.
    private func commitNow(_ new: ProxyConfiguration) async throws -> String? {
        // Port and secret always come from the loaded configuration, never from the editor's copy.
        var updated = new
        updated.controllerPort = configuration.controllerPort
        updated.controllerSecret = configuration.controllerSecret
        updated.lastGood = configuration.lastGood
        let previous = configuration
        let result = try await ConfigurationCommit.run(updated, replacing: previous, apply: { [self] in await applyToCore($0) },
                                                       persist: { [self] committed in
            configuration = committed
            do {
                _ = try await configuredManager()
            } catch {
                configuration = previous
                throw error
            }
        }, undo: { [self] old in _ = await applyToCore(old) })
        let delivered: Bool
        switch result {
        case let .refused(reason): return reason
        case let .committed(committed, applied):
            updated = committed
            delivered = applied
        }
        // After the delivery below, whichever way this returns.
        defer { configurationEdits.send(); cloud.edited(self) }
        if updated.rules != previous.rules { rulesFellBack = false }
        fallbackTried = false
        confirmTried = false
        let policiesChanged = updated.policies != previous.policies
        if policiesChanged {
            // The policies went into the NE preferences with the rest: the queue must deliver and later save these, not the old ones.
            policySync.resetPersisted(updated.policies, paused: policySync.persistedPaused, rules: updated.runtimeCopy.rules)
            let used = Set(updated.policies.compactMap { policy -> String? in
                if case let .proxy(target) = policy.action { return target }
                return nil
            })
            missingTargets = missingTargets.filter(used.contains)
        } else {
            policySync.resetPersistedRules(updated.runtimeCopy.rules)
        }
        // A mode change goes out like a rules change: the extension composes the core's rules text from both.
        let rulesChanged = updated.modules != previous.modules || updated.rules != previous.rules || updated.outboundMode != previous.outboundMode
        let nodesChanged = updated.shareLinks != previous.shareLinks
        // A new subscription address goes with a full apply (the core fetches from it at once); the profile itself may not change.
        let profileChanged = updated.modules != previous.modules || updated.profile != previous.profile || updated.secretURLs != previous.secretURLs
            || updated.localSources != previous.localSources
        pruneSubscriptionStates()
        guard rulesChanged || nodesChanged || profileChanged || policiesChanged else { return nil }
        policyError = nil
        // The core took it before it was stored (`applyToCore`): nothing is left to send.
        if delivered { return nil }
        await policySync.deliverConfigurationEdit(rulesChanged: rulesChanged, nodesChanged: nodesChanged, profileChanged: profileChanged,
                                                  policiesChanged: policiesChanged)
        defer { policyError = nil }
        return policyError
    }

    /// Landing node -> entry name (C1) from the stored profile: names the entry in the 连接 inspector for an event that did
    /// not report it.
    var chainEntries: [String: String] { ChainRules.entries(of: configuration.profile?.chains ?? []) }

    /// 链式代理: sets (or with nil removes) the entry of one landing node in the profile and saves it through `save`,
    /// so the running core gets it in place like any profile edit. Returns why the extension did not apply it, or nil.
    @discardableResult
    func setChain(node: String, via: String?) async throws -> String? {
        guard canEditPolicies, var profile = configuration.profile else { return "配置尚未读取" }
        profile.chains = ChainRules.setting(via, for: node, in: profile.chains)
        var updated = configuration
        updated.profile = profile
        return try await save(updated)
    }

    /// Hands a candidate to the serving core as one `applyConfiguration` built from the candidate itself (the extension applies from
    /// the message, never from the stored copy, which is written only after the core accepted). Only a serving core is asked;
    /// while Rabbo is off, starting, or when the extension does not answer, the result is `.notApplied`. A refusal is the core's
    /// own, with the rule line or the failed source; the core keeps what it had.
    private func applyToCore(_ source: ProxyConfiguration) async -> ConfigurationCommit.CoreVerdict {
        let candidate = source.runtimeCopy
        guard policyDelivery == .now, runtimeStatus?.coreRunning == true, runtimeStatus?.coreStarting != true, let manager,
              let data = try? ProviderExchange.configurationRequest(
                shareLinks: candidate.shareLinks, rules: candidate.rules, profile: candidate.profile, policies: candidate.policies,
                secretURLs: candidate.transportSecrets, mode: candidate.outboundMode) else { return .notApplied }
        // A new subscription or an import is downloaded before anything is applied.
        // A rule set that is new or points somewhere else is downloaded before the apply too (up to the core's 25 s).
        let pending = (candidate.profile?.subscriptions ?? []).contains { subscriptionStates[$0.id]?.updatedAt == nil }
            || UserRuleSets.needsDownload(candidate, replacing: configuration.runtimeCopy)
        guard let reply = try? await Self.send(data, over: manager, timeout: ConfigurationCommit.applyTimeout(isImporting: isImporting, fetchPending: pending)),
              (try? JSONDecoder().decode(ProviderReply.self, from: reply)) != nil else { return .notApplied }
        let outcome = ProviderExchange.interpret(reply)
        if let status = outcome.status { apply(status: status) }
        guard let error = outcome.error else {
            // A core that is still starting only queued it.
            guard outcome.status?.coreRunning == true, outcome.status?.coreStarting != true else { return .notApplied }
            missingTargets = outcome.missingTargets
            return .applied
        }
        if outcome.cannotApply { return .notApplied }
        let names = Dictionary(((candidate.profile?.subscriptions ?? []).map { ($0.id, $0.name) })
                               + ((candidate.profile?.localSources ?? []).map { ($0.id, $0.name) }), uniquingKeysWith: { first, _ in first })
        return .refused(source.moduleAdjustedError(SubscriptionFailure.localized(error, names: names)))
    }

    /// A start refused the stored rules (the status carries a rule error) and the last version a core took is on file: put it back
    /// (stored and handed to the core) and say so. Once per stored version; a start refused for any other reason is none of this.
    private func fallBackToLastGood(coreError: String?) async {
        guard !fallbackTried, !isFixture else { return }
        await policySync.serial { [self] in await fallBackNow(coreError: coreError) }
    }

    private func fallBackNow(coreError: String?) async {
        guard !fallbackTried, let restored = ConfigurationCommit.fallback(from: configuration, coreError: coreError) else { return }
        fallbackTried = true
        let previous = configuration
        configuration = restored
        do {
            _ = try await configuredManager()
        } catch {
            configuration = previous
            logger.error("rules fell back to the last good version, but the configuration could not be saved")
            return
        }
        policySync.resetPersistedRules(restored.runtimeCopy.rules)
        rulesFellBack = true
        logger.warning("stored rules were refused at the start; the last version the core took is back in force")
        await retryCore()
    }

    /// The stored version has not been through a core, and a core runs: ask it. The stored version is applied again as it is, and only
    /// the core's own acceptance (`.applied`) proves it and lets the older one go; a refusal, no answer, or a mode that hides the
    /// user rules from the core (`ConfigurationCommit.run`) leaves the fallback where it is. Once per stored version.
    private func confirmStoredVersion(_ status: ExtensionRuntimeStatus) {
        guard configuration.lastGood != nil, configuration.outboundMode == .rule, status.coreRunning, status.coreStarting != true,
              policySync.isSettled, !confirmTried, !isImporting, !isFixture else { return }
        confirmTried = true
        Task { [self] in
            await policySync.serial { [self] in
                // On the queue, so what is confirmed is the stored version of this moment.
                let stored = configuration
                guard stored.lastGood != nil, case .applied = await applyToCore(stored) else { return }
                configuration.lastGood = nil
                do { _ = try await configuredManager() } catch { logger.error("last good rules could not be cleared") }
            }
        }
    }

    /// Saves rules edited on the 规则 page (and, for 恢复默认规则, the profile that goes with them) through the same
    /// path as the settings window: checked first, stored only if accepted, then applied to the running core in order with the
    /// policy edits. Returns why the rules were refused or what the core objected to after they were stored, or nil.
    func saveRules(_ rules: String, profile: RoutingProfile? = nil) async -> String? {
        guard canEditPolicies else { return nil }
        var draft = configuration
        draft.rules = rules
        if let profile { draft.profile = profile }
        do {
            return try await save(draft)
        } catch {
            return "无法保存：\(error.localizedDescription)"
        }
    }

    /// Writes `source` into the custom lines of the stored rules through the same validated commit (`commitNow`), on the commit queue:
    /// the stored text is read there, after every edit queued before this one, so a second edit (an undo after an apply) is measured
    /// against what the first stored. A refusal changes nothing.
    func commitCustomRules(source: String) async -> CustomRulesCommit.Result {
        guard canEditPolicies else { return .refused("配置尚未读取") }
        await loadTask?.value
        return await policySync.serial { [self] in
            await CustomRulesCommit.run(source: source, stored: { configuration.rules }, commit: { text in
                if isFixture {
                    configuration.rules = text
                    return .stored(warning: nil)
                }
                var draft = configuration
                draft.rules = text
                do {
                    let message = try await commitNow(draft)
                    // A message with the rules stored is the extension not taking them; without, the commit refused them.
                    guard let message else { return .stored(warning: nil) }
                    return configuration.rules == text ? .stored(warning: message) : .refused(message)
                } catch {
                    return .refused("无法保存：\(error.localizedDescription)")
                }
            })
        }
    }

    /// MIG1: replaces the whole configuration with an imported one through the same validated commit as every other change
    /// (`commitNow`: the app's check, the core's apply, then the stored copy and the backup), so the core takes all of it or none and a
    /// refusal changes nothing. `previous` is what was replaced, for 撤销导入. A message with the configuration stored is the extension
    /// not applying it yet (`warning`); a message without is a refusal.
    func replaceConfiguration(with candidate: ProxyConfiguration, expecting original: ProxyConfiguration? = nil) async -> ConfigurationReplaceResult {
        guard canEditPolicies else { return .refused("配置尚未读取") }
        await loadTask?.value
        // A policy the core cannot express would be left out of the rules: for a strict or 拦截 app that is a way out to DIRECT.
        guard PolicyEdit.isSavable(candidate.policies, replacing: configuration.policies) else {
            return .refused("应用策略中的名称不能包含逗号或换行")
        }
        guard !isFixture else {
            let previous = configuration
            var updated = candidate
            updated.controllerPort = previous.controllerPort
            updated.controllerSecret = previous.controllerSecret
            updated.lastGood = previous.lastGood
            configuration = updated
            return .replaced(previous: previous, warning: nil)
        }
        // The core downloads the file's rule sets and subscriptions before it accepts anything: with the usual 8 s a slow download would
        // read as "no answer" (`.notApplied`) and the candidate would be stored without the core's verdict.
        importsInProgress += 1
        defer { importsInProgress -= 1 }
        return await policySync.serial { [self] in
            if let original, configuration != original { return .refused("同步期间本机配置已更改，请重试") }
            let previous = configuration
            do {
                guard let message = try await commitNow(candidate) else { return .replaced(previous: previous, warning: nil) }
                return ConfigurationReplaceResult.holds(configuration, candidate) ? .replaced(previous: previous, warning: message) : .refused(message)
            } catch {
                return .refused("无法保存：\(error.localizedDescription)")
            }
        }
    }

    /// A rule-set edit (RS1) on the commit queue: `edit` runs on the configuration stored when this turn comes, so it builds on every
    /// edit queued before it, and the result goes through the same validated commit. When the core refuses it nothing is stored;
    /// when it was stored but the extension did not take it, `rollback` (if any) takes the change out again. Returns the reason, or nil.
    func commitEdit(_ edit: @escaping (ProxyConfiguration) -> Result<ProxyConfiguration, UserRuleSets.Problem>,
                    rollback: ((ProxyConfiguration) -> ProxyConfiguration)? = nil) async -> String? {
        guard canEditPolicies else { return "配置尚未读取" }
        await loadTask?.value
        return await policySync.serial { [self] in
            switch edit(configuration) {
            case let .failure(problem):
                return problem.text
            case let .success(candidate):
                if isFixture {
                    configuration = candidate
                    return nil
                }
                let before = configuration
                do {
                    guard let message = try await commitNow(candidate) else { return nil }
                    if let rollback, configuration.rules != before.rules || configuration.profile != before.profile {
                        _ = try? await commitNow(rollback(configuration))
                    }
                    return Self.withoutNotAppliedPrefix(message)
                } catch {
                    return "无法保存：\(error.localizedDescription)"
                }
            }
        }
    }

    /// The outbound mode as stored (规则 until the owner picks another).
    var outboundMode: OutboundMode { configuration.outboundMode }

    /// Saves the outbound mode and, while Rabbo runs, applies it to the core for new connections (existing ones keep their
    /// route); while it is off the choice is only saved and used at the next start. When the extension does not apply it, the
    /// previous mode is put back (stored and shown) and the reason is returned, so the mode on screen is always the one in
    /// force. nil: done, or nothing to change.
    @discardableResult
    func setOutboundMode(_ mode: OutboundMode) async -> String? {
        guard canEditPolicies, mode != configuration.outboundMode else { return nil }
        guard !isFixture else {
            configuration.outboundMode = mode
            return nil
        }
        // On the commit queue, from the stored state of that moment: a commit still running (an import) is finished first and the
        // mode is chosen on top of it, so the last choice is the one stored and in force.
        return await policySync.serial { [self] in
            guard mode != configuration.outboundMode else { return nil }
            let previous = configuration.outboundMode
            var updated = configuration
            updated.outboundMode = mode
            do {
                guard let error = try await commitNow(updated) else { return nil }
                var reverted = configuration
                reverted.outboundMode = previous
                _ = try? await commitNow(reverted)
                // The prefix says the choice was kept, which is not true of a mode that was put back.
                return error.replacingOccurrences(of: "已保存，但没有生效：", with: "")
            } catch {
                return "无法保存：\(error.localizedDescription)"
            }
        }
    }

    // MARK: Choices made while Rabbo is off (UX10)

    /// A member picked in a select group of 节点与策略组 while the core is not serving: kept in the stored configuration, which the
    /// next start hands to the core, so the group already points at it for the first flow. Nothing is applied now and no reload is
    /// sent; `settlePendingSelections` drops it once the core serves.
    func setPendingSelection(group: String, member: String) {
        guard canEditPolicies else { return }
        configuration.pendingSelections[group] = member
        persistPendingSelections()
        // The core came up between the list showing remembered groups and this click: apply it now, not at the next status report.
        if !isFixture, let status = runtimeStatus, status.coreRunning, status.coreStarting != true { Task { await settlePendingSelections() } }
    }

    private func persistPendingSelections() {
        guard !isFixture else { return }
        Task { [weak self] in
            await self?.loadTask?.value
            do { _ = try await self?.configuredManager() } catch { self?.logger.error("pending selections not saved") }
        }
    }

    private var isSettlingPendingSelections = false

    /// The core serves: a pending choice is in force already when it was part of the start. One that missed it (made while the
    /// extension was starting, or the first start failed and a retry does not carry them) is applied now through the controller.
    /// Then they are removed from the stored configuration; a save changes no rule, node or policy, so nothing is sent to the core.
    private func settlePendingSelections() async {
        guard !isSettlingPendingSelections, !configuration.pendingSelections.isEmpty else { return }
        isSettlingPendingSelections = true
        defer { isSettlingPendingSelections = false }
        let pending = configuration.pendingSelections
        guard let live = try? await controllerAPI.proxies() else { return } // the next status report tries again
        var handled: [String: String] = [:]
        for (group, member) in pending.sorted(by: { $0.key < $1.key }) {
            let entry = live.proxies[group]
            guard let entry, PolicyGroupKind(type: entry.type)?.isManual == true, entry.all?.contains(member) == true, entry.now != member else {
                handled[group] = member // applied by the start, or no longer possible
                continue
            }
            if (try? await controllerAPI.select(group: group, node: member)) != nil { handled[group] = member }
        }
        // A choice made meanwhile stays.
        configuration.pendingSelections = configuration.pendingSelections.filter { handled[$0.key] != $0.value }
        persistPendingSelections()
    }

    /// The 应用 page can change policies once the stored configuration is read and readable; before that an edit
    /// would be overwritten by the load, and a failed load must never be overwritten by defaults.
    var canEditPolicies: Bool { isConfigurationLoaded && configurationLoadError == nil }

    func dismissPolicyError() { policyError = nil }

    /// Replaces the app policies. The list updates at once; saving to the NE preferences and, while the proxy runs,
    /// telling the extension happen in the background (`PolicySync`). Fixture mode only changes the in-memory list.
    func setPolicies(_ policies: [AppPolicy]) {
        guard canEditPolicies, policies != configuration.policies else { return }
        guard PolicyEdit.isSavable(policies, replacing: configuration.policies) else {
            policyError = "无法保存：名称不能包含逗号或换行"
            return
        }
        configuration.policies = policies
        let used = Set(policies.compactMap { policy -> String? in
            if case let .proxy(target) = policy.action { return target }
            return nil
        })
        missingTargets = missingTargets.filter(used.contains)
        guard !isFixture else { return }
        policyError = nil
        policySync.submit(policies)
    }

    /// Adds one line at the top of the user rules (the 连接 inspector's 添加规则). Saved and applied through the same
    /// queue as policy edits, so it is ordered with them and rolled back if the save fails. Fixture mode only changes
    /// the in-memory text.
    func addUserRule(_ line: String) {
        guard canEditPolicies else { return }
        let rules = UserRules.inserting(line, into: configuration.rules)
        guard rules != configuration.rules else { return }
        guard !isFixture else { configuration.rules = rules; return }
        policyError = nil
        Task { [self] in
            if let reason = await saveRules(rules) { policyError = SubscriptionFailure.localized(reason, names: subscriptionNames) }
        }
    }

    /// The 开关 was tapped. It moves at once both ways, without asking (owner, 2026-10-08: off means Rabbo is off, like
    /// Shadowrocket). A worker then applies the latest request step by step (last tap wins), so a tap during a start or stop
    /// is applied when that step ends.
    func setSwitch(_ on: Bool) {
        SwitchSignpost.measure("setSwitch") { setSwitchNow(on) }
    }

    private func setSwitchNow(_ on: Bool) {
        importStart.userTouched()
        if on == switchIntent { return }
        if switchIntent == nil, on == RoutingStatus.isOn(phase: runPhase), on || !onDemandWanted { return }
        applySwitchIntent(on)
    }

    private func applySwitchIntent(_ on: Bool) {
        switchIntent = on
        intentStarted = .now
        if intentTask == nil {
            intentTask = Task {
                await driveSwitchIntent()
                intentTask = nil
            }
        }
    }

    /// Set by the load path for a configuration an older build saved paused: the extension may still be paused, so the
    /// stop must run (and save the cleared flag) even when it looks stopped.
    private var legacyReleasePending = false

    private func driveSwitchIntent() async {
        while let target = switchIntent {
            if target {
                if runPhase == .stopping { _ = await waitFor(target: true, timeout: .seconds(15)) { $0 == .stopped } }
                guard switchIntent == target else { continue }
                if !RoutingStatus.isOn(phase: runPhase) {
                    let started = await start()
                    // An off tap during a slow start is applied now, not after the wait below.
                    guard switchIntent == target else { continue }
                    guard started else { await abandonStart(reason: nil); finishIntent(target, reached: false); continue }
                }
                let reached = await waitFor(target: true, timeout: .seconds(60), failsWhenStopped: true) { $0 == .running }
                guard switchIntent == target else { continue }
                if !reached { await abandonStart(reason: "未能启动") }
                finishIntent(target, reached: reached)
            } else {
                let stopped = (isRunning || onDemandWanted || legacyReleasePending) ? await stop() : true
                guard switchIntent == target else { continue }
                if stopped {
                    legacyReleasePending = false
                } else if legacyReleasePending {
                    // Still paused by the old flag: the switch stays off and `lastError` says why; turning it on and
                    // off again runs this stop once more.
                    intentStarted = nil
                    return
                }
                let reached = stopped ? await waitFor(target: false, timeout: .seconds(15)) { $0 == .stopped } : false
                guard switchIntent == target else { continue }
                finishIntent(target, reached: reached)
            }
        }
    }

    /// A start that failed or timed out must not leave on-demand on behind a switch that reads off, or the system would
    /// start the extension later: clean up the way a stop does, without asking. The start's own error stays visible.
    private func abandonStart(reason: String?) async {
        let startError = lastError ?? reason
        if isRunning || onDemandWanted { await stop() }
        if let startError { lastError = startError }
    }

    /// Clears the request when it was the latest one; a newer tap keeps the loop going. Logs how long the owner waited
    /// (metadata only) so the real start and stop durations can be read off a signed build.
    private func finishIntent(_ target: Bool, reached: Bool) {
        guard switchIntent == target else { return }
        if let started = intentStarted {
            let seconds = (ContinuousClock.now - started).formatted(.units(allowed: [.seconds, .milliseconds], width: .narrow))
            logger.info("switch \(target ? "on" : "off", privacy: .public) \(reached ? "reached" : "not reached", privacy: .public) after \(seconds, privacy: .public)")
        }
        switchIntent = nil
        intentStarted = nil
    }

    /// Polls the phase until `done`, a different intent than `target`, the timeout, or (for a start) the tunnel falling
    /// back to stopped after it had left it. Returns whether `done` held.
    private func waitFor(target: Bool, timeout: Duration, failsWhenStopped: Bool = false, _ done: (RunPhase) -> Bool) async -> Bool {
        let deadline = ContinuousClock.now + timeout
        var leftStopped = false
        while ContinuousClock.now < deadline {
            if done(runPhase) { return true }
            if switchIntent != target { return false }
            if runPhase != .stopped { leftStopped = true }
            if failsWhenStopped, runPhase == .stopped, leftStopped { return false }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
    }

    /// Turns on-demand off (saved first, or the system would start the extension again) and stops the tunnel.
    @discardableResult
    func stop() async -> Bool {
        await SwitchSignpost.measure("stop") { await performStop() }
    }

    private func performStop() async -> Bool {
        importStart.userTouched()
        guard !isFixture else { proxyStatus = .disconnected; return true }
        // 仅 Tailscale (TS5): off for everything but the tailnet. A refusal falls through to the plain stop below.
        if keepsTailscaleWhenOff, await enterTailscaleOnly() { return true }
        return await stopTunnelCompletely()
    }

    /// Stops the transparent proxy tunnel, disables on-demand, and turns off enhanced-mode DNS proxy,
    /// bypassing 仅 Tailscale so the system extension can be cleanly deactivated.
    private func stopTunnelCompletely() async -> Bool {
        onDemandWanted = false
        setStoredTailscaleOnly(false)
        // Let queued edits finish so the save below does not race them, then write exactly what they stored.
        await policySync.waitUntilIdle()
        var config = configuration
        config.policies = policySync.persisted
        config.routingPaused = policySync.persistedPaused
        do {
            _ = try await configuredManager(config)
        } catch {
            // Stopping while on-demand is still saved on would just make the system start it again.
            onDemandWanted = manager?.isOnDemandEnabled ?? false
            lastError = "无法停止：\(error.localizedDescription)"
            return false
        }
        SwitchSignpost.measure("stop tunnel") { manager?.connection.stopVPNTunnel() }
        // Nothing serves fake IPs any more: the system resolves by itself again (a no-op unless enhanced mode was on).
        await syncDNSProxy(forceOff: true)
        return true
    }

    private var policyDelivery: PolicySync.Delivery {
        switch proxyStatus {
        case .connected:
            return isConfigurationLoaded && extensionState.canSendMessages(
                embeddedBuild: Self.embeddedVersion()?.build, runningBuild: runtimeStatus?.extensionBuild) ? .now : .later
        case .connecting, .reasserting: return .later
        default: return .never
        }
    }

    private lazy var policySync = PolicySync(persisted: configuration.policies, hooks: .init(
        save: { [unowned self] policies, paused in
            // Policies and pause state come from the queue's snapshots; everything else is as stored right now.
            var config = configuration
            config.policies = policies
            config.routingPaused = paused
            _ = try await configuredManager(config)
            return config.runtimeCopy.rules
        },
        delivery: { [unowned self] in policyDelivery },
        currentRules: { [unowned self] in configuration.runtimeCopy.rules },
        send: { [unowned self] policies, rules in
            guard let manager else { throw PolicyMessageError.noSession }
            return try await Self.send(try ProviderExchange.request(policies: policies, rules: rules, mode: configuration.outboundMode), over: manager)
        },
        rollback: { [unowned self] persisted in configuration.policies = persisted },
        applied: { [unowned self] in missingTargets = $0 },
        report: { [unowned self] in policyError = SubscriptionFailure.localized($0, names: subscriptionNames) },
        sendNodes: { [unowned self] links in
            guard let manager else { throw PolicyMessageError.noSession }
            return try await Self.send(try ProviderExchange.nodesRequest(shareLinks: links), over: manager)
        },
        currentShareLinks: { [unowned self] in configuration.shareLinks },
        sendConfiguration: { [unowned self] policies, links, rules, profile in
            guard let manager else { throw PolicyMessageError.noSession }
            return try await Self.send(try ProviderExchange.configurationRequest(shareLinks: links, rules: rules, profile: profile,
                                                                                 policies: policies, secretURLs: configuration.runtimeCopy.transportSecrets,
                                                                                 mode: configuration.outboundMode),
                                       over: manager,
                                       timeout: ConfigurationCommit.applyTimeout(isImporting: isImporting, fetchPending: subscriptionFetchPending))
        },
        currentProfile: { [unowned self] in configuration.runtimeCopy.profile },
        statusReported: { [unowned self] in apply(status: $0) },
        requestRestart: { [unowned self] policies in Task { await restartAfterConfirmation(policies) } }))

    private static let fetchTimeout = ConfigurationCommit.fetchTimeout

    private var subscriptionFetchPending: Bool {
        (configuration.profile?.subscriptions ?? []).contains { subscriptionStates[$0.id]?.updatedAt == nil }
    }

    /// Sends one provider message and waits for the extension's reply (nil data = it did not answer).
    static func send(_ data: Data, over manager: NETransparentProxyManager, timeout: Duration = .seconds(8)) async throws -> Data? {
        guard let session = manager.connection as? NETunnelProviderSession else { throw PolicyMessageError.noSession }
        let reply = ReplyOnce()
        return try await withCheckedThrowingContinuation { continuation in
            reply.arm(continuation)
            do {
                try session.sendProviderMessage(data) { reply.finish(.success($0)) }
            } catch {
                reply.finish(.failure(error))
            }
            // An extension that never answers must not stall later policy changes.
            Task { try? await Task.sleep(for: timeout); reply.finish(.failure(PolicyMessageError.timeout)) }
        }
    }

    /// Configuration recovery runs inside the current extension; enforcement never lapses.
    private func restartAfterConfirmation(_ policies: [AppPolicy]) async {
        await retryCore()
    }

    /// 重试 is offered only while the core is down and not already starting.
    var canRetryCore: Bool { RoutingStatus.canRetryCore(phase: runPhase, runtime: runtimeStatus) }

    func retryCore() async {
        guard !isRestarting else { return }
        isRestarting = true
        defer { isRestarting = false }
        guard !isFixture, let manager, proxyStatus == .connected else { return }
        do {
            let result = ProviderExchange.interpret(try await Self.send(
                try ProviderExchange.retryRequest(configuration: configuration), over: manager))
            if let status = result.status { apply(status: status) }
            policyError = result.error
        } catch {
            policyError = "无法重试内核：\(error.localizedDescription)"
        }
    }

    /// Stop, wait for disconnected, start.
    func restart() async {
        importStart.userTouched()
        isRestarting = true
        defer { isRestarting = false }
        guard !isFixture else { return }
        // With on-demand on, the system would start the extension again by itself before start() runs.
        onDemandWanted = false
        if (try? await configuredManager()) == nil { onDemandWanted = true }
        manager?.connection.stopVPNTunnel()
        for _ in 0..<100 where proxyStatus != .disconnected && proxyStatus != .invalid {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard proxyStatus == .disconnected || proxyStatus == .invalid else {
            lastError = "无法重启：没有及时停止"
            onDemandWanted = true
            _ = try? await configuredManager()
            return
        }
        // On-demand was switched off above. If the start fails it must go back on, or the system never restarts the extension
        // and strict / 拦截 apps would stay direct indefinitely (same as the stop-timeout branch).
        if !(await startTunnel(resumeRouting: false)) {
            onDemandWanted = true
            _ = try? await configuredManager()
        }
    }

    // MARK: System extension

    /// Asks the system whether the extension of this app version is enabled, so 激活… is only offered when it is needed.
    /// `recheck`: the extension was activated; look again in case it has been switched off or removed since.
    func refreshExtensionState(recheck: Bool = false) {
        guard !isFixture else { return }
        let lookup = ExtensionLookup { [weak self] found in
            Task { @MainActor in
                guard let self else { return }
                if let found {
                    if recheck { self.applyRecheck(found) } else { self.applyProperties(found) }
                } else if !recheck, self.extensionState == .checking {
                    // Could not look it up (e.g. an unsigned build): offer activation, whose failure carries the real reason.
                    self.extensionState = .notActivated
                }
            }
        }
        self.lookup = lookup
        let request = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: SharedPaths.extensionBundleIdentifier, queue: .main)
        request.delegate = lookup
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func activateExtension() { submitActivation(replacing: false) }

    /// `replacing`: an older version is enabled, so this runs without the owner asking and the pages stay usable.
    private func submitActivation(replacing: Bool) {
        guard !isFixture else { return }
        lastError = nil
        extensionState = replacing ? .replacing : .requesting
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: SharedPaths.extensionBundleIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// The request that was waiting for approval is gone when the app was relaunched in between, so while the system
    /// waits for the user, ask again every couple of seconds instead of relying on a callback.
    private func recheckWhileAwaitingApproval() {
        recheckTask?.cancel()
        recheckTask = Task {
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, extensionState == .awaitingApproval else { return }
            refreshExtensionState()
        }
    }

    /// A lookup while the extension was thought to be on: a switch-off or removal in System Settings changes the state; an
    /// answer that still says enabled changes nothing.
    private func applyRecheck(_ found: [ExtensionProperties]) {
        guard extensionState == .activated else { return }
        // Just activated: the system's list may not show the new process yet.
        if let at = lastActivationAt, Date().timeIntervalSince(at) < 10 { return }
        switch ExtensionStateResolver.resolve(found: found, embedded: Self.embeddedVersion()) {
        case .disabled: extensionState = .disabled
        case .awaitingApproval: extensionState = .awaitingApproval
        case .notActivated: extensionState = .notActivated
        default: break
        }
    }

    private func applyProperties(_ found: [ExtensionProperties]) {
        // An activation or deactivation in flight or a finished one knows better than a lookup that may have been sent earlier.
        guard extensionState != .requesting, extensionState != .replacing, extensionState != .deactivating,
              extensionState != .activated, extensionState != .needsReboot else { return }
        let embedded = Self.embeddedVersion()
        if !autoReplaceAttempted, ExtensionStateResolver.shouldAutoReplace(found: found, embedded: embedded) {
            autoReplaceAttempted = true
            submitActivation(replacing: true)
            return
        }
        extensionState = ExtensionStateResolver.resolve(found: found, embedded: embedded)
        if extensionState == .awaitingApproval { recheckWhileAwaitingApproval() }
        if extensionState == .activated { extensionDidActivate() }
    }

    /// sysextd may finish activation before the new process serves the connected session. Poll its status even
    /// with no window open, and let the build in that reply release queued configuration changes.
    private func extensionDidActivate() {
        lastActivationAt = Date()
        runtimeStatus = nil
        updateStatusPolling()
        Task { await refreshStatus() }
    }

    /// Version of the extension inside this app bundle; the system may hold other versions of it.
    private static func embeddedVersion() -> (build: String, short: String)? {
        let url = Bundle.main.bundleURL.appendingPathComponent(
            "Contents/Library/SystemExtensions/\(SharedPaths.extensionBundleIdentifier).systemextension")
        guard let info = Bundle(url: url)?.infoDictionary,
              let build = info["CFBundleVersion"] as? String,
              let short = info["CFBundleShortVersionString"] as? String else { return nil }
        return (build, short)
    }

    func dismissError() { clearLastError() }

    /// Assign only a change: every `@Published` write redraws every view that observes the controller.
    private func clearLastError() { if lastError != nil { lastError = nil } }

    /// Stops the proxy and DNS proxy cleanly, then asks macOS to deactivate and uninstall the system extension.
    func deactivateExtension() async {
        guard !isFixture else { return }
        clearLastError()
        if isTunnelUp || onDemandWanted || enhancedModeOn {
            _ = await stopTunnelCompletely()
        }
        recheckTask?.cancel()
        extensionState = .deactivating
        let delegate = ExtensionDeactivation(
            onFinish: { [weak self] result in
                Task { @MainActor in
                    guard let self else { return }
                    self.deactivation = nil
                    self.runtimeStatus = nil
                    self.updateStatusPolling()
                    switch result {
                    case .completed: self.extensionState = .notActivated
                    case .willCompleteAfterReboot: self.extensionState = .needsReboot
                    @unknown default:
                        self.extensionState = .checking
                        self.refreshExtensionState()
                    }
                }
            },
            onFailure: { [weak self] error in
                let outcome = ExtensionActivationError.classify(error)
                Task { @MainActor in
                    guard let self else { return }
                    self.deactivation = nil
                    if case let .failed(message) = outcome {
                        self.lastError = "无法移除系统扩展：\(message)"
                    }
                    self.extensionState = .checking
                    self.refreshExtensionState()
                }
            }
        )
        deactivation = delegate
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: SharedPaths.extensionBundleIdentifier, queue: .main)
        request.delegate = delegate
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    // MARK: 仅 Tailscale (TS5, docs/specs/TS5-tailscale-only.md)

    /// Turning Rabbo off keeps the tailnet node online: the owner's setting, only with the node on.
    var keepsTailscaleWhenOff: Bool {
        guard let section = configuration.profile?.tailscale else { return false }
        return section.enabled && section.keepWhenOff
    }

    /// Edits the stored profile's Tailscale section in memory (the next `configuredManager` writes it). False without a section.
    @discardableResult
    private func setStoredTailscaleOnly(_ on: Bool) -> Bool {
        guard var profile = configuration.profile, var section = profile.tailscale, section.only != on else { return false }
        section.only = on
        profile.tailscale = section
        configuration.profile = profile
        return true
    }

    /// Rabbo off, node kept: the tunnel stays up and the profile says so. A running core takes the reduced profile in place
    /// (`save` applies it before storing, so the node and its connections stay); a stopped tunnel is started in the mode.
    /// On-demand stays on, so the system brings the extension back after a restart or a crash. Returns false when it could not be done.
    private func enterTailscaleOnly() async -> Bool {
        await policySync.waitUntilIdle()
        guard var profile = configuration.profile, var section = profile.tailscale, section.enabled, section.keepWhenOff else { return false }
        // A tunnel that is still coming up (or going down) read its configuration before this one: the plain stop is the safe answer.
        guard proxyStatus == .connected || !isTunnelUp else { return false }
        onDemandWanted = true
        section.only = true
        profile.tailscale = section
        var updated = configuration
        updated.profile = profile
        updated.policies = policySync.persisted
        updated.routingPaused = policySync.persistedPaused
        do {
            if proxyStatus == .connected {
                if let failure = try await save(updated) {
                    lastError = "无法保持 Tailscale 在线：\(failure)"
                    return false
                }
            } else {
                configuration = updated
                _ = try await configuredManager(updated)
                if !isTunnelUp { try manager?.connection.startVPNTunnel() }
            }
        } catch {
            lastError = "无法保持 Tailscale 在线：\(error.localizedDescription)"
            return false
        }
        // No fake IPs without Rabbo; the node's own traffic never used them.
        await syncDNSProxy(forceOff: true)
        return true
    }

    /// Rabbo on again from 仅 Tailscale: the profile leaves the mode and the core takes the nodes and rules in place.
    private func leaveTailscaleOnly() async -> Bool {
        await policySync.waitUntilIdle()
        guard var profile = configuration.profile, var section = profile.tailscale else { return false }
        section.only = false
        profile.tailscale = section
        var updated = configuration
        updated.profile = profile
        do {
            if let failure = try await save(updated) {
                lastError = "无法启动：\(failure)"
                return false
            }
        } catch {
            lastError = "无法启动：\(error.localizedDescription)"
            return false
        }
        await syncDNSProxy()
        await refreshStatus()
        return true
    }

    /// Changes the Tailscale section and stores it. With the tunnel running in 仅 Tailscale and the node about to go away (the setting
    /// off, or the node off) the tunnel stops with it. Returns why it could not be done, or nil.
    func updateTailscaleSection(_ change: (inout RoutingProfile.Tailscale) -> Void) async -> String? {
        guard canEditPolicies, var profile = configuration.profile else { return "配置尚未读取" }
        var section = profile.tailscale ?? .init(enabled: false, hostname: TailscaleHostname.thisMac)
        let before = section
        change(&section)
        guard section != before else { return nil }
        let leaving = !isFixture && isTailscaleOnlyStored && !(section.enabled && section.keepWhenOff)
        let entering = !isFixture && !isRoutingOn && section.enabled && section.keepWhenOff && !isTailscaleOnlyStored
        if leaving { section.only = false }
        if entering { section.only = true }
        profile.tailscale = section
        var updated = configuration
        updated.profile = profile
        do {
            if leaving {
                // Nothing keeps the tunnel up any more: store the plain profile, then stop (the core never loads the nodes).
                await policySync.waitUntilIdle()
                configuration = updated
                onDemandWanted = false // saved with the preferences, or the system would start the extension again
                _ = try await configuredManager(updated)
                manager?.connection.stopVPNTunnel()
                await syncDNSProxy(forceOff: true)
                setTailscaleStatus(nil)
                return nil
            }
            if entering, proxyStatus != .connected {
                // Off and stopped: the setting brings the tunnel up for the node alone.
                onDemandWanted = true
                configuration = updated
                _ = try await configuredManager(updated)
                try manager?.connection.startVPNTunnel()
                return nil
            }
            return try await save(updated)
        } catch {
            return "无法保存：\(error.localizedDescription)"
        }
    }

    /// Configured loopback HTTP/SOCKS5 mixed proxy port, or nil when disabled.
    var mixedPort: Int? { configuration.profile?.mixedPort.flatMap { $0 > 0 ? $0 : nil } }

    /// Enables, changes, or disables the loopback HTTP/SOCKS5 mixed proxy port in place.
    /// Returns an error description when the profile could not be saved or applied, else nil.
    func setMixedPort(_ port: Int?) async -> String? {
        let normalized = port.flatMap { $0 > 0 ? $0 : nil }
        guard canEditPolicies, var profile = configuration.profile else { return "配置尚未读取" }
        guard profile.mixedPort != normalized else { return nil }
        profile.mixedPort = normalized
        if isFixture {
            configuration.profile = profile
            return nil
        }
        var updated = configuration
        updated.profile = profile
        do {
            return try await save(updated)
        } catch {
            return "无法保存：\(error.localizedDescription)"
        }
    }

    // MARK: Transparent proxy

    /// The owner turns Rabbo on: a stored pause (older builds) is cleared.
    @discardableResult
    func start() async -> Bool {
        importStart.userTouched()
        // Fixture mode only flips the displayed state; nothing real is loaded, saved or started.
        guard !isFixture else { proxyStatus = .connected; return true }
        return await startTunnel(resumeRouting: true)
    }

    /// `resumeRouting` false is a restart of the extension (configuration window): the current pause flag is kept
    /// and saved, since the extension reads it when it starts.
    /// Returns whether the start was issued (false: saving or starting failed, `lastError` says why).
    @discardableResult
    private func startTunnel(resumeRouting: Bool) async -> Bool {
        await SwitchSignpost.measure("startTunnel") { await performStartTunnel(resumeRouting: resumeRouting) }
    }

    private func performStartTunnel(resumeRouting: Bool) async -> Bool {
        clearLastError()
        await loadTask?.value
        // 仅 Tailscale (TS5): Rabbo is switched on while the tunnel already runs for the tailnet node, so nothing starts; the
        // profile leaves the mode and the core takes the nodes and rules in place.
        if resumeRouting, isTailscaleOnlyStored {
            if proxyStatus == .connected { return await leaveTailscaleOnly() }
            // Not running (the tunnel was stopped meanwhile): the plain start below, with the mode cleared in what it stores.
            setStoredTailscaleOnly(false)
        }
        do {
            if resumeRouting, configuration.routingPaused { configuration.routingPaused = false }
            onDemandWanted = true
            let manager = try await configuredManager()
            policySync.resetPersistedPaused(configuration.routingPaused)
            try SwitchSignpost.measure("start tunnel") { try manager.connection.startVPNTunnel() }
            await syncDNSProxy()
            return true
        } catch {
            onDemandWanted = manager?.isOnDemandEnabled ?? false
            lastError = "无法启动：\(error.localizedDescription)"
            return false
        }
    }

    private func loadManager() async {
        defer { isConfigurationLoaded = true }
        let managers: [NETransparentProxyManager]
        do {
            managers = try await NETransparentProxyManager.loadAllFromPreferences()
        } catch {
            configurationLoadError = "无法读取已保存的配置：\(error.localizedDescription)"
            return
        }
        await adopt(managers.first)
        // A switch turned off since the last run: take our DNS proxy out (reads only when there is nothing to take out).
        if !EnhancedModeSwitch.isOn() { await syncDNSProxy() }
    }

    /// Brings the system's DNS proxy configuration in line with the hidden switch. With it off (and none of ours enabled)
    /// nothing is saved, so no DNS proxy configuration is ever created.
    private func syncDNSProxy(forceOff: Bool = false) async {
        guard !isFixture else { return }
        // Never in 仅 Tailscale: no fake IP may be issued while Rabbo is off for everything but the tailnet.
        let status = await DNSProxyController().sync(switchOn: EnhancedModeSwitch.isOn() && !forceOff && !isTailscaleOnlyStored)
        if dnsProxyStatus != status { dnsProxyStatus = status }
    }

    /// The 增强模式 switch in Settings: stores it, then applies it the way the hidden switch's instructions said, stop and
    /// start while Rabbo runs (the extension reads the setting when it starts), and brings the DNS proxy in line.
    /// A fixture run changes nothing, not even the owner's stored default.
    func setEnhancedMode(_ on: Bool) async {
        enhancedModeOn = on
        guard !isFixture else { return }
        UserDefaults.standard.set(on, forKey: EnhancedModeSwitch.defaultsKey)
        await loadTask?.value
        switch EnhancedModeChange.after(isRunning: isRunning) {
        case .restart: await restart()
        // Rabbo is off: off means off, so switching the mode on must not enable the system's DNS proxy before a start.
        case .keepDNSProxyOff: await syncDNSProxy(forceOff: true)
        }
    }

    /// The core is running, as the extension last said. The sample fixture has no extension to ask, so it counts as running
    /// unless `--core-down` / `--core-preparing` say otherwise.
    var isCoreRunning: Bool {
        proxyStatus == .connected && (runtimeStatus?.coreRunning ?? (isFixture && usesSampleData))
    }

    /// The running core's version for Settings → 高级; nil while it is not running or does not answer.
    func coreVersion() async -> String? {
        guard isCoreRunning else { return nil }
        if isFixture { return "Rabbo core 2" }
        return try? await realController.version()
    }

    /// Everything 导出诊断信息 may use (see `DiagnosticsBundle` for what it leaves out).
    func diagnosticsInput() async -> DiagnosticsBundle.Input {
        let info = Bundle.main.infoDictionary
        return DiagnosticsBundle.Input(
            appVersion: info?["CFBundleShortVersionString"] as? String ?? "?",
            appBuild: info?["CFBundleVersion"] as? String ?? "?",
            coreVersion: await coreVersion(),
            macOSVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            extensionState: extensionState,
            proxyStatus: statusLines.title,
            routingPaused: configuration.routingPaused,
            runtime: runtimeStatus,
            extensionEvents: isFixture ? nil : EventFileReader.exportData(SharedPaths.eventLog),
            appEvents: isFixture ? nil : EventFileReader.exportData(SessionEvents.appEventsURL()),
            networkDiagnostics: isFixture ? nil : NetworkDiagnosticCodec.exportFile(SharedPaths.networkDiagnosticLog),
            dnsNetworkDiagnostics: isFixture ? nil : NetworkDiagnosticCodec.exportFile(SharedPaths.dnsNetworkDiagnosticLog),
            rules: configuration.rules,
            profile: configuration.profile,
            shareLinks: configuration.shareLinks)
    }

    /// Takes the system's configuration as ours, or restores the backup when the system has none (removed in System
    /// Settings, or created empty). Used at launch and when the system reports a change.
    private func adopt(_ existing: NETransparentProxyManager?) async {
        let stored = (existing?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        var backupConfiguration: ProxyConfiguration?
        if ConfigurationRestore.isEmpty(stored), let backup {
            do {
                backupConfiguration = try await backup.load()
            } catch {
                // Locked Keychain or cancelled authorisation: not "no links". Neither restore nor overwrite the backup.
                backupUnreadable = true
                lastError = "无法读取配置备份：\(error.localizedDescription)。备份已暂停更新，解锁钥匙串后重新打开 Rabbo。"
            }
        }
        if case let .restore(restoredBackup) = ConfigurationRestore.decision(stored: stored, backup: backupConfiguration) {
            var restored = migrateIfNeeded(restoredBackup)
            // A pause saved by an older build is the switch being off; nothing runs here yet, so it is just cleared.
            _ = restored.releaseLegacyPause()
            configuration = restored
            policySync.resetPersisted(restored.policies, paused: false, rules: restored.runtimeCopy.rules)
            do {
                // Writing the preferences may show the system's configuration prompt.
                _ = try await configuredManager(restored, backUp: false)
                notice = "已从备份恢复配置"
                Task { try? await Task.sleep(for: .seconds(10)); notice = nil }
            } catch {
                lastError = "无法从备份恢复配置：\(error.localizedDescription)"
            }
            return
        }
        guard let existing else { return }
        attach(existing)
        configuration = ProxyConfiguration(providerConfiguration: stored)
        let migrated = ProfileMigration.migrate(configuration) != nil || ServiceRouting.migrate(configuration) != nil
            || ServiceRouting.migrateForeignAISplit(configuration) != nil
            || RuleDataMigration.migrate(configuration) != nil
        configuration = migrateIfNeeded(configuration)
        // An older build's pause was the switch being off: stop the way the switch does, without asking, and save it as not paused.
        let savedAsPaused = configuration.releaseLegacyPause()
        // An extension that is running counts as on even if an older build never turned on-demand on.
        onDemandWanted = existing.isOnDemandEnabled || isRunning
        policySync.resetPersisted(configuration.policies, paused: false, rules: configuration.runtimeCopy.rules)
        if savedAsPaused {
            // The switch reads off (正在停止…) while the stop runs; never 运行中 while the extension is still paused.
            legacyReleasePending = true
            applySwitchIntent(false)
            return
        }
        let needsOnDemand = onDemandWanted && !existing.isOnDemandEnabled
        if needsOnDemand || migrated {
            // Saved by an older build: write the connect rule now, or a crashed extension would not come back. A
            // configuration that just got the default profile is stored at once, so the stored copy, the running core
            // and every later message agree on the rules.
            do {
                _ = try await configuredManager()
            } catch {
                if needsOnDemand {
                    onDemandWanted = false
                    lastError = "无法开启自动重启：\(error.localizedDescription)"
                } else {
                    lastError = "无法保存默认配置：\(error.localizedDescription)"
                }
            }
        }
        if migrated {
            // Whatever the extension runs (or is about to: an on-demand start may have read the old configuration) has the
            // old rules: nodes unchanged, rules and profile new, in one apply. PolicySync sends it now when running, or
            // once connected when the extension is still starting, and does nothing when it is stopped.
            policySync.submitConfiguration(rulesChanged: true, nodesChanged: false, profileChanged: true)
        }
        // An extension that is already running (the app was relaunched) says which targets are missing.
        if proxyStatus == .connected {
            if !migrated { policySync.connected() }
            // The window may have been visible before the configuration loaded.
            updateStatusPolling()
            await refreshStatus()
        }
    }

    /// The system changed the proxy configuration (removed it, or something edited it). Skipped while one of our own
    /// edits is still being saved or delivered, since their notifications arrive too.
    private func systemConfigurationChanged() async {
        guard isConfigurationLoaded, configurationLoadError == nil, !isReloadingSystemConfiguration, policySync.isIdle,
              let managers = try? await NETransparentProxyManager.loadAllFromPreferences() else { return }
        isReloadingSystemConfiguration = true
        defer { isReloadingSystemConfiguration = false }
        guard policySync.isIdle else { return }
        guard let existing = managers.first else {
            // Removed in System Settings: keep what we hold in memory (the backup has it too) and show it as stopped.
            guard manager != nil else { return }
            manager = nil
            proxyStatus = .invalid
            runtimeStatus = nil
            onDemandWanted = false
            return
        }
        let stored = (existing.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        if ConfigurationRestore.isEmpty(stored) || ProxyConfiguration(providerConfiguration: stored) != configuration {
            await adopt(existing)
        }
    }

    // MARK: Extension status

    /// Asks the running extension what it is actually doing (a no-op unless connected).
    func refreshStatus() async {
        guard !isFixture, proxyStatus == .connected, let manager,
              let data = try? ProviderExchange.statusRequest(),
              let reply = try? await Self.send(data, over: manager),
              let status = ProviderExchange.interpret(reply).status,
              proxyStatus == .connected, self.manager?.connection === manager.connection else { return }
        let wasReady = policyDelivery == .now
        apply(status: status)
        if !wasReady, policyDelivery == .now { policySync.connected() }
        updateStatusPolling()
    }

    /// Turns the built-in default on for a configuration saved without a profile and logs it as a configuration event
    /// (counts only: no rule text, no names). Returns the configuration unchanged when it already has a profile.
    private func migrateIfNeeded(_ configuration: ProxyConfiguration) -> ProxyConfiguration {
        // NF1: the service groups of a profile that already exists gain every node as a member (additive, routing unchanged).
        var configuration = ServiceRouting.migrate(configuration) ?? configuration
        // Split built-in 「国外 AI」 into Claude, OpenAI, Gemini + 「其他国外 AI」 (all inheriting the previous choice).
        let rememberedForeignAI = isFixture ? nil : RememberedGroupsStore(fileURL: RememberedGroupsStore.defaultFileURL())
            .load().groups.first(where: { $0.name == ServiceRouting.legacyForeignAI })?.current
        if let split = ServiceRouting.migrateForeignAISplit(configuration, rememberedForeignAI: rememberedForeignAI) {
            configuration = split
            MenuBarSettings.migrateForeignAI(from: [DefaultProfile.legacyForeignAI])
            logger.info("configuration: split built-in foreign-AI group into Claude, OpenAI, Gemini and 其他国外 AI")
        }
        // V2-R1: the built-in rule sets move from the MetaCubeX `.mrs` files to our own `text` sets.
        if let moved = RuleDataMigration.migrate(configuration) {
            configuration = moved.configuration
            logger.info("configuration: \(moved.moved, privacy: .public) built-in rule set(s) moved to the rabbo-rules data, \(moved.removed, privacy: .public) removed")
        }
        guard let outcome = ProfileMigration.migrate(configuration) else { return configuration }
        if outcome.configuration.profile?.groups.contains(where: { $0.name == DefaultProfile.foreignAI }) == true {
            MenuBarSettings.migrateForeignAI(from: [ProfileMigration.oldForeignAI, DefaultProfile.legacyForeignAI])
        }
        logger.info("configuration: built-in default profile turned on, \(outcome.keptLines, privacy: .public) own rule line(s) kept above the default rules (\(outcome.movedMatch, privacy: .public) own MATCH moved to the end), \(outcome.renamedPolicies, privacy: .public) app polic(ies) and \(outcome.renamedRuleLines, privacy: .public) rule line(s) moved from the group AI to 国外 AI")
        return outcome.configuration
    }

    /// Once per core start and local day: past days do not change, and today's comes with every status.
    private func readTrafficDays(on day: String) {
        trafficDaysReadOn = day
        Task {
            guard let rows = try? await controllerAPI.trafficDays() else {
                if trafficDaysReadOn == day { trafficDaysReadOn = nil }
                return
            }
            let merged = TrafficHistory.merging(rows.filter { $0.day < day }, into: trafficDays)
            guard merged != trafficDays else { return }
            trafficDays = merged
            TrafficHistory.save(merged)
        }
    }

    private func apply(status: ExtensionRuntimeStatus) {
        guard proxyStatus == .connected else { return }
        if runtimeStatus?.network != status.network { networkChangedAt = Date() }
        // Today's traffic changes with almost every poll: it goes to its own property, never into the compared status.
        runtimeStatus = status.withoutTraffic
        run.setTraffic(status.coreRunning && status.coreStarting != true ? status.traffic : nil)
        if let today = todayTraffic {
            if today != rememberedToday {
                rememberedToday = today
                if !isFixture { TodayMemory.save(today) }
            }
            if !isFixture, trafficDaysReadOn != today.day { readTrafficDays(on: today.day) }
        }
        if !status.coreRunning, status.coreStarting != true, configuration.lastGood != nil, !fallbackTried {
            Task { await fallBackToLastGood(coreError: status.coreError) }
        }
        confirmStoredVersion(status)
        if missingTargets != status.missingTargets { missingTargets = status.missingTargets }
        if groupIssues != (status.groupIssues ?? []) { groupIssues = status.groupIssues ?? [] }
        if ruleSetErrors != (status.ruleSetErrors ?? [:]) { ruleSetErrors = status.ruleSetErrors ?? [:] }
        mergeSubscriptionStates(status.subscriptions)
        if status.coreRunning, status.coreStarting != true, !configuration.pendingSelections.isEmpty { Task { await settlePendingSelections() } }
        // The summary replaces the held status but keeps the peers while the node stays up; no summary means no node.
        let merged = status.tailscale.map { summary in tailscale?.merging(summary: summary) ?? summary }
        if tailscale != merged { tailscale = merged }
    }

    /// The Tailscale status or action message (`nil` action = the full status); nil when the extension did not answer.
    func sendTailscale(_ action: TailscaleAction?) async -> ProviderExchange.Outcome? {
        guard !isFixture, let manager, proxyStatus == .connected, let data = try? ProviderExchange.tailscaleRequest(action),
              let reply = try? await Self.send(data, over: manager, timeout: .seconds(20)) else { return nil }
        let outcome = ProviderExchange.interpret(reply)
        if let status = outcome.status { apply(status: status) }
        return outcome
    }

    /// Where a flow to this destination would go (RT1); nil when the extension did not answer or cannot preview. Nothing is dialled
    /// or recorded, and the request (it holds the host) is not logged.
    func previewRoute(_ request: RoutePreviewRequest) async -> RoutePreviewResult? {
        if isFixture { return usesSampleData ? SamplePreview.result(for: request) : nil }
        guard let manager, proxyStatus == .connected, let data = try? ProviderExchange.previewRequest(request),
              let reply = try? await Self.send(data, over: manager, timeout: .seconds(8)) else { return nil }
        return ProviderExchange.interpretPreview(reply)
    }

    /// What `candidate` would do to the recent connections (AG1, 预演), and why the core refuses it if it does; nil without an answer.
    /// Nothing is applied, saved or downloaded. Long: the core may look up every host of its history.
    func previewCandidate(_ candidate: ProxyConfiguration, choosing: [String: String]) async -> Result<CandidatePreview, CandidateRefusal>? {
        if isFixture { return usesSampleData ? .success(SamplePreview.candidate) : nil }
        guard let manager, proxyStatus == .connected, let data = try? ProviderExchange.candidateRequest(candidate, selections: choosing),
              let reply = try? await Self.send(data, over: manager, timeout: .seconds(20)) else { return nil }
        return ProviderExchange.interpretCandidate(reply)
    }

    /// Goes to a TCP destination along the route the extension decides for that app and says which step failed (DG1); nil when the
    /// extension did not answer or cannot diagnose (an older one). A real network action through the app's own exit: it waits as
    /// long as the extension's own budget (15 s) plus the exchange. The request (it holds the host) is not logged.
    func diagnose(_ request: RoutePreviewRequest) async -> DiagnosisResult? {
        if isFixture { return usesSampleData ? await SampleDiagnosis.result(for: request) : nil }
        guard let manager, proxyStatus == .connected, let data = try? ProviderExchange.diagnoseRequest(request),
              let reply = try? await Self.send(data, over: manager, timeout: .seconds(20)) else { return nil }
        return ProviderExchange.interpretDiagnosis(reply)
    }

    /// Tests one link that is in no configuration (NT1, the add sheet's 测试). One link per message so rows answer as they finish; the
    /// extension and the core each keep at most four running. Nothing is saved or logged: the link is a credential. A failed exchange
    /// (an older extension, the core stopping) is `.unavailable`, never a guess.
    func testNode(link: String) async -> NodeTestState {
        if isFixture { return usesSampleData ? await SampleNodeTest.state(for: link) : .unavailable }
        guard let manager, proxyStatus == .connected, let data = try? ProviderExchange.nodeTestRequest(links: [link]),
              let reply = try? await Self.send(data, over: manager, timeout: .seconds(40)),
              let result = ProviderExchange.interpretNodeTests(reply, count: 1)?.first else { return .unavailable }
        return NodeTestState(result)
    }

    func setTailscaleStatus(_ status: TailscaleStatus?) { tailscale = status?.withoutLoginLink }

    // MARK: Subscriptions

    /// Display names by subscription id, for messages.
    var subscriptionNames: [String: String] {
        let profile = configuration.profile
        return Dictionary(((profile?.subscriptions ?? []).map { ($0.id, $0.name) }) + ((profile?.localSources ?? []).map { ($0.id, $0.name) }),
                          uniquingKeysWith: { first, _ in first })
    }

    /// What a status report said: the reported states replace the held ones, and the result is cached for the next launch.
    private func mergeSubscriptionStates(_ reported: [SubscriptionState]?) {
        guard let reported, !reported.isEmpty else { return }
        let merged = SubscriptionStateCache.merged(subscriptionStates, reported: reported, subscriptions: configuration.profile?.subscriptions ?? [],
                                                   localSources: configuration.profile?.localSources ?? [])
        guard merged != subscriptionStates else { return }
        sessionEvents.subscriptionsChanged(old: subscriptionStates, new: merged, names: subscriptionNames)
        subscriptionStates = merged
        stateCache?.save(merged)
        applyReportedRenames()
    }

    /// Drops the states of subscriptions the profile no longer has (after a delete, a restore).
    private func pruneSubscriptionStates() {
        let ids = Set((configuration.profile?.subscriptions ?? []).map(\.id) + (configuration.profile?.localSources ?? []).map(\.id))
        let kept = subscriptionStates.filter { ids.contains($0.key) }
        guard kept.count != subscriptionStates.count else { return }
        subscriptionStates = kept
        stateCache?.save(kept)
    }

    /// 更新: asks the running core to fetch one subscription now and waits for it (30 s at most). Returns the failure in
    /// Chinese, or nil. The row's state comes from the status the reply carries.
    func refreshSubscription(_ id: String) async -> String? {
        guard !refreshingSubscriptions.contains(id) else { return nil }
        refreshingSubscriptions.insert(id)
        defer { refreshingSubscriptions.remove(id) }
        if isFixture {
            try? await Task.sleep(for: .milliseconds(700))
            return nil
        }
        guard isCoreServing, let manager else { return "内核未运行" }
        do {
            let reply = try await Self.send(try ProviderExchange.refreshRequest(id: id), over: manager, timeout: Self.fetchTimeout)
            let outcome = ProviderExchange.interpret(reply)
            if let status = outcome.status { apply(status: status) }
            return outcome.error.map { SubscriptionFailure.localized($0, names: subscriptionNames) }
        } catch {
            return "更新没有完成：\(error.localizedDescription)"
        }
    }

    /// Has the extension read a Clash file (`RabboCoreAnalyzeClash`): pure, no download, no running core needed. The reply holds
    /// the file's secrets and goes straight to `ClashImport`; nothing here keeps or logs it. When Rabbo is off, importing
    /// turns it on (the first import has no node to switch it on with: the extension then runs with the core down, non-strict
    /// apps go direct and strict and 拦截 apps stay closed, as in any core-down state); `cancelImport` and a failed read turn
    /// it off again.
    func analyzeClash(yaml: String, localID: String) async -> Result<String, ClashImportError> {
        guard !isFixture else { return .failure(ClashImportError(text: "示例模式不能导入")) }
        if let failure = await ensureRunningForImport() { return .failure(ClashImportError(text: failure)) }
        guard let manager else { return .failure(ClashImportError(text: "系统扩展没有回应")) }
        do {
            return ProviderExchange.interpretAnalysis(try await Self.send(try ProviderExchange.analyzeRequest(yaml: yaml, localID: localID),
                                                                          over: manager, timeout: .seconds(30)))
        } catch {
            return .failure(ClashImportError(text: "读取没有完成：\(error.localizedDescription)"))
        }
    }

    /// Has the extension download a rule set by address and read it (`RabboCoreProbeRuleSet`, RS1). Needs the serving core: the
    /// download goes through its update path. The address may carry a token: only the message carries it.
    func askExtensionToRead(ruleSet address: String, behavior: RoutingProfile.RuleSet.Behavior?,
                            format: RoutingProfile.RuleSet.Format?) async -> Result<RuleSetProbe, RuleSetProbeError> {
        guard isCoreServing, let manager else { return .failure(RuleSetProbeError(text: ruleSetReadingUnavailable ?? "内核未运行")) }
        do {
            // The download takes 20 s at most; the rest is the wait for the extension.
            return ProviderExchange.interpretProbe(try await Self.send(
                try ProviderExchange.probeRequest(url: address, behavior: behavior, format: format), over: manager, timeout: .seconds(35)))
        } catch {
            return .failure(RuleSetProbeError(text: "读取没有完成：\(error.localizedDescription)"))
        }
    }

    /// Makes sure the extension runs before an import reads or applies anything, starting it when Rabbo is off (and claiming the
    /// stop for the import, unless the owner touches a switch meanwhile). Runs again before every apply, so a retry after a failed
    /// import that stopped Rabbo again works. Returns the failure text, or nil.
    func ensureRunningForImport() async -> String? {
        guard !isRunning else { return nil }
        guard isExtensionReady else { return "系统扩展还没有启用" }
        await startTunnel(resumeRouting: true)
        importStart.claim()
        for _ in 0..<60 where proxyStatus != .connected { try? await Task.sleep(for: .milliseconds(500)) }
        guard proxyStatus == .connected else {
            await stopIfStartedForImport()
            return "Rabbo 没有打开，无法导入"
        }
        await refreshStatus()
        return nil
    }

    /// After the saved import configuration reached a core that was not running: waits (2 minutes at most, the start may fetch
    /// rule sets first) until it serves. Returns the failure text, or nil.
    func waitForCoreAfterImport() async -> String? {
        for _ in 0..<120 {
            await refreshStatus()
            if isCoreServing { return nil }
            try? await Task.sleep(for: .seconds(1))
        }
        return "内核没有启动"
    }

    /// Rabbo was off and the import turned it on: turn it off again unless the import went through.
    func stopIfStartedForImport() async {
        guard importStart.release() else { return }
        await stop()
    }

    /// The main window is on screen (the notification banner stays away then).
    var isMainWindowVisible: Bool { visibleSurfaces.contains("main") }

    /// The main window and the menu bar panel report when they are on screen; the status is polled every 15 s then, every 60 s otherwise.
    func setSurface(_ name: String, visible: Bool) {
        if visible { visibleSurfaces.insert(name) } else { visibleSurfaces.remove(name) }
        sessionEvents.setSurfaceVisible(!visibleSurfaces.isEmpty)
        updateStatusPolling()
    }

    private var awaitingExtensionHandshake: Bool {
        [.checking, .requesting, .replacing, .activated].contains(extensionState) && policyDelivery == .later
    }

    private func updateStatusPolling() {
        guard !isFixture, proxyStatus == .connected else {
            statusPoll?.cancel()
            statusPoll = nil
            return
        }
        let fast = !visibleSurfaces.isEmpty || awaitingExtensionHandshake
        // A change of pace restarts the loop, or a 60 s sleep would outlast the window that just opened.
        if statusPoll != nil, statusPollIsFast == fast { return }
        statusPoll?.cancel()
        statusPollIsFast = fast
        statusPoll = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshStatus()
                let preparing = self?.runtimeStatus?.coreStarting == true || self?.awaitingExtensionHandshake == true
                let interval = self?.statusPollIsFast == true ? Self.statusPollInterval : Self.backgroundStatusPollInterval
                try? await Task.sleep(for: preparing ? .seconds(1) : interval)
            }
        }
    }

    private func configuredManager(_ config: ProxyConfiguration? = nil, backUp: Bool = true) async throws -> NETransparentProxyManager {
        if let configurationLoadError { throw ConfigurationError.notLoaded(configurationLoadError) }
        let managers = try await SwitchSignpost.measure("load preferences") { try await NETransparentProxyManager.loadAllFromPreferences() }
        let manager = managers.first ?? NETransparentProxyManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = SharedPaths.extensionBundleIdentifier
        proto.serverAddress = "Rabbo"
        let saved = SwitchSignpost.measure("build configuration") {
            // The hidden enhanced-mode switch rides on every save (the extension reads it when it starts).
            let enhanced = EnhancedModeSwitch.isOn()
            if configuration.enhancedMode != enhanced { configuration.enhancedMode = enhanced }
            var saved = config ?? configuration
            saved.enhancedMode = enhanced
            proto.providerConfiguration = saved.providerConfiguration
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Rabbo"
            manager.isEnabled = true
            manager.onDemandRules = onDemandWanted ? [NEOnDemandRuleConnect()] : []
            manager.isOnDemandEnabled = onDemandWanted
            return saved
        }
        try await SwitchSignpost.measure("save preferences") { try await manager.saveToPreferences() }
        // Keep the exact snapshot sent to NE, including enhanced mode. The editable configuration may change across an await.
        // Enqueue as soon as NE saved it, before reload can suspend or fail.
        if backUp, !backupUnreadable {
            SwitchSignpost.event("backup queued")
            backup?.save(saved)
        }
        try await SwitchSignpost.measure("reload preferences") { try await manager.loadFromPreferences() }
        attach(manager)
        return manager
    }

    /// Reads why the system last disconnected the extension and keeps its domain and code (the message may carry anything).
    private func noteDisconnect(of connection: NEVPNConnection) {
        connection.fetchLastDisconnectError { [weak self] error in
            let text = error.map { "\(($0 as NSError).domain) \(($0 as NSError).code)" }
            Task { @MainActor in if self?.disconnectError != text { self?.disconnectError = text } }
        }
    }

    /// What the running extension reported, dropped when it stops. Each field is assigned only when it holds something.
    private func clearReportedState(keepingTailscale: Bool = false) {
        if !missingTargets.isEmpty { missingTargets = [] }
        if !groupIssues.isEmpty { groupIssues = [] }
        if !ruleSetErrors.isEmpty { ruleSetErrors = [:] }
        if tailscale != nil, !keepingTailscale { tailscale = nil }
    }

    private func attach(_ manager: NETransparentProxyManager) {
        self.manager = manager
        proxyStatus = manager.connection.status
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: manager.connection, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let manager = self.manager else { return }
                SwitchSignpost.event("status changed")
                let wasConnected = self.proxyStatus == .connected
                self.proxyStatus = manager.connection.status
                if self.proxyStatus == .connected, !wasConnected {
                    if self.disconnectError != nil { self.disconnectError = nil }
                    self.policySync.connected()
                    Task { await self.refreshStatus() }
                }
                if self.proxyStatus == .disconnected || self.proxyStatus == .invalid {
                    self.noteDisconnect(of: manager.connection)
                    // Stopped without the owner asking may mean the extension was switched off in System Settings.
                    if self.extensionState == .activated { self.refreshExtensionState(recheck: true) }
                }
                // Only a running extension can say which targets are gone, or whether its core runs.
                if !self.isTunnelUp { self.clearReportedState() }
                if self.proxyStatus != .connected { self.runtimeStatus = nil }
                self.updateStatusPolling()
            }
        }
    }
}

enum PolicyMessageError: LocalizedError {
    case noSession
    case timeout
    var errorDescription: String? {
        switch self {
        case .noSession: return "没有连接到系统扩展"
        case .timeout: return "系统扩展没有及时回应"
        }
    }
}

/// Resumes a continuation exactly once, whichever of the reply, an error or the timeout comes first.
private final class ReplyOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Error>?

    func arm(_ continuation: CheckedContinuation<Data?, Error>) {
        lock.withLock { self.continuation = continuation }
    }

    func finish(_ result: Result<Data?, Error>) {
        let pending = lock.withLock { () -> CheckedContinuation<Data?, Error>? in
            defer { continuation = nil }
            return continuation
        }
        pending?.resume(with: result)
    }
}

enum ConfigurationError: LocalizedError {
    case notLoaded(String)
    var errorDescription: String? {
        switch self { case .notLoaded(let message): return message }
    }
}

extension ProxyController: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.extensionState = .awaitingApproval
            self.recheckWhileAwaitingApproval()
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            switch result {
            case .completed:
                self.extensionState = .activated
                self.extensionDidActivate()
            case .willCompleteAfterReboot: self.extensionState = .needsReboot
            @unknown default: self.extensionState = .failed("未知结果")
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let outcome = ExtensionActivationError.classify(error)
        Task { @MainActor in
            switch outcome {
            case let .failed(message): self.extensionState = .failed(message)
            // Not a failure: look at what the system holds now (once the request is gone, 激活… is offered again if needed).
            case .canceled:
                self.extensionState = .checking
                self.refreshExtensionState()
            }
        }
    }
}

/// Delegate of a properties request, kept apart from the activation delegate so a failed lookup is not
/// mistaken for a failed activation. `onResult` gets nil when the lookup failed.
private final class ExtensionLookup: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let onResult: @Sendable ([ExtensionProperties]?) -> Void

    init(onResult: @escaping @Sendable ([ExtensionProperties]?) -> Void) { self.onResult = onResult }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        onResult(properties.map {
            ExtensionProperties(bundleVersion: $0.bundleVersion, bundleShortVersion: $0.bundleShortVersion,
                                isEnabled: $0.isEnabled, isAwaitingUserApproval: $0.isAwaitingUserApproval,
                                isUninstalling: $0.isUninstalling)
        })
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { onResult(nil) }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {}
}

/// Delegate of a deactivation request, kept apart from activation so completion resets to `.notActivated`
/// instead of `.activated`, and a failure reports an error while re-querying real extension state.
private final class ExtensionDeactivation: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let onFinish: @Sendable (OSSystemExtensionRequest.Result) -> Void
    private let onFailure: @Sendable (Error) -> Void

    init(onFinish: @escaping @Sendable (OSSystemExtensionRequest.Result) -> Void,
         onFailure: @escaping @Sendable (Error) -> Void) {
        self.onFinish = onFinish
        self.onFailure = onFailure
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        onFinish(result)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        onFailure(error)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}
}
