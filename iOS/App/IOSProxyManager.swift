import Foundation
import NetworkExtension
import Observation
import os
import UIKit
import UniformTypeIdentifiers

extension UTType {
    static let rabboConfiguration = UTType(exportedAs: AppIdentifiers.configurationUTTypeID, conformingTo: .json)
}

/// Central @MainActor state and coordinator for Rabbo iOS:
/// manages `NETunnelProviderManager`, On-Demand keepalive & SSID rules, cached REST controller calls,
/// timeout-guarded AppMessage IPC (Tailscale, strict destinations, memory/TUN telemetry), `.rabbo` import, and iCloud sync.
@MainActor
@Observable
final class IOSProxyManager {
    private static var tunnelBundleID: String { AppIdentifiers.iosTunnelBundleID }
    private static let stateFileURL = IOSAppGroup.containerURL.appendingPathComponent("ios-state.json")
    private static let migrationKey = "ios.stateMigration.0.1.2"
    private nonisolated static let logQueue = DispatchQueue(label: "Rabbo.AppLog", qos: .utility)
    private nonisolated static let maxAppLogBytes: UInt64 = 256 * 1024

    struct PersistedState: Codable {
        var modules: [RouteModule] = []
        var shareLinks: String = ""
        var rules: String = ""
        var profile: RoutingProfile? = nil
        var secretURLs: [String: String] = [:]
        var localSources: [String: String] = [:]
        var outboundMode: OutboundMode = .rule
        var strictDestinations: IOSStrictDestinations = .defaultPreset
        var automation: IOSAutomationSettings = IOSAutomationSettings()
        var tuning: IOSMobileTuning = IOSMobileTuning()
        var controllerSecret: String = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        var iCloudAutoSync: Bool = false
        var syncRevision: Int = 0
        var lastSyncedAt: Date? = nil
        /// Whether the user intends the VPN switch to be ON (used for Jetsam-resilient On-Demand keepalive).
        var vpnWantedOn: Bool = false

        init() {}

        private enum CodingKeys: String, CodingKey {
            case modules, shareLinks, rules, profile, secretURLs, localSources, outboundMode,
                 strictDestinations, automation, tuning, controllerSecret,
                 iCloudAutoSync, syncRevision, lastSyncedAt, vpnWantedOn
        }

        /// Resilient decoder: tolerates missing keys across app upgrades so adding a new field NEVER wipes user nodes.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            modules = try c.decodeIfPresent([RouteModule].self, forKey: .modules) ?? []
            shareLinks = try c.decodeIfPresent(String.self, forKey: .shareLinks) ?? ""
            rules = try c.decodeIfPresent(String.self, forKey: .rules) ?? ""
            profile = try c.decodeIfPresent(RoutingProfile.self, forKey: .profile)
            secretURLs = try c.decodeIfPresent([String: String].self, forKey: .secretURLs) ?? [:]
            localSources = try c.decodeIfPresent([String: String].self, forKey: .localSources) ?? [:]
            outboundMode = (try? c.decodeIfPresent(OutboundMode.self, forKey: .outboundMode)) ?? .rule
            strictDestinations = (try? c.decodeIfPresent(IOSStrictDestinations.self, forKey: .strictDestinations)) ?? .defaultPreset
            automation = (try? c.decodeIfPresent(IOSAutomationSettings.self, forKey: .automation)) ?? IOSAutomationSettings()
            tuning = (try? c.decodeIfPresent(IOSMobileTuning.self, forKey: .tuning)) ?? IOSMobileTuning()
            let savedSecret = (try? c.decodeIfPresent(String.self, forKey: .controllerSecret)) ?? ""
            controllerSecret = savedSecret.isEmpty ? UUID().uuidString.replacingOccurrences(of: "-", with: "") : savedSecret
            iCloudAutoSync = (try? c.decodeIfPresent(Bool.self, forKey: .iCloudAutoSync)) ?? false
            syncRevision = (try? c.decodeIfPresent(Int.self, forKey: .syncRevision)) ?? 0
            lastSyncedAt = try? c.decodeIfPresent(Date.self, forKey: .lastSyncedAt)
            vpnWantedOn = (try? c.decodeIfPresent(Bool.self, forKey: .vpnWantedOn)) ?? false
        }
    }

    // Persisted configuration
    var state: PersistedState = PersistedState()

    // Live VPN state
    var vpnStatus: NEVPNStatus = .invalid
    var connectedDate: Date? = nil
    var lastError: String? = nil
    /// Why the last node switch failed; 节点 shows it in an alert.
    var selectError: String? = nil
    var isBusy: Bool { intent.preparing != nil }
    private var transition: IOSVPNTransition?
    private var transitionTask: Task<Void, Never>?
    private(set) var transitionIssue: String?
    var startingVPN: Bool { intent.preparing == .start || transition?.goal == .start }
    var canRetryStop: Bool { transitionIssue != nil && (isRunning || isTransitioning) }
    var isTestingNodes: Bool = false
    var isLoggingInTailscale: Bool = false
    var refreshingSubscriptionIDs: Set<String> = []

    // Live core controller state
    var proxiesResponse: ProxiesResponse? = nil
    /// The groups the core listed last, for the pages while off (IUI2, `IOSProxyManager+Remembered.swift`).
    let remembered = IOSRememberedGroups.forApp()
    let localIndex = LocalNodeIndex()
    /// Delays measured by hand, until the core has a newer sample; change them through `updateDelays`.
    private(set) var manualDelays = ManualDelays()
    /// The nodes whose shown delay is outdated, by the time it was measured.
    private(set) var outdatedDelays: [String: Date] = [:]
    var liveConnections: [LiveConnectionEntry] = []
    var ruleProviders: [RuleProvidersResponse.Provider] = []
    var uploadRateBytesPerSec: Int64 = 0
    var downloadRateBytesPerSec: Int64 = 0
    var uploadTotal: Int64 = 0
    var downloadTotal: Int64 = 0
    var todayTraffic: TrafficToday? = nil
    /// Today's traffic as the core last wrote it, read whenever the tunnel is off.
    var storedToday: TrafficToday? = nil
    /// What 概览 shows: the core's live value, else the stored one while it is still about today.
    var todayShown: TrafficToday? { todayTraffic?.valid() ?? storedToday?.valid() }

    // Built-in Tailscale & Mobile Jetsam telemetry
    var tailscaleStatus: TailscaleStatus? = nil
    var runtimeSnapshot: IOSRuntimeSnapshot? = nil
    var pendingTailscaleAuthURL: URL? = nil

    // Import confirmation / password sheets
    var pendingImportEnvelope: IOSRabboFileCodec.Envelope? = nil
    var pendingImportNeedsPassword: Bool = false
    var pendingPlainImport: IOSRabboDocument? = nil
    var pendingLinkImport: LinkImport? = nil
    var importAlertMessage: String? = nil

    // iCloud Sync status
    var iCloudStatusText: String = ""
    var isSyncingCloud: Bool = false
    private var cloudPoll: Task<Void, Never>?
    private var cloudDebounce: Task<Void, Never>?

    // Active tab for tab-aware polling
    var activeTab: AppTab = .overview

    private let preferences = IOSPreferenceQueue()
    private let followedRenames = IOSFollowedRenames(store: IOSAppGroup.defaults)
    private var manager: NETunnelProviderManager?
    private var loadManagerTask: Task<Void, Never>?
    private var applyTask: Task<Void, Never>?
    private var testNodesTask: Task<Void, Never>?
    private var liveConfig = IOSLiveConfigApply()
    private var stateLoadPendingUnlock: Bool = false
    private var intent = IOSVPNIntent()
    private var statusObserver: NSObjectProtocol?
    private var configChangeObserver: NSObjectProtocol?
    private var protectedDataObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var pollGeneration: UInt64 = 0
    private var isSceneActive: Bool = true
    private var lastSampleUpload: Int64 = 0
    private var lastSampleDownload: Int64 = 0
    private var lastSampleDate: Date? = nil
    #if RABBO_REVIEW_DEMO
    // Review build: the demo answers controller requests itself, never the network.
    private let clientCache = IOSDemoController.cache
    #else
    private let clientCache = ControllerClientCache()
    #endif
    private let cloudSync = IOSCloudSyncService()

    init() {
        #if RABBO_REVIEW_DEMO
        // Design review (`-demo …`): synthetic state only, no tunnel manager, App Group, iCloud or network.
        if IOSDemo.seed(self) { return }
        #endif
        rescueLegacyCrashLog()
        loadPersistedState()
        observeProtectedDataAvailability()
        #if DEBUG
        if !stateLoadPendingUnlock {
            importSeedStateIfPresent()
        }
        #endif
        ensureDefaultProfileIfNeeded()
        registerSubscriptionNames()
        saveFollowedRenames()
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        appendAppLog("launch build=\(build) wanted=\(state.vpnWantedOn)")
        loadManagerTask = Task { await loadTunnelManager() }
        scheduleCloudSync()
    }

    isolated deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        if let configChangeObserver {
            NotificationCenter.default.removeObserver(configChangeObserver)
        }
        if let protectedDataObserver {
            NotificationCenter.default.removeObserver(protectedDataObserver)
        }
        pollTask?.cancel()
        transitionTask?.cancel()
        loadManagerTask?.cancel()
        applyTask?.cancel()
        testNodesTask?.cancel()
    }

    private func rescueLegacyCrashLog() {
        let oldURL = IOSAppGroup.legacyCrashLogURL
        guard FileManager.default.fileExists(atPath: oldURL.path) else { return }
        let dest = IOSAppGroup.containerURL
            .appendingPathComponent("Library/Caches", isDirectory: true)
            .appendingPathComponent("core-crash-legacy.log")
        try? FileManager.default.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? FileManager.default.removeItem(at: dest)
        try? FileManager.default.copyItem(at: oldURL, to: dest)
    }

    private func appendAppLog(_ line: String) {
        let url = IOSAppGroup.appLogURL
        let time = Date()
        Self.logQueue.async {
            let stamp = time.ISO8601Format(.iso8601(timeZone: .gmt, includingFractionalSeconds: true))
            Self.writeAppLog("[\(stamp)] pid=\(getpid()) \(line)\n", to: url)
        }
    }

    private nonisolated static func writeAppLog(_ entry: String, to url: URL) {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? UInt64, size > Self.maxAppLogBytes {
            if let existing = try? Data(contentsOf: url), existing.count > 64 * 1024 {
                try? existing.suffix(64 * 1024).write(to: url, options: .atomic)
            }
        }
        if let fh = try? FileHandle(forWritingTo: url) {
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: Data(entry.utf8))
            try? fh.close()
        } else {
            try? Data(entry.utf8).write(to: url, options: .atomic)
        }
    }

    var isRunning: Bool {
        vpnStatus == .connected
    }

    var isTransitioning: Bool {
        transition != nil || vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting
    }

    var hasNodes: Bool { nodeDocument.hasNodeSource }

    var statusLabel: String {
        if startingVPN && !isRunning { return String(localized: "正在连接") }
        if transition?.goal == .stop { return String(localized: "正在停止") }
        switch vpnStatus {
        case .connected: return String(localized: "已连接")
        case .connecting: return String(localized: "正在连接")
        case .disconnecting: return String(localized: "正在停止")
        case .reasserting: return String(localized: "正在连接")
        case .disconnected, .invalid: return String(localized: "未连接")
        @unknown default: return String(localized: "未连接")
        }
    }

    var policyGroups: [GroupSnapshot] {
        guard let resp = proxiesResponse else { return [] }
        return resp.policyGroups(tested: manualDelays.states, outdated: outdatedDelays, profile: state.profile)
    }

    var primarySelectGroup: GroupSnapshot? {
        policyGroups.first { $0.name == CoreDefaults.selectGroup } ?? policyGroups.first
    }

    var tailscaleEnabled: Bool {
        get { state.profile?.tailscale?.enabled ?? false }
        set {
            ensureDefaultProfileIfNeeded()
            var ts = state.profile?.tailscale ?? RoutingProfile.Tailscale(enabled: false, hostname: Self.defaultDeviceHostname())
            ts.enabled = newValue
            if !newValue { ts.only = false }
            ts.hostname = Self.sanitizeHostname(ts.hostname)
            state.profile?.tailscale = ts
            persistAndApplyIfRunning(pushCloud: false)
        }
    }

    var tailscaleOnly: Bool {
        get { (state.profile?.tailscale?.enabled ?? false) && (state.profile?.tailscale?.only ?? false) }
        set {
            ensureDefaultProfileIfNeeded()
            var ts = state.profile?.tailscale ?? RoutingProfile.Tailscale(enabled: true, hostname: Self.defaultDeviceHostname())
            ts.only = newValue
            if newValue { ts.enabled = true }
            ts.hostname = Self.sanitizeHostname(ts.hostname)
            state.profile?.tailscale = ts
            persistAndApplyIfRunning(pushCloud: false)
        }
    }

    var tailscaleHostname: String {
        get { Self.sanitizeHostname(state.profile?.tailscale?.hostname ?? Self.defaultDeviceHostname()) }
        set {
            ensureDefaultProfileIfNeeded()
            var ts = state.profile?.tailscale ?? RoutingProfile.Tailscale(enabled: false, hostname: Self.defaultDeviceHostname())
            let sanitized = Self.sanitizeHostname(newValue)
            guard ts.hostname != sanitized else { return }
            ts.hostname = sanitized
            state.profile?.tailscale = ts
            persistAndApplyIfRunning(pushCloud: false)
        }
    }

    // MARK: - VPN Lifecycle

    private func ensureManagerLoaded() async {
        if manager != nil { return }
        if let loadManagerTask {
            await loadManagerTask.value
            if manager != nil { return }
        }
        let task = Task { await loadTunnelManager() }
        loadManagerTask = task
        await task.value
    }

    func loadTunnelManager() async {
        do {
            let managers = try await preferenceCall(.loadAll) {
                try await NETunnelProviderManager.loadAllFromPreferences()
            }
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                // Reconcile controller secret if a tunnel is already running with an older/different persisted secret.
                let status = existing.connection.status
                if (status == .connected || status == .connecting || status == .reasserting),
                   let proto = existing.protocolConfiguration as? NETunnelProviderProtocol,
                   let secret = proto.providerConfiguration?[CoreConfigurationKey.controllerSecret] as? String,
                   !secret.isEmpty, secret != state.controllerSecret {
                    state.controllerSecret = secret
                    persistState()
                }
                // Clean up any legacy implicit keepalive On-Demand rule when On-Demand automation is off
                // so Control Center and iOS Settings VPN toggles can disconnect immediately.
                if existing.isOnDemandEnabled && !state.automation.onDemandEnabled && !stateLoadPendingUnlock {
                    if !(await disableOnDemand(existing)) {
                        lastError = "未能确认按需连接已关闭"
                    }
                }
                manager = existing
            } else {
                let created = NETunnelProviderManager()
                created.localizedDescription = "Rabbo"
                manager = created
            }
            observeVPNStatus()
            syncStatusFromManager()
            if isRunning {
                startPolling()
            }
        } catch {
            lastError = "无法读取 VPN 配置"
            appendAppLog("loadTunnelManager error: \(Self.errorCode(error))")
        }
    }

    private enum PreferencePhase: String { case loadAll, load, save, disarm }

    private func preferenceCall<T>(_ phase: PreferencePhase, timeout: Duration = .seconds(6),
                                   _ work: @escaping @MainActor () async throws -> T) async throws -> T {
        let start = ContinuousClock.now
        let id = intent.command
        appendAppLog("preferences id=\(id) begin \(phase)")
        do {
            let value = try await IOSVPNDeadline.run(for: timeout, late: { [weak self] in
                guard let self else { return }
                self.appendAppLog("preferences id=\(id) late \(phase)")
                self.refreshVPNStatus()
                // A timed-out save can still arm On Demand after the user has stopped.
                if phase == .save, !self.state.vpnWantedOn, let manager = self.manager {
                    Task { await self.repairLateSave(manager) }
                }
            }, operation: work)
            appendAppLog("preferences id=\(id) end \(phase) elapsed=\(start.duration(to: .now))")
            try Task.checkCancellation()
            return value
        } catch {
            let cause = error is IOSVPNTimeout ? "timeout" : Self.errorCode(error)
            appendAppLog("preferences id=\(id) \(phase) \(cause) elapsed=\(start.duration(to: .now))")
            throw error
        }
    }

    private static func errorCode(_ error: Error) -> String {
        let ns = error as NSError
        return "\(ns.domain)(\(ns.code))"
    }

    private func repairLateSave(_ manager: NETunnelProviderManager) async {
        guard !state.vpnWantedOn else { return }
        let cleared = await disableOnDemand(manager, onlyIfOff: true)
        appendAppLog("late save cleanup onDemandCleared=\(cleared)")
    }

    func startVPN() async {
        #if RABBO_REVIEW_DEMO
        if IOSDemo.start(self) { return }
        #endif
        await requestVPN(.start)
    }

    func stopVPN() async {
        #if RABBO_REVIEW_DEMO
        if IOSDemo.stop(self) { return }
        #endif
        await requestVPN(.stop)
    }

    private func requestVPN(_ goal: IOSVPNTransition.Goal) async {
        let start = ContinuousClock.now
        let action = goal.rawValue
        appendAppLog("request \(action) status=\(vpnStatus.rawValue) busy=\(isBusy)")
        refreshVPNStatus()
        guard !isBusy, goal == .stop || (!isTransitioning && !isRunning) else {
            appendAppLog("ignored \(action) status=\(vpnStatus.rawValue) busy=\(isBusy)")
            return
        }
        if goal == .start && !hasNodes && !tailscaleOnly {
            lastError = "先在「节点」页添加节点或导入配置"
            appendAppLog("ignored start no-route")
            return
        }

        lastError = nil
        clearTransition()
        let id = intent.begin(goal)
        appendAppLog("request id=\(id) accepted \(action)")
        defer {
            intent.finish(id)
            syncStatusFromManager()
            appendAppLog("request id=\(id) \(action) returned status=\(vpnStatus.rawValue) elapsed=\(start.duration(to: .now))")
        }

        if goal == .stop {
            stopPolling()
            testNodesTask?.cancel()
            testNodesTask = nil
            state.vpnWantedOn = false
            persistState()
        }
        let apply = applyTask
        apply?.cancel()
        applyTask = nil
        liveConfig.disconnected(starting: false)

        // Bound the whole preparation, including the preference queue and any prior apply.
        // Only this caller may send start/stop, never a late preparation task.
        do {
            let cleared = try await IOSVPNDeadline.run(for: goal == .stop ? .seconds(8) : .seconds(20)) { [self] in
                if let apply {
                    appendAppLog("request id=\(id) waiting for apply")
                    await apply.value
                }
                try Task.checkCancellation()
                await ensureManagerLoaded()
                try Task.checkCancellation()
                guard let manager else { throw IOSActionError("无法初始化 VPN 管理器") }
                guard id == intent.command else { throw CancellationError() }
                if goal == .stop { return await disableOnDemand(manager) }
                state.vpnWantedOn = true
                persistState()
                try await saveManagerConfiguration(manager, explicitStart: true)
                return true
            }
            guard id == intent.command, let manager else {
                appendAppLog("request id=\(id) superseded")
                return
            }
            if goal == .start {
                let status = manager.connection.status
                if status == .disconnecting { throw IOSActionError("VPN 正在停止，请稍后重试") }
                if status == .disconnected || status == .invalid {
                    appendAppLog("request id=\(id) startVPNTunnel status=\(status.rawValue)")
                    try manager.connection.startVPNTunnel()
                } else {
                    appendAppLog("request id=\(id) already active status=\(status.rawValue)")
                }
                watchTransition(.start)
            } else {
                issueStop(manager, cleared: cleared)
            }
        } catch {
            guard id == intent.command else { return }
            let cause = error is IOSVPNTimeout ? "timeout" : Self.errorCode(error)
            appendAppLog("request id=\(id) \(action) failed \(cause)")
            if goal == .stop, let manager {
                // Don't leave the tunnel running just because clearing On Demand stalled.
                issueStop(manager, cleared: false)
                return
            }
            lastError = error.localizedDescription
            if goal == .start {
                let status = manager?.connection.status ?? .invalid
                if status == .disconnected || status == .invalid {
                    state.vpnWantedOn = false
                    persistState()
                    if let manager, manager.isOnDemandEnabled {
                        Task { await self.repairLateSave(manager) }
                    }
                }
            }
        }
    }

    private func issueStop(_ manager: NETunnelProviderManager, cleared: Bool) {
        if !cleared {
            lastError = "未能确认按需连接已关闭，VPN 可能会自动重连"
            Task { await self.repairLateSave(manager) }
        }
        appendAppLog("request id=\(intent.command) stopVPNTunnel onDemandCleared=\(cleared)")
        manager.connection.stopVPNTunnel()
        watchTransition(.stop)
        uploadRateBytesPerSec = 0
        downloadRateBytesPerSec = 0
        lastSampleDate = nil
    }

    private func refreshVPNStatus() {
        if let manager, manager.connection.status != vpnStatus { syncStatusFromManager() }
    }

    private func clearTransition() {
        transitionTask?.cancel()
        transitionTask = nil
        transition = nil
        transitionIssue = nil
    }

    private func watchTransition(_ goal: IOSVPNTransition.Goal) {
        clearTransition()
        transition = IOSVPNTransition(goal)
        appendAppLog("watch id=\(intent.command) \(goal.rawValue)")
        transitionTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                guard let self, !Task.isCancelled else { return }
                if self.manager?.connection.status != self.vpnStatus {
                    self.syncStatusFromManager()
                } else {
                    self.checkTransition()
                }
            }
        }
    }

    private func checkTransition() {
        guard let goal = transition?.goal, let outcome = transition?.observe(vpnStatus),
              outcome != .waiting else { return }
        appendAppLog("watch id=\(intent.command) \(goal.rawValue) \(outcome) status=\(vpnStatus.rawValue)")
        clearTransition()
        switch outcome {
        case .timedOut:
            // Refresh the OS preferences once, without holding the switch busy.
            Task { await self.reconcileExternalConfigurationChange() }
            transitionIssue = goal == .stop ? "系统尚未确认断开，可重试停止" : "连接超时，请停止后重试"
            if !isTransitioning && !isRunning { transitionIssue = "连接未建立，请重试" }
        case .failed:
            transitionIssue = "连接未建立，请重试"
        default: break
        }
    }

    private func disableOnDemand(_ manager: NETunnelProviderManager, onlyIfOff: Bool = false) async -> Bool {
        await preferences.acquire()
        defer { preferences.release() }
        guard !Task.isCancelled, !onlyIfOff || !state.vpnWantedOn else { return false }
        return await IOSOnDemandPolicy.disable {
            try await preferenceCall(.load) { try await manager.loadFromPreferences() }
            return !manager.isOnDemandEnabled && (manager.onDemandRules?.isEmpty ?? true)
        } clearAndSave: {
            guard !onlyIfOff || !state.vpnWantedOn else { throw CancellationError() }
            try Task.checkCancellation()
            manager.isOnDemandEnabled = false
            manager.onDemandRules = []
            try await preferenceCall(.disarm) { try await manager.saveToPreferences() }
        } failure: { attempt, error in
            self.appendAppLog("disableOnDemand attempt \(attempt) error: \(Self.errorCode(error))")
        }
    }

    func saveOnDemandRules(armIfEnabled: Bool = false) async {
        if state.automation.onDemandEnabled && !hasNodes && !tailscaleOnly {
            state.automation.onDemandEnabled = false
            persistState()
            lastError = "先添加节点再开启按需连接"
            return
        }
        // Editing the SSID list doesn't supersede an explicit enable still waiting for preferences.
        let edit = intent.editAutomation(toggle: armIfEnabled || !state.automation.onDemandEnabled)
        let stopping = intent.preparing == .stop || transition?.goal == .stop || vpnStatus == .disconnecting
        let arm = armIfEnabled && state.automation.onDemandEnabled && !stopping
        if arm {
            state.vpnWantedOn = true
        } else if !state.automation.onDemandEnabled && !startingVPN && !isRunning &&
                    vpnStatus != .connecting && vpnStatus != .reasserting {
            // A disconnected tunnel on a trusted Wi-Fi should remain off when automation is disabled.
            state.vpnWantedOn = false
        }
        persistState()

        // Preferences are serialized. Don't cancel a pending live rule update for an SSID edit.
        await ensureManagerLoaded()
        guard let manager, edit == intent.preferences else { return }
        do {
            try await saveManagerConfiguration(manager, explicitStart: arm)
        } catch {
            guard edit == intent.preferences else { return }
            lastError = "保存按需连接规则失败"
            appendAppLog("saveOnDemandRules error: \(Self.errorCode(error))")
        }
    }

    func saveTuning() {
        persistState()
        scheduleManagerConfigSync(applyLive: false)
    }

    private func saveManagerConfiguration(_ manager: NETunnelProviderManager, explicitStart: Bool = false) async throws {
        guard !stateLoadPendingUnlock else { throw IOSActionError("本机配置尚未成功读取，已保留原 VPN 配置") }
        await preferences.acquire()
        defer { preferences.release() }
        try Task.checkCancellation()
        if manager.protocolConfiguration != nil {
            try await preferenceCall(.load) { try await manager.loadFromPreferences() }
        }
        try Task.checkCancellation()
        let wasArmed = manager.isOnDemandEnabled && manager.isEnabled
        let enableProfile = explicitStart || manager.isEnabled || manager.protocolConfiguration == nil
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.tunnelBundleID
        proto.serverAddress = "Rabbo Local Tunnel"
        proto.disconnectOnSleep = false
        proto.providerConfiguration = buildProviderConfiguration()

        manager.localizedDescription = "Rabbo"
        manager.protocolConfiguration = proto
        manager.isEnabled = enableProfile

        // Preserve an explicit stop even if the system notification hasn't arrived yet.
        let canAutoStart = hasNodes || tailscaleOnly
        if IOSOnDemandPolicy.shouldArm(wanted: state.vpnWantedOn, automation: state.automation.onDemandEnabled,
                                       hasRoute: canAutoStart, explicitStart: explicitStart, systemEnabled: wasArmed) {
            var rules: [NEOnDemandRule] = []
            let ssids = state.automation.trustedSSIDs
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if !ssids.isEmpty {
                let homeRule = NEOnDemandRuleDisconnect()
                homeRule.interfaceTypeMatch = .wiFi
                homeRule.ssidMatch = ssids
                rules.append(homeRule)
            }
            let connectRule = NEOnDemandRuleConnect()
            // Any network: leaving the trusted Wi-Fi for cellular must bring the VPN back.
            connectRule.interfaceTypeMatch = .any
            rules.append(connectRule)
            manager.onDemandRules = rules
            manager.isOnDemandEnabled = true
        } else {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = []
        }

        try await preferenceCall(.save, timeout: .seconds(15)) { try await manager.saveToPreferences() }
        try await preferenceCall(.load) { try await manager.loadFromPreferences() }
    }

    func moduleWeb(_ id: Int, _ payload: Data) async throws -> Data {
        try await controllerClient.moduleWeb(id, payload)
    }

    func modulePanels(_ run: Int?) async throws -> [ModulePanel] {
        try await controllerClient.modulePanels(run: run)
    }

    private func projected(_ modules: [RouteModule]) -> ModuleProjection {
        ModuleProjection(modules: modules, rules: effectiveRulesText(), profile: state.profile,
                         urls: state.secretURLs, localSources: state.localSources)
    }

    private var runtimeModules: ModuleProjection {
        var projection = projected(state.outboundMode == .rule ? state.modules : [])
        if projection.problem != nil {
            projection = projected([])
            projection.rules = "MATCH,REJECT"
        }
        projection.urls[CoreConfigurationKey.httpModulePayload] = projection.payload
        return projection
    }

    func saveModules(_ next: [RouteModule], replacing original: [RouteModule]) async -> String? {
        guard !stateLoadPendingUnlock, state.modules == original else { return "模块已变化，请重新打开" }
        let check = projected(next)
        if let message = check.problem { return message }
        if check.http.contains(where: { !$0.rules.isEmpty }), state.profile?.mixedPort == nil {
            return "先断开连接，再开启本地代理端口"
        }
        let oldError = lastError
        lastError = nil
        state.modules = next
        guard persistState() else { state.modules = original; return "无法保存模块" }
        scheduleManagerConfigSync(applyLive: true)
        let task = applyTask
        await task?.value
        guard state.modules == next, task?.isCancelled != true else { return "配置已变更，请检查最新状态" }
        if let failure = lastError {
            state.modules = original
            persistAndApplyIfRunning(pushCloud: false)
            return failure
        }
        lastError = oldError
        return nil
    }

    private func buildProviderConfiguration() -> [String: Any] {
        let projection = runtimeModules
        var cfg: [String: Any] = [
            CoreConfigurationKey.shareLinks: state.shareLinks,
            CoreConfigurationKey.rules: projection.rules,
            CoreConfigurationKey.controllerPort: IOSTunnelDefaults.controllerPort,
            CoreConfigurationKey.controllerSecret: state.controllerSecret,
            CoreConfigurationKey.enhancedMode: state.tuning.fakeIP,
            CoreConfigurationKey.fakeIPRange: CoreDefaults.fakeIPRange,
            IOSProviderKey.strictDomains: state.strictDestinations.domains,
            IOSProviderKey.strictCIDRs: state.strictDestinations.cidrs,
            IOSProviderKey.keepAliveIdleSec: state.tuning.keepAliveIdleSec,
            IOSProviderKey.filterAAAA: state.tuning.filterAAAA,
            IOSProviderKey.fakeIP: state.tuning.fakeIP,
        ]
        if var profile = projection.profile {
            if var ts = profile.tailscale {
                ts.hostname = Self.sanitizeHostname(ts.hostname)
                profile.tailscale = ts
            }
            cfg[CoreConfigurationKey.profile] = RoutingProfileCoding.encode(profile)
        }
        if !projection.urls.isEmpty {
            cfg[CoreConfigurationKey.secretURLs] = projection.urls
        }
        if !state.localSources.isEmpty {
            cfg[CoreConfigurationKey.localSources] = state.localSources.filter { $0.key != CoreConfigurationKey.httpModulePayload }
        }
        return cfg
    }

    private func effectiveRulesText() -> String {
        switch state.outboundMode {
        case .rule:
            if !state.rules.isEmpty { return state.rules }
            if state.profile?.groups.contains(where: { $0.name == DefaultProfile.legacyForeignAI }) == true,
               state.profile?.groups.contains(where: { $0.name == DefaultProfile.foreignAI }) != true {
                return DefaultProfile.make(legacyAI: true).rules
            }
            return DefaultProfile.make().rules
        case .global:
            return "MATCH,\(CoreDefaults.selectGroup)"
        case .direct:
            return "MATCH,DIRECT"
        }
    }

    // MARK: - Live Control (Cached REST + Timeout-Guarded AppMessage)

    private var controllerClient: ControllerClient {
        clientCache.client(port: IOSTunnelDefaults.controllerPort, secret: state.controllerSecret)
    }

    func refreshAllLive() async {
        guard isRunning else { return }
        await refreshProxies()
        await refreshTrafficAndConnections(includeConnections: activeTab == .connections)
        await refreshCoreStatusAndRuntime()
        if tailscaleEnabled {
            await refreshTailscaleStatus()
        }
    }

    func refreshRuleProviders() async {
        guard isRunning else { return }
        if let resp = try? await controllerClient.ruleProviders() {
            let sorted = resp.providers.values.sorted { $0.name < $1.name }
            if ruleProviders != sorted {
                ruleProviders = sorted
            }
        }
    }

    func updateRuleProvider(name: String) async -> String? {
        guard isRunning else { return "未连接" }
        do {
            try await controllerClient.updateRuleProvider(name: name)
            await refreshRuleProviders()
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    func refreshProxies() async {
        guard isRunning else { return }
        if let resp = try? await controllerClient.proxies(), isRunning, !Task.isCancelled {
            let previous = proxiesResponse
            if previous != resp {
                proxiesResponse = resp
                remembered.remember(live: policyGroups)
            }
            // Also for the same answer: a delay grows old without the core saying anything new.
            updateDelays { $0.dropSuperseded(by: resp, replacing: previous) }
        }
    }

    /// Changes the delays measured by hand and what is outdated with them. Written only when different: an `@Observable` write
    /// redraws every page that reads it.
    @discardableResult
    func updateDelays<Result>(_ change: (inout ManualDelays) -> Result) -> Result {
        var manual = manualDelays
        let result = change(&manual)
        if manual != manualDelays { manualDelays = manual }
        let outdated = proxiesResponse?.outdatedDelays(manual: manual, freshness: DelayFreshness(maxAge: DelayFreshness.phoneMaxAge)) ?? [:]
        if outdated != outdatedDelays { outdatedDelays = outdated }
        return result
    }

    func selectNode(group: String, node: String) async {
        guard isRunning else { return }
        #if RABBO_REVIEW_DEMO
        if IOSDemo.select(self, group: group, node: node) { return }
        #endif
        // Serialize selection with policy replacement in the extension.
        guard let reply = await sendExtensionRequest(.select(group: group, member: node)), reply.ok else {
            selectError = "刷新节点列表后重试"
            return
        }
        lastError = nil
        await refreshProxies()
    }

    func testDelay(of node: String) async {
        guard isRunning, manualDelays.states[node] != .testing, !isTestingNodes else { return }
        let path = proxiesResponse?.probePath
        let id = proxiesResponse?.proxies[node]?.probeID
        let request = updateDelays { $0.begin(node) }
        let outcome = (try? await controllerClient.delay(of: node).state) ?? .failed
        // Switched off meanwhile: the results went with the session.
        guard isRunning, path == proxiesResponse?.probePath, id == proxiesResponse?.proxies[node]?.probeID else { return }
        updateDelays { $0.finish(request, with: outcome, for: node) }
    }

    func testAllNodes(in group: GroupSnapshot) async {
        guard isRunning, !isTestingNodes else { return }
        let targets = group.rows.filter(\.isTestable).map(\.name)
        guard !targets.isEmpty else { return }
        isTestingNodes = true
        let client = controllerClient
        let tests = updateDelays { delays in targets.map { (name: $0, request: delays.begin($0)) } }
        let task = Task { [weak self] in
            // Bound concurrency to 4 to stay safely below iOS PacketTunnel's 50 MiB Jetsam ceiling during TLS/QUIC handshakes.
            await Bounded.forEach(tests, limit: 4) { test in
                guard !Task.isCancelled else { return }
                let outcome = (try? await client.delay(of: test.name).state) ?? .failed
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    guard let self, self.isRunning, !Task.isCancelled else { return }
                    self.updateDelays { $0.finish(test.request, with: outcome, for: test.name) }
                }
            }
        }
        testNodesTask = task
        await task.value
        if testNodesTask == task {
            testNodesTask = nil
        }
        isTestingNodes = false
    }

    func refreshTrafficAndConnections(includeConnections: Bool = true) async {
        guard isRunning else { return }
        let sampleUp: Int64?
        let sampleDown: Int64?
        if let summary = try? await controllerClient.trafficSummary() {
            sampleUp = summary.uploadTotal
            sampleDown = summary.downloadTotal
        } else if let rt = runtimeSnapshot, (lastSampleDate == nil || rt.sampledAt > lastSampleDate!) {
            sampleUp = rt.uploadTotal
            sampleDown = rt.downloadTotal
        } else {
            sampleUp = nil
            sampleDown = nil
        }
        if let up = sampleUp, let down = sampleDown {
            let now = Date()
            if let prev = lastSampleDate {
                let dt = max(0.25, now.timeIntervalSince(prev))
                let dUp = max(0, up - lastSampleUpload)
                let dDown = max(0, down - lastSampleDownload)
                let nextUpRate = Int64(Double(dUp) / dt)
                let nextDownRate = Int64(Double(dDown) / dt)
                if uploadRateBytesPerSec != nextUpRate { uploadRateBytesPerSec = nextUpRate }
                if downloadRateBytesPerSec != nextDownRate { downloadRateBytesPerSec = nextDownRate }
            } else {
                if uploadRateBytesPerSec != 0 { uploadRateBytesPerSec = 0 }
                if downloadRateBytesPerSec != 0 { downloadRateBytesPerSec = 0 }
            }
            lastSampleUpload = up
            lastSampleDownload = down
            lastSampleDate = now
            if uploadTotal != up { uploadTotal = up }
            if downloadTotal != down { downloadTotal = down }
        }
        if includeConnections, let conns = try? await controllerClient.connections() {
            if liveConnections != conns.connections {
                liveConnections = conns.connections
            }
        }
    }

    func refreshCoreStatusAndRuntime() async {
        guard isRunning else { return }
        guard let reply = await sendExtensionRequest(.status, timeoutSeconds: 5), reply.ok else { return }
        // The core refreshes subscriptions on its own (PL2-M3); the tunnel records the renames it follows at each status.
        saveFollowedRenames()
        if let rt = reply.runtime {
            runtimeSnapshot = rt
        }
        if let json = reply.jsonPayload, let data = json.data(using: .utf8) {
            struct StatusEnvelope: Decodable {
                var traffic: TrafficToday?
            }
            if let env = try? JSONDecoder().decode(StatusEnvelope.self, from: data) {
                let valid = env.traffic?.valid()
                if todayTraffic != valid {
                    todayTraffic = valid
                }
            }
        }
    }

    func refreshRuntimeStats() async {
        guard isRunning else { return }
        if let reply = await sendExtensionRequest(.runtimeStats, timeoutSeconds: 5), reply.ok, let rt = reply.runtime {
            runtimeSnapshot = rt
        }
    }

    func triggerFreeOSMemory() async {
        guard isRunning else { return }
        if let reply = await sendExtensionRequest(.freeMemory, timeoutSeconds: 6), reply.ok, let rt = reply.runtime {
            runtimeSnapshot = rt
        }
    }

    // MARK: - Tailscale Actions

    func refreshTailscaleStatus() async {
        guard isRunning else {
            if tailscaleStatus != nil { tailscaleStatus = nil }
            return
        }
        guard let reply = await sendExtensionRequest(.tailscaleStatus, timeoutSeconds: 6), reply.ok,
              let json = reply.jsonPayload, let data = json.data(using: .utf8),
              let status = try? JSONDecoder().decode(TailscaleStatus.self, from: data)
        else { return }
        let clean = status.withoutLoginLink
        if tailscaleStatus != clean {
            tailscaleStatus = clean
        }
    }

    /// Initiates interactive Tailscale login and polls status up to 15s for the async HTTPS `authURL` (matching macOS TailscaleLoginFlow).
    func tailscaleLogin() async -> URL? {
        guard isRunning else {
            lastError = "未连接"
            return nil
        }
        guard !isLoggingInTailscale else { return nil }
        isLoggingInTailscale = true
        defer { isLoggingInTailscale = false }

        guard let reply = await sendExtensionRequest(.tailscaleLogin, timeoutSeconds: 10) else {
            lastError = "Tailscale 登录请求超时"
            return nil
        }
        if !reply.ok {
            lastError = reply.error ?? "Tailscale 登录失败"
            return nil
        }
        if let json = reply.jsonPayload, let data = json.data(using: .utf8),
           let status = try? JSONDecoder().decode(TailscaleStatus.self, from: data) {
            tailscaleStatus = status.withoutLoginLink
            if let url = status.loginURL {
                pendingTailscaleAuthURL = url
                return url
            }
        }
        // Poll up to 30 × 500ms for the async control-server authURL.
        for _ in 0..<30 {
            try? await Task.sleep(for: .milliseconds(500))
            guard isRunning else { return nil }
            if let poll = await sendExtensionRequest(.tailscaleStatus, timeoutSeconds: 5), poll.ok,
               let json = poll.jsonPayload, let data = json.data(using: .utf8),
               let status = try? JSONDecoder().decode(TailscaleStatus.self, from: data) {
                tailscaleStatus = status.withoutLoginLink
                if let url = status.loginURL {
                    pendingTailscaleAuthURL = url
                    return url
                }
                if status.state == .running || status.state == .needsApproval {
                    return nil
                }
            }
        }
        lastError = "没有拿到登录链接，稍后再试"
        return nil
    }

    func tailscaleLogout() async {
        guard isRunning else { return }
        let reply = await sendExtensionRequest(.tailscaleLogout, timeoutSeconds: 10)
        if let reply, !reply.ok { lastError = reply.error }
        await refreshTailscaleStatus()
    }

    func tailscaleReconnect() async {
        guard isRunning else { return }
        let reply = await sendExtensionRequest(.tailscaleReconnect, timeoutSeconds: 10)
        if let reply, !reply.ok { lastError = reply.error }
        await refreshTailscaleStatus()
    }

    // MARK: - Route Preview & Diagnose

    func previewRoute(host: String, port: Int, network: String = "tcp") async -> Result<IOSRoutePreview, IOSActionError> {
        guard isRunning else { return .failure(IOSActionError("未连接")) }
        guard let reply = await sendExtensionRequest(.previewRoute(host: host, port: port, network: network), timeoutSeconds: 10) else {
            return .failure(IOSActionError("试算超时"))
        }
        guard reply.ok, let json = reply.jsonPayload, let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(IOSRoutePreview.self, from: data)
        else {
            return .failure(IOSActionError(reply.error ?? "无法试算"))
        }
        return .success(decoded)
    }

    func diagnose(host: String, port: Int) async -> Result<IOSDiagnosis, IOSActionError> {
        guard isRunning else { return .failure(IOSActionError("未连接")) }
        guard let reply = await sendExtensionRequest(.diagnose(host: host, port: port), timeoutSeconds: 20) else {
            return .failure(IOSActionError("诊断超时"))
        }
        guard reply.ok, let json = reply.jsonPayload, let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(IOSDiagnosis.self, from: data)
        else {
            return .failure(IOSActionError(reply.error ?? "无法诊断"))
        }
        return .success(decoded)
    }

    // MARK: - Configuration Mutations & .rabbo Import

    func setOutboundMode(_ mode: OutboundMode) {
        guard state.outboundMode != mode else { return }
        state.outboundMode = mode
        persistAndApplyIfRunning(pushCloud: true)
    }

    // A link or subscription edit is successful only after the local save.
    // Never push an unsaved edit to the tunnel or iCloud.
    func cachedNode(_ name: String) async -> String? {
        return await sendExtensionRequest(.subscriptionNode(name))?.jsonPayload
    }

    func saveSourceNode(_ document: IOSNodeDocument) -> String? {
        let previous = state
        state.rules = document.rules
        state.profile = document.profile
        state.localSources = document.localSources
        SubscriptionNodeNames.register(state.profile?.subscriptions ?? [], localSources: state.profile?.localSources ?? [])
        return saveSources(previous: previous)
    }

    func saveSources(previous: PersistedState) -> String? {
        guard persistState() else {
            state = previous
            SubscriptionNodeNames.register(state.profile?.subscriptions ?? [], localSources: state.profile?.localSources ?? [])
            return "无法保存配置，请稍后重试"
        }
        syncAfterSave(pushCloud: true)
        return nil
    }

    /// 添加订阅: the Mac's add (`SubscriptionEdit.adding`): the address checked the same way, a blank name becomes its host.
    func addSubscription(name: String, url: String, interval: Int) -> String? {
        let previous = state
        ensureDefaultProfileIfNeeded()
        var generator = SystemRandomNumberGenerator()
        let id = SubscriptionEdit.newID(avoiding: Set((state.profile?.subscriptions ?? []).map(\.id)), using: &generator)
        switch SubscriptionEdit.adding(name: name, url: url, interval: interval, id: id, to: nodeDocument) {
        case .failure(let problem):
            state = previous
            return problem.text
        case .success(let document):
            state.profile = document.profile
            state.secretURLs = document.secretURLs
            return saveSources(previous: previous)
        }
    }

    func removeSubscription(id: String) -> String? {
        let previous = state
        guard state.profile?.subscriptions.contains(where: { $0.id == id }) == true else { return "订阅不存在" }
        state.profile?.subscriptions.removeAll { $0.id == id }
        if isRunning && !tailscaleOnly && !nodeDocument.hasNodeSource {
            state = previous
            return "已连接时无法删除最后一个节点来源"
        }
        state.secretURLs.removeValue(forKey: id)
        return saveSources(previous: previous)
    }

    func refreshSubscription(id: String) async {
        guard isRunning else {
            lastError = "未连接"
            return
        }
        guard !refreshingSubscriptionIDs.contains(id) else { return }
        refreshingSubscriptionIDs.insert(id)
        defer { refreshingSubscriptionIDs.remove(id) }

        guard let reply = await sendExtensionRequest(.refreshSubscription(id: id), timeoutSeconds: 25) else {
            lastError = "订阅更新超时"
            return
        }
        if !reply.ok {
            lastError = reply.error ?? "订阅更新失败"
        } else {
            lastError = nil
            saveFollowedRenames()
            await refreshProxies()
        }
    }

    func updateStrictDestinations(_ strict: IOSStrictDestinations) {
        state.strictDestinations = strict
        persistAndApplyIfRunning(pushCloud: true)
    }

    func updateRulesText(_ rules: String) {
        state.rules = rules
        persistAndApplyIfRunning(pushCloud: true)
    }

    func handleIncomingURL(_ url: URL) {
        if url.isFileURL {
            Task { await readRabboFileURL(url) }
            return
        }
        if let parsed = LinkImport.parse(url) {
            pendingLinkImport = parsed
        }
    }

    private func readRabboFileURL(_ url: URL) async {
        let outcome: Result<Data, IOSActionError> = await Task.detached(priority: .userInitiated) {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let values = try url.resourceValues(forKeys: [.fileSizeKey])
                if let size = values.fileSize, size > IOSRabboFileCodec.maxBytes {
                    return .failure(IOSActionError("文件过大，无法导入"))
                }
                let data = try Data(contentsOf: url)
                return .success(data)
            } catch {
                return .failure(IOSActionError("无法读取文件（如果是 iCloud 文件，先等待下载完成再试）"))
            }
        }.value

        switch outcome {
        case .success(let data):
            prepareRabboImport(data: data)
        case .failure(let err):
            importAlertMessage = err.message
        }
    }

    func prepareRabboImport(data: Data) {
        do {
            switch try IOSRabboFileCodec.open(data) {
            case .document(let doc):
                pendingPlainImport = doc
            case .locked(let envelope):
                pendingImportEnvelope = envelope
                pendingImportNeedsPassword = true
            }
        } catch {
            importAlertMessage = "无法导入：\(error.localizedDescription)"
        }
    }

    func confirmPlainImport() {
        guard let doc = pendingPlainImport else { return }
        pendingPlainImport = nil
        applyImportedDocument(doc)
        importAlertMessage = "已导入配置"
    }

    func cancelPlainImport() {
        pendingPlainImport = nil
    }

    func confirmLinkImport() {
        guard let item = pendingLinkImport else { return }
        pendingLinkImport = nil
        switch item {
        case .nodes(let links):
            guard let added = IOSNodeEdits.importing(links, in: nodeDocument) else {
                importAlertMessage = "没有可添加的新节点"
                return
            }
            let previous = state
            state.shareLinks = added
            importAlertMessage = saveSources(previous: previous) ?? "已添加节点"
        case .subscription(let address, let name):
            importAlertMessage = addSubscription(name: name ?? "", url: address,
                interval: RoutingProfile.Subscription.defaultInterval) ?? "已添加订阅"
        }
    }

    func cancelLinkImport() {
        pendingLinkImport = nil
    }

    /// Runs PBKDF2-SHA256 + AES-GCM unlock off `@MainActor` so 600K–10M KDF rounds never freeze the UI.
    func confirmEncryptedImport(password: String) async -> String? {
        guard let envelope = pendingImportEnvelope else { return "没有待导入的文件" }
        let result: Result<IOSRabboDocument, Error> = await Task.detached(priority: .userInitiated) {
            Result { try IOSRabboFileCodec.unlock(envelope, password: password) }
        }.value
        switch result {
        case .success(let doc):
            applyImportedDocument(doc)
            pendingImportEnvelope = nil
            pendingImportNeedsPassword = false
            return nil
        case .failure(let error):
            return error.localizedDescription
        }
    }

    private func applyImportedDocument(_ doc: IOSRabboDocument) {
        // Keep this iPhone's own Tailscale section intact (device-local identity).
        let localTailscale = state.profile?.tailscale
        if doc.includesSecrets {
            if var importedProfile = doc.profile {
                importedProfile.tailscale = localTailscale
                state.profile = importedProfile
            }
            if !doc.rules.isEmpty {
                state.rules = doc.rules
            }
            state.outboundMode = doc.outboundMode
            state.shareLinks = doc.shareLinks ?? ""
            state.secretURLs = doc.subscriptionURLs ?? [:]
            state.localSources = doc.localSources ?? [:]
        } else {
            // Secretless `.rabbo` (matching macOS `ConfigurationDocument.candidate(replacing:)`):
            // preserve this iPhone's existing subscriptions & local sources, and drop any `secret:` rule sets
            // whose URLs are not present on this device (along with their RULE-SET lines).
            var droppedRuleSets: Set<String> = []
            if var importedProfile = doc.profile {
                importedProfile.tailscale = localTailscale
                importedProfile.subscriptions = state.profile?.subscriptions ?? []
                importedProfile.localSources = state.profile?.localSources ?? []
                importedProfile.ruleSets = importedProfile.ruleSets.filter { rs in
                    guard rs.url.hasPrefix("secret:") else { return true }
                    let secretID = String(rs.url.dropFirst("secret:".count))
                    if state.secretURLs[secretID] != nil { return true }
                    droppedRuleSets.insert(rs.name)
                    return false
                }
                state.profile = importedProfile
            }
            if !doc.rules.isEmpty {
                if droppedRuleSets.isEmpty {
                    state.rules = doc.rules
                } else {
                    let filtered = doc.rules
                        .components(separatedBy: .newlines)
                        .filter { line in
                            let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                            if parts.count >= 2 && parts[0].uppercased() == "RULE-SET" && droppedRuleSets.contains(parts[1]) {
                                return false
                            }
                            return true
                        }
                        .joined(separator: "\n")
                    state.rules = filtered
                }
            }
            state.outboundMode = doc.outboundMode
        }
        ensureDefaultProfileIfNeeded()
        registerSubscriptionNames()
        persistAndApplyIfRunning(pushCloud: true)
    }

    // MARK: - iCloud Sync

    func refreshCloudAvailabilityText() {
        Task {
            let status = await cloudSync.availability()
            switch status {
            case .available:
                if let ts = state.lastSyncedAt {
                    iCloudStatusText = "上次同步 \(ts.formatted(date: .omitted, time: .shortened))"
                } else {
                    iCloudStatusText = "已就绪"
                }
            case .unavailable(let reason):
                iCloudStatusText = reason
            }
        }
    }

    func scheduleCloudSync() {
        cloudPoll?.cancel()
        cloudDebounce?.cancel()
        guard state.iCloudAutoSync, isSceneActive else { return }
        cloudPoll = Task { [weak self] in
            while !Task.isCancelled, self != nil {
                await self?.syncCloud(.automatic)
                do { try await Task.sleep(for: .seconds(90)) } catch { return }
            }
        }
    }

    private func cloudSnapshot() -> CloudSyncPayload {
        CloudSyncPayload(revision: 0, updatedAt: Date(), deviceName: "iPhone",
                         rules: state.rules, profile: state.profile, outboundMode: state.outboundMode,
                         shareLinks: state.shareLinks, secretURLs: state.secretURLs, localSources: state.localSources,
                         strictDestinations: state.strictDestinations)
    }

    func syncCloud(_ action: CloudAction) async {
        guard !isSyncingCloud, !stateLoadPendingUnlock,
              action != .automatic || (state.iCloudAutoSync && isSceneActive) else { return }
        isSyncingCloud = true
        defer { isSyncingCloud = false }
        do {
            let before = cloudSnapshot()
            let result = try await cloudSync.sync(action, local: before)
            guard !stateLoadPendingUnlock, action != .automatic || state.iCloudAutoSync else { return }
            if let remote = result.incoming {
                guard try before.digest() == cloudSnapshot().digest() else {
                    iCloudStatusText = "下载期间本机配置已更改，请重新同步"
                    return
                }
                state.profile = remote.restoringDeviceSettings(from: state.profile)
                state.rules = remote.rules
                state.outboundMode = remote.outboundMode
                state.shareLinks = remote.shareLinks
                state.secretURLs = remote.secretURLs
                state.localSources = remote.localSources
                if let strict = remote.strictDestinations { state.strictDestinations = strict }
                ensureDefaultProfileIfNeeded()
                registerSubscriptionNames()
            }
            if result.incoming != nil || state.syncRevision != result.checkpoint.revision || action != .automatic {
                state.syncRevision = result.checkpoint.revision
                state.lastSyncedAt = Date()
                if result.incoming != nil { persistAndApplyIfRunning(pushCloud: false) }
                else { persistState() }
            }
            CloudCheckpoint.saved = result.checkpoint
            iCloudStatusText = "已同步 · \(Date().formatted(date: .omitted, time: .shortened))"
        } catch {
            iCloudStatusText = error.localizedDescription
        }
    }

    // MARK: - Persistence & Live Apply (Serialized)

    func persistAndApplyIfRunning(pushCloud: Bool) {
        guard !stateLoadPendingUnlock else { return }
        persistState()
        syncAfterSave(pushCloud: pushCloud)
    }

    private func syncAfterSave(pushCloud: Bool) {
        if pushCloud && state.iCloudAutoSync {
            cloudDebounce?.cancel()
            cloudDebounce = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
                await self?.syncCloud(.automatic)
            }
        }
        // Always sync NETunnelProviderManager even when stopped so On-Demand starts with the latest config
        // (e.g. newly added strict destinations while disconnected on trusted home Wi-Fi).
        scheduleManagerConfigSync(applyLive: true)
    }

    private func scheduleManagerConfigSync(applyLive: Bool) {
        if applyLive && intent.preparing != .stop && transition?.goal != .stop {
            liveConfig.edit(status: vpnStatus, starting: startingVPN)
        }
        applyTask?.cancel()
        applyTask = Task {
            await ensureManagerLoaded()
            guard !Task.isCancelled else { return }
            if let manager {
                do {
                    try await saveManagerConfiguration(manager)
                } catch {
                    guard !Task.isCancelled else { return }
                    lastError = "未能保存 VPN 配置"
                    appendAppLog("saveManagerConfiguration error: \(Self.errorCode(error))")
                    return
                }
            }
            guard !Task.isCancelled else { return }
            guard let revision = liveConfig.pending, isRunning else { return }
            appendAppLog("apply revision=\(revision) begin")
            let projection = runtimeModules
            var profileToSend = projection.profile
            if var ts = profileToSend?.tailscale {
                ts.hostname = Self.sanitizeHostname(ts.hostname)
                profileToSend?.tailscale = ts
            }
            let profileJSON = profileToSend.map(RoutingProfileCoding.encode) ?? ""
            let secretsJSON = (try? String(data: JSONEncoder().encode(runtimeSecrets(projection)), encoding: .utf8)) ?? "{}"
            let reply = await sendExtensionRequest(.apply(
                shareLinks: state.shareLinks,
                rules: projection.rules,
                profileJSON: profileJSON,
                secretURLsJSON: secretsJSON,
                strict: state.strictDestinations
            ), timeoutSeconds: 20)
            guard !Task.isCancelled else { return }
            guard liveConfig.pending == revision else { return }
            appendAppLog("apply revision=\(revision) ok=\(reply?.ok == true)")
            if let reply {
                if !reply.ok {
                    lastError = reply.error ?? "应用配置失败"
                } else {
                    liveConfig.acknowledge(revision)
                    lastError = nil
                    await refreshAllLive()
                }
            } else {
                lastError = "应用配置超时"
            }
        }
    }

    private func observeProtectedDataAvailability() {
        if let protectedDataObserver {
            NotificationCenter.default.removeObserver(protectedDataObserver)
        }
        protectedDataObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.protectedDataDidBecomeAvailableNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.stateLoadPendingUnlock else { return }
                self.appendAppLog("protectedDataDidBecomeAvailable: reloading ios-state.json")
                self.loadPersistedState()
                if !self.stateLoadPendingUnlock {
                    self.ensureDefaultProfileIfNeeded()
                    self.registerSubscriptionNames()
                }
            }
        }
    }

    private func loadPersistedState() {
        let data: Data
        do {
            data = try Data(contentsOf: Self.stateFileURL)
        } catch CocoaError.fileReadNoSuchFile {
            // A fresh installation has no legacy links. Do not promote newly
            // imported links into pre-upgrade exceptions on a later launch.
            UserDefaults.standard.set(true, forKey: Self.migrationKey)
            stateLoadPendingUnlock = false
            return
        } catch {
            // Under iOS prewarming before first unlock, Class C protected files cannot be read yet.
            // Defer state writes until protected data becomes available so we never wipe user config.
            stateLoadPendingUnlock = true
            appendAppLog("loadPersistedState read deferred (protected data locked?): \(Self.errorCode(error))")
            return
        }
        do {
            let loaded = try JSONDecoder().decode(PersistedState.self, from: data)
            // Preserve the exact pre-upgrade file before any profile migrations.
            // The extension can also use this snapshot to match legacy cache IDs to URLs.
            if !UserDefaults.standard.bool(forKey: Self.migrationKey) {
                let snapshot = IOSAppGroup.previousStateURL
                if !FileManager.default.fileExists(atPath: snapshot.path) {
                    try data.write(to: snapshot, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                    IOSAppGroup.excludeFromBackup(snapshot)
                    guard try Data(contentsOf: snapshot) == data else { throw CocoaError(.fileReadCorruptFile) }
                }
                let original = try JSONDecoder().decode(PersistedState.self, from: Data(contentsOf: snapshot))
                let preserved = original.shareLinks == loaded.shareLinks
                    && original.secretURLs == loaded.secretURLs
                    && original.localSources == loaded.localSources
                    && original.profile?.subscriptions == loaded.profile?.subscriptions
                    && original.profile?.localSources == loaded.profile?.localSources
                appendAppLog("migration 0.1.2 sourcesUnchanged=\(preserved)")
                UserDefaults.standard.set(true, forKey: Self.migrationKey)
            }
            state = loaded
            stateLoadPendingUnlock = false
        } catch {
            stateLoadPendingUnlock = true
            appendAppLog("loadPersistedState failed, writes suspended")
            lastError = "配置读取或备份失败，已保留原文件"
        }
    }

    #if DEBUG
    /// Debug-only helper: consumes a one-shot `Documents/seed-state.json` pushed over USB (`devicectl device copy to`).
    private func importSeedStateIfPresent() {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return }
        let seedURL = docs.appendingPathComponent("seed-state.json")
        guard FileManager.default.fileExists(atPath: seedURL.path) else { return }
        defer { try? FileManager.default.removeItem(at: seedURL) }
        guard let data = try? Data(contentsOf: seedURL),
              let decoded = try? JSONDecoder().decode(PersistedState.self, from: data)
        else { return }
        state = decoded
        persistState()
    }
    #endif

    private func registerSubscriptionNames() {
        if let profile = state.profile {
            SubscriptionNodeNames.register(profile.subscriptions, localSources: profile.localSources)
        }
    }

    @discardableResult func persistState() -> Bool {
        guard !stateLoadPendingUnlock else { return false }
        registerSubscriptionNames()
        guard let data = try? JSONEncoder().encode(state) else { return false }
        try? FileManager.default.createDirectory(at: IOSAppGroup.containerURL, withIntermediateDirectories: true)
        do { try data.write(to: Self.stateFileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]) } catch { return false }
        IOSAppGroup.excludeFromBackup(Self.stateFileURL)
        return true
    }

    /// R1, PL2-M1: saves the renamed nodes the tunnel followed into the profile (`IOSFollowedRenames`), so the editor shows
    /// the new names and the saved profile needs nothing from the core's memory. At launch, on returning to the foreground,
    /// when the tunnel connects and after a subscription update.
    private func saveFollowedRenames() {
        guard !stateLoadPendingUnlock else { return }
        let before = state.profile
        let projection = runtimeModules
        let ids = (projection.profile?.subscriptions.map(\.id) ?? []) + (projection.profile?.localSources.map(\.id) ?? [])
        let sources = IOSFollowedRenames.sources(links: state.shareLinks, ids: ids, secrets: runtimeSecrets(projection))
        let moved = followedRenames.settle(before, sources: sources) { profile in
            state.profile = profile
            if persistState() { return true }
            state.profile = before
            return false
        }
        guard let moved else { return }
        appendAppLog("saved \(moved.count) references to renamed nodes")
        persistAndApplyIfRunning(pushCloud: true)
    }

    /// The node sources' URLs and files as the tunnel gets them (`buildProviderConfiguration`, the live `.apply`).
    private func runtimeSecrets(_ projection: ModuleProjection) -> [String: String] {
        var secrets = projection.urls
        secrets.merge(state.localSources.filter { $0.key != CoreConfigurationKey.httpModulePayload }) { _, new in new }
        return secrets
    }

    private func ensureDefaultProfileIfNeeded() {
        guard !stateLoadPendingUnlock else { return }
        let missing = state.profile == nil
        if missing {
            let def = DefaultProfile.make(legacyAI: DefaultProfile.usesLegacyForeignAI(state.rules))
            state.profile = def.profile
            if state.rules.isEmpty { state.rules = def.rules }
        }
        guard let profile = state.profile else { return }
        let rules = state.rules.isEmpty ? DefaultProfile.make(legacyAI: true).rules : state.rules
        if let split = DefaultProfile.splitForeignAI(profile: profile, rules: rules, shareLinks: state.shareLinks) {
            state.profile = split.profile
            if !state.rules.isEmpty { state.rules = split.rules }
            persistState()
        } else if missing {
            persistState()
        }
    }

    // MARK: - Internals

    private func observeVPNStatus() {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager?.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.syncStatusFromManager()
            }
        }
        if let configChangeObserver {
            NotificationCenter.default.removeObserver(configChangeObserver)
        }
        configChangeObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNConfigurationChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                await self?.reconcileExternalConfigurationChange()
            }
        }
    }

    /// Reloads system VPN preferences after external changes (e.g. toggling VPN off in iOS Settings
    /// or Control Center) and clears `vpnWantedOn` if iOS disabled On-Demand while disconnected.
    private func reconcileExternalConfigurationChange() async {
        guard !isBusy, let manager else { return }
        let intentGen = intent.preferences
        await preferences.acquire()
        defer { preferences.release() }
        guard !isBusy, intent.preferences == intentGen else { return }
        do {
            try await preferenceCall(.load) { try await manager.loadFromPreferences() }
        } catch {
            appendAppLog("reconcile preferences failed: \(Self.errorCode(error))")
            return
        }
        guard !isBusy, intent.preferences == intentGen else { return }
        let currentStatus = manager.connection.status
        refreshVPNStatus()
        if !startingVPN, (currentStatus == .disconnected || currentStatus == .invalid),
           manager.protocolConfiguration != nil,
           !manager.isOnDemandEnabled,
           state.vpnWantedOn {
            state.vpnWantedOn = false
            persistState()
            appendAppLog("cleared vpnWantedOn after external VPN/On-Demand disable")
        }
    }

    private func syncStatusFromManager() {
        let newStatus = manager?.connection.status ?? .invalid
        let prevStatus = vpnStatus
        vpnStatus = newStatus
        connectedDate = manager?.connection.connectedDate
        if prevStatus != newStatus {
            transitionIssue = nil
            appendAppLog("status id=\(intent.command) \(prevStatus.rawValue)->\(newStatus.rawValue) wanted=\(state.vpnWantedOn)")
        }
        // Include externally initiated transitions and a cold launch in mid-disconnect.
        if transition == nil && isTransitioning && transitionIssue == nil {
            watchTransition(newStatus == .disconnecting ? .stop : .start)
        }
        checkTransition()
        if newStatus == .connected {
            if prevStatus != .connected {
                lastError = nil
                saveFollowedRenames()
                lastSampleDate = nil
                lastSampleUpload = 0
                lastSampleDownload = 0
                uploadRateBytesPerSec = 0
                downloadRateBytesPerSec = 0
                proxiesResponse = nil
            }
            if prevStatus != .connected, liveConfig.pending != nil {
                // Resume the existing revision, including a direct disconnected -> connected transition.
                scheduleManagerConfigSync(applyLive: false)
            }
            startPolling()
        } else if newStatus == .disconnected || newStatus == .invalid {
            stopPolling()
            testNodesTask?.cancel()
            testNodesTask = nil
            liveConfig.disconnected(starting: startingVPN)
            proxiesResponse = nil
            liveConnections = []
            updateDelays { $0 = ManualDelays() }
            tailscaleStatus = nil
            runtimeSnapshot = nil
            ruleProviders = []
            todayTraffic = nil
            storedToday = TrafficToday.stored(in: IOSAppGroup.coreHomeURL)
            uploadRateBytesPerSec = 0
            downloadRateBytesPerSec = 0
            lastSampleDate = nil
            if !isBusy && !startingVPN && state.vpnWantedOn {
                Task { @MainActor in
                    await self.reconcileExternalConfigurationChange()
                }
            }
            guard !startingVPN else { return }
            let generation = intent.command
            manager?.connection.fetchLastDisconnectError { [weak self] error in
                Task { @MainActor in
                    guard let self, self.intent.command == generation, self.vpnStatus == .disconnected || self.vpnStatus == .invalid else { return }
                    let wasUnexpected = prevStatus == .connected || prevStatus == .connecting || prevStatus == .reasserting
                    if let error {
                        let ns = error as NSError
                        self.appendAppLog("disconnect status=\(newStatus.rawValue) prev=\(prevStatus.rawValue) \(Self.errorCode(ns))")
                        if wasUnexpected && self.state.vpnWantedOn {
                            self.transitionIssue = nil
                            self.lastError = error.localizedDescription
                        }
                    } else if wasUnexpected || prevStatus == .disconnecting {
                        self.appendAppLog("disconnect status=\(newStatus.rawValue) prev=\(prevStatus.rawValue) error=nil")
                    }
                }
            }
        }
    }

    func setSceneActive(_ active: Bool) {
        appendAppLog("scene active=\(active) status=\(vpnStatus.rawValue) busy=\(isBusy)")
        isSceneActive = active
        scheduleCloudSync()
        if active {
            saveFollowedRenames()
            syncStatusFromManager()
            if isRunning {
                lastSampleDate = nil
                startPolling()
            }
        } else {
            stopPolling()
            lastSampleDate = nil
            uploadRateBytesPerSec = 0
            downloadRateBytesPerSec = 0
        }
    }

    func setActiveTab(_ tab: AppTab) {
        activeTab = tab
        if isRunning {
            if tab == .connections {
                Task { await refreshTrafficAndConnections(includeConnections: true) }
            } else if tab == .nodes && proxiesResponse == nil {
                Task { await refreshProxies() }
            } else if tab == .settings {
                Task { await refreshCoreStatusAndRuntime() }
            }
        }
    }

    private func startPolling() {
        guard isSceneActive, isRunning, pollTask == nil else { return }
        pollGeneration &+= 1
        let gen = pollGeneration
        pollTask = Task { [weak self] in
            defer {
                if let self, self.pollGeneration == gen {
                    self.pollTask = nil
                }
            }
            var tick = 0
            while !Task.isCancelled {
                guard let self, self.isRunning, self.isSceneActive else { break }
                if self.proxiesResponse == nil || (tick % 5 == 0 && (self.activeTab == .overview || self.activeTab == .nodes)) {
                    await self.refreshProxies()
                }
                let wantConns = (self.activeTab == .connections) && (tick % 2 == 0)
                if self.activeTab == .overview || wantConns {
                    await self.refreshTrafficAndConnections(includeConnections: wantConns)
                }
                if tick == 0 || (self.activeTab == .settings && tick % 2 == 0) || (self.activeTab == .overview && tick % 5 == 0) {
                    await self.refreshCoreStatusAndRuntime()
                }
                if self.tailscaleEnabled && (self.tailscaleStatus == nil || tick % 5 == 0) {
                    await self.refreshTailscaleStatus()
                }
                tick += 1
                let delay: Duration = (self.proxiesResponse == nil && tick < 8) ? .milliseconds(300) : .seconds(1)
                try? await Task.sleep(for: delay)
            }
        }
    }

    private func stopPolling() {
        pollGeneration &+= 1
        pollTask?.cancel()
        pollTask = nil
    }

    /// Sends an AppMessage to PacketTunneliOS with a hard timeout and Task cancellation support so a
    /// Jetsam-killed or busy extension can never deadlock `pollTask`, modal sheets, or `stopVPN()`.
    private func sendExtensionRequest(_ request: IOSExtensionRequest, timeoutSeconds: Double = 6) async -> IOSExtensionReply? {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let data = try? JSONEncoder().encode(request)
        else { return nil }

        final class RequestGate: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            private var continuation: CheckedContinuation<IOSExtensionReply?, Never>?
            private var timeoutWork: DispatchWorkItem?

            func attach(_ cont: CheckedContinuation<IOSExtensionReply?, Never>) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                if done { return false }
                continuation = cont
                return true
            }

            func armTimeout(_ work: DispatchWorkItem) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                if done { return false }
                timeoutWork = work
                return true
            }

            func finish(_ reply: IOSExtensionReply?) {
                lock.lock()
                if done {
                    lock.unlock()
                    return
                }
                done = true
                let cont = continuation
                let work = timeoutWork
                continuation = nil
                timeoutWork = nil
                lock.unlock()

                work?.cancel()
                cont?.resume(returning: reply)
            }
        }

        let gate = RequestGate()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                guard gate.attach(continuation) else {
                    continuation.resume(returning: nil)
                    return
                }
                if Task.isCancelled {
                    gate.finish(nil)
                    return
                }

                let timeoutWork = DispatchWorkItem {
                    gate.finish(nil)
                }
                guard gate.armTimeout(timeoutWork) else {
                    timeoutWork.cancel()
                    return
                }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + timeoutSeconds, execute: timeoutWork)

                do {
                    try session.sendProviderMessage(data) { responseData in
                        guard let responseData,
                              let reply = try? JSONDecoder().decode(IOSExtensionReply.self, from: responseData)
                        else {
                            gate.finish(nil)
                            return
                        }
                        gate.finish(reply)
                    }
                } catch {
                    gate.finish(.failure(error.localizedDescription))
                }
            }
        } onCancel: {
            gate.finish(nil)
        }
    }

    /// Strict ASCII DNS-label sanitizer (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
    static func sanitizeHostname(_ raw: String) -> String {
        var out = ""
        out.reserveCapacity(min(raw.count, 63))
        var lastWasDash = false
        for scalar in raw.lowercased().unicodeScalars {
            let v = scalar.value
            if (v >= 97 && v <= 122) || (v >= 48 && v <= 57) { // ASCII a-z, 0-9
                out.unicodeScalars.append(scalar)
                lastWasDash = false
            } else if !lastWasDash && !out.isEmpty {
                out.append("-")
                lastWasDash = true
            }
            if out.count >= 63 { break }
        }
        while out.hasPrefix("-") { out.removeFirst() }
        while out.hasSuffix("-") { out.removeLast() }
        return out.isEmpty ? "rabbo-iphone" : out
    }

    private static func defaultDeviceHostname() -> String {
        sanitizeHostname(UIDevice.current.name)
    }
}

struct IOSActionError: Error, LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
