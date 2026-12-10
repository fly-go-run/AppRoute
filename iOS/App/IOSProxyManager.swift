import Foundation
import NetworkExtension
import Observation
import os
import UIKit
import UniformTypeIdentifiers

extension UTType {
    static let approuteConfiguration = UTType(exportedAs: AppIdentifiers.configurationUTTypeID, conformingTo: .json)
}

/// Central @MainActor state and coordinator for AppRoute iOS:
/// manages `NETunnelProviderManager`, On-Demand keepalive & SSID rules, cached REST controller calls,
/// timeout-guarded AppMessage IPC (Tailscale, strict destinations, memory/TUN telemetry), `.approute` import, and iCloud sync.
@MainActor
@Observable
final class IOSProxyManager {
    private static var tunnelBundleID: String { AppIdentifiers.iosTunnelBundleID }
    private static let stateFileURL = IOSAppGroup.containerURL.appendingPathComponent("ios-state.json")
    private static let maxAppLogBytes: UInt64 = 256 * 1024

    struct PersistedState: Codable {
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
            case shareLinks, rules, profile, secretURLs, localSources, outboundMode,
                 strictDestinations, automation, tuning, controllerSecret,
                 iCloudAutoSync, syncRevision, lastSyncedAt, vpnWantedOn
        }

        /// Resilient decoder: tolerates missing keys across app upgrades so adding a new field NEVER wipes user nodes.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            shareLinks = (try? c.decodeIfPresent(String.self, forKey: .shareLinks)) ?? ""
            rules = (try? c.decodeIfPresent(String.self, forKey: .rules)) ?? ""
            profile = try? c.decodeIfPresent(RoutingProfile.self, forKey: .profile)
            secretURLs = (try? c.decodeIfPresent([String: String].self, forKey: .secretURLs)) ?? [:]
            localSources = (try? c.decodeIfPresent([String: String].self, forKey: .localSources)) ?? [:]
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
    var isBusy: Bool = false
    var isTestingNodes: Bool = false
    var isLoggingInTailscale: Bool = false
    var refreshingSubscriptionIDs: Set<String> = []

    // Live core controller state
    var proxiesResponse: ProxiesResponse? = nil
    var testedDelays: [String: DelayState] = [:]
    var liveConnections: [LiveConnectionEntry] = []
    var ruleProviders: [RuleProvidersResponse.Provider] = []
    var uploadRateBytesPerSec: Int64 = 0
    var downloadRateBytesPerSec: Int64 = 0
    var uploadTotal: Int64 = 0
    var downloadTotal: Int64 = 0
    var todayTraffic: TrafficToday? = nil

    // Built-in Tailscale & Mobile Jetsam telemetry
    var tailscaleStatus: TailscaleStatus? = nil
    var runtimeSnapshot: IOSRuntimeSnapshot? = nil
    var pendingTailscaleAuthURL: URL? = nil

    // Import confirmation / password sheets
    var pendingImportEnvelope: IOSApprouteFileCodec.Envelope? = nil
    var pendingImportNeedsPassword: Bool = false
    var pendingPlainImport: IOSApprouteDocument? = nil
    var pendingLinkImport: LinkImport? = nil
    var importAlertMessage: String? = nil

    // iCloud Sync status
    var iCloudStatusText: String = ""
    var isSyncingCloud: Bool = false

    // Active tab for tab-aware polling
    var activeTab: AppTab = .overview

    private var manager: NETunnelProviderManager?
    private var loadManagerTask: Task<Void, Never>?
    private var applyTask: Task<Void, Never>?
    private var testNodesTask: Task<Void, Never>?
    private var pendingLiveApply: Bool = false
    private var pendingApplyOnConnect: Bool = false
    private var stateLoadPendingUnlock: Bool = false
    private var vpnIntentGeneration: UInt64 = 0
    private var statusObserver: NSObjectProtocol?
    private var configChangeObserver: NSObjectProtocol?
    private var protectedDataObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var pollGeneration: UInt64 = 0
    private var isSceneActive: Bool = true
    private var lastSampleUpload: Int64 = 0
    private var lastSampleDownload: Int64 = 0
    private var lastSampleDate: Date? = nil
    private let clientCache = ControllerClientCache()
    private let cloudSync = IOSCloudSyncService()
    private let logDateFormatter = ISO8601DateFormatter()

    init() {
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
        refreshCloudAvailabilityText()
        loadManagerTask = Task { await loadTunnelManager() }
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
        let entry = "[\(logDateFormatter.string(from: Date()))] \(line)\n"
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
        vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting
    }

    var hasNodes: Bool {
        let hasLinks = !state.shareLinks.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasSubs = !(state.profile?.subscriptions.isEmpty ?? true)
        let hasLocals = !(state.profile?.localSources.isEmpty ?? true)
        return hasLinks || hasSubs || hasLocals
    }

    var statusLabel: String {
        switch vpnStatus {
        case .connected: return "已连接"
        case .connecting: return "正在连接"
        case .disconnecting: return "正在断开"
        case .reasserting: return "重新连接中"
        case .disconnected, .invalid: return "未连接"
        @unknown default: return "未连接"
        }
    }

    var policyGroups: [GroupSnapshot] {
        guard let resp = proxiesResponse else { return [] }
        return resp.policyGroups(tested: testedDelays, profile: state.profile)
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
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                manager = existing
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
                    existing.isOnDemandEnabled = false
                    existing.onDemandRules = []
                    try? await existing.saveToPreferences()
                    try? await existing.loadFromPreferences()
                }
            } else {
                let created = NETunnelProviderManager()
                created.localizedDescription = "AppRoute"
                manager = created
            }
            observeVPNStatus()
            syncStatusFromManager()
            if isRunning {
                startPolling()
            }
        } catch {
            lastError = "无法读取 VPN 配置"
            appendAppLog("loadTunnelManager error: \(error.localizedDescription)")
        }
    }

    func startVPN() async {
        guard !isBusy, vpnStatus != .disconnecting else { return }
        if !hasNodes && !tailscaleOnly {
            lastError = "先在「节点」页添加节点或导入配置"
            return
        }
        isBusy = true
        lastError = nil
        defer { isBusy = false }

        do {
            let inFlightApply = applyTask
            applyTask?.cancel()
            applyTask = nil
            pendingLiveApply = false
            if let inFlightApply {
                await inFlightApply.value
            }

            await ensureManagerLoaded()
            guard let manager else {
                lastError = "无法初始化 VPN 管理器"
                return
            }
            vpnIntentGeneration &+= 1
            state.vpnWantedOn = true
            persistState()
            try await saveManagerConfiguration(manager)
            appendAppLog("startVPN calling startVPNTunnel")
            try manager.connection.startVPNTunnel()
        } catch {
            if vpnStatus == .disconnected || vpnStatus == .invalid {
                state.vpnWantedOn = false
                persistState()
            }
            lastError = error.localizedDescription
            appendAppLog("startVPN error: \(error.localizedDescription)")
        }
    }

    func stopVPN() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        stopPolling()
        testNodesTask?.cancel()
        testNodesTask = nil
        pendingApplyOnConnect = false
        vpnIntentGeneration &+= 1
        state.vpnWantedOn = false
        persistState()

        // Cancel and drain any in-flight config sync so it cannot race with disabling On-Demand.
        let inFlightApply = applyTask
        applyTask?.cancel()
        applyTask = nil
        pendingLiveApply = false
        if let inFlightApply {
            await inFlightApply.value
        }

        await ensureManagerLoaded()
        if let manager {
            // Clear On-Demand BEFORE stopping so iOS does not immediately relaunch the tunnel ("关就是关").
            let cleared = await disableOnDemand(manager)
            if !cleared {
                lastError = "未能关闭按需连接，VPN 可能会自动重连"
            }
            appendAppLog("stopVPN calling stopVPNTunnel (onDemandCleared=\(cleared))")
            manager.connection.stopVPNTunnel()
        }
        uploadRateBytesPerSec = 0
        downloadRateBytesPerSec = 0
        lastSampleDate = nil
    }

    /// Reloads preferences, clears On-Demand rules, and retries once on stale configuration
    /// so iOS never immediately relaunches the tunnel after a user-initiated stop.
    private func disableOnDemand(_ manager: NETunnelProviderManager) async -> Bool {
        for attempt in 1...2 {
            do {
                try await manager.loadFromPreferences()
            } catch {
                appendAppLog("stopVPN loadFromPreferences attempt \(attempt) error: \(error.localizedDescription)")
            }
            if !manager.isOnDemandEnabled && (manager.onDemandRules?.isEmpty ?? true) {
                return true
            }
            manager.isOnDemandEnabled = false
            manager.onDemandRules = []
            do {
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
                if !manager.isOnDemandEnabled {
                    return true
                }
                appendAppLog("stopVPN attempt \(attempt): isOnDemandEnabled still true after save")
            } catch {
                appendAppLog("stopVPN saveToPreferences attempt \(attempt) error: \(error.localizedDescription)")
            }
        }
        return !manager.isOnDemandEnabled
    }

    func saveOnDemandRules(armIfEnabled: Bool = false) async {
        if state.automation.onDemandEnabled && !hasNodes && !tailscaleOnly {
            state.automation.onDemandEnabled = false
            persistState()
            lastError = "先添加节点再开启按需连接"
            return
        }
        vpnIntentGeneration &+= 1
        if state.automation.onDemandEnabled {
            if armIfEnabled {
                state.vpnWantedOn = true
            }
        } else if !isRunning && vpnStatus != .connecting && vpnStatus != .reasserting {
            // Turning off On-Demand while disconnected (e.g. on trusted home Wi-Fi) must not fall
            // through to the unconditional keepalive rule and immediately force-connect the VPN.
            state.vpnWantedOn = false
        }
        persistState()

        let inFlightApply = applyTask
        applyTask?.cancel()
        applyTask = nil
        if let inFlightApply {
            await inFlightApply.value
        }

        await ensureManagerLoaded()
        guard let manager else { return }
        do {
            try await saveManagerConfiguration(manager)
        } catch {
            lastError = "保存按需连接规则失败"
            appendAppLog("saveOnDemandRules error: \(error.localizedDescription)")
        }
    }

    func saveTuning() {
        persistState()
        scheduleManagerConfigSync(applyLive: false)
    }

    private func saveManagerConfiguration(_ manager: NETunnelProviderManager) async throws {
        if manager.protocolConfiguration != nil {
            try? await manager.loadFromPreferences()
        }
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.tunnelBundleID
        proto.serverAddress = "AppRoute Local Tunnel"
        proto.disconnectOnSleep = false
        proto.providerConfiguration = buildProviderConfiguration()

        manager.localizedDescription = "AppRoute"
        manager.protocolConfiguration = proto
        manager.isEnabled = true

        // On-Demand policy:
        // Only enable system On-Demand when the user explicitly turned on On-Demand automation.
        // Keeping `isOnDemandEnabled = false` by default ensures iOS Control Center and Settings VPN
        // toggles can disconnect immediately instead of iOS relaunching the tunnel under an implicit
        // Connect(.any) keepalive rule.
        let canAutoStart = hasNodes || tailscaleOnly
        if state.vpnWantedOn && state.automation.onDemandEnabled && canAutoStart {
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

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
    }

    private func buildProviderConfiguration() -> [String: Any] {
        var cfg: [String: Any] = [
            CoreConfigurationKey.shareLinks: state.shareLinks,
            CoreConfigurationKey.rules: effectiveRulesText(),
            CoreConfigurationKey.controllerPort: IOSTunnelDefaults.controllerPort,
            CoreConfigurationKey.controllerSecret: state.controllerSecret,
            CoreConfigurationKey.enhancedMode: state.tuning.fakeIP,
            CoreConfigurationKey.fakeIPRange: CoreDefaults.fakeIPRange,
            IOSProviderKey.strictDomains: state.strictDestinations.domains,
            IOSProviderKey.strictCIDRs: state.strictDestinations.cidrs,
            IOSProviderKey.memLimitMiB: state.tuning.memLimitMiB,
            IOSProviderKey.gogc: state.tuning.gogc,
            IOSProviderKey.keepAliveIdleSec: state.tuning.keepAliveIdleSec,
            IOSProviderKey.filterAAAA: state.tuning.filterAAAA,
            IOSProviderKey.fakeIP: state.tuning.fakeIP,
        ]
        if var profile = state.profile {
            if var ts = profile.tailscale {
                ts.hostname = Self.sanitizeHostname(ts.hostname)
                profile.tailscale = ts
            }
            if let profileJSON = try? RoutingProfileCoding.encode(profile) {
                cfg[CoreConfigurationKey.profile] = profileJSON
            }
        }
        if !state.secretURLs.isEmpty {
            cfg[CoreConfigurationKey.secretURLs] = state.secretURLs
        }
        if !state.localSources.isEmpty {
            cfg[CoreConfigurationKey.localSources] = state.localSources
        }
        return cfg
    }

    private func effectiveRulesText() -> String {
        switch state.outboundMode {
        case .rule:
            return state.rules.isEmpty ? DefaultProfile.make().rules : state.rules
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
        if let resp = try? await controllerClient.proxies() {
            if proxiesResponse != resp {
                proxiesResponse = resp
            }
        }
    }

    func selectNode(group: String, node: String) async {
        guard isRunning else { return }
        do {
            try await controllerClient.select(group: group, node: node)
            lastError = nil
            await refreshProxies()
        } catch {
            lastError = "切换节点失败：\(error.localizedDescription)"
        }
    }

    func testDelay(of node: String) async {
        guard isRunning else { return }
        testedDelays[node] = .testing
        do {
            let result = try await controllerClient.delay(of: node)
            switch result {
            case .milliseconds(let ms): testedDelays[node] = .milliseconds(ms)
            case .timeout: testedDelays[node] = .timeout
            case .failed: testedDelays[node] = .failed
            }
        } catch {
            testedDelays[node] = .failed
        }
    }

    func testAllNodes(in group: GroupSnapshot) async {
        guard isRunning, !isTestingNodes else { return }
        let targets = group.rows.filter(\.isTestable).map(\.name)
        guard !targets.isEmpty else { return }
        isTestingNodes = true
        let client = controllerClient
        for name in targets {
            testedDelays[name] = .testing
        }
        let task = Task { [weak self] in
            // Bound concurrency to 4 to stay safely below iOS PacketTunnel's 50 MiB Jetsam ceiling during TLS/QUIC handshakes.
            await Bounded.forEach(targets, limit: 4) { name in
                guard !Task.isCancelled else { return }
                let outcome: DelayState
                do {
                    switch try await client.delay(of: name) {
                    case .milliseconds(let ms): outcome = .milliseconds(ms)
                    case .timeout: outcome = .timeout
                    case .failed: outcome = .failed
                    }
                } catch {
                    outcome = .failed
                }
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    guard let self, self.isRunning else { return }
                    self.testedDelays[name] = outcome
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
        lastError = "未获取到 Tailscale 登录链接，稍后重试"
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

    // MARK: - Configuration Mutations & .approute Import

    func setOutboundMode(_ mode: OutboundMode) {
        guard state.outboundMode != mode else { return }
        state.outboundMode = mode
        persistAndApplyIfRunning(pushCloud: true)
    }

    func appendShareLinks(_ rawText: String) {
        let lines = rawText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { return }
        if state.shareLinks.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            state.shareLinks = lines.joined(separator: "\n")
        } else {
            state.shareLinks += "\n" + lines.joined(separator: "\n")
        }
        persistAndApplyIfRunning(pushCloud: true)
    }

    func replaceShareLinks(_ rawText: String) {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasOtherNodes = !(state.profile?.subscriptions.isEmpty ?? true)
            || !(state.profile?.localSources.isEmpty ?? true)
        if isRunning && trimmed.isEmpty && !hasOtherNodes && !tailscaleOnly {
            lastError = "已连接时无法清空最后一个节点来源"
            return
        }
        state.shareLinks = trimmed
        persistAndApplyIfRunning(pushCloud: true)
    }

    func addSubscription(name: String, url: String) {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidSubscriptionURL(trimmedURL) else {
            lastError = "订阅地址必须以 http:// 或 https:// 开头"
            return
        }
        ensureDefaultProfileIfNeeded()
        let id = "sub-" + UUID().uuidString.prefix(8).lowercased()
        let displayName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "订阅" : name.trimmingCharacters(in: .whitespacesAndNewlines)
        let sub = RoutingProfile.Subscription(id: id, name: displayName, interval: 0)
        state.profile?.subscriptions.append(sub)
        state.secretURLs[id] = trimmedURL
        registerSubscriptionNames()
        persistAndApplyIfRunning(pushCloud: true)
    }

    static func isValidSubscriptionURL(_ raw: String) -> Bool {
        guard let u = URL(string: raw),
              let scheme = u.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = u.host, !host.isEmpty else { return false }
        return true
    }

    func removeSubscription(id: String) {
        let remainingSubs = (state.profile?.subscriptions ?? []).filter { $0.id != id }
        let hasOtherNodes = !state.shareLinks.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !remainingSubs.isEmpty
            || !(state.profile?.localSources.isEmpty ?? true)
        if isRunning && !hasOtherNodes && !tailscaleOnly {
            lastError = "已连接时无法删除最后一个节点来源"
            return
        }
        state.profile?.subscriptions.removeAll { $0.id == id }
        state.secretURLs.removeValue(forKey: id)
        registerSubscriptionNames()
        persistAndApplyIfRunning(pushCloud: true)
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
            Task { await readApprouteFileURL(url) }
            return
        }
        if let parsed = LinkImport.parse(url) {
            pendingLinkImport = parsed
        }
    }

    private func readApprouteFileURL(_ url: URL) async {
        let outcome: Result<Data, IOSActionError> = await Task.detached(priority: .userInitiated) {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let values = try url.resourceValues(forKeys: [.fileSizeKey])
                if let size = values.fileSize, size > IOSApprouteFileCodec.maxBytes {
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
            prepareApprouteImport(data: data)
        case .failure(let err):
            importAlertMessage = err.message
        }
    }

    func prepareApprouteImport(data: Data) {
        do {
            switch try IOSApprouteFileCodec.open(data) {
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
            appendShareLinks(links)
            importAlertMessage = "已添加节点"
        case .subscription(let address, let name):
            if Self.isValidSubscriptionURL(address) {
                addSubscription(name: name ?? "订阅", url: address)
                importAlertMessage = "已添加订阅"
            } else {
                importAlertMessage = "订阅链接无效"
            }
        }
    }

    func cancelLinkImport() {
        pendingLinkImport = nil
    }

    /// Runs PBKDF2-SHA256 + AES-GCM unlock off `@MainActor` so 600K–10M KDF rounds never freeze the UI.
    func confirmEncryptedImport(password: String) async -> String? {
        guard let envelope = pendingImportEnvelope else { return "没有待导入的文件" }
        let result: Result<IOSApprouteDocument, Error> = await Task.detached(priority: .userInitiated) {
            Result { try IOSApprouteFileCodec.unlock(envelope, password: password) }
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

    private func applyImportedDocument(_ doc: IOSApprouteDocument) {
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
            // Secretless `.approute` (matching macOS `ConfigurationDocument.candidate(replacing:)`):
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

    func pushToCloud() async {
        guard !isSyncingCloud else { return }
        isSyncingCloud = true
        defer { isSyncingCloud = false }
        var syncProfile = state.profile
        syncProfile?.tailscale = nil // Device-local identity never synced.
        let nextRevision = state.syncRevision + 1
        let payload = CloudSyncPayload(
            revision: nextRevision,
            updatedAt: Date(),
            deviceName: UIDevice.current.name,
            rules: state.rules,
            profile: syncProfile,
            outboundMode: state.outboundMode,
            shareLinks: state.shareLinks,
            secretURLs: state.secretURLs,
            localSources: state.localSources,
            strictDestinations: state.strictDestinations
        )
        do {
            let at = try await cloudSync.push(payload)
            state.syncRevision = nextRevision
            state.lastSyncedAt = at
            persistState()
            refreshCloudAvailabilityText()
        } catch {
            iCloudStatusText = "上传失败：\(error.localizedDescription)"
        }
    }

    func pullFromCloud() async {
        guard !isSyncingCloud else { return }
        isSyncingCloud = true
        defer { isSyncingCloud = false }
        do {
            guard let remote = try await cloudSync.pull() else {
                iCloudStatusText = "云端暂无已同步配置"
                return
            }
            let localTS = state.profile?.tailscale
            var remoteProfile = remote.profile
            remoteProfile?.tailscale = localTS
            if let remoteProfile { state.profile = remoteProfile }
            state.rules = remote.rules
            state.outboundMode = remote.outboundMode
            state.shareLinks = remote.shareLinks
            state.secretURLs = remote.secretURLs
            state.localSources = remote.localSources
            if let remoteStrict = remote.strictDestinations {
                state.strictDestinations = remoteStrict
            }
            state.syncRevision = max(state.syncRevision, remote.revision)
            state.lastSyncedAt = Date()
            registerSubscriptionNames()
            persistAndApplyIfRunning(pushCloud: false)
            refreshCloudAvailabilityText()
        } catch {
            iCloudStatusText = "拉取失败：\(error.localizedDescription)"
        }
    }

    // MARK: - Persistence & Live Apply (Serialized)

    func persistAndApplyIfRunning(pushCloud: Bool) {
        persistState()
        if pushCloud && state.iCloudAutoSync {
            Task { await pushToCloud() }
        }
        if vpnStatus == .connecting || vpnStatus == .reasserting {
            pendingApplyOnConnect = true
        }
        // Always sync NETunnelProviderManager even when stopped so On-Demand starts with the latest config
        // (e.g. newly added strict destinations while disconnected on trusted home Wi-Fi).
        scheduleManagerConfigSync(applyLive: isRunning)
    }

    private func scheduleManagerConfigSync(applyLive: Bool) {
        pendingLiveApply = pendingLiveApply || applyLive
        applyTask?.cancel()
        applyTask = Task {
            await ensureManagerLoaded()
            guard !Task.isCancelled else { return }
            if let manager {
                do {
                    try await saveManagerConfiguration(manager)
                } catch {
                    appendAppLog("saveManagerConfiguration error: \(error.localizedDescription)")
                }
            }
            guard !Task.isCancelled else { return }
            let shouldApply = pendingLiveApply
            pendingLiveApply = false
            guard shouldApply, isRunning else { return }
            var profileToSend = state.profile
            if var ts = profileToSend?.tailscale {
                ts.hostname = Self.sanitizeHostname(ts.hostname)
                profileToSend?.tailscale = ts
            }
            let profileJSON = (profileToSend.flatMap { try? RoutingProfileCoding.encode($0) }) ?? ""
            var mergedSecrets = state.secretURLs
            mergedSecrets.merge(state.localSources) { _, new in new }
            let secretsJSON = (try? String(data: JSONEncoder().encode(mergedSecrets), encoding: .utf8)) ?? "{}"
            let reply = await sendExtensionRequest(.apply(
                shareLinks: state.shareLinks,
                rules: effectiveRulesText(),
                profileJSON: profileJSON,
                secretURLsJSON: secretsJSON,
                strict: state.strictDestinations
            ), timeoutSeconds: 20)
            guard !Task.isCancelled else { return }
            if let reply {
                if !reply.ok {
                    lastError = reply.error ?? "应用配置失败"
                } else {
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
        guard FileManager.default.fileExists(atPath: Self.stateFileURL.path) else {
            stateLoadPendingUnlock = false
            return
        }
        let data: Data
        do {
            data = try Data(contentsOf: Self.stateFileURL)
        } catch {
            // Under iOS prewarming before first unlock, Class C protected files cannot be read yet.
            // Defer state writes until protected data becomes available so we never wipe user config.
            stateLoadPendingUnlock = true
            appendAppLog("loadPersistedState read deferred (protected data locked?): \(error.localizedDescription)")
            return
        }
        stateLoadPendingUnlock = false
        do {
            state = try JSONDecoder().decode(PersistedState.self, from: data)
        } catch {
            // Preserve the unreadable file as `.bak` so user nodes/subscriptions are never silently destroyed.
            let backupURL = Self.stateFileURL.appendingPathExtension("bak")
            try? FileManager.default.removeItem(at: backupURL)
            try? FileManager.default.copyItem(at: Self.stateFileURL, to: backupURL)
            appendAppLog("loadPersistedState decode failed (backed up to .bak): \(error.localizedDescription)")
            lastError = "配置读取异常，已备份原文件"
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

    func persistState() {
        guard !stateLoadPendingUnlock else { return }
        registerSubscriptionNames()
        guard let data = try? JSONEncoder().encode(state) else { return }
        try? FileManager.default.createDirectory(at: IOSAppGroup.containerURL, withIntermediateDirectories: true)
        try? data.write(to: Self.stateFileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        IOSAppGroup.excludeFromBackup(Self.stateFileURL)
    }

    private func ensureDefaultProfileIfNeeded() {
        guard !stateLoadPendingUnlock else { return }
        if state.profile == nil {
            let def = DefaultProfile.make()
            state.profile = def.profile
            if state.rules.isEmpty {
                state.rules = def.rules
            }
            persistState()
        } else if let profile = state.profile {
            let rulesForSplit = state.rules.isEmpty ? "RULE-SET,geosite-ai,\(DefaultProfile.legacyForeignAI)" : state.rules
            if let split = DefaultProfile.splitForeignAI(profile: profile, rules: rulesForSplit) {
                state.profile = split.profile
                if !state.rules.isEmpty {
                    state.rules = split.rules
                }
                persistState()
            }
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
        let intentGen = vpnIntentGeneration
        try? await manager.loadFromPreferences()
        guard !isBusy, vpnIntentGeneration == intentGen else { return }
        let currentStatus = manager.connection.status
        if (currentStatus == .disconnected || currentStatus == .invalid),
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
        if newStatus == .connected {
            lastError = nil
            if prevStatus != .connected {
                lastSampleDate = nil
                lastSampleUpload = 0
                lastSampleDownload = 0
                uploadRateBytesPerSec = 0
                downloadRateBytesPerSec = 0
                proxiesResponse = nil
            }
            if pendingApplyOnConnect {
                pendingApplyOnConnect = false
                scheduleManagerConfigSync(applyLive: true)
            }
            startPolling()
        } else if newStatus == .disconnected || newStatus == .invalid {
            stopPolling()
            testNodesTask?.cancel()
            testNodesTask = nil
            pendingApplyOnConnect = false
            proxiesResponse = nil
            liveConnections = []
            testedDelays = [:]
            tailscaleStatus = nil
            runtimeSnapshot = nil
            ruleProviders = []
            todayTraffic = nil
            uploadRateBytesPerSec = 0
            downloadRateBytesPerSec = 0
            lastSampleDate = nil
            if !isBusy && state.vpnWantedOn {
                Task { @MainActor in
                    await self.reconcileExternalConfigurationChange()
                }
            }
            manager?.connection.fetchLastDisconnectError { [weak self] error in
                Task { @MainActor in
                    guard let self, self.vpnStatus == .disconnected || self.vpnStatus == .invalid else { return }
                    let wasUnexpected = prevStatus == .connected || prevStatus == .connecting || prevStatus == .reasserting
                    if let error {
                        let ns = error as NSError
                        self.appendAppLog("disconnect status=\(newStatus.rawValue) prev=\(prevStatus.rawValue) \(ns.localizedDescription) (\(ns.domain) \(ns.code))")
                        if wasUnexpected && self.state.vpnWantedOn {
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
        isSceneActive = active
        if active {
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

    /// Strict ASCII DNS-label sanitizer matching `core/engine/tailscale.go` (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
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
        return out.isEmpty ? "approute-iphone" : out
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
