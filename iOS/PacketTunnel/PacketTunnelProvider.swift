import Darwin
import Foundation
import Network
import NetworkExtension
import os

#if !APPROUTE_RUST_CORE
private final class ActiveTunnelRegistry: @unchecked Sendable {
    static let shared = ActiveTunnelRegistry()
    private let lock = NSLock()
    private weak var current: PacketTunnelProvider?

    func set(_ provider: PacketTunnelProvider?) {
        lock.lock()
        current = provider
        lock.unlock()
    }

    func clearIfCurrent(_ provider: PacketTunnelProvider) {
        lock.lock()
        if current === provider {
            current = nil
        }
        lock.unlock()
    }

    func get() -> PacketTunnelProvider? {
        lock.lock()
        let p = current
        lock.unlock()
        return p
    }
}

private let tunWriteBatchCallback: AppRouteCoreTUNWriteBatchHandler = { packed, totalLen in
    guard let packed, totalLen > 0 else { return }
    guard let provider = ActiveTunnelRegistry.shared.get() else { return }
    let buffer = UnsafeBufferPointer(start: packed, count: Int(totalLen))
    provider.handleOutboundBatch(buffer)
}

/// iOS PacketTunnel Network Extension hosting AppRoute's V2 core, gVisor netstack, Fake-IP/Smart DNS,
/// and built-in Tailscale (+ MagicDNS) inside one unified VPN tunnel.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private struct MutableState {
        var stopping = false
        var coreGeneration: UInt64 = 0
        var lastInterfaceName: String = ""
        var lastInterfaceKind: String = ""
        var lastInterfaceAddrs: String = ""
        var lastAppliedDefaultIface: String? = nil
        var lastSystemDNSLog: String = ""
        var pressure = IOSMemoryPressureGate()
        var lastWasOnline: Bool = true
        var hasBaselinePath: Bool = false
        var didSleep: Bool = false
    }

    private let logger = Logger(subsystem: AppIdentifiers.iosAppBundleID, category: "PacketTunnel")
    /// Dedicated lifecycle queue (never blocked by slow IPC like 12s diagnose or 20s subscription refresh).
    private let workQueue = DispatchQueue(label: "\(AppIdentifiers.iosAppBundleID).tunnel.work", qos: .userInitiated, autoreleaseFrequency: .workItem)
    /// Concurrent queue for handleAppMessage so slow IPC never starves stopTunnel / sleep / wake.
    private let ipcQueue = DispatchQueue(label: "\(AppIdentifiers.iosAppBundleID).tunnel.ipc", qos: .userInitiated, attributes: .concurrent, autoreleaseFrequency: .workItem)
    /// Dedicated high-priority queue for memory-pressure callbacks so FreeOSMemory runs immediately.
    private let memoryQueue = DispatchQueue(label: "\(AppIdentifiers.iosAppBundleID).tunnel.mem", qos: .userInteractive, autoreleaseFrequency: .workItem)
    private let monitorQueue = DispatchQueue(label: "\(AppIdentifiers.iosAppBundleID).tunnel.netmon", qos: .utility, autoreleaseFrequency: .workItem)
    private let memorySampler = IOSMemorySampler()
    private let stateLock = OSAllocatedUnfairLock(initialState: MutableState())
    private let resourceLock = NSLock()
    private let applyLock = NSLock()

    private var pathMonitor: NWPathMonitor?
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var inboundScratch = Data(capacity: 64 * 1024)
    private let logLock = NSLock()
    private let logDateFormatter = ISO8601DateFormatter()
    private let maxLogBytes: UInt64 = 256 * 1024
    private let tunnelLogURL = IOSAppGroup.containerURL
        .appendingPathComponent("Library/Caches", isDirectory: true)
        .appendingPathComponent("tunnel.log")

    private var isStopping: Bool {
        stateLock.withLock { $0.stopping }
    }

    private func writeLog(_ line: String) {
        logger.notice("\(line, privacy: .public)")
        logLock.lock()
        defer { logLock.unlock() }
        let ts = logDateFormatter.string(from: Date())
        let entry = "[\(ts)] \(line)\n"
        let dir = tunnelLogURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let attrs = try? FileManager.default.attributesOfItem(atPath: tunnelLogURL.path),
           let size = attrs[.size] as? UInt64, size > maxLogBytes {
            // Keep the newest tail (~64 KiB) so long-running sessions never grow unboundedly.
            if let existing = try? Data(contentsOf: tunnelLogURL), existing.count > 64 * 1024 {
                try? existing.suffix(64 * 1024).write(to: tunnelLogURL, options: .atomic)
            }
        }
        if let fh = try? FileHandle(forWritingTo: tunnelLogURL) {
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: Data(entry.utf8))
            try? fh.close()
        } else {
            try? Data(entry.utf8).write(to: tunnelLogURL, options: .atomic)
        }
    }

    private func claimGeneration(_ gen: UInt64) -> Bool {
        stateLock.withLock { state in
            if state.coreGeneration == gen {
                state.coreGeneration = 0
                return true
            }
            return false
        }
    }

    /// Purely event-driven memory protection: zero periodic timers during standby so the iPhone CPU sleeps cleanly.
    private func startMemoryGuard() {
        stopMemoryGuard()
        let mp = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: memoryQueue)
        mp.setEventHandler { [weak self] in
            guard let self, !self.isStopping else { return }
            let critical = self.resourceLock.withLock {
                self.memoryPressureSource?.data.contains(.critical) == true
            }
            let before = self.memorySampler.current()
            let start = ContinuousClock.now
            let run = self.stateLock.withLock { state in
                !state.stopping && state.pressure.admit(now: start, critical: critical, available: before.availableBytes)
            }
            guard run else { return }
            let counters = Self.takeCString(AppRouteCoreRelieveMemoryPressure()) ?? "no counters"
            let elapsed = start.duration(to: .now).components
            let ms = elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000
            let after = self.memorySampler.current()
            let level = critical ? "critical" : "warning"
            self.writeLog("MEMORY_PRESSURE freed phys=\(IOSByteFormat.megabytes(after.physFootprintBytes)) avail=\(IOSByteFormat.megabytes(after.availableBytes)) before=\(IOSByteFormat.megabytes(before.physFootprintBytes)) level=\(level) elapsed=\(ms)ms \(counters)")
        }
        var installed = false
        resourceLock.lock()
        if !isStopping {
            memoryPressureSource = mp
            installed = true
        }
        resourceLock.unlock()
        if installed {
            mp.resume()
        } else {
            mp.cancel()
            mp.resume()
        }
    }

    private func stopMemoryGuard() {
        resourceLock.lock()
        let mp = memoryPressureSource
        memoryPressureSource = nil
        resourceLock.unlock()
        mp?.cancel()
    }

    private func cleanupAfterFailedStart() {
        stopMemoryGuard()
        stopPathMonitor()
        ActiveTunnelRegistry.shared.clearIfCurrent(self)
    }

    override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping @Sendable (Error?) -> Void) {
        let gen = AppRouteCoreReserveGeneration()
        stateLock.withLock {
            $0.stopping = false
            $0.coreGeneration = gen
            $0.lastInterfaceName = ""
            $0.lastInterfaceKind = ""
            $0.lastInterfaceAddrs = ""
            $0.lastAppliedDefaultIface = nil
            $0.lastSystemDNSLog = ""
            $0.pressure = IOSMemoryPressureGate()
            $0.lastWasOnline = true
            $0.hasBaselinePath = false
            $0.didSleep = false
        }
        ActiveTunnelRegistry.shared.set(self)
        let bootMem = memorySampler.current()
        writeLog("startTunnel begin phys=\(IOSByteFormat.megabytes(bootMem.physFootprintBytes)) avail=\(IOSByteFormat.megabytes(bootMem.availableBytes))")

        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration ?? [:]

        let shareLinks = (cfg[CoreConfigurationKey.shareLinks] as? String) ?? ""
        let rules = (cfg[CoreConfigurationKey.rules] as? String) ?? "MATCH,节点选择"
        let profile = (cfg[CoreConfigurationKey.profile] as? String) ?? ""
        let secretURLsJSON = Self.mergedSecretsJSON(cfg: cfg)
        let controllerPort = (cfg[CoreConfigurationKey.controllerPort] as? Int) ?? IOSTunnelDefaults.controllerPort
        let controllerSecret = (cfg[CoreConfigurationKey.controllerSecret] as? String) ?? ""
        let fakeIPRange = (cfg[CoreConfigurationKey.fakeIPRange] as? String) ?? CoreDefaults.fakeIPRange
        let useFakeIP = (cfg[IOSProviderKey.fakeIP] as? Bool) ?? true
        let filterAAAA = (cfg[IOSProviderKey.filterAAAA] as? Bool) ?? true
        let rawMemLimit = (cfg[IOSProviderKey.memLimitMiB] as? Int) ?? 22
        let memLimitMiB = min(max(rawMemLimit, IOSMobileTuningBounds.memLimitRange.lowerBound), IOSMobileTuningBounds.memLimitRange.upperBound)
        let rawGOGC = (cfg[IOSProviderKey.gogc] as? Int) ?? 45
        let gogc = min(max(rawGOGC, IOSMobileTuningBounds.gogcRange.lowerBound), IOSMobileTuningBounds.gogcRange.upperBound)
        let rawKeepAlive = (cfg[IOSProviderKey.keepAliveIdleSec] as? Int) ?? 600
        let keepAliveIdle = min(max(rawKeepAlive, IOSMobileTuningBounds.keepAliveRange.lowerBound), IOSMobileTuningBounds.keepAliveRange.upperBound)
        let strictDomains = (cfg[IOSProviderKey.strictDomains] as? [String]) ?? []
        let strictCIDRs = (cfg[IOSProviderKey.strictCIDRs] as? [String]) ?? []

        // 1. Apply mobile memory/GC & keepalive tuning before core boot to stay safely under 50 MiB Jetsam limit.
        AppRouteCoreSetMobileTuning(Int32(memLimitMiB), Int32(gogc), Int32(keepAliveIdle))

        // 2. Setup core home directory (excluded from iCloud/iTunes backup) and Go crash log inside App Group.
        signal(SIGPIPE, SIG_IGN)
        let homeURL = IOSAppGroup.coreHomeURL
        try? FileManager.default.createDirectory(at: homeURL, withIntermediateDirectories: true)
        IOSAppGroup.excludeFromBackup(homeURL)
        try? FileManager.default.createDirectory(at: IOSAppGroup.crashLogURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let prevCrash = AppRouteCoreSetupCrashLog(IOSAppGroup.crashLogURL.path)
        if prevCrash > 0 {
            writeLog("Core crashed previously at unix=\(prevCrash)")
        }

        // 3. Configure system DNS (read from iOS libresolv BEFORE our tunnel DNS replaces it) and strict destinations.
        refreshSystemDNS(fallbackIfEmpty: true, reason: "boot")
        let strict = IOSStrictDestinations(domains: strictDomains, cidrs: strictCIDRs)
        guard let json = Self.strictJSON(strict),
              Self.takeCString(AppRouteCoreSetStrictDestinations(json)) == nil else {
            writeLog("startTunnel failed: invalid strict destinations")
            AppRouteCoreCancelGeneration(gen)
            _ = claimGeneration(gen)
            cleanupAfterFailedStart()
            completionHandler(Self.makeError("严格目的地无效，请检查网段设置"))
            return
        }
        Self.freeCString(AppRouteCoreSetEnhancedMode(useFakeIP ? 1 : 0, fakeIPRange))

        // 4. Start network monitor first and wait briefly on workQueue so DefaultOutboundInterface is
        //    bound before AppRouteCoreStartOwned runs (and before setTunnelNetworkSettings hijacks routes).
        let baselineReady = DispatchSemaphore(value: 0)
        startPathMonitor(initialReady: baselineReady)

        workQueue.async { [weak self] in
            guard let self else {
                completionHandler(nil)
                return
            }
            _ = baselineReady.wait(timeout: .now() + .milliseconds(300))

            if self.isStopping {
                AppRouteCoreCancelGeneration(gen)
                _ = self.claimGeneration(gen)
                self.cleanupAfterFailedStart()
                completionHandler(Self.makeError("隧道已取消启动"))
                return
            }

            // 5. Boot Go core and gVisor TUN stack BEFORE setTunnelNetworkSettings so any uncached
            //    rule-set downloads during start use the real physical network instead of blackholing
            //    into an unread utun interface.
            let snapshotDir = Bundle.main.resourceURL?.appendingPathComponent("RuleSets").path ?? ""
            if let errPtr = AppRouteCoreStartOwned(
                gen,
                homeURL.path,
                shareLinks,
                rules,
                profile,
                snapshotDir,
                secretURLsJSON,
                Int32(controllerPort),
                controllerSecret
            ) {
                let message = Self.takeCString(errPtr) ?? "内核启动失败"
                self.writeLog("AppRouteCoreStartOwned failed: \(message)")
                AppRouteCoreCancelGeneration(gen)
                _ = self.claimGeneration(gen)
                self.cleanupAfterFailedStart()
                completionHandler(Self.makeError(message))
                return
            }

            if self.isStopping {
                if self.claimGeneration(gen) {
                    AppRouteCoreStopOwned(gen)
                }
                self.cleanupAfterFailedStart()
                completionHandler(Self.makeError("隧道已取消启动"))
                return
            }

            let initialOnline = self.stateLock.withLock { $0.lastWasOnline }
            if !initialOnline {
                Self.freeCString(AppRouteCoreNetworkEvent(1, 0))
            }

            // Release temporary rule-set parse allocations back to iOS immediately after boot.
            let bootCounters = Self.takeCString(AppRouteCoreRelieveMemoryPressure()) ?? "no counters"
            let postCoreMem = self.memorySampler.current()
            self.writeLog("core started phys=\(IOSByteFormat.megabytes(postCoreMem.physFootprintBytes)) peak=\(IOSByteFormat.megabytes(postCoreMem.peakFootprintBytes)) \(bootCounters)")

            if let tunErrPtr = AppRouteCoreTUNStart(
                Int32(IOSTunnelDefaults.mtu),
                IOSTunnelDefaults.tunnelDNSv4,
                IOSTunnelDefaults.tunnelDNSv6,
                useFakeIP ? 1 : 0,
                filterAAAA ? 1 : 0,
                tunWriteBatchCallback
            ) {
                let message = Self.takeCString(tunErrPtr) ?? "TUN 协议栈启动失败"
                self.writeLog("AppRouteCoreTUNStart failed: \(message)")
                if self.claimGeneration(gen) {
                    AppRouteCoreStopOwned(gen)
                }
                self.cleanupAfterFailedStart()
                completionHandler(Self.makeError(message))
                return
            }

            if self.isStopping {
                if self.claimGeneration(gen) {
                    AppRouteCoreStopOwned(gen)
                    AppRouteCoreTUNStop()
                }
                self.cleanupAfterFailedStart()
                completionHandler(Self.makeError("隧道已取消启动"))
                return
            }

            // 6. Install tunnel network settings (routes, explicit LAN exclusions, unified DNS).
            let settings = self.buildTunnelSettings()
            self.setTunnelNetworkSettings(settings) { [weak self] settingsErr in
                guard let self else {
                    completionHandler(nil)
                    return
                }
                self.workQueue.async {
                    if let settingsErr {
                        self.writeLog("setTunnelNetworkSettings failed: \(settingsErr.localizedDescription)")
                        if self.claimGeneration(gen) {
                            AppRouteCoreStopOwned(gen)
                            AppRouteCoreTUNStop()
                        }
                        self.cleanupAfterFailedStart()
                        completionHandler(settingsErr)
                        return
                    }
                    if self.isStopping {
                        if self.claimGeneration(gen) {
                            AppRouteCoreStopOwned(gen)
                            AppRouteCoreTUNStop()
                        }
                        self.cleanupAfterFailedStart()
                        completionHandler(Self.makeError("隧道已取消启动"))
                        return
                    }

                    let iface = self.stateLock.withLock { $0.lastInterfaceName }
                    let mem = self.memorySampler.current()
                    self.writeLog("PacketTunnel ready phys=\(IOSByteFormat.megabytes(mem.physFootprintBytes)) peak=\(IOSByteFormat.megabytes(mem.peakFootprintBytes)) avail=\(IOSByteFormat.megabytes(mem.availableBytes)) iface=\(iface) mtu=\(IOSTunnelDefaults.mtu)")
                    self.startMemoryGuard()
                    self.beginReadingPackets()
                    completionHandler(nil)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        let stopBegan = CFAbsoluteTimeGetCurrent()
        let mem = memorySampler.current()
        writeLog("stopTunnel begin reason=\(reason.rawValue) phys=\(IOSByteFormat.megabytes(mem.physFootprintBytes)) peak=\(IOSByteFormat.megabytes(mem.peakFootprintBytes))")
        let (gen, pressure) = stateLock.withLock { state in
            state.stopping = true
            return (state.coreGeneration, state.pressure)
        }
        // Cancel any in-flight AppRouteCoreStartOwned synchronously so workQueue drains immediately.
        if gen != 0 {
            AppRouteCoreCancelGeneration(gen)
        }
        stopMemoryGuard()
        stopPathMonitor()
        ActiveTunnelRegistry.shared.clearIfCurrent(self)
        workQueue.async {
            let ownedGen = self.stateLock.withLock { state -> UInt64 in
                let g = state.coreGeneration
                state.coreGeneration = 0
                return g
            }
            if ownedGen != 0 {
                // Stop the core FIRST so theConns.CloseAll() closes all remote sockets and unblocks
                // half-closed or write-stalled TCP relays before AppRouteCoreTUNStop() drains gVisor.
                AppRouteCoreStopOwned(ownedGen)
                AppRouteCoreTUNStop()
            }
            AppRouteCoreFreeOSMemory()
            let elapsedMs = Int((CFAbsoluteTimeGetCurrent() - stopBegan) * 1000)
            self.writeLog("stopTunnel done reason=\(reason.rawValue) elapsed=\(elapsedMs)ms pressureGC=\(pressure.runs) suppressed=\(pressure.skipped)")
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping @Sendable () -> Void) {
        workQueue.async {
            guard !self.isStopping else {
                completionHandler()
                return
            }
            self.stateLock.withLock { $0.didSleep = true }
            Self.freeCString(AppRouteCoreNetworkEvent(2, 0))
            AppRouteCoreFreeOSMemory()
            completionHandler()
        }
    }

    override func wake() {
        workQueue.async {
            guard !self.isStopping else { return }
            let shouldWake = self.stateLock.withLock { state -> Bool in
                let wasAsleep = state.didSleep
                state.didSleep = false
                return wasAsleep && state.lastWasOnline
            }
            if shouldWake {
                Self.freeCString(AppRouteCoreNetworkEvent(0, 0))
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {
        guard let completionHandler else { return }
        ipcQueue.async { [weak self] in
            guard let self, !self.isStopping else {
                completionHandler(nil)
                return
            }
            let reply = self.processAppMessage(messageData)
            let encoded = try? JSONEncoder().encode(reply)
            completionHandler(encoded)
        }
    }

    // MARK: - Packet I/O (Batched)

    private static let afInetNumber = NSNumber(value: AF_INET)
    private static let afInet6Number = NSNumber(value: AF_INET6)

    private func beginReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            autoreleasepool {
                guard let self, !self.isStopping else { return }
                if !packets.isEmpty {
                    var totalBytes = 0
                    for pkt in packets where !pkt.isEmpty {
                        totalBytes += 5 + pkt.count
                    }
                    if totalBytes > 0 {
                        if self.inboundScratch.count > 256 * 1024 {
                            self.inboundScratch = Data(capacity: max(64 * 1024, totalBytes))
                        } else {
                            self.inboundScratch.removeAll(keepingCapacity: true)
                            self.inboundScratch.reserveCapacity(totalBytes)
                        }
                        for idx in packets.indices {
                            let pkt = packets[idx]
                            guard !pkt.isEmpty else { continue }
                            let af = protocols[idx].int32Value
                            let proto: UInt8 = (af == AF_INET6) ? 6 : 4
                            self.inboundScratch.append(proto)
                            var lenLE = UInt32(pkt.count).littleEndian
                            withUnsafeBytes(of: &lenLE) { self.inboundScratch.append(contentsOf: $0) }
                            self.inboundScratch.append(pkt)
                        }
                        self.inboundScratch.withUnsafeBytes { raw in
                            if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                                AppRouteCoreTUNInjectBatch(base, Int32(raw.count))
                            }
                        }
                    }
                }
                self.beginReadingPackets()
            }
        }
    }

    func handleOutboundBatch(_ packed: UnsafeBufferPointer<UInt8>) {
        guard !isStopping else { return }
        // CRITICAL: this callback runs on a Go OS thread (cgo), which has NO draining ObjC autorelease pool.
        // Without `autoreleasepool`, every bridged NSData/NSArray passed to `packetFlow.writePackets` leaks
        // until iOS Jetsam kills the extension at 50 MiB.
        autoreleasepool {
            var packets: [Data] = []
            var protocols: [NSNumber] = []
            packets.reserveCapacity(16)
            protocols.reserveCapacity(16)

            var off = 0
            let count = packed.count
            while off + 5 <= count {
                let proto = packed[off]
                let b0 = UInt32(packed[off + 1])
                let b1 = UInt32(packed[off + 2]) << 8
                let b2 = UInt32(packed[off + 3]) << 16
                let b3 = UInt32(packed[off + 4]) << 24
                let pktLen = Int(b0 | b1 | b2 | b3)
                off += 5
                guard pktLen > 0, off + pktLen <= count else { break }
                if let base = packed.baseAddress {
                    packets.append(Data(bytes: base.advanced(by: off), count: pktLen))
                    protocols.append(proto == 6 ? Self.afInet6Number : Self.afInetNumber)
                }
                off += pktLen
            }
            if !packets.isEmpty {
                packetFlow.writePackets(packets, withProtocols: protocols)
            }
        }
    }

    // MARK: - Tunnel Network Settings & Path Monitoring



    /// Seeds the fallback UDP system DNS server list via libresolv (stripping our own tunnel DNS and loopback).
    /// Once the tunnel is active on iOS, primary Kind==System lookups run per-interface through mDNSResponder
    /// (DNSServiceQueryRecord bound to DefaultOutboundInterface), so this list only serves as a fallback when
    /// no physical interface is bound. Only logs when the effective result changes to avoid log spam.
    private func refreshSystemDNS(fallbackIfEmpty: Bool, reason: String) {
        var buf = [CChar](repeating: 0, count: 512)
        let found = approute_ios_system_dns(&buf, buf.count)
        var servers: [String] = []
        if found > 0 {
            let text = String(decoding: buf.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
            servers = text.split(separator: ",").map(String.init).filter { !$0.isEmpty }
        }
        let summary: String
        if servers.isEmpty {
            if !fallbackIfEmpty {
                return
            }
            servers = ["119.29.29.29", "223.5.5.5", "2400:3200::1"]
            summary = "found=0, fallback=\(servers.joined(separator: ","))"
        } else {
            summary = "found=\(servers.count) servers=\(servers.joined(separator: ","))"
        }
        let shouldLog = stateLock.withLock { state -> Bool in
            if state.lastSystemDNSLog == summary {
                return false
            }
            state.lastSystemDNSLog = summary
            return true
        }
        if shouldLog {
            writeLog("systemDNS(\(reason)) \(summary)")
        }
        if let data = try? JSONEncoder().encode(servers), let json = String(data: data, encoding: .utf8) {
            Self.freeCString(AppRouteCoreSetSystemDNS(json))
        }
    }

    private func startPathMonitor(initialReady: DispatchSemaphore? = nil) {
        stopPathMonitor()
        let monitor = NWPathMonitor()
        let signaled = OSAllocatedUnfairLock(initialState: false)
        monitor.pathUpdateHandler = { [weak self] path in
            defer {
                if let initialReady {
                    let shouldSignal = signaled.withLock { done -> Bool in
                        if done { return false }
                        done = true
                        return true
                    }
                    if shouldSignal {
                        initialReady.signal()
                    }
                }
            }
            guard let self, !self.isStopping else { return }
            let online = (path.status == .satisfied)
            let picked = Self.selectPhysicalInterface(from: path)
            let addrFingerprint = (online && !picked.name.isEmpty) ? Self.interfaceAddressFingerprint(for: picked.name) : ""

            enum Transition {
                case none
                case offline
                case onlineMajor
                case onlineSame
            }

            let (transition, isFirstPath) = self.stateLock.withLock { state -> (Transition, Bool) in
                let prevOnline = state.lastWasOnline
                let prevIface = state.lastInterfaceName
                let prevKind = state.lastInterfaceKind
                let prevAddrs = state.lastInterfaceAddrs
                let isFirst = !state.hasBaselinePath
                state.hasBaselinePath = true

                if !online || picked.name.isEmpty {
                    // Keep lastInterfaceName/Kind/Addrs so a brief blip on the same Wi-Fi/cellular link recovers as
                    // `.onlineSame` instead of triggering `.onlineMajor` (CloseAll); outbound binding is still cleared below.
                    state.lastWasOnline = false
                    return ((!isFirst && prevOnline) ? .offline : .none, isFirst)
                }

                let ifaceChanged = (picked.name != prevIface || picked.kind != prevKind)
                let addrsChanged = !addrFingerprint.isEmpty && !prevAddrs.isEmpty && (addrFingerprint != prevAddrs)
                let changed = ifaceChanged || addrsChanged
                state.lastInterfaceName = picked.name
                state.lastInterfaceKind = picked.kind
                if ifaceChanged || !addrFingerprint.isEmpty {
                    state.lastInterfaceAddrs = addrFingerprint
                }
                state.lastWasOnline = true
                if isFirst {
                    return (.none, true)
                }
                if !prevOnline {
                    state.didSleep = false
                    return (changed ? .onlineMajor : .onlineSame, false)
                }
                if changed {
                    state.didSleep = false
                    return (.onlineMajor, false)
                }
                return (.none, false)
            }

            let desiredDefaultIface = (!online || picked.name.isEmpty) ? "" : picked.name
            let shouldUpdateDefaultIface = self.stateLock.withLock { state -> Bool in
                if state.lastAppliedDefaultIface == desiredDefaultIface {
                    return false
                }
                state.lastAppliedDefaultIface = desiredDefaultIface
                return true
            }
            if shouldUpdateDefaultIface {
                AppRouteCoreSetDefaultInterface(desiredDefaultIface)
            }
            if online && picked.kind == "wifi" && (isFirstPath || transition != .none) {
                Task { await IOSWiFiHistory.recordCurrent() }
            }

            switch transition {
            case .none:
                break
            case .offline:
                self.writeLog("path offline")
                Self.freeCString(AppRouteCoreNetworkEvent(1, 0))
            case .onlineMajor:
                let changeStart = ContinuousClock.now
                // Update fallback UDP list only on major switches; live System DNS uses per-interface mDNSResponder.
                if !isFirstPath {
                    self.refreshSystemDNS(fallbackIfEmpty: true, reason: "major:\(picked.name)")
                }
                // ChangeMajor (3) resets interface-bound QUIC/Hysteria2/TUIC sessions, UDP associations, and DNS cache immediately.
                // The core reports only aggregate counts. Measure reset work, not end-to-end reachability.
                let summary = Self.takeCString(AppRouteCoreNetworkEvent(0, 3)) ?? "no stats"
                let elapsed = changeStart.duration(to: .now).components
                let ms = elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000
                self.writeLog("path major iface=\(picked.name) kind=\(picked.kind) reset=\(ms)ms \(summary)")
            case .onlineSame:
                self.writeLog("path recovered iface=\(picked.name) kind=\(picked.kind)")
                Self.freeCString(AppRouteCoreNetworkEvent(0, 0))
            }
        }
        var installed = false
        resourceLock.lock()
        if !isStopping {
            pathMonitor = monitor
            installed = true
        }
        resourceLock.unlock()
        if installed {
            monitor.start(queue: monitorQueue)
        } else {
            monitor.cancel()
            initialReady?.signal()
        }
    }

    private func stopPathMonitor() {
        resourceLock.lock()
        let monitor = pathMonitor
        pathMonitor = nil
        resourceLock.unlock()
        monitor?.cancel()
    }

    // MARK: - AppMessage IPC

    private func processAppMessage(_ data: Data) -> IOSExtensionReply {
        guard let request = try? JSONDecoder().decode(IOSExtensionRequest.self, from: data) else {
            return .failure("无法解析控制请求")
        }
        switch request {
        case .status:
            let json = Self.takeCString(AppRouteCoreStatus())
            return .success(json: json, runtime: collectRuntimeSnapshot())

        case .runtimeStats:
            return .success(runtime: collectRuntimeSnapshot())

        case .apply(let shareLinks, let rules, let profileJSON, let secretURLsJSON, let strict):
            applyLock.lock()
            defer { applyLock.unlock() }
            guard let strictJSON = Self.strictJSON(strict) else {
                return .failure("无法编码严格目的地")
            }
            var resultPtr: UnsafeMutablePointer<CChar>?
            if let errPtr = AppRouteCoreApplyMobile(shareLinks, rules, profileJSON, secretURLsJSON, strictJSON, &resultPtr) {
                Self.freeCString(resultPtr)
                return .failure(Self.takeCString(errPtr) ?? "应用配置失败")
            }
            return .success(json: Self.takeCString(resultPtr))

        case .tailscaleStatus:
            return .success(json: Self.takeCString(AppRouteCoreTailscaleStatus()))

        case .tailscaleLogin:
            if let errPtr = AppRouteCoreTailscaleLogin() {
                return .failure(Self.takeCString(errPtr) ?? "Tailscale 登录失败")
            }
            return .success(json: Self.takeCString(AppRouteCoreTailscaleStatus()))

        case .tailscaleLogout:
            if let errPtr = AppRouteCoreTailscaleLogout() {
                return .failure(Self.takeCString(errPtr) ?? "Tailscale 退出失败")
            }
            return .success(json: Self.takeCString(AppRouteCoreTailscaleStatus()))

        case .tailscaleReconnect:
            if let errPtr = AppRouteCoreTailscaleReconnect() {
                return .failure(Self.takeCString(errPtr) ?? "Tailscale 重连失败")
            }
            return .success(json: Self.takeCString(AppRouteCoreTailscaleStatus()))

        case .refreshSubscription(let id):
            if let errPtr = AppRouteCoreRefreshSubscription(id) {
                return .failure(Self.takeCString(errPtr) ?? "订阅更新失败")
            }
            return .success(json: Self.takeCString(AppRouteCoreStatus()))

        case .previewRoute(let host, let port, let network):
            var resultPtr: UnsafeMutablePointer<CChar>?
            if let errPtr = AppRouteCorePreviewRoute(host, Int32(port), network, "iOS", "", "", 0, &resultPtr) {
                Self.freeCString(resultPtr)
                return .failure(Self.takeCString(errPtr) ?? "路由试算失败")
            }
            return .success(json: Self.takeCString(resultPtr))

        case .diagnose(let host, let port):
            var resultPtr: UnsafeMutablePointer<CChar>?
            if let errPtr = AppRouteCoreDiagnose(host, Int32(port), "iOS", "", "", 0, 12000, &resultPtr) {
                Self.freeCString(resultPtr)
                return .failure(Self.takeCString(errPtr) ?? "诊断失败")
            }
            return .success(json: Self.takeCString(resultPtr))

        case .freeMemory:
            AppRouteCoreFreeOSMemory()
            return .success(runtime: collectRuntimeSnapshot())
        }
    }

    private func collectRuntimeSnapshot() -> IOSRuntimeSnapshot {
        let mem = memorySampler.current()
        struct GoStats: Decodable {
            struct TunStats: Decodable {
                var packetsIn: UInt64
                var packetsOut: UInt64
                var activeTCP: Int64
                var activeUDP: Int64
                var dnsQueries: UInt64
            }
            var heapAllocBytes: UInt64
            var heapInuseBytes: UInt64
            var sysBytes: UInt64
            var numGC: UInt32
            var goroutines: Int
            var activeConns: Int64
            var uploadTotal: Int64
            var downloadTotal: Int64
            var memoryLimitMiB: Int64
            var defaultIface: String?
            var tun: TunStats?
        }

        var goStats: GoStats?
        if let raw = Self.takeCString(AppRouteCoreMobileRuntimeStats()),
           let data = raw.data(using: .utf8) {
            goStats = try? JSONDecoder().decode(GoStats.self, from: data)
        }
        let fallbackIface = stateLock.withLock { $0.lastInterfaceName }
        return IOSRuntimeSnapshot(
            physFootprintBytes: mem.physFootprintBytes,
            peakFootprintBytes: mem.peakFootprintBytes,
            residentBytes: mem.residentBytes,
            goHeapAllocBytes: goStats?.heapAllocBytes ?? 0,
            goHeapInuseBytes: goStats?.heapInuseBytes ?? 0,
            goSysBytes: goStats?.sysBytes ?? 0,
            goNumGC: goStats?.numGC ?? 0,
            goGoroutines: goStats?.goroutines ?? 0,
            activeConns: goStats?.activeConns ?? 0,
            uploadTotal: goStats?.uploadTotal ?? 0,
            downloadTotal: goStats?.downloadTotal ?? 0,
            memoryLimitMiB: goStats?.memoryLimitMiB ?? 0,
            defaultIface: goStats?.defaultIface ?? (fallbackIface.isEmpty ? nil : fallbackIface),
            packetsIn: goStats?.tun?.packetsIn ?? 0,
            packetsOut: goStats?.tun?.packetsOut ?? 0,
            activeTCP: goStats?.tun?.activeTCP ?? 0,
            activeUDP: goStats?.tun?.activeUDP ?? 0,
            dnsQueries: goStats?.tun?.dnsQueries ?? 0,
            sampledAt: Date()
        )
    }

    // MARK: - Helpers

    private static func strictJSON(_ strict: IOSStrictDestinations) -> String? {
        guard let data = try? JSONEncoder().encode(strict) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func mergedSecretsJSON(cfg: [String: Any]) -> String {
        var merged: [String: String] = [:]
        if let urls = cfg[CoreConfigurationKey.secretURLs] as? [String: String] {
            merged.merge(urls) { _, new in new }
        }
        if let locals = cfg[CoreConfigurationKey.localSources] as? [String: String] {
            merged.merge(locals) { _, new in new }
        }
        guard !merged.isEmpty,
              let data = try? JSONEncoder().encode(merged),
              let json = String(data: data, encoding: .utf8)
        else { return "{}" }
        return json
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let ptr else { return nil }
        defer { AppRouteCoreFree(ptr) }
        return String(cString: ptr)
    }

    private static func freeCString(_ ptr: UnsafeMutablePointer<CChar>?) {
        guard let ptr else { return }
        AppRouteCoreFree(ptr)
    }

    private static func makeError(_ message: String) -> NSError {
        NSError(domain: AppIdentifiers.iosTunnelBundleID, code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
#endif

extension PacketTunnelProvider {
    /// Returns a stable sorted fingerprint of non-link-local IPv4 addresses and IPv6 /64 prefixes
    /// assigned to `interfaceName`, so Wi-Fi A -> Wi-Fi B roams (same `en0`, new subnet) trigger a
    /// major network change without false triggers on RFC 4941 temporary IPv6 address rotation.
    static func interfaceAddressFingerprint(for interfaceName: String) -> String {
        guard !interfaceName.isEmpty else { return "" }
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return "" }
        defer { freeifaddrs(first) }

        var tokens = Set<String>()
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let namePtr = current.pointee.ifa_name,
                  String(cString: namePtr) == interfaceName,
                  let sa = current.pointee.ifa_addr
            else { continue }

            let family = Int32(sa.pointee.sa_family)
            if family == AF_INET {
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var hostBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &hostBuf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(decoding: hostBuf.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
                    if !ip.hasPrefix("169.254.") {
                        tokens.insert("4:\(ip)")
                    }
                }
            } else if family == AF_INET6 {
                var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                // Skip link-local (fe80::/10) and loopback (::1); hash only the /64 prefix.
                let prefixBytes = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0.prefix(8)) }
                if prefixBytes.count == 8 {
                    let isLinkLocal = prefixBytes[0] == 0xfe && (prefixBytes[1] & 0xc0) == 0x80
                    let isAllZero = prefixBytes.allSatisfy { $0 == 0 }
                    if !isLinkLocal && !isAllZero {
                        let hex = prefixBytes.map { String(format: "%02x", $0) }.joined()
                        tokens.insert("6:\(hex)")
                    }
                }
            }
        }
        return tokens.sorted().joined(separator: ",")
    }

    static func selectPhysicalInterface(from path: NWPath) -> (name: String, kind: String) {
        let excludedPrefixes = ["utun", "lo", "awdl", "llw", "ipsec", "ap", "bridge", "anpi"]
        let candidates = path.availableInterfaces.filter { iface in
            let n = iface.name
            guard !excludedPrefixes.contains(where: { n.hasPrefix($0) }) else { return false }
            return iface.type == .wifi || iface.type == .wiredEthernet || iface.type == .cellular
        }
        if let picked = candidates.first(where: { path.usesInterfaceType($0.type) }) ?? candidates.first {
            let kind: String
            switch picked.type {
            case .wifi: kind = "wifi"
            case .wiredEthernet: kind = "ethernet"
            case .cellular: kind = "cellular"
            default: kind = "other"
            }
            return (picked.name, kind)
        }
        return ("", "")
    }


    func buildTunnelSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: IOSTunnelDefaults.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: IOSTunnelDefaults.mtu)

        let ipv4 = NEIPv4Settings(
            addresses: [IOSTunnelDefaults.tunnelIPv4],
            subnetMasks: [IOSTunnelDefaults.tunnelIPv4Mask]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Explicit LAN/link-local/multicast exclusions; keeps 100.64.0.0/10 (Tailscale) and 198.18.0.0/16 (Fake-IP) inside the tunnel.
        // Loopback (127.0.0.0/8) is never routed through utun and is rejected by NetworkExtension validation.
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
            NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255"),
        ]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [IOSTunnelDefaults.tunnelIPv6],
            networkPrefixLengths: [NSNumber(value: IOSTunnelDefaults.tunnelIPv6Prefix)]
        )
        ipv6.includedRoutes = [NEIPv6Route.default()]
        // Keep fd7a:115c:a1e0::/48 (Tailscale IPv6) inside the tunnel; exclude link-local and multicast.
        // Loopback (::1/128) is never routed through utun and is rejected by NetworkExtension validation.
        ipv6.excludedRoutes = [
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
        ]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: [IOSTunnelDefaults.tunnelDNSv4, IOSTunnelDefaults.tunnelDNSv6])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        return settings
    }
}
