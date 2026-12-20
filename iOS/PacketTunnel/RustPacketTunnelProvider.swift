#if APPROUTE_RUST_CORE
import Darwin
import Foundation
import Network
import NetworkExtension

// Never log user traffic, interface addresses, node names, profiles or
// subscription URLs. Keep filesystem I/O off the packet/control queues.
private enum TunnelLog {
    private static let queue = DispatchQueue(label: "AppRoute.RustTunnelLog", qos: .utility)

    static func record(_ event: String) {
        let time = Date()
        queue.async {
            let dir = IOSAppGroup.appLogURL.deletingLastPathComponent()
            let file = dir.appendingPathComponent("tunnel.log")
            let line = Data("[\(time.ISO8601Format())] rust pid=\(getpid()) \(event)\n".utf8)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let flags: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
                guard FileManager.default.fileExists(atPath: file.path) else {
                    try line.write(to: file, options: flags)
                    return
                }
                let handle = try FileHandle(forUpdating: file)
                defer { try? handle.close() }
                let size = try handle.seekToEnd()
                if size + UInt64(line.count) > 256 * 1024 {
                    try handle.seek(toOffset: size - 64 * 1024)
                    let tail = try handle.read(upToCount: 64 * 1024) ?? Data()
                    var retained = Data(tail.drop(while: { $0 != 10 }).dropFirst())
                    retained.append(line)
                    try retained.write(to: file, options: flags)
                } else {
                    try handle.write(contentsOf: line)
                }
            } catch {
                // A protected or full app group must not block the tunnel.
            }
        }
    }
}

// The control queue owns the session and serializes inject, apply and close.
// One reader blocks on Rust's output queue until a packet arrives or stop cancels it.
private final class RustSession: @unchecked Sendable {
    let core: OpaquePointer
    private let tun: OpaquePointer
    private let reader = DispatchGroup()
    private var closed = false
    // DNS and dial operations can take seconds. Bound pending work to one
    // call, and serialize core destruction behind it without blocking TUN I/O.
    private let diagnostics = DispatchQueue(label: "AppRoute.RustDiagnostics", qos: .utility)
    private let diagnosticSlot = DispatchSemaphore(value: 1)
    private var ingress = IOSTunnelIngress()
    private var packetsOut: UInt64 = 0
    private var outputDropped: UInt64 = 0
    private let lock = NSLock()
    private let memory = IOSMemorySampler()
    private let pressureQueue = DispatchQueue(label: "AppRoute.RustPressure", qos: .userInitiated)
    private var pressureSource: DispatchSourceMemoryPressure?
    private var lastCapacityCounts: [String: UInt64]?

    // Written by `apply` on `work`, read on the provider's queue.
    private var currentTailnet: IOSRustProfile.Tailnet?
    private var currentNode: UInt64
    var tailnet: IOSRustProfile.Tailnet? { lock.withLock { currentTailnet } }
    var nodeID: UInt64 { lock.withLock { currentNode } }
    /// Applies and source refreshes: the core downloads a source without a cache before it applies (PL2-M3), so never on
    /// the packet queue. `close` makes the core give up a download in flight (`ar_core_stop_inspections`) and the work
    /// still queued skip (`stopping`), then stops the core once `work` is through.
    let work = DispatchQueue(label: "AppRoute.RustWork", qos: .utility)
    private var closing = false
    /// Set by `close`: work queued on `work` does nothing.
    var stopping: Bool { lock.withLock { closing } }

    /// Blocking: the core reads its source cache and downloads what has none (PL2-M3). Never on the packet queue.
    init(config: String, input: RustInput, tailnet: IOSRustProfile.Tailnet?, start: RustSources.Start) throws {
        let home = IOSAppGroup.coreHomeURL
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        IOSAppGroup.excludeFromBackup(home)
        currentTailnet = tailnet
        let id = tailnet == nil ? 0 : UInt64.random(in: 1 ... UInt64.max)
        currentNode = id
        guard let sources = RustSources.open(home: home, input: input, legacy: .tunnel) else { throw TunnelError.configuration }
        defer { ar_sources_free(sources) }
        guard start.bind(sources) else { throw TunnelError.cancelled }
        defer { start.unbind() }
        if let tailnet {
            guard ArTsConfigure(id, home.path, tailnet.settings) == 1 else { throw TunnelError.configuration }
        }
        // On the home, so nodes renamed while the tunnel was off keep their groups and chains (PL2-M1).
        // The core keeps its Fake-IP journal, sources and selections there too, independent of Tailscale.
        guard let c = CoreABI.start(config, home: home.path, sources: sources,
                                    tailnet: id == 0 ? nil : .init(id: id, dial: ArTsDial, dns: ArTsDNS)) else {
            if id != 0 { ArTsStop(id) }
            throw TunnelError.configuration
        }
        // An unreadable journal is never overwritten by a fresh pool: the core runs without it.
        let persisted = ar_core_control(c, #"{"op":"persistError"}"#).map { raw in
            defer { ar_string_free(raw) }
            return String(cString: raw) == "false"
        } ?? false
        if !persisted {
            TunnelLog.record("fake-ip persistence unavailable")
            NSLog("AppRoute: Fake-IP persistence unavailable")
        }
        guard let t = ar_tun_start(c, UInt16(IOSTunnelDefaults.mtu), "", "", "", false) else {
            ar_core_stop(c)
            if id != 0 { ArTsStop(id) }
            throw TunnelError.tunnel
        }
        core = c
        tun = t
    }

    /// On `work`.
    func apply(_ json: String, profile: String) -> Bool {
        let next: IOSRustProfile.Tailnet?
        do { next = try IOSRustProfile.tailnet(profile) } catch { return false }
        let old = tailnet, oldID = nodeID
        let rename = next != nil && old != nil && old?.hostname != next?.hostname
        let id = next == nil ? 0 : old == nil || rename ? UInt64.random(in: 1 ... UInt64.max) : oldID
        // The bridge accepts one active hostname. Validate before replacing
        // it, then restore the previous generation if publication fails.
        if old != next && ar_core_check_sources(json, nil) < 0 { return false }
        if rename { ArTsStop(oldID) }
        let home = IOSAppGroup.coreHomeURL.path
        let success: Bool
        if let next {
            success = (id == oldID || ArTsConfigure(id, home, next.settings) == 1)
                && CoreABI.apply(core, json, tailnet: .init(id: id, dial: ArTsDial, dns: ArTsDNS))
        } else {
            success = CoreABI.apply(core, json, tailnet: nil)
        }
        guard success else {
            if id != 0 && id != oldID { ArTsStop(id) }
            if rename, let old, ArTsConfigure(oldID, home, old.settings) != 1 {
                lock.withLock {
                    currentTailnet = nil
                    currentNode = 0
                }
                NSLog("AppRoute: could not restore Tailscale after update")
            }
            return false
        }
        if next == nil && oldID != 0 { ArTsStop(oldID) }
        lock.withLock {
            currentTailnet = next
            currentNode = id
        }
        return true
    }

    // The Go local API may block. Do not hold up packet injection or retain
    // the core pointer. Stale calls can only address their own generation.
    private let nodeQueue = DispatchQueue(label: "AppRoute.Tailnet", qos: .utility)
    func nodeRequest(_ action: Int32, completion: (@Sendable (Data?) -> Void)?) {
        nodeQueue.async { [nodeID] in
            let reply: IOSExtensionReply
            if nodeID != 0, action == 0 || ArTsAction(nodeID, action) == 1,
               let raw = ArTsStatus(nodeID, 1) {
                defer { ArTsFree(raw) }
                reply = .success(json: String(cString: raw))
            } else {
                reply = .failure("Tailscale 未启动或操作失败")
            }
            completion?(try? JSONEncoder().encode(reply))
        }
    }

    func watchPressure() {
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.normal, .warning, .critical], queue: pressureQueue)
        source.setEventHandler { [weak self] in
            guard let self, let flags = pressureSource?.data else { return }
            let level: UInt8 = flags.contains(.critical) ? 2 : flags.contains(.warning) ? 1 : 0
            ar_core_tun_pressure(core, level)
            TunnelLog.record("pressure level=\(level)")
        }
        pressureSource = source
        source.resume()
    }

    func output(to provider: PacketTunnelProvider) {
        reader.enter()
        DispatchQueue.global(qos: .userInitiated).async { [self, weak provider] in
            defer { reader.leave() }
            var bytes = [UInt8](repeating: 0, count: 128 * 1024)
            while true {
                let n = bytes.withUnsafeMutableBufferPointer {
                    Int(ar_tun_read(tun, $0.baseAddress, $0.count, UInt32.max))
                }
                if n < 0 { return }
                autoreleasepool {
                    var offset = 0
                    var packets = [Data]()
                    var families = [NSNumber]()
                    while offset + 5 <= n {
                        let proto = bytes[offset]
                        let count = bytes.withUnsafeBytes {
                            Int(UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: offset+1, as: UInt32.self)))
                        }
                        offset += 5
                        guard count > 0, count <= n-offset else { return }
                        packets.append(Data(bytes[offset..<(offset+count)]))
                        families.append(NSNumber(value: proto == 6 ? AF_INET6 : AF_INET))
                        offset += count
                    }
                    if !packets.isEmpty && provider?.packetFlow.writePackets(packets, withProtocols: families) == true {
                        lock.withLock { packetsOut += UInt64(packets.count) }
                    } else {
                        lock.withLock { outputDropped += UInt64(packets.count) }
                    }
                }
            }
        }
    }

    func inject(_ packets: ArraySlice<Data>, attempt: Int) -> ArraySlice<Data> {
        ingress.inject(packets, attempt: attempt, mtu: IOSTunnelDefaults.mtu) { [tun] batch in
            batch.withUnsafeBytes { ar_tun_inject(tun, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        }
    }

    func status() -> String? {
        var size = ar_core_status(core, nil, 0)
        for _ in 0..<3 {
            guard size > 0 && size <= 4 << 20 else { return nil }
            var text = [CChar](repeating: 0, count: size)
            let n = ar_core_status(core, &text, size)
            if n > 0 && n <= size { return String(decoding: text.prefix(n-1).map { UInt8(bitPattern: $0) }, as: UTF8.self) }
            size = n
        }
        return nil
    }

    // Today's traffic is the core's: it samples itself every 60 s and writes on sleep and stop (PL2-M2).
    func appStatus(_ json: String?) -> String? {
        guard let json, var data = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String:Any] else { return nil }
        // Unknown (nil) replaces the core's own counters under the same key.
        data["traffic"] = RustTraffic.today(core: core).map { ["day":$0.day, "direct":$0.direct, "proxy":$0.proxy] }
        guard let encoded = try? JSONSerialization.data(withJSONObject: data) else { return nil }
        return String(decoding: encoded, as: UTF8.self)
    }

    func runtime(_ json: String?) -> IOSRuntimeSnapshot? {
        guard let json, let data = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let meters = data["traffic"] as? [String: NSNumber] else { return nil }
        let sample = memory.current()
        // On existing status requests only. Keep a single snapshot of capacity
        // drops without addresses, node names, request contents or a new timer.
        var counts = meters.filter { $0.key.hasPrefix("tun") }.mapValues { $0.uint64Value }
        counts["tunInputDropped"] = ingress.dropped
        counts["tunOutputDropped"] = lock.withLock { outputDropped }
        counts["availableBytes"] = sample.availableBytes
        // Changes to live counts alone should not generate flash writes.
        let counters = counts.filter { key, _ in
            key.hasSuffix("Dropped") || key.hasSuffix("Full") || key.hasSuffix("Evicted") || key.hasSuffix("Peak")
                || key == "tunPressure" || key == "tunDnsBusy" || key == "tunUdpFailed"
        }
        if counters != lastCapacityCounts {
            lastCapacityCounts = counters
            var snapshot = counts
            snapshot["peakFootprintBytes"] = sample.peakFootprintBytes
            snapshot["physFootprintBytes"] = sample.physFootprintBytes
            snapshot["dnsQueries"] = meters["dnsQueries"]?.uint64Value ?? 0
            snapshot["pid"] = UInt64(getpid())
            let url = IOSAppGroup.appLogURL.deletingLastPathComponent().appendingPathComponent("tun-capacity.json")
            if let data = try? JSONEncoder().encode(snapshot) {
                try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
        let active = (data["activeTCP"] as? NSNumber)?.int64Value ?? 0
        let udp = (data["activeUdpRoutes"] as? NSNumber)?.int64Value ?? 0
        func bytes(_ field: String) -> Int64 { meters[field]?.int64Value ?? 0 }
        return IOSRuntimeSnapshot(physFootprintBytes: sample.physFootprintBytes, peakFootprintBytes: sample.peakFootprintBytes,
            residentBytes: sample.residentBytes, goHeapAllocBytes: 0, goHeapInuseBytes: 0, goSysBytes: 0, goNumGC: 0,
            goGoroutines: 0, activeConns: active + udp, uploadTotal: bytes("tcpUploadBytes") + bytes("udpUploadBytes"),
            downloadTotal: bytes("tcpDownloadBytes") + bytes("udpDownloadBytes"), memoryLimitMiB: 0, defaultIface: nil,
            packetsIn: ingress.accepted, packetsOut: lock.withLock { packetsOut }, activeTCP: active, activeUDP: udp,
            dnsQueries: meters["dnsQueries"]?.uint64Value ?? 0, sampledAt: Date(), capacityDrops: counts)
    }

    func inspect(_ request: IOSExtensionRequest, completion: (@Sendable (Data?) -> Void)?) {
        guard diagnosticSlot.wait(timeout: .now()) == .success else {
            completion?(try? JSONEncoder().encode(IOSExtensionReply.failure("已有诊断或预览正在运行")))
            return
        }
        diagnostics.async { [self] in
            let reply: IOSExtensionReply
            switch request {
            case .previewRoute(let host, let port, let network):
                if let port = UInt16(exactly: port), !host.utf8.contains(0), ["tcp","udp"].contains(network),
                   let result = ar_core_preview(core, host, port, "iOS", "", "", network == "udp", false, true) {
                    defer { ar_string_free(result) }
                    reply = .success(json: String(cString: result))
                } else { reply = .failure("路由预览失败，请检查目标和 DNS") }
            case .diagnose(let host, let port):
                let fields: [String: Any] = ["op":"diagnose", "host":host, "port":port, "timeoutMs":15000]
                if let data = try? JSONSerialization.data(withJSONObject: fields),
                   let raw = ar_core_control(core, String(decoding: data, as: UTF8.self)) {
                    defer { ar_string_free(raw) }
                    reply = .success(json: String(cString: raw))
                } else { reply = .failure("诊断失败") }
            default: reply = .failure("无效的诊断操作")
            }
            diagnosticSlot.signal()
            completion?(try? JSONEncoder().encode(reply))
        }
    }

    /// Merges the app's choices made while the tunnel was off into the core's saved ones (PL2-M1).
    func restoreSelections(_ choices: [String: String]) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: ["op": "restoreSelections", "selections": choices]),
              let raw = ar_core_control(core, String(decoding: data, as: UTF8.self)) else { return false }
        ar_string_free(raw)
        return true
    }

    /// The renamed nodes the core follows now, old name -> new name (R1, PL2-M1); nil when it cannot say.
    func nodeRenames() -> [String: String]? {
        guard let raw = ar_core_control(core, #"{"op":"nodeRenames"}"#) else { return nil }
        defer { ar_string_free(raw) }
        return try? JSONDecoder().decode([String: String].self, from: Data(String(cString: raw).utf8))
    }

    func select(_ group: String, _ member: String) -> Bool {
        !group.utf8.contains(0) && !member.utf8.contains(0) && ar_core_select(core, group, member) == 0
    }

    func close(completion: @escaping @Sendable () -> Void = {}) {
        guard !closed else { completion(); return }
        closed = true
        lock.withLock { closing = true }
        ar_core_stop_inspections(core)
        ar_tun_cancel(tun)
        // Keep the provider queue responsive. Drain pressure callbacks and
        // the packet reader before freeing the tunnel on the serial work queue.
        pressureQueue.async { [self] in
            pressureSource?.cancel()
            pressureSource = nil
            reader.notify(queue: work) { [self] in
                ar_tun_stop(tun)
                diagnostics.async { [self] in
                    if nodeID != 0 { ArTsStop(nodeID) }
                    ar_core_stop(core)
                    completion()
                }
            }
        }
    }
}

private enum TunnelError: Error { case configuration, tunnel, cancelled }

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "AppRoute.RustTunnel", autoreleaseFrequency: .workItem)
    // A start reads and downloads sources (PL2-M3): off the queue, so a stop is never held up by it.
    private let starts = DispatchQueue(label: "AppRoute.RustStart")
    private var generation: UInt64 = 0
    private var accepted: RustInput?
    private var starting: RustSources.Start?
    // Queue-owned fence. Each start waits for the previous session to release
    // the shared store and Tailnet identity, even if stop raced construction.
    private var settled = DispatchGroup()

    private func retire(_ session: RustSession, completion: @escaping @Sendable () -> Void) {
        let fence = settled
        fence.enter()
        session.close {
            fence.leave()
            completion()
        }
    }
    private var current: RustSession?
    private var dns = [String: Any]()
    private let pending = IOSPendingSelections(store: IOSAppGroup.defaults)
    private let renames = IOSFollowedRenames(store: IOSAppGroup.defaults)
    private var monitor: NWPathMonitor?
    private var pathKey: String?
    private var corePath = IOSPathState()
    private var pathRevision: UInt64 = 0
    private var asleep = false
    private var keepalive: UInt32 = 600

    private static func systemUpstreams() -> [String] {
        var buffer = [CChar](repeating: 0, count: 1024)
        guard approute_ios_system_dns(&buffer, buffer.count) > 0 else { return [] }
        let list = String(decoding: buffer.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
        // libresolv can return a scoped IPv6 link-local address without
        // its scope. Prefer another usable server over an ambiguous address.
        return list.split(separator: ",").filter { candidate in
            if let v6 = IPv6Address(String(candidate)) {
                return !v6.isLinkLocal && !v6.isMulticast && !v6.isLoopback && candidate != "::"
            }
            guard let v4 = IPv4Address(String(candidate)) else { return false }
            return !v4.isMulticast && !v4.isLoopback && candidate != "0.0.0.0"
        }.prefix(4).map { $0.contains(":") ? "[\($0)]:53" : "\($0):53" }
    }

    private static let fallbackDNS = ["119.29.29.29:53", "223.5.5.5:53", "[2400:3200::1]:53"]

    /// Tells the core about the network (PL2 M4, `rust-core/src/control/network.rs`). Offline is level 1. Online, `change`
    /// is 0 (the same network), 2 (the path moved within it) or 3 (another network); nil sends only the DNS servers.
    private func network(_ session: RustSession, online: Bool, upstreams: [String] = [], change: Int? = nil) {
        var request: [String: Any] = ["op": "network"]
        if !online {
            request["online"] = false
            request["change"] = 1
        } else if let change {
            request["online"] = true
            request["change"] = change
        }
        request["timeZone"] = RustTraffic.timeZone
        let servers = upstreams.isEmpty ? Self.fallbackDNS : upstreams
        if online { request["upstreams"] = servers }
        if let data = try? JSONSerialization.data(withJSONObject: request),
           let raw = ar_core_control(session.core, String(decoding: data, as: UTF8.self)) {
            ar_string_free(raw)
            if online { dns["upstreams"] = servers }
            TunnelLog.record("network online=\(online) change=\(change.map(String.init) ?? "dns") resolvers=\(online ? servers.count : 0)")
        } else if !upstreams.isEmpty {
            network(session, online: online, change: change)
        } else {
            TunnelLog.record("network fallback cache reset")
            ar_core_clear_cache(session.core, !online || change != nil)
        }
    }

    /// Binds this core's outbound sockets to the physical interface (0: none).
    private func sockets(_ session: RustSession, interface: UInt32) {
        let request = #"{"op":"network","interface":\#(interface),"keepalive":\#(keepalive)}"#
        if let raw = ar_core_control(session.core, request) {
            ar_string_free(raw)
        } else {
            TunnelLog.record("socket options rejected")
        }
    }

    private func watchPath(_ session: RustSession) {
        let watcher = NWPathMonitor()
        monitor = watcher
        watcher.pathUpdateHandler = { [weak self, weak session] path in
            guard let self, let session, self.current === session else { return }
            self.pathChanged(path, session: session, wake: false)
        }
        watcher.start(queue: queue)
    }

    private func pathChanged(_ path: NWPath, session: RustSession, wake: Bool) {
        guard !asleep else { return }
        let iface = Self.selectPhysicalInterface(from: path)
        let fingerprint = Self.interfaceAddressFingerprint(for: iface.name)
        let key = path.status == .satisfied && !iface.name.isEmpty
            ? iface.name + "|" + fingerprint : ""
        sockets(session, interface: key.isEmpty ? 0 : if_nametoindex(iface.name))
        let previous = pathKey
        pathKey = key
        if key.isEmpty {
            pathRevision &+= 1
            if corePath.offline() { network(session, online: false) }
            return
        }
        if iface.kind == "wifi" && previous != key { Task { await IOSWiFiHistory.recordCurrent() } }
        // Coalesce bursts without losing the first actual transition.
        if !wake && previous == key {
            let servers = Self.systemUpstreams()
            guard !servers.isEmpty, servers != dns["upstreams"] as? [String] else { return }
        }
        pathRevision &+= 1
        let change = corePath.change(to: key, wake: wake)
        refreshPath(session, revision: pathRevision, key: key, change: change, attempt: 0)
    }

    /// `change` nil: the path is the same, so only new DNS servers are worth telling the core.
    private func refreshPath(_ session: RustSession, revision: UInt64, key: String, change: Int?, attempt: Int) {
        let delays = [250, 750, 2000, 5000, 10000]
        queue.asyncAfter(deadline: .now() + .milliseconds(delays[attempt])) { [weak self, weak session] in
            guard let self, let session, self.current === session, self.pathRevision == revision, !self.asleep else { return }
            let servers = Self.systemUpstreams()
            let changed = !servers.isEmpty && servers != self.dns["upstreams"] as? [String]
            let force = change != nil
            if force || changed {
                // Do not reuse private DNS across a physical path change.
                // On same-path wake, libresolv may list only our own tunnel.
                let samePath = self.corePath.lastOnline == key
                let retained = samePath ? self.dns["upstreams"] as? [String] : nil
                if force && session.nodeID != 0 { ArTsRebind(session.nodeID) }
                self.network(session, online: true, upstreams: servers.isEmpty ? retained ?? [] : servers, change: change)
            }
            self.corePath.deliver(key)
            // The physical path can arrive before the new resolver list.
            let attempts = servers.isEmpty ? delays.count : 3
            if attempt + 1 < attempts && (!changed || self.dns["upstreams"] as? [String] != servers) {
                self.refreshPath(session, revision: revision, key: key, change: nil, attempt: attempt + 1)
            }
        }
    }

    override func sleep(completionHandler: @escaping @Sendable () -> Void) {
        queue.async { [self] in
            asleep = true
            pathRevision &+= 1
            if let current {
                network(current, online: false)
                _ = corePath.offline()
            }
            completionHandler()
        }
    }

    override func wake() {
        queue.async { [self] in
            asleep = false
            if let current, let monitor { pathChanged(monitor.currentPath, session: current, wake: true) }
        }
    }

    #if APPROUTE_MODULE_DEVICE_TEST
    private var checkIP: String?
    #endif
    private var restPort = IOSTunnelDefaults.controllerPort
    private var restSecret = ""
    private func configuration(_ input: RustInput, strict: IOSStrictDestinations) throws -> String {
        // The TCP keepalive is the instance's from its first socket.
        try input.iosConfiguration(dns: dns, strict: strict, platform: ["tcpKeepaliveIdleSecs": Int(keepalive)])
    }

    override func startTunnel(options: [String:NSObject]? = nil,
                              completionHandler: @escaping @Sendable (Error?) -> Void) {
        #if APPROUTE_MODULE_DEVICE_TEST
        let checkOptions = options?.compactMapValues { $0 as? String }
        #endif
        queue.async { [self] in
            do {
                guard current == nil else { throw TunnelError.tunnel }
                TunnelLog.record("start")
                #if APPROUTE_MODULE_DEVICE_TEST
                var cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
                checkIP = checkOptions?["checkIP"]
                if let checkIP, IPv4Address(checkIP) != nil, let rules = checkOptions?["checkRules"],
                   let payload = checkOptions?["checkPayload"], let secret = checkOptions?["checkToken"] {
                    cfg = [CoreConfigurationKey.rules:rules, CoreConfigurationKey.controllerPort:19192,
                           CoreConfigurationKey.controllerSecret:secret, IOSProviderKey.fakeIP:false,
                           CoreConfigurationKey.secretURLs:[CoreConfigurationKey.httpModulePayload:payload]]
                } else if checkIP != nil { throw TunnelError.configuration }
                #else
                let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
                #endif
                let idle = cfg[IOSProviderKey.keepAliveIdleSec] as? Int ?? 600
                let range = IOSMobileTuningBounds.keepAliveRange
                keepalive = UInt32(max(range.lowerBound, min(range.upperBound, idle)))
                restPort = cfg[CoreConfigurationKey.controllerPort] as? Int ?? IOSTunnelDefaults.controllerPort
                restSecret = cfg[CoreConfigurationKey.controllerSecret] as? String ?? ""
                dns = ["tunServers":[IOSTunnelDefaults.tunnelDNSv4, IOSTunnelDefaults.tunnelDNSv6],
                       "filterAAAA":cfg[IOSProviderKey.filterAAAA] as? Bool ?? true]
                if cfg[IOSProviderKey.fakeIP] as? Bool ?? true {
                    dns["fakeIpRange"] = cfg[CoreConfigurationKey.fakeIPRange] as? String ?? CoreDefaults.fakeIPRange
                }
                let servers = Self.systemUpstreams()
                dns["upstreams"] = servers.isEmpty ? Self.fallbackDNS : servers
                dns["mobileDNS"] = true
                let strict = IOSStrictDestinations(domains: cfg[IOSProviderKey.strictDomains] as? [String] ?? [],
                    cidrs: cfg[IOSProviderKey.strictCIDRs] as? [String] ?? [])
                var secrets = cfg[CoreConfigurationKey.secretURLs] as? [String:String] ?? [:]
                secrets.merge(cfg[CoreConfigurationKey.localSources] as? [String:String] ?? [:]) { _, local in local }
                let input = RustInput(links: cfg[CoreConfigurationKey.shareLinks] as? String ?? "",
                    rules: cfg[CoreConfigurationKey.rules] as? String ?? "MATCH,节点选择",
                    profile: cfg[CoreConfigurationKey.profile] as? String ?? "", secrets: secrets)
                let config = try configuration(input, strict: strict)
                let tailnet = try IOSRustProfile.tailnet(input.profile)
                generation &+= 1
                let token = generation
                starting?.cancel()
                let start = RustSources.Start()
                starting = start
                let previous = settled
                let fence = DispatchGroup()
                fence.enter()
                settled = fence
                previous.notify(queue: starts) { [self] in
                    let session = try? RustSession(config: config, input: input, tailnet: tailnet, start: start)
                    queue.async { [self] in
                        if starting === start { starting = nil }
                        guard let session else {
                            fence.leave()
                            TunnelLog.record("start failed creating session")
                            completionHandler(generation == token ? TunnelError.configuration : TunnelError.cancelled)
                            return
                        }
                        guard generation == token else {
                            session.close {
                                fence.leave()
                                completionHandler(TunnelError.cancelled)
                            }
                            return
                        }
                        begin(session, input, completionHandler: completionHandler)
                        fence.leave()
                    }
                }
            } catch {
                TunnelLog.record("start failed reading configuration")
                completionHandler(error)
            }
        }
    }

    private func begin(_ session: RustSession, _ candidate: RustInput, completionHandler: @escaping @Sendable (Error?) -> Void) {
        if session.tailnet?.only != true { pending.settle(merge: session.restoreSelections) }
        if !restSecret.isEmpty {
            guard let port = UInt16(exactly: restPort), !restSecret.utf8.contains(0),
                  ar_core_listen(session.core, port, restSecret) != 0 else {
                TunnelLog.record("start failed opening controller")
                retire(session) { completionHandler(TunnelError.configuration) }
                return
            }
        }
        current = session
        accepted = candidate
        keepRenames(session, candidate)
        let settings = buildTunnelSettings()
        #if APPROUTE_MODULE_DEVICE_TEST
        if let checkIP {
            settings.ipv4Settings?.includedRoutes = [NEIPv4Route(destinationAddress:checkIP,subnetMask:"255.255.255.255")]
            settings.ipv4Settings?.excludedRoutes = []
            settings.ipv6Settings = nil
            settings.dnsSettings = nil
        }
        #endif
        setTunnelNetworkSettings(settings) { [self] error in
            queue.async { [self] in
                guard current === session else { completionHandler(TunnelError.cancelled); return }
                if let error {
                    current = nil
                    accepted = nil
                    TunnelLog.record("start failed applying network settings")
                    retire(session) { completionHandler(error) }
                    return
                }
                clean(session)
                watchPath(session)
                session.watchPressure()
                session.output(to: self)
                read(from: session)
                TunnelLog.record("running keepalive=\(keepalive)")
                #if DEBUG && APPROUTE_ROUTE_CHECK
                sampleImageRoutes(session, remaining: 72)
                #endif
                completionHandler(nil)
            }
        }
    }

    #if DEBUG && APPROUTE_ROUTE_CHECK
    // Short-lived diagnostic for the current developer build. Persist only
    // counts for fixed CDN families, never a raw flow, IP or hostname.
    private func sampleImageRoutes(_ session: RustSession, remaining: Int) {
        guard remaining > 0 else { return }
        queue.asyncAfter(deadline: .now() + .seconds(5)) { [weak self, weak session] in
            guard let self, let session, self.current === session else { return }
            self.sampleImageRoutes(session, remaining: remaining - 1)
            let root = IOSAppGroup.appLogURL.deletingLastPathComponent()
            guard let until = try? String(contentsOf: root.appendingPathComponent("sample-until"), encoding: .utf8),
                  let end = Double(until), end > Date().timeIntervalSince1970 else { return }
            autoreleasepool {
                guard let raw = ar_core_control(session.core, #"{"op":"history"}"#) else { return }
                defer { ar_string_free(raw) }
                let bytes = Data(bytes: raw, count: strlen(raw))
                guard let items = try? JSONSerialization.jsonObject(with: bytes) as? [[String:Any]] else { return }
                var sums: [String:Int] = ["pid":Int(getpid()), "remaining":remaining]
                let families = ["douyinpic.com","byteimg.com","pstatp.com","douyincdn.com","idouyinpic.com","douyinstatic.com","byteimgc.com","bytetos.com","amemv.com","snssdk.com","douyinvod.com","douyin.com","bytedance.com","zjcdn.com","toutiaoimg.com","ibytedtos.com"]
                for item in items {
                    guard let host = (item["host"] as? String)?.lowercased(),
                          let network = item["network"] as? String, ["tcp","udp"].contains(network),
                          let port = item["destinationPort"] as? Int, [80,443,8080].contains(port) else { continue }
                    let family = families.firstIndex { host == $0 || host.hasSuffix("." + $0) }
                    let ip = item["destinationIP"] as? String ?? ""
                    let id = family.map { "d" + String($0) } ?? (host.isEmpty ? (ip.contains(":") ? "v6" : "v4") : "other")
                    let via = (item["chain"] as? [String])?.last ?? ""
                    let path = via == "DIRECT" ? "direct" : via == "REJECT" ? "reject" : via.isEmpty ? "pending" : "proxy"
                    let key = id + "-" + network + "-" + path
                    let received = (item["down"] as? Int ?? 0)
                    let failure = item["failure"] as? String ?? ""
                    let duration = (item["end"] as? Int ?? 0) - (item["start"] as? Int ?? 0)
                    let shape: String
                    switch failure {
                    case "dial": shape = duration < 100 ? "early" : duration >= 9900 ? "timeout" : "unfinished"
                    case "dial-refused", "dial-unreachable", "dial-error", "dial-reset", "dial-timeout", "io": shape = failure
                    case "": shape = received > 0 ? "data" : (item["up"] as? Int ?? 0) > 0 ? "noReply" : "idle"
                    default: shape = "error"
                    }
                    sums[key + "-" + shape, default:0] += 1
                    if let ms = item["dialMs"] as? Int, ms > 800 { sums[key + "-slow", default:0] += 1 }
                }
                if let snap = session.runtime(session.status()) {
                    for (k,v) in snap.capacityDrops ?? [:] { sums[k] = Int(clamping:v) }
                }
                if let d = try? JSONEncoder().encode(sums) {
                    try? d.write(to:root.appendingPathComponent("route-sample.json"),options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
                }
            }
        }
    }
    #endif

    private func read(from session: RustSession) {
        packetFlow.readPackets { [weak self, weak session] packets, _ in
            guard let self, let session else { return }
            self.queue.async {
                guard self.current === session else { return }
                self.submit(packets[...], to: session, attempt: 0)
            }
        }
    }

    private func submit(_ packets: ArraySlice<Data>, to session: RustSession, attempt: Int) {
        let pending = session.inject(packets, attempt: attempt)
        guard !pending.isEmpty else { read(from: session); return }
        queue.asyncAfter(deadline: .now() + .milliseconds(1 << attempt)) { [weak self, weak session] in
            guard let self, let session, self.current === session else { return }
            self.submit(pending, to: session, attempt: attempt + 1)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        queue.async { [self] in
            TunnelLog.record("stop reason=\(reason.rawValue)")
            starting?.cancel()
            starting = nil
            generation &+= 1
            pathRevision &+= 1
            monitor?.cancel()
            monitor = nil
            asleep = false
            pathKey = nil
            corePath = IOSPathState()
            accepted = nil
            let session = current
            current = nil
            if let session { retire(session, completion: completionHandler) }
            else { settled.notify(queue: queue, execute: completionHandler) }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {
        queue.async { [self] in
            #if APPROUTE_MODULE_DEVICE_TEST
            if messageData == Data("module-check-active".utf8) {
                completionHandler?(Data((checkIP == nil ? "normal" : "scoped").utf8))
                return
            }
            if let checkIP, let session = current, messageData == Data("module-device-proof".utf8),
               let raw = ar_core_control(session.core, #"{"op":"history"}"#) {
                defer { ar_string_free(raw) }
                let records = try? JSONSerialization.jsonObject(with: Data(String(cString:raw).utf8)) as? [[String:Any]]
                let hit = records?.contains { row in
                    row["inbound"] as? String == "tun" && row["destinationIP"] as? String == checkIP && row["rule"] as? String == "IP-CIDR" && row["payload"] as? String == checkIP + "/32"
                } ?? false
                completionHandler?(Data((hit ? "yes" : "no").utf8))
                return
            }
            #endif
            guard let session = current, let request = try? JSONDecoder().decode(IOSExtensionRequest.self, from: messageData)
            else { completionHandler?(nil); return }
            let reply: IOSExtensionReply
            switch request {
            case .tailscaleStatus: session.nodeRequest(0, completion: completionHandler); return
            case .tailscaleLogin: session.nodeRequest(1, completion: completionHandler); return
            case .tailscaleLogout: session.nodeRequest(2, completion: completionHandler); return
            case .tailscaleReconnect: session.nodeRequest(3, completion: completionHandler); return
            case .status, .runtimeStats:
                // The core's own refreshes rename nodes too: the app reads them back after a status (IOSFollowedRenames).
                if let accepted { keepRenames(session, accepted) }
                let text = session.status()
                reply = .success(json: session.appStatus(text), runtime: session.runtime(text))
            case .previewRoute, .diagnose:
                session.inspect(request, completion: completionHandler)
                return
            case .subscriptionNode(let name):
                session.work.async {
                    guard !session.stopping, !name.utf8.contains(0), let raw = ar_subscription_node(session.core, name)
                    else { completionHandler?(nil); return }
                    defer { ar_string_free(raw) }
                    let result = IOSExtensionReply.success(json: String(cString: raw))
                    completionHandler?(try? JSONEncoder().encode(result))
                }
                return
            case .select(let group, let member):
                // The core saves it (PL2-M1).
                if session.select(group, member) {
                    reply = .success()
                } else {
                    reply = .failure("策略组或节点不可用")
                }
            case .freeMemory:
                ar_core_clear_cache(session.core, false)
                reply = .success(runtime: session.runtime(session.status()))
            case .apply(let links, let rules, let profile, let secrets, let strict):
                if let map = try? JSONDecoder().decode([String:String].self, from: Data((secrets.isEmpty ? "{}" : secrets).utf8)) {
                    update(RustInput(links: links, rules: rules, profile: profile, secrets: map), strict: strict,
                           session: session, completion: completionHandler)
                    return
                }
                reply = .failure("配置格式无效")
            case .refreshSubscription(let id):
                refresh(id, session: session, completion: completionHandler)
                return
            }
            completionHandler?(try? JSONEncoder().encode(reply))
        }
    }

    // The app saves them into its profile (IOSFollowedRenames) while its node sources are still `input`'s; the tunnel never
    // writes the profile.
    private func keepRenames(_ session: RustSession, _ input: RustInput) {
        guard let moves = session.nodeRenames() else { return }
        renames.record(moves, sources: IOSFollowedRenames.sources(links: input.links, profile: input.profile, secrets: input.secrets))
    }

    /// The app saved this document before it sent it: once applied, the cache of every source it no longer names goes.
    /// Never in 仅 Tailscale, whose configuration names none of the sources it returns to.
    private func clean(_ session: RustSession) {
        session.work.async {
            if !session.stopping, session.tailnet?.only != true { RustSources.clean(session.core) }
        }
    }

    private func update(_ input: RustInput, strict: IOSStrictDestinations, session: RustSession,
                        completion: (@Sendable (Data?) -> Void)?) {
        guard let json = try? configuration(input, strict: strict) else {
            TunnelLog.record("configuration update failed")
            completion?(try? JSONEncoder().encode(IOSExtensionReply.failure("更新失败，已保留原配置")))
            return
        }
        // In order with the other applies; a source it adds is downloaded first.
        session.work.async { [self] in
            let applied = !session.stopping && session.apply(json, profile: input.profile)
            queue.async { [self] in
                let reply: IOSExtensionReply
                if applied, current === session {
                    accepted = input
                    keepRenames(session, input)
                    clean(session)
                    reply = .success(json: session.appStatus(session.status()))
                } else {
                    TunnelLog.record("configuration update failed")
                    reply = .failure("更新失败，已保留原配置")
                }
                completion?(try? JSONEncoder().encode(reply))
            }
        }
    }

    /// 更新: the core downloads it now, whatever its age and backoff, and applies what is new.
    private func refresh(_ id: String, session: RustSession, completion: (@Sendable (Data?) -> Void)?) {
        session.work.async { [self] in
            let failure = session.stopping ? nil : RustSources.refresh(session.core, id: id)
            queue.async { [self] in
                let reply: IOSExtensionReply
                if current !== session {
                    // Stopped meanwhile: the core may be gone, so nothing of the session is read.
                    reply = .failure("当前隧道不可用")
                } else if let failure {
                    let names = (accepted.flatMap { RoutingProfileCoding.decode($0.profile) }?.subscriptions ?? [])
                        .reduce(into: [String: String]()) { $0[$1.id] = $1.name }
                    reply = .failure(SubscriptionFailure.localized(failure, names: names))
                } else {
                    if let accepted { keepRenames(session, accepted) }
                    reply = .success(json: session.appStatus(session.status()))
                }
                completion?(try? JSONEncoder().encode(reply))
            }
        }
    }
}
#endif
