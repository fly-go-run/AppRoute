import Foundation
import Network
import os.log
import SystemConfiguration

/// Watches the network for the extension: path updates and changes of the system's DNS and primary-service state (debounced,
/// compared by `NetworkFingerprint`) and sleep/wake become `NetworkEvent`s for the core. All state lives on one serial queue.
final class NetworkWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).network-watch", qos: .utility)
    private var monitor: NWPathMonitor?
    private var store: SCDynamicStore?
    private let coordinator: NetworkChangeCoordinator
    /// Service DNS configuration (IN1): read on start, on wake and when a service's DNS entry changes.
    private var dnsTracker = DNSConfigTracker()
    private var poolWatch: DispatchSourceTimer?
    private var interfacePools: FakeIPOccupancy = []
    private var routePools: FakeIPOccupancy = []
    /// What the primary interface is, as of the latest path update (watcher queue only), told with every event for the event log.
    private let interfaceKind = InterfaceKindBox()

    private final class InterfaceKindBox: @unchecked Sendable { var value: String? }

    /// DNS9: told the system's resolver addresses on every reading of the DNS configuration (start, wake, a DNS key changing). The
    /// owner of the set decides what a change means; this only reads the store, never on a flow's path.
    private let resolversRead: @Sendable (SystemResolverSet) -> Void

    /// - Parameters:
    ///   - apply: the event and the interface kind (`Wi-Fi`, `有线网络`, …; nil when unknown).
    ///   - resolversRead: the system's current resolvers (empty when the store cannot be read).
    init(apply: @escaping @Sendable (NetworkEvent, String?) -> Void,
         resolversRead: @escaping @Sendable (SystemResolverSet) -> Void = { _ in }) {
        self.resolversRead = resolversRead
        let queue = queue
        let kind = interfaceKind
        coordinator = NetworkChangeCoordinator(debounce: 1, schedule: { delay, work in
            let item = DispatchWorkItem(block: work)
            queue.asyncAfter(deadline: .now() + delay, execute: item)
            return { item.cancel() }
        }, apply: { apply($0, kind.value) })
    }

    func start(watchFakePools: Bool) {
        // Publish the initial exclusions before the core can issue answers.
        queue.sync { [self] in
            guard monitor == nil else { return }
            if watchFakePools {
                // A route-only VPN change need not change NWPath or DNS.
                let timer = DispatchSource.makeTimerSource(queue: queue)
                timer.schedule(deadline: .now() + 15, repeating: 15, leeway: .seconds(2))
                timer.setEventHandler { [weak self] in self?.readDNSConfiguration() }
                poolWatch = timer
                timer.resume()
            }
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] path in
                // Always on the watcher's queue (the monitor runs there).
                self?.interfaceKind.value = Self.kind(of: path)
                self?.coordinator.pathChanged(Self.fingerprint(of: path))
                if self?.poolWatch != nil { self?.readDNSConfiguration() }
            }
            monitor.start(queue: queue)
            self.monitor = monitor
            watchSystemState()
            readDNSConfiguration()
        }
    }

    func stop() {
        queue.async { [self] in
            monitor?.cancel()
            monitor = nil
            if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
            store = nil
            poolWatch?.cancel()
            poolWatch = nil
            coordinator.cancel()
        }
    }

    /// Synchronous: the system sleeps as soon as the provider's completion handler runs, so the core is told first.
    func willSleep() { queue.sync { coordinator.willSleep() } }

    /// Re-evaluates the path as it is after the wake, so a Mac that wakes without a network is reported offline.
    func didWake() {
        queue.async { [self] in
            interfaceKind.value = monitor.flatMap { Self.kind(of: $0.currentPath) }
            coordinator.didWake(current: monitor.map { Self.fingerprint(of: $0.currentPath) })
            readDNSConfiguration()
        }
    }

    // MARK: system state

    /// The DNS servers and the primary interface can change without the path changing (a VPN taking the default route, a
    /// DHCP renewal that only moves the resolver): the store tells, and the update is handled like a path update.
    private func watchSystemState() {
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        guard let store = SCDynamicStoreCreate(nil, "AppRoute" as CFString, { _, changedKeys, info in
            guard let info else { return }
            let watcher = Unmanaged<NetworkWatcher>.fromOpaque(info).takeUnretainedValue()
            watcher.systemStateChanged()
            // A VPN's resolver coming, going or moving shows only in the per-service DNS entries.
            let dnsKeys = (changedKeys as? [String] ?? []).filter { $0.hasPrefix("State:/Network/") && $0.hasSuffix("/DNS") }
            // A VPN's first query can arrive before route debounce expires.
            // Revoke a departed virtual resolver just as promptly.
            if !dnsKeys.isEmpty || watcher.poolWatch != nil { watcher.readDNSConfiguration() }
        }, &context) else { return }
        let keys = ["State:/Network/Global/DNS", "State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] as CFArray
        let patterns = ["State:/Network/Service/[^/]+/IPv4", NetworkDNSDomains.serviceDNSPattern] as CFArray
        guard SCDynamicStoreSetNotificationKeys(store, keys, patterns),
              SCDynamicStoreSetDispatchQueue(store, queue) else { return }
        self.store = store
    }

    /// Runs on the watcher's queue.
    private func systemStateChanged() {
        guard let monitor else { return }
        interfaceKind.value = Self.kind(of: monitor.currentPath)
        coordinator.pathChanged(Self.fingerprint(of: monitor.currentPath))
    }

    /// Re-reads the split-DNS zones and sends them to the core when they differ; any change of the DNS configuration also makes
    /// the core drop its DNS caches (nothing is closed). Runs on the watcher's queue.
    private func readDNSConfiguration() {
        let snapshot = NetworkDNSDomains.current()
        let resolvers = SystemResolverSet(servers: snapshot.servers)
        resolversRead(resolvers)
        var occupied: FakeIPOccupancy = []
        if poolWatch != nil {
            // A failed scan cannot release a previously observed range.
            if let current = FakeIPOccupancy.interfaces() { interfacePools = current }
            if let current = FakeIPOccupancy.routes() { routePools = current }
            occupied = interfacePools.union(routePools)
        }
        let updated = EmbeddedCore.setSystemDNS(zones: snapshot.zones, resolvers: resolvers.descriptions,
                                                occupied: occupied)
        if dnsTracker.observe(signature: snapshot.signature), !updated { EmbeddedCore.refreshDNS() }
    }

    // MARK: fingerprint

    private static func kind(of path: NWPath) -> String? {
        if path.usesInterfaceType(.wifi) { return "Wi-Fi" }
        if path.usesInterfaceType(.wiredEthernet) { return "有线网络" }
        if path.usesInterfaceType(.cellular) { return "蜂窝网络" }
        return nil
    }

    private static func fingerprint(of path: NWPath) -> NetworkFingerprint {
        let store = SCDynamicStoreCreate(nil, "AppRoute" as CFString, nil, nil)
        let globalV4 = globalState(store, "IPv4")
        let globalV6 = globalState(store, "IPv6")
        let routeV4 = globalV4?["PrimaryInterface"] as? String
        let routeV6 = globalV6?["PrimaryInterface"] as? String
        // The physical primary: the system's primary interface, or when that is a VPN the first physical one the path offers.
        let candidates = ([routeV4].compactMap { $0 }) + path.availableInterfaces.map(\.name)
        let primary = candidates.first { !NetworkFingerprint.isVirtualInterface($0) }
        let addresses = physicalIPv4Addresses()
        let router = primary.flatMap { routers(store)[$0] ?? (routeV4 == $0 ? globalV4?["Router"] as? String : nil) }
        return NetworkFingerprint(satisfied: path.status == .satisfied,
                                  primaryInterface: primary,
                                  hasIPv4: path.supportsIPv4, ipv4Addresses: primary.flatMap { addresses[$0] } ?? [],
                                  hasIPv6: path.supportsIPv6,
                                  gateways: router.map { [$0] } ?? [],
                                  dnsServers: systemDNSServers(store),
                                  routeIPv4: routeV4, routeIPv6: routeV6,
                                  physicalAddresses: addresses,
                                  serviceIPv4: globalV4?["PrimaryService"] as? String,
                                  serviceIPv6: globalV6?["PrimaryService"] as? String)
    }

    private static func globalState(_ store: SCDynamicStore?, _ family: String) -> [String: Any]? {
        guard let store else { return nil }
        return SCDynamicStoreCopyValue(store, "State:/Network/Global/\(family)" as CFString) as? [String: Any]
    }

    /// The router of every service by interface name (`State:/Network/Service/<id>/IPv4`).
    private static func routers(_ store: SCDynamicStore?) -> [String: String] {
        guard let store,
              let all = SCDynamicStoreCopyMultiple(store, nil, ["State:/Network/Service/[^/]+/IPv4"] as CFArray) as? [String: [String: Any]]
        else { return [:] }
        var out: [String: String] = [:]
        for value in all.values {
            if let name = value["InterfaceName"] as? String, let router = value["Router"] as? String { out[name] = router }
        }
        return out
    }

    /// The IPv4 addresses of every physical interface that is up (name -> addresses).
    private static func physicalIPv4Addresses() -> [String: [String]] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [:] }
        defer { freeifaddrs(list) }
        var out: [String: [String]] = [:]
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let info = entry.pointee
            let name = String(cString: info.ifa_name)
            guard !NetworkFingerprint.isVirtualInterface(name), Int32(info.ifa_flags) & IFF_UP != 0,
                  let address = info.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                out[name, default: []].append(String(cString: buffer))
            }
        }
        return out
    }

    /// The resolver addresses the system currently uses (empty when the store cannot be read: the fingerprint then
    /// simply relies on the other fields).
    private static func systemDNSServers(_ store: SCDynamicStore?) -> [String] {
        guard let store,
              let dns = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
              let servers = dns["ServerAddresses"] as? [String] else { return [] }
        return servers
    }
}
