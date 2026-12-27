import Foundation

/// Whether the Mac has a usable network, sent to the core with every event (`AppRouteCoreNetworkEvent`). Going offline or to
/// sleep closes nothing in the core; it only pauses the background node checks.
enum NetworkConnectivity: Int32, Equatable, Sendable {
    case online = 0
    case offline = 1
    case asleep = 2
}

/// What changed against the last online state before an outage or sleep. Ordered by how much the core must drop.
enum NetworkChange: Int32, Comparable, Equatable, Sendable {
    /// Nothing the extension can see: the same network after an outage or sleep.
    case same = 0
    /// Only the DNS server list and/or IPv6 appearing (a late router advertisement, a DHCP renewal).
    case minor = 1
    /// The physical network is the same but the effective route moved or an interface came or went (a VPN up or down,
    /// a dock plugged in while Wi-Fi keeps its address): the core closes only what ran on an address that is gone.
    case interfaces = 2
    /// Another physical network (office to café), the previous primary interface is gone, or IPv6 went away.
    case major = 3

    static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// What the extension tells the core about the network.
struct NetworkEvent: Equatable, Sendable {
    var connectivity: NetworkConnectivity
    var change: NetworkChange = .same

    static let offline = NetworkEvent(connectivity: .offline)
    static let asleep = NetworkEvent(connectivity: .asleep)
    static func online(_ change: NetworkChange) -> NetworkEvent { NetworkEvent(connectivity: .online, change: change) }

    /// The Rust core's `change` level for this event (PL2 M4, `rust-core/src/control/network.rs`): 0 the same network, 1
    /// offline (asleep too), 2 the path moved within the same network, 3 another network. nil: only the DNS servers changed
    /// or IPv6 appeared while the Mac stayed online, which the core takes as a DNS refresh, not as a network event. After
    /// an outage or sleep the same change is the same network (0): the core refreshes node sessions and UDP on the return.
    func coreChange(wasOnline: Bool) -> Int? {
        guard connectivity == .online else { return 1 }
        switch change {
        case .same: return 0
        case .minor: return wasOnline ? nil : 0
        case .interfaces: return 2
        case .major: return 3
        }
    }

    /// Public metadata for the log line.
    var logDescription: String {
        switch connectivity {
        case .offline: "offline"
        case .asleep: "asleep"
        case .online:
            switch change {
            case .same: "online, same network"
            case .minor: "online, minor change (DNS or IPv6 only)"
            case .interfaces: "online, interfaces or route changed"
            case .major: "online, another network"
            }
        }
    }
}

/// What decides whether the network really changed. Two path updates with the same fingerprint are the same
/// network, however often the system reports them (Wi-Fi roaming between access points of one network, a flap
/// that ends where it started).
struct NetworkFingerprint: Equatable, Sendable {
    var satisfied: Bool
    /// The physical primary interface: the system's primary one, or when that is a VPN (`utun*`, `ipsec*`) the first
    /// physical one the path offers. Identity of the network is this interface with its router and IPv4 addresses.
    var primaryInterface: String?
    var hasIPv4: Bool
    /// The primary interface's IPv4 addresses: a DHCP renewal that hands out a new one moves the Mac to another path
    /// even when interface and gateway stay the same.
    var ipv4Addresses: [String]
    var hasIPv6: Bool
    /// The physical primary's router(s).
    var gateways: [String]
    var dnsServers: [String]
    /// The interfaces the default routes actually use (IPv4 and IPv6): a VPN taking or releasing the default route moves
    /// these without touching the identity.
    var routeIPv4: String?
    var routeIPv6: String?
    /// Successive VPNs may reuse the same utun name and resolver address.
    var tunnelServiceV4: String?
    var tunnelServiceV6: String?
    /// Every physical interface that has an IPv4 address, with its addresses (VPN, AWDL, bridge and the like left out): a
    /// dock that comes or goes shows here.
    var physicalAddresses: [String: [String]]

    init(satisfied: Bool, primaryInterface: String?, hasIPv4: Bool, ipv4Addresses: [String] = [], hasIPv6: Bool,
         gateways: [String], dnsServers: [String], routeIPv4: String? = nil, routeIPv6: String? = nil,
         physicalAddresses: [String: [String]] = [:], serviceIPv4: String? = nil, serviceIPv6: String? = nil) {
        self.satisfied = satisfied
        self.primaryInterface = primaryInterface
        self.hasIPv4 = hasIPv4
        self.ipv4Addresses = ipv4Addresses.sorted()
        self.hasIPv6 = hasIPv6
        // Order carries no meaning; the system may list the same servers in another order.
        self.gateways = gateways.sorted()
        self.dnsServers = dnsServers.sorted()
        self.routeIPv4 = routeIPv4
        self.routeIPv6 = routeIPv6
        self.tunnelServiceV4 = routeIPv4.map(Self.isVirtualInterface) == true ? serviceIPv4 : nil
        self.tunnelServiceV6 = routeIPv6.map(Self.isVirtualInterface) == true ? serviceIPv6 : nil
        self.physicalAddresses = physicalAddresses.mapValues { $0.sorted() }
    }

    /// Interfaces that carry no network of their own: tunnels, Apple's peer-to-peer and bridge interfaces. They must never be
    /// taken for the physical network, and one appearing without taking a default route is no change.
    static func isVirtualInterface(_ name: String) -> Bool {
        ["utun", "ipsec", "ppp", "awdl", "llw", "bridge", "ap", "gif", "stf", "anpi", "lo", "vmenet", "vnic"]
            .contains { prefix in
                guard name.hasPrefix(prefix) else { return false }
                let rest = name.dropFirst(prefix.count)
                return rest.isEmpty || rest.allSatisfy(\.isNumber)
            }
    }

    private var identity: [String] { [primaryInterface ?? "", ipv4Addresses.joined(separator: ","), gateways.joined(separator: ",")] }

    /// How much a move from `previous` to `self` matters (both usable networks).
    ///
    /// - major: the physical network changed (the primary's router or IPv4 address changed, or the primary moved to another
    ///   interface while the previous one lost its address), or IPv6 went away (its connections and sessions would stay on
    ///   a dead path).
    /// - interfaces: the identity holds, or the previous primary is still up with its addresses while another interface
    ///   took over (a dock plugged in), but the default route moved or an interface came or went.
    /// - minor: only the DNS servers changed and/or IPv6 appeared.
    func change(from previous: NetworkFingerprint) -> NetworkChange {
        if previous.hasIPv6 && !hasIPv6 { return .major }
        if hasIPv4 != previous.hasIPv4 { return .major }
        if identity != previous.identity {
            // The primary moved: it is still the same physical network when the previous primary interface keeps its
            // addresses (a dock plugged in while Wi-Fi stays up). Another address on the same interface is a new network.
            guard let was = previous.primaryInterface, was != primaryInterface,
                  let still = physicalAddresses[was], !previous.ipv4Addresses.isEmpty,
                  Set(previous.ipv4Addresses).isSubset(of: still) else { return .major }
            return .interfaces
        }
        if routeIPv4 != previous.routeIPv4 || physicalAddresses != previous.physicalAddresses { return .interfaces }
        if tunnelServiceV4 != previous.tunnelServiceV4 || tunnelServiceV6 != previous.tunnelServiceV6 { return .interfaces }
        if let was = previous.routeIPv6, let now = routeIPv6, was != now { return .interfaces }
        // What is left: the DNS servers and IPv6 appearing (its default route with it).
        return dnsServers != previous.dnsServers || hasIPv6 != previous.hasIPv6 || routeIPv6 != previous.routeIPv6 ? .minor : .same
    }
}

/// Turns debounced path updates and sleep/wake into the events the core needs. Pure state, so tests drive it directly.
struct NetworkChangeDecider: Sendable {
    private var lastOnline: NetworkFingerprint?
    private(set) var connectivity: NetworkConnectivity = .online

    /// After a wake the path the system reports first may still be the old one: while this is set, the next settled update is
    /// compared with the state from before sleep too. A second route move must
    /// also reset the sessions the core just opened on the first wake path.
    private var wakeGrace: (baseline: NetworkFingerprint, reported: NetworkChange, fingerprint: NetworkFingerprint?)?

    /// A path update that survived the debounce.
    mutating func settled(_ fingerprint: NetworkFingerprint) -> NetworkEvent? {
        // A path callback can arrive after willSleep. Only didWake ends that sleep.
        guard connectivity != .asleep else { return nil }
        guard fingerprint.satisfied else {
            guard connectivity == .online else {
                // Already offline or asleep. A wake that found no network has been reported; nothing more to say.
                return nil
            }
            connectivity = .offline
            wakeGrace = nil
            return .offline
        }
        if let grace = wakeGrace {
            wakeGrace = nil
            lastOnline = fingerprint
            if grace.fingerprint == fingerprint { return nil }
            let change = fingerprint.change(from: grace.baseline)
            if let wake = grace.fingerprint {
                let sinceWake = fingerprint.change(from: wake)
                if sinceWake >= .interfaces { return .online(sinceWake) }
            }
            return change > grace.reported ? .online(change) : nil
        }
        defer { lastOnline = fingerprint }
        if connectivity != .online {
            // Back after an outage (or after sleep, when the wake call was ahead of the path): what changed is measured
            // against the last online state before it began.
            connectivity = .online
            guard let lastOnline else { return .online(.major) }
            return .online(fingerprint.change(from: lastOnline))
        }
        // The first update only records where we are; nothing to do until it differs.
        guard let lastOnline, lastOnline != fingerprint else { return nil }
        let change = fingerprint.change(from: lastOnline)
        return change == .same ? nil : .online(change)
    }

    /// The Mac is about to sleep: nothing works until it wakes, and what the core holds is kept.
    mutating func willSleep() -> NetworkEvent {
        connectivity = .asleep
        wakeGrace = nil
        return .asleep
    }

    /// The Mac woke up. `current` is the path as it is now (nil when unknown: the network is then assumed to be there, and
    /// the path monitor reports otherwise). An unusable network stays offline, never online, so the core does not start its
    /// health checks against nothing; a usable one is reported with what changed since before the sleep.
    mutating func didWake(current: NetworkFingerprint? = nil) -> NetworkEvent {
        if let current, !current.satisfied {
            connectivity = .offline
            wakeGrace = nil
            return .offline
        }
        let baseline = lastOnline
        connectivity = .online
        let change: NetworkChange
        if let current, let baseline {
            change = current.change(from: baseline)
        } else {
            change = current == nil ? .same : .major
        }
        if let current { lastOnline = current }
        if let baseline { wakeGrace = (baseline, change, current) }
        return .online(change)
    }

    /// The first update after a wake is long past: later updates are compared with the latest state again.
    mutating func endWakeGrace() { wakeGrace = nil }
}

/// Debounces path updates (the system sends several in a row while an interface comes up) and feeds the settled one to
/// a `NetworkChangeDecider`. Not thread-safe: call everything from one serial queue, on which `schedule` also runs
/// its work. `schedule(delay, work)` returns a function that cancels the work.
final class NetworkChangeCoordinator: @unchecked Sendable {
    typealias Schedule = (TimeInterval, @escaping () -> Void) -> () -> Void

    private let debounce: TimeInterval
    private let wakeGraceInterval: TimeInterval
    private let schedule: Schedule
    private let apply: (NetworkEvent) -> Void
    private var decider = NetworkChangeDecider()
    private var cancelPending: (() -> Void)?
    private var cancelGrace: (() -> Void)?
    private var seenFirstUpdate = false

    init(debounce: TimeInterval = 1, wakeGrace: TimeInterval = 10, schedule: @escaping Schedule,
         apply: @escaping (NetworkEvent) -> Void) {
        self.debounce = debounce
        self.wakeGraceInterval = wakeGrace
        self.schedule = schedule
        self.apply = apply
    }

    /// The connectivity the core was last told.
    var connectivity: NetworkConnectivity { decider.connectivity }

    /// A path update; only the last one within the debounce interval counts (the very first one counts at once).
    func pathChanged(_ fingerprint: NetworkFingerprint) {
        cancelPending?()
        cancelPending = nil
        if !seenFirstUpdate {
            // The path as the monitor starts: no flap to wait out, and an extension that starts without a network should tell
            // the core before its providers run their first checks.
            seenFirstUpdate = true
            if let event = decider.settled(fingerprint) { apply(event) }
            return
        }
        cancelPending = schedule(debounce) { [self] in
            cancelPending = nil
            if let event = decider.settled(fingerprint) { apply(event) }
        }
    }

    func willSleep() {
        cancelPending?()
        cancelPending = nil
        cancelGrace?()
        cancelGrace = nil
        apply(decider.willSleep())
    }

    /// `current` is the path as it is after the wake (see `NetworkChangeDecider.didWake`).
    func didWake(current: NetworkFingerprint? = nil) {
        cancelPending?()
        cancelPending = nil
        cancelGrace?()
        apply(decider.didWake(current: current))
        cancelGrace = schedule(wakeGraceInterval) { [self] in
            cancelGrace = nil
            decider.endWakeGrace()
        }
    }

    func cancel() {
        cancelPending?()
        cancelPending = nil
        cancelGrace?()
        cancelGrace = nil
    }
}
