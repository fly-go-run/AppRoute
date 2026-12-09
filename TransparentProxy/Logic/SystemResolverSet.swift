import Foundation
import Network
import os.log

/// The system's current resolvers (DNS9, `docs/specs/DNS9-system-resolver-dns-stays-with-the-system.md`): the `ServerAddresses` of
/// the global DNS entry and of every service entry (scoped and supplemental resolvers, so an office VPN's split DNS counts), as IP
/// addresses. A 跟随默认 app's DNS to one of them on the local network is handed to the system, so it does not die with the extension;
/// one off the local network (the office hands out public resolvers) is handed over too, but only after the core says the rules send it
/// DIRECT (BP2, `docs/specs/BP2-ip-decided-direct-to-the-system.md`).
///
/// Pure value: `NetworkWatcher` builds one on each DNS key change and publishes it to `SystemResolverStore`; flow entry only reads the
/// store and never asks the system. Addresses are compared by bytes: an IPv4-mapped IPv6 address is the IPv4 address, and a link-local
/// zone (`fe80::1%en0`) is dropped.
struct SystemResolverSet: Equatable, Sendable {
    private(set) var addresses: Set<[UInt8]> = []

    init() {}

    /// Text as the store writes it. What does not parse (a name, garbage) is skipped; nothing parsed gives an empty set, so nothing
    /// is bypassed.
    init(servers: [String]) {
        for server in servers {
            if let bytes = Self.bytes(of: server) { addresses.insert(bytes) }
        }
    }

    var isEmpty: Bool { addresses.isEmpty }

    /// The canonical text of each address, sorted: for the one log line per change (addresses only).
    var descriptions: [String] { addresses.compactMap(Self.text(of:)).sorted() }

    private static func text(of bytes: [UInt8]) -> String? {
        if bytes.count == 4 { return IPv4Address(Data(bytes))?.debugDescription }
        if bytes.count == 16 { return IPv6Address(Data(bytes))?.debugDescription }
        return nil
    }

    func contains(_ address: [UInt8]) -> Bool {
        Self.normalized(address).map(addresses.contains) ?? false
    }

    /// Whether a flow's initial endpoint is a DNS query to one of the system's resolvers on the local network: an IP literal (never
    /// a name) on port 53, local by `LocalNetwork` (so not the tailnet, not the fake-IP range) and in this set. False while this run
    /// issues fake IPs (enhanced mode is unchanged in v1). Prefix and set checks only, never a lookup.
    func serves(_ endpoint: NWEndpoint, issuingFakeIPs: Bool) -> Bool {
        localServed(endpoint, issuingFakeIPs: issuingFakeIPs) != nil
    }

    /// The address (text) of a flow's initial endpoint when it is a DNS query to one of the system's current resolvers on the local
    /// network (`serves` is true). Prefix and set checks only, never a lookup.
    func localServed(_ endpoint: NWEndpoint, issuingFakeIPs: Bool) -> String? {
        guard !issuingFakeIPs, !addresses.isEmpty,
              case let .hostPort(host, port) = endpoint, port.rawValue == LocalNetwork.dnsPort else { return nil }
        let raw: [UInt8]
        switch host {
        case let .ipv4(address): raw = [UInt8](address.rawValue)
        case let .ipv6(address): raw = [UInt8](address.rawValue)
        case .name: return nil
        @unknown default: return nil
        }
        guard let bytes = Self.normalized(raw), servesLocal(bytes) else { return nil }
        return Self.text(of: bytes)
    }

    /// The address (text) of a flow's initial endpoint when it is a DNS query to any of the system's current resolvers eligible for
    /// bypass (either on the local network or off it). Nil while issuing fake IPs, for non-port-53, loopback, tailnet or unknown servers.
    func servedAddress(_ endpoint: NWEndpoint, issuingFakeIPs: Bool) -> String? {
        localServed(endpoint, issuingFakeIPs: issuingFakeIPs) ?? offLocalServed(endpoint, issuingFakeIPs: issuingFakeIPs)
    }

    /// BP2: the address (text) of a flow's initial endpoint when it is a DNS query to one of the system's current resolvers that is NOT
    /// on the local network (that case is `serves`'s and asks nobody): an IP literal on port 53, in this set, not the tailnet, not
    /// loopback or unspecified (a local forwarder is no public resolver), and not while this run issues fake IPs. The core still has to
    /// say the rules send it DIRECT before the flow is handed over. Prefix and set checks only, never a lookup.
    func offLocalServed(_ endpoint: NWEndpoint, issuingFakeIPs: Bool) -> String? {
        guard !issuingFakeIPs, !addresses.isEmpty,
              case let .hostPort(host, port) = endpoint, port.rawValue == LocalNetwork.dnsPort else { return nil }
        let raw: [UInt8]
        switch host {
        case let .ipv4(address): raw = [UInt8](address.rawValue)
        case let .ipv6(address): raw = [UInt8](address.rawValue)
        case .name: return nil
        @unknown default: return nil
        }
        guard let bytes = Self.normalized(raw), addresses.contains(bytes) else { return nil }
        let local = bytes.count == 4 ? LocalNetwork.contains(ipv4: bytes) : LocalNetwork.contains(ipv6: bytes)
        let tailnet = bytes.count == 4 ? TailnetAddress.contains(ipv4: bytes) : TailnetAddress.contains(ipv6: bytes)
        let loopback = bytes.count == 4 ? bytes[0] == 127 : bytes == [UInt8](repeating: 0, count: 15) + [1]
        guard !local, !tailnet, !loopback, bytes.contains(where: { $0 != 0 }) else { return nil }
        return Self.text(of: bytes)
    }

    /// The same check for an address literal and port as text (the route preview's request).
    func serves(host: String, port: UInt16, issuingFakeIPs: Bool) -> Bool {
        guard !issuingFakeIPs, port == LocalNetwork.dnsPort, let bytes = Self.bytes(of: host) else { return false }
        return servesLocal(bytes)
    }

    private func servesLocal(_ address: [UInt8]) -> Bool {
        guard let bytes = Self.normalized(address) else { return false }
        let local = bytes.count == 4 ? LocalNetwork.contains(ipv4: bytes) : LocalNetwork.contains(ipv6: bytes)
        return local && addresses.contains(bytes)
    }

    /// IPv4 as 4 bytes, IPv6 as 16, an IPv4-mapped IPv6 address as its IPv4 form.
    private static func normalized(_ address: [UInt8]) -> [UInt8]? {
        switch address.count {
        case 4: return address
        case 16:
            if address[..<10].allSatisfy({ $0 == 0 }), address[10] == 0xFF, address[11] == 0xFF { return Array(address[12...]) }
            return address
        default: return nil
        }
    }

    private static func bytes(of text: String) -> [UInt8]? {
        let literal = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        if let v4 = IPv4Address(literal) { return [UInt8](v4.rawValue) }
        if let v6 = IPv6Address(literal) { return normalized([UInt8](v6.rawValue)) }
        return nil
    }
}

/// The published set: the watcher replaces it, every flow reads it. A plain lock around a value copy, never a system call.
final class SystemResolverStore: Sendable {
    private let state = OSAllocatedUnfairLock(initialState: SystemResolverSet())

    var current: SystemResolverSet { state.withLock { $0 } }

    /// Returns whether the set changed (the caller logs once per change).
    @discardableResult
    func replace(_ set: SystemResolverSet) -> Bool {
        state.withLock { current in
            guard current != set else { return false }
            current = set
            return true
        }
    }
}
