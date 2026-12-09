import Foundation
import Network

/// The local network (LAN1, `docs/specs/LAN1-local-network-direct.md`): destinations every non-blocked app reaches directly,
/// strict ones included, so routers, NAS, printers, AirDrop and office intranet addresses work and never leave the LAN.
///
/// One definition with the core: `ranges` equals `LocalNetworkRanges` in
/// `V2/exit/localnet.go` (a test reads that file), and the core's built-in 本地网络 block
/// carries the same ranges for UDP. Not local: 100.64.0.0/10 and the tailnet's fd7a:115c:a1e0::/48 (they keep their rules), the
/// enhanced-mode fake-IP range and loopback. Destination port 53 is never local: a DNS query to the router in plaintext would hand
/// the app the local resolver's (possibly poisoned) answers; the core answers it as DNS1 does.
enum LocalNetwork {
    static let ranges = [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
        "fe80::/10", "fc00::/7", "ff00::/8",
    ]
    /// Link-local, multicast and broadcast subset of `ranges`: confined to the local L2 link (never globally routable and
    /// never shared with internet UDP traffic). Both TCP and UDP to these ranges (excluding port 53) are handed directly
    /// back to macOS so native socket flags (AWDL P2P, multicast, negotiated local source ports) stay intact for iPhone
    /// Mirroring, Sidecar, AirDrop, AirPlay, Continuity and Bonjour.
    static let linkScopedRanges = [
        "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
        "fe80::/10", "ff00::/8",
    ]
    /// Inside the ranges above but kept out of them.
    static let excluded = ["fd7a:115c:a1e0::/48"]
    static let dnsPort: UInt16 = 53

    private struct Prefix {
        let bytes: [UInt8]
        let bits: Int

        init?(_ cidr: String) {
            let parts = cidr.split(separator: "/")
            guard parts.count == 2, let bits = Int(parts[1]) else { return nil }
            if let v4 = IPv4Address(String(parts[0])) { bytes = [UInt8](v4.rawValue) } else if let v6 = IPv6Address(String(parts[0])) {
                bytes = [UInt8](v6.rawValue)
            } else { return nil }
            self.bits = bits
        }

        func contains(_ address: [UInt8]) -> Bool {
            guard address.count == bytes.count else { return false }
            let whole = bits / 8
            if address[..<whole] != bytes[..<whole] { return false }
            let rest = bits % 8
            if rest == 0 { return true }
            let mask = UInt8(truncatingIfNeeded: 0xFF << (8 - rest))
            return address[whole] & mask == bytes[whole] & mask
        }
    }

    private static let included = ranges.compactMap(Prefix.init)
    private static let linkScoped = linkScopedRanges.compactMap(Prefix.init)
    private static let kept = excluded.compactMap(Prefix.init)

    static func contains(ipv4 octets: [UInt8]) -> Bool {
        octets.count == 4 && included.contains { $0.contains(octets) }
    }

    /// An IPv4-mapped address (::ffff:a.b.c.d) is judged as the IPv4 address.
    static func contains(ipv6 bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        if bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF { return contains(ipv4: Array(bytes[12...])) }
        return included.contains { $0.contains(bytes) } && !kept.contains { $0.contains(bytes) }
    }

    static func isLinkScoped(ipv4 octets: [UInt8]) -> Bool {
        octets.count == 4 && linkScoped.contains { $0.contains(octets) }
    }

    /// An IPv4-mapped address (::ffff:a.b.c.d) is judged as the IPv4 address.
    static func isLinkScoped(ipv6 bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        if bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF { return isLinkScoped(ipv4: Array(bytes[12...])) }
        return linkScoped.contains { $0.contains(bytes) }
    }

    /// The flow's destination (an IP endpoint, never a name) is local and not a DNS query. Prefix checks only, never a lookup.
    static func contains(_ endpoint: NWEndpoint) -> Bool {
        guard case let .hostPort(host, port) = endpoint, port.rawValue != dnsPort else { return false }
        switch host {
        case let .ipv4(address): return contains(ipv4: [UInt8](address.rawValue))
        case let .ipv6(address): return contains(ipv6: [UInt8](address.rawValue))
        case .name: return false
        @unknown default: return false
        }
    }

    /// The flow's destination (an IP endpoint, never a name) is link-local, multicast or broadcast and not a DNS query.
    static func isLinkScoped(_ endpoint: NWEndpoint) -> Bool {
        guard case let .hostPort(host, port) = endpoint, port.rawValue != dnsPort else { return false }
        switch host {
        case let .ipv4(address): return isLinkScoped(ipv4: [UInt8](address.rawValue))
        case let .ipv6(address): return isLinkScoped(ipv6: [UInt8](address.rawValue))
        case .name: return false
        @unknown default: return false
        }
    }
}
