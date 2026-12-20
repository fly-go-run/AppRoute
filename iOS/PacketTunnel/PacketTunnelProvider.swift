import Darwin
import Foundation
import Network
import NetworkExtension
import os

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
