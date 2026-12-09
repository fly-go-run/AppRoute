import Darwin
import Foundation
import SystemConfiguration

/// Evidence of another tunnel taking the system route or the addresses commonly used for fake DNS answers.
/// AppRoute's transparent proxy and DNS proxy create no tunnel interface, so these cannot be its own addresses.
struct NetworkConflict: Equatable, Sendable {
    var defaultInterfaces: [String]
    var fakeIPInterfaces: [String]

    var help: String {
        var lines: [String] = []
        if !defaultInterfaces.isEmpty {
            lines.append("系统主接口为 \(defaultInterfaces.joined(separator: "、"))")
        }
        if !fakeIPInterfaces.isEmpty {
            lines.append("\(fakeIPInterfaces.joined(separator: "、")) 使用假 IP 常用地址")
        }
        lines.append("部分应用的域名解析和出口可能由其他 VPN 决定")
        return lines.joined(separator: "\n")
    }

    /// An idle utun, a corporate split-DNS service, or an ordinary private address is not evidence of a conflict.
    static func detect(defaultInterfaces: [String], tunnelAddresses: [String: [String]]) -> NetworkConflict? {
        let routes = Set(defaultInterfaces.filter(isTunnel)).sorted()
        let fake = tunnelAddresses.keys.filter { name in
            isTunnel(name) && (tunnelAddresses[name] ?? []).contains(where: isFakeAddress)
        }.sorted()
        guard !routes.isEmpty || !fake.isEmpty else { return nil }
        return NetworkConflict(defaultInterfaces: routes, fakeIPInterfaces: fake)
    }

    private static func isTunnel(_ name: String) -> Bool {
        ["utun", "ipsec", "ppp"].contains { prefix in
            guard name.hasPrefix(prefix) else { return false }
            let suffix = name.dropFirst(prefix.count)
            return !suffix.isEmpty && suffix.allSatisfy { $0.isASCII && $0.isNumber }
        }
    }

    /// Also names a flow's address in the 连接 inspector (EM1).
    static func isFakeAddress(_ text: String) -> Bool {
        // The /15 covers the usual 198.18/16 and clients using its adjacent /16. No DNS lookup is performed.
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { part -> UInt8? in
            guard !part.isEmpty, part.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
            return UInt8(part)
        }
        return isFakeAddress(octets: octets)
    }

    static func isFakeAddress(octets: [UInt8]) -> Bool {
        octets.count == 4 && octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
    }

    /// Read-only local observations. Failure to read a field yields no claim about that field.
    static func current() -> NetworkConflict? {
        let store = SCDynamicStoreCreate(nil, "AppRoute.network-conflict" as CFString, nil, nil)
        var routes: [String] = []
        if let store {
            for family in ["IPv4", "IPv6"] {
                if let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/\(family)" as CFString) as? [String: Any],
                   let name = value["PrimaryInterface"] as? String {
                    routes.append(name)
                }
            }
        }
        var addresses: [String: [String]] = [:]
        var list: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&list) == 0, let first = list {
            defer { freeifaddrs(list) }
            for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
                let info = entry.pointee
                let name = String(cString: info.ifa_name)
                guard isTunnel(name), Int32(info.ifa_flags) & IFF_UP != 0,
                      let address = info.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    addresses[name, default: []].append(String(decoding: bytes, as: UTF8.self))
                }
            }
        }
        return detect(defaultInterfaces: routes, tunnelAddresses: addresses)
    }
}
