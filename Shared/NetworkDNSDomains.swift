import Foundation
import SystemConfiguration

/// The DNS domains the system's configuration names (IN1): the match domains of supplemental resolvers (a company VPN's split DNS)
/// and the search domains. Read from the dynamic store by the extension (split-DNS forwarding, the DNS proxy) and by the app
/// (the 内网域名 page offers them). The parsing is pure, so a test drives it with dictionaries.
enum NetworkDNSDomains {
    static let serviceDNSPattern = "State:/Network/Service/[^/]+/DNS"
    static let globalDNSKey = "State:/Network/Global/DNS"

    /// A domain worth keeping: not empty, not a reverse zone (`*.in-addr.arpa`, `*.ip6.arpa`), not `local` (mDNS).
    static func usable(_ domain: String) -> String? {
        var name = domain.trimmingCharacters(in: .whitespaces).lowercased()
        while name.hasSuffix(".") { name.removeLast() }
        while name.hasPrefix(".") { name.removeFirst() }
        guard !name.isEmpty, name != "local", name != "arpa",
              !name.hasSuffix(".in-addr.arpa"), name != "in-addr.arpa", !name.hasSuffix(".ip6.arpa"), name != "ip6.arpa" else { return nil }
        return name
    }

    /// The union of the non-empty `SupplementalMatchDomains` of the service DNS entries, sorted. A supplemental resolver without
    /// match domains (a proxy client's, say) contributes nothing.
    static func splitZones(services: [[String: Any]]) -> [String] {
        var zones = Set<String>()
        for service in services {
            for domain in service["SupplementalMatchDomains"] as? [String] ?? [] {
                if let name = usable(domain) { zones.insert(name) }
            }
        }
        return zones.sorted()
    }

    /// The `SearchDomains` of the global and the service DNS entries, sorted and unique.
    static func searchDomains(global: [String: Any]?, services: [[String: Any]]) -> [String] {
        var domains = Set<String>()
        for entry in ([global].compactMap { $0 }) + services {
            for domain in entry["SearchDomains"] as? [String] ?? [] {
                if let name = usable(domain) { domains.insert(name) }
            }
        }
        return domains.sorted()
    }

    /// The `ServerAddresses` of the global and every service DNS entry (scoped and supplemental resolvers, a VPN's split DNS
    /// included), as written, unique and sorted (DNS9). `SystemResolverSet` turns them into addresses.
    static func serverAddresses(global: [String: Any]?, services: [[String: Any]]) -> [String] {
        var servers = Set<String>()
        for entry in ([global].compactMap { $0 }) + services {
            for server in entry["ServerAddresses"] as? [String] ?? [] { servers.insert(server) }
        }
        return servers.sorted()
    }

    /// What `DNSConfiguration` reports for the whole system right now.
    struct Snapshot: Equatable, Sendable {
        var zones: [String] = []
        var searchDomains: [String] = []
        /// Every resolver address the system's DNS entries name (`serverAddresses`).
        var servers: [String] = []
        /// Everything that, changed, means the resolvers answer differently: the servers and domains of every service entry and
        /// the global one, as a stable text. Never logged.
        var signature: String = ""
    }

    /// Reads the dynamic store (empty when it cannot be read).
    static func current() -> Snapshot {
        guard let store = SCDynamicStoreCreate(nil, "AppRoute" as CFString, nil, nil) else { return Snapshot() }
        // Read the global and scoped resolvers together, even while a VPN
        // is replacing a service. Never mix two generations of the store.
        guard var services = SCDynamicStoreCopyMultiple(store, [globalDNSKey] as CFArray,
                                                       [serviceDNSPattern] as CFArray) as? [String: [String: Any]]
        else { return Snapshot() }
        let global = services.removeValue(forKey: globalDNSKey)
        let list = Array(services.values)
        return Snapshot(zones: splitZones(services: list), searchDomains: searchDomains(global: global, services: list),
                        servers: serverAddresses(global: global, services: list),
                        signature: signature(global: global, services: services))
    }

    /// The fields that decide how names resolve, sorted by key. The service id is part of the key, so a VPN's entry coming or going
    /// changes it.
    static func signature(global: [String: Any]?, services: [String: [String: Any]]) -> String {
        func line(_ key: String, _ entry: [String: Any]) -> String {
            let fields = ["ServerAddresses", "SupplementalMatchDomains", "SearchDomains", "SupplementalMatchOrders", "InterfaceName"]
                .map { name -> String in
                    if let values = entry[name] as? [String] { return values.joined(separator: ",") }
                    if let values = entry[name] as? [NSNumber] { return values.map(\.stringValue).joined(separator: ",") }
                    return (entry[name] as? String) ?? ""
                }
            return ([key] + fields).joined(separator: "|")
        }
        var lines = services.keys.sorted().map { line($0, services[$0] ?? [:]) }
        if let global { lines.append(line(globalDNSKey, global)) }
        return lines.joined(separator: "\n")
    }
}
