import Foundation

/// Names the system resolver (mDNS, the local search domain, home-network naming) answers and a public resolver never
/// can: `*.local`, `*.home.arpa` (RFC 8375), `*.service.arpa`, `ipv4only.arpa` (the NAT64 probe) and
/// single-label hostnames (`nas`, `printer`). Non-strict apps' flows to them go straight back to the system, which
/// resolves them with its own libraries; the core's direct DNS cannot see mDNS (docs/research/surge-experience.md 1.8).
enum LocalName {
    private static let suffixes = [".local", ".home.arpa", ".service.arpa"]

    /// `hostname` is the name the app connected with (nil when it connected by IP: never a local name here).
    static func matches(_ hostname: String?) -> Bool {
        guard var name = hostname?.lowercased() else { return false }
        if name.hasSuffix(".") { name.removeLast() }
        // An IPv6 literal has no dots but is not a name.
        guard !name.isEmpty, !name.contains(":"), !name.contains("%") else { return false }
        return !name.contains(".") || suffixes.contains { name.hasSuffix($0) } || name == "ipv4only.arpa"
    }
}
