import Foundation

/// What the 内网域名 sheet shows (IN1): the owner's list and the domains the current network names that are not in effect yet.
/// Nothing found here is applied until the owner adds it: a VPN's match domains select a resolver, they grant no routing, and a
/// café can push any search domain.
enum IntranetDomainList {
    struct Candidate: Equatable, Identifiable, Sendable {
        enum Source: Equatable, Sendable {
            /// A supplemental resolver's match domain (a VPN's split DNS).
            case splitDNS
            /// A search domain of the network.
            case searchDomain
        }

        var domain: String
        var source: Source
        var id: String { domain }

        /// Where it came from, for the tooltip.
        var sourceText: String {
            switch source {
            case .splitDNS: String(localized: "分域解析")
            case .searchDomain: String(localized: "搜索域")
            }
        }
    }

    /// The zones and search domains not already in effect, zones first. A domain at or under a suffix in effect is in effect; one
    /// that is only a parent of a suffix is not. A name that normalises to nothing valid (an address, a single `arpa` label) is left out.
    static func candidates(zones: [String], searchDomains: [String], user: [String]) -> [Candidate] {
        let effective = IntranetDomains.effective(user: user)
        var seen = Set<String>()
        var out: [Candidate] = []
        for (list, source) in [(zones, Candidate.Source.splitDNS), (searchDomains, .searchDomain)] {
            for raw in list {
                guard case let .success(domain) = IntranetDomains.normalize(raw), seen.insert(domain).inserted,
                      !effective.contains(where: { IntranetDomains.isUnder(domain, $0) }) else { continue }
                out.append(Candidate(domain: domain, source: source))
            }
        }
        return out
    }

    /// `*.corp.example.com`: how a suffix is shown.
    static func display(_ suffix: String) -> String { "*." + suffix }

    /// The value on the 规则 row: how many suffixes the owner added, in the unit of the rows above it; 未添加 while there are none (the
    /// built-in ones are in the sheet).
    static func countText(user: [String]) -> String { user.isEmpty ? String(localized: "未添加") : String(localized: "\(user.count) 条") }

    /// The profile with the owner's list replaced (a profile is created when there is none).
    static func profile(_ profile: RoutingProfile?, setting user: [String]) -> RoutingProfile {
        var next = profile ?? RoutingProfile()
        next.intranetDomains = user
        return next
    }
}
