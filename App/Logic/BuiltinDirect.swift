import Foundation
import Network

/// The rules the core adds to every configuration right after the app policies: the login-page probes and the system
/// services, all DIRECT. The lists live in `rust-core/src/builtin.rs` (and `core/engine/config.go` until the Go core retires);
/// the app does not link the core, so this copy is for the 规则 page and the generated-config view. A Swift test compares it
/// with the Go file and `swift_display_copies_match` in builtin.rs reads this file, so the copies cannot drift apart.
enum BuiltinDirect {
    static let captiveHeader = "# 登录页检测（由 AppRoute 内置）"
    static let captiveFooter = "# 登录页检测结束"
    static let systemHeader = "# 系统服务（由 AppRoute 内置）"
    static let systemFooter = "# 系统服务结束"

    static let localNetworkHeader = "# 本地网络（由 AppRoute 内置）"
    static let localNetworkFooter = "# 本地网络结束"

    /// The local network goes DIRECT for every app, strict ones included, except DNS queries (port 53). The ranges equal
    /// `LocalNetwork.ranges`, which the extension uses for TCP; a test compares both with the core's lists.
    static let localNetworkRules = [
        "AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR,172.16.0.0/12,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR,192.168.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR,169.254.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR,224.0.0.0/4,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR,255.255.255.255/32,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR6,fe80::/10,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR6,fc00::/7,no-resolve),(NOT,((IP-CIDR6,fd7a:115c:a1e0::/48,no-resolve))),(NOT,((DST-PORT,53)))),DIRECT",
        "AND,((IP-CIDR6,ff00::/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
    ]

    static var localNetworkBlock: [String] { [localNetworkHeader] + localNetworkRules + [localNetworkFooter] }

    /// The address range of each rule above (`AND,((IP-CIDR,10.0.0.0/8,no-resolve),...`).
    static var localNetworkRanges: [String] { localNetworkRules.map { $0.components(separatedBy: ",")[2] } }

    /// The tailnet's range, inside fc00::/7 and kept out of the block.
    static let localNetworkExcluded = "fd7a:115c:a1e0::/48"

    /// A custom IP rule whose whole range is local and whose target is not DIRECT: the built-in block sends such traffic
    /// DIRECT first, so the rule never fires (port 53 excepted, which the block leaves to the rules).
    static func isShadowedByLocalNetwork(_ rule: RulesDocument.Rule) -> Bool {
        guard rule.type == "IP-CIDR" || rule.type == "IP-CIDR6", rule.target.uppercased() != "DIRECT",
              let prefix = CIDR(rule.value), let excluded = CIDR(localNetworkExcluded),
              !prefix.overlaps(excluded) else { return false }
        return localNetworkRanges.contains { CIDR($0).map { prefix.isInside($0) } ?? false }
    }

    private struct CIDR {
        let bytes: [UInt8]
        let bits: Int

        init?(_ text: String) {
            let parts = text.components(separatedBy: "/")
            guard parts.count == 2, let bits = Int(parts[1]) else { return nil }
            if let v4 = IPv4Address(parts[0]) { bytes = [UInt8](v4.rawValue) } else if let v6 = IPv6Address(parts[0]) {
                bytes = [UInt8](v6.rawValue)
            } else { return nil }
            guard (0...bytes.count * 8).contains(bits) else { return nil }
            self.bits = bits
        }

        /// The first `count` bits equal.
        private func matches(_ other: CIDR, bits count: Int) -> Bool {
            guard bytes.count == other.bytes.count else { return false }
            for i in 0..<count where (bytes[i / 8] >> (7 - UInt8(i % 8))) & 1 != (other.bytes[i / 8] >> (7 - UInt8(i % 8))) & 1 { return false }
            return true
        }

        func isInside(_ range: CIDR) -> Bool { bits >= range.bits && matches(range, bits: range.bits) }
        func overlaps(_ other: CIDR) -> Bool { matches(other, bits: min(bits, other.bits)) }
    }

    /// The rule the core reports for a flow the local-network block carried: an AND rule of one of the ranges and "not port 53",
    /// in the form the controller writes its payload, `((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))`.
    static func isLocalNetworkRule(type: String, payload: String?) -> Bool {
        guard let payload, RuleTypeNames.key(type) == "and", payload.hasPrefix("(("),
              payload.hasSuffix(" && (NOT,(!(DstPort,53))))") else { return false }
        let parts = payload.dropFirst(2).prefix { $0 != ")" }.components(separatedBy: ",")
        return parts.count == 2 && ["ipcidr", "ipcidr6"].contains(RuleTypeNames.key(parts[0])) && localNetworkRanges.contains(parts[1].lowercased())
    }

    // MARK: intranet names (IN1)

    static var intranetHeader: String { IntranetDomains.header }
    static var intranetFooter: String { IntranetDomains.footer }

    /// The 内网域名 block as the core writes it: the built-in suffixes, then the owner's.
    static func intranetBlock(user: [String]) -> [String] { IntranetDomains.block(user: user) }

    /// The suffix of a core flow's rule, when it is the 内网域名 one: an AND of a domain suffix and the inbound name `approute`,
    /// in the form the controller writes its payload, `((DomainSuffix,corp.test) && (InName,approute))`.
    static func intranetSuffix(type: String, payload: String?) -> String? {
        guard let payload, RuleTypeNames.key(type) == "and", payload.hasPrefix("(("),
              payload.lowercased().hasSuffix(" && (inname,approute))") else { return nil }
        let first = payload.dropFirst(2).prefix { $0 != ")" }.components(separatedBy: ",")
        guard first.count == 2, RuleTypeNames.key(first[0]) == "domainsuffix" else { return nil }
        return first[1]
    }

    /// A custom domain rule at or under an intranet suffix with a target other than DIRECT: the built-in rule answers a non-strict
    /// flow first, so the rule fires only for a strict app.
    static func isShadowedByIntranet(_ rule: RulesDocument.Rule, user: [String]) -> Bool {
        guard ["DOMAIN", "DOMAIN-SUFFIX"].contains(rule.type.uppercased()), rule.target.uppercased() != "DIRECT" else { return false }
        let value = IntranetDomains.clean(rule.value)
        return IntranetDomains.effective(user: user).contains { IntranetDomains.isUnder(value, $0) }
    }

    static let captiveHosts = [
        "captive.apple.com",
        "www.apple.com",
        "connectivitycheck.gstatic.com",
        "www.msftconnecttest.com",
        "detectportal.firefox.com",
        "nmcheck.gnome.org",
    ]

    static let systemRules = [
        "DOMAIN-SUFFIX,push.apple.com,DIRECT",
        "DOMAIN-SUFFIX,time.apple.com,DIRECT",
        "DOMAIN-SUFFIX,time-ios.apple.com,DIRECT",
        "DOMAIN-SUFFIX,time-macos.apple.com,DIRECT",
        "DOMAIN-SUFFIX,swscan.apple.com,DIRECT",
        "DOMAIN-SUFFIX,swdist.apple.com,DIRECT",
        "DOMAIN-SUFFIX,swcdn.apple.com,DIRECT",
        "DOMAIN-SUFFIX,updates.cdn-apple.com,DIRECT",
        "DOMAIN-SUFFIX,gs-loc.apple.com,DIRECT",
        "PROCESS-PATH,/usr/libexec/apsd,DIRECT",
        "PROCESS-PATH,/usr/libexec/locationd,DIRECT",
    ]

    static var captiveRules: [String] { captiveHosts.map { "DOMAIN,\($0),DIRECT" } }

    static var count: Int { captiveHosts.count + systemRules.count }

    /// The two blocks as the core writes them.
    static var blocks: [String] {
        [captiveHeader] + captiveRules + [captiveFooter] + [systemHeader] + systemRules + [systemFooter]
    }

    /// The rules text as the core ends up with it: the local-network block first, the 内网域名 block (`intranetDomains` are the
    /// owner's suffixes) right after it, then the app-policy block, the two other built-in blocks right after it (at the top of
    /// the rest when there is no policy block), then the stored rules. Mirrors `withBuiltinBlocks` in core/engine/config.go.
    /// With the built-in Tailscale on, its block is the very first thing, above the local-network block (`TailscaleBuiltin`). In
    /// 全局 and 直连 the stored rules are replaced by the mode's one `MATCH` (`OutboundMode.rules`), below all of those blocks.
    static func composed(policies: [AppPolicy], rules: String, tailscale: Bool = false, mode: OutboundMode = .rule,
                         intranetDomains: [String] = []) -> String {
        let lines = RoutingRules.compose(policies: policies, userRules: rules, mode: mode).components(separatedBy: "\n")
        var at = 0
        if lines.first == RoutingRules.policyHeader, let footer = lines.firstIndex(of: RoutingRules.policyFooter) { at = footer + 1 }
        let composed = Array(lines[..<at]) + blocks + Array(lines[at...])
        return ((tailscale ? TailscaleBuiltin.block : []) + localNetworkBlock + intranetBlock(user: intranetDomains) + composed)
            .joined(separator: "\n")
    }
}
