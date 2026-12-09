import Foundation
import Network

/// BP1 and BP2 (`docs/specs/BP1-rule-direct-tcp-to-the-system.md`, `docs/specs/BP2-ip-decided-direct-to-the-system.md`): which flows the
/// extension asks the core "do the rules send this DIRECT?", before `FlowDecision` may hand them to the system. The core is asked only
/// for a flow that is otherwise a plain core flow of a 跟随默认 app, in two cases: a TCP flow (with the hostname the app used, or by
/// address when it has none) and a DNS query to a current system resolver off the local network. The core declines the
/// by-address shortcut for TCP that can carry a sniffed hostname. Every other policy, state and
/// destination class never reaches it, so no strict, 代理, 拦截, 直连, fake-IP, tailnet or other-port-53 flow can take these paths.
enum RuleDirectAsk {
    /// What the core is asked: the network, the name the app used (empty when it connected by address), the address (the one the
    /// system resolved for the name, or the destination itself when `host` is empty; "" when the endpoint was a name too) and the port.
    struct Question: Equatable {
        var host: String
        var ip: String
        var port: UInt16
        var network: String = "tcp"
    }

    /// The question for a TCP flow, or nil when the core must not be asked.
    /// - Parameters:
    ///   - policy: the app's policy action, nil for 跟随默认.
    ///   - verdict: the flow's verdict without `ruleDirect`. Only a bare core verdict (no strict or direct flag, no reason) is asked
    ///     about: that is a 跟随默认 or non-strict 代理 flow with routing active, a fake-IP flow included.
    ///   - hostname: the name the app used (`remoteHostname`), nil or empty when it connected by address.
    ///   - systemAddress: the remote endpoint's IP when the app connected by name (`FlowDestination.Value.systemAddress`).
    ///   - endpointAddress: the remote endpoint's IP as text when it is an IP literal, nil for a name endpoint. A flow without a
    ///     hostname (or whose hostname is itself an address) is asked by this address (BP2).
    static func question(policy: AppPolicy.Action?, verdict: FlowDecision.Verdict, hostname: String?, systemAddress: String?,
                         endpointAddress: String?, port: UInt16, fakeIPDestination: Bool, tailnetDestination: Bool) -> Question? {
        guard policy == nil, verdict == FlowDecision.Verdict(action: .core, handling: .core),
              !fakeIPDestination, !tailnetDestination, port != LocalNetwork.dnsPort else { return nil }
        if let hostname, !hostname.isEmpty, RoutePreviewDecision.IPLiteral(hostname) == nil {
            return Question(host: hostname, ip: systemAddress ?? "", port: port)
        }
        guard let endpointAddress, !endpointAddress.isEmpty else { return nil }
        return Question(host: "", ip: endpointAddress, port: port)
    }

    /// The queried domain name attached by macOS to a delegated DNS flow, or nil when absent or an IP literal.
    static func dnsQueryHost(_ hostname: String?) -> String? {
        guard let hostname, !hostname.isEmpty, RoutePreviewDecision.IPLiteral(hostname) == nil else { return nil }
        return hostname
    }

    /// DNS9: whether a DNS flow to a current local-network system resolver can go straight back to the system without asking the core.
    /// True when no queried domain is attached (raw resolver sockets) or when the queried domain is a local name (`*.local`, single label).
    /// When macOS attaches a real domain name (e.g. `daily-cloudcode-pa.googleapis.com`), the core is asked first (`dnsQuestion`) so
    /// proxy-routed domains do not leak to the local resolver.
    static func directLocalSystemDNS(endpoint: NWEndpoint, hostname: String?, resolvers: SystemResolverSet, issuingFakeIPs: Bool) -> Bool {
        guard resolvers.serves(endpoint, issuingFakeIPs: issuingFakeIPs) else { return false }
        guard let queryHost = dnsQueryHost(hostname) else { return true }
        return LocalName.matches(queryHost)
    }

    /// The question for a DNS query (TCP or UDP, `network`) to a current system resolver, or nil. Only the plain core verdict of a
    /// 跟随默认 app is asked about. When macOS attached a real queried domain (`hostname`), both local and off-local system resolvers are
    /// asked by that domain (with the resolver IP as fallback for undecidable/unlisted names); without a queried domain, only off-local
    /// resolvers are asked by address (BP2), while local resolvers are handled by `directLocalSystemDNS` (DNS9).
    static func dnsQuestion(policy: AppPolicy.Action?, verdict: FlowDecision.Verdict, endpoint: NWEndpoint, network: String,
                            hostname: String? = nil, resolvers: SystemResolverSet, issuingFakeIPs: Bool,
                            fakeIPDestination: Bool, tailnetDestination: Bool) -> Question? {
        guard policy == nil, verdict == FlowDecision.Verdict(action: .core, handling: .core),
              !fakeIPDestination, !tailnetDestination else { return nil }
        if let queryHost = dnsQueryHost(hostname), !LocalName.matches(queryHost) {
            guard let address = resolvers.servedAddress(endpoint, issuingFakeIPs: issuingFakeIPs) else { return nil }
            return Question(host: queryHost, ip: address, port: LocalNetwork.dnsPort, network: network)
        }
        guard let address = resolvers.offLocalServed(endpoint, issuingFakeIPs: issuingFakeIPs) else { return nil }
        return Question(host: "", ip: address, port: LocalNetwork.dnsPort, network: network)
    }

    /// The core's answer for a DNS query, or nil: asks (`ask`) only when `dnsQuestion` gives a question, so a flow of any other class
    /// never reaches the closure.
    static func dnsMatch(policy: AppPolicy.Action?, verdict: FlowDecision.Verdict, endpoint: NWEndpoint, network: String,
                         hostname: String? = nil, resolvers: SystemResolverSet, issuingFakeIPs: Bool, fakeIPDestination: Bool,
                         tailnetDestination: Bool, ask: (Question) -> CoreDirectMatch?) -> CoreDirectMatch? {
        guard let question = dnsQuestion(policy: policy, verdict: verdict, endpoint: endpoint, network: network, hostname: hostname,
                                         resolvers: resolvers, issuingFakeIPs: issuingFakeIPs, fakeIPDestination: fakeIPDestination,
                                         tailnetDestination: tailnetDestination) else { return nil }
        return ask(question)
    }
}

/// The core's yes (`AppRouteCoreMatchDirect`): the rule that decided and the route it ends at, for the flow's record.
struct CoreDirectMatch: Decodable, Equatable {
    var rule: String?
    var payload: String?
    /// Outermost group first, `DIRECT` last.
    var chain: [String]?
    /// `OutboundMode` raw value when the matched rule is the mode block's `MATCH`.
    var mode: String?

    var hasDetails: Bool { rule != nil || chain != nil }

    init(rule: String? = nil, payload: String? = nil, chain: [String]? = nil, mode: String? = nil) {
        (self.rule, self.payload, self.chain, self.mode) = (rule, payload, chain, mode)
    }
}
