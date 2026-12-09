import Foundation

/// What the DNS proxy does with one query (`docs/specs/E0-enhanced-mode-prototype.md` section 2). The provider accepts
/// every DNS flow (returning false from `handleNewFlow` would terminate it) and decides per query with this pure type.
enum DNSQueryDecision {
    enum Action: Equatable, Sendable {
        /// Ask the core for a fake answer (A -> fake IP; AAAA / HTTPS / SVCB -> empty; `use-application-dns.net` -> NXDOMAIN).
        case fake
        /// Send the original query bytes, unchanged, to the server the system chose, and relay the reply.
        case forward
        /// Answer REFUSED. Never forwarded on behalf of this app.
        case refuse
    }

    /// What the app behind the flow may do, by the same rules as `FlowDecision`.
    enum Access: Equatable, Sendable {
        case allowed
        /// The app is in strict mode. Its query may be answered here (a fake A, the empty AAAA / HTTPS answers) but is never
        /// forwarded: the forwarder's sockets are the extension's own and exempt from capture, so forwarding would be a direct
        /// exit on the app's behalf. Whatever would need forwarding is REFUSED.
        case strict
        /// The app is set to 禁止联网 (or its 代理 target no longer exists).
        case blocked
        /// No policy matched but the identity was too incomplete to rule one out (`AppPolicyIndex.Lookup.unidentified`).
        case unverified
        /// The verified tunnel of another proxy client (D1c, `ProtectedClient`): answered by the system's own resolver like the
        /// extension's own lookups, whatever policy would otherwise apply. Only 禁止联网 on that client still makes it `blocked`.
        case passthrough
        /// The app's policy is 直连: its queries go unchanged to the server the system chose, never a fake, so the app sees the
        /// network as it is (DNS7). Not strict, so a forward is not a direct exit on its behalf; never refused for want of a core.
        case direct
    }

    /// The captive-portal probe hosts the core routes DIRECT (`captiveHosts` in core/engine/config.go: keep both lists
    /// identical). They keep their real addresses so the system's login detection and the hotspot's own resolver work.
    static let captiveProbeHosts: Set<String> = [
        "captive.apple.com", "www.apple.com", "connectivitycheck.gstatic.com",
        "www.msftconnecttest.com", "detectportal.firefox.com", "nmcheck.gnome.org",
    ]

    /// - Parameters:
    ///   - question: the query's first question; nil when the message could not be read.
    ///   - issuingFakes: `EnhancedModeGate`: capture applied, core running, routing not paused.
    ///   - access: the app's access under the current policies.
    ///   - ownProcess: the query comes from this extension (the core's own lookups): never answered with a fake.
    ///   - supplementalDomains: the match domains of the system's supplemental resolvers (corporate split DNS, VPN).
    ///   - intranetDomains: the owner's intranet suffixes (IN1, the routing snapshot); the built-in ones always apply.
    static func decide(question: DNSQuestion?, issuingFakes: Bool, access: Access, ownProcess: Bool,
                       supplementalDomains: [String], intranetDomains: [String] = []) -> Action {
        if ownProcess || access == .passthrough || access == .direct { return .forward }
        if access == .blocked || access == .unverified { return .refuse }
        // What cannot be answered locally is forwarded, except for a strict app, which is refused instead.
        let unanswerable: Action = access == .strict ? .refuse : .forward
        guard issuingFakes, let question else { return unanswerable }
        if question.qclass != 1 { return unanswerable }
        switch question.type {
        case DNSRecordType.a, DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb: break
        default: return unanswerable
        }
        return isForwardedName(question.name, supplementalDomains: supplementalDomains, intranetDomains: intranetDomains)
            ? unanswerable : .fake
    }

    /// DNS5: whether a query answered REFUSED is held instead, because the core is starting. Only a strict app's: it was going to
    /// be answered for want of a core that is about to come up, and a failure answered now is cached by `mDNSResponder` for
    /// a minute. 禁止联网 (`blocked`) and every other refusal are answered at once. The query is never forwarded meanwhile.
    static func holds(_ action: Action, access: Access, coreStarting: Bool) -> Bool {
        coreStarting && action == .refuse && access == .strict
    }

    /// The access of a query. `snapshot` is nil while no transparent proxy is registered, which for a fresh query means forward
    /// unchanged. A query that was held (DNS5) must not take that road: it was held because its app is strict, and if the
    /// registration is gone when the hold ends (the proxy stopped meanwhile) it is refused, never forwarded.
    static func access(snapshot: RoutingState.Snapshot?, identity: @autoclosure () -> CoreIdentity?, ownProcess: Bool,
                       wasHeld: Bool) -> Access {
        guard !ownProcess else { return .allowed }
        guard let snapshot else { return wasHeld ? .strict : .allowed }
        return snapshot.dnsAccess(identity: identity())
    }

    /// The action once the core was asked for a fake answer: `fake` needs one, and when the core has none (it stopped
    /// meanwhile) the query is forwarded, or refused for a strict app. Every other action is unchanged.
    static func finalAction(_ action: Action, access: Access, fakeAnswerAvailable: Bool) -> Action {
        guard action == .fake, !fakeAnswerAvailable else { return action }
        return access == .strict ? .refuse : .forward
    }

    /// Names the system's own resolver must answer, so they never get a fake.
    static func isForwardedName(_ name: String, supplementalDomains: [String], intranetDomains: [String] = []) -> Bool {
        let name = normalized(name)
        // Office intranet names (IN1): a fake would send the connection to the node, which cannot reach them; the real address lets
        // the core dial it directly.
        if IntranetDomains.isIntranet(name, user: intranetDomains) { return true }
        // `.local`, dotless names, `.home.arpa`, `.service.arpa`, `ipv4only.arpa`.
        if LocalName.matches(name) { return true }
        if captiveProbeHosts.contains(name) { return true }
        // `_dns.resolver.arpa` (and any name under `resolver.arpa`): discovery of the system's encrypted DNS.
        if isUnder(name, "resolver.arpa") { return true }
        return supplementalDomains.contains { domain in
            let domain = normalized(domain)
            return !domain.isEmpty && isUnder(name, domain)
        }
    }

    private static func normalized(_ name: String) -> String {
        var name = name.lowercased()
        while name.hasSuffix(".") { name.removeLast() }
        return name
    }

    private static func isUnder(_ name: String, _ domain: String) -> Bool {
        name == domain || name.hasSuffix("." + domain)
    }
}

extension RoutingState.Snapshot {
    /// The DNS flow's access: the policy of the app it is attributed to, by the rules `FlowDecision` applies (禁止联网
    /// and a strict 代理 app's missing target are closed, an identity too incomplete to clear a restrictive policy is closed; strict
    /// mode is marked, because its queries are never forwarded).
    /// Lookups `mDNSResponder` makes for other apps cannot be attributed to them: that identity is the resolver's.
    func dnsAccess(identity: CoreIdentity?) -> DNSQueryDecision.Access {
        if identity?.isProtectedTunnel == true {
            // Refused only when the client itself is set to 禁止联网; a missing target or strict flag does not apply to it.
            return identity.flatMap(index.lookup)?.action == .block ? .blocked : .passthrough
        }
        switch index.resolve(identity) {
        case .unidentified: return .unverified
        case .none: return .allowed
        case let .policy(policy):
            switch policy.action {
            case .block: return .blocked
            case let .proxy(target):
                // Only a strict app is closed for a missing target; a non-strict one follows the fallback order (R1).
                if policy.strict, missingTargets.contains(target) { return .blocked }
                return policy.strict ? .strict : .allowed
            case .direct:
                // The resolver's identity carries lookups it makes for other apps (NE cannot attribute them), so a 直连 policy
                // on it, meant for its own traffic, must not switch off fakes for those apps.
                return identity?.isSystemResolver == true ? .allowed : .direct
            }
        }
    }
}

extension CoreIdentity {
    /// The system resolver, by the executable path or the identifier it signs with (the same two the DNS proxy sees on its flows).
    var isSystemResolver: Bool {
        processPath == "/usr/sbin/mDNSResponder" || user == "com.apple.mDNSResponder"
    }
}
