import Foundation

/// What the extension does with a new flow, as a pure function of the app's policy and the routing state, so tests
/// can pin down the table in `docs/specs/S2a-strict-enforcement.md` row by row without the extension.
///
/// Returning false from `handleNewFlow` hands the flow to the system as direct traffic, so `.direct` is allowed only
/// for the extension's own flows, apps set to 直连, and non-strict apps while routing is paused or the core cannot
/// take flows (plus local names and the captive assistant, below). 禁止联网 and strict-mode apps (one whose target no
/// longer exists too) are closed instead, in every state. A non-strict app whose target is gone is not told apart here
/// (R1): its rule in the core falls back to 自动选择 and then DIRECT, so `RoutingState` passes `targetMissing` for strict apps only.
///
/// The one exception (LAN1, `docs/specs/LAN1-local-network-direct.md`): a TCP flow to the local network (`LocalNetwork`),
/// and a UDP flow to a link-scoped local destination (`LocalNetwork.isLinkScoped`: link-local `fe80::/10` / `169.254.0.0/16`,
/// multicast `224.0.0.0/4` / `ff00::/8`, broadcast `255.255.255.255/32`, non-port-53), is handed to the system for 代理 apps,
/// strict ones included, and for 跟随默认, in every routing state. It comes after the checks that close (unidentified, 拦截,
/// missing target) and never covers port 53 (DNS1 answers those in the core), the tailnet or a fake IP. Private unicast UDP
/// (RFC1918 / ULA) stays in the core so a multi-destination socket (e.g. WebRTC ICE) still matches per datagram and never
/// leaks internet packets; the core's built-in 本地网络 block sends local datagrams DIRECT and exempts them from strict refusal.
///
/// The second exception (DNS9, `docs/specs/DNS9-system-resolver-dns-stays-with-the-system.md`): a 跟随默认 app's DNS (TCP or UDP) to one
/// of the system's own resolvers is handed to the system while routing is active (paused and core-unavailable are direct for it
/// already), so it does not die with the extension. The caller sets `systemResolver` only for that flow (`SystemResolverSet`): for a
/// resolver on the local network at once, for one off it (BP2, `docs/specs/BP2-ip-decided-direct-to-the-system.md`) only after the core
/// answered, in process, that the rules send the query DIRECT (`RuleDirectAsk`). It comes after the same checks as the local-network
/// case and applies to no other policy.
///
/// The third (BP1, `docs/specs/BP1-rule-direct-tcp-to-the-system.md`; BP2 widens it to a flow that carries only an address): a 跟随默认
/// app's TCP flow that the core answered, in process and without a lookup, is DIRECT under the current rules is handed to the system
/// too. The caller sets `ruleDirect` only after that answer (`RuleDirectAsk` decides whether the core is asked at all); here it counts
/// for no policy but none, for TCP, with routing active, and after every check that gives a destination its own reason.
///
/// UDP (U1) is decided the same way as TCP, for the whole flow (`transport` is kept so the rows stay pinned per
/// transport). What cannot be decided here is each datagram's destination: the core matches the rules per destination,
/// and rule-managed DIRECT also goes through it (a flow handed back to the system would take every later destination
/// with it, and a fake IP must never reach the system). QUIC is no longer special-cased by port; the core closes
/// UDP/443 whose final policy is a proxy.
enum FlowDecision {
    enum Transport: Equatable {
        case tcp
        case udp
    }

    /// Whether new flows can go through the core.
    enum Routing: Equatable {
        /// The core runs and routing is not paused.
        case active
        /// The owner switched routing off (停止); the core keeps running.
        case paused
        /// The core is not running, or refused this flow.
        case coreUnavailable
    }

    enum Action: Equatable {
        /// `return false`: the system carries the flow directly.
        case direct
        /// Forward into the core (TCP and UDP).
        case core
        /// Close the flow.
        case close
    }

    struct Verdict: Equatable {
        var action: Action
        var handling: FlowHandling
        /// `FlowReason` string for the flow log, when the verdict needs one.
        var reason: String? = nil
        /// A core flow of a strict-mode app: the core must not dial it when its policy currently resolves to DIRECT.
        var strictExit = false
        /// A core flow that leaves DIRECT without matching rules (enhanced mode: a flow to a fake IP whose app is 直连, or
        /// while routing is paused). The core still restores the domain from the fake IP. Never together with `strictExit`.
        var directExit = false

        /// The flags bitmask `AppRouteCoreOpenTCPWithFlags` takes (bit 0: strict, bit 1: direct).
        var coreFlags: UInt32 {
            (strictExit ? CoreFlowFlags.strict : 0) | (directExit ? CoreFlowFlags.direct : 0)
        }
    }

    enum CoreFlowFlags {
        static let strict: UInt32 = 1 << 0
        static let direct: UInt32 = 1 << 1
        static let dnsByQuery: UInt32 = 1 << 2
    }

    /// - Parameters:
    ///   - policy: the app's policy action, nil for 跟随默认 (no policy).
    ///   - strict: the policy's strict flag (only meaningful for `.proxy`).
    ///   - identityUnverified: no policy matched, but the flow's identity was too incomplete to rule one out
    ///     (`AppPolicyIndex.lookup` returned `.unidentified`): closed, fail closed.
    ///   - ownProcess: the flow was opened by this extension process (the core's own sockets): the loop guard.
    ///   - protectedClient: the flow is the verified tunnel process of another proxy client (D1c, `ProtectedClient`): handed
    ///     back in every state, since routing it through the core would loop. Only 禁止联网 still closes it.
    ///   - targetMissing: the policy is 代理 and the core reports its target as missing: treated as 禁止联网.
    ///   - hostname: the name the app connected with, when it used one.
    ///   - captiveAssistant: the flow is from the system's Captive Network Assistant.
    ///   - tailnetDestination: the built-in Tailscale is on and the flow's destination is in the tailnet's address range. While the
    ///     core cannot take flows such a flow is closed, never handed to the system (which would send tailnet traffic out the
    ///     physical interface); a paused routing still hands it back (the owner switched AppRoute off).
    ///   - fakeIPDestination: enhanced mode: the flow's destination is in the fake-IP range. The system cannot reach such an
    ///     address, so the flow is never handed back to it (see `fakeIPVerdict`).
    ///   - tailscaleOnly: 仅 Tailscale (TS5): AppRoute is off for everything but the tailnet. The flow goes to the core only when its
    ///     destination is in the tailnet (closed instead while the core cannot take it); anything else, whatever the app's policy,
    ///     goes back to the system as with a stopped extension, a fake-IP destination included: with AppRoute off the range may
    ///     belong to another client (Shadowrocket and Surge use 198.18.0.0/16 too, its DNS server at 198.18.0.2).
    ///   - localNetwork: TCP only: the destination IP is on the local network and the port is not 53 (`LocalNetwork.contains`);
    ///     the hostname only picks the reason. Ignored for UDP (private unicast UDP stays in the core per datagram).
    ///   - linkScopedLocal: TCP and UDP: the destination IP is link-local, multicast or broadcast (`LocalNetwork.isLinkScoped`)
    ///     and the port is not 53. Handed back to the system even for UDP so macOS preserves native P2P (`awdl0`/`llw0`),
    ///     multicast and local source port bindings (iPhone Mirroring, Sidecar, AirDrop, Continuity).
    ///   - systemResolver: DNS9, BP2: the flow's initial endpoint is an IP literal on port 53 and one of the system's current resolvers,
    ///     on the local network or (the core having said the rules send it DIRECT) off it, and this run issues no fake IPs. Only a 跟随默认 app's flow, with routing active, is handed back for it.
    ///   - ruleDirect: BP1, BP2: the core answered, for this flow's hostname and address (or its address alone), that the rules send it to DIRECT. Only a 跟随默认
    ///     app's TCP flow with routing active is handed back for it; a fake-IP or tailnet destination, the captive assistant and a
    ///     local name keep their own verdicts.
    static func decide(policy: AppPolicy.Action?, strict: Bool, routing: Routing, transport: Transport,
                       ownProcess: Bool, identityUnverified: Bool = false,
                       targetMissing: Bool = false, hostname: String? = nil, captiveAssistant: Bool = false,
                       fakeIPDestination: Bool = false, tailnetDestination: Bool = false,
                       protectedClient: Bool = false, localNetwork: Bool = false, linkScopedLocal: Bool = false,
                       tailscaleOnly: Bool = false, systemResolver: Bool = false, ruleDirect: Bool = false) -> Verdict {
        let localDirect = (localNetwork && transport == .tcp) || linkScopedLocal
        // The loop guard comes first and holds in every state: the core's own QUIC (a Hysteria 2 node on 443) must
        // never be rejected and its sockets must never re-enter the core.
        if ownProcess { return Verdict(action: .direct, handling: .direct) }

        // Block beats the guard, the guard beats every other policy and state (fake IP, tailnet, strict, paused, core down).
        if protectedClient {
            if policy == .block { return Verdict(action: .close, handling: .rejected, reason: FlowReason.blocked) }
            return Verdict(action: .direct, handling: .direct, reason: FlowReason.protectedClient)
        }

        // 仅 Tailscale is "AppRoute off" for everyone: no policy, strict mode or 禁止联网 applies (a stopped extension enforces none).
        if tailscaleOnly {
            if tailnetDestination {
                return routing == .coreUnavailable
                    ? Verdict(action: .close, handling: .failed, reason: FlowReason.coreUnavailable)
                    : Verdict(action: .core, handling: .core)
            }
            return Verdict(action: .direct, handling: .direct, reason: FlowReason.tailscaleOnly)
        }

        if policy == nil, identityUnverified {
            return Verdict(action: .close, handling: .rejected, reason: FlowReason.unidentified)
        }

        // After the checks above and before the captive-assistant and local-name exceptions: those hand a flow to the
        // system, which cannot reach a fake IP.
        if fakeIPDestination, let verdict = fakeIPVerdict(policy: policy, strict: strict, routing: routing, targetMissing: targetMissing) {
            return verdict
        }

        switch policy {
        case .block:
            return Verdict(action: .close, handling: .rejected, reason: FlowReason.blocked)
        case .direct:
            return Verdict(action: .direct, handling: .direct)
        // Before any flow opens, in every routing state and for TCP and UDP alike: the core's own REJECT for a missing
        // target would come after the flow opened, and does not cover UDP or a paused / down core.
        case .proxy where targetMissing:
            return Verdict(action: .close, handling: .rejected, reason: FlowReason.missingTarget)
        // Before strict, paused and unavailable: the local network is reached directly in every state, by every app that
        // is not closed above. The reason is the name's when the app used a local name.
        // The same place for the system's own resolver (DNS9), 跟随默认 only: a 代理 app's DNS stays with the core's resolvers.
        case nil where systemResolver && routing == .active:
            return Verdict(action: .direct, handling: .direct, reason: FlowReason.systemDNS)
        case .proxy where localDirect, nil where localDirect:
            return Verdict(action: .direct, handling: .direct,
                           reason: LocalName.matches(hostname) ? FlowReason.localName : FlowReason.localNetwork)
        case .proxy where strict:
            // The same for TCP and UDP: the core refuses every exit through DIRECT (K2), per dial and per UDP destination.
            switch routing {
            case .active: return Verdict(action: .core, handling: .core, strictExit: true)
            case .paused: return Verdict(action: .close, handling: .rejected, reason: FlowReason.strict)
            case .coreUnavailable: return Verdict(action: .close, handling: .failed, reason: FlowReason.strict)
            }
        case .proxy, nil:
            // A tailnet address with the core unavailable is closed before the exceptions below: the system has no route for it,
            // whatever name the app used. (Own-process, 直连 and paused flows were decided above or just below.)
            if tailnetDestination, routing == .coreUnavailable {
                return Verdict(action: .close, handling: .failed, reason: FlowReason.coreUnavailable)
            }
            // Not strict, so the system may carry these: the OS's own login-page assistant, and names only the
            // system's resolver can answer.
            if captiveAssistant { return Verdict(action: .direct, handling: .direct, reason: FlowReason.captiveAssistant) }
            if LocalName.matches(hostname) { return Verdict(action: .direct, handling: .direct, reason: FlowReason.localName) }
            // BP1: 跟随默认 only. A 代理 app's DIRECT leg (its fallback) stays in the core, and a tailnet address is never the system's.
            if ruleDirect, policy == nil, transport == .tcp, routing == .active, !tailnetDestination {
                return Verdict(action: .direct, handling: .direct, reason: FlowReason.ruleDirect)
            }
            switch routing {
            case .active: return Verdict(action: .core, handling: .core)
            case .paused:
                return Verdict(action: .direct, handling: .direct, reason: FlowReason.paused)
            case .coreUnavailable:
                return Verdict(action: .direct, handling: .direct, reason: FlowReason.coreUnavailable)
            }
        }
    }

    /// The verdict for a flow to a fake IP, or nil when the ordinary table already gives the right answer: 禁止联网, a
    /// missing target and strict mode are decided there (a strict flow to a fake IP is a strict core flow, or closed, exactly
    /// like any other strict flow).
    ///
    /// | policy / state                     | TCP and UDP                      |
    /// | non-strict 代理 or none, active     | core (rules decide)              |
    /// | non-strict, paused; 直连 policy     | core with the direct flag        |
    /// | any, core down                     | closed                           |
    ///
    /// A UDP flow's first endpoint being a fake IP decides the whole flow (it may send to other endpoints later), so the
    /// direct flag then applies to every destination of the flow, which is what a 直连 app or a paused core asks for.
    private static func fakeIPVerdict(policy: AppPolicy.Action?, strict: Bool, routing: Routing,
                                      targetMissing: Bool) -> Verdict? {
        switch policy {
        case .block: return nil
        case .proxy where targetMissing || strict: return nil
        default: break
        }
        if routing == .coreUnavailable {
            return Verdict(action: .close, handling: .failed, reason: FlowReason.coreUnavailable)
        }
        if policy == .direct || routing == .paused {
            return Verdict(action: .core, handling: .core, reason: FlowReason.fakeIPDirect, directExit: true)
        }
        return Verdict(action: .core, handling: .core)
    }
}
