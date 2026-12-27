import Foundation
import Network

/// The extension's side of a route preview (RT1): decides a flow that does not exist the way `handleNewFlow` decides a real one
/// (`RoutingState.Snapshot.decide`: policy, strict, missing target, protected client, tailnet, fake IP, local network), and when the
/// verdict is `.core` asks the core where the rules would send it. Pure over a snapshot and a core closure so tests drive it without
/// the extension. It never dials, never resolves through the system and never records anything; the core may resolve a name if an IP
/// rule needs it, exactly as for a real flow.
enum RoutePreviewDecision {
    /// What `AppRouteCorePreviewRoute` is called with.
    typealias Core = (_ host: String, _ port: UInt16, _ network: String, _ identity: CoreIdentity, _ flags: UInt32) throws -> CorePreviewReport

    /// 其他应用 (no identity): what the core sees is empty, so no `IN-USER`, `PROCESS-NAME` or `PROCESS-PATH` rule can match it, however
    /// the user's rules are written. It is the outbound mode's default path and nothing else.
    static let otherApp = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "")

    static func identity(for request: RoutePreviewRequest) -> CoreIdentity? {
        guard let given = request.identity else { return nil }
        return CoreIdentity(executablePath: given.executablePath, bundleIdentifier: given.bundleIdentifier,
                            signingIdentifier: given.signingIdentifier, signed: given.signed)
    }

    /// Throws what the core throws (a fake IP it no longer knows, a core that stopped): the caller answers `无法试算`. A failed
    /// preview never falls back to a verdict of its own, in particular never to DIRECT.
    static func decide(_ request: RoutePreviewRequest, snapshot: RoutingState.Snapshot, fakeIPRange: FakeIPRange?,
                       resolvers: SystemResolverSet = SystemResolverSet(), issuingFakeIPs: Bool = false,
                       claim: ((UInt32) -> Bool?)? = nil, core: Core) throws -> RoutePreviewResult {
        let (identity, verdict) = verdict(for: request, snapshot: snapshot, fakeIPRange: fakeIPRange,
                                          resolvers: resolvers, issuingFakeIPs: issuingFakeIPs, claim: claim)
        guard verdict.action == .core else {
            return RoutePreviewResult(handling: verdict.handling, reason: verdict.reason)
        }
        let report = try core(request.host, request.port, request.network, identity.map(snapshot.index.forCore) ?? otherApp, verdict.coreFlags)
        return RoutePreviewResult(handling: .core, reason: verdict.reason, rule: report.rule, rulePayload: report.payload,
                                  chain: report.candidateChain, outcome: report.outcome, mode: report.mode, moduleSource: report.moduleSource)
    }

    /// What `AppRouteCoreDiagnose` is called with: the destination, the app and the flags of a real flow, and the whole budget.
    typealias DiagnoseCore = (_ host: String, _ port: UInt16, _ identity: CoreIdentity, _ flags: UInt32, _ timeoutMs: Int) throws -> CoreDiagnosisReport

    /// The whole budget of a diagnosis (the core gives each step 5 s).
    static let diagnosisBudgetMs = 15_000

    /// A diagnosis (DG1) decides as a real flow of that app is decided, then goes to the destination once.
    ///
    /// | verdict                                              | what runs                                              |
    /// | closed (拦截, 禁止联网, strict without an exit, ...)    | nothing is dialled; the policy step is blocked         |
    /// | the system would carry it (直连, local network, ...)   | the core dials it DIRECT (`direct` flag)               |
    /// | the core                                             | the rules' route, strict flag as a real flow carries it |
    ///
    /// A route the core closes after matching (a REJECT rule, a strict flow whose route ends at DIRECT) is a blocked policy step too.
    /// A direct dial leaves from this process like the core's own traffic, which the extension never captures, so it is the path the
    /// app's own flow would take. UDP is not diagnosed. Throws what the core throws; the caller answers `无法诊断`, never a guess.
    static func diagnose(_ request: RoutePreviewRequest, snapshot: RoutingState.Snapshot, fakeIPRange: FakeIPRange?,
                         resolvers: SystemResolverSet = SystemResolverSet(), issuingFakeIPs: Bool = false,
                         claim: ((UInt32) -> Bool?)? = nil, core: DiagnoseCore) throws -> DiagnosisResult {
        guard request.network == "tcp" else { throw DiagnosisUnsupported() }
        let (identity, verdict) = verdict(for: request, snapshot: snapshot, fakeIPRange: fakeIPRange,
                                          resolvers: resolvers, issuingFakeIPs: issuingFakeIPs, claim: claim)
        guard verdict.action != .close else {
            return DiagnosisResult(preview: RoutePreviewResult(handling: verdict.handling, reason: verdict.reason), steps: [.blocked])
        }
        let coreIdentity = identity.map(snapshot.index.forCore) ?? otherApp
        // The system would carry a `.direct` verdict; the extension dials it itself, which only the direct flag asks the core to do.
        let flags = verdict.action == .direct ? FlowDecision.CoreFlowFlags.direct : verdict.coreFlags
        let report = try core(request.host, request.port, coreIdentity, flags, diagnosisBudgetMs)
        if verdict.action == .direct {
            return DiagnosisResult(preview: RoutePreviewResult(handling: verdict.handling, reason: verdict.reason),
                                   steps: [.allowed] + report.steps)
        }
        let route = report.route
        let preview = RoutePreviewResult(handling: .core, reason: verdict.reason, rule: route.rule, rulePayload: route.payload,
                                         chain: route.candidateChain, outcome: route.outcome, mode: route.mode, moduleSource: route.moduleSource)
        // The rules closed it, or it is strict and ends at DIRECT: the core dialled nothing.
        let closed = ["reject", FlowFailure.strictDirect].contains(route.outcome ?? "")
        return DiagnosisResult(preview: preview, steps: closed ? [.blocked] : [.allowed] + report.steps)
    }

    /// 诊断 cannot walk a UDP flow (the button is absent for one).
    struct DiagnosisUnsupported: Error {}

    /// The identity a request names and the verdict the extension gives a flow of that app to that destination, with no flow.
    private static func verdict(for request: RoutePreviewRequest, snapshot: RoutingState.Snapshot, fakeIPRange: FakeIPRange?,
                                resolvers: SystemResolverSet, issuingFakeIPs: Bool,
                                claim: ((UInt32) -> Bool?)?) -> (CoreIdentity?, FlowDecision.Verdict) {
        let identity = identity(for: request)
        let transport: FlowDecision.Transport = request.network == "udp" ? .udp : .tcp
        let literal = IPLiteral(request.host)
        // The address decides, never the name: a hostname is not assumed to be local (it may resolve anywhere).
        let local = transport == .tcp && request.port != LocalNetwork.dnsPort && (literal?.isLocal ?? false)
        let linkScoped = request.port != LocalNetwork.dnsPort && (literal?.isLinkScoped ?? false)
        let hostname = literal == nil ? request.host : nil
        let fakeIP = literal?.isFakeIP(in: fakeIPRange, claim: claim,
                                       dns: request.port == 53 ? resolvers : nil) ?? false
        let tailnet = literal?.isTailnet ?? false
        // DNS9: the same check a real flow gets, from the resolver set the extension holds now.
        let systemResolver = resolvers.serves(host: request.host, port: request.port, issuingFakeIPs: issuingFakeIPs)
        let verdict: FlowDecision.Verdict
        if let identity {
            verdict = snapshot.decide(identity: identity, transport: transport, ownProcess: false, hostname: hostname,
                                      fakeIPDestination: fakeIP, tailnetDestination: tailnet, localNetwork: local,
                                      linkScopedLocal: linkScoped, systemResolver: systemResolver)
        } else {
            // No app: no policy lookup, and "identity incomplete" does not apply (nobody asked). The destination checks are the same.
            verdict = FlowDecision.decide(policy: nil, strict: false, routing: snapshot.routing, transport: transport, ownProcess: false,
                                          hostname: hostname, fakeIPDestination: fakeIP, tailnetDestination: snapshot.tailscale && tailnet,
                                          localNetwork: local, linkScopedLocal: linkScoped, systemResolver: systemResolver)
        }
        return (identity, verdict)
    }

    /// An IP literal in the request's host, with the prefix checks a real flow's endpoint gets.
    struct IPLiteral {
        private let octets: [UInt8]
        private let isV4: Bool

        init?(_ host: String) {
            let text = host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
            if let v4 = IPv4Address(text) {
                octets = [UInt8](v4.rawValue)
                isV4 = true
            } else if let v6 = IPv6Address(text) {
                octets = [UInt8](v6.rawValue)
                isV4 = false
            } else {
                return nil
            }
        }

        var isLocal: Bool { isV4 ? LocalNetwork.contains(ipv4: octets) : LocalNetwork.contains(ipv6: octets) }
        var isLinkScoped: Bool { isV4 ? LocalNetwork.isLinkScoped(ipv4: octets) : LocalNetwork.isLinkScoped(ipv6: octets) }
        var isTailnet: Bool { isV4 ? TailnetAddress.contains(ipv4: octets) : TailnetAddress.contains(ipv6: octets) }

        func isFakeIP(in range: FakeIPRange?, claim: ((UInt32) -> Bool?)? = nil, dns: SystemResolverSet? = nil) -> Bool {
            guard let range else { return false }
            if dns?.contains(octets) == true { return false }
            if isV4 { return range.contains(octets: octets, claim: claim) }
            // An IPv4-mapped address (::ffff:a.b.c.d), as `isFakeIP` of the provider reads it.
            if octets[..<10].allSatisfy({ $0 == 0 }), octets[10] == 0xFF, octets[11] == 0xFF { return range.contains(octets: Array(octets[12...]), claim: claim) }
            return false
        }
    }
}
