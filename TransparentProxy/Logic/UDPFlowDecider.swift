import Foundation

/// What the extension does with a UDP flow's first endpoint, or with a DNS flow's next query (DNS4): open a core
/// association, or neither (the verdict says whether the system carries the flow or it is closed).
enum UDPFlowOutcome<Opened> {
    /// The core accepted a new association. `decidedUnder` is the state the decision was made under, for the registry's
    /// generation check.
    case core(Opened, decidedUnder: RoutingState.Snapshot)
    /// `.direct` or `.close`; nothing was opened and nothing is recorded yet.
    case other(FlowDecision.Verdict)
}

/// The UDP decision shared by a new flow and by the re-decision of a DNS flow that is already in our hands: the verdict
/// under the current state, then the core open, and if the core refuses, the verdict again as if it were unavailable.
/// Plain Swift so tests drive it without the extension.
enum UDPFlowDecider {
    static func decide<Opened>(
        snapshot: @autoclosure () -> RoutingState.Snapshot, identity: CoreIdentity, hostname: String?,
        fakeIP: Bool, tailnet: Bool, linkScopedLocal: Bool = false, systemResolver: Bool = false,
        allowNativeUDP: Bool = false, failClosedOnOpenError: Bool = false,
        open: (_ verdict: FlowDecision.Verdict, _ coreView: CoreIdentity, _ decidedUnder: RoutingState.Snapshot) throws -> Opened,
        openFailed: (Error) -> Void = { _ in }
    ) -> UDPFlowOutcome<Opened> {
        // One snapshot for the decision, so the generation check after registration knows what it was decided under.
        let decidedUnder = snapshot()
        var verdict = decidedUnder.decide(identity: identity, transport: .udp, ownProcess: false, hostname: hostname,
                                          fakeIPDestination: fakeIP, tailnetDestination: tailnet,
                                          linkScopedLocal: linkScopedLocal, systemResolver: systemResolver, allowNativeUDP: allowNativeUDP)
        if verdict.action == .core {
            do {
                return .core(try open(verdict, decidedUnder.index.forCore(identity), decidedUnder), decidedUnder: decidedUnder)
            } catch {
                openFailed(error)
                if failClosedOnOpenError {
                    return .other(.init(action: .close, handling: .failed,
                                        reason: verdict.strictExit ? FlowReason.strict : FlowReason.coreUnavailable))
                }
                // A fake-IP flow stays a fake-IP flow here: the system cannot reach the address, so it is closed.
                verdict = snapshot().decide(identity: identity, transport: .udp, ownProcess: false,
                                            routing: .coreUnavailable, hostname: hostname, fakeIPDestination: fakeIP,
                                            tailnetDestination: tailnet, linkScopedLocal: linkScopedLocal)
            }
        }
        return .other(verdict)
    }
}

extension DNSFlowDecision {
    /// DNS5: a strict app's query while the core starts is held, not answered. Only the verdict "strict app, core unavailable"
    /// (`failed`, reason `strict`) can be, and only while a start is in progress (`coreStarting`); a failed or cancelled start is
    /// answered as before (SERVFAIL), 禁止联网 and a paused routing are never held.
    static func holds(_ verdict: FlowDecision.Verdict, coreStarting: Bool) -> Bool {
        coreStarting && verdict.action == .close && verdict.handling == .failed && verdict.reason == FlowReason.strict
    }

    /// A DNS flow is never ended because of a verdict: a closing verdict becomes a local error answer (REFUSED for 禁止联网,
    /// SERVFAIL for every other, strict mode with the core unavailable included). So does a `.direct` verdict that comes
    /// after the flow started (the app became 直连, or a non-strict app's core is restarting): once the flow is ours it cannot
    /// be given to the system, and ending it would leave the querier waiting. The app's next flow arrives as a new flow and
    /// goes direct as usual. At flow start the caller returns false for `.direct` instead. Nothing is sent by us.
    static func closing(_ verdict: FlowDecision.Verdict, episode: UUID?) -> DNSFlowDecision {
        let rcode = verdict.reason == FlowReason.blocked ? DNSResponseCode.refused : DNSResponseCode.servfail
        return .local(rcode: rcode, episode: episode)
    }
}
