import Foundation

/// How a flow the extension closes is reported to the app that opened it. Kept free of NetworkExtension so it can be
/// tested; the provider maps each kind to an `NEAppProxyFlowError.Code` (`.refused`, `.hostUnreachable`, `.aborted`).
enum FlowCloseKind: Equatable, Sendable {
    /// "Not allowed": 禁止联网, unidentified, missing target, strict mode while routing is paused, QUIC rejection.
    case refused
    /// "The proxy is not there": a strict-mode app while the core (or its node) is unavailable.
    case hostUnreachable
    /// Anything else: a reset (policy changed under a live flow) or a flow the extension could not handle.
    case aborted
}

/// The one mapping from a verdict to a close kind. What each kind finally looks like to the app (errno) still has to
/// be checked against curl, nc and Safari by hand.
enum FlowCloseCode {
    static func kind(handling: FlowHandling, reason: String?) -> FlowCloseKind {
        switch handling {
        case .rejected: return .refused
        case .failed where reason == FlowReason.strict: return .hostUnreachable
        case .failed, .direct, .core: return .aborted
        }
    }

    static func kind(for verdict: FlowDecision.Verdict) -> FlowCloseKind {
        kind(handling: verdict.handling, reason: verdict.reason)
    }
}
