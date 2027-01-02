import Foundation

/// The destination `why` asks about: `host[:port]`, 443 without a port. What the 连接 page's 试算 accepts, plus a single-label name
/// (`nas`), which the page reads as a search word but an agent means as a host.
struct AgentTarget: Equatable {
    static let defaultPort: UInt16 = 443

    var host: String
    var port: UInt16

    init(_ text: String) throws(AgentFailure) {
        if let query = RoutePreviewQuery.parse(text) {
            host = query.host
            port = query.port ?? Self.defaultPort
            return
        }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        let name = parts.first.map(String.init) ?? ""
        let port = parts.count == 2 ? UInt16(parts[1]) ?? 0 : Self.defaultPort
        let isLabel = (1...63).contains(name.utf8.count) && !name.hasPrefix("-") && !name.hasSuffix("-")
            && name.utf8.allSatisfy { ($0 | 0x20 >= 0x61 && $0 | 0x20 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D || $0 == 0x5F }
            && !name.allSatisfy(\.isNumber)
        guard parts.count <= 2, port > 0, isLabel else { throw .badRequest("目标无效", hint: "只写域名或 IP，可以加端口，例如 example.com:443") }
        host = name
        self.port = port
    }
}

/// What a diagnosis means, in one word an agent can branch on (AG1).
enum AgentVerdict: String, CaseIterable, Sendable {
    case reachable
    case blockedByRule = "blocked_by_rule"
    case blockedByStrict = "blocked_by_strict"
    case nodeFailed = "node_failed"
    case dnsFailed = "dns_failed"
    case targetFailed = "target_failed"
    /// UDP: the route was decided and nothing was sent.
    case previewOnly = "preview_only"
    case unknown

    /// `steps` is nil when only the route was asked for.
    static func of(route: RoutePreviewResult, steps: [DiagnosisStep]?) -> AgentVerdict {
        if let closed = closed(route) { return closed }
        guard let steps else { return .previewOnly }
        typealias Name = DiagnosisStep.Name
        typealias Outcome = DiagnosisStep.Outcome
        var answered = false
        for step in steps {
            switch (step.step, step.outcome) {
            case (Name.policy, Outcome.ok), (Name.dns, Outcome.ok), (Name.dns, Outcome.byNode), (Name.node, Outcome.ok): continue
            case (Name.target, Outcome.ok): answered = true
            case (Name.policy, Outcome.blocked): return .blockedByRule
            case (Name.dns, Outcome.failed), (Name.dns, Outcome.timeout): return .dnsFailed
            case (Name.node, Outcome.timeout), (Name.node, Outcome.unreachable), (Name.node, Outcome.handshake), (Name.node, Outcome.failed):
                return .nodeFailed
            case (Name.target, Outcome.refused), (Name.target, Outcome.timeout), (Name.target, Outcome.tls), (Name.target, Outcome.http5xx),
                 (Name.target, Outcome.failed):
                return .targetFailed
            // A step or an outcome a newer core added: say so instead of guessing what it means.
            default: return .unknown
            }
        }
        return answered ? .reachable : .unknown
    }

    private static func closed(_ route: RoutePreviewResult) -> AgentVerdict? {
        if route.outcome == FlowFailure.strictDirect { return .blockedByStrict }
        if route.outcome == "reject" { return .blockedByRule }
        guard route.handling == .rejected || route.handling == .failed else { return nil }
        switch route.reason {
        case FlowReason.strict: return .blockedByStrict
        case FlowReason.blocked, FlowReason.missingTarget, FlowReason.unidentified: return .blockedByRule
        // Closed for another reason (the core cannot take the flow): no rule said so. `route` has the reason.
        default: return .unknown
        }
    }
}
