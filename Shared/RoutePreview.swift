import Foundation

/// Route preview (RT1, `docs/specs/RT1-route-preview.md`): "how would this flow go?" asked of the extension, which decides it the
/// way a real flow is decided and then asks the core where the rules would send it. Nothing is dialled, resolved through the
/// system or written to the flow log.

/// The app a preview is for. Built from what the app knows of an app on the 连接 page; the extension turns it into the
/// `CoreIdentity` a real flow of that app would carry.
struct RoutePreviewIdentity: Codable, Equatable, Sendable {
    var executablePath: String?
    var bundleIdentifier: String?
    var signingIdentifier: String
    /// The verified signing identity of a tool outside any bundle (`SignedIdentity`); both parts or neither.
    var signedIdentifier: String?
    var signedTeam: String?

    var signed: SignedIdentity? {
        guard let signedIdentifier, let signedTeam else { return nil }
        return SignedIdentity(identifier: signedIdentifier, team: signedTeam)
    }
}

struct RoutePreviewRequest: Codable, Equatable, Sendable {
    /// A hostname or an IP literal (no brackets, no port).
    var host: String
    var port: UInt16
    /// `tcp` or `udp`.
    var network: String
    /// nil: an app without a policy (其他应用), the outbound mode's default path.
    var identity: RoutePreviewIdentity?

    /// What the extension accepts; anything else is an unrecognised message, never a lookup. Contains the user's host: never log it.
    var isValid: Bool {
        guard port > 0, network == "tcp" || network == "udp", !host.isEmpty, host.utf8.count <= 253 else { return false }
        return host.unicodeScalars.allSatisfy { $0.value > 0x20 && $0.value != 0x7F }
    }
}

/// The extension's answer: how the flow would be handled (`FlowHandling` and `FlowReason`, as the flow log records them) and, when
/// the core was asked, its rule, chain and outcome. Decoded tolerantly: unknown keys are ignored and every core field is optional.
struct RoutePreviewResult: Codable, Equatable, Sendable {
    var handling: FlowHandling
    var reason: String?
    var rule: String?
    var rulePayload: String?
    /// Outermost group first, final node or DIRECT / REJECT last.
    var chain: [String]?
    /// The core's `outcome`: `direct`, `proxy`, `reject`, `udp-unsupported`, `strict-direct`, `quic-blocked`.
    var outcome: String?
    /// `OutboundMode` raw value when the matched rule is the mode block's `MATCH`.
    var mode: String?
    var moduleSource: String?
}

/// What the core reports (`AppRouteCorePreviewRoute`), decoded tolerantly.
struct CorePreviewReport: Decodable, Equatable, Sendable {
    var rule: String?
    var payload: String?
    var candidateChain: [String]?
    var outcome: String?
    var mode: String?
    var moduleSource: String?

    private enum Keys: String, CodingKey { case rule, payload, candidateChain, outcome, mode, moduleSource }

    init(rule: String? = nil, payload: String? = nil, candidateChain: [String]? = nil, outcome: String? = nil, mode: String? = nil) {
        self.rule = rule
        self.payload = payload
        self.candidateChain = candidateChain
        self.outcome = outcome
        self.mode = mode
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        rule = try? c.decodeIfPresent(String.self, forKey: .rule)
        payload = try? c.decodeIfPresent(String.self, forKey: .payload)
        candidateChain = try? c.decodeIfPresent([String].self, forKey: .candidateChain)
        outcome = try? c.decodeIfPresent(String.self, forKey: .outcome)
        moduleSource = try? c.decodeIfPresent(String.self, forKey: .moduleSource)
        mode = try? c.decodeIfPresent(String.self, forKey: .mode)
    }
}
