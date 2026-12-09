import Foundation

/// Diagnosis (DG1, `docs/specs/DG1-diagnose.md`): goes to a destination once, along the route the extension decided for an app,
/// and says which step failed. The wire types live here; `RoutePreviewDecision.diagnose` produces them in the extension and
/// `DiagnosisPresentation` turns them into rows in the app.

/// One step of a diagnosis: the policy the extension decided, then the core's lookup, node and target steps. Tokens, not text: the
/// app turns them into words. Decoded tolerantly, so a step or outcome a newer core adds reads as a failure of that step, never as
/// an error of the whole answer.
struct DiagnosisStep: Codable, Equatable, Sendable {
    /// `policy`, `dns`, `node` or `target`.
    var step: String
    /// `policy`: ok, blocked. `dns`: ok, by-node, failed. `node`: ok, timeout, unreachable, handshake. `target`: ok, refused,
    /// timeout, tls, http5xx, failed.
    var outcome: String
    /// How long the step took; nil for a step that did not run (`by-node`) or a policy step.
    var ms: Int?
    /// The HTTP status of a target that answered.
    var detail: String?

    enum Name {
        static let policy = "policy", dns = "dns", node = "node", target = "target"
    }

    enum Outcome {
        static let ok = "ok", blocked = "blocked", byNode = "by-node", failed = "failed", timeout = "timeout", unreachable = "unreachable"
        static let handshake = "handshake", refused = "refused", tls = "tls", http5xx = "http5xx"
    }

    static let allowed = DiagnosisStep(step: Name.policy, outcome: Outcome.ok)
    static let blocked = DiagnosisStep(step: Name.policy, outcome: Outcome.blocked)

    init(step: String, outcome: String, ms: Int? = nil, detail: String? = nil) {
        self.step = step
        self.outcome = outcome
        self.ms = ms
        self.detail = detail
    }

    private enum Keys: String, CodingKey { case step, outcome, ms, detail }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        step = (try? c.decodeIfPresent(String.self, forKey: .step)) ?? ""
        outcome = (try? c.decodeIfPresent(String.self, forKey: .outcome)) ?? Outcome.failed
        ms = (try? c.decodeIfPresent(Int.self, forKey: .ms)).flatMap { $0 > 0 ? $0 : nil }
        detail = (try? c.decodeIfPresent(String.self, forKey: .detail)).flatMap { $0.isEmpty ? nil : $0 }
    }
}

/// The extension's answer to `diagnose`: the preview of the route (as `previewRoute` answers) and the steps that ran. A route the
/// policy closes has one blocked step and nothing was dialled.
struct DiagnosisResult: Codable, Equatable, Sendable {
    var preview: RoutePreviewResult
    var steps: [DiagnosisStep]
}

/// What `AppRouteCoreDiagnose` reports, read tolerantly: the route as the preview reports it and the steps the core ran after the
/// policy (none when the rules close the flow). A step without a name is dropped.
struct CoreDiagnosisReport: Decodable, Equatable, Sendable {
    var route: CorePreviewReport
    var steps: [DiagnosisStep]

    private enum Keys: String, CodingKey { case steps }

    init(route: CorePreviewReport = CorePreviewReport(), steps: [DiagnosisStep] = []) {
        self.route = route
        self.steps = steps
    }

    init(from decoder: Decoder) throws {
        route = try CorePreviewReport(from: decoder)
        let c = try decoder.container(keyedBy: Keys.self)
        steps = ((try? c.decodeIfPresent([DiagnosisStep].self, forKey: .steps)) ?? []).filter { !$0.step.isEmpty }
    }
}
