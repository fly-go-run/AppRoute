import Foundation

/// The fixture's answer to a route preview (`--fixture sample`): the shapes the real extension returns for the sample policies, so
/// the 连接 page can be reviewed without an extension. Not a model of the rules.
enum SamplePreview {
    /// A dry run (AG1): two of a dozen hosts would leave elsewhere.
    static let candidate = CandidatePreview(sampled: 12, moves: [
        .init(host: "api.openai.com", process: "codex", network: "tcp", from: "日本 Hysteria2", to: "香港 Reality"),
        .init(host: "github.com", process: "git", network: "tcp", from: "日本 Hysteria2", to: "香港 Reality"),
    ])

    static func result(for request: RoutePreviewRequest) -> RoutePreviewResult {
        if request.host.hasPrefix("192.168.") || request.host.hasPrefix("10."), request.network == "tcp" {
            return RoutePreviewResult(handling: .direct, reason: FlowReason.localNetwork)
        }
        if request.identity?.bundleIdentifier == "com.google.Chrome" {
            return RoutePreviewResult(handling: .core, rule: "InUser", rulePayload: "com.google.Chrome",
                                      chain: ["流媒体 · 可回退", "流媒体", "日本 Hysteria2".sample], outcome: "proxy")
        }
        if request.host.hasSuffix(".cn") || request.host.hasSuffix("baidu.com") {
            return RoutePreviewResult(handling: .core, rule: "GeoIP", rulePayload: "CN", chain: ["DIRECT"], outcome: "direct")
        }
        return RoutePreviewResult(handling: .core, rule: "Match", chain: ["节点选择", "香港 Reality".sample], outcome: "proxy")
    }
}

/// The fixture's answer to 诊断: the preview above and steps in the shapes the extension returns. A host starting with `down.` has an
/// unreachable node, `slow.` a target that answers 503, `nxdomain.` a name that does not resolve on a direct route. Not a model.
enum SampleDiagnosis {
    static func result(for request: RoutePreviewRequest) async -> DiagnosisResult {
        // The running state is part of the design; a moment is enough to see it.
        try? await Task.sleep(for: .milliseconds(700))
        let preview = SamplePreview.result(for: request)
        func step(_ name: String, _ outcome: String, _ ms: Int?, _ detail: String?) -> DiagnosisStep {
            DiagnosisStep(step: name, outcome: outcome, ms: ms, detail: detail)
        }
        if preview.handling == .direct || preview.outcome == "direct" {
            if request.host.hasPrefix("nxdomain.") {
                return DiagnosisResult(preview: preview, steps: [.allowed, step(DiagnosisStep.Name.dns, DiagnosisStep.Outcome.failed, 5000, nil)])
            }
            return DiagnosisResult(preview: preview, steps: [
                .allowed,
                step(DiagnosisStep.Name.dns, DiagnosisStep.Outcome.ok, 12, nil),
                step(DiagnosisStep.Name.target, DiagnosisStep.Outcome.ok, 86, "200"),
            ])
        }
        var steps = [DiagnosisStep.allowed, step(DiagnosisStep.Name.dns, DiagnosisStep.Outcome.byNode, nil, nil)]
        if request.host.hasPrefix("down.") {
            steps.append(step(DiagnosisStep.Name.node, DiagnosisStep.Outcome.unreachable, 5000, nil))
        } else if request.host.hasPrefix("slow.") {
            steps += [step(DiagnosisStep.Name.node, DiagnosisStep.Outcome.ok, 86, nil),
                      step(DiagnosisStep.Name.target, DiagnosisStep.Outcome.http5xx, 410, "503")]
        } else {
            steps += [step(DiagnosisStep.Name.node, DiagnosisStep.Outcome.ok, 86, nil),
                      step(DiagnosisStep.Name.target, DiagnosisStep.Outcome.ok, 230, "403")]
        }
        return DiagnosisResult(preview: preview, steps: steps)
    }
}
