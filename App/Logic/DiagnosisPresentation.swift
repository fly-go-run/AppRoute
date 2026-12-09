import Foundation

/// One row of the 诊断 section (DG1, `docs/specs/DG1-diagnose.md`): the step's name leading, its outcome trailing.
struct DiagnosisRow: Equatable, Identifiable {
    var id: String
    var name: String
    /// The outcome: a time for a step that passed, a word for the one that did not.
    var word: String
    /// A target that answered says how long it took beside the word.
    var time: String?
    var help: String?
    /// The answer: the first failing step, or the target that answered. Its word is in the primary colour, the others are grey. No
    /// red, no icon (UX4).
    var isAnswer: Bool
}

/// What the 诊断 section shows for a result: pure over the extension's answer so tests pin the words.
enum DiagnosisPresentation {
    /// What the node row says when the real connection would not stop at the node: a non-strict app's route goes through its hidden
    /// fallback group, which turns to 自动选择 and then DIRECT. The diagnosis dials the selected node only.
    static let fallbackHelp = "实际连接会改用自动选择或直连"

    static func rows(for result: DiagnosisResult, blockedHelp: String? = nil) -> [DiagnosisRow] {
        var rows: [DiagnosisRow] = []
        var answered = false
        let hasFallback = result.preview.chain.flatMap(ChainReading.init(chain:))?.fallbackBase != nil
        for step in result.steps {
            var row = row(for: step, blockedHelp: blockedHelp)
            if hasFallback, step.step == DiagnosisStep.Name.node { row.help = fallbackHelp }
            // Steps after the first failing one are not run; should a newer extension send them anyway, they are not the answer.
            row.isAnswer = row.isAnswer && !answered
            answered = answered || row.isAnswer
            rows.append(row)
        }
        return rows
    }

    /// A problem the app already knows, said first with no probe: the login page of the Wi-Fi, no network.
    static func networkRow(_ state: ExtensionNetworkState?) -> DiagnosisRow? {
        guard let text = Problems.networkProblemText(state) else { return nil }
        // The row's name is 网络: its word does not repeat it.
        return DiagnosisRow(id: "network", name: "网络", word: text == Problems.networkDownText ? "不可用" : text, time: nil, help: nil,
                            isAnswer: true)
    }

    static func row(for step: DiagnosisStep, blockedHelp: String? = nil) -> DiagnosisRow {
        let ms = step.ms.map { "\($0) ms" }
        func passed(_ word: String, time: String? = nil, help: String? = nil, isAnswer: Bool = false) -> DiagnosisRow {
            DiagnosisRow(id: step.step, name: name(of: step.step), word: word, time: time, help: help, isAnswer: isAnswer)
        }
        func failed(_ word: String, help: String? = nil) -> DiagnosisRow {
            DiagnosisRow(id: step.step, name: name(of: step.step), word: word, time: nil, help: help, isAnswer: true)
        }
        switch (step.step, step.outcome) {
        case (DiagnosisStep.Name.policy, DiagnosisStep.Outcome.ok): return passed("允许")
        case (DiagnosisStep.Name.policy, DiagnosisStep.Outcome.blocked): return failed("已拦截", help: blockedHelp)

        case (DiagnosisStep.Name.dns, DiagnosisStep.Outcome.ok): return passed(ms ?? "已解析")
        case (DiagnosisStep.Name.dns, DiagnosisStep.Outcome.byNode): return passed("由节点解析")
        case (DiagnosisStep.Name.dns, DiagnosisStep.Outcome.failed), (DiagnosisStep.Name.dns, DiagnosisStep.Outcome.timeout):
            return failed("解析失败")

        case (DiagnosisStep.Name.node, DiagnosisStep.Outcome.ok): return passed(ms ?? "已连接")
        case (DiagnosisStep.Name.node, DiagnosisStep.Outcome.timeout): return failed("超时")
        case (DiagnosisStep.Name.node, DiagnosisStep.Outcome.handshake): return failed("握手失败")
        case (DiagnosisStep.Name.node, _): return failed("无法连接")

        case (DiagnosisStep.Name.target, DiagnosisStep.Outcome.ok):
            // Any HTTP answer is reachable, 4xx included; the status is the detail of the word.
            return passed("可以访问", time: ms, help: step.detail.map { "HTTP \($0)" }, isAnswer: true)
        case (DiagnosisStep.Name.target, DiagnosisStep.Outcome.refused): return failed("连接被拒绝")
        case (DiagnosisStep.Name.target, DiagnosisStep.Outcome.timeout): return failed("超时")
        case (DiagnosisStep.Name.target, DiagnosisStep.Outcome.tls): return failed("TLS 失败")
        case (DiagnosisStep.Name.target, DiagnosisStep.Outcome.http5xx): return failed("目标返回 \(step.detail ?? "5xx")")
        case (DiagnosisStep.Name.target, _): return failed("连接失败")

        // A step this app does not know: the diagnosis still says something failed there.
        default: return failed("失败")
        }
    }

    static func name(of step: String) -> String {
        switch step {
        case DiagnosisStep.Name.policy: return "策略"
        case DiagnosisStep.Name.dns: return "域名解析"
        case DiagnosisStep.Name.node: return "节点"
        case DiagnosisStep.Name.target: return "目标"
        default: return "其他"
        }
    }

    /// The reason a closed route is closed, as the decision chain already says it: the help of its blocked or failed step.
    static func blockedHelp(in chain: DecisionChain) -> String? {
        chain.steps.first { $0.tone == .blocked || $0.tone == .error }.map { $0.help ?? $0.name }
    }
}
