import Foundation

/// The extension's side of a dry run (AG1): the core's recent connections, each asked again under the app policies in effect and
/// under the candidate's. Reads only; `core` compiles the candidate and throws it away.
enum CandidateReplay {
    static func run(_ request: CandidateRequest, current: AppPolicyIndex, history: Data,
                    core: (_ rules: String, _ flows: [[String: Any]]) throws -> Data) throws -> CandidatePreview {
        let next = AppPolicyIndex(request.appPolicies)
        let rows = recent(history)
        let flows = rows.map { row -> [String: Any] in
            let before = current.replay(user: row.user, path: row.path), after = next.replay(user: row.user, path: row.path)
            return ["host": row.host, "port": Int(row.port), "network": row.network, "process": row.process, "path": row.path,
                    "user": before.user, "strict": before.strict, "after": ["user": after.user, "strict": after.strict] as [String: Any]]
        }
        let rules = RoutingRules.compose(policies: request.appPolicies, userRules: request.rules, mode: request.mode)
        let answer = try JSONDecoder().decode(Answer.self, from: try core(rules, flows))
        guard answer.flows.count == rows.count else { throw Mismatch() }
        let moves = zip(rows, answer.flows).compactMap { row, routes -> CandidatePreview.Move? in
            let from = exit(routes.from), to = exit(routes.to)
            guard from != to else { return nil }
            return .init(host: row.host, process: row.process, network: row.network, from: from, to: to)
        }
        return CandidatePreview(sampled: rows.count, moves: moves, groups: answer.groups, missingSources: answer.missingSources,
                                missingTargets: answer.missingTargets)
    }

    /// What a flow ends at. A strict flow the rules would send direct is closed: that is never reported as a direct exit.
    private static func exit(_ report: CorePreviewReport?) -> String? {
        guard let report, let outcome = report.outcome else { return nil }
        switch outcome {
        case "proxy": return report.candidateChain?.last
        case "direct": return RoutingRules.direct
        default: return RoutingRules.reject
        }
    }

    private struct Mismatch: Error {}
    private struct Answer: Decodable {
        struct Routes: Decodable {
            var from: CorePreviewReport?
            var to: CorePreviewReport?
        }
        var flows: [Routes]
        var groups: [CandidatePreview.GroupMove]
        var missingTargets: [String]
        var missingSources: [String]
    }

    private struct Row: Hashable {
        var host: String
        var port: UInt16
        var network: String
        var process: String
        var path: String
        var user: String
    }
    private struct Line: Decodable {
        var host: String?
        var destinationIP: String?
        var destinationPort: Int?
        var network: String?
        var process: String?
        var path: String?
        var user: String?
        var inbound: String?
    }

    /// One row per app and destination, newest first.
    private static func recent(_ history: Data) -> [Row] {
        let lines = (try? JSONDecoder().decode([Line].self, from: history)) ?? []
        var seen = Set<Row>()
        let rows = lines.compactMap { line -> Row? in
            let host = [line.host, line.destinationIP].compactMap { $0 }.first { !$0.isEmpty }
            guard let host, let port = line.destinationPort.flatMap(UInt16.init(exactly:)), port != 0,
                  let network = line.network, ["tcp", "udp"].contains(network) else { return nil }
            let row = Row(host: host, port: port, network: network, process: line.process ?? "", path: line.path ?? "", user: line.user ?? "")
            return seen.insert(row).inserted ? row : nil
        }
        return Array(rows.prefix(256))
    }
}
