import Foundation

/// Where a connection leaves when no policy and no earlier rule decides it (`status.exit`, AG1): the target of the first `MATCH` of
/// the rules in effect. 全局 and 直连 replace the stored rules with one of their own, so every mode is read the same way.
enum DefaultExit: Equatable, Sendable {
    /// DIRECT or REJECT, as the rule writes it.
    case builtin(String)
    /// `node`: what the group leads to now, by its core name; nil while the core does not serve.
    case group(String, node: String?)
    case node(String)
    /// The rule names something that is neither a group nor a node Rabbo knows.
    case unknown

    /// - Parameters:
    ///   - rules: the rules the core is given, modules included; `mode` is applied here.
    ///   - live: the running core's groups; nil while it does not serve.
    static func resolve(mode: OutboundMode, rules: String, names: AgentNames, live: [GroupSnapshot]?) -> DefaultExit {
        // The core closes what no rule matches (`Policy::trace_at`).
        guard let target = finalTarget(of: mode.rules(stored: rules)) else { return .builtin(RoutingRules.reject) }
        if AgentNames.isBuiltin(target) { return .builtin(target) }
        return switch names.match(coreName: target) {
        case .group?: .group(target, node: live?.first { $0.name == target }?.currentNode)
        case .node?: .node(target)
        case nil: .unknown
        }
    }

    /// Read as the core reads it (`Condition::line`): everything behind the first comma is the target.
    private static func finalTarget(of rules: String) -> String? {
        for line in rules.split(whereSeparator: \.isNewline) {
            let fields = line.split(separator: ",", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if fields.count == 2, fields[0].uppercased() == "MATCH" { return fields[1] }
        }
        return nil
    }
}
