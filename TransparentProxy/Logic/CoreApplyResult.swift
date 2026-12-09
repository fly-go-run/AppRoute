import Foundation

/// What `AppRouteCoreApply` reports on success (its `resultOut` JSON), reduced to what the extension keeps: the
/// app-policy targets that name no group or node, and the profile groups that ended up without members. Rule-set status
/// and `dnsAtNextStart` are for the later 规则 page and are not decoded here. Group names are the user's: private.
struct CoreApplyResult: Equatable, Sendable, Decodable {
    var missingTargets: [String] = []
    var groupIssues: [String] = []

    init(missingTargets: [String] = [], groupIssues: [String] = []) {
        self.missingTargets = missingTargets
        self.groupIssues = groupIssues
    }

    private enum Keys: String, CodingKey { case missingTargets, groupIssues }
    private struct Issue: Decodable { var group: String }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Keys.self)
        missingTargets = try container.decodeIfPresent([String].self, forKey: .missingTargets) ?? []
        // Several issues can name one group; the set is what matters.
        groupIssues = Array(Set(try container.decodeIfPresent([Issue].self, forKey: .groupIssues)?.map(\.group) ?? [])).sorted()
    }

    /// Nil when the core gave nothing to read (older core, or a malformed result): the caller falls back to the core's own view.
    static func decode(_ json: String?) -> CoreApplyResult? {
        guard let json, let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CoreApplyResult.self, from: data)
    }
}
