import Foundation

/// A configuration nobody has applied (AG1 dry run), as the app would send it. Contains credentials: never log it.
struct CandidateRequest: Codable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    var shareLinks: String
    /// The owner's rules; the extension puts the app policies in front and applies the mode, as for an apply.
    var rules: String
    var profile: String
    var appPolicies: [AppPolicy]
    var secretURLs: [String: String]
    var mode: OutboundMode
    /// Members the change would choose by hand, by group.
    var selections: [String: String] = [:]
    var description: String { "CandidateRequest(<redacted>)" }
    var debugDescription: String { description }
}

struct CandidateRefusal: Error, Equatable {
    var text: String
}

/// Where recent connections would go under a candidate. Only a sample: the core keeps the newest few hundred connections.
struct CandidatePreview: Codable, Equatable, Sendable {
    struct Move: Codable, Equatable, Sendable {
        var host: String
        /// The executable's name; "" when unknown.
        var process: String
        var network: String
        /// The exit's name, `DIRECT` or `REJECT`; nil when it cannot be told.
        var from: String?
        var to: String?
    }
    struct GroupMove: Codable, Equatable, Sendable {
        var group: String
        var from: String
        var to: String
    }
    /// Distinct destinations looked at.
    var sampled = 0
    /// Of those, the ones whose exit would differ.
    var moves: [Move] = []
    /// Groups whose node would differ, whether or not a recent connection used them.
    var groups: [GroupMove] = []
    /// Names of subscriptions and rule sets that are not downloaded yet: the preview knows nothing of their contents.
    var missingSources: [String] = []
    /// Targets no longer there; the core blocks what points at them.
    var missingTargets: [String] = []
}
