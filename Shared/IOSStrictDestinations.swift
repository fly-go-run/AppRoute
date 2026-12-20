import Foundation

/// Fail-closed destination rules (replaces per-app strict mode on iOS).
struct IOSStrictDestinations: Codable, Equatable, Sendable {
    var domains: [String]
    var cidrs: [String]

    static let defaultPreset = IOSStrictDestinations(
        domains: [
            "anthropic.com",
            "claude.ai",
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "gemini.google.com",
            "generativelanguage.googleapis.com",
        ],
        cidrs: []
    )

    static let empty = IOSStrictDestinations(domains: [], cidrs: [])

    var isEmpty: Bool { domains.isEmpty && cidrs.isEmpty }
}
