import Foundation

/// Both Apple hosts use the same cases as the Rust selection tests.
struct RenameFixture: Decodable {
    let name: String
    let profile: RoutingProfile
    let moves: [String: String]
    let existing: [String]
    let count: Int
    let result: RoutingProfile

    static func load() throws -> [RenameFixture] {
        struct File: Decodable { let cases: [RenameFixture] }
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("rust-core/tests/conformance/renames.json"))
        return try JSONDecoder().decode(File.self, from: data).cases
    }
}
