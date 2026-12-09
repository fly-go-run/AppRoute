import Foundation

/// Testing a node before it is added (NT1, `docs/specs/NT1-test-before-adding.md`): the add sheet sends share links that are in no
/// configuration, the core builds an outbound for each outside the running configuration, measures it with the 节点 page's URL
/// test and closes it. The links are credentials: they travel in `ProviderMessage.testNodes` and are never logged.

/// What one request may hold (the core refuses more; keep both identical, `NodeTestMaxLinks` in `core/engine/nodetest.go`).
enum NodeTestLimits {
    static let maxLinks = 64
    static let maxLinkBytes = 16 << 10
}

/// One link's answer. `ms` is the delay; otherwise `failure` is the core's kind (`NodeTestFailure`). Decoded tolerantly: a field
/// that is missing or of an unknown type is nil.
struct NodeTestResult: Codable, Equatable, Sendable {
    /// Position of the link in the request.
    var index: Int
    var ms: Int? = nil
    var failure: String? = nil

    private enum Keys: String, CodingKey { case index, ms, failure }

    init(index: Int, ms: Int? = nil, failure: String? = nil) {
        self.index = index
        self.ms = ms
        self.failure = failure
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        index = try c.decode(Int.self, forKey: .index)
        ms = try? c.decodeIfPresent(Int.self, forKey: .ms)
        failure = try? c.decodeIfPresent(String.self, forKey: .failure)
    }
}

/// What `AppRouteCoreTestNodes` returns, decoded tolerantly.
struct CoreNodeTestReport: Decodable, Equatable, Sendable {
    var results: [NodeTestResult]

    private enum Keys: String, CodingKey { case results }

    init(results: [NodeTestResult]) { self.results = results }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        results = (try? c.decodeIfPresent([FailableResult].self, forKey: .results))?.compactMap(\.value) ?? []
    }

    /// One unreadable entry does not lose the others.
    private struct FailableResult: Decodable {
        let value: NodeTestResult?
        init(from decoder: Decoder) throws { value = try? NodeTestResult(from: decoder) }
    }
}
