#if !APPROUTE_RUST_CORE
import Foundation

extension EmbeddedCore {
    /// Tests share links that are in no configuration (`AppRouteCoreTestNodes`, NT1). Blocks for up to the core's test budget (5 s,
    /// longer when more than four links queue), so call it off the provider's serial queue. The links are credentials: this never
    /// logs them, and the failure text is the core's fixed sentence.
    static func testNodes(links: [String]) throws -> [NodeTestResult] {
        guard let request = try? JSONEncoder().encode(NodeTestRequestBody(links: links)) else {
            throw Failure(message: "unreadable request")
        }
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer = AppRouteCoreTestNodes(String(decoding: request, as: UTF8.self), &resultPointer)
        let result = take(resultPointer)
        if let message = take(messagePointer) { throw Failure(message: message) }
        guard let data = result?.data(using: .utf8), let report = try? JSONDecoder().decode(CoreNodeTestReport.self, from: data) else {
            throw Failure(message: "unreadable result")
        }
        return report.results
    }

    private static func take(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { AppRouteCoreFree(pointer) }
        return String(cString: pointer)
    }

    private struct NodeTestRequestBody: Encodable {
        var links: [String]
    }
}

#endif
