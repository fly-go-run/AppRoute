import XCTest

class FlowLogTestCase: XCTestCase {
    private let directory = FileManager.default.temporaryDirectory.appendingPathComponent("AppRouteTests-\(UUID().uuidString)")
    var log: URL { directory.appendingPathComponent("flows.jsonl") }
    var rotated: URL { directory.appendingPathComponent("flows.1.jsonl") }

    override func setUpWithError() throws {
        try super.setUpWithError()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { [directory] in try FileManager.default.removeItem(at: directory) }
    }
}
