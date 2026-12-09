import Foundation
import XCTest

/// PERF9 C: the first SwiftUI `Canvas` in the process makes SwiftUI set up its GPU renderer, which holds ~110 MB of "owned
/// physical footprint (unmapped) (graphics)" for as long as the view is on screen, however small the Canvas is (a 64 x 22 pt
/// sparkline was enough). Draw with `Shape` instead; a new `Canvas` has to be argued for here, with a measurement.
final class NoCanvasLintTests: XCTestCase {
    func testAppDrawsWithShapesNotCanvas() throws {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("App")
        let files = try XCTUnwrap(FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil))
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
        XCTAssertFalse(files.isEmpty)
        for file in files {
            let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n", omittingEmptySubsequences: false)
            for (index, line) in lines.enumerated() {
                let code = line.split(separator: "//", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                if code.range(of: #"(?<![A-Za-z])Canvas\s*[({]"#, options: .regularExpression) != nil {
                    XCTFail("\(file.lastPathComponent):\(index + 1) uses Canvas (~110 MB of graphics memory); use a Shape")
                }
            }
        }
    }
}
