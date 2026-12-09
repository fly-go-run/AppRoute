import Foundation
import XCTest

/// DS3 (owner, 2026-10-09): the main UI has no red and no warning icon. Red is left for field validation in sheets, and the
/// destructive role is drawn by the system. This pins every remaining use so a new one has to be argued for here.
final class RestraintLintTests: XCTestCase {
    /// File name -> number of lines allowed to use `.red`; each one is a validation message under a field.
    private static let allowedRed: [String: Int] = [
        "AddRuleSheet.swift": 1,
        "ClashImportSheet.swift": 1,
        "ConfigurationTransfer.swift": 1,
        "IntranetDomainsSheet.swift": 1,
        "NodeFormSheet.swift": 1,
        "NodeInspector.swift": 1,
        "PathPatternSheet.swift": 1,
        "RuleSetSheet.swift": 1,
        "SubscriptionSheet.swift": 1,
        "TailscaleForwardSheet.swift": 1,
    ]

    func testRedAndWarningIconsStayOutOfTheMainUI() throws {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("App")
        let files = try XCTUnwrap(FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil))
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
        XCTAssertFalse(files.isEmpty)
        var red: [String: Int] = [:]
        for file in files {
            let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n", omittingEmptySubsequences: false)
            for (index, line) in lines.enumerated() {
                let code = line.split(separator: "//", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                if code.contains("exclamationmark.triangle") || code.contains("Color.red") || code.contains("systemRed") {
                    XCTFail("\(file.lastPathComponent):\(index + 1) uses a warning icon or red")
                }
                if code.range(of: #"\.red\b"#, options: .regularExpression) != nil { red[file.lastPathComponent, default: 0] += 1 }
            }
        }
        XCTAssertEqual(red, Self.allowedRed, "red text is for field validation in sheets only")
    }
}
