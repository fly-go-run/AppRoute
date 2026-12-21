import Security
import XCTest

final class DynamicSignatureTests: XCTestCase {
    func testRunningAppleGuestAcceptsOnlyMatchingRequirement() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["10"]
        try child.run()
        defer { child.terminate(); child.waitUntilExit() }
        var guest: SecCode?
        let attributes = [kSecGuestAttributePid: child.processIdentifier] as CFDictionary
        XCTAssertEqual(SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest), errSecSuccess)
        let code = try XCTUnwrap(guest)
        XCTAssertEqual(DynamicSignature.check(code, requirement: "anchor apple"), errSecSuccess)
        XCTAssertEqual(DynamicSignature.check(code, requirement: ProtectedClient.shadowrocketTunnel.requirement),
                       errSecCSReqFailed)
    }
}
