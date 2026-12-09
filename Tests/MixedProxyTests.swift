import Foundation
import XCTest

final class MixedProxyTests: XCTestCase {
    func testValidatePort() {
        XCTAssertEqual(MixedProxy.validatePort("7890"), .success(7890))
        XCTAssertEqual(MixedProxy.validatePort(" 1024 "), .success(1024))
        XCTAssertEqual(MixedProxy.validatePort("65535"), .success(65535))
        XCTAssertEqual(MixedProxy.validatePort("80"), .failure(.invalidRange))
        XCTAssertEqual(MixedProxy.validatePort("1023"), .failure(.invalidRange))
        XCTAssertEqual(MixedProxy.validatePort("65536"), .failure(.invalidRange))
        XCTAssertEqual(MixedProxy.validatePort("abc"), .failure(.invalidRange))
        XCTAssertEqual(MixedProxy.validatePort("\(CoreDefaults.controllerPort)"), .failure(.conflictsWithController))
    }

    func testShellCommandFormat() {
        XCTAssertEqual(
            MixedProxy.shellCommand(port: 7890),
            "export https_proxy=http://127.0.0.1:7890 http_proxy=http://127.0.0.1:7890 all_proxy=socks5://127.0.0.1:7890"
        )
    }

    func testRoutingProfileMixedPortCodableBackwardsCompatibility() throws {
        let plain = RoutingProfile()
        let plainData = try JSONEncoder().encode(plain)
        let plainText = try XCTUnwrap(String(data: plainData, encoding: .utf8))
        XCTAssertFalse(plainText.contains("mixedPort"))
        XCTAssertNil(try JSONDecoder().decode(RoutingProfile.self, from: plainData).mixedPort)

        let enabled = RoutingProfile(mixedPort: 7890)
        let enabledData = try JSONEncoder().encode(enabled)
        let enabledText = try XCTUnwrap(String(data: enabledData, encoding: .utf8))
        XCTAssertTrue(enabledText.contains("\"mixedPort\":7890"))
        XCTAssertEqual(try JSONDecoder().decode(RoutingProfile.self, from: enabledData).mixedPort, 7890)
    }
}
