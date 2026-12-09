import XCTest

final class NetworkConflictTests: XCTestCase {
    func testOnlyATunnelThatTakesTheRouteOrFakeAddressesIsReported() {
        XCTAssertNil(NetworkConflict.detect(defaultInterfaces: ["en0"], tunnelAddresses: ["utun0": ["10.1.2.3"]]))
        XCTAssertNil(NetworkConflict.detect(defaultInterfaces: [], tunnelAddresses: [:]))
        XCTAssertNil(NetworkConflict.detect(defaultInterfaces: ["lo0", "bridge100"], tunnelAddresses: ["en0": ["198.18.0.1"]]))
        let v4 = NetworkConflict.detect(defaultInterfaces: ["utun6", "en0"], tunnelAddresses: [:])
        XCTAssertEqual(v4?.defaultInterfaces, ["utun6"])
        XCTAssertEqual(v4?.fakeIPInterfaces, [])
        let v6 = NetworkConflict.detect(defaultInterfaces: ["en0", "ipsec0"], tunnelAddresses: [:])
        XCTAssertEqual(v6?.defaultInterfaces, ["ipsec0"])
    }

    func testFakeAddressWithoutTheDefaultRouteAndAddressBoundaries() {
        for address in ["198.18.0.1", "198.18.255.254", "198.19.0.1", "198.19.255.255"] {
            let conflict = NetworkConflict.detect(defaultInterfaces: ["en0"], tunnelAddresses: ["utun3": [address]])
            XCTAssertEqual(conflict?.defaultInterfaces, [])
            XCTAssertEqual(conflict?.fakeIPInterfaces, ["utun3"])
        }
        for address in ["198.17.255.255", "198.20.0.1", "100.64.0.1", "10.0.0.1", "198.18.0.999", "198.18.0", "198.18.a.1"] {
            XCTAssertNil(NetworkConflict.detect(defaultInterfaces: [], tunnelAddresses: ["utun3": [address]]), address)
        }
        XCTAssertNil(NetworkConflict.detect(defaultInterfaces: ["utun", "utun-test"], tunnelAddresses: [:]))
    }

    func testOneStableProblemWithEvidenceAndNoClaimThatTrafficIsBlocked() {
        let conflict = NetworkConflict.detect(defaultInterfaces: ["utun6", "utun6"],
                                              tunnelAddresses: ["utun6": ["198.18.0.1"]])
        XCTAssertEqual(conflict?.defaultInterfaces, ["utun6"])
        var input = ProblemInputs()
        input.networkConflict = conflict
        XCTAssertEqual(Problems.compute(input), [], "no warning while AppRoute is off")
        input.proxyRunning = true
        let problem = Problems.compute(input).first
        XCTAssertEqual(problem?.id, "networkConflict")
        XCTAssertEqual(problem?.text, "其他 VPN 可能影响网络")
        XCTAssertEqual(problem?.action, .openNetworkSettings)
        XCTAssertEqual(problem?.notifies, false, "the user cannot fix it while running another VPN: no notification")
        XCTAssertEqual(problem?.needsAttention, false, "and no menu bar badge")
        XCTAssertEqual(problem?.blocksTraffic, false)
        XCTAssertTrue(problem?.help?.contains("系统主接口为 utun6") == true)
        XCTAssertTrue(problem?.help?.contains("utun6 使用假 IP 常用地址") == true)
        input.networkConflict = nil
        XCTAssertEqual(Problems.compute(input), [], "clears after the competing tunnel releases the routes")
    }
}
