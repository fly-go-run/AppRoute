import XCTest

final class ShareLinksTests: XCTestCase {
    func testCountsKnownSchemesAndOtherLines() {
        let text = """
        vless://uuid@hk.example.com:443?security=reality#香港
        hysteria2://pw@jp.example.com:443#日本

           ss://YWVzOnB3@us.example.com:8388#美国
        trojan://pw@x.example.com:443
        vmess://eyJhZGQiOiJ4In0=
        tuic://uuid:pw@t.example.com:443
        https://example.com/subscription
        just some text
        vless://
        """
        XCTAssertEqual(ShareLinks.summary(of: text), .init(links: 6, others: 3))
    }

    func testEmptyAndBlankText() {
        XCTAssertEqual(ShareLinks.summary(of: ""), .init(links: 0, others: 0))
        XCTAssertEqual(ShareLinks.summary(of: "\n  \n\t\n"), .init(links: 0, others: 0))
    }

    func testSchemeIsCaseInsensitiveAndCRLFSplits() {
        XCTAssertEqual(ShareLinks.summary(of: "VLESS://a@b:1\r\nHy2://x"), .init(links: 2, others: 0))
    }

    func testCountsAnyTLSAndSOCKSSchemesButNotHTTP() {
        let text = """
        anytls://pw@a.example.com:443#A
        socks://x@h.example:1080
        socks5://x@h.example:1080
        socks5h://x@h.example:1080
        https://example.com/subscription
        http://10.0.0.1:8080
        """
        XCTAssertEqual(ShareLinks.summary(of: text), .init(links: 4, others: 2))
    }

    func testCanonicalSchemeFoldsSpellingsOfOneProtocol() {
        XCTAssertEqual(ShareLinks.canonicalScheme("HY2"), "hysteria2")
        XCTAssertEqual(ShareLinks.canonicalScheme("socks"), "socks5")
        XCTAssertEqual(ShareLinks.canonicalScheme("SOCKS5H"), "socks5")
        XCTAssertEqual(ShareLinks.canonicalScheme("socks5"), "socks5")
        XCTAssertEqual(ShareLinks.canonicalScheme("anytls"), "anytls")
        XCTAssertEqual(ShareLinks.canonicalScheme("https"), "https")
    }
}
