import XCTest

/// LNK1: what a link handed to the app asks for, and which sheet it may open.
final class LinkImportTests: XCTestCase {
    private func parse(_ text: String) -> LinkImport? { URL(string: text).flatMap(LinkImport.parse) }

    // MARK: approute://add-subscription

    func testSubscriptionLinkCarriesTheDecodedAddressAndName() {
        let link = parse("approute://add-subscription?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dx&name=Work")
        XCTAssertEqual(link, .subscription(address: "https://example.com/sub?token=x", name: "Work"))
    }

    func testSubscriptionNameIsPercentDecodedTrimmedAndOptional() {
        XCTAssertEqual(parse("approute://add-subscription?url=https%3A%2F%2Fa.example%2Fs&name=%E5%85%AC%E5%8F%B8%20")
            , .subscription(address: "https://a.example/s", name: "公司"))
        XCTAssertEqual(parse("approute://add-subscription?url=https%3A%2F%2Fa.example%2Fs"),
                       .subscription(address: "https://a.example/s", name: nil))
        XCTAssertEqual(parse("approute://add-subscription?url=https%3A%2F%2Fa.example%2Fs&name="),
                       .subscription(address: "https://a.example/s", name: nil))
    }

    func testSubscriptionLinkWithoutAddressStillOpensTheSheet() {
        XCTAssertEqual(parse("approute://add-subscription"), .subscription(address: "", name: nil))
        XCTAssertEqual(parse("approute://add-subscription?name=Work"), .subscription(address: "", name: "Work"))
    }

    func testAnOverlongSubscriptionAddressIsDroppedNotCut() {
        let long = "https://example.com/" + String(repeating: "a", count: LinkImport.maxBytes)
        let encoded = long.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        XCTAssertEqual(parse("approute://add-subscription?url=\(encoded)"), .subscription(address: "", name: nil))
    }

    func testAnOverlongNameIsShortened() {
        let name = String(repeating: "n", count: 500)
        guard case .subscription(_, let got)? = parse("approute://add-subscription?name=\(name)") else { return XCTFail() }
        XCTAssertEqual(got?.count, LinkImport.maxNameLength)
    }

    // MARK: approute://add-nodes

    func testNodesLinkKeepsLinesInOrder() {
        let a = "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#A"
        let b = "trojan://pw@b.example:443#B"
        let encoded = [a, "broken line", b].joined(separator: "\n").addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        XCTAssertEqual(parse("approute://add-nodes?links=\(encoded)"), .nodes([a, "broken line", b].joined(separator: "\n")))
    }

    func testNodesLinkWithoutLinksIsAnEmptyRequest() {
        XCTAssertEqual(parse("approute://add-nodes"), .nodes(""))
        XCTAssertEqual(parse("approute://add-nodes?links="), .nodes(""))
    }

    func testRepeatedLinksParametersJoin() {
        XCTAssertEqual(parse("approute://add-nodes?links=vless%3A%2F%2Fa&links=ss%3A%2F%2Fb"), .nodes("vless://a\nss://b"))
    }

    func testNodeInputOverTheCapKeepsOnlyWholeLines() {
        // The cap falls inside the last line's port: that line is dropped, not cut to `:44`.
        let first = "vless://" + String(repeating: "a", count: LinkImport.maxBytes - 20)
        let last = "trojan://pw@b.example:443#B"
        let capped = LinkImport.capped([first, last].joined(separator: "\n"))
        XCTAssertEqual(capped, first)
        // The boundary lands exactly inside `:443`.
        let filler = String(repeating: "a", count: LinkImport.maxBytes - 1 - "trojan://pw@b.example:44".utf8.count)
        let tight = filler + "\n" + last
        let result = LinkImport.capped(tight)
        XCTAssertEqual(result, filler)
        XCTAssertFalse(result.contains("b.example"))
    }

    func testASingleLineOverTheCapIsDroppedNotCut() {
        let line = "vless://" + String(repeating: "é", count: LinkImport.maxBytes)
        let encoded = line.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        XCTAssertEqual(parse("approute://add-nodes?links=\(encoded)"), .nodes(""))
    }

    func testInputAtTheCapIsKeptWhole() {
        let text = String(repeating: "a", count: LinkImport.maxBytes)
        XCTAssertEqual(LinkImport.capped(text), text)
    }

    /// The add sheet after a save with a link waiting: saved rows go, the link's lines stay unchecked-state intact.
    func testSavedRowsGoAndLinesFromTheLinkStay() {
        var draft = NodePasteDraft("vless://a\ntrojan://b")
        draft.setChecked(false, at: 1)
        draft.remove([0])
        draft.insert("ss://c")
        XCTAssertEqual(draft.text, "trojan://b\nss://c")
        XCTAssertEqual(draft.unchecked, [0])
    }

    // MARK: share-link schemes

    func testEveryKnownShareSchemeIsOneLine() {
        for scheme in ShareLinks.knownSchemes.sorted() {
            let text = "\(scheme)://something@host.example:443?x=1#%E8%8A%82%E7%82%B9"
            XCTAssertEqual(parse(text), .nodes(text), scheme)
        }
    }

    func testAnyTLSAndSOCKSLinksReachTheAddSheetButHTTPDoesNot() {
        for text in ["anytls://pw@a.example.com:8443?sni=x.example.com#A", "socks5://u:p@10.0.0.1:1080#S", "socks://h.example:1080", "socks5h://h.example:1080"] {
            XCTAssertEqual(parse(text), .nodes(text), text)
        }
        XCTAssertNil(parse("http://10.0.0.1:8080"))
        XCTAssertNil(parse("https://example.com/sub"))
    }

    func testTheSchemeIsMatchedWithoutCase() {
        XCTAssertEqual(parse("VLESS://id@host.example:443#A").map { "\($0)" }, "LinkImport.nodes")
    }

    // MARK: not ours

    func testOtherURLsAreIgnored() {
        XCTAssertNil(parse("https://example.com/sub"))
        XCTAssertNil(parse("clash://install-config?url=x"))
        XCTAssertNil(parse("approute://delete-everything?x=1"))
        XCTAssertNil(parse("approute:///add-nodes"))
    }

    // MARK: no secrets in descriptions

    func testDescriptionsHoldNoLinkText() {
        let nodes = LinkImport.nodes("vless://secret-uuid@host.example:443")
        let subscription = LinkImport.subscription(address: "https://host.example/sub?token=secret", name: "N")
        for link in [nodes, subscription] {
            XCTAssertFalse("\(link)".contains("secret"))
            XCTAssertFalse(String(reflecting: link).contains("secret"))
        }
        XCTAssertEqual(nodes.logKind, "nodes")
        XCTAssertEqual(subscription.logKind, "subscription")
    }

    // MARK: which sheet

    func testNodesShowTheSheetWhenNothingIsOpen() {
        XCTAssertEqual(LinkImportAction.next(for: .nodes("x"), sheets: .init()), .showNodes)
    }

    func testNodesJoinTheOpenAddSheet() {
        XCTAssertEqual(LinkImportAction.next(for: .nodes("x"), sheets: .init(addNodesOpen: true)), .joinNodes)
    }

    func testNodesWaitBehindAnyOtherSheet() {
        XCTAssertEqual(LinkImportAction.next(for: .nodes("x"), sheets: .init(otherOpen: true)), .wait)
        XCTAssertEqual(LinkImportAction.next(for: .nodes("x"), sheets: .init(addNodesOpen: true, otherOpen: true)), .wait)
    }

    func testASubscriptionWaitsForEveryOpenSheet() {
        let link = LinkImport.subscription(address: "", name: nil)
        XCTAssertEqual(LinkImportAction.next(for: link, sheets: .init()), .showSubscription)
        XCTAssertEqual(LinkImportAction.next(for: link, sheets: .init(addNodesOpen: true)), .wait)
        XCTAssertEqual(LinkImportAction.next(for: link, sheets: .init(otherOpen: true)), .wait)
    }
}
