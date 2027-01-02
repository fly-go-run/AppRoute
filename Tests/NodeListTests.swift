import XCTest

/// Fake links only: zero UUIDs, `sample-password`, example.com.
enum NodeFixtures {
    static let uuid = "00000000-0000-0000-0000-000000000000"
    static let vless = "vless://\(uuid)@hk.example.com:443?security=reality&sni=www.example.com&pbk=SAMPLEKEY&sid=00&flow=xtls-rprx-vision&type=tcp#%E9%A6%99%E6%B8%AF%20Reality"
    static let hysteria2 = "hysteria2://sample-password@jp.example.com:443?sni=jp.example.com#日本 Hysteria2"
    static let ssSIP002 = "ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388#美国 SS"
    static let ssLegacy = "ss://YWVzLTI1Ni1nY206c2FtcGxlQGxlZ2FjeS5leGFtcGxlLmNvbTo4Mzg4#旧版 SS"
    static let trojan = "trojan://sample-password@tj.example.com:443?sni=tj.example.com#Trojan 示例"
    static let tuic = "tuic://\(uuid):sample-password@tu.example.com:443?sni=tu.example.com&congestion_control=bbr#TUIC 示例"
    static let vmess = "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3Mg56S65L6LIiwiYWRkIjoidm0uZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDAiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJ2bS5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3MifQ=="
    /// Shadowrocket's VLESS: base64(none:uuid@host:port) in the host position, the name in `remarks`, Reality in `tls=1&pbk`.
    static let shadowrocket = "vless://bm9uZTowMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDBAc3IuZXhhbXBsZS5jb206NDQz?remarks=%E9%A6%99%E6%B8%AF%20SR&tls=1&peer=www.example.com&pbk=SAMPLEKEY&sid=00&xtls=2&fingerprint=chrome&udp=1"
    /// Every credential substring of the links above.
    static let secrets = [uuid, "sample-password", "SAMPLEKEY", "YWVzLTI1Ni1nY206c2FtcGxl"]
    static let all = [vless, hysteria2, ssSIP002, ssLegacy, trojan, tuic, vmess]
}

final class NodeListTests: XCTestCase {
    /// As `import::parse_link` reads them: no protocol takes a link that skips the certificate check, a pinned Hysteria 2 does.
    func testLinkThatSkipsTheCertificateCheckIsShownAsUnsupported() throws {
        let uuid = NodeFixtures.uuid
        let json = Data(#"{"add":"h.example.com","port":"443","id":"\#(uuid)","tls":"tls","ps":"J","allowInsecure":true}"#.utf8).base64EncodedString()
        let refused = ["anytls://pw@h.example.com:443?insecure=1#A", "hysteria2://pw@h.example.com:443?insecure=true#H",
                       "trojan://pw@h.example.com:443?allowInsecure=1#T", "vless://\(uuid)@h.example.com:443?security=tls&allowInsecure=1#V",
                       "tuic://\(uuid):pw@h.example.com:443?allow_insecure=1#U", "vmess://\(json)"]
        let usable = ["anytls://pw@h.example.com:443?insecure=0#B", "anytls://pw@h.example.com:443#C",
                      "hy2://pw@h.example.com:443?insecure=1&pinSHA256=\(String(repeating: "ab", count: 32))#P"]
        let nodes = list(refused + usable)
        XCTAssertEqual(nodes.nodes.filter { $0.unsupported == .unsupported(["跳过证书验证"]) }.map(\.name), ["A", "H", "T", "V", "U", "J"])
        XCTAssertEqual(nodes.unrecognisedCount, 0, "named and editable, not a line nobody can read")

        let member = NodeRow(name: "B", type: "AnyTLS", delay: .unknown, isCurrent: true, isTestable: true)
        XCTAssertEqual(nodes.skippedRows(besides: [member]).map(\.name), ["A", "H", "T", "V", "U", "J"])
        let tile = NodeTile.make(nodes.skippedRows(besides: [])[0], groups: [], protocols: NodeProtocolIndex(manual: nodes, subscriptions: []),
                                 showsDelay: false)
        XCTAssertEqual(tile.delay, .unsupported(["跳过证书验证"]), "also said while Rabbo is off")

        XCTAssertEqual(list([]).previewAdding(refused[0]).map(\.status), [.rejected("跳过证书验证不支持")])
        XCTAssertEqual(list([]).previewAdding(usable[2]).map(\.status), [.new])
        XCTAssertEqual(nodes.previewReplacing("B", with: refused[2].replacingOccurrences(of: "h.ex", with: "i.ex"))?.isAddable, false)
        XCTAssertEqual(nodes.previewReplacing("A", with: refused[0])?.status, .new, "its own link stays as it is")
    }

    func testRemovingFailedPasteRowsPreservesTheOtherRowsAndSelections() {
        var draft = NodePasteDraft("bad link\n\(NodeFixtures.vless)\nhttps://example.com/sub?token=secret\n\(NodeFixtures.trojan)")
        draft.setChecked(false, at: 3)
        draft.remove([0, 2])
        let rows = NodeList(text: "").previewAdding(draft.text)
        XCTAssertEqual(rows.map(\.name), ["香港 Reality", "Trojan 示例"])
        XCTAssertEqual(draft.unchecked, [1], "the original unchecked Trojan follows its line after both failures are removed")
        XCTAssertFalse(draft.text.contains("token="))
        XCTAssertFalse(draft.description.contains("sample-password"))
        XCTAssertFalse(draft.debugDescription.contains("SAMPLEKEY"))
    }

    func testPasteDraftKeepsOnlyTheNewestReplacementAndRecognisesSubscriptionAddresses() {
        let address = "https://user:password@sub.example.com/private?token=secret"
        var draft = NodePasteDraft(address + "\n" + NodeFixtures.trojan)
        XCTAssertEqual(draft.subscriptionAddress(at: 0), address, "only forwarded to a masked subscription field")
        XCTAssertNil(draft.subscriptionAddress(at: 1))
        XCTAssertNil(draft.subscriptionAddress(at: 2))
        XCTAssertEqual(draft.text, address + "\n" + NodeFixtures.trojan, "opening or cancelling a subscription prefill cannot remove its row")
        XCTAssertFalse(draft.description.contains("password"))
        XCTAssertFalse(draft.debugDescription.contains("token"))
        draft.setChecked(false, at: 1)
        draft.insert(NodeFixtures.vless + "\n" + NodeFixtures.hysteria2, singleLink: true)
        XCTAssertEqual(draft.text, NodeFixtures.hysteria2)
        XCTAssertTrue(draft.unchecked.isEmpty)
        draft.insert(" \n ", singleLink: true)
        XCTAssertEqual(draft.text, NodeFixtures.hysteria2, "a blank paste does not lose the original preview")
    }

    func testRecoveryRowExcerptShowsSchemeAndHostOnly() {
        let excerpt = NodePasteDraft.excerpt(of:)
        XCTAssertEqual(excerpt("vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=reality&pbk=SAMPLEKEY#HK"),
                       "vless://hk.example.com")
        XCTAssertEqual(excerpt("ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388#US"), "ss://us.example.com")
        XCTAssertEqual(excerpt("ss://YWVzLTI1Ni1nY206c2FtcGxlQHVzLmV4YW1wbGUuY29tOjgzODg#US"), "ss://", "a base64 payload is not a host")
        XCTAssertEqual(excerpt("vmess://eyJhZGQiOiJleGFtcGxlLmNvbSJ9"), "vmess://")
        XCTAssertEqual(excerpt("https://sub.example.com/api/v1/sub?token=SECRETTOKEN"), "https://sub.example.com")
        XCTAssertEqual(excerpt("wireguard://sample@[2001:db8::1]:51820#WG"), "wireguard://[2001:db8::1]")
        XCTAssertEqual(excerpt("trojan://user:pass@host.example.com:443"), "trojan://host.example.com")
        XCTAssertNil(excerpt("还没复制完整的链接"))
        XCTAssertNil(excerpt("not a link ://"))
        XCTAssertNil(excerpt("://host.example.com"))
        for secret in ["SECRETTOKEN", "SAMPLEKEY", "pass", "11111111"] {
            for line in ["vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?pbk=SAMPLEKEY#HK",
                         "https://sub.example.com/sub?token=SECRETTOKEN", "trojan://user:pass@host.example.com:443"] {
                XCTAssertFalse(excerpt(line)?.contains(secret) ?? false)
            }
        }
    }

    func testHy2AliasParsesAddsAndDeduplicatesAsHysteria2() throws {
        let canonical = "hysteria2://sample-password@jp.example.com?sni=jp.example.com#Japan"
        let alias = canonical.replacingOccurrences(of: "hysteria2://", with: "Hy2://")
        let existing = NodeList(text: alias)
        let node = try XCTUnwrap(existing.nodes.first)
        XCTAssertEqual(node.protocolLabel, "Hysteria 2")
        XCTAssertEqual(node.hostPort, "jp.example.com:443")
        XCTAssertEqual(node.transport, "QUIC")
        XCTAssertEqual(node.security, "TLS")
        XCTAssertEqual(existing.previewAdding(canonical).first?.status, .duplicate)
        XCTAssertEqual(NodeList(text: "").previewAdding(alias + "\n" + canonical).map(\.status), [.new, .duplicate])

        let blank = NodeList(text: "")
        let added = blank.adding(blank.previewAdding(alias), chosen: [0])
        let config = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.shareLinks: added])
        XCTAssertTrue(config.hasShareLinks, "an alias-only configuration must be startable")
        XCTAssertEqual(NodeList(text: added).nodes, existing.nodes)
        XCTAssertEqual(NodeList(text: try existing.rename("Japan", to: "Tokyo").get()).nodes.first?.name, "Tokyo")
        XCTAssertTrue(existing.previewReplacing("Japan", with: canonical)?.isAddable == true)
        let other = NodeList(text: NodeFixtures.trojan)
        let replacement = try XCTUnwrap(other.previewReplacing("Trojan 示例", with: alias))
        let replaced = try XCTUnwrap(other.replacingLink(of: "Trojan 示例", with: replacement))
        XCTAssertEqual(NodeList(text: replaced).nodes.first?.protocolLabel, "Hysteria 2")

        XCTAssertEqual(DiagnosticsBundle.nodeList(alias).counts, [.init(label: "Hysteria 2", count: 1)])
        XCTAssertEqual(DiagnosticsBundle.sanitizedRules("# " + alias), "", "alias links must be redacted like canonical links")
    }

    private func list(_ lines: [String], taken: Set<String> = []) -> NodeList {
        NodeList(text: lines.joined(separator: "\n"), taken: taken)
    }

    // MARK: Parsing

    func testEachSchemeParses() throws {
        let nodes = list(NodeFixtures.all).nodes
        XCTAssertEqual(nodes.map(\.name), ["香港 Reality", "日本 Hysteria2", "美国 SS", "旧版 SS", "Trojan 示例", "TUIC 示例", "VMess 示例"])
        XCTAssertEqual(nodes.map(\.protocolLabel), ["VLESS Reality", "Hysteria 2", "Shadowsocks", "Shadowsocks", "Trojan", "TUIC", "VMess"])
        XCTAssertEqual(nodes.map(\.hostPort), ["hk.example.com:443", "jp.example.com:443", "us.example.com:8388", "legacy.example.com:8388",
                                               "tj.example.com:443", "tu.example.com:443", "vm.example.com:443"])
        let vless = nodes[0]
        XCTAssertEqual(vless.transport, "TCP")
        XCTAssertEqual(vless.security, "Reality")
        XCTAssertEqual(vless.sni, "www.example.com")
        XCTAssertEqual(vless.flow, "xtls-rprx-vision")
        XCTAssertEqual(nodes[1].transport, "QUIC")
        XCTAssertEqual(nodes[1].sni, "jp.example.com")
        XCTAssertNil(nodes[2].transport)
        XCTAssertEqual(nodes[4].security, "TLS")
        XCTAssertEqual(nodes[6].transport, "WebSocket")
        XCTAssertEqual(nodes[6].security, "TLS")
        XCTAssertEqual(nodes[6].sni, "vm.example.com")
    }

    func testAnIPv6ServerIsShownInBrackets() {
        let node = list(["trojan://sample-password@[2001:db8::1]:443#v6"]).nodes[0]
        XCTAssertEqual(node.server, "2001:db8::1")
        XCTAssertEqual(node.hostPort, "[2001:db8::1]:443")
    }

    func testNamesFollowTheCoreWhenALinkHasNoneOrClashes() {
        // The core names a nameless node `节点-<position>` and suffixes duplicates with `-2`.
        let nodes = list([
            "trojan://sample-password@a.example.com:443",
            "trojan://sample-password@b.example.com:443#Same",
            "trojan://sample-password@c.example.com:443#Same",
            "trojan://sample-password@d.example.com:443#DIRECT",
            "trojan://sample-password@e.example.com:443#分组",
        ], taken: ["分组"]).nodes
        XCTAssertEqual(nodes.map(\.name), ["节点-1", "Same", "Same-2", "节点-4", "分组-2"])
    }

    func testUnknownBlankAndCommentLinesAreKeptAndOnlyRealJunkIsCounted() {
        let text = "# 订阅\n\n\(NodeFixtures.trojan)\nxyz://something\n(从 Shadowrocket 复制的其他内容)\nvless://broken\n"
        let nodes = NodeList(text: text)
        XCTAssertEqual(nodes.nodes.count, 1)
        XCTAssertEqual(nodes.unrecognisedCount, 3, "unknown scheme, free text and an unreadable link; not the comment or blank lines")
        XCTAssertEqual(nodes.text, text)
    }

    func testTheTextRoundTripsByteForByte() {
        let texts = [
            "",
            "\n",
            NodeFixtures.all.joined(separator: "\n"),
            NodeFixtures.all.joined(separator: "\r\n") + "\r\n",
            "  \(NodeFixtures.vless)  \n# note\n\n\nxyz://a\n" + NodeFixtures.vmess + "\n\n",
        ]
        for text in texts { XCTAssertEqual(NodeList(text: text).text, text) }
    }

    func testShadowrocketVLESSIsReadTheWayTheCoreReadsIt() throws {
        let nodes = list([NodeFixtures.shadowrocket]).nodes
        XCTAssertEqual(nodes.count, 1)
        let node = nodes[0]
        XCTAssertEqual(node.name, "香港 SR", "the name is `remarks`")
        XCTAssertEqual(node.protocolLabel, "VLESS Reality")
        XCTAssertEqual(node.inspectorProtocol, "VLESS", "安全 already says Reality in the inspector")
        XCTAssertEqual(node.hostPort, "sr.example.com:443")
        XCTAssertEqual(node.security, "Reality")
        XCTAssertEqual(node.sni, "www.example.com")
        XCTAssertEqual(node.flow, "xtls-rprx-vision")
        // The core refuses a method other than `none`, legacy XTLS and skipped certificate checks: so does the list.
        let aes = "vless://YWVzLTEyOC1nY206MDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAwQHNyLmV4YW1wbGUuY29tOjQ0Mw==?remarks=x&tls=1"
        XCTAssertTrue(list([aes]).nodes.isEmpty)
        XCTAssertTrue(list([NodeFixtures.shadowrocket + "&xtls=1"]).nodes.isEmpty == false, "the later xtls=2 is the one read")
        XCTAssertTrue(list([NodeFixtures.shadowrocket.replacingOccurrences(of: "xtls=2", with: "xtls=1")]).nodes.isEmpty)
        XCTAssertTrue(list([NodeFixtures.shadowrocket + "&allowInsecure=1"]).nodes.isEmpty)
        // A fragment wins over `remarks`, as in the core.
        XCTAssertEqual(list([NodeFixtures.shadowrocket + "#别名"]).nodes.first?.name, "别名")
    }

    func testShadowrocketLinkIsAddedByteIdenticalAndRenamedThroughTheFragment() throws {
        let existing = list([])
        let rows = existing.previewAdding(NodeFixtures.shadowrocket)
        XCTAssertEqual(rows.map(\.status), [.new])
        XCTAssertEqual(existing.adding(rows, chosen: [0]), NodeFixtures.shadowrocket, "the pasted line is written as it was")
        // The same line under another `remarks` is the same node.
        let renamed = NodeFixtures.shadowrocket.replacingOccurrences(of: "%E9%A6%99%E6%B8%AF%20SR", with: "other")
        XCTAssertEqual(list([NodeFixtures.shadowrocket]).previewAdding(renamed).map(\.status), [.duplicate])
        guard case let .success(text) = list([NodeFixtures.shadowrocket]).rename("香港 SR", to: "东京 SR") else { return XCTFail("rename failed") }
        XCTAssertEqual(NodeList(text: text).nodes.map(\.name), ["东京 SR"], "the core reads the fragment before `remarks`")
        XCTAssertTrue(text.hasPrefix(NodeFixtures.shadowrocket), "everything else stays")
    }

    // MARK: Links the core refuses

    private static let srKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
    private static let srUUID = "33333333-3333-3333-3333-333333333333"

    /// `vless://base64(none:uuid@192.0.2.10:443)?<query>`, as the core's `srLink`.
    private func srLink(_ query: String) -> String {
        "vless://" + Data("none:\(Self.srUUID)@192.0.2.10:443".utf8).base64EncodedString() + "?" + query
    }

    private func standard(_ query: String) -> String { "vless://\(Self.srUUID)@192.0.2.10:443?" + query }

    private static let malformed = "链接格式不支持", conflict = "参数相互矛盾", legacyXTLS = "旧版 XTLS 不支持", transport = "传输方式暂不支持"
    private static let security = "安全层不支持", encryption = "加密方式不支持", insecure = "跳过证书验证不支持", flow = "流控与安全层不匹配"
    private static let realityTransport = "Reality 不支持该传输方式"

    func testLinksTheCoreRefusesAreUnsupportedWithTheCoresReasonAndNeverANode() {
        let key = Self.srKey
        let cases: [(String, String, String)] = [
            ("legacy xtls", srLink("tls=1&xtls=1&pbk=\(key)&sid=ab12"), Self.legacyXTLS),
            ("obfs grpc", srLink("tls=1&obfs=grpc"), Self.transport),
            ("obfs h2", srLink("tls=1&obfs=h2"), Self.transport),
            ("obfs unknown", srLink("tls=1&obfs=banana"), Self.transport),
            ("json obfsParam", srLink("tls=1&obfs=websocket&obfsParam=%7B%22Host%22%3A%22x%22%7D"), Self.transport),
            ("security none vs tls=1", srLink("security=none&tls=1&peer=www.example.com"), Self.conflict),
            ("security tls vs tls=0", srLink("security=tls&tls=0"), Self.conflict),
            ("peer vs sni", srLink("tls=1&peer=a.example.com&sni=b.example.com"), Self.conflict),
            ("fingerprint vs fp", srLink("tls=1&fingerprint=chrome&fp=firefox"), Self.conflict),
            ("vision without tls", srLink("tls=0&xtls=2"), Self.flow),
            ("xtls vs other flow", srLink("tls=1&xtls=2&flow=xtls-rprx-direct"), Self.conflict),
            ("ws vs type grpc", srLink("tls=1&obfs=websocket&type=grpc"), Self.conflict),
            ("bad tls value", srLink("tls=maybe"), Self.malformed),
            ("bad xtls value", srLink("tls=1&xtls=9"), Self.malformed),
            ("allowInsecure", srLink("tls=1&allowInsecure=1"), Self.insecure),
            ("standard security xtls", standard("security=xtls&flow=xtls-rprx-vision"), Self.security),
            ("standard type kcp", standard("security=tls&type=kcp"), Self.transport),
            ("method aes", "vless://" + Data("aes-128-gcm:\(Self.srUUID)@192.0.2.10:443".utf8).base64EncodedString() + "?tls=1", Self.encryption),
            ("reality + ws", standard("security=reality&sni=www.example.com&pbk=\(key)&sid=ab12&fp=chrome&type=ws&path=%2Fws"), Self.realityTransport),
            ("reality + httpupgrade", standard("security=reality&sni=www.example.com&pbk=\(key)&sid=ab12&fp=chrome&type=httpupgrade&path=%2Fu"), Self.transport),
            ("tls + httpupgrade", standard("security=tls&type=httpupgrade"), Self.transport),
            ("shadowrocket reality + ws", srLink("tls=1&peer=www.example.com&pbk=\(key)&sid=ab12&obfs=websocket&path=%2Fws"), Self.realityTransport),
            ("shadowrocket reality + type ws", srLink("tls=1&peer=www.example.com&pbk=\(key)&sid=ab12&type=ws"), Self.realityTransport),
            ("bad early data", standard("security=tls&type=ws&path=%2Fws&ed=bad"), Self.malformed),
            ("bad escape in the query", standard("security=tls&path=%zz"), Self.malformed),
            ("semicolon in the query", standard("security=tls;type=ws"), Self.malformed),
            ("password in the userinfo", "vless://user:pass@192.0.2.10:443?tls=1", Self.malformed),
        ]
        for (name, line, reason) in cases {
            let nodes = NodeList(text: line)
            XCTAssertTrue(nodes.nodes.isEmpty, "\(name): must not count as a node")
            XCTAssertEqual(nodes.unrecognisedLines.map(\.scheme), ["vless://"], name)
            let rows = NodeList(text: "").previewAdding(line)
            XCTAssertEqual(rows.map(\.status), [.rejected(reason)], name)
            XCTAssertEqual(rows.first?.status.text, reason, name)
        }
    }

    func testLinksTheCoreAcceptsStillAreNodes() {
        let key = Self.srKey
        let reality = "security=reality&sni=www.example.com&pbk=\(key)&sid=ab12&fp=chrome"
        for (name, line) in [
            ("tcp", standard(reality + "&type=tcp")), ("grpc", standard(reality + "&type=grpc&serviceName=svc")),
            ("xhttp", standard(reality + "&type=xhttp&path=%2Fx")), ("h2", standard(reality + "&type=http&path=%2Fh")),
            ("ws with a valid ed", standard("security=tls&type=ws&path=%2Fws&ed=2048")),
            ("shadowrocket reality", srLink("remarks=SR&tls=1&peer=www.example.com&xtls=2&pbk=\(key)&sid=ab12&fingerprint=chrome&udp=1")),
            ("shadowrocket websocket", srLink("tls=1&peer=www.example.com&obfs=websocket&obfsParam=cdn.example.com&path=%2Fws")),
            ("shadowrocket without tls", srLink("tls=0")),
        ] {
            XCTAssertEqual(NodeList(text: line).nodes.count, 1, name)
        }
        XCTAssertEqual(NodeList(text: srLink("tls=1&obfs=websocket&path=%2Fws")).nodes.first?.transport, "WebSocket")
        XCTAssertEqual(NodeList(text: srLink("tls=1&peer=www.example.com")).nodes.first?.security, "TLS")
    }

    func testARefusedLinkIsNotANodeForNamingPinningOrKeepingOne() {
        let refused = srLink("tls=1&obfs=grpc&remarks=HK")
        let unnamed = "trojan://sample-password@a.example.com:443"
        let named = "trojan://sample-password@b.example.com:443#HK"
        // Not a position for `节点-N`, and no reason to suffix the name of a node that is called the same.
        XCTAssertEqual(list([refused, unnamed, named]).nodes.map(\.name), ["节点-1", "HK"])
        XCTAssertEqual(list([named, refused]).nodes.map(\.name), ["HK"])
        // It is not a node that would be left: deleting the one real node is refused.
        var config = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.shareLinks: [refused, named].joined(separator: "\n"),
                                                                CoreConfigurationKey.controllerSecret: "s"])
        guard case .failure = NodeEdit.deleting(["HK"], from: config) else { return XCTFail("deleted the last node") }
        config.shareLinks = [refused, named, unnamed].joined(separator: "\n")
        guard case let .success(result) = NodeEdit.deleting(["HK"], from: config) else { return XCTFail("refused") }
        XCTAssertEqual(NodeList(text: result.shareLinks).nodes.map(\.name), ["节点-2"], "it keeps the name it had before the delete (pinned)")
        XCTAssertTrue(result.shareLinks.contains(refused), "the refused line itself is untouched")
    }

    // MARK: Same node or not

    func testADuplicateIsShownUnderTheNameOfTheNodeItRepeats() {
        let one = "vless://\(NodeFixtures.uuid)@a.example.com:443?type=ws#A"
        let rows = list([one]).previewAdding(one + "\n" + one.replacingOccurrences(of: "#A", with: "#C") + "\nvless://\(NodeFixtures.uuid)@b.example.com:443#B\nvless://\(NodeFixtures.uuid)@b.example.com:443#B")
        XCTAssertEqual(rows.map(\.status), [.duplicate, .duplicate, .new, .duplicate])
        XCTAssertEqual(rows.map(\.name), ["A", "A", "B", "B"], "never a fresh `A 2` the line will not get")
    }

    func testAnEscapedAmpersandInAValueIsNotASeparator() {
        let one = "vless://\(NodeFixtures.uuid)@a.example.com:443?path=%2Fws%3Ffoo%3D1%26security%3Dtls&type=ws#A"
        let two = "vless://\(NodeFixtures.uuid)@a.example.com:443?path=%2Fws%3Ffoo%3D1&security=tls&type=ws#B"
        XCTAssertEqual(list([one]).previewAdding(two).map(\.status), [.new], "two different links")
        XCTAssertEqual(list([one]).previewAdding(one.replacingOccurrences(of: "#A", with: "#C")).map(\.status), [.duplicate])
        XCTAssertEqual(list([two]).previewAdding("vless://\(NodeFixtures.uuid)@a.example.com:443?type=ws&security=tls&path=%2Fws%3Ffoo%3D1#D").map(\.status),
                       [.duplicate], "the order of the keys does not matter")
    }

    func testHysteria2WithoutAPortDefaultsTo443() {
        let nodes = list(["hysteria2://sample-password@nop.example.com?sni=nop.example.com#无端口", "hysteria2://sample-password@[2001:db8::2]#v6"]).nodes
        XCTAssertEqual(nodes.map(\.hostPort), ["nop.example.com:443", "[2001:db8::2]:443"])
        XCTAssertEqual(list(["trojan://sample-password@nop.example.com#x"]).nodes.count, 0, "only Hysteria 2 has the default")
    }

    // MARK: Names stay put

    func testDeletingTheFirstOfTwoSameNamedNodesKeepsTheOtherUnderItsName() {
        let first = "trojan://sample-password@a.example.com:443#HK"
        let second = "trojan://sample-password@b.example.com:443#HK"
        let nodes = list([first, second])
        XCTAssertEqual(nodes.nodes.map(\.name), ["HK", "HK-2"])
        let after = NodeList(text: nodes.deleting(["HK"]))
        XCTAssertEqual(after.nodes.map(\.name), ["HK-2"], "it does not become HK, so what named HK is not moved onto another server")
        XCTAssertEqual(after.nodes.first?.hostPort, "b.example.com:443")
    }

    func testRenamingOrDeletingPinsTheNamesOfUnnamedNodes() {
        let nodes = list(["trojan://sample-password@a.example.com:443", "trojan://sample-password@b.example.com:443#B", "trojan://sample-password@c.example.com:443"])
        XCTAssertEqual(nodes.nodes.map(\.name), ["节点-1", "B", "节点-3"])
        let deleted = NodeList(text: nodes.deleting(["节点-1"]))
        XCTAssertEqual(deleted.nodes.map(\.name), ["B", "节点-3"], "not 节点-2")
        guard case let .success(text) = nodes.rename("B", to: "乙") else { return XCTFail("rename failed") }
        XCTAssertEqual(NodeList(text: text).nodes.map(\.name), ["节点-1", "乙", "节点-3"])
        XCTAssertEqual(NodeList(text: nodes.deleting([])).nodes.map(\.name), ["节点-1", "B", "节点-3"])
    }

    func testNothingIsPinnedWhenEveryNameIsStored() {
        let text = NodeFixtures.all.joined(separator: "\n")
        XCTAssertEqual(NodeList(text: text).deleting([]), text)
    }

    // MARK: Lines that are no node

    func testUnrecognisedLinesShowOnlyTheSchemeAndAreDeletedOneAtATime() {
        let nodes = NodeList(text: "\(NodeFixtures.trojan)\nwireguard://private-key-secret@example.com:51820#WG\n还没复制完整的链接 sample-password\nvless://broken")
        let lines = nodes.unrecognisedLines
        XCTAssertEqual(lines.map(\.scheme), ["wireguard://", nil, "vless://"])
        XCTAssertEqual(Set(lines.map(\.label)), ["无法识别的一行"], "never an empty-looking row")
        for line in lines { XCTAssertFalse((line.scheme ?? "").contains("secret") || (line.scheme ?? "").contains("sample-password")) }
        let text = nodes.deletingUnrecognised(lines[1].id)
        XCTAssertEqual(NodeList(text: text).unrecognisedLines.map(\.scheme), ["wireguard://", "vless://"])
        XCTAssertEqual(NodeList(text: text).nodes.count, 1)
        XCTAssertEqual(nodes.deletingUnrecognised(99), nodes.text)
    }

    func testPreviewNumbersAnUnparsableLineOnlyWhenSeveralWerePasted() {
        let rows = list([]).previewAdding("\nhello\n\(NodeFixtures.trojan)")
        XCTAssertEqual(rows[0].statusText(numbered: false), "无法解析")
        XCTAssertEqual(rows[0].statusText(numbered: true), "第 2 行无法解析")
        XCTAssertNil(rows[1].statusText(numbered: true))
        XCTAssertEqual(list([]).previewAdding("xyz://a")[0].statusText(numbered: true), "不支持 xyz://")
    }

    // MARK: Adding

    func testPreviewMarksNewDuplicateUnsupportedAndUnparsableLines() {
        let existing = list([NodeFixtures.trojan])
        let sameLinkOtherName = NodeFixtures.trojan.replacingOccurrences(of: "#Trojan 示例", with: "#改了名字")
        let pasted = [NodeFixtures.vless, sameLinkOtherName, "xyz://abc", "just text", "vless://", "", "# comment", NodeFixtures.hysteria2].joined(separator: "\n")
        let rows = existing.previewAdding(pasted)
        XCTAssertEqual(rows.map(\.status), [.new, .duplicate, .unsupported("xyz://"), .unparsable, .unparsable, .new])
        XCTAssertEqual(rows.compactMap(\.status.text), ["已存在", "不支持 xyz://", "无法解析", "无法解析"])
        XCTAssertEqual(rows.filter(\.isAddable).map(\.name), ["香港 Reality", "日本 Hysteria2"])
        XCTAssertEqual(rows.filter(\.isAddable).map(\.protocolLabel), ["VLESS Reality", "Hysteria 2"])
        XCTAssertEqual(rows.map(\.id), [0, 1, 2, 3, 4, 7], "ids are positions in the pasted text, so more can be appended without renumbering")
    }

    func testAPasteOfTheSameLinkTwiceAddsItOnce() {
        let rows = list([]).previewAdding(NodeFixtures.trojan + "\n" + NodeFixtures.trojan)
        XCTAssertEqual(rows.map(\.status), [.new, .duplicate])
    }

    func testAddedNamesAreMadeUniqueAgainstNodesGroupsAndEarlierRows() {
        let existing = list([NodeFixtures.trojan], taken: ["海外"])
        let make = { (name: String, host: String) in "trojan://sample-password@\(host):443#\(name)" }
        let rows = existing.previewAdding([make("Trojan 示例", "a.example.com"), make("Trojan 示例", "b.example.com"), make("海外", "c.example.com"),
                                           make("DIRECT", "d.example.com"), make("", "e.example.com")].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.name), ["Trojan 示例 2", "Trojan 示例 3", "海外 2", "Trojan d.example.com", "Trojan e.example.com"])
    }

    func testAddedLinksCarryTheFinalNameAndKeepEverythingElse() throws {
        let existing = list([NodeFixtures.trojan])
        let rows = existing.previewAdding("trojan://sample-password@b.example.com:443?sni=b.example.com#Trojan 示例\n" + NodeFixtures.hysteria2 + "\ntrojan://sample-password@c.example.com:443")
        let text = existing.adding(rows, chosen: Set(rows.map(\.id)))
        let added = NodeList(text: text).nodes
        XCTAssertEqual(added.map(\.name), ["Trojan 示例", "Trojan 示例 2", "日本 Hysteria2", "Trojan c.example.com"])
        XCTAssertTrue(text.hasPrefix(NodeFixtures.trojan + "\n"), "existing lines stay as they were")
        XCTAssertTrue(text.contains(NodeFixtures.hysteria2), "a link that already carries its name is added as pasted")
        XCTAssertTrue(text.contains("trojan://sample-password@b.example.com:443?sni=b.example.com#Trojan%20%E7%A4%BA%E4%BE%8B%202"))
    }

    func testOnlyChosenAddableRowsAreAddedAndATrailingNewlineStays() {
        let existing = NodeList(text: NodeFixtures.trojan + "\n")
        let rows = existing.previewAdding([NodeFixtures.vless, NodeFixtures.hysteria2, NodeFixtures.trojan].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), [.new, .new, .duplicate])
        let text = existing.adding(rows, chosen: [1, 2])
        XCTAssertEqual(text, NodeFixtures.trojan + "\n" + NodeFixtures.hysteria2 + "\n", "the unchecked and the duplicate rows are skipped")
        XCTAssertEqual(existing.adding(rows, chosen: []), existing.text)
        XCTAssertEqual(NodeList(text: "").adding(rows, chosen: [0]), NodeFixtures.vless, "no leading blank line in an empty list")
    }

    func testVMessLinksAreRecognisedAsDuplicatesIgnoringTheName() {
        let existing = list([NodeFixtures.vmess])
        let renamed = NodeList(text: NodeFixtures.vmess).rename("VMess 示例", to: "别的名字")
        guard case let .success(text) = renamed else { return XCTFail("rename failed") }
        XCTAssertEqual(existing.previewAdding(text).map(\.status), [.duplicate])
    }

    // MARK: Rename, replace, delete

    func testRenameRewritesOnlyTheFragmentOfThatLine() throws {
        let original = [NodeFixtures.vless, NodeFixtures.hysteria2, "# keep", NodeFixtures.trojan]
        let nodes = list(original)
        guard case let .success(text) = nodes.rename("日本 Hysteria2", to: "东京 #1") else { return XCTFail("rename failed") }
        let lines = text.components(separatedBy: "\n")
        XCTAssertEqual(lines[0], original[0])
        XCTAssertEqual(lines[2...], original[2...])
        XCTAssertEqual(lines[1], "hysteria2://sample-password@jp.example.com:443?sni=jp.example.com#%E4%B8%9C%E4%BA%AC%20%231")
        XCTAssertEqual(NodeList(text: text).nodes.map(\.name), ["香港 Reality", "东京 #1", "Trojan 示例"])
    }

    func testRenamingAVMessLinkRewritesItsPsAndNothingElse() throws {
        guard case let .success(text) = list([NodeFixtures.vmess]).rename("VMess 示例", to: "新加坡 VMess") else { return XCTFail("rename failed") }
        let node = try XCTUnwrap(NodeList(text: text).nodes.first)
        XCTAssertEqual(node.name, "新加坡 VMess")
        XCTAssertEqual(node.hostPort, "vm.example.com:443")
        XCTAssertEqual(node.transport, "WebSocket")
        XCTAssertEqual(NodeList(text: text).previewAdding(NodeFixtures.vmess).map(\.status), [.duplicate], "the credentials in the link are unchanged")
    }

    func testRenameGivesTheNameToANodeThatHadNone() {
        guard case let .success(text) = list(["trojan://sample-password@a.example.com:443"]).rename("节点-1", to: "办公室") else { return XCTFail("rename failed") }
        XCTAssertEqual(text, "trojan://sample-password@a.example.com:443#%E5%8A%9E%E5%85%AC%E5%AE%A4")
    }

    func testRenameRefusesNamesTheCoreWouldChange() {
        let nodes = list([NodeFixtures.vless, NodeFixtures.trojan], taken: ["海外"])
        let cases: [(String, NodeNaming.Problem)] = [
            ("  ", .empty), ("Trojan 示例", .taken), ("direct", .reserved), ("REJECT", .reserved), ("海外", .reserved),
            ("节点选择", .reserved), ("自动选择", .reserved), ("A · 可回退", .suffix), ("A · 入口", .suffix), ("a\nb", .controlCharacters),
        ]
        for (name, problem) in cases {
            guard case let .failure(found) = nodes.rename("香港 Reality", to: name) else { return XCTFail("\(name) was accepted") }
            XCTAssertEqual(found, problem, name)
        }
        XCTAssertEqual(NodeList(text: nodes.text).nameProblem("香港 Reality", renaming: "香港 Reality"), nil, "its own name is fine")
        guard case .success = nodes.rename("香港 Reality", to: "香港 Reality") else { return XCTFail("a no-op rename failed") }
    }

    func testANameWithACommaNeedsNoRuleOnlyWhenNothingRefersToTheNode() {
        let nodes = list([NodeFixtures.vless])
        guard case .success = nodes.rename("香港 Reality", to: "香港, 1") else { return XCTFail("a comma is fine for an unreferenced node") }
        guard case let .failure(problem) = nodes.rename("香港 Reality", to: "香港, 1", needsRuleSafeName: true) else { return XCTFail("accepted") }
        XCTAssertEqual(problem, .notExpressible)
    }

    func testReplacingTheLinkKeepsTheNameAndRefusesAnotherNodesLink() throws {
        let nodes = list([NodeFixtures.vless, NodeFixtures.trojan])
        let new = "vless://\(NodeFixtures.uuid)@hk2.example.com:443?security=tls&sni=hk2.example.com#别的名字"
        let row = try XCTUnwrap(nodes.previewReplacing("香港 Reality", with: new))
        XCTAssertEqual(row.status, .new)
        XCTAssertEqual(row.name, "香港 Reality")
        let text = try XCTUnwrap(nodes.replacingLink(of: "香港 Reality", with: row))
        let replaced = NodeList(text: text).nodes
        XCTAssertEqual(replaced.map(\.name), ["香港 Reality", "Trojan 示例"])
        XCTAssertEqual(replaced[0].hostPort, "hk2.example.com:443")
        XCTAssertEqual(replaced[0].security, "TLS")
        XCTAssertEqual(text.components(separatedBy: "\n")[1], NodeFixtures.trojan)

        XCTAssertEqual(nodes.previewReplacing("香港 Reality", with: NodeFixtures.trojan)?.status, .duplicate)
        XCTAssertEqual(nodes.previewReplacing("香港 Reality", with: NodeFixtures.vless)?.status, .new, "its own link is not a duplicate")
        XCTAssertEqual(nodes.previewReplacing("香港 Reality", with: "xyz://a")?.status, .unsupported("xyz://"))
        XCTAssertNil(nodes.previewReplacing("香港 Reality", with: "  \n"))
        XCTAssertNil(nodes.replacingLink(of: "香港 Reality", with: try XCTUnwrap(nodes.previewReplacing("香港 Reality", with: NodeFixtures.trojan))))
    }

    func testDeleteRemovesOnlyThoseLines() {
        let nodes = list([NodeFixtures.vless, "# note", NodeFixtures.hysteria2, "junk", NodeFixtures.trojan])
        XCTAssertEqual(nodes.deleting(["日本 Hysteria2", "不存在"]).components(separatedBy: "\n"),
                       [NodeFixtures.vless, "# note", "junk", NodeFixtures.trojan])
        XCTAssertEqual(nodes.deletingUnrecognised().components(separatedBy: "\n"),
                       [NodeFixtures.vless, "# note", NodeFixtures.hysteria2, NodeFixtures.trojan])
        XCTAssertEqual(nodes.deleting(Set(nodes.nodes.map(\.name))), "# note\njunk")
    }

    func testLinkOfAndLinksOfCopyTheOwnersLinks() {
        let nodes = list([NodeFixtures.vless, NodeFixtures.hysteria2, NodeFixtures.trojan])
        XCTAssertEqual(nodes.link(of: "日本 Hysteria2"), NodeFixtures.hysteria2)
        XCTAssertNil(nodes.link(of: "没有"))
        XCTAssertEqual(nodes.links(of: ["Trojan 示例", "香港 Reality"]), NodeFixtures.vless + "\n" + NodeFixtures.trojan, "in list order")
    }

    // MARK: AnyTLS and SOCKS5 (LN1)

    func testAnyTLSLinkPreviewsAndIsStoredUnchanged() {
        let line = "anytls://sample-password@a.example.com:8443?sni=x.example.com#A"
        let existing = list([])
        let rows = existing.previewAdding(line)
        XCTAssertEqual(rows.map(\.status), [.new])
        XCTAssertEqual(rows[0].name, "A")
        XCTAssertEqual(rows[0].protocolLabel, "AnyTLS")
        XCTAssertEqual(rows[0].hostPort, "a.example.com:8443")
        XCTAssertEqual(existing.adding(rows, chosen: [0]), line, "the pasted text is stored as it was")
        let entry = NodeList(text: line).nodes[0]
        XCTAssertEqual([entry.transport, entry.security, entry.sni], ["TCP", "TLS", "x.example.com"])
        XCTAssertEqual(entry.protocolLabel, "AnyTLS")
        XCTAssertTrue(NodeList(text: line).canEdit("A"), "the node form reads AnyTLS (AN3)")
    }

    func testAnyTLSPortDefaultsTo443AndNeedsAPassword() {
        let rows = list([]).previewAdding([
            "anytls://pw@a.example.com", "anytls://pw@b.example.com:", "anytls://pw@[2001:db8::1]",
            "anytls://@c.example.com:443", "anytls://c.example.com:443", "anytls://pw@d.example.com:0", "anytls://pw@d.example.com:70000",
            "anytls://pw@d.example.com:x", "anytls://pw@:443", "anytls://pw@[2001:db8::1", "anytls://pw@e.example.com?a=%zz",
            "anytls://pw@e.example.com?a=1;b=2",
        ].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), [.new, .new, .new] + [NodeList.AddRow.Status](repeating: .unparsable, count: 9), "known scheme: 无法解析, never 不支持")
        XCTAssertEqual(rows.prefix(3).map(\.hostPort), ["a.example.com:443", "b.example.com:443", "[2001:db8::1]:443"])
        XCTAssertEqual(rows.prefix(3).map(\.name), ["a.example.com:443", "b.example.com:443", "[2001:db8::1]:443"], "the core's name for a nameless link")
    }

    func testAnyTLSPinIsCheckedAsTheCoreChecksIt() {
        let pin = String(repeating: "aB", count: 32)
        let colons = (0..<32).map { _ in "AA" }.joined(separator: ":")
        let refused = ["zz", String(repeating: "ab", count: 31), String(repeating: "ab", count: 33), String(repeating: "a", count: 63), "chrome", "randomized"]
        let rows = list([]).previewAdding((refused + [pin, colons]).map { "anytls://pw@node.example.com:443?hpkp=\($0)" }.joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), [NodeList.AddRow.Status](repeating: .unparsable, count: refused.count) + [.new, .new])
        XCTAssertEqual(list([]).previewAdding("anytls://pw@node.example.com:443?hpkp=")[0].status, .new, "an empty pin is no pin")
    }

    func testPercentEncodedAnyTLSPasswordCountsAndIsNeverShown() {
        let line = "anytls://%73ample-password@a.example.com#A"
        let row = list([]).previewAdding(line)[0]
        XCTAssertEqual(row.status, .new)
        for text in [row.description, row.debugDescription, NodeList(text: line).nodes[0].description] {
            XCTAssertFalse(text.contains("ample-password"))
        }
    }

    func testSOCKS5LinksPreviewAsOneProtocol() {
        let rows = list([]).previewAdding([
            "socks5://u:p@10.0.0.1:1080#S", "socks://dTpw@h.example:1080", "socks5h://h2.example:1080", "socks5://[2001:db8::1]:1080#V6",
        ].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), [.new, .new, .new, .new])
        XCTAssertEqual(rows.map(\.protocolLabel), ["SOCKS5", "SOCKS5", "SOCKS5", "SOCKS5"])
        XCTAssertEqual(rows.map(\.hostPort), ["10.0.0.1:1080", "h.example:1080", "h2.example:1080", "[2001:db8::1]:1080"])
        let entry = NodeList(text: "socks5://u:p@10.0.0.1:1080#S").nodes[0]
        XCTAssertNil(entry.transport)
        XCTAssertNil(entry.security)
        XCTAssertFalse(NodeList(text: "socks5://u:p@10.0.0.1:1080#S").canEdit("S"))
    }

    func testSOCKS5NeedsAPortAndTheSpellingsAreOneNode() {
        let rows = list([]).previewAdding([
            "socks5://h.example", "socks5://h.example:", "socks5://h.example:99999", "socks5://h.example:1080?a=%zz",
            "socks://x@h:1080", "socks5://x@h:1080", "socks5h://x@h:1080#other",
        ].joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), [.unparsable, .unparsable, .unparsable, .unparsable, .new, .duplicate, .duplicate])
        XCTAssertEqual(list(["socks://x@h:1080"]).previewAdding("socks5://x@h:1080")[0].status, .duplicate)
        XCTAssertEqual(list(["socks5://x@h:1080"]).previewAdding("socks5://y@h:1080")[0].status, .new, "another account is another node")
    }

    func testNamelessProxyLinksAreNamedByAddressAndKeepTheirText() {
        let existing = list([])
        let rows = existing.previewAdding("anytls://pw@a.example.com:8443\nsocks5://[2001:db8::1]:1080\nsocks://h.example:1080")
        XCTAssertEqual(rows.map(\.name), ["a.example.com:8443", "[2001:db8::1]:1080", "h.example:1080"])
        let text = existing.adding(rows, chosen: [0, 1, 2])
        XCTAssertEqual(text, "anytls://pw@a.example.com:8443\nsocks5://[2001:db8::1]:1080\nsocks://h.example:1080", "no fragment is added when the name is free")
        XCTAssertEqual(NodeList(text: text).nodes.map(\.name), rows.map { $0.name ?? "" }, "the list names them as the preview did")
        let taken = list(["socks5://x@h.example:1080"]).previewAdding("socks://y@h.example:1080")[0]
        XCTAssertEqual(taken.name, "h.example:1080 2")
    }

    func testHTTPAddressesAreStillNotNodeLinks() {
        let rows = list([]).previewAdding("https://sub.example.com/api?token=abc\nhttp://10.0.0.1:8080")
        XCTAssertEqual(rows.map(\.status), [.unsupported("https://"), .unsupported("http://")])
        XCTAssertFalse(ShareLinks.looksLikeLink("https://sub.example.com/api"))
        XCTAssertNotNil(NodePasteDraft("https://sub.example.com/api?token=abc").subscriptionAddress(at: 0))
    }

    func testProxyLinkDescriptionsHoldNoCredential() {
        let lines = ["anytls://sample-password@a.example.com#A", "socks5://sampleuser:sample-password@h.example:1080#S", "socks://c2FtcGxldXNlcjpzYW1wbGUtcGFzc3dvcmQ=@h2.example:1080#T"]
        let nodes = list(lines)
        for text in nodes.nodes.map(\.description) + nodes.previewAdding(lines.joined(separator: "\n")).map(\.description) {
            XCTAssertFalse(text.contains("sample-password") || text.contains("sampleuser") || text.contains("c2FtcGxl"))
        }
    }

    // MARK: Secrets

    func testNoDescriptionOfAnEntryOrRowContainsACredential() {
        let nodes = list(NodeFixtures.all)
        for entry in nodes.nodes {
            for text in [entry.description, entry.debugDescription, "\(entry)", String(reflecting: entry)] {
                for secret in NodeFixtures.secrets {
                    XCTAssertFalse(text.contains(secret), "\(entry.name) leaks \(secret)")
                }
            }
        }
        for row in nodes.previewAdding(NodeFixtures.all.joined(separator: "\n")) {
            for text in [row.description, row.debugDescription, "\(row)"] {
                for secret in NodeFixtures.secrets { XCTAssertFalse(text.contains(secret)) }
            }
        }
    }

    // MARK: Shadowrocket & Base64 paste improvements

    func testBase64BlockPasteAutoExpandsShareLinks() {
        let plain = [NodeFixtures.vless, NodeFixtures.trojan, NodeFixtures.ssSIP002].joined(separator: "\n")
        let encoded = Data(plain.utf8).base64EncodedString()
        // Wrapped across lines (as some subscriptions / editors wrap base64) and unpadded URL-safe both work.
        let wrapped = String(encoded.prefix(40)) + "\n" + String(encoded.dropFirst(40))
        let unpaddedURLSafe = encoded.replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        for blob in [encoded, wrapped, unpaddedURLSafe] {
            let draft = NodePasteDraft(blob)
            let rows = NodeList(text: "").previewAdding(draft.text)
            XCTAssertEqual(rows.map(\.status), [.new, .new, .new])
            XCTAssertEqual(rows.map(\.name), ["香港 Reality", "Trojan 示例", "美国 SS"])
        }

        // Plain base64 that does not contain links is not mangled.
        let nonLinks = Data("hello world".utf8).base64EncodedString()
        XCTAssertEqual(NodePasteDraft(nonLinks).text, nonLinks)
    }

    func testShadowrocketSubLinkIsRecognisedAsSubscriptionWithoutLeakingSecret() {
        let rawURL = "https://sub.example.com/api/v1/client/subscribe?token=SUPERSECRET"
        let b64 = Data(rawURL.utf8).base64EncodedString()
        let subFrag = "sub://\(b64)#%E6%9C%BA%E5%9C%BA%20A"
        let subRemarks = "sub://\(b64)?remarks=%E6%9C%BA%E5%9C%BA%20B"

        let draft = NodePasteDraft(subFrag + "\n" + subRemarks)
        XCTAssertEqual(draft.subscriptionAddress(at: 0), rawURL)
        XCTAssertEqual(draft.subscriptionName(at: 0), "机场 A")
        XCTAssertEqual(draft.subscriptionAddress(at: 1), rawURL)
        XCTAssertEqual(draft.subscriptionName(at: 1), "机场 B")
        XCTAssertEqual(draft.excerpt(at: 0), "sub://")
        XCTAssertFalse(draft.description.contains("SUPERSECRET"))
        XCTAssertFalse(draft.debugDescription.contains("SUPERSECRET"))
    }

    func testShadowrocketVMessPreviewsDeduplicatesRenamesAndHidesSecrets() throws {
        let payload = Data("auto:\(NodeFixtures.uuid)@sr-vm.example.com:443".utf8).base64EncodedString()
        let link = "vmess://\(payload)?remarks=%E5%B0%8F%E7%81%AB%E7%AE%AD%20VMess&obfs=websocket&path=%2Fws&obfsParam=ws.example.com&tls=1&peer=sni.example.com&alterId=0"

        let rows = NodeList(text: "").previewAdding(link)
        XCTAssertEqual(rows.map(\.status), [.new])
        XCTAssertEqual(rows[0].name, "小火箭 VMess")
        XCTAssertEqual(rows[0].protocolLabel, "VMess")
        XCTAssertEqual(rows[0].hostPort, "sr-vm.example.com:443")

        let entry = try XCTUnwrap(NodeList(text: link).nodes.first)
        XCTAssertEqual(entry.transport, "WebSocket")
        XCTAssertEqual(entry.security, "TLS")
        XCTAssertEqual(entry.sni, "sni.example.com")

        // Same link with different remarks is detected as duplicate.
        let otherRemarks = "vmess://\(payload)?remarks=Other&obfs=websocket&path=%2Fws&obfsParam=ws.example.com&tls=1&peer=sni.example.com&alterId=0"
        XCTAssertEqual(NodeList(text: link).previewAdding(otherRemarks).map(\.status), [.duplicate])

        // Rename appends fragment and preserves link.
        guard case let .success(renamed) = NodeList(text: link).rename("小火箭 VMess", to: "日本 VMess") else {
            return XCTFail("rename failed")
        }
        XCTAssertEqual(NodeList(text: renamed).nodes.first?.name, "日本 VMess")

        // Never leaks UUID or base64 payload.
        for text in [rows[0].description, rows[0].debugDescription, entry.description] {
            XCTAssertFalse(text.contains(NodeFixtures.uuid))
            XCTAssertFalse(text.contains(payload))
        }

        // Conflicting params and unbracketed IPv6 are refused as unparsable (matching Go's net.SplitHostPort).
        let bad = "vmess://\(payload)?tls=1&security=none"
        let unbracketedV6 = Data("auto:\(NodeFixtures.uuid)@2001:db8::2:8443".utf8).base64EncodedString()
        XCTAssertEqual(NodeList(text: "").previewAdding(bad + "\nvmess://" + unbracketedV6).map(\.status), [.unparsable, .unparsable])
    }

    func testShadowrocketRemarksAndFullBase64SocksPreview() {
        let fullSocks = Data("alice:sample-password@socks.example.com:1080".utf8).base64EncodedString()
        let noAuthSocks = Data("[2001:db8::5]:1080".utf8).base64EncodedString()
        let lines = [
            "ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388?remarks=SR%20SS",
            "trojan://sample-password@tj.example.com:443?peer=tj.example.com&remarks=SR%20Trojan",
            "hysteria2://sample-password@jp.example.com:443?peer=jp.example.com&remarks=SR%20Hy2",
            "tuic://\(NodeFixtures.uuid):sample-password@tu.example.com:443?remarks=SR%20TUIC",
            "anytls://sample-password@an.example.com:8443?remarks=SR%20AnyTLS",
            "socks://\(fullSocks)?remarks=SR%20Socks&tls=1",
            "socks://\(noAuthSocks)#NoAuth%20Socks",
        ]
        let rows = NodeList(text: "").previewAdding(lines.joined(separator: "\n"))
        XCTAssertEqual(rows.map(\.status), Array(repeating: .new, count: lines.count))
        XCTAssertEqual(rows.map(\.name), ["SR SS", "SR Trojan", "SR Hy2", "SR TUIC", "SR AnyTLS", "SR Socks", "NoAuth Socks"])
        XCTAssertEqual(rows[5].protocolLabel, "SOCKS5")
        XCTAssertEqual(rows[5].hostPort, "socks.example.com:1080")
        XCTAssertEqual(rows[6].hostPort, "[2001:db8::5]:1080")

        let socksEntry = NodeList(text: lines[5]).nodes[0]
        XCTAssertEqual(socksEntry.security, "TLS")
        XCTAssertFalse(socksEntry.description.contains("sample-password"))
        XCTAssertFalse(socksEntry.description.contains("alice"))
    }
}

final class SOCKSBase64PathTests: XCTestCase {
    func testSlashInPayloadIsNotAPath() throws {
        let encoded = Data("usr:a?@example.org:1080".utf8).base64EncodedString()
        XCTAssertTrue(encoded.contains("/"))
        for address in [encoded, encoded.replacingOccurrences(of: "/", with: "_"), "usr:a%3F@example.org:1080/path"] {
            let link = "socks://\(address)?remarks=demo&tls=1"
            let row = try XCTUnwrap(NodeList(text: "").previewAdding(link).first)
            XCTAssertEqual(row.hostPort, "example.org:1080")
            XCTAssertEqual(row.name, "demo")
            XCTAssertEqual(NodeList(text: link).nodes.first?.security, "TLS")
        }
    }
}
