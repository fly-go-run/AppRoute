import XCTest

/// AN2: the node form's link model. Fake links only: zero UUID, `sample-password`, example.com. The expected strings of the
/// "as the form writes it" test are copied into `V2/node/form_links_test.go`, which parses them with the core's `ParseLink`.
final class NodeLinkFormTests: XCTestCase {
    private let uuid = "00000000-0000-0000-0000-000000000000"
    private let key = "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM"
    private let pin = "b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff"

    func testQueryPlusAndTransportSpecificParameters() throws {
        let old = "hy2://pw@a.example:443?obfs=salamander&obfs-password=ab+cd&mport=443-445#s"
        var hy = try XCTUnwrap(NodeLinkForm.parse(old))
        XCTAssertEqual(hy.obfsPassword, "ab+cd")
        hy.obfsPassword += "x"
        hy.port = "555"
        let edited = NodeLinkForm.link(from: hy, keeping: old)
        XCTAssertFalse(edited.contains("mport="))
        XCTAssertEqual(NodeLinkForm.parse(edited)?.obfsPassword, "ab+cdx")
        let ws = "vless://\(uuid)@a.example:443?security=tls&type=ws&ed=256&eh=header#s"
        var v = try XCTUnwrap(NodeLinkForm.parse(ws))
        v.transport = .tcp
        XCTAssertFalse(NodeLinkForm.link(from: v, keeping: ws).contains("ed="))
        XCTAssertFalse(NodeLinkForm.link(from: v, keeping: ws).contains("eh="))
    }

    /// Pairs of a link's query, order-insensitive.
    private func query(_ link: String) -> [String] {
        guard let mark = link.firstIndex(of: "?") else { return [] }
        let text = link[link.index(after: mark)...].prefix { $0 != "#" }
        return text.split(separator: "&").map(String.init).sorted()
    }

    private func parsed(_ link: String, file: StaticString = #filePath, line: UInt = #line) throws -> NodeLinkForm.Draft {
        try XCTUnwrap(NodeLinkForm.parse(link), file: file, line: line)
    }

    // MARK: As the form writes it (the Go golden test reads the same strings)

    static let writtenVLESSReality = "vless://00000000-0000-0000-0000-000000000000@hk.example.com:443?encryption=none&type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM&sid=0a1b#%E9%A6%99%E6%B8%AF%20Reality"
    static let writtenVLESSWebSocket = "vless://00000000-0000-0000-0000-000000000000@ws.example.com:8443?encryption=none&type=ws&security=tls&sni=ws.example.com&fp=firefox&allowInsecure=1&path=%2Fray%3Fed%3D2048&host=cdn.example.com#WS%20TLS"
    static let writtenVLESSXHTTP = "vless://00000000-0000-0000-0000-000000000000@xh.example.com:443?encryption=none&type=xhttp&security=tls&sni=xh.example.com&fp=chrome&path=%2Fx&host=xh.example.com&mode=stream-one#XHTTP"
    static let writtenHysteria2 = "hysteria2://p%40ss%2Fw%3Ard%2B1@hy.example.com:443,20000-30000/?sni=hy.example.com&obfs=salamander&obfs-password=obfs%20pass&insecure=1&up=100&down=300#Hysteria%202"
    static let writtenTrojan = "trojan://p%40ss%20word@tj.example.com:443?type=ws&path=%2Ftrojan&host=cdn.example.com&sni=tj.example.com&fp=safari#Trojan"
    static let writtenVMessWebSocket = "vmess://00000000-0000-0000-0000-000000000000@vm.example.com:443?encryption=aes-128-gcm&type=ws&security=tls&sni=vm.example.com&fp=chrome&path=%2Fws%3Fed%3D2048&host=cdn.example.com#VMess%20WS"
    static let writtenVMessTLS = "vmess://00000000-0000-0000-0000-000000000000@vt.example.com:8443?encryption=chacha20-poly1305&type=tcp&security=tls&sni=vt.example.com&fp=firefox&allowInsecure=1#VMess%20TLS"
    static let writtenVMessPlain = "vmess://00000000-0000-0000-0000-000000000000@vp.example.com:10086?encryption=auto&type=tcp#VMess%20TCP"
    static let writtenTUIC = "tuic://00000000-0000-0000-0000-000000000000:p%40ss%2Fw%3Ard%2B1@tu.example.com:443?congestion_control=bbr&udp_relay_mode=quic&reduce_rtt=1&sni=tu.example.com&allow_insecure=1#TUIC%20Full"
    static let writtenTUICBBR = "tuic://00000000-0000-0000-0000-000000000000:sample-password@tb.example.com:443?congestion_control=bbr#TUIC%20BBR"
    static let writtenTUICCubic = "tuic://00000000-0000-0000-0000-000000000000:sample-password@tc.example.com:4443#TUIC%20CUBIC"
    static let writtenAnyTLS = "anytls://p%40ss%2Fw%3Ard%2B1@at.example.com:8443/?sni=at.example.com&insecure=1#AnyTLS"
    static let writtenAnyTLSPlain = "anytls://sample-password@ap.example.com:443/#AnyTLS%20Plain"
    static let writtenShadowsocks = "ss://aes-256-gcm:p%40ss%3Aw%2Bord%3D@ss.example.com:8388#SS"
    static let writtenShadowsocks2022 = "ss://2022-blake3-aes-128-gcm:XdA%2B1%2FYxcDRBjhsd0TQHmw%3D%3D@ss2.example.com:8388#SS%202022"

    private var drafts: [(NodeLinkForm.Draft, String)] {
        var reality = NodeLinkForm.Draft(kind: .vless, name: "香港 Reality", host: "hk.example.com")
        reality.secret = uuid
        reality.usesVision = true
        reality.sni = "www.example.com"
        reality.publicKey = key
        reality.shortID = "0a1b"
        var socket = NodeLinkForm.Draft(kind: .vless, name: "WS TLS", host: "ws.example.com")
        socket.port = "8443"
        socket.secret = uuid
        socket.transport = .ws
        socket.security = .tls
        socket.sni = "ws.example.com"
        socket.fingerprint = "firefox"
        socket.skipsCertificateCheck = true
        socket.path = "/ray?ed=2048"
        socket.hostHeader = "cdn.example.com"
        var xhttp = NodeLinkForm.Draft(kind: .vless, name: "XHTTP", host: "xh.example.com")
        xhttp.secret = uuid
        xhttp.transport = .xhttp
        xhttp.security = .tls
        xhttp.sni = "xh.example.com"
        xhttp.path = "/x"
        xhttp.hostHeader = "xh.example.com"
        xhttp.mode = .streamOne
        var hysteria = NodeLinkForm.Draft(kind: .hysteria2, name: "Hysteria 2", host: "hy.example.com")
        hysteria.port = "443,20000-30000"
        hysteria.secret = "p@ss/w:rd+1"
        hysteria.sni = "hy.example.com"
        hysteria.usesObfs = true
        hysteria.obfsPassword = "obfs pass"
        hysteria.skipsCertificateCheck = true
        hysteria.up = "100"
        hysteria.down = "300"
        var trojan = NodeLinkForm.Draft(kind: .trojan, name: "Trojan", host: "tj.example.com")
        trojan.secret = "p@ss word"
        trojan.transport = .ws
        trojan.path = "/trojan"
        trojan.hostHeader = "cdn.example.com"
        trojan.sni = "tj.example.com"
        trojan.fingerprint = "safari"
        var shadowsocks = NodeLinkForm.Draft(kind: .shadowsocks, name: "SS", host: "ss.example.com")
        shadowsocks.port = "8388"
        shadowsocks.secret = "p@ss:w+ord="
        var shadowsocks2022 = NodeLinkForm.Draft(kind: .shadowsocks, name: "SS 2022", host: "ss2.example.com")
        shadowsocks2022.port = "8388"
        shadowsocks2022.method = "2022-blake3-aes-128-gcm"
        shadowsocks2022.secret = "XdA+1/YxcDRBjhsd0TQHmw=="
        var vmessSocket = NodeLinkForm.Draft(kind: .vmess, name: "VMess WS", host: "vm.example.com")
        vmessSocket.secret = uuid
        vmessSocket.cipher = "aes-128-gcm"
        vmessSocket.transport = .ws
        vmessSocket.path = "/ws?ed=2048"
        vmessSocket.hostHeader = "cdn.example.com"
        vmessSocket.sni = "vm.example.com"
        var vmessTLS = NodeLinkForm.Draft(kind: .vmess, name: "VMess TLS", host: "vt.example.com")
        vmessTLS.port = "8443"
        vmessTLS.secret = uuid
        vmessTLS.cipher = "chacha20-poly1305"
        vmessTLS.sni = "vt.example.com"
        vmessTLS.fingerprint = "firefox"
        vmessTLS.skipsCertificateCheck = true
        var vmessPlain = NodeLinkForm.Draft(kind: .vmess, name: "VMess TCP", host: "vp.example.com")
        vmessPlain.port = "10086"
        vmessPlain.secret = uuid
        vmessPlain.security = .none
        var tuic = NodeLinkForm.Draft(kind: .tuic, name: "TUIC Full", host: "tu.example.com")
        tuic.secret = uuid
        tuic.password = "p@ss/w:rd+1"
        tuic.udpRelay = .quic
        tuic.reducesRTT = true
        tuic.sni = "tu.example.com"
        tuic.skipsCertificateCheck = true
        var tuicBBR = NodeLinkForm.Draft(kind: .tuic, name: "TUIC BBR", host: "tb.example.com")
        tuicBBR.secret = uuid
        tuicBBR.password = "sample-password"
        var tuicCubic = NodeLinkForm.Draft(kind: .tuic, name: "TUIC CUBIC", host: "tc.example.com")
        tuicCubic.port = "4443"
        tuicCubic.secret = uuid
        tuicCubic.password = "sample-password"
        tuicCubic.congestion = .cubic
        var anytls = NodeLinkForm.Draft(kind: .anytls, name: "AnyTLS", host: "at.example.com")
        anytls.port = "8443"
        anytls.secret = "p@ss/w:rd+1"
        anytls.sni = "at.example.com"
        anytls.skipsCertificateCheck = true
        var anytlsPlain = NodeLinkForm.Draft(kind: .anytls, name: "AnyTLS Plain", host: "ap.example.com")
        anytlsPlain.secret = "sample-password"
        return [(reality, Self.writtenVLESSReality), (socket, Self.writtenVLESSWebSocket), (xhttp, Self.writtenVLESSXHTTP),
                (vmessSocket, Self.writtenVMessWebSocket), (vmessTLS, Self.writtenVMessTLS), (vmessPlain, Self.writtenVMessPlain),
                (hysteria, Self.writtenHysteria2), (tuic, Self.writtenTUIC), (tuicBBR, Self.writtenTUICBBR), (tuicCubic, Self.writtenTUICCubic),
                (trojan, Self.writtenTrojan), (shadowsocks, Self.writtenShadowsocks), (shadowsocks2022, Self.writtenShadowsocks2022),
                (anytls, Self.writtenAnyTLS), (anytlsPlain, Self.writtenAnyTLSPlain)]
    }

    func testANewNodeIsWrittenAsTheDocumentedLink() {
        for (draft, expected) in drafts {
            XCTAssertEqual(NodeLinkForm.link(from: draft), expected, draft.name)
        }
    }

    func testDraftToLinkToDraftRoundTrips() throws {
        for (draft, _) in drafts {
            let link = NodeLinkForm.link(from: draft)
            XCTAssertEqual(try parsed(link), draft, draft.name)
            // The line is a node for the list, under the name the draft gave it.
            let nodes = NodeList(text: link).nodes
            XCTAssertEqual(nodes.map(\.name), [draft.name], draft.name)
        }
    }

    func testEveryWrittenLinkIsAddableAndNothingElseGoesInTheQuery() throws {
        for (draft, link) in drafts {
            let row = try XCTUnwrap(NodeList(text: "").previewAdding(link).first, draft.name)
            XCTAssertEqual(row.status, .new, draft.name)
            XCTAssertEqual(row.name, draft.name)
        }
    }

    // MARK: Editing

    private let stored = "vless://00000000-0000-0000-0000-000000000000@hk.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM&sid=0a1b&type=tcp&headerType=none&spx=%2F&pcs=abc%2Bdef&alpn=h2%2Chttp%2F1.1#hk-vless-reality"

    func testAnUntouchedDraftWritesTheOriginalByteForByte() throws {
        for original in [storedAnyTLS, Self.writtenAnyTLS, "anytls://pw@at.example.com#nameless", stored, NodeFixtures.vless, NodeFixtures.hysteria2, NodeFixtures.ssSIP002, NodeFixtures.trojan, NodeFixtures.tuic,
                         storedVMess, storedTUIC, Self.writtenVMessWebSocket, Self.writtenTUIC] {
            let draft = try parsed(original)
            XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: original), original)
        }
    }

    func testEditingOneFieldChangesOnlyThatField() throws {
        var draft = try parsed(stored)
        draft.port = "8443"
        var edited = NodeLinkForm.link(from: draft, keeping: stored)
        XCTAssertEqual(edited, stored.replacingOccurrences(of: "hk.example.com:443", with: "hk.example.com:8443"))

        draft = try parsed(stored)
        draft.sni = "www.apple.com"
        edited = NodeLinkForm.link(from: draft, keeping: stored)
        XCTAssertEqual(query(edited), query(stored).map { $0 == "sni=www.example.com" ? "sni=www.apple.com" : $0 }.sorted())
        XCTAssertTrue(edited.hasPrefix("vless://00000000-0000-0000-0000-000000000000@hk.example.com:443?"))
        XCTAssertTrue(edited.hasSuffix("#hk-vless-reality"))
        for kept in ["pcs=abc%2Bdef", "alpn=h2%2Chttp%2F1.1", "spx=%2F", "headerType=none"] {
            XCTAssertTrue(query(edited).contains(kept), "\(kept) is not shown by the form and survives")
        }

        draft = try parsed(stored)
        draft.name = "154 new"
        edited = NodeLinkForm.link(from: draft, keeping: stored)
        XCTAssertEqual(edited, stored.replacingOccurrences(of: "#hk-vless-reality", with: "#154%20new"))

        draft = try parsed(stored)
        draft.secret = "11111111-2222-3333-4444-555555555555"
        edited = NodeLinkForm.link(from: draft, keeping: stored)
        XCTAssertEqual(edited, stored.replacingOccurrences(of: uuid, with: "11111111-2222-3333-4444-555555555555"))
    }

    func testSwitchingTheSecurityDropsWhatNoLongerApplies() throws {
        var draft = try parsed(stored)
        draft.security = .tls
        let edited = NodeLinkForm.link(from: draft, keeping: stored)
        let pairs = query(edited)
        XCTAssertTrue(pairs.contains("security=tls"))
        XCTAssertFalse(pairs.contains { $0.hasPrefix("pbk=") || $0.hasPrefix("sid=") })
        XCTAssertTrue(pairs.contains("pcs=abc%2Bdef"), "an unknown parameter outlives the switch")
        XCTAssertEqual(try parsed(edited).security, .tls)
    }

    func testHysteria2PinEditing() throws {
        let old = "hy2://fixture@proxy.test:443?insecure=1&hpkp=AA#test"
        var draft = try parsed(old)
        XCTAssertNotNil(NodeLinkForm.problems(in: draft)[.certificatePin])
        draft.certificatePin = String(repeating: "ab", count: 32)
        draft.skipsCertificateCheck = false
        let updated = NodeLinkForm.link(from: draft, keeping: old)
        XCTAssertEqual(query(updated), ["pinSHA256=" + draft.certificatePin])
        XCTAssertEqual(try parsed(updated).certificatePin, draft.certificatePin)
    }

    func testHysteria2KeepsItsPortSpecAndUnknownParameters() throws {
        let link = "hysteria2://sample-password@hy.example.com:443,20000-30000?sni=hy.example.com&pinSHA256=AA%3ABB&alpn=h3#HY"
        var draft = try parsed(link)
        XCTAssertEqual(draft.port, "443,20000-30000")
        draft.up = "50"
        let edited = NodeLinkForm.link(from: draft, keeping: link)
        XCTAssertEqual(edited, link.replacingOccurrences(of: "alpn=h3", with: "alpn=h3&up=50"))
        XCTAssertEqual(query(edited), ["alpn=h3", "pinSHA256=AA%3ABB", "sni=hy.example.com", "up=50"])
    }

    func testHysteria2ReadsShadowrocketPeerAsSNI() throws {
        let link = "hysteria2://sample-password@hy.example.com:443?peer=s.example.com&hpkp=AA%3ABB#HY"
        var draft = try parsed(link)
        XCTAssertEqual(draft.sni, "s.example.com")
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link, "an untouched form keeps peer and the pin")
        draft.sni = "t.example.com"
        XCTAssertEqual(query(NodeLinkForm.link(from: draft, keeping: link)), ["hpkp=AA%3ABB", "sni=t.example.com"])
    }

    func testHysteria2ReadsShadowrocketBandwidthSpellingsAndWritesEachOnce() throws {
        let link = "hysteria2://sample-password@hy.example.com:443?peer=s.example.com&hpkp=AA%3ABB&upmbps=50&downmbps=100#HY"
        var draft = try parsed(link)
        XCTAssertEqual(draft.up, "50")
        XCTAssertEqual(draft.down, "100")
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link, "an untouched form keeps the spellings as written")
        draft.up = "80"
        draft.down = "200"
        let edited = NodeLinkForm.link(from: draft, keeping: link)
        XCTAssertEqual(query(edited), ["down=200", "hpkp=AA%3ABB", "peer=s.example.com", "up=80"], "one spelling per value, the rest as written")
        let reread = try parsed(edited)
        XCTAssertEqual(reread.up, "80")
        XCTAssertEqual(reread.down, "200")
        draft.up = ""
        XCTAssertEqual(query(NodeLinkForm.link(from: draft, keeping: link)), ["down=200", "hpkp=AA%3ABB", "peer=s.example.com"], "clearing leaves no old spelling")
    }

    func testHysteria2BandwidthSpellingsThatDisagreeAreNotShown() {
        XCTAssertNil(NodeLinkForm.parse("hysteria2://pw@hy.example.com:443?up=10&upmbps=20#HY"))
        XCTAssertNotNil(NodeLinkForm.parse("hysteria2://pw@hy.example.com:443?up=10&upmbps=10#HY"))
    }

    func testAnEmptyHysteria2AuthStaysEmpty() throws {
        let link = "hysteria2://hy.example.com:443?sni=hy.example.com#HY"
        var draft = try parsed(link)
        XCTAssertTrue(draft.secretIsOptional)
        XCTAssertEqual(draft.secret, "")
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.secret])
        draft.name = "HY 2"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link.replacingOccurrences(of: "#HY", with: "#HY%202"))
    }

    func testShadowsocksCredentialsStayInTheFormTheCoreReads() throws {
        // A base64 userinfo is kept while the credentials are not touched, and a new password is written in the plain SIP002 form.
        var draft = try parsed(NodeFixtures.ssSIP002)
        XCTAssertEqual(draft.method, "aes-256-gcm")
        XCTAssertEqual(draft.secret, "sample")
        draft.port = "8389"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: NodeFixtures.ssSIP002),
                       NodeFixtures.ssSIP002.replacingOccurrences(of: ":8388", with: ":8389"))
        draft.secret = "other"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: NodeFixtures.ssSIP002),
                       "ss://aes-256-gcm:other@us.example.com:8389#美国 SS")
    }

    func testTheLegacyShadowsocksFormIsReadAndWrittenAsSIP002() throws {
        var draft = try parsed(NodeFixtures.ssLegacy)
        XCTAssertEqual(draft.host, "legacy.example.com")
        XCTAssertEqual(draft.secret, "sample")
        draft.name = "新名"
        let link = NodeLinkForm.link(from: draft, keeping: NodeFixtures.ssLegacy)
        XCTAssertEqual(link, "ss://aes-256-gcm:sample@legacy.example.com:8388#%E6%96%B0%E5%90%8D")
        XCTAssertEqual(try parsed(link).secret, "sample")
    }

    func testAnIPv6HostIsBracketedAndRead() throws {
        var draft = NodeLinkForm.Draft(kind: .trojan, name: "v6", host: " [2001:db8::1] ")
        draft.secret = "sample-password"
        let link = NodeLinkForm.link(from: draft)
        XCTAssertEqual(link, "trojan://sample-password@[2001:db8::1]:443?type=tcp&fp=chrome#v6")
        XCTAssertEqual(try parsed(link).host, "2001:db8::1")
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.host])
    }

    func testAShadowrocketVLESSIsReadAndWrittenInTheStandardForm() throws {
        let draft = try parsed(NodeFixtures.shadowrocket)
        XCTAssertEqual(draft.host, "sr.example.com")
        XCTAssertEqual(draft.secret, uuid)
        XCTAssertEqual(draft.security, .reality)
        XCTAssertEqual(draft.sni, "www.example.com")
        XCTAssertEqual(draft.publicKey, "SAMPLEKEY")
        XCTAssertEqual(draft.shortID, "00")
        XCTAssertTrue(draft.usesVision)
        XCTAssertEqual(draft.name, "香港 SR")
        let link = NodeLinkForm.link(from: draft, keeping: NodeFixtures.shadowrocket)
        XCTAssertTrue(link.hasPrefix("vless://\(uuid)@sr.example.com:443?"), "the standard form, not base64 in the host position")
        XCTAssertFalse(link.contains("remarks=") || link.contains("tls=1") || link.contains("peer="))
        XCTAssertTrue(query(link).contains("security=reality"))
        XCTAssertTrue(query(link).contains("flow=xtls-rprx-vision"))
        XCTAssertTrue(query(link).contains("udp=1"), "a parameter the form does not show is kept")
        XCTAssertEqual(try parsed(link), draft)
        XCTAssertEqual(NodeList(text: link).nodes.first?.protocolLabel, "VLESS Reality")
    }

    // MARK: What the form does not offer

    func testLinksTheFormCannotShowAreNotEditable() {
        let notEditable = [
            "hysteria2+realm://token@rv.example.com/room?auth=pw",
            "ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#SS",
            "ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388?uot=1#SS",
            "ss://bm9uZTpzYW1wbGU@us.example.com:8388#unknown-cipher",
            "vless://\(uuid)@h.example.com:443?type=grpc&security=tls#grpc",
            "vless://\(uuid)@h.example.com:443?type=tcp&headerType=http#camouflage",
            "vless://\(uuid)@h.example.com:443?security=tls&type=tcp&ech=AAAA#ech",
            "vless://\(uuid)@h.example.com:443?security=tls&type=ws&flow=xtls-rprx-vision#ws-vision",
            "vless://\(uuid)@h.example.com:443?security=reality&type=ws&pbk=\(key)#ws-reality",
            "vless://\(uuid)@h.example.com:443?security=tls&fp=none#no-fingerprint",
            "vless://\(uuid)@h.example.com:443?security=tls&type=xhttp&mode=weird#mode",
            "vless://\(uuid)@h.example.com:443?encryption=mlkem#encryption",
            "trojan://sample-password@tj.example.com:443?security=reality&pbk=\(key)#reality",
            "trojan://sample-password@tj.example.com:443?plugin=x#plugin",
            "hysteria2://sample-password@hy.example.com:443?obfs=gecko#gecko",
            "hysteria2://sample-password@hy.example.com:443?up=1%20gbps#rate",
            "socks5://user:pw@s.example.com:1080#socks", "not a link",
        ] + notEditableVMess + notEditableTUIC + notEditableAnyTLS
        for link in notEditable {
            XCTAssertNil(NodeLinkForm.parse(link), link)
        }
        // The page offers 编辑… only for what the form shows; 替换链接… stays for the rest.
        let list = NodeList(text: ([NodeFixtures.vless, NodeFixtures.vmess, NodeFixtures.tuic, "vmess://\(uuid)@vm.example.com:443?type=grpc#gRPC"]).joined(separator: "\n"))
        XCTAssertTrue(list.canEdit("香港 Reality"))
        XCTAssertTrue(list.canEdit("VMess 示例"), "a v2rayN link is read, and saved in the URL form")
        XCTAssertTrue(list.canEdit("TUIC 示例"))
        XCTAssertFalse(list.canEdit("gRPC"))
    }

    private var notEditableVMess: [String] {
        let head = "vmess://\(uuid)@vm.example.com:443"
        return [
            head + "?aid=4#alterId", head + "?encryption=none#cipher-none", head + "?encryption=zero#cipher-zero",
            head + "?security=reality&pbk=\(key)#reality", head + "?security=xtls#security",
            head + "?type=grpc#grpc", head + "?type=xhttp&security=tls#xhttp", head + "?type=http#h2", head + "?headerType=http#camouflage",
            head + "?security=tls&ech=AAAA#ech", head + "?security=tls&vcn=name.example.com#vcn", head + "?pbk=\(key)#pbk",
            head + "?packetEncoding=packet#packet", head + "?packetEncoding=packetaddr#packetaddr", head + "?packetEncoding=other#other",
            head + "?type=ws&ed=lots#ed", head + "?security=tls&fp=none#fp",
            "vmess://\(uuid):secret@vm.example.com:443#password", "vmess://\(uuid)@vm.example.com#no-port",
            // The v2rayN form with a member the core refuses.
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "aid": "2"]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "net": "grpc"]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "tls": "reality"]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "type": "http"]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "scy": "none"]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "443", "id": uuid, "alpn": ["h2"]]),
            Self.vmessJSONLink(["add": "vm.example.com", "port": "x", "id": uuid]),
        ]
    }

    private var notEditableAnyTLS: [String] {
        [
            "anytls://at.example.com:443#no-auth", "anytls://@at.example.com:443#empty-auth", "anytls://pw@at.example.com:0#port",
            "anytls://pw@at.example.com:x#port", "anytls://pw@at.example.com:443?hpkp=chrome#pin", "anytls://pw@at.example.com:443?hpkp=ABCD#pin",
            "anytls://pw@at.example.com:443?a=%zz#query", "anytls://pw@#no-host",
        ]
    }

    private var notEditableTUIC: [String] {
        let head = "tuic://\(uuid):sample-password@tu.example.com:443"
        return [
            "tuic://\(uuid)@tu.example.com:443#v4-token", head + "?congestion_control=new_reno#cc", head + "?congestion-controller=cubic_x#cc2",
            head + "?udp-over-stream=1#uos", head + "?ech=AAAA#ech", head + "?udp_relay_mode=weird#mode",
            "tuic://\(uuid):sample-password@tu.example.com#no-port",
            "tuic://not-a-uuid:sample-password@tu.example.com:443#uuid",
            "tuic://00000000000000000000000000000000:sample-password@tu.example.com:443#uuid-no-dashes",
            // Two spellings of one name that disagree: the core's pick is by chance.
            head + "?congestion_control=bbr&Congestion-Control=cubic#clash",
        ]
    }

    // MARK: VMess and TUIC (AN3)

    private let storedVMess = "vmess://00000000-0000-0000-0000-000000000000@vm.example.com:443?encryption=auto&type=ws&security=tls&sni=vm.example.com&path=%2Fws&host=cdn.example.com&alpn=h2%2Chttp%2F1.1&packetEncoding=none&aid=0&pcs=abc%2Bdef&ed=2048#VMess%20Stored"
    private let storedTUIC = "tuic://00000000-0000-0000-0000-000000000000:sample-password@tu.example.com:443?Congestion-Control=BBR&udp_relay_mode=native&alpn=h3&disable_sni=0&sni=tu.example.com&zero-rtt-handshake=1&fast-open=1#TUIC%20Stored"

    static func vmessJSONLink(_ members: [String: Any]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: members, options: [.sortedKeys, .withoutEscapingSlashes])
        return "vmess://" + data.base64EncodedString()
    }

    func testEditingAVMessLinkChangesOnlyTheEditedFieldAndKeepsTheRest() throws {
        var draft = try parsed(storedVMess)
        XCTAssertEqual(draft.cipher, "auto")
        XCTAssertEqual(draft.transport, .ws)
        XCTAssertEqual(draft.security, .tls)
        XCTAssertEqual(draft.path, "/ws")
        XCTAssertEqual(draft.fingerprint, "chrome", "no fp reads as the chrome the core uses")
        draft.sni = "www.apple.com"
        var edited = NodeLinkForm.link(from: draft, keeping: storedVMess)
        XCTAssertEqual(edited, storedVMess.replacingOccurrences(of: "sni=vm.example.com", with: "sni=www.apple.com"))

        draft = try parsed(storedVMess)
        draft.cipher = "chacha20-poly1305"
        edited = NodeLinkForm.link(from: draft, keeping: storedVMess)
        XCTAssertEqual(edited, storedVMess.replacingOccurrences(of: "encryption=auto", with: "encryption=chacha20-poly1305"))

        draft = try parsed(storedVMess)
        draft.transport = .tcp
        edited = NodeLinkForm.link(from: draft, keeping: storedVMess)
        XCTAssertEqual(edited, storedVMess.replacingOccurrences(of: "type=ws", with: "type=tcp")
            .replacingOccurrences(of: "&path=%2Fws&host=cdn.example.com", with: "")
            .replacingOccurrences(of: "&ed=2048", with: ""), "remove WebSocket path, host and early data together")
        for kept in ["alpn=h2%2Chttp%2F1.1", "packetEncoding=none", "aid=0", "pcs=abc%2Bdef"] {
            XCTAssertTrue(query(edited).contains(kept), kept)
        }

        draft = try parsed(storedVMess)
        draft.security = .none
        edited = NodeLinkForm.link(from: draft, keeping: storedVMess)
        XCTAssertFalse(query(edited).contains { $0.hasPrefix("security=") || $0.hasPrefix("sni=") || $0.hasPrefix("fp=") })
        XCTAssertEqual(try parsed(edited).security, NodeLinkForm.Security.none)

        draft = try parsed(storedVMess)
        draft.fingerprint = "safari"
        draft.skipsCertificateCheck = true
        edited = NodeLinkForm.link(from: draft, keeping: storedVMess)
        XCTAssertEqual(edited, storedVMess.replacingOccurrences(of: "#VMess", with: "&fp=safari&allowInsecure=1#VMess"))
    }

    func testAMissingEncryptionReadsAsAutoAndIsWrittenOnlyWhenChanged() throws {
        let link = "vmess://\(uuid)@vm.example.com:443?type=tcp&security=tls&unknown=1#VM"
        var draft = try parsed(link)
        XCTAssertEqual(draft.cipher, "auto")
        draft.name = "VM 2"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link.replacingOccurrences(of: "#VM", with: "#VM%202"))
        draft.cipher = "aes-128-gcm"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link),
                       "vmess://\(uuid)@vm.example.com:443?type=tcp&security=tls&unknown=1&encryption=aes-128-gcm#VM%202")
    }

    func testAV2rayNLinkIsCutIntoTheURLFormAndSavedInIt() throws {
        let json = Self.vmessJSONLink(["v": "2", "ps": " VMess 示例 ", "add": "vm.example.com", "port": 443, "id": uuid, "aid": 0, "net": "ws",
                                       "type": "none", "host": "cdn.example.com", "path": "/ws", "tls": "tls", "sni": "vm.example.com",
                                       "fp": "firefox", "test_name": "dropped"])
        var draft = try parsed(json)
        XCTAssertEqual(draft.name, "VMess 示例")
        XCTAssertEqual(draft.host, "vm.example.com")
        XCTAssertEqual(draft.port, "443")
        XCTAssertEqual(draft.secret, uuid)
        XCTAssertEqual(draft.transport, .ws)
        XCTAssertEqual(draft.security, .tls)
        XCTAssertEqual(draft.hostHeader, "cdn.example.com")
        XCTAssertEqual(draft.fingerprint, "firefox")
        // Nothing changed: the line is the equivalent URL form already.
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: json),
                       "vmess://\(uuid)@vm.example.com:443?type=ws&host=cdn.example.com&path=%2Fws&security=tls&sni=vm.example.com&fp=firefox#VMess%20%E7%A4%BA%E4%BE%8B")
        draft.port = "8443"
        draft.cipher = "aes-128-gcm"
        let edited = NodeLinkForm.link(from: draft, keeping: json)
        XCTAssertEqual(edited,
                       "vmess://\(uuid)@vm.example.com:8443?type=ws&host=cdn.example.com&path=%2Fws&security=tls&sni=vm.example.com&fp=firefox&encryption=aes-128-gcm#VMess%20%E7%A4%BA%E4%BE%8B")
        XCTAssertEqual(try parsed(edited), draft)
    }

    func testEveryMemberTheCoreReadsFromAV2rayNLinkIsMapped() throws {
        let json = Self.vmessJSONLink(["ps": "Full", "add": "2001:db8::1", "port": "8443", "id": uuid, "aid": "0", "scy": "chacha20-poly1305", "net": "ws",
                                       "type": "none", "host": "h.example.com", "path": "/p?ed=1", "tls": "tls", "sni": "s.example.com",
                                       "alpn": "h2,http/1.1", "fp": "safari", "pcs": "b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff", "vcn": "", "ed": 2048, "eh": "X-Early",
                                       "allowInsecure": true, "insecure": "0", "v": "2", "unknown": "x"])
        let raw = try parsed(json)
        XCTAssertEqual(raw.host, "2001:db8::1")
        XCTAssertEqual(raw.cipher, "chacha20-poly1305")
        XCTAssertTrue(raw.skipsCertificateCheck)
        let link = NodeLinkForm.link(from: raw, keeping: json)
        XCTAssertEqual(link, "vmess://\(uuid)@[2001:db8::1]:8443?encryption=chacha20-poly1305&type=ws&host=h.example.com&path=%2Fp%3Fed%3D1&security=tls&sni=s.example.com&alpn=h2%2Chttp%2F1.1&fp=safari&pcs=b0c1d2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff&ed=2048&eh=X-Early&insecure=0&allowInsecure=true#Full")
        XCTAssertFalse(link.contains("unknown") || link.contains("v=2") || link.contains("aid="))
        // A nonzero alterId is the core's refusal, not something to drop.
        XCTAssertNil(NodeLinkForm.parse(Self.vmessJSONLink(["add": "a.example.com", "port": "1", "id": uuid, "aid": "2"])))
    }

    func testEditingAV2rayNNodeReplacesItsLineInPlaceUnderTheSameName() throws {
        let json = Self.vmessJSONLink(["ps": "VMess 示例", "add": "vm.example.com", "port": "443", "id": uuid, "aid": "0", "net": "ws", "tls": "tls", "path": "/ws"])
        let config = configuration(links: [NodeFixtures.trojan, json, NodeFixtures.hysteria2])
        var draft = try parsed(json)
        draft.sni = "www.apple.com"
        let link = NodeLinkForm.link(from: draft, keeping: json)
        let updated = try NodeEdit.editing("VMess 示例", link: link, name: "VMess 示例", in: config).get()
        let lines = updated.shareLinks.components(separatedBy: "\n")
        XCTAssertEqual(lines.count, 3)
        XCTAssertEqual(lines[0], NodeFixtures.trojan)
        XCTAssertTrue(lines[1].hasPrefix("vmess://\(uuid)@vm.example.com:443?"))
        XCTAssertEqual(lines[2], NodeFixtures.hysteria2)
        XCTAssertEqual(NodeList(text: updated.shareLinks).nodes.map(\.name), ["Trojan 示例", "VMess 示例", "日本 Hysteria2"])
        XCTAssertEqual(NodeList(text: updated.shareLinks).nodes[1].protocolLabel, "VMess")
    }

    func testEditingATUICLinkKeepsSpellingPositionAndWhatTheFormDoesNotShow() throws {
        var draft = try parsed(storedTUIC)
        XCTAssertEqual(draft.congestion, .bbr, "case-insensitive name and value")
        XCTAssertEqual(draft.udpRelay, .native)
        XCTAssertTrue(draft.reducesRTT, "zero-rtt-handshake is the same switch as reduce_rtt")
        XCTAssertEqual(draft.password, "sample-password")
        XCTAssertFalse(draft.passwordIsOptional)
        draft.sni = "www.apple.com"
        var edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: "sni=tu.example.com", with: "sni=www.apple.com"))

        draft = try parsed(storedTUIC)
        draft.udpRelay = .quic
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: "udp_relay_mode=native", with: "udp_relay_mode=quic"))

        draft = try parsed(storedTUIC)
        draft.congestion = .cubic
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: "Congestion-Control=BBR&", with: ""), "CUBIC is no parameter")
        XCTAssertEqual(try parsed(edited).congestion, .cubic)

        draft = try parsed(storedTUIC)
        draft.reducesRTT = false
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: "zero-rtt-handshake=1&", with: ""))

        draft = try parsed(storedTUIC)
        draft.skipsCertificateCheck = true
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: "&fast-open=1", with: "&fast-open=1&allow_insecure=1"))
        for kept in ["alpn=h3", "disable_sni=0", "fast-open=1"] { XCTAssertTrue(query(edited).contains(kept), kept) }

        draft = try parsed(storedTUIC)
        draft.password = "new:pass"
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: ":sample-password@", with: ":new%3Apass@"))
        draft.password = "sample-password"
        draft.secret = "11111111-2222-3333-4444-555555555555"
        edited = NodeLinkForm.link(from: draft, keeping: storedTUIC)
        XCTAssertEqual(edited, storedTUIC.replacingOccurrences(of: uuid, with: "11111111-2222-3333-4444-555555555555"))
    }

    func testTUICReadsTheFirstValueOfAnUnderscoreOrDashName() throws {
        let link = "tuic://\(uuid):pw@tu.example.com:443?congestion_controller=BBR&reduce-rtt=0&reduce-rtt=1&udp-relay-mode=QUIC&allowInsecure=true#T"
        let draft = try parsed(link)
        XCTAssertEqual(draft.congestion, .bbr)
        XCTAssertFalse(draft.reducesRTT, "the first value counts")
        XCTAssertEqual(draft.udpRelay, .quic)
        XCTAssertTrue(draft.skipsCertificateCheck)
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link)
        // An empty password in the link stays empty and stays allowed.
        let empty = "tuic://\(uuid):@tu.example.com:443#T"
        var emptyDraft = try parsed(empty)
        XCTAssertTrue(emptyDraft.passwordIsOptional)
        XCTAssertEqual(NodeLinkForm.problems(in: emptyDraft), [:])
        emptyDraft.name = "T2"
        XCTAssertEqual(NodeLinkForm.link(from: emptyDraft, keeping: empty), empty.replacingOccurrences(of: "#T", with: "#T2"))
    }

    func testEditingOnlyTheTUICUUIDOrPasswordKeepsTheOtherEscapedAsWritten() throws {
        let link = "tuic://\(uuid):p%2fass@tu.example.com:443?sni=tu.example.com#T"
        var draft = try parsed(link)
        XCTAssertEqual(draft.password, "p/ass")
        draft.secret = "11111111-2222-3333-4444-555555555555"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link.replacingOccurrences(of: uuid, with: "11111111-2222-3333-4444-555555555555"))
        draft = try parsed(link)
        draft.password = "new/pass"
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), link.replacingOccurrences(of: "p%2fass", with: "new%2Fpass"))
    }

    private var storedAnyTLS: String { "anytls://p%40ss@at.example.com?sni=at.example.com&hpkp=\(pin)&idle=30#AnyTLS%20Stored" }

    func testEditingAnAnyTLSLinkKeepsThePinAndUnknownParameters() throws {
        var draft = try parsed(storedAnyTLS)
        XCTAssertEqual(draft.port, "443", "a link without a port is 443")
        XCTAssertEqual(draft.secret, "p@ss")
        draft.sni = "www.apple.com"
        var edited = NodeLinkForm.link(from: draft, keeping: storedAnyTLS)
        XCTAssertEqual(edited, storedAnyTLS.replacingOccurrences(of: "sni=at.example.com", with: "sni=www.apple.com"))

        draft = try parsed(storedAnyTLS)
        draft.port = "8443"
        edited = NodeLinkForm.link(from: draft, keeping: storedAnyTLS)
        XCTAssertEqual(edited, storedAnyTLS.replacingOccurrences(of: "at.example.com?", with: "at.example.com:8443?"))

        draft = try parsed(storedAnyTLS)
        draft.skipsCertificateCheck = true
        edited = NodeLinkForm.link(from: draft, keeping: storedAnyTLS)
        XCTAssertEqual(edited, storedAnyTLS.replacingOccurrences(of: "&idle=30", with: "&idle=30&insecure=1"))
        XCTAssertTrue(query(edited).contains("hpkp=\(pin)"))

        draft = try parsed(storedAnyTLS)
        draft.secret = "other"
        edited = NodeLinkForm.link(from: draft, keeping: storedAnyTLS)
        XCTAssertEqual(edited, storedAnyTLS.replacingOccurrences(of: "p%40ss@", with: "other@"))

        draft = try parsed(storedAnyTLS)
        draft.sni = ""
        edited = NodeLinkForm.link(from: draft, keeping: storedAnyTLS)
        XCTAssertEqual(edited, storedAnyTLS.replacingOccurrences(of: "sni=at.example.com&", with: ""))
        // A pin with colons is the core's too.
        let colons = pin.enumerated().map { $0.offset > 0 && $0.offset % 2 == 0 ? ":\($0.element)" : "\($0.element)" }.joined()
        XCTAssertNotNil(NodeLinkForm.parse("anytls://pw@at.example.com:443?hpkp=\(colons)#c"))
    }

    func testSwitchingTUICBBRBackAndForthIsAWrittenParameter() throws {
        let link = "tuic://\(uuid):pw@tu.example.com:443?congestion-control=cubic&sni=tu.example.com#T"
        var draft = try parsed(link)
        XCTAssertEqual(draft.congestion, .cubic)
        draft.congestion = .bbr
        XCTAssertEqual(NodeLinkForm.link(from: draft, keeping: link), "tuic://\(uuid):pw@tu.example.com:443?congestion_control=bbr&sni=tu.example.com#T")
    }

    // MARK: Validation

    private func vlessDraft() -> NodeLinkForm.Draft {
        var draft = NodeLinkForm.Draft(kind: .vless, name: "n", host: "hk.example.com")
        draft.secret = uuid
        draft.publicKey = key
        return draft
    }

    func testAValidDraftHasNoProblems() {
        for (draft, _) in drafts { XCTAssertEqual(NodeLinkForm.problems(in: draft), [:], draft.name) }
    }

    func testRequiredFieldsAndPorts() {
        var draft = NodeLinkForm.Draft(kind: .vless)
        XCTAssertEqual(NodeLinkForm.problems(in: draft).keys.sorted { "\($0)" < "\($1)" }, [.host, .publicKey, .secret])
        draft.host = "a b"
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.host], "格式无效")
        draft.host = "a.example.com:443"
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.host], "格式无效", "a port in the address is not an address")
        draft.host = "a.example.com"
        for bad in ["", "0", "65536", "-1", "44a", "4 43"] {
            draft.port = bad
            XCTAssertNotNil(NodeLinkForm.problems(in: draft)[.port], bad)
        }
        draft.port = "65535"
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.port])

        var hysteria = NodeLinkForm.Draft(kind: .hysteria2, name: "h", host: "h.example.com")
        hysteria.secret = "x"
        for good in ["443", "443,20000-30000", "20000-30000", "1,2,3"] {
            hysteria.port = good
            XCTAssertNil(NodeLinkForm.problems(in: hysteria)[.port], good)
        }
        for bad in ["", "443,", "30000-20000", "443-", "-443", "0", "1-70000", "443,,444"] {
            hysteria.port = bad
            XCTAssertNotNil(NodeLinkForm.problems(in: hysteria)[.port], bad)
        }
        hysteria.secret = ""
        XCTAssertEqual(NodeLinkForm.problems(in: hysteria)[.secret], "不能为空")
    }

    func testTheVLESSUUIDAndTheRealityFields() {
        var draft = vlessDraft()
        draft.secret = "not-a-uuid"
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.secret], "须为 UUID")
        draft.secret = "ABCDEF01-2345-6789-abcd-ef0123456789"
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.secret])

        for bad in ["SAMPLEKEY", String(key.dropLast()), key + "A", "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLD+M", ""] {
            draft.publicKey = bad
            XCTAssertNotNil(NodeLinkForm.problems(in: draft)[.publicKey], bad)
        }
        draft.publicKey = key + "="
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.publicKey], "padding is optional")

        for bad in ["a", "abc", "zz", "0123456789abcdef01"] {
            draft.shortID = bad
            XCTAssertNotNil(NodeLinkForm.problems(in: draft)[.shortID], bad)
        }
        for good in ["", "ab", "0A1b", "0123456789abcdef"] {
            draft.shortID = good
            XCTAssertNil(NodeLinkForm.problems(in: draft)[.shortID], good)
        }
        // The Reality fields are asked for only under Reality.
        draft.security = .tls
        draft.publicKey = ""
        draft.shortID = "zz"
        XCTAssertEqual(NodeLinkForm.problems(in: draft), [:])
    }

    func testAPaddedRealityKeyIsAcceptedAndWrittenWithoutPadding() throws {
        var draft = vlessDraft()
        draft.publicKey = " " + key + "= "
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.publicKey])
        let link = NodeLinkForm.link(from: draft)
        XCTAssertTrue(query(link).contains("pbk=" + key), "the core reads pbk as unpadded base64url")
        XCTAssertFalse(link.contains("%3D") || link.contains("pbk=" + key + "="))
        XCTAssertEqual(NodeLinkForm.problems(in: try parsed(link)), [:])
        draft.shortID = ""
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.secret], nil)
        var bad = vlessDraft()
        bad.secret = "x"
        bad.publicKey = "SAMPLEKEY"
        XCTAssertEqual(NodeLinkForm.problems(in: bad)[.secret], "须为 UUID")
        XCTAssertEqual(NodeLinkForm.problems(in: bad)[.publicKey], "须为 32 字节 base64url")
    }

    func testTheAnyTLSPasswordIsRequired() {
        var draft = NodeLinkForm.Draft(kind: .anytls, name: "a", host: "at.example.com")
        XCTAssertEqual(NodeLinkForm.problems(in: draft), [.secret: "不能为空"])
        draft.secret = "x"
        XCTAssertEqual(NodeLinkForm.problems(in: draft), [:])
        draft.port = "70000"
        XCTAssertNotNil(NodeLinkForm.problems(in: draft)[.port])
        XCTAssertEqual(NodeLinkForm.Kind.allCases.last, .anytls)
    }

    func testTheVMessAndTUICFields() {
        var vmess = NodeLinkForm.Draft(kind: .vmess, name: "v", host: "vm.example.com")
        XCTAssertEqual(NodeLinkForm.problems(in: vmess), [.secret: "不能为空"])
        vmess.secret = "not-a-uuid"
        XCTAssertEqual(NodeLinkForm.problems(in: vmess)[.secret], "须为 UUID")
        vmess.secret = uuid
        vmess.publicKey = "ignored"
        vmess.shortID = "zz"
        XCTAssertEqual(NodeLinkForm.problems(in: vmess), [:], "VMess has no Reality fields")

        var tuic = NodeLinkForm.Draft(kind: .tuic, name: "t", host: "tu.example.com")
        XCTAssertEqual(NodeLinkForm.problems(in: tuic), [.secret: "不能为空", .password: "不能为空"])
        tuic.secret = "00000000-0000-0000-0000-00000000000"
        tuic.password = "x"
        XCTAssertEqual(NodeLinkForm.problems(in: tuic)[.secret], "须为 UUID")
        tuic.secret = " \(uuid) "
        XCTAssertEqual(NodeLinkForm.problems(in: tuic), [:], "blanks around the UUID are not part of it")
        XCTAssertTrue(NodeLinkForm.link(from: tuic).contains("//\(uuid):x@"))
        tuic.password = ""
        tuic.passwordIsOptional = true
        XCTAssertEqual(NodeLinkForm.problems(in: tuic), [:])
        XCTAssertEqual(NodeLinkForm.Kind.allCases.map(\.label), ["VLESS", "VMess", "Hysteria 2", "TUIC", "Trojan", "Shadowsocks", "AnyTLS"])
    }

    func testObfsAndBandwidth() {
        var draft = NodeLinkForm.Draft(kind: .hysteria2, name: "h", host: "h.example.com")
        draft.secret = "x"
        draft.obfsPassword = "ab"
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.obfsPassword], "the password counts only with Salamander")
        draft.usesObfs = true
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.obfsPassword], "至少 4 个字符")
        draft.obfsPassword = "abcd"
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.obfsPassword])
        draft.up = "10x"
        draft.down = "99999999999"
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.up], "须为整数")
        XCTAssertEqual(NodeLinkForm.problems(in: draft)[.down], "须为整数")
        draft.up = "100"
        draft.down = ""
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.up])
        XCTAssertNil(NodeLinkForm.problems(in: draft)[.down])
    }

    func testTheDraftNeverDescribesItsCredentials() {
        var draft = vlessDraft()
        draft.secret = uuid
        draft.shortID = "0a1b"
        draft.password = "sample-password"
        for text in [draft.description, draft.debugDescription, "\(draft)", String(reflecting: draft)] where !text.contains("Mirror") {
            XCTAssertFalse(text.contains(uuid) || text.contains(key) || text.contains("sample-password"), text)
        }
        if case let .members(members) = NodeList.vmessJSON(Self.vmessJSONLink(["add": "a.example.com", "port": "1", "id": uuid])) {
            XCTAssertFalse("\(VMessJSON.members(members))".contains(uuid))
        } else {
            XCTFail("the link is v2rayN JSON")
        }
    }

    // MARK: Saving an edit

    private func configuration(links: [String], policies: [AppPolicy] = [], rules: String = "") -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.shareLinks: links.joined(separator: "\n")])
        config.policies = policies
        config.rules = rules
        return config
    }

    func testEditingReplacesTheLinkInPlaceAndKeepsTheName() throws {
        let config = configuration(links: [NodeFixtures.trojan, stored, NodeFixtures.hysteria2])
        var draft = try parsed(stored)
        draft.port = "8443"
        let link = NodeLinkForm.link(from: draft, keeping: stored)
        let updated = try NodeEdit.editing("hk-vless-reality", link: link, name: "hk-vless-reality", in: config).get()
        let lines = updated.shareLinks.components(separatedBy: "\n")
        XCTAssertEqual(lines.count, 3)
        XCTAssertEqual(lines[0], NodeFixtures.trojan)
        XCTAssertEqual(lines[1], stored.replacingOccurrences(of: ":443?", with: ":8443?"))
        XCTAssertEqual(lines[2], NodeFixtures.hysteria2)
        XCTAssertEqual(NodeList(text: updated.shareLinks).nodes.map(\.name), ["Trojan 示例", "hk-vless-reality", "日本 Hysteria2"])
    }

    func testEditingAndRenamingRewritesWhatNamesTheNode() throws {
        let policy = AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/示例.app"), displayName: "示例", action: .proxy(target: "hk-vless-reality"))
        let config = configuration(links: [stored], policies: [policy], rules: "DOMAIN-SUFFIX,example.org,hk-vless-reality\nMATCH,节点选择")
        var draft = try parsed(stored)
        draft.name = "自建 Reality"
        draft.sni = "www.apple.com"
        let link = NodeLinkForm.link(from: draft, keeping: stored)
        let updated = try NodeEdit.editing("hk-vless-reality", link: link, name: "自建 Reality", in: config).get()
        XCTAssertEqual(NodeList(text: updated.shareLinks).nodes.map(\.name), ["自建 Reality"])
        XCTAssertTrue(updated.shareLinks.contains("sni=www.apple.com"))
        XCTAssertEqual(updated.policies.first?.action, .proxy(target: "自建 Reality"))
        XCTAssertTrue(updated.rules.contains("DOMAIN-SUFFIX,example.org,自建 Reality"))
        XCTAssertFalse(updated.rules.contains("hk-vless-reality"))
    }

    func testEditingIsRefusedForADuplicateOrABadName() throws {
        let config = configuration(links: [NodeFixtures.trojan, stored])
        let twin = NodeLinkForm.link(from: try parsed(NodeFixtures.trojan), keeping: NodeFixtures.trojan)
        XCTAssertEqual(NodeEdit.editing("hk-vless-reality", link: twin, name: "hk-vless-reality", in: config).failureText, "已存在")
        XCTAssertEqual(NodeEdit.editing("hk-vless-reality", link: stored, name: "Trojan 示例", in: config).failureText, NodeNaming.Problem.taken.text)
        XCTAssertEqual(NodeEdit.editing("hk-vless-reality", link: "nonsense", name: "x", in: config).failureText, "无法解析")
    }

    func testEditingWithARenameAndAnEntryChangeSavesOneConfigurationWithTheChainUnderTheNewName() throws {
        var config = configuration(links: [NodeFixtures.trojan, stored])
        var profile = DefaultProfile.make().profile
        profile.chains = [RoutingProfile.Chain(node: "hk-vless-reality", via: "Trojan 示例"), RoutingProfile.Chain(node: "其他", via: "香港")]
        config.profile = profile
        var draft = try parsed(stored)
        draft.name = "自建 Reality"
        draft.port = "8443"
        let link = NodeLinkForm.link(from: draft, keeping: stored)

        let changed = try NodeEdit.editing("hk-vless-reality", link: link, name: "自建 Reality", entry: CoreDefaults.autoGroup, in: config).get()
        XCTAssertEqual(NodeList(text: changed.shareLinks).nodes.map(\.name), ["Trojan 示例", "自建 Reality"])
        XCTAssertTrue(changed.shareLinks.contains(":8443?"))
        XCTAssertEqual(changed.profile?.chains, [RoutingProfile.Chain(node: "自建 Reality", via: CoreDefaults.autoGroup),
                                                RoutingProfile.Chain(node: "其他", via: "香港")], "renamed, new entry, order kept")

        let removed = try NodeEdit.editing("hk-vless-reality", link: link, name: "自建 Reality", entry: "", in: config).get()
        XCTAssertEqual(removed.profile?.chains, [RoutingProfile.Chain(node: "其他", via: "香港")], "不使用 removes the chain")

        let untouched = try NodeEdit.editing("hk-vless-reality", link: link, name: "自建 Reality", in: config).get()
        XCTAssertEqual(untouched.profile?.chains.first, RoutingProfile.Chain(node: "自建 Reality", via: "Trojan 示例"),
                       "a form that did not offer the row keeps the chain, moved with the rename")

        // An entry chosen for a node that had none.
        var plain = config
        plain.profile?.chains = []
        let added = try NodeEdit.editing("hk-vless-reality", link: stored, name: "hk-vless-reality", entry: "Trojan 示例", in: plain).get()
        XCTAssertEqual(added.profile?.chains, [RoutingProfile.Chain(node: "hk-vless-reality", via: "Trojan 示例")])
        // The same entry again changes nothing.
        let same = try NodeEdit.editing("hk-vless-reality", link: stored, name: "hk-vless-reality", entry: "Trojan 示例", in: added).get()
        XCTAssertEqual(same, added)
    }

    func testANodeWithoutAChangeIsNotSavedAgain() throws {
        let config = configuration(links: [stored])
        let same = NodeLinkForm.link(from: try parsed(stored), keeping: stored)
        XCTAssertEqual(try NodeEdit.editing("hk-vless-reality", link: same, name: "hk-vless-reality", in: config).get(), config)
    }

    func testAddingGoesThroughTheListWithTheFormsName() throws {
        let list = NodeList(text: stored)
        var draft = NodeLinkForm.Draft(kind: .trojan, name: "新 Trojan", host: "tj.example.com")
        draft.secret = "sample-password"
        let rows = list.previewAdding(NodeLinkForm.link(from: draft))
        XCTAssertEqual(rows.map(\.status), [.new])
        XCTAssertEqual(rows.first?.name, "新 Trojan")
        XCTAssertEqual(NodeList(text: list.adding(rows, chosen: [rows[0].id])).nodes.map(\.name), ["hk-vless-reality", "新 Trojan"])
        XCTAssertEqual(list.previewAdding(NodeLinkForm.link(from: try parsed(stored), keeping: stored)).map(\.status), [.duplicate])
    }
}

private extension Result {
    var failureText: String? {
        guard case let .failure(error) = self else { return nil }
        return (error as? NodeEdit.EditRefusal)?.text ?? (error as? NodeNaming.Problem)?.text
    }
}
