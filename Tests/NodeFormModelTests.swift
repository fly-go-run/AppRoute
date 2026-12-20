import XCTest

/// The node form's model (`NodeFormModel`) that the Mac's `NodeFormSheet` and the iPhone's `IOSNodeFormSheet` both draw.
final class NodeFormModelTests: XCTestCase {
    private let realityKey = "Ru6JdlXwHf1yHq6W3j7r1gkn0yRiVsaGMZ0R1vH3jFY"

    private func document(links: [String] = [NodeFixtures.hysteria2, NodeFixtures.trojan], rules: String = "",
                          profile: RoutingProfile? = DefaultProfile.make().profile) -> IOSNodeDocument {
        IOSNodeDocument(shareLinks: links.joined(separator: "\n"), rules: rules, profile: profile, secretURLs: [:])
    }

    private func vlessDraft(name: String = "东京 Reality") -> NodeLinkForm.Draft {
        var draft = NodeLinkForm.Draft(kind: .vless, name: name, host: "jp2.example.com")
        draft.secret = NodeFixtures.uuid
        draft.publicKey = realityKey
        return draft
    }

    func testAddingStartsFromVLESSRealityAndEditingFromTheStoredLink() {
        let adding = NodeFormModel()
        XCTAssertTrue(adding.isAdding)
        XCTAssertEqual(adding.draft.kind, .vless)
        XCTAssertEqual(adding.draft.security, .reality)
        XCTAssertEqual([adding.title, adding.confirmTitle], ["添加节点", "添加"])
        XCTAssertTrue(adding.hasDraftChanges, "an add always has something to add")

        let editing = NodeFormModel(editing: "Trojan 示例", original: NodeFixtures.trojan)
        XCTAssertEqual(editing.draft.kind, .trojan)
        XCTAssertEqual(editing.draft.host, "tj.example.com")
        XCTAssertEqual([editing.title, editing.confirmTitle], ["编辑节点", "保存"])
        XCTAssertFalse(editing.hasDraftChanges)
        XCTAssertEqual(editing.link, NodeFixtures.trojan, "an untouched edit writes the same link back, byte for byte")
    }

    func testMessagesShowOnlyOnceTheFieldWasLeftOrSavePressed() {
        var model = NodeFormModel()
        let context = NodeFormModel.Context(document: document(), editing: nil)
        XCTAssertEqual(model.problems(in: context)[.host], "不能为空")
        XCTAssertNil(model.message(for: .host, in: context))
        model.leave(.host)
        XCTAssertEqual(model.message(for: .host, in: context), "不能为空")
        XCTAssertNil(model.message(for: .secret, in: context))
        model.attempted = true
        XCTAssertEqual(model.message(for: .secret, in: context), "不能为空")
    }

    func testTheNameIsCheckedAgainstTheStoredNodes() {
        var model = NodeFormModel(draft: vlessDraft(name: "Trojan 示例"))
        let context = NodeFormModel.Context(document: document(), editing: nil)
        XCTAssertEqual(model.problems(in: context)[.name], NodeNaming.Problem.taken.text)
        model.draft.name = DefaultProfile.foreignAI
        XCTAssertEqual(model.problems(in: context)[.name], NodeNaming.Problem.reserved.text)
        model.draft.name = "东京 Reality"
        XCTAssertTrue(model.problems(in: context).isEmpty)
    }

    func testAReferencedNodeKeepsANameARuleCanCarry() {
        let doc = document(rules: "DOMAIN-SUFFIX,example.com,Trojan 示例\nMATCH,DIRECT")
        var model = NodeFormModel(editing: "Trojan 示例", original: NodeFixtures.trojan)
        model.draft.name = "东京,2"
        XCTAssertEqual(model.problems(in: NodeFormModel.Context(document: doc, editing: "Trojan 示例"))[.name], NodeNaming.Problem.notExpressible.text)
        XCTAssertNil(model.problems(in: NodeFormModel.Context(document: document(), editing: "Trojan 示例"))[.name],
                     "nothing names it: a comma is allowed")
    }

    func testChangingTheTypeKeepsNameAndAddressAndForgetsTouchedFields() {
        var model = NodeFormModel(draft: vlessDraft())
        model.leave(.secret)
        model.changeKind(.hysteria2)
        XCTAssertEqual(model.draft.kind, .hysteria2)
        XCTAssertEqual(model.draft.name, "东京 Reality")
        XCTAssertEqual(model.draft.host, "jp2.example.com")
        XCTAssertEqual(model.draft.secret, "")
        XCTAssertNil(model.message(for: .secret, in: NodeFormModel.Context(document: document(), editing: nil)))
    }

    func testFitChoicesDropsRealityOverWebSocketAndVisionOffTCP() {
        var model = NodeFormModel(draft: vlessDraft())
        model.draft.usesVision = true
        XCTAssertTrue(model.offersVision)
        model.draft.transport = .ws
        model.fitChoices()
        XCTAssertEqual(model.draft.security, .tls)
        XCTAssertFalse(model.draft.usesVision)
        XCTAssertEqual(model.securities, [.none, .tls])
        XCTAssertTrue(model.showsPathAndHost)
        XCTAssertFalse(model.offersVision)
    }

    func testWhatEachTypeShows() {
        var model = NodeFormModel()
        XCTAssertEqual(model.transports, [.tcp, .ws, .xhttp])
        XCTAssertEqual(model.secretTitle, "UUID")
        model.changeKind(.trojan)
        XCTAssertEqual(model.transports, [.tcp, .ws])
        XCTAssertEqual(model.securities, [])
        XCTAssertEqual(model.secretTitle, "密码")
        XCTAssertFalse(model.showsPathAndHost)
        model.changeKind(.vmess)
        XCTAssertEqual(model.securities, [.none, .tls])
        model.changeKind(.hysteria2)
        XCTAssertEqual(model.transports, [])
        XCTAssertEqual(model.sameAsHostPrompt, "同地址")
        model.draft.host = "a.example.com"
        XCTAssertEqual(model.sameAsHostPrompt, "a.example.com")
    }

    func testEditingLegacyExceptionRequiresRestoringVerification() throws {
        let link = "hy2://password@hy.example.com:443?insecure=1#Old"
        let doc = document(links: [link])
        var model = NodeFormModel(editing: "Old", original: link)
        XCTAssertNil(model.certificateProblem)
        model.draft.name = "New"
        XCTAssertNotNil(model.certificateProblem)
        XCTAssertThrowsError(try model.save(into: doc).get())
        XCTAssertThrowsError(try IOSNodeEdits.renaming("Old", to: "New", in: doc).get())
        model.draft.skipsCertificateCheck = false
        let saved = try model.save(into: doc).get().document
        XCTAssertFalse(saved.shareLinks.contains("insecure"))
    }

    func testSaveAddsTheNodeOrRefuses() throws {
        var model = NodeFormModel(draft: vlessDraft())
        let (saved, name) = try model.save(into: document()).get()
        XCTAssertEqual(name, "东京 Reality")
        XCTAssertEqual(saved.nodeList.nodes.map(\.name), ["日本 Hysteria2", "Trojan 示例", "东京 Reality"])

        var again = NodeFormModel(draft: vlessDraft(name: "另一个"))
        XCTAssertTrue(again.isDuplicate(in: NodeFormModel.Context(document: saved, editing: nil)), "the link without its name is the identity")
        XCTAssertEqual(try? again.save(into: saved).get().name, nil)

        var empty = NodeFormModel()
        guard case .failure = empty.save(into: document()) else { return XCTFail("an empty form was saved") }
        XCTAssertTrue(empty.attempted, "the fields now say what is wrong")
    }

    func testSaveOfAnEditReplacesTheLinkAndMovesEveryReference() throws {
        var profile = DefaultProfile.make().profile
        profile.chains = [RoutingProfile.Chain(node: "家宽", via: "Trojan 示例")]
        profile.groups.append(RoutingProfile.Group(name: "办公", type: .select, members: ["Trojan 示例", "DIRECT"], initial: "Trojan 示例"))
        let doc = document(rules: "DOMAIN-SUFFIX,corp.example.com,Trojan 示例\nMATCH,DIRECT", profile: profile)
        var model = NodeFormModel(editing: "Trojan 示例", original: NodeFixtures.trojan)
        model.draft.name = "办公室 Trojan"
        model.draft.port = "8443"
        let (saved, name) = try model.save(into: doc).get()
        XCTAssertEqual(name, "办公室 Trojan")
        XCTAssertEqual(saved.nodeList.nodes.map(\.name), ["日本 Hysteria2", "办公室 Trojan"])
        XCTAssertTrue(saved.nodeList.link(of: "办公室 Trojan")?.contains("@tj.example.com:8443") == true)
        XCTAssertEqual(saved.rules, "DOMAIN-SUFFIX,corp.example.com,办公室 Trojan\nMATCH,DIRECT")
        XCTAssertEqual(saved.profile?.chains, [RoutingProfile.Chain(node: "家宽", via: "办公室 Trojan")])
        let group = saved.profile?.groups.first { $0.name == "办公" }
        XCTAssertEqual(group?.members, ["办公室 Trojan", "DIRECT"])
        XCTAssertEqual(group?.initial, "办公室 Trojan")
    }
}
