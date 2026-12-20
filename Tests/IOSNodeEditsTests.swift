import XCTest

/// The iPhone 节点 page's edits (`IOSNodeEdits`): the same `NodeEdit` / `SubscriptionEdit` as the Mac on the iPhone's saved state.
final class IOSNodeEditsTests: XCTestCase {
    private let subscription = RoutingProfile.Subscription(id: "sub-a1", name: "极光云", interval: 0)

    private func document() -> IOSNodeDocument {
        var profile = DefaultProfile.make().profile
        profile.subscriptions = [subscription]
        profile.chains = [RoutingProfile.Chain(node: "家宽", via: "Trojan 示例"),
                          RoutingProfile.Chain(node: "Trojan 示例", via: CoreDefaults.autoGroup)]
        profile.groups.append(RoutingProfile.Group(name: "办公", type: .select, members: ["Trojan 示例", "DIRECT"], initial: "Trojan 示例"))
        return IOSNodeDocument(shareLinks: [NodeFixtures.hysteria2, NodeFixtures.trojan, "not a link"].joined(separator: "\n"),
                               rules: "DOMAIN-SUFFIX,corp.example.com,Trojan 示例\nMATCH,DIRECT", profile: profile,
                               secretURLs: ["sub-a1": "https://sub.example.com/api?token=secret"])
    }

    func testImportSkipsExistingNodesAndInvalidLines() throws {
        var doc = document()
        XCTAssertNil(IOSNodeEdits.importing(NodeFixtures.trojan + "\ninvalid", in: doc))
        let link = "socks5://192.0.2.30:1080#test"
        doc.shareLinks = try XCTUnwrap(IOSNodeEdits.importing([link, link, "invalid"].joined(separator: "\n"), in: doc))
        XCTAssertNotNil(doc.nodeList.entry(named: "test"))
        XCTAssertNil(IOSNodeEdits.importing(link, in: doc))
        doc.shareLinks = "# comment\nnot a link"
        doc.profile?.subscriptions = []
        XCTAssertFalse(doc.hasNodeSource)
    }

    func testOnlyManualNodesHaveActions() {
        let doc = document()
        XCTAssertTrue(IOSNodeEdits.ownsNode("Trojan 示例", in: doc))
        XCTAssertFalse(IOSNodeEdits.ownsNode("香港 01 · sub-a1", in: doc), "a subscription node is read-only")
        let manual = IOSNodeEdits.manual(in: doc)
        XCTAssertEqual(manual.owned, ["日本 Hysteria2", "Trojan 示例"])
        XCTAssertEqual(manual.editable, ["日本 Hysteria2", "Trojan 示例"])
        XCTAssertEqual(IOSNodeEdits.form(editing: "Trojan 示例", in: doc)?.draft.kind, .trojan)
        XCTAssertNil(IOSNodeEdits.form(editing: "香港 01 · sub-a1", in: doc))
    }

    func testANodeTheFormCannotReadIsNotEditable() {
        let plugin = "ss://YWVzLTI1Ni1nY206c2FtcGxl@us.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#插件 SS"
        let doc = IOSNodeDocument(shareLinks: plugin, rules: "", profile: nil, secretURLs: [:])
        let manual = IOSNodeEdits.manual(in: doc)
        XCTAssertEqual(manual.owned, ["插件 SS"])
        XCTAssertEqual(manual.editable, [], "a Shadowsocks plugin link has 重命名… and 删除… but no 编辑…")
        XCTAssertNil(IOSNodeEdits.form(editing: "插件 SS", in: doc))
    }

    func testRenameMovesRulesChainsAndGroups() throws {
        let renamed = try IOSNodeEdits.renaming("Trojan 示例", to: " 办公室 ", in: document()).get()
        XCTAssertEqual(renamed.nodeList.nodes.map(\.name), ["日本 Hysteria2", "办公室"])
        XCTAssertTrue(renamed.shareLinks.hasSuffix("\nnot a link"), "a line that is no node stays")
        XCTAssertEqual(renamed.rules, "DOMAIN-SUFFIX,corp.example.com,办公室\nMATCH,DIRECT")
        XCTAssertEqual(renamed.profile?.chains, [RoutingProfile.Chain(node: "家宽", via: "办公室"),
                                                 RoutingProfile.Chain(node: "办公室", via: CoreDefaults.autoGroup)])
        let group = renamed.profile?.groups.first { $0.name == "办公" }
        XCTAssertEqual(group?.members, ["办公室", "DIRECT"])
        XCTAssertEqual(group?.initial, "办公室")
        XCTAssertEqual(renamed.profile?.subscriptions, [subscription])
        XCTAssertEqual(renamed.secretURLs, document().secretURLs)
    }

    func testRenameProblems() {
        let doc = document()
        XCTAssertNil(IOSNodeEdits.renameProblem("Trojan 示例", to: "Trojan 示例", in: doc))
        XCTAssertEqual(IOSNodeEdits.renameProblem("Trojan 示例", to: " ", in: doc), NodeNaming.Problem.empty.text)
        XCTAssertEqual(IOSNodeEdits.renameProblem("Trojan 示例", to: "日本 Hysteria2", in: doc), NodeNaming.Problem.taken.text)
        XCTAssertEqual(IOSNodeEdits.renameProblem("Trojan 示例", to: "A,B", in: doc), NodeNaming.Problem.notExpressible.text,
                       "a rule names the node")
        guard case .failure(let refusal) = IOSNodeEdits.renaming("Trojan 示例", to: "日本 Hysteria2", in: doc) else { return XCTFail("taken name accepted") }
        XCTAssertEqual(refusal.text, NodeNaming.Problem.taken.text)
    }

    func testDeleteAndItsConfirmation() throws {
        let doc = document()
        XCTAssertEqual(IOSNodeEdits.deletionMessage("Trojan 示例", in: doc).components(separatedBy: "\n"),
                       ["规则 *.corp.example.com 指向此节点，删除后配置无法生效。", "家宽 以此节点为入口，删除后链式代理失效。"])
        XCTAssertEqual(IOSNodeEdits.deletionMessage("日本 Hysteria2", in: doc), "")
        let deleted = try IOSNodeEdits.deleting("Trojan 示例", from: doc, allowsNoNode: false).get()
        XCTAssertEqual(deleted.nodeList.nodes.map(\.name), ["日本 Hysteria2"])
        XCTAssertEqual(deleted.rules, doc.rules, "references are left for the core to block, never sent direct")
        guard case .failure = IOSNodeEdits.deleting("香港 01 · sub-a1", from: doc, allowsNoNode: true) else { return XCTFail("deleted a subscription node") }
    }

    func testTheLastNodeGoesOnlyWhenNoCoreTakesTheResult() throws {
        let doc = IOSNodeDocument(shareLinks: NodeFixtures.trojan, rules: "", profile: DefaultProfile.make().profile, secretURLs: [:])
        guard case .failure(let refusal) = IOSNodeEdits.deleting("Trojan 示例", from: doc, allowsNoNode: false) else { return XCTFail("last node deleted while running") }
        XCTAssertEqual(refusal.text, NodeEdit.keepOneNode)
        XCTAssertEqual(try IOSNodeEdits.deleting("Trojan 示例", from: doc, allowsNoNode: true).get().nodeList.nodes, [])
    }

    func testEditingASubscription() throws {
        let doc = document()
        let renamed = try IOSNodeEdits.editingSubscription("sub-a1", name: " 极光 ", url: "  ", in: doc).get()
        XCTAssertEqual(renamed.profile?.subscriptions, [RoutingProfile.Subscription(id: "sub-a1", name: "极光", interval: 0)],
                       "the id and the interval stay")
        XCTAssertEqual(renamed.secretURLs, doc.secretURLs, "a blank address keeps the stored one")
        let moved = try IOSNodeEdits.editingSubscription("sub-a1", name: "极光云", url: "https://new.example.com/s", in: doc).get()
        XCTAssertEqual(moved.secretURLs["sub-a1"], "https://new.example.com/s")
        XCTAssertEqual(IOSNodeEdits.editingSubscription("sub-a1", name: "x", url: "ftp://a", in: doc), .failure(.invalidURL))
        XCTAssertEqual(IOSNodeEdits.editingSubscription("sub-a1", name: "", url: "", in: doc), .failure(.emptyName))
        XCTAssertEqual(IOSNodeEdits.editingSubscription("nope", name: "x", url: "", in: doc), .failure(.unknown))
    }

    func testAddingASubscriptionIsTheMacsAdd() throws {
        let added = try SubscriptionEdit.adding(name: "", url: " https://sub.example.org/x?token=t ", interval: RoutingProfile.Subscription.defaultInterval,
                                                id: "abcd1234", to: document()).get()
        XCTAssertEqual(added.profile?.subscriptions.last?.name, "sub.example.org", "a blank name is the host, never the path or query")
        XCTAssertEqual(added.secretURLs["abcd1234"], "https://sub.example.org/x?token=t")
    }

    func testEditingASubscriptionsInterval() throws {
        let doc = document()
        let edited = try IOSNodeEdits.editingSubscription("sub-a1", name: "极光云", url: "", interval: 43200, in: doc).get()
        XCTAssertEqual(edited.profile?.subscriptions.first?.interval, 43200)
        XCTAssertEqual(edited.profile?.subscriptions.first?.name, "极光云")
        XCTAssertEqual(edited.secretURLs, doc.secretURLs)
    }

    func testASourcesDeleteConfirmationSaysHowManyNodesGoAndWhatBreaks() {
        let doc = document()
        XCTAssertEqual(IOSNodeEdits.sourceDeletionMessage(members: [], in: doc), "", "nothing to say: no body")
        let message = IOSNodeEdits.sourceDeletionMessage(members: ["香港 01 · sub-a1", "日本 01 · sub-a1"], in: doc)
        XCTAssertEqual(message, "同时删除 2 个节点")
        let named = IOSNodeEdits.sourceDeletionMessage(members: ["Trojan 示例"], in: doc).components(separatedBy: "\n")
        XCTAssertEqual(named.first, "同时删除 1 个节点")
        XCTAssertGreaterThan(named.count, 1, "then what names the nodes")
    }

    func testDeletingAnImportedFileOnTheIPhoneIsTheMacsDelete() throws {
        var doc = document()
        doc.profile?.localSources = [RoutingProfile.LocalSource(id: "loc-c3", name: "公司配置")]
        doc.localSources = ["loc-c3": "proxies: []"]
        let deleted = try ClashImportEdit.deleting("loc-c3", from: doc).get()
        XCTAssertEqual(deleted.profile?.localSources, [])
        XCTAssertEqual(deleted.localSources, [:], "the file's node YAML goes with it")
        XCTAssertEqual(deleted.shareLinks, doc.shareLinks)
        XCTAssertEqual(ClashImportEdit.deleting("nope", from: doc), .failure(.unknown))
    }
}
