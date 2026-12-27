import XCTest

/// SUB1-ui: the subscription logic the app owns (storage, edits, rows, names, failure text) and the extension's side of the
/// status and refresh messages. The URL is a secret throughout: it appears only in `secretURLs` and the Keychain item.
final class SubscriptionUITests: XCTestCase {
    private let token = "tok-9f8e7d6c"
    private var address: String { "https://sub.example.com/api/v1/link/\(token)?flag=clash" }

    private func configuration(subscriptions: [RoutingProfile.Subscription] = [], policies: [AppPolicy] = [], rules: String = "MATCH,节点选择") -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "trojan://p@a.example.com:443#本地",
            CoreConfigurationKey.rules: rules,
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
        ], makeSecret: { "s" })
        config.profile = RoutingProfile(subscriptions: subscriptions)
        return config
    }

    // MARK: Edits

    func testAddingKeepsTheURLOutOfTheProfileAndValidatesIt() throws {
        let added = try SubscriptionEdit.adding(name: " 极光云 ", url: " \(address) ", interval: 21600, id: "ab12cd34", to: configuration()).get()
        XCTAssertEqual(added.profile?.subscriptions, [.init(id: "ab12cd34", name: "极光云", interval: 21600)])
        XCTAssertEqual(added.secretURLs, ["ab12cd34": address])
        let profileText = RoutingProfileCoding.encode(try XCTUnwrap(added.profile))
        XCTAssertFalse(profileText.contains(token))
        XCTAssertFalse(profileText.contains("sub.example.com"))

        // A blank name is the address's host: never the path or query, which can hold a token.
        let unnamed = try SubscriptionEdit.adding(name: "  ", url: address, interval: 43200, id: "x", to: configuration()).get()
        XCTAssertEqual(unnamed.profile?.subscriptions.first?.name, "sub.example.com")
        for bad in ["", "not a url", "ftp://sub.example.com/x", "https://", "sub.example.com/x"] {
            XCTAssertEqual(SubscriptionEdit.adding(name: "n", url: bad, interval: 43200, id: "x", to: configuration()), .failure(.invalidURL), bad)
        }
        XCTAssertEqual(SubscriptionEdit.Problem.invalidURL.text, "须以 http:// 或 https:// 开头")
    }

    /// Plain HTTP is the user's choice (a local or LAN host); the core accepts and downloads it the same way.
    func testAPlainHTTPAddressIsAccepted() throws {
        for plain in ["http://192.168.1.2:8080/sub?token=x", "HTTP://nas.lan/sub"] {
            let added = try SubscriptionEdit.adding(name: "", url: plain, interval: 43200, id: "x", to: configuration()).get()
            XCTAssertEqual(added.secretURLs["x"], plain)
        }
        XCTAssertEqual(SubscriptionEdit.sourceHost("http://192.168.1.2:8080/sub?token=x"), "192.168.1.2")
    }

    /// What is saved is what the core fetches (`valid_subscription_url`, `check_url`); pasted text and the source line still
    /// recognise the rest.
    func testASavedAddressIsOneTheCoreFetches() {
        for ok in ["http://[fd00::2]/sub", "https://[::1]:8443/sub", "https://sub.example.com:8443/s?email=me@example.org",
                   "https://sub.example.com/a@b/sub"] {
            XCTAssertEqual(SubscriptionEdit.validURL(ok), ok, ok)
        }
        for bad in ["https://sub.example.com/s#frag", "https://user:pw@sub.example.com/s", "http://nas.local:99999/sub",
                    "http://nas.local:0/sub", "http://nas.local:/sub", "http://[fd00::2/sub", "http://[nothex]/sub",
                    "https://sub.example.com/a\\b", "https://sub.example.com/a b"] {
            XCTAssertNil(SubscriptionEdit.validURL(bad), bad)
            XCTAssertEqual(SubscriptionEdit.adding(name: "n", url: bad, interval: 43200, id: "x", to: configuration()), .failure(.invalidURL), bad)
        }
        XCTAssertEqual(SubscriptionEdit.recognizedURL("https://user:pw@sub.example.com/s#frag"), "https://user:pw@sub.example.com/s#frag")
        XCTAssertEqual(SubscriptionEdit.sourceHost("https://sub.example.com/s#frag"), "sub.example.com")
    }

    // MARK: Manual subscriptions (SUB2)

    func testPickerOffersTheFourIntervalsWithManualLast() {
        XCTAssertEqual(SubscriptionEdit.intervals.map(\.label), ["6 小时", "12 小时", "24 小时", "不自动更新"])
        XCTAssertEqual(SubscriptionEdit.intervals.last?.seconds, RoutingProfile.Subscription.manualInterval)
        XCTAssertEqual(RoutingProfile.Subscription.manualInterval, -1)
    }

    func testAddingAndUpdatingStoreTheManualInterval() throws {
        let manual = RoutingProfile.Subscription.manualInterval
        let added = try SubscriptionEdit.adding(name: "极光云", url: address, interval: manual, id: "ab12cd34", to: configuration()).get()
        XCTAssertEqual(added.profile?.subscriptions, [.init(id: "ab12cd34", name: "极光云", interval: -1)])
        let stored = RoutingProfileCoding.encode(try XCTUnwrap(added.profile))
        XCTAssertEqual(RoutingProfileCoding.decode(stored)?.subscriptions.first?.interval, -1, "the value survives the profile text the core reads")

        let config = configuration(subscriptions: [.init(id: "ab12", name: "极光云", interval: 21600)])
        let switched = try SubscriptionEdit.updating("ab12", url: nil, interval: manual, in: config).get()
        XCTAssertEqual(switched.profile?.subscriptions, [.init(id: "ab12", name: "极光云", interval: -1)])
        let back = try SubscriptionEdit.updating("ab12", url: nil, interval: 43200, in: switched).get()
        XCTAssertEqual(back.profile?.subscriptions.first?.interval, 43200)
    }

    func testPickerEchoKeepsManualAndFallsBackForUnknownValues() {
        XCTAssertEqual(SubscriptionEdit.pickerValue(for: -1), -1)
        for seconds in [21600, 43200, 86400] { XCTAssertEqual(SubscriptionEdit.pickerValue(for: seconds), seconds) }
        for odd in [0, 7200, -2] { XCTAssertEqual(SubscriptionEdit.pickerValue(for: odd), RoutingProfile.Subscription.defaultInterval, "\(odd)") }
    }

    func testOldManualSubscriptionHasNoStatusAndTheTooltipSaysSo() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let updatedAt = Int64((now.timeIntervalSince1970 - 30 * 86400) * 1000)
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云", interval: RoutingProfile.Subscription.manualInterval)
        let row = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 5, updatedAt: updatedAt),
                                       sourceHost: "sub.example.com", now: now)
        XCTAssertNil(row.status, "old is not stale for a subscription nobody updates by itself")
        XCTAssertEqual(row.updated, "30 天前更新", "the age reads as for any subscription")
        XCTAssertEqual(row.tooltip, "不自动更新\n5 个节点\n来源 sub.example.com")
        XCTAssertTrue(row.isManual)
        let scheduled = SubscriptionRow.make(subscription: .init(id: "ab12", name: "极光云", interval: 43200),
                                             state: SubscriptionState(id: "ab12", nodes: 5, updatedAt: updatedAt), sourceHost: "sub.example.com", now: now)
        XCTAssertFalse(scheduled.tooltip.contains("不自动更新"))
        let unknown = SubscriptionRow.make(subscription: sub, state: nil)
        XCTAssertEqual(unknown.tooltip, "不自动更新")
    }

    func testManualSubscriptionHelpNeverPromisesAnUpdateAfterStart() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let state = SubscriptionState(id: "ab12", nodes: 5, updatedAt: Int64((now.timeIntervalSince1970 - 3 * 86400) * 1000))
        let manual = SubscriptionRow.make(subscription: .init(id: "ab12", name: "极光云", interval: -1), state: state, now: now)
        XCTAssertEqual(SubscriptionHelp.text(manual, isServing: false), "3 天前更新\n不自动更新\n5 个节点")
        XCTAssertEqual(SubscriptionHelp.text(manual, isServing: true), "3 天前更新\n不自动更新\n5 个节点")
        let scheduled = SubscriptionRow.make(subscription: .init(id: "ab12", name: "极光云", interval: 43200), state: state, now: now)
        XCTAssertEqual(SubscriptionHelp.text(scheduled, isServing: false), "3 天前更新\n启动后自动更新\n5 个节点")
    }

    func testSubscriptionSourceIsOnlyTheValidatedHostname() {
        XCTAssertEqual(SubscriptionEdit.sourceHost("https://user:password@sub.example.com/private/\(token)?token=\(token)#secret"),
                       "sub.example.com")
        XCTAssertEqual(SubscriptionEdit.sourceHost(" \(address)\n"), "sub.example.com")
        for invalid in [nil, "https://", "not-a-url", "ftp://sub.example.com/private", "https://sub.example.com/a\n\(token)"] {
            XCTAssertNil(SubscriptionEdit.sourceHost(invalid))
        }
    }

    func testNewIDsAreShortValidAndUnused() {
        var generator = SystemRandomNumberGenerator()
        var seen: Set<String> = []
        for _ in 0..<50 {
            let id = SubscriptionEdit.newID(avoiding: seen, using: &generator)
            XCTAssertTrue(SubscriptionFailure.isValidID(id))
            XCTAssertEqual(id.count, 8)
            XCTAssertTrue(seen.insert(id).inserted)
        }
    }

    func testRenamingChangesTheDisplayNameOnly() throws {
        let policy = AppPolicy(match: .bundle(identifier: "com.example.a", path: "/Applications/A.app"), displayName: "A",
                               action: .proxy(target: "香港 01 · ab12"), strict: true)
        let config = configuration(subscriptions: [.init(id: "ab12", name: "旧名")], policies: [policy])
        let renamed = try SubscriptionEdit.renaming("ab12", to: "新名", in: config).get()
        XCTAssertEqual(renamed.profile?.subscriptions, [.init(id: "ab12", name: "新名")])
        XCTAssertEqual(renamed.policies, config.policies, "nothing that refers to the nodes is rewritten")
        XCTAssertEqual(renamed.rules, config.rules)
        XCTAssertEqual(SubscriptionEdit.renaming("zz", to: "x", in: config), .failure(.unknown))
        XCTAssertEqual(SubscriptionEdit.renaming("ab12", to: "  ", in: config), .failure(.emptyName))
    }

    func testUpdatingTheAddressReplacesItAndKeepsNameAndID() throws {
        var config = configuration(subscriptions: [.init(id: "ab12", name: "极光云")])
        config.secretURLs = ["ab12": "https://old.example.com/a"]
        let updated = try SubscriptionEdit.updating("ab12", url: address, interval: 86400, in: config).get()
        XCTAssertEqual(updated.secretURLs["ab12"], address)
        XCTAssertEqual(updated.profile?.subscriptions, [.init(id: "ab12", name: "极光云", interval: 86400)])
        let intervalOnly = try SubscriptionEdit.updating("ab12", url: nil, interval: 21600, in: config).get()
        XCTAssertEqual(intervalOnly.secretURLs["ab12"], "https://old.example.com/a", "an empty field keeps the stored address")
        XCTAssertEqual(SubscriptionEdit.updating("ab12", url: "nope", interval: 21600, in: config), .failure(.invalidURL))
    }

    /// A strict app that points at a node of a subscription that is deleted stays on that target: the core reports it missing and
    /// blocks it. Nothing is rewritten to a default, a group or DIRECT.
    func testDeletingASubscriptionLeavesPoliciesRulesAndChainsPointingAtItsNodes() throws {
        let strict = AppPolicy(match: .bundle(identifier: "com.example.a", path: "/Applications/A.app"), displayName: "A",
                               action: .proxy(target: "香港 01 · ab12"), strict: true)
        let loose = AppPolicy(match: .bundle(identifier: "com.example.b", path: "/Applications/B.app"), displayName: "B",
                              action: .proxy(target: "日本 01 · ab12"))
        var config = configuration(subscriptions: [.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")],
                                   policies: [strict, loose], rules: "DOMAIN-SUFFIX,example.com,日本 01 · ab12\nMATCH,节点选择")
        config.profile?.chains = [.init(node: "美国 01 · ab12", via: "香港 01 · ab12")]
        config.secretURLs = ["ab12": address, "cd34": "https://other.example.com/x"]
        let after = try SubscriptionEdit.deleting("ab12", from: config).get()
        XCTAssertEqual(after.profile?.subscriptions.map(\.id), ["cd34"])
        XCTAssertEqual(after.secretURLs, ["cd34": "https://other.example.com/x"])
        XCTAssertEqual(after.policies, [strict, loose])
        XCTAssertEqual(after.rules, config.rules)
        XCTAssertEqual(after.profile?.chains, config.profile?.chains)
        XCTAssertEqual(RoutingRules.rule(for: try XCTUnwrap(after.policies.first)), "IN-USER,com.example.a,香港 01 · ab12",
                       "the strict rule still names the node: the core turns an unknown target into REJECT")
    }

    func testDeleteConfirmationListsAppsRulesAndChains() {
        let policy = AppPolicy(match: .bundle(identifier: "com.example.a", path: "/Applications/A.app"), displayName: "Cursor",
                               action: .proxy(target: "香港 01 · ab12"))
        var config = configuration(subscriptions: [.init(id: "ab12", name: "极光云")], policies: [policy],
                                   rules: "DOMAIN-SUFFIX,corp.example.com,日本 01 · ab12\nMATCH,节点选择")
        config.profile?.chains = [.init(node: "家宽", via: "香港 01 · ab12")]
        let state = SubscriptionState(id: "ab12", nodes: 2, nodeList: [.init(name: "香港 01", type: "vless"), .init(name: "日本 01", type: "vless")])
        let names = SubscriptionEdit.nodeNames(of: "ab12", state: state)
        XCTAssertEqual(names, ["香港 01 · ab12", "日本 01 · ab12"])
        let found = NodeReferences.find(names, policies: config.policies, rulesText: config.rules, profile: config.profile)
        let text = found.deletionSentences(multiple: true).joined(separator: "\n")
        XCTAssertTrue(text.contains("Cursor"))
        XCTAssertTrue(text.contains("corp.example.com"))
        XCTAssertTrue(text.contains("家宽"))
    }

    /// An add the core refuses is rolled back by taking out only that subscription: a policy changed while the fetch ran (strict or
    /// 拦截 turned on) is not undone.
    func testRollingBackAFailedAddKeepsEditsMadeDuringTheFetch() throws {
        let app = AppPolicy(match: .bundle(identifier: "com.example.a", path: "/Applications/A.app"), displayName: "A", action: .direct)
        let before = configuration(subscriptions: [.init(id: "keep", name: "旧")], policies: [app], rules: "MATCH,节点选择")
        var during = try SubscriptionEdit.adding(name: "新", url: address, interval: 43200, id: "ab12cd34", to: before).get()
        // While the add waits for the download, the owner blocks the app and edits the rules.
        during.policies = [AppPolicy(match: app.match, displayName: "A", action: .block, strict: true)]
        during.rules = "DOMAIN,example.com,DIRECT\nMATCH,节点选择"
        during.secretURLs["keep"] = "https://keep.example.com/x"
        let rolledBack = SubscriptionEdit.rollingBack("ab12cd34", from: during)
        XCTAssertEqual(rolledBack.profile?.subscriptions.map(\.id), ["keep"])
        XCTAssertNil(rolledBack.secretURLs["ab12cd34"])
        XCTAssertEqual(rolledBack.secretURLs["keep"], "https://keep.example.com/x")
        XCTAssertEqual(rolledBack.policies, during.policies)
        XCTAssertEqual(rolledBack.policies.first?.action, .block)
        XCTAssertEqual(rolledBack.rules, during.rules)
    }

    /// The last node source cannot be deleted: the core would refuse a configuration without one.
    func testTheLastSubscriptionCannotGoWhenThereAreNoShareLinks() throws {
        var bare = configuration(subscriptions: [.init(id: "ab12", name: "极光云")])
        bare.shareLinks = ""
        XCTAssertEqual(SubscriptionEdit.deleting("ab12", from: bare), .failure(.lastSource))
        XCTAssertEqual(SubscriptionEdit.Problem.lastSource.text, "至少保留一个节点或订阅")
        var two = bare
        two.profile?.subscriptions.append(.init(id: "cd34", name: "备用"))
        XCTAssertEqual(try SubscriptionEdit.deleting("ab12", from: two).get().profile?.subscriptions.map(\.id), ["cd34"])
        XCTAssertNoThrow(try SubscriptionEdit.deleting("ab12", from: configuration(subscriptions: [.init(id: "ab12", name: "极光云")])).get(),
                         "with a share link left the subscription may go")
    }

    func testTheLastShareLinkMayGoWhileASubscriptionExists() {
        let without = configuration()
        XCTAssertEqual(NodeEdit.deleting(["本地"], from: without).failureText, NodeEdit.keepOneNode)
        let with = configuration(subscriptions: [.init(id: "ab12", name: "极光云")])
        XCTAssertNil(NodeEdit.deleting(["本地"], from: with).failureText)
    }

    // MARK: Storage

    func testBackupKeepsTheURLsInTheirOwnSecretItemAndNeverInTheFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-sub-backup-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let links = MemorySecrets(), urls = MemorySecrets()
        let backup = ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: links, urlSecrets: urls)
        var config = configuration(subscriptions: [.init(id: "ab12", name: "极光云")])
        config.secretURLs = ["ab12": address]
        try backup.save(config)
        let file = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertFalse(file.contains(token))
        XCTAssertFalse(file.contains("sub.example.com"))
        XCTAssertFalse(links.value?.contains(token) ?? false, "not in the share-link item either")
        XCTAssertTrue(try XCTUnwrap(urls.value).contains(token))
        XCTAssertEqual(try backup.load()?.secretURLs, ["ab12": address])
        XCTAssertEqual(try backup.load(), config)

        config.secretURLs = [:]
        try backup.save(config)
        XCTAssertNil(urls.value, "the item goes with the last subscription")
        XCTAssertEqual(try backup.load()?.secretURLs, [:])
    }

    func testStateCacheHoldsNamesAndCountsOnlyAndIsPrivate() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-sub-cache-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cache = SubscriptionStateCache(fileURL: dir.appendingPathComponent("subscriptions.json"))
        let state = SubscriptionState(id: "ab12", nodes: 1, used: 5, total: 10, expire: 99, updatedAt: 1000, error: "download",
                                      reason: "the download timed out", nodeList: [.init(name: "香港 01", type: "vless")])
        cache.save(["ab12": state])
        XCTAssertEqual(cache.load(), ["ab12": state])
        let permissions = try FileManager.default.attributesOfItem(atPath: cache.fileURL.path)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)
        let text = try String(contentsOf: cache.fileURL, encoding: .utf8)
        XCTAssertFalse(text.contains("http"))
    }

    func testMergeKeepsHeldNodesWhileTheCoreHasNothingYetAndDropsRemovedSubscriptions() {
        let held = SubscriptionState(id: "ab12", nodes: 1, updatedAt: 5, nodeList: [.init(name: "香港 01", type: "vless")])
        let gone = SubscriptionState(id: "zz99", nodes: 1, nodeList: [.init(name: "x", type: "ss")])
        let subs: [RoutingProfile.Subscription] = [.init(id: "ab12", name: "极光云")]
        let empty = SubscriptionState(id: "ab12", nodes: 0)
        XCTAssertEqual(SubscriptionStateCache.merged(["ab12": held, "zz99": gone], reported: [empty], subscriptions: subs), ["ab12": held])
        let failed = SubscriptionState(id: "ab12", nodes: 0, error: "parse")
        XCTAssertEqual(SubscriptionStateCache.merged(["ab12": held], reported: [failed], subscriptions: subs), ["ab12": failed])
        XCTAssertEqual(SubscriptionStateCache.merged(["ab12": held], reported: nil, subscriptions: subs), ["ab12": held])
    }

    // MARK: Names and rows

    func testNodeNamesShowTheOriginalAndOnlyForRegisteredSubscriptions() {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        XCTAssertEqual(ProxyTypeLabel.displayName("香港 01 · ab12"), "香港 01")
        XCTAssertEqual(ProxyTypeLabel.displayName("香港 · 01 · cd34"), "香港 · 01")
        XCTAssertEqual(ProxyTypeLabel.displayName("本地 · other"), "本地 · other", "an unknown suffix is part of the name")
        XCTAssertEqual(ProxyTypeLabel.displayName("DIRECT"), "直连")
        XCTAssertEqual(SubscriptionNodeNames.qualifiedName("香港 01 · ab12"), "香港 01（极光云）")
    }

    func testTargetMenuNamesNodesByOriginalAndAddsTheSubscriptionOnlyToTellTwoApart() throws {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        let json = """
        {"proxies": {"GLOBAL": {"name":"GLOBAL","type":"Selector","now":"DIRECT","all":["DIRECT"],"history":[]},
          "东京 01 · ab12": {"name":"东京 01 · ab12","type":"Vless","history":[]},
          "香港 01 · ab12": {"name":"香港 01 · ab12","type":"Vless","history":[]},
          "香港 01 · cd34": {"name":"香港 01 · cd34","type":"Vless","history":[]},
          "DIRECT": {"name":"DIRECT","type":"Direct","history":[]}}}
        """
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        let nodes = ProxyTargets(response).nodes
        XCTAssertEqual(Dictionary(uniqueKeysWithValues: nodes.map { ($0.name, $0.label) }),
                       ["东京 01 · ab12": "东京 01", "香港 01 · ab12": "香港 01（极光云）", "香港 01 · cd34": "香港 01（备用）"])
    }

    func testSectionsGroupNodesUnderTheirSubscription() {
        let subs: [RoutingProfile.Subscription] = [.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")]
        let states = ["ab12": SubscriptionState(id: "ab12", nodes: 2, nodeList: [.init(name: "香港 01", type: "hysteria2"), .init(name: "美国", type: "ss")])]
        let sections = SubscriptionNodeSection.sections(subscriptions: subs, states: states)
        XCTAssertEqual(sections.map(\.name), ["极光云"], "a subscription without nodes has no section")
        XCTAssertEqual(sections[0].nodes.map(\.id), ["香港 01 · ab12", "美国 · ab12"])
        XCTAssertEqual(sections[0].nodes.map(\.name), ["香港 01", "美国"])
        XCTAssertEqual(sections[0].nodes.map(\.protocolLabel), ["Hysteria 2", "Shadowsocks"])
    }

    func testHealthyRowIsTheAgeAndUsageAndTheRestIsTheTooltip() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let ms = { (age: TimeInterval) in Int64((now.timeIntervalSince1970 - age) * 1000) }
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云", interval: 43200)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC") ?? .current

        let fresh = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 38, used: 12_400_000_000, total: 200_000_000_000,
                                                                                     expire: 1_830_000_000, updatedAt: ms(3600)),
                                         sourceHost: "sub.example.com", now: now, calendar: calendar)
        XCTAssertEqual(fresh.updated, "1 小时前更新")
        XCTAssertEqual(fresh.usage, "12.4 / 200 GB", "the unit is said once")
        XCTAssertNil(fresh.status)
        XCTAssertEqual(fresh.tooltip, "38 个节点\n到期 2027-12-28\n来源 sub.example.com")

        let mixed = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 1, used: 500_000_000, total: 10_000_000_000), calendar: calendar)
        XCTAssertEqual(mixed.usage, "500 MB / 10 GB", "different units keep both")
        let binary = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 1, used: 92_556_000_000, total: 200 << 30), calendar: calendar)
        XCTAssertEqual(binary.usage, "86.2 / 200 GB", "a plan sold in 1024s reads as it was sold")
        XCTAssertNil(SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 1)).usage)

        let plain = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 5, updatedAt: ms(60)), now: now)
        XCTAssertEqual(plain.updated, "1 分钟前更新")
        XCTAssertEqual(plain.tooltip, "5 个节点")
        XCTAssertEqual(SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 5, updatedAt: ms(10)), now: now).updated,
                       "刚刚更新")

        let old = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, updatedAt: ms(3 * 86400)), now: now)
        XCTAssertEqual(old.updated, "3 天前更新", "the age is its own line; no separate stale line")

        XCTAssertEqual(SubscriptionRow.make(subscription: sub, state: nil).updated, "未更新")
        XCTAssertEqual(SubscriptionRow.make(subscription: sub, state: nil, sourceHost: "sub.example.com").tooltip, "来源 sub.example.com")
        let zero = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, updatedAt: ms(60)), now: now)
        XCTAssertEqual(zero.tooltip, "0 个节点")
        XCTAssertEqual(zero.updated, "1 分钟前更新")
        XCTAssertEqual(SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 4, updatedAt: ms(60), duplicates: 2)).note, "略过 2 个重名节点")
    }

    /// The expiry shows in the row only as an exception, in place of the usage.
    func testExpiryIsAnExceptionWithinAWeek() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云")
        func row(expiresIn seconds: TimeInterval) -> SubscriptionRow {
            SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, used: 1_000_000_000, total: 10_000_000_000,
                                                                             expire: Int64(now.timeIntervalSince1970 + seconds)), now: now)
        }
        XCTAssertNil(row(expiresIn: 30 * 86400).status)
        XCTAssertNil(row(expiresIn: 7 * 86400).status, "a full week is not yet an exception")
        let soon = row(expiresIn: 2.5 * 86400)
        XCTAssertEqual(soon.status?.word, "3 天后到期")
        XCTAssertEqual(row(expiresIn: 3600).status?.word, "1 天后到期")
        let gone = row(expiresIn: -10)
        XCTAssertEqual(gone.status?.word, "已到期")
        XCTAssertNotNil(gone.usage, "the usage stays known; the view shows the status in its place")
        // A failed update wins over the expiry.
        let both = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, expire: Int64(now.timeIntervalSince1970 + 86400),
                                                                                    error: "download", reason: "the server answered 403"), now: now)
        XCTAssertEqual(both.status?.word, "无法更新")
    }

    /// Expired wins over a failed update (the server refuses an expired account); the help keeps both facts.
    func testExpiredWinsOverAFailedUpdate() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC") ?? .current
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云")
        let expire = Int64(now.timeIntervalSince1970 - 86400)
        let kept = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, expire: expire, error: "download",
                                                                                    reason: "the server answered 403"), now: now, calendar: calendar)
        XCTAssertEqual(kept.status?.word, "已到期")
        XCTAssertEqual(kept.status?.help, "订阅已于 2027-01-14 到期\n下载失败，服务器返回 403")
        XCTAssertEqual(kept.status?.blocksTraffic, false, "the old nodes still work")
        let none = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, expire: expire, error: "download"), now: now)
        XCTAssertEqual(none.status?.word, "已到期")
        XCTAssertEqual(none.status?.blocksTraffic, true, "no usable node is left")
    }

    func testUsedUpAndNearlyUsedUp() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云")
        func row(used: Int64, total: Int64 = 100_000_000_000, nodes: Int = 3, error: String? = nil) -> SubscriptionRow {
            SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: nodes, used: used, total: total, error: error), now: now)
        }
        XCTAssertNil(row(used: 89_000_000_000).status)
        XCTAssertNil(row(used: 89_000_000_000).usageHelp)
        let nearly = row(used: 90_000_000_000)
        XCTAssertNil(nearly.status, "the figure stays; the warning does not replace it")
        XCTAssertEqual(nearly.usage, "90 / 100 GB")
        XCTAssertEqual(nearly.usageHelp, "流量将用完，已用 90%")
        XCTAssertNotNil(row(used: 99_900_000_000).usageHelp)
        let full = row(used: 100_000_000_000)
        XCTAssertEqual(full.status?.word, "流量已用完")
        XCTAssertEqual(full.status?.blocksTraffic, false)
        XCTAssertEqual(row(used: 120_000_000_000).status?.word, "流量已用完", "over quota is used up")
        XCTAssertEqual(row(used: 100_000_000_000, nodes: 0).status?.blocksTraffic, true)
        XCTAssertEqual(row(used: 100_000_000_000, error: "download").status?.word, "流量已用完", "used up wins over a failed update")
        XCTAssertEqual(row(used: 95_000_000_000, error: "download").status?.word, "无法更新", "a failed update shows its word; the usage is under it")
        XCTAssertNil(SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, used: 5, total: 0), now: now).status,
                     "no quota reported")
    }

    func testOnlyAnExpiredOrUsedUpSubscriptionWithoutNodesGetsTheTriangle() {
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云")
        let none = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, error: "parse", reason: "the subscription has no usable proxies"))
        XCTAssertEqual(none.status?.word, "没有节点")
        XCTAssertEqual(none.status?.blocksTraffic, false, "a subscription without nodes does not by itself block traffic; the empty groups say so")
        let kept = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, updatedAt: 1000, error: "download"))
        XCTAssertEqual(kept.status?.blocksTraffic, false)
    }

    /// A failure is one grey word and the reason is the tooltip: `无法更新` while the old nodes still work, `没有节点` when none are left.
    func testFailureIsOneWordAndTheReasonIsTheTooltip() {
        let sub = RoutingProfile.Subscription(id: "ab12", name: "极光云")
        let kept = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3, updatedAt: 1000, error: "download",
                                                                                    reason: "the server answered 403"))
        XCTAssertEqual(kept.status, .init(word: "无法更新", help: "下载失败，服务器返回 403，用的是上次的数据"))
        XCTAssertEqual(kept.tooltip, "3 个节点")
        XCTAssertNotNil(kept.updated)

        let none = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, error: "parse",
                                                                                    reason: "the subscription has no usable proxies"))
        XCTAssertEqual(none.status?.word, "没有节点")
        XCTAssertFalse((none.status?.help ?? "").isEmpty)
        XCTAssertNil(none.updated, "the status says it: no 未更新 beside it")
        XCTAssertEqual(none.tooltip, "")
        let noneWithUsage = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, used: 1_000_000_000, total: 10_000_000_000,
                                                                                             error: "parse", reason: "the subscription has no usable proxies"))
        XCTAssertNil(noneWithUsage.updated)
        XCTAssertNotNil(noneWithUsage.usage)
        let cachedNeverRefreshed = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 3))
        XCTAssertEqual(cachedNeverRefreshed.updated, "未更新")
        XCTAssertEqual(cachedNeverRefreshed.tooltip, "3 个节点")
        XCTAssertNil(cachedNeverRefreshed.status)
        let noURL = SubscriptionRow.make(subscription: sub, state: SubscriptionState(id: "ab12", nodes: 0, error: "no-url"))
        XCTAssertEqual(noURL.status?.word, "没有节点")
        XCTAssertEqual(noURL.status?.help, "缺少地址")
    }

    func testOverviewListsOnlySubscriptionsThatReportUsage() {
        let withUsage = SubscriptionRow.make(subscription: .init(id: "a", name: "极光云"),
                                             state: SubscriptionState(id: "a", nodes: 5, used: 1_000_000_000, total: 10_000_000_000))
        let trial = SubscriptionRow.make(subscription: .init(id: "b", name: "试用订阅"), state: SubscriptionState(id: "b", nodes: 0, error: "parse"))
        let unknown = SubscriptionRow.make(subscription: .init(id: "c", name: "新订阅"), state: nil)
        XCTAssertEqual(SubscriptionRow.overviewRows([withUsage, trial, unknown]).map(\.id), ["a"])
        XCTAssertEqual(SubscriptionRow.overviewRows([trial]), [])
    }

    func testSubscriptionMetadataUsesSafeSourceAndTheDefaultInterval() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let row = SubscriptionRow.make(subscription: .init(id: "ab12", name: "极光云", interval: 0),
                                       state: .init(id: "ab12", nodes: 7, updatedAt: Int64(now.timeIntervalSince1970 * 1000)),
                                       sourceHost: SubscriptionEdit.sourceHost(address), now: now)
        XCTAssertEqual(row.tooltip, "7 个节点\n来源 sub.example.com")
        XCTAssertEqual(row.updated, "刚刚更新")
        XCTAssertFalse(String(describing: row).contains(token))
        XCTAssertFalse(String(describing: row).contains("api/v1/link"))
    }

    func testNodeServersCarryHostAndPortOnly() throws {
        let json = """
        [{"id":"ab12","nodes":3,"nodeList":[
          {"name":"a","type":"vless","server":"hk.example.com:443"},
          {"name":"b","type":"ss","server":"https://user:pw@evil.example.com/path?token=\(token)"},
          {"name":"c","type":"trojan"}]}]
        """
        let states = try JSONDecoder().decode([SubscriptionState].self, from: Data(json.utf8))
        let report = CoreStatusReport(running: true, subscriptions: states)
        XCTAssertEqual(report.subscriptions[0].nodeList.map(\.server), ["hk.example.com:443", nil, nil])
        let subs: [RoutingProfile.Subscription] = [.init(id: "ab12", name: "极光云")]
        let sections = SubscriptionNodeSection.sections(subscriptions: subs, states: ["ab12": report.subscriptions[0]])
        XCTAssertEqual(sections[0].nodes.map(\.hostPort), ["hk.example.com:443", "", ""])
    }

    // MARK: Connection facts (NI1)

    func testNodeFactsDecodeWithAndWithoutTheNewFields() throws {
        let json = """
        [{"id":"ab12","nodes":2,"nodeList":[
          {"name":"old","type":"vless","server":"hk.example.com:443"},
          {"name":"new","type":"vless","server":"hk.example.com:443","transport":"tcp","security":"reality","sni":"www.example.com","flow":"xtls-rprx-vision"}]}]
        """
        let states = try JSONDecoder().decode([SubscriptionState].self, from: Data(json.utf8))
        let list = CoreStatusReport(running: true, subscriptions: states).subscriptions[0].nodeList
        XCTAssertEqual([list[0].transport, list[0].security, list[0].sni, list[0].flow], [nil, nil, nil, nil])
        XCTAssertEqual([list[1].transport, list[1].security, list[1].sni, list[1].flow], ["tcp", "reality", "www.example.com", "xtls-rprx-vision"])
        // A state cached before NI1 encodes and decodes unchanged.
        let cached = try JSONDecoder().decode(SubscriptionState.self, from: JSONEncoder().encode(SubscriptionState(id: "ab12", nodes: 1, nodeList: [list[0]])))
        XCTAssertEqual(cached.nodeList, [list[0]])
    }

    func testTheSanitizerDropsConnectionFactsThatAreNotWords() {
        let long = String(repeating: "a", count: 33)
        let state = SubscriptionState(id: "ab12", nodes: 4, nodeList: [
            .init(name: "ok", type: "vless", transport: "ws", security: "tls", sni: "cdn.example.com", flow: "xtls-rprx-vision"),
            .init(name: "long", type: "vless", transport: long, security: long, sni: String(repeating: "a", count: 254), flow: long),
            .init(name: "url", type: "vless", transport: "ws/path", security: "tls?x=1", sni: "user@example.com", flow: "a b"),
            .init(name: "blank", type: "vless", transport: "", security: "tls#x", sni: "", flow: ""),
        ]).sanitized()
        XCTAssertEqual(state.nodeList[0], .init(name: "ok", type: "vless", transport: "ws", security: "tls", sni: "cdn.example.com", flow: "xtls-rprx-vision"))
        for node in state.nodeList.dropFirst() {
            XCTAssertEqual([node.transport, node.security, node.sni, node.flow], [nil, nil, nil, nil], node.name)
        }
        XCTAssertEqual(SubscriptionState.Node(name: "n", type: "ss", sni: String(repeating: "a", count: 253)).sni?.count, 253)
    }

    /// The inspector words a subscription node's facts with the labels a manual node gets from its link.
    func testSubscriptionFactsUseTheManualInspectorsLabels() {
        let manual = NodeList(text: NodeFixtures.all.joined(separator: "\n")).nodes
        let state = SubscriptionState(id: "ab12", nodes: 3, nodeList: [
            .init(name: "香港 Reality", type: "vless", server: "hk.example.com:443", transport: "tcp", security: "reality", sni: "www.example.com", flow: "xtls-rprx-vision"),
            .init(name: "日本 Hysteria2", type: "hysteria2", server: "jp.example.com:443", transport: "quic", security: "tls", sni: "jp.example.com"),
            .init(name: "美国 SS", type: "ss", server: "us.example.com:8388", security: "none"),
            .init(name: "VMess 示例", type: "vmess", server: "vm.example.com:443", transport: "ws", security: "tls", sni: "vm.example.com"),
        ])
        let nodes = SubscriptionNodeSection.sections(subscriptions: [.init(id: "ab12", name: "极光云")], states: ["ab12": state])[0].nodes
        for (shown, link) in zip(nodes, [manual[0], manual[1], manual[2], manual[6]]) {
            XCTAssertEqual(shown.transport, link.transport, shown.name)
            XCTAssertEqual(shown.security, link.security, shown.name)
            XCTAssertEqual(shown.sni, link.sni, shown.name)
            XCTAssertEqual(shown.flow, link.flow, shown.name)
            XCTAssertEqual(shown.server, link.server, shown.name)
            XCTAssertEqual(shown.port, link.port, shown.name)
        }
        // A state cached before NI1 shows what it has.
        let old = SubscriptionNodeSection.sections(subscriptions: [.init(id: "ab12", name: "x")],
                                                   states: ["ab12": .init(id: "ab12", nodes: 1, nodeList: [.init(name: "a", type: "vless", server: "[2001:db8::1]:443")])])[0].nodes[0]
        XCTAssertEqual([old.transport, old.security, old.sni, old.flow], [nil, nil, nil, nil])
        XCTAssertEqual(old.server, "2001:db8::1")
        XCTAssertEqual(old.port, 443)
        XCTAssertEqual(NodeConnectionFacts.transportLabel(reported: "grpc"), "gRPC")
        XCTAssertNil(NodeConnectionFacts.securityLabel(reported: "none"))
    }

    func testSubscriptionProtocolLabelSaysRealityLikeAManualNode() {
        let manual = NodeList(text: NodeFixtures.all.joined(separator: "\n")).nodes[0]
        let state = SubscriptionState(id: "ab12", nodes: 2, nodeList: [
            .init(name: "r", type: "vless", server: "h.example.com:443", transport: "tcp", security: "reality"),
            .init(name: "p", type: "vless", server: "h.example.com:443", transport: "tcp", security: "none"),
        ])
        let nodes = SubscriptionNodeSection.sections(subscriptions: [.init(id: "ab12", name: "x")], states: ["ab12": state])[0].nodes
        XCTAssertEqual(nodes[0].protocolLabel, manual.protocolLabel)
        XCTAssertEqual(nodes[0].protocolLabel, "VLESS Reality")
        XCTAssertEqual(nodes[0].inspectorProtocol, manual.inspectorProtocol)
        XCTAssertEqual(nodes[0].inspectorProtocol, "VLESS")
        XCTAssertEqual(nodes[1].protocolLabel, "VLESS")
    }

    func testTheServerNameIsShownOnlyWhenItDiffersFromTheServer() {
        XCTAssertTrue(NodeConnectionFacts.showsSNI("www.example.com", server: "hk.example.com"))
        XCTAssertFalse(NodeConnectionFacts.showsSNI("HK.example.com", server: "hk.example.com"))
        XCTAssertFalse(NodeConnectionFacts.showsSNI(nil, server: "hk.example.com"))
        XCTAssertFalse(NodeConnectionFacts.showsSNI("", server: "hk.example.com"))
    }

    func testTableRowOrderCountsGroupRows() {
        // Beside subscriptions: a header for the manual nodes, one per subscription.
        let manual = ["m1", "m2"], sections = [["a1", "a2"], [], ["b1"]]
        XCTAssertEqual(TableRowOrder.index(of: "m1", manual: manual, sections: sections), 1)
        XCTAssertEqual(TableRowOrder.index(of: "a1", manual: manual, sections: sections), 4)
        XCTAssertEqual(TableRowOrder.index(of: "b1", manual: manual, sections: sections), 7)
        XCTAssertEqual(TableRowOrder.index(of: "a1", manual: [], sections: sections), 1)
        XCTAssertEqual(TableRowOrder.index(of: "m2", manual: manual, sections: []), 1, "no headers without a subscription")
        XCTAssertNil(TableRowOrder.index(of: "zz", manual: manual, sections: sections))
    }

    // MARK: Failure text and the extension's side

    func testFailureTextKeepsOnlyCanonicalReasons() {
        let raw = "subscription ab12: the server answered 403 Forbidden for https://sub.example.com/x?token=\(token)"
        let redacted = SubscriptionFailure.redacted(raw)
        XCTAssertEqual(redacted, "subscription ab12: the server answered 403")
        XCTAssertFalse(redacted?.contains(token) ?? true)
        XCTAssertEqual(SubscriptionFailure.redacted("subscription ab12: vless://uuid@host:443 broke something"),
                       "subscription ab12: the subscription could not be fetched", "an unknown reason is replaced, not passed on")
        XCTAssertNil(SubscriptionFailure.redacted("rule on line 3 is invalid"))
        XCTAssertEqual(SubscriptionFailure.redacted("subscription ab12 has an invalid URL"), "subscription ab12: the subscription has an invalid URL")
        XCTAssertEqual(SubscriptionFailure.localized("已保存，但没有生效：subscription ab12: the download timed out", names: ["ab12": "极光云"]),
                       "已保存，但没有生效：订阅「极光云」：下载超时")
        XCTAssertEqual(SubscriptionFailure.text(kind: "parse", reason: nil), "无法解析")
        XCTAssertEqual(SubscriptionFailure.text(kind: "parse", reason: "the subscription has no usable proxies (3 entries skipped)"), "没有可用节点")
    }

    func testStatusReportSanitizesSubscriptions() throws {
        XCTAssertFalse(SubscriptionFailure.isValidID("bad id!"))
        let json = """
        [
          {"id":"ab12","nodes":2,"used":5,"total":10,"updatedAt":1700000000000,"error":"download","reason":"the server answered 502 https://x.example.com/?t=\(token)",
           "nodeList":[{"name":"香港 01","type":"vless"},{"name":"日本 01","type":"hysteria2"}]},
          {"id":"cd34","nodes":0,"error":"<script>","reason":"secret text"}]
        """
        let states = try JSONDecoder().decode([SubscriptionState].self, from: Data(json.utf8))
        let report = CoreStatusReport(running: true, subscriptions: states)
        XCTAssertEqual(report.subscriptions.map(\.id), ["ab12", "cd34"])
        XCTAssertEqual(report.subscriptions[0].reason, "the server answered 502")
        XCTAssertEqual(report.subscriptions[0].nodeList.map(\.name), ["香港 01", "日本 01"])
        XCTAssertNil(report.subscriptions[1].error, "an error kind the core does not define is dropped")
        XCTAssertNil(report.subscriptions[1].reason)
        let state = RoutingState(policies: [], coreRunning: true)
        let status = ProviderMessageHandler.status(of: state, core: report)
        XCTAssertEqual(status.subscriptions?.count, 2)
        let encoded = String(decoding: try JSONEncoder().encode(status), as: UTF8.self)
        XCTAssertFalse(encoded.contains(token))
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: true)).subscriptions)
        XCTAssertNil(ProviderMessageHandler.status(of: RoutingState(policies: [], coreRunning: false),
                                                   core: CoreStatusReport(running: false, subscriptions: report.subscriptions)).subscriptions)
    }

    private func reply(_ message: ProviderMessage, state: RoutingState, refresh: (String) throws -> Void) -> ProviderReply {
        ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: state, reload: { _ in [] }, refreshSubscription: refresh)
    }

    private struct CoreFailure: LocalizedError { var errorDescription: String? }

    func testRefreshMessageRunsTheCoreAndReportsOnlyTheCanonicalReason() {
        let state = RoutingState(policies: [], coreRunning: true)
        nonisolated(unsafe) var asked: String?
        XCTAssertTrue(reply(.refreshSubscription(id: "ab12"), state: state, refresh: { asked = $0 }).ok)
        XCTAssertEqual(asked, "ab12")

        let failed = reply(.refreshSubscription(id: "ab12"), state: state, refresh: {
            throw CoreFailure(errorDescription: "subscription \($0): the download timed out (https://sub.example.com/x?token=\(token))")
        })
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.error, "subscription ab12: the download timed out")
        XCTAssertFalse(String(decoding: ProviderMessageHandler.encode(failed), as: UTF8.self).contains(token))

        let odd = reply(.refreshSubscription(id: "ab12"), state: state, refresh: { _ in throw CoreFailure(errorDescription: "boom \(self.token)") })
        XCTAssertEqual(odd.error, "subscription ab12: the subscription could not be fetched")

        nonisolated(unsafe) var called = false
        XCTAssertFalse(reply(.refreshSubscription(id: "../x"), state: state, refresh: { _ in called = true }).ok)
        XCTAssertFalse(reply(.refreshSubscription(id: "ab12"), state: RoutingState(policies: [], coreRunning: false), refresh: { _ in called = true }).ok)
        XCTAssertFalse(called)
    }

    func testAFailedAddReachesTheAppAsACanonicalSubscriptionReason() {
        let state = RoutingState(policies: [], coreRunning: true)
        let message = ProviderMessage.applyConfiguration(shareLinks: "l", rules: "MATCH,DIRECT", profile: "{\"version\":1}", appPolicies: [],
                                                         secretURLs: ["ab12": address])
        let failed = ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: state, reload: { _ in [] },
                                                    apply: { _, _, _ in throw CoreFailure(errorDescription: "subscription ab12: the server answered 403") })
        XCTAssertEqual(failed.error, "subscription ab12: the server answered 403")
        let leaky = ProviderMessageHandler.process(try! JSONEncoder().encode(message), state: state, reload: { _ in [] },
                                                   apply: { _, _, _ in throw CoreFailure(errorDescription: "download \(self.address) failed") })
        XCTAssertEqual(leaky.error, "配置未能应用")
    }

    func testRefreshAndStatusMessagesRoundTrip() throws {
        let data = try ProviderExchange.refreshRequest(id: "ab12")
        guard case let .refreshSubscription(id) = try JSONDecoder().decode(ProviderMessage.self, from: data) else { return XCTFail("wrong case") }
        XCTAssertEqual(id, "ab12")
        let status = ExtensionRuntimeStatus(coreRunning: true, paused: false, subscriptions: [SubscriptionState(id: "ab12", nodes: 1)])
        XCTAssertEqual(try JSONDecoder().decode(ExtensionRuntimeStatus.self, from: JSONEncoder().encode(status)), status)
        // A status from an extension that predates the field decodes with none.
        let old = #"{"coreRunning":true,"paused":false,"missingTargets":[]}"#
        XCTAssertNil(try JSONDecoder().decode(ExtensionRuntimeStatus.self, from: Data(old.utf8)).subscriptions)
    }

    // MARK: Diagnostics

    func testDiagnosticsNeverHoldTheURLsOrTheSubscriptionNodeList() {
        var config = configuration(subscriptions: [.init(id: "ab12", name: "极光云")])
        config.secretURLs = ["ab12": address]
        let runtime = ExtensionRuntimeStatus(coreRunning: true, paused: false, subscriptions: [
            SubscriptionState(id: "ab12", nodes: 1, error: "download", reason: "the server answered 403", nodeList: [.init(name: "香港 01", type: "vless")])])
        let input = DiagnosticsBundle.Input(
            appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26", extensionState: .activated, proxyStatus: "运行中",
            routingPaused: false, runtime: runtime, rules: config.rules, profile: config.profile, shareLinks: config.shareLinks)
        let text = DiagnosticsBundle.entries(for: input).map { String(decoding: $0.data, as: UTF8.self) }.joined(separator: "\n")
            + String(decoding: DiagnosticsBundle.zip(for: input), as: UTF8.self)
        for secret in [token, "sub.example.com", "secretURLs", "api/v1/link"] {
            XCTAssertFalse(text.contains(secret), "\(secret) must not be in the diagnostics bundle")
        }
    }
}

private extension Result {
    var failureText: String? {
        guard case let .failure(error) = self else { return nil }
        if let refusal = error as? NodeEdit.DeleteRefusal { return refusal.text }
        return "\(error)"
    }
}
