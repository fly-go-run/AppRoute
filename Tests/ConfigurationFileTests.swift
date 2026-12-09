import XCTest

/// MIG1: the `.approute` file, its encryption, and what an import builds from it.
@MainActor
final class ConfigurationFileTests: XCTestCase {
    private let date = Date(timeIntervalSince1970: 1_791_000_000)
    private let link = "vless://11111111-2222-3333-4444-555555555555@secret-host.example.com:443#HK"
    private let token = "tok3n-abcdef-123456"

    private func sample() -> ProxyConfiguration {
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.shareLinks = "\(link)\ntrojan://pw@jp.example.com:443#JP"
        var profile = RoutingProfile(groups: [.init(name: "流媒体", type: .select, members: ["节点选择", "DIRECT"])],
                                     subscriptions: [.init(id: "s1", name: "机场", interval: 43200)],
                                     localSources: [.init(id: "l1", name: "clash.yaml")],
                                     tailscale: .init(enabled: true, hostname: "old-mac"))
        profile.chains = [.init(node: "HK", via: "自动选择")]
        config.profile = profile
        config.rules = "DOMAIN,a.example,流媒体\nDOMAIN-SUFFIX,b.example,DIRECT\n# note\n\n" + CoreDefaults.rulesTemplate
        config.policies = [
            AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/Example.app"), displayName: "Example",
                      action: .proxy(target: "流媒体"), strict: true),
            AppPolicy(match: .executable(path: "/usr/local/bin/tool"), displayName: "tool", action: .block),
        ]
        config.outboundMode = .global
        config.enhancedMode = true
        config.secretURLs = ["s1": "https://sub.example.com/api?token=\(token)"]
        config.localSources = ["l1": "proxies:\n  - {name: x, type: ss, password: hunter2}"]
        config.controllerSecret = "controller-secret"
        config.pendingSelections = ["流媒体": "DIRECT"]
        return config
    }

    private func document(secrets: Bool = true, from config: ProxyConfiguration? = nil) -> ConfigurationDocument {
        .make(from: config ?? sample(), enhancedMode: true, menuBarGroups: ["流媒体"], includeSecrets: secrets, date: date, appVersion: "0.1.0")
    }

    // MARK: Document

    func testPlainFileRoundTripsWithoutSecrets() throws {
        let doc = document(secrets: false)
        let data = try ConfigurationFile.encode(doc, password: nil)
        let text = String(decoding: data, as: UTF8.self)
        for secret in [link, token, "hunter2", "sub.example.com", "controller-secret"] {
            XCTAssertFalse(text.contains(secret), "\(secret) must not be in a file without secrets")
        }
        XCTAssertEqual(try ConfigurationFile.open(data), .document(doc))
        XCTAssertNil(doc.shareLinks)
        XCTAssertNil(doc.subscriptionURLs)
        XCTAssertNil(doc.localSources)
        XCTAssertNil(doc.profile?.tailscale, "Tailscale is signed in again on the new Mac")
        XCTAssertEqual(doc.profile?.subscriptions.map(\.name), ["机场"], "names and settings are exported, addresses are not")
    }

    func testDocumentCarriesPoliciesModesAndMenuBarGroups() throws {
        let doc = document()
        let back = try XCTUnwrap(try? ConfigurationFile.open(ConfigurationFile.encode(doc, password: "pw", rounds: 120_000)))
        guard case .locked(let envelope) = back else { return XCTFail("a file with secrets is encrypted") }
        let opened = try ConfigurationFile.unlock(envelope, password: "pw")
        XCTAssertEqual(opened, doc)
        XCTAssertEqual(opened.appPolicies.count, 2)
        XCTAssertTrue(opened.appPolicies[0].strict)
        XCTAssertEqual(opened.outboundMode, .global)
        XCTAssertTrue(opened.enhancedMode)
        XCTAssertEqual(opened.menuBarGroups, ["流媒体"])
    }

    func testExportReadsTheEnhancedSwitchNotTheStaleStoredFlag() throws {
        let defaults = isolatedDefaults()
        var stored = sample()
        stored.enhancedMode = false
        // The switch is turned on while stopped: the stored configuration has not been saved since.
        defaults.set(true, forKey: EnhancedModeSwitch.defaultsKey)
        var doc = ConfigurationDocument.make(from: stored, enhancedMode: EnhancedModeSwitch.isOn(defaults), menuBarGroups: nil,
                                             includeSecrets: false, date: date, appVersion: "0.1.0")
        XCTAssertTrue(doc.enhancedMode)
        defaults.set(false, forKey: EnhancedModeSwitch.defaultsKey)
        stored.enhancedMode = true
        doc = ConfigurationDocument.make(from: stored, enhancedMode: EnhancedModeSwitch.isOn(defaults), menuBarGroups: nil,
                                         includeSecrets: false, date: date, appVersion: "0.1.0")
        XCTAssertFalse(doc.enhancedMode)
    }

    func testDocumentPrintsNothing() {
        let doc = document()
        XCTAssertFalse("\(doc)".contains(link))
        XCTAssertFalse(String(reflecting: doc).contains(token))
    }

    // MARK: Encryption

    func testEncryptedFileHoldsNoLinkAddressOrTokenInClear() throws {
        let data = try ConfigurationFile.encode(document(), password: "correct horse")
        let text = String(decoding: data, as: UTF8.self)
        for secret in [link, "secret-host", token, "hunter2", "sub.example.com", "vless://", "https://", "流媒体"] {
            XCTAssertFalse(text.contains(secret), "\(secret) is readable in the encrypted file")
        }
        let header = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        XCTAssertEqual(header?["format"] as? String, ConfigurationFile.encryptedFormat)
        XCTAssertGreaterThanOrEqual(header?["rounds"] as? Int ?? 0, 600_000)
        XCTAssertEqual(Data(base64Encoded: header?["salt"] as? String ?? "")?.count, 16)
    }

    func testEncryptionRoundTripWrongPasswordThenRightOne() throws {
        let doc = document()
        let data = try ConfigurationFile.encode(doc, password: "correct horse")
        guard case .locked(let envelope) = try ConfigurationFile.open(data) else { return XCTFail("not locked") }
        XCTAssertThrowsError(try ConfigurationFile.unlock(envelope, password: "wrong")) {
            XCTAssertEqual($0 as? ConfigurationFile.Failure, .wrongPassword)
            XCTAssertEqual(($0 as? ConfigurationFile.Failure)?.errorDescription, "密码不对")
        }
        // The same envelope opens with the right one afterwards.
        XCTAssertEqual(try ConfigurationFile.unlock(envelope, password: "correct horse"), doc)
    }

    func testEachFileGetsItsOwnSaltAndNonce() throws {
        let one = try ConfigurationFile.encode(document(), password: "pw", rounds: 120_000)
        let two = try ConfigurationFile.encode(document(), password: "pw", rounds: 120_000)
        XCTAssertNotEqual(one, two)
    }

    func testPasswordsAreComparedAfterUnicodeNormalisation() throws {
        let composed = "caf\u{00E9}"
        let decomposed = "cafe\u{0301}"
        let data = try ConfigurationFile.encode(document(), password: composed, rounds: 120_000)
        guard case .locked(let envelope) = try ConfigurationFile.open(data) else { return XCTFail("not locked") }
        XCTAssertNoThrow(try ConfigurationFile.unlock(envelope, password: decomposed))
    }

    func testAChangedHeaderIsNotQuietlyAccepted() throws {
        let data = try ConfigurationFile.encode(document(), password: "pw", rounds: 120_000)
        guard case .locked(var envelope) = try ConfigurationFile.open(data) else { return XCTFail("not locked") }
        envelope.rounds = 120_001
        XCTAssertThrowsError(try ConfigurationFile.unlock(envelope, password: "pw"))
    }

    func testSecretsNeedAPasswordAndAFileWithoutSecretsNeedsNone() {
        XCTAssertThrowsError(try ConfigurationFile.encode(document(), password: nil)) {
            XCTAssertEqual($0 as? ConfigurationFile.Failure, .passwordRequired)
        }
        XCTAssertThrowsError(try ConfigurationFile.encode(document(), password: ""))
        XCTAssertNoThrow(try ConfigurationFile.encode(document(secrets: false), password: nil))
    }

    func testARoundsDemandOutsideTheAcceptedRangeIsRefusedBeforeAnyWork() throws {
        let data = try ConfigurationFile.encode(document(), password: "pw", rounds: 120_000)
        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        for rounds in [1, 50_000_000_000] {
            object["rounds"] = rounds
            let edited = try JSONSerialization.data(withJSONObject: object)
            XCTAssertThrowsError(try ConfigurationFile.open(edited)) { XCTAssertEqual($0 as? ConfigurationFile.Failure, .unreadable) }
        }
    }

    // MARK: Versions and damage

    func testUnknownKeysAreIgnoredAndMissingOnesTakeTheirDefaults() throws {
        let json = """
        {"format":"approute-configuration","version":1,"rules":"MATCH,DIRECT","futureThing":{"a":1},"profile":null,
         "includesSecrets":false}
        """
        guard case .document(let doc) = try ConfigurationFile.open(Data(json.utf8)) else { return XCTFail("not a document") }
        XCTAssertEqual(doc.rules, "MATCH,DIRECT")
        XCTAssertEqual(doc.appPolicies, [])
        XCTAssertEqual(doc.outboundMode, .rule)
        XCTAssertFalse(doc.enhancedMode)
        XCTAssertNil(doc.menuBarGroups)
    }

    func testANewerMajorVersionIsRefusedWithItsMessage() {
        for format in [ConfigurationFile.plainFormat, ConfigurationFile.encryptedFormat] {
            let json = #"{"format":"\#(format)","version":2,"rules":"MATCH,DIRECT"}"#
            XCTAssertThrowsError(try ConfigurationFile.open(Data(json.utf8))) {
                XCTAssertEqual($0 as? ConfigurationFile.Failure, .newer)
                XCTAssertEqual($0.localizedDescription, "此文件来自更新的 AppRoute")
            }
        }
    }

    func testANewerProfileVersionIsRefused() throws {
        var doc = document(secrets: false)
        doc.profile?.version = RoutingProfile.currentVersion + 1
        XCTAssertThrowsError(try ConfigurationFile.open(ConfigurationFile.encode(doc, password: nil))) {
            XCTAssertEqual($0 as? ConfigurationFile.Failure, .newer)
        }
    }

    func testFilesThatAreNotConfigurationsAreUnreadable() {
        for text in ["", "hello", "{}", #"{"format":"other","version":1}"#, #"{"format":"approute-configuration","version":1}"#,
                     "[1,2,3]"] {
            XCTAssertThrowsError(try ConfigurationFile.open(Data(text.utf8)), text) {
                XCTAssertEqual($0 as? ConfigurationFile.Failure, .unreadable)
                XCTAssertEqual($0.localizedDescription, "无法读取此文件")
            }
        }
        XCTAssertThrowsError(try ConfigurationFile.open(Data(count: ConfigurationFile.maxBytes + 1)))
    }

    func testExportPasswordNeedsEightCharactersAndAMatch() {
        XCTAssertEqual(ConfigurationFile.passwordProblem("", confirmation: ""), "需要设置密码")
        XCTAssertEqual(ConfigurationFile.passwordProblem("short", confirmation: "short"), "密码至少 8 个字符")
        XCTAssertEqual(ConfigurationFile.passwordProblem("long enough", confirmation: "long enough!"), "两次输入的密码不一致")
        XCTAssertNil(ConfigurationFile.passwordProblem("long enough", confirmation: "long enough"))
        XCTAssertNil(ConfigurationFile.passwordProblem("密码密码密码密码", confirmation: "密码密码密码密码"), "characters, not bytes")
    }

    func testFileNameCarriesTheDateAndTheExtension() {
        XCTAssertTrue(ConfigurationFile.fileName(date: date).hasSuffix(".approute"))
        XCTAssertTrue(ConfigurationFile.fileName(date: date).hasPrefix("AppRoute 配置 20"))
    }

    // MARK: What an import builds

    func testImportWithSecretsReplacesNodesSubscriptionsAndKeepsThisMacsController() throws {
        var other = ProxyConfiguration(providerConfiguration: nil)
        other.shareLinks = "trojan://x@other.example.com:443#Other"
        other.profile = RoutingProfile(subscriptions: [.init(id: "z9", name: "旧订阅")], tailscale: .init(enabled: true, hostname: "new-mac"))
        other.secretURLs = ["z9": "https://old.example.com/?token=old"]
        other.controllerSecret = "this-macs-secret"
        other.pendingSelections = ["x": "y"]
        let candidate = document().candidate(replacing: other)
        let exported = sample()
        XCTAssertEqual(candidate.shareLinks, exported.shareLinks)
        XCTAssertEqual(candidate.secretURLs, exported.secretURLs)
        XCTAssertEqual(candidate.localSources, exported.localSources)
        XCTAssertEqual(candidate.profile?.subscriptions, exported.profile?.subscriptions)
        XCTAssertEqual(candidate.profile?.groups, exported.profile?.groups)
        XCTAssertEqual(candidate.profile?.chains, exported.profile?.chains)
        XCTAssertEqual(candidate.profile?.tailscale, .init(enabled: true, hostname: "new-mac"), "Tailscale stays what this Mac has")
        XCTAssertEqual(candidate.rules, exported.rules)
        XCTAssertEqual(candidate.policies, exported.policies)
        XCTAssertEqual(candidate.outboundMode, .global)
        XCTAssertEqual(candidate.controllerSecret, "this-macs-secret")
        XCTAssertEqual(candidate.pendingSelections, ["x": "y"])
    }

    func testImportWithoutSecretsKeepsThisMacsNodesAndSubscriptions() {
        var other = ProxyConfiguration(providerConfiguration: nil)
        other.shareLinks = "trojan://x@other.example.com:443#Other"
        other.profile = RoutingProfile(subscriptions: [.init(id: "z9", name: "旧订阅")], localSources: [.init(id: "l9", name: "mine.yaml")])
        other.secretURLs = ["z9": "https://old.example.com/?token=old"]
        other.localSources = ["l9": "proxies: []"]
        let candidate = document(secrets: false).candidate(replacing: other)
        XCTAssertEqual(candidate.shareLinks, other.shareLinks)
        XCTAssertEqual(candidate.secretURLs, other.secretURLs)
        XCTAssertEqual(candidate.localSources, other.localSources)
        XCTAssertEqual(candidate.profile?.subscriptions.map(\.id), ["z9"])
        XCTAssertEqual(candidate.profile?.localSources.map(\.id), ["l9"])
        XCTAssertEqual(candidate.profile?.groups.map(\.name), ["流媒体"], "the rest of the profile is replaced")
        XCTAssertEqual(candidate.rules, sample().rules)
        XCTAssertEqual(candidate.policies, sample().policies)
    }

    func testAFileWithoutAProfileKeepsThisMacsProfile() {
        var doc = document(secrets: false)
        doc.profile = nil
        let mine = sample()
        XCTAssertEqual(doc.candidate(replacing: mine).profile, mine.profile)
    }

    // MARK: Through the validated commit

    func testAFileWhoseRulesPointAtNothingIsRefusedAndNothingIsStored() async throws {
        var current = ProxyConfiguration(providerConfiguration: nil)
        current.profile = RoutingProfile(groups: [.init(name: "流媒体", type: .select, members: ["节点选择"])])
        current.rules = "MATCH,节点选择"
        var doc = document(secrets: false)
        doc.rules = "DOMAIN,a.example,不存在的组\nMATCH,节点选择"
        doc.profile = current.profile
        let candidate = doc.candidate(replacing: current)
        var persisted = 0
        var coreAsked = 0
        let result = try await ConfigurationCommit.run(candidate, replacing: current,
                                                       apply: { _ in coreAsked += 1; return .applied },
                                                       persist: { _ in persisted += 1 }, undo: { _ in })
        guard case .refused = result else { return XCTFail("a rule with a missing target was accepted") }
        XCTAssertEqual(persisted, 0)
        XCTAssertEqual(coreAsked, 0, "the app's own check stops it before the core is asked")
    }

    func testTheCoresRefusalOfAnImportedFileStoresNothing() async throws {
        let current = sample()
        var doc = document()
        doc.rules = "MATCH,DIRECT"
        var persisted = 0
        let result = try await ConfigurationCommit.run(doc.candidate(replacing: current), replacing: current,
                                                       apply: { _ in .refused("第 1 行规则无效") },
                                                       persist: { _ in persisted += 1 }, undo: { _ in })
        XCTAssertEqual(result, .refused("第 1 行规则无效"))
        XCTAssertEqual(persisted, 0)
    }

    func testAnImportWaitsLongEnoughForDownloadsSoASlowRuleSetIsARefusalNotASave() async throws {
        // The core answers after `download` seconds; a wait shorter than that is "no answer", which is not a verdict.
        func core(download: Double, timeout: Duration) -> ConfigurationCommit.CoreVerdict {
            let limit = Double(timeout.components.seconds)
            return download > limit ? .notApplied : .refused("规则集无法下载")
        }
        XCTAssertEqual(ConfigurationCommit.applyTimeout(isImporting: false, fetchPending: false), .seconds(8))
        XCTAssertGreaterThan(ConfigurationCommit.applyTimeout(isImporting: true, fetchPending: false), .seconds(60))
        let current = sample()
        var doc = document()
        doc.rules = "DOMAIN,a.example,DIRECT\nMATCH,节点选择"
        doc.profile = current.profile
        let candidate = doc.candidate(replacing: current)
        for (importing, expectStored) in [(true, false), (false, true)] {
            let timeout = ConfigurationCommit.applyTimeout(isImporting: importing, fetchPending: false)
            var persisted = 0
            let result = try await ConfigurationCommit.run(candidate, replacing: current,
                                                           apply: { _ in core(download: 20, timeout: timeout) },
                                                           persist: { _ in persisted += 1 }, undo: { _ in })
            XCTAssertEqual(persisted, expectStored ? 1 : 0, importing ? "an import waits and the refusal stops it" : "the short wait stores it")
            if !expectStored { XCTAssertEqual(result, .refused("规则集无法下载")) }
        }
    }

    func testAnImportedPolicyTheCoreCouldNotExpressIsNotSavable() {
        // A strict app whose rule line cannot be written would be left out of the rules: that is a way out to DIRECT.
        var doc = document(secrets: false)
        doc.appPolicies = [AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/Example.app"),
                                     displayName: "Example", action: .proxy(target: "a,b"), strict: true)]
        let candidate = doc.candidate(replacing: sample())
        XCTAssertFalse(PolicyEdit.isSavable(candidate.policies, replacing: sample().policies))
        XCTAssertTrue(PolicyEdit.isSavable(sample().policies, replacing: []))
    }

    func testUndoPutsTheReplacedConfigurationBackThroughTheSameCommit() async throws {
        let before = sample()
        var after = document(secrets: false).candidate(replacing: before)
        after.policies = []
        var stored: [ProxyConfiguration] = []
        _ = try await ConfigurationCommit.run(after, replacing: before, apply: { _ in .applied },
                                              persist: { stored.append($0) }, undo: { _ in })
        let result = try await ConfigurationCommit.run(before, replacing: after, apply: { _ in .applied },
                                                       persist: { stored.append($0) }, undo: { _ in })
        guard case let .committed(restored, _) = result else { return XCTFail("the undo was refused") }
        XCTAssertTrue(ConfigurationReplaceResult.holds(restored, before))
        XCTAssertEqual(restored.policies, before.policies)
    }

    // MARK: Summary

    func testSummaryCountsWithSecrets() {
        let rows = ConfigurationImportSummary.make(document(), currentEnhanced: true).rows
        func value(_ label: String) -> String? { rows.first { $0.label == label }?.value }
        XCTAssertEqual(value("应用策略"), "2")
        XCTAssertEqual(value("节点"), "3", "two share links and one local source")
        XCTAssertEqual(value("订阅"), "1")
        XCTAssertEqual(value("规则"), "自定义 2 条")
        XCTAssertEqual(value("出站模式"), "全局")
        XCTAssertNil(value("增强模式"), "unchanged: no row")
        XCTAssertNil(value("节点和订阅地址"))
    }

    func testSummaryWithoutSecretsSaysTheCurrentOnesStay() {
        let rows = ConfigurationImportSummary.make(document(secrets: false), currentEnhanced: false).rows
        XCTAssertEqual(rows.first { $0.label == "节点和订阅地址" }?.value, "不包含")
        XCTAssertNil(rows.first { $0.label == "节点" })
        XCTAssertNil(rows.first { $0.label == "订阅" })
        XCTAssertEqual(rows.first { $0.label == "增强模式" }?.value, "开", "it would change, and switching restarts")
    }

    func testCustomRuleCountIgnoresCommentsBlanksAndTheDefaultPart() {
        XCTAssertEqual(ConfigurationImportSummary.customRuleCount("# only a note\n\nMATCH,DIRECT"), 1)
        XCTAssertEqual(ConfigurationImportSummary.customRuleCount(CoreDefaults.rulesTemplate), 0)
        XCTAssertEqual(ConfigurationImportSummary.customRuleCount("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,DIRECT\n\n"
                                                                   + CoreDefaults.rulesTemplate), 2)
    }

    func testReplaceResultHoldsComparesWhatAnImportSets() {
        let config = sample()
        var other = config
        XCTAssertTrue(ConfigurationReplaceResult.holds(other, config))
        other.controllerSecret = "different"
        other.lastGood = .init(rules: "x", profile: nil, shareLinks: "")
        XCTAssertTrue(ConfigurationReplaceResult.holds(other, config), "bookkeeping is not the import's")
        other.rules = "MATCH,DIRECT"
        XCTAssertFalse(ConfigurationReplaceResult.holds(other, config))
    }

    // MARK: Rule sets the owner added by address (RS1)

    private let ruleSetAddress = "https://rules.example.com/Surge/Advertising.list?key=rs1-secret-key"

    /// `sample()` with one rule set added the way the sheet adds it.
    private func withUserRuleSet() throws -> ProxyConfiguration {
        let draft = UserRuleSets.Draft(url: ruleSetAddress, name: "Advertising", behavior: .classical, format: .list, target: RoutingRules.reject)
        guard case let .success(config) = UserRuleSets.adding(draft, id: "rs-abc12345", to: sample()) else { throw XCTSkip("refused") }
        return config
    }

    func testAUserRuleSetsAddressRoundTripsWithSecretsAndStaysOutOfTheClear() throws {
        let mine = try withUserRuleSet()
        let doc = document(secrets: true, from: mine)
        let data = try ConfigurationFile.encode(doc, password: "long enough password", rounds: 120_000)
        let text = String(decoding: data, as: UTF8.self)
        for secret in [ruleSetAddress, "rs1-secret-key", "rules.example.com"] { XCTAssertFalse(text.contains(secret), "\(secret) in the clear") }
        guard case let .locked(envelope)? = try? ConfigurationFile.open(data) else { return XCTFail("not encrypted") }
        let opened = try ConfigurationFile.unlock(envelope, password: "long enough password")
        let newMac = ProxyConfiguration(providerConfiguration: nil)
        let candidate = opened.candidate(replacing: newMac)
        XCTAssertEqual(candidate.secretURLs["rs-abc12345"], ruleSetAddress)
        XCTAssertEqual(candidate.profile?.ruleSets.first { $0.name == "Advertising" }?.url, "secret:rs-abc12345")
        XCTAssertEqual(RulesDocument(parsing: candidate.rules).userRuleSetNames, ["Advertising"])
        XCTAssertEqual(UserRuleSets.address(of: "Advertising", in: candidate), ruleSetAddress)
    }

    func testWithoutSecretsAUserRuleSetWithNoAddressHereIsLeftOutWithItsLines() throws {
        let mine = try withUserRuleSet()
        let doc = document(secrets: false, from: mine)
        let text = String(decoding: try ConfigurationFile.encode(doc, password: nil), as: UTF8.self)
        for secret in [ruleSetAddress, "rs1-secret-key", "rules.example.com"] { XCTAssertFalse(text.contains(secret)) }
        XCTAssertTrue(text.contains("rs-abc12345"), "the reference is in the profile, the address is not")

        // A Mac that has no such address: the set and its RULE-SET line are not imported, and nothing dangles.
        let other = sample()
        XCTAssertEqual(doc.ruleSetsWithoutAddress(replacing: other), ["Advertising"])
        let candidate = doc.candidate(replacing: other)
        XCTAssertNil(candidate.profile?.ruleSets.first { $0.name == "Advertising" })
        XCTAssertFalse(candidate.rules.contains("Advertising"))
        XCTAssertEqual(candidate.profile?.ruleSets.count, 0, "the sample profile has no other set")
        XCTAssertNil(ConfigurationCheck.problem(in: candidate, replacing: other), "no rule names a set the profile lacks")
        XCTAssertEqual(candidate.rules, sample().rules, "the rules are what they were without the set")
        XCTAssertEqual(candidate.secretURLs, other.secretURLs, "this Mac's addresses stay")
        let rows = ConfigurationImportSummary.make(doc, currentEnhanced: true, replacing: other).rows
        XCTAssertEqual(rows.first { $0.label == "规则集" }?.value, "1 个不导入")
        XCTAssertNil(ConfigurationImportSummary.make(document(secrets: true, from: mine), currentEnhanced: true, replacing: other).rows.first { $0.label == "规则集" })

        // A Mac that has the address under the same id (the same Mac, importing its own file) keeps the set.
        let same = try withUserRuleSet()
        XCTAssertEqual(doc.ruleSetsWithoutAddress(replacing: same), [])
        let kept = doc.candidate(replacing: same)
        XCTAssertNotNil(kept.profile?.ruleSets.first { $0.name == "Advertising" })
        XCTAssertEqual(UserRuleSets.address(of: "Advertising", in: kept), ruleSetAddress)
    }
}
