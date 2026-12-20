import XCTest

@MainActor
final class RouteModuleTests: XCTestCase {
    private let basic = "#!name=测试\n[Rule]\nDOMAIN,api.example.test,REJECT"
    private let remote = "https://example.test/list?key=private-value"

    private func config() -> ProxyConfiguration {
        var value = ProxyConfiguration(providerConfiguration: nil)
        value.shareLinks = "socks5://127.0.0.1:1#Test"
        value.rules = "# untouched\nMATCH,DIRECT"
        value.modules = [RouteModule(enabled: true, text: basic)]
        return value
    }

    func testParserKeepsLineNumbersAndNormalizesInput() {
        let text = "\u{feff}#!name = 测试\r\n#!desc=分流\r\n[Rule]\r\n\r\n# note\r\n domain , API.Example.test , DIRECT\r\nIP-CIDR6,2001:db8::/32,PROXY,no-resolve"
        let parsed = RouteModule.parse(text)
        XCTAssertEqual(parsed.problems, [])
        XCTAssertEqual(parsed.name, "测试")
        XCTAssertEqual(parsed.rules.map(\.line), [6, 7])
        XCTAssertEqual(parsed.rules.first?.value, "api.example.test")
        XCTAssertEqual(parsed.rules.last?.noResolve, true)
        XCTAssertEqual(parsed.targets, ["PROXY"])
    }

    func testNoPartialApplicationOrPolicyInjection() {
        for invalid in ["[Script]", "[MITM]", "[Panel]", "[URL Rewrite]", "[Proxy]", "FINAL,DIRECT", "MATCH,DIRECT",
                        "DOMAIN,example.test,DIRECT,ignored", "IP-CIDR,1.2.3.4/33,DIRECT", "DOMAIN,*.test,DIRECT",
                        "DOMAIN,example.test,{{{group}}}", "RULE-SET,http://example.test/list,DIRECT",
                        "#!system=ios", "#!requires=foo", "IN-USER,app,DIRECT"] {
            var c = config()
            c.modules[0].text += "\n" + invalid
            XCTAssertNotNil(c.moduleProjection.problem, invalid)
            XCTAssertEqual(c.runtimeCopy.rules, "MATCH,REJECT")
        }
        var safe = config()
        safe.modules[0].text += "\n" + RoutingRules.policyHeader
        XCTAssertFalse(safe.runtimeCopy.rules.contains(RoutingRules.policyHeader))
    }

    func testBindingAndGroupRemoval() {
        var c = config()
        c.modules[0].text = "[Rule]\nDOMAIN-SUFFIX,example.test,PROXY"
        XCTAssertNotNil(c.moduleProjection.problem)
        c.modules[0].bindings["PROXY"] = "工作"
        c.profile = RoutingProfile(groups: [.init(name: "工作", type: .select)])
        XCTAssertNil(c.moduleProjection.problem)
        XCTAssertTrue(c.runtimeCopy.rules.contains("DOMAIN-SUFFIX,example.test,工作"))
        c.profile?.groups.removeAll()
        XCTAssertNotNil(c.moduleProjection.problem)
    }

    func testOrderingDisableAndPolicyPrecedence() {
        var c = config()
        c.modules.append(RouteModule(enabled: true, text: basic.replacingOccurrences(of: "REJECT", with: "DIRECT")))
        let active = c.runtimeCopy.rules
        XCTAssertLessThan(active.range(of: ",REJECT")!.lowerBound, active.range(of: ",DIRECT")!.lowerBound)
        c.modules.reverse()
        XCTAssertTrue(c.runtimeCopy.rules.split(separator: "\n")[1].hasSuffix(",DIRECT"))
        let policy = AppPolicy(match: .executable(path: "/test"), displayName: "Test", action: .block)
        let composed = RoutingRules.compose(policies: [policy], userRules: active)
        XCTAssertTrue(composed.hasPrefix(RoutingRules.policyHeader))
        XCTAssertEqual(RoutingRules.compose(policies: [], userRules: active, mode: .direct), OutboundMode.direct.rules(stored: c.rules))
        XCTAssertFalse(RoutingRules.compose(policies: [], userRules: active, mode: .global).contains("example.test"))
        c.modules[0].enabled = false
        c.modules[1].enabled = false
        XCTAssertEqual(c.runtimeCopy.rules, c.rules)
    }

    func testProviderColdStartRetryAndSourceLabel() throws {
        let c = config()
        let stored = c.providerConfiguration
        let loaded = ProxyConfiguration(providerConfiguration: stored)
        XCTAssertEqual(loaded, c)
        let start = try CoreStartSettings(providerConfiguration: stored)
        XCTAssertEqual(start.rules, c.runtimeCopy.rules)
        XCTAssertEqual(loaded.runtimeCopy.rules, start.rules)
        let request = try JSONDecoder().decode(ProviderMessage.self, from: ProviderExchange.retryRequest(configuration: c))
        guard case let .retryCore(retry) = request else { return XCTFail("retry expected") }
        XCTAssertEqual(retry.rules, start.rules)
        let marker = c.modules[0].id.uuidString + ":3"
        let report = try JSONDecoder().decode(CorePreviewReport.self, from: Data("{\"moduleSource\":\"\(marker)\"}".utf8))
        XCTAssertEqual(c.moduleLabel(for: report.moduleSource), "测试 · 第 3 行")
        XCTAssertNil(c.moduleLabel(for: "broken"))
    }

    func testRemoteDependenciesNamespacedAndKeptOutOfRuleText() throws {
        var c = config()
        let text = "[Rule]\nRULE-SET,\(remote),REJECT\nRULE-SET,\(remote),DIRECT,no-resolve"
        c.modules = [RouteModule(enabled: true, text: text), RouteModule(enabled: true, text: text)]
        let runtime = c.runtimeCopy
        XCTAssertNil(c.moduleProjection.problem)
        XCTAssertEqual(runtime.secretURLs.count, 2)
        XCTAssertFalse(runtime.rules.contains("private-value"))
        XCTAssertFalse(RoutingProfileCoding.encode(try XCTUnwrap(runtime.profile)).contains("private-value"))
        let settings = try CoreStartSettings(providerConfiguration: c.providerConfiguration)
        XCTAssertEqual(settings.secretURLs, runtime.secretURLs)
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: c.providerConfiguration), c)
        c.modules.removeAll()
        XCTAssertEqual(c.runtimeCopy.secretURLs, [:])
    }

    func testRejectedUpdateAndOfflineRollback() async throws {
        let c = config()
        var next = c
        next.modules[0].text += "\nDOMAIN,new.test,DIRECT"
        let refused = try await ConfigurationCommit.run(next, replacing: c, apply: { _ in .refused("失败") },
            persist: { _ in XCTFail("must not store") }, undo: { _ in XCTFail() })
        XCTAssertEqual(refused, .refused("失败"))
        let offline = try await ConfigurationCommit.run(next, replacing: c, apply: { _ in .notApplied },
            persist: { _ in }, undo: { _ in XCTFail() })
        guard case let .committed(saved, _) = offline else { return XCTFail() }
        let loaded = ProxyConfiguration(providerConfiguration: saved.providerConfiguration)
        XCTAssertEqual(loaded.lastGood, c.snapshot)
        XCTAssertEqual(ConfigurationCommit.fallback(from: loaded, coreError: "第 2 行规则无效"), c)
    }

    func testDuplicatePredicatesAndErrorLineMapping() {
        let c = config()
        let other = RouteModule(text: basic)
        XCTAssertEqual(RouteModule.overlap(in: RouteModule.parse(other.text), excluding: other.id, modules: c.modules, base: c.rules), 1)
        XCTAssertEqual(c.moduleAdjustedError("第 2 行规则无效"), "模块「测试」第 3 行无效")
        XCTAssertEqual(c.moduleAdjustedError("第 4 行规则无效"), "第 2 行规则无效")
    }

    func testRevisionAndSourceLimits() throws {
        var item = RouteModule(text: basic, url: remote)
        item.previous = item.revision
        item.text = basic + "\nDOMAIN,other.test,DIRECT"
        item.restorePrevious()
        XCTAssertEqual(item.text, basic)
        XCTAssertTrue(item.previous?.text.contains("other.test") == true)
        XCTAssertNil(RouteModule.address("http://example.test/"))
        XCTAssertNil(RouteModule.address("https://user:password@example.test/"))
        XCTAssertThrowsError(try ModuleDownload.decode(Data(repeating: 65, count: RouteModule.byteLimit + 1)))
        XCTAssertThrowsError(try ModuleDownload.decode(Data([255])))
        XCTAssertEqual(try ModuleDownload.decode(Data(basic.utf8)), basic)
    }

    func testBackupUsesSecretStore() throws {
        final class Store: SecretStore {
            var text: String?
            func read() throws -> String? { text }
            func write(_ value: String?) throws { text = value }
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("configuration.json")
        var c = config()
        c.modules[0].url = remote
        let backup = ConfigurationBackup(fileURL: url, secrets: Store(), urlSecrets: Store())
        try backup.save(c)
        XCTAssertFalse(try String(contentsOf: url, encoding: .utf8).contains("private-value"))
        XCTAssertEqual(try backup.load(), c)
    }
}
