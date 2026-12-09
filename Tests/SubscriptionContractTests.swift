import XCTest

/// SUB1-core contract: `RoutingProfile.subscriptions` (no URL in it), the provider configuration's `secretURLs`, and the
/// way they reach the core (start settings, the `applyConfiguration` and `retryCore` messages). The URLs are secrets.
final class SubscriptionContractTests: XCTestCase {
    private let token = "hunter2-sub-token"
    private var urls: [String: String] { ["ab12": "https://sub.example.com/link/xyz?token=\(token)"] }

    private func profile() -> RoutingProfile {
        RoutingProfile(subscriptions: [.init(id: "ab12", name: "Main", interval: 3600), .init(id: "cd34", name: "Backup")])
    }

    private func baseConfig(links: String = "trojan://p@a.example.com:443#A", profile: RoutingProfile? = nil) -> [String: Any] {
        var c: [String: Any] = [CoreConfigurationKey.shareLinks: links, CoreConfigurationKey.controllerSecret: "s3cret"]
        if let profile { c[CoreConfigurationKey.profile] = RoutingProfileCoding.encode(profile) }
        return c
    }

    // MARK: profile

    func testSubscriptionsRoundTripAndAreOmittedWhenEmpty() throws {
        let encoded = RoutingProfileCoding.encode(profile())
        XCTAssertEqual(RoutingProfileCoding.decode(encoded), profile())
        XCTAssertTrue(encoded.contains("\"subscriptions\""))
        XCTAssertTrue(encoded.contains("\"interval\":43200"), "the default interval is written explicitly")

        let plain = RoutingProfileCoding.encode(RoutingProfile())
        XCTAssertFalse(plain.contains("subscriptions"), "no subscriptions, no key: a core without the field still reads it")
        // A stored profile that predates the field decodes with none.
        let old = #"{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}"#
        XCTAssertEqual(RoutingProfileCoding.decode(old)?.subscriptions, [])
    }

    func testProfileJSONNeverHoldsAURL() {
        var withSecrets = ProxyConfiguration(providerConfiguration: baseConfig(profile: profile()), makeSecret: { "s" })
        withSecrets.secretURLs = urls
        let written = withSecrets.providerConfiguration
        let profileText = written[CoreConfigurationKey.profile] as? String ?? ""
        XCTAssertFalse(profileText.contains(token))
        XCTAssertFalse(profileText.contains("sub.example.com"))
        XCTAssertFalse(profileText.lowercased().contains("url"))
    }

    // MARK: provider configuration

    func testSecretURLsRoundTripThroughTheProviderConfiguration() {
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        XCTAssertNil(config.providerConfiguration[CoreConfigurationKey.secretURLs], "none: no key, byte-for-byte what it was")
        config.secretURLs = urls
        let written = config.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.secretURLs] as? [String: String], urls)
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: written), config)
        // A value of the wrong type counts as none.
        var bad = written
        bad[CoreConfigurationKey.secretURLs] = "not a dictionary"
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: bad).secretURLs, [:])
    }

    func testSecretURLsKeyName() {
        XCTAssertEqual(CoreConfigurationKey.secretURLs, "secretURLs")
    }

    // MARK: start settings

    func testStartSettingsReadSecretURLsAndStayRedacted() throws {
        var c = baseConfig()
        c[CoreConfigurationKey.secretURLs] = urls
        let settings = try CoreStartSettings(providerConfiguration: c)
        XCTAssertEqual(settings.secretURLs, urls)
        XCTAssertEqual(try CoreStartSettings(providerConfiguration: baseConfig()).secretURLs, [:])
        for text in [settings.description, settings.debugDescription, String(describing: settings), "\(settings)"] {
            XCTAssertFalse(text.contains(token), text)
            XCTAssertFalse(text.contains("sub.example.com"), text)
        }
    }

    func testAProfileWithSubscriptionsMayStartWithoutShareLinks() throws {
        for links in ["", "  \n"] {
            XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: baseConfig(links: links))) {
                XCTAssertEqual($0 as? CoreStartSettings.Failure, .missingShareLinks)
            }
            XCTAssertThrowsError(try CoreStartSettings(providerConfiguration: baseConfig(links: links, profile: RoutingProfile()))) {
                XCTAssertEqual($0 as? CoreStartSettings.Failure, .missingShareLinks)
            }
            let settings = try CoreStartSettings(providerConfiguration: baseConfig(links: links, profile: profile()))
            XCTAssertEqual(RoutingProfileCoding.decode(settings.profile)?.subscriptions.count, 2)
        }
    }

    // MARK: messages

    private func encode(_ message: ProviderMessage) throws -> Data { try JSONEncoder().encode(message) }

    func testApplyConfigurationCarriesSecretURLs() throws {
        let data = try ProviderExchange.configurationRequest(shareLinks: "l", rules: "r", profile: profile(), policies: [], secretURLs: urls, mode: .rule)
        guard case let .applyConfiguration(_, _, profileText, _, carried, _) = try JSONDecoder().decode(ProviderMessage.self, from: data)
        else { return XCTFail("wrong case") }
        XCTAssertEqual(carried, urls)
        XCTAssertFalse(profileText.contains(token))
        // Empty means "clear", nil "keep": both survive the encoding.
        for value in [[:], nil] as [[String: String]?] {
            let d = try ProviderExchange.configurationRequest(shareLinks: "l", rules: "r", profile: nil, policies: [], secretURLs: value, mode: .rule)
            guard case let .applyConfiguration(_, _, _, _, got, _) = try JSONDecoder().decode(ProviderMessage.self, from: d)
            else { return XCTFail("wrong case") }
            XCTAssertEqual(got, value)
        }
    }

    func testAMessageFromAnOlderAppDecodesWithNoSecretURLs() throws {
        let old = #"{"applyConfiguration":{"shareLinks":"l","rules":"r","profile":"","appPolicies":[]}}"#
        guard case let .applyConfiguration(links, _, _, _, got, _) = try JSONDecoder().decode(ProviderMessage.self, from: Data(old.utf8))
        else { return XCTFail("wrong case") }
        XCTAssertEqual(links, "l")
        XCTAssertNil(got)
    }

    func testRetryRequestCarriesSecretURLsAndStaysRedacted() throws {
        var config = ProxyConfiguration(providerConfiguration: baseConfig(profile: profile()), makeSecret: { "s" })
        config.secretURLs = urls
        let data = try ProviderExchange.retryRequest(configuration: config)
        guard case let .retryCore(request) = try JSONDecoder().decode(ProviderMessage.self, from: data) else { return XCTFail("wrong case") }
        XCTAssertEqual(request.secretURLs, urls)
        XCTAssertFalse(request.description.contains(token))
        XCTAssertFalse(String(describing: request).contains(token))
        // An older app's retry has none: unchanged.
        let older = #"{"retryCore":{"_0":{"shareLinks":"l","rules":"r","appPolicies":[]}}}"#
        guard case let .retryCore(plain) = try JSONDecoder().decode(ProviderMessage.self, from: Data(older.utf8)) else { return XCTFail("wrong case") }
        XCTAssertNil(plain.secretURLs)
    }

    // MARK: handler and store

    func testHandlerHandsTheURLsOverBeforeTheApplyAndWhileTheCoreStarts() throws {
        let message = ProviderMessage.applyConfiguration(shareLinks: "l", rules: "MATCH,DIRECT", profile: "", appPolicies: [], secretURLs: urls)
        let data = try encode(message)

        // Running: the URLs are handed over first, then the apply runs.
        let running = RoutingState(coreRunning: true)
        nonisolated(unsafe) var order: [String] = []
        let reply = ProviderMessageHandler.process(data, state: running, reload: { _ in [] },
                                                   apply: { _, _, _ in order.append("apply"); return CoreApplyResult() },
                                                   secretURLs: { order.append("urls"); XCTAssertEqual($0, self.urls) })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(order, ["urls", "apply"])

        // Starting: nothing is applied now, but the store has the URLs for the apply at switch-on.
        let starting = RoutingState(coreRunning: false)
        starting.setCoreStarting(true)
        nonisolated(unsafe) var handed: [String: String]?
        let early = ProviderMessageHandler.process(data, state: starting, reload: { _ in [] },
                                                   apply: { _, _, _ in XCTFail("no apply while the core starts"); return CoreApplyResult() },
                                                   secretURLs: { handed = $0 })
        XCTAssertTrue(early.ok)
        XCTAssertEqual(handed, urls)

        // A message without URLs (an older app) hands over nothing.
        let none = try encode(.applyConfiguration(shareLinks: "l", rules: "r", profile: "", appPolicies: []))
        _ = ProviderMessageHandler.process(none, state: RoutingState(coreRunning: true), reload: { _ in [] },
                                           apply: { _, _, _ in CoreApplyResult() }, secretURLs: { _ in XCTFail("nothing to hand over") })
    }

    func testReplyAndLogsNeverCarryTheURLs() throws {
        let message = ProviderMessage.applyConfiguration(shareLinks: "l", rules: "r", profile: "", appPolicies: [], secretURLs: urls)
        struct CoreFailure: LocalizedError { var errorDescription: String? { "subscription ab12: the download failed https://sub.example.com/link/xyz?token=hunter2-sub-token" } }
        let reply = ProviderMessageHandler.process(try encode(message), state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                   apply: { _, _, _ in throw CoreFailure() })
        XCTAssertFalse(reply.ok)
        let text = String(decoding: ProviderMessageHandler.encode(reply), as: UTF8.self)
        XCTAssertFalse(text.contains(token))
        XCTAssertFalse(text.contains("sub.example.com"))
    }

    func testSecretURLStoreAndJSON() throws {
        let store = SecretURLStore()
        XCTAssertNil(store.current, "nothing known: the core keeps what it has")
        store.set(nil)
        XCTAssertNil(store.current)
        store.set(urls)
        XCTAssertEqual(store.current, urls)
        store.set([:])
        XCTAssertEqual(store.current, [:], "an empty map clears")
        store.set(nil)
        XCTAssertEqual(store.current, [:], "nil never overwrites")

        XCTAssertEqual(SecretURLs.json([:]), "")
        let json = SecretURLs.json(["b": "https://e.com/?x=1", "a": "https://e.com/?y=2"])
        XCTAssertEqual(json, #"{"a":"https://e.com/?y=2","b":"https://e.com/?x=1"}"#)
        let back = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: String]
        XCTAssertEqual(back, ["b": "https://e.com/?x=1", "a": "https://e.com/?y=2"])
    }
}
