import XCTest

final class ProxyConfigurationTests: XCTestCase {
    func testDefaultsWhenNothingStored() {
        let config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "generated" })
        XCTAssertEqual(config.shareLinks, "")
        XCTAssertEqual(config.rules, CoreDefaults.rulesTemplate)
        XCTAssertEqual(config.controllerPort, CoreDefaults.controllerPort)
        XCTAssertEqual(config.controllerSecret, "generated")
        XCTAssertFalse(config.hasShareLinks)
    }

    func testStoredValuesRoundTripAndSecretIsKept() {
        let stored: [String: Any] = [
            CoreConfigurationKey.shareLinks: "vless://a@b:1#x",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.controllerPort: 1,
            CoreConfigurationKey.controllerSecret: "keep-me",
        ]
        let config = ProxyConfiguration(providerConfiguration: stored, makeSecret: { XCTFail("must not regenerate"); return "" })
        XCTAssertEqual(config.shareLinks, "vless://a@b:1#x")
        XCTAssertEqual(config.rules, "MATCH,DIRECT")
        XCTAssertEqual(config.controllerSecret, "keep-me")
        XCTAssertEqual(config.controllerPort, CoreDefaults.controllerPort)
        XCTAssertTrue(config.hasShareLinks)

        let written = config.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.shareLinks] as? String, "vless://a@b:1#x")
        XCTAssertEqual(written[CoreConfigurationKey.rules] as? String, "MATCH,DIRECT")
        XCTAssertEqual(written[CoreConfigurationKey.controllerPort] as? Int, CoreDefaults.controllerPort)
        XCTAssertEqual(written[CoreConfigurationKey.controllerSecret] as? String, "keep-me")
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: written), config)
    }

    func testMissingRulesKeyUsesTemplate() {
        let config = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.shareLinks: "ss://x@y:1"])
        XCTAssertEqual(config.rules, CoreDefaults.rulesTemplate)
    }

    func testEmptyRulesSurviveSaveAndReload() {
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        config.rules = ""
        let reloaded = ProxyConfiguration(providerConfiguration: config.providerConfiguration)
        XCTAssertEqual(reloaded.rules, "")
        XCTAssertEqual(reloaded, config)
    }

    func testGeneratedSecretIs64HexCharactersAndRandom() {
        let a = ProxyConfiguration.generateSecret(), b = ProxyConfiguration.generateSecret()
        XCTAssertEqual(a.count, 64)
        XCTAssertNotNil(a.range(of: "^[0-9a-f]{64}$", options: .regularExpression))
        XCTAssertNotEqual(a, b)
    }

    func testPoliciesRoundTripAndAbsentKeyMeansNone() {
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" }).policies, [])
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.appPolicies: ""]).policies, [])

        let policies = [
            AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/A.app"), displayName: "A", action: .proxy(target: "AI")),
            AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block),
        ]
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        config.policies = policies
        let written = config.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.appPolicies] as? String, AppPolicyCoding.encode(policies))
        let reloaded = ProxyConfiguration(providerConfiguration: written)
        XCTAssertEqual(reloaded.policies, policies)
        XCTAssertEqual(reloaded, config)
    }

    func testRoutingPausedDefaultsToOffAndRoundTrips() {
        var config = ProxyConfiguration(providerConfiguration: nil, makeSecret: { "s" })
        XCTAssertFalse(config.routingPaused)
        config.routingPaused = true
        let written = config.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.routingPaused] as? Bool, true)
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: written), config)
    }
}
