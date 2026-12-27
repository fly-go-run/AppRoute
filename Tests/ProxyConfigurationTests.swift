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

// MARK: Backup and restore

final class ConfigurationBackupTests: XCTestCase {
    private func makeBackup() -> (ConfigurationBackup, MemorySecrets, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-backup-\(UUID().uuidString)")
        let secrets = MemorySecrets()
        return (ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: secrets), secrets, dir)
    }

    private func sample() -> ProxyConfiguration {
        let policy = AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/Example.app"),
                               displayName: "Example", action: .proxy(target: "AI"), strict: true)
        return ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://secret@example.com:443#a",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode([policy]),
            CoreConfigurationKey.routingPaused: true,
            CoreConfigurationKey.controllerSecret: "s3cret",
        ])
    }

    func testRoundTripKeepsEverythingAndLinksOnlyInTheSecretStore() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        XCTAssertNil(try backup.load())
        let config = sample()
        try backup.save(config)
        XCTAssertEqual(try backup.load(), config)
        XCTAssertEqual(secrets.value, config.shareLinks)
        let json = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertFalse(json.contains("vless://"), "share links must not be in the file")
        let permissions = try FileManager.default.attributesOfItem(atPath: backup.fileURL.path)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)
    }

    func testTheOutboundModeSurvivesTheBackupAndAnOldBackupRestoresAsRule() throws {
        let (backup, _, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        for mode in [OutboundMode.global, .direct] {
            var config = sample()
            config.outboundMode = mode
            try backup.save(config)
            XCTAssertEqual(try backup.load()?.outboundMode, mode)
            XCTAssertEqual(try backup.load(), config)
        }
        // 规则 is written as no field at all, and a backup from before the mode existed reads the same way.
        try backup.save(sample())
        let json = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertFalse(json.contains("outboundMode"))
        XCTAssertEqual(try backup.load()?.outboundMode, .rule)
        let old = #"{"rules":"MATCH,DIRECT","appPolicies":[],"routingPaused":false,"controllerPort":19190,"controllerSecret":"s"}"#
        try old.write(to: backup.fileURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(try backup.load()?.outboundMode, .rule)
    }

    func testClearingTheLinksRemovesTheSecret() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        var config = sample()
        try backup.save(config)
        config.shareLinks = ""
        try backup.save(config)
        XCTAssertNil(secrets.value)
        XCTAssertEqual(try backup.load()?.shareLinks, "")
    }

    func testAnUnreadableSecretStoreIsAnErrorNotEmptyLinksAndNothingIsDeleted() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        try backup.save(sample())
        secrets.readFails = true
        XCTAssertThrowsError(try backup.load())
        XCTAssertNotNil(secrets.value, "a failed read never removes the stored links")
    }

    func testRestoreWhenTheSystemHasNoConfigurationAndABackupExists() {
        let backup = sample()
        XCTAssertEqual(ConfigurationRestore.decision(stored: nil, backup: backup), .restore(backup))
        XCTAssertEqual(ConfigurationRestore.decision(stored: [:], backup: backup), .restore(backup))
        XCTAssertEqual(ConfigurationRestore.decision(stored: [CoreConfigurationKey.controllerSecret: "x"], backup: backup),
                       .restore(backup))
    }

    func testNoRestoreWhenTheSystemHasAConfigurationOrThereIsNoBackup() {
        let stored: [String: Any] = [CoreConfigurationKey.shareLinks: "", CoreConfigurationKey.rules: ""]
        XCTAssertEqual(ConfigurationRestore.decision(stored: stored, backup: sample()), .keep)
        XCTAssertEqual(ConfigurationRestore.decision(stored: sample().providerConfiguration, backup: sample()), .keep)
        XCTAssertEqual(ConfigurationRestore.decision(stored: nil, backup: nil), .keep)
    }
}
