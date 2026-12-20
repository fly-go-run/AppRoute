import Foundation

/// What the app keeps in `NETunnelProviderProtocol.providerConfiguration` (keys in `CoreConfigurationKey`).
/// The NE preferences are the only place the share links live; this value is never logged or written elsewhere.
struct ProxyConfiguration: Equatable, ImportedSourceDocument {
    var shareLinks: String
    var rules: String
    var modules: [RouteModule] = []
    /// Generated only by runtimeCopy. Keep code out of profile JSON, rule diagnostics and exports.
    var compiledHTTP: String?
    /// Groups, rule sets and system-DNS domains the rules refer to; nil = none stored (an older configuration, see `ProfileMigration`).
    var profile: RoutingProfile?
    /// Per-app choices from the 应用 page; absent key = none.
    var policies: [AppPolicy]
    /// Only an older build set this (its 开关 paused routing while the extension kept running); the extension still reads it
    /// (`ProviderMessage.setRoutingPaused`), the app now only clears it (`releaseLegacyPause`).
    var routingPaused: Bool
    /// A configuration saved paused is the switch having been off: clears the flag and says whether it was set, so the
    /// caller stops the tunnel the way the switch does.
    mutating func releaseLegacyPause() -> Bool {
        defer { routingPaused = false }
        return routingPaused
    }

    /// The outbound mode (规则 / 全局 / 直连): the default for apps without a policy. One global setting; written to the provider
    /// configuration only while not 规则, so a configuration in 规则 is byte-for-byte what it always was. The stored `rules` are
    /// never changed by it.
    var outboundMode: OutboundMode
    /// Enhanced mode (E0): follows the hidden `EnhancedMode` default (`EnhancedModeSwitch`); written to the provider
    /// configuration only while on, so a configuration with the switch off is byte-for-byte what it always was.
    var enhancedMode: Bool
    /// Subscription URLs by subscription id (`RoutingProfile.subscriptions`): secrets, kept only here and in the extension's
    /// copy of this configuration; written only while there is one, so a configuration without subscriptions is byte-for-byte
    /// what it always was.
    var secretURLs: [String: String]
    /// The YAML of each local node source (`RoutingProfile.localSources`, an imported Clash file's `proxies:`) by source id: a secret
    /// like the share links (node passwords), kept only here, in the Keychain backup and in the extension's copy; written only
    /// while there is one.
    var localSources: [String: String]
    /// Choices made in 节点与策略组 while AppRoute was off (select group -> member): handed to the next start, dropped by the app once the
    /// core serves. Written only while there is one.
    var pendingSelections: [String: String]
    /// The last version a core accepted, while the stored one has not been through a core (RS0: saved while AppRoute was off, or in
    /// a mode that hides the user rules from the core). nil: the stored version is the one the core took.
    var lastGood: LastGood?
    var controllerPort: Int
    var controllerSecret: String

    /// Everything the rules depend on, taken together so that restoring it starts: app policies and the mode stay current.
    struct LastGood: Equatable {
        var rules: String
        var modules: [RouteModule]
        var profile: RoutingProfile?
        var shareLinks: String
        var localSources: [String: String]
        var secretURLs: [String: String]

        init(rules: String, modules: [RouteModule] = [], profile: RoutingProfile?, shareLinks: String, localSources: [String: String] = [:], secretURLs: [String: String] = [:]) {
            self.modules = modules
            self.rules = rules
            self.profile = profile
            self.shareLinks = shareLinks
            self.localSources = localSources
            self.secretURLs = secretURLs
        }
    }

    /// What `lastGood` would hold if this version were the last good one.
    var snapshot: LastGood {
        LastGood(rules: rules, modules: modules, profile: profile, shareLinks: shareLinks, localSources: localSources, secretURLs: secretURLs)
    }

    /// Puts a snapshot back; policies, mode and the rest stay as they are.
    mutating func restore(_ snapshot: LastGood) {
        modules = snapshot.modules
        rules = snapshot.rules
        profile = snapshot.profile
        shareLinks = snapshot.shareLinks
        localSources = snapshot.localSources
        secretURLs = snapshot.secretURLs
    }

    /// Reads a stored provider configuration; missing values fall back to the defaults, and a
    /// secret is generated when none was stored yet (it becomes permanent on the first save).
    init(providerConfiguration: [String: Any]?, makeSecret: () -> String = ProxyConfiguration.generateSecret) {
        var stored = providerConfiguration ?? [:]
        // The standard provider keys always contain ready-to-run rules, including for older extensions.
        if let base = stored["moduleBase"] as? [String: Any],
           let data = base["sources"] as? Data,
           let sources = try? JSONDecoder().decode([RouteModule].self, from: data) {
            modules = sources
            stored[CoreConfigurationKey.rules] = base[CoreConfigurationKey.rules]
            stored[CoreConfigurationKey.profile] = base[CoreConfigurationKey.profile]
            stored[CoreConfigurationKey.secretURLs] = base[CoreConfigurationKey.secretURLs]
        }
        shareLinks = stored[CoreConfigurationKey.shareLinks] as? String ?? ""
        // The template only fills in a missing key; a stored empty string means the owner cleared the rules on purpose.
        rules = stored[CoreConfigurationKey.rules] as? String ?? CoreDefaults.rulesTemplate
        let storedProfile = RoutingProfileCoding.decode(stored[CoreConfigurationKey.profile] as? String)
        // A fresh install gets the default rules together with the profile they refer to. A stored configuration that has
        // rules but no profile is an older one: `ProfileMigration` turns it on.
        profile = storedProfile ?? (stored[CoreConfigurationKey.rules] == nil ? DefaultProfile.make().profile : nil)
        policies = AppPolicyCoding.decode(stored[CoreConfigurationKey.appPolicies] as? String)
        routingPaused = stored[CoreConfigurationKey.routingPaused] as? Bool ?? false
        outboundMode = (stored[CoreConfigurationKey.outboundMode] as? String).flatMap(OutboundMode.init(rawValue:)) ?? .rule
        enhancedMode = stored[CoreConfigurationKey.enhancedMode] as? Bool ?? false
        secretURLs = stored[CoreConfigurationKey.secretURLs] as? [String: String] ?? [:]
        localSources = stored[CoreConfigurationKey.localSources] as? [String: String] ?? [:]
        pendingSelections = stored[CoreConfigurationKey.pendingSelections] as? [String: String] ?? [:]
        lastGood = (stored[CoreConfigurationKey.lastGoodRules] as? String).map {
            LastGood(rules: $0, modules: (stored["lastGoodModules"] as? Data).flatMap {
                        try? JSONDecoder().decode([RouteModule].self, from: $0)
                     } ?? [], profile: RoutingProfileCoding.decode(stored[CoreConfigurationKey.lastGoodProfile] as? String),
                     shareLinks: stored[CoreConfigurationKey.lastGoodShareLinks] as? String ?? "",
                     localSources: stored[CoreConfigurationKey.lastGoodLocalSources] as? [String: String] ?? [:],
                     secretURLs: stored[CoreConfigurationKey.lastGoodSecretURLs] as? [String: String] ?? [:])
        }
        controllerPort = CoreDefaults.controllerPort
        let storedSecret = stored[CoreConfigurationKey.controllerSecret] as? String ?? ""
        controllerSecret = storedSecret.isEmpty ? makeSecret() : storedSecret
    }

    var providerConfiguration: [String: Any] {
        if !modules.isEmpty {
            var result = runtimeCopy.providerConfiguration
            var base: [String: Any] = [CoreConfigurationKey.rules: rules, CoreConfigurationKey.secretURLs: secretURLs]
            base["sources"] = try? JSONEncoder().encode(modules)
            if let profile { base[CoreConfigurationKey.profile] = RoutingProfileCoding.encode(profile) }
            result["moduleBase"] = base
            return result
        }
        var configuration: [String: Any] = [
            CoreConfigurationKey.shareLinks: shareLinks,
            CoreConfigurationKey.rules: rules,
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
            CoreConfigurationKey.routingPaused: routingPaused,
            CoreConfigurationKey.controllerPort: controllerPort,
            CoreConfigurationKey.controllerSecret: controllerSecret,
        ]
        if let profile { configuration[CoreConfigurationKey.profile] = RoutingProfileCoding.encode(profile) }
        if outboundMode != .rule { configuration[CoreConfigurationKey.outboundMode] = outboundMode.rawValue }
        var privateURLs = secretURLs
        privateURLs[CoreConfigurationKey.httpModulePayload] = compiledHTTP
        if !privateURLs.isEmpty { configuration[CoreConfigurationKey.secretURLs] = privateURLs }
        var privateSources = localSources
        privateSources.removeValue(forKey: CoreConfigurationKey.httpModulePayload)
        if !privateSources.isEmpty { configuration[CoreConfigurationKey.localSources] = privateSources }
        if !pendingSelections.isEmpty { configuration[CoreConfigurationKey.pendingSelections] = pendingSelections }
        if let lastGood {
            if !lastGood.modules.isEmpty { configuration["lastGoodModules"] = try? JSONEncoder().encode(lastGood.modules) }
            configuration[CoreConfigurationKey.lastGoodRules] = lastGood.rules
            if let profile = lastGood.profile { configuration[CoreConfigurationKey.lastGoodProfile] = RoutingProfileCoding.encode(profile) }
            configuration[CoreConfigurationKey.lastGoodShareLinks] = lastGood.shareLinks
            if !lastGood.localSources.isEmpty { configuration[CoreConfigurationKey.lastGoodLocalSources] = lastGood.localSources }
            if !lastGood.secretURLs.isEmpty { configuration[CoreConfigurationKey.lastGoodSecretURLs] = lastGood.secretURLs }
        }
        if enhancedMode {
            configuration[CoreConfigurationKey.enhancedMode] = true
            configuration[CoreConfigurationKey.fakeIPRange] = CoreDefaults.fakeIPRange
        }
        return configuration
    }

    /// What the extension hands the core as one map by id: the subscription and rule-set URLs and the local sources' YAML (ids are
    /// unique across kinds). `nil` while there is none, so a message from a configuration without them keeps the core's.
    var transportSecrets: [String: String] {
        var payload = localSources.merging(secretURLs) { _, url in url }
        payload[CoreConfigurationKey.httpModulePayload] = compiledHTTP
        return payload
    }

    /// 32 random bytes as 64 hex characters.
    static func generateSecret() -> String {
        var generator = SystemRandomNumberGenerator()
        return (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &generator)) }.joined()
    }
}
