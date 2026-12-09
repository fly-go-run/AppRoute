import Foundation

/// The core configuration read from `NETunnelProviderProtocol.providerConfiguration` (keys in `CoreConfigurationKey`).
/// Contains the share links and the subscription URLs, which are credentials: never log a value of this type.
/// The routing state the extension enforces itself, read from the provider configuration independently of the core
/// settings: it must be known even when the core cannot start.
struct RoutingConfiguration: Equatable, Sendable {
    var policies: [AppPolicy]
    /// `CoreConfigurationKey.routingPaused`: a restarted extension comes back in the state the owner left it.
    var paused: Bool
    /// The built-in Tailscale switch, from the stored profile: known even when the core cannot start, so a flow to the tailnet is
    /// closed instead of handed to the physical network.
    var tailscaleOn: Bool
    /// The owner's intranet suffixes (IN1), from the stored profile: the DNS proxy forwards those names instead of faking them.
    var intranetDomains: [String]

    init(providerConfiguration: [String: Any]?) {
        let config = providerConfiguration ?? [:]
        policies = AppPolicyCoding.decode(config[CoreConfigurationKey.appPolicies] as? String)
        paused = (config[CoreConfigurationKey.routingPaused] as? Bool) ?? false
        tailscaleOn = TailscaleSwitch.isOn(profile: config[CoreConfigurationKey.profile] as? String)
        intranetDomains = IntranetDomains.user(profile: config[CoreConfigurationKey.profile] as? String)
    }

    /// Some policy needs the extension to keep capturing flows even without a working core (it closes them):
    /// 禁止联网, strict mode, or the tailnet's addresses (Tailscale on).
    var requiresEnforcement: Bool {
        tailscaleOn || policies.contains { policy in
            switch policy.action {
            case .block: true
            case .proxy: policy.strict
            case .direct: false
            }
        }
    }
}

struct CoreStartSettings: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    enum Failure: Error, Equatable, LocalizedError {
        /// No share links and no subscription either: nothing the core could route through.
        case missingShareLinks
        case missingSecret
        case invalidPort(Int)

        var errorDescription: String? {
            switch self {
            case .missingShareLinks: "No proxy nodes configured. Add share links in AppRoute first."
            case .missingSecret: "The core controller secret is missing from the configuration."
            case let .invalidPort(port): "Invalid core controller port \(port)."
            }
        }
    }

    var shareLinks: String
    /// The rules handed to the core: the app policies' rules (`RoutingRules.compose`) before the user's rules, or before the
    /// outbound mode's single `MATCH` in 全局 and 直连.
    var rules: String
    /// The `RoutingProfile` JSON as stored (groups, rule sets, system-DNS domains the rules name); "" = none. The core
    /// parses it strictly, so a profile it cannot read fails the start instead of silently routing without it.
    var profile: String
    /// `CoreConfigurationKey.secretURLs`: subscription URLs by id; empty when the configuration has none.
    var secretURLs: [String: String]
    var appPolicies: [AppPolicy]
    /// `CoreConfigurationKey.outboundMode`; absent or unknown = 规则.
    var outboundMode: OutboundMode
    var routingPaused: Bool
    /// `CoreConfigurationKey.pendingSelections`: the choices made while AppRoute was off, applied by this start only.
    var pendingSelections: [String: String]
    var controllerPort: Int
    var controllerSecret: String
    /// Enhanced mode (E0): what the core builds (the fake-ip DNS service, issuing or restore-only). Nothing unless the app
    /// asked for it or a range from an earlier run is still remembered.
    var fakeIP: FakeIPResolution

    /// - Parameter fakeIP: the resolution the extension made with its remembered range; without it only the configuration counts.
    init(providerConfiguration: [String: Any]?, fakeIP: FakeIPResolution? = nil) throws {
        let config = providerConfiguration ?? [:]
        let links = (config[CoreConfigurationKey.shareLinks] as? String) ?? ""
        let profileText = (config[CoreConfigurationKey.profile] as? String) ?? ""
        // A profile with subscriptions may start without a single share link: a subscription that has no cache yet is
        // empty until its first download, and what points at its nodes is blocked in the meantime.
        let decoded = RoutingProfileCoding.decode(profileText)
        let hasSubscriptions = !(decoded?.subscriptions.isEmpty ?? true) || !(decoded?.localSources.isEmpty ?? true)
        // 仅 Tailscale needs no node at all: the core ignores the links and keeps the tailnet node (TS5).
        guard hasSubscriptions || !links.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || TailscaleSwitch.isOnly(profile: profileText)
        else { throw Failure.missingShareLinks }
        let secret = (config[CoreConfigurationKey.controllerSecret] as? String) ?? ""
        // An empty secret would leave the loopback controller unauthenticated.
        guard !secret.isEmpty else { throw Failure.missingSecret }
        let port = (config[CoreConfigurationKey.controllerPort] as? Int) ?? CoreDefaults.controllerPort
        guard (1...65535).contains(port) else { throw Failure.invalidPort(port) }
        shareLinks = links
        // Without rules the core appends MATCH,节点选择: everything goes through the selected node.
        let userRules = (config[CoreConfigurationKey.rules] as? String) ?? ""
        let routing = RoutingConfiguration(providerConfiguration: providerConfiguration)
        profile = profileText
        secretURLs = SecretURLs.read(config)
        appPolicies = routing.policies
        routingPaused = routing.paused
        outboundMode = (config[CoreConfigurationKey.outboundMode] as? String).flatMap(OutboundMode.init(rawValue:)) ?? .rule
        rules = RoutingRules.compose(policies: appPolicies, userRules: userRules, mode: outboundMode)
        pendingSelections = config[CoreConfigurationKey.pendingSelections] as? [String: String] ?? [:]
        controllerPort = port
        controllerSecret = secret
        self.fakeIP = fakeIP ?? FakeIPResolution.resolve(providerConfiguration: providerConfiguration, remembered: nil, bootSession: "")
    }

    /// The JSON object the core takes (`AppRouteCoreSetPendingSelections`); "" for none.
    var pendingSelectionsJSON: String {
        guard !pendingSelections.isEmpty,
              let data = try? JSONSerialization.data(withJSONObject: pendingSelections, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    var description: String { "CoreStartSettings(<redacted>, port \(controllerPort))" }
    var debugDescription: String { description }
}
