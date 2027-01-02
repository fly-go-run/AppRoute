import Foundation

/// What a plain rule line cannot express: policy groups, remote rule sets and system-DNS domains.
/// The app builds it (Shadowrocket import, built-in default), stores it as JSON under
/// `CoreConfigurationKey.profile`, and the core compiles it into its configuration. Rules stay in the
/// `rules` text and reference groups and sets by name.
struct RoutingProfile: Codable, Equatable, Sendable {
    static let currentVersion = 1

    /// Names a profile group may not take: built-in targets and the groups the core always creates.
    static let reservedNames: Set<String> = [
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL",
        CoreDefaults.selectGroup, CoreDefaults.autoGroup, TailscaleStatus.outboundName,
    ]

    /// The `filter` of a select group that also holds every imported node (a built-in service group, NF1): the core adds the nodes
    /// whose name matches, and every name does. Not a name-matching group: renaming a node never changes where it lands.
    static let allNodesFilter = ".*"

    /// Suffix of a landing node's hidden entry group (C1); the core's `EntrySuffix`: keep both identical.
    static let entrySuffix = " · 入口"

    /// A name a group can take: not empty, not reserved (case-insensitively, as the core treats the built-ins),
    /// and not the app's hidden fallback and entry groups.
    static func isValidGroupName(_ name: String) -> Bool {
        guard !name.isEmpty, name == name.trimmingCharacters(in: .whitespaces) else { return false }
        if reservedNames.contains(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) { return false }
        return !name.hasSuffix(RoutingRules.fallbackSuffix) && !name.hasSuffix(entrySuffix)
    }

    var version: Int
    var groups: [Group]
    var ruleSets: [RuleSet]
    /// Domains resolved with the system DNS, `nameserver-policy` syntax (`+.apple.com`).
    var systemDNSDomains: [String]
    /// Landing nodes that connect through an entry (C1, 链式代理). Absent decodes as `[]`, and `[]` is not written,
    /// so a profile without chains is byte-for-byte what an older core accepts (its strict parser refuses unknown fields).
    var chains: [Chain]
    /// Subscriptions (SUB1): remote node sources the core downloads and refreshes. Absent decodes as `[]`, and `[]` is not
    /// written (same reason as `chains`). The URL is not part of the profile: it is a secret and lives in the provider
    /// configuration under `CoreConfigurationKey.secretURLs`, keyed by the subscription's id.
    var subscriptions: [Subscription]
    /// Node sources imported from a Clash file (IMP1). Absent decodes as `[]`, and `[]` is not written (same reason as `chains`).
    /// The file's `proxies:` (with passwords) is not part of the profile: it is the provider configuration's `localSources`,
    /// keyed by the source's id.
    var localSources: [LocalSource]
    /// The built-in Tailscale node (TS1a). Absent decodes as nil (off), and nil is not written (same reason as `chains`).
    var tailscale: Tailscale?
    /// The owner's own intranet suffixes (IN1, `IntranetDomains`), stored normalised. Absent decodes as `[]`, and `[]` is not written
    /// (same reason as `chains`).
    var intranetDomains: [String]
    /// Optional loopback-only HTTP/SOCKS5 mixed proxy port (`1024...65535`). Absent or `nil` means disabled and is omitted when encoding.
    var mixedPort: Int?

    init(version: Int = RoutingProfile.currentVersion, groups: [Group] = [], ruleSets: [RuleSet] = [], systemDNSDomains: [String] = [],
         chains: [Chain] = [], subscriptions: [Subscription] = [], localSources: [LocalSource] = [], tailscale: Tailscale? = nil,
         intranetDomains: [String] = [], mixedPort: Int? = nil) {
        self.version = version
        self.groups = groups
        self.ruleSets = ruleSets
        self.systemDNSDomains = systemDNSDomains
        self.chains = chains
        self.subscriptions = subscriptions
        self.localSources = localSources
        self.tailscale = tailscale
        self.intranetDomains = intranetDomains
        self.mixedPort = mixedPort.flatMap { $0 > 0 ? $0 : nil }
    }

    private enum CodingKeys: String, CodingKey {
        case version, groups, ruleSets, systemDNSDomains, chains, subscriptions, localSources, tailscale, intranetDomains, mixedPort
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        groups = try c.decode([Group].self, forKey: .groups)
        ruleSets = try c.decode([RuleSet].self, forKey: .ruleSets)
        systemDNSDomains = try c.decode([String].self, forKey: .systemDNSDomains)
        chains = try c.decodeIfPresent([Chain].self, forKey: .chains) ?? []
        subscriptions = try c.decodeIfPresent([Subscription].self, forKey: .subscriptions) ?? []
        localSources = try c.decodeIfPresent([LocalSource].self, forKey: .localSources) ?? []
        tailscale = try c.decodeIfPresent(Tailscale.self, forKey: .tailscale)
        intranetDomains = try c.decodeIfPresent([String].self, forKey: .intranetDomains) ?? []
        mixedPort = try c.decodeIfPresent(Int.self, forKey: .mixedPort).flatMap { $0 > 0 ? $0 : nil }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(version, forKey: .version)
        try c.encode(groups, forKey: .groups)
        try c.encode(ruleSets, forKey: .ruleSets)
        try c.encode(systemDNSDomains, forKey: .systemDNSDomains)
        if !chains.isEmpty { try c.encode(chains, forKey: .chains) }
        if !subscriptions.isEmpty { try c.encode(subscriptions, forKey: .subscriptions) }
        if !localSources.isEmpty { try c.encode(localSources, forKey: .localSources) }
        if let tailscale { try c.encode(tailscale, forKey: .tailscale) }
        if !intranetDomains.isEmpty { try c.encode(intranetDomains, forKey: .intranetDomains) }
        if let mixedPort, mixedPort > 0 { try c.encode(mixedPort, forKey: .mixedPort) }
    }

    /// The Tailscale node's switch and the name it takes in the tailnet (`TailscaleHostname.make`; the core accepts a lowercase
    /// device name of letters, digits and hyphens). The login and the node key are not here: the node keeps them itself.
    struct Tailscale: Codable, Equatable, Sendable {
        var enabled: Bool
        var hostname: String
        /// 仅 Tailscale (TS5): the app set it when Rabbo is switched off and the owner keeps Tailscale online. The core then keeps the
        /// node and its forwards and nothing else; the extension hands every flow but the tailnet's back to the system.
        var only: Bool
        /// Turning Rabbo off keeps the node online (仅 Tailscale). An app setting the core ignores.
        var keepWhenOff: Bool
        /// Inbound port forwards (TS4); none by default, so this Mac accepts nothing from the tailnet.
        var forwards: [Forward]

        /// A tailnet TCP port forwarded to a loopback address of this Mac (`TailscaleForward` holds the rules for the fields).
        struct Forward: Codable, Equatable, Sendable, Identifiable {
            var port: Int
            /// "127.0.0.1:7656" or "[::1]:7656".
            var target: String
            /// "tag:name" or an address / prefix of the peer; empty: the tailnet's own policy alone decides.
            var allow: [String]

            var id: Int { port }

            init(port: Int, target: String, allow: [String] = []) {
                self.port = port
                self.target = target
                self.allow = allow
            }

            private enum Keys: String, CodingKey { case port, target, allow }

            init(from decoder: Decoder) throws {
                let c = try decoder.container(keyedBy: Keys.self)
                port = try c.decode(Int.self, forKey: .port)
                target = try c.decode(String.self, forKey: .target)
                allow = try c.decodeIfPresent([String].self, forKey: .allow) ?? []
            }

            func encode(to encoder: Encoder) throws {
                var c = encoder.container(keyedBy: Keys.self)
                try c.encode(port, forKey: .port)
                try c.encode(target, forKey: .target)
                if !allow.isEmpty { try c.encode(allow, forKey: .allow) }
            }
        }

        init(enabled: Bool, hostname: String, only: Bool = false, keepWhenOff: Bool = false, forwards: [Forward] = []) {
            self.enabled = enabled
            self.hostname = hostname
            self.only = only
            self.keepWhenOff = keepWhenOff
            self.forwards = forwards
        }

        private enum Keys: String, CodingKey { case enabled, hostname, only, keepWhenOff, forwards }

        /// Absent `only` and `forwards` (a profile saved before them) read as off and none; they are written only when set, so an
        /// unchanged profile stays byte-identical to what older builds stored.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            enabled = try c.decode(Bool.self, forKey: .enabled)
            hostname = try c.decode(String.self, forKey: .hostname)
            only = try c.decodeIfPresent(Bool.self, forKey: .only) ?? false
            keepWhenOff = try c.decodeIfPresent(Bool.self, forKey: .keepWhenOff) ?? false
            forwards = try c.decodeIfPresent([Forward].self, forKey: .forwards) ?? []
        }

        func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: Keys.self)
            try c.encode(enabled, forKey: .enabled)
            try c.encode(hostname, forKey: .hostname)
            if only { try c.encode(only, forKey: .only) }
            if keepWhenOff { try c.encode(keepWhenOff, forKey: .keepWhenOff) }
            if !forwards.isEmpty { try c.encode(forwards, forKey: .forwards) }
        }
    }

    /// A subscription as the profile names it. `id` is short, generated by the app and never changes (references and the
    /// core's cache use it; node names the core makes are `<original name> · <id>`); `name` is for display only, so
    /// renaming never changes a reference; `interval` is the seconds between refreshes (the core uses 43200 for 0), or
    /// `manualInterval` (-1) for a subscription the core never refreshes by itself (SUB2: only 更新 and a changed address).
    struct Subscription: Codable, Equatable, Sendable, Identifiable {
        static let defaultInterval = ProxyDefaults.subscriptionInterval
        static let manualInterval = -1

        var id: String
        var name: String
        var interval: Int

        init(id: String, name: String, interval: Int = Subscription.defaultInterval) {
            self.id = id
            self.name = name
            self.interval = interval
        }
    }

    /// A local YAML node source (an imported Clash file). `id` is short, generated by the app and never changes (the nodes are named
    /// `<original name> · <id>`); `name` is the file's name, display only. `groups`, `ruleSets` and `subscriptions` list what the
    /// same import created, so deleting the import takes exactly those along and nothing the owner added since.
    struct LocalSource: Codable, Equatable, Sendable, Identifiable {
        /// The source the core makes for copies of nodes (`source_edit.rs`); its name is the core's, not the owner's.
        static let copiesID = "manual-copies"
        var shownName: String { id == Self.copiesID ? name.inAppLanguage : name }

        var id: String
        var name: String
        var groups: [String]
        var ruleSets: [String]
        var subscriptions: [String]
        /// The imported-rules area of the rules text (`RulesDocument.importedHeader`) came from this import. Only the latest import
        /// with rules owns it: a newer one replaces the area.
        var rules: Bool

        init(id: String, name: String, groups: [String] = [], ruleSets: [String] = [], subscriptions: [String] = [], rules: Bool = false) {
            self.id = id
            self.name = name
            self.groups = groups
            self.ruleSets = ruleSets
            self.subscriptions = subscriptions
            self.rules = rules
        }

        private enum CodingKeys: String, CodingKey { case id, name, groups, ruleSets, subscriptions, rules }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            name = try c.decode(String.self, forKey: .name)
            groups = try c.decodeIfPresent([String].self, forKey: .groups) ?? []
            ruleSets = try c.decodeIfPresent([String].self, forKey: .ruleSets) ?? []
            subscriptions = try c.decodeIfPresent([String].self, forKey: .subscriptions) ?? []
            rules = try c.decodeIfPresent(Bool.self, forKey: .rules) ?? false
        }
    }

    /// `node` (the landing node, by its imported name) connects through `via`: a node name, 自动选择 or a url-test /
    /// fallback profile group. The core refuses anything else (`ChainRules` offers only valid entries).
    struct Chain: Codable, Equatable, Sendable {
        var node: String
        var via: String

        init(node: String, via: String) {
            self.node = node
            self.via = via
        }
    }

    struct Group: Codable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable {
            case select
            case urlTest = "url-test"
            case fallback
        }

        var name: String
        var type: Kind
        /// 节点选择, 自动选择, DIRECT, REJECT, other profile groups or node names.
        var members: [String]
        /// The select group's choice when the core has none stored.
        var initial: String?
        /// url-test / fallback: a regex over node names; the members are all imported nodes whose name matches.
        var filter: String?
        /// url-test / fallback: seconds between health checks.
        var interval: Int?
        /// url-test: milliseconds a faster node must win by before the group switches.
        var tolerance: Int?
        /// Subscription or local-source ids (IMP1): the group draws its computed members from the nodes of these sources only (all of
        /// them without a `filter`). Empty = every imported node, as for a region group.
        var sources: [String]
        /// A regex over node names: computed members that match are left out.
        var excludeFilter: String?

        private enum CodingKeys: String, CodingKey { case name, type, members, initial, filter, interval, tolerance, sources, excludeFilter }

        /// `members` may be absent (a region group lists none: its members come from `filter`); it decodes as `[]`.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            name = try c.decode(String.self, forKey: .name)
            type = try c.decode(Kind.self, forKey: .type)
            members = try c.decodeIfPresent([String].self, forKey: .members) ?? []
            initial = try c.decodeIfPresent(String.self, forKey: .initial)
            filter = try c.decodeIfPresent(String.self, forKey: .filter)
            interval = try c.decodeIfPresent(Int.self, forKey: .interval)
            tolerance = try c.decodeIfPresent(Int.self, forKey: .tolerance)
            sources = try c.decodeIfPresent([String].self, forKey: .sources) ?? []
            excludeFilter = try c.decodeIfPresent(String.self, forKey: .excludeFilter)
        }

        /// `sources` is not written when empty, so a group without them is byte for byte what an older core accepts.
        func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(name, forKey: .name)
            try c.encode(type, forKey: .type)
            try c.encode(members, forKey: .members)
            try c.encodeIfPresent(initial, forKey: .initial)
            try c.encodeIfPresent(filter, forKey: .filter)
            try c.encodeIfPresent(interval, forKey: .interval)
            try c.encodeIfPresent(tolerance, forKey: .tolerance)
            if !sources.isEmpty { try c.encode(sources, forKey: .sources) }
            try c.encodeIfPresent(excludeFilter, forKey: .excludeFilter)
        }

        init(name: String, type: Kind, members: [String] = [], initial: String? = nil, filter: String? = nil, interval: Int? = nil, tolerance: Int? = nil,
             sources: [String] = [], excludeFilter: String? = nil) {
            self.name = name
            self.type = type
            self.members = members
            self.initial = initial
            self.filter = filter
            self.interval = interval
            self.tolerance = tolerance
            self.sources = sources
            self.excludeFilter = excludeFilter
        }
    }

    struct RuleSet: Codable, Equatable, Sendable {
        /// What the entries are, as in rule-providers.
        enum Behavior: String, Codable, Sendable {
            case domain, ipcidr, classical
        }

        enum Format: String, Codable, Sendable {
            /// Binary `.mrs` rule set, loaded as is.
            case mrs
            /// Plain text rule set (one entry per line), loaded as is.
            case text
            /// Shadowrocket / Surge classical lines, compiled by the core (for a later import).
            case list
            /// YAML rule set (`payload:` list), loaded as is (Clash import).
            case yaml
        }

        static let defaultInterval = ProxyDefaults.ruleInterval

        var name: String
        var url: String
        var behavior: Behavior
        var format: Format
        /// Seconds between updates.
        var interval: Int

        init(name: String, url: String, behavior: Behavior, format: Format, interval: Int = RuleSet.defaultInterval) {
            self.name = name
            self.url = url
            self.behavior = behavior
            self.format = format
            self.interval = interval
        }
    }
}

enum RoutingProfileCoding {
    static func encode(_ profile: RoutingProfile) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(profile) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    /// Absent, empty or unreadable = no profile; a newer version than this build knows is treated the same.
    static func decode(_ string: String?) -> RoutingProfile? {
        guard let string, !string.isEmpty, let data = string.data(using: .utf8),
              let profile = try? JSONDecoder().decode(RoutingProfile.self, from: data),
              profile.version <= RoutingProfile.currentVersion else { return nil }
        return profile
    }
}
