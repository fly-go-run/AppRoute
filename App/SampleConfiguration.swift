import Foundation

/// Placeholder configuration for `--fixture sample`. The links are fake (example.com, zero UUIDs).
enum SampleConfiguration {
    /// One app per kind of choice: a group (Cursor, with strict mode on; Chrome, without), a direct app, a blocked app that has no flows this session,
    /// and an app whose target is gone.
    static let policies = LaunchOptions.showcase ? showcasePolicies : reviewPolicies

    private static let reviewPolicies: [AppPolicy] = [
        AppPolicy(match: .bundle(identifier: "com.todesktop.230313mzl4w4u92", path: "/Applications/Cursor.app"),
                  displayName: "Cursor", action: .proxy(target: "Claude"), strict: true),
        AppPolicy(match: .bundle(identifier: "com.tencent.xinWeChat", path: "/Applications/WeChat.app"),
                  displayName: "WeChat", action: .direct),
        AppPolicy(match: .bundle(identifier: "com.xunlei.Thunder", path: "/Applications/Thunder.app"),
                  displayName: "迅雷".sample, action: .block),
        AppPolicy(match: .bundle(identifier: "com.tinyspeck.slackmacgap", path: "/Applications/Slack.app"),
                  displayName: "Slack", action: .proxy(target: "香港 专线".sample)),
        // Not strict: the core wraps the target in a hidden fallback group (shown in the 连接 inspector).
        AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"),
                  displayName: "Google Chrome", action: .proxy(target: "流媒体")),
        // Not strict, on a chained node (家宽 VLESS through 香港 Reality): the strict switch explains that a broken chain changes the exit.
        AppPolicy(match: .bundle(identifier: "org.telegram.desktop", path: "/Applications/Telegram.app"),
                  displayName: "Telegram", action: .proxy(target: "家宽 VLESS".sample)),
        // Strict, and its group is currently set to DIRECT: the core cuts it off (连接 shows why, 应用 warns).
        AppPolicy(match: .bundle(identifier: "com.apple.Safari", path: "/Applications/Safari.app"),
                  displayName: "Safari", action: .proxy(target: "公司网络".sample), strict: true),
        // A proxy client: 代理 is not offered for it, its tunnel is never captured.
        AppPolicy(match: .bundle(identifier: "com.liguangming.Shadowrocket", path: "/Applications/Shadowrocket.app"),
                  displayName: "Shadowrocket", action: .direct),
        // Tools of a corporate client that run from a temporary folder (AP3): two executables, one entry.
        AppPolicy(match: .pathPattern(pattern: "/private/tmp/.devTools/*"), displayName: ".devTools", action: .direct),
        // A name as long as the list is wide: it is shortened, the policy beside it is not.
        AppPolicy(match: .executable(path: "/Users/alice/Downloads/ipatool-2.7.0-macos-arm64"),
                  displayName: "ipatool-2.7.0-macos-arm64", action: .direct),
    ]

    /// `--showcase`: one app per everyday choice, all of them working. Safari and Notion follow the default.
    private static let showcasePolicies: [AppPolicy] = [
        AppPolicy(match: .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"),
                  displayName: "Google Chrome", action: .proxy(target: "香港 Reality".sample)),
        AppPolicy(match: .bundle(identifier: "com.tinyspeck.slackmacgap", path: "/Applications/Slack.app"),
                  displayName: "Slack", action: .proxy(target: "香港 Reality".sample), strict: true),
        AppPolicy(match: .bundle(identifier: "org.telegram.desktop", path: "/Applications/Telegram.app"),
                  displayName: "Telegram", action: .proxy(target: "Telegram")),
        AppPolicy(match: .executable(path: "/usr/bin/git"), displayName: "git", action: .proxy(target: "日本 Reality".sample)),
        AppPolicy(match: .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: "/Users/alice/.local/share/claude/versions/2.1.3"),
                  displayName: "claude", action: .proxy(target: "Claude"), strict: true),
        AppPolicy(match: .bundle(identifier: "com.tencent.xinWeChat", path: "/Applications/WeChat.app"),
                  displayName: "WeChat", action: .direct),
        AppPolicy(match: .bundle(identifier: "com.tencent.QQMusicMac", path: "/Applications/QQMusic.app"),
                  displayName: "QQ音乐".sample, action: .direct),
    ]

    /// Apps with a policy that are no longer on the Mac (bundle identifiers).
    static let notInstalled: Set<String> = LaunchOptions.showcase ? [] : ["com.xunlei.Thunder"]

    /// What the extension would report for `policies`: the group Slack points at does not exist.
    static let missingTargets = LaunchOptions.showcase ? [] : ["香港 专线".sample]

    /// Profile groups the sample core left without nodes (the 规则 page's quiet line): region groups, which only an older profile has.
    static var groupIssues: [String] { LaunchOptions.legacyProfile ? ["香港节点", "韩国节点"] : [] }

    /// One set whose last download failed (the last data is used) and one that did not parse, to show both icons and the footer.
    static let ruleSetErrors = LaunchOptions.showcase ? [:] : ["geosite-netflix": "download", "geosite-hbo": "parse"]

    /// The owner's own lines above the built-in default: a suffix rule with a note, an IP range, a process, and a line
    /// the page cannot show as a match (a raw row).
    static let customRules = """
    # 公司内网
    DOMAIN-SUFFIX,corp.example.com,DIRECT
    IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
    PROCESS-NAME,curl,其他国外 AI
    DOMAIN-KEYWORD,tracker,REJECT
    AND,((NETWORK,UDP),(DST-PORT,443)),REJECT


    """.sample

    /// What the sample core says about the default's rule sets: entry counts and update times (relative to launch).
    static func ruleProviders(now: Date = Date()) -> RuleProvidersResponse {
        let counts: [String: Int] = [
            "geosite-private": 22, "geosite-ai-cn": 168,
            "geosite-anthropic": 21, "geosite-openai": 28, "geosite-gemini": 50, "geosite-ai": 913,
            "geosite-youtube": 74, "geosite-netflix": 204,
            "geosite-disney": 93, "geosite-hbo": 61, "geosite-spotify": 33, "geosite-telegram": 15, "geosite-google": 1244,
            "geosite-github": 59, "geosite-microsoft": 706, "geosite-apple": 135, "geosite-global": 28650, "geosite-cn": 103248,
            "geoip-private": 17, "geoip-telegram": 26, "geoip-google": 118, "geoip-cn": 8653,
            "Advertising": 2184, "Games": 5320,
        ]
        var providers: [String: RuleProvidersResponse.Provider] = [:]
        for (index, (name, count)) in counts.sorted(by: { $0.key < $1.key }).enumerated() {
            // Most sets were refreshed within the day; two still carry the bundled copy's date.
            let age: TimeInterval = index % 7 == 3 ? 6 * 86400 : TimeInterval(600 + index * 1800)
            providers[name] = .init(name: name, ruleCount: count, updatedAt: now.addingTimeInterval(-age), skipped: name == "Advertising" ? 3 : 0)
        }
        return RuleProvidersResponse(providers: providers)
    }

    /// Chained landing nodes (链式代理): through a node, through 自动选择, and one whose entry no longer exists.
    static let chains = LaunchOptions.showcase ? [RoutingProfile.Chain(node: "家宽 VLESS".sample, via: "香港 Reality".sample)] : [
        RoutingProfile.Chain(node: "家宽 VLESS".sample, via: "香港 Reality".sample),
        RoutingProfile.Chain(node: "美国 家宽".sample, via: CoreDefaults.autoGroup),
        RoutingProfile.Chain(node: "备用 家宽".sample, via: "旧入口".sample),
    ]

    /// One subscription that is fine (usage, expiry) and one whose last update failed.
    static let subscriptions = LaunchOptions.showcase ? [RoutingProfile.Subscription(id: "a1b2c3d4", name: "我的订阅".sample)] : [
        RoutingProfile.Subscription(id: "a1b2c3d4", name: "极光云".sample),
        RoutingProfile.Subscription(id: "e5f6g7h8", name: "备用订阅".sample, interval: RoutingProfile.Subscription.manualInterval),
        RoutingProfile.Subscription(id: "i9j0k1l2", name: "试用订阅".sample),
    ]

    /// `--large-source`: what 极光云 lists besides its six nodes, so the source has more than twelve in several regions.
    static let largeSourceExtras: [(name: String, type: String)] = [
        ("香港 03".sample, "vless"), ("香港 04".sample, "vless"), ("香港 05".sample, "hysteria2"), ("日本 03".sample, "hysteria2"), ("日本 04".sample, "vless"),
        ("新加坡 02".sample, "trojan"), ("新加坡 03".sample, "trojan"), ("美国 02".sample, "ss"), ("美国 03".sample, "ss"), ("首尔 01".sample, "tuic"),
    ]

    static let configuration: ProxyConfiguration = {
        var configuration = sampleConfiguration
        configuration.profile?.chains = chains
        configuration.profile?.subscriptions = LaunchOptions.singleSource ? [] : (LaunchOptions.oneSubscription ? Array(subscriptions.prefix(1)) : subscriptions)
        if LaunchOptions.oneSubscription { configuration.shareLinks = "" }
        return configuration
    }()

    /// What the sample core says about `subscriptions` (relative to launch): 极光云 updated an hour ago with usage and an expiry,
    /// 备用订阅 last updated five days ago and failing since (its nodes stay), 试用订阅 never produced a node.
    static var subscriptionStates: [String: SubscriptionState] {
        let now = Date()
        // The facts the core reports per node (NI1), by protocol: Reality with Vision, QUIC, TLS, none.
        func node(_ name: String, _ type: String) -> SubscriptionState.Node {
            let host = "\(type)\(name.filter(\.isASCII).filter(\.isNumber)).example.com"
            var node = SubscriptionState.Node(name: name, type: type, server: "\(host):443")
            switch type {
            case "vless": (node.transport, node.security, node.sni, node.flow) = ("tcp", "reality", "www.microsoft.com", "xtls-rprx-vision")
            case "hysteria2", "tuic": (node.transport, node.security, node.sni) = ("quic", "tls", host)
            case "trojan": (node.transport, node.security, node.sni) = ("tcp", "tls", host)
            case "vmess": (node.transport, node.security, node.sni) = ("ws", "tls", host)
            default: node.security = "none"
            }
            return node
        }
        let good = SubscriptionState(
            id: "a1b2c3d4", nodes: LaunchOptions.largeSource ? 16 : 6, used: 38_600_000_000, total: 200_000_000_000,
            expire: Int64(now.addingTimeInterval(86400 * 83).timeIntervalSince1970),
            updatedAt: Int64(now.addingTimeInterval(-3600).timeIntervalSince1970 * 1000),
            nodeList: [node("香港 01".sample, "vless"), node("香港 02".sample, "vless"), node("日本 01".sample, "hysteria2"), node("日本 02".sample, "hysteria2"),
                       node("新加坡 01".sample, "trojan"), node("美国 01".sample, "ss")] + (LaunchOptions.largeSource ? largeSourceExtras.map { node($0.name, $0.type) } : []))
        let failed = SubscriptionState(
            id: "e5f6g7h8", nodes: 3, updatedAt: Int64(now.addingTimeInterval(-86400 * 5).timeIntervalSince1970 * 1000),
            error: "download", reason: "the server answered 403",
            nodeList: [node("台北 01".sample, "vmess"), node("首尔 01".sample, "tuic"), node("香港 01".sample, "vless")])
        let empty = SubscriptionState(id: "i9j0k1l2", nodes: 0, error: "parse", reason: "the subscription has no usable proxies")
        return LaunchOptions.oneSubscription || LaunchOptions.showcase ? [good.id: good] : [good.id: good, failed.id: failed, empty.id: empty]
    }

    // MARK: Clash import (`--show import-preview`, `--show imported`)

    private static let importID = "q9w8e7r6"
    static let importFileName = "办公.yaml".sample

    /// What the core would read from a sample Clash file: nodes, one provider, groups (one redefined default group, one renamed,
    /// one unsupported), rule sets, rules and the usual list of what is left out. Fake names only.
    static var importAnalysis: ClashAnalysis {
        func node(_ name: String, _ type: String, _ host: String) -> ClashAnalysis.Node {
            .init(name: name, type: type, server: "\(host).example.com:443")
        }
        func own(_ name: String) -> String { name + " · " + importID }
        let providerID = importID + "-p1"
        return ClashAnalysis(
            localYAML: "proxies: []\n",
            nodes: [node("香港 01".sample, "vless", "hk1"), node("香港 02".sample, "vless", "hk2"), node("日本 01".sample, "hysteria2", "jp1"),
                    node("日本 02".sample, "hysteria2", "jp2"), node("新加坡 01".sample, "trojan", "sg1"), node("美国 01".sample, "ss", "us1"),
                    node("美国 02".sample, "ss", "us2"), node("公司出口".sample, "vmess", "office")],
            providers: [.init(id: providerID, name: "机场 A".sample, url: "https://sub.example.com/a?token=sample", interval: 21600)],
            groups: [
                .init(name: "节点选择（导入）".sample, type: .select, members: ["自动选择（导入）".sample, own("香港 01".sample), own("日本 01".sample), "DIRECT"]),
                .init(name: "自动选择（导入）".sample, type: .urlTest, interval: 300, sources: [providerID, importID], excludeFilter: "过期|剩余".sample),
                .init(name: "流媒体", type: .select, members: ["节点选择（导入）".sample, own("香港 01".sample), own("新加坡 01".sample)]),
                .init(name: "国外 AI", type: .select, members: ["节点选择（导入）".sample, own("美国 01".sample)]),
                .init(name: "办公".sample, type: .select, members: [own("公司出口".sample), "DIRECT"]),
                .init(name: "链式".sample, type: .fallback),
            ],
            ruleSets: [
                .init(name: "reject-ads", url: "secret:\(importID)-r1", behavior: .domain, format: .yaml, interval: 86400),
                .init(name: "geosite-cn", url: "https://rules.example.com/geosite-cn.mrs", behavior: .domain, format: .mrs),
                .init(name: "geoip-cn", url: "https://rules.example.com/geoip-cn.mrs", behavior: .ipcidr, format: .mrs),
            ],
            secrets: ["\(importID)-r1": "https://rules.example.com/ads.yaml?key=sample"],
            rules: ["RULE-SET,reject-ads,REJECT", "DOMAIN-SUFFIX,corp.example.com,办公".sample, "RULE-SET,geosite-cn,DIRECT",
                    "PROCESS-NAME,curl,国外 AI", "RULE-SET,geoip-cn,DIRECT,no-resolve", "MATCH,节点选择（导入）".sample],
            hasMatch: true,
            renamed: ["节点选择": "节点选择（导入）".sample],
            unsupported: [
                .init(kind: "node", reason: "dialer-proxy", count: 2),
                .init(kind: "provider", item: "备用机场".sample, reason: "option", detail: "filter"),
                .init(kind: "group", item: "链式".sample, reason: "type", detail: "relay"),
                .init(kind: "group", item: "办公".sample, reason: "member", detail: "旧出口".sample),
                .init(kind: "rule", item: "14", reason: "type", detail: "SUB-RULE"),
                .init(kind: "rule", item: "31", reason: "target", detail: "旧分组".sample),
                .init(kind: "rule", item: "48", reason: "type", detail: "IP-ASN"),
            ],
            ignored: ["dns", "tun", "listeners"],
            probeOptions: true)
    }

    /// The sample after a first import of the file (`--show imported`).
    static var importedConfiguration: ClashImportDraft {
        ClashImport.draft(analysis: importAnalysis, fileName: importFileName, sourceID: importID, configuration: configuration)
    }

    /// The preview of importing the file again after it dropped a group an app uses (that app will be 拦截); with `blocked`, a
    /// custom rule uses the group too, which refuses the import.
    static func importDraft(blocked: Bool = false) -> ClashImportDraft {
        var earlier = importAnalysis
        earlier.groups.append(.init(name: "办公旧组".sample, type: .select, members: ["DIRECT"]))
        var config = ClashImport.draft(analysis: earlier, fileName: importFileName, sourceID: importID, configuration: configuration).candidate
        config.policies = policies.map { policy in
            guard policy.displayName == "Slack" else { return policy }
            var moved = policy
            moved.action = .proxy(target: "办公旧组".sample)
            return moved
        }
        if blocked { config.rules = "DOMAIN,legacy.example.com,办公旧组\n".sample + config.rules }
        return ClashImport.draft(analysis: importAnalysis, fileName: importFileName, sourceID: importID, configuration: config)
    }

    /// The sample core's state for the imported file after the import (`--show imported`).
    static var importedState: SubscriptionState {
        let nodes = importAnalysis.nodes.map { SubscriptionState.Node(name: $0.name, type: $0.type, server: $0.server) }
        return SubscriptionState(id: importID, nodes: nodes.count, nodeList: nodes)
    }

    private static func reality(_ name: String, _ host: String) -> String {
        "vless://00000000-0000-0000-0000-000000000000@\(host).example.com:443?security=reality&sni=www.example.com&pbk=SAMPLE&sid=00&flow=xtls-rprx-vision&type=tcp#\(name)"
    }

    private static func hysteria2(_ name: String, _ host: String) -> String {
        "hysteria2://sample-password@\(host).example.com:443?sni=\(host).example.com#\(name)"
    }

    /// The nodes the sample core lists (`SampleController`), as fake share links, and a line that is no link.
    private static let sampleLinks = [
        reality("香港 Reality".sample, "hk"), hysteria2("香港 Hysteria2".sample, "hk2"), hysteria2("日本 Hysteria2".sample, "jp"), reality("日本 Reality".sample, "jp2"),
        reality("新加坡 Reality".sample, "sg"), reality("美国 Reality".sample, "us"), hysteria2("美国 Hysteria2".sample, "us2"),
        "vless://00000000-0000-0000-0000-000000000000@home.example.com:443?security=tls&sni=home.example.com&type=ws#家宽 VLESS".sample,
        "vless://00000000-0000-0000-0000-000000000000@home2.example.com:443?security=tls&sni=home2.example.com&type=ws#美国 家宽".sample,
        "vless://00000000-0000-0000-0000-000000000000@home3.example.com:443?security=tls&sni=home3.example.com&type=ws#备用 家宽".sample,
        "(从 Shadowrocket 复制的其他内容)".sample,
    ].filter { link in !LaunchOptions.showcase || !["美国 家宽".sample, "备用 家宽".sample, "复制的其他内容)".sample].contains(where: link.hasSuffix) }.joined(separator: "\n")

    /// `--show add-nodes`: what the owner pastes into the add sheet: new nodes, one that is already there, an unsupported scheme,
    /// a name that is taken, and a line that is no link. Fake links only.
    static let addNodesPaste = [
        reality("台北 Reality".sample, "tw"), hysteria2("首尔 Hysteria2".sample, "kr"), reality("香港 Reality".sample, "hk3"),
        "ss://YWVzLTI1Ni1nY206c2FtcGxl@us3.example.com:8388#美国 SS".sample,
        hysteria2("日本 Hysteria2 备份".sample, "jp"), "wireguard://sample@example.com:51820#WG", "还没复制完整的链接".sample,
    ].joined(separator: "\n")

    /// `--show add-nodes-failed`: lines that all fail, with a token and a uuid in them that must never show.
    static let addNodesFailedPaste = [
        "wireguard://sample@example.com:51820?key=SAMPLEKEY#WG", "还没复制完整的链接".sample,
        "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSJ9", "ssr://sample@ssr.example.com:443/?token=SAMPLETOKEN",
    ].joined(separator: "\n")

    /// The built-in default with the Tailscale switch on (`--tailscale off` turns it off).
    private static var sampleProfile: RoutingProfile {
        var profile = LaunchOptions.legacyProfile ? legacyProfile() : DefaultProfile.make().profile
        profile.tailscale = .init(enabled: LaunchOptions.tailscale != "off", hostname: "rabbo-macbook-pro", keepWhenOff: true,
                                  forwards: [.init(port: 7656, target: "127.0.0.1:7656", allow: ["tag:relay"])])
        profile.intranetDomains = ["corp.example.com"]
        profile.ruleSets = userRuleSets.map(\.set) + profile.ruleSets
        return profile
    }

    /// Two rule sets the owner added by address (RS1): a Surge list that blocks and a domain set that goes direct. The addresses are fake.
    private static let userRuleSets: [(set: RoutingProfile.RuleSet, address: String, target: String)] = [
        (.init(name: "Advertising", url: UserRuleSets.reference("rs-sample01"), behavior: .classical, format: .list),
         "https://rules.example.com/Surge/Advertising/Advertising.list", RoutingRules.reject),
        (.init(name: "Games", url: UserRuleSets.reference("rs-sample02"), behavior: .domain, format: .mrs),
         "https://rules.example.com/geosite/category-games.mrs", RoutingRules.direct),
    ]

    /// The default's rules with the two user sets in front of it.
    private static var sampleRules: String {
        var document = RulesDocument(parsing: customRules + DefaultProfile.make().rules)
        for entry in userRuleSets.reversed() { document.addRuleSet(name: entry.set.name, target: entry.target, behavior: entry.set.behavior) }
        return document.text
    }

    /// The address a sample set's `secret:` reference stands for, so 编辑… has something to show.
    private static var sampleSecretURLs: [String: String] {
        Dictionary(uniqueKeysWithValues: userRuleSets.compactMap { entry in
            UserRuleSets.secretID(of: entry.set).map { ($0, entry.address) }
        })
    }

    /// The built-in default as it was before NF1 (`--legacy-profile`): region url-test groups, and service groups holding 节点选择 and the
    /// region groups, migrated as the app does on launch (every node added).
    private static func legacyProfile() -> RoutingProfile {
        var profile = DefaultProfile.make().profile
        let regions = DefaultProfile.regions.map { RoutingProfile.Group(name: $0.name, type: .urlTest, filter: $0.filter, interval: 600, tolerance: 100) }
        profile.groups = profile.groups.map { group in
            var legacy = group
            let direct = DefaultProfile.directServiceGroups.contains(group.name)
            legacy.members = (direct ? ["DIRECT"] : []) + [CoreDefaults.selectGroup] + regions.map(\.name)
            legacy.initial = direct ? "DIRECT" : CoreDefaults.selectGroup
            legacy.filter = nil
            return legacy
        } + regions
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.profile = profile
        return ServiceRouting.migrate(configuration)?.profile ?? profile
    }

    /// What the sample core reports for the built-in Tailscale in `--tailscale <mode>` (running by default); nil for off. Fake
    /// devices and addresses only.
    static func tailscaleStatus(_ mode: String?) -> TailscaleStatus? {
        let own = (tailnet: "tail1234.ts.net", hostname: "rabbo-macbook-pro", ips: ["100.101.1.2", "fd7a:115c:a1e0::1"])
        switch mode {
        case "off": return nil
        case "needs-login": return TailscaleStatus(state: .needsLogin)
        case "expired": return TailscaleStatus(state: .expired)
        case "starting": return TailscaleStatus(state: .starting)
        default:
            return TailscaleStatus(state: .running, tailnet: own.tailnet, suffix: own.tailnet, hostname: own.hostname, ips: own.ips, peers: [
                .init(name: "vps", ips: ["100.101.1.7"], online: true, os: "linux"),
                .init(name: "iphone", ips: ["100.101.1.11"], online: true, os: "iOS"),
                .init(name: "macbook-air", ips: ["100.101.1.9"], online: false, os: "macOS"),
                .init(name: "nas", ips: ["100.101.1.5", "fd7a:115c:a1e0::5"], online: true, os: "linux"),
            ], forwards: [.init(port: 7656, listening: true)])
        }
    }

    private static let sampleConfiguration = ProxyConfiguration(providerConfiguration: [
        CoreConfigurationKey.rules: sampleRules,
        CoreConfigurationKey.profile: RoutingProfileCoding.encode(sampleProfile),
        CoreConfigurationKey.secretURLs: sampleSecretURLs,
        CoreConfigurationKey.shareLinks: sampleLinks,
        CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(policies),
        CoreConfigurationKey.controllerSecret: "fixture",
    ])
}

/// What the sample core says when the add sheet reads an address (`--fixture sample`; nothing is downloaded): by what the address
/// ends with, and `404` anywhere in it fails.
enum SampleRuleSetProbe {
    static func reply(url: String, behavior: RoutingProfile.RuleSet.Behavior?, format: RoutingProfile.RuleSet.Format?) -> Result<RuleSetProbe, RuleSetProbeError> {
        let path = URLComponents(string: url)?.path.lowercased() ?? ""
        if path.contains("404") { return .failure(RuleSetProbeError(text: "服务器返回 404")) }
        var probe: RuleSetProbe
        if path.hasSuffix(".list") {
            probe = RuleSetProbe(format: .list, behavior: .classical, entries: 2184,
                                 list: .init(entries: 2184, withPolicy: 0, unsupported: 12, notMeaningful: 0, optionsDropped: 0,
                                             samples: ["USER-AGENT,Snowball*", "URL-REGEX,^https?://ad\\.example\\.com/"]))
        } else if path.hasSuffix(".mrs") {
            probe = RuleSetProbe(format: .mrs, behavior: .domain, entries: 5320)
        } else {
            probe = RuleSetProbe(format: .text, behavior: .domain, entries: 12_345)
        }
        if let behavior { probe.behavior = behavior }
        if let format { probe.format = format }
        return .success(probe)
    }
}
