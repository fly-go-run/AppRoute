#if RABBO_REVIEW_DEMO
import Foundation

/// Launch arguments of the design-review demo. Only the review target (`iOS/Review/project.yml`, `scripts/review-ios.sh`)
/// compiles this file's contents: the product target has no demo at all.
/// `-demo connected|disconnected|off|empty`, `-demoTab overview|nodes|connections|settings`, `-demoShow <what>`.
/// `disconnected` has never run; `off` is disconnected with the groups of an earlier run remembered (IUI2).
enum IOSDemoLaunch {
    static var isActive: Bool { mode != nil }

    static var mode: String? { UserDefaults.standard.string(forKey: "demo") }

    /// What to open on launch: `group` (a policy group page), `connection` (a connection's detail), `testing` (a delay test
    /// running), `auto` (节点选择 on 自动选择), `add-links` / `add-links-filled` (with five lines) / `add-subscription` / `edit-subscription` (the sheets of
    /// the 节点 page), `delete-node` (the confirmation for the first manual node), `unrecognised` (a manual line that is no node),
    /// `preview` (试算), `groups` (节点 scrolled to 策略组), `auto-group` (the 自动选择 page, which picks by itself),
    /// `modules` / `module-editor` / `module-new` (自定义模块 with samples, its editor, an empty one; with `-demoTab settings`),
    /// `tailscale` / `tailscale-login` / `tailscale-lock` (设置's Tailscale page: running, 需要登录, a refused lock; also with `-demoTab settings`),
    /// `strict` / `on-demand` / `rule-sets` / `rules` / `icloud` / `diagnostics` (设置's other pages, with `-demoTab settings`),
    /// `delete-subscription` (the confirmation for 极光云), `select-error` (the alert of a failed node switch).
    static var show: String? { isActive ? UserDefaults.standard.string(forKey: "demoShow") : nil }

    static var tab: AppTab? {
        guard isActive else { return nil }
        switch UserDefaults.standard.string(forKey: "demoTab") {
        case "nodes": return .nodes
        case "connections": return .connections
        case "settings": return .settings
        case "overview": return .overview
        default: return nil
        }
    }
}

/// The controller as the demo sees it: a delay test answers with the demo's number after a moment; every other request
/// fails at once as if the core were away, so a refresh keeps what the page shows. Nothing goes to the network.
enum IOSDemoController {
    static let cache = ControllerClientCache { port, secret in
        ControllerClient(port: port, secret: secret, transport: answer)
    }

    @Sendable private static func answer(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url else { throw URLError(.badURL) }
        let parts = url.path.split(separator: "/").map(String.init)
        guard parts.count == 3, parts[0] == "proxies", parts[2] == "delay",
              let node = IOSDemo.nodes.first(where: { $0.name == parts[1] }) else {
            throw URLError(.cannotConnectToHost)
        }
        try await Task.sleep(for: .milliseconds(800))
        let status = node.delay == nil ? 503 : 200
        let body = Data(#"{"delay":\#(node.delay ?? 0)}"#.utf8)
        guard let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil) else {
            throw URLError(.badServerResponse)
        }
        return (body, response)
    }
}

/// Synthetic state for the review build. Never touches `NETunnelProviderManager`, the App Group, iCloud or the network:
/// `IOSProxyManager.init` returns right after `seed` when a demo is requested.
@MainActor
enum IOSDemo {
    /// Fills `manager` and returns true when `-demo` is set.
    static func seed(_ manager: IOSProxyManager) -> Bool {
        guard let mode = IOSDemoLaunch.mode else { return false }
        var state = IOSProxyManager.PersistedState()
        var profile = DefaultProfile.make().profile
        if mode == "empty" {
            profile.subscriptions = []
            profile.localSources = []
            state.profile = profile
            state.shareLinks = ""
            manager.state = state
            manager.vpnStatus = .disconnected
            SubscriptionNodeNames.register([], localSources: [])
            return true
        }

        profile.subscriptions = subscriptions
        profile.localSources = localSources
        state.profile = profile
        // `unrecognised`: one more manual line that is no node (a scheme the core does not import).
        let extra = IOSDemoLaunch.show == "unrecognised" ? ["wireguard://key@192.0.2.20:51820#WireGuard"] : []
        state.shareLinks = (manualLinks + extra).joined(separator: "\n")
        // Documentation hosts only: 编辑…'s 来源 shows the host, never the rest.
        state.secretURLs = ["sub-a1": "https://sub.example.com/api/v1/client?token=demo", "sub-b2": "https://xinghe.example.net/s?token=demo"]
        if IOSDemoLaunch.show?.hasPrefix("module") == true { state.modules = RouteModule.samples }
        if IOSDemoLaunch.show?.hasPrefix("tailscale") == true {
            state.profile?.tailscale = RoutingProfile.Tailscale(enabled: true, hostname: "rabbo-iphone")
        }
        if IOSDemoLaunch.show == "on-demand" { state.automation = IOSAutomationSettings(onDemandEnabled: true, trustedSSIDs: ["Home"]) }
        manager.state = state
        SubscriptionNodeNames.register(subscriptions, localSources: localSources)

        guard mode == "connected" else {
            manager.vpnStatus = .disconnected
            if mode == "off" {
                manager.storedToday = today
                manager.remembered.remember(live: proxies(profile: profile).policyGroups(profile: profile))
            }
            return true
        }
        connect(manager)
        manager.tailscaleStatus = tailscale
        manager.runtimeSnapshot = runtime
        manager.updateDelays { $0.record(.failed, for: "家宽 VLESS") }
        if IOSDemoLaunch.show == "testing" {
            manager.isTestingNodes = true
            for name in ["新加坡 01 · sub-a1", "香港 02 · sub-a1", "日本 02 · sub-a1", "首尔 01 · sub-b2"] {
                manager.updateDelays { $0.begin(name) }
            }
        }
        if IOSDemoLaunch.show == "select-error" { manager.selectError = "刷新节点列表后重试" }
        return true
    }

    private static var tailscale: TailscaleStatus? {
        switch IOSDemoLaunch.show {
        case "tailscale":
            return TailscaleStatus(state: .running, tailnet: "example.ts.net", suffix: "tail1234.ts.net", hostname: "rabbo-iphone",
                                   ips: ["100.64.0.7", "fd7a:115c:a1e0::7"], peers: [
                                    .init(name: "macbook-pro", ips: ["100.64.0.2", "fd7a:115c:a1e0::2"], online: true),
                                    .init(name: "nas", ips: ["100.64.0.5"], online: true),
                                    .init(name: "home-router", ips: ["100.64.0.9"], online: false),
                                   ])
        case "tailscale-login": return TailscaleStatus(state: .needsLogin)
        case "tailscale-lock": return TailscaleStatus(state: .stopped, problem: "tailnet-lock")
        default: return nil
        }
    }

    private static var runtime: IOSRuntimeSnapshot {
        IOSRuntimeSnapshot(physFootprintBytes: 21_400_000, peakFootprintBytes: 28_900_000, residentBytes: 33_100_000, activeConns: 7,
                           uploadTotal: 4_200_000, downloadTotal: 88_000_000, packetsIn: 184_220, packetsOut: 96_431, activeTCP: 24,
                           activeUDP: 6, dnsQueries: 1_382, sampledAt: Date(),
                           capacityDrops: ["availableBytes": 30_100_000, "tunPressure": 0, "tunTcpCurrent": 24, "tunTcpPeak": 61,
                                           "tunUdpCurrent": 6, "tunUdpPeak": 18, "tunUdpFlowFull": 0, "tunInputDropped": 0, "tunOutputDropped": 0])
    }

    private static var today: TrafficToday? {
        TrafficToday(day: TrafficToday.dayName(of: Date()), proxy: 1_395_864_371, direct: 3_650_722_201)
    }

    /// Connected, as after a start: the extension restores the choices made while off, so the select groups start on what the
    /// remembered groups say (none remembered: the demo's own).
    private static func connect(_ manager: IOSProxyManager) {
        guard let profile = manager.state.profile else { return }
        var response = proxies(profile: profile)
        for group in manager.remembered.model.groups where group.kind.isManual {
            if let current = group.current, response.proxies[group.name]?.all?.contains(current) == true {
                response.proxies[group.name]?.now = current
            }
        }
        manager.vpnStatus = .connected
        manager.connectedDate = Date().addingTimeInterval(-(32 * 60 + 59))
        manager.proxiesResponse = response
        manager.remembered.remember(live: manager.policyGroups)
        manager.downloadRateBytesPerSec = 2_202_009
        manager.uploadRateBytesPerSec = 12_800
        manager.todayTraffic = today
        manager.liveConnections = connections
    }

    /// The switch in the demo: on and off at once, never the tunnel manager.
    static func start(_ manager: IOSProxyManager) -> Bool {
        guard IOSDemoLaunch.isActive else { return false }
        connect(manager)
        return true
    }

    static func stop(_ manager: IOSProxyManager) -> Bool {
        guard IOSDemoLaunch.isActive else { return false }
        manager.vpnStatus = .disconnected
        manager.connectedDate = nil
        manager.proxiesResponse = nil
        manager.updateDelays { $0 = ManualDelays() }
        manager.liveConnections = []
        manager.todayTraffic = nil
        manager.storedToday = today
        manager.downloadRateBytesPerSec = 0
        manager.uploadRateBytesPerSec = 0
        return true
    }

    /// A node switch in the demo: the group's entry changes in place, as the core's would.
    static func select(_ manager: IOSProxyManager, group: String, node: String) -> Bool {
        guard IOSDemoLaunch.isActive, var response = manager.proxiesResponse, response.proxies[group] != nil else { return false }
        response.proxies[group]?.now = node
        manager.proxiesResponse = response
        manager.remembered.remember(live: manager.policyGroups)
        return true
    }

    private static let subscriptions = [
        RoutingProfile.Subscription(id: "sub-a1", name: "极光云"),
        RoutingProfile.Subscription(id: "sub-b2", name: "星河"),
    ]
    private static let localSources = [RoutingProfile.LocalSource(id: "loc-c3", name: "公司配置")]

    /// Share links of documentation hosts only (example.com, RFC 5737 addresses); never real nodes.
    private static let manualLinks = [
        "anytls://pw@node1.example.com:443#自建%20AnyTLS",
        "vless://00000000-0000-4000-8000-000000000000@node2.example.com:443?security=reality#自建%20VLESS%20Reality",
        "hysteria2://pw@node3.example.com:443#自建%20Hysteria%202",
        "vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443#家宽%20VLESS",
    ]

    struct Node: Sendable {
        var name: String
        var type: String
        /// nil: never tested; 0: timed out.
        var delay: Int?
    }

    nonisolated static let nodes: [Node] = [
        Node(name: "自建 AnyTLS", type: "AnyTLS", delay: 449),
        Node(name: "自建 VLESS Reality", type: "VLESS", delay: 683),
        Node(name: "自建 Hysteria 2", type: "Hysteria2", delay: 0),
        Node(name: "家宽 VLESS", type: "VLESS", delay: nil),
        Node(name: "香港 01 · sub-a1", type: "VLESS", delay: 86),
        Node(name: "香港 02 · sub-a1", type: "VLESS", delay: 132),
        Node(name: "日本 01 · sub-a1", type: "Hysteria2", delay: 214),
        Node(name: "日本 02 · sub-a1", type: "Hysteria2", delay: 640),
        Node(name: "美国 洛杉矶 CN2 GIA 家宽原生 04 · sub-a1", type: "Shadowsocks", delay: 1180),
        Node(name: "新加坡 01 · sub-a1", type: "Trojan", delay: nil),
        Node(name: "台湾 01 · sub-a1", type: "VLESS", delay: 154),
        Node(name: "美国 01 · sub-a1", type: "VLESS", delay: 1020),
        Node(name: "首尔 01 · sub-b2", type: "TUIC", delay: 377),
        Node(name: "东京 IPLC 专线 Premium Ultra 01 · sub-b2", type: "VLESS", delay: 96),
        Node(name: "法兰克福 01 · sub-b2", type: "Trojan", delay: 0),
        Node(name: "公司跳板 · loc-c3", type: "Shadowsocks", delay: 58),
    ]

    private static func proxies(profile: RoutingProfile) -> ProxiesResponse {
        var entries: [String: ProxyEntry] = [:]
        // `-demoShow outdated`: measured hours ago, so every latency is grey.
        let time = ISO8601DateFormatter().string(from: Date().addingTimeInterval(IOSDemoLaunch.show == "outdated" ? -3 * 3600 : 0))
        for node in nodes {
            entries[node.name] = ProxyEntry(name: node.name, type: node.type, history: node.delay.map { [.init(time: time, delay: $0)] })
        }
        entries["DIRECT"] = ProxyEntry(name: "DIRECT", type: "Direct")
        entries["REJECT"] = ProxyEntry(name: "REJECT", type: "Reject")
        let all = nodes.map(\.name)
        func group(_ name: String, _ type: String, now: String, _ members: [String]) {
            entries[name] = ProxyEntry(name: name, type: type, now: now, all: members)
        }
        group("节点选择", "Selector", now: IOSDemoLaunch.show == "auto" ? "自动选择" : "自建 AnyTLS", ["自动选择", "DIRECT"] + all)
        group("自动选择", "URLTest", now: "香港 01 · sub-a1", all)
        group("香港节点", "URLTest", now: "香港 01 · sub-a1", ["香港 01 · sub-a1", "香港 02 · sub-a1"])
        group("日本节点", "URLTest", now: "日本 01 · sub-a1", ["日本 01 · sub-a1", "日本 02 · sub-a1", "东京 IPLC 专线 Premium Ultra 01 · sub-b2"])
        group("美国节点", "URLTest", now: "美国 01 · sub-a1", ["美国 01 · sub-a1", "美国 洛杉矶 CN2 GIA 家宽原生 04 · sub-a1"])
        group("Claude", "Selector", now: "美国节点", ["节点选择", "香港节点", "日本节点", "美国节点", "DIRECT"])
        group("其他国外 AI", "Selector", now: "节点选择", ["节点选择", "美国节点", "DIRECT"])
        group("流媒体", "Selector", now: "节点选择", ["节点选择", "香港节点", "日本节点", "DIRECT"])
        group("Telegram", "Selector", now: "新加坡 01 · sub-a1", ["节点选择", "新加坡 01 · sub-a1", "DIRECT"])
        // The rest of the built-in service groups as the default profile stores them.
        for stored in profile.groups where entries[stored.name] == nil {
            group(stored.name, "Selector", now: stored.initial ?? "节点选择", stored.members)
        }
        let order = ["节点选择", "自动选择"] + profile.groups.map(\.name) + ["香港节点", "日本节点", "美国节点"]
        entries["GLOBAL"] = ProxyEntry(name: "GLOBAL", type: "Selector", now: "节点选择", all: order)
        return ProxiesResponse(proxies: entries)
    }

    private static var connections: [LiveConnectionEntry] {
        let started = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-1260))
        func conn(_ id: Int, host: String, ip: String, port: String = "443", up: Int64, down: Int64, chains: [String],
                  rule: String = "RuleSet", payload: String) -> LiveConnectionEntry {
            LiveConnectionEntry(id: "demo-\(id)", metadata: .init(destinationIP: ip, destinationPort: port, host: host),
                                upload: up, download: down, start: started, chains: chains, rule: rule, rulePayload: payload)
        }
        return [
            conn(1, host: "www.google.com", ip: "198.51.100.68", up: 88_473, down: 2_306_867,
                 chains: ["自建 AnyTLS", "节点选择", "谷歌服务"], payload: "geosite-google"),
            conn(2, host: "i.ytimg.com", ip: "198.51.100.14", up: 41_200, down: 19_503_513,
                 chains: ["自建 AnyTLS", "节点选择", "流媒体"], payload: "geosite-youtube"),
            conn(3, host: "api.anthropic.com", ip: "198.51.100.30", up: 120_300, down: 421_888,
                 chains: ["美国 01 · sub-a1", "美国节点", "Claude"], payload: "geosite-anthropic"),
            conn(4, host: "mmtls.weixin.qq.com", ip: "203.0.113.20", port: "80", up: 9_120, down: 36_864,
                 chains: ["DIRECT"], payload: "geosite-cn"),
            conn(5, host: "img-07.static-content.example-cdn-network.com", ip: "198.51.100.77", up: 2_048, down: 322_560,
                 chains: ["自建 AnyTLS", "节点选择"], payload: "geosite-global"),
            conn(6, host: "", ip: "203.0.113.9", port: "8443", up: 1_024, down: 4_096,
                 chains: ["香港 01 · sub-a1", "节点选择"], rule: "Match", payload: ""),
            conn(8, host: "gateway.icloud.com", ip: "203.0.113.41", up: 7_000, down: 90_112,
                 chains: ["DIRECT"], payload: "geosite-apple"),
        ]
    }
}
#endif
