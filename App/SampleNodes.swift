import Foundation

/// In-process stand-in for the core's REST controller, used by `--fixture sample`: same decode path as
/// the real client, but no socket is opened.
actor SampleController: ControllerAPI {
    private var response: ProxiesResponse

    private static let sampleJSON = """
    {"proxies": {
      "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择",
        "all":["节点选择","自动选择","Claude","OpenAI","Gemini","其他国外 AI","国内 AI","流媒体","Telegram","谷歌服务","微软服务","苹果服务","公司网络","香港 Reality","香港 Hysteria2","日本 Hysteria2","日本 Reality","新加坡 Reality","美国 Reality","美国 Hysteria2","家宽 VLESS","美国 家宽","备用 家宽","DIRECT"],"history":[]},
      "节点选择": {"name":"节点选择","type":"Selector","now":"香港 Reality",
        "all":["自动选择","香港 Reality","香港 Hysteria2","日本 Hysteria2","日本 Reality","新加坡 Reality","美国 Reality","美国 Hysteria2","家宽 VLESS","美国 家宽","备用 家宽","DIRECT"],"history":[]},
      "自动选择": {"name":"自动选择","type":"URLTest","now":"香港 Reality",
        "all":["香港 Reality","香港 Hysteria2","日本 Hysteria2","日本 Reality","新加坡 Reality","美国 Reality","美国 Hysteria2"],"history":[]},
      "美国 家宽 · 入口": {"name":"美国 家宽 · 入口","type":"URLTest","now":"日本 Reality","hidden":true,
        "all":["香港 Reality","香港 Hysteria2","日本 Hysteria2","日本 Reality","新加坡 Reality","美国 Reality","美国 Hysteria2"],"history":[]},
      "Claude": {"name":"Claude","type":"Selector","now":"美国 Reality",
        "all":["其他国外 AI","节点选择","自动选择","DIRECT","美国 Reality","美国 Hysteria2","新加坡 Reality","日本 Reality"],"history":[]},
      "OpenAI": {"name":"OpenAI","type":"Selector","now":"日本 Reality",
        "all":["其他国外 AI","节点选择","自动选择","DIRECT","美国 Reality","美国 Hysteria2","新加坡 Reality","日本 Reality"],"history":[]},
      "Gemini": {"name":"Gemini","type":"Selector","now":"其他国外 AI",
        "all":["其他国外 AI","节点选择","自动选择","DIRECT","美国 Reality","美国 Hysteria2","新加坡 Reality","日本 Reality"],"history":[]},
      "其他国外 AI": {"name":"其他国外 AI","type":"Selector","now":"美国 Reality",
        "all":["美国 Reality","美国 Hysteria2","新加坡 Reality","日本 Reality"],"history":[]},
      "国内 AI": {"name":"国内 AI","type":"Selector","now":"DIRECT",
        "all":["DIRECT","香港 Reality","日本 Reality"],"history":[]},
      "Telegram": {"name":"Telegram","type":"Selector","now":"新加坡 Reality",
        "all":["新加坡 Reality","香港 Reality","日本 Reality"],"history":[]},
      "谷歌服务": {"name":"谷歌服务","type":"Selector","now":"香港 Reality",
        "all":["香港 Reality","日本 Reality","美国 Hysteria2"],"history":[]},
      "微软服务": {"name":"微软服务","type":"Selector","now":"DIRECT",
        "all":["DIRECT","香港 Reality","日本 Reality"],"history":[]},
      "苹果服务": {"name":"苹果服务","type":"Selector","now":"DIRECT",
        "all":["DIRECT","香港 Reality","日本 Reality"],"history":[]},
      "流媒体": {"name":"流媒体","type":"Selector","now":"日本 Hysteria2",
        "all":["日本 Hysteria2","日本 Reality","香港 Hysteria2","新加坡 Reality"],"history":[]},
      "公司网络": {"name":"公司网络","type":"Selector","now":"DIRECT",
        "all":["香港 Reality","日本 Reality","DIRECT"],"history":[]},
      "香港 Reality": {"name":"香港 Reality","type":"Vless","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":86}]},
      "香港 Hysteria2": {"name":"香港 Hysteria2","type":"Hysteria2","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":112}]},
      "日本 Hysteria2": {"name":"日本 Hysteria2","type":"Hysteria2","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":143}]},
      "日本 Reality": {"name":"日本 Reality","type":"Vless","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":131}]},
      "新加坡 Reality": {"name":"新加坡 Reality","type":"Vless","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":742}]},
      "美国 Reality": {"name":"美国 Reality","type":"Vless","udp":false,"history":[{"time":"2026-10-07T10:00:00Z","delay":0}]},
      "美国 Hysteria2": {"name":"美国 Hysteria2","type":"Hysteria2","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":238}]},
      "家宽 VLESS": {"name":"家宽 VLESS","type":"Vless","udp":false,"history":[{"time":"2026-10-07T10:00:00Z","delay":214}]},
      "美国 家宽": {"name":"美国 家宽","type":"Vless","udp":false,"history":[{"time":"2026-10-07T10:00:00Z","delay":267}]},
      "备用 家宽": {"name":"备用 家宽","type":"Vless","history":[]},
      "香港 01 · a1b2c3d4": {"name":"香港 01 · a1b2c3d4","type":"Vless","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":64}]},
      "香港 02 · a1b2c3d4": {"name":"香港 02 · a1b2c3d4","type":"Vless","history":[{"time":"2026-10-07T10:00:00Z","delay":71}]},
      "日本 01 · a1b2c3d4": {"name":"日本 01 · a1b2c3d4","type":"Hysteria2","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":98}]},
      "日本 02 · a1b2c3d4": {"name":"日本 02 · a1b2c3d4","type":"Hysteria2","history":[{"time":"2026-10-07T10:00:00Z","delay":102}]},
      "新加坡 01 · a1b2c3d4": {"name":"新加坡 01 · a1b2c3d4","type":"Trojan","udp":false,"history":[{"time":"2026-10-07T10:00:00Z","delay":152}]},
      "美国 01 · a1b2c3d4": {"name":"美国 01 · a1b2c3d4","type":"Shadowsocks","udp":true,"history":[{"time":"2026-10-07T10:00:00Z","delay":231}]},
      "台北 01 · e5f6g7h8": {"name":"台北 01 · e5f6g7h8","type":"Vmess","history":[]},
      "首尔 01 · e5f6g7h8": {"name":"首尔 01 · e5f6g7h8","type":"Tuic","history":[]},
      "香港 01 · e5f6g7h8": {"name":"香港 01 · e5f6g7h8","type":"Vless","history":[]},
      "DIRECT": {"name":"DIRECT","type":"Direct","history":[]}
    }}
    """.sample

    private static let testedDelays: [String: DelayResult] = [
        "香港 Reality".sample: .milliseconds(79), "香港 Hysteria2".sample: .milliseconds(104), "日本 Hysteria2".sample: .milliseconds(151),
        "日本 Reality".sample: .milliseconds(127), "新加坡 Reality".sample: .milliseconds(742), "美国 Reality".sample: .timeout,
        "美国 Hysteria2".sample: .milliseconds(238), "家宽 VLESS".sample: .milliseconds(207), "美国 家宽".sample: .milliseconds(259),
    ]

    init() {
        response = Self.sampleResponse()
    }

    private static func sampleResponse() -> ProxiesResponse {
        // The literal above is valid; a failure here is a programming error caught the first time the fixture runs.
        var sample = try! JSONDecoder().decode(ProxiesResponse.self, from: Data(sampleJSON.utf8))
        addSubscriptionNodes(to: &sample)
        if LaunchOptions.largeSource, !LaunchOptions.singleSource { addLargeSourceNodes(to: &sample) }
        if LaunchOptions.oneSubscription, !LaunchOptions.singleSource { keepOnlyFirstSubscription(in: &sample) }
        reshapeServiceGroups(of: &sample)
        if LaunchOptions.showcase { keepWorkingNodes(in: &sample) }
        if LaunchOptions.legacyProfile { addLegacyRegionGroups(to: &sample) }
        if ProcessInfo.processInfo.arguments.contains("--unsupported-node") {
            sample.proxies["香港 Reality".sample]?.unsupported = ["network", "tfo"]
            sample.proxies["香港 Reality".sample]?.udp = false
            sample.proxies["自动选择"]?.all?.removeAll { $0 == "香港 Reality".sample }
            sample.proxies["自动选择"]?.now = "香港 Hysteria2".sample
        }
        return sample
    }

    /// What the sample core lists, as the app remembers it after a run (UX10): the groups the page shows while Rabbo is off.
    static func rememberedGroups() -> RememberedGroups {
        RememberedGroups(live: sampleResponse().policyGroups())
    }

    private static let subscriptionNodes = ["香港 01 · a1b2c3d4".sample, "香港 02 · a1b2c3d4".sample, "日本 01 · a1b2c3d4".sample, "日本 02 · a1b2c3d4".sample,
                                            "新加坡 01 · a1b2c3d4".sample, "美国 01 · a1b2c3d4".sample, "台北 01 · e5f6g7h8".sample, "首尔 01 · e5f6g7h8".sample,
                                            "香港 01 · e5f6g7h8".sample]

    /// The core lists every node, the subscriptions' too, in 节点选择 and 自动选择 (the literal above has the stored nodes only), so
    /// the page has enough nodes to be split by region.
    private static func addSubscriptionNodes(to response: inout ProxiesResponse) {
        if LaunchOptions.singleSource { return addOwnNodes(to: &response) }
        if var members = response.proxies["节点选择"]?.all, let direct = members.lastIndex(of: "DIRECT") {
            members.insert(contentsOf: subscriptionNodes, at: direct)
            response.proxies["节点选择"]?.all = members
        }
        response.proxies["自动选择"]?.all?.append(contentsOf: subscriptionNodes)
        if var order = response.proxies["GLOBAL"]?.all, let direct = order.lastIndex(of: "DIRECT") {
            order.insert(contentsOf: subscriptionNodes, at: direct)
            response.proxies["GLOBAL"]?.all = order
        }
    }

    /// `--large-source`: 极光云's ten more nodes, listed after the others in 节点选择 and 自动选择 (the service groups take every node from 节点选择).
    private static func addLargeSourceNodes(to response: inout ProxiesResponse) {
        let names = SampleConfiguration.largeSourceExtras.map { "\($0.name) · a1b2c3d4" }
        for (index, extra) in SampleConfiguration.largeSourceExtras.enumerated() {
            let sample = ProxyEntry.Sample(time: "2026-10-07T10:00:00Z", delay: 60 + index * 23)
            response.proxies[names[index]] = ProxyEntry(name: names[index], type: extra.type == "ss" ? "Shadowsocks" : extra.type.capitalized, history: [sample])
        }
        for group in ["节点选择", "自动选择", "GLOBAL"] {
            guard var members = response.proxies[group]?.all else { continue }
            members.insert(contentsOf: names, at: members.lastIndex(of: "DIRECT") ?? members.endIndex)
            response.proxies[group]?.all = members
        }
    }

    /// `--one-subscription`: no node of the user's own and no second subscription; every group lists the first subscription's nodes only.
    private static func keepOnlyFirstSubscription(in response: inout ProxiesResponse) {
        let groupTypes: Set<String> = ["Selector", "URLTest", "Direct"]
        let keep = Set(response.proxies.keys.filter { $0.hasSuffix(" · a1b2c3d4") })
        for (name, entry) in response.proxies where !groupTypes.contains(entry.type) && !keep.contains(name) {
            response.proxies[name] = nil
        }
        for (name, entry) in response.proxies {
            guard var members = entry.all else { continue }
            members.removeAll { response.proxies[$0] == nil }
            var entry = entry
            entry.all = members
            if let now = entry.now, response.proxies[now] == nil {
                entry.now = members.first { response.proxies[$0].map { !groupTypes.contains($0.type) } ?? false } ?? members.first
            }
            response.proxies[name] = entry
        }
    }

    /// `--showcase`: leaves out the nodes that show a problem and gives the slow ones an ordinary delay.
    private static func keepWorkingNodes(in response: inout ProxiesResponse) {
        for name in response.proxies.keys where name.hasSuffix("e5f6g7h8") || name.hasPrefix("备用 家宽".sample) || name.hasPrefix("美国 家宽".sample) {
            response.proxies[name] = nil
        }
        for (name, entry) in response.proxies {
            guard let members = entry.all else { continue }
            let kept = members.filter { response.proxies[$0] != nil }
            response.proxies[name]?.all = kept
        }
        for (name, delay) in ["新加坡 Reality".sample: 118, "美国 Reality".sample: 196, "美国 Hysteria2".sample: 174] {
            response.proxies[name]?.history = [ProxyEntry.Sample(time: "2026-10-07T10:00:00Z", delay: delay)]
        }
        response.proxies["Claude"]?.now = "美国 Hysteria2".sample
    }

    /// `--single-source`: the same nodes without a subscription behind them, named as the user would name their own, so one source
    /// has enough nodes to be split by region.
    private static func addOwnNodes(to response: inout ProxiesResponse) {
        // The second subscription's 香港 01 would repeat the first's name.
        let own = subscriptionNodes.map { name in
            (name, name == "香港 01 · e5f6g7h8".sample ? "香港 03".sample : name.components(separatedBy: " · ")[0])
        }
        for (old, new) in own {
            guard var entry = response.proxies[old] else { continue }
            entry.name = new
            response.proxies[new] = entry
            response.proxies[old] = nil
        }
        let names = own.map(\.1)
        if var members = response.proxies["节点选择"]?.all, let direct = members.lastIndex(of: "DIRECT") {
            members.insert(contentsOf: names, at: direct)
            response.proxies["节点选择"]?.all = members
        }
        response.proxies["自动选择"]?.all?.append(contentsOf: names)
        if var order = response.proxies["GLOBAL"]?.all, let direct = order.lastIndex(of: "DIRECT") {
            order.insert(contentsOf: names, at: direct)
            response.proxies["GLOBAL"]?.all = order
        }
    }

    /// The default profile's service groups (NF1): 节点选择, 自动选择, DIRECT and every node, each on the choice the sample shows.
    /// 谷歌服务 follows 节点选择. With `--legacy-profile` the region groups an older profile has stay in front of the nodes.
    private static func reshapeServiceGroups(of response: inout ProxiesResponse) {
        let nodes = response.proxies["节点选择"]?.all?.filter { $0 != "自动选择" && $0 != "DIRECT" } ?? []
        let regions = LaunchOptions.legacyProfile ? legacyRegionGroups.map(\.0) : []
        // Use the same membership as the default profile, including the parent of each AI service.
        for service in DefaultProfile.make().profile.groups {
            let name = service.name
            guard var group = response.proxies[name] else { continue }
            var members = service.members
            if let index = members.firstIndex(of: CoreDefaults.selectGroup) {
                members.insert(contentsOf: regions, at: index + 1)
            }
            group.all = members + nodes
            if name == "谷歌服务" { group.now = CoreDefaults.selectGroup }
            response.proxies[name] = group
        }
    }

    /// What an older profile still has (`--legacy-profile`): the default's former region url-test groups.
    private static let legacyRegionGroups: [(String, [String])] = [
        ("香港节点", ["香港 Reality".sample, "香港 Hysteria2".sample, "香港 01 · a1b2c3d4".sample, "香港 02 · a1b2c3d4".sample, "香港 01 · e5f6g7h8".sample]),
        ("台湾节点", ["台北 01 · e5f6g7h8".sample]),
        ("日本节点", ["日本 Hysteria2".sample, "日本 Reality".sample, "日本 01 · a1b2c3d4".sample, "日本 02 · a1b2c3d4".sample]),
        ("新加坡节点", ["新加坡 Reality".sample, "新加坡 01 · a1b2c3d4".sample]),
        ("韩国节点", ["首尔 01 · e5f6g7h8".sample]),
        ("美国节点", ["美国 Reality".sample, "美国 Hysteria2".sample, "美国 01 · a1b2c3d4".sample]),
    ]

    private static func addLegacyRegionGroups(to response: inout ProxiesResponse) {
        for (name, members) in legacyRegionGroups {
            response.proxies[name] = ProxyEntry(name: name, type: "URLTest", now: members[0], all: members, history: [])
        }
        response.proxies["GLOBAL"]?.all?.append(contentsOf: legacyRegionGroups.map(\.0))
    }

    /// The sample's delays always read as just measured, or as hours old with `--delays-outdated`.
    func proxies() async throws -> ProxiesResponse {
        var response = response
        let time = Date().addingTimeInterval(LaunchOptions.delaysOutdated ? -3 * 3600 : 0).formatted(.iso8601)
        for (name, entry) in response.proxies {
            guard let last = entry.history?.last else { continue }
            response.proxies[name]?.history = [ProxyEntry.Sample(time: time, delay: last.delay)]
        }
        return response
    }

    func select(group: String, node: String) async throws {
        response.proxies[group]?.now = node
    }

    func delay(of node: String) async throws -> DelayResult {
        // `--menubar-testing`: the test never ends, so the panel's node page can be reviewed while it runs.
        if LaunchOptions.menuBarTesting { try await Task.sleep(for: .seconds(600)) }
        try await Task.sleep(for: .milliseconds(Int.random(in: 150...700)))
        return Self.testedDelays[node] ?? .failed
    }

    func line(of node: String, refresh: Bool) async throws -> NodeLine? {
        try await Task.sleep(for: .milliseconds(refresh ? 900 : 200))
        guard let found = Self.sampleLines[node] else { return nil }
        // 重新检测 moves the time on; the path stays the sample's.
        return refresh ? NodeLine(line: found.line, isp: found.isp, rtt: found.rtt, stations: found.stations,
                                  measuredAt: Int64(Date().timeIntervalSince1970 * 1000)) : found
    }

    func quality(of node: String) async throws -> NodeQuality? {
        try await Task.sleep(for: .milliseconds(900))
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        if let found = Self.sampleQualities[node] {
            var updated = found
            updated.measuredAt = now
            return updated
        }
        return NodeQuality(attempts: 5, succeeded: 5, medianDelay: 186, minDelay: 172, maxDelay: 214, jitter: 14,
                           downloadBytes: 10_485_760, downloadDurationMs: 1420, downloadBps: 7_384_338, measuredAt: now)
    }

    /// LR2 review (`--fixture sample`): fast clean node and slower lossy node; the rest start untested so 检测 is visible.
    static let sampleQualities: [String: NodeQuality] = {
        let launch = Int64(SampleFlows.launch.timeIntervalSince1970 * 1000) - 3 * 60_000
        return [
            "香港 Reality".sample: NodeQuality(attempts: 5, succeeded: 5, medianDelay: 79, minDelay: 74, maxDelay: 88, jitter: 5,
                                        downloadBytes: 10_485_760, downloadDurationMs: 845, downloadBps: 12_409_183, measuredAt: launch),
            "日本 Reality".sample: NodeQuality(attempts: 5, succeeded: 4, medianDelay: 127, minDelay: 112, maxDelay: 168, jitter: 22,
                                        downloadBytes: 5_242_880, downloadDurationMs: 2480, downloadBps: 2_114_064, measuredAt: launch),
        ]
    }()

    /// LR1 review (`--fixture sample`): the lines the store starts with and 检测 / 测速 answer. 日本 Hysteria2 and the rest have none.
    static let sampleLines: [String: NodeLine] = {
        let launch = Int64(SampleFlows.launch.timeIntervalSince1970 * 1000) - 4 * 60_000
        let home = NodeLine.Station(name: "本地网络", rtt: 8, hops: ["192.168.100.1", "192.168.1.1", "100.84.0.1"])
        func server(_ name: String, _ rtt: Int?, _ address: String) -> NodeLine.Station { .init(name: name, rtt: rtt, hops: [address]) }
        func cn2(_ host: String) -> NodeLine {
            NodeLine(line: "CN2 GIA", isp: "电信".sample, rtt: 159, stations: [
                home, .init(name: "电信 CN2".sample, rtt: 170, hops: ["59.43.46.82", "59.43.130.206", "59.43.246.118", "59.43.88.88"]),
                server(host, 159, "198.51.100.28")], measuredAt: launch)
        }
        let telecom163 = NodeLine(line: "163", isp: "电信".sample, rtt: 194, stations: [
            home, .init(name: "电信 163".sample, rtt: 180, hops: ["202.97.61.222", "202.97.89.146"]),
            .init(name: "境外".sample, rtt: 180, hops: ["4.15.125.53", "4.69.219.206"]), server("jp2.example.com", 194, "203.0.113.209")], measuredAt: launch)
        let relay = NodeLine(line: "国内中转".sample, isp: "电信".sample, rtt: 31, stations: [
            home, .init(name: "电信 163".sample, rtt: 24, hops: ["202.97.12.34"]), server("sg.example.com", 31, "47.100.1.1")], measuredAt: launch)
        let taken = NodeLine(line: NodeLine.takeover, isp: "电信".sample, rtt: 157, stations: [
            home, .init(name: "电信 CN2".sample, rtt: 160, hops: ["59.43.246.118"]), server("us.example.com", 157, "203.0.113.7")], measuredAt: launch)
        let unknown = NodeLine(line: NodeLine.unknown, isp: nil, rtt: 238, stations: [home, server("us2.example.com", 238, "198.51.100.9")], measuredAt: launch)
        return [
            "香港 Reality".sample: cn2("hk.example.com"), "香港 Hysteria2".sample: cn2("hk2.example.com"), "日本 Reality".sample: telecom163, "新加坡 Reality".sample: relay,
            "美国 Reality".sample: LaunchOptions.showcase ? unknown : taken, "美国 Hysteria2".sample: unknown,
            // A chained node's path is its entry's (香港 Reality): the same server, so the same stations.
            "家宽 VLESS".sample: cn2("hk.example.com"),
        ]
    }()

    func connections() async throws -> ConnectionsResponse {
        // 概览 review: `--overview unavailable` is a controller that does not answer, `idle` connections that stand still.
        if LaunchOptions.overview == "unavailable" { throw URLError(.cannotConnectToHost) }
        let entries = SampleFlows.liveConnections(now: LaunchOptions.overview == "idle" ? SampleFlows.launch : Date())
        return ConnectionsResponse(connections: entries, uploadTotal: entries.reduce(0) { $0 + $1.upload },
                                   downloadTotal: entries.reduce(0) { $0 + $1.download })
    }

    /// The core's last completed minute, as the live connections' growing counters would have filled it (`--overview idle` stands
    /// still, so it is empty; `unavailable` does not answer).
    func trafficMinute() async throws -> TrafficMinute? {
        if LaunchOptions.overview == "unavailable" { throw URLError(.cannotConnectToHost) }
        return SampleFlows.trafficMinute(endingAt: MinuteFetchSchedule.boundary(of: Date()))
    }

    /// The counters the rate tiles sample; `--menubar-rates wide` makes them grow at 12.4 MB/s down and 980 KB/s up.
    func trafficSummary() async throws -> TrafficSummaryResponse {
        if LaunchOptions.menuBarRates == "wide" {
            let seconds = Date().timeIntervalSince(SampleFlows.launch)
            return TrafficSummaryResponse(uploadTotal: Int64(seconds * 980_000), downloadTotal: Int64(seconds * 12_400_000), count: 1)
        }
        let response = try await connections()
        let up = response.uploadTotal ?? response.connections.reduce(0) { $0 + $1.upload }
        let down = response.downloadTotal ?? response.connections.reduce(0) { $0 + $1.download }
        return TrafficSummaryResponse(uploadTotal: up, downloadTotal: down, count: response.connections.count)
    }

    func ruleProviders() async throws -> RuleProvidersResponse { SampleConfiguration.ruleProviders() }

    func updateRuleProvider(name: String) async throws {
        try await Task.sleep(for: .milliseconds(Int.random(in: 100...400)))
    }
}

/// Controller stand-in for fixtures without sample data: nothing is reachable, nothing is opened.
struct OfflineController: ControllerAPI {
    func proxies() async throws -> ProxiesResponse { throw URLError(.notConnectedToInternet) }
    func select(group: String, node: String) async throws { throw URLError(.notConnectedToInternet) }
    func delay(of node: String) async throws -> DelayResult { throw URLError(.notConnectedToInternet) }
    func connections() async throws -> ConnectionsResponse { throw URLError(.notConnectedToInternet) }
    func ruleProviders() async throws -> RuleProvidersResponse { throw URLError(.notConnectedToInternet) }
    func updateRuleProvider(name: String) async throws { throw URLError(.notConnectedToInternet) }
}
