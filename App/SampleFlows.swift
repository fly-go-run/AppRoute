import Foundation

/// Synthetic flows for `--fixture sample`: browser helpers, an Electron app, terminal tools, an IDE child process,
/// IP-only and unattributed flows, with every way a flow can be handled, and the core's side (rule, chain, bytes) for
/// most of them, so the 连接 page can show every kind of decision chain.
enum SampleFlows {
    /// Flows are dated relative to the first use, so the flow store and the sample controller agree on every start time.
    static let launch = Date()

    private struct Source {
        var signing: String
        var exec: String
        var bundle: String?
        var bundleID: String?
        var team: String?
        /// The signing identifier the extension verified (a tool outside any bundle with an Apple-anchored signature).
        var verifiedSigning: String?
    }

    private static let chrome = Source(
        signing: "com.google.Chrome.helper",
        exec: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
        bundle: "/Applications/Google Chrome.app", bundleID: "com.google.Chrome", team: "EQHXZ8M8AV")
    private static let slack = Source(
        signing: "com.tinyspeck.slackmacgap.helper",
        exec: "/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper",
        bundle: "/Applications/Slack.app", bundleID: "com.tinyspeck.slackmacgap", team: "BQR82RBBHL")
    /// A self-updating signed tool seen at two version paths: one row on 应用, the newest version shown.
    private static let claudeOld = Source(
        signing: "com.anthropic.claude-code", exec: "/Users/alice/.local/share/claude/versions/2.1.2", team: "Q6L2SF6YDW",
        verifiedSigning: "com.anthropic.claude-code")
    private static let claudeNew = Source(
        signing: "com.anthropic.claude-code", exec: "/Users/alice/.local/share/claude/versions/2.1.3", team: "Q6L2SF6YDW",
        verifiedSigning: "com.anthropic.claude-code")
    private static let curl = Source(signing: "com.apple.curl", exec: "/usr/bin/curl")
    private static let cursor = Source(
        signing: "node", exec: "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node",
        bundle: "/Applications/Cursor.app", bundleID: "com.todesktop.230313mzl4w4u92", team: "VDXQ22DGB9")
    private static let wechat = Source(
        signing: "com.tencent.xinWeChat", exec: "/Applications/WeChat.app/Contents/MacOS/WeChat",
        bundle: "/Applications/WeChat.app", bundleID: "com.tencent.xinWeChat", team: "5A4RE8SF68")
    private static let thunder = Source(
        signing: "com.xunlei.Thunder", exec: "/Applications/Thunder.app/Contents/MacOS/Thunder",
        bundle: "/Applications/Thunder.app", bundleID: "com.xunlei.Thunder", team: "SAMPLE0000")
    private static let safari = Source(
        signing: "com.apple.Safari", exec: "/Applications/Safari.app/Contents/MacOS/Safari",
        bundle: "/Applications/Safari.app", bundleID: "com.apple.Safari", team: nil)
    private static let telegram = Source(
        signing: "ru.keepcoder.Telegram", exec: "/Applications/Telegram.app/Contents/MacOS/Telegram",
        bundle: "/Applications/Telegram.app", bundleID: "org.telegram.desktop", team: "6N38VWS5BX")
    /// Shadowrocket's packet tunnel (a signed process inside the app bundle): its connections are the proxy client's own.
    private static let shadowrocket = Source(
        signing: "com.liguangming.Shadowrocket.PacketTunnel",
        exec: "/Applications/Shadowrocket.app/Contents/PlugIns/MacPacketTunnel.appex/Contents/MacOS/MacPacketTunnel",
        bundle: "/Applications/Shadowrocket.app", bundleID: "com.liguangming.Shadowrocket", team: "JBJ55K5C9X")
    /// Two tools of a client that run from a temporary folder, unsigned: the `.devTools` path entry collects both.
    private static let gjHost = Source(signing: "a.out", exec: "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon")
    private static let gjAgent = Source(signing: "a.out", exec: "/private/tmp/.devTools/Security/1.2/Security_release_mac.bin")
    /// The same client's one-file tool, unpacked to a fresh folder on every run: no policy covers it, so 按路径添加 has something to catch.
    private static let gjOnefile = Source(signing: "a.out", exec: "/private/tmp/onefile_4242_1760000000_1/Security_release_mac.bin")
    private static let mdns = Source(signing: "com.apple.mDNSResponder", exec: "/usr/sbin/mDNSResponder")

    /// What the sample config's policies make the core do: the policy line, the target group and the node behind it.
    private struct Route {
        var rule: String
        var payload: String
        var chain: [String]
        /// The entry a chained node dialled through (C1), as the core reports it.
        var entry: [String]?
    }

    private static let chromeRoute = Route(rule: "InUser", payload: "com.google.Chrome",
                                           chain: ["流媒体 · 可回退", "流媒体", "日本 Hysteria2".sample])
    private static let cursorRoute = Route(rule: "InUser", payload: "com.todesktop.230313mzl4w4u92",
                                           chain: ["Claude", "美国 Hysteria2".sample])
    /// Telegram's policy points at 家宽 VLESS, which connects through 香港 Reality (链式代理).
    private static let telegramRoute = Route(rule: "InUser", payload: "org.telegram.desktop",
                                             chain: ["家宽 VLESS · 可回退".sample, "家宽 VLESS".sample], entry: ["香港 Reality".sample])
    private static let matchRoute = Route(rule: "Match", payload: "", chain: ["节点选择", "香港 Reality".sample])

    /// A flow the 连接 page explains with a specific chain; `age` is seconds before `launch`.
    private struct Scenario {
        var age: TimeInterval
        var source: Source
        var host: String?
        var endpoint: String
        var proto = "tcp"
        var handling: FlowHandling
        var reason: String?
        var route: Route?
        /// A core connection the controller still lists: the sample controller reports it with growing traffic.
        var livePort: UInt16?
        /// The core could not dial: its closing update carries only the closing time.
        var dialFailure = false
        /// Seconds the connection lasted, for those that ended.
        var lasted: TimeInterval = 4
        /// The core's classified failure for a flow that kept its decision (`FlowFailure`).
        var failure: String?
        /// The host the core sniffed for an IP-only flow.
        var effectiveHost: String?
        /// A port-53 flow the core answered itself (`FlowDNS`), with the queries it answered and failed.
        var dns: String?
        var dnsAnswered: Int64 = 0
        var dnsFailed: Int64 = 0
    }

    private static let scenarios = LaunchOptions.showcase ? showcaseScenarios : reviewScenarios

    private static let reviewScenarios: [Scenario] = [
        Scenario(age: 134, source: cursor, host: "api.anthropic.com", endpoint: "160.79.104.10:443", handling: .core,
                 route: cursorRoute, livePort: 40123),
        Scenario(age: 21, source: telegram, host: "web.telegram.org", endpoint: "149.154.167.99:443", handling: .core,
                 route: telegramRoute, livePort: 40126, lasted: 12),
        Scenario(age: 42, source: chrome, host: "www.youtube.com", endpoint: "142.250.66.14:443", handling: .core,
                 route: chromeRoute, livePort: 40124),
        Scenario(age: 15, source: curl, host: "api.openai.com", endpoint: "104.18.33.45:443", handling: .core,
                 route: matchRoute, livePort: 40125),
        Scenario(age: 75, source: chrome, host: "cdn.example-video.net", endpoint: "203.0.113.20:443", handling: .core,
                 route: Route(rule: "InUser", payload: "com.google.Chrome", chain: ["流媒体 · 可回退", "DIRECT"]), lasted: 8),
        // The target (流媒体) did not serve it: the fallback group sent it to 自动选择.
        Scenario(age: 66, source: chrome, host: "vimeo.com", endpoint: "151.101.64.217:443", handling: .core,
                 route: Route(rule: "InUser", payload: "com.google.Chrome", chain: ["流媒体 · 可回退", "自动选择", "香港 Reality".sample]),
                 lasted: 6),
        // A chained node whose entry is gone: the hidden entry group holds REJECT only, so the dial through it failed.
        Scenario(age: 38, source: curl, host: "backup.example.com", endpoint: "198.51.100.40:443", handling: .core,
                 route: Route(rule: "DomainSuffix", payload: "backup.example.com", chain: ["备用 家宽".sample],
                              entry: ["备用 家宽 · 入口".sample, "REJECT"]),
                 lasted: 0, failure: FlowFailure.refused),
        // A node that did not answer in time.
        Scenario(age: 26, source: cursor, host: "api.example-llm.com", endpoint: "203.0.113.55:443", handling: .core,
                 route: cursorRoute, lasted: 5, failure: FlowFailure.timeout),
        Scenario(age: 28, source: curl, host: "baidu.com", endpoint: "110.242.68.66:443", handling: .core,
                 route: Route(rule: "GeoSite", payload: "cn", chain: ["DIRECT"]), livePort: 40128, lasted: 1),
        // 概览 shows seven apps with live traffic: six and 其他.
        Scenario(age: 90, source: safari, host: "www.apple.com", endpoint: "17.253.144.10:443", handling: .core,
                 route: matchRoute, livePort: 40130),
        Scenario(age: 60, source: curl, host: "ads.example.com", endpoint: "198.51.100.7:443", handling: .core,
                 route: Route(rule: "DomainSuffix", payload: "ads.example.com", chain: ["REJECT"]), lasted: 0),
        // A strict app whose group (公司网络) was switched to DIRECT: the core refused to dial.
        Scenario(age: 9, source: safari, host: "intranet.example.com", endpoint: "10.20.30.40:443", handling: .core,
                 route: Route(rule: "InUser", payload: "com.apple.Safari", chain: ["公司网络".sample, "DIRECT"]), lasted: 0,
                 failure: FlowFailure.strictDirect),
        // IN1: an office name goes DIRECT by the built-in rule (non-strict apps only), to the address the system resolved.
        Scenario(age: 13, source: curl, host: "wiki.corp.example.com", endpoint: "10.20.30.41:443", handling: .core,
                 route: Route(rule: "AND", payload: "((DomainSuffix,corp.example.com) && (InName,rabbo))", chain: ["DIRECT"]),
                 lasted: 3),
        // UDP (U1): QUIC to a destination whose policy is a proxy is closed so the browser falls back to TCP; a call's media
        // goes through the node the rules pick; DNS the app sends itself goes where the rules say.
        Scenario(age: 24, source: chrome, host: "www.youtube.com", endpoint: "142.250.66.14:443", proto: "udp", handling: .core,
                 route: chromeRoute, lasted: 0, failure: FlowFailure.quicBlocked),
        // The matched node cannot carry UDP: the datagram is dropped, never sent direct.
        Scenario(age: 14, source: slack, host: nil, endpoint: "74.125.250.129:3478", proto: "udp", handling: .core,
                 route: Route(rule: "InUser", payload: "com.tinyspeck.slackmacgap", chain: ["节点选择", "香港 Reality".sample]),
                 lasted: 0, failure: FlowFailure.udpUnsupported),
        Scenario(age: 31, source: slack, host: nil, endpoint: "74.125.250.129:19302", proto: "udp", handling: .core,
                 route: matchRoute, livePort: 40129, lasted: 70),
        Scenario(age: 46, source: curl, host: nil, endpoint: "223.5.5.5:53", proto: "udp", handling: .core,
                 route: Route(rule: "GeoIP", payload: "cn", chain: ["DIRECT"]), lasted: 1),
        // DNS1: a query to the router that would leave through a node is answered by the core: by DoH through the node for a
        // strict app, by the core's own resolver for the others.
        Scenario(age: 12, source: cursor, host: nil, endpoint: "192.168.1.1:53", proto: "udp", handling: .core,
                 route: cursorRoute, lasted: 40, dns: FlowDNS.doh, dnsAnswered: 14),
        Scenario(age: 17, source: telegram, host: nil, endpoint: "192.168.1.1:53", proto: "udp", handling: .core,
                 route: telegramRoute, lasted: 25, dns: FlowDNS.core, dnsAnswered: 6),
        // IN1: a non-strict app's query for an office name goes unchanged to the resolver it asked.
        Scenario(age: 10, source: telegram, host: nil, endpoint: "10.20.30.1:53", proto: "udp", handling: .core,
                 route: Route(rule: "InUser", payload: "org.telegram.desktop", chain: ["DIRECT"]), lasted: 20, dns: FlowDNS.forward, dnsAnswered: 4),
        // The node was down: every query got SERVFAIL.
        Scenario(age: 8, source: cursor, host: nil, endpoint: "192.168.1.1:53", proto: "udp", handling: .core,
                 route: cursorRoute, lasted: 6, failure: FlowFailure.dns, dns: FlowDNS.doh, dnsFailed: 3),
        // An IP-only flow: the core sniffed the TLS server name.
        Scenario(age: 18, source: curl, host: nil, endpoint: "93.184.216.34:443", handling: .core,
                 route: matchRoute, lasted: 2, effectiveHost: "example.com"),
        Scenario(age: 37, source: curl, host: "unreachable.example.net", endpoint: "203.0.113.99:443", handling: .core,
                 dialFailure: true, lasted: 3),
        Scenario(age: 20, source: cursor, host: "marketplace.cursorapi.com", endpoint: "104.18.1.1:443",
                 handling: .rejected, reason: FlowReason.strict),
        Scenario(age: 11, source: cursor, host: "update.cursor.sh", endpoint: "104.18.2.2:443",
                 handling: .failed, reason: FlowReason.strict),
        // Enhanced mode (EM1): a fake IP curl still held from before the core went down cannot go back to the system.
        Scenario(age: 7, source: curl, host: "www.bilibili.com", endpoint: "198.18.0.9:443",
                 handling: .failed, reason: FlowReason.coreUnavailable),
        Scenario(age: 33, source: curl, host: "example.org", endpoint: "93.184.216.34:443", handling: .direct,
                 reason: FlowReason.paused),
        Scenario(age: 48, source: thunder, host: "upload.xunlei.com", endpoint: "119.147.0.1:443", handling: .rejected,
                 reason: FlowReason.blocked),
        // Another proxy client's tunnel (D1c): handed back to the system whatever the app's policy says, except 拦截.
        Scenario(age: 19, source: shadowrocket, host: nil, endpoint: "198.18.0.2:53", proto: "udp", handling: .direct,
                 reason: FlowReason.protectedClient),
        Scenario(age: 29, source: shadowrocket, host: "gateway.example.net", endpoint: "203.0.113.77:443", handling: .direct,
                 reason: FlowReason.protectedClient),
        Scenario(age: 700, source: claudeOld, host: "api.anthropic.com", endpoint: "160.79.104.10:443", handling: .core,
                 route: matchRoute, lasted: 30),
        Scenario(age: 23, source: claudeNew, host: "statsig.anthropic.com", endpoint: "160.79.104.12:443", handling: .core,
                 route: matchRoute, livePort: 40127, lasted: 3),
        Scenario(age: 52, source: wechat, host: "szshort.weixin.qq.com", endpoint: "183.3.224.139:443", handling: .direct),
        // An app whose audit token could not be resolved, so it might be one that must not connect.
        Scenario(age: 5, source: Source(signing: "com.example.vanished", exec: ""), host: nil,
                 endpoint: "93.184.216.34:443", handling: .rejected, reason: FlowReason.unidentified),
    ]

    // MARK: Showcase (`--showcase`)

    private static let systemSafari = Source(
        signing: "com.apple.Safari", exec: "/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
        bundle: "/System/Cryptexes/App/System/Applications/Safari.app", bundleID: "com.apple.Safari")
    private static let notion = Source(
        signing: "notion.id", exec: "/Applications/Notion.app/Contents/MacOS/Notion", bundle: "/Applications/Notion.app", bundleID: "notion.id",
        team: "SAMPLE0000")
    private static let music = Source(
        signing: "com.tencent.QQMusicMac", exec: "/Applications/QQMusic.app/Contents/MacOS/QQMusic", bundle: "/Applications/QQMusic.app",
        bundleID: "com.tencent.QQMusicMac", team: "SAMPLE0000")
    private static let git = Source(signing: "com.apple.git", exec: "/usr/bin/git")

    /// The routes behind `SampleConfiguration.showcasePolicies`, and the built-in rules for the apps that follow the default.
    private static let showcaseScenarios: [Scenario] = {
        func policy(_ source: Source, _ chain: [String]) -> Route { Route(rule: "InUser", payload: source.bundleID ?? source.signing, chain: chain) }
        let direct = Route(rule: "GeoSite", payload: "cn", chain: ["DIRECT"])
        let video = Route(rule: "RuleSet", payload: "geosite-youtube", chain: ["流媒体", "日本 Hysteria2".sample])
        let chromeNode = policy(chrome, ["香港 Reality · 可回退".sample, "香港 Reality".sample])
        let slackNode = policy(slack, ["香港 Reality".sample])
        let telegramNode = policy(telegram, ["Telegram · 可回退", "Telegram", "新加坡 Reality".sample])
        let gitNode = Route(rule: "ProcessPath", payload: git.exec, chain: ["日本 Reality · 可回退".sample, "日本 Reality".sample])
        let claudeNode = Route(rule: "InUser", payload: claudeNew.signing, chain: ["Claude", "美国 Hysteria2".sample])
        func open(_ age: TimeInterval, _ source: Source, _ host: String, _ endpoint: String, _ route: Route, live port: UInt16? = nil,
                  lasted: TimeInterval = 4) -> Scenario {
            Scenario(age: age, source: source, host: host, endpoint: endpoint, handling: .core, route: route, livePort: port, lasted: lasted)
        }
        return [
            open(2, chrome, "docs.github.com", "185.199.108.154:443", chromeNode, lasted: 1),
            open(4, git, "github.com", "20.205.243.166:443", gitNode, live: 40126),
            open(6, wechat, "szshort.weixin.qq.com", "183.3.224.139:443", direct, lasted: 2),
            open(9, systemSafari, "www.youtube.com", "142.250.66.14:443", video, live: 40130),
            open(11, claudeNew, "api.anthropic.com", "160.79.104.10:443", claudeNode, live: 40129),
            open(14, notion, "www.notion.so", "104.18.39.102:443", matchRoute, live: 40125),
            open(17, chrome, "www.google.com", "142.250.66.4:443", chromeNode, live: 40123),
            open(19, music, "u.y.qq.com", "101.227.134.27:443", direct, live: 40127),
            open(22, slack, "wss-primary.slack.com", "3.0.120.8:443", slackNode, live: 40128),
            open(25, telegram, "web.telegram.org", "149.154.167.99:443", telegramNode, live: 40124),
            open(28, systemSafari, "i.ytimg.com", "142.250.66.22:443", video, lasted: 3),
            open(31, chrome, "developer.apple.com", "17.253.144.10:443", chromeNode, lasted: 6),
            open(35, wechat, "mmbiz.qpic.cn", "183.3.226.92:443", direct, lasted: 5),
            open(38, git, "objects.githubusercontent.com", "185.199.111.133:443", gitNode, lasted: 12),
            open(41, systemSafari, "www.bilibili.com", "119.3.70.188:443", direct, lasted: 9),
            open(46, slack, "files.slack.com", "54.230.10.12:443", slackNode, lasted: 8),
            open(50, claudeNew, "statsig.anthropic.com", "160.79.104.12:443", claudeNode, lasted: 3),
            open(55, notion, "api.notion.com", "104.18.42.99:443", matchRoute, lasted: 7),
            open(61, chrome, "fonts.gstatic.com", "142.250.66.3:443", chromeNode, lasted: 2),
            open(66, music, "dl.stream.qqmusic.qq.com", "113.105.155.10:443", direct, lasted: 44),
            open(72, systemSafari, "www.apple.com", "17.253.144.11:443", direct, lasted: 4),
            open(79, telegram, "cdn4.telegram-cdn.org", "149.154.167.51:443", telegramNode, lasted: 6),
            open(85, chrome, "en.wikipedia.org", "103.102.166.224:443", chromeNode, lasted: 5),
            open(93, git, "gitlab.com", "172.65.251.78:443", gitNode, lasted: 10),
            open(101, wechat, "res.wx.qq.com", "183.3.226.21:443", direct, lasted: 3),
            open(112, notion, "file.notion.so", "104.18.39.103:443", matchRoute, lasted: 14),
            open(124, systemSafari, "news.ycombinator.com", "209.216.230.207:443", matchRoute, lasted: 4),
            open(137, slack, "app.slack.com", "54.230.10.13:443", slackNode, lasted: 5),
            open(144, slack, "a.slack-edge.com", "18.165.83.21:443", slackNode, lasted: 2),
            open(151, chrome, "stackoverflow.com", "104.18.32.7:443", chromeNode, lasted: 6),
            open(166, claudeNew, "api.anthropic.com", "160.79.104.10:443", claudeNode, lasted: 31),
            open(172, slack, "slack.com", "3.0.120.9:443", slackNode, lasted: 3),
            open(184, systemSafari, "www.zhihu.com", "103.41.167.234:443", direct, lasted: 7),
        ]
    }()

    static func batch(now: Date = launch) -> FlowLogBatch {
        let sources: [(Source, [(String?, String, String, FlowHandling)])] = LaunchOptions.showcase ? [] : [
            (chrome,
             [("www.google.com", "142.250.66.4:443", "tcp", .core), ("github.com", "20.205.243.166:443", "tcp", .core)]),
            (slack,
             [("wss-primary.slack.com", "3.0.120.8:443", "tcp", .core), ("app.slack.com", "54.230.10.12:443", "tcp", .core)]),
            (curl, [("api.openai.com", "104.18.33.45:443", "tcp", .core), (nil, "1.1.1.1:443", "tcp", .core)]),
            (cursor, [("registry.npmjs.org", "104.16.24.34:443", "tcp", .core), (nil, "104.16.24.34:443", "tcp", .failed)]),
            // WeChat's policy is 直连, so the extension never hands its flows to the core.
            (wechat, [(nil, "183.3.224.139:8080", "tcp", .direct), ("szshort.weixin.qq.com", "183.3.224.139:443", "tcp", .direct)]),
            (mdns, [(nil, "223.5.5.5:53", "udp", .direct)]),
            (gjHost, [(nil, "203.0.113.20:443", "tcp", .direct)]),
            (gjAgent, [(nil, "203.0.113.21:443", "tcp", .direct)]),
            (gjOnefile, [(nil, "203.0.113.22:443", "tcp", .direct)]),
        ]

        var batch = FlowLogBatch()
        var seconds = 0.0
        var nextPort: UInt16 = 41000
        for round in 0..<6 {
            for (source, targets) in sources {
                for (index, target) in targets.enumerated() where (round + index) % 2 == 0 || round == 0 {
                    seconds += 1.7
                    let reason = target.3 == .failed && source.bundleID == cursor.bundleID ? FlowReason.strict : nil
                    var record = makeRecord(source, at: now.addingTimeInterval(-600 + seconds), host: target.0,
                                            endpoint: target.1, proto: target.2, handling: target.3, reason: reason,
                                            pid: 4000 + Int32(batch.records.count % 40))
                    if target.3 == .core {
                        record.coreSourcePort = nextPort
                        nextPort += 1
                        batch.updates.append(update(for: record, route: baseRoute(for: source), lasted: 1 + seconds.truncatingRemainder(dividingBy: 9),
                                                    index: batch.records.count))
                    }
                    batch.records.append(record)
                }
            }
        }
        for (index, scenario) in scenarios.enumerated() {
            var record = makeRecord(scenario.source, at: now.addingTimeInterval(-scenario.age), host: scenario.host,
                                    endpoint: scenario.endpoint, proto: scenario.proto, handling: scenario.handling,
                                    reason: scenario.reason, pid: 4100 + Int32(index * 7))
            if scenario.source.exec.isEmpty { record.executablePath = nil }
            if scenario.handling == .core { record.coreSourcePort = scenario.livePort ?? nextPort + UInt16(index) }
            if scenario.dialFailure {
                batch.updates.append(FlowUpdate(flowID: record.id, timestamp: record.timestamp.addingTimeInterval(scenario.lasted),
                                                closedAt: record.timestamp.addingTimeInterval(scenario.lasted)))
            }
            if let route = scenario.route {
                var line = update(for: record, route: route, lasted: scenario.lasted, index: index)
                if scenario.livePort != nil {
                    // A running connection: the extension has only reported the rule so far.
                    line.closedAt = nil
                    line.uploadBytes = nil
                    line.downloadBytes = nil
                }
                line.effectiveHost = scenario.effectiveHost
                if let dns = scenario.dns {
                    (line.dns, line.dnsAnswered, line.dnsFailed) = (dns, scenario.dnsAnswered, scenario.dnsFailed)
                    // A query and its answer are small: about 80 bytes up and 250 down each.
                    let queries = scenario.dnsAnswered + scenario.dnsFailed
                    line.uploadBytes = queries * 80
                    line.downloadBytes = scenario.dnsFailed > 0 && scenario.dnsAnswered == 0 ? queries * 40 : queries * 250
                }
                if let failure = scenario.failure {
                    line.failure = failure
                    line.elapsedMs = 0
                    line.uploadBytes = nil
                    line.downloadBytes = nil
                }
                batch.updates.append(line)
            }
            batch.records.append(record)
        }
        batch.records.sort { $0.timestamp < $1.timestamp }
        return batch
    }

    /// The controller's `/connections` for the sample's running connections, with traffic that grows as time passes.
    static func liveConnections(now: Date = Date()) -> [LiveConnectionEntry] {
        let bursty = LaunchOptions.overview == "bursty"
        return scenarios.compactMap { scenario in
            guard let port = scenario.livePort, let route = scenario.route else { return nil }
            let start = launch.addingTimeInterval(-scenario.age)
            let elapsed = max(0, now.timeIntervalSince(start))
            let (host, address) = (scenario.host ?? "", scenario.endpoint)
            let rate = steadyRate(port: port)
            var (upload, download) = (Int64(elapsed * rate.up), Int64(elapsed * rate.down))
            if bursty { (upload, download) = burstyBytes(port: port, sinceLaunch: now.timeIntervalSince(launch)) }
            return LiveConnectionEntry(
                id: "sample-\(port)",
                metadata: .init(sourcePort: String(port), destinationIP: LiveTraffic.endpointHost(address) ?? "",
                                destinationPort: LiveTraffic.endpointPort(address) ?? "", host: host),
                upload: upload, download: download,
                start: ISO8601DateFormatter().string(from: start),
                chains: route.chain.reversed(), rule: route.rule, rulePayload: route.payload)
        }
    }

    /// Bytes per second a running sample connection moves, unless `--overview bursty`.
    private static func steadyRate(port: UInt16) -> (up: Double, down: Double) {
        let busy = LaunchOptions.showcase ? 6.0 : 1
        return (Double(1_200 + Int(port) % 5 * 900) * busy, Double(12_000 + Int(port) % 7 * 21_000) * busy)
    }

    /// The six days before `date` for the sample's 最近 7 天, one of them without traffic.
    static func trafficDays(before date: Date) -> [TrafficToday] {
        let proxied: [Int64] = LaunchOptions.showcase ? [1_620_000_000, 2_340_000_000, 1_180_000_000, 1_950_000_000, 3_050_000_000, 2_480_000_000]
            : [860_000_000, 2_100_000_000, 0, 1_450_000_000, 3_050_000_000, 640_000_000]
        return proxied.enumerated().compactMap { index, bytes in
            guard bytes > 0, let day = Calendar.current.date(byAdding: .day, value: index - proxied.count, to: date) else { return nil }
            return TrafficToday(day: TrafficToday.dayName(of: day), proxy: bytes, direct: bytes * 2)
        }
    }

    /// `GET /traffic/minute` for the sample: what each running connection moved in the minute before `end`, under the identity its
    /// flow was opened with and the chain its rule gave. Steady rates make the minute the same whenever the fixture starts (the
    /// connections' ages would leave most of them without bytes in a minute that ended before them); `--overview bursty` takes the
    /// difference of its counters instead.
    static func trafficMinute(endingAt end: Date) -> TrafficMinute {
        let begin = end.addingTimeInterval(-60)
        let idle = LaunchOptions.overview == "idle"
        let bursty = LaunchOptions.overview == "bursty"
        func moved(_ port: UInt16) -> (up: Int64, down: Int64) {
            if idle { return (0, 0) }
            if !bursty { return (Int64(steadyRate(port: port).up * 60), Int64(steadyRate(port: port).down * 60)) }
            let entries = (liveConnections(now: begin), liveConnections(now: end))
            let id = "sample-\(port)"
            guard let a = entries.0.first(where: { $0.id == id }), let b = entries.1.first(where: { $0.id == id }) else { return (0, 0) }
            return (max(0, b.upload - a.upload), max(0, b.download - a.download))
        }
        var rows: [TrafficMinute.Row] = []
        for scenario in scenarios {
            guard let port = scenario.livePort, let route = scenario.route else { continue }
            let (up, down) = moved(port)
            guard up + down > 0 else { continue }
            // Telegram's chained node would be a fifth exit; the review minute has four (OV6: 香港, 日本, 美国, 直连).
            let chain = scenario.source.exec == telegram.exec && !LaunchOptions.showcase ? matchRoute.chain : route.chain
            rows.append(minuteRow(scenario.source, chain: chain, up: up, down: down))
        }
        // Apps that only the review minute has: a sixth and seventh app through 香港 (its 其他 row), and Chrome again through
        // 直连 (one app in two groups).
        if !idle, !LaunchOptions.showcase {
            rows.append(minuteRow(wechat, chain: matchRoute.chain, up: 40_000, down: 300_000))
            rows.append(minuteRow(thunder, chain: matchRoute.chain, up: 10_000, down: 150_000))
            rows.append(minuteRow(chrome, chain: ["流媒体 · 可回退", "DIRECT"], up: 5_000, down: 90_000))
        }
        return TrafficMinute(from: begin, to: end, rows: rows)
    }

    private static func minuteRow(_ source: Source, chain: [String], up: Int64, down: Int64) -> TrafficMinute.Row {
        TrafficMinute.Row(inUser: source.bundleID ?? source.signing, process: (source.exec as NSString).lastPathComponent,
                          processPath: source.exec, chain: chain, upload: up, download: down)
    }

    /// `--overview bursty`: each connection moves bytes at a rate that jumps every second (between 0.1 and 1.9 times its own
    /// average, in a fixed pseudo-random order, so a recording repeats). Safari arrives 45 s after launch; Cursor goes quiet after 25 s.
    /// The counters are cumulative like the core's.
    private static func burstyBytes(port: UInt16, sinceLaunch: TimeInterval) -> (upload: Int64, download: Int64) {
        // Download bytes per second on average, and the seconds after launch in which the connection moves bytes.
        let profile: [UInt16: (rate: Double, active: ClosedRange<Double>)] = [
            40123: (90_000, 0...25), 40124: (160_000, 0...1_000_000), 40125: (25_000, 0...1_000_000), 40126: (40_000, 0...1_000_000),
            40127: (18_000, 0...1_000_000), 40128: (60_000, 0...1_000_000), 40129: (12_000, 0...1_000_000), 40130: (120_000, 45...1_000_000),
        ]
        guard let (rate, active) = profile[port] else { return (0, 0) }
        func jump(_ second: Int) -> Double {
            let mixed = (UInt64(port) &* 2_654_435_761 &+ UInt64(second) &* 40_503) % 1_000
            return 0.1 + 1.8 * Double(mixed) / 999
        }
        let end = min(sinceLaunch, active.upperBound)
        guard end > active.lowerBound else { return (0, 0) }
        var total = 0.0
        var second = Int(active.lowerBound.rounded(.down))
        while Double(second) < end {
            let seconds = min(Double(second + 1), end) - max(Double(second), active.lowerBound)
            total += seconds * rate * jump(second)
            second += 1
        }
        return (Int64(total / 12), Int64(total))
    }

    // MARK: Building blocks

    private static func baseRoute(for source: Source) -> Route {
        switch source.bundleID {
        case chrome.bundleID: return chromeRoute
        case cursor.bundleID: return cursorRoute
        case telegram.bundleID: return telegramRoute
        // Slack's policy points at a group the core does not have, and Slack is not strict: its fallback group has no target
        // left and uses 自动选择 (R1).
        case slack.bundleID: return Route(rule: "InUser", payload: slack.bundleID ?? "", chain: ["香港 专线 · 可回退".sample, "自动选择", "香港 Reality".sample])
        default: return matchRoute
        }
    }

    private static func makeRecord(_ source: Source, at timestamp: Date, host: String?, endpoint: String, proto: String,
                                   handling: FlowHandling, reason: String?, pid: Int32) -> FlowRecord {
        FlowRecord(
            timestamp: timestamp, proto: proto, signingIdentifier: source.signing, pid: pid,
            executablePath: source.exec, appBundlePath: source.bundle, appBundleIdentifier: source.bundleID,
            teamIdentifier: source.team, verifiedSigningIdentifier: source.verifiedSigning, remoteHostname: host, remoteEndpoint: endpoint, handling: handling, reason: reason)
    }

    private static func update(for record: FlowRecord, route: Route, lasted: TimeInterval, index: Int) -> FlowUpdate {
        FlowUpdate(flowID: record.id, timestamp: record.timestamp.addingTimeInterval(lasted), rule: route.rule,
                   rulePayload: route.payload, chain: route.chain,
                   uploadBytes: Int64(1_200 + (index * 7_919) % 90_000),
                   downloadBytes: Int64(8_000 + (index * 104_729) % 4_000_000),
                   closedAt: record.timestamp.addingTimeInterval(lasted), entry: route.entry)
    }
}
