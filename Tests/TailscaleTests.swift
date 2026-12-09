import XCTest

final class TailscaleTests: XCTestCase {
    private let fakeURL = "https://login.tailscale.com/a/1a2b3c4d5e6f7a8b"

    // MARK: Profile

    func testProfileWithoutTailscaleIsByteForByteWhatItWas() throws {
        let profile = RoutingProfile(groups: [.init(name: "A", type: .select, members: ["DIRECT"])])
        let text = RoutingProfileCoding.encode(profile)
        XCTAssertFalse(text.contains("tailscale"), "an older core's strict parser refuses the unknown key")
        XCTAssertNil(RoutingProfileCoding.decode(text)?.tailscale)
    }

    func testProfileRoundTripsTheTailscaleSection() throws {
        var profile = RoutingProfile()
        profile.tailscale = .init(enabled: true, hostname: "approute-macbook-pro")
        let text = RoutingProfileCoding.encode(profile)
        XCTAssertTrue(text.contains(#""tailscale":{"enabled":true,"hostname":"approute-macbook-pro"}"#), text)
        XCTAssertEqual(RoutingProfileCoding.decode(text), profile)
        // Off keeps the name chosen, so turning it on again keeps the device name.
        profile.tailscale?.enabled = false
        XCTAssertEqual(RoutingProfileCoding.decode(RoutingProfileCoding.encode(profile))?.tailscale, .init(enabled: false, hostname: "approute-macbook-pro"))
    }

    func testTheOutboundNameIsReservedForGroups() {
        for name in ["Tailscale", "tailscale", "TAILSCALE"] {
            XCTAssertFalse(RoutingProfile.isValidGroupName(name), name)
        }
    }

    func testBuiltinBlockMatchesTheCore() throws {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/engine/tailscale.go")
        let go = try String(contentsOf: source, encoding: .utf8)
        XCTAssertTrue(go.contains("TailscaleHeader = \"\(TailscaleBuiltin.header)\""))
        XCTAssertTrue(go.contains("TailscaleFooter = \"\(TailscaleBuiltin.footer)\""))
        XCTAssertTrue(go.contains("TailscaleName = \"\(TailscaleStatus.outboundName)\""))
        // The two rule lines, as the core writes them (the name is a constant there).
        for rule in TailscaleBuiltin.rules {
            let parts = rule.components(separatedBy: ",")
            XCTAssertTrue(go.contains("\"\(parts[0]),\(parts[1]),\" + TailscaleName + \",\(parts[3])\""), rule)
        }
    }

    func testComposedTextPutsTheTailscaleBlockFirst() {
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let off = BuiltinDirect.composed(policies: [policy], rules: "MATCH,DIRECT\n").components(separatedBy: "\n")
        XCTAssertFalse(off.contains(TailscaleBuiltin.header))
        let on = BuiltinDirect.composed(policies: [policy], rules: "MATCH,DIRECT\n", tailscale: true).components(separatedBy: "\n")
        XCTAssertEqual(Array(on.prefix(4)), TailscaleBuiltin.block)
        XCTAssertEqual(on[4], BuiltinDirect.localNetworkHeader, "the local-network block follows it, above the policy block")
        XCTAssertEqual(Array(on.dropFirst(4)), off)
    }

    // MARK: Device name

    func testHostnameFromTheMacsName() {
        XCTAssertEqual(TailscaleHostname.make(from: "MacBook Pro"), "approute-macbook-pro")
        XCTAssertEqual(TailscaleHostname.make(from: "刘旭的 MacBook Pro"), "approute-macbook-pro")
        XCTAssertEqual(TailscaleHostname.make(from: "Liu's MacBook Air (2)"), "approute-liu-s-macbook-air-2")
        XCTAssertEqual(TailscaleHostname.make(from: "  --Mini__"), "approute-mini")
        XCTAssertEqual(TailscaleHostname.make(from: "刘旭的电脑"), "approute")
        XCTAssertEqual(TailscaleHostname.make(from: ""), "approute")
        XCTAssertEqual(TailscaleHostname.make(from: nil), "approute")
        let long = TailscaleHostname.make(from: String(repeating: "ab ", count: 60))
        XCTAssertLessThanOrEqual(long.count, 63)
        XCTAssertFalse(long.hasSuffix("-"))
    }

    func testEveryHostnameIsOneTheCoreAccepts() {
        let rule = try! NSRegularExpression(pattern: "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
        for name in ["MacBook Pro", "刘旭", "a", "-", "A-B_C", "x" + String(repeating: "-", count: 70) + "y", "Mac's", String(repeating: "m", count: 90)] {
            let made = TailscaleHostname.make(from: name)
            XCTAssertNotNil(rule.firstMatch(in: made, range: NSRange(made.startIndex..., in: made)), "\(name) -> \(made)")
        }
    }

    // MARK: Status

    func testDecodesTheCoresFullStatus() throws {
        let json = """
        {"enabled":true,"state":"running","tailnet":"tail1234.ts.net","suffix":"tail1234.ts.net","hostname":"approute-mac",
         "ips":["100.101.1.2","fd7a:115c:a1e0::1"],"peers":[{"name":"nas","ips":["100.101.1.5"],"online":true,"os":"linux"},
         {"name":"air","ips":["100.101.1.9"],"online":false}]}
        """
        let status = try JSONDecoder().decode(TailscaleStatus.self, from: Data(json.utf8))
        XCTAssertEqual(status.state, .running)
        XCTAssertEqual(status.ownAddress, "100.101.1.2")
        XCTAssertEqual(status.peers.map(\.name), ["nas", "air"])
        XCTAssertEqual(status.peers[0].address, "100.101.1.5")
        XCTAssertEqual(status.peers[1].os, nil)
        XCTAssertNil(status.authURL)
    }

    func testTolerantDecoding() throws {
        let unknown = try JSONDecoder().decode(TailscaleStatus.self, from: Data(#"{"enabled":true,"state":"something-new"}"#.utf8))
        XCTAssertEqual(unknown.state, .starting)
        let off = try JSONDecoder().decode(TailscaleStatus.self, from: Data(#"{"enabled":false,"state":"stopped"}"#.utf8))
        XCTAssertFalse(off.enabled)
        XCTAssertEqual(off.peers, [])
        let round = TailscaleStatus(state: .needsLogin, authURL: fakeURL)
        XCTAssertEqual(try JSONDecoder().decode(TailscaleStatus.self, from: JSONEncoder().encode(round)), round)
    }

    func testTheSummaryNeverHoldsTheLinkOrPeers() {
        let full = TailscaleStatus(state: .needsLogin, tailnet: "t", peers: [.init(name: "nas", ips: ["100.1.1.1"], online: true)], authURL: fakeURL)
        XCTAssertNil(full.summary.authURL)
        XCTAssertEqual(full.summary.peers, [])
        XCTAssertNil(full.withoutLoginLink.authURL)
        XCTAssertEqual(full.withoutLoginLink.peers.count, 1)
        XCTAssertEqual(full.summary.state, .needsLogin)
    }

    func testOnlyAnHTTPSLinkIsOpened() {
        XCTAssertEqual(TailscaleStatus(state: .needsLogin, authURL: fakeURL).loginURL?.absoluteString, fakeURL)
        for bad in ["http://login.tailscale.com/a/x", "file:///etc/passwd", "javascript:alert(1)", "https://", "", "not a url"] {
            XCTAssertNil(TailscaleStatus(state: .needsLogin, authURL: bad).loginURL, bad)
        }
        XCTAssertNil(TailscaleStatus(state: .needsLogin).loginURL)
    }

    func testASummaryKeepsThePeersWhileTheNodeStaysUp() {
        let peers = [TailscaleStatus.Peer(name: "nas", ips: ["100.1.1.1"], online: true)]
        let held = TailscaleStatus(state: .running, tailnet: "t", ips: ["100.1.1.2"], peers: peers)
        XCTAssertEqual(held.merging(summary: TailscaleStatus(state: .running, tailnet: "t", ips: ["100.1.1.2"])).peers, peers)
        XCTAssertEqual(held.merging(summary: TailscaleStatus(state: .starting)).peers, [], "a state change drops the list")
        XCTAssertEqual(TailscaleStatus(state: .starting).merging(summary: TailscaleStatus(state: .running)).peers, [])
    }

    // MARK: Texts

    func testStateLines() {
        func line(_ status: TailscaleStatus?, running: Bool = true) -> String { TailscaleText.stateLine(status, coreRunning: running) }
        XCTAssertEqual(line(TailscaleStatus(state: .running, tailnet: "tail1234.ts.net")), "已连接", "the tailnet has its own row")
        XCTAssertEqual(line(TailscaleStatus(state: .needsLogin)), "需要登录")
        XCTAssertEqual(line(TailscaleStatus(state: .expired)), "登录已过期")
        XCTAssertEqual(line(TailscaleStatus(state: .needsApproval)), "等待管理员批准")
        XCTAssertEqual(line(TailscaleStatus(state: .starting)), "正在连接")
        XCTAssertEqual(line(TailscaleStatus(state: .stopped)), "已停止")
        XCTAssertEqual(line(TailscaleStatus(state: .stopped, problem: "start-failed")), "无法启动")
        XCTAssertEqual(line(nil), "正在读取状态")
        XCTAssertEqual(line(TailscaleStatus(state: .running), running: false), "已停止")
        for text in [TailscaleText.stateLine(TailscaleStatus(state: .running, tailnet: "t"), coreRunning: true), TailscaleText.help, TailscaleText.limits] {
            XCTAssertFalse(text.contains("·"), "no middle-dot chains in the copy")
            XCTAssertFalse(text.contains("App"), "应用, not App")
        }
        XCTAssertEqual(TailscaleText.help, "直连应用不能访问 tailnet")
    }

    func testMenuBarLineOnlyWhenOnAndNotRunning() {
        func line(_ state: TailscaleStatus.State?, enabled: Bool = true, core: Bool = true, problem: String? = nil) -> String? {
            TailscaleText.menuBarLine(enabled: enabled, status: state.map { TailscaleStatus(state: $0, problem: problem) }, coreRunning: core)
        }
        XCTAssertNil(line(.running))
        XCTAssertEqual(line(.needsLogin), "Tailscale 需要登录")
        XCTAssertEqual(line(.expired), "Tailscale 登录已过期")
        XCTAssertEqual(line(.needsApproval), "Tailscale 等待管理员批准")
        XCTAssertEqual(line(.starting), "Tailscale 正在连接")
        XCTAssertEqual(line(.stopped), "Tailscale 已停止")
        XCTAssertEqual(line(.stopped, problem: "start-failed"), "Tailscale 无法启动")
        XCTAssertNil(line(.needsLogin, enabled: false), "off: no line")
        XCTAssertNil(line(.needsLogin, core: false), "AppRoute itself is not running: the header says that")
        XCTAssertNil(line(nil), "nothing known yet")
        XCTAssertNil(TailscaleText.menuBarLine(enabled: true, status: TailscaleStatus(enabled: false, state: .stopped), coreRunning: true))
    }

    func testMenuBarItemLeadsToSettings() {
        XCTAssertEqual(TailscaleText.menuBarItem("Tailscale 需要登录"), "Tailscale 需要登录…")
    }

    func testReconnectIsOfferedToAStuckNode() {
        for state in [TailscaleStatus.State.running, .needsApproval, .starting, .stopped] {
            XCTAssertTrue(TailscaleText.canReconnect(TailscaleStatus(state: state)), "\(state)")
        }
        for state in [TailscaleStatus.State.needsLogin, .expired] { XCTAssertFalse(TailscaleText.canReconnect(TailscaleStatus(state: state))) }
        XCTAssertFalse(TailscaleText.canReconnect(nil))
    }

    func testDeviceCopyMenu() {
        let both = TailscaleStatus.Peer(name: "nas", ips: ["100.101.1.5", "fd7a:115c:a1e0::5"], online: true)
        XCTAssertEqual(TailscaleText.copyItems(for: both).map(\.title), ["拷贝名称", "拷贝地址", "拷贝 IPv6 地址"])
        XCTAssertEqual(TailscaleText.copyItems(for: both).map(\.value), ["nas", "100.101.1.5", "fd7a:115c:a1e0::5"])
        let v4 = TailscaleStatus.Peer(name: "air", ips: ["100.101.1.9"], online: false)
        XCTAssertEqual(TailscaleText.copyItems(for: v4).map(\.title), ["拷贝名称", "拷贝地址"])
        let v6only = TailscaleStatus.Peer(name: "x", ips: ["fd7a:115c:a1e0::9"], online: true)
        XCTAssertEqual(TailscaleText.copyItems(for: v6only).map(\.title), ["拷贝名称", "拷贝地址"])
        XCTAssertEqual(TailscaleText.copyItems(for: .init(name: "none", ips: [], online: true)).map(\.title), ["拷贝名称"])
    }

    func testWhichActionsAreOffered() {
        XCTAssertTrue(TailscaleText.canLogin(TailscaleStatus(state: .needsLogin)))
        XCTAssertTrue(TailscaleText.canLogin(TailscaleStatus(state: .expired)))
        XCTAssertFalse(TailscaleText.canLogin(TailscaleStatus(state: .running)))
        XCTAssertFalse(TailscaleText.canLogin(nil))
        XCTAssertTrue(TailscaleText.canLogout(TailscaleStatus(state: .running)))
        XCTAssertTrue(TailscaleText.canLogout(TailscaleStatus(state: .needsApproval)))
        XCTAssertFalse(TailscaleText.canLogout(TailscaleStatus(state: .needsLogin)))
    }

    // MARK: Inspector

    func testAFlowThroughTheBlockReadsRuleThenTailscale() {
        let record = FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: "tcp", signingIdentifier: "ssh", pid: 7,
                                executablePath: "/usr/bin/ssh", appBundlePath: nil, appBundleIdentifier: nil,
                                remoteHostname: nil, remoteEndpoint: "100.101.1.5:22", handling: .core, reason: nil)
        let app = AppIdentity(record: record, home: "/Users/x")
        for (rule, payload) in [("IPCIDR", "100.64.0.0/10"), ("IP-CIDR", "100.64.0.0/10"), ("IPCIDR6", "fd7a:115c:a1e0::/48")] {
            let chain = DecisionChain.make(record: record, app: app, info: FlowCoreInfo(rule: rule, rulePayload: payload, chain: ["Tailscale"]),
                                           activeSeconds: nil, ended: false)
            XCTAssertEqual(chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }, ["ssh", "Tailscale|内置规则"], rule)
            XCTAssertEqual(chain.steps.last?.tone, .final)
        }
        // A rule of the owner's own with another range is shown as written, even when it also ends at Tailscale.
        let own = DecisionChain.make(record: record, app: app, info: FlowCoreInfo(rule: "IPCIDR", rulePayload: "10.0.0.0/8", chain: ["Tailscale"]),
                                     activeSeconds: nil, ended: false)
        XCTAssertEqual(own.steps.dropFirst().first.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }, "10.0.0.0/8|规则")
        // The block's range sending a flow somewhere else is not the built-in rule.
        let other = DecisionChain.make(record: record, app: app, info: FlowCoreInfo(rule: "IPCIDR", rulePayload: "100.64.0.0/10", chain: ["DIRECT"]),
                                       activeSeconds: nil, ended: false)
        XCTAssertNotEqual(other.steps.dropFirst().first?.name, "Tailscale")
    }

    func testTheOutboundIsNotAListedNode() throws {
        let json = #"{"proxies":{"Tailscale":{"name":"Tailscale","type":"Tailscale"},"HK":{"name":"HK","type":"Vless"}}}"#
        let response = try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8))
        XCTAssertEqual(response.proxies["Tailscale"]?.isHiddenFromUser, true)
        XCTAssertEqual(response.proxies["HK"]?.isHiddenFromUser, false)
    }

    // MARK: Login

    private final class Script: @unchecked Sendable {
        var statuses: [TailscaleStatus?]
        var opened: [URL] = []
        var slept = 0
        init(_ statuses: [TailscaleStatus?]) { self.statuses = statuses }
        func next() -> TailscaleStatus? { statuses.isEmpty ? nil : statuses.removeFirst() }
    }

    private func login(_ script: Script, start: String? = nil, attempts: Int = 30) async -> TailscaleLoginFlow.Outcome {
        await TailscaleLoginFlow.run(start: { start }, status: { script.next() }, open: { script.opened.append($0) },
                                     attempts: attempts, sleep: { _ in script.slept += 1 })
    }

    func testLoginOpensTheLinkOnceItExists() async {
        let script = Script([nil, TailscaleStatus(state: .needsLogin), TailscaleStatus(state: .needsLogin, authURL: fakeURL)])
        let outcome = await login(script)
        XCTAssertEqual(outcome, .opened)
        XCTAssertEqual(script.opened.map(\.absoluteString), [fakeURL])
        XCTAssertEqual(script.slept, 2, "it waited between the polls, not before the first")
    }

    func testLoginReportsAFailureAndOpensNothing() async {
        let script = Script([TailscaleStatus(state: .needsLogin, authURL: fakeURL)])
        let outcome = await login(script, start: "Tailscale 没有响应")
        XCTAssertEqual(outcome, .failed("Tailscale 没有响应"))
        XCTAssertTrue(script.opened.isEmpty)
    }

    func testLoginGivesUpWithoutALinkAndNeverOpensAnUnsafeOne() async {
        let none = Script(Array(repeating: TailscaleStatus(state: .needsLogin), count: 5))
        let outcome = await login(none, attempts: 5)
        XCTAssertEqual(outcome, .noLink)
        let unsafe = Script(Array(repeating: TailscaleStatus(state: .needsLogin, authURL: "http://evil.example/a/x"), count: 3))
        let blocked = await login(unsafe, attempts: 3)
        XCTAssertEqual(blocked, .noLink)
        XCTAssertTrue(none.opened.isEmpty && unsafe.opened.isEmpty)
    }

    func testLoginThatFinishedElsewhereOpensNothing() async {
        let script = Script([TailscaleStatus(state: .running)])
        let outcome = await login(script)
        XCTAssertEqual(outcome, .opened)
        XCTAssertTrue(script.opened.isEmpty)
    }
}
