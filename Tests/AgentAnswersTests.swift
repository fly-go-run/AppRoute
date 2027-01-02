import XCTest

/// AG1: the JSON of every read command, how names and apps are found, the verdict, and what may never come out.
final class AgentAnswersTests: XCTestCase {
    override func setUp() {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
    }

    override func tearDown() { SubscriptionNodeNames.register([]) }

    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let nowText = "2027-01-15T08:00:00Z"
    private let none = AgentNames(nodes: [], groups: [])

    private func code(_ body: () throws -> Void) -> AgentFailure.Code? {
        do { try body() } catch { return (error as? AgentFailure)?.code }
        return nil
    }

    // MARK: Text and names

    func testTextLosesWhatHidesAndWhatIsAnAddress() {
        XCTAssertEqual(AgentText.clean("香港\u{1B}[31m 01\u{0}\u{7F}"), "香港[31m 01")
        XCTAssertEqual(AgentText.clean("一\n二\t三\r\n四"), "一 二 三 四")
        XCTAssertEqual(AgentText.clean("a\u{202E}b\u{2066}c\u{200B}d\u{FEFF}"), "abcd")
        XCTAssertEqual(AgentText.clean("x\u{E0069}\u{E0067}\u{E006E}"), "x", "invisible tag letters can carry an instruction")
        XCTAssertEqual(AgentText.clean("🇭🇰 👨‍👩‍👧 ❤️"), "🇭🇰 👨‍👩‍👧 ❤️")
        XCTAssertEqual(AgentText.clean("官网 https://host.example/s?token=abc 续费"), "官网 … 续费")
        XCTAssertEqual(AgentText.clean("vless://uuid@1.2.3.4:443#x"), "…")
    }

    /// Bytes can be written as variation selectors behind one visible letter: a person sees `a`, a model may read the rest.
    func testTextLosesCharactersThatDrawNothing() {
        XCTAssertEqual(AgentText.clean("a\u{E0100}\u{E01EF}\u{FE00}\u{3164}\u{115F}\u{E0041}\u{200B}\u{202E}b"), "ab")
        XCTAssertEqual(AgentText.clean("❤\u{FE0F} 👨\u{200D}👩\u{200D}👧 🇭🇰 香港"), "❤\u{FE0F} 👨\u{200D}👩\u{200D}👧 🇭🇰 香港")
    }

    func testEveryLabelFindsItsNode() throws {
        let nodes = ["香港 01 · ab12", "香港 01 · cd34", "日本 01 · ab12", "家宽", "自动选择 · cd34", "坏\u{7}名 · ab12", "🇹🇼 台北 · ab12"]
        let names = AgentNames(nodes: nodes, groups: ["自动选择", "节点选择"])
        XCTAssertEqual(names.label("日本 01 · ab12"), "日本 01")
        XCTAssertEqual(names.label("香港 01 · ab12"), "香港 01（极光云）")
        XCTAssertEqual(names.label("自动选择"), "自动选择")
        XCTAssertEqual(names.label("自动选择 · cd34"), "自动选择（备用）", "a node may be called like a group")
        XCTAssertEqual(names.label("DIRECT"), "DIRECT")
        for node in nodes {
            XCTAssertEqual(try names.find(names.label(node)), .node(node))
            XCTAssertEqual(try names.find(node), .node(node))
        }
        XCTAssertEqual(try names.find("自动选择"), .group("自动选择"))
        XCTAssertThrowsError(try names.find("香港 01")) {
            let failure = $0 as? AgentFailure
            XCTAssertEqual(failure?.code, .ambiguous)
            XCTAssertEqual(failure?.candidates, ["香港 01（备用）", "香港 01（极光云）"])
        }
        XCTAssertEqual(code { _ = try names.find("香港") }, .notFound, "never a partial match")
    }

    func testSubscriptionsWithOneNameStillHaveDistinctLabels() throws {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "云"), .init(id: "cd34", name: "云")])
        let names = AgentNames(nodes: ["a · ab12", "a · cd34"], groups: [])
        XCTAssertNotEqual(names.label("a · ab12"), names.label("a · cd34"))
        XCTAssertEqual(try names.find(names.label("a · cd34")), .node("a · cd34"))
    }

    // MARK: Apps

    private func bundle(_ id: String, _ name: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(name).app"), displayName: name, action: action, strict: strict)
    }

    private func tool(_ path: String) -> AppIdentity {
        AppIdentity(record: FlowRecord(timestamp: now, proto: "tcp", signingIdentifier: "x", executablePath: path))
    }

    private func app(_ id: String, _ name: String) -> AppIdentity {
        AppIdentity(bundlePath: "/Applications/\(name).app", bundleIdentifier: id, name: name, executablePath: "/Applications/\(name).app/Contents/MacOS/\(name)")
    }

    func testAppsAreFoundByPathIdentifierAndName() throws {
        let apps = AgentApps(policies: [bundle("com.a.chat", "Chat", .direct)],
                             recent: [app("com.a.chat", "Chat"), app("com.b.mail", "Mail"), tool("/opt/a/node"), tool("/opt/b/node"), tool("/opt/c/com.b.mail")])
        XCTAssertEqual(try apps.find("com.a.chat").policyID, "bundle:com.a.chat")
        XCTAssertEqual(try apps.find("chat").identity?.key, "com.a.chat", "the policy and the app seen are one")
        XCTAssertEqual(try apps.find("/Applications/Mail.app").identity?.key, "com.b.mail")
        XCTAssertEqual(try apps.find("/Applications/Mail.app/Contents/MacOS/Mail").identity?.key, "com.b.mail")
        XCTAssertEqual(try apps.find("/opt/b/node").identity?.executablePath, "/opt/b/node")
        XCTAssertEqual(try apps.find("com.b.mail").identity?.bundleIdentifier, "com.b.mail", "an identifier wins over a tool of that name")
        XCTAssertThrowsError(try apps.find("node")) {
            XCTAssertEqual(($0 as? AgentFailure)?.code, .ambiguous)
            XCTAssertEqual(($0 as? AgentFailure)?.candidates, ["/opt/a/node", "/opt/b/node"])
        }
        XCTAssertEqual(code { _ = try apps.find("Nothing") }, .notFound)
    }

    func testAPathPatternStandsForTheProgramsItCovers() throws {
        let pattern = AppPolicy(match: .pathPattern(pattern: "/opt/*/node"), displayName: "node", action: .direct)
        let seen = AgentApps(policies: [pattern], recent: [tool("/opt/a/node"), tool("/opt/b/node")])
        XCTAssertNotNil(try seen.find("node").identity, "all of them take the policy's route, so this is not ambiguous")
        XCTAssertEqual(try seen.find("/opt/*/node").identity?.executablePath, "/opt/a/node")
        XCTAssertNil(try AgentApps(policies: [pattern], recent: []).find("node").identity)
    }

    func testAToolWithItsOwnPolicyIsOneApp() throws {
        let policy = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "test-curl", action: .direct)
        let curl = tool("/usr/bin/curl")
        let apps = AgentApps(policies: [policy], recent: [curl, tool("/opt/bin/curl")])
        XCTAssertEqual(try apps.find("/usr/bin/curl").policyID, policy.id, "the policy and the tool seen are one")
        let named = try apps.find("test-curl")
        XCTAssertTrue(apps.owns(named, identity: curl, process: "curl"))
        XCTAssertFalse(apps.owns(named, identity: tool("/opt/bin/curl"), process: "curl"))
    }

    func testASignedToolKeepsItsPolicyAcrossVersions() throws {
        let policy = AppPolicy(match: .signed(identifier: "com.t.cli", team: "TEAM", path: "/opt/cli/versions/1.0"), displayName: "cli", action: .direct)
        func version(_ number: String, team: String?) -> AppIdentity {
            var record = FlowRecord(timestamp: now, proto: "tcp", signingIdentifier: "com.t.cli", executablePath: "/opt/cli/versions/" + number)
            if let team { (record.verifiedSigningIdentifier, record.teamIdentifier) = ("com.t.cli", team) }
            return AppIdentity(record: record)
        }
        let new = version("2.0", team: "TEAM")
        let apps = AgentApps(policies: [policy], recent: [new])
        XCTAssertEqual(try apps.find("cli").policyID, policy.id)
        XCTAssertEqual(try apps.find("/opt/cli/versions/2.0").policyID, policy.id)
        let cli = try apps.find("/opt/cli/versions/1.0")
        XCTAssertTrue(apps.owns(cli, identity: new, process: nil))
        XCTAssertTrue(apps.owns(cli, identity: version("1.0", team: nil), process: nil), "not verified: the path the policy was made at")
        XCTAssertFalse(apps.owns(cli, identity: version("2.0", team: nil), process: nil))
        XCTAssertFalse(apps.owns(cli, identity: version("1.0", team: "OTHER"), process: nil), "the same path under another team")
    }

    func testTheLookupIsTheExtensionsOrder() {
        let pattern = AppPolicy(match: .pathPattern(pattern: "/usr/bin/*"), displayName: "bin", action: .direct)
        let exact = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block)
        let owner = bundle("x", "X", .direct)
        XCTAssertEqual(AppList.decidingPolicy(for: tool("/usr/bin/curl"), in: [pattern, exact])?.id, exact.id)
        XCTAssertEqual(AppList.decidingPolicy(for: tool("/usr/bin/git"), in: [pattern, exact])?.id, pattern.id)
        XCTAssertEqual(AppList.decidingPolicy(for: tool("/usr/bin/curl"), in: [pattern, exact, owner])?.id, owner.id, "the signing identifier of a bundle policy")
        XCTAssertNil(AppList.decidingPolicy(for: tool("/opt/git"), in: [pattern, exact]))
    }

    func testConnectionsOfAnApp() throws {
        let apps = AgentApps(policies: [], recent: [tool("/opt/a/node"), app("com.b.mail", "Mail")])
        let node = try apps.find("/opt/a/node")
        XCTAssertTrue(apps.owns(node, identity: tool("/opt/a/node"), process: nil))
        XCTAssertFalse(apps.owns(node, identity: tool("/opt/b/node"), process: "node"))
        XCTAssertTrue(apps.owns(node, identity: nil, process: "node"))
        XCTAssertFalse(apps.owns(node, identity: nil, process: "curl"))
    }

    func testAppsJSON() {
        let json = AgentAnswers.apps([bundle("com.a", "A", .proxy(target: "香港 01 · ab12"), strict: true), bundle("com.b", "B", .block, strict: true),
                                      AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)],
                                     names: AgentNames(nodes: ["香港 01 · ab12"], groups: []))
        XCTAssertEqual(json.encoded, #"{"items":[{"name":"A","id":"com.a","policy":"proxy","target":"香港 01","strict":true},"#
            + #"{"name":"B","id":"com.b","policy":"block","target":null,"strict":false},"#
            + #"{"name":"curl","id":"/usr/bin/curl","policy":"direct","target":null,"strict":false}],"total":3}"#)
    }

    // MARK: status

    func testStatusJSON() {
        var status = AgentAnswers.Status(isOn: true, phase: .running, coreRunning: true, mode: .rule, network: .online, enhancedMode: false,
                                         exit: .group("节点选择", node: "香港 01 · ab12"), problems: [Problem(id: "x", kind: .network, text: "没有网络", help: "a\nb")],
                                         today: TrafficToday(day: "2027-01-15", proxy: 5, direct: 7))
        XCTAssertEqual(AgentAnswers.status(status, names: none).encoded,
                       #"{"on":true,"core":"running","coreError":null,"mode":"rule","network":"online","enhancedMode":false,"#
                           + #""exit":{"group":"节点选择","node":"香港 01"},"problems":{"items":[{"kind":"network","text":"没有网络","detail":"a b"}],"total":1},"#
                           + #""today":{"day":"2027-01-15","proxyBytes":5,"directBytes":7}}"#)
        status.exit = .unknown
        XCTAssertEqual(AgentAnswers.status(status, names: none)["exit"], ["group": .null, "node": .null])
    }

    /// 其他流量 may point anywhere, and 节点选择 then says nothing about where the traffic leaves.
    func testStatusExitFollowsTheFinalRule() {
        let names = AgentNames(nodes: ["香港 01 · ab12", "家宽"], groups: ["节点选择", "流媒体"])
        func group(_ name: String, _ node: String) -> GroupSnapshot {
            GroupSnapshot(name: name, kind: .selector, current: node, currentNode: node, currentDelay: .unknown, rows: [])
        }
        func exit(_ rules: String, mode: OutboundMode = .rule, isLive: Bool = true) -> AgentJSON? {
            let live = [group("节点选择", "香港 01 · ab12"), group("流媒体", "家宽")]
            let exit = DefaultExit.resolve(mode: mode, rules: rules, names: names, live: isLive ? live : nil)
            return AgentAnswers.status(.init(isOn: true, phase: .running, mode: mode, enhancedMode: false, exit: exit), names: names)["exit"]
        }
        let stock = "RULE-SET,geoip-cn,DIRECT\n# MATCH,流媒体\nMATCH,节点选择"
        XCTAssertEqual(exit(stock), ["group": "节点选择", "node": "香港 01"])
        XCTAssertEqual(exit("DOMAIN,a.com,节点选择\nMATCH,DIRECT"), ["group": .null, "node": "DIRECT"])
        XCTAssertEqual(exit("MATCH,REJECT"), ["group": .null, "node": "REJECT"])
        XCTAssertEqual(exit("MATCH,流媒体"), ["group": "流媒体", "node": "家宽"])
        XCTAssertEqual(exit("MATCH,香港 01 · ab12"), ["group": .null, "node": "香港 01"])
        XCTAssertEqual(exit(" match , DIRECT \r\nMATCH,流媒体"), ["group": .null, "node": "DIRECT"], "the first one ends the rules")

        XCTAssertEqual(exit("MATCH,DIRECT", mode: .global), ["group": "节点选择", "node": "香港 01"], "the mode replaces the rules")
        XCTAssertEqual(exit("MATCH,流媒体", mode: .direct), ["group": .null, "node": "DIRECT"])

        // The core is not running: what the rule says is known, which node a group uses is not.
        XCTAssertEqual(exit("MATCH,流媒体", isLive: false), ["group": "流媒体", "node": .null])
        XCTAssertEqual(exit(stock, mode: .global, isLive: false), ["group": "节点选择", "node": .null])
        XCTAssertEqual(exit("MATCH,家宽", isLive: false), ["group": .null, "node": "家宽"])
        XCTAssertEqual(exit("MATCH,DIRECT", isLive: false), ["group": .null, "node": "DIRECT"])

        XCTAssertEqual(exit("MATCH,不见了"), ["group": .null, "node": .null], "never a guess")
        XCTAssertEqual(exit("DOMAIN,a.com,DIRECT"), ["group": .null, "node": "REJECT"], "the core closes what no rule matches")
    }

    /// A module that cannot be used makes the core block everything; the stored rules are then not the ones in effect.
    func testStatusExitReadsTheRulesTheCoreGets() {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.rules = "MATCH,DIRECT"
        configuration.modules = [RouteModule(enabled: true, text: "不是模块")]
        XCTAssertNotNil(configuration.moduleProjection.problem)
        XCTAssertEqual(DefaultExit.resolve(mode: .rule, rules: configuration.runtimeCopy.rules, names: none, live: []), .builtin("REJECT"))
    }

    func testStatusCoreWordsAndUnknowns() {
        func core(_ phase: RunPhase, running: Bool? = nil, starting: Bool = false, error: String? = nil) -> AgentJSON {
            AgentAnswers.status(.init(isOn: true, phase: phase, coreRunning: running, coreStarting: starting, coreError: error, mode: .rule,
                                      network: nil, enhancedMode: false, exit: .unknown), names: none)
        }
        XCTAssertEqual(core(.stopped, running: true)["core"], "stopped")
        XCTAssertEqual(core(.stopping)["core"], "stopped")
        XCTAssertEqual(core(.starting)["core"], "starting")
        XCTAssertEqual(core(.reconnecting)["core"], "starting")
        XCTAssertEqual(core(.running, running: false, starting: true)["core"], "starting")
        XCTAssertEqual(core(.running, running: false, error: "坏了")["core"], "failed")
        XCTAssertEqual(core(.running, running: false, error: "坏了")["coreError"], "坏了")
        let silent = core(.running)
        XCTAssertEqual(silent["core"], .null, "the extension has not said")
        XCTAssertEqual(silent["network"], .null)
        XCTAssertEqual(silent["today"], .null)
        XCTAssertEqual(silent["exit"]?["node"], .null)
    }

    // MARK: nodes, groups, test

    func testNodesJSON() {
        let nodes: [AgentAnswers.Node] = [
            .init(name: "家宽", type: "VLESS", source: nil, delay: .milliseconds(86), measuredAt: now, isOutdated: true, udp: false),
            .init(name: "香港 01 · ab12", type: "Trojan", source: "极光云", delay: .timeout, measuredAt: now, udp: true),
            .init(name: "b", type: "TUIC", source: nil),
        ]
        XCTAssertEqual(AgentAnswers.nodes(nodes, isLive: true, names: none).encoded, #"{"live":true,"items":["#
            + #"{"name":"家宽","type":"VLESS","source":"manual","delay":"ok","delayMs":86,"measuredAt":"\#(nowText)","outdated":true,"udp":false},"#
            + #"{"name":"香港 01","type":"Trojan","source":"极光云","delay":"timeout","delayMs":null,"measuredAt":"\#(nowText)","outdated":false,"udp":true},"#
            + #"{"name":"b","type":"TUIC","source":"manual","delay":"unknown","delayMs":null,"measuredAt":null,"outdated":null,"udp":null}],"total":3}"#)
        let saved = AgentAnswers.nodes(nodes, isLive: false, names: none)
        XCTAssertEqual(saved["live"], false)
        XCTAssertEqual(saved["total"], 3)
        for item in saved.items { for key in ["delay", "delayMs", "measuredAt", "outdated", "udp"] { XCTAssertEqual(item[key], .null, key) } }
    }

    func testGroupsJSON() {
        func row(_ name: String) -> NodeRow { NodeRow(name: name, type: "", delay: .unknown, isCurrent: false, isTestable: true) }
        let groups = [GroupSnapshot(name: "节点选择", kind: .selector, current: "香港 01 · ab12", currentNode: nil, currentDelay: .unknown, rows: [row("香港 01 · ab12"), row("DIRECT")]),
                      GroupSnapshot(name: "空", kind: .urlTest, current: "REJECT", currentNode: nil, currentDelay: .unknown, rows: [], availability: .empty)]
        XCTAssertEqual(AgentAnswers.groups(groups, isLive: true, names: none).encoded, #"{"live":true,"items":["#
            + #"{"name":"节点选择","type":"select","now":"香港 01","members":["香港 01","DIRECT"]},{"name":"空","type":"url-test","now":null,"members":[]}],"total":2}"#)
        XCTAssertEqual(AgentAnswers.groups(groups, isLive: false, names: none).items[0]["now"], .null)
    }

    func testTestJSON() {
        XCTAssertEqual(AgentAnswers.test(name: "a", leaf: "a", isGroup: false, delay: .milliseconds(9), names: none).encoded, #"{"name":"a","delay":"ok","delayMs":9}"#)
        XCTAssertEqual(AgentAnswers.test(name: "g", leaf: "a", isGroup: true, delay: .failed, names: none).encoded, #"{"name":"g","node":"a","delay":"failed","delayMs":null}"#)
        XCTAssertEqual(AgentAnswers.test(name: "g", leaf: nil, isGroup: true, delay: .unknown, names: none)["node"], .null)
    }

    // MARK: rules, subs

    func testRulesJSON() {
        let text = "# 备注\nDOMAIN-SUFFIX,a.com,DIRECT\n\n# https://x.example/secret\nDOMAIN,https://x.example/secret,DIRECT\n\(RulesDocument.importedHeader)\n# c\nRULE-SET,mine,节点选择\nMATCH,DIRECT\n"
        let providers = ["mine": RuleProvidersResponse.Provider(name: "mine", ruleCount: 12, updatedAt: now)]
        let json = AgentAnswers.rules(RulesDocument(parsing: text), mode: .global, providers: providers, errors: ["mine": "parse"], profile: nil, names: none)
        XCTAssertEqual(json.encoded, #"{"mode":"global","custom":{"items":["DOMAIN-SUFFIX,a.com,DIRECT","DOMAIN,…","RULE-SET,mine,节点选择","MATCH,DIRECT"],"total":4},"#
            + #""ruleSets":{"items":[{"name":"mine","target":"节点选择","count":12,"updatedAt":"\#(nowText)","error":"解析失败"}],"total":1}}"#)
        let unknown = AgentAnswers.rules(RulesDocument(parsing: text), mode: .rule, providers: [:], errors: [:], profile: nil, names: none)
        XCTAssertEqual(unknown["ruleSets"]?.items.first?["count"], .null)
        XCTAssertEqual(unknown["ruleSets"]?.items.first?["updatedAt"], .null)
    }

    func testSubscriptionsJSON() {
        let subscriptions = ["a", "b", "c"].map { RoutingProfile.Subscription(id: $0, name: $0.uppercased()) }
        let states = [
            "a": SubscriptionState(id: "a", nodes: 2, used: 10, total: 100, expire: 1_800_000_000, updatedAt: 1_800_000_000_000, error: "duplicate-name"),
            "b": SubscriptionState(id: "b", nodes: 0, total: 0, expire: 0, error: "download", reason: "the server answered 403"),
        ]
        XCTAssertEqual(AgentAnswers.subscriptions(subscriptions, states: states) { $0 == "a" ? "sub.example" : nil }.encoded, #"{"items":["#
            + #"{"name":"A","host":"sub.example","nodes":2,"usedBytes":10,"totalBytes":100,"expiresAt":"\#(nowText)","updatedAt":"\#(nowText)","error":null},"#
            + #"{"name":"B","host":null,"nodes":0,"usedBytes":null,"totalBytes":null,"expiresAt":null,"updatedAt":null,"error":"下载失败，服务器返回 403"},"#
            + #"{"name":"C","host":null,"nodes":null,"usedBytes":null,"totalBytes":null,"expiresAt":null,"updatedAt":null,"error":null}],"total":3}"#)
    }

    // MARK: connections, log

    func testConnectionsJSON() {
        func entry(_ id: String, port: String, host: String, ip: String = "", start: String) -> LiveConnectionEntry {
            LiveConnectionEntry(id: id, metadata: .init(sourcePort: port, destinationIP: ip, destinationPort: "443", host: host, process: "helper"),
                                upload: 1, download: 2, start: start, chains: ["香港 01 · ab12", "节点选择", "节点选择 · 可回退"], rule: "RuleSet", rulePayload: "github")
        }
        let record = FlowRecord(timestamp: now, proto: "udp", signingIdentifier: "x", executablePath: "/opt/tool", remoteHostname: "api.github.com", coreSourcePort: 41000)
        let joined = AgentAnswers.join([entry("1", port: "41000", host: "api.github.com", start: "2027-01-15T08:00:00Z"),
                                        entry("2", port: "41001", host: "", ip: "1.1.1.1", start: "2027-01-15T09:00:00Z")],
                                       flows: [.init(record: record, app: AppIdentity(record: record))])
        let json = AgentAnswers.connections(joined, host: nil, limit: 50, names: none)
        XCTAssertEqual(json.items.map { $0["id"] }, ["2", "1"], "newest first")
        XCTAssertEqual(json.items[1].encoded, #"{"id":"1","app":"tool","host":"api.github.com","port":443,"network":"udp","rule":"RuleSet,github","chain":["节点选择","香港 01"],"up":1,"down":2,"start":"\#(nowText)"}"#)
        XCTAssertEqual(json.items[0]["app"], "helper", "the core's word when the log has no flow")
        XCTAssertEqual(json.items[0]["network"], .null)
        XCTAssertEqual(json.items[0]["host"], "1.1.1.1")
        XCTAssertEqual(AgentAnswers.connections(joined, host: "GitHub", limit: 50, names: none)["total"], 1)
        let cut = AgentAnswers.connections(joined, host: nil, limit: 1, names: none)
        XCTAssertEqual(cut.items.count, 1)
        XCTAssertEqual(cut["total"], 2)
    }

    func testLogJSON() {
        let records = [EventRecord(at: now.addingTimeInterval(-60), kind: .wake, text: "旧"), EventRecord(at: now, kind: .network, text: "新", detail: "一\n二")]
        XCTAssertEqual(AgentAnswers.log(records, limit: 1).encoded, #"{"items":[{"at":"\#(nowText)","kind":"network","text":"新","detail":"一 二"}],"total":2}"#)
    }

    // MARK: why

    func testTargets() throws {
        XCTAssertEqual(try AgentTarget("github.com").port, 443)
        XCTAssertEqual(try AgentTarget("github.com:22").port, 22)
        XCTAssertEqual(try AgentTarget("[::1]:80").host, "::1")
        XCTAssertEqual(try AgentTarget("nas").host, "nas")
        XCTAssertEqual(try AgentTarget("nas:5000").port, 5000)
        for bad in ["", "https://a.com/x", "a b", "a.com:0", "nas:x", "nas:1:2", "-a", "12", "a.com/x", "nas\u{7}"] {
            XCTAssertEqual(code { _ = try AgentTarget(bad) }, .badRequest, bad)
        }
    }

    private func verdict(_ steps: [(String, String)], handling: FlowHandling = .core, reason: String? = nil, outcome: String? = "proxy") -> AgentVerdict {
        AgentVerdict.of(route: RoutePreviewResult(handling: handling, reason: reason, outcome: outcome), steps: steps.map { DiagnosisStep(step: $0.0, outcome: $0.1) })
    }

    func testVerdicts() {
        let start = [("policy", "ok"), ("dns", "by-node")]
        XCTAssertEqual(verdict(start + [("node", "ok"), ("target", "ok")]), .reachable)
        XCTAssertEqual(verdict([("policy", "ok"), ("dns", "ok"), ("target", "ok")], handling: .direct, outcome: nil), .reachable)
        for outcome in ["timeout", "unreachable", "handshake"] { XCTAssertEqual(verdict(start + [("node", outcome)]), .nodeFailed) }
        for outcome in ["refused", "timeout", "tls", "http5xx", "failed"] { XCTAssertEqual(verdict(start + [("node", "ok"), ("target", outcome)]), .targetFailed) }
        XCTAssertEqual(verdict([("policy", "ok"), ("dns", "failed")]), .dnsFailed)
        XCTAssertEqual(verdict([("policy", "blocked")], outcome: "reject"), .blockedByRule)
        XCTAssertEqual(verdict([("policy", "blocked")], handling: .rejected, reason: FlowReason.blocked, outcome: nil), .blockedByRule)
        XCTAssertEqual(verdict([("policy", "blocked")], handling: .rejected, reason: FlowReason.missingTarget, outcome: nil), .blockedByRule)
        XCTAssertEqual(verdict([("policy", "blocked")], outcome: "strict-direct"), .blockedByStrict)
        XCTAssertEqual(verdict([("policy", "blocked")], handling: .failed, reason: FlowReason.strict, outcome: nil), .blockedByStrict)
    }

    func testWhatIsNotUnderstoodIsUnknown() {
        XCTAssertEqual(verdict([]), .unknown)
        XCTAssertEqual(verdict([("policy", "ok"), ("dns", "ok")]), .unknown, "it stopped without saying why")
        XCTAssertEqual(verdict([("policy", "ok"), ("relay", "ok"), ("target", "ok")]), .unknown)
        XCTAssertEqual(verdict([("policy", "ok"), ("dns", "ok"), ("target", "teapot")]), .unknown)
        XCTAssertEqual(verdict([("policy", "blocked")], handling: .failed, reason: FlowReason.coreUnavailable, outcome: nil), .unknown)
    }

    func testUDPIsOnlyPreviewed() {
        func udp(_ handling: FlowHandling, _ reason: String?, _ outcome: String?) -> AgentVerdict {
            AgentVerdict.of(route: RoutePreviewResult(handling: handling, reason: reason, outcome: outcome), steps: nil)
        }
        XCTAssertEqual(udp(.core, nil, "proxy"), .previewOnly)
        XCTAssertEqual(udp(.core, nil, "udp-unsupported"), .previewOnly)
        XCTAssertEqual(udp(.core, nil, "reject"), .blockedByRule)
        XCTAssertEqual(udp(.rejected, FlowReason.strict, nil), .blockedByStrict)
    }

    func testWhyJSON() throws {
        let route = RoutePreviewResult(handling: .core, rule: "Match", chain: ["流媒体 · 可回退", "流媒体", "香港 01 · ab12"], outcome: "proxy")
        let steps = [DiagnosisStep(step: "policy", outcome: "ok"), DiagnosisStep(step: "node", outcome: "timeout", ms: 5000)]
        XCTAssertEqual(AgentAnswers.why(try AgentTarget("a.com"), udp: false, app: "Chrome", route: route, steps: steps, names: none).encoded,
                       #"{"host":"a.com","port":443,"network":"tcp","app":"Chrome","route":{"handling":"core","reason":null,"rule":"Match","payload":null,"#
                           + #""chain":["流媒体","香港 01"],"outcome":"proxy"},"steps":[{"step":"policy","outcome":"ok","ms":null,"detail":null},"#
                           + #"{"step":"node","outcome":"timeout","ms":5000,"detail":null}],"verdict":"node_failed"}"#)
        XCTAssertEqual(AgentAnswers.why(try AgentTarget("a.com"), udp: true, app: nil, route: route, steps: nil, names: none)["verdict"], "preview_only")
        XCTAssertEqual(AgentAnswers.why(try AgentTarget("a.com"), udp: false, app: nil, route: route, steps: nil, names: none)["verdict"], "unknown",
                       "a diagnosis without an answer is not a UDP preview")
    }

    // MARK: Secrets

    /// Everything the app knows that must stay in it, planted in every input, and every command's answer searched for it.
    func testPlantedSecretsNeverComeOut() throws {
        let link = "vless://6a1e1e1e-0000-4000-8000-00000000cafe@node.secret.example:443?security=reality&sni=sni.secret.example&pbk=KEYSECRET#家宽"
        let address = "https://sub.secret.example/s?token=TOKENSECRET"
        let secrets = ["cafe", "secret.example", "KEYSECRET", "TOKENSECRET"]
        let entry = try XCTUnwrap(NodeList(text: link).nodes.first)
        XCTAssertEqual(entry.server, "node.secret.example")
        let states = ["ab12": SubscriptionState(id: "ab12", nodes: 1, error: "download", reason: "the download failed: \(address)",
                                                nodeList: [.init(name: "N \(link)", type: "vless", server: "node.secret.example:443", sni: "sni.secret.example")])]
        let subscriptions = [RoutingProfile.Subscription(id: "ab12", name: "机场 \(address)")]
        let sections = SubscriptionNodeSection.sections(subscriptions: subscriptions, states: states)
        let nodes = [AgentAnswers.Node(name: entry.name, type: entry.protocolLabel, source: nil)]
            + sections.flatMap { section in section.nodes.map { AgentAnswers.Node(name: $0.id, type: $0.protocolLabel, source: section.name) } }
        XCTAssertEqual(nodes.count, 2)
        let names = AgentNames(nodes: nodes.map(\.name), groups: ["G \(address)"])
        let group = GroupSnapshot(name: "G \(address)", kind: .selector, current: nodes[1].name, currentNode: nil, currentDelay: .unknown,
                                  rows: nodes.map { NodeRow(name: $0.name, type: "", delay: .unknown, isCurrent: false, isTestable: true) })
        let policies = [bundle("com.a", "A \(link)", .proxy(target: nodes[1].name))]
        let route = RoutePreviewResult(handling: .core, rule: "Domain", rulePayload: address, chain: [group.name, nodes[1].name], outcome: "proxy")
        let answers: [AgentJSON] = [
            AgentAnswers.status(.init(isOn: true, phase: .running, coreRunning: false, coreError: "failed \(link)", mode: .rule, network: nil, enhancedMode: false,
                                      exit: .group(group.name, node: nodes[1].name), problems: [Problem(id: "x", kind: .subscription, text: "无法更新 \(address)", help: link)]), names: names),
            AgentAnswers.nodes(nodes, isLive: true, names: names),
            AgentAnswers.groups([group], isLive: true, names: names),
            AgentAnswers.test(name: group.name, leaf: nodes[1].name, isGroup: true, delay: .failed, names: names),
            AgentAnswers.rules(RulesDocument(parsing: "DOMAIN,a.com,\(link)\n# \(address)\n\(address)\n"), mode: .rule, providers: [:], errors: [:], profile: nil, names: names),
            AgentAnswers.subscriptions(subscriptions, states: states) { _ in SubscriptionEdit.sourceHost("https://host.example/s?token=TOKENSECRET") },
            AgentAnswers.apps(policies, names: names),
            AgentAnswers.log([EventRecord(at: now, kind: .subscription, text: "订阅 \(address)", detail: link)], limit: 50),
            AgentAnswers.why(try AgentTarget("a.com"), udp: false, app: try AgentApps(policies: policies, recent: []).find("com.a").name, route: route, steps: [], names: names),
        ]
        for answer in answers {
            for secret in secrets { XCTAssertFalse(answer.encoded.contains(secret), "\(secret) in \(answer.encoded)") }
            XCTAssertFalse(AgentTextOutput.render(AgentResponse.success(answer).json, command: "x").contains("secret.example"))
        }
        XCTAssertEqual(answers[5].items.first?["host"], "host.example", "the host is the part that may be shown")
    }

    // MARK: AGENTS.md and SKILL.md

    private let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()

    func testSignpost() throws {
        let text = AgentSignpost.text(bundlePath: "/Applications/Rabbo.app")
        XCTAssertTrue(text.hasPrefix("不要修改这里的 `configuration.json`"))
        XCTAssertTrue(text.contains("`/Applications/Rabbo.app/Contents/Helpers/rabbo`"))
        XCTAssertTrue(text.contains("/Applications/Rabbo.app/Contents/Resources/skills/rabbo/SKILL.md"))
        XCTAssertTrue(AgentSignpost.text(bundlePath: "/Users/a/My Apps/Rabbo.app").contains("`'/Users/a/My Apps/Rabbo.app/Contents/Helpers/rabbo' guide`"))

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        XCTAssertTrue(try AgentSignpost.update(in: directory, bundlePath: "/A.app"))
        XCTAssertFalse(try AgentSignpost.update(in: directory, bundlePath: "/A.app"), "unchanged: not written again")
        XCTAssertTrue(try AgentSignpost.update(in: directory, bundlePath: "/B.app"), "outdated")
        let file = directory.appendingPathComponent(AgentSignpost.fileName)
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), AgentSignpost.text(bundlePath: "/B.app"))
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
    }

    func testTheSignpostIsWrittenOnlyBesideTheAppsOwnSocket() {
        XCTAssertEqual(AgentSignpost.directory(forSocket: AgentSocket.defaultPath()), AgentSocket.supportDirectory())
        XCTAssertNil(AgentSignpost.directory(forSocket: "/Users/a/project/agent.sock"), "a project may have an AGENTS.md of its own")
    }

    private func skill() throws -> String { try String(contentsOf: root.appendingPathComponent("skills/rabbo/SKILL.md"), encoding: .utf8) }

    func testSkillHeaderIsValid() throws {
        let lines = try skill().components(separatedBy: "\n")
        XCTAssertEqual(lines[0], "---")
        XCTAssertEqual(lines[1], "name: rabbo")
        XCTAssertEqual(lines[3], "---")
        let description = lines[2]
        XCTAssertTrue(description.hasPrefix("description: "))
        XCTAssertLessThanOrEqual(description.count, 1024)
        XCTAssertTrue(description.contains("代理"))
        XCTAssertTrue(description.contains("proxy"))
        XCTAssertFalse(description.dropFirst("description: ".count).contains(": "), "would end the YAML value")
    }

    /// Every command in the guide exists with the arguments shown, and every command is in the guide.
    func testSkillCommandsExistAndParse() throws {
        let text = try skill()
        let pattern = try NSRegularExpression(pattern: "`rabbo ([^`]+)`")
        let lines = pattern.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap { Range($0.range(at: 1), in: text).map { String(text[$0]) } }
        XCTAssertGreaterThan(lines.count, 10)
        var shown: Set<String> = []
        for line in lines {
            let words = split(line.components(separatedBy: " < ")[0])
            let command = try XCTUnwrap(AgentCommand.named(words.prefix(2).joined(separator: " ")) ?? AgentCommand.named(words[0]), line)
            shown.insert(command.name)
            // A bare mention of a command that needs an argument (用 `rabbo test` 测一下) names it; the rest are full lines.
            if words.joined(separator: " ") == command.name, !command.arguments.isEmpty { continue }
            XCTAssertNoThrow(try AgentCommandLine(words, input: { () throws(AgentFailure) in "https://example.com/x" }), line)
        }
        XCTAssertEqual(shown, Set(AgentCommand.all.map(\.name)))
    }

    func testSkillListsEveryCodeAndVerdict() throws {
        let text = try skill()
        for code in AgentFailure.Code.allCases { XCTAssertTrue(text.contains("| `\(code.rawValue)` |"), code.rawValue) }
        for verdict in AgentVerdict.allCases { XCTAssertTrue(text.contains("| `\(verdict.rawValue)` |"), verdict.rawValue) }
    }

    private func split(_ line: String) -> [String] {
        line.components(separatedBy: "\"").enumerated().flatMap { index, part in
            index % 2 == 1 ? [part] : part.split(separator: " ").map(String.init)
        }
    }
}
