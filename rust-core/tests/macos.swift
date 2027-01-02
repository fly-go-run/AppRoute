import AppKit
import CryptoKit
import Foundation
import Darwin

@main
struct MacCoreSmoke {
    static func sourceEditing() throws {
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.profile = RoutingProfile()
        config.profile?.localSources = [.init(id: "file", name: "Sample")]
        config.localSources["file"] = """
        proxies:
          - {name: HK, type: socks5, server: a.test, port: 1080, username: user, password: old}
          - {name: JP, type: socks5, server: b.test, port: 1081}
        """
        config.rules = "DOMAIN,test,HK · file\nMATCH,JP · file"
        config.policies = [AppPolicy(match: .bundle(identifier: "example", path: "/Applications/Test.app"),
                                     displayName: "Test", action: .proxy(target: "HK · file"), strict: true)]
        let edit = SourceNodeEdit(target: "HK · file", manual: false, profile: config.profile, action: .edit)!
        let info = try edit.read(config, cached: "")
        precondition(info.fields["password"] == "old" && info.editable)
        let updated = try edit.applying(["name":"SG","port":"1234","password":"new"], original: info, to: config, cached:"")
        precondition(updated.rules == "DOMAIN,test,SG · file\nMATCH,JP · file")
        precondition(updated.policies[0].action == .proxy(target: "SG · file") && updated.policies[0].strict)
        precondition(SourceNodeEdit.localNames(in: updated) == ["SG · file","JP · file"])
        let reopen = SourceNodeEdit(target: "SG · file", manual: false, profile: updated.profile, action: .details)!
        let saved = try reopen.read(updated, cached: "")
        precondition(saved.fields["password"] == "new" && saved.fields["port"] == "1234")
        let copy = SourceNodeEdit(target: "SG · file", manual: false, profile: updated.profile, action: .copy)!
        let copied = try copy.applying(["name":"copy"], original: saved, to: updated, cached:"")
        precondition(copied.localSources["file"] == updated.localSources["file"] && copied.localSources.count == 2)
        print("PASS Swift source editor round trip")
    }

    static func main() async throws {
        alarm(120)
        try sourceEditing()
        // Only this child process raises its file descriptor limit.
        var limit = rlimit()
        precondition(getrlimit(RLIMIT_NOFILE, &limit) == 0)
        if limit.rlim_cur < 2048 {
            limit.rlim_cur = min(2048, limit.rlim_max)
            precondition(setrlimit(RLIMIT_NOFILE, &limit) == 0)
        }
        let seeded = ProcessInfo.processInfo.environment["RABBO_LAB_STATE"]
        let homeDir = seeded.map { URL(fileURLWithPath: $0, isDirectory: true) }
            ?? FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { if seeded == nil { try? FileManager.default.removeItem(at: homeDir) } }
        if let fixture = ProcessInfo.processInfo.environment["RABBO_WEB_FIXTURE"] {
            try await webFixture(home: homeDir, file: URL(fileURLWithPath:fixture))
            return
        }
        let invalid = try EmbeddedCore.testNodes(links: ["invalid-link", "another-invalid-link"])
        precondition(invalid.map(\.failure) == ["invalid", "invalid"])
        let generation = EmbeddedCore.reserveGeneration()
        var settings = try CoreStartSettings(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "fixture",
            CoreConfigurationKey.controllerSecret: "loopback-test"
        ])
        // No remote nodes or probes in the fixture.
        settings.controllerPort = 0
        settings.shareLinks = ""
        settings.rules = "IN-USER,app.test,DIRECT\nMATCH,REJECT"
        settings.fakeIP = FakeIPResolution(issuing: true, range: FakeIPRange(cidr: CoreDefaults.fakeIPRange),
                                          rangeText: CoreDefaults.fakeIPRange)
        try EmbeddedCore.start(generation: generation, homeDirectory: homeDir,
                               settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        let app = CoreIdentity(executablePath: "/bin/echo", bundleIdentifier: "app.test", signingIdentifier: "app.test")
        func preview(_ flags: UInt32) throws -> String? {
            try EmbeddedCore.previewRoute(host: "127.0.0.1", port: 443, network: "tcp", identity: app, flags: flags).outcome
        }
        let direct = try preview(0)
        let strict = try preview(1)
        precondition(direct == "direct" && strict == "strict-direct")
        try checkDirectShortcut(app)
        let q = Data([0,1,1,0,0,1,0,0,0,0,0,0,1,97,4,116,101,115,116,0,0,1,0,1])
        precondition(EmbeddedCore.dnsExchange(q)?.suffix(4) == Data([198,18,0,4]))
        precondition(EmbeddedCore.setSystemDNS(zones: [], resolvers: ["198.18.0.10"]))
        precondition(EmbeddedCore.dnsExchange(q)?.suffix(4) == Data([198,19,0,4]))
        precondition(EmbeddedCore.fakeIPClaim(0xc6120004) == true)
        precondition(EmbeddedCore.fakeIPClaim(0xc612000a) == false)
        precondition(EmbeddedCore.fakeIPClaim(0xc6130004) == true)
        precondition(EmbeddedCore.fakeIPClaim(0xc6130005) == false)
        _ = try EmbeddedCore.reload(rules: "MATCH,REJECT")
        let reject = try preview(0)
        precondition(reject == "reject")
        precondition(EmbeddedCore.dnsExchange(q)?.suffix(4) == Data([198,19,0,4]))
        precondition(EmbeddedCore.setSystemDNS(zones: [], resolvers: ["198.18.0.10"], occupied: .spare))
        precondition(EmbeddedCore.dnsExchange(q) == nil)
        precondition(EmbeddedCore.setSystemDNS(zones: [], resolvers: [], occupied: .spare))
        precondition(EmbeddedCore.dnsExchange(q)?.suffix(4) == Data([198,18,0,4]))
        let vpnDNS = ["198.18.0.2", "192.168.100.1"]
        precondition(EmbeddedCore.setSystemDNS(zones: ["*.TEST.", "local", "in-addr.arpa"], resolvers: vpnDNS))
        precondition(!EmbeddedCore.setSystemDNS(zones: ["test"], resolvers: vpnDNS))
        precondition(EmbeddedCore.dnsExchange(q) == nil)
        try await splitDNS(app)
        precondition(EmbeddedCore.setSystemDNS(zones: [], resolvers: []))
        try await capacity(app)
        try await desktopProfile(app)
        let stale = EmbeddedCore.reserveGeneration()
        EmbeddedCore.cancel(generation: stale)
        do {
            try EmbeddedCore.start(generation: stale, homeDirectory: homeDir,
                                   settings: settings)
            preconditionFailure("Cancelled generation started")
        } catch is CoreStartSequence.Superseded {}
        EmbeddedCore.stop(generation: stale)
        precondition(EmbeddedCore.status()?.running == true)
        EmbeddedCore.stop(generation: generation)
        precondition(EmbeddedCore.status()?.running == false)
        try await restart(settings, home: homeDir, app: app)
        try cancelDownloads(settings, home: homeDir.appendingPathComponent("cancel"))
        try await httpModules(home: homeDir.appendingPathComponent("http-module-lab"))
        try legacySources(settings, home: homeDir.appendingPathComponent("legacy-sources"))
        if let url = ProcessInfo.processInfo.environment["RABBO_LAB_URL"] {
            try offlineStart(settings, url: url + "/offline", home: homeDir)
            try await subscriptions(settings, url: url, home: homeDir)
        }
        if let home = ProcessInfo.processInfo.environment["RABBO_LAB_HOME"],
           let peer = ProcessInfo.processInfo.environment["RABBO_LAB_IP"] {
            try await tailnet(settings, app: app, home: home, peer: peer)
            try await mobileTailnet(home: home + "/mobile", peer: peer)
        }
        print("macOS Rust identity, strict routing, DNS, reload and lifecycle passed")
    }

    // The server leaves both requests unanswered. Neither a cold start nor
    // a refresh borrowing the session may hold up the next generation.
    static func cancelDownloads(_ original: CoreStartSettings, home: URL) throws {
        let server = socket(AF_INET, SOCK_STREAM, 0)
        precondition(server >= 0)
        defer { close(server) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(address.sin_len)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(server, $0, size) == 0)
                precondition(getsockname(server, $0, &size) == 0)
            }
        }
        precondition(listen(server, 1) == 0)
        let port = UInt16(bigEndian: address.sin_port)
        var input = original
        input.profile = RoutingProfileCoding.encode(RoutingProfile(subscriptions: [.init(id: "slow", name: "Slow")]))
        input.secretURLs = ["slow": "http://127.0.0.1:\(port)/sub"]
        input.rules = "MATCH,REJECT"
        let settings = input
        let group = DispatchGroup()
        func waitForRequest() {
            var ready = pollfd(fd: server, events: Int16(POLLIN), revents: 0)
            precondition(poll(&ready, 1, 5000) == 1)
        }
        let cold = EmbeddedCore.reserveGeneration()
        DispatchQueue.global().async(group: group) {
            try? EmbeddedCore.start(generation: cold, homeDirectory: home, settings: settings)
        }
        waitForRequest()
        EmbeddedCore.cancel(generation: cold)
        precondition(group.wait(timeout: .now() + 4) == .success)
        precondition(EmbeddedCore.status()?.running == false)
        close(accept(server, nil, nil))

        let generation = EmbeddedCore.reserveGeneration()
        var cached = settings
        cached.shareLinks = "socks5://127.0.0.1:10001#local"
        let url = settings.secretURLs["slow"]!
        let dir = home.appendingPathComponent("mac-subscriptions")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent(RustSources.Legacy.hex(Data("slow\0\(url)".utf8)))
        try Data("socks5://127.0.0.1:10002#old\n".utf8).write(to: file)
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: cached)
        DispatchQueue.global().async(group: group) { try? EmbeddedCore.refreshSubscription(id: "slow") }
        waitForRequest()
        EmbeddedCore.stop(generation: generation)
        precondition(group.wait(timeout: .now() + 4) == .success)
        let next = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: next, homeDirectory: home, settings: cached)
        EmbeddedCore.stop(generation: next)
        print("macOS cancelled cold start and refresh with a silent server, restarted from cache")
    }

    static func checkDirectShortcut(_ app: CoreIdentity) throws {
        // BP2: match the Go TestMatchDirectDefersToSniffedHost fixture.
        _ = try EmbeddedCore.reload(rules: "DOMAIN,sniffed.test,REJECT\nIP-CIDR,203.0.113.0/24,DIRECT\nMATCH,DIRECT")
        let ip = "203.0.113.7"
        func shortcut(_ host: String, _ address: String, _ port: UInt16, _ network: String = "tcp") -> CoreDirectMatch? {
            EmbeddedCore.matchDirect(.init(host: host, ip: address, port: port, network: network), identity: app)
        }
        for port: UInt16 in [80, 443, 8080, 8443, 8880] {
            precondition(shortcut("", ip, port) == nil)
        }
        precondition(shortcut(ip, "", 443) == nil)
        precondition(shortcut("", "2001:db8::7", 443) == nil)
        precondition(shortcut("", ip, 22)?.rule == "IP-CIDR")
        precondition(shortcut("", "192.168.1.1", 80) != nil)
        precondition(shortcut("sniffed.test", ip, 443) == nil)
        precondition(shortcut("allowed.test", ip, 443) != nil)
        precondition(shortcut("", ip, 53) != nil && shortcut("", ip, 53, "udp") != nil)
        let report = try EmbeddedCore.previewRoute(host: ip, port: 443, network: "tcp", identity: app, flags: 0)
        precondition(report.outcome == "direct")
    }

    static func splitDNS(_ app: CoreIdentity) async throws {
        let server = socket(AF_INET, SOCK_STREAM, 0)
        precondition(server >= 0)
        defer { close(server) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(address.sin_len)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(server, $0, size) == 0)
                precondition(getsockname(server, $0, &size) == 0)
            }
        }
        precondition(listen(server, 1) == 0)
        let port = UInt16(bigEndian: address.sin_port)
        let diagnostic = try EmbeddedCore.diagnose(host: "127.0.0.1", port: port, identity: app,
                                                   flags: FlowDecision.CoreFlowFlags.direct, timeoutMs: 2000)
        precondition(diagnostic.steps.count == 1 && diagnostic.steps.first?.step == "target"
                     && diagnostic.steps.first?.outcome == "ok")
        let probe = accept(server, nil, nil)
        precondition(probe >= 0)
        close(probe)
        func dial(_ flags: UInt32) throws -> Int32 {
            try EmbeddedCore.openTCP(host: "a.test", port: port, identity: app,
                sourcePort: 47001, token: 301, flags: flags, systemAddress: "127.0.0.1")
        }
        // A resolver zone alone must never override a reject rule.
        // The core takes the flow and closes it: an error would read as "core unavailable" and let the app out directly.
        let blocked = try dial(0)
        var end: UInt8 = 0
        precondition(read(blocked, &end, 1) == 0, "a blocked flow is closed without an answer")
        close(blocked)
        var early = pollfd(fd: server, events: Int16(POLLIN), revents: 0)
        precondition(poll(&early, 1, 200) == 0, "split zone bypassed REJECT")
        _ = try EmbeddedCore.reload(rules: "DOMAIN,a.test,DIRECT\nMATCH,REJECT")
        do { _ = try dial(1); preconditionFailure("strict direct") }
        catch is EmbeddedCore.OpenFailure {}
        let fd = try dial(0)
        defer { close(fd) }
        var listener = pollfd(fd: server, events: Int16(POLLIN), revents: 0)
        precondition(poll(&listener, 1, 3000) == 1)
        let peer = accept(server, nil, nil)
        precondition(peer >= 0)
        defer { close(peer) }
        var byte: UInt8 = 42
        precondition(write(fd, &byte, 1) == 1)
        byte = 0
        precondition(read(peer, &byte, 1) == 1 && byte == 42)
        precondition(write(peer, &byte, 1) == 1)
        byte = 0
        precondition(read(fd, &byte, 1) == 1 && byte == 42)
        let client = ControllerClient(port: Int(EmbeddedCore.controllerPort!), secret: "loopback-test")
        let rows = try await client.connections().connections
        precondition(rows.contains { $0.metadata.sourcePort == "47001" && $0.metadata.host == "a.test" })
        let totals = try await client.trafficSummary()
        precondition(totals.uploadTotal >= 1 && totals.downloadTotal >= 1)
        EmbeddedCore.networkEvent(.offline)
        precondition(EmbeddedCore.status()?.network == .offline)
        EmbeddedCore.networkEvent(.online(.minor))
        EmbeddedCore.networkEvent(.online(.interfaces))
        precondition(write(fd, &byte, 1) == 1 && read(peer, &byte, 1) == 1)
        // A phone previously stalled on TCP connection 97. Keep earlier
        // connections alive while checking both directions beyond that point.
        var sockets = [Int32]()
        defer { for socket in sockets { close(socket) } }
        for i in 1..<128 {
            let stream = try EmbeddedCore.openTCP(host: "a.test", port: port, identity: app,
                sourcePort: UInt16(47001+i), token: UInt64(301+i), flags: 0, systemAddress: "127.0.0.1")
            sockets.append(stream)
            precondition(poll(&listener, 1, 3000) == 1)
            let remote = accept(server, nil, nil)
            precondition(remote >= 0)
            sockets.append(remote)
            var sent = UInt8(i)
            precondition(write(stream, &sent, 1) == 1 && read(remote, &byte, 1) == 1 && byte == sent)
            precondition(write(remote, &sent, 1) == 1 && read(stream, &byte, 1) == 1 && byte == sent)
        }
        let active = try await client.trafficSummary()
        precondition(active.count == 128)
        // Repeated VPN takeovers on the same physical LAN. The existing
        // streams and split DNS must survive resolver and route changes.
        for i in 0..<30 {
            let servers = [["192.168.100.1"], ["198.18.0.2"], ["198.19.0.2"]][i % 3]
            precondition(EmbeddedCore.setSystemDNS(zones: ["test"], resolvers: servers))
            let moved = ConnectionCounts(summary: EmbeddedCore.networkEvent(.online(.interfaces)))
            precondition(moved?.closed == 0 && moved?.kept == 128)
            var sent = UInt8(i)
            precondition(write(fd, &sent, 1) == 1 && read(peer, &byte, 1) == 1 && byte == sent)
        }
        print("PASS 30 simulated VPN and LAN DNS switches with 128 TCP streams")
        let counts = ConnectionCounts(summary: EmbeddedCore.networkEvent(.online(.major)))
        precondition(counts?.closed == 128 && read(fd, &byte, 1) == 0)
        print("macOS 128 simultaneous TCP echo streams and teardown passed")
        print("macOS split DNS, strict/reject, TCP echo and live counters passed")
    }

    static func desktopProfile(_ app: CoreIdentity) async throws {
        let client = ControllerClient(port: Int(EmbeddedCore.controllerPort!), secret: "loopback-test")
        let version = try await client.version()
        precondition(version.contains("Rust"))
        do {
            _ = try await ControllerClient(port: client.port, secret: "wrong").version()
            preconditionFailure("controller accepted wrong secret")
        } catch ControllerError.unauthorized {}
        var defaults = DefaultProfile.make()
        defaults.profile.intranetDomains = ["office.invalid"]
        defaults.profile.groups.append(.init(name: "EmptyRegion", type: .urlTest, filter: "^NoMatch$"))
        let profile = RoutingProfileCoding.encode(defaults.profile)
        let link = "ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1#Example"
        var policy = AppPolicy(match: .bundle(identifier: "app.test", path: ""), displayName: "Test",
                               action: .proxy(target: "Example"))
        let rules = RoutingRules.compose(policies: [policy], userRules: defaults.rules)
        let report = try EmbeddedCore.apply(shareLinks: link, rules: rules, profile: profile)
        precondition(report.missingTargets.isEmpty && report.groupIssues == ["EmptyRegion"])
        let providers = try await client.ruleProviders().providers
        precondition(Set(providers.keys) == DefaultProfile.builtinRuleSetNames)
        try await client.select(group: CoreDefaults.selectGroup, node: "Example")
        let line = try await client.line(of: "Example", refresh: true)
        let cachedLine = try await client.line(of: "Example", refresh: false)
        precondition(line != nil && line == cachedLine, "ICMP line and cache")
        print("macOS line probe and cache passed")
        let proxies = try await client.proxies().proxies
        precondition(proxies[CoreDefaults.selectGroup]?.now == "Example")
        func route(_ host: String, strict: Bool = false) throws -> String? {
            try EmbeddedCore.previewRoute(host: host, port: 443, network: "tcp", identity: app, flags: strict ? 1 : 0).outcome
        }
        let outcomes = try [route("git.office.invalid"), route("git.lan"), route("git.office.invalid", strict: true),
                            route("outsideoffice.invalid")]
        precondition(outcomes == ["direct", "direct", "proxy", "proxy"])
        policy.action = .proxy(target: "gone")
        let missing = try EmbeddedCore.reload(rules: RoutingRules.compose(policies: [policy], userRules: "MATCH,DIRECT"))
        let fallback = try route("example.invalid")
        precondition(missing == ["gone"] && ["proxy","direct"].contains(fallback))
        policy.strict = true
        _ = try EmbeddedCore.reload(rules: RoutingRules.compose(policies: [policy], userRules: "MATCH,DIRECT"))
        let rejected = try route("example.invalid", strict: true)
        precondition(rejected == "reject")
        print("macOS default profile, \(providers.count) rule sets, selection, auth and missing targets passed")
    }
}

extension MacCoreSmoke {
    static func tailnet(_ original: CoreStartSettings, app: CoreIdentity, home: String, peer: String) async throws {
        var settings = original
        var profile = RoutingProfile()
        profile.tailscale = .init(enabled: true, hostname: "mac-lab", forwards: [
            .init(port: 8080, target: "127.0.0.1:8081"), .init(port: 8082, target: "[::1]:8083")
        ])
        settings.profile = RoutingProfileCoding.encode(profile)
        settings.rules = "MATCH,REJECT"
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: URL(fileURLWithPath: home), settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        var online = false
        for _ in 0..<80 {
            if let status = EmbeddedCore.tailscaleStatus(), status.state == .running,
               status.peers.contains(where: { $0.ips.contains(peer) }),
               status.forwards.filter(\.listening).count == 2 {
                online = true
                break
            }
            try await Task.sleep(for: .milliseconds(150))
        }
        precondition(online, "Tailscale test node is not online")
        let control = ControllerClient(port: Int(EmbeddedCore.controllerPort!), secret: settings.controllerSecret)
        let version = try await control.version()
        precondition(version.contains("Rust"))
        let blocked = try EmbeddedCore.previewRoute(host: "192.0.2.1", port: 80, network: "tcp", identity: app, flags: 0)
        precondition(blocked.outcome == "reject")
        let route = try EmbeddedCore.previewRoute(host: peer, port: 7001, network: "tcp", identity: app, flags: 1)
        precondition(route.candidateChain == ["Tailscale"])
        let ip = peer.split(separator: ".").map { UInt8($0)! }
        var query = Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in ["peer", "lab-tailnet", "ts", "net"] {
            query.append(UInt8(label.utf8.count))
            query.append(contentsOf: label.utf8)
        }
        query.append(contentsOf: [0, 0, 1, 0, 1])
        precondition(EmbeddedCore.dnsExchange(query)?.suffix(4) == Data(ip))
        let tcp = try EmbeddedCore.openTCP(host: "peer.lab-tailnet.ts.net", port: 7001, identity: app,
            sourcePort: 46001, token: 401, flags: 1, systemAddress: peer)
        defer { close(tcp) }
        var byte: UInt8 = 65
        precondition(write(tcp, &byte, 1) == 1)
        byte = 0
        precondition(read(tcp, &byte, 1) == 1 && byte == 65, "tailnet TCP")
        let udp = try EmbeddedCore.openUDP(identity: app, sourcePort: 46002, token: 402, flags: 1)
        defer { close(udp) }
        let message = UDPDatagram(endpoint: UDPEndpoint(host: .ipv4(ip), port: 7002), payload: Data([65,66,67]))
        let frame = UDPWire.encode(message)!
        let sent = frame.withUnsafeBytes { send(udp, $0.baseAddress, $0.count, 0) }
        precondition(sent == frame.count)
        var bytes = [UInt8](repeating: 0, count: 128)
        let n = recv(udp, &bytes, bytes.count, 0)
        precondition(n == frame.count && Data(bytes.prefix(n)) == frame, "tailnet UDP")
        let connections = try await control.connections()
        precondition(connections.connections.contains { $0.chains.contains("Tailscale") })
        EmbeddedCore.networkEvent(NetworkEvent(connectivity: .asleep, change: .same))
        precondition(EmbeddedCore.status()?.tailscale?.sleeping == true)
        EmbeddedCore.networkEvent(.online(.same))
        precondition(EmbeddedCore.status()?.tailscale?.sleeping == false)
        profile.tailscale?.only = true
        _ = try EmbeddedCore.apply(shareLinks: "", rules: "MATCH,DIRECT", profile: RoutingProfileCoding.encode(profile))
        let isolated = try EmbeddedCore.previewRoute(host: "192.0.2.1", port: 80, network: "tcp", identity: app, flags: 0)
        precondition(isolated.outcome == "reject")
        let stillOnline = try EmbeddedCore.previewRoute(host: peer, port: 7001, network: "tcp", identity: app, flags: 1)
        precondition(stillOnline.candidateChain == ["Tailscale"])
        profile.tailscale = nil
        _ = try EmbeddedCore.apply(shareLinks: "", rules: "MATCH,REJECT", profile: RoutingProfileCoding.encode(profile))
        precondition(EmbeddedCore.tailscaleStatus() == nil)
        let after = try EmbeddedCore.previewRoute(host: peer, port: 7001, network: "tcp", identity: app, flags: 0)
        precondition(after.outcome == "reject")
        print("Rust + tailnet: TCP, UDP, MagicDNS, two listeners, sleep, resume, Tailscale-only and disable passed")
    }
}

extension MacCoreSmoke {
    static func capacity(_ app: CoreIdentity) async throws {
        let server = socket(AF_INET, SOCK_DGRAM, 0)
        precondition(server >= 0)
        defer { close(server) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var len = socklen_t(addr.sin_len)
        withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(server, $0, len) == 0 && getsockname(server, $0, &len) == 0)
            }
        }
        let endpoint = UDPEndpoint(host: .ipv4([127,0,0,1]), port: UInt16(bigEndian: addr.sin_port))
        let payload = UDPWire.encode(UDPDatagram(endpoint: endpoint, payload: Data([42])))!
        var sockets = [Int32]()
        defer {
            for fd in sockets {
                _ = UDPWire.closeMessage.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
                close(fd)
            }
        }
        _ = try EmbeddedCore.reload(rules: "MATCH,DIRECT")
        func roundTrip(_ fd: Int32) {
            let sent = payload.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            precondition(sent == payload.count)
            var ready = pollfd(fd: server, events: Int16(POLLIN), revents: 0)
            precondition(poll(&ready, 1, 3000) > 0)
            var peer = sockaddr()
            var byte: UInt8 = 0
            precondition(recvfrom(server, &byte, 1, 0, &peer, &len) == 1 && byte == 42)
            precondition(sendto(server, &byte, 1, 0, &peer, len) == 1)
            var reply = [UInt8](repeating: 0, count: 16)
            let n = recv(fd, &reply, reply.count, 0)
            precondition(n == payload.count && Data(reply.prefix(n)) == payload)
        }
        for i in 0..<256 {
            let fd = try EmbeddedCore.openUDP(identity: app, sourcePort: UInt16(40000+i), token: UInt64(1000+i))
            sockets.append(fd)
            roundTrip(fd)
        }
        let client = ControllerClient(port: Int(EmbeddedCore.controllerPort!), secret: "loopback-test")
        let summary = try await client.trafficSummary()
        precondition(summary.count == 256)
        for i in 0..<256 {
            let name = "d\(i)"
            var q = Data([0,UInt8(i),1,0,0,1,0,0,0,0,0,0,UInt8(name.utf8.count)])
            q.append(contentsOf: name.utf8)
            q.append(contentsOf: [4,116,101,115,116,0,0,1,0,1])
            precondition(EmbeddedCore.dnsExchange(q)?.count ?? 0 > q.count)
        }
        EmbeddedCore.networkEvent(.online(.major))
        try await Task.sleep(for: .milliseconds(150))
        roundTrip(sockets[0])
        print("macOS 256 concurrent UDP routes, 256 DNS answers and first datagram after change passed")
    }

    static func restart(_ original: CoreStartSettings, home: URL, app: CoreIdentity) async throws {
        var settings = original
        settings.shareLinks = "ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1#Example"
        settings.rules = "DOMAIN,a.test,DIRECT\nMATCH,REJECT"
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        let restored = try EmbeddedCore.previewRoute(host: "198.18.0.4", port: 80, network: "tcp", identity: app, flags: 0)
        precondition(restored.outcome == "direct")
        let spare = try EmbeddedCore.previewRoute(host: "198.19.0.4", port: 80, network: "udp", identity: app, flags: 0)
        precondition(spare.outcome == "direct")
        print("PASS two Fake-IP journals, dynamic resolver, both busy, reload and restart")
        let client = ControllerClient(port: Int(EmbeddedCore.controllerPort!), secret: settings.controllerSecret)
        let proxies = try await client.proxies()
        precondition(proxies.proxies[CoreDefaults.selectGroup]?.now == "Example")
        let today = EmbeddedCore.status()?.traffic
        precondition(today?.valid() != nil && (today?.direct ?? 0) >= 514 && today?.proxy == 0)
        print("macOS restart restored Fake-IP, manual selection and today's traffic")
    }

    static func offlineStart(_ original: CoreStartSettings, url: String, home: URL) throws {
        var settings = original
        // External rule sets of each type that cannot be downloaded either must not hide why the start failed.
        let ruleSets: [RoutingProfile.RuleSet] = [.init(name: "d", url: "secret:rd", behavior: .domain, format: .text),
            .init(name: "i", url: "secret:ri", behavior: .ipcidr, format: .text),
            .init(name: "c", url: "secret:rc", behavior: .classical, format: .yaml)]
        settings.profile = RoutingProfileCoding.encode(RoutingProfile(ruleSets: ruleSets, subscriptions: [.init(id: "offline", name: "Offline")]))
        settings.secretURLs = ["offline": url, "rd": "https://127.0.0.1:9/d", "ri": "https://127.0.0.1:9/i", "rc": "https://127.0.0.1:9/c"]
        settings.rules = "RULE-SET,d,DIRECT\nRULE-SET,i,DIRECT\nRULE-SET,c,DIRECT\nMATCH,REJECT"
        let empty = EmbeddedCore.reserveGeneration()
        do {
            try EmbeddedCore.start(generation: empty, homeDirectory: home, settings: settings)
            preconditionFailure("reported a working proxy with no available nodes")
        } catch is CoreStartSequence.SubscriptionUnavailable {}
        EmbeddedCore.stop(generation: empty)
        settings.profile = RoutingProfileCoding.encode(RoutingProfile(subscriptions: [.init(id: "offline", name: "Offline")]))
        settings.secretURLs = ["offline": url]
        settings.rules = original.rules
        settings.shareLinks = "anytls://test@127.0.0.1:1?hpkp=" + String(repeating: "ab", count: 32) + "#Pinned"
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        let status = EmbeddedCore.status()
        // A login page answered with 200 has no nodes: the core reports it as `parse` (PL2-M3; Swift said `download`).
        precondition(status?.running == true && status?.subscriptions.first?.error == "parse")
        precondition(status?.subscriptions.first?.updatedAt == nil)
        _ = try EmbeddedCore.reload(rules: "MATCH,Pinned")
        precondition(EmbeddedCore.status()?.subscriptions.first?.error == "parse")
        try EmbeddedCore.refreshSubscription(id: "offline")
        let recovered = EmbeddedCore.status()?.subscriptions.first
        precondition(recovered?.nodeList.first?.name == "recovered" && recovered?.error == nil)
        print("macOS cold start: failed subscription, pinned manual node and live recovery passed")
    }

    /// PL2 旧数据清理: the caches the extension wrote before PL2-M3 are read into the core's and deleted, but only once all
    /// of them were read: what can be read is imported at once, and one file that cannot be read keeps them all for the
    /// next start, which brings the rest.
    static func legacySources(_ original: CoreStartSettings, home: URL) throws {
        let fm = FileManager.default
        let url = "https://127.0.0.1:9/never", ruleURL = "https://127.0.0.1:9/set.txt"
        let cache = home.appendingPathComponent("mac-subscriptions")
        let body = cache.appendingPathComponent(SHA256.hash(data: Data("legacy\0\(url)".utf8)).map { String(format: "%02x", $0) }.joined())
        let usage = body.appendingPathExtension("usage")
        let rules = home.appendingPathComponent("rulesets")
        let tag = SHA256.hash(data: Data("\(ruleURL)\0domain\0text".utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
        let go = home.appendingPathComponent("subscriptions")
        for dir in [cache, rules, go] { try fm.createDirectory(at: dir, withIntermediateDirectories: true) }
        try Data("socks5://127.0.0.1:1#cached".utf8).write(to: body)
        try Data(#"{"used":1,"total":2}"#.utf8).write(to: usage)
        try Data("example.test".utf8).write(to: rules.appendingPathComponent("legacy-set-\(tag).txt"))
        try Data("socks5://127.0.0.1:1#go".utf8).write(to: go.appendingPathComponent("legacy.yaml"))
        var settings = original
        settings.shareLinks = "anytls://test@127.0.0.1:1?hpkp=" + String(repeating: "ab", count: 32) + "#Pinned"
        settings.rules = "MATCH,Pinned"
        settings.profile = RoutingProfileCoding.encode(RoutingProfile(subscriptions: [.init(id: "legacy", name: "Legacy")]))
        settings.secretURLs = ["legacy": url]
        // The quota cannot be read now: the body is imported without it (nothing downloads), and nothing is deleted.
        try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: usage.path)
        var generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        let first = EmbeddedCore.status()?.subscriptions.first
        precondition(first?.nodeList.first?.name == "cached" && first?.error == nil && first?.used == nil)
        EmbeddedCore.stop(generation: generation)
        precondition([cache, rules, go].allSatisfy { fm.fileExists(atPath: $0.path) })
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: usage.path)
        settings.rules = "RULE-SET,legacy-set,DIRECT\nMATCH,REJECT"
        var profile = RoutingProfileCoding.decode(settings.profile) ?? RoutingProfile()
        profile.ruleSets = [.init(name: "legacy-set", url: "secret:rs", behavior: .domain, format: .text)]
        settings.profile = RoutingProfileCoding.encode(profile)
        settings.secretURLs["rs"] = ruleURL
        // All of it read: the quota comes for the body already imported, the rule set starts from its old file, and the
        // old files go.
        generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        let imported = EmbeddedCore.status()?.subscriptions.first
        precondition(imported?.nodeList.first?.name == "cached" && imported?.error == nil)
        precondition(imported?.used == 1 && imported?.total == 2 && imported?.updatedAt != nil)
        let app = CoreIdentity(executablePath: "/bin/echo", bundleIdentifier: "app.test", signingIdentifier: "app.test")
        let route = try EmbeddedCore.previewRoute(host: "example.test", port: 443, network: "tcp", identity: app, flags: 0)
        precondition(route.outcome == "direct")
        precondition([cache, rules, go].allSatisfy { !fm.fileExists(atPath: $0.path) })
        print("macOS sources: earlier caches imported as they can be read, deleted once all were")
    }

    static func subscriptions(_ original: CoreStartSettings, url: String, home: URL) async throws {
        var settings = original
        settings.profile = RoutingProfileCoding.encode(RoutingProfile(subscriptions: [.init(id: "maclab", name: "Lab", interval: 1)]))
        settings.secretURLs = ["maclab": url]
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        func first() -> String? { EmbeddedCore.status()?.subscriptions.first?.nodeList.first?.name }
        precondition(first() == "first")
        // The core's timer looks 10 s after the start (PL2-M3).
        for _ in 0..<150 {
            if first() == "updated" { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        precondition(first() == "updated")
        precondition(EmbeddedCore.status()?.v2Summary?.contains("1") == true)
        do {
            try EmbeddedCore.refreshSubscription(id: "maclab")
            preconditionFailure("bad subscription replaced working configuration")
        } catch {}
        precondition(first() == "updated" && EmbeddedCore.status()?.subscriptions.first?.error != nil)
        EmbeddedCore.stop(generation: generation)
        let next = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: next, homeDirectory: home, settings: settings)
        defer { EmbeddedCore.stop(generation: next) }
        precondition(first() == "updated")
        print("macOS subscription: the core's refresh, failed update and cached restart passed")
    }
}

extension MacCoreSmoke {
    // Exercise the actual Swift module compiler, cold-start projection, macOS FFI and hot apply together.
    @MainActor
    static func webFixture(home: URL, file: URL) async throws {
        _ = NSApplication.shared
        var module = RouteModule(enabled:true,text:try ModuleDownload.file(file))
        module.approvedHTTPDigest = module.httpDigest
        var config = ProxyConfiguration(providerConfiguration:nil)
        config.shareLinks = "socks5://127.0.0.1:1#Fixture"
        config.profile = RoutingProfile()
        config.rules = "MATCH,REJECT"
        config.modules = [module]
        precondition(config.moduleProjection.problem == nil)
        var settings = try CoreStartSettings(providerConfiguration:config.providerConfiguration)
        settings.controllerPort = 0
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation:generation,homeDirectory:home,settings:settings)
        defer { EmbeddedCore.stop(generation:generation) }
        let client = ControllerClient(port:Int(EmbeddedCore.controllerPort!),secret:settings.controllerSecret)
        let jobs = try await client.modulePanels(run:0)
        guard let web = module.parsed.http, jobs.count == 2, let key = jobs[1].webKey,
              web.jobs[1].webKey(hosts:web.networkHosts) == key else { throw URLError(.badServerResponse) }
        let result = try await ModuleWebView().run(web.jobs[1],id:1,key:key,stored:[:],trigger:"button",send:client.moduleWeb)
        print("macOS WebKit DOM: \(result.content.prefix(40))")
        guard result.content.contains("200"), result.content.contains("Success") else { throw URLError(.cannotParseResponse) }
        for _ in 0..<50 {
            if let first = try await client.modulePanels().first, first.updated != 0 {
                guard first.content.contains("HTTP 200") else { throw URLError(.badServerResponse) }
                print("PASS macOS module HTTPS callback, authenticated REST, WebKit DOM and fetch")
                return
            }
            try await Task.sleep(for:.milliseconds(200))
        }
        throw URLError(.timedOut)
    }

    static func httpModules(home: URL) async throws {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(address.sin_len)
        let probe = socket(AF_INET, SOCK_STREAM, 0)
        precondition(probe >= 0)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(probe, $0, size) == 0 && getsockname(probe, $0, &size) == 0)
            }
        }
        close(probe)
        let port = Int(UInt16(bigEndian: address.sin_port))
        var config = ProxyConfiguration(providerConfiguration: nil)
        config.profile = RoutingProfile(mixedPort: port)
        config.shareLinks = "socks5://127.0.0.1:1#Fixture"
        config.rules = "MATCH,REJECT"
        var module = RouteModule(enabled: true, text: #"""
        [Rule]
        DOMAIN,demo.example.test,DIRECT
        [Rabbo]
        http-hosts = demo.example.test
        [MITM]
        hostname = demo.example.test
        [Script]
        fixture = type=http-request, pattern=^http://demo\.example\.test/test$, script-path=inline:fixture
        [Script Source]
        fixture = $done({response:{status:201, body:"local-ok"}})
        """#)
        module.approvedHTTPDigest = module.httpDigest
        config.modules = [module]
        precondition(config.moduleProjection.problem == nil)
        var settings = try CoreStartSettings(providerConfiguration: config.providerConfiguration)
        settings.controllerPort = 0
        let generation = EmbeddedCore.reserveGeneration()
        try EmbeddedCore.start(generation: generation, homeDirectory: home, settings: settings)
        defer { EmbeddedCore.stop(generation: generation) }
        func request() -> String {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            precondition(fd >= 0)
            defer { close(fd) }
            withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { precondition(connect(fd, $0, size) == 0) }
            }
            let request = "GET http://demo.example.test/test HTTP/1.1\r\nHost: demo.example.test\r\nConnection: close\r\n\r\n"
            request.withCString { precondition(write(fd, $0, request.utf8.count) == request.utf8.count) }
            var result = Data()
            var bytes = [UInt8](repeating: 0, count: 4096)
            while true {
                var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                precondition(poll(&item, 1, 4000) > 0)
                let n = read(fd, &bytes, bytes.count)
                if n <= 0 { break }
                result.append(contentsOf: bytes.prefix(n))
            }
            return String(decoding: result, as: UTF8.self)
        }
        precondition(request().hasSuffix("local-ok"))
        let cert = try await ModuleDownload.debugCertificate(port: port)
        precondition(String(decoding: cert, as: UTF8.self).hasPrefix("-----BEGIN CERTIFICATE-----"))
        _ = try EmbeddedCore.reload(rules: OutboundMode.direct.rules(stored: settings.rules))
        precondition(request().hasPrefix("HTTP/1.1 405"))
        _ = try EmbeddedCore.reload(rules: settings.rules)
        precondition(request().hasSuffix("local-ok"))
        var bad = settings.secretURLs
        bad[CoreConfigurationKey.httpModulePayload] = bad[CoreConfigurationKey.httpModulePayload]?.replacingOccurrences(of: "$done", with: "if (")
        do {
            _ = try EmbeddedCore.apply(shareLinks: settings.shareLinks, rules: settings.rules, profile: settings.profile, secretURLs: bad)
            preconditionFailure("Invalid JavaScript accepted")
        } catch is CoreStartSequence.InvalidHTTPModule {}
        precondition(request().hasSuffix("local-ok"))
        _ = try EmbeddedCore.apply(shareLinks: settings.shareLinks, rules: config.rules, profile: settings.profile, secretURLs: [:])
        precondition(request().hasPrefix("HTTP/1.1 405"))
        print("macOS HTTP module compilation, startup, modes, JS, rollback and disable passed")
    }
}
