import ServiceManagement
import XCTest

final class DiagnosticsBundleTests: XCTestCase {
    // Fake credentials: every one of them must stay out of the bundle.
    private static let uuid = "11111111-2222-3333-4444-555555555555"
    private static let secrets = [
        uuid, "REALITYPUBLICKEYSECRET", "hy2-password-secret", "ss-password-secret", "trojan-password-secret",
        "vmess-id-secret", "controller-secret-0123456789abcdef", "token=abc123",
        "SUBTOKEN-7c1d9e", "subscription.example.com",
    ]

    private static func vmessLink() -> String {
        let json = #"{"v":"2","ps":"东京 VMess","add":"vmess.example.com","port":"443","id":"vmess-id-secret","net":"ws","tls":"tls"}"#
        return "vmess://" + Data(json.utf8).base64EncodedString()
    }

    private static var shareLinks: String {
        """
        vless://\(uuid)@hk.example.com:443?security=reality&sni=www.example.com&pbk=REALITYPUBLICKEYSECRET&sid=00#香港 Reality
        hysteria2://hy2-password-secret@jp.example.com:443?sni=jp.example.com#%E6%97%A5%E6%9C%AC%20Hysteria2
        ss://\(Data("aes-256-gcm:ss-password-secret".utf8).base64EncodedString())@us.example.com:8388#美国 SS
        trojan://trojan-password-secret@sg.example.com:443#新加坡 Trojan
        \(vmessLink())
        # 从别处复制的备注
        """
    }

    private static let rules = """
        # 备注 https://example.com/rules?token=NOTESECRET 里的说明
        vless://PASTEDSECRET@pasted.example.com:443?security=reality#旧链接
        # 旧的 vless://PASTEDSECRET@pasted.example.com:443#又一条
        DOMAIN,example.com,DIRECT
        MATCH,节点选择

        """

    private func makeInput() -> DiagnosticsBundle.Input {
        var profile = DefaultProfile.make().profile
        profile.ruleSets[0].url = "https://rules.example.com/private/PATHSECRET/a.mrs?token=abc123"
        let runtime = ExtensionRuntimeStatus(coreRunning: true, paused: false, coreError: nil, missingTargets: ["旧组"],
                                             coreStarting: false, groupIssues: nil, ruleSetErrors: nil, extensionBuild: "7")
        return DiagnosticsBundle.Input(
            appVersion: "0.1.0", appBuild: "7", coreVersion: "AppRoute core 2", macOSVersion: "Version 26.0",
            extensionState: .activated, proxyStatus: "运行中", routingPaused: false, runtime: runtime,
            coreCrashLog: "goroutine 1 [running]:\nmain.main()", rules: Self.rules,
            profile: profile, shareLinks: Self.shareLinks,
            date: Date(timeIntervalSince1970: 1_790_000_000))
    }

    func testNoShareLinkOrCredentialAppearsInAnyFileOrTheZip() {
        let input = makeInput()
        // The configuration the app holds has the controller secret too; it is not an input of the bundle at all.
        XCTAssertTrue(ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: Self.shareLinks, CoreConfigurationKey.controllerSecret: "controller-secret-0123456789abcdef",
            // SUB1: the subscription URLs ride in the provider configuration too, and are no input of the bundle.
            CoreConfigurationKey.secretURLs: ["ab12": "https://subscription.example.com/link/SUBTOKEN-7c1d9e?clash=1"],
        ]).hasShareLinks)
        let entries = DiagnosticsBundle.entries(for: input)
        var text = entries.map { String(decoding: $0.data, as: UTF8.self) }.joined(separator: "\n")
        text += String(decoding: DiagnosticsBundle.zip(for: input), as: UTF8.self)
        for secret in Self.secrets + ["vless://", "hysteria2://", "trojan://", "ss://", "vmess://", "flows.jsonl",
                                     "PATHSECRET", "NOTESECRET", "PASTEDSECRET"] {
            XCTAssertFalse(text.contains(secret), "\(secret) must not be in the diagnostics bundle")
        }
    }

    func testContentsListVersionsStateRulesProfileCrashLogAndNodeNames() throws {
        let files = Dictionary(uniqueKeysWithValues: DiagnosticsBundle.entries(for: makeInput()).map {
            ($0.name, String(decoding: $0.data, as: UTF8.self)) })
        XCTAssertEqual(Set(files.keys), Set(["summary.txt", "routing-status.json", "nodes.txt", "rules.txt", "profile.json", "core-crash.log"]
            .map { "AppRoute-diagnostics/\($0)" }))
        let summary = try XCTUnwrap(files["AppRoute-diagnostics/summary.txt"])
        for part in ["AppRoute 0.1.0 (7)", "内核: AppRoute core 2", "Version 26.0", "系统扩展: 已启用", "节点: 5 个"] {
            XCTAssertTrue(summary.contains(part), part)
        }
        let nodes = try XCTUnwrap(files["AppRoute-diagnostics/nodes.txt"])
        for name in ["香港 Reality", "日本 Hysteria2", "美国 SS", "新加坡 Trojan", "东京 VMess"] {
            XCTAssertTrue(nodes.contains(name), name)
        }
        XCTAssertTrue(try XCTUnwrap(files["AppRoute-diagnostics/rules.txt"]).contains("MATCH,节点选择"))
        XCTAssertTrue(try XCTUnwrap(files["AppRoute-diagnostics/routing-status.json"]).contains("\"coreRunning\" : true"))
        XCTAssertTrue(try XCTUnwrap(files["AppRoute-diagnostics/core-crash.log"]).contains("goroutine 1"))
        let profile = try XCTUnwrap(files["AppRoute-diagnostics/profile.json"])
        XCTAssertTrue(profile.contains("https://rules.example.com/…\""), "the rule set address shrinks to its host")
    }

    func testCrashLogAndProfileFilesAreOmittedWhenThereIsNone() {
        var input = makeInput()
        input.coreCrashLog = nil
        input.profile = nil
        input.coreVersion = nil
        let entries = DiagnosticsBundle.entries(for: input)
        XCTAssertEqual(entries.count, 4)
        XCTAssertTrue(String(decoding: entries[0].data, as: UTF8.self).contains("内核: 未运行"))
    }

    // The core's V2 summary line arrives in the periodic status and goes into the bundle as its own file.
    private static let v2Line = "[V2] summary (start) nodes: socks5 v2=1 mihomo=0; vless v2=2 mihomo=1 [flow=1] | groups: select v2=2 mihomo=0 | dns=v2 fakeip=v2 matcher=v2 dispatch=mihomo"

    func testCoreStatusDecodesTheV2SummaryAndTreatsAnEmptyOneAsNone() throws {
        let json = #"{"running":true,"v2":"\#(Self.v2Line)"}"#
        XCTAssertEqual(try JSONDecoder().decode(CoreStatusReport.self, from: Data(json.utf8)).v2Summary, Self.v2Line)
        XCTAssertNil(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true}"#.utf8)).v2Summary)
        XCTAssertNil(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true,"v2":""}"#.utf8)).v2Summary)
        XCTAssertNil(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true,"v2":7}"#.utf8)).v2Summary, "a wrong type is dropped")
    }

    func testRuntimeStatusCarriesTheV2SummaryOnlyWhileTheCoreRuns() {
        let state = RoutingState()
        state.setCoreRunning(true)
        let core = CoreStatusReport(running: true, v2Summary: Self.v2Line)
        XCTAssertEqual(ProviderMessageHandler.status(of: state, core: core).v2Summary, Self.v2Line)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: false, v2Summary: Self.v2Line)).v2Summary)
    }

    func testFakeIPSaveFailureReachesTheAppOnlyWhileTheCoreRuns() throws {
        let json = #"{"running":true,"fakeIPPersistFailing":true,"fakeIPPersistErrors":3}"#
        XCTAssertTrue(try JSONDecoder().decode(CoreStatusReport.self, from: Data(json.utf8)).fakeIPPersistFailing)
        XCTAssertFalse(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true}"#.utf8)).fakeIPPersistFailing)
        XCTAssertFalse(try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true,"fakeIPPersistFailing":"yes"}"#.utf8)).fakeIPPersistFailing, "a wrong type is dropped")
        let state = RoutingState()
        state.setCoreRunning(true)
        XCTAssertEqual(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: true, fakeIPPersistFailing: true)).fakeIPPersistFailing, true)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: true)).fakeIPPersistFailing)
        XCTAssertNil(ProviderMessageHandler.status(of: state, core: CoreStatusReport(running: false, fakeIPPersistFailing: true)).fakeIPPersistFailing)
    }

    func testBundleHoldsTheV2SummaryAsItsOwnFile() throws {
        var input = makeInput()
        input.runtime?.v2Summary = Self.v2Line
        let files = Dictionary(uniqueKeysWithValues: DiagnosticsBundle.entries(for: input).map {
            ($0.name, String(decoding: $0.data, as: UTF8.self)) })
        XCTAssertEqual(files["AppRoute-diagnostics/v2-summary.txt"], Self.v2Line + "\n")
        XCTAssertFalse(try XCTUnwrap(files["AppRoute-diagnostics/routing-status.json"]).contains("v2="), "the line is written once")
        XCTAssertNil(DiagnosticsBundle.entries(for: makeInput()).first { $0.name.hasSuffix("v2-summary.txt") }, "no file without a line")
    }

    func testNodeListCountsByProtocolAndKeepsOrder() {
        let (counts, names) = DiagnosticsBundle.nodeList(Self.shareLinks + "\nvless://x@h:1#另一个")
        XCTAssertEqual(counts, [.init(label: "VLESS", count: 2), .init(label: "Hysteria 2", count: 1), .init(label: "Shadowsocks", count: 1),
                                .init(label: "Trojan", count: 1), .init(label: "VMess", count: 1)])
        XCTAssertEqual(names.map(\.name), ["香港 Reality", "日本 Hysteria2", "美国 SS", "新加坡 Trojan", "东京 VMess", "另一个"])
    }

    func testNodeListLabelsAnyTLSAndSOCKS5WithoutTheirCredentials() {
        let (counts, names) = DiagnosticsBundle.nodeList("anytls://sample-password@a.example.com#A\nsocks://sampleuser:pw@h.example:1080\nsocks5h://h.example:1080#S")
        XCTAssertEqual(counts, [.init(label: "AnyTLS", count: 1), .init(label: "SOCKS5", count: 2)])
        XCTAssertEqual(names.map(\.name), ["A", "SOCKS5", "S"], "a nameless link is listed by protocol, never by its address")
    }

    func testRedactedAddressDropsQueryFragmentAndCredentials() {
        XCTAssertEqual(DiagnosticsBundle.redactedAddress("https://user:pw@rules.example.com/a.mrs?token=abc123#x"),
                       "https://rules.example.com/…")
        XCTAssertEqual(DiagnosticsBundle.redactedAddress("https://host.example.com/private/PATHSECRET/rules.mrs"),
                       "https://host.example.com/…", "a token in the path goes too")
        XCTAssertEqual(DiagnosticsBundle.redactedAddress("https://host.example.com"), "https://host.example.com/…")
        XCTAssertEqual(DiagnosticsBundle.redactedAddress("no address"), "…")
    }

    func testRulesTextLosesShareLinksAndShrinksAddresses() {
        let text = DiagnosticsBundle.sanitizedRules(Self.rules)
        XCTAssertFalse(text.contains("NOTESECRET"))
        XCTAssertFalse(text.contains("PASTEDSECRET"))
        XCTAssertFalse(text.contains("vless://"), "lines that name a share link are dropped, also inside a comment")
        XCTAssertEqual(text, "# 备注 https://example.com/… 里的说明\nDOMAIN,example.com,DIRECT\nMATCH,节点选择\n")
    }

    func testZipIsReadableByTheSystemUnzip() throws {
        let entries = DiagnosticsBundle.entries(for: makeInput())
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("diag-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let zip = dir.appendingPathComponent("out.zip")
        try DiagnosticsBundle.zip(for: makeInput()).write(to: zip)

        func run(_ arguments: [String]) throws -> (Int32, String) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/unzip")
            process.arguments = arguments
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (process.terminationStatus, String(decoding: data, as: UTF8.self))
        }
        let (status, output) = try run(["-t", zip.path])
        XCTAssertEqual(status, 0, output)
        let (_, rules) = try run(["-p", zip.path, "\(DiagnosticsBundle.folder)/rules.txt"])
        XCTAssertEqual(rules, DiagnosticsBundle.sanitizedRules(Self.rules))
        let (_, listing) = try run(["-Z1", zip.path])
        XCTAssertEqual(listing.split(separator: "\n").count, entries.count)
        XCTAssertEqual(DiagnosticsBundle.fileName(date: Date(timeIntervalSince1970: 0)).hasSuffix(".zip"), true)
    }

    func testCRC32MatchesTheKnownCheckValue() {
        XCTAssertEqual(ZipArchive.crc32(Data("123456789".utf8)), 0xCBF43926)
    }
}

final class SettingsTextTests: XCTestCase {
    func testKernelRowShowsOnlyTheStateAndKeepsTheVersionForHelp() {
        XCTAssertEqual(SettingsText.kernelVersion("AppRoute core 2", running: true), "AppRoute core 2")
        XCTAssertNil(SettingsText.kernelVersion(nil, running: true))
        XCTAssertNil(SettingsText.kernelVersion("AppRoute core 2", running: false), "nothing about a core that is not there")
        XCTAssertEqual(SettingsText.kernelState(running: true), "运行中")
        XCTAssertEqual(SettingsText.kernelState(running: false), "未运行")
    }

    func testExtensionRowSaysEnabledOnlyWhenSettled() {
        XCTAssertEqual(ExtensionState.activated.settingsLine, "已启用")
        XCTAssertEqual(ExtensionState.notActivated.settingsLine, "未激活")
        XCTAssertEqual(ExtensionState.awaitingApproval.settingsLine, "等待批准")
        XCTAssertEqual(ExtensionState.needsReboot.settingsLine, "重启后生效")
        XCTAssertEqual(ExtensionState.failed("x").settingsLine, "激活失败")
        XCTAssertEqual(ExtensionState.checking.settingsLine, "正在检查…")
    }

    func testLoginItemPresentation() {
        XCTAssertEqual(LoginItemPresentation(status: .enabled), .init(isOn: true, needsApproval: false))
        XCTAssertEqual(LoginItemPresentation(status: .requiresApproval), .init(isOn: true, needsApproval: true))
        XCTAssertEqual(LoginItemPresentation(status: .notRegistered), .init(isOn: false, needsApproval: false))
        XCTAssertEqual(LoginItemPresentation(status: .notFound), .init(isOn: false, needsApproval: false))
    }
}
