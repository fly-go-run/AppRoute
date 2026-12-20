import Foundation
import XCTest

final class HTTPModuleTests: XCTestCase {
    private let web = #"""
    #!name=Debug
    [AppRoute]
    http-hosts = api.example.test, 127.0.0.1
    [MITM]
    hostname = %APPEND% api.example.test
    [URL Rewrite]
    ^http://api\.example\.test/a/(.*)$ http://api.example.test/b/$1 header
    ^https://api\.example\.test/old$ https://api.example.test/new 302
    ^https://api\.example\.test/blocked _ reject
    [Header Rewrite]
    http-request ^http:// header-add X-Client "App Route"
    http-response ^https:// header-del X-Remove
    [Body Rewrite]
    http-response ^http:// old new
    [Map Local]
    ^https://api\.example\.test/demo data-type=text data="{\"ok\": true}" status-code=201
    [Script]
    demo = type=http-response, pattern=^https://, requires-body=1, script-path=inline:demo
    [Script Source]
    demo = $done({body: $response.body.toUpperCase()})
    """#

    func testPanelSampleWithoutMixedPort() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("docs/examples/Tasks.sgmodule")
        var item = RouteModule(enabled: true, text: try ModuleDownload.file(file))
        item.approvedHTTPDigest = item.httpDigest
        let result = ModuleProjection(modules: [item], rules: "MATCH,DIRECT", profile: nil, urls: [:], localSources: [:])
        XCTAssertNil(result.problem)
        XCTAssertEqual(result.rules, "MATCH,DIRECT")
        let jobs = try XCTUnwrap(result.http.first?.jobs)
        XCTAssertEqual(jobs.map(\.name), ["timer", "report"])
        XCTAssertEqual(jobs.first?.cron, "* * * * *")
        XCTAssertEqual(jobs.last?.interval, 60)
        XCTAssertEqual(jobs.last?.argument, "已执行")
        XCTAssertEqual(jobs.last?.title, "本机计数")
        XCTAssertNotNil(result.payload)
    }

    func testParameterOverrideSurvivesUpdateAndRechecksApproval() throws {
        var item = RouteModule(text: "#!arguments=label,host:demo.test\n[Rule]\nDOMAIN,{{{host}}},DIRECT\n[Panel]\nname = title={{{label}}}")
        item.overrides = ["label":"OK", "host":"one.test"]
        item.approvedHTTPDigest = item.httpDigest
        XCTAssertEqual(item.parsed.http?.jobs.first?.title,"OK")
        XCTAssertEqual(item.parsed.rules.first?.value,"one.test")
        item.overrides?["label"] = "New"
        XCTAssertNotEqual(item.httpDigest, item.approvedHTTPDigest)
        item.text = item.text.replacingOccurrences(of: "demo.test", with: "two.test")
        XCTAssertEqual(item.parsed.rules.first?.value, "one.test")
        item.overrides?["host"] = "one.test\n[Script]"
        XCTAssertFalse(item.parsed.problems.isEmpty)
    }

    func testExternalScriptConsentAndRollback() throws {
        let address = "https://example.test/run.js?x=private"
        var item = RouteModule(enabled: true, text: "[Script]\njob = type=generic, argument=\"a,b\", script-path=\(address)")
        XCTAssertFalse(item.parsed.problems.isEmpty)
        XCTAssertEqual(item.parsed.scriptURLs, [address])
        item.scripts = [address: "$done({title:$argument})"]
        XCTAssertTrue(item.parsed.problems.isEmpty)
        XCTAssertEqual(item.parsed.http?.jobs.first?.argument, "a,b")
        item.approvedHTTPDigest = item.httpDigest
        let first = item.revision
        item.previous = first
        item.scripts?[address] = "$done({})"
        let changed = ModuleProjection(modules: [item], rules: "", profile: nil, urls: [:], localSources: [:])
        XCTAssertNotNil(changed.problem)
        XCTAssertNil(changed.payload)
        item.restorePrevious()
        XCTAssertEqual(item.approvedHTTPDigest, item.httpDigest)
        let restored = ModuleProjection(modules: [item], rules: "", profile: nil, urls: [:], localSources: [:])
        XCTAssertNil(restored.problem)
        XCTAssertFalse(try XCTUnwrap(restored.payload).contains("private"))
        XCTAssertEqual(try JSONDecoder().decode(RouteModule.self, from: JSONEncoder().encode(item)), item)
    }

    func testUnsupportedScriptDependenciesAndPanels() {
        for raw in ["[Panel]\nname = script-name=absent", "[Script]\nname = type=generic,script-path=http://example.test/code",
                    "[Script]\nname = type=cron,script-path=inline:x\n[Script Source]\nx = $done()",
                    "[Script]\nname = type=generic,script-path=file:///tmp/private",
                    "[Panel]\nname = title=Hello,update-interval=-1"] {
            XCTAssertFalse(RouteModule.parse(raw).problems.isEmpty, raw)
        }
    }

    func testSampleFile() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("docs/examples/HTTPDebug.sgmodule")
        let parsed = RouteModule.parse(try ModuleDownload.file(file))
        XCTAssertEqual(parsed.problems, [])
        XCTAssertEqual(parsed.rules.count, 1)
        XCTAssertEqual(parsed.http?.rules.map(\.action), ["302", "reject", "local", "script"])
    }

    @MainActor
    func testOfflineModuleErrorRestoresLastAcceptedState() {
        var c = ProxyConfiguration(providerConfiguration: nil)
        let original = c
        c.lastGood = c.snapshot
        c.modules = [RouteModule(enabled: true, text: web)]
        let message = CoreStartSequence.message(for: CoreStartSequence.InvalidHTTPModule())
        XCTAssertEqual(ConfigurationCommit.fallback(from: c, coreError: message), original)
        XCTAssertNil(ConfigurationCommit.fallback(from: c, coreError: CoreStartSequence.failedMessage))
    }

    func testLiteralHTTPAndDomainSet() throws {
        let source = #"""
        [Rule]
        DOMAIN-SET,https://example.test/domains,DIRECT
        [URL Rewrite]
        ^http://demo\.example\.test/ad reject-dict
        """#
        var item = RouteModule(enabled: true, text: source)
        item.approvedHTTPDigest = item.httpDigest
        let p = ModuleProjection(modules: [item], rules: "MATCH,DIRECT", profile: RoutingProfile(), urls: [:], localSources: [:])
        XCTAssertNil(p.problem)
        XCTAssertEqual(p.profile?.ruleSets.first?.behavior, .domain)
        XCTAssertTrue(p.rules.contains("RULE-SET,mod-"))
        XCTAssertEqual(p.http.first?.http, ["demo.example.test"])
        XCTAssertEqual(p.http.first?.rules.first?.value, "{}")
        for pattern in [#"^http://.*\.example/"#, "^http://any.example/", #"^https://only\.example/"#] {
            XCTAssertFalse(RouteModule.parse("[URL Rewrite]\n" + pattern + " reject").problems.isEmpty)
        }
    }

    func testAsyncPanelAndNetworkScope() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("docs/examples/AsyncPanel.sgmodule")
        let parsed = RouteModule.parse(try ModuleDownload.file(file))
        XCTAssertTrue(parsed.problems.isEmpty)
        let web = try XCTUnwrap(parsed.http)
        XCTAssertEqual(web.networkHosts, ["www.apple.com"])
        XCTAssertEqual(web.jobs.map(\.webView), [false,true])
        let browser = try XCTUnwrap(web.jobs.last)
        XCTAssertNotEqual(browser.webKey(hosts:web.networkHosts),browser.webKey(hosts:[]))
        for host in ["127.0.0.1","intranet.local","*.example.com","example.com:9000","http://example.org"] {
            let raw = "[AppRoute]\nnetwork-hosts = \(host)\n[Panel]\ntest = title=Demo"
            XCTAssertFalse(RouteModule.parse(raw).problems.isEmpty)
        }
        let invalid = "[Script]\nx = type=cron,engine=webview,cronexp=\"* * * * *\",script-path=inline:x\n[Script Source]\nx = $done()"
        XCTAssertFalse(RouteModule.parse(invalid).problems.isEmpty)
    }

    func testCompiler() throws {
        let parsed = RouteModule.parse(web)
        XCTAssertEqual(parsed.problems, [])
        let doc = try XCTUnwrap(parsed.http)
        XCTAssertEqual(doc.http, ["api.example.test", "127.0.0.1"])
        XCTAssertEqual(doc.https, ["api.example.test"])
        XCTAssertEqual(doc.rules.map(\.action), ["header","302","reject","header-add","header-del","replace","local","script"])
        XCTAssertEqual(doc.rules[0].pattern, #"^http://api\.example\.test/a/(.*)$"#)
        XCTAssertEqual(doc.rules[3].value, "App Route")
        XCTAssertEqual(doc.rules[6].value, #"{"ok": true}"#)
        XCTAssertTrue(doc.rules[7].response && doc.rules[7].body)
        XCTAssertTrue(doc.rules[7].value.contains("toUpperCase"))
    }

    func testNoImplicitScopeOrRemoteCode() {
        for bad in [
            "[MITM]\nhostname = *", "[MITM]\nhostname = *.example.test",
            "[MITM]\nca-p12 = invalid", "[Script]\nrefresh = type=http-request, pattern=.*, script-path=https://example.test/code.js",
            "[Script]\nx = type=cron, pattern=.*, script-path=inline:demo",
            "[Header Rewrite]\n.* header-replace Host other.test",
            "[Map Local]\n.* data-type=file data=/tmp/not-a-file",
            "[Body Rewrite]\nhttp-request .* [bad value"
        ] {
            XCTAssertFalse(RouteModule.parse(web + "\n" + bad).problems.isEmpty, bad)
        }
        XCTAssertFalse(RouteModule.parse("[URL Rewrite]\n.* _ reject").problems.isEmpty)
    }

    func testConsentBoundToSourceAndPrivateTransport() throws {
        var c = ProxyConfiguration(providerConfiguration: nil)
        c.modules = [RouteModule(enabled: true, text: web)]
        XCTAssertNotNil(c.moduleProjection.problem)
        c.modules[0].approvedHTTPDigest = c.modules[0].httpDigest
        XCTAssertNil(c.moduleProjection.problem)
        let runtime = c.runtimeCopy
        let wire = try XCTUnwrap(runtime.transportSecrets[CoreConfigurationKey.httpModulePayload])
        XCTAssertEqual(try JSONDecoder().decode([HTTPModule].self, from: Data(wire.utf8)), [RouteModule.parse(web).http!])
        XCTAssertFalse(runtime.rules.contains("toUpperCase"))
        XCTAssertFalse(RoutingProfileCoding.encode(try XCTUnwrap(runtime.profile)).contains("toUpperCase"))
        XCTAssertEqual(SecretURLs.read(c.providerConfiguration)[CoreConfigurationKey.httpModulePayload], wire)
        XCTAssertEqual(ProxyConfiguration(providerConfiguration: c.providerConfiguration), c)
        c.modules[0].text += "\n# changed"
        XCTAssertNotNil(c.moduleProjection.problem)
        c.modules[0].enabled = false
        XCTAssertNil(c.runtimeCopy.compiledHTTP)
        c.modules = []
        c.secretURLs[CoreConfigurationKey.httpModulePayload] = wire
        c.localSources[CoreConfigurationKey.httpModulePayload] = wire
        XCTAssertNil(SecretURLs.read(c.providerConfiguration)[CoreConfigurationKey.httpModulePayload])
        XCTAssertNil(c.transportSecrets[CoreConfigurationKey.httpModulePayload])
    }
}
