import XCTest

final class AppIdentityTests: XCTestCase {
    private func record(signing: String = "com.example.helper", exec: String? = nil, bundle: String? = nil,
                        bundleID: String? = nil, host: String? = nil, endpoint: String? = "1.2.3.4:443",
                        handling: FlowHandling? = nil) -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 0), proto: "tcp", signingIdentifier: signing,
                   executablePath: exec, appBundlePath: bundle, appBundleIdentifier: bundleID,
                   remoteHostname: host, remoteEndpoint: endpoint, handling: handling)
    }

    func testHelperInsideBundleGroupsUnderTheOuterApp() {
        let helper = AppIdentity(record: record(
            signing: "com.google.Chrome.helper",
            exec: "/Applications/Google Chrome.app/Contents/Frameworks/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            bundle: "/Applications/Google Chrome.app", bundleID: "com.google.Chrome"))
        let main = AppIdentity(record: record(signing: "com.google.Chrome", exec: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                              bundle: "/Applications/Google Chrome.app", bundleID: "com.google.Chrome"))
        XCTAssertEqual(helper.key, "com.google.Chrome")
        XCTAssertEqual(helper.key, main.key)
        XCTAssertEqual(helper.name, "Google Chrome")
        XCTAssertEqual(helper.subtitle, "com.google.Chrome")
        XCTAssertEqual(helper.kind, .bundle(path: "/Applications/Google Chrome.app"))
    }

    func testBundleWithoutIdentifierFallsBackToItsPath() {
        let app = AppIdentity(record: record(exec: "/Applications/Foo.app/Contents/MacOS/Foo", bundle: "/Applications/Foo.app"))
        XCTAssertEqual(app.key, "/Applications/Foo.app")
        XCTAssertEqual(app.subtitle, "/Applications/Foo.app")
        XCTAssertEqual(app.name, "Foo")
    }

    func testBundleNameKeepsDotsThatAreNotTheExtension() {
        let app = AppIdentity(record: record(exec: "/Applications/Foo.app.app/x", bundle: "/Applications/Foo.app.app"))
        XCTAssertEqual(app.name, "Foo.app")
    }

    func testCommandLineToolGetsTheTerminalIconAndItsPath() {
        let tool = AppIdentity(record: record(signing: "com.apple.curl", exec: "/usr/bin/curl"), home: "/Users/me")
        XCTAssertEqual(tool.key, "/usr/bin/curl")
        XCTAssertEqual(tool.name, "curl")
        XCTAssertEqual(tool.kind, .commandLine(path: "/usr/bin/curl"))
        XCTAssertEqual(tool.subtitle, "/usr/bin/curl")
    }

    func testHomeFolderIsAbbreviatedOnlyAtAPathBoundary() {
        let inHome = AppIdentity(record: record(exec: "/Users/me/.local/bin/tool"), home: "/Users/me")
        XCTAssertEqual(inHome.subtitle, "~/.local/bin/tool")
        let sibling = AppIdentity(record: record(exec: "/Users/meow/bin/tool"), home: "/Users/me")
        XCTAssertEqual(sibling.subtitle, "/Users/meow/bin/tool")
    }

    func testUnresolvedFlowIsUnknownAndKeepsItsSigningIdentifier() {
        let unknown = AppIdentity(record: record(signing: "com.example.vanished"))
        XCTAssertEqual(unknown.kind, .unknown)
        XCTAssertEqual(unknown.key, "com.example.vanished")
        XCTAssertEqual(unknown.name, "com.example.vanished")
    }

    func testSystemDaemonsAreNotShownAsUserCommandLineTools() {
        for path in ["/usr/sbin/mDNSResponder", "/usr/libexec/trustd", "/System/Library/CoreServices/helper", "/sbin/ping"] {
            XCTAssertEqual(AppIdentity(record: record(exec: path)).kind, .systemTool(path: path), path)
        }
        for path in ["/usr/bin/curl", "/opt/homebrew/bin/node", "/usr/local/bin/git", "/Users/me/bin/tool"] {
            XCTAssertEqual(AppIdentity(record: record(exec: path)).kind, .commandLine(path: path), path)
        }
        // A bundled system app keeps its own icon.
        let safari = AppIdentity(record: record(exec: "/System/Cryptexes/App/Safari.app/Contents/MacOS/Safari",
                                                bundle: "/System/Cryptexes/App/Safari.app", bundleID: "com.apple.Safari"))
        XCTAssertEqual(safari.kind, .bundle(path: "/System/Cryptexes/App/Safari.app"))
    }

    func testAppSearchMatchesNameBundleIdentifierAndPath() {
        let chrome = AppIdentity(record: record(exec: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                                                bundle: "/Applications/Google Chrome.app", bundleID: "com.google.Chrome"))
        XCTAssertTrue(chrome.matches(""))
        XCTAssertTrue(chrome.matches("chrome"))
        XCTAssertTrue(chrome.matches("com.google"))
        XCTAssertTrue(chrome.matches("/Applications/Google"))
        XCTAssertFalse(chrome.matches("slack"))
        let tool = AppIdentity(record: record(exec: "/opt/homebrew/bin/node"))
        XCTAssertTrue(tool.matches("homebrew"))
        XCTAssertFalse(AppIdentity(record: record(signing: "x")).matches("homebrew"))
    }

    func testProcessName() {
        XCTAssertEqual(AppIdentity.processName(of: record(exec: "/usr/bin/curl")), "curl")
        XCTAssertEqual(AppIdentity.processName(of: record(signing: "com.example.vanished")), "com.example.vanished")
    }

    // MARK: Connection table presentation

    func testHandlingLabelsAndEmphasis() {
        XCTAssertEqual([FlowHandling.direct, .core, .rejected, .failed].map { FlowHandling.label($0) }, ["直连", "代理", "已拦截", "失败"])
        XCTAssertEqual(FlowHandling.label(nil), "直连") // stage-0 logs: everything was direct
        XCTAssertEqual(FlowHandling.emphasis(.failed), .error)
        XCTAssertEqual(FlowHandling.emphasis(.rejected), .secondary)
        XCTAssertEqual(FlowHandling.emphasis(.core), .normal)
        XCTAssertEqual(FlowHandling.emphasis(nil), .normal)
    }

    func testTargetPrefersHostnameElseAddress() {
        let named = FlowTarget.text(for: record(host: "github.com"))
        XCTAssertEqual(named.text, "github.com")
        XCTAssertTrue(named.isHostname)
        let bare = FlowTarget.text(for: record(host: nil, endpoint: "93.184.216.34:443"))
        XCTAssertEqual(bare.text, "93.184.216.34:443")
        XCTAssertFalse(bare.isHostname)
        XCTAssertEqual(FlowTarget.text(for: record(host: nil, endpoint: nil)).text, "—")
    }

    func testSearchMatchesTargetAddressAndAppName() {
        let flow = record(host: "api.github.com", endpoint: "20.205.243.166:443")
        XCTAssertTrue(FlowTarget.matches(flow, query: "", appName: "Chrome"))
        XCTAssertTrue(FlowTarget.matches(flow, query: " GITHUB ", appName: "Chrome"))
        XCTAssertTrue(FlowTarget.matches(flow, query: "20.205", appName: "Chrome"))
        XCTAssertTrue(FlowTarget.matches(flow, query: "chro", appName: "Chrome"))
        XCTAssertFalse(FlowTarget.matches(flow, query: "slack", appName: "Chrome"))
    }

    // MARK: Version-named tools

    func testToolNamedByAVersionTakesTheNearestMeaningfulFolder() {
        let cli = AppIdentity(record: record(signing: "com.anthropic.claude-code", exec: "/Users/me/.local/share/claude/versions/2.1.284"),
                              home: "/Users/me")
        XCTAssertEqual(cli.name, "claude")
        XCTAssertEqual(cli.subtitle, "~/.local/share/claude/versions/2.1.284")
        XCTAssertEqual(cli.key, "/Users/me/.local/share/claude/versions/2.1.284")
        XCTAssertEqual(AppIdentity.processName(of: record(exec: "/Users/me/.local/share/claude/versions/2.1.284")), "claude")
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/bin/1.0"), "tool")
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/3.4.5-beta.2"), "tool")
    }

    func testOnlyVersionStringsAreRenamed() {
        XCTAssertEqual(AppIdentity.toolName(path: "/usr/local/bin/python3.12"), "python3.12")
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/x/1"), "1")
        XCTAssertEqual(AppIdentity.toolName(path: "/usr/bin/curl"), "curl")
        XCTAssertEqual(AppIdentity.toolName(path: "/2.0.1"), "2.0.1")
    }

    func testToolNameKeepsOrdinaryNamesAndStillReadsVersionsAfterTheFastPath() {
        for name in ["curl", "Python3.12", "node-22.1.0", ".hidden", "a.b.c", "x1.2.3"] {
            XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/\(name)"), name)
        }
        XCTAssertEqual(AppIdentity.toolName(path: "/"), "/")
        XCTAssertEqual(AppIdentity.toolName(path: ""), "")
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/versions/10.20.30+build.5"), "tool")
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/1.2"), "tool")
        // `\d` in the pattern reads any decimal digit, so a non-ASCII first character must still reach it.
        XCTAssertEqual(AppIdentity.toolName(path: "/opt/tool/\u{663}.\u{664}"), "tool")
    }

    func testCoreUserIsTheBundleIdentifierElseTheSigningIdentifier() {
        XCTAssertEqual(AppIdentity(record: record(signing: "node", exec: "/a/Foo.app/x", bundle: "/a/Foo.app", bundleID: "com.foo")).coreUser, "com.foo")
        XCTAssertEqual(AppIdentity(record: record(signing: "com.apple.curl", exec: "/usr/bin/curl")).coreUser, "com.apple.curl")
    }
}
