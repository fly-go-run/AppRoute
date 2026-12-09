import XCTest

/// AP4: the suggested pattern for a process's path, the path item of the menus and the prefilled sheet.
final class PathSuggestionTests: XCTestCase {
    private func suggestion(_ path: String) -> String { PathPattern.suggestion(for: path) }

    func testAVersionFolderBecomesAStar() {
        XCTAssertEqual(suggestion("/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"),
                       "/private/tmp/.devTools/HelperDaemon/*/HelperDaemon")
        XCTAssertEqual(suggestion("/opt/homebrew/Cellar/node/22.3.0/bin/node"), "/opt/homebrew/Cellar/node/*/bin/node")
        XCTAssertEqual(suggestion("/opt/tool/v1.2/run"), "/opt/tool/*/run")
        XCTAssertEqual(suggestion("/opt/tool/1.2.3-beta/run"), "/opt/tool/*/run")
        XCTAssertEqual(suggestion("/opt/tool/2024-01-02/run"), "/opt/tool/*/run")
    }

    func testAVolatileRunKeepsTheTextBeforeIt() {
        XCTAssertEqual(suggestion("/private/tmp/onefile_66851_1793959574_685266/Security_release_mac.bin"),
                       "/private/tmp/onefile_*/Security_release_mac.bin")
        XCTAssertEqual(suggestion("/private/var/tmp.A1B2C3D4E5/run"), "/private/var/tmp.*/run")
    }

    func testAUUIDFolderBecomesAStar() {
        XCTAssertEqual(suggestion("/Users/x/Library/Caches/tool/9f8e7d6c-1234-4abc-9def-0123456789ab/run"),
                       "/Users/x/Library/Caches/tool/*/run")
        XCTAssertEqual(suggestion("/Users/x/Library/Caches/tool/9F8E7D6C-1234-4ABC-9DEF-0123456789AB/run"),
                       "/Users/x/Library/Caches/tool/*/run")
    }

    func testConsecutiveGeneralisedFoldersStaySeparate() {
        XCTAssertEqual(suggestion("/opt/tool/1.2/3.4/run"), "/opt/tool/*/*/run")
    }

    func testAStablePathIsUnchanged() {
        XCTAssertEqual(suggestion("/usr/local/bin/node"), "/usr/local/bin/node")
        XCTAssertEqual(suggestion("/private/tmp/.devTools/Security/Security_release_mac.bin"),
                       "/private/tmp/.devTools/Security/Security_release_mac.bin")
        XCTAssertEqual(suggestion("/Applications/X.app/Contents/MacOS/x"), "/Applications/X.app/Contents/MacOS/x")
        XCTAssertEqual(suggestion("/opt/python3.12/bin/python"), "/opt/python3.12/bin/python", "two digits are no volatile run")
    }

    func testTheFileNameStaysLiteral() {
        XCTAssertEqual(suggestion("/Users/x/.local/share/claude/versions/2.1.284"), "/Users/x/.local/share/claude/versions/2.1.284")
        XCTAssertEqual(suggestion("/opt/tool/1.2/run-12345678"), "/opt/tool/*/run-12345678")
    }

    func testARootLevelToolAndOddPathsComeBackAsTheyAre() {
        XCTAssertEqual(suggestion("/tool"), "/tool")
        XCTAssertEqual(suggestion("/1.2/tool"), "/1.2/tool", "the first folder is never generalised")
        XCTAssertEqual(suggestion("/1.2/foo/9999/bar"), "/1.2/foo/9999/bar", "and then the exact path stays whole")
        XCTAssertEqual(suggestion("relative/1.2/x"), "relative/1.2/x")
        XCTAssertEqual(suggestion("/opt/a,b/1.2/x"), "/opt/a,b/1.2/x", "a comma cannot be stored")
        XCTAssertEqual(suggestion(""), "")
    }

    func testEverySuggestionIsStorableAndMatchesThePathItCameFrom() {
        for path in ["/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon",
                     "/private/tmp/onefile_66851_1793959574_685266/Security_release_mac.bin",
                     "/opt/homebrew/Cellar/node/22.3.0/bin/node",
                     "/Users/x/Library/Caches/tool/9f8e7d6c-1234-4abc-9def-0123456789ab/run"] {
            let pattern = suggestion(path)
            XCTAssertNotEqual(pattern, path)
            XCTAssertTrue(PathPattern.isStorable(pattern), pattern)
            XCTAssertTrue(PathPattern.matches(pattern, path: path), pattern)
        }
        // And the next run of the one-file tool.
        XCTAssertTrue(PathPattern.matches(suggestion("/private/tmp/onefile_66851_1793959574_685266/Security_release_mac.bin"),
                                          path: "/private/tmp/onefile_1_2_3/Security_release_mac.bin"))
    }
}

final class PathOfferTests: XCTestCase {
    private let host = "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"

    private func record(exec: String?, bundle: String? = nil, bundleID: String? = nil, signing: String = "a.out") -> FlowRecord {
        FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: signing, executablePath: exec, appBundlePath: bundle,
                   appBundleIdentifier: bundleID, remoteHostname: "x.test", remoteEndpoint: "1.1.1.1:443", handling: .direct)
    }

    private func identity(_ exec: String?, bundle: String? = nil, bundleID: String? = nil, signing: String = "a.out") -> AppIdentity {
        AppIdentity(record: record(exec: exec, bundle: bundle, bundleID: bundleID, signing: signing), home: "/Users/x")
    }

    private func pattern(_ text: String, name: String = "gj") -> AppPolicy {
        AppPolicy(match: .pathPattern(pattern: text), displayName: name, action: .direct)
    }

    func testAToolWithAPathOffersTheSheet() {
        XCTAssertEqual(AppList.pathOffer(for: identity(host), in: []), .set(path: host))
        XCTAssertEqual(AppList.pathOffer(for: identity(host), in: []), AppList.PathOffer.set(path: host))
        XCTAssertEqual(AppList.PathOffer.set(path: host).title, "按路径添加…")
    }

    func testTheEditOfAnEntryIsRecognisedByItsPattern() {
        let edit = AppList.PathOffer.edit(pattern: "/opt/*", name: "opt")
        XCTAssertTrue(edit.edits(pattern: "/opt/*"))
        XCTAssertFalse(edit.edits(pattern: "/other/*"), "a process of another entry keeps its item")
        XCTAssertFalse(edit.edits(pattern: nil))
        XCTAssertFalse(AppList.PathOffer.set(path: "/opt/x").edits(pattern: "/opt/*"))
    }

    func testAToolAnExactPolicyTakesStillOffersIt() {
        let exact = AppPolicy(match: .executable(path: host), displayName: "host", action: .direct)
        XCTAssertEqual(AppList.pathOffer(for: identity(host), in: [exact]), .set(path: host))
    }

    func testAnAlreadyClaimedToolOffersTheEditOfItsEntry() {
        let offer = AppList.pathOffer(for: identity(host), in: [pattern("/private/tmp/.devTools/*")])
        XCTAssertEqual(offer, .edit(pattern: "/private/tmp/.devTools/*", name: "gj"))
        XCTAssertEqual(offer?.title, "编辑路径…")
        XCTAssertEqual(AppList.pathOffer(for: identity("/usr/bin/curl"), in: [pattern("/private/tmp/.devTools/*")]),
                       .set(path: "/usr/bin/curl"), "a pattern that does not match claims nothing")
    }

    func testNothingForAppsSystemToolsAndProcessesWithoutAPath() {
        XCTAssertNil(AppList.pathOffer(for: identity("/Applications/X.app/Contents/MacOS/x", bundle: "/Applications/X.app",
                                                      bundleID: "com.example.x"), in: []), "a bundle app")
        XCTAssertNil(AppList.pathOffer(for: identity("/Applications/X.app/Contents/Frameworks/H.app/Contents/MacOS/h"), in: []),
                     "a tool inside a bundle")
        XCTAssertNil(AppList.pathOffer(for: identity("/usr/libexec/syspolicyd"), in: []), "a system tool")
        XCTAssertNil(AppList.pathOffer(for: identity(nil), in: []), "no executable path")
        XCTAssertNil(AppList.pathOffer(for: identity(""), in: []), "an empty executable path")
        XCTAssertNil(AppList.pathOffer(for: identity("/opt/a,b/tool"), in: []), "a path the rule syntax cannot carry")
        XCTAssertNil(AppList.pathOffer(for: AppIdentity(pathPattern: "/opt/*", name: "opt"), in: []), "a path entry has its own edit")
    }

    func testNothingForAToolABundlePolicyTakesFirst() {
        // The Claude CLI shares its signing identifier with a bundle policy: the pattern would never apply to it.
        let bundle = AppPolicy(match: .bundle(identifier: "com.anthropic.claude-code", path: "/Applications/Claude.app"),
                               displayName: "Claude", action: .direct)
        XCTAssertNil(AppList.pathOffer(for: identity("/Users/x/.local/share/claude/versions/2.1.1", signing: "com.anthropic.claude-code"),
                                       in: [bundle]))
    }

    func testTheConnectionMenuOffersItForOneQualifyingRow() {
        func row(_ exec: String?, bundle: String? = nil) -> ConnectionRow {
            let record = record(exec: exec, bundle: bundle)
            let entry = FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
            return ConnectionRows.make(entries: [entry], updates: [:], snapshot: .empty)[0]
        }
        func titles(_ rows: [ConnectionRow], policies: [AppPolicy] = [], canEdit: Bool = true) -> [String] {
            ConnectionMenu.items(for: rows, policies: policies, canEditPolicies: canEdit, filterIncludes: nil).compactMap {
                if case let .action(title, _) = $0 { title } else { nil }
            }
        }
        XCTAssertTrue(titles([row(host)]).contains("按路径添加…"))
        let items = ConnectionMenu.items(for: [row(host)], policies: [], canEditPolicies: true, filterIncludes: nil)
        XCTAssertTrue(items.contains(.action(title: "按路径添加…", .setPath(.set(path: host)))))
        XCTAssertFalse(titles([row(host), row(host)]).contains("按路径添加…"), "several rows")
        XCTAssertFalse(titles([row(host)], canEdit: false).contains("按路径添加…"), "policies cannot be edited")
        XCTAssertFalse(titles([row("/Applications/X.app/Contents/MacOS/x", bundle: "/Applications/X.app")]).contains("按路径添加…"))
        XCTAssertFalse(titles([row(nil)]).contains("按路径添加…"), "no path")
        let claimed = titles([row(host)], policies: [pattern("/private/tmp/.devTools/*")])
        XCTAssertTrue(claimed.contains("编辑路径…"))
        XCTAssertFalse(claimed.contains("按路径添加…"))
    }

    func testTheProcessRowsOfAnAppKeepTheirIdentity() {
        var index = FlowIndex()
        index.apply([record(exec: host), record(exec: "/private/tmp/onefile_1_2_3/Security_release_mac.bin")])
        let stat = index.apps.first { $0.identity.executablePath == host }
        XCTAssertEqual(stat?.processIdentities["HelperDaemon"]?.executablePath, host)
        let sections = AppList.sections(stats: index.apps, policies: [pattern("/private/tmp/*")], home: "/Users/x")
        let entry = sections.configured.first
        XCTAssertEqual(entry?.stat?.processList.count, 2)
        XCTAssertEqual(entry?.stat?.processIdentities["Security_release_mac.bin"]?.executablePath,
                       "/private/tmp/onefile_1_2_3/Security_release_mac.bin", "kept when the entry collects several tools")
    }
}

final class PathPrefilledFormTests: XCTestCase {
    private let host = "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"
    private let suggested = "/private/tmp/.devTools/HelperDaemon/*/HelperDaemon"

    func testTheFormStartsFromTheSuggestionAndTheFileName() {
        let form = PathPatternForm(existing: [], prefillingExecutable: host)
        XCTAssertEqual(form.path, suggested)
        XCTAssertEqual(form.name, "HelperDaemon")
        XCTAssertEqual(form.resolvedName, "HelperDaemon")
        XCTAssertEqual(form.pattern, suggested)
        XCTAssertTrue(form.canAdd)
        XCTAssertTrue(form.offersScope)
        XCTAssertEqual(form.scope, .pattern)
    }

    func testTheSwitchMovesBetweenTheExactPathAndThePattern() {
        var form = PathPatternForm(existing: [], prefillingExecutable: host)
        form.use(.exact)
        XCTAssertEqual(form.path, host)
        XCTAssertEqual(form.scope, .exact)
        XCTAssertEqual(form.pattern, host)
        XCTAssertEqual(form.name, "HelperDaemon", "the name stays")
        form.use(.pattern)
        XCTAssertEqual(form.path, suggested)
        form.path += "x"
        XCTAssertNil(form.scope, "typed text is neither")
        XCTAssertTrue(form.offersScope)
        form.use(.pattern)
        XCTAssertEqual(form.scope, .pattern)
    }

    func testNoSwitchWhenThereIsNothingToGeneralise() {
        let form = PathPatternForm(existing: [], prefillingExecutable: "/usr/local/bin/node")
        XCTAssertFalse(form.offersScope)
        XCTAssertEqual(form.path, "/usr/local/bin/node")
        XCTAssertEqual(form.name, "node")
        XCTAssertFalse(PathPatternForm(existing: []).offersScope, "an empty sheet has none either")
        XCTAssertFalse(PathPatternForm(existing: [], editing: (suggested, "x")).offersScope, "nor an edit")
    }

    func testThePreviewShowsWhatTheSuggestionClaims() {
        let form = PathPatternForm(existing: [], prefillingExecutable: host)
        let records = ["0.3.5", "0.3.6"].map { version in
            FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "a.out",
                       executablePath: "/private/tmp/.devTools/HelperDaemon/\(version)/HelperDaemon",
                       remoteHostname: nil, remoteEndpoint: "1.1.1.1:443", handling: .direct)
        }
        XCTAssertEqual(form.preview(records: records, policies: [])?.total, 2)
        var exact = form
        exact.use(.exact)
        XCTAssertEqual(exact.preview(records: records, policies: [])?.total, 1)
    }

    func testARepeatedPatternIsRefused() {
        let form = PathPatternForm(existing: [suggested], prefillingExecutable: host)
        XCTAssertEqual(form.problem, .duplicate)
        XCTAssertFalse(form.canAdd)
    }
}
