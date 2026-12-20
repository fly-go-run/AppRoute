import XCTest

/// AP3 (docs/specs/AP3-path-pattern-policies.md): app policies by path pattern.
final class PathPatternTests: XCTestCase {
    /// The two executables of the 2026-11-06 report, and the patterns the owner adds for them. The same table is pinned in the
    /// core by `TestPathPatternAP3` (V2/rule), so the extension's lookup and the generated rule agree.
    static let cases: [(pattern: String, path: String, matches: Bool)] = [
        ("/private/tmp/.devTools/*", "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon", true),
        ("/private/tmp/.devTools/*", "/private/tmp/.devTools/", true),
        ("/private/tmp/.devTools/*", "/private/tmp/.devTools", false),
        ("/private/tmp/.devTools/*", "/private/tmp/.devTools2/x", false),
        ("/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1_2_3/Security_release_mac.bin", true),
        ("/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_/Security_release_mac.bin", true),
        ("/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1_2_3/other.bin", false),
        ("/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1/x/Security_release_mac.bin", true),
        // Case is ignored.
        ("/Private/TMP/.DEVTools/*", "/private/tmp/.devtools/Host", true),
        // `*` crosses `/`; `?` is one character and may be a `/`.
        ("/opt/*/bin", "/opt/a/b/c/bin", true),
        ("/opt/a?c", "/opt/abc", true),
        ("/opt/a?c", "/opt/ac", false),
        ("/opt/a?c", "/opt/abbc", false),
        ("/opt/a?c", "/opt/a/c", true),
        ("/opt/a*", "/opt/a", true),
        // No wildcard: the whole path.
        ("/usr/bin/curl", "/usr/bin/curl", true),
        ("/usr/bin/curl", "/usr/bin/curl2", false),
        // `?` is one byte, as in the core (a two-byte letter needs two).
        ("/opt/?", "/opt/é", false),
        ("/opt/??", "/opt/é", true),
        ("/opt/é*", "/opt/ÉX", true),
        // Simple case mapping per character, no context: Σ is always σ (never the final ς), İ is i.
        ("/opt/ΑΣ", "/opt/ασ", true),
        ("/opt/ΑΣ", "/opt/ας", false),
        ("/opt/İ", "/opt/i", true),
        ("/opt/i", "/opt/İ", true),
    ]

    func testMatchingIsTheCoresWildcard() {
        for (pattern, path, expected) in Self.cases {
            XCTAssertEqual(PathPattern.matches(pattern, path: path), expected, "\(pattern) vs \(path)")
        }
    }

    func testNormalisation() {
        XCTAssertEqual(PathPattern.normalized("/tmp/.devTools/"), "/private/tmp/.devTools/*", "short name and trailing slash")
        XCTAssertEqual(PathPattern.normalized("/var/folders/"), "/private/var/folders/*")
        XCTAssertEqual(PathPattern.normalized("/etc/x*"), "/private/etc/x*")
        XCTAssertEqual(PathPattern.normalized("  /Users/me/tools/ \n"), "/Users/me/tools/*", "trimmed")
        XCTAssertEqual(PathPattern.normalized("/tmpfoo/x"), "/tmpfoo/x", "only a whole first folder")
        XCTAssertEqual(PathPattern.normalized("/private/tmp/a"), "/private/tmp/a")
        XCTAssertEqual(PathPattern.normalized("/TMP/a"), "/private/tmp/a")
    }

    func testRefusals() {
        func problem(_ text: String, existing: [String] = []) -> PathPattern.Problem? {
            if case let .failure(problem) = PathPattern.validate(text, existing: existing) { return problem }
            return nil
        }
        XCTAssertEqual(problem(""), .empty)
        XCTAssertEqual(problem("   "), .empty)
        XCTAssertEqual(problem("tmp/x"), .notAbsolute)
        XCTAssertEqual(problem("~/x"), .notAbsolute)
        XCTAssertEqual(problem("/*"), .wildcardInFirstFolder)
        XCTAssertEqual(problem("/"), .wildcardInFirstFolder, "a bare slash is the root folder")
        XCTAssertEqual(problem("/priv*/x"), .wildcardInFirstFolder)
        XCTAssertEqual(problem("/?/x"), .wildcardInFirstFolder)
        XCTAssertEqual(problem("//x"), .wildcardInFirstFolder, "no first folder")
        XCTAssertEqual(problem("/a/b,c"), .unsafeCharacter)
        XCTAssertEqual(problem("/a/b\nc"), .unsafeCharacter)
        XCTAssertEqual(problem("/private/tmp/x/*", existing: ["/PRIVATE/tmp/x/*"]), .duplicate, "case does not make a different pattern")
        XCTAssertEqual(problem("/tmp/x/", existing: ["/private/tmp/x/*"]), .duplicate, "compared as stored")
        XCTAssertNil(problem("/private/tmp/x/*", existing: ["/private/tmp/y/*"]))
        XCTAssertNil(problem("/Users/me/*/tool"), "a wildcard after the first folder is fine")
        XCTAssertEqual(try? PathPattern.validate("/tmp/.devTools/").get(), "/private/tmp/.devTools/*")
    }

    func testStoredFormMustBeStorable() {
        XCTAssertTrue(PathPattern.isStorable("/private/tmp/.devTools/*"))
        XCTAssertFalse(PathPattern.isStorable("/tmp/x/*"), "not the form the sheet stores")
        XCTAssertFalse(PathPattern.isStorable("*"))
        XCTAssertFalse(PathPattern.isStorable(""))
    }

    func testLongestPatternFirstThenText() {
        XCTAssertTrue(PathPattern.isTriedBefore("/a/bb/*", "/a/*"))
        XCTAssertFalse(PathPattern.isTriedBefore("/a/*", "/a/bb/*"))
        XCTAssertTrue(PathPattern.isTriedBefore("/a/b*", "/a/c*"))
        XCTAssertFalse(PathPattern.isTriedBefore("/a/c*", "/a/b*"))
    }

    func testSuggestedName() {
        XCTAssertEqual(PathPattern.suggestedName(for: "/private/tmp/.devTools/*"), ".devTools")
        XCTAssertEqual(PathPattern.suggestedName(for: "/private/tmp/onefile_*/Security_release_mac.bin"), "Security_release_mac.bin")
        XCTAssertEqual(PathPattern.suggestedName(for: "/private/tmp/onefile_*/*"), "tmp")
    }
}

final class PathPatternPolicyTests: XCTestCase {
    private let gj = "/private/tmp/.devTools/*"
    private let onefile = "/private/tmp/onefile_*/Security_release_mac.bin"
    private func policy(_ pattern: String, _ action: AppPolicy.Action = .direct, strict: Bool = false, name: String = "p") -> AppPolicy {
        AppPolicy(match: .pathPattern(pattern: pattern), displayName: name, action: action, strict: strict)
    }
    private func identity(_ path: String?, signing: String = "a.out", bundle: String? = nil, signed: SignedIdentity? = nil) -> CoreIdentity {
        CoreIdentity(executablePath: path, bundleIdentifier: bundle, signingIdentifier: signing, signed: signed)
    }

    // MARK: Storage

    func testStorageRoundTripAndShape() throws {
        let original = [policy(gj, name: ".devTools"), policy(onefile, .block, name: "Security")]
        let text = AppPolicyCoding.encode(original)
        XCTAssertEqual(AppPolicyCoding.decode(text), original)
        // What an older extension reads: an exact-path executable with a sibling it ignores.
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]])
        let first = try XCTUnwrap(json.first { ($0["displayName"] as? String) == ".devTools" })
        XCTAssertEqual(first["pathPattern"] as? Bool, true)
        let match = try XCTUnwrap(first["match"] as? [String: Any])
        XCTAssertEqual(Set(match.keys), ["executable"], "no new case name for an older decoder to trip on")
        XCTAssertNil(first["signedIdentity"])
    }

    func testOlderFormatKeepsAnExecutableWithAStar() {
        let old = #"[{"action":{"direct":{}},"displayName":"x","match":{"executable":{"path":"/opt/a*"}},"strict":false}]"#
        XCTAssertEqual(AppPolicyCoding.decode(old).map(\.match), [.executable(path: "/opt/a*")])
        let falseSibling = #"[{"action":{"direct":{}},"displayName":"x","match":{"executable":{"path":"/opt/a*"}},"pathPattern":false,"strict":false}]"#
        XCTAssertEqual(AppPolicyCoding.decode(falseSibling).map(\.match), [.executable(path: "/opt/a*")])
    }

    func testSignedAndExecutableStorageIsUnchanged() {
        let list = [AppPolicy(match: .signed(identifier: "com.x", team: "TEAM", path: "/x"), displayName: "s", action: .block),
                    AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "c", action: .direct)]
        XCTAssertEqual(AppPolicyCoding.decode(AppPolicyCoding.encode(list)), list)
        XCTAssertFalse(AppPolicyCoding.encode(list).contains("pathPattern"))
    }

    // MARK: Rules

    func testRuleLine() {
        XCTAssertEqual(RoutingRules.rule(for: policy(gj)), "PROCESS-PATH-WILDCARD,/private/tmp/.devTools/*,DIRECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(onefile, .block)), "PROCESS-PATH-WILDCARD,\(onefile),REJECT")
        XCTAssertEqual(RoutingRules.rule(for: policy(gj, .proxy(target: "HK"), strict: true)), "PROCESS-PATH-WILDCARD,\(gj),HK")
        XCTAssertEqual(RoutingRules.rule(for: policy(gj, .proxy(target: "HK"))),
                       "PROCESS-PATH-WILDCARD,\(gj),HK\(RoutingRules.fallbackSuffix)")
    }

    func testRuleIsRefusedForAPatternTheSheetWouldNotStore() {
        for bad in ["*", "/*", "tmp/x", "/a,b/*", "/tmp/x/*", ""] {
            XCTAssertNil(RoutingRules.rule(for: policy(bad)), bad)
        }
    }

    func testIDSortsAfterTheOtherKinds() {
        let ids = [policy(gj).id,
                   AppPolicy(match: .signed(identifier: "i", team: "T", path: ""), displayName: "", action: .direct).id,
                   AppPolicy(match: .executable(path: "/z"), displayName: "", action: .direct).id,
                   AppPolicy(match: .bundle(identifier: "z", path: ""), displayName: "", action: .direct).id]
        XCTAssertEqual(ids.sorted(), [ids[3], ids[2], ids[1], ids[0]])
    }

    func testComposePutsPatternsLastAndLongestFirst() {
        let short = policy("/private/tmp/*", .block)
        let long = policy("/private/tmp/.devTools/*")
        let exec = AppPolicy(match: .executable(path: "/zzz/tool"), displayName: "t", action: .direct)
        let bundle = AppPolicy(match: .bundle(identifier: "com.z", path: "/Z.app"), displayName: "z", action: .block)
        let signed = AppPolicy(match: .signed(identifier: "com.s", team: "TEAMID", path: ""), displayName: "s", action: .direct)
        let text = RoutingRules.compose(policies: [short, signed, long, exec, bundle], userRules: "MATCH,DIRECT")
        XCTAssertEqual(text.components(separatedBy: "\n"), [
            RoutingRules.policyHeader,
            "IN-USER,com.z,REJECT",
            "PROCESS-PATH,/zzz/tool,DIRECT",
            "IN-USER,signed:TEAMID:com.s,DIRECT",
            "PROCESS-PATH-WILDCARD,/private/tmp/.devTools/*,DIRECT",
            "PROCESS-PATH-WILDCARD,/private/tmp/*,REJECT",
            RoutingRules.policyFooter,
            "MATCH,DIRECT",
        ])
        // The input order does not matter.
        XCTAssertEqual(RoutingRules.compose(policies: [long, bundle, short, exec, signed], userRules: "MATCH,DIRECT"), text)
    }

    // MARK: Lookup

    func testLookupMatchesBothReportedExecutables() {
        let index = AppPolicyIndex([policy(gj, name: "gj"), policy(onefile, name: "one")])
        XCTAssertEqual(index.lookup(identity("/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"))?.displayName, "gj")
        XCTAssertEqual(index.lookup(identity("/private/tmp/onefile_1_2_3/Security_release_mac.bin"))?.displayName, "one")
        XCTAssertNil(index.lookup(identity("/private/tmp/other")))
        XCTAssertNil(index.lookup(identity(nil)))
    }

    func testLookupOrderBundleExactSignedThenPatterns() {
        let path = "/private/tmp/.devTools/Host"
        let pattern = policy(gj, .block, name: "pattern")
        let exact = AppPolicy(match: .executable(path: path), displayName: "exact", action: .direct)
        let bundle = AppPolicy(match: .bundle(identifier: "com.host", path: "/H.app"), displayName: "bundle", action: .direct)
        let signedIdentity = SignedIdentity(identifier: "com.host.tool", team: "TEAMID")!
        let signed = AppPolicy(match: .signed(identifier: "com.host.tool", team: "TEAMID", path: ""), displayName: "signed", action: .direct)

        XCTAssertEqual(AppPolicyIndex([pattern, exact, bundle, signed]).lookup(identity(path, bundle: "com.host"))?.displayName, "bundle")
        XCTAssertEqual(AppPolicyIndex([pattern, exact, signed]).lookup(identity(path, signed: signedIdentity))?.displayName, "exact")
        XCTAssertEqual(AppPolicyIndex([pattern, signed]).lookup(identity(path, signed: signedIdentity))?.displayName, "signed")
        XCTAssertEqual(AppPolicyIndex([pattern, signed]).lookup(identity(path))?.displayName, "pattern",
                       "a tool the signed policy does not name falls to the pattern")
        XCTAssertEqual(AppPolicyIndex([pattern]).lookup(identity(path))?.displayName, "pattern")
    }

    func testLongestMatchingPatternWinsWhateverTheListOrder() {
        let wide = policy("/private/tmp/*", .block, name: "wide")
        let narrow = policy("/private/tmp/.devTools/*", .direct, name: "narrow")
        let tie1 = policy("/private/tmp/a*", .direct, name: "tie-a")
        let tie2 = policy("/private/tmp/?b*", .block, name: "tie-b")
        let target = identity("/private/tmp/.devTools/x")
        XCTAssertEqual(AppPolicyIndex([wide, narrow]).lookup(target)?.displayName, "narrow")
        XCTAssertEqual(AppPolicyIndex([narrow, wide]).lookup(target)?.displayName, "narrow")
        XCTAssertEqual(AppPolicyIndex([wide, narrow]).lookup(identity("/private/tmp/y"))?.displayName, "wide")
        // Equal length: the text decides, in either list order ("?" sorts before "a").
        XCTAssertEqual(AppPolicyIndex([tie1, tie2]).lookup(identity("/private/tmp/ab"))?.displayName, "tie-b")
        XCTAssertEqual(AppPolicyIndex([tie2, tie1]).lookup(identity("/private/tmp/ab"))?.displayName, "tie-b")
    }

    func testAPatternTheRuleGeneratorRefusesMatchesNothing() {
        XCTAssertNil(AppPolicyIndex([policy("*", .block)]).lookup(identity("/anything")))
        XCTAssertEqual(AppPolicyIndex([policy("*", .block)]).resolve(identity(nil)), .none, "and is not a restrictive policy either")
    }

    func testRestrictivePatternMakesAFlowWithoutAPathUnidentified() {
        for restrictive in [policy(gj, .block), policy(gj, .proxy(target: "HK"), strict: true)] {
            let index = AppPolicyIndex([restrictive])
            XCTAssertEqual(index.resolve(identity(nil)), .unidentified)
            XCTAssertEqual(index.resolve(nil), .unidentified)
            XCTAssertEqual(index.resolve(identity("/usr/bin/curl")), .none)
            XCTAssertEqual(index.resolve(identity("/private/tmp/.devTools/x")), .policy(restrictive))
        }
        for relaxed in [policy(gj, .direct), policy(gj, .proxy(target: "HK"))] {
            XCTAssertEqual(AppPolicyIndex([relaxed]).resolve(identity(nil)), .none)
        }
    }

    func testForCoreLeavesTheIdentityAlone() {
        let index = AppPolicyIndex([policy(gj)])
        let id = identity("/private/tmp/.devTools/x")
        XCTAssertEqual(index.forCore(id), id)
    }

    // MARK: Decisions

    func testDirectPatternIsHandedToTheSystem() {
        let state = RoutingState(policies: [policy(gj)], coreRunning: true)
        let tool = identity("/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon")
        for transport in [FlowDecision.Transport.tcp, .udp] {
            let verdict = state.decide(identity: tool, transport: transport, ownProcess: false)
            XCTAssertEqual(verdict.action, .direct, "\(transport)")
            XCTAssertEqual(verdict.handling, .direct)
        }
        XCTAssertEqual(state.decide(identity: identity("/usr/bin/curl"), transport: .tcp, ownProcess: false).action, .core)
    }

    func testBlockAndStrictPatternsFailClosed() {
        let blocked = RoutingState(policies: [policy(gj, .block)], coreRunning: true)
        let strict = RoutingState(policies: [policy(gj, .proxy(target: "HK"), strict: true)], coreRunning: false)
        let tool = identity("/private/tmp/.devTools/x")
        XCTAssertEqual(blocked.decide(identity: tool, transport: .tcp, ownProcess: false).action, .close)
        XCTAssertEqual(strict.decide(identity: tool, transport: .tcp, ownProcess: false).action, .close, "core down, strict stays closed")
        XCTAssertEqual(strict.decide(identity: identity(nil), transport: .udp, ownProcess: false).handling, .rejected,
                       "a flow without a path may be the restricted tool")
    }

    func testDNSAccessFollowsThePattern() {
        let direct = RoutingState(policies: [policy(gj)], coreRunning: true).snapshot
        XCTAssertEqual(direct.dnsAccess(identity: identity("/private/tmp/.devTools/x")), .direct)
        XCTAssertEqual(direct.dnsAccess(identity: identity("/usr/bin/curl")), .allowed)
        let blocked = RoutingState(policies: [policy(gj, .block)], coreRunning: true).snapshot
        XCTAssertEqual(blocked.dnsAccess(identity: identity("/private/tmp/.devTools/x")), .blocked)
        XCTAssertEqual(blocked.dnsAccess(identity: identity(nil)), .unverified)
    }
}

/// The 应用 page side of AP3: flows of matching processes sit under the pattern entry, the sheet's form, edits.
final class PathPatternListTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_000_000)
    private let gj = "/private/tmp/.devTools/*"
    private let host = "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon"
    private let agent = "/private/tmp/onefile_1_2_3/Security_release_mac.bin"

    private func record(at seconds: TimeInterval, exec: String, signing: String = "a.out") -> FlowRecord {
        FlowRecord(timestamp: now.addingTimeInterval(seconds), proto: "tcp", signingIdentifier: signing, executablePath: exec,
                   remoteHostname: nil, remoteEndpoint: "203.0.113.5:443", handling: .direct)
    }

    private func stats(_ records: [FlowRecord]) -> [FlowIndex.AppStat] {
        var index = FlowIndex()
        index.apply(records)
        return index.apps
    }

    private func pattern(_ text: String, _ action: AppPolicy.Action = .direct, name: String = ".devTools") -> AppPolicy {
        AppPolicy(match: .pathPattern(pattern: text), displayName: name, action: action)
    }

    func testFlowsOfMatchingProcessesAreOneEntry() {
        let flows = stats([record(at: 1, exec: host), record(at: 2, exec: "/private/tmp/.devTools/Other/x"), record(at: 3, exec: "/usr/bin/curl")])
        let sections = AppList.sections(stats: flows, policies: [pattern(gj)])
        let entry = sections.configured.first
        XCTAssertEqual(sections.configured.count, 1)
        XCTAssertEqual(entry?.id, "zpattern:" + gj)
        XCTAssertEqual(entry?.name, ".devTools")
        XCTAssertEqual(entry?.flows, 2, "both executables are counted under the entry")
        XCTAssertEqual(entry?.stat?.processList.count, 2)
        XCTAssertEqual(entry?.choice, .direct)
        XCTAssertEqual(entry?.listWord(), "直连")
        XCTAssertEqual(entry?.identity.pathPattern, gj)
        XCTAssertEqual(entry?.identity.kind, .commandLine(path: gj), "the terminal icon")
        XCTAssertEqual(sections.others.map(\.name), ["curl"])
        XCTAssertNil(sections.all.first { $0.id == "exec:" + host }, "no separate row for the matched tool")
    }

    func testAnEntryWithoutFlowsStaysListed() {
        let sections = AppList.sections(stats: [], policies: [pattern(gj)])
        XCTAssertEqual(sections.configured.map(\.id), ["zpattern:" + gj])
        XCTAssertEqual(sections.configured.first?.flows, 0)
    }

    func testAnExactPathPolicyKeepsItsToolOutOfThePatternEntry() {
        let exact = AppPolicy(match: .executable(path: host), displayName: "host", action: .block)
        let sections = AppList.sections(stats: stats([record(at: 1, exec: host), record(at: 2, exec: "/private/tmp/.devTools/Other/x")]),
                                        policies: [pattern(gj), exact])
        XCTAssertEqual(sections.configured.first { $0.id == "exec:" + host }?.flows, 1)
        XCTAssertEqual(sections.configured.first { $0.id == "zpattern:" + gj }?.flows, 1)
    }

    func testTheLongestPatternClaimsTheTool() {
        let narrow = pattern("/private/tmp/.devTools/HelperDaemon/*", .block, name: "host only")
        let sections = AppList.sections(stats: stats([record(at: 1, exec: host)]), policies: [pattern(gj), narrow])
        XCTAssertEqual(sections.configured.first { $0.name == "host only" }?.flows, 1)
        XCTAssertEqual(sections.configured.first { $0.name == ".devTools" }?.flows, 0)
    }

    func testAToolInsideAnAppBundleIsNotClaimed() {
        var inBundle = record(at: 1, exec: "/private/tmp/.devTools/App.app/Contents/MacOS/App", signing: "com.x.app")
        inBundle.appBundlePath = "/private/tmp/.devTools/App.app"
        inBundle.appBundleIdentifier = "com.x.app"
        let sections = AppList.sections(stats: stats([inBundle]), policies: [pattern(gj)])
        XCTAssertEqual(sections.configured.first { $0.id == "zpattern:" + gj }?.flows, 0)
        XCTAssertEqual(sections.others.map(\.name), ["App"])
    }

    func testConnectionFilterAndSelectionFollowThePattern() throws {
        let policies = [pattern(gj)]
        let sections = AppList.sections(stats: stats([record(at: 1, exec: host)]), policies: policies)
        let entry = try XCTUnwrap(sections.configured.first)
        let filter = AppList.connectionFilter(for: entry.identity, policies: policies)
        XCTAssertEqual(filter.policyID, "zpattern:" + gj)
        XCTAssertEqual(filter.name, ".devTools")
        let hostApp = AppIdentity(record: record(at: 1, exec: host))
        let agentApp = AppIdentity(record: record(at: 1, exec: agent))
        XCTAssertTrue(filter.includes(hostApp, policies: policies))
        XCTAssertFalse(filter.includes(agentApp, policies: policies))
        XCTAssertTrue(filter.includes(entry.identity, policies: policies))
    }

    func testAddedEntryWithoutAPolicyIsSelectableAndGetsOneFromTheChoice() throws {
        let pending = AppIdentity(pathPattern: gj, name: ".devTools")
        let sections = AppList.sections(stats: [], policies: [], pending: [pending])
        let entry = try XCTUnwrap(sections.configured.first)
        XCTAssertEqual(entry.id, "zpattern:" + gj)
        XCTAssertEqual(entry.choice, .followRules)
        XCTAssertTrue(entry.canSetPolicy)
        let blocked = PolicyEdit.policies([], choosing: .block, for: entry, defaultTarget: "节点选择")
        XCTAssertEqual(blocked, [pattern(gj, .block)])
        XCTAssertEqual(PolicyEdit.policies(blocked, choosing: .followRules, for: entry, defaultTarget: "节点选择"), [], "removed like any entry")
        // Once the policy exists the pending row and the policy are one entry.
        XCTAssertEqual(AppList.sections(stats: [], policies: blocked, pending: [pending]).all.count, 1)
    }

    func testAPatternTheRuleSyntaxCannotCarryHasNoChoice() {
        let sections = AppList.sections(stats: [], policies: [], pending: [AppIdentity(pathPattern: "/a,b/*", name: "x")])
        XCTAssertFalse(sections.configured.first?.canSetPolicy ?? true)
    }

    func testEditKeepsTheChoiceAndRefusesARepeat() {
        let other = pattern("/private/tmp/onefile_*/Security_release_mac.bin", .block, name: "Security")
        let strict = AppPolicy(match: .pathPattern(pattern: gj), displayName: ".devTools", action: .proxy(target: "HK"), strict: true)
        let edited = PolicyEdit.policies([strict, other], replacingPattern: gj, with: "/private/tmp/.gj/*", name: "gj")
        XCTAssertEqual(edited.first, AppPolicy(match: .pathPattern(pattern: "/private/tmp/.gj/*"), displayName: "gj",
                                               action: .proxy(target: "HK"), strict: true))
        XCTAssertEqual(edited.count, 2)
        XCTAssertEqual(PolicyEdit.policies([strict, other], replacingPattern: gj, with: other.pathPattern!, name: "x"), [strict, other])
        XCTAssertEqual(PolicyEdit.policies([other], replacingPattern: gj, with: "/private/tmp/z/*", name: "z"), [other],
                       "an entry that was only added has no policy to change")
    }

    func testExistingPatternsLeaveOutTheEditedOne() {
        let pending = AppIdentity(pathPattern: "/private/tmp/p/*", name: "p")
        let all = AppList.pathPatterns(policies: [pattern(gj)], pending: [pending])
        XCTAssertEqual(Set(all), [gj, "/private/tmp/p/*"])
        XCTAssertEqual(AppList.pathPatterns(policies: [pattern(gj)], pending: [pending], excluding: gj), ["/private/tmp/p/*"])
    }

    // MARK: The sheet's form

    func testFormValidationAndName() {
        var form = PathPatternForm()
        XCTAssertFalse(form.canAdd)
        XCTAssertNil(form.problem, "an empty field is not an error yet")
        form.path = "relative/x"
        XCTAssertEqual(form.problem, .notAbsolute)
        XCTAssertFalse(form.canAdd)
        form.path = "/tmp/.devTools/"
        XCTAssertNil(form.problem)
        XCTAssertEqual(form.pattern, "/private/tmp/.devTools/*")
        XCTAssertEqual(form.resolvedName, ".devTools", "the name follows the path")
        form.path = "/private/tmp/onefile_*/Security_release_mac.bin"
        XCTAssertEqual(form.resolvedName, "Security_release_mac.bin")
        form.setName("Security")
        form.path = "/private/tmp/other/*"
        XCTAssertEqual(form.resolvedName, "Security", "a typed name stays")
        form.setName("  ")
        XCTAssertEqual(form.resolvedName, "other", "clearing it brings the suggestion back")
        XCTAssertTrue(form.canAdd)
        let repeated = PathPatternForm(existing: ["/private/tmp/other/*"])
        var again = repeated
        again.path = "/tmp/other/"
        XCTAssertEqual(again.problem, .duplicate)
        XCTAssertFalse(again.canAdd)
    }

    func testFormStartsFromTheEditedEntry() {
        let form = PathPatternForm(existing: [], editing: (gj, "My tools"))
        XCTAssertEqual(form.path, gj)
        XCTAssertEqual(form.resolvedName, "My tools")
        XCTAssertTrue(form.canAdd)
    }

    func testPreviewListsFiveThenTheTotal() throws {
        var form = PathPatternForm()
        XCTAssertNil(form.preview(records: [record(at: 1, exec: host)], policies: []), "no pattern, no preview")
        form.path = gj
        let many = (1...8).map { "/private/tmp/.devTools/t\($0)/bin" }
        let records = (many + many + ["/usr/bin/curl", ""]).enumerated().map { record(at: Double(100 - $0.offset), exec: $0.element) }
        let preview = try XCTUnwrap(form.preview(records: records, policies: []))
        XCTAssertEqual(preview.paths, Array(many.prefix(5)))
        XCTAssertEqual(preview.total, 8, "a path seen twice counts once")
        XCTAssertTrue(preview.hasMore)
        let few = try XCTUnwrap(form.preview(records: [record(at: 1, exec: host), record(at: 2, exec: "/usr/bin/curl")], policies: []))
        XCTAssertEqual(few.paths, [host])
        XCTAssertFalse(few.hasMore)
        XCTAssertEqual(try XCTUnwrap(form.preview(records: [record(at: 1, exec: "/usr/bin/curl")], policies: [])),
                       PathPatternForm.Preview(paths: [], total: 0))
    }

    func testPreviewLeavesOutWhatAnotherPolicyClaimsFirst() throws {
        var form = PathPatternForm()
        form.path = gj
        let other = "/private/tmp/.devTools/Other/x"
        let exact = AppPolicy(match: .executable(path: host), displayName: "exact", action: .block)
        let longer = pattern("/private/tmp/.devTools/Other/*", .block, name: "longer")
        let signedPolicy = AppPolicy(match: .signed(identifier: "com.x.tool", team: "TEAMID", path: ""), displayName: "s", action: .block)
        var signedRecord = record(at: 3, exec: "/private/tmp/.devTools/Signed/tool", signing: "com.x.tool")
        signedRecord.verifiedSigningIdentifier = "com.x.tool"
        signedRecord.teamIdentifier = "TEAMID"
        let records = [record(at: 1, exec: host), record(at: 2, exec: other), signedRecord, record(at: 4, exec: "/private/tmp/.devTools/Free/y")]
        XCTAssertEqual(try XCTUnwrap(form.preview(records: records, policies: [exact, longer, signedPolicy])).paths,
                       ["/private/tmp/.devTools/Free/y"])
        XCTAssertEqual(try XCTUnwrap(form.preview(records: records, policies: [])).total, 4)
        // Editing: the entry's own stored pattern does not count against the text that replaces it.
        let edited = PathPatternForm(existing: [], editing: (gj, "x"))
        XCTAssertEqual(try XCTUnwrap(edited.preview(records: [record(at: 1, exec: host)], policies: [pattern(gj)])).paths, [host])
    }

    func testPreviewAppsLeaveOutPathEntries() {
        let options = PreviewApps.options(policies: [pattern(gj), AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block)],
                                          recent: [])
        XCTAssertEqual(options.map(\.name), ["curl", PreviewApps.other.name])
    }

    func testLoweringIsGosSimpleMappingPerCharacter() {
        XCTAssertEqual(PathPattern.lowered("/Opt/ΑΣ"), "/opt/ασ", "Σ is σ even at the end of a word")
        XCTAssertEqual(PathPattern.lowered("İ"), "i")
        XCTAssertEqual(PathPattern.lowered("/ÉX"), "/éx")
        XCTAssertEqual(PathPattern.lowered("ς"), "ς")
        XCTAssertEqual(PathPattern.lowered("/Plain/ASCII"), "/plain/ascii")
    }
}
