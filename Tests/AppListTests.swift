import XCTest

final class AppListTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_000_000)

    private func record(at seconds: TimeInterval, signing: String, exec: String? = nil, bundle: String? = nil,
                        bundleID: String? = nil) -> FlowRecord {
        FlowRecord(timestamp: now.addingTimeInterval(seconds), proto: "tcp", signingIdentifier: signing,
                   executablePath: exec, appBundlePath: bundle, appBundleIdentifier: bundleID,
                   remoteHostname: "example.com", remoteEndpoint: "1.2.3.4:443", handling: .core)
    }

    private func stats(_ records: [FlowRecord]) -> [FlowIndex.AppStat] {
        var index = FlowIndex()
        index.apply(records)
        return index.apps
    }

    private func policy(_ id: String, _ name: String, _ action: AppPolicy.Action) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(name).app"), displayName: name, action: action)
    }

    private func flowApp(_ id: String, _ name: String, at seconds: TimeInterval) -> FlowRecord {
        record(at: seconds, signing: id, exec: "/Applications/\(name).app/Contents/MacOS/\(name)",
               bundle: "/Applications/\(name).app", bundleID: id)
    }

    // MARK: Sections

    func testConfiguredAppsComeFirstByNameAndOthersByMostRecentActivity() {
        let flows = stats([
            flowApp("com.b", "Beta", at: 1), flowApp("com.a", "Alpha", at: 5), flowApp("com.c", "Gamma", at: 3),
            flowApp("com.d", "Delta", at: 9),
        ])
        let sections = AppList.sections(stats: flows, policies: [policy("com.d", "Delta", .direct), policy("com.b", "Beta", .block)])
        XCTAssertEqual(sections.configured.map(\.name), ["Beta", "Delta"])
        XCTAssertEqual(sections.others.map(\.name), ["Alpha", "Gamma"])
    }

    func testAnAppWithAPolicyStaysListedWithoutFlows() {
        let sections = AppList.sections(stats: [], policies: [policy("com.xunlei.Thunder", "迅雷", .block)])
        XCTAssertEqual(sections.configured.map(\.name), ["迅雷"])
        XCTAssertEqual(sections.configured.first?.flows, 0)
        XCTAssertEqual(sections.configured.first?.identity.kind, .bundle(path: "/Applications/迅雷.app"))
        XCTAssertTrue(sections.others.isEmpty)
    }

    func testPolicyAndFlowsOfTheSameAppAreOneRow() {
        let sections = AppList.sections(stats: stats([flowApp("com.a", "Alpha", at: 1)]),
                                        policies: [policy("com.a", "Alpha", .direct)])
        XCTAssertEqual(sections.all.count, 1)
        XCTAssertEqual(sections.configured.first?.choice, .direct)
        XCTAssertEqual(sections.configured.first?.flows, 1)
    }

    func testSameNameAppsOrderByIdAndNamesSortNaturally() {
        let sections = AppList.sections(stats: [], policies: [
            policy("com.z", "App 10", .direct), policy("com.y", "App 2", .direct), policy("com.x", "App 2", .block),
        ])
        XCTAssertEqual(sections.configured.map(\.id), ["bundle:com.x", "bundle:com.y", "bundle:com.z"])
    }

    func testPendingAppSitsUnderConfiguredFollowingRulesUntilItGainsAPolicy() {
        let pending = AppIdentity(bundlePath: "/Applications/New.app", bundleIdentifier: "com.new", name: "New",
                                  executablePath: "/Applications/New.app/Contents/MacOS/New")
        var sections = AppList.sections(stats: [], policies: [], pending: [pending])
        XCTAssertEqual(sections.configured.map(\.name), ["New"])
        XCTAssertEqual(sections.configured.first?.choice, .followRules)
        XCTAssertEqual(sections.configured.first?.id, "bundle:com.new")

        sections = AppList.sections(stats: [], policies: [policy("com.new", "New", .direct)], pending: [pending])
        XCTAssertEqual(sections.all.count, 1)
        XCTAssertEqual(sections.configured.first?.choice, .direct)
    }

    func testPendingAppThatAlreadyConnectedStaysWhereItIs() {
        let pending = AppIdentity(bundlePath: "/Applications/Alpha.app", bundleIdentifier: "com.a", name: "Alpha", executablePath: nil)
        let sections = AppList.sections(stats: stats([flowApp("com.a", "Alpha", at: 1)]), policies: [], pending: [pending])
        XCTAssertEqual(sections.all.count, 1)
        XCTAssertEqual(sections.others.map(\.name), ["Alpha"])
    }

    func testSearchFiltersBothSections() {
        let flows = stats([flowApp("com.a", "Alpha", at: 1), flowApp("com.b", "Beta", at: 2)])
        let sections = AppList.sections(stats: flows, policies: [policy("com.a", "Alpha", .direct)], query: "alp")
        XCTAssertEqual(sections.all.map(\.name), ["Alpha"])
    }

    func testFilteredSelectionCannotResolveToAnAppOutsideSearchResults() {
        let flows = stats([flowApp("com.a", "Alpha", at: 1), flowApp("com.b", "Beta", at: 2)])
        let all = AppList.sections(stats: flows, policies: [])
        let selectedID = all.all.first { $0.name == "Alpha" }!.id
        let filtered = AppList.sections(stats: flows, policies: [], query: "Beta")
        XCTAssertNil(filtered.selected(id: selectedID), "hidden selected app must not remain editable")
        XCTAssertEqual(filtered.selected(id: filtered.all.first?.id)?.name, "Beta")
        XCTAssertNil(AppList.sections(stats: flows, policies: [], query: "missing").selected(id: selectedID))
        XCTAssertEqual(all.selected(id: selectedID)?.name, "Alpha", "selection survives clearing search")
    }

    func testNameSortKeepsAppsInPlaceWhenActivityChanges() {
        let first = stats([flowApp("com.a", "Alpha", at: 1), flowApp("com.b", "Beta", at: 2)])
        let later = stats([flowApp("com.a", "Alpha", at: 5), flowApp("com.b", "Beta", at: 2)])
        XCTAssertEqual(AppList.sections(stats: first, policies: [], sort: .name).others.map(\.name), ["Alpha", "Beta"])
        XCTAssertEqual(AppList.sections(stats: later, policies: [], sort: .name).others.map(\.name), ["Alpha", "Beta"])
        XCTAssertEqual(AppList.sections(stats: first, policies: [], sort: .recent).others.map(\.name), ["Beta", "Alpha"])
    }

    // MARK: Identity

    func testBundleAppUsesTheOuterBundleIdentifierAndPath() {
        let helper = record(at: 0, signing: "com.google.Chrome.helper",
                            exec: "/Applications/Google Chrome.app/Contents/Frameworks/Helpers/Google Chrome Helper",
                            bundle: "/Applications/Google Chrome.app", bundleID: "com.google.Chrome")
        XCTAssertEqual(AppIdentity(record: helper).policyMatch,
                       .bundle(identifier: "com.google.Chrome", path: "/Applications/Google Chrome.app"))
    }

    func testCommandLineToolUsesItsExecutablePath() {
        let tool = record(at: 0, signing: "com.apple.curl", exec: "/usr/bin/curl")
        XCTAssertEqual(AppIdentity(record: tool).policyMatch, .executable(path: "/usr/bin/curl"))
    }

    func testBundleWithoutIdentifierFallsBackToItsExecutable() {
        let app = record(at: 0, signing: "x", exec: "/Applications/Foo.app/Contents/MacOS/Foo", bundle: "/Applications/Foo.app")
        XCTAssertEqual(AppIdentity(record: app).policyMatch, .executable(path: "/Applications/Foo.app/Contents/MacOS/Foo"))
    }

    func testUnattributedFlowHasNoPolicyMatchAndNothingSelectable() {
        let unknown = record(at: 0, signing: "com.example.vanished")
        XCTAssertNil(AppIdentity(record: unknown).policyMatch)
        let entry = AppList.sections(stats: stats([unknown]), policies: []).others.first
        XCTAssertEqual(entry?.canSetPolicy, false)
        XCTAssertNil(entry?.listWord(), "nothing can be set, so no policy word")
    }

    func testValuesTheRuleSyntaxCannotCarryAreNotSelectable() {
        let tool = record(at: 0, signing: "weird", exec: "/tmp/a,b/tool")
        let entry = AppList.sections(stats: stats([tool]), policies: []).others.first
        XCTAssertEqual(entry?.canSetPolicy, false)
        XCTAssertFalse(AppList.isExpressible(.executable(path: "/tmp/a,b/tool")))
        XCTAssertTrue(AppList.isExpressible(.bundle(identifier: "com.a", path: "/Applications/A.app")))
        // Editing such an app changes nothing.
        let edited = PolicyEdit.policies([], choosing: .direct, for: entry!, defaultTarget: "节点选择")
        XCTAssertTrue(edited.isEmpty)
    }

    func testExecutablePolicyInsideABundleKeepsTheBundleIcon() {
        let identity = AppIdentity(policy: AppPolicy(match: .executable(path: "/Applications/Foo.app/Contents/MacOS/Foo"),
                                                     displayName: "Foo", action: .block))
        XCTAssertEqual(identity.kind, .bundle(path: "/Applications/Foo.app"))
        let tool = AppIdentity(policy: AppPolicy(match: .executable(path: "/usr/local/bin/tool"), displayName: "tool", action: .block))
        XCTAssertEqual(tool.kind, .commandLine(path: "/usr/local/bin/tool"))
    }

    // MARK: 未安装

    private func isNotInstalled(_ match: AppPolicy.Match, files: Set<String> = [], located: String? = nil, flows: [FlowRecord] = []) -> Bool? {
        let policy = AppPolicy(match: match, displayName: "A", action: .direct)
        return AppList.sections(stats: stats(flows), policies: [policy]).configured.first?
            .isNotInstalled(fileExists: files.contains, locate: { _ in located })
    }

    func testAnAppWhoseBundleIsGoneIsNotInstalled() {
        let app = AppPolicy.Match.bundle(identifier: "com.a", path: "/Applications/A.app")
        XCTAssertEqual(isNotInstalled(app), true)
        XCTAssertEqual(isNotInstalled(app, files: ["/Applications/A.app"]), false)
    }

    func testAMovedAppIsInstalledUnlessItIsInTheTrash() {
        let app = AppPolicy.Match.bundle(identifier: "com.a", path: "/Applications/A.app")
        XCTAssertEqual(isNotInstalled(app, files: ["/Users/u/Applications/A.app"], located: "/Users/u/Applications/A.app"), false)
        XCTAssertEqual(isNotInstalled(app, files: ["/Users/u/.Trash/A.app"], located: "/Users/u/.Trash/A.app"), true)
        XCTAssertEqual(isNotInstalled(app, located: "/Applications/A.app"), true, "the system's record may outlive the app")
        let seen = record(at: 0, signing: "com.a", exec: "/Users/u/A.app/Contents/MacOS/A", bundle: "/Users/u/A.app", bundleID: "com.a")
        XCTAssertEqual(isNotInstalled(app, files: ["/Users/u/A.app"], flows: [seen]), false, "where its connections came from")
    }

    func testAnAppOnAnUnmountedVolumeAndAToolAreNotJudged() {
        let external = AppPolicy.Match.bundle(identifier: "com.a", path: "/Volumes/SSD/A.app")
        XCTAssertEqual(isNotInstalled(external), false)
        XCTAssertEqual(isNotInstalled(external, files: ["/Volumes/SSD"]), true)
        XCTAssertEqual(isNotInstalled(.executable(path: "/opt/tool-1.0")), false)
        XCTAssertEqual(isNotInstalled(.signed(identifier: "com.t", team: "T", path: "/opt/tool-1.0")), false)
    }

    // MARK: List word

    func testListWordIsThePolicyOfAConfiguredApp() {
        let policies = [policy("com.a", "Alpha", .proxy(target: "旧组")), policy("com.b", "Beta", .proxy(target: "AI")),
                        policy("com.c", "Gamma", .direct), policy("com.d", "Delta", .block)]
        let sections = AppList.sections(stats: [], policies: policies, missingTargets: ["旧组"])
        let words = Dictionary(uniqueKeysWithValues: sections.configured.map { ($0.name, $0.listWord()) })
        XCTAssertEqual(words.count, 4)
        XCTAssertNil(words["Alpha"] ?? nil, "no word: the 目标已失效 badge says it, the old name is in its tooltip")
        XCTAssertEqual(words["Beta"], "AI", "代理 is written as its target")
        XCTAssertEqual(words["Gamma"], "直连")
        XCTAssertEqual(words["Delta"], "拦截")
    }

    func testListWordOfAProxyAppIsItsNodeOrGroup() {
        let policies = [policy("com.a", "Alpha", .proxy(target: "香港 01")), policy("com.b", "Beta", .proxy(target: "节点选择"))]
        let words = Dictionary(uniqueKeysWithValues: AppList.sections(stats: [], policies: policies).configured.map { ($0.name, $0.listWord()) })
        XCTAssertEqual(words["Alpha"], "香港 01", "a node target: the node's name")
        XCTAssertEqual(words["Beta"], "节点选择", "a group target: the group's name")
    }

    func testListWordReadsLikeTheClosedTargetMenuSoSameNamedNodesKeepTheirSource() throws {
        SubscriptionNodeNames.register([.init(id: "ab12", name: "极光云"), .init(id: "cd34", name: "备用")])
        defer { SubscriptionNodeNames.register([]) }
        let json = """
        {"proxies": {
          "GLOBAL": {"name":"GLOBAL","type":"Selector","now":"节点选择","all":["节点选择","香港 01 · ab12","香港 01 · cd34"]},
          "节点选择": {"name":"节点选择","type":"Selector","now":"DIRECT","all":["DIRECT"]},
          "香港 01 · ab12": {"name":"香港 01 · ab12","type":"Vless"},
          "香港 01 · cd34": {"name":"香港 01 · cd34","type":"Vless"},
          "DIRECT": {"name":"DIRECT","type":"Direct"}
        }}
        """
        let targets = ProxyTargets(try JSONDecoder().decode(ProxiesResponse.self, from: Data(json.utf8)))
        let policies = [policy("com.a", "Alpha", .proxy(target: "香港 01 · cd34")), policy("com.b", "Beta", .proxy(target: "节点选择"))]
        let entries = AppList.sections(stats: [], policies: policies).configured
        let words = Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0.listWord(targets)) })
        XCTAssertEqual(words["Alpha"], targets.closedLabel(for: "香港 01 · cd34"))
        XCTAssertEqual(words["Alpha"], "香港 01（备用）")
        XCTAssertEqual(words["Beta"], "节点选择")
    }

    func testAnAppWithoutAPolicyHasNoListWord() {
        XCTAssertNil(AppList.sections(stats: stats([flowApp("com.a", "Alpha", at: 1)]), policies: []).others.first?.listWord())
    }

    // MARK: Editing

    private func entry(_ policies: [AppPolicy] = [], id: String = "com.a") -> AppEntry {
        AppList.sections(stats: stats([flowApp(id, "Alpha", at: 1)]), policies: policies).all[0]
    }

    func testStrictDirectWarningOnlyForStrictAppsWhoseTargetIsDirect() {
        var strict = policy("com.a", "Alpha", .proxy(target: "节点选择"))
        strict.strict = true
        let loose = policy("com.a", "Alpha", .proxy(target: "节点选择"))
        let direct: Set<String> = ["节点选择"]
        XCTAssertEqual(entry([strict]).strictDirectWarning(directGroups: direct), "节点选择 当前选的是直连，严格模式下此应用没有网络")
        XCTAssertNil(entry([strict]).strictDirectWarning(directGroups: []), "the target resolves to a node")
        XCTAssertNil(entry([strict]).strictDirectWarning(directGroups: ["AI"]), "another group is direct")
        XCTAssertNil(entry([loose]).strictDirectWarning(directGroups: direct), "a non-strict app falls back instead")
        XCTAssertNil(entry([]).strictDirectWarning(directGroups: direct))
        var direct2 = policy("com.a", "Alpha", .direct)
        direct2.strict = true
        XCTAssertNil(entry([direct2]).strictDirectWarning(directGroups: direct), "a strict flag under 直连 does nothing")
    }

    // MARK: 进程

    private func processEntry(_ name: String, processes: [String]) -> AppEntry {
        let records = processes.map { process in
            record(at: 1, signing: "com.a", exec: "/Applications/\(name).app/Contents/MacOS/\(process)",
                   bundle: "/Applications/\(name).app", bundleID: "com.a")
        }
        return AppList.sections(stats: stats(records), policies: []).all[0]
    }

    func testProcessSectionIsHiddenForASingleProcess() {
        XCTAssertFalse(processEntry("Safari", processes: ["Safari"]).showsProcesses)
        XCTAssertFalse(processEntry("Cursor", processes: ["node"]).showsProcesses, "one helper is shown by the recent connections")
    }

    func testProcessSectionStaysForSeveralProcesses() {
        XCTAssertTrue(processEntry("Chrome", processes: ["Chrome", "Chrome Helper"]).showsProcesses)
        XCTAssertFalse(AppList.sections(stats: [], policies: [policy("com.a", "Alpha", .direct)]).all[0].showsProcesses,
                       "an app without flows has no processes")
    }

    func testChoosingCreatesChangesAndRemovesThePolicy() {
        var policies = PolicyEdit.policies([], choosing: .direct, for: entry(), defaultTarget: "节点选择")
        XCTAssertEqual(policies, [AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/Alpha.app"),
                                            displayName: "Alpha", action: .direct)])
        policies = PolicyEdit.policies(policies, choosing: .proxy, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertEqual(policies.first?.action, .proxy(target: "节点选择"))
        policies = PolicyEdit.policies(policies, proxyTarget: "AI", for: entry(policies))
        XCTAssertEqual(policies.first?.action, .proxy(target: "AI"))
        // Choosing 代理 again keeps the target.
        XCTAssertEqual(PolicyEdit.policies(policies, choosing: .proxy, for: entry(policies), defaultTarget: "节点选择"), policies)
        policies = PolicyEdit.policies(policies, choosing: .block, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertEqual(policies.first?.action, .block)
        policies = PolicyEdit.policies(policies, choosing: .followRules, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertTrue(policies.isEmpty)
    }

    func testEditingKeepsOtherPoliciesAndTheStrictFlag() {
        var other = policy("com.other", "Other", .block)
        other.strict = true
        var mine = policy("com.a", "Alpha", .proxy(target: "AI"))
        mine.strict = true
        let result = PolicyEdit.policies([other, mine], choosing: .direct, for: entry([other, mine]), defaultTarget: "节点选择")
        XCTAssertEqual(result.map(\.id), ["bundle:com.other", "bundle:com.a"])
        XCTAssertEqual(result[1].action, .direct)
        XCTAssertTrue(result[1].strict)
        XCTAssertEqual(result[0], other)
    }

    func testChoosingTheCurrentChoiceChangesNothing() {
        let policies = [policy("com.a", "Alpha", .block)]
        XCTAssertEqual(PolicyEdit.policies(policies, choosing: .block, for: entry(policies), defaultTarget: "x"), policies)
        XCTAssertEqual(PolicyEdit.policies([], choosing: .followRules, for: entry(), defaultTarget: "x"), [])
    }

    // MARK: Review fixes

    func testToolsSharingASigningIdentifierAreSeparateRowsWithTheirOwnPolicy() {
        let a = record(at: 1, signing: "node", exec: "/Users/me/.nvm/v20/bin/node")
        let b = record(at: 2, signing: "node", exec: "/Users/me/.nvm/v22/bin/node")
        let blockA = AppPolicy(match: .executable(path: "/Users/me/.nvm/v20/bin/node"), displayName: "node", action: .block)
        let sections = AppList.sections(stats: stats([a, b]), policies: [blockA])
        XCTAssertEqual(sections.all.count, 2)
        XCTAssertEqual(sections.configured.map(\.id), ["exec:/Users/me/.nvm/v20/bin/node"])
        XCTAssertEqual(sections.configured.first?.flows, 1)
        XCTAssertEqual(sections.others.map(\.id), ["exec:/Users/me/.nvm/v22/bin/node"])
        XCTAssertEqual(sections.others.first?.choice, .followRules)
    }

    func testTargetsTheRuleSyntaxCannotCarryAreNeverChosenOrSaved() {
        XCTAssertFalse(AppList.isExpressible(target: "US,West"))
        XCTAssertFalse(AppList.isExpressible(target: "a\nb"))
        XCTAssertTrue(AppList.isExpressible(target: "美国 洛杉矶"))
        let item = entry()
        XCTAssertTrue(PolicyEdit.policies([], choosing: .proxy, for: item, defaultTarget: "US,West").isEmpty)
        let stored = [policy("com.a", "Alpha", .proxy(target: "AI"))]
        XCTAssertEqual(PolicyEdit.policies(stored, proxyTarget: "US,West", for: entry(stored)), stored)

        let bad = AppPolicy(match: .bundle(identifier: "com.a", path: "/A.app"), displayName: "A", action: .proxy(target: "US,West"))
        let good = policy("com.b", "B", .direct)
        XCTAssertFalse(PolicyEdit.isSavable([bad], replacing: []))
        XCTAssertTrue(PolicyEdit.isSavable([good], replacing: []))
        // An entry that was already stored is not re-judged, so it cannot block other edits.
        XCTAssertTrue(PolicyEdit.isSavable([bad, good], replacing: [bad]))
    }

    // MARK: Flows a bundle policy claims (mirrors AppPolicyIndex.lookup in the extension)

    private let cliPath = "/Users/me/.local/share/claude/versions/2.1.284"

    private func claudeCLI(at seconds: TimeInterval) -> FlowRecord {
        record(at: seconds, signing: "com.anthropic.claude-code", exec: cliPath)
    }

    private func claudePolicy() -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.anthropic.claude-code", path: "/Applications/Claude.app/Contents/Helpers/claude.app"),
                  displayName: "claude", action: .proxy(target: "154"), strict: true)
    }

    func testToolWithTheSigningIdentifierOfABundlePolicyBelongsToThatPolicy() {
        let sections = AppList.sections(stats: stats([claudeCLI(at: 1), claudeCLI(at: 3)]), policies: [claudePolicy()],
                                        home: "/Users/me")
        XCTAssertEqual(sections.all.count, 1)
        let entry = sections.configured[0]
        XCTAssertEqual(entry.id, "bundle:com.anthropic.claude-code")
        XCTAssertEqual(entry.choice, .proxy)
        XCTAssertTrue(entry.isStrict)
        XCTAssertEqual(entry.flows, 2)
        XCTAssertEqual(entry.stat?.processList.map(\.name), ["claude"])
        XCTAssertTrue(sections.others.isEmpty)
    }

    func testPolicyOwnAppAndTheClaimedToolShareOneRow() {
        let own = record(at: 2, signing: "com.anthropic.claude-code",
                         exec: "/Applications/Claude.app/Contents/Helpers/claude.app/Contents/MacOS/claude",
                         bundle: "/Applications/Claude.app/Contents/Helpers/claude.app", bundleID: "com.anthropic.claude-code")
        let sections = AppList.sections(stats: stats([own, claudeCLI(at: 5), claudeCLI(at: 6)]), policies: [claudePolicy()])
        XCTAssertEqual(sections.all.count, 1)
        let entry = sections.configured[0]
        XCTAssertEqual(entry.flows, 3)
        XCTAssertEqual(entry.identity.kind, .bundle(path: "/Applications/Claude.app/Contents/Helpers/claude.app"))
        XCTAssertEqual(entry.lastActivity, now.addingTimeInterval(6))
    }

    func testToolWithoutAMatchingBundlePolicyStaysItsOwnRow() {
        let other = AppPolicy(match: .bundle(identifier: "com.other", path: "/Applications/Other.app"), displayName: "Other", action: .block)
        let sections = AppList.sections(stats: stats([claudeCLI(at: 1)]), policies: [other])
        XCTAssertEqual(sections.others.map(\.id), ["exec:" + cliPath])
        XCTAssertEqual(sections.others.first?.name, "claude")
        XCTAssertEqual(sections.others.first?.choice, .followRules)
    }

    func testExecutablePolicyForTheExactPathWinsWhenNoBundlePolicyMatches() {
        let exec = AppPolicy(match: .executable(path: cliPath), displayName: "claude", action: .block)
        let sections = AppList.sections(stats: stats([claudeCLI(at: 1)]), policies: [exec])
        XCTAssertEqual(sections.configured.map(\.id), ["exec:" + cliPath])
        XCTAssertEqual(sections.configured.first?.choice, .block)
        XCTAssertEqual(sections.configured.first?.flows, 1)
    }

    func testBundlePolicyBeatsAnExecutablePolicyForTheSameTool() {
        let exec = AppPolicy(match: .executable(path: cliPath), displayName: "claude", action: .block)
        let sections = AppList.sections(stats: stats([claudeCLI(at: 1)]), policies: [exec, claudePolicy()], home: "/Users/me")
        let claimed = sections.configured.first { $0.id == "bundle:com.anthropic.claude-code" }
        XCTAssertEqual(claimed?.flows, 1)
        XCTAssertEqual(claimed?.choice, .proxy)
        // The executable policy never applies (the extension finds the bundle policy first), so it has no row of its own.
        XCTAssertNil(sections.all.first { $0.id == "exec:" + cliPath })
        XCTAssertEqual(sections.all.count, 1)
    }

    func testPolicyMatchAndFilterFollowTheClaimingPolicy() {
        let tool = AppIdentity(record: claudeCLI(at: 1), home: "/Users/me")
        XCTAssertEqual(AppList.policyMatch(for: tool, in: [claudePolicy()]), claudePolicy().match)
        XCTAssertEqual(AppList.policyMatch(for: tool, in: []), .executable(path: cliPath))
        let filter = AppList.connectionFilter(for: tool, policies: [claudePolicy()])
        XCTAssertEqual(filter.id, "bundle:com.anthropic.claude-code")
        XCTAssertEqual(filter.policyID, "bundle:com.anthropic.claude-code")
        XCTAssertEqual(AppList.connectionFilter(for: tool, policies: []), AppFilter(id: cliPath, name: "claude"))
    }

    func testFilterIncludesMembersThatAppearAfterItWasMade() {
        let policies = [claudePolicy()]
        var index = FlowIndex()
        index.apply([claudeCLI(at: 1)])
        let filter = AppList.connectionFilter(for: index.apps[0].identity, policies: policies)
        let matching: (AppIdentity) -> Bool = { filter.includes($0, policies: policies) }
        XCTAssertEqual(FlowIndex.connectionEntries(recent: index.recent, apps: index.apps, matching: matching).count, 1)

        // The desktop app's embedded claude.app and the CLI under a new path (after an update) join later.
        let desktop = record(at: 2, signing: "com.anthropic.claude-code",
                             exec: "/Applications/Claude.app/Contents/Helpers/claude.app/Contents/MacOS/claude",
                             bundle: "/Applications/Claude.app/Contents/Helpers/claude.app", bundleID: "com.anthropic.claude-code")
        let updated = record(at: 3, signing: "com.anthropic.claude-code", exec: "/Users/me/.local/share/claude/versions/2.2.0")
        let unrelated = record(at: 4, signing: "com.apple.curl", exec: "/usr/bin/curl")
        index.apply([desktop, updated, unrelated])
        let rows = ConnectionRows.make(entries: index.recent, updates: [:], snapshot: .empty)
        let shown = ConnectionRows.filter(rows, matching: matching)
        XCTAssertEqual(shown.count, 3)
        XCTAssertFalse(shown.contains { $0.app.executablePath == "/usr/bin/curl" })
        XCTAssertEqual(FlowIndex.connectionEntries(recent: [], apps: index.apps, matching: matching).count, 3)
    }

    func testUnconfiguredSystemProcessesAreSeparatedFromUserApps() {
        let userApp = record(at: 1, signing: "com.example.chat", exec: "/Applications/Chat.app/Contents/MacOS/Chat",
                             bundle: "/Applications/Chat.app", bundleID: "com.example.chat")
        let builtinApp = record(at: 2, signing: "com.apple.Safari", exec: "/System/Applications/Safari.app/Contents/MacOS/Safari",
                                bundle: "/System/Applications/Safari.app", bundleID: "com.apple.Safari")
        let cli = record(at: 3, signing: "com.apple.curl", exec: "/usr/bin/curl")
        let daemon = record(at: 4, signing: "com.apple.mDNSResponder", exec: "/usr/sbin/mDNSResponder")
        let sysHelper = record(at: 5, signing: "com.apple.AddressBook.SourceSync",
                               exec: "/System/Library/Frameworks/AddressBook.framework/Helpers/AddressBookSourceSync.app/Contents/MacOS/AddressBookSourceSync",
                               bundle: "/System/Library/Frameworks/AddressBook.framework/Helpers/AddressBookSourceSync.app",
                               bundleID: "com.apple.AddressBook.SourceSync")
        let sections = AppList.sections(stats: stats([userApp, builtinApp, cli, daemon, sysHelper]), policies: [], sort: .name)
        XCTAssertEqual(sections.others.map(\.name), ["Chat", "curl", "Safari"])
        XCTAssertEqual(sections.system.map(\.name), ["AddressBookSourceSync", "mDNSResponder"])

        // A system process with an explicit policy stays in 已设置.
        let policy = AppPolicy(match: .executable(path: "/usr/sbin/mDNSResponder"), displayName: "mDNSResponder", action: .direct)
        let withPolicy = AppList.sections(stats: stats([userApp, daemon]), policies: [policy], sort: .name)
        XCTAssertEqual(withPolicy.configured.map(\.name), ["mDNSResponder"])
        XCTAssertEqual(withPolicy.others.map(\.name), ["Chat"])
        XCTAssertTrue(withPolicy.system.isEmpty)

        // Searching still finds system daemons.
        let searched = AppList.sections(stats: stats([userApp, daemon]), policies: [], query: "mDNS", sort: .name)
        XCTAssertTrue(searched.others.isEmpty)
        XCTAssertEqual(searched.system.map(\.name), ["mDNSResponder"])
    }

    func testConnectionFilterCanHideSentNothingUDPRows() {
        var index = FlowIndex()
        let udpID = UUID()
        let tcpID = UUID()
        let udpProbe = FlowRecord(id: udpID, timestamp: Date(timeIntervalSince1970: 10), proto: "udp",
                                  signingIdentifier: "com.tencent.xinWeChat", remoteEndpoint: "8.8.8.8:20480", handling: .core)
        let tcpFlow = FlowRecord(id: tcpID, timestamp: Date(timeIntervalSince1970: 11), proto: "tcp",
                                 signingIdentifier: "com.tencent.xinWeChat", remoteHostname: "wx.qlogo.cn", handling: .core)
        index.apply([udpProbe, tcpFlow])
        let updates: [UUID: FlowUpdate] = [
            udpID: FlowUpdate(flowID: udpID, timestamp: Date(timeIntervalSince1970: 10.1), uploadBytes: 0, downloadBytes: 0,
                              closedAt: Date(timeIntervalSince1970: 10.1)),
            tcpID: FlowUpdate(flowID: tcpID, timestamp: Date(timeIntervalSince1970: 11.2), chain: ["DIRECT"], uploadBytes: 512,
                              downloadBytes: 2048, closedAt: Date(timeIntervalSince1970: 11.2)),
        ]
        let rows = ConnectionRows.make(entries: index.recent, updates: updates, snapshot: .empty)
        XCTAssertEqual(ConnectionRows.filter(rows, hideSentNothing: false).count, 2)
        let cleaned = ConnectionRows.filter(rows, hideSentNothing: true)
        XCTAssertEqual(cleaned.count, 1)
        XCTAssertEqual(cleaned.first?.id, tcpID)
    }
}
