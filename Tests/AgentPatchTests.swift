import XCTest

/// AG1: one change as items, what it means for the owner, and the commands that make it.
final class AgentPatchTests: XCTestCase {
    private let hk = "ss://YWVzLTI1Ni1nY206aGtwYXNz@hk.example.com:8388#HK%2001"
    private let jp = "ss://YWVzLTI1Ni1nY206anBwYXNz@jp.example.com:8388#JP%2001"
    private let us = "ss://YWVzLTI1Ni1nY206dXNwYXNz@us.example.com:8388#US%2001"

    private func configuration() -> ProxyConfiguration {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.controllerSecret = "secret"
        configuration.shareLinks = hk + "\n" + jp
        configuration.profile = DefaultProfile.make().profile
        configuration.profile?.groups.append(.init(name: "AI", type: .select, members: ["节点选择", "HK 01"]))
        configuration.profile?.subscriptions = [.init(id: "aaaa", name: "Air")]
        configuration.secretURLs = ["aaaa": "https://air.example/token123"]
        var document = RulesDocument(parsing: DefaultProfile.make().rules)
        document.replaceCustom(source: "DOMAIN-SUFFIX,a.example,DIRECT\n# 备注\nDOMAIN,b.example,AI\nAND,((DOMAIN,c.example),(NETWORK,UDP)),REJECT")
        configuration.rules = document.text
        configuration.policies = [policy("com.strict", .proxy(target: "HK 01"), strict: true), policy("com.block", .block)]
        return configuration
    }

    private func policy(_ id: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
    }

    private func edits(_ configuration: ProxyConfiguration) -> AgentEdits {
        let groups = ["节点选择": ["自动选择", "HK 01", "JP 01", "DIRECT"], "AI": ["节点选择", "HK 01"]]
        return AgentEdits(configuration: configuration, selectable: groups,
                          names: AgentNames(nodes: ["HK 01", "JP 01"], groups: ["节点选择", "自动选择"] + (configuration.profile?.groups.map(\.name) ?? [])),
                          apps: AgentApps(policies: configuration.policies, recent: []), probe: { _, _, _ in .success(.init(format: .yaml, behavior: .domain, entries: 3)) })
    }

    /// Applies the command and returns the change; checks that it can be taken out again exactly.
    private func make(_ write: AgentWrite, in before: ProxyConfiguration, line: UInt = #line) throws -> (AgentPatch, ProxyConfiguration) {
        let proposal = try edits(before).proposal(for: write)
        let after = try proposal.edit(before)
        let patch = AgentPatch(from: before, to: after, choice: proposal.choice.map { .init(group: $0.group, before: "HK 01", after: $0.member) }, rename: proposal.rename)
        XCTAssertFalse(patch.isEmpty, line: line)
        XCTAssertTrue(patch.restores(before, from: after), line: line)
        return (patch, after)
    }

    private let url = AgentSecret(value: "https://new.example/token456")

    func testEveryCommandCanBeTakenOutAgainAndSaysWhatItNeeds() throws {
        let before = configuration()
        typealias Concern = AgentEffect.Concern
        let cases: [(AgentWrite, [Concern])] = [
            (.use(group: "节点选择", member: "JP 01"), []),
            (.use(group: "节点选择", member: "direct"), [.goesDirect]),
            (.mode("global"), []), (.mode("direct"), [.goesDirect]),
            (.addRule("DOMAIN-SUFFIX,new.example,ai", at: 1), []), (.addRule("DOMAIN-SUFFIX,new.example,JP 01", at: 3), []),
            (.removeRule("domain,b.example"), []), (.moveRule("DOMAIN,b.example,AI", to: 1), []),
            (.addGroup("Work", type: "fallback", members: ["HK 01", "JP 01"]), []),
            (.editGroup("AI", type: nil, add: ["JP 01"], drop: ["HK 01"]), []), (.removeGroup("Work"), []),
            (.setApp("com.strict", policy: "proxy", target: "JP 01", strict: nil), []),
            (.setApp("com.strict", policy: "proxy", target: nil, strict: false), [.lessStrict]),
            (.setApp("com.strict", policy: "follow", target: nil, strict: nil), [.lessStrict]),
            (.setApp("com.strict", policy: "direct", target: nil, strict: nil), [.goesDirect]),
            (.setApp("com.strict", policy: "block", target: nil, strict: nil), []),
            (.setApp("com.block", policy: "proxy", target: "AI", strict: nil), [.lessStrict]),
            (.addNode(.init(value: us)), [.newAddress]), (.renameNode("HK 01", to: "HK A"), []), (.removeNode("JP 01"), [.removesSource]),
            (.addSubscription(url, name: "New", interval: nil), [.newAddress]),
            (.editSubscription("Air", url: nil, name: "Plane", interval: 7200), []), (.editSubscription("Air", url: url, name: nil, interval: nil), [.newAddress]),
            (.removeSubscription("Air"), [.removesSource]),
            (.addRuleSet("Ads", url: url, target: "REJECT", type: "domain", format: "yaml"), [.newAddress]),
        ]
        for (write, concerns) in cases {
            var start = before
            if write == .removeGroup("Work") { start = try make(.addGroup("Work", type: "select", members: ["HK 01"]), in: before).1 }
            let (patch, after) = try make(write, in: start)
            XCTAssertEqual(needs(patch, start, after), concerns, "\(write)")
        }
        let (_, withSet) = try make(.addRuleSet("Ads", url: url, target: nil, type: nil, format: nil), in: before)
        for write in [AgentWrite.editRuleSet("Ads", url: nil, target: "AI", type: nil, format: nil), .removeRuleSet("Ads")] {
            let (patch, after) = try make(write, in: withSet)
            XCTAssertEqual(needs(patch, withSet, after), [], "\(write)")
        }
    }

    private func needs(_ patch: AgentPatch, _ before: ProxyConfiguration, _ after: ProxyConfiguration, chosen: [String: String] = ["节点选择": "HK 01"]) -> [AgentEffect.Concern] {
        AgentEffect.concerns(patch, before: before, after: after, chosen: chosen)
    }

    /// DIRECT behind another name is still DIRECT.
    func testAWayRoundToDirectAsksToo() throws {
        var before = configuration()
        before.policies.append(policy("com.plain", .proxy(target: "HK 01")))
        before.profile?.groups.append(.init(name: "Auto", type: .urlTest, members: ["HK 01", "JP 01"]))
        before.policies.append(policy("com.auto", .proxy(target: "Auto")))
        let onDirect = ["节点选择": "HK 01", "AI": "DIRECT"]
        func check(_ write: AgentWrite, _ expected: [AgentEffect.Concern], chosen: [String: String], line: UInt = #line) throws {
            let (patch, after) = try make(write, in: before, line: line)
            XCTAssertEqual(needs(patch, before, after, chosen: chosen), expected, line: line)
        }
        try check(.setApp("com.plain", policy: "proxy", target: "DIRECT", strict: nil), [.goesDirect], chosen: ["节点选择": "HK 01"])
        try check(.setApp("com.plain", policy: "proxy", target: "AI", strict: nil), [.goesDirect], chosen: onDirect)
        try check(.setApp("com.plain", policy: "proxy", target: "AI", strict: nil), [], chosen: ["节点选择": "HK 01", "AI": "HK 01"])
        try check(.editGroup("Auto", type: nil, add: ["DIRECT"], drop: []), [.goesDirect], chosen: ["节点选择": "HK 01"])
        try check(.addGroup("Spare", type: "select", members: ["DIRECT"]), [], chosen: ["节点选择": "HK 01"])
        try check(.mode("global"), [.goesDirect], chosen: ["节点选择": "DIRECT"])
        before.outboundMode = .direct
        try check(.setApp("com.plain", policy: "follow", target: nil, strict: nil), [.goesDirect], chosen: ["节点选择": "HK 01"])
    }

    func testRefusalsSayNothingWasChanged() {
        func code(_ write: AgentWrite) -> AgentFailure.Code? {
            do { let proposal = try edits(configuration()).proposal(for: write); _ = try proposal.edit(configuration()); return nil } catch { return error.code }
        }
        XCTAssertEqual(code(.addRule("DOMAIN-SUFFIX,new.example,没有的组", at: 1)), .notFound)
        XCTAssertEqual(code(.addRule("DOMAIN-SUFIX,x.example,AI", at: 1)), .invalidRule)
        XCTAssertEqual(code(.addRule("MATCH,DIRECT", at: 1)), .invalidRule, "the final rule is not the agent's")
        XCTAssertEqual(code(.addRule("DOMAIN,a.example,AI\nMATCH,DIRECT", at: 1)), .invalidRule)
        XCTAssertEqual(code(.removeRule("DOMAIN,zzz.example,AI")), .notFound)
        XCTAssertEqual(code(.addGroup("节点选择", type: "select", members: ["HK 01"])), .invalidRule)
        XCTAssertEqual(code(.addGroup("AI", type: "select", members: ["HK 01"])), .invalidRule)
        XCTAssertEqual(code(.removeGroup("AI")), .invalidRule, "a rule uses it")
        XCTAssertEqual(code(.use(group: "AI", member: "JP 01")), .notFound)
        XCTAssertEqual(code(.addNode(.init(value: hk))), .invalidRule)
        XCTAssertEqual(code(.addSubscription(.init(value: "file:///etc/passwd"), name: nil, interval: nil)), .invalidRule)
        XCTAssertEqual(code(.removeRuleSet("nope")), .notFound)
    }

    // MARK: Taking out

    func testRenameFollowsWhatWasPointedAtTheNewName() throws {
        let (patch, after) = try make(.renameNode("HK 01", to: "HK A"), in: configuration())
        var current = after
        current.policies.append(policy("com.mine", .proxy(target: "HK A")))
        let undone = patch.undoing(in: current, chosen: nil)
        XCTAssertEqual(undone.conflicts, [])
        XCTAssertEqual(undone.configuration.policies.last?.action, .proxy(target: "HK 01"))
        XCTAssertEqual(undone.configuration.nodeList.nodes.map(\.name), ["HK 01", "JP 01"])
    }

    func testAMovedRuleTheOwnerDeletedDoesNotComeBack() throws {
        let (patch, after) = try make(.moveRule("AND,((DOMAIN,c.example),(NETWORK,UDP)),REJECT", to: 1), in: configuration())
        var current = after
        current.rules = after.rules.replacingOccurrences(of: "AND,((DOMAIN,c.example),(NETWORK,UDP)),REJECT\n", with: "")
        let undone = patch.undoing(in: current, chosen: nil)
        XCTAssertEqual(undone.conflicts, [.rules])
        XCTAssertEqual(undone.configuration, current)
    }

    func testHalfARuleSetIsNeverTakenOut() throws {
        let (patch, after) = try make(.addRuleSet("Ads", url: url, target: "REJECT", type: "domain", format: "yaml"), in: configuration())
        var current = after
        current.rules = after.rules.replacingOccurrences(of: "RULE-SET,Ads,REJECT", with: "RULE-SET,Ads,AI")
        XCTAssertNotEqual(current.rules, after.rules)
        let undone = patch.undoing(in: current, chosen: nil)
        XCTAssertEqual(undone.conflicts, [.rules])
        XCTAssertEqual(undone.configuration, current)
    }

    func testADeletedItemGoesBackToItsPlace() throws {
        var before = configuration()
        before.profile?.subscriptions = ["a", "b", "c"].map { .init(id: $0, name: $0) }
        before.secretURLs = ["a": "https://a.example", "b": "https://b.example", "c": "https://c.example"]
        let (patch, after) = try make(.removeSubscription("b"), in: before)
        var current = after
        current.profile?.subscriptions.append(.init(id: "d", name: "mine"))
        let undone = patch.undoing(in: current, chosen: nil).configuration
        XCTAssertEqual(undone.profile?.subscriptions.map(\.id), ["a", "b", "c", "d"])
        XCTAssertEqual(undone.secretURLs, before.secretURLs)
    }

    // MARK: Whether it is in anybody's way

    func testOnlyWhatTrafficCanReachWaitsToBeKept() throws {
        let before = configuration()
        func touches(_ write: AgentWrite, chosen: [String: String], in start: ProxyConfiguration? = nil) throws -> Bool {
            let (patch, after) = try make(write, in: start ?? before)
            return AgentEffect.touchesTraffic(patch, before: start ?? before, after: after, chosen: chosen)
        }
        var plain = before
        plain.rules = "MATCH,节点选择"
        plain.policies = []
        let fixed = ["节点选择": "HK 01", "AI": "节点选择"]
        XCTAssertFalse(try touches(.addNode(.init(value: us)), chosen: fixed, in: plain))
        XCTAssertTrue(try touches(.addNode(.init(value: us)), chosen: ["节点选择": "自动选择"], in: plain), "the automatic group may pick it")
        XCTAssertTrue(try touches(.addNode(.init(value: us)), chosen: [:], in: plain), "not knowing counts as in use")
        XCTAssertFalse(try touches(.renameNode("JP 01", to: "JP A"), chosen: fixed, in: plain))
        XCTAssertTrue(try touches(.renameNode("HK 01", to: "HK A"), chosen: fixed, in: plain))
        XCTAssertFalse(try touches(.addGroup("Work", type: "select", members: ["HK 01"]), chosen: fixed, in: plain))
        XCTAssertFalse(try touches(.use(group: "AI", member: "节点选择"), chosen: fixed, in: plain), "nothing leads to the group")
        XCTAssertTrue(try touches(.use(group: "节点选择", member: "JP 01"), chosen: fixed, in: plain))
        XCTAssertTrue(try touches(.editGroup("AI", type: nil, add: ["JP 01"], drop: []), chosen: fixed), "a rule uses it")
        XCTAssertFalse(try touches(.editSubscription("Air", url: nil, name: "Plane", interval: nil), chosen: [:]))
        XCTAssertTrue(try touches(.addRule("DOMAIN,x.example,AI", at: 1), chosen: fixed))
    }

    // MARK: On disk

    @MainActor
    func testCredentialsGoToTheirOwnItemAndNowhereElse() throws {
        final class Items { var values: [String: String] = [:] }
        struct Item: SecretStore {
            let items: Items, id: String
            func read() throws -> String? { items.values[id] }
            func write(_ value: String?) throws { items.values[id] = value }
        }
        let items = Items()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ag1-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("agent-changes.json")
        func store() -> AgentJournalFile { AgentJournalFile(url: file) { Item(items: items, id: $0) } }
        XCTAssertEqual(try store().load(), AgentJournal())

        func change(_ id: String, _ write: AgentWrite) throws -> AgentChange {
            let patch = try make(write, in: configuration()).0
            return AgentChange(id: id, command: "x", at: Date(timeIntervalSince1970: 1), state: .pending, patch: patch, hasSecrets: !patch.secrets.isEmpty)
        }
        var journal = AgentJournal(active: try change("c1", .addNode(.init(value: us))), history: [try change("c2", .editSubscription("Air", url: url, name: nil, interval: nil)), try change("c3", .mode("global"))])
        let first = store()
        try first.save(journal)
        let text = try String(contentsOf: file, encoding: .utf8)
        for secret in ["hkpass", "aGtwYXNz", "dXNwYXNz", "token123", "token456", "ss://", "https://air", "https://new"] { XCTAssertFalse(text.contains(secret), secret) }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
        XCTAssertEqual(Set(items.values.keys), ["c1", "c2"])
        XCTAssertEqual(try store().load(), journal)
        XCTAssertFalse("\(journal)".contains("token456"))

        journal.active = nil
        try first.save(journal)
        XCTAssertEqual(Set(items.values.keys), ["c2"], "nothing is kept of a change that is over")
        // One that lost its credentials can no longer be undone, so it is not offered.
        items.values = [:]
        XCTAssertEqual(try store().load().history.map(\.id), ["c3"])
    }

    // MARK: In words

    func testAnswersAndEventsNameNoCredential() throws {
        let names = AgentNames(nodes: ["HK 01", "JP 01"], groups: ["节点选择", "AI"])
        for write in [AgentWrite.addNode(.init(value: us)), .removeNode("JP 01"), .addSubscription(url, name: nil, interval: nil), .editSubscription("Air", url: url, name: nil, interval: nil),
                      .addRuleSet("Ads", url: url, target: nil, type: nil, format: nil)] {
            let patch = try make(write, in: configuration()).0
            let text = AgentChangeAnswers.changes(patch, names: names).encoded + "\(AgentChangeAnswers.facts(patch))" + "\(patch)"
            for secret in ["token", "dXNwYXNz", "anBwYXNz", "ss://", "https://"] { XCTAssertFalse(text.contains(secret), "\(write) \(secret)") }
        }
        let facts = AgentChangeAnswers.facts(try make(.addSubscription(url, name: "New", interval: nil), in: configuration()).0)
        XCTAssertEqual(facts.map(\.value), ["New", "new.example"])
        let event = AgentChangeAnswers.record(.init(id: "c1", command: "rule add", caller: "codex", outcome: .reverted, conflicts: [.rules]))
        XCTAssertEqual(event.text, "添加规则：已撤回")
        XCTAssertEqual(AgentChangeAnswers.changeID(of: event), "c1")
        for command in AgentCommand.all where command.changesSomething { XCTAssertNotEqual(AgentChangeAnswers.title(command.name), command.name) }
    }

    func testSyncWaitsAndRemembersWhatWasAskedByHand() {
        var hold = SyncHold<CloudAction>()
        XCTAssertTrue(hold.admits(.automatic, isManual: false))
        hold.hold()
        XCTAssertFalse(hold.admits(.automatic, isManual: false))
        XCTAssertFalse(hold.admits(.upload, isManual: true))
        XCTAssertEqual(hold.release(), .upload)
        XCTAssertNil(hold.release())
        XCTAssertTrue(hold.admits(.automatic, isManual: false))
    }

    func testCallerIsTheProgramAndNotItsVersion() {
        XCTAssertEqual(AgentCaller.name(path: "/Users/me/.local/share/claude/versions/2.1.87"), "claude")
        XCTAssertEqual(AgentCaller.name(path: "/opt/homebrew/bin/codex"), "codex")
        XCTAssertNotNil(AgentCaller.name(above: getpid()))
    }
}
