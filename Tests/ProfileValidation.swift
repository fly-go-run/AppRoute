import XCTest

/// Structural checks any profile + rules pair must pass: unique and valid names, resolvable members and rule targets,
/// every `RULE-SET` naming a set, a final `MATCH`.
func assertValid(profile: RoutingProfile, rules: String, file: StaticString = #filePath, line: UInt = #line) {
    let groupNames = profile.groups.map(\.name)
    XCTAssertEqual(Set(groupNames).count, groupNames.count, "duplicate group names", file: file, line: line)
    let setNames = profile.ruleSets.map(\.name)
    XCTAssertEqual(Set(setNames).count, setNames.count, "duplicate rule set names", file: file, line: line)
    for name in groupNames {
        XCTAssertTrue(RoutingProfile.isValidGroupName(name), "invalid group name \(name)", file: file, line: line)
    }
    let builtIn: Set<String> = ["DIRECT", "REJECT", "REJECT-DROP", CoreDefaults.selectGroup, CoreDefaults.autoGroup]
    for group in profile.groups {
        // Members are built-ins or profile groups here; node names only appear in imported configurations.
        for member in group.members {
            XCTAssertTrue(builtIn.contains(member) || groupNames.contains(member), "\(group.name): unknown member \(member)", file: file, line: line)
            XCTAssertNotEqual(member, group.name, "\(group.name) contains itself", file: file, line: line)
        }
        if let initial = group.initial {
            XCTAssertTrue(group.members.contains(initial), "\(group.name) initial not a member", file: file, line: line)
        }
        // A select group takes no name filter, except the match-all one of a service group (NF1: it holds every node).
        if group.type == .select { XCTAssertTrue(group.filter == nil || group.filter == RoutingProfile.allNodesFilter, file: file, line: line) }
        if let filter = group.filter {
            XCTAssertNotNil(try? NSRegularExpression(pattern: filter), "\(group.name) filter does not compile", file: file, line: line)
        }
    }
    let ruleLines = rules.split(separator: "\n").filter { !$0.hasPrefix("#") }.map(String.init)
    XCTAssertTrue(ruleLines.last?.hasPrefix("MATCH,") == true, "last rule must be MATCH", file: file, line: line)
    for rule in ruleLines {
        let parts = rule.split(separator: ",").map(String.init)
        let target = parts[0] == "MATCH" ? parts[1] : parts[2]
        XCTAssertTrue(builtIn.contains(target) || groupNames.contains(target), "rule target \(target) in \(rule)", file: file, line: line)
        if parts[0] == "RULE-SET" {
            XCTAssertTrue(setNames.contains(parts[1]), "unknown rule set \(parts[1])", file: file, line: line)
        }
    }
    for set in profile.ruleSets {
        let url = URL(string: set.url)
        XCTAssertTrue(url?.scheme == "https", "rule set URL \(set.name)", file: file, line: line)
        XCTAssertGreaterThan(set.interval, 0, file: file, line: line)
    }
}
