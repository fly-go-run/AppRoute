import XCTest

/// AG1, 第 1.1 步: links outside the bundle. Everything happens in a home folder of its own.
final class AgentLinksTests: XCTestCase {
    private var home = ""
    private var links: AgentLinks { AgentLinks(home: home, bundlePath: "/Applications/Rabbo.app", sharedFolder: home + "/shared", homebrewFolder: home + "/brew") }
    private let files = FileManager.default

    override func setUpWithError() throws {
        home = files.temporaryDirectory.appendingPathComponent("links-" + UUID().uuidString).path
        try files.createDirectory(atPath: home, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? files.removeItem(atPath: home) }

    private func folder(_ name: String) throws { try files.createDirectory(atPath: home + "/" + name, withIntermediateDirectories: true) }
    private func target(_ name: String) -> String? { try? files.destinationOfSymbolicLink(atPath: home + "/" + name) }

    func testTheCommandGoesWhereNoPasswordIsNeededOnlyIfTheShellLooksThere() throws {
        XCTAssertEqual(links.commandFolder(searchPath: [home + "/.local/bin"]), home + "/shared", "the folder does not exist")
        try folder(".local/bin")
        XCTAssertEqual(links.commandFolder(searchPath: ["/usr/bin"]), home + "/shared")
        XCTAssertEqual(links.commandFolder(searchPath: ["/usr/bin", home + "/.local/bin"]), home + "/.local/bin")
    }

    func testTheCommandIsLinkedAndRemoved() throws {
        try folder(".local/bin")
        try links.linkCommand(in: links.userFolder)
        try links.linkCommand(in: links.userFolder)
        XCTAssertEqual(target(".local/bin/rabbo"), "/Applications/Rabbo.app/Contents/Helpers/rabbo")
        XCTAssertEqual(links.commandFolders, [links.userFolder])
        try links.unlinkCommand(in: links.userFolder)
        XCTAssertNil(target(".local/bin/rabbo"))
        XCTAssertEqual(links.commandFolders, [])
    }

    func testWhatIsNotOursIsNeverTouched() throws {
        try folder(".local/bin")
        let path = home + "/.local/bin/rabbo"
        try Data("mine".utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertThrowsError(try links.linkCommand(in: links.userFolder)) { XCTAssertEqual($0 as? AgentLinks.Failure, .occupied(path)) }
        try links.unlinkCommand(in: links.userFolder)
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "mine")
        // A dangling link of somebody else's is not an empty place either.
        try files.removeItem(atPath: path)
        try files.createSymbolicLink(atPath: path, withDestinationPath: "/nowhere/rabbo")
        XCTAssertThrowsError(try links.linkCommand(in: links.userFolder))
        try links.unlinkCommand(in: links.userFolder)
        XCTAssertEqual(target(".local/bin/rabbo"), "/nowhere/rabbo")
    }

    func testAFolderOnlyAnAdministratorMayChange() throws {
        try folder("shared")
        try files.setAttributes([.posixPermissions: 0o555], ofItemAtPath: home + "/shared")
        defer { try? files.setAttributes([.posixPermissions: 0o755], ofItemAtPath: home + "/shared") }
        XCTAssertThrowsError(try links.linkCommand(in: links.sharedFolder)) { XCTAssertEqual($0 as? AgentLinks.Failure, .needsAdministrator) }
    }

    func testHomebrewKeepsItsOwnLink() throws {
        try folder("brew")
        try files.createSymbolicLink(atPath: home + "/brew/rabbo", withDestinationPath: links.command)
        XCTAssertTrue(links.isCommandFromHomebrew)
        XCTAssertEqual(links.commandFolders, [])
    }

    func testTheSkillGoesOnlyToAgentsThatAreThere() throws {
        XCTAssertEqual(links.skillFolders, [])
        try folder(".claude")
        try links.linkSkill()
        XCTAssertEqual(target(".claude/skills/rabbo"), "/Applications/Rabbo.app/Contents/Resources/skills/rabbo")
        XCTAssertFalse(files.fileExists(atPath: home + "/.agents"))
        try folder(".codex")
        try links.linkSkill()
        XCTAssertEqual(target(".agents/skills/rabbo"), links.skill)
        XCTAssertTrue(links.isSkillLinked)
        try links.unlinkSkill()
        XCTAssertFalse(links.isSkillLinked)
        XCTAssertTrue(files.fileExists(atPath: home + "/.claude/skills"))
    }

    func testATakenSkillNameLinksNothing() throws {
        try folder(".agents/skills")
        try folder(".claude/skills/rabbo")
        XCTAssertThrowsError(try links.linkSkill()) { XCTAssertEqual($0 as? AgentLinks.Failure, .occupied(home + "/.claude/skills/rabbo")) }
        XCTAssertNil(target(".agents/skills/rabbo"))
        try links.unlinkSkill()
        XCTAssertTrue(files.fileExists(atPath: home + "/.claude/skills/rabbo"))
    }

    func testLinksFollowAMovedAppOnly() throws {
        try folder(".local/bin")
        let gone = home + "/old/Rabbo.app/Contents/Helpers/rabbo"
        try files.createSymbolicLink(atPath: home + "/.local/bin/rabbo", withDestinationPath: gone)
        var copy = links
        copy.bundlePath = home + "/build/Rabbo.app"
        copy.repair()
        XCTAssertEqual(target(".local/bin/rabbo"), gone, "a copy outside Applications changes nothing")
        try folder("old/Rabbo.app/Contents/Helpers/rabbo")
        links.repair()
        XCTAssertEqual(target(".local/bin/rabbo"), gone, "the other copy is still there")
        try files.removeItem(atPath: home + "/old")
        links.repair()
        XCTAssertEqual(target(".local/bin/rabbo"), links.command)
    }

    func testSearchPathIgnoresWhatStartUpFilesPrint() {
        XCTAssertEqual(AgentLinks.searchPath(inEnvironment: "Welcome\nMANPATH=/x\nPATH=/a:/b c\nHOME=/h\n"), ["/a", "/b c"])
        XCTAssertEqual(AgentLinks.searchPath(inEnvironment: "nothing"), [])
    }

    /// The same arguments that run as root, run here without it.
    func testAdministratorCommand() throws {
        var odd = links
        odd.sharedFolder = home + "/it's a $HOME"
        func run(link: Bool) throws {
            let process = Process()
            let pipe = Pipe()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.arguments = odd.administratorArguments(link: link)
            process.standardOutput = pipe
            try process.run()
            process.waitUntilExit()
            try odd.administratorResult(String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
        }
        try run(link: true)
        try run(link: true)
        XCTAssertEqual(target("it's a $HOME/rabbo"), links.command)
        try run(link: false)
        XCTAssertNil(target("it's a $HOME/rabbo"))
        try run(link: false)
        let path = odd.sharedFolder + "/rabbo"
        try Data("mine".utf8).write(to: URL(fileURLWithPath: path))
        for link in [true, false] {
            XCTAssertThrowsError(try run(link: link)) { XCTAssertEqual($0 as? AgentLinks.Failure, .occupied(path)) }
        }
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "mine")
        XCTAssertThrowsError(try odd.administratorResult(""))
    }
}
