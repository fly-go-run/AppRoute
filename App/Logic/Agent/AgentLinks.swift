import Foundation

/// The links the owner may have outside the app bundle (AG1, 第 1.1 步): `rabbo` in a folder on the `PATH`, and the skill in the
/// agents' own folders. The file system is the state: what is linked is on. Only links that lead into an Rabbo.app are ever replaced
/// or removed; anything else with the same name belongs to somebody else.
struct AgentLinks: Sendable {
    enum Failure: Error, Equatable {
        /// Something that is not ours has the name.
        case occupied(String)
        /// Only an administrator may write there.
        case needsAdministrator
        case system(String)
    }

    enum Entry: Equatable {
        case none
        /// A link into an Rabbo.app; the destination as written.
        case ours(String)
        case other
    }

    static let commandSuffix = "/Rabbo.app/Contents/Helpers/rabbo"
    static let skillSuffix = "/Rabbo.app/Contents/Resources/skills/rabbo"

    var home: String
    var bundlePath: String
    /// `/usr/local/bin` is on every Mac's `PATH`, but only an administrator may write there.
    var sharedFolder = "/usr/local/bin"
    var homebrewFolder = "/opt/homebrew/bin"

    var command: String { bundlePath + "/Contents/Helpers/rabbo" }
    var skill: String { bundlePath + "/Contents/Resources/skills/rabbo" }
    var userFolder: String { home + "/.local/bin" }

    /// A copy in a build folder or on the disk image must not become what the terminal and the agents use.
    var isInstalled: Bool { ["/Applications/Rabbo.app", home + "/Applications/Rabbo.app"].contains(bundlePath) }

    static func entry(at path: String, suffix: String) -> Entry {
        if let target = try? FileManager.default.destinationOfSymbolicLink(atPath: path) { return target.hasSuffix(suffix) ? .ours(target) : .other }
        return FileManager.default.fileExists(atPath: path) ? .other : .none
    }

    // MARK: The command

    private func commandPath(in folder: String) -> String { folder + "/rabbo" }

    /// Folders that hold our link.
    var commandFolders: [String] {
        [userFolder, sharedFolder].filter { if case .ours = Self.entry(at: commandPath(in: $0), suffix: Self.commandSuffix) { true } else { false } }
    }

    /// Homebrew made its own link and removes it again itself.
    var isCommandFromHomebrew: Bool {
        if case .ours = Self.entry(at: commandPath(in: homebrewFolder), suffix: Self.commandSuffix) { true } else { false }
    }

    /// Without a password where the owner's shell already looks in `~/.local/bin`, else the folder every shell looks in.
    func commandFolder(searchPath: [String]) -> String {
        searchPath.contains(userFolder) && FileManager.default.isWritableFile(atPath: userFolder) ? userFolder : sharedFolder
    }

    func linkCommand(in folder: String) throws(Failure) { try link(commandPath(in: folder), to: command, suffix: Self.commandSuffix) }

    func unlinkCommand(in folder: String) throws(Failure) { try unlink(commandPath(in: folder), suffix: Self.commandSuffix) }

    // MARK: The skill

    /// `~/.agents/skills` is read by Codex and Antigravity, `~/.claude/skills` by Claude. Only for agents that are there.
    var skillFolders: [String] {
        func has(_ name: String) -> Bool {
            var isFolder: ObjCBool = false
            return FileManager.default.fileExists(atPath: home + "/" + name, isDirectory: &isFolder) && isFolder.boolValue
        }
        return ([".agents", ".codex", ".gemini"].contains(where: has) ? [home + "/.agents/skills"] : [])
            + (has(".claude") ? [home + "/.claude/skills"] : [])
    }

    private var allSkillPaths: [String] { [home + "/.agents/skills/rabbo", home + "/.claude/skills/rabbo"] }

    var isSkillLinked: Bool {
        allSkillPaths.contains { if case .ours = Self.entry(at: $0, suffix: Self.skillSuffix) { true } else { false } }
    }

    /// Every folder or none: a taken name is found before the first link is made.
    func linkSkill() throws(Failure) {
        let paths = skillFolders.map { $0 + "/rabbo" }
        for path in paths where Self.entry(at: path, suffix: Self.skillSuffix) == .other { throw .occupied(path) }
        for path in paths { try link(path, to: skill, suffix: Self.skillSuffix) }
    }

    func unlinkSkill() throws(Failure) {
        for path in allSkillPaths { try unlink(path, suffix: Self.skillSuffix) }
    }

    // MARK: Both

    /// Links that lead to a copy of the app that is gone (it was moved) follow this one.
    func repair() {
        guard isInstalled else { return }
        let links = [(commandPath(in: userFolder), command, Self.commandSuffix)] + allSkillPaths.map { ($0, skill, Self.skillSuffix) }
        for (path, target, suffix) in links {
            guard case let .ours(old) = Self.entry(at: path, suffix: suffix), old != target, !FileManager.default.fileExists(atPath: old) else { continue }
            try? link(path, to: target, suffix: suffix)
        }
    }

    private func link(_ path: String, to target: String, suffix: String) throws(Failure) {
        let current = Self.entry(at: path, suffix: suffix)
        if current == .ours(target) { return }
        if current == .other { throw .occupied(path) }
        try run {
            let files = FileManager.default
            try files.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            if current != .none { try files.removeItem(atPath: path) }
            try files.createSymbolicLink(atPath: path, withDestinationPath: target)
        }
    }

    private func unlink(_ path: String, suffix: String) throws(Failure) {
        guard case .ours = Self.entry(at: path, suffix: suffix) else { return }
        try run { try FileManager.default.removeItem(atPath: path) }
    }

    private func run(_ body: () throws -> Void) throws(Failure) {
        do { try body() } catch let error as CocoaError where error.code == .fileWriteNoPermission {
            throw .needsAdministrator
        } catch { throw .system(error.localizedDescription) }
    }

    // MARK: As an administrator

    /// What `/bin/sh` runs for the shared folder. `$1` is link or unlink, `$2` the link, `$3` its target: the paths are arguments, never part
    /// of the script, and whose link it is is checked again as root. Prints one word, since the caller learns no exit status.
    static let administratorCommand = """
    if [ -L "$2" ]; then case "$(/usr/bin/readlink "$2")" in */Rabbo.app/Contents/Helpers/rabbo) /bin/rm "$2" ;; *) echo occupied; exit ;; esac; \
    elif [ -e "$2" ]; then echo occupied; exit; fi; \
    if [ "$1" = link ]; then /bin/mkdir -p "$(/usr/bin/dirname "$2")" && /bin/ln -s "$3" "$2"; fi && echo done
    """

    /// `-p`: the shell gets root as its effective user only, and without it gives that up at once.
    func administratorArguments(link: Bool) -> [String] {
        ["-p", "-c", Self.administratorCommand, "rabbo-link", link ? "link" : "unlink", commandPath(in: sharedFolder), command]
    }

    func administratorResult(_ output: String) throws(Failure) {
        switch output.trimmingCharacters(in: .whitespacesAndNewlines) {
        case "done": return
        case "occupied": throw .occupied(commandPath(in: sharedFolder))
        default: throw .system("无法修改 \(sharedFolder)")
        }
    }

    /// `PATH` out of what `env` prints in the owner's login shell; its start-up files may print lines of their own.
    static func searchPath(inEnvironment output: String) -> [String] {
        output.split(whereSeparator: \.isNewline).last { $0.hasPrefix("PATH=") }?.dropFirst(5).split(separator: ":").map(String.init) ?? []
    }
}
