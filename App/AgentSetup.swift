import AppKit

/// 设置 → 高级 → 命令行与 Agent (AG1, 第 1.1 步): the `rabbo` command for the terminal and the global skill.
@MainActor
final class AgentSetup: ObservableObject {
    @Published private(set) var isCommandOn = false
    @Published private(set) var isCommandFromHomebrew = false
    @Published private(set) var isSkillOn = false
    @Published private(set) var hasAgents = false
    /// Links `removeLinks` takes away.
    @Published private(set) var hasOwnLinks = false
    @Published private(set) var isWorking = false
    @Published private(set) var error: String?

    /// Set once the command was offered on its own, so that a link the owner removed stays removed.
    private static let offeredKey = "agentCommandOffered"

    private nonisolated static let links = AgentLinks(home: NSHomeDirectory(), bundlePath: Bundle.main.bundlePath)

    /// The command is on by default, but only where that takes no password and changes no file of the owner's: `~/.local/bin` must be
    /// on the `PATH` already. Asked once. Never for a fixture or a copy outside Applications.
    static func prepareAtLaunch(defaults: UserDefaults = .standard) {
        guard !LaunchOptions.isFixture, links.isInstalled else { return }
        let isOffered = defaults.bool(forKey: offeredKey)
        defaults.set(true, forKey: offeredKey)
        Task.detached(priority: .utility) {
            links.repair()
            guard !isOffered, !links.isCommandFromHomebrew, links.commandFolders.isEmpty,
                  FileManager.default.isWritableFile(atPath: links.userFolder) else { return }
            if links.commandFolder(searchPath: await searchPath()) == links.userFolder { try? links.linkCommand(in: links.userFolder) }
        }
    }

    func refresh() {
        // A review run shows the defaults of a new Mac and never reads the owner's folders.
        guard !LaunchOptions.isFixture else {
            (isCommandOn, hasAgents) = (true, true)
            return
        }
        let links = Self.links
        isCommandFromHomebrew = links.isCommandFromHomebrew
        isCommandOn = isCommandFromHomebrew || !links.commandFolders.isEmpty
        isSkillOn = links.isSkillLinked
        hasAgents = !links.skillFolders.isEmpty
        hasOwnLinks = isSkillOn || links.commandFolders.contains(links.userFolder)
    }

    func setCommand(_ on: Bool) {
        perform { links in
            if on {
                let folder = links.commandFolder(searchPath: await Self.searchPath())
                do { try links.linkCommand(in: folder) } catch AgentLinks.Failure.needsAdministrator where folder == links.sharedFolder {
                    try await Self.runAsAdministrator(links.administratorArguments(link: true))
                }
            } else {
                for folder in links.commandFolders {
                    do { try links.unlinkCommand(in: folder) } catch AgentLinks.Failure.needsAdministrator where folder == links.sharedFolder {
                        try await Self.runAsAdministrator(links.administratorArguments(link: false))
                    }
                }
            }
        }
    }

    func setSkill(_ on: Bool) {
        perform { links in if on { try links.linkSkill() } else { try links.unlinkSkill() } }
    }

    /// With the system extension goes what can go without a password.
    static func removeLinks() {
        guard !LaunchOptions.isFixture else { return }
        try? links.unlinkCommand(in: links.userFolder)
        try? links.unlinkSkill()
    }

    private func perform(_ change: @escaping @Sendable (AgentLinks) async throws -> Void) {
        guard !isWorking, !LaunchOptions.isFixture else { return }
        guard Self.links.isInstalled else {
            error = String(localized: "请先把 Rabbo 放进“应用程序”文件夹")
            return
        }
        isWorking = true
        error = nil
        Task {
            do { try await Task.detached { try await change(Self.links) }.value } catch { self.error = Self.text(for: error) }
            isWorking = false
            refresh()
        }
    }

    private static func text(for error: Error) -> String? {
        switch error as? AgentLinks.Failure {
        case let .occupied(path)?: String(localized: "\((path as NSString).abbreviatingWithTildeInPath) 已被占用，没有改动")
        case .needsAdministrator?: String(localized: "没有写入权限")
        case let .system(reason)?: reason
        case nil: error is CancellationError ? nil : error.localizedDescription
        }
    }

    // MARK: Processes

    /// The `PATH` of a new terminal window. The app's own is the system's short one.
    private nonisolated static func searchPath() async -> [String] {
        let shell = ProcessInfo.processInfo.environment["SHELL"].flatMap { $0.hasPrefix("/") ? $0 : nil } ?? "/bin/zsh"
        let output = await run(shell, ["-l", "-i", "-c", "/usr/bin/env"], timeout: 5)
        return AgentLinks.searchPath(inEnvironment: output)
    }

    private nonisolated static func runAsAdministrator(_ arguments: [String]) async throws {
        try links.administratorResult(try await AdministratorShell.run(arguments))
    }

    /// Output goes to a file: a background program started by the shell's own files may keep a pipe open for ever.
    private nonisolated static func run(_ tool: String, _ arguments: [String], timeout: TimeInterval) async -> String {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let files = FileManager.default
                let folder = files.temporaryDirectory.appendingPathComponent("rabbo-" + UUID().uuidString)
                defer { try? files.removeItem(at: folder) }
                let out = folder.appendingPathComponent("out")
                let process = Process()
                let done = DispatchSemaphore(value: 0)
                do {
                    try files.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                    try Data().write(to: out)
                    process.executableURL = URL(fileURLWithPath: tool)
                    process.arguments = arguments
                    process.standardInput = FileHandle.nullDevice
                    process.standardOutput = try FileHandle(forWritingTo: out)
                    process.standardError = FileHandle.nullDevice
                    process.terminationHandler = { _ in done.signal() }
                    try process.run()
                } catch {
                    return continuation.resume(returning: "")
                }
                if done.wait(timeout: .now() + timeout) == .timedOut {
                    // An interactive shell ignores SIGTERM.
                    kill(process.processIdentifier, SIGKILL)
                    done.wait()
                }
                continuation.resume(returning: (try? Data(contentsOf: out)).map { String(decoding: $0, as: UTF8.self) } ?? "")
            }
        }
    }
}
