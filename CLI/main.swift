import AppKit
import os

// `rabbo` (AG1, docs/specs/AG1-agent-access.md): reads the arguments, asks the app, prints the answer. The app decides everything else,
// and this process never reads the configuration or the controller secret.

let arguments = Array(CommandLine.arguments.dropFirst())
let bundle = Bundle.main.executableURL.flatMap(AgentBundle.init(executable:))

func finish(_ reply: AgentReply, command: String, isText: Bool) -> Never {
    print(isText ? AgentTextOutput.render(reply.json, command: command) : reply.line)
    exit(AgentExit.status(for: reply.json))
}

func isAppRunning(_ bundle: AgentBundle) -> Bool {
    guard let identifier = bundle.identifier else { return false }
    return !NSRunningApplication.runningApplications(withBundleIdentifier: identifier).isEmpty
}

/// Menu bar only: nothing is activated and the app opens no window (`LoginLaunch`).
func launch(_ bundle: AgentBundle) -> Bool {
    FileHandle.standardError.write(Data("正在启动 Rabbo…\n".utf8))
    let configuration = NSWorkspace.OpenConfiguration()
    configuration.activates = false
    configuration.addsToRecentItems = false
    configuration.arguments = [AgentLaunch.flag]
    let done = DispatchSemaphore(value: 0)
    let opened = OSAllocatedUnfairLock(initialState: false)
    NSWorkspace.shared.openApplication(at: bundle.url, configuration: configuration) { app, _ in
        opened.withLock { $0 = app != nil }
        done.signal()
    }
    _ = done.wait(timeout: .now() + AgentStarter.limit)
    return opened.withLock { $0 }
}

do {
    let line = try AgentCommandLine(arguments, input: AgentInput.read)
    switch line.action {
    case .guide:
        guard let bundle, let guide = try? String(contentsOf: bundle.guideURL, encoding: .utf8) else {
            throw AgentFailure(code: .notFound, message: "找不到说明", hint: "使用 Rabbo.app 里的 rabbo")
        }
        print(guide, terminator: "")
    case .help: finish(AgentReply(.success(AgentHelp.json)), command: "help", isText: line.isText)
    case .version: finish(AgentReply(.success(AgentBundle.version(bundle))), command: "version", isText: line.isText)
    case let .ask(request):
        let override = ProcessInfo.processInfo.environment["RABBO_SOCKET"].flatMap { $0.isEmpty ? nil : $0 }
        let path = override ?? AgentSocket.defaultPath()
        let starter = AgentStarter(ask: { AgentClient.ask($0, at: path, timeout: AgentClient.timeout(for: $0)) }, isRunning: { bundle.map(isAppRunning) ?? false },
                                   launch: { bundle.map(launch) ?? false })
        finish(try starter.run(request, canLaunch: override == nil && bundle != nil).get(), command: request.command, isText: line.isText)
    }
} catch {
    let failure = error as? AgentFailure ?? AgentClient.notRunning
    finish(AgentReply(.failure(failure)), command: "", isText: AgentCommandLine.wantsText(arguments))
}
