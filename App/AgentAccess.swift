import AppKit
import os

/// Lets an agent ask Rabbo what it is doing (AG1, `docs/specs/AG1-agent-access.md`): owns the socket `rabbo` talks to, writes the
/// signpost `AGENTS.md`, and answers the read commands from the same stores the window shows. Whatever changes a setting goes through
/// `AgentChanges`, which takes it back unless it is kept.
@MainActor
final class AgentAccess {
    private let controller: ProxyController
    private let flows: FlowStore
    private let nodes: NodeStore
    private let problems: ProblemCenter
    private let changes: AgentChanges
    private var server: AgentServer?
    private var terminateObserver: NSObjectProtocol?
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "agent")

    /// How long `status` waits for the extension's own word before it answers with the last one.
    private static let statusTimeout: Duration = .seconds(3)

    init(controller: ProxyController, flows: FlowStore, nodes: NodeStore, problems: ProblemCenter, changes: AgentChanges) {
        self.controller = controller
        self.flows = flows
        self.nodes = nodes
        self.problems = problems
        self.changes = changes
    }

    /// A change the last run left behind is taken back as soon as the stored configuration is read and the extension has said whether
    /// the core runs: an edit before that would be stored and never reach the core that still has the change.
    private func recover() async {
        while !controller.isConfigurationLoaded || controller.configurationLoadError != nil { try? await Task.sleep(for: .milliseconds(200)) }
        for _ in 0..<150 {
            let isKnown = controller.isFixture || controller.extensionState != .checking && (!controller.isRunning || controller.runtimeStatus != nil)
            if isKnown, !controller.isRoutingOn || controller.isCoreServing { break }
            try? await Task.sleep(for: .milliseconds(200))
        }
        await changes.recover()
    }

    /// A fixture listens only where `--agent-socket` says, and never on the owner's own socket.
    private static var socketPath: String? {
        guard LaunchOptions.isFixture else { return AgentSocket.defaultPath() }
        return LaunchOptions.agentSocket.flatMap { $0 == AgentSocket.defaultPath() ? nil : $0 }
    }

    func start() {
        Task { await recover() }
        guard server == nil, let path = Self.socketPath else { return }
        if let directory = AgentSignpost.directory(forSocket: path) {
            do {
                try AgentSignpost.update(in: directory, bundlePath: Bundle.main.bundlePath)
            } catch {
                logger.error("agent: AGENTS.md could not be written (\((error as NSError).code, privacy: .public))")
            }
        }
        let server = AgentServer(path: path) { [weak self] query in
            await self?.answer(query) ?? .failure(Self.notLoaded)
        }
        do {
            try server.start()
        } catch {
            // Another instance that answers there keeps it; the window works either way.
            logger.error("agent: not listening (\(String(describing: error), privacy: .public))")
            return
        }
        self.server = server
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: .main
        ) { _ in server.stop() }
    }

    // MARK: Answers

    private nonisolated static let notLoaded = AgentFailure(code: .notRunning, message: "Rabbo 正在启动，配置还没读完", hint: "过几秒再试")
    private static let noAnswer = AgentFailure(code: .noResponse, message: "内核没有回答", hint: "运行 rabbo status 查看状态")

    private func answer(_ query: AgentQuery) async -> AgentResponse {
        do { return .success(try await data(for: query)) } catch { return .failure(error) }
    }

    private func data(for query: AgentQuery) async throws(AgentFailure) -> AgentJSON {
        // Defaults stand in until the stored configuration is read: an answer made from them would be wrong, not incomplete.
        guard controller.isConfigurationLoaded else { throw Self.notLoaded }
        if let error = controller.configurationLoadError {
            throw AgentFailure(code: .notRunning, message: AgentText.clean(error), hint: "在 Rabbo 里处理后再试")
        }
        switch query {
        case .status: return await status()
        case .nodes:
            let isLive = await refreshNodes()
            return AgentAnswers.nodes(nodeList(), isLive: isLive, names: names)
        case .groups:
            let isLive = await refreshNodes()
            return AgentAnswers.groups(isLive ? nodes.groups : nodes.remembered, isLive: isLive, names: names)
        case .rules: return await rules()
        case .subs:
            return AgentAnswers.subscriptions(controller.subscriptions, states: controller.subscriptionStates) { controller.subscriptionSourceHost(of: $0) }
        case .apps: return AgentAnswers.apps(controller.configuration.policies, names: names)
        case let .connections(app, host, limit): return try await connections(app: app, host: host, limit: limit)
        case let .log(limit): return AgentAnswers.log(controller.sessionEvents.records, limit: limit)
        case let .test(name): return try await test(name)
        case let .why(target, app, udp): return try await why(target, app: app, udp: udp)
        case let .write(write, options): return try await change(write, options)
        case let .keep(id, verify):
            for host in verify { _ = try AgentTarget(host) }
            return try await changes.keep(id, verify: verify)
        case let .revert(id): return try await revert(id)
        case let .refreshSubscription(query): return try await refreshSubscription(query)
        case let .refreshRuleSet(name): return try await refreshRuleSet(name)
        }
    }

    // MARK: Changes

    private func edits() async -> AgentEdits {
        let isLive = await refreshNodes()
        await flows.refresh()
        let selectable = (isLive ? nodes.groups : nodes.remembered).filter(\.kind.isManual).map { ($0.name, $0.rows.map(\.name)) }
        return AgentEdits(configuration: controller.configuration, selectable: Dictionary(selectable, uniquingKeysWith: { first, _ in first }), names: names, apps: apps()) { [controller] in
            await controller.probeRuleSet(url: $0, behavior: $1, format: $2)
        }
    }

    private func change(_ write: AgentWrite, _ options: AgentWriteOptions) async throws(AgentFailure) -> AgentJSON {
        let edits = await edits()
        var proposal: AgentProposal
        if case let .undo(id) = write { proposal = try await changes.undoing(id, caller: nil) } else { proposal = try edits.proposal(for: write) }
        // Reading an unknown rule set goes through the core.
        if proposal.prepare != nil, !options.isDryRun { try requireCore() }
        proposal.caller = AgentServer.caller
        return try await changes.submit(proposal, options: .init(isDryRun: options.isDryRun, window: TimeInterval(options.window), waits: options.waits), names: edits.names)
    }

    private func revert(_ id: String) async throws(AgentFailure) -> AgentJSON {
        if changes.active?.id != id, changes.asking?.id != id {
            switch changes.outcome(of: id) {
            case .reverted?: return ["change": .string(id), "state": "reverted", "conflicts": .array([])]
            case nil where !changes.canUndo(id): throw AgentFailure(code: .notFound, message: "没有这项改动", hint: "运行 rabbo status 查看待保留的改动")
            case .declined?: throw AgentFailure(code: .declined, message: "用户没有同意，没有改动", hint: nil, change: id)
            default: throw AgentFailure(code: .conflict, message: "这项改动已经保留", hint: "用 rabbo undo \(id)", change: id)
            }
        }
        let conflicts = try await changes.revert(id).get()
        return ["change": .string(id), "state": "reverted", "conflicts": .strings(conflicts.map(\.rawValue))]
    }

    private func refreshSubscription(_ query: String) async throws(AgentFailure) -> AgentJSON {
        try requireCore()
        let found = try await edits().subscription(query)
        if let message = await controller.refreshSubscription(found.id) {
            throw AgentFailure(code: .noResponse, message: AgentText.clean(message), hint: "稍后再试")
        }
        return AgentAnswers.subscriptions([found], states: controller.subscriptionStates) { controller.subscriptionSourceHost(of: $0) }
    }

    private func refreshRuleSet(_ name: String) async throws(AgentFailure) -> AgentJSON {
        try requireCore()
        guard controller.configuration.profile?.ruleSets.contains(where: { $0.name == name }) == true else {
            throw AgentFailure(code: .notFound, message: "没有这个规则集", hint: "运行 rabbo rules 查看")
        }
        do { try await controller.controllerAPI.updateRuleProvider(name: name) } catch {
            throw AgentFailure(code: .noResponse, message: "规则集没有更新", hint: "稍后再试")
        }
        return ["name": .string(AgentText.clean(name)), "updated": true]
    }

    private func status() async -> AgentJSON {
        await refreshStatus()
        let isLive = await refreshNodes()
        problems.refresh()
        let runtime = controller.runtimeStatus
        let names = names
        let answer = AgentAnswers.status(.init(
            isOn: controller.isRoutingOn, phase: controller.runPhase,
            // The sample has no extension to ask; `isCoreRunning` stands in for its word.
            coreRunning: runtime?.coreRunning ?? (controller.isFixture ? controller.isCoreRunning : nil),
            coreStarting: runtime?.coreStarting == true, coreError: runtime?.coreError,
            mode: controller.outboundMode, network: runtime?.network, enhancedMode: controller.enhancedModeOn,
            exit: .resolve(mode: controller.outboundMode, rules: controller.configuration.runtimeCopy.rules, names: names,
                           live: isLive ? nodes.groups : nil),
            problems: problems.problems, today: controller.todayTrafficShown), names: names)
        guard case let .object(members) = answer else { return answer }
        return .object(members + [.init(key: "change", value: changes.waiting ?? .null)])
    }

    /// With no window open the extension is asked only once a minute, so an answer about now asks it again. One that does not reply
    /// must not hold the command for the exchange's full timeout.
    private func refreshStatus() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            var waiting: CheckedContinuation<Void, Never>? = continuation
            func finish() { waiting?.resume(); waiting = nil }
            Task { await controller.refreshStatus(); finish() }
            Task { try? await Task.sleep(for: Self.statusTimeout); finish() }
        }
    }

    /// Only a view on screen polls the groups. Returns whether they are the running core's own.
    private func refreshNodes() async -> Bool {
        nodes.setProfile(controller.configuration.profile)
        nodes.setKnownNodes(controller.knownNodes)
        guard controller.isCoreServing else { return false }
        await nodes.refresh(api: controller.controllerAPI)
        return nodes.loadError == nil
    }

    private func nodeList() -> [AgentAnswers.Node] {
        func node(_ name: String, type: String, source: String?) -> AgentAnswers.Node {
            .init(name: name, type: type, source: source, delay: nodes.delay(of: name), measuredAt: nodes.lastMeasuredAt(for: name),
                  isOutdated: nodes.delayOutdatedAt(of: name) != nil, udp: nodes.supportsUDP(name))
        }
        return controller.nodeList.nodes.map { node($0.name, type: $0.protocolLabel, source: nil) }
            + controller.subscriptionSections.flatMap { section in section.nodes.map { node($0.id, type: $0.protocolLabel, source: section.name) } }
    }

    private var names: AgentNames {
        let groups = (nodes.groups + nodes.remembered).map(\.name) + (controller.configuration.profile?.groups.map(\.name) ?? [])
        return AgentNames(nodes: controller.nodeList.nodes.map(\.name) + controller.subscriptionSections.flatMap { $0.nodes.map(\.id) },
                          groups: groups + [CoreDefaults.selectGroup, CoreDefaults.autoGroup])
    }

    private func rules() async -> AgentJSON {
        let providers = controller.isCoreServing ? try? await controller.controllerAPI.ruleProviders() : nil
        return AgentAnswers.rules(RulesDocument(parsing: controller.configuration.rules), mode: controller.outboundMode,
                                  providers: providers?.providers ?? [:], errors: controller.ruleSetErrors,
                                  profile: controller.configuration.profile, names: names)
    }

    /// The commands that ask the running core. The command line never switches Rabbo on.
    private func requireCore() throws(AgentFailure) {
        guard !controller.isCoreServing else { return }
        guard controller.isRoutingOn else {
            throw AgentFailure(code: .notRunning, message: "Rabbo 已停止", hint: "需要用户在 Rabbo 里打开")
        }
        throw AgentFailure(code: .notRunning, message: "内核未运行", hint: "运行 rabbo status 查看原因")
    }

    private func apps() -> AgentApps { AgentApps(policies: controller.configuration.policies, recent: flows.apps.map(\.identity)) }

    private func connections(app: String?, host: String?, limit: Int) async throws(AgentFailure) -> AgentJSON {
        try requireCore()
        await flows.refresh()
        let apps = apps()
        var wanted: AgentApps.Match?
        if let app { wanted = try apps.find(app) }
        guard let response = try? await controller.controllerAPI.connections() else { throw Self.noAnswer }
        var joined = AgentAnswers.join(response.connections, flows: flows.connectionEntries(matching: { _ in true }))
        if let wanted { joined = joined.filter { apps.owns(wanted, identity: $0.app, process: $0.entry.metadata.process) } }
        return AgentAnswers.connections(joined, host: host, limit: limit, names: names)
    }

    private func test(_ query: String) async throws(AgentFailure) -> AgentJSON {
        try requireCore()
        guard await refreshNodes() else { throw Self.noAnswer }
        let names = names
        let (name, leaf, isGroup): (String, String?, Bool) = switch try names.find(query) {
        case let .node(name): (name, name, false)
        case let .group(name): (name, nodes.groups.first { $0.name == name }?.currentNode, true)
        }
        // A group on DIRECT, or without a member, has no node to measure; neither has a node the core cannot use.
        var delay = DelayState.unknown
        if let leaf, !AgentNames.isBuiltin(leaf) {
            if case .unsupported = nodes.delay(of: leaf) {} else {
                guard let result = try? await controller.controllerAPI.delay(of: leaf) else { throw Self.noAnswer }
                delay = result.state
            }
        }
        return AgentAnswers.test(name: name, leaf: leaf, isGroup: isGroup, delay: delay, names: names)
    }

    private func why(_ text: String, app: String?, udp: Bool) async throws(AgentFailure) -> AgentJSON {
        let target = try AgentTarget(text)
        try requireCore()
        var match: AgentApps.Match?
        if let app {
            await flows.refresh()
            let found = try apps().find(app)
            guard found.identity != nil else {
                throw AgentFailure(code: .notFound, message: "「\(found.name)」按路径匹配，还没有见过它的程序", hint: "先运行一次这个程序，再用它的可执行文件路径查询")
            }
            match = found
        }
        let request = RoutePreviewRequest(host: target.host, port: target.port, network: udp ? "udp" : "tcp",
                                          identity: PreviewApps.requestIdentity(match?.identity))
        var route: RoutePreviewResult?
        var steps: [DiagnosisStep]?
        if !udp, let diagnosis = await controller.diagnose(request) { (route, steps) = (diagnosis.preview, diagnosis.steps) }
        // The route alone is still worth having when the walk along it got no answer.
        if route == nil { route = await controller.previewRoute(request) }
        guard let route else { throw AgentFailure(code: .noResponse, message: "系统扩展没有回答", hint: "运行 rabbo status 查看状态") }
        _ = await refreshNodes()
        return AgentAnswers.why(target, udp: udp, app: match?.name, route: route, steps: steps, names: names)
    }
}
