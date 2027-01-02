import AppKit
import os

/// Lets an agent ask Rabbo what it is doing (AG1, `docs/specs/AG1-agent-access.md`): owns the socket `rabbo` talks to, writes the
/// signpost `AGENTS.md`, and answers the read commands from the same stores the window shows. Nothing here changes a setting.
@MainActor
final class AgentAccess {
    private let controller: ProxyController
    private let flows: FlowStore
    private let nodes: NodeStore
    private let problems: ProblemCenter
    private var server: AgentServer?
    private var terminateObserver: NSObjectProtocol?
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "agent")

    /// How long `status` waits for the extension's own word before it answers with the last one.
    private static let statusTimeout: Duration = .seconds(3)

    init(controller: ProxyController, flows: FlowStore, nodes: NodeStore, problems: ProblemCenter) {
        self.controller = controller
        self.flows = flows
        self.nodes = nodes
        self.problems = problems
    }

    /// A fixture listens only where `--agent-socket` says, and never on the owner's own socket.
    private static var socketPath: String? {
        guard LaunchOptions.isFixture else { return AgentSocket.defaultPath() }
        return LaunchOptions.agentSocket.flatMap { $0 == AgentSocket.defaultPath() ? nil : $0 }
    }

    func start() {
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
        }
    }

    private func status() async -> AgentJSON {
        await refreshStatus()
        let isLive = await refreshNodes()
        problems.refresh()
        let runtime = controller.runtimeStatus
        return AgentAnswers.status(.init(
            isOn: controller.isRoutingOn, phase: controller.runPhase,
            // The sample has no extension to ask; `isCoreRunning` stands in for its word.
            coreRunning: runtime?.coreRunning ?? (controller.isFixture ? controller.isCoreRunning : nil),
            coreStarting: runtime?.coreStarting == true, coreError: runtime?.coreError,
            mode: controller.outboundMode, network: runtime?.network, enhancedMode: controller.enhancedModeOn,
            exitNode: isLive ? nodes.groups.first { $0.name == CoreDefaults.selectGroup }?.currentNode : nil,
            problems: problems.problems, today: controller.todayTrafficShown), names: names)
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
        throw AgentFailure(code: .notRunning, message: RoutingStatus.coreDownTitle, hint: "运行 rabbo status 查看原因")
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
