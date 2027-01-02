import Foundation

/// The app, as the changes made by command see it (AG1): the one commit path, the running core and the event log.
@MainActor
final class AgentChangeBridge: AgentChangeHost {
    private let controller: ProxyController
    private let nodes: NodeStore

    init(controller: ProxyController, nodes: NodeStore) {
        self.controller = controller
        self.nodes = nodes
    }

    static func changes(controller: ProxyController, nodes: NodeStore) -> AgentChanges {
        let store: any AgentChangeStore = controller.isFixture ? AgentJournalMemory() : AgentJournalFile(
            url: SessionEvents.appEventsURL().deletingLastPathComponent().appendingPathComponent("agent-changes.json"),
            secrets: { KeychainSecretStore(service: AppIdentifiers.agentChangesKeychainService, account: $0) })
        return AgentChanges(host: AgentChangeBridge(controller: controller, nodes: nodes), store: store)
    }

    var configuration: ProxyConfiguration { controller.configuration }
    var isOn: Bool { controller.isRoutingOn }
    var isServing: Bool { controller.isCoreServing }

    func chosen() async -> [String: String] {
        if isServing, let live = try? await controller.controllerAPI.proxies() {
            return live.proxies.compactMapValues { PolicyGroupKind(type: $0.type)?.isManual == true ? $0.now : nil }
        }
        let remembered = nodes.remembered.filter(\.kind.isManual).compactMap { group in group.current.map { (group.name, $0) } }
        return Dictionary(remembered, uniquingKeysWith: { first, _ in first }).merging(configuration.pendingSelections) { $1 }
    }

    func commit(_ edit: @escaping (ProxyConfiguration) -> ProxyConfiguration?) async -> AgentCommit {
        var candidate: ProxyConfiguration?
        let message = await controller.commitEdit { current in
            candidate = edit(current)
            return candidate.map { .success($0) } ?? .failure(.unknown)
        }
        guard let message else { return .stored }
        if let candidate { return ConfigurationReplaceResult.holds(controller.configuration, candidate) ? .notApplied(message) : .refused(message) }
        // Either the edit had nothing to do, or it was never asked.
        return controller.canEditPolicies ? .abandoned : .refused(message)
    }

    func choose(_ member: String, in group: String) async -> String? {
        guard isServing else {
            _ = nodes.chooseRemembered(member, in: group)
            controller.setPendingSelection(group: group, member: member)
            return nil
        }
        do {
            try await controller.controllerAPI.select(group: group, node: member)
            await nodes.refresh(api: controller.controllerAPI)
            return nil
        } catch {
            return "切换失败：\(error.localizedDescription)"
        }
    }

    func preview(_ configuration: ProxyConfiguration, choosing: [String: String]) async -> Result<CandidatePreview, CandidateRefusal>? {
        await controller.previewCandidate(configuration, choosing: choosing)
    }

    func answers(_ exit: String) async -> Bool {
        guard let live = try? await controller.controllerAPI.proxies() else { return false }
        var (leaf, seen) = (exit, Set<String>())
        while let next = live.proxies[leaf]?.now, !next.isEmpty, seen.insert(leaf).inserted { leaf = next }
        if leaf == RoutingRules.direct { return true }
        guard live.proxies[leaf] != nil, leaf != RoutingRules.reject, let result = try? await controller.controllerAPI.delay(of: leaf) else { return false }
        if case .milliseconds = result.state { return true }
        return false
    }

    func verdict(on host: String) async -> AgentVerdict? {
        guard let target = try? AgentTarget(host) else { return nil }
        let request = RoutePreviewRequest(host: target.host, port: target.port, network: "tcp", identity: PreviewApps.requestIdentity(nil))
        guard let result = await controller.diagnose(request) else { return nil }
        return .of(route: result.preview, steps: result.steps)
    }

    func holdSync(_ held: Bool) { controller.cloud.hold(held, controller: controller) }

    func record(_ event: AgentChangeEvent) { controller.sessionEvents.record([AgentChangeAnswers.record(event)]) }
}
