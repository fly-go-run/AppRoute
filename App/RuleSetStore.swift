import Foundation

/// State of the 规则集 section: the entries and update times the core reports for its rule sets, and the 立即更新规则集
/// action. Talks to the core only through `ControllerAPI`, and only while the page asks it to (`poll`).
@MainActor
final class RuleSetStore: ObservableObject {
    @Published private(set) var providers: [String: RuleProvidersResponse.Provider] = [:]
    @Published private(set) var isUpdating = false

    private static let pollInterval: Duration = .seconds(3)
    private static let updateConcurrency = 4

    func poll(api: any ControllerAPI) async {
        while !Task.isCancelled {
            await refresh(api: api)
            try? await Task.sleep(for: Self.pollInterval)
        }
    }

    func refresh(api: any ControllerAPI) async {
        guard let response = try? await api.ruleProviders() else { return }
        if providers != response.providers { providers = response.providers }
    }

    func clear() {
        if !providers.isEmpty { providers = [:] }
    }

    /// Downloads every given set again, a few at a time, then re-reads the list.
    func updateAll(_ names: [String], api: any ControllerAPI) async {
        guard !isUpdating else { return }
        isUpdating = true
        // A set that fails keeps its last data; the reason shows on its row from the extension's status.
        await Bounded.forEach(names, limit: Self.updateConcurrency) { name in
            try? await api.updateRuleProvider(name: name)
        }
        await refresh(api: api)
        isUpdating = false
    }
}
