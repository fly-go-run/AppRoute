import Foundation

/// A test controller supplies its own proxy response. Stateful tests override the operations they observe.
protocol TestController: ControllerAPI {}

extension TestController {
    func select(group: String, node: String) async throws {}
    func delay(of node: String) async throws -> DelayResult { .milliseconds(50) }
    func connections() async throws -> ConnectionsResponse { .init(connections: []) }
    func ruleProviders() async throws -> RuleProvidersResponse { .init(providers: [:]) }
    func updateRuleProvider(name: String) async throws {}
}

struct ProxyFixture: TestController {
    let response: ProxiesResponse
    var selectionError: URLError? = nil

    func proxies() async throws -> ProxiesResponse { response }
    func select(group: String, node: String) async throws {
        if let selectionError { throw selectionError }
    }
}

final class RecordingHandle: LiveFlowHandle, @unchecked Sendable {
    private let lock = NSLock()
    private var kinds: [FlowCloseKind] = []

    func terminate(_ kind: FlowCloseKind) { lock.withLock { kinds.append(kind) } }
    var terminated: [FlowCloseKind] { lock.withLock { kinds } }
}

final class MemorySecrets: SecretStore {
    struct Locked: Error {}
    var value: String?
    var readFails = false

    func read() throws -> String? {
        if readFails { throw Locked() }
        return value
    }

    func write(_ value: String?) throws { self.value = value }
}
