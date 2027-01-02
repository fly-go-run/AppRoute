import Foundation
import Observation

/// What the add sheet shows for one tested row. `failed` carries the reason for the cell's `.help`.
enum NodeTestState: Equatable, Sendable {
    case testing
    case delay(Int)
    case timeout
    case failed(String)

    /// The shared delay cell draws it: orange for slow and 超时, grey otherwise (DS3).
    var delayState: DelayState {
        switch self {
        case .testing: return .testing
        case .delay(let ms): return .milliseconds(ms)
        case .timeout: return .timeout
        case .failed: return .failed
        }
    }

    /// The cell's tooltip: why it failed.
    var help: String? {
        switch self {
        case .testing, .delay: return nil
        case .timeout: return String(localized: "5 秒内没有响应")
        case .failed(let reason): return reason
        }
    }

    /// From the core's answer for one link.
    init(_ result: NodeTestResult) {
        if let ms = result.ms, ms > 0 {
            self = .delay(ms)
            return
        }
        switch result.failure {
        case "timeout"?: self = .timeout
        case "refused"?: self = .failed(String(localized: "无法连接服务器"))
        case "offline"?: self = .offline
        case "dns"?: self = .failed(String(localized: "无法解析服务器地址"))
        case "auth"?: self = .failed(String(localized: "认证失败"))
        case "handshake"?: self = .failed(String(localized: "握手失败"))
        case "invalid"?: self = .failed(String(localized: "链接无法用于测试"))
        default: self = .unknown
        }
    }

    static let offline = NodeTestState.failed(String(localized: "网络不可用"))
    static let unknown = NodeTestState.failed(String(localized: "无法完成测试"))

    /// The extension did not answer, or is an older one that does not know the message.
    static let unavailable = NodeTestState.failed(String(localized: "无法测试"))

    /// A failure the node itself is to blame for: the add sheet unchecks such rows after a run. A timeout is not one (a slow
    /// network is not a dead node), nor is a test that could not run or a network that was down.
    var isDefiniteFailure: Bool {
        guard case .failed = self else { return false }
        return self != .unavailable && self != .offline && self != .unknown
    }

    /// What VoiceOver reads for the cell: a spinner has no text, and 失败 alone hides the reason that sits in the tooltip.
    var accessibilityLabel: String? {
        switch self {
        case .testing: return String(localized: "测试中")
        case .failed(let reason): return String(localized: "失败，\(reason)")
        case .delay, .timeout: return nil
        }
    }
}

/// Runs the add sheet's tests: one link per request, at most `parallel` in flight, each answer reported as it arrives. The core
/// limits itself to the same number across all callers; this keeps the sheet showing progress row by row instead of waiting for
/// the slowest.
enum NodeTestRunner {
    static let parallel = 4

    /// `test` answers for one link (never throws: a failed exchange is a state). Stops starting new tests when the task is
    /// cancelled; tests already running are not waited for beyond their own answer.
    static func run(links: [String], limit: Int = parallel, test: @escaping @Sendable (String) async -> NodeTestState,
                    report: @MainActor @escaping (String, NodeTestState) -> Void) async {
        await withTaskGroup(of: (String, NodeTestState).self) { group in
            var next = 0
            func startNext() {
                guard next < links.count, !Task.isCancelled else { return }
                let link = links[next]
                next += 1
                group.addTask { (link, await test(link)) }
            }
            for _ in 0..<max(1, limit) { startNext() }
            while let (link, state) = await group.next() {
                if Task.isCancelled { continue }
                await report(link, state)
                startNext()
            }
        }
    }
}

/// The sheet's test results, keyed by the link (in memory only: the links are credentials and are neither logged nor stored). A row
/// whose link changed has no entry, so a result never stays on a node it was not measured for.
@MainActor @Observable
final class NodeTestSession {
    private(set) var states: [String: NodeTestState] = [:]
    private(set) var isRunning = false
    /// A test has been started in this sheet: the 延迟 column exists from then on, also after 取消 of a run.
    private(set) var hasResults = false
    @ObservationIgnored private var task: Task<Void, Never>?

    /// Tests `links` (duplicates once). A run in progress is replaced.
    func start(links: [String], test: @escaping @Sendable (String) async -> NodeTestState) {
        task?.cancel()
        var seen = Set<String>()
        let unique = links.filter { seen.insert($0).inserted }
        guard !unique.isEmpty else { return }
        for link in unique { states[link] = .testing }
        hasResults = true
        isRunning = true
        task = Task { [weak self] in
            await NodeTestRunner.run(links: unique, test: test) { link, state in
                // The hop to the main actor can outlast a cancel: a replaced run must not write over the new one.
                if !Task.isCancelled { self?.states[link] = state }
            }
            guard !Task.isCancelled else { return }
            self?.isRunning = false
        }
    }

    /// The sheet closes or the user leaves: answers that arrive later are dropped.
    func cancel() {
        task?.cancel()
        task = nil
        isRunning = false
        states = states.filter { $0.value != .testing }
    }

    func state(of link: String?) -> NodeTestState? { link.flatMap { states[$0] } }
}
