import Foundation

/// What the scheduler needs from the notification side; the app's implementation is `ProblemNotificationDispatcher`, the tests record the calls.
@MainActor
protocol ProblemNotificationPoster: AnyObject {
    func post(_ problem: Problem)
    func remove(id: String)
    /// Takes back every delivered notification whose id is not in `ids` (left over from an earlier run).
    func reconcile(keeping ids: Set<String>)
}

/// When each problem was last posted, kept across launches so a lasting problem is not announced again at every start.
protocol ProblemNotificationHistory: AnyObject {
    func load() -> [String: Date]
    func save(_ postedAt: [String: Date])
}

final class UserDefaultsNotificationHistory: ProblemNotificationHistory {
    private let defaults: UserDefaults
    private let key: String

    init(defaults: UserDefaults = .standard, key: String = "ProblemNotificationPostedAt") {
        self.defaults = defaults
        self.key = key
    }

    func load() -> [String: Date] {
        (defaults.dictionary(forKey: key) as? [String: Double])?.mapValues { Date(timeIntervalSince1970: $0) } ?? [:]
    }

    func save(_ postedAt: [String: Date]) {
        defaults.set(postedAt.mapValues(\.timeIntervalSince1970), forKey: key)
    }
}

/// Decides when a problem becomes a notification: once when it appears, taken back when it clears, not again within
/// `repostGuard` of the last post (also across launches), and never while the Mac sleeps, has no network, or has just changed
/// network (strict failures and the portal state flap during a transition).
@MainActor
final class ProblemNotificationScheduler {
    static let repostGuard: TimeInterval = 30 * 60

    private let poster: ProblemNotificationPoster
    private let history: ProblemNotificationHistory
    /// Ids whose notification is out.
    private var posted: Set<String> = []
    private var lastPostedAt: [String: Date] = [:]
    private var didLoad = false

    init(poster: ProblemNotificationPoster, history: ProblemNotificationHistory) {
        self.poster = poster
        self.history = history
    }

    /// `inputsLoaded` is false while the app is still reading its configuration and the extension's status: the problem list is
    /// then incomplete, and nothing is posted or reconciled from it (an unloaded list would take back a notification that still applies).
    func update(problems: [Problem], network: ExtensionNetworkState?, lastNetworkChange: Date?, now: Date, inputsLoaded: Bool = true) {
        guard inputsLoaded else { return }
        let current = Set(problems.map(\.id))
        if !didLoad {
            didLoad = true
            lastPostedAt = history.load()
            // What an earlier run posted and still applies is out already; the rest is taken back.
            posted = Set(lastPostedAt.filter { now.timeIntervalSince($0.value) < Self.repostGuard }.keys).intersection(current)
            poster.reconcile(keeping: current)
        }
        // A cleared problem is taken back at once, also inside a quiet window.
        for id in posted.subtracting(current) {
            poster.remove(id: id)
            posted.remove(id)
        }
        // Forgotten after the guard so the table does not grow with every problem ever seen.
        lastPostedAt = lastPostedAt.filter { now.timeIntervalSince($0.value) < Self.repostGuard }
        guard !isQuiet(network: network, lastNetworkChange: lastNetworkChange, now: now) else { return }
        var didPost = false
        for problem in problems where problem.notifies && !posted.contains(problem.id) && lastPostedAt[problem.id] == nil {
            poster.post(problem)
            posted.insert(problem.id)
            lastPostedAt[problem.id] = now
            didPost = true
        }
        if didPost { history.save(lastPostedAt) }
    }

    private func isQuiet(network: ExtensionNetworkState?, lastNetworkChange: Date?, now: Date) -> Bool {
        if network == .asleep || network == .offline { return true }
        return Problems.isSettling(lastNetworkChange: lastNetworkChange, now: now)
    }
}

enum NotificationAuthorization: Equatable, Sendable {
    case notDetermined, denied, allowed
}

/// The system's notification centre as the dispatcher uses it.
@MainActor
protocol NotificationClient: AnyObject {
    func authorization() async -> NotificationAuthorization
    func requestAuthorization() async -> Bool
    func add(_ problem: Problem) async
    func remove(id: String)
    func deliveredIDs() async -> [String]
}

/// Posts through a `NotificationClient`: asks for authorisation on the first post, and drops a post whose problem has cleared
/// while the authorisation prompt was still open.
@MainActor
final class ProblemNotificationDispatcher: ProblemNotificationPoster {
    private let client: NotificationClient
    private var tasks: [String: Task<Void, Never>] = [:]

    init(client: NotificationClient) { self.client = client }

    /// A notification is shown as a banner unless the owner is looking at AppRoute's window; it always lands in the centre's list.
    static func showsBanner(appActive: Bool, mainWindowVisible: Bool) -> Bool { !(appActive && mainWindowVisible) }

    func post(_ problem: Problem) {
        tasks[problem.id]?.cancel()
        tasks[problem.id] = Task { await deliver(problem) }
    }

    func remove(id: String) {
        tasks[id]?.cancel()
        tasks[id] = nil
        client.remove(id: id)
    }

    func reconcile(keeping ids: Set<String>) {
        Task {
            for id in await client.deliveredIDs() where !ids.contains(id) { client.remove(id: id) }
        }
    }

    private func deliver(_ problem: Problem) async {
        switch await client.authorization() {
        case .denied: return
        case .allowed: break
        case .notDetermined:
            guard await client.requestAuthorization() else { return }
        }
        // The prompt can stay open for minutes; the problem may be gone by then.
        guard !Task.isCancelled else { return }
        await client.add(problem)
    }
}
