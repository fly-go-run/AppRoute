import Foundation

/// What a subscription update changed, from the states before and after it.
enum SubscriptionChanges {
    /// Individual lines up to this many; more become one count.
    static let listed = 2

    static func failedKey(_ id: String) -> String { "subscription-failed:" + id }

    /// - Parameter names: subscription names by id. A subscription that has no earlier state is new, and says nothing.
    /// - Returns: the records to log. A failure that has cleared is written under the failure's key, so the newest line per key
    ///   (概览) is the recovery, not the failure.
    static func events(old: [String: SubscriptionState], new: [String: SubscriptionState], names: [String: String],
                       now: Date) -> [EventRecord] {
        var result: [EventRecord] = []
        func record(_ key: String, _ text: String, retry: String? = nil) {
            result.append(EventRecord(at: now, kind: .subscription, text: text, notable: true, key: key, retry: retry))
        }
        for id in new.keys.sorted() {
            guard let before = old[id], let after = new[id] else { continue }
            let name = names[id] ?? "订阅"
            let wasFailing = isFailure(before), isFailing = isFailure(after)
            if isFailing, !wasFailing {
                // Without any node the problem list already says so.
                if after.nodes > 0 { record(failedKey(id), "订阅 \(name) 更新失败", retry: id) }
            } else if wasFailing, !isFailing {
                record(failedKey(id), "订阅 \(name) 已更新")
            }

            let oldRenames = Set((before.renames ?? []).map { $0.from + "\u{0}" + $0.to })
            let renamed = (after.renames ?? []).filter { !oldRenames.contains($0.from + "\u{0}" + $0.to) }
            if renamed.count > listed {
                record("rename:\(id):\(now.timeIntervalSince1970)", "\(renamed.count) 个节点已改名")
            } else {
                for rename in renamed { record("rename:\(id):\(rename.from)", "\(rename.from) 已改名为 \(rename.to)") }
            }

            // An empty list means the state knows no nodes (a core that has not fetched yet), not that all of them left.
            guard !before.nodeList.isEmpty, !after.nodeList.isEmpty else { continue }
            let current = Set(after.nodeList.map(\.name))
            let renamedAway = Set((after.renames ?? []).map(\.from))
            let gone = before.nodeList.map(\.name).filter { !current.contains($0) && !renamedAway.contains($0) }
            if gone.count > listed {
                record("gone:\(id):\(now.timeIntervalSince1970)", "\(gone.count) 个节点已不在订阅 \(name) 中")
            } else {
                for node in gone { record("gone:\(id):\(node)", "\(node) 已不在订阅中") }
            }
        }
        return result
    }

    private static func isFailure(_ state: SubscriptionState) -> Bool {
        state.error.map { $0 != "duplicate-name" } ?? false
    }
}

/// A line of the 事件 card.
struct OverviewEventRow: Identifiable, Equatable {
    enum Action: Equatable {
        case problem(ProblemAction)

        var title: String {
            switch self {
            case let .problem(action): return action.title
            }
        }
    }

    var id: String
    /// nil for an open problem, which has no time of its own.
    var time: Date?
    var text: String
    var help: String?
    /// Traffic is blocked because of it: the one case that gets the red triangle.
    var blocksTraffic = false
    var action: Action?
}

enum OverviewEvents {
    /// Recent changes beside the open problems.
    static let recentLimit = 3
    /// How far back the card looks: a restart or a night's sleep does not blank it.
    static let recentWindow: TimeInterval = 24 * 60 * 60

    /// A problem that blocks traffic moves the card up, right under the exit and network; history alone stays at the bottom.
    static func hasBlocking(_ problems: [Problem]) -> Bool { problems.contains { $0.blocksTraffic } }

    /// The newest notable events of the last 24 hours, one per key. The newest line of a key decides: a failure that has
    /// recovered is no longer listed because its recovery is not notable.
    static func recentNotable(_ records: [EventRecord], now: Date, limit: Int = recentLimit) -> [EventRecord] {
        var newest: [String: EventRecord] = [:]
        for record in records where now.timeIntervalSince(record.at) <= recentWindow {
            if let known = newest[record.key], known.at > record.at { continue }
            newest[record.key] = record
        }
        return Array(newest.values.filter(\.notable).sorted { $0.at > $1.at }.prefix(limit))
    }

    /// Open problems first (repeats merged, with their action), then the newest notable events of the log.
    static func rows(problems: [Problem], events: [EventRecord], now: Date) -> [OverviewEventRow] {
        var seen = Set<String>()
        var rows: [OverviewEventRow] = []
        for problem in problems where seen.insert(problem.text).inserted {
            rows.append(OverviewEventRow(id: "problem:" + problem.id, time: nil, text: problem.text, help: problem.help,
                                         blocksTraffic: problem.blocksTraffic, action: problem.action.map { .problem($0) }))
        }
        for event in recentNotable(events, now: now) {
            rows.append(OverviewEventRow(id: "event:" + event.key, time: event.at, text: event.text, help: event.detail))
        }
        return rows
    }
}

/// Blocked connection attempts of the last minute, for the 已拦截 row under the list.
struct BlockedSummary: Equatable, Sendable {
    struct Item: Equatable, Sendable {
        var appKey: String
        var appName: String
        var at: Date
    }

    static let window: TimeInterval = 60

    var total: Int
    /// Busiest first.
    var apps: [(name: String, count: Int)]

    static func == (lhs: BlockedSummary, rhs: BlockedSummary) -> Bool {
        lhs.total == rhs.total && lhs.apps.elementsEqual(rhs.apps) { $0.name == $1.name && $0.count == $1.count }
    }

    /// nil when nothing was blocked.
    static func make(_ items: [Item], now: Date) -> BlockedSummary? {
        let recent = items.filter { now.timeIntervalSince($0.at) <= window }
        guard !recent.isEmpty else { return nil }
        var counts: [String: (name: String, count: Int)] = [:]
        for item in recent { counts[item.appKey, default: (item.appName, 0)].count += 1 }
        let apps = counts.values.sorted { ($0.count, $1.name) > ($1.count, $0.name) }.map { (name: $0.name, count: $0.count) }
        return BlockedSummary(total: recent.count, apps: apps)
    }

    var countText: String { String(localized: "\(total) 次") }
    /// The apps and their counts, one per line.
    var help: String { apps.map { String(localized: "\($0.name) \($0.count) 次") }.joined(separator: "\n") }
}
