import Foundation

/// Turns what the extension already knows into `EventRecord`s (EV1). Pure: the provider hands the results to its event file.
/// Metadata only; nothing here sees a hostname, a rule, a node or an address.

/// The core's connection counts out of the summary line `AppRouteCoreNetworkEvent` returns ("kept 12 connections, closed 3, ...").
struct ConnectionCounts: Equatable, Sendable {
    var kept: Int
    var closed: Int

    init(kept: Int, closed: Int) {
        self.kept = kept
        self.closed = closed
    }

    init?(summary: String?) {
        guard let summary,
              let kept = Self.number(after: "kept ", in: summary) else { return nil }
        self.kept = kept
        // Absent when the event closes nothing by design (offline, asleep): zero.
        closed = Self.number(after: "closed ", in: summary) ?? 0
    }

    private static func number(after prefix: String, in text: String) -> Int? {
        guard let range = text.range(of: prefix) else { return nil }
        let digits = text[range.upperBound...].prefix { $0.isNumber }
        return digits.isEmpty ? nil : Int(digits)
    }
}

/// Network events: an outage of ten seconds or more, another network, a changed interface set, and a wake. The trigger is the
/// decider's settled event (`NetworkChangeDecider`), never a name comparison.
struct NetworkEventRecorder: Sendable {
    /// A shorter drop is a flap, not something to answer later.
    static let outageThreshold: TimeInterval = 10

    private var offlineSince: Date?
    private var sleptAt: Date?

    /// - Parameters:
    ///   - summary: the core's answer to the event, for the connection counts.
    ///   - interface: what the primary interface is ("Wi-Fi", "有线网络"), if known.
    mutating func record(_ event: NetworkEvent, summary: String?, interface: String?, at: Date) -> [EventRecord] {
        switch event.connectivity {
        case .offline:
            if offlineSince == nil { offlineSince = at }
            return []
        case .asleep:
            sleptAt = sleptAt ?? at
            // Sleep is not an outage.
            offlineSince = nil
            return []
        case .online:
            var records: [EventRecord] = []
            let counts = ConnectionCounts(summary: summary)
            if let since = offlineSince, at.timeIntervalSince(since) >= Self.outageThreshold {
                records.append(EventRecord(at: at, kind: .network, text: "网络中断 \(Self.duration(at.timeIntervalSince(since)))",
                                           notable: true, key: "network:outage"))
            }
            offlineSince = nil
            if let slept = sleptAt {
                records.append(Self.wake(slept: at.timeIntervalSince(slept), change: event.change, counts: counts, at: at))
                sleptAt = nil
            }
            switch event.change {
            case .major:
                records.append(EventRecord(at: at, kind: .network, text: "网络已切换", detail: Self.detail(interface, counts),
                                           notable: true, key: "network:switched"))
            case .interfaces:
                records.append(EventRecord(at: at, kind: .network, text: "网络接口已变化", detail: Self.detail(interface, counts),
                                           notable: false, key: "network:interfaces"))
            case .same, .minor:
                break
            }
            return records
        }
    }

    private static func wake(slept: TimeInterval, change: NetworkChange, counts: ConnectionCounts?, at: Date) -> EventRecord {
        let closed = counts?.closed ?? 0
        var lines = ["休眠 \(duration(slept))", change == .major ? "网络已变化" : "网络未变"]
        if let counts { lines.append(counts.closed > 0 ? "保留 \(counts.kept) 个连接，关闭 \(counts.closed) 个" : "保留 \(counts.kept) 个连接") }
        return EventRecord(at: at, kind: .wake, text: closed > 0 ? "已唤醒，已关闭 \(closed) 个连接" : "已唤醒，连接已保留",
                           detail: lines.joined(separator: "\n"), notable: false, key: "wake")
    }

    private static func detail(_ interface: String?, _ counts: ConnectionCounts?) -> String? {
        var lines: [String] = []
        if let interface { lines.append(interface) }
        if let counts { lines.append(counts.closed > 0 ? "保留 \(counts.kept) 个连接，关闭 \(counts.closed) 个" : "保留 \(counts.kept) 个连接") }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    /// `25 秒`, `3 分钟`, `2 小时 5 分钟`.
    static func duration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded()))
        if total < 120 { return "\(total) 秒" }
        if total < 3600 { return "\(total / 60) 分钟" }
        let minutes = (total % 3600) / 60
        return minutes == 0 ? "\(total / 3600) 小时" : "\(total / 3600) 小时 \(minutes) 分钟"
    }
}

/// Start, stop, core failure and recovery, and a configuration the core refused.
enum ExtensionEvents {
    static func started(at: Date) -> EventRecord {
        EventRecord(at: at, kind: .started, text: "AppRoute 已启动", key: "run")
    }

    /// - Parameter reason: `NEProviderStopReason.rawValue`; kept as a number so this file does not need NetworkExtension.
    static func stopped(reason: Int, at: Date) -> EventRecord {
        let (cause, byUser): (String, Bool)
        switch reason {
        case 1, 6: (cause, byUser) = ("用户关闭", true)
        case 15: (cause, byUser) = ("休眠", false)
        case 2, 7, 14, 17: (cause, byUser) = ("出错", false)
        default: (cause, byUser) = ("系统", false)
        }
        return EventRecord(at: at, kind: .stopped, text: "AppRoute 已停止", detail: cause, notable: !byUser, key: "run")
    }

    /// - Parameter detail: the redacted text the app shows for the failure (`CoreStartSequence.message`, a rule line number).
    static func coreFailed(detail: String?, at: Date) -> EventRecord {
        EventRecord(at: at, kind: .coreFailed, text: "内核未能启动", detail: detail, notable: true, key: "core")
    }

    static func coreRecovered(at: Date) -> EventRecord {
        EventRecord(at: at, kind: .coreRecovered, text: "内核已恢复", notable: true, key: "core")
    }

    /// The extension started after the core crashed (`core-crash.log`).
    static func coreCrashed(crashedAt: Date, at: Date) -> EventRecord {
        EventRecord(at: at, kind: .coreRecovered, text: "内核曾崩溃，已重新启动",
                    detail: "崩溃于 \(crashedAt.formatted(.dateTime.month().day().hour().minute()))", notable: true, key: "core")
    }

    /// A configuration the core refused. Subscription and rule-set failures are the app's own events and problems; nothing of the
    /// core's text is kept, only a rule's line number.
    static func applyFailed(_ error: Error, at: Date) -> EventRecord? {
        let message = error.localizedDescription
        if SubscriptionFailure.redacted(message) != nil || RuleSetFailure.redacted(message) != nil { return nil }
        var detail: String?
        if let line = CoreErrorRedactor.ruleLine(in: message) { detail = "第 \(line) 行规则无效" }
        return EventRecord(at: at, kind: .applyFailed, text: "配置未能应用", detail: detail, notable: true, key: "applyFailed")
    }

    /// Runs a core call and writes an `applyFailed` event when it throws; the error goes on unchanged.
    static func recordingFailure<T>(_ sink: @Sendable (EventRecord) -> Void, _ body: () throws -> T) rethrows -> T {
        do {
            return try body()
        } catch {
            if let record = applyFailed(error, at: Date()) { sink(record) }
            throw error
        }
    }
}

/// Remembers that the core failed, so its next running state is a recovery. One value per extension run.
struct CoreEventTracker: Sendable {
    private var failed = false

    mutating func startFailed(detail: String?, at: Date) -> EventRecord {
        failed = true
        return ExtensionEvents.coreFailed(detail: detail, at: at)
    }

    /// After a switch-on: running again after a failure is a recovery; a switch-on that left the core off is a failure.
    mutating func switchedOn(running: Bool, error: String?, at: Date) -> EventRecord? {
        if running {
            defer { failed = false }
            return failed ? ExtensionEvents.coreRecovered(at: at) : nil
        }
        failed = true
        return ExtensionEvents.coreFailed(detail: error, at: at)
    }
}
