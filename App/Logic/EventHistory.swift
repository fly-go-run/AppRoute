import Foundation

/// The name of the network the app reads (`NetworkInfo.name`), remembered with the time it changed. The extension's
/// `网络已切换` carries no name (it never reads one); the app adds the one that changed around that moment, if it was running.
/// The trigger stays the extension's event: two cafés that are both just `Wi-Fi` leave no entry here and the line simply has
/// no name.
struct NetworkNameTimeline: Equatable, Sendable {
    struct Entry: Equatable, Sendable {
        var at: Date
        var name: String
    }

    /// How far from the extension's event a name change still belongs to it.
    static let window: TimeInterval = 15
    private static let capacity = 50

    private(set) var entries: [Entry] = []

    /// A name that differs from the last one seen. No network (nil) is not a name. True when the Mac is now on another network than
    /// the one it was last on (the first name read is not a change; the same name again after an outage is not either).
    @discardableResult
    mutating func observe(_ name: String?, at: Date) -> Bool {
        guard let name, entries.last?.name != name else { return false }
        let before = entries.last != nil
        entries.append(Entry(at: at, name: name))
        if entries.count > Self.capacity { entries.removeFirst(entries.count - Self.capacity) }
        return before
    }

    func name(near date: Date) -> String? {
        entries.filter { abs($0.at.timeIntervalSince(date)) <= Self.window }
            .min { abs($0.at.timeIntervalSince(date)) < abs($1.at.timeIntervalSince(date)) }?.name
    }

    /// The records with the name added to every `网络已切换`.
    func named(_ records: [EventRecord]) -> [EventRecord] {
        guard !entries.isEmpty else { return records }
        return records.map { record in
            guard record.kind == .network, record.key == "network:switched", let name = name(near: record.at) else { return record }
            var record = record
            record.text = "网络已切换到 \(name)"
            return record
        }
    }
}

/// Problems that appear and clear become events (the problem list itself is live state; this keeps the history). A problem that
/// covers several apps is tracked per app: Cursor clearing while Chrome starts is two events, not none.
struct ProblemEventTracker: Sendable {
    private struct Entry: Sendable {
        var key: String
        var problem: Problem
        var subject: Problem.Subject?
    }

    /// nil until the problem list is complete once: what is already wrong when the app starts is not "new".
    private var known: [String: Entry]?

    mutating func update(_ problems: [Problem], loaded: Bool, now: Date) -> [EventRecord] {
        guard loaded else { return [] }
        var current: [String: Entry] = [:]
        for problem in problems where Self.text(for: problem, subject: nil, cleared: false) != nil {
            if problem.subjects.isEmpty {
                current[problem.id] = current[problem.id] ?? Entry(key: problem.id, problem: problem, subject: nil)
            }
            for subject in problem.subjects {
                let key = problem.id + ":" + subject.name
                current[key] = current[key] ?? Entry(key: key, problem: problem, subject: subject)
            }
        }
        defer { known = current }
        guard let known else { return [] }
        var records: [EventRecord] = []
        for key in current.keys.sorted() where known[key] == nil {
            let entry = current[key]!
            records.append(EventRecord(at: now, kind: .problem, text: Self.text(for: entry.problem, subject: entry.subject, cleared: false) ?? entry.problem.text,
                                       detail: entry.problem.help, notable: true, key: "problem:" + entry.key))
        }
        for key in known.keys.sorted() where current[key] == nil {
            let entry = known[key]!
            records.append(EventRecord(at: now, kind: .problem, text: Self.text(for: entry.problem, subject: entry.subject, cleared: true) ?? entry.problem.text,
                                       notable: false, key: "problem:" + entry.key))
        }
        return records
    }

    /// The line for a problem (or one of its apps) appearing or clearing; nil for the kinds the log does not keep.
    static func text(for problem: Problem, subject: Problem.Subject?, cleared: Bool) -> String? {
        let name = subject.map { $0.name.last?.isASCII == true ? $0.name + " " : $0.name } ?? "应用"
        switch problem.kind {
        case .strictBlocked:
            return cleared ? "严格模式：\(name)已恢复" : "严格模式：\(name)已断网"
        case .targetGone:
            if subject?.blocksTraffic ?? problem.blocksTraffic { return cleared ? "严格模式：\(name)已恢复" : "严格模式：\(name)已断网" }
            return cleared ? "\(name)的目标已恢复" : "\(name)已改用自动选择"
        case .needsLogin:
            return cleared ? "不再需要登录 Wi-Fi" : problem.text
        case .ruleSets:
            return cleared ? "规则集已更新" : problem.text
        default:
            return nil
        }
    }
}

/// The full list: what the filter and the search keep, and the day sections.
enum EventList {
    struct Section: Identifiable, Equatable {
        var day: Date
        /// Newest first.
        var records: [EventRecord]
        var id: Date { day }
    }

    static func filtered(_ records: [EventRecord], category: EventCategory, search: String) -> [EventRecord] {
        let needle = search.trimmingCharacters(in: .whitespaces)
        return records.filter { record in
            let texts = [record.text, record.detail].compactMap { $0 }
            return (category == .all || record.category == category)
                && (needle.isEmpty || texts.contains { $0.localizedCaseInsensitiveContains(needle) || $0.inAppLanguage.localizedCaseInsensitiveContains(needle) })
        }
    }

    /// Days newest first, each with its events newest first. `records` is in time order (oldest first).
    static func sections(_ records: [EventRecord], calendar: Calendar = .current) -> [Section] {
        var byDay: [Date: [EventRecord]] = [:]
        for record in records { byDay[calendar.startOfDay(for: record.at), default: []].append(record) }
        return byDay.keys.sorted(by: >).map { Section(day: $0, records: byDay[$0]!.reversed()) }
    }

    /// `今天`, `昨天`, else `10月7日`.
    static func title(of day: Date, now: Date, calendar: Calendar = .current) -> String {
        if calendar.isDate(day, inSameDayAs: now) { return String(localized: "今天") }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(day, inSameDayAs: yesterday) { return String(localized: "昨天") }
        return day.formatted(.dateTime.month().day().locale(AppLanguage.locale))
    }

    /// What 拷贝 puts on the pasteboard: the date and time, then the line.
    static func copyText(_ record: EventRecord) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return "\(formatter.string(from: record.at))  \(record.text.inAppLanguage)"
    }
}
