import Foundation

/// `1.2 MB/s`, `512 KB/s`: decimal units as Finder and the network card of the mockup show them.
enum RateText {
    static func format(_ bytesPerSecond: Double) -> String {
        let kilobytes = max(0, bytesPerSecond) / 1000
        if kilobytes >= 999.5 { return String(format: "%.1f MB/s", kilobytes / 1000) }
        return "\(Int(kilobytes.rounded())) KB/s"
    }
}

/// One rate sample for the network card's sparkline.
struct RatePoint: Equatable, Sendable {
    var at: Date
    /// Upload plus download, bytes per second.
    var rate: Double
}

/// What 概览 knows about traffic after a sample. Published once per sample; the views only draw it. `flow` is the core's last
/// completed minute (it changes once a minute, `MinuteSummary`), while the rates and the sparkline follow every sample.
struct OverviewTraffic: Equatable, Sendable {
    enum Flow: Equatable, Sendable {
        /// The core has not given a minute yet: nothing is known, nothing is drawn.
        case warming
        /// The last minute carried no bytes.
        case idle
        case flowing(MinuteExitGroups)
        /// The controller did not answer while Rabbo runs.
        case unavailable
    }

    var flow: Flow = .warming
    var up: Double = 0
    var down: Double = 0
    var history: [RatePoint] = []
    var blocked: BlockedSummary?
    /// There is a second poll to take a rate from: the network card has figures to show.
    var isMeasured = false

    static let warming = OverviewTraffic()

    /// What the network card states beyond the network's name: from the live sampling alone (`/connections` answering and a rate
    /// measured), never from the list's minute, which is a different look at the core.
    enum Rates: Equatable, Sendable {
        /// Something moves: the figures and the sparkline.
        case figures
        /// Nothing moves: the sparkline only, no zeros.
        case quiet
    }

    var rates: Rates? {
        guard isMeasured else { return nil }
        return up + down > 0 ? .figures : .quiet
    }
}

/// Turns polls of the core's live connections into the network card's figures: the core's own upload and download rates over the
/// last two seconds, and a minute of them for the sparkline. A plain value, so the arithmetic (new connections, idle, closed
/// ones) is testable. (The list's bytes come from the core's minute counter, not from here.)
struct TrafficTracker {
    struct Connection: Equatable, Sendable {
        var id: String
        var upload: Int64
        var download: Int64
        var start: Date?
    }

    /// The core's cumulative counters (`GET /connections` totals), when it reports them.
    struct Totals: Equatable, Sendable {
        var upload: Int64
        var download: Int64
    }

    struct Output: Equatable, Sendable {
        var up: Double
        var down: Double
        var history: [RatePoint]
        var isWarming: Bool
    }

    /// The span the network card's figures average over: short enough to follow, long enough not to flicker.
    static let rateWindow: TimeInterval = 2
    static let historySpan: TimeInterval = 60

    private struct Delta {
        var at: Date
        var seconds: TimeInterval
        var up: Int64
        var down: Int64
    }

    private var previous: [String: Int64] = [:]
    private var previousUpload: [String: Int64] = [:]
    private var previousAt: Date?
    private var previousTotals: Totals?
    private var deltas: [Delta] = []
    fileprivate(set) var history: [RatePoint] = []

    /// Forget the counters (sampling resumed after a pause): the first poll after it is a baseline again, and rates already
    /// measured before the pause are not averaged with the time after it. The sparkline keeps what is still within a minute.
    mutating func restart() {
        previous = [:]
        previousUpload = [:]
        previousAt = nil
        previousTotals = nil
        deltas = []
    }

    mutating func ingest(connections: [Connection], totals: Totals?, at now: Date) -> Output {
        guard let before = previousAt else {
            baseline(connections, totals: totals, at: now)
            return output(at: now, warming: true)
        }
        let seconds = now.timeIntervalSince(before)
        // Two polls on top of each other say nothing about a rate.
        guard seconds > 0.2 else { return output(at: now, warming: false) }

        var uploaded: Int64 = 0, downloaded: Int64 = 0
        if let totals, let last = previousTotals {
            // The core's totals include connections that closed between polls; skip the per-connection loop entirely.
            uploaded = max(0, totals.upload - last.upload)
            downloaded = max(0, totals.download - last.download)
        } else {
            for connection in connections {
                let total = connection.upload + connection.download
                let delta: Int64
                let up: Int64
                if let last = previous[connection.id] {
                    delta = max(0, total - last)
                    up = max(0, connection.upload - (previousUpload[connection.id] ?? connection.upload))
                } else if let start = connection.start, start >= before.addingTimeInterval(-0.5) {
                    // Born since the last poll: everything it moved is new. A connection first seen with a long past only
                    // sets a baseline (the page was away, or the app just started), or its whole history would be one spike.
                    delta = total
                    up = connection.upload
                } else {
                    delta = 0
                    up = 0
                }
                uploaded += up
                downloaded += delta - up
            }
        }
        deltas.append(Delta(at: now, seconds: seconds, up: uploaded, down: downloaded))
        baseline(connections, totals: totals, at: now)
        deltas.removeAll { now.timeIntervalSince($0.at) > Self.rateWindow }
        let out = output(at: now, warming: false)
        history.append(RatePoint(at: now, rate: out.up + out.down))
        history.removeAll { now.timeIntervalSince($0.at) > Self.historySpan }
        return Output(up: out.up, down: out.down, history: history, isWarming: false)
    }

    private mutating func baseline(_ connections: [Connection], totals: Totals?, at now: Date) {
        if totals != nil {
            if !previous.isEmpty { previous = [:] }
            if !previousUpload.isEmpty { previousUpload = [:] }
        } else {
            previous = Dictionary(connections.map { ($0.id, $0.upload + $0.download) }, uniquingKeysWith: { $1 })
            previousUpload = Dictionary(connections.map { ($0.id, $0.upload) }, uniquingKeysWith: { $1 })
        }
        previousAt = now
        previousTotals = totals
    }

    private func output(at now: Date, warming: Bool) -> Output {
        let quickSpan = deltas.reduce(0) { $0 + $1.seconds }
        let up = quickSpan > 0 ? Double(deltas.reduce(0) { $0 + $1.up }) / quickSpan : 0
        let down = quickSpan > 0 ? Double(deltas.reduce(0) { $0 + $1.down }) / quickSpan : 0
        return Output(up: up, down: down, history: history, isWarming: warming)
    }
}

/// Whether 概览 may work now: the page is selected, the window is visible and the core serves. The sampler and the exit card's
/// group poll share it, so neither runs for a page nobody sees.
struct OverviewGate: Hashable, Sendable {
    var active: Bool
    var visible: Bool
    var serving: Bool

    var isOpen: Bool { active && visible && serving }
}

/// What sampling keeps between a pause and the next run. Resuming (the page selected again, the window shown) restarts the rate
/// baselines only: the list's minute, with its ranking, stays, so coming back within the minute shows the
/// same picture. Only a stop (the core no longer serves) forgets it, since the counters it came from are gone.
struct OverviewSampling {
    var tracker = TrafficTracker()
    var minute = MinuteSummary()

    mutating func resume() {
        tracker.restart()
        minute.resume()
    }

    mutating func stop() {
        tracker.restart()
        minute = MinuteSummary()
    }
}

/// Today's bytes kept in the app: while Rabbo is off the core says nothing, and the card keeps the last value of the same local
/// day (still true) instead of vanishing. Two integers and a day, in the app's defaults.
enum TodayMemory {
    static let key = "LastTodayTraffic"

    /// What the card shows: the core's value, else the remembered one if it is about `date`'s day.
    static func shown(live: TrafficToday?, remembered: TrafficToday?, on date: Date = Date(), calendar: Calendar = .current) -> TrafficToday? {
        live ?? remembered?.valid(on: date, calendar: calendar)
    }

    static func load(from defaults: UserDefaults = .standard) -> TrafficToday? {
        defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(TrafficToday.self, from: $0) }
    }

    static func save(_ value: TrafficToday, to defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(value) { defaults.set(data, forKey: key) }
    }
}

/// The past days' bytes kept in the app, so 最近 7 天 also stands while Rabbo is off. The core keeps the ledger
/// (rust-core/src/traffic.rs, 30 days); the app reads it once per core start and local day. Days and integers only.
enum TrafficHistory {
    static let key = "TrafficDays"
    private static let kept = 14

    /// `rows` replace what was held for the same day; the oldest days go.
    static func merging(_ rows: [TrafficToday], into held: [TrafficToday]) -> [TrafficToday] {
        var days = Dictionary(held.map { ($0.day, $0) }, uniquingKeysWith: { $1 })
        for row in rows { days[row.day] = row }
        return Array(days.values.sorted { $0.day < $1.day }.suffix(kept))
    }

    static func load(from defaults: UserDefaults = .standard) -> [TrafficToday] {
        defaults.data(forKey: key).flatMap { try? JSONDecoder().decode([TrafficToday].self, from: $0) } ?? []
    }

    static func save(_ value: [TrafficToday], to defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(value) { defaults.set(data, forKey: key) }
    }
}

/// What 最近 7 天 draws: today and the six days before it, oldest first.
struct TrafficWeek: Equatable {
    struct Day: Identifiable, Equatable {
        /// `今天` or the weekday.
        var label: String
        /// Nil when nothing is known of the day: no bar and no number, never a 0.
        var traffic: TrafficToday?
        var id: String { label }
        var proxy: Int64 { traffic?.proxy ?? 0 }
    }

    var days: [Day]
    var proxy: Int64 { days.reduce(0) { $0 + $1.proxy } }

    /// The bar's height as a share of the week's largest day.
    func share(of day: Day) -> Double {
        let peak = days.map(\.proxy).max() ?? 0
        return peak > 0 ? Double(day.proxy) / Double(peak) : 0
    }

    /// Nil unless a day before today carried proxied traffic: today alone is already its own tile.
    static func make(history: [TrafficToday], today: TrafficToday?, on date: Date = Date(), calendar: Calendar = .current) -> TrafficWeek? {
        let known = Dictionary(history.map { ($0.day, $0) }, uniquingKeysWith: { $1 })
        let names = [String(localized: "周日"), String(localized: "周一"), String(localized: "周二"), String(localized: "周三"), String(localized: "周四"), String(localized: "周五"), String(localized: "周六")]
        let days: [Day] = (0..<7).reversed().compactMap { back in
            guard let day = calendar.date(byAdding: .day, value: -back, to: date) else { return nil }
            if back == 0 { return Day(label: String(localized: "今天"), traffic: today) }
            return Day(label: names[calendar.component(.weekday, from: day) - 1], traffic: known[TrafficToday.dayName(of: day, calendar: calendar)])
        }
        guard days.dropLast().contains(where: { $0.proxy > 0 }) else { return nil }
        return TrafficWeek(days: days)
    }
}

extension TrafficTracker {
    /// Design review: a minute of earlier rates, so the sparkline has a shape from the first frame.
    mutating func seedHistory(_ rates: [Double], endingAt end: Date) {
        history = rates.enumerated().map { RatePoint(at: end.addingTimeInterval(-Double(rates.count - 1 - $0.offset)), rate: $0.element) }
    }
}
