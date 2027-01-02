import Foundation

/// What happened, as far as the event list groups it. The extension writes the first six, the app the last two
/// (`docs/specs/EV1-event-log.md`).
enum EventKind: String, Codable, Sendable {
    case started, stopped, coreFailed, coreRecovered, applyFailed, network, wake, subscription, problem
    /// A change made by command (AG1).
    case agent
}

/// The filter menu of the full list.
enum EventCategory: CaseIterable, Identifiable, Sendable {
    case all, network, core, subscription, blocked, agent

    var id: Self { self }

    var title: String {
        switch self {
        case .all: String(localized: "全部")
        case .network: String(localized: "网络")
        case .core: String(localized: "内核")
        case .subscription: String(localized: "订阅")
        case .blocked: String(localized: "拦截|done", defaultValue: "拦截")
        case .agent: "Agent"
        }
    }
}

/// One line of the event log: time, kind, a short Chinese line, an optional detail for `.help`, and whether it is notable
/// (shown on 概览) or only in the full list. Metadata only: no share links, subscription URLs, tokens, rule text or hostnames
/// of flows. `EventLogCodec` strips anything that looks like an address before a line is written.
struct EventRecord: Codable, Equatable, Identifiable, Sendable {
    var at: Date
    var kind: EventKind
    var text: String
    var detail: String?
    var notable: Bool
    /// Events with the same key replace each other where only the newest counts (概览). A failure and its recovery share one.
    var key: String
    /// The subscription this line is about. Kept so older logs still decode; no button uses it any more.
    var retry: String?

    init(at: Date, kind: EventKind, text: String, detail: String? = nil, notable: Bool = false, key: String? = nil, retry: String? = nil) {
        self.at = at
        self.kind = kind
        self.text = text
        self.detail = detail
        self.notable = notable
        self.key = key ?? kind.rawValue
        self.retry = retry
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        at = try container.decode(Date.self, forKey: .at)
        kind = try container.decode(EventKind.self, forKey: .kind)
        text = try container.decode(String.self, forKey: .text)
        detail = try container.decodeIfPresent(String.self, forKey: .detail)
        notable = try container.decodeIfPresent(Bool.self, forKey: .notable) ?? false
        key = try container.decodeIfPresent(String.self, forKey: .key) ?? kind.rawValue
        retry = try container.decodeIfPresent(String.self, forKey: .retry)
    }

    var id: String { "\(Int(at.timeIntervalSince1970))|\(kind.rawValue)|\(key)|\(text)" }

    var category: EventCategory {
        switch kind {
        case .network, .wake: .network
        case .started, .stopped, .coreFailed, .coreRecovered, .applyFailed: .core
        case .subscription: .subscription
        case .agent: .agent
        case .problem:
            // The key is `problem:` + the problem's id (`ProblemEvents`).
            if key.hasPrefix("problem:needsLogin") { .network } else if key.hasPrefix("problem:ruleSets") { .subscription } else { .blocked }
        }
    }
}

/// Encoding, decoding, retention and the size cap of the event files. Pure, so the extension's writer and the app's reader
/// share it and tests drive it with plain values.
enum EventLogCodec {
    /// Entries older than this are dropped at start and once a day.
    static let retention: TimeInterval = 7 * 24 * 60 * 60
    /// A hard cap per file: past it the oldest half goes.
    static let maxBytes = 2 * 1024 * 1024

    private static let addressPattern = try! NSRegularExpression(pattern: #"[A-Za-z][A-Za-z0-9+.\-]*://\S*"#)

    /// Any `scheme://…` (a subscription URL, a share link, a rule-set address) is cut out of free text, whoever wrote it.
    static func stripped(_ text: String) -> String {
        guard text.contains("://") else { return text }
        let range = NSRange(text.startIndex..., in: text)
        return addressPattern.stringByReplacingMatches(in: text, range: range, withTemplate: "…")
    }

    static func sanitized(_ record: EventRecord) -> EventRecord {
        var record = record
        record.text = stripped(record.text)
        record.detail = record.detail.map(stripped)
        record.key = stripped(record.key)
        record.retry = record.retry.map(stripped)
        return record
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()

    /// One JSON line with its newline.
    static func line(for record: EventRecord) -> Data? {
        guard var data = try? encoder.encode(sanitized(record)) else { return nil }
        data.append(0x0A)
        return data
    }

    /// Every readable line; a partial last line (a write in flight) and anything undecodable are skipped.
    static func records(in data: Data) -> [EventRecord] {
        var result: [EventRecord] = []
        for line in data.split(separator: 0x0A, omittingEmptySubsequences: true) {
            if let record = try? decoder.decode(EventRecord.self, from: Data(line)) { result.append(record) }
        }
        return result
    }

    /// What the file should hold now: nothing past the retention, and under the cap (the oldest half goes until it fits).
    /// Oldest first, in file order for equal times.
    static func compacted(_ records: [EventRecord], now: Date) -> [EventRecord] {
        var kept = records.filter { now.timeIntervalSince($0.at) <= retention }
        while bytes(of: kept) > maxBytes, kept.count > 1 { kept.removeFirst(max(1, kept.count / 2)) }
        return kept
    }

    static func data(for records: [EventRecord]) -> Data {
        records.reduce(into: Data()) { data, record in if let line = line(for: record) { data.append(line) } }
    }

    private static func bytes(of records: [EventRecord]) -> Int {
        records.reduce(0) { $0 + (line(for: $1)?.count ?? 0) }
    }

    /// The records of several files in time order; equal times keep the order of the lists, then of each list.
    static func merged(_ lists: [[EventRecord]]) -> [EventRecord] {
        lists.flatMap { $0 }.enumerated()
            .sorted { ($0.element.at, $0.offset) < ($1.element.at, $1.offset) }
            .map(\.element)
    }
}
