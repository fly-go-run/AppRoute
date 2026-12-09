import Foundation

/// Today's bytes through the core (OV1b): `proxy` for connections that end at a node, `direct` for DIRECT inside the core. Apps set
/// to 直连 and the local network never reach the core, so they are not in it. The core counts per local day and sends the day's
/// name with the numbers, so a reader can tell a value from before midnight from today's. Two integers and a date; nothing about
/// what the traffic was.
///
/// Absent means unknown (an older extension, a core that is down): readers show nothing, never 0. A present value of 0 is a real,
/// quiet day.
struct TrafficToday: Codable, Sendable, Equatable {
    /// The local day, `yyyy-MM-dd`.
    var day: String
    var proxy: Int64
    var direct: Int64

    init?(day: String, proxy: Int64, direct: Int64) {
        guard Self.isDay(day), proxy >= 0, direct >= 0 else { return nil }
        self.day = day
        self.proxy = proxy
        self.direct = direct
    }

    /// Rejects a negative count or a malformed day instead of showing it; callers decode with `try?` and keep "unknown".
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Keys.self)
        let day = try container.decode(String.self, forKey: .day)
        let proxy = try container.decode(Int64.self, forKey: .proxy)
        let direct = try container.decode(Int64.self, forKey: .direct)
        guard let valid = TrafficToday(day: day, proxy: proxy, direct: direct) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid traffic day"))
        }
        self = valid
    }

    private enum Keys: String, CodingKey { case day, proxy, direct }

    var total: Int64 { proxy + direct }

    /// The share of `proxy` / `direct` in the day's total for the tile's ring (0 when nothing moved).
    var proxyShare: Double { total > 0 ? Double(proxy) / Double(total) : 0 }
    var directShare: Double { total > 0 ? Double(direct) / Double(total) : 0 }

    /// The value for the card, or nil when it is not about `date`'s local day (a status from before midnight: unknown until the
    /// next poll, not yesterday's numbers under today's title).
    func valid(on date: Date = Date(), calendar: Calendar = .current) -> TrafficToday? {
        day == Self.dayName(of: date, calendar: calendar) ? self : nil
    }

    static func dayName(of date: Date, calendar: Calendar = .current) -> String {
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    private static func isDay(_ text: String) -> Bool {
        text.range(of: #"^\d{4}-\d{2}-\d{2}$"#, options: .regularExpression) != nil
    }
}
