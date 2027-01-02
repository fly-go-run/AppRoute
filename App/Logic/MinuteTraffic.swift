import Foundation

// OV3 (docs/specs/OV3-core-minute-traffic.md): 概览's 最近 1 分钟 shows the last completed clock minute, counted by the core. These are
// the app's three pure parts: which app a raw identity is, what to fetch and when, and what the page keeps between visits.

/// Turns the identity the core counted under (what the extension sent for a flow: `InUser`, `Process`, `ProcessPath`) into the
/// app rows of the list, the way the 应用 page names apps (`AppIdentity.key`): the outermost enclosing `.app` of the path
/// (so a browser's helpers are the browser), else the executable path of a tool, else a conservative reading of the claim.
/// `InUser` is not always a bundle id (`signed:<team>:<id>`, an unverified claim, a signing id), which is why it is the last
/// resort and never the key of a row that has a path. A raw key that cannot be named still keeps its bytes: by its executable
/// name, or in 其他.
struct MinuteApps {
    private var byBundlePath: [String: AppIdentity] = [:]
    private var byUser: [String: AppIdentity] = [:]
    private let bundleIdentifier: (String) -> String?

    /// - Parameters:
    ///   - known: the apps the flow log has met, whose names and icons are the ones the other pages show.
    ///   - bundleIdentifier: the identifier of the bundle at a path when the log has not met it (the disk, injected in tests).
    init(known: [AppIdentity], bundleIdentifier: @escaping (String) -> String? = { Bundle(path: $0)?.bundleIdentifier }) {
        self.bundleIdentifier = bundleIdentifier
        for app in known {
            if case let .bundle(path) = app.kind { byBundlePath[path] = app }
            for id in [app.bundleIdentifier, app.signingIdentifier] {
                if let id, !id.isEmpty, byUser[id] == nil { byUser[id] = app }
            }
        }
    }

    /// The outermost `.app` a path is inside, so `Chrome.app/…/Chrome Helper.app/Contents/MacOS/Chrome Helper` is Chrome.
    static func outermostBundle(of path: String) -> String? {
        if let range = path.range(of: ".app/") { return String(path[..<path.index(before: range.upperBound)]) }
        return path.hasSuffix(".app") ? path : nil
    }

    /// `InUser` without what only the core's rules use: `signed:<team>:` and `unverified:` mark how much was checked, not who it is.
    static func claimedIdentifier(_ user: String) -> String {
        var user = Substring(user)
        if user.hasPrefix("unverified:") { user = user.dropFirst("unverified:".count) }
        if user.hasPrefix(SignedIdentity.keyPrefix) {
            let parts = user.dropFirst(SignedIdentity.keyPrefix.count).split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            user = parts.count == 2 ? parts[1] : ""
        }
        return String(user)
    }

    func app(for row: TrafficMinute.Row) -> MinuteApp {
        func known(_ identity: AppIdentity) -> MinuteApp { MinuteApp(key: identity.key, name: identity.name, kind: identity.kind) }

        if let bundle = Self.outermostBundle(of: row.processPath) {
            if let identity = byBundlePath[bundle] { return known(identity) }
            let file = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
            return MinuteApp(key: bundleIdentifier(bundle) ?? bundle, name: file, kind: .bundle(path: bundle))
        }
        if !row.processPath.isEmpty {
            let path = row.processPath
            return MinuteApp(key: path, name: AppIdentity.toolName(path: path),
                             kind: AppIdentity.isSystemTool(path) ? .systemTool(path: path) : .commandLine(path: path))
        }
        // Without a path the claim is all there is.
        let claimed = Self.claimedIdentifier(row.inUser)
        if let identity = byUser[claimed] { return known(identity) }
        let key = claimed.isEmpty ? row.process : claimed
        guard !key.isEmpty else { return .other }
        return MinuteApp(key: key, name: row.process.isEmpty ? claimed : row.process, kind: .unknown)
    }

    /// One flow per row that can be placed: a chain the core did not report (the one key it folds the overflow of a very busy
    /// minute into) has no exit to list, and a REJECT carries no bytes. Rows of the same app and exit add up in the model.
    func flows(of minute: TrafficMinute) -> [MinuteFlow] {
        minute.rows.compactMap { row in
            let bytes = row.upload + row.download
            guard bytes > 0, case .exit(let exit)? = MinuteExit.reading(chain: row.chain) else { return nil }
            return MinuteFlow(app: app(for: row), exit: exit, bytes: Double(bytes))
        }
    }
}

extension MinuteApp {
    /// What cannot be named at all: in the model it is merged into 其他 and never takes a row of its own.
    static let other = MinuteApp(key: MinuteExitGroups.otherID, name: String(localized: "其他"), kind: .unknown)
}

/// When 概览 asks the core for a minute. On entering the page at once; then when a clock minute has passed since the one it
/// holds, about a second after the boundary (the core seals on its own timer; the second is slack). An answer that is not yet
/// the minute just ended (not sealed yet, no minute at all, a failure) is retried with a growing wait, so a core that never
/// seals costs a request every few seconds and not one every second.
struct MinuteFetchSchedule {
    static let slack: TimeInterval = 1
    static let longestWait: TimeInterval = 15

    private var entering = true
    private var retryAt: Date?
    private var misses = 0

    /// The page is shown (again): the next look is at once, whatever the clock says.
    mutating func enter() {
        entering = true
        retryAt = nil
        misses = 0
    }

    static func boundary(of date: Date) -> Date {
        Date(timeIntervalSince1970: (date.timeIntervalSince1970 / 60).rounded(.down) * 60)
    }

    func isDue(now: Date, held: Date?) -> Bool {
        // A look that did not get the minute is retried when its wait is over, whatever minute is held.
        if let retryAt { return now >= retryAt }
        guard let held, !entering else { return true }
        let boundary = Self.boundary(of: now)
        return boundary > held && now.timeIntervalSince(boundary) >= Self.slack
    }

    /// `to` is the minute the core answered with, nil when it had none or did not answer.
    mutating func record(returnedTo to: Date?, now: Date) {
        entering = false
        if let to, to >= Self.boundary(of: now) {
            misses = 0
            retryAt = nil
        } else {
            misses += 1
            retryAt = now.addingTimeInterval(min(Self.longestWait, pow(2, Double(misses))))
        }
    }
}

/// The answer of one look at the core.
enum MinuteFetch: Equatable, Sendable {
    case minute(TrafficMinute)
    /// The core has not sealed one yet.
    case none
    /// The controller did not answer.
    case failed
}

/// What 概览 keeps of 最近 1 分钟 between visits: the groups of the last minute it was given, that minute's ranking (the next one's
/// ties keep it), and when to look next. Showing the page again within the same minute shows the same list; a minute that was
/// seen is never taken twice.
struct MinuteSummary {
    /// What the list would show now: warming until the core has given a minute.
    private(set) var flow: OverviewTraffic.Flow = .warming
    /// `to` of the minute `flow` shows.
    private(set) var held: Date?
    /// The last look failed: said at once, and gone with the next good one. The kept `flow` stays for then.
    private(set) var isFailing = false
    private var ranking: [String: [String]] = [:]
    private var schedule = MinuteFetchSchedule()

    mutating func resume() { schedule.enter() }

    func isDue(now: Date) -> Bool { schedule.isDue(now: now, held: held) }

    /// Takes the result of a look made at `now`.
    mutating func record(_ fetch: MinuteFetch, apps: MinuteApps, now: Date) {
        switch fetch {
        case .failed:
            // A minute that is still the current one is still true: a transient failure does not take it away. Only when a
            // newer one is expected and cannot be had is the list unavailable.
            isFailing = held.map { $0 < MinuteFetchSchedule.boundary(of: now) } ?? true
            schedule.record(returnedTo: nil, now: now)
        case .none:
            isFailing = false
            schedule.record(returnedTo: nil, now: now)
        case let .minute(minute):
            isFailing = false
            schedule.record(returnedTo: minute.to, now: now)
            // An older or equal minute is one already seen (a late answer, a restarted core with a stale clock): nothing moves.
            if let held, minute.to <= held { return }
            held = minute.to
            let flows = apps.flows(of: minute)
            let model = MinuteExitGroups(flows: flows, previousRanking: ranking)
            ranking = model.ranking
            flow = model.isEmpty ? .idle : .flowing(model)
        }
    }
}
