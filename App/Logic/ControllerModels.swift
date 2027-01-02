import Foundation

/// Decoded `GET /proxies` of the core's REST controller. Only the fields the app uses.
struct ProxiesResponse: Decodable, Equatable, Sendable {
    var proxies: [String: ProxyEntry]
    /// The core advances this on a path change, including moves between two unnamed Wi-Fi networks.
    var probePath: UInt64?

    func keepsNode(_ name: String, from previous: Self) -> Bool {
        guard let old = previous.proxies[name], let current = proxies[name] else { return false }
        return old.type == current.type && old.probeID == current.probeID
    }
}

struct ProxyEntry: Decodable, Equatable, Sendable {
    struct Sample: Decodable, Equatable, Sendable {
        var time: String
        var delay: Int
        var path: UInt64?

        var measuredAt: Date? {
            guard !time.hasPrefix("0001-") else { return nil }
            return try? Date.ISO8601FormatStyle(includingFractionalSeconds: time.contains(".")).parse(time)
        }
    }
    var name: String
    var type: String
    /// Groups only: the currently selected member.
    var now: String?
    /// Groups only: member names in core order.
    var all: [String]?
    var history: [Sample]?
    /// Opaque serial for this node configuration. Older cores omit it.
    var probeID: UInt64?
    /// The core hides groups it creates for itself (the `<target> · 可回退` fallback groups); never list those.
    var hidden: Bool?
    /// Whether the core says the node (or the group's current member) can carry UDP.
    var udp: Bool?
    /// Fixed option names reported by the native core; never values or credentials.
    var unsupported: [String]?

    /// A node a delay test measures: not a group or a built-in, and without options the core does not support.
    var isTestable: Bool { (unsupported?.isEmpty ?? true) && !ProxyTypeLabel.isGroupOrBuiltin(type) }

    /// Core-internal group: marked hidden by the controller, or carrying the fallback suffix the core uses for its
    /// direct-fallback groups or the entry suffix of a landing node's entry group.
    var isHiddenFromUser: Bool {
        // The built-in Tailscale outbound is the tailnet rules' target only: no node list, no picker, no delay test.
        hidden == true || name == TailscaleStatus.outboundName || name.hasSuffix(Self.fallbackSuffix) || name.hasSuffix(RoutingProfile.entrySuffix)
    }
    static let fallbackSuffix = RoutingRules.fallbackSuffix
}

/// Decoded `GET /providers/rules`: the rule sets the core has loaded. Only the fields the 规则 page uses
/// (never the source URL, which the controller does not send either).
struct RuleProvidersResponse: Decodable, Equatable, Sendable {
    struct Provider: Decodable, Equatable, Sendable {
        var name: String
        var ruleCount: Int
        var skipped: Int = 0
        /// When the data was last loaded or refreshed; nil when the core has none (Go's zero time).
        var updatedAt: Date?

        private enum Keys: String, CodingKey { case name, ruleCount, updatedAt, skipped }

        init(name: String, ruleCount: Int, updatedAt: Date? = nil, skipped: Int = 0) {
            self.name = name
            self.ruleCount = ruleCount
            self.skipped = skipped
            self.updatedAt = updatedAt
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: Keys.self)
            name = try c.decode(String.self, forKey: .name)
            ruleCount = try c.decodeIfPresent(Int.self, forKey: .ruleCount) ?? 0
            skipped = try c.decodeIfPresent(Int.self, forKey: .skipped) ?? 0
            updatedAt = Self.date(try c.decodeIfPresent(String.self, forKey: .updatedAt))
        }

        private static let iso8601 = Date.ISO8601FormatStyle()

        /// Go's RFC 3339 with up to nine fractional digits (`2026-10-07T12:00:00.123456789+08:00`); the zero time is nil.
        static func date(_ text: String?) -> Date? {
            guard var text, !text.hasPrefix("0001-") else { return nil }
            if let dot = text.firstIndex(of: "."), let zone = text[dot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
                text.removeSubrange(dot..<zone)
            }
            return try? iso8601.parse(text)
        }
    }

    var providers: [String: Provider]
}

enum DelayState: Equatable, Sendable {
    case unsupported([String])
    case unknown
    case testing
    case milliseconds(Int)
    case timeout
    case failed

    var isUnsupported: Bool { if case .unsupported = self { true } else { false } }
}

/// Result of `GET /proxies/{name}/delay`.
enum DelayResult: Equatable, Sendable {
    case milliseconds(Int)
    case timeout
    case failed

    var state: DelayState {
        switch self {
        case .milliseconds(let ms): return .milliseconds(ms)
        case .timeout: return .timeout
        case .failed: return .failed
        }
    }
}

/// Delays the app measured itself (测速). One holds until the core has a newer sample of the same node, so a result measured by
/// hand is never pinned over the core's later checks.
struct ManualDelays: Equatable, Sendable {
    private(set) var states: [String: DelayState] = [:]
    /// When each was measured; a test still running has none.
    private(set) var times: [String: Date] = [:]
    /// The running test of each node. Two can overlap (one node, then the whole group): the later one is waited for.
    private var requests: [String: UUID] = [:]

    /// The request `finish` needs to hand in its result.
    @discardableResult
    mutating func begin(_ name: String) -> UUID {
        let request = UUID()
        states[name] = .testing
        times.removeValue(forKey: name)
        requests[name] = request
        return request
    }

    /// Records the result of a test, unless a later test of the node began or its delay was dropped meanwhile.
    mutating func finish(_ request: UUID, with state: DelayState, for name: String, at date: Date = Date()) {
        guard requests[name] == request else { return }
        record(state, for: name, at: date)
    }

    mutating func record(_ state: DelayState, for name: String, at date: Date = Date()) {
        states[name] = state
        times[name] = date
        requests.removeValue(forKey: name)
    }

    mutating func remove(_ name: String) {
        states.removeValue(forKey: name)
        times.removeValue(forKey: name)
        requests.removeValue(forKey: name)
    }

    mutating func dropSuperseded(by response: ProxiesResponse, replacing previous: ProxiesResponse? = nil) {
        if let previous, previous.probePath != response.probePath {
            self = ManualDelays()
            return
        }
        for name in states.keys {
            guard let node = response.proxies[name], previous.map({ response.keepsNode(name, from: $0) }) ?? true else {
                remove(name)
                continue
            }
            if let date = times[name], let latest = node.history?.last?.measuredAt, latest > date {
                remove(name)
            }
        }
    }
}

/// When a measured delay no longer says how the node does now: it is too old, or it was measured on another network.
struct DelayFreshness: Equatable, Sendable {
    /// Twice the core's automatic interval on the platform (`url_test_interval_secs`: 300 s on the Mac, 1800 s on the iPhone), so a
    /// group in use, which is measured every interval, never shows an outdated delay.
    static let macMaxAge: TimeInterval = 600
    static let phoneMaxAge: TimeInterval = 3600

    var maxAge: TimeInterval
    /// When the device last joined a different network, if it did while the app ran.
    var networkChangedAt: Date? = nil

    func isOutdated(_ measuredAt: Date, now: Date = Date()) -> Bool {
        if let networkChangedAt, measuredAt < networkChangedAt { return true }
        return now.timeIntervalSince(measuredAt) > maxAge
    }
}

struct NodeRow: Identifiable, Equatable, Sendable {
    var id: String { name }
    var name: String
    /// Protocol as the core reports it, already made readable (`ProxyTypeLabel`).
    var type: String
    var delay: DelayState
    /// When `delay` was measured, only while it is outdated (`DelayFreshness`).
    var delayOutdatedAt: Date? = nil
    var isCurrent: Bool
    /// False for groups and DIRECT: a delay test would measure something other than a node.
    var isTestable: Bool
    /// A member that is itself a policy group (节点选择 → 自动选择).
    var isGroup = false
    /// Chained nodes only (链式代理): the second line of the row, or the problem that replaces it.
    var chainNote: ChainRules.Note? = nil
    /// The line of the node's path (LR1/LR2) as the tile says it: only `网关接管` when hijacked, nil otherwise.
    var line: String? = nil
    /// Formatted download speed from an on-demand quality test in this session (LR2); nil until measured.
    var downloadSpeed: String? = nil

    var displayName: String { ProxyTypeLabel.displayName(name) }
    /// Empty for built-ins, whose name already says it, and for a group member (its own type would repeat its name).
    var protocolText: String { ProxyTypeLabel.builtinName(name) == nil && !isGroup ? type : "" }
    /// The group member's cell says nothing; the tooltip says what it is.
    var protocolHelp: String? { isGroup ? String(localized: "策略组|one", defaultValue: "策略组") : nil }
}

/// The group types the app shows. Only a selector lets the user pick; the others choose by themselves.
enum PolicyGroupKind: String, Codable, Equatable, Sendable {
    case selector
    case urlTest
    case fallback

    init?(type: String) {
        switch type.lowercased() {
        case "selector": self = .selector
        case "urltest": self = .urlTest
        case "fallback": self = .fallback
        default: return nil
        }
    }

    var isManual: Bool { self == .selector }

    init(_ kind: RoutingProfile.Group.Kind) {
        switch kind {
        case .select: self = .selector
        case .urlTest: self = .urlTest
        case .fallback: self = .fallback
        }
    }

    var label: String {
        switch self {
        case .selector: return String(localized: "手动选择")
        case .urlTest: return String(localized: "自动选择")
        case .fallback: return String(localized: "故障转移")
        }
    }

    /// The tooltip of the group's type tag; nil for 手动选择, which has nothing to say. Matches the core's defaults
    /// (`config.go`, `profile.go`).
    func typeHelp(interval: Int? = nil, tolerance: Int? = nil) -> String? {
        switch self {
        case .selector:
            return nil
        case .urlTest:
            let seconds = interval.flatMap { $0 > 0 ? $0 : nil } ?? 300
            let milliseconds = tolerance.flatMap { $0 > 0 ? $0 : nil } ?? 100
            return String(localized: "每 \(seconds) 秒测速，快 \(String(milliseconds)) ms 以上才切换")
        case .fallback:
            let seconds = interval.flatMap { $0 > 0 ? $0 : nil } ?? 30
            return String(localized: "每 \(seconds) 秒测速，按顺序用第一个可用节点")
        }
    }
}

struct GroupSnapshot: Identifiable, Equatable, Sendable {
    enum Availability: Equatable, Sendable {
        case available
        /// The core deliberately hides an empty profile group, whose only member is REJECT.
        case empty
        /// Stored in the profile, but not present in the controller's current response.
        case notLoaded
    }

    var id: String { name }
    var name: String
    var kind: PolicyGroupKind
    /// The selected member (may itself be a group, e.g. 节点选择 → 自动选择).
    var current: String?
    /// The node that finally carries traffic: `current`, followed through nested groups.
    var currentNode: String?
    var currentDelay: DelayState
    /// When `currentDelay` was measured, only while it is outdated (`DelayFreshness`).
    var currentDelayOutdatedAt: Date? = nil
    var rows: [NodeRow]
    var availability: Availability = .available
    /// An automatic group listed from memory while Rabbo is off: which member it uses is not known until it runs, so the list
    /// row and the member table show none.
    var currentIsUnknown = false

    /// What the group list adds after the current node (UX10): only a delay test that found the node dead, the fact the row is
    /// looked at for (traffic through the group is broken). Milliseconds are the detail column's; DIRECT and REJECT have no latency.
    var listFailure: DelayState? {
        guard let node = currentNode, ProxyTypeLabel.builtinName(node) == nil else { return nil }
        switch currentDelay {
        case .timeout, .failed, .unsupported: return currentDelay
        case .milliseconds, .unknown, .testing: return nil
        }
    }

    /// The group's row in the list: the node that carries traffic (the chain is `currentText`'s, in the detail), nil when the
    /// group has nothing to show (the row says so with an icon).
    var listText: String? {
        guard availability == .available else { return nil }
        guard let shown = currentNode ?? current else { return "—" }
        return ProxyTypeLabel.displayName(shown)
    }

    /// The current member as the list and the header say it: through a nested group down to the node that carries traffic
    /// (`节点选择 → 香港 Reality`), `—` while the group has none.
    var currentText: String {
        if availability == .empty { return String(localized: "没有可用节点") }
        if availability == .notLoaded { return String(localized: "尚未加载") }
        guard let current else { return "—" }
        let shown = ProxyTypeLabel.displayName(current)
        guard let node = currentNode, node != current else { return shown }
        return "\(shown) → \(ProxyTypeLabel.displayName(node))"
    }
}

enum ProxyTypeLabel {
    static func text(for type: String) -> String {
        switch type.lowercased() {
        case "vless": return "VLESS"
        case "vmess": return "VMess"
        case "hysteria2": return "Hysteria 2"
        case "hysteria": return "Hysteria"
        case "tuic": return "TUIC"
        case "trojan": return "Trojan"
        case "shadowsocks": return "Shadowsocks"
        case "anytls": return "AnyTLS"
        case "socks5": return "SOCKS5"
        case "http": return "HTTP"
        case "direct": return String(localized: "直连")
        case "reject": return String(localized: "拦截")
        case "selector": return String(localized: "选择")
        case "urltest": return String(localized: "自动选择")
        case "fallback": return String(localized: "故障转移")
        case "loadbalance": return String(localized: "负载均衡")
        default: return type
        }
    }

    /// Built-in outbounds are shown by their Chinese name, so DIRECT is not repeated as its own protocol.
    static func builtinName(_ name: String) -> String? {
        switch name {
        case "DIRECT": return String(localized: "直连")
        case "REJECT", "REJECT-DROP": return String(localized: "拦截")
        default: return nil
        }
    }

    /// A subscription node is shown without the subscription id the core appends (`SubscriptionNodeNames`).
    static func displayName(_ name: String) -> String {
        builtinName(name) ?? (builtinGroups.contains(name) ? name.inAppLanguage : SubscriptionNodeNames.displayName(name))
    }

    /// The groups Rabbo itself makes. Their names are stored and compared as they are and shown in the interface's language; a group the
    /// owner made or renamed is shown as written.
    private static let builtinGroups = Set([CoreDefaults.selectGroup, CoreDefaults.autoGroup, DefaultProfile.legacyForeignAI]
        + DefaultProfile.serviceGroups + DefaultProfile.regions.map(\.name))

    static func isGroupOrBuiltin(_ type: String) -> Bool {
        ["selector", "urltest", "fallback", "loadbalance", "relay", "direct", "reject", "rejectdrop", "pass", "compatible"]
            .contains(type.lowercased())
    }
}

extension DelayState {
    /// The probe is a fresh connection plus an HTTPS request (two to four round trips), so a good node far away still
    /// reads 300–700 ms: up to fastThreshold is fast, from slowThreshold on slow (owner, 2026-11-08).
    static let fastThreshold = 500
    static let slowThreshold = 1000

    enum Level: Equatable, Sendable {
        case fast
        case normal
        case slow
        case timeout
    }

    var level: Level {
        switch self {
        case .milliseconds(let ms): return ms >= Self.slowThreshold ? .slow : ms <= Self.fastThreshold ? .fast : .normal
        case .timeout: return .timeout
        case .unknown, .testing, .failed, .unsupported: return .normal
        }
    }

    /// nil while a test is running (the view shows a spinner).
    var text: String? {
        switch self {
        case .unknown: return "—"
        case .testing: return nil
        case .milliseconds(let ms): return "\(ms) ms"
        case .timeout: return String(localized: "超时")
        case .failed: return String(localized: "失败")
        case .unsupported: return String(localized: "不支持")
        }
    }
}

extension ProxiesResponse {
    /// The delay of a node as the app shows it: measured this session wins over the core's last history
    /// sample (a sample of 0 records a failed test).
    func delay(of name: String, tested: [String: DelayState]) -> DelayState {
        if let options = proxies[name]?.unsupported, !options.isEmpty { return .unsupported(options) }
        if let measured = tested[name] { return measured }
        if let last = proxies[name]?.history?.last { return last.delay > 0 ? .milliseconds(last.delay) : .timeout }
        return .unknown
    }

    /// When the sample `delay(of:tested:)` shows was measured; nil without one and while a test runs.
    func measuredAt(of name: String, manual: ManualDelays) -> Date? {
        if manual.states[name] != nil { return manual.times[name] }
        return proxies[name]?.history?.last?.measuredAt
    }

    /// The nodes whose shown delay is outdated, with the time it was measured.
    func outdatedDelays(manual: ManualDelays, freshness: DelayFreshness, now: Date = Date()) -> [String: Date] {
        var outdated: [String: Date] = [:]
        for (name, entry) in proxies where entry.isTestable {
            guard let date = measuredAt(of: name, manual: manual) else { continue }
            let samplePath = entry.history?.last?.path
            let moved = manual.states[name] == nil && samplePath != nil && samplePath != probePath
            if moved || freshness.isOutdated(date, now: now) { outdated[name] = date }
        }
        return outdated
    }

    /// Follows `now` through nested groups to the node that carries traffic. Stops at a name that is not a
    /// group, and on a cycle.
    func leaf(of name: String) -> String {
        var name = name
        var seen: Set<String> = []
        while let entry = proxies[name], entry.all != nil, let next = entry.now, seen.insert(name).inserted {
            name = next
        }
        return name
    }

    /// The groups whose current member chain ends on DIRECT (`now` followed through nested groups).
    func groupsResolvingToDirect() -> Set<String> {
        Set(proxies.filter { $0.value.all != nil && $0.value.now != nil && leaf(of: $0.key) == ChainReading.directName }.keys)
    }

    /// Builds the member list of one group. A group member shows the delay of the node it currently resolves to.
    func snapshot(group: String, tested: [String: DelayState] = [:], outdated: [String: Date] = [:],
                  notes: [String: ChainRules.Note] = [:]) -> GroupSnapshot? {
        guard let entry = proxies[group], let members = entry.all, let kind = PolicyGroupKind(type: entry.type) else { return nil }
        let rows = members.filter { proxies[$0]?.isHiddenFromUser != true }.map { name -> NodeRow in
            let member = proxies[name]
            let type = member?.type ?? ""
            let isGroup = member?.all != nil
            let measured = isGroup ? leaf(of: name) : name
            return NodeRow(name: name, type: ProxyTypeLabel.text(for: type),
                           delay: delay(of: measured, tested: tested),
                           delayOutdatedAt: outdated[measured],
                           isCurrent: name == entry.now,
                           isTestable: member?.isTestable ?? false, isGroup: isGroup, chainNote: notes[name])
        }
        let node = entry.now.map { leaf(of: $0) }
        return GroupSnapshot(name: group, kind: kind, current: entry.now, currentNode: node,
                             currentDelay: node.map { delay(of: $0, tested: tested) } ?? .unknown,
                             currentDelayOutdatedAt: node.flatMap { outdated[$0] }, rows: rows)
    }

    /// Every selector / url-test / fallback group, in the order the core lists them (GLOBAL's member list
    /// is the config order); without GLOBAL, the app's own select group first, then the rest by name.
    func policyGroups(tested: [String: DelayState] = [:], outdated: [String: Date] = [:], notes: [String: ChainRules.Note] = [:],
                      profile: RoutingProfile? = nil) -> [GroupSnapshot] {
        let storedGroups = profile?.groups ?? []
        let storedNames = Set(storedGroups.map(\.name))
        let hollowNames = Set(storedNames.filter { name in
            RoutingProfile.isValidGroupName(name) && proxies[name]?.hidden == true && proxies[name]?.all == ["REJECT"]
        })
        var names = proxies.keys.filter {
            $0 != "GLOBAL" && PolicyGroupKind(type: proxies[$0]?.type ?? "") != nil &&
                (proxies[$0]?.isHiddenFromUser != true || hollowNames.contains($0))
        }
        // Keep every stored group reachable, including hollow groups and those not loaded yet. Internal fallback and entry
        // groups remain hidden because they are never explicit profile groups.
        names += storedGroups.map(\.name).filter { proxies[$0] == nil && RoutingProfile.isValidGroupName($0) }
        let order = proxies["GLOBAL"]?.all ?? []
        let rank = { (name: String) -> Int in
            if let index = order.firstIndex(of: name) { return index }
            if name == CoreDefaults.selectGroup { return -2 }
            if name == CoreDefaults.autoGroup { return -1 }
            if let index = storedGroups.firstIndex(where: { $0.name == name }) { return order.count + index }
            return Int.max
        }
        return names
            .sorted { (rank($0), $0) < (rank($1), $1) }
            .compactMap { name in
                if var group = snapshot(group: name, tested: tested, outdated: outdated, notes: notes) {
                    if hollowNames.contains(name) {
                        group.availability = .empty
                        group.rows = []
                        group.current = nil
                        group.currentNode = nil
                        group.currentDelay = .unknown
                        group.currentDelayOutdatedAt = nil
                    }
                    return group
                }
                guard let stored = storedGroups.first(where: { $0.name == name }) else { return nil }
                return GroupSnapshot(name: name, kind: PolicyGroupKind(stored.type), current: nil, currentNode: nil,
                                     currentDelay: .unknown, rows: [], availability: .notLoaded)
            }
    }
}

/// Decoded `GET /traffic/summary`: cumulative byte totals and active connection count without serialising every connection.
struct TrafficSummaryResponse: Decodable, Equatable, Sendable {
    var uploadTotal: Int64
    var downloadTotal: Int64
    var count: Int

    init(uploadTotal: Int64 = 0, downloadTotal: Int64 = 0, count: Int = 0) {
        self.uploadTotal = uploadTotal
        self.downloadTotal = downloadTotal
        self.count = count
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        uploadTotal = try container.decodeIfPresent(Int64.self, forKey: .uploadTotal) ?? 0
        downloadTotal = try container.decodeIfPresent(Int64.self, forKey: .downloadTotal) ?? 0
        count = try container.decodeIfPresent(Int.self, forKey: .count) ?? 0
    }

    private enum CodingKeys: String, CodingKey { case uploadTotal, downloadTotal, count }
}

/// Decoded `GET /traffic/days`: the core's ledger, one row per local day it counted. A row that does not check out is dropped.
struct TrafficDaysResponse: Decodable, Sendable {
    var days: [TrafficToday]

    private struct Row: Decodable { var date: String; var direct: Int64; var proxy: Int64 }
    private enum CodingKeys: String, CodingKey { case days }

    init(from decoder: Decoder) throws {
        days = try decoder.container(keyedBy: CodingKeys.self).decode([Row].self, forKey: .days)
            .compactMap { TrafficToday(day: $0.date, proxy: $0.proxy, direct: $0.direct) }
    }
}

/// Decoded `GET /traffic/minute` (OV3): the bytes the core counted per flow identity and exit in its latest sealed clock minute.
/// Identity is as the extension sent it (`MinuteApps` makes apps of it); the chain is outermost group first, the exit last.
struct TrafficMinute: Decodable, Equatable, Sendable {
    struct Row: Decodable, Equatable, Sendable {
        var inUser: String
        var process: String
        var processPath: String
        var chain: [String]
        var upload: Int64
        var download: Int64

        init(inUser: String = "", process: String = "", processPath: String = "", chain: [String] = [], upload: Int64 = 0, download: Int64 = 0) {
            self.inUser = inUser
            self.process = process
            self.processPath = processPath
            self.chain = chain
            self.upload = upload
            self.download = download
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            inUser = try container.decodeIfPresent(String.self, forKey: .inUser) ?? ""
            process = try container.decodeIfPresent(String.self, forKey: .process) ?? ""
            processPath = try container.decodeIfPresent(String.self, forKey: .processPath) ?? ""
            chain = try container.decodeIfPresent([String].self, forKey: .chain) ?? []
            upload = try container.decodeIfPresent(Int64.self, forKey: .upload) ?? 0
            download = try container.decodeIfPresent(Int64.self, forKey: .download) ?? 0
        }

        private enum CodingKeys: String, CodingKey { case inUser, process, processPath, chain, upload, download }
    }

    /// The span that was really counted. `to` is the minute boundary that closed it, which is what tells two minutes apart.
    var from: Date
    var to: Date
    /// Not exactly one clock minute: the first one after the core started, or one that covers a missed boundary (sleep).
    var partial: Bool
    var rows: [Row]

    init(from: Date, to: Date, partial: Bool = false, rows: [Row]) {
        self.from = from
        self.to = to
        self.partial = partial
        self.rows = rows
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        // Unix milliseconds on the wire.
        from = Date(timeIntervalSince1970: Double(try container.decode(Int64.self, forKey: .from)) / 1000)
        to = Date(timeIntervalSince1970: Double(try container.decode(Int64.self, forKey: .to)) / 1000)
        partial = try container.decodeIfPresent(Bool.self, forKey: .partial) ?? false
        rows = try container.decodeIfPresent([Row].self, forKey: .rows) ?? []
    }

    private enum CodingKeys: String, CodingKey { case from, to, partial, rows }
}
