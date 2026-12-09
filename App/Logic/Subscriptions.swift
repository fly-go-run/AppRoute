import Foundation
import os

/// Names of subscription nodes. The core names them `<original name> · <subscription id>` (`core/engine/subscriptions.go`,
/// `subNameSep`); app policies, rules and chains refer to that internal name, while the UI shows the original one. Which ids
/// exist is registered here, so a node of a local share link whose name happens to end in ` · x` is never cut.
enum SubscriptionNodeNames {
    static let separator = " · "

    private static let known = OSAllocatedUnfairLock<[String: String]>(initialState: [:])

    /// The subscriptions and local YAML sources of the stored profile (id -> display name); called whenever the configuration
    /// changes. A local source names its nodes exactly like a subscription (`<original name> · <id>`).
    static func register(_ subscriptions: [RoutingProfile.Subscription], localSources: [RoutingProfile.LocalSource] = []) {
        let names = Dictionary((subscriptions.map { ($0.id, $0.name) }) + (localSources.map { ($0.id, $0.name) }), uniquingKeysWith: { first, _ in first })
        known.withLock { $0 = names }
    }

    static func internalName(original: String, id: String) -> String { original + separator + id }

    /// The original name and the subscription id of a node name, or nil when it is no registered subscription's.
    static func split(_ name: String) -> (original: String, id: String)? {
        guard let range = name.range(of: separator, options: .backwards) else { return nil }
        let id = String(name[range.upperBound...])
        guard known.withLock({ $0[id] != nil }) else { return nil }
        return (String(name[..<range.lowerBound]), id)
    }

    /// The name as the UI shows it: without the subscription id, and a 🇹🇼 in it shown as 🇨🇳 (`NodeFlag.display`). Every node and
    /// group name goes through here on its way to a view, so the replacement is made once; stored names, rules, the core's
    /// selection and rename keep the original.
    static func displayName(_ name: String) -> String { NodeFlag.display(split(name)?.original ?? name) }

    /// The display name of the subscription `id`, nil when unknown.
    static func subscriptionName(of id: String) -> String? { known.withLock { $0[id] } }

    /// The name of the node together with its subscription, for the places where the original name alone is ambiguous
    /// (two sources with a node of the same name in one menu).
    static func qualifiedName(_ name: String) -> String {
        guard let parts = split(name), let source = subscriptionName(of: parts.id) else { return name }
        return "\(NodeFlag.display(parts.original))（\(source)）"
    }

    /// The display protocol of a mihomo config `type`.
    static func protocolLabel(_ type: String) -> String {
        switch type.lowercased() {
        case "ss": return "Shadowsocks"
        case "ssr": return "ShadowsocksR"
        case "vmess": return "VMess"
        case "vless": return "VLESS"
        case "trojan": return "Trojan"
        case "hysteria": return "Hysteria"
        case "hysteria2": return "Hysteria 2"
        case "tuic": return "TUIC"
        case "socks5": return "SOCKS5"
        case "http": return "HTTP"
        case "wireguard": return "WireGuard"
        case "anytls": return "AnyTLS"
        case "snell": return "Snell"
        default: return type
        }
    }
}

/// A subscription as 全部节点 lists it: its display name and its nodes (read-only; the app only knows their names and protocols).
struct SubscriptionNodeSection: Identifiable, Equatable, Sendable {
    struct Node: Identifiable, Equatable, Sendable {
        /// The name the core uses: what policies, rules and chains refer to.
        var id: String
        var name: String
        var protocolLabel: String
        /// `host:port` as the core reports it; empty when it did not.
        var hostPort: String
        /// How the node connects, worded like a manual node's (`NodeConnectionFacts`); nil when the core did not report it (an
        /// older core or cached state) or the node has none (security `none`).
        var transport: String? = nil
        var security: String? = nil
        var sni: String? = nil
        var flow: String? = nil

        /// The inspector's 协议 (安全 says Reality there).
        var inspectorProtocol: String { NodeConnectionFacts.inspectorProtocol(protocolLabel, security: security) }

        /// `hostPort` split the way a manual node's server and port are: the host without brackets, and the port when there is one.
        var server: String { Self.split(hostPort).host }
        var port: Int? { Self.split(hostPort).port }

        private static func split(_ text: String) -> (host: String, port: Int?) {
            if text.hasPrefix("["), let close = text.firstIndex(of: "]") {
                let host = String(text[text.index(after: text.startIndex)..<close])
                return (host, Int(text[text.index(after: close)...].dropFirst()))
            }
            // More than one colon is a bare IPv6 address.
            guard text.filter({ $0 == ":" }).count == 1, let colon = text.firstIndex(of: ":") else { return (text, nil) }
            return (String(text[..<colon]), Int(text[text.index(after: colon)...]))
        }
    }

    var id: String
    var name: String
    var nodes: [Node]

    /// One section per subscription of the profile, in its order, from the cached or reported states. A subscription without a
    /// state yet has no nodes and no section.
    static func sections(subscriptions: [RoutingProfile.Subscription], states: [String: SubscriptionState],
                         localSources: [RoutingProfile.LocalSource] = []) -> [SubscriptionNodeSection] {
        // A local YAML source (an imported Clash file) is listed like a subscription, after them, named after the file.
        let sources = subscriptions.map { (id: $0.id, name: $0.name) } + localSources.map { (id: $0.id, name: $0.name) }
        return sources.compactMap { subscription in
            guard let state = states[subscription.id], !state.nodeList.isEmpty else { return nil }
            let nodes = state.nodeList.map { reported -> Node in
                let security = NodeConnectionFacts.securityLabel(reported: reported.security)
                return Node(id: SubscriptionNodeNames.internalName(original: reported.name, id: subscription.id), name: reported.name,
                            protocolLabel: NodeConnectionFacts.protocolLabel(SubscriptionNodeNames.protocolLabel(reported.type), security: security),
                            hostPort: reported.server ?? "", transport: NodeConnectionFacts.transportLabel(reported: reported.transport),
                            security: security, sni: reported.sni, flow: reported.flow)
            }
            return SubscriptionNodeSection(id: subscription.id, name: subscription.name, nodes: nodes)
        }
    }
}

/// What the account behind a subscription says, apart from a failed update: shared by the row and the problem line, so both
/// call a subscription expired or used up at the same moment.
enum SubscriptionStanding: Equatable {
    case expired(Date)
    case usedUp
    /// 90 % or more of the quota (less than all of it), as a whole percent.
    case nearlyUsedUp(percent: Int)

    static let nearlyUsedUpShare = 0.9

    /// Expired wins over used up, which wins over nearly used up; nil when the account is fine or reports nothing.
    static func of(_ state: SubscriptionState, now: Date) -> SubscriptionStanding? {
        if let expire = state.expire, expire > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(expire))
            if date <= now { return .expired(date) }
        }
        guard let total = state.total, total > 0 else { return nil }
        let used = state.used ?? 0
        if used >= total { return .usedUp }
        let share = Double(used) / Double(total)
        return share >= nearlyUsedUpShare ? .nearlyUsedUp(percent: Int(share * 100)) : nil
    }
}

/// What the subscription's row and its header on the tiles say in their tooltip. Lives here, not beside the views, so tests reach it.
enum SubscriptionHelp {
    /// The facts every row has: when it was updated, whether it updates by itself now (never said for a manual subscription, whose
    /// tooltip already says 不自动更新), the node count, expiry and source host.
    static func text(_ row: SubscriptionRow, isServing: Bool) -> String {
        var lines: [String] = []
        if let updated = row.updated { lines.append(updated) }
        if !isServing && !row.isManual { lines.append("启动后自动更新") }
        if !row.tooltip.isEmpty { lines.append(row.tooltip) }
        return lines.joined(separator: "\n")
    }
}

/// How a subscription row reads: the name with one caption (the age), one value on the trailing side (usage), and one grey
/// word in its place only for an exception (a failed update, an expiry within a week). Everything else is the tooltip.
struct SubscriptionRow: Identifiable, Equatable {
    /// An exception on the trailing side: one grey word and the reason for its tooltip.
    struct Status: Equatable {
        var word: String
        var help: String
        /// The red triangle: used up or expired with no node left. `没有节点` alone never has it (the groups left empty carry their own).
        var blocksTraffic = false
    }

    var id: String
    var name: String
    /// `1 小时前更新`, `未更新` until a successful refresh; nil while a failure leaves no node (the status says it).
    var updated: String?
    /// `12.4 / 200 GB` (used / total), when the server reports a quota.
    var usage: String?
    /// Fraction of quota consumed (0...1), nil when total is unknown or 0.
    var usageShare: Double? = nil
    /// The tooltip of the usage figure when the quota is nearly gone (`流量将用完`): the figure stays, the warning is not a word beside it.
    var usageHelp: String?
    /// Replaces the usage, one exception at a time: `已到期` (wins over a failed update), `流量已用完` or a failure (`无法更新` while the
    /// last data is used, `没有节点` when nothing usable is left), or an expiry within `expiryWarningDays` (`3 天后到期`).
    var status: Status?
    /// The row's tooltip: node count, expiry date and the source host; never a subscription URL, userinfo, path, query or fragment.
    var tooltip: String
    /// The subscription is never updated by itself (SUB2): nothing about "later" or "stale" is said for it.
    var isManual = false
    /// `略过 2 个重名节点`: not a failure, but a node the user may look for.
    var note: String?

    static let expiryWarningDays = 7

    /// The rows 概览's 订阅 card lists: the subscriptions that report usage (used / total). One with no quota (a trial with no nodes
    /// and nothing to count) has nothing to show there; 订阅… still lists every subscription.
    static func overviewRows(_ rows: [SubscriptionRow]) -> [SubscriptionRow] { rows.filter { $0.usage != nil } }

    static func make(subscription: RoutingProfile.Subscription, state: SubscriptionState?, sourceHost: String? = nil, now: Date = Date(),
                     calendar: Calendar = .current) -> SubscriptionRow {
        var row = SubscriptionRow(id: subscription.id, name: subscription.name, updated: "未更新", tooltip: "")
        row.isManual = subscription.interval == RoutingProfile.Subscription.manualInterval
        var facts: [String] = []
        let source = sourceHost.map { "来源 \($0)" }
        // Not a status: a subscription that is never updated by itself is not stale for being old.
        let manual = row.isManual ? "不自动更新" : nil
        guard let state else {
            row.tooltip = [manual, source].compactMap { $0 }.joined(separator: "\n")
            return row
        }
        row.usage = usageText(state)
        if let total = state.total, total > 0, let used = state.used {
            row.usageShare = min(max(Double(used) / Double(total), 0), 1)
        }
        let failed = state.error.map { $0 != "duplicate-name" } ?? false
        let failure = failed ? SubscriptionFailure.text(kind: state.error, reason: state.reason) : nil
        // A failure with no node says it all (`没有节点` already explains why there is nothing to list), so it is never joined by 未更新.
        let updatedAt = state.updatedAt.map { Date(timeIntervalSince1970: TimeInterval($0) / 1000) }
        if failed && state.nodes == 0 {
            row.updated = nil
        } else {
            facts.append("\(state.nodes) 个节点")
            row.updated = updatedAt.map { updatedText($0, now: now) } ?? "未更新"
        }
        var expiryDate: String?
        var expiresSoon: Status?
        if let expire = state.expire, expire > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(expire))
            let parts = calendar.dateComponents([.year, .month, .day], from: date)
            if let y = parts.year, let m = parts.month, let d = parts.day {
                expiryDate = String(format: "%04d-%02d-%02d", y, m, d)
                facts.append("到期 " + (expiryDate ?? ""))
            }
            let left = date.timeIntervalSince(now)
            if left > 0, left < Double(expiryWarningDays) * 86400 {
                expiresSoon = Status(word: "\(Int((left / 86400).rounded(.up))) 天后到期", help: "订阅即将到期")
            }
        }
        let noNodes = state.nodes == 0
        switch SubscriptionStanding.of(state, now: now) {
        case .expired?:
            // Expired wins over a failed update: the server refuses an expired account, so the failure is a consequence.
            let help = (expiryDate.map { "订阅已于 \($0) 到期" } ?? "订阅已到期") + (failure.map { "\n" + $0 } ?? "")
            row.status = Status(word: "已到期", help: help, blocksTraffic: noNodes)
        case .usedUp?:
            row.status = Status(word: "流量已用完", help: "已用 \(row.usage ?? "")", blocksTraffic: noNodes)
        default:
            if let failure {
                row.status = state.nodes > 0
                    ? Status(word: "无法更新", help: failure + "，用的是上次的数据")
                    : Status(word: "没有节点", help: failure)
            } else if let expiresSoon {
                row.status = expiresSoon
            } else if case let .nearlyUsedUp(percent)? = SubscriptionStanding.of(state, now: now) {
                row.usageHelp = "流量将用完，已用 \(percent)%"
            }
        }
        if let duplicates = state.duplicates, duplicates > 0 { row.note = "略过 \(duplicates) 个重名节点" }
        row.tooltip = ([manual] + facts + [source]).compactMap { $0 }.joined(separator: "\n")
        return row
    }

    private static func usageText(_ state: SubscriptionState) -> String? {
        guard let total = state.total, total > 0 else { return nil }
        // The unit is said once when both sides share it (`12.4 / 200 GB`).
        let used = bytes(state.used ?? 0).split(separator: " ").map(String.init)
        let all = bytes(total).split(separator: " ").map(String.init)
        if used.count == 2, all.count == 2, used[1] == all[1] { return "\(used[0]) / \(all.joined(separator: " "))" }
        return "\(used.joined(separator: " ")) / \(all.joined(separator: " "))"
    }

    private static func bytes(_ count: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: count, countStyle: .decimal)
    }

    /// `8 小时前更新`; `刚刚更新` inside the first minute. The same age text as the rule-set rows.
    private static func updatedText(_ date: Date, now: Date) -> String { RuleSetRow.age(of: date, now: now) + "更新" }
}

/// Edits of the stored configuration that a subscription operation implies, as plain functions on `ProxyConfiguration` so the
/// cascade can be tested without the controller. The URL goes to `secretURLs` and nowhere else.
enum SubscriptionEdit {
    static let intervals: [(seconds: Int, label: String)] = [(21600, "6 小时"), (43200, "12 小时"), (86400, "24 小时"),
        (RoutingProfile.Subscription.manualInterval, "不自动更新"),
    ]

    /// The Picker's selection for a stored interval: itself when it is one of `intervals` (including 不自动更新), else the
    /// default (a profile written by hand or by a later version).
    static func pickerValue(for interval: Int) -> Int {
        intervals.contains { $0.seconds == interval } ? interval : RoutingProfile.Subscription.defaultInterval
    }

    enum Problem: Error, Equatable {
        case emptyName
        case invalidURL
        case unknown
        /// The last node source: the core takes no configuration without a share link or a subscription.
        case lastSource

        var text: String {
            switch self {
            case .emptyName: return "填写名称"
            case .invalidURL: return "地址需要以 http:// 或 https:// 开头"
            case .unknown: return "找不到这个订阅"
            case .lastSource: return "至少保留一个节点或订阅"
            }
        }
    }

    /// An http or https URL with a host; the same check the core makes. Returns the trimmed text.
    static func validURL(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed), let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https", let host = components.host, !host.isEmpty,
              !trimmed.contains(where: { $0.isNewline }),
              !host.contains(where: { $0.isWhitespace || "/@?#\\".contains($0) }), components.url != nil else { return nil }
        return trimmed
    }

    /// The only part of a subscription address the UI can reveal. It cannot fall back to the raw string on parse failure.
    static func sourceHost(_ text: String?) -> String? {
        guard let text, let valid = validURL(text) else { return nil }
        return URLComponents(string: valid)?.host
    }

    /// A short id the core accepts (`[A-Za-z0-9_-]{1,32}`) that no subscription has: 8 lowercase letters and digits.
    static func newID(avoiding existing: Set<String>, using generator: inout some RandomNumberGenerator) -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        while true {
            let id = String((0..<8).map { _ in alphabet.randomElement(using: &generator) ?? "a" })
            if !existing.contains(id) { return id }
        }
    }

    static func adding(name: String, url: String, interval: Int, id: String, to configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        guard let address = validURL(url) else { return .failure(.invalidURL) }
        // A blank name is the address's host (never the path or query: those can hold a token).
        let typed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = typed.isEmpty ? (URLComponents(string: address)?.host ?? "订阅") : typed
        var result = configuration
        var profile = result.profile ?? RoutingProfile()
        profile.subscriptions.append(.init(id: id, name: trimmedName, interval: interval))
        result.profile = profile
        result.secretURLs[id] = address
        return .success(result)
    }

    /// Display name only: the id and everything that refers to the subscription's nodes stay.
    static func renaming(_ id: String, to name: String, in configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failure(.emptyName) }
        guard var profile = configuration.profile, let index = profile.subscriptions.firstIndex(where: { $0.id == id }) else { return .failure(.unknown) }
        profile.subscriptions[index].name = trimmed
        var result = configuration
        result.profile = profile
        return .success(result)
    }

    /// A new address (and interval) for the subscription; the name and id stay.
    static func updating(_ id: String, url: String?, interval: Int, in configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        guard var profile = configuration.profile, let index = profile.subscriptions.firstIndex(where: { $0.id == id }) else { return .failure(.unknown) }
        var result = configuration
        if let url {
            guard let address = validURL(url) else { return .failure(.invalidURL) }
            result.secretURLs[id] = address
        }
        profile.subscriptions[index].interval = interval
        result.profile = profile
        return .success(result)
    }

    /// The configuration without the subscription and its URL. App policies, rules and chains that name its nodes are left as
    /// they are: the core reports those targets missing and blocks them (a strict app is never sent anywhere else).
    static func deleting(_ id: String, from configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        guard var profile = configuration.profile, profile.subscriptions.contains(where: { $0.id == id }) else { return .failure(.unknown) }
        // Refused before anything is saved: the core would refuse a configuration without a node source and the stored copy would
        // drift from the running core.
        if profile.subscriptions.count == 1, !configuration.hasShareLinks, profile.localSources.isEmpty { return .failure(.lastSource) }
        profile.subscriptions.removeAll { $0.id == id }
        var result = configuration
        result.profile = profile
        result.secretURLs[id] = nil
        return .success(result)
    }

    /// Undoes an add that the core refused: only the added subscription and its address go, from the configuration as it is now.
    /// Whatever changed while the fetch ran (app policies, rules, other nodes) stays.
    static func rollingBack(_ id: String, from configuration: ProxyConfiguration) -> ProxyConfiguration {
        var result = configuration
        result.profile?.subscriptions.removeAll { $0.id == id }
        result.secretURLs[id] = nil
        return result
    }

    /// The core names of a subscription's nodes, from its last state.
    static func nodeNames(of id: String, state: SubscriptionState?) -> Set<String> {
        Set((state?.nodeList ?? []).map { SubscriptionNodeNames.internalName(original: $0.name, id: id) })
    }
}

/// The last known state of every subscription, kept by the app so 全部节点 lists the nodes while the proxy is off. Names,
/// protocols, counts and times only (`SubscriptionState` has no field for a URL, a server or a credential).
struct SubscriptionStateCache {
    let fileURL: URL

    /// `~/Library/Application Support/AppRoute/subscriptions.json`
    static func defaultFileURL() -> URL {
        ConfigurationBackup.defaultFileURL().deletingLastPathComponent().appendingPathComponent("subscriptions.json")
    }

    func load() -> [String: SubscriptionState] {
        guard let data = try? Data(contentsOf: fileURL),
              let states = try? JSONDecoder().decode([String: SubscriptionState].self, from: data) else { return [:] }
        return states
    }

    func save(_ states: [String: SubscriptionState]) {
        let directory = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(states), (try? data.write(to: fileURL, options: .atomic)) != nil else { return }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }

    /// `states` after a status report: the reported ones replace the held ones, and only the profile's subscriptions are kept.
    static func merged(_ held: [String: SubscriptionState], reported: [SubscriptionState]?, subscriptions: [RoutingProfile.Subscription],
                       localSources: [RoutingProfile.LocalSource] = []) -> [String: SubscriptionState] {
        var result = held
        for state in reported ?? [] {
            // A core that has nothing yet (no cache, the first download still running) says nothing about the nodes the app
            // listed before: they stay until the core has something to say.
            if state.nodes == 0, state.updatedAt == nil, state.error == nil, let old = held[state.id], !old.nodeList.isEmpty { continue }
            result[state.id] = state
        }
        let ids = Set(subscriptions.map(\.id) + localSources.map(\.id))
        return result.filter { ids.contains($0.key) }
    }
}
