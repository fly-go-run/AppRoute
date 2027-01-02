import Foundation

/// What the owner can do about a problem; the menu bar panel and the notification both offer it as one button.
enum ProblemAction: Equatable, Sendable {
    /// System Settings → Login Items & Extensions, where the system extension is allowed.
    case openSystemSettings
    /// The captive portal's login page.
    case openLoginPage
    /// The app's policy on the 应用 page (`AppPolicy.id`).
    case switchNode(appID: String)
    case openSubscriptions
    /// 规则, where the rule sets are.
    case openRules
    case openNetworkSettings
    /// The main window, where the activation view or the error is.
    case openWindow

    var title: String {
        switch self {
        case .openSystemSettings: return String(localized: "打开系统设置")
        case .openLoginPage: return String(localized: "打开登录页")
        case .switchNode: return String(localized: "切换节点")
        case .openSubscriptions: return String(localized: "打开订阅")
        case .openRules: return String(localized: "打开规则")
        case .openNetworkSettings: return String(localized: "打开网络设置")
        case .openWindow: return String(localized: "查看")
        }
    }

    /// Stable text for a notification's user info (never the app's name).
    var key: String {
        switch self {
        case .openSystemSettings: return "systemSettings"
        case .openLoginPage: return "loginPage"
        case let .switchNode(appID): return "switchNode:" + appID
        case .openSubscriptions: return "subscriptions"
        case .openRules: return "rules"
        case .openNetworkSettings: return "networkSettings"
        case .openWindow: return "window"
        }
    }

    init?(key: String) {
        switch key {
        case "systemSettings": self = .openSystemSettings
        case "loginPage": self = .openLoginPage
        case "subscriptions": self = .openSubscriptions
        case "rules": self = .openRules
        case "networkSettings": self = .openNetworkSettings
        case "window": self = .openWindow
        default:
            guard key.hasPrefix("switchNode:") else { return nil }
            self = .switchNode(appID: String(key.dropFirst("switchNode:".count)))
        }
    }

    /// The categories a notification's button is registered under: one per kind of action (the button's title is fixed per kind).
    static let kinds: [ProblemAction] = [.openSystemSettings, .openLoginPage, .switchNode(appID: ""), .openSubscriptions,
                                         .openRules, .openNetworkSettings, .openWindow]

    /// `key` without the app, for the category identifier.
    var kindKey: String { key.split(separator: ":", maxSplits: 1).first.map(String.init) ?? key }
}

/// One thing that needs the owner, as a row of the menu bar panel, the glyph's attention state and a notification say it.
struct Problem: Identifiable, Equatable, Sendable {
    /// In display order.
    enum Kind: Int, Comparable, Sendable {
        case systemExtension, needsLogin, network, networkConflict, strictBlocked, targetGone, subscription, ruleSets, rulesFallback, fakeIPState, systemProxy, startError, policyError

        static func < (lhs: Kind, rhs: Kind) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    /// Stable while the same problem lasts, so a notification is posted once and taken back when it clears.
    var id: String
    var kind: Kind
    /// The panel's row and the notification's title: the fact, nothing else.
    var text: String
    /// The tooltip of the line.
    var help: String?
    var action: ProblemAction?
    /// Needs the owner now (a notification is posted); the rest stay in the panel.
    var notifies = false
    /// Traffic is blocked or an app cannot work because of it, though no notification is posted (the extension is not
    /// running, a start failed, a local system proxy that nobody answers).
    var blocksTraffic = false
    /// An app a problem is about, for the event log: the list may show one line for several apps, the log keeps each app's own
    /// appearing and clearing.
    struct Subject: Equatable, Sendable {
        var name: String
        /// This app's traffic is blocked (a strict app), not rerouted.
        var blocksTraffic: Bool
    }

    var subjects: [Subject] = []

    /// The menu bar mark carries its badge only for these: what notifies or blocks traffic, not a rule set that failed to
    /// update or a subscription that still has nodes.
    var needsAttention: Bool { notifies || blocksTraffic }
}

/// A strict app's flow that failed through its node, as read from the flow log.
struct StrictFailure: Equatable, Sendable {
    var policyID: String
    var appName: String
    var at: Date
}

enum StrictFailures {
    /// How long a failure counts, and how many make a problem: one timeout can be the destination being down.
    static let window: TimeInterval = 60
    static let minimumFailures = 3

    /// The failures that say the node, not the destination, is the trouble: the core dialled through the app's node and it
    /// timed out, refused or failed the handshake. A strict-direct cut, a rule's REJECT and a QUIC block are by design.
    private static let nodeFailures: Set<String> = [FlowFailure.timeout, FlowFailure.refused, FlowFailure.auth]

    /// The flows of strict 代理 apps that failed within the window. `entries` is the recent flow list, `updates` the core's
    /// outcomes by flow id.
    static func recent(entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate], policies: [AppPolicy], now: Date) -> [StrictFailure] {
        let strict = Set(policies.filter { policy in
            if case .proxy = policy.action { return policy.strict }
            return false
        }.map(\.id))
        guard !strict.isEmpty else { return [] }
        var result: [StrictFailure] = []
        for entry in entries where entry.record.handling == .core {
            guard let update = updates[entry.id], let failure = update.failure, nodeFailures.contains(failure) else { continue }
            let at = update.closedAt ?? update.timestamp
            guard now.timeIntervalSince(at) <= window, at <= now.addingTimeInterval(5) else { continue }
            // The policy the 应用 page files the app under (a bundle or path pattern policy, else its own), judged against every
            // policy: an exact path policy takes a tool before any pattern does, strict or not.
            let policy = AppList.claimingPolicy(for: entry.app, in: policies)
                ?? entry.app.policyMatch.flatMap { match in policies.first { $0.id == AppList.id(for: match) } }
            guard let policy, strict.contains(policy.id) else { continue }
            result.append(StrictFailure(policyID: policy.id, appName: policy.displayName, at: at))
        }
        return result
    }
}

/// A subscription as the problem model needs it.
struct ProblemSubscription: Equatable, Sendable {
    var id: String
    var name: String
    var state: SubscriptionState?
}

/// Everything the problem list is computed from. Plain values the app already holds, so the computation is testable.
struct ProblemInputs {
    var extensionState: ExtensionState = .activated
    var proxyRunning = false
    /// The system's disconnect error for an extension that should be on (domain and code only, never a message).
    var disconnectError: String?
    var network: ExtensionNetworkState?
    var lastNetworkChange: Date?
    var strictFailures: [StrictFailure] = []
    var policies: [AppPolicy] = []
    var missingTargets: [String] = []
    var subscriptions: [ProblemSubscription] = []
    var ruleSetErrors: [String: String] = [:]
    /// The stored rules were refused at a start and the previous version is in force (RS0).
    var rulesFellBack = false
    /// The core cannot save its fake-IP mappings (增强模式).
    var fakeIPPersistFailing = false
    /// In 全局 and 直连 no rule set decides anything, so their download failures are not raised (the 规则 page still shows them).
    var outboundMode: OutboundMode = .rule
    var systemProxy: SystemProxyNotice?
    var networkConflict: NetworkConflict?
    var lastError: String?
    var policyError: String?
    var now = Date()
}

enum Problems {
    /// After a network change the extension is still settling: flows fail and the portal state flaps. Nothing is alarmed,
    /// and no notification is posted, until this has passed.
    static let networkSettleWindow: TimeInterval = 20

    /// The problems in display order. Empty when all is well.
    static func compute(_ input: ProblemInputs) -> [Problem] {
        var list: [Problem] = []
        if let problem = extensionProblem(input) { list.append(problem) }
        list += networkProblems(input)
        // Grey row only: while another VPN holds the routes the user cannot fix it from here, so no notification and no menu bar badge.
        if input.proxyRunning, let conflict = input.networkConflict {
            list.append(Problem(id: "networkConflict", kind: .networkConflict, text: "其他 VPN 可能影响网络",
                                help: conflict.help, action: .openNetworkSettings))
        }
        if let problem = strictBlocked(input) { list.append(problem) }
        list += targetGone(input)
        list += subscriptionProblems(input)
        if input.outboundMode == .rule, !input.ruleSetErrors.isEmpty {
            list.append(Problem(id: "ruleSets", kind: .ruleSets, text: "\(input.ruleSetErrors.count) 个规则集无法更新",
                             action: .openRules))
        }
        if input.rulesFellBack {
            list.append(Problem(id: "rulesFallback", kind: .rulesFallback, text: "规则无法生效，已使用上一次的版本", action: .openRules))
        }
        // A grey row only: nothing is blocked now and the owner cannot fix the disk from here.
        if input.fakeIPPersistFailing {
            list.append(Problem(id: "fakeIPState", kind: .fakeIPState, text: "增强模式状态无法保存", help: "无法写入磁盘，重启后部分连接可能失败"))
        }
        if let problem = systemProxy(input) { list.append(problem) }
        // The start and policy errors are the app's own words about the last action; shown as they are.
        if let error = input.lastError { list.append(Problem(id: "startError", kind: .startError, text: error, action: .openWindow, blocksTraffic: true)) }
        if let error = input.policyError { list.append(Problem(id: "policyError", kind: .policyError, text: error, action: .openWindow, blocksTraffic: true)) }
        return list.sorted { $0.kind < $1.kind }
    }

    /// Whether a change of the network was seen within the settle window.
    static func isSettling(lastNetworkChange: Date?, now: Date) -> Bool {
        guard let lastNetworkChange else { return false }
        return now.timeIntervalSince(lastNetworkChange) < networkSettleWindow
    }

    // MARK: Extension

    private static func extensionProblem(_ input: ProblemInputs) -> Problem? {
        let state = input.extensionState
        if !state.isUsable(proxyRunning: input.proxyRunning) {
            switch state {
            // Waiting on the system, not on the owner.
            case .checking, .requesting, .deactivating: break
            default:
                guard let line = state.statusLine else { break }
                let action: ProblemAction = (state == .awaitingApproval || state == .disabled) ? .openSystemSettings : .openWindow
                // Only a switch-off the owner did not ask for is announced; the activation view already asks for the rest.
                return Problem(id: "extension", kind: .systemExtension, text: line, action: action, notifies: state == .disabled,
                               blocksTraffic: true)
            }
        }
        // The system stopped the extension with an error while it should run (the owner's own stop carries none).
        if !input.proxyRunning, let error = input.disconnectError {
            return Problem(id: "extension", kind: .systemExtension, text: "系统扩展已断开", help: error,
                           action: .openSystemSettings, notifies: true, blocksTraffic: true)
        }
        return nil
    }

    // MARK: Network

    static let needsLoginText = "需要登录 Wi-Fi"
    static let networkDownText = "网络不可用"

    /// The network problem the panel would say for this state, for the places that must say the same word (诊断 names it before it
    /// probes anything). nil when the network is usable or unknown.
    static func networkProblemText(_ state: ExtensionNetworkState?) -> String? {
        switch state {
        case .needsLogin?: return needsLoginText
        case .noInternet?, .offline?: return networkDownText
        case .online?, .asleep?, .checking?, nil: return nil
        }
    }

    private static func networkProblems(_ input: ProblemInputs) -> [Problem] {
        switch input.network {
        case .needsLogin?:
            return [Problem(id: "needsLogin", kind: .needsLogin, text: needsLoginText, action: .openLoginPage, notifies: true)]
        case .noInternet?:
            return [Problem(id: "network", kind: .network, text: networkDownText, help: "已连接，但无法访问互联网", action: .openNetworkSettings)]
        case .offline?:
            return [Problem(id: "network", kind: .network, text: networkDownText, help: "没有网络连接", action: .openNetworkSettings)]
        case .online?, .asleep?, .checking?, nil:
            return []
        }
    }

    private static func strictBlocked(_ input: ProblemInputs) -> Problem? {
        // Only a settled, online network: failures while the path changes or the Mac wakes are the transition, not the node.
        guard input.network == .online, !isSettling(lastNetworkChange: input.lastNetworkChange, now: input.now) else { return nil }
        var counts: [String: (name: String, count: Int)] = [:]
        for failure in input.strictFailures where input.now.timeIntervalSince(failure.at) <= StrictFailures.window {
            counts[failure.policyID, default: (failure.appName, 0)].count += 1
        }
        let failing = counts.filter { $0.value.count >= StrictFailures.minimumFailures }
            .sorted { ($1.value.count, $0.key) < ($0.value.count, $1.key) }
        guard let first = failing.first else { return nil }
        let text = failing.count == 1 ? "「\(first.value.name)」的节点不可用" : "\(failing.count) 个应用的节点不可用"
        return Problem(id: "strictBlocked", kind: .strictBlocked, text: text, help: "严格模式下不会改走直连",
                       action: .switchNode(appID: first.key), notifies: true,
                       subjects: failing.map { Problem.Subject(name: $0.value.name, blocksTraffic: true) })
    }

    // MARK: Targets

    /// One problem per gone node, naming the app that points at it (or how many do). A strict app stays blocked (the red mark);
    /// a non-strict one follows the fallback order (R1), which the text says. Both notify once.
    private static func targetGone(_ input: ProblemInputs) -> [Problem] {
        input.missingTargets.sorted().compactMap { target in
            let apps = input.policies.filter { policy in
                if case let .proxy(name) = policy.action { return name == target }
                return false
            }
            guard let first = apps.first else { return nil }
            let blocked = apps.contains(where: \.strict)
            var text = apps.count == 1 ? "「\(first.displayName)」的目标已失效" : "\(apps.count) 个应用的目标已失效"
            var help: String?
            if !blocked {
                // One fact: what the app does now; why is the tooltip.
                text = apps.count == 1 ? "「\(first.displayName)」已改用自动选择" : "\(apps.count) 个应用已改用自动选择"
                help = "目标已失效"
            } else if apps.contains(where: { !$0.strict }) {
                help = "严格模式的应用已被拦截，其他应用现在使用自动选择"
            } else {
                help = "严格模式下已被拦截"
            }
            return Problem(id: "targetGone:" + target, kind: .targetGone, text: text, help: help,
                           action: .switchNode(appID: (apps.first(where: \.strict) ?? first).id), notifies: true, blocksTraffic: blocked,
                           subjects: apps.map { Problem.Subject(name: $0.displayName, blocksTraffic: $0.strict) })
        }
    }

    // MARK: Subscriptions

    private static func subscriptionProblems(_ input: ProblemInputs) -> [Problem] {
        input.subscriptions.compactMap { subscription in
            guard let state = subscription.state else { return nil }
            switch SubscriptionStanding.of(state, now: input.now) {
            case .expired?:
                return Problem(id: "subscription:\(subscription.id):expired", kind: .subscription, text: "「\(subscription.name)」已到期",
                               action: .openSubscriptions, notifies: true)
            case .usedUp?:
                return Problem(id: "subscription:\(subscription.id):usedUp", kind: .subscription, text: "「\(subscription.name)」流量已用完",
                               action: .openSubscriptions, notifies: true)
            default:
                let failed = state.error.map { $0 != "duplicate-name" } ?? false
                guard failed, state.nodes == 0 else { return nil }
                return Problem(id: "subscription:\(subscription.id):failed", kind: .subscription, text: "「\(subscription.name)」没有节点",
                               action: .openSubscriptions)
            }
        }
    }

    // MARK: System proxy

    /// Only a local proxy that nobody answers: it breaks the apps that follow it. A proxy on another host and a PAC file are what
    /// a company network sets on purpose, so they raise nothing.
    private static func systemProxy(_ input: ProblemInputs) -> Problem? {
        guard input.proxyRunning, let notice = input.systemProxy, notice.nothingListens,
              let local = notice.findings.first(where: { $0.isLocal && $0.address != nil }), let address = local.address else { return nil }
        return Problem(id: "systemProxy", kind: .systemProxy, text: "系统代理 \(address) 无响应",
                       help: "\(local.kind.rawValue) 代理，没有程序在监听", action: .openNetworkSettings, blocksTraffic: true)
    }
}
