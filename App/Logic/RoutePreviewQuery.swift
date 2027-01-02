import Foundation
import Network

/// What the 连接 search text may be to offer 试算 (RT1): a hostname with a dot, an IPv4 or IPv6 literal, optionally `:port`,
/// without spaces. Anything else is just a search.
struct RoutePreviewQuery: Equatable {
    var host: String
    var port: UInt16?

    static func parse(_ text: String) -> RoutePreviewQuery? {
        let text = text.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty, !text.contains(where: { $0.isWhitespace }) else { return nil }
        // [v6]:port and [v6]
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<close])
            guard IPv6Address(host) != nil else { return nil }
            let rest = text[text.index(after: close)...]
            if rest.isEmpty { return RoutePreviewQuery(host: host, port: nil) }
            guard rest.hasPrefix(":"), let port = parsePort(rest.dropFirst()) else { return nil }
            return RoutePreviewQuery(host: host, port: port)
        }
        if IPv6Address(text) != nil { return RoutePreviewQuery(host: text, port: nil) }
        var host = text
        var port: UInt16?
        if let colon = text.lastIndex(of: ":") {
            host = String(text[..<colon])
            guard let parsed = parsePort(text[text.index(after: colon)...]) else { return nil }
            port = parsed
        }
        // Only the dotted quad: the system's parser also reads `1.2.3` as an address.
        if host.split(separator: ".", omittingEmptySubsequences: false).count == 4, IPv4Address(host) != nil {
            return RoutePreviewQuery(host: host, port: port)
        }
        guard isHostname(host) else { return nil }
        return RoutePreviewQuery(host: host, port: port)
    }

    /// The port an inspector's text field holds: the number when it is a valid port, nil for anything else (the field goes back to
    /// the port in use).
    static func port(fromField text: String) -> UInt16? {
        guard let value = UInt16(text.trimmingCharacters(in: .whitespaces)), value > 0 else { return nil }
        return value
    }

    private static func parsePort(_ text: Substring) -> UInt16? {
        guard !text.isEmpty, text.allSatisfy(\.isASCII), let value = UInt16(text), value > 0 else { return nil }
        return value
    }

    /// Dotted labels of letters, digits, `-` and `_` (non-ASCII letters allowed: internationalised names); not all-numeric, which
    /// would be a malformed IPv4 address.
    private static func isHostname(_ host: String) -> Bool {
        guard host.contains("."), host.utf8.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        let tail = labels.last.map { host.hasSuffix(".") && $0.isEmpty } ?? false // one trailing dot is the root
        let checked = tail ? Array(labels.dropLast()) : labels
        guard checked.count >= 2 else { return false }
        for label in checked {
            guard !label.isEmpty, label.count <= 63, !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.allSatisfy({ $0 == "-" || $0 == "_" || $0.isLetter || $0.isNumber }) else { return false }
        }
        return !checked.allSatisfy { $0.allSatisfy(\.isNumber) }
    }
}

enum RoutePreviewNetwork: String, CaseIterable, Identifiable {
    case tcp, udp
    var id: String { rawValue }
    var label: String { rawValue.uppercased() }
}

/// One choice of the 应用 pop-up. `identity` is nil for 其他应用: no identity, the outbound mode's default path.
struct PreviewApp: Identifiable, Equatable {
    var id: String
    var name: String
    var identity: AppIdentity?
}

enum PreviewApps {
    static let otherID = "other"
    static let other = PreviewApp(id: otherID, name: String(localized: "其他应用"), identity: nil)
    /// How many recently seen apps the pop-up offers after the apps with a policy.
    static let recentLimit = 12

    /// The apps with a policy first (their policy's app identity), then the recently seen apps that no policy claims, then 其他应用.
    static func options(policies: [AppPolicy], recent: [AppIdentity]) -> [PreviewApp] {
        var result: [PreviewApp] = []
        var seen: Set<String> = []
        for policy in policies.sorted(by: { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }) {
            // A path entry (AP3) has no executable to ask about: a preview with it would run the default rules and say so wrongly.
            if policy.pathPattern != nil { continue }
            let identity = AppIdentity(policy: policy)
            guard seen.insert(identity.key).inserted else { continue }
            result.append(PreviewApp(id: identity.key, name: policy.displayName, identity: identity))
        }
        let policyIDs = Set(policies.map(\.id))
        var added = 0
        for identity in recent where added < recentLimit {
            if case .unknown = identity.kind { continue }
            if AppList.bundlePolicy(for: identity, in: policies) != nil { continue }
            if let match = identity.policyMatch, policyIDs.contains(AppList.id(for: match)) { continue }
            guard seen.insert(identity.key).inserted else { continue }
            result.append(PreviewApp(id: identity.key, name: identity.name, identity: identity))
            added += 1
        }
        return result + [other]
    }

    /// The app of the 连接 page's app filter when it is among the options, else 其他应用.
    static func defaultID(filter: AppFilter?, policies: [AppPolicy], options: [PreviewApp]) -> String {
        guard let filter else { return otherID }
        if let found = options.first(where: { $0.identity?.key == filter.key }) { return found.id }
        if let policyID = filter.policyID, let policy = policies.first(where: { $0.id == policyID }),
           let found = options.first(where: { $0.identity?.key == AppIdentity(policy: policy).key }) { return found.id }
        return otherID
    }

    /// The identity the extension decides with; nil for 其他应用.
    static func requestIdentity(_ app: AppIdentity?) -> RoutePreviewIdentity? {
        guard let app else { return nil }
        return RoutePreviewIdentity(executablePath: app.executablePath, bundleIdentifier: app.bundleIdentifier,
                                    signingIdentifier: app.signingIdentifier ?? app.bundleIdentifier ?? app.name,
                                    signedIdentifier: app.signed?.identifier, signedTeam: app.signed?.team)
    }
}

/// The extension's answer as the inputs `DecisionChain` takes for a real flow, so a preview and the flow it predicts read the same.
/// There is only one chain renderer; this builds a synthetic record and core info for it.
enum RoutePreviewChain {
    static func request(host: String, port: UInt16, network: RoutePreviewNetwork, app: PreviewApp) -> RoutePreviewRequest {
        RoutePreviewRequest(host: host, port: port, network: network.rawValue, identity: PreviewApps.requestIdentity(app.identity))
    }

    /// The app row of a preview for 其他应用.
    static let otherIdentity = AppIdentity(record: FlowRecord(timestamp: .distantPast, proto: "tcp", signingIdentifier: PreviewApps.other.name))

    static func make(host: String, port: UInt16, network: RoutePreviewNetwork, app: PreviewApp, result: RoutePreviewResult,
                     policies: [AppPolicy], configuredChains: [String: String] = [:], entryProblems: [String: String] = [:],
                     now: Date = Date()) -> DecisionChain {
        let identity = app.identity ?? otherIdentity
        let isLiteral = IPv4Address(host) != nil || IPv6Address(host) != nil
        let endpoint = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        let record = FlowRecord(
            timestamp: now, proto: network.rawValue, signingIdentifier: identity.signingIdentifier ?? "",
            executablePath: identity.executablePath, appBundleIdentifier: identity.bundleIdentifier,
            remoteHostname: isLiteral ? nil : host, remoteEndpoint: endpoint, handling: result.handling, reason: result.reason)
        var info = FlowCoreInfo(rule: result.rule, rulePayload: result.rulePayload, chain: result.chain,
                                mode: result.mode.flatMap(OutboundMode.init(rawValue:)))
        // What a real flow records when the core refuses it after the match: the same failure words, so the same rows.
        switch result.outcome {
        case FlowFailure.strictDirect, FlowFailure.udpUnsupported, FlowFailure.quicBlocked:
            info.failure = result.outcome
            info.closedAt = now
        default: break
        }
        let claiming = AppList.claimingPolicy(for: identity, in: policies)
        return DecisionChain.make(record: record, app: identity, info: info, activeSeconds: nil, ended: false,
                                  configuredChains: configuredChains,
                                  policyName: claiming?.displayName, policyPattern: claiming?.pathPattern,
                                  entryProblems: entryProblems)
    }
}
