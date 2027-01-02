import Foundation

/// What the log and the controller know about the core's side of a flow. Facts from the extension's `FlowUpdate` win;
/// the controller's live view fills what the update has not reported (yet).
struct FlowCoreInfo: Equatable {
    var rule: String?
    var rulePayload: String?
    /// Outermost group first, final node last.
    var chain: [String]?
    var upload: Int64?
    var download: Int64?
    var closedAt: Date?
    /// Why the extension ended the flow after it started (`policy-changed`, sticky across updates), or the core's token for
    /// a failure the kind alone does not explain.
    var reason: String?
    /// The core's classified dial failure (`FlowFailure`) and the time it spent dialing.
    var failure: String?
    var elapsedMs: Int64?
    /// The host the core sniffed for a flow the app opened with an IP only.
    var effectiveHost: String?
    /// The entry a chained node dialled through (`FlowUpdate.entry`): the hidden entry group, if any, then the node.
    var entry: [String]?
    /// Who answered a port-53 flow the core handled itself (`FlowDNS`); nil for every other flow.
    var dns: String?
    /// The outbound mode when the rule that decided the flow is its `MATCH` (`FlowUpdate.mode`); nil otherwise.
    var mode: OutboundMode?

    static let none = FlowCoreInfo()

    /// The core could not dial. A core that classifies failures says so (`failure`, with the rule and chain it
    /// reached); `rejected` is a REJECT rule, not a failure. An older update carries nothing but `closedAt` (no rule,
    /// no chain, no traffic), which is read as a failure too. Shown as a failure, not as an unknown rule.
    var isDialFailure: Bool {
        if let failure { return closedAt != nil && failure != FlowFailure.rejected && failure != FlowFailure.quicBlocked }
        return closedAt != nil && rule == nil && chain == nil && reason != FlowReason.policyChanged
            && (upload ?? 0) + (download ?? 0) == 0
    }

    /// A UDP socket that was connected and closed without a datagram (apps do it to learn their local address): the core
    /// reports exactly a closing time and 0 bytes. Not a failure, and nothing to explain; TCP keeps the fallback above.
    func sentNothing(proto: String) -> Bool {
        proto.lowercased() == "udp" && failure == nil && dns == nil && isDialFailure
    }

    /// `isDialFailure` for a flow of this transport.
    func dialFailed(proto: String) -> Bool { isDialFailure && !sentNothing(proto: proto) }

    init(rule: String? = nil, rulePayload: String? = nil, chain: [String]? = nil, upload: Int64? = nil,
         download: Int64? = nil, closedAt: Date? = nil, reason: String? = nil, failure: String? = nil, elapsedMs: Int64? = nil,
         effectiveHost: String? = nil, entry: [String]? = nil, dns: String? = nil, mode: OutboundMode? = nil) {
        self.mode = mode
        self.dns = dns
        self.effectiveHost = effectiveHost
        self.entry = entry
        self.reason = reason
        self.failure = failure
        self.elapsedMs = elapsedMs
        self.rule = rule
        self.rulePayload = rulePayload
        self.chain = chain
        self.upload = upload
        self.download = download
        self.closedAt = closedAt
    }

    init(update: FlowUpdate?, live: LiveConnection?) {
        let chain = update?.chain.flatMap { $0.isEmpty ? nil : $0 } ?? live.flatMap { $0.chain.isEmpty ? nil : $0.chain }
        // Rule and payload travel together.
        if let rule = update?.rule {
            self.init(rule: rule, rulePayload: update?.rulePayload, chain: chain, mode: update?.mode.flatMap(OutboundMode.init(rawValue:)))
        } else {
            self.init(rule: live?.rule, rulePayload: live?.rulePayload, chain: chain)
        }
        // The controller's byte counts are current; the update's are the final ones once the connection closed.
        upload = live?.upload ?? update?.uploadBytes
        download = live?.download ?? update?.downloadBytes
        closedAt = update?.closedAt
        failure = update?.failure
        elapsedMs = update?.elapsedMs
        effectiveHost = update?.effectiveHost
        entry = update?.entry
        dns = update?.dns
        // The extension's `policy-changed` and the core's own tokens (`fake-ip-missing`, `link-local-via-proxy`,
        // `dns-answer-failed`); a record's reason is the fallback where the update has none.
        reason = update?.reason
    }
}

/// How the core names a rule type -> the name written in a rules file.
enum RuleTypeNames {
    private static let canonical: [String: String] = [
        "inuser": "IN-USER", "inname": "IN-NAME", "intype": "IN-TYPE", "inport": "IN-PORT",
        "processname": "PROCESS-NAME", "processpath": "PROCESS-PATH", "processnameregex": "PROCESS-NAME-REGEX",
        "processpathregex": "PROCESS-PATH-REGEX", "processpathwildcard": "PROCESS-PATH-WILDCARD",
        "processnamewildcard": "PROCESS-NAME-WILDCARD",
        "domain": "DOMAIN", "domainsuffix": "DOMAIN-SUFFIX", "domainkeyword": "DOMAIN-KEYWORD",
        "domainwildcard": "DOMAIN-WILDCARD", "domainregex": "DOMAIN-REGEX",
        "geosite": "GEOSITE", "geoip": "GEOIP", "ipcidr": "IP-CIDR", "ipcidr6": "IP-CIDR6", "ipsuffix": "IP-SUFFIX",
        "ipasn": "IP-ASN", "srcgeoip": "SRC-GEOIP", "srcipcidr": "SRC-IP-CIDR", "srcport": "SRC-PORT",
        "dstport": "DST-PORT", "network": "NETWORK", "uid": "UID", "rulesset": "RULE-SET", "ruleset": "RULE-SET",
        "match": "MATCH", "and": "AND", "or": "OR", "not": "NOT", "subrule": "SUB-RULE",
    ]

    /// Case and separators vary (`IN-USER` in the log's contract, `InUser` from the controller): compare the letters only.
    static func key(_ type: String) -> String {
        type.lowercased().filter { $0.isLetter || $0.isNumber }
    }

    static func display(_ type: String) -> String { canonical[key(type)] ?? type.uppercased() }
}

/// The inspector's vertical chain, built from what is known about one flow. A plain value so every case can be tested.
/// The chain lists nodes, each named once: the app, then every group or node the flow passed, each with one grey word
/// on its trailing side that says how the flow got there (`应用策略`, `策略组`, `节点`, `回退`, `落地`, ...).
struct DecisionChain: Equatable {
    enum Tone: Equatable {
        case normal
        /// Not known or not applicable (secondary text).
        case dim
        /// Where the flow ended up (accent dot).
        case final
        /// Blocked on purpose (拦截, rejected): secondary, not red.
        case blocked
        /// A real error: strict or unidentified block, a failure. Red dot, only ever on the node with the reason.
        case error
    }

    /// The entry of a chained landing node (C1), listed under the landing row: the entry actually used.
    struct Entry: Equatable {
        var name: String
        /// `入口组 <group>` when the configured entry is a group; the problem text when the entry cannot work.
        var help: String?
        /// The recorded entry was REJECT (the entry node or group is gone or empty): shown as a red `不可用` badge.
        var isUnavailable = false
        static let via = String(localized: "入口")
    }

    struct Step: Equatable, Identifiable {
        var id: Int
        var name: String
        /// The grey word on the trailing side; nil where there is nothing to say (the app, a plain 直连).
        var via: String?
        var tone: Tone = .normal
        var help: String?
        /// The first row: the app, drawn with its icon in place of the dot.
        var isApp = false
        var entry: Entry?
    }

    struct Detail: Equatable, Identifiable {
        var id: String { label }
        var label: String
        var value: String
        /// The tooltip (the full path behind a file name).
        var help: String?
        /// A file the row can copy and show in the Finder.
        var path: String?
    }

    var steps: [Step]
    /// `host:port`, or the address when the app connected by IP.
    var destination: String
    var destinationIsHostname: Bool
    /// `TCP` / `UDP`.
    var transport: String
    /// `活跃 2 分 14 秒` while the flow is live; nil once it ended (the table says so) or when it is not known.
    var status: String?
    var details: [Detail]

    // MARK: Build

    /// Everything here comes from what was recorded for the flow (handling, reason, the core's rule and chain), never
    /// from the app's current policy: the owner may have changed it since the flow ran.
    /// - Parameters:
    ///   - activeSeconds: seconds the flow has been live, when the controller still lists it.
    ///   - ended: the flow is known to be over (closed, instantly rejected, or absent from a successful poll).
    ///   - policyName: the display name of the bundle or path pattern policy that claims the app, when there is one.
    ///   - policyPattern: the pattern of that policy when it is a path pattern policy (AP3): its generated rule is
    ///     `PROCESS-PATH-WILDCARD` with the pattern, which the flow's own identity cannot tell from a user's rule of that type.
    ///   - configuredChains: the profile's landing node -> entry names, only used to name the entry of an older event
    ///     that did not report it.
    ///   - entryProblems: landing node -> why its entry cannot work now (`ChainRules.Note`), for the tooltip of a
    ///     `不可用` entry.
    static func make(record: FlowRecord, app: AppIdentity, info: FlowCoreInfo,
                     activeSeconds: TimeInterval?, ended: Bool, configuredChains: [String: String] = [:],
                     policyName: String? = nil, policyPattern: String? = nil, entryProblems: [String: String] = [:]) -> DecisionChain {
        var rows: [Step] = []
        func add(_ name: String, _ via: String? = nil, _ tone: Tone = .normal, help: String? = nil) {
            rows.append(Step(id: 0, name: name, via: via, tone: tone, help: help))
        }
        let context = Context(app: app, info: info, chains: configuredChains, policyPattern: policyPattern, problems: entryProblems)

        let reason = info.reason ?? record.reason
        switch record.handling {
        case nil, .direct?:
            switch reason {
            case FlowReason.localName, FlowReason.localNetwork: add(String(localized: "直连"), String(localized: "本地网络"), .final)
            case FlowReason.systemDNS where info.rule == nil && info.chain == nil: add(String(localized: "直连"), String(localized: "系统 DNS"), .final)
            case FlowReason.systemDNS, FlowReason.ruleDirect:
                // The extension's update carries the rule and route the core matched (BP1; BP2 for a DNS query to a public system resolver):
                // the usual rows, the last one (直连) saying who carried it. A resolver on the local network (DNS9) has none.
                if info.rule != nil || info.chain != nil { rows += coreRows(context) } else { add(String(localized: "直连"), nil, .final) }
                if !rows.isEmpty { rows[rows.count - 1].help = FlowOutcome.ruleDirectDetail }
            case FlowReason.captiveAssistant: add(String(localized: "直连"), String(localized: "Wi-Fi 登录助手"), .final)
            case FlowReason.protectedClient: add(String(localized: "直连"), String(localized: "受保护"), .final, help: FlowOutcome.protectedClientDetail)
            case FlowReason.paused: add(String(localized: "直连"), String(localized: "已暂停"), .final)
            case FlowReason.coreUnavailable: add(String(localized: "直连"), String(localized: "内核不可用"), .final)
            default:
                // Direct without a reason: the app's 直连 policy, the extension's own flow, or a log from before the
                // core. The log does not say which, so it does not claim one.
                add(String(localized: "直连"), nil, .final)
            }
        case .rejected?:
            switch reason {
            case FlowReason.missingTarget: add(String(localized: "目标已失效"), String(localized: "应用策略|one", defaultValue: "应用策略"), .error)
            case FlowReason.blocked: add(String(localized: "已拦截"), String(localized: "应用策略|one", defaultValue: "应用策略"), .blocked)
            case FlowReason.strict: add(String(localized: "已拦截"), String(localized: "严格模式"), .error, help: String(localized: "Rabbo 已暂停"))
            case FlowReason.unidentified: add(String(localized: "已拦截"), String(localized: "来源未知"), .error)
            default: add(String(localized: "已拦截"), "QUIC", .blocked, help: FlowOutcome.quicBlockedText)
            }
        case .failed?:
            if reason == FlowReason.strict {
                add(String(localized: "内核不可用"), String(localized: "严格模式"), .error)
            } else if reason == FlowReason.missingTarget {
                add(String(localized: "目标已失效"), String(localized: "应用策略|one", defaultValue: "应用策略"), .error)
            } else if reason == FlowReason.coreUnavailable {
                // Only an address the system cannot reach is closed for want of the core (EM1); name which kind it was.
                add(String(localized: "内核不可用"), unreachableAddressWord(record.remoteEndpoint), .error)
            } else {
                add(String(localized: "无法处理此连接"), String(localized: "内核"), .error)
            }
        case .core? where info.dns != nil && info.failure != FlowFailure.strictDirect:
            // The core answered a query for a DNS server address itself: how, instead of a connection to the resolver.
            let failed = info.dialFailed(proto: record.proto)
            // A forwarded query went straight to the resolver the app asked: no policy target, group or node took part.
            if info.dns != FlowDNS.forward { rows += coreRows(context, showRoute: failed && info.dns == FlowDNS.doh) }
            // The node that carried a DoH query is in the tooltip; the row is the same word for every node.
            let how = info.dns == FlowDNS.doh ? String(localized: "DoH 解析") : FlowOutcome.dnsAnswerDetail(info.dns, chain: info.chain)
            if failed {
                add(how, String(localized: "失败"), .error, help: FlowOutcome.dnsAnswerDetail(info.dns, chain: info.chain, failed: true))
            } else {
                add(how, String(localized: "应答"), .final, help: FlowOutcome.dnsAnswerDetail(info.dns, chain: info.chain))
            }
        case .core? where info.failure == FlowFailure.quicBlocked:
            // Closed on purpose so the browser retries over TCP: the usual rows, then why it ended, in the blocked tone.
            rows += coreRows(context)
            add(String(localized: "已拦截"), "QUIC", .blocked, help: FlowOutcome.quicBlockedText)
        case .core? where info.sentNothing(proto: record.proto):
            // Nothing was decided and nothing went wrong: the app opened the socket and closed it.
            add(FlowOutcome.sentNothingDetail, nil, .dim)
        case .core? where info.isDialFailure:
            // The core classified the failure and kept the decision (or the log kept only that it failed): the usual rows,
            // the last one carrying the failure word.
            rows += coreRows(context, failure: StepFailure(info: info))
        case .core?:
            rows += coreRows(context)
        }

        // The owner changed the app's policy while the connection ran: the extension cut it. Said after how it went.
        if reason == FlowReason.policyChanged, record.handling == .core {
            add(String(localized: "应用策略已更改"), String(localized: "已断开"), .blocked)
        }

        let named = isCorePolicy(record: record, info: info, context: context) ? (policyName ?? app.name) : app.name
        rows.insert(Step(id: 0, name: named, help: app.bundleIdentifier ?? app.executablePath ?? app.subtitle, isApp: true), at: 0)
        // No row repeats the name of the row above (a rule set built for a group carries the group's name).
        var steps: [Step] = []
        for row in rows {
            if var last = steps.last, !row.isApp, !last.isApp, last.name == row.name {
                last.tone = row.tone
                // A failure word is the row's point: the merged row keeps it, not the rule's word.
                if row.tone == .error { last.via = row.via }
                last.entry = row.entry ?? last.entry
                last.help = row.help ?? last.help
                steps[steps.count - 1] = last
            } else {
                steps.append(row)
            }
        }
        for index in steps.indices { steps[index].id = index }

        let (destination, isHostname) = Self.destination(of: record, effectiveHost: info.effectiveHost)
        let status = activeSeconds.map { String(localized: "活跃 \(DurationText.format($0))") }
        return DecisionChain(
            steps: steps, destination: destination, destinationIsHostname: isHostname, transport: record.proto.uppercased(),
            status: status, details: details(record: record, app: app, info: info))
    }

    /// What `coreRows` needs besides the info: the flow's app and the app-side names.
    private struct Context {
        var app: AppIdentity
        var info: FlowCoreInfo
        var chains: [String: String]
        var policyPattern: String?
        var problems: [String: String]
    }

    /// The classified failure (nil kind: the log kept only that the dial failed) the last row of a failed flow carries.
    private struct StepFailure {
        var kind: String?
        /// The core's reason when the kind alone would say something false (L1: a link-local destination the core refused
        /// at a proxy node, which never saw it, is not `被拒绝`).
        var reason: String?
        init(info: FlowCoreInfo) { (kind, reason) = (info.failure, info.reason) }
    }

    private static func isCorePolicy(record: FlowRecord, info: FlowCoreInfo, context: Context) -> Bool {
        record.handling == .core
            && info.rule.map { isPolicyRule(type: $0, payload: info.rulePayload, app: context.app, pattern: context.policyPattern) } == true
    }

    private static func coreRows(_ context: Context, showRoute: Bool = true, failure: StepFailure? = nil) -> [Step] {
        let (app, info) = (context.app, context.info)
        let reading = info.chain.flatMap(ChainReading.init(chain:))
        var rows: [Step] = []
        var isPolicy = false
        if let rule = info.rule {
            if isPolicyRule(type: rule, payload: info.rulePayload, app: app, pattern: context.policyPattern) {
                // The target is the first hop of the recorded chain; the app row above carries the policy's owner.
                isPolicy = true
                if reading == nil { rows.append(Step(id: 0, name: String(localized: "未知"), via: String(localized: "应用策略|one", defaultValue: "应用策略"), tone: .dim)) }
            } else if reading?.final == TailscaleStatus.outboundName, TailscaleBuiltin.isBuiltinRule(type: rule, payload: info.rulePayload) {
                // The block above every other rule, which no app policy can override: named as what it is, not as an address range.
                rows.append(Step(id: 0, name: "Tailscale", via: String(localized: "内置规则")))
            } else if BuiltinDirect.isLocalNetworkRule(type: rule, payload: info.rulePayload) {
                // The block above every other rule, strict apps included: named as what it is, the raw rule in the tooltip.
                rows.append(Step(id: 0, name: String(localized: "本地网络"), via: String(localized: "内置规则"), help: "\(RuleTypeNames.display(rule)) \(info.rulePayload ?? "")"))
            } else if let mode = info.mode, mode != .rule, RuleTypeNames.display(rule) == "MATCH" {
                // The outbound mode's MATCH, as the core stamped it when it decided: 直连 is also the exit, so its route row
                // below merges into this one.
                rows.append(Step(id: 0, name: mode == .global ? String(localized: "全局") : String(localized: "直连"), via: String(localized: "出站模式")))
            } else if let suffix = BuiltinDirect.intranetSuffix(type: rule, payload: info.rulePayload) {
                // The built-in block for office names, non-strict flows only: named as what it is, the suffix in the tooltip.
                rows.append(Step(id: 0, name: String(localized: "内网域名"), via: String(localized: "内置规则"), help: "*.\(suffix)"))
            } else {
                let (name, via, help) = ruleText(type: rule, payload: info.rulePayload ?? "")
                rows.append(Step(id: 0, name: name, via: via, help: help))
            }
        } else if reading == nil, failure == nil {
            // Nothing is known about the flow: one row says so. With a chain, the rows below speak for themselves.
            rows.append(Step(id: 0, name: String(localized: "未知"), via: String(localized: "规则|one", defaultValue: "规则"), tone: .dim))
        }
        guard let reading else {
            // A failure the log could not place on a route: the failure word on a row of its own.
            if let failure { rows.append(failedRow(failure, chain: info.chain)) }
            return rows
        }
        let hops = reading.hops
        var route: [Step] = []
        for (index, hop) in hops.enumerated() {
            let isLast = index == hops.count - 1
            let name = hop.name == ChainReading.directName ? String(localized: "直连") : (ChainReading.isReject(hop.name) ? String(localized: "已拦截") : ProxyTypeLabel.displayName(hop.name))
            var step = Step(id: 0, name: name)
            if isPolicy && index == 0 {
                step.via = String(localized: "应用策略|one", defaultValue: "应用策略")
            } else if hop.isFallback {
                step.via = String(localized: "回退")
            } else if !isLast {
                step.via = String(localized: "策略组|one", defaultValue: "策略组")
            } else if reading.endedInReject {
                step.via = String(localized: "规则|one", defaultValue: "规则")
            } else {
                step.via = reading.endedInDirect ? String(localized: "出口") : String(localized: "节点|one", defaultValue: "节点")
            }
            if isLast { step.tone = reading.endedInReject ? .blocked : .final }
            route.append(step)
        }
        // A port-53 flow the core answered itself carried nothing through the route: only the policy's target is named.
        guard showRoute else { return rows + (isPolicy ? route.prefix(1).map { var step = $0; step.tone = .normal; return step } : []) }
        if let last = route.indices.last, !reading.endedInDirect, !reading.endedInReject {
            applyChain(to: &route[last], landing: reading.final, context: context, isTarget: isPolicy && last == 0,
                       failure: failure, chain: info.chain)
        } else if let failure, let last = route.indices.last {
            if failure.kind == FlowFailure.strictDirect {
                // A strict app cut off at DIRECT: not a failure of the exit, a block by design; the group is named in the tooltip.
                route[last] = Step(id: 0, name: String(localized: "已拦截"), via: String(localized: "严格模式"), tone: .error,
                                   help: FlowOutcome.strictDirectReason(chain: info.chain))
            } else {
                route[last].tone = .error
                route[last].via = FlowOutcome.failureWord(failure.kind, reason: failure.reason)
                route[last].help = FlowOutcome.failureDetail(failure.kind, chain: info.chain, reason: failure.reason)
            }
        }
        return rows + route
    }

    /// The landing node of a chain (C1) gets `落地` and the entry under it; a failed last row gets the failure word.
    private static func applyChain(to step: inout Step, landing: String, context: Context, isTarget: Bool, failure: StepFailure?, chain: [String]?) {
        let info = context.info
        let configured = context.chains[landing]
        let recorded = info.entry.flatMap { $0.isEmpty ? nil : $0 }
        let used = recorded?.last
        let chained = used != nil || configured != nil
        var entryIsUnavailable = false
        if chained {
            if step.via == String(localized: "节点|one", defaultValue: "节点") { step.via = String(localized: "落地") }
            if let used, ChainReading.isReject(used) {
                // The entry node or group is gone or empty: the core's hidden entry group holds REJECT only.
                entryIsUnavailable = true
                step.entry = Entry(name: configured ?? String(localized: "入口"), help: context.problems[landing] ?? String(localized: "入口不可用"), isUnavailable: true)
            } else if let name = used ?? configured {
                let group = (recorded?.count ?? 0) > 1 ? configured.map { String(localized: "入口组 \($0)") } : nil
                step.entry = Entry(name: ProxyTypeLabel.displayName(name), help: group)
            }
        }
        if entryIsUnavailable {
            step.tone = .error
            step.help = step.entry?.help
        } else if let failure {
            step.tone = .error
            step.via = FlowOutcome.failureWord(failure.kind, reason: failure.reason)
            // The core does not say which hop of a chain failed: the tooltip names both and the entry line stays as it is.
            step.help = chained ? FlowOutcome.chainedFailureDetail(failure.kind, reason: failure.reason)
                : FlowOutcome.failureDetail(failure.kind, chain: chain, reason: failure.reason)
        }
    }

    /// `增强模式地址` for a fake IP (198.18/15), `Tailscale 地址` for the tailnet's ranges, nil otherwise.
    static func unreachableAddressWord(_ endpoint: String?) -> String? {
        guard let host = LiveTraffic.endpointHost(endpoint) else { return nil }
        if NetworkConflict.isFakeAddress(host) { return String(localized: "增强模式地址") }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            return TailnetAddress.contains(ipv4: withUnsafeBytes(of: &v4) { Array($0) }) ? String(localized: "Tailscale 地址") : nil
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            // The extension's fake range also matches an IPv4-mapped address (::ffff:198.18.x.x).
            let mapped = bytes[..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
            if mapped, NetworkConflict.isFakeAddress(octets: Array(bytes[12...])) { return String(localized: "增强模式地址") }
            return TailnetAddress.contains(ipv6: bytes) ? String(localized: "Tailscale 地址") : nil
        }
        return nil
    }

    private static func failedRow(_ failure: StepFailure, chain: [String]?) -> Step {
        Step(id: 0, name: String(localized: "连接|one", defaultValue: "连接"), via: FlowOutcome.failureWord(failure.kind, reason: failure.reason), tone: .error,
             help: FlowOutcome.failureDetail(failure.kind, chain: chain, reason: failure.reason))
    }

    /// The core's rule is the line generated for an app policy: IN-USER with the app's bundle identifier (a tool
    /// without a bundle: its signing identifier, which a bundle policy may use), or PROCESS-PATH with the tool's path. Judged from the recorded rule and the flow's own identity.
    /// PROCESS-PATH-WILDCARD is a path pattern policy's (AP3) only when its pattern is `pattern`, the claiming policy's: any
    /// such rule that matched the flow matches its path, so the path alone would take the user's own pattern rules for policies.
    static func isPolicyRule(type: String, payload: String?, app: AppIdentity, pattern: String? = nil) -> Bool {
        guard let payload, !payload.isEmpty else { return false }
        switch RuleTypeNames.key(type) {
        case "inuser": return payload == app.coreUser
        case "processpath": return payload == app.executablePath
        case "processpathwildcard": return payload == (pattern ?? app.pathPattern)
        default: return false
        }
    }

    /// Name, trailing word and tooltip of the row for a rule that is not an app policy. The name is what the rule is about
    /// (the payload), never the raw `TYPE payload` text; that stays in the tooltip.
    static func ruleText(type: String, payload: String) -> (name: String, via: String, help: String?) {
        let name = RuleTypeNames.display(type)
        switch name {
        case "MATCH": return (String(localized: "其他流量"), String(localized: "规则|one", defaultValue: "规则"), nil)
        case "GEOSITE", "RULE-SET": return (payload.isEmpty ? name : payload, String(localized: "规则集|one", defaultValue: "规则集"), payload.isEmpty ? nil : "\(name) \(payload)")
        default: return (payload.isEmpty ? name : payload, String(localized: "规则|one", defaultValue: "规则"), payload.isEmpty ? nil : "\(name) \(payload)")
        }
    }

    // MARK: Header, destination and details

    private static func destination(of record: FlowRecord, effectiveHost: String? = nil) -> (text: String, isHostname: Bool) {
        // An IP-only flow shows the host the core sniffed; the IP stays in the details (远端地址).
        if let host = [record.remoteHostname, effectiveHost].lazy.compactMap({ $0 }).first(where: { !$0.isEmpty }) {
            let port = LiveTraffic.endpointPort(record.remoteEndpoint)
            return (port.map { "\(host):\($0)" } ?? host, true)
        }
        return (record.remoteEndpoint ?? "—", false)
    }

    private static func details(record: FlowRecord, app: AppIdentity, info: FlowCoreInfo) -> [Detail] {
        var details = [Detail(label: String(localized: "开始"), value: StartText.format(record.timestamp))]
        if info.upload != nil || info.download != nil {
            details.append(Detail(label: String(localized: "上传 / 下载"),
                                  value: "\(ByteText.format(info.upload ?? 0)) / \(ByteText.format(info.download ?? 0))"))
        }
        if let endpoint = record.remoteEndpoint, !endpoint.isEmpty { details.append(Detail(label: String(localized: "远端地址"), value: endpoint)) }
        var processName: String?
        if let path = record.executablePath, !path.isEmpty {
            // The file name on one line; the full path is the tooltip and what the context menu copies or shows.
            let name = (path as NSString).lastPathComponent
            processName = name
            // A tool that is its own app (`curl`) is already the path's first step.
            if name != app.name { details.append(Detail(label: String(localized: "进程"), value: name, help: path, path: path)) }
        }
        // The app's own identifier is its name's tooltip; a helper's differs and says which process it is. A helper that
        // signs with its own file name (`node`) would only repeat the 进程 row.
        if record.signingIdentifier != app.bundleIdentifier, record.signingIdentifier != processName {
            details.append(Detail(label: String(localized: "签名标识"), value: record.signingIdentifier, help: record.signingIdentifier))
        }
        // The process's name is what the owner looks for; its number last (MW1).
        if let pid = record.pid { details.append(Detail(label: String(localized: "进程 ID"), value: String(pid))) }
        return details
    }
}

/// Failure guidance from recorded classifications only. A missing classification remains explicitly unknown.
/// This does not retry a connection, change a policy, or infer a network cause from an endpoint.
struct ConnectionFailureDiagnosis: Equatable {
    var phase: String
    var reason: String
    /// A concrete step to take in Rabbo; nil when there is none to name.
    var guidance: String?
    var elapsedMs: Int64?
    var causeIsKnown = true

    static func make(record: FlowRecord, info: FlowCoreInfo, outcome: FlowOutcome) -> ConnectionFailureDiagnosis? {
        guard outcome.emphasis == .error else { return nil }
        let elapsed = info.elapsedMs.flatMap { $0 >= 0 ? $0 : nil }
        func result(_ phase: String, _ reason: String, _ guidance: String? = nil, causeIsKnown: Bool = true, dialled: Bool = true) -> Self {
            Self(phase: phase, reason: reason, guidance: guidance, elapsedMs: dialled ? elapsed : nil, causeIsKnown: causeIsKnown)
        }
        switch info.reason ?? record.reason {
        case FlowReason.fakeIPMissing:
            return result(String(localized: "域名还原"), String(localized: "增强模式的域名映射已丢失"))
        case FlowReason.linkLocalViaProxy:
            return result(String(localized: "路由检查"), FlowOutcome.linkLocalDiagnosisReason)
        case FlowReason.missingTarget:
            return result(String(localized: "策略目标检查"), String(localized: "应用策略的目标已失效"), String(localized: "为此应用选择一个仍存在的节点或策略组"))
        case FlowReason.unidentified:
            // The chain's red step (来源未知，已拦截) already says it.
            return nil
        case FlowReason.coreUnavailable where record.handling == .failed:
            // EM1: nothing was dialled; the chain's row names the kind of address, the sentence here is its tooltip.
            let word = DecisionChain.unreachableAddressWord(record.remoteEndpoint)
            return result(String(localized: "交给内核"), word.map { String(localized: "内核不可用，\($0)无法直连") } ?? String(localized: "内核不可用"), dialled: false)
        default: break
        }
        switch info.failure {
        case FlowFailure.offline:
            return result(String(localized: "网络检查"), String(localized: "本机无网络"))
        case FlowFailure.dns:
            return result(String(localized: "名称解析"), String(localized: "DNS 解析失败"))
        case FlowFailure.auth:
            return result(String(localized: "节点握手"), String(localized: "节点认证或握手失败"))
        case FlowFailure.udpUnsupported:
            // The chain's step names the node and the 结果 cell's tooltip says what to pick; nothing was dialled, so no time.
            return result(String(localized: "出口能力检查"), String(localized: "节点不支持 UDP"), dialled: false)
        case FlowFailure.refused:
            return result(String(localized: "建立连接"), FlowOutcome.failureReason(info.failure, chain: info.chain) ?? String(localized: "连接被拒绝"))
        case FlowFailure.timeout:
            return result(String(localized: "建立连接"), FlowOutcome.failureReason(info.failure, chain: info.chain) ?? String(localized: "连接超时"))
        default:
            if info.dns != nil {
                return result(String(localized: "名称解析"), String(localized: "DNS 解析失败，日志未记录具体原因"), causeIsKnown: false)
            }
            if record.handling == .failed {
                return result(String(localized: "交给内核"), String(localized: "内核无法处理此连接"), causeIsKnown: false)
            }
            return result(String(localized: "未记录"), String(localized: "日志未记录具体失败原因"), causeIsKnown: false)
        }
    }
}

enum ByteText {
    /// `1.2 MB`; binary-free decimal units as Finder shows them.
    static func format(_ bytes: Int64) -> String {
        formatter.string(fromByteCount: max(0, bytes))
    }

    /// One formatter for every cell: creating one per 流量 cell configured showed up while scrolling. Configured once and
    /// only read afterwards (`string(fromByteCount:)` does not mutate it).
    private nonisolated(unsafe) static let formatter: ByteCountFormatter = {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false
        return formatter
    }()
}

enum StartText {
    /// The time for today, month, day and time for an earlier day: the year never helps for a connection log.
    static func format(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let locale = AppLanguage.locale
        if calendar.isDate(date, inSameDayAs: now) {
            return date.formatted(Date.FormatStyle(locale: locale, calendar: calendar, timeZone: calendar.timeZone).hour().minute().second())
        }
        return date.formatted(Date.FormatStyle(locale: locale, calendar: calendar, timeZone: calendar.timeZone).month().day().hour().minute().second())
    }
}

enum MeasuredText {
    /// `刚刚`, `3 分钟前` within the hour, else the time for today or month, day and time (`StartText`).
    static func format(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let age = now.timeIntervalSince(date)
        if age < 60 { return String(localized: "刚刚") }
        if age < 3600 { return String(localized: "\(Int(age / 60)) 分钟前") }
        return StartText.format(date, now: now, calendar: calendar)
    }
}

enum DurationText {
    /// `14 秒`, `2 分 14 秒`, `1 小时 3 分`.
    static func format(_ seconds: TimeInterval) -> String {
        let total = Int(max(0, seconds).rounded(.down))
        if total < 60 { return String(localized: "\(total) 秒") }
        if total < 3600 { return String(localized: "\(total / 60) 分 \(total % 60) 秒") }
        return String(localized: "\(total / 3600) 小时 \((total % 3600) / 60) 分")
    }
}
