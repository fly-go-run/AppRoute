import Foundation

/// An outbound chain as the core reports it (outermost group first, final node or DIRECT/REJECT last), read for
/// display. The core wraps a non-strict 代理 policy's target in a hidden fallback group `X · 可回退`; the user never
/// chose that group, so it is folded into `X` and shows up only when the flow actually fell back (`已回落直连`).
struct ChainReading: Equatable {
    static let directName = "DIRECT"

    let chain: [String]
    /// Name of the node (or DIRECT / REJECT) the connection ended on.
    let final: String
    /// `X` of the first `X · 可回退` the chain went through.
    let fallbackBase: String?

    init?(chain: [String]) {
        guard let final = chain.last else { return nil }
        self.chain = chain
        self.final = final
        fallbackBase = chain.lazy.compactMap(Self.base(ofFallbackGroup:)).first
    }

    var endedInDirect: Bool { final == Self.directName }
    var endedInReject: Bool { Self.isReject(final) }

    static func isReject(_ name: String) -> Bool { name == "REJECT" || name == "REJECT-DROP" }
    /// The target was not available and the fallback group sent the flow direct.
    var fellBackToDirect: Bool { endedInDirect && fallbackBase != nil }

    static func base(ofFallbackGroup name: String) -> String? {
        guard name.hasSuffix(RoutingRules.fallbackSuffix) else { return nil }
        let base = String(name.dropLast(RoutingRules.fallbackSuffix.count))
        return base.isEmpty ? nil : base
    }

    /// One element of the chain as the inspector lists it. `isFallback` marks the hop a `X · 可回退` group took because
    /// its target `X` did not serve the flow: the element after the wrapper that is not `X` itself.
    struct Hop: Equatable {
        var name: String
        var isFallback: Bool
    }

    /// The chain with each fallback wrapper folded into the name it wraps; a hop the wrapper took instead of its target is flagged.
    var hops: [Hop] {
        var hops: [Hop] = []
        var wrapped: String?
        for name in chain {
            if let base = Self.base(ofFallbackGroup: name) {
                if let earlier = wrapped { hops.append(Hop(name: earlier, isFallback: false)) }
                wrapped = base
                continue
            }
            if let target = wrapped {
                wrapped = nil
                hops.append(Hop(name: target, isFallback: false))
                if name != target { hops.append(Hop(name: name, isFallback: true)) }
                continue
            }
            hops.append(Hop(name: name, isFallback: false))
        }
        if let target = wrapped { hops.append(Hop(name: target, isFallback: false)) }
        return hops
    }

    /// The chain as the steps the user sees it: fallback groups folded into the name they wrap, DIRECT after a
    /// fallback as `已回落直连`, REJECT as `拦截`.
    var items: [String] {
        var items: [String] = []
        var pending: String?
        for name in chain {
            if let base = Self.base(ofFallbackGroup: name) {
                if let earlier = pending { items.append(earlier) }
                pending = base
                continue
            }
            if let wrapped = pending {
                pending = nil
                if name == wrapped {
                    items.append(name)
                    continue
                }
                items.append(wrapped)
            }
            items.append(name)
        }
        if let wrapped = pending { items.append(wrapped) }
        let hasFallback = fallbackBase != nil
        return items.enumerated().map { index, name in
            guard index == items.count - 1 else { return name == Self.directName ? String(localized: "直连") : name }
            if endedInDirect { return hasFallback && items.count > 1 ? String(localized: "已回落直连") : String(localized: "直连") }
            if endedInReject { return String(localized: "拦截|done", defaultValue: "拦截") }
            return name
        }
    }
}

/// The 连接 page's filter. 未连接 holds everything that was blocked, rejected or failed.
enum ConnectionFilter: String, CaseIterable, Identifiable {
    case all, proxy, direct, blocked

    var id: String { rawValue }

    var label: String {
        switch self {
        case .all: return String(localized: "全部")
        case .proxy: return String(localized: "代理")
        case .direct: return String(localized: "直连")
        case .blocked: return String(localized: "未连接")
        }
    }

    func includes(_ group: FlowOutcome.Group) -> Bool {
        switch self {
        case .all: return true
        case .proxy: return group == .proxy
        case .direct: return group == .direct
        case .blocked: return group == .blocked
        }
    }
}

/// The 结果 column: what happened to a flow, as short text, with the emphasis it deserves and the filter group it is in.
struct FlowOutcome: Equatable {
    enum Group: Equatable { case proxy, direct, blocked }
    /// `.error` marks a failure or a block that needs the owner (a failure, a missing target, an unidentified app). It is data
    /// for the failures row and the filters; every view draws it as the same grey word as `.secondary` (owner, 2026-10-09).
    enum Emphasis: Equatable { case normal, secondary, error }

    var text: String
    var group: Group
    var emphasis: Emphasis = .normal

    /// The flow was refused or failed before it carried anything, so duration and traffic read `—`, not `0 秒` or the
    /// bytes of a rejected attempt. A QUIC block is closed on purpose and counts too.
    var neverCarried: Bool { group == .blocked || text == Self.quicBlockedShortText }

    /// The node that carried the flow, for search.
    var node: String?
    /// The short reason behind the one-word text (the tooltip of the 结果 cell); nil when the text says it all.
    var detail: String?

    /// - Parameter chain: the core's chain for the flow (nil when unknown); only read for flows the core carried.
    /// - Parameter dialFailed: the core took the flow but could not connect (`FlowCoreInfo.isDialFailure`).
    /// - Parameter failure: the core's classification of that failure (`FlowFailure`), when it gave one.
    /// - Parameter dns: who answered a port-53 flow the core handled itself (`FlowDNS`); nil for every other flow.
    /// - Parameter sentNothing: a UDP flow closed without a datagram (`FlowCoreInfo.sentNothing`); `dialFailed` is false then.
    static func make(handling: FlowHandling?, reason: String?, chain: [String]?, dialFailed: Bool = false,
                     failure: String? = nil, dns: String? = nil, sentNothing: Bool = false) -> FlowOutcome {
        var outcome = base(handling: handling, reason: reason, chain: chain, dialFailed: dialFailed, failure: failure, dns: dns,
                           sentNothing: sentNothing)
        // Cut by the extension after the owner changed the app's policy: not an error, and the group stays what it was.
        if reason == FlowReason.policyChanged {
            outcome.text = String(localized: "已断开")
            outcome.detail = String(localized: "应用策略已更改")
            outcome.emphasis = .secondary
        }
        return outcome
    }

    /// UDP/443 whose policy is a proxy is closed so the browser retries over TCP: a choice, not an error.
    static let quicBlockedText = String(localized: "浏览器会改用 TCP")
    /// The 结果 cell's short form: 目标 already shows the port and the UDP mark; the full text is the tooltip and the inspector's step.
    static let quicBlockedShortText = String(localized: "QUIC 已拦截")

    /// The 结果 cell is one word (`已拦截`, `失败`); why goes into the tooltip as these short phrases.
    static let blockedText = String(localized: "已拦截")
    static let failedText = String(localized: "失败")

    /// The short reason behind a classified dial failure (`节点无响应`); nil when the kind is unknown or not given.
    /// A failed DIRECT dial never touched a node, so it names the destination instead (`对方`).
    static func failureReason(_ kind: String?, chain: [String]? = nil) -> String? {
        // Without a recorded exit the log cannot say whether a node or the destination failed.
        let party = chain?.last.map { $0 == "DIRECT" ? String(localized: "对方") : String(localized: "节点|one", defaultValue: "节点") }
        switch kind {
        case FlowFailure.timeout: return party.map { String(localized: "\($0)无响应") } ?? String(localized: "连接超时")
        case FlowFailure.refused: return party.map { String(localized: "\($0)拒绝") } ?? String(localized: "连接被拒绝")
        case FlowFailure.offline: return String(localized: "本机无网络")
        case FlowFailure.auth: return String(localized: "节点认证失败")
        case FlowFailure.dns: return String(localized: "DNS 失败")
        case FlowFailure.udpUnsupported:
            // Names the node that cannot carry it (R1): a group's choice can change which one that is.
            guard let exit = chain?.last, exit != "DIRECT" else { return String(localized: "节点不支持 UDP") }
            return String(localized: "\(ProxyTypeLabel.displayName(exit)) 不支持 UDP")
        default: return nil
        }
    }

    /// The grey/red word at the end of a failed row in the inspector.
    static func failureWord(_ kind: String?, reason: String? = nil) -> String {
        // The node never saw a link-local flow the core refused (L1): the plain word, the reason in the tooltip.
        if reason == FlowReason.linkLocalViaProxy { return String(localized: "失败") }
        switch kind {
        case FlowFailure.timeout: return String(localized: "超时")
        case FlowFailure.refused: return String(localized: "被拒绝")
        case FlowFailure.offline: return String(localized: "无网络")
        case FlowFailure.auth: return String(localized: "认证失败")
        case FlowFailure.dns: return String(localized: "DNS 失败")
        case FlowFailure.udpUnsupported: return String(localized: "不支持 UDP")
        default: return String(localized: "失败")
        }
    }

    /// The tooltip of a failure through a chained node: the core does not say which hop failed, so both are named.
    static func chainedFailureDetail(_ kind: String?, reason: String? = nil) -> String {
        if reason == FlowReason.linkLocalViaProxy { return linkLocalDiagnosisReason }
        switch kind {
        case FlowFailure.timeout: return String(localized: "入口或落地节点无响应")
        case FlowFailure.refused: return String(localized: "入口或落地节点拒绝")
        default: return failureDetail(kind)
        }
    }

    /// A strict app cut off at DIRECT names the group the owner can fix: `严格模式下 节点选择 当前是直连`. The group is
    /// the step before DIRECT (a hidden fallback group is folded into the name it wraps); a rule that points at DIRECT
    /// itself has no group to name.
    static func strictDirectReason(chain: [String]?) -> String {
        guard let chain, chain.count >= 2 else { return String(localized: "严格模式下策略是直连") }
        let step = chain[chain.count - 2]
        let name = ChainReading.base(ofFallbackGroup: step) ?? step
        return String(localized: "严格模式下 \(ProxyTypeLabel.displayName(name)) 当前是直连")
    }

    static let linkLocalDiagnosisReason = String(localized: "本地网络地址只能直连")

    /// The tooltip of a failed row in the inspector: the reason alone; `连接失败` when the kind is unknown or not given.
    static func failureDetail(_ kind: String?, chain: [String]? = nil, reason: String? = nil) -> String {
        if kind == FlowFailure.strictDirect { return strictDirectReason(chain: chain) }
        // The node never saw the flow: the core refused it before dialling, so `节点拒绝` would be false.
        if reason == FlowReason.linkLocalViaProxy { return linkLocalDiagnosisReason }
        return failureReason(kind, chain: chain) ?? String(localized: "连接失败")
    }

    /// The outcome of a recorded flow with the core's update (if any), as the 连接 page shows it; the 应用 page's recent
    /// list uses the same, so one flow never reads differently in two places.
    static func make(record: FlowRecord, update: FlowUpdate?) -> FlowOutcome {
        make(record: record, info: FlowCoreInfo(update: update, live: nil))
    }

    /// The one place that reads a flow's recorded handling and the core's facts into an outcome, for every list.
    static func make(record: FlowRecord, info: FlowCoreInfo) -> FlowOutcome {
        var outcome = make(handling: record.handling, reason: info.reason ?? record.reason, chain: info.chain,
                           dialFailed: info.dialFailed(proto: record.proto), failure: info.failure, dns: info.dns,
                           sentNothing: info.sentNothing(proto: record.proto))
        // A chained flow's 结果 stays the landing node; the entry it went through is in the tooltip only. A REJECT entry
        // is the 入口不可用 case the inspector explains, not a route.
        if let entry = info.entry?.last, !ChainReading.isReject(entry) {
            outcome.detail = [outcome.detail, String(localized: "入口 \(ProxyTypeLabel.displayName(entry))")].compactMap { $0 }.joined(separator: "\n")
        }
        return outcome
    }

    /// A connect-only UDP socket: the app learned its local address and closed it. Secondary, under 未连接.
    static let sentNothingText = String(localized: "未发送数据")
    static let sentNothingDetail = String(localized: "应用没有发送数据")
    static let protectedClientDetail = String(localized: "代理客户端自己的连接")
    /// BP1: the rules send the flow DIRECT and the extension left it to the system.
    static let ruleDirectDetail = String(localized: "规则直连，由系统处理")

    /// A port-53 flow the core answered itself (DNS1): the outcome says so instead of naming a node that carried a
    /// connection to the resolver, because none did.
    static let dnsAnsweredText = String(localized: "DNS 已应答")
    static let dnsFailedText = String(localized: "DNS 解析失败")

    /// `内核解析`, `经 154 DoH 解析` (the node the query was keyed to), `增强模式` or `内网解析` (forwarded to the app's resolver).
    /// `failed` is the tooltip of a failed row: `经 154 DoH 解析失败`, `内核解析失败`.
    static func dnsAnswerDetail(_ dns: String?, chain: [String]?, failed: Bool = false) -> String {
        switch dns {
        case FlowDNS.fake: return String(localized: "增强模式")
        case FlowDNS.forward: return failed ? String(localized: "内网解析失败") : String(localized: "内网解析")
        case FlowDNS.doh:
            guard let final = chain.flatMap(ChainReading.init(chain:))?.final else { return failed ? String(localized: "DoH 解析失败") : String(localized: "DoH 解析") }
            let node = ProxyTypeLabel.displayName(final)
            return failed ? String(localized: "经 \(node) DoH 解析失败") : String(localized: "经 \(node) DoH 解析")
        default: return failed ? String(localized: "内核解析失败") : String(localized: "内核解析")
        }
    }

    private static let strictBlock = FlowOutcome(text: blockedText, group: .blocked, emphasis: .secondary, detail: String(localized: "严格模式"))
    private static let ruleBlock = FlowOutcome(text: blockedText, group: .blocked, emphasis: .secondary, detail: String(localized: "规则|one", defaultValue: "规则"))
    private static let missingTargetBlock = FlowOutcome(text: blockedText, group: .blocked, emphasis: .error,
                                                        detail: String(localized: "目标已失效"))

    private static func base(handling: FlowHandling?, reason: String?, chain: [String]?, dialFailed: Bool, failure: String?,
                             dns: String?, sentNothing: Bool) -> FlowOutcome {
        switch handling {
        case nil, .direct?:
            switch reason {
            // The cell says 直连; why is the tooltip.
            case FlowReason.paused: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "已暂停"))
            case FlowReason.coreUnavailable: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "内核不可用"))
            case FlowReason.localName, FlowReason.localNetwork: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "本地网络"))
            case FlowReason.systemDNS: return FlowOutcome(text: String(localized: "系统 DNS"), group: .direct, detail: String(localized: "由系统处理"))
            case FlowReason.ruleDirect: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: ruleDirectDetail)
            case FlowReason.captiveAssistant: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "Wi-Fi 登录"))
            case FlowReason.protectedClient: return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "受保护：\(protectedClientDetail)"))
            default: return FlowOutcome(text: String(localized: "直连"), group: .direct)
            }
        case .core? where dialFailed && reason == FlowReason.fakeIPMissing:
            // Enhanced mode: the core no longer knows the domain behind the fake IP and never dialled.
            return FlowOutcome(text: failedText, group: .blocked, emphasis: .error, detail: String(localized: "增强模式映射丢失"))
        case .core? where dialFailed && reason == FlowReason.linkLocalViaProxy:
            // A link-local neighbour is only reachable directly; the core refused it at the proxy node.
            return FlowOutcome(text: failedText, group: .blocked, emphasis: .error, detail: String(localized: "本地网络地址"))
        case .core? where dns != nil && failure != FlowFailure.strictDirect:
            if dialFailed {
                return FlowOutcome(text: dnsFailedText, group: .blocked, emphasis: .error, detail: dnsAnswerDetail(dns, chain: chain, failed: true))
            }
            let detail = dnsAnswerDetail(dns, chain: chain)
            let node = dns == FlowDNS.doh ? chain.flatMap(ChainReading.init(chain:))?.final : nil
            // A forwarded query left directly, to the resolver the app chose.
            return FlowOutcome(text: dnsAnsweredText, group: dns == FlowDNS.forward ? .direct : .proxy, node: node, detail: detail)
        case .core? where failure == FlowFailure.quicBlocked:
            // The flow's policy is a proxy and the block is how it falls back to TCP: shown under 全部 and 代理, not 禁止.
            return FlowOutcome(text: quicBlockedShortText, group: .proxy, emphasis: .secondary, detail: quicBlockedText)
        case .core? where sentNothing:
            return FlowOutcome(text: sentNothingText, group: .blocked, emphasis: .secondary, detail: sentNothingDetail)
        case .core? where dialFailed:
            // A strict app cut off at DIRECT reads like the other strict blocks (secondary); the group is named in
            // the detail. Every other failure is an error.
            if failure == FlowFailure.strictDirect {
                return FlowOutcome(text: blockedText, group: .blocked, emphasis: .secondary,
                                   detail: strictDirectReason(chain: chain))
            }
            return FlowOutcome(text: failedText, group: .blocked, emphasis: .error, detail: failureReason(failure, chain: chain))
        case .core? where reason == FlowReason.fakeIPDirect:
            // Enhanced mode: a flow to a fake IP that leaves DIRECT without matching rules (a 直连 app, or routing paused).
            return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: String(localized: "增强模式还原"))
        case .core?:
            // Without the extension's update (older logs, a flow too short to observe) all that is known is that the
            // core took it.
            guard let reading = chain.flatMap(ChainReading.init(chain:)) else { return FlowOutcome(text: String(localized: "代理"), group: .proxy) }
            if reading.endedInDirect {
                let detail = reading.fallbackBase.map { String(localized: "\(ProxyTypeLabel.displayName($0)) 不可用") }
                return FlowOutcome(text: String(localized: "直连"), group: .direct, detail: detail)
            }
            if reading.endedInReject { return ruleBlock }
            return FlowOutcome(text: ProxyTypeLabel.displayName(reading.final), group: .proxy, node: reading.final)
        case .rejected?:
            switch reason {
            case FlowReason.missingTarget: return missingTargetBlock
            case FlowReason.blocked:
                return FlowOutcome(text: blockedText, group: .blocked, emphasis: .secondary, detail: String(localized: "应用设为拦截"))
            case FlowReason.strict: return strictBlock
            case FlowReason.unidentified: return FlowOutcome(text: blockedText, group: .blocked, emphasis: .error, detail: String(localized: "来源未知"))
            // Only logs from before the core's QUIC handling carry a rejection without a reason.
            default: return FlowOutcome(text: quicBlockedShortText, group: .blocked, emphasis: .secondary, detail: quicBlockedText)
            }
        case .failed?:
            if reason == FlowReason.strict { return strictBlock }
            if reason == FlowReason.missingTarget { return missingTargetBlock }
            // Enhanced mode (EM1): a fake IP an app still held from before the core went down cannot go back to the system.
            if reason == FlowReason.coreUnavailable {
                return FlowOutcome(text: failedText, group: .blocked, emphasis: .error, detail: String(localized: "内核不可用"))
            }
            return FlowOutcome(text: failedText, group: .blocked, emphasis: .error)
        }
    }
}
