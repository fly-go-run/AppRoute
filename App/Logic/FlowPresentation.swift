import Foundation

extension FlowHandling {
    /// Short label for the 结果 column of the 连接 table (the core carries the flow: it goes through the proxy rules). Stage-0 logs carry no handling: everything was direct then.
    static func label(_ handling: FlowHandling?) -> String {
        switch handling {
        case .direct, nil: return String(localized: "直连")
        case .core: return String(localized: "代理")
        case .rejected: return String(localized: "已拦截")
        case .failed: return String(localized: "失败")
        }
    }

    /// 已拦截 is by design (QUIC falls back to TCP), 失败 is an error; only the error is highlighted.
    enum Emphasis: Equatable { case normal, secondary, error }

    static func emphasis(_ handling: FlowHandling?) -> Emphasis {
        switch handling {
        case .rejected: return .secondary
        case .failed: return .error
        case .direct, .core, nil: return .normal
        }
    }
}

enum FlowTarget {
    /// The hostname the app used, else the remote address (shown in secondary color).
    /// `effectiveHost` is the host the core sniffed for an IP-only flow: it becomes the primary text, the address
    /// moves to `secondary`.
    static func text(for record: FlowRecord, effectiveHost: String? = nil) -> (text: String, isHostname: Bool, secondary: String?) {
        if let host = record.remoteHostname { return (host, true, nil) }
        if let host = effectiveHost, !host.isEmpty { return (host, true, record.remoteEndpoint.flatMap(LiveTraffic.endpointHost)) }
        return (record.remoteEndpoint ?? "—", false, nil)
    }

    /// The name to offer in 添加规则: the name the app used, else the one the core sniffed.
    static func ruleHost(for record: FlowRecord, effectiveHost: String?) -> String? {
        [record.remoteHostname, effectiveHost].lazy.compactMap { $0 }.first { !$0.isEmpty }
    }

    /// Search over target, address and app name; an empty query matches everything.
    static func matches(_ record: FlowRecord, query: String, appName: String, effectiveHost: String? = nil) -> Bool {
        let query = query.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return true }
        return [record.remoteHostname, effectiveHost, record.remoteEndpoint, appName]
            .contains { $0?.localizedCaseInsensitiveContains(query) == true }
    }
}
