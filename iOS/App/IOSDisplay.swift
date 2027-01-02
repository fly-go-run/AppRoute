import SwiftUI

/// The words the iPhone app shows for core values (`DIRECT`, `RuleSet`, `needs-login`, `proxy`…). Every page goes
/// through here so the same value reads the same everywhere (taste.md §2).
enum IOSDisplay {
    /// A node, group or built-in outbound as the user knows it (`DIRECT` → 直连, flag fixes from the shared formatter).
    static func outbound(_ name: String) -> String {
        name.isEmpty ? "—" : ProxyTypeLabel.displayName(name)
    }

    /// A path in traffic order, entry first.
    static func path(_ names: [String]) -> String {
        names.isEmpty ? "—" : names.map(outbound).joined(separator: " → ")
    }

    /// What a matched rule is about: the rule set's title or the payload, never the raw `TYPE payload` text.
    static func rule(type: String, payload: String) -> String {
        switch type.lowercased() {
        case "match", "final": return String(localized: "其他流量")
        case "ruleset", "rule-set", "geosite":
            return payload.isEmpty ? String(localized: "规则集|one", defaultValue: "规则集") : (DefaultProfile.ruleSetTitles[payload] ?? payload)
        default:
            return payload.isEmpty ? type : payload
        }
    }

    static func ruleSetName(_ name: String) -> String {
        DefaultProfile.ruleSetTitles[name] ?? name
    }

    static func outcome(_ raw: String) -> String {
        switch raw.lowercased() {
        case "proxy": return String(localized: "代理")
        case "direct": return String(localized: "直连")
        case "reject", "block", "blocked": return String(localized: "已拦截")
        case "ok", "success": return String(localized: "正常")
        case "failed", "fail", "error": return String(localized: "失败")
        case "timeout": return String(localized: "超时")
        case "by-node": return String(localized: "由节点解析")
        case "dns": return String(localized: "DNS 解析失败")
        case "handshake", "tls": return String(localized: "握手失败")
        case "refused": return String(localized: "连接被拒绝")
        case "unreachable": return String(localized: "目标不可达")
        case "http5xx": return String(localized: "服务端错误")
        case "strict-direct": return String(localized: "已拦截")
        case "quic-blocked": return String(localized: "QUIC 已拦截")
        case "udp-unsupported": return String(localized: "节点不支持 UDP")
        default: return raw
        }
    }

    /// Why an outcome happened when the outcome's own word does not say it (`strict-direct` reads 已拦截).
    static func outcomeReason(_ raw: String) -> String? {
        switch raw.lowercased() {
        case "strict-direct": return String(localized: "严格模式")
        default: return nil
        }
    }

    static func diagnosisStep(_ raw: String) -> String {
        switch raw.lowercased() {
        case "policy", "rule": return String(localized: "规则|one", defaultValue: "规则")
        case "dns", "resolve": return String(localized: "域名解析")
        case "node", "proxy": return String(localized: "代理节点")
        case "target", "dial": return String(localized: "目标连接")
        case "tls", "handshake": return String(localized: "TLS 握手")
        default: return raw
        }
    }

    static func onOff(_ on: Bool) -> String { on ? String(localized: "开启") : String(localized: "关闭") }

    /// Host for a list row: the port only when it is not the usual web port.
    static func host(_ host: String, ip: String, port: String) -> String {
        let name = host.isEmpty ? ip : host
        guard !port.isEmpty, port != "443", port != "80" else { return name }
        return "\(name):\(port)"
    }
}

/// Latency is the one coloured value: green up to 500 ms, orange from 1000 ms and 超时, the text colour between
/// (`IOSColors`). Colours are concrete so a row inside a `Button` is never tinted blue. The one latency view: 概览's exit
/// and every tile. An outdated one (`DelayFreshness`) is grey like the words that are not a measurement.
struct IOSDelayLabel: View {
    let state: DelayState
    var isOutdated = false
    /// The words that are not a measurement (失败, 不支持): grey, or the selection's colour on a selected tile.
    var secondary: Color = Color(.secondaryLabel)

    var body: some View {
        switch state {
        case .testing:
            // Takes the latency's place at its height, so nothing moves when the result arrives.
            Text(verbatim: "0 ms")
                .font(.subheadline)
                .hidden()
                .overlay(alignment: .leading) { ProgressView().controlSize(.small) }
        case .milliseconds(let ms):
            Text(verbatim: "\(ms) ms")
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(isOutdated ? secondary : IOSColors.delay(ms: ms))
                .accessibilityLabel(Text(verbatim: isOutdated ? String(localized: "\(String(ms)) ms，已过期") : "\(ms) ms"))
        case .timeout:
            Text("超时")
                .font(.subheadline)
                .foregroundStyle(isOutdated ? secondary : IOSColors.slow)
        case .failed:
            Text("失败")
                .font(.subheadline)
                .foregroundStyle(secondary)
        case .unsupported:
            Text("不支持")
                .font(.subheadline)
                .foregroundStyle(secondary)
        case .unknown:
            EmptyView()
        }
    }
}
