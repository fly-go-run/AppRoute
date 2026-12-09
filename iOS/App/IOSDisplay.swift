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
        case "match", "final": return "其他流量"
        case "ruleset", "rule-set", "geosite":
            return payload.isEmpty ? "规则集" : (DefaultProfile.ruleSetTitles[payload] ?? payload)
        default:
            return payload.isEmpty ? type : payload
        }
    }

    static func ruleSetName(_ name: String) -> String {
        DefaultProfile.ruleSetTitles[name] ?? name
    }

    static func outcome(_ raw: String) -> String {
        switch raw.lowercased() {
        case "proxy": return "代理"
        case "direct": return "直连"
        case "reject", "block", "blocked": return "拦截"
        case "ok", "success": return "正常"
        case "failed", "fail", "error": return "失败"
        case "timeout": return "超时"
        case "by-node": return "由节点解析"
        case "dns": return "DNS 解析失败"
        case "handshake", "tls": return "握手失败"
        case "refused": return "连接被拒绝"
        case "unreachable": return "目标不可达"
        case "http5xx": return "服务端错误"
        case "strict-direct": return "严格模式拦截"
        case "quic-blocked": return "QUIC 已拒绝"
        case "udp-unsupported": return "节点不支持 UDP"
        default: return raw
        }
    }

    static func diagnosisStep(_ raw: String) -> String {
        switch raw.lowercased() {
        case "policy", "rule": return "规则"
        case "dns", "resolve": return "域名解析"
        case "node", "proxy": return "代理节点"
        case "target", "dial": return "目标连接"
        case "tls", "handshake": return "TLS 握手"
        default: return raw
        }
    }

    static func tailscale(_ state: TailscaleStatus.State) -> String {
        switch state {
        case .running: return "已连接"
        case .needsLogin: return "需要登录"
        case .needsApproval: return "等待批准"
        case .starting: return "正在连接"
        case .expired: return "已过期"
        case .stopped: return "已停止"
        }
    }

    static func onOff(_ on: Bool) -> String { on ? "开启" : "关闭" }

    /// Host for a list row: the port only when it is not the usual web port.
    static func host(_ host: String, ip: String, port: String) -> String {
        let name = host.isEmpty ? ip : host
        guard !port.isEmpty, port != "443", port != "80" else { return name }
        return "\(name):\(port)"
    }
}

/// Latency is the one coloured value: green up to 500 ms, orange from 1000 ms and 超时, the text colour between.
/// Colours are concrete so a row inside a `Button` is never tinted blue.
struct IOSDelayLabel: View {
    let state: DelayState

    var body: some View {
        switch state {
        case .testing:
            ProgressView()
                .controlSize(.mini)
        case .milliseconds(let ms):
            Text("\(ms) ms")
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(color(for: ms))
        case .timeout:
            Text("超时")
                .font(.subheadline)
                .foregroundStyle(Color.orange)
        case .failed:
            Text("失败")
                .font(.subheadline)
                .foregroundStyle(Color(.secondaryLabel))
        case .unsupported:
            Text("不支持")
                .font(.subheadline)
                .foregroundStyle(Color(.secondaryLabel))
        case .unknown:
            EmptyView()
        }
    }

    private func color(for ms: Int) -> Color {
        if ms <= 500 { return .green }
        if ms >= 1000 { return .orange }
        return Color(.label)
    }
}

/// One member of a policy group: name in the text colour, latency, and a ✓ on the current one (the row's only accent).
struct IOSNodeRow: View {
    let row: NodeRow
    let selectable: Bool
    let onSelect: () -> Void

    var body: some View {
        if selectable {
            Button(action: onSelect) { content }
                .tint(Color(.label))
        } else {
            content
        }
    }

    private var content: some View {
        HStack(spacing: 10) {
            Text(row.displayName)
                .foregroundStyle(Color(.label))
                .lineLimit(1)
            Spacer(minLength: 8)
            if row.isTestable || row.isGroup {
                IOSDelayLabel(state: row.delay)
            }
            Image(systemName: "checkmark")
                .font(.body.weight(.semibold))
                .foregroundStyle(Color.accentColor)
                .opacity(row.isCurrent ? 1 : 0)
        }
        .contentShape(Rectangle())
    }
}

/// The members of one selector group, as a page of its own (reached from 概览 and from 节点 › 策略组).
struct IOSGroupView: View {
    @Bindable var manager: IOSProxyManager
    let groupName: String

    private var group: GroupSnapshot? { manager.policyGroups.first { $0.name == groupName } }

    var body: some View {
        List {
            if let group {
                Section {
                    ForEach(group.rows, id: \.name) { row in
                        IOSNodeRow(row: row, selectable: group.kind == .selector) {
                            Task { await manager.selectNode(group: group.name, node: row.name) }
                        }
                        .swipeActions(edge: .trailing) {
                            if row.isTestable {
                                Button("测速") { Task { await manager.testDelay(of: row.name) } }
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle(groupName)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if manager.isRunning, let group, group.rows.contains(where: \.isTestable) {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("测速") { Task { await manager.testAllNodes(in: group) } }
                        .disabled(manager.isTestingNodes)
                }
            }
        }
        .refreshable { await manager.refreshProxies() }
    }
}
