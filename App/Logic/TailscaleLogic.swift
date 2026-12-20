import Foundation

/// The device name the Mac takes in the tailnet: `approute-<the Mac's name>` in the form the core accepts (a lowercase
/// device name of letters, digits and hyphens, at most 63 characters). Anything else in the Mac's name (spaces, apostrophes,
/// Chinese characters) is dropped, so 「刘旭的 MacBook Pro」 becomes `approute-macbook-pro`; a name with nothing usable is just `approute`.
enum TailscaleHostname {
    static let prefix = "approute"

    static func make(from computerName: String?) -> String {
        let words = (computerName ?? "").lowercased().unicodeScalars
            .map { scalar -> Character in
                let isASCIIAlphanumeric = scalar.isASCII && (("a"..."z").contains(Character(scalar)) || ("0"..."9").contains(Character(scalar)))
                return isASCIIAlphanumeric ? Character(scalar) : "-"
            }
        let slug = String(words).split(separator: "-").joined(separator: "-")
        guard !slug.isEmpty else { return prefix }
        return String("\(prefix)-\(slug)".prefix(63)).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
    }

    /// The name for this Mac.
    static var thisMac: String { make(from: Host.current().localizedName) }
}

/// What the Tailscale tab, the menu bar panel and the 连接 inspector say about the node.
enum TailscaleText {
    /// The state row's value, one line. `coreRunning` false: the node cannot run without AppRoute's core.
    static func stateLine(_ status: TailscaleStatus?, coreRunning: Bool) -> String {
        guard coreRunning else { return "已停止" }
        guard let status else { return "正在读取状态" }
        if status.problem == "start-failed" { return "无法启动" }
        if status.problem == "tailnet-lock" { return "Tailnet Lock 验证未通过" }
        switch status.state {
        case .running: return "已连接"
        case .needsLogin: return "需要登录"
        case .expired: return "登录已过期"
        case .needsApproval: return "等待管理员批准"
        case .starting: return "正在连接"
        case .stopped: return "已停止"
        }
    }

    /// The menu bar panel's item: the line, as something to open (it leads to the Tailscale tab).
    static func menuBarItem(_ line: String) -> String { line + "…" }

    /// The copy items of a device's context menu: the name, the address, and the IPv6 address when there is one.
    static func copyItems(for peer: TailscaleStatus.Peer) -> [(title: String, value: String)] {
        var items = [("拷贝名称", peer.name)]
        if let v4 = peer.ips.first(where: { !$0.contains(":") }) { items.append(("拷贝地址", v4)) }
        if let v6 = peer.ips.first(where: { $0.contains(":") }) {
            items.append((peer.ips.contains { !$0.contains(":") } ? "拷贝 IPv6 地址" : "拷贝地址", v6))
        }
        return items
    }

    /// The menu bar panel's one line: only while the switch is on, the core runs and the node is not up.
    static func menuBarLine(enabled: Bool, status: TailscaleStatus?, coreRunning: Bool) -> String? {
        guard enabled, coreRunning, let status, status.enabled, status.state != .running else { return nil }
        if status.problem == "start-failed" { return "Tailscale 无法启动" }
        if status.problem == "tailnet-lock" { return "Tailnet Lock 验证未通过" }
        switch status.state {
        case .running: return nil
        case .needsLogin: return "Tailscale 需要登录"
        case .expired: return "Tailscale 登录已过期"
        case .needsApproval: return "Tailscale 等待管理员批准"
        case .starting: return "Tailscale 正在连接"
        case .stopped: return "Tailscale 已停止"
        }
    }

    /// Whether 登录 is offered.
    static func canLogin(_ status: TailscaleStatus?) -> Bool {
        guard let status else { return false }
        return status.state == .needsLogin || status.state == .expired
    }

    /// Whether 重新连接 is offered: whenever the node is up, starting or stopped, so a stuck node has a way out.
    static func canReconnect(_ status: TailscaleStatus?) -> Bool {
        guard let status else { return false }
        return status.state == .running || status.state == .needsApproval || status.state == .starting || status.state == .stopped
    }

    /// Whether 退出 is offered: the device is on a tailnet (or waiting for approval on one).
    static func canLogout(_ status: TailscaleStatus?) -> Bool {
        guard let status else { return false }
        return status.state == .running || status.state == .needsApproval
    }

    /// The footer under the switch.
    static let help = "直连应用不能访问 tailnet"
    /// The toggle's tooltip: what is not covered.
    static let limits = "其他设备只能访问下面开放的端口，不支持 ping"
    /// 关闭 AppRoute 时保持在线 (TS5): the toggle's tooltip.
    static let keepHelp = "AppRoute 关闭时，Tailscale 和入站转发继续运行，其他流量不受影响"
}

/// The built-in rules the 连接 inspector names `Tailscale（内置）`: the two tailnet ranges the core puts above every other rule.
enum TailscaleBuiltin {
    static let header = "# Tailscale（由 AppRoute 内置）"
    static let footer = "# Tailscale 结束"
    static let rules = [
        "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
        "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
    ]
    /// The lines as the core writes the block.
    static var block: [String] { [header] + rules + [footer] }

    /// The rule the core reports for a flow the block carried: an IP-CIDR rule with one of the two ranges (payload as the
    /// controller writes it).
    static func isBuiltinRule(type: String, payload: String?) -> Bool {
        guard let payload else { return false }
        switch RuleTypeNames.key(type) {
        case "ipcidr": return payload == "100.64.0.0/10"
        case "ipcidr6": return payload.lowercased() == "fd7a:115c:a1e0::/48"
        default: return false
        }
    }
}

/// 登录: ask for the link, wait until it exists, open it. The link is a one-time secret that is handed straight to `open` and
/// never kept or logged.
enum TailscaleLoginFlow {
    enum Outcome: Equatable {
        case opened
        /// The extension or the core refused (the text is shown as is).
        case failed(String)
        /// No link arrived in time.
        case noLink
    }

    static let noLinkText = "没有拿到登录链接，稍后再试"

    /// - Parameters:
    ///   - start: sends the login message; returns the failure text or nil.
    ///   - status: asks for the full status.
    ///   - open: opens the link in the browser.
    static func run(start: @Sendable () async -> String?, status: @Sendable () async -> TailscaleStatus?, open: @Sendable (URL) -> Void,
                    attempts: Int = 30, delay: Duration = .milliseconds(500),
                    sleep: @Sendable (Duration) async -> Void = { try? await Task.sleep(for: $0) }) async -> Outcome {
        if let failure = await start() { return .failed(failure) }
        for attempt in 0..<attempts {
            if attempt > 0 { await sleep(delay) }
            guard let current = await status() else { continue }
            if let url = current.loginURL {
                open(url)
                return .opened
            }
            // The node came up on its own (the login finished in another way): nothing to open.
            if current.state == .running { return .opened }
        }
        return .noLink
    }
}

/// The inbound forwards (TS4) as the settings sheet edits them: tailnet port -> a loopback address of this Mac, and who may use it.
enum TailscaleForwardForm {
    struct Draft: Equatable {
        var port = ""
        var localPort = ""
        /// ::1 instead of 127.0.0.1.
        var ipv6 = false
        /// Allowed sources, comma or space separated: `tag:name` or an address / prefix. Empty: the tailnet's policy alone.
        var allow = ""

        init() {}

        init(_ forward: RoutingProfile.Tailscale.Forward) {
            port = String(forward.port)
            if let separator = forward.target.lastIndex(of: ":") {
                localPort = String(forward.target[forward.target.index(after: separator)...])
                ipv6 = forward.target.hasPrefix("[")
            }
            allow = forward.allow.joined(separator: ", ")
        }
    }

    enum Problem: Error, Equatable {
        case port, localPort, allow, duplicate
        case limit

        var text: String {
            switch self {
            case .port: "端口需要是 1 到 65535 的数字"
            case .localPort: "本机端口需要是 1 到 65535 的数字"
            case .allow: "来源只能是 tag:名称 或 tailnet 地址"
            case .duplicate: "这个端口已经有转发"
            case .limit: "最多 16 条转发"
            }
        }
    }

    static let maxForwards = 16

    /// The forward a draft describes, or what is wrong with it. `editing` is the port of the forward being edited (it may keep its port).
    static func make(_ draft: Draft, existing: [RoutingProfile.Tailscale.Forward], editing: Int?) -> Result<RoutingProfile.Tailscale.Forward, Problem> {
        guard let port = number(draft.port) else { return .failure(.port) }
        guard let localPort = number(draft.localPort) else { return .failure(.localPort) }
        let allow = sources(draft.allow)
        guard allow.allSatisfy(isValidSource) else { return .failure(.allow) }
        if existing.contains(where: { $0.port == port && $0.port != editing }) { return .failure(.duplicate) }
        if editing == nil, existing.count >= maxForwards { return .failure(.limit) }
        let target = draft.ipv6 ? "[::1]:\(localPort)" : "127.0.0.1:\(localPort)"
        return .success(.init(port: port, target: target, allow: allow))
    }

    private static func number(_ text: String) -> Int? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.allSatisfy(\.isASCII), let value = Int(trimmed), (1...65535).contains(value) else { return nil }
        return value
    }

    static func sources(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "，" || $0 == "\n" }).map(String.init)
    }

    /// `tag:name`, an IP address, or an IP prefix.
    static func isValidSource(_ entry: String) -> Bool {
        if entry.hasPrefix("tag:") { return entry.count > 4 && !entry.contains(where: \.isWhitespace) }
        let parts = entry.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let address = parts.first.map(String.init), isIPAddress(address) else { return false }
        if parts.count == 2 {
            guard let bits = Int(parts[1]) else { return false }
            return (0...(address.contains(":") ? 128 : 32)).contains(bits)
        }
        return true
    }

    private static func isIPAddress(_ text: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, text, &v4) == 1 || inet_pton(AF_INET6, text, &v6) == 1
    }

    /// The row's text: the tailnet port and where it goes.
    static func summary(_ forward: RoutingProfile.Tailscale.Forward) -> String { "\(forward.port) → \(forward.target)" }

    /// The row's trailing word: whether the port is open. `listening` nil: the node does not answer (not running).
    static func statusWord(listening: Bool?, sleeping: Bool) -> String? {
        guard let listening else { return nil }
        if !listening { return "未开放" }
        return sleeping ? "睡眠中暂停" : "已开放"
    }

    /// The row's tooltip: who may connect.
    static func allowHelp(_ forward: RoutingProfile.Tailscale.Forward) -> String {
        forward.allow.isEmpty ? "按 tailnet 策略" : "仅 " + forward.allow.joined(separator: "、")
    }
}
