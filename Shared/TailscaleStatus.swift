import Foundation

/// The built-in Tailscale node as the core reports it (`RabboCoreTailscaleStatus`, docs/specs/TS-tailscale.md). The same
/// shape travels in the extension's periodic status (`ExtensionRuntimeStatus.tailscale`, without peers and without `authURL`)
/// and in the reply to the Tailscale messages (the full one).
///
/// `authURL` is a one-time login link and a secret: it exists only in the full reply, only while the state is `needsLogin` or
/// `expired`, and is opened in the browser at once. Never log it, never store it, never put it in a diagnostics bundle.
struct TailscaleStatus: Codable, Equatable, Sendable {
    /// The reserved name of the core's outbound (rules and the 连接 inspector show it); the core's `TailscaleName`.
    static let outboundName = "Tailscale"

    enum State: String, Codable, Sendable {
        case stopped
        case needsLogin = "needs-login"
        case needsApproval = "needs-approval"
        case starting
        case running
        case expired
    }

    struct Peer: Codable, Equatable, Sendable, Identifiable {
        var name: String
        var ips: [String]
        var online: Bool
        var os: String?

        var id: String { ips.first ?? name }
        /// The address to copy and to connect to: the first IPv4 one, as the core orders them.
        var address: String? { ips.first }
    }

    var enabled: Bool
    var state: State
    var tailnet: String?
    var suffix: String?
    var hostname: String?
    var ips: [String]
    var peers: [Peer]
    /// A fixed code such as `start-failed` or `tailnet-lock`. Never a server message.
    var problem: String?
    var authURL: String?
    /// The configured inbound forwards and whether each is open (TS4); empty when there are none.
    var forwards: [Forward]
    /// The forwards are suspended because the Mac sleeps (or is going to).
    var sleeping: Bool

    struct Forward: Codable, Equatable, Sendable, Identifiable {
        var port: Int
        var listening: Bool
        var id: Int { port }
    }

    init(enabled: Bool = true, state: State, tailnet: String? = nil, suffix: String? = nil, hostname: String? = nil,
         ips: [String] = [], peers: [Peer] = [], problem: String? = nil, authURL: String? = nil,
         forwards: [Forward] = [], sleeping: Bool = false) {
        self.enabled = enabled
        self.state = state
        self.tailnet = tailnet
        self.suffix = suffix
        self.hostname = hostname
        self.ips = ips
        self.peers = peers
        self.problem = problem
        self.authURL = authURL
        self.forwards = forwards
        self.sleeping = sleeping
    }

    private enum Keys: String, CodingKey { case enabled, state, tailnet, suffix, hostname, ips, peers, problem, authURL, forwards, sleeping }

    /// Tolerant: an unknown state reads as `starting` (a newer core), missing lists as empty.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        let raw = try c.decodeIfPresent(String.self, forKey: .state) ?? ""
        state = State(rawValue: raw) ?? .starting
        tailnet = try c.decodeIfPresent(String.self, forKey: .tailnet)
        suffix = try c.decodeIfPresent(String.self, forKey: .suffix)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname)
        ips = try c.decodeIfPresent([String].self, forKey: .ips) ?? []
        peers = try c.decodeIfPresent([Peer].self, forKey: .peers) ?? []
        problem = try c.decodeIfPresent(String.self, forKey: .problem)
        authURL = try c.decodeIfPresent(String.self, forKey: .authURL)
        forwards = try c.decodeIfPresent([Forward].self, forKey: .forwards) ?? []
        sleeping = try c.decodeIfPresent(Bool.self, forKey: .sleeping) ?? false
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Keys.self)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(state, forKey: .state)
        try c.encodeIfPresent(tailnet, forKey: .tailnet)
        try c.encodeIfPresent(suffix, forKey: .suffix)
        try c.encodeIfPresent(hostname, forKey: .hostname)
        if !ips.isEmpty { try c.encode(ips, forKey: .ips) }
        if !peers.isEmpty { try c.encode(peers, forKey: .peers) }
        try c.encodeIfPresent(problem, forKey: .problem)
        try c.encodeIfPresent(authURL, forKey: .authURL)
        if !forwards.isEmpty { try c.encode(forwards, forKey: .forwards) }
        if sleeping { try c.encode(sleeping, forKey: .sleeping) }
    }

    /// This device's address (the first IPv4 one).
    var ownAddress: String? { ips.first }

    /// The status for the periodic report: no peers and never the login link.
    var summary: TailscaleStatus {
        var copy = withoutLoginLink
        copy.peers = []
        return copy
    }

    /// What the app keeps and shows: the link is used once (`TailscaleLoginFlow`) and not held.
    var withoutLoginLink: TailscaleStatus {
        var copy = self
        copy.authURL = nil
        return copy
    }

    /// A newer summary over a held full status: the peers stay while the node is still running, so the list does not blink
    /// every time the periodic status comes in; a state change drops them (the next full status refills).
    func merging(summary: TailscaleStatus) -> TailscaleStatus {
        var merged = summary
        if state == .running, summary.state == .running { merged.peers = peers }
        return merged
    }

    /// A login link the app may open: https only (the link comes from the tailnet's control server).
    var loginURL: URL? {
        guard let authURL, let url = URL(string: authURL), url.scheme == "https", url.host?.isEmpty == false else { return nil }
        return url
    }
}

/// What the Mac's and the iPhone's Tailscale pages say and offer; Android has the same words (Tailnet.kt).
extension TailscaleStatus {
    /// The state row's value.
    var line: String {
        if problem == "start-failed" { return String(localized: "无法启动") }
        if problem == "tailnet-lock" { return String(localized: "Tailnet Lock 验证未通过") }
        switch state {
        case .running: return String(localized: "已连接")
        case .needsLogin: return String(localized: "需要登录")
        case .expired: return String(localized: "登录已过期")
        case .needsApproval: return String(localized: "等待管理员批准")
        case .starting: return String(localized: "正在连接")
        case .stopped: return String(localized: "已停止")
        }
    }

    var canLogin: Bool { state == .needsLogin || state == .expired }
    /// Whenever the node is up, starting or stopped, so a stuck node has a way out.
    var canReconnect: Bool { state == .running || state == .needsApproval || state == .starting || state == .stopped }
    /// The device is on a tailnet (or waiting for approval on one).
    var canLogout: Bool { state == .running || state == .needsApproval }
}

extension TailscaleStatus.Peer {
    /// The copy items of a device's menu: the name, the address, and the IPv6 address when there is one.
    var copyItems: [(title: String, value: String)] {
        var items = [(String(localized: "拷贝名称"), name)]
        if let v4 = ips.first(where: { !$0.contains(":") }) { items.append((String(localized: "拷贝地址"), v4)) }
        if let v6 = ips.first(where: { $0.contains(":") }) {
            items.append((ips.contains { !$0.contains(":") } ? String(localized: "拷贝 IPv6 地址") : String(localized: "拷贝地址"), v6))
        }
        return items
    }
}

/// The Tailscale actions the app asks the extension for.
enum TailscaleAction: Equatable, Sendable {
    case login, logout, reconnect
}

/// The tailnet's address ranges, the ones the core's built-in rules send to the Tailscale node (`TailscaleBuiltin.rules`).
/// A plain prefix check on bytes, never a lookup. The extension uses it to close, not hand back, a flow to the tailnet while the
/// core cannot take it: the physical network has no route for these addresses, and a carrier network that does use 100.64/10 must not
/// receive tailnet traffic.
enum TailnetAddress {
    /// 100.64.0.0/10.
    static func contains(ipv4 octets: [UInt8]) -> Bool {
        octets.count == 4 && octets[0] == 100 && (octets[1] & 0xC0) == 0x40
    }

    /// fd7a:115c:a1e0::/48, or an IPv4-mapped address (::ffff:a.b.c.d) in the IPv4 range.
    static func contains(ipv6 bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        if bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF { return contains(ipv4: Array(bytes[12...])) }
        return bytes[0] == 0xFD && bytes[1] == 0x7A && bytes[2] == 0x11 && bytes[3] == 0x5C && bytes[4] == 0xA1 && bytes[5] == 0xE0
    }
}

/// The Tailscale switch as the extension reads it from the profile JSON it already holds (provider configuration, a configuration
/// message, a retry): absent, unreadable or off is off.
enum TailscaleSwitch {
    static func isOn(profile: String?) -> Bool {
        RoutingProfileCoding.decode(profile)?.tailscale?.enabled == true
    }

    /// 仅 Tailscale (TS5): the node is on and the profile says Rabbo itself is off. The extension enforces it per flow: every
    /// flow but the tailnet's goes back to the system.
    static func isOnly(profile: String?) -> Bool {
        let section = RoutingProfileCoding.decode(profile)?.tailscale
        return section?.enabled == true && section?.only == true
    }
}
