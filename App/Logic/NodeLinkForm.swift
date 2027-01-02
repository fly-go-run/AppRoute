import Foundation

/// AN2, AN3: the node form, as the other way to write a share-link line. A manual node stays one line of the stored share links; the form
/// reads that line into fields (`parse`) and writes the fields back into a line (`link(from:keeping:)`). Nothing here talks to the
/// core: it only keeps the user from saving obvious nonsense (`problems`), and the core stays the authority (测试, the validated apply).
///
/// Editing loses nothing. A field the form shows is rewritten only when the draft differs from the original link; a parameter the
/// form does not show (`pcs`, `alpn`, `ech`, xhttp `extra`, `ed`, ...) is carried over byte for byte, and so is every shown
/// parameter the edit did not touch. The name is written with `NodeNaming.encodedFragment`, the encoder of 重命名….
///
/// Credentials live in `Draft` only; its descriptions never show them.
enum NodeLinkForm {
    enum Kind: String, CaseIterable, Identifiable, Sendable {
        case vless, vmess, hysteria2, tuic, trojan, shadowsocks, anytls

        var id: String { rawValue }
        var label: String { ProxyTypeLabel.text(for: rawValue) }
    }

    enum Transport: String, CaseIterable, Sendable {
        case tcp, ws, xhttp

        var label: String {
            switch self {
            case .tcp: return "TCP"
            case .ws: return "WebSocket"
            case .xhttp: return "XHTTP"
            }
        }
    }

    enum Security: String, CaseIterable, Sendable {
        case none, tls, reality

        var label: String {
            switch self {
            case .none: return String(localized: "无")
            case .tls: return "TLS"
            case .reality: return "Reality"
            }
        }
    }

    /// `buildTUIC` serves CUBIC (the QUIC library's, no parameter) and BBR.
    enum Congestion: String, CaseIterable, Sendable {
        case cubic, bbr

        var label: String { rawValue.uppercased() }
    }

    /// TUIC's `udp-relay-mode`; none is native.
    enum UDPRelay: String, CaseIterable, Sendable {
        case native, quic

        var label: String { self == .native ? String(localized: "原生") : "QUIC" }
    }

    /// The modes the core's XHTTP takes; 自动 is no `mode` at all.
    enum XHTTPMode: String, CaseIterable, Sendable {
        case auto = ""
        case packetUp = "packet-up"
        case streamUp = "stream-up"
        case streamOne = "stream-one"

        var label: String { self == .auto ? String(localized: "自动") : rawValue }
    }

    /// Supported client fingerprints; `none` is not offered (Reality refuses it).
    static let fingerprints = ["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"]

    /// The ciphers `buildShadowsocks` serves.
    static let ciphers = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                          "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]

    static let vision = "xtls-rprx-vision"

    /// The ciphers `buildVMess` serves; a link without `encryption` is `auto`.
    static let vmessCiphers = ["auto", "aes-128-gcm", "chacha20-poly1305"]

    /// One node's fields, whatever its type; a field that does not belong to the type is ignored by `link` and `problems`.
    struct Draft: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        var kind: Kind
        var name = ""
        var host = ""
        /// Text, because Hysteria 2 takes a hop spec (`443,20000-30000`) whose first number is the node's port.
        var port = "443"
        /// The UUID (VLESS, VMess, TUIC), the auth (Hysteria 2) or the password (Trojan, Shadowsocks).
        var secret = ""
        /// A Hysteria 2 link may carry no auth at all; an edit keeps it that way.
        var secretIsOptional = false
        var transport: Transport = .tcp
        var path = ""
        var hostHeader = ""
        var mode: XHTTPMode = .auto
        var security: Security = .tls
        var sni = ""
        var fingerprint = "chrome"
        var skipsCertificateCheck = false
        var publicKey = ""
        var shortID = ""
        var usesVision = false
        var usesObfs = false
        var obfsPassword = ""
        var certificatePin = ""
        /// Mbps as digits; empty is not set.
        var up = ""
        var down = ""
        var method = "aes-256-gcm"
        var cipher = "auto"
        /// TUIC's password, next to its UUID in `secret`; an edit keeps a link that has none empty.
        var password = ""
        var passwordIsOptional = false
        var congestion: Congestion = .cubic
        var udpRelay: UDPRelay = .native
        var reducesRTT = false

        init(kind: Kind, name: String = "", host: String = "") {
            self.kind = kind
            self.name = name
            self.host = host
            switch kind {
            case .vless: security = .reality
            case .shadowsocks: port = ""
            case .tuic: congestion = .bbr
            case .vmess, .hysteria2, .trojan, .anytls: break
            }
        }

        var description: String { "NodeLinkForm.Draft(\(kind.rawValue))" }
        var debugDescription: String { description }
    }

    // MARK: Reading a link

    /// The fields of `link`, or nil when the form cannot show it faithfully: another protocol, a node the core lists as unsupported, a Hysteria 2 realm link, a Shadowsocks link with a plugin.
    static func parse(_ link: String) -> Draft? {
        guard let raw = RawLink(link.trimmingCharacters(in: .whitespacesAndNewlines)) else { return nil }
        return draft(from: raw)
    }

    private static func draft(from raw: RawLink) -> Draft? {
        let name = raw.fragment.map { $0.removingPercentEncoding ?? $0 } ?? ""
        switch raw.scheme.lowercased() {
        case "vless": return vless(raw, name: name)
        case "vmess": return vmess(raw, name: name)
        case "hysteria2", "hy2": return hysteria2(raw, name: name)
        case "tuic": return tuic(raw, name: name)
        case "trojan": return trojan(raw, name: name)
        case "ss": return shadowsocks(raw, name: name)
        case "anytls": return anytls(raw, name: name)
        default: return nil
        }
    }

    private static func vless(_ raw: RawLink, name: String) -> Draft? {
        let uuid = raw.userinfo.removingPercentEncoding ?? raw.userinfo
        guard !uuid.isEmpty, !uuid.contains(":"), let (host, portText) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty,
              let port = RawLink.port(portText) else { return nil }
        var draft = Draft(kind: .vless, name: name, host: host)
        draft.port = String(port)
        draft.secret = uuid
        switch raw.get("type").lowercased() {
        case "", "tcp", "raw": draft.transport = .tcp
        case "ws": draft.transport = .ws
        case "xhttp": draft.transport = .xhttp
        default: return nil
        }
        if raw.get("headerType").lowercased() == "http" { return nil }
        switch raw.get("security").lowercased() {
        case "", "none": draft.security = .none
        case "tls": draft.security = .tls
        case "reality": draft.security = .reality
        default: return nil
        }
        let encryption = raw.get("encryption").lowercased()
        guard encryption.isEmpty || encryption == "none" else { return nil }
        // What the core lists as unsupported: the form would show a node that cannot connect.
        guard ["ech", "pqv", "vcn"].allSatisfy({ raw.get($0).isEmpty }) else { return nil }
        if draft.transport == .xhttp, raw.get("alpn").split(separator: ",").contains("h3") { return nil }
        if draft.security == .reality, draft.transport == .ws { return nil }
        switch raw.get("flow").lowercased() {
        case "": break
        case vision:
            guard draft.security != .none, draft.transport == .tcp else { return nil }
            draft.usesVision = true
        default: return nil
        }
        guard let fingerprint = fingerprint(raw.get("fp")) else { return nil }
        draft.fingerprint = fingerprint
        switch raw.get("mode").lowercased() {
        case "", "auto": draft.mode = .auto
        case "packet-up": draft.mode = .packetUp
        case "stream-up": draft.mode = .streamUp
        case "stream-one": draft.mode = .streamOne
        default: return nil
        }
        draft.path = raw.get("path")
        draft.hostHeader = raw.get("host")
        draft.sni = raw.get("sni")
        draft.skipsCertificateCheck = raw.skipsCertificateCheck
        draft.publicKey = raw.get("pbk")
        draft.shortID = raw.get("sid")
        return draft
    }

    private static func vmess(_ raw: RawLink, name: String) -> Draft? {
        let uuid = raw.userinfo.removingPercentEncoding ?? raw.userinfo
        guard !uuid.isEmpty, !uuid.contains(":"), let (host, portText) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty,
              let port = RawLink.port(portText) else { return nil }
        var draft = Draft(kind: .vmess, name: name, host: host)
        draft.port = String(port)
        draft.secret = uuid
        switch raw.get("type").lowercased() {
        case "", "tcp", "raw": draft.transport = .tcp
        case "ws": draft.transport = .ws
        default: return nil
        }
        if raw.get("headerType").lowercased() == "http" { return nil }
        switch raw.get("security").lowercased() {
        case "", "none": draft.security = .none
        case "tls": draft.security = .tls
        default: return nil
        }
        let cipher = raw.get("encryption").lowercased()
        draft.cipher = cipher.isEmpty ? "auto" : cipher
        guard vmessCiphers.contains(draft.cipher) else { return nil }
        // The core serves only a zero alterId; `none` and `xudp` are the packet encodings it speaks.
        let alterID = raw.get("aid")
        guard alterID.isEmpty || Int(alterID) == 0, ["", "none", "xudp"].contains(raw.get("packetEncoding").lowercased()) else { return nil }
        guard ["ech", "vcn", "pbk"].allSatisfy({ raw.get($0).isEmpty }) else { return nil }
        if draft.transport == .ws, !raw.get("ed").isEmpty {
            guard let earlyData = Int(raw.get("ed")), earlyData >= 0 else { return nil }
        }
        guard let fingerprint = fingerprint(raw.get("fp")) else { return nil }
        draft.fingerprint = fingerprint
        draft.path = raw.get("path")
        draft.hostHeader = raw.get("host")
        draft.sni = raw.get("sni")
        draft.skipsCertificateCheck = raw.skipsCertificateCheck
        return draft
    }

    private static func hysteria2(_ raw: RawLink, name: String) -> Draft? {
        guard let auth = raw.userinfo.isEmpty ? "" : raw.userinfo.removingPercentEncoding,
              let (host, spec) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty else { return nil }
        let portText = spec.isEmpty ? "443" : spec
        guard portSpecIsValid(portText) else { return nil }
        let obfs = raw.get("obfs").lowercased()
        guard obfs.isEmpty || obfs == "salamander", raw.get("ech").isEmpty else { return nil }
        let alpn = raw.get("alpn")
        guard alpn.isEmpty || alpn == "h3" else { return nil }
        guard let up = bandwidth(raw, "up", "upmbps"), let down = bandwidth(raw, "down", "downmbps") else { return nil }
        var draft = Draft(kind: .hysteria2, name: name, host: host)
        draft.port = portText
        draft.secret = auth
        draft.secretIsOptional = auth.isEmpty
        draft.sni = raw.has("sni") ? raw.get("sni") : raw.get("peer")
        draft.usesObfs = obfs == "salamander"
        draft.obfsPassword = raw.get("obfs-password")
        draft.certificatePin = raw.has("pinSHA256") ? raw.get("pinSHA256") : raw.get("hpkp")
        draft.skipsCertificateCheck = raw.skipsCertificateCheck
        draft.up = up
        draft.down = down
        return draft
    }

    private static func tuic(_ raw: RawLink, name: String) -> Draft? {
        // A userinfo without a password is the token of TUIC v4, which the core does not serve.
        guard let colon = raw.userinfo.firstIndex(of: ":") else { return nil }
        let unescape = { (text: Substring) in String(text).removingPercentEncoding ?? String(text) }
        let uuid = unescape(raw.userinfo[..<colon])
        let password = unescape(raw.userinfo[raw.userinfo.index(after: colon)...])
        // `buildTUIC` refuses anything but the canonical 8-4-4-4-12 form.
        guard isUUID(uuid), let (host, portText) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty,
              let port = RawLink.port(portText) else { return nil }
        // The core matches names case-insensitively with `_` equal to `-`, and the first value of a name counts; two spellings
        // of one name that disagree would be settled by chance there, so the form does not show such a link.
        var firstOfSpelling: [String: String] = [:]
        var values: [String: String] = [:]
        for pair in raw.pairs where firstOfSpelling[pair.key] == nil {
            firstOfSpelling[pair.key] = pair.value
            let name = tuicName(pair.key)
            if let seen = values[name], seen != pair.value { return nil }
            values[name] = pair.value
        }
        func value(_ name: String) -> String { values[name] ?? "" }
        func flag(_ names: String...) -> Bool { names.contains { RawLink.isTrue(value($0)) } }
        guard !flag("udp-over-stream"), value("ech").isEmpty else { return nil }
        var draft = Draft(kind: .tuic, name: name, host: host)
        draft.port = String(port)
        draft.secret = uuid
        draft.password = password
        draft.passwordIsOptional = password.isEmpty
        let congestion = value("congestion-control").isEmpty ? value("congestion-controller") : value("congestion-control")
        switch congestion.lowercased() {
        case "", "cubic": draft.congestion = .cubic
        case "bbr": draft.congestion = .bbr
        default: return nil
        }
        switch value("udp-relay-mode").lowercased() {
        case "", "native": draft.udpRelay = .native
        case "quic": draft.udpRelay = .quic
        default: return nil
        }
        draft.reducesRTT = flag("reduce-rtt", "zero-rtt-handshake")
        draft.sni = value("sni")
        draft.skipsCertificateCheck = flag("insecure", "allow-insecure", "allowinsecure", "skip-cert-verify")
        return draft
    }

    /// The name of a TUIC parameter as the core matches it.
    private static func tuicName(_ key: String) -> String {
        key.lowercased().replacingOccurrences(of: "_", with: "-")
    }

    private static func anytls(_ raw: RawLink, name: String) -> Draft? {
        let auth = raw.userinfo.removingPercentEncoding ?? raw.userinfo
        guard !auth.isEmpty, let (host, portText) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty else { return nil }
        // A link without a port is 443, as the core reads it.
        let port = portText.isEmpty ? 443 : RawLink.port(portText)
        let pin = raw.get("hpkp")
        guard let port, pin.isEmpty || NodeList.isCertificatePin(pin) else { return nil }
        var draft = Draft(kind: .anytls, name: name, host: host)
        draft.port = String(port)
        draft.secret = auth
        draft.sni = raw.get("sni")
        draft.skipsCertificateCheck = raw.skipsCertificateCheck
        return draft
    }

    private static func trojan(_ raw: RawLink, name: String) -> Draft? {
        let password = raw.userinfo.removingPercentEncoding ?? raw.userinfo
        guard !password.isEmpty, let (host, portText) = RawLink.splitHostPortSpec(raw.hostPart), !host.isEmpty else { return nil }
        let port = portText.isEmpty ? 443 : RawLink.port(portText)
        guard let port, raw.get("plugin").isEmpty else { return nil }
        var draft = Draft(kind: .trojan, name: name, host: host)
        draft.port = String(port)
        draft.secret = password
        switch raw.get("type").lowercased() {
        case "", "tcp", "raw", "original": draft.transport = .tcp
        case "ws": draft.transport = .ws
        default: return nil
        }
        if raw.get("headerType").lowercased() == "http" { return nil }
        // Trojan is always TLS; Reality on a Trojan link is another client's.
        let security = raw.get("security").lowercased()
        guard security.isEmpty || security == "tls" else { return nil }
        let encryption = raw.get("encryption").lowercased()
        guard encryption.isEmpty || encryption == "none" else { return nil }
        guard let fingerprint = fingerprint(raw.get("fp")) else { return nil }
        draft.fingerprint = fingerprint
        draft.path = raw.get("path")
        draft.hostHeader = raw.get("host")
        draft.sni = raw.has("sni") ? raw.get("sni") : raw.get("peer")
        draft.skipsCertificateCheck = raw.skipsCertificateCheck
        return draft
    }

    private static func shadowsocks(_ raw: RawLink, name: String) -> Draft? {
        guard raw.get("plugin").isEmpty,
              !["udp-over-tcp", "udp_over_tcp", "uot"].contains(where: { RawLink.isTrue(raw.get($0)) }) else { return nil }
        let method: String, password: String, hostPart: String
        if raw.isLegacyShadowsocks {
            guard let legacy = raw.legacyShadowsocks else { return nil }
            (method, password, hostPart) = legacy
        } else {
            guard let (m, p) = RawLink.shadowsocksUserinfo(raw.userinfo) else { return nil }
            (method, password, hostPart) = (m, p, raw.hostPart)
        }
        guard ciphers.contains(method.lowercased()), !password.isEmpty,
              let (host, portText) = RawLink.splitHostPortSpec(hostPart), !host.isEmpty, let port = RawLink.port(portText) else { return nil }
        var draft = Draft(kind: .shadowsocks, name: name, host: host)
        draft.port = String(port)
        draft.method = method.lowercased()
        draft.secret = password
        return draft
    }

    private static func fingerprint(_ text: String) -> String? {
        let value = text.lowercased()
        if value.isEmpty { return "chrome" }
        return fingerprints.contains(value) ? value : nil
    }

    /// Hysteria 2's `up` / `down` as the digits the form edits: empty, a number (Mbps for the core) or `<number> mbps`.
    private static func mbps(_ text: String) -> String? {
        let value = text.trimmingCharacters(in: .whitespaces).lowercased()
        if value.isEmpty { return "" }
        let digits = value.hasSuffix("mbps") ? String(value.dropLast(4)).trimmingCharacters(in: .whitespaces) : value
        return !digits.isEmpty && digits.allSatisfy({ $0.isASCII && $0.isNumber }) ? digits : nil
    }

    /// A Hysteria 2 rate under the core's name or Shadowrocket's. The core refuses a link with both spellings and different values, so the form does not show it.
    private static func bandwidth(_ raw: RawLink, _ name: String, _ alias: String) -> String? {
        let first = raw.get(name), second = raw.get(alias)
        guard first.isEmpty || second.isEmpty || first == second else { return nil }
        return mbps(first.isEmpty ? second : first)
    }

    // MARK: Writing a link

    /// The link for `draft`. With `original` (the link the draft was read from) everything the edit left alone stays as it was written.
    static func link(from draft: Draft, keeping original: String? = nil) -> String {
        let draft = draft.normalised
        let base: (raw: RawLink, draft: Draft)? = original.flatMap { text in
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let raw = RawLink(trimmed), let parsed = Self.draft(from: raw), parsed.kind == draft.kind else { return nil }
            return (raw, parsed)
        }
        let fields = Self.fields(for: draft.kind)
        // What each field writes: its original pairs when the edit left it alone, else what the draft says (nothing when it no longer applies).
        var written: [[String]] = []
        var carried: [Bool] = []
        for field in fields {
            let applies = field.applies(draft)
            if let base {
                let baseApplies = field.applies(base.draft)
                if applies && baseApplies && field.value(draft) == field.value(base.draft) || !applies && !baseApplies {
                    written.append([])
                    carried.append(true)
                    continue
                }
            }
            written.append(applies ? field.emit(draft).map { RawLink.encode($0.0) + "=" + RawLink.encode($0.1) } : [])
            carried.append(false)
        }
        // The original order stays: a field's new pairs take the place of its first old one, an unknown pair and an untouched field stay
        // where they were, and a field the original did not have goes to the end.
        var pairs: [String] = []
        var placed = Set<Int>()
        if draft.kind == .vless, base == nil { pairs.append("encryption=none") }
        for pair in base?.raw.pairs ?? [] {
            // These hidden options are meaningful only for their original transport.
            if let old = base?.draft {
                if old.transport == .ws && draft.transport != .ws && ["ed", "eh"].contains(pair.key) { continue }
                if old.security == .reality && draft.security != .reality && pair.key == "spx" { continue }
                if draft.kind == .hysteria2 && old.port != draft.port && ["mport", "ports"].contains(pair.key) { continue }
            }
            let key = draft.kind == .tuic ? tuicName(pair.key) : pair.key
            guard let index = fields.firstIndex(where: { $0.keys.contains(key) }), !carried[index] else {
                pairs.append(pair.raw)
                continue
            }
            if placed.insert(index).inserted { pairs += written[index] }
        }
        for index in fields.indices where !placed.contains(index) { pairs += written[index] }

        let hostPort: String
        if let base, !base.raw.hostPart.isEmpty, base.draft.host == draft.host, base.draft.port == draft.port {
            hostPort = base.raw.hostPart
        } else {
            hostPort = Self.hostPort(draft)
        }
        let secretUnchanged = base.map { $0.draft.secret == draft.secret && $0.draft.method == draft.method && $0.draft.password == draft.password } ?? false
        let userinfo: String
        if secretUnchanged, let base, !base.raw.isLegacyShadowsocks {
            userinfo = base.raw.userinfo
        } else if draft.kind == .shadowsocks {
            userinfo = draft.method + ":" + RawLink.encode(draft.secret)
        } else if draft.kind == .tuic {
            // UUID and password are judged apart: the one the edit left alone keeps its escaping as written.
            let original = base.map { (raw: $0.raw.userinfo.firstIndex(of: ":"), draft: $0.draft) }
            var uuidText = RawLink.encode(draft.secret), passwordText = RawLink.encode(draft.password)
            if let base, let colon = original?.raw {
                if base.draft.secret == draft.secret { uuidText = String(base.raw.userinfo[..<colon]) }
                if base.draft.password == draft.password { passwordText = String(base.raw.userinfo[base.raw.userinfo.index(after: colon)...]) }
            }
            userinfo = uuidText + ":" + passwordText
        } else {
            userinfo = draft.secret.isEmpty ? "" : RawLink.encode(draft.secret)
        }
        let scheme = base?.raw.scheme ?? (draft.kind == .shadowsocks ? "ss" : draft.kind.rawValue)
        let afterAuthority = base?.raw.afterAuthority ?? ([.hysteria2, .anytls].contains(draft.kind) ? "/" : "")
        var link = scheme + "://" + (userinfo.isEmpty ? "" : userinfo + "@") + hostPort + afterAuthority
        if !pairs.isEmpty { link += "?" + pairs.joined(separator: "&") }
        if let base, base.draft.name == draft.name {
            if let fragment = base.raw.fragment { link += "#" + fragment }
        } else if !draft.name.isEmpty {
            link += "#" + NodeNaming.encodedFragment(draft.name)
        }
        return link
    }

    private static func hostPort(_ draft: Draft) -> String {
        let host = draft.host.contains(":") ? "[\(draft.host)]" : draft.host
        return draft.port.isEmpty ? host : host + ":" + draft.port
    }

    /// One group of query parameters the form owns: written from the draft when the draft changed it, carried otherwise. TUIC's keys are
    /// the core's names (lower case, `-`), matched against the link's spelling by `tuicName`.
    private struct Field {
        let keys: [String]
        let applies: (Draft) -> Bool
        let value: (Draft) -> String
        let emit: (Draft) -> [(String, String)]
    }

    private static let insecureKeys = ["insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"]

    private static func fields(for kind: Kind) -> [Field] {
        func text(_ key: String, applies: @escaping (Draft) -> Bool = { _ in true }, _ value: @escaping (Draft) -> String) -> Field {
            Field(keys: [key], applies: applies, value: value, emit: { draft in value(draft).isEmpty ? [] : [(key, value(draft))] })
        }
        func skip(_ spelling: String, keys: [String] = insecureKeys, applies: @escaping (Draft) -> Bool) -> Field {
            Field(keys: keys, applies: applies, value: { $0.skipsCertificateCheck ? "1" : "0" },
                  emit: { $0.skipsCertificateCheck ? [(spelling, "1")] : [] })
        }
        let transported: (Draft) -> Bool = { $0.transport != .tcp }
        let type = Field(keys: ["type"], applies: { _ in true }, value: { $0.transport.rawValue }, emit: { [("type", $0.transport.rawValue)] })
        let security = Field(keys: ["security"], applies: { _ in true }, value: { $0.security.rawValue },
                             emit: { $0.security == .none ? [] : [("security", $0.security.rawValue)] })
        switch kind {
        case .vless:
            let secure: (Draft) -> Bool = { $0.security != .none }
            return [
                type,
                security,
                Field(keys: ["flow"], applies: { $0.security != .none && $0.transport == .tcp }, value: { $0.usesVision ? vision : "" },
                      emit: { $0.usesVision ? [("flow", vision)] : [] }),
                text("sni", applies: secure, \.sni),
                text("fp", applies: secure, \.fingerprint),
                skip("allowInsecure", applies: { $0.security == .tls }),
                text("pbk", applies: { $0.security == .reality }, \.publicKey),
                text("sid", applies: { $0.security == .reality }, \.shortID),
                text("path", applies: transported, \.path),
                text("host", applies: transported, \.hostHeader),
                Field(keys: ["mode"], applies: { $0.transport == .xhttp }, value: { $0.mode.rawValue },
                      emit: { $0.mode == .auto ? [] : [("mode", $0.mode.rawValue)] }),
            ]
        case .vmess:
            let tls: (Draft) -> Bool = { $0.security == .tls }
            return [
                Field(keys: ["encryption"], applies: { _ in true }, value: { $0.cipher }, emit: { [("encryption", $0.cipher)] }),
                type,
                security,
                text("sni", applies: tls, \.sni),
                text("fp", applies: tls, \.fingerprint),
                skip("allowInsecure", applies: tls),
                text("path", applies: transported, \.path),
                text("host", applies: transported, \.hostHeader),
            ]
        case .tuic:
            return [
                Field(keys: ["congestion-control", "congestion-controller"], applies: { _ in true }, value: { $0.congestion.rawValue },
                      emit: { $0.congestion == .cubic ? [] : [("congestion_control", $0.congestion.rawValue)] }),
                Field(keys: ["udp-relay-mode"], applies: { _ in true }, value: { $0.udpRelay.rawValue },
                      emit: { $0.udpRelay == .native ? [] : [("udp_relay_mode", $0.udpRelay.rawValue)] }),
                Field(keys: ["reduce-rtt", "zero-rtt-handshake"], applies: { _ in true }, value: { $0.reducesRTT ? "1" : "0" },
                      emit: { $0.reducesRTT ? [("reduce_rtt", "1")] : [] }),
                text("sni", \.sni),
                skip("allow_insecure", keys: ["insecure", "allow-insecure", "allowinsecure", "skip-cert-verify"]) { _ in true },
            ]
        case .trojan:
            return [
                type,
                text("path", applies: transported, \.path),
                text("host", applies: transported, \.hostHeader),
                Field(keys: ["sni", "peer"], applies: { _ in true }, value: { $0.sni }, emit: { $0.sni.isEmpty ? [] : [("sni", $0.sni)] }),
                text("fp", \.fingerprint),
                skip("allowInsecure") { _ in true },
            ]
        case .hysteria2:
            return [
                Field(keys: ["sni", "peer"], applies: { _ in true }, value: { $0.sni }, emit: { $0.sni.isEmpty ? [] : [("sni", $0.sni)] }),
                Field(keys: ["pinSHA256", "hpkp"], applies: { _ in true }, value: { $0.certificatePin },
                      emit: { $0.certificatePin.isEmpty ? [] : [("pinSHA256", $0.certificatePin)] }),
                Field(keys: ["obfs", "obfs-password"], applies: { _ in true }, value: { $0.usesObfs ? "1" + $0.obfsPassword : "" },
                      emit: { $0.usesObfs ? [("obfs", "salamander"), ("obfs-password", $0.obfsPassword)] : [] }),
                skip("insecure") { _ in true },
                // Shadowrocket's spellings are read into the same fields and replaced by the core's name once the value is edited.
                Field(keys: ["up", "upmbps"], applies: { _ in true }, value: { $0.up }, emit: { $0.up.isEmpty ? [] : [("up", $0.up)] }),
                Field(keys: ["down", "downmbps"], applies: { _ in true }, value: { $0.down }, emit: { $0.down.isEmpty ? [] : [("down", $0.down)] }),
            ]
        case .anytls:
            return [text("sni", \.sni), skip("insecure") { _ in true }]
        case .shadowsocks:
            return []
        }
    }

    // MARK: Checking a draft

    enum FieldID: Hashable, Sendable {
        case name, host, port, secret, password, publicKey, shortID, obfsPassword, certificatePin, up, down
    }

    /// What is wrong with the fields that apply to the type, one short message each (the name is judged by `NodeList.nameProblem`).
    static func problems(in draft: Draft) -> [FieldID: String] {
        let draft = draft.normalised
        var found: [FieldID: String] = [:]
        if draft.host.isEmpty {
            found[.host] = String(localized: "不能为空")
        } else if !hostIsValid(draft.host) {
            found[.host] = String(localized: "格式无效")
        }
        if draft.port.isEmpty {
            found[.port] = String(localized: "不能为空")
        } else if draft.kind == .hysteria2 {
            if !portSpecIsValid(draft.port) { found[.port] = String(localized: "格式无效") }
        } else if RawLink.port(draft.port) == nil {
            found[.port] = String(localized: "须为 1–65535")
        }
        switch draft.kind {
        case .vless, .vmess:
            if draft.secret.isEmpty { found[.secret] = String(localized: "不能为空") } else if !isUUID(draft.secret) { found[.secret] = String(localized: "须为 UUID") }
        case .tuic:
            if draft.secret.isEmpty { found[.secret] = String(localized: "不能为空") } else if !isUUID(draft.secret) { found[.secret] = String(localized: "须为 UUID") }
            if draft.password.isEmpty, !draft.passwordIsOptional { found[.password] = String(localized: "不能为空") }
        case .hysteria2:
            if draft.secret.isEmpty, !draft.secretIsOptional { found[.secret] = String(localized: "不能为空") }
        case .trojan, .shadowsocks, .anytls:
            if draft.secret.isEmpty { found[.secret] = String(localized: "不能为空") }
        }
        if draft.kind == .vless, draft.security == .reality {
            if draft.publicKey.isEmpty {
                found[.publicKey] = String(localized: "不能为空")
            } else if !isRealityKey(draft.publicKey) {
                found[.publicKey] = String(localized: "须为 32 字节 base64url")
            }
            let id = draft.shortID
            if !id.isEmpty, id.count > 16 || id.count % 2 != 0 || !id.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
                found[.shortID] = String(localized: "须为偶数位十六进制，最长 16 位")
            }
        }
        if draft.kind == .hysteria2 {
            if !draft.certificatePin.isEmpty && !NodeList.isCertificatePin(draft.certificatePin) {
                found[.certificatePin] = String(localized: "须为 SHA-256 证书指纹")
            }
            if draft.usesObfs, draft.obfsPassword.count < 4 { found[.obfsPassword] = String(localized: "至少 4 个字符") }
            for (field, value) in [(FieldID.up, draft.up), (.down, draft.down)] where !value.isEmpty {
                if UInt32(value) == nil || value.contains(where: { !$0.isASCII }) { found[field] = String(localized: "须为整数") }
            }
        }
        return found
    }

    private static func hostIsValid(_ host: String) -> Bool {
        if host.contains(where: { $0.isWhitespace || "/@#?[]".contains($0) }) { return false }
        if host.contains(":") {
            var address = in6_addr()
            return inet_pton(AF_INET6, host, &address) == 1
        }
        return true
    }

    /// `443`, or a hop spec such as `443,20000-30000`: every part a port or an ascending range.
    private static func portSpecIsValid(_ spec: String) -> Bool {
        guard !spec.isEmpty else { return false }
        for part in spec.split(separator: ",", omittingEmptySubsequences: false) {
            let ends = part.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
            guard let low = RawLink.port(String(ends[0])) else { return false }
            if ends.count == 2 {
                guard let high = RawLink.port(String(ends[1])), high >= low else { return false }
            }
        }
        return true
    }

    private static func isUUID(_ text: String) -> Bool {
        let groups = text.split(separator: "-", omittingEmptySubsequences: false)
        return groups.map(\.count) == [8, 4, 4, 4, 12] && groups.allSatisfy { $0.allSatisfy { $0.isASCII && $0.isHexDigit } }
    }

    /// 32 bytes of base64url, padding optional (the core's check on `pbk`).
    private static func isRealityKey(_ text: String) -> Bool {
        let body = text.replacingOccurrences(of: "=", with: "")
        guard body.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return false }
        var standard = body.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while standard.count % 4 != 0 { standard += "=" }
        return Data(base64Encoded: standard)?.count == 32
    }
}

extension NodeLinkForm.Draft {
    /// The text the link is built from: no blanks around what is typed, a bracketed IPv6 host without its brackets.
    fileprivate var normalised: NodeLinkForm.Draft {
        var draft = self
        let trim = { (text: String) in text.trimmingCharacters(in: .whitespacesAndNewlines) }
        draft.name = trim(name)
        draft.host = trim(host)
        if draft.host.hasPrefix("["), draft.host.hasSuffix("]") { draft.host = String(draft.host.dropFirst().dropLast()) }
        draft.port = trim(port)
        if [.vless, .vmess, .tuic].contains(kind) { draft.secret = trim(secret) }
        draft.path = trim(path)
        draft.hostHeader = trim(hostHeader)
        draft.sni = trim(sni)
        // The core reads `pbk` as unpadded base64url; a padded paste is accepted and written without its `=`.
        draft.publicKey = trim(publicKey).replacingOccurrences(of: "=", with: "")
        draft.shortID = trim(shortID)
        draft.up = trim(up)
        draft.down = trim(down)
        return draft
    }
}

// MARK: One link cut into its parts

/// A link line cut along RFC 3986's lines, nothing interpreted: the original's pieces stay as written so the unchanged ones can be
/// written back byte for byte. A Shadowrocket VLESS link is cut from its normalised form (`NodeList.normalisedVLESS`), a v2rayN VMess
/// link from the members of its JSON (`NodeList.vmessJSON`).
private struct RawLink {
    struct Pair {
        /// As written (`key=value`, still escaped).
        let raw: String
        let key: String
        let value: String
    }

    var scheme: String
    var userinfo = ""
    var hostPart = ""
    /// What follows the authority up to the query (`/`), as written.
    var afterAuthority = ""
    var pairs: [Pair] = []
    var fragment: String?
    /// `ss://base64(method:password@host:port)`: no userinfo to reuse, the authority is written anew.
    var isLegacyShadowsocks = false
    private var legacyBody = ""

    func get(_ key: String) -> String { pairs.first { $0.key == key }?.value ?? "" }
    func has(_ key: String) -> Bool { pairs.contains { $0.key == key } }

    /// Any of the four spellings the core reads as "do not check the certificate".
    var skipsCertificateCheck: Bool { ["insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"].contains { Self.isTrue(get($0)) } }

    init?(_ line: String) {
        guard let separator = line.range(of: "://"), separator.upperBound < line.endIndex else { return nil }
        scheme = String(line[..<separator.lowerBound])
        if scheme.lowercased() == "vless", let normalised = NodeList.normalisedVLESS(line) {
            userinfo = normalised.uuid
            hostPart = normalised.host.contains(":") ? "[\(normalised.host)]:\(normalised.port)" : "\(normalised.host):\(normalised.port)"
            pairs = normalised.query.map { Pair(raw: Self.encode($0.key) + "=" + Self.encode($0.value), key: $0.key, value: $0.value) }
            fragment = normalised.name.map(NodeNaming.encodedFragment)
            return
        }
        if scheme.lowercased() == "vmess" {
            switch NodeList.vmessJSON(line) {
            case .notJSON: break
            case .unreadable: return nil
            case .members(let members):
                guard let cut = Self.urlForm(ofVMess: members, scheme: scheme) else { return nil }
                self = cut
                return
            }
        }
        let (main, fragmentText) = Self.splitOnce(String(line[separator.upperBound...]), at: "#")
        fragment = fragmentText.flatMap { $0.isEmpty ? nil : $0 }
        let (beforeQuery, queryText) = Self.splitOnce(main, at: "?")
        guard let pairs = Self.pairs(of: queryText) else { return nil }
        self.pairs = pairs
        let authority = beforeQuery.prefix { $0 != "/" }
        afterAuthority = String(beforeQuery.dropFirst(authority.count))
        if let at = authority.lastIndex(of: "@") {
            userinfo = String(authority[..<at])
            hostPart = String(authority[authority.index(after: at)...])
        } else if scheme.lowercased() == "ss" {
            isLegacyShadowsocks = true
            legacyBody = String(authority)
        } else {
            hostPart = String(authority)
        }
    }

    private init(scheme: String, userinfo: String, hostPart: String, pairs: [Pair], fragment: String?) {
        self.scheme = scheme
        self.userinfo = userinfo
        self.hostPart = hostPart
        self.pairs = pairs
        self.fragment = fragment
    }

    /// The Xray URL form of a v2rayN VMess link, with every member the core reads mapped to the parameter it reads in that form. Members
    /// the core does not read (`v`, `test_name`, ...) are dropped, and so are a zero `aid` and a header type `none`, which say nothing.
    private static func urlForm(ofVMess members: [String: String], scheme: String) -> RawLink? {
        let id = members["id"] ?? "", server = members["add"] ?? ""
        guard !id.isEmpty, !server.isEmpty else { return nil }
        let hostPart = (server.contains(":") ? "[\(server)]" : server) + ":" + (members["port"] ?? "")
        let parameters: [(json: String, key: String)] = [
            ("scy", "encryption"), ("aid", "aid"), ("net", "type"), ("type", "headerType"), ("host", "host"), ("path", "path"), ("tls", "security"),
            ("sni", "sni"), ("alpn", "alpn"), ("fp", "fp"), ("pcs", "pcs"), ("vcn", "vcn"), ("ed", "ed"), ("eh", "eh"),
            ("insecure", "insecure"), ("allowInsecure", "allowInsecure"), ("allow_insecure", "allow_insecure"), ("skip-cert-verify", "skip-cert-verify"),
        ]
        var pairs: [Pair] = []
        for (json, key) in parameters {
            guard let value = members[json], !value.isEmpty else { continue }
            if key == "aid", Int(value) == 0 { continue }
            if key == "headerType", value.lowercased() == "none" { continue }
            pairs.append(Pair(raw: encode(key) + "=" + encode(value), key: key, value: value))
        }
        let name = (members["ps"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return RawLink(scheme: scheme, userinfo: encode(id), hostPart: hostPart, pairs: pairs,
                       fragment: name.isEmpty ? nil : NodeNaming.encodedFragment(name))
    }

    /// The legacy Shadowsocks body `base64(method:password@host:port)`.
    var legacyShadowsocks: (method: String, password: String, hostPart: String)? {
        guard let decoded = Self.decodeBase64(legacyBody), let at = decoded.lastIndex(of: "@"),
              let colon = decoded[..<at].firstIndex(of: ":") else { return nil }
        return (String(decoded[..<colon]), String(decoded[decoded.index(after: colon)..<at]), String(decoded[decoded.index(after: at)...]))
    }

    // MARK: Pieces

    /// A query as Go's `url.ParseQuery` reads it; nil where Go reports an error (a semicolon, a bad escape).
    static func pairs(of query: String?) -> [Pair]? {
        guard let query else { return [] }
        var result: [Pair] = []
        for part in query.split(separator: "&", omittingEmptySubsequences: true) {
            if part.contains(";") { return nil }
            let (key, value) = splitOnce(String(part), at: "=")
            guard let k = decode(key), let v = decode(value ?? "") else { return nil }
            result.append(Pair(raw: String(part), key: k, value: v))
        }
        return result
    }

    private static func decode(_ text: String) -> String? {
        text.removingPercentEncoding
    }

    private static let unreserved = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")

    /// Everything but unreserved characters escaped: valid in a query value and in userinfo, and decoded by the core's `ParseQuery`
    /// and `PathUnescape` alike (a `+` is escaped, so it does not turn into a space).
    static func encode(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? text
    }

    static func splitOnce(_ text: String, at separator: Character) -> (String, String?) {
        guard let index = text.firstIndex(of: separator) else { return (text, nil) }
        return (String(text[..<index]), String(text[text.index(after: index)...]))
    }

    /// `host:spec` or `[v6]:spec` as the core's `splitHostPortSpec` cuts it; the spec is "" when there is no colon.
    static func splitHostPortSpec(_ text: String) -> (String, String)? {
        if text.hasPrefix("[") {
            guard let end = text.firstIndex(of: "]") else { return nil }
            let host = String(text[text.index(after: text.startIndex)..<end])
            let tail = text[text.index(after: end)...]
            if tail.isEmpty { return (host, "") }
            guard tail.first == ":" else { return nil }
            return (host, String(tail.dropFirst()))
        }
        if let colon = text.lastIndex(of: ":") { return (String(text[..<colon]), String(text[text.index(after: colon)...])) }
        return (text, "")
    }

    /// A port number as digits, 1 to 65535.
    static func port(_ text: String) -> Int? {
        guard !text.isEmpty, text.allSatisfy({ $0.isASCII && $0.isNumber }), let value = Int(text), (1...65535).contains(value) else { return nil }
        return value
    }

    /// Go's `strconv.ParseBool` for the spellings that are true.
    static func isTrue(_ text: String) -> Bool { ["1", "t", "true"].contains(text.lowercased()) }

    /// SIP002 userinfo: plain `method:password` (escaped) or websafe base64 of it.
    static func shadowsocksUserinfo(_ userinfo: String) -> (String, String)? {
        if userinfo.contains(":") {
            let (method, password) = splitOnce(userinfo, at: ":")
            return ((method.removingPercentEncoding ?? method), (password ?? "").removingPercentEncoding ?? (password ?? ""))
        }
        guard let decoded = decodeBase64(userinfo.removingPercentEncoding ?? userinfo), let colon = decoded.firstIndex(of: ":") else { return nil }
        return (String(decoded[..<colon]), String(decoded[decoded.index(after: colon)...]))
    }

    /// Standard or URL-safe alphabet, with or without padding.
    private static func decodeBase64(_ text: String) -> String? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !s.isEmpty else { return nil }
        while s.count % 4 != 0 { s += "=" }
        return Data(base64Encoded: s).flatMap { String(data: $0, encoding: .utf8) }
    }
}
