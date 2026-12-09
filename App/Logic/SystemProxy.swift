import Darwin
import Foundation

/// A proxy the system itself is set to use (Network settings → Proxies), read from `SCDynamicStoreCopyProxies`. AppRoute sets
/// none, so one that is still on is usually left over from another proxy client, and its flows would go through that.
struct SystemProxyFinding: Equatable, Sendable {
    enum Kind: String, Sendable { case http = "HTTP", https = "HTTPS", socks = "SOCKS", pac = "自动配置" }

    var kind: Kind
    var host: String?
    var port: Int?

    /// `127.0.0.1:1082`; nil for a PAC file, whose address can hold a token and is never shown.
    var address: String? {
        guard let host, !host.isEmpty else { return nil }
        return port.map { "\(host):\($0)" } ?? host
    }

    var description: String {
        switch kind {
        case .pac: return Kind.pac.rawValue
        default: return address.map { "\(kind.rawValue) \($0)" } ?? kind.rawValue
        }
    }

    /// Only a proxy on this Mac can be asked whether anything listens.
    var isLocal: Bool {
        guard let host = host?.lowercased() else { return false }
        return host == "localhost" || host == "::1" || host == "127.0.0.1" || host.hasPrefix("127.")
    }
}

/// What the problem line says about the system proxy: the settings found, and whether a local one has nothing listening.
struct SystemProxyNotice: Equatable, Sendable {
    var findings: [SystemProxyFinding]
    var nothingListens = false
}

enum SystemProxy {
    /// The enabled HTTP, HTTPS, SOCKS and auto-configuration entries of a proxy settings dictionary, in that order.
    static func findings(from settings: [String: Any]) -> [SystemProxyFinding] {
        func flag(_ key: String) -> Bool { number(settings[key]) == 1 }
        func manual(_ kind: SystemProxyFinding.Kind, _ prefix: String) -> SystemProxyFinding? {
            guard flag(prefix + "Enable"), let host = (settings[prefix + "Proxy"] as? String)?.trimmingCharacters(in: .whitespaces),
                  !host.isEmpty else { return nil }
            return SystemProxyFinding(kind: kind, host: host, port: number(settings[prefix + "Port"]))
        }
        var found = [manual(.http, "HTTP"), manual(.https, "HTTPS"), manual(.socks, "SOCKS")].compactMap { $0 }
        if flag("ProxyAutoConfigEnable"), let url = settings["ProxyAutoConfigURLString"] as? String, !url.isEmpty {
            found.append(SystemProxyFinding(kind: .pac, host: nil, port: nil))
        }
        return found
    }

    private static func number(_ value: Any?) -> Int? {
        if let value = value as? Int { return value }
        if let value = value as? NSNumber { return value.intValue }
        return nil
    }
}

/// Asks whether anything listens on a proxy address on this Mac, for the host exactly as configured (`127.0.0.1`, `::1`,
/// `localhost` with whatever it resolves to). A connection to this Mac is answered at once, accepted or refused, so a plain
/// connect on a background thread is enough.
enum LocalPortProbe {
    /// true: something accepted; false: every address refused; nil: the host could not be probed, so no conclusion.
    static func isListening(host: String, port: Int) async -> Bool? {
        await Task.detached { probe(host: host, port: port) }.value
    }

    static func probe(host: String, port: Int) -> Bool? {
        guard port > 0, port < 65536 else { return nil }
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_NUMERICSERV
        var found: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &found) == 0, let first = found else { return nil }
        defer { freeaddrinfo(found) }
        var refused = 0, tried = 0
        for entry in sequence(first: first, next: { $0.pointee.ai_next }) {
            let descriptor = socket(entry.pointee.ai_family, entry.pointee.ai_socktype, entry.pointee.ai_protocol)
            guard descriptor >= 0 else { continue }
            defer { close(descriptor) }
            tried += 1
            if connect(descriptor, entry.pointee.ai_addr, entry.pointee.ai_addrlen) == 0 { return true }
            if errno == ECONNREFUSED { refused += 1 }
        }
        return tried > 0 && refused == tried ? false : nil
    }
}
