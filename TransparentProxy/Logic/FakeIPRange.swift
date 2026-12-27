import Darwin
import Foundation

/// The IPv4 range the core hands out fake addresses from (enhanced mode, `docs/specs/E0-enhanced-mode-prototype.md`).
/// The stored range remains the primary. For live flows the Mac host also
/// consults the core's allocation counters so cached addresses in either
/// journal stay restorable without doing DNS or reading files.
struct FakeIPRange: Equatable, Sendable {
    let network: UInt32
    let prefixLength: Int

    /// "198.18.0.1/16" (any address inside the range): the host bits are masked off.
    init?(cidr: String) {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let address = Self.ipv4(String(parts[0])),
              let length = Int(parts[1]), (1...30).contains(length) else { return nil }
        prefixLength = length
        network = address & Self.mask(length)
    }

    func contains(_ address: UInt32) -> Bool {
        guard address & Self.mask(prefixLength) == network else { return false }
        // The pool allocates from network + 4. These two service addresses can belong
        // to another tunnel, including its DNS server. Let ordinary app policies route them.
        let offset = address - network
        return offset != 2 && offset != 3
    }

    /// A dotted IPv4 address, optionally IPv4-mapped IPv6 ("::ffff:198.18.0.5") or with an interface zone ("%en0").
    func contains(_ text: String) -> Bool {
        Self.ipv4(text).map(contains) ?? false
    }

    /// The four bytes of an IPv4 address in network order.
    func contains(octets: [UInt8], claim: ((UInt32) -> Bool?)? = nil) -> Bool {
        guard octets.count == 4 else { return false }
        let address = octets.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard let claim, network == 0xc6120000, prefixLength == 16,
              address & 0xfffe0000 == 0xc6120000 else { return contains(address) }
        let offset = address & 0xffff
        guard offset != 2, offset != 3 else { return false }
        // The core is the authority for both journals. While starting or
        // publishing policy, keep potential cached destinations in the core.
        return claim(address) ?? true
    }

    private static func mask(_ length: Int) -> UInt32 {
        length == 0 ? 0 : ~UInt32(0) << UInt32(32 - length)
    }

    static func ipv4(_ text: String) -> UInt32? {
        var text = Substring(text)
        if let zone = text.firstIndex(of: "%") { text = text[..<zone] }
        if text.lowercased().hasPrefix("::ffff:") { text = text.dropFirst(7) }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy(\.isASCII), part.allSatisfy(\.isNumber),
                  let octet = UInt8(part) else { return nil }
            value = value << 8 | UInt32(octet)
        }
        return value
    }
}

/// A bit per candidate /16. AppRoute's transparent proxy creates no
/// interface or IP route of its own. A generic default route or an idle
/// utun alone says nothing about the use of these two address ranges.
struct FakeIPOccupancy: OptionSet, Sendable {
    let rawValue: UInt8
    static let primary = Self(rawValue: 1)
    static let spare = Self(rawValue: 2)
    static let both: Self = [.primary, .spare]

    static func occupied(address: UInt32, mask: UInt32) -> Self {
        guard address & 0xfffe0000 == 0xc6120000 else { return [] }
        return mask & 0xffff0000 == 0xffff0000
            ? (address & 0x10000 == 0 ? .primary : .spare) : .both
    }

    static func interfaces() -> Self? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(list) }
        var result: Self = []
        for item in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let info = item.pointee
            guard Int32(info.ifa_flags) & IFF_UP != 0, let sa = info.ifa_addr,
                  sa.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            func v4(_ p: UnsafeMutablePointer<sockaddr>) -> UInt32 {
                p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            }
            result.formUnion(occupied(address: v4(sa), mask: info.ifa_netmask.map(v4) ?? .max))
        }
        return result
    }

    /// Also catch clients installing dedicated routes without assigning a
    /// synthetic interface address. No subprocess or per-flow route lookup.
    static func routes() -> Self? {
        var mib = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0]
        var size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size <= 8 << 20 else { return nil }
        var bytes = [UInt8](repeating: 0, count: size + 4096)
        size = bytes.count
        guard sysctl(&mib, 6, &bytes, &size, nil, 0) == 0, size <= bytes.count else { return nil }
        return bytes.withUnsafeBytes { parse(UnsafeRawBufferPointer(rebasing: $0[..<size])) }
    }

    static func parse(_ bytes: UnsafeRawBufferPointer) -> Self? {
        var offset = 0
        var result: Self = []
        let header = MemoryLayout<rt_msghdr>.size
        while offset < bytes.count {
            guard bytes.count - offset >= header else { return nil }
            let msg = bytes.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self)
            let end = offset + Int(msg.rtm_msglen)
            guard end >= offset + header, end <= bytes.count else { return nil }
            defer { offset = end }
            guard msg.rtm_flags & (RTF_UP | RTF_WASCLONED | RTF_LLINFO) == RTF_UP,
                  msg.rtm_addrs & RTA_DST != 0 else { continue }
            var cursor = offset + header
            var destination: UInt32?
            var mask: UInt32 = msg.rtm_flags & RTF_HOST != 0 ? .max : 0
            for flag in [RTA_DST, RTA_GATEWAY, RTA_NETMASK] where msg.rtm_addrs & flag != 0 {
                guard cursor < end else { return nil }
                let len = Int(bytes[cursor])
                guard cursor + len <= end else { return nil }
                // Darwin stores shortened sockaddrs for netmasks, aligned to 4 bytes.
                var value: UInt32 = 0
                for i in 4..<8 {
                    value = value << 8 | (i < len ? UInt32(bytes[cursor + i]) : 0)
                }
                if flag == RTA_DST, len >= 8, bytes[cursor + 1] == AF_INET { destination = value }
                if flag == RTA_NETMASK { mask = value }
                cursor += max(4, (len + 3) & ~3)
            }
            if let destination, mask >= 0xfffe0000 {
                result.formUnion(occupied(address: destination, mask: mask))
            }
        }
        return result
    }
}

/// What the app asked for: the switch and the range, read from the provider configuration. Absent or malformed means off:
/// without a usable range nothing is ever classified as a fake-IP flow.
struct EnhancedModeConfiguration: Equatable, Sendable {
    var range: FakeIPRange?
    /// The range as the app wrote it (what the core is given); empty while off.
    var rangeText = ""

    var isEnabled: Bool { range != nil }

    init(providerConfiguration: [String: Any]?) {
        let config = providerConfiguration ?? [:]
        guard (config[CoreConfigurationKey.enhancedMode] as? Bool) == true else { return }
        let text = (config[CoreConfigurationKey.fakeIPRange] as? String) ?? CoreDefaults.fakeIPRange
        guard let range = FakeIPRange(cidr: text) else { return }
        self.range = range
        rangeText = text
    }
}

/// When the DNS proxy may answer with fake IPs: only while the transparent proxy captures flows (its network settings are
/// applied) and the core runs and is not paused. Otherwise every query is forwarded unchanged, so a stopped, paused or
/// broken proxy never leaves apps holding addresses nobody can reach. 仅 Tailscale never issues them either: every flow but
/// the tailnet's goes back to the system there, so a fake IP would fail; the app removes the DNS proxy in that mode, and the
/// gate does not depend on it.
enum EnhancedModeGate {
    static func issuesFakes(enabled: Bool, captureApplied: Bool, routing: FlowDecision.Routing, tailscaleOnly: Bool) -> Bool {
        enabled && captureApplied && routing == .active && !tailscaleOnly
    }
}
