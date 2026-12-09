import Foundation

/// The IPv4 range the core hands out fake addresses from (enhanced mode, `docs/specs/E0-enhanced-mode-prototype.md`).
/// A flow to an address in it can only be served by the core, which turns the address back into the domain: the system
/// cannot reach a fake IP. "In range" is a plain prefix check on the range the app put in the configuration, never a
/// lookup: the extension does not resolve a fake IP itself.
struct FakeIPRange: Equatable, Sendable {
    let network: UInt32
    let prefixLength: Int

    /// "198.18.0.1/16" (any address inside the range, as mihomo writes it): the host bits are masked off.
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
    func contains(octets: [UInt8]) -> Bool {
        guard octets.count == 4 else { return false }
        return contains(octets.reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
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
