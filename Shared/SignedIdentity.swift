import Foundation

/// A code-signing identity the extension verified from a flow's audit token (D1c): the signing identifier and the Team ID
/// of a certificate chained to Apple. A command-line tool without a bundle is matched by it instead of its path, so a
/// self-updating tool (`~/.local/share/claude/versions/<v>`, Homebrew Cellar paths) keeps its policy across updates.
/// Ad-hoc and unsigned code has none and stays path-based.
struct SignedIdentity: Hashable, Sendable {
    var identifier: String
    var team: String

    /// nil unless both parts are plain: the requirement below is built by string, and the key is split on `:` and `/` by
    /// the core's rule syntax (`IN-USER` takes `a/b`), so anything else is refused instead of escaped.
    init?(identifier: String, team: String) {
        guard Self.isPlain(identifier), Self.isPlain(team) else { return nil }
        self.identifier = identifier
        self.team = team
    }

    private static let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")

    private static func isPlain(_ value: String) -> Bool {
        !value.isEmpty && value.unicodeScalars.allSatisfy(allowed.contains)
    }

    /// What `CoreIdentity.user` carries to the core (rule `IN-USER,<key>,<target>`) when this identity is verified. A bundle
    /// identifier, a signing identifier or a path never starts with it (`CoreIdentity` rewrites one that does).
    static let keyPrefix = "signed:"
    var key: String { Self.keyPrefix + team + ":" + identifier }

    /// The Apple-anchored requirement the audit token's code must satisfy; the extension checks it with `SecCodeCheckValidity`,
    /// so a binary that merely claims the identifier (ad-hoc, another team) does not pass. A certificate whose subject OU is the
    /// Team ID covers Developer ID and development signing; Mac App Store code is re-signed by Apple (the leaf's OU is Apple's,
    /// OID 1.2.840.113635.100.6.1.9 marks the store certificate), so there the Team ID rests on the signed code directory,
    /// which `team` was read from. Checked against Shadowrocket's own Mac App Store tunnel on disk (D1c).
    var requirement: String {
        "anchor apple generic and identifier \"\(identifier)\" and "
            + "(certificate leaf[subject.OU] = \"\(team)\" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
    }
}

/// A proxy client whose own connections AppRoute never captures (D1c): another VPN's tunnel process sends everything it
/// carries, so routing it through the core would loop. Matched by the verified signing identity of the tunnel process
/// (`SignedIdentity.requirement`), not by a name the process can claim. No other VPN client is covered yet.
enum ProtectedClient {
    /// Shadowrocket's packet tunnel (`MacPacketTunnel.appex`): its virtual DNS server and the proxy sessions it opens.
    static let shadowrocketTunnel = SignedIdentity(identifier: "com.liguangming.Shadowrocket.PacketTunnel", team: "JBJ55K5C9X")!

    /// Shadowrocket's main app. Its tunnel is the protected process, but the app has no use for 代理 either: a policy of
    /// that kind on it is read as 直连 (`AppPolicy.normalizeProtectedClient`).
    static let shadowrocketBundleIdentifier = "com.liguangming.Shadowrocket"

    static func isClientApp(bundleIdentifier: String?) -> Bool {
        bundleIdentifier == shadowrocketBundleIdentifier
    }

    static func isProtectedTunnel(_ identity: SignedIdentity?) -> Bool {
        identity == shadowrocketTunnel
    }
}
