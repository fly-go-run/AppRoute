import Foundation

/// The app identity attached to a flow handed to the core: what the core's PROCESS-NAME, PROCESS-PATH(-WILDCARD)
/// and IN-USER rules match against.
struct CoreIdentity: Hashable {
    /// Executable basename (PROCESS-NAME). Falls back to the signing identifier when the path is unknown.
    var process: String
    /// Full executable path (PROCESS-PATH...). Empty when unknown.
    var processPath: String
    /// Bundle identifier of the enclosing app, else the signing identifier (IN-USER).
    var user: String
    /// The signing identity the extension verified for this process (Apple-anchored requirement on the audit token); nil for
    /// ad-hoc and unsigned code. The resolver only verifies a process outside any app bundle (apps are matched by their
    /// bundle) and the tunnel of a protected client.
    var signed: SignedIdentity?

    init(executablePath: String?, bundleIdentifier: String?, signingIdentifier: String, signed: SignedIdentity? = nil) {
        let path = executablePath ?? ""
        processPath = path
        process = path.isEmpty ? signingIdentifier : (path as NSString).lastPathComponent
        let bundle = bundleIdentifier.flatMap { $0.isEmpty ? nil : $0 }
        // The bundle identifier and the signing identifier are what the process says about itself: neither may impersonate
        // a verified identity's key, which only `AppPolicyIndex.forCore` puts here.
        let claimed = bundle ?? signingIdentifier
        user = claimed.hasPrefix(SignedIdentity.keyPrefix) ? "unverified:" + claimed : claimed
        self.signed = signed
    }
}

extension CoreIdentity {
    /// The packet tunnel of a proxy client AppRoute leaves alone (`ProtectedClient`), by its verified signature.
    var isProtectedTunnel: Bool { ProtectedClient.isProtectedTunnel(signed) }
}

extension CoreIdentity {
    static let captiveAssistantBundleIdentifier = "com.apple.CaptiveNetworkAssistant"
    static let captiveAssistantPathPrefix = "/System/Library/CoreServices/Captive Network Assistant.app/"

    /// The system's Captive Network Assistant (the login-page window). Its flows are the OS's own and always go back to
    /// the system untouched. The SIP-protected path is the proof; the signing identifier alone is accepted only when
    /// the path could not be resolved, since any ad-hoc signed binary can claim an identifier.
    var isCaptiveAssistant: Bool {
        if !processPath.isEmpty { return processPath.hasPrefix(Self.captiveAssistantPathPrefix) }
        return user == Self.captiveAssistantBundleIdentifier
    }
}
