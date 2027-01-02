import Foundation

/// Runtime bundle and container identifiers derived from the running bundle, so open-source builds
/// can customize `RABBO_BUNDLE_PREFIX` in `Config/Local.xcconfig` without editing Swift sources.
enum AppIdentifiers {
    private static let defaultAppBundleID = "top.recodex.Rabbo"

    /// Root macOS app bundle identifier (e.g. `top.recodex.Rabbo`), also used as the common prefix
    /// for the system extension, UTType, Keychain services, and iCloud container.
    static let macAppBundleID: String = resolveMacAppBundleID(from: Bundle.main.bundleIdentifier)

    static func resolveMacAppBundleID(from raw: String?) -> String {
        guard let raw, !raw.isEmpty else { return defaultAppBundleID }
        for suffix in [".TransparentProxy", ".iOS.PacketTunnel", ".iOS", ".Tests"] {
            if raw.hasSuffix(suffix) {
                return String(raw.dropLast(suffix.count))
            }
        }
        // `xctest` runner when executing logic tests without a host app.
        if raw.hasPrefix("com.apple.dt.") || !raw.contains(".") {
            return defaultAppBundleID
        }
        return raw
    }

    static var extensionBundleID: String { "\(macAppBundleID).TransparentProxy" }
    static var configurationUTTypeID: String { "\(macAppBundleID).configuration" }
    static var shareLinksKeychainService: String { "\(macAppBundleID).shareLinks" }
    /// Credentials of the changes made by command that can still be undone (AG1), one item per change.
    static var agentChangesKeychainService: String { "\(macAppBundleID).agentChanges" }
    static var subscriptionURLsKeychainService: String { "\(macAppBundleID).subscriptionURLs" }

    static var iosAppBundleID: String { "\(macAppBundleID).iOS" }
    static var iosTunnelBundleID: String { "\(iosAppBundleID).PacketTunnel" }
    static var iosAppGroupID: String { "group.\(iosAppBundleID)" }
    static var iCloudContainerID: String { "iCloud.\(macAppBundleID)" }
    static var iCloudSyncKeychainService: String { "\(macAppBundleID).iCloudSyncKey" }
}
