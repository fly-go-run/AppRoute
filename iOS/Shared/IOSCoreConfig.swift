import Foundation

/// App Group shared between AppRouteiOS and PacketTunneliOS.
enum IOSAppGroup {
    static var identifier: String { AppIdentifiers.iosAppGroupID }

    static var containerURL: URL {
        if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            return url
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    static var coreHomeURL: URL {
        containerURL.appendingPathComponent("core-home", isDirectory: true)
    }

    static var crashLogURL: URL {
        containerURL
            .appendingPathComponent("Library/Caches", isDirectory: true)
            .appendingPathComponent("core-crash.log")
    }

    static var legacyCrashLogURL: URL {
        containerURL.appendingPathComponent("core-crash.log")
    }

    static var appLogURL: URL {
        containerURL
            .appendingPathComponent("Library/Caches", isDirectory: true)
            .appendingPathComponent("app.log")
    }

    static var defaults: UserDefaults {
        UserDefaults(suiteName: identifier) ?? .standard
    }

    static func excludeFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }
}

/// Additional iOS-specific keys in `NETunnelProviderProtocol.providerConfiguration`.
enum IOSProviderKey {
    static let strictDomains = "ios.strictDomains"
    static let strictCIDRs = "ios.strictCIDRs"
    static let memLimitMiB = "ios.memLimitMiB"
    static let gogc = "ios.gogc"
    static let keepAliveIdleSec = "ios.keepAliveIdleSec"
    static let filterAAAA = "ios.filterAAAA"
    static let fakeIP = "ios.fakeIP"
}

enum IOSTunnelDefaults {
    /// Local utun MTU between iOS kernel and user-space gVisor. iOS NEHelper rejects 4096 with EINVAL
    /// because XNU utun reserves 32-byte headroom inside a 4096-byte mbuf cluster, so 4064 is the
    /// largest accepted value that still cuts packetFlow / cgo / NSData overhead ~2.7x.
    static let mtu = 4064
    /// Distinct non-DNS remote placeholder so iOS never installs a physical-interface /32 bypass route
    /// colliding with `tunnelDNSv4` (`198.18.0.2`).
    static let tunnelRemoteAddress = "127.0.0.1"
    static let tunnelIPv4 = "198.18.0.1"
    static let tunnelIPv4Mask = "255.255.0.0"
    static let tunnelDNSv4 = "198.18.0.2"
    static let tunnelIPv6 = "fd00:198:18::1"
    static let tunnelIPv6Prefix = 64
    static let tunnelDNSv6 = "fd00:198:18::2"
    static let controllerPort = 19191
}

/// Shared tuning clamps used identically by SettingsTabView and PacketTunnelProvider.
enum IOSMobileTuningBounds {
    static let memLimitRange = 14...24
    static let gogcRange = 25...60
    static let keepAliveRange = 300...600
}

/// Fail-closed destination rules (replaces per-app strict mode on iOS).
struct IOSStrictDestinations: Codable, Equatable, Sendable {
    var domains: [String]
    var cidrs: [String]

    static let defaultPreset = IOSStrictDestinations(
        domains: [
            "anthropic.com",
            "claude.ai",
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "gemini.google.com",
            "generativelanguage.googleapis.com",
        ],
        cidrs: []
    )

    static let empty = IOSStrictDestinations(domains: [], cidrs: [])

    var isEmpty: Bool { domains.isEmpty && cidrs.isEmpty }
}

/// iOS On-Demand VPN automation settings (e.g. disable VPN automatically on home soft-router Wi-Fi).
struct IOSAutomationSettings: Codable, Equatable, Sendable {
    var onDemandEnabled: Bool = false
    /// Wi-Fi SSIDs handled by a home soft router (e.g. OpenWrt); VPN disconnects automatically on these.
    var trustedSSIDs: [String] = []
    /// Keep VPN active on trusted Wi-Fi when Tailscale-only mode is enabled (future enhancement).
    var cellularAutoConnect: Bool = true
}

/// Mobile memory and radio-wakeup tuning passed into the embedded Go core.
struct IOSMobileTuning: Codable, Equatable, Sendable {
    var memLimitMiB: Int = 22
    var gogc: Int = 45
    var keepAliveIdleSec: Int = 600
    var filterAAAA: Bool = true
    var fakeIP: Bool = true
}

/// Combined memory + Go runtime + TUN telemetry snapshot returned by PacketTunneliOS.
struct IOSRuntimeSnapshot: Codable, Equatable, Sendable {
    var physFootprintBytes: UInt64
    var peakFootprintBytes: UInt64
    var residentBytes: UInt64
    var goHeapAllocBytes: UInt64
    var goHeapInuseBytes: UInt64
    var goSysBytes: UInt64
    var goNumGC: UInt32
    var goGoroutines: Int
    var activeConns: Int64
    var uploadTotal: Int64
    var downloadTotal: Int64
    var memoryLimitMiB: Int64
    var defaultIface: String?
    var packetsIn: UInt64
    var packetsOut: UInt64
    var activeTCP: Int64
    var activeUDP: Int64
    var dnsQueries: UInt64
    var sampledAt: Date
}

/// Request sent from AppRouteiOS to PacketTunneliOS via `NETunnelProviderSession.sendProviderMessage`.
enum IOSExtensionRequest: Codable, Sendable {
    case status
    case runtimeStats
    case apply(
        shareLinks: String,
        rules: String,
        profileJSON: String,
        secretURLsJSON: String,
        strict: IOSStrictDestinations
    )
    case tailscaleStatus
    case tailscaleLogin
    case tailscaleLogout
    case tailscaleReconnect
    case refreshSubscription(id: String)
    case previewRoute(host: String, port: Int, network: String)
    case diagnose(host: String, port: Int)
    case freeMemory
}

/// Direct JSON decoded from `AppRouteCorePreviewRoute`.
struct IOSRoutePreview: Codable, Equatable, Sendable {
    var rule: String
    var payload: String?
    var candidateChain: [String]?
    var outcome: String
}

/// Direct JSON decoded from `AppRouteCoreDiagnose`.
struct IOSDiagnosis: Codable, Equatable, Sendable {
    var rule: String?
    var payload: String?
    var candidateChain: [String]?
    var outcome: String?
    var steps: [DiagnosisStep]?
}

/// Reply returned by PacketTunneliOS for `IOSExtensionRequest`.
struct IOSExtensionReply: Codable, Sendable {
    var ok: Bool
    var error: String?
    var jsonPayload: String?
    var runtime: IOSRuntimeSnapshot?

    static func success(json: String? = nil, runtime: IOSRuntimeSnapshot? = nil) -> IOSExtensionReply {
        IOSExtensionReply(ok: true, error: nil, jsonPayload: json, runtime: runtime)
    }

    static func failure(_ message: String) -> IOSExtensionReply {
        IOSExtensionReply(ok: false, error: message, jsonPayload: nil, runtime: nil)
    }
}
