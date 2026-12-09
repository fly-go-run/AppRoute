import Foundation
import NetworkExtension
import os.log

/// Enables or disables the system's DNS proxy configuration (`NEDNSProxyManager`, provider = this app's system extension)
/// for enhanced mode (E0). With the switch off it only reads: nothing is created or saved unless an enabled configuration
/// of ours is there to be switched off.
@MainActor
struct DNSProxyController {
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "app")

    /// Brings the DNS proxy configuration in line with the switch. Returns `DNSProxyPlan.notEnabledStatus` when the switch
    /// is on and the system did not keep our DNS proxy enabled, nil otherwise. Never throws: a failure is logged and the
    /// transparent proxy carries on without enhanced mode.
    func sync(switchOn: Bool) async -> String? {
        let manager = NEDNSProxyManager.shared()
        do {
            try await manager.loadFromPreferences()
            let isOurs = manager.providerProtocol?.providerBundleIdentifier
                == SharedPaths.extensionBundleIdentifier
            switch DNSProxyPlan.step(switchOn: switchOn, isEnabled: manager.isEnabled, isOurs: isOurs) {
            case .none:
                break
            case .enable:
                let proto = NEDNSProxyProviderProtocol()
                proto.providerBundleIdentifier = SharedPaths.extensionBundleIdentifier
                manager.providerProtocol = proto
                manager.localizedDescription = "AppRoute DNS"
                manager.isEnabled = true
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            case .disable:
                manager.isEnabled = false
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }
            if switchOn, !manager.isEnabled {
                logger.warning("\(DNSProxyPlan.notEnabledStatus, privacy: .public)")
                return DNSProxyPlan.notEnabledStatus
            }
            return nil
        } catch {
            logger.error("dns proxy configuration failed: \(error.localizedDescription, privacy: .public)")
            return switchOn ? DNSProxyPlan.notEnabledStatus : nil
        }
    }
}
