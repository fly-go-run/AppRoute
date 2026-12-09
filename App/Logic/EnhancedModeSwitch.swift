import Foundation

/// The enhanced-mode switch (E0, `docs/specs/E0-enhanced-mode-prototype.md`). Hidden on purpose, no UI:
/// `defaults write org.approute.AppRoute EnhancedMode -bool YES`, then stop and start AppRoute so the extension is started
/// with it. Off (the default) means nothing about it reaches the configuration and no DNS proxy configuration is created.
enum EnhancedModeSwitch {
    static let defaultsKey = "EnhancedMode"

    static func isOn(_ defaults: UserDefaults = .standard) -> Bool {
        defaults.bool(forKey: defaultsKey)
    }
}

/// What the Settings switch does once the preference is stored (`ProxyController.setEnhancedMode`), as a pure function of
/// whether AppRoute runs so that "off means off" can be tested.
enum EnhancedModeChange: Equatable {
    /// AppRoute runs: stop and start so the extension reads the setting; the start puts the DNS proxy in line.
    case restart
    /// AppRoute is off: only the preference is stored. The DNS proxy is made sure to be off, never enabled; the next start
    /// enables it when the switch is on.
    case keepDNSProxyOff

    static func after(isRunning: Bool) -> EnhancedModeChange { isRunning ? .restart : .keepDNSProxyOff }
}

/// What the app does to the system's DNS proxy configuration (`NEDNSProxyManager`), as a pure function of the switch and
/// of what is already there, so that "off creates nothing" can be tested.
enum DNSProxyPlan {
    enum Step: Equatable {
        /// Leave the DNS proxy configuration alone (nothing is saved).
        case none
        /// Save our configuration enabled (the system may ask the owner to approve it).
        case enable
        /// Save our configuration disabled: with it off the system resolves as before, no query is dropped.
        case disable
    }

    /// - Parameters:
    ///   - isEnabled: a DNS proxy configuration is enabled right now.
    ///   - isOurs: the stored configuration names this app's extension as the provider. Another product's DNS proxy is
    ///     never switched off by AppRoute.
    static func step(switchOn: Bool, isEnabled: Bool, isOurs: Bool) -> Step {
        if switchOn { return isEnabled && isOurs ? .none : .enable }
        return isEnabled && isOurs ? .disable : .none
    }

    /// The status text when the switch is on but the system did not keep our DNS proxy enabled: another product's DNS proxy
    /// took over (only one can be enabled), or the owner has not approved it. Logged, no UI.
    static let notEnabledStatus = "DNS 代理未启用"
}
