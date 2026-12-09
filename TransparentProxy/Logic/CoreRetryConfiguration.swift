import Foundation

extension CoreRetryRequest {
    /// The provider configuration a core restart starts from: the one the extension was started with, with what the
    /// app has now on top. The extension's own copy is as old as its start, so the request carries the nodes, rules,
    /// policies and profile; the subscription URLs come from the request, else the newest the extension knows (a
    /// retry from an older app must not fall back to the start's), and an explicit empty dictionary clears them.
    func restartConfiguration(base: [String: Any], currentSecretURLs: [String: String]?) -> [String: Any] {
        var config = base
        // The request carries none: the core itself keeps the choices of a start that failed until one succeeds (`EmbeddedCore.start`),
        // and a restart after a success must not replay them over live choices.
        config.removeValue(forKey: CoreConfigurationKey.pendingSelections)
        config[CoreConfigurationKey.shareLinks] = shareLinks
        config[CoreConfigurationKey.rules] = rules
        config[CoreConfigurationKey.appPolicies] = AppPolicyCoding.encode(appPolicies)
        // Written only when not 规则, like the app does; a request from an older app has none, which is 规则.
        if let mode, mode != .rule {
            config[CoreConfigurationKey.outboundMode] = mode.rawValue
        } else {
            config.removeValue(forKey: CoreConfigurationKey.outboundMode)
        }
        if let profile { config[CoreConfigurationKey.profile] = profile }
        if let urls = secretURLs ?? currentSecretURLs { config[CoreConfigurationKey.secretURLs] = urls }
        return config
    }
}
