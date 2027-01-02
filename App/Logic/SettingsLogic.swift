import Foundation
import ServiceManagement

/// Text and state rules of the Settings window, kept out of the views so they can be tested.
enum SettingsText {
    /// The 内核 row's `.help`: the generation name the core reports (`Rabbo core 2`), not a version users can compare, so it is not a visible value; nil while there is nothing to name.
    static func kernelVersion(_ version: String?, running: Bool) -> String? {
        guard running, let version, !version.isEmpty else { return nil }
        return version
    }

    /// The 内核 row's only visible value.
    static func kernelState(running: Bool) -> String { running ? String(localized: "运行中") : String(localized: "未运行") }
}

/// How the 登录时打开 switch and its footer read `SMAppService.mainApp`'s status.
struct LoginItemPresentation: Equatable {
    var isOn: Bool
    /// Registered, but the owner has to allow it in System Settings: the footer says so and offers the way there.
    var needsApproval: Bool

    init(isOn: Bool, needsApproval: Bool) {
        self.isOn = isOn
        self.needsApproval = needsApproval
    }

    init(status: SMAppService.Status) {
        switch status {
        case .enabled: (isOn, needsApproval) = (true, false)
        case .requiresApproval: (isOn, needsApproval) = (true, true)
        case .notRegistered, .notFound: (isOn, needsApproval) = (false, false)
        @unknown default: (isOn, needsApproval) = (false, false)
        }
    }
}
