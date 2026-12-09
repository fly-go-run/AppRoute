import CoreServices
import Foundation

/// Whether the system started AppRoute as a login item (`SMAppService.mainApp`). Then it should come up in the menu bar
/// only: no main window and no Dock icon until the owner opens the window. A normal launch is unchanged.
enum LoginLaunch {
    /// The open-application Apple Event of a login launch carries `keyAEPropData == keyAELaunchedAsLogInItem`
    /// (the documented way; there is no other signal).
    static func isLoginItemEvent(propData: OSType?) -> Bool {
        propData == OSType(keyAELaunchedAsLogInItem)
    }

    /// `simulated` is the `--simulate-login-launch` flag for checking this without logging out (design review).
    static func startsMenuBarOnly(propData: OSType?, simulated: Bool) -> Bool {
        simulated || isLoginItemEvent(propData: propData)
    }

    static func propData(of event: NSAppleEventDescriptor?) -> OSType? {
        event?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue
    }
}
