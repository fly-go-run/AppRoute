import CoreServices
import Foundation

/// Whether the system started Rabbo as a login item (`SMAppService.mainApp`). Then it should come up in the menu bar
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

    /// A start by the command line (AG1) is quiet too: an agent asked, not the owner, so no window may come up.
    static func startsMenuBarOnly(propData: OSType?, arguments: [String]) -> Bool {
        startsMenuBarOnly(propData: propData, simulated: arguments.contains("--simulate-login-launch") || arguments.contains(AgentLaunch.flag))
    }

    static func propData(of event: NSAppleEventDescriptor?) -> OSType? {
        event?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue
    }
}
