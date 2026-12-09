import SwiftUI

/// System Settings → General → Login Items & Extensions: where the owner allows the system extension and the login item.
enum SystemSettingsLinks {
    static let loginItems = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!
}

/// The buttons the activation state offers: 激活… when a request would help, 打开系统设置 while the system waits for
/// the owner. Shared by the activation page and Settings → 高级.
struct ExtensionActivationActions: View {
    @EnvironmentObject private var controller: ProxyController
    /// The activation page makes 激活… the primary action; a Settings row keeps the plain style.
    var prominent = false

    var body: some View {
        if controller.extensionState.canRequestActivation {
            if prominent {
                Button("激活…") { controller.activateExtension() }.buttonStyle(.borderedProminent)
            } else {
                Button("激活…") { controller.activateExtension() }
            }
        }
        if controller.extensionState == .awaitingApproval || controller.extensionState == .disabled {
            if prominent {
                Button("打开系统设置") { NSWorkspace.shared.open(SystemSettingsLinks.loginItems) }.buttonStyle(.borderedProminent)
                Button("重新检查") { controller.refreshExtensionState() }
            } else {
                Button("打开系统设置") { NSWorkspace.shared.open(SystemSettingsLinks.loginItems) }
            }
        }
    }
}
