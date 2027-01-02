import Foundation

/// Where the system extension stands, from the app's point of view. Drives whether the window shows its pages
/// or the activation view, and the one status line in the sidebar.
enum ExtensionState: Equatable, Sendable {
    /// The properties request has not answered yet.
    case checking
    case notActivated
    /// An activation request is in flight.
    case requesting
    /// An older version of the extension is enabled and the replace request was submitted automatically. The old one
    /// keeps working meanwhile, so the pages stay usable.
    case replacing
    case awaitingApproval
    /// The system knows this version of the extension but it is switched off (System Settings → Login Items & Extensions).
    case disabled
    case activated
    case deactivating
    case needsReboot
    case failed(String)

    /// The extension is usable, so the pages (not the activation view) are shown.
    var isReady: Bool {
        switch self {
        case .activated, .needsReboot, .replacing: return true
        case .checking, .notActivated, .requesting, .awaitingApproval, .disabled, .deactivating, .failed: return false
        }
    }

    /// A connected session can still belong to the old process during replacement. Only a status reply from the
    /// embedded build permits configuration messages; activation completion alone does not identify the live process.
    func canSendMessages(embeddedBuild: String?, runningBuild: String?) -> Bool {
        guard self == .activated, let embeddedBuild else { return false }
        return runningBuild == embeddedBuild
    }

    /// Whether the pages are shown. A running proxy only stands in while the lookup has not answered yet: once the
    /// system has confirmed that this app's extension version is not the active one, the activation view must stay reachable.
    func isUsable(proxyRunning: Bool) -> Bool {
        isReady || (proxyRunning && self == .checking)
    }

    /// The activation view offers 激活… only here; while a request waits for the user or runs, another one would not help.
    var canRequestActivation: Bool {
        switch self {
        case .notActivated, .failed: return true
        // Switched off or waiting: only the owner can turn it on, in System Settings.
        case .checking, .requesting, .replacing, .awaitingApproval, .disabled, .activated, .deactivating, .needsReboot: return false
        }
    }

    /// Whether the extension is registered with the system and can be deactivated / removed from Settings.
    var canDeactivate: Bool {
        switch self {
        case .activated, .disabled, .awaitingApproval, .needsReboot: return true
        case .checking, .notActivated, .requesting, .replacing, .deactivating, .failed: return false
        }
    }

    /// Short status for the sidebar when the extension needs the user; nil when there is nothing to say.
    var statusLine: String? {
        switch self {
        case .checking, .activated: return nil
        case .notActivated: return String(localized: "需要激活系统扩展")
        case .requesting: return String(localized: "正在激活…")
        case .replacing: return String(localized: "正在更新系统扩展…")
        case .awaitingApproval: return String(localized: "等待批准")
        case .disabled: return String(localized: "系统扩展已关闭")
        case .deactivating: return String(localized: "正在移除系统扩展…")
        case .needsReboot: return String(localized: "重启后生效")
        case .failed: return String(localized: "激活失败")
        }
    }
}

extension ExtensionState {
    /// The value of the 系统扩展 row in Settings (the label already names it): 已启用 only for a settled extension, a
    /// pending one says what it waits for.
    var settingsLine: String {
        switch self {
        case .activated: return String(localized: "已启用")
        case .checking: return String(localized: "正在检查…")
        case .notActivated: return String(localized: "未激活")
        case .requesting: return String(localized: "正在激活…")
        case .replacing: return String(localized: "正在更新…")
        case .awaitingApproval: return String(localized: "等待批准")
        case .disabled: return String(localized: "已关闭")
        case .deactivating: return String(localized: "正在移除…")
        case .needsReboot: return String(localized: "重启后生效")
        case .failed: return String(localized: "激活失败")
        }
    }
}

/// macOS `sysextd` refuses to activate a system extension unless the host app lives inside `/Applications`.
enum AppLocationCheck {
    static func isInApplicationsFolder(_ bundleURL: URL = Bundle.main.bundleURL) -> Bool {
        let resolved = bundleURL.resolvingSymlinksInPath().standardizedFileURL.path
        return resolved.hasPrefix("/Applications/")
    }
}

/// The fields of `OSSystemExtensionProperties` the decision needs, so it can be tested without the framework.
struct ExtensionProperties: Equatable, Sendable {
    var bundleVersion: String
    var bundleShortVersion: String
    var isEnabled: Bool
    var isAwaitingUserApproval: Bool
    var isUninstalling: Bool
}

enum ExtensionStateResolver {
    /// Decides the state from a properties request. Only entries of the version embedded in this app count
    /// (`embedded` nil: the version could not be read, so any entry counts); an older build that is still
    /// enabled means the user has to activate again to replace it.
    static func resolve(found: [ExtensionProperties], embedded: (build: String, short: String)?) -> ExtensionState {
        let matching = found.filter { entry in
            guard let embedded else { return true }
            return entry.bundleVersion == embedded.build && entry.bundleShortVersion == embedded.short
        }
        if matching.contains(where: { $0.isEnabled && !$0.isUninstalling }) { return .activated }
        if matching.contains(where: { $0.isAwaitingUserApproval && !$0.isUninstalling }) { return .awaitingApproval }
        // Known to the system but off: the owner switched it off in System Settings.
        if matching.contains(where: { !$0.isUninstalling }) { return .disabled }
        return .notActivated
    }

    /// An older version is enabled and this app's version is neither enabled nor waiting for approval: submit the
    /// replace request without asking (the system asks for approval itself when it needs to). A fresh install has no
    /// enabled entry, so it still goes through the activation view.
    static func shouldAutoReplace(found: [ExtensionProperties], embedded: (build: String, short: String)?) -> Bool {
        guard let embedded else { return false }
        func isCurrent(_ entry: ExtensionProperties) -> Bool {
            entry.bundleVersion == embedded.build && entry.bundleShortVersion == embedded.short
        }
        let current = found.filter(isCurrent)
        if current.contains(where: { ($0.isEnabled || $0.isAwaitingUserApproval) && !$0.isUninstalling }) { return false }
        return found.contains { !isCurrent($0) && $0.isEnabled && !$0.isUninstalling }
    }
}
