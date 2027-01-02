import AppKit

/// The app-wide appearance (UX14, `docs/specs/UX14-appearance.md`): 跟随系统 / 浅色 / 深色, stored in `UserDefaults`.
/// Applied through `NSApp.appearance` for every window, panel, sheet and alert at once; `.preferredColorScheme` per scene
/// does not reliably return already-open windows to the system appearance when it goes back to `nil`.
enum AppearanceChoice: String, CaseIterable, Identifiable {
    case system, light, dark

    static let defaultsKey = "Appearance"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return String(localized: "跟随系统")
        case .light: return String(localized: "浅色")
        case .dark: return String(localized: "深色")
        }
    }

    /// `nil` hands the window back to the system appearance.
    var nsAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }

    /// The stored choice; a missing or unknown value is 跟随系统.
    static func stored(_ defaults: UserDefaults = .standard) -> AppearanceChoice {
        defaults.string(forKey: defaultsKey).flatMap(AppearanceChoice.init(rawValue:)) ?? .system
    }

    func store(_ defaults: UserDefaults = .standard) {
        defaults.set(rawValue, forKey: Self.defaultsKey)
    }

    /// The choice a launch starts with. A fixture run (design review) never reads the owner's stored choice and takes
    /// `--appearance light|dark` (`flag`), else 跟随系统.
    static func atLaunch(isFixture: Bool, flag: String?, defaults: UserDefaults = .standard) -> AppearanceChoice {
        guard isFixture else { return stored(defaults) }
        switch flag {
        case "light": return .light
        case "dark": return .dark
        default: return .system
        }
    }

    @MainActor
    func apply() {
        NSApp.appearance = nsAppearance
    }
}
