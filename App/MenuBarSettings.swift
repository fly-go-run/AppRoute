import Foundation

/// Which groups the owner put in the menu bar panel (名称, stored in UserDefaults: an app preference, not a secret).
/// nil until the owner chooses; then `MenuBarGroups` falls back to the first two selectable groups.
@MainActor
final class MenuBarSettings: ObservableObject {
    static let defaultsKey = "menuBarGroups"

    @Published private(set) var chosen: [String]?
    private let defaults: UserDefaults?

    /// Fixture runs keep the choice in memory, so design review never changes the owner's preference.
    init(defaults: UserDefaults? = LaunchOptions.fixture == nil ? .standard : nil) {
        self.defaults = defaults
        chosen = defaults?.stringArray(forKey: Self.defaultsKey)
        // The profile migration can finish after this object exists: it renames the stored choice and tells us.
        // Lives as long as the app (the app's StateObject), so the observer is never removed.
        _ = NotificationCenter.default.addObserver(forName: Self.foreignAIRenamed, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let defaults = self.defaults else { return }
                self.chosen = defaults.stringArray(forKey: Self.defaultsKey)
            }
        }
    }

    static let foreignAIRenamed = Notification.Name("AppRouteForeignAIRenamed")

    /// Part of the once-only default-profile migration: a stored choice that names 「AI」 now names 「国外 AI」.
    /// Returns whether anything changed.
    @discardableResult
    static func migrateForeignAI(from oldNames: Set<String>, defaults: UserDefaults = .standard) -> Bool {
        guard MenuBarGroups.migrateStoredForeignAI(in: defaults, key: defaultsKey, oldNames: oldNames) else { return false }
        NotificationCenter.default.post(name: foreignAIRenamed, object: nil)
        return true
    }

    func shown(in groups: [GroupSnapshot]) -> [GroupSnapshot] {
        MenuBarGroups.shown(groups, chosen: chosen)
    }

    func isShown(_ name: String, in groups: [GroupSnapshot]) -> Bool {
        shown(in: groups).contains { $0.name == name }
    }

    func canShowMore(in groups: [GroupSnapshot]) -> Bool {
        MenuBarGroups.canShowMore(groups, chosen: chosen)
    }

    func toggle(_ name: String, in groups: [GroupSnapshot]) {
        store(MenuBarGroups.toggled(name, in: groups, chosen: chosen))
    }

    // MARK: By name (Settings: the stored profile's groups, no live core needed)

    /// The groups Settings lists for `profile`.
    func candidates(profile: RoutingProfile?) -> [MenuBarGroups.Candidate] {
        MenuBarGroups.candidates(profile: profile, chosen: chosen)
    }

    func isShown(_ name: String, among candidates: [MenuBarGroups.Candidate]) -> Bool {
        MenuBarGroups.shown(candidates, chosen: chosen).contains { $0.name == name }
    }

    func canShowMore(among candidates: [MenuBarGroups.Candidate]) -> Bool {
        MenuBarGroups.canShowMore(candidates, chosen: chosen)
    }

    func toggle(_ name: String, among candidates: [MenuBarGroups.Candidate]) {
        store(MenuBarGroups.toggled(name, in: candidates, chosen: chosen))
    }

    /// An imported choice (MIG1) or the one an undo puts back; nil = never chosen, the default two.
    func replace(chosen names: [String]?) {
        chosen = names
        if let names { defaults?.set(names, forKey: Self.defaultsKey) } else { defaults?.removeObject(forKey: Self.defaultsKey) }
    }

    private func store(_ names: [String]) {
        chosen = names
        defaults?.set(names, forKey: Self.defaultsKey)
    }
}
