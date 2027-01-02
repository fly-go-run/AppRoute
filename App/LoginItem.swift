import AppKit
import ServiceManagement

/// 登录时打开 Rabbo: `SMAppService.mainApp`. The system owns the state (the owner can also switch it in System
/// Settings), so it is read again whenever Settings appears or the app becomes active.
@MainActor
final class LoginItem: ObservableObject {
    @Published private(set) var presentation: LoginItemPresentation
    @Published private(set) var error: String?
    /// Fixture runs keep the choice in memory: design review must not register the owner's app as a login item.
    private let isFixture: Bool
    nonisolated(unsafe) private var activeObserver: NSObjectProtocol?

    init(isFixture: Bool = LaunchOptions.isFixture) {
        self.isFixture = isFixture
        presentation = LoginItemPresentation(status: isFixture ? .notRegistered : SMAppService.mainApp.status)
        activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
    }

    deinit {
        if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
    }

    func refresh() {
        guard !isFixture else { return }
        presentation = LoginItemPresentation(status: SMAppService.mainApp.status)
    }

    func set(_ on: Bool) {
        error = nil
        guard !isFixture else {
            presentation = LoginItemPresentation(status: on ? .enabled : .notRegistered)
            return
        }
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            self.error = on ? String(localized: "无法设为登录时打开：\(error.localizedDescription)") : String(localized: "无法取消登录时打开：\(error.localizedDescription)")
        }
        refresh()
    }
}
