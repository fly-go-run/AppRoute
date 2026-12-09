import Foundation
@preconcurrency import UserNotifications

/// The system notification centre: the fact as the title, at most one body line, one action button. Authorisation is asked the
/// first time a notification is about to be posted (`ProblemNotificationDispatcher`), not at launch.
@MainActor
final class UserNotificationClient: NSObject, NotificationClient, UNUserNotificationCenterDelegate {
    private nonisolated static let actionIdentifier = "problem.action"
    private nonisolated static let categoryPrefix = "problem."
    private nonisolated static let actionKey = "action"

    /// Runs when the owner taps a notification or its button.
    var onAction: ((ProblemAction) -> Void)?
    /// False while the owner is looking at AppRoute's window: the notification still lands in the centre's list, without a banner.
    var shouldPresentBanner: (() -> Bool)?

    private let center = UNUserNotificationCenter.current()

    override init() {
        super.init()
        center.delegate = self
        center.setNotificationCategories(Set(ProblemAction.kinds.map { kind in
            UNNotificationCategory(identifier: Self.categoryPrefix + kind.kindKey,
                                   actions: [UNNotificationAction(identifier: Self.actionIdentifier, title: kind.title, options: [.foreground])],
                                   intentIdentifiers: [])
        }))
    }

    func authorization() async -> NotificationAuthorization {
        switch await center.notificationSettings().authorizationStatus {
        case .notDetermined: return .notDetermined
        case .denied: return .denied
        default: return .allowed
        }
    }

    func requestAuthorization() async -> Bool {
        (try? await center.requestAuthorization(options: [.alert])) == true
    }

    func add(_ problem: Problem) async {
        let content = UNMutableNotificationContent()
        content.title = problem.text
        if let action = problem.action {
            content.categoryIdentifier = Self.categoryPrefix + action.kindKey
            content.userInfo = [Self.actionKey: action.key]
        }
        try? await center.add(UNNotificationRequest(identifier: problem.id, content: content, trigger: nil))
    }

    func remove(id: String) {
        center.removeDeliveredNotifications(withIdentifiers: [id])
        center.removePendingNotificationRequests(withIdentifiers: [id])
    }

    func deliveredIDs() async -> [String] {
        await center.deliveredNotifications().map(\.request.identifier)
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions {
        await MainActor.run { shouldPresentBanner?() ?? true } ? [.list, .banner] : [.list]
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        guard response.actionIdentifier == Self.actionIdentifier || response.actionIdentifier == UNNotificationDefaultActionIdentifier,
              let key = response.notification.request.content.userInfo[Self.actionKey] as? String,
              let action = ProblemAction(key: key) else { return }
        await MainActor.run { onAction?(action) }
    }
}
