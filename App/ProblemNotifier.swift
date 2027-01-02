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
    /// The owner tapped the notification of a change that waits for a yes (AG1).
    var onQuestion: (() -> Void)?
    private nonisolated static let questionPrefix = "agent."

    /// False while the owner is looking at Rabbo's window: the notification still lands in the centre's list, without a banner.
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
        content.title = problem.text.inAppLanguage
        if let action = problem.action {
            content.categoryIdentifier = Self.categoryPrefix + action.kindKey
            content.userInfo = [Self.actionKey: action.key]
        }
        try? await center.add(UNNotificationRequest(identifier: problem.id, content: content, trigger: nil))
    }

    /// A command waits for the owner's yes. Returns false when notifications are off.
    func ask(_ question: AgentConfirmation) async -> Bool {
        switch await authorization() {
        case .allowed: break
        case .notDetermined: guard await requestAuthorization() else { return false }
        case .denied: return false
        }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "\(AgentChangeAnswers.title(question.command).inAppLanguage)，等待确认")
        content.body = question.facts.map(\.value).prefix(3).joined(separator: " · ")
        try? await center.add(UNNotificationRequest(identifier: Self.questionPrefix + question.id, content: content, trigger: nil))
        return true
    }

    func withdrawQuestion(_ id: String) { remove(id: Self.questionPrefix + id) }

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
        if response.notification.request.identifier.hasPrefix(Self.questionPrefix) {
            if response.actionIdentifier == UNNotificationDefaultActionIdentifier { await MainActor.run { onQuestion?() } }
            return
        }
        guard response.actionIdentifier == Self.actionIdentifier || response.actionIdentifier == UNNotificationDefaultActionIdentifier,
              let key = response.notification.request.content.userInfo[Self.actionKey] as? String,
              let action = ProblemAction(key: key) else { return }
        await MainActor.run { onAction?(action) }
    }
}
