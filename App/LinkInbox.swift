import AppKit
import os

/// Links the system handed to the app (a provider's 一键导入, a `vless://` in a chat) wait here until the main window takes
/// them, so a cold launch, a closed window and an open sheet all end the same way: the window shows the sheet. Nothing is
/// saved from here; the sheet's button is the confirmation. URLs are never logged, only the kind.
@MainActor
final class LinkInbox: ObservableObject {
    static let shared = LinkInbox()
    private static let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "app")

    @Published private(set) var pending: [LinkImport] = []

    func receive(_ urls: [URL]) {
        for url in urls {
            guard let link = LinkImport.parse(url) else { continue }
            Self.logger.info("link import: \(link.logKind, privacy: .public)")
            pending.append(link)
        }
    }

    func removeFirst() {
        if !pending.isEmpty { pending.removeFirst() }
    }
}

extension NavigationModel {
    /// Shows the next waiting link, or leaves it queued while another sheet is in the way.
    func takeLink(from inbox: LinkInbox) {
        guard let link = inbox.pending.first else { return }
        let adding = addNodes
        let ownSheet = adding != nil || nodeForm != nil || subscriptionSheet != nil || clashImport != nil
        // A sheet a page presents on its own (a rule, a rule set) is only visible on the window.
        let foreign = !ownSheet && NSApp.windows.contains { $0.attachedSheet != nil }
        let sheets = LinkImportAction.Sheets(
            addNodesOpen: adding != nil && adding?.replacing == nil,
            otherOpen: foreign || adding?.replacing != nil || nodeForm != nil || subscriptionSheet != nil || clashImport != nil)
        switch (LinkImportAction.next(for: link, sheets: sheets), link) {
        case (.showNodes, .nodes(let text)):
            showAddNodes(prefill: text)
        case (.joinNodes, .nodes(let text)):
            // A second link before the sheet took the first one adds to it.
            joiningLines = joiningLines.map { $0 + "\n" + text } ?? text
        case (.showSubscription, .subscription(let address, let name)):
            page = .rules
            subscriptionSheet = SubscriptionSheetRequest(prefillAddress: address.isEmpty ? nil : address, prefillName: name)
        default:
            return
        }
        inbox.removeFirst()
    }
}
