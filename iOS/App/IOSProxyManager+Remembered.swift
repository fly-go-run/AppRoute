import Foundation
import UIKit

/// IUI2: 概览 and 节点 while AppRoute is off show the groups the core listed last time, and a tile in a select group takes the
/// choice for the next start.
extension IOSProxyManager {
    /// The groups the pages show: the core's once it has listed them, else the remembered ones (also while connecting, so the
    /// page does not go blank until the first listing). None in 仅 Tailscale.
    var shownGroups: [GroupSnapshot] {
        if proxiesResponse != nil { return policyGroups }
        guard !tailscaleOnly else { return [] }
        let groups = remembered.snapshots(profile: state.profile, shareLinks: state.shareLinks)
        guard !groups.isEmpty, !state.localSources.isEmpty else { return groups }
        return LocalNodeIndex.reconcile(groups, local: localIndex.names(in: nodeDocument), profile: state.profile)
    }

    /// Whether `shownGroups` are the remembered ones.
    var showsRemembered: Bool { proxiesResponse == nil }

    /// Whether a tile of a remembered select group can be tapped: only while off (not while connecting or stopping).
    var canChooseRemembered: Bool {
        remembered.canChoose && !isBusy && (vpnStatus == .disconnected || vpnStatus == .invalid)
    }

    /// 概览's exit tile while off: what 节点选择 will use at the next start.
    var rememberedExit: IOSRememberedExit.Value? {
        guard showsRemembered else { return nil }
        return IOSRememberedExit.value(groups: shownGroups, mode: state.outboundMode, tailscaleOnly: tailscaleOnly)
    }

    /// What tapping a member's tile does: a select group switches (the core's while it lists them, the remembered choice while
    /// off); an automatic group, or a remembered one while connecting, cannot be picked.
    func tileAction(member: String, in group: GroupSnapshot) -> (() -> Void)? {
        guard group.kind == .selector else { return nil }
        if showsRemembered {
            guard canChooseRemembered else { return nil }
            return { [weak self] in self?.chooseRemembered(group: group.name, node: member) }
        }
        return { [weak self] in Task { await self?.selectNode(group: group.name, node: member) } }
    }

    /// Chooses a member of a remembered select group while off. A choice that could not be kept leaves the selection as it was
    /// and says so in the same alert as a failed switch.
    func chooseRemembered(group: String, node: String) {
        guard canChooseRemembered else { return }
        do {
            _ = try remembered.choose(node, in: group)
        } catch {
            selectError = error.localizedDescription
        }
    }
}

extension IOSRememberedGroups {
    /// The app's copy: `Application Support/AppRoute/groups.json` in the app's own container (the review demo keeps it in
    /// memory). A choice is handed to the Rust extension through its selection table; the Go core keeps its selections in a file
    /// of its own that the app does not write, so there a remembered group is shown but not chosen.
    static func forApp() -> IOSRememberedGroups {
        #if APPROUTE_REVIEW_DEMO
        if IOSDemoLaunch.isActive { return IOSRememberedGroups(store: nil) }
        #endif
        let store = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first.map {
            RememberedGroupsStore(fileURL: $0.appendingPathComponent("AppRoute", isDirectory: true).appendingPathComponent("groups.json"))
        }
        #if APPROUTE_RUST_CORE
        let groups = IOSRememberedGroups(store: store) { group, member in
            IOSPendingSelections(store: IOSAppGroup.defaults).record(group: group, member: member)
        }
        #else
        let groups = IOSRememberedGroups(store: store, canChoose: false)
        #endif
        // Before the first unlock after a restart the file cannot be read yet; read it once it can.
        if let store, groups.model.groups.isEmpty, FileManager.default.fileExists(atPath: store.fileURL.path) {
            final class Once: @unchecked Sendable { var token: NSObjectProtocol? }
            let once = Once()
            once.token = NotificationCenter.default.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification,
                                                                object: nil, queue: .main) { [weak groups] _ in
                MainActor.assumeIsolated { groups?.reload() }
                if let token = once.token { NotificationCenter.default.removeObserver(token) }
                once.token = nil
            }
        }
        return groups
    }
}
