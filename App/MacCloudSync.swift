import SwiftUI

@MainActor
final class MacCloudSync: ObservableObject {
    private let service = IOSCloudSyncService()
    @Published private(set) var enabled = UserDefaults.standard.bool(forKey: "cloud.automatic")
    @Published private(set) var busy = false
    @Published private(set) var status = String(localized: "首次同步请在来源设备上传，另一台设备下载。")
    private var poll: Task<Void, Never>?
    private var debounce: Task<Void, Never>?
    private var pause = SyncHold<CloudAction>()

    func configure(_ on: Bool, controller: ProxyController) {
        guard !controller.isFixture else { return }
        enabled = on
        UserDefaults.standard.set(on, forKey: "cloud.automatic")
        poll?.cancel()
        debounce?.cancel()
        guard on else { return }
        poll = Task { [weak self, weak controller] in
            while !Task.isCancelled, controller != nil {
                if let controller { await self?.run(.automatic, controller: controller) }
                do { try await Task.sleep(for: .seconds(90)) } catch { return }
            }
        }
    }

    func edited(_ controller: ProxyController) {
        guard enabled, !controller.isFixture else { return }
        debounce?.cancel()
        debounce = Task { [weak self, weak controller] in
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            if let controller { await self?.run(.automatic, controller: controller) }
        }
    }

    /// A change made by command waits to be kept (AG1): nothing goes up or comes down until it is kept or taken back.
    func hold(_ held: Bool, controller: ProxyController) {
        guard !held else { return pause.hold() }
        guard pause.isHeld else { return }
        if let action = pause.release() {
            Task { await run(action, controller: controller) }
        } else {
            edited(controller)
        }
    }

    func run(_ action: CloudAction, controller: ProxyController) async {
        guard pause.admits(action, isManual: action != .automatic) else {
            if action != .automatic { status = "改动保留后同步" }
            return
        }
        guard !busy, !controller.isFixture, controller.canEditPolicies,
              action != .automatic || enabled else { return }
        busy = true
        defer { busy = false }
        let old = controller.configuration
        let local = CloudSyncPayload(revision: 0, updatedAt: Date(), deviceName: "Mac",
                                     rules: old.rules, profile: old.profile, outboundMode: old.outboundMode,
                                     shareLinks: old.shareLinks, secretURLs: old.secretURLs,
                                     localSources: old.localSources, strictDestinations: nil)
        do {
            let result = try await service.sync(action, local: local)
            guard action != .automatic || enabled else { return }
            var warning: String?
            if let remote = result.incoming {
                var next = old
                next.profile = remote.restoringDeviceSettings(from: old.profile)
                next.rules = remote.rules
                next.outboundMode = remote.outboundMode
                next.shareLinks = remote.shareLinks
                next.secretURLs = remote.secretURLs
                next.localSources = remote.localSources
                next.pendingSelections = [:]
                switch await controller.replaceConfiguration(with: next, expecting: old) {
                case .refused(let reason): status = reason; return
                case .replaced(_, let message): warning = message
                }
            }
            CloudCheckpoint.saved = result.checkpoint
            status = warning ?? String(localized: "已同步 · \(Date().formatted(date: .omitted, time: .shortened))")
        } catch {
            status = error.localizedDescription
        }
    }
}

struct MacCloudSettings: View {
    @EnvironmentObject var controller: ProxyController
    @ObservedObject var cloud: MacCloudSync
    @State private var confirm: CloudAction?
    var body: some View {
        SettingsForm {
            Section {
                Toggle("自动同步", isOn: Binding(get: { cloud.enabled }, set: { cloud.configure($0, controller: controller) }))
                LabeledContent("状态", value: cloud.busy ? String(localized: "正在同步…") : cloud.status.inAppLanguage)
                HStack {
                    Button("上传到 iCloud…") { confirm = .upload }
                    Button("从 iCloud 下载…") { confirm = .download }
                }
            } footer: {
                Text("通过 iCloud Drive 和 iCloud 钥匙串加密同步节点、订阅、规则和出站模式。应用策略、监听端口和 Tailscale 身份保留在本机。")
            }
        }
        .disabled(!controller.canEditPolicies || controller.isFixture || cloud.busy)
        .confirmationDialog("同步配置", isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
                            titleVisibility: .visible, presenting: confirm) { action in
            Button(action == .upload ? "覆盖云端配置" : "覆盖本机配置", role: .destructive) {
                Task { await cloud.run(action, controller: controller) }
            }
        }
    }
}
