import AppKit
import SwiftUI

/// Settings → Tailscale: the switch, the node's state, 登录 / 退出, and the devices of the tailnet with their addresses.
struct TailscaleSettings: View {
    @EnvironmentObject private var controller: ProxyController
    @State private var isSwitching = false
    @State private var isWorking = LaunchOptions.isFixture && LaunchOptions.tailscaleBusy
    @State private var failure: String?
    @State private var askLogout = false
    /// The address copied last, for the check mark on its button.
    @State private var copied: String?
    /// The forward the sheet edits (nil with `addingForward`: a new one).
    @State private var editingForward: RoutingProfile.Tailscale.Forward?
    @State private var addingForward = false

    private var status: TailscaleStatus? { controller.tailscaleStatus }

    var body: some View {
        SettingsForm {
            switchSection
            if controller.tailscaleEnabled { forwardsSection }
            if status?.state == .running { devicesSection }
        }
        .sheet(isPresented: $addingForward) {
            TailscaleForwardSheet(editing: nil, existing: controller.tailscaleForwards) { forwards in await controller.setTailscaleForwards(forwards) }
                .environmentObject(controller)
        }
        .sheet(item: $editingForward) { forward in
            TailscaleForwardSheet(editing: forward, existing: controller.tailscaleForwards) { forwards in await controller.setTailscaleForwards(forwards) }
                .environmentObject(controller)
        }
        .task(id: PollKey(active: controller.tailscaleEnabled && controller.isTailscaleServing)) {
            guard controller.tailscaleEnabled, controller.isTailscaleServing else { return }
            while !Task.isCancelled {
                await controller.refreshTailscale()
                // Quicker while something is about to change (a login in the browser, a start).
                try? await Task.sleep(for: controller.tailscaleStatus?.state == .running ? .seconds(4) : .seconds(1))
            }
        }
        .confirmationDialog("退出登录 Tailscale？", isPresented: $askLogout) {
            Button("退出登录", role: .destructive) { perform { await controller.tailscaleLogout() } }
            Button("取消", role: .cancel) {}
        } message: {
            Text("这台 Mac 会从 tailnet 中移除，再次使用需要重新登录。")
        }
    }

    private struct PollKey: Hashable { var active: Bool }

    // MARK: Switch and state

    private var switchSection: some View {
        Section {
            Toggle("Tailscale", isOn: Binding(get: { controller.tailscaleEnabled }, set: { setEnabled($0) }))
                .disabled(isSwitching || !controller.canEditPolicies)
                .help(TailscaleText.limits)
            if controller.tailscaleEnabled {
                Toggle("关闭 AppRoute 时保持在线", isOn: Binding(get: { controller.tailscaleKeepWhenOff }, set: { setKeep($0) }))
                    .disabled(isSwitching || !controller.canEditPolicies)
                    .help(TailscaleText.keepHelp)
                // The actions sit on the state row, after the state text. LabeledContent would merge them into one accessibility
                // element, so the row is built by hand and keeps every button reachable for VoiceOver and the keyboard.
                HStack(spacing: 8) {
                    Text("状态")
                    Spacer(minLength: 8)
                    Text(TailscaleText.stateLine(status, coreRunning: controller.isTailscaleServing))
                        .foregroundStyle(.secondary)
                        .help(controller.isTailscaleServing ? "" : "开启 AppRoute，或打开「关闭 AppRoute 时保持在线」后运行")
                    if controller.isTailscaleServing && (isWorking || status != nil) { actions }
                }
                .accessibilityElement(children: .contain)
                if status?.state == .running {
                    if let tailnet = status?.tailnet, !tailnet.isEmpty { LabeledContent("Tailnet", value: tailnet) }
                    if let name = status?.hostname, !name.isEmpty { LabeledContent("本机", value: name) }
                    if let address = status?.ownAddress {
                        HStack {
                            Text("本机地址")
                            Spacer(minLength: 8)
                            addressValue(address)
                        }
                        .accessibilityElement(children: .contain)
                    }
                }
            }
            if let failure {
                Text(failure).foregroundStyle(.secondary)
            }
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text(TailscaleText.help)
                if !controller.isTailscaleServing { Text("需要 AppRoute 内核运行") }
            }
        }
    }

    @ViewBuilder private var actions: some View {
        if controller.isTailscaleServing {
            if isWorking {
                ProgressView().controlSize(.small)
                    .accessibilityLabel("正在处理 Tailscale 操作")
            } else {
                if status?.state == .starting {
                    ProgressView().controlSize(.small).accessibilityLabel("Tailscale 正在连接")
                }
                if TailscaleText.canLogin(status) {
                    Button("登录") { perform { await controller.tailscaleLogin() } }
                        .accessibilityLabel("登录 Tailscale")
                }
                if TailscaleText.canReconnect(status) {
                    Button("重新连接") { perform { await controller.tailscaleReconnect() } }
                        .accessibilityLabel("重新连接 Tailscale")
                }
                if TailscaleText.canLogout(status) {
                    Button("退出登录…") { askLogout = true }
                        .accessibilityLabel("退出登录 Tailscale")
                }
            }
        }
    }

    private func setEnabled(_ on: Bool) {
        isSwitching = true
        failure = nil
        Task {
            failure = await controller.setTailscaleEnabled(on)
            isSwitching = false
        }
    }

    private func setKeep(_ on: Bool) {
        isSwitching = true
        failure = nil
        Task {
            failure = await controller.setKeepTailscaleWhenOff(on)
            isSwitching = false
        }
    }

    private func perform(_ work: @escaping () async -> String?) {
        isWorking = true
        failure = nil
        Task {
            failure = await work()
            isWorking = false
        }
    }

    // MARK: Inbound forwards

    private var forwardsSection: some View {
        Section("入站转发") {
            ForEach(controller.tailscaleForwards) { forward in
                HStack(spacing: 8) {
                    Text(TailscaleForwardForm.summary(forward))
                        .font(.system(.body, design: .monospaced))
                        .help(TailscaleForwardForm.allowHelp(forward))
                    Spacer(minLength: 8)
                    if let word = TailscaleForwardForm.statusWord(listening: listening(forward), sleeping: status?.sleeping == true) {
                        Text(word).foregroundStyle(.secondary)
                    }
                    Button("编辑…") { editingForward = forward }
                        .controlSize(.small)
                        .accessibilityLabel("编辑转发 \(String(forward.port))")
                }
                .accessibilityElement(children: .contain)
            }
            Button("添加…") { addingForward = true }
                .disabled(!controller.canEditPolicies || controller.tailscaleForwards.count >= TailscaleForwardForm.maxForwards)
        }
    }

    /// Whether the node has this forward's port open; nil while it cannot be asked.
    private func listening(_ forward: RoutingProfile.Tailscale.Forward) -> Bool? {
        guard let status else { return nil }
        return status.forwards.first { $0.port == forward.port }?.listening ?? false
    }

    // MARK: Devices

    private var devicesSection: some View {
        Section("设备") {
            if let peers = status?.peers, !peers.isEmpty {
                ForEach(peers) { peer in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(peer.online ? Color.green : Color.secondary.opacity(0.4))
                            .frame(width: 7, height: 7)
                            .accessibilityLabel(peer.online ? "在线" : "离线")
                        Text(peer.name).foregroundStyle(peer.online ? .primary : .secondary)
                        Spacer(minLength: 8)
                        if let address = peer.address { addressValue(address) }
                    }
                    .contextMenu {
                        ForEach(TailscaleText.copyItems(for: peer), id: \.title) { item in
                            Button(item.title) { copy(item.value) }
                        }
                    }
                }
            } else {
                Text("tailnet 中没有其他设备").foregroundStyle(.secondary)
            }
        }
    }

    /// An address in monospaced digits with a button that copies it.
    private func addressValue(_ address: String) -> some View {
        HStack(spacing: 6) {
            Text(address)
                .font(.system(.body, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            Button {
                copy(address)
            } label: {
                Image(systemName: copied == address ? "checkmark" : "doc.on.doc")
                    .frame(width: 14)
            }
            .buttonStyle(.borderless)
            .help("拷贝地址")
            .accessibilityLabel("拷贝地址 \(address)")
            .accessibilityValue(copied == address ? "已拷贝" : "")
        }
        .accessibilityElement(children: .contain)
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copied = text
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            if copied == text { copied = nil }
        }
    }
}
