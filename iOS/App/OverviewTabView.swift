import SwiftUI

/// Home: the switch, the mode, the exit node, and the two numbers a user glances at. Diagnostics live in 设置 › 诊断.
struct OverviewTabView: View {
    @Bindable var manager: IOSProxyManager
    let showNodes: () -> Void

    private var switchIsOn: Bool {
        manager.isRunning || manager.vpnStatus == .connecting || manager.vpnStatus == .reasserting
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(manager.statusLabel)
                                .font(.title3.weight(.semibold))
                            if let err = manager.lastError, !manager.isTransitioning {
                                Text(err)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            } else if manager.isRunning, let since = manager.connectedDate {
                                Text(since, style: .timer)
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        Toggle("AppRoute", isOn: Binding(
                            get: { switchIsOn },
                            set: { wantOn in
                                Task {
                                    if wantOn {
                                        await manager.startVPN()
                                    } else {
                                        await manager.stopVPN()
                                    }
                                }
                            }
                        ))
                        .labelsHidden()
                        .disabled(manager.isBusy || manager.vpnStatus == .disconnecting)
                    }
                    .padding(.vertical, 4)

                    if !manager.tailscaleOnly {
                        Picker("出站模式", selection: Binding(
                            get: { manager.state.outboundMode },
                            set: { manager.setOutboundMode($0) }
                        )) {
                            Text("规则").tag(OutboundMode.rule)
                            Text("全局").tag(OutboundMode.global)
                            Text("直连").tag(OutboundMode.direct)
                        }
                        .pickerStyle(.segmented)
                    }
                }

                if manager.isRunning, !manager.tailscaleOnly, manager.state.outboundMode != .direct,
                   let group = manager.primarySelectGroup, !group.rows.isEmpty {
                    Section {
                        NavigationLink {
                            IOSGroupView(manager: manager, groupName: group.name)
                        } label: {
                            LabeledContent(group.name) {
                                HStack(spacing: 8) {
                                    Text(IOSDisplay.outbound(group.currentNode ?? group.current ?? ""))
                                        .lineLimit(1)
                                    IOSDelayLabel(state: group.currentDelay)
                                }
                            }
                        }
                    }
                }

                if manager.isRunning {
                    Section {
                        LabeledContent("速率") {
                            Text("↑ \(IOSByteFormat.rate(manager.uploadRateBytesPerSec))   ↓ \(IOSByteFormat.rate(manager.downloadRateBytesPerSec))")
                                .monospacedDigit()
                        }
                        if let today = manager.todayTraffic {
                            LabeledContent("今日代理流量") {
                                Text(IOSByteFormat.traffic(today.proxy))
                                    .monospacedDigit()
                            }
                        }
                    }

                    if manager.tailscaleEnabled {
                        Section {
                            NavigationLink {
                                TailscaleSettingsView(manager: manager)
                            } label: {
                                LabeledContent("Tailscale") {
                                    Text(manager.tailscaleStatus.map { IOSDisplay.tailscale($0.state) } ?? "")
                                }
                            }
                        }
                    }
                }

                if !manager.hasNodes && !manager.tailscaleOnly {
                    Section {
                        Button("添加节点…", action: showNodes)
                    }
                }
            }
            .navigationTitle("AppRoute")
            .refreshable {
                await manager.refreshAllLive()
            }
            .onAppear {
                if manager.isRunning && manager.proxiesResponse == nil {
                    Task { await manager.refreshAllLive() }
                }
            }
        }
    }
}
