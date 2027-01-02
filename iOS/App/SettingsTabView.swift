import Network
import SwiftUI

struct SettingsTabView: View {
    @Bindable var manager: IOSProxyManager

    #if RABBO_REVIEW_DEMO
    @State private var demoPage = IOSDemoLaunch.show
    #endif

    private var tailscaleValue: String {
        guard manager.tailscaleEnabled else { return IOSDisplay.onOff(false) }
        if manager.isRunning, let status = manager.tailscaleStatus { return status.line }
        return IOSDisplay.onOff(true)
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink {
                        TailscaleSettingsView(manager: manager)
                    } label: {
                        LabeledContent("Tailscale", value: tailscaleValue)
                    }

                    NavigationLink {
                        StrictDestinationsView(manager: manager)
                    } label: {
                        LabeledContent("严格目的地") {
                            Text("\(manager.state.strictDestinations.domains.count + manager.state.strictDestinations.cidrs.count)")
                        }
                    }

                    NavigationLink {
                        AutomationSettingsView(manager: manager)
                    } label: {
                        LabeledContent("按需连接", value: IOSDisplay.onOff(manager.state.automation.onDemandEnabled))
                    }
                }

                Section {
                    NavigationLink {
                        IOSModulesView(manager: manager)
                    } label: {
                        let count = manager.state.modules.filter(\.enabled).count
                        LabeledContent("自定义模块", value: count > 0 ? String(count) : "")
                    }

                    NavigationLink {
                        RuleSetsSettingsView(manager: manager)
                    } label: {
                        LabeledContent("规则集") {
                            Text("\(manager.state.profile?.ruleSets.count ?? 0)")
                        }
                    }

                    NavigationLink {
                        CustomRulesEditorView(manager: manager)
                    } label: {
                        Text(String(localized: "分流规则|page", defaultValue: "分流规则"))
                    }

                    NavigationLink {
                        CloudSyncSettingsView(manager: manager)
                    } label: {
                        LabeledContent("iCloud 同步", value: IOSDisplay.onOff(manager.state.iCloudAutoSync))
                    }
                }

                Section {
                    NavigationLink {
                        MobileTelemetryView(manager: manager)
                    } label: {
                        LabeledContent(String(localized: "诊断|page", defaultValue: "诊断")) {
                            if manager.isRunning, let rt = manager.runtimeSnapshot {
                                Text(IOSByteFormat.megabytes(rt.physFootprintBytes))
                                    .monospacedDigit()
                            }
                        }
                    }
                }
            }
            .iosTabContentTop()
            .navigationTitle("设置")
            #if RABBO_REVIEW_DEMO
            .navigationDestination(item: $demoPage) { page in
                switch page {
                case "strict": StrictDestinationsView(manager: manager)
                case "on-demand": AutomationSettingsView(manager: manager)
                case "rule-sets": RuleSetsSettingsView(manager: manager)
                case "rules": CustomRulesEditorView(manager: manager)
                case "icloud": CloudSyncSettingsView(manager: manager)
                case "diagnostics": MobileTelemetryView(manager: manager)
                case _ where page.hasPrefix("tailscale"): TailscaleSettingsView(manager: manager)
                default: IOSModulesView(manager: manager)
                }
            }
            #endif
        }
    }
}

// MARK: - Built-in Tailscale

struct TailscaleSettingsView: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.openURL) private var openURL
    @State private var hostnameDraft = ""
    @FocusState private var hostnameFocused: Bool
    @State private var working = false
    @State private var failure: String?
    @State private var askLogout = false

    private var locked: Bool { manager.isRunning || manager.isTransitioning }

    var body: some View {
        List {
            Section {
                Toggle("Tailscale", isOn: Binding(
                    get: { manager.tailscaleEnabled },
                    set: { manager.tailscaleEnabled = $0 }
                ))
                if manager.tailscaleEnabled {
                    LabeledContent("设备名") {
                        TextField("rabbo-iphone", text: $hostnameDraft)
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .focused($hostnameFocused)
                            .onSubmit(commitHostname)
                    }
                }
            } footer: {
                if locked {
                    Text("断开 Rabbo 后可更改")
                } else if manager.tailscaleEnabled {
                    Text("连接 Rabbo 后运行")
                }
            }
            .disabled(locked)

            if manager.tailscaleEnabled {
                Section {
                    Toggle("仅 Tailscale", isOn: Binding(
                        get: { manager.tailscaleOnly },
                        set: { manager.tailscaleOnly = $0 }
                    ))
                } footer: {
                    Text("其他流量直连，严格目的地除外")
                }
                .disabled(locked)
            }

            if manager.tailscaleEnabled && manager.isRunning { statusSections(manager.tailscaleStatus) }
        }
        .navigationTitle("Tailscale")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("退出登录 Tailscale？", isPresented: $askLogout, titleVisibility: .visible) {
            Button("退出登录", role: .destructive) { perform { await manager.tailscaleLogout() } }
        } message: {
            Text("再次使用需要重新登录。")
        }
        .onAppear {
            hostnameDraft = manager.tailscaleHostname
        }
        .onChange(of: hostnameFocused) { _, focused in
            if !focused { commitHostname() }
        }
        .onDisappear {
            commitHostname()
        }
        .task {
            await manager.refreshTailscaleStatus()
        }
        .refreshable {
            await manager.refreshTailscaleStatus()
        }
    }

    @ViewBuilder private func statusSections(_ status: TailscaleStatus?) -> some View {
        Section {
            LabeledContent("状态", value: status?.line ?? String(localized: "正在读取状态"))
            if let tailnet = status?.tailnet, !tailnet.isEmpty {
                LabeledContent("Tailnet", value: tailnet)
            }
            if let ip = status?.ips.first {
                LabeledContent("本机地址", value: ip)
                    .contextMenu {
                        Button("拷贝地址") { UIPasteboard.general.string = ip }
                    }
            }
            if let suffix = status?.suffix, !suffix.isEmpty {
                LabeledContent("MagicDNS", value: suffix)
            }
        } footer: {
            if let note = failure ?? (status?.problem == "tailnet-lock" ? String(localized: "需要管理员确认设备签名") : nil) { Text(note.inAppLanguage) }
        }

        if let status {
            Section {
                if status.canLogin {
                    Button {
                        perform {
                            if let url = await manager.tailscaleLogin() {
                                openURL(url)
                                manager.pendingTailscaleAuthURL = nil
                            }
                        }
                    } label: {
                        HStack {
                            Text("登录…")
                            if working {
                                Spacer()
                                ProgressView().controlSize(.small)
                            }
                        }
                    }
                }
                if status.canReconnect {
                    Button("重新连接") { perform { await manager.tailscaleReconnect() } }
                }
                if status.canLogout {
                    Button("退出登录…", role: .destructive) { askLogout = true }
                }
            }
            .disabled(working)

            if !status.peers.isEmpty {
                Section("设备") {
                    ForEach(status.peers) { peer in
                        LabeledContent(peer.name, value: peer.online ? String(localized: "在线") : String(localized: "离线"))
                            .contextMenu {
                                ForEach(peer.copyItems, id: \.title) { item in
                                    Button(item.title) { UIPasteboard.general.string = item.value }
                                }
                            }
                    }
                }
            }
        }
    }

    /// Runs an action and says here why it failed: the manager's own error shows on 概览 only, where the reader is not.
    private func perform(_ work: @escaping () async -> Void) {
        guard !working else { return }
        working = true
        failure = nil
        let earlier = manager.lastError
        manager.lastError = nil
        Task {
            await work()
            failure = manager.lastError
            manager.lastError = earlier
            working = false
        }
    }

    private func commitHostname() {
        let sanitized = IOSProxyManager.sanitizeHostname(hostnameDraft)
        hostnameDraft = sanitized
        if manager.tailscaleHostname != sanitized {
            manager.tailscaleHostname = sanitized
        }
    }
}

// MARK: - Strict Destinations

private struct StrictDestinationsView: View {
    @Bindable var manager: IOSProxyManager
    @State private var newEntry = ""
    @State private var confirmRestore = false

    private var cleaned: String { newEntry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }

    var body: some View {
        List {
            Section {
                ForEach(manager.state.strictDestinations.domains, id: \.self) { domain in
                    Text(domain)
                }
                .onDelete { offsets in
                    var updated = manager.state.strictDestinations
                    updated.domains.remove(atOffsets: offsets)
                    manager.updateStrictDestinations(updated)
                }
                HStack {
                    TextField("添加域名或 IP/网段", text: $newEntry)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .onSubmit(add)
                    Button("添加", action: add)
                        .disabled(cleaned.isEmpty)
                }
            } footer: {
                Text("节点不可用时拦截，不走直连。")
            }

            if !manager.state.strictDestinations.cidrs.isEmpty {
                Section("网段") {
                    ForEach(manager.state.strictDestinations.cidrs, id: \.self) { cidr in
                        Text(cidr)
                            .monospacedDigit()
                    }
                    .onDelete { offsets in
                        var updated = manager.state.strictDestinations
                        updated.cidrs.remove(atOffsets: offsets)
                        manager.updateStrictDestinations(updated)
                    }
                }
            }

            Section {
                Button("恢复默认清单…") { confirmRestore = true }
            }
        }
        .navigationTitle("严格目的地")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("恢复默认清单", isPresented: $confirmRestore, titleVisibility: .visible) {
            Button("恢复", role: .destructive) {
                manager.updateStrictDestinations(.defaultPreset)
            }
        } message: {
            Text("自己添加的域名和网段会被移除。")
        }
    }

    private func add() {
        guard !cleaned.isEmpty else { return }
        var updated = manager.state.strictDestinations
        if Self.isIPOrCIDR(cleaned) {
            if !updated.cidrs.contains(cleaned) {
                updated.cidrs.append(cleaned)
                manager.updateStrictDestinations(updated)
            }
        } else if let host = Self.normalizedDomain(cleaned) {
            if !updated.domains.contains(host) {
                updated.domains.append(host)
                manager.updateStrictDestinations(updated)
            }
        }
        newEntry = ""
    }

    private static func isIPOrCIDR(_ text: String) -> Bool {
        if let slash = text.firstIndex(of: "/") {
            let ipPart = String(text[..<slash])
            let prefixStr = String(text[text.index(after: slash)...])
            guard let bits = Int(prefixStr) else { return false }
            if IPv4Address(ipPart) != nil { return (0...32).contains(bits) }
            if IPv6Address(ipPart) != nil { return (0...128).contains(bits) }
            return false
        }
        return IPv4Address(text) != nil || IPv6Address(text) != nil
    }

    private static func normalizedDomain(_ raw: String) -> String? {
        var s = raw
        if s.contains("://"), let host = URL(string: s)?.host {
            s = host
        } else if let slash = s.firstIndex(of: "/") {
            s = String(s[..<slash])
        }
        if let colon = s.firstIndex(of: ":") {
            s = String(s[..<colon])
        }
        s = s.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !s.isEmpty, !s.contains(" ") else { return nil }
        return s
    }
}

// MARK: - On-Demand SSID Automation

private struct AutomationSettingsView: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.scenePhase) private var scenePhase
    @State private var newSSID = ""
    @State private var currentSSID: String?
    @State private var recentSSIDs: [String] = []

    private var trusted: [String] { manager.state.automation.trustedSSIDs }
    private var cleaned: String { newSSID.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var suggestions: [String] {
        recentSSIDs.filter { !trusted.contains($0) && $0 != currentSSID }
    }

    var body: some View {
        List {
            Section {
                Toggle("按需连接", isOn: Binding(
                    get: { manager.state.automation.onDemandEnabled },
                    set: { enabled in
                        manager.state.automation.onDemandEnabled = enabled
                        Task { await manager.saveOnDemandRules(armIfEnabled: enabled) }
                    }
                ))
                .disabled(manager.isBusy || manager.vpnStatus == .disconnecting)
            } footer: {
                Text("开启后系统会自动保持连接；如需关闭 VPN，请在 App 内关闭。")
            }

            if manager.state.automation.onDemandEnabled {
                Section {
                    ForEach(trusted, id: \.self) { ssid in
                        HStack {
                            Text(ssid)
                            Spacer()
                            if ssid == currentSSID {
                                Text("当前")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .onDelete { offsets in
                        manager.state.automation.trustedSSIDs.remove(atOffsets: offsets)
                        Task { await manager.saveOnDemandRules() }
                    }
                    if let currentSSID, !trusted.contains(currentSSID) {
                        Button {
                            add(currentSSID)
                        } label: {
                            LabeledContent("添加当前 Wi-Fi", value: currentSSID)
                        }
                    }
                    HStack {
                        TextField("其他 Wi-Fi 名称", text: $newSSID)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onSubmit { add(cleaned) }
                        Button("添加") { add(cleaned) }
                            .disabled(cleaned.isEmpty)
                    }
                } header: {
                    Text("不连接的 Wi-Fi")
                }

                if !suggestions.isEmpty {
                    Section {
                        ForEach(suggestions, id: \.self) { ssid in
                            HStack {
                                Text(ssid)
                                Spacer()
                                Button("添加") { add(ssid) }
                                    .buttonStyle(.borderless)
                            }
                        }
                    } header: {
                        Text("最近连接的 Wi-Fi")
                    }
                }
            }
        }
        .navigationTitle("按需连接")
        .navigationBarTitleDisplayMode(.inline)
        .task { await refreshWiFi() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                Task { await refreshWiFi() }
            }
        }
    }

    private func refreshWiFi() async {
        currentSSID = await IOSWiFiHistory.recordCurrent()
        recentSSIDs = IOSWiFiHistory.recent
    }

    private func add(_ ssid: String) {
        let name = ssid.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        if !trusted.contains(name) {
            manager.state.automation.trustedSSIDs.append(name)
            Task { await manager.saveOnDemandRules() }
        }
        if name == cleaned {
            newSSID = ""
        }
    }
}

// MARK: - Rule Sets & Custom Rules

private struct RuleSetsSettingsView: View {
    @Bindable var manager: IOSProxyManager
    @State private var updatingNames: Set<String> = []
    @State private var errorText: String? = nil

    var body: some View {
        List {
            if manager.isRunning && !manager.ruleProviders.isEmpty {
                Section {
                    ForEach(manager.ruleProviders, id: \.name) { provider in
                        HStack {
                            Text(IOSDisplay.ruleSetName(provider.name))
                                .lineLimit(1)
                            Spacer()
                            if updatingNames.contains(provider.name) {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Text("\(provider.ruleCount)")
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("更新") {
                                Task {
                                    updatingNames.insert(provider.name)
                                    errorText = await manager.updateRuleProvider(name: provider.name)
                                    updatingNames.remove(provider.name)
                                }
                            }
                        }
                    }
                } footer: {
                    if let errorText {
                        Text(errorText.inAppLanguage)
                    }
                }
            } else if let configured = manager.state.profile?.ruleSets, !configured.isEmpty {
                Section {
                    ForEach(configured, id: \.name) { rs in
                        Text(IOSDisplay.ruleSetName(rs.name))
                    }
                }
            }
        }
        .overlay {
            if (manager.state.profile?.ruleSets ?? []).isEmpty && manager.ruleProviders.isEmpty {
                ContentUnavailableView("没有规则集", systemImage: "list.bullet")
            }
        }
        .navigationTitle("规则集")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            await manager.refreshRuleProviders()
        }
        .refreshable {
            await manager.refreshRuleProviders()
        }
    }
}

private struct CustomRulesEditorView: View {
    @Bindable var manager: IOSProxyManager
    @State private var text: String = ""

    var body: some View {
        TextEditor(text: $text)
            .font(.footnote.monospaced())
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .padding(.horizontal, 12)
            .navigationTitle(String(localized: "分流规则|page", defaultValue: "分流规则"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") {
                        manager.updateRulesText(text)
                    }
                    .disabled(text == manager.state.rules)
                }
            }
            .onAppear {
                text = manager.state.rules
            }
    }
}

// MARK: - iCloud Sync

private struct CloudSyncSettingsView: View {
    @Bindable var manager: IOSProxyManager
    @State private var confirmPull = false
    @State private var confirmPush = false

    var body: some View {
        List {
            Section {
                Toggle("iCloud 同步", isOn: Binding(
                    get: { manager.state.iCloudAutoSync },
                    set: {
                        manager.state.iCloudAutoSync = $0
                        manager.persistState()
                        manager.scheduleCloudSync()
                    }
                ))
                LabeledContent("状态", value: manager.iCloudStatusText.inAppLanguage)
            } footer: {
                Text("首次同步请在来源设备上传，另一台设备下载。应用在前台时自动同步节点、订阅、规则和出站模式。严格目的地仅在 iPhone 生效。")
            }

            Section {
                Button("立即上传") {
                    confirmPush = true
                }
                .disabled(manager.isSyncingCloud)

                Button("立即下载") {
                    confirmPull = true
                }
                .disabled(manager.isSyncingCloud)
            }
        }
        .navigationTitle("iCloud 同步")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            manager.refreshCloudAvailabilityText()
        }
        .confirmationDialog("覆盖云端配置", isPresented: $confirmPush, titleVisibility: .visible) {
            Button("立即上传", role: .destructive) { Task { await manager.syncCloud(.upload) } }
        }
        .confirmationDialog("从 iCloud 下载配置", isPresented: $confirmPull, titleVisibility: .visible) {
            Button(String(localized: "覆盖本机配置|device", defaultValue: "覆盖本机配置"), role: .destructive) {
                Task { await manager.syncCloud(.download) }
            }
        } message: {
            Text("将用云端配置替换本机的节点、订阅、规则和严格目的地（保留本机 Tailscale 身份）。")
        }
    }
}

// MARK: - Diagnostics (memory & core tuning)

private struct MobileTelemetryView: View {
    @Bindable var manager: IOSProxyManager

    var body: some View {
        List {
            if manager.isRunning, let rt = manager.runtimeSnapshot {
                Section("内存") {
                    value("隧道内存", IOSByteFormat.megabytes(rt.physFootprintBytes))
                    value("进程峰值", IOSByteFormat.megabytes(rt.peakFootprintBytes))
                    value("常驻内存", IOSByteFormat.megabytes(rt.residentBytes))
                    if let available = rt.capacityDrops?["availableBytes"] {
                        value("可用余量", IOSByteFormat.megabytes(available))
                        let level = rt.capacityDrops?["tunPressure"] ?? 0
                        value("内存压力", level == 2 ? String(localized: "高") : level == 1 ? String(localized: "偏高") : String(localized: "正常|level", defaultValue: "正常"))
                    }
                    Button("清理内核缓存") {
                        Task { await manager.triggerFreeOSMemory() }
                    }
                }

                Section(String(localized: "流量|section", defaultValue: "流量")) {
                    value("TCP 连接", count(rt.activeTCP))
                    value("UDP 连接", count(rt.activeUDP))
                    value("入站包", count(rt.packetsIn))
                    value("出站包", count(rt.packetsOut))
                    value("DNS 查询", count(rt.dnsQueries))
                }
                if let drops = rt.capacityDrops {
                    if drops["tunTcpCurrent"] != nil {
                        Section("隧道会话") {
                            value("TCP 占用 / 峰值", "\(count(drops["tunTcpCurrent", default: 0])) / \(count(drops["tunTcpPeak", default: 0]))")
                            value("其中 TCP 握手中", count(drops["tunTcpHalfOpen", default: 0]))
                            value("UDP 占用 / 峰值", "\(count(drops["tunUdpCurrent", default: 0])) / \(count(drops["tunUdpPeak", default: 0]))")
                            value("UDP 目标端口", count(drops["tunUdpPorts", default: 0]))
                            value("DNS 处理中", count(drops["tunDnsCurrent", default: 0]))
                            value("满载回收 TCP / UDP", "\(count(drops["tunTcpEvicted", default: 0])) / \(count(drops["tunUdpEvicted", default: 0]))")
                            value("入站 / 出站队列满", "\(count(drops["tunInputFull", default: 0])) / \(count(drops["tunOutputFull", default: 0]))")
                            value("UDP 拒绝或转发失败", count(drops["tunUdpFailed", default: 0]))
                        }
                    }
                    Section {
                        value("DNS 查询", count(drops["tunDnsBusy", default: 0]))
                        if drops["tunUdpFlowFull"] != nil {
                            value("UDP 端口 / 会话 / 上游", "\(count(drops["tunUdpPortFull", default: 0])) / \(count(drops["tunUdpFlowFull", default: 0])) / \(count(drops["tunUdpRouteFull", default: 0]))")
                            value("UDP 发送 / 回包队列", "\(count(drops["tunUdpSendFull", default: 0])) / \(count(drops["tunUdpReplyFull", default: 0]))")
                            if let inputLost = drops["tunInputDropped"], let outputLost = drops["tunOutputDropped"] {
                                value("隧道入站 / 出站丢包", "\(count(inputLost)) / \(count(outputLost))")
                            }
                        } else {
                            value("UDP 数据包", count(drops["tunUdpFull", default: 0]))
                        }
                        value("TCP 连接请求", count(drops["tunTcpFull", default: 0]))
                    } header: {
                        Text("隧道丢弃统计")
                    } footer: {
                        Text("队列满时会等待或重试。丢弃统计包含未能送达的请求和数据包，重传可能重复计数。重连后清零。")
                    }
                }
            }

            Section {
                tuningStepper("TCP 保活", value: \.keepAliveIdleSec, range: IOSMobileTuningBounds.keepAliveRange, step: 60) { String(localized: "\($0) 秒", locale: AppLanguage.numbers) }
                Toggle("Fake-IP", isOn: tuningBinding(\.fakeIP))
                Toggle("过滤 AAAA", isOn: tuningBinding(\.filterAAAA))
            } header: {
                Text("内核参数")
            } footer: {
                Text("重新连接后生效。")
            }
        }
        .navigationTitle(String(localized: "诊断|page", defaultValue: "诊断"))
        .navigationBarTitleDisplayMode(.inline)
        .refreshable {
            await manager.refreshRuntimeStats()
        }
    }

    private func value(_ label: LocalizedStringKey, _ text: String) -> some View {
        LabeledContent(label) {
            Text(text).monospacedDigit()
        }
    }

    private func count(_ number: some BinaryInteger) -> String {
        Int64(clamping: number).formatted(.number.locale(AppLanguage.numbers))
    }

    private func tuningBinding<T>(_ key: WritableKeyPath<IOSMobileTuning, T>) -> Binding<T> {
        Binding(
            get: { manager.state.tuning[keyPath: key] },
            set: {
                manager.state.tuning[keyPath: key] = $0
                manager.saveTuning()
            }
        )
    }

    private func tuningStepper(_ label: LocalizedStringKey, value key: WritableKeyPath<IOSMobileTuning, Int>, range: ClosedRange<Int>,
                               step: Int, format: @escaping (Int) -> String) -> some View {
        Stepper(value: tuningBinding(key), in: range, step: step) {
            LabeledContent(label) {
                Text(format(manager.state.tuning[keyPath: key])).monospacedDigit()
            }
        }
    }
}
