import Network
import SwiftUI

struct SettingsTabView: View {
    @Bindable var manager: IOSProxyManager

    private var tailscaleValue: String {
        guard manager.tailscaleEnabled else { return IOSDisplay.onOff(false) }
        if manager.isRunning, let status = manager.tailscaleStatus { return IOSDisplay.tailscale(status.state) }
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
                        LabeledContent("自定义模块", value: String(manager.state.modules.filter(\.enabled).count))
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
                        Text("分流规则")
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
                        LabeledContent("诊断") {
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
        }
    }
}

// MARK: - Built-in Tailscale

struct TailscaleSettingsView: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.openURL) private var openURL
    @State private var hostnameDraft = ""
    @FocusState private var hostnameFocused: Bool

    var body: some View {
        List {
            Section {
                Toggle("Tailscale", isOn: Binding(
                    get: { manager.tailscaleEnabled },
                    set: { manager.tailscaleEnabled = $0 }
                ))
                if manager.tailscaleEnabled {
                    LabeledContent("设备名") {
                        TextField("approute-iphone", text: $hostnameDraft)
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .focused($hostnameFocused)
                            .onSubmit(commitHostname)
                    }
                    Toggle("仅 Tailscale", isOn: Binding(
                        get: { manager.tailscaleOnly },
                        set: { manager.tailscaleOnly = $0 }
                    ))
                }
            } footer: {
                if manager.isRunning || manager.isTransitioning {
                    Text("请先断开 AppRoute，再修改设备名或连接模式。")
                } else if manager.tailscaleEnabled {
                    Text("回到概览连接 AppRoute，再到这里登录。仅 Tailscale 模式下不加载代理节点和订阅，其他流量直连，严格目的地仍受限制。")
                }
            }
            .disabled(manager.isRunning || manager.isTransitioning)

            if manager.tailscaleEnabled && manager.isRunning, let ts = manager.tailscaleStatus {
                Section {
                    LabeledContent("状态", value: IOSDisplay.tailscale(ts.state))
                    if ts.problem == "tailnet-lock" {
                        Text("Tailnet Lock 验证未通过。请让管理员确认设备签名后重新连接。").foregroundStyle(.secondary)
                    } else if ts.problem != nil {
                        Text("Tailscale 启动失败，请断开 AppRoute 后重新连接。").foregroundStyle(.secondary)
                    }
                    if let tailnet = ts.tailnet, !tailnet.isEmpty {
                        LabeledContent("Tailnet", value: tailnet)
                    }
                    if let ip = ts.ips.first {
                        LabeledContent("本机地址", value: ip)
                            .contextMenu {
                                Button("拷贝") { UIPasteboard.general.string = ip }
                            }
                    }
                    if let suffix = ts.suffix, !suffix.isEmpty {
                        LabeledContent("MagicDNS", value: suffix)
                    }
                }

                if ts.state == .needsLogin || ts.state == .expired || (ts.state == .stopped && ts.problem == nil) {
                    Section {
                        Button {
                            Task {
                                if let url = await manager.tailscaleLogin() {
                                    openURL(url)
                                    manager.pendingTailscaleAuthURL = nil
                                }
                            }
                        } label: {
                            HStack {
                                Text("登录…")
                                if manager.isLoggingInTailscale {
                                    Spacer()
                                    ProgressView().controlSize(.small)
                                }
                            }
                        }
                        .disabled(manager.isLoggingInTailscale)
                    }
                } else if ts.state == .running || ts.state == .needsApproval {
                    Section {
                        Button("重新连接") {
                            Task { await manager.tailscaleReconnect() }
                        }
                        Button("退出登录", role: .destructive) {
                            Task { await manager.tailscaleLogout() }
                        }
                    }
                }

                if !ts.peers.isEmpty {
                    Section("设备") {
                        ForEach(ts.peers) { peer in
                            LabeledContent(peer.name, value: peer.online ? "在线" : "离线")
                                .contextMenu {
                                    if let addr = peer.address {
                                        Button("拷贝地址") { UIPasteboard.general.string = addr }
                                    }
                                }
                        }
                    }
                }
            }
        }
        .navigationTitle("Tailscale")
        .navigationBarTitleDisplayMode(.inline)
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
                        Text(errorText)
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
            .navigationTitle("分流规则")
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
                LabeledContent("状态", value: manager.iCloudStatusText)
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
            Button("覆盖本机配置", role: .destructive) {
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
                    #if APPROUTE_RUST_CORE
                    value("隧道内存", IOSByteFormat.megabytes(rt.physFootprintBytes))
                    value("进程峰值", IOSByteFormat.megabytes(rt.peakFootprintBytes))
                    value("常驻内存", IOSByteFormat.megabytes(rt.residentBytes))
                    if let available = rt.capacityDrops?["availableBytes"] {
                        value("可用余量", IOSByteFormat.megabytes(available))
                        let level = rt.capacityDrops?["tunPressure"] ?? 0
                        value("内存压力", level == 2 ? "高" : level == 1 ? "偏高" : "正常")
                    }
                    Button("清理内核缓存") {
                        Task { await manager.triggerFreeOSMemory() }
                    }
                    #else
                    LabeledContent("隧道内存") {
                        Text("\(IOSByteFormat.megabytes(rt.physFootprintBytes)) / 50 MiB")
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    value("峰值", IOSByteFormat.megabytes(rt.peakFootprintBytes))
                    value("Go 堆", IOSByteFormat.megabytes(rt.goHeapInuseBytes))
                    value("Go 系统内存", IOSByteFormat.megabytes(rt.goSysBytes))
                    value("GC 次数", "\(rt.goNumGC)")
                    value("Goroutine", "\(rt.goGoroutines)")
                    Button("释放空闲内存") {
                        Task { await manager.triggerFreeOSMemory() }
                    }
                    #endif
                }

                Section("流量") {
                    #if !APPROUTE_RUST_CORE
                    value("网卡", rt.defaultIface ?? "—")
                    #endif
                    value("TCP 连接", "\(rt.activeTCP)")
                    value("UDP 连接", "\(rt.activeUDP)")
                    value("入站包", "\(rt.packetsIn)")
                    value("出站包", "\(rt.packetsOut)")
                    value("DNS 查询", "\(rt.dnsQueries)")
                }
                if let drops = rt.capacityDrops {
                    if drops["tunTcpCurrent"] != nil {
                        Section("隧道会话") {
                            value("TCP 占用 / 峰值", "\(drops["tunTcpCurrent", default: 0]) / \(drops["tunTcpPeak", default: 0])")
                            value("其中 TCP 握手中", String(drops["tunTcpHalfOpen", default: 0]))
                            value("UDP 占用 / 峰值", "\(drops["tunUdpCurrent", default: 0]) / \(drops["tunUdpPeak", default: 0])")
                            value("UDP 目标端口", String(drops["tunUdpPorts", default: 0]))
                            value("DNS 处理中", String(drops["tunDnsCurrent", default: 0]))
                            value("满载回收 TCP / UDP", "\(drops["tunTcpEvicted", default: 0]) / \(drops["tunUdpEvicted", default: 0])")
                            value("入站 / 出站队列满", "\(drops["tunInputFull", default: 0]) / \(drops["tunOutputFull", default: 0])")
                            value("UDP 拒绝或转发失败", String(drops["tunUdpFailed", default: 0]))
                        }
                    }
                    Section {
                        value("DNS 查询", String(drops["tunDnsBusy", default: 0]))
                        if drops["tunUdpFlowFull"] != nil {
                            value("UDP 端口 / 会话 / 上游", "\(drops["tunUdpPortFull", default: 0]) / \(drops["tunUdpFlowFull", default: 0]) / \(drops["tunUdpRouteFull", default: 0])")
                            value("UDP 发送 / 回包队列", "\(drops["tunUdpSendFull", default: 0]) / \(drops["tunUdpReplyFull", default: 0])")
                            if let inputLost = drops["tunInputDropped"], let outputLost = drops["tunOutputDropped"] {
                                value("隧道入站 / 出站丢包", "\(inputLost) / \(outputLost)")
                            }
                        } else {
                            value("UDP 数据包", String(drops["tunUdpFull", default: 0]))
                        }
                        value("TCP 连接请求", String(drops["tunTcpFull", default: 0]))
                    } header: {
                        Text("隧道丢弃统计")
                    } footer: {
                        Text("队列满时会等待或重试。丢弃统计包含未能送达的请求和数据包，重传可能重复计数。重连后清零。")
                    }
                }
            }

            Section {
                #if !APPROUTE_RUST_CORE
                tuningStepper("Go 内存上限", value: \.memLimitMiB, range: IOSMobileTuningBounds.memLimitRange, step: 2) { "\($0) MiB" }
                tuningStepper("GOGC", value: \.gogc, range: IOSMobileTuningBounds.gogcRange, step: 5) { "\($0)%" }
                #endif
                tuningStepper("TCP 保活", value: \.keepAliveIdleSec, range: IOSMobileTuningBounds.keepAliveRange, step: 60) { "\($0) 秒" }
                Toggle("Fake-IP", isOn: tuningBinding(\.fakeIP))
                Toggle("过滤 AAAA", isOn: tuningBinding(\.filterAAAA))
            } header: {
                Text("内核参数")
            } footer: {
                Text("重新连接后生效。")
            }
        }
        .navigationTitle("诊断")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable {
            await manager.refreshRuntimeStats()
        }
    }

    private func value(_ label: String, _ text: String) -> some View {
        LabeledContent(label) {
            Text(text).monospacedDigit()
        }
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

    private func tuningStepper(_ label: String, value key: WritableKeyPath<IOSMobileTuning, Int>, range: ClosedRange<Int>,
                               step: Int, format: @escaping (Int) -> String) -> some View {
        Stepper(value: tuningBinding(key), in: range, step: step) {
            LabeledContent(label) {
                Text(format(manager.state.tuning[keyPath: key])).monospacedDigit()
            }
        }
    }
}
