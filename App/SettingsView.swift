import SwiftUI
import UniformTypeIdentifiers

/// Which Settings tab opens next: the menu bar panel's Tailscale item asks for its tab before it opens Settings.
@MainActor
final class SettingsNavigation: ObservableObject {
    static let shared = SettingsNavigation()
    @Published var tab: SettingsView.Tab?
}

/// The Settings scene (⌘,): set-once preferences only. Every control applies at once; nodes, groups and rules are data
/// and live in the main window.
struct SettingsView: View {
    enum Tab: String {
        case general, tailscale, advanced, cloud
    }

    @EnvironmentObject private var controller: ProxyController
    @State private var tab = Tab(rawValue: LaunchOptions.settingsTab ?? "") ?? .general
    @ObservedObject private var navigation = SettingsNavigation.shared

    var body: some View {
        TabView(selection: $tab) {
            GeneralSettings()
                .tabItem { Label("通用", systemImage: "gearshape") }
                .tag(Tab.general)
            TailscaleSettings()
                .tabItem { Label("Tailscale", systemImage: "point.3.connected.trianglepath.dotted") }
                .tag(Tab.tailscale)
            MacCloudSettings(cloud: controller.cloud)
                .tabItem { Label("iCloud", systemImage: "icloud") }
                .tag(Tab.cloud)
            AdvancedSettings()
                .tabItem { Label("高级", systemImage: "gearshape.2") }
                .tag(Tab.advanced)
        }
        .frame(width: 480)
        // Asked for by the menu bar panel; taken once, so the next opening of Settings is where the owner left it.
        .onChange(of: navigation.tab, initial: true) { _, requested in
            guard let requested else { return }
            tab = requested
            navigation.tab = nil
        }
    }
}

/// A grouped form whose window height follows its content up to `maxHeight`, then scrolls (like System Settings): the
/// menu bar list grows with the number of groups.
struct SettingsForm<Content: View>: View {
    static var maxHeight: CGFloat { 520 }
    @State private var contentHeight: CGFloat = 400
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            Form { content }
                .formStyle(.grouped)
                .scrollDisabled(true)
                .fixedSize(horizontal: false, vertical: true)
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { contentHeight = $0 }
        }
        .frame(height: min(contentHeight, Self.maxHeight))
    }
}

private struct GeneralSettings: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var menuBar: MenuBarSettings
    @StateObject private var loginItem = LoginItem()
    @State private var isApplyingEnhanced = false
    @State private var isApplyingMixedPort = false
    @State private var mixedPortText = "\(CoreDefaults.mixedPort)"
    @State private var mixedPortError: String?
    @State private var copiedShellCommand = false
    /// A fixture run starts from `--appearance` and never reads or writes the owner's stored choice.
    @State private var appearance = AppearanceChoice.atLaunch(isFixture: LaunchOptions.isFixture, flag: LaunchOptions.appearance)
    @StateObject private var importFlow = ConfigurationImportFlow()
    @State private var exportError: String?
    @State private var isExporting = false

    var body: some View {
        SettingsForm {
            appearanceSection
            loginSection
            menuBarSection
            if controller.canEditPolicies { configurationSection }
            if controller.isExtensionReady { networkSection }
        }
        .onAppear { loginItem.refresh() }
        .configurationImport(importFlow)
        .alert("无法导出配置", isPresented: Binding(get: { exportError != nil }, set: { if !$0 { exportError = nil } })) {
            Button("好") {}
        } message: {
            Text(exportError?.inAppLanguage ?? "")
        }
    }

    private var configurationSection: some View {
        Section {
            LabeledContent("配置") {
                HStack {
                    Button("导出…", action: exportConfiguration)
                        .disabled(isExporting)
                    Button("导入…", action: chooseImport)
                        .disabled(importFlow.isWorking)
                }
            }
        }
    }

    private func exportConfiguration() {
        isExporting = true
        Task {
            exportError = await ConfigurationExport.run(controller: controller, menuBar: menuBar)
            isExporting = false
        }
    }

    private func chooseImport() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.rabboConfiguration, .json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard let window = NSApp.keyWindow else {
            if panel.runModal() == .OK, let url = panel.url { importFlow.start(url: url) }
            return
        }
        panel.beginSheetModal(for: window) { response in
            guard response == .OK, let url = panel.url else { return }
            importFlow.start(url: url)
        }
    }

    private var loginSection: some View {
        Section {
            Toggle("登录时打开 Rabbo", isOn: Binding(get: { loginItem.presentation.isOn }, set: { loginItem.set($0) }))
        } footer: {
            if loginItem.presentation.needsApproval {
                HStack {
                    Text("需要在系统设置中允许")
                    Button("打开登录项设置") { NSWorkspace.shared.open(SystemSettingsLinks.loginItems) }
                        .controlSize(.small)
                }
            } else if let error = loginItem.error {
                Text(error.inAppLanguage)
            }
        }
    }

    private var appearanceSection: some View {
        Section {
            Picker("外观", selection: Binding(get: { appearance }, set: { setAppearance($0) })) {
                ForEach(AppearanceChoice.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.menu)
        }
    }

    private func setAppearance(_ choice: AppearanceChoice) {
        appearance = choice
        choice.apply()
        if !LaunchOptions.isFixture { choice.store() }
    }

    private var menuBarSection: some View {
        // Names come from the stored profile, so the choice can be made while Rabbo is off.
        let candidates = menuBar.candidates(profile: controller.configuration.profile)
        return Section {
            ForEach(candidates, id: \.name) { candidate in
                let shown = menuBar.isShown(candidate.name, among: candidates)
                Toggle(ProxyTypeLabel.displayName(candidate.name), isOn: Binding(get: { shown }, set: { _ in menuBar.toggle(candidate.name, among: candidates) }))
                    .toggleStyle(.checkbox)
                    .disabled(!shown && !menuBar.canShowMore(among: candidates))
            }
        } header: {
            Text("在菜单栏显示的策略组")
        } footer: {
            if !menuBar.canShowMore(among: candidates) { Text("最多 \(MenuBarGroups.maxShown) 个") }
        }
    }

    private var networkSection: some View {
        Section {
            Toggle("增强模式", isOn: Binding(get: { controller.enhancedModeOn }, set: { setEnhanced($0) }))
                .disabled(isApplyingEnhanced)
                // Only a running Rabbo reconnects when this is switched.
                .help(controller.isRunning ? "按域名分流更准确\n切换时会重新连接" : "按域名分流更准确")
            if controller.canEditPolicies {
                Toggle("本地代理端口", isOn: Binding(get: { controller.mixedPort != nil }, set: { setMixedProxyEnabled($0) }))
                    .disabled(isApplyingMixedPort)
                    .help("在 127.0.0.1 同时提供 HTTP 与 SOCKS5 代理，供终端与命令行工具使用")
                if let activePort = controller.mixedPort {
                    LabeledContent("端口") {
                        HStack(spacing: 8) {
                            if let mixedPortError {
                                Text(mixedPortError.inAppLanguage)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            TextField("", text: $mixedPortText)
                                .labelsHidden()
                                .textFieldStyle(.roundedBorder)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 76)
                                .disabled(isApplyingMixedPort)
                                .onSubmit { applyMixedPortInput() }
                            if mixedPortText.trimmingCharacters(in: .whitespacesAndNewlines) != "\(activePort)" {
                                Button(String(localized: "应用|apply", defaultValue: "应用")) { applyMixedPortInput() }
                                    .disabled(isApplyingMixedPort)
                            }
                        }
                    }
                    LabeledContent("终端命令") {
                        Button(copiedShellCommand ? "已拷贝" : "拷贝") { copyShellCommand(port: activePort) }
                            .help(MixedProxy.shellCommand(port: activePort))
                    }
                }
            }
        }
        .onAppear { syncMixedPortText() }
        .onChange(of: controller.mixedPort) { syncMixedPortText() }
    }

    private func syncMixedPortText() {
        if let active = controller.mixedPort {
            mixedPortText = "\(active)"
        }
    }

    private func setMixedProxyEnabled(_ on: Bool) {
        mixedPortError = nil
        let targetPort: Int?
        if on {
            switch MixedProxy.validatePort(mixedPortText) {
            case .success(let parsed): targetPort = parsed
            case .failure: targetPort = CoreDefaults.mixedPort
            }
        } else {
            targetPort = nil
        }
        isApplyingMixedPort = true
        Task {
            mixedPortError = await controller.setMixedPort(targetPort)
            isApplyingMixedPort = false
            syncMixedPortText()
        }
    }

    private func applyMixedPortInput() {
        switch MixedProxy.validatePort(mixedPortText) {
        case .failure(let error):
            mixedPortError = error.message
        case .success(let port):
            mixedPortError = nil
            isApplyingMixedPort = true
            Task {
                mixedPortError = await controller.setMixedPort(port)
                isApplyingMixedPort = false
                syncMixedPortText()
            }
        }
    }

    private func copyShellCommand(port: Int) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(MixedProxy.shellCommand(port: port), forType: .string)
        copiedShellCommand = true
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            copiedShellCommand = false
        }
    }

    private func setEnhanced(_ on: Bool) {
        isApplyingEnhanced = true
        Task {
            await controller.setEnhancedMode(on)
            isApplyingEnhanced = false
        }
    }
}

private struct AdvancedSettings: View {
    @EnvironmentObject private var controller: ProxyController
    @State private var coreVersion: String?
    @State private var exportError: String?
    @State private var confirmDeactivate = false
    @StateObject private var agents = AgentSetup()

    private var coreRunning: Bool { controller.isCoreRunning }

    /// Why the activation failed, as the tooltip of the value.
    private var extensionFailure: String? {
        if case .failed(let reason) = controller.extensionState { return reason }
        return nil
    }

    var body: some View {
        SettingsForm {
            Section {
                LabeledContent("系统扩展") {
                    HStack {
                        Text(controller.extensionState.settingsLine).foregroundStyle(.secondary)
                            .help(extensionFailure?.inAppLanguage ?? "")
                        ExtensionActivationActions()
                        if controller.extensionState.canDeactivate {
                            Button("移除…") { confirmDeactivate = true }
                                .disabled(LaunchOptions.isFixture)
                        }
                    }
                }
                LabeledContent("内核") {
                    Text(SettingsText.kernelState(running: coreRunning))
                        .foregroundStyle(.secondary)
                }
                .help(SettingsText.kernelVersion(coreVersion, running: coreRunning) ?? "")
            }
            agentSection
            Section {
                LabeledContent("日志文件夹") {
                    Button("在访达中显示") { NSWorkspace.shared.open(SharedPaths.logDirectory) }
                }
                LabeledContent("诊断信息") {
                    Button("导出…") { exportDiagnostics() }
                }
            }
        }
        .onAppear { agents.refresh() }
        .task(id: coreRunning) { coreVersion = coreRunning ? await controller.coreVersion() : nil }
        .alert("移除系统扩展？", isPresented: $confirmDeactivate) {
            Button("移除", role: .destructive) {
                AgentSetup.removeLinks()
                agents.refresh()
                Task { await controller.deactivateExtension() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("会停止代理并从系统移除 Rabbo 的网络扩展\(agents.hasOwnLinks ? String(localized: "，同时删除终端命令和全局 skill 的链接") : "")。之后需要重新激活才能使用。")
        }
        .alert("无法导出诊断信息", isPresented: Binding(get: { exportError != nil }, set: { if !$0 { exportError = nil } })) {
            Button("好") {}
        } message: {
            Text(exportError?.inAppLanguage ?? "")
        }
    }

    private var agentSection: some View {
        Section {
            if agents.isCommandFromHomebrew {
                LabeledContent("终端命令 rabbo") { Text("由 Homebrew 安装").foregroundStyle(.secondary) }
            } else {
                Toggle("终端命令 rabbo", isOn: Binding(get: { agents.isCommandOn }, set: { agents.setCommand($0) }))
                    .disabled(agents.isWorking)
            }
            Toggle("全局 skill", isOn: Binding(get: { agents.isSkillOn }, set: { agents.setSkill($0) }))
                .disabled(agents.isWorking || (!agents.hasAgents && !agents.isSkillOn))
                .help(agents.hasAgents ? "Codex、Claude 和 Antigravity 在任何对话里都能想到 Rabbo" : "没有找到 Codex、Claude 或 Antigravity")
        } header: {
            Text("命令行与 Agent")
        } footer: {
            if let error = agents.error { Text(error.inAppLanguage) }
        }
    }

    private func exportDiagnostics() {
        Task {
            let input = await controller.diagnosticsInput()
            let panel = NSSavePanel()
            panel.allowedContentTypes = [.zip]
            panel.nameFieldStringValue = DiagnosticsBundle.fileName(date: input.date)
            panel.message = String(localized: "包含节点名称和规则，不含密钥和订阅地址。")
            panel.canCreateDirectories = true
            // A sheet on the Settings window, so it stays with the window the owner clicked in.
            let url: URL? = await withCheckedContinuation { continuation in
                if let window = NSApp.keyWindow {
                    panel.beginSheetModal(for: window) { continuation.resume(returning: $0 == .OK ? panel.url : nil) }
                } else {
                    continuation.resume(returning: panel.runModal() == .OK ? panel.url : nil)
                }
            }
            guard let url else { return }
            do {
                try DiagnosticsBundle.zip(for: input).write(to: url, options: .atomic)
            } catch {
                exportError = error.localizedDescription
            }
        }
    }
}
