import AppKit
import SwiftUI
import UniformTypeIdentifiers

extension UTType {
    /// `.rabbo`, declared in `project.yml` (exported type and document type). JSON inside, encrypted when it carries secrets.
    static let rabboConfiguration = UTType(exportedAs: AppIdentifiers.configurationUTTypeID, conformingTo: .json)
}

// MARK: Export

/// The save panel's accessory (MIG1): whether the file carries nodes and subscription addresses and, if it does, the password that
/// encrypts it. The password is read once when the panel closes and the fields are emptied; it is kept nowhere else.
@MainActor
final class ConfigurationExportAccessory: NSObject, NSOpenSavePanelDelegate {
    let view: NSGridView
    private let checkbox = NSButton(checkboxWithTitle: String(localized: "包含节点和订阅地址"), target: nil, action: nil)
    private let password = NSSecureTextField()
    private let confirmation = NSSecureTextField()
    /// The panel the accessory is in, resized when the password rows come and go.
    weak var panel: NSSavePanel?

    override init() {
        let passwordLabel = NSTextField(labelWithString: String(localized: "密码："))
        let confirmationLabel = NSTextField(labelWithString: String(localized: "确认密码："))
        view = NSGridView(views: [
            [NSGridCell.emptyContentView, checkbox],
            [passwordLabel, password],
            [confirmationLabel, confirmation],
        ])
        super.init()
        view.rowSpacing = 8
        view.columnSpacing = 8
        view.column(at: 0).xPlacement = .trailing
        view.column(at: 1).xPlacement = .leading
        view.rowAlignment = .firstBaseline
        checkbox.state = .on
        checkbox.target = self
        checkbox.action = #selector(toggled)
        for field in [password, confirmation] {
            field.widthAnchor.constraint(equalToConstant: 200).isActive = true
        }
        resize()
    }

    var includesSecrets: Bool { checkbox.state == .on }
    var passwordText: String { password.stringValue }

    func clear() {
        password.stringValue = ""
        confirmation.stringValue = ""
    }

    /// The password field takes the keyboard when the panel opens.
    func focusPassword() {
        panel?.makeFirstResponder(password)
    }

    @objc private func toggled() {
        // Hidden, not greyed: a file without secrets has no password.
        view.row(at: 1).isHidden = !includesSecrets
        view.row(at: 2).isHidden = !includesSecrets
        resize()
        if includesSecrets { focusPassword() }
    }

    private func resize() {
        view.setFrameSize(NSSize(width: max(view.fittingSize.width + 40, 300), height: view.fittingSize.height + 20))
        panel?.layoutIfNeeded()
    }

    /// A refusal here keeps the panel open and shows the message in an alert, so a mistyped password never costs the file name.
    func panel(_ sender: Any, validate url: URL) throws {
        guard includesSecrets else { return }
        if let problem = ConfigurationFile.passwordProblem(password.stringValue, confirmation: confirmation.stringValue) {
            throw Self.problem(problem)
        }
    }

    private static func problem(_ text: String) -> NSError {
        NSError(domain: "\(AppIdentifiers.macAppBundleID).export", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}

@MainActor
enum ConfigurationExport {
    /// Asks where to save and how, then writes the file. Returns why it could not, or nil (also when the panel is cancelled).
    static func run(controller: ProxyController, menuBar: MenuBarSettings) async -> String? {
        let accessory = ConfigurationExportAccessory()
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.rabboConfiguration]
        panel.nameFieldStringValue = ConfigurationFile.fileName(date: Date())
        panel.message = String(localized: "忘记密码将无法打开此文件")
        panel.canCreateDirectories = true
        panel.accessoryView = accessory.view
        panel.delegate = accessory
        accessory.panel = panel
        // A sheet on the window the owner clicked in (Settings), like the diagnostics export.
        let url: URL? = await withCheckedContinuation { continuation in
            if let window = NSApp.keyWindow {
                panel.beginSheetModal(for: window) { continuation.resume(returning: $0 == .OK ? panel.url : nil) }
                DispatchQueue.main.async { accessory.focusPassword() }
            } else {
                DispatchQueue.main.async { accessory.focusPassword() }
                continuation.resume(returning: panel.runModal() == .OK ? panel.url : nil)
            }
        }
        let includeSecrets = accessory.includesSecrets
        let password = includeSecrets ? accessory.passwordText : nil
        accessory.clear()
        guard let url else { return nil }
        let document = ConfigurationDocument.make(
            from: controller.configuration, enhancedMode: EnhancedModeSwitch.isOn(), menuBarGroups: menuBar.chosen,
            includeSecrets: includeSecrets,
            appVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?")
        do {
            // The key derivation takes a few hundred milliseconds.
            let data = try await Task.detached { try ConfigurationFile.encode(document, password: password) }.value
            try data.write(to: url, options: .atomic)
            if includeSecrets { try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path) }
            return nil
        } catch {
            return error.localizedDescription
        }
    }
}

// MARK: Import

/// Configuration files the system handed to the app (a double-click, a drop on the window) wait here until the main window takes
/// them, like `LinkInbox`. Only paths are kept; the file is read when the sheet opens.
@MainActor
final class ConfigurationImportInbox: ObservableObject {
    static let shared = ConfigurationImportInbox()
    @Published private(set) var pending: [URL] = []

    /// Takes the `.rabbo` files among `urls`; returns whether there were any.
    @discardableResult
    func receive(_ urls: [URL]) -> Bool {
        let files = urls.filter { $0.isFileURL && $0.pathExtension.lowercased() == ConfigurationFile.fileExtension }
        pending.append(contentsOf: files)
        return !files.isEmpty
    }

    func removeFirst() {
        if !pending.isEmpty { pending.removeFirst() }
    }
}

/// One import from the file to the result, shared by Settings' 导入… and the main window (double-click, drop). The configuration the
/// import replaced waits in `outcome` for 撤销导入 and is dropped with it; nothing is written to disk for it. The file's contents
/// are never logged.
@MainActor
final class ConfigurationImportFlow: ObservableObject {
    enum Phase {
        /// An encrypted file, waiting for its password.
        case locked(ConfigurationFile.Envelope)
        case summary(ConfigurationDocument)
    }

    /// What 撤销导入 puts back.
    struct Undo {
        var configuration: ProxyConfiguration
        var menuBarGroups: [String]?
        var enhancedMode: Bool
    }

    enum Outcome {
        case imported(Undo, warning: String?)
        case failed(String)
        case undoFailed(String)
    }

    @Published private(set) var phase: Phase?
    @Published private(set) var fileName = ""
    @Published private(set) var passwordIsWrong = false
    @Published private(set) var isWorking = false
    @Published var outcome: Outcome?

    func summary(replacing current: ProxyConfiguration) -> ConfigurationImportSummary? {
        guard case let .summary(document) = phase else { return nil }
        return .make(document, currentEnhanced: EnhancedModeSwitch.isOn(), replacing: current)
    }

    var isIdle: Bool { phase == nil && outcome == nil && !isWorking }

    /// Reads the file and moves on to the password or the summary; a file that is no configuration ends in an alert.
    func start(url: URL) {
        guard !isWorking else { return }
        isWorking = true
        fileName = url.deletingPathExtension().lastPathComponent
        Task {
            let result = await Task.detached { () -> Result<ConfigurationFile.Opened, Error> in
                Result {
                    let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                    guard size <= ConfigurationFile.maxBytes else { throw ConfigurationFile.Failure.unreadable }
                    return try ConfigurationFile.open(try Data(contentsOf: url))
                }
            }.value
            isWorking = false
            switch result {
            case let .success(.locked(envelope)): show(.locked(envelope))
            case let .success(.document(document)): show(.summary(document))
            case let .failure(error): outcome = .failed(Self.message(error))
            }
        }
    }

    /// For design review: opens the sheet on a document made in memory.
    func show(fileName: String? = nil, _ phase: Phase) {
        if let fileName { self.fileName = fileName }
        passwordIsWrong = false
        self.phase = phase
    }

    func unlock(password: String) {
        guard case let .locked(envelope) = phase, !isWorking else { return }
        isWorking = true
        passwordIsWrong = false
        Task {
            let result = await Task.detached { Result { try ConfigurationFile.unlock(envelope, password: password) } }.value
            isWorking = false
            switch result {
            case let .success(document): phase = .summary(document)
            case let .failure(error):
                if (error as? ConfigurationFile.Failure) == .wrongPassword {
                    passwordIsWrong = true
                } else {
                    await finish(with: .failed(Self.message(error)))
                }
            }
        }
    }

    func cancel() {
        guard !isWorking else { return }
        phase = nil
    }

    /// 替换当前配置: the candidate goes through the same validated commit as every other change (`replaceConfiguration`), so the core
    /// takes it whole or the configuration stays as it was.
    func apply(controller: ProxyController, menuBar: MenuBarSettings) {
        guard case let .summary(document) = phase, !isWorking else { return }
        isWorking = true
        Task {
            let plan = document.importPlan(replacing: controller.configuration)
            let menuBefore = menuBar.chosen
            let enhancedBefore = EnhancedModeSwitch.isOn()
            let result: Outcome
            switch await controller.replaceConfiguration(with: plan.configuration) {
            case let .refused(reason):
                result = .failed(reason)
            case let .replaced(previous, warning):
                menuBar.replace(chosen: plan.menuBarGroups)
                if document.enhancedMode != enhancedBefore { await controller.setEnhancedMode(document.enhancedMode) }
                result = .imported(Undo(configuration: previous, menuBarGroups: menuBefore, enhancedMode: enhancedBefore), warning: warning)
            }
            await finish(with: result)
        }
    }

    /// Closes the sheet first: an alert asked for while the sheet is still on screen is dropped.
    private func finish(with result: Outcome) async {
        phase = nil
        isWorking = false
        try? await Task.sleep(for: .milliseconds(350))
        outcome = result
    }

    /// 撤销导入: puts the replaced configuration back through the same path, once.
    func undo(_ undo: Undo, controller: ProxyController, menuBar: MenuBarSettings) {
        guard !isWorking else { return }
        isWorking = true
        Task {
            let enhancedNow = EnhancedModeSwitch.isOn()
            switch await controller.replaceConfiguration(with: undo.configuration) {
            case let .refused(reason):
                outcome = .undoFailed(reason)
            case .replaced:
                menuBar.replace(chosen: undo.menuBarGroups)
                if undo.enhancedMode != enhancedNow { await controller.setEnhancedMode(undo.enhancedMode) }
            }
            isWorking = false
        }
    }

    private static func message(_ error: Error) -> String {
        (error as? ConfigurationFile.Failure)?.errorDescription ?? String(localized: "无法读取此文件")
    }
}

/// The sheet and the result alerts of an import, for any view that hosts one.
private struct ConfigurationImportModifier: ViewModifier {
    @ObservedObject var flow: ConfigurationImportFlow
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var menuBar: MenuBarSettings

    func body(content: Content) -> some View {
        content
            .sheet(isPresented: Binding(get: { flow.phase != nil }, set: { if !$0 { flow.cancel() } })) {
                ConfigurationImportSheet(flow: flow)
            }
            .alert(alertTitle, isPresented: Binding(get: { flow.outcome != nil }, set: { if !$0 { flow.outcome = nil } })) {
                // 好 first and plain: Return confirms it, and a reflex Return never undoes.
                Button("好") {}
                if case let .imported(undo, _) = flow.outcome {
                    Button("撤销导入") { flow.undo(undo, controller: controller, menuBar: menuBar) }
                }
            } message: {
                switch flow.outcome {
                case let .imported(_, warning?): Text(warning.inAppLanguage)
                case let .failed(reason), let .undoFailed(reason): Text(reason.inAppLanguage)
                default: EmptyView()
                }
            }
    }

    private var alertTitle: String {
        switch flow.outcome {
        case .imported: String(localized: "配置已导入")
        case .undoFailed: String(localized: "无法撤销")
        default: String(localized: "无法导入")
        }
    }
}

extension View {
    func configurationImport(_ flow: ConfigurationImportFlow) -> some View {
        modifier(ConfigurationImportModifier(flow: flow))
    }
}

struct ConfigurationImportSheet: View {
    @ObservedObject var flow: ConfigurationImportFlow
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var menuBar: MenuBarSettings
    /// Lives in this view only and is emptied as soon as it has been handed on.
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    content
                } header: {
                    Text("导入“\(flow.fileName)”")
                        .font(.headline)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                } footer: {
                    // Always there while asking, so the wrong-password line does not make the sheet grow.
                    if case .locked = flow.phase {
                        Text("密码不对").foregroundStyle(.red).opacity(flow.passwordIsWrong ? 1 : 0)
                    }
                }
            }
            .formStyle(.grouped)
            .disabled(flow.isWorking)
            HStack {
                if flow.isWorking { ProgressView().controlSize(.small) }
                Spacer()
                Button("取消", role: .cancel) { flow.cancel() }.keyboardShortcut(.cancelAction)
                if case .locked = flow.phase {
                    Button("继续", action: unlock)
                        .keyboardShortcut(.defaultAction)
                        .disabled(password.isEmpty || flow.isWorking)
                } else {
                    Text("替换含节点的配置会覆盖已编辑的节点。").font(.caption)
                    Button("替换当前配置") { flow.apply(controller: controller, menuBar: menuBar) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(flow.isWorking)
                }
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 460)
        .interactiveDismissDisabled(flow.isWorking)
        .onChange(of: password) { flow.clearWrongPassword() }
        .onChange(of: flow.passwordIsWrong) { if flow.passwordIsWrong { passwordFocused = true } }
        .onAppear { passwordFocused = true }
        .onDisappear { password = "" }
    }

    @ViewBuilder private var content: some View {
        if case .locked = flow.phase {
            SecureField("密码", text: $password)
                .focused($passwordFocused)
                .onSubmit(unlock)
        } else if let summary = flow.summary(replacing: controller.configuration) {
            ForEach(summary.rows) { row in
                LabeledContent(row.label) { Text(row.value).monospacedDigit() }
                    .help(row.help ?? "")
            }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        let entered = password
        password = ""
        flow.unlock(password: entered)
    }
}

extension ConfigurationImportFlow {
    /// Typing after a wrong password takes the message away.
    func clearWrongPassword() {
        if passwordIsWrong { passwordIsWrong = false }
    }
}

/// Design review only (`--show import-config`, `import-password`): the sheet on the sample configuration, never a file from disk.
@MainActor
enum ConfigurationImportReview {
    static func present(on flow: ConfigurationImportFlow, controller: ProxyController, locked: Bool) async {
        let document = ConfigurationDocument.make(from: controller.configuration, enhancedMode: false, menuBarGroups: nil, includeSecrets: true,
                                                  appVersion: "0.1.0")
        if locked, let data = try? ConfigurationFile.encode(document, password: "review"),
           case let .locked(envelope)? = try? ConfigurationFile.open(data) {
            flow.show(fileName: "Rabbo 配置 2026-10-09", .locked(envelope))
        } else {
            flow.show(fileName: "Rabbo 配置 2026-10-09", .summary(document))
        }
    }
}
