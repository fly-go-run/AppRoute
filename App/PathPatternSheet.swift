import AppKit
import SwiftUI

/// 按路径添加… and the edit of a path entry (AP3): the pattern, the name and the recent processes the pattern would catch.
struct PathPatternSheet: View {
    /// The entry being edited, nil for a new one.
    let editing: (pattern: String, name: String)?
    /// Opened from a process (AP4): the path is already there, so the field is not selected on open.
    private let isPrefilled: Bool

    @EnvironmentObject private var flows: FlowStore
    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    @Environment(\.dismiss) private var dismiss
    @State private var form: PathPatternForm
    @FocusState private var pathFocused: Bool

    /// `prefill` is the executable path of the process the sheet starts from (AP4); it applies to a new entry only.
    init(editing: (pattern: String, name: String)?, prefill: String? = nil, existing: [String]) {
        self.editing = editing
        isPrefilled = editing == nil && prefill != nil
        var form = editing == nil && prefill != nil
            ? PathPatternForm(existing: existing, prefillingExecutable: prefill!)
            : PathPatternForm(existing: existing, editing: editing)
        // Design review (`--show add-app-path`): the sheet opens with a path typed in.
        if LaunchOptions.isFixture, LaunchOptions.show == "add-app-path", editing == nil { form.path = "/tmp/onefile_*/Security_release_mac.bin" }
        _form = State(initialValue: form)
    }

    /// The recent flows, newest first.
    private var recentRecords: [FlowRecord] {
        (flows.recent.map(\.record) + flows.apps.flatMap { $0.recent.map(\.record) })
            .sorted { $0.timestamp > $1.timestamp }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    // Vertical, so a long path wraps and its file name stays visible beside 名称.
                    TextField("路径", text: $form.path, prompt: Text("/opt/tools/*"), axis: .vertical)
                        .lineLimit(1...3)
                        .multilineTextAlignment(.trailing)
                        .font(.body.monospaced())
                        .focused($pathFocused)
                        .autocorrectionDisabled()
                        .onSubmit(showStoredForm)
                    if form.offersScope {
                        LabeledContent("匹配") {
                            NeutralSegmentedControl<PathPatternForm.Scope?>(
                                segments: [.init(value: .exact, label: String(localized: "完整路径")), .init(value: .pattern, label: String(localized: "通配路径"))],
                                selection: Binding(get: { form.scope }, set: { if let scope = $0 { form.use(scope) } }),
                                accessibilityLabel: String(localized: "匹配"), fillsWidth: false)
                        }
                    }
                    TextField("名称", text: Binding(get: { form.name }, set: { form.setName($0) }),
                              prompt: Text(form.resolvedName))
                } header: {
                    Text(editing == nil ? "按路径添加" : "编辑路径").font(.headline).foregroundStyle(.primary)
                } footer: {
                    if let problem = form.problem { Text(problem.message.inAppLanguage).foregroundStyle(.red) }
                }
                if let preview = form.preview(records: recentRecords, policies: controller.configuration.policies) {
                    Section {
                        if preview.paths.isEmpty {
                            Text("最近没有匹配的进程").foregroundStyle(.secondary)
                        } else {
                            ForEach(preview.paths, id: \.self) { path in
                                Text(path)
                                    .font(.callout.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .help(path)
                            }
                            if preview.hasMore { Text("等 \(preview.total) 个").foregroundStyle(.secondary) }
                        }
                    } header: { SectionHeader(String(localized: "进程|many", defaultValue: "进程")) }
                }
                if let editing {
                    Section {
                        Button("删除…", role: .destructive) {
                            // The window asks once this sheet is gone: an alert cannot sit over a sheet that is closing.
                            let request = NavigationModel.PathEntryDeletion(pattern: editing.pattern, name: editing.name)
                            dismiss()
                            Task { @MainActor [nav] in
                                try? await Task.sleep(for: .milliseconds(300))
                                nav.pathDeletion = request
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(editing == nil ? "添加" : "保存") { commit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!form.canAdd)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 520)
        .onAppear {
            pathFocused = !isPrefilled
            if isPrefilled { Task { @MainActor in await placeCaretAtEnd() } }
        }
        .onChange(of: pathFocused) { _, focused in if !focused { showStoredForm() } }
    }

    /// The window gives its first text field the focus with everything selected; a path that came from a process should not be
    /// selected on open, so the caret goes to the end of it (once the focus has settled).
    private func placeCaretAtEnd() async {
        try? await Task.sleep(for: .milliseconds(120))
        for window in NSApp.windows where window.isSheet {
            if let editor = window.firstResponder as? NSTextView, editor.isFieldEditor {
                editor.setSelectedRange(NSRange(location: editor.string.utf16.count, length: 0))
            }
        }
    }

    /// The field shows what is stored (`/tmp/x/` as `/private/tmp/x/*`) once the owner leaves it.
    private func showStoredForm() {
        if let pattern = form.pattern { form.path = pattern }
    }

    private func commit() {
        guard let pattern = form.pattern else { return }
        let name = form.resolvedName
        if let editing {
            controller.setPolicies(PolicyEdit.policies(controller.configuration.policies, replacingPattern: editing.pattern,
                                                       with: pattern, name: name))
            nav.replacePathEntry(old: editing.pattern, pattern: pattern, name: name)
        } else {
            nav.addApp(AppIdentity(pathPattern: pattern, name: name))
        }
        dismiss()
    }
}
