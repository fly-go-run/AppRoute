import AppKit
import SwiftUI

/// 以文本编辑…: the custom rules as text (RT2), in this sheet or in the system's default text app. The sheet only reads and checks
/// text; what is stored, and whether the core takes it, is decided by `apply`, the page's commit through the one validated path.
struct RuleTextSheet: View {
    /// What the commit did with the text.
    enum Outcome: Equatable {
        /// The text changes nothing.
        case unchanged
        case applied
        /// Nothing changed; this is why, as a line of the text where it can be told.
        case refused(RuleText.Diagnostic)
    }

    /// A policy the owner mapped in 对应到…, shown until its line changes again.
    private struct Note: Equatable {
        var line: Int
        var lineText: String
        var message: String
    }

    /// The text app a file is out in.
    private struct External {
        var file: ExternalRuleFile
        var appName: String
        var icon: NSImage?
    }

    let initialText: String
    let context: () -> RuleText.Context
    let targets: () -> ProxyTargets
    let apply: (String) async -> Outcome
    /// True while the file is out in another app: the page's rows are read-only meanwhile.
    @Binding var editingExternally: Bool
    /// `--show rule-text-external`: starts in the external state without writing or opening anything (design review).
    var showsExternalForReview = false

    @Environment(\.dismiss) private var dismiss
    @State private var text: String
    /// The custom lines as the app has them: what a change in the external file is measured from. The sheet's own unapplied edits
    /// are not in it, so they stay changes until they are applied.
    @State private var committed: String
    /// What the checks need to know, read once; a fresh one when the owner applies.
    @State private var checkContext: RuleText.Context
    /// Counts the changes of `checkContext`, so the analysis runs again for the same text.
    @State private var contextVersion = 0
    /// The analysis of `analysedText`, kept up to date off the typing path (`task(id:)`).
    @State private var analysis: RuleText.Analysis
    @State private var analysedText: String?
    @State private var analysedContextVersion = 0
    @State private var notes: [Note] = []
    @State private var refusal: RuleText.Diagnostic?
    @State private var reveal: RuleTextReveal?
    @State private var revealCount = 0
    @State private var busy = false
    @State private var external: External?
    @State private var externalMessages: [RuleText.Diagnostic] = []
    @State private var confirmEnd = false

    init(initialText: String, context: @escaping () -> RuleText.Context, targets: @escaping () -> ProxyTargets,
         editingExternally: Binding<Bool>, showsExternalForReview: Bool = false, apply: @escaping (String) async -> Outcome) {
        self.initialText = initialText
        self.context = context
        self.targets = targets
        self.apply = apply
        _editingExternally = editingExternally
        self.showsExternalForReview = showsExternalForReview
        _text = State(initialValue: initialText)
        _committed = State(initialValue: initialText)
        let known = context()
        _checkContext = State(initialValue: known)
        _analysis = State(initialValue: RuleText.analyze(initialText, context: known))
    }

    var body: some View {
        Group {
            if let external { externalBody(external) } else { editorBody }
        }
        .background(SheetWindow())
        .onAppear {
            guard showsExternalForReview, external == nil else { return }
            // After a pause, so the review also shows the sheet turning into its compact state.
            Task {
                try? await Task.sleep(for: .seconds(2))
                // A file of its own in the temporary folder: a review launch never touches the real one.
                external = Self.defaultApp(for: ExternalRuleFile(url: FileManager.default.temporaryDirectory.appendingPathComponent("rt2-review.txt")))
                editingExternally = true
            }
        }
        .onDisappear {
            if let external { external.file.remove() }
            editingExternally = false
        }
    }

    private struct AnalysisKey: Equatable {
        var text: String
        var contextVersion: Int
    }

    // MARK: The text

    private var visibleNotes: [RuleText.Diagnostic] {
        let lines = RuleText.normalised(text).components(separatedBy: "\n")
        return notes.compactMap { note in
            lines.indices.contains(note.line - 1) && lines[note.line - 1] == note.lineText
                ? RuleText.Diagnostic(line: note.line, kind: .note, message: note.message) : nil
        }
    }

    private var editorBody: some View {
        var items = (analysis.diagnostics + visibleNotes)
        if let refusal { items.append(refusal) }
        items.sort { ($0.line ?? 0, $0.kind == .note ? 1 : 0) < ($1.line ?? 0, $1.kind == .note ? 1 : 0) }
        var problems = Set(analysis.problemLines)
        if let line = refusal?.line { problems.insert(line) }
        return VStack(alignment: .leading, spacing: 12) {
            Text("自定义规则").font(.headline)
            RuleTextEditor(text: $text, problemLines: problems, reveal: reveal)
                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(.separator))
            diagnosticList(items, mappable: true)
            HStack {
                Button("在外部编辑器中编辑") { beginExternal() }.disabled(busy)
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                // ⌘↩, not ↩: in a text view Return is a new line.
                Button(String(localized: "应用|apply", defaultValue: "应用")) { Task { await applyText() } }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.return, modifiers: .command)
                    .disabled(busy)
            }
        }
        .padding(20)
        .frame(minWidth: 520, idealWidth: 680, maxWidth: .infinity, minHeight: 380, idealHeight: 520, maxHeight: .infinity)
        .onChange(of: text) { refusal = nil }
        // Every change of the text is checked again, but only once typing pauses, away from the main thread, and only the newest
        // text's result is kept. 应用 does not wait for this: it checks the text as it is.
        .task(id: AnalysisKey(text: text, contextVersion: contextVersion)) {
            let snapshot = text
            guard analysedText != snapshot || analysedContextVersion != contextVersion else { return }
            if analysedText != nil, analysedText != snapshot {
                try? await Task.sleep(for: .milliseconds(250))
                if Task.isCancelled { return }
            }
            let known = checkContext
            let result = await Task.detached(priority: .userInitiated) { RuleText.analyze(snapshot, context: known) }.value
            if Task.isCancelled { return }
            analysis = result
            analysedText = snapshot
            analysedContextVersion = contextVersion
        }
        // The core's list of groups and nodes may arrive after the sheet opened: look again now and then, and only a change costs anything.
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                let latest = context()
                if latest != checkContext {
                    checkContext = latest
                    contextVersion += 1
                }
            }
        }
    }

    private func diagnosticList(_ items: [RuleText.Diagnostic], mappable: Bool) -> some View {
        Group {
            if !items.isEmpty {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(items) { item in
                            HStack(spacing: 8) {
                                if mappable, let line = item.line {
                                    Button { show(line) } label: { diagnosticText(item) }
                                        .buttonStyle(.plain)
                                        .accessibilityHint("跳到这一行")
                                } else {
                                    diagnosticText(item)
                                }
                                Spacer(minLength: 8)
                                if mappable, item.unresolvedPolicy != nil, let line = item.line { mapMenu(line: line) }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.callout)
                .frame(maxHeight: 160)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func diagnosticText(_ item: RuleText.Diagnostic) -> some View {
        Text(item.text.inAppLanguage)
            .foregroundStyle(item.kind == .problem ? .primary : .secondary)
            .lineLimit(2)
            .multilineTextAlignment(.leading)
            .contentShape(Rectangle())
    }

    /// 对应到…: the policies Rabbo has, for a name it does not.
    private func mapMenu(line: Int) -> some View {
        let options = targets()
        return Menu {
            Button("直连") { map(line: line, to: RoutingRules.direct) }
            Button("拦截") { map(line: line, to: RoutingRules.reject) }
            if !options.groups.isEmpty {
                Section("策略组") { ForEach(options.groups) { group in Button(group.label) { map(line: line, to: group.name) } } }
            }
            if !options.nodes.isEmpty {
                Section("单个节点") { ForEach(options.nodes) { node in Button(node.label) { map(line: line, to: node.name) } } }
            }
        } label: {
            HStack(spacing: 4) {
                Text("对应到…").foregroundStyle(.secondary)
                Image(systemName: "chevron.up.chevron.down").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityLabel("第 \(line) 行对应到")
    }

    private func map(line: Int, to target: String) {
        guard let result = RuleText.mapping(line: line, to: target, in: text) else { return }
        text = result.text
        let lines = result.text.components(separatedBy: "\n")
        notes.removeAll { $0.line == line }
        notes.append(Note(line: line, lineText: lines[line - 1], message: result.note))
    }

    private func show(_ line: Int) {
        revealCount += 1
        reveal = RuleTextReveal(line: line, id: revealCount)
    }

    /// 应用: the text is checked as it is now; one with a line that cannot be read stays open on its first line, otherwise one commit.
    private func applyText() async {
        checkContext = context()
        let fresh = RuleText.analyze(text, context: checkContext)
        analysis = fresh
        analysedText = text
        if let first = fresh.firstProblemLine { show(first); return }
        busy = true
        defer { busy = false }
        switch await apply(fresh.translated) {
        case .unchanged, .applied:
            dismiss()
        case let .refused(diagnostic):
            refusal = diagnostic
            if let line = diagnostic.line { show(line) }
        }
    }

    // MARK: The default text app

    private func beginExternal() {
        // A web address with a key in it never goes into a file another app opens (and may sync or index).
        if let line = RuleText.credentialLine(in: text) {
            refusal = RuleText.Diagnostic(line: line, kind: .problem, message: String(localized: "网址带密钥"))
            show(line)
            return
        }
        var file = ExternalRuleFile()
        do {
            try file.begin(with: text, committed: committed)
        } catch {
            refusal = RuleText.Diagnostic(line: nil, kind: .problem, message: String(localized: "无法写入文件"))
            return
        }
        guard NSWorkspace.shared.urlForApplication(toOpen: file.url) != nil, NSWorkspace.shared.open(file.url) else {
            file.remove()
            refusal = RuleText.Diagnostic(line: nil, kind: .problem, message: String(localized: "没有可以打开文本文件的应用"))
            return
        }
        externalMessages = []
        external = Self.defaultApp(for: file)
        editingExternally = true
    }

    /// The app the system opens the file with, by name and icon as the system shows them; never a fixed choice.
    private static func defaultApp(for file: ExternalRuleFile) -> External {
        let url = NSWorkspace.shared.urlForApplication(toOpen: file.url) ?? NSWorkspace.shared.urlForApplication(toOpen: .plainText)
        guard let url else { return External(file: file, appName: String(localized: "默认编辑器"), icon: nil) }
        var name = FileManager.default.displayName(atPath: url.path)
        if name.hasSuffix(".app") { name.removeLast(4) }
        return External(file: file, appName: name, icon: NSWorkspace.shared.icon(forFile: url.path))
    }

    private func externalBody(_ external: External) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Text("自定义规则").font(.headline)
                Spacer()
                if let icon = external.icon { Image(nsImage: icon).resizable().frame(width: 20, height: 20) }
                Text(external.appName).foregroundStyle(.secondary)
            }
            diagnosticList(externalMessages, mappable: false)
            HStack {
                Spacer()
                Button("结束编辑") { Task { await endExternal() } }
                    .keyboardShortcut(.cancelAction)
                    .disabled(busy)
                Button("应用更改") { Task { _ = await applyExternal() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy)
            }
        }
        .padding(20)
        .frame(width: 440)
        .confirmationDialog("有未应用的更改", isPresented: $confirmEnd) {
            Button(String(localized: "应用|apply", defaultValue: "应用")) { Task { if await applyExternal() { finishExternal() } } }
            Button("放弃", role: .destructive) { finishExternal() }
            Button("取消", role: .cancel) {}
        }
    }

    /// 应用更改: the file is read as it is now (after the editor's save has settled), checked like the sheet's text and committed.
    /// An empty or missing file is no instruction: the rules stay.
    private func applyExternal() async -> Bool {
        guard let current = external else { return false }
        busy = true
        defer { busy = false }
        switch await current.file.change() {
        case .unchanged:
            externalMessages = [.init(line: nil, kind: .note, message: String(localized: "没有更改"))]
            return true
        case .empty:
            externalMessages = [.init(line: nil, kind: .note, message: String(localized: "文件是空的，规则没有改变"))]
        case .missing:
            externalMessages = [.init(line: nil, kind: .note, message: String(localized: "找不到文件，规则没有改变"))]
        case .unreadable:
            externalMessages = [.init(line: nil, kind: .note, message: String(localized: "无法读取文件，规则没有改变"))]
        case .unsettled:
            externalMessages = [.init(line: nil, kind: .note, message: String(localized: "文件仍在写入"))]
        case let .changed(fileText):
            let result = RuleText.analyze(fileText, context: context())
            if result.hasProblems { externalMessages = result.diagnostics; return false }
            let notes = result.diagnostics
            switch await apply(result.translated) {
            case .unchanged, .applied:
                var updated = current
                updated.file.applied(fileText)
                external = updated
                committed = fileText
                externalMessages = notes + [.init(line: nil, kind: .note, message: String(localized: "已应用"))]
                return true
            case let .refused(diagnostic):
                externalMessages = notes + [diagnostic]
            }
        }
        return false
    }

    private func endExternal() async {
        guard let current = external else { return }
        busy = true
        let change = await current.file.change()
        busy = false
        switch change {
        case .changed: confirmEnd = true
        case .unsettled: externalMessages = [.init(line: nil, kind: .note, message: String(localized: "文件仍在写入"))]
        default: finishExternal()
        }
    }

    private func finishExternal() {
        external?.file.remove()
        external = nil
        editingExternally = false
        dismiss()
    }
}

/// The sheet's window: always resizable, the text is the point of it.
private struct SheetWindow: NSViewRepresentable {
    final class Marker: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.styleMask.insert(.resizable)
        }
    }

    func makeNSView(context: Context) -> Marker { Marker() }

    func updateNSView(_ view: Marker, context: Context) {}
}
