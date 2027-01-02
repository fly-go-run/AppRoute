import SwiftUI

/// One inbound forward (TS4): a tailnet TCP port forwarded to a loopback address of this Mac, and who may use it. Saves the whole list
/// at once, like the other edits.
struct TailscaleForwardSheet: View {
    /// The forward being edited, nil for a new one.
    let editing: RoutingProfile.Tailscale.Forward?
    let existing: [RoutingProfile.Tailscale.Forward]
    /// Saves the full list; returns the reason it was refused, or nil.
    let save: ([RoutingProfile.Tailscale.Forward]) async -> String?

    @Environment(\.dismiss) private var dismiss
    @State private var draft = TailscaleForwardForm.Draft()
    @State private var touched = false
    @State private var saving = false
    @State private var failure: String?
    @FocusState private var portFocused: Bool

    private var result: Result<RoutingProfile.Tailscale.Forward, TailscaleForwardForm.Problem> {
        TailscaleForwardForm.make(draft, existing: existing, editing: editing?.port)
    }

    /// The error, only once something was typed.
    private var problem: TailscaleForwardForm.Problem? {
        guard touched, case let .failure(problem) = result else { return nil }
        return problem
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("tailnet 端口", text: $draft.port, prompt: Text("7656"))
                        .focused($portFocused)
                    TextField("本机端口", text: $draft.localPort, prompt: Text("7656"))
                    Picker(String(localized: "本机地址|local", defaultValue: "本机地址"), selection: $draft.ipv6) {
                        Text("127.0.0.1").tag(false)
                        Text("::1").tag(true)
                    }
                    TextField("来源", text: $draft.allow, prompt: Text("tag:relay, 100.64.0.5"))
                        .help("留空时按 tailnet 策略；填写后只有这些来源能连接，其他连接会被断开并记入日志")
                } footer: {
                    if let problem { Text(problem.text.inAppLanguage).foregroundStyle(.red) }
                }
                if editing != nil {
                    Section {
                        Button("删除", role: .destructive) { remove() }.disabled(saving)
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("保存") { commit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(saving || { if case .failure = result { return true } else { return false } }())
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 420)
        .onAppear {
            if let editing { draft = .init(editing) }
            portFocused = true
        }
        .onChange(of: draft) { _, _ in touched = true }
        .alert("无法保存", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("好") {}
        } message: {
            Text(failure?.inAppLanguage ?? "")
        }
    }

    private func commit() {
        guard case let .success(forward) = result else { touched = true; return }
        var list = existing.filter { $0.port != editing?.port }
        list.append(forward)
        list.sort { $0.port < $1.port }
        run(list)
    }

    private func remove() {
        run(existing.filter { $0.port != editing?.port })
    }

    private func run(_ list: [RoutingProfile.Tailscale.Forward]) {
        saving = true
        Task {
            let reason = await save(list)
            saving = false
            if let reason { failure = reason } else { dismiss() }
        }
    }
}
