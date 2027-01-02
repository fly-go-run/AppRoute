import SwiftUI

/// 添加订阅… and 编辑…: address, name and interval, in that order (the same order on the iPhone and Android). The address is a
/// secret (it can carry a token): it is typed or pasted into a masked field that lives in this view's @State only (no SceneStorage,
/// no UserDefaults) and is never shown again once the sheet is closed. When editing, only its host shows (来源), and an empty
/// 新地址 keeps the stored address.
struct SubscriptionSheet: View {
    let request: SubscriptionSheetRequest
    private let onSaved: (() -> Void)?

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var url = ""
    @State private var interval: Int
    @State private var isSaving = false
    @State private var failure: String?
    /// Editing opens on the name: the address is rarely what changes, and a focused masked field draws the Passwords chip over
    /// the rows under it.
    @FocusState private var nameFocused: Bool

    init(request: SubscriptionSheetRequest, initialAddress: String = "", onSaved: (() -> Void)? = nil) {
        self.request = request
        self.onSaved = onSaved
        _url = State(initialValue: initialAddress.isEmpty ? request.prefillAddress ?? "" : initialAddress)
        _name = State(initialValue: request.prefillName ?? "")
        _interval = State(initialValue: RoutingProfile.Subscription.defaultInterval)
    }

    private var editingSubscription: RoutingProfile.Subscription? {
        request.editing.flatMap { id in controller.subscriptions.first { $0.id == id } }
    }

    private var isEditing: Bool { request.editing != nil }

    private var address: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var addressProblem: String? {
        guard !address.isEmpty, SubscriptionEdit.validURL(address) == nil else { return nil }
        return SubscriptionEdit.Problem.invalidURL.text
    }

    /// Editing keeps a name; adding may leave it blank (it becomes the address's host).
    private var nameProblem: String? {
        guard isEditing, name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return SubscriptionEdit.Problem.emptyName.text
    }

    /// Adding needs an address; editing may leave it as it is.
    private var canSave: Bool {
        guard !isSaving, addressProblem == nil, nameProblem == nil else { return false }
        if isEditing { return editingSubscription != nil }
        return !address.isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    if let existing = editingSubscription {
                        LabeledContent("来源", value: controller.subscriptionSourceHost(of: existing.id) ?? String(localized: "不可用"))
                    } else if isEditing {
                        Text("找不到这个订阅").foregroundStyle(.secondary)
                    }
                    SecureField(isEditing ? "新地址" : "地址", text: $url, prompt: Text(isEditing ? "不更改" : "https://"))
                        .autocorrectionDisabled()
                        .onSubmit(save)
                    if let addressProblem { fieldMessage(addressProblem) }
                    TextField("名称", text: $name, prompt: isEditing ? nil : Text("自动命名"))
                        .focused($nameFocused)
                        .onSubmit(save)
                    if let nameProblem { fieldMessage(nameProblem) }
                    Picker("更新间隔", selection: $interval) {
                        ForEach(SubscriptionEdit.intervals, id: \.seconds) { option in
                            if option.seconds == RoutingProfile.Subscription.manualInterval { Divider() }
                            Text(option.label.inAppLanguage).tag(option.seconds)
                        }
                    }
                    if let failure {
                        Text(failure.inAppLanguage).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                } header: {
                    Text(isEditing ? "编辑订阅" : "添加订阅").font(.headline).foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            .disabled(isSaving)
            HStack {
                if isSaving { ProgressView().controlSize(.small) }
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(isEditing ? "保存" : "添加", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 460)
        .onChange(of: url) { _, newValue in
            failure = nil
            // Shadowrocket subscription share link (`sub://base64(https://…)#remarks`): unwrap into its real URL.
            if newValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("sub://"),
               let info = NodePasteDraft.subscriptionInfo(of: newValue) {
                url = info.address
                if !isEditing, name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let suggested = info.name {
                    name = suggested
                }
            }
        }
        .onAppear {
            if let existing = editingSubscription {
                name = existing.name
                interval = SubscriptionEdit.pickerValue(for: existing.interval)
                nameFocused = true
            }
        }
    }

    /// A field's validation message under it: the one red a sheet may have (UX4).
    private func fieldMessage(_ text: String) -> some View {
        Text(text.inAppLanguage).font(.callout).foregroundStyle(.red)
    }

    private func save() {
        guard canSave else { return }
        let address = self.address
        if !address.isEmpty, SubscriptionEdit.validURL(address) == nil {
            failure = SubscriptionEdit.Problem.invalidURL.text
            return
        }
        isSaving = true
        failure = nil
        Task {
            let message: String?
            if let id = request.editing {
                message = await controller.editSubscription(id, name: name, url: address.isEmpty ? nil : address, interval: interval)
            } else {
                message = await controller.addSubscription(name: name, url: address, interval: interval)
            }
            isSaving = false
            if let message {
                failure = message
            } else {
                // The address is not kept anywhere in the view once it is stored.
                url = ""
                onSaved?()
                dismiss()
            }
        }
    }
}
