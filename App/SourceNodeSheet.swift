import SwiftUI

/// Shared actions for node rows and group members. The manual editor and
/// deletion confirmation remain platform-native.
struct SourceNodeMenu: View {
    let name: String
    let manual: Bool
    let profile: RoutingProfile?
    var details = true
    let present: (SourceNodeEdit) -> Void

    private func item(_ action: SourceNodeEdit.Action) -> SourceNodeEdit? {
        SourceNodeEdit(target: name, manual: manual, profile: profile, action: action)
    }

    var body: some View {
        if let copy = item(.copy) {
            if details, let view = item(.details) {
                Button("查看详情", systemImage: "info.circle") { present(view) }
            }
            if let edit = item(.edit), let rename = item(.rename) {
                Button("编辑…", systemImage: "square.and.pencil") { present(edit) }
                Button("重命名…", systemImage: "character.cursor.ibeam") { present(rename) }
            }
            Button("复制为手动节点…", systemImage: "doc.on.doc") { present(copy) }
            if let delete = item(.delete) {
                Divider()
                Button("删除…", systemImage: "trash", role: .destructive) { present(delete) }
            }
        }
    }
}

struct SourceNodeSheet<Document: ImportedSourceDocument>: View {
    let request: SourceNodeEdit
    let document: () -> Document
    let cachedNode: (String) async -> String?
    let save: (Document) async -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var info: SourceNodeEdit.Info?
    @State private var fields = [String:String]()
    @State private var problem: String?
    @State private var saving = false

    private var title: String {
        switch request.action {
        case .details: String(localized: "节点详情")
        case .edit: String(localized: "编辑节点")
        case .rename: String(localized: "重命名")
        case .copy: String(localized: "复制为手动节点")
        case .delete: String(localized: "删除节点？")
        }
    }

    private var readOnly: Bool { request.action == .details || info?.editable == false }
    private var deleting: Bool { request.action == .delete }
    private var keys: [String] {
        ["name","server","port","username","password","uuid","auth-str","sni","servername"].filter {
            fields[$0] != nil && (request.action != .rename || $0 == "name")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let info {
                    if deleting {
                        Text("将从本机配置中删除「\(fields["name"] ?? "")」。")
                    } else {
                        Section {
                            LabeledContent("协议", value: info.kind.uppercased())
                            ForEach(keys, id: \.self) { key in field(key) }
                        } footer: {
                            if !info.editable && request.action != .details { Text("此协议暂不支持表单编辑。") }
                            else if request.action == .copy { Text("保存到「手动副本」，原节点保持不变。") }
                            else if request.remote { Text("订阅节点只读，可复制为手动节点后编辑。") }
                        }
                    }
                } else if problem == nil { ProgressView() }
                if let problem = problem?.inAppLanguage { Text(problem).foregroundStyle(.secondary).accessibilityLabel(String(localized: "操作未完成，\(problem)")) }
            }
            .formStyle(.grouped)
            .disabled(saving)
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(request.action == .details ? "完成" : "取消") { dismiss() }.disabled(saving)
                }
                if deleting || !readOnly {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(deleting ? "删除" : "保存", role: deleting ? .destructive : nil) {
                            saving = true
                            Task { await commit() }
                        }.disabled(saving || info == nil)
                    }
                }
            }
        }
        #if os(macOS)
        .frame(width: 460, height: deleting ? 220 : 480)
        #else
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        #endif
        .interactiveDismissDisabled(saving)
        .task {
            do {
                let cache = await cached()
                let value = try request.read(document(), cached: cache)
                fields = value.fields
                if request.action == .copy { fields["name", default: ""] += String(localized: " 副本") }
                info = value
            } catch { problem = message(error) }
        }
    }

    @ViewBuilder private func field(_ key: String) -> some View {
        let label = ["name":String(localized: "名称"),"server":String(localized: "服务器"),"port":String(localized: "端口"),"username":String(localized: "用户名"),"password":String(localized: "密码"),
                     "uuid":"UUID","auth-str":String(localized: "认证密钥"),"sni":"SNI","servername":String(localized: "服务器名称")][key] ?? key
        let secret = ["password","uuid","auth-str"].contains(key)
        let binding = Binding(get: { fields[key] ?? "" }, set: { fields[key] = $0; problem = nil })
        if readOnly {
            LabeledContent(label, value: secret ? "••••••" : binding.wrappedValue)
        } else {
            LabeledContent(label) {
                if secret { SecureField(label, text: binding).labelsHidden() }
                else { TextField(label, text: binding).labelsHidden() }
            }
        }
    }

    private func message(_ error: Error) -> String {
        (error as? SourceNodeEdit.Problem)?.errorDescription ?? String(localized: "无法处理节点，请检查配置")
    }

    private func cached() async -> String {
        guard request.remote else { return "" }
        return await cachedNode(request.target) ?? ""
    }

    private func commit() async {
        defer { saving = false }
        guard let info else { return }
        do {
            let cache = await cached()
            let changed = try request.applying(fields, original: info, to: document(), cached: cache)
            if let failure = await save(changed) { problem = failure } else { dismiss() }
        } catch { problem = message(error) }
    }
}
