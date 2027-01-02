import Foundation

/// `~/Library/Application Support/Rabbo/AGENTS.md` (AG1): the few lines an agent finds when it looks where Rabbo keeps its files.
/// Nothing but the two paths is particular to this Mac: no name, address or secret.
enum AgentSignpost {
    static let fileName = "AGENTS.md"

    static func text(bundlePath: String) -> String {
        let tool = bundlePath + "/Contents/Helpers/rabbo"
        let guide = bundlePath + "/Contents/Resources/skills/rabbo/SKILL.md"
        return """
        不要修改这里的 `configuration.json`：它只是备份，改了不生效；请用 `rabbo`。

        Do not edit `configuration.json` here: it is only a backup. Use `rabbo`.

        - 命令行：`\(quoted(tool))`
        - 说明：`\(guide)`，或运行 `\(quoted(tool)) guide`

        """
    }

    /// The folder the file belongs in: the app's own, beside its own socket. A socket elsewhere (`--agent-socket`) may sit in any
    /// folder, a project with an `AGENTS.md` of its own included, so nothing is written there.
    static func directory(forSocket path: String) -> URL? {
        path == AgentSocket.defaultPath() ? AgentSocket.supportDirectory() : nil
    }

    /// Writes the file when it is missing or says something else. Returns whether it wrote.
    @discardableResult
    static func update(in directory: URL, bundlePath: String) throws -> Bool {
        let url = directory.appendingPathComponent(fileName)
        let data = Data(text(bundlePath: bundlePath).utf8)
        guard (try? Data(contentsOf: url)) != data else { return false }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        return true
    }

    /// A path as a shell reads it back.
    static func quoted(_ path: String) -> String {
        let plain = path.unicodeScalars.allSatisfy { $0.properties.isAlphabetic || $0.properties.numericType != nil || "/._-+".unicodeScalars.contains($0) }
        return plain ? path : "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
