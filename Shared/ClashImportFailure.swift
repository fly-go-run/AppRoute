import Foundation

/// Why reading a Clash file failed, and why a rule set could not be made ready (IMP1). The core's messages are fixed English
/// sentences that quote nothing of the file; only those leave the extension, as canonical forms the app turns into text.
enum ClashImportFailure {
    /// The core refuses a file over this size; the extension and the app check it before sending.
    static let maxBytes = 8 << 20

    static let tooLarge = "the file is too large"

    private static let known: [(canonical: String, text: String)] = [
        ("the file is empty", "文件是空的"),
        (tooLarge, "文件太大，无法导入"),
        ("the file is not a Clash configuration", "这不是 Clash 配置文件"),
        ("the file has no usable proxies and no proxy-providers", "文件里没有可用的节点，也没有节点订阅"),
    ]

    /// The canonical sentence the core's message contains, else a generic one.
    static func redacted(_ message: String) -> String {
        known.first { message.contains($0.canonical) }?.canonical ?? "the file could not be read"
    }

    static func text(for message: String) -> String {
        known.first { message.contains($0.canonical) }?.text ?? "无法读取这个文件"
    }
}

/// A rule set the core could not make ready: `rule set "<name>": <reason>`.
enum RuleSetFailure {
    private static var pattern: Regex<(Substring, Substring, Substring)> { /rule set "((?:[^"\\]|\\.)*)": (.*)/ }

    private static func unquote(_ name: Substring) -> String {
        String(name).replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "\\\\", with: "\\")
    }

    /// The fixed form of a reason, or nil when it is none of the known ones.
    static func canonicalReason(_ text: String) -> String? {
        if text.contains("timed out") { return "the download timed out" }
        if let range = text.range(of: #"the server answered \d{3}"#, options: .regularExpression) { return String(text[range]) }
        if text.contains("download was cancelled") { return "the download was cancelled" }
        if text.contains("larger than the size limit") { return "the download is larger than the size limit" }
        if text.contains("download failed") { return "the download failed" }
        if text.contains("could not be parsed") { return "the rule set could not be parsed" }
        if text.contains("could not be saved") { return "the rule set could not be saved" }
        if text.contains("no usable local data") { return "a rule set has no usable local data" }
        return nil
    }

    /// What may leave the extension for a failed apply: the set's name and a canonical reason, or nil when the message is none.
    static func redacted(_ message: String) -> String? {
        guard let match = message.firstMatch(of: pattern) else { return nil }
        let name = unquote(match.1).prefix(80)
        return "rule set \"\(name)\": \(canonicalReason(String(match.2)) ?? "the rule set could not be prepared")"
    }

    /// Chinese text for the message `redacted` made, or nil.
    static func localized(_ message: String) -> String? {
        guard let match = message.firstMatch(of: pattern) else { return nil }
        let name = unquote(match.1)
        let reason = canonicalReason(String(match.2))
        switch reason {
        case "the download timed out"?: return "规则集「\(name)」下载超时"
        case let reason? where reason.hasPrefix("the server answered "):
            return "规则集「\(name)」下载失败，服务器返回 \(reason.dropFirst("the server answered ".count))"
        case "the download was cancelled"?, "the download failed"?: return "规则集「\(name)」下载失败"
        case "the download is larger than the size limit"?: return "规则集「\(name)」超过 64 MB"
        case "the rule set could not be parsed"?: return "规则集「\(name)」的内容无法解析"
        case "the rule set could not be saved"?: return "规则集「\(name)」无法保存"
        case "a rule set has no usable local data"?: return "规则集「\(name)」没有可用数据"
        default: return "规则集「\(name)」未能准备好"
        }
    }
}
