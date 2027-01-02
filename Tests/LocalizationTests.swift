import XCTest

/// EN1: every Chinese text the Mac and the iPhone show has an English one in the String Catalog, with the same values in it, and a stored Chinese
/// message finds its entry.
final class LocalizationTests: XCTestCase {
    // MARK: The catalog

    func testEveryEntryHasEnglishWithTheSameValues() throws {
        for (key, entry) in try Self.catalog() {
            guard let english = entry["en"] else { XCTFail("no English for \(key)"); continue }
            for text in Self.texts(in: english) {
                XCTAssertFalse(text.isEmpty, key)
                XCTAssertFalse(Self.hasHan(text), "Chinese in the English of \(key): \(text)")
            }
            XCTAssertEqual(Self.specifiers(in: key), Self.specifiers(inEntry: english), key)
        }
    }

    func testEveryChineseLiteralIsInTheCatalog() throws {
        let known = try Set(Self.catalog().keys.flatMap { key in [key, key.components(separatedBy: "|")[0]] }.map(Self.normalized))
        let messages = try Self.messages()
        var missing: [String] = []
        for file in Self.sources() where file.lastPathComponent == "AgentChangeAnswers.swift" || !Self.filesWithoutShownText.contains(where: file.path.contains) {
            for literal in Self.literals(in: try String(contentsOf: file, encoding: .utf8)) where Self.hasHan(literal.text) {
                let text = Self.normalized(literal.text)
                guard !known.contains(text), Self.hasHan(messages.shown(literal.text)), !Self.notShown.contains(where: text.contains) else { continue }
                missing.append("\(file.lastPathComponent):\(literal.line) \(literal.text.prefix(80))")
            }
        }
        XCTAssertEqual(missing, [], "add these to Localization/Localizable.xcstrings, or to `notShown` when they are names, markers or log text")
    }

    /// The groups Rabbo makes are stored under their Chinese names and have an English one to show.
    func testBuiltinNamesHaveEnglish() throws {
        let catalog = try Self.catalog()
        let names = [CoreDefaults.selectGroup, CoreDefaults.autoGroup, DefaultProfile.legacyForeignAI] + DefaultProfile.serviceGroups
            + DefaultProfile.regions.map(\.name) + NodeFlag.regionOrder + ProxyDefaults.routes.map(\.title) + ProxyDefaults.subscriptionChoices.map(\.label)
        for name in names where Self.hasHan(name) { XCTAssertNotNil(catalog[name], name) }
    }

    // MARK: Stored messages

    func testStoredMessagesAreShownInEnglish() throws {
        let messages = try Self.messages()
        XCTAssertEqual(messages.shown("没有网络连接"), "No network connection")
        XCTAssertEqual(messages.shown("「Slack」的目标已失效"), "The target of “Slack” is missing")
        XCTAssertEqual(messages.shown("3 个节点已改名"), "3 nodes renamed")
        XCTAssertEqual(messages.shown("订阅 我的机场 更新失败"), "Couldn’t update subscription 我的机场")
        // An error inside an error, and a duration inside an event.
        XCTAssertEqual(messages.shown("保存失败：配置尚未读取"), "Couldn’t save: The configuration hasn’t loaded yet")
        XCTAssertEqual(messages.shown("网络中断 25 秒"), "Network down for 25s")
        XCTAssertEqual(messages.shown("休眠 8 小时 12 分钟\n网络未变\n保留 9 个连接"), "Asleep for 8h 12m\nSame network\n9 connections kept")
        // A kind inside a problem's text.
        XCTAssertFalse(Self.hasHan(messages.shown("系统代理 \(SystemProxyFinding.Kind.pac.rawValue) 无响应")))
        // What the extension sends as the reason the core is not running.
        for text in [ExtensionRuntimeStatus.noUsableNode, ExtensionRuntimeStatus.subscriptionUnavailable] { XCTAssertFalse(Self.hasHan(messages.shown(text)), text) }
        // What a command changed, and why the owner cannot take it back.
        let event = AgentChangeEvent(id: "a1", command: "app set", caller: "codex", outcome: .reverted, conflicts: [.rules, .node])
        let record = AgentChangeAnswers.record(event)
        XCTAssertEqual(record.text, "修改应用策略：已撤回", "stored in Chinese in every language")
        XCTAssertEqual(messages.shown(record.text), "Change App Policy: reverted")
        XCTAssertEqual(messages.shown(record.detail ?? ""), "codex\nNot reverted: Rules, Nodes")
        for text in ["之后又改过，无法撤销", "没有待撤回的改动", "切换失败：无法连接", "改动保留后同步"] { XCTAssertFalse(Self.hasHan(messages.shown(text)), text) }
        // The command says this in Chinese, the delete confirmation in English.
        XCTAssertEqual(messages.shown("规则 流媒体、其他流量 指向此节点，删除后配置无法生效。"), "These rules point to this node: Streaming, Other traffic. Deleting it breaks the configuration.")
        XCTAssertEqual(messages.shown("A、B、C、D 等 6 项 使用此节点，删除后会被拦截。"), "After you delete this node, traffic is blocked for: A, B, C, D and more, 6 in total.")
        // The iPhone's own, and what its tunnel answers.
        XCTAssertEqual(messages.shown("无法导入：密码不对"), "Couldn’t import: Wrong password")
        XCTAssertEqual(messages.shown("上次同步 9:41 AM"), "Last synced 9:41 AM")
        XCTAssertEqual(messages.shown("更新失败，已保留原配置"), "Couldn’t update. The previous configuration is kept")
        // More than one value, in another order.
        XCTAssertEqual(messages.shown("第 12 行规则无效"), "Line 12: invalid rule")
    }

    func testUnknownTextStaysAsWritten() throws {
        let messages = try Self.messages()
        for text in ["", "Office Wi-Fi", "Couldn’t save: disk full", "公司代理", "香港 01", "这句话不在目录里，原样显示"] { XCTAssertEqual(messages.shown(text), text) }
    }

    func testWithoutACatalogTextIsChinese() {
        XCTAssertTrue(AppLanguage.isChinese)
        XCTAssertEqual("没有网络连接".inAppLanguage, "没有网络连接")
        XCTAssertEqual(["甲", "乙"].listed, "甲、乙")
        XCTAssertEqual(ProxyTypeLabel.displayName(CoreDefaults.selectGroup), CoreDefaults.selectGroup)
    }

    // MARK: What is not shown

    /// Files whose Chinese is not the interface: the samples' data, and what the `rabbo` command answers (its contract stays Chinese).
    private static let filesWithoutShownText = ["/App/Sample", "/App/Logic/Agent/", "/App/AgentAccess.swift", "/iOS/App/IOSDemo.swift", "/iOS/Review/"]

    /// Names and markers that are stored, matched or written as they are.
    private static let notShown = [
        "# ", " · 可回退", " · 入口", "|HK|", "|TW|", "|JP|", "|SG|", "|KR|", "|US|", "高雄", "节点-", "MATCH,", "自定义规则.txt", "规则更新 · 内置",
        // Only the `rabbo` command says it.
        "内核不接受这项改动",
        // Patterns, a prefix that is cut off, log lines, and the samples' own names.
        #"(\d{1,6})"#, "已保存，但没有生效：", "configuration: ", "家宽 VLESS", "香港 Reality", "美国 04", "公司代理", "Rabbo 配置 2026-10-09", "东京 Hysteria2", "anytls://pw@node1.example.com",
    ]

    // MARK: Reading the catalog

    private static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()

    private static func catalog() throws -> [String: [String: [String: Any]]] {
        let data = try Data(contentsOf: root.appendingPathComponent("Localization/Localizable.xcstrings"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let strings = try XCTUnwrap(object["strings"] as? [String: [String: Any]])
        return strings.mapValues { $0["localizations"] as? [String: [String: Any]] ?? [:] }
    }

    /// Every `value` below `entry`: the text itself, its plural forms and its substitutions.
    private static func texts(in entry: Any) -> [String] {
        guard let entry = entry as? [String: Any] else { return [] }
        return entry.flatMap { key, value in key == "value" ? [value as? String ?? ""] : texts(in: value) }
    }

    /// The `other` form of a text, as `String(format:)` takes it.
    private static func format(of entry: [String: Any]) -> String {
        func value(_ unit: [String: Any]?) -> String { (unit?["stringUnit"] as? [String: Any])?["value"] as? String ?? "" }
        func other(_ unit: [String: Any]?) -> String { value(((unit?["variations"] as? [String: Any])?["plural"] as? [String: Any])?["other"] as? [String: Any]) }
        guard entry["stringUnit"] != nil else { return other(entry) }
        return (entry["substitutions"] as? [String: [String: Any]] ?? [:]).reduce(value(entry)) { text, item in
            text.replacingOccurrences(of: "%#@\(item.key)@", with: other(item.value).replacingOccurrences(of: "%arg", with: "%\(item.value["argNum"] as? Int ?? 1)$lld"))
        }
    }

    private static func messages() throws -> StoredMessages {
        let table = try catalog().compactMapValues { $0["en"].map(format(of:)) }
        return StoredMessages(keys: table.keys) { table[$0] ?? $0 }
    }

    /// `1@`, `2lld`: each value's place and type.
    private static func specifiers(in text: String) -> [String] {
        var place = 0
        return text.matches(of: #/%(?:(\d+)\$)?(@|lld|d)/#).map { match in
            place += 1
            return (match.1.map(String.init) ?? "\(place)") + match.2
        }.sorted()
    }

    private static func specifiers(inEntry entry: [String: Any]) -> [String] { specifiers(in: format(of: entry)) }

    // MARK: Reading the sources

    private static func sources() -> [URL] {
        let files = ["App", "Shared", "TransparentProxy", "iOS"].flatMap { folder in
            (FileManager.default.enumerator(at: root.appendingPathComponent(folder), includingPropertiesForKeys: nil)?.allObjects as? [URL] ?? [])
                .filter { $0.pathExtension == "swift" }
        }
        XCTAssertGreaterThan(files.count, 100)
        return files
    }

    private static func normalized(_ text: String) -> String {
        text.replacing(#/%(?:\d+\$)?(?:@|lld|d)/#, with: "%@").replacingOccurrences(of: "%%", with: "%").trimmingCharacters(in: .newlines)
    }
    private static func hasHan(_ text: String) -> Bool { text.unicodeScalars.contains { (0x3400...0x9FFF).contains($0.value) } }

    private struct Literal { var text: String; var line: Int }

    /// The string literals of a Swift file outside comments, an interpolation as `%@`; literals inside an interpolation are listed too.
    private static func literals(in source: String) -> [Literal] {
        let text = Array(source.unicodeScalars)
        var found: [Literal] = []
        var index = 0
        var line = 1

        func matches(_ word: String, at position: Int) -> Bool {
            let word = Array(word.unicodeScalars)
            return position + word.count <= text.count && zip(word, text[position...]).allSatisfy { $0 == $1 }
        }
        func advance(_ count: Int = 1) {
            for _ in 0..<count where index < text.count { if text[index] == "\n" { line += 1 }; index += 1 }
        }
        /// Code up to `end` (a closing parenthesis of an interpolation), or the whole file.
        func code(inInterpolation: Bool) {
            var depth = 0
            while index < text.count {
                if matches("//", at: index) { while index < text.count, text[index] != "\n" { advance() }; continue }
                if matches("/*", at: index) { while index < text.count, !matches("*/", at: index) { advance() }; advance(2); continue }
                var hashes = 0
                while index + hashes < text.count, text[index + hashes] == "#" { hashes += 1 }
                if index + hashes < text.count, text[index + hashes] == "\"" { advance(hashes); literal(hashes: hashes); continue }
                if inInterpolation {
                    if text[index] == "(" { depth += 1 }
                    if text[index] == ")" { if depth == 0 { advance(); return }; depth -= 1 }
                }
                advance()
            }
        }
        func literal(hashes: Int) {
            let start = line
            let isMultiline = matches("\"\"\"", at: index)
            let marks = String(repeating: "#", count: hashes)
            let end = (isMultiline ? "\"\"\"" : "\"") + marks
            let escape = "\\" + marks
            advance(isMultiline ? 3 : 1)
            var value = ""
            while index < text.count, !matches(end, at: index) {
                if matches(escape + "(", at: index) { advance(escape.count + 1); value += "%@"; code(inInterpolation: true); continue }
                if matches(escape, at: index) {
                    advance(escape.count)
                    // A line break that is only in the source joins the lines.
                    if text[index] == "\n" { advance(); while index < text.count, text[index] == " " { advance() }; continue }
                    value += text[index] == "n" ? "\n" : String(text[index])
                    advance()
                    continue
                }
                value.unicodeScalars.append(text[index])
                advance()
            }
            advance(end.count)
            if isMultiline { value = value.components(separatedBy: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: "\n").trimmingCharacters(in: .newlines) }
            found.append(Literal(text: value, line: start))
        }
        code(inInterpolation: false)
        return found
    }
}
