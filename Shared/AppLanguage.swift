import Foundation
import os

/// EN1 (`docs/specs/EN1-english-interface.md`): the language the interface is shown in, and how a Chinese sentence that is stored
/// or compared is shown in it. The String Catalog (`Localization/Localizable.xcstrings`) has the Chinese text as its key.
enum AppLanguage {
    /// Read from the catalog itself, so it always agrees with the strings around it. A process without the catalog (the
    /// extensions, the unit tests) shows the keys, which are Chinese.
    static let isChinese = String(localized: "zh-Hans") == "zh-Hans"

    /// For dates written in the interface.
    static let locale = isChinese ? Locale(identifier: "zh_Hans_CN") : Locale.current

    /// For counts that can pass a thousand: `12,345` in English, `12345` in Chinese.
    static let numbers = isChinese ? Locale(identifier: "en_US_POSIX") : Locale.current
}

extension String {
    /// A message as the interface shows it. Messages that are logged, sent over the extension's or the `rabbo` command's wire, or
    /// read again by code stay Chinese and are translated here, where they are shown. Text the catalog does not know is unchanged.
    var inAppLanguage: String { AppLanguage.isChinese ? self : StoredMessages.bundled.shown(self) }
}

extension Array where Element == String {
    /// `A、B、C`, in English `A, B, C`.
    var listed: String { joined(separator: String(localized: "、")) }
}

/// Finds the catalog's entry for a finished Chinese message: the text itself, or the key whose `%@` and `%lld` it fills. What a `%@`
/// stands for is translated the same way (an error inside an error), so a name that is not in the catalog stays as written.
struct StoredMessages: Sendable {
    private struct Template: Sendable {
        let key: String
        /// The key's longest run of plain text: a message without it cannot match, which spares the expression.
        let anchor: String
        let weight: Int
        let expression: NSRegularExpression
        let isNumber: [Bool]
    }

    private let keys: Set<String>
    private let templates: [Template]
    private let localized: @Sendable (String) -> String
    private let cache = OSAllocatedUnfairLock<[String: String]>(initialState: [:])

    static let bundled: StoredMessages = {
        let url = Bundle.main.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "zh-Hans")
        let table = url.flatMap { NSDictionary(contentsOf: $0) as? [String: String] } ?? [:]
        return StoredMessages(keys: table.keys) { Bundle.main.localizedString(forKey: $0, value: $0, table: nil) }
    }()

    init(keys: some Sequence<String>, localized: @escaping @Sendable (String) -> String) {
        self.keys = Set(keys)
        self.localized = localized
        templates = self.keys.compactMap(Self.template).sorted { ($0.weight, $1.key) > ($1.weight, $0.key) }
    }

    func shown(_ text: String) -> String {
        guard Self.hasHan(text) || text.contains("、") else { return text }
        if let known = cache.withLock({ $0[text] }) { return known }
        let result = translate(text)
        cache.withLock { if $0.count > 500 { $0 = [:] }; $0[text] = result }
        return result
    }

    private func translate(_ text: String) -> String {
        if keys.contains(text) { return localized(text) }
        let range = NSRange(text.startIndex..., in: text)
        for template in templates where text.contains(template.anchor) {
            guard let match = template.expression.firstMatch(in: text, range: range) else { continue }
            let arguments: [CVarArg] = template.isNumber.enumerated().map { index, isNumber in
                let part = Range(match.range(at: index + 1), in: text).map { String(text[$0]) } ?? ""
                return isNumber ? Int(part.replacingOccurrences(of: ",", with: "")) ?? 0 : shown(part.trimmingCharacters(in: .whitespaces))
            }
            return String(format: localized(template.key), locale: .current, arguments: arguments)
        }
        for separator in ["\n", "、"] where text.contains(separator) {
            return text.components(separatedBy: separator).map(shown).joined(separator: separator == "\n" ? "\n" : localized(separator))
        }
        return text
    }

    private static func template(_ key: String) -> Template? {
        let specifiers = key.matches(of: #/%(?:\d+\$)?(@|lld)/#)
        guard !specifiers.isEmpty else { return nil }
        var pattern = "^", literals: [String] = [], isNumber: [Bool] = []
        var position = key.startIndex
        for specifier in specifiers {
            literals.append(String(key[position..<specifier.range.lowerBound]))
            pattern += NSRegularExpression.escapedPattern(for: literals.last ?? "")
            isNumber.append(specifier.1 == "lld")
            pattern += isNumber.last == true ? "([0-9,]+)" : "(.+?)"
            position = specifier.range.upperBound
        }
        literals.append(String(key[position...]))
        pattern += NSRegularExpression.escapedPattern(for: literals.last ?? "") + "$"
        // `%@ 项` and the like would take any sentence that ends the same way.
        let han = literals.joined().unicodeScalars.filter(isHan).count
        guard isNumber.allSatisfy({ $0 }) ? han > 0 : han > 1, let anchor = literals.max(by: { $0.count < $1.count }),
              let expression = try? NSRegularExpression(pattern: pattern.replacingOccurrences(of: "%%", with: "%")) else { return nil }
        return Template(key: key, anchor: anchor.replacingOccurrences(of: "%%", with: "%"), weight: literals.joined().count, expression: expression, isNumber: isNumber)
    }

    private static func isHan(_ scalar: Unicode.Scalar) -> Bool { (0x3400...0x9FFF).contains(scalar.value) }
    private static func hasHan(_ text: String) -> Bool { text.unicodeScalars.contains(where: isHan) }
}
