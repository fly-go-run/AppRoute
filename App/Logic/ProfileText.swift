import Foundation

/// The profile as readable JSON for the generated-config view.
enum ProfileText {
    static func pretty(_ profile: RoutingProfile?) -> String {
        guard let profile else { return String(localized: "没有保存的策略组和规则集") }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(profile) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}
