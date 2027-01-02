import Foundation

extension String {
    /// The sample's own names (nodes, subscriptions, apps) in the interface's language, so the fixture can be read and photographed in
    /// English. Only for the sample; Rabbo's own group names are not among them.
    var sample: String {
        guard !AppLanguage.isChinese else { return self }
        return Self.sampleWords.reduce(self) { text, word in text.replacingOccurrences(of: word.0 + "(?!节点)", with: word.1, options: .regularExpression) }
    }

    /// Longer words first where one contains another.
    private static let sampleWords: [(String, String)] = [
        ("节点选择（导入）", "Proxy (imported)"), ("自动选择（导入）", "Fastest (imported)"), ("我的订阅", "My subscription"), ("备用订阅", "Backup"),
        ("试用订阅", "Trial"), ("极光云", "Aurora Cloud"), ("备用机场", "Backup provider"), ("机场", "Provider"), ("公司网络", "Office network"),
        ("公司出口", "Office exit"), ("办公旧组", "Old office"), ("办公", "Office"), ("旧入口", "Old entry"), ("旧出口", "Old exit"), ("旧分组", "Old group"),
        ("迅雷", "Thunder"), ("QQ音乐", "QQ Music"), ("链式", "Relay"), ("过期\\|剩余", "Expired|Left"), ("从 Shadowrocket 复制的其他内容", "other text copied from Shadowrocket"),
        ("复制的其他内容", "other text copied from Shadowrocket"), ("还没复制完整的链接", "a link that was not fully copied"), ("备份", "backup"),
        ("香港", "Hong Kong"), ("日本", "Japan"), ("新加坡", "Singapore"), ("美国", "US"), ("首尔", "Korea"), ("台北", "Taiwan"),
        ("家宽", "Home"), ("专线", "Premium"), ("备用", "Backup"), ("电信", "China Telecom"), ("境外", "Outside China"), ("国内中转", "China relay"),
    ]
}
