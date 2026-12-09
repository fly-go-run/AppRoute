import CryptoKit
import Foundation

/// RT2: the custom rules edited in the system's default text app. The text goes to a file of its own in the app's support folder
/// (never the stored configuration, never a preference file), the editor works on that file, and the app reads it again only when
/// the owner says 应用更改. One writer at a time: while the file is out, the page's rows are read-only.
struct ExternalRuleFile: Sendable {
    /// What the file holds right now.
    enum Content: Equatable, Sendable {
        case text(String)
        /// Nothing, or only blanks: an editor that saved before the owner typed, or one that truncates first. Never clears the rules.
        case empty
        case missing
        case unreadable
        /// The text kept changing for as long as the reads waited: still being written, so not committable yet.
        case unsettled
    }

    /// What reading the file after the owner asked to apply found.
    enum Change: Equatable, Sendable {
        case changed(String)
        /// The text is the one last written or applied.
        case unchanged
        case empty
        case missing
        case unreadable
        case unsettled
    }

    let url: URL
    private(set) var baseline: String?

    /// `~/Library/Application Support/AppRoute/自定义规则.txt`
    static var standardURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("AppRoute", isDirectory: true).appendingPathComponent("自定义规则.txt")
    }

    init(url: URL = Self.standardURL) {
        self.url = url
    }

    /// Writes `text` for the editor. What the app has committed (`committed`) is the version a change is measured from: the text
    /// written may hold edits the sheet never applied, and those count as changes until they are applied.
    mutating func begin(with text: String, committed: String) throws {
        let folder = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url, options: .atomic)
        baseline = Self.digest(RuleText.normalised(committed))
    }

    func read() -> Content {
        guard FileManager.default.fileExists(atPath: url.path) else { return .missing }
        guard var data = try? Data(contentsOf: url) else { return .unreadable }
        // A BOM is how some editors mark UTF-8; it is no part of the first rule.
        if data.starts(with: [0xEF, 0xBB, 0xBF]) { data.removeFirst(3) }
        guard let text = String(data: data, encoding: .utf8) else { return .unreadable }
        return text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .empty : .text(RuleText.normalised(text))
    }

    /// Reads the file once it has settled. An editor that saves by writing a temporary file and swapping it in leaves a moment with
    /// no file (or an empty one), and one that writes in pieces leaves a half-written text: a text counts only when two reads
    /// `pause` apart agree, and a missing or empty file is read again a few times before it counts as missing or empty. A text that
    /// never held still is `unsettled`, and is not to be committed.
    func settled(attempts: Int = 4, pause: Duration = .milliseconds(250),
                 sleep: @Sendable (Duration) async -> Void = { try? await Task.sleep(for: $0) }) async -> Content {
        var latest = read()
        for _ in 0..<max(attempts, 1) {
            if case .text = latest {
                await sleep(pause)
                let again = read()
                if again == latest { return latest }
                latest = again
            } else if latest == .unreadable {
                return latest
            } else {
                await sleep(pause)
                latest = read()
            }
        }
        // A text read last and never confirmed by a second read.
        if case .text = latest { return .unsettled }
        return latest
    }

    /// The change since the last written or applied text.
    func change(sleep: @Sendable (Duration) async -> Void = { try? await Task.sleep(for: $0) }) async -> Change {
        switch await settled(sleep: sleep) {
        case let .text(text): return Self.digest(text) == baseline ? .unchanged : .changed(text)
        case .empty: return .empty
        case .missing: return .missing
        case .unreadable: return .unreadable
        case .unsettled: return .unsettled
        }
    }

    /// The text the app has now applied: the next change is measured from it.
    mutating func applied(_ text: String) {
        baseline = Self.digest(RuleText.normalised(text))
    }

    func remove() {
        try? FileManager.default.removeItem(at: url)
    }

    private static func digest(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
