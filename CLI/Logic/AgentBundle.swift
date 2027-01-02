import Foundation

/// The `Rabbo.app` this command line belongs to (AG1): `<app>/Contents/Helpers/rabbo`, also when it was started through a link
/// (Homebrew puts one on the `PATH`).
struct AgentBundle: Equatable {
    var url: URL

    init?(executable: URL) {
        let helpers = executable.resolvingSymlinksInPath().deletingLastPathComponent()
        let contents = helpers.deletingLastPathComponent()
        let app = contents.deletingLastPathComponent()
        guard helpers.lastPathComponent == "Helpers", contents.lastPathComponent == "Contents", app.pathExtension == "app" else { return nil }
        url = app
    }

    var guideURL: URL { url.appendingPathComponent("Contents/Resources/skills/rabbo/SKILL.md") }

    private var info: [String: Any] { Bundle(url: url)?.infoDictionary ?? [:] }
    var identifier: String? { info["CFBundleIdentifier"] as? String }

    static func version(_ bundle: AgentBundle?) -> AgentJSON {
        ["version": .text(bundle?.info["CFBundleShortVersionString"] as? String), "build": .text(bundle?.info["CFBundleVersion"] as? String),
         "protocol": .number(AgentProtocol.version)]
    }
}
