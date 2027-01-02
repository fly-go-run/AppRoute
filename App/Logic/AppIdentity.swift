import Foundation

/// The "app" a flow belongs to, as the user would recognise it: the outer .app bundle, else the command-line tool,
/// else just the signing identifier. Pure data so the grouping and the icon decision can be tested without AppKit.
struct AppIdentity: Equatable, Sendable {
    enum Kind: Hashable, Sendable {
        /// Show the bundle's own icon.
        case bundle(path: String)
        /// A tool the user runs without a bundle (curl, node, brew installs): show the Terminal icon.
        case commandLine(path: String)
        /// A system daemon or helper (mDNSResponder, under /usr/sbin, /usr/libexec, /System): a generic system icon.
        case systemTool(path: String)
        /// The audit token could not be resolved: show a generic icon.
        case unknown
    }

    /// Stable grouping key: bundle identifier (else bundle path) for apps, executable path for tools (a policy covers one
    /// path, and tools such as `node` share a signing identifier across paths), signing identifier when there is no path.
    var key: String
    var name: String
    var bundleIdentifier: String?
    var kind: Kind
    /// Secondary text under the name: bundle identifier, else the executable path with the home folder as ~.
    var subtitle: String
    /// Executable of the process that opened the flow (a helper for apps), or of the tool itself. Policy identity for
    /// tools and for bundles without an identifier.
    var executablePath: String?
    /// Code-signing identifier of the flow's process. What the extension's IN-USER sees for a flow without a bundle.
    var signingIdentifier: String?
    /// The signing identity the extension verified for a tool without a bundle (`FlowRecord.verifiedSigningIdentifier` and
    /// the record's Team ID). A policy on such a tool follows the identity, not the path.
    var signed: SignedIdentity?
    /// Set for an entry made by 按路径添加 (AP3): the pattern its policy matches executable paths with. Such an identity has no
    /// executable of its own.
    var pathPattern: String?

    /// Read once: `NSHomeDirectory()` costs ~40 µs per call, which adds up to seconds over a 50 000-record log.
    static let homeDirectory = NSHomeDirectory()

    init(record: FlowRecord, home: String = AppIdentity.homeDirectory) {
        executablePath = record.executablePath
        signingIdentifier = record.signingIdentifier
        if let bundle = record.appBundlePath {
            let file = (bundle as NSString).lastPathComponent
            key = record.appBundleIdentifier ?? bundle
            name = (file as NSString).deletingPathExtension
            bundleIdentifier = record.appBundleIdentifier
            kind = .bundle(path: bundle)
            subtitle = record.appBundleIdentifier ?? Self.abbreviate(bundle, home: home)
        } else if let path = record.executablePath {
            // Which versions of a verified tool share one row is decided with the policies (`AppList.mergingVersions`), not here:
            // a path policy stored for one version must not claim the others.
            signed = record.verifiedSigningIdentifier.flatMap { id in
                record.teamIdentifier.flatMap { SignedIdentity(identifier: id, team: $0) }
            }
            key = path
            name = Self.toolName(path: path)
            bundleIdentifier = nil
            kind = Self.isSystemTool(path) ? .systemTool(path: path) : .commandLine(path: path)
            subtitle = Self.abbreviate(path, home: home)
        } else {
            key = record.signingIdentifier
            name = record.signingIdentifier
            bundleIdentifier = nil
            kind = .unknown
            subtitle = String(localized: "未知来源")
        }
    }

    /// An app picked from disk (the + button or a drop) that has not connected yet.
    init(bundlePath: String, bundleIdentifier: String?, name: String, executablePath: String?, home: String = AppIdentity.homeDirectory) {
        key = bundleIdentifier ?? bundlePath
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        kind = .bundle(path: bundlePath)
        subtitle = bundleIdentifier ?? Self.abbreviate(bundlePath, home: home)
        self.executablePath = executablePath
    }

    /// An app that only exists as a stored policy (no flows this session).
    init(policy: AppPolicy, home: String = AppIdentity.homeDirectory) {
        name = policy.displayName
        switch policy.match {
        case let .bundle(identifier, path):
            key = identifier
            bundleIdentifier = identifier
            kind = .bundle(path: path)
            subtitle = identifier
            executablePath = nil
        case let .executable(path):
            key = path
            bundleIdentifier = nil
            executablePath = path
            kind = Self.toolKind(path: path)
            subtitle = Self.abbreviate(path, home: home)
        case let .signed(identifier, team, path):
            signed = SignedIdentity(identifier: identifier, team: team)
            key = signed?.key ?? path
            bundleIdentifier = nil
            executablePath = path.isEmpty ? nil : path
            kind = Self.toolKind(path: path)
            subtitle = Self.abbreviate(path, home: home)
        case let .pathPattern(pattern):
            self.pathPattern = pattern
            key = AppList.id(for: policy.match)
            bundleIdentifier = nil
            executablePath = nil
            kind = .commandLine(path: pattern)
            subtitle = Self.abbreviate(pattern, home: home)
        }
    }

    /// An entry for a path pattern (AP3) that has no policy yet: the terminal icon of a tool, the pattern as its subtitle (a
    /// tooltip only).
    init(pathPattern pattern: String, name: String, home: String = AppIdentity.homeDirectory) {
        self.name = name
        self.pathPattern = pattern
        key = AppList.id(for: .pathPattern(pattern: pattern))
        bundleIdentifier = nil
        executablePath = nil
        kind = .commandLine(path: pattern)
        subtitle = Self.abbreviate(pattern, home: home)
    }

    /// A bundle's own executable keeps the bundle's icon.
    private static func toolKind(path: String) -> Kind {
        if let range = path.range(of: ".app/") { return .bundle(path: String(path[..<range.lowerBound]) + ".app") }
        return isSystemTool(path) ? .systemTool(path: path) : .commandLine(path: path)
    }

    /// What a policy for this app would match: the outer bundle identifier for apps, else the verified signing identity of a
    /// tool, else the executable path. nil when none is known (an unattributed flow); the caller still has to check that the
    /// rule can be written.
    var policyMatch: AppPolicy.Match? {
        if let pathPattern { return .pathPattern(pattern: pathPattern) }
        if case let .bundle(path) = kind, let bundleIdentifier { return .bundle(identifier: bundleIdentifier, path: path) }
        if let signed { return .signed(identifier: signed.identifier, team: signed.team, path: executablePath ?? "") }
        return executableMatch
    }

    /// The path-based match, which policies stored before signed identities (or for an unverified tool) use.
    var executableMatch: AppPolicy.Match? {
        executablePath.map { .executable(path: $0) }
    }

    /// Name of the process that opened the flow (a helper inside a bundle, or the tool itself).
    static func processName(of record: FlowRecord) -> String {
        record.executablePath.map(toolName(path:)) ?? record.signingIdentifier
    }

    /// What a bundle policy's identifier is compared with: the outer app's bundle identifier, else the signing
    /// identifier, as `CoreIdentity.user` in the extension (the value IN-USER matches).
    var coreUser: String? {
        if let bundleIdentifier, !bundleIdentifier.isEmpty { return bundleIdentifier }
        return signingIdentifier.flatMap { $0.isEmpty ? nil : $0 }
    }

    /// File name of a tool; a version number (`2.1.284`, how some CLIs install themselves) names nothing, so the
    /// nearest meaningful folder gives the name: `~/.local/share/claude/versions/2.1.284` is `claude`.
    static func toolName(path: String) -> String {
        let file = (path as NSString).lastPathComponent
        // Ordinary names (the common case, once per flow record) never reach the regex: a version starts with a digit.
        guard file.first.map({ !$0.isASCII || $0.isNumber }) ?? false, file.wholeMatch(of: versionName) != nil else {
            return file
        }
        let skipped: Set<String> = ["versions", "version", "bin", "/"]
        let folders = ((path as NSString).deletingLastPathComponent as NSString).pathComponents
        return folders.last { !skipped.contains($0.lowercased()) && !$0.isEmpty } ?? file
    }

    /// Built once. `Regex` is not `Sendable` yet but is immutable, and matching with it from several threads is safe.
    nonisolated(unsafe) private static let versionName = /\d+(\.\d+)+([-+.][0-9A-Za-z.]+)?/

    private static let systemPrefixes = ["/usr/sbin/", "/usr/libexec/", "/sbin/", "/System/"]

    static func isSystemTool(_ path: String) -> Bool {
        systemPrefixes.contains { path.hasPrefix($0) }
    }

    /// System background daemon or `/System/Library/` helper (not user-facing apps under `/System/Applications/`).
    var isSystemProcess: Bool {
        switch kind {
        case .systemTool:
            return true
        case .bundle(let path):
            return path.hasPrefix("/System/Library/")
        case .commandLine, .unknown:
            return false
        }
    }

    /// Search over name, bundle identifier and path; an empty query matches everything.
    func matches(_ query: String) -> Bool {
        let query = query.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return true }
        let path: String?
        switch kind {
        case .bundle(let p), .commandLine(let p), .systemTool(let p): path = p
        case .unknown: path = nil
        }
        return [name, bundleIdentifier, path, subtitle].contains { $0?.localizedCaseInsensitiveContains(query) == true }
    }

    private static let browserBundleIDs: Set<String> = [
        "com.apple.safari", "com.apple.safaritechnologypreview",
        "com.google.chrome", "com.google.chrome.beta", "com.google.chrome.canary", "com.google.chrome.dev",
        "org.chromium.chromium",
        "company.thebrowser.browser", "company.thebrowser.dia",
        "com.microsoft.edgemac", "com.microsoft.edgemac.beta", "com.microsoft.edgemac.dev",
        "com.brave.browser", "com.brave.browser.beta", "com.brave.browser.nightly",
        "org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly",
        "com.operasoftware.opera", "com.vivaldi.vivaldi", "com.kagi.kagimacos", "app.zen-browser.zen",
    ]

    /// True for multi-site web browsers, where setting a fixed app proxy skips domain/service rules.
    var isBrowser: Bool {
        bundleIdentifier.map { Self.browserBundleIDs.contains($0.lowercased()) } ?? false
    }

    static let browserFixedProxyBadge = String(localized: "跳过域名规则")
    static let browserFixedProxyHelp = String(localized: "固定走此代理时会跳过域名与服务分流；如需按网站选节点，请将联网方式改为「跟随默认」。")

    private static func abbreviate(_ path: String, home: String) -> String {
        guard !home.isEmpty, home != "/", path == home || path.hasPrefix(home + "/") else { return path }
        return "~" + path.dropFirst(home.count)
    }
}
