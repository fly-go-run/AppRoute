import Foundation

/// What 导出诊断信息 puts in the zip (`docs/specs/UI7-settings-and-nodes.md` §4): versions, state, the rules text and the
/// profile, and the node names with a count per protocol. **Never** share links, server credentials, the controller
/// secret or the flow log: the bundle is meant to be sent to someone else.
///
/// The bundle is a whitelist: `Input` lists everything that may leave the app, and each field is written out in its own
/// redacted form. Never add the provider configuration as a whole or any of its keys to it (future ones such as SUB1's
/// `secretURLs` included): a new key is secret until someone has decided otherwise here, in code and in a test.
enum DiagnosticsBundle {
    struct Input {
        var appVersion: String
        var appBuild: String
        /// `AppRoute core 2` from the running core's controller; nil while the core is not running.
        var coreVersion: String?
        var macOSVersion: String
        var extensionState: ExtensionState
        var proxyStatus: String
        var routingPaused: Bool
        var runtime: ExtensionRuntimeStatus?
        var coreCrashLog: String?
        /// The two event files (EV1), each line sanitised again: metadata only, no address of any kind.
        var extensionEvents: Data?
        var appEvents: Data?
        /// Core diagnostic enums and counters only, independently retained after the extension stops.
        var networkDiagnostics: Data? = nil
        var dnsNetworkDiagnostics: Data? = nil
        var rules: String
        var profile: RoutingProfile?
        /// Read only to count and name the nodes; nothing of it is written out except the names.
        var shareLinks: String
        var date: Date = Date()
    }

    static let folder = "AppRoute-diagnostics"

    static func entries(for input: Input) -> [ZipArchive.Entry] {
        var files: [(String, String)] = [
            ("summary.txt", summary(input)),
            ("routing-status.json", routingStatus(input)),
            ("nodes.txt", nodes(input.shareLinks)),
            ("rules.txt", sanitizedRules(input.rules)),
        ]
        if let line = input.runtime?.v2Summary, !line.isEmpty { files.append(("v2-summary.txt", line + "\n")) }
        if let profile = input.profile { files.append(("profile.json", profileJSON(profile))) }
        if let log = input.coreCrashLog, !log.isEmpty { files.append(("core-crash.log", log)) }
        var entries = files.map { ZipArchive.Entry(name: "\(folder)/\($0.0)", data: Data($0.1.utf8)) }
        for (name, data) in [("events-extension.jsonl", input.extensionEvents), ("events-app.jsonl", input.appEvents)] {
            if let data, !data.isEmpty { entries.append(ZipArchive.Entry(name: "\(folder)/\(name)", data: data)) }
        }
        var hasNetworkDiagnostics = false
        for (name, data) in [("network-diagnostics.jsonl", input.networkDiagnostics), ("dns-network-diagnostics.jsonl", input.dnsNetworkDiagnostics)] {
            if let data, let safe = NetworkDiagnosticCodec.exportData(data) {
                entries.append(ZipArchive.Entry(name: "\(folder)/\(name)", data: safe))
                hasNetworkDiagnostics = true
            }
        }
        if hasNetworkDiagnostics {
            entries.append(ZipArchive.Entry(name: "\(folder)/network-diagnostics-readme.txt", data: Data(networkDiagnosticsReadme.utf8)))
        }
        return entries
    }

    private static let networkDiagnosticsReadme = """
        schema 1: only fixed enums and numeric counters are retained. The EventRecord detail field contains JSON.
        atMs is Unix milliseconds. extensionBuild + pid + source + runID identify a run. Missing source is a legacy
        core/provider record. Core generation identifies the network generation; DNS proxy generation=0 is unknown,
        never the policy generation. DNS proxy run/sequence is independent of the core and stored in its own file.
        provider-start/provider-stop are local provider markers; runID/sequence/generation=0 means unknown, and
        provider-stop records the stop request, not proof that every core event has drained. These markers are
        best effort too and may be missing after a full queue, disk failure or abrupt process termination.
        sequence gaps indicate missing records. droppedEvents counts only core-side drops; Swift disk/queue
        failures are reported only in system logs (subsystem \(AppIdentifiers.macAppBundleID), category network-diagnostics),
        not in that counter. Swift pending writes are capped at 64.
        Missing optional counters mean zero. Files are capped at 2 MB and retained for up to seven days;
        continuous ten-second windows can reach the size cap within a day. Old records can be absent.
        Absence of a diagnostic file/event is not evidence that no network failure occurred.
        established means TCP dial established, not HTTP/TLS/application success.
        failed counts final dial errors, including policy refusals (rejectedFailures); it is not a network-outage count.
        Empty chains are unclassified, so direct/proxy splits need not sum to the total.
        closedWithData/closedWithoutData count TCP flows closed in the window by whether their final lifetime
        download count was positive; they do not measure window throughput or prove HTTP success.
        direct means a core DIRECT connection, still passing through AppRoute; it is not an AppRoute-off control.
        pendingTCPFlows counts admitted TCP setup (sniffing/rules/dial), not only SYNs. oldestPendingTCPMs measures
        its oldest wait; established relays and hijacked DNS streams are not pending setup.
        dns-window records logical questions, not upstream packets. A cache hit or shared-flight caller is a question.
        One application lookup can appear in both dns-proxy and a core resolver; do not sum those layers as distinct
        application requests. Plain DIRECT UDP/53 forwarding has only UDP counters when it bypasses the resolver
        and enhanced DNS proxy; its response RCODE is not observed. Internal bootstrap exchanges are not separately
        observed when they bypass the instrumented resolver entry points.
        noError is a DNS RCODE, not proof of a usable address; noData is the NOERROR subset with zero answer records.
        Core RCODE counters also include typed RCODE evidence in a terminal error chain; they do not imply a
        delivered answer or agreement by every upstream resolver.
        NXDOMAIN, timeout and cancellation differ. Swift DNS replies and successful NE delivery are separate:
        completed includes final delivery, failure/drop or cancellation. A held query is still one question.
        trackingDrops counts queries omitted when the bounded bookkeeping is full; they are not failed DNS queries.
        UDP associationsOpened is local setup, not remote reachability. sent/received counts successful core socket
        operations; received is not necessarily delivered to the app. closedWithoutReply is lifetime evidence,
        not a network failure (one-way UDP exists). External close cannot distinguish node selection/reload/user close.
        Core omits inactive DNS-role/UDP windows; tcp-window is its heartbeat. DNS proxy emits its own idle heartbeat.
        """ + "\n"

    static func zip(for input: Input) -> Data {
        ZipArchive.data(for: entries(for: input), date: input.date)
    }

    static func fileName(date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmm"
        return "AppRoute-diagnostics-\(formatter.string(from: date)).zip"
    }

    // MARK: Files

    private static func summary(_ input: Input) -> String {
        let (counts, _) = nodeList(input.shareLinks)
        let nodeLine = counts.isEmpty ? "无" : counts.map { "\($0.label) \($0.count)" }.joined(separator: "，")
        let hasDiagnostics = input.networkDiagnostics.flatMap(NetworkDiagnosticCodec.exportData) != nil
            || input.dnsNetworkDiagnostics.flatMap(NetworkDiagnosticCodec.exportData) != nil
        return """
        AppRoute \(input.appVersion) (\(input.appBuild))
        内核: \(input.coreVersion ?? "未运行")
        macOS: \(input.macOSVersion)
        系统扩展: \(input.extensionState.settingsLine)
        连接状态: \(input.proxyStatus)
        节点: \(counts.reduce(0) { $0 + $1.count }) 个（\(nodeLine)）
        网络诊断: \(hasDiagnostics ? "已附带，指标含义见 network-diagnostics-readme.txt" : "无可读记录（可能是旧版本、未启用、已过保留期或文件不可读）；不代表没有发生网络故障")

        """
    }

    private struct StatusFile: Encodable {
        var proxyStatus: String
        var routingPaused: Bool
        var runtime: ExtensionRuntimeStatus?
    }

    private static func routingStatus(_ input: Input) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        // The subscriptions' node lists are the app's own cache, not part of the bundle (names are listed in nodes.txt from the links).
        var runtime = input.runtime
        runtime?.subscriptions = nil
        runtime?.v2Summary = nil // its own file, v2-summary.txt
        let file = StatusFile(proxyStatus: input.proxyStatus, routingPaused: input.routingPaused, runtime: runtime)
        return (try? encoder.encode(file)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
    }

    /// The profile as stored, except that a rule set's address shrinks to `scheme://host/…`: a custom source may carry a
    /// token in the path or the query, and the host is what a reader needs.
    private static func profileJSON(_ profile: RoutingProfile) -> String {
        var redacted = profile
        redacted.ruleSets = redacted.ruleSets.map { set in
            var set = set
            set.url = redactedAddress(set.url)
            return set
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(redacted)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
    }

    /// `scheme://host/…`: no credentials, path, query or fragment. An address without `://` becomes `…`.
    static func redactedAddress(_ address: String) -> String {
        guard let range = address.range(of: "://") else { return "…" }
        let scheme = address[..<range.lowerBound]
        let rest = address[range.upperBound...]
        let authority = rest.prefix { !"/?#".contains($0) }
        let host = authority.split(separator: "@", omittingEmptySubsequences: false).last.map(String.init) ?? ""
        return "\(scheme)://\(host)/…"
    }

    private static let urlPattern = try! NSRegularExpression(pattern: #"[A-Za-z][A-Za-z0-9+.\-]*://[^\s,;)"'<>]+"#)

    /// The rules text for export. Rule notes are free text and an old configuration may hold a pasted share link, so a
    /// line that names a share link is dropped and every other address shrinks to `scheme://host/…`.
    static func sanitizedRules(_ rules: String) -> String {
        var lines: [String] = []
        for line in rules.components(separatedBy: "\n") {
            let ns = line as NSString
            let matches = urlPattern.matches(in: line, range: NSRange(location: 0, length: ns.length))
            let urls = matches.map { ns.substring(with: $0.range) }
            if urls.contains(where: ShareLinks.looksLikeLink) { continue }
            var out = line
            for url in urls { out = out.replacingOccurrences(of: url, with: redactedAddress(url)) }
            lines.append(out)
        }
        return lines.joined(separator: "\n")
    }

    private static func nodes(_ shareLinks: String) -> String {
        let (counts, names) = nodeList(shareLinks)
        guard !names.isEmpty else { return "无节点\n" }
        var lines = counts.map { "\($0.label): \($0.count)" }
        lines.append("")
        lines += names.map { "\($0.label)\t\($0.name)" }
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: Nodes

    struct ProtocolCount: Equatable {
        var label: String
        var count: Int
    }

    struct NodeName: Equatable {
        var label: String
        var name: String
    }

    /// Protocol counts and node names from the link text. Only the scheme and the name part are read: the `#fragment`
    /// (or the `ps` of a vmess JSON); the rest of a link is never looked at, kept or returned.
    static func nodeList(_ shareLinks: String) -> (counts: [ProtocolCount], names: [NodeName]) {
        var counts: [String: Int] = [:]
        var order: [String] = []
        var names: [NodeName] = []
        for line in shareLinks.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard ShareLinks.looksLikeLink(trimmed), let range = trimmed.range(of: "://") else { continue }
            let scheme = ShareLinks.canonicalScheme(String(trimmed[..<range.lowerBound]))
            let label = ProxyTypeLabel.text(for: scheme == "ss" ? "shadowsocks" : scheme)
            if counts[label] == nil { order.append(label) }
            counts[label, default: 0] += 1
            names.append(NodeName(label: label, name: name(of: trimmed, scheme: scheme) ?? label))
        }
        return (order.map { ProtocolCount(label: $0, count: counts[$0] ?? 0) }, names)
    }

    private static func name(of link: String, scheme: String) -> String? {
        if scheme == "vmess" {
            let encoded = link.dropFirst("vmess://".count)
            var base64 = String(encoded.prefix { $0 != "#" })
                .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while base64.count % 4 != 0 { base64 += "=" }
            if let data = Data(base64Encoded: base64),
               let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let ps = object["ps"] as? String, !ps.isEmpty { return ps }
        }
        guard let hash = link.firstIndex(of: "#") else { return nil }
        let fragment = String(link[link.index(after: hash)...])
        let decoded = fragment.removingPercentEncoding ?? fragment
        return decoded.isEmpty ? nil : decoded
    }
}
