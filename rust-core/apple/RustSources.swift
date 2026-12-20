#if APPROUTE_RUST_CORE
import CryptoKit
import Foundation

/// PL2-M3 on the Mac and the iPhone (docs/specs/PL2-control-plane-in-core.md): the core owns the subscriptions and the
/// external rule sets in the host's core directory. It reads its cache, downloads what has none (direct before it runs,
/// then through 节点选择's node first and direct after), refreshes each subscription on its own interval with backoff,
/// quarantines a body without usable nodes and reports each one's state.
///
/// No key: the same store keeps the manual choices beside the cache, unsealed on Apple since PL2-M1, and a key would turn
/// them into damaged files. The directory is the extension's own (Mac, root only) or the App Group's under Data
/// Protection (iPhone), as the cache before.
enum RustSources {
    /// One token per start. Cancellation can precede open or race a native call.
    /// Clearing the handle under the same lock precedes ar_sources_free.
    final class Start: @unchecked Sendable {
        private let lock = NSLock()
        private var handle: OpaquePointer?
        private var cancelled = false

        func bind(_ sources: OpaquePointer) -> Bool {
            lock.withLock {
                guard !cancelled else { return false }
                handle = sources
                return true
            }
        }
        func unbind() { lock.withLock { handle = nil } }
        func cancel() {
            lock.withLock {
                cancelled = true
                if let handle { ar_sources_cancel_start(handle) }
            }
        }
    }

    /// One subscription as the core reports it (`{"op":"sources"}`).
    struct Subscription: Decodable {
        struct Usage: Decodable {
            var used: Int64?
            var total: Int64?
            var expire: Int64?
        }
        var id: String
        /// Unix milliseconds of the cached body; nil before the first download.
        var updatedAt: Int64?
        /// `download` or `parse` until it updates.
        var error: String?
        var usage: Usage?
    }

    /// The core's sources in `home`, with what the host cached before PL2-M3 read in (`Legacy`). nil when the directory
    /// cannot be opened. The caller frees it after the start.
    static func open(home: URL, input: RustInput, legacy: Legacy) -> OpaquePointer? {
        guard let sources = ar_sources_open(home.path, nil, 0) else { return nil }
        legacy.migrate(input, into: sources)
        return sources
    }

    static func status(_ core: OpaquePointer) -> [Subscription] {
        struct Answer: Decodable { var subscriptions: [Subscription] }
        guard let raw = ar_core_control(core, #"{"op":"sources"}"#) else { return [] }
        defer { ar_string_free(raw) }
        return (try? JSONDecoder().decode(Answer.self, from: Data(bytes: raw, count: strlen(raw))))?.subscriptions ?? []
    }

    /// 更新: downloads it now, whatever its age and backoff, and applies what is new. nil when it updated, else why not as
    /// `subscription <id>: <reason>` with one of `SubscriptionFailure`'s canonical reasons (never the URL or core text).
    static func refresh(_ core: OpaquePointer, id: String) -> String? {
        struct Outcome: Decodable { var refreshed: [String] }
        guard let request = try? JSONSerialization.data(withJSONObject: ["op": "refreshSources", "ids": [id]]) else {
            return "subscription \(id): the subscription could not be fetched"
        }
        guard let raw = ar_core_control(core, String(decoding: request, as: UTF8.self)) else {
            // The pass failed as a whole: the core keeps the nodes it had.
            return "subscription \(id): the new nodes could not be applied"
        }
        defer { ar_string_free(raw) }
        let outcome = try? JSONDecoder().decode(Outcome.self, from: Data(bytes: raw, count: strlen(raw)))
        if outcome?.refreshed.contains(id) == true { return nil }
        let reason = switch status(core).first(where: { $0.id == id }).map({ $0.error }) {
        case "parse"??: "the subscription has no usable proxies"
        case nil: "the subscription is no longer part of the running configuration"
        default: "the download failed"
        }
        return "subscription \(id): \(reason)"
    }

    /// The configuration in effect is the stored one: the cache of every source it no longer names goes.
    static func clean(_ core: OpaquePointer) {
        if let raw = ar_core_control(core, #"{"op":"cleanSources"}"#) { ar_string_free(raw) }
    }

    /// What the host cached itself before the core did (PL2 旧数据清理): read into the core's cache with
    /// `ar_sources_import`, then deleted. Every entry that can be read is imported; the files go only once all of them were
    /// read and the import wrote and read back every entry. A file that is there but cannot be read now, or an import that
    /// fails, leaves all of them for the next start, which imports again (an entry the core already has stays). The
    /// directories are their own marker: no flag says it is done.
    struct Legacy {
        /// The core directory, where the rule caches were too: `rust-rule-cache/` under an older key and the Go core's
        /// `rulesets/`.
        let home: URL
        /// A subscription's earlier cache files by id and URL, the one to use first. A quota kept beside a body is
        /// `<file>.usage` (the Mac's).
        let subscription: @Sendable (_ id: String, _ url: String) -> [URL]
        /// Deleted once imported, with `rulesets/` and the older rule keys.
        let directories: [URL]

        private struct RuleSet {
            let id: String, url: String, name: String, behavior: String, format: String
        }

        func migrate(_ input: RustInput, into sources: OpaquePointer) {
            guard let fields = (try? JSONSerialization.jsonObject(with: Data(input.profile.utf8))) as? [String: Any] else { return }
            let rules: [RuleSet] = (fields["ruleSets"] as? [[String: Any]] ?? []).compactMap { item in
                guard let ref = item["url"] as? String, ref.hasPrefix("secret:"), let url = input.secrets[String(ref.dropFirst(7))],
                      let name = item["name"] as? String, let behavior = item["behavior"] as? String,
                      let format = item["format"] as? String else { return nil }
                return RuleSet(id: String(ref.dropFirst(7)), url: url, name: name, behavior: behavior, format: format)
            }
            let goRules = home.appendingPathComponent("rulesets", isDirectory: true)
            let olderKeys = rules.compactMap(olderKey)
            let leftovers = directories + [goRules] + olderKeys
            guard leftovers.contains(where: { FileManager.default.fileExists(atPath: $0.path) }) else { return }
            // Something there could not be read now: what could be is imported, nothing is deleted.
            var unread = false
            // Pass one entry through JSON/FFI at a time on the memory-limited
            // packet tunnel. Keep every original until all writes are verified.
            func importEntry(_ kind: String, _ entry: [String: Any]) -> Bool {
                autoreleasepool {
                    guard let request = try? JSONSerialization.data(withJSONObject: [kind: [entry]]) else { return false }
                    return ar_sources_import(sources, String(decoding: request, as: UTF8.self)) >= 0
                }
            }
            for source in fields["subscriptions"] as? [[String: Any]] ?? [] {
                guard let id = source["id"] as? String, let url = input.secrets[id] else { continue }
                for file in subscription(id, url) {
                    let read: (Data, Int64)?
                    do { read = try Self.read(file) } catch {
                        // Retried next time, never passed over for an older file.
                        unread = true
                        break
                    }
                    guard let (data, time) = read, let body = String(data: data, encoding: .utf8) else { continue }
                    var entry: [String: Any] = ["id": id, "url": url, "body": body, "updatedAt": time]
                    do {
                        // The body goes without its quota if that cannot be read; the next import brings it.
                        if let (raw, _) = try Self.read(file.appendingPathExtension("usage")),
                           let usage = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Int64],
                           Set(usage.keys).isSubset(of: ["used", "total", "expire"]) {
                            entry["usage"] = usage
                        }
                    } catch {
                        unread = true
                    }
                    guard importEntry("subscriptions", entry) else { return }
                    break
                }
            }
            for rule in rules {
                let found: (String, Int64)?
                do { found = try olderKey(rule).flatMap(Self.checked) ?? goRule(rule, in: goRules) } catch {
                    unread = true
                    continue
                }
                guard let (body, time) = found else { continue }
                guard importEntry("ruleSets", ["name": rule.name, "url": rule.url, "behavior": rule.behavior,
                                                "format": rule.format, "body": body, "updatedAt": time]) else { return }
            }
            guard !unread else { return }
            for item in leftovers { try? FileManager.default.removeItem(at: item) }
        }

        /// The Rust cache's key before it matched the core's: `rust-rule-cache/<sha256 of [id, url, name, behavior, format]>`.
        private func olderKey(_ rule: RuleSet) -> URL? {
            guard let bytes = try? JSONEncoder().encode([rule.id, rule.url, rule.name, rule.behavior, rule.format]) else { return nil }
            return home.appendingPathComponent("rust-rule-cache", isDirectory: true).appendingPathComponent(Self.hex(bytes))
        }

        /// The Go core's file: `rulesets/<name>-<first 8 bytes of sha256(url, behavior, format)>.<ext>`, read as the core
        /// reads a download.
        private func goRule(_ rule: RuleSet, in directory: URL) throws -> (String, Int64)? {
            let digest = SHA256.hash(data: Data("\(rule.url)\0\(rule.behavior)\0\(rule.format)".utf8)).prefix(8)
                .map { String(format: "%02x", $0) }.joined()
            let safe = rule.name.unicodeScalars.map { scalar in
                scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "-_.".unicodeScalars.contains(scalar))
                    ? String(scalar) : "_"
            }.joined()
            let ext = ["text": "txt", "list": "list", "yaml": "yaml"][rule.format] ?? "mrs"
            guard let (bytes, time) = try Self.read(directory.appendingPathComponent("\(safe)-\(digest).\(ext)")),
                  let text = rule.format == "mrs" ? "mrs:" + bytes.base64EncodedString() : String(data: bytes, encoding: .utf8),
                  !text.utf8.contains(0),
                  let raw = ar_document("parseRuleSet", "", text, "", rule.behavior, rule.format) else { return nil }
            defer { ar_string_free(raw) }
            return (String(cString: raw), time)
        }

        /// A file with a sha256 header, its body as text.
        private static func checked(_ file: URL) throws -> (String, Int64)? {
            guard let (data, time) = try read(file), data.count > 32,
                  SHA256.hash(data: data.dropFirst(32)).elementsEqual(data.prefix(32)),
                  let body = String(data: data.dropFirst(32), encoding: .utf8) else { return nil }
            return (body, time)
        }

        /// The file's bytes and when it was written (Unix milliseconds); nil when there is none, or none the core could
        /// use. Throws when it is there but cannot be read now.
        private static func read(_ file: URL) throws -> (Data, Int64)? {
            let values: URLResourceValues
            do {
                values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .contentModificationDateKey])
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                return nil
            }
            guard values.isRegularFile == true, let size = values.fileSize, size > 0, size <= (8 << 20) + 32 else { return nil }
            let data = try Data(contentsOf: file)
            let time = (values.contentModificationDate ?? Date(timeIntervalSince1970: 0)).timeIntervalSince1970
            return (data, Int64(max(0, time) * 1000))
        }

        static func hex(_ data: Data) -> String {
            SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
    }
}
#endif
