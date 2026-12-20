#if APPROUTE_RUST_CORE
import Foundation

// PL2-M2: today's traffic is the core's (rust-core/src/traffic.rs). It counts
// direct and proxy bytes per local day, keeps 30 days in traffic.v1.json in the
// home it was given and writes them itself; the older traffic.json there is
// merged in and deleted once written. The host only reports its zone.
enum RustTraffic {
    /// The day boundary: the name gives the summer-time rule, the offset is what this device sees now.
    static var timeZone: [String: Any] {
        let zone = TimeZone.current
        return ["name": zone.identifier, "offset": zone.secondsFromGMT()]
    }

    private struct Answer: Decodable {
        struct Day: Decodable { var date: String; var direct: Int64; var proxy: Int64 }
        var today: Day
    }

    static func today(core: OpaquePointer) -> TrafficToday? {
        guard let raw = ar_core_control(core, #"{"op":"trafficDays"}"#) else { return nil }
        defer { ar_string_free(raw) }
        guard let answer = try? JSONDecoder().decode(Answer.self, from: Data(bytes: raw, count: strlen(raw))) else { return nil }
        return TrafficToday(day: answer.today.date, proxy: answer.today.proxy, direct: answer.today.direct)
    }
}

// The core puts the built-in rules (local network, intranet names, captive
// portal and system services) in front of these lines itself
// (rust-core/src/builtin.rs). Pass only the platform and the owner's suffixes.
enum RustBuiltinRules {
    static func request(domains: [String]) -> [String: Any] {
        ["platform": "apple", "intranetDomains": domains]
    }
}

// PL2-M3: the core owns subscriptions and external rule sets
// (rust-core/src/sources/, RustSources): it reads its cache, downloads,
// refreshes each subscription on its interval with backoff and reports their
// state. The host passes their URLs, never a body it downloaded; an imported
// file (a local source) is the only body it hands over.
struct RustInput: Sendable {
    enum InputError: Error { case invalid }
    let links: String
    let rules: String
    let profile: String
    let secrets: [String: String]

    /// The configuration's `sourceBodies` (local sources), `sourceUrls` (subscriptions by id) and `ruleSources`
    /// (external rule sets by name: URL and format). The URLs reach the core here only; it never writes one to a file
    /// name or a log. Throws when the profile names a source whose secret is missing.
    func sourceFields() throws -> [String: Any] {
        let fields = profile.isEmpty ? [:] : try JSONSerialization.jsonObject(with: Data(profile.utf8)) as? [String: Any] ?? [:]
        var bodies = [String: String](), urls = [String: String](), ruleSources = [String: [String]]()
        for key in ["localSources", "subscriptions"] {
            for source in fields[key] as? [[String: Any]] ?? [] {
                guard let id = source["id"] as? String, let value = secrets[id], bodies[id] == nil, urls[id] == nil
                else { throw InputError.invalid }
                if key == "localSources" { bodies[id] = value } else { urls[id] = value }
            }
        }
        for item in fields["ruleSets"] as? [[String: Any]] ?? [] {
            guard let ref = item["url"] as? String, ref.hasPrefix("secret:") else { continue }
            guard let url = secrets[String(ref.dropFirst(7))], let name = item["name"] as? String,
                  let format = item["format"] as? String, ruleSources[name] == nil else { throw InputError.invalid }
            ruleSources[name] = [url, format]
        }
        return ["sourceBodies": bodies, "sourceUrls": urls, "ruleSources": ruleSources]
    }
}
#endif
