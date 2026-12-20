#if APPROUTE_RUST_CORE
import Foundation

extension RustInput {
    /// `platform` is the core's instance budget override (`"platform"` in the
    /// start JSON), read once at start; a reload validates but keeps it.
    func iosConfiguration(dns: [String: Any], strict: IOSStrictDestinations, platform: [String: Any] = [:]) throws -> String {
        if try IOSRustProfile.tailnet(profile)?.only == true {
            // No subscription, proxy, or proxy probes in this mode.
            var object: [String: Any] = ["version": 1, "rules": "MATCH,DIRECT", "dns": dns,
                "strictDestinations": ["domains": strict.domains, "cidrs": strict.cidrs], "timeZone": RustTraffic.timeZone]
            if !platform.isEmpty { object["platform"] = platform }
            return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        }
        let domains = IntranetDomains.user(profile: profile)
        guard domains.allSatisfy({ (try? IntranetDomains.normalize($0).get()) == $0 }) else { throw InputError.invalid }
        var object: [String: Any] = [
            "version": 1, "shareLinks": links, "rules": rules, "builtinRules": RustBuiltinRules.request(domains: domains),
            "appProfile": try IOSRustProfile.project(profile), "allowPartialSources": true, "dns": dns,
            "strictDestinations": ["domains": strict.domains, "cidrs": strict.cidrs],
            "timeZone": RustTraffic.timeZone
        ]
        // PL2-M3: the core fills in the subscriptions and rule sets from its cache or a download.
        object.merge(try sourceFields()) { _, sources in sources }
        if !platform.isEmpty { object["platform"] = platform }
        if let payload = secrets[CoreConfigurationKey.httpModulePayload] {
            object["httpModules"] = try JSONSerialization.jsonObject(with: Data(payload.utf8))
        }
        // Only pass exact matches from this phone's previous, protected file.
        // New links and remote subscriptions cannot inherit a TLS exception.
        struct Snapshot: Decodable { let shareLinks: String }
        if !links.isEmpty,
           let raw = try? Data(contentsOf: IOSAppGroup.previousStateURL),
           let old = try? JSONDecoder().decode(Snapshot.self, from: raw) {
            let saved = Set(old.shareLinks.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) })
            let matches = links.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { saved.contains($0) && ($0.hasPrefix("vless://") || $0.hasPrefix("hy2://") || $0.hasPrefix("hysteria2://") || $0.hasPrefix("anytls://")) }
            if !matches.isEmpty { object["savedManualLinks"] = matches }
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }
}

extension RustSources.Legacy {
    /// The tunnel's caches before PL2-M3 (PL2 旧数据清理): `ios-subscriptions/<sha256(id\0url)>.yaml`, and the Go core's
    /// `subscriptions/<id>.yaml` only while the address is the one the pre-0.1.2 snapshot names, since its name does not
    /// bind the address. A snapshot that is there but cannot be read now tells nothing: the Go files are neither imported
    /// nor deleted until it can be.
    static var tunnel: RustSources.Legacy {
        let home = IOSAppGroup.coreHomeURL
        let cache = home.appendingPathComponent("ios-subscriptions", isDirectory: true)
        let go = home.appendingPathComponent("subscriptions", isDirectory: true)
        let previous = previousURLs()
        return RustSources.Legacy(home: home, subscription: { id, url in
            let own = cache.appendingPathComponent(RustSources.Legacy.hex(Data("\(id)\0\(url)".utf8)) + ".yaml")
            guard previous?[id] == url, !id.contains("/") else { return [own] }
            return [own, go.appendingPathComponent("\(id).yaml")]
        }, directories: previous == nil ? [cache] : [cache, go])
    }

    /// The pre-0.1.2 snapshot's addresses by id: empty when there is none, nil when it is there but cannot be read.
    private static func previousURLs() -> [String: String]? {
        struct Previous: Decodable { var secretURLs: [String: String]? }
        let data: Data
        do {
            data = try Data(contentsOf: IOSAppGroup.previousStateURL)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return [:]
        } catch {
            return nil
        }
        return (try? JSONDecoder().decode(Previous.self, from: data)).map { $0.secretURLs ?? [:] }
    }
}
#endif
