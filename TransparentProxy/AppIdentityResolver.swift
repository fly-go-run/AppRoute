import Darwin
import Foundation
import Security
import os.log

struct AppIdentity: Sendable {
    var pid: Int32
    var executablePath: String?
    var appBundlePath: String?
    var appBundleIdentifier: String?
    var teamIdentifier: String?
    /// Set only when the code satisfied an Apple-anchored requirement for its own identifier and Team ID, and only for a
    /// process outside any app bundle or the tunnel of a protected client (`resolve`).
    var signed: SignedIdentity?
}

/// Turns a flow's audit token into executable path, enclosing .app bundle and team ID.
/// Results are cached per audit token (the token embeds pid + pid version, so reuse is safe).
/// Mutable cache state is guarded by `lock`; blocking `SecCode*`, `proc_pidpath` and `Bundle` queries run outside `lock`.
final class AppIdentityResolver: @unchecked Sendable {
    /// Shared process identity cache used by both `TransparentProxyProvider` and `DNSProxyProvider`.
    static let shared = AppIdentityResolver()

    private static let generationLimit = 2048
    private static let negativeCacheLimit = 512
    private static let negativeTTL: TimeInterval = 2.0
    private static let bundleCacheLimit = 2048

    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "identity")
    private var nextDiagnostic: TimeInterval = 0
    private var currentCache: [Data: AppIdentity] = [:]
    private var previousCache: [Data: AppIdentity] = [:]
    private var negativeCache: [Data: (identity: AppIdentity, expiresAt: TimeInterval)] = [:]
    private var bundleCache: [String: String?] = [:]
    private let lock = NSLock()

    /// The pid inside an audit token, without any lookup (cheap enough for the loop guard on every flow).
    static func pid(auditToken: Data?) -> Int32? {
        guard let auditToken, auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        let token = auditToken.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        return Int32(bitPattern: token.val.5)
    }

    func resolve(auditToken: Data?) -> AppIdentity? {
        guard let auditToken, auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = cachedIdentity(for: auditToken, now: now) { return cached }

        let token = auditToken.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        // audit_token_t.val[5] is the pid (same as audit_token_to_pid()).
        var identity = AppIdentity(pid: Int32(bitPattern: token.val.5))

        var code: SecCode?
        var codeIdentifier: String?
        var retry = false
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        if SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode {
                var url: CFURL?
                if SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let url {
                    identity.executablePath = executablePath(for: url as URL)
                }
                var info: CFDictionary?
                if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                   let dict = info as? [String: Any] {
                    identity.teamIdentifier = dict[kSecCodeInfoTeamIdentifier as String] as? String
                    codeIdentifier = dict[kSecCodeInfoIdentifier as String] as? String
                }
            }
        }

        // The sandbox or a vanished process can make the SecCode lookup fail; the pid still gives a path.
        if identity.executablePath == nil {
            identity.executablePath = Self.pidPath(identity.pid)
        }

        if let path = identity.executablePath, let bundlePath = outermostAppBundle(of: path) {
            identity.appBundlePath = bundlePath
            identity.appBundleIdentifier = bundleIdentifier(at: bundlePath)
        }

        // A tool outside any bundle is matched by its signing identity, and the tunnel of a protected client must be recognised
        // by it: both only when the signature chains to Apple for exactly this identifier and Team ID. Cheap for the rest of
        // the system (Apple's own binaries carry no Team ID) and cached with the identity.
        if let code, let team = identity.teamIdentifier, let codeIdentifier,
           identity.appBundlePath == nil || codeIdentifier == ProtectedClient.shadowrocketTunnel.identifier,
           let candidate = SignedIdentity(identifier: codeIdentifier, team: team) {
            let status = DynamicSignature.check(code, requirement: candidate.requirement)
            if status == errSecSuccess {
                identity.signed = candidate
            } else {
                retry = true
                let report = lock.withLock {
                    guard now >= nextDiagnostic else { return false }
                    nextDiagnostic = now + 60
                    return true
                }
                if report { logger.error("Dynamic signature rejected, OSStatus \(status, privacy: .public)") }
            }
        }

        storeIdentity(identity, for: auditToken, retry: retry || codeIdentifier == nil)
        return identity
    }

    private func cachedIdentity(for auditToken: Data, now: TimeInterval) -> AppIdentity? {
        lock.lock()
        defer { lock.unlock() }
        if let cached = currentCache[auditToken] { return cached }
        if let cached = previousCache.removeValue(forKey: auditToken) {
            promoteToCurrentLocked(cached, for: auditToken)
            return cached
        }
        if let negative = negativeCache[auditToken] {
            if now < negative.expiresAt { return negative.identity }
            negativeCache.removeValue(forKey: auditToken)
        }
        return nil
    }

    private func storeIdentity(_ identity: AppIdentity, for auditToken: Data, retry: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if !retry, identity.executablePath != nil {
            negativeCache.removeValue(forKey: auditToken)
            previousCache.removeValue(forKey: auditToken)
            promoteToCurrentLocked(identity, for: auditToken)
        } else {
            // Brief negative cache for transient failures avoids hammering SecCode* on short-lived vanished processes.
            let now = ProcessInfo.processInfo.systemUptime
            if negativeCache.count >= Self.negativeCacheLimit {
                negativeCache = negativeCache.filter { now < $0.value.expiresAt }
                if negativeCache.count >= Self.negativeCacheLimit {
                    negativeCache.removeAll(keepingCapacity: true)
                }
            }
            negativeCache[auditToken] = (identity, now + Self.negativeTTL)
        }
    }

    private func promoteToCurrentLocked(_ identity: AppIdentity, for auditToken: Data) {
        if currentCache[auditToken] == nil && currentCache.count >= Self.generationLimit {
            previousCache = currentCache
            currentCache.removeAll(keepingCapacity: true)
        }
        currentCache[auditToken] = identity
    }

    private static func pidPath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(4 * MAXPATHLEN) /* PROC_PIDPATHINFO_MAXSIZE, a macro Swift does not import */)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return length > 0 ? String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self) : nil
    }

    /// SecCodeCopyPath returns the bundle URL for bundled code; resolve it to the main executable.
    private func executablePath(for url: URL) -> String {
        if url.pathExtension == "app" || url.pathExtension == "appex" || url.pathExtension == "xpc",
           let exec = Bundle(url: url)?.executableURL {
            return exec.path
        }
        return url.path
    }

    /// "/Applications/Google Chrome.app/Contents/Frameworks/.../Google Chrome Helper.app/..." -> "/Applications/Google Chrome.app"
    private func outermostAppBundle(of path: String) -> String? {
        guard let range = path.range(of: ".app/") else { return nil }
        return String(path[..<range.lowerBound]) + ".app"
    }

    private func bundleIdentifier(at bundlePath: String) -> String? {
        lock.lock()
        if let cached = bundleCache[bundlePath] {
            lock.unlock()
            return cached
        }
        lock.unlock()
        let id = Bundle(path: bundlePath)?.bundleIdentifier
        lock.lock()
        if bundleCache[bundlePath] == nil && bundleCache.count >= Self.bundleCacheLimit {
            bundleCache.removeAll(keepingCapacity: true)
        }
        bundleCache[bundlePath] = id
        lock.unlock()
        return id
    }
}
