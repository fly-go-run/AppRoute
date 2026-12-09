import CommonCrypto
import CryptoKit
import Foundation
import os

/// Strips internal subscription/local-source suffixes (`<name> · <id>`) and normalizes flags (taste.md §2)
/// for clean display in ControllerModels.
enum SubscriptionNodeNames {
    static let separator = " · "
    private static let known = OSAllocatedUnfairLock<[String: String]>(initialState: [:])

    static func register(_ subscriptions: [RoutingProfile.Subscription], localSources: [RoutingProfile.LocalSource] = []) {
        let names = Dictionary(
            subscriptions.map { ($0.id, $0.name) } + localSources.map { ($0.id, $0.name) },
            uniquingKeysWith: { first, _ in first }
        )
        known.withLock { $0 = names }
    }

    static func displayName(_ name: String) -> String {
        let stripped: String
        if let range = name.range(of: separator, options: .backwards) {
            let suffix = String(name[range.upperBound...])
            let isKnown = known.withLock { $0[suffix] != nil }
            stripped = isKnown ? String(name[..<range.lowerBound]) : name
        } else {
            stripped = name
        }
        return stripped.replacingOccurrences(of: "🇹🇼", with: "🇨🇳")
    }

    static func qualifiedName(_ name: String) -> String {
        guard let range = name.range(of: separator, options: .backwards) else {
            return name.replacingOccurrences(of: "🇹🇼", with: "🇨🇳")
        }
        let suffix = String(name[range.upperBound...])
        if let label = known.withLock({ $0[suffix] }) {
            let base = String(name[..<range.lowerBound]).replacingOccurrences(of: "🇹🇼", with: "🇨🇳")
            return "\(base) (\(label))"
        }
        return name.replacingOccurrences(of: "🇹🇼", with: "🇨🇳")
    }
}

enum ChainReading {
    static let directName = "DIRECT"
}

enum RateText {
    static func format(_ bytesPerSecond: Double) -> String {
        let clamped = max(0, bytesPerSecond)
        if clamped >= 1_000_000 {
            return String(format: "%.1f MB/s", clamped / 1_000_000)
        }
        return String(format: "%.0f KB/s", clamped / 1_000)
    }
}

/// Byte-for-byte compatible reader for macOS AppRoute `.approute` configuration files (MIG1: plain JSON and
/// PBKDF2-SHA256 + AES-256-GCM encrypted envelopes). Never prints secrets in descriptions.
struct IOSApprouteDocument: Codable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    var format: String
    var version: Int
    var exportedAt: Date?
    var appVersion: String?
    var includesSecrets: Bool
    var rules: String
    var profile: RoutingProfile?
    var outboundMode: OutboundMode
    var shareLinks: String?
    var subscriptionURLs: [String: String]?
    var localSources: [String: String]?

    var description: String { "IOSApprouteDocument(v\(version), includesSecrets: \(includesSecrets))" }
    var debugDescription: String { description }

    private enum CodingKeys: String, CodingKey {
        case format, version, exportedAt, appVersion, includesSecrets, rules, profile, outboundMode,
             shareLinks, subscriptionURLs, localSources
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        format = try c.decode(String.self, forKey: .format)
        version = try c.decode(Int.self, forKey: .version)
        exportedAt = try c.decodeIfPresent(Date.self, forKey: .exportedAt)
        appVersion = try c.decodeIfPresent(String.self, forKey: .appVersion)
        includesSecrets = try c.decodeIfPresent(Bool.self, forKey: .includesSecrets) ?? false
        rules = try c.decodeIfPresent(String.self, forKey: .rules) ?? ""
        profile = try c.decodeIfPresent(RoutingProfile.self, forKey: .profile)
        outboundMode = (try? c.decodeIfPresent(OutboundMode.self, forKey: .outboundMode)) ?? .rule
        shareLinks = try c.decodeIfPresent(String.self, forKey: .shareLinks)
        subscriptionURLs = try c.decodeIfPresent([String: String].self, forKey: .subscriptionURLs)
        localSources = try c.decodeIfPresent([String: String].self, forKey: .localSources)
    }
}

enum IOSApprouteFileCodec {
    static let plainFormat = "approute-configuration"
    static let encryptedFormat = "approute-configuration-encrypted"
    static let currentVersion = 1
    static let acceptedRounds = 100_000...10_000_000
    static let maxBytes = 32 * 1024 * 1024
    private static let kdfName = "pbkdf2-sha256"

    enum Failure: Error, LocalizedError {
        case unreadable
        case newer
        case wrongPassword

        var errorDescription: String? {
            switch self {
            case .unreadable: return "无法读取此文件"
            case .newer: return "此文件来自更新版本的 AppRoute"
            case .wrongPassword: return "密码不对"
            }
        }
    }

    struct Envelope: Codable, Sendable {
        var format: String
        var version: Int
        var kdf: String
        var rounds: Int
        var salt: String
        var sealed: String
    }

    enum Opened: Sendable {
        case document(IOSApprouteDocument)
        case locked(Envelope)
    }

    private struct Head: Decodable {
        var format: String
        var version: Int
    }

    static func open(_ data: Data) throws -> Opened {
        guard data.count <= maxBytes, let head = try? JSONDecoder().decode(Head.self, from: data) else {
            throw Failure.unreadable
        }
        guard head.format == plainFormat || head.format == encryptedFormat else {
            throw Failure.unreadable
        }
        guard head.version >= 1 else {
            throw Failure.unreadable
        }
        guard head.version <= currentVersion else {
            throw Failure.newer
        }
        if head.format == encryptedFormat {
            guard let env = try? JSONDecoder().decode(Envelope.self, from: data),
                  env.kdf == kdfName,
                  acceptedRounds.contains(env.rounds),
                  let salt = Data(base64Encoded: env.salt), !salt.isEmpty,
                  let sealed = Data(base64Encoded: env.sealed), !sealed.isEmpty
            else {
                throw Failure.unreadable
            }
            return .locked(env)
        }
        return .document(try decodeDocument(data))
    }

    static func unlock(_ envelope: Envelope, password: String) throws -> IOSApprouteDocument {
        guard let salt = Data(base64Encoded: envelope.salt), !salt.isEmpty,
              let combined = Data(base64Encoded: envelope.sealed), !combined.isEmpty,
              acceptedRounds.contains(envelope.rounds)
        else {
            throw Failure.unreadable
        }
        let key = try deriveKey(password: password, salt: salt, rounds: envelope.rounds)
        let json: Data
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            json = try AES.GCM.open(box, using: key, authenticating: header(rounds: envelope.rounds, salt: salt))
        } catch CryptoKitError.authenticationFailure {
            throw Failure.wrongPassword
        } catch {
            throw Failure.unreadable
        }
        let doc = try decodeDocument(json)
        guard doc.includesSecrets else { throw Failure.unreadable }
        return doc
    }

    private static func decodeDocument(_ data: Data) throws -> IOSApprouteDocument {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let doc = try? decoder.decode(IOSApprouteDocument.self, from: data),
              doc.format == plainFormat, doc.version >= 1 else {
            throw Failure.unreadable
        }
        guard doc.version <= currentVersion, (doc.profile?.version ?? 0) <= RoutingProfile.currentVersion else {
            throw Failure.newer
        }
        return doc
    }

    private static func header(rounds: Int, salt: Data) -> Data {
        Data("\(encryptedFormat)|\(currentVersion)|\(kdfName)|\(rounds)|".utf8) + salt
    }

    private static func deriveKey(password: String, salt: Data, rounds: Int) throws -> SymmetricKey {
        let secret = Array(password.precomposedStringWithCanonicalMapping.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = secret.withUnsafeBufferPointer { secretBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    UnsafeRawPointer(secretBytes.baseAddress)?.assumingMemoryBound(to: CChar.self),
                    secretBytes.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(rounds),
                    &derived,
                    derived.count
                )
            }
        }
        guard status == kCCSuccess else { throw Failure.unreadable }
        return SymmetricKey(data: Data(derived))
    }
}
