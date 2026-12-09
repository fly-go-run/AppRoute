import CryptoKit
import Foundation
import Security

/// iCloud Drive + iCloud Keychain end-to-end encrypted configuration sync for Mac <-> iPhone.
///
/// Design:
/// - A 256-bit AES-GCM sync key lives strictly in iCloud Keychain (`kSecAttrSynchronizable = true`).
///   `pull()` is strictly read-only for the key (never generates or overwrites a key on a newly installed device);
///   `push()` creates a key only if none exists and re-queries on `errSecDuplicateItem`.
/// - Envelope metadata (`format|revision|updatedAt|deviceName`) is authenticated as AES-GCM AAD.
/// - All `FileManager.url(forUbiquityContainerIdentifier:)`, `NSFileCoordinator`, and Keychain I/O run inside
///   this actor (never blocking `@MainActor`).
struct CloudSyncPayload: Codable, Equatable, Sendable {
    var version: Int = 1
    var revision: Int
    var updatedAt: Date
    var deviceName: String
    var rules: String
    var profile: RoutingProfile?
    var outboundMode: OutboundMode
    var shareLinks: String
    var secretURLs: [String: String]
    var localSources: [String: String]
    var strictDestinations: IOSStrictDestinations?
}

struct CloudSyncEnvelope: Codable, Sendable {
    static let expectedFormat = "approute-icloud-v1"

    var format: String = expectedFormat
    var revision: Int
    var updatedAt: Date
    var deviceName: String
    /// AES-256-GCM combined representation (`nonce || ciphertext || tag`), base64 encoded.
    var ciphertext: Data
}

enum CloudSyncAvailability: Equatable, Sendable {
    case available
    case unavailable(reason: String)
}

actor IOSCloudSyncService {
    static var containerIdentifier: String { AppIdentifiers.iCloudContainerID }
    private static let fileName = "sync-state.approute.enc"
    private static var keychainService: String { AppIdentifiers.iCloudSyncKeychainService }
    private static let keychainAccount = "master-v1"

    func availability() -> CloudSyncAvailability {
        guard FileManager.default.ubiquityIdentityToken != nil else {
            return .unavailable(reason: "未登录 iCloud 账号")
        }
        guard syncFileURL() != nil else {
            return .unavailable(reason: "iCloud Drive 容器尚未就绪")
        }
        return .available
    }

    func push(_ payload: CloudSyncPayload) throws -> Date {
        guard let url = syncFileURL() else {
            throw Self.makeError(1, "iCloud Drive 不可用")
        }
        let key = try loadOrCreateSyncKey()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(payload)
        let aad = Self.aadBytes(
            format: CloudSyncEnvelope.expectedFormat,
            revision: payload.revision,
            updatedAt: payload.updatedAt,
            deviceName: payload.deviceName
        )
        let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = sealed.combined else {
            throw Self.makeError(2, "加密同步数据失败")
        }
        let envelope = CloudSyncEnvelope(
            format: CloudSyncEnvelope.expectedFormat,
            revision: payload.revision,
            updatedAt: payload.updatedAt,
            deviceName: payload.deviceName,
            ciphertext: combined
        )
        let envelopeData = try encoder.encode(envelope)

        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var coordinatorError: NSError?
        var writeError: Error?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(writingItemAt: url, options: .forReplacing, error: &coordinatorError) { targetURL in
            do {
                try envelopeData.write(to: targetURL, options: .atomic)
                Self.resolveConflicts(at: targetURL)
            } catch {
                writeError = error
            }
        }
        if let err = coordinatorError ?? writeError {
            throw err
        }
        return payload.updatedAt
    }

    func pull() throws -> CloudSyncPayload? {
        guard let url = syncFileURL() else {
            throw Self.makeError(1, "iCloud Drive 不可用")
        }
        // Check for either the materialized file or its evicted `.name.icloud` placeholder stub.
        let stubURL = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).icloud")
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) && !fm.fileExists(atPath: stubURL.path) {
            return nil
        }

        // Trigger iCloud download if evicted, then let NSFileCoordinator wait for materialization.
        try? fm.startDownloadingUbiquitousItem(at: url)
        var coordinatorError: NSError?
        var readError: Error?
        var envelopeData: Data?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordinatorError) { sourceURL in
            do {
                guard FileManager.default.fileExists(atPath: sourceURL.path) else { return }
                envelopeData = try Data(contentsOf: sourceURL)
            } catch {
                readError = error
            }
        }
        if let err = coordinatorError ?? readError {
            throw err
        }
        guard let envelopeData else { return nil }

        // Read-only key lookup: NEVER generate a new key during pull() (prevents split-brain Keychain overwrite).
        guard let key = try loadSyncKey() else {
            throw Self.makeError(3, "未找到 iCloud 钥匙串同步密钥，请确认已开启 iCloud 钥匙串并稍后重试")
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let envelope = try decoder.decode(CloudSyncEnvelope.self, from: envelopeData)
        guard envelope.format == CloudSyncEnvelope.expectedFormat else {
            throw Self.makeError(4, "云端同步格式不受支持")
        }
        let box = try AES.GCM.SealedBox(combined: envelope.ciphertext)
        let aad = Self.aadBytes(
            format: envelope.format,
            revision: envelope.revision,
            updatedAt: envelope.updatedAt,
            deviceName: envelope.deviceName
        )
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            // Backward compatibility with legacy v1 envelopes written without AAD.
            plaintext = try AES.GCM.open(box, using: key)
        }
        let payload = try decoder.decode(CloudSyncPayload.self, from: plaintext)
        guard payload.version <= 1 else {
            throw Self.makeError(5, "云端配置版本高于当前应用，请更新后同步")
        }
        // Only clear conflict versions AFTER the pulled copy has been authenticated and decoded cleanly.
        Self.resolveConflicts(at: url)
        return payload
    }

    private func syncFileURL() -> URL? {
        guard let root = FileManager.default.url(forUbiquityContainerIdentifier: Self.containerIdentifier)
            ?? FileManager.default.url(forUbiquityContainerIdentifier: nil)
        else {
            return nil
        }
        return root.appendingPathComponent("Documents", isDirectory: true).appendingPathComponent(Self.fileName)
    }

    private static func aadBytes(format: String, revision: Int, updatedAt: Date, deviceName: String) -> Data {
        let iso = ISO8601DateFormatter().string(from: updatedAt)
        return Data("\(format)|\(revision)|\(iso)|\(deviceName)".utf8)
    }

    private static func resolveConflicts(at url: URL) {
        guard let conflicts = NSFileVersion.unresolvedConflictVersionsOfItem(at: url), !conflicts.isEmpty else {
            return
        }
        for version in conflicts {
            version.isResolved = true
        }
        try? NSFileVersion.removeOtherVersionsOfItem(at: url)
    }

    /// Read-only lookup of the synchronized AES-256 key in iCloud Keychain, with one-way migration fallback
    /// for legacy local-only keys written by earlier builds when iCloud Keychain was disabled.
    private func loadSyncKey() throws -> SymmetricKey? {
        let syncQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
            kSecAttrSynchronizable as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(syncQuery as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data, data.count == 32 {
            return SymmetricKey(data: data)
        }
        if status != errSecItemNotFound {
            throw Self.makeError(Int(status), "读取 iCloud 钥匙串密钥失败（\(status)）")
        }

        // Legacy fallback: check for a local non-synchronizable key written by an older version and promote if possible.
        var legacyQuery = syncQuery
        legacyQuery[kSecAttrSynchronizable as String] = false
        var legacyResult: CFTypeRef?
        let legacyStatus = SecItemCopyMatching(legacyQuery as CFDictionary, &legacyResult)
        if legacyStatus == errSecSuccess, let data = legacyResult as? Data, data.count == 32 {
            let migrateAdd: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.keychainService,
                kSecAttrAccount as String: Self.keychainAccount,
                kSecAttrSynchronizable as String: true,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
                kSecValueData as String: data,
            ]
            _ = SecItemAdd(migrateAdd as CFDictionary, nil)
            return SymmetricKey(data: data)
        }
        return nil
    }

    /// Loads or creates the AES-256 sync key strictly inside iCloud Keychain (`kSecAttrSynchronizable = true`).
    /// Never falls back to an unsaved ephemeral key or a local-only item that cannot sync across devices.
    private func loadOrCreateSyncKey() throws -> SymmetricKey {
        if let existing = try loadSyncKey() {
            return existing
        }

        let newKey = SymmetricKey(size: .bits256)
        let rawData = newKey.withUnsafeBytes { Data($0) }
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
            kSecAttrSynchronizable as String: true,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
            kSecValueData as String: rawData,
        ]
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return newKey
        }
        if addStatus == errSecDuplicateItem {
            if let raced = try loadSyncKey() {
                return raced
            }
        }
        throw Self.makeError(Int(addStatus), "写入 iCloud 钥匙串同步密钥失败（请确认已开启 iCloud 钥匙串）")
    }

    private static func makeError(_ code: Int, _ message: String) -> NSError {
        NSError(domain: "AppRoute.CloudSync", code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
