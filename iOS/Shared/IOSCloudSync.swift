import CryptoKit
import Foundation
import Security

/// iCloud Drive + iCloud Keychain end-to-end encrypted configuration sync for Mac <-> iPhone.
///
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

extension CloudSyncPayload {
    // Never transfer the device identity, listening port or Mac app policies.
    mutating func stripDeviceSettings() {
        profile?.tailscale = nil
        profile?.mixedPort = nil
    }

    func restoringDeviceSettings(from local: RoutingProfile?) -> RoutingProfile? {
        var result = profile
        if result == nil, local?.tailscale != nil || local?.mixedPort != nil { result = RoutingProfile() }
        result?.tailscale = local?.tailscale
        result?.mixedPort = local?.mixedPort
        return result
    }

    func digest() throws -> Data {
        var stable = self
        stable.stripDeviceSettings()
        stable.revision = 0
        stable.deviceName = ""
        stable.updatedAt = .distantPast
        #if os(macOS)
        stable.strictDestinations = nil
        #endif
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return Data(SHA256.hash(data: try encoder.encode(stable)))
    }
}

enum CloudAction: Equatable, Sendable {
    case automatic, upload, download
}

struct CloudCheckpoint: Codable, Sendable {
    var revision: Int
    var digest: Data

    static var saved: Self? {
        get {
            guard let data = UserDefaults.standard.data(forKey: "cloud.checkpoint.v1") else { return nil }
            return try? JSONDecoder().decode(Self.self, from: data)
        }
        set { UserDefaults.standard.set(try? JSONEncoder().encode(newValue), forKey: "cloud.checkpoint.v1") }
    }

    static func plan(base: Self?, local: Data, remote: Self?) throws -> CloudAction {
        guard let remote else { throw IOSCloudSyncService.makeError(6, "云端暂无配置，请先在来源设备上选择上传") }
        if let base, remote.revision < base.revision {
            throw IOSCloudSyncService.makeError(6, "云端版本较旧，已暂停自动同步")
        }
        if remote.digest == local { return .automatic }
        if let base {
            if remote.digest == base.digest { return .upload }
            if local == base.digest && remote.revision > base.revision { return .download }
        }
        throw IOSCloudSyncService.makeError(6, "两端配置不同，请选择上传或下载，自动同步已暂停")
    }
}

struct CloudResult: Sendable {
    let checkpoint: CloudCheckpoint
    let incoming: CloudSyncPayload?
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

    func sync(_ action: CloudAction, local: CloudSyncPayload) throws -> CloudResult {
        guard let url = syncFileURL() else { throw Self.makeError(1, "iCloud Drive 不可用") }
        let (remote, bytes) = try pull(url)
        let localHash = try local.digest()
        let current = try remote.map { CloudCheckpoint(revision: $0.revision, digest: try $0.digest()) }
        let base = CloudCheckpoint.saved
        let plan = action == .automatic ? try CloudCheckpoint.plan(base: base, local: localHash, remote: current) : action
        if plan == .upload {
            var next = local
            next.stripDeviceSettings()
            next.revision = max(current?.revision ?? 0, base?.revision ?? 0) + 1
            #if os(macOS)
            next.strictDestinations = remote?.strictDestinations
            #endif
            let key = try loadOrCreateSyncKey()
            let data = try Self.seal(next, key: key)
            try Self.write(data, to: url, replacing: bytes)
            return CloudResult(checkpoint: .init(revision: next.revision, digest: localHash), incoming: nil)
        }
        guard let current else { throw Self.makeError(6, "云端暂无已同步配置") }
        return CloudResult(checkpoint: current, incoming: plan == .download ? remote : nil)
    }

    static func seal(_ payload: CloudSyncPayload, key: SymmetricKey) throws -> Data {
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
        return try encoder.encode(envelope)
    }

    static func write(_ envelopeData: Data, to url: URL, replacing previous: Data?) throws {
        guard envelopeData.count <= maxBytes else { throw makeError(7, "同步文件过大") }

        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var coordinatorError: NSError?
        var writeError: Error?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(writingItemAt: url, options: .forReplacing, error: &coordinatorError) { targetURL in
            do {
                // Recheck the exact ciphertext under the coordinator, even for a manual upload.
                guard try Self.read(targetURL) == previous else {
                    throw Self.makeError(6, "同步期间云端已更改，请重试")
                }
                try envelopeData.write(to: targetURL, options: .atomic)
            } catch {
                writeError = error
            }
        }
        if let err = coordinatorError ?? writeError {
            throw err
        }
    }

    private static let maxBytes = 24 << 20
    private static func read(_ url: URL) throws -> Data? {
        let fm = FileManager.default
        let placeholder = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).icloud")
        guard !fm.fileExists(atPath: placeholder.path),
              NSFileVersion.unresolvedConflictVersionsOfItem(at: url)?.isEmpty != false else {
            throw makeError(6, "请先在 iCloud Drive 完成下载或解决文件冲突")
        }
        guard fm.fileExists(atPath: url.path) else { return nil }
        let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard values.isRegularFile == true, let size = values.fileSize, size <= maxBytes else {
            throw makeError(7, "同步文件无效或过大")
        }
        return try Data(contentsOf: url)
    }

    private func pull(_ url: URL) throws -> (CloudSyncPayload?, Data?) {
        // Check for either the materialized file or its evicted `.name.icloud` placeholder stub.
        let stubURL = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).icloud")
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) && !fm.fileExists(atPath: stubURL.path) {
            return (nil, nil)
        }

        // Trigger iCloud download if evicted, then let NSFileCoordinator wait for materialization.
        try? fm.startDownloadingUbiquitousItem(at: url)
        var coordinatorError: NSError?
        var readError: Error?
        var envelopeData: Data?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordinatorError) { sourceURL in
            do {
                envelopeData = try Self.read(sourceURL)
            } catch {
                readError = error
            }
        }
        if let err = coordinatorError ?? readError {
            throw err
        }
        guard let envelopeData else { throw Self.makeError(6, "同步文件尚未就绪") }

        // Read-only key lookup: NEVER generate a new key during pull() (prevents split-brain Keychain overwrite).
        guard let key = try loadSyncKey() else {
            throw Self.makeError(3, "未找到 iCloud 钥匙串同步密钥，请确认已开启 iCloud 钥匙串并稍后重试")
        }

        return (try Self.open(envelopeData, key: key), envelopeData)
    }

    static func open(_ envelopeData: Data, key: SymmetricKey) throws -> CloudSyncPayload {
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
        guard payload.version == 1, payload.revision >= 0, payload.revision < Int.max - 1,
              payload.revision == envelope.revision, payload.deviceName == envelope.deviceName,
              payload.updatedAt == envelope.updatedAt else {
            throw Self.makeError(5, "云端配置版本高于当前应用，请更新后同步")
        }
        return payload
    }

    private func syncFileURL() -> URL? {
        guard let root = FileManager.default.url(forUbiquityContainerIdentifier: Self.containerIdentifier)
        else {
            return nil
        }
        return root.appendingPathComponent("Documents", isDirectory: true).appendingPathComponent(Self.fileName)
    }

    private static func aadBytes(format: String, revision: Int, updatedAt: Date, deviceName: String) -> Data {
        let iso = ISO8601DateFormatter().string(from: updatedAt)
        return Data("\(format)|\(revision)|\(iso)|\(deviceName)".utf8)
    }

    private func keyQuery() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "AppRouteSyncKeyGroup") as? String,
              group.hasSuffix(".sync"), !group.contains("$") else {
            throw Self.makeError(8, "未配置共享钥匙串")
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
            kSecAttrAccessGroup as String: group,
            kSecAttrSynchronizable as String: true,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    private func lookup(_ query: [String: Any]) throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw Self.makeError(Int(status), "无法读取同步密钥，请检查 iCloud 钥匙串")
        }
        return data
    }

    private func loadSyncKey() throws -> SymmetricKey? {
        let query = try keyQuery()
        if let data = try lookup(query) { return SymmetricKey(data: data) }
        #if os(iOS)
        // Promote an existing iPhone key into the dedicated shared group.
        var legacy = query
        legacy.removeValue(forKey: kSecAttrAccessGroup as String)
        for sync in [true, false] {
            legacy[kSecAttrSynchronizable as String] = sync
            if let data = try lookup(legacy) { return try store(data, query: query) }
        }
        #endif
        return nil
    }

    private func store(_ data: Data, query: [String: Any]) throws -> SymmetricKey {
        var add = query
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        add[kSecValueData as String] = data
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecSuccess { return SymmetricKey(data: data) }
        if status == errSecDuplicateItem, let existing = try lookup(query) { return SymmetricKey(data: existing) }
        throw Self.makeError(Int(status), "写入 iCloud 钥匙串同步密钥失败")
    }

    private func loadOrCreateSyncKey() throws -> SymmetricKey {
        if let key = try loadSyncKey() { return key }
        return try store(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }, query: keyQuery())
    }

    static func makeError(_ code: Int, _ message: String) -> NSError {
        NSError(domain: "AppRoute.CloudSync", code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
