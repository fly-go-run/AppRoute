import Foundation
import Security

/// A secret of the configuration backup as one generic password item of this app (the item's access list holds only the
/// app that created it): the share links, or the subscription URLs (`subscriptionURLs`, JSON `{id: url}`). The contents are
/// never logged.
struct KeychainSecretStore: SecretStore {
    static var service: String { AppIdentifiers.shareLinksKeychainService }
    static var subscriptionURLsService: String { AppIdentifiers.subscriptionURLsKeychainService }

    var service = Self.service
    var account = "shareLinks"

    static var subscriptionURLs: KeychainSecretStore {
        KeychainSecretStore(service: subscriptionURLsService, account: "subscriptionURLs")
    }

    struct Failure: LocalizedError {
        let status: OSStatus
        var errorDescription: String? { String(localized: "钥匙串错误 \(status)") }
    }

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    func read() throws -> String? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure(status: status) }
        guard let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func write(_ value: String?) throws {
        guard let value else {
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess, status != errSecItemNotFound { throw Failure(status: status) }
            return
        }
        let data = Data(value.utf8)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw Failure(status: status) }
        var item = query
        item[kSecValueData as String] = data
        let added = SecItemAdd(item as CFDictionary, nil)
        if added != errSecSuccess { throw Failure(status: added) }
    }
}
