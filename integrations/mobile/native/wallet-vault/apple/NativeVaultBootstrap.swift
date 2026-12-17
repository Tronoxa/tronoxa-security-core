import CryptoKit
import Foundation
import Security
import TronoxaVaultCore

enum NativeVaultBootstrap {
    typealias Lease = WalletForegroundPolicy.Lease
    static let foreground = WalletForegroundLifecycle.policy
    private static let committed = "wallets.vault.ciphertext.v2"
    private static let pending = "wallets.vault.pending.v2"

    static func protected(_ name: String) throws -> Data? {
        for service in ["app:no-auth", "app"] {
            if let data = try protected(name, service: service) { return data }
        }
        return nil
    }

    static func itemQuery(_ name: String, service: String) -> [CFString: Any] {
        let account = Data(name.utf8)
        return [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                kSecAttrAccount: account, kSecAttrGeneric: account]
    }

    private static func protected(_ name: String, service: String) throws -> Data? {
        var query = itemQuery(name, service: service)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecUseAuthenticationUI] = kSecUseAuthenticationUIFail
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else { throw CocoaError(.fileReadNoPermission) }
        return data
    }

    static func legacyValue(_ name: String, service: String? = nil, lease: Lease) throws -> Data? {
        for store in service.map({ [$0] }) ?? ["app:no-auth", "app"] {
            if let data = try foreground.withLease(lease, { try protected(name, service: store) }) { return data }
        }
        return nil
    }

    static func secretNames(service: String, lease: Lease) throws -> [String] {
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                     kSecReturnAttributes: true, kSecMatchLimit: kSecMatchLimitAll,
                                     kSecUseAuthenticationUI: kSecUseAuthenticationUIFail]
        var result: CFTypeRef?
        let status = try foreground.withLease(lease) { SecItemCopyMatching(query as CFDictionary, &result) }
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = result as? [[CFString: Any]] else { throw CocoaError(.fileReadNoPermission) }
        return rows.compactMap { row in
            guard let name = row[kSecAttrGeneric] as? Data,
                  let text = String(data: name, encoding: .utf8), text.hasPrefix("wallet.secret.") else { return nil }
            return text
        }
    }

    static func setProtected(_ data: Data, name: String) throws {
        let account = Data(name.utf8)
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: "app:no-auth",
                                      kSecAttrAccount: account, kSecAttrGeneric: account]
        let attributes: [CFString: Any] = [kSecValueData: data,
                                            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw CocoaError(.fileWriteNoPermission) }
    }

    static func envelopes(lease: Lease) throws -> [String: Data] {
        try foreground.withLease(lease) { try asyncStorageValues([committed, pending]) }
    }

    static func appLanguage() -> String {
        let name = "tronoxa.language.v1"
        if let values = try? asyncStorageValues([name]), let data = values[name],
           let language = String(data: data, encoding: .utf8),
           ["en", "ar", "fa", "ru", "pt-BR", "tr", "zh-Hans"].contains(language) { return language }
        let code = Locale.preferredLanguages.first?.lowercased() ?? "en"
        if code.hasPrefix("zh") { return "zh-Hans" }
        if code.hasPrefix("pt") { return "pt-BR" }
        return String(code.prefix(2))
    }

    private static func asyncStorageValues(_ keys: [String]) throws -> [String: Data] {
        let files = FileManager.default
        guard let id = Bundle.main.bundleIdentifier,
              let support = files.urls(for: .applicationSupportDirectory, in: .userDomainMask).first,
              let documents = files.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw CocoaError(.fileReadUnknown)
        }
        let folders = [support.appendingPathComponent(id).appendingPathComponent("RCTAsyncLocalStorage_V1"),
                       documents.appendingPathComponent("RCTAsyncLocalStorage_V1"),
                       documents.appendingPathComponent("RNCAsyncLocalStorage_V1"),
                       documents.appendingPathComponent("RCTAsyncLocalStorage")]
        var rows: [String: Data]?
        for folder in folders {
            let data: Data
            do { data = try Data(contentsOf: folder.appendingPathComponent("manifest.json")) }
            catch let e as CocoaError where e.code == .fileReadNoSuchFile { continue }
            guard let manifest = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw CocoaError(.fileReadCorruptFile)
            }
            var candidate: [String: Data] = [:]
            for key in keys {
                guard let entry = manifest[key] else { continue }
                if let text = entry as? String { candidate[key] = Data(text.utf8) }
                else if entry is NSNull {
                    let filename = Insecure.MD5.hash(data: Data(key.utf8)).map { String(format: "%02x", $0) }.joined()
                    candidate[key] = try Data(contentsOf: folder.appendingPathComponent(filename))
                } else { throw CocoaError(.fileReadCorruptFile) }
            }
            if candidate.isEmpty { continue }
            if let rows, rows != candidate { throw CocoaError(.fileReadCorruptFile) }
            rows = candidate
        }
        return rows ?? [:]
    }

    static func requirePin() throws {
        guard var record = try protected("tronoxa.security.pin.v1") else { throw CocoaError(.fileReadNoPermission) }
        defer { record.resetBytes(in: 0..<record.count) }
        guard !record.isEmpty else { throw CocoaError(.fileReadNoPermission) }
    }

    static func prepare(lease: Lease) throws {
        let rows = try envelopes(lease: lease)
        if var encoded = try legacyValue("wallets.vault.key.v2", lease: lease) {
            defer { encoded.resetBytes(in: 0..<encoded.count) }
            if let record = rows[committed] ?? rows[pending] {
                guard var key = Data(base64Encoded: encoded) else { throw CocoaError(.fileReadCorruptFile) }
                defer { key.resetBytes(in: 0..<key.count) }
                try NativeImportSession.migrate(envelope: record, oldKey: key, lease: lease)
            } else {
                try NativeImportSession.initializeFresh(lease: lease)
            }
            return
        }
        guard rows[committed] == nil else { throw CocoaError(.fileReadNoPermission) }
        let legacySecretNames = try Set(secretNames(service: "app:no-auth", lease: lease) + secretNames(service: "app", lease: lease))
        let indexData = try legacyValue("wallets.index.v1", lease: lease)
        if indexData == nil, legacySecretNames.isEmpty {
            try NativeImportSession.initializeFresh(lease: lease)
            return
        }
        guard let index = try JSONSerialization.jsonObject(with: indexData ?? Data("[]".utf8)) as? [String] else {
            throw CocoaError(.fileReadCorruptFile)
        }
        var metadata: [String: Any] = [:]
        var secrets: [String: String] = [:]
        for id in index {
            guard let data = try legacyValue("wallet.metadata." + id, lease: lease) else { throw CocoaError(.fileReadCorruptFile) }
            metadata[id] = try JSONSerialization.jsonObject(with: data)
        }
        for name in legacySecretNames {
            let id = String(name.dropFirst("wallet.secret.".count))
            if var secret = try legacyValue(name, lease: lease) {
                defer { secret.resetBytes(in: 0..<secret.count) }
                guard let value = String(data: secret, encoding: .utf8) else { throw CocoaError(.fileReadCorruptFile) }
                secrets[id] = value
            }
        }
        let active = try legacyValue("wallets.active.v1", lease: lease).map { data -> String in
            guard let id = String(data: data, encoding: .utf8) else { throw CocoaError(.fileReadCorruptFile) }
            return id
        }
        let activeValue: Any = active.map { $0 as Any } ?? NSNull()
        let snapshot: [String: Any] = ["version": 2, "index": index, "activeWalletId": activeValue,
                                       "metadata": metadata, "secrets": secrets]
        var data = try JSONSerialization.data(withJSONObject: snapshot)
        defer { data.resetBytes(in: 0..<data.count) }
        try NativeImportSession.migrate(snapshot: data, lease: lease)
    }
}
