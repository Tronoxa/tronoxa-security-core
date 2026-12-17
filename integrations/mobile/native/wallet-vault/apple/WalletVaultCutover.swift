import CryptoKit
import Foundation
import Security
import TronoxaVaultCore

extension NativeVaultBootstrap {
    private static let cutoverLock = NSLock()
    private static let services = ["app:no-auth", "app"]
    private static let oldKey = "wallets.vault.key.v2"
    private struct State: Codable {
        var retired: Bool
        var reinstallPending: Bool
        let expectedOldKey: Data?
        let envelopeHash: Data?
        let migratedWallets: Int
    }
    private struct AuthenticatedState: Codable { let data: Data; let tag: Data }

    private static func stateKey(_ key: UnsafePointer<UInt8>) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: UnsafeRawBufferPointer(start: key, count: 32)),
                              salt: Data(), info: Data("tronoxa.wallet.legacy-cutover.v1".utf8), outputByteCount: 32)
    }

    private static func stateFile(_ directory: URL) -> URL { directory.appendingPathComponent("legacy-cutover.v1") }
    private static func readIfPresent(_ url: URL) throws -> Data? {
        do { return try Data(contentsOf: url) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile { return nil }
    }

    private static func readState(lease: Lease) throws -> State? {
        try foreground.check(lease)
        guard let envelope = try readIfPresent(stateFile(try NativeVaultDeviceKey.directory())) else { return nil }
        return try NativeVaultDeviceKey.withKey(create: false, lease: lease) { _, key in
            let sealed = try JSONDecoder().decode(AuthenticatedState.self, from: envelope)
            let secret = stateKey(key)
            guard HMAC<SHA256>.isValidAuthenticationCode(sealed.tag, authenticating: sealed.data, using: secret)
            else { throw CocoaError(.fileReadCorruptFile) }
            return try JSONDecoder().decode(State.self, from: sealed.data)
        }
    }

    private static func writeState(_ state: State, lease: Lease) throws {
        try NativeVaultDeviceKey.withKey(create: false, lease: lease) { directory, key in
            let body = try JSONEncoder().encode(state)
            let secret = stateKey(key)
            let tag = HMAC<SHA256>.authenticationCode(for: body, using: secret)
            let envelope = try JSONEncoder().encode(AuthenticatedState(data: body, tag: Data(tag)))
            try foreground.check(lease)
            try envelope.write(to: stateFile(directory), options: [.atomic, .completeFileProtection])
        }
    }

    // Expo SecureStore uses both account and matching generic attributes; this native sentinel does not.
    private static let sentinel: [CFString: Any] = [kSecClass: kSecClassGenericPassword,
        kSecAttrService: "com.tronoxa.vault.install", kSecAttrAccount: "active.v3"]

    private static func hasSentinel(_ account: String, lease: Lease) throws -> Bool {
        var query = sentinel
        query[kSecAttrAccount] = account
        let status = try foreground.withLease(lease) { SecItemCopyMatching(query as CFDictionary, nil) }
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else { throw CocoaError(.fileReadNoPermission) }
        return true
    }

    private static func remember(_ account: String, lease: Lease) throws {
        let attrs = sentinel.merging([kSecAttrAccount: account, kSecValueData: Data([3]),
                                     kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]) { _, new in new }
        let status = try foreground.withLease(lease) { SecItemAdd(attrs as CFDictionary, nil) }
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw CocoaError(.fileWriteUnknown) }
    }

    private static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    private static func oldEnvelope(lease: Lease) throws -> Data? {
        let rows = try envelopes(lease: lease)
        return rows["wallets.vault.ciphertext.v2"] ?? rows["wallets.vault.pending.v2"]
    }

    // Keep residual Keychain-only secrets out of the UI after reinstall but verify their native archival before removal.
    private static func initializeReinstall(lease: Lease) throws {
        var orphans: [String: String] = [:]
        for service in services {
            for name in try secretNames(service: service, lease: lease) {
                guard var bytes = try legacyValue(name, service: service, lease: lease) else { throw CocoaError(.fileReadUnknown) }
                defer { bytes.resetBytes(in: 0..<bytes.count) }
                let id = String(name.dropFirst("wallet.secret.".count))
                guard let value = String(data: bytes, encoding: .utf8), orphans[id] == nil || orphans[id] == value
                else { throw CocoaError(.fileReadCorruptFile) }
                orphans[id] = value
            }
        }
        if orphans.isEmpty { try NativeImportSession.initializeFresh(lease: lease); return }
        let snapshot: [String: Any] = ["version": 2, "index": [], "activeWalletId": NSNull(),
                                       "metadata": [String: Any](), "secrets": orphans]
        var bytes = try JSONSerialization.data(withJSONObject: snapshot)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        try NativeImportSession.migrate(snapshot: bytes, lease: lease)
    }

    private static func remove(_ name: String, service: String, lease: Lease) throws {
        let status = try foreground.withLease(lease) { SecItemDelete(itemQuery(name, service: service) as CFDictionary) }
        guard status == errSecSuccess || status == errSecItemNotFound else { throw CocoaError(.fileWriteNoPermission) }
    }

    // Two passes: verify every remaining source first, then recheck each item before deleting it.
    private static func catalog(lease: Lease) throws -> NativeWalletAccounts.Catalog {
        try NativeVaultDeviceKey.withKey(create: false, lease: lease) { directory, key in
            try NativeWalletAccounts.catalog(directory: directory, key: key)
        }
    }

    private static func checkLegacy(_ state: State, removeItems: Bool, lease: Lease) throws {
        _ = try catalog(lease: lease)
        let envelope = try oldEnvelope(lease: lease)
        if let envelope, hash(envelope) != state.envelopeHash { throw CocoaError(.fileReadCorruptFile) }
        for service in services {
            for name in try secretNames(service: service, lease: lease) {
                guard var bytes = try legacyValue(name, service: service, lease: lease) else { throw CocoaError(.fileReadUnknown) }
                defer { bytes.resetBytes(in: 0..<bytes.count) }
                let id = Array(name.dropFirst("wallet.secret.".count).utf8)
                try NativeVaultDeviceKey.withKey(create: false, lease: lease) { directory, key in
                    try id.withUnsafeBufferPointer { ident in
                        try bytes.withUnsafeBytes { text in
                            try WalletRuntimeStore.check(tv_verify_legacy_secret(directory.path, key, ident.baseAddress, ident.count,
                                text.bindMemory(to: UInt8.self).baseAddress, text.count))
                        }
                    }
                }
                if removeItems { try remove(name, service: service, lease: lease) }
            }
            if var key = try legacyValue(oldKey, service: service, lease: lease) {
                defer { key.resetBytes(in: 0..<key.count) }
                guard hash(key) == state.expectedOldKey else { throw CocoaError(.fileReadCorruptFile) }
                if removeItems { try remove(oldKey, service: service, lease: lease) }
            }
        }
    }

    static func activate(lease: Lease) throws -> [String: Any] {
        cutoverLock.lock()
        defer { cutoverLock.unlock() }
        try WalletForegroundLifecycle.policy.check(lease)
        var state: State
        if let existing = try readState(lease: lease) {
            state = existing
            // A missing or corrupted v3 archive must never be silently replaced with an empty account list.
            _ = try catalog(lease: lease)
        } else {
            let dir = try NativeVaultDeviceKey.directory()
            let hasArchive: Bool
            do {
                let attrs = try dir.appendingPathComponent("accounts.v3").resourceValues(forKeys: [.isRegularFileKey])
                guard attrs.isRegularFile == true else { throw CocoaError(.fileReadCorruptFile) }
                hasArchive = true
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile { hasArchive = false }
            let installed = try hasSentinel("active.v3", lease: lease)
            let pending = try hasSentinel("reinstall-pending.v3", lease: lease)
            let envelope = try oldEnvelope(lease: lease)
            var legacyKey = try legacyValue(oldKey, lease: lease)
            defer { if let count = legacyKey?.count { legacyKey?.resetBytes(in: 0..<count) } }
            let wrapped = try readIfPresent(dir.appendingPathComponent("wrapped-key")) != nil
            let source = try WalletCutoverPolicy.source(installed: installed, pending: pending, wrapped: wrapped,
                                                        hasArchive: hasArchive, hasOldKey: legacyKey != nil, hasEnvelope: envelope != nil)
            let reinstall = source == .reinstall
            if reinstall {
                try remember("reinstall-pending.v3", lease: lease)
                try initializeReinstall(lease: lease)
            } else { try prepare(lease: lease) }
            let durable = try catalog(lease: lease)
            state = State(retired: false, reinstallPending: reinstall, expectedOldKey: legacyKey.map(hash),
                          envelopeHash: envelope.map(hash), migratedWallets: durable.walletIds.count)
            try checkLegacy(state, removeItems: false, lease: lease)
            try writeState(state, lease: lease)
        }
        if !state.retired {
            try checkLegacy(state, removeItems: false, lease: lease)
            try checkLegacy(state, removeItems: true, lease: lease)
            try remember("active.v3", lease: lease)
            state.retired = true
            try writeState(state, lease: lease)
        }
        var pendingQuery = sentinel
        pendingQuery[kSecAttrAccount] = "reinstall-pending.v3"
        let removed = try foreground.withLease(lease) { SecItemDelete(pendingQuery as CFDictionary) }
        guard removed == errSecSuccess || removed == errSecItemNotFound else { throw CocoaError(.fileWriteNoPermission) }
        return ["reinstalled": state.reinstallPending, "migratedWallets": state.migratedWallets]
    }

    static func acknowledgeReinstall() throws {
        let lease = try WalletForegroundLifecycle.acquire()
        cutoverLock.lock()
        defer { cutoverLock.unlock() }
        guard var state = try readState(lease: lease), state.retired else { throw CocoaError(.fileReadUnknown) }
        if state.reinstallPending { state.reinstallPending = false; try writeState(state, lease: lease) }
    }
}
