import CryptoKit
import Foundation
import Security

// This key is a SecKey object, not a generic password retrievable by Expo SecureStore.
// The per-install data key is wrapped with its public key. The wrapped bytes and the
// ciphertext both live in the sandbox; reinstall cannot resurrect an old wallet.
enum NativeVaultDeviceKey {
    private static let tag = Data("com.tronoxa.wallet.v3.wrap".utf8)
    private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM
    private static let lock = NSLock()

    static func directory() throws -> URL {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
        var dir = support.appendingPathComponent("WalletVaultV3", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.complete])
        var flags = URLResourceValues()
        flags.isExcludedFromBackup = true
        try dir.setResourceValues(flags)
        return dir
    }

    private static func deviceKey(create: Bool) throws -> SecKey {
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey, kSecAttrApplicationTag: tag, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecReturnRef: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let item { return item as! SecKey }
        guard status == errSecItemNotFound, create else { throw CocoaError(.fileReadNoPermission) }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                            .privateKeyUsage, &error) else { throw CocoaError(.fileWriteNoPermission) }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag,
                                   kSecAttrAccessControl: access] as [CFString: Any]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw CocoaError(.fileWriteNoPermission)
        }
        return key
    }

    // Run on a serial native worker. Refuse to replace a lost key for a committed wallet.
    static func withKey<T>(create: Bool, lease existing: WalletForegroundPolicy.Lease? = nil,
                           _ use: (URL, UnsafePointer<UInt8>) throws -> T) throws -> T {
        let lease = try existing ?? WalletForegroundLifecycle.acquire()
        lock.lock()
        defer { lock.unlock() }
        try WalletForegroundLifecycle.policy.check(lease)
        let dir = try directory()
        let file = dir.appendingPathComponent("wrapped-key")
        let wrapped: Data
        do { wrapped = try Data(contentsOf: file) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            try WalletForegroundLifecycle.policy.check(lease)
            guard create, !FileManager.default.fileExists(atPath: dir.appendingPathComponent("accounts.v3").path),
                  let publicKey = SecKeyCopyPublicKey(try deviceKey(create: true))
            else { throw CocoaError(.fileReadNoPermission) }
            var raw = Data(count: 32)
            defer { raw.resetBytes(in: 0..<raw.count) }
            let status = raw.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard status == errSecSuccess,
                  let encrypted = SecKeyCreateEncryptedData(publicKey, algorithm, raw as CFData, nil)
            else { throw CocoaError(.fileWriteUnknown) }
            wrapped = encrypted as Data
            try WalletForegroundLifecycle.policy.check(lease)
            try wrapped.write(to: file, options: [.atomic, .completeFileProtection])
        }
        try WalletForegroundLifecycle.policy.check(lease)
        guard let decoded = SecKeyCreateDecryptedData(try deviceKey(create: false), algorithm,
                                                      wrapped as CFData, nil) else { throw CocoaError(.fileReadCorruptFile) }
        var raw = decoded as Data
        defer { raw.resetBytes(in: 0..<raw.count) }
        guard raw.count == 32 else { throw CocoaError(.fileReadCorruptFile) }
        return try raw.withUnsafeBytes { bytes in
            try WalletForegroundLifecycle.policy.check(lease)
            let result = try use(dir, bytes.bindMemory(to: UInt8.self).baseAddress!)
            // Migration operations are idempotent. Stop before the next journal/retirement step
            // if lock or expiry interrupted this operation while Rust was using its pinned key.
            if existing != nil { try WalletForegroundLifecycle.policy.check(lease) }
            return result
        }
    }
}
