import CommonCrypto
import Foundation
import LocalAuthentication
import UIKit
import Security

private enum WalletPIN {
    struct Record: Decodable {
        let salt: Data
        let hash: Data
        let iterations: Int?
        let pinLength: Int?
    }
    struct Attempts: Codable { let failed: Int; let lockedUntil: Double }
    static let attemptKey = "tronoxa.security.pin-attempts.v1"

    static func record() throws -> Record {
        guard let bytes = try NativeVaultBootstrap.protected("tronoxa.security.pin.v1") else {
            throw CocoaError(.fileReadNoPermission)
        }
        return try JSONDecoder().decode(Record.self, from: bytes)
    }

    static func attempts() throws -> Attempts {
        guard let bytes = try NativeVaultBootstrap.protected(attemptKey) else { return Attempts(failed: 0, lockedUntil: 0) }
        return try JSONDecoder().decode(Attempts.self, from: bytes)
    }

    static func write(_ attempts: Attempts) throws {
        try NativeVaultBootstrap.setProtected(try JSONEncoder().encode(attempts), name: attemptKey)
    }

    static func verify(_ pin: String) throws -> Bool {
        let now = Date().timeIntervalSince1970 * 1000
        let attempt = try attempts()
        guard attempt.failed >= 0, attempt.failed < Int.max, attempt.lockedUntil <= now else { return false }
        let record = try record()
        let count = record.pinLength == 6 ? 6 : 4
        guard pin.utf8.count == count, pin.utf8.allSatisfy({ (48...57).contains($0) }),
              record.hash.count == 32, !record.salt.isEmpty else { return false }
        let rounds = record.iterations ?? 2000
        guard (1...2_000_000).contains(rounds) else { throw CocoaError(.fileReadCorruptFile) }
        var actual = Data(count: 32)
        defer { actual.resetBytes(in: 0..<actual.count) }
        let status = actual.withUnsafeMutableBytes { derived in
            record.salt.withUnsafeBytes { salt in
                pin.withCString { password in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, count,
                        salt.bindMemory(to: UInt8.self).baseAddress, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(rounds), derived.bindMemory(to: UInt8.self).baseAddress, derived.count)
                }
            }
        }
        guard status == kCCSuccess else { throw CocoaError(.fileReadCorruptFile) }
        let difference = zip(actual, record.hash).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) }
        if difference == 0 { try write(Attempts(failed: 0, lockedUntil: 0)); return true }
        let failed = attempt.failed + 1
        let delay: Double
        switch failed {
        case 5: delay = 60
        case 10: delay = 300
        case 15: delay = 1800
        case let n where n >= 20 && n.isMultiple(of: 5): delay = 10800
        default: delay = 2
        }
        try write(Attempts(failed: failed, lockedUntil: now + delay * 1000))
        return false
    }
}

// Independent Keychain challenge. No wallet key, PIN or recovery material
// is stored under an enrollment-dependent access control.
private enum BiometricGate {
    private static let service = "com.tronoxa.biometric-gate.v2"
    private static let marker = "tronoxa.security.bio-bound.v2"

    static func identity() throws -> Data? {
        guard try NativeVaultBootstrap.protected("tronoxa.security.biometrics.v1") == Data("true".utf8) else { return nil }
        let generation = try NativeVaultBootstrap.protected("tronoxa.security.bio-generation.v2") ?? Data("legacy".utf8)
        let salt = try WalletPIN.record().salt
        guard !salt.isEmpty else { return nil }
        return Data(salt.base64EncodedString().utf8) + Data([0]) + generation
    }

    private static func query(_ id: Data) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: id.base64EncodedString()]
    }

    static func verify(_ id: Data, context: LAContext) -> Bool {
        guard (try? NativeVaultBootstrap.protected(marker)) == id else { return false }
        var request = query(id)
        request[kSecUseAuthenticationContext] = context
        request[kSecReturnData] = true
        var output: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &output) == errSecSuccess,
              let token = output as? Data, token.count == 32 else { return false }
        return (try? identity()) == id
    }

    // An invalidated item stays unusable until explicit re-enablement.
    static func bindAfterPin(_ id: Data) throws {
        guard try identity() == id else { return }
        let old = try NativeVaultBootstrap.protected(marker)
        guard old != id, LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                        .biometryCurrentSet, nil) else { return }
        var token = Data(count: 32)
        guard token.withUnsafeMutableBytes({ (bytes: UnsafeMutableRawBufferPointer) in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }) == errSecSuccess else { return }
        var add = query(id)
        add[kSecAttrAccessControl] = acl
        add[kSecValueData] = token
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { return }
        try NativeVaultBootstrap.setProtected(id, name: marker)
        if let old { SecItemDelete(query(old) as CFDictionary) }
    }
}

/// Global single flight with the same app PIN, biometric preference and persisted lockouts as the app lock.
@MainActor final class WalletIdentity {
    static let shared = WalletIdentity()
    private var binding: Data?
    private var context: LAContext?
    private weak var dialog: UIViewController?
    private var request: UUID?
    var isAuthenticating: Bool { request != nil }
    private var completion: ((Bool) -> Void)?
    private init() {
        NotificationCenter.default.addObserver(self, selector: #selector(background),
                                                name: UIApplication.didEnterBackgroundNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(foreground),
                                                name: UIApplication.didBecomeActiveNotification, object: nil)
    }

    @objc private func background() {
        WalletDisclosureGrant.shared.background()
        complete(false)
    }
    @objc private func foreground() { WalletDisclosureGrant.shared.foreground() }

    private func complete(_ authorized: Bool) {
        let callback = completion
        completion = nil
        request = nil
        binding = nil
        context?.invalidate()
        context = nil
        dialog?.dismiss(animated: false)
        dialog = nil
        callback?(authorized)
    }

    func authenticate(reason: String, labels: WalletPINLabels, presenter: UIViewController, done: @escaping (Bool) -> Void) {
        guard request == nil, !TransactionReviewController.isReviewing, UIApplication.shared.applicationState == .active,
              (try? WalletPIN.record()) != nil else { done(false); return }
        let token = UUID()
        request = token
        completion = done
        let la = LAContext()
        la.localizedFallbackTitle = labels.usePIN
        la.localizedReason = reason
        context = la
        WalletRuntimeStore.queue.async {
            let id = try? BiometricGate.identity()
            let allowed = id.map { BiometricGate.verify($0, context: la) } ?? false
            DispatchQueue.main.async {
                guard self.request == token, UIApplication.shared.applicationState != .background else { return }
                self.binding = id
                if allowed {
                    do { try WalletPIN.write(.init(failed: 0, lockedUntil: 0)); self.complete(true) }
                    catch { self.complete(false) }
                } else {
                    self.promptPIN(reason: reason, labels: labels, presenter: presenter, token: token)
                }
            }
        }
    }

    private func promptPIN(reason: String, labels: WalletPINLabels, presenter: UIViewController, token: UUID) {
        guard request == token, UIApplication.shared.applicationState != .background,
              presenter.viewIfLoaded?.window != nil, let attempts = try? WalletPIN.attempts(),
              let record = try? WalletPIN.record() else { complete(false); return }
        let count = record.pinLength == 6 ? 6 : 4
        let panel = WalletPINDialog(reason: reason, digits: count, lockedUntil: attempts.lockedUntil, labels: labels)
        panel.cancel = { self.complete(false) }
        let enrollment = binding
        panel.check = { [weak panel] pin in
            WalletRuntimeStore.queue.async {
                let result = Result { () throws -> (Bool, WalletPIN.Attempts) in
                    let verified = try WalletPIN.verify(pin)
                    if verified, let enrollment { try? BiometricGate.bindAfterPin(enrollment) }
                    return (verified, try WalletPIN.attempts())
                }
                DispatchQueue.main.async {
                    guard self.request == token else { return }
                    switch result {
                    case .success((true, _)): self.complete(true)
                    case .success(let (false, attempts)): panel?.failed(until: attempts.lockedUntil)
                    case .failure: self.complete(false)
                    }
                }
            }
        }
        dialog = panel
        presenter.present(panel, animated: true)
    }
}
