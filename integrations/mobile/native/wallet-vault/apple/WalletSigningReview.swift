import ExpoModulesCore
import Foundation
import TronoxaVaultCore
import UIKit

final class WalletSigningReview {
    private let handle: OpaquePointer
    let summary: TransactionSummary
    private let sponsorship: Bool

    init(id: String, kind: String, network: String, payload: String, language: String) throws {
        guard !id.isEmpty, !payload.isEmpty, payload.utf8.count <= 2_000_000 else { throw CocoaError(.coderInvalidValue) }
        let bundle = Bundle.main
        let code: UInt32
        switch kind {
        case "tronTransaction", "sponsorship":
            let configured = bundle.object(forInfoDictionaryKey: "TronoxaVaultTronNetwork")
            guard let trusted = configured == nil ? "mainnet" : configured as? String,
                  network == trusted, let n = ["mainnet": UInt32(0), "nile": 3, "shasta": 4][trusted]
            else { throw CocoaError(.coderInvalidValue) }
            code = n
        case "bscTransaction":
            let configured = bundle.object(forInfoDictionaryKey: "TronoxaVaultBscChainId")
            guard let trusted = configured as? String,
                  network == trusted, let n = ["56": UInt32(1), "97": 2][trusted]
            else { throw CocoaError(.coderInvalidValue) }
            code = n
        default: throw CocoaError(.coderInvalidValue)
        }
        let request: Data
        let isSponsorship = kind == "sponsorship"
        if isSponsorship { request = Data(payload.utf8) }
        else {
            let hex = payload.hasPrefix("0x") ? payload.dropFirst(2) : payload[...]
            let bytes = Array(hex.utf8)
            guard !bytes.isEmpty, bytes.count.isMultiple(of: 2) else { throw CocoaError(.coderInvalidValue) }
            var raw = Data(capacity: bytes.count / 2)
            for i in stride(from: 0, to: bytes.count, by: 2) {
                guard let hi = Self.nibble(bytes[i]), let lo = Self.nibble(bytes[i + 1]) else { throw CocoaError(.coderInvalidValue) }
                raw.append((hi << 4) | lo)
            }
            request = raw
        }
        var review: OpaquePointer?
        var json: UnsafeMutablePointer<CChar>?
        defer { if let json { tv_catalog_free(json) } }
        do {
            try NativeVaultDeviceKey.withKey(create: false) { dir, key in
                try Array(id.utf8).withUnsafeBufferPointer { owner in
                    try request.withUnsafeBytes { buffer in
                        let input = buffer.bindMemory(to: UInt8.self)
                        let status = isSponsorship
                            ? tv_sponsorship_prepare(dir.path, key, owner.baseAddress, owner.count, code,
                                                     input.baseAddress, input.count, &review, &json)
                            : tv_review_prepare(dir.path, key, owner.baseAddress, owner.count, code,
                                                input.baseAddress, input.count, &review, &json)
                        try WalletRuntimeStore.check(status)
                    }
                }
            }
            guard let review, let json else { throw CocoaError(.fileReadCorruptFile) }
            summary = try TransactionSummary.parse(Data(bytes: json, count: strlen(json)), id: id, language: language)
            handle = review
            sponsorship = isSponsorship
        } catch {
            if let review { tv_review_free(review) }
            throw error
        }
    }

    private static func nibble(_ char: UInt8) -> UInt8? {
        switch char {
        case 48...57: return char - 48
        case 65...70: return char - 55
        case 97...102: return char - 87
        default: return nil
        }
    }

    deinit { tv_review_free(handle) }

    @MainActor func authenticate(labels: WalletPINLabels, from presenter: UIViewController,
                                 pending: WalletForegroundPolicy.Pending, promise: Promise, directId: Int? = nil, onAuthorized: @escaping () -> Void) {
        let policy = WalletForegroundLifecycle.policy
        guard (try? policy.checkPending(pending)) != nil, UIApplication.shared.applicationState == .active,
              presenter.viewIfLoaded?.window != nil else {
            promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
        }
        guard !WalletIdentity.shared.isAuthenticating else {
            promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
        }
        TransactionReviewController.show(summary, labels: labels, from: presenter, directId: directId) { [weak presenter] accepted in
            guard accepted, let presenter, presenter.viewIfLoaded?.window != nil,
                  presenter.presentedViewController == nil, UIApplication.shared.applicationState == .active,
                  (try? policy.checkPending(pending)) != nil else {
                promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
            }
            self.authenticateReviewed(labels: labels, from: presenter, pending: pending,
                                      promise: promise, onAuthorized: onAuthorized)
        }
    }

    @MainActor private func authenticateReviewed(labels: WalletPINLabels, from presenter: UIViewController,
        pending: WalletForegroundPolicy.Pending, promise: Promise, onAuthorized: @escaping () -> Void) {
        let policy = WalletForegroundLifecycle.policy
        WalletIdentity.shared.authenticate(reason: summary.title, labels: labels, presenter: presenter) { allowed in
            guard allowed, UIApplication.shared.applicationState != .background,
                  let approval = try? policy.authorize(pending) else {
                promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
            }
            onAuthorized()
            WalletRuntimeStore.queue.async {
                do { promise.resolve(try self.sign(approval)) }
                catch { promise.reject("E_SIGNING_FAILED", "E_SIGNING_FAILED") }
            }
        }
    }

    func sign(_ approval: WalletForegroundPolicy.Approval, check: () throws -> Void = {}) throws -> String {
        let policy = WalletForegroundLifecycle.policy
        try check()
        try policy.check(approval)
        var bytes = [UInt8](repeating: 0, count: 65)
        try NativeVaultDeviceKey.withKey(create: false) { dir, key in
            try policy.check(approval)
            try check()
            try bytes.withUnsafeMutableBufferPointer { out in
                try WalletRuntimeStore.check(tv_review_confirm(self.handle, dir.path, key, out.baseAddress, out.count))
            }
        }
        try policy.check(approval)
        try check()
        return (sponsorship ? "0x" : "") + bytes.map { String(format: "%02x", $0) }.joined()
    }
}
