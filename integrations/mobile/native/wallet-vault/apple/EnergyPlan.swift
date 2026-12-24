import Foundation
import CryptoKit
import UIKit
import ExpoModulesCore

final class NoEnergyRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class EnergyPlan {
    private struct Input: Decodable {
        let kind, payment, transfer: String
        let expires: Int64
        let rates: [String:Double]?
        let sheetId: Int?
        let sponsoredHandoff: Bool?
    }
    private let request: Input
    private var delegated: Bool { request.kind == "tronTransaction" || request.kind == "bscTransaction" }
    private let wallet: String
    private let first: WalletSigningReview?
    private let transfer: WalletSigningReview
    private let pending: WalletForegroundPolicy.Pending
    private var expires: Int64
    private let deadline = ProcessInfo.processInfo.systemUptime + 90
    private let fields: TransactionSummary.Compact
    private let summary: TransactionSummary
    private let lock = NSLock()
    private var cancelled = false
    let number: Int
    @MainActor private var approved: WalletForegroundPolicy.Approval?
    @MainActor private var awaitingActivation: Promise?
    @MainActor private var paid = false
    @MainActor private var busy = false
    @MainActor private static var current: EnergyPlan?
    @MainActor private static var opening: Int?

    private init(id: String, number: Int, input: String, language: String,
                 pending: WalletForegroundPolicy.Pending) throws {
        guard input.utf8.count <= 1_100_000 else { throw CocoaError(.coderInvalidValue) }
        self.pending = pending
        self.number = number
        wallet = id
        let data = try JSONDecoder().decode(Input.self, from: Data(input.utf8))
        guard data.sponsoredHandoff != true || data.kind == "sponsorship" else { throw CocoaError(.coderInvalidValue) }
        request = data
        let tx = try WalletSigningReview(id: id, kind: "tronTransaction", network: "mainnet", payload: data.transfer, language: language)
        transfer = tx
        guard let token = tx.summary.compact, token.asset == "TRC20", tx.summary.warning.isEmpty else { throw CocoaError(.coderInvalidValue) }
        fields = token
        let ar = language == "ar"
        var title = TransactionSummary(title: reviewWords(language)[0], warning: tx.summary.warning, body: tx.summary.body)
        title.rates = data.rates
        title.compact = token
        title.payment = ar ? "بدون استئجار" : "No rental"
        var end = min(data.expires, token.expires)
        if data.kind == "delivered" {
            title.payment = nil
            first = nil
        } else if data.kind == "none" {
            first = nil
        } else {
            let fee = try WalletSigningReview(id: id, kind: data.kind, network: data.kind == "bscTransaction" ? "56" : "mainnet",
                                              payload: data.payment, language: language)
            guard let pay = fee.summary.compact, fee.summary.warning.isEmpty else { throw CocoaError(.coderInvalidValue) }
            switch (data.kind,pay.asset) {
            case ("sponsorship","sponsor"):
                guard pay.recipient == token.recipient,
                      let a = Decimal(string: pay.amount, locale: Locale(identifier: "en_US_POSIX")),
                      let b = Decimal(string: token.amount, locale: Locale(identifier: "en_US_POSIX")), a == b
                else { throw CocoaError(.coderInvalidValue) }
            case ("tronTransaction","TRX"), ("bscTransaction","BEP20"): break
            default: throw CocoaError(.coderInvalidValue)
            }
            first = fee
            if pay.asset != "BEP20" { end = min(end, pay.expires) }
            if (pay.asset != "sponsor" || data.sponsoredHandoff == true) && token.expires > Int64(Date().timeIntervalSince1970 * 1000) + 300_000 {
                throw CocoaError(.coderInvalidValue)
            }
            title.paymentFields = pay
            title.payment = pay.asset == "sponsor" ? "0 TRX" : pay.amount + (pay.asset == "TRX" ? " TRX" : " USDT · BEP-20")
        }
        summary = title
        expires = end
    }

    private func useTransferDeadline() {
        lock.lock(); defer { lock.unlock() }
        expires = fields.expires
    }

    private func validate() throws {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled, ProcessInfo.processInfo.systemUptime < deadline,
              Int64(Date().timeIntervalSince1970 * 1000) + 3000 < expires else { throw CocoaError(.userCancelled) }
        try WalletForegroundLifecycle.policy.checkPending(pending)
    }

    @MainActor static func cancel(_ number: Int) {
        if opening == number { opening = nil }
        guard let plan = current, plan.number == number else { return }
        plan.lock.lock(); plan.cancelled = true; plan.lock.unlock()
        current = nil
        NotificationCenter.default.removeObserver(plan)
        let interrupted = plan.awaitingActivation
        plan.awaitingActivation = nil
        interrupted?.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED")
        TransactionReviewController.cancelPlan()
    }

    @MainActor @objc private func background() { Self.cancel(number) }

    // Face ID can complete while the system overlay is still resigning.
    // Do not release the plan to JS (or create an order) until the app is active.
    @MainActor private func identityAccepted(_ promise: Promise) {
        guard Self.current === self, awaitingActivation == nil, approved == nil,
              UIApplication.shared.applicationState != .background,
              (try? validate()) != nil else {
            Self.cancel(number)
            promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED")
            return
        }
        awaitingActivation = promise
        if UIApplication.shared.applicationState == .active {
            resumeApproval()
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                guard let self, Self.current === self, self.awaitingActivation != nil else { return }
                Self.cancel(self.number)
            }
        }
    }

    @MainActor @objc private func resumeApproval() {
        guard Self.current === self, let promise = awaitingActivation else { return }
        guard UIApplication.shared.applicationState == .active,
              UIApplication.shared.isProtectedDataAvailable,
              NativeWalletAccounts.ownsWalletCatalog, (try? validate()) != nil,
              let grant = try? WalletForegroundLifecycle.policy.authorize(pending) else {
            Self.cancel(number)
            return
        }
        awaitingActivation = nil
        approved = grant
        promise.resolve("approved")
    }

    @MainActor static func open(_ id: String, _ number: Int, _ input: String, _ presenter: UIViewController, _ promise: Promise) {
        WalletForegroundLifecycle.start()
        let policy = WalletForegroundLifecycle.policy
        guard current == nil, opening == nil, number < 0, NativeWalletAccounts.ownsWalletCatalog,
              UIApplication.shared.applicationState == .active, !WalletIdentity.shared.isAuthenticating,
              let pending = try? policy.beginSigning()
        else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return }
        opening = number
        WalletRuntimeStore.queue.async {
            do {
                try WalletRuntimeStore.ensureActive()
                let labels = WalletPINLabels(language: NativeVaultBootstrap.appLanguage())
                let plan = try EnergyPlan(id: id, number: number, input: input, language: labels.language, pending: pending)
                DispatchQueue.main.async {
                    guard opening == number else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return }
                    opening = nil
                    guard (try? plan.validate()) != nil else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return }
                    current = plan
                    NotificationCenter.default.addObserver(plan, selector: #selector(background),
                        name: UIApplication.didEnterBackgroundNotification, object: nil)
                    NotificationCenter.default.addObserver(plan, selector: #selector(resumeApproval),
                        name: UIApplication.didBecomeActiveNotification, object: nil)
                    DispatchQueue.main.asyncAfter(deadline: .now() + 90) { [weak plan] in
                        if let plan, current === plan { cancel(number) }
                    }
                    let identityHost = TransactionReviewController.identityHost(for: plan.request.sheetId) ?? presenter
                    var choice: String?
                    TransactionReviewController.show(plan.summary, labels: labels, from: identityHost,
                        sheetId: plan.request.sheetId, choose: { choice = $0 }) { accepted in
                        guard accepted, current === plan, (try? plan.validate()) != nil else {
                            cancel(number)
                            if let choice { promise.resolve(choice) }
                            else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED") }
                            return
                        }
                        WalletIdentity.shared.authenticate(reason: plan.summary.title, labels: labels, presenter: identityHost) { allowed in
                            guard allowed else {
                                cancel(number); promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
                            }
                            plan.identityAccepted(promise)
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    if opening == number { opening = nil }
                    promise.reject("E_SIGNING_UNAVAILABLE", "E_SIGNING_UNAVAILABLE")
                }
            }
        }
    }

    // Both handles were prepared before authentication. Use only that approval,
    // post directly to our API and expose only the receipt to the JS layer.
    private func sendSponsored(_ session: String, _ proof: String, _ signature: String) async throws -> String {
        struct Sponsor: Decodable {
            let requestId, walletId, walletType, userWalletAddress, usdtRecipient, usdtAmount, network: String
            let expiresAt: Int64
        }
        struct Receipt: Decodable {
            let stored: Bool
            let orderId, requestId, txID: String
            let expires: Int64
        }
        let sponsor = try JSONDecoder().decode(Sponsor.self, from: Data(request.payment.utf8))
        guard sponsor.network == "mainnet", sponsor.walletId == wallet,
              sponsor.userWalletAddress == fields.sender, sponsor.usdtRecipient == fields.recipient,
              session.utf8.count <= 8192, session.hasPrefix("ds2."),
              session.rangeOfCharacter(from: .controlCharacters) == nil,
              let url = URL(string: "https://api.tronoxa.com/api/v1/free-energy/continuations")
        else { throw CocoaError(.coderInvalidValue) }
        let raw = request.transfer.lowercased()
        let hash = try Self.digest(raw)
        let body: [String: Any] = [
            "walletId": sponsor.walletId, "walletType": sponsor.walletType,
            "userWalletAddress": sponsor.userWalletAddress, "usdtRecipient": sponsor.usdtRecipient,
            "usdtAmount": sponsor.usdtAmount, "idempotencyKey": sponsor.requestId,
            "expiresAt": sponsor.expiresAt, "signature": proof, "raw": raw, "transferSignature": signature
        ]
        try validate()
        let data = try await post(url, token: session, body: body, timeout: 20)
        let ack = try JSONDecoder().decode(Receipt.self, from: data)
        guard ack.stored, ack.requestId == sponsor.requestId, ack.txID == hash,
              UUID(uuidString: ack.orderId)?.uuidString.lowercased() == ack.orderId,
              ack.expires == fields.expires else { throw CocoaError(.coderInvalidValue) }
        return ack.orderId + ":" + hash
    }

    // Never return the transfer signature to the JS payment broadcaster.
    private func deliver(_ input: String, _ signature: String) async throws -> String {
        struct Args: Decodable { let id, paymentHash, session: String }
        struct Ack: Decodable { let stored: Bool; let orderId, paymentHash, txID: String; let expires: Int64 }
        guard input.utf8.count <= 8192 else { throw CocoaError(.coderInvalidValue) }
        let args = try JSONDecoder().decode(Args.self, from: Data(input.utf8))
        guard UUID(uuidString: args.id)?.uuidString.lowercased() == args.id,
              args.session.hasPrefix("ds2."), args.session.rangeOfCharacter(from: .controlCharacters) == nil,
              args.paymentHash.range(of: "^(0x)?[0-9a-f]{64}$", options: .regularExpression) != nil,
              let url = URL(string: "https://api.tronoxa.com/api/v1/energy-continuations/" + args.id)
        else { throw CocoaError(.coderInvalidValue) }
        let raw = request.transfer.lowercased()
        let hash = try Self.digest(raw)
        let data = try await post(url, token: args.session, body: [
            "paymentHash":args.paymentHash,"raw":raw,"signature":signature
        ], timeout: 6)
        guard let ack = try? JSONDecoder().decode(Ack.self, from: data),
              ack.stored, ack.orderId == args.id, ack.paymentHash == args.paymentHash,
              ack.txID == hash, ack.expires == fields.expires else { throw CocoaError(.userCancelled) }
        return hash
    }

    private static func digest(_ raw: String) throws -> String {
        var bytes = Data()
        var text = raw[...]
        while !text.isEmpty {
            guard text.count >= 2, let byte = UInt8(text.prefix(2), radix: 16) else { throw CocoaError(.coderInvalidValue) }
            bytes.append(byte)
            text = text.dropFirst(2)
        }
        return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private func post(_ url: URL, token: String, body: [String: Any], timeout: TimeInterval) async throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: config, delegate: NoEnergyRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        req.setValue(token, forHTTPHeaderField: "X-Tronoxa-Device-Session")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: req)
        guard (response as? HTTPURLResponse)?.statusCode == 201, data.count <= 4096
        else { throw CocoaError(.userCancelled) }
        return data
    }

    private func checkEnergy() async throws {
        guard var parts = URLComponents(string: "https://api.tronoxa.com/api/v1/quotes/trc20"),
              let contract = fields.contract else { throw CocoaError(.coderInvalidValue) }
        parts.queryItems = ["sender":fields.sender,"recipient":fields.recipient,"amount":fields.amount,
                            "contract":contract,"decimals":"6"].map { URLQueryItem(name:$0.key,value:$0.value) }
        guard let url = parts.url else { throw CocoaError(.coderInvalidValue) }
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 6
        let session = URLSession(configuration: config, delegate: NoEnergyRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var req = URLRequest(url: url)
        req.setValue("no-cache, no-store", forHTTPHeaderField: "Cache-Control")
        let (data, response) = try await session.data(for: req)
        struct Reading: Decodable { let energyRequired, energyAvailable, energyToBurn: Int64 }
        guard (response as? HTTPURLResponse)?.statusCode == 200, data.count <= 16384,
              let reading = try? JSONDecoder().decode(Reading.self, from: data),
              reading.energyRequired > 0, reading.energyAvailable >= reading.energyRequired,
              reading.energyToBurn == 0 else { throw CocoaError(.userCancelled) }
    }

    @MainActor static func consume(_ number: Int, _ id: String, _ kind: String, _ network: String, _ raw: String, _ promise: Promise) {
        guard let plan = current, plan.number == number, let approval = plan.approved, !plan.busy
        else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return }
        let paying = plan.first != nil && !plan.paid
        let sponsored = plan.request.sponsoredHandoff == true
        let handoff = !paying && plan.delegated
        guard id == plan.wallet, UIApplication.shared.applicationState == .active,
              kind == (sponsored ? "sponsoredHandoff" : (paying ? plan.request.kind : (handoff ? "energyHandoff" : "tronTransaction"))),
              !sponsored || (paying && raw.hasPrefix("ds2.") && raw.utf8.count <= 8192),
              network == (kind == "bscTransaction" ? "56" : "mainnet"),
              sponsored || handoff || raw.utf8.elementsEqual((paying ? plan.request.payment : plan.request.transfer).utf8),
              (try? plan.validate()) != nil else {
            cancel(number); promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
        }
        plan.busy = true
        Task { @MainActor in
            do {
                if !paying && !handoff && plan.request.kind != "none" { try await plan.checkEnergy() }
                try plan.validate()
                let signature: String = try await withCheckedThrowingContinuation { continuation in
                    WalletRuntimeStore.queue.async {
                        do {
                            let review = paying ? plan.first! : plan.transfer
                            continuation.resume(returning: try review.sign(approval, check: plan.validate))
                        } catch { continuation.resume(throwing: error) }
                    }
                }
                try plan.validate()
                guard current === plan else { throw CocoaError(.userCancelled) }
                if sponsored {
                    let signed: String = try await withCheckedThrowingContinuation { continuation in
                        WalletRuntimeStore.queue.async {
                            do {
                                continuation.resume(returning: try plan.transfer.sign(approval, check: plan.validate))
                            } catch { continuation.resume(throwing: error) }
                        }
                    }
                    try plan.validate()
                    guard current === plan, UIApplication.shared.applicationState == .active
                    else { throw CocoaError(.userCancelled) }
                    let receipt = try await plan.sendSponsored(raw, signature, signed)
                    guard current === plan else { throw CocoaError(.userCancelled) }
                    cancel(number)
                    promise.resolve(receipt)
                    return
                }
                if handoff {
                    let hash = try await plan.deliver(raw, signature)
                    try plan.validate()
                    guard current === plan else { throw CocoaError(.userCancelled) }
                    cancel(number)
                    promise.resolve(hash)
                    return
                }
                if paying {
                    plan.useTransferDeadline()
                    plan.paid = true
                    plan.busy = false
                } else { cancel(number) }
                promise.resolve(signature)
            } catch { cancel(number); promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED") }
        }
    }
}
