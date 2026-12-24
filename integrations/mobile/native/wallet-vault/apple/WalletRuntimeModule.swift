import ExpoModulesCore
import Foundation
import UIKit

public final class WalletRuntimeModule: Module {
    private static func perform(_ promise: Promise, ensureActive: Bool = true, _ operation: @escaping () throws -> Any?) {
        guard NativeWalletAccounts.ownsWalletCatalog else {
            promise.reject("E_WALLET_RUNTIME_UNAVAILABLE", "E_WALLET_RUNTIME_UNAVAILABLE"); return
        }
        WalletRuntimeStore.queue.async {
            do {
                if ensureActive { try WalletRuntimeStore.ensureActive() }
                promise.resolve(try operation())
            }
            catch {
                let e = error as NSError
                let code: String
                switch (e.domain, e.code) {
                case ("TronoxaWalletVault", 5): code = "E_DUPLICATE_ADDRESS"
                case ("TronoxaWalletVault", 6): code = "E_DUPLICATE_NAME"
                default: code = "E_WALLET_UNAVAILABLE"
                }
                promise.reject(code, code)
            }
        }
    }

    public func definition() -> ModuleDefinition {
        Name("TronoxaWalletRuntime")
        Constant("reportsSigningAuthorization") { true }
        Constant("nativeTransactionReview") { true }
        Constant("sponsoredHandoff") { true }
        Events("onSigningAuthorized", "onUsdtSheetAction")
        Constant("canOpenImportedWallets") { NativeWalletAccounts.ownsWalletCatalog }
        AsyncFunction("bootstrap") { (promise: Promise) in
            Self.perform(promise, ensureActive: false) { try WalletRuntimeStore.bootstrap() }
        }
        AsyncFunction("acknowledgeReinstallCleanup") { (promise: Promise) in
            Self.perform(promise) { try NativeVaultBootstrap.acknowledgeReinstall(); return nil }
        }
        AsyncFunction("accounts") { (promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.metadata() }
        }
        AsyncFunction("selectWallet") { (id: String?, promise: Promise) in
            Self.perform(promise) {
                if let id { try NativeWalletAccounts.select(walletID: id) }
                else { try NativeWalletAccounts.clearSelection() }
                return nil
            }
        }
        AsyncFunction("renameWallet") { (id: String, name: String, promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.mutate("rename", id: id, fields: ["name": name]); return nil }
        }
        AsyncFunction("setDefaultWallet") { (id: String, promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.mutate("default", id: id); return nil }
        }
        AsyncFunction("deleteWallet") { (id: String, promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.mutate("delete", id: id); return nil }
        }
        AsyncFunction("createWallet") { (name: String, words: Int, promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.create("create", fields: ["name": name, "words": words]) }
        }
        AsyncFunction("deriveWallet") { (sourceID: String, name: String, promise: Promise) in
            Self.perform(promise) { try WalletRuntimeStore.create("derive", fields: ["sourceId": sourceID, "name": name]) }
        }
        AsyncFunction("addWatchOnly") { (name: String, tron: String, bsc: String?, promise: Promise) in
            Self.perform(promise) {
                var fields = ["name": name, "address": tron]
                if let bsc { fields["bsc"] = bsc }
                return try WalletRuntimeStore.create("watch", fields: fields)
            }
        }
        AsyncFunction("provisionBscAddress") { (id: String, promise: Promise) in
            Self.perform(promise) {
                try WalletRuntimeStore.mutate("provisionBsc", id: id)
                let rows = try WalletRuntimeStore.metadata()["wallets"] as? [[String: Any]]
                let wallet = rows?.first { $0["id"] as? String == id }
                guard let networks = wallet?["networkAddresses"] as? [String: Any],
                      let address = networks["bsc"] as? String else { throw CocoaError(.fileReadCorruptFile) }
                return address
            }
        }
        // Unlock only. No reusable grant or signing capability crosses the bridge.
        AsyncFunction("authenticateApp") { (promise: Promise) in
            DispatchQueue.main.async {
                guard let presenter = self.appContext?.utilities?.currentViewController(),
                      UIApplication.shared.applicationState == .active else {
                    promise.reject("E_AUTH_UNAVAILABLE", "E_AUTH_UNAVAILABLE"); return
                }
                let labels = WalletPINLabels(language: NativeVaultBootstrap.appLanguage())
                WalletIdentity.shared.authenticate(reason: labels.identity, labels: labels, presenter: presenter) {
                    promise.resolve($0)
                }
            }
        }
        AsyncFunction("authorizeDisclosure") { (id: String, mode: String, _: String, promise: Promise) in
            WalletRuntimeStore.queue.async {
                guard NativeWalletAccounts.ownsWalletCatalog, (try? WalletRuntimeStore.canDisclose(id: id, mode: mode)) == true else {
                    promise.reject("E_AUTH_UNAVAILABLE", "E_AUTH_UNAVAILABLE"); return
                }
                let labels = WalletPINLabels(language: NativeVaultBootstrap.appLanguage())
                DispatchQueue.main.async {
                    guard NativeWalletAccounts.ownsWalletCatalog, !id.isEmpty, ["export", "backup"].contains(mode),
                          let presenter = self.appContext?.utilities?.currentViewController() else {
                        promise.reject("E_AUTH_UNAVAILABLE", "E_AUTH_UNAVAILABLE"); return
                    }
                    WalletIdentity.shared.authenticate(reason: labels.identity, labels: labels, presenter: presenter) { authorized in
                        if authorized { promise.resolve(WalletDisclosureGrant.shared.issue(id: id, mode: mode)) }
                        else { promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED") }
                    }
                }
            }
        }
        AsyncFunction("showUsdtOptions") { (sheet: Int, state: String, promise: Promise) in
            DispatchQueue.main.async {
                guard sheet < 0, NativeWalletAccounts.ownsWalletCatalog,
                      !WalletIdentity.shared.isAuthenticating,
                      let host = self.appContext?.utilities?.currentViewController(),
                      TransactionReviewController.options(sheet, state, from: host, action: { [weak self] value in
                          self?.sendEvent("onUsdtSheetAction", ["sheetId": sheet, "action": value])
                      }) else {
                    promise.reject("E_REVIEW_NOT_READY", "E_REVIEW_NOT_READY")
                    return
                }
                promise.resolve(nil)
            }
        }
        AsyncFunction("cancelUsdtPlan") { (number: Int, promise: Promise) in
            DispatchQueue.main.async {
                EnergyPlan.cancel(number)
                TransactionReviewController.closeOptions(number)
                promise.resolve(nil)
            }
        }
        AsyncFunction("reviewUsdtPlan") { (id: String, number: Int, input: String, promise: Promise) in
            DispatchQueue.main.async {
                guard let host = self.appContext?.utilities?.currentViewController() else {
                    promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
                }
                EnergyPlan.open(id, number, input, host, promise)
            }
        }
        AsyncFunction("directTransferSheet") { (number: Int, action: String, deadline: Double, names: String, promise: Promise) in
            DispatchQueue.main.async {
                let host = self.appContext?.utilities?.currentViewController()
                let ok = TransactionReviewController.directTransferSheet(number, action: action, deadline: deadline, names: names, host: host) { [weak self] value in
                    self?.sendEvent("onUsdtSheetAction", ["sheetId": number, "action": value])
                }
                if action != "open" { promise.resolve(ok); return }
                guard ok else {
                    promise.reject("E_WALLET_RUNTIME_UNAVAILABLE", "E_WALLET_RUNTIME_UNAVAILABLE")
                    return
                }
                TransactionReviewController.whenDirectAttached(number) { attached in
                    if attached { promise.resolve(true) }
                    else { promise.reject("E_REVIEW_NOT_READY", "E_REVIEW_NOT_READY") }
                }
            }
        }
        AsyncFunction("reviewAndSign") { (id: String, kind: String, network: String, payload: String, _: String, requestId: Int?, promise: Promise) in
            DispatchQueue.main.async {
                guard NativeWalletAccounts.ownsWalletCatalog, UIApplication.shared.applicationState == .active else {
                    promise.reject("E_WALLET_RUNTIME_UNAVAILABLE", "E_WALLET_RUNTIME_UNAVAILABLE"); return
                }
                WalletForegroundLifecycle.start()
                if let requestId, requestId < 0 {
                    EnergyPlan.consume(requestId, id, kind, network, payload, promise)
                    return
                }
                guard let pending = try? WalletForegroundLifecycle.policy.beginSigning() else {
                    promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
                }
                WalletRuntimeStore.queue.async {
                    do {
                        try WalletRuntimeStore.ensureActive()
                        let labels = WalletPINLabels(language: NativeVaultBootstrap.appLanguage())
                        let review = try WalletSigningReview(id: id, kind: kind, network: network, payload: payload, language: labels.language)
                        DispatchQueue.main.async {
                            let directId = requestId.flatMap { $0 > 1_000_000_000 ? $0 : nil }
                            let host: UIViewController?
                            if let directId { host = TransactionReviewController.directHost(directId) }
                            else { host = self.appContext?.utilities?.currentViewController() }
                            guard let presenter = host else {
                                promise.reject("E_AUTH_CANCELLED", "E_AUTH_CANCELLED"); return
                            }
                            review.authenticate(labels: labels, from: presenter, pending: pending, promise: promise, directId: directId) {
                                if kind == "bscTransaction", let requestId {
                                    self.sendEvent("onSigningAuthorized", ["requestId": requestId])
                                }
                            }
                        }
                    } catch { promise.reject("E_UNSUPPORTED_TRANSACTION", "E_UNSUPPORTED_TRANSACTION") }
                }
            }
        }
    }
}
