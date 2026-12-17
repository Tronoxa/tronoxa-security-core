import Foundation
import TronoxaVaultCore

enum WalletRuntimeStore {
    static let queue = DispatchQueue(label: "com.tronoxa.wallet.runtime", qos: .userInitiated)
    // Accessed only on queue. Cache the fact that legacy cleanup finished, never an open vault or device key.
    private static var active = false

    static func bootstrap() throws -> [String: Any] {
        // A cold JS bootstrap may run before didBecomeActive, including a headless launch.
        // Leave its promise pending until a real foreground instead of failing app initialization.
        WalletForegroundLifecycle.start()
        let result = try WalletForegroundLifecycle.policy.bootstrap(canWait: !Thread.isMainThread) { lease in
            try NativeVaultBootstrap.activate(lease: lease)
        }
        active = true
        return result
    }

    static func ensureActive() throws {
        if !active { _ = try bootstrap() }
    }

    static func metadata() throws -> [String: Any] {
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            var json: UnsafeMutablePointer<CChar>?
            defer { if let json { tv_catalog_free(json) } }
            try check(tv_wallet_metadata(directory.path, key, &json))
            guard let json, let value = try JSONSerialization.jsonObject(
                with: Data(bytes: json, count: strlen(json))) as? [String: Any],
                value["wallets"] is [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return value
        }
    }

    static func mutate(_ op: String, id: String, fields: [String: Any] = [:]) throws {
        var command = fields
        command["op"] = op
        command["id"] = id
        command["at"] = ISO8601DateFormatter().string(from: Date())
        let json = try JSONSerialization.data(withJSONObject: command)
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            try json.withUnsafeBytes { bytes in
                try check(tv_wallet_mutate(directory.path, key, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count))
            }
        }
    }

    static func canDisclose(id: String, mode: String) throws -> Bool {
        guard !id.isEmpty, mode == "backup" || mode == "export" else { return false }
        try ensureActive()
        let wallets = try metadata()["wallets"] as? [[String: Any]]
        guard let row = wallets?.first(where: { $0["id"] as? String == id }),
              row["isWatchOnly"] as? Bool == false, let kind = row["type"] as? String else { return false }
        return kind == "mnemonic" || (mode == "export" && kind == "private_key")
    }

    static func create(_ op: String, fields: [String: Any]) throws -> String {
        try NativeVaultBootstrap.requirePin()
        let id = UUID().uuidString
        try mutate(op, id: id, fields: fields)
        return id
    }

    // Only WalletSecretsView calls this on native-authenticated disclosure. No module exports it.
    static func displayText(walletID: String, export: Bool) throws -> String {
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            var secret = TvSecretBytes()
            defer { tv_secret_free(&secret) }
            try Array(walletID.utf8).withUnsafeBufferPointer { id in
                try check(tv_native_reveal(directory.path, key, id.baseAddress, id.count, export ? 0 : 1, &secret))
            }
            guard let bytes = secret.data, secret.len > 0, secret.len <= 4096,
                  let text = String(bytes: UnsafeBufferPointer(start: bytes, count: secret.len), encoding: .utf8)
            else { throw CocoaError(.fileReadCorruptFile) }
            return text
        }
    }

    static func check(_ status: Int32) throws {
        if status != 0 { throw NSError(domain: "TronoxaWalletVault", code: Int(status)) }
    }
}
