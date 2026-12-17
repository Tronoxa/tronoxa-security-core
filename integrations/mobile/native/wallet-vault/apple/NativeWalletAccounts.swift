import Foundation
import TronoxaVaultCore

enum WalletImportRuntime {
    // This store binary links the native account catalog, signing and backup modules.
    static let canOpenImportedWallets = true
}

/// Native account coordinator and receive views. None of these functions are Expo module exports.
public enum NativeWalletAccounts {
    public static let ownsWalletCatalog = WalletImportRuntime.canOpenImportedWallets

    public struct Catalog: Decodable {
        public let walletIds: [String]
        public let activeWalletId: String?
    }

    public static func catalog() throws -> Catalog {
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            try catalog(directory: directory, key: key)
        }
    }

    static func catalog(directory: URL, key: UnsafePointer<UInt8>) throws -> Catalog {
        var json: UnsafeMutablePointer<CChar>?
        defer { if let json { tv_catalog_free(json) } }
        try check(tv_account_catalog(directory.path, key, &json))
        guard let json else { throw CocoaError(.fileReadCorruptFile) }
        return try JSONDecoder().decode(Catalog.self, from: Data(bytes: json, count: strlen(json)))
    }

    public static func select(walletID: String) throws {
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            try select(walletID: walletID, directory: directory, key: key)
        }
    }

    static func clearSelection() throws {
        try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            try check(tv_account_select(directory.path, key, nil, 0))
        }
    }

    static func select(walletID: String, directory: URL, key: UnsafePointer<UInt8>) throws {
        guard !walletID.isEmpty else { throw CocoaError(.coderInvalidValue) }
        try Array(walletID.utf8).withUnsafeBufferPointer { id in
            try check(tv_account_select(directory.path, key, id.baseAddress, id.count))
        }
    }

    /// Returns an address only if the durable native selection is exactly the requested ID.
    public static func receiveAddress(expectedWalletID: String) throws -> String {
        guard !expectedWalletID.isEmpty else { throw CocoaError(.coderInvalidValue) }
        return try NativeVaultDeviceKey.withKey(create: false) { directory, key in
            var address = [UInt8](repeating: 0, count: 43)
            try Array(expectedWalletID.utf8).withUnsafeBufferPointer { id in
                try address.withUnsafeMutableBufferPointer { out in
                    try check(tv_active_tron_address(directory.path, key, id.baseAddress, id.count,
                                                     out.baseAddress, out.count))
                }
            }
            guard let end = address.firstIndex(of: 0), end == 34 || end == 42,
                  let value = String(bytes: address[..<end], encoding: .utf8) else {
                throw CocoaError(.fileReadCorruptFile)
            }
            return value
        }
    }

    private static func check(_ status: Int32) throws {
        if status != 0 { throw NSError(domain: "TronoxaWalletVault", code: Int(status)) }
    }
}
