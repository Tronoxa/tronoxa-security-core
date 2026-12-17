import CryptoKit
import Foundation
import Security

/// Implemented by the store's native vault. No method of this protocol is exported to React.
public protocol NativeReceiveAddressSource: AnyObject {
  var ownsWalletCatalog: Bool { get }
  func activeTronAddress(walletId: String) throws -> String
}

enum ReceiveVault {
  private static let record = "wallets.vault.ciphertext.v2"
  private static let keyName = "wallets.vault.key.v2"

  private struct Envelope: Decodable {
    let version: Int
    let algorithm: String
    let iv, ciphertext, tag: Data
  }
  private struct Account: Decodable {
    let id, address: String
  }
  private struct Snapshot: Decodable {
    let version: Int
    let index: [String]
    let activeWalletId: String?
    let metadata: [String: Account]
  }

  static func address(walletId: String) throws -> String {
    let envelope = try JSONDecoder().decode(Envelope.self, from: committedRecord())
    guard envelope.version == 2, envelope.algorithm == "aes-256-gcm",
          envelope.iv.count == 12, envelope.tag.count == 16 else { throw CocoaError(.coderReadCorrupt) }
    var key = try vaultKey()
    defer { key.resetBytes(in: 0..<key.count) }
    guard key.count == 32 else { throw CocoaError(.coderReadCorrupt) }
    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: envelope.iv),
                                    ciphertext: envelope.ciphertext, tag: envelope.tag)
    var plain = try AES.GCM.open(box, using: SymmetricKey(data: key),
                                 authenticating: Data("tronoxa-wallet-vault-v2".utf8))
    defer { plain.resetBytes(in: 0..<plain.count) }
    // Decodable ignores the secrets field. Only the selected address leaves this native reader.
    let snapshot = try JSONDecoder().decode(Snapshot.self, from: plain)
    guard snapshot.version == 2, snapshot.activeWalletId == walletId, snapshot.index.contains(walletId),
          let account = snapshot.metadata[walletId], account.id == walletId,
          account.address.utf8.count == 34,
          account.address.range(of: "^T[1-9A-HJ-NP-Za-km-z]{33}$", options: .regularExpression) != nil
    else { throw CocoaError(.coderReadCorrupt) }
    return account.address
  }

  // AsyncStorage 2.x has migrated its directory before the wallet provider mounts.
  private static func committedRecord() throws -> Data {
    guard let identifier = Bundle.main.bundleIdentifier,
          let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
    else { throw CocoaError(.fileReadUnknown) }
    let folder = support.appendingPathComponent(identifier).appendingPathComponent("RCTAsyncLocalStorage_V1")
    let manifest = try Data(contentsOf: folder.appendingPathComponent("manifest.json"))
    guard let entries = try JSONSerialization.jsonObject(with: manifest) as? [String: Any],
          let entry = entries[record] else { throw CocoaError(.fileReadCorruptFile) }
    if let text = entry as? String { return Data(text.utf8) }
    guard entry is NSNull else { throw CocoaError(.fileReadCorruptFile) }
    let filename = Insecure.MD5.hash(data: Data(record.utf8)).map { String(format: "%02x", $0) }.joined()
    return try Data(contentsOf: folder.appendingPathComponent(filename))
  }

  private static func vaultKey() throws -> Data {
    let account = Data(keyName.utf8)
    for service in ["app:no-auth", "app"] {
      let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword, kSecAttrService: service,
        kSecAttrAccount: account, kSecAttrGeneric: account, kSecMatchLimit: kSecMatchLimitOne,
        kSecReturnData: true, kSecUseAuthenticationUI: kSecUseAuthenticationUIFail
      ]
      var result: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &result)
      if status == errSecItemNotFound { continue }
      guard status == errSecSuccess, let encoded = result as? Data,
            let key = Data(base64Encoded: encoded) else { throw CocoaError(.fileReadNoPermission) }
      return key
    }
    throw CocoaError(.fileReadNoSuchFile)
  }
}
