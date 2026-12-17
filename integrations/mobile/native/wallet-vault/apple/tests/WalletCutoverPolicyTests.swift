import Foundation

// Compile with ../WalletCutoverPolicy.swift and run this standalone main; no iOS SDK or application build required.
@main struct WalletCutoverPolicyTests {
    static func main() throws {
        typealias Source = WalletCutoverPolicy.Source
        func result(_ installed: Bool, _ pending: Bool, _ wrapped: Bool, _ archive: Bool,
                    _ oldKey: Bool, _ envelope: Bool) -> Source? {
            try? WalletCutoverPolicy.source(installed: installed, pending: pending, wrapped: wrapped,
                                            hasArchive: archive, hasOldKey: oldKey, hasEnvelope: envelope)
        }
        // New install, v1-only source, v2 upgrade and a staged v3 with an intact sandbox.
        precondition(result(false,false,false,false,false,false) == .installedVault)
        precondition(result(false,false,false,false,true,true) == .installedVault)
        precondition(result(false,false,true,true,true,true) == .installedVault)
        precondition(result(true,false,true,true,false,false) == .installedVault)
        // Legacy Keychain retained after reinstall; then already migrated v3 after uninstall.
        precondition(result(false,false,false,false,true,false) == .reinstall)
        precondition(result(true,false,false,false,false,false) == .reinstall)
        // Process death before archive creation, and after archive creation before writing the authenticated journal.
        precondition(result(true,true,true,false,false,false) == .reinstall)
        precondition(result(true,true,true,true,false,false) == .reinstall)
        // Missing previously committed archive or an unexpected newly appeared source must preserve data and stop.
        precondition(result(true,false,true,false,false,false) == nil)
        precondition(result(true,true,true,true,true,true) == nil)
    }
}
