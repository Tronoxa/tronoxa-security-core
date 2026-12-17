import Foundation

enum WalletCutoverPolicy {
    enum Source: Equatable { case installedVault, reinstall }

    static func source(installed: Bool, pending: Bool, wrapped: Bool, hasArchive: Bool,
                       hasOldKey: Bool, hasEnvelope: Bool) throws -> Source {
        if installed, wrapped, !hasArchive, !pending { throw CocoaError(.fileReadCorruptFile) }
        if pending, hasEnvelope { throw CocoaError(.fileReadCorruptFile) }
        if pending || (!hasArchive && !hasEnvelope && (hasOldKey || (installed && !wrapped))) {
            return .reinstall
        }
        return .installedVault
    }
}
