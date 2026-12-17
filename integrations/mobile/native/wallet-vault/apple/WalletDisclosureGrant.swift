import Foundation

/// In-memory, main-thread only. A backup can advance to verification solely by tapping the native button.
@MainActor final class WalletDisclosureGrant {
    static let shared = WalletDisclosureGrant()
    private struct Grant {
        let token: String
        let id: String
        var mode: String
        var owner: ObjectIdentifier?
        var expiresAt: TimeInterval
    }
    private var grant: Grant?
    private var suspendedAt: TimeInterval?
    private let now: () -> TimeInterval

    init(now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) { self.now = now }

    func background() {
        if suspendedAt == nil { suspendedAt = now() }
    }

    func foreground() {
        if let since = suspendedAt, now() - since >= 60 { grant = nil }
        suspendedAt = nil
    }

    func issue(id: String, mode: String) -> String {
        let token = UUID().uuidString
        grant = Grant(token: token, id: id, mode: mode, expiresAt: now() + 180)
        return token
    }

    func acquire(id: String, mode: String, token: String, view: AnyObject) -> Bool {
        guard suspendedAt == nil, var current = grant, current.id == id, current.mode == mode, current.token == token,
              current.owner == ObjectIdentifier(view) ||
                (current.owner == nil && now() < current.expiresAt) else { return false }
        current.owner = ObjectIdentifier(view)
        grant = current
        return true
    }

    func bound(id: String, mode: String, token: String, view: AnyObject) -> Bool {
        guard suspendedAt == nil, let grant else { return false }
        return grant.id == id && grant.mode == mode && grant.token == token && grant.owner == ObjectIdentifier(view)
    }

    func advance(id: String, token: String, view: AnyObject) -> Bool {
        guard bound(id: id, mode: "backup", token: token, view: view) else { return false }
        grant?.owner = nil
        grant?.mode = "verify"
        grant?.expiresAt = now() + 180
        return true
    }

    func release(_ view: AnyObject) {
        if grant?.owner == ObjectIdentifier(view) { grant = nil }
    }

    func revoke() { grant = nil }
}
