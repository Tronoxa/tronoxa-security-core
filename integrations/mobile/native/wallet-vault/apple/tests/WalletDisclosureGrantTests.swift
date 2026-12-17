import Foundation

// Run as a standalone executable with ../WalletDisclosureGrant.swift.
@main struct WalletDisclosureGrantTests {
    @MainActor static func main() {
        var now: TimeInterval = 1
        let grants = WalletDisclosureGrant(now: { now })
        let form = NSObject(), other = NSObject()
        let expired = grants.issue(id: "a", mode: "export")
        now += 180
        precondition(!grants.acquire(id: "a", mode: "export", token: expired, view: form))
        let token = grants.issue(id: "a", mode: "backup")
        precondition(!grants.acquire(id: "b", mode: "backup", token: token, view: form))
        precondition(!grants.acquire(id: "a", mode: "verify", token: token, view: form))
        precondition(!grants.acquire(id: "a", mode: "export", token: token, view: form))
        precondition(grants.acquire(id: "a", mode: "backup", token: token, view: form))
        precondition(!grants.acquire(id: "a", mode: "backup", token: token, view: other))
        grants.background()
        precondition(!grants.bound(id: "a", mode: "backup", token: token, view: form))
        now += 2
        grants.foreground()
        precondition(grants.advance(id: "a", token: token, view: form))
        grants.release(form)
        precondition(grants.acquire(id: "a", mode: "verify", token: token, view: other))
        grants.background()
        now += 60
        grants.foreground()
        precondition(!grants.acquire(id: "a", mode: "verify", token: token, view: other))
        let late = grants.issue(id: "b", mode: "backup")
        precondition(grants.acquire(id: "b", mode: "backup", token: late, view: form))
        precondition(grants.advance(id: "b", token: late, view: form))
        now += 180
        precondition(!grants.acquire(id: "b", mode: "verify", token: late, view: other))
    }
}
