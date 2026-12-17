import UIKit

/// Observers live for the process, independent of the Expo module registry or an individual view.
enum WalletForegroundLifecycle {
    static let policy = WalletForegroundPolicy()
    @MainActor private static var observers: Observer?
    private static let installRequest: Void = { DispatchQueue.main.async { install() } }()

    static func start() {
        if Thread.isMainThread { MainActor.assumeIsolated { install() } }
        else { _ = installRequest }
    }

    @MainActor private static func install() {
        if observers == nil { observers = Observer(policy: policy) }
    }

    static func acquire() throws -> WalletForegroundPolicy.Lease {
        start()
        return try policy.acquire(canWaitForLaunch: !Thread.isMainThread)
    }

    @MainActor private final class Observer: NSObject {
        let policy: WalletForegroundPolicy
        init(policy: WalletForegroundPolicy) {
            self.policy = policy
            super.init()
            let events = NotificationCenter.default
            events.addObserver(self, selector: #selector(active), name: UIApplication.didBecomeActiveNotification, object: nil)
            events.addObserver(self, selector: #selector(inactive), name: UIApplication.willResignActiveNotification, object: nil)
            events.addObserver(self, selector: #selector(background), name: UIApplication.didEnterBackgroundNotification, object: nil)
            events.addObserver(self, selector: #selector(lockData), name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
            events.addObserver(self, selector: #selector(unlockData), name: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil)
            events.addObserver(self, selector: #selector(terminate), name: UIApplication.willTerminateNotification, object: nil)
            let app = UIApplication.shared
            policy.initialize(active: app.applicationState == .active, background: app.applicationState == .background,
                              protectedData: app.isProtectedDataAvailable)
        }
        @objc func active() { policy.resume(protectedData: UIApplication.shared.isProtectedDataAvailable) }
        @objc func inactive() { policy.leaveActive(background: false) }
        @objc func background() { policy.leaveActive(background: true) }
        @objc func lockData() { policy.protectedDataUnavailable() }
        @objc func unlockData() { if UIApplication.shared.applicationState == .active { active() } }
        @objc func terminate() { policy.terminate() }
    }
}
