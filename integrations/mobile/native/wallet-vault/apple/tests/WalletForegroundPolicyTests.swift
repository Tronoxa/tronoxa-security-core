import Foundation

// Standalone host test: compile together with ../WalletForegroundPolicy.swift. No keychain or application build.
@main struct WalletForegroundPolicyTests {
    static func denied<T>(_ action: () throws -> T) {
        do { _ = try action(); preconditionFailure("Expected wallet access to be denied") } catch {}
    }

    static func coldStart(background: Bool) {
        let gate = WalletForegroundPolicy()
        gate.initialize(active: false, background: background, protectedData: true)
        denied { try gate.acquire(canWaitForLaunch: false) }
        if background { denied { try gate.acquire(canWaitForLaunch: true) } }
        let started = DispatchSemaphore(value: 0), completed = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            started.signal()
            // The explicit bootstrap remains pending on a cold background startup.
            // A normal foreground launch can use an ordinary worker's key entry point.
            _ = try! gate.acquire(canWaitForLaunch: true, bootstrap: background)
            completed.signal()
        }
        precondition(started.wait(timeout: .now() + 5) == .success)
        precondition(completed.wait(timeout: .now() + .milliseconds(40)) == .timedOut)
        gate.resume(protectedData: true)
        precondition(completed.wait(timeout: .now() + 5) == .success)
    }

    static func interruptedBootstrap() throws {
        let gate = WalletForegroundPolicy()
        gate.initialize(active: true, background: false, protectedData: true)
        var attempts = 0
        let result = try gate.bootstrap(canWait: true) { lease in
            attempts += 1
            if attempts == 1 {
                gate.protectedDataUnavailable()
                gate.resume(protectedData: true)
                try gate.check(lease)
                preconditionFailure("A migrated wallet cannot be retired using a revoked lease")
            }
            return "resumed"
        }
        precondition(result == "resumed" && attempts == 2)

        attempts = 0
        denied {
            try gate.bootstrap(canWait: true) { _ -> Void in
                attempts += 1
                throw CocoaError(.fileReadCorruptFile)
            }
        }
        precondition(attempts == 1, "Storage errors must reach the app")
    }

    static func suspendedMigration() throws {
        var time = ContinuousClock().now
        let policy = WalletForegroundPolicy(now: { time })
        policy.initialize(active: true, background: false, protectedData: true)
        let original = try policy.acquire(canWaitForLaunch: false)
        var retired = false
        // An in-flight Keychain read returns after the app has already reopened.
        // Its caller must discard the result and must not continue retiring sources.
        denied {
            try policy.withLease(original) {
                policy.leaveActive(background: true)
                time = time.advanced(by: .seconds(180))
                policy.resume(protectedData: true)
                return "legacy item"
            }
        }
        denied { try policy.withLease(original) { retired = true } }
        precondition(!retired)

        let retry = try policy.acquire(canWaitForLaunch: false)
        try policy.withLease(retry) { retired = true }
        precondition(retired)
        // Protected data loss invalidates this attempt even if the screen unlocks immediately.
        policy.protectedDataUnavailable()
        policy.resume(protectedData: true)
        var journalAdvanced = false
        denied { try policy.withLease(retry) { journalAdvanced = true } }
        precondition(!journalAdvanced)
    }

    static func main() throws {
        try suspendedMigration()
        try interruptedBootstrap()
        coldStart(background: false)
        coldStart(background: true)
        var time = ContinuousClock().now
        let gate = WalletForegroundPolicy(now: { time })
        gate.initialize(active: true, background: false, protectedData: true)
        let original = try gate.acquire(canWaitForLaunch: false)
        let pending = try gate.beginSigning()
        let approved = try gate.authorize(pending)
        gate.leaveActive(background: false)
        // System biometric UI may make the application inactive while its own foreground request completes.
        _ = try gate.authorize(pending)
        denied { try gate.beginSigning() }
        gate.leaveActive(background: true)
        denied { try gate.authorize(pending) }
        time = time.advanced(by: .milliseconds(179_999))
        gate.leaveActive(background: true)
        try gate.check(original)
        try gate.check(approved)
        time = time.advanced(by: .milliseconds(1))
        denied { try gate.check(approved) }
        denied { try gate.acquire(canWaitForLaunch: false) }
        gate.resume(protectedData: true)
        denied { try gate.check(original) }
        denied { try gate.authorize(pending) }
        denied { try gate.check(approved) }
        _ = try gate.acquire(canWaitForLaunch: false)

        // A quick return permits the already-approved operation to finish. It never extends its first deadline.
        let secondPending = try gate.beginSigning()
        let second = try gate.authorize(secondPending)
        gate.leaveActive(background: false)
        gate.leaveActive(background: true)
        time = time.advanced(by: .seconds(2))
        gate.resume(protectedData: true)
        try gate.check(second)
        denied { try gate.authorize(secondPending) }
        let fresh = try gate.authorize(gate.beginSigning())
        time = time.advanced(by: .seconds(178))
        denied { try gate.check(second) }
        try gate.check(fresh)

        // If the OS suspends all workers, resume notices the expired interval before reopening for new operations.
        let beforeSleep = try gate.acquire(canWaitForLaunch: false)
        let directPending = try gate.beginSigning()
        gate.leaveActive(background: true)
        denied { try gate.authorize(directPending) }
        try gate.check(fresh)
        time = time.advanced(by: .seconds(181))
        gate.resume(protectedData: true)
        denied { try gate.check(beforeSleep) }
        denied { try gate.check(fresh) }
        let beforeLock = try gate.authorize(gate.beginSigning())
        gate.leaveActive(background: true)
        try gate.check(beforeLock)
        gate.protectedDataUnavailable()
        denied { try gate.check(beforeLock) }
        gate.resume(protectedData: false)
        denied { try gate.acquire(canWaitForLaunch: false) }
        gate.resume(protectedData: true)
        denied { try gate.check(beforeLock) }
        _ = try gate.acquire(canWaitForLaunch: false)
        gate.terminate()
        gate.resume(protectedData: true)
        denied { try gate.acquire(canWaitForLaunch: false) }
        print("Wallet key foreground and signing grace checks passed")
    }
}
