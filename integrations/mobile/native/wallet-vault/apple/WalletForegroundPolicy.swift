import Foundation

/// State is shared by every v3 key consumer, including receive views that open before the runtime module.
final class WalletForegroundPolicy: @unchecked Sendable {
    typealias Instant = ContinuousClock.Instant
    struct Lease: Sendable { fileprivate let generation: UInt64 }
    struct Pending: Sendable { fileprivate let lease: Lease; fileprivate let backgroundCount: UInt64 }
    struct Approval: Sendable {
        fileprivate let lease: Lease
        fileprivate let interval: ForegroundInterval
    }
    // Protected by the owning policy's condition, including checks on the signing worker.
    fileprivate final class ForegroundInterval: @unchecked Sendable { var deadline: Instant? }
    private enum Phase { case initializing, launching, active, away(Instant), closed, terminated }
    private let condition = NSCondition()
    private let now: () -> Instant
    private var phase = Phase.initializing
    private var generation: UInt64 = 0
    private var backgroundCount: UInt64 = 0
    private var interval = ForegroundInterval()

    init(now: @escaping () -> Instant = { ContinuousClock().now }) { self.now = now }

    func initialize(active: Bool, background: Bool, protectedData: Bool) {
        condition.lock(); defer { condition.unlock() }
        guard case .initializing = phase else { return }
        if background { phase = .closed }
        else if active && protectedData { phase = .active }
        else { phase = .launching }
        condition.broadcast()
    }

    func resume(protectedData: Bool) {
        condition.lock(); defer { condition.unlock() }
        if case .terminated = phase { return }
        expireIfNeeded()
        if protectedData {
            if case .active = phase { return }
            interval = ForegroundInterval()
            phase = .active
        } else { close() }
        condition.broadcast()
    }

    func leaveActive(background: Bool) {
        condition.lock(); defer { condition.unlock() }
        expireIfNeeded()
        if background { backgroundCount &+= 1 }
        switch phase {
        case .active:
            let deadline = now().advanced(by: .seconds(180))
            phase = .away(deadline)
            interval.deadline = deadline
        case .launching, .initializing:
            if background { close() }
        default: break
        }
        condition.broadcast()
    }

    func protectedDataUnavailable() {
        condition.lock(); defer { condition.unlock() }
        if case .terminated = phase { return }
        close()
        condition.broadcast()
    }

    func terminate() {
        condition.lock(); defer { condition.unlock() }
        close()
        phase = .terminated
        condition.broadcast()
    }

    /// A cold inactive launch waits for the real foreground event on a worker. Headless/background startup refuses access.
    func acquire(canWaitForLaunch: Bool, bootstrap: Bool = false) throws -> Lease {
        condition.lock(); defer { condition.unlock() }
        expireIfNeeded()
        while canWaitForLaunch && (starting || (bootstrap && isClosed)) {
            condition.wait()
            expireIfNeeded()
        }
        try requireOpen()
        return Lease(generation: generation)
    }

    func check(_ lease: Lease) throws {
        condition.lock(); defer { condition.unlock() }
        try requireOpen()
        guard lease.generation == generation else { throw CocoaError(.userCancelled) }
    }

    /// Keychain, disk and Rust calls may block or span suspension. Recheck the original lease
    /// before returning their value, without holding the lifecycle lock during I/O.
    func withLease<T>(_ lease: Lease, _ step: () throws -> T) throws -> T {
        try check(lease)
        let result = try step()
        try check(lease)
        return result
    }

    /// Retry an interrupted, journaled migration after key access is restored. A storage failure
    /// while the original lease is still valid must reach the caller, including on the first launch.
    func bootstrap<T>(canWait: Bool, _ migrate: (Lease) throws -> T) throws -> T {
        while true {
            let lease = try acquire(canWaitForLaunch: canWait, bootstrap: true)
            do {
                let result = try migrate(lease)
                try check(lease)
                return result
            } catch {
                if !canWait || (try? check(lease)) != nil { throw error }
            }
        }
    }

    func beginSigning() throws -> Pending {
        condition.lock(); defer { condition.unlock() }
        guard case .active = phase else { throw CocoaError(.userCancelled) }
        return Pending(lease: Lease(generation: generation), backgroundCount: backgroundCount)
    }

    func checkPending(_ pending: Pending) throws {
        condition.lock(); defer { condition.unlock() }
        try requirePending(pending)
    }

    func authorize(_ pending: Pending) throws -> Approval {
        condition.lock(); defer { condition.unlock() }
        try requirePending(pending)
        return Approval(lease: pending.lease, interval: interval)
    }

    func check(_ approval: Approval) throws {
        condition.lock(); defer { condition.unlock() }
        try requireOpen()
        guard approval.lease.generation == generation,
              approval.interval.deadline.map({ now() < $0 }) ?? true else { throw CocoaError(.userCancelled) }
    }

    private var starting: Bool {
        switch phase { case .initializing, .launching: return true; default: return false }
    }
    private var isClosed: Bool {
        if case .closed = phase { return true }
        return false
    }
    private func requirePending(_ pending: Pending) throws {
        try requireOpen()
        guard pending.backgroundCount == backgroundCount, pending.lease.generation == generation else {
            throw CocoaError(.userCancelled)
        }
    }
    private func requireOpen() throws {
        expireIfNeeded()
        switch phase { case .active, .away: return; default: throw CocoaError(.fileReadNoPermission) }
    }
    private func expireIfNeeded() {
        if case let .away(deadline) = phase, now() >= deadline { close() }
    }
    private func close() {
        generation &+= 1
        backgroundCount &+= 1
        phase = .closed
    }
}
