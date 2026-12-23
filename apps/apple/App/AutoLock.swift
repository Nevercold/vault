import AppKit

/// Locks when the Mac is locked, sleeps, switches users or is not used.
@MainActor
final class AutoLock {
    static let minutesKey = "lockAfterMinutes"
    static let defaultMinutes = 5

    private let lock: @MainActor () -> Void
    private var timer: Timer?

    init(lock: @escaping @MainActor () -> Void) {
        self.lock = lock
        UserDefaults.standard.register(defaults: [Self.minutesKey: Self.defaultMinutes])

        let workspace = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification,
        ] {
            workspace.addObserver(self, selector: #selector(lockNow), name: name, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(lockNow),
            name: Notification.Name("com.apple.screenIsLocked"),
            object: nil
        )
        timer = .scheduledTimer(
            timeInterval: 10, target: self, selector: #selector(checkIdleTime), userInfo: nil, repeats: true
        )
    }

    @objc private func lockNow() {
        lock()
    }

    @objc private func checkIdleTime() {
        let limit = UserDefaults.standard.integer(forKey: Self.minutesKey)
        guard limit > 0, let anyEvent = CGEventType(rawValue: ~0) else { return }
        let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyEvent)
        if idle >= Double(limit * 60) { lock() }
    }
}
