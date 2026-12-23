import SwiftUI

#if os(macOS)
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
#else
    /// Locks when the device is locked, or when the app was in the background for
    /// some time. Also hides the app in the app switcher.
    @MainActor
    final class AutoLock {
        static let minutesKey = "lockAfterMinutes"
        static let defaultMinutes = 1

        private let lock: @MainActor () -> Void
        private var leftAt: ContinuousClock.Instant?
        private var backgroundTask = UIBackgroundTaskIdentifier.invalid
        private var covers: [UIWindow] = []

        init(lock: @escaping @MainActor () -> Void) {
            self.lock = lock
            UserDefaults.standard.register(defaults: [Self.minutesKey: Self.defaultMinutes])
            for (name, action) in [
                // The app switcher shows the app without sending it to the background.
                (UIApplication.willResignActiveNotification, #selector(showCovers)),
                (UIApplication.didBecomeActiveNotification, #selector(removeCovers)),
                (UIApplication.didEnterBackgroundNotification, #selector(enterBackground)),
                (UIApplication.willEnterForegroundNotification, #selector(enterForeground)),
                (UIApplication.protectedDataWillBecomeUnavailableNotification, #selector(lockNow)),
            ] {
                NotificationCenter.default.addObserver(self, selector: action, name: name, object: nil)
            }
        }

        private var limit: Duration {
            .seconds(60 * UserDefaults.standard.integer(forKey: Self.minutesKey))
        }

        @objc private func lockNow() {
            lock()
            endBackgroundTask()
        }

        @objc private func enterBackground() {
            leftAt = .now
            if limit == .zero {
                lock()
                return
            }
            // The system tells about the lock some seconds later. Without this
            // the app would be suspended by then.
            endBackgroundTask()
            backgroundTask = UIApplication.shared.beginBackgroundTask { [weak self] in
                MainActor.assumeIsolated { self?.endBackgroundTask() }
            }
        }

        @objc private func enterForeground() {
            endBackgroundTask()
            if let leftAt, leftAt.duration(to: .now) >= limit { lock() }
            leftAt = nil
        }

        private func endBackgroundTask() {
            guard backgroundTask != .invalid else { return }
            UIApplication.shared.endBackgroundTask(backgroundTask)
            backgroundTask = .invalid
        }

        /// Windows of their own also cover sheets.
        @objc private func showCovers() {
            covers = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.map { scene in
                let window = UIWindow(windowScene: scene)
                window.windowLevel = .alert + 1
                window.rootViewController = UIHostingController(rootView: Cover())
                window.isHidden = false
                return window
            }
        }

        @objc private func removeCovers() {
            covers = []
        }

        private struct Cover: View {
            var body: some View {
                Image(systemName: "lock.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.background)
                    .accessibilityHidden(true)
            }
        }
    }
#endif
