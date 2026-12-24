#if os(iOS)
    import UIKit
    import UserNotifications

    /// Notifications have no contents. They only say that something in the app
    /// needs attention, because the server does not know more.
    @MainActor
    enum Notifications {
        enum Failure: Error {
            case notAllowed
            case notRegistered
        }

        /// Relay of the publisher of this app. The server can't choose another
        /// one, because it would learn the address of the device.
        nonisolated static let relay: String? = {
            let host = Bundle.main.object(forInfoDictionaryKey: "VaultPushRelay") as? String
            guard let host, !host.isEmpty else { return nil }
            #if DEBUG
                if host.hasPrefix("127.0.0.1:") { return "http://\(host)" }
            #endif
            return "https://\(host)"
        }()

        private static let key = "notifications"
        private static var waiting: [CheckedContinuation<Data, any Error>] = []

        static var isEnabled: Bool { UserDefaults.standard.bool(forKey: key) }

        static func enable(in model: AppModel) async throws {
            let center = UNUserNotificationCenter.current()
            guard try await center.requestAuthorization(options: [.alert, .sound]) else {
                throw Failure.notAllowed
            }
            let token = try await register()
            try await enable(token, in: model)
            UserDefaults.standard.set(true, forKey: key)
        }

        static func disable(in model: AppModel) async throws {
            try await model.perform { try $0.disableNotifications() }
            forget()
        }

        /// The address of a device can change. If this fails, the next unlock
        /// tries it again.
        static func refresh(in model: AppModel) {
            guard isEnabled else { return }
            Task {
                guard let token = try? await register() else { return }
                try? await enable(token, in: model)
            }
        }

        private static func enable(_ token: Data, in model: AppModel) async throws {
            guard let relay else { throw Failure.notRegistered }
            try await model.perform {
                try $0.enableNotifications(relay: relay, token: token, sandbox: isSandbox)
            }
        }

        static func forget() {
            guard isEnabled else { return }
            UserDefaults.standard.removeObject(forKey: key)
            UIApplication.shared.unregisterForRemoteNotifications()
        }

        private static func register() async throws -> Data {
            try await withCheckedThrowingContinuation { continuation in
                waiting.append(continuation)
                UIApplication.shared.registerForRemoteNotifications()
            }
        }

        fileprivate static func finish(_ result: Result<Data, any Error>) {
            let continuations = waiting
            waiting = []
            continuations.forEach { $0.resume(with: result) }
        }

        /// Apps that Xcode installs are registered at another server of Apple.
        private nonisolated static var isSandbox: Bool {
            #if DEBUG
                true
            #else
                false
            #endif
        }
    }

    final class AppDelegate: NSObject, UIApplicationDelegate {
        func application(
            _: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data
        ) {
            Notifications.finish(.success(token))
        }

        func application(
            _: UIApplication, didFailToRegisterForRemoteNotificationsWithError _: any Error
        ) {
            Notifications.finish(.failure(Notifications.Failure.notRegistered))
        }
    }

    extension Notifications.Failure: LocalizedError {
        var errorDescription: String? {
            switch self {
            case .notAllowed: String(localized: "Allow notifications for Vault in the system settings first.")
            case .notRegistered: String(localized: "This device can’t receive notifications.")
            }
        }
    }
#endif
