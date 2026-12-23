import Foundation

/// Where the app and its AutoFill extension keep their data.
enum Storage {
    /// Name of the app group and the keychain group. Builds without a developer
    /// team have neither, and therefore no Touch ID and no AutoFill.
    static let group: String? = {
        let name = Bundle.main.object(forInfoDictionaryKey: "VaultGroup") as? String
        return name.flatMap { $0.isEmpty || $0.hasPrefix(".") ? nil : $0 }
    }()

    static let directory: String = {
        let shared = group.flatMap {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0)?
                .appending(path: "Library/Application Support")
        }
        return (shared ?? .applicationSupportDirectory).appending(path: "Vault").path(percentEncoded: false)
    }()

    static var defaults: UserDefaults {
        group.flatMap { UserDefaults(suiteName: $0) } ?? .standard
    }
}

/// Runs a blocking call of the core library outside the main thread.
func inBackground<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result { try work() })
        }
    }
}
