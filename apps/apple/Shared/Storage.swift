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

    /// The Secret Key is in these files, so they stay out of backups of the
    /// device and can't be read while it is locked.
    static func prepare() {
        var url = URL(filePath: directory, directoryHint: .isDirectory)
        let files = FileManager.default
        try? files.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        #if os(iOS)
            // New files take over the protection of their directory.
            for path in [directory, directory + "/blobs", directory + "/pending", directory + "/account.json"] {
                try? files.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: path)
            }
        #endif
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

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
