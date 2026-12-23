import Foundation
import LocalAuthentication
import Security

/// Unlocking with Touch ID or Face ID. The key is in the keychain, which
/// releases it only for the fingers or faces that were enrolled when it was
/// saved.
///
/// The master password is needed again after a restart and after some days.
enum QuickUnlock {
    static let defaultDays = 14

    private static let enabledKey = "quickUnlock"
    private static let daysKey = "passwordIntervalDays"
    private static let passwordDateKey = "passwordDate"
    private static let bootKey = "passwordBoot"

    struct Failure: LocalizedError {
        let status: OSStatus

        var errorDescription: String? {
            if status == errSecItemNotFound {
                String(localized: "Enter your master password to use \(QuickUnlock.name) again.")
            } else {
                SecCopyErrorMessageString(status, nil) as String?
            }
        }
    }

    private static var biometry: LABiometryType {
        let context = LAContext()
        // Fills in the type.
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType
    }

    static var name: String { biometry == .faceID ? "Face ID" : "Touch ID" }

    static var symbol: String { biometry == .faceID ? "faceid" : "touchid" }

    /// The device could do it, but it is not set up or not allowed for the app.
    static var needsSetup: Bool { Storage.group != nil && biometry != .none && !isSupported }

    static var isSupported: Bool {
        Storage.group != nil
            && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    static var isEnabled: Bool { Storage.defaults.bool(forKey: enabledKey) }

    static func enable(in session: Session) throws {
        try save(session.createQuickKey())
        Storage.defaults.set(true, forKey: enabledKey)
    }

    static func disable() {
        deleteKey()
        Storage.defaults.removeObject(forKey: enabledKey)
    }

    /// Starts a new interval and replaces the key, which may be missing or
    /// outdated. Without a new key, only the master password works.
    static func passwordWasUsed(in session: Session) {
        Storage.defaults.set(Date.now, forKey: passwordDateKey)
        Storage.defaults.set(currentBoot, forKey: bootKey)
        if isEnabled, isSupported {
            try? save(session.createQuickKey())
        }
    }

    /// Days after which the master password is needed again.
    static var days: Int {
        get {
            let days = Storage.defaults.integer(forKey: daysKey)
            return (1...30).contains(days) ? days : defaultDays
        }
        set { Storage.defaults.set(newValue, forKey: daysKey) }
    }

    /// Whether Touch ID is enough right now. Deletes a key that is too old.
    static func isAvailable() -> Bool {
        guard isEnabled, isSupported else { return false }
        let defaults = Storage.defaults
        if let boot = currentBoot, defaults.string(forKey: bootKey) == boot,
            let date = defaults.object(forKey: passwordDateKey) as? Date,
            // A date in the future means that the clock was changed.
            (0...Double(days) * 86_400).contains(Date.now.timeIntervalSince(date))
        {
            return hasKey
        }
        deleteKey()
        return false
    }

    /// Changes with every restart of the device.
    private static var currentBoot: String? {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
    }

    // MARK: Keychain

    private static var query: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "digital.wltr.vault.quick-key",
            kSecAttrAccount: "account",
            kSecAttrAccessGroup: Storage.group ?? "",
            kSecUseDataProtectionKeychain: true,
        ]
    }

    static func save(_ key: Data) throws {
        deleteKey()
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
            )
        else {
            throw Failure(status: errSecParam)
        }
        var attributes = query
        attributes[kSecAttrAccessControl] = access
        attributes[kSecValueData] = key
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure(status: status) }
    }

    /// Whether the key is still there, without asking for a finger.
    private static var hasKey: Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var attributes = query
        attributes[kSecUseAuthenticationContext] = context
        let status = SecItemCopyMatching(attributes as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Asks for a finger. Blocks until the user has answered.
    static func withKey<T>(_ use: (Data) throws -> T) throws -> T {
        let key = try loadKey()
        do {
            return try use(key)
        } catch VaultError.WrongPassword {
            // The keys of the account have changed since.
            deleteKey()
            throw Failure(status: errSecItemNotFound)
        }
    }

    private static func loadKey() throws -> Data {
        let context = LAContext()
        context.localizedReason = String(localized: "unlock your passwords")
        // The master password is the alternative, not the one of the device.
        context.localizedFallbackTitle = ""
        var attributes = query
        attributes[kSecUseAuthenticationContext] = context
        attributes[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        if status == errSecUserCanceled { throw CancellationError() }
        guard status == errSecSuccess, let key = result as? Data else { throw Failure(status: status) }
        return key
    }

    static func deleteKey() {
        guard Storage.group != nil else { return }
        SecItemDelete(query as CFDictionary)
    }
}
