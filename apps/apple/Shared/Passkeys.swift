import Foundation

/// A passkey without its private key, which never leaves the core library.
struct Passkey: Identifiable, Hashable {
    let id: Data
    let relyingParty: String
    let userName: String
    let userHandle: Data
    var created: Date?
}

extension Field {
    var passkey: Passkey? {
        guard case .passkey(let id, let relyingParty, let userName, let userHandle, let createdAt) = value else {
            return nil
        }
        return Passkey(
            id: id, relyingParty: relyingParty, userName: userName, userHandle: userHandle,
            created: createdAt == 0 ? nil : Date(timeIntervalSince1970: Double(createdAt) / 1000)
        )
    }
}

extension VaultItem {
    var passkeys: [Passkey] { fields.compactMap(\.passkey) }
}

/// Tells the app that the AutoFill extension has saved a passkey. It contains
/// no data. Without it the app would notice with its next sync. On iPhone and
/// iPad it syncs anyway when the user comes back to it.
enum PasskeyNotification {
    private static let name = Notification.Name("digital.wltr.vault.passkey-created")

    static func post() {
        #if os(macOS)
            DistributedNotificationCenter.default()
                .postNotificationName(name, object: nil, deliverImmediately: true)
        #endif
    }

    static func observe(_ action: @escaping @MainActor () -> Void) {
        #if os(macOS)
            DistributedNotificationCenter.default().addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated(action)
            }
        #endif
    }
}
