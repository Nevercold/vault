import Foundation

@MainActor
@Observable
final class FillModel {
    enum Kind {
        case password
        case oneTimeCode
    }

    enum Result {
        case password(user: String, password: String)
        case oneTimeCode(String)
        case cancelled
    }

    private(set) var kind = Kind.password
    private(set) var services: [String] = []
    private(set) var isUnlocked = false
    private(set) var isFinished = false
    private(set) var isWorking = false
    private(set) var message: String?
    var search = ""

    @ObservationIgnored var finish: (Result) -> Void = { _ in }
    /// The suggestion the user has picked outside of the extension.
    @ObservationIgnored private var record: String?
    private var items: [VaultItem] = []

    func start(_ kind: Kind, for services: [String], record: String? = nil) {
        self.kind = kind
        self.services = services
        self.record = record
        isFinished = false
        isUnlocked = false
    }

    // MARK: Unlocking

    func unlockWithTouchID() {
        unlock { directory in
            try QuickUnlock.withKey { try readAccountQuick(directory: directory, key: $0) }
        }
    }

    func unlock(password: String) {
        unlock { directory in try readAccount(directory: directory, password: password) }
    }

    private func unlock(_ read: @escaping @Sendable (String) throws -> Snapshot) {
        guard !isWorking else { return }
        isWorking = true
        message = nil
        Task {
            defer { isWorking = false }
            do {
                let directory = Storage.directory
                let snapshot = try await inBackground { try read(directory) }
                show(snapshot.items)
            } catch is CancellationError {
                // The password field is still there.
            } catch {
                message = error.userMessage
            }
        }
    }

    private func show(_ all: [VaultItem]) {
        // Cancelled while it was unlocking.
        guard !isFinished else { return }
        let field = kind == .password ? "password" : "totp"
        items = all
            .filter { $0.deletedAt == nil && $0.itemKind == .login && $0.text(field) != nil }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
        if let record, let item = items.first(where: { AutoFillIdentity.recordIdentifier(of: $0) == record }) {
            fill(item)
        } else {
            isUnlocked = true
        }
    }

    // MARK: Choosing

    var matching: [VaultItem] {
        items.filter { belongsHere($0) && $0.matches(search) }
    }

    /// Logins of other websites are only shown to someone who looks for them.
    var others: [VaultItem] {
        guard !search.isEmpty else { return [] }
        return items.filter { !belongsHere($0) && $0.matches(search) }
    }

    private func belongsHere(_ item: VaultItem) -> Bool {
        item.fields.contains { field in
            guard case .url(let url, let rule) = field.value else { return false }
            return services.contains { urlMatches(url: url, rule: rule, target: $0) }
        }
    }

    func fill(_ item: VaultItem) {
        switch kind {
        case .password:
            end(.password(user: item.text("username") ?? "", password: item.text("password") ?? ""))
        case .oneTimeCode:
            do {
                let now = UInt64(Date.now.timeIntervalSince1970)
                end(.oneTimeCode(try oneTimeCode(settings: item.text("totp") ?? "", unixSeconds: now).code))
            } catch {
                isUnlocked = true
                message = error.userMessage
            }
        }
    }

    func cancel() {
        end(.cancelled)
    }

    /// The system may keep the process for a while, so the items are removed.
    /// Going back to the unlock view would ask for Touch ID again.
    private func end(_ result: Result) {
        guard !isFinished else { return }
        isFinished = true
        items = []
        finish(result)
    }
}
