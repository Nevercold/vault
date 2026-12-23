import Foundation

/// A website asks to sign in with a passkey.
struct PasskeyRequest {
    let relyingParty: String
    let clientDataHash: Data
    /// Passkeys the website accepts. Empty if it accepts all.
    var allowed: [Data] = []
    /// The suggestion the user has picked outside of the extension.
    var chosen: Data?
}

/// A website asks for a new passkey.
struct PasskeyRegistrationRequest {
    let relyingParty: String
    let userName: String
    let userHandle: Data
    let clientDataHash: Data
    /// Passkeys the website already knows for this user.
    let excluded: [Data]
}

/// A login the user has entered on a website or in an app.
struct EnteredLogin {
    let title: String
    /// Empty for apps without a website.
    let url: String
    let userName: String
    let password: String
}

/// Where something new is saved.
enum SaveTarget: Hashable {
    case newItem(vault: String)
    case item(vault: String, id: String)

    init(_ item: VaultItem) {
        self = .item(vault: item.vaultId, id: item.id)
    }

    var vaultId: String {
        switch self {
        case .newItem(let vault), .item(let vault, _): vault
        }
    }

    var itemId: String? {
        if case .item(_, let id) = self { id } else { nil }
    }
}

@MainActor
@Observable
final class FillModel {
    enum Kind {
        case password
        case oneTimeCode
        case passkey(PasskeyRequest)
        case registration(PasskeyRegistrationRequest)
        case saving(EnteredLogin)
    }

    enum Result {
        case password(user: String, password: String)
        case oneTimeCode(String)
        case passkey(PasskeyRequest, id: Data, PasskeyAssertion)
        case registration(PasskeyRegistrationRequest, PasskeyRegistration)
        case saved
        case alreadyRegistered
        case cancelled
    }

    private(set) var kind = Kind.password
    private(set) var services: [String] = []
    private(set) var isUnlocked = false
    private(set) var isFinished = false
    private(set) var isWorking = false
    private(set) var message: String?
    var search = ""
    /// iOS refuses to ask for Face ID before the view is on the screen.
    var isVisible = false

    @ObservationIgnored var finish: (Result) -> Void = { _ in }
    /// The suggestion the user has picked outside of the extension.
    @ObservationIgnored private var record: String?
    @ObservationIgnored private var reader: Reader?
    private var items: [VaultItem] = []
    /// The private vault comes first.
    private(set) var writableVaults: [Vault] = []

    func start(_ kind: Kind, for services: [String], record: String? = nil) {
        self.kind = kind
        self.services = services
        self.record = record
        isFinished = false
        isUnlocked = false
    }

    // MARK: Unlocking

    func unlockWithTouchID() {
        #if os(macOS)
            unlock { directory in
                try QuickUnlock.withKey { try Reader.unlockQuick(directory: directory, key: $0) }
            }
        #else
            unlock(preparing: {
                let approval = try await QuickUnlock.approve()
                return { directory in
                    try QuickUnlock.withKey(approval) { try Reader.unlockQuick(directory: directory, key: $0) }
                }
            })
        #endif
    }

    func unlock(password: String) {
        unlock { directory in try Reader.unlock(directory: directory, password: password) }
    }

    private typealias Read = @Sendable (String) throws -> Reader

    private func unlock(_ read: @escaping Read) {
        unlock(preparing: { read })
    }

    private func unlock(preparing prepare: @escaping () async throws -> Read) {
        work {
            let read = try await prepare()
            let directory = Storage.directory
            let (reader, snapshot) = try await inBackground {
                let reader = try read(directory)
                return (reader, reader.snapshot())
            }
            // Cancelled while it was unlocking.
            guard !self.isFinished else { return }
            self.reader = reader
            try await self.show(snapshot)
        }
    }

    private func work(_ action: @escaping () async throws -> Void) {
        guard !isWorking else { return }
        isWorking = true
        message = nil
        Task {
            defer { isWorking = false }
            do {
                try await action()
            } catch is CancellationError {
                // The password field is still there.
            } catch {
                message = error.userMessage
            }
        }
    }

    private func show(_ snapshot: Snapshot) async throws {
        let writable = snapshot.vaults.filter { $0.role != .read && $0.isAvailable }
        writableVaults = writable.filter(\.isHome) + writable.filter { !$0.isHome }
        items = snapshot.items
            .filter { $0.deletedAt == nil }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
        switch kind {
        case .password, .oneTimeCode:
            if let record, let item = logins.first(where: { AutoFillIdentity.recordIdentifier(of: $0) == record }) {
                fill(item)
                return
            }
        case .passkey(let request):
            if let chosen = request.chosen {
                isUnlocked = true
                try await sign(request, with: chosen)
                return
            }
        case .registration(let request):
            let known = items.flatMap(\.passkeys).filter { $0.relyingParty == request.relyingParty }
            if known.contains(where: { request.excluded.contains($0.id) }) {
                end(.alreadyRegistered)
                return
            }
        case .saving(let login):
            let isKnown = logins.contains {
                belongsHere($0) && $0.text("password") == login.password
                    && (login.userName.isEmpty || $0.text("username") == login.userName)
            }
            if isKnown {
                end(.saved)
                return
            }
        }
        isUnlocked = true
    }

    // MARK: Logins

    private var logins: [VaultItem] {
        let field = if case .oneTimeCode = kind { "totp" } else { "password" }
        return items.filter { $0.itemKind == .login && $0.text(field) != nil }
    }

    var matching: [VaultItem] {
        logins.filter { belongsHere($0) && $0.matches(search) }
    }

    /// Logins of other websites are only shown to someone who looks for them.
    var others: [VaultItem] {
        guard !search.isEmpty else { return [] }
        return logins.filter { !belongsHere($0) && $0.matches(search) }
    }

    private func belongsHere(_ item: VaultItem) -> Bool {
        item.fields.contains { field in
            guard case .url(let url, let rule) = field.value else { return false }
            return services.contains { urlMatches(url: url, rule: rule, target: $0) }
        }
    }

    func fill(_ item: VaultItem) {
        if case .oneTimeCode = kind {
            do {
                let now = UInt64(Date.now.timeIntervalSince1970)
                end(.oneTimeCode(try oneTimeCode(settings: item.text("totp") ?? "", unixSeconds: now).code))
            } catch {
                isUnlocked = true
                message = error.userMessage
            }
        } else {
            end(.password(user: item.text("username") ?? "", password: item.text("password") ?? ""))
        }
    }

    // MARK: Passkeys

    /// Passkeys the website accepts, with the items they are in.
    var passkeys: [(passkey: Passkey, item: VaultItem)] {
        guard case .passkey(let request) = kind else { return [] }
        return items.filter { $0.matches(search) }.flatMap { item in
            item.passkeys
                .filter { $0.relyingParty == request.relyingParty }
                .filter { request.allowed.isEmpty || request.allowed.contains($0.id) }
                .map { ($0, item) }
        }
    }

    func use(_ passkey: Passkey) {
        guard case .passkey(let request) = kind else { return }
        work { try await self.sign(request, with: passkey.id) }
    }

    private func sign(_ request: PasskeyRequest, with id: Data) async throws {
        guard let reader else { return }
        let assertion = try await inBackground {
            try reader.usePasskey(
                credentialId: id, rpId: request.relyingParty, clientDataHash: request.clientDataHash
            )
        }
        end(.passkey(request, id: id, assertion))
    }

    var writableLogins: [VaultItem] {
        items.filter { item in
            item.itemKind == .login && writableVaults.contains { $0.id == item.vaultId }
        }
    }

    /// Logins of the website a new passkey can be added to.
    var loginsForNewPasskey: [VaultItem] {
        guard case .registration(let request) = kind else { return [] }
        return writableLogins.filter { item in
            item.urls.contains { Self.isPart($0, of: request.relyingParty) }
        }
    }

    /// Whether there is a passkey for the same user, which stays valid.
    var hasPasskeyForUser: Bool {
        guard case .registration(let request) = kind else { return false }
        return items.flatMap(\.passkeys).contains {
            $0.relyingParty == request.relyingParty && $0.userHandle == request.userHandle
        }
    }

    /// A passkey for example.org also works on login.example.org.
    private static func isPart(_ url: String, of relyingParty: String) -> Bool {
        let host = URL(string: url.contains("://") ? url : "https://\(url)")?.host()?.lowercased()
        return host == relyingParty || host?.hasSuffix(".\(relyingParty)") == true
    }

    func createPasskey(in target: SaveTarget) {
        guard case .registration(let request) = kind, let reader else { return }
        work {
            let passkey = try await inBackground {
                try reader.createPasskey(
                    rpId: request.relyingParty, userName: request.userName, userHandle: request.userHandle,
                    vaultId: target.vaultId, itemId: target.itemId
                )
            }
            await AutoFillIdentity.add(
                Passkey(
                    id: passkey.credentialId, relyingParty: request.relyingParty,
                    userName: request.userName, userHandle: request.userHandle
                )
            )
            PasskeyNotification.post()
            self.end(.registration(request, passkey))
        }
    }

    // MARK: New passwords

    /// Logins of the website the password may be a new one for.
    var loginsForNewPassword: [VaultItem] {
        guard case .saving(let login) = kind else { return [] }
        return writableLogins.filter { item in
            guard belongsHere(item) else { return false }
            let user = item.text("username") ?? ""
            return user.isEmpty || login.userName.isEmpty
                || user.caseInsensitiveCompare(login.userName) == .orderedSame
        }
    }

    func save(_ login: EnteredLogin, in target: SaveTarget) {
        guard let reader else { return }
        work {
            let snapshot = try await inBackground {
                try reader.saveLogin(
                    title: login.title, url: login.url, userName: login.userName, password: login.password,
                    vaultId: target.vaultId, itemId: target.itemId
                )
                return reader.snapshot()
            }
            await AutoFillIdentity.update(with: snapshot.items)
            self.end(.saved)
        }
    }

    // MARK: End

    func cancel() {
        end(.cancelled)
    }

    /// The system may keep the process for a while, so the items are removed.
    /// Going back to the unlock view would ask for Touch ID again.
    private func end(_ result: Result) {
        guard !isFinished else { return }
        isFinished = true
        items = []
        reader = nil
        finish(result)
    }
}
