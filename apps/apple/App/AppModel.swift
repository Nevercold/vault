import SwiftUI

enum Place: Hashable {
    case all
    case kind(ItemKind)
    case vault(String)
    case tag(String)
    case deleted
}

extension Snapshot {
    static let empty = Snapshot(
        fingerprint: "", passwordKind: .master, isManaged: false, emergencyContacts: [], emergencyOffers: [],
        vaults: [], organizations: [], pendingOrganizations: [], items: [], contacts: [], devices: [])
}

extension SyncReport {
    static let empty = SyncReport(invitations: [], changedContacts: [], problems: [])
}

extension VaultItem {
    func isIn(_ place: Place) -> Bool {
        guard deletedAt == nil else { return place == .deleted }
        return switch place {
        case .all: true
        case .kind(let kind): itemKind == kind
        case .vault(let id): vaultId == id
        case .tag(let tag): tags.contains(tag)
        case .deleted: false
        }
    }
}

enum Sheet: Identifiable {
    case editor(ItemDraft)
    case newVault
    case renameVault(Vault)
    case members(Vault)
    case addContact
    case compare(Contact)
    case export
    case reconnect
    case codeSetup(CodeSetup)
    case joinOrganization(String)
    case settings(SettingsTab?)

    var id: String {
        switch self {
        case .codeSetup: "codeSetup"
        case .joinOrganization: "joinOrganization"
        case .settings: "settings"
        case .editor: "editor"
        case .newVault: "newVault"
        case .renameVault: "renameVault"
        case .members: "members"
        case .addContact: "addContact"
        case .compare: "compare"
        case .export: "export"
        case .reconnect: "reconnect"
        }
    }
}

@MainActor
@Observable
final class AppModel {
    enum Phase {
        case welcome
        case locked
        case unlocked(Session)
    }

    enum SyncState: Equatable {
        case idle
        case syncing
        case offline
        case signedOut
        case failed(String)
    }

    private(set) var phase: Phase
    private(set) var snapshot = Snapshot.empty
    private(set) var syncState = SyncState.idle
    private(set) var report = SyncReport.empty

    var place: Place? = .all
    var selection: String?
    var search = ""
    var sheet: Sheet?
    var isImporting = false
    var vaultToDelete: Vault?
    var vaultToForget: Vault?
    var errorMessage: String?

    /// Waits until the account is unlocked and no other sheet is open.
    @ObservationIgnored var linkedSheet: Sheet?
    @ObservationIgnored var undoManager: UndoManager?
    @ObservationIgnored private var syncTask: Task<Void, Never>?
    @ObservationIgnored private var watchTask: Task<Void, Never>?
    @ObservationIgnored private var autoLock: AutoLock?

    /// Touch ID is only asked for without a click when the app starts, and not
    /// right after the user has locked it. On iPhone and iPad it is also asked
    /// for when the app has locked itself.
    @ObservationIgnored private(set) var wasLocked = false

    let directory = Storage.directory

    init() {
        Storage.prepare()
        let exists = (try? accountExists(directory: directory)) ?? false
        phase = exists ? .locked : .welcome
        autoLock = AutoLock { [weak self] in self?.lock() }
        PasskeyNotification.observe { [weak self] in self?.sync() }
        #if os(macOS)
            NotificationCenter.default.addObserver(
                forName: NSApplication.willTerminateNotification, object: nil, queue: .main
            ) { _ in
                MainActor.assumeIsolated { Clipboard.clear() }
            }
        #endif
        #if os(iOS)
            Self.removePreviews()
            NotificationCenter.default.addObserver(
                forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.sync() }
            }
        #endif
    }

    var session: Session? {
        if case .unlocked(let session) = phase { session } else { nil }
    }

    var isUnlocked: Bool { session != nil }

    // MARK: Session

    func open(_ session: Session) {
        snapshot = session.snapshot()
        phase = .unlocked(session)
        place = .all
        syncState = .idle
        updateSuggestions()
        showLinkedSheet()
        #if os(iOS)
            Notifications.refresh(in: self)
        #endif
    }

    /// Opens an invitation, or a link for setting up one-time codes.
    func open(_ url: URL) {
        if url.scheme?.lowercased() == "vault-invite" {
            linkedSheet = .joinOrganization(url.absoluteString)
        } else if let setup = CodeSetup(url) {
            linkedSheet = .codeSetup(setup)
        } else {
            errorMessage = String(localized: "This link can’t be used here.")
            return
        }
        showLinkedSheet()
    }

    func showLinkedSheet() {
        guard isUnlocked, sheet == nil, let linkedSheet else { return }
        self.linkedSheet = nil
        sheet = linkedSheet
    }

    func unlock(password: String) async throws {
        // A sync that was running when the account was locked still uses the files.
        await syncTask?.value
        let directory = directory
        let session = try await inBackground {
            let session = try Session.unlock(directory: directory, password: password)
            QuickUnlock.passwordWasUsed(in: session)
            return session
        }
        open(session)
        sync(password: password)
    }

    func unlockWithTouchID() async throws {
        #if os(macOS)
            let approval: QuickUnlock.Approval? = nil
        #else
            let approval = try await QuickUnlock.approve()
        #endif
        await syncTask?.value
        let directory = directory
        let session = try await inBackground {
            try QuickUnlock.withKey(approval) { try Session.unlockQuick(directory: directory, key: $0) }
        }
        open(session)
        sync()
    }

    func updateSuggestions() {
        let items = snapshot.items
        Task { await AutoFillIdentity.update(with: items) }
    }

    func lock(byUser: Bool = false) {
        guard isUnlocked else { return }
        #if os(macOS)
            wasLocked = true
            Clipboard.clear()
        #else
            wasLocked = byUser
        #endif
        watchTask?.cancel()
        phase = .locked
        snapshot = .empty
        report = .empty
        selection = nil
        search = ""
        sheet = nil
        linkedSheet = nil
        vaultToDelete = nil
        vaultToForget = nil
        errorMessage = nil
        #if os(iOS)
            Self.removePreviews()
        #endif
        undoManager?.removeAllActions()
    }

    func removeFromDevice() async throws {
        guard let session else { return }
        watchTask?.cancel()
        await syncTask?.value
        try await inBackground { try session.removeFromDevice() }
        forgetAccount()
        lock()
        phase = .welcome
    }

    /// Deletes the account from the server as well.
    func deleteAccount(password: String) async throws {
        guard let session else { return }
        watchTask?.cancel()
        await syncTask?.value
        do {
            try await inBackground { try session.deleteAccount(password: password) }
        } catch {
            sync()
            throw error
        }
        forgetAccount()
        lock()
        phase = .welcome
    }

    /// For a forgotten password. The recovery key works on the welcome screen.
    func removeLockedAccount() async throws {
        guard case .locked = phase else { return }
        await syncTask?.value
        let directory = directory
        try await inBackground { try removeAccount(directory: directory) }
        forgetAccount()
        phase = .welcome
    }

    private func forgetAccount() {
        QuickUnlock.disable()
        AutoFillIdentity.removeAll()
        #if os(iOS)
            Notifications.forget()
        #endif
    }

    /// Changes something and shows the result.
    func perform<T: Sendable>(_ work: @escaping @Sendable (Session) throws -> T) async throws -> T {
        guard let session else { throw CancellationError() }
        defer { refresh(session) }
        return try await inBackground { try work(session) }
    }

    private func refresh(_ session: Session) {
        if self.session === session {
            snapshot = session.snapshot()
            updateSuggestions()
        }
    }

    /// Like `perform`, for actions without a form that could show the error.
    private func performAndSync(_ work: @escaping @Sendable (Session) throws -> Void) {
        Task {
            do {
                try await perform(work)
                sync()
            } catch {
                errorMessage = error.userMessage
            }
        }
    }

    // MARK: Sync

    /// For lists that are pulled down.
    func syncAndWait() async {
        sync()
        await syncTask?.value
    }

    /// With a password, an expired session is renewed.
    func sync(password: String? = nil) {
        guard let session else { return }
        let running = syncTask
        syncTask = Task {
            await running?.value
            guard self.session === session else { return }
            syncState = .syncing
            let state: SyncState
            do {
                report = try await inBackground {
                    do {
                        return try session.sync()
                    } catch VaultError.SignedOut where password != nil {
                        try session.reconnect(password: password ?? "", secretKey: nil)
                        QuickUnlock.passwordWasUsed(in: session)
                        return try session.sync()
                    }
                }
                state = .idle
            } catch VaultError.Offline {
                state = .offline
            } catch VaultError.SignedOut, VaultError.WrongPassword {
                state = .signedOut
            } catch {
                state = .failed(error.userMessage)
            }
            guard self.session === session else {
                report = .empty
                return
            }
            syncState = state
            refresh(session)
            watch(session)
        }
    }

    private func watch(_ session: Session) {
        watchTask?.cancel()
        let state = syncState
        guard state != .signedOut else { return }
        let watcher = state == .idle ? session.watcher() : nil
        watchTask = Task { [weak self] in
            if let watcher {
                while !Task.isCancelled {
                    guard let changed = try? await inBackground({ try watcher.wait() }) else {
                        try? await Task.sleep(for: .seconds(30))
                        break
                    }
                    if changed { break }
                }
            } else {
                try? await Task.sleep(for: .seconds(30))
            }
            if !Task.isCancelled { self?.sync() }
        }
    }

    // MARK: Items

    /// Nothing is selected when the item is not in the list, for example after deleting it.
    var selectedItem: VaultItem? {
        visibleItems.first { $0.id == selection }
    }

    var visibleItems: [VaultItem] {
        let place = place ?? .all
        return snapshot.items
            .filter { $0.isIn(place) && $0.matches(search) }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    var tags: [String] {
        let tags = snapshot.items.filter { $0.deletedAt == nil }.flatMap(\.tags)
        return Set(tags).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    func vault(_ id: String) -> Vault? {
        snapshot.vaults.first { $0.id == id }
    }

    /// Without an organization, the vaults of the user and those that others
    /// have shared.
    func vaults(of organization: Organization?) -> [Vault] {
        let known = Set(snapshot.organizations.map(\.id))
        return snapshot.vaults.filter { vault in
            let id = vault.organizationId.flatMap { known.contains($0) ? $0 : nil }
            return id == organization?.id
        }
    }

    /// The vault that is selected in the sidebar.
    var openVault: Vault? {
        if case .vault(let id) = place { vault(id) } else { nil }
    }

    var writableVaults: [Vault] {
        snapshot.vaults.filter { $0.role != .read }
    }

    var canCreate: Bool { !writableVaults.isEmpty }

    func canEdit(_ item: VaultItem) -> Bool {
        item.deletedAt == nil && vault(item.vaultId).map { $0.role != .read } == true
    }

    var canEditSelection: Bool { selectedItem.map(canEdit) ?? false }

    /// New items go into the vault that is open, otherwise into the private one.
    var vaultForNewItems: String {
        if case .vault(let id) = place, writableVaults.contains(where: { $0.id == id }) {
            return id
        }
        return (writableVaults.first(where: \.isHome) ?? writableVaults.first)?.id ?? ""
    }

    func newItem(_ kind: ItemKind) {
        sheet = .editor(ItemDraft(kind: kind, vaultId: vaultForNewItems))
    }

    func editSelectedItem() {
        if let item = selectedItem, canEdit(item) {
            sheet = .editor(ItemDraft(item))
        }
    }

    func save(_ draft: ItemDraft) async throws {
        let (fields, removed) = draft.changes
        let id = try await perform {
            try $0.saveItem(vaultId: draft.vaultId, id: draft.id, fields: fields, removed: removed)
        }
        if !visibleItems.contains(where: { $0.id == id }) {
            place = .all
            search = ""
        }
        selection = id
        sync()
    }

    /// Deleting is not confirmed, because it can be undone.
    func delete(_ item: VaultItem) {
        performAndSync { try $0.deleteItem(vaultId: item.vaultId, id: item.id) }
        undoManager?.registerUndo(withTarget: self) { model in
            MainActor.assumeIsolated { model.restore(item) }
        }
        undoManager?.setActionName(String(localized: "Delete Item"))
    }

    func restore(_ item: VaultItem) {
        performAndSync { try $0.restoreItem(vaultId: item.vaultId, id: item.id) }
    }

    func deleteSelectedItem() {
        if let item = selectedItem, canEdit(item) { delete(item) }
    }

    func restoreSelectedItem() {
        if let item = selectedItem, item.deletedAt != nil { restore(item) }
    }

    func copy(_ field: String) {
        if let text = selectedItem?.text(field) { Clipboard.copy(text) }
    }

    func copyCode() {
        guard let settings = selectedItem?.text("totp") else { return }
        let now = UInt64(Date.now.timeIntervalSince1970)
        if let code = try? oneTimeCode(settings: settings, unixSeconds: now) {
            Clipboard.copy(code.code)
        }
    }

    // MARK: Vaults

    func delete(_ vault: Vault) {
        if place == .vault(vault.id) { place = .all }
        performAndSync { try $0.deleteVault(id: vault.id) }
    }

    /// Removes the copy of a vault that is not on the server anymore.
    func forget(_ vault: Vault) {
        if place == .vault(vault.id) { place = .all }
        performAndSync { try $0.forgetVault(id: vault.id) }
    }
}
