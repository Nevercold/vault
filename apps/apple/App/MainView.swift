import SwiftUI
import UniformTypeIdentifiers

struct MainView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.undoManager) private var undoManager
    @State private var encryptedFile: Data?
    @State private var filePassword = ""
    @State private var importedCount: Int?
    @State private var column = NavigationSplitViewColumn.content

    var body: some View {
        @Bindable var model = model
        NavigationSplitView(preferredCompactColumn: $column) {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 180, ideal: 210, max: 300)
        } content: {
            ItemList()
                .navigationSplitViewColumnWidth(min: 220, ideal: 280, max: 420)
        } detail: {
            if let item = model.selectedItem {
                ItemDetail(item: item).id(item.id)
            } else {
                ContentUnavailableView("No Item Selected", systemImage: "key")
            }
        }
        .searchable(text: $model.search, prompt: "Search")
        .onAppear { model.undoManager = undoManager }
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .editor(let draft): ItemEditor(draft: draft)
            case .newVault: VaultNameView(vault: nil)
            case .renameVault(let vault): VaultNameView(vault: vault)
            case .members(let vault): MembersView(vaultId: vault.id)
            case .addContact: AddContactView()
            case .compare(let contact): AddContactView(changed: contact)
            case .export: ExportView()
            case .reconnect: ReconnectView()
            case .codeSetup(let setup): CodeSetupView(setup: setup)
            case .joinOrganization(let link): JoinOrganizationView(link: link)
            case .settings(let tab):
                #if os(iOS)
                    SettingsView(path: tab.map { [$0] } ?? [])
                #else
                    EmptyView()
                #endif
            }
        }
        .onChange(of: model.sheet?.id) { model.showLinkedSheet() }
        .fileImporter(isPresented: $model.isImporting, allowedContentTypes: [.json, .commaSeparatedText, .data]) {
            read($0)
        }
        .alert("Enter the password of this file.", isPresented: hasEncryptedFile) {
            SecureField("Password", text: $filePassword)
                .withoutAutoFill()
            Button("Cancel", role: .cancel) { encryptedFile = nil }
            Button("Import") {
                if let file = encryptedFile { importItems(file, password: filePassword) }
                encryptedFile = nil
                filePassword = ""
            }
        }
        .alert("Imported \(importedCount ?? 0) items", isPresented: hasImported) {
            Button("OK") {}
        } message: {
            Text("The file still contains your passwords. Delete it when you no longer need it.")
        }
        .alert(model.errorMessage ?? "", isPresented: hasError) {
            Button("OK") {}
        }
    }

    private var hasEncryptedFile: Binding<Bool> {
        Binding { encryptedFile != nil } set: { if !$0 { encryptedFile = nil } }
    }

    private var hasImported: Binding<Bool> {
        Binding { importedCount != nil } set: { if !$0 { importedCount = nil } }
    }

    private var hasError: Binding<Bool> {
        Binding { model.errorMessage != nil } set: { if !$0 { model.errorMessage = nil } }
    }

    private func read(_ result: Result<URL, any Error>) {
        do {
            let url = try result.get()
            guard url.startAccessingSecurityScopedResource() else { return }
            defer { url.stopAccessingSecurityScopedResource() }
            importItems(try Data(contentsOf: url), password: nil)
        } catch {
            model.errorMessage = error.userMessage
        }
    }

    private func importItems(_ file: Data, password: String?) {
        let vault = model.vaultForNewItems
        Task {
            do {
                let count = try await model.perform {
                    try $0.importItems(vaultId: vault, contents: file, password: password)
                }
                importedCount = Int(count)
                model.sync()
            } catch VaultError.EncryptedFile where file.starts(with: Data("age-".utf8)) {
                encryptedFile = file
            } catch {
                model.errorMessage = error.userMessage
            }
        }
    }
}

/// What the menu bar has on the Mac.
private struct MoreMenu: View {
    let model: AppModel

    var body: some View {
        Menu("More", systemImage: "ellipsis") {
            Button("New Vault…", systemImage: "folder.badge.plus") { model.sheet = .newVault }
            Button("New Contact…", systemImage: "person.badge.plus") { model.sheet = .addContact }
            Divider()
            Button("Import…", systemImage: "square.and.arrow.down") { model.isImporting = true }
                .disabled(!model.canCreate)
            Button("Export…", systemImage: "square.and.arrow.up") { model.sheet = .export }
            Divider()
            Button("Lock", systemImage: "lock") { model.lock(byUser: true) }
        }
    }
}

/// Everything the user should notice right away.
private struct Notices: View {
    var body: some View {
        VStack(spacing: 0) {
            EmergencyNotice()
            JoinNotice()
            LoginNotice()
            ChangedContactNotice()
            SyncStatus()
        }
    }
}

struct SidebarView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.place) {
            Label("All Items", systemImage: "tray.full").tag(Place.all)
            ForEach(ItemKind.allCases) { kind in
                if model.snapshot.items.contains(where: { $0.isIn(.kind(kind)) }) {
                    Label { Text(kind.pluralTitle) } icon: { Image(systemName: kind.symbol) }
                        .tag(Place.kind(kind))
                }
            }
            Label("Recently Deleted", systemImage: "trash").tag(Place.deleted)

            Section("Vaults") { rows(for: model.vaults(of: nil)) }
            ForEach(model.snapshot.organizations) { organization in
                let vaults = model.vaults(of: organization)
                if !vaults.isEmpty {
                    Section(organization.name) { rows(for: vaults) }
                }
            }
            if !model.tags.isEmpty {
                Section("Tags") {
                    ForEach(model.tags, id: \.self) { tag in
                        Label(tag, systemImage: "tag").tag(Place.tag(tag))
                    }
                }
            }
            if !model.report.invitations.isEmpty {
                Section("Invitations") {
                    ForEach(model.report.invitations, id: \.vaultId) { _ in
                        Button("Shared Vault", systemImage: "person.badge.plus") { model.sheet = .addContact }
                            .buttonStyle(.plain)
                            .help("Add the owner as a contact to open this vault")
                    }
                }
            }
        }
        .onChange(of: model.place) { model.selection = nil }
        .safeAreaInset(edge: .top) { Notices() }
        #if os(iOS)
            .navigationTitle(Text(verbatim: "Vault"))
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Settings", systemImage: "gear") { model.sheet = .settings(nil) }
                }
                ToolbarItem(placement: .primaryAction) { MoreMenu(model: model) }
            }
        #endif
        .alert(
            "Delete “\(model.vaultToDelete?.name ?? "")” and all its items?",
            isPresented: Binding { model.vaultToDelete != nil } set: { if !$0 { model.vaultToDelete = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Delete") {
                if let vault = model.vaultToDelete { model.delete(vault) }
            }
        } message: {
            Text("The vault is deleted for all its members. This can’t be undone.")
        }
        .alert(
            "Remove “\(model.vaultToForget?.name ?? "")” from this Mac?",
            isPresented: Binding { model.vaultToForget != nil } set: { if !$0 { model.vaultToForget = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Remove") {
                if let vault = model.vaultToForget { model.forget(vault) }
            }
        } message: {
            Text("The vault is not on the server anymore. This may be the only copy of its items.")
        }
    }

    private func rows(for vaults: [Vault]) -> some View {
        ForEach(vaults, id: \.id) { vault in
            VaultRow(vault: vault)
                .tag(Place.vault(vault.id))
                .contextMenu { VaultActions(vault: vault, model: model) }
        }
    }
}

/// Used by the context menu and the menu bar.
struct VaultActions: View {
    let vault: Vault
    let model: AppModel

    var body: some View {
        Button("Rename…", systemImage: "pencil") { model.sheet = .renameVault(vault) }
            .disabled(vault.role == .read)
        if !vault.isHome {
            Button("Members…", systemImage: "person.2") { model.sheet = .members(vault) }
            Divider()
            if vault.isAvailable {
                Button("Delete…", systemImage: "trash") { model.vaultToDelete = vault }
                    .disabled(!vault.canDelete)
            } else {
                Button("Remove from This Mac…", systemImage: "trash") { model.vaultToForget = vault }
            }
        }
    }
}

private struct VaultRow: View {
    let vault: Vault

    var body: some View {
        Label {
            VStack(alignment: .leading) {
                Text(vault.title)
                if !vault.isAvailable {
                    Text("Not on the server")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } icon: {
            Image(systemName: vault.members.count > 1 ? "person.2" : "folder")
        }
    }
}

/// Leads to a page of the settings.
private struct SettingsNotice: View {
    let text: LocalizedStringKey
    let symbol: String
    let target: SettingsTab
    @Environment(AppModel.self) private var model
    #if os(macOS)
        @Environment(\.openSettings) private var openSettings
        @AppStorage("settingsTab") private var tab = SettingsTab.security
    #endif

    var body: some View {
        Button {
            #if os(macOS)
                tab = target
                openSettings()
            #else
                model.sheet = .settings(target)
            #endif
        } label: {
            Label(text, systemImage: symbol)
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 18)
                .padding(.vertical, 6)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// Tells the user in time to refuse.
private struct EmergencyNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let contact = model.snapshot.emergencyContacts.first(where: { $0.availableAt != nil }) {
            SettingsNotice(
                text: "\(contact.email) asks for emergency access", symbol: "staroflife", target: .emergency
            )
            .foregroundStyle(.red)
        }
    }
}

/// Someone has used an invitation and waits.
private struct JoinNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let organization = model.snapshot.organizations.first(where: { !$0.requests.isEmpty }),
            let request = organization.requests.first
        {
            SettingsNotice(
                text: "\(request.email) wants to join “\(organization.name)”",
                symbol: "person.badge.plus",
                target: .organizations
            )
            .foregroundStyle(.secondary)
        }
    }
}

private struct LoginNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let organization = model.snapshot.organizations.first(where: \.loginRequired) {
            SettingsNotice(
                text: "Log in to “\(organization.name)” to sync its vaults",
                symbol: "person.crop.circle.badge.exclamationmark",
                target: .organizations
            )
            .foregroundStyle(.secondary)
        }
    }
}

/// Contacts with a new identity get nothing until the user has compared it.
private struct ChangedContactNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let contact = model.report.changedContacts.first {
            Button { model.sheet = .compare(contact) } label: {
                Label("\(contact.email) has a new fingerprint", systemImage: "person.badge.shield.exclamationmark")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 18)
                    .padding(.vertical, 6)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .help("Compare fingerprints again to keep sharing with this person")
        }
    }
}

/// Only visible when there is something to know or do.
private struct SyncStatus: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.syncState {
        case .idle where model.report.problems.isEmpty, .syncing:
            EmptyView()
        case .idle:
            row("Some vaults can’t be synced", symbol: "exclamationmark.icloud")
                .help(model.report.problems.map(\.message).joined(separator: "\n"))
        case .offline:
            row("Offline", symbol: "icloud.slash")
                .help("Changes are kept on this Mac and synced later")
        case .failed(let message):
            row("Can’t sync", symbol: "exclamationmark.icloud").help(message)
        case .signedOut:
            Button { model.sheet = .reconnect } label: {
                row("Sign in to sync", symbol: "person.crop.circle.badge.exclamationmark")
            }
            .buttonStyle(.plain)
        }
    }

    private func row(_ text: LocalizedStringKey, symbol: String) -> some View {
        Label(text, systemImage: symbol)
            .font(.callout)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 18)
            .padding(.vertical, 6)
            .contentShape(.rect)
    }
}

struct ItemList: View {
    @Environment(AppModel.self) private var model
    #if os(iOS)
        @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private var title: String {
        switch model.place ?? .all {
        case .all: String(localized: "All Items")
        case .kind(let kind): String(localized: kind.pluralTitle)
        case .vault(let id): model.vault(id)?.title ?? ""
        case .tag(let tag): tag
        case .deleted: String(localized: "Recently Deleted")
        }
    }

    var body: some View {
        @Bindable var model = model
        let items = model.visibleItems
        List(items, id: \.id, selection: $model.selection) { item in
            ItemRow(item: item)
                .contextMenu { menu(for: item) }
                .swipeActions {
                    if item.deletedAt != nil {
                        Button("Restore", systemImage: "arrow.uturn.backward") { model.restore(item) }
                    } else if model.canEdit(item) {
                        Button("Delete", systemImage: "trash", role: .destructive) { model.delete(item) }
                    }
                }
        }
        #if os(macOS)
            .onDeleteCommand { model.deleteSelectedItem() }
        #else
            .refreshable { await model.syncAndWait() }
            // The sidebar with the notices is hidden behind the list.
            .safeAreaInset(edge: .top) {
                if sizeClass == .compact { Notices() }
            }
        #endif
        .overlay {
            if items.isEmpty { emptyView }
        }
        .navigationTitle(title)
        .toolbar {
            ToolbarItem {
                Menu("New Item", systemImage: "plus") {
                    ForEach(ItemKind.creatable) { kind in
                        Button(kind.title, systemImage: kind.symbol) { model.newItem(kind) }
                    }
                } primaryAction: {
                    model.newItem(.login)
                }
                .disabled(!model.canCreate)
                .help("New login. Hold for other kinds of items")
            }
        }
    }

    @ViewBuilder
    private var emptyView: some View {
        if !model.search.isEmpty {
            ContentUnavailableView.search(text: model.search)
        } else if model.place == .deleted {
            ContentUnavailableView(
                "No Deleted Items",
                systemImage: "trash",
                description: Text("Deleted items stay here for 30 days.")
            )
        } else {
            ContentUnavailableView {
                Label("No Items", systemImage: "key")
            } description: {
                Text("Add a login, or import your passwords from another app.")
            } actions: {
                Button("New Login") { model.newItem(.login) }
                Button("Import…") { model.isImporting = true }
            }
            .disabled(!model.canCreate)
        }
    }

    @ViewBuilder
    private func menu(for item: VaultItem) -> some View {
        if item.deletedAt != nil {
            Button("Restore", systemImage: "arrow.uturn.backward") { model.restore(item) }
        } else {
            if let username = item.text("username") {
                Button("Copy Username", systemImage: "person") { Clipboard.copy(username) }
            }
            if let password = item.text("password") {
                Button("Copy Password", systemImage: "key") { Clipboard.copy(password) }
            }
            Divider()
            Button("Edit", systemImage: "pencil") { model.sheet = .editor(ItemDraft(item)) }
                .disabled(!model.canEdit(item))
            Button("Delete", systemImage: "trash") { model.delete(item) }
                .disabled(!model.canEdit(item))
        }
    }
}

private struct ItemRow: View {
    let item: VaultItem

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                Text(item.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .lineLimit(1)
        } icon: {
            // Without a style the list tints the symbol and keeps it legible in a selected row.
            Image(systemName: item.itemKind.symbol)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}
