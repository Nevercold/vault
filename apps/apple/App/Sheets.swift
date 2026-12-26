import SwiftUI

/// A small form with one action that can fail.
struct ActionForm<Content: View>: View {
    let title: LocalizedStringKey
    let action: LocalizedStringKey
    var isValid = true
    let perform: () async throws -> Void
    @ViewBuilder let content: Content

    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var isWorking = false

    var body: some View {
        NavigationStack {
            Form {
                content
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .disabled(isWorking)
            .navigationTitle(title)
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(action, action: submit)
                        .disabled(!isValid || isWorking)
                }
            }
        }
        .sheetSize(width: 440)
    }

    private func submit() {
        isWorking = true
        message = nil
        Task {
            do {
                try await perform()
                dismiss()
            } catch is CancellationError {
                // The user can try again.
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

struct VaultNameView: View {
    let vault: Vault?
    @Environment(AppModel.self) private var model
    @State private var name = ""
    /// Empty for a vault of the user.
    @State private var organizationId = ""

    private var organizations: [Organization] {
        vault == nil ? model.snapshot.organizations.filter(\.isAdmin) : []
    }

    var body: some View {
        ActionForm(
            title: vault == nil ? "New Vault" : "Rename Vault",
            action: vault == nil ? "Create" : "Rename",
            isValid: !name.trimmingCharacters(in: .whitespaces).isEmpty
        ) {
            let (name, id) = (name.trimmingCharacters(in: .whitespaces), vault?.id)
            let organizationId = organizationId
            let new = try await model.perform { session in
                if let id {
                    try session.renameVault(id: id, name: name)
                    return id
                }
                if !organizationId.isEmpty {
                    return try session.createOrganizationVault(id: organizationId, name: name)
                }
                return try session.createVault(name: name)
            }
            model.search = ""
            model.place = .vault(new)
            model.sync()
        } content: {
            TextField("Name", text: $name, prompt: Text("Family"))
                .fieldLabel("Name")
            if !organizations.isEmpty {
                Picker("Belongs To", selection: $organizationId) {
                    Text("Me").tag("")
                    ForEach(organizations) { Text($0.name).tag($0.id) }
                }
            }
        }
        .onAppear {
            name = vault?.name ?? ""
            let open = model.openVault?.organizationId
            organizationId = organizations.first { $0.id == open }?.id ?? ""
        }
    }
}

extension Role {
    var title: LocalizedStringKey {
        switch self {
        case .read: "Can View"
        case .write: "Can Edit"
        case .manage: "Can Manage"
        case .owner: "Owner"
        }
    }
}

struct MembersView: View {
    let vaultId: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var isWorking = false
    @State private var memberToRemove: VaultMember?

    private var vault: Vault? { model.vault(vaultId) }

    private var canManage: Bool { vault?.canManage == true }

    private var organization: Organization? {
        model.snapshot.organizations.first { $0.id == vault?.organizationId }
    }

    private var otherMembers: [OrganizationMember] {
        let members = Set(vault?.members.map(\.userId) ?? [])
        return organization?.members.filter {
            !members.contains($0.userId) && !$0.email.isEmpty && $0.role != .confirmer
        } ?? []
    }

    /// Only admins can manage vaults of an organization.
    private func roles(for member: VaultMember) -> [Role] {
        let isMember = organization?.members.contains { $0.userId == member.userId && $0.role == .member }
        return isMember == true ? [.read, .write] : [.read, .write, .manage]
    }

    private var otherContacts: [Contact] {
        let members = Set(vault?.members.map(\.userId) ?? [])
        return model.snapshot.contacts.filter { !members.contains($0.userId) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Members") {
                    ForEach(vault?.members ?? [], id: \.userId) { row(for: $0) }
                }
                if canManage, let organization {
                    Section {
                        ForEach(otherMembers, id: \.userId) { member in
                            LabeledContent(member.name) {
                                Button("Add") { share(member.userId, member.email, .read) }
                                    .accessibilityLabel("Add \(member.name)")
                            }
                        }
                    } header: {
                        Text(organization.name)
                    } footer: {
                        Text("Only members of the organization can get access. Only admins can manage a vault.")
                            .foregroundStyle(.secondary)
                    }
                } else if canManage {
                    Section {
                        ForEach(otherContacts, id: \.userId) { contact in
                            LabeledContent(contact.email) {
                                Button("Add") { share(contact.userId, contact.email, .read) }
                                    .accessibilityLabel("Add \(contact.email)")
                            }
                        }
                        Button("New Contact…", systemImage: "person.badge.plus") { model.sheet = .addContact }
                            .buttonStyle(.borderless)
                    } header: {
                        Text("Contacts")
                    } footer: {
                        Text("You can share vaults with people whose fingerprint you have compared.")
                            .foregroundStyle(.secondary)
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .disabled(isWorking)
            .navigationTitle(vault?.name ?? "")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .sheetSize(width: 480, height: 420)
        .alert(
            "Remove \(memberToRemove?.email ?? "") from this vault?",
            isPresented: Binding { memberToRemove != nil } set: { if !$0 { memberToRemove = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Remove") {
                if let id = memberToRemove?.userId {
                    run { [vaultId] in try $0.removeMember(vaultId: vaultId, userId: id) }
                }
            }
        } message: {
            Text("They may have kept a copy. Change the passwords in this vault afterwards.")
        }
    }

    @ViewBuilder
    private func row(for member: VaultMember) -> some View {
        let email = email(of: member)
        let name = email.isEmpty ? String(localized: "Unknown Person") : email
        LabeledContent(member.isSelf ? String(localized: "\(name) (You)") : name) {
            if canManage, !member.isSelf, member.role != .owner, !email.isEmpty {
                Picker(
                    "Role",
                    selection: Binding { member.role } set: { share(member.userId, member.email, $0) }
                ) {
                    ForEach(roles(for: member), id: \.self) { Text($0.title).tag($0) }
                }
                .labelsHidden()
                .fixedSize()
                Button("Remove \(name)", systemImage: "minus.circle") { memberToRemove = member }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Remove from this vault")
            } else {
                Text(member.role.title)
            }
        }
    }

    private func email(of member: VaultMember) -> String {
        if !member.email.isEmpty { return member.email }
        return organization?.members.first { $0.userId == member.userId }?.email ?? ""
    }

    private func share(_ user: String, _ email: String, _ role: Role) {
        let isInOrganization = organization != nil
        run { [vaultId] session in
            if isInOrganization {
                try session.shareOrganizationVault(vaultId: vaultId, userId: user, role: role)
            } else {
                try session.shareVault(id: vaultId, email: email, role: role)
            }
        }
    }

    private func run(_ work: @escaping @Sendable (Session) throws -> Void) {
        isWorking = true
        message = nil
        Task {
            do {
                try await model.perform(work)
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

/// Looks a person up and lets the user compare fingerprints before trusting them.
struct AddContactView: View {
    /// A contact with a new identity.
    var changed: Contact?
    /// Someone who does not have to be looked up.
    var person: Contact?
    @Environment(AppModel.self) private var model
    @State private var email = ""
    @State private var found: Contact?
    @State private var isCompared = false

    var body: some View {
        if let contact = changed ?? person ?? found {
            ActionForm(
                title: "Compare Fingerprints",
                action: changed == nil ? "Add Contact" : "Confirm",
                isValid: isCompared
            ) {
                try await model.perform { try $0.addContact(contact: contact) }
                model.sync()
            } content: {
                if changed != nil {
                    Text(
                        "This person has replaced their keys, or someone is pretending to be them. Only confirm if they told you about it themselves."
                    )
                }
                Section {
                    fingerprint(contact.email, contact.fingerprint)
                    fingerprint(String(localized: "You"), model.snapshot.fingerprint)
                } footer: {
                    Text(
                        "Call each other or meet, and compare both fingerprints. This makes sure that the server didn’t swap the keys."
                    )
                    .foregroundStyle(.secondary)
                }
                Toggle("Both fingerprints match", isOn: $isCompared)
            }
        } else {
            FindPersonForm(email: $email, contact: $found)
        }
    }

    private func fingerprint(_ name: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(name).foregroundStyle(.secondary)
            Text(text)
                .font(.body.monospaced())
                .withoutHyphens()
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct FindPersonForm: View {
    @Binding var email: String
    @Binding var contact: Contact?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var isWorking = false

    var body: some View {
        NavigationStack {
            Form {
                TextField("Email", text: $email, prompt: Text(verbatim: "name@example.org"))
                    .literalInput(.email)
                    .fieldLabel("Email")
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .navigationTitle("New Contact")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", action: find)
                        .disabled(!email.contains("@") || isWorking)
                }
            }
        }
        .sheetSize(width: 440)
    }

    private func find() {
        isWorking = true
        message = nil
        let email = email
        Task {
            do {
                contact = try await model.perform { try $0.findPerson(email: email) }
            } catch VaultError.NotFound {
                message = String(localized: "There is no account with this email address on your server.")
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

struct ReconnectView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var secretKey = ""

    private var kind: PasswordKind { model.snapshot.passwordKind }

    var body: some View {
        ActionForm(title: "Sign In Again", action: "Sign In", isValid: !password.isEmpty) {
            let (password, key) = (password, secretKey.isEmpty ? nil : secretKey)
            try await model.perform { session in
                try session.reconnect(password: password, secretKey: key)
                QuickUnlock.passwordWasUsed(in: session)
            }
            model.sync()
        } content: {
            Section {
                SecureField("Password", text: $password)
                    .withoutAutoFill()
                if kind == .master {
                    TextField("New Secret Key", text: $secretKey, prompt: Text("Only if it was replaced"))
                        .literalInput(.key)
                        .fieldLabel("New Secret Key")
                }
            } footer: {
                if kind == .master {
                    Text("If you changed the password on another device, enter the new one.")
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

struct ExportView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var isEncrypted = true
    @State private var password = ""
    @State private var repeated = ""
    @State private var file: DataFile?
    @State private var message: String?
    @State private var isWorking = false

    private var isValid: Bool { !isEncrypted || (password.count >= 12 && password == repeated) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Encrypt File", isOn: $isEncrypted)
                    if isEncrypted {
                        SecureField("Password", text: $password)
                            .withoutAutoFill()
                        SecureField("Repeat Password", text: $repeated)
                            .withoutAutoFill()
                    }
                } footer: {
                    Text(
                        isEncrypted
                            ? "Use at least 12 characters. The file can be opened with any app that supports age."
                            : "Anyone who gets this file can read all your passwords."
                    )
                    .foregroundStyle(.secondary)
                    if model.snapshot.items.contains(where: { !$0.attachments.isEmpty }) {
                        Text("Attachments are not included. Save them separately.")
                            .foregroundStyle(.secondary)
                    }
                    if model.snapshot.vaults.contains(where: { !$0.mayExport }) {
                        Text("Vaults of organizations that don’t allow it are not included.")
                            .foregroundStyle(.secondary)
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .navigationTitle("Export Items")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Export…", action: export)
                        .disabled(!isValid || isWorking)
                }
            }
        }
        .sheetSize(width: 440)
        .fileExporter(
            isPresented: Binding { file != nil } set: { if !$0 { file = nil } },
            document: file,
            contentType: isEncrypted ? .data : .json,
            defaultFilename: isEncrypted ? "Passwords.age" : "Passwords.json"
        ) { result in
            switch result {
            case .success: dismiss()
            case .failure(let error): message = error.userMessage
            }
        }
    }

    private func export() {
        isWorking = true
        message = nil
        let password = isEncrypted ? password : nil
        Task {
            do {
                file = DataFile(try await model.perform { try $0.exportItems(password: password) })
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
