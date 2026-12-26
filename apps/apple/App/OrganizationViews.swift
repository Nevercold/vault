import AuthenticationServices
import SwiftUI

extension Organization: Identifiable {
    var isAdmin: Bool { isAvailable && (role == .admin || role == .owner) }
    var isOwner: Bool { isAvailable && role == .owner }
}

extension OrganizationMember {
    var name: String {
        let name = email.isEmpty ? String(localized: "Unknown Person") : email
        return isSelf ? String(localized: "\(name) (You)") : name
    }

    var contact: Contact { Contact(email: email, userId: userId, fingerprint: fingerprint) }

    /// For changes that depend on who this is.
    var fingerprintWarning: Text {
        Text("The email address comes from the server. If you are not sure who this is, compare the fingerprint with them first:\n\(fingerprint)")
    }
}

extension OrganizationRole {
    var title: LocalizedStringKey {
        switch self {
        case .member: "Member"
        case .admin: "Admin"
        case .owner: "Owner"
        case .confirmer: "Confirmation Service"
        }
    }
}

/// The list in the settings.
struct OrganizationSettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var isCreating = false
    @State private var isJoining = false
    @State private var opened: Organization?
    @State private var message: String?
    @Environment(\.webAuthenticationSession) private var browser

    var body: some View {
        Form {
            Section {
                ForEach(model.snapshot.organizations) { row(for: $0) }
                ForEach(model.snapshot.pendingOrganizations, id: \.id) { row(for: $0) }
                Button("New Organization…") { isCreating = true }
                Button("Join Organization…") { isJoining = true }
            } footer: {
                Text("An organization has vaults that don’t belong to a single person, for example for a company or a club.")
                    .foregroundStyle(.secondary)
            }
            if let message { ErrorLabel(message) }
        }
        .sheet(isPresented: $isCreating) { OrganizationNameView(organization: nil) }
        .sheet(isPresented: $isJoining) { JoinOrganizationView() }
        .sheet(item: $opened) { OrganizationView(id: $0.id) }
    }

    private func row(for organization: Organization) -> some View {
        LabeledContent {
            if organization.isAvailable, organization.role != nil {
                if organization.loginRequired {
                    Button("Log In…") { logIn(to: organization) }
                        .accessibilityLabel("Log in to \(organization.name)")
                        .buttonsInRow()
                }
                Button("Manage…") { opened = organization }
                    .accessibilityLabel("Manage \(organization.name)")
                    .buttonsInRow()
            } else {
                Button("Remove") { forget(organization.id) }
                    .accessibilityLabel("Remove \(organization.name)")
            }
        } label: {
            Text(organization.name)
            if !organization.isAvailable {
                Text("You are no longer a member")
            } else if organization.loginRequired {
                Text("Log in to sync its vaults")
            } else if let role = organization.role {
                Text(role.title)
            } else {
                Text("You have new keys. Ask an admin for a new invitation.")
            }
        }
    }

    private func row(for organization: PendingOrganization) -> some View {
        LabeledContent {
            Button("Remove") { forget(organization.id) }
                .accessibilityLabel("Remove \(organization.name)")
        } label: {
            Text(organization.name)
            Text("An admin has to accept you")
        }
    }

    private func logIn(to organization: Organization) {
        message = nil
        Task {
            do {
                try await model.logIn(to: organization, in: browser)
            } catch {
                message = error.userMessage
            }
        }
    }

    private func forget(_ id: String) {
        message = nil
        Task {
            do {
                try await model.perform { try $0.forgetOrganization(id: id) }
                model.sync()
            } catch {
                message = error.userMessage
            }
        }
    }
}

struct OrganizationNameView: View {
    let organization: Organization?
    @Environment(AppModel.self) private var model
    @State private var name = ""

    var body: some View {
        ActionForm(
            title: organization == nil ? "New Organization" : "Rename Organization",
            action: organization == nil ? "Create" : "Rename",
            isValid: !name.trimmingCharacters(in: .whitespaces).isEmpty
        ) {
            let (name, id) = (name.trimmingCharacters(in: .whitespaces), organization?.id)
            try await model.perform { session in
                if let id {
                    try session.renameOrganization(id: id, name: name)
                } else {
                    _ = try session.createOrganization(name: name)
                }
            }
            model.sync()
        } content: {
            Section {
                TextField("Name", text: $name, prompt: Text(verbatim: "Example GmbH"))
                    .fieldLabel("Name")
            } footer: {
                Text("The server can read the name and the members of an organization, but not its vaults.")
                    .foregroundStyle(.secondary)
            }
        }
        .onAppear { name = organization?.name ?? "" }
    }
}

struct OrganizationView: View {
    let id: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var vaults: [OrganizationVault] = []
    @State private var message: String?
    @State private var isWorking = false
    @State private var isInviting = false
    @State private var isRenaming = false
    @State private var isDeleting = false
    @State private var isLeaving = false
    @State private var isEditingProvider = false
    @State private var isEditingPeople = false
    @State private var removed: OrganizationMember?
    @State private var newOwner: OrganizationMember?
    @State private var newAdmin: OrganizationMember?
    @State private var compared: OrganizationMember?
    @State private var newService: JoinRequest?
    @State private var replaced: JoinRequest?
    @State private var invitedAgain: OrganizationMember?
    @State private var opened: OrganizationVault?

    private var organization: Organization? {
        model.snapshot.organizations.first { $0.id == id }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let organization {
                    if !organization.requests.isEmpty { requests(organization) }
                    members(organization)
                    if organization.isAdmin { invitations(organization) }
                    if organization.isOwner {
                        if !vaults.isEmpty { vaultList }
                        settings(organization)
                    } else {
                        Button("Leave Organization…") { isLeaving = true }
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .disabled(isWorking)
            .navigationTitle(organization?.name ?? "")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .sheetSize(width: 520, height: 540)
        .task { await loadVaults() }
        .sheet(isPresented: $isInviting) { InviteView(organizationId: id) }
        .sheet(isPresented: Binding { invitedAgain != nil } set: { if !$0 { invitedAgain = nil } }) {
            InviteView(organizationId: id, member: invitedAgain)
        }
        .sheet(isPresented: Binding { compared != nil } set: { if !$0 { compared = nil } }) {
            if let compared { AddContactView(person: compared.contact) }
        }
        .sheet(isPresented: $isRenaming) { OrganizationNameView(organization: organization) }
        .sheet(isPresented: $isEditingProvider) {
            if let organization { IdentityProviderView(organization: organization) }
        }
        .sheet(isPresented: $isEditingPeople) {
            if let organization { ProvisioningView(organization: organization) }
        }
        .sheet(isPresented: $isDeleting, onDismiss: closeIfGone) {
            if let organization { DeleteOrganizationView(organization: organization) }
        }
        .alert(
            "Remove \(removed?.name ?? "") from this organization?",
            isPresented: Binding { removed != nil } set: { if !$0 { removed = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Remove") {
                if let user = removed?.userId {
                    run { [id] in try $0.removeOrganizationMember(id: id, userId: user) }
                }
            }
        } message: {
            Text("They may have kept a copy of the vaults they had access to. Change those passwords afterwards.")
        }
        .alert(
            "Make \(newOwner?.name ?? "") an owner?",
            isPresented: Binding { newOwner != nil } set: { if !$0 { newOwner = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Make Owner") {
                if let user = newOwner?.userId { setRole(.owner, of: user) }
            }
        } message: {
            let warning = Text("Owners can open all vaults of the organization and remove everyone else, including you.")
            if let newOwner, !newOwner.isContact {
                Text("\(warning)\n\n\(newOwner.fingerprintWarning)")
            } else {
                warning
            }
        }
        .alert(
            "Make \(newAdmin?.name ?? "") an admin?",
            isPresented: Binding { newAdmin != nil } set: { if !$0 { newAdmin = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Make Admin") {
                if let user = newAdmin?.userId { setRole(.admin, of: user) }
            }
        } message: {
            if let newAdmin { newAdmin.fingerprintWarning }
        }
        .alert(
            "Make \(newService?.email ?? "") a confirmation service?",
            isPresented: Binding { newService != nil } set: { if !$0 { newService = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Accept as Service") {
                if let invitation = newService?.invitationId {
                    run { [id] in try $0.acceptService(id: id, invitationId: invitation) }
                }
            }
        } message: {
            Text("It can add anyone as a member after their login, without asking you. It gets no access to vaults.")
        }
        .alert(
            "Replace the keys of \(replaced?.email ?? "")?",
            isPresented: Binding { replaced != nil } set: { if !$0 { replaced = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Replace Keys") {
                if let invitation = replaced?.invitationId { accept(invitation) }
            }
        } message: {
            Text("Whoever has used the invitation takes the place of this member, with the same role. Ask them first whether they have new keys.")
        }
        .alert("Leave “\(organization?.name ?? "")”?", isPresented: $isLeaving) {
            Button("Cancel", role: .cancel) {}
            Button("Leave") {
                run { [id] in try $0.leaveOrganization(id: id) } then: { dismiss() }
            }
        } message: {
            Text("You lose access to its vaults. You need a new invitation to come back.")
        }
        .alert(
            "Get access to “\(opened?.name ?? "")”?",
            isPresented: Binding { opened != nil } set: { if !$0 { opened = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Get Access") {
                if let vault = opened?.id {
                    run { [id] in try $0.takeOverVault(id: id, vaultId: vault) }
                }
            }
        } message: {
            Text("You can then manage this vault. Its members see that you have access.")
        }
    }

    private func requests(_ organization: Organization) -> some View {
        Section {
            ForEach(organization.requests, id: \.invitationId) { request in
                LabeledContent {
                    Button("Decline") {
                        run { [id] in try $0.cancelInvitation(id: id, invitationId: request.invitationId) }
                    }
                    .accessibilityLabel("Decline \(request.email)")
                    if !request.isExpected {
                        EmptyView()
                    } else if organization.identityProvider == nil || request.login != nil {
                        Button(request.replaces == nil ? "Accept" : "Accept…") {
                            if request.replaces == nil { accept(request.invitationId) } else { replaced = request }
                        }
                        .accessibilityLabel("Accept \(request.email)")
                    } else if organization.isOwner {
                        Button("Accept as Service…") { newService = request }
                            .accessibilityLabel("Accept \(request.email) as a service")
                    }
                } label: {
                    Text(request.email)
                    if let login = request.login {
                        Text("Logged in as \(login)")
                    } else if organization.identityProvider != nil {
                        Text("Login could not be verified")
                    }
                    if !request.note.isEmpty { Text("Invitation for \(request.note)") }
                    if !request.isExpected {
                        Text("This invitation can’t be used for an existing member")
                    } else if request.replaces != nil {
                        Text("Replaces the keys of a member")
                    }
                }
                .buttonsInRow()
            }
        } header: {
            Text("Asking to Join")
        } footer: {
            Text("Check that these are the people you sent an invitation to.")
                .foregroundStyle(.secondary)
        }
    }

    private func members(_ organization: Organization) -> some View {
        Section {
            ForEach(organization.members, id: \.userId) { row(for: $0, in: organization) }
        } header: {
            Text("Members")
        } footer: {
            if organization.isOwner, organization.members.count(where: { $0.role == .owner }) == 1 {
                Text("Make a second person an owner. If you lose your account, nobody else can manage this organization.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func row(for member: OrganizationMember, in organization: Organization) -> some View {
        LabeledContent {
            if organization.isOwner, !member.isSelf, member.role != .confirmer {
                Picker("Role", selection: Binding { member.role } set: { change(member, to: $0) }) {
                    ForEach([OrganizationRole.member, .admin, .owner], id: \.self) { Text($0.title).tag($0) }
                }
                .labelsHidden()
                .fixedSize()
            } else {
                Text(member.role.title)
            }
            let mayChange = !member.isSelf && (organization.isOwner || (organization.isAdmin && member.role == .member))
            if !member.isSelf, !member.isContact, !member.hasNewKeys, !member.email.isEmpty, member.role != .confirmer {
                Button("Compare Fingerprint with \(member.name)", systemImage: "person.badge.shield.checkmark") {
                    compared = member
                }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .help("Compare fingerprint")
            }
            if mayChange, member.hasNewKeys, member.role != .owner {
                Button("Invite Again…") { invitedAgain = member }
                    .accessibilityLabel("Invite \(member.name) again")
                    .buttonStyle(.borderless)
            }
            if mayChange {
                Button("Remove \(member.name)", systemImage: "minus.circle") { removed = member }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Remove from this organization")
            }
        } label: {
            Text(member.name)
            if member.isContact { Text("Fingerprint compared") }
            if member.isDeactivated { Text("Deactivated by the identity provider") }
            if member.hasNewKeys, !member.isSelf {
                Text(member.role == .owner ? "Has new keys. Remove and invite this person." : "Has new keys")
            }
        }
    }

    private func invitations(_ organization: Organization) -> some View {
        Section("Invitations") {
            ForEach(organization.invitations, id: \.id) { invitation in
                LabeledContent {
                    Button("Cancel Invitation") {
                        run { [id] in try $0.cancelInvitation(id: id, invitationId: invitation.id) }
                    }
                    .buttonsInRow()
                } label: {
                    Text(invitation.note)
                    let date = Date(timeIntervalSince1970: TimeInterval(invitation.expiresAt))
                    Text("Expires on \(date.formatted(date: .abbreviated, time: .omitted))")
                }
            }
            Button("Invite Person…") { isInviting = true }
            if !organization.expected.isEmpty {
                LabeledContent("Not Joined Yet") {
                    Text(organization.expected.formatted())
                        .textSelection(.enabled)
                }
            }
        }
    }

    private var vaultList: some View {
        Section {
            ForEach(vaults, id: \.id) { vault in
                LabeledContent {
                    if !vault.isMember, !vault.name.isEmpty {
                        Button("Get Access…") { opened = vault }
                            .accessibilityLabel("Get access to \(vault.name)")
                    }
                } label: {
                    if vault.name.isEmpty {
                        Text("Unreadable Vault")
                    } else {
                        Text(vault.name)
                        if !vault.isManaged { Text("No one manages this vault") }
                    }
                }
            }
        } header: {
            Text("Vaults")
        }
    }

    @ViewBuilder
    private func settings(_ organization: Organization) -> some View {
        Section {
            Toggle(
                "Members Can Export Vaults",
                isOn: Binding { organization.allowExport } set: { allow in
                    run { [id] in try $0.setAllowExport(id: id, allow: allow) }
                }
            )
        } footer: {
            Text("This is a setting of the app. Members can still copy what they can see.")
                .foregroundStyle(.secondary)
        }
        Section {
            LabeledContent("Single Sign-On") {
                Button(organization.identityProvider == nil ? "Set Up…" : "Edit…") { isEditingProvider = true }
                    .accessibilityLabel("Set up single sign-on")
            }
            if organization.identityProvider != nil {
                LabeledContent("List of People") {
                    Button(organization.hasProvisioning ? "Edit…" : "Set Up…") { isEditingPeople = true }
                        .accessibilityLabel("Set up the list of people")
                }
            }
        }
        Section {
            Button("Rename Organization…") { isRenaming = true }
            Button("Delete Organization…") { isDeleting = true }
        }
    }

    private func change(_ member: OrganizationMember, to role: OrganizationRole) {
        guard role != member.role else { return }
        if role == .owner {
            newOwner = member
        } else if role == .admin, !member.isContact {
            newAdmin = member
        } else {
            setRole(role, of: member.userId)
        }
    }

    private func accept(_ invitation: String) {
        run { [id] in try $0.acceptRequest(id: id, invitationId: invitation) }
    }

    private func setRole(_ role: OrganizationRole, of user: String) {
        run { [id] in try $0.setOrganizationRole(id: id, userId: user, role: role) }
    }

    /// Vaults the user is not a member of are only listed by the server.
    private func loadVaults() async {
        guard organization?.isOwner == true else { return }
        do {
            vaults = try await model.perform { [id] in try $0.organizationVaults(id: id) }
        } catch {
            message = error.userMessage
        }
    }

    private func closeIfGone() {
        if organization == nil { dismiss() }
    }

    private func run(
        _ work: @escaping @Sendable (Session) throws -> Void, then finish: @escaping () -> Void = {}
    ) {
        isWorking = true
        message = nil
        Task {
            do {
                try await model.perform(work)
                await loadVaults()
                model.sync()
                finish()
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

private struct DeleteOrganizationView: View {
    let organization: Organization
    @Environment(AppModel.self) private var model
    @State private var password = ""

    var body: some View {
        ActionForm(title: "Delete Organization", action: "Delete", isValid: !password.isEmpty) {
            let (id, password) = (organization.id, password)
            if let vault = model.openVault, vault.organizationId == id { model.place = .all }
            try await model.perform { try $0.deleteOrganization(id: id, password: password) }
            model.sync()
        } content: {
            Section {
                SecureField("Password", text: $password)
                    .withoutAutoFill()
            } footer: {
                Text("“\(organization.name)” and all its vaults are deleted for all members. This can’t be undone.")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// Creates a link for one person.
private struct InviteView: View {
    let organizationId: String
    /// Someone who has new keys. The link is only for them.
    var member: OrganizationMember?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var link: String?
    @State private var message: String?
    @State private var isWorking = false

    var body: some View {
        NavigationStack {
            Form {
                if let link {
                    Section {
                        Text(link)
                            .font(.callout.monospaced())
                            .withoutHyphens()
                            .textSelection(.enabled)
                            .lineLimit(3)
                            .truncationMode(.middle)
                        Button("Copy Link") { Clipboard.copy(link) }
                        ShareLink("Share Link…", item: link)
                    } footer: {
                        Text(
                            "Send this link only to \(name). It works once within 7 days. Whoever uses it first can ask to join, and you see their email address before you accept."
                        )
                        .foregroundStyle(.secondary)
                    }
                } else if member == nil {
                    Section {
                        TextField("Name", text: $name, prompt: Text("Who is it for?"))
                            .fieldLabel("Name")
                    } footer: {
                        Text("Only you see this name.")
                            .foregroundStyle(.secondary)
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .disabled(isWorking)
            .navigationTitle("Invite Person")
            .inlineTitle()
            .toolbar {
                if link == nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", role: .cancel) { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Create Link", action: create)
                            .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || isWorking)
                    }
                } else {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
        }
        .sheetSize(width: 440)
        .onAppear {
            guard let member, link == nil else { return }
            name = member.name
            create()
        }
    }

    private func create() {
        isWorking = true
        message = nil
        name = name.trimmingCharacters(in: .whitespaces)
        let (id, name, user) = (organizationId, name, member?.userId)
        Task {
            do {
                link = try await model.perform {
                    if let user { try $0.inviteAgain(id: id, userId: user) } else { try $0.invite(id: id, note: name) }
                }
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

/// Shows whom a link is from before the user asks to join.
struct JoinOrganizationView: View {
    /// Starts with a link that was opened in another app.
    @State var link = ""
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var preview: OrganizationPreview?
    @Environment(\.webAuthenticationSession) private var browser
    @State private var message: String?
    @State private var isWorking = false

    var body: some View {
        if let preview {
            ActionForm(
                title: "Join Organization",
                action: preview.identityProvider == nil ? "Ask to Join" : "Log In and Ask to Join"
            ) {
                let link = link
                var token: String?
                if preview.identityProvider != nil {
                    token = try await model.token(in: browser) { try $0.startInvitationLogin(link: link) }
                    if token == nil { throw CancellationError() }
                }
                let proof = token
                try await model.perform { try $0.joinOrganization(link: link, token: proof) }
                model.sync()
            } content: {
                Section {
                    LabeledContent("Organization", value: preview.name)
                    LabeledContent("Members", value: preview.memberCount.formatted())
                    if let provider = preview.identityProvider {
                        LabeledContent("Login", value: URL(string: provider.issuer)?.host() ?? provider.issuer)
                    }
                } footer: {
                    Text("The admin who sent you the link sees your email address and has to accept you.")
                        .foregroundStyle(.secondary)
                }
            }
        } else {
            form
        }
    }

    private var form: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Invitation Link", text: $link, prompt: Text(verbatim: "vault-invite:"))
                        .literalInput(.address)
                        .fieldLabel("Invitation Link")
                } footer: {
                    Text("You get the link from an admin of the organization.")
                        .foregroundStyle(.secondary)
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .navigationTitle("Join Organization")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", action: load)
                        .disabled(link.isEmpty || isWorking)
                }
            }
        }
        .sheetSize(width: 440)
    }

    private func load() {
        isWorking = true
        message = nil
        let link = link
        Task {
            do {
                preview = try await model.perform { try $0.previewInvitation(link: link) }
            } catch VaultError.NotFound {
                message = String(localized: "This invitation was already used or has expired. Ask for a new one.")
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
