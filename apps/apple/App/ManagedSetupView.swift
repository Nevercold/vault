import AuthenticationServices
import SwiftUI

/// Sets up this device with a login at the identity provider, for people whose
/// organization has a key server.
struct ManagedSetupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.webAuthenticationSession) private var browser
    @State private var link = ""
    @State private var setup: ManagedSetup?
    @State private var isLoggedIn = false
    @State private var isNew = false
    @State private var email = ""
    @State private var password = ""
    @State private var repeated = ""
    @State private var invite = ""
    @State private var message: String?
    @State private var isWorking = false
    @State private var width: CGFloat = 0

    private var isComplete: Bool {
        guard setup != nil else { return !link.isEmpty }
        guard isLoggedIn else { return true }
        return email.contains("@") && isStrongPassword(password: password, email: email) && password == repeated
    }

    var body: some View {
        Form {
            if let setup {
                if isLoggedIn { account(setup) } else { addresses(setup) }
            } else {
                Section {
                    TextField("Invitation Link", text: $link, prompt: Text(verbatim: "vault-invite:…"))
                        .literalInput(.key)
                        .fieldLabel("Invitation Link")
                } footer: {
                    Text("You get the link from your organization. The same one works on your other devices.")
                        .foregroundStyle(.secondary)
                }
            }
            if let message { ErrorLabel(message) }
        }
        .formStyle(.grouped)
        .contentMargins(.horizontal, width > 600 ? (width - 560) / 2 : nil, for: .scrollContent)
        .onGeometryChange(for: CGFloat.self, of: \.size.width) { width = $0 }
        .inlineTitle()
        .onAppear {
            if case .joinOrganization(let opened) = model.linkedSheet { link = opened }
        }
        .disabled(isWorking)
        // The text of the button that leads here is too long.
        .navigationTitle("Organization")
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                SubmitButton(
                    setup != nil && !isLoggedIn ? "Log In" : "Continue", isWorking: isWorking, action: submit
                )
                    .disabled(!isComplete || isWorking)
            }
        }
    }

    /// Whoever has written the link has chosen the name and these addresses.
    @ViewBuilder
    private func addresses(_ setup: ManagedSetup) -> some View {
        Section {
            LabeledContent("Organization", value: setup.organization())
            LabeledContent("Server", value: setup.server())
            LabeledContent("Identity Provider", value: setup.issuer())
            LabeledContent("Key Server", value: setup.keyServer())
        } footer: {
            Text("Only continue if these addresses belong to your organization. Whoever runs the key server can open your account.")
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func account(_ setup: ManagedSetup) -> some View {
        Section {
            LabeledContent("Organization", value: setup.organization())
            if isNew {
                TextField("Email", text: $email, prompt: Text(verbatim: "name@example.org"))
                    .textContentType(.emailAddress)
                    .literalInput(.email)
                    .fieldLabel("Email")
            } else {
                LabeledContent("Email", value: email)
            }
        } footer: {
            Text(
                "This account belongs to your organization, which can open it and everything in it. Use another account for private passwords."
            )
            .foregroundStyle(.secondary)
        }
        Section {
            SecureField("New Password for This Mac", text: $password)
                .withoutAutoFill()
            SecureField("Repeat Password", text: $repeated)
                .withoutAutoFill()
        } footer: {
            Text("Use at least 12 characters that are hard to guess, for example several random words.")
                .foregroundStyle(.secondary)
        }
        if isNew {
            Section {
                TextField("Invitation Code", text: $invite, prompt: Text("If the server requires one"))
                    .literalInput(.key)
                    .fieldLabel("Invitation Code")
            }
        }
    }

    private func submit() {
        message = nil
        isWorking = true
        Task {
            do {
                if let setup {
                    if isLoggedIn { try await open(setup) } else { try await logIn(setup) }
                } else {
                    let link = link
                    setup = try await inBackground { try ManagedSetup(link: link) }
                }
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }

    private func logIn(_ setup: ManagedSetup) async throws {
        guard let callback = try await browser.logIn(at: setup.url()) else { return }
        try await inBackground { try setup.finish(callback: callback) }
        isNew = !setup.hasAccount()
        email = setup.email() ?? ""
        isLoggedIn = true
    }

    private func open(_ setup: ManagedSetup) async throws {
        let (directory, email, password) = (model.directory, email, password)
        let invite = invite.isEmpty ? nil : invite.trimmingCharacters(in: .whitespaces)
        let session = try await inBackground {
            let session = try setup.open(directory: directory, email: email, password: password, invite: invite)
            QuickUnlock.passwordWasUsed(in: session)
            return session
        }
        // The main window then offers to join.
        model.linkedSheet = isNew ? .joinOrganization(link) : nil
        model.open(session)
        model.sync()
    }
}
