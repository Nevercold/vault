import AuthenticationServices
import SwiftUI

/// Where the browser returns to after a login, see `LOGIN_REDIRECT`.
private let redirectScheme = "digital.wltr.vault"
private let redirectAddress = "digital.wltr.vault:/login"

extension WebAuthenticationSession {
    /// Returns the address with the answer, or nil if the user has canceled.
    @MainActor
    func logIn(at address: String) async throws -> String? {
        guard let url = URL(string: address) else { return nil }
        do {
            let callback = try await authenticate(
                using: url, callback: .customScheme(redirectScheme), additionalHeaderFields: [:])
            return callback.absoluteString
        } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
            return nil
        }
    }
}

extension AppModel {
    /// Opens a login in the browser and returns the token of the identity
    /// provider, or nil if the user has canceled it.
    func token(
        in browser: WebAuthenticationSession,
        from start: @escaping @Sendable (Session) throws -> OrganizationLogin
    ) async throws -> String? {
        let login = try await perform(start)
        guard let callback = try await browser.logIn(at: login.url()) else { return nil }
        return try await inBackground { try login.finish(callback: callback) }
    }

    /// Lets the organization get new keys of this account. Returns false if the
    /// user has canceled.
    func logInToKeyServer(in browser: WebAuthenticationSession) async throws -> Bool {
        let login = try await perform { try $0.startKeyLogin() }
        guard let callback = try await browser.logIn(at: login.url()) else { return false }
        try await perform { try $0.finishKeyLogin(login: login, callback: callback) }
        return true
    }

    func logIn(to organization: Organization, in browser: WebAuthenticationSession) async throws {
        let id = organization.id
        let token = try await token(in: browser) { try $0.startOrganizationLogin(id: id) }
        guard let token else { return }
        try await perform { try $0.logInToOrganization(id: id, token: token) }
        sync()
    }
}

struct IdentityProviderView: View {
    let organization: Organization
    @Environment(AppModel.self) private var model
    @State private var issuer = ""
    @State private var clientId = ""
    @State private var hours: UInt64 = 24
    @State private var isOn = true
    @State private var keyServer = ""

    private var isValid: Bool {
        !isOn
            || (URL(string: serverAddress(issuer))?.host() != nil && !clientId.isEmpty
                && (keyServer.isEmpty || URL(string: serverAddress(keyServer))?.host() != nil))
    }

    var body: some View {
        ActionForm(title: "Single Sign-On", action: "Save", isValid: isValid) {
            let id = organization.id
            let provider = IdentityProvider(
                issuer: serverAddress(issuer),
                clientId: clientId.trimmingCharacters(in: .whitespaces),
                hours: hours,
                keyServer: keyServer.isEmpty ? nil : serverAddress(keyServer)
            )
            let new = isOn ? provider : nil
            try await model.perform { try $0.setIdentityProvider(id: id, provider: new) }
            model.sync()
        } content: {
            Section {
                Toggle("Members Log In at an Identity Provider", isOn: $isOn)
            } footer: {
                Text(
                    "Members need a login to sync the vaults of the organization. They still unlock Vault with their own password. Owners don’t need a login, so that a broken provider can’t lock everyone out."
                )
                .foregroundStyle(.secondary)
            }
            if isOn {
                Section {
                    TextField("Issuer", text: $issuer, prompt: Text(verbatim: "login.example.org"))
                        .literalInput(.address)
                        .fieldLabel("Issuer")
                    TextField("Client ID", text: $clientId)
                        .literalInput(.key)
                        .fieldLabel("Client ID")
                    Picker("New Login After", selection: $hours) {
                        Text("8 Hours").tag(8 as UInt64)
                        Text("1 Day").tag(24 as UInt64)
                        Text("7 Days").tag(168 as UInt64)
                        Text("30 Days").tag(720 as UInt64)
                    }
                } footer: {
                    Text(
                        "Create a public client with PKCE for this app at your provider. Its only redirect address is \(redirectAddress)."
                    )
                    .textSelection(.enabled)
                    .foregroundStyle(.secondary)
                }
                Section {
                    TextField("Key Server", text: $keyServer, prompt: Text("Optional"))
                        .literalInput(.address)
                        .fieldLabel("Key Server")
                } footer: {
                    Text(
                        "With a key server, new people only need a login to set up their devices. Whoever runs it can open these accounts and everything in them."
                    )
                    .foregroundStyle(.secondary)
                }
            }
        }
        .onAppear {
            guard let provider = organization.identityProvider else { return }
            (issuer, clientId, hours) = (provider.issuer, provider.clientId, provider.hours)
            keyServer = provider.keyServer ?? ""
        }
    }
}

/// Shows the token once.
struct ProvisioningView: View {
    let organization: Organization
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var token: String?
    @State private var message: String?
    @State private var isWorking = false

    private var address: String {
        let server = model.session?.server() ?? ""
        return server.trimmingCharacters(in: ["/"]) + "/scim/v2"
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Address") {
                        Text(address).textSelection(.enabled)
                    }
                    if let token {
                        LabeledContent("Token") {
                            Button("Copy Token") { Clipboard.copy(token) }
                        }
                    } else {
                        Button("Create Token") { set(true) }
                    }
                } footer: {
                    Text(
                        token == nil
                            ? "Your identity provider can use SCIM to report who joins and leaves. Members it deactivates lose access right away. A new token replaces the previous one."
                            : "Enter the address and the token at your identity provider. The token is not shown again."
                    )
                    .foregroundStyle(.secondary)
                }
                if organization.hasProvisioning, token == nil {
                    Button("Turn Off") { set(false) }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .disabled(isWorking)
            .navigationTitle("List of People")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .sheetSize(width: 460)
    }

    private func set(_ enabled: Bool) {
        isWorking = true
        message = nil
        let id = organization.id
        Task {
            do {
                token = try await model.perform { try $0.setProvisioning(id: id, enabled: enabled) }
                if !enabled { dismiss() }
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
