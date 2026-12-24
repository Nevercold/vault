import SwiftUI

struct WelcomeView: View {
    enum Step: Hashable {
        case create
        case signIn
        case recover
        case pair
        case organization
    }

    @State private var path: [Step] = []

    #if os(macOS)
        private let buttonWidth: CGFloat = 220
    #else
        private let buttonWidth: CGFloat = 320
    #endif

    var body: some View {
        NavigationStack(path: $path) {
            VStack(spacing: 24) {
                Image(systemName: "lock.square.stack")
                    .font(.system(size: 56))
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                VStack(spacing: 8) {
                    Text("Your Passwords, on Your Server")
                        .font(.largeTitle.bold())
                    Text("Everything is encrypted on this Mac before it leaves it.")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                VStack(spacing: 12) {
                    Button { path.append(.create) } label: {
                        Text("Create Account").frame(maxWidth: buttonWidth)
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    Button { path.append(.signIn) } label: {
                        Text("Sign In").frame(maxWidth: buttonWidth)
                    }
                    Button { path.append(.pair) } label: {
                        Text("Set Up with Another Device").frame(maxWidth: buttonWidth)
                    }
                    Button { path.append(.organization) } label: {
                        Text("Set Up with Your Organization").frame(maxWidth: buttonWidth)
                    }
                }
                .controlSize(.extraLarge)
            }
            .multilineTextAlignment(.center)
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle("Welcome")
            #if os(iOS)
                // Only for the back button.
                .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationDestination(for: Step.self) { step in
                switch step {
                case .pair: DeviceSetupView()
                case .organization: ManagedSetupView()
                default: AccountForm(step: step) { path.append(.recover) }
                }
            }
        }
    }
}

/// Nobody has to type the scheme.
func serverAddress(_ text: String) -> String {
    let text = text.trimmingCharacters(in: .whitespaces)
    return text.isEmpty || text.contains("://") ? text : "https://" + text
}

/// Creates an account, signs in, or resets a forgotten password.
struct AccountForm: View {
    let step: WelcomeView.Step
    let recover: () -> Void

    @Environment(AppModel.self) private var model
    @State private var server = ""
    @State private var email = ""
    @State private var password = ""
    @State private var repeated = ""
    @State private var isForDevice = false
    @State private var key = ""
    @State private var invite = ""
    @State private var kit: EmergencyKit?
    @State private var isWorking = false
    @State private var message: String?
    @State private var width: CGFloat = 0

    private var needsNewPassword: Bool { step != .signIn }

    private var title: LocalizedStringKey {
        switch step {
        case .create: "Create Account"
        case .signIn: "Sign In"
        case .recover: "Reset Password"
        case .pair: "Set Up with Another Device"
        case .organization: "Set Up with Your Organization"
        }
    }

    private var passwordLabel: LocalizedStringKey {
        if !needsNewPassword {
            "Master Password"
        } else if isForDevice {
            "New Password for This Mac"
        } else {
            "New Master Password"
        }
    }

    private var isComplete: Bool {
        guard URL(string: serverAddress(server))?.host() != nil, email.contains("@"), !password.isEmpty else { return false }
        return switch step {
        case .create: passwordProblem == nil
        case .signIn: isValidSecretKey(text: key)
        case .recover: passwordProblem == nil && key.split(separator: " ").count == 24
        case .pair, .organization: false
        }
    }

    private var passwordProblem: LocalizedStringKey? {
        if !isStrongPassword(password: password, email: email) {
            "Use at least 12 characters that are hard to guess, for example several random words."
        } else if password != repeated {
            "Repeat the same password."
        } else {
            nil
        }
    }

    private var kind: PasswordKind { isForDevice ? .device : .master }

    private var account: Account {
        Account(server: serverAddress(server), email: email, password: password)
    }

    var body: some View {
        Form {
            Section {
                TextField("Server", text: $server, prompt: Text(verbatim: "vault.example.org"))
                    .literalInput(.address)
                    .fieldLabel("Server")
                TextField("Email", text: $email, prompt: Text(verbatim: "name@example.org"))
                    .textContentType(.emailAddress)
                    .literalInput(.email)
                    .fieldLabel("Email")
            }
            if step != .create {
                Section {
                    if step == .signIn {
                        TextField("Secret Key", text: $key, prompt: Text("From your emergency kit"))
                            .fontDesign(.monospaced)
                            .literalInput(.key)
                            .fieldLabel("Secret Key")
                    } else {
                        TextField(
                            "Recovery Key", text: $key, prompt: Text("24 words from your emergency kit"), axis: .vertical
                        )
                        .lineLimit(3...5)
                        .literalInput(.key)
                    }
                } footer: {
                    if step == .signIn {
                        Button("Forgot Password?", action: recover)
                            #if os(macOS)
                                .buttonStyle(.link)
                            #else
                                .font(.footnote)
                            #endif
                    }
                }
            }
            Section {
                SecureField(passwordLabel, text: $password)
                    .withoutAutoFill()
                if needsNewPassword {
                    SecureField("Repeat Password", text: $repeated)
                        .withoutAutoFill()
                }
            } footer: {
                if needsNewPassword, !password.isEmpty, let passwordProblem {
                    Text(passwordProblem).foregroundStyle(.secondary)
                } else if needsNewPassword {
                    Text("Nobody can reset this password for you, not even the server.")
                        .foregroundStyle(.secondary)
                }
            }
            if needsNewPassword {
                Section {
                    Toggle("Separate Password on Each Device", isOn: $isForDevice)
                } footer: {
                    Text(
                        isForDevice
                            ? "This password only unlocks this Mac. To add a device, you need one that is signed in, or the recovery key."
                            : "Your master password works on all your devices, together with the Secret Key."
                    )
                    .foregroundStyle(.secondary)
                }
            }
            if step == .create {
                Section {
                    TextField("Invitation Code", text: $invite, prompt: Text("If the server requires one"))
                        .literalInput(.key)
                        .fieldLabel("Invitation Code")
                }
            }
            if let message { ErrorLabel(message) }
        }
        .formStyle(.grouped)
        // Margins instead of a narrow frame, so that the toolbar background
        // is as wide as the window.
        .contentMargins(.horizontal, width > 600 ? (width - 560) / 2 : nil, for: .scrollContent)
        .onGeometryChange(for: CGFloat.self, of: \.size.width) { width = $0 }
        .inlineTitle()
        .disabled(isWorking)
        .navigationTitle(title)
        .toolbar {
            if isWorking {
                ToolbarItem { ProgressView().controlSize(.small) }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(step == .signIn ? "Sign In" : "Continue", action: submit)
                    .disabled(!isComplete || isWorking)
            }
        }
        .sheet(item: $kit) { kit in
            KitView(kit: kit, account: account, kind: kind) { finish(kit) }
        }
    }

    private func submit() {
        message = nil
        if needsNewPassword {
            do {
                kit = try newEmergencyKit()
            } catch {
                message = error.userMessage
            }
        } else {
            let (directory, account, key) = (model.directory, account, key)
            run { try Session.signIn(directory: directory, account: account, secretKey: key) }
        }
    }

    private func finish(_ kit: EmergencyKit) {
        let (directory, account, kind, key) = (model.directory, account, kind, key)
        if step == .recover {
            run {
                try Session.recover(directory: directory, account: account, kind: kind, recoveryKey: key, kit: kit)
            }
        } else {
            let invite = invite.isEmpty ? nil : invite.trimmingCharacters(in: .whitespaces)
            run {
                try Session.register(directory: directory, account: account, kind: kind, kit: kit, invite: invite)
            }
        }
    }

    private func run(_ work: @escaping @Sendable () throws -> Session) {
        isWorking = true
        Task {
            do {
                let session = try await inBackground {
                    let session = try work()
                    QuickUnlock.passwordWasUsed(in: session)
                    return session
                }
                model.open(session)
                model.sync()
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
