import SwiftUI

struct FillView: View {
    @Environment(FillModel.self) private var model

    var body: some View {
        #if os(macOS)
            VStack(spacing: 0) {
                content
                Divider()
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { model.cancel() }
                        .keyboardShortcut(.cancelAction)
                }
                .padding()
            }
            .frame(minWidth: 380, maxWidth: .infinity, minHeight: 360, maxHeight: .infinity)
        #else
            NavigationStack {
                VStack(spacing: 0) { content }
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel", role: .cancel) { model.cancel() }
                        }
                    }
            }
        #endif
    }

    @ViewBuilder
    private var content: some View {
        if model.isFinished {
            Color.clear
        } else if model.isUnlocked {
            if case .registration(let request) = model.kind {
                NewPasskeyView(request: request)
            } else {
                ItemPicker()
            }
        } else {
            FillUnlockView()
        }
    }
}

#if os(iOS)
/// Extensions get too little memory here to stretch the master password, so
/// they need the key that Face ID or Touch ID releases.
private struct FillUnlockView: View {
    @Environment(FillModel.self) private var model
    @State private var isAvailable = false

    var body: some View {
        ContentUnavailableView {
            Label("Vault Is Locked", systemImage: "lock")
        } description: {
            if let message = model.message {
                Text(message)
            } else if !isAvailable {
                Text(
                    "Open Vault and unlock it with your master password. To fill in passwords here, turn on \(QuickUnlock.name) in its settings."
                )
            }
        } actions: {
            if isAvailable {
                Button("Use \(QuickUnlock.name)", systemImage: QuickUnlock.symbol) { model.unlockWithTouchID() }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isWorking)
            }
        }
        .onAppear {
            isAvailable = QuickUnlock.isAvailable()
            if isAvailable { model.unlockWithTouchID() }
        }
    }
}
#else
private struct FillUnlockView: View {
    @Environment(FillModel.self) private var model
    @State private var password = ""
    @State private var usesTouchID = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Vault Is Locked")
                .font(.title2.bold())
            SecureField("Master Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .focused($isFocused)
                .onSubmit(unlock)
                .frame(width: 260)
            HStack {
                if usesTouchID {
                    Button("Use \(QuickUnlock.name)", systemImage: QuickUnlock.symbol) { model.unlockWithTouchID() }
                }
                Button("Unlock", action: unlock)
                    .buttonStyle(.borderedProminent)
                    .disabled(password.isEmpty)
            }
            .disabled(model.isWorking)
            ZStack {
                ProgressView()
                    .controlSize(.small)
                    .opacity(model.isWorking ? 1 : 0)
                if let message = model.message { ErrorLabel(message) }
            }
            .frame(minHeight: 32)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            usesTouchID = QuickUnlock.isAvailable()
            if usesTouchID {
                model.unlockWithTouchID()
            } else {
                isFocused = true
            }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        model.unlock(password: password)
        password = ""
    }
}
#endif

private struct NewPasskeyView: View {
    let request: PasskeyRegistrationRequest
    @Environment(FillModel.self) private var model
    /// Id of a login, or nil for a new item.
    @State private var target: String?

    var body: some View {
        let logins = model.loginsForNewPasskey
        VStack(spacing: 16) {
            Image(systemName: "person.badge.key.fill")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(spacing: 4) {
                Text(verbatim: request.relyingParty)
                    .font(.title2.bold())
                Text(verbatim: request.userName)
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center)
            if !logins.isEmpty {
                Picker("Save In", selection: $target) {
                    Text("New Item").tag(String?.none)
                    Divider()
                    ForEach(logins, id: \.id) { login in
                        Text(verbatim: "\(login.title) (\(login.subtitle))").tag(Optional(login.id))
                    }
                }
                .fixedSize()
            }
            Button("Create Passkey") {
                model.createPasskey(in: logins.first { $0.id == target })
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(model.isWorking)
            if let message = model.message {
                ErrorLabel(message)
            } else if model.hasPasskeyForUser {
                Text("Vault already has a passkey for this account. It is kept.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            target = logins.first { $0.text("username") == request.userName }?.id
        }
    }
}

private struct ItemPicker: View {
    @Environment(FillModel.self) private var model
    @FocusState private var isSearching: Bool

    var body: some View {
        @Bindable var model = model
        TextField("Search", text: $model.search, prompt: Text("Search All Logins"))
            .textFieldStyle(.roundedBorder)
            .labelsHidden()
            .focused($isSearching)
            .padding()
        let passkeys = model.passkeys
        List {
            if !passkeys.isEmpty {
                Section("Passkeys") {
                    ForEach(passkeys, id: \.passkey) { entry in
                        row(entry.item.title, entry.passkey.userName) { model.use(entry.passkey) }
                    }
                }
            }
            if !model.matching.isEmpty {
                Section("For This Website") { rows(model.matching) }
            }
            if !model.others.isEmpty {
                Section("Other Websites") { rows(model.others) }
            }
        }
        .overlay {
            if passkeys.isEmpty && model.matching.isEmpty && model.others.isEmpty {
                if model.search.isEmpty {
                    ContentUnavailableView(
                        "No Matching Logins", systemImage: "key",
                        description: Text(verbatim: model.services.first ?? "")
                    )
                } else {
                    ContentUnavailableView.search(text: model.search)
                }
            }
        }
        .onAppear { isSearching = true }
        if let message = model.message {
            ErrorLabel(message).padding()
        }
    }

    private func rows(_ items: [VaultItem]) -> some View {
        ForEach(items, id: \.id) { item in
            row(item.title, details(item)) { model.fill(item) }
        }
    }

    private func row(_ title: String, _ details: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(details)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(model.isWorking)
    }

    /// The address helps to notice a login that belongs to another website.
    private func details(_ item: VaultItem) -> String {
        [item.text("username"), item.urls.first]
            .compactMap(\.self)
            .filter { !$0.isEmpty }
            .joined(separator: " · ")
    }
}
