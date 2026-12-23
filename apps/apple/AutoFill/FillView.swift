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
            } else if case .saving(let login) = model.kind {
                NewPasswordView(login: login)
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
        .onAppear { isAvailable = QuickUnlock.isAvailable() }
        .onChange(of: model.isVisible, initial: true) {
            guard model.isVisible, QuickUnlock.isAvailable() else { return }
            model.unlockWithTouchID()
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
    @State private var target: SaveTarget?
    /// A login of another website the user has picked.
    @State private var other: VaultItem?
    @State private var isChoosing = false

    var body: some View {
        if isChoosing {
            LoginChooser { login in
                if let login {
                    other = login
                    target = SaveTarget(login)
                }
                isChoosing = false
            }
        } else {
            details
        }
    }

    private var details: some View {
        VStack(spacing: 16) {
            NewLoginHeader(symbol: "person.badge.key.fill", title: request.relyingParty, userName: request.userName)
            TargetPicker(logins: logins, target: $target)
            if !model.writableLogins.isEmpty {
                Button("Choose Another Login…") { isChoosing = true }
                    .buttonStyle(.borderless)
            }
            Button("Create Passkey") {
                if let target { model.createPasskey(in: target) }
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(model.isWorking || target == nil)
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
            guard target == nil else { return }
            target =
                logins.first { $0.text("username") == request.userName }.map(SaveTarget.init)
                ?? model.writableVaults.first.map { .newItem(vault: $0.id) }
        }
    }

    private var logins: [VaultItem] {
        let logins = model.loginsForNewPasskey
        guard let other, !logins.contains(where: { SaveTarget($0) == SaveTarget(other) }) else { return logins }
        return logins + [other]
    }
}

private struct NewPasswordView: View {
    let login: EnteredLogin
    @Environment(FillModel.self) private var model
    @State private var target: SaveTarget?

    var body: some View {
        let logins = model.loginsForNewPassword
        VStack(spacing: 16) {
            NewLoginHeader(symbol: "key.fill", title: login.title, userName: login.userName)
            TargetPicker(logins: logins, target: $target)
            Button(replacesPassword(in: logins) ? "Replace Password" : "Save Password") {
                if let target { model.save(login, in: target) }
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(model.isWorking || target == nil)
            if let message = model.message { ErrorLabel(message) }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            // A suggested password is saved before the user name is known.
            let samePassword = logins.first { $0.text("password") == login.password }
            let sameUser = logins.first {
                !login.userName.isEmpty
                    && $0.text("username")?.caseInsensitiveCompare(login.userName) == .orderedSame
            }
            // Forms for a new password often don't contain the user name.
            let onlyOne = login.userName.isEmpty && logins.count == 1 ? logins.first : nil
            target =
                (samePassword ?? sameUser ?? onlyOne).map(SaveTarget.init)
                ?? model.writableVaults.first.map { .newItem(vault: $0.id) }
        }
    }
}

extension NewPasswordView {
    private func replacesPassword(in logins: [VaultItem]) -> Bool {
        let chosen = logins.first { SaveTarget($0) == target }
        return chosen?.text("password").map { $0 != login.password } ?? false
    }
}

private struct NewLoginHeader: View {
    let symbol: String
    let title: String
    let userName: String

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 36))
            .foregroundStyle(.secondary)
            .accessibilityHidden(true)
        VStack(spacing: 4) {
            Text(verbatim: title)
                .font(.title2.bold())
            Text(verbatim: userName)
                .foregroundStyle(.secondary)
        }
        .multilineTextAlignment(.center)
    }
}

private struct TargetPicker: View {
    let logins: [VaultItem]
    @Binding var target: SaveTarget?
    @Environment(FillModel.self) private var model

    var body: some View {
        VStack(spacing: 4) {
            Text("Save In")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Picker("Save In", selection: $target) {
                Section("New Item") {
                    ForEach(model.writableVaults, id: \.id) { vault in
                        Text("New Item in “\(vault.title)”")
                            .tag(Optional(SaveTarget.newItem(vault: vault.id)))
                    }
                }
                if !logins.isEmpty {
                    Section("Logins") {
                        ForEach(logins, id: \.id) { login in
                            Text(verbatim: name(login)).tag(Optional(SaveTarget(login)))
                        }
                    }
                }
            }
            .labelsHidden()
        }
    }

    private func name(_ login: VaultItem) -> String {
        login.subtitle.isEmpty ? login.title : "\(login.title) (\(login.subtitle))"
    }
}

/// Finds a login of any website. Calls `finish` with nil to go back.
private struct LoginChooser: View {
    let finish: (VaultItem?) -> Void
    @Environment(FillModel.self) private var model
    @State private var search = ""

    var body: some View {
        let logins = model.writableLogins.filter { $0.matches(search) }
        HStack {
            Button("Back", systemImage: "chevron.backward") { finish(nil) }
                .labelStyle(.iconOnly)
            TextField("Search", text: $search, prompt: Text("Search All Logins"))
                .textFieldStyle(.roundedBorder)
                .labelsHidden()
        }
        .padding()
        List(logins, id: \.id) { login in
            LoginRow(title: login.title, details: login.addressDetails) { finish(login) }
        }
        .overlay {
            if logins.isEmpty { ContentUnavailableView.search(text: search) }
        }
    }
}

private struct LoginRow: View {
    let title: String
    let details: String
    let action: () -> Void

    var body: some View {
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
    }
}

extension VaultItem {
    /// The address helps to notice a login that belongs to another website.
    fileprivate var addressDetails: String {
        [text("username"), urls.first]
            .compactMap(\.self)
            .filter { !$0.isEmpty }
            .joined(separator: " · ")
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
            row(item.title, item.addressDetails) { model.fill(item) }
        }
    }

    private func row(_ title: String, _ details: String, action: @escaping () -> Void) -> some View {
        LoginRow(title: title, details: details, action: action)
            .disabled(model.isWorking)
    }
}
