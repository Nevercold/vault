import SwiftUI

/// Settings for one-time codes from a link or QR code outside of the app.
struct CodeSetup: Equatable {
    let settings: String
    var issuer = ""
    var account = ""

    /// Returns nil if the link can't be used. It may come from any website.
    init?(_ url: URL) {
        settings = url.absoluteString
        guard url.scheme?.lowercased() == "otpauth", (try? oneTimeCode(settings: settings, unixSeconds: 0)) != nil,
            let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else { return nil }
        // The path is "/issuer:account" or "/account".
        let label = parts.path.drop { $0 == "/" }.split(separator: ":", maxSplits: 1)
        account = label.last?.trimmingCharacters(in: .whitespaces) ?? ""
        let issuer = parts.queryItems?.first { $0.name == "issuer" }?.value
        self.issuer = issuer ?? (label.count == 2 ? String(label[0]) : "")
    }

    func fits(_ item: VaultItem) -> Bool {
        if !issuer.isEmpty {
            return ([item.title] + item.urls).contains { $0.localizedCaseInsensitiveContains(issuer) }
        }
        return !account.isEmpty && item.text("username")?.localizedCaseInsensitiveCompare(account) == .orderedSame
    }
}

/// Asks which login a code belongs to. Nothing is saved before the user has
/// seen the login in the editor.
struct CodeSetupView: View {
    let setup: CodeSetup
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""
    @State private var loginToReplace: VaultItem?
    @FocusState private var isSearching: Bool

    private var logins: [VaultItem] {
        model.snapshot.items
            .filter { $0.itemKind == .login && model.canEdit($0) && $0.matches(search) }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    var body: some View {
        let logins = logins
        let suggested = logins.filter(setup.fits)
        let others = logins.filter { !setup.fits($0) }
        NavigationStack {
            VStack(spacing: 0) {
                VStack(spacing: 2) {
                    Text(setup.issuer.isEmpty ? setup.account : setup.issuer).font(.headline)
                    if !setup.issuer.isEmpty, !setup.account.isEmpty {
                        Text(setup.account).foregroundStyle(.secondary)
                    }
                }
                .lineLimit(1)
                .padding([.horizontal, .top])
                TextField("Search", text: $search, prompt: Text("Search All Logins"))
                    .textFieldStyle(.roundedBorder)
                    .labelsHidden()
                    .focused($isSearching)
                    .padding()
                List {
                    if !suggested.isEmpty {
                        Section("Suggestions") { rows(suggested) }
                    }
                    if !others.isEmpty {
                        Section("Logins") { rows(others) }
                    }
                }
                .overlay {
                    if logins.isEmpty { ContentUnavailableView("No Matching Logins", systemImage: "key") }
                }
            }
            .navigationTitle("Add One-Time Code")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("New Login", action: createLogin)
                        .disabled(!model.canCreate)
                }
            }
        }
        .sheetSize(width: 440, height: 460)
        .alert(
            "Replace the one-time code of “\(loginToReplace?.title ?? "")”?",
            isPresented: Binding { loginToReplace != nil } set: { if !$0 { loginToReplace = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Replace") {
                if let login = loginToReplace { edit(ItemDraft(login)) }
            }
        } message: {
            Text("This login already has a one-time code. Without it you may not be able to log in there anymore.")
        }
        #if os(macOS)
            .onAppear { isSearching = true }
        #endif
    }

    private func rows(_ logins: [VaultItem]) -> some View {
        ForEach(logins, id: \.id) { login in
            Button {
                if login.text("totp") == nil { edit(ItemDraft(login)) } else { loginToReplace = login }
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(login.title)
                    Text(login.subtitle)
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

    private func createLogin() {
        var draft = ItemDraft(kind: .login, vaultId: model.vaultForNewItems)
        draft.title = setup.issuer
        draft.texts["username"] = setup.account
        edit(draft)
    }

    private func edit(_ draft: ItemDraft) {
        var draft = draft
        draft.texts["totp"] = setup.settings
        model.sheet = .editor(draft)
    }
}
