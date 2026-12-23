import SwiftUI

struct FillView: View {
    @Environment(FillModel.self) private var model

    var body: some View {
        VStack(spacing: 0) {
            if model.isFinished {
                Color.clear
            } else if model.isUnlocked {
                ItemPicker()
            } else {
                FillUnlockView()
            }
            Divider()
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { model.cancel() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding()
        }
        .frame(minWidth: 380, maxWidth: .infinity, minHeight: 360, maxHeight: .infinity)
    }
}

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
                    Button("Use Touch ID", systemImage: "touchid") { model.unlockWithTouchID() }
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
        List {
            if !model.matching.isEmpty {
                Section("For This Website") { rows(model.matching) }
            }
            if !model.others.isEmpty {
                Section("Other Websites") { rows(model.others) }
            }
        }
        .overlay {
            if model.matching.isEmpty && model.others.isEmpty {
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
            Button { model.fill(item) } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title)
                    Text(details(item))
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

    /// The address helps to notice a login that belongs to another website.
    private func details(_ item: VaultItem) -> String {
        [item.text("username"), item.urls.first]
            .compactMap(\.self)
            .filter { !$0.isEmpty }
            .joined(separator: " · ")
    }
}
