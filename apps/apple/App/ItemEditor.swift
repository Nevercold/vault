import SwiftUI

struct ItemEditor: View {
    @State var draft: ItemDraft
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var message: String?
    @State private var isSaving = false
    @FocusState private var isTitleFocused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Title", text: $draft.title)
                        .focused($isTitleFocused)
                    if draft.id == nil, model.writableVaults.count > 1 {
                        Picker("Vault", selection: $draft.vaultId) {
                            ForEach(model.writableVaults, id: \.id) { Text($0.title).tag($0.id) }
                        }
                    }
                }
                if !draft.names.isEmpty {
                    Section {
                        ForEach(draft.names, id: \.self) { name in
                            FieldEditor(name: name, text: text(name))
                        }
                    } footer: {
                        if !draft.hasValidCode {
                            Text("Scan the QR code of the website, or enter its setup key.")
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if !draft.passkeys.isEmpty { passkeys }
                if draft.kind == .login { websites }
                customFields
                Section {
                    TextField("Tags", text: $draft.tags, prompt: Text("Separated by commas"))
                    TextField("Notes", text: text("notes"), axis: .vertical)
                        .lineLimit(3...10)
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .navigationTitle(draft.id == nil ? String(localized: draft.kind.newTitle) : draft.title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(!draft.isValid || isSaving)
                }
            }
        }
        .frame(minWidth: 480, idealWidth: 520, minHeight: 420, idealHeight: 560)
        .onAppear { isTitleFocused = draft.id == nil }
    }

    private var passkeys: some View {
        Section {
            ForEach(draft.passkeys, id: \.name) { field in
                if let passkey = field.passkey {
                    HStack {
                        PasskeyRow(passkey: passkey)
                        RemoveButton("Remove Passkey") { draft.passkeys.removeAll { $0.name == field.name } }
                    }
                }
            }
        } footer: {
            Text("You can’t sign in with a passkey after you have removed it.")
                .foregroundStyle(.secondary)
        }
    }

    private var websites: some View {
        Section("Websites") {
            ForEach($draft.urls) { $url in
                HStack {
                    TextField("Address", text: $url.url, prompt: Text(verbatim: "https://example.org"))
                    Picker("Fill On", selection: $url.rule) {
                        Text("This Host").tag(UrlRule.exactHost)
                        Text("Whole Domain").tag(UrlRule.domain)
                        if url.rule == .regex { Text("Pattern").tag(UrlRule.regex) }
                    }
                    .labelsHidden()
                    .fixedSize()
                    RemoveButton("Remove Website") { draft.urls.removeAll { $0.id == url.id } }
                }
            }
            Button("Add Website", systemImage: "plus") { draft.urls.append(.init()) }
                .buttonStyle(.borderless)
        }
    }

    private var customFields: some View {
        Section("Custom Fields") {
            ForEach($draft.customs) { $custom in
                HStack {
                    TextField("Label", text: $custom.label, prompt: Text("Label"))
                        .labelsHidden()
                        .frame(width: 120)
                    if custom.hidden {
                        SecureField("Value", text: $custom.text, prompt: Text("Value")).labelsHidden()
                    } else {
                        TextField("Value", text: $custom.text, prompt: Text("Value")).labelsHidden()
                    }
                    Toggle("Hide Value", systemImage: "eye.slash", isOn: $custom.hidden)
                        .toggleStyle(.button)
                        .labelStyle(.iconOnly)
                        .help("Hide the value until it is needed")
                    RemoveButton("Remove Field") { draft.customs.removeAll { $0.id == custom.id } }
                }
            }
            Button("Add Field", systemImage: "plus") { draft.customs.append(.init()) }
                .buttonStyle(.borderless)
        }
    }

    private func text(_ name: String) -> Binding<String> {
        Binding { draft.texts[name] ?? "" } set: { draft.texts[name] = $0 }
    }

    private func save() {
        isSaving = true
        message = nil
        Task {
            do {
                try await model.save(draft)
                dismiss()
            } catch {
                message = error.userMessage
            }
            isSaving = false
        }
    }
}

private struct RemoveButton: View {
    let title: LocalizedStringKey
    let action: () -> Void

    init(_ title: LocalizedStringKey, action: @escaping () -> Void) {
        self.title = title
        self.action = action
    }

    var body: some View {
        Button(title, systemImage: "minus.circle", action: action)
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .help(title)
    }
}

private struct FieldEditor: View {
    let name: String
    @Binding var text: String
    @State private var isGenerating = false

    var body: some View {
        let label = FieldName.label(name)
        if name == "password" {
            HStack {
                SecureField(label, text: $text)
                Button("Generate Password", systemImage: "dice") { isGenerating = true }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Generate a password")
                    .popover(isPresented: $isGenerating) {
                        GeneratorView { text = $0 }
                    }
            }
        } else if FieldName.multiline.contains(name) {
            TextField(text: $text, axis: .vertical) { Text(label).fontDesign(.default) }
                .lineLimit(2...6)
                .fontDesign(.monospaced)
        } else if name == "totp" {
            CodeSettingsEditor(label: label, settings: $text)
        } else if FieldName.secret.contains(name) {
            SecureField(label, text: $text)
        } else {
            TextField(label, text: $text)
        }
    }
}

private struct CodeSettingsEditor: View {
    let label: String
    @Binding var settings: String
    @State private var message: String?
    @State private var isScanning = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                SecureField(label, text: $settings, prompt: Text("Setup key"))
                Menu("Scan QR Code", systemImage: "qrcode.viewfinder") {
                    Button("Scan Window or Screen…", systemImage: "macwindow") {
                        scan { try await CodeScanner.scanScreen() }
                    }
                    Button("Scan Picture on Clipboard", systemImage: "clipboard") {
                        scan { try await CodeScanner.scanClipboard() }
                    }
                }
                .labelStyle(.iconOnly)
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(isScanning)
                .help("Scan the QR code a website shows")
            }
            if let message { ErrorLabel(message) }
        }
    }

    private func scan(_ action: @escaping () async throws -> String) {
        isScanning = true
        message = nil
        Task {
            do {
                settings = try await action()
                AccessibilityNotification.Announcement(String(localized: "QR code scanned")).post()
            } catch is CancellationError {
                // Closed by the user.
            } catch {
                message = error.userMessage
            }
            isScanning = false
        }
    }
}

struct GeneratorView: View {
    let use: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @AppStorage("generatorWords") private var usesWords = false
    @AppStorage("generatorLength") private var length = 20.0
    @AppStorage("generatorWordCount") private var wordCount = 6.0
    @AppStorage("generatorLetters") private var letters = true
    @AppStorage("generatorDigits") private var digits = true
    @AppStorage("generatorSymbols") private var symbols = true
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SecretText(text: password)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
            Picker("Type", selection: $usesWords) {
                Text("Characters").tag(false)
                Text("Words").tag(true)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            if usesWords {
                Slider(value: $wordCount, in: 4...10, step: 1) {
                    Text("\(Int(wordCount)) words").padding(.trailing, 8)
                }
            } else {
                Slider(value: $length, in: 12...64, step: 1) {
                    Text("\(Int(length)) characters").padding(.trailing, 8)
                }
            }
            // Stays in place, because the popover closes when it shrinks away from the pointer.
            HStack(spacing: 16) {
                // The last kind can't be switched off.
                Toggle("Letters", isOn: $letters)
                    .disabled(letters && !digits && !symbols)
                Toggle("Digits", isOn: $digits)
                    .disabled(digits && !letters && !symbols)
                Toggle("Symbols", isOn: $symbols)
                    .disabled(symbols && !letters && !digits)
            }
            .disabled(usesWords)
            HStack {
                Button("Try Another", systemImage: "arrow.clockwise", action: generate)
                Spacer()
                Button("Use Password") {
                    use(password)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty)
            }
        }
        .monospacedDigit()
        .padding(16)
        .frame(width: 340)
        .onAppear(perform: generate)
        .onChange(of: [length, wordCount]) { generate() }
        .onChange(of: [usesWords, letters, digits, symbols]) { generate() }
    }

    private func generate() {
        let result = usesWords
            ? try? generatePassphrase(words: UInt32(wordCount))
            : try? generatePassword(length: UInt32(length), letters: letters, digits: digits, symbols: symbols)
        password = result ?? ""
    }
}
