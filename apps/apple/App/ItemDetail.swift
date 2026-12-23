import SwiftUI

struct ItemDetail: View {
    let item: VaultItem
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(item.title)
                        .font(.title.bold())
                        .textSelection(.enabled)
                    Text(details)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }
            if !item.textNames.isEmpty {
                Section {
                    ForEach(item.textNames, id: \.self) { name in
                        let text = item.text(name) ?? ""
                        if name == "totp" {
                            OneTimeCodeRow(settings: text)
                        } else {
                            ValueRow(
                                label: FieldName.label(name), text: text, isSecret: FieldName.secret.contains(name)
                            )
                        }
                    }
                }
            }
            if !item.passkeys.isEmpty {
                Section {
                    ForEach(item.passkeys) { PasskeyRow(passkey: $0) }
                }
            }
            if !item.urls.isEmpty {
                Section {
                    ForEach(item.urls, id: \.self) { UrlRow(text: $0) }
                }
            }
            if !customs.isEmpty {
                Section {
                    ForEach(customs) { custom in
                        ValueRow(label: custom.label, text: custom.text, isSecret: custom.hidden)
                    }
                }
            }
            if let notes = item.text("notes") {
                Section("Notes") {
                    Text(notes)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            AttachmentSection(item: item)
                .id(item.id)
        }
        .formStyle(.grouped)
        .inlineTitle()
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                if item.deletedAt != nil {
                    Button("Restore") { model.restore(item) }
                } else {
                    Button("Edit") { model.editSelectedItem() }
                        .disabled(!model.canEdit(item))
                }
            }
        }
    }

    private var customs: [ItemDraft.Custom] { ItemDraft(item).customs }

    private var details: String {
        ([model.vault(item.vaultId)?.title ?? ""] + item.tags).joined(separator: " · ")
    }
}

/// Copies its text, and shows for a moment that it did.
struct CopyButton: View {
    let text: String
    let label: String
    @State private var copies = 0
    @State private var isConfirmed = false

    var body: some View {
        Button {
            Clipboard.copy(text)
            copies += 1
        } label: {
            Label("Copy \(label)", systemImage: isConfirmed ? "checkmark" : "document.on.document")
                .contentTransition(.symbolEffect(.replace))
                .iconTarget()
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .help("Copy \(label)")
        .task(id: copies) {
            guard copies > 0 else { return }
            isConfirmed = true
            AccessibilityNotification.Announcement(String(localized: "Copied")).post()
            try? await Task.sleep(for: .seconds(1.5))
            isConfirmed = false
        }
    }
}

private struct ValueRow: View {
    let label: String
    let text: String
    let isSecret: Bool
    @State private var isVisible = false

    var body: some View {
        LabeledContent(label) {
            HStack(spacing: 8) {
                Group {
                    if !isSecret {
                        Text(text).textSelection(.enabled)
                    } else if isVisible {
                        SecretText(text: text)
                    } else {
                        Text(verbatim: "••••••••••")
                            .accessibilityLabel("Hidden")
                    }
                }
                .multilineTextAlignment(.trailing)
                if isSecret {
                    Button {
                        isVisible.toggle()
                    } label: {
                        Label(
                            isVisible ? "Hide \(label)" : "Show \(label)", systemImage: isVisible ? "eye.slash" : "eye"
                        )
                        .iconTarget()
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help(isVisible ? "Hide \(label)" : "Show \(label)")
                }
                CopyButton(text: text, label: label)
            }
        }
    }
}

/// Sets digits and symbols apart, because they are easily misread when a
/// password is typed on another device.
struct SecretText: View {
    let text: String

    var body: some View {
        Text(styled)
            .font(.body.monospaced())
            .withoutHyphens()
            .textSelection(.enabled)
            .speechSpellsOutCharacters()
    }

    private var styled: AttributedString {
        var result = AttributedString()
        for character in text {
            var part = AttributedString(String(character))
            if character.isNumber {
                part.foregroundColor = .accentColor
            } else if !character.isLetter && !character.isWhitespace {
                part.foregroundColor = .secondary
                part.inlinePresentationIntent = .stronglyEmphasized
            }
            result += part
        }
        return result
    }
}

private struct OneTimeCodeRow: View {
    let settings: String

    var body: some View {
        TimelineView(.periodic(from: Date(timeIntervalSince1970: 0), by: 1)) { context in
            let code = try? oneTimeCode(
                settings: settings, unixSeconds: UInt64(context.date.timeIntervalSince1970)
            )
            LabeledContent(FieldName.label("totp")) {
                if let code {
                    HStack(spacing: 8) {
                        Text("\(code.remainingSeconds) s")
                            .foregroundStyle(.secondary)
                            .accessibilityLabel("Valid for \(code.remainingSeconds) seconds")
                        Text(grouped(code.code))
                            .font(.title3.monospacedDigit())
                            .accessibilityLabel(code.code)
                            .speechSpellsOutCharacters()
                        CopyButton(text: code.code, label: FieldName.label("totp"))
                    }
                    .monospacedDigit()
                } else {
                    Text("Invalid settings").foregroundStyle(.secondary)
                }
            }
        }
    }

    private func grouped(_ code: String) -> String {
        let half = code.count / 2
        return code.prefix(half) + "\u{2009}" + code.dropFirst(half)
    }
}

struct PasskeyRow: View {
    let passkey: Passkey

    var body: some View {
        LabeledContent("Passkey") {
            VStack(alignment: .trailing, spacing: 2) {
                Text(name).textSelection(.enabled)
                if let created = passkey.created {
                    Text("Created on \(created.formatted(date: .abbreviated, time: .omitted))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var name: String {
        [passkey.userName, passkey.relyingParty].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

private struct UrlRow: View {
    let text: String

    /// Items can come from other people, so only web pages are opened.
    private var url: URL? {
        let url = URL(string: text.contains("://") ? text : "https://\(text)")
        return ["http", "https"].contains(url?.scheme?.lowercased()) ? url : nil
    }

    var body: some View {
        LabeledContent("Website") {
            HStack(spacing: 8) {
                if let url {
                    Link(text, destination: url)
                } else {
                    Text(text)
                }
                CopyButton(text: text, label: String(localized: "Website"))
            }
        }
    }
}
