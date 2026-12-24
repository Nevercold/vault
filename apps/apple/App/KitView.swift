import SwiftUI
import UniformTypeIdentifiers

extension EmergencyKit: Identifiable {
    public var id: String { secretKey }
}

/// Shows new keys. Nothing changes until the user confirms that they are saved.
struct KitView: View {
    let kit: EmergencyKit
    let account: Account
    let kind: PasswordKind
    let onSaved: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var isSaved = false
    @State private var isExporting = false
    @State private var document: DataFile?

    var body: some View {
        #if os(macOS)
            content
                .fixedSize(horizontal: false, vertical: true)
                .frame(width: 520)
        #else
            NavigationStack {
                ScrollView { content }
                    .navigationTitle("Emergency Kit")
                    .inlineTitle()
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel", role: .cancel) { dismiss() }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Continue", action: finish).disabled(!isSaved)
                        }
                    }
            }
            .interactiveDismissDisabled()
        #endif
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Save Your Emergency Kit")
                    .font(.title2.bold())
                Text(
                    kind == .master
                        ? "You need the Secret Key to sign in on other devices. The recovery key opens your account without the password, so keep the kit offline and in a safe place."
                        : "The recovery key opens your account if you lose all your devices. Keep the kit offline and in a safe place."
                )
                .foregroundStyle(.secondary)
            }
            KitContents(kit: kit, account: account, kind: kind)
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background.secondary, in: .rect(cornerRadius: 10))
            Button("Save as PDF…", systemImage: "arrow.down.document") {
                document = KitPage.pdf(kit: kit, account: account, kind: kind).map(DataFile.init)
                isExporting = document != nil
            }
            Toggle("I saved the kit in a safe place", isOn: $isSaved)
            #if os(macOS)
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { dismiss() }
                        .keyboardShortcut(.cancelAction)
                    Button("Continue", action: finish)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!isSaved)
                }
            #endif
        }
        .padding(24)
        .fileExporter(
            isPresented: $isExporting,
            document: document,
            contentType: .pdf,
            defaultFilename: String(localized: "Emergency Kit")
        ) { _ in document = nil }
    }

    private func finish() {
        dismiss()
        onSaved()
    }
}

private struct KitContents: View {
    let kit: EmergencyKit
    let account: Account
    let kind: PasswordKind

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            row("Server", account.server)
            row("Email", account.email)
            if kind == .master { row("Secret Key", kit.secretKey, isKey: true) }
            row("Recovery Key", kit.recoveryKey, isKey: true)
        }
        .textSelection(.enabled)
    }

    private func row(_ label: LocalizedStringKey, _ value: String, isKey: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text(value)
                .font(isKey ? .body.monospaced() : .body)
                .withoutHyphens()
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The kit on paper, with room for the password.
private struct KitPage: View {
    let kit: EmergencyKit
    let account: Account
    let kind: PasswordKind

    var body: some View {
        VStack(alignment: .leading, spacing: 28) {
            Text("Emergency Kit").font(.largeTitle.bold())
            KitContents(kit: kit, account: account, kind: kind)
            if kind == .master {
                VStack(alignment: .leading, spacing: 30) {
                    Text("Master Password").font(.subheadline)
                    Divider()
                }
            }
            Text("Anyone with this page can open your passwords.").font(.callout)
            Spacer()
        }
        .padding(56)
        .frame(width: 595, height: 842)
        .background(.white)
        .environment(\.colorScheme, .light)
    }

    @MainActor
    static func pdf(kit: EmergencyKit, account: Account, kind: PasswordKind) -> Data? {
        let data = NSMutableData()
        ImageRenderer(content: KitPage(kit: kit, account: account, kind: kind)).render { size, draw in
            var box = CGRect(origin: .zero, size: size)
            guard let consumer = CGDataConsumer(data: data),
                let context = CGContext(consumer: consumer, mediaBox: &box, nil)
            else { return }
            context.beginPDFPage(nil)
            draw(context)
            context.endPDFPage()
            context.closePDF()
        }
        return data.length > 0 ? data as Data : nil
    }
}

struct DataFile: FileDocument {
    static let readableContentTypes: [UTType] = [.data]
    static let writableContentTypes: [UTType] = [.pdf, .json, .data]

    let data: Data

    init(_ data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
