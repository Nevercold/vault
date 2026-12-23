import QuickLook
import SwiftUI
import UniformTypeIdentifiers

struct Attachment: Identifiable, Hashable {
    /// Name of the field.
    let id: String
    let fileName: String
    let size: UInt64

    init?(_ field: Field) {
        guard case .attachment(let fileName, let size) = field.value else { return nil }
        self.id = field.name
        self.fileName = fileName
        self.size = size
    }

    /// Names can come from other people, so they must not contain a path.
    var safeName: String {
        let name = (fileName as NSString).lastPathComponent
        return ["", "/", ".", ".."].contains(name) ? String(localized: "Attachment") : name
    }

    private var type: UTType {
        UTType(filenameExtension: (safeName as NSString).pathExtension) ?? .data
    }

    @MainActor
    var icon: Image {
        #if os(macOS)
            Image(nsImage: NSWorkspace.shared.icon(for: type)).resizable()
        #else
            Image(systemName: type.conforms(to: .image) ? "photo" : "doc")
        #endif
    }
}

extension VaultItem {
    var attachments: [Attachment] {
        fields.compactMap(Attachment.init)
            .sorted { $0.fileName.localizedStandardCompare($1.fileName) == .orderedAscending }
    }
}

struct AttachmentSection: View {
    let item: VaultItem
    @Environment(AppModel.self) private var model
    @State private var isChoosing = false
    @State private var isWorking = false
    @State private var removed: Attachment?
    #if os(iOS)
        /// Decrypted copy that is open in the preview.
        @State private var preview: URL?
    #endif

    var body: some View {
        if canEdit || !item.attachments.isEmpty {
            Section("Attachments") {
                ForEach(item.attachments) { row(for: $0) }
                if canEdit {
                    HStack {
                        Button("Add File…", systemImage: "paperclip") { isChoosing = true }
                            .buttonStyle(.borderless)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if isWorking { ProgressView().controlSize(.small) }
                    }
                }
            }
            .disabled(isWorking)
            #if os(iOS)
                .quickLookPreview($preview)
                .onChange(of: preview) { old, _ in
                    if let old { try? FileManager.default.removeItem(at: old.deletingLastPathComponent()) }
                }
            #endif
            .fileImporter(
                isPresented: $isChoosing, allowedContentTypes: [.data], allowsMultipleSelection: true
            ) { result in
                switch result {
                case .success(let urls): run { try await model.attach(urls, to: item) }
                case .failure(let error): model.errorMessage = error.userMessage
                }
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard canEdit, !isWorking else { return false }
                run { try await model.attach(urls, to: item) }
                return true
            }
            .alert(
                "Remove “\(removed?.fileName ?? "")”?",
                isPresented: Binding { removed != nil } set: { if !$0 { removed = nil } }
            ) {
                Button("Cancel", role: .cancel) {}
                Button("Remove", role: .destructive) {
                    if let removed { run { try await model.remove(removed, from: item) } }
                }
            } message: {
                Text("The file is removed for everyone who can see this item. This can’t be undone.")
            }
        }
    }

    private var canEdit: Bool { model.canEdit(item) }

    private func row(for attachment: Attachment) -> some View {
        HStack(spacing: 8) {
            attachment.icon
                .frame(width: 24, height: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(attachment.fileName)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(Int64(clamping: attachment.size).formatted(.byteCount(style: .file)))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            #if os(macOS)
                Button("Save “\(attachment.fileName)”", systemImage: "square.and.arrow.down") { save(attachment) }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Save this file on your Mac")
            #else
                Button("Open “\(attachment.fileName)”", systemImage: "eye") { open(attachment) }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
            #endif
        }
        .contextMenu {
            #if os(macOS)
                Button("Save As…") { save(attachment) }
            #else
                Button("Open", systemImage: "eye") { open(attachment) }
            #endif
            if canEdit {
                Button("Remove…", role: .destructive) { removed = attachment }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityAction(named: "Remove…") { if canEdit { removed = attachment } }
    }

    #if os(macOS)
        private func save(_ attachment: Attachment) {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = attachment.safeName
            Task {
                let response: NSApplication.ModalResponse
                if let window = NSApp.keyWindow {
                    response = await panel.beginSheetModal(for: window)
                } else {
                    response = await panel.begin()
                }
                if response == .OK, let url = panel.url {
                    run { try await model.save(attachment, of: item, to: url) }
                }
            }
        }
    #else
        /// The preview can also share the file or save it somewhere else.
        private func open(_ attachment: Attachment) {
            run {
                let directory = AppModel.previews.appending(path: UUID().uuidString)
                try FileManager.default.createDirectory(
                    at: directory, withIntermediateDirectories: true,
                    attributes: [.protectionKey: FileProtectionType.complete])
                let url = directory.appending(path: attachment.safeName)
                try await model.save(attachment, of: item, to: url)
                preview = url
            }
        }
    #endif

    private func run(_ work: @escaping () async throws -> Void) {
        isWorking = true
        Task {
            do {
                try await work()
            } catch VaultError.UnreadableFile {
                model.errorMessage = String(localized: "This file can’t be read.")
            } catch VaultError.NotFound {
                model.errorMessage = String(
                    localized: "The server doesn’t have this file. It comes back when a device that has it syncs.")
            } catch {
                model.errorMessage = error.userMessage
            }
            isWorking = false
        }
    }
}

extension AppModel {
    #if os(iOS)
        /// Emptied when the app starts and when it locks.
        nonisolated static let previews = URL.temporaryDirectory.appending(path: "Previews")

        nonisolated static func removePreviews() {
            try? FileManager.default.removeItem(at: previews)
        }
    #endif

    func attach(_ urls: [URL], to item: VaultItem) async throws {
        defer { sync() }
        try await perform { session in
            for url in urls {
                let isScoped = url.startAccessingSecurityScopedResource()
                defer { if isScoped { url.stopAccessingSecurityScopedResource() } }
                guard url.isFileURL, !url.hasDirectoryPath else {
                    throw VaultError.UnreadableFile(message: "not a file")
                }
                try session.addAttachment(
                    vaultId: item.vaultId, itemId: item.id, path: url.path(percentEncoded: false),
                    fileName: url.lastPathComponent)
            }
        }
    }

    func save(_ attachment: Attachment, of item: VaultItem, to url: URL) async throws {
        try await perform {
            try $0.saveAttachment(
                vaultId: item.vaultId, itemId: item.id, field: attachment.id,
                path: url.path(percentEncoded: false))
        }
    }

    func remove(_ attachment: Attachment, from item: VaultItem) async throws {
        _ = try await perform {
            try $0.saveItem(vaultId: item.vaultId, id: item.id, fields: [], removed: [attachment.id])
        }
        sync()
    }
}
